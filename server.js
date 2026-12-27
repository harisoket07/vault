/**
 * VaultBridge — server.js
 * ------------------------------------------------------------
 * Backend Express pour VaultBridge (Express 5 + PostgreSQL)
 *
 * MODÈLE DE SÉCURITÉ
 *   - Le mot de passe maître NE QUITTE JAMAIS le navigateur. Le client
 *     en dérive deux secrets indépendants (PBKDF2-SHA256) :
 *       · une « clé d'authentification » (authKey), envoyée au serveur
 *         et stockée ici sous forme de hash bcrypt (facteur 12) ;
 *       · la clé AES-256-GCM du coffre, qui reste en mémoire côté client.
 *     Connaître authKey ne permet pas de retrouver la clé du coffre.
 *   - Les comptes créés avant ce modèle (auth_version = 1) sont migrés
 *     de façon transparente à leur prochaine connexion.
 *   - Mot de passe, URL et notes de chaque entrée sont chiffrés côté
 *     navigateur. Le nom du service, l'identifiant et l'icône restent
 *     lisibles par le serveur.
 *   - Sessions JWT (HS256) révocables : changer le mot de passe maître
 *     invalide tous les jetons déjà émis (token_version).
 *
 * PROTECTIONS
 *   1. trust proxy configuré avant les rate-limiters (anti-spoofing IP)
 *   2. CSP stricte avec nonce par requête, aucun CDN de scripts
 *      généraliste (Three.js est servi depuis /vendor)
 *   3. En-têtes HTTP stricts (Helmet, HSTS, Permissions-Policy…)
 *   4. Anti-cache sur /api ; limiteurs par IP, par IP+compte et par
 *      utilisateur pour les opérations sensibles
 *   5. Délai progressif par compte persisté en base (incrément atomique)
 *   6. CAPTCHA Cloudflare Turnstile à l'inscription et après plusieurs
 *      échecs de connexion
 *   7. Validation stricte des types, longueurs et UUID
 *
 * Variables d'environnement :
 *   DATABASE_URL          → obligatoire (chaîne de connexion Postgres)
 *   JWT_SECRET            → fortement recommandé en production
 *   JWT_EXPIRES_IN        → optionnel (défaut "4h")
 *   TRUST_PROXY           → "true"/"1" ou valeur express (ex: "loopback")
 *   TURNSTILE_SECRET_KEY  → optionnel — active le CAPTCHA
 *   TURNSTILE_SITE_KEY    → optionnel — sitekey publique correspondante
 *   DB_TRANSPORT          → "tcp" (port 5432) ou "websocket" (port 443,
 *                           base Neon uniquement). Par défaut : websocket
 *                           si l'hôte est en .neon.tech, tcp sinon.
 *   NET_ATTEMPT_TIMEOUT_MS → délai accordé à chaque adresse IP lors d'une
 *                           connexion sortante (défaut 5000 ms)
 *   PGSSL                 → "disable" (local) ou "verify" (vérifie le
 *                           certificat du serveur Postgres — recommandé
 *                           si l'hébergeur fournit un certificat valide)
 *   NODE_ENV              → "production" active trust proxy par défaut
 */

const net = require("net");

// Node essaie chaque adresse IP d'un hôte l'une après l'autre et, par
// défaut, n'accorde que 250 ms à chacune. Sur une liaison à forte latence
// (base hébergée sur un autre continent), aucune tentative n'aboutit et la
// connexion échoue en ETIMEDOUT alors que le serveur est joignable.
// On laisse 5 secondes par adresse. NET_ATTEMPT_TIMEOUT_MS permet d'ajuster.
if (typeof net.setDefaultAutoSelectFamilyAttemptTimeout === "function") {
    const attemptTimeout = Number(process.env.NET_ATTEMPT_TIMEOUT_MS) || 5000;
    net.setDefaultAutoSelectFamilyAttemptTimeout(Math.max(250, attemptTimeout));
}

const express = require("express");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");

const app = express();

/* ============================================================
   🔒 SÉCURITÉ — CONFIGURATION PROXY (DOIT ÊTRE AU TOUT DÉBUT)
   ------------------------------------------------------------
   Si déployé derrière un reverse proxy (Render, Fly.io, Cloudflare,
   Nginx, Heroku), express doit faire confiance au proxy pour lire
   req.ip correctement. En local, on ne fait pas confiance aveuglément
   pour éviter le spoofing d'en-tête X-Forwarded-For.
============================================================ */
const trustProxyEnv = process.env.TRUST_PROXY;
if (trustProxyEnv === "true" || trustProxyEnv === "1") {
    app.set("trust proxy", 1);
} else if (trustProxyEnv) {
    app.set("trust proxy", trustProxyEnv);
} else if (process.env.NODE_ENV === "production") {
    app.set("trust proxy", 1);
}

const PORT = process.env.PORT || 3000;

const JWT_SECRET =
    process.env.JWT_SECRET ||
    crypto.randomBytes(48).toString("hex");

const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || "4h";

if (!process.env.JWT_SECRET) {
    console.warn(
        "⚠️  JWT_SECRET non défini : un secret aléatoire a été généré " +
        "pour cette instance. Les sessions seront invalidées à chaque " +
        "redémarrage. Définis JWT_SECRET en production."
    );
}

const DATABASE_URL = process.env.DATABASE_URL;

if (!DATABASE_URL && require.main === module) {
    console.error(
        "❌ DATABASE_URL manquant. VaultBridge a besoin d'une base " +
        "PostgreSQL (ex : Neon, Supabase, ou Render Postgres — toutes " +
        "ont un tier gratuit). Définis la variable d'environnement " +
        "DATABASE_URL et redémarre."
    );
    process.exit(1);
}

const TURNSTILE_SECRET_KEY = process.env.TURNSTILE_SECRET_KEY || null;
const TURNSTILE_SITE_KEY = process.env.TURNSTILE_SITE_KEY || "0x4AAAAAAEvLrQJ9GrveT-pT";

if (!TURNSTILE_SECRET_KEY) {
    console.warn(
        "⚠️  TURNSTILE_SECRET_KEY non défini — le CAPTCHA est désactivé. " +
        "Le délai progressif par compte reste actif. Pour l'activer, " +
        "crée une clé gratuite sur https://dash.cloudflare.com/ (Turnstile)."
    );
}

const PUBLIC_PATH = path.join(__dirname, "public");
const INDEX_HTML_PATH = path.join(PUBLIC_PATH, "index.html");

/* ============================================================
   🔒 SÉCURITÉ — RENDU DE index.html AVEC NONCE CSP INJECTÉ
   ------------------------------------------------------------
   Plutôt que d'autoriser 'unsafe-inline' pour les scripts (ce qui
   annule une grande partie de la protection CSP contre le XSS), on
   injecte un nonce unique par requête dans les balises <script>
   qui n'ont pas d'attribut src (donc le script inline de l'app),
   sans toucher aux <script src="..."> (fichiers locaux, Turnstile)
   déjà couverts par 'self' et les domaines autorisés.
   Le fichier index.html n'a besoin d'aucune modification.
============================================================ */

let cachedIndexTemplate = null;

function loadIndexTemplate() {
    if (cachedIndexTemplate === null) {
        cachedIndexTemplate = fs.readFileSync(INDEX_HTML_PATH, "utf8");
    }
    return cachedIndexTemplate;
}

function renderIndexHtml(nonce) {
    const template = loadIndexTemplate();
    // Injecte nonce="..." uniquement sur les balises <script> SANS src=
    return template.replace(/<script(?![^>]*\bsrc=)([^>]*)>/gi, (match, attrs) => {
        return `<script nonce="${nonce}"${attrs}>`;
    });
}

function sendIndexHtml(req, res) {
    try {
        res.setHeader("Content-Type", "text/html; charset=utf-8");
        res.send(renderIndexHtml(res.locals.cspNonce));
    } catch (error) {
        console.error("Erreur rendu index.html :", error);
        res.status(404).send("VaultBridge : index.html introuvable.");
    }
}

/* ============================================================
   🔒 SÉCURITÉ — PARAMÈTRES ANTI-BRUTE-FORCE PAR COMPTE
   ------------------------------------------------------------
   BACKOFF_SCHEDULE[n] = délai en secondes imposé après le n-ième
   échec consécutif sur un compte. Persisté en base (colonnes
   failed_login_attempts / next_attempt_at) : reste efficace même
   avec plusieurs instances du serveur ou après un redémarrage,
   contrairement à un compteur gardé uniquement en mémoire.
============================================================ */

const BACKOFF_SCHEDULE = [0, 0, 0, 5, 15, 30, 60, 120, 300];
const CAPTCHA_THRESHOLD = 3;

function computeBackoffSeconds(failedAttempts) {
    const idx = Math.min(Math.max(0, failedAttempts), BACKOFF_SCHEDULE.length - 1);
    return BACKOFF_SCHEDULE[idx];
}

/* ============================================================
   🔒 SÉCURITÉ — VÉRIFICATION CAPTCHA (Cloudflare Turnstile)
   ------------------------------------------------------------
   Dégradation propre : si TURNSTILE_SECRET_KEY n'est pas configurée,
   cette fonction laisse toujours passer (le délai progressif reste
   la seule protection) plutôt que de bloquer une instance mal
   configurée. Sinon, un token absent ou invalide est TOUJOURS rejeté
   — impossible de la contourner en omettant simplement le champ.
============================================================ */

async function verifyCaptcha(token, remoteIp) {
    if (!TURNSTILE_SECRET_KEY) return true;
    if (!token || typeof token !== "string") return false;

    try {
        const response = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
                secret: TURNSTILE_SECRET_KEY,
                response: token,
                remoteip: remoteIp || ""
            })
        });

        const data = await response.json();
        return data.success === true;
    } catch (error) {
        console.error("Erreur vérification CAPTCHA :", error.message);
        return false; // en cas de doute, on bloque plutôt que de laisser passer
    }
}

/* ============================================================
   BASE DE DONNÉES POSTGRESQL
============================================================ */

function isLocalDatabase(url) {
    if (!url) return false;
    try {
        const parsed = new URL(url);
        return (
            ["localhost", "127.0.0.1", "::1", "[::1]"].includes(parsed.hostname) ||
            parsed.searchParams.get("sslmode") === "disable"
        );
    } catch {
        return false;
    }
}

function resolvePgSsl() {
    const mode = (process.env.PGSSL || "").toLowerCase();
    if (mode === "disable") return false;
    if (mode === "verify") return { rejectUnauthorized: true };
    if (mode !== "require" && isLocalDatabase(DATABASE_URL)) return false;
    // Par défaut : chiffré mais sans vérification du certificat, pour
    // rester compatible avec tous les hébergeurs. PGSSL=verify est plus sûr.
    return { rejectUnauthorized: false };
}

/* ------------------------------------------------------------
   TRANSPORT VERS LA BASE
   - "tcp"       : protocole Postgres classique, port 5432 (driver pg)
   - "websocket" : même protocole encapsulé dans du WebSocket sécurisé
                   sur le port 443 (driver @neondatabase/serverless).
                   Passe sur les réseaux qui bloquent le port 5432.
                   Ne fonctionne qu'avec une base hébergée chez Neon.
   Par défaut : websocket si l'hôte est chez Neon, tcp sinon.
   DB_TRANSPORT=tcp ou DB_TRANSPORT=websocket force le choix.
------------------------------------------------------------ */
function isNeonDatabase(url) {
    try {
        return new URL(url).hostname.endsWith(".neon.tech");
    } catch {
        return false;
    }
}

function resolveDbTransport() {
    const forced = (process.env.DB_TRANSPORT || "").toLowerCase();
    if (forced === "tcp" || forced === "websocket") return forced;
    return isNeonDatabase(DATABASE_URL) ? "websocket" : "tcp";
}

const DB_TRANSPORT = resolveDbTransport();

function createPool() {
    if (DB_TRANSPORT === "websocket") {
        if (!isNeonDatabase(DATABASE_URL)) {
            console.warn(
                "⚠️  DB_TRANSPORT=websocket ne fonctionne qu'avec une base Neon " +
                "(hôte en .neon.tech). La connexion risque d'échouer."
            );
        }
        try {
            const { Pool: NeonPool, neonConfig } = require("@neondatabase/serverless");
            neonConfig.webSocketConstructor = require("ws");
            // TLS assuré par wss:// (port 443), certificat vérifié.
            return new NeonPool({ connectionString: DATABASE_URL });
        } catch (error) {
            console.error(
                "❌ Transport WebSocket indisponible (" + error.message + "). " +
                "Lance « npm install » (Node 19 ou plus récent requis), ou définis " +
                "DB_TRANSPORT=tcp pour revenir au port 5432."
            );
            process.exit(1);
        }
    }

    const { Pool } = require("pg");
    return new Pool({
        connectionString: DATABASE_URL,
        ssl: resolvePgSsl()
    });
}

const pool = createPool();

pool.on("error", (err) => {
    console.error("⚠️ Erreur inattendue du pool PostgreSQL :", err.message);
});

async function initSchema() {
    await pool.query(`
        CREATE TABLE IF NOT EXISTS users (
            id UUID PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            vault_salt TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        );
    `);

    // 🔒 Colonnes du délai progressif par compte — persistées en base
    // pour rester efficaces quel que soit le nombre d'instances du
    // serveur ou après un redémarrage.
    await pool.query(`
        ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_login_attempts INT NOT NULL DEFAULT 0;
    `);
    await pool.query(`
        ALTER TABLE users ADD COLUMN IF NOT EXISTS next_attempt_at TIMESTAMPTZ;
    `);

    await pool.query(`
        CREATE TABLE IF NOT EXISTS vault_entries (
            id UUID PRIMARY KEY,
            user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            icon TEXT NOT NULL DEFAULT '🔐',
            name TEXT NOT NULL,
            login TEXT NOT NULL,
            password_cipher TEXT NOT NULL,
            iv TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        );
    `);

    // Colonnes ajoutées au fil des versions (migrations idempotentes).
    const migrations = [
        // auth_version : 1 = ancien schéma (mot de passe maître envoyé au
        // serveur), 2 = clé d'authentification dérivée côté navigateur.
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_version INT NOT NULL DEFAULT 1",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS kdf_iterations INT NOT NULL DEFAULT 150000",
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS token_version INT NOT NULL DEFAULT 0",
        "ALTER TABLE vault_entries ADD COLUMN IF NOT EXISTS extra_cipher TEXT",
        "ALTER TABLE vault_entries ADD COLUMN IF NOT EXISTS extra_iv TEXT",
        "ALTER TABLE vault_entries ADD COLUMN IF NOT EXISTS favorite BOOLEAN NOT NULL DEFAULT false",
        "ALTER TABLE vault_entries ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ"
    ];
    for (const statement of migrations) {
        await pool.query(statement);
    }

    await pool.query(`
        CREATE INDEX IF NOT EXISTS idx_vault_entries_user_id
        ON vault_entries(user_id);
    `);
}

/* ============================================================
   🔒 SÉCURITÉ — EN-TÊTES HTTP & CSP AVEC NONCE
============================================================ */

app.use((req, res, next) => {
    res.locals.cspNonce = crypto.randomBytes(16).toString("base64");
    next();
});

app.use((req, res, next) => {
    helmet({
        contentSecurityPolicy: {
            directives: {
                defaultSrc: ["'self'"],
                // Pas de 'unsafe-inline' ni de CDN généraliste : un CDN qui
                // héberge des milliers de bibliothèques permet de contourner
                // la CSP. Three.js est servi depuis /vendor ; seul Turnstile
                // (CAPTCHA) reste externe.
                scriptSrc: [
                    "'self'",
                    `'nonce-${res.locals.cspNonce}'`,
                    "https://challenges.cloudflare.com"
                ],
                // 'unsafe-inline' reste nécessaire pour styleSrc : l'app
                // utilise des attributs style="" inline sur certains
                // éléments. Risque bien moindre que pour les scripts.
                styleSrc: [
                    "'self'",
                    "'unsafe-inline'",
                    "https://fonts.googleapis.com"
                ],
                fontSrc: [
                    "'self'",
                    "https://fonts.gstatic.com",
                    "data:"
                ],
                imgSrc: ["'self'", "data:"],
                connectSrc: ["'self'", "https://challenges.cloudflare.com"],
                frameSrc: ["https://challenges.cloudflare.com"],
                objectSrc: ["'none'"],
                frameAncestors: ["'none'"],
                baseUri: ["'self'"],
                formAction: ["'self'"]
            }
        },
        crossOriginEmbedderPolicy: false,
        crossOriginOpenerPolicy: { policy: "same-origin" },
        crossOriginResourcePolicy: { policy: "same-origin" },
        referrerPolicy: { policy: "strict-origin-when-cross-origin" }
    })(req, res, next);
});

app.use((req, res, next) => {
    res.setHeader(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=(), screen-wake-lock=()"
    );
    res.setHeader("X-Permitted-Cross-Domain-Policies", "none");
    next();
});

/* ============================================================
   🔒 SÉCURITÉ — LIMITATION DE DÉBIT (RATE LIMITING)
============================================================ */

const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 15,
    standardHeaders: true,
    legacyHeaders: false,
    skipSuccessfulRequests: true,
    message: { error: "Trop de tentatives depuis cette adresse. Réessayez plus tard." }
});

const ipAccountLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 8,
    standardHeaders: true,
    legacyHeaders: false,
    skipSuccessfulRequests: true,
    validate: { keyGeneratorIpFallback: false },
    keyGenerator: (req) => {
        const email = String((req.body && req.body.email) || "").trim().toLowerCase().slice(0, 254);
        return `${req.ip}:${email}`;
    },
    message: { error: "Trop de tentatives sur ce compte depuis cette adresse. Réessayez plus tard." }
});

const apiLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 120,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: "Trop de requêtes. Ralentissez un peu." }
});

// Opérations qui revérifient le secret du compte alors qu'une session
// est déjà ouverte (déverrouillage, changement de mot de passe,
// suppression du compte). Placé APRÈS authenticate : la clé est
// l'identifiant du compte, pour qu'un jeton volé ne permette pas de
// deviner le mot de passe maître à volonté.
const sensitiveLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 10,
    standardHeaders: true,
    legacyHeaders: false,
    skipSuccessfulRequests: true,
    validate: { keyGeneratorIpFallback: false },
    keyGenerator: (req) => `user:${req.userId}`,
    message: { error: "Trop de tentatives. Réessayez dans quelques minutes." }
});

/* ============================================================
   MIDDLEWARE & CACHE-CONTROL
============================================================ */

// Le limiteur passe avant le parsing JSON : une rafale de gros corps
// de requête est rejetée sans être analysée.
app.use("/api", apiLimiter);

// 2 Mo : le changement de mot de passe maître renvoie tout le coffre
// rechiffré en une seule requête.
app.use(express.json({ limit: "2mb" }));

// Erreurs du parseur JSON → réponses propres plutôt qu'un 500
app.use((err, req, res, next) => {
    if (err && err.type === "entity.parse.failed") {
        return res.status(400).json({ error: "Corps de requête JSON invalide." });
    }
    if (err && err.type === "entity.too.large") {
        return res.status(413).json({ error: "Requête trop volumineuse." });
    }
    next(err);
});

// index:false pour que express.static ne serve jamais index.html
// directement (sans nonce injecté) — nos routes dédiées s'en chargent.
// "no-cache" = le navigateur revalide à chaque chargement (ETag), ce
// qui évite qu'un ancien app.js discute avec un serveur plus récent.
app.use(express.static(PUBLIC_PATH, {
    index: false,
    setHeaders: (res, filePath) => {
        if (filePath.includes(`${path.sep}vendor${path.sep}`)) {
            res.setHeader("Cache-Control", "public, max-age=31536000, immutable");
        } else {
            res.setHeader("Cache-Control", "no-cache");
        }
    }
}));

app.use("/api", (req, res, next) => {
    res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate, private");
    res.setHeader("Pragma", "no-cache");
    res.setHeader("Expires", "0");
    next();
});

/* ============================================================
   🔒 SÉCURITÉ — VALIDATION DES ENTRÉES
============================================================ */

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const BASE64_REGEX = /^[A-Za-z0-9+/]+={0,2}$/;
// authKey = 32 octets dérivés par PBKDF2, encodés en base64 (44 caractères)
const AUTH_KEY_REGEX = /^[A-Za-z0-9+/]{43}=$/;

const MIN_KDF_ITERATIONS = 150000;
const MAX_KDF_ITERATIONS = 5000000;
const DEFAULT_KDF_ITERATIONS = 600000; // recommandation OWASP pour PBKDF2-SHA256
const MAX_ENTRIES_PER_USER = 2000;

function isValidEmail(email) {
    return typeof email === "string" && EMAIL_REGEX.test(email) && email.length <= 254;
}

function isValidLength(value, min, max) {
    return typeof value === "string" && value.length >= min && value.length <= max;
}

function isValidUuid(value) {
    return typeof value === "string" && UUID_REGEX.test(value);
}

function isBase64(value, min, max) {
    return isValidLength(value, min, max) && BASE64_REGEX.test(value);
}

function isValidAuthKey(value) {
    return typeof value === "string" && AUTH_KEY_REGEX.test(value);
}

/**
 * Valide et normalise le corps d'une entrée du coffre.
 * Retourne { error } ou { value }.
 */
function parseEntryBody(body) {
    const { icon, name, user, passwordCipher, iv, extraCipher, extraIv, favorite } = body || {};

    if (
        typeof name !== "string" || typeof user !== "string" ||
        typeof passwordCipher !== "string" || typeof iv !== "string"
    ) {
        return { error: "Nom de service, identifiant, chiffrement et vecteur d'initialisation requis." };
    }

    const cleanName = name.trim();
    const cleanUser = user.trim();

    if (!cleanName || !cleanUser) {
        return { error: "Le nom du service et l'identifiant ne peuvent pas être vides." };
    }

    if (
        !isValidLength(cleanName, 1, 200) ||
        !isValidLength(cleanUser, 1, 200) ||
        !isBase64(passwordCipher, 1, 10000) ||
        !isBase64(iv, 1, 200)
    ) {
        return { error: "Un ou plusieurs champs sont invalides ou dépassent la longueur autorisée." };
    }

    // Bloc optionnel chiffré côté navigateur (URL, notes, date du mot de passe)
    const hasExtra = extraCipher !== undefined && extraCipher !== null && extraCipher !== "";
    if (hasExtra && (!isBase64(extraCipher, 1, 20000) || !isBase64(extraIv, 1, 200))) {
        return { error: "Données complémentaires chiffrées invalides." };
    }

    return {
        value: {
            icon: typeof icon === "string" && icon.trim() ? Array.from(icon.trim()).slice(0, 4).join("") : "🔐",
            name: cleanName,
            user: cleanUser,
            passwordCipher,
            iv,
            extraCipher: hasExtra ? extraCipher : null,
            extraIv: hasExtra ? extraIv : null,
            favorite: favorite === true
        }
    };
}

const ENTRY_COLUMNS = `id, icon, name, login AS user,
    password_cipher AS "passwordCipher", iv,
    extra_cipher AS "extraCipher", extra_iv AS "extraIv",
    favorite, created_at AS "createdAt",
    COALESCE(updated_at, created_at) AS "updatedAt"`;

// Hash factice utilisé pour égaliser le temps de réponse quand l'email
// n'existe pas — jamais utilisé pour un vrai compte.
const DUMMY_HASH = bcrypt.hashSync("dummy-password-for-timing", 12);

/**
 * Vérifie le secret d'un compte.
 *  - comptes v2 : authKey (clé dérivée côté navigateur)
 *  - comptes v1 (anciens) : mot de passe maître en clair
 */
async function verifyAccountSecret(userRow, { authKey, password }) {
    if (userRow.auth_version >= 2) {
        if (!isValidAuthKey(authKey)) return false;
        return bcrypt.compare(authKey, userRow.password_hash);
    }
    if (!isValidLength(password, 1, 128)) return false;
    return bcrypt.compare(password, userRow.password_hash);
}

/* ============================================================
   AUTHENTIFICATION JWT
============================================================ */

function signToken(userId, tokenVersion) {
    return jwt.sign(
        { sub: userId, ver: tokenVersion || 0 },
        JWT_SECRET,
        { expiresIn: JWT_EXPIRES_IN, algorithm: "HS256" }
    );
}

async function authenticate(req, res, next) {
    const header = req.headers.authorization || "";

    if (!header.startsWith("Bearer ")) {
        return res.status(401).json({ error: "Authentification requise." });
    }

    let decoded;
    try {
        decoded = jwt.verify(header.substring(7), JWT_SECRET, { algorithms: ["HS256"] });
    } catch {
        return res.status(401).json({ error: "Session invalide ou expirée." });
    }

    if (!decoded || !isValidUuid(decoded.sub)) {
        return res.status(401).json({ error: "Session invalide." });
    }

    try {
        const result = await pool.query(
            "SELECT id, token_version FROM users WHERE id = $1",
            [decoded.sub]
        );

        if (result.rows.length === 0) {
            return res.status(401).json({ error: "Ce compte n'existe plus." });
        }

        // Jeton émis avant un changement de mot de passe maître → révoqué
        if ((decoded.ver || 0) !== result.rows[0].token_version) {
            return res.status(401).json({ error: "Session révoquée. Reconnectez-vous." });
        }

        req.userId = decoded.sub;
        next();
    } catch (error) {
        console.error("Erreur authentification :", error);
        return res.status(500).json({ error: "Erreur interne du serveur." });
    }
}

/* ============================================================
   ROUTE DE STATUT API
============================================================ */

app.get("/api", async (req, res) => {
    let dbOk = true;

    try {
        await pool.query("SELECT 1");
    } catch {
        dbOk = false;
    }

    res.status(dbOk ? 200 : 503).json({
        ok: dbOk,
        message: dbOk ? "VaultBridge API opérationnelle." : "Base de données injoignable.",
        version: "2.0.0",
        database: dbOk ? "connected" : "unreachable",
        captchaEnabled: Boolean(TURNSTILE_SECRET_KEY),
        turnstileSiteKey: TURNSTILE_SITE_KEY,
        kdfIterations: DEFAULT_KDF_ITERATIONS
    });
});

/* ============================================================
   INSCRIPTION
   🔒 Le client envoie authKey (dérivée du mot de passe maître), jamais
   le mot de passe lui-même. Le CAPTCHA est vérifié dès que
   TURNSTILE_SECRET_KEY est configurée.
============================================================ */

app.post("/api/register", authLimiter, async (req, res) => {
    try {
        const { name, email, authKey, captchaToken } = req.body || {};

        if (typeof name !== "string" || typeof email !== "string" || typeof authKey !== "string") {
            return res.status(400).json({ error: "Nom, email et mot de passe requis." });
        }

        const normalizedEmail = email.trim().toLowerCase();
        const normalizedName = name.trim();

        if (!isValidEmail(normalizedEmail)) {
            return res.status(400).json({ error: "Adresse email invalide." });
        }

        if (!isValidLength(normalizedName, 1, 100)) {
            return res.status(400).json({ error: "Le nom doit contenir entre 1 et 100 caractères." });
        }

        if (!isValidAuthKey(authKey)) {
            return res.status(400).json({ error: "Clé d'authentification invalide. Rechargez la page et réessayez." });
        }

        if (TURNSTILE_SECRET_KEY) {
            const captchaOk = await verifyCaptcha(captchaToken, req.ip);
            if (!captchaOk) {
                return res.status(400).json({ error: "Vérification anti-robot requise ou invalide." });
            }
        }

        const passwordHash = await bcrypt.hash(authKey, 12);
        const vaultSalt = crypto.randomBytes(16).toString("base64");
        const userId = crypto.randomUUID();

        try {
            await pool.query(
                `INSERT INTO users (id, name, email, password_hash, vault_salt, auth_version, kdf_iterations)
                 VALUES ($1, $2, $3, $4, $5, 2, $6)`,
                [userId, normalizedName, normalizedEmail, passwordHash, vaultSalt, DEFAULT_KDF_ITERATIONS]
            );
        } catch (error) {
            if (error.code === "23505") { // unique_violation
                return res.status(409).json({ error: "Un compte existe déjà avec cette adresse email." });
            }
            throw error;
        }

        return res.status(201).json({
            token: signToken(userId, 0),
            user: { id: userId, name: normalizedName, email: normalizedEmail },
            vaultSalt,
            kdfIterations: DEFAULT_KDF_ITERATIONS
        });
    } catch (error) {
        console.error("Erreur inscription :", error);
        return res.status(500).json({ error: "Erreur interne du serveur." });
    }
});

/* ============================================================
   CONNEXION
   🔒 Protection en couches :
     - authLimiter + ipAccountLimiter (par IP, et par IP+compte)
     - délai progressif PERSISTÉ EN BASE par compte, incrémenté de
       façon atomique (pas de course entre requêtes parallèles)
     - CAPTCHA obligatoire après CAPTCHA_THRESHOLD échecs
     - remise à zéro complète après un succès

   Comptes v1 (créés avant la dérivation côté navigateur) : le client
   envoie d'abord authKey ; le serveur répond 409 { legacyAuth: true } ;
   le client renvoie alors UNE DERNIÈRE FOIS le mot de passe maître avec
   authKey, et le compte est migré en v2. Cette réponse 409 révèle que
   le compte existe, mais l'inscription le révèle déjà (409 « compte
   existant »), donc aucune information nouvelle n'est exposée.
============================================================ */

app.post("/api/login", authLimiter, ipAccountLimiter, async (req, res) => {
    try {
        const { email, authKey, password, captchaToken } = req.body || {};

        const hasAuthKey = typeof authKey === "string" && authKey.length > 0;
        const hasPassword = typeof password === "string" && password.length > 0;

        if (typeof email !== "string" || !email.trim() || (!hasAuthKey && !hasPassword)) {
            return res.status(400).json({ error: "Email et mot de passe requis." });
        }

        const normalizedEmail = email.trim().toLowerCase();
        const captchaActive = Boolean(TURNSTILE_SECRET_KEY);

        const result = await pool.query("SELECT * FROM users WHERE email = $1", [normalizedEmail]);
        const user = result.rows[0] || null;

        // Délai progressif encore actif : on bloque avant même de
        // vérifier le secret.
        if (user && user.next_attempt_at && new Date(user.next_attempt_at) > new Date()) {
            const secondsLeft = Math.max(1, Math.ceil((new Date(user.next_attempt_at) - new Date()) / 1000));
            res.setHeader("Retry-After", String(secondsLeft));
            return res.status(429).json({
                error: `Trop de tentatives. Réessayez dans ${secondsLeft} seconde(s).`,
                retryAfter: secondsLeft,
                captchaRequired: captchaActive && (user.failed_login_attempts || 0) >= CAPTCHA_THRESHOLD
            });
        }

        // Compte v1 contacté par un client récent : demander la migration.
        if (user && user.auth_version < 2 && !hasPassword) {
            return res.status(409).json({
                error: "Mise à niveau de sécurité du compte requise.",
                legacyAuth: true
            });
        }

        // CAPTCHA requis après plusieurs échecs sur ce compte.
        const captchaNeeded = captchaActive && Boolean(user) && (user.failed_login_attempts || 0) >= CAPTCHA_THRESHOLD;

        if (captchaNeeded) {
            const captchaOk = await verifyCaptcha(captchaToken, req.ip);
            if (!captchaOk) {
                return res.status(400).json({
                    error: "Vérification anti-robot requise ou invalide.",
                    captchaRequired: true
                });
            }
        }

        let valid = false;
        if (user) {
            valid = await verifyAccountSecret(user, { authKey, password });
        } else {
            // Temps de réponse égalisé quand l'email n'existe pas.
            await bcrypt.compare("x", DUMMY_HASH);
        }

        if (!user || !valid) {
            let captchaRequiredNext = false;

            if (user) {
                // Incrément ATOMIQUE + calcul du prochain délai en une requête.
                const updated = await pool.query(
                    `UPDATE users
                     SET failed_login_attempts = failed_login_attempts + 1,
                         next_attempt_at = CASE
                             WHEN ($2::int[])[LEAST(failed_login_attempts + 1, $3) + 1] > 0
                             THEN now() + make_interval(secs => ($2::int[])[LEAST(failed_login_attempts + 1, $3) + 1])
                             ELSE NULL
                         END
                     WHERE id = $1
                     RETURNING failed_login_attempts`,
                    [user.id, BACKOFF_SCHEDULE, BACKOFF_SCHEDULE.length - 1]
                );

                const attempts = updated.rows[0] ? updated.rows[0].failed_login_attempts : 0;
                captchaRequiredNext = captchaActive && attempts >= CAPTCHA_THRESHOLD;
            }

            return res.status(401).json({
                error: "Email ou mot de passe incorrect.",
                captchaRequired: captchaRequiredNext
            });
        }

        // Succès. Migration v1 → v2 si le client a fourni authKey :
        // le hash du mot de passe maître est remplacé par celui de la
        // clé dérivée, et le serveur ne reverra plus jamais ce mot de passe.
        let authVersion = user.auth_version;
        if (authVersion < 2 && isValidAuthKey(authKey)) {
            const newHash = await bcrypt.hash(authKey, 12);
            await pool.query(
                "UPDATE users SET password_hash = $1, auth_version = 2 WHERE id = $2 AND auth_version < 2",
                [newHash, user.id]
            );
            authVersion = 2;
        }

        if (user.failed_login_attempts > 0 || user.next_attempt_at) {
            await pool.query(
                "UPDATE users SET failed_login_attempts = 0, next_attempt_at = NULL WHERE id = $1",
                [user.id]
            );
        }

        return res.json({
            token: signToken(user.id, user.token_version),
            user: { id: user.id, name: user.name, email: user.email },
            vaultSalt: user.vault_salt,
            kdfIterations: user.kdf_iterations,
            upgraded: authVersion !== user.auth_version
        });
    } catch (error) {
        console.error("Erreur connexion :", error);
        return res.status(500).json({ error: "Erreur interne du serveur." });
    }
});

/* ============================================================
   VÉRIFICATION DU SECRET (déverrouillage du coffre)
   🔒 Le client ne peut pas savoir seul si le mot de passe saisi sur
   l'écran de verrouillage est le bon (un coffre vide se « déchiffre »
   avec n'importe quelle clé). Le serveur le confirme ici.
============================================================ */

app.post("/api/verify", authenticate, sensitiveLimiter, async (req, res) => {
    try {
        const userRes = await pool.query(
            "SELECT password_hash, auth_version FROM users WHERE id = $1",
            [req.userId]
        );

        if (userRes.rows.length === 0) {
            return res.status(401).json({ error: "Ce compte n'existe plus." });
        }

        const valid = await verifyAccountSecret(userRes.rows[0], req.body || {});
        if (!valid) {
            return res.status(403).json({ error: "Mot de passe maître incorrect." });
        }

        return res.json({ ok: true });
    } catch (error) {
        console.error("Erreur vérification :", error);
        return res.status(500).json({ error: "Erreur interne du serveur." });
    }
});

/* ============================================================
   INFORMATIONS DU COMPTE
============================================================ */

app.get("/api/account", authenticate, async (req, res) => {
    try {
        const result = await pool.query(
            "SELECT id, name, email, created_at, kdf_iterations FROM users WHERE id = $1",
            [req.userId]
        );

        const user = result.rows[0];

        if (!user) {
            return res.status(404).json({ error: "Compte introuvable." });
        }

        return res.json({
            id: user.id,
            name: user.name,
            email: user.email,
            createdAt: user.created_at,
            kdfIterations: user.kdf_iterations
        });
    } catch (error) {
        console.error("Erreur lecture compte :", error);
        return res.status(500).json({ error: "Erreur interne du serveur." });
    }
});

/* ============================================================
   CHANGEMENT DU MOT DE PASSE MAÎTRE
   🔒 Le navigateur rechiffre TOUT le coffre avec la nouvelle clé et
   envoie l'ensemble ; le serveur applique tout dans une transaction :
   soit tout change, soit rien. La liste d'entrées reçue doit
   correspondre exactement au coffre actuel, sinon on refuse (une entrée
   oubliée deviendrait illisible). Tous les jetons existants sont
   révoqués (token_version + 1).
============================================================ */

app.post("/api/account/password", authenticate, sensitiveLimiter, async (req, res) => {
    const { authKey, password, newAuthKey, newVaultSalt, kdfIterations, entries } = req.body || {};

    if (!isValidAuthKey(newAuthKey)) {
        return res.status(400).json({ error: "Nouvelle clé d'authentification invalide." });
    }

    if (!isBase64(newVaultSalt, 24, 88)) {
        return res.status(400).json({ error: "Nouveau sel de coffre invalide." });
    }

    if (!Number.isInteger(kdfIterations) || kdfIterations < MIN_KDF_ITERATIONS || kdfIterations > MAX_KDF_ITERATIONS) {
        return res.status(400).json({ error: "Paramètre de dérivation de clé invalide." });
    }

    if (!Array.isArray(entries) || entries.length > MAX_ENTRIES_PER_USER) {
        return res.status(400).json({ error: "Liste d'entrées rechiffrées invalide." });
    }

    const seen = new Set();
    for (const entry of entries) {
        const hasExtra = entry && entry.extraCipher !== undefined && entry.extraCipher !== null && entry.extraCipher !== "";
        if (
            !entry || !isValidUuid(entry.id) || seen.has(entry.id) ||
            !isBase64(entry.passwordCipher, 1, 10000) || !isBase64(entry.iv, 1, 200) ||
            (hasExtra && (!isBase64(entry.extraCipher, 1, 20000) || !isBase64(entry.extraIv, 1, 200)))
        ) {
            return res.status(400).json({ error: "Une entrée rechiffrée est invalide." });
        }
        seen.add(entry.id);
    }

    const client = await pool.connect();
    try {
        await client.query("BEGIN");

        const userRes = await client.query(
            "SELECT id, password_hash, auth_version, token_version FROM users WHERE id = $1 FOR UPDATE",
            [req.userId]
        );

        if (userRes.rows.length === 0) {
            await client.query("ROLLBACK");
            return res.status(401).json({ error: "Ce compte n'existe plus." });
        }

        const user = userRes.rows[0];
        const valid = await verifyAccountSecret(user, { authKey, password });
        if (!valid) {
            await client.query("ROLLBACK");
            return res.status(403).json({ error: "Mot de passe maître actuel incorrect." });
        }

        const current = await client.query(
            "SELECT id FROM vault_entries WHERE user_id = $1 FOR UPDATE",
            [req.userId]
        );

        const sameSet =
            current.rows.length === entries.length &&
            current.rows.every(row => seen.has(row.id));

        if (!sameSet) {
            await client.query("ROLLBACK");
            return res.status(409).json({
                error: "Le coffre a changé entre-temps. Rechargez-le puis réessayez."
            });
        }

        for (const entry of entries) {
            const hasExtra = entry.extraCipher !== undefined && entry.extraCipher !== null && entry.extraCipher !== "";
            await client.query(
                `UPDATE vault_entries
                 SET password_cipher = $1, iv = $2, extra_cipher = $3, extra_iv = $4
                 WHERE id = $5 AND user_id = $6`,
                [
                    entry.passwordCipher,
                    entry.iv,
                    hasExtra ? entry.extraCipher : null,
                    hasExtra ? entry.extraIv : null,
                    entry.id,
                    req.userId
                ]
            );
        }

        const newHash = await bcrypt.hash(newAuthKey, 12);
        const updated = await client.query(
            `UPDATE users
             SET password_hash = $1, vault_salt = $2, kdf_iterations = $3,
                 auth_version = 2, token_version = token_version + 1,
                 failed_login_attempts = 0, next_attempt_at = NULL
             WHERE id = $4
             RETURNING token_version`,
            [newHash, newVaultSalt, kdfIterations, req.userId]
        );

        await client.query("COMMIT");

        return res.json({
            ok: true,
            token: signToken(req.userId, updated.rows[0].token_version),
            vaultSalt: newVaultSalt,
            kdfIterations
        });
    } catch (error) {
        try { await client.query("ROLLBACK"); } catch { /* connexion déjà perdue */ }
        console.error("Erreur changement de mot de passe :", error);
        return res.status(500).json({ error: "Erreur interne du serveur. Rien n'a été modifié." });
    } finally {
        client.release();
    }
});

/* ============================================================
   SUPPRESSION DU COMPTE
   🔒 Secret du compte obligatoire ET vérifié systématiquement.
============================================================ */

app.delete("/api/account", authenticate, sensitiveLimiter, async (req, res) => {
    try {
        const userRes = await pool.query(
            "SELECT password_hash, auth_version FROM users WHERE id = $1",
            [req.userId]
        );

        if (userRes.rows.length === 0) {
            return res.status(404).json({ error: "Compte introuvable." });
        }

        const valid = await verifyAccountSecret(userRes.rows[0], req.body || {});
        if (!valid) {
            return res.status(403).json({ error: "Mot de passe incorrect." });
        }

        await pool.query("DELETE FROM users WHERE id = $1", [req.userId]);

        return res.json({ ok: true, message: "Compte supprimé définitivement." });
    } catch (error) {
        console.error("Erreur suppression compte :", error);
        return res.status(500).json({ error: "Erreur interne du serveur." });
    }
});

/* ============================================================
   COFFRE — LECTURE
============================================================ */

app.get("/api/vault", authenticate, async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT ${ENTRY_COLUMNS}
             FROM vault_entries
             WHERE user_id = $1
             ORDER BY created_at ASC`,
            [req.userId]
        );

        return res.json(result.rows);
    } catch (error) {
        console.error("Erreur lecture coffre :", error);
        return res.status(500).json({ error: "Erreur interne du serveur." });
    }
});

/* ============================================================
   COFFRE — AJOUT
============================================================ */

app.post("/api/vault", authenticate, async (req, res) => {
    try {
        const parsed = parseEntryBody(req.body);
        if (parsed.error) {
            return res.status(400).json({ error: parsed.error });
        }

        const countRes = await pool.query(
            "SELECT count(*)::int AS total FROM vault_entries WHERE user_id = $1",
            [req.userId]
        );
        if (countRes.rows[0].total >= MAX_ENTRIES_PER_USER) {
            return res.status(409).json({ error: `Limite de ${MAX_ENTRIES_PER_USER} accès atteinte.` });
        }

        const e = parsed.value;
        const result = await pool.query(
            `INSERT INTO vault_entries
                (id, user_id, icon, name, login, password_cipher, iv, extra_cipher, extra_iv, favorite, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())
             RETURNING ${ENTRY_COLUMNS}`,
            [crypto.randomUUID(), req.userId, e.icon, e.name, e.user, e.passwordCipher, e.iv, e.extraCipher, e.extraIv, e.favorite]
        );

        return res.status(201).json(result.rows[0]);
    } catch (error) {
        console.error("Erreur ajout entrée :", error);
        return res.status(500).json({ error: "Erreur interne du serveur." });
    }
});

/* ============================================================
   COFFRE — MODIFICATION
============================================================ */

app.put("/api/vault/:id", authenticate, async (req, res) => {
    try {
        const { id } = req.params;

        if (!isValidUuid(id)) {
            return res.status(400).json({ error: "Identifiant d'accès invalide." });
        }

        const parsed = parseEntryBody(req.body);
        if (parsed.error) {
            return res.status(400).json({ error: parsed.error });
        }

        const e = parsed.value;
        const result = await pool.query(
            `UPDATE vault_entries
             SET icon = $1, name = $2, login = $3, password_cipher = $4, iv = $5,
                 extra_cipher = $6, extra_iv = $7, favorite = $8, updated_at = now()
             WHERE id = $9 AND user_id = $10
             RETURNING ${ENTRY_COLUMNS}`,
            [e.icon, e.name, e.user, e.passwordCipher, e.iv, e.extraCipher, e.extraIv, e.favorite, id, req.userId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: "Entrée introuvable ou vous n'avez pas l'autorisation de la modifier." });
        }

        return res.json(result.rows[0]);
    } catch (error) {
        console.error("Erreur modification entrée :", error);
        return res.status(500).json({ error: "Erreur interne du serveur." });
    }
});

/* ============================================================
   COFFRE — FAVORI (sans toucher aux données chiffrées)
============================================================ */

app.patch("/api/vault/:id/favorite", authenticate, async (req, res) => {
    try {
        const { id } = req.params;
        const { favorite } = req.body || {};

        if (!isValidUuid(id)) {
            return res.status(400).json({ error: "Identifiant d'accès invalide." });
        }

        if (typeof favorite !== "boolean") {
            return res.status(400).json({ error: "Valeur de favori invalide." });
        }

        const result = await pool.query(
            "UPDATE vault_entries SET favorite = $1 WHERE id = $2 AND user_id = $3 RETURNING id, favorite",
            [favorite, id, req.userId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: "Entrée introuvable." });
        }

        return res.json(result.rows[0]);
    } catch (error) {
        console.error("Erreur favori :", error);
        return res.status(500).json({ error: "Erreur interne du serveur." });
    }
});

/* ============================================================
   COFFRE — SUPPRESSION
============================================================ */

app.delete("/api/vault/:id", authenticate, async (req, res) => {
    try {
        const { id } = req.params;

        if (!isValidUuid(id)) {
            return res.status(400).json({ error: "Identifiant d'accès invalide." });
        }

        const result = await pool.query(
            "DELETE FROM vault_entries WHERE id = $1 AND user_id = $2 RETURNING id",
            [id, req.userId]
        );

        if (result.rows.length === 0) {
            return res.status(404).json({ error: "Entrée introuvable." });
        }

        return res.json({ ok: true });
    } catch (error) {
        console.error("Erreur suppression entrée :", error);
        return res.status(500).json({ error: "Erreur interne du serveur." });
    }
});

/* ============================================================
   ROUTES SPA — servent index.html avec le nonce CSP injecté
============================================================ */

app.get(["/", "/index.html"], (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    sendIndexHtml(req, res);
});

app.use((req, res, next) => {
    if (req.path === "/api" || req.path.startsWith("/api/")) {
        return res.status(404).json({ error: "Route API introuvable." });
    }

    if (req.method !== "GET") {
        return next();
    }

    // Un fichier statique manquant (ex : /ancien.js) doit donner un vrai
    // 404, pas la page HTML de l'application.
    if (path.extname(req.path)) {
        return res.status(404).type("text/plain").send("Fichier introuvable.");
    }

    res.setHeader("Cache-Control", "no-store");
    sendIndexHtml(req, res);
});

/* ============================================================
   GESTION CENTRALE DES ERREURS
============================================================ */

app.use((err, req, res, next) => {
    console.error("Erreur serveur non gérée :", err);

    if (res.headersSent) {
        return next(err);
    }

    return res.status(500).json({ error: "Erreur interne du serveur." });
});

/* ============================================================
   DÉMARRAGE DU SERVEUR
============================================================ */

if (require.main === module) {
    initSchema()
        .then(() => {
            const server = app.listen(PORT, () => {
                console.log("");
                console.log("======================================");
                console.log("       VAULTBRIDGE SECURE SERVER      ");
                console.log("======================================");
                console.log(`Serveur   : http://localhost:${PORT}`);
                console.log(`API       : http://localhost:${PORT}/api`);
                console.log(`Base SQL  : PostgreSQL (schéma initialisé, ${DB_TRANSPORT === "websocket" ? "WebSocket port 443" : "TCP port 5432"})`);
                console.log(`CAPTCHA   : ${TURNSTILE_SECRET_KEY ? "Activé" : "Désactivé (délai progressif seul)"}`);
                console.log("======================================");
                console.log("");
            });

            // Arrêt propre : on termine les requêtes en cours puis on
            // ferme le pool Postgres (déploiements, Ctrl+C).
            const shutdown = (signal) => {
                console.log(`${signal} reçu — arrêt du serveur…`);
                server.close(() => {
                    pool.end().finally(() => process.exit(0));
                });
                setTimeout(() => process.exit(1), 10000).unref();
            };
            process.on("SIGTERM", () => shutdown("SIGTERM"));
            process.on("SIGINT", () => shutdown("SIGINT"));
        })
        .catch(error => {
            console.error("❌ Impossible d'initialiser la base de données :", error);
            const codes = [error.code, ...((error.errors || []).map(e => e.code))];
            const nested = error[Object.getOwnPropertySymbols(error).find(sym => String(sym) === "Symbol(kError)")];
            if (nested && nested.code) codes.push(nested.code);
            if (codes.includes("ETIMEDOUT")) {
                console.error(
                    "ℹ️  L'hôte de la base ne répond pas à temps. Vérifie ta connexion Internet, " +
                    "essaie un autre réseau, ou augmente NET_ATTEMPT_TIMEOUT_MS (ex : 15000) " +
                    "si ta liaison est lente."
                );
            }
            process.exit(1);
        });
}

module.exports = { app, pool, initSchema };
