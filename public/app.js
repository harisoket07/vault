/**
 * VaultBridge — app.js
 * ------------------------------------------------------------
 * Application cliente de VaultBridge.
 *
 * Modèle de sécurité :
 * - Le mot de passe maître ne quitte jamais le navigateur. On en dérive
 *   (PBKDF2-SHA256) deux secrets indépendants :
 *     · authKey  → envoyée au serveur pour prouver l'identité ;
 *     · vaultKey → clé AES-256-GCM non extractible, gardée en mémoire.
 * - Mot de passe, URL, notes et clé 2FA de chaque accès sont chiffrés ici.
 * - Les codes de validation 2FA (TOTP) sont calculés dans le navigateur.
 * - Rien n'est écrit dans localStorage, sessionStorage ou les cookies.
 * - Presse-papier nettoyé après 30 s, verrouillage après 15 min
 *   d'inactivité, effacement du DOM au verrouillage / à la déconnexion.
 */

(function () {
    "use strict";

    /* =========================================================
       ÉTAT (EN MÉMOIRE UNIQUEMENT)
    ========================================================= */
    const API_BASE = "";
    const AUTH_KDF_ITERATIONS = 600000;
    const AUTH_SALT_PREFIX = "vaultbridge-auth-v2|";
    const LEGACY_VAULT_ITERATIONS = 150000;
    const INACTIVITY_TIMEOUT_MS = 15 * 60 * 1000;
    const CLIPBOARD_CLEAR_MS = 30 * 1000;

    let authToken = null;
    let currentUser = null;
    let vaultSalt = null;
    let vaultIterations = LEGACY_VAULT_ITERATIONS;
    let vaultKey = null;          // CryptoKey (extractable: false)
    let vaultData = [];           // entrées déchiffrées, en mémoire
    let selectedVaultId = null;
    let activeFilter = "all";     // all | favorites | strong | weak | reused
    let sortMode = "name";        // name | recent | oldest
    let editingEntryId = null;
    let isLocked = false;

    let captchaEnabledOnServer = false;
    let serverKdfIterations = 600000;
    let turnstileSiteKey = "0x4AAAAAAEvLrQJ9GrveT-pT";
    let loginCaptchaRequired = false;
    let loginWidgetId = null;
    let registerWidgetId = null;

    let lockDeadline = 0;
    let inactivityInterval = null;
    let clipboardClearTimeout = null;

    const $ = (id) => document.getElementById(id);

    /* =========================================================
       CLIENT API
    ========================================================= */
    async function apiFetch(path, options = {}) {
        const headers = {
            "Content-Type": "application/json",
            ...(options.headers || {})
        };

        const hadSession = Boolean(authToken);
        if (authToken) {
            headers.Authorization = "Bearer " + authToken;
        }

        let response;
        try {
            response = await fetch(API_BASE + path, { ...options, headers });
        } catch {
            const err = new Error("Serveur injoignable. Vérifiez votre connexion.");
            err.status = 0;
            throw err;
        }

        let body = null;
        try {
            body = await response.json();
        } catch {
            body = null;
        }

        if (!response.ok) {
            const err = new Error(
                (body && body.error) || "Une erreur est survenue lors de la communication avec le serveur."
            );
            err.status = response.status;
            err.data = body;

            // Jeton expiré ou révoqué pendant la session : retour propre
            // à l'écran de connexion plutôt qu'une série d'erreurs.
            if (response.status === 401 && hadSession) {
                handleSessionExpired(err.message);
            }

            throw err;
        }

        return body;
    }

    function handleSessionExpired(reason) {
        if (!authToken) return;
        logout({ silent: true });
        authMessage.textContent = (reason || "Session expirée.") + " Reconnectez-vous.";
    }

    /* =========================================================
       UTILITAIRES
    ========================================================= */
    function escapeHtml(value) {
        if (value === null || value === undefined) return "";
        return String(value)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#039;");
    }

    function formatDate(value) {
        const date = new Date(value);
        if (!value || Number.isNaN(date.getTime())) return "—";
        return date.toLocaleDateString("fr-FR", { day: "numeric", month: "long", year: "numeric" });
    }

    function formatRelative(value) {
        const date = new Date(value);
        if (!value || Number.isNaN(date.getTime())) return "—";
        const days = Math.floor((Date.now() - date.getTime()) / 86400000);
        if (days <= 0) return "aujourd'hui";
        if (days === 1) return "hier";
        if (days < 30) return `il y a ${days} jours`;
        if (days < 365) return `il y a ${Math.floor(days / 30)} mois`;
        const years = Math.floor(days / 365);
        return `il y a ${years} an${years > 1 ? "s" : ""}`;
    }

    /** Retourne une URL http(s) sûre, ou null si la valeur n'en est pas une. */
    function normalizeUrl(raw) {
        const value = String(raw || "").trim();
        if (!value) return null;
        const candidate = /^[a-z][a-z0-9+.-]*:/i.test(value) ? value : "https://" + value;
        try {
            const url = new URL(candidate);
            if (url.protocol !== "http:" && url.protocol !== "https:") return null;
            if (!url.hostname.includes(".") && url.hostname !== "localhost") return null;
            return url.href;
        } catch {
            return null;
        }
    }

    /* =========================================================
       NOTIFICATIONS (TOAST)
    ========================================================= */
    let toastTimer = null;
    function showToast(message, type = "success") {
        const toast = $("toast");
        if (!toast) return;

        const icon = type === "error" ? "✕" : type === "warning" ? "⚠️" : "✓";

        toast.innerHTML = `<span aria-hidden="true">${icon}</span><span>${escapeHtml(message)}</span>`;
        toast.className = "";
        if (type === "error") toast.classList.add("error");
        if (type === "warning") toast.classList.add("warning");
        toast.classList.add("show");

        clearTimeout(toastTimer);
        toastTimer = setTimeout(() => toast.classList.remove("show"), type === "error" ? 4800 : 3200);
    }

    /* =========================================================
       FENÊTRES MODALES
    ========================================================= */
    const modalReturnFocus = new Map();

    function openModal(id, focusSelector) {
        const modal = $(id);
        if (!modal) return;
        modalReturnFocus.set(id, document.activeElement);
        modal.classList.add("active");
        modal.setAttribute("aria-hidden", "false");

        const target =
            (focusSelector && modal.querySelector(focusSelector)) ||
            modal.querySelector("input:not([type=hidden]):not([type=checkbox]):not([type=range]), textarea, select") ||
            modal.querySelector("button");
        // Laisse la transition d'ouverture démarrer avant de déplacer le focus
        if (target) setTimeout(() => target.focus(), 60);
    }

    function closeModal(id) {
        const modal = $(id);
        if (!modal || !modal.classList.contains("active")) return;
        modal.classList.remove("active");
        modal.setAttribute("aria-hidden", "true");

        // Ne laisse aucun secret dans un champ de formulaire masqué
        modal.querySelectorAll('input[type="password"], input[data-secret]').forEach(input => {
            input.value = "";
            input.type = "password";
        });
        modal.querySelectorAll(".toggle-password-btn").forEach(resetToggleButton);
        modal.querySelectorAll("[data-clear-on-close]").forEach(input => { input.value = ""; });

        const previous = modalReturnFocus.get(id);
        modalReturnFocus.delete(id);
        if (previous && document.contains(previous) && typeof previous.focus === "function") {
            previous.focus();
        }
    }

    // Boutons « Annuler / Fermer / ✕ »
    document.querySelectorAll("[data-close-modal]").forEach(button => {
        button.addEventListener("click", () => {
            const overlay = button.closest(".modal-overlay");
            if (overlay) closeModal(overlay.id);
        });
    });

    // Clic sur le fond assombri (sauf écran de verrouillage)
    document.querySelectorAll(".modal-overlay").forEach(overlay => {
        overlay.addEventListener("mousedown", event => {
            if (event.target === overlay && overlay.id !== "lock-modal") {
                closeModal(overlay.id);
            }
        });
    });

    /* Boîte de confirmation (remplace window.confirm) */
    let confirmResolver = null;

    function confirmDialog({ title, message, confirmLabel = "Confirmer" }) {
        $("confirm-title").textContent = title;
        $("confirm-message").textContent = message;
        $("confirm-ok").textContent = confirmLabel;
        openModal("confirm-modal", "#confirm-cancel");
        return new Promise(resolve => {
            confirmResolver = resolve;
        });
    }

    function settleConfirm(result) {
        closeModal("confirm-modal");
        if (confirmResolver) {
            confirmResolver(result);
            confirmResolver = null;
        }
    }

    $("confirm-ok").addEventListener("click", () => settleConfirm(true));
    $("confirm-cancel").addEventListener("click", () => settleConfirm(false));
    $("confirm-modal").addEventListener("mousedown", event => {
        if (event.target === $("confirm-modal")) settleConfirm(false);
    });

    /* =========================================================
       VERROUILLAGE AUTOMATIQUE (INACTIVITÉ)
       Basé sur une échéance horodatée : reste exact même si le
       navigateur ralentit les minuteries d'un onglet en arrière-plan.
    ========================================================= */
    function resetInactivityTimer() {
        if (!authToken || isLocked) return;
        lockDeadline = Date.now() + INACTIVITY_TIMEOUT_MS;
    }

    function updateInactivityDisplay() {
        const el = $("inactivity-timer");
        if (!el) return;
        const remaining = Math.max(0, Math.ceil((lockDeadline - Date.now()) / 1000));
        const mins = Math.floor(remaining / 60);
        const secs = remaining % 60;
        el.textContent = `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
    }

    function checkInactivity() {
        if (!authToken || isLocked) return;
        if (Date.now() >= lockDeadline) {
            lockVault("Coffre verrouillé après 15 minutes d'inactivité");
        } else {
            updateInactivityDisplay();
        }
    }

    function startInactivityMonitor() {
        stopInactivityMonitor();
        lockDeadline = Date.now() + INACTIVITY_TIMEOUT_MS;
        updateInactivityDisplay();
        inactivityInterval = setInterval(checkInactivity, 1000);
    }

    function stopInactivityMonitor() {
        if (inactivityInterval) {
            clearInterval(inactivityInterval);
            inactivityInterval = null;
        }
    }

    // Écouteurs posés UNE seule fois (et non à chaque déverrouillage)
    ["mousemove", "mousedown", "keydown", "touchstart", "scroll"].forEach(eventName => {
        window.addEventListener(eventName, resetInactivityTimer, { passive: true, capture: true });
    });
    document.addEventListener("visibilitychange", () => {
        if (!document.hidden) checkInactivity();
    });

    function lockVault(reason) {
        if (!authToken || isLocked) return;
        isLocked = true;
        stopInactivityMonitor();

        // Purge de la clé et des données déchiffrées
        vaultKey = null;
        vaultData = [];
        selectedVaultId = null;
        editingEntryId = null;

        if (confirmResolver) settleConfirm(false);
        document.querySelectorAll(".modal-overlay.active").forEach(m => closeModal(m.id));
        wipeSensitiveDOM();

        // L'application derrière l'écran de verrouillage n'est plus
        // atteignable au clavier.
        appContainer.inert = true;

        $("lock-message").textContent = "";
        $("lock-user").textContent = currentUser ? currentUser.email : "";
        openModal("lock-modal", "#lock-password");
        showToast(reason || "Coffre verrouillé", "warning");
    }

    /* =========================================================
       PRESSE-PAPIER AVEC NETTOYAGE AUTOMATIQUE
    ========================================================= */
    function writeClipboard(value) {
        if (navigator.clipboard && navigator.clipboard.writeText) {
            return navigator.clipboard.writeText(value);
        }
        const ta = document.createElement("textarea");
        ta.value = value;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand("copy");
        document.body.removeChild(ta);
        return ok ? Promise.resolve() : Promise.reject(new Error("execCommand failed"));
    }

    function clearClipboardNow(announce) {
        if (clipboardClearTimeout) {
            clearTimeout(clipboardClearTimeout);
            clipboardClearTimeout = null;
        }
        return writeClipboard("")
            .then(() => {
                if (announce) showToast("Presse-papier nettoyé automatiquement", "warning");
            })
            .catch(() => { /* onglet sans focus : le navigateur refuse l'écriture */ });
    }

    function copyToClipboardSecure(text, successMsg = "Copié dans le presse-papier", sensitive = true) {
        if (!text) return;

        writeClipboard(text)
            .then(() => {
                showToast(successMsg);
                if (clipboardClearTimeout) clearTimeout(clipboardClearTimeout);
                clipboardClearTimeout = null;
                if (sensitive) {
                    clipboardClearTimeout = setTimeout(() => clearClipboardNow(true), CLIPBOARD_CLEAR_MS);
                }
            })
            .catch(() => showToast("Échec de la copie", "error"));
    }

    /* =========================================================
       EFFACEMENT DU DOM
    ========================================================= */
    const EMPTY_DETAIL_HTML = `
        <div class="empty-state-view">
            <div class="empty-state-icon" aria-hidden="true">◈</div>
            <h3>Aucun accès sélectionné</h3>
            <p>Choisissez un compte dans la liste pour afficher ses identifiants.</p>
        </div>
    `;

    function wipeSensitiveDOM() {
        stopTotpTicker();
        const vaultItems = $("vault-items");
        if (vaultItems) vaultItems.innerHTML = "";

        const vaultDetail = $("vault-detail");
        if (vaultDetail) vaultDetail.innerHTML = EMPTY_DETAIL_HTML;

        ["dashboard-weak-list", "dashboard-reused-list", "home-recent-list"].forEach(id => {
            const el = $(id);
            if (el) el.innerHTML = "";
        });

        const search = $("search");
        if (search) search.value = "";
        const searchClear = $("search-clear");
        if (searchClear) searchClear.classList.remove("visible");

        const genOutput = $("gen-output-text");
        if (genOutput) genOutput.textContent = "••••••••••••••••••••";

        ["add-form", "password-form", "unlock-form"].forEach(id => {
            const form = $(id);
            if (form) form.reset();
        });

        document.querySelectorAll('input[type="password"], input[data-secret]').forEach(input => {
            input.value = "";
            input.type = "password";
        });
        document.querySelectorAll(".toggle-password-btn").forEach(resetToggleButton);
    }

    /* =========================================================
       CHIFFREMENT CÔTÉ NAVIGATEUR (Web Crypto)
    ========================================================= */
    function bufToB64(buf) {
        const bytes = new Uint8Array(buf);
        let binary = "";
        for (let i = 0; i < bytes.byteLength; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary);
    }

    function b64ToBuf(b64) {
        const binary = atob(b64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
    }

    function importPasswordKey(password, usages) {
        return crypto.subtle.importKey(
            "raw",
            new TextEncoder().encode(password),
            "PBKDF2",
            false,
            usages
        );
    }

    /**
     * Clé d'authentification envoyée au serveur à la place du mot de
     * passe maître. Sel = email : chaque compte a sa propre dérivation,
     * et le sel est connu avant même que le compte existe.
     */
    async function deriveAuthKey(password, email) {
        const baseKey = await importPasswordKey(password, ["deriveBits"]);
        const bits = await crypto.subtle.deriveBits(
            {
                name: "PBKDF2",
                salt: new TextEncoder().encode(AUTH_SALT_PREFIX + String(email).trim().toLowerCase()),
                iterations: AUTH_KDF_ITERATIONS,
                hash: "SHA-256"
            },
            baseKey,
            256
        );
        return bufToB64(bits);
    }

    /** Clé AES-256-GCM du coffre — ne quitte jamais la mémoire du navigateur. */
    async function deriveVaultKey(password, saltB64, iterations) {
        const baseKey = await importPasswordKey(password, ["deriveKey"]);
        return crypto.subtle.deriveKey(
            {
                name: "PBKDF2",
                salt: b64ToBuf(saltB64),
                iterations: iterations || LEGACY_VAULT_ITERATIONS,
                hash: "SHA-256"
            },
            baseKey,
            { name: "AES-GCM", length: 256 },
            false,
            ["encrypt", "decrypt"]
        );
    }

    async function encryptString(plaintext, key) {
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const cipherBuf = await crypto.subtle.encrypt(
            { name: "AES-GCM", iv },
            key,
            new TextEncoder().encode(plaintext)
        );
        return { cipher: bufToB64(cipherBuf), iv: bufToB64(iv.buffer) };
    }

    async function decryptString(cipherB64, ivB64, key) {
        const plainBuf = await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: b64ToBuf(ivB64) },
            key,
            b64ToBuf(cipherB64)
        );
        return new TextDecoder().decode(plainBuf);
    }

    /** Chiffre le mot de passe + le bloc complémentaire (URL, notes, date). */
    async function encryptEntrySecrets(entry, key) {
        const pwd = await encryptString(entry.password, key);
        const payload = { passwordCipher: pwd.cipher, iv: pwd.iv };

        const extra = {};
        if (entry.url) extra.url = entry.url;
        if (entry.notes) extra.notes = entry.notes;
        if (entry.pwdAt) extra.pwdAt = entry.pwdAt;
        if (entry.totp) extra.totp = entry.totp;

        if (Object.keys(extra).length > 0) {
            const enc = await encryptString(JSON.stringify(extra), key);
            payload.extraCipher = enc.cipher;
            payload.extraIv = enc.iv;
        }

        return payload;
    }

    /* =========================================================
       CODES DE VALIDATION EN DEUX ÉTAPES (TOTP — RFC 6238)
       La clé 2FA est chiffrée dans le coffre comme le mot de passe ;
       le code est calculé ici (HMAC via Web Crypto), jamais côté serveur.
    ========================================================= */
    const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const TOTP_ALGORITHMS = { SHA1: "SHA-1", SHA256: "SHA-256", SHA512: "SHA-512" };

    function base32Decode(input) {
        const clean = String(input || "").replace(/[\s-]/g, "").replace(/=+$/, "").toUpperCase();
        if (!clean) return null;

        const bytes = [];
        let buffer = 0;
        let bits = 0;
        for (const char of clean) {
            const value = BASE32_ALPHABET.indexOf(char);
            if (value === -1) return null;
            buffer = (buffer << 5) | value;
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                bytes.push((buffer >>> bits) & 0xff);
            }
        }
        return bytes.length > 0 ? new Uint8Array(bytes) : null;
    }

    /** Valide une configuration TOTP ; retourne un objet propre ou null. */
    function sanitizeTotp(config) {
        if (!config || typeof config !== "object") return null;

        const secret = String(config.secret || "").replace(/[\s-]/g, "").replace(/=+$/, "").toUpperCase();
        const decoded = base32Decode(secret);
        if (!decoded || decoded.length < 8) return null;

        const digits = Number(config.digits) || 6;
        const period = Number(config.period) || 30;
        const algorithm = String(config.algorithm || "SHA1").toUpperCase().replace("-", "");

        if (!Number.isInteger(digits) || digits < 6 || digits > 8) return null;
        if (!Number.isInteger(period) || period < 15 || period > 120) return null;
        if (!TOTP_ALGORITHMS[algorithm]) return null;

        return { secret, digits, period, algorithm };
    }

    /** Accepte une clé base32 seule ou un lien otpauth://totp/... */
    function parseTotpInput(raw) {
        const value = String(raw || "").trim();
        if (!value) return null;

        if (/^otpauth:\/\//i.test(value)) {
            try {
                const url = new URL(value);
                if (url.hostname.toLowerCase() !== "totp") return null;
                return sanitizeTotp({
                    secret: url.searchParams.get("secret"),
                    digits: url.searchParams.get("digits") || 6,
                    period: url.searchParams.get("period") || 30,
                    algorithm: url.searchParams.get("algorithm") || "SHA1"
                });
            } catch {
                return null;
            }
        }

        return sanitizeTotp({ secret: value });
    }

    function totpToInputValue(totp) {
        if (!totp) return "";
        if (totp.digits === 6 && totp.period === 30 && totp.algorithm === "SHA1") return totp.secret;
        return `otpauth://totp/VaultBridge?secret=${totp.secret}&digits=${totp.digits}&period=${totp.period}&algorithm=${totp.algorithm}`;
    }

    async function generateTotpCode(totp, counter) {
        const message = new Uint8Array(8);
        let rest = counter;
        for (let i = 7; i >= 0; i--) {
            message[i] = rest % 256;
            rest = Math.floor(rest / 256);
        }

        const key = await crypto.subtle.importKey(
            "raw",
            base32Decode(totp.secret),
            { name: "HMAC", hash: TOTP_ALGORITHMS[totp.algorithm] },
            false,
            ["sign"]
        );
        const hmac = new Uint8Array(await crypto.subtle.sign("HMAC", key, message));

        // Troncature dynamique (RFC 4226)
        const offset = hmac[hmac.length - 1] & 0x0f;
        const binary =
            ((hmac[offset] & 0x7f) * 0x1000000) +
            (hmac[offset + 1] << 16) +
            (hmac[offset + 2] << 8) +
            hmac[offset + 3];

        return String(binary % 10 ** totp.digits).padStart(totp.digits, "0");
    }

    let totpTicker = null;
    let totpCurrentCode = "";

    function stopTotpTicker() {
        if (totpTicker) {
            clearInterval(totpTicker);
            totpTicker = null;
        }
        totpCurrentCode = "";
    }

    /** Affiche le code courant de l'entrée et le renouvelle à chaque période. */
    function startTotpTicker(entry) {
        stopTotpTicker();
        if (!entry.totp) return;

        const totp = entry.totp;
        let shownCounter = -1;

        const tick = async () => {
            const codeEl = $("totp-code");
            if (!codeEl || isLocked || selectedVaultId !== entry.id) {
                stopTotpTicker();
                return;
            }

            const seconds = Date.now() / 1000;
            const counter = Math.floor(seconds / totp.period);
            const remaining = Math.ceil(totp.period - (seconds % totp.period));

            setText("totp-timer", `${remaining} s`);
            const bar = $("totp-progress-bar");
            if (bar) {
                bar.style.width = `${(remaining / totp.period) * 100}%`;
                bar.classList.toggle("ending", remaining <= 5);
            }

            if (counter !== shownCounter) {
                shownCounter = counter;
                try {
                    const code = await generateTotpCode(totp, counter);
                    if (!document.contains(codeEl)) return;
                    totpCurrentCode = code;
                    const half = Math.ceil(code.length / 2);
                    codeEl.textContent = `${code.slice(0, half)} ${code.slice(half)}`;
                } catch {
                    totpCurrentCode = "";
                    codeEl.textContent = "Clé 2FA invalide";
                }
            }
        };

        tick();
        totpTicker = setInterval(tick, 1000);
    }

    /* =========================================================
       ANALYSE DE ROBUSTESSE
       Estimation volontairement prudente : les répétitions, les
       suites (abc, 123) et les mots de passe courants sont pénalisés.
    ========================================================= */
    const COMMON_PASSWORDS = [
        "password", "motdepasse", "azerty", "qwerty", "123456", "12345678", "123456789",
        "111111", "000000", "abc123", "iloveyou", "admin", "welcome", "bienvenue",
        "soleil", "doudou", "loulou", "chouchou", "letmein", "dragon", "football",
        "monkey", "master", "superman", "marseille", "bonjour", "jetaime", "nicolas",
        "camille", "secret", "passw0rd", "p@ssw0rd", "azertyuiop", "qwertyuiop"
    ];

    function analyzePassword(password) {
        if (!password || typeof password !== "string") {
            return { level: 0, label: "faible", bits: 0 };
        }

        let pool = 0;
        if (/[a-z]/.test(password)) pool += 26;
        if (/[A-Z]/.test(password)) pool += 26;
        if (/[0-9]/.test(password)) pool += 10;
        if (/[^a-zA-Z0-9]/.test(password)) pool += 33;

        // Longueur « utile » : un caractère répété ou prévisible apporte peu
        let effectiveLength = 0;
        for (let i = 0; i < password.length; i++) {
            const code = password.charCodeAt(i);
            const prev = i > 0 ? password.charCodeAt(i - 1) : null;
            const prev2 = i > 1 ? password.charCodeAt(i - 2) : null;

            if (prev !== null && code === prev) {
                effectiveLength += 0.25;
            } else if (prev2 !== null && Math.abs(code - prev) === 1 && code - prev === prev - prev2) {
                effectiveLength += 0.35;
            } else {
                effectiveLength += 1;
            }
        }

        let bits = effectiveLength * Math.log2(Math.max(2, pool));

        const uniqueChars = new Set(password).size;
        if (uniqueChars <= 4) bits *= 0.5;

        const lower = password.toLowerCase();
        if (COMMON_PASSWORDS.some(word => lower.includes(word))) {
            bits = Math.min(bits * 0.5, 28);
        }

        bits = Math.round(bits);

        let level = 1;
        let label = "faible";
        if (bits >= 72) {
            level = 4;
            label = "fort";
        } else if (bits >= 50) {
            level = 3;
            label = "moyen";
        } else if (bits >= 30) {
            level = 2;
        }

        return { level, label, bits };
    }

    const METER_STYLES = [
        null,
        { cls: "active-weak", text: "Faible" },
        { cls: "active-fair", text: "Insuffisant" },
        { cls: "active-good", text: "Correct" },
        { cls: "active-strong", text: "Excellent" }
    ];

    /** Jauge à 4 segments utilisée par les formulaires. */
    function paintStrengthMeter(prefix, password) {
        const labelEl = $(prefix + "-strength-label");
        const segments = [1, 2, 3, 4].map(n => $(`${prefix}-seg-${n}`));
        segments.forEach(seg => {
            if (seg) seg.className = "strength-segment";
        });

        if (!password) {
            if (labelEl) labelEl.textContent = "Entrez un mot de passe";
            return;
        }

        const { level, bits } = analyzePassword(password);
        const style = METER_STYLES[level];
        segments.slice(0, level).forEach(seg => {
            if (seg) seg.classList.add(style.cls);
        });
        if (labelEl) labelEl.textContent = `${style.text} · ${bits} bits`;
    }

    function bindStrengthMeter(inputId, prefix) {
        const input = $(inputId);
        if (input) input.addEventListener("input", () => paintStrengthMeter(prefix, input.value));
    }

    bindStrengthMeter("register-password", "reg");
    bindStrengthMeter("add-password", "add");
    bindStrengthMeter("pw-new", "pw");

    /* =========================================================
       TURNSTILE (CAPTCHA)
    ========================================================= */
    function renderTurnstileWidget(selector) {
        if (typeof turnstile === "undefined") return null;
        const container = document.querySelector(selector);
        if (!container) return null;
        try {
            return turnstile.render(selector, {
                sitekey: turnstileSiteKey,
                theme: "dark"
            });
        } catch (e) {
            console.warn("Turnstile render error on " + selector, e);
            return null;
        }
    }

    function ensureRegisterTurnstile() {
        if (!captchaEnabledOnServer) return;
        const wrapper = $("register-turnstile-wrapper");
        if (wrapper) wrapper.hidden = false;
        if (typeof turnstile !== "undefined" && registerWidgetId === null) {
            registerWidgetId = renderTurnstileWidget("#register-turnstile");
        }
    }

    function ensureLoginTurnstile() {
        const wrapper = $("login-turnstile-wrapper");
        if (wrapper) wrapper.hidden = false;
        if (typeof turnstile !== "undefined") {
            if (loginWidgetId === null) {
                loginWidgetId = renderTurnstileWidget("#login-turnstile");
            } else {
                resetTurnstile("#login-turnstile", loginWidgetId);
            }
        }
    }

    function getTurnstileToken(selector, widgetId) {
        const el = document.querySelector(selector);
        if (el) {
            const input = el.querySelector('input[name="cf-turnstile-response"]') ||
                          el.closest("form")?.querySelector('input[name="cf-turnstile-response"]');
            if (input && input.value) return input.value;
        }
        if (typeof turnstile !== "undefined") {
            try {
                if (widgetId !== null && widgetId !== undefined) {
                    const res = turnstile.getResponse(widgetId);
                    if (res) return res;
                }
                return turnstile.getResponse(selector) || "";
            } catch {
                return "";
            }
        }
        return "";
    }

    function resetTurnstile(selector, widgetId) {
        const el = document.querySelector(selector);
        if (el) {
            const input = el.querySelector('input[name="cf-turnstile-response"]') ||
                          el.closest("form")?.querySelector('input[name="cf-turnstile-response"]');
            if (input) input.value = "";
        }
        if (typeof turnstile !== "undefined") {
            try {
                if (widgetId !== null && widgetId !== undefined) {
                    turnstile.reset(widgetId);
                } else {
                    turnstile.reset(selector);
                }
            } catch { /* widget pas encore rendu */ }
        }
    }

    window.onloadTurnstileCallback = function () {
        if (captchaEnabledOnServer && registerForm && !registerForm.hidden) {
            ensureRegisterTurnstile();
        }
        if (loginCaptchaRequired) ensureLoginTurnstile();
    };

    async function checkServerStatus() {
        try {
            const info = await apiFetch("/api");
            captchaEnabledOnServer = Boolean(info && info.captchaEnabled);
            if (info && info.turnstileSiteKey) turnstileSiteKey = info.turnstileSiteKey;
            if (info && Number.isInteger(info.kdfIterations)) serverKdfIterations = info.kdfIterations;
            if (captchaEnabledOnServer && registerForm && !registerForm.hidden) {
                ensureRegisterTurnstile();
            }
        } catch (error) {
            captchaEnabledOnServer = false;
            if (!authToken) {
                authMessage.textContent = error.status === 0
                    ? "Serveur injoignable pour le moment."
                    : "Le service rencontre un problème. Réessayez dans un instant.";
            }
        }
    }

    /* =========================================================
       ÉCRAN D'AUTHENTIFICATION
    ========================================================= */
    const authScreen = $("auth-screen");
    const appContainer = $("app");
    const loginForm = $("login-form");
    const registerForm = $("register-form");
    const loginTab = $("login-tab");
    const registerTab = $("register-tab");
    const authTitle = $("auth-title");
    const authMessage = $("auth-message");

    function setAuthMode(mode) {
        const isLogin = mode === "login";
        authMessage.textContent = "";
        loginForm.hidden = !isLogin;
        registerForm.hidden = isLogin;
        loginTab.classList.toggle("active", isLogin);
        registerTab.classList.toggle("active", !isLogin);
        loginTab.setAttribute("aria-selected", String(isLogin));
        registerTab.setAttribute("aria-selected", String(!isLogin));
        authTitle.textContent = isLogin ? "Connexion" : "Créer un compte";
        if (!isLogin) ensureRegisterTurnstile();
    }

    loginTab.addEventListener("click", () => setAuthMode("login"));
    registerTab.addEventListener("click", () => setAuthMode("register"));

    /* Afficher / masquer un mot de passe */
    function resetToggleButton(button) {
        button.textContent = "👁";
        button.setAttribute("aria-pressed", "false");
    }

    document.querySelectorAll(".toggle-password-btn").forEach(button => {
        button.addEventListener("click", () => {
            const input = $(button.dataset.target);
            if (!input) return;
            const reveal = input.type === "password";
            input.type = reveal ? "text" : "password";
            button.textContent = reveal ? "🙈" : "👁";
            button.setAttribute("aria-pressed", String(reveal));
        });
    });

    function setBusy(button, busy, busyLabel) {
        if (!button) return;
        if (busy) {
            button.dataset.label = button.textContent;
            button.textContent = busyLabel;
            button.disabled = true;
        } else {
            if (button.dataset.label) button.textContent = button.dataset.label;
            delete button.dataset.label;
            button.disabled = false;
        }
    }

    /* =========================================================
       INSCRIPTION
    ========================================================= */
    registerForm.addEventListener("submit", async event => {
        event.preventDefault();
        const name = $("register-name").value.trim();
        const email = $("register-email").value.trim().toLowerCase();
        const password = $("register-password").value;
        const confirm = $("register-confirm").value;
        authMessage.textContent = "";

        if (password.length < 8) {
            authMessage.textContent = "Le mot de passe maître doit contenir au moins 8 caractères.";
            return;
        }

        if (password.length > 128) {
            authMessage.textContent = "Le mot de passe maître ne peut pas dépasser 128 caractères.";
            return;
        }

        if (analyzePassword(password).level < 2) {
            authMessage.textContent = "Ce mot de passe maître est trop facile à deviner. Il protège tout votre coffre : choisissez-en un plus long ou moins courant.";
            return;
        }

        if (password !== confirm) {
            authMessage.textContent = "Les mots de passe ne correspondent pas.";
            return;
        }

        let captchaToken = "";
        if (captchaEnabledOnServer) {
            captchaToken = getTurnstileToken("#register-turnstile", registerWidgetId);
            if (!captchaToken) {
                ensureRegisterTurnstile();
                authMessage.textContent = "Veuillez compléter la vérification anti-robot.";
                return;
            }
        }

        const submitBtn = $("register-submit");
        setBusy(submitBtn, true, "Création du coffre…");

        try {
            const authKey = await deriveAuthKey(password, email);
            const result = await apiFetch("/api/register", {
                method: "POST",
                body: JSON.stringify({ name, email, authKey, captchaToken })
            });

            const key = await deriveVaultKey(password, result.vaultSalt, result.kdfIterations);
            startSession(result, key);
            vaultData = [];

            showApp(currentUser);
            showToast("Compte créé. Bienvenue !");
        } catch (error) {
            if (!authToken) authMessage.textContent = error.message;
            resetTurnstile("#register-turnstile", registerWidgetId);
        } finally {
            setBusy(submitBtn, false);
        }
    });

    function startSession(result, key) {
        authToken = result.token;
        currentUser = result.user;
        vaultSalt = result.vaultSalt;
        vaultIterations = result.kdfIterations || LEGACY_VAULT_ITERATIONS;
        vaultKey = key;
        isLocked = false;
    }

    /* =========================================================
       CONNEXION
    ========================================================= */
    loginForm.addEventListener("submit", async event => {
        event.preventDefault();
        const email = $("login-email").value.trim().toLowerCase();
        const password = $("login-password").value;
        authMessage.textContent = "";

        let captchaToken = "";
        if (loginCaptchaRequired) {
            captchaToken = getTurnstileToken("#login-turnstile", loginWidgetId);
            if (!captchaToken) {
                authMessage.textContent = "Veuillez compléter la vérification anti-robot.";
                return;
            }
        }

        const submitBtn = $("login-submit");
        setBusy(submitBtn, true, "Déverrouillage…");

        try {
            const authKey = await deriveAuthKey(password, email);

            let result;
            try {
                result = await apiFetch("/api/login", {
                    method: "POST",
                    body: JSON.stringify({ email, authKey, captchaToken })
                });
            } catch (error) {
                if (!(error.data && error.data.legacyAuth)) throw error;
                // Compte créé avant la dérivation côté navigateur : le
                // mot de passe maître est transmis une dernière fois pour
                // migrer le compte. Il ne le sera plus jamais ensuite.
                result = await apiFetch("/api/login", {
                    method: "POST",
                    body: JSON.stringify({ email, authKey, password, captchaToken })
                });
            }

            const key = await deriveVaultKey(password, result.vaultSalt, result.kdfIterations);
            startSession(result, key);

            await loadVaultFromServer();

            loginCaptchaRequired = false;
            $("login-turnstile-wrapper").hidden = true;

            showApp(currentUser);
            showToast(result.upgraded
                ? "Connexion réussie — sécurité du compte mise à niveau"
                : "Connexion réussie");
        } catch (error) {
            // Session entamée puis échec (ex : coffre illisible) → on repart propre
            if (authToken) logout({ silent: true });
            authMessage.textContent = error.message;
            if (error.data && error.data.captchaRequired) {
                loginCaptchaRequired = true;
                ensureLoginTurnstile();
            } else if (loginWidgetId !== null) {
                resetTurnstile("#login-turnstile", loginWidgetId);
            }
        } finally {
            setBusy(submitBtn, false);
        }
    });

    /* =========================================================
       CHARGEMENT ET DÉCHIFFREMENT DU COFFRE
    ========================================================= */
    function buildEntry(serverEntry, secrets) {
        const analysis = secrets.decryptError
            ? { label: "faible", bits: 0 }
            : analyzePassword(secrets.password);

        return {
            id: serverEntry.id,
            icon: serverEntry.icon || "🔐",
            name: serverEntry.name,
            user: serverEntry.user,
            favorite: Boolean(serverEntry.favorite),
            createdAt: serverEntry.createdAt,
            updatedAt: serverEntry.updatedAt || serverEntry.createdAt,
            password: secrets.password || "",
            url: secrets.url || "",
            notes: secrets.notes || "",
            pwdAt: secrets.pwdAt || serverEntry.createdAt,
            totp: sanitizeTotp(secrets.totp),
            decryptError: Boolean(secrets.decryptError),
            strength: analysis.label,
            entropy: analysis.bits
        };
    }

    async function loadVaultFromServer() {
        const entries = await apiFetch("/api/vault");
        const key = vaultKey;
        const decrypted = [];

        for (const entry of entries) {
            const secrets = { password: "", decryptError: false };

            try {
                secrets.password = await decryptString(entry.passwordCipher, entry.iv, key);
            } catch {
                console.warn("Échec du déchiffrement pour l'accès :", entry.id);
                secrets.decryptError = true;
            }

            if (!secrets.decryptError && entry.extraCipher && entry.extraIv) {
                try {
                    const extra = JSON.parse(await decryptString(entry.extraCipher, entry.extraIv, key));
                    if (extra && typeof extra === "object") {
                        if (typeof extra.url === "string") secrets.url = extra.url;
                        if (typeof extra.notes === "string") secrets.notes = extra.notes;
                        if (typeof extra.pwdAt === "string") secrets.pwdAt = extra.pwdAt;
                        if (extra.totp) secrets.totp = extra.totp;
                    }
                } catch {
                    console.warn("Données complémentaires illisibles pour l'accès :", entry.id);
                }
            }

            decrypted.push(buildEntry(entry, secrets));
        }

        vaultData = decrypted;
    }

    /* =========================================================
       AFFICHAGE DE L'APPLICATION, DÉCONNEXION, DÉVERROUILLAGE
    ========================================================= */
    function showApp(account) {
        authScreen.hidden = true;
        appContainer.classList.add("visible");
        appContainer.inert = false;

        const initial = (account.name || account.email || "U").charAt(0).toUpperCase();
        document.querySelectorAll("[data-user-initial]").forEach(el => { el.textContent = initial; });
        document.querySelectorAll("[data-user-email]").forEach(el => { el.textContent = account.email; });
        document.querySelectorAll("[data-user-name]").forEach(el => { el.textContent = account.name || "Utilisateur"; });

        goToPage("home");
        refreshAllViews();
        startInactivityMonitor();
    }

    function refreshAllViews() {
        renderVault();
        updateDashboardMetrics();
    }

    function logout(options = {}) {
        stopInactivityMonitor();

        const hadSecretInClipboard = Boolean(clipboardClearTimeout);

        authToken = null;
        currentUser = null;
        vaultSalt = null;
        vaultKey = null;
        vaultData = [];
        selectedVaultId = null;
        editingEntryId = null;
        loginCaptchaRequired = false;
        isLocked = false;

        if (hadSecretInClipboard) clearClipboardNow(false);
        if (confirmResolver) settleConfirm(false);
        document.querySelectorAll(".modal-overlay.active").forEach(m => closeModal(m.id));

        $("login-turnstile-wrapper").hidden = true;

        wipeSensitiveDOM();

        appContainer.classList.remove("visible");
        appContainer.inert = false;
        authScreen.hidden = false;

        loginForm.reset();
        registerForm.reset();
        paintStrengthMeter("reg", "");

        resetTurnstile("#login-turnstile", loginWidgetId);
        resetTurnstile("#register-turnstile", registerWidgetId);

        setAuthMode("login");
        if (!options.silent) showToast("Déconnexion effectuée. Le coffre est sécurisé.");
    }

    document.querySelectorAll("[data-action='logout']").forEach(btn => {
        btn.addEventListener("click", () => logout());
    });
    document.querySelectorAll("[data-action='lock']").forEach(btn => {
        btn.addEventListener("click", () => lockVault("Coffre verrouillé"));
    });

    $("unlock-form").addEventListener("submit", async event => {
        event.preventDefault();
        const password = $("lock-password").value;
        const unlockBtn = $("unlock-submit");
        const lockMessage = $("lock-message");
        lockMessage.textContent = "";

        if (!vaultSalt || !currentUser) {
            logout({ silent: true });
            return;
        }

        setBusy(unlockBtn, true, "Vérification…");

        try {
            // Le serveur confirme que le mot de passe est le bon AVANT que
            // l'on reconstruise la clé : sans cette étape, un mot de passe
            // erroné « ouvrirait » un coffre vide et chiffrerait les
            // nouvelles entrées avec une mauvaise clé.
            const authKey = await deriveAuthKey(password, currentUser.email);
            await apiFetch("/api/verify", {
                method: "POST",
                body: JSON.stringify({ authKey })
            });

            vaultKey = await deriveVaultKey(password, vaultSalt, vaultIterations);
            await loadVaultFromServer();

            isLocked = false;
            appContainer.inert = false;
            closeModal("lock-modal");
            startInactivityMonitor();
            refreshAllViews();
            showToast("Coffre déverrouillé");
        } catch (error) {
            vaultKey = null;
            if (!authToken) return; // session expirée : déjà redirigé vers la connexion
            lockMessage.textContent = error.status === 403
                ? "Mot de passe maître incorrect."
                : error.message;
            $("lock-password").select();
        } finally {
            setBusy(unlockBtn, false);
        }
    });

    /* =========================================================
       NAVIGATION ENTRE LES PAGES
    ========================================================= */
    const navButtons = document.querySelectorAll(".nav-item-btn");
    const pages = document.querySelectorAll(".page");
    const pageTitle = $("page-title");
    const titles = {
        home: "Accueil",
        vault: "Mon coffre",
        dashboard: "Centre de sécurité"
    };
    let onHomeVisible = null;

    function goToPage(pageName) {
        pages.forEach(sec => sec.classList.toggle("active", sec.id === pageName));

        navButtons.forEach(btn => {
            const active = btn.dataset.page === pageName;
            btn.classList.toggle("active", active);
            if (active) btn.setAttribute("aria-current", "page");
            else btn.removeAttribute("aria-current");
        });

        if (pageTitle) pageTitle.textContent = titles[pageName] || "VaultBridge";

        if (pageName === "vault") renderVault();
        else updateDashboardMetrics();

        if (pageName === "home" && onHomeVisible) onHomeVisible();
        window.scrollTo({ top: 0 });
    }

    document.querySelectorAll("[data-page]").forEach(button => {
        button.addEventListener("click", () => {
            if (button.dataset.filter) setFilter(button.dataset.filter);
            goToPage(button.dataset.page);
        });
    });

    /* =========================================================
       RÉUTILISATION DES MOTS DE PASSE
    ========================================================= */
    function getReuseCounts() {
        const counts = new Map();
        vaultData.forEach(entry => {
            if (entry.password && !entry.decryptError) {
                counts.set(entry.password, (counts.get(entry.password) || 0) + 1);
            }
        });
        return counts;
    }

    const isReused = (entry, counts) => !entry.decryptError && (counts.get(entry.password) || 0) > 1;
    const isWeak = (entry) => !entry.decryptError && entry.strength === "faible";

    /* =========================================================
       LISTE DU COFFRE
    ========================================================= */
    const vaultItemsContainer = $("vault-items");
    const vaultDetailContainer = $("vault-detail");
    const searchInput = $("search");
    const searchClearBtn = $("search-clear");
    const sortSelect = $("vault-sort");

    function setFilter(filter) {
        activeFilter = filter || "all";
        document.querySelectorAll(".filter-pill").forEach(pill => {
            const active = pill.dataset.filter === activeFilter;
            pill.classList.toggle("active", active);
            pill.setAttribute("aria-pressed", String(active));
        });
    }

    function getFilteredVaultData() {
        const counts = getReuseCounts();
        let list = [...vaultData];

        if (activeFilter === "favorites") list = list.filter(e => e.favorite);
        else if (activeFilter === "strong") list = list.filter(e => !e.decryptError && e.strength === "fort");
        else if (activeFilter === "weak") list = list.filter(isWeak);
        else if (activeFilter === "reused") list = list.filter(e => isReused(e, counts));

        const query = (searchInput?.value || "").toLowerCase().trim();
        if (query) {
            list = list.filter(e =>
                (e.name || "").toLowerCase().includes(query) ||
                (e.user || "").toLowerCase().includes(query) ||
                (e.url || "").toLowerCase().includes(query)
            );
        }

        const byName = (a, b) => (a.name || "").localeCompare(b.name || "", "fr", { sensitivity: "base" });
        const time = (value) => new Date(value).getTime() || 0;

        list.sort((a, b) => {
            if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
            if (sortMode === "recent") return time(b.updatedAt) - time(a.updatedAt) || byName(a, b);
            if (sortMode === "oldest") return time(a.createdAt) - time(b.createdAt) || byName(a, b);
            return byName(a, b);
        });

        return { list, counts };
    }

    function renderVault() {
        if (!vaultItemsContainer) return;
        const { list, counts } = getFilteredVaultData();
        vaultItemsContainer.innerHTML = "";

        const badgeCount = $("vault-badge-count");
        if (badgeCount) badgeCount.textContent = vaultData.length;

        const resultCount = $("vault-result-count");
        if (resultCount) {
            resultCount.textContent = list.length === vaultData.length
                ? `${vaultData.length} accès`
                : `${list.length} sur ${vaultData.length}`;
        }

        if (vaultData.length === 0) {
            vaultItemsContainer.innerHTML = `
                <div class="list-empty-state">
                    <div class="list-empty-icon" aria-hidden="true">🔐</div>
                    <strong>Votre coffre est vide</strong>
                    <p>Ajoutez votre premier accès : il sera chiffré avant de quitter ce navigateur.</p>
                    <button type="button" class="primary-btn" id="empty-add-btn">+ Ajouter un accès</button>
                </div>
            `;
            $("empty-add-btn").addEventListener("click", openAddModal);
        } else if (list.length === 0) {
            vaultItemsContainer.innerHTML = `
                <div class="list-empty-state">
                    <strong>Aucun résultat</strong>
                    <p>Aucun accès ne correspond à cette recherche ou à ce filtre.</p>
                    <button type="button" class="secondary-btn" id="reset-filters-btn">Tout afficher</button>
                </div>
            `;
            $("reset-filters-btn").addEventListener("click", () => {
                if (searchInput) searchInput.value = "";
                if (searchClearBtn) searchClearBtn.classList.remove("visible");
                setFilter("all");
                renderVault();
            });
        }

        list.forEach(entry => {
            const card = document.createElement("button");
            card.type = "button";
            card.className = "vault-item-card" + (selectedVaultId === entry.id ? " selected" : "");
            card.setAttribute("role", "listitem");

            const tag = entry.decryptError
                ? '<span class="strength-tag faible">illisible</span>'
                : `<span class="strength-tag ${entry.strength}">${entry.strength}</span>`;

            card.innerHTML = `
                <span class="vault-item-icon" aria-hidden="true">${escapeHtml(entry.icon)}</span>
                <div class="vault-item-meta">
                    <strong>${entry.favorite ? '<span class="fav-mark" title="Favori">★</span> ' : ""}${escapeHtml(entry.name)}</strong>
                    <small>${escapeHtml(entry.user)}</small>
                </div>
                ${entry.totp ? '<span class="totp-badge" title="Code 2FA enregistré">2FA</span>' : ""}
                ${isReused(entry, counts) ? '<span class="strength-tag faible reuse-tag" title="Mot de passe réutilisé">🔁<span> Réutilisé</span></span>' : ""}
                ${tag}
            `;

            card.addEventListener("click", () => selectEntry(entry.id, true));
            vaultItemsContainer.appendChild(card);
        });

        const current = selectedVaultId ? vaultData.find(e => e.id === selectedVaultId) : null;
        if (current) {
            renderVaultDetail(current);
        } else {
            selectedVaultId = null;
            if (vaultDetailContainer) vaultDetailContainer.innerHTML = EMPTY_DETAIL_HTML;
        }
    }

    function selectEntry(id, scrollOnMobile) {
        // Changer d'entrée re-masque toujours le mot de passe
        if (selectedVaultId !== id) revealedEntryId = null;
        selectedVaultId = id;
        renderVault();
        if (scrollOnMobile && window.matchMedia("(max-width: 1180px)").matches && vaultDetailContainer) {
            vaultDetailContainer.scrollIntoView({ behavior: "smooth", block: "start" });
        }
    }

    /* =========================================================
       DÉTAIL D'UN ACCÈS
    ========================================================= */
    let revealedEntryId = null;

    function renderVaultDetail(entry) {
        if (!vaultDetailContainer) return;
        const counts = getReuseCounts();
        const reused = isReused(entry, counts);
        const passwordVisible = revealedEntryId === entry.id && !entry.decryptError;
        const safeUrl = normalizeUrl(entry.url);
        const meterClass = entry.strength === "fort" ? "strong" : entry.strength === "moyen" ? "fair" : "weak";
        const meterLevel = entry.strength === "fort" ? 3 : entry.strength === "moyen" ? 2 : 1;

        const urlBlock = entry.url ? `
            <div class="detail-field-box">
                <div class="detail-field-label">Site web</div>
                <div class="detail-field-content">
                    <span class="detail-field-value">${escapeHtml(entry.url)}</span>
                    <div class="detail-field-actions">
                        ${safeUrl ? `<a class="icon-btn" href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer">↗ Ouvrir</a>` : ""}
                        <button type="button" class="icon-btn" data-copy="url">⧉ Copier</button>
                    </div>
                </div>
            </div>` : "";

        const notesBlock = entry.notes ? `
            <div class="detail-field-box">
                <div class="detail-field-label">Notes chiffrées</div>
                <div class="detail-notes">${escapeHtml(entry.notes)}</div>
            </div>` : "";

        const totpBlock = entry.totp ? `
            <div class="detail-field-box">
                <div class="detail-field-label">Code de validation (2FA)</div>
                <div class="detail-field-content">
                    <span class="detail-field-value totp-code" id="totp-code" aria-live="off">••• •••</span>
                    <div class="detail-field-actions">
                        <span class="totp-timer" id="totp-timer" title="Temps restant avant le prochain code"></span>
                        <button type="button" class="icon-btn" data-copy="totp">⧉ Copier</button>
                    </div>
                </div>
                <div class="totp-progress"><div id="totp-progress-bar"></div></div>
            </div>` : "";

        const passwordBlock = entry.decryptError ? `
            <div class="detail-field-box detail-field-error">
                <div class="detail-field-label">Mot de passe</div>
                <p>Cette entrée n'a pas pu être déchiffrée avec votre clé actuelle. Vous pouvez la modifier pour enregistrer un nouveau mot de passe, ou la supprimer.</p>
            </div>` : `
            <div class="detail-field-box">
                <div class="detail-field-label">Mot de passe</div>
                <div class="detail-field-content">
                    <span class="detail-field-value">${passwordVisible ? escapeHtml(entry.password) : "••••••••••••••••"}</span>
                    <div class="detail-field-actions">
                        <button type="button" class="icon-btn" id="toggle-pwd-btn" aria-pressed="${passwordVisible}">
                            ${passwordVisible ? "🙈 Masquer" : "👁 Afficher"}
                        </button>
                        <button type="button" class="icon-btn" data-copy="password">⧉ Copier</button>
                    </div>
                </div>
            </div>

            <div class="detail-security-audit-box">
                <div class="audit-meta-row">
                    <span>Robustesse estimée</span>
                    <strong>${entry.entropy} bits (${entry.strength})</strong>
                </div>
                <div class="strength-bar-track">
                    ${[1, 2, 3].map(n => `<div class="strength-segment ${n <= meterLevel ? "active-" + meterClass : ""}"></div>`).join("")}
                </div>
                ${reused ? '<p class="audit-hint">Ce mot de passe est utilisé pour plusieurs accès : si l\'un d\'eux fuit, les autres sont exposés.</p>' : ""}
            </div>`;

        vaultDetailContainer.innerHTML = `
            <div class="detail-header-card">
                <div class="detail-brand-info">
                    <div class="detail-hero-icon" aria-hidden="true">${escapeHtml(entry.icon)}</div>
                    <div class="detail-title-block">
                        <h3>${escapeHtml(entry.name)}</h3>
                        <small>${escapeHtml(entry.user)}</small>
                    </div>
                </div>
                <div class="detail-header-tags">
                    ${reused ? '<span class="strength-tag faible">🔁 Réutilisé</span>' : ""}
                    ${entry.decryptError ? "" : `<span class="strength-tag ${entry.strength}">${entry.strength}</span>`}
                    <button type="button" class="fav-toggle-btn ${entry.favorite ? "active" : ""}" id="favorite-entry-btn"
                            aria-pressed="${entry.favorite}" title="${entry.favorite ? "Retirer des favoris" : "Ajouter aux favoris"}">
                        ${entry.favorite ? "★" : "☆"}
                    </button>
                </div>
            </div>

            <div class="detail-fields-group">
                <div class="detail-field-box">
                    <div class="detail-field-label">Identifiant / Email</div>
                    <div class="detail-field-content">
                        <span class="detail-field-value">${escapeHtml(entry.user)}</span>
                        <div class="detail-field-actions">
                            <button type="button" class="icon-btn" data-copy="user">⧉ Copier</button>
                        </div>
                    </div>
                </div>
                ${passwordBlock}
                ${totpBlock}
                ${urlBlock}
                ${notesBlock}
            </div>

            <div class="detail-dates">
                <span>Créé le ${escapeHtml(formatDate(entry.createdAt))}</span>
                <span>Mot de passe changé ${escapeHtml(formatRelative(entry.pwdAt))}</span>
            </div>

            <div class="detail-footer-actions">
                <div class="left-actions">
                    ${entry.decryptError ? "" : '<button type="button" class="primary-btn" data-copy="password">⚡ Copier le mot de passe</button>'}
                    <button type="button" class="secondary-btn" id="edit-entry-btn">✏️ Modifier</button>
                </div>
                <div class="right-actions">
                    <button type="button" class="danger-btn" id="delete-entry-btn">🗑️ Supprimer</button>
                </div>
            </div>
        `;

        const toggleBtn = $("toggle-pwd-btn");
        if (toggleBtn) {
            toggleBtn.addEventListener("click", () => {
                revealedEntryId = passwordVisible ? null : entry.id;
                renderVaultDetail(entry);
                const again = $("toggle-pwd-btn");
                if (again) again.focus();
            });
        }

        vaultDetailContainer.querySelectorAll("[data-copy]").forEach(button => {
            button.addEventListener("click", () => {
                const field = button.dataset.copy;
                if (field === "password") {
                    copyToClipboardSecure(entry.password, "Mot de passe copié (effacé dans 30 s)");
                } else if (field === "totp") {
                    if (totpCurrentCode) copyToClipboardSecure(totpCurrentCode, "Code 2FA copié (effacé dans 30 s)");
                } else if (field === "user") {
                    copyToClipboardSecure(entry.user, "Identifiant copié", false);
                } else if (field === "url") {
                    copyToClipboardSecure(entry.url, "Adresse copiée", false);
                }
            });
        });

        startTotpTicker(entry);

        $("favorite-entry-btn").addEventListener("click", () => toggleFavorite(entry));
        $("edit-entry-btn").addEventListener("click", () => openEditModal(entry));
        $("delete-entry-btn").addEventListener("click", () => deleteEntry(entry));
    }

    async function toggleFavorite(entry) {
        const next = !entry.favorite;
        try {
            await apiFetch(`/api/vault/${entry.id}/favorite`, {
                method: "PATCH",
                body: JSON.stringify({ favorite: next })
            });
            entry.favorite = next;
            renderVault();
            showToast(next ? "Ajouté aux favoris" : "Retiré des favoris");
        } catch (error) {
            if (authToken) showToast(error.message, "error");
        }
    }

    async function deleteEntry(entry) {
        const confirmed = await confirmDialog({
            title: "Supprimer cet accès ?",
            message: `« ${entry.name} » sera définitivement supprimé de votre coffre. Cette action est irréversible.`,
            confirmLabel: "Supprimer"
        });
        if (!confirmed || !authToken || isLocked) return;

        try {
            await apiFetch(`/api/vault/${entry.id}`, { method: "DELETE" });
            vaultData = vaultData.filter(item => item.id !== entry.id);
            if (selectedVaultId === entry.id) selectedVaultId = null;
            refreshAllViews();
            showToast("Accès supprimé du coffre");
        } catch (error) {
            if (authToken) showToast(error.message, "error");
        }
    }

    /* Filtres, tri, recherche */
    document.querySelectorAll(".filter-pill").forEach(pill => {
        pill.addEventListener("click", () => {
            setFilter(pill.dataset.filter);
            renderVault();
        });
    });

    if (sortSelect) {
        sortSelect.addEventListener("change", () => {
            sortMode = sortSelect.value;
            renderVault();
        });
    }

    if (searchInput) {
        searchInput.addEventListener("input", () => {
            if (searchClearBtn) searchClearBtn.classList.toggle("visible", Boolean(searchInput.value));
            renderVault();
        });
    }

    if (searchClearBtn) {
        searchClearBtn.addEventListener("click", () => {
            searchInput.value = "";
            searchClearBtn.classList.remove("visible");
            renderVault();
            searchInput.focus();
        });
    }

    /* Raccourcis clavier */
    window.addEventListener("keydown", event => {
        if (event.key === "Escape") {
            // L'écran de verrouillage ne se ferme JAMAIS avec Échap
            const open = [...document.querySelectorAll(".modal-overlay.active")]
                .filter(m => m.id !== "lock-modal");
            const top = open[open.length - 1];
            if (top) {
                if (top.id === "confirm-modal") settleConfirm(false);
                else closeModal(top.id);
            }
            return;
        }

        if (!authToken || isLocked) return;
        if (document.querySelector(".modal-overlay.active")) return;

        const tag = document.activeElement ? document.activeElement.tagName : "";
        const typing = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";

        if ((event.key === "/" && !typing) || ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k")) {
            event.preventDefault();
            goToPage("vault");
            if (searchInput) searchInput.focus();
        }
    });

    /* =========================================================
       GÉNÉRATEUR DE MOTS DE PASSE
    ========================================================= */
    /** Entier uniforme dans [0, max[ — échantillonnage par rejet, sans biais de modulo. */
    function getRandomInt(max) {
        const limit = Math.floor(0x100000000 / max) * max;
        const buffer = new Uint32Array(1);
        let value;
        do {
            crypto.getRandomValues(buffer);
            value = buffer[0];
        } while (value >= limit);
        return value % max;
    }

    function generateAdvancedPassword(options = {}) {
        const length = options.length || 20;
        const avoidAmbiguous = options.avoidAmbiguous === true;

        let upperChars = "ABCDEFGHJKLMNPQRSTUVWXYZ";
        let lowerChars = "abcdefghijkmnopqrstuvwxyz";
        let digitChars = "23456789";
        const symbolChars = "!@#$%^&*()_+-=[]{}|;:,.<>?";

        if (!avoidAmbiguous) {
            upperChars += "IO";
            lowerChars += "l";
            digitChars += "01";
        }

        const groups = [];
        if (options.uppercase !== false) groups.push(upperChars);
        if (options.lowercase !== false) groups.push(lowerChars);
        if (options.digits !== false) groups.push(digitChars);
        if (options.symbols !== false) groups.push(symbolChars);
        if (groups.length === 0) groups.push(lowerChars, digitChars);

        const charPool = groups.join("");
        // Au moins un caractère de chaque famille demandée
        const chars = groups.slice(0, length).map(group => group[getRandomInt(group.length)]);
        while (chars.length < length) {
            chars.push(charPool[getRandomInt(charPool.length)]);
        }

        // Mélange de Fisher-Yates
        for (let i = chars.length - 1; i > 0; i--) {
            const j = getRandomInt(i + 1);
            [chars[i], chars[j]] = [chars[j], chars[i]];
        }

        return chars.join("");
    }

    const genLengthSlider = $("gen-length-slider");
    const genOutputEl = $("gen-output-text");
    let generatorForEntry = false;

    function readGeneratorOptions() {
        return {
            length: parseInt(genLengthSlider.value, 10),
            uppercase: $("gen-opt-upper").checked,
            lowercase: $("gen-opt-lower").checked,
            digits: $("gen-opt-digits").checked,
            symbols: $("gen-opt-symbols").checked,
            avoidAmbiguous: $("gen-opt-ambiguous").checked
        };
    }

    function updateGeneratorUI() {
        const options = readGeneratorOptions();
        $("gen-length-val").textContent = options.length;

        const pwd = generateAdvancedPassword(options);
        genOutputEl.textContent = pwd;

        const { label, bits } = analyzePassword(pwd);
        const badge = $("gen-entropy-badge");
        badge.textContent = `${bits} bits • ${label}`;
        badge.className = `strength-tag ${label}`;
    }

    function openGenerator(forEntry) {
        generatorForEntry = Boolean(forEntry);
        $("gen-use-btn").hidden = !generatorForEntry;
        updateGeneratorUI();
        openModal("generator-modal", "#gen-copy-btn");
    }

    genLengthSlider.addEventListener("input", updateGeneratorUI);
    document.querySelectorAll(".generator-checkbox").forEach(cb => {
        cb.addEventListener("change", updateGeneratorUI);
    });
    $("gen-regenerate-btn").addEventListener("click", updateGeneratorUI);

    $("gen-copy-btn").addEventListener("click", () => {
        copyToClipboardSecure(genOutputEl.textContent, "Mot de passe généré copié (effacé dans 30 s)");
    });

    $("gen-use-btn").addEventListener("click", () => {
        const pwd = genOutputEl.textContent;
        closeModal("generator-modal");
        const input = $("add-password");
        input.value = pwd;
        input.type = "text";
        paintStrengthMeter("add", pwd);
    });

    $("generate-password").addEventListener("click", () => openGenerator(false));
    $("quick-generate").addEventListener("click", () => openGenerator(false));
    $("modal-inline-gen-btn").addEventListener("click", () => openGenerator(true));

    /* =========================================================
       AJOUT / MODIFICATION D'UN ACCÈS
    ========================================================= */
    const entryForm = $("add-form");
    const entryModalTitle = $("entry-modal-title");

    function updateIconPickerSelected(icon) {
        document.querySelectorAll(".icon-preset-btn").forEach(btn => {
            const selected = btn.dataset.icon === icon;
            btn.classList.toggle("selected", selected);
            btn.setAttribute("aria-pressed", String(selected));
        });
    }

    function prepareEntryModal() {
        entryForm.reset();
        $("add-password").type = "password";
        resetToggleButton(entryForm.querySelector(".toggle-password-btn"));
        $("add-message").textContent = "";
    }

    function openAddModal() {
        if (!vaultKey) return;
        editingEntryId = null;
        prepareEntryModal();
        entryModalTitle.textContent = "Ajouter un accès au coffre";
        $("add-icon").value = "🔐";
        updateIconPickerSelected("🔐");
        paintStrengthMeter("add", "");
        openModal("add-modal", "#add-name");
    }

    function openEditModal(entry) {
        if (!vaultKey) return;
        editingEntryId = entry.id;
        prepareEntryModal();
        entryModalTitle.textContent = "Modifier l'accès";
        $("add-name").value = entry.name;
        $("add-user").value = entry.user;
        $("add-password").value = entry.decryptError ? "" : entry.password;
        $("add-url").value = entry.url || "";
        $("add-notes").value = entry.notes || "";
        $("add-totp").value = totpToInputValue(entry.totp);
        $("add-icon").value = entry.icon || "🔐";
        updateIconPickerSelected(entry.icon || "🔐");
        paintStrengthMeter("add", $("add-password").value);
        openModal("add-modal", "#add-name");
    }

    document.querySelectorAll(".icon-preset-btn").forEach(btn => {
        btn.addEventListener("click", () => {
            const icon = btn.dataset.icon || "🔐";
            $("add-icon").value = icon;
            updateIconPickerSelected(icon);
        });
    });

    $("add-icon").addEventListener("input", () => updateIconPickerSelected($("add-icon").value.trim()));
    $("open-add-modal").addEventListener("click", openAddModal);

    entryForm.addEventListener("submit", async event => {
        event.preventDefault();
        const messageEl = $("add-message");
        messageEl.textContent = "";

        const name = $("add-name").value.trim();
        const user = $("add-user").value.trim();
        const password = $("add-password").value;
        const url = $("add-url").value.trim();
        const notes = $("add-notes").value.trim();
        const totpRaw = $("add-totp").value.trim();
        const totp = parseTotpInput(totpRaw);
        const icon = $("add-icon").value.trim() || "🔐";

        if (!name || !user || !password) {
            messageEl.textContent = "Le service, l'identifiant et le mot de passe sont obligatoires.";
            return;
        }

        if (url && !normalizeUrl(url)) {
            messageEl.textContent = "L'adresse du site n'est pas valide (exemple : https://github.com).";
            return;
        }

        if (totpRaw && !totp) {
            messageEl.textContent = "La clé 2FA n'est pas valide. Collez la clé de configuration (lettres A-Z et chiffres 2-7) ou le lien otpauth:// fourni par le site.";
            return;
        }

        if (!vaultKey || isLocked) {
            messageEl.textContent = "Le coffre est verrouillé.";
            return;
        }

        const existing = editingEntryId ? vaultData.find(item => item.id === editingEntryId) : null;
        const passwordChanged = !existing || existing.decryptError || existing.password !== password;
        const draft = {
            password,
            url,
            notes,
            totp,
            pwdAt: passwordChanged ? new Date().toISOString() : existing.pwdAt
        };

        const submitBtn = entryForm.querySelector('button[type="submit"]');
        setBusy(submitBtn, true, "Chiffrement…");

        try {
            const secrets = await encryptEntrySecrets(draft, vaultKey);
            const body = JSON.stringify({
                icon,
                name,
                user,
                favorite: existing ? existing.favorite : false,
                ...secrets
            });

            if (existing) {
                const updated = await apiFetch(`/api/vault/${existing.id}`, { method: "PUT", body });
                const index = vaultData.findIndex(item => item.id === existing.id);
                if (index !== -1) vaultData[index] = buildEntry(updated, draft);
                showToast("Accès mis à jour");
            } else {
                const created = await apiFetch("/api/vault", { method: "POST", body });
                vaultData.push(buildEntry(created, draft));
                selectedVaultId = created.id;
                revealedEntryId = null;
                showToast("Nouvel accès chiffré et enregistré");
            }

            closeModal("add-modal");
            entryForm.reset();
            editingEntryId = null;
            refreshAllViews();
        } catch (error) {
            if (authToken) messageEl.textContent = error.message;
        } finally {
            setBusy(submitBtn, false);
        }
    });

    /* =========================================================
       TABLEAU DE BORD SÉCURITÉ
    ========================================================= */
    function computeScore() {
        const readable = vaultData.filter(e => !e.decryptError);
        const total = readable.length;
        if (total === 0) return null;

        const counts = getReuseCounts();
        const weak = readable.filter(isWeak).length;
        const medium = readable.filter(e => e.strength === "moyen").length;
        const reused = readable.filter(e => isReused(e, counts)).length;

        const penalty = (weak / total) * 45 + (medium / total) * 12 + (reused / total) * 35;
        return Math.max(0, Math.min(100, Math.round(100 - penalty)));
    }

    function issueRowsHtml(entries, subtitle, actionLabel) {
        return entries.map(e => `
            <div class="audit-issue-row">
                <div>
                    <strong>${escapeHtml(e.name)}</strong>
                    <small>${escapeHtml(subtitle(e))}</small>
                </div>
                <button type="button" class="icon-btn" data-edit-id="${escapeHtml(e.id)}">${actionLabel} ⚡</button>
            </div>
        `).join("");
    }

    function setText(id, value) {
        const el = $(id);
        if (el) el.textContent = value;
    }

    function updateDashboardMetrics() {
        const counts = getReuseCounts();
        const total = vaultData.length;
        const strongCount = vaultData.filter(e => !e.decryptError && e.strength === "fort").length;
        const weakEntries = vaultData.filter(isWeak);
        const reusedEntries = vaultData.filter(e => isReused(e, counts));
        const issueCount = new Set([...weakEntries, ...reusedEntries].map(e => e.id)).size;
        const score = computeScore();

        setText("stat-total", total);
        setText("stat-strong", strongCount);
        setText("stat-alert", weakEntries.length);
        setText("stat-reused", reusedEntries.length);

        setText("security-score-val", score === null ? "—" : `${score}%`);
        setText("home-stat-total", total);
        setText("home-stat-score", score === null ? "—" : `${score}%`);
        setText("home-stat-issues", issueCount);

        const issuesTile = $("home-issues-tile");
        if (issuesTile) issuesTile.classList.toggle("has-issues", issueCount > 0);

        const scoreColor = score === null ? "var(--text-dim)"
            : score >= 80 ? "var(--state-success)"
            : score >= 50 ? "var(--state-warning)"
            : "var(--state-danger)";

        const homeScore = $("home-stat-score");
        if (homeScore) homeScore.style.color = scoreColor;

        const circle = $("score-progress-circle");
        if (circle) {
            const circumference = 2 * Math.PI * circle.r.baseVal.value;
            circle.style.strokeDasharray = `${circumference} ${circumference}`;
            circle.style.strokeDashoffset = circumference - ((score || 0) / 100) * circumference;
            circle.style.stroke = scoreColor;
        }

        setText("security-score-summary",
            score === null ? "Ajoutez des accès pour obtenir votre indice de sécurité."
            : issueCount === 0 ? "Aucun problème détecté : tous vos mots de passe sont uniques et suffisamment robustes."
            : `${issueCount} accès ${issueCount > 1 ? "méritent" : "mérite"} votre attention : remplacez les mots de passe faibles ou réutilisés pour faire remonter l'indice.`);

        const weakListEl = $("dashboard-weak-list");
        if (weakListEl) {
            weakListEl.innerHTML = weakEntries.length === 0
                ? '<div class="audit-ok">✓ Aucun mot de passe faible détecté.</div>'
                : issueRowsHtml(weakEntries, e => `${e.user} · ${e.entropy} bits`, "Renforcer");
        }

        const reusedListEl = $("dashboard-reused-list");
        if (reusedListEl) {
            reusedListEl.innerHTML = reusedEntries.length === 0
                ? '<div class="audit-ok">✓ Aucun mot de passe réutilisé sur plusieurs services.</div>'
                : issueRowsHtml(reusedEntries, e => `Partagé par ${counts.get(e.password)} accès`, "Changer");
        }

        const recentEl = $("home-recent-list");
        if (recentEl) {
            const time = (value) => new Date(value).getTime() || 0;
            const recent = [...vaultData]
                .sort((a, b) => Number(b.favorite) - Number(a.favorite) || time(b.updatedAt) - time(a.updatedAt))
                .slice(0, 4);

            $("home-recent").hidden = recent.length === 0;
            recentEl.innerHTML = recent.map(e => `
                <div class="quick-access-row">
                    <button type="button" class="quick-access-main" data-open-id="${escapeHtml(e.id)}">
                        <span class="vault-item-icon" aria-hidden="true">${escapeHtml(e.icon)}</span>
                        <span class="vault-item-meta">
                            <strong>${e.favorite ? '<span class="fav-mark">★</span> ' : ""}${escapeHtml(e.name)}</strong>
                            <small>${escapeHtml(e.user)}</small>
                        </span>
                    </button>
                    ${e.decryptError ? "" : `<button type="button" class="icon-btn" data-quick-copy="${escapeHtml(e.id)}" title="Copier le mot de passe">⧉ Copier</button>`}
                </div>
            `).join("");
        }
    }

    function openEntryById(id, edit) {
        const entry = vaultData.find(e => e.id === id);
        if (!entry) return;
        setFilter("all");
        if (searchInput) searchInput.value = "";
        if (searchClearBtn) searchClearBtn.classList.remove("visible");
        revealedEntryId = null;
        selectedVaultId = entry.id;
        goToPage("vault");
        if (edit) openEditModal(entry);
    }

    // Délégation d'événements : aucun gestionnaire « onclick » en ligne
    // (ils sont bloqués par la CSP).
    document.addEventListener("click", event => {
        const editBtn = event.target.closest("[data-edit-id]");
        if (editBtn) return openEntryById(editBtn.dataset.editId, true);

        const openBtn = event.target.closest("[data-open-id]");
        if (openBtn) return openEntryById(openBtn.dataset.openId, false);

        const copyBtn = event.target.closest("[data-quick-copy]");
        if (copyBtn) {
            const entry = vaultData.find(e => e.id === copyBtn.dataset.quickCopy);
            if (entry) copyToClipboardSecure(entry.password, `Mot de passe « ${entry.name} » copié (effacé dans 30 s)`);
        }
    });

    /* =========================================================
       COMPTE : PROFIL, MOT DE PASSE MAÎTRE, SUPPRESSION
    ========================================================= */
    async function openAccountModal() {
        if (!currentUser) return;
        setText("account-since", "…");
        setText("account-kdf", `${vaultIterations.toLocaleString("fr-FR")} itérations PBKDF2`);
        $("account-kdf-hint").hidden = vaultIterations >= serverKdfIterations;
        openModal("account-modal", "[data-close-modal]");

        try {
            const account = await apiFetch("/api/account");
            setText("account-since", formatDate(account.createdAt));
        } catch {
            setText("account-since", "—");
        }
    }

    document.querySelectorAll("[data-action='account']").forEach(btn => {
        btn.addEventListener("click", openAccountModal);
    });

    $("open-change-password").addEventListener("click", () => {
        closeModal("account-modal");
        $("password-form").reset();
        $("pw-message").textContent = "";
        paintStrengthMeter("pw", "");
        openModal("password-modal", "#pw-current");
    });

    $("password-form").addEventListener("submit", async event => {
        event.preventDefault();
        const messageEl = $("pw-message");
        const current = $("pw-current").value;
        const next = $("pw-new").value;
        const confirm = $("pw-confirm").value;
        messageEl.textContent = "";

        if (next.length < 8 || next.length > 128) {
            messageEl.textContent = "Le nouveau mot de passe maître doit contenir entre 8 et 128 caractères.";
            return;
        }
        if (analyzePassword(next).level < 2) {
            messageEl.textContent = "Ce mot de passe est trop facile à deviner pour protéger votre coffre.";
            return;
        }
        if (next !== confirm) {
            messageEl.textContent = "Les deux saisies du nouveau mot de passe ne correspondent pas.";
            return;
        }
        if (!vaultKey || isLocked) {
            messageEl.textContent = "Le coffre est verrouillé.";
            return;
        }
        if (vaultData.some(e => e.decryptError)) {
            messageEl.textContent = "Certaines entrées sont illisibles avec la clé actuelle. Modifiez-les ou supprimez-les avant de changer de mot de passe maître.";
            return;
        }

        const submitBtn = $("pw-submit");
        setBusy(submitBtn, true, "Rechiffrement du coffre…");

        try {
            const email = currentUser.email;
            const authKey = await deriveAuthKey(current, email);

            // On vérifie l'ancien mot de passe avant le travail coûteux
            await apiFetch("/api/verify", { method: "POST", body: JSON.stringify({ authKey }) });

            // Liste à jour depuis le serveur, pour ne laisser aucune entrée
            // chiffrée avec l'ancienne clé.
            await loadVaultFromServer();
            if (vaultData.some(e => e.decryptError)) {
                throw new Error("Certaines entrées sont illisibles avec la clé actuelle. Rien n'a été modifié.");
            }

            const newSalt = bufToB64(crypto.getRandomValues(new Uint8Array(16)).buffer);
            const newIterations = Math.max(serverKdfIterations, vaultIterations);
            const newAuthKey = await deriveAuthKey(next, email);
            const newKey = await deriveVaultKey(next, newSalt, newIterations);

            const entries = [];
            for (const entry of vaultData) {
                entries.push({ id: entry.id, ...(await encryptEntrySecrets(entry, newKey)) });
            }

            const result = await apiFetch("/api/account/password", {
                method: "POST",
                body: JSON.stringify({
                    authKey,
                    newAuthKey,
                    newVaultSalt: newSalt,
                    kdfIterations: newIterations,
                    entries
                })
            });

            authToken = result.token;
            vaultSalt = result.vaultSalt;
            vaultIterations = result.kdfIterations;
            vaultKey = newKey;

            closeModal("password-modal");
            $("password-form").reset();
            refreshAllViews();
            showToast("Mot de passe maître changé — coffre rechiffré, autres sessions déconnectées");
        } catch (error) {
            if (!authToken) return;
            messageEl.textContent = error.status === 403
                ? "Mot de passe maître actuel incorrect."
                : error.message;
        } finally {
            setBusy(submitBtn, false);
        }
    });

    $("open-delete-account-modal").addEventListener("click", () => {
        closeModal("account-modal");
        $("delete-account-form").reset();
        $("delete-account-message").textContent = "";
        openModal("delete-account-modal", "#delete-account-password");
    });

    $("delete-account-form").addEventListener("submit", async event => {
        event.preventDefault();
        const messageEl = $("delete-account-message");
        const password = $("delete-account-password").value;
        const confirmBtn = $("confirm-delete-account");
        messageEl.textContent = "";

        if (!password || !currentUser) return;

        setBusy(confirmBtn, true, "Suppression…");
        try {
            const authKey = await deriveAuthKey(password, currentUser.email);
            await apiFetch("/api/account", {
                method: "DELETE",
                body: JSON.stringify({ authKey })
            });

            logout({ silent: true });
            showToast("Compte et coffre supprimés définitivement.");
        } catch (error) {
            if (!authToken) return;
            messageEl.textContent = error.status === 403 ? "Mot de passe maître incorrect." : error.message;
        } finally {
            setBusy(confirmBtn, false);
        }
    });

    /* =========================================================
       VISUALISATION 3D (THREE.JS r128)
       Coffre en acier à reflets (environnement procédural), porte
       circulaire à volant, socle holographique, orbites et particules.
       Un clic sur le coffre ouvre ou referme la porte.
       Ne tourne que lorsque la page d'accueil est réellement visible.
    ========================================================= */
    function initThreeVaultVisualization() {
        const container = $("three-container");
        if (!container || typeof THREE === "undefined") return;

        try {
            const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
            const homePage = $("home");

            /* ---------- Rendu ---------- */
            const scene = new THREE.Scene();
            const camera = new THREE.PerspectiveCamera(38, 1, 0.1, 100);
            camera.position.set(0, 0.7, 12.4);
            camera.lookAt(0, -0.15, 0);

            const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: "high-performance" });
            renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
            renderer.outputEncoding = THREE.sRGBEncoding;
            renderer.toneMapping = THREE.ACESFilmicToneMapping;
            renderer.toneMappingExposure = 1.05;
            container.appendChild(renderer.domElement);

            /* ---------- Environnement procédural (reflets métalliques) ----------
               Un petit « studio » de panneaux lumineux, converti en carte
               d'environnement : c'est lui qui donne l'aspect acier brossé,
               sans aucun fichier image à télécharger. */
            const envScene = new THREE.Scene();
            const panel = (color, intensity, w, h, position) => {
                const mesh = new THREE.Mesh(
                    new THREE.PlaneGeometry(w, h),
                    new THREE.MeshBasicMaterial({
                        color: new THREE.Color(color).multiplyScalar(intensity),
                        side: THREE.DoubleSide
                    })
                );
                mesh.position.copy(position);
                mesh.lookAt(0, 0, 0);
                envScene.add(mesh);
            };
            envScene.add(new THREE.Mesh(
                new THREE.SphereGeometry(40, 16, 12),
                new THREE.MeshBasicMaterial({ color: 0x03060d, side: THREE.BackSide })
            ));
            panel(0xdfeaff, 4.0, 14, 8, new THREE.Vector3(0, 16, 6));     // plafonnier
            panel(0x00e5ff, 3.2, 4, 14, new THREE.Vector3(-18, 2, 6));    // cyan, à gauche
            panel(0x4f6bff, 3.6, 5, 14, new THREE.Vector3(18, 0, 8));     // bleu, à droite
            panel(0x8b5cf6, 3.0, 12, 5, new THREE.Vector3(6, -14, 10));   // violet, dessous
            panel(0xffffff, 0.9, 6, 3, new THREE.Vector3(3, 6, 20));      // face avant douce

            const pmrem = new THREE.PMREMGenerator(renderer);
            scene.environment = pmrem.fromScene(envScene, 0.035).texture;
            pmrem.dispose();

            const keyLight = new THREE.DirectionalLight(0xffffff, 0.9);
            keyLight.position.set(4, 7, 8);
            scene.add(keyLight);

            const cyanLight = new THREE.PointLight(0x00f0ff, 2.2, 22);
            cyanLight.position.set(-5, 1.5, 5);
            scene.add(cyanLight);

            const violetLight = new THREE.PointLight(0x7c5cff, 1.6, 22);
            violetLight.position.set(5.5, -2, 4);
            scene.add(violetLight);

            /* ---------- Textures générées (halos, particules, socle) ---------- */
            function canvasTexture(size, draw) {
                const canvas = document.createElement("canvas");
                canvas.width = canvas.height = size;
                draw(canvas.getContext("2d"), size);
                const texture = new THREE.CanvasTexture(canvas);
                texture.encoding = THREE.sRGBEncoding;
                return texture;
            }

            const glowTexture = canvasTexture(128, (ctx, s) => {
                const g = ctx.createRadialGradient(s / 2, s / 2, 0, s / 2, s / 2, s / 2);
                g.addColorStop(0, "rgba(255,255,255,1)");
                g.addColorStop(0.25, "rgba(255,255,255,0.45)");
                g.addColorStop(0.6, "rgba(255,255,255,0.08)");
                g.addColorStop(1, "rgba(255,255,255,0)");
                ctx.fillStyle = g;
                ctx.fillRect(0, 0, s, s);
            });

            const platformTexture = canvasTexture(1024, (ctx, s) => {
                const c = s / 2;
                const g = ctx.createRadialGradient(c, c, 0, c, c, c);
                g.addColorStop(0, "rgba(0,240,255,0.30)");
                g.addColorStop(0.45, "rgba(40,110,255,0.10)");
                g.addColorStop(1, "rgba(0,0,0,0)");
                ctx.fillStyle = g;
                ctx.fillRect(0, 0, s, s);

                // Anneaux concentriques
                [0.30, 0.46, 0.62, 0.78, 0.92].forEach((r, i) => {
                    ctx.beginPath();
                    ctx.arc(c, c, c * r, 0, Math.PI * 2);
                    ctx.strokeStyle = `rgba(0,240,255,${0.55 - i * 0.09})`;
                    ctx.lineWidth = i === 2 ? 3 : 1.5;
                    ctx.stroke();
                });

                // Graduations
                for (let i = 0; i < 72; i++) {
                    const a = (i / 72) * Math.PI * 2;
                    const long = i % 6 === 0;
                    const r1 = c * 0.80;
                    const r2 = c * (long ? 0.87 : 0.83);
                    ctx.beginPath();
                    ctx.moveTo(c + Math.cos(a) * r1, c + Math.sin(a) * r1);
                    ctx.lineTo(c + Math.cos(a) * r2, c + Math.sin(a) * r2);
                    ctx.strokeStyle = `rgba(120,200,255,${long ? 0.7 : 0.3})`;
                    ctx.lineWidth = long ? 3 : 1.5;
                    ctx.stroke();
                }

                // Arcs en pointillés
                ctx.setLineDash([26, 18]);
                ctx.beginPath();
                ctx.arc(c, c, c * 0.54, 0, Math.PI * 2);
                ctx.strokeStyle = "rgba(99,102,241,0.55)";
                ctx.lineWidth = 4;
                ctx.stroke();
            });

            function glowSprite(color, scale, opacity) {
                const sprite = new THREE.Sprite(new THREE.SpriteMaterial({
                    map: glowTexture,
                    color,
                    transparent: true,
                    opacity,
                    blending: THREE.AdditiveBlending,
                    depthWrite: false,
                    toneMapped: false
                }));
                sprite.scale.setScalar(scale);
                return sprite;
            }

            /* ---------- Matériaux ---------- */
            const steelDark = new THREE.MeshStandardMaterial({ color: 0x0b1730, metalness: 0.9, roughness: 0.38, envMapIntensity: 1.0 });
            const steelDoor = new THREE.MeshStandardMaterial({ color: 0x14274a, metalness: 0.95, roughness: 0.27, envMapIntensity: 1.1 });
            const steelInset = new THREE.MeshStandardMaterial({ color: 0x050a16, metalness: 0.7, roughness: 0.62, envMapIntensity: 0.55 });
            const chrome = new THREE.MeshStandardMaterial({ color: 0xb9c9e6, metalness: 1, roughness: 0.14, envMapIntensity: 1.25 });
            const neonCyan = new THREE.MeshBasicMaterial({ color: 0x35f3ff, toneMapped: false });
            const neonBlue = new THREE.MeshBasicMaterial({ color: 0x5b8cff, toneMapped: false });

            /* ---------- Coffre ---------- */
            const world = new THREE.Group();   // parallaxe souris
            scene.add(world);
            const vaultGroup = new THREE.Group();
            world.add(vaultGroup);

            function roundedRectShape(w, h, r) {
                const x = -w / 2, y = -h / 2;
                const shape = new THREE.Shape();
                shape.moveTo(x + r, y);
                shape.lineTo(x + w - r, y);
                shape.quadraticCurveTo(x + w, y, x + w, y + r);
                shape.lineTo(x + w, y + h - r);
                shape.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
                shape.lineTo(x + r, y + h);
                shape.quadraticCurveTo(x, y + h, x, y + h - r);
                shape.lineTo(x, y + r);
                shape.quadraticCurveTo(x, y, x + r, y);
                return shape;
            }

            function roundedSlab(w, h, depth, radius, bevel) {
                const geo = new THREE.ExtrudeGeometry(roundedRectShape(w, h, radius), {
                    depth,
                    bevelEnabled: bevel > 0,
                    bevelThickness: bevel,
                    bevelSize: bevel,
                    bevelSegments: 4,
                    curveSegments: 10
                });
                geo.translate(0, 0, -depth / 2);
                return geo;
            }

            // Disque orienté vers l'avant (axe Z)
            function disc(radiusTop, radiusBottom, height, segments = 64) {
                const geo = new THREE.CylinderGeometry(radiusTop, radiusBottom, height, segments);
                geo.rotateX(Math.PI / 2);
                return geo;
            }

            const BODY_W = 3.2, BODY_H = 3.5, BODY_D = 2.1;
            const FRONT = BODY_D / 2 + 0.09;   // plan de la face avant (biseau compris)

            vaultGroup.add(new THREE.Mesh(roundedSlab(BODY_W, BODY_H, BODY_D, 0.26, 0.09), steelDark));

            // Cadre en creux de la façade
            const facade = new THREE.Mesh(roundedSlab(2.78, 3.08, 0.05, 0.2, 0.012), steelInset);
            facade.position.z = FRONT + 0.012;
            vaultGroup.add(facade);

            // Liseré lumineux autour du cadre
            const facadeLine = new THREE.LineLoop(
                new THREE.BufferGeometry().setFromPoints(roundedRectShape(2.9, 3.2, 0.24).getPoints(12)),
                new THREE.LineBasicMaterial({ color: 0x00f0ff, transparent: true, opacity: 0.55, toneMapped: false })
            );
            facadeLine.position.z = FRONT + 0.02;
            vaultGroup.add(facadeLine);

            // Porte circulaire
            const DOOR_Y = -0.08;
            const HINGE_X = -1.14;   // bord gauche de la porte : axe d'ouverture

            // Le pivot est placé sur les charnières ; la porte tourne autour.
            const doorPivot = new THREE.Group();
            doorPivot.position.set(HINGE_X, DOOR_Y, FRONT + 0.04);
            vaultGroup.add(doorPivot);

            const doorGroup = new THREE.Group();
            doorGroup.position.x = -HINGE_X;
            doorPivot.add(doorGroup);

            // Joint lumineux : solidaire du coffre, il reste en place porte ouverte
            const seam = new THREE.Mesh(
                new THREE.TorusGeometry(1.2, 0.022, 12, 96),
                new THREE.MeshBasicMaterial({ color: 0x35f3ff, toneMapped: false })
            );
            seam.position.set(0, DOOR_Y, FRONT + 0.066);
            vaultGroup.add(seam);

            // Intérieur du coffre (visible porte ouverte) : une texture en
            // dégradé donne l'illusion de profondeur.
            const cavityTexture = canvasTexture(512, (ctx, size) => {
                const c = size / 2;
                const g = ctx.createRadialGradient(c, c * 0.92, 0, c, c, c);
                g.addColorStop(0, "#061a38");
                g.addColorStop(0.3, "#030c1c");
                g.addColorStop(0.75, "#01050c");
                g.addColorStop(1, "#000205");
                ctx.fillStyle = g;
                ctx.fillRect(0, 0, size, size);

                // Parois : anneaux de plus en plus serrés vers le fond
                [0.9, 0.74, 0.6, 0.48, 0.38].forEach((r, i) => {
                    ctx.beginPath();
                    ctx.arc(c, c, c * r, 0, Math.PI * 2);
                    ctx.strokeStyle = `rgba(0,240,255,${0.34 - i * 0.05})`;
                    ctx.lineWidth = 3 - i * 0.4;
                    ctx.stroke();
                });

                // Étagères
                ctx.fillStyle = "rgba(90,150,255,0.22)";
                ctx.fillRect(c * 0.42, c * 1.3, c * 1.16, 5);
                ctx.fillRect(c * 0.5, c * 0.72, c * 1.0, 4);
            });
            const cavity = new THREE.Mesh(
                new THREE.CircleGeometry(1.12, 64),
                new THREE.MeshBasicMaterial({ map: cavityTexture, toneMapped: false })
            );
            cavity.position.set(0, DOOR_Y, FRONT + 0.064);   // juste devant le cadre de façade
            vaultGroup.add(cavity);

            // Cœur de données : sort du coffre quand la porte s'ouvre
            const core = new THREE.Group();
            core.position.set(0, DOOR_Y, FRONT + 0.1);
            core.scale.setScalar(0.001);
            core.visible = false;
            vaultGroup.add(core);

            const coreShell = new THREE.Mesh(
                new THREE.IcosahedronGeometry(0.42, 0),
                new THREE.MeshBasicMaterial({ color: 0x7df9ff, wireframe: true, transparent: true, opacity: 0.9, toneMapped: false })
            );
            core.add(coreShell);

            const coreGem = new THREE.Mesh(
                new THREE.OctahedronGeometry(0.22, 0),
                new THREE.MeshStandardMaterial({
                    color: 0x9af7ff, emissive: 0x00d5ff, emissiveIntensity: 1.4,
                    metalness: 0.2, roughness: 0.15, flatShading: true
                })
            );
            core.add(coreGem);

            const coreGlow = glowSprite(0x35f3ff, 1.5, 0);
            core.add(coreGlow);

            const coreLight = new THREE.PointLight(0x35f3ff, 0, 7);
            coreLight.position.set(0, DOOR_Y, FRONT + 0.9);
            vaultGroup.add(coreLight);

            const doorPlate = new THREE.Mesh(disc(1.1, 1.14, 0.24), steelDoor);
            doorPlate.position.z = 0.12;
            doorGroup.add(doorPlate);

            // Dos de la porte (visible une fois ouverte) : plaque mate et verrous
            const doorBack = new THREE.Mesh(disc(1.08, 1.08, 0.03), steelInset);
            doorBack.position.z = -0.016;
            doorGroup.add(doorBack);

            const backRing = new THREE.Mesh(new THREE.TorusGeometry(0.7, 0.03, 10, 64), chrome);
            backRing.position.z = -0.035;
            doorGroup.add(backRing);

            const doorRim = new THREE.Mesh(new THREE.TorusGeometry(1.08, 0.055, 16, 96), chrome);
            doorRim.position.z = 0.24;
            doorGroup.add(doorRim);

            const doorStep = new THREE.Mesh(disc(0.74, 0.8, 0.1), steelDark);
            doorStep.position.z = 0.29;
            doorGroup.add(doorStep);

            const innerRing = new THREE.Mesh(new THREE.TorusGeometry(0.76, 0.014, 10, 80), neonBlue);
            innerRing.position.z = 0.345;
            doorGroup.add(innerRing);

            // Boulons (une seule géométrie instanciée)
            const BOLTS = 14;
            const bolts = new THREE.InstancedMesh(disc(0.05, 0.058, 0.07, 6), chrome, BOLTS);
            const boltMatrix = new THREE.Matrix4();
            for (let i = 0; i < BOLTS; i++) {
                const a = (i / BOLTS) * Math.PI * 2;
                boltMatrix.makeRotationZ(a);
                boltMatrix.setPosition(Math.cos(a) * 0.93, Math.sin(a) * 0.93, 0.26);
                bolts.setMatrixAt(i, boltMatrix);
            }
            doorGroup.add(bolts);

            // Volant de manœuvre
            const wheel = new THREE.Group();
            wheel.position.z = 0.5;
            doorGroup.add(wheel);

            wheel.add(new THREE.Mesh(new THREE.TorusGeometry(0.47, 0.045, 16, 64), chrome));
            for (let i = 0; i < 5; i++) {
                const spoke = new THREE.Mesh(new THREE.CylinderGeometry(0.026, 0.026, 0.47, 10), chrome);
                const a = (i / 5) * Math.PI * 2;
                spoke.position.set(Math.cos(a) * 0.235, Math.sin(a) * 0.235, 0);
                spoke.rotation.z = a - Math.PI / 2;
                wheel.add(spoke);
            }
            const hub = new THREE.Mesh(disc(0.13, 0.15, 0.2, 32), chrome);
            hub.position.z = -0.04;
            wheel.add(hub);

            const hubCore = new THREE.Mesh(new THREE.CircleGeometry(0.075, 32), neonCyan);
            hubCore.position.z = 0.065;
            wheel.add(hubCore);

            const axle = new THREE.Mesh(disc(0.07, 0.07, 0.2, 20), steelDark);
            axle.position.z = 0.38;
            doorGroup.add(axle);

            const hubGlow = glowSprite(0x00f0ff, 1.0, 0.6);
            hubGlow.position.z = 0.62;
            doorGroup.add(hubGlow);

            // Charnières
            [0.72, -0.72].forEach(y => {
                const hinge = new THREE.Mesh(roundedSlab(0.3, 0.46, 0.2, 0.06, 0.02), chrome);
                hinge.position.set(-1.26, y - 0.08, FRONT + 0.14);
                vaultGroup.add(hinge);
            });

            // Voyants d'état
            const leds = [];
            [0, 1, 2].forEach(i => {
                const led = new THREE.Mesh(
                    new THREE.CircleGeometry(0.04, 20),
                    new THREE.MeshBasicMaterial({ color: i === 2 ? 0x22e58b : 0x35f3ff, toneMapped: false })
                );
                led.position.set(1.14, 1.3 - i * 0.14, FRONT + 0.05);
                vaultGroup.add(led);
                leds.push(led);
            });

            // Pieds
            [[-1.15, -0.7], [1.15, -0.7], [-1.15, 0.7], [1.15, 0.7]].forEach(([x, z]) => {
                const foot = new THREE.Mesh(new THREE.CylinderGeometry(0.17, 0.2, 0.16, 24), chrome);
                foot.position.set(x, -BODY_H / 2 - 0.16, z);
                vaultGroup.add(foot);
            });

            /* ---------- Socle holographique ---------- */
            const PLATFORM_Y = -BODY_H / 2 - 0.3;
            const platform = new THREE.Mesh(
                new THREE.PlaneGeometry(9.5, 9.5),
                new THREE.MeshBasicMaterial({
                    map: platformTexture,
                    transparent: true,
                    blending: THREE.AdditiveBlending,
                    depthWrite: false,
                    toneMapped: false,
                    side: THREE.DoubleSide
                })
            );
            platform.rotation.x = -Math.PI / 2;
            platform.position.y = PLATFORM_Y;
            world.add(platform);

            const floorGlow = glowSprite(0x1d6bff, 9, 0.22);
            floorGlow.position.set(0, PLATFORM_Y + 0.6, -1);
            world.add(floorGlow);

            const backGlow = glowSprite(0x2563ff, 11, 0.28);
            backGlow.position.set(0, 0.2, -2.5);
            world.add(backGlow);

            /* ---------- Orbites et nœuds de données ---------- */
            const orbits = [];
            [
                { radius: 2.85, color: 0x00f0ff, tilt: [1.25, 0.25], speed: 0.42 },
                { radius: 3.3, color: 0x4f8bff, tilt: [1.05, -0.7], speed: -0.3 },
                { radius: 3.75, color: 0x8b6cff, tilt: [1.45, 0.9], speed: 0.22 }
            ].forEach((cfg, index) => {
                const holder = new THREE.Group();
                holder.rotation.set(cfg.tilt[0], cfg.tilt[1], 0);
                world.add(holder);

                const spinner = new THREE.Group();
                holder.add(spinner);

                spinner.add(new THREE.Mesh(
                    new THREE.TorusGeometry(cfg.radius, 0.011, 8, 160),
                    new THREE.MeshBasicMaterial({ color: cfg.color, transparent: true, opacity: 0.38, toneMapped: false })
                ));

                const nodeCount = index === 0 ? 2 : 1;
                for (let n = 0; n < nodeCount; n++) {
                    const a = (n / nodeCount) * Math.PI * 2 + index;
                    const node = new THREE.Mesh(
                        new THREE.SphereGeometry(0.065, 16, 12),
                        new THREE.MeshBasicMaterial({ color: 0xffffff, toneMapped: false })
                    );
                    node.position.set(Math.cos(a) * cfg.radius, Math.sin(a) * cfg.radius, 0);
                    node.add(glowSprite(cfg.color, 0.75, 0.95));
                    spinner.add(node);
                }

                orbits.push({ spinner, speed: cfg.speed });
            });

            /* ---------- Particules ---------- */
            const PARTICLES = 520;
            const positions = new Float32Array(PARTICLES * 3);
            const colors = new Float32Array(PARTICLES * 3);
            const palette = [new THREE.Color(0x35f3ff), new THREE.Color(0x5b8cff), new THREE.Color(0x9d7bff)];
            for (let i = 0; i < PARTICLES; i++) {
                // Répartition en coquille autour du coffre
                const radius = 4.2 + Math.random() * 6.5;
                const theta = Math.random() * Math.PI * 2;
                const phi = Math.acos(2 * Math.random() - 1);
                positions[i * 3] = radius * Math.sin(phi) * Math.cos(theta);
                positions[i * 3 + 1] = radius * Math.cos(phi) * 0.7;
                positions[i * 3 + 2] = radius * Math.sin(phi) * Math.sin(theta);

                const color = palette[i % palette.length];
                const brightness = 0.45 + Math.random() * 0.55;
                colors[i * 3] = color.r * brightness;
                colors[i * 3 + 1] = color.g * brightness;
                colors[i * 3 + 2] = color.b * brightness;
            }
            const particleGeo = new THREE.BufferGeometry();
            particleGeo.setAttribute("position", new THREE.BufferAttribute(positions, 3));
            particleGeo.setAttribute("color", new THREE.BufferAttribute(colors, 3));
            const particles = new THREE.Points(particleGeo, new THREE.PointsMaterial({
                map: glowTexture,
                size: 0.16,
                sizeAttenuation: true,
                vertexColors: true,
                transparent: true,
                opacity: 0.9,
                blending: THREE.AdditiveBlending,
                depthWrite: false,
                toneMapped: false
            }));
            scene.add(particles);

            /* ---------- Interaction ---------- */
            let mouseX = 0, mouseY = 0;
            let pointerX = 0, pointerY = 0, pointerMoved = false;
            window.addEventListener("mousemove", event => {
                mouseX = event.clientX / window.innerWidth - 0.5;
                mouseY = event.clientY / window.innerHeight - 0.5;
                pointerX = event.clientX;
                pointerY = event.clientY;
                pointerMoved = true;
            }, { passive: true });

            // Ouverture / fermeture au clic. Le conteneur 3D laisse passer
            // les clics (pointer-events: none) pour ne jamais masquer les
            // boutons de la page : on teste donc nous-mêmes, par lancer de
            // rayon, si le clic tombe sur le coffre.
            const raycaster = new THREE.Raycaster();
            const pointerNdc = new THREE.Vector2();
            const INTERACTIVE = "button, a, input, select, textarea, label, .modal-overlay";
            let doorTarget = 0;     // 0 = fermé, 1 = ouvert
            let doorProgress = 0;

            function hitsVault(clientX, clientY) {
                const rect = renderer.domElement.getBoundingClientRect();
                if (!rect.width || !rect.height) return false;
                if (clientX < rect.left || clientX > rect.right || clientY < rect.top || clientY > rect.bottom) return false;
                pointerNdc.set(
                    ((clientX - rect.left) / rect.width) * 2 - 1,
                    -((clientY - rect.top) / rect.height) * 2 + 1
                );
                raycaster.setFromCamera(pointerNdc, camera);
                return raycaster.intersectObject(vaultGroup, true).length > 0;
            }

            document.addEventListener("click", event => {
                if (!isVisible()) return;
                if (event.target.closest && event.target.closest(INTERACTIVE)) return;
                if (!hitsVault(event.clientX, event.clientY)) return;

                doorTarget = doorTarget === 1 ? 0 : 1;
                if (reduceMotion) doorProgress = doorTarget;
                wake();
            });

            const isVisible = () =>
                !document.hidden &&
                appContainer.classList.contains("visible") &&
                homePage.classList.contains("active") &&
                container.clientWidth > 0;

            function resize() {
                const w = container.clientWidth;
                const h = container.clientHeight;
                if (!w || !h) return;
                camera.aspect = w / h;
                camera.updateProjectionMatrix();
                renderer.setSize(w, h, false);
            }

            /* ---------- Animation (indépendante de la fréquence d'affichage) ---------- */
            const BASE_YAW = -0.5;
            const BASE_PITCH = 0.1;
            const clock = new THREE.Clock();
            let elapsed = reduceMotion ? 4 : 0;
            let frameId = null;

            world.rotation.set(BASE_PITCH, BASE_YAW, 0);

            function renderFrame() {
                const dt = Math.min(clock.getDelta(), 0.05);
                elapsed += dt;
                const t = elapsed;
                const ease = 1 - Math.exp(-dt * 3.2);

                // Entrée en scène
                const intro = Math.min(1, t / 1.4);
                const introEase = 1 - Math.pow(1 - intro, 3);
                world.scale.setScalar(0.86 + 0.14 * introEase);

                // Parallaxe + léger balancement
                const targetYaw = BASE_YAW + mouseX * 0.55 + Math.sin(t * 0.35) * 0.12;
                const targetPitch = BASE_PITCH + mouseY * 0.22 + Math.cos(t * 0.28) * 0.03;
                world.rotation.y += (targetYaw - world.rotation.y) * ease;
                world.rotation.x += (targetPitch - world.rotation.x) * ease;

                // Lévitation
                vaultGroup.position.y = Math.sin(t * 0.9) * 0.07;

                // Le volant tourne par à-coups, comme une combinaison
                const cycle = t % 6;
                const turn = cycle < 1.6 ? (1 - Math.cos((cycle / 1.6) * Math.PI)) / 2 : 1;

                // Ouverture : le volant tourne, la porte pivote, le cœur sort.
                if (doorProgress !== doorTarget) {
                    const step = dt / 1.7;
                    doorProgress = doorTarget > doorProgress
                        ? Math.min(doorTarget, doorProgress + step)
                        : Math.max(doorTarget, doorProgress - step);
                }
                const smooth = (x) => {
                    const v = Math.min(1, Math.max(0, x));
                    return v * v * (3 - 2 * v);
                };
                const unlock = smooth(doorProgress / 0.34);
                const swing = smooth((doorProgress - 0.28) / 0.72);
                const reveal = smooth((doorProgress - 0.55) / 0.45);

                wheel.rotation.z = -(Math.floor(t / 6) + turn) * (Math.PI * 0.8) - unlock * Math.PI * 2.5;
                doorPivot.rotation.y = -swing * 1.95;

                core.visible = reveal > 0.001;
                core.scale.setScalar(Math.max(0.001, reveal));
                core.position.z = FRONT + 0.1 + reveal * 0.85;
                core.position.y = DOOR_Y + reveal * 0.08 + Math.sin(t * 1.6) * 0.04 * reveal;
                coreShell.rotation.set(t * 0.5, t * 0.8, 0);
                coreGem.rotation.set(-t * 0.9, t * 1.3, 0);
                coreGlow.material.opacity = reveal * (0.4 + 0.15 * Math.sin(t * 2.6));
                coreLight.intensity = reveal * 2.2;

                // Survol : curseur « main » quand la souris est sur le coffre
                if (pointerMoved) {
                    pointerMoved = false;
                    homePage.style.cursor = hitsVault(pointerX, pointerY) ? "pointer" : "";
                }

                // Pulsations lumineuses
                const pulse = 0.5 + 0.5 * Math.sin(t * 2.2);
                hubGlow.material.opacity = 0.4 + pulse * 0.3;
                hubGlow.scale.setScalar(0.9 + pulse * 0.25);
                seam.material.color.setHSL(0.51, 1, 0.52 + pulse * 0.14 + swing * 0.12);
                facadeLine.material.opacity = 0.35 + pulse * 0.3;
                leds.forEach((led, i) => {
                    led.scale.setScalar(Math.sin(t * 3 + i * 1.4) > -0.6 ? 1 : 0.55);
                });

                platform.rotation.z = t * 0.07;
                orbits.forEach(orbit => { orbit.spinner.rotation.z = t * orbit.speed; });
                particles.rotation.y = t * 0.018;
                particles.rotation.x = Math.sin(t * 0.1) * 0.05;

                renderer.render(scene, camera);
            }

            function loop() {
                frameId = null;
                if (!isVisible()) return; // la boucle s'arrête ; elle reprendra via wake()
                renderFrame();
                if (!reduceMotion) frameId = requestAnimationFrame(loop);
            }

            function wake() {
                if (frameId !== null) return;
                clock.getDelta(); // ne pas compter le temps passé en pause
                frameId = requestAnimationFrame(() => {
                    resize();
                    loop();
                });
            }

            window.addEventListener("resize", () => {
                resize();
                wake();
            });
            document.addEventListener("visibilitychange", wake);
            onHomeVisible = wake;
            wake();
        } catch (e) {
            console.warn("Three.js initialization failed :", e);
        }
    }

    // Un message d'erreur de formulaire doit toujours être visible, même
    // quand la fenêtre modale est plus haute que l'écran.
    document.querySelectorAll(".form-feedback").forEach(el => {
        new MutationObserver(() => {
            if (el.textContent) el.scrollIntoView({ block: "nearest" });
        }).observe(el, { childList: true, characterData: true, subtree: true });
    });

    /* =========================================================
       INITIALISATION
    ========================================================= */
    setAuthMode("login");
    setFilter("all");
    checkServerStatus();
    initThreeVaultVisualization();
})();
