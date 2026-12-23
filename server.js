"use strict";
/* ============================================================
   Serveur de synchronisation Horus (un seul praticien)
   - Node.js (>= 20) + PostgreSQL
   - Variables d'environnement :
       DATABASE_URL (ou POSTGRESQL_ADDON_URI) : adresse de la base PostgreSQL
       JWT_SECRET      : texte secret long et aléatoire (32 caractères minimum)
       SETUP_CODE      : code secret pour créer le compte administrateur la première fois
                         (il sert aussi à récupérer l'accès administrateur : garde-le secret)
       MAX_USERS       : nombre maximum de praticiens (20 par défaut)
       PG_POOL_MAX     : connexions simultanées à la base (3 par défaut : adapté aux petits plans)
       ALLOWED_ORIGIN  : adresse de l'application, ex. https://mon-site.netlify.app
                         (plusieurs adresses possibles, séparées par des virgules)
       PORT            : fourni par l'hébergeur
       PGSSL=1         : seulement si ton hébergeur impose une connexion SSL à la base
   ============================================================ */
const http = require("http");
const crypto = require("crypto");

const COLLECTIONS = new Set(["patients", "agenda", "plages", "closures", "exerciseCatalog", "meta", "athEntries"]);
const ATH_PATIENT_KEYS = ["id", "name", "createdAt", "updatedAt", "dob", "sex", "weightKg", "heightCm", "measurements", "leverArms", "program", "tests"];
const MAX_ATH_DOC = 512 * 1024, MAX_ATHLETES = 20;
function redactPatient(d){ const o = {}; if(d && typeof d === "object") ATH_PATIENT_KEYS.forEach(function(k){ if(d[k] !== undefined) o[k] = d[k]; }); return o; }
const ID_RE = /^[\w-]{1,80}$/;
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/;
const MAX_BODY = 12 * 1024 * 1024, MAX_DOC = 4 * 1024 * 1024, MAX_BATCH = 100;
const TOKEN_MS = 30 * 24 * 3600 * 1000, INVITE_MS = 7 * 24 * 3600 * 1000, ATH_TOKEN_MS = 365 * 24 * 3600 * 1000;
const CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";   // sans I, L, O, 0, 1 (confusions)

function b64u(s){ return Buffer.from(s).toString("base64url"); }
function sign(payload, secret){
  const body = b64u(JSON.stringify(payload));
  return body + "." + crypto.createHmac("sha256", secret).update(body).digest("base64url");
}
function verify(token, secret){
  if(typeof token !== "string") return null;
  const i = token.indexOf(".");
  if(i < 1) return null;
  const body = token.slice(0, i), mac = Buffer.from(token.slice(i + 1)), exp = Buffer.from(crypto.createHmac("sha256", secret).update(body).digest("base64url"));
  if(mac.length !== exp.length || !crypto.timingSafeEqual(mac, exp)) return null;
  try{
    const p = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    return (p && p.exp && p.exp > Date.now()) ? p : null;
  }catch(e){ return null; }
}
function hashPassword(pw){
  const salt = crypto.randomBytes(16);
  return "scrypt$" + salt.toString("base64") + "$" + crypto.scryptSync(pw, salt, 64).toString("base64");
}
function checkPassword(pw, stored){
  const p = String(stored).split("$");
  if(p[0] !== "scrypt" || p.length !== 3) return false;
  const exp = Buffer.from(p[2], "base64"), h = crypto.scryptSync(pw, Buffer.from(p[1], "base64"), 64);
  return h.length === exp.length && crypto.timingSafeEqual(h, exp);
}
function newCode(){
  let c = "";
  for(let i = 0; i < 12; i++){ c += CODE_ALPHABET[crypto.randomInt(CODE_ALPHABET.length)]; if(i % 4 === 3 && i < 11) c += "-"; }
  return c;
}
function normCode(c){ return String(c || "").toUpperCase().replace(/[^A-Z0-9]/g, ""); }
function safeEq(a, b){
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

async function initDb(pool){
  await pool.query("CREATE TABLE IF NOT EXISTS users (id SERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, pass TEXT NOT NULL, created_at TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'praticien', active BOOLEAN NOT NULL DEFAULT true, token_ver INTEGER NOT NULL DEFAULT 0, last_login TEXT, last_seen TEXT)");
  // Mise à niveau depuis la première version du serveur (comptes sans rôle) : on ajoute les colonnes manquantes.
  const cols = [["display_name", "TEXT"], ["role", "TEXT NOT NULL DEFAULT 'praticien'"], ["active", "BOOLEAN NOT NULL DEFAULT true"], ["token_ver", "INTEGER NOT NULL DEFAULT 0"], ["last_login", "TEXT"], ["last_seen", "TEXT"]];
  for(const c of cols){ try{ await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS " + c[0] + " " + c[1]); }catch(e){ /* déjà présente */ } }
  // Accès athlète (ajout) : un compte athlète est rattaché à un praticien (owner_id) et à une seule fiche patient (patient_id).
  for(const c of [["owner_id", "INTEGER"], ["patient_id", "TEXT"]]){ try{ await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS " + c[0] + " " + c[1]); }catch(e){ /* déjà présente */ } }
  const adm = await pool.query("SELECT COUNT(*) AS n FROM users WHERE role = 'admin'");
  const tot = await pool.query("SELECT MIN(id) AS m, COUNT(*) AS n FROM users");
  if(Number(adm.rows[0].n) === 0 && Number(tot.rows[0].n) > 0){ await pool.query("UPDATE users SET role = 'admin' WHERE id = $1", [tot.rows[0].m]); console.log("Mise à niveau : le premier compte devient administrateur."); }
  await pool.query("CREATE TABLE IF NOT EXISTS invites (id SERIAL PRIMARY KEY, code_hash TEXT UNIQUE NOT NULL, email TEXT NOT NULL, kind TEXT NOT NULL, user_id INTEGER, expires_at TEXT NOT NULL, used BOOLEAN NOT NULL DEFAULT false, created_by INTEGER, created_at TEXT NOT NULL)");
  try{ await pool.query("ALTER TABLE invites ADD COLUMN IF NOT EXISTS payload TEXT"); }catch(e){ /* déjà présente */ }
  await pool.query("CREATE TABLE IF NOT EXISTS docs (user_id INTEGER NOT NULL, c TEXT NOT NULL, id TEXT NOT NULL, data JSONB, updated_at TEXT NOT NULL, deleted BOOLEAN NOT NULL DEFAULT false, rev BIGINT NOT NULL, PRIMARY KEY (user_id, c, id))");
  await pool.query("CREATE INDEX IF NOT EXISTS docs_rev_idx ON docs (user_id, rev)");
  await pool.query("CREATE TABLE IF NOT EXISTS rev_counter (id INTEGER PRIMARY KEY, v BIGINT NOT NULL)");
  const rc = await pool.query("SELECT COUNT(*) AS n FROM rev_counter");
  if(Number(rc.rows[0].n) === 0) await pool.query("INSERT INTO rev_counter (id, v) VALUES (1, 0)");
  await pool.query("CREATE TABLE IF NOT EXISTS ath_log (id BIGSERIAL PRIMARY KEY, owner_id INTEGER NOT NULL, doc_id TEXT NOT NULL, data TEXT, deleted BOOLEAN NOT NULL DEFAULT false, updated_at TEXT NOT NULL, received_at TEXT NOT NULL, accepted BOOLEAN NOT NULL)");
  await pool.query("CREATE INDEX IF NOT EXISTS ath_log_idx ON ath_log (owner_id, doc_id, id)");
  await pool.query("DELETE FROM ath_log WHERE received_at < $1", [new Date(Date.now() - 180 * 86400000).toISOString()]).catch(function(){});
  await pool.query("CREATE TABLE IF NOT EXISTS shares (owner_id INTEGER NOT NULL, grantee_id INTEGER NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (owner_id, grantee_id))");
  await pool.query("CREATE TABLE IF NOT EXISTS msgs (id SERIAL PRIMARY KEY, owner_id INTEGER NOT NULL, patient_id TEXT NOT NULL, side TEXT NOT NULL, name TEXT, text TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT, at TEXT NOT NULL)");
  await pool.query("CREATE INDEX IF NOT EXISTS msgs_thread ON msgs (owner_id, patient_id, id)");
  await pool.query("CREATE TABLE IF NOT EXISTS msg_read (owner_id INTEGER NOT NULL, patient_id TEXT NOT NULL, side TEXT NOT NULL, at TEXT NOT NULL, PRIMARY KEY (owner_id, patient_id, side))");
  await pool.query("CREATE TABLE IF NOT EXISTS msg_seen (owner_id INTEGER NOT NULL, patient_id TEXT NOT NULL, day TEXT NOT NULL, at TEXT NOT NULL, name TEXT, PRIMARY KEY (owner_id, patient_id, day))");
  await pool.query("CREATE TABLE IF NOT EXISTS pmsgs (id SERIAL PRIMARY KEY, from_id INTEGER NOT NULL, to_id INTEGER NOT NULL, name TEXT, text TEXT NOT NULL, kind TEXT NOT NULL, payload TEXT, at TEXT NOT NULL)");
  await pool.query("CREATE INDEX IF NOT EXISTS pmsgs_pair ON pmsgs (from_id, to_id, id)");
  await pool.query("CREATE TABLE IF NOT EXISTS pm_read (user_id INTEGER NOT NULL, peer_id INTEGER NOT NULL, at TEXT NOT NULL, PRIMARY KEY (user_id, peer_id))");
  await pool.query("CREATE TABLE IF NOT EXISTS audit (id SERIAL PRIMARY KEY, at TEXT NOT NULL, kind TEXT NOT NULL, email TEXT, ip TEXT, ok BOOLEAN NOT NULL)");
}

function createApp(pool, cfg){
  const fails = new Map();   // limitation des essais de connexion
  let writeChain = Promise.resolve();   // une seule écriture à la fois (numéro de version cohérent)

  async function audit(kind, email, ip, ok){
    try{
      await pool.query("INSERT INTO audit (at, kind, email, ip, ok) VALUES ($1, $2, $3, $4, $5)", [new Date().toISOString(), kind, String(email || "").slice(0, 120), String(ip || "").slice(0, 64), !!ok]);
      const m = await pool.query("SELECT MAX(id) AS m FROM audit");
      await pool.query("DELETE FROM audit WHERE id < $1", [Number(m.rows[0].m || 0) - 2000]);
    }catch(e){ console.error("audit:", e.message); }
  }
  function clientIp(req){ return String((req.headers["x-forwarded-for"] || req.socket.remoteAddress || "")).split(",")[0].trim(); }
  function originAllowed(origin){ return !!origin && cfg.origins.indexOf(origin) !== -1; }

  function send(req, res, code, obj){
    const body = JSON.stringify(obj);
    const h = { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Strict-Transport-Security": "max-age=31536000", "Content-Length": Buffer.byteLength(body) };
    const origin = req.headers.origin;
    if(originAllowed(origin)){ h["Access-Control-Allow-Origin"] = origin; h["Vary"] = "Origin"; }
    res.writeHead(code, h);
    res.end(body);
  }
  function fail(req, res, code, error, message){ send(req, res, code, { error: error, message: message }); }

  function readBody(req){
    return new Promise(function(resolve, reject){
      let size = 0; const chunks = [];
      req.on("data", function(c){ size += c.length; if(size > MAX_BODY){ reject({ code: 413, error: "trop_gros", message: "Envoi trop volumineux." }); req.destroy(); return; } chunks.push(c); });
      req.on("end", function(){
        try{ resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {}); }
        catch(e){ reject({ code: 400, error: "json_invalide", message: "Requête illisible." }); }
      });
      req.on("error", function(){ reject({ code: 400, error: "requete", message: "Requête interrompue." }); });
    });
  }
  async function authUser(req){
    const h = String(req.headers.authorization || "");
    const p = h.startsWith("Bearer ") ? verify(h.slice(7), cfg.secret) : null;
    if(!p) return null;
    const r = await pool.query("SELECT id, email, role, active, token_ver, last_seen, owner_id, patient_id FROM users WHERE id = $1", [p.u]);
    const u = r.rows[0];
    if(!u || !u.active || Number(u.token_ver) !== Number(p.v)) return null;
    const nowIso = new Date().toISOString();
    if(!u.last_seen || Date.parse(nowIso) - Date.parse(u.last_seen) > 10 * 60 * 1000) await pool.query("UPDATE users SET last_seen = $1 WHERE id = $2", [nowIso, u.id]);
    return { id: u.id, email: u.email, role: u.role, owner: u.owner_id, patient: u.patient_id };
  }
  function newToken(u, ms){ return sign({ u: u.id, v: Number(u.token_ver || 0), exp: Date.now() + (ms || TOKEN_MS) }, cfg.secret); }
  function codeHash(code){ return crypto.createHmac("sha256", cfg.secret).update(normCode(code)).digest("hex"); }
  async function createInvite(email, kind, userId, createdBy, payload){
    const code = newCode(), exp = new Date(Date.now() + INVITE_MS).toISOString();
    await pool.query("DELETE FROM invites WHERE used = false AND email = $1 AND kind = $2", [email, kind]);
    await pool.query("INSERT INTO invites (code_hash, email, kind, user_id, expires_at, used, created_by, created_at, payload) VALUES ($1, $2, $3, $4, $5, false, $6, $7, $8)", [codeHash(code), email, kind, userId || null, exp, createdBy || null, new Date().toISOString(), payload || null]);
    return { code: code, expiresAt: exp };
  }
  async function takeInvite(code, email, kind){
    const r = await pool.query("SELECT id, email, user_id, expires_at, used, payload FROM invites WHERE code_hash = $1 AND kind = $2", [codeHash(code), kind]);
    const inv = r.rows[0];
    if(!inv || inv.used || inv.expires_at < new Date().toISOString() || inv.email !== email) return null;
    return inv;
  }
  function checkLock(key){
    const f = fails.get(key);
    return !!(f && f.until && f.until > Date.now());
  }
  function addFail(key){
    const f = fails.get(key) || { n: 0, until: 0 };
    f.n++;
    if(f.n >= 5){ f.until = Date.now() + 15 * 60 * 1000; f.n = 0; }
    fails.set(key, f);
  }

  async function nextRev(){
    const r = await pool.query("UPDATE rev_counter SET v = v + 1 WHERE id = 1 RETURNING v");
    return Number(r.rows[0].v);
  }
  async function currentRev(){
    const r = await pool.query("SELECT v FROM rev_counter WHERE id = 1");
    return Number(r.rows[0].v);
  }

  async function handle(req, res){
    const url = new URL(req.url, "http://x"), path = url.pathname, ip = clientIp(req), origin = req.headers.origin;
    // CORS
    if(req.method === "OPTIONS"){
      if(originAllowed(origin)){
        res.writeHead(204, { "Access-Control-Allow-Origin": origin, "Vary": "Origin", "Access-Control-Allow-Methods": "GET, POST, OPTIONS", "Access-Control-Allow-Headers": "Content-Type, Authorization", "Access-Control-Max-Age": "600" });
      } else res.writeHead(403);
      res.end(); return;
    }
    if(path === "/health" && req.method === "GET"){ send(req, res, 200, { ok: true, version: 2 }); return; }
    if(origin && !originAllowed(origin)){ fail(req, res, 403, "origine_refusee", "Origine non autorisée."); return; }

    if(path === "/api/status" && req.method === "GET"){
      const r = await pool.query("SELECT COUNT(*) AS n FROM users");
      send(req, res, 200, { setupDone: Number(r.rows[0].n) > 0 }); return;
    }
    if(path === "/api/setup" && req.method === "POST"){
      const b = await readBody(req), key = "setup|" + ip;
      if(checkLock(key)){ fail(req, res, 429, "trop_d_essais", "Trop d'essais : réessaie dans 15 minutes."); return; }
      const n = Number((await pool.query("SELECT COUNT(*) AS n FROM users")).rows[0].n);
      if(n > 0){ fail(req, res, 409, "deja_configure", "Le serveur est déjà installé : connecte-toi, ou utilise un code d'invitation."); return; }
      if(!cfg.setupCode || !safeEq(b.setupCode || "", cfg.setupCode)){ addFail(key); await audit("setup", b.email, ip, false); fail(req, res, 403, "code_invalide", "Code d'installation incorrect."); return; }
      if(!EMAIL_RE.test(String(b.email || ""))){ fail(req, res, 400, "email_invalide", "Adresse e-mail invalide."); return; }
      if(typeof b.password !== "string" || b.password.length < 12){ fail(req, res, 400, "mot_de_passe_faible", "Le mot de passe doit contenir au moins 12 caractères."); return; }
      const email = String(b.email).trim().toLowerCase();
      const r = await pool.query("INSERT INTO users (email, pass, created_at, role, active, token_ver, last_login) VALUES ($1, $2, $3, 'admin', true, 0, $3) RETURNING id", [email, hashPassword(b.password), new Date().toISOString()]);
      await audit("setup", email, ip, true);
      send(req, res, 200, { token: newToken({ id: r.rows[0].id, token_ver: 0 }), email: email, role: "admin" }); return;
    }
    if(path === "/api/login" && req.method === "POST"){
      const b = await readBody(req), email = String(b.email || "").trim().toLowerCase(), key = "login|" + ip + "|" + email;
      if(checkLock(key)){ fail(req, res, 429, "trop_d_essais", "Trop d'essais : réessaie dans 15 minutes."); return; }
      const r = await pool.query("SELECT id, pass, role, active, token_ver FROM users WHERE email = $1", [email]);
      const ok = r.rows.length === 1 && typeof b.password === "string" && checkPassword(b.password, r.rows[0].pass);
      if(!ok){ addFail(key); await audit("login", email, ip, false); fail(req, res, 401, "identifiants_invalides", "E-mail ou mot de passe incorrect."); return; }
      if(!r.rows[0].active){ await audit("login-desactive", email, ip, false); fail(req, res, 403, "compte_desactive", "Ce compte est désactivé : contacte l'administrateur."); return; }
      fails.delete(key);
      await pool.query("UPDATE users SET last_login = $1 WHERE id = $2", [new Date().toISOString(), r.rows[0].id]);
      await audit("login", email, ip, true);
      send(req, res, 200, { token: newToken(r.rows[0], r.rows[0].role === "athlete" ? ATH_TOKEN_MS : undefined), email: email, role: r.rows[0].role }); return;
    }
    if((path === "/api/join" || path === "/api/reset") && req.method === "POST"){
      const b = await readBody(req), email = String(b.email || "").trim().toLowerCase(), kind = path === "/api/join" ? "join" : "reset", key = "code|" + ip;
      if(checkLock(key)){ fail(req, res, 429, "trop_d_essais", "Trop d'essais : réessaie dans 15 minutes."); return; }
      if(typeof b.password !== "string" || b.password.length < 12){ fail(req, res, 400, "mot_de_passe_faible", "Le mot de passe doit contenir au moins 12 caractères."); return; }
      const inv = await takeInvite(b.code, email, kind);
      if(!inv){ addFail(key); await audit(kind, email, ip, false); fail(req, res, 403, "code_invalide", "Code invalide, expiré ou déjà utilisé (vérifie aussi l'adresse e-mail)."); return; }
      let user;
      if(kind === "join"){
        if(!EMAIL_RE.test(email)){ fail(req, res, 400, "email_invalide", "Adresse e-mail invalide."); return; }
        const ex = await pool.query("SELECT id FROM users WHERE email = $1", [email]);
        if(ex.rows.length){ fail(req, res, 409, "deja_existant", "Un compte existe déjà avec cet e-mail : connecte-toi."); return; }
        const r = await pool.query("INSERT INTO users (email, pass, created_at, role, active, token_ver, last_login) VALUES ($1, $2, $3, 'praticien', true, 0, $3) RETURNING id", [email, hashPassword(b.password), new Date().toISOString()]);
        user = { id: r.rows[0].id, token_ver: 0, role: "praticien" };
      } else {
        const ur = await pool.query("SELECT id, role, token_ver FROM users WHERE id = $1", [inv.user_id]);
        if(!ur.rows.length){ fail(req, res, 403, "code_invalide", "Code invalide, expiré ou déjà utilisé."); return; }
        const ver = Number(ur.rows[0].token_ver) + 1;
        await pool.query("UPDATE users SET pass = $1, token_ver = $2, last_login = $3 WHERE id = $4", [hashPassword(b.password), ver, new Date().toISOString(), inv.user_id]);
        user = { id: inv.user_id, token_ver: ver, role: ur.rows[0].role };
      }
      await pool.query("UPDATE invites SET used = true WHERE id = $1", [inv.id]);
      fails.delete(key);
      await audit(kind, email, ip, true);
      send(req, res, 200, { token: newToken(user), email: email, role: user.role }); return;
    }
    if(path === "/api/athlete/join" && req.method === "POST"){
      const b = await readBody(req), email = String(b.email || "").trim().toLowerCase(), key = "code|" + ip;
      if(checkLock(key)){ fail(req, res, 429, "trop_d_essais", "Trop d'essais : réessaie dans 15 minutes."); return; }
      if(typeof b.password !== "string" || b.password.length < 12){ fail(req, res, 400, "mot_de_passe_faible", "Le mot de passe doit contenir au moins 12 caractères."); return; }
      const inv = await takeInvite(b.code, email, "athlete");
      if(!inv || !inv.user_id || !inv.payload){ addFail(key); await audit("athlete-join", email, ip, false); fail(req, res, 403, "code_invalide", "Code invalide, expiré ou déjà utilisé (vérifie aussi l'adresse e-mail)."); return; }
      if(!EMAIL_RE.test(email)){ fail(req, res, 400, "email_invalide", "Adresse e-mail invalide."); return; }
      const ex = await pool.query("SELECT id FROM users WHERE email = $1", [email]);
      if(ex.rows.length){ fail(req, res, 409, "deja_existant", "Un compte existe déjà avec cet e-mail : connecte-toi."); return; }
      const r = await pool.query("INSERT INTO users (email, pass, created_at, role, active, token_ver, last_login, owner_id, patient_id) VALUES ($1, $2, $3, 'athlete', true, 0, $3, $4, $5) RETURNING id", [email, hashPassword(b.password), new Date().toISOString(), inv.user_id, inv.payload]);
      await pool.query("UPDATE invites SET used = true WHERE id = $1", [inv.id]);
      fails.delete(key);
      await audit("athlete-join", email, ip, true);
      send(req, res, 200, { token: newToken({ id: r.rows[0].id, token_ver: 0 }, ATH_TOKEN_MS), email: email, role: "athlete", patient: inv.payload }); return;
    }
    if(path === "/api/admin-recover" && req.method === "POST"){
      const b = await readBody(req), key = "recover|" + ip, email = String(b.email || "").trim().toLowerCase();
      if(checkLock(key)){ fail(req, res, 429, "trop_d_essais", "Trop d'essais : réessaie dans 15 minutes."); return; }
      const r = await pool.query("SELECT id, token_ver FROM users WHERE email = $1 AND role = 'admin'", [email]);
      if(!cfg.setupCode || !safeEq(b.setupCode || "", cfg.setupCode) || !r.rows.length){ addFail(key); await audit("recover", email, ip, false); fail(req, res, 403, "code_invalide", "Code incorrect ou compte administrateur introuvable."); return; }
      if(typeof b.password !== "string" || b.password.length < 12){ fail(req, res, 400, "mot_de_passe_faible", "Le mot de passe doit contenir au moins 12 caractères."); return; }
      const ver = Number(r.rows[0].token_ver) + 1;
      await pool.query("UPDATE users SET pass = $1, token_ver = $2, active = true WHERE id = $3", [hashPassword(b.password), ver, r.rows[0].id]);
      await audit("recover", email, ip, true);
      send(req, res, 200, { token: newToken({ id: r.rows[0].id, token_ver: ver }), email: email, role: "admin" }); return;
    }

    // ----- à partir d'ici : connexion obligatoire -----
    const me = await authUser(req), uid = me && me.id;
    if(!me){ fail(req, res, 401, "non_connecte", "Connexion requise."); return; }

    const isAth = me.role === "athlete";
    if(path === "/api/me" && req.method === "GET"){
      const dn = isAth ? "" : String(((await pool.query("SELECT display_name FROM users WHERE id = $1", [uid])).rows[0] || {}).display_name || "");
      send(req, res, 200, isAth ? { email: me.email, role: me.role, patient: me.patient } : { email: me.email, role: me.role, name: dn }); return;
    }
    if(path === "/api/profile" && req.method === "POST"){
      if(isAth){ fail(req, res, 403, "reserve_praticien", "Réservé au praticien."); return; }
      const b = await readBody(req), nm = String(b.name || "").replace(/\s+/g, " ").trim().slice(0, 40);
      await pool.query("UPDATE users SET display_name = $1 WHERE id = $2", [nm || null, uid]);
      send(req, res, 200, { ok: true, name: nm }); return;
    }
    if(path === "/api/password" && req.method === "POST"){
      const b = await readBody(req);
      const r = await pool.query("SELECT pass, token_ver FROM users WHERE id = $1", [uid]);
      if(typeof b.oldPassword !== "string" || !checkPassword(b.oldPassword, r.rows[0].pass)){ await audit("password", me.email, ip, false); fail(req, res, 401, "identifiants_invalides", "Mot de passe actuel incorrect."); return; }
      if(typeof b.newPassword !== "string" || b.newPassword.length < 12){ fail(req, res, 400, "mot_de_passe_faible", "Le nouveau mot de passe doit contenir au moins 12 caractères."); return; }
      const ver = Number(r.rows[0].token_ver) + 1;
      await pool.query("UPDATE users SET pass = $1, token_ver = $2 WHERE id = $3", [hashPassword(b.newPassword), ver, uid]);
      await audit("password", me.email, ip, true);
      send(req, res, 200, { ok: true, token: newToken({ id: uid, token_ver: ver }, me.role === "athlete" ? ATH_TOKEN_MS : undefined) }); return;
    }

    // ----- accès athlète : renouvellement silencieux (l'athlète ne se reconnecte jamais tant qu'il s'en sert) -----
    if(path === "/api/athlete/refresh" && req.method === "POST"){
      if(!isAth){ fail(req, res, 403, "reserve_athlete", "Réservé aux comptes athlète."); return; }
      const ur = await pool.query("SELECT token_ver FROM users WHERE id = $1", [uid]);
      send(req, res, 200, { token: newToken({ id: uid, token_ver: ur.rows[0].token_ver }, ATH_TOKEN_MS) }); return;
    }
    // ----- messagerie praticien <-> athlète, et « vu par le praticien » -----
    if(path.startsWith("/api/msg")){
      const side = isAth ? "a" : "k";
      let owner, pid;
      if(isAth){ owner = me.owner; pid = me.patient; }
      else {
        owner = uid; pid = String(url.searchParams.get("patient") || "");
        if(req.method === "POST" && !pid){ const bb = await readBody(req); req.__b = bb; pid = String(bb.patient || ""); }
      }
      const body = async function(){ return req.__b || (req.__b = await readBody(req)); };
      if(path === "/api/msg/unread" && req.method === "GET"){
        const rows = await pool.query("SELECT m.patient_id AS p, COUNT(*) AS n FROM msgs m LEFT JOIN msg_read r ON r.owner_id = m.owner_id AND r.patient_id = m.patient_id AND r.side = $2 WHERE m.owner_id = $1 AND m.side <> $2 AND (r.at IS NULL OR m.at > r.at) " + (isAth ? "AND m.patient_id = $3 " : "") + "GROUP BY m.patient_id", isAth ? [owner, side, pid] : [owner, side]);
        const o = {}; rows.rows.forEach(function(r){ o[r.p] = Number(r.n); });
        send(req, res, 200, { unread: o }); return;
      }
      if(path === "/api/msg/threads" && req.method === "GET" && !isAth){
        const lm = await pool.query("SELECT DISTINCT ON (patient_id) patient_id AS p, side, text, kind, at FROM msgs WHERE owner_id = $1 ORDER BY patient_id, id DESC", [owner]);
        const un = await pool.query("SELECT m.patient_id AS p, COUNT(*) AS n FROM msgs m LEFT JOIN msg_read r ON r.owner_id = m.owner_id AND r.patient_id = m.patient_id AND r.side = 'k' WHERE m.owner_id = $1 AND m.side = 'a' AND (r.at IS NULL OR m.at > r.at) GROUP BY m.patient_id", [owner]);
        const t = {}; lm.rows.forEach(function(r){ t[r.p] = { text: r.text, kind: r.kind, at: r.at, from: r.side, unread: 0 }; }); un.rows.forEach(function(r){ if(t[r.p]) t[r.p].unread = Number(r.n); });
        send(req, res, 200, { threads: t }); return;
      }
      if(!owner || !ID_RE.test(pid || "")){ fail(req, res, 400, "patient_invalide", "Fiche patient invalide."); return; }
      if(!isAth){
        const pd = await pool.query("SELECT 1 FROM docs WHERE user_id = $1 AND c = 'patients' AND id = $2 AND deleted = false", [owner, pid]);
        if(!pd.rows.length){ fail(req, res, 404, "patient_introuvable", "Cette fiche n'est pas encore sur le serveur : synchronise d'abord ton app."); return; }
      }
      if(path === "/api/msg" && req.method === "GET"){
        const since = Math.max(0, parseInt(url.searchParams.get("since")) || 0);
        const r = since > 0
          ? await pool.query("SELECT id, side, name, text, kind, payload, at FROM msgs WHERE owner_id = $1 AND patient_id = $2 AND id > $3 ORDER BY id ASC LIMIT 200", [owner, pid, since])
          : await pool.query("SELECT * FROM (SELECT id, side, name, text, kind, payload, at FROM msgs WHERE owner_id = $1 AND patient_id = $2 ORDER BY id DESC LIMIT 100) t ORDER BY id ASC", [owner, pid]);
        const other = await pool.query("SELECT at FROM msg_read WHERE owner_id = $1 AND patient_id = $2 AND side = $3", [owner, pid, isAth ? "k" : "a"]);
        const sn = await pool.query("SELECT day, at, name FROM msg_seen WHERE owner_id = $1 AND patient_id = $2 ORDER BY day DESC LIMIT 120", [owner, pid]);
        const own = isAth ? await pool.query("SELECT display_name, email FROM users WHERE id = $1", [owner]) : { rows: [] };
        send(req, res, 200, { me: side, peerName: own.rows[0] ? (own.rows[0].display_name || "") : "", msgs: r.rows.map(function(m){ let p = null; try{ p = m.payload ? JSON.parse(m.payload) : null; }catch(e){} return { id: m.id, from: m.side, name: m.name || "", text: m.text, kind: m.kind, payload: p, at: m.at }; }), readOther: other.rows[0] ? other.rows[0].at : "", seen: sn.rows.map(function(x){ return { day: x.day, at: x.at, name: x.name || "" }; }) }); return;
      }
      if(path === "/api/msg" && req.method === "POST"){
        const b = await body(), kind = ["text", "rdv", "exo"].indexOf(b.kind) !== -1 ? b.kind : "text";
        const text = typeof b.text === "string" ? b.text.trim().slice(0, 2000) : "";
        if(kind === "text" && !text){ fail(req, res, 400, "vide", "Message vide."); return; }
        let payload = null;
        if(kind !== "text"){ try{ payload = JSON.stringify(b.payload || {}); }catch(e){ payload = "{}"; } if(payload.length > 150000){ fail(req, res, 413, "trop_gros", "Pièce jointe trop volumineuse."); return; } }
        if(isAth && kind !== "text"){ fail(req, res, 403, "reserve_praticien", "Réservé au praticien."); return; }
        const hour = new Date(Date.now() - 3600 * 1000).toISOString();
        const cn = await pool.query("SELECT COUNT(*) AS n FROM msgs WHERE owner_id = $1 AND patient_id = $2 AND side = $3 AND at > $4", [owner, pid, side, hour]);
        if(Number(cn.rows[0].n) >= 120){ fail(req, res, 429, "trop_de_messages", "Trop de messages : réessaie plus tard."); return; }
        const at = new Date().toISOString();
        const ins = await pool.query("INSERT INTO msgs (owner_id, patient_id, side, name, text, kind, payload, at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id", [owner, pid, side, String(b.name || "").slice(0, 60), text, kind, payload, at]);
        send(req, res, 200, { ok: true, id: ins.rows[0].id, at: at }); return;
      }
      if(path === "/api/msg/read" && req.method === "POST"){
        await pool.query("INSERT INTO msg_read (owner_id, patient_id, side, at) VALUES ($1, $2, $3, $4) ON CONFLICT (owner_id, patient_id, side) DO UPDATE SET at = EXCLUDED.at", [owner, pid, side, new Date().toISOString()]);
        send(req, res, 200, { ok: true }); return;
      }
      if(path === "/api/msg/seen" && req.method === "POST"){
        if(isAth){ fail(req, res, 403, "reserve_praticien", "Réservé au praticien."); return; }
        const b = await body(), day = String(b.day || "");
        if(!/^\d{4}-\d{2}-\d{2}$/.test(day)){ fail(req, res, 400, "date_invalide", "Date invalide."); return; }
        if(b.off) await pool.query("DELETE FROM msg_seen WHERE owner_id = $1 AND patient_id = $2 AND day = $3", [owner, pid, day]);
        else await pool.query("INSERT INTO msg_seen (owner_id, patient_id, day, at, name) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (owner_id, patient_id, day) DO UPDATE SET at = EXCLUDED.at, name = EXCLUDED.name", [owner, pid, day, new Date().toISOString(), String(b.name || "").slice(0, 60)]);
        send(req, res, 200, { ok: true }); return;
      }
      fail(req, res, 404, "introuvable", "Adresse inconnue."); return;
    }

    // ----- messagerie entre praticiens -----
    if(path.startsWith("/api/pm")){
      if(isAth){ fail(req, res, 403, "reserve_praticien", "Réservé au praticien."); return; }
      if(path === "/api/pm/list" && req.method === "GET"){
        const us = await pool.query("SELECT id, email, display_name FROM users WHERE role <> 'athlete' AND active = true AND id <> $1 ORDER BY COALESCE(NULLIF(display_name, ''), email)", [uid]);
        const lm = await pool.query("SELECT DISTINCT ON (CASE WHEN from_id = $1 THEN to_id ELSE from_id END) CASE WHEN from_id = $1 THEN to_id ELSE from_id END AS p, from_id, text, kind, at FROM pmsgs WHERE from_id = $1 OR to_id = $1 ORDER BY CASE WHEN from_id = $1 THEN to_id ELSE from_id END, id DESC", [uid]);
        const lmx = {}; lm.rows.forEach(function(r){ lmx[r.p] = { text: r.text, kind: r.kind, from: r.from_id === uid ? "me" : "peer" }; });
        const un = await pool.query("SELECT m.from_id AS f, COUNT(*) AS n, MAX(m.at) AS last FROM pmsgs m LEFT JOIN pm_read r ON r.user_id = m.to_id AND r.peer_id = m.from_id WHERE m.to_id = $1 AND (r.at IS NULL OR m.at > r.at) GROUP BY m.from_id", [uid]);
        const lt = await pool.query("SELECT CASE WHEN from_id = $1 THEN to_id ELSE from_id END AS p, MAX(at) AS last FROM pmsgs WHERE from_id = $1 OR to_id = $1 GROUP BY 1", [uid]);
        const u = {}, l = {}; un.rows.forEach(function(r){ u[r.f] = Number(r.n); }); lt.rows.forEach(function(r){ l[r.p] = r.last; });
        send(req, res, 200, { contacts: us.rows.map(function(x){ const m = lmx[x.id] || {}; return { id: x.id, email: x.email, name: x.display_name || "", unread: u[x.id] || 0, last: l[x.id] || "", lastText: m.text || "", lastKind: m.kind || "", lastFrom: m.from || "" }; }) }); return;
      }
      if(path === "/api/pm/unread" && req.method === "GET"){
        const un = await pool.query("SELECT COUNT(*) AS n FROM pmsgs m LEFT JOIN pm_read r ON r.user_id = m.to_id AND r.peer_id = m.from_id WHERE m.to_id = $1 AND (r.at IS NULL OR m.at > r.at)", [uid]);
        send(req, res, 200, { total: Number(un.rows[0].n) }); return;
      }
      let b = {}, peer = parseInt(url.searchParams.get("with")) || 0;
      if(req.method === "POST"){ b = await readBody(req); peer = parseInt(b.with) || 0; }
      const pr = peer && peer !== uid ? await pool.query("SELECT id FROM users WHERE id = $1 AND role <> 'athlete' AND active = true", [peer]) : { rows: [] };
      if(!pr.rows.length){ fail(req, res, 404, "introuvable", "Praticien introuvable."); return; }
      if(path === "/api/pm" && req.method === "GET"){
        const since = Math.max(0, parseInt(url.searchParams.get("since")) || 0);
        const q = "(from_id = $1 AND to_id = $2) OR (from_id = $2 AND to_id = $1)";
        const r = since > 0
          ? await pool.query("SELECT id, from_id, name, text, kind, payload, at FROM pmsgs WHERE (" + q + ") AND id > $3 ORDER BY id ASC LIMIT 200", [uid, peer, since])
          : await pool.query("SELECT * FROM (SELECT id, from_id, name, text, kind, payload, at FROM pmsgs WHERE " + q + " ORDER BY id DESC LIMIT 100) t ORDER BY id ASC", [uid, peer]);
        const rd = await pool.query("SELECT at FROM pm_read WHERE user_id = $1 AND peer_id = $2", [peer, uid]);
        send(req, res, 200, { msgs: r.rows.map(function(m){ let p = null; try{ p = m.payload ? JSON.parse(m.payload) : null; }catch(e){} return { id: m.id, from: m.from_id === uid ? "me" : "peer", name: m.name || "", text: m.text, kind: m.kind, payload: p, at: m.at }; }), readOther: rd.rows[0] ? rd.rows[0].at : "" }); return;
      }
      if(path === "/api/pm" && req.method === "POST"){
        const kind = ["text", "exo"].indexOf(b.kind) !== -1 ? b.kind : "text", text = typeof b.text === "string" ? b.text.trim().slice(0, 2000) : "";
        if(kind === "text" && !text){ fail(req, res, 400, "vide", "Message vide."); return; }
        let payload = null; if(kind === "exo"){ try{ payload = JSON.stringify(b.payload || {}); }catch(e){ payload = "{}"; } if(payload.length > 150000){ fail(req, res, 413, "trop_gros", "Pièce jointe trop volumineuse."); return; } }
        const hour = new Date(Date.now() - 3600 * 1000).toISOString();
        const cn = await pool.query("SELECT COUNT(*) AS n FROM pmsgs WHERE from_id = $1 AND at > $2", [uid, hour]);
        if(Number(cn.rows[0].n) >= 200){ fail(req, res, 429, "trop_de_messages", "Trop de messages : réessaie plus tard."); return; }
        const at = new Date().toISOString();
        const ins = await pool.query("INSERT INTO pmsgs (from_id, to_id, name, text, kind, payload, at) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id", [uid, peer, String(b.name || "").slice(0, 60), text, kind, payload, at]);
        send(req, res, 200, { ok: true, id: ins.rows[0].id, at: at }); return;
      }
      if(path === "/api/pm/read" && req.method === "POST"){
        await pool.query("INSERT INTO pm_read (user_id, peer_id, at) VALUES ($1, $2, $3) ON CONFLICT (user_id, peer_id) DO UPDATE SET at = EXCLUDED.at", [uid, peer, new Date().toISOString()]);
        send(req, res, 200, { ok: true }); return;
      }
      fail(req, res, 404, "introuvable", "Adresse inconnue."); return;
    }

    // ----- partage de la banque d'exercices entre praticiens (lecture seule pour le destinataire) -----
    if(path.startsWith("/api/shares")){
      if(isAth){ fail(req, res, 403, "reserve_praticien", "Réservé au praticien."); return; }
      if(path === "/api/shares" && req.method === "GET"){
        const g = await pool.query("SELECT u.email, u.display_name FROM shares s JOIN users u ON u.id = s.grantee_id WHERE s.owner_id = $1 ORDER BY u.email", [uid]);
        const rcv = me.role === "admin"
          ? await pool.query("SELECT id, email, display_name FROM users WHERE role <> 'athlete' AND id <> $1 AND active = true ORDER BY COALESCE(NULLIF(display_name, ''), email)", [uid])
          : await pool.query("SELECT u.id, u.email, u.display_name FROM shares s JOIN users u ON u.id = s.owner_id WHERE s.grantee_id = $1 AND u.active = true ORDER BY u.email", [uid]);
        send(req, res, 200, { admin: me.role === "admin", granted: g.rows.map(function(r){ return { email: r.email, name: r.display_name || "" }; }), received: rcv.rows.map(function(r){ return { ownerId: r.id, email: r.email, name: r.display_name || "" }; }) }); return;
      }
      if((path === "/api/shares/grant" || path === "/api/shares/revoke") && req.method === "POST"){
        const b = await readBody(req), email = String(b.email || "").trim().toLowerCase();
        const tr = await pool.query("SELECT id, role, active FROM users WHERE email = $1", [email]);
        const t = tr.rows[0];
        if(!t || t.role === "athlete" || t.id === uid){ fail(req, res, 404, "introuvable", "Aucun praticien avec cet e-mail."); return; }
        if(path === "/api/shares/grant"){
          if(!t.active){ fail(req, res, 404, "introuvable", "Aucun praticien avec cet e-mail."); return; }
          await pool.query("INSERT INTO shares (owner_id, grantee_id, created_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING", [uid, t.id, new Date().toISOString()]);
          await audit("share:grant", email, ip, true);
        } else {
          await pool.query("DELETE FROM shares WHERE owner_id = $1 AND grantee_id = $2", [uid, t.id]);
          await audit("share:revoke", email, ip, true);
        }
        send(req, res, 200, { ok: true }); return;
      }
      if(path === "/api/shares/catalog" && req.method === "GET"){
        const owner = parseInt(url.searchParams.get("owner")) || 0, offset = Math.max(0, parseInt(url.searchParams.get("offset")) || 0), limit = Math.min(40, Math.max(1, parseInt(url.searchParams.get("limit")) || 30));
        const ok = me.role === "admin" ? await pool.query("SELECT 1 FROM users WHERE id = $1 AND role <> 'athlete'", [owner]) : await pool.query("SELECT 1 FROM shares WHERE owner_id = $1 AND grantee_id = $2", [owner, uid]);
        if(!ok.rows.length){ fail(req, res, 403, "non_partage", "Cette banque n'est pas partagée avec toi."); return; }
        const r = await pool.query("SELECT id, data, updated_at FROM docs WHERE user_id = $1 AND c = 'exerciseCatalog' AND deleted = false ORDER BY id ASC OFFSET $2 LIMIT $3", [owner, offset, limit + 1]);
        send(req, res, 200, { items: r.rows.slice(0, limit).map(function(x){ return { id: x.id, data: x.data, updatedAt: x.updated_at }; }), more: r.rows.length > limit }); return;
      }
      fail(req, res, 404, "introuvable", "Adresse inconnue."); return;
    }
    // ----- accès athlète : gestion par le praticien (jamais par un athlète) -----
    if(path.startsWith("/api/athlete/")){
      if(isAth){ fail(req, res, 403, "reserve_praticien", "Réservé au praticien."); return; }
      if(path === "/api/athlete/invite" && req.method === "POST"){
        const b = await readBody(req), email = String(b.email || "").trim().toLowerCase(), pid = String(b.patientId || "");
        if(!EMAIL_RE.test(email)){ fail(req, res, 400, "email_invalide", "Adresse e-mail invalide."); return; }
        if(!ID_RE.test(pid)){ fail(req, res, 400, "patient_invalide", "Fiche patient invalide."); return; }
        const pd = await pool.query("SELECT 1 FROM docs WHERE user_id = $1 AND c = 'patients' AND id = $2 AND deleted = false", [uid, pid]);
        if(!pd.rows.length){ fail(req, res, 404, "patient_introuvable", "Cette fiche n'est pas encore sur le serveur : synchronise d'abord ton app, puis réessaie."); return; }
        const ex = await pool.query("SELECT id FROM users WHERE email = $1", [email]);
        if(ex.rows.length){ fail(req, res, 409, "deja_existant", "Un compte existe déjà avec cet e-mail."); return; }
        const cnt = Number((await pool.query("SELECT COUNT(*) AS n FROM users WHERE owner_id = $1", [uid])).rows[0].n) + Number((await pool.query("SELECT COUNT(*) AS n FROM invites WHERE kind = 'athlete' AND used = false AND created_by = $1 AND expires_at > $2", [uid, new Date().toISOString()])).rows[0].n);
        if(cnt >= MAX_ATHLETES){ fail(req, res, 409, "limite_atteinte", "Nombre maximum d'athlètes atteint (" + MAX_ATHLETES + ")."); return; }
        const inv = await createInvite(email, "athlete", uid, uid, pid);
        await audit("athlete:invite", email, ip, true);
        send(req, res, 200, inv); return;
      }
      if(path === "/api/athlete/list" && req.method === "GET"){
        const us = await pool.query("SELECT id, email, patient_id, active, created_at, last_login, last_seen FROM users WHERE owner_id = $1 ORDER BY id ASC", [uid]);
        const iv = await pool.query("SELECT id, email, payload, expires_at FROM invites WHERE kind = 'athlete' AND used = false AND created_by = $1 AND expires_at > $2 ORDER BY id ASC", [uid, new Date().toISOString()]);
        send(req, res, 200, { athletes: us.rows.map(function(u){ return { id: u.id, email: u.email, patientId: u.patient_id, active: !!u.active, createdAt: u.created_at, lastLogin: u.last_login, lastSeen: u.last_seen }; }), invites: iv.rows.map(function(i){ return { id: i.id, email: i.email, patientId: i.payload, expiresAt: i.expires_at }; }) }); return;
      }
      if(path === "/api/athlete/recheck" && req.method === "POST"){
        const b = await readBody(req), pid = String(b.patientId || "");
        if(!ID_RE.test(pid)){ fail(req, res, 400, "patient_invalide", "Patient invalide."); return; }
        const own = await pool.query("SELECT 1 FROM users WHERE owner_id = $1 AND patient_id = $2 LIMIT 1", [uid, pid]);
        if(!own.rows.length){ fail(req, res, 404, "introuvable", "Aucun accès athlète pour ce patient."); return; }
        const out = await (writeChain = writeChain.then(async function(){
          const lg = await pool.query("SELECT DISTINCT ON (doc_id) doc_id, data, deleted, updated_at FROM ath_log WHERE owner_id = $1 AND doc_id LIKE $2 ORDER BY doc_id, updated_at DESC, id DESC", [uid, pid + "-%"]);
          let checked = 0, restored = 0;
          for(const l of lg.rows){
            checked++;
            const ex = await pool.query("SELECT updated_at FROM docs WHERE user_id = $1 AND c = 'athEntries' AND id = $2", [uid, l.doc_id]);
            if(ex.rows.length && ex.rows[0].updated_at >= l.updated_at) continue;
            const rev = await nextRev(), at = new Date().toISOString(), data = l.deleted ? null : l.data;
            if(ex.rows.length) await pool.query("UPDATE docs SET data = $1, updated_at = $2, deleted = $3, rev = $4 WHERE user_id = $5 AND c = 'athEntries' AND id = $6", [data, at, !!l.deleted, rev, uid, l.doc_id]);
            else await pool.query("INSERT INTO docs (user_id, c, id, data, updated_at, deleted, rev) VALUES ($1, 'athEntries', $2, $3, $4, $5, $6)", [uid, l.doc_id, data, at, !!l.deleted, rev]);
            restored++;
          }
          return { checked: checked, restored: restored };
        }).catch(function(e){ writeChain = Promise.resolve(); throw e; }));
        send(req, res, 200, out); return;
      }
      let ma = /^\/api\/athlete\/(\d+)\/(active|delete)$/.exec(path);
      if(ma && req.method === "POST"){
        const aid = parseInt(ma[1]), b = await readBody(req);
        const ar = await pool.query("SELECT id, email FROM users WHERE id = $1 AND owner_id = $2", [aid, uid]);
        if(!ar.rows.length){ fail(req, res, 404, "introuvable", "Athlète introuvable."); return; }
        if(ma[2] === "active"){
          await pool.query("UPDATE users SET active = $1, token_ver = token_ver + 1 WHERE id = $2", [!!b.active, aid]);
          await audit("athlete:" + (b.active ? "reactive" : "coupe"), ar.rows[0].email, ip, true);
        } else {
          await pool.query("DELETE FROM users WHERE id = $1", [aid]);
          await audit("athlete:supprime", ar.rows[0].email, ip, true);
        }
        send(req, res, 200, { ok: true }); return;
      }
      let mi = /^\/api\/athlete\/invites\/(\d+)\/revoke$/.exec(path);
      if(mi && req.method === "POST"){
        await pool.query("DELETE FROM invites WHERE id = $1 AND created_by = $2 AND kind = 'athlete' AND used = false", [parseInt(mi[1]), uid]);
        send(req, res, 200, { ok: true }); return;
      }
      fail(req, res, 404, "introuvable", "Adresse inconnue."); return;
    }

    // ----- administration des praticiens (réservée à l'administrateur) -----
    if(path.startsWith("/api/admin/")){
      if(me.role !== "admin"){ fail(req, res, 403, "reserve_admin", "Réservé à l'administrateur."); return; }
      if(path === "/api/admin/users" && req.method === "GET"){
        const us = await pool.query("SELECT id, email, role, active, created_at, last_login, last_seen FROM users ORDER BY id ASC");
        const cnt = await pool.query("SELECT user_id, COUNT(*) AS n FROM docs WHERE c = 'patients' AND deleted = false GROUP BY user_id");
        const byUser = {}; cnt.rows.forEach(function(x){ byUser[x.user_id] = Number(x.n); });
        const iv = await pool.query("SELECT id, email, kind, expires_at FROM invites WHERE used = false ORDER BY id ASC");
        const nowIso = new Date().toISOString();
        send(req, res, 200, {
          maxUsers: cfg.maxUsers,
          users: us.rows.map(function(u){ return { id: u.id, email: u.email, role: u.role, active: !!u.active, createdAt: u.created_at, lastLogin: u.last_login || "", lastSeen: [u.last_login || "", u.last_seen || ""].sort().pop(), patients: byUser[u.id] || 0, self: u.id === uid }; }),
          invites: iv.rows.filter(function(i){ return i.expires_at > nowIso; }).map(function(i){ return { id: i.id, email: i.email, kind: i.kind, expiresAt: i.expires_at }; })
        }); return;
      }
      if(path === "/api/admin/invite" && req.method === "POST"){
        const b = await readBody(req), email = String(b.email || "").trim().toLowerCase();
        if(!EMAIL_RE.test(email)){ fail(req, res, 400, "email_invalide", "Adresse e-mail invalide."); return; }
        const ex = await pool.query("SELECT id FROM users WHERE email = $1", [email]);
        if(ex.rows.length){ fail(req, res, 409, "deja_existant", "Un compte existe déjà avec cet e-mail."); return; }
        const total = Number((await pool.query("SELECT COUNT(*) AS n FROM users")).rows[0].n) + Number((await pool.query("SELECT COUNT(*) AS n FROM invites WHERE used = false AND kind = 'join' AND email <> $1 AND expires_at > $2", [email, new Date().toISOString()])).rows[0].n);
        if(total >= cfg.maxUsers){ fail(req, res, 409, "limite_atteinte", "Nombre maximum de praticiens atteint (" + cfg.maxUsers + ")."); return; }
        const inv = await createInvite(email, "join", null, uid);
        await audit("admin:invite", email, ip, true);
        send(req, res, 200, inv); return;
      }
      let m = /^\/api\/admin\/invites\/(\d+)\/revoke$/.exec(path);
      if(m && req.method === "POST"){
        await pool.query("DELETE FROM invites WHERE id = $1 AND used = false", [Number(m[1])]);
        await audit("admin:revoke", "", ip, true);
        send(req, res, 200, { ok: true }); return;
      }
      m = /^\/api\/admin\/users\/(\d+)\/(active|reset|delete)$/.exec(path);
      if(m && req.method === "POST"){
        const tid = Number(m[1]), act = m[2], b = await readBody(req);
        const tr = await pool.query("SELECT id, email, role, token_ver FROM users WHERE id = $1", [tid]);
        if(!tr.rows.length){ fail(req, res, 404, "introuvable", "Praticien introuvable."); return; }
        const t = tr.rows[0];
        if(act !== "reset" && tid === uid){ fail(req, res, 400, "action_impossible", "Tu ne peux pas faire cela sur ton propre compte."); return; }
        if(act === "active"){
          const on = !!b.active;
          await pool.query("UPDATE users SET active = $1, token_ver = $2 WHERE id = $3", [on, Number(t.token_ver) + (on ? 0 : 1), tid]);
          await audit(on ? "admin:reactiver" : "admin:desactiver", t.email, ip, true);
          send(req, res, 200, { ok: true }); return;
        }
        if(act === "reset"){
          const inv = await createInvite(t.email, "reset", tid, uid);
          await audit("admin:reset", t.email, ip, true);
          send(req, res, 200, inv); return;
        }
        if(String(b.confirmEmail || "").trim().toLowerCase() !== t.email){ fail(req, res, 400, "confirmation", "Pour supprimer, retape l'adresse e-mail du praticien."); return; }
        await pool.query("DELETE FROM docs WHERE user_id = $1", [tid]);
        await pool.query("DELETE FROM invites WHERE user_id = $1 OR email = $2", [tid, t.email]);
        await pool.query("DELETE FROM users WHERE id = $1", [tid]);
        await audit("admin:supprimer", t.email, ip, true);
        send(req, res, 200, { ok: true }); return;
      }
      fail(req, res, 404, "introuvable", "Adresse inconnue."); return;
    }

    if(isAth && path === "/api/sync"){
      const owner = me.owner, pid = me.patient;
      if(!owner || !pid){ fail(req, res, 403, "compte_invalide", "Compte athlète incomplet."); return; }
      if(req.method === "GET"){
        const since = Math.max(0, parseInt(url.searchParams.get("since")) || 0), limit = Math.min(200, Math.max(1, parseInt(url.searchParams.get("limit")) || 100));
        let cursor = since, out = [], more = false;
        for(let guard = 0; guard < 40; guard++){
          const r = await pool.query("SELECT c, id, data, updated_at, deleted, rev FROM docs WHERE user_id = $1 AND rev > $2 AND c IN ('patients', 'athEntries', 'agenda', 'exerciseCatalog') ORDER BY rev ASC LIMIT 500", [owner, cursor]);
          for(const d of r.rows){
            cursor = Number(d.rev);
            const okDoc = (d.c === "patients" && d.id === pid) || (d.c === "athEntries" && d.id.indexOf(pid + "-") === 0) || (d.c === "agenda" && !d.deleted && d.data && d.data.patientId === pid) || d.c === "exerciseCatalog";
            if(!okDoc) continue;
            if(out.length >= limit){ more = true; break; }
            out.push({ c: d.c, id: d.id, data: d.deleted ? null : (d.c === "patients" ? redactPatient(d.data) : d.data), updatedAt: d.updated_at, deleted: !!d.deleted, rev: Number(d.rev) });
          }
          if(more || r.rows.length < 500) break;
        }
        send(req, res, 200, { rev: await currentRev(), more: more, docs: out }); return;
      }
      if(req.method === "POST"){
        const b = await readBody(req);
        if(!Array.isArray(b.docs) || b.docs.length > MAX_BATCH){ fail(req, res, 400, "lot_invalide", "Lot de documents invalide (100 maximum)."); return; }
        for(const d of b.docs){
          if(!d || d.c !== "athEntries" || typeof d.id !== "string" || !ID_RE.test(d.id) || d.id.indexOf(pid + "-") !== 0 || typeof d.updatedAt !== "string" || d.updatedAt.length > 40){ fail(req, res, 403, "hors_perimetre", "Cet envoi sort du périmètre de ton accès."); return; }
          if(!d.deleted && (typeof d.data !== "object" || d.data === null || d.data.patientId !== pid || JSON.stringify(d.data).length > MAX_ATH_DOC)){ fail(req, res, 400, "document_invalide", "Document invalide ou trop volumineux."); return; }
        }
        const result = await (writeChain = writeChain.then(async function(){
          const accepted = [], rejected = [];
          for(const d of b.docs){
            const ex = await pool.query("SELECT updated_at FROM docs WHERE user_id = $1 AND c = $2 AND id = $3", [owner, d.c, d.id]);
            const stale = ex.rows.length && !(d.updatedAt > ex.rows[0].updated_at);
            /* filet de sécurité : toute saisie athlète reçue est archivée (même écartée), rien n'est jamais perdu */
            try{ await pool.query("INSERT INTO ath_log (owner_id, doc_id, data, deleted, updated_at, received_at, accepted) VALUES ($1, $2, $3, $4, $5, $6, $7)", [owner, d.id, d.deleted ? null : JSON.stringify(d.data), !!d.deleted, d.updatedAt, new Date().toISOString(), !stale]); }catch(e){ console.error("ath_log", e.message); }
            if(stale){ rejected.push({ c: d.c, id: d.id, reason: "plus_ancien" }); continue; }
            const rev = await nextRev(), data = d.deleted ? null : JSON.stringify(d.data);
            if(ex.rows.length) await pool.query("UPDATE docs SET data = $1, updated_at = $2, deleted = $3, rev = $4 WHERE user_id = $5 AND c = $6 AND id = $7", [data, d.updatedAt, !!d.deleted, rev, owner, d.c, d.id]);
            else await pool.query("INSERT INTO docs (user_id, c, id, data, updated_at, deleted, rev) VALUES ($1, $2, $3, $4, $5, $6, $7)", [owner, d.c, d.id, data, d.updatedAt, !!d.deleted, rev]);
            accepted.push({ c: d.c, id: d.id });
          }
          return { accepted: accepted, rejected: rejected, rev: await currentRev() };
        }).catch(function(e){ writeChain = Promise.resolve(); throw e; }));
        send(req, res, 200, result); return;
      }
    }
    if(isAth && (path === "/api/export")){ fail(req, res, 403, "reserve_praticien", "Réservé au praticien."); return; }
    if(isAth){ if(path !== "/api/password"){ fail(req, res, 403, "hors_perimetre", "Cet accès est réservé à ta fiche."); return; } }

    if(path === "/api/sync" && req.method === "GET"){
      const since = Math.max(0, parseInt(url.searchParams.get("since")) || 0), limit = Math.min(200, Math.max(1, parseInt(url.searchParams.get("limit")) || 100));
      const r = await pool.query("SELECT c, id, data, updated_at, deleted, rev FROM docs WHERE user_id = $1 AND rev > $2 ORDER BY rev ASC LIMIT $3", [uid, since, limit + 1]);
      const more = r.rows.length > limit, rows = r.rows.slice(0, limit);
      send(req, res, 200, { rev: await currentRev(), more: more, docs: rows.map(function(d){ return { c: d.c, id: d.id, data: d.deleted ? null : d.data, updatedAt: d.updated_at, deleted: !!d.deleted, rev: Number(d.rev) }; }) }); return;
    }
    if(path === "/api/sync" && req.method === "POST"){
      const b = await readBody(req);
      if(!Array.isArray(b.docs) || b.docs.length > MAX_BATCH){ fail(req, res, 400, "lot_invalide", "Lot de documents invalide (100 maximum)."); return; }
      for(const d of b.docs){
        if(!d || !COLLECTIONS.has(d.c) || typeof d.id !== "string" || !ID_RE.test(d.id) || typeof d.updatedAt !== "string" || d.updatedAt.length > 40){ fail(req, res, 400, "document_invalide", "Document invalide."); return; }
        if(!d.deleted && (typeof d.data !== "object" || d.data === null || JSON.stringify(d.data).length > MAX_DOC)){ fail(req, res, 400, "document_invalide", "Document invalide ou trop volumineux."); return; }
      }
      const result = await (writeChain = writeChain.then(async function(){
        const accepted = [], rejected = [];
        for(const d of b.docs){
          const ex = await pool.query("SELECT updated_at FROM docs WHERE user_id = $1 AND c = $2 AND id = $3", [uid, d.c, d.id]);
          if(ex.rows.length && !(d.updatedAt > ex.rows[0].updated_at)){ rejected.push({ c: d.c, id: d.id, reason: "plus_ancien" }); continue; }
          const rev = await nextRev(), data = d.deleted ? null : JSON.stringify(d.data);
          if(ex.rows.length) await pool.query("UPDATE docs SET data = $1, updated_at = $2, deleted = $3, rev = $4 WHERE user_id = $5 AND c = $6 AND id = $7", [data, d.updatedAt, !!d.deleted, rev, uid, d.c, d.id]);
          else await pool.query("INSERT INTO docs (user_id, c, id, data, updated_at, deleted, rev) VALUES ($1, $2, $3, $4, $5, $6, $7)", [uid, d.c, d.id, data, d.updatedAt, !!d.deleted, rev]);
          accepted.push({ c: d.c, id: d.id });
        }
        return { accepted: accepted, rejected: rejected, rev: await currentRev() };
      }).catch(function(e){ writeChain = Promise.resolve(); throw e; }));
      send(req, res, 200, result); return;
    }
    if(path === "/api/export" && req.method === "GET"){
      const r = await pool.query("SELECT c, id, data, updated_at, deleted, rev FROM docs WHERE user_id = $1 ORDER BY rev ASC", [uid]);
      await audit("export", "", ip, true);
      send(req, res, 200, { exportedAt: new Date().toISOString(), docs: r.rows.map(function(d){ return { c: d.c, id: d.id, data: d.deleted ? null : d.data, updatedAt: d.updated_at, deleted: !!d.deleted, rev: Number(d.rev) }; }) }); return;
    }
    fail(req, res, 404, "introuvable", "Adresse inconnue.");
  }

  return http.createServer(function(req, res){
    handle(req, res).catch(function(e){
      if(e && e.code && e.error){ try{ fail(req, res, e.code, e.error, e.message); }catch(x){} return; }
      console.error("erreur:", e && e.message);
      try{ fail(req, res, 500, "erreur_serveur", "Erreur du serveur."); }catch(x){}
    });
  });
}

function configFromEnv(env){
  return {
    maxUsers: Math.max(1, parseInt(env.MAX_USERS) || 20),
    port: parseInt(env.PORT) || 8080,
    dbUrl: env.DATABASE_URL || env.POSTGRESQL_ADDON_URI || "",
    secret: env.JWT_SECRET || "",
    setupCode: env.SETUP_CODE || "",
    origins: String(env.ALLOWED_ORIGIN || "").split(",").map(function(s){ return s.trim().replace(/\/$/, ""); }).filter(Boolean),
    ssl: env.PGSSL === "1",
    poolMax: Math.max(1, Math.min(20, parseInt(env.PG_POOL_MAX) || 3))
  };
}

module.exports = { createApp, initDb, configFromEnv, hashPassword, checkPassword, sign, verify };

if(require.main === module){
  const cfg = configFromEnv(process.env);
  if(!cfg.dbUrl){ console.error("DATABASE_URL manquant."); process.exit(1); }
  if(cfg.secret.length < 32){ console.error("JWT_SECRET manquant ou trop court (32 caractères minimum)."); process.exit(1); }
  if(!cfg.origins.length) console.warn("ALLOWED_ORIGIN vide : aucune application ne pourra se connecter.");
  const { Pool } = require("pg");
  const pool = new Pool({ connectionString: cfg.dbUrl, ssl: cfg.ssl ? { rejectUnauthorized: false } : undefined, max: cfg.poolMax });
  initDb(pool).then(function(){
    const server = createApp(pool, cfg);
    server.listen(cfg.port, function(){ console.log("Serveur Horus prêt sur le port " + cfg.port); });
    process.on("SIGTERM", function(){ server.close(function(){ pool.end().then(function(){ process.exit(0); }); }); });
  }).catch(function(e){ console.error("Démarrage impossible :", e.message); process.exit(1); });
}
