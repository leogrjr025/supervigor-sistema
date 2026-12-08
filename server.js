/* Super Vigor – servidor do sistema (Express + SQLite embutido do Node 22) */
const express = require("express");
const { DatabaseSync } = require("node:sqlite");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
fs.mkdirSync(path.join(DATA_DIR, "backups"), { recursive: true });
const db = new DatabaseSync(path.join(DATA_DIR, "supervigor.db"));
db.exec(`
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS docs(col TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL, PRIMARY KEY(col,id));
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL);
`);

/* ---- permissões ---- */
const COLS = ["inventarios", "lotes", "mov", "pa", "pacat", "formulas", "ordens", "mps", "log", "carregamentos"];
const IMUTAVEIS = ["mov", "log"];                 // só criar, nunca alterar/apagar
const SO_ADMIN_ESCREVE = ["formulas", "pacat"];    // catálogo/fórmulas: só administrador
const ROLES = ["admin", "operador"];

function hashPw(pw, salt) { return crypto.scryptSync(pw, salt, 64).toString("hex"); }
function checkPw(pw, u) {
  const a = Buffer.from(hashPw(pw, u.salt), "hex"), b = Buffer.from(u.hash, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function newUser(username, name, role, pw) {
  const salt = crypto.randomBytes(16).toString("hex");
  const id = "u_" + crypto.randomBytes(9).toString("base64url");
  db.prepare("INSERT INTO users(id,username,name,role,salt,hash,active,created_at) VALUES(?,?,?,?,?,?,1,?)")
    .run(id, username.toLowerCase().trim(), name.trim(), role, salt, hashPw(pw, salt), new Date().toISOString());
  return id;
}
function validaSenha(p) { return typeof p === "string" && p.length >= 8 && p.length <= 200; }

/* ---- documentos ---- */
const q = {
  list: db.prepare("SELECT id,data,version,updated_at FROM docs WHERE col=?"),
  get: db.prepare("SELECT id,data,version,updated_at FROM docs WHERE col=? AND id=?"),
  ins: db.prepare("INSERT OR REPLACE INTO docs(col,id,data,version,updated_at) VALUES(?,?,?,?,?)"),
  del: db.prepare("DELETE FROM docs WHERE col=? AND id=?"),
};
const rowOut = (r) => ({ id: r.id, data: JSON.parse(r.data), version: r.version, updatedAt: r.updated_at });
function setDoc(col, id, data) {
  const cur = q.get.get(col, id);
  q.ins.run(col, id, JSON.stringify(data), cur ? cur.version + 1 : 1, new Date().toISOString());
}

/* ---- tempo real (SSE) ---- */
const clients = new Set();
function avisa(col) { const msg = `data: ${JSON.stringify({ col })}\n\n`; for (const r of clients) { try { r.write(msg); } catch (e) {} } }

/* ---- app ---- */
const app = express();
app.disable("x-powered-by");
app.set("trust proxy", true);
app.use(express.json({ limit: "60mb" }));
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "same-origin");
  next();
});

function cookies(req) {
  const o = {}; (req.headers.cookie || "").split(";").forEach((p) => { const i = p.indexOf("="); if (i > 0) o[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); });
  return o;
}
function auth(req, res, next) {
  const t = cookies(req).sv_sid;
  if (t) {
    const s = db.prepare("SELECT s.user_id,s.expires,u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?").get(t);
    if (s && s.expires > Date.now() && s.active) { req.user = { id: s.id, username: s.username, name: s.name, role: s.role }; req.token = t; return next(); }
  }
  res.status(401).json({ error: "nao_autenticado" });
}
const soAdmin = (req, res, next) => (req.user.role === "admin" ? next() : res.status(403).json({ error: "sem_permissao" }));

/* limite simples de tentativas de login */
const tentativas = new Map();
function bloqueado(ip) { const t = tentativas.get(ip); return t && t.n >= 8 && Date.now() - t.ts < 15 * 60 * 1000; }
function falhou(ip) { const t = tentativas.get(ip); if (!t || Date.now() - t.ts > 15 * 60 * 1000) tentativas.set(ip, { n: 1, ts: Date.now() }); else t.n++; }

app.get("/api/status", (req, res) => {
  const n = db.prepare("SELECT COUNT(*) c FROM users").get().c;
  res.json({ ok: true, precisaCriarAdmin: n === 0 });
});
/* primeiro acesso: cria o administrador (só funciona se ainda não existe nenhum usuário) */
app.post("/api/setup", (req, res) => {
  const n = db.prepare("SELECT COUNT(*) c FROM users").get().c;
  if (n > 0) return res.status(403).json({ error: "ja_configurado" });
  const { username, name, password } = req.body || {};
  if (!username || !name || !validaSenha(password)) return res.status(400).json({ error: "dados_invalidos", msg: "Preencha usuário, nome e senha (mínimo 8 caracteres)." });
  newUser(username, name, "admin", password);
  res.json({ ok: true });
});
app.post("/api/login", (req, res) => {
  const ip = req.ip;
  if (bloqueado(ip)) return res.status(429).json({ error: "muitas_tentativas", msg: "Muitas tentativas. Aguarde 15 minutos." });
  const { username, password } = req.body || {};
  const u = db.prepare("SELECT * FROM users WHERE username=?").get(String(username || "").toLowerCase().trim());
  if (!u || !u.active || typeof password !== "string" || !checkPw(password, u)) { falhou(ip); return res.status(401).json({ error: "credenciais", msg: "Usuário ou senha incorretos." }); }
  tentativas.delete(ip);
  const token = crypto.randomBytes(32).toString("base64url");
  db.prepare("INSERT INTO sessions(token,user_id,expires) VALUES(?,?,?)").run(token, u.id, Date.now() + 12 * 3600 * 1000);
  const secure = req.protocol === "https" ? "; Secure" : "";
  res.setHeader("Set-Cookie", `sv_sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${12 * 3600}${secure}`);
  res.json({ id: u.id, username: u.username, name: u.name, role: u.role });
});
app.post("/api/logout", auth, (req, res) => {
  db.prepare("DELETE FROM sessions WHERE token=?").run(req.token);
  res.setHeader("Set-Cookie", "sv_sid=; HttpOnly; Path=/; Max-Age=0");
  res.json({ ok: true });
});
app.get("/api/me", auth, (req, res) => res.json(req.user));
app.post("/api/me/senha", auth, (req, res) => {
  const { atual, nova } = req.body || {};
  const u = db.prepare("SELECT * FROM users WHERE id=?").get(req.user.id);
  if (!checkPw(String(atual || ""), u)) return res.status(400).json({ error: "senha_atual", msg: "Senha atual incorreta." });
  if (!validaSenha(nova)) return res.status(400).json({ error: "senha_fraca", msg: "A nova senha precisa ter no mínimo 8 caracteres." });
  const salt = crypto.randomBytes(16).toString("hex");
  db.prepare("UPDATE users SET salt=?,hash=? WHERE id=?").run(salt, hashPw(nova, salt), u.id);
  res.json({ ok: true });
});

/* nomes para o histórico (qualquer usuário logado) */
app.get("/api/nomes", auth, (req, res) => {
  const o = { u_JT8mxWSOQRZNVnjf_3R68A: "Leonardo (sistema antigo)" }; db.prepare("SELECT id,name FROM users").all().forEach((u) => (o[u.id] = u.name)); res.json(o);
});

/* dados */
function colOk(req, res, next) { if (!COLS.includes(req.params.col)) return res.status(404).json({ error: "colecao" }); next(); }
app.get("/api/c/:col", auth, colOk, (req, res) => res.json(q.list.all(req.params.col).map(rowOut)));
app.get("/api/c/:col/:id", auth, colOk, (req, res) => {
  const r = q.get.get(req.params.col, req.params.id);
  if (!r) return res.status(404).json({ error: "nao_existe", code: "not-found" });
  res.json(rowOut(r));
});
app.put("/api/c/:col/:id", auth, colOk, (req, res) => {
  const { col, id } = req.params;
  if (SO_ADMIN_ESCREVE.includes(col) && req.user.role !== "admin") return res.status(403).json({ error: "sem_permissao", code: "permission-denied" });
  if (IMUTAVEIS.includes(col) && q.get.get(col, id)) return res.status(409).json({ error: "imutavel", code: "immutable" });
  if (!req.body || typeof req.body !== "object" || Array.isArray(req.body)) return res.status(400).json({ error: "dados" });
  setDoc(col, id, req.body); avisa(col); res.json({ ok: true });
});
app.patch("/api/c/:col/:id", auth, colOk, (req, res) => {
  const { col, id } = req.params;
  if (SO_ADMIN_ESCREVE.includes(col) && req.user.role !== "admin") return res.status(403).json({ error: "sem_permissao", code: "permission-denied" });
  if (IMUTAVEIS.includes(col)) return res.status(409).json({ error: "imutavel", code: "immutable" });
  const cur = q.get.get(col, id);
  if (!cur) return res.status(404).json({ error: "nao_existe", code: "not-found" });
  setDoc(col, id, Object.assign(JSON.parse(cur.data), req.body || {})); avisa(col); res.json({ ok: true });
});
app.delete("/api/c/:col/:id", auth, colOk, (req, res) => {
  const { col, id } = req.params;
  if (req.user.role !== "admin") return res.status(403).json({ error: "sem_permissao", code: "permission-denied" });
  if (IMUTAVEIS.includes(col)) return res.status(409).json({ error: "imutavel", code: "immutable" });
  q.del.run(col, id); avisa(col); res.json({ ok: true });
});
app.get("/api/events", auth, (req, res) => {
  res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache", Connection: "keep-alive", "X-Accel-Buffering": "no" });
  res.write("retry: 3000\n\n");
  clients.add(res);
  const hb = setInterval(() => { try { res.write(": hb\n\n"); } catch (e) {} }, 25000);
  req.on("close", () => { clearInterval(hb); clients.delete(res); });
});

/* usuários (administrador) */
app.get("/api/usuarios", auth, soAdmin, (req, res) =>
  res.json(db.prepare("SELECT id,username,name,role,active,created_at FROM users ORDER BY name").all()));
app.post("/api/usuarios", auth, soAdmin, (req, res) => {
  const { username, name, role, password } = req.body || {};
  if (!username || !name || !ROLES.includes(role) || !validaSenha(password)) return res.status(400).json({ error: "dados", msg: "Preencha usuário, nome, perfil e senha (mínimo 8 caracteres)." });
  if (!/^[a-z0-9._-]{3,40}$/i.test(username)) return res.status(400).json({ error: "dados", msg: "Usuário: 3 a 40 caracteres (letras, números, ponto, hífen ou _)." });
  try { newUser(username, name, role, password); } catch (e) { return res.status(409).json({ error: "existe", msg: "Esse usuário já existe." }); }
  res.json({ ok: true });
});
app.patch("/api/usuarios/:id", auth, soAdmin, (req, res) => {
  const u = db.prepare("SELECT * FROM users WHERE id=?").get(req.params.id);
  if (!u) return res.status(404).json({ error: "nao_existe" });
  const { name, role, active, password } = req.body || {};
  if (u.id === req.user.id && (active === false || (role && role !== "admin"))) return res.status(400).json({ error: "si_mesmo", msg: "Você não pode desativar nem rebaixar o seu próprio usuário." });
  if (name) db.prepare("UPDATE users SET name=? WHERE id=?").run(String(name).trim(), u.id);
  if (role && ROLES.includes(role)) db.prepare("UPDATE users SET role=? WHERE id=?").run(role, u.id);
  if (typeof active === "boolean") { db.prepare("UPDATE users SET active=? WHERE id=?").run(active ? 1 : 0, u.id); if (!active) db.prepare("DELETE FROM sessions WHERE user_id=?").run(u.id); }
  if (password) {
    if (!validaSenha(password)) return res.status(400).json({ error: "senha_fraca", msg: "Senha: mínimo 8 caracteres." });
    const salt = crypto.randomBytes(16).toString("hex");
    db.prepare("UPDATE users SET salt=?,hash=? WHERE id=?").run(salt, hashPw(password, salt), u.id);
    db.prepare("DELETE FROM sessions WHERE user_id=?").run(u.id);
  }
  res.json({ ok: true });
});

/* backup e importação (administrador) */
function exporta() {
  const col = {}; COLS.forEach((c) => (col[c] = q.list.all(c).map((r) => Object.assign(JSON.parse(r.data), { id: r.id }))));
  return { sistema: "supervigor", versao: 1, exportadoEm: new Date().toISOString(), colecoes: col };
}
app.get("/api/backup", auth, soAdmin, (req, res) => res.json(exporta()));
app.post("/api/importar", auth, soAdmin, (req, res) => {
  const b = req.body;
  if (!b || b.sistema !== "supervigor" || !b.colecoes) return res.status(400).json({ error: "formato", msg: "Arquivo inválido: use o 'Backup completo (JSON)' do sistema antigo." });
  const vazio = COLS.every((c) => q.list.all(c).length === 0);
  if (!vazio && !req.query.forcar) return res.status(409).json({ error: "nao_vazio", msg: "O sistema já tem dados. A importação só é permitida em um sistema vazio." });
  let n = 0;
  db.exec("BEGIN");
  try {
    COLS.forEach((c) => (b.colecoes[c] || []).forEach((d) => { if (!d || !d.id) return; const o = Object.assign({}, d); setDoc(c, String(d.id), o); n++; }));
    db.exec("COMMIT");
  } catch (e) { db.exec("ROLLBACK"); return res.status(500).json({ error: "falha", msg: "Falha ao importar; nada foi alterado." }); }
  COLS.forEach(avisa);
  res.json({ ok: true, registros: n });
});

/* backup automático diário (mantém 30) */
function backupAuto() {
  try {
    const dir = path.join(DATA_DIR, "backups");
    const nome = "auto-" + new Date().toISOString().slice(0, 10) + ".json";
    const f = path.join(dir, nome);
    if (!fs.existsSync(f)) fs.writeFileSync(f, JSON.stringify(exporta()));
    const todos = fs.readdirSync(dir).filter((x) => x.startsWith("auto-")).sort();
    todos.slice(0, Math.max(0, todos.length - 30)).forEach((x) => fs.unlinkSync(path.join(dir, x)));
  } catch (e) { console.error("backup auto falhou:", e.message); }
}
if (!process.env.SEM_BACKUP_AUTO) { backupAuto(); setInterval(backupAuto, 6 * 3600 * 1000).unref(); }
setInterval(() => db.prepare("DELETE FROM sessions WHERE expires<?").run(Date.now()), 3600 * 1000).unref();

/* páginas */
app.get(["/", "/index.html"], (req, res) => { res.setHeader("Cache-Control", "no-cache"); res.sendFile(path.join(__dirname, "index.html")); });
app.use("/api", (req, res) => res.status(404).json({ error: "rota" }));

/* CLI: node server.js criar-admin <usuario> "<Nome>" <senha>  /  redefinir <usuario> <senha> */
if (process.argv[2] === "criar-admin") {
  const [, , , u, n, p] = process.argv;
  if (!u || !n || !validaSenha(p)) { console.log('Uso: node server.js criar-admin usuario "Nome Completo" senha(8+)'); process.exit(1); }
  newUser(u, n, "admin", p); console.log("Administrador criado."); process.exit(0);
}
if (process.argv[2] === "redefinir") {
  const [, , , u, p] = process.argv;
  if (!u || !validaSenha(p)) { console.log("Uso: node server.js redefinir usuario novaSenha(8+)"); process.exit(1); }
  const salt = crypto.randomBytes(16).toString("hex");
  const r = db.prepare("UPDATE users SET salt=?,hash=?,active=1 WHERE username=?").run(salt, hashPw(p, salt), u.toLowerCase());
  console.log(r.changes ? "Senha redefinida." : "Usuário não encontrado."); process.exit(0);
}

if (require.main === module) app.listen(PORT, () => console.log("Super Vigor rodando na porta " + PORT));
module.exports = app;
