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

try { db.exec("ALTER TABLE users ADD COLUMN perms TEXT"); } catch (e) {}
try { db.exec("ALTER TABLE users ADD COLUMN cargo TEXT"); } catch (e) {}
/* ---- permissões ---- */
const COLS = ["inventarios", "lotes", "mov", "pa", "pacat", "formulas", "ordens", "mps", "log", "carregamentos", "movvend"];
const IMUTAVEIS = ["mov", "log", "movvend"];                 // só criar, nunca alterar/apagar
const ROLES = ["admin", "operador"];

/* ---- permissões por usuário ---- */
const CATALOGO = [
  { titulo: "Abas que a pessoa pode ver", itens: [
    ["v_painel", "Painel"], ["v_producao", "Produção"], ["v_carregamentos", "Carregamentos"], ["v_inventario", "Inventário"],
    ["v_mp", "Estoque de MP"], ["v_produto", "Produto acabado"], ["v_entrada", "Entrada de lotes"], ["v_cadastro", "Cadastro de MP"],
    ["v_formulas", "Fórmulas"], ["v_historico", "Histórico"],
    ["v_vsaulo", "Estoque Saulo (vendedor)"], ["v_vmaria", "Estoque Maria Karoliny (vendedora)"] ] },
  { titulo: "Produção", itens: [
    ["p_criar", "Criar ordem de produção"], ["p_concluir", "Concluir produção (dá baixa nas MP e entrada no estoque)"],
    ["p_cancelar", "Cancelar ordem"], ["p_excluir", "Excluir ordem"] ] },
  { titulo: "Carregamentos", itens: [
    ["c_criar", "Montar e alterar carregamento em andamento (emitir folha)"], ["c_finalizar", "Finalizar carregamento (baixa o estoque)"],
    ["c_cancelar", "Cancelar carregamento em andamento"], ["c_cancelar_final", "Cancelar carregamento já finalizado (devolve ao estoque)"] ] },
  { titulo: "Inventário", itens: [
    ["i_contar", "Criar inventário, contar e salvar"], ["i_concluir", "Concluir inventário (pode ajustar o estoque) ou cancelar"] ] },
  { titulo: "Estoque de matéria-prima", itens: [
    ["e_lancar", "Lançar entrada de lotes"], ["mp_baixa", "Dar baixa manual em lote"], ["mp_ajuste", "Ajustar saldo de lote"], ["mp_excluir", "Excluir lote"] ] },
  { titulo: "Produto acabado", itens: [
    ["pa_entrada", "Lançar lote de produto acabado"], ["pa_baixa", "Dar baixa manual em lote"], ["pa_ajuste", "Ajustar saldo de lote"], ["pa_excluir", "Excluir lote"],
    ["pa_cadastro", "Cadastrar, editar e inativar produtos"] ] },
  { titulo: "Estoque dos vendedores (não entra no total do painel)", itens: [
    ["ev_entrada", "Lançar entrada no estoque de um vendedor"], ["ev_baixa", "Dar baixa no estoque de um vendedor"] ] },
  { titulo: "Cadastros", itens: [
    ["mps_editar", "Cadastrar e inativar matérias-primas"], ["f_editar", "Criar, editar e excluir fórmulas"] ] }
];
const TODAS = []; CATALOGO.forEach((g) => g.itens.forEach((i) => TODAS.push(i[0])));
function mk(lista) { const o = {}; TODAS.forEach((k) => (o[k] = lista === "*" || lista.includes(k))); return o; }
const VIEWS = TODAS.filter((k) => k.startsWith("v_"));
const VIEWS_PADRAO = VIEWS.filter((k) => !k.startsWith("v_v"));  // abas dos vendedores só quem o administrador liberar
const PRESETS = {
  operador: { nome: "Operador (padrão)", perms: mk([...VIEWS_PADRAO, "p_criar", "p_concluir", "p_cancelar", "c_criar", "c_finalizar", "c_cancelar", "i_contar", "e_lancar", "mp_baixa", "pa_entrada", "pa_baixa", "mps_editar"]) },
  socio: { nome: "Sócio (tudo, menos administrar usuários)", perms: mk("*") },
  expedicao: { nome: "Expedição (só a aba Carregamentos: monta a folha e cancela o que está em andamento)", perms: mk(["v_carregamentos", "c_criar", "c_cancelar"]) },
  consulta: { nome: "Somente consulta", perms: mk(VIEWS_PADRAO) },
  nenhuma: { nome: "Nenhuma permissão", perms: mk([]) },
};
function permsEfetivas(u) {
  if (u.role === "admin") return mk("*");
  let p = null; try { p = u.perms ? JSON.parse(u.perms) : null; } catch (e) {}
  if (!p) return Object.assign({}, PRESETS.operador.perms);
  const o = {}; TODAS.forEach((k) => (o[k] = p[k] === true)); return o;
}
function limpaPerms(p) { const o = {}; TODAS.forEach((k) => (o[k] = !!(p && p[k] === true))); return o; }
function userOut(u) { return { id: u.id, username: u.username, name: u.name, role: u.role, cargo: u.cargo || "", perms: permsEfetivas(u) }; }

function hashPw(pw, salt) { return crypto.scryptSync(pw, salt, 64).toString("hex"); }
function checkPw(pw, u) {
  const a = Buffer.from(hashPw(pw, u.salt), "hex"), b = Buffer.from(u.hash, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function newUser(username, name, role, pw, perms, cargo) {
  const salt = crypto.randomBytes(16).toString("hex");
  const id = "u_" + crypto.randomBytes(9).toString("base64url");
  db.prepare("INSERT INTO users(id,username,name,role,salt,hash,active,created_at,perms,cargo) VALUES(?,?,?,?,?,?,1,?,?,?)")
    .run(id, username.toLowerCase().trim(), name.trim(), role, salt, hashPw(pw, salt), new Date().toISOString(), perms ? JSON.stringify(limpaPerms(perms)) : null, cargo ? String(cargo).trim().slice(0, 60) : null);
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
    if (s && s.expires > Date.now() && s.active) { req.user = userOut(s); req.token = t; return next(); }
  }
  res.status(401).json({ error: "nao_autenticado" });
}
const REGRAS = {
  ordens: { w: ["p_criar", "p_concluir", "p_cancelar"], d: ["p_excluir"] },
  carregamentos: { w: ["c_criar", "c_finalizar", "c_cancelar", "c_cancelar_final"], d: [] },
  inventarios: { w: ["i_contar", "i_concluir"], d: [] },
  formulas: { w: ["f_editar"], d: ["f_editar"] },
  pacat: { w: ["pa_cadastro"], d: [] },
  mps: { w: ["mps_editar", "e_lancar", "p_concluir"], d: [] },
  lotes: { w: ["e_lancar", "mp_baixa", "mp_ajuste", "p_concluir", "c_finalizar", "c_cancelar_final", "i_concluir"], d: ["mp_excluir"] },
  pa: { w: ["pa_entrada", "pa_baixa", "pa_ajuste", "p_concluir", "c_finalizar", "c_cancelar_final", "i_concluir", "pa_cadastro"], d: ["pa_excluir"] },
  movvend: { w: ["ev_entrada", "ev_baixa"], d: [] },
  mov: { w: TODAS.filter((k) => !k.startsWith("v_")), d: [] },
  log: { w: TODAS.filter((k) => !k.startsWith("v_")), d: [] },
};
function pode(user, col, op) {
  if (user.role === "admin") return true;
  const r = REGRAS[col]; if (!r) return false;
  return (op === "delete" ? r.d : r.w).some((k) => user.perms && user.perms[k]);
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
  res.json(userOut(u));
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
  if (!pode(req.user, col, "write")) return res.status(403).json({ error: "sem_permissao", code: "permission-denied" });
  if (IMUTAVEIS.includes(col) && q.get.get(col, id)) return res.status(409).json({ error: "imutavel", code: "immutable" });
  if (!req.body || typeof req.body !== "object" || Array.isArray(req.body)) return res.status(400).json({ error: "dados" });
  setDoc(col, id, req.body); avisa(col); res.json({ ok: true });
});
app.patch("/api/c/:col/:id", auth, colOk, (req, res) => {
  const { col, id } = req.params;
  if (!pode(req.user, col, "write")) return res.status(403).json({ error: "sem_permissao", code: "permission-denied" });
  if (IMUTAVEIS.includes(col)) return res.status(409).json({ error: "imutavel", code: "immutable" });
  const cur = q.get.get(col, id);
  if (!cur) return res.status(404).json({ error: "nao_existe", code: "not-found" });
  setDoc(col, id, Object.assign(JSON.parse(cur.data), req.body || {})); avisa(col); res.json({ ok: true });
});
app.delete("/api/c/:col/:id", auth, colOk, (req, res) => {
  const { col, id } = req.params;
  if (!pode(req.user, col, "delete")) return res.status(403).json({ error: "sem_permissao", code: "permission-denied" });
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
app.get("/api/permissoes", auth, soAdmin, (req, res) => res.json({ catalogo: CATALOGO, presets: Object.fromEntries(Object.entries(PRESETS).map(([k, v]) => [k, { nome: v.nome, perms: v.perms }])) }));
app.get("/api/usuarios", auth, soAdmin, (req, res) =>
  res.json(db.prepare("SELECT * FROM users ORDER BY name").all().map((u) => Object.assign(userOut(u), { active: u.active, created_at: u.created_at }))));
app.post("/api/usuarios", auth, soAdmin, (req, res) => {
  const { username, name, role, password, perms, cargo } = req.body || {};
  if (!username || !name || !ROLES.includes(role) || !validaSenha(password)) return res.status(400).json({ error: "dados", msg: "Preencha usuário, nome, perfil e senha (mínimo 8 caracteres)." });
  if (!/^[a-z0-9._-]{3,40}$/i.test(username)) return res.status(400).json({ error: "dados", msg: "Usuário: 3 a 40 caracteres (letras, números, ponto, hífen ou _)." });
  try { newUser(username, name, role, password, role === "admin" ? null : (perms || PRESETS.operador.perms), cargo); } catch (e) { return res.status(409).json({ error: "existe", msg: "Esse usuário já existe." }); }
  res.json({ ok: true });
});
app.patch("/api/usuarios/:id", auth, soAdmin, (req, res) => {
  const u = db.prepare("SELECT * FROM users WHERE id=?").get(req.params.id);
  if (!u) return res.status(404).json({ error: "nao_existe" });
  const { name, role, active, password, perms, cargo } = req.body || {};
  if (perms && typeof perms === "object") db.prepare("UPDATE users SET perms=? WHERE id=?").run(JSON.stringify(limpaPerms(perms)), u.id);
  if (typeof cargo === "string") db.prepare("UPDATE users SET cargo=? WHERE id=?").run(cargo.trim().slice(0, 60) || null, u.id);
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
  const vazio = COLS.filter((c) => c !== "movvend").every((c) => q.list.all(c).length === 0);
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

/* estoque inicial dos vendedores (uma única vez; fica gravado como movimentação "Estoque inicial") */
(function seedVendedores() {
  try {
    if (q.get.get("_meta", "seed_vend_1")) return;
    const PRODS = ["Vigor ConfiMax", "VigPhos Reprodução", "VigMax 30M", "VigMax Bezerro", "VigMax Pre-Parto", "VigMax 30MB", "AgroMilk Lactação", "Vigmilk Biossac", "VigPhos Leite Vitaminado", "VigPhos L Vitaminado MS", "Beef Plus Engorda", "VigMilk Bio Advantage", "VigPhos Mix 35", "Protevig Estrela", "VigMilk Bio 40", "VigMax Nucleo M", "Vigmilk 35 TP", "Vig Energy + @ M Novo", "VigPhos Corte", "Vigphós 90 ADE", "Vigphós Recria", "Biophós Creep", "Biophós Pré Parto", "Suino", "Protevig Aguas", "Biophós Bezerra"];
    const SAULO = [12, 31, 4, 9, 5, 0, 5, 38, 0, 10, 0, 33, 9, 38, 6, 43, 12, 0, 5, 0, 0, 0, 1, 4, 1, 0];
    const ts = new Date().toISOString();
    db.exec("BEGIN");
    PRODS.forEach((p, i) => {
      if (!SAULO[i]) return;
      const id = "ini_saulo_" + i;
      setDoc("movvend", id, { id, ts, por: null, vend: "saulo", tipo: "entrada", produto: p, sacos: SAULO[i], data: "2026-12-17", obs: "Estoque inicial" });
    });
    setDoc("_meta", "seed_vend_1", { ts });
    db.exec("COMMIT");
  } catch (e) { try { db.exec("ROLLBACK"); } catch (_) {} console.error("seed vendedores falhou:", e.message); }
})();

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
