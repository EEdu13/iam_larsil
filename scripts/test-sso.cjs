// Teste local do login único (SSO), SEM banco: sobe as rotas /api/sso num express de teste
// com um pool falso em memória. O resto é o código real (resolverAcesso, auditar, sessao, jwt).
// Roda: node scripts/test-sso.cjs        (porta 39xx, encerra sozinho)
//
// Envs de teste são definidas aqui ANTES de carregar os módulos: DB_PASSWORD fictícia impede que
// o db.cjs carregue o .env de verdade, e o JWT_SECRET é só deste teste.

process.env.DB_PASSWORD = "teste-sem-banco";
process.env.JWT_SECRET = "segredo-jwt-so-do-teste-sso-0123456789";
process.env.JWT_EXPIRA = "1h";
process.env.ADMIN_LOGINS = "";
delete process.env.NODE_ENV;
delete process.env.RAILWAY_ENVIRONMENT;
delete process.env.RAILWAY_ENVIRONMENT_NAME;
const SEG_FAC = "segredo-facilities-de-teste-0123456789abcdef";
const SEG_CTRL = "segredo-controladoria-de-teste-0123456789abc";
process.env.SSO_SEGREDO_FACILITIES = SEG_FAC;
process.env.SSO_SEGREDO_CONTROLADORIA = SEG_CTRL;
process.env.SSO_SEGREDO_PCP = "segredo-pcp-de-teste-0123456789abcdefghijk";
process.env.SSO_SEGREDO_CURTO = "curto"; // < 32 caracteres = desligado
delete process.env.SSO_SEGREDO_PORTALPCP;
process.env.SSO_URL_CONTROLADORIA = "http://localhost:5199/";
process.env.SSO_URL_PCP = "http://localhost:8080";

const express = require("express");
const jwt = require("jsonwebtoken");
const { assinar } = require("../src/lib/jwt.cjs");
const { criarRotasSso, urlDoSistema } = require("../src/auth/sso-routes.cjs");
const { decidirUrlBase } = require("../src/lib/url-sistema.cjs");

// ── dados falsos ─────────────────────────────────────────────────────────────
const usuarios = {
  1: { ID: 1, LOGIN: "ana.teste", NOME: "ANA TESTE", CPF: null, ATIVO: true, SENHA_PROVISORIA: false, EMAIL: "ana@teste", TELEFONE_EMPRESARIAL: null },
  2: { ID: 2, LOGIN: "bia.teste", NOME: "BIA TESTE", CPF: null, ATIVO: true, SENHA_PROVISORIA: false },
  3: { ID: 3, LOGIN: "caio.teste", NOME: "CAIO TESTE", CPF: null, ATIVO: false, SENHA_PROVISORIA: false },
  4: { ID: 4, LOGIN: "dani.teste", NOME: "DANI TESTE", CPF: null, ATIVO: true, SENHA_PROVISORIA: false },
  5: { ID: 5, LOGIN: "eva.teste", NOME: "EVA TESTE", CPF: null, ATIVO: true, SENHA_PROVISORIA: true },
  6: { ID: 6, LOGIN: "fabi.teste", NOME: "FABI TESTE", CPF: null, ATIVO: true, SENHA_PROVISORIA: false },
};
// papéis → permissões
const papelPerms = { FIN: ["facilities.acesso", "controladoria.acesso"], PCP: ["pcp.tela:/home"], NADA: [] };
const usuarioPapeis = { 1: ["FIN"], 2: ["NADA"], 3: ["FIN"], 4: [], 5: ["FIN"], 6: ["PCP"] };
const excecoes = { 5: [{ COD: "facilities.acesso", TIPO: "NEGAR" }] };
const escopos = { 4: [{ TIPO: "GLOBAL", VALOR: null }] };
const sistemas = [
  { CODIGO: "FACILITIES", NOME: "PLANTSIL Facilities", URL_BASE: "https://portalfacilities.up.railway.app/", ATIVO: true, TEM_ACESSO: 1 },
  { CODIGO: "CONTROLADORIA", NOME: "Portal Controladoria", URL_BASE: "http://localhost:5173", ATIVO: true, TEM_ACESSO: 1 },
  { CODIGO: "PCP", NOME: "Painel PCP", URL_BASE: null, ATIVO: true, TEM_ACESSO: 0 },
  { CODIGO: "FROTAS", NOME: "Portal Frotas", URL_BASE: null, ATIVO: true, TEM_ACESSO: 1 },
  { CODIGO: "PORTALPCP", NOME: "Portal PCP", URL_BASE: "https://portalpcp.up.railway.app", ATIVO: true, TEM_ACESSO: 1 },
  { CODIGO: "VELHO", NOME: "Sistema desativado", URL_BASE: "https://velho.example", ATIVO: false, TEM_ACESSO: 1 },
];
const auditoria = [];
let consultasProibidas = 0;

// ── pool falso: responde pelas consultas que as rotas fazem; qualquer outra coisa é erro ──
const poolFalso = {
  request() {
    const p = {};
    const req = {
      input(nome, _tipo, valor) { p[nome] = valor === undefined ? _tipo : valor; return req; },
      async query(texto) {
        if (/INSERT INTO .*IAM_AUDITORIA/s.test(texto)) {
          auditoria.push({ usuarioId: p.uid, acao: p.acao, detalhe: p.detalhe ? JSON.parse(p.detalhe) : null, ator: p.ator });
          return { recordset: [], rowsAffected: [1] };
        }
        if (/\b(INSERT|UPDATE|DELETE|MERGE|DROP|ALTER|CREATE)\b/i.test(texto)) { consultasProibidas++; throw new Error("escrita inesperada"); }
        if (/FROM .*IAM_USUARIOS WHERE ID = @id/s.test(texto)) {
          const u = usuarios[p.id];
          return { recordset: u ? [{ ...u, SENHA_HASH: "nao-usado" }] : [] };
        }
        if (/FROM .*IAM_SISTEMAS s/s.test(texto)) {
          return { recordset: sistemas.filter((s) => s.ATIVO && (p.c == null || s.CODIGO === p.c)) };
        }
        if (/IAM_USUARIO_PAPEIS/.test(texto)) { // resolverAcesso
          const ps = usuarioPapeis[p.id] || [];
          return {
            recordsets: [
              ps.map((n) => ({ PAPEL: n, ESCOPO_TIPO_PADRAO: null })),
              [...new Set(ps.flatMap((n) => papelPerms[n] || []))].map((c) => ({ COD: c })),
              excecoes[p.id] || [],
              escopos[p.id] || [],
            ],
          };
        }
        consultasProibidas++;
        throw new Error("consulta não prevista no teste: " + texto.slice(0, 80));
      },
    };
    return req;
  },
};

let relogio = Date.now();
const rotas = criarRotasSso({ getPool: async () => poolFalso, agora: () => relogio });
const app = express();
app.use(express.json());
app.use("/api/sso", rotas);

// ── utilidades ───────────────────────────────────────────────────────────────
let base = "";
let falhas = 0, oks = 0;
function conferir(nome, cond, extra = "") {
  if (cond) { oks++; console.log(`  ok   ${nome}`); }
  else { falhas++; console.log(`  FALHOU ${nome} ${extra}`); }
}
const tokenDe = (id) => assinar({ sub: id, login: usuarios[id].LOGIN });
async function chamar(metodo, rota, { token, corpo, segredo } = {}) {
  const h = { "Content-Type": "application/json" };
  if (token) h.Authorization = `Bearer ${token}`;
  if (segredo !== undefined) h["X-SSO-Segredo"] = segredo;
  const r = await fetch(base + rota, { method: metodo, headers: h, body: corpo ? JSON.stringify(corpo) : undefined });
  let json = null; try { json = await r.json(); } catch { /* sem corpo */ }
  return { status: r.status, json };
}
const codigoDaUrl = (url) => new URL(url).searchParams.get("codigo");
async function emitir(id, sistema) {
  const r = await chamar("POST", "/api/sso/codigo", { token: tokenDe(id), corpo: { sistema } });
  return { ...r, codigo: r.json?.url ? codigoDaUrl(r.json.url) : null };
}
const trocar = (codigo, sistema, segredo) => chamar("POST", "/api/sso/trocar", { corpo: { codigo, sistema }, segredo });

async function rodar() {
  console.log("\n── 1) meus-sistemas ──");
  let r = await chamar("GET", "/api/sso/meus-sistemas");
  conferir("sem Bearer → 401", r.status === 401);
  r = await chamar("GET", "/api/sso/meus-sistemas", { token: tokenDe(1) });
  const cods = (r.json?.sistemas || []).map((s) => s.codigo);
  conferir("ana vê FACILITIES e CONTROLADORIA", r.status === 200 && cods.includes("FACILITIES") && cods.includes("CONTROLADORIA"), JSON.stringify(r.json));
  conferir("ana NÃO vê PCP (sem pcp.*) nem FROTAS (sem URL) nem desativado", !cods.includes("PCP") && !cods.includes("FROTAS") && !cods.includes("VELHO"));
  const fac = r.json.sistemas.find((s) => s.codigo === "FACILITIES");
  conferir("URL sem barra final e sso=true", fac.url === "https://portalfacilities.up.railway.app" && fac.sso === true);
  const ctrl = r.json.sistemas.find((s) => s.codigo === "CONTROLADORIA");
  conferir("override SSO_URL_CONTROLADORIA vale", ctrl.url === "http://localhost:5199");
  r = await chamar("GET", "/api/sso/meus-sistemas", { token: tokenDe(4) });
  const codsG = r.json.sistemas.map((s) => s.codigo);
  conferir("global SEM permissão de portal não vê nenhum (decisão 10/12)", r.status === 200 && codsG.length === 0, JSON.stringify(r.json));
  r = await emitir(4, "FACILITIES");
  conferir("global SEM permissão não emite código → 403", r.status === 403);
  usuarioPapeis[4] = ["PCP"];
  r = await chamar("GET", "/api/sso/meus-sistemas", { token: tokenDe(4) });
  conferir("global com pcp.* vê só o PCP", r.json.sistemas.map((s) => s.codigo).join() === "PCP");
  r = await chamar("GET", "/api/sso/meus-sistemas", { token: tokenDe(6) });
  conferir("PCP sem pcp.acesso: quem tem pcp.tela:* vê", r.json.sistemas.map((s) => s.codigo).join() === "PCP");
  r = await chamar("GET", "/api/sso/meus-sistemas", { token: tokenDe(3) });
  conferir("conta inativa → 403", r.status === 403 && r.json.motivo === "INATIVO");

  console.log("\n── 2) emitir código ──");
  let e = await emitir(1, "facilities");
  conferir("ana emite p/ facilities (minúsculo aceito)", e.status === 200 && e.json.url.startsWith("https://portalfacilities.up.railway.app/sso?codigo="));
  conferir("código tem 32 bytes base64url", /^[A-Za-z0-9_-]{43}$/.test(e.codigo || ""));
  conferir("Map guarda só o hash, não o código", !rotas._interno.codigos.has(e.codigo) && rotas._interno.codigos.size === 1);
  conferir("auditou SSO_CODIGO", auditoria.some((a) => a.acao === "SSO_CODIGO" && a.usuarioId === 1 && a.detalhe.sistema === "FACILITIES"));
  r = await emitir(2, "FACILITIES");
  conferir("usuário sem acesso → 403 SEM_ACESSO", r.status === 403 && r.json.motivo === "SEM_ACESSO");
  r = await emitir(5, "FACILITIES");
  conferir("NEGAR individual derruba o acesso → 403", r.status === 403);
  r = await emitir(3, "FACILITIES");
  conferir("conta inativa → 403 INATIVO", r.status === 403 && r.json.motivo === "INATIVO");
  r = await emitir(1, "PORTALPCP");
  conferir("sistema sem segredo → 503 SSO_DESLIGADO", r.status === 503 && r.json.motivo === "SSO_DESLIGADO");
  r = await emitir(1, "CURTO");
  conferir("segredo curto (< 32) = desligado → 503", r.status === 503);
  r = await emitir(1, "../admin");
  conferir("sistema com caracteres inválidos → 400", r.status === 400);
  r = await emitir(1, "");
  conferir("sistema vazio → 400", r.status === 400);
  process.env.SSO_SEGREDO_NAOEXISTE = "x".repeat(40);
  r = await emitir(1, "NAOEXISTE");
  conferir("sistema inexistente → 404", r.status === 404);
  delete process.env.SSO_SEGREDO_NAOEXISTE;

  console.log("\n── 3) trocar ──");
  r = await trocar(e.codigo, "FACILITIES", "segredo-errado");
  conferir("segredo errado → 401", r.status === 401);
  r = await trocar(e.codigo, "FACILITIES", undefined);
  conferir("sem header de segredo → 401", r.status === 401);
  r = await trocar(e.codigo, "PORTALPCP", "qualquer");
  conferir("sistema sem segredo → 503", r.status === 503 && r.json.motivo === "SSO_DESLIGADO");
  r = await trocar(e.codigo, "FACILITIES", SEG_FAC);
  conferir("troca certa → 200 (segredo errado antes NÃO consumiu)", r.status === 200, JSON.stringify(r.json));
  const chaves = Object.keys(r.json || {}).sort().join();
  conferir("mesmo formato do /api/auth/login", chaves === "senha_provisoria,token,usuario"
    && ["id", "login", "nome", "cpf", "admin", "email", "telefone", "papeis", "permissoes", "escopos", "global"].every((k) => k in r.json.usuario));
  const dec = jwt.verify(r.json.token, process.env.JWT_SECRET);
  conferir("token válido do dono do código", dec.sub === 1 && dec.login === "ana.teste" && r.json.usuario.login === "ana.teste");
  conferir("auditou SSO_TROCA", auditoria.some((a) => a.acao === "SSO_TROCA" && a.usuarioId === 1 && a.detalhe.sistema === "FACILITIES"));
  r = await trocar(e.codigo, "FACILITIES", SEG_FAC);
  conferir("uso único: 2ª troca → 401", r.status === 401 && r.json.motivo === "CODIGO_INVALIDO");

  e = await emitir(1, "FACILITIES");
  relogio += 61_000;
  r = await trocar(e.codigo, "FACILITIES", SEG_FAC);
  conferir("código vencido (61 s) → 401", r.status === 401);

  e = await emitir(1, "FACILITIES");
  r = await trocar(e.codigo, "CONTROLADORIA", SEG_CTRL);
  conferir("código de outro sistema → 401", r.status === 401);
  r = await trocar(e.codigo, "FACILITIES", SEG_FAC);
  conferir("...e o código foi queimado na tentativa", r.status === 401);

  r = await trocar("abc", "FACILITIES", SEG_FAC);
  conferir("código mal formado → 401", r.status === 401);

  e = await emitir(1, "FACILITIES");
  usuarioPapeis[1] = ["NADA"]; // perdeu o acesso entre emitir e trocar
  r = await trocar(e.codigo, "FACILITIES", SEG_FAC);
  conferir("perdeu acesso antes da troca → 403", r.status === 403 && r.json.motivo === "SEM_ACESSO");
  conferir("auditou SSO_TROCA_NEGADA", auditoria.some((a) => a.acao === "SSO_TROCA_NEGADA"));
  usuarioPapeis[1] = ["FIN"];

  e = await emitir(1, "FACILITIES");
  usuarios[1].ATIVO = false; // desativada entre emitir e trocar
  r = await trocar(e.codigo, "FACILITIES", SEG_FAC);
  conferir("conta desativada antes da troca → 403 INATIVO", r.status === 403 && r.json.motivo === "INATIVO");
  usuarios[1].ATIVO = true;

  e = await emitir(4, "PCP");
  r = await trocar(e.codigo, "PCP", process.env.SSO_SEGREDO_PCP);
  conferir("global: token magro (permissões só no corpo)", r.status === 200 && jwt.decode(r.json.token).permissoes.length === 0 && r.json.usuario.global === true);

  console.log("\n── 4) limites e faxina ──");
  relogio += 61_000;
  rotas._interno.limparVencidos();
  conferir("faxina tira os códigos vencidos do Map", rotas._interno.codigos.size === 0, `size=${rotas._interno.codigos.size}`);
  let ultimo;
  for (let i = 0; i < 21; i++) ultimo = await emitir(6, "PCP");
  conferir("21º código no mesmo minuto → 429", ultimo.status === 429);
  for (let i = 0; i < 11; i++) ultimo = await trocar("x".repeat(43), "CONTROLADORIA", "errado");
  conferir("11º segredo errado no minuto → 429", ultimo.status === 429);
  e = await emitir(1, "CONTROLADORIA");
  r = await trocar(e.codigo, "CONTROLADORIA", SEG_CTRL);
  conferir("...mas o portal com o segredo certo continua trocando", r.status === 200);

  console.log("\n── 5) URL utilizável ──");
  conferir("dev aceita http://localhost", urlDoSistema("X", "http://localhost:5173") === "http://localhost:5173");
  conferir("caminho preservado (/financeiro)", urlDoSistema("X", "https://a.up.railway.app/financeiro/") === "https://a.up.railway.app/financeiro");
  conferir("javascript: recusado", urlDoSistema("X", "javascript:alert(1)") === null);
  conferir("vazio recusado", urlDoSistema("X", "") === null && urlDoSistema("X", null) === null);
  process.env.RAILWAY_ENVIRONMENT = "production";
  conferir("produção ignora URL_BASE (o registry grava) sem SSO_URL_*", urlDoSistema("X", "https://a.up.railway.app") === null);
  process.env.SSO_URL_X = "http://localhost:5173";
  conferir("produção recusa SSO_URL_* localhost", urlDoSistema("X", null) === null);
  process.env.SSO_URL_X = "http://a.up.railway.app";
  conferir("produção recusa SSO_URL_* http", urlDoSistema("X", null) === null);
  process.env.SSO_URL_X = "https://a.up.railway.app/financeiro/";
  conferir("produção aceita SSO_URL_* https", urlDoSistema("X", "https://dominio-do-atacante.example") === "https://a.up.railway.app/financeiro");
  delete process.env.SSO_URL_X;

  console.log("\n── 6) registry não desvia o código (produção) ──");
  const facCad = sistemas.find((s) => s.CODIGO === "FACILITIES");
  const urlOriginal = facCad.URL_BASE;
  facCad.URL_BASE = "https://dominio-do-atacante.example"; // como se a REGISTRY_KEY tivesse gravado
  let p = await emitir(1, "FACILITIES");
  conferir("sem SSO_URL_FACILITIES em produção: nenhum código emitido (404)", p.status === 404 && !p.codigo, JSON.stringify(p.json));
  r = await chamar("GET", "/api/sso/meus-sistemas", { token: tokenDe(4) });
  conferir("...e o sistema nem aparece na lista", r.status === 200 && !r.json.sistemas.some((s) => s.codigo === "FACILITIES"));
  process.env.SSO_URL_FACILITIES = "https://portalfacilities.up.railway.app";
  p = await emitir(1, "FACILITIES");
  conferir("com SSO_URL_FACILITIES: código vai para o host da env, não do cadastro",
    p.status === 200 && new URL(p.json.url).origin === "https://portalfacilities.up.railway.app", JSON.stringify(p.json));
  delete process.env.SSO_URL_FACILITIES;
  facCad.URL_BASE = urlOriginal;
  delete process.env.RAILWAY_ENVIRONMENT;

  console.log("\n── 7) registry: o que grava em URL_BASE ──");
  let d = decidirUrlBase({ recebida: undefined, atual: "https://a.up.railway.app", chaveMestra: false, producao: true });
  conferir("sync sem url_base não apaga a URL", d.gravar === null && d.aviso === null);
  d = decidirUrlBase({ recebida: "http://localhost:5173", atual: "https://a.up.railway.app", chaveMestra: false, producao: true });
  conferir("produção: url_base localhost ignorada com aviso", d.gravar === null && !!d.aviso);
  d = decidirUrlBase({ recebida: "http://a.up.railway.app", atual: null, chaveMestra: false, producao: true });
  conferir("produção: url_base http ignorada", d.gravar === null && !!d.aviso);
  d = decidirUrlBase({ recebida: "https://evil.example", atual: "https://a.up.railway.app", chaveMestra: true, producao: true });
  conferir("chave mestra NÃO troca URL válida existente", d.gravar === null && /mestra/.test(d.aviso || ""));
  d = decidirUrlBase({ recebida: "https://b.up.railway.app/", atual: "http://localhost:5173", chaveMestra: true, producao: true });
  conferir("chave mestra preenche URL inutilizável (localhost em produção)", d.gravar === "https://b.up.railway.app");
  d = decidirUrlBase({ recebida: "https://b.up.railway.app", atual: null, chaveMestra: true, producao: true });
  conferir("chave mestra preenche sistema sem URL", d.gravar === "https://b.up.railway.app");
  d = decidirUrlBase({ recebida: "https://b.up.railway.app", atual: "https://a.up.railway.app", chaveMestra: false, producao: true });
  conferir("chave do sistema troca a própria URL", d.gravar === "https://b.up.railway.app" && d.aviso === null);
  d = decidirUrlBase({ recebida: "https://a.up.railway.app/", atual: "https://a.up.railway.app", chaveMestra: true, producao: true });
  conferir("mesma URL: nada a gravar, sem aviso", d.gravar === null && d.aviso === null);
  d = decidirUrlBase({ recebida: "javascript:alert(1)", atual: null, chaveMestra: false, producao: false });
  conferir("dev: javascript: ignorado", d.gravar === null && !!d.aviso);

  conferir("nenhuma escrita fora da auditoria / consulta imprevista", consultasProibidas === 0);
}

const PORTA = 3947;
const servidor = app.listen(PORTA, "127.0.0.1", async () => {
  base = `http://127.0.0.1:${PORTA}`;
  try { await rodar(); } catch (err) { falhas++; console.error("erro no teste:", err); }
  rotas._interno.pararFaxina();
  servidor.close();
  console.log(`\n${oks} ok, ${falhas} falha(s)`);
  process.exitCode = falhas ? 1 : 0;
});
servidor.on("error", (err) => { console.error("não subiu na porta", PORTA, err.message); process.exitCode = 1; });
