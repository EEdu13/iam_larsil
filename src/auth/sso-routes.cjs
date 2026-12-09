// ════════════════════════════════════════════════════════════════════════════
// Login único (SSO) — o IAM entrega um CÓDIGO DE USO ÚNICO e o portal troca por sessão.
// ════════════════════════════════════════════════════════════════════════════
//   GET  /api/sso/meus-sistemas  (Bearer)                 -> { sistemas: [{ codigo, nome, url, sso }] }
//   POST /api/sso/codigo         (Bearer) { sistema }     -> { url: "<url do sistema>/sso?codigo=<código>" }
//   POST /api/sso/trocar         X-SSO-Segredo { codigo, sistema } -> mesmo corpo do POST /api/auth/login
//
// Por que código e não cookie: os portais vivem em *.up.railway.app (public suffix), então não
// existe cookie compartilhado. A Intranet pede um código ao IAM, abre o portal com ele na URL e o
// SERVIDOR do portal troca o código pelo token, servidor-a-servidor, com o segredo dele.
//
// Regras de segurança:
//   - código aleatório de 32 bytes (base64url); guardamos só o SHA-256, nunca o código;
//   - vale 60 s, uso único (apagado na troca, antes de responder, dê certo ou não);
//   - amarrado ao sistema: código emitido p/ FACILITIES não abre CONTROLADORIA;
//   - sem a env SSO_SEGREDO_<SISTEMA> (mín. 32 caracteres) o SSO daquele sistema fica DESLIGADO (503);
//   - segredo comparado em tempo constante (timingSafeEqual sobre o SHA-256 dos dois lados);
//   - conta ativa + acesso ao sistema conferidos no banco ao emitir E ao trocar;
//   - códigos ficam num Map em memória (o IAM roda 1 instância). Reiniciou = códigos somem (vivem 60 s).
//
// Regra de acesso a um sistema (a mesma que os consumidores aplicam ao token / ao /api/auth/resolve):
//   global → entra em todos;
//   sistema com permissão "<codigo>.acesso" cadastrada → precisa dela efetiva (papel/CONCEDER, sem NEGAR);
//   sistema sem "<codigo>.acesso" (ex.: PCP, que só tem pcp.tela:*) → precisa de alguma permissão "<codigo>.*".
// ════════════════════════════════════════════════════════════════════════════

const crypto = require("node:crypto");
const express = require("express");

const VALIDADE_CODIGO_MS = 60_000;
const MIN_SEGREDO = 32;
const MAX_CODIGOS = 10_000; // teto de memória: com o rate limit por usuário não chega perto disso
const reSistema = /^[A-Z][A-Z0-9_]{1,29}$/;
const reCodigo = /^[A-Za-z0-9_-]{43}$/; // 32 bytes em base64url sem padding

const sha256 = (txt) => crypto.createHash("sha256").update(String(txt)).digest();
const sha256Hex = (txt) => sha256(txt).toString("hex");

/** "facilities" → FACILITIES; devolve null se não for um código de sistema válido. */
function normalizarSistema(v) {
  const s = String(v || "").trim().toUpperCase();
  return reSistema.test(s) ? s : null;
}

function emProducao() {
  return process.env.NODE_ENV === "production" || !!process.env.RAILWAY_ENVIRONMENT || !!process.env.RAILWAY_ENVIRONMENT_NAME;
}

/**
 * URL utilizável do sistema: env SSO_URL_<CODIGO> (dev local) tem prioridade sobre IAM_SISTEMAS.URL_BASE.
 * Precisa ser http(s) válida; em produção só https e nunca localhost. Sem barra no fim.
 */
function urlDoSistema(codigo, urlBase) {
  const bruta = String(process.env[`SSO_URL_${codigo}`] || urlBase || "").trim();
  if (!bruta) return null;
  let u;
  try { u = new URL(bruta); } catch { return null; }
  if (u.protocol !== "https:" && u.protocol !== "http:") return null;
  if (u.username || u.password || u.search || u.hash) return null;
  if (emProducao()) {
    const local = ["localhost", "127.0.0.1", "[::1]", "0.0.0.0"].includes(u.hostname);
    if (u.protocol !== "https:" || local) return null;
  }
  return (u.origin + u.pathname).replace(/\/+$/, "");
}

/** Segredo do sistema (env SSO_SEGREDO_<CODIGO>) ou null = SSO desligado para ele. */
function segredoDoSistema(codigo) {
  const s = String(process.env[`SSO_SEGREDO_${codigo}`] || "");
  return s.length >= MIN_SEGREDO ? s : null;
}

function segredoConfere(recebido, esperado) {
  // hash dos dois lados → mesmo tamanho; timingSafeEqual não vaza o tamanho nem o prefixo certo
  return crypto.timingSafeEqual(sha256(recebido || ""), sha256(esperado));
}

function temAcessoAoSistema(acesso, codigo, temPermissaoAcesso) {
  if (!acesso) return false;
  if (acesso.global) return true;
  const ns = codigo.toLowerCase();
  const perms = acesso.permissoes || [];
  if (temPermissaoAcesso) return perms.includes(`${ns}.acesso`);
  return perms.some((p) => p.startsWith(`${ns}.`));
}

/** Janela fixa por chave. `tentar(chave)` → true se ainda cabe, false se estourou. */
function criarLimitador(maximo, janelaMs, agora) {
  const baldes = new Map();
  return {
    tentar(chave) {
      const t = agora();
      const b = baldes.get(chave);
      if (!b || t - b.ini >= janelaMs) { baldes.set(chave, { ini: t, n: 1 }); return true; }
      b.n += 1;
      return b.n <= maximo;
    },
    limpar() {
      const t = agora();
      for (const [k, b] of baldes) if (t - b.ini >= janelaMs) baldes.delete(k);
    },
    get tamanho() { return baldes.size; },
  };
}

/**
 * Monta o router. As dependências entram por parâmetro para o teste rodar sem banco
 * (scripts/test-sso.cjs); em produção vêm os módulos reais.
 */
function criarRotasSso(deps = {}) {
  const db = deps.db || require("../lib/db.cjs");
  const { sql, IAM_SCHEMA } = db;
  const getPool = deps.getPool || db.getPool;
  const auditar = deps.auditar || require("../lib/audit.cjs").auditar;
  const resolverAcesso = deps.resolverAcesso || require("../lib/acesso.cjs").resolverAcesso;
  const sessaoPadrao = deps.sessaoPadrao || require("../lib/sessao.cjs").sessaoPadrao;
  const requireAuth = deps.requireAuth || require("./middleware.cjs").requireAuth;
  const agora = deps.agora || Date.now;

  const codigos = new Map(); // sha256(código) hex → { sub, sistema, exp }
  const limiteCodigo = criarLimitador(20, 60_000, agora);       // por usuário
  const limiteLista = criarLimitador(60, 60_000, agora);        // por usuário
  const limiteTroca = criarLimitador(600, 60_000, agora);       // por sistema (segredo certo)
  const limiteSegredoErrado = criarLimitador(10, 60_000, agora); // por sistema: segredo errado

  function limparVencidos() {
    const t = agora();
    for (const [k, c] of codigos) if (c.exp <= t) codigos.delete(k);
    limiteCodigo.limpar(); limiteLista.limpar(); limiteTroca.limpar(); limiteSegredoErrado.limpar();
  }
  const faxina = setInterval(limparVencidos, 60_000);
  if (faxina.unref) faxina.unref(); // não segura o processo vivo

  async function buscarUsuario(pool, id) {
    const r = await pool.request().input("id", sql.Int, id)
      .query(`SELECT TOP 1 * FROM ${IAM_SCHEMA}.IAM_USUARIOS WHERE ID = @id`);
    return r.recordset[0] || null;
  }

  /** Sistemas ATIVOS (todos ou um) + se têm "<codigo>.acesso" cadastrada. */
  async function buscarSistemas(pool, codigo = null) {
    const r = await pool.request().input("c", sql.VarChar(30), codigo).query(`
      SELECT s.CODIGO, s.NOME, s.URL_BASE,
             CASE WHEN EXISTS (SELECT 1 FROM ${IAM_SCHEMA}.IAM_PERMISSOES p
                                WHERE p.SISTEMA_CODIGO = s.CODIGO AND p.CODIGO = LOWER(s.CODIGO) + '.acesso')
                  THEN 1 ELSE 0 END AS TEM_ACESSO
        FROM ${IAM_SCHEMA}.IAM_SISTEMAS s
       WHERE s.ATIVO = 1 AND (@c IS NULL OR s.CODIGO = @c)
       ORDER BY s.NOME`);
    return r.recordset.map((s) => ({
      codigo: String(s.CODIGO).toUpperCase(),
      nome: s.NOME,
      url: urlDoSistema(String(s.CODIGO).toUpperCase(), s.URL_BASE),
      temPermissaoAcesso: s.TEM_ACESSO === 1 || s.TEM_ACESSO === true,
    }));
  }

  /**
   * Confere tudo que libera a entrada: conta existe e está ativa, sistema ativo com URL,
   * e a pessoa tem acesso a ele. Devolve { u, sis } ou { status, corpo } do erro.
   */
  async function conferirEntrada(pool, usuarioId, codigoSistema) {
    const u = await buscarUsuario(pool, usuarioId);
    if (!u || u.ATIVO === false) {
      return { erro: { status: 403, corpo: { erro: "Sua conta está desativada. Entre em contato com a TI da empresa.", motivo: "INATIVO" } } };
    }
    const [sis] = await buscarSistemas(pool, codigoSistema);
    if (!sis || !sis.url) {
      return { erro: { status: 404, corpo: { erro: "Sistema não encontrado ou sem endereço cadastrado.", motivo: "SISTEMA_INDISPONIVEL" } } };
    }
    const acesso = await resolverAcesso(pool, u.ID);
    if (!temAcessoAoSistema(acesso, sis.codigo, sis.temPermissaoAcesso)) {
      return { erro: { status: 403, corpo: { erro: "Você não tem acesso a este sistema.", motivo: "SEM_ACESSO" } } };
    }
    return { u, sis };
  }

  const router = express.Router();

  // ── 1) Lista dos sistemas que a pessoa pode abrir (a Intranet monta os cartões com isto) ──
  router.get("/meus-sistemas", requireAuth, async (req, res) => {
    const id = Number(req.usuario?.sub);
    if (!Number.isInteger(id)) return res.status(401).json({ erro: "Token inválido ou expirado" });
    if (!limiteLista.tentar(id)) return res.status(429).json({ erro: "Muitas consultas. Aguarde um minuto." });
    try {
      const pool = await getPool();
      const u = await buscarUsuario(pool, id);
      if (!u || u.ATIVO === false) {
        return res.status(403).json({ erro: "Sua conta está desativada. Entre em contato com a TI da empresa.", motivo: "INATIVO" });
      }
      const [acesso, sistemas] = await Promise.all([resolverAcesso(pool, id), buscarSistemas(pool)]);
      const meus = sistemas
        .filter((s) => s.url && temAcessoAoSistema(acesso, s.codigo, s.temPermissaoAcesso))
        .map((s) => ({ codigo: s.codigo, nome: s.nome, url: s.url, sso: !!segredoDoSistema(s.codigo) }));
      res.json({ sistemas: meus });
    } catch (e) {
      console.error("[sso/meus-sistemas]", e.message);
      res.status(500).json({ erro: "Falha ao listar os sistemas" });
    }
  });

  // ── 2) Emite o código de uso único para abrir um sistema já logado ──
  router.post("/codigo", requireAuth, async (req, res) => {
    const id = Number(req.usuario?.sub);
    if (!Number.isInteger(id)) return res.status(401).json({ erro: "Token inválido ou expirado" });
    const sistema = normalizarSistema(req.body?.sistema);
    if (!sistema) return res.status(400).json({ erro: "Informe o código do sistema." });
    if (!limiteCodigo.tentar(id)) return res.status(429).json({ erro: "Muitas tentativas. Aguarde um minuto." });
    if (!segredoDoSistema(sistema)) {
      return res.status(503).json({ erro: "Login único desligado para este sistema.", motivo: "SSO_DESLIGADO" });
    }
    try {
      const pool = await getPool();
      const r = await conferirEntrada(pool, id, sistema);
      if (r.erro) return res.status(r.erro.status).json(r.erro.corpo);

      if (codigos.size >= MAX_CODIGOS) limparVencidos();
      if (codigos.size >= MAX_CODIGOS) return res.status(503).json({ erro: "Tente de novo em instantes." });

      const codigo = crypto.randomBytes(32).toString("base64url");
      codigos.set(sha256Hex(codigo), { sub: r.u.ID, sistema, exp: agora() + VALIDADE_CODIGO_MS });
      await auditar(pool, { usuarioId: r.u.ID, acao: "SSO_CODIGO", detalhe: { sistema }, ator: r.u.LOGIN });
      res.json({ url: `${r.sis.url}/sso?codigo=${encodeURIComponent(codigo)}` });
    } catch (e) {
      console.error("[sso/codigo]", e.message);
      res.status(500).json({ erro: "Falha ao gerar o acesso" });
    }
  });

  // ── 3) O SERVIDOR do portal troca o código pela sessão (mesmo corpo do /api/auth/login) ──
  router.post("/trocar", async (req, res) => {
    const sistema = normalizarSistema(req.body?.sistema);
    if (!sistema) return res.status(400).json({ erro: "Informe o código do sistema." });
    const esperado = segredoDoSistema(sistema);
    if (!esperado) return res.status(503).json({ erro: "Login único desligado para este sistema.", motivo: "SSO_DESLIGADO" });
    const recebido = req.get("X-SSO-Segredo") || "";
    if (!segredoConfere(recebido, esperado)) {
      // segredo errado não consome o código (quem tem o segredo certo ainda pode trocar)
      if (!limiteSegredoErrado.tentar(sistema)) return res.status(429).json({ erro: "Muitas tentativas. Aguarde um minuto." });
      console.warn(`[sso/trocar] segredo inválido para ${sistema}`);
      return res.status(401).json({ erro: "Segredo do sistema inválido." });
    }
    // conta só depois do segredo certo: quem não tem o segredo não consegue travar o sistema dos outros
    if (!limiteTroca.tentar(sistema)) return res.status(429).json({ erro: "Muitas trocas. Aguarde um minuto." });

    const codigo = String(req.body?.codigo || "");
    const chave = reCodigo.test(codigo) ? sha256Hex(codigo) : null;
    const reg = chave ? codigos.get(chave) : null;
    if (chave) codigos.delete(chave); // uso único: apaga ANTES de qualquer resposta
    if (!reg || reg.exp <= agora() || reg.sistema !== sistema) {
      return res.status(401).json({ erro: "Código inválido, vencido ou já usado.", motivo: "CODIGO_INVALIDO" });
    }

    try {
      const pool = await getPool();
      const r = await conferirEntrada(pool, reg.sub, sistema);
      if (r.erro) {
        await auditar(pool, { usuarioId: reg.sub, acao: "SSO_TROCA_NEGADA", detalhe: { sistema, motivo: r.erro.corpo.motivo }, ator: `SSO ${sistema}` });
        return res.status(r.erro.status).json(r.erro.corpo);
      }
      const corpo = await sessaoPadrao(pool, r.u);
      await auditar(pool, { usuarioId: r.u.ID, acao: "SSO_TROCA", detalhe: { sistema }, ator: r.u.LOGIN });
      res.json(corpo);
    } catch (e) {
      console.error("[sso/trocar]", e.message);
      res.status(500).json({ erro: "Falha ao abrir a sessão" });
    }
  });

  router._interno = { codigos, limparVencidos, pararFaxina: () => clearInterval(faxina) }; // p/ o teste
  return router;
}

module.exports = { criarRotasSso, urlDoSistema, temAcessoAoSistema, normalizarSistema };
