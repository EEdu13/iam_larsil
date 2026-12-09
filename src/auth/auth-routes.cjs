// ════════════════════════════════════════════════════════════════════════════
// Rotas de autenticação — o "login único" da Larsil.
// ════════════════════════════════════════════════════════════════════════════
//   POST /api/auth/login          { login, senha }  -> { token, usuario, senha_provisoria }
//   POST /api/auth/trocar-senha    (auth)  { senhaAtual, novaSenha }
//   GET  /api/auth/me              (auth)  -> dados do token
//   POST /api/auth/renovar         (auth)  -> { token } novo, sem senha (sessões longas: conectores MCP)
// ════════════════════════════════════════════════════════════════════════════

const crypto = require("node:crypto");
const express = require("express");
const { sql, getPool, IAM_SCHEMA } = require("../lib/db.cjs");
const { hashSenha, verificarSenha } = require("../lib/hash.cjs");
const { assinar } = require("../lib/jwt.cjs");
const { auditar } = require("../lib/audit.cjs");
const { resolverAcesso } = require("../lib/acesso.cjs");
const { requireAuth, ADMIN_LOGINS } = require("./middleware.cjs");
const { podeUsarConsole } = require("../lib/console-admin.cjs");
const { podeAprovar } = require("../lib/aprovacoes-acesso.cjs");

const router = express.Router();

// monta o payload do token: identidade + acesso resolvido (papéis, permissões, escopo)
async function payloadDe(pool, u) {
  const acesso = await resolverAcesso(pool, u.ID);
  return {
    sub: u.ID,
    login: u.LOGIN,
    nome: u.NOME,
    cpf: u.CPF,
    // Admin do console: mesma regra do requireAdmin (lib/console-admin.cjs).
    admin: podeUsarConsole({ login: u.LOGIN, ativo: u.ATIVO, papeis: acesso.papeis, permissoes: acesso.permissoes }, ADMIN_LOGINS),
    papeis: acesso.papeis,
    permissoes: acesso.permissoes,
    escopos: acesso.escopos,
    global: acesso.global,
  };
}

// Renovação (07/12/2026, conectores MCP que rodam robôs): o token leva a data do LOGIN de verdade (ini) e uma
// marca da senha (sv). Só o login que pede { renovavel: true } (o dos conectores MCP) ganha ren:1; token de navegador
// continua valendo só 7 dias. Renovar não pede senha, mas só vale até RENOVAR_MAX_DIAS depois do login, com a conta
// ativa e a MESMA senha (trocou a senha → todas as sessões param de renovar). Token sem ren/ini/sv não renova.
const RENOVAR_MAX_DIAS = (() => { const n = Number(process.env.RENOVAR_MAX_DIAS); return Number.isFinite(n) && n > 0 && n <= 365 ? n : 90; })();
const marcaSenha = (hash) => crypto.createHash("sha256").update(String(hash || "")).digest("hex").slice(0, 12);

router.post("/login", async (req, res) => {
  try {
    const { login, senha, renovavel } = req.body || {};
    if (!login || !senha) return res.status(400).json({ erro: "Informe login e senha" });

    const pool = await getPool();
    const r = await pool.request()
      .input("login", sql.VarChar(60), String(login).trim().toLowerCase())
      .query(`SELECT TOP 1 * FROM ${IAM_SCHEMA}.IAM_USUARIOS WHERE LOWER(LOGIN) = @login`);

    const u = r.recordset[0];
    // resposta genérica para não revelar se o login existe (só valida a senha primeiro)
    if (!u || !u.SENHA_HASH || !verificarSenha(senha, u.SENHA_HASH)) {
      return res.status(401).json({ erro: "Login ou senha inválidos" });
    }
    // senha certa, mas conta desativada pela TI → mensagem específica (após validar a senha)
    if (u.ATIVO === false) {
      await auditar(pool, { usuarioId: u.ID, acao: "LOGIN_BLOQUEADO_INATIVO", ator: u.LOGIN });
      return res.status(403).json({ erro: "Sua conta está desativada. Entre em contato com a TI da empresa.", motivo: "INATIVO" });
    }

    const payload = await payloadDe(pool, u);
    // Token MAGRO para usuários GLOBAIS: o global:true já concede tudo, então não embutimos o array
    // inteiro de permissões no JWT (era o que estourava o cookie de sistemas como o SGL-Conecta e
    // derrubava a sessão). A lista completa continua no CORPO do login (abaixo) e no /api/auth/resolve,
    // que é de onde os consumidores leem — o token do cookie fica pequeno. Não-globais seguem iguais.
    const tokenPayload = payload.global ? { ...payload, permissoes: [] } : payload;
    const token = assinar(renovavel === true ? { ...tokenPayload, ren: 1, ini: Math.floor(Date.now() / 1000), sv: marcaSenha(u.SENHA_HASH) } : tokenPayload);
    await auditar(pool, { usuarioId: u.ID, acao: "LOGIN_OK", ator: u.LOGIN });

    res.json({
      token,
      senha_provisoria: !!u.SENHA_PROVISORIA,
      usuario: {
        id: u.ID, login: u.LOGIN, nome: u.NOME, cpf: u.CPF, admin: payload.admin,
        // só no corpo (não no token): deixa o Painel ADM abrir a aba Aprovações para quem aprova
        // e não é da TI. A rota confere de novo no banco a cada pedido.
        aprovador: podeAprovar({ login: u.LOGIN, ativo: u.ATIVO, permissoes: payload.permissoes }, ADMIN_LOGINS),
        email: u.EMAIL || null, telefone: u.TELEFONE_EMPRESARIAL || null,
        papeis: payload.papeis, permissoes: payload.permissoes,
        escopos: payload.escopos, global: payload.global,
      },
    });
  } catch (e) {
    console.error("[login]", e.message);
    res.status(500).json({ erro: "Falha no login" });
  }
});

router.post("/trocar-senha", requireAuth, async (req, res) => {
  try {
    const { senhaAtual, novaSenha } = req.body || {};
    if (!novaSenha || String(novaSenha).length < 6) {
      return res.status(400).json({ erro: "Nova senha deve ter ao menos 6 caracteres" });
    }
    const pool = await getPool();
    const r = await pool.request()
      .input("id", sql.Int, req.usuario.sub)
      .query(`SELECT * FROM ${IAM_SCHEMA}.IAM_USUARIOS WHERE ID = @id`);
    const u = r.recordset[0];
    if (!u) return res.status(404).json({ erro: "Usuário não encontrado" });
    if (!verificarSenha(senhaAtual, u.SENHA_HASH)) {
      return res.status(401).json({ erro: "Senha atual incorreta" });
    }
    await pool.request()
      .input("id", sql.Int, u.ID)
      .input("hash", sql.VarChar(255), hashSenha(novaSenha))
      .query(`UPDATE ${IAM_SCHEMA}.IAM_USUARIOS
              SET SENHA_HASH=@hash, SENHA_PROVISORIA=0, ATUALIZADO_EM=SYSUTCDATETIME()
              WHERE ID=@id`);
    await auditar(pool, { usuarioId: u.ID, acao: "SENHA_TROCADA", ator: u.LOGIN });
    res.json({ ok: true });
  } catch (e) {
    console.error("[trocar-senha]", e.message);
    res.status(500).json({ erro: "Falha ao trocar senha" });
  }
});

// Onboarding do 1º acesso: troca a senha provisória e coleta telefone/email empresarial.
router.post("/onboarding", requireAuth, async (req, res) => {
  try {
    const { novaSenha, telefone, email } = req.body || {};
    if (!novaSenha || String(novaSenha).length < 6) {
      return res.status(400).json({ erro: "Nova senha deve ter ao menos 6 caracteres" });
    }
    const pool = await getPool();
    await pool.request()
      .input("id", sql.Int, req.usuario.sub)
      .input("hash", sql.VarChar(255), hashSenha(novaSenha))
      .input("tel", sql.VarChar(20), telefone ? String(telefone).trim().slice(0, 20) : null)
      .input("email", sql.NVarChar(255), email ? String(email).trim().slice(0, 255) : null)
      .query(`UPDATE ${IAM_SCHEMA}.IAM_USUARIOS
              SET SENHA_HASH=@hash, SENHA_PROVISORIA=0,
                  TELEFONE_EMPRESARIAL=COALESCE(@tel, TELEFONE_EMPRESARIAL),
                  EMAIL=COALESCE(@email, EMAIL),
                  ONBOARDING_EM=SYSUTCDATETIME(), ATUALIZADO_EM=SYSUTCDATETIME()
              WHERE ID=@id`);
    await auditar(pool, { usuarioId: req.usuario.sub, acao: "ONBOARDING_CONCLUIDO", detalhe: { telefone: !!telefone, email: !!email }, ator: req.usuario.login });
    res.json({ ok: true });
  } catch (e) {
    console.error("[onboarding]", e.message);
    res.status(500).json({ erro: "Falha no onboarding" });
  }
});

router.post("/renovar", requireAuth, async (req, res) => {
  try {
    const t = req.usuario || {};
    const ini = Number(t.ini);
    if (t.ren !== 1 || !Number.isInteger(ini) || typeof t.sv !== "string") {
      return res.status(401).json({ erro: "Esta sessão não pode ser renovada. Faça login de novo.", motivo: "SEM_RENOVACAO" });
    }
    if (Date.now() / 1000 - ini > RENOVAR_MAX_DIAS * 86400) {
      return res.status(401).json({ erro: `Sessão aberta há mais de ${RENOVAR_MAX_DIAS} dias. Faça login de novo.`, motivo: "RELOGAR" });
    }
    const pool = await getPool();
    const r = await pool.request().input("id", sql.Int, Number(t.sub))
      .query(`SELECT TOP 1 * FROM ${IAM_SCHEMA}.IAM_USUARIOS WHERE ID = @id`);
    const u = r.recordset[0];
    if (!u || u.ATIVO === false) {
      return res.status(403).json({ erro: "Sua conta está desativada. Entre em contato com a TI da empresa.", motivo: "INATIVO" });
    }
    if (u.SENHA_PROVISORIA || !u.SENHA_HASH || marcaSenha(u.SENHA_HASH) !== t.sv) {
      return res.status(401).json({ erro: "A senha mudou desde o login. Faça login de novo.", motivo: "RELOGAR" });
    }
    const payload = await payloadDe(pool, u);
    const tokenPayload = payload.global ? { ...payload, permissoes: [] } : payload;
    const token = assinar({ ...tokenPayload, ren: 1, ini, sv: t.sv });
    await auditar(pool, { usuarioId: u.ID, acao: "TOKEN_RENOVADO", ator: u.LOGIN });
    res.json({ token });
  } catch (e) {
    console.error("[renovar]", e.message);
    res.status(500).json({ erro: "Falha ao renovar a sessão" });
  }
});

router.get("/me", requireAuth, (req, res) => {
  res.json({ usuario: req.usuario });
});

// Reconsulta o acesso direto do banco (papéis/permissões/escopo atuais), sem novo login.
// Consumidores chamam para refletir mudanças de permissão sem esperar o token expirar.
// Pedidos simultâneos da MESMA pessoa (várias abas, vários sistemas no mesmo segundo) viram uma
// consulta só ao banco. Não é cache: assim que a consulta termina, o próximo pedido consulta de novo.
// Incidente 04/12/2026: cada recarga de tela virava mais uma consulta idêntica na fila do pool.
const resolvendo = new Map(); // id do usuário → Promise<{ status, corpo }>

async function consultarResolve(usuarioId) {
  const pool = await getPool();
  // conta pode ter sido DESATIVADA pela TI depois que o token foi emitido → derruba a sessão.
  // Traz também nome/email/telefone p/ o consumidor atualizar o contato no F5 (sem relogar).
  const st = await pool.request().input("id", sql.Int, usuarioId)
    .query(`SELECT ATIVO, NOME, EMAIL, TELEFONE_EMPRESARIAL FROM ${IAM_SCHEMA}.IAM_USUARIOS WHERE ID=@id`);
  const row = st.recordset[0];
  if (!row || row.ATIVO === false) {
    return { status: 403, corpo: { erro: "Sua conta está desativada. Entre em contato com a TI da empresa.", motivo: "INATIVO" } };
  }
  const acesso = await resolverAcesso(pool, usuarioId);
  return {
    status: 200,
    corpo: {
      usuario_id: usuarioId,
      nome: row.NOME, email: row.EMAIL || null, telefone: row.TELEFONE_EMPRESARIAL || null,
      ...acesso,
    },
  };
}

// Reconsulta o acesso direto do banco (papéis/permissões/escopo atuais), sem novo login.
// Consumidores chamam para refletir mudanças de permissão sem esperar o token expirar.
router.get("/resolve", requireAuth, async (req, res) => {
  const id = req.usuario.sub;
  try {
    let emAndamento = resolvendo.get(id);
    if (!emAndamento) {
      emAndamento = consultarResolve(id).finally(() => resolvendo.delete(id));
      resolvendo.set(id, emAndamento);
    }
    const { status, corpo } = await emAndamento;
    res.status(status).json(corpo);
  } catch (e) {
    console.error("[resolve]", e.message);
    res.status(500).json({ erro: "Falha ao resolver acesso" });
  }
});

// POST /api/auth/acesso — o sistema consumidor registra que a pessoa ENTROU nele.
// Aparece no perfil dela: "acessou <Sistema> em <data/hora>". O consumidor chama isto no
// login (com o Bearer do usuário). Grava central em IAM_AUDITORIA — sem tocar em schema.
router.post("/acesso", requireAuth, async (req, res) => {
  try {
    const sistema = String(req.body?.sistema || "").toUpperCase().trim();
    if (!sistema) return res.status(400).json({ erro: "sistema obrigatório" });
    const pool = await getPool();
    const s = await pool.request().input("c", sql.VarChar, sistema)
      .query(`SELECT NOME FROM ${IAM_SCHEMA}.IAM_SISTEMAS WHERE CODIGO=@c`);
    const nomeSis = s.recordset[0] ? s.recordset[0].NOME : sistema; // nome bonito, se cadastrado
    await auditar(pool, { usuarioId: req.usuario.sub, acao: "ACESSO_SISTEMA", detalhe: { sistema, nome: nomeSis }, ator: req.usuario.login });
    res.json({ ok: true });
  } catch (e) { console.error("[acesso]", e.message); res.status(500).json({ erro: "Falha ao registrar acesso" }); }
});

// Registra um pedido de acesso a uma tela (a pessoa clicou "pedir acesso" no sistema consumidor).
// Fica na auditoria para a TI ver quem pediu o quê.
router.post("/solicitar-acesso", requireAuth, async (req, res) => {
  try {
    const { sistema, tela } = req.body || {};
    const pool = await getPool();
    await auditar(pool, {
      usuarioId: req.usuario.sub,
      acao: "ACESSO_SOLICITADO",
      detalhe: { sistema: sistema || null, tela: tela || null },
      ator: req.usuario.login,
    });
    res.json({ ok: true });
  } catch (e) {
    console.error("[solicitar-acesso]", e.message);
    res.status(500).json({ erro: "Falha ao registrar pedido" });
  }
});

module.exports = router;
