// ════════════════════════════════════════════════════════════════════════════
// Sessão — monta o token e a resposta do login. Um lugar só para o formato.
// ════════════════════════════════════════════════════════════════════════════
// Usado pelo POST /api/auth/login, pelo /api/auth/renovar e pelo login único
// (POST /api/sso/trocar), que precisa responder EXATAMENTE no formato do login.
// ════════════════════════════════════════════════════════════════════════════

const { resolverAcesso } = require("./acesso.cjs");
const { assinar } = require("./jwt.cjs");
const { podeUsarConsole } = require("./console-admin.cjs");
const { ADMIN_LOGINS } = require("../auth/middleware.cjs");

/** Payload do token: identidade + acesso resolvido (papéis, permissões, escopo). */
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

/**
 * Token MAGRO para usuários GLOBAIS: o global:true já concede tudo, então não embutimos o array
 * inteiro de permissões no JWT (era o que estourava o cookie de sistemas como o SGL-Conecta e
 * derrubava a sessão). A lista completa continua no CORPO do login e no /api/auth/resolve.
 */
function payloadDoToken(payload) {
  return payload.global ? { ...payload, permissoes: [] } : payload;
}

/** Corpo da resposta do login ({ token, senha_provisoria, usuario }). */
function respostaLogin(u, payload, token) {
  return {
    token,
    senha_provisoria: !!u.SENHA_PROVISORIA,
    usuario: {
      id: u.ID, login: u.LOGIN, nome: u.NOME, cpf: u.CPF, admin: payload.admin,
      email: u.EMAIL || null, telefone: u.TELEFONE_EMPRESARIAL || null,
      papeis: payload.papeis, permissoes: payload.permissoes,
      escopos: payload.escopos, global: payload.global,
    },
  };
}

/** Sessão comum (sem renovação) já montada: o que o login único devolve. */
async function sessaoPadrao(pool, u) {
  const payload = await payloadDe(pool, u);
  const token = assinar(payloadDoToken(payload));
  return respostaLogin(u, payload, token);
}

module.exports = { payloadDe, payloadDoToken, respostaLogin, sessaoPadrao };
