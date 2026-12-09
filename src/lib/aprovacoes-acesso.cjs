// Quem pode ver e decidir os pedidos de alteração de tela (aba Aprovações do Painel ADM).
//
// Regra: conta ATIVA e (está em ADMIN_LOGINS OU tem a permissão efetiva `iam.aprovacoes.aprovar`).
// Efetiva = papéis ∪ CONCEDER \ NEGAR (lib/acesso.cjs), então um NEGAR dado pelo console tira na hora.
// É independente do acesso ao console: um aprovador que não é da TI entra no Painel ADM e só vê esta aba;
// alguém da TI sem a permissão não vê a aba.
//
// Como no console, a conferência é no banco (não no token, que dura 7 dias), com cache curto para
// leituras. Aprovar/recusar sempre conferem sem cache.

const PERMISSAO_APROVAR = "iam.aprovacoes.aprovar";
const CACHE_MS = 30_000;

function podeAprovar({ login, ativo, permissoes }, adminLogins) {
  if (ativo === false) return false;
  if (adminLogins.has(String(login || "").toLowerCase())) return true;
  return (permissoes || []).includes(PERMISSAO_APROVAR);
}

/**
 * `buscar(usuarioId)` devolve { login, nome, ativo, papeis, permissoes } ou null.
 * A função devolvida dá `{ ok, login, nome }`; com `{ fresco: true }` ignora o cache.
 */
function criarConferenciaAprovador(buscar, adminLogins, { cacheMs = CACHE_MS, agora = Date.now } = {}) {
  const cache = new Map();
  return async function conferir(usuarioId, { fresco = false } = {}) {
    const hit = cache.get(usuarioId);
    if (!fresco && hit && agora() - hit.at < cacheMs) return hit.r;
    const dados = await buscar(usuarioId);
    const r = dados
      ? { ok: podeAprovar(dados, adminLogins), login: String(dados.login || "").toLowerCase(), nome: dados.nome || dados.login || "" }
      : { ok: false, login: "", nome: "" };
    cache.set(usuarioId, { at: agora(), r });
    if (cache.size > 500) cache.delete(cache.keys().next().value);
    return r;
  };
}

/**
 * Conceder `iam.aprovacoes.aprovar` = poder de pôr código em produção dos portais. Por isso:
 *   - ninguém concede a SI MESMO (exceto quem está em ADMIN_LOGINS, que já aprova de qualquer jeito);
 *   - toda concessão/retirada vira uma linha própria na auditoria (APROVADOR_CONCEDIDO/RETIRADO),
 *     destacada no console, além da EXCECAO_DEFINIDA de sempre.
 * `tipo`: CONCEDER | NEGAR | HERDAR | REMOVER. Devolve { toca, acaoAuditoria, bloqueio }.
 */
function avaliarMudancaAprovador({ alvoId, atorId, atorLogin, codigos, tipo }, adminLogins) {
  const toca = (codigos || []).includes(PERMISSAO_APROVAR);
  if (!toca) return { toca: false, acaoAuditoria: null, bloqueio: null };
  const concede = tipo === "CONCEDER";
  const proprio = Number(alvoId) === Number(atorId);
  const ehAdminFixo = adminLogins.has(String(atorLogin || "").toLowerCase());
  return {
    toca: true,
    acaoAuditoria: concede ? "APROVADOR_CONCEDIDO" : "APROVADOR_RETIRADO",
    bloqueio: concede && proprio && !ehAdminFixo
      ? "Ninguém pode conceder a si mesmo a permissão de aprovar alterações dos portais. Peça a outra pessoa da TI."
      : null,
  };
}

module.exports = { PERMISSAO_APROVAR, podeAprovar, criarConferenciaAprovador, avaliarMudancaAprovador };
