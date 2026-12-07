// Quem pode usar o console da IAM (painel ADM: criar usuário, gerar senha, dar papel/escopo/exceção).
//
// Regra: está em ADMIN_LOGINS (Railway) OU tem o papel TI e a permissão `iam.usuarios.gerenciar`
// efetiva. Assim dá para deixar alguém com o papel TI (telas e sistemas da TI) e tirar só o console,
// com uma exceção NEGAR em `iam.usuarios.gerenciar` dada pelo próprio console (07/12/2026: o NEGAR
// do thiago.fernandes existia, mas o console só olhava o papel e ignorava a exceção).
//
// O papel TI continua exigido porque a GERENCIA também tem `iam.usuarios.gerenciar` e não deve
// virar admin do console por causa disso.
//
// A conferência no banco vale na hora: o token dura 7 dias, então ler o "admin" do token deixaria
// quem perdeu o acesso (ou foi desativado) entrando no console até o token vencer.

const PERMISSAO_CONSOLE = "iam.usuarios.gerenciar";
const CACHE_MS = 30_000;

/** Decide a partir do acesso já resolvido. `ativo === false` nunca administra. */
function podeUsarConsole({ login, ativo, papeis, permissoes }, adminLogins) {
  if (ativo === false) return false;
  if (adminLogins.has(String(login || "").toLowerCase())) return true;
  return (papeis || []).includes("TI") && (permissoes || []).includes(PERMISSAO_CONSOLE);
}

/**
 * Conferência ao vivo com cache curto por usuário (o console faz vários pedidos por tela).
 * `buscar(usuarioId)` devolve { login, ativo, papeis, permissoes } ou null se o usuário não existe.
 */
function criarConferenciaConsole(buscar, adminLogins, { cacheMs = CACHE_MS, agora = Date.now } = {}) {
  const cache = new Map();
  return async function conferir(usuarioId) {
    const hit = cache.get(usuarioId);
    if (hit && agora() - hit.at < cacheMs) return hit.ok;
    const dados = await buscar(usuarioId);
    const ok = dados ? podeUsarConsole(dados, adminLogins) : false;
    cache.set(usuarioId, { at: agora(), ok });
    if (cache.size > 500) cache.delete(cache.keys().next().value);
    return ok;
  };
}

module.exports = { PERMISSAO_CONSOLE, podeUsarConsole, criarConferenciaConsole };
