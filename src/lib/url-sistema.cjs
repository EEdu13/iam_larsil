// ════════════════════════════════════════════════════════════════════════════
// URL de um sistema consumidor — validação única, usada pelo SSO e pelo registry.
// ════════════════════════════════════════════════════════════════════════════
// Por que isto existe: a URL para onde o IAM manda o código do login único NÃO pode sair de um
// lugar que um portal grava sozinho. IAM_SISTEMAS.URL_BASE é gravada pelo POST /api/registry/sync
// (X-Registry-Key); se o SSO confiasse nela, quem tivesse a chave apontaria o FINANCEIRO para um
// domínio próprio e receberia o código da vítima. Por isso:
//   - em PRODUÇÃO o destino do SSO vem só da env SSO_URL_<CODIGO> (lista fixa, gravada pela TI);
//   - fora de produção (dev local) a env tem prioridade e URL_BASE serve de reserva;
//   - o registry só grava URL_BASE válida, nunca apaga, e a chave mestra não troca uma URL existente.
// ════════════════════════════════════════════════════════════════════════════

const HOSTS_LOCAIS = new Set(["localhost", "127.0.0.1", "[::1]", "0.0.0.0"]);

function emProducao() {
  return process.env.NODE_ENV === "production" || !!process.env.RAILWAY_ENVIRONMENT || !!process.env.RAILWAY_ENVIRONMENT_NAME;
}

/**
 * Normaliza uma URL de sistema. Devolve "origem + caminho" sem barra no fim, ou null se não servir:
 * precisa ser http(s), sem usuário, senha, query ou hash; em produção só https e nunca localhost.
 */
function normalizarUrlSistema(bruta, { producao = emProducao() } = {}) {
  const txt = String(bruta || "").trim();
  if (!txt) return null;
  let u;
  try { u = new URL(txt); } catch { return null; }
  if (u.protocol !== "https:" && u.protocol !== "http:") return null;
  if (u.username || u.password || u.search || u.hash) return null;
  if (producao && (u.protocol !== "https:" || HOSTS_LOCAIS.has(u.hostname))) return null;
  return (u.origin + u.pathname).replace(/\/+$/, "");
}

/**
 * Destino do login único de um sistema.
 * Produção: SÓ a env SSO_URL_<CODIGO> (URL_BASE é ignorada, porque o registry consegue gravá-la).
 * Dev: env SSO_URL_<CODIGO> e, na falta dela, IAM_SISTEMAS.URL_BASE.
 */
function urlDoSistema(codigo, urlBase) {
  const daEnv = process.env[`SSO_URL_${codigo}`];
  if (emProducao()) return normalizarUrlSistema(daEnv, { producao: true });
  return normalizarUrlSistema(daEnv || urlBase, { producao: false });
}

/**
 * Decide o que o registry grava em URL_BASE. Função pura (testada em scripts/test-sso.cjs).
 *   recebida    — b.url_base do corpo (undefined/null = o portal não mandou)
 *   atual       — URL_BASE hoje no banco (null se o sistema é novo ou está vazio)
 *   chaveMestra — true quando o sync veio com a REGISTRY_KEY (mestra) e não com a chave do sistema
 * Devolve { gravar: string|null, aviso: string|null }. gravar=null → mantém o que está no banco.
 */
function decidirUrlBase({ recebida, atual, chaveMestra, producao = emProducao() }) {
  if (recebida === undefined || recebida === null || String(recebida).trim() === "") return { gravar: null, aviso: null };
  const nova = normalizarUrlSistema(recebida, { producao });
  if (!nova) {
    return { gravar: null, aviso: producao
      ? "url_base ignorada: em produção precisa ser https, sem localhost, usuário, senha, query ou hash"
      : "url_base ignorada: precisa ser http(s), sem usuário, senha, query ou hash" };
  }
  // URL atual vazia ou inutilizável (ex.: localhost em produção) conta como "sem URL"
  const atualValida = normalizarUrlSistema(atual, { producao });
  if (atualValida === nova) return { gravar: null, aviso: null };
  // chave mestra só preenche URL vazia/inutilizável; trocar uma URL válida exige a chave do próprio sistema
  if (chaveMestra && atualValida) {
    return { gravar: null, aviso: "url_base ignorada: a chave mestra não troca a URL de um sistema já cadastrado (use a chave do sistema em REGISTRY_KEYS)" };
  }
  return { gravar: nova, aviso: null };
}

module.exports = { emProducao, normalizarUrlSistema, urlDoSistema, decidirUrlBase };
