// ════════════════════════════════════════════════════════════════════════════
// Denylist de tokens — o que faz o "Sair" invalidar a sessão de verdade.
// ════════════════════════════════════════════════════════════════════════════
// O JWT é autocontido: uma vez assinado, vale até o `exp`. Para o logout derrubar a
// sessão na hora, o token entra nesta lista e o requireAuth passa a recusá-lo.
//
// Guardamos o SHA-256 do token, nunca o token (iam.IAM_TOKENS_REVOGADOS).
//
// A consulta roda em TODA requisição autenticada, então há um cache em memória:
//   - token revogado          → fica na memória até o próprio `exp` (a resposta nunca muda)
//   - token não revogado      → fica por CACHE_LIMPO_MS (15 s), o atraso máximo entre o
//                               logout numa instância e a recusa em outra
// Com uma instância só, o logout é instantâneo: quem revoga já grava na memória local.
//
// Banco fora do ar: `estaRevogado` devolve false e o token continua valendo. É a escolha
// consciente — um IAM com banco caindo não pode derrubar todo mundo que está trabalhando.
// O logout em si, esse sim, falha em voz alta: quem clicou em Sair precisa saber.
// ════════════════════════════════════════════════════════════════════════════

const crypto = require("crypto");
const { sql, getPool, IAM_SCHEMA } = require("./db.cjs");

// Quanto tempo um "não está revogado" pode ficar guardado. É o atraso máximo para uma
// outra instância enxergar o logout.
const CACHE_LIMPO_MS = 15_000;
const LIMITE_CACHE = 5000;
// A limpeza das linhas vencidas roda junto com o logout, no máximo uma vez por hora.
const LIMPEZA_INTERVALO_MS = 60 * 60_000;

const cache = new Map(); // hash → { revogado, expiraEm (ms) }
let proximaLimpeza = 0;

/** SHA-256 do token, em hex minúsculo. É o que vai para o banco. */
function hashDoToken(token) {
  return crypto.createHash("sha256").update(String(token), "utf8").digest("hex");
}

function guardar(hash, revogado, expiraEm) {
  if (cache.size >= LIMITE_CACHE) cache.delete(cache.keys().next().value); // descarta o mais antigo
  cache.set(hash, { revogado, expiraEm });
}

/** Tira do cache o que já venceu (chamado na limpeza; o cache é pequeno). */
function limparCache(agora) {
  for (const [hash, item] of cache) {
    if (item.expiraEm <= agora) cache.delete(hash);
  }
}

/**
 * Apaga as linhas cujo token já expirou por conta própria — elas não impedem mais nada.
 * Roda no máximo uma vez por hora, disparada pelo logout, para não precisar de um cron.
 * Falha aqui nunca atrapalha o logout: é só faxina.
 */
async function limparVencidos(pool) {
  const agora = Date.now();
  if (agora < proximaLimpeza) return;
  proximaLimpeza = agora + LIMPEZA_INTERVALO_MS;
  limparCache(agora);
  try {
    await pool.request().query(
      `DELETE FROM ${IAM_SCHEMA}.IAM_TOKENS_REVOGADOS WHERE EXPIRA_EM < SYSUTCDATETIME()`
    );
  } catch (e) {
    console.error("[revogacao] limpeza falhou:", e.message);
  }
}

/**
 * Põe o token na denylist. Lança se não conseguir gravar — quem clicou em "Sair"
 * precisa saber que a sessão continua de pé.
 * @param expSegundos  o `exp` do token (em segundos, como vem do JWT)
 */
async function revogar(token, { usuarioId = null, expSegundos, motivo = "LOGOUT" } = {}) {
  const hash = hashDoToken(token);
  // Sem `exp` (token antigo ou mal formado), guarda por uma janela generosa: melhor uma
  // linha a mais do que uma sessão que não morre.
  const expiraEm = expSegundos ? new Date(expSegundos * 1000) : new Date(Date.now() + 24 * 60 * 60_000);

  const pool = await getPool();
  // MERGE não: dois cliques em "Sair" viram duas tentativas de INSERT da mesma chave.
  // O IF NOT EXISTS resolve sem erro de chave duplicada.
  await pool.request()
    .input("hash", sql.Char(64), hash)
    .input("uid", sql.Int, usuarioId)
    .input("exp", sql.DateTime2(0), expiraEm)
    .input("motivo", sql.VarChar(30), motivo)
    .query(`
      IF NOT EXISTS (SELECT 1 FROM ${IAM_SCHEMA}.IAM_TOKENS_REVOGADOS WHERE TOKEN_HASH = @hash)
        INSERT INTO ${IAM_SCHEMA}.IAM_TOKENS_REVOGADOS (TOKEN_HASH, USUARIO_ID, EXPIRA_EM, MOTIVO)
        VALUES (@hash, @uid, @exp, @motivo)
    `);

  // Nesta instância o efeito é imediato, sem esperar o cache vencer.
  guardar(hash, true, expiraEm.getTime());
  limparVencidos(pool).catch(() => {});
}

/**
 * O token está na denylist? → Promise<boolean>
 * Banco indisponível: false (o token segue valendo), com aviso no log.
 */
async function estaRevogado(token) {
  const hash = hashDoToken(token);
  const agora = Date.now();

  const guardado = cache.get(hash);
  if (guardado && guardado.expiraEm > agora) return guardado.revogado;

  let revogado = false;
  try {
    const pool = await getPool();
    const r = await pool.request()
      .input("hash", sql.Char(64), hash)
      .query(`SELECT TOP 1 EXPIRA_EM FROM ${IAM_SCHEMA}.IAM_TOKENS_REVOGADOS WHERE TOKEN_HASH = @hash`);
    revogado = r.recordset.length > 0;
    // Revogado: vale até o próprio exp (a resposta nunca mais muda). Limpo: janela curta,
    // porque um logout em outra instância pode acontecer a qualquer momento.
    const ate = revogado
      ? new Date(r.recordset[0].EXPIRA_EM).getTime()
      : agora + CACHE_LIMPO_MS;
    guardar(hash, revogado, ate);
  } catch (e) {
    // Falha fechada aqui derrubaria todas as sessões sempre que o banco piscasse.
    console.error("[revogacao] não foi possível conferir o token:", e.message);
    return false;
  }
  return revogado;
}

module.exports = { revogar, estaRevogado, hashDoToken };
