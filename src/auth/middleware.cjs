// Middleware de autenticação/autorização da Auth API.
const { verificar } = require("../lib/jwt.cjs");
const { getPool, sql, IAM_SCHEMA } = require("../lib/db.cjs");
const { resolverAcesso } = require("../lib/acesso.cjs");
const { criarConferenciaConsole } = require("../lib/console-admin.cjs");
const { estaRevogado } = require("../lib/revogacao.cjs");

// Lista temporária de admins (Fatia 2). Na Fatia 3 isso vira papel na IAM.
// Ex.: ADMIN_LOGINS=eduardo.ferreira,fulano.silva
const ADMIN_LOGINS = new Set(
  String(process.env.ADMIN_LOGINS || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
);

/**
 * Exige um JWT válido no header Authorization: Bearer <token>. Popula req.usuario
 * e req.token (o logout precisa do token bruto para revogá-lo).
 *
 * Além da assinatura, confere a denylist (lib/revogacao.cjs): um token de quem já
 * clicou em "Sair" é recusado antes do `exp`. É async por causa dessa consulta —
 * o Express 4 não captura rejeição de middleware async, então nada escapa daqui.
 */
async function requireAuth(req, res, next) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : null;
  if (!token) return res.status(401).json({ erro: "Token ausente" });

  let usuario;
  try {
    usuario = verificar(token);
  } catch {
    return res.status(401).json({ erro: "Token inválido ou expirado" });
  }

  try {
    if (await estaRevogado(token)) {
      // Mesma resposta de token inválido: para quem chama, a sessão acabou e ponto.
      return res.status(401).json({ erro: "Token inválido ou expirado", motivo: "REVOGADO" });
    }
  } catch (e) {
    // estaRevogado já trata o banco fora do ar devolvendo false; isto é só a rede de
    // segurança para o inesperado, e não derruba quem está com token legítimo.
    console.error("[auth] falha ao conferir revogação:", e.message);
  }

  req.usuario = usuario;
  req.token = token;
  next();
}

/** Lê do banco o que decide o acesso ao console: ATIVO, papéis e permissões efetivas. */
async function buscarAcessoConsole(usuarioId) {
  const pool = await getPool();
  const r = await pool.request().input("id", sql.Int, usuarioId)
    .query(`SELECT LOGIN, NOME, ATIVO FROM ${IAM_SCHEMA}.IAM_USUARIOS WHERE ID = @id`);
  const u = r.recordset[0];
  if (!u) return null;
  const acesso = await resolverAcesso(pool, usuarioId);
  return { login: u.LOGIN, nome: u.NOME, ativo: u.ATIVO, papeis: acesso.papeis, permissoes: acesso.permissoes };
}

const conferirConsole = criarConferenciaConsole(buscarAcessoConsole, ADMIN_LOGINS);

/**
 * Exige acesso ao console da IAM (regra em lib/console-admin.cjs), conferido no banco a cada
 * pedido (cache de 30 s), não no token: tirar o acesso ou desativar a conta vale na hora.
 */
function requireAdmin(req, res, next) {
  requireAuth(req, res, async () => {
    try {
      const ok = await conferirConsole(Number(req.usuario?.sub));
      if (!ok) return res.status(403).json({ erro: "Acesso restrito à administração" });
      next();
    } catch (e) {
      console.error("[requireAdmin]", e.message);
      res.status(503).json({ erro: "Não foi possível conferir o acesso agora. Tente de novo." });
    }
  }).catch((e) => {
    // requireAuth é async (confere a revogação): sem este catch, uma falha vira unhandled rejection.
    console.error("[auth] requireAdmin:", e.message);
    if (!res.headersSent) res.status(500).json({ erro: "Falha na autenticação" });
  });
}

module.exports = { requireAuth, requireAdmin, ADMIN_LOGINS, buscarAcessoConsole };
