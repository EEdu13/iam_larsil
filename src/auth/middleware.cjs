// Middleware de autenticação/autorização da Auth API.
const { verificar } = require("../lib/jwt.cjs");
const { getPool, sql, IAM_SCHEMA } = require("../lib/db.cjs");
const { resolverAcesso } = require("../lib/acesso.cjs");
const { criarConferenciaConsole } = require("../lib/console-admin.cjs");

// Lista temporária de admins (Fatia 2). Na Fatia 3 isso vira papel na IAM.
// Ex.: ADMIN_LOGINS=eduardo.ferreira,fulano.silva
const ADMIN_LOGINS = new Set(
  String(process.env.ADMIN_LOGINS || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
);

/** Exige um JWT válido no header Authorization: Bearer <token>. Popula req.usuario. */
function requireAuth(req, res, next) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : null;
  if (!token) return res.status(401).json({ erro: "Token ausente" });
  try {
    req.usuario = verificar(token);
    next();
  } catch {
    return res.status(401).json({ erro: "Token inválido ou expirado" });
  }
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
  });
}

module.exports = { requireAuth, requireAdmin, ADMIN_LOGINS, buscarAcessoConsole };
