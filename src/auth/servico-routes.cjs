// ════════════════════════════════════════════════════════════════════════════
// Serviço — consultas sistema→IAM, sem token de usuário.
// ════════════════════════════════════════════════════════════════════════════
// Sistemas consumidores precisam saber quem existe na IAM e quem está ativo:
//   - Inventário de TI: liga o cadastro próprio ao usuário da IAM (pelo `id`; o
//     CPF serve para a primeira ligação e para buscar os dados do RH);
//   - HelpDesk: confere a pessoa (?ativo=1) antes de abrir chamado em nome dela.
// A rota admin /api/admin/usuarios exige papel TI, então aqui expomos a lista de
// identidade, autenticada pela mesma chave do registry (X-Registry-Key).
// Devolve só identidade — nada de senha, papéis ou escopo.
//
// Registro: toda consulta vai para o log do processo; IAM_AUDITORIA recebe no
// máximo uma linha por chamador a cada 24 h (os sistemas consultam a cada poucos
// minutos — uma linha por consulta tomaria a aba Auditoria do console).
// ════════════════════════════════════════════════════════════════════════════

const express = require("express");
const { getPool, IAM_SCHEMA } = require("../lib/db.cjs");
const { auditar } = require("../lib/audit.cjs");
const { requireRegistryKey } = require("./registry-routes.cjs");

const router = express.Router();
router.use(requireRegistryKey);

const AUDITORIA_A_CADA_MS = 24 * 60 * 60 * 1000;
// ator → { em: última linha gravada (ms), consultas: desde essa linha }. Zera ao reiniciar.
const registro = new Map();

async function registrar(pool, ator, ativo, total) {
  console.info("[servico/usuarios]", JSON.stringify({ ator, ativo, total }));
  const r = registro.get(ator) ?? { em: 0, consultas: 0 };
  r.consultas += 1;
  registro.set(ator, r);
  if (Date.now() - r.em < AUDITORIA_A_CADA_MS) return;
  try {
    await auditar(pool, {
      acao: "SERVICO_USUARIOS_LISTADOS",
      detalhe: { ativo, total, consultas_desde_a_ultima: r.consultas },
      ator,
    });
    r.em = Date.now();
    r.consultas = 0;
  } catch (ae) {
    // Best-effort, como o REGISTRY_SYNC: a auditoria falhar não derruba quem consulta.
    console.error("[servico/usuarios audit]", ae.message);
  }
}

// GET /api/servico/usuarios   (opcional: ?ativo=1 | ?ativo=0)
router.get("/usuarios", async (req, res) => {
  try {
    const ativo = req.query.ativo === "1" ? 1 : req.query.ativo === "0" ? 0 : null;
    const filtro = ativo === null ? "" : `WHERE ATIVO = ${ativo}`;
    const pool = await getPool();
    const r = await pool.request().query(`
      SELECT ID AS id, LOGIN AS login, NOME AS nome,
             REPLACE(REPLACE(REPLACE(CPF, '.', ''), '-', ''), ' ', '') AS cpf,
             MATRICULA AS matricula, EMAIL AS email,
             CAST(ATIVO AS bit) AS ativo, ESTADO AS estado, ORIGEM AS origem
      FROM ${IAM_SCHEMA}.IAM_USUARIOS
      ${filtro}
      ORDER BY NOME;
    `);
    await registrar(pool, `registry:${req.sistemaAutorizado || "mestra"}`, ativo, r.recordset.length);
    res.json({ usuarios: r.recordset });
  } catch (e) {
    console.error("[servico/usuarios]", e.message);
    res.status(500).json({ erro: "Falha ao listar usuários" });
  }
});

module.exports = router;
