// ════════════════════════════════════════════════════════════════════════════
// Conexão com o Azure SQL — reaproveita o padrão do timbertrack-hq.
// ════════════════════════════════════════════════════════════════════════════
// Ordem de carga das credenciais:
//   1) .env deste projeto (iam_larsil/.env), se existir e tiver DB_PASSWORD;
//   2) fallback: .env do timbertrack-hq — para NÃO duplicar a senha do banco.
// A senha nunca é escrita em nenhum arquivo versionado deste repositório.
// ════════════════════════════════════════════════════════════════════════════

const path = require("path");
const fs = require("fs");
const dotenv = require("dotenv");

// 1) tenta o .env local
dotenv.config({ path: path.join(__dirname, "..", "..", ".env") });

// 2) se não veio senha (ausente OU em branco), cai no .env do timbertrack.
//    override:true porque o .env local deixa DB_* em branco de propósito — assim os
//    valores reais do timbertrack preenchem sem duplicar a senha aqui.
if (!process.env.DB_PASSWORD) {
  const timberEnv = path.resolve(
    __dirname, "..", "..", "..", "timbertrack-hq", ".env"
  );
  if (fs.existsSync(timberEnv)) {
    dotenv.config({ path: timberEnv, override: true });
  }
}

const sql = require("mssql");

const IAM_SCHEMA = process.env.IAM_SCHEMA || "iam";

const config = {
  server: process.env.DB_SERVER,
  database: process.env.DB_DATABASE,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  port: Number(process.env.DB_PORT || 1433),
  options: { encrypt: true, trustServerCertificate: false },
  // timeouts explícitos: nada pode ficar pendurado pra sempre (senão o login "trava" em vez de errar).
  connectionTimeout: 15000,
  requestTimeout: 20000,
  // acquireTimeoutMillis: quanto um pedido espera na FILA por uma conexão livre (padrão do tarn: 30 s).
  // 8 s: com o pool lotado é melhor errar logo — o CONECTA usa a última resposta boa — do que empilhar.
  pool: { max: 25, min: 0, idleTimeoutMillis: 30000, acquireTimeoutMillis: 8000, createTimeoutMillis: 15000 },
};

// Pool resiliente: se a CONEXÃO cair, descarta o pool e reconecta na próxima chamada.
//
// Incidente 04/12/2026 15:56–15:59: o mssql emite "error" no pool também quando um pedido só
// esperou demais na fila ("operation timed out for an unknown reason" = fila cheia, não conexão
// quebrada). O handler antigo tratava isso como queda: zerava o pool a CADA pedido atrasado, sem
// fechar o anterior — cada pedido seguinte abria um pool novo, a fila nunca andava, e saíram 3.041
// erros num segundo. Agora: fila cheia não derruba o pool; queda real fecha o pool antigo; o
// connect tem prazo; e o aviso no log sai no máximo a cada 10 s.
const PRAZO_CONNECT_MS = 20000;
let poolPromise = null;
let poolAtual = null;
let ultimoAviso = 0;

function avisar(msg) {
  const agora = Date.now();
  if (agora - ultimoAviso < 10000) return;
  ultimoAviso = agora;
  console.error(msg);
}

const ehFilaCheia = (err) => err && (err.name === "TimeoutError" || /operation timed out for an unknown reason/i.test(err.message || ""));

function descartar(pool, motivo) {
  if (pool !== poolAtual) return; // erro de um pool que já foi trocado: ignora
  avisar(`[db] pool descartado (${motivo}); reconecta na próxima query`);
  poolAtual = null;
  poolPromise = null;
  pool.close().catch(() => {});
}

function getPool() {
  if (!config.password) {
    throw new Error(
      "Sem credenciais de banco. Preencha iam_larsil/.env ou garanta o .env do timbertrack-hq."
    );
  }
  if (!poolPromise) {
    const pool = new sql.ConnectionPool(config);
    poolAtual = pool;
    pool.on("error", (err) => {
      if (ehFilaCheia(err)) return avisar(`[db] fila do pool cheia (${config.pool.max} conexões ocupadas): pedido recusado`);
      descartar(pool, err.message);
    });
    let prazo;
    const estourou = new Promise((_, rej) => {
      prazo = setTimeout(() => rej(new Error(`connect do banco passou de ${PRAZO_CONNECT_MS / 1000}s`)), PRAZO_CONNECT_MS);
    });
    poolPromise = Promise.race([pool.connect(), estourou])
      .catch((err) => {
        descartar(pool, err.message); // NÃO cacheia a promise falha → a próxima chamada tenta de novo
        throw err;
      })
      .finally(() => clearTimeout(prazo));
  }
  return poolPromise;
}

module.exports = { sql, getPool, IAM_SCHEMA, config };
