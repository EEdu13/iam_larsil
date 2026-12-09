// ════════════════════════════════════════════════════════════════════════════
// Rotas de administração — consumidas pela tela de Usuários & Acessos.
// ════════════════════════════════════════════════════════════════════════════
// Fatia 2 (identidade): listar/buscar, gerar senha provisória, ativar/desativar.
// Fatia 3 acrescenta: atribuir papel, escopo, treinamento.
// Todas exigem acesso ao console (ADMIN_LOGINS ou papel TI + iam.usuarios.gerenciar; ver lib/console-admin.cjs).
// ════════════════════════════════════════════════════════════════════════════

const express = require("express");
const { sql, getPool, IAM_SCHEMA } = require("../lib/db.cjs");
const { hashSenha, gerarSenhaProvisoria } = require("../lib/hash.cjs");
const { auditar } = require("../lib/audit.cjs");
const { resolverAcesso } = require("../lib/acesso.cjs");
const { gerarLoginUnico } = require("../lib/login.cjs");
const { sincronizarColaboradores } = require("../lib/sync-colaboradores.cjs");
const { requireAdmin, ADMIN_LOGINS } = require("./middleware.cjs");
const { avaliarMudancaAprovador } = require("../lib/aprovacoes-acesso.cjs");

const router = express.Router();
router.use(requireAdmin);

// Sincroniza agora com dbo.COLABORADORES (botão do console). O servidor também roda sozinho a cada 6h.
router.post("/sincronizar", async (req, res) => {
  try {
    const r = await sincronizarColaboradores();
    try { await auditar(await getPool(), { acao: "SYNC_MANUAL", detalhe: r, ator: req.usuario.login }); } catch { /* best-effort */ }
    res.json({ ok: true, ...r });
  } catch (e) { console.error("[sincronizar]", e.message); res.status(500).json({ erro: "Falha ao sincronizar", detalhe: e.message }); }
});

// Config da UI do console. fotoBase = URL do PCP que resolve a foto por nome
// (GET {fotoBase}/api/foto/{nome} → upload do usuário ou Unico People). Vazio = sem foto (só iniciais).
router.get("/ui-config", (_req, res) => {
  res.json({ fotoBase: (process.env.FOTO_BASE_URL || "").replace(/\/$/, "") });
});

// Histórico/logs de um usuário: o que ELE fez (ATOR=login, ex.: acessou o PCP, logou) e o que
// fizeram NELE (USUARIO_ID, ex.: TI liberou tela, gerou senha). Da tabela central IAM_AUDITORIA.
router.get("/usuarios/:id/logs", async (req, res) => {
  try {
    const id = Number(req.params.id);
    const pool = await getPool();
    const login = (await pool.request().input("id", sql.Int, id)
      .query(`SELECT LOGIN FROM ${IAM_SCHEMA}.IAM_USUARIOS WHERE ID=@id`)).recordset[0]?.LOGIN || "";
    const r = await pool.request().input("id", sql.Int, id).input("login", sql.NVarChar(120), login)
      .query(`SELECT TOP 200 ID, ACAO, DETALHE, ATOR, CRIADO_EM
                FROM ${IAM_SCHEMA}.IAM_AUDITORIA
               WHERE USUARIO_ID=@id OR ATOR=@login
               ORDER BY ID DESC`);
    res.json({ logs: r.recordset });
  } catch (e) { console.error("[logs]", e.message); res.status(500).json({ erro: "Falha ao ler logs" }); }
});

// ── Auditoria geral (aba Auditoria do console) ──
// CRIADO_EM é gravado em UTC; dia e período seguem o calendário de Brasília, como a tela mostra.
const TZ_BR = "E. South America Standard Time";
const AUD_FROM = `FROM ${IAM_SCHEMA}.IAM_AUDITORIA a LEFT JOIN ${IAM_SCHEMA}.IAM_USUARIOS u ON u.ID = a.USUARIO_ID`;
// NULL vira "" (o "(vazio)" da tela) e a mesma expressão lista e filtra — o popup mostra exatamente o que o filtro acha.
const AUD_COLUNAS = {
  DIA: { param: "dia", expr: `CONVERT(char(10), CONVERT(date, a.CRIADO_EM AT TIME ZONE 'UTC' AT TIME ZONE '${TZ_BR}'), 23)` },
  ACAO: { param: "acao", expr: "a.ACAO" },
  ATOR: { param: "ator", expr: "ISNULL(a.ATOR, '')" },
  ALVO_NOME: { param: "alvo", expr: "ISNULL(u.NOME, '')" },
};
const AUD_ORDEM = { CRIADO_EM: "a.CRIADO_EM", ACAO: "a.ACAO", ATOR: "a.ATOR", ALVO_NOME: "u.NOME" };
const reDataIso = /^\d{4}-\d{2}-\d{2}$/;

// WHERE comum às duas rotas. `exceto` ignora o filtro da própria coluna (popup estilo Excel).
function filtroAuditoria(q, rq, exceto) {
  const onde = [];
  const busca = String(q.busca || "").trim().slice(0, 200);
  if (busca) {
    rq.input("busca", sql.NVarChar(400), `%${busca.replace(/[[%_]/g, "[$&]")}%`);
    onde.push("(a.ATOR LIKE @busca OR a.ACAO LIKE @busca OR a.DETALHE LIKE @busca OR u.NOME LIKE @busca OR u.LOGIN LIKE @busca)");
  }
  const de = String(q.de || ""), ate = String(q.ate || "");
  if (reDataIso.test(de)) {
    rq.input("de", sql.VarChar(10), de);
    onde.push(`a.CRIADO_EM >= CONVERT(datetime2(0), CAST(TRY_CAST(@de AS date) AS datetime2(0)) AT TIME ZONE '${TZ_BR}' AT TIME ZONE 'UTC')`);
  }
  if (reDataIso.test(ate)) {
    rq.input("ate", sql.VarChar(10), ate);
    onde.push(`a.CRIADO_EM < CONVERT(datetime2(0), CAST(DATEADD(day, 1, TRY_CAST(@ate AS date)) AS datetime2(0)) AT TIME ZONE '${TZ_BR}' AT TIME ZONE 'UTC')`);
  }
  // lista inteira num parâmetro JSON só: filtro com centenas de pessoas não estoura o limite de 2100 parâmetros
  for (const [col, { param, expr }] of Object.entries(AUD_COLUNAS)) {
    if (col === exceto || q[param] === undefined) continue;
    rq.input(`f_${param}`, sql.NVarChar(sql.MAX), JSON.stringify([].concat(q[param]).map(String)));
    onde.push(`${expr} IN (SELECT v FROM OPENJSON(@f_${param}) WITH (v NVARCHAR(400) '$'))`);
  }
  return onde.length ? "WHERE " + onde.join(" AND ") : "";
}

// GET /api/admin/auditoria?busca=&de=&ate=&dia=&acao=&ator=&alvo=&ordenar=&dir=&limit=&offset=
router.get("/auditoria", async (req, res) => {
  try {
    const limit = Math.min(Math.max(Number(req.query.limit) || 25, 1), 200);
    const offset = Math.max(Number(req.query.offset) || 0, 0);
    const ordenar = Object.hasOwn(AUD_ORDEM, req.query.ordenar) ? req.query.ordenar : "CRIADO_EM";
    const dir = String(req.query.dir).toLowerCase() === "asc" ? "ASC" : "DESC";
    const col = AUD_ORDEM[ordenar];
    const desempate = ordenar === "CRIADO_EM" ? `a.ID ${dir}` : "a.ID DESC";

    const pool = await getPool();
    const rq = pool.request();
    const where = filtroAuditoria(req.query, rq, null);
    rq.input("limit", sql.Int, limit).input("offset", sql.Int, offset);
    const r = await rq.query(`
      SELECT a.ID, a.CRIADO_EM, a.ACAO, a.ATOR, a.DETALHE, a.USUARIO_ID, u.NOME AS ALVO_NOME, u.LOGIN AS ALVO_LOGIN
        ${AUD_FROM} ${where}
       ORDER BY CASE WHEN ${col} IS NULL THEN 1 ELSE 0 END, ${col} ${dir}, ${desempate}
      OFFSET @offset ROWS FETCH NEXT @limit ROWS ONLY;
      SELECT COUNT(*) AS total ${AUD_FROM} ${where};
    `);
    res.json({ registros: r.recordsets[0], total: r.recordsets[1][0].total, limit, offset });
  } catch (e) { console.error("[auditoria]", e.message); res.status(500).json({ erro: "Falha ao ler a auditoria" }); }
});

// GET /api/admin/auditoria/valores?coluna=DIA|ACAO|ATOR|ALVO_NOME&<mesmos filtros>
router.get("/auditoria/valores", async (req, res) => {
  try {
    const coluna = String(req.query.coluna || "");
    if (!Object.hasOwn(AUD_COLUNAS, coluna)) return res.status(400).json({ erro: "Coluna inválida" });
    const { expr } = AUD_COLUNAS[coluna];
    const pool = await getPool();
    const rq = pool.request();
    const where = filtroAuditoria(req.query, rq, coluna);
    const ordem = coluna === "DIA" ? "valor DESC" : "CASE WHEN valor = '' THEN 1 ELSE 0 END, valor";
    const r = await rq.query(`
      SELECT valor, qtd FROM (
        SELECT ${expr} AS valor, COUNT(*) AS qtd ${AUD_FROM} ${where} GROUP BY ${expr}
      ) t ORDER BY ${ordem}`);
    res.json({ valores: r.recordset });
  } catch (e) { console.error("[auditoria/valores]", e.message); res.status(500).json({ erro: "Falha ao listar os valores" }); }
});

// Catálogo para os seletores da tela (papéis, sistemas, permissões).
router.get("/catalogo", async (_req, res) => {
  try {
    const pool = await getPool();
    const r = await pool.request().query(`
      SELECT ID, NOME, ESCOPO_TIPO_PADRAO FROM ${IAM_SCHEMA}.IAM_PAPEIS ORDER BY NOME;
      SELECT CODIGO, NOME, EXIGE_TREINAMENTO FROM ${IAM_SCHEMA}.IAM_SISTEMAS WHERE ATIVO=1 ORDER BY NOME;
      SELECT CODIGO, SISTEMA_CODIGO, DESCRICAO, GRUPO FROM ${IAM_SCHEMA}.IAM_PERMISSOES ORDER BY CODIGO;
    `);
    res.json({ papeis: r.recordsets[0], sistemas: r.recordsets[1], permissoes: r.recordsets[2] });
  } catch (e) { console.error("[catalogo]", e.message); res.status(500).json({ erro: "Falha no catálogo" }); }
});

// Opções de escopo — coordenadores/supervisores/líderes/projetos/equipes existentes no ORGANOGRAMA.
// (a TI escolhe a âncora do escopo a partir daqui, em vez de digitar à mão)
// LINHAS mantém a hierarquia de cada linha junta (coordenador, supervisor, líder, equipe, projeto).
// As listas soltas perdem esse vínculo, e é dele que o console tira "202AC - <líder>" e
// "700 - <supervisor>" — um projeto com dois supervisores aparece duas vezes.
router.get("/escopo-opcoes", async (_req, res) => {
  try {
    const pool = await getPool();
    const r = await pool.request().query(`
      SELECT DISTINCT LTRIM(RTRIM(COORDENADOR)) v FROM dbo.ORGANOGRAMA WHERE COORDENADOR IS NOT NULL AND LTRIM(RTRIM(COORDENADOR))<>'' ORDER BY v;
      SELECT DISTINCT LTRIM(RTRIM(SUPERVISOR)) v FROM dbo.ORGANOGRAMA WHERE SUPERVISOR IS NOT NULL AND LTRIM(RTRIM(SUPERVISOR))<>'' ORDER BY v;
      SELECT DISTINCT LTRIM(RTRIM(LIDER)) v FROM dbo.ORGANOGRAMA WHERE LIDER IS NOT NULL AND LTRIM(RTRIM(LIDER))<>'' ORDER BY v;
      SELECT DISTINCT LTRIM(RTRIM(PROJETO)) v FROM dbo.ORGANOGRAMA WHERE PROJETO IS NOT NULL AND LTRIM(RTRIM(PROJETO))<>'' ORDER BY v;
      SELECT DISTINCT LTRIM(RTRIM(EQUIPE)) v FROM dbo.ORGANOGRAMA WHERE EQUIPE IS NOT NULL AND LTRIM(RTRIM(EQUIPE))<>'' ORDER BY v;
      SELECT DISTINCT
             NULLIF(LTRIM(RTRIM(COORDENADOR)),'') COORDENADOR, NULLIF(LTRIM(RTRIM(SUPERVISOR)),'') SUPERVISOR,
             NULLIF(LTRIM(RTRIM(LIDER)),'') LIDER, NULLIF(LTRIM(RTRIM(EQUIPE)),'') EQUIPE,
             NULLIF(LTRIM(RTRIM(PROJETO)),'') PROJETO
        FROM dbo.ORGANOGRAMA
       WHERE NULLIF(LTRIM(RTRIM(PROJETO)),'') IS NOT NULL OR NULLIF(LTRIM(RTRIM(EQUIPE)),'') IS NOT NULL;
    `);
    const m = (i) => r.recordsets[i].map((x) => x.v).filter(Boolean);
    res.json({ COORDENADOR: m(0), SUPERVISOR: m(1), LIDER: m(2), PROJETO: m(3), EQUIPE: m(4), LINHAS: r.recordsets[5] });
  } catch (e) { console.error("[escopo-opcoes]", e.message); res.status(500).json({ erro: "Falha nas opções de escopo" }); }
});

// Cobertura de um escopo — quais projetos aquela âncora "enxerga" (pela ORGANOGRAMA).
// Deixa a TI ver o impacto: coordenador Toniel → puxa X projetos.
router.get("/escopo-cobertura", async (req, res) => {
  try {
    const tipo = String(req.query.tipo || "").toUpperCase();
    const valor = String(req.query.valor || "").trim();
    if (tipo === "GLOBAL") return res.json({ tudo: true, projetos: [] });
    if (tipo === "PROJETO") return res.json({ projetos: valor ? [valor] : [] });
    if (tipo === "EQUIPE") return res.json({ projetos: [], equipes: valor ? [valor] : [] });
    if (!["COORDENADOR", "SUPERVISOR"].includes(tipo) || !valor) return res.json({ projetos: [] });
    const col = tipo === "COORDENADOR" ? "COORDENADOR" : "SUPERVISOR";
    const pool = await getPool();
    const r = await pool.request().input("v", sql.NVarChar(255), valor)
      .query(`SELECT DISTINCT LTRIM(RTRIM(PROJETO)) p FROM dbo.ORGANOGRAMA
              WHERE LTRIM(RTRIM(${col}))=@v AND PROJETO IS NOT NULL AND LTRIM(RTRIM(PROJETO))<>'' ORDER BY p`);
    res.json({ projetos: r.recordset.map((x) => x.p) });
  } catch (e) { console.error("[escopo-cobertura]", e.message); res.status(500).json({ erro: "Falha na cobertura" }); }
});

// Detalhe completo de acesso de um usuário.
router.get("/usuarios/:id/detalhe", async (req, res) => {
  try {
    const id = Number(req.params.id);
    const pool = await getPool();
    const r = await pool.request().input("id", sql.Int, id).query(`
      SELECT ID,LOGIN,NOME,CPF,MATRICULA,EMAIL,TELEFONE_EMPRESARIAL,ESTADO,ATIVO,ORIGEM,SENHA_PROVISORIA,
             CASE WHEN SENHA_HASH IS NULL THEN 0 ELSE 1 END AS TEM_SENHA
        FROM ${IAM_SCHEMA}.IAM_USUARIOS WHERE ID=@id;
      SELECT p.ID, p.NOME, p.ESCOPO_TIPO_PADRAO
        FROM ${IAM_SCHEMA}.IAM_USUARIO_PAPEIS up JOIN ${IAM_SCHEMA}.IAM_PAPEIS p ON p.ID=up.PAPEL_ID
        WHERE up.USUARIO_ID=@id ORDER BY p.NOME;
      SELECT ID, TIPO, VALOR FROM ${IAM_SCHEMA}.IAM_USUARIO_ESCOPO WHERE USUARIO_ID=@id ORDER BY TIPO;
      SELECT PERMISSAO_CODIGO, TIPO FROM ${IAM_SCHEMA}.IAM_USUARIO_PERMISSOES WHERE USUARIO_ID=@id;
      SELECT SISTEMA_CODIGO, TREINADO, DATA_TREINAMENTO, TREINADO_POR
        FROM ${IAM_SCHEMA}.IAM_USUARIO_TREINAMENTOS WHERE USUARIO_ID=@id;
    `);
    if (!r.recordsets[0][0]) return res.status(404).json({ erro: "Usuário não encontrado" });
    const acesso = await resolverAcesso(pool, id);
    res.json({
      usuario: r.recordsets[0][0],
      papeis: r.recordsets[1],
      escopos: r.recordsets[2],
      excecoes: r.recordsets[3],
      treinamentos: r.recordsets[4],
      efetivas: acesso.permissoes,
    });
  } catch (e) { console.error("[detalhe]", e.message); res.status(500).json({ erro: "Falha no detalhe" }); }
});

// ── Papéis ──
router.post("/usuarios/:id/papeis", async (req, res) => {
  try {
    const id = Number(req.params.id), papelId = Number(req.body?.papel_id);
    if (!papelId) return res.status(400).json({ erro: "papel_id obrigatório" });
    const pool = await getPool();
    await pool.request().input("uid", sql.Int, id).input("pid", sql.Int, papelId).input("por", sql.NVarChar(120), req.usuario.login)
      .query(`IF NOT EXISTS (SELECT 1 FROM ${IAM_SCHEMA}.IAM_USUARIO_PAPEIS WHERE USUARIO_ID=@uid AND PAPEL_ID=@pid)
              INSERT INTO ${IAM_SCHEMA}.IAM_USUARIO_PAPEIS (USUARIO_ID,PAPEL_ID,CRIADO_POR) VALUES (@uid,@pid,@por)`);
    await auditar(pool, { usuarioId: id, acao: "PAPEL_ADICIONADO", detalhe: { papelId }, ator: req.usuario.login });
    res.json({ ok: true });
  } catch (e) { console.error("[papel+]", e.message); res.status(500).json({ erro: "Falha ao adicionar papel" }); }
});
router.delete("/usuarios/:id/papeis/:papelId", async (req, res) => {
  try {
    const id = Number(req.params.id), papelId = Number(req.params.papelId);
    const pool = await getPool();
    await pool.request().input("uid", sql.Int, id).input("pid", sql.Int, papelId)
      .query(`DELETE FROM ${IAM_SCHEMA}.IAM_USUARIO_PAPEIS WHERE USUARIO_ID=@uid AND PAPEL_ID=@pid`);
    await auditar(pool, { usuarioId: id, acao: "PAPEL_REMOVIDO", detalhe: { papelId }, ator: req.usuario.login });
    res.json({ ok: true });
  } catch (e) { console.error("[papel-]", e.message); res.status(500).json({ erro: "Falha ao remover papel" }); }
});

// ── Escopo ──
router.post("/usuarios/:id/escopo", async (req, res) => {
  try {
    const id = Number(req.params.id);
    const tipo = String(req.body?.tipo || "").toUpperCase();
    let valor = req.body?.valor != null ? String(req.body.valor).trim() : null;
    const validos = ["GLOBAL", "COORDENADOR", "SUPERVISOR", "EQUIPE", "PROJETO"];
    if (!validos.includes(tipo)) return res.status(400).json({ erro: "tipo inválido" });
    if (tipo === "GLOBAL") valor = null;
    else if (!valor) return res.status(400).json({ erro: "valor obrigatório para " + tipo });
    const pool = await getPool();
    await pool.request().input("uid", sql.Int, id).input("tipo", sql.VarChar(20), tipo)
      .input("valor", sql.NVarChar(255), valor).input("por", sql.NVarChar(120), req.usuario.login)
      .query(`IF NOT EXISTS (SELECT 1 FROM ${IAM_SCHEMA}.IAM_USUARIO_ESCOPO WHERE USUARIO_ID=@uid AND TIPO=@tipo AND (VALOR=@valor OR (VALOR IS NULL AND @valor IS NULL)))
              INSERT INTO ${IAM_SCHEMA}.IAM_USUARIO_ESCOPO (USUARIO_ID,TIPO,VALOR,CRIADO_POR) VALUES (@uid,@tipo,@valor,@por)`);
    await auditar(pool, { usuarioId: id, acao: "ESCOPO_ADICIONADO", detalhe: { tipo, valor }, ator: req.usuario.login });
    res.json({ ok: true });
  } catch (e) { console.error("[escopo+]", e.message); res.status(500).json({ erro: "Falha ao adicionar escopo" }); }
});
router.delete("/usuarios/:id/escopo/:escopoId", async (req, res) => {
  try {
    const pool = await getPool();
    await pool.request().input("eid", sql.Int, Number(req.params.escopoId)).input("uid", sql.Int, Number(req.params.id))
      .query(`DELETE FROM ${IAM_SCHEMA}.IAM_USUARIO_ESCOPO WHERE ID=@eid AND USUARIO_ID=@uid`);
    await auditar(pool, { usuarioId: Number(req.params.id), acao: "ESCOPO_REMOVIDO", detalhe: { escopoId: req.params.escopoId }, ator: req.usuario.login });
    res.json({ ok: true });
  } catch (e) { console.error("[escopo-]", e.message); res.status(500).json({ erro: "Falha ao remover escopo" }); }
});

// "Destravar" um escopo derivado (COORDENADOR/SUPERVISOR): transforma-o em N escopos PROJETO
// individuais, para a TI poder tirar/pôr projeto a projeto. Idempotente e reversível (é só
// remover os projetos e re-adicionar o COORDENADOR/SUPERVISOR).
router.post("/usuarios/:id/escopo/:escopoId/expandir", async (req, res) => {
  try {
    const uid = Number(req.params.id), eid = Number(req.params.escopoId);
    const pool = await getPool();
    const cur = await pool.request().input("eid", sql.Int, eid).input("uid", sql.Int, uid)
      .query(`SELECT TIPO, VALOR FROM ${IAM_SCHEMA}.IAM_USUARIO_ESCOPO WHERE ID=@eid AND USUARIO_ID=@uid`);
    const row = cur.recordset[0];
    if (!row) return res.status(404).json({ erro: "Escopo não encontrado" });
    if (!["COORDENADOR", "SUPERVISOR"].includes(row.TIPO)) return res.status(400).json({ erro: "Só coordenador/supervisor pode ser destravado" });
    const col = row.TIPO === "COORDENADOR" ? "COORDENADOR" : "SUPERVISOR";
    const pr = await pool.request().input("v", sql.NVarChar(255), row.VALOR)
      .query(`SELECT DISTINCT LTRIM(RTRIM(PROJETO)) p FROM dbo.ORGANOGRAMA
              WHERE LTRIM(RTRIM(${col}))=@v AND PROJETO IS NOT NULL AND LTRIM(RTRIM(PROJETO))<>'' ORDER BY p`);
    const projetos = pr.recordset.map((x) => x.p);
    for (const p of projetos) {
      await pool.request().input("uid", sql.Int, uid).input("valor", sql.NVarChar(255), p).input("por", sql.NVarChar(120), req.usuario.login)
        .query(`IF NOT EXISTS (SELECT 1 FROM ${IAM_SCHEMA}.IAM_USUARIO_ESCOPO WHERE USUARIO_ID=@uid AND TIPO='PROJETO' AND VALOR=@valor)
                INSERT INTO ${IAM_SCHEMA}.IAM_USUARIO_ESCOPO (USUARIO_ID,TIPO,VALOR,CRIADO_POR) VALUES (@uid,'PROJETO',@valor,@por)`);
    }
    await pool.request().input("eid", sql.Int, eid).input("uid", sql.Int, uid)
      .query(`DELETE FROM ${IAM_SCHEMA}.IAM_USUARIO_ESCOPO WHERE ID=@eid AND USUARIO_ID=@uid`);
    await auditar(pool, { usuarioId: uid, acao: "ESCOPO_DESTRAVADO", detalhe: { tipo: row.TIPO, valor: row.VALOR, projetos }, ator: req.usuario.login });
    res.json({ ok: true, projetos });
  } catch (e) { console.error("[escopo-expandir]", e.message); res.status(500).json({ erro: "Falha ao destravar escopo" }); }
});

// Transferir/copiar o escopo de um usuário para outro (ex.: férias, saída, cobrir alguém).
// modo: "copiar" mantém no atual; "mover" remove do atual. Copia TIPO/VALOR de cada escopo.
router.post("/usuarios/:id/escopo/transferir", async (req, res) => {
  try {
    const origem = Number(req.params.id);
    const destino = Number(req.body?.destino_id);
    const modo = String(req.body?.modo || "copiar").toLowerCase();
    const escopoIds = Array.isArray(req.body?.escopo_ids) ? req.body.escopo_ids.map(Number).filter(Boolean) : null;
    if (!destino || destino === origem) return res.status(400).json({ erro: "destino_id inválido" });
    const pool = await getPool();
    const dst = await pool.request().input("id", sql.Int, destino).query(`SELECT NOME,LOGIN FROM ${IAM_SCHEMA}.IAM_USUARIOS WHERE ID=@id`);
    if (!dst.recordset[0]) return res.status(404).json({ erro: "Destino não encontrado" });
    const filtro = escopoIds && escopoIds.length ? ` AND ID IN (${escopoIds.join(",")})` : "";
    const src = await pool.request().input("uid", sql.Int, origem)
      .query(`SELECT ID, TIPO, VALOR FROM ${IAM_SCHEMA}.IAM_USUARIO_ESCOPO WHERE USUARIO_ID=@uid${filtro}`);
    for (const e of src.recordset) {
      await pool.request().input("uid", sql.Int, destino).input("tipo", sql.VarChar(20), e.TIPO)
        .input("valor", sql.NVarChar(255), e.VALOR).input("por", sql.NVarChar(120), req.usuario.login)
        .query(`IF NOT EXISTS (SELECT 1 FROM ${IAM_SCHEMA}.IAM_USUARIO_ESCOPO WHERE USUARIO_ID=@uid AND TIPO=@tipo AND (VALOR=@valor OR (VALOR IS NULL AND @valor IS NULL)))
                INSERT INTO ${IAM_SCHEMA}.IAM_USUARIO_ESCOPO (USUARIO_ID,TIPO,VALOR,CRIADO_POR) VALUES (@uid,@tipo,@valor,@por)`);
    }
    if (modo === "mover" && src.recordset.length) {
      await pool.request().input("uid", sql.Int, origem)
        .query(`DELETE FROM ${IAM_SCHEMA}.IAM_USUARIO_ESCOPO WHERE USUARIO_ID=@uid${filtro}`);
    }
    await auditar(pool, { usuarioId: origem, acao: "ESCOPO_TRANSFERIDO", detalhe: { destino, modo, qtd: src.recordset.length }, ator: req.usuario.login });
    res.json({ ok: true, destino: dst.recordset[0].NOME, qtd: src.recordset.length, modo });
  } catch (e) { console.error("[escopo-transferir]", e.message); res.status(500).json({ erro: "Falha ao transferir escopo" }); }
});

// ── Exceções (conceder/negar permissão pontual) ──
router.post("/usuarios/:id/excecao", async (req, res) => {
  try {
    const id = Number(req.params.id);
    const cod = String(req.body?.permissao_codigo || "");
    const tipo = String(req.body?.tipo || "").toUpperCase();
    if (!cod || !["CONCEDER", "NEGAR"].includes(tipo)) return res.status(400).json({ erro: "permissao_codigo e tipo (CONCEDER|NEGAR) obrigatórios" });
    const aprov = avaliarMudancaAprovador({ alvoId: id, atorId: req.usuario.sub, atorLogin: req.usuario.login, codigos: [cod], tipo }, ADMIN_LOGINS);
    if (aprov.bloqueio) return res.status(403).json({ erro: aprov.bloqueio });
    const pool = await getPool();
    await pool.request().input("uid", sql.Int, id).input("cod", sql.VarChar(80), cod)
      .input("tipo", sql.VarChar(10), tipo).input("por", sql.NVarChar(120), req.usuario.login)
      .query(`MERGE ${IAM_SCHEMA}.IAM_USUARIO_PERMISSOES AS t
              USING (SELECT @uid AS U, @cod AS C) s ON t.USUARIO_ID=s.U AND t.PERMISSAO_CODIGO=s.C
              WHEN MATCHED THEN UPDATE SET TIPO=@tipo, CRIADO_POR=@por
              WHEN NOT MATCHED THEN INSERT (USUARIO_ID,PERMISSAO_CODIGO,TIPO,CRIADO_POR) VALUES (@uid,@cod,@tipo,@por);`);
    await auditar(pool, { usuarioId: id, acao: "EXCECAO_DEFINIDA", detalhe: { cod, tipo }, ator: req.usuario.login });
    if (aprov.toca) await auditar(pool, { usuarioId: id, acao: aprov.acaoAuditoria, detalhe: { cod, tipo }, ator: req.usuario.login });
    res.json({ ok: true });
  } catch (e) { console.error("[excecao+]", e.message); res.status(500).json({ erro: "Falha ao definir exceção" }); }
});
router.delete("/usuarios/:id/excecao/:codigo", async (req, res) => {
  try {
    const pool = await getPool();
    await pool.request().input("uid", sql.Int, Number(req.params.id)).input("cod", sql.VarChar(80), req.params.codigo)
      .query(`DELETE FROM ${IAM_SCHEMA}.IAM_USUARIO_PERMISSOES WHERE USUARIO_ID=@uid AND PERMISSAO_CODIGO=@cod`);
    await auditar(pool, { usuarioId: Number(req.params.id), acao: "EXCECAO_REMOVIDA", detalhe: { cod: req.params.codigo }, ator: req.usuario.login });
    const aprov = avaliarMudancaAprovador({ alvoId: req.params.id, atorId: req.usuario.sub, atorLogin: req.usuario.login, codigos: [req.params.codigo], tipo: "REMOVER" }, ADMIN_LOGINS);
    if (aprov.toca) await auditar(pool, { usuarioId: Number(req.params.id), acao: aprov.acaoAuditoria, detalhe: { cod: req.params.codigo, tipo: "REMOVER" }, ator: req.usuario.login });
    res.json({ ok: true });
  } catch (e) { console.error("[excecao-]", e.message); res.status(500).json({ erro: "Falha ao remover exceção" }); }
});

// Ação em LOTE sobre várias telas: liberar/negar/herdar de uma vez (um grupo ou o sistema todo).
// tipo: CONCEDER | NEGAR | HERDAR (herdar = remove exceção, volta a seguir o papel).
router.post("/usuarios/:id/excecoes-lote", async (req, res) => {
  try {
    const id = Number(req.params.id);
    const tipo = String(req.body?.tipo || "").toUpperCase();
    const codigos = Array.isArray(req.body?.codigos) ? req.body.codigos.filter((c) => typeof c === "string") : [];
    if (!["CONCEDER", "NEGAR", "HERDAR"].includes(tipo)) return res.status(400).json({ erro: "tipo inválido (CONCEDER|NEGAR|HERDAR)" });
    if (!codigos.length) return res.status(400).json({ erro: "nenhuma tela informada" });
    const aprov = avaliarMudancaAprovador({ alvoId: id, atorId: req.usuario.sub, atorLogin: req.usuario.login, codigos, tipo }, ADMIN_LOGINS);
    if (aprov.bloqueio) return res.status(403).json({ erro: aprov.bloqueio });
    const pool = await getPool();
    for (const cod of codigos) {
      const rq = pool.request().input("uid", sql.Int, id).input("cod", sql.VarChar(80), cod);
      if (tipo === "HERDAR") {
        await rq.query(`DELETE FROM ${IAM_SCHEMA}.IAM_USUARIO_PERMISSOES WHERE USUARIO_ID=@uid AND PERMISSAO_CODIGO=@cod`);
      } else {
        await rq.input("tipo", sql.VarChar(10), tipo).input("por", sql.NVarChar(120), req.usuario.login)
          .query(`MERGE ${IAM_SCHEMA}.IAM_USUARIO_PERMISSOES AS t
                  USING (SELECT @uid AS U, @cod AS C) s ON t.USUARIO_ID=s.U AND t.PERMISSAO_CODIGO=s.C
                  WHEN MATCHED THEN UPDATE SET TIPO=@tipo, CRIADO_POR=@por
                  WHEN NOT MATCHED THEN INSERT (USUARIO_ID,PERMISSAO_CODIGO,TIPO,CRIADO_POR) VALUES (@uid,@cod,@tipo,@por);`);
      }
    }
    await auditar(pool, { usuarioId: id, acao: "EXCECOES_LOTE", detalhe: { tipo, qtd: codigos.length }, ator: req.usuario.login });
    if (aprov.toca) await auditar(pool, { usuarioId: id, acao: aprov.acaoAuditoria, detalhe: { cod: "iam.aprovacoes.aprovar", tipo }, ator: req.usuario.login });
    res.json({ ok: true, aplicadas: codigos.length });
  } catch (e) { console.error("[excecoes-lote]", e.message); res.status(500).json({ erro: "Falha na ação em lote" }); }
});

// ── Treinamento por sistema ──
router.post("/usuarios/:id/treinamento", async (req, res) => {
  try {
    const id = Number(req.params.id);
    const sistema = String(req.body?.sistema_codigo || "");
    const treinado = req.body?.treinado ? 1 : 0;
    if (!sistema) return res.status(400).json({ erro: "sistema_codigo obrigatório" });
    const pool = await getPool();
    await pool.request().input("uid", sql.Int, id).input("sis", sql.VarChar(30), sistema)
      .input("tr", sql.Bit, treinado).input("por", sql.NVarChar(120), req.usuario.login)
      .query(`MERGE ${IAM_SCHEMA}.IAM_USUARIO_TREINAMENTOS AS t
              USING (SELECT @uid AS U, @sis AS S) s ON t.USUARIO_ID=s.U AND t.SISTEMA_CODIGO=s.S
              WHEN MATCHED THEN UPDATE SET TREINADO=@tr, DATA_TREINAMENTO=CASE WHEN @tr=1 THEN CAST(SYSUTCDATETIME() AS DATE) ELSE NULL END, TREINADO_POR=@por, ATUALIZADO_EM=SYSUTCDATETIME()
              WHEN NOT MATCHED THEN INSERT (USUARIO_ID,SISTEMA_CODIGO,TREINADO,DATA_TREINAMENTO,TREINADO_POR,ATUALIZADO_EM)
                   VALUES (@uid,@sis,@tr,CASE WHEN @tr=1 THEN CAST(SYSUTCDATETIME() AS DATE) ELSE NULL END,@por,SYSUTCDATETIME());`);
    await auditar(pool, { usuarioId: id, acao: "TREINAMENTO_DEFINIDO", detalhe: { sistema, treinado }, ator: req.usuario.login });
    res.json({ ok: true });
  } catch (e) { console.error("[treino]", e.message); res.status(500).json({ erro: "Falha no treinamento" }); }
});

// GET /api/admin/resumo — números dos cartões do topo da aba Usuários (só leitura).
// "Hoje" segue o calendário de Brasília, como o resto da tela.
router.get("/resumo", async (_req, res) => {
  try {
    const pool = await getPool();
    const r = await pool.request().query(`
      SELECT COUNT(*) AS total,
             SUM(CASE WHEN ESTADO = 'ATIVO' THEN 1 ELSE 0 END) AS com_acesso,
             SUM(CASE WHEN ESTADO = 'PENDENTE_CONFIGURACAO' THEN 1 ELSE 0 END) AS pendentes,
             SUM(CASE WHEN SENHA_HASH IS NULL THEN 1 ELSE 0 END) AS sem_senha,
             SUM(CASE WHEN SENHA_HASH IS NOT NULL AND SENHA_PROVISORIA = 1 THEN 1 ELSE 0 END) AS provisoria,
             SUM(CASE WHEN ATIVO = 0 THEN 1 ELSE 0 END) AS desligados,
             SUM(CASE WHEN ATIVO = 0 AND ESTADO = 'ATIVO' THEN 1 ELSE 0 END) AS risco,
             SUM(CASE WHEN CRIADO_EM >= DATEADD(day, -7, SYSUTCDATETIME()) THEN 1 ELSE 0 END) AS novos
        FROM ${IAM_SCHEMA}.IAM_USUARIOS;

      SELECT COUNT(DISTINCT USUARIO_ID) AS logins_hoje
        FROM ${IAM_SCHEMA}.IAM_AUDITORIA
       WHERE ACAO = 'LOGIN_OK'
         AND CONVERT(date, CRIADO_EM AT TIME ZONE 'UTC' AT TIME ZONE '${TZ_BR}')
           = CONVERT(date, SYSUTCDATETIME() AT TIME ZONE 'UTC' AT TIME ZONE '${TZ_BR}');
    `);
    res.json({ ...r.recordsets[0][0], ...r.recordsets[1][0] });
  } catch (e) {
    console.error("[resumo]", e.message);
    res.status(500).json({ erro: "Falha ao montar o resumo" });
  }
});

// GET /api/admin/usuarios?busca=&estado=&rapido=&limit=&offset=
router.get("/usuarios", async (req, res) => {
  try {
    const busca = String(req.query.busca || "").trim();
    const estado = String(req.query.estado || "").trim();
    const limit = Math.min(Number(req.query.limit) || 50, 200);
    const offset = Number(req.query.offset) || 0;

    const pool = await getPool();
    const rq = pool.request();
    const wheres = [];
    if (busca) {
      rq.input("busca", sql.NVarChar(255), `%${busca}%`);
      wheres.push("(NOME LIKE @busca OR LOGIN LIKE @busca OR CPF LIKE @busca OR MATRICULA LIKE @busca)");
    }
    if (estado) {
      rq.input("estado", sql.VarChar(30), estado);
      wheres.push("ESTADO = @estado");
    }
    // Filtros rápidos do console (chips). Valores fechados: o que não estiver na lista é ignorado.
    const FILTRO_RAPIDO = {
      sem_senha: "SENHA_HASH IS NULL",
      provisoria: "SENHA_HASH IS NOT NULL AND SENHA_PROVISORIA = 1",
      desligados: "ATIVO = 0",
      risco: "ATIVO = 0 AND ESTADO = 'ATIVO'", // saiu da empresa mas o acesso segue liberado
      novos: "CRIADO_EM >= DATEADD(day, -7, SYSUTCDATETIME())",
      // u.ID qualificado: dentro do EXISTS um ID solto seria o da auditoria
      hoje: `EXISTS (SELECT 1 FROM ${IAM_SCHEMA}.IAM_AUDITORIA a
                      WHERE a.USUARIO_ID = u.ID AND a.ACAO = 'LOGIN_OK'
                        AND CONVERT(date, a.CRIADO_EM AT TIME ZONE 'UTC' AT TIME ZONE '${TZ_BR}')
                          = CONVERT(date, SYSUTCDATETIME() AT TIME ZONE 'UTC' AT TIME ZONE '${TZ_BR}'))`,
    };
    const rapido = FILTRO_RAPIDO[String(req.query.rapido || "")];
    if (rapido) wheres.push(`(${rapido})`);
    const whereSql = wheres.length ? "WHERE " + wheres.join(" AND ") : "";
    rq.input("limit", sql.Int, limit);
    rq.input("offset", sql.Int, offset);

    // ULTIMO_LOGIN: último LOGIN_OK na auditoria (índice por USUARIO_ID; ~20k linhas no total).
    const r = await rq.query(`
      SELECT u.ID, u.LOGIN, u.NOME, u.CPF, u.MATRICULA, u.EMAIL, u.ESTADO, u.ATIVO,
             CASE WHEN u.SENHA_HASH IS NULL THEN 0 ELSE 1 END AS TEM_SENHA,
             u.SENHA_PROVISORIA, u.CRIADO_EM, ul.ULTIMO_LOGIN
      FROM ${IAM_SCHEMA}.IAM_USUARIOS u
      OUTER APPLY (SELECT MAX(a.CRIADO_EM) AS ULTIMO_LOGIN
                     FROM ${IAM_SCHEMA}.IAM_AUDITORIA a
                    WHERE a.USUARIO_ID = u.ID AND a.ACAO = 'LOGIN_OK') ul
      ${whereSql}
      ORDER BY u.NOME
      OFFSET @offset ROWS FETCH NEXT @limit ROWS ONLY;

      SELECT COUNT(*) AS total FROM ${IAM_SCHEMA}.IAM_USUARIOS u ${whereSql};
    `);
    res.json({ usuarios: r.recordsets[0], total: r.recordsets[1][0].total, limit, offset });
  } catch (e) {
    console.error("[usuarios]", e.message);
    res.status(500).json({ erro: "Falha ao listar usuários" });
  }
});

// POST /api/admin/usuarios/:id/senha-provisoria
// Gera uma senha aleatória, guarda o hash, marca como provisória e devolve o texto UMA vez.
// POST /api/admin/usuarios — cria uma identidade MANUAL (ex.: diretores que não estão em
// dbo.COLABORADORES). Só cria a identidade; senha continua sendo gerada depois pela TI.
// Login é derivado (nome.sobrenome, único). CPF é opcional, mas se vier tem que ser único.
router.post("/usuarios", async (req, res) => {
  try {
    const nome = String(req.body?.nome || "").trim();
    if (!nome || nome.length < 3) return res.status(400).json({ erro: "Nome é obrigatório" });
    const cpf = String(req.body?.cpf || "").replace(/\D/g, "");
    if (cpf && cpf.length !== 11) return res.status(400).json({ erro: "CPF deve ter 11 dígitos" });
    const matricula = req.body?.matricula ? String(req.body.matricula).trim() : null;
    const email = req.body?.email ? String(req.body.email).trim() : null;
    const telefone = req.body?.telefone ? String(req.body.telefone).replace(/\D/g, "") : null;

    const pool = await getPool();
    if (cpf) {
      const dup = await pool.request().input("cpf", sql.Char(11), cpf)
        .query(`SELECT LOGIN FROM ${IAM_SCHEMA}.IAM_USUARIOS WHERE CPF=@cpf`);
      if (dup.recordset[0]) return res.status(409).json({ erro: `Já existe usuário com esse CPF (${dup.recordset[0].LOGIN})` });
    }
    const usadosR = await pool.request().query(`SELECT LOGIN FROM ${IAM_SCHEMA}.IAM_USUARIOS`);
    const usados = new Set(usadosR.recordset.map((r) => String(r.LOGIN).toLowerCase()));
    const g = gerarLoginUnico(nome, usados, `mat${matricula || cpf || Date.now()}`);
    const login = (g && g.login) ? g.login : g; // devolve {login,...} ou string

    const ins = await pool.request()
      .input("cpf", sql.Char(11), cpf || null)
      .input("mat", sql.VarChar(20), matricula)
      .input("nome", sql.NVarChar(255), nome)
      .input("login", sql.VarChar(60), login)
      .input("email", sql.NVarChar(255), email)
      .input("tel", sql.VarChar(20), telefone)
      .input("por", sql.NVarChar(120), req.usuario.login)
      .query(`INSERT INTO ${IAM_SCHEMA}.IAM_USUARIOS (CPF, MATRICULA, NOME, LOGIN, EMAIL, TELEFONE_EMPRESARIAL, ORIGEM, ESTADO, ATIVO, CRIADO_POR)
              OUTPUT INSERTED.ID
              VALUES (@cpf, @mat, @nome, @login, @email, @tel, 'MANUAL', 'PENDENTE_CONFIGURACAO', 1, @por)`);
    const id = ins.recordset[0].ID;
    await auditar(pool, { usuarioId: id, acao: "USUARIO_CRIADO_MANUAL", detalhe: { nome, login, cpf: cpf || null }, ator: req.usuario.login });
    res.json({ ok: true, id, login });
  } catch (e) {
    console.error("[usuario-criar]", e.message);
    res.status(500).json({ erro: "Falha ao criar usuário", detalhe: e.message });
  }
});

router.post("/usuarios/:id/senha-provisoria", async (req, res) => {
  try {
    const id = Number(req.params.id);
    const pool = await getPool();
    const r = await pool.request().input("id", sql.Int, id)
      .query(`SELECT ID, LOGIN, NOME FROM ${IAM_SCHEMA}.IAM_USUARIOS WHERE ID=@id`);
    const u = r.recordset[0];
    if (!u) return res.status(404).json({ erro: "Usuário não encontrado" });

    const senha = gerarSenhaProvisoria(8);
    await pool.request()
      .input("id", sql.Int, id)
      .input("hash", sql.VarChar(255), hashSenha(senha))
      .query(`UPDATE ${IAM_SCHEMA}.IAM_USUARIOS
              SET SENHA_HASH=@hash, SENHA_PROVISORIA=1,
                  ESTADO=CASE WHEN ESTADO='PENDENTE_CONFIGURACAO' THEN 'ATIVO' ELSE ESTADO END,
                  ATUALIZADO_EM=SYSUTCDATETIME()
              WHERE ID=@id`);
    await auditar(pool, { usuarioId: id, acao: "SENHA_PROVISORIA_GERADA", ator: req.usuario.login });

    // texto da senha só trafega aqui, uma vez — não é guardado em claro em lugar nenhum.
    res.json({ login: u.LOGIN, nome: u.NOME, senha_provisoria: senha });
  } catch (e) {
    console.error("[senha-provisoria]", e.message);
    res.status(500).json({ erro: "Falha ao gerar senha" });
  }
});

// POST /api/admin/usuarios/:id/estado  { ativo: true|false }
router.post("/usuarios/:id/estado", async (req, res) => {
  try {
    const id = Number(req.params.id);
    const ativo = req.body?.ativo ? 1 : 0;
    const pool = await getPool();
    const upd = await pool.request()
      .input("id", sql.Int, id)
      .input("ativo", sql.Bit, ativo)
      .query(`UPDATE ${IAM_SCHEMA}.IAM_USUARIOS
              SET ATIVO=@ativo, ATUALIZADO_EM=SYSUTCDATETIME() WHERE ID=@id`);
    if (!upd.rowsAffected[0]) return res.status(404).json({ erro: "Usuário não encontrado" });
    await auditar(pool, { usuarioId: id, acao: ativo ? "ATIVADO" : "DESATIVADO", ator: req.usuario.login });
    res.json({ ok: true, ativo: !!ativo });
  } catch (e) {
    console.error("[estado]", e.message);
    res.status(500).json({ erro: "Falha ao alterar estado" });
  }
});

// POST /api/admin/usuarios/:id/contato  { email?, telefone? }
// A TI corrige o contato aqui quando muda (número novo, e-mail novo). Até agora
// e-mail/telefone só entravam na criação manual e no onboarding — depois disso não
// havia por onde mexer, e o dado envelhecia dentro do banco.
//
// Gravar aqui é seguro: o sync com dbo.COLABORADORES atualiza nome/matrícula/ativo
// por CPF e é explícito em NÃO tocar em e-mail/telefone (ver sync-colaboradores.cjs),
// então o que se escreve aqui sobrevive à próxima volta. É por esse mesmo motivo que
// NOME e MATRÍCULA ficam de fora: aqueles dois voltariam ao valor do RH em até 6h e a
// edição pareceria simplesmente não ter salvo.
//
// Campo ausente no corpo = não mexe naquela coluna. Campo presente e vazio = apaga
// (vira NULL). Os dois casos são diferentes de propósito: o console manda só o que a
// pessoa realmente mudou, e "apagar o telefone" tem de ser possível.
router.post("/usuarios/:id/contato", async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ erro: "Usuário inválido" });
    const corpo = req.body || {};
    const temEmail = Object.prototype.hasOwnProperty.call(corpo, "email");
    const temTel = Object.prototype.hasOwnProperty.call(corpo, "telefone");
    if (!temEmail && !temTel) return res.status(400).json({ erro: "Nada para alterar" });

    let email = null;
    if (temEmail) {
      email = String(corpo.email ?? "").trim();
      if (email.length > 255) return res.status(400).json({ erro: "E-mail longo demais (máximo 255 caracteres)" });
      // Frouxo de propósito: se um e-mail entrega ou não, só o servidor de e-mail sabe.
      // Aqui o objetivo é barrar o que com certeza não entrega — sem @, sem domínio,
      // com espaço no meio — e não bancar o juiz de endereço exótico porém válido.
      if (email && !/^[^\s@<>"']+@[^\s@<>"']+\.[A-Za-z]{2,}$/.test(email))
        return res.status(400).json({ erro: "E-mail inválido — confira o @ e o domínio" });
      email = email || null;
    }

    let tel = null;
    if (temTel) {
      const bruto = String(corpo.telefone ?? "").trim();
      const digitos = bruto.replace(/\D/g, "");
      // Grava só dígitos: é como POST /usuarios já grava e é o formato de que o console
      // precisa para montar o link do WhatsApp. Máscara é assunto de exibição.
      // Exigir 8–13 dígitos não é capricho — é o que impede de salvar como telefone algo
      // que na verdade era um ramal ou um texto ("4499 ramal 22" perderia o "ramal" ao
      // virar dígito puro, e o banco passaria a mentir sobre o que está lá).
      if (bruto && (digitos.length < 8 || digitos.length > 13))
        return res.status(400).json({ erro: "Telefone deve ter de 8 a 13 dígitos (com DDD)" });
      tel = digitos || null;
    }

    const pool = await getPool();
    const antes = (await pool.request().input("id", sql.Int, id)
      .query(`SELECT EMAIL, TELEFONE_EMPRESARIAL FROM ${IAM_SCHEMA}.IAM_USUARIOS WHERE ID=@id`)).recordset[0];
    if (!antes) return res.status(404).json({ erro: "Usuário não encontrado" });

    const sets = [];
    const rq = pool.request().input("id", sql.Int, id);
    if (temEmail) { sets.push("EMAIL=@email"); rq.input("email", sql.NVarChar(255), email); }
    if (temTel) { sets.push("TELEFONE_EMPRESARIAL=@tel"); rq.input("tel", sql.VarChar(20), tel); }
    await rq.query(`UPDATE ${IAM_SCHEMA}.IAM_USUARIOS
                       SET ${sets.join(", ")}, ATUALIZADO_EM=SYSUTCDATETIME()
                     WHERE ID=@id`);

    // Guarda o "de" e o "para". Contato não é dado decorativo: é por ele que a senha
    // provisória é entregue, então trocar o e-mail de alguém é trocar para onde vai a
    // chave da conta dela. Quem mudou, quando e de que valor para qual tem de ficar
    // rastreável — sem isso um desvio de senha viraria um mistério sem trilha.
    await auditar(pool, {
      usuarioId: id, acao: "CONTATO_ALTERADO", ator: req.usuario.login,
      detalhe: {
        ...(temEmail ? { email: { de: antes.EMAIL || null, para: email } } : {}),
        ...(temTel ? { telefone: { de: antes.TELEFONE_EMPRESARIAL || null, para: tel } } : {}),
      },
    });
    res.json({ ok: true, ...(temEmail ? { email } : {}), ...(temTel ? { telefone: tel } : {}) });
  } catch (e) {
    console.error("[contato]", e.message);
    res.status(500).json({ erro: "Falha ao salvar contato" });
  }
});

module.exports = router;
