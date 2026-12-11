// ════════════════════════════════════════════════════════════════════════════
// Rotas da aba Aprovações do Painel ADM — /api/admin/aprovacoes/*
// ════════════════════════════════════════════════════════════════════════════
//   GET  /acesso                                   → { configurado, repos, label, aprovador }
//   GET  /pedidos?situacao=abertos|historico       → { pedidos: [...] }
//   GET  /pedidos/:dono/:repo/:numero              → detalhe (arquivos + diff, telas/rotas, checks, bloqueios)
//   POST /pedidos/:dono/:repo/:numero/aprovar      { sha }     → merge squash + comentário + auditoria
//   POST /pedidos/:dono/:repo/:numero/recusar      { motivo }  → comentário + fecha o PR + auditoria
//
// Montado em server.cjs ANTES do router /api/admin (que exige o console): quem aprova pode não ser
// da TI. Acesso: lib/aprovacoes-acesso.cjs (ADMIN_LOGINS ou iam.aprovacoes.aprovar, conferido no banco).
// Só repositórios de APROVACOES_REPOS são aceitos — o dono/repo da URL é conferido contra a lista.
//
// Travas de aprovação (conferidas de novo no servidor na hora de aprovar, nunca só na tela):
//   - o check obrigatório (APROVACOES_CHECK_OBRIGATORIO, padrão "guarda + build", do GitHub Actions)
//     tem que estar presente e verde — outros checks verdes não bastam;
//   - a branch tem que ser pedido/* do próprio repositório (é onde a guarda de arquivos age);
//   - nenhum arquivo fora de src/pages e src/components (o alerta bloqueia, não só avisa);
//   - o solicitante do bloco tem que bater com a branch e com o autor de todos os commits;
//   - quem pediu não aprova; rascunho, conflito e pedido já decidido também não.
// ════════════════════════════════════════════════════════════════════════════

const express = require("express");
const {
  lerConfig, ErroGithub, criarClienteGithub, lerPedido, resumirChecks, extrairRotas, analisarArquivos, dataBrasilia,
  conferirIdentificacao, PREFIXO_BRANCH,
} = require("../lib/aprovacoes.cjs");

const ACAO_APROVADA = "APROVACAO_APROVADA";
const ACAO_RECUSADA = "APROVACAO_RECUSADA";
const MAX_PATCH = 200_000; // caracteres por arquivo; acima disso o diff vem cortado
const MAX_PAGINAS_ARQUIVOS = 3; // 300 arquivos; acima disso o pedido é bloqueado (não dá para revisar tudo)
const CACHE_ROTAS_MS = 5 * 60 * 1000;

/**
 * @param {object} dep
 * @param {(req,res,next)=>void} dep.requireAuth   valida o JWT e popula req.usuario
 * @param {(id:number,{fresco}?)=>Promise<{ok,login,nome}>} dep.conferir   quem pode aprovar
 * @param {(evento)=>Promise<void>} dep.registrar   grava a decisão na auditoria
 * @param {()=>Promise<Array>} dep.decisoes         decisões já gravadas (para o histórico)
 * @param {object} [dep.config]                     padrão: lerConfig(process.env)
 * @param {Function} [dep.fetchImpl]                padrão: fetch global
 */
function criarRotasAprovacoes({ requireAuth, conferir, registrar, decisoes, config = lerConfig(), fetchImpl }) {
  const router = express.Router();
  const configurado = !!config.token && config.repos.length > 0;
  const gh = configurado ? criarClienteGithub(config, fetchImpl ? { fetchImpl } : {}) : null;
  const reposPermitidos = new Set(config.repos.map((r) => r.toLowerCase()));
  const emAndamento = new Set(); // "dono/repo#n" sendo aprovado/recusado agora — barra clique duplo
  const cacheRotas = new Map(); // "dono/repo@sha" → { at, mapa, achou }

  // ── acesso: JWT + conferência no banco a cada pedido ──
  router.use(requireAuth);
  router.use(async (req, res, next) => {
    try {
      const fresco = req.method !== "GET";
      const r = await conferir(Number(req.usuario?.sub), { fresco });
      if (!r.ok) return res.status(403).json({ erro: "Acesso restrito a quem aprova alterações dos portais." });
      req.aprovador = r;
      next();
    } catch (e) {
      console.error("[aprovacoes] conferência de acesso:", e.message);
      res.status(503).json({ erro: "Não foi possível conferir o acesso agora. Tente de novo." });
    }
  });

  router.get("/acesso", (req, res) => {
    res.json({ configurado, repos: config.repos, label: config.label, previaUrl: config.previaUrl || null, aprovador: { login: req.aprovador.login, nome: req.aprovador.nome } });
  });

  // sem token/repos a aba mostra o aviso de configuração; as rotas abaixo respondem 503 explicando
  router.use((req, res, next) => {
    if (configurado) return next();
    res.status(503).json({ erro: "Aprovações ainda não configuradas: falta GITHUB_APROVACOES_TOKEN no servidor.", configuracao: true });
  });

  // ── helpers ──
  const temLabel = (pr) => (pr.labels || []).some((l) => String(l.name || "").toLowerCase() === config.label.toLowerCase());

  function repoDaUrl(req) {
    const repo = `${req.params.dono}/${req.params.repo}`;
    const numero = Number(req.params.numero);
    if (!reposPermitidos.has(repo.toLowerCase())) return { erro: "Repositório fora da lista de aprovações." };
    if (!Number.isInteger(numero) || numero <= 0) return { erro: "Número do pedido inválido." };
    // usa a grafia da configuração (o GitHub não diferencia, mas a auditoria fica uniforme)
    return { repo: config.repos.find((r) => r.toLowerCase() === repo.toLowerCase()), numero };
  }

  /**
   * Token fine-grained NÃO lê /check-runs (o GitHub responde 403 "Resource not accessible by personal
   * access token"). Nesse caso monta a mesma lista pelos jobs do GitHub Actions (permissão Actions: leitura),
   * no formato de check_runs que o resumirChecks espera. Todo job vem do app github-actions.
   */
  async function checkRunsPeloActions(repo, sha) {
    const lista = await gh.get(`/repos/${repo}/actions/runs?head_sha=${encodeURIComponent(sha)}&per_page=50`);
    const check_runs = [];
    for (const run of (lista && lista.workflow_runs) || []) {
      if (run.head_sha !== sha) continue;
      const jobs = await gh.get(`/repos/${repo}/actions/runs/${run.id}/jobs?per_page=100`);
      for (const j of (jobs && jobs.jobs) || []) {
        check_runs.push({ name: j.name, status: j.status, conclusion: j.conclusion, html_url: j.html_url, app: { slug: "github-actions" } });
      }
    }
    return { check_runs };
  }

  async function checksDe(repo, sha) {
    const [runs, status] = await Promise.all([
      gh.get(`/repos/${repo}/commits/${sha}/check-runs?per_page=100`).catch((e) => {
        if (e.status === 404) return null;
        if (e.status === 403) return checkRunsPeloActions(repo, sha);
        throw e;
      }),
      gh.get(`/repos/${repo}/commits/${sha}/status`).catch((e) => { if (e.status === 404) return null; throw e; }),
    ]);
    return resumirChecks(runs, status, config.checksObrigatorios || []);
  }

  /**
   * Parecer do revisor de segurança (job "revisão de segurança" do CI comenta no PR com a marca abaixo).
   * Só aceita comentário de bot (github-actions) — ninguém consegue forjar o parecer comentando à mão.
   */
  const MARCA_REVISAO = "<!-- revisao-seguranca -->";
  async function revisaoDe(repo, numero) {
    try {
      const lista = (await gh.get(`/repos/${repo}/issues/${numero}/comments?per_page=100`)) || [];
      const c = lista.filter((x) => x && x.user && x.user.type === "Bot" && String(x.body || "").startsWith(MARCA_REVISAO)).pop();
      if (!c) return null;
      return { texto: String(c.body).slice(MARCA_REVISAO.length).trim().slice(0, 20000), atualizadoEm: c.updated_at || c.created_at };
    } catch (e) {
      console.error("[aprovacoes] parecer do revisor:", e.message);
      return { erro: true };
    }
  }

  /** E-mail do autor de cada commit do PR (o MCP faz os commits como <login>@pedidos.invalid). */
  async function emailsAutoresDe(repo, numero) {
    const commits = (await gh.get(`/repos/${repo}/pulls/${numero}/commits?per_page=100`)) || [];
    return commits.map((c) => (c && c.commit && c.commit.author && c.commit.author.email) || "");
  }

  function resumoPedido(repo, pr) {
    const { pedido, descricao } = lerPedido(pr.body);
    const situacao = pr.state === "open" ? "ABERTO" : pr.merged_at ? "APROVADO" : "RECUSADO";
    return {
      repo,
      numero: pr.number,
      titulo: String(pr.title || "").slice(0, 300),
      url: pr.html_url,
      sha: pr.head && pr.head.sha,
      branch: (pr.head && pr.head.ref) || "",
      // a branch tem que estar no próprio repositório (PR de fork não passa pela guarda do mesmo jeito)
      mesmoRepo: !!(pr.head && pr.head.repo && String(pr.head.repo.full_name || "").toLowerCase() === repo.toLowerCase()),
      base: pr.base && pr.base.ref,
      rascunho: !!pr.draft,
      autorGithub: pr.user && pr.user.login,
      criadoEm: pr.created_at,
      atualizadoEm: pr.updated_at,
      fechadoEm: pr.merged_at || pr.closed_at || null,
      situacao,
      identificado: !!pedido,
      solicitante: pedido ? pedido.solicitante : null,
      nome: pedido ? pedido.nome : null,
      motivo: pedido ? pedido.motivo : null,
      sistema: (pedido && pedido.sistema) || repo.split("/")[1].replace(/^portal-/, "").toUpperCase(),
      descricao,
    };
  }

  /**
   * Motivos que impedem a aprovação agora (lista vazia = pode aprovar).
   * `ctx` = { analise, arquivosCompletos, emailsAutores } — tudo lido do GitHub nesta mesma chamada.
   */
  function bloqueiosDe(p, checks, pr, aprovadorLogin, ctx) {
    const b = [];
    if (p.situacao !== "ABERTO") b.push("Este pedido já foi decidido.");
    if (p.rascunho) b.push("O pedido ainda está como rascunho no GitHub.");
    if (!p.branch.startsWith(PREFIXO_BRANCH) || !p.mesmoRepo) {
      b.push(`O pedido não veio de uma branch ${PREFIXO_BRANCH}* do próprio repositório — a guarda de arquivos não age nele. Só pedidos abertos pelo MCP podem ser aprovados por aqui.`);
    }
    if (!p.identificado) b.push("O pedido não diz quem pediu (falta o bloco do pedido) — não dá para garantir que não é autoaprovação.");
    else {
      const problemas = conferirIdentificacao({ solicitante: p.solicitante, branch: p.branch, emailsAutores: ctx.emailsAutores });
      if (problemas.length) b.push(`Identificação do pedido inconsistente (${problemas.join("; ")}). Não dá para garantir quem pediu.`);
      else if (p.solicitante === aprovadorLogin) b.push("Você é quem pediu esta alteração — outra pessoa precisa aprovar.");
    }
    if (ctx.analise.alerta.length) {
      b.push("O pedido mexe em arquivo fora das telas (src/pages e src/components) — esse tipo de mudança não pode ser aprovado por aqui.");
    }
    if (!ctx.arquivosCompletos) b.push("O pedido tem arquivos demais para revisar por aqui.");
    if (checks.geral === "vermelho") b.push("A verificação automática (build/guarda) falhou.");
    else if (checks.geral === "pendente") b.push("A verificação automática ainda está rodando.");
    else if (checks.geral === "sem") b.push("Nenhuma verificação automática rodou neste pedido.");
    else if (checks.geral !== "verde") b.push("Não foi possível ler a verificação automática.");
    if (checks.geral !== "vermelho" && checks.geral !== "pendente" && (checks.faltando || []).length) {
      b.push(`A verificação obrigatória (${checks.faltando.map((n) => `"${n}"`).join(", ")}) não rodou ou não passou neste pedido.`);
    }
    if (pr && pr.mergeable === false) b.push("O pedido tem conflito com a versão atual e precisa ser refeito.");
    return b;
  }

  /** Lê do GitHub tudo o que as travas precisam (arquivos, autores dos commits, checks). */
  async function contextoDe(alvo, pr, p, mapaRotas) {
    const [arquivos, emailsAutores, checks] = await Promise.all([
      arquivosDe(alvo.repo, alvo.numero),
      emailsAutoresDe(alvo.repo, alvo.numero),
      p.situacao === "ABERTO" ? checksDe(alvo.repo, p.sha) : Promise.resolve({ geral: "sem", itens: [], faltando: [] }),
    ]);
    const analise = analisarArquivos(arquivos, mapaRotas || {});
    const arquivosCompletos = arquivos.length >= Number(pr.changed_files || 0) && arquivos.length < MAX_PAGINAS_ARQUIVOS * 100;
    return { arquivos, emailsAutores, checks, analise, arquivosCompletos };
  }

  async function rotasDoRepo(repo, sha) {
    const chave = `${repo}@${sha}`;
    const hit = cacheRotas.get(chave);
    if (hit && Date.now() - hit.at < CACHE_ROTAS_MS) return hit;
    let mapa = {};
    let achou = false;
    try {
      const c = await gh.get(`/repos/${repo}/contents/src/App.tsx?ref=${encodeURIComponent(sha)}`);
      if (c && c.content) {
        mapa = extrairRotas(Buffer.from(String(c.content), c.encoding === "base64" ? "base64" : "utf8").toString("utf8"));
        achou = true;
      }
    } catch (e) {
      if (e.status !== 404) throw e;
    }
    const r = { at: Date.now(), mapa, achou };
    cacheRotas.set(chave, r);
    if (cacheRotas.size > 100) cacheRotas.delete(cacheRotas.keys().next().value);
    return r;
  }

  async function arquivosDe(repo, numero) {
    const todos = [];
    for (let pagina = 1; pagina <= MAX_PAGINAS_ARQUIVOS; pagina++) {
      const lote = await gh.get(`/repos/${repo}/pulls/${numero}/files?per_page=100&page=${pagina}`);
      todos.push(...(lote || []));
      if (!lote || lote.length < 100) break;
    }
    return todos.map((f) => {
      const patch = typeof f.patch === "string" ? f.patch : null;
      return {
        arquivo: f.filename,
        anterior: f.previous_filename || null,
        status: f.status,
        adicoes: f.additions || 0,
        remocoes: f.deletions || 0,
        patch: patch && patch.length > MAX_PATCH ? patch.slice(0, MAX_PATCH) : patch,
        cortado: !!(patch && patch.length > MAX_PATCH),
        semDiff: !patch, // binário ou grande demais para o GitHub mostrar
      };
    });
  }

  function falha(res, e, onde) {
    if (e instanceof ErroGithub) {
      const st = e.status === 404 ? 404 : e.status === 409 || e.status === 405 ? 409 : 502;
      return res.status(st).json({ erro: e.message });
    }
    console.error(`[aprovacoes] ${onde}:`, e.message);
    res.status(500).json({ erro: "Falha inesperada ao falar com o GitHub." });
  }

  // ── lista ──
  router.get("/pedidos", async (req, res) => {
    const historico = req.query.situacao === "historico";
    try {
      const porRepo = await Promise.all(config.repos.map(async (repo) => {
        const q = historico ? "state=closed&sort=updated&direction=desc&per_page=50" : "state=open&sort=created&direction=desc&per_page=100";
        const prs = (await gh.get(`/repos/${repo}/pulls?${q}`)) || [];
        return prs.filter(temLabel).map((pr) => ({ repo, pr }));
      }));
      const itens = porRepo.flat();
      let mapaDecisoes = new Map();
      if (historico) {
        try {
          for (const d of await decisoes()) {
            const k = `${String(d.repo).toLowerCase()}#${d.numero}`;
            if (!mapaDecisoes.has(k)) mapaDecisoes.set(k, d); // vem do mais novo para o mais velho
          }
        } catch (e) { console.error("[aprovacoes] decisões da auditoria:", e.message); mapaDecisoes = new Map(); }
      }
      const pedidos = await Promise.all(itens.map(async ({ repo, pr }) => {
        const p = resumoPedido(repo, pr);
        delete p.descricao; // a lista não precisa do corpo inteiro
        if (!historico) {
          try { p.checks = await checksDe(repo, p.sha); } catch { p.checks = { geral: "erro", itens: [] }; }
        } else {
          const d = mapaDecisoes.get(`${repo.toLowerCase()}#${p.numero}`);
          p.decisao = d
            ? { por: d.ator, nome: d.nome || d.ator, quando: d.quando, motivo: d.motivo || null, peloPainel: true }
            : { por: (pr.merged_by && pr.merged_by.login) || null, nome: null, quando: p.fechadoEm, motivo: null, peloPainel: false };
        }
        return p;
      }));
      pedidos.sort((a, b) => String(b[historico ? "fechadoEm" : "criadoEm"]).localeCompare(String(a[historico ? "fechadoEm" : "criadoEm"])));
      res.json({ pedidos });
    } catch (e) { falha(res, e, "lista"); }
  });

  // ── detalhe ──
  router.get("/pedidos/:dono/:repo/:numero", async (req, res) => {
    const alvo = repoDaUrl(req);
    if (alvo.erro) return res.status(400).json({ erro: alvo.erro });
    try {
      const pr = await gh.get(`/repos/${alvo.repo}/pulls/${alvo.numero}`);
      if (!temLabel(pr)) return res.status(404).json({ erro: "Este PR não é um pedido de alteração." });
      const p = resumoPedido(alvo.repo, pr);
      const rotas = await rotasDoRepo(alvo.repo, p.sha);
      const [ctx, revisao] = await Promise.all([contextoDe(alvo, pr, p, rotas.mapa), revisaoDe(alvo.repo, alvo.numero)]);
      const { arquivos, checks, analise } = ctx;
      const bloqueios = bloqueiosDe(p, checks, pr, req.aprovador.login, ctx);
      res.json({
        pedido: { ...p, checks, conflito: pr.mergeable === false },
        arquivos,
        analise: { ...analise, rotasLidas: rotas.achou },
        bloqueios,
        revisao,
        podeAprovar: bloqueios.length === 0,
        totais: { arquivos: arquivos.length, adicoes: pr.additions || 0, remocoes: pr.deletions || 0 },
      });
    } catch (e) { falha(res, e, "detalhe"); }
  });

  // ── decidir ──
  async function decidir(req, res, executar) {
    const alvo = repoDaUrl(req);
    if (alvo.erro) return res.status(400).json({ erro: alvo.erro });
    const chave = `${alvo.repo.toLowerCase()}#${alvo.numero}`;
    if (emAndamento.has(chave)) return res.status(409).json({ erro: "Este pedido já está sendo decidido. Aguarde." });
    emAndamento.add(chave);
    try {
      const pr = await gh.get(`/repos/${alvo.repo}/pulls/${alvo.numero}`);
      if (!temLabel(pr)) return res.status(404).json({ erro: "Este PR não é um pedido de alteração." });
      const p = resumoPedido(alvo.repo, pr);
      if (p.situacao !== "ABERTO") return res.status(409).json({ erro: "Este pedido já foi decidido. Atualize a lista." });
      await executar(alvo, pr, p);
    } catch (e) {
      falha(res, e, "decisão");
    } finally {
      emAndamento.delete(chave);
    }
  }

  router.post("/pedidos/:dono/:repo/:numero/aprovar", (req, res) => decidir(req, res, async (alvo, pr, p) => {
    const ap = req.aprovador;
    const shaRevisado = String((req.body && req.body.sha) || "");
    if (!shaRevisado || shaRevisado !== p.sha) {
      return res.status(409).json({ erro: "O pedido recebeu mudanças depois que você abriu. Atualize e revise de novo antes de aprovar." });
    }
    const ctx = await contextoDe(alvo, pr, p, {});
    const bloqueios = bloqueiosDe(p, ctx.checks, pr, ap.login, ctx);
    if (bloqueios.length) return res.status(409).json({ erro: bloqueios[0], bloqueios });

    const quando = dataBrasilia();
    await gh.put(`/repos/${alvo.repo}/pulls/${alvo.numero}/merge`, {
      merge_method: "squash",
      sha: p.sha, // o GitHub recusa (409) se entrou commit novo depois da revisão
      commit_title: `${p.titulo} (#${alvo.numero})`.slice(0, 250),
      commit_message: `Aprovado por ${ap.nome} (${ap.login}) em ${quando} pelo Painel ADM.\nSolicitante: ${p.nome || p.solicitante} (${p.solicitante}).`,
    });
    const avisos = [];
    try {
      await gh.post(`/repos/${alvo.repo}/issues/${alvo.numero}/comments`, {
        body: `**Aprovado** por ${ap.nome} em ${quando} (horário de Brasília), pelo Painel ADM.`,
      });
    } catch (e) { avisos.push("A alteração entrou, mas o comentário no GitHub falhou."); console.error("[aprovacoes] comentário de aprovação:", e.message); }
    try {
      await registrar({ acao: ACAO_APROVADA, ator: ap.login, solicitante: p.solicitante, detalhe: {
        repo: alvo.repo, numero: alvo.numero, titulo: p.titulo, sistema: p.sistema, solicitante: p.solicitante, nomeSolicitante: p.nome,
        aprovador: ap.login, nomeAprovador: ap.nome, sha: p.sha, url: p.url,
      } });
    } catch (e) { avisos.push("A alteração entrou, mas a auditoria não gravou — avise a TI."); console.error("[aprovacoes] auditoria de aprovação:", e.message); }
    res.json({ ok: true, situacao: "APROVADO", avisos });
  }));

  router.post("/pedidos/:dono/:repo/:numero/recusar", (req, res) => decidir(req, res, async (alvo, pr, p) => {
    const ap = req.aprovador;
    const motivo = String((req.body && req.body.motivo) || "").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, "").trim();
    if (motivo.length < 5) return res.status(400).json({ erro: "Escreva o motivo da recusa (pelo menos 5 letras)." });
    if (motivo.length > 2000) return res.status(400).json({ erro: "O motivo passou de 2.000 caracteres." });
    const quando = dataBrasilia();
    // comentário primeiro: quem pediu precisa saber o porquê; se ele falhar, o PR continua aberto
    await gh.post(`/repos/${alvo.repo}/issues/${alvo.numero}/comments`, {
      body: `**Recusado** por ${ap.nome} em ${quando} (horário de Brasília), pelo Painel ADM.\n\n**Motivo:** ${motivo}`,
    });
    await gh.patch(`/repos/${alvo.repo}/pulls/${alvo.numero}`, { state: "closed" });
    const avisos = [];
    try {
      await registrar({ acao: ACAO_RECUSADA, ator: ap.login, solicitante: p.solicitante, detalhe: {
        repo: alvo.repo, numero: alvo.numero, titulo: p.titulo, sistema: p.sistema, solicitante: p.solicitante, nomeSolicitante: p.nome,
        aprovador: ap.login, nomeAprovador: ap.nome, motivo, url: p.url,
      } });
    } catch (e) { avisos.push("O pedido foi recusado, mas a auditoria não gravou — avise a TI."); console.error("[aprovacoes] auditoria de recusa:", e.message); }
    res.json({ ok: true, situacao: "RECUSADO", avisos });
  }));

  return router;
}

// ── ligação com o banco (produção) ──────────────────────────────────────────
function rotasAprovacoesPadrao() {
  const { getPool, sql, IAM_SCHEMA } = require("../lib/db.cjs");
  const { auditar } = require("../lib/audit.cjs");
  const { requireAuth, ADMIN_LOGINS, buscarAcessoConsole } = require("./middleware.cjs");
  const { criarConferenciaAprovador } = require("../lib/aprovacoes-acesso.cjs");

  const conferir = criarConferenciaAprovador(buscarAcessoConsole, ADMIN_LOGINS);

  async function registrar({ acao, ator, solicitante, detalhe }) {
    const pool = await getPool();
    // "sobre quem" na auditoria = quem pediu (se o login existir na IAM)
    const r = await pool.request().input("login", sql.VarChar(60), String(solicitante || "").toLowerCase())
      .query(`SELECT TOP 1 ID FROM ${IAM_SCHEMA}.IAM_USUARIOS WHERE LOWER(LOGIN) = @login`);
    await auditar(pool, { usuarioId: r.recordset[0]?.ID ?? null, acao, detalhe, ator });
  }

  async function decisoes() {
    const pool = await getPool();
    const r = await pool.request().input("a1", sql.VarChar(60), ACAO_APROVADA).input("a2", sql.VarChar(60), ACAO_RECUSADA)
      .query(`SELECT TOP 500 ACAO, DETALHE, ATOR, CRIADO_EM FROM ${IAM_SCHEMA}.IAM_AUDITORIA
               WHERE ACAO IN (@a1, @a2) ORDER BY ID DESC`);
    const out = [];
    for (const x of r.recordset) {
      let d = null;
      try { d = JSON.parse(x.DETALHE || "null"); } catch { /* linha antiga/corrompida: ignora */ }
      if (!d || !d.repo || !d.numero) continue;
      out.push({ repo: d.repo, numero: Number(d.numero), ator: x.ATOR, nome: d.nomeAprovador || x.ATOR, quando: x.CRIADO_EM, motivo: d.motivo || null });
    }
    return out;
  }

  return criarRotasAprovacoes({ requireAuth, conferir, registrar, decisoes });
}

module.exports = { criarRotasAprovacoes, rotasAprovacoesPadrao, ACAO_APROVADA, ACAO_RECUSADA };
