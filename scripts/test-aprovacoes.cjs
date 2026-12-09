// Teste da aba Aprovações com o GitHub FALSO (servidor local) e sem banco.
// Roda: node scripts/test-aprovacoes.cjs   (portas 3941 e 3942; nada sai da máquina)
//
// Cobre: listar (abertos/histórico), detalhe (telas/rotas, alerta fora de pages/components),
// aprovar (merge squash + comentário + auditoria), recusar (motivo obrigatório), bloqueio de
// autoaprovação, de checks vermelhos e de sha desatualizado, repo fora da lista, quem não é
// aprovador, e a aba sem token configurado.
// Travas do conselheiro (09/12): check obrigatório "guarda + build" do GitHub Actions (outro check
// verde não basta), branch pedido/* do próprio repo, arquivo fora das telas BLOQUEIA, solicitante
// conferido contra a branch e o autor dos commits, ninguém concede a si mesmo o poder de aprovar.

const http = require("node:http");
const assert = require("node:assert/strict");
const express = require("express");
const { assinar } = require("../src/lib/jwt.cjs");
const { requireAuth } = require("../src/auth/middleware.cjs");
const { criarRotasAprovacoes } = require("../src/auth/aprovacoes-routes.cjs");
const { lerPedido, extrairRotas, analisarArquivos, resumirChecks, conferirIdentificacao, loginNaBranch, lerConfig } = require("../src/lib/aprovacoes.cjs");
const { podeAprovar, avaliarMudancaAprovador } = require("../src/lib/aprovacoes-acesso.cjs");

const PORTA_GH = 3941;
const PORTA_APP = 3942;
const TOKEN_GH = "token-de-teste-nao-real-123";
const REPO = "EEdu13/portal-controladoria";

// ── unitários ────────────────────────────────────────────────────────────────
function unitarios() {
  const p = lerPedido('Texto livre\n<!-- pedido {"solicitante":"Mayara.Silva","nome":"MAYARA TALITA","motivo":"coluna nova","sistema":"controladoria"} -->');
  assert.equal(p.pedido.solicitante, "mayara.silva");
  assert.equal(p.pedido.sistema, "CONTROLADORIA");
  assert.equal(p.descricao, "Texto livre");
  assert.equal(lerPedido("sem bloco").pedido, null);
  assert.equal(lerPedido("<!-- pedido {quebrado -->").pedido, null);
  assert.equal(lerPedido('<!-- pedido {"nome":"x"} -->').pedido, null, "sem solicitante não identifica");

  const app = `import Fornecedores from "./pages/Fornecedores";
const Agenda = lazy(() => import("./pages/Agenda"));
<Routes><Route path="/fornecedores" element={<Fornecedores />} />
<Route element={<Agenda />} path="/agenda" /><Route path="*" element={<Navigate to="/" />} /></Routes>
<Routes><Route path="/fornecedores" element={<Fornecedores />} /></Routes>`;
  const mapa = extrairRotas(app);
  assert.deepEqual(mapa["pages/Fornecedores"], ["/fornecedores"]);
  assert.deepEqual(mapa["pages/Agenda"], ["/agenda"]);

  const an = analisarArquivos([
    { arquivo: "src/pages/Fornecedores.tsx", status: "modified" },
    { arquivo: "src/pages/NovaTela.tsx", status: "added" },
    { arquivo: "src/components/Tabela.tsx", status: "modified" },
    { arquivo: "server/index.js", status: "modified" },
  ], mapa);
  assert.deepEqual(an.telas[0].rotas, ["/fornecedores"]);
  assert.equal(an.telas[1].deduzida, true);
  assert.deepEqual(an.telas[1].rotas, ["/nova-tela"]);
  assert.equal(an.componentes.length, 1);
  assert.deepEqual(an.alerta.map((a) => a.arquivo), ["server/index.js"]);

  assert.equal(resumirChecks({ check_runs: [{ name: "build", status: "completed", conclusion: "success" }] }, { statuses: [] }).geral, "verde");
  assert.equal(resumirChecks({ check_runs: [{ name: "build", status: "completed", conclusion: "failure" }] }, null).geral, "vermelho");
  assert.equal(resumirChecks({ check_runs: [{ name: "build", status: "in_progress" }] }, null).geral, "pendente");
  assert.equal(resumirChecks({ check_runs: [] }, { statuses: [] }).geral, "sem");
  // check obrigatório: só vale o do GitHub Actions com conclusão success
  const GA = { slug: "github-actions" };
  const obrig = ["guarda + build"];
  assert.deepEqual(resumirChecks({ check_runs: [{ name: "guarda + build", app: GA, status: "completed", conclusion: "success" }] }, null, obrig).faltando, []);
  assert.deepEqual(resumirChecks({ check_runs: [] }, { statuses: [{ context: "guarda + build", state: "success" }] }, obrig).faltando, obrig, "status externo com o mesmo nome não conta");
  assert.deepEqual(resumirChecks({ check_runs: [{ name: "guarda + build", app: { slug: "outro-app" }, status: "completed", conclusion: "success" }] }, null, obrig).faltando, obrig, "check de outro app não conta");
  assert.deepEqual(resumirChecks({ check_runs: [{ name: "guarda + build", app: GA, status: "completed", conclusion: "skipped" }] }, null, obrig).faltando, obrig, "pulado não é aprovado");
  assert.deepEqual(lerConfig({}).checksObrigatorios, ["guarda + build"]);
  assert.deepEqual(lerConfig({ APROVACOES_CHECK_OBRIGATORIO: "a, b" }).checksObrigatorios, ["a", "b"]);

  // identificação: bloco × branch × autor dos commits
  assert.equal(loginNaBranch("Eduardo.Ferreira"), "eduardo.ferreira");
  const ok1 = { solicitante: "mayara.silva", branch: "pedido/mayara.silva-coluna-abc123", emailsAutores: ["mayara.silva@pedidos.invalid"] };
  assert.deepEqual(conferirIdentificacao(ok1), []);
  assert.equal(conferirIdentificacao({ ...ok1, branch: "pedido/reginaldo.silva-x-1" }).length, 1);
  assert.equal(conferirIdentificacao({ ...ok1, emailsAutores: ["mayara.silva@pedidos.invalid", "outro@x.com"] }).length, 1);
  assert.equal(conferirIdentificacao({ ...ok1, emailsAutores: [] }).length, 1);
  // "ana" não se passa por "ana-maria" nem o contrário (a branch casa por prefixo, o e-mail não)
  assert.equal(conferirIdentificacao({ solicitante: "ana", branch: "pedido/ana-maria-x-1", emailsAutores: ["ana-maria@pedidos.invalid"] }).length, 1);

  const adm = new Set(["eduardo.ferreira"]);
  assert.equal(podeAprovar({ login: "eduardo.ferreira", ativo: true, permissoes: [] }, adm), true);
  assert.equal(podeAprovar({ login: "x", ativo: true, permissoes: ["iam.aprovacoes.aprovar"] }, adm), true);
  assert.equal(podeAprovar({ login: "x", ativo: false, permissoes: ["iam.aprovacoes.aprovar"] }, adm), false);
  assert.equal(podeAprovar({ login: "x", ativo: true, permissoes: ["iam.usuarios.gerenciar"] }, adm), false);

  // concessão do poder de aprovar
  const COD = "iam.aprovacoes.aprovar";
  let v = avaliarMudancaAprovador({ alvoId: 373, atorId: 373, atorLogin: "reginaldo.silva", codigos: [COD], tipo: "CONCEDER" }, adm);
  assert.ok(v.bloqueio, "ninguém concede a si mesmo"); assert.equal(v.acaoAuditoria, "APROVADOR_CONCEDIDO");
  v = avaliarMudancaAprovador({ alvoId: "373", atorId: 373, atorLogin: "reginaldo.silva", codigos: ["x", COD], tipo: "CONCEDER" }, adm);
  assert.ok(v.bloqueio, "id como texto também é o próprio");
  v = avaliarMudancaAprovador({ alvoId: 373, atorId: 465, atorLogin: "eduardo.ferreira", codigos: [COD], tipo: "CONCEDER" }, adm);
  assert.equal(v.bloqueio, null); assert.equal(v.toca, true);
  v = avaliarMudancaAprovador({ alvoId: 465, atorId: 465, atorLogin: "eduardo.ferreira", codigos: [COD], tipo: "CONCEDER" }, adm);
  assert.equal(v.bloqueio, null, "ADMIN_LOGINS já aprova de qualquer jeito");
  v = avaliarMudancaAprovador({ alvoId: 373, atorId: 373, atorLogin: "reginaldo.silva", codigos: [COD], tipo: "NEGAR" }, adm);
  assert.equal(v.bloqueio, null); assert.equal(v.acaoAuditoria, "APROVADOR_RETIRADO");
  assert.equal(avaliarMudancaAprovador({ alvoId: 1, atorId: 1, atorLogin: "x", codigos: ["iam.usuarios.gerenciar"], tipo: "CONCEDER" }, adm).toca, false);
  console.log("  ok  unitários (pedido, rotas, análise, checks, permissão)");
}

// ── GitHub falso ─────────────────────────────────────────────────────────────
const APP_TSX = `import Fornecedores from "./pages/Fornecedores";
import Painel from "./pages/Painel";
const Agenda = lazy(() => import("./pages/Agenda"));
export default function App(){return(<Routes>
  <Route path="/" element={<Painel />} />
  <Route path="/fornecedores" element={<Fornecedores />} />
  <Route path="/agenda" element={<Agenda />} />
</Routes>)}`;

const bloco = (login, nome, motivo) => `Pedido via Claude.\n<!-- pedido {"solicitante":"${login}","nome":"${nome}","motivo":"${motivo}","sistema":"CONTROLADORIA"} -->`;
const LABEL = [{ name: "pedido-de-alteracao" }];
// branch e autor dos commits como o MCP grava: pedido/<login>-... e <login>@pedidos.invalid
const AUTORES = {};
function pr(n, { body, sha, labels = LABEL, state = "open", merged_at = null, titulo, login, ref, autor, repoHead = REPO }) {
  const quem = login || (lerPedido(body).pedido || {}).solicitante || "bot";
  AUTORES[n] = [autor || `${quem}@pedidos.invalid`];
  return {
    number: n, title: titulo || `Pedido ${n}`, body, state, merged_at, closed_at: state === "closed" ? "2026-12-08T12:00:00Z" : null,
    html_url: `https://github.com/${REPO}/pull/${n}`, head: { sha, ref: ref || `pedido/${quem}-pedido-${n}-abc123`, repo: { full_name: repoHead } },
    base: { ref: "main" }, draft: false, user: { login: "bot-mcp" },
    labels, created_at: `2026-12-0${n % 9 || 1}T10:00:00Z`, updated_at: "2026-12-09T10:00:00Z", mergeable: true, additions: 7, deletions: 2,
  };
}
const PRS = {
  11: pr(11, { body: bloco("mayara.silva", "MAYARA TALITA DA SILVA", "Adicionar coluna de vencimento"), sha: "sha11", titulo: "Coluna de vencimento em Fornecedores" }),
  12: pr(12, { body: bloco("joao.torres", "JOAO PAULO GOMES TORRES", "Filtro novo"), sha: "sha12" }),
  13: pr(13, { body: bloco("eduardo.ferreira", "EDUARDO FERREIRA DA SILVA", "Teste do próprio"), sha: "sha13" }),
  14: pr(14, { body: "PR comum, sem label", sha: "sha14", labels: [] }),
  15: pr(15, { body: "Sem bloco de pedido", sha: "sha15" }),
  9: pr(9, { body: bloco("mayara.silva", "MAYARA", "antigo"), sha: "sha9", state: "closed", merged_at: "2026-12-07T15:00:00Z" }),
  8: pr(8, { body: bloco("joao.torres", "JOAO", "antigo"), sha: "sha8", state: "closed" }),
  // travas novas (todas com checks verdes, aprovador 373 = reginaldo.silva)
  16: pr(16, { body: bloco("mayara.silva", "MAYARA", "só prévia do Railway verde"), sha: "sha16" }),
  17: pr(17, { body: bloco("mayara.silva", "MAYARA", "check com o nome certo, app errado"), sha: "sha17" }),
  18: pr(18, { body: bloco("mayara.silva", "MAYARA", "branch fora de pedido/"), sha: "sha18", ref: "feature/qualquer" }),
  19: pr(19, { body: bloco("joao.torres", "JOAO", "solicitante trocado no corpo"), sha: "sha19", ref: "pedido/reginaldo.silva-x-abc123", autor: "reginaldo.silva@pedidos.invalid" }),
  20: pr(20, { body: bloco("mayara.silva", "MAYARA", "commit de outra pessoa"), sha: "sha20", autor: "reginaldo.silva@pedidos.invalid" }),
  21: pr(21, { body: bloco("mayara.silva", "MAYARA", "mexe no servidor"), sha: "sha21" }),
  22: pr(22, { body: bloco("mayara.silva", "MAYARA", "vindo de fork"), sha: "sha22", repoHead: "outra-pessoa/portal-controladoria" }),
};
const ARQUIVOS = {
  11: [
    { filename: "src/pages/Fornecedores.tsx", status: "modified", additions: 5, deletions: 1, patch: "@@ -10,3 +10,7 @@ export default\n const a = 1;\n-const b = 2;\n+const b = 3;\n+const c = <b>4</b>;\n linha" },
    { filename: "src/components/Tabela.tsx", status: "modified", additions: 2, deletions: 1, patch: "@@ -1,2 +1,3 @@\n-x\n+y\n+z\n w" },
  ],
  12: [{ filename: "src/pages/Agenda.tsx", status: "modified", additions: 1, deletions: 0, patch: "@@ -1 +1,2 @@\n a\n+b" }],
  13: [
    { filename: "src/pages/Painel.tsx", status: "modified", additions: 1, deletions: 0, patch: "@@ -1 +1,2 @@\n a\n+b" },
    { filename: "server/index.js", status: "modified", additions: 1, deletions: 0, patch: "@@ -1 +1,2 @@\n a\n+b" },
  ],
  15: [{ filename: "src/pages/Fornecedores.tsx", status: "modified", additions: 1, deletions: 0, patch: "@@ -1 +1,2 @@\n a\n+b" }],
  21: [
    { filename: "src/pages/Fornecedores.tsx", status: "modified", additions: 1, deletions: 0, patch: "@@ -1 +1,2 @@\n a\n+b" },
    { filename: "server.mjs", status: "modified", additions: 1, deletions: 0, patch: "@@ -1 +1,2 @@\n a\n+b" },
  ],
};
for (const n of [16, 17, 18, 19, 20, 22]) ARQUIVOS[n] = ARQUIVOS[15];
const GA = { slug: "github-actions" };
const VERDE = [{ name: "guarda + build", app: GA, status: "completed", conclusion: "success" }];
const CHECKS = {
  sha11: VERDE,
  sha12: [{ name: "guarda + build", app: GA, status: "completed", conclusion: "failure" }],
  sha13: VERDE,
  sha15: VERDE,
  sha16: [], // só o status externo da prévia (ver STATUSES)
  sha17: [{ name: "guarda + build", app: { slug: "app-qualquer" }, status: "completed", conclusion: "success" }],
  sha18: VERDE, sha19: VERDE, sha20: VERDE, sha21: VERDE, sha22: VERDE,
};
const STATUSES = { sha16: [{ context: "railway/preview", state: "success" }] };
const chamadas = [];

function ghFalso() {
  return http.createServer((req, res) => {
    let corpo = "";
    req.on("data", (c) => { corpo += c; });
    req.on("end", () => {
      const json = (st, d) => { res.writeHead(st, { "Content-Type": "application/json" }); res.end(JSON.stringify(d)); };
      if (req.headers.authorization !== `Bearer ${TOKEN_GH}`) return json(401, { message: "Bad credentials" });
      const url = new URL(req.url, "http://x");
      const c = url.pathname;
      const b = corpo ? JSON.parse(corpo) : null;
      chamadas.push({ metodo: req.method, caminho: c, corpo: b });
      const base = `/repos/${REPO}`;
      let m;
      if (req.method === "GET" && c === `${base}/pulls`) {
        const st = url.searchParams.get("state");
        return json(200, Object.values(PRS).filter((p) => p.state === st));
      }
      if ((m = c.match(new RegExp(`^${base}/pulls/(\\d+)$`)))) {
        const p = PRS[m[1]]; if (!p) return json(404, {});
        if (req.method === "GET") return json(200, p);
        if (req.method === "PATCH") { p.state = b.state; p.closed_at = new Date().toISOString(); return json(200, p); }
      }
      if (req.method === "GET" && (m = c.match(new RegExp(`^${base}/pulls/(\\d+)/files$`)))) return json(200, ARQUIVOS[m[1]] || []);
      if (req.method === "GET" && (m = c.match(new RegExp(`^${base}/pulls/(\\d+)/commits$`)))) {
        return json(200, (AUTORES[m[1]] || []).map((email, i) => ({ sha: `c${i}`, commit: { author: { name: "x", email } } })));
      }
      if (req.method === "PUT" && (m = c.match(new RegExp(`^${base}/pulls/(\\d+)/merge$`)))) {
        const p = PRS[m[1]];
        if (b.sha !== p.head.sha) return json(409, { message: "Head branch was modified" });
        p.state = "closed"; p.merged_at = new Date().toISOString();
        return json(200, { merged: true });
      }
      if (req.method === "POST" && (m = c.match(new RegExp(`^${base}/issues/(\\d+)/comments$`)))) return json(201, { id: 1 });
      if (req.method === "GET" && (m = c.match(new RegExp(`^${base}/commits/(\\w+)/check-runs$`)))) return json(200, { check_runs: CHECKS[m[1]] || [] });
      if (req.method === "GET" && (m = c.match(new RegExp(`^${base}/commits/(\\w+)/status$`)))) return json(200, { statuses: STATUSES[m[1]] || [] });
      if (req.method === "GET" && c === `${base}/contents/src/App.tsx`) return json(200, { encoding: "base64", content: Buffer.from(APP_TSX).toString("base64") });
      json(404, { message: "Not Found" });
    });
  });
}

// ── app de teste (sem banco) ─────────────────────────────────────────────────
const USUARIOS = {
  465: { ok: true, login: "eduardo.ferreira", nome: "EDUARDO FERREIRA DA SILVA" },
  373: { ok: true, login: "reginaldo.silva", nome: "REGINALDO DA SILVA" },
  327: { ok: false, login: "mayara.silva", nome: "MAYARA TALITA DA SILVA" },
};
const auditoria = [];
function montarApp(config) {
  const app = express();
  app.use(express.json());
  app.use("/api/admin/aprovacoes", criarRotasAprovacoes({
    requireAuth,
    conferir: async (id) => USUARIOS[id] || { ok: false, login: "", nome: "" },
    registrar: async (ev) => { auditoria.push(ev); },
    decisoes: async () => auditoria.slice().reverse().map((ev) => ({ repo: ev.detalhe.repo, numero: ev.detalhe.numero, ator: ev.ator, nome: ev.detalhe.nomeAprovador, quando: "2026-12-09T13:00:00Z", motivo: ev.detalhe.motivo || null })),
    config,
  }));
  return app;
}

const tokenDe = (id) => assinar({ sub: id, login: USUARIOS[id].login, nome: USUARIOS[id].nome });
async function chamar(porta, metodo, caminho, id, corpo) {
  const r = await fetch(`http://127.0.0.1:${porta}/api/admin/aprovacoes${caminho}`, {
    method: metodo,
    headers: { "Content-Type": "application/json", ...(id ? { Authorization: "Bearer " + tokenDe(id) } : {}) },
    body: corpo ? JSON.stringify(corpo) : undefined,
  });
  const texto = await r.text();
  assert.ok(!texto.includes(TOKEN_GH), "o token do GitHub nunca pode aparecer na resposta");
  return { status: r.status, dados: JSON.parse(texto || "{}") };
}

async function main() {
  console.log("── test-aprovacoes ──");
  unitarios();

  const gh = ghFalso();
  await new Promise((r) => gh.listen(PORTA_GH, "127.0.0.1", r));
  const config = { token: TOKEN_GH, repos: [REPO], label: "pedido-de-alteracao", apiBase: `http://127.0.0.1:${PORTA_GH}`, checksObrigatorios: ["guarda + build"] };
  const srv = montarApp(config).listen(PORTA_APP, "127.0.0.1");
  await new Promise((r) => srv.once("listening", r));
  const A = (m, c, id, b) => chamar(PORTA_APP, m, c, id, b);
  const ok = (msg) => console.log("  ok  " + msg);

  try {
    let r = await A("GET", "/acesso", null);
    assert.equal(r.status, 401); ok("sem token de sessão → 401");
    r = await A("GET", "/acesso", 327);
    assert.equal(r.status, 403); ok("quem não é aprovador → 403");
    r = await A("GET", "/acesso", 465);
    assert.equal(r.status, 200); assert.equal(r.dados.configurado, true); ok("aprovador → /acesso configurado");

    r = await A("GET", "/pedidos?situacao=abertos", 465);
    assert.equal(r.status, 200);
    const nums = r.dados.pedidos.map((p) => p.numero).sort();
    assert.deepEqual(nums, [11, 12, 13, 15, 16, 17, 18, 19, 20, 21, 22], "PR sem a label fica de fora");
    const porNum = Object.fromEntries(r.dados.pedidos.map((p) => [p.numero, p]));
    assert.equal(porNum[11].checks.geral, "verde");
    assert.equal(porNum[12].checks.geral, "vermelho");
    assert.equal(porNum[11].solicitante, "mayara.silva");
    assert.equal(porNum[15].identificado, false);
    ok("listar abertos: só com label, solicitante e checks");

    r = await A("GET", `/pedidos/${REPO}/11`, 465);
    assert.equal(r.status, 200);
    assert.equal(r.dados.podeAprovar, true, JSON.stringify(r.dados.bloqueios));
    assert.equal(r.dados.pedido.checks.itens[0].obrigatorio, true);
    assert.deepEqual(r.dados.analise.telas[0].rotas, ["/fornecedores"]);
    assert.equal(r.dados.analise.telas[0].deduzida, false);
    assert.equal(r.dados.analise.componentes[0].componente, "Tabela");
    assert.equal(r.dados.analise.alerta.length, 0);
    assert.ok(r.dados.arquivos[0].patch.includes("+const b = 3;"));
    ok("detalhe: diff, tela Fornecedores → /fornecedores (lida do App.tsx), componente, sem alerta");

    r = await A("GET", `/pedidos/${REPO}/13`, 465);
    assert.equal(r.dados.podeAprovar, false);
    assert.ok(r.dados.bloqueios.some((b) => /Você é quem pediu/.test(b)));
    assert.deepEqual(r.dados.analise.alerta.map((a) => a.arquivo), ["server/index.js"]);
    ok("detalhe: alerta de arquivo fora de pages/components + bloqueio de autoaprovação");

    const antes = chamadas.filter((c) => c.metodo === "PUT").length;
    r = await A("POST", `/pedidos/${REPO}/12/aprovar`, 465, { sha: "sha12" });
    assert.equal(r.status, 409); assert.match(r.dados.erro, /falhou/);
    ok("aprovar com checks vermelhos → 409");
    r = await A("POST", `/pedidos/${REPO}/13/aprovar`, 465, { sha: "sha13" });
    assert.equal(r.status, 409); assert.match(r.dados.erro, /Você é quem pediu/);
    ok("autoaprovação → 409");
    r = await A("POST", `/pedidos/${REPO}/15/aprovar`, 465, { sha: "sha15" });
    assert.equal(r.status, 409); assert.match(r.dados.erro, /não diz quem pediu/);
    ok("pedido sem identificação → 409");
    r = await A("POST", `/pedidos/${REPO}/11/aprovar`, 465, { sha: "sha-velho" });
    assert.equal(r.status, 409); assert.match(r.dados.erro, /mudanças/);
    ok("sha diferente do revisado → 409");
    r = await A("POST", `/pedidos/${REPO}/11/aprovar`, 327, { sha: "sha11" });
    assert.equal(r.status, 403);
    ok("não aprovador tentando aprovar → 403");
    assert.equal(chamadas.filter((c) => c.metodo === "PUT").length, antes, "nenhum merge nos casos bloqueados");
    r = await A("POST", `/pedidos/other/repo/11/aprovar`, 465, { sha: "sha11" });
    assert.equal(r.status, 400); ok("repositório fora da lista → 400");

    // ── travas do conselheiro: cada uma bloqueia na tela E no aprovar (sem merge) ──
    const casos = [
      [16, /verificação obrigatória \("guarda \+ build"\)/, "só status externo verde (prévia do Railway), sem a guarda"],
      [17, /verificação obrigatória/, "check com o nome da guarda vindo de outro app"],
      [18, /branch pedido\/\*/, "branch fora de pedido/*"],
      [19, /Identificação do pedido inconsistente/, "solicitante do corpo não bate com a branch/autor (autoaprovação disfarçada)"],
      [20, /Identificação do pedido inconsistente/, "commit de outra pessoa no pedido"],
      [21, /fora das telas/, "arquivo fora de src/pages e src/components"],
      [22, /branch pedido\/\*/, "PR vindo de fork"],
    ];
    for (const [n, re, nome] of casos) {
      const d = await A("GET", `/pedidos/${REPO}/${n}`, 373);
      assert.equal(d.status, 200);
      assert.equal(d.dados.podeAprovar, false, `#${n} não pode ser aprovável`);
      assert.ok(d.dados.bloqueios.some((b) => re.test(b)), `#${n}: ${JSON.stringify(d.dados.bloqueios)}`);
      const a = await A("POST", `/pedidos/${REPO}/${n}/aprovar`, 373, { sha: `sha${n}` });
      assert.equal(a.status, 409, `#${n} aprovar deveria dar 409`);
      assert.ok(a.dados.bloqueios.some((b) => re.test(b)));
      ok(`bloqueia: ${nome}`);
    }
    r = await A("GET", `/pedidos/${REPO}/19`, 373);
    assert.ok(!r.dados.bloqueios.some((b) => /Você é quem pediu/.test(b)), "o bloqueio é pela inconsistência, não por confiar no corpo");
    assert.equal(chamadas.filter((c) => c.metodo === "PUT").length, antes, "nenhum merge nos casos bloqueados");

    r = await A("POST", `/pedidos/${REPO}/11/aprovar`, 465, { sha: "sha11" });
    assert.equal(r.status, 200); assert.equal(r.dados.situacao, "APROVADO"); assert.deepEqual(r.dados.avisos, []);
    const merge = chamadas.find((c) => c.metodo === "PUT" && c.caminho.endsWith("/pulls/11/merge"));
    assert.equal(merge.corpo.merge_method, "squash"); assert.equal(merge.corpo.sha, "sha11");
    const com = chamadas.filter((c) => c.metodo === "POST" && c.caminho.endsWith("/issues/11/comments")).pop();
    assert.match(com.corpo.body, /^\*\*Aprovado\*\* por EDUARDO FERREIRA DA SILVA em \d{2}\/\d{2}\/\d{4} \d{2}:\d{2}/);
    assert.equal(auditoria.at(-1).acao, "APROVACAO_APROVADA");
    assert.equal(auditoria.at(-1).ator, "eduardo.ferreira");
    assert.equal(auditoria.at(-1).solicitante, "mayara.silva");
    ok("aprovar: merge squash com sha + comentário 'Aprovado por' + auditoria APROVACAO_APROVADA");
    r = await A("POST", `/pedidos/${REPO}/11/aprovar`, 465, { sha: "sha11" });
    assert.equal(r.status, 409); ok("aprovar de novo o mesmo → 409 (já decidido)");

    r = await A("POST", `/pedidos/${REPO}/12/recusar`, 373, { motivo: "  " });
    assert.equal(r.status, 400); ok("recusar sem motivo → 400");
    r = await A("POST", `/pedidos/${REPO}/12/recusar`, 373, { motivo: "Build quebrado, refazer o filtro." });
    assert.equal(r.status, 200); assert.equal(r.dados.situacao, "RECUSADO");
    const com12 = chamadas.filter((c) => c.metodo === "POST" && c.caminho.endsWith("/issues/12/comments")).pop();
    assert.match(com12.corpo.body, /\*\*Recusado\*\* por REGINALDO DA SILVA/);
    assert.match(com12.corpo.body, /Build quebrado, refazer o filtro\./);
    const fechou = chamadas.find((c) => c.metodo === "PATCH" && c.caminho.endsWith("/pulls/12"));
    assert.equal(fechou.corpo.state, "closed");
    assert.equal(auditoria.at(-1).acao, "APROVACAO_RECUSADA");
    assert.equal(auditoria.at(-1).detalhe.motivo, "Build quebrado, refazer o filtro.");
    ok("recusar: comentário com motivo + PR fechado + auditoria APROVACAO_RECUSADA");

    r = await A("GET", "/pedidos?situacao=historico", 465);
    const hist = Object.fromEntries(r.dados.pedidos.map((p) => [p.numero, p]));
    assert.equal(hist[11].situacao, "APROVADO"); assert.equal(hist[11].decisao.por, "eduardo.ferreira"); assert.equal(hist[11].decisao.peloPainel, true);
    assert.equal(hist[12].situacao, "RECUSADO"); assert.equal(hist[12].decisao.motivo, "Build quebrado, refazer o filtro.");
    assert.equal(hist[9].situacao, "APROVADO"); assert.equal(hist[9].decisao.peloPainel, false);
    assert.equal(hist[8].situacao, "RECUSADO");
    ok("histórico: aprovados/recusados com quem decidiu (auditoria) e os decididos direto no GitHub");

    // ── sem token configurado ──
    const srv2 = montarApp({ token: "", repos: [REPO], label: "pedido-de-alteracao", apiBase: config.apiBase }).listen(PORTA_APP + 1, "127.0.0.1");
    await new Promise((res2) => srv2.once("listening", res2));
    try {
      let r2 = await chamar(PORTA_APP + 1, "GET", "/acesso", 465);
      assert.equal(r2.status, 200); assert.equal(r2.dados.configurado, false);
      r2 = await chamar(PORTA_APP + 1, "GET", "/pedidos?situacao=abertos", 465);
      assert.equal(r2.status, 503); assert.equal(r2.dados.configuracao, true);
      ok("sem GITHUB_APROVACOES_TOKEN: /acesso diz configurado:false e as rotas respondem 503 explicando");
    } finally { srv2.close(); }

    console.log("\nTODOS OS TESTES PASSARAM");
  } finally {
    srv.close();
    gh.close();
  }
}

if (require.main === module) main().catch((e) => { console.error("\nFALHOU:", e.message); process.exit(1); });

// usado pela prévia visual local (GitHub falso + app sem banco)
module.exports = { ghFalso, montarApp, TOKEN_GH, REPO };
