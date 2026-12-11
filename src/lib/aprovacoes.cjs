// ════════════════════════════════════════════════════════════════════════════
// Aprovações de alteração de TELA dos portais (aba Aprovações do Painel ADM).
// ════════════════════════════════════════════════════════════════════════════
// Fluxo: uma pessoa autorizada pede a mudança pelo Claude dela; o MCP abre um Pull Request
// no GitHub com a label "pedido-de-alteracao" e, no corpo, um bloco
//   <!-- pedido {"solicitante":"login","nome":"...","motivo":"...","sistema":"CONTROLADORIA"} -->
// Aqui ficam as peças SEM estado de servidor: o cliente da API do GitHub, a leitura do
// bloco do pedido, o resumo dos checks (GitHub Actions) e a dedução de telas/rotas afetadas.
// As rotas HTTP (e quem pode aprovar) ficam em auth/aprovacoes-routes.cjs.
//
// O token do GitHub (GITHUB_APROVACOES_TOKEN) só existe no servidor: nunca vai ao navegador,
// nunca entra em mensagem de erro nem em log.
// ════════════════════════════════════════════════════════════════════════════

const LABEL_PADRAO = "pedido-de-alteracao";
const REPOS_PADRAO = "EEdu13/portal-controladoria";
// Nome do job do workflow .github/workflows/pedidos.yml do portal. Sem ele verde (e vindo do
// GitHub Actions), o pedido não pode ser aprovado, por mais que outros checks estejam verdes.
const CHECK_OBRIGATORIO_PADRAO = "guarda + build";
const APP_CHECK_OBRIGATORIO = "github-actions";
const PREFIXO_BRANCH = "pedido/";
const DOMINIO_EMAIL_PEDIDO = "pedidos.invalid";
const reRepo = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;

function urlPrevia(v) {
  const u = String(v || "").trim().replace(/\/+$/, "");
  return /^https?:\/\/[a-z0-9.:-]+$/i.test(u) ? u : null;
}

/** Lê a configuração do ambiente. Repos fora do formato dono/repo são ignorados. */
function lerConfig(env = process.env) {
  const repos = String(env.APROVACOES_REPOS || REPOS_PADRAO)
    .split(",")
    .map((s) => s.trim())
    .filter((s) => reRepo.test(s));
  const obrigatorios = String(env.APROVACOES_CHECK_OBRIGATORIO || CHECK_OBRIGATORIO_PADRAO)
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return {
    token: String(env.GITHUB_APROVACOES_TOKEN || "").trim(),
    checksObrigatorios: obrigatorios.length ? [...new Set(obrigatorios)] : [CHECK_OBRIGATORIO_PADRAO],
    repos: [...new Set(repos)],
    label: String(env.APROVACOES_LABEL || LABEL_PADRAO).trim() || LABEL_PADRAO,
    apiBase: String(env.GITHUB_API_URL || "https://api.github.com").replace(/\/+$/, ""),
    // endereço da PRÉVIA dos pedidos (portal com a mudança, só leitura — controladoria/lib/previa.mjs). Vazio = sem prévia.
    previaUrl: urlPrevia(env.APROVACOES_PREVIA_URL),
  };
}

class ErroGithub extends Error {
  constructor(status, mensagem) {
    super(mensagem);
    this.status = status;
  }
}

/** Mensagem de tela para cada falha do GitHub — sem repetir o que veio de lá (pode ter detalhe interno). */
function mensagemErroGithub(status) {
  if (status === 401) return "O token do GitHub foi recusado (vencido ou revogado). Peça à TI para renovar GITHUB_APROVACOES_TOKEN.";
  if (status === 403) return "O token do GitHub não tem permissão para esta operação (ou o limite de uso da API acabou).";
  if (status === 404) return "Pedido ou repositório não encontrado no GitHub.";
  if (status === 405) return "O GitHub não aceitou o merge (o pedido não está pronto para entrar).";
  if (status === 409) return "O pedido mudou no GitHub depois que você abriu. Atualize e revise de novo.";
  if (status === 422) return "O GitHub recusou os dados enviados.";
  return `O GitHub respondeu com erro (${status}). Tente de novo em instantes.`;
}

/**
 * Cliente mínimo da API REST do GitHub. `fetchImpl` permite trocar nos testes.
 * Devolve o JSON da resposta; lança ErroGithub com mensagem já pronta para a tela.
 */
function criarClienteGithub({ token, apiBase }, { fetchImpl = fetch, timeoutMs = 15000 } = {}) {
  async function chamar(metodo, caminho, corpo) {
    let r;
    try {
      r = await fetchImpl(apiBase + caminho, {
        method: metodo,
        headers: {
          Accept: "application/vnd.github+json",
          Authorization: `Bearer ${token}`,
          "X-GitHub-Api-Version": "2022-11-28",
          "User-Agent": "iam-larsil-aprovacoes",
          ...(corpo ? { "Content-Type": "application/json" } : {}),
        },
        body: corpo ? JSON.stringify(corpo) : undefined,
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch {
      throw new ErroGithub(502, "Sem resposta do GitHub agora. Tente de novo em instantes.");
    }
    const dados = await r.json().catch(() => null);
    if (!r.ok) throw new ErroGithub(r.status, mensagemErroGithub(r.status));
    return dados;
  }
  return {
    get: (c) => chamar("GET", c),
    post: (c, corpo) => chamar("POST", c, corpo),
    put: (c, corpo) => chamar("PUT", c, corpo),
    patch: (c, corpo) => chamar("PATCH", c, corpo),
  };
}

// ── Bloco do pedido no corpo do PR ──────────────────────────────────────────
const reBloco = /<!--\s*pedido\s*(\{[\s\S]*?\})\s*-->/i;
const texto = (v, max) => (v == null ? "" : String(v)).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, "").trim().slice(0, max);

/**
 * Separa o bloco <!-- pedido {...} --> do resto do corpo.
 * `pedido` é null quando o bloco não existe ou não é JSON válido — aí não há como saber
 * quem pediu, e o pedido não pode ser aprovado (não dá para barrar a autoaprovação).
 */
function lerPedido(corpo) {
  const bruto = String(corpo || "");
  const m = bruto.match(reBloco);
  const descricao = texto(bruto.replace(reBloco, ""), 6000);
  if (!m) return { pedido: null, descricao };
  let j;
  try { j = JSON.parse(m[1]); } catch { return { pedido: null, descricao }; }
  if (!j || typeof j !== "object") return { pedido: null, descricao };
  const solicitante = texto(j.solicitante, 60).toLowerCase();
  if (!solicitante) return { pedido: null, descricao };
  return {
    pedido: {
      solicitante,
      nome: texto(j.nome, 120),
      motivo: texto(j.motivo, 2000),
      sistema: texto(j.sistema, 40).toUpperCase(),
    },
    descricao,
  };
}

// ── Checks (GitHub Actions + status antigos) ────────────────────────────────
function estadoCheckRun(c) {
  if (c.status !== "completed") return "pendente";
  if (["success", "neutral", "skipped"].includes(c.conclusion)) return "ok";
  return "falha"; // failure, cancelled, timed_out, action_required, stale, startup_failure
}
function estadoStatus(s) {
  if (s.state === "success") return "ok";
  if (s.state === "pending") return "pendente";
  return "falha"; // failure, error
}

/**
 * Junta check-runs e statuses num resumo único.
 *   geral: "verde" (tudo passou) | "vermelho" (algo falhou) | "pendente" (rodando) | "sem" (nenhum check)
 *   faltando: checks OBRIGATÓRIOS (nome do job, vindo do GitHub Actions) que não estão presentes com
 *             conclusão ok. Status externo (deploy de prévia, app instalado) com o mesmo nome não conta.
 * Só "verde" E `faltando` vazio liberam a aprovação — "sem" também bloqueia: sem build não há garantia nenhuma.
 */
function resumirChecks(checkRuns, statusCombinado, obrigatorios = []) {
  const itens = [];
  const okObrigatorio = new Set();
  const nomesObrig = new Set(obrigatorios.map((n) => String(n).toLowerCase()));
  for (const c of (checkRuns && checkRuns.check_runs) || []) {
    const nome = texto(c.name, 120);
    const estado = estadoCheckRun(c);
    const app = (c.app && c.app.slug) || null;
    const obrigatorio = nomesObrig.has(nome.toLowerCase()) && app === APP_CHECK_OBRIGATORIO;
    if (obrigatorio && estado === "ok" && c.conclusion === "success") okObrigatorio.add(nome.toLowerCase());
    itens.push({ nome, estado, url: c.html_url || null, obrigatorio });
  }
  for (const s of (statusCombinado && statusCombinado.statuses) || []) {
    itens.push({ nome: texto(s.context, 120), estado: estadoStatus(s), url: s.target_url || null });
  }
  let geral = "sem";
  if (itens.some((i) => i.estado === "falha")) geral = "vermelho";
  else if (itens.some((i) => i.estado === "pendente")) geral = "pendente";
  else if (itens.length) geral = "verde";
  const faltando = obrigatorios.filter((n) => !okObrigatorio.has(String(n).toLowerCase()));
  return { geral, itens, faltando };
}

// ── Identificação do pedido (quem pediu) ────────────────────────────────────
/** Mesma normalização do nomeBranch do MCP (mcp-controladoria/lib/telas-regras.js). */
function loginNaBranch(login) {
  return String(login || "x").toLowerCase().replace(/[^a-z0-9.]+/g, "-").replace(/\.{2,}/g, ".")
    .replace(/^[-.]+|[-.]+$/g, "").slice(0, 40) || "x";
}

/**
 * Confere o solicitante do bloco contra o que o MCP grava fora do corpo do PR: o nome da branch
 * (pedido/<login>-...) e o e-mail de autor de TODOS os commits (<login>@pedidos.invalid).
 * Devolve a lista de divergências (vazia = consistente). Não substitui um registro do lado do
 * servidor, mas quem só edita o corpo do PR no GitHub não consegue mais se passar por outra pessoa.
 */
function conferirIdentificacao({ solicitante, branch, emailsAutores }) {
  const problemas = [];
  const login = String(solicitante || "").toLowerCase();
  if (!login) return problemas; // sem bloco: já bloqueado por outro motivo
  if (!String(branch || "").startsWith(`${PREFIXO_BRANCH}${loginNaBranch(login)}-`)) {
    problemas.push("a branch do pedido não é a do solicitante");
  }
  const esperado = `${login}@${DOMINIO_EMAIL_PEDIDO}`;
  const emails = (emailsAutores || []).map((e) => String(e || "").toLowerCase());
  if (!emails.length) problemas.push("não foi possível ler os commits do pedido");
  else if (emails.some((e) => e !== esperado)) problemas.push("há commit de outra pessoa no pedido");
  return problemas;
}

// ── Telas e rotas afetadas ──────────────────────────────────────────────────
/** "./pages/Fornecedores.tsx", "@/pages/Fornecedores", "src/pages/Fornecedores/index.tsx" → "pages/Fornecedores" */
function normalizarModulo(caminho) {
  return String(caminho || "")
    .replace(/\\/g, "/")
    .replace(/^(\.\/|@\/|~\/)/, "")
    .replace(/^src\//, "")
    .replace(/\.(tsx|ts|jsx|js)$/, "")
    .replace(/\/index$/, "");
}

/**
 * Lê as rotas do App.tsx: { "pages/Fornecedores": ["/fornecedores"], ... }.
 * Entende `import X from "./pages/X"`, `const X = lazy(() => import("./pages/X"))` e
 * `<Route path="/x" element={<X />} />` (path e element em qualquer ordem).
 */
function extrairRotas(appTsx) {
  const fonte = String(appTsx || "");
  const moduloDe = new Map(); // componente → módulo
  for (const m of fonte.matchAll(/import\s+(\w+)\s+from\s+["']([^"']+)["']/g)) moduloDe.set(m[1], normalizarModulo(m[2]));
  for (const m of fonte.matchAll(/(?:const|let|var)\s+(\w+)\s*=\s*(?:React\.)?lazy\(\s*\(\)\s*=>\s*import\(\s*["']([^"']+)["']\s*\)/g)) {
    moduloDe.set(m[1], normalizarModulo(m[2]));
  }
  const rotas = new Map(); // módulo → Set(paths)
  const pedacos = fonte.split(/<Route\b/).slice(1);
  for (const p of pedacos) {
    const trecho = p.split(/<Route\b|<\/Routes>/)[0];
    const path = (trecho.match(/\bpath=\{?\s*["'`]([^"'`]+)["'`]/) || [])[1];
    const comp = (trecho.match(/\belement=\{\s*<\s*(\w+)/) || [])[1];
    if (!path || !comp || path === "*") continue;
    const mod = moduloDe.get(comp);
    if (!mod) continue;
    if (!rotas.has(mod)) rotas.set(mod, new Set());
    rotas.get(mod).add(path);
  }
  const out = {};
  for (const [mod, set] of rotas) out[mod] = [...set];
  return out;
}

const kebab = (s) => s.replace(/([a-z0-9])([A-Z])/g, "$1-$2").replace(/[\s_]+/g, "-").toLowerCase();

/**
 * Para cada arquivo alterado diz se é tela, componente ou "outro", e as rotas da tela.
 * `alerta` lista o que está FORA de src/pages/ e src/components/ — pedido de tela que mexe
 * em servidor, configuração, dependência ou workflow precisa de olho dobrado.
 */
function analisarArquivos(arquivos, mapaRotas) {
  const telas = [];
  const componentes = [];
  const alerta = [];
  for (const a of arquivos) {
    const caminho = String(a.arquivo || "");
    const nomeArq = caminho.split("/").pop().replace(/\.(tsx|ts|jsx|js|css)$/, "");
    if (caminho.startsWith("src/pages/")) {
      const mod = normalizarModulo(caminho);
      const rotas = mapaRotas[mod] || [];
      telas.push({
        arquivo: caminho,
        tela: nomeArq === "index" ? mod.split("/").pop() : nomeArq,
        rotas: rotas.length ? rotas : ["/" + kebab(nomeArq === "index" ? mod.split("/").pop() : nomeArq)],
        deduzida: rotas.length === 0, // não achou no App.tsx: a rota é um palpite pelo nome
        status: a.status,
      });
    } else if (caminho.startsWith("src/components/")) {
      componentes.push({ arquivo: caminho, componente: nomeArq, status: a.status });
    } else {
      alerta.push({ arquivo: caminho, status: a.status });
    }
    // renomeado DE fora para dentro de pages/components também conta como fora
    if (a.anterior && !/^src\/(pages|components)\//.test(a.anterior) && /^src\/(pages|components)\//.test(caminho)) {
      alerta.push({ arquivo: a.anterior, status: "renamed" });
    }
  }
  return { telas, componentes, alerta };
}

/** Data/hora de Brasília para comentários no GitHub ("09/12/2026 14:32"). */
function dataBrasilia(d = new Date()) {
  return new Intl.DateTimeFormat("pt-BR", {
    timeZone: "America/Sao_Paulo", day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit", hour12: false,
  }).format(d).replace(",", "");
}

module.exports = {
  LABEL_PADRAO,
  REPOS_PADRAO,
  CHECK_OBRIGATORIO_PADRAO,
  PREFIXO_BRANCH,
  loginNaBranch,
  conferirIdentificacao,
  lerConfig,
  ErroGithub,
  criarClienteGithub,
  lerPedido,
  resumirChecks,
  normalizarModulo,
  extrairRotas,
  analisarArquivos,
  dataBrasilia,
};
