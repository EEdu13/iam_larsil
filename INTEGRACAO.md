# Como um sistema novo consome a IAM Larsil

> Este documento é o **contrato** (endpoints, formatos, erros). Para o **passo a passo de
> implementação** — em que ordem fazer, o que copiar do Inventário de TI (consumidor real
> em produção) e os erros que já custaram caro — veja
> **[IMPLEMENTAR-IAM-EM-UM-SISTEMA.md](IMPLEMENTAR-IAM-EM-UM-SISTEMA.md)**.

> **Regra de ouro:** todo sistema fala com a IAM pela **Auth API (HTTP)**. **Nunca** leia as
> tabelas `IAM_*` direto, nem crie tabela de login/usuário própria. A tabela é detalhe interno;
> a API é o contrato. É isso que impede a volta da bagunça de "uma tabela de usuário por sistema".

A IAM (Painel ADM Larsil) roda em:
- **Produção:** `https://painelgestor.up.railway.app`
- **Local:** `http://localhost:4000`

Aponte sempre por uma env `IAM_URL` — nunca cravar a URL no código.
Autenticação por **JWT** (HS256). O token traz identidade + papéis + permissões + escopo.
Console da TI (gerenciar quem vê o quê): `<IAM_URL>/admin`.

---

## 1. Login — `POST /api/auth/login`

**Request**
```json
{ "login": "camila.reis", "senha": "..." }
```

**Response 200**
```json
{
  "token": "<JWT>",
  "senha_provisoria": false,
  "usuario": {
    "id": 60,
    "login": "camila.reis",
    "nome": "CAMILA ROCHA DOS REIS",
    "cpf": "…",              // pode ser null (contas de TI/serviço)
    "admin": false,
    "email": "…",           // pode ser null
    "telefone": "…",        // pode ser null
    "papeis": ["PCP"],
    "permissoes": ["pcp.acesso", "tarefas.criar", "..."],
    "escopos": [{ "tipo": "PROJETO", "valor": "801" }, { "tipo": "PROJETO", "valor": "820" }],
    "global": false
  }
}
```

**Erros**
- `401 { "erro": "Login ou senha inválidos" }`
- `403 { "erro": "Sua conta está desativada. Entre em contato com a TI da empresa.", "motivo": "INATIVO" }`
  → mostre essa mensagem ao usuário; a conta existe mas a TI desativou.

Se `senha_provisoria === true`, force o fluxo de 1º acesso (ver seção 4) antes de liberar o sistema.

---

## 1.5. Registrar o acesso ao seu sistema (aparece no perfil da pessoa)

Depois do login bem-sucedido, o seu backend chama **uma vez** (fire-and-forget, com o Bearer do
usuário) pra registrar que a pessoa **entrou no seu sistema**:

```js
// no login, após pegar o token:
fetch(`${IAM_URL}/api/auth/acesso`, {
  method: "POST",
  headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
  body: JSON.stringify({ sistema: "CONTROLERH" }),   // o CÓDIGO do seu sistema
}).catch(() => {});   // não bloqueia o login se falhar
```

O IAM grava isso central (em `IAM_AUDITORIA`) e mostra no perfil da pessoa: *"acessou Controle RH em
12/08 14:30"*. **Você não escreve em tabela nenhuma do IAM** — é isso que dá o "sem permissão" quando se
tenta gravar direto; o certo é este endpoint.

## 2. Como o seu backend valida o token

Toda requisição do seu front manda o header:
```
Authorization: Bearer <JWT>
```

Seu backend valida de um dos dois jeitos (escolha um):

**A) Local (mais rápido)** — verifica a assinatura com o segredo compartilhado:
```js
const jwt = require("jsonwebtoken");
const payload = jwt.verify(token, process.env.JWT_SECRET); // MESMO segredo do .env da IAM
// payload = { sub, login, nome, cpf, admin, papeis, permissoes, escopos, global, iat, exp }
```
> Peça o `JWT_SECRET` ao dono da IAM (não está aqui e nunca vai pro git).

**B) Remoto (sem compartilhar segredo)** — pergunta pra IAM:
```
GET /api/auth/resolve   (com o Bearer)
→ { usuario_id, papeis, permissoes, escopos, global }
```
Use este quando quiser refletir mudança de permissão sem esperar o token expirar.

> **A validação local não enxerga logout nem conta desativada.** O JWT é autocontido: uma
> assinatura válida continua válida até o `exp` (`JWT_EXPIRA`, hoje 12h), mesmo depois de a
> pessoa clicar em "Sair" ou de a TI desativar a conta. Só o `/api/auth/resolve` confere a
> denylist e o `ATIVO`. Se você usa o jeito A, chame o `resolve` também — ao menos nas ações
> sensíveis (gravar, aprovar, exportar) —, ou a sessão que a pessoa encerrou continua servindo
> para agir no seu sistema.

**Nunca confie em papel/escopo que venha do corpo/query do cliente. Só do token.**

---

## 2.1. Logout — `POST /api/auth/logout`  (com Bearer)

Apagar o cookie/localStorage do seu lado **não encerra a sessão**: quem tiver uma cópia do
token (extensão do navegador, log de proxy, máquina compartilhada) continua entrando com ela.
Para encerrar de verdade, chame:

```
POST /api/auth/logout   (com o Bearer)
→ 200 { ok: true }      token revogado; o /resolve passa a recusá-lo na hora
→ 401                   o token já não valia (expirado ou já revogado) — para você, é o mesmo fim
→ 503 { erro }          a IAM não conseguiu gravar a revogação; a sessão CONTINUA de pé
```

O token revogado entra em `iam.IAM_TOKENS_REVOGADOS` (guardamos o SHA-256 dele, nunca o
token). As linhas vencidas são apagadas sozinhas, então a tabela fica do tamanho das sessões
vivas.

**No 503, não diga "você saiu".** Apague a sessão do seu lado do mesmo jeito — naquele
navegador ninguém continua logado — mas avise que o encerramento completo não foi confirmado.
Dizer que saiu quando o token segue valendo é pior do que não ter logout, porque a pessoa
deixa de tomar providência.

---

## 3. Como aplicar permissão e escopo

**Permissão (pode ou não fazer a ação):**
```js
if (!payload.permissoes.includes("tarefas.criar")) return res.status(403).json({ erro: "sem permissão" });
```

**Escopo (o que a pessoa ENXERGA):** o token traz `escopos: [{tipo, valor}]` e `global`.
Regra: `global === true` (ou algum escopo `GLOBAL`) → vê tudo. Senão, filtra pelos escopos.
Tipos: `GLOBAL | COORDENADOR | SUPERVISOR | EQUIPE | PROJETO`.
Aplique o MESMO padrão em toda query (não reinvente por tela):

```js
// mapa: quais colunas da SUA tabela representam cada tipo
const MAPA = { COORDENADOR: "COORDENADOR", SUPERVISOR: "SUPERVISOR", EQUIPE: "EQUIPE", PROJETO: "PROJETO" };

function filtroEscopo(escopos, mapa) {
  if (!escopos?.length) return { clause: "1=0", params: [] };           // sem escopo = não vê nada (fail-safe)
  if (escopos.some(e => e.tipo === "GLOBAL")) return { clause: "1=1", params: [] }; // vê tudo
  const ors = [], params = []; let i = 0; const porTipo = {};
  for (const e of escopos) if (e.valor) (porTipo[e.tipo] ||= []).push(e.valor);
  for (const [tipo, vals] of Object.entries(porTipo)) {
    const col = mapa[tipo]; if (!col) continue;
    const names = vals.map(v => { const n = `esc${i++}`; params.push({ name: n, value: v }); return `@${n}`; });
    ors.push(`LTRIM(RTRIM(${col})) IN (${names.join(",")})`);
  }
  return ors.length ? { clause: `(${ors.join(" OR ")})`, params } : { clause: "1=0", params: [] };
}
// SELECT ... WHERE <suas condições> AND ${clause}   (bind cada params[])
```
> Detalhe importante: o valor de COORDENADOR/SUPERVISOR é o **nome** da pessoa, e ele casa com a
> coluna `COORDENADOR`/`SUPERVISOR` que já vem gravada em cada linha dos dados. Para EQUIPE/PROJETO
> o valor é o código.

---

## 4. Primeiro acesso — `POST /api/auth/onboarding`  (com Bearer)

Quando `senha_provisoria` for true, colete e envie:
```json
{ "novaSenha": "…", "telefone": "…", "email": "…" }
```
→ `200 { "ok": true }`. Depois disso a senha provisória vira definitiva e o onboarding fica marcado.

---

## 5. Plugar o SEU sistema na IAM — auto-registro por API (o jeito recomendado)

O sistema consumidor **declara ele mesmo** o próprio sistema + telas/permissões, via API. Aparece
sozinho no console `/admin` da TI — **sem ninguém rodar SQL e sem tocar no schema**. Você (dev) chama
uma vez no deploy (ou sempre que mudar suas telas); a IAM faz o upsert.

**A TI configura UMA vez** (no Railway) a env `REGISTRY_KEY` — a **chave coletiva de registro**,
a mesma para todos os sistemas — e te passa essa chave.

> Como a chave é coletiva, o campo **`sistema` é obrigatório** no corpo: sem chave por sistema a
> IAM não tem como inferir de quem é o manifesto (`400 "Informe 'sistema' no corpo"`). E a chave
> **não isola nada** — ela autoriza registrar qualquer sistema, inclusive os dos outros. Deixe o
> `sistema` fixo no código do seu script (nunca vindo de env/argumento) e trate a chave como o
> `JWT_SECRET`: se vazar, afeta todos os sistemas.
>
> A IAM também aceita `REGISTRY_KEYS` (JSON `sistema → chave`, uma chave por sistema, mais
> isolado). Não é o que a Larsil usa hoje.

### `POST /api/registry/sync`  (header `X-Registry-Key: <a chave coletiva>`)
```json
{
  "sistema": "TAREFAS",
  "nome": "Gerador de Tarefas",
  "url_base": "https://tarefas.larsil.com.br",
  "modo": "merge",
  "permissoes": [
    { "codigo": "tarefas.acesso",          "descricao": "Entrar no sistema" },
    { "codigo": "tarefas.tela:/",          "descricao": "Painel",         "grupo": "Início" },
    { "codigo": "tarefas.tela:/tarefas",   "descricao": "Minhas tarefas", "grupo": "Tarefas" },
    { "codigo": "tarefas.tela:/relatorios","descricao": "Relatórios",     "grupo": "Relatórios" }
  ]
}
```
Regras (validadas pela IAM):
- Toda permissão precisa ser do **namespace do seu sistema**: `tarefas.…` (não dá pra criar `pcp.*`).
- **Telas** seguem `tarefas.tela:<rota>` + `grupo` (a aba do menu) → ficam agrupadas no console, iguais
  às do PCP, prontas pra TI liberar/negar por pessoa e definir escopo.
- `modo: "merge"` (padrão) só cria/atualiza — **use este em script de deploy**. `modo: "sync"`
  também **remove** as permissões do sistema que não vierem no manifesto, e essa remoção cascateia
  para `IAM_USUARIO_PERMISSOES` e `IAM_PAPEL_PERMISSOES`: apaga a liberação que a TI fez pessoa por
  pessoa, sem pergunta e sem undo. Um manifesto incompleto num deploy destrói configuração real.
  Remover permissão é decisão consciente da TI pelo console, não efeito colateral de script.
- `PCP` e `IAM` são reservados: a API recusa.
- `url_base` só é gravada quando vem no corpo e é válida (em produção: `https`, sem `localhost`, usuário,
  senha, query ou hash); um sync **sem** `url_base` não apaga a URL. Com a chave mestra (`REGISTRY_KEY`) a
  `url_base` só preenche sistema sem URL (ou com URL inutilizável); trocar uma URL válida exige a chave do
  próprio sistema (`REGISTRY_KEYS`). URL ignorada volta como `aviso` na resposta; toda troca fica na
  auditoria (`REGISTRY_SYNC`). Prefira sempre `REGISTRY_KEYS` (uma chave por sistema) à chave mestra.
- `url_base` é só cadastro/catálogo: o destino do login único em produção vem da env `SSO_URL_<CODIGO>` (seção 7).

**Resposta** `200 { ok, sistema, criadas, atualizadas, removidas, permissoes_totais }`.
Confira o que entrou pelo retorno do próprio `sync`. O `GET /api/registry/me` só lista sistema e
permissões quando a chave é **por sistema**; com a chave coletiva ele devolve apenas
`{ chave: "mestra", aviso: … }` — para ver o estado completo, use o console `/admin`.

Depois do sync, quem libera cada tela pra cada pessoa e define o escopo
(COORDENADOR/SUPERVISOR/EQUIPE/PROJETO) é a TI, na tela **Usuários & Acessos** do `/admin` — sem SQL.

<details><summary>Alternativa manual (SQL, feito pela TI) — se preferir não usar a API</summary>

Sistema novo = **1 linha em `IAM_SISTEMAS` + N linhas em `IAM_PERMISSOES`** — nunca tabela de login.
(Hoje só existem os sistemas `PCP` e `IAM`; os mocks de exemplo foram removidos. Cadastre o seu do zero.)

```sql
INSERT INTO iam.IAM_SISTEMAS (CODIGO, NOME, URL_BASE) VALUES ('TAREFAS', 'Gerador de Tarefas', 'https://…');

-- Permissões de AÇÃO (pode ou não fazer):
INSERT INTO iam.IAM_PERMISSOES (CODIGO, SISTEMA_CODIGO, DESCRICAO) VALUES
  ('tarefas.acesso', 'TAREFAS', 'Entrar no sistema'),
  ('tarefas.criar',  'TAREFAS', 'Criar tarefa');
```

### 5.1 Telas (a parte "igual ao PCP")
Cada **tela/rota** do seu front vira uma permissão no padrão **`<sistema>.tela:<rota>`**, com um
**`GRUPO`** (o nome da aba/menu). É isso que faz a tela aparecer **agrupada no console da TI**, onde
ela libera/nega por pessoa e define o escopo — exatamente como fizemos no PCP:
```sql
INSERT INTO iam.IAM_PERMISSOES (CODIGO, SISTEMA_CODIGO, DESCRICAO, GRUPO) VALUES
  ('tarefas.tela:/',         'TAREFAS', 'Painel',        'Início'),
  ('tarefas.tela:/tarefas',  'TAREFAS', 'Minhas tarefas','Tarefas'),
  ('tarefas.tela:/relatorios','TAREFAS','Relatórios',    'Relatórios');
```
No seu front, monte o menu a partir das `permissoes` que vêm no token: mostre a rota só se
`permissoes.includes("tarefas.tela:/rota")` (mesma regra do `temAba` do PCP). Negar no console → some
no próximo `resolve`/F5.

### 5.2 Ligar aos papéis (quem já ganha por padrão)
```sql
-- ex.: todo mundo do papel COORDENADOR já entra e vê as telas base
INSERT INTO iam.IAM_PAPEL_PERMISSOES (PAPEL_ID, PERMISSAO_CODIGO)
SELECT p.ID, v.cod FROM iam.IAM_PAPEIS p
CROSS APPLY (VALUES ('tarefas.acesso'),('tarefas.tela:/'),('tarefas.tela:/tarefas')) v(cod)
WHERE p.NOME IN ('GERENCIA','COORDENADOR','SUPERVISOR','TI');
```
A pessoa só "tem" a permissão quando o papel concede (ou por exceção individual). Ajuste fino
(liberar/negar tela por pessoa, definir escopo COORDENADOR/SUPERVISOR/EQUIPE/PROJETO) é tudo na tela
**Usuários & Acessos** do console `/admin` — sem tocar em SQL.

</details>

---

## 5.3 Foto de perfil (avatar) — padrão de toda a Larsil

A identidade (IAM) **não** guarda foto. A foto de perfil é resolvida pelo **PCP**, na ordem
**upload do usuário → Unico People (fallback)**, e exposta por um endpoint único por nome:

```
<img src="{PCP_URL}/api/foto/{nome}">     → devolve a imagem (upload ou People), CORS liberado
```

No seu sistema, use o `NOME` que vem no token e mostre `<img>` com fallback pra iniciais no `onerror`.
Mantenha o `NOME` igual ao do cadastro (senão o casamento por nome erra o upload). Detalhes,
segurança e a melhoria por CPF: ver **UNICO-PEOPLE-FOTOS.md** (§7).

## 5.4 Lista de usuários para sistemas — `GET /api/servico/usuarios`

Para sistemas que precisam saber quem existe na IAM e quem está ativo, sem um usuário logado.
Chamada **sistema→IAM**, sem token: usa a mesma chave do registry (`X-Registry-Key`).
Quem usa hoje:
- **Inventário de TI**: liga o cadastro próprio ao usuário da IAM (o CPF serve para a primeira
  ligação e para buscar os dados do RH);
- **HelpDesk**: `?ativo=1`, para conferir a pessoa antes de abrir chamado em nome dela.

```http
GET /api/servico/usuarios            # todos
GET /api/servico/usuarios?ativo=1    # só ativos (ou ?ativo=0)
X-Registry-Key: <chave do registry>
```

Resposta: `{ "usuarios": [{ "id", "login", "nome", "cpf", "matricula", "email", "ativo", "estado", "origem" }] }`,
ordenada por nome. `cpf` vem só com dígitos e `ativo` é sempre booleano. Não devolve senha, papéis
nem escopo.

**Chave de ligação = `id`** (o mesmo `sub` do token). Contas nunca são apagadas, só desativadas
(`ativo = false`), então o `id` é estável para sempre: guarde-o no seu cadastro e espelhe o `ativo`.
O CPF serve só para a primeira ligação de cadastros antigos.

Registro: toda consulta vai para o log da IAM; `IAM_AUDITORIA` recebe no máximo uma linha por
chamador a cada 24 h (`SERVICO_USUARIOS_LISTADOS`, ator `registry:<sistema>` ou `registry:mestra`,
com o número de consultas desde a linha anterior).

> Qualquer chave do registry (a mestra ou a de qualquer sistema) lê a lista inteira, com CPF e
> e-mail. Trate a chave como dado pessoal: se vazar, vaza o cadastro. Restringir campos por
> sistema é uma melhoria ainda a decidir.

## 6. Checklist do projeto novo
- [ ] Não criar tabela de login/usuário própria
- [ ] Login chama `POST /api/auth/login` (nunca compara senha na mão)
- [ ] Backend valida o **JWT** em toda rota (seção 2) — não confia no cliente
- [ ] Permissão checada por `permissoes.includes("sistema.acao")`
- [ ] Escopo aplicado pelo helper único (seção 3), lendo do token — nunca da query
- [ ] Sistema + telas auto-registrados via `POST /api/registry/sync` (seção 5)
- [ ] Trata `senha_provisoria` (onboarding) e o `403 INATIVO` (mensagem "procure a TI")
- [ ] (Opcional) Login único pela Intranet: receptor `/sso` + `POST /api/sso` + env `SSO_SEGREDO` no portal; no IAM, `SSO_SEGREDO_<CODIGO>` e `SSO_URL_<CODIGO>` (seção 7)

---

## 7. Login único (SSO) — entrar no seu portal já logado pela Intranet

A pessoa faz login **uma vez** (na Intranet, com o `POST /api/auth/login`) e abre os portais sem
digitar senha de novo. Não existe cookie compartilhado entre `*.up.railway.app` (é *public suffix*),
então o SSO é por **código de uso único** trocado **servidor-a-servidor**:

```
Intranet (logada)                IAM                                  Seu portal
  │ POST /api/sso/codigo ───────▶ confere conta+acesso, gera código
  │ ◀── { url: ".../sso?codigo=…" }
  │ abre a url ─────────────────────────────────────────────────────▶ tela /sso?codigo=…
  │                                                                    │ POST /api/sso {codigo}  (seu servidor)
  │                               POST /api/sso/trocar ◀──────────────┘ header X-SSO-Segredo
  │                               ── { token, usuario, … } ──────────▶ cria a sessão normal
```

### 7.1 Rotas do IAM

| Rota | Quem chama | Corpo | Resposta |
|---|---|---|---|
| `GET /api/sso/meus-sistemas` | Intranet (Bearer do usuário) | — | `{ sistemas: [{ codigo, nome, url, sso }] }` |
| `POST /api/sso/codigo` | Intranet (Bearer do usuário) | `{ sistema }` | `{ url: "<url do sistema>/sso?codigo=<código>" }` |
| `POST /api/sso/trocar` | **servidor** do portal (header `X-SSO-Segredo`) | `{ codigo, sistema }` | **mesmo corpo do `POST /api/auth/login`** |

- `meus-sistemas` lista só sistemas **ativos**, com **URL utilizável** e aos quais a pessoa **tem acesso**.
  `sso: true` = o login único está ligado para aquele sistema (tem segredo); `false` = abra a `url` direto
  (a pessoa faz o login normal lá — ex.: Portal Frotas).
- **Regra de acesso** (a mesma que os consumidores aplicam ao token / ao `/api/auth/resolve`):
  `global` entra em todos; sistema que tem a permissão `<codigo>.acesso` cadastrada exige essa permissão
  efetiva (papel ou CONCEDER, sem NEGAR); sistema sem `<codigo>.acesso` (ex.: PCP, só `pcp.tela:*`) exige
  alguma permissão `<codigo>.*`.
- **URL (destino do código)**: em **produção vem SÓ da env `SSO_URL_<CODIGO>` no IAM** (lista fixa que
  só a TI grava), `https` e nunca `localhost`. `IAM_SISTEMAS.URL_BASE` é ignorada em produção, porque o
  `POST /api/registry/sync` consegue gravá-la: se o SSO confiasse nela, quem tivesse uma chave de registro
  apontaria o sistema para um domínio próprio e receberia o código da vítima. Sistema sem `SSO_URL_<CODIGO>`
  em produção não aparece em `meus-sistemas` e não recebe código (404). Em dev a env tem prioridade e
  `URL_BASE` serve de reserva. Pode ter caminho: `https://…/financeiro` → o receptor fica em `/financeiro/sso`.
- **Código**: 32 bytes aleatórios (base64url), vale **60 s**, **uso único** (apagado na troca, dê certo ou
  não), amarrado ao sistema (código de FACILITIES não abre CONTROLADORIA). O IAM guarda só o SHA-256, em
  memória.
- Na troca o IAM confere **de novo** conta ativa + acesso + sistema ativo. Audita `SSO_CODIGO`,
  `SSO_TROCA` e `SSO_TROCA_NEGADA` em `IAM_AUDITORIA`.
- Limites: 20 códigos/min por pessoa; 60 listas/min por pessoa; 10 segredos errados/min por sistema → 429.

**Erros**

| Status | `motivo` | Quando |
|---|---|---|
| 400 | — | `sistema` ausente ou com caracteres inválidos |
| 401 | — / `CODIGO_INVALIDO` | segredo errado · código vencido, já usado, de outro sistema ou mal formado |
| 403 | `INATIVO` / `SEM_ACESSO` | conta desativada · pessoa sem acesso ao sistema |
| 404 | `SISTEMA_INDISPONIVEL` | sistema inexistente, desativado ou sem URL utilizável |
| 429 | — | estourou o limite do minuto |
| 503 | `SSO_DESLIGADO` | o IAM não tem `SSO_SEGREDO_<SISTEMA>` (ou tem menos de 32 caracteres) |

### 7.2 Passo a passo para ligar o SSO num portal novo

1. **Gerar o segredo** (TI, uma vez por sistema) — 32+ caracteres aleatórios, ex.:
   `node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`.
   Nunca vai pro git nem pro log.
2. **No IAM (Railway, serviço do painelgestor)**: env `SSO_SEGREDO_<CODIGO>` com esse valor
   (ex.: `SSO_SEGREDO_FACILITIES`). Sem ela o SSO daquele sistema fica **desligado** (503) — seguro.
   E a env `SSO_URL_<CODIGO>` com a URL de produção do portal (ex.: `SSO_URL_FACILITIES=https://portalfacilities.up.railway.app`).
   Em produção ela é **obrigatória**: sem ela o sistema some da Intranet (o IAM não usa `URL_BASE` para o SSO).
3. **No portal (Railway)**: env `SSO_SEGREDO` com o **mesmo** valor (junto do `IAM_URL` que ele já usa).
4. **Servidor do portal** — rota `POST /api/sso`:
   ```js
   app.post("/api/sso", async (req, res) => {
     const segredo = process.env.SSO_SEGREDO;
     if (!segredo) return res.status(503).json({ erro: "Login único desligado." }); // desligado = seguro
     const codigo = String(req.body?.codigo || "");
     if (!/^[A-Za-z0-9_-]{43}$/.test(codigo)) return res.status(400).json({ erro: "Código inválido." });
     const r = await fetch(`${process.env.IAM_URL}/api/sso/trocar`, {
       method: "POST",
       headers: { "Content-Type": "application/json", "X-SSO-Segredo": segredo },
       body: JSON.stringify({ codigo, sistema: "FACILITIES" }),      // o CÓDIGO do seu sistema
     });
     const corpo = await r.json().catch(() => ({}));
     if (!r.ok) return res.status(r.status === 503 ? 503 : 401).json({ erro: corpo.erro || "Não foi possível entrar." });
     // `corpo` tem o MESMO formato do POST /api/auth/login → crie a sessão exatamente como no
     // login normal do seu portal (mesmo cookie/armazenamento, mesmas checagens de permissão,
     // mesmo tratamento de senha_provisoria). Registre o acesso (seção 1.5) como no login.
     return criarSessaoComoNoLogin(res, corpo);
   });
   ```
   **Nunca** logue o código, o segredo ou o token. Não aceite `sistema` vindo do cliente: é fixo no servidor.
5. **Front do portal** — tela `/sso` (dentro do caminho base do portal, ex. `/financeiro/sso`):
   ```js
   const codigo = new URLSearchParams(location.search).get("codigo");
   history.replaceState(null, "", location.pathname);          // tira o código da URL na hora
   const r = await fetch("/api/sso", { method: "POST", headers: { "Content-Type": "application/json" },
                                       body: JSON.stringify({ codigo }) });
   if (r.ok) { /* sessão criada como no login normal */ location.replace("/"); }
   else      { /* mostra a tela de login normal com um aviso curto: "Não foi possível entrar pela Intranet. Faça login." */ }
   ```
6. **Teste**: logado na Intranet, clique no cartão do portal → deve abrir já logado. Reabrir a mesma URL
   (código já usado) deve cair na tela de login com o aviso.

> O código é de uso único e vive 60 s, então ele aparecer no histórico do navegador por um instante não
> abre sessão para mais ninguém. O token só trafega entre servidores e na resposta do seu próprio `/api/sso`.

---

*Referência viva: este projeto (`iam_larsil`). O Painel PCP (`timbertrack-hq`) já consome exatamente
assim — o `POST /api/auth/login` dele é um proxy+adaptador pra esta API. Use-o como exemplo real.*
