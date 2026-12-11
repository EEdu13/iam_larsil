# Implementar a IAM Larsil num sistema novo

> **Para quem é:** dev que vai plugar um sistema da Larsil na IAM (login único,
> permissões e escopo). É o passo a passo de implementação.
> O **contrato** dos endpoints está em [INTEGRACAO.md](INTEGRACAO.md) — aqui é a ordem
> em que se faz, com as decisões já tomadas e os erros que já custaram caro.
>
> **Referência real para copiar:** o **Inventário de TI**
> (`inventario-ti/Inventario-TI-Larsil`) faz exatamente isto, de ponta a ponta, em
> Express + React. Cada seção aponta o arquivo dele. Quando este documento e o código
> dele divergirem, o código dele está certo — ele roda em produção.

---

## 0. A regra que explica todas as outras

A IAM é **a única** que tem senha, emite token e sabe quem pode o quê. Seu sistema:

- **não** cria tabela de usuário/login/senha;
- **não** lê as tabelas `iam.IAM_*` direto (nem por `SELECT` "só pra conferir");
- **não** compara senha, não gera token, não inventa papel.

Ele faz três coisas: **repassa o login pra IAM**, **valida o token** e **pergunta à IAM
o que a pessoa pode**. Tudo por HTTP.

O motivo é concreto: antes da IAM, cada sistema tinha a sua tabela de usuário. Quem
saía da empresa continuava entrando em dois dos cinco sistemas, porque o desligamento
só era feito onde alguém lembrava. Toda tabela de login nova recria esse problema.

### O que seu sistema guarda sobre pessoas

Só o que é **dele**: `CRIADO_POR`, `RESPONSAVEL_ID` etc. guardando o **`sub` do token**
(o `IAM_USUARIOS.ID`) como número. Nome, login, e-mail e foto vêm do token/da IAM na
hora de exibir — não são copiados pra dentro do seu banco, senão desatualizam.

> O Inventário mantém uma `inventario.USUARIOS` como **espelho** só pra ter FK de
> `CRIADO_POR`; o `ID` dela é o `sub` da IAM e ela não tem coluna de senha. Se você
> precisar do mesmo, copie o padrão dele (`server/scripts/iam/02-mapear-usuarios.js`),
> mas entenda: espelho de ID, não cadastro de usuário.

---

## 1. Antes de escrever código: 3 coisas pedidas à TI

| O que | Env no seu projeto | Para quê |
|---|---|---|
| URL da IAM | `IAM_URL` | `https://painelgestor.up.railway.app` (prod) / `http://localhost:4000` (local) |
| Segredo do JWT | `JWT_SECRET` | validar a assinatura do token. **Idêntico** ao da IAM |
| Chave de registro | `IAM_REGISTRY_KEY` | auto-registrar suas telas (§4). É a **chave coletiva** (`REGISTRY_KEY` na IAM), a mesma para todos os sistemas |

Mais duas decisões suas, agora, porque mudar depois dá retrabalho:

**O código do sistema** — `MAIÚSCULAS`, curto, sem acento: `INVENTARIO`, `TAREFAS`, `RH`.
Vira o prefixo de **toda** permissão sua, em minúsculas (`inventario.*`). `PCP` e `IAM`
são reservados.

**Se você precisa de escopo** (a pessoa vê só parte dos dados: o projeto dela, a equipe
dela). Se o seu sistema é "quem entra vê tudo que a permissão deixa", pule a §6 inteira.
O Inventário é assim e não usa escopo.

---

## 2. Login — seu backend é um proxy fino

Seu front **nunca** fala com a IAM direto. Ele chama o `POST /api/auth/login` do **seu**
backend, que repassa pra IAM e devolve o token. Dois motivos: você precisa auditar
tentativa de login no seu lado, e o front não deve conhecer a URL/credenciais da IAM.

Crie um cliente HTTP único para a IAM — todo acesso a ela passa por lá.
📄 `server/lib/iamClient.js` do Inventário (copie e troque o nome):

```js
const TIMEOUT_MS = 8000;

async function chamar(path, { method = 'GET', token, body } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  let res;
  try {
    res = await fetch(`${env.iam.url}${path}`, {
      method, headers,
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(TIMEOUT_MS),   // sem isto, IAM lenta = seu sistema travado
    });
  } catch {
    throw new ApiError(503, 'Não foi possível contatar a IAM Larsil. Tente novamente.');
  }
  const data = await res.json().catch(() => null);
  if (!res.ok) throw new ApiError(res.status, data?.erro ?? `Erro ${res.status} na IAM.`,
                                  data?.motivo ? { motivo: data.motivo } : undefined);
  return data;
}

export const iamLogin      = (login, senha) => chamar('/api/auth/login', { method: 'POST', body: { login, senha } });
export const iamResolve    = (token)        => chamar('/api/auth/resolve', { token });
export const iamLogout     = (token)        => chamar('/api/auth/logout', { method: 'POST', token });
export const iamOnboarding = (token, d)     => chamar('/api/auth/onboarding', { method: 'POST', token, body: d });
```

Duas coisas que o `AbortSignal.timeout` e o `503` resolvem: a IAM fica no Railway, e um
cold start dela sem timeout vira requisição pendurada no seu servidor até o fetch desistir
sozinho. E o `503` com mensagem própria faz a pessoa ver "não foi possível contatar" em vez
de um 500 cru.

### O controller de login
📄 `server/controllers/authController.js`

Repassa, audita os três desfechos e **filtra o que volta pro front**:

```js
export async function login(req, res) {
  const { login, senha } = req.body ?? {};
  if (!login?.trim() || !senha) throw new ApiError(400, 'Informe usuário e senha.');

  let data;
  try {
    data = await iamLogin(String(login).trim(), String(senha));
  } catch (err) {
    // 401 credenciais | 403 INATIVO | 5xx IAM fora do ar — cada um com seu rastro
    let acao = 'LOGIN_FALHOU';
    if (err.status === 403 && err.details?.motivo === 'INATIVO') acao = 'LOGIN_INATIVO';
    else if (err.status >= 500) acao = 'IAM_INDISPONIVEL';
    await auditarLogin({ acao, usuario: login, ip: req.ip, /* ... */ });
    throw err;   // a mensagem da IAM sobe pro usuário
  }

  await auditarLogin({ acao: 'LOGIN_SUCESSO', usuario: data.usuario.login, ip: req.ip });

  res.json({
    token: data.token,
    senhaProvisoria: Boolean(data.senha_provisoria),
    usuario: usuarioPublico(data.usuario),   // ← tira o CPF: seu front não precisa dele
  });
}
```

**Não repasse a resposta da IAM crua.** Ela traz `cpf`; seu front não precisa, e a partir
do momento em que ele recebe, o CPF aparece no devtools, no cache e no log de quem fizer
`console.log(usuario)`. Uma função `usuarioPublico(u)` que escolhe os campos resolve.

**Os três erros do login, e o que mostrar:**

| IAM responde | Seu front mostra |
|---|---|
| `401 Login ou senha inválidos` | a mesma mensagem (não diga "usuário não existe" — isso entrega quem tem conta) |
| `403 { motivo: "INATIVO" }` | **a mensagem da IAM**, que já manda procurar a TI. A conta existe e foi desativada — é informação útil, não vaza nada |
| `503` (seu cliente) | "não foi possível contatar o login agora" — **não** "senha errada" |

**Rate limit no login.** Sem ele, seu backend é um oráculo de força bruta contra a IAM, que
não limita por IP de consumidor. O Inventário usa um `loginLimiter` só nessa rota
(`server/middleware/rateLimit.js`).

---

## 3. Validar o token: o erro que quase todo mundo comete

`jwt.verify()` **não** enxerga logout nem conta desativada.

O JWT é autocontido: assinatura válida vale até o `exp` (hoje **12h**). A pessoa clica em
"Sair", a TI desativa a conta, a TI tira a permissão — nada disso muda a assinatura. Quem
só verifica localmente deixa um token revogado funcionando por até 12 horas.

Quem enxerga é o **`GET /api/auth/resolve`**: ele consulta a denylist de tokens revogados,
confere o `ATIVO` da conta e devolve as permissões **atuais** do banco.

### O padrão: verifica local, autoriza pelo `/resolve`

- a **assinatura** vem do `jwt.verify` local (barato, e já descarta token falso/expirado);
- a **autorização** (`permissoes`, `papeis`, `escopos`) vem do `/resolve`, **nunca** do
  token.

Assim tirar uma permissão no console da TI tem efeito no próximo request, não no próximo dia.

**O custo** é um round-trip à IAM por requisição — e uma tela que dispara 6 `GET` paralelos
viraria 6 chamadas. A solução do Inventário é um cache por token com TTL curto, **que não se
aplica a escrita**:

```js
const RESOLVE_CACHE_TTL_MS = 30_000;
const resolveCache = new Map();     // sha256(token) → { acesso, expiraEm }

async function acessoAtual(token, { forcar }) {
  const chave = createHash('sha256').update(token).digest('hex');  // nunca o token cru como chave
  const cached = resolveCache.get(chave);
  if (!forcar && cached && cached.expiraEm > Date.now()) return cached.acesso;

  const acesso = await iamResolve(token);
  resolveCache.set(chave, { acesso, expiraEm: Date.now() + RESOLVE_CACHE_TTL_MS });
  return acesso;
}

// no middleware:
const acesso = await acessoAtual(token, { forcar: req.method !== 'GET' });
```

**`forcar` em tudo que não é GET** é o ponto: gravar, aprovar, excluir sempre pergunta à
IAM na hora. O cache só pode atrasar uma **leitura**, por no máximo 30 s. Um logout nunca
dá 30 s de janela pra escrever.

### O middleware completo
📄 `server/middleware/auth.js`

```js
export async function authenticate(req, _res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7).trim() : null;
  if (!token) return next(new ApiError(401, 'Autenticação necessária.'));

  let payload;
  try {
    payload = jwt.verify(token, env.jwtSecret, { algorithms: ['HS256'] });   // ⚠ fixe o algoritmo
  } catch {
    return next(new ApiError(401, 'Sessão inválida ou expirada.'));
  }

  let acesso;
  try {
    acesso = await acessoAtual(token, { forcar: req.method !== 'GET' });
  } catch (err) {
    if (err.status === 401 || err.status === 403) {    // revogado, expirado ou INATIVO
      resolveCache.delete(chaveDoToken(token));
      return next(new ApiError(401, err.status === 403 ? err.message : 'Sessão inválida ou expirada.'));
    }
    return next(err);   // 503: IAM fora do ar — não vire 401, ou derruba todo mundo
  }

  const permissoes = acesso.permissoes ?? [];
  if (!permissoes.includes('inventario.acesso')) {
    return next(new ApiError(403, 'Você não tem acesso ao Inventário de TI. Procure a TI.'));
  }

  req.user = {
    id: payload.sub, login: payload.login, nome: payload.nome,
    admin: Boolean(payload.admin),
    papeis: acesso.papeis ?? [], permissoes,
    escopos: acesso.escopos ?? [], global: Boolean(acesso.global),
  };
  next();
}
```

Quatro detalhes que não são estilo:

1. **`algorithms: ['HS256']`** no `verify`. Sem isso, a lib aceita o algoritmo que o
   *token* declarar — inclusive `none` em versões antigas.
2. **A permissão de entrada** (`<sistema>.acesso`) checada **no middleware**, uma vez, não
   em cada rota. A pessoa pode ter conta na IAM e nenhum acesso ao seu sistema: isso é
   `403`, não `401` — ela está autenticada, só não é dali.
3. **`id: payload.sub`** vem do token (identidade não muda); permissões vêm do `/resolve`.
4. **IAM fora do ar não é 401.** Se você converter o `503` em `401`, uma oscilação da IAM
   desloga a empresa inteira. Deixe subir como 503: a pessoa tenta de novo em 10 s.

### Logout e onboarding precisam de um middleware mais frouxo

Os dois têm que funcionar **antes** de a pessoa ter `<sistema>.acesso` (onboarding) e
**depois** de a sessão já estar revogada (logout batendo de novo). Se passarem pelo
`authenticate`, o `/resolve` recusa e a pessoa não consegue nem sair. Daí o
`verifyTokenOnly`: só confere a assinatura e popula `req.token`.

```js
router.post('/auth/logout',     verifyTokenOnly, asyncHandler(auth.logout));
router.post('/auth/onboarding', verifyTokenOnly, asyncHandler(auth.onboarding));
router.use(authenticate);     // ← daqui pra baixo, tudo exige acesso de verdade
```

---

## 4. Auto-registrar suas telas e permissões (sem SQL)

Você **declara** seu sistema e suas permissões pra IAM; elas aparecem no console
`/admin` da TI, agrupadas, prontas pra ela liberar por pessoa. Ninguém roda SQL, ninguém
mexe no schema da IAM.

Duas famílias de permissão:

- **Ação** — `inventario.criar`, `inventario.excluir`, `inventario.segredos.ver`: pode ou
  não **fazer**.
- **Tela** — `inventario.tela:/ativos`, com um **`grupo`** (o nome da aba no menu): pode ou
  não **ver**. O padrão `<sistema>.tela:<rota>` é o que faz a tela aparecer agrupada no
  console, igual às do PCP.

### Gere o manifesto da sua navegação, não à mão
📄 `server/scripts/iam/registrar.js`

O Inventário tem a sidebar num `navigation.data.json` e o script **deriva** o manifesto
dele. Tela nova no menu = tela registrada, sem ninguém lembrar de editar duas listas:

```js
const PERMISSOES_ACAO = [
  { codigo: 'inventario.acesso',          descricao: 'Entrar no sistema' },
  { codigo: 'inventario.criar',           descricao: 'Criar registros' },
  { codigo: 'inventario.editar',          descricao: 'Editar registros próprios' },
  { codigo: 'inventario.editar.qualquer', descricao: 'Editar registros de qualquer pessoa' },
  { codigo: 'inventario.excluir',         descricao: 'Excluir registros' },
];

async function telasDoManifesto() {          // deriva da árvore do menu
  const navigation = JSON.parse(await readFile(NAVIGATION_DATA_PATH, 'utf8'));
  const telas = [];
  for (const item of navigation) {
    // pai que compartilha a rota do 1º filho é só rótulo de grupo, não tela:
    // registrar os dois duplica o código e o resultado passa a depender da ordem
    if (!(item.children ?? []).some((f) => f.to === item.to)) {
      telas.push({ codigo: `inventario.tela:${item.to}`, descricao: item.label, grupo: item.label });
    }
    for (const f of item.children ?? []) {
      telas.push({ codigo: `inventario.tela:${f.to}`, descricao: f.label, grupo: item.label });
    }
  }
  return telas;
}
```

### `modo: "merge"` — e por que nunca `"sync"` num script

```js
const manifesto = {
  sistema: 'INVENTARIO',
  nome: 'Inventário de TI',
  url_base: process.env.INVENTARIO_URL_BASE || undefined,
  modo: 'merge',
  permissoes: [...PERMISSOES_ACAO, ...(await telasDoManifesto())],
};

await fetch(`${iamUrl}/api/registry/sync`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'X-Registry-Key': registryKey },
  body: JSON.stringify(manifesto),
});
```

**O `sistema` no corpo é obrigatório.** A Larsil usa a **chave coletiva** (`REGISTRY_KEY`), a
mesma para todos os sistemas — então a IAM não tem como inferir de quem é o manifesto, e sem o
campo responde `400 "Informe 'sistema' no corpo (chave mestra)"`.

`merge` cria e atualiza. `sync` **também apaga** as suas permissões que não vierem no
manifesto — e o `DELETE` cascateia para `IAM_USUARIO_PERMISSOES` e `IAM_PAPEL_PERMISSOES`,
ou seja, **apaga a configuração de acesso que a TI fez à mão**, por pessoa. Um manifesto
incompleto (um import que falhou, um JSON meio lido) num `--apply` destrói isso sem
pergunta e sem undo.

> **A chave coletiva não isola nada.** Ela autoriza registrar **qualquer** sistema, inclusive os
> dos outros: um `sistema` errado no manifesto (copy-paste de outro projeto) escreve permissões
> no sistema alheio, e com `modo: "sync"` apagaria as dele. Por isso o `sistema` fica fixo no
> código, nunca vindo de env ou argumento. Vazamento dessa chave afeta todos os sistemas de uma
> vez — trate-a como o `JWT_SECRET`.

Então: `merge` sempre. Remover permissão é decisão consciente da TI pelo console.

### Rode com dry-run primeiro

O script do Inventário só envia com `--apply`; sem a flag, imprime o manifesto. Vale
copiar — é a diferença entre revisar 40 permissões e descobrir o erro depois.

```bash
node scripts/iam/registrar.js            # mostra o que iria
node scripts/iam/registrar.js --apply    # envia
```

**Rode a cada deploy que muda telas** — é idempotente.

> Com a chave coletiva, `GET /api/registry/me` **não** lista suas permissões: devolve só
> `{ chave: "mestra", aviso: … }`, porque sem chave por sistema a IAM não sabe qual sistema
> perguntar. Confira pelo retorno do `sync` (`criadas`/`atualizadas`/`permissoes_totais`) ou no
> console `/admin`.

Depois disso, quem libera cada tela pra cada pessoa é a **TI**, em *Usuários & Acessos*
no `<IAM_URL>/admin`. Você não precisa (nem deve) pedir SQL pra ninguém.

---

## 5. Aplicar permissão no backend e no front

### Backend: middlewares nomeados, não `if` espalhado
📄 `server/middleware/auth.js` + `server/routes/index.js`

```js
export function requirePermissao(...codigos) {
  return (req, _res, next) => {
    if (!req.user) return next(new ApiError(401, 'Autenticação necessária.'));
    if (!codigos.some((c) => req.user.permissoes.includes(c)))
      return next(new ApiError(403, 'Você não tem permissão para esta ação.'));
    next();
  };
}
export const requireWrite  = requirePermissao('inventario.criar');
export const requireDelete = requirePermissao('inventario.excluir');
```

E uma convenção por método, documentada no agregador de rotas, pra não decidir caso a caso:

```
GET    → <sistema>.acesso  (já exigida pelo authenticate)
POST   → requireWrite
PUT    → requireWrite + requireOwnership(TABELA)
DELETE → requireDelete
```

**"Só o que eu criei"** é uma consulta ao banco, não uma permissão: `requireOwnership`
busca o `CRIADO_POR` do registro e compara com `req.user.id`. Dois detalhes do Inventário
que vale copiar: `inventario.editar.qualquer` passa direto; e registro **legado com
`CRIADO_POR NULL`** só é editável por quem tem o `.qualquer` — sem isso, `null === null`
libera pra todo mundo.

### Front: a UI esconde, o backend decide
📄 `src/context/AuthContext.tsx`

Um contexto traduz as permissões em booleanos de UI, e **nada** é checado por string
espalhada em componente:

```ts
const permissoes = new Set(user?.permissoes ?? []);
const tem = (p: string) => permissoes.has(p);
return {
  tem,
  temTela: (rota) => tem(`inventario.tela:${rota}`),
  canCreate: tem('inventario.criar'),
  canDelete: tem('inventario.excluir'),
  canEdit: (criadoPor) =>
    tem('inventario.editar.qualquer') ||
    (tem('inventario.editar') && criadoPor != null && criadoPor === user?.id),
};
```

A sidebar monta a partir do `temTela(rota)`; grupo sem nenhum filho visível desaparece
inteiro. Negar no console → some no próximo F5.

**Esconder botão não é segurança.** Qualquer um chama sua API com `curl`. A UI existe pra
não oferecer o que vai dar 403 — a decisão é sempre do backend, que já revalidou tudo.

---

## 6. Escopo — só se a pessoa vê *parte* dos dados

Pule se o seu sistema não filtra dados por pessoa.

O `/resolve` traz `escopos: [{tipo, valor}]` e `global`. Tipos:
`GLOBAL | COORDENADOR | SUPERVISOR | EQUIPE | PROJETO`. Vários escopos combinam com **OR**.

Use **um helper único** para toda query — a função existe pronta na IAM
(`src/lib/acesso.cjs`, `montarFiltroEscopo`), copie-a em vez de reimplementar por tela:

```js
const MAPA = { COORDENADOR: 'COORDENADOR', SUPERVISOR: 'SUPERVISOR', EQUIPE: 'EQUIPE', PROJETO: 'PROJETO' };
const { clause, params } = montarFiltroEscopo(req.user.escopos, MAPA);
// SELECT ... WHERE <suas condições> AND ${clause}   ← e faça o bind de cada params[]
```

Duas regras que são de segurança, não de conveniência:

- **Sem nenhum escopo → `1=0`** (não vê nada), nunca `1=1`. Fail-safe: um cadastro
  incompleto resulta em tela vazia, não em dado de todo mundo.
- **O escopo vem do `req.user`**, que veio do `/resolve`. Nunca de `req.query`/`req.body` —
  isso é o cliente escolhendo o que pode ver.

Detalhe: `COORDENADOR`/`SUPERVISOR` têm o **nome** da pessoa como valor (casa com a coluna
homônima nos seus dados); `EQUIPE`/`PROJETO` têm o **código**.

---

## 7. Logout de verdade

Apagar o `localStorage` **não encerra a sessão** — quem tiver uma cópia do token (extensão,
log de proxy, máquina compartilhada) entra com ela até o `exp`. É preciso revogar na IAM:

```js
export async function logout(req, res) {
  invalidateSessionCache(req.token);            // tira do SEU cache de /resolve também
  try {
    await iamLogout(req.token);
  } catch (err) {
    if (err.status === 401) return res.json({ ok: true });   // já estava morto = mesmo fim
    if (err.status >= 500)  return res.json({ ok: false });  // ⚠ a sessão CONTINUA de pé
    throw err;
  }
  res.json({ ok: true });
}
```

**O `503` é o caso que importa.** A IAM não gravou a revogação: o token ainda vale. Limpe a
sessão local do mesmo jeito (naquele navegador ninguém segue logado), mas **não diga "você
saiu"** — devolva `ok: false` e avise que o encerramento não foi confirmado. Dizer que saiu
quando o token segue valendo é pior que não ter logout, porque a pessoa deixa de tomar
providência (trocar a senha, chamar a TI).

E não esqueça o `invalidateSessionCache`: sem ele, seu próprio cache de 30 s continua
respondendo "autorizado" depois do logout.

---

## 8. Primeiro acesso (senha provisória)

O login devolve `senha_provisoria: true` quando a TI criou a conta e a pessoa nunca trocou
a senha. **Bloqueie o sistema** até ela concluir — senão a senha provisória, que foi
passada por WhatsApp, vira a senha permanente.

```ts
const { token, usuario, senhaProvisoria } = await api.login({ login, senha });
setAuthToken(token);
setPrecisaOnboarding(senhaProvisoria);   // o App mostra o form de 1º acesso, não as telas
```

O form coleta nova senha + telefone + e-mail e chama `POST /api/auth/onboarding` (com o
Bearer, via `verifyTokenOnly`). Nunca logue a senha nova — audite só o fato de o onboarding
ter acontecido.

---

## 9. Foto de perfil

A IAM **não** guarda foto. Existe um resolvedor único por nome, com CORS liberado:

```html
<img src="{IAM_URL}/api/foto/{nome}" onerror="/* cai nas iniciais */">
```

Ele resolve `upload do usuário → Unico People` e responde `302` direto pro Blob (rápido).
Use o `NOME` **que vem no token**, sem alterar: o casamento é por nome normalizado, e um
nome editado no seu lado não acha a foto. Detalhes em [UNICO-PEOPLE-FOTOS.md](UNICO-PEOPLE-FOTOS.md) §7.

---

## 10. Checklist

**Infra**
- [ ] `IAM_URL`, `JWT_SECRET` (idêntico ao da IAM) e `IAM_REGISTRY_KEY` no `.env`; nada cravado no código
- [ ] Nenhuma tabela de login/senha no seu banco; `CRIADO_POR` guarda o `sub`
- [ ] Cliente HTTP único pra IAM, **com timeout**, erro de rede virando `503`

**Login**
- [ ] `POST /api/auth/login` do seu backend repassa pra IAM (front não fala com ela)
- [ ] Rate limit **só** na rota de login
- [ ] Resposta filtrada (`usuarioPublico`) — CPF não vai pro front
- [ ] Os desfechos auditados: sucesso, recusa, `INATIVO`, IAM fora do ar
- [ ] `403 INATIVO` mostra a mensagem da IAM ("procure a TI")

**Token**
- [ ] `jwt.verify(..., { algorithms: ['HS256'] })`
- [ ] Autorização pelo **`/resolve`**, nunca pelas permissões do token
- [ ] Cache de `/resolve` com TTL curto e **`forcar` em todo método ≠ GET**
- [ ] `<sistema>.acesso` exigida no middleware → `403` com mensagem clara
- [ ] IAM fora do ar sobe como `503`, **não** como `401`
- [ ] `verifyTokenOnly` (só assinatura) em logout e onboarding

**Permissões**
- [ ] Telas e ações auto-registradas via `/api/registry/sync`, **`modo: "merge"`**
- [ ] Manifesto **derivado** da navegação, com dry-run antes do `--apply`
- [ ] Backend: middlewares nomeados por permissão; convenção por método documentada
- [ ] Front: um contexto traduz permissão → booleano; UI só esconde
- [ ] Escopo (se houver) por helper único, lido do `req.user`, `1=0` quando vazio

**Sessão**
- [ ] Logout chama a IAM; `503` → limpa local mas **não** diz "você saiu"
- [ ] `invalidateSessionCache` no logout
- [ ] `senha_provisoria` bloqueia o sistema até o onboarding

---

## Mapa de onde copiar (Inventário de TI)

| Peça | Arquivo |
|---|---|
| Cliente HTTP da IAM | `server/lib/iamClient.js` |
| Middleware (verify + resolve + cache + permissões + ownership) | `server/middleware/auth.js` |
| Login/logout/onboarding + auditoria | `server/controllers/authController.js` |
| Convenção de autorização por método | `server/routes/index.js` |
| Auto-registro (manifesto derivado + dry-run) | `server/scripts/iam/registrar.js` |
| Espelho de usuários pra FK | `server/scripts/iam/02-mapear-usuarios.js` |
| Permissão no front | `src/context/AuthContext.tsx` |
| Menu por tela liberada | `src/components/layout/Sidebar.tsx` |
| Envs comentadas | `.env.example` |

**Na IAM:** contrato dos endpoints em [INTEGRACAO.md](INTEGRACAO.md) · helper de escopo em
[src/lib/acesso.cjs](src/lib/acesso.cjs) · modelo de dados em
[ESCOPO_IAM_LARSIL.md](ESCOPO_IAM_LARSIL.md) · console da TI em `<IAM_URL>/admin`.
