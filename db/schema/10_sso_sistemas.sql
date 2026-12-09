-- ════════════════════════════════════════════════════════════════════════════
-- Login único (SSO) — URLs de produção dos portais + sistema FINANCEIRO no catálogo.
-- PREPARADO, NÃO EXECUTADO (09/12/2026). Rodar só com ordem do Eduardo.
-- ════════════════════════════════════════════════════════════════════════════
-- O GET /api/sso/meus-sistemas só mostra sistema com URL utilizável (em produção: https e sem
-- localhost). Hoje FACILITIES, PCP e FROTAS estão sem URL e CONTROLADORIA está com localhost.
-- Só preenche URL que está VAZIA ou em localhost — não sobrescreve URL de produção já cadastrada.
-- Obs.: URL_BASE aqui é só cadastro/catálogo (e reserva em dev). Em PRODUÇÃO o destino do login único
-- vem SÓ da env SSO_URL_<CODIGO> no IAM (o registry consegue gravar URL_BASE, então o SSO não confia nela).
-- O registry não grava mais url_base local em produção nem apaga a URL num sync sem url_base.
--
-- FINANCEIRO: cria o sistema + a permissão de entrada financeiro.acesso (sem dar a ninguém).
-- Quem entra é liberado pela TI no console (/admin → Usuários & Acessos → CONCEDER financeiro.acesso).
-- Se o portal Financeiro se auto-registrar depois, o registry só atualiza estas linhas.
--
-- Idempotente. Tudo numa transação: qualquer erro desfaz.
-- ════════════════════════════════════════════════════════════════════════════

SET XACT_ABORT ON;
BEGIN TRAN;

IF OBJECT_ID('iam.IAM_SISTEMAS', 'U') IS NULL OR OBJECT_ID('iam.IAM_PERMISSOES', 'U') IS NULL
    THROW 50001, 'Tabelas do IAM não encontradas (iam.IAM_SISTEMAS / iam.IAM_PERMISSOES).', 1;

IF EXISTS (SELECT 1 FROM (VALUES ('CONTROLADORIA'), ('FACILITIES'), ('PCP'), ('FROTAS')) v(c)
            WHERE NOT EXISTS (SELECT 1 FROM iam.IAM_SISTEMAS s WHERE s.CODIGO = v.c))
    THROW 50002, 'Algum dos sistemas CONTROLADORIA/FACILITIES/PCP/FROTAS não está cadastrado. Nada foi alterado.', 1;

-- ── URLs de produção (só onde está vazio ou localhost) ──────────────────────
UPDATE s SET URL_BASE = v.url
  FROM iam.IAM_SISTEMAS s
  JOIN (VALUES
        ('CONTROLADORIA', N'https://mcp-financeiro-production-2fb5.up.railway.app'),
        ('FACILITIES',    N'https://portalfacilities.up.railway.app'),
        ('PCP',           N'https://gestao.up.railway.app'),
        ('FROTAS',        N'https://centralfrotas-larsil.up.railway.app')
       ) v(cod, url) ON v.cod = s.CODIGO
 WHERE s.URL_BASE IS NULL OR LTRIM(RTRIM(s.URL_BASE)) = N''
    OR s.URL_BASE LIKE N'http://localhost%' OR s.URL_BASE LIKE N'http://127.0.0.1%';

-- ── Sistema FINANCEIRO + permissão de entrada ───────────────────────────────
IF NOT EXISTS (SELECT 1 FROM iam.IAM_SISTEMAS WHERE CODIGO = 'FINANCEIRO')
    INSERT INTO iam.IAM_SISTEMAS (CODIGO, NOME, URL_BASE, EXIGE_TREINAMENTO, ATIVO)
    VALUES ('FINANCEIRO', N'Portal Financeiro', N'https://mcp-financeiro-production-2fb5.up.railway.app/financeiro', 0, 1);

IF NOT EXISTS (SELECT 1 FROM iam.IAM_PERMISSOES WHERE CODIGO = 'financeiro.acesso')
    INSERT INTO iam.IAM_PERMISSOES (CODIGO, SISTEMA_CODIGO, DESCRICAO)
    VALUES ('financeiro.acesso', 'FINANCEIRO', N'Entrar no Portal Financeiro');

COMMIT;
GO

-- ── Conferência ─────────────────────────────────────────────────────────────
SELECT s.CODIGO, s.NOME, s.URL_BASE, s.ATIVO,
       (SELECT COUNT(*) FROM iam.IAM_PERMISSOES p WHERE p.CODIGO = LOWER(s.CODIGO) + '.acesso') AS TEM_PERMISSAO_ACESSO
  FROM iam.IAM_SISTEMAS s
 WHERE s.CODIGO IN ('CONTROLADORIA', 'FACILITIES', 'PCP', 'FROTAS', 'PORTALPCP', 'FINANCEIRO')
 ORDER BY s.CODIGO;
