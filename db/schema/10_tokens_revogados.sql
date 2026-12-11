-- ════════════════════════════════════════════════════════════════════════════
-- IAM Larsil — Tokens revogados (logout de verdade)
-- ════════════════════════════════════════════════════════════════════════════
-- Até aqui, "Sair" nos sistemas consumidores só apagava o cookie: o JWT continuava
-- válido até o `exp` (JWT_EXPIRA, hoje 12h). Quem tivesse uma cópia do token — extensão
-- do navegador, log de proxy, máquina compartilhada — entrava de novo depois do logout.
--
-- Esta tabela é a denylist: POST /api/auth/logout grava a linha, e o requireAuth passa
-- a recusar o token. Vale para TODOS os sistemas que consomem a Auth API.
--
-- Guardamos o SHA-256 do token, nunca o token: se a tabela vazar, ninguém ganha sessão.
-- O CHAR(64) é o hash em hexadecimal minúsculo.
--
-- EXPIRA_EM é o `exp` do próprio token. Passado ele, o JWT já não vale por conta própria
-- e a linha não serve mais para nada: a limpeza apaga o que venceu, então a tabela fica
-- do tamanho das sessões vivas (centenas), não do histórico.
--
-- Idempotente: pode rodar mais de uma vez sem erro.
-- ════════════════════════════════════════════════════════════════════════════

IF OBJECT_ID('iam.IAM_TOKENS_REVOGADOS', 'U') IS NULL
BEGIN
    CREATE TABLE iam.IAM_TOKENS_REVOGADOS (
        -- SHA-256 do JWT, em hex minúsculo. É a chave: a consulta do requireAuth é um
        -- seek nela, uma vez por requisição autenticada.
        TOKEN_HASH  CHAR(64)      NOT NULL
            CONSTRAINT PK_IAM_TOKENS_REVOGADOS PRIMARY KEY,

        -- De quem era a sessão (FK lógica p/ IAM_USUARIOS). Serve para a TI derrubar
        -- todas as sessões de uma pessoa e para investigar depois.
        USUARIO_ID  INT           NULL,

        -- O `exp` do token. Depois desta hora a linha é lixo e a limpeza a remove.
        EXPIRA_EM   DATETIME2(0)  NOT NULL,

        -- Por que foi revogado: LOGOUT (a pessoa clicou em Sair) e, no futuro,
        -- TROCA_SENHA ou DESATIVADO_PELA_TI.
        MOTIVO      VARCHAR(30)   NOT NULL
            CONSTRAINT DF_IAM_TOKENS_REV_MOTIVO DEFAULT ('LOGOUT'),

        REVOGADO_EM DATETIME2(0)  NOT NULL
            CONSTRAINT DF_IAM_TOKENS_REV_CRIADO DEFAULT (SYSUTCDATETIME())
    );

    -- A limpeza varre por EXPIRA_EM; sem este índice ela faria scan da tabela toda.
    CREATE INDEX IX_IAM_TOKENS_REV_EXPIRA ON iam.IAM_TOKENS_REVOGADOS (EXPIRA_EM);
END
GO
