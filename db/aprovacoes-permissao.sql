-- ════════════════════════════════════════════════════════════════════════════
-- Permissão da aba APROVAÇÕES do Painel ADM (pedidos de alteração de tela dos portais).
-- NÃO RODAR sem a ordem do Eduardo. Idempotente: pode rodar mais de uma vez.
--
-- Cria iam.aprovacoes.aprovar no sistema IAM e concede por EXCEÇÃO (CONCEDER) por pessoa,
-- não por papel: aprovar alteração em produção é decisão nominal. Quem está em ADMIN_LOGINS
-- (Railway) já aprova mesmo sem esta linha.
--
-- Para tirar o acesso de alguém: DELETE da linha em IAM_USUARIO_PERMISSOES, ou um NEGAR pelo
-- próprio console (aba Usuários > Acessos > sistema Painel ADM). Vale na hora (sem relogin).
-- ════════════════════════════════════════════════════════════════════════════

SET XACT_ABORT ON;
BEGIN TRAN;

-- Checagens: sem o sistema IAM ou sem o Eduardo, nada é gravado.
IF NOT EXISTS (SELECT 1 FROM iam.IAM_SISTEMAS WHERE CODIGO = 'IAM')
    THROW 51001, 'Sistema IAM não existe em iam.IAM_SISTEMAS.', 1;
IF NOT EXISTS (SELECT 1 FROM iam.IAM_USUARIOS WHERE ID = 465 AND LOGIN = 'eduardo.ferreira' AND ATIVO = 1)
    THROW 51002, 'Usuário 465 não é o eduardo.ferreira ativo — conferir antes de rodar.', 1;

-- 1) a permissão
IF NOT EXISTS (SELECT 1 FROM iam.IAM_PERMISSOES WHERE CODIGO = 'iam.aprovacoes.aprovar')
    INSERT INTO iam.IAM_PERMISSOES (CODIGO, SISTEMA_CODIGO, DESCRICAO, GRUPO)
    VALUES ('iam.aprovacoes.aprovar', 'IAM', N'Aprovar alterações de tela dos portais', N'Aprovações');
ELSE
    UPDATE iam.IAM_PERMISSOES
       SET DESCRICAO = N'Aprovar alterações de tela dos portais', GRUPO = N'Aprovações'
     WHERE CODIGO = 'iam.aprovacoes.aprovar';

-- 2) quem aprova — acrescente uma linha por pessoa (ID e LOGIN têm que bater, senão a linha é ignorada)
DECLARE @aprovadores TABLE (ID INT NOT NULL, LOGIN VARCHAR(60) NOT NULL);
INSERT INTO @aprovadores (ID, LOGIN) VALUES
    (465, 'eduardo.ferreira')
    -- Reginaldo: há 3 ativos — confirmar com o Eduardo qual é e descomentar SÓ a linha certa:
    -- ,(373, 'reginaldo.silva')            -- REGINALDO DA SILVA
    -- ,(467, 'reginaldo.junior')           -- REGINALDO MARCOS GONCALVES JUNIOR
    -- ,(662, 'reginaldo.marcos.junior')    -- REGINALDO MARCOS GONCALVES JUNIOR (2º cadastro)
    -- Mais gente no futuro: ,(<ID>, '<login>')
;

-- se alguém tiver NEGAR nesta permissão, a linha fica como está (decisão explícita de alguém)
INSERT INTO iam.IAM_USUARIO_PERMISSOES (USUARIO_ID, PERMISSAO_CODIGO, TIPO, CRIADO_POR)
SELECT u.ID, 'iam.aprovacoes.aprovar', 'CONCEDER', N'script aprovacoes-permissao.sql'
  FROM @aprovadores a
  JOIN iam.IAM_USUARIOS u ON u.ID = a.ID AND u.LOGIN = a.LOGIN AND u.ATIVO = 1
 WHERE NOT EXISTS (SELECT 1 FROM iam.IAM_USUARIO_PERMISSOES x
                    WHERE x.USUARIO_ID = u.ID AND x.PERMISSAO_CODIGO = 'iam.aprovacoes.aprovar');

-- toda pessoa listada tem que ter ficado com a concessão
IF EXISTS (SELECT 1 FROM @aprovadores a
            WHERE NOT EXISTS (SELECT 1 FROM iam.IAM_USUARIO_PERMISSOES x
                               WHERE x.USUARIO_ID = a.ID AND x.PERMISSAO_CODIGO = 'iam.aprovacoes.aprovar' AND x.TIPO = 'CONCEDER'))
    THROW 51003, 'Algum aprovador listado não ficou com a concessão (ID/LOGIN não batem, conta inativa ou NEGAR existente).', 1;

COMMIT;

-- Conferência
SELECT p.CODIGO, p.SISTEMA_CODIGO, p.DESCRICAO, p.GRUPO
  FROM iam.IAM_PERMISSOES p WHERE p.CODIGO = 'iam.aprovacoes.aprovar';

SELECT u.ID, u.LOGIN, u.NOME, x.TIPO, x.CRIADO_EM, x.CRIADO_POR
  FROM iam.IAM_USUARIO_PERMISSOES x
  JOIN iam.IAM_USUARIOS u ON u.ID = x.USUARIO_ID
 WHERE x.PERMISSAO_CODIGO = 'iam.aprovacoes.aprovar'
 ORDER BY u.NOME;
