-- Módulo identity: logout e revogação dos tokens de login no servidor (IDA-04, RF003, RNF014).
-- O token (JWT, IDA-02) leva a versão da conta no claim "ver". Cada requisição confere essa versão
-- com a do banco; o logout soma 1 e todos os tokens anteriores da conta deixam de valer.
-- Contas já existentes começam na versão 0.

ALTER TABLE identity_user_account ADD COLUMN token_version integer NOT NULL DEFAULT 0;
ALTER TABLE identity_user_account ADD CONSTRAINT ck_identity_user_account_token_version CHECK (token_version >= 0);
