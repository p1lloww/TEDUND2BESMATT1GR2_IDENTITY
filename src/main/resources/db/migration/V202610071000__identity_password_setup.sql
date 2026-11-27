-- Módulo identity (Identidade e Acesso): senha definida pelo próprio docente, por link enviado por e-mail.
-- D25 · RF048 · RF049 · RF050 · RN026 · RN029 · RNF026.
-- Substitui a senha temporária da D15. A migration de criação (V202610051701) já foi aplicada
-- e não é editada, para não quebrar o checksum do Flyway.

-- A conta nasce sem senha e só autentica depois que o docente a define pelo convite (RF048).
ALTER TABLE identity_user_account ALTER COLUMN password_hash DROP NOT NULL;
ALTER TABLE identity_user_account DROP COLUMN must_change_password;

-- Tokens dos links de convite e de redefinição de senha (RN026).
CREATE TABLE identity_password_token (
                                         id           uuid        NOT NULL,
                                         account_id   uuid        NOT NULL,
                                         purpose      varchar(10) NOT NULL,                    -- INVITE (48 h) ou RESET (1 h)
                                         token_hash   char(64)    NOT NULL,                    -- SHA-256 em hexadecimal, nunca o token (RN026)
                                         expires_at   timestamptz NOT NULL,
                                         used_at      timestamptz,                             -- preenchido quando a senha é definida
                                         revoked_at   timestamptz,                             -- preenchido quando um link novo invalida este
                                         created_at   timestamptz NOT NULL,
                                         CONSTRAINT pk_identity_password_token PRIMARY KEY (id),
                                         CONSTRAINT fk_identity_password_token_account FOREIGN KEY (account_id) REFERENCES identity_user_account (id),
                                         CONSTRAINT uq_identity_password_token_token_hash UNIQUE (token_hash),
                                         CONSTRAINT ck_identity_password_token_purpose CHECK (purpose IN ('INVITE', 'RESET')),
                                         CONSTRAINT ck_identity_password_token_expires_at CHECK (expires_at > created_at),
    -- Uso único: um token não pode ser usado e revogado ao mesmo tempo.
                                         CONSTRAINT ck_identity_password_token_single_end CHECK (used_at IS NULL OR revoked_at IS NULL)
);
-- Busca dos tokens pendentes da conta, para invalidá-los quando um link novo é gerado.
CREATE INDEX ix_identity_password_token_account_id ON identity_password_token (account_id);
