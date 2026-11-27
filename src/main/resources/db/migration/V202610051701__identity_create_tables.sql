-- Módulo identity (Identidade e Acesso): conta de acesso e perfis.
-- GES-05 · RNF026 · D15 · D16 · D21.
-- professor_id é só o id do docente (módulo academic), sem FK (D16).

CREATE TABLE identity_user_account (
                                       id                   uuid         NOT NULL,
                                       professor_id         uuid,                                   -- vazio no admin inicial (D15)
                                       login                varchar(254) NOT NULL,                  -- cópia do e-mail do docente (RN027)
                                       password_hash        varchar(100) NOT NULL,                  -- hash BCrypt, nunca o texto puro (RN026)
                                       must_change_password boolean      NOT NULL,                  -- troca obrigatória no primeiro acesso (RF048)
                                       status               varchar(10)  NOT NULL,                  -- docente inativo não autentica (RN028)
                                       created_at           timestamptz  NOT NULL,
                                       CONSTRAINT pk_identity_user_account PRIMARY KEY (id),
    -- UNIQUE aceita vários NULL: só uma conta por docente, e vários admins sem docente.
                                       CONSTRAINT uq_identity_user_account_professor_id UNIQUE (professor_id),
                                       CONSTRAINT ck_identity_user_account_status CHECK (status IN ('ACTIVE', 'INACTIVE'))
);
-- Login único sem diferenciar maiúsculas de minúsculas (RN027).
CREATE UNIQUE INDEX uq_identity_user_account_login ON identity_user_account (lower(login));

-- Perfis acumuláveis (RF002, D04).
CREATE TABLE identity_user_account_role (
                                            account_id uuid        NOT NULL,
                                            role       varchar(20) NOT NULL,
                                            CONSTRAINT pk_identity_user_account_role PRIMARY KEY (account_id, role),
                                            CONSTRAINT fk_identity_user_account_role_account FOREIGN KEY (account_id) REFERENCES identity_user_account (id),
                                            CONSTRAINT ck_identity_user_account_role_role CHECK (role IN ('ADMIN', 'COLLABORATOR', 'USER'))
);