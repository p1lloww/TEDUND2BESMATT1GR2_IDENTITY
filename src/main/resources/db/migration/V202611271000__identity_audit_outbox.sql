-- Outbox de auditoria do identity-service (IDA-05 · D08 · D48), igual à do academic-service (EST-06).
-- O evento de auditoria é gravado aqui NA MESMA TRANSAÇÃO da operação: ou ficam os dois, ou nenhum (D08).
-- Uma tarefa agendada publica na exchange scea.audit e preenche sent_at quando o RabbitMQ confirma.
-- O id é o eventId da mensagem, que vira o id do log no audit-service (entrega repetida não duplica, AUD-02).

CREATE TABLE audit_outbox (
                              id          uuid         NOT NULL,
                              routing_key varchar(150) NOT NULL,                  -- "<serviço>.<Entidade>", ex.: identity.UserAccount
                              payload     jsonb        NOT NULL,                  -- a mensagem do contrato do AUD-02
                              created_at  timestamptz  NOT NULL,
                              sent_at     timestamptz,                            -- vazio enquanto não foi confirmado pelo RabbitMQ
                              CONSTRAINT pk_audit_outbox PRIMARY KEY (id)
);
-- Só os que faltam enviar, na ordem em que aconteceram.
CREATE INDEX ix_audit_outbox_pending ON audit_outbox (created_at) WHERE sent_at IS NULL;
