package br.edu.ucsal.as.scea.shared.audit.outbox;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/** One audit event waiting to be sent, or already sent, to RabbitMQ (EST-06). */
@Entity
@Table(name = "audit_outbox")
public class AuditOutboxEntry {

    /** The {@code eventId} of the message: the id of the log in the audit-service (AUD-02). */
    @Id
    private UUID id;

    @Column(name = "routing_key", nullable = false, updatable = false, length = 150)
    private String routingKey;

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(name = "payload", nullable = false, updatable = false, columnDefinition = "jsonb")
    private String payload;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "sent_at")
    private Instant sentAt;

    protected AuditOutboxEntry() {
    }

    AuditOutboxEntry(UUID id, String routingKey, String payload, Instant createdAt) {
        this.id = Objects.requireNonNull(id, "id");
        this.routingKey = Objects.requireNonNull(routingKey, "routingKey");
        this.payload = Objects.requireNonNull(payload, "payload");
        this.createdAt = Objects.requireNonNull(createdAt, "createdAt");
    }

    /** RabbitMQ confirmed the event reached a queue: it is not sent again. */
    void markSent(Instant at) {
        this.sentAt = at;
    }

    public UUID getId() {
        return id;
    }

    public String getRoutingKey() {
        return routingKey;
    }

    public String getPayload() {
        return payload;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getSentAt() {
        return sentAt;
    }
}
