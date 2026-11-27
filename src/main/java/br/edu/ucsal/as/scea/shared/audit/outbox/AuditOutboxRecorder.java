package br.edu.ucsal.as.scea.shared.audit.outbox;

import br.edu.ucsal.as.scea.shared.audit.AuditEvent;
import br.edu.ucsal.as.scea.shared.audit.OperationType;
import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;

/**
 * Listens to the {@link AuditEvent} that the services publish and writes it to the outbox (EST-06, D08). A plain
 * {@code @EventListener} runs in the thread and in the transaction of the publisher: when the operation rolls
 * back, so does the event, and when it commits, the event is there for sure.
 *
 * <p>The row holds the message exactly as the audit-service expects it (contract of the AUD-02).
 */
@Component
class AuditOutboxRecorder {

    private final AuditOutboxRepository outbox;
    private final JsonMapper json;
    private final Clock clock;
    private final String source;
    private final String routingPrefix;

    AuditOutboxRecorder(AuditOutboxRepository outbox, JsonMapper json, Clock clock,
                        @Value("${spring.application.name}") String applicationName) {
        this.outbox = outbox;
        this.json = json;
        this.clock = clock;
        this.source = applicationName;
        // "academic-service" ──▶ "academic", the first part of the routing key "academic.Professor".
        this.routingPrefix = applicationName.replace("-service", "");
    }

    @EventListener
    void on(AuditEvent event) {
        UUID eventId = UUID.randomUUID();
        Message message = new Message(eventId, source, event.userId(), event.occurredAt(), event.operationType(),
                event.entityType(), event.entityId(), event.oldValues(), event.newValues());
        outbox.save(new AuditOutboxEntry(eventId, routingPrefix + "." + event.entityType(),
                json.writeValueAsString(message), clock.instant()));
    }

    /** The audit event as the audit-service reads it (AUD-02, README of TEDUND2BESMATT1GR2_AUDIT). */
    record Message(UUID eventId, String source, UUID userId, Instant occurredAt, OperationType operationType,
                   String entityType, UUID entityId, Map<String, String> oldValues, Map<String, String> newValues) {
    }
}
