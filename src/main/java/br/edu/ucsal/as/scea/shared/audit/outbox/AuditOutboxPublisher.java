package br.edu.ucsal.as.scea.shared.audit.outbox;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.amqp.core.Message;
import org.springframework.amqp.core.MessageDeliveryMode;
import org.springframework.amqp.core.MessageProperties;
import org.springframework.amqp.rabbit.connection.CorrelationData;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Sends the outbox to RabbitMQ, apart from the requests (EST-06, D48):
 *
 * <pre>
 * every 2 s ──▶ the oldest events not sent (locked) ──▶ publish on scea.audit with the routing key
 *                 ├─ RabbitMQ confirmed AND delivered to a queue ──▶ sent_at = now
 *                 └─ off the air / no confirmation / no queue to take it ──▶ stop; the same events next time
 * </pre>
 *
 * <p>At least once: if the service stops between the confirmation and the commit of {@code sent_at}, the event is
 * sent again, and the audit-service records it once by its id (AUD-02). Never at most once: a message without a
 * queue (e.g. before the audit-service ever declared it) is not taken as sent.
 */
@Component
class AuditOutboxPublisher {

    static final String EXCHANGE = "scea.audit";
    private static final int BATCH = 100;
    private static final long CONFIRM_SECONDS = 5;

    private static final Logger log = LoggerFactory.getLogger(AuditOutboxPublisher.class);

    private final AuditOutboxRepository outbox;
    private final RabbitTemplate rabbit;
    private final Clock clock;

    AuditOutboxPublisher(AuditOutboxRepository outbox, RabbitTemplate rabbit, Clock clock) {
        this.outbox = outbox;
        this.rabbit = rabbit;
        this.clock = clock;
    }

    @Scheduled(fixedDelayString = "${scea.audit.outbox.delay:PT2S}", initialDelayString = "${scea.audit.outbox.delay:PT2S}")
    @Transactional
    public void publishPending() {
        List<AuditOutboxEntry> pending = outbox.lockPending(BATCH);
        int sent = 0;
        for (AuditOutboxEntry entry : pending) {
            if (!send(entry)) {
                break; // keep the order: the rest waits for the next round
            }
            entry.markSent(clock.instant());
            sent++;
        }
        if (sent > 0) {
            log.info("Audit outbox: {} event(s) sent to {}", sent, EXCHANGE);
        }
    }

    /** {@code true} only when RabbitMQ confirmed the event and a queue took it. */
    private boolean send(AuditOutboxEntry entry) {
        MessageProperties properties = new MessageProperties();
        properties.setContentType(MessageProperties.CONTENT_TYPE_JSON);
        properties.setDeliveryMode(MessageDeliveryMode.PERSISTENT);
        properties.setMessageId(entry.getId().toString());
        Message message = new Message(entry.getPayload().getBytes(StandardCharsets.UTF_8), properties);
        CorrelationData correlation = new CorrelationData(entry.getId().toString());
        try {
            rabbit.send(EXCHANGE, entry.getRoutingKey(), message, correlation);
            CorrelationData.Confirm confirm = correlation.getFuture().get(CONFIRM_SECONDS, TimeUnit.SECONDS);
            if (!confirm.ack()) {
                log.warn("Audit event {} not confirmed by RabbitMQ ({}); it will be sent again", entry.getId(), confirm.reason());
                return false;
            }
            if (correlation.getReturned() != null) {
                log.warn("Audit event {} reached no queue ({}); it waits for the audit-service", entry.getId(),
                        correlation.getReturned().getReplyText());
                return false;
            }
            return true;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return false;
        } catch (Exception offTheAir) {
            log.warn("Audit event {} not sent, RabbitMQ unavailable: {}; it will be sent again", entry.getId(),
                    offTheAir.toString());
            return false;
        }
    }
}
