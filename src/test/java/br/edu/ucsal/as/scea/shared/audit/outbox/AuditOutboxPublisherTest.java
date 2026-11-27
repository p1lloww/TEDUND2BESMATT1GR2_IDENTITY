package br.edu.ucsal.as.scea.shared.audit.outbox;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.amqp.AmqpConnectException;
import org.springframework.amqp.core.Message;
import org.springframework.amqp.rabbit.connection.CorrelationData;
import org.springframework.amqp.rabbit.core.RabbitTemplate;

/** RabbitMQ off the air (EST-06): nothing is marked as sent and the order is kept for the next round. */
@ExtendWith(MockitoExtension.class)
class AuditOutboxPublisherTest {

    private static final Instant NOW = Instant.parse("2026-11-27T12:00:00Z");

    @Mock
    private AuditOutboxRepository outbox;
    @Mock
    private RabbitTemplate rabbit;

    @Test
    void rabbitOffTheAirLeavesTheEventsPendingAndStopsTheRound() {
        AuditOutboxEntry first = entry();
        AuditOutboxEntry second = entry();
        when(outbox.lockPending(anyInt())).thenReturn(List.of(first, second));
        doThrow(new AmqpConnectException(new java.net.ConnectException("Connection refused")))
                .when(rabbit).send(eq(AuditOutboxPublisher.EXCHANGE), anyString(), any(Message.class), any(CorrelationData.class));

        new AuditOutboxPublisher(outbox, rabbit, Clock.fixed(NOW, ZoneOffset.UTC)).publishPending();

        assertThat(first.getSentAt()).isNull();
        assertThat(second.getSentAt()).isNull();
        // The first failure stops the round: the second is not even tried, so the order is kept.
        verify(rabbit, times(1)).send(anyString(), anyString(), any(Message.class), any(CorrelationData.class));
    }

    private static AuditOutboxEntry entry() {
        return new AuditOutboxEntry(UUID.randomUUID(), "identity.UserAccount", "{}", NOW);
    }
}
