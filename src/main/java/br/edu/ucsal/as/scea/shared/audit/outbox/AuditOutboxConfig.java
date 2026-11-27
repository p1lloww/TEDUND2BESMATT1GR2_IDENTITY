package br.edu.ucsal.as.scea.shared.audit.outbox;

import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;

/** Turns on the scheduled task of the {@link AuditOutboxPublisher} (EST-06). */
@Configuration
@EnableScheduling
class AuditOutboxConfig {
}
