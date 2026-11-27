package br.edu.ucsal.as.scea.shared.audit.outbox;

import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

/** The outbox of the audit events (EST-06). */
public interface AuditOutboxRepository extends JpaRepository<AuditOutboxEntry, UUID> {

    /**
     * The oldest events not sent yet, locked for this transaction. {@code SKIP LOCKED}: two instances of the
     * service running the task at once take different events instead of sending the same twice.
     */
    @Query(value = """
            select * from scea.audit_outbox where sent_at is null
            order by created_at limit :limit for update skip locked""", nativeQuery = true)
    List<AuditOutboxEntry> lockPending(int limit);

    long countBySentAtIsNull();
}
