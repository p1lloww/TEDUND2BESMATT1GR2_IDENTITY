/**
 * Outbox of the audit events (EST-06, IDA-05, D08, D48): the {@link br.edu.ucsal.as.scea.shared.audit.AuditEvent}
 * published by the services is written to the table {@code audit_outbox} in the same transaction as the
 * operation, and a scheduled task sends it to the exchange {@code scea.audit}, where the audit-service records it
 * (AUD-02). RabbitMQ off the air neither loses the event nor undoes the operation.
 *
 * <p>The same in every service: only the migration of the table belongs to the service.
 */
package br.edu.ucsal.as.scea.shared.audit.outbox;
