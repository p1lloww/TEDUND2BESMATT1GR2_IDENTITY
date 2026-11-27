package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.persistence.PasswordTokenPurpose;
import br.edu.ucsal.as.scea.shared.audit.AuditEvent;
import br.edu.ucsal.as.scea.shared.audit.OperationType;
import br.edu.ucsal.as.scea.shared.mail.EmailMessage;
import br.edu.ucsal.as.scea.shared.mail.EmailSender;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** E-mail of the password links, sent after the commit (RN029, D25), with the SMTP replaced by a mock. */
@ExtendWith(MockitoExtension.class)
class PasswordLinkMailerTest {

    private static final Instant NOW = Instant.parse("2026-10-10T12:00:00Z");
    private static final UUID ACCOUNT_ID = UUID.randomUUID();
    private static final String TOKEN = "tokenDeTeste_123-abc";

    @Mock
    private EmailSender emailSender;
    @Mock
    private ApplicationEventPublisher events;

    private PasswordLinkMailer mailer;

    @BeforeEach
    void setUp() {
        // The trailing slash of the configuration does not double in the link.
        mailer = new PasswordLinkMailer(emailSender, events, Clock.fixed(NOW, ZoneOffset.UTC), "https://scea.ucsal.br/ ");
    }

    @Test
    void invitationGoesToTheProfessorWithTheLinkAndIsAudited() {
        when(emailSender.send(any())).thenReturn(true);

        mailer.on(new PasswordLinkRequested(ACCOUNT_ID, "ana@ucsal.br", PasswordTokenPurpose.INVITE, TOKEN, false,
                new PasswordLinkDelivery()));

        ArgumentCaptor<EmailMessage> message = ArgumentCaptor.forClass(EmailMessage.class);
        verify(emailSender).send(message.capture());
        assertThat(message.getValue().to()).isEqualTo("ana@ucsal.br");
        assertThat(message.getValue().subject()).contains("Convite");
        assertThat(message.getValue().body())
                .contains("https://scea.ucsal.br/set-password?token=" + TOKEN)
                .contains("48 horas");

        AuditEvent audit = audit();
        assertThat(audit.operationType()).isEqualTo(OperationType.AUTHENTICATION);
        assertThat(audit.userId()).isNull();
        assertThat(audit.entityId()).isEqualTo(ACCOUNT_ID);
        assertThat(audit.newValues())
                .containsEntry("result", "LINK_SENT")
                .containsEntry("purpose", "INVITE")
                .containsEntry("email", "ana@ucsal.br");
        assertThat(audit.toString()).doesNotContain(TOKEN);
    }

    @Test
    void failedSendingIsAuditedWithoutTheToken() {
        // RN029: the registration stays; the audit log tells the administrator to resend the invitation.
        when(emailSender.send(any())).thenReturn(false);

        mailer.on(new PasswordLinkRequested(ACCOUNT_ID, "ana@ucsal.br", PasswordTokenPurpose.INVITE, TOKEN, false,
                new PasswordLinkDelivery()));

        AuditEvent audit = audit();
        assertThat(audit.newValues()).containsEntry("result", "LINK_NOT_SENT");
        assertThat(audit.toString()).doesNotContain(TOKEN);
    }

    @Test
    void deliveryStartsAsNotSent() {
        assertThat(new PasswordLinkDelivery().wasSent()).isFalse();
    }

    @Test
    void successfulSendingIsRecordedInTheDeliveryOfTheRequest() {
        // IDA-11: the caller reads this after the commit, to tell the administrator the e-mail left.
        when(emailSender.send(any())).thenReturn(true);
        PasswordLinkDelivery delivery = new PasswordLinkDelivery();

        mailer.on(new PasswordLinkRequested(ACCOUNT_ID, "ana@ucsal.br", PasswordTokenPurpose.INVITE, TOKEN, false, delivery));

        assertThat(delivery.wasSent()).isTrue();
    }

    @Test
    void failedSendingIsRecordedInTheDeliveryAndTheRequestIsStillAudited() {
        // RN029: a failure is reported, not thrown; nothing is undone.
        when(emailSender.send(any())).thenReturn(false);
        PasswordLinkDelivery delivery = new PasswordLinkDelivery();

        mailer.on(new PasswordLinkRequested(ACCOUNT_ID, "ana@ucsal.br", PasswordTokenPurpose.INVITE, TOKEN, false, delivery));

        assertThat(delivery.wasSent()).isFalse();
        assertThat(audit().newValues()).containsEntry("result", "LINK_NOT_SENT");
    }

    @Test
    void ownerRequestAlsoRecordsTheOutcome() {
        when(emailSender.send(any())).thenReturn(true);
        PasswordLinkDelivery delivery = new PasswordLinkDelivery();

        mailer.onOwnerRequest(new PasswordLinkRequested(ACCOUNT_ID, "ana@ucsal.br", PasswordTokenPurpose.RESET, TOKEN, true, delivery));

        assertThat(delivery.wasSent()).isTrue();
    }

    @Test
    void resetLinkSaysItLastsOneHour() {
        when(emailSender.send(any())).thenReturn(true);

        mailer.on(new PasswordLinkRequested(ACCOUNT_ID, "ana@ucsal.br", PasswordTokenPurpose.RESET, TOKEN, false,
                new PasswordLinkDelivery()));

        ArgumentCaptor<EmailMessage> message = ArgumentCaptor.forClass(EmailMessage.class);
        verify(emailSender).send(message.capture());
        assertThat(message.getValue().subject()).contains("redefinição");
        assertThat(message.getValue().body()).contains("1 hora").contains("set-password?token=" + TOKEN);
    }

    private AuditEvent audit() {
        ArgumentCaptor<AuditEvent> audit = ArgumentCaptor.forClass(AuditEvent.class);
        verify(events).publishEvent(audit.capture());
        return audit.getValue();
    }
}
