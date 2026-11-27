package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.shared.audit.AuditEvent;
import br.edu.ucsal.as.scea.shared.audit.OperationType;
import br.edu.ucsal.as.scea.shared.mail.EmailMessage;
import br.edu.ucsal.as.scea.shared.mail.EmailSender;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

import java.time.Clock;
import java.util.Map;

/**
 * Sends the password links after the commit (RN029, D25): a rolled back registration sends nothing,
 * and a failed sending does not undo the registration. Each attempt goes to the audit log, without
 * the token; a failure is how the administrator learns to resend the invitation (IDA-09).
 *
 * <p>Runs in a new transaction because the caller's one is already committed: the audit event
 * published here needs one to reach listeners bound to the commit (AUD-01).
 *
 * <p>The link of "forgot my password" is sent in another thread, so the response takes the same
 * time whether the account exists or not (RF050, IDA-10, D34). The invitation and the
 * administrator's link stay in the request thread: the caller can still know if the e-mail left,
 * through the {@link PasswordLinkDelivery} of the request (IDA-11).
 */
@Component
class PasswordLinkMailer {

    static final String PASSWORD_PATH = "/set-password?token=";

    private final EmailSender emailSender;
    private final ApplicationEventPublisher events;
    private final Clock clock;
    private final String frontBaseUrl;

    PasswordLinkMailer(EmailSender emailSender, ApplicationEventPublisher events, Clock clock,
                       @Value("${scea.front.base-url}") String frontBaseUrl) {
        this.emailSender = emailSender;
        this.events = events;
        this.clock = clock;
        this.frontBaseUrl = frontBaseUrl.strip().replaceAll("/+$", "");
    }

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, condition = "!#request.requestedByOwner()")
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void on(PasswordLinkRequested request) {
        send(request);
    }

    @Async
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, condition = "#request.requestedByOwner()")
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void onOwnerRequest(PasswordLinkRequested request) {
        send(request);
    }

    private void send(PasswordLinkRequested request) {
        boolean sent = emailSender.send(message(request));
        request.delivery().markSent(sent);
        events.publishEvent(new AuditEvent(null, clock.instant(), OperationType.AUTHENTICATION,
                AuthService.ENTITY_TYPE, request.accountId(), Map.of(),
                Map.of("result", sent ? "LINK_SENT" : "LINK_NOT_SENT",
                        "purpose", request.purpose().name(),
                        "email", request.email())));
    }

    private EmailMessage message(PasswordLinkRequested request) {
        String link = frontBaseUrl + PASSWORD_PATH + request.token();
        return switch (request.purpose()) {
            case INVITE -> new EmailMessage(request.email(), "Convite para o SCEA: defina sua senha", """
                    Olá,

                    Você foi cadastrado no SCEA, o Sistema de Controle de Espaços Acadêmicos.
                    Para acessar, defina sua senha pelo link abaixo. O link vale por 48 horas e só pode ser usado uma vez.

                    %s

                    Seu login é este e-mail. Se o link expirar, peça ao administrador um novo convite.
                    Se você não esperava este e-mail, ignore-o.
                    """.formatted(link));
            case RESET -> new EmailMessage(request.email(), "SCEA: redefinição de senha", """
                    Olá,

                    Recebemos um pedido para redefinir a sua senha no SCEA.
                    Defina a nova senha pelo link abaixo. O link vale por 1 hora e só pode ser usado uma vez.

                    %s

                    Se você não pediu a redefinição, ignore este e-mail: sua senha continua a mesma.
                    """.formatted(link));
        };
    }
}
