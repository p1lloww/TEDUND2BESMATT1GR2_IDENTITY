package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.api.LinkDelivery;
import br.edu.ucsal.as.scea.identity.persistence.PasswordTokenPurpose;
import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import br.edu.ucsal.as.scea.identity.service.dto.ForgotPasswordRequest;
import br.edu.ucsal.as.scea.identity.service.dto.PasswordLinkResponse;
import br.edu.ucsal.as.scea.shared.audit.AuditEvent;
import br.edu.ucsal.as.scea.shared.audit.OperationType;
import br.edu.ucsal.as.scea.shared.exception.BusinessRuleException;
import br.edu.ucsal.as.scea.shared.exception.ResourceNotFoundException;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Requests for a password link: the person's own "forgot my password" (RF050) and the
 * administrator's resend of the invitation or reset link (RF049). The link itself is made and
 * e-mailed by {@link PasswordTokenService} and {@link PasswordLinkMailer} (D25, RN026, RN029); the
 * conclusion is audited when the password is defined. The administrator never sees the token or
 * the password.
 */
@Service
public class PasswordResetService {

    static final String INACTIVE_ACCOUNT = "A conta está inativa e não recebe link de senha.";
    static final String RESULT_REQUESTED = "PASSWORD_LINK_REQUESTED";
    /** One "forgot my password" per account in this interval; the others change nothing (IDA-10, D34). */
    static final Duration FORGOT_PASSWORD_INTERVAL = Duration.ofMinutes(1);

    private final UserAccountRepository accounts;
    private final PasswordTokenService passwordTokens;
    private final ApplicationEventPublisher events;
    private final Clock clock;
    private final TransactionTemplate transactions;
    /** Last accepted "forgot my password" of each account. In memory: a restart clears it (D34). */
    private final ConcurrentMap<UUID, Instant> lastForgotPasswordRequests = new ConcurrentHashMap<>();

    PasswordResetService(UserAccountRepository accounts, PasswordTokenService passwordTokens,
                         ApplicationEventPublisher events, Clock clock, TransactionTemplate transactions) {
        this.accounts = accounts;
        this.passwordTokens = passwordTokens;
        this.events = events;
        this.clock = clock;
        this.transactions = transactions;
    }

    /**
     * Sends a reset link when there is an active account with the e-mail (RF050). Returns nothing
     * and never fails for an unknown or inactive account, so the answer is the same in every case
     * and does not reveal which e-mails are registered (RN028, RN029). A repeated request for the
     * same account within {@link #FORGOT_PASSWORD_INTERVAL} gets the same answer and issues nothing,
     * so the link already sent stays valid (IDA-10, D34).
     */
    @Transactional
    public void forgotPassword(ForgotPasswordRequest request) {
        accounts.findByLoginIgnoreCase(request.email().strip())
                .filter(UserAccount::isActive)
                .filter(account -> acceptForgotPasswordRequest(account.getId()))
                .ifPresent(account -> request(account, PasswordTokenPurpose.RESET, null));
    }

    /**
     * Administrator's request (RF049): an account that has not defined the password gets the
     * invitation again, one that has gets a reset link. An inactive account gets none (RN028).
     *
     * <p>The answer says whether the e-mail left (IDA-11). The e-mail is sent after the commit, so
     * the transaction ends first and only then is the outcome read: the commit never waits for the
     * SMTP, and a failed sending changes neither the link nor the audit of the request (RN029).
     *
     * <p>Do not call this inside another transaction: the request would join it, the commit would
     * not have happened yet when the outcome is read, and {@code emailSent} would be {@code false}
     * for an e-mail that leaves right after.
     */
    public PasswordLinkResponse sendLink(UUID accountId, UUID administratorId) {
        IssuedLink issued = transactions.execute(status -> issueFor(accountId, administratorId));
        return new PasswordLinkResponse(issued.purpose(), issued.delivery().wasSent());
    }

    /** Link issued by the administrator's request, with where the outcome of its e-mail will appear. */
    private record IssuedLink(PasswordTokenPurpose purpose, LinkDelivery delivery) {
    }

    private IssuedLink issueFor(UUID accountId, UUID administratorId) {
        UserAccount account = accounts.findById(accountId)
                .orElseThrow(() -> new ResourceNotFoundException("Conta de acesso não encontrada."));
        if (!account.isActive()) {
            throw new BusinessRuleException(INACTIVE_ACCOUNT);
        }
        PasswordTokenPurpose purpose = account.hasPassword() ? PasswordTokenPurpose.RESET : PasswordTokenPurpose.INVITE;
        return new IssuedLink(purpose, request(account, purpose, administratorId));
    }

    /** Registers the request and answers true unless the account made another one within the interval. */
    private boolean acceptForgotPasswordRequest(UUID accountId) {
        Instant now = clock.instant();
        AtomicBoolean accepted = new AtomicBoolean(false);
        lastForgotPasswordRequests.compute(accountId, (id, previous) -> {
            if (previous != null && now.isBefore(previous.plus(FORGOT_PASSWORD_INTERVAL))) {
                return previous;
            }
            accepted.set(true);
            return now;
        });
        return accepted.get();
    }

    /**
     * Issues the link (revoking the open ones) and audits the request, without the token (D25).
     * Returns where the outcome of the e-mail will be recorded (IDA-11).
     */
    private LinkDelivery request(UserAccount account, PasswordTokenPurpose purpose, UUID requestedBy) {
        LinkDelivery delivery = passwordTokens.issue(account, purpose, requestedBy == null);
        events.publishEvent(new AuditEvent(requestedBy, clock.instant(), OperationType.AUTHENTICATION,
                AuthService.ENTITY_TYPE, account.getId(), Map.of(),
                Map.of("result", RESULT_REQUESTED, "purpose", purpose.name(),
                        "requestedBy", requestedBy == null ? "OWNER" : "ADMINISTRATOR")));
        return delivery;
    }
}
