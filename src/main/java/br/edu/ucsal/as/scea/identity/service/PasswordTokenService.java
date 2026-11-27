package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.persistence.PasswordToken;
import br.edu.ucsal.as.scea.identity.persistence.PasswordTokenPurpose;
import br.edu.ucsal.as.scea.identity.persistence.PasswordTokenRepository;
import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import br.edu.ucsal.as.scea.identity.service.dto.DefinePasswordRequest;
import br.edu.ucsal.as.scea.shared.audit.AuditEvent;
import br.edu.ucsal.as.scea.shared.audit.OperationType;
import br.edu.ucsal.as.scea.shared.exception.BusinessRuleException;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;

/**
 * Links to define the password, by invitation (IDA-07) or reset (IDA-09) (RF048, RN026, D25).
 *
 * <p>The token is 32 random bytes in Base64URL, sent only in the e-mail; the database keeps its
 * SHA-256. A SHA-256 is enough here (unlike passwords, which use BCrypt): the token has 256 bits
 * of randomness, so it cannot be guessed from the hash. A new link revokes the open ones.
 */
@Service
public class PasswordTokenService {

    private static final int TOKEN_BYTES = 32;
    /** BCrypt reads at most 72 bytes and Spring refuses longer passwords (RNF009). */
    private static final int MAX_PASSWORD_BYTES = 72;

    private final PasswordTokenRepository tokens;
    private final UserAccountRepository accounts;
    private final PasswordEncoder passwordEncoder;
    private final ApplicationEventPublisher events;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    PasswordTokenService(PasswordTokenRepository tokens, UserAccountRepository accounts, PasswordEncoder passwordEncoder,
                         ApplicationEventPublisher events, Clock clock) {
        this.tokens = tokens;
        this.accounts = accounts;
        this.passwordEncoder = passwordEncoder;
        this.events = events;
        this.clock = clock;
    }

    /**
     * Creates a link for the account, revoking the open ones (RN026), and schedules the e-mail for
     * after the commit of the caller's transaction (RN029). An inactive account gets no link (RN028).
     *
     * @return where the outcome of the e-mail will be recorded once it leaves: the caller reads it
     *     after its transaction ends (IDA-11)
     */
    PasswordLinkDelivery issue(UserAccount account, PasswordTokenPurpose purpose) {
        return issue(account, purpose, false);
    }

    /**
     * Same as {@link #issue(UserAccount, PasswordTokenPurpose)}, telling whether the link was asked
     * by the person in "forgot my password": that e-mail leaves off the request thread (IDA-10, D34).
     */
    PasswordLinkDelivery issue(UserAccount account, PasswordTokenPurpose purpose, boolean requestedByOwner) {
        if (!account.isActive()) {
            throw new IllegalStateException("Inactive account gets no password link (RN028)");
        }
        Instant now = clock.instant();
        revokeOpen(account.getId(), now);
        String token = newToken();
        tokens.save(new PasswordToken(account.getId(), purpose, hash(token), now));
        PasswordLinkDelivery delivery = new PasswordLinkDelivery();
        events.publishEvent(new PasswordLinkRequested(account.getId(), account.getLogin(), purpose, token,
                requestedByOwner, delivery));
        return delivery;
    }

    /** Invalidates every link of the account not used yet (login changed, account deactivated). */
    void revokeOpen(UUID accountId) {
        revokeOpen(accountId, clock.instant());
    }

    /**
     * Defines the password through the link (RF048). Refuses a token that does not exist, expired,
     * was used or revoked, or whose account was deactivated, always with the same message. The
     * token becomes used and the event goes to the audit log, without the token or the password.
     */
    @Transactional
    public void definePassword(DefinePasswordRequest request) {
        if (request.newPassword().getBytes(StandardCharsets.UTF_8).length > MAX_PASSWORD_BYTES) {
            throw new BusinessRuleException("newPassword",
                    "A senha é longa demais. Use no máximo 72 caracteres sem acento.");
        }
        Instant now = clock.instant();
        PasswordToken token = tokens.findByTokenHash(hash(request.token()))
                .orElseThrow(PasswordTokenService::invalidLink);
        UserAccount account = accounts.findById(token.getAccountId())
                .filter(UserAccount::isActive)
                .orElseThrow(PasswordTokenService::invalidLink);

        token.use(now);
        account.definePassword(passwordEncoder.encode(request.newPassword()));
        revokeOpen(account.getId(), now);

        events.publishEvent(new AuditEvent(account.getId(), now, OperationType.AUTHENTICATION,
                AuthService.ENTITY_TYPE, account.getId(), Map.of(),
                Map.of("result", "PASSWORD_DEFINED", "purpose", token.getPurpose().name())));
    }

    private void revokeOpen(UUID accountId, Instant now) {
        tokens.findOpenByAccountId(accountId).forEach(open -> open.revoke(now));
    }

    private String newToken() {
        byte[] bytes = new byte[TOKEN_BYTES];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** SHA-256 in lowercase hexadecimal, as stored in {@code token_hash}. */
    static String hash(String token) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is always available in the JDK", e);
        }
    }

    private static BusinessRuleException invalidLink() {
        return new BusinessRuleException("token", PasswordToken.INVALID_LINK);
    }
}
