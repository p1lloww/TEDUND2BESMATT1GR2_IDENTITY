package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import br.edu.ucsal.as.scea.identity.service.TokenService.IssuedToken;
import br.edu.ucsal.as.scea.identity.service.dto.LoginRequest;
import br.edu.ucsal.as.scea.identity.service.dto.LoginResponse;
import br.edu.ucsal.as.scea.identity.service.dto.TokenStatusResponse;
import br.edu.ucsal.as.scea.shared.audit.AuditEvent;
import br.edu.ucsal.as.scea.shared.audit.OperationType;
import br.edu.ucsal.as.scea.shared.exception.UnauthenticatedException;
import br.edu.ucsal.as.scea.shared.time.ClockConfig;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.authentication.AccountStatusException;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Login with e-mail and password (RF001, IDA-02).
 *
 * <p>Spring Security checks the credentials against the database (RNF007, RNF008, RNF009); this
 * service issues the token and publishes the audit event of every attempt (RF021). Every failure
 * (unknown e-mail, wrong password, inactive account, pending invitation) gets the same message,
 * so the answer never reveals which e-mails have an account (RF048, RN028, D25).
 *
 * <p>Not transactional on purpose: a failed login throws, and a rollback would also drop the
 * failure event for listeners bound to the commit (AUD-01).
 */
@Service
public class AuthService {

    static final String INVALID_CREDENTIALS = "E-mail ou senha inválidos.";
    static final String SESSION_ENDED = "Sessão encerrada. Faça login novamente.";
    static final String TOKEN_TYPE = "Bearer";
    static final String ENTITY_TYPE = "UserAccount";

    private final AuthenticationManager authenticationManager;
    private final TokenService tokens;
    private final UserAccountRepository accounts;
    private final PasswordEncoder passwordEncoder;
    private final ApplicationEventPublisher events;
    private final Clock clock;
    private final String dummyHash;

    AuthService(AuthenticationManager authenticationManager, TokenService tokens, UserAccountRepository accounts,
                PasswordEncoder passwordEncoder, ApplicationEventPublisher events, Clock clock) {
        this.authenticationManager = authenticationManager;
        this.tokens = tokens;
        this.accounts = accounts;
        this.passwordEncoder = passwordEncoder;
        this.events = events;
        this.clock = clock;
        this.dummyHash = passwordEncoder.encode("dummy-password-for-timing");
    }

    public LoginResponse login(LoginRequest request) {
        Authentication authenticated;
        try {
            authenticated = authenticationManager.authenticate(
                    UsernamePasswordAuthenticationToken.unauthenticated(request.email(), request.password()));
        } catch (AuthenticationException ex) {
            if (ex instanceof AccountStatusException) {
                // A disabled account is refused before the password check, so the answer would come
                // back faster than for a wrong password and reveal that the e-mail has an account.
                passwordEncoder.matches(request.password(), dummyHash);
            }
            publishFailure(request.email());
            throw new UnauthenticatedException(INVALID_CREDENTIALS);
        }

        AccountPrincipal principal = (AccountPrincipal) authenticated.getPrincipal();
        IssuedToken token = tokens.issue(principal);
        publish(principal.getAccountId(), Map.of("result", "SUCCESS"));
        return new LoginResponse(token.value(), TOKEN_TYPE, token.expiresAt().atZone(ClockConfig.ZONE).toOffsetDateTime(),
                token.roles());
    }

    /**
     * Logout (RF003, IDA-04): revokes on the server every token of the account, so the one in use
     * and any copy of it get 401 from the next request on. The event goes to the audit log (RF021).
     */
    @Transactional
    public void logout(UUID accountId) {
        UserAccount account = accounts.findById(accountId)
                .orElseThrow(() -> new UnauthenticatedException(SESSION_ENDED));
        account.revokeTokens();
        publish(accountId, Map.of("result", "LOGOUT"));
    }

    /**
     * The session of a token that already passed the {@link TokenVersionValidator}: signature, expiration,
     * active account and current version (IDA-03). Read by the gateway on every request (INF-03, D49).
     */
    @Transactional(readOnly = true)
    public TokenStatusResponse currentSession(UUID accountId) {
        UserAccount account = accounts.findById(accountId)
                .orElseThrow(() -> new UnauthenticatedException(SESSION_ENDED));
        return new TokenStatusResponse(account.getId(), account.isActive(), account.getTokenVersion(),
                account.getProfessorId().orElse(null));
    }

    /**
     * The reason goes only to the audit log, seen by the administrator. The e-mail typed is not
     * recorded when it has no account: users often type the password in the e-mail field.
     */
    private void publishFailure(String login) {
        Optional<UserAccount> account = accounts.findByLoginIgnoreCase(login.strip());
        String reason = account.map(AuthService::failureReason).orElse("UNKNOWN_LOGIN");
        publish(account.map(UserAccount::getId).orElse(null), Map.of("result", "FAILURE", "reason", reason));
    }

    private static String failureReason(UserAccount account) {
        if (!account.isActive()) {
            return "INACTIVE_ACCOUNT";
        }
        return account.hasPassword() ? "WRONG_PASSWORD" : "PASSWORD_NOT_DEFINED";
    }

    private void publish(UUID accountId, Map<String, String> newValues) {
        events.publishEvent(new AuditEvent(accountId, clock.instant(), OperationType.AUTHENTICATION,
                ENTITY_TYPE, accountId, Map.of(), newValues));
    }
}
