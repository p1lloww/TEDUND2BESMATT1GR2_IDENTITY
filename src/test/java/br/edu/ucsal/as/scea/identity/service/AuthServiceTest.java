package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.persistence.AccountStatus;
import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import br.edu.ucsal.as.scea.identity.service.TokenService.IssuedToken;
import br.edu.ucsal.as.scea.identity.service.dto.LoginRequest;
import br.edu.ucsal.as.scea.identity.service.dto.LoginResponse;
import br.edu.ucsal.as.scea.shared.audit.AuditEvent;
import br.edu.ucsal.as.scea.shared.audit.OperationType;
import br.edu.ucsal.as.scea.shared.exception.UnauthenticatedException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Login (RF001, RN028, D25) with Spring Security, the token and the repository replaced by mocks.
 * The checks of e-mail and password themselves are Spring's; here we test what the service adds:
 * the answer, the generic message, the audit events and the timing protection.
 */
@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    private static final Instant NOW = Instant.parse("2026-10-08T12:00:00Z");
    private static final String EMAIL = "fulano@ucsal.br";
    private static final String PASSWORD = "senha-secreta-123";
    private static final String DUMMY_HASH = "$2a$10$dummy";
    private static final UUID ACCOUNT_ID = UUID.randomUUID();

    @Mock
    private AuthenticationManager authenticationManager;
    @Mock
    private TokenService tokens;
    @Mock
    private UserAccountRepository accounts;
    @Mock
    private PasswordEncoder passwordEncoder;
    @Mock
    private ApplicationEventPublisher events;

    private AuthService service;

    @BeforeEach
    void setUp() {
        when(passwordEncoder.encode(anyString())).thenReturn(DUMMY_HASH);
        service = new AuthService(authenticationManager, tokens, accounts, passwordEncoder, events,
                Clock.fixed(NOW, ZoneOffset.UTC));
    }

    // ---------------------------------------------------------------- success

    @Test
    void successReturnsTokenTypeExpirationAndRoles() {
        AccountPrincipal principal = principal("ROLE_USER", "ROLE_COLLABORATOR");
        when(authenticationManager.authenticate(any())).thenReturn(authenticated(principal));
        Instant expiresAt = NOW.plusSeconds(3600);
        when(tokens.issue(principal)).thenReturn(new IssuedToken("jwt-value", expiresAt, List.of("COLLABORATOR", "USER")));

        LoginResponse response = service.login(new LoginRequest(EMAIL, PASSWORD));

        assertThat(response.token()).isEqualTo("jwt-value");
        assertThat(response.tokenType()).isEqualTo("Bearer");
        assertThat(response.roles()).containsExactly("COLLABORATOR", "USER");
        // Institution's time zone (America/Bahia, -03:00), same instant as the token's exp.
        assertThat(response.expiresAt()).isEqualTo(OffsetDateTime.parse("2026-10-08T10:00:00-03:00"));
        assertThat(response.expiresAt().toInstant()).isEqualTo(expiresAt);
    }

    @Test
    void sendsTheTypedCredentialsToSpringSecurity() {
        AccountPrincipal principal = principal("ROLE_ADMIN");
        when(authenticationManager.authenticate(any())).thenReturn(authenticated(principal));
        when(tokens.issue(principal)).thenReturn(new IssuedToken("jwt", NOW, List.of("ADMIN")));

        service.login(new LoginRequest("FULANO@UCSal.br", PASSWORD));

        ArgumentCaptor<Authentication> sent = ArgumentCaptor.forClass(Authentication.class);
        verify(authenticationManager).authenticate(sent.capture());
        assertThat(sent.getValue().getName()).isEqualTo("FULANO@UCSal.br");
        assertThat(sent.getValue().getCredentials()).isEqualTo(PASSWORD);
        assertThat(sent.getValue().isAuthenticated()).isFalse();
    }

    @Test
    void successPublishesTheAuthenticationEventWithoutThePassword() {
        AccountPrincipal principal = principal("ROLE_ADMIN");
        when(authenticationManager.authenticate(any())).thenReturn(authenticated(principal));
        when(tokens.issue(principal)).thenReturn(new IssuedToken("jwt", NOW, List.of("ADMIN")));

        service.login(new LoginRequest(EMAIL, PASSWORD));

        AuditEvent event = publishedEvent();
        assertThat(event.operationType()).isEqualTo(OperationType.AUTHENTICATION);
        assertThat(event.userId()).isEqualTo(ACCOUNT_ID);
        assertThat(event.entityType()).isEqualTo("UserAccount");
        assertThat(event.entityId()).isEqualTo(ACCOUNT_ID);
        assertThat(event.occurredAt()).isEqualTo(NOW);
        assertThat(event.newValues()).containsExactlyEntriesOf(java.util.Map.of("result", "SUCCESS"));
        assertThat(event.newValues().values()).doesNotContain(PASSWORD);
    }

    // ---------------------------------------------------------------- failures: same answer for all

    @Test
    void wrongPasswordGetsTheGenericMessageAndIsAudited() {
        UserAccount account = account(true, AccountStatus.ACTIVE);
        when(authenticationManager.authenticate(any())).thenThrow(new BadCredentialsException("Bad credentials"));
        when(accounts.findByLoginIgnoreCase(EMAIL)).thenReturn(Optional.of(account));

        assertGenericRefusal();

        AuditEvent event = publishedEvent();
        assertThat(event.userId()).isEqualTo(ACCOUNT_ID);
        assertThat(event.newValues()).containsEntry("result", "FAILURE").containsEntry("reason", "WRONG_PASSWORD");
        assertThat(event.newValues().values()).doesNotContain(PASSWORD);
        verify(tokens, never()).issue(any());
    }

    @Test
    void unknownEmailGetsTheSameMessageAndRecordsNeitherAccountNorEmail() {
        when(authenticationManager.authenticate(any())).thenThrow(new BadCredentialsException("Bad credentials"));
        when(accounts.findByLoginIgnoreCase("ninguem@ucsal.br")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.login(new LoginRequest("ninguem@ucsal.br", PASSWORD)))
                .isInstanceOf(UnauthenticatedException.class)
                .hasMessage("E-mail ou senha inválidos.");

        AuditEvent event = publishedEvent();
        assertThat(event.userId()).isNull();
        assertThat(event.entityId()).isNull();
        assertThat(event.newValues()).containsEntry("reason", "UNKNOWN_LOGIN");
        assertThat(event.newValues().values()).doesNotContain("ninguem@ucsal.br", PASSWORD);
    }

    @Test
    void inactiveAccountGetsTheSameMessageAndIsAudited() {
        UserAccount account = account(true, AccountStatus.INACTIVE);
        when(authenticationManager.authenticate(any())).thenThrow(new DisabledException("User is disabled"));
        when(accounts.findByLoginIgnoreCase(EMAIL)).thenReturn(Optional.of(account));

        assertGenericRefusal();

        assertThat(publishedEvent().newValues()).containsEntry("reason", "INACTIVE_ACCOUNT");
    }

    @Test
    void pendingInvitationGetsTheSameMessageAndIsAudited() {
        UserAccount account = account(false, AccountStatus.ACTIVE);
        when(authenticationManager.authenticate(any())).thenThrow(new DisabledException("User is disabled"));
        when(accounts.findByLoginIgnoreCase(EMAIL)).thenReturn(Optional.of(account));

        assertGenericRefusal();

        assertThat(publishedEvent().newValues()).containsEntry("reason", "PASSWORD_NOT_DEFINED");
    }

    // ---------------------------------------------------------------- timing protection

    @Test
    void disabledAccountSpendsABcryptComparisonLikeAWrongPassword() {
        when(authenticationManager.authenticate(any())).thenThrow(new DisabledException("User is disabled"));
        when(accounts.findByLoginIgnoreCase(EMAIL)).thenReturn(Optional.of(account(true, AccountStatus.INACTIVE)));

        assertGenericRefusal();

        verify(passwordEncoder).matches(PASSWORD, DUMMY_HASH);
    }

    @Test
    void wrongPasswordDoesNotNeedTheExtraComparison() {
        when(authenticationManager.authenticate(any())).thenThrow(new BadCredentialsException("Bad credentials"));
        when(accounts.findByLoginIgnoreCase(EMAIL)).thenReturn(Optional.of(account(true, AccountStatus.ACTIVE)));

        assertGenericRefusal();

        // Spring already compared the password (or a dummy one, for an unknown e-mail).
        verify(passwordEncoder, never()).matches(any(), eq(DUMMY_HASH));
    }

    // ---------------------------------------------------------------- logout (IDA-04)

    @Test
    void logoutChangesTheTokenVersionAndIsAudited() {
        UserAccount account = account(true, AccountStatus.ACTIVE);
        int before = account.getTokenVersion();
        when(accounts.findById(ACCOUNT_ID)).thenReturn(Optional.of(account));

        service.logout(ACCOUNT_ID);

        // Every token issued before carries the old version and is refused from now on.
        assertThat(account.getTokenVersion()).isEqualTo(before + 1);
        AuditEvent event = publishedEvent();
        assertThat(event.operationType()).isEqualTo(OperationType.AUTHENTICATION);
        assertThat(event.userId()).isEqualTo(ACCOUNT_ID);
        assertThat(event.newValues()).containsExactlyEntriesOf(java.util.Map.of("result", "LOGOUT"));
    }

    @Test
    void logoutOfAnUnknownAccountIsUnauthenticated() {
        when(accounts.findById(ACCOUNT_ID)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.logout(ACCOUNT_ID))
                .isInstanceOf(UnauthenticatedException.class)
                .hasMessage(AuthService.SESSION_ENDED);
        verify(events, never()).publishEvent(any());
    }

    // ---------------------------------------------------------------- helpers

    private void assertGenericRefusal() {
        assertThatThrownBy(() -> service.login(new LoginRequest(EMAIL, PASSWORD)))
                .isInstanceOf(UnauthenticatedException.class)
                .hasMessage(AuthService.INVALID_CREDENTIALS);
    }

    private AuditEvent publishedEvent() {
        ArgumentCaptor<AuditEvent> event = ArgumentCaptor.forClass(AuditEvent.class);
        verify(events).publishEvent(event.capture());
        return event.getValue();
    }

    private static AccountPrincipal principal(String... authorities) {
        return new AccountPrincipal(ACCOUNT_ID, null, EMAIL, "$2a$10$hash", true, 0,
                java.util.Arrays.stream(authorities).map(SimpleGrantedAuthority::new).toList());
    }

    private static Authentication authenticated(AccountPrincipal principal) {
        return UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities());
    }

    private static UserAccount account(boolean withPassword, AccountStatus status) {
        UserAccount account = UserAccount.forProfessor(UUID.randomUUID(), EMAIL, NOW);
        ReflectionTestUtils.setField(account, "id", ACCOUNT_ID);
        ReflectionTestUtils.setField(account, "status", status);
        if (withPassword) {
            ReflectionTestUtils.setField(account, "passwordHash", "$2a$10$hash");
        }
        return account;
    }
}
