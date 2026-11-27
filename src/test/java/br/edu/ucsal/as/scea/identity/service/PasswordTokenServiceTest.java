package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.persistence.AccountStatus;
import br.edu.ucsal.as.scea.identity.persistence.PasswordToken;
import br.edu.ucsal.as.scea.identity.persistence.PasswordTokenPurpose;
import br.edu.ucsal.as.scea.identity.persistence.PasswordTokenRepository;
import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import br.edu.ucsal.as.scea.identity.service.dto.DefinePasswordRequest;
import br.edu.ucsal.as.scea.shared.audit.AuditEvent;
import br.edu.ucsal.as.scea.shared.audit.OperationType;
import br.edu.ucsal.as.scea.shared.exception.BusinessRuleException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** Invitation and password definition links (IDA-07, RN026, D25) with the repositories replaced by mocks. */
@ExtendWith(MockitoExtension.class)
class PasswordTokenServiceTest {

    private static final Instant NOW = Instant.parse("2026-10-10T12:00:00Z");
    private static final String PASSWORD = "Senha-Nova-123";

    @Mock
    private PasswordTokenRepository tokens;
    @Mock
    private UserAccountRepository accounts;
    @Mock
    private PasswordEncoder passwordEncoder;
    @Mock
    private ApplicationEventPublisher events;

    private PasswordTokenService service;
    private UserAccount account;

    @BeforeEach
    void setUp() {
        service = new PasswordTokenService(tokens, accounts, passwordEncoder, events, Clock.fixed(NOW, ZoneOffset.UTC));
        account = UserAccount.forProfessor(UUID.randomUUID(), "ana@ucsal.br", NOW);
        ReflectionTestUtils.setField(account, "id", UUID.randomUUID());
    }

    // ---------------------------------------------------------------- issue

    @Test
    void issueStoresOnlyTheHashAndSendsTheTokenInTheEvent() {
        service.issue(account, PasswordTokenPurpose.INVITE);

        ArgumentCaptor<PasswordToken> stored = ArgumentCaptor.forClass(PasswordToken.class);
        verify(tokens).save(stored.capture());
        ArgumentCaptor<PasswordLinkRequested> event = ArgumentCaptor.forClass(PasswordLinkRequested.class);
        verify(events).publishEvent(event.capture());

        String token = event.getValue().token();
        assertThat(token).matches("[A-Za-z0-9_-]{43}");
        assertThat(stored.getValue().getTokenHash())
                .isEqualTo(PasswordTokenService.hash(token))
                .hasSize(64)
                .doesNotContain(token);
        assertThat(stored.getValue().getAccountId()).isEqualTo(account.getId());
        assertThat(stored.getValue().getPurpose()).isEqualTo(PasswordTokenPurpose.INVITE);
        assertThat(stored.getValue().getExpiresAt()).isEqualTo(NOW.plus(Duration.ofHours(48)));
        assertThat(event.getValue().email()).isEqualTo("ana@ucsal.br");
        assertThat(event.getValue().toString()).doesNotContain(token);
    }

    @Test
    void issueReturnsTheDeliveryCarriedByTheEventStartingAsNotSent() {
        // IDA-11: the mailer fills this one after the commit and the caller reads it.
        PasswordLinkDelivery delivery = service.issue(account, PasswordTokenPurpose.INVITE);

        ArgumentCaptor<PasswordLinkRequested> event = ArgumentCaptor.forClass(PasswordLinkRequested.class);
        verify(events).publishEvent(event.capture());
        assertThat(event.getValue().delivery()).isSameAs(delivery);
        assertThat(delivery.wasSent()).isFalse();
    }

    @Test
    void eachLinkHasItsOwnDelivery() {
        PasswordLinkDelivery first = service.issue(account, PasswordTokenPurpose.INVITE);
        PasswordLinkDelivery second = service.issue(account, PasswordTokenPurpose.INVITE);

        assertThat(first).isNotSameAs(second);
    }

    @Test
    void theEventTellsWhenTheLinkWasRequestedByTheOwner() {
        service.issue(account, PasswordTokenPurpose.INVITE);
        service.issue(account, PasswordTokenPurpose.RESET, true);

        ArgumentCaptor<PasswordLinkRequested> events = ArgumentCaptor.forClass(PasswordLinkRequested.class);
        verify(this.events, org.mockito.Mockito.times(2)).publishEvent(events.capture());
        assertThat(events.getAllValues().get(0).requestedByOwner()).isFalse();
        assertThat(events.getAllValues().get(1).requestedByOwner()).isTrue();
    }

    @Test
    void eachLinkHasADifferentToken() {
        service.issue(account, PasswordTokenPurpose.INVITE);
        service.issue(account, PasswordTokenPurpose.INVITE);

        ArgumentCaptor<PasswordLinkRequested> events = ArgumentCaptor.forClass(PasswordLinkRequested.class);
        verify(this.events, org.mockito.Mockito.times(2)).publishEvent(events.capture());
        assertThat(events.getAllValues().get(0).token()).isNotEqualTo(events.getAllValues().get(1).token());
    }

    @Test
    void newLinkRevokesTheOpenOnes() {
        PasswordToken old = token(PasswordTokenPurpose.INVITE, NOW.minus(Duration.ofHours(1)));
        when(tokens.findOpenByAccountId(account.getId())).thenReturn(List.of(old));

        service.issue(account, PasswordTokenPurpose.INVITE);

        assertThat(old.getRevokedAt()).isEqualTo(NOW);
    }

    @Test
    void inactiveAccountGetsNoLink() {
        account.deactivate();

        assertThatThrownBy(() -> service.issue(account, PasswordTokenPurpose.INVITE))
                .isInstanceOf(IllegalStateException.class);
        verifyNoInteractions(tokens, events);
    }

    // ---------------------------------------------------------------- definePassword

    @Test
    void definePasswordStoresTheBcryptHashUsesTheTokenAndAudits() {
        PasswordToken token = token(PasswordTokenPurpose.INVITE, NOW.minus(Duration.ofHours(1)));
        when(tokens.findByTokenHash(PasswordTokenService.hash("o-token"))).thenReturn(Optional.of(token));
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));
        when(passwordEncoder.encode(PASSWORD)).thenReturn("$2a$10$hash");

        service.definePassword(new DefinePasswordRequest("o-token", PASSWORD));

        assertThat(account.getPasswordHash()).isEqualTo("$2a$10$hash");
        assertThat(account.canAuthenticate()).isTrue();
        assertThat(token.getUsedAt()).isEqualTo(NOW);

        ArgumentCaptor<AuditEvent> audit = ArgumentCaptor.forClass(AuditEvent.class);
        verify(events).publishEvent(audit.capture());
        assertThat(audit.getValue().operationType()).isEqualTo(OperationType.AUTHENTICATION);
        assertThat(audit.getValue().userId()).isEqualTo(account.getId());
        assertThat(audit.getValue().entityId()).isEqualTo(account.getId());
        assertThat(audit.getValue().newValues())
                .containsEntry("result", "PASSWORD_DEFINED")
                .containsEntry("purpose", "INVITE");
        // Neither the token nor the password nor its hash in the audit log (D25, RNF009).
        assertThat(audit.getValue().toString()).doesNotContain("o-token", PASSWORD, "$2a$10$hash");
    }

    @Test
    void unknownTokenIsRefusedWithTheGenericMessage() {
        when(tokens.findByTokenHash(anyString())).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.definePassword(new DefinePasswordRequest("inexistente", PASSWORD)))
                .isInstanceOf(BusinessRuleException.class)
                .hasMessage(PasswordToken.INVALID_LINK);
        verifyNoInteractions(passwordEncoder, events);
    }

    @Test
    void expiredTokenIsRefused() {
        PasswordToken expired = token(PasswordTokenPurpose.INVITE, NOW.minus(Duration.ofHours(48)));
        when(tokens.findByTokenHash(anyString())).thenReturn(Optional.of(expired));
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));

        assertThatThrownBy(() -> service.definePassword(new DefinePasswordRequest("o-token", PASSWORD)))
                .isInstanceOf(BusinessRuleException.class)
                .hasMessage(PasswordToken.INVALID_LINK);
        assertThat(account.hasPassword()).isFalse();
        verify(events, never()).publishEvent(any());
    }

    @Test
    void usedTokenIsRefused() {
        PasswordToken used = token(PasswordTokenPurpose.INVITE, NOW.minus(Duration.ofHours(1)));
        used.use(NOW.minusSeconds(60));
        when(tokens.findByTokenHash(anyString())).thenReturn(Optional.of(used));
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));

        assertThatThrownBy(() -> service.definePassword(new DefinePasswordRequest("o-token", PASSWORD)))
                .hasMessage(PasswordToken.INVALID_LINK);
        assertThat(account.hasPassword()).isFalse();
    }

    @Test
    void revokedTokenIsRefused() {
        PasswordToken revoked = token(PasswordTokenPurpose.INVITE, NOW.minus(Duration.ofHours(1)));
        revoked.revoke(NOW.minusSeconds(60));
        when(tokens.findByTokenHash(anyString())).thenReturn(Optional.of(revoked));
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));

        assertThatThrownBy(() -> service.definePassword(new DefinePasswordRequest("o-token", PASSWORD)))
                .hasMessage(PasswordToken.INVALID_LINK);
        assertThat(account.hasPassword()).isFalse();
    }

    @Test
    void inactiveAccountIsRefusedWithTheSameMessage() {
        PasswordToken token = token(PasswordTokenPurpose.INVITE, NOW.minus(Duration.ofHours(1)));
        ReflectionTestUtils.setField(account, "status", AccountStatus.INACTIVE);
        when(tokens.findByTokenHash(anyString())).thenReturn(Optional.of(token));
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));

        assertThatThrownBy(() -> service.definePassword(new DefinePasswordRequest("o-token", PASSWORD)))
                .hasMessage(PasswordToken.INVALID_LINK);
        assertThat(token.getUsedAt()).isNull();
    }

    @Test
    void passwordOver72BytesIsRefusedBeforeLookingTheTokenUp() {
        // 72 characters pass @Size, but accented letters take 2 bytes each in UTF-8.
        assertThatThrownBy(() -> service.definePassword(new DefinePasswordRequest("o-token", "é".repeat(40))))
                .isInstanceOf(BusinessRuleException.class)
                .hasFieldOrPropertyWithValue("field", "newPassword");
        verifyNoInteractions(tokens, passwordEncoder);
    }

    @Test
    void hashIsLowercaseHexSha256() {
        // printf 'abc' | sha256sum
        assertThat(PasswordTokenService.hash("abc"))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    private PasswordToken token(PasswordTokenPurpose purpose, Instant createdAt) {
        return new PasswordToken(account.getId(), purpose, "f".repeat(64), createdAt);
    }
}
