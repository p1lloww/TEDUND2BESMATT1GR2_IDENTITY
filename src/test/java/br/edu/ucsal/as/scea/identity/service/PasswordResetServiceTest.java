package br.edu.ucsal.as.scea.identity.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import br.edu.ucsal.as.scea.identity.persistence.PasswordTokenPurpose;
import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import br.edu.ucsal.as.scea.identity.service.dto.ForgotPasswordRequest;
import br.edu.ucsal.as.scea.identity.service.dto.PasswordLinkResponse;
import br.edu.ucsal.as.scea.shared.audit.AuditEvent;
import br.edu.ucsal.as.scea.shared.audit.OperationType;
import br.edu.ucsal.as.scea.shared.exception.BusinessRuleException;
import br.edu.ucsal.as.scea.shared.exception.ResourceNotFoundException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * "Forgot my password", its limit of requests and the administrator's resend (IDA-09, IDA-10, RF049,
 * RF050, RN028, RN029, D25, D34) with the repository and the token service replaced by mocks.
 */
@ExtendWith(MockitoExtension.class)
class PasswordResetServiceTest {

    private static final Instant NOW = Instant.parse("2026-10-11T12:00:00Z");
    private static final UUID ADMIN_ID = UUID.fromString("00000000-0000-0000-0000-000000000009");

    @Mock
    private UserAccountRepository accounts;
    @Mock
    private PasswordTokenService passwordTokens;
    @Mock
    private ApplicationEventPublisher events;
    @Mock
    private PlatformTransactionManager transactionManager;

    private PasswordResetService service;
    private UserAccount account;

    @BeforeEach
    void setUp() {
        service = new PasswordResetService(accounts, passwordTokens, events, Clock.fixed(NOW, ZoneOffset.UTC),
                new TransactionTemplate(transactionManager));
        account = UserAccount.forProfessor(UUID.randomUUID(), "ana@ucsal.br", NOW);
        ReflectionTestUtils.setField(account, "id", UUID.randomUUID());
    }

    // ---------------------------------------------------------------- forgot my password (RF050)

    @Test
    void forgotPasswordOfAnActiveAccountIssuesAResetLinkAndAudits() {
        account.definePassword("$2a$10$hash");
        when(accounts.findByLoginIgnoreCase("ana@ucsal.br")).thenReturn(Optional.of(account));

        service.forgotPassword(new ForgotPasswordRequest("  ana@ucsal.br "));

        verify(passwordTokens).issue(account, PasswordTokenPurpose.RESET, true);
        AuditEvent audit = capturedAudit();
        assertThat(audit.operationType()).isEqualTo(OperationType.AUTHENTICATION);
        assertThat(audit.userId()).isNull();
        assertThat(audit.entityId()).isEqualTo(account.getId());
        assertThat(audit.newValues())
                .containsEntry("result", "PASSWORD_LINK_REQUESTED")
                .containsEntry("purpose", "RESET")
                .containsEntry("requestedBy", "OWNER");
    }

    @Test
    void repeatedForgotPasswordWithinOneMinuteIssuesOnlyTheFirstLink() {
        account.definePassword("$2a$10$hash");
        when(accounts.findByLoginIgnoreCase("ana@ucsal.br")).thenReturn(Optional.of(account));
        when(accounts.findByLoginIgnoreCase("ANA@UCSAL.BR")).thenReturn(Optional.of(account));

        service.forgotPassword(new ForgotPasswordRequest("ana@ucsal.br"));
        service.forgotPassword(new ForgotPasswordRequest("  ANA@UCSAL.BR  "));

        verify(passwordTokens).issue(account, PasswordTokenPurpose.RESET, true);
        verify(events).publishEvent(any(AuditEvent.class));
    }

    @Test
    void forgotPasswordIsAcceptedAgainWhenTheIntervalEnds() {
        AtomicReference<Instant> time = new AtomicReference<>(NOW);
        Clock clock = mock(Clock.class);
        when(clock.instant()).thenAnswer(call -> time.get());
        service = new PasswordResetService(accounts, passwordTokens, events, clock,
                new TransactionTemplate(transactionManager));
        account.definePassword("$2a$10$hash");
        when(accounts.findByLoginIgnoreCase("ana@ucsal.br")).thenReturn(Optional.of(account));
        ForgotPasswordRequest request = new ForgotPasswordRequest("ana@ucsal.br");

        service.forgotPassword(request);
        time.set(NOW.plus(PasswordResetService.FORGOT_PASSWORD_INTERVAL).minusSeconds(1));
        service.forgotPassword(request);
        verify(passwordTokens, times(1)).issue(account, PasswordTokenPurpose.RESET, true);

        time.set(NOW.plus(PasswordResetService.FORGOT_PASSWORD_INTERVAL));
        service.forgotPassword(request);
        verify(passwordTokens, times(2)).issue(account, PasswordTokenPurpose.RESET, true);
    }

    @Test
    void theLimitOfOneAccountDoesNotHoldAnother() {
        UserAccount other = UserAccount.forProfessor(UUID.randomUUID(), "bia@ucsal.br", NOW);
        ReflectionTestUtils.setField(other, "id", UUID.randomUUID());
        when(accounts.findByLoginIgnoreCase("ana@ucsal.br")).thenReturn(Optional.of(account));
        when(accounts.findByLoginIgnoreCase("bia@ucsal.br")).thenReturn(Optional.of(other));

        service.forgotPassword(new ForgotPasswordRequest("ana@ucsal.br"));
        service.forgotPassword(new ForgotPasswordRequest("bia@ucsal.br"));

        verify(passwordTokens).issue(account, PasswordTokenPurpose.RESET, true);
        verify(passwordTokens).issue(other, PasswordTokenPurpose.RESET, true);
    }

    @Test
    void forgotPasswordOfAnUnknownEmailDoesNothingAndDoesNotFail() {
        when(accounts.findByLoginIgnoreCase("ninguem@ucsal.br")).thenReturn(Optional.empty());

        service.forgotPassword(new ForgotPasswordRequest("ninguem@ucsal.br"));

        verifyNoInteractions(passwordTokens, events);
    }

    @Test
    void forgotPasswordOfAnInactiveAccountSendsNoLinkAndDoesNotFail() {
        account.deactivate();
        when(accounts.findByLoginIgnoreCase("ana@ucsal.br")).thenReturn(Optional.of(account));

        service.forgotPassword(new ForgotPasswordRequest("ana@ucsal.br"));

        verifyNoInteractions(passwordTokens, events);
    }

    // ---------------------------------------------------------------- administrator (RF049)

    @Test
    void administratorResendsTheInvitationToAnAccountWithoutPassword() {
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));
        when(passwordTokens.issue(account, PasswordTokenPurpose.INVITE, false)).thenReturn(new PasswordLinkDelivery());

        PasswordLinkResponse response = service.sendLink(account.getId(), ADMIN_ID);

        assertThat(response.purpose()).isEqualTo(PasswordTokenPurpose.INVITE);
        verify(passwordTokens).issue(account, PasswordTokenPurpose.INVITE, false);
    }

    @Test
    void administratorSendsAResetLinkToAnAccountThatHasAPassword() {
        account.definePassword("$2a$10$hash");
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));
        when(passwordTokens.issue(account, PasswordTokenPurpose.RESET, false)).thenReturn(new PasswordLinkDelivery());

        PasswordLinkResponse response = service.sendLink(account.getId(), ADMIN_ID);

        assertThat(response.purpose()).isEqualTo(PasswordTokenPurpose.RESET);
        verify(passwordTokens).issue(account, PasswordTokenPurpose.RESET, false);
    }

    @Test
    void administratorRequestIsAuditedWithTheAdministratorAndWithoutTokenOrPassword() {
        account.definePassword("$2a$10$hash");
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));
        when(passwordTokens.issue(account, PasswordTokenPurpose.RESET, false)).thenReturn(new PasswordLinkDelivery());

        service.sendLink(account.getId(), ADMIN_ID);

        AuditEvent audit = capturedAudit();
        assertThat(audit.userId()).isEqualTo(ADMIN_ID);
        assertThat(audit.entityId()).isEqualTo(account.getId());
        assertThat(audit.newValues())
                .containsEntry("result", "PASSWORD_LINK_REQUESTED")
                .containsEntry("requestedBy", "ADMINISTRATOR");
        assertThat(audit.toString()).doesNotContain("$2a$10$hash").doesNotContainIgnoringCase("token=");
        assertThat(audit.newValues().keySet()).doesNotContain("token", "password");
    }

    // ---------------------------------------------------------------- did the e-mail leave? (IDA-11, RN029)

    @Test
    void administratorIsToldWhenTheEmailLeft() {
        PasswordLinkDelivery delivery = new PasswordLinkDelivery();
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));
        when(passwordTokens.issue(account, PasswordTokenPurpose.INVITE, false)).thenReturn(delivery);
        // The mailer runs inside the commit (AFTER_COMMIT); the mock commit plays its part.
        doAnswer(call -> {
            delivery.markSent(true);
            return null;
        }).when(transactionManager).commit(any());

        PasswordLinkResponse response = service.sendLink(account.getId(), ADMIN_ID);

        assertThat(response.emailSent()).isTrue();
        assertThat(response.purpose()).isEqualTo(PasswordTokenPurpose.INVITE);
    }

    @Test
    void administratorIsToldWhenTheEmailDidNotLeaveAndTheRequestStillStands() {
        // RN029: the sending failed, so the delivery stays "not sent". The link was issued and the
        // request audited; nothing is undone and the administrator can send it again.
        PasswordLinkDelivery delivery = new PasswordLinkDelivery();
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));
        when(passwordTokens.issue(account, PasswordTokenPurpose.INVITE, false)).thenReturn(delivery);
        doAnswer(call -> {
            delivery.markSent(false);
            return null;
        }).when(transactionManager).commit(any());

        PasswordLinkResponse response = service.sendLink(account.getId(), ADMIN_ID);

        assertThat(response.emailSent()).isFalse();
        assertThat(response.purpose()).isEqualTo(PasswordTokenPurpose.INVITE);
        verify(passwordTokens).issue(account, PasswordTokenPurpose.INVITE, false);
        assertThat(capturedAudit().newValues()).containsEntry("result", "PASSWORD_LINK_REQUESTED");
        verify(transactionManager, never()).rollback(any());
    }

    @Test
    void theOutcomeIsReadOnlyAfterTheCommit() {
        // The e-mail leaves after the commit and the commit does not wait for it (D25): the
        // outcome is read once the transaction has ended, never inside it.
        PasswordLinkDelivery delivery = new PasswordLinkDelivery();
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));
        when(passwordTokens.issue(account, PasswordTokenPurpose.INVITE, false)).thenReturn(delivery);
        doAnswer(call -> {
            delivery.markSent(true);
            return null;
        }).when(transactionManager).commit(any());

        assertThat(service.sendLink(account.getId(), ADMIN_ID).emailSent()).isTrue();

        InOrder order = inOrder(passwordTokens, transactionManager);
        order.verify(passwordTokens).issue(account, PasswordTokenPurpose.INVITE, false);
        order.verify(transactionManager).commit(any());
    }

    @Test
    void aRefusedRequestRollsBackAndSendsNothing() {
        account.deactivate();
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));

        assertThatThrownBy(() -> service.sendLink(account.getId(), ADMIN_ID)).isInstanceOf(BusinessRuleException.class);

        verify(transactionManager, never()).commit(any());
        verify(transactionManager).rollback(any());
    }

    @Test
    void administratorGetsNoLinkForAnInactiveAccount() {
        account.deactivate();
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));

        assertThatThrownBy(() -> service.sendLink(account.getId(), ADMIN_ID))
                .isInstanceOf(BusinessRuleException.class)
                .hasMessage(PasswordResetService.INACTIVE_ACCOUNT);
        verifyNoInteractions(passwordTokens, events);
    }

    @Test
    void administratorGetsNotFoundForAnUnknownAccount() {
        UUID unknown = UUID.randomUUID();
        when(accounts.findById(unknown)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.sendLink(unknown, ADMIN_ID)).isInstanceOf(ResourceNotFoundException.class);
        verifyNoInteractions(passwordTokens);
    }

    private AuditEvent capturedAudit() {
        ArgumentCaptor<AuditEvent> audit = ArgumentCaptor.forClass(AuditEvent.class);
        verify(events).publishEvent(audit.capture());
        return audit.getValue();
    }
}
