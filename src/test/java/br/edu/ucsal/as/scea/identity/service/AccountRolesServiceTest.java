package br.edu.ucsal.as.scea.identity.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import br.edu.ucsal.as.scea.identity.persistence.AccountStatus;
import br.edu.ucsal.as.scea.identity.persistence.Role;
import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import br.edu.ucsal.as.scea.identity.service.dto.AccountResponse;
import br.edu.ucsal.as.scea.shared.audit.AuditEvent;
import br.edu.ucsal.as.scea.shared.audit.OperationType;
import br.edu.ucsal.as.scea.shared.exception.BusinessRuleException;
import br.edu.ucsal.as.scea.shared.exception.ResourceNotFoundException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.test.util.ReflectionTestUtils;

class AccountRolesServiceTest {

    private static final Instant NOW = Instant.parse("2026-10-11T12:00:00Z");

    private final UUID administrator = UUID.randomUUID();

    private UserAccountRepository accounts;
    private ApplicationEventPublisher events;
    private AccountRolesService service;

    @BeforeEach
    void setUp() {
        accounts = mock(UserAccountRepository.class);
        events = mock(ApplicationEventPublisher.class);
        service = new AccountRolesService(accounts, events, Clock.fixed(NOW, ZoneOffset.UTC));
        when(accounts.saveAndFlush(any(UserAccount.class))).thenAnswer(invocation -> invocation.getArgument(0));
    }

    private UserAccount professorAccount() {
        UserAccount account = UserAccount.forProfessor(UUID.randomUUID(), "ana@ucsal.br", NOW);
        ReflectionTestUtils.setField(account, "id", UUID.randomUUID());
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));
        return account;
    }

    private UserAccount initialAdmin() {
        UserAccount account = UserAccount.initialAdmin("admin@scea.local", "hash", NOW);
        ReflectionTestUtils.setField(account, "id", UUID.randomUUID());
        when(accounts.findById(account.getId())).thenReturn(Optional.of(account));
        return account;
    }

    private AuditEvent publishedEvent() {
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(events).publishEvent(captor.capture());
        return captor.getValue();
    }

    // ---------------------------------------------------------------- grant

    @Test
    void grantsCollaboratorToAProfessorAndAuditsBeforeAndAfter() {
        UserAccount account = professorAccount();

        AccountResponse response = service.grant(administrator, account.getId(), Role.COLLABORATOR);

        assertEquals(List.of(Role.COLLABORATOR, Role.USER), response.roles());
        assertEquals("ana@ucsal.br", response.login());
        AuditEvent event = publishedEvent();
        assertEquals(administrator, event.userId());
        assertEquals(OperationType.UPDATE, event.operationType());
        assertEquals("UserAccount", event.entityType());
        assertEquals(account.getId(), event.entityId());
        assertEquals("USER", event.oldValues().get("roles"));
        assertEquals("COLLABORATOR,USER", event.newValues().get("roles"));
        assertEquals(NOW, event.occurredAt());
    }

    @Test
    void grantingDoesNotEndTheSessionsOfTheAccount() {
        UserAccount account = professorAccount();

        service.grant(administrator, account.getId(), Role.COLLABORATOR);

        // A new profile only adds permissions: the token in use keeps working until it expires.
        assertEquals(0, account.getTokenVersion());
    }

    @Test
    void grantingToAnUnknownAccountIs404() {
        UUID unknown = UUID.randomUUID();
        when(accounts.findById(unknown)).thenReturn(Optional.empty());

        assertThrows(ResourceNotFoundException.class, () -> service.grant(administrator, unknown, Role.ADMIN));
        verifyNoInteractions(events);
    }

    @Test
    void grantingAProfileTheAccountAlreadyHasIsRefused() {
        UserAccount account = professorAccount();

        assertThrows(BusinessRuleException.class, () -> service.grant(administrator, account.getId(), Role.USER));
        verifyNoInteractions(events);
    }

    @Test
    void anAccountWithoutProfessorCannotBecomeCollaborator() {
        UserAccount account = initialAdmin();

        assertThrows(BusinessRuleException.class,
                () -> service.grant(administrator, account.getId(), Role.COLLABORATOR));
        verifyNoInteractions(events);
    }

    @Test
    void anInactiveAccountCannotReceiveProfiles() {
        UserAccount account = professorAccount();
        account.deactivate();

        assertThrows(BusinessRuleException.class,
                () -> service.grant(administrator, account.getId(), Role.COLLABORATOR));
        verifyNoInteractions(events);
    }

    // ---------------------------------------------------------------- revoke

    @Test
    void revokesCollaboratorEndsTheSessionsAndAudits() {
        UserAccount account = professorAccount();
        account.grant(Role.COLLABORATOR);

        AccountResponse response = service.revoke(administrator, account.getId(), Role.COLLABORATOR);

        assertEquals(List.of(Role.USER), response.roles());
        // The tokens already issued still carry the profile: they stop working at once (IDA-04).
        assertEquals(1, account.getTokenVersion());
        AuditEvent event = publishedEvent();
        assertEquals("COLLABORATOR,USER", event.oldValues().get("roles"));
        assertEquals("USER", event.newValues().get("roles"));
    }

    @Test
    void everyProfessorKeepsTheUserProfile() {
        UserAccount account = professorAccount();

        assertThrows(BusinessRuleException.class, () -> service.revoke(administrator, account.getId(), Role.USER));
        assertEquals(0, account.getTokenVersion());
        verifyNoInteractions(events);
    }

    @Test
    void revokingAProfileTheAccountDoesNotHaveIsRefused() {
        UserAccount account = professorAccount();

        assertThrows(BusinessRuleException.class,
                () -> service.revoke(administrator, account.getId(), Role.COLLABORATOR));
        verifyNoInteractions(events);
    }

    @Test
    void theLastActiveAdministratorCannotLoseTheProfile() {
        UserAccount admin = initialAdmin();
        when(accounts.findByRolesContainingAndStatusOrderById(Role.ADMIN, AccountStatus.ACTIVE))
                .thenReturn(List.of(admin));
        when(accounts.countByRolesContainingAndStatus(Role.ADMIN, AccountStatus.ACTIVE)).thenReturn(1L);

        BusinessRuleException refusal = assertThrows(BusinessRuleException.class,
                () -> service.revoke(administrator, admin.getId(), Role.ADMIN));

        assertEquals(AccountRolesService.LAST_ADMINISTRATOR, refusal.getMessage());
        assertEquals(Role.ADMIN, admin.getRoles().iterator().next());
        assertEquals(0, admin.getTokenVersion());
        verify(accounts, never()).saveAndFlush(any());
        verifyNoInteractions(events);
    }

    @Test
    void anAdministratorCanLoseTheProfileWhenAnotherActiveOneRemains() {
        UserAccount professor = professorAccount();
        professor.grant(Role.ADMIN);
        UserAccount other = initialAdmin();
        when(accounts.findByRolesContainingAndStatusOrderById(Role.ADMIN, AccountStatus.ACTIVE))
                .thenReturn(List.of(professor, other));
        when(accounts.countByRolesContainingAndStatus(Role.ADMIN, AccountStatus.ACTIVE)).thenReturn(2L);

        AccountResponse response = service.revoke(administrator, professor.getId(), Role.ADMIN);

        assertEquals(List.of(Role.USER), response.roles());
        assertEquals(1, professor.getTokenVersion());
        // The count comes after the lock, so it sees what a request that held the lock committed.
        InOrder order = inOrder(accounts);
        order.verify(accounts).findByRolesContainingAndStatusOrderById(Role.ADMIN, AccountStatus.ACTIVE);
        order.verify(accounts).countByRolesContainingAndStatus(Role.ADMIN, AccountStatus.ACTIVE);
    }

    @Test
    void theCountAfterTheLockWinsOverTheRowsTheLockReturned() {
        // Two administrators revoking each other: this request waited for the lock, which returns both
        // rows as they were when it started; the other request has already removed the other one's
        // profile, and only the new count sees it.
        UserAccount professor = professorAccount();
        professor.grant(Role.ADMIN);
        UserAccount other = initialAdmin();
        when(accounts.findByRolesContainingAndStatusOrderById(Role.ADMIN, AccountStatus.ACTIVE))
                .thenReturn(List.of(professor, other));
        when(accounts.countByRolesContainingAndStatus(Role.ADMIN, AccountStatus.ACTIVE)).thenReturn(1L);

        BusinessRuleException refusal = assertThrows(BusinessRuleException.class,
                () -> service.revoke(administrator, professor.getId(), Role.ADMIN));

        assertEquals(AccountRolesService.LAST_ADMINISTRATOR, refusal.getMessage());
        verify(accounts, never()).saveAndFlush(any());
        verifyNoInteractions(events);
    }

    @Test
    void revokingAdministratorOfAnInactiveAccountDoesNotCountAsTheLastOne() {
        UserAccount inactive = professorAccount();
        inactive.grant(Role.ADMIN);
        inactive.deactivate();

        service.revoke(administrator, inactive.getId(), Role.ADMIN);

        // An inactive administrator never counted as one, so the group is not checked or locked.
        verify(accounts, never()).findByRolesContainingAndStatusOrderById(any(), any());
        verify(accounts, never()).countByRolesContainingAndStatus(any(), any());
        verify(events).publishEvent(any(AuditEvent.class));
    }

    @Test
    void revokingFromAnUnknownAccountIs404() {
        UUID unknown = UUID.randomUUID();
        when(accounts.findById(unknown)).thenReturn(Optional.empty());

        assertThrows(ResourceNotFoundException.class,
                () -> service.revoke(administrator, unknown, Role.COLLABORATOR));
        verify(accounts, never()).saveAndFlush(any());
        verifyNoInteractions(events);
    }

    // ---------------------------------------------------------------- get (EST-11)

    @Test
    void getShowsTheProfilesAndThatTheInvitationIsStillPending() {
        UserAccount account = professorAccount();
        account.grant(Role.COLLABORATOR);

        AccountResponse response = service.get(account.getId());

        assertEquals(new AccountResponse(account.getId(), "ana@ucsal.br", true,
                List.of(Role.COLLABORATOR, Role.USER), false), response);
        verifyNoInteractions(events);
    }

    @Test
    void getShowsThatThePasswordWasDefined() {
        // D25: with a password, the screen offers the reset link instead of the invitation.
        UserAccount admin = initialAdmin();

        assertEquals(true, service.get(admin.getId()).passwordDefined());
    }

    @Test
    void getOfAnUnknownAccountIs404() {
        UUID unknown = UUID.randomUUID();
        when(accounts.findById(unknown)).thenReturn(Optional.empty());

        assertThrows(ResourceNotFoundException.class, () -> service.get(unknown));
    }
}
