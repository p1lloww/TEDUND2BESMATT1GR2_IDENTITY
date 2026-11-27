package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.api.CreateAccountCommand;
import br.edu.ucsal.as.scea.identity.api.CreatedAccount;
import br.edu.ucsal.as.scea.identity.persistence.AccountStatus;
import br.edu.ucsal.as.scea.identity.persistence.PasswordTokenPurpose;
import br.edu.ucsal.as.scea.identity.persistence.ProfessorAccountId;
import br.edu.ucsal.as.scea.identity.persistence.Role;
import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import br.edu.ucsal.as.scea.shared.exception.ConflictException;
import br.edu.ucsal.as.scea.shared.exception.ResourceNotFoundException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** Public API of the access accounts (D16, IDA-07) with the repository and the link service replaced by mocks. */
@ExtendWith(MockitoExtension.class)
class AccountsApiImplTest {

    private static final Instant NOW = Instant.parse("2026-10-09T13:00:00Z");
    private static final UUID PROFESSOR_ID = UUID.randomUUID();

    @Mock
    private UserAccountRepository accounts;
    @Mock
    private PasswordTokenService passwordTokens;

    private AccountsApiImpl api;

    @BeforeEach
    void setUp() {
        api = new AccountsApiImpl(accounts, passwordTokens, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    // ---------------------------------------------------------------- createForProfessor (RF015, D15, D25)

    @Test
    void createForProfessorCreatesTheAccountWithoutPasswordAndSendsTheInvitation() {
        when(accounts.saveAndFlush(any(UserAccount.class))).thenAnswer(call -> withId(call.getArgument(0)));
        PasswordLinkDelivery delivery = new PasswordLinkDelivery();
        when(passwordTokens.issue(any(UserAccount.class), any(PasswordTokenPurpose.class))).thenReturn(delivery);

        CreatedAccount created = api.createForProfessor(new CreateAccountCommand(PROFESSOR_ID, "Ana@UCSal.br"));

        ArgumentCaptor<UserAccount> saved = ArgumentCaptor.forClass(UserAccount.class);
        verify(accounts).saveAndFlush(saved.capture());
        UserAccount account = saved.getValue();
        assertThat(created.accountId()).isEqualTo(account.getId()).isNotNull();
        assertThat(account.getProfessorId()).contains(PROFESSOR_ID);
        assertThat(account.getLogin()).isEqualTo("Ana@UCSal.br");
        assertThat(account.hasPassword()).isFalse();
        assertThat(account.getRoles()).containsExactly(Role.USER);
        assertThat(account.getCreatedAt()).isEqualTo(NOW);
        verify(passwordTokens).issue(account, PasswordTokenPurpose.INVITE);
        // IDA-11: the caller reads the outcome of the invitation after its commit.
        assertThat(created.invitation()).isSameAs(delivery);
    }

    @Test
    void createForProfessorRefusesALoginTakenIgnoringCase() {
        // The initial administrator has a login but is not a professor (D15): the registration does not see it.
        when(accounts.existsByLoginIgnoreCase("admin@ucsal.br")).thenReturn(true);

        assertThatThrownBy(() -> api.createForProfessor(new CreateAccountCommand(PROFESSOR_ID, " admin@ucsal.br ")))
                .isInstanceOf(ConflictException.class)
                .hasMessage(AccountsApiImpl.LOGIN_TAKEN)
                .hasFieldOrPropertyWithValue("field", "email");
        verify(accounts, never()).saveAndFlush(any());
        verifyNoInteractions(passwordTokens);
    }

    // ---------------------------------------------------------------- updateLogin (RF016, RN027)

    @Test
    void updateLoginWithPendingInvitationSendsANewOneToTheNewEmail() {
        UserAccount account = professorAccount();
        when(accounts.findByProfessorId(PROFESSOR_ID)).thenReturn(Optional.of(account));

        api.updateLogin(PROFESSOR_ID, "ana.souza@ucsal.br");

        assertThat(account.getLogin()).isEqualTo("ana.souza@ucsal.br");
        verify(accounts).saveAndFlush(account);
        // issue() revokes the old invitation before creating the new one.
        verify(passwordTokens).issue(account, PasswordTokenPurpose.INVITE);
        verify(passwordTokens, never()).revokeOpen(any());
    }

    @Test
    void updateLoginOfAnAccountWithPasswordOnlyRevokesTheOpenLinks() {
        UserAccount account = professorAccount();
        account.definePassword("$2a$10$hash");
        when(accounts.findByProfessorId(PROFESSOR_ID)).thenReturn(Optional.of(account));

        api.updateLogin(PROFESSOR_ID, "ana.souza@ucsal.br");

        assertThat(account.getLogin()).isEqualTo("ana.souza@ucsal.br");
        assertThat(account.getPasswordHash()).isEqualTo("$2a$10$hash");
        verify(passwordTokens).revokeOpen(account.getId());
        verify(passwordTokens, never()).issue(any(), any());
    }

    @Test
    void updateLoginRefusesAnEmailUsedByAnotherAccountIgnoringCase() {
        UserAccount account = professorAccount();
        when(accounts.findByProfessorId(PROFESSOR_ID)).thenReturn(Optional.of(account));
        when(accounts.existsByLoginIgnoreCaseAndIdNot("ADMIN@ucsal.br", account.getId())).thenReturn(true);

        assertThatThrownBy(() -> api.updateLogin(PROFESSOR_ID, "ADMIN@ucsal.br"))
                .isInstanceOf(ConflictException.class)
                .hasMessage(AccountsApiImpl.LOGIN_TAKEN);
        assertThat(account.getLogin()).isEqualTo("ana@ucsal.br");
        verifyNoInteractions(passwordTokens);
    }

    @Test
    void updateLoginOfAProfessorWithoutAccountIsRefused() {
        when(accounts.findByProfessorId(PROFESSOR_ID)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> api.updateLogin(PROFESSOR_ID, "ana@ucsal.br"))
                .isInstanceOf(ResourceNotFoundException.class);
    }

    // ---------------------------------------------------------------- deactivateAccount (RF017, RN028)

    @Test
    void deactivateAccountBlocksTheLoginAndRevokesTheLinksAndTokens() {
        UserAccount account = professorAccount();
        account.definePassword("$2a$10$hash");
        int tokenVersion = account.getTokenVersion();
        when(accounts.findByProfessorId(PROFESSOR_ID)).thenReturn(Optional.of(account));

        api.deactivateAccount(PROFESSOR_ID);

        assertThat(account.getStatus()).isEqualTo(AccountStatus.INACTIVE);
        assertThat(account.canAuthenticate()).isFalse();
        assertThat(account.getTokenVersion()).isEqualTo(tokenVersion + 1);
        verify(passwordTokens).revokeOpen(account.getId());
    }

    // ---------------------------------------------------------------- findProfessorId

    @Test
    void findProfessorIdReturnsTheProfessorOfTheAccount() {
        UUID accountId = UUID.randomUUID();
        when(accounts.findById(accountId)).thenReturn(Optional.of(
                UserAccount.forProfessor(PROFESSOR_ID, "ana@ucsal.br", NOW)));

        assertThat(api.findProfessorId(accountId)).contains(PROFESSOR_ID);
    }

    @Test
    void initialAdministratorHasNoProfessor() {
        // D15: the initial administrator is not a professor.
        UUID accountId = UUID.randomUUID();
        when(accounts.findById(accountId)).thenReturn(Optional.of(
                UserAccount.initialAdmin("admin@ucsal.br", "hash", NOW)));

        assertThat(api.findProfessorId(accountId)).isEmpty();
    }

    @Test
    void unknownAccountHasNoProfessor() {
        UUID unknown = UUID.randomUUID();
        when(accounts.findById(unknown)).thenReturn(Optional.empty());

        assertThat(api.findProfessorId(unknown)).isEmpty();
    }

    // ---------------------------------------------------------------- findLoginEmail (EST-09, RN010)

    @Test
    void findLoginEmailReturnsTheLoginOfTheAccountEvenWithoutProfessor() {
        UUID accountId = UUID.randomUUID();
        when(accounts.findById(accountId)).thenReturn(Optional.of(
                UserAccount.initialAdmin("admin@ucsal.br", "hash", NOW)));

        assertThat(api.findLoginEmail(accountId)).contains("admin@ucsal.br");
    }

    @Test
    void unknownAccountHasNoLoginEmail() {
        UUID unknown = UUID.randomUUID();
        when(accounts.findById(unknown)).thenReturn(Optional.empty());

        assertThat(api.findLoginEmail(unknown)).isEmpty();
    }

    // ---------------------------------------------------------------- findAccountIds (EST-11)

    @Test
    void findAccountIdsMapsEachProfessorToItsAccount() {
        UUID otherProfessor = UUID.randomUUID();
        UUID anaAccount = UUID.randomUUID();
        UUID brunoAccount = UUID.randomUUID();
        UUID withoutAccount = UUID.randomUUID();
        Set<UUID> professors = Set.of(PROFESSOR_ID, otherProfessor, withoutAccount);
        when(accounts.findAccountIdsByProfessorIdIn(professors)).thenReturn(List.of(
                new ProfessorAccountId(PROFESSOR_ID, anaAccount), new ProfessorAccountId(otherProfessor, brunoAccount)));

        assertThat(api.findAccountIds(professors))
                .containsExactlyInAnyOrderEntriesOf(Map.of(PROFESSOR_ID, anaAccount, otherProfessor, brunoAccount));
    }

    @Test
    void findAccountIdsOfAnEmptyPageDoesNotQuery() {
        assertThat(api.findAccountIds(Set.of())).isEmpty();
        verifyNoInteractions(accounts);
    }

    private static UserAccount professorAccount() {
        return withId(UserAccount.forProfessor(PROFESSOR_ID, "ana@ucsal.br", NOW));
    }

    private static UserAccount withId(UserAccount account) {
        ReflectionTestUtils.setField(account, "id", UUID.randomUUID());
        return account;
    }
}
