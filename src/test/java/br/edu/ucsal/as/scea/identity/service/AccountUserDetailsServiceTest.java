package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.persistence.AccountStatus;
import br.edu.ucsal.as.scea.identity.persistence.Role;
import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;

/**
 * Translation of the account into what Spring Security uses on the login (RNF008, RN028, D25),
 * with the repository replaced by a mock.
 */
@ExtendWith(MockitoExtension.class)
class AccountUserDetailsServiceTest {

    private static final Instant NOW = Instant.parse("2026-10-08T12:00:00Z");
    private static final String HASH = "$2a$10$hash";

    @Mock
    private UserAccountRepository accounts;

    private AccountUserDetailsService service() {
        return new AccountUserDetailsService(accounts);
    }

    private static UserAccount withId(UserAccount account) {
        ReflectionTestUtils.setField(account, "id", UUID.randomUUID());
        return account;
    }

    @Test
    void activeAccountWithPasswordIsEnabledWithIdHashAndRoles() {
        UserAccount admin = withId(UserAccount.initialAdmin("admin@scea.local", HASH, NOW));
        when(accounts.findByLoginIgnoreCase("ADMIN@scea.local")).thenReturn(Optional.of(admin));

        AccountPrincipal principal = service().loadUserByUsername("ADMIN@scea.local");

        assertThat(principal.getAccountId()).isEqualTo(admin.getId());
        assertThat(principal.getUsername()).isEqualTo("admin@scea.local");
        assertThat(principal.getPassword()).isEqualTo(HASH);
        assertThat(principal.isEnabled()).isTrue();
        assertThat(principal.getAuthorities()).extracting(GrantedAuthority::getAuthority)
                .containsExactly("ROLE_ADMIN");
    }

    @Test
    void accumulatedProfilesBecomeOneAuthorityEach() {
        UserAccount coordinator = withId(UserAccount.forProfessor(UUID.randomUUID(), "fulano@ucsal.br", NOW));
        ReflectionTestUtils.setField(coordinator, "passwordHash", HASH);
        coordinator.grant(Role.COLLABORATOR);
        when(accounts.findByLoginIgnoreCase("fulano@ucsal.br")).thenReturn(Optional.of(coordinator));

        AccountPrincipal principal = service().loadUserByUsername("fulano@ucsal.br");

        assertThat(principal.getAuthorities()).extracting(GrantedAuthority::getAuthority)
                .containsExactlyInAnyOrder("ROLE_USER", "ROLE_COLLABORATOR");
    }

    @Test
    void loginIsStrippedBeforeTheLookup() {
        UserAccount admin = withId(UserAccount.initialAdmin("admin@scea.local", HASH, NOW));
        when(accounts.findByLoginIgnoreCase("admin@scea.local")).thenReturn(Optional.of(admin));

        assertThat(service().loadUserByUsername("  admin@scea.local ").getAccountId()).isEqualTo(admin.getId());
    }

    @Test
    void accountWithoutPasswordIsDisabled() {
        UserAccount invited = withId(UserAccount.forProfessor(UUID.randomUUID(), "fulano@ucsal.br", NOW));
        when(accounts.findByLoginIgnoreCase("fulano@ucsal.br")).thenReturn(Optional.of(invited));

        AccountPrincipal principal = service().loadUserByUsername("fulano@ucsal.br");

        assertThat(principal.isEnabled()).isFalse();
        assertThat(principal.getPassword()).isEqualTo(AccountUserDetailsService.NO_PASSWORD);
    }

    @Test
    void inactiveAccountIsDisabled() {
        UserAccount admin = withId(UserAccount.initialAdmin("admin@scea.local", HASH, NOW));
        ReflectionTestUtils.setField(admin, "status", AccountStatus.INACTIVE);
        when(accounts.findByLoginIgnoreCase("admin@scea.local")).thenReturn(Optional.of(admin));

        assertThat(service().loadUserByUsername("admin@scea.local").isEnabled()).isFalse();
    }

    @Test
    void unknownLoginThrowsUsernameNotFound() {
        when(accounts.findByLoginIgnoreCase("ninguem@scea.local")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service().loadUserByUsername("ninguem@scea.local"))
                .isInstanceOf(UsernameNotFoundException.class);
    }
}
