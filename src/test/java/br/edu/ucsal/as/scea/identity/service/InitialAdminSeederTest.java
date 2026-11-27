package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.persistence.Role;
import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Seed of the initial administrator (D15, D25) with the repository replaced by a mock.
 * The encoder is the real BCrypt, with the lowest cost to keep the test fast.
 */
@ExtendWith(MockitoExtension.class)
class InitialAdminSeederTest {

    private static final Instant NOW = Instant.parse("2026-10-08T12:00:00Z");
    private static final String PASSWORD = "senha-do-admin-123";

    @Mock
    private UserAccountRepository accounts;

    private final PasswordEncoder passwordEncoder = new BCryptPasswordEncoder(4);
    private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);

    private InitialAdminSeeder seeder(String email, String password) {
        return new InitialAdminSeeder(accounts, passwordEncoder, clock, email, password);
    }

    @Test
    void createsTheAdminWithTheHashAndNeverThePassword() {
        when(accounts.existsByRolesContaining(Role.ADMIN)).thenReturn(false);

        seeder("  admin@scea.local ", PASSWORD).run(null);

        ArgumentCaptor<UserAccount> saved = ArgumentCaptor.forClass(UserAccount.class);
        verify(accounts).save(saved.capture());
        UserAccount admin = saved.getValue();
        assertThat(admin.getLogin()).isEqualTo("admin@scea.local");
        assertThat(admin.getRoles()).containsExactly(Role.ADMIN);
        assertThat(admin.getProfessorId()).isEmpty();
        assertThat(admin.getCreatedAt()).isEqualTo(NOW);
        assertThat(admin.getPasswordHash()).isNotEqualTo(PASSWORD).startsWith("$2a$");
        assertThat(passwordEncoder.matches(PASSWORD, admin.getPasswordHash())).isTrue();
        assertThat(admin.canAuthenticate()).isTrue();
    }

    @Test
    void doesNothingWhenAnAdminAlreadyExists() {
        when(accounts.existsByRolesContaining(Role.ADMIN)).thenReturn(true);

        seeder("admin@scea.local", PASSWORD).run(null);

        verify(accounts, never()).save(any());
    }

    @Test
    void existingAdminDoesNotNeedTheVariables() {
        when(accounts.existsByRolesContaining(Role.ADMIN)).thenReturn(true);

        seeder("", "").run(null);

        verify(accounts, never()).save(any());
    }

    @Test
    void stopsTheStartupWhenThereIsNoAdminAndTheVariablesAreMissing() {
        when(accounts.existsByRolesContaining(Role.ADMIN)).thenReturn(false);

        assertThatThrownBy(() -> seeder("admin@scea.local", " ").run(null))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("SCEA_ADMIN_EMAIL and SCEA_ADMIN_PASSWORD");
        assertThatThrownBy(() -> seeder("", PASSWORD).run(null))
                .isInstanceOf(IllegalStateException.class);
        verify(accounts, never()).save(any());
    }
}
