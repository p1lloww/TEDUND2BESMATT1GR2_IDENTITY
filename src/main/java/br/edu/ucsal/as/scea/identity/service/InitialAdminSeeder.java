package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.persistence.Role;
import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;

/**
 * Creates the initial administrator on startup, when there is no administrator yet (D15, D25).
 *
 * <p>Only the administrator registers professors, so the first one is born here, without a
 * professor linked. E-mail and password come from the environment ({@code SCEA_ADMIN_EMAIL},
 * {@code SCEA_ADMIN_PASSWORD}), never from the code, and only the BCrypt hash is stored (RNF009).
 * Idempotent: once an administrator exists, it does nothing, so changing the variables later
 * does not change the account.
 */
@Component
class InitialAdminSeeder implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(InitialAdminSeeder.class);

    private final UserAccountRepository accounts;
    private final PasswordEncoder passwordEncoder;
    private final Clock clock;
    private final String email;
    private final String password;

    InitialAdminSeeder(UserAccountRepository accounts, PasswordEncoder passwordEncoder, Clock clock,
                       @Value("${scea.admin.email:}") String email,
                       @Value("${scea.admin.password:}") String password) {
        this.accounts = accounts;
        this.passwordEncoder = passwordEncoder;
        this.clock = clock;
        this.email = email;
        this.password = password;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        if (accounts.existsByRolesContaining(Role.ADMIN)) {
            return;
        }
        // Without an administrator nobody can use the system: stop the startup with a clear message.
        if (email.isBlank() || password.isBlank()) {
            throw new IllegalStateException(
                    "No administrator account found: set SCEA_ADMIN_EMAIL and SCEA_ADMIN_PASSWORD to create the initial one.");
        }
        String login = email.strip();
        accounts.save(UserAccount.initialAdmin(login, passwordEncoder.encode(password), clock.instant()));
        log.info("Initial administrator account created for {}", login);
    }
}
