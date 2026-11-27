package br.edu.ucsal.as.scea.identity.persistence;

import static org.assertj.core.api.Assertions.assertThat;

import br.edu.ucsal.as.scea.TestcontainersConfiguration;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * The locked query of the administrators (IDA-05, RF019) against the real PostgreSQL: it finds the
 * active accounts with the profile, ordered by id, and runs with the write lock. Each test runs in
 * a transaction that is rolled back at the end, so the database is left as it was.
 */
@SpringBootTest
@Import(TestcontainersConfiguration.class)
@Transactional
class UserAccountRolesRepositoryTest {

    @Autowired
    private UserAccountRepository accounts;

    @Test
    void findsOnlyTheActiveAccountsWithTheProfile() {
        Instant now = Instant.parse("2026-10-11T12:00:00Z");
        UserAccount activeAdmin = UserAccount.forProfessor(UUID.randomUUID(), "ativo.admin@ucsal.br", now);
        activeAdmin.grant(Role.ADMIN);
        UserAccount inactiveAdmin = UserAccount.forProfessor(UUID.randomUUID(), "inativo.admin@ucsal.br", now);
        inactiveAdmin.grant(Role.ADMIN);
        inactiveAdmin.deactivate();
        UserAccount plainUser = UserAccount.forProfessor(UUID.randomUUID(), "docente@ucsal.br", now);
        accounts.saveAllAndFlush(List.of(activeAdmin, inactiveAdmin, plainUser));

        List<UserAccount> found = accounts.findByRolesContainingAndStatusOrderById(Role.ADMIN, AccountStatus.ACTIVE);

        assertThat(found).extracting(UserAccount::getId).contains(activeAdmin.getId())
                .doesNotContain(inactiveAdmin.getId(), plainUser.getId());
        // PostgreSQL orders uuid byte by byte, unsigned; UUID.compareTo in Java is signed and would
        // disagree for ids starting with 8 to f. The hex text orders like the database does.
        assertThat(found).extracting(account -> account.getId().toString()).isSorted();
        // The count the service checks after the lock follows the same criteria.
        assertThat(accounts.countByRolesContainingAndStatus(Role.ADMIN, AccountStatus.ACTIVE)).isEqualTo(found.size());
    }
}
