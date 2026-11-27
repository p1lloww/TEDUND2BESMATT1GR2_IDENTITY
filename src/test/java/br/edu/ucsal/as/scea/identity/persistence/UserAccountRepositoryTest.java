package br.edu.ucsal.as.scea.identity.persistence;

import br.edu.ucsal.as.scea.TestcontainersConfiguration;
import jakarta.persistence.EntityManager;
import org.hibernate.Session;
import org.hibernate.stat.Statistics;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Login lookups against the real PostgreSQL (RN027). Each test runs in a transaction that is
 * rolled back at the end, so the database is left as it was.
 */
@SpringBootTest
@Import(TestcontainersConfiguration.class)
@Transactional
class UserAccountRepositoryTest {

    @Autowired
    private UserAccountRepository accounts;

    @Autowired
    private EntityManager entityManager;

    @Test
    void findsTheLoginIgnoringCase() {
        UserAccount saved = accounts.saveAndFlush(
                UserAccount.forProfessor(UUID.randomUUID(), "Fulano.Teste@UCSal.br", Instant.now()));

        assertThat(accounts.findByLoginIgnoreCase("fulano.teste@ucsal.BR"))
                .map(UserAccount::getId)
                .contains(saved.getId());
        assertThat(accounts.existsByLoginIgnoreCase("FULANO.TESTE@UCSAL.BR")).isTrue();
    }

    @Test
    void unknownLoginIsNotFound() {
        assertThat(accounts.findByLoginIgnoreCase("ninguem@ucsal.br")).isEmpty();
        assertThat(accounts.existsByLoginIgnoreCase("ninguem@ucsal.br")).isFalse();
    }

    @Test
    void findsTheAccountIdsOfSeveralProfessorsInOneQuery() {
        // EST-11: the accounts of a page of professors in one query.
        UUID ana = UUID.randomUUID();
        UUID bruno = UUID.randomUUID();
        UserAccount anaAccount = accounts.saveAndFlush(UserAccount.forProfessor(ana, "ana.teste@ucsal.br", Instant.now()));
        UserAccount brunoAccount = accounts.saveAndFlush(
                UserAccount.forProfessor(bruno, "bruno.teste@ucsal.br", Instant.now()));
        // Out of the persistence context, as in a real request: nothing comes from memory.
        entityManager.clear();
        Statistics statistics = entityManager.unwrap(Session.class).getSessionFactory().getStatistics();
        statistics.setStatisticsEnabled(true);
        statistics.clear();

        List<ProfessorAccountId> found = accounts.findAccountIdsByProfessorIdIn(List.of(ana, bruno, UUID.randomUUID()));

        assertThat(found).containsExactlyInAnyOrder(
                new ProfessorAccountId(ana, anaAccount.getId()), new ProfessorAccountId(bruno, brunoAccount.getId()));
        // No query per account for the profiles (they are loaded with the entity, not with the ids).
        assertThat(statistics.getPrepareStatementCount()).isEqualTo(1);
    }
}
