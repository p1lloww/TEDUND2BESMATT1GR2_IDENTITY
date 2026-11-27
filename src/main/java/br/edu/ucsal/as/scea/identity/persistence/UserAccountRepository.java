package br.edu.ucsal.as.scea.identity.persistence;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Persistence of {@link UserAccount}. The profiles are saved with the account, so they have no
 * repository of their own. Queries always parameterized (RNF015).
 *
 * <p>The login lookups use an explicit {@code lower()}: the derived {@code IgnoreCase} generates
 * {@code upper(login) = upper(?)}, which cannot use the {@code lower(login)} unique index and
 * reads the whole table (RN027).
 */
public interface UserAccountRepository extends JpaRepository<UserAccount, UUID> {

    /** Login lookup ignoring case (RN027), served by the {@code lower(login)} unique index. */
    @Query("select a from UserAccount a where lower(a.login) = lower(:login)")
    Optional<UserAccount> findByLoginIgnoreCase(String login);

    /** Whether the login is already taken, ignoring case (RN027); same index as above. */
    @Query("select count(a) > 0 from UserAccount a where lower(a.login) = lower(:login)")
    boolean existsByLoginIgnoreCase(String login);

    /** Whether another account already has the login, ignoring case (RN027); same index as above. */
    @Query("select count(a) > 0 from UserAccount a where lower(a.login) = lower(:login) and a.id <> :id")
    boolean existsByLoginIgnoreCaseAndIdNot(String login, UUID id);

    /** Account of the professor; at most one, by the unique index on {@code professor_id} (D15). */
    Optional<UserAccount> findByProfessorId(UUID professorId);

    /**
     * Account ids of several professors at once, for a page of professors (EST-11). Only the ids:
     * loading the accounts would bring the profiles of each one in a query of its own.
     */
    @Query("select new br.edu.ucsal.as.scea.identity.persistence.ProfessorAccountId(a.professorId, a.id) "
            + "from UserAccount a where a.professorId in :professorIds")
    List<ProfessorAccountId> findAccountIdsByProfessorIdIn(Collection<UUID> professorIds);

    /** Whether any account has the profile, e.g. an administrator already exists (D15). */
    boolean existsByRolesContaining(Role role);

    /**
     * Accounts with the profile and the status, locked for writing until the end of the transaction
     * and always in the same order (by id, so two requests cannot lock each other). Used before
     * removing the Administrador profile: two administrators revoking each other at the same time
     * would otherwise both see "another one is left" and leave the system without any (RF019).
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    List<UserAccount> findByRolesContainingAndStatusOrderById(Role role, AccountStatus status);

    /**
     * Number of accounts with the profile and the status. Called after the lock above: a request that
     * waited for the lock gets the rows of the locking query as they were when it started (the
     * profiles are in another table, which the lock does not cover), while this new query already
     * sees what the other request committed (RF019).
     */
    long countByRolesContainingAndStatus(Role role, AccountStatus status);
}
