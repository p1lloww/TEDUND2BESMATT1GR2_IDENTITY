package br.edu.ucsal.as.scea.identity.persistence;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Persistence of {@link PasswordToken}. Queries always parameterized (RNF015). */
public interface PasswordTokenRepository extends JpaRepository<PasswordToken, UUID> {

    /**
     * Token of a link, locked until the end of the transaction: two clicks on the same link at the
     * same time are served one after the other, and the second finds it already used (RN026).
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<PasswordToken> findByTokenHash(String tokenHash);

    /** Tokens of the account not used nor revoked yet, expired or not, to be revoked (RN026). */
    @Query("select t from PasswordToken t where t.accountId = :accountId and t.usedAt is null and t.revokedAt is null")
    List<PasswordToken> findOpenByAccountId(UUID accountId);
}
