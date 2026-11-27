package br.edu.ucsal.as.scea.identity.persistence;

import br.edu.ucsal.as.scea.shared.exception.BusinessRuleException;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Token of a link to define the password, by invitation or reset (RF048, RN026, D25).
 *
 * <p>Only the SHA-256 of the token is stored, never the value: whoever reads the table cannot use
 * the links. A token is pending until it is used, revoked by a newer link or expires; once it
 * leaves that state it never comes back (single use). Following D24, these rules are here.
 */
@Entity
@Table(name = "identity_password_token")
public class PasswordToken {

    /** Same message for every refusal: the answer does not tell whether the link ever existed. */
    public static final String INVALID_LINK = "Link inválido ou expirado. Peça um novo link.";

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "account_id", nullable = false, updatable = false)
    private UUID accountId;

    @Enumerated(EnumType.STRING)
    @Column(name = "purpose", nullable = false, updatable = false, length = 10)
    private PasswordTokenPurpose purpose;

    // char(64) in the table: a SHA-256 in hexadecimal always has 64 characters.
    @JdbcTypeCode(SqlTypes.CHAR)
    @Column(name = "token_hash", nullable = false, updatable = false, length = 64)
    private String tokenHash;

    @Column(name = "expires_at", nullable = false, updatable = false)
    private Instant expiresAt;

    @Column(name = "used_at")
    private Instant usedAt;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    /** For JPA only. */
    protected PasswordToken() {
    }

    /**
     * New pending token, valid for the time of its purpose (48 h invite, 1 h reset).
     *
     * @param tokenHash SHA-256 of the token, in lowercase hexadecimal
     */
    public PasswordToken(UUID accountId, PasswordTokenPurpose purpose, String tokenHash, Instant now) {
        this.accountId = Objects.requireNonNull(accountId, "accountId");
        this.purpose = Objects.requireNonNull(purpose, "purpose");
        this.tokenHash = Objects.requireNonNull(tokenHash, "tokenHash");
        this.createdAt = Objects.requireNonNull(now, "now");
        this.expiresAt = now.plus(purpose.getValidity());
    }

    /** Not used, not revoked and not expired. */
    public boolean isPending(Instant now) {
        return usedAt == null && revokedAt == null && now.isBefore(expiresAt);
    }

    /**
     * Marks the token as used when the password is defined (single use, RN026).
     *
     * @throws BusinessRuleException when it is no longer pending
     */
    public void use(Instant now) {
        if (!isPending(now)) {
            throw new BusinessRuleException("token", INVALID_LINK);
        }
        usedAt = now;
    }

    /**
     * Invalidates the token because a newer link was sent, the login changed or the account was
     * deactivated (RN026, RN028). A token already used stays used: the two ends never mix.
     */
    public void revoke(Instant now) {
        if (usedAt == null && revokedAt == null) {
            revokedAt = now;
        }
    }

    public UUID getId() {
        return id;
    }

    public UUID getAccountId() {
        return accountId;
    }

    public PasswordTokenPurpose getPurpose() {
        return purpose;
    }

    public String getTokenHash() {
        return tokenHash;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public Instant getUsedAt() {
        return usedAt;
    }

    public Instant getRevokedAt() {
        return revokedAt;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
