package br.edu.ucsal.as.scea.identity.persistence;

import br.edu.ucsal.as.scea.shared.exception.BusinessRuleException;
import jakarta.persistence.CollectionTable;
import jakarta.persistence.Column;
import jakarta.persistence.ElementCollection;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.Collections;
import java.util.HashSet;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Access account, the "Usuário" of the requirements (RF002, D15, D25).
 *
 * <p>It is not the person: the person is the professor of the Academic Structure module, linked
 * here only by id, without a foreign key (D16). The initial administrator has no professor (D15).
 * The login is a copy of the professor's e-mail, unique ignoring case (RN027). The account is
 * born without a password and only authenticates after the professor defines it through the
 * invitation (D25). Profiles accumulate (D04). Following D24, the rules that depend only on these
 * data are here; the ones that need other accounts (last active administrator) stay in the service.
 */
@Entity
@Table(name = "identity_user_account")
public class UserAccount {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(name = "professor_id", updatable = false)
    private UUID professorId;

    @Column(name = "login", nullable = false, length = 254)
    private String login;

    @Column(name = "password_hash", length = 100)
    private String passwordHash;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 10)
    private AccountStatus status;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    /** Goes in every login token; adding 1 revokes all the tokens issued before (IDA-04). */
    @Column(name = "token_version", nullable = false)
    private int tokenVersion;

    // Few values and needed on every login, so loaded with the account.
    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "identity_user_account_role", joinColumns = @JoinColumn(name = "account_id"))
    @Enumerated(EnumType.STRING)
    @Column(name = "role", nullable = false, length = 20)
    private Set<Role> roles = new HashSet<>();

    /** For JPA only. */
    protected UserAccount() {
    }

    private UserAccount(UUID professorId, String login, String passwordHash, Role role, Instant createdAt) {
        this.professorId = professorId;
        this.login = login;
        this.passwordHash = passwordHash;
        this.status = AccountStatus.ACTIVE;
        this.createdAt = createdAt;
        this.roles.add(role);
    }

    /**
     * Account of a professor: no password until the invitation is used (D25) and only the
     * Usuário profile (D04). Called by the account creation of IDA-07.
     */
    public static UserAccount forProfessor(UUID professorId, String email, Instant now) {
        return new UserAccount(professorId, email.strip(), null, Role.USER, now);
    }

    /**
     * Initial administrator, created by the seed: no professor linked and only the
     * Administrador profile (D15). The hash comes ready; the password never reaches the entity.
     */
    public static UserAccount initialAdmin(String email, String passwordHash, Instant now) {
        return new UserAccount(null, email, passwordHash, Role.ADMIN, now);
    }

    // ---------------------------------------------------------------- authentication

    /** False while the invitation is pending (D25). */
    public boolean hasPassword() {
        return passwordHash != null;
    }

    public boolean isActive() {
        return status == AccountStatus.ACTIVE;
    }

    /** Only an active account with a defined password logs in (RF048, RN028, D25). */
    public boolean canAuthenticate() {
        return isActive() && hasPassword();
    }

    /**
     * Revokes every login token issued so far (IDA-04, RF003): the next request with any of them
     * gets 401 and the person logs in again. Used by the logout and when a profile is removed.
     */
    public void revokeTokens() {
        tokenVersion++;
    }

    /**
     * Stores the password the person defined through the link (RF048, D25). The hash comes ready;
     * the password never reaches the entity (RNF009). Sessions opened with the old password end.
     */
    public void definePassword(String passwordHash) {
        if (passwordHash == null || passwordHash.isBlank()) {
            throw new IllegalArgumentException("passwordHash must not be blank");
        }
        if (!isActive()) {
            throw new BusinessRuleException("A conta está inativa e não pode definir senha.");
        }
        this.passwordHash = passwordHash;
        revokeTokens();
    }

    /**
     * Copies the new e-mail of the professor as the login (RF016, RN027, D15). Uniqueness among
     * accounts needs the other accounts, so the service checks it.
     */
    public void changeLogin(String email) {
        if (email == null || email.isBlank()) {
            throw new IllegalArgumentException("email must not be blank");
        }
        this.login = email.strip();
    }

    /**
     * Blocks the login when the professor is deactivated (RF017, RN028). Tokens already issued stop
     * working at once; the pending password links are revoked by the service.
     */
    public void deactivate() {
        status = AccountStatus.INACTIVE;
        revokeTokens();
    }

    // ---------------------------------------------------------------- profiles (RF019)

    public boolean hasRole(Role role) {
        return roles.contains(role);
    }

    /**
     * Adds a profile (RF019). Collaborator is always given by hand, never automatically (D15).
     * An account without a professor can only be an administrator: the collaborator's scope is the
     * professor's CA (RN015) and only professors make requests (D26).
     */
    public void grant(Role role) {
        if (!isActive()) {
            throw new BusinessRuleException("A conta está inativa e não pode receber perfis.");
        }
        if (hasRole(role)) {
            throw new BusinessRuleException("role", "A conta já tem este perfil.");
        }
        if (role != Role.ADMIN && professorId == null) {
            throw new BusinessRuleException("role",
                    "Conta sem docente vinculado só pode ter o perfil Administrador.");
        }
        roles.add(role);
    }

    /**
     * Removes a profile (RF019). Every professor keeps the Usuário profile (D04) and no account is
     * left without a profile. Keeping at least one active administrator is checked by the service.
     */
    public void revoke(Role role) {
        if (!hasRole(role)) {
            throw new BusinessRuleException("role", "A conta não tem este perfil.");
        }
        if (role == Role.USER && professorId != null) {
            throw new BusinessRuleException("role", "Todo docente tem o perfil Usuário, que não pode ser retirado.");
        }
        if (roles.size() == 1) {
            throw new BusinessRuleException("role", "A conta precisa ter ao menos um perfil.");
        }
        roles.remove(role);
        // The tokens already issued still carry the removed profile: they stop working now.
        revokeTokens();
    }

    // ---------------------------------------------------------------- getters

    public UUID getId() {
        return id;
    }

    /** Empty for the initial administrator (D15). */
    public Optional<UUID> getProfessorId() {
        return Optional.ofNullable(professorId);
    }

    public String getLogin() {
        return login;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public AccountStatus getStatus() {
        return status;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public int getTokenVersion() {
        return tokenVersion;
    }

    public Set<Role> getRoles() {
        return Collections.unmodifiableSet(roles);
    }
}
