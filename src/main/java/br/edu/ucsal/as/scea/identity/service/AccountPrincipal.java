package br.edu.ucsal.as.scea.identity.service;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.User;

import java.util.Collection;
import java.util.Optional;
import java.util.UUID;

/**
 * The account as Spring Security sees it during the login (RNF007): the {@link User} fields plus
 * the account id, which becomes the subject of the token (D15: the login e-mail can change, the id
 * cannot), and the professor linked to it, which goes in the token too (IDA-03, D49).
 */
class AccountPrincipal extends User {

    private final UUID accountId;
    private final UUID professorId;
    private final int tokenVersion;

    AccountPrincipal(UUID accountId, UUID professorId, String login, String passwordHash, boolean enabled,
                     int tokenVersion, Collection<? extends GrantedAuthority> authorities) {
        super(login, passwordHash, enabled, true, true, true, authorities);
        this.accountId = accountId;
        this.professorId = professorId;
        this.tokenVersion = tokenVersion;
    }

    UUID getAccountId() {
        return accountId;
    }

    /** Professor of the account; empty for an account without professor, like the initial administrator (D15). */
    Optional<UUID> getProfessorId() {
        return Optional.ofNullable(professorId);
    }

    /** Version written in the token; the logout changes it in the database (IDA-04). */
    int getTokenVersion() {
        return tokenVersion;
    }
}
