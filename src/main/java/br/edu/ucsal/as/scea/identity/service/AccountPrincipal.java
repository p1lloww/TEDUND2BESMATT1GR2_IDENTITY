package br.edu.ucsal.as.scea.identity.service;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.User;

import java.util.Collection;
import java.util.UUID;

/**
 * The account as Spring Security sees it during the login (RNF007): the {@link User} fields plus
 * the account id, which becomes the subject of the token (D15: the login e-mail can change, the id
 * cannot).
 */
class AccountPrincipal extends User {

    private final UUID accountId;
    private final int tokenVersion;

    AccountPrincipal(UUID accountId, String login, String passwordHash, boolean enabled, int tokenVersion,
                     Collection<? extends GrantedAuthority> authorities) {
        super(login, passwordHash, enabled, true, true, true, authorities);
        this.accountId = accountId;
        this.tokenVersion = tokenVersion;
    }

    UUID getAccountId() {
        return accountId;
    }

    /** Version written in the token; the logout changes it in the database (IDA-04). */
    int getTokenVersion() {
        return tokenVersion;
    }
}
