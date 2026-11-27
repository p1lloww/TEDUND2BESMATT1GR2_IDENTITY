package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/**
 * Loads the account for the login from PostgreSQL, never from memory (RNF008).
 *
 * <p>The "username" of Spring Security is the login e-mail, looked up ignoring case (RN027).
 * Each profile becomes an authority with the {@code ROLE_} prefix (D04). The account is disabled
 * when it is inactive (RN028) or has no password yet (D25): the provider refuses it before
 * comparing the password, and the login answers with the same generic message in every case.
 */
@Service
class AccountUserDetailsService implements UserDetailsService {

    /**
     * {@link org.springframework.security.core.userdetails.User} refuses a null password. An
     * account without password is always disabled, so this value is never compared.
     */
    static final String NO_PASSWORD = "";

    private final UserAccountRepository accounts;

    AccountUserDetailsService(UserAccountRepository accounts) {
        this.accounts = accounts;
    }

    @Override
    @Transactional(readOnly = true)
    public AccountPrincipal loadUserByUsername(String login) {
        UserAccount account = accounts.findByLoginIgnoreCase(login.strip())
                .orElseThrow(() -> new UsernameNotFoundException("Account not found"));
        List<SimpleGrantedAuthority> authorities = account.getRoles().stream()
                .map(role -> new SimpleGrantedAuthority("ROLE_" + role.name()))
                .toList();
        String passwordHash = account.hasPassword() ? account.getPasswordHash() : NO_PASSWORD;
        return new AccountPrincipal(account.getId(), account.getProfessorId().orElse(null), account.getLogin(),
                passwordHash, account.canAuthenticate(), account.getTokenVersion(), authorities);
    }
}
