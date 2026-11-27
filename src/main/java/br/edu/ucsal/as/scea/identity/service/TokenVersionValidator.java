package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

import java.util.Optional;
import java.util.UUID;

/**
 * Refuses a token that was revoked on the server (IDA-04, RF003, RNF014).
 *
 * <p>Runs on every request, after the signature, expiration and issuer checks. The token is valid
 * only while the account exists, is active (RN028) and still has the version written in the
 * {@value #VERSION_CLAIM} claim on the login. The logout adds 1 to the version, so every token
 * issued before it stops working; the same happens when a profile is revoked (RF019). A refused
 * token gets 401, like an expired one.
 */
@Component
class TokenVersionValidator implements OAuth2TokenValidator<Jwt> {

    /** Claim with the token version of the account when the token was issued. */
    static final String VERSION_CLAIM = "ver";

    private static final OAuth2TokenValidatorResult REVOKED = OAuth2TokenValidatorResult.failure(
            new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, "The token was revoked", null));

    private final UserAccountRepository accounts;

    TokenVersionValidator(UserAccountRepository accounts) {
        this.accounts = accounts;
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        Optional<UUID> accountId = accountId(jwt);
        // Tokens issued before IDA-04 have no version: they are refused and the user logs in again.
        if (accountId.isEmpty() || !(jwt.getClaims().get(VERSION_CLAIM) instanceof Number version)) {
            return REVOKED;
        }
        boolean valid = accounts.findById(accountId.get())
                .map(account -> account.isActive() && account.getTokenVersion() == version.longValue())
                .orElse(false);
        return valid ? OAuth2TokenValidatorResult.success() : REVOKED;
    }

    private static Optional<UUID> accountId(Jwt jwt) {
        try {
            return Optional.of(UUID.fromString(jwt.getSubject()));
        } catch (IllegalArgumentException | NullPointerException ex) {
            return Optional.empty();
        }
    }
}
