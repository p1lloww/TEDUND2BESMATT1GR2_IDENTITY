package br.edu.ucsal.as.scea.identity.service;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

/**
 * Issues the login token (IDA-02, D09): a JWT signed with HS256.
 *
 * <p>Claims: {@code iss} = {@value #ISSUER}, {@code sub} = account id (never the e-mail, which can
 * change, D15), {@code iat}, {@code exp} (login time + {@code SCEA_JWT_EXPIRATION}, RNF014),
 * {@code roles} with the accumulated profiles (D04) and {@code ver} with the token version of the
 * account, checked on every request so the logout can revoke the token (IDA-04). An account of a
 * professor also gets {@code professorId} (IDA-03, D49): the spaces and requests services find the
 * professor of the logged-in account without asking this service; the professor of an account never
 * changes. The payload is readable by anyone, so it carries nothing secret.
 */
@Service
class TokenService {

    static final String ISSUER = "scea";

    /** Claim with the professor of the account; absent for an account without professor (D15). */
    static final String PROFESSOR_ID_CLAIM = "professorId";
    private static final String ROLE_PREFIX = "ROLE_";

    private final JwtEncoder encoder;
    private final JwtProperties properties;
    private final Clock clock;

    TokenService(JwtEncoder encoder, JwtProperties properties, Clock clock) {
        this.encoder = encoder;
        this.properties = properties;
        this.clock = clock;
    }

    IssuedToken issue(AccountPrincipal principal) {
        // The token keeps whole seconds; the response shows the same instant as the exp claim.
        Instant now = clock.instant().truncatedTo(ChronoUnit.SECONDS);
        Instant expiresAt = now.plus(properties.expiration());
        List<String> roles = principal.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .map(authority -> authority.substring(ROLE_PREFIX.length()))
                .sorted()
                .toList();
        JwtClaimsSet.Builder claims = JwtClaimsSet.builder()
                .issuer(ISSUER)
                .subject(principal.getAccountId().toString())
                .issuedAt(now)
                .expiresAt(expiresAt)
                .claim(AuthenticationConfig.ROLES_CLAIM, roles)
                .claim(TokenVersionValidator.VERSION_CLAIM, principal.getTokenVersion());
        principal.getProfessorId().ifPresent(professorId -> claims.claim(PROFESSOR_ID_CLAIM, professorId.toString()));
        // The header must name the algorithm: without it Nimbus would try RS256.
        JwsHeader header = JwsHeader.with(MacAlgorithm.HS256).build();
        String value = encoder.encode(JwtEncoderParameters.from(header, claims.build())).getTokenValue();
        return new IssuedToken(value, expiresAt, roles);
    }

    record IssuedToken(String value, Instant expiresAt, List<String> roles) {
    }
}
