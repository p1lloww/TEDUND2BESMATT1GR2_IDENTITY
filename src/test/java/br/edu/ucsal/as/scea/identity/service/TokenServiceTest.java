package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.service.TokenService.IssuedToken;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtValidationException;

import javax.crypto.SecretKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Token issued on the login and checked on every request (IDA-02, D09), with the real encoder,
 * decoder and converter of {@link AuthenticationConfig}. No Spring context, no database.
 */
class TokenServiceTest {

    private static final Duration ONE_HOUR = Duration.ofHours(1);
    private static final UUID ACCOUNT_ID = UUID.randomUUID();

    private final AuthenticationConfig config = new AuthenticationConfig();
    private final SecretKey key = config.jwtSecretKey(properties("segredo-de-teste-com-mais-de-32-bytes!!"));
    private final JwtEncoder encoder = config.jwtEncoder(key);
    private final JwtDecoder decoder = AuthenticationConfig.signedTokenDecoder(key);

    private static JwtProperties properties(String secret) {
        return new JwtProperties(secret, ONE_HOUR);
    }

    private TokenService tokenService(Instant now) {
        return new TokenService(encoder, properties("unused"), Clock.fixed(now, ZoneOffset.UTC));
    }

    private static AccountPrincipal principal(String... authorities) {
        return principalOf(null, authorities);
    }

    private static AccountPrincipal principalOf(UUID professorId, String... authorities) {
        List<GrantedAuthority> granted = java.util.Arrays.stream(authorities)
                .<GrantedAuthority>map(SimpleGrantedAuthority::new).toList();
        return new AccountPrincipal(ACCOUNT_ID, professorId, "fulano@ucsal.br", "$2a$10$hash", true, 3, granted);
    }

    /** The spaces and requests services read the professor of the logged-in account from the token (IDA-03, D49). */
    @Test
    void tokenOfAProfessorCarriesTheProfessorId() {
        UUID professorId = UUID.randomUUID();

        Jwt jwt = decoder.decode(tokenService(Instant.now()).issue(principalOf(professorId, "ROLE_USER")).value());

        assertThat(jwt.getClaimAsString(TokenService.PROFESSOR_ID_CLAIM)).isEqualTo(professorId.toString());
    }

    /** The initial administrator has no professor (D15): no claim, instead of an empty one. */
    @Test
    void tokenOfAnAccountWithoutProfessorHasNoProfessorId() {
        Jwt jwt = decoder.decode(tokenService(Instant.now()).issue(principal("ROLE_ADMIN")).value());

        assertThat(jwt.hasClaim(TokenService.PROFESSOR_ID_CLAIM)).isFalse();
    }

    @Test
    void issuedTokenIsAcceptedByTheDecoderWithTheExpectedClaims() {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);

        IssuedToken token = tokenService(now).issue(principal("ROLE_USER", "ROLE_COLLABORATOR"));
        Jwt jwt = decoder.decode(token.value());

        assertThat(jwt.getSubject()).isEqualTo(ACCOUNT_ID.toString());
        assertThat(jwt.getClaimAsString("iss")).isEqualTo("scea");
        assertThat(jwt.getIssuedAt()).isEqualTo(now);
        assertThat(jwt.getExpiresAt()).isEqualTo(now.plus(ONE_HOUR)).isEqualTo(token.expiresAt());
        assertThat(jwt.getClaimAsStringList("roles")).containsExactly("COLLABORATOR", "USER");
        assertThat(jwt.getHeaders().get("alg")).hasToString("HS256");
        assertThat(token.roles()).containsExactly("COLLABORATOR", "USER");
        // IDA-04: the version of the account, checked on every request.
        assertThat(((Number) jwt.getClaims().get("ver")).intValue()).isEqualTo(3);
    }

    @Test
    void expirationFollowsTheConfiguration() {
        // RNF014: SCEA_JWT_EXPIRATION sets how long the token lives.
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        TokenService fifteenMinutes = new TokenService(encoder,
                new JwtProperties("unused", Duration.ofMinutes(15)), Clock.fixed(now, ZoneOffset.UTC));

        IssuedToken token = fifteenMinutes.issue(principal("ROLE_USER"));

        assertThat(decoder.decode(token.value()).getExpiresAt()).isEqualTo(now.plus(Duration.ofMinutes(15)));
    }

    @Test
    void tokenCarriesNeitherEmailNorPassword() {
        IssuedToken token = tokenService(Instant.now()).issue(principal("ROLE_ADMIN"));

        assertThat(decoder.decode(token.value()).getClaims().values())
                .doesNotContain("fulano@ucsal.br", "$2a$10$hash");
    }

    @Test
    void rolesClaimBecomesRoleAuthoritiesOnTheRequests() {
        IssuedToken token = tokenService(Instant.now()).issue(principal("ROLE_ADMIN"));

        var authentication = config.jwtAuthenticationConverter().convert(decoder.decode(token.value()));

        // Spring Security 7 also adds FACTOR_BEARER (how the caller authenticated); the profile is ROLE_.
        assertThat(authentication.getAuthorities()).extracting(GrantedAuthority::getAuthority)
                .contains("ROLE_ADMIN")
                .noneMatch(authority -> authority.startsWith("SCOPE_"));
    }

    @Test
    void expiredTokenIsRefused() {
        IssuedToken token = tokenService(Instant.now().minus(Duration.ofHours(2))).issue(principal("ROLE_ADMIN"));

        assertThatThrownBy(() -> decoder.decode(token.value()))
                .isInstanceOf(JwtValidationException.class)
                .hasMessageContaining("expired");
    }

    @Test
    void tokenSignedWithAnotherSecretIsRefused() {
        AuthenticationConfig other = new AuthenticationConfig();
        JwtEncoder forger = other.jwtEncoder(other.jwtSecretKey(properties("outro-segredo-qualquer-com-32-bytes-ou-mais")));
        IssuedToken forged = new TokenService(forger, properties("unused"), Clock.systemUTC()).issue(principal("ROLE_ADMIN"));

        assertThatThrownBy(() -> decoder.decode(forged.value())).isInstanceOf(BadJwtException.class);
    }

    @Test
    void tokenFromAnotherIssuerIsRefused() {
        Instant now = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder().issuer("outro-sistema").subject(ACCOUNT_ID.toString())
                .issuedAt(now).expiresAt(now.plus(ONE_HOUR)).build();
        String token = encoder.encode(JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(), claims))
                .getTokenValue();

        assertThatThrownBy(() -> decoder.decode(token)).isInstanceOf(JwtValidationException.class);
    }
}
