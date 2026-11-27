package br.edu.ucsal.as.scea.identity.service;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pieces of the authentication owned by the Identity and Access module (RNF007, D09).
 *
 * <ul>
 *   <li>Login: an {@link AuthenticationManager} with one provider that reads the account from the
 *       database (RNF008) and compares the password with BCrypt (RNF009).</li>
 *   <li>Token: a {@link JwtEncoder} that signs it on the login and a {@link JwtDecoder} that the
 *       Bearer filter uses on every request, both HS256 with the same secret.</li>
 *   <li>Profiles: the {@code roles} claim becomes {@code ROLE_*} authorities (D04).</li>
 * </ul>
 *
 * <p>The filter chain that uses them is {@code shared.security.SecurityConfig}.
 */
@Configuration
@EnableConfigurationProperties(JwtProperties.class)
class AuthenticationConfig {

    /** Claim of the token with the profiles of the account, e.g. {@code ["USER", "COLLABORATOR"]}. */
    static final String ROLES_CLAIM = "roles";

    @Bean
    AuthenticationManager authenticationManager(AccountUserDetailsService userDetailsService,
                                                PasswordEncoder passwordEncoder) {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider(userDetailsService);
        provider.setPasswordEncoder(passwordEncoder);
        return new ProviderManager(provider);
    }

    @Bean
    SecretKey jwtSecretKey(JwtProperties properties) {
        return new SecretKeySpec(properties.secretBytes(), "HmacSHA256");
    }

    @Bean
    JwtEncoder jwtEncoder(SecretKey jwtSecretKey) {
        return NimbusJwtEncoder.withSecretKey(jwtSecretKey).build();
    }

    /**
     * Used by the Bearer filter on every request: the checks of {@link #signedTokenDecoder} plus
     * the token version, so a token revoked by the logout gets 401 (IDA-04).
     */
    @Bean
    JwtDecoder jwtDecoder(SecretKey jwtSecretKey, TokenVersionValidator tokenVersion) {
        NimbusJwtDecoder decoder = signedTokenDecoder(jwtSecretKey);
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefaultWithIssuer(TokenService.ISSUER), tokenVersion));
        return decoder;
    }

    /** Checks only the token itself: the signature, the expiration and that it was issued by the SCEA. */
    static NimbusJwtDecoder signedTokenDecoder(SecretKey jwtSecretKey) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withSecretKey(jwtSecretKey).macAlgorithm(MacAlgorithm.HS256).build();
        decoder.setJwtValidator(JwtValidators.createDefaultWithIssuer(TokenService.ISSUER));
        return decoder;
    }

    /** Picked up by the resource server: {@code roles} instead of {@code scope}, prefix {@code ROLE_}. */
    @Bean
    JwtAuthenticationConverter jwtAuthenticationConverter() {
        JwtGrantedAuthoritiesConverter authorities = new JwtGrantedAuthoritiesConverter();
        authorities.setAuthoritiesClaimName(ROLES_CLAIM);
        authorities.setAuthorityPrefix("ROLE_");
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(authorities);
        return converter;
    }
}
