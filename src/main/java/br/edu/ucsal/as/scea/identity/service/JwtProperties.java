package br.edu.ucsal.as.scea.identity.service;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.nio.charset.StandardCharsets;
import java.time.Duration;

/**
 * Settings of the login token (IDA-02, D09), bound from {@code scea.jwt.*}.
 *
 * @param secret key that signs and validates the tokens with HS256; only from the environment
 *     ({@code SCEA_JWT_SECRET}), never in the code
 * @param expiration how long a token is valid after the login
 */
@ConfigurationProperties("scea.jwt")
record JwtProperties(String secret, Duration expiration) {

    /** HS256 needs a key of at least 256 bits. */
    static final int MIN_SECRET_BYTES = 32;

    /**
     * Stops the startup with a clear message when the secret is missing or too short: a weak key
     * would let anyone forge tokens, and without one no login works.
     */
    byte[] secretBytes() {
        byte[] bytes = secret == null ? new byte[0] : secret.getBytes(StandardCharsets.UTF_8);
        if (bytes.length < MIN_SECRET_BYTES) {
            throw new IllegalStateException("SCEA_JWT_SECRET must have at least " + MIN_SECRET_BYTES
                    + " bytes. Generate one with: openssl rand -base64 48");
        }
        return bytes;
    }
}
