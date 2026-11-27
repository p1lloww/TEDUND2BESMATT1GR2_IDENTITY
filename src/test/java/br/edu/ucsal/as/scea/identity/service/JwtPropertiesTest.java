package br.edu.ucsal.as.scea.identity.service;

import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The token secret must exist and have at least 256 bits for HS256 (IDA-02). */
class JwtPropertiesTest {

    private static final Duration ONE_HOUR = Duration.ofHours(1);

    @Test
    void secretWithAtLeast32BytesIsAccepted() {
        String secret = "a".repeat(32);

        assertThat(new JwtProperties(secret, ONE_HOUR).secretBytes()).hasSize(32);
    }

    @Test
    void shortOrMissingSecretStopsTheStartup() {
        assertThatThrownBy(() -> new JwtProperties("a".repeat(31), ONE_HOUR).secretBytes())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("SCEA_JWT_SECRET");
        assertThatThrownBy(() -> new JwtProperties("", ONE_HOUR).secretBytes())
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new JwtProperties(null, ONE_HOUR).secretBytes())
                .isInstanceOf(IllegalStateException.class);
    }
}
