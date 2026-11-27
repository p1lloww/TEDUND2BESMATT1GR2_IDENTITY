package br.edu.ucsal.as.scea.identity.persistence;

import br.edu.ucsal.as.scea.shared.exception.BusinessRuleException;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Life of a password link (RN026, D25, D24): only the entity, no database and no Spring. */
class PasswordTokenTest {

    private static final Instant NOW = Instant.parse("2026-10-10T12:00:00Z");
    private static final String HASH = "a".repeat(64);

    private final PasswordToken invite = new PasswordToken(UUID.randomUUID(), PasswordTokenPurpose.INVITE, HASH, NOW);

    @Test
    void inviteLasts48HoursAndResetLasts1Hour() {
        PasswordToken reset = new PasswordToken(UUID.randomUUID(), PasswordTokenPurpose.RESET, HASH, NOW);

        assertThat(invite.getExpiresAt()).isEqualTo(NOW.plus(Duration.ofHours(48)));
        assertThat(reset.getExpiresAt()).isEqualTo(NOW.plus(Duration.ofHours(1)));
        assertThat(invite.getCreatedAt()).isEqualTo(NOW);
    }

    @Test
    void newTokenIsPendingUntilItExpires() {
        assertThat(invite.isPending(NOW)).isTrue();
        assertThat(invite.isPending(invite.getExpiresAt().minusSeconds(1))).isTrue();
        assertThat(invite.isPending(invite.getExpiresAt())).isFalse();
    }

    @Test
    void useMarksTheTokenAsUsed() {
        Instant later = NOW.plusSeconds(60);

        invite.use(later);

        assertThat(invite.getUsedAt()).isEqualTo(later);
        assertThat(invite.isPending(later)).isFalse();
    }

    @Test
    void tokenIsUsedOnlyOnce() {
        invite.use(NOW);

        assertThatThrownBy(() -> invite.use(NOW.plusSeconds(1)))
                .isInstanceOf(BusinessRuleException.class)
                .hasMessage(PasswordToken.INVALID_LINK);
    }

    @Test
    void expiredTokenIsRefused() {
        assertThatThrownBy(() -> invite.use(invite.getExpiresAt()))
                .isInstanceOf(BusinessRuleException.class)
                .hasMessage(PasswordToken.INVALID_LINK);
        assertThat(invite.getUsedAt()).isNull();
    }

    @Test
    void revokedTokenIsRefused() {
        invite.revoke(NOW);

        assertThat(invite.getRevokedAt()).isEqualTo(NOW);
        assertThat(invite.isPending(NOW)).isFalse();
        assertThatThrownBy(() -> invite.use(NOW))
                .isInstanceOf(BusinessRuleException.class)
                .hasMessage(PasswordToken.INVALID_LINK);
    }

    @Test
    void revokingAUsedTokenKeepsItUsed() {
        // The table refuses a token both used and revoked (ck_identity_password_token_single_end).
        invite.use(NOW);

        invite.revoke(NOW.plusSeconds(1));

        assertThat(invite.getUsedAt()).isEqualTo(NOW);
        assertThat(invite.getRevokedAt()).isNull();
    }

    @Test
    void revokingTwiceKeepsTheFirstMoment() {
        invite.revoke(NOW);
        invite.revoke(NOW.plusSeconds(1));

        assertThat(invite.getRevokedAt()).isEqualTo(NOW);
    }
}
