package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.persistence.AccountStatus;
import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Server-side revocation of the token (IDA-04): the version in the token must still be the
 * version of an active account. The repository is a mock.
 */
@ExtendWith(MockitoExtension.class)
class TokenVersionValidatorTest {

    private static final UUID ACCOUNT_ID = UUID.randomUUID();

    @Mock
    private UserAccountRepository accounts;

    private TokenVersionValidator validator() {
        return new TokenVersionValidator(accounts);
    }

    @Test
    void currentVersionOfAnActiveAccountIsAccepted() {
        when(accounts.findById(ACCOUNT_ID)).thenReturn(Optional.of(account(2, AccountStatus.ACTIVE)));

        assertThat(validator().validate(token(ACCOUNT_ID.toString(), 2L)).hasErrors()).isFalse();
    }

    @Test
    void olderVersionIsRefusedAfterLogout() {
        when(accounts.findById(ACCOUNT_ID)).thenReturn(Optional.of(account(3, AccountStatus.ACTIVE)));

        assertThat(validator().validate(token(ACCOUNT_ID.toString(), 2L)).hasErrors()).isTrue();
    }

    @Test
    void tokenOfAnInactiveAccountIsRefused() {
        when(accounts.findById(ACCOUNT_ID)).thenReturn(Optional.of(account(0, AccountStatus.INACTIVE)));

        assertThat(validator().validate(token(ACCOUNT_ID.toString(), 0L)).hasErrors()).isTrue();
    }

    @Test
    void tokenOfAnUnknownAccountIsRefused() {
        when(accounts.findById(ACCOUNT_ID)).thenReturn(Optional.empty());

        assertThat(validator().validate(token(ACCOUNT_ID.toString(), 0L)).hasErrors()).isTrue();
    }

    @Test
    void tokenWithoutVersionIsRefusedWithoutQueryingTheDatabase() {
        // Tokens issued before IDA-04: the user logs in again.
        assertThat(validator().validate(token(ACCOUNT_ID.toString(), null)).hasErrors()).isTrue();
        verifyNoInteractions(accounts);
    }

    @Test
    void subjectThatIsNotAnAccountIdIsRefused() {
        assertThat(validator().validate(token("fulano@ucsal.br", 0L)).hasErrors()).isTrue();
        verifyNoInteractions(accounts);
    }

    @Test
    void refusalExplainsThatTheTokenWasRevoked() {
        when(accounts.findById(ACCOUNT_ID)).thenReturn(Optional.empty());

        assertThat(validator().validate(token(ACCOUNT_ID.toString(), 0L)).getErrors())
                .singleElement()
                .satisfies(error -> {
                    assertThat(error.getErrorCode()).isEqualTo("invalid_token");
                    assertThat(error.getDescription()).isEqualTo("The token was revoked");
                });
    }

    // ---------------------------------------------------------------- helpers

    private static Jwt token(String subject, Long version) {
        Jwt.Builder builder = Jwt.withTokenValue("token")
                .header("alg", "HS256")
                .subject(subject)
                .issuedAt(Instant.now());
        if (version != null) {
            builder.claim(TokenVersionValidator.VERSION_CLAIM, version);
        }
        return builder.build();
    }

    private static UserAccount account(int tokenVersion, AccountStatus status) {
        UserAccount account = UserAccount.forProfessor(UUID.randomUUID(), "fulano@ucsal.br", Instant.now());
        ReflectionTestUtils.setField(account, "id", ACCOUNT_ID);
        ReflectionTestUtils.setField(account, "status", status);
        ReflectionTestUtils.setField(account, "tokenVersion", tokenVersion);
        return account;
    }
}
