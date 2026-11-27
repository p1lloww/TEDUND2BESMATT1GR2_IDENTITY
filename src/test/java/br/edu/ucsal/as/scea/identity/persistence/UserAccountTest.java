package br.edu.ucsal.as.scea.identity.persistence;

import br.edu.ucsal.as.scea.shared.exception.BusinessRuleException;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Rules that the account keeps by itself (D24): no database and no Spring, only the entity.
 */
class UserAccountTest {

    private static final Instant NOW = Instant.parse("2026-10-08T12:00:00Z");
    private static final UUID PROFESSOR_ID = UUID.randomUUID();

    private final UserAccount professor = UserAccount.forProfessor(PROFESSOR_ID, "fulano@ucsal.br", NOW);
    private final UserAccount admin = UserAccount.initialAdmin("admin@ucsal.br", "$2a$10$hash", NOW);

    // ---------------------------------------------------------------- creation

    @Test
    void professorAccountIsBornActiveWithoutPasswordAndOnlyUser() {
        assertThat(professor.getProfessorId()).contains(PROFESSOR_ID);
        assertThat(professor.getLogin()).isEqualTo("fulano@ucsal.br");
        assertThat(professor.hasPassword()).isFalse();
        assertThat(professor.getPasswordHash()).isNull();
        assertThat(professor.getStatus()).isEqualTo(AccountStatus.ACTIVE);
        assertThat(professor.getRoles()).containsExactly(Role.USER);
        assertThat(professor.getCreatedAt()).isEqualTo(NOW);
    }

    @Test
    void initialAdminHasNoProfessorAndOnlyAdmin() {
        assertThat(admin.getProfessorId()).isEmpty();
        assertThat(admin.hasPassword()).isTrue();
        assertThat(admin.getRoles()).containsExactly(Role.ADMIN);
        assertThat(admin.isActive()).isTrue();
    }

    @Test
    void rolesCannotBeChangedFromOutside() {
        assertThatThrownBy(() -> professor.getRoles().add(Role.ADMIN))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    // ---------------------------------------------------------------- authentication (RF048, RN028, D25)

    @Test
    void accountWithPendingInvitationDoesNotAuthenticate() {
        assertThat(professor.canAuthenticate()).isFalse();
    }

    @Test
    void activeAccountWithPasswordAuthenticates() {
        assertThat(admin.canAuthenticate()).isTrue();
    }

    @Test
    void inactiveAccountDoesNotAuthenticate() {
        ReflectionTestUtils.setField(admin, "status", AccountStatus.INACTIVE);

        assertThat(admin.canAuthenticate()).isFalse();
    }

    // ---------------------------------------------------------------- password, login and deactivation (IDA-07)

    @Test
    void definedPasswordLetsTheAccountAuthenticateAndEndsOldSessions() {
        professor.definePassword("$2a$10$novo");

        assertThat(professor.getPasswordHash()).isEqualTo("$2a$10$novo");
        assertThat(professor.canAuthenticate()).isTrue();
        assertThat(professor.getTokenVersion()).isEqualTo(1);
    }

    @Test
    void inactiveAccountCannotDefinePassword() {
        professor.deactivate();

        assertThatThrownBy(() -> professor.definePassword("$2a$10$novo"))
                .isInstanceOf(BusinessRuleException.class);
        assertThat(professor.hasPassword()).isFalse();
    }

    @Test
    void blankPasswordHashIsAProgrammingError() {
        assertThatThrownBy(() -> professor.definePassword(" "))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void changeLoginCopiesTheNewEmailWithoutSpaces() {
        professor.changeLogin("  novo.email@ucsal.br ");

        assertThat(professor.getLogin()).isEqualTo("novo.email@ucsal.br");
    }

    @Test
    void professorAccountKeepsTheEmailWithoutSpaces() {
        UserAccount account = UserAccount.forProfessor(PROFESSOR_ID, " ana@ucsal.br ", NOW);

        assertThat(account.getLogin()).isEqualTo("ana@ucsal.br");
    }

    @Test
    void deactivateBlocksTheLoginAndRevokesTheTokens() {
        admin.deactivate();

        assertThat(admin.getStatus()).isEqualTo(AccountStatus.INACTIVE);
        assertThat(admin.canAuthenticate()).isFalse();
        assertThat(admin.getTokenVersion()).isEqualTo(1);
    }

    // ---------------------------------------------------------------- grant (RF019)

    @Test
    void grantAddsTheProfileAndKeepsTheOthers() {
        professor.grant(Role.COLLABORATOR);

        assertThat(professor.getRoles()).containsExactlyInAnyOrder(Role.USER, Role.COLLABORATOR);
    }

    @Test
    void professorCanAlsoBeAdmin() {
        professor.grant(Role.ADMIN);

        assertThat(professor.hasRole(Role.ADMIN)).isTrue();
    }

    @Test
    void grantingAProfileTheAccountAlreadyHasIsRefused() {
        assertThatThrownBy(() -> professor.grant(Role.USER))
                .isInstanceOf(BusinessRuleException.class)
                .hasMessage("A conta já tem este perfil.");
    }

    @Test
    void accountWithoutProfessorOnlyReceivesAdmin() {
        assertThatThrownBy(() -> admin.grant(Role.COLLABORATOR))
                .isInstanceOf(BusinessRuleException.class)
                .hasMessage("Conta sem docente vinculado só pode ter o perfil Administrador.");
        assertThatThrownBy(() -> admin.grant(Role.USER))
                .isInstanceOf(BusinessRuleException.class);
        assertThat(admin.getRoles()).containsExactly(Role.ADMIN);
    }

    @Test
    void inactiveAccountDoesNotReceiveProfiles() {
        ReflectionTestUtils.setField(professor, "status", AccountStatus.INACTIVE);

        assertThatThrownBy(() -> professor.grant(Role.COLLABORATOR))
                .isInstanceOf(BusinessRuleException.class)
                .hasMessage("A conta está inativa e não pode receber perfis.");
    }

    // ---------------------------------------------------------------- tokens (IDA-04)

    @Test
    void newAccountStartsAtTokenVersionZero() {
        assertThat(professor.getTokenVersion()).isZero();
    }

    @Test
    void revokeTokensChangesTheVersionEveryTime() {
        admin.revokeTokens();
        admin.revokeTokens();

        assertThat(admin.getTokenVersion()).isEqualTo(2);
    }

    // ---------------------------------------------------------------- revoke (RF019)

    @Test
    void revokeRemovesTheProfile() {
        professor.grant(Role.COLLABORATOR);

        professor.revoke(Role.COLLABORATOR);

        assertThat(professor.getRoles()).containsExactly(Role.USER);
    }

    @Test
    void revokingAProfileRevokesTheTokensThatStillCarryIt() {
        professor.grant(Role.COLLABORATOR);
        int before = professor.getTokenVersion();

        professor.revoke(Role.COLLABORATOR);

        assertThat(professor.getTokenVersion()).isEqualTo(before + 1);
    }

    @Test
    void revokingAProfileTheAccountDoesNotHaveIsRefused() {
        assertThatThrownBy(() -> professor.revoke(Role.COLLABORATOR))
                .isInstanceOf(BusinessRuleException.class)
                .hasMessage("A conta não tem este perfil.");
    }

    @Test
    void professorAlwaysKeepsUser() {
        professor.grant(Role.COLLABORATOR);

        assertThatThrownBy(() -> professor.revoke(Role.USER))
                .isInstanceOf(BusinessRuleException.class)
                .hasMessage("Todo docente tem o perfil Usuário, que não pode ser retirado.");
        assertThat(professor.getRoles()).containsExactlyInAnyOrder(Role.USER, Role.COLLABORATOR);
    }

    @Test
    void accountIsNeverLeftWithoutProfile() {
        assertThatThrownBy(() -> admin.revoke(Role.ADMIN))
                .isInstanceOf(BusinessRuleException.class)
                .hasMessage("A conta precisa ter ao menos um perfil.");
        assertThat(admin.getRoles()).containsExactly(Role.ADMIN);
    }
}
