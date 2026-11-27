package br.edu.ucsal.as.scea.identity;

import br.edu.ucsal.as.scea.TestcontainersConfiguration;
import br.edu.ucsal.as.scea.identity.api.AccountsApi;
import br.edu.ucsal.as.scea.identity.api.CreateAccountCommand;
import br.edu.ucsal.as.scea.identity.api.CreatedAccount;
import br.edu.ucsal.as.scea.shared.mail.EmailMessage;
import br.edu.ucsal.as.scea.shared.mail.EmailSender;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Invitation end to end (IDA-07, D25): real transactions, PostgreSQL, filter chain and BCrypt; only
 * the SMTP is a mock, so the link can be read from the message. Not {@code @Transactional}: the
 * e-mail leaves only after a real commit. The accounts created here are deleted at the end.
 */
@SpringBootTest
@Import(TestcontainersConfiguration.class)
@AutoConfigureMockMvc
class InvitationIntegrationTest {

    private static final String PASSWORD = "Senha-Do-Convite-123";
    private static final Pattern LINK = Pattern.compile("/set-password\\?token=([A-Za-z0-9_-]+)");

    @Autowired
    private MockMvc mvc;
    @Autowired
    private AccountsApi accountsApi;
    @Autowired
    private TransactionTemplate transaction;
    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private JsonMapper jsonMapper;

    @MockitoBean
    private EmailSender emailSender;

    private final List<UUID> createdAccounts = new ArrayList<>();
    private String email;

    @BeforeEach
    void setUp() {
        when(emailSender.send(any())).thenReturn(true);
        email = "convite." + UUID.randomUUID() + "@ucsal.br";
    }

    @AfterEach
    void deleteCreatedAccounts() {
        for (UUID accountId : createdAccounts) {
            jdbc.update("delete from scea.identity_password_token where account_id = ?", accountId);
            jdbc.update("delete from scea.identity_user_account_role where account_id = ?", accountId);
            jdbc.update("delete from scea.identity_user_account where id = ?", accountId);
        }
    }

    @Test
    void invitedProfessorDefinesThePasswordOnceAndLogsIn() throws Exception {
        UUID professorId = UUID.randomUUID();
        create(professorId, email);

        // Without a password the login is refused (D25).
        login(email, PASSWORD).andExpect(status().isUnauthorized());

        String token = tokenSentTo(email);
        // Only the SHA-256 is in the database, never the token (RN026).
        String storedHash = jdbc.queryForObject(
                "select token_hash from scea.identity_password_token where account_id = ?", String.class, createdAccounts.getFirst());
        assertThat(storedHash).hasSize(64).isNotEqualTo(token);

        definePassword(token, PASSWORD).andExpect(status().isNoContent());
        login(email.toUpperCase(), PASSWORD).andExpect(status().isOk());

        // Single use (RN026).
        definePassword(token, "Outra-Senha-456").andExpect(status().isUnprocessableContent())
                .andExpect(jsonPath("$.message").value("Link inválido ou expirado. Peça um novo link."));
        login(email, PASSWORD).andExpect(status().isOk());
    }

    @Test
    void rolledBackRegistrationSendsNoInvitation() {
        transaction.executeWithoutResult(status -> {
            accountsApi.createForProfessor(new CreateAccountCommand(UUID.randomUUID(), email));
            status.setRollbackOnly();
        });

        verify(emailSender, never()).send(any());
        assertThat(jdbc.queryForObject("select count(*) from scea.identity_user_account where lower(login) = lower(?)",
                Integer.class, email)).isZero();
    }

    @Test
    void failedSendingKeepsTheAccountAndTheInvitation() {
        // RN029: the registration is not undone; the administrator resends the invitation (IDA-09).
        when(emailSender.send(any())).thenReturn(false);

        CreatedAccount created = create(UUID.randomUUID(), email);

        verify(emailSender).send(any());
        assertThat(jdbc.queryForObject("select count(*) from scea.identity_password_token where account_id = ? "
                + "and used_at is null and revoked_at is null", Integer.class, createdAccounts.getFirst())).isOne();
        // IDA-11: the caller, once its transaction has ended, learns that the e-mail did not leave.
        assertThat(created.invitation().wasSent()).isFalse();
    }

    @Test
    void createdAccountTellsThatTheInvitationLeft() {
        // IDA-11: the outcome is read after the commit, when the mailer has already run.
        CreatedAccount created = create(UUID.randomUUID(), email);

        assertThat(created.invitation().wasSent()).isTrue();
    }

    @Test
    void changingTheEmailWithPendingInvitationRevokesTheOldLinkAndInvitesTheNewEmail() throws Exception {
        UUID professorId = UUID.randomUUID();
        create(professorId, email);
        String oldToken = tokenSentTo(email);
        clearInvocations(emailSender);

        String newEmail = "novo." + email;
        transaction.executeWithoutResult(status -> accountsApi.updateLogin(professorId, newEmail));
        String newToken = tokenSentTo(newEmail);

        definePassword(oldToken, PASSWORD).andExpect(status().isUnprocessableContent());
        definePassword(newToken, PASSWORD).andExpect(status().isNoContent());
        login(newEmail, PASSWORD).andExpect(status().isOk());
        login(email, PASSWORD).andExpect(status().isUnauthorized());
    }

    @Test
    void deactivatedProfessorCannotUseTheInvitation() throws Exception {
        UUID professorId = UUID.randomUUID();
        create(professorId, email);
        String token = tokenSentTo(email);

        transaction.executeWithoutResult(status -> accountsApi.deactivateAccount(professorId));

        definePassword(token, PASSWORD).andExpect(status().isUnprocessableContent());
        login(email, PASSWORD).andExpect(status().isUnauthorized());
    }

    private CreatedAccount create(UUID professorId, String address) {
        CreatedAccount created = transaction.execute(status ->
                accountsApi.createForProfessor(new CreateAccountCommand(professorId, address)));
        createdAccounts.add(created.accountId());
        return created;
    }

    /** Token of the last link e-mailed to the address. */
    private String tokenSentTo(String address) {
        ArgumentCaptor<EmailMessage> sent = ArgumentCaptor.forClass(EmailMessage.class);
        verify(emailSender, times(1)).send(sent.capture());
        EmailMessage message = sent.getValue();
        assertThat(message.to()).isEqualTo(address);
        Matcher link = LINK.matcher(message.body());
        assertThat(link.find()).isTrue();
        return link.group(1);
    }

    private ResultActions definePassword(String token, String password) throws Exception {
        String body = jsonMapper.writeValueAsString(Map.of("token", token, "newPassword", password));
        return mvc.perform(post("/auth/password").contentType(MediaType.APPLICATION_JSON).content(body));
    }

    private ResultActions login(String address, String password) throws Exception {
        String body = jsonMapper.writeValueAsString(Map.of("email", address, "password", password));
        return mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON).content(body));
    }
}
