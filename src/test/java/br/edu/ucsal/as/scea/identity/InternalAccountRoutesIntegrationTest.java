package br.edu.ucsal.as.scea.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import br.edu.ucsal.as.scea.TestcontainersConfiguration;
import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import br.edu.ucsal.as.scea.shared.mail.EmailMessage;
import br.edu.ucsal.as.scea.shared.mail.EmailSender;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The internal account routes end to end (IDA-04), as the sagas of the orchestrator will call them: a real
 * token (D54), real transactions and PostgreSQL; only the SMTP is a mock. Not {@code @Transactional}: the
 * invitation leaves only after a real commit, and its outcome is in the answer. Accounts are deleted at the end.
 */
@SpringBootTest
@Import(TestcontainersConfiguration.class)
@AutoConfigureMockMvc
class InternalAccountRoutesIntegrationTest {

    private static final String ADMIN_PASSWORD = "senha-do-admin-interno";

    @Autowired
    private MockMvc mvc;
    @Autowired
    private UserAccountRepository accounts;
    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private JsonMapper jsonMapper;

    @MockitoBean
    private EmailSender emailSender;

    private final List<UUID> created = new ArrayList<>();
    private String token;
    private UUID adminId;
    private String suffix;

    @BeforeEach
    void adminToken() throws Exception {
        when(emailSender.send(any())).thenReturn(true);
        suffix = UUID.randomUUID().toString().substring(0, 8);
        UserAccount admin = accounts.saveAndFlush(UserAccount.initialAdmin("admin." + suffix + "@ucsal.br",
                passwordEncoder.encode(ADMIN_PASSWORD), Instant.now()));
        adminId = admin.getId();
        created.add(adminId);
        token = login("admin." + suffix + "@ucsal.br", ADMIN_PASSWORD);
    }

    @AfterEach
    void deleteCreatedAccounts() {
        for (UUID accountId : created) {
            jdbc.update("delete from scea.identity_password_token where account_id = ?", accountId);
            jdbc.update("delete from scea.identity_user_account_role where account_id = ?", accountId);
            jdbc.update("delete from scea.identity_user_account where id = ?", accountId);
        }
    }

    @Test
    void createdAccountGetsTheInvitationAndTheAnswerSaysItLeft() throws Exception {
        UUID professorId = UUID.randomUUID();
        String email = email("ana");

        JsonNode answer = createAccount(professorId, email).andExpect(status().isCreated())
                .andExpect(jsonPath("$.invitationSent").value(true))
                .andReturn().getResponse().getContentAsString().transform(jsonMapper::readTree);
        UUID accountId = UUID.fromString(answer.get("accountId").asString());
        created.add(accountId);

        ArgumentCaptor<EmailMessage> sent = ArgumentCaptor.forClass(EmailMessage.class);
        verify(emailSender).send(sent.capture());
        assertThat(sent.getValue().to()).isEqualTo(email);
        assertThat(sent.getValue().subject()).contains("Convite");
        UserAccount account = accounts.findById(accountId).orElseThrow();
        assertThat(account.getProfessorId()).contains(professorId);
        assertThat(account.hasPassword()).isFalse();
    }

    /** RN029: the account stays even when the e-mail did not leave; the answer tells the administrator to resend. */
    @Test
    void failedInvitationKeepsTheAccountAndTheAnswerSaysSo() throws Exception {
        when(emailSender.send(any())).thenReturn(false);

        JsonNode answer = createAccount(UUID.randomUUID(), email("bia")).andExpect(status().isCreated())
                .andExpect(jsonPath("$.invitationSent").value(false))
                .andReturn().getResponse().getContentAsString().transform(jsonMapper::readTree);
        UUID accountId = UUID.fromString(answer.get("accountId").asString());
        created.add(accountId);

        assertThat(accounts.findById(accountId)).isPresent();
    }

    /** RN027: the saga ORQ-02 gets this 409 and removes the professor it had just created. */
    @Test
    void emailAlreadyUsedReturns409AndCreatesNothing() throws Exception {
        String email = email("caio");
        created.add(createdAccountId(UUID.randomUUID(), email));
        long before = accounts.count();

        createAccount(UUID.randomUUID(), email.toUpperCase()).andExpect(status().isConflict())
                .andExpect(jsonPath("$.message").value("Este e-mail já é o login de outra conta."));

        assertThat(accounts.count()).isEqualTo(before);
    }

    /** RF016, D25: the login follows the new e-mail and the pending invitation goes to it. */
    @Test
    void changeLoginMovesThePendingInvitationToTheNewEmail() throws Exception {
        UUID professorId = UUID.randomUUID();
        created.add(createdAccountId(professorId, email("davi")));
        String newEmail = email("davi.novo");

        mvc.perform(put("/internal/accounts/professors/{id}/login", professorId).header(HttpHeaders.AUTHORIZATION, bearer())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"email\":\"" + newEmail + "\"}"))
                .andExpect(status().isNoContent());

        ArgumentCaptor<EmailMessage> sent = ArgumentCaptor.forClass(EmailMessage.class);
        verify(emailSender, org.mockito.Mockito.times(2)).send(sent.capture());
        assertThat(sent.getAllValues().getLast().to()).isEqualTo(newEmail);
        assertThat(accounts.findByProfessorId(professorId).orElseThrow().getLogin()).isEqualTo(newEmail);
    }

    @Test
    void changeLoginToAnEmailOfAnotherAccountReturns409() throws Exception {
        UUID professorId = UUID.randomUUID();
        created.add(createdAccountId(professorId, email("eva")));

        mvc.perform(put("/internal/accounts/professors/{id}/login", professorId).header(HttpHeaders.AUTHORIZATION, bearer())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"email\":\"admin." + suffix + "@ucsal.br\"}"))
                .andExpect(status().isConflict());
    }

    /** RF017, RN028: the account can no longer log in. */
    @Test
    void deactivateBlocksTheAccount() throws Exception {
        UUID professorId = UUID.randomUUID();
        created.add(createdAccountId(professorId, email("fabio")));

        mvc.perform(patch("/internal/accounts/professors/{id}/deactivate", professorId).header(HttpHeaders.AUTHORIZATION, bearer()))
                .andExpect(status().isNoContent());

        assertThat(accounts.findByProfessorId(professorId).orElseThrow().isActive()).isFalse();
        mvc.perform(patch("/internal/accounts/professors/{id}/deactivate", UUID.randomUUID())
                        .header(HttpHeaders.AUTHORIZATION, bearer()))
                .andExpect(status().isNotFound());
    }

    @Test
    void readsOfTheAcademicService() throws Exception {
        UUID professorId = UUID.randomUUID();
        UUID accountId = createdAccountId(professorId, email("gil"));
        created.add(accountId);

        mvc.perform(get("/internal/accounts/{id}/professor", accountId).header(HttpHeaders.AUTHORIZATION, bearer()))
                .andExpect(jsonPath("$.professorId").value(professorId.toString()));
        // The initial administrator has no professor (D15).
        mvc.perform(get("/internal/accounts/{id}/professor", adminId).header(HttpHeaders.AUTHORIZATION, bearer()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.professorId").isEmpty());
        mvc.perform(get("/internal/accounts/{id}/login-email", adminId).header(HttpHeaders.AUTHORIZATION, bearer()))
                .andExpect(jsonPath("$.email").value("admin." + suffix + "@ucsal.br"));
        mvc.perform(post("/internal/accounts/by-professors").header(HttpHeaders.AUTHORIZATION, bearer())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"professorIds\":[\"" + professorId + "\",\"" + UUID.randomUUID() + "\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accountIds.length()").value(1))
                .andExpect(jsonPath("$.accountIds['" + professorId + "']").value(accountId.toString()));
    }

    private ResultActions createAccount(UUID professorId, String email) throws Exception {
        return mvc.perform(post("/internal/accounts/professors").header(HttpHeaders.AUTHORIZATION, bearer())
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"professorId\":\"" + professorId + "\",\"email\":\"" + email + "\"}"));
    }

    private UUID createdAccountId(UUID professorId, String email) throws Exception {
        String body = createAccount(professorId, email).andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return UUID.fromString(jsonMapper.readTree(body).get("accountId").asString());
    }

    private String email(String name) {
        return name + "." + suffix + "@ucsal.br";
    }

    private String bearer() {
        return "Bearer " + token;
    }

    private String login(String email, String password) throws Exception {
        String body = mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return jsonMapper.readTree(body).get("token").asString();
    }
}
