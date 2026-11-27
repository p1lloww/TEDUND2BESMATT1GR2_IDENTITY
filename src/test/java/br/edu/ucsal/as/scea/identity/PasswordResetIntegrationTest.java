package br.edu.ucsal.as.scea.identity;

import br.edu.ucsal.as.scea.TestcontainersConfiguration;
import br.edu.ucsal.as.scea.identity.api.AccountsApi;
import br.edu.ucsal.as.scea.identity.api.CreateAccountCommand;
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
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.after;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * "Forgot my password" and the administrator's resend end to end (IDA-09, IDA-10, D25, D34): real transactions,
 * PostgreSQL, filter chain and BCrypt; only the SMTP is a mock, so the link can be read from the
 * message. Not {@code @Transactional}: the e-mail leaves only after a real commit. The accounts
 * created here are deleted at the end.
 */
@SpringBootTest
@Import(TestcontainersConfiguration.class)
@AutoConfigureMockMvc
class PasswordResetIntegrationTest {

    private static final String PASSWORD = "Senha-Do-Convite-123";
    private static final String NEW_PASSWORD = "Senha-Redefinida-456";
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
        email = "redefinir." + UUID.randomUUID() + "@ucsal.br";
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
    void forgotPasswordSendsAOneHourLinkThatDefinesTheNewPasswordOnce() throws Exception {
        UUID accountId = accountWithPassword();

        forgot(email.toUpperCase()).andExpect(status().isNoContent());

        EmailMessage message = lastMessage();
        assertThat(message.to()).isEqualTo(email);
        assertThat(message.body()).contains("1 hora");
        String token = tokenIn(message);
        // Only the hash is stored (RN026) and the request is audited without the token (D25).
        assertThat(jdbc.queryForObject("select token_hash from scea.identity_password_token "
                + "where account_id = ? and purpose = 'RESET'", String.class, accountId)).isNotEqualTo(token);

        definePassword(token, NEW_PASSWORD).andExpect(status().isNoContent());
        login(email, NEW_PASSWORD).andExpect(status().isOk());
        login(email, PASSWORD).andExpect(status().isUnauthorized());
        definePassword(token, "Outra-Senha-789").andExpect(status().isUnprocessableContent());
    }

    @Test
    void forgotPasswordAnswersTheSameForAnUnknownEmailAndSendsNothing() throws Exception {
        forgot("ninguem." + UUID.randomUUID() + "@ucsal.br").andExpect(status().isNoContent());

        verify(emailSender, after(500).never()).send(any());
    }

    @Test
    void forgotPasswordOfADeactivatedProfessorSendsNothing() throws Exception {
        UUID professorId = UUID.randomUUID();
        create(professorId, email);
        transaction.executeWithoutResult(status -> accountsApi.deactivateAccount(professorId));
        clearInvocations(emailSender);

        forgot(email).andExpect(status().isNoContent());

        verify(emailSender, after(500).never()).send(any());
    }

    @Test
    void repeatedForgotPasswordWithinOneMinuteKeepsThePendingLink() throws Exception {
        UUID accountId = accountWithPassword();

        forgot(email).andExpect(status().isNoContent());
        String first = tokenIn(lastMessage());
        clearInvocations(emailSender);
        forgot(email.toUpperCase()).andExpect(status().isNoContent());

        verify(emailSender, after(500).never()).send(any());
        assertThat(jdbc.queryForObject("select count(*) from scea.identity_password_token where account_id = ? "
                + "and purpose = 'RESET' and used_at is null and revoked_at is null", Integer.class, accountId)).isOne();
        definePassword(first, NEW_PASSWORD).andExpect(status().isNoContent());
    }

    @Test
    void forgotPasswordAnswersBeforeTheEmailIsSent() throws Exception {
        accountWithPassword();
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch sent = new CountDownLatch(1);
        when(emailSender.send(any())).thenAnswer(call -> {
            release.await(5, TimeUnit.SECONDS);
            sent.countDown();
            return true;
        });

        // The SMTP is still held when the answer arrives: the sending is off the request thread (D34).
        forgot(email).andExpect(status().isNoContent());
        assertThat(sent.getCount()).isOne();

        release.countDown();
        assertThat(sent.await(5, TimeUnit.SECONDS)).isTrue();
    }

    @Test
    void administratorLinkIsSentBeforeTheAnswer() throws Exception {
        UUID accountId = accountWithPassword();

        adminSends(accountId).andExpect(status().isOk());

        // Only "forgot my password" is asynchronous (D34): here the e-mail has already left.
        verify(emailSender, times(1)).send(any());
    }

    @Test
    void administratorResendsTheInvitationWhileThePasswordIsNotDefined() throws Exception {
        UUID accountId = create(UUID.randomUUID(), email);
        String firstInvitation = tokenIn(lastMessage());
        clearInvocations(emailSender);

        adminSends(accountId).andExpect(status().isOk())
                .andExpect(jsonPath("$.purpose").value("INVITE"))
                .andExpect(jsonPath("$.emailSent").value(true));

        String secondInvitation = tokenIn(lastMessage());
        definePassword(firstInvitation, PASSWORD).andExpect(status().isUnprocessableContent());
        definePassword(secondInvitation, PASSWORD).andExpect(status().isNoContent());
        login(email, PASSWORD).andExpect(status().isOk());
    }

    @Test
    void administratorSendsAResetLinkToAnAccountWithPasswordWithoutSeeingIt() throws Exception {
        UUID accountId = accountWithPassword();

        adminSends(accountId).andExpect(status().isOk())
                .andExpect(jsonPath("$.purpose").value("RESET"))
                .andExpect(jsonPath("$.token").doesNotExist());

        definePassword(tokenIn(lastMessage()), NEW_PASSWORD).andExpect(status().isNoContent());
        login(email, NEW_PASSWORD).andExpect(status().isOk());
    }

    @Test
    void administratorIsToldWhenTheEmailDidNotLeaveAndTheLinkIsStillIssued() throws Exception {
        // RN029, IDA-11: the sending failed; the answer says so and the link stays valid to be sent again.
        UUID accountId = accountWithPassword();
        when(emailSender.send(any())).thenReturn(false);

        adminSends(accountId).andExpect(status().isOk())
                .andExpect(jsonPath("$.purpose").value("RESET"))
                .andExpect(jsonPath("$.emailSent").value(false));

        assertThat(jdbc.queryForObject("select count(*) from scea.identity_password_token where account_id = ? "
                + "and purpose = 'RESET' and used_at is null and revoked_at is null", Integer.class, accountId)).isOne();
    }

    @Test
    void administratorGetsNoLinkForADeactivatedProfessor() throws Exception {
        UUID professorId = UUID.randomUUID();
        UUID accountId = create(professorId, email);
        transaction.executeWithoutResult(status -> accountsApi.deactivateAccount(professorId));
        clearInvocations(emailSender);

        adminSends(accountId).andExpect(status().isUnprocessableContent());

        verify(emailSender, never()).send(any());
    }

    @Test
    void anotherProfileCannotSendTheLinkOnBehalfOfAnAccount() throws Exception {
        UUID accountId = accountWithPassword();

        mvc.perform(post("/accounts/{id}/password-link", accountId)
                        .with(jwt().jwt(token -> token.subject(UUID.randomUUID().toString()))
                                .authorities(new SimpleGrantedAuthority("ROLE_USER"))))
                .andExpect(status().isForbidden());
    }

    /** Account created and with the password defined by the invitation; the mail mock is cleared after. */
    private UUID accountWithPassword() throws Exception {
        UUID accountId = create(UUID.randomUUID(), email);
        definePassword(tokenIn(lastMessage()), PASSWORD).andExpect(status().isNoContent());
        clearInvocations(emailSender);
        return accountId;
    }

    private UUID create(UUID professorId, String address) {
        UUID accountId = transaction.execute(status ->
                accountsApi.createForProfessor(new CreateAccountCommand(professorId, address)).accountId());
        createdAccounts.add(accountId);
        return accountId;
    }

    /** The only message sent; waits for it, because "forgot my password" sends in another thread (D34). */
    private EmailMessage lastMessage() {
        ArgumentCaptor<EmailMessage> sent = ArgumentCaptor.forClass(EmailMessage.class);
        verify(emailSender, timeout(5000).times(1)).send(sent.capture());
        return sent.getValue();
    }

    private static String tokenIn(EmailMessage message) {
        Matcher link = LINK.matcher(message.body());
        assertThat(link.find()).isTrue();
        return link.group(1);
    }

    private ResultActions forgot(String address) throws Exception {
        String body = jsonMapper.writeValueAsString(Map.of("email", address));
        return mvc.perform(post("/auth/password/forgot").contentType(MediaType.APPLICATION_JSON).content(body));
    }

    private ResultActions adminSends(UUID accountId) throws Exception {
        return mvc.perform(post("/accounts/{id}/password-link", accountId)
                .with(jwt().jwt(token -> token.subject(UUID.randomUUID().toString()))
                        .authorities(new SimpleGrantedAuthority("ROLE_ADMIN"))));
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
