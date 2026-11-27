package br.edu.ucsal.as.scea.shared.audit.outbox;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import br.edu.ucsal.as.scea.TestcontainersConfiguration;
import br.edu.ucsal.as.scea.identity.api.AccountsApi;
import br.edu.ucsal.as.scea.identity.api.CreateAccountCommand;
import br.edu.ucsal.as.scea.identity.persistence.Role;
import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import br.edu.ucsal.as.scea.identity.service.AccountRolesService;
import br.edu.ucsal.as.scea.shared.mail.EmailMessage;
import br.edu.ucsal.as.scea.shared.mail.EmailSender;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.amqp.core.AmqpAdmin;
import org.springframework.amqp.core.BindingBuilder;
import org.springframework.amqp.core.Message;
import org.springframework.amqp.core.Queue;
import org.springframework.amqp.core.TopicExchange;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The audit events of the identity-service through the outbox (IDA-05, RF021, RNF009), with a real PostgreSQL and
 * RabbitMQ: login (also the failed one, outside any transaction), role taken away and password defined reach the
 * exchange scea.audit as {@code identity.UserAccount}, without password, hash or token. A test queue stands in for
 * the audit-service. Not {@code @Transactional}: the events of the login are written in their own transaction.
 */
@SpringBootTest(properties = "scea.audit.outbox.delay=PT0.2S")
@Import(TestcontainersConfiguration.class)
@AutoConfigureMockMvc
class IdentityAuditOutboxIntegrationTest {

    private static final Duration WAIT = Duration.ofSeconds(10);
    private static final String TEST_QUEUE = "test.identity.audit";
    private static final Pattern LINK_TOKEN = Pattern.compile("token=([A-Za-z0-9_-]+)");

    @Autowired
    private MockMvc mvc;
    @Autowired
    private AmqpAdmin admin;
    @Autowired
    private RabbitTemplate rabbit;
    @Autowired
    private JsonMapper json;
    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private AccountsApi accountsApi;
    @Autowired
    private AccountRolesService roles;
    @Autowired
    private UserAccountRepository accounts;

    @MockitoBean
    private EmailSender emailSender;

    private final List<UUID> created = new ArrayList<>();
    private String email;

    @BeforeEach
    void setUp() {
        when(emailSender.send(any())).thenReturn(true);
        TopicExchange exchange = new TopicExchange(AuditOutboxPublisher.EXCHANGE, true, false);
        // Durable: RabbitMQ 4 no longer accepts transient queues that are not exclusive.
        Queue queue = new Queue(TEST_QUEUE, true);
        admin.declareExchange(exchange);
        admin.declareQueue(queue);
        admin.declareBinding(BindingBuilder.bind(queue).to(exchange).with("identity.#"));
        admin.purgeQueue(TEST_QUEUE, false);
        email = "auditada." + UUID.randomUUID().toString().substring(0, 8) + "@ucsal.br";
    }

    @AfterEach
    void clean() {
        await().atMost(WAIT).until(() -> jdbc.queryForObject("select count(*) from scea.audit_outbox where sent_at is null", Long.class) == 0);
        admin.purgeQueue(TEST_QUEUE, false);
        for (UUID id : created) {
            jdbc.update("delete from scea.identity_password_token where account_id = ?", id);
            jdbc.update("delete from scea.identity_user_account_role where account_id = ?", id);
            jdbc.update("delete from scea.identity_user_account where id = ?", id);
        }
    }

    /** RF021: a failed login is audited too, even though the request ends with an exception. */
    @Test
    void failedLoginIsAudited() throws Exception {
        login("ninguem." + UUID.randomUUID() + "@ucsal.br", "senha-errada-123").andExpect(status().isUnauthorized());

        JsonNode event = nextEvent("AUTHENTICATION");
        assertThat(event.get("source").asString()).isEqualTo("identity-service");
        assertThat(event.get("entityType").asString()).isEqualTo("UserAccount");
        assertThat(event.get("newValues").get("result").asString()).isEqualTo("FAILURE");
        assertThat(event.get("newValues").get("reason").asString()).isEqualTo("UNKNOWN_LOGIN");
    }

    /** The whole life of an account reaches the audit, and no secret leaves the service (RNF009). */
    @Test
    void invitationPasswordLoginAndRoleChangeAreAuditedWithoutSecrets() throws Exception {
        UUID professor = UUID.randomUUID();
        UUID account = accountsApi.createForProfessor(new CreateAccountCommand(professor, email)).accountId();
        created.add(account);
        ArgumentCaptor<EmailMessage> mail = ArgumentCaptor.forClass(EmailMessage.class);
        verify(emailSender).send(mail.capture());
        Matcher token = LINK_TOKEN.matcher(mail.getValue().body());
        assertThat(token.find()).isTrue();

        mvc.perform(post("/auth/password").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"" + token.group(1) + "\",\"newPassword\":\"senha-da-auditada-1\"}"))
                .andExpect(status().isNoContent());
        login(email, "senha-da-auditada-1").andExpect(status().isOk());
        roles.grant(UUID.randomUUID(), account, Role.COLLABORATOR);
        roles.revoke(UUID.randomUUID(), account, Role.COLLABORATOR);

        List<JsonNode> events = new ArrayList<>();
        await().atMost(WAIT).until(() -> {
            Message message = rabbit.receive(TEST_QUEUE);
            if (message != null) {
                events.add(json.readTree(new String(message.getBody(), StandardCharsets.UTF_8)));
            }
            return events.stream().filter(e -> "UPDATE".equals(e.get("operationType").asString())).count() >= 2
                    && events.stream().anyMatch(e -> "SUCCESS".equals(e.path("newValues").path("result").asString()));
        });

        assertThat(events).allSatisfy(event -> {
            assertThat(event.get("source").asString()).isEqualTo("identity-service");
            assertThat(event.get("entityId").asString()).isEqualTo(account.toString());
        });
        String all = events.toString().toLowerCase();
        assertThat(all).doesNotContain("senha-da-auditada-1", token.group(1).toLowerCase(), "$2a$", "passwordhash");
        UserAccount saved = accounts.findById(account).orElseThrow();
        assertThat(all).doesNotContain(saved.getPasswordHash().toLowerCase());
    }

    private org.springframework.test.web.servlet.ResultActions login(String user, String password) throws Exception {
        return mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"" + user + "\",\"password\":\"" + password + "\"}"));
    }

    private JsonNode nextEvent(String operationType) {
        return await().atMost(WAIT).until(() -> {
            Message message = rabbit.receive(TEST_QUEUE);
            if (message == null) {
                return null;
            }
            assertThat(message.getMessageProperties().getReceivedRoutingKey()).isEqualTo("identity.UserAccount");
            JsonNode event = json.readTree(new String(message.getBody(), StandardCharsets.UTF_8));
            return operationType.equals(event.get("operationType").asString()) ? event : null;
        }, event -> event != null);
    }
}
