package br.edu.ucsal.as.scea.shared.mail;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import br.edu.ucsal.as.scea.TestcontainersConfiguration;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Sending end to end (D25): real Spring Mail configuration from {@code application.yml}, real SMTP to a
 * throwaway Mailpit (the same image of the infrastructure compose) and the message read back from its API.
 */
@Testcontainers
@Import(TestcontainersConfiguration.class)
@SpringBootTest(properties = {"eureka.client.enabled=false", "scea.jwt.secret=test-secret-with-at-least-32-bytes-for-hs256"})
class SmtpEmailSenderIntegrationTest {

    @Container
    static final GenericContainer<?> MAILPIT = new GenericContainer<>("axllent/mailpit:v1.31").withExposedPorts(1025, 8025);

    @DynamicPropertySource
    static void smtp(DynamicPropertyRegistry registry) {
        registry.add("spring.mail.host", MAILPIT::getHost);
        registry.add("spring.mail.port", () -> MAILPIT.getMappedPort(1025));
    }

    private final HttpClient http = HttpClient.newHttpClient();
    private final JsonMapper json = JsonMapper.builder().build();

    @Autowired
    private EmailSender emailSender;

    @Test
    void deliversTheMessageToMailpitWithAccentsIntact() throws Exception {
        String subject = "Convite para o SCEA " + UUID.randomUUID();
        String body = "Olá, João. Você foi cadastrado no SCEA; defina sua senha pelo link abaixo.";

        assertTrue(emailSender.send(new EmailMessage("joao.integracao@ucsal.br", subject, body)));

        JsonNode found = mailpit("/api/v1/search?query="
                + URLEncoder.encode("subject:\"" + subject + "\"", StandardCharsets.UTF_8));
        assertEquals(1, found.get("messages_count").asInt());
        JsonNode summary = found.get("messages").get(0);
        assertEquals("joao.integracao@ucsal.br", summary.get("To").get(0).get("Address").asString());
        assertEquals("nao-responda@scea.local", summary.get("From").get("Address").asString());

        JsonNode message = mailpit("/api/v1/message/" + summary.get("ID").asString());
        assertEquals(subject, message.get("Subject").asString());
        assertEquals(body, message.get("Text").asString().strip());
    }

    @Test
    void unreachableSmtpServerReturnsFalseWithoutThrowing() {
        JavaMailSenderImpl offline = new JavaMailSenderImpl();
        offline.setHost("127.0.0.1");
        offline.setPort(1); // nothing listens here: connection refused
        SmtpEmailSender sender = new SmtpEmailSender(offline, "SCEA <nao-responda@scea.local>");

        assertFalse(sender.send(new EmailMessage("joao@ucsal.br", "Convite para o SCEA", "Corpo")));
    }

    private JsonNode mailpit(String path) throws IOException, InterruptedException {
        URI uri = URI.create("http://" + MAILPIT.getHost() + ":" + MAILPIT.getMappedPort(8025) + path);
        HttpResponse<String> response = http.send(HttpRequest.newBuilder(uri).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), response.body());
        return json.readTree(response.body());
    }
}
