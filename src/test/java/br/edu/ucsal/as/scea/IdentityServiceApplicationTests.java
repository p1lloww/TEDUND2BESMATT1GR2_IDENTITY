package br.edu.ucsal.as.scea;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

/**
 * The skeleton of the identity-service (IDA-01): own database migrated by Flyway and the resource
 * server checking the login token; issuing it comes with the module (IDA-02). Runs against a throwaway
 * PostgreSQL (Testcontainers).
 */
@Import(TestcontainersConfiguration.class)
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT, properties = {
        "eureka.client.enabled=false",
        "scea.jwt.secret=" + IdentityServiceApplicationTests.SECRET})
class IdentityServiceApplicationTests {

    static final String SECRET = "test-secret-with-at-least-32-bytes-for-hs256";

    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcTemplate jdbc;

    @Test
    void flywayCreatesOnlyTheTablesOfTheIdentityModule() {
        List<String> tables = jdbc.queryForList("""
                select table_name from information_schema.tables
                where table_schema = 'scea' and table_name <> 'flyway_schema_history' order by table_name""", String.class);

        assertThat(tables).containsExactly(
                "audit_outbox", "identity_password_token", "identity_user_account", "identity_user_account_role");
        // Last migration: the version that revokes the tokens on logout (IDA-03, INF-03).
        assertThat(jdbc.queryForObject("""
                select count(*) from information_schema.columns
                where table_schema = 'scea' and table_name = 'identity_user_account' and column_name = 'token_version'""",
                Integer.class)).isEqualTo(1);
    }

    @Test
    void healthIsOpenForTheStartScripts() throws Exception {
        HttpResponse<String> response = send(get("/actuator/health"));

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).contains("\"status\":\"UP\"");
    }

    @Test
    void requestWithoutTokenIsRefused() throws Exception {
        assertThat(send(get("/accounts/" + UUID.randomUUID())).statusCode()).isEqualTo(401);
    }

    @Test
    void tokenSignedWithAnotherSecretIsRefused() throws Exception {
        String forged = token("another-secret-with-at-least-32-bytes-long", Instant.now().plusSeconds(300));

        assertThat(send(get("/accounts/" + UUID.randomUUID()).header("Authorization", "Bearer " + forged)).statusCode()).isEqualTo(401);
    }

    @Test
    void expiredTokenIsRefused() throws Exception {
        String expired = token(SECRET, Instant.now().minusSeconds(60));

        assertThat(send(get("/accounts/" + UUID.randomUUID()).header("Authorization", "Bearer " + expired)).statusCode()).isEqualTo(401);
    }

    /**
     * Unlike the other services, the identity-service also checks the token against the account (IDA-02):
     * a well signed token of an account that does not exist here is refused. A token from the real login
     * is accepted ({@code LoginIntegrationTest}).
     */
    @Test
    void wellSignedTokenOfAnUnknownAccountIsRefused() throws Exception {
        String unknownAccount = token(SECRET, Instant.now().plusSeconds(300));

        assertThat(send(get("/accounts/" + UUID.randomUUID()).header("Authorization", "Bearer " + unknownAccount))
                .statusCode()).isEqualTo(401);
    }

    /** The open routes do not read the header: an expired token left in the front does not block the login. */
    @Test
    void loginIgnoresAnExpiredTokenInTheHeader() throws Exception {
        String expired = token(SECRET, Instant.now().minusSeconds(60));
        HttpRequest.Builder login = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/auth/login"))
                .header("Content-Type", "application/json")
                .header("Authorization", "Bearer " + expired)
                .POST(HttpRequest.BodyPublishers.ofString("{\"email\":\"ninguem@ucsal.br\",\"password\":\"senha-errada-123\"}"));

        // Wrong credentials (401 from the login itself, with its message), not the filter refusing the token.
        HttpResponse<String> response = send(login);
        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(response.body()).contains("E-mail ou senha inválidos.");
    }

    /** CORS belongs to the gateway; a second Access-Control-Allow-Origin would make the browser refuse the answer. */
    @Test
    void serviceAddsNoCorsHeader() throws Exception {
        String valid = token(SECRET, Instant.now().plusSeconds(300));
        HttpResponse<String> response = send(get("/accounts/" + UUID.randomUUID())
                .header("Authorization", "Bearer " + valid)
                .header("Origin", "http://localhost:4200"));

        assertThat(response.headers().firstValue("Access-Control-Allow-Origin")).isEmpty();
    }

    /** A token as the identity-service issues it: HS256, issuer "scea", the account in "sub", profiles in "roles". */
    private static String token(String secret, Instant expiresAt) {
        NimbusJwtEncoder encoder = NimbusJwtEncoder
                .withSecretKey(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256")).build();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer("scea")
                .subject(UUID.randomUUID().toString())
                .issuedAt(expiresAt.minusSeconds(600))
                .expiresAt(expiresAt)
                .claim("roles", List.of("ADMIN"))
                .build();
        return encoder.encode(JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(), claims)).getTokenValue();
    }

    private HttpRequest.Builder get(String path) {
        return HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).GET();
    }

    private HttpResponse<String> send(HttpRequest.Builder request) throws Exception {
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }
}
