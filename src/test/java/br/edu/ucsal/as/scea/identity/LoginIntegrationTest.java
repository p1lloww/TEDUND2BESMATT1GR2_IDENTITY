package br.edu.ucsal.as.scea.identity;

import br.edu.ucsal.as.scea.TestcontainersConfiguration;
import br.edu.ucsal.as.scea.identity.persistence.AccountStatus;
import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.json.JsonMapper;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Login and logout end to end (IDA-02, IDA-04): real filter chain, BCrypt, JWT and PostgreSQL. Each test runs in a
 * transaction rolled back at the end, so the accounts created here do not stay in the database.
 */
@SpringBootTest
@Import(TestcontainersConfiguration.class)
@AutoConfigureMockMvc
@Transactional
class LoginIntegrationTest {

    private static final String PASSWORD = "Senha-Do-Teste-123";
    private static final String GENERIC = "E-mail ou senha inválidos.";

    @Autowired
    private MockMvc mvc;
    @Autowired
    private UserAccountRepository accounts;
    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private JsonMapper jsonMapper;
    @Autowired
    private JwtEncoder jwtEncoder;

    @Test
    void loginIgnoresCaseAndTheTokenIsAcceptedOnTheNextRequests() throws Exception {
        UserAccount account = professor("login.teste@ucsal.br", PASSWORD, AccountStatus.ACTIVE);

        String body = login("LOGIN.Teste@UCSal.br", PASSWORD)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.roles[0]").value("USER"))
                .andReturn().getResponse().getContentAsString();
        String token = jsonMapper.readTree(body).get("token").asString();

        // The token is accepted (not 401); the USER profile just cannot manage the accounts (IDA-03).
        mvc.perform(get(adminRoute()).header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isForbidden());
        // The token is about the account id, not the e-mail (D15).
        String payload = new String(java.util.Base64.getUrlDecoder().decode(token.split("\\.")[1]));
        org.assertj.core.api.Assertions.assertThat(payload)
                .contains("\"sub\":\"" + account.getId() + "\"")
                // The professor of the account, for the spaces and requests services (IDA-03, D49).
                .contains("\"professorId\":\"" + account.getProfessorId().orElseThrow() + "\"")
                .doesNotContain("login.teste");
    }

    @Test
    void administratorTokenReachesTheAdministratorRoutes() throws Exception {
        // IDA-03 end to end: real token, real JwtDecoder and @PreAuthorize on the controller.
        accounts.saveAndFlush(UserAccount.initialAdmin("admin.teste@ucsal.br", passwordEncoder.encode(PASSWORD),
                Instant.now()));
        String body = login("admin.teste@ucsal.br", PASSWORD).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String token = jsonMapper.readTree(body).get("token").asString();

        mvc.perform(get(adminRoute()).header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk());
    }

    // ---------------------------------------------------------------- session (IDA-04)

    @Test
    void afterLogoutTheSameTokenIsRefused() throws Exception {
        String token = adminToken();
        mvc.perform(get(adminRoute()).header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk());

        mvc.perform(post("/auth/logout").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isNoContent());

        // Still inside its expiration time, but revoked on the server.
        mvc.perform(get(adminRoute()).header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401));
        // A new login gets a new token that works.
        mvc.perform(get(adminRoute()).header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken()))
                .andExpect(status().isOk());
    }

    @Test
    void tokenOfAnAccountDeactivatedLaterIsRefused() throws Exception {
        String token = adminToken();
        UserAccount admin = accounts.findByLoginIgnoreCase("admin.teste@ucsal.br").orElseThrow();

        ReflectionTestUtils.setField(admin, "status", AccountStatus.INACTIVE);
        accounts.saveAndFlush(admin);

        mvc.perform(get(adminRoute()).header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void expiredTokenIsRefused() throws Exception {
        adminToken();
        UserAccount admin = accounts.findByLoginIgnoreCase("admin.teste@ucsal.br").orElseThrow();
        // Same key and claims as a real token, but expired 2 hours ago (beyond the clock skew).
        Instant issuedAt = Instant.now().minus(Duration.ofHours(3));
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer("scea")
                .subject(admin.getId().toString())
                .issuedAt(issuedAt)
                .expiresAt(issuedAt.plus(Duration.ofHours(1)))
                .claim("roles", java.util.List.of("ADMIN"))
                .claim("ver", admin.getTokenVersion())
                .build();
        String expired = jwtEncoder.encode(JwtEncoderParameters.from(
                JwsHeader.with(MacAlgorithm.HS256).build(), claims)).getTokenValue();

        mvc.perform(get(adminRoute()).header(HttpHeaders.AUTHORIZATION, "Bearer " + expired))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void routeWithoutTokenIsRefused() throws Exception {
        mvc.perform(get(adminRoute())).andExpect(status().isUnauthorized());
    }

    @Test
    void wrongPasswordIsRefusedWithTheGenericMessage() throws Exception {
        professor("login.teste@ucsal.br", PASSWORD, AccountStatus.ACTIVE);

        login("login.teste@ucsal.br", "senha-errada").andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value(GENERIC));
    }

    @Test
    void unknownEmailInactiveAccountAndPendingInvitationGetTheSameAnswer() throws Exception {
        professor("inativo.teste@ucsal.br", PASSWORD, AccountStatus.INACTIVE);
        professor("convite.teste@ucsal.br", null, AccountStatus.ACTIVE);

        login("ninguem.teste@ucsal.br", PASSWORD).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value(GENERIC));
        // Correct password, but the account is inactive (RN028).
        login("inativo.teste@ucsal.br", PASSWORD).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value(GENERIC));
        // No password yet (D25).
        login("convite.teste@ucsal.br", PASSWORD).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value(GENERIC));
    }

    @Test
    void passwordOver72BytesIsRefusedWithoutAnInternalError() throws Exception {
        professor("login.teste@ucsal.br", PASSWORD, AccountStatus.ACTIVE);

        // 72 characters pass @Size, but accented letters take 2 bytes each in UTF-8: 144 bytes.
        login("login.teste@ucsal.br", "é".repeat(72)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value(GENERIC));
    }

    /** Creates the test administrator on the first call and logs in. */
    private String adminToken() throws Exception {
        adminRoute();
        String body = login("admin.teste@ucsal.br", PASSWORD).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return jsonMapper.readTree(body).get("token").asString();
    }

    private ResultActions login(String email, String password) throws Exception {
        String body = jsonMapper.writeValueAsString(java.util.Map.of("email", email, "password", password));
        return mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON).content(body));
    }

    /**
     * A route only the Administrador profile may call. In the monolith these tests used {@code /institutions};
     * in the identity-service it is the account details of the administrator of the test (IDA-02).
     */
    private String adminRoute() {
        UserAccount admin = accounts.findByLoginIgnoreCase("admin.teste@ucsal.br")
                .orElseGet(() -> accounts.saveAndFlush(UserAccount.initialAdmin("admin.teste@ucsal.br",
                        passwordEncoder.encode(PASSWORD), Instant.now())));
        return "/accounts/" + admin.getId();
    }

    private UserAccount professor(String email, String password, AccountStatus status) {
        UserAccount account = UserAccount.forProfessor(UUID.randomUUID(), email, Instant.now());
        if (password != null) {
            ReflectionTestUtils.setField(account, "passwordHash", passwordEncoder.encode(password));
        }
        ReflectionTestUtils.setField(account, "status", status);
        return accounts.saveAndFlush(account);
    }
}
