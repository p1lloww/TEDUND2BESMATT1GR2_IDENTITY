package br.edu.ucsal.as.scea.identity;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import br.edu.ucsal.as.scea.TestcontainersConfiguration;
import br.edu.ucsal.as.scea.identity.persistence.Role;
import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.json.JsonMapper;

/**
 * The route the gateway calls on every request to know whether a token still holds (IDA-03, INF-03, D49),
 * end to end: real login, real token, real JwtDecoder with the version of the account.
 */
@SpringBootTest
@Import(TestcontainersConfiguration.class)
@AutoConfigureMockMvc
@Transactional
class InternalTokenRouteIntegrationTest {

    private static final String ROUTE = "/internal/tokens/current";
    private static final String PASSWORD = "senha-do-docente";

    @Autowired
    private MockMvc mvc;
    @Autowired
    private UserAccountRepository accounts;
    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private JsonMapper jsonMapper;

    private UUID professorId;
    private UserAccount account;

    @BeforeEach
    void professorWithPassword() {
        professorId = UUID.randomUUID();
        account = UserAccount.forProfessor(professorId, "docente.interno@ucsal.br", Instant.now());
        ReflectionTestUtils.setField(account, "passwordHash", passwordEncoder.encode(PASSWORD));
        account.grant(Role.COLLABORATOR);
        account = accounts.saveAndFlush(account);
    }

    @Test
    void validTokenGetsTheSessionWithTheProfessor() throws Exception {
        String token = login();

        current(token).andExpect(status().isOk())
                .andExpect(jsonPath("$.accountId").value(account.getId().toString()))
                .andExpect(jsonPath("$.active").value(true))
                .andExpect(jsonPath("$.tokenVersion").value(account.getTokenVersion()))
                .andExpect(jsonPath("$.professorId").value(professorId.toString()));
    }

    /** RF003: after the logout the same token is refused, so the gateway refuses it on every route. */
    @Test
    void logoutRevokesTheTokenAndANewLoginWorks() throws Exception {
        String token = login();
        mvc.perform(post("/auth/logout").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isNoContent());

        current(token).andExpect(status().isUnauthorized());
        current(login()).andExpect(status().isOk())
                .andExpect(jsonPath("$.tokenVersion").value(account.getTokenVersion()));
    }

    /** A token with a profile taken away would still open the routes of that profile: it is revoked (D04). */
    @Test
    void profileTakenAwayRevokesTheToken() throws Exception {
        String token = login();

        account.revoke(Role.COLLABORATOR);
        accounts.saveAndFlush(account);

        current(token).andExpect(status().isUnauthorized());
    }

    /** RN028: an inactive professor does not authenticate, not even with a token issued before. */
    @Test
    void deactivatedAccountRevokesTheToken() throws Exception {
        String token = login();

        account.deactivate();
        accounts.saveAndFlush(account);

        current(token).andExpect(status().isUnauthorized());
    }

    @Test
    void withoutTokenGets401() throws Exception {
        mvc.perform(get(ROUTE)).andExpect(status().isUnauthorized());
    }

    private ResultActions current(String token) throws Exception {
        return mvc.perform(get(ROUTE).header(HttpHeaders.AUTHORIZATION, "Bearer " + token));
    }

    private String login() throws Exception {
        String body = mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"docente.interno@ucsal.br\",\"password\":\"" + PASSWORD + "\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return jsonMapper.readTree(body).get("token").asString();
    }
}
