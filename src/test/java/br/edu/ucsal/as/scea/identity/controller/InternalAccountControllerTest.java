package br.edu.ucsal.as.scea.identity.controller;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import br.edu.ucsal.as.scea.identity.api.AccountsApi;
import br.edu.ucsal.as.scea.identity.api.CreateAccountCommand;
import br.edu.ucsal.as.scea.identity.api.CreatedAccount;
import br.edu.ucsal.as.scea.shared.exception.ConflictException;
import br.edu.ucsal.as.scea.shared.exception.ResourceNotFoundException;
import br.edu.ucsal.as.scea.shared.security.WebSecurityTestConfig;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/**
 * HTTP layer of the internal account routes (IDA-04): routes, status codes, error format and the token of
 * any profile (D54). The {@link AccountsApi} is a mock; the rules are tested in {@code AccountsApiImplTest}
 * and end to end in {@code InternalAccountRoutesIntegrationTest}.
 */
@WebMvcTest(InternalAccountController.class)
@Import(WebSecurityTestConfig.class)
class InternalAccountControllerTest {

    private static final UUID PROFESSOR_ID = UUID.fromString("00000000-0000-0000-0000-000000000020");
    private static final UUID ACCOUNT_ID = UUID.fromString("00000000-0000-0000-0000-000000000010");

    @Autowired
    private MockMvc mvc;

    @MockitoBean
    private AccountsApi accounts;

    /** A service forwarding the token of a professor: no profile is required on internal routes (D54). */
    private static RequestPostProcessor anyProfile() {
        return jwt().authorities(new SimpleGrantedAuthority("ROLE_USER"));
    }

    @Test
    void createReturns201WithTheAccountAndTheOutcomeOfTheInvitation() throws Exception {
        when(accounts.createForProfessor(new CreateAccountCommand(PROFESSOR_ID, "ana@ucsal.br")))
                .thenReturn(new CreatedAccount(ACCOUNT_ID, () -> true));

        mvc.perform(post("/internal/accounts/professors").with(anyProfile()).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"professorId\":\"" + PROFESSOR_ID + "\",\"email\":\"ana@ucsal.br\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.accountId").value(ACCOUNT_ID.toString()))
                .andExpect(jsonPath("$.invitationSent").value(true));
    }

    @Test
    void emailAlreadyUsedReturns409WithTheMessageOfTheMonolith() throws Exception {
        when(accounts.createForProfessor(any()))
                .thenThrow(new ConflictException("email", "Este e-mail já é o login de outra conta."));

        mvc.perform(post("/internal/accounts/professors").with(anyProfile()).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"professorId\":\"" + PROFESSOR_ID + "\",\"email\":\"ana@ucsal.br\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.message").value("Este e-mail já é o login de outra conta."));
    }

    @Test
    void invalidBodyReturns400WithoutCallingTheApi() throws Exception {
        mvc.perform(post("/internal/accounts/professors").with(anyProfile()).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"não-é-e-mail\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fields[?(@.field == 'professorId')]").exists())
                .andExpect(jsonPath("$.fields[?(@.field == 'email')]").exists());
        verifyNoInteractions(accounts);
    }

    @Test
    void changeLoginReturns204() throws Exception {
        mvc.perform(put("/internal/accounts/professors/{id}/login", PROFESSOR_ID).with(anyProfile())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"email\":\"ana.nova@ucsal.br\"}"))
                .andExpect(status().isNoContent());

        verify(accounts).updateLogin(PROFESSOR_ID, "ana.nova@ucsal.br");
    }

    @Test
    void changeLoginOfAProfessorWithoutAccountReturns404() throws Exception {
        doThrow(new ResourceNotFoundException("Conta de acesso do docente não encontrada."))
                .when(accounts).updateLogin(PROFESSOR_ID, "ana.nova@ucsal.br");

        mvc.perform(put("/internal/accounts/professors/{id}/login", PROFESSOR_ID).with(anyProfile())
                        .contentType(MediaType.APPLICATION_JSON).content("{\"email\":\"ana.nova@ucsal.br\"}"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.message").value("Conta de acesso do docente não encontrada."));
    }

    @Test
    void deactivateReturns204() throws Exception {
        mvc.perform(patch("/internal/accounts/professors/{id}/deactivate", PROFESSOR_ID).with(anyProfile()))
                .andExpect(status().isNoContent());

        verify(accounts).deactivateAccount(PROFESSOR_ID);
    }

    /** "Not found" is a normal answer of these reads (Optional in the API): 200 with null, not 404. */
    @Test
    void readsAnswerNullWhenThereIsNothing() throws Exception {
        when(accounts.findProfessorId(ACCOUNT_ID)).thenReturn(Optional.empty());
        when(accounts.findLoginEmail(ACCOUNT_ID)).thenReturn(Optional.empty());

        mvc.perform(get("/internal/accounts/{id}/professor", ACCOUNT_ID).with(anyProfile()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.professorId").isEmpty());
        mvc.perform(get("/internal/accounts/{id}/login-email", ACCOUNT_ID).with(anyProfile()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.email").isEmpty());
    }

    @Test
    void readsAnswerTheValues() throws Exception {
        when(accounts.findProfessorId(ACCOUNT_ID)).thenReturn(Optional.of(PROFESSOR_ID));
        when(accounts.findLoginEmail(ACCOUNT_ID)).thenReturn(Optional.of("ana@ucsal.br"));
        when(accounts.findAccountIds(Set.of(PROFESSOR_ID))).thenReturn(Map.of(PROFESSOR_ID, ACCOUNT_ID));

        mvc.perform(get("/internal/accounts/{id}/professor", ACCOUNT_ID).with(anyProfile()))
                .andExpect(jsonPath("$.professorId").value(PROFESSOR_ID.toString()));
        mvc.perform(get("/internal/accounts/{id}/login-email", ACCOUNT_ID).with(anyProfile()))
                .andExpect(jsonPath("$.email").value("ana@ucsal.br"));
        mvc.perform(post("/internal/accounts/by-professors").with(anyProfile()).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"professorIds\":[\"" + PROFESSOR_ID + "\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accountIds['" + PROFESSOR_ID + "']").value(ACCOUNT_ID.toString()));
    }

    @Test
    void withoutTokenReturns401() throws Exception {
        mvc.perform(get("/internal/accounts/{id}/professor", ACCOUNT_ID)).andExpect(status().isUnauthorized());
        verifyNoInteractions(accounts);
    }
}
