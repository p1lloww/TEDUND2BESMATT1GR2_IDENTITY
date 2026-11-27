package br.edu.ucsal.as.scea.identity.controller;

import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import br.edu.ucsal.as.scea.identity.persistence.Role;
import br.edu.ucsal.as.scea.identity.service.AccountRolesService;
import br.edu.ucsal.as.scea.identity.service.dto.AccountResponse;
import br.edu.ucsal.as.scea.shared.exception.BusinessRuleException;
import br.edu.ucsal.as.scea.shared.exception.ResourceNotFoundException;
import br.edu.ucsal.as.scea.shared.security.WebSecurityTestConfig;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

/**
 * HTTP layer of the access account and its profiles (IDA-05, EST-11, RF019): routes, status codes, error format,
 * the administrator coming from the token and the Administrador profile (IDA-03, RNF010). The
 * service is a mock; the rules are tested in {@code AccountRolesServiceTest}.
 */
@WebMvcTest(AccountController.class)
@Import(WebSecurityTestConfig.class)
class AccountControllerTest {

    private static final UUID ACCOUNT_ID = UUID.fromString("00000000-0000-0000-0000-000000000010");
    private static final UUID ADMIN_ID = UUID.fromString("00000000-0000-0000-0000-000000000009");

    @Autowired
    private MockMvc mvc;

    @MockitoBean
    private AccountRolesService service;

    private static AccountResponse response(Role... roles) {
        return new AccountResponse(ACCOUNT_ID, "ana@ucsal.br", true, List.of(roles), false);
    }

    // ---------------------------------------------------------------- get (EST-11)

    @Test
    void getReturnsTheAccountWithProfilesAndPasswordStatusButNoSecrets() throws Exception {
        when(service.get(ACCOUNT_ID)).thenReturn(response(Role.COLLABORATOR, Role.USER));

        mvc.perform(get("/accounts/{id}", ACCOUNT_ID).with(admin()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(ACCOUNT_ID.toString()))
                .andExpect(jsonPath("$.login").value("ana@ucsal.br"))
                .andExpect(jsonPath("$.active").value(true))
                .andExpect(jsonPath("$.roles[0]").value("COLLABORATOR"))
                .andExpect(jsonPath("$.roles[1]").value("USER"))
                .andExpect(jsonPath("$.passwordDefined").value(false))
                // RNF009: no hash, no token, no version of the token.
                .andExpect(jsonPath("$.passwordHash").doesNotExist())
                .andExpect(jsonPath("$.tokenVersion").doesNotExist());
    }

    @Test
    void getOfAnUnknownAccountReturns404() throws Exception {
        when(service.get(ACCOUNT_ID)).thenThrow(new ResourceNotFoundException("Conta não encontrada."));

        mvc.perform(get("/accounts/{id}", ACCOUNT_ID).with(admin()))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.message").value("Conta não encontrada."));
    }

    @Test
    void onlyTheAdministratorCanReadTheAccount() throws Exception {
        for (String profile : new String[] {"COLLABORATOR", "USER"}) {
            mvc.perform(get("/accounts/{id}", ACCOUNT_ID).with(account(profile)))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.error").value("Acesso negado"));
        }
        mvc.perform(get("/accounts/{id}", ACCOUNT_ID)).andExpect(status().isUnauthorized());
        verifyNoInteractions(service);
    }

    // ---------------------------------------------------------------- profiles (IDA-05)

    @Test
    void grantReturns200WithTheProfilesAndNoPasswordData() throws Exception {
        when(service.grant(ADMIN_ID, ACCOUNT_ID, Role.COLLABORATOR)).thenReturn(response(Role.COLLABORATOR, Role.USER));

        mvc.perform(put("/accounts/{id}/roles/{role}", ACCOUNT_ID, "COLLABORATOR").with(admin()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(ACCOUNT_ID.toString()))
                .andExpect(jsonPath("$.roles[0]").value("COLLABORATOR"))
                .andExpect(jsonPath("$.roles[1]").value("USER"))
                .andExpect(jsonPath("$.passwordHash").doesNotExist());
    }

    @Test
    void revokeReturns200() throws Exception {
        when(service.revoke(ADMIN_ID, ACCOUNT_ID, Role.COLLABORATOR)).thenReturn(response(Role.USER));

        mvc.perform(patch("/accounts/{id}/roles/{role}/revoke", ACCOUNT_ID, "COLLABORATOR").with(admin()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.roles[0]").value("USER"));
    }

    @Test
    void anUnknownProfileIs400() throws Exception {
        mvc.perform(put("/accounts/{id}/roles/{role}", ACCOUNT_ID, "ROOT").with(admin()))
                .andExpect(status().isBadRequest());
        verifyNoInteractions(service);
    }

    @Test
    void anInvalidAccountIdIs400() throws Exception {
        mvc.perform(put("/accounts/{id}/roles/{role}", "not-a-uuid", "ADMIN").with(admin()))
                .andExpect(status().isBadRequest());
        verifyNoInteractions(service);
    }

    @Test
    void unknownAccountReturns404() throws Exception {
        when(service.grant(ADMIN_ID, ACCOUNT_ID, Role.ADMIN)).thenThrow(new ResourceNotFoundException("Conta não encontrada."));

        mvc.perform(put("/accounts/{id}/roles/{role}", ACCOUNT_ID, "ADMIN").with(admin()))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.message").value("Conta não encontrada."));
    }

    @Test
    void businessRuleReturns422WithTheFieldAndTheMessage() throws Exception {
        when(service.revoke(ADMIN_ID, ACCOUNT_ID, Role.ADMIN)).thenThrow(new BusinessRuleException("role",
                "Não é possível retirar o perfil Administrador do último administrador ativo."));

        mvc.perform(patch("/accounts/{id}/roles/{role}/revoke", ACCOUNT_ID, "ADMIN").with(admin()))
                .andExpect(status().isUnprocessableEntity())
                .andExpect(jsonPath("$.fields[0].field").value("role"));
    }

    @Test
    void onlyTheAdministratorCanChangeProfiles() throws Exception {
        for (String profile : new String[] {"COLLABORATOR", "USER"}) {
            mvc.perform(put("/accounts/{id}/roles/{role}", ACCOUNT_ID, "ADMIN").with(account(profile)))
                    .andExpect(status().isForbidden());
            mvc.perform(patch("/accounts/{id}/roles/{role}/revoke", ACCOUNT_ID, "ADMIN").with(account(profile)))
                    .andExpect(status().isForbidden());
        }
        verifyNoInteractions(service);
    }

    @Test
    void withoutTokenIs401() throws Exception {
        mvc.perform(put("/accounts/{id}/roles/{role}", ACCOUNT_ID, "ADMIN")).andExpect(status().isUnauthorized());
        verifyNoInteractions(service);
    }

    private static RequestPostProcessor admin() {
        return account("ADMIN");
    }

    /** A valid token of the account, with the given profiles, as the JWT converter of IDA-02 builds it. */
    private static RequestPostProcessor account(String... roles) {
        return jwt().jwt(token -> token.subject(ADMIN_ID.toString()))
                .authorities(Arrays.stream(roles).map(role -> new SimpleGrantedAuthority("ROLE_" + role))
                        .toArray(GrantedAuthority[]::new));
    }
}
