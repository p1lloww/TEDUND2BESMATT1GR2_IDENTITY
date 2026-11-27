package br.edu.ucsal.as.scea.identity.controller;

import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import br.edu.ucsal.as.scea.identity.persistence.PasswordTokenPurpose;
import br.edu.ucsal.as.scea.identity.service.PasswordResetService;
import br.edu.ucsal.as.scea.identity.service.dto.PasswordLinkResponse;
import br.edu.ucsal.as.scea.shared.exception.BusinessRuleException;
import br.edu.ucsal.as.scea.shared.exception.ResourceNotFoundException;
import br.edu.ucsal.as.scea.shared.security.WebSecurityTestConfig;
import java.util.Arrays;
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
 * HTTP layer of the administrator's resend of the invitation or reset link (IDA-09, RF049): route,
 * status codes, error format, the administrator coming from the token and the Administrador
 * profile (IDA-03, RNF010). The service is a mock; the rules are tested in {@code PasswordResetServiceTest}.
 */
@WebMvcTest(AccountPasswordController.class)
@Import(WebSecurityTestConfig.class)
class AccountPasswordControllerTest {

    private static final UUID ACCOUNT_ID = UUID.fromString("00000000-0000-0000-0000-000000000010");
    private static final UUID ADMIN_ID = UUID.fromString("00000000-0000-0000-0000-000000000009");

    @Autowired
    private MockMvc mvc;

    @MockitoBean
    private PasswordResetService service;

    @Test
    void returns200WithOnlyWhichLinkWasSentAndWhetherTheEmailLeft() throws Exception {
        when(service.sendLink(ACCOUNT_ID, ADMIN_ID)).thenReturn(new PasswordLinkResponse(PasswordTokenPurpose.RESET, true));

        mvc.perform(post("/accounts/{id}/password-link", ACCOUNT_ID).with(account("ADMIN")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.purpose").value("RESET"))
                .andExpect(jsonPath("$.emailSent").value(true))
                .andExpect(jsonPath("$.token").doesNotExist())
                .andExpect(jsonPath("$.password").doesNotExist());
    }

    @Test
    void emailThatDidNotLeaveIsStill200AndSaysSo() throws Exception {
        // RN029, IDA-11: the link was issued; the screen offers to send it again.
        when(service.sendLink(ACCOUNT_ID, ADMIN_ID)).thenReturn(new PasswordLinkResponse(PasswordTokenPurpose.INVITE, false));

        mvc.perform(post("/accounts/{id}/password-link", ACCOUNT_ID).with(account("ADMIN")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.purpose").value("INVITE"))
                .andExpect(jsonPath("$.emailSent").value(false));
    }

    @Test
    void unknownAccountReturns404() throws Exception {
        when(service.sendLink(ACCOUNT_ID, ADMIN_ID)).thenThrow(new ResourceNotFoundException("Conta de acesso não encontrada."));

        mvc.perform(post("/accounts/{id}/password-link", ACCOUNT_ID).with(account("ADMIN")))
                .andExpect(status().isNotFound());
    }

    @Test
    void inactiveAccountReturns422WithTheMessage() throws Exception {
        when(service.sendLink(ACCOUNT_ID, ADMIN_ID))
                .thenThrow(new BusinessRuleException("A conta está inativa e não recebe link de senha."));

        mvc.perform(post("/accounts/{id}/password-link", ACCOUNT_ID).with(account("ADMIN")))
                .andExpect(status().isUnprocessableContent())
                .andExpect(jsonPath("$.message").value("A conta está inativa e não recebe link de senha."));
    }

    @Test
    void anInvalidAccountIdIs400() throws Exception {
        mvc.perform(post("/accounts/{id}/password-link", "not-a-uuid").with(account("ADMIN")))
                .andExpect(status().isBadRequest());
        verifyNoInteractions(service);
    }

    @Test
    void onlyTheAdministratorCanSendTheLink() throws Exception {
        for (String profile : new String[] {"COLLABORATOR", "USER"}) {
            mvc.perform(post("/accounts/{id}/password-link", ACCOUNT_ID).with(account(profile)))
                    .andExpect(status().isForbidden());
        }
        verifyNoInteractions(service);
    }

    @Test
    void withoutTokenIs401() throws Exception {
        mvc.perform(post("/accounts/{id}/password-link", ACCOUNT_ID)).andExpect(status().isUnauthorized());
        verifyNoInteractions(service);
    }

    /** A valid token of the account, with the given profiles, as the JWT converter of IDA-02 builds it. */
    private static RequestPostProcessor account(String... roles) {
        return jwt().jwt(token -> token.subject(ADMIN_ID.toString()))
                .authorities(Arrays.stream(roles).map(role -> new SimpleGrantedAuthority("ROLE_" + role))
                        .toArray(GrantedAuthority[]::new));
    }
}
