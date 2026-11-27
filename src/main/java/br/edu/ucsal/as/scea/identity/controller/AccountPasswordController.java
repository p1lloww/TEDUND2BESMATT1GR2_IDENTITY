package br.edu.ucsal.as.scea.identity.controller;

import br.edu.ucsal.as.scea.identity.service.PasswordResetService;
import br.edu.ucsal.as.scea.identity.service.dto.PasswordLinkResponse;
import br.edu.ucsal.as.scea.shared.security.AccessProfiles;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

/**
 * Administrator's resend of the invitation or reset link (IDA-09, RF049). Only translates HTTP to
 * {@link PasswordResetService}: the choice between the two links and the refusals are there (RNF022).
 */
@RestController
@RequestMapping("/accounts")
@Tag(name = "Contas de acesso", description = "Reenvio de convite e envio de link de redefinição pelo administrador (RF049)")
public class AccountPasswordController {

    private final PasswordResetService service;

    public AccountPasswordController(PasswordResetService service) {
        this.service = service;
    }

    @PostMapping("/{id}/password-link")
    @PreAuthorize(AccessProfiles.ADMIN)
    @Operation(summary = "Reenvia o convite (conta sem senha) ou envia link de redefinição (conta ativa) ao e-mail do docente. "
            + "O campo emailSent diz se o e-mail saiu; se não saiu, o link continua válido e o envio pode ser repetido")
    public PasswordLinkResponse sendLink(@PathVariable UUID id, @AuthenticationPrincipal Jwt token) {
        return service.sendLink(id, UUID.fromString(token.getSubject()));
    }
}
