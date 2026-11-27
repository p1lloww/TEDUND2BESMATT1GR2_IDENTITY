package br.edu.ucsal.as.scea.identity.controller;

import br.edu.ucsal.as.scea.identity.service.AuthService;
import br.edu.ucsal.as.scea.identity.service.dto.TokenStatusResponse;
import br.edu.ucsal.as.scea.shared.security.AccessProfiles;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Whether a token still holds (IDA-03, D49), for the gateway (INF-03): the gateway sends the same token
 * it received, and only a token that is not revoked gets here.
 *
 * <pre>
 * gateway ──GET /internal/tokens/current (Bearer &lt;token of the user&gt;)──▶ identity
 *            JwtDecoder: signature, expiration, issuer and version of the account (TokenVersionValidator)
 *              ├─ revoked (logout, profile taken away, account inactive) ──▶ 401
 *              └─ valid ──▶ 200 {accountId, active, tokenVersion, professorId}
 * </pre>
 *
 * <p>Internal route (D47): the gateway never exposes {@code /internal/**}. It needs a valid token, of
 * whatever profile, which the calling service forwards (D54).
 */
@RestController
@RequestMapping("/internal/tokens")
@PreAuthorize(AccessProfiles.AUTHENTICATED)
@Tag(name = "Interno", description = "Rotas entre serviços, nunca expostas pelo gateway (D47)")
public class InternalTokenController {

    private final AuthService service;

    public InternalTokenController(AuthService service) {
        this.service = service;
    }

    @GetMapping("/current")
    @Operation(summary = "Sessão do token recebido: 200 se ainda vale; 401 se foi revogado (logout, perfil retirado, conta inativa)")
    public TokenStatusResponse current(@AuthenticationPrincipal Jwt token) {
        return service.currentSession(UUID.fromString(token.getSubject()));
    }
}
