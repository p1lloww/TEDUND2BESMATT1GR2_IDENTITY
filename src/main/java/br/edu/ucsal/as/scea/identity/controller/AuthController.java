package br.edu.ucsal.as.scea.identity.controller;

import br.edu.ucsal.as.scea.identity.service.AuthService;
import br.edu.ucsal.as.scea.identity.service.PasswordResetService;
import br.edu.ucsal.as.scea.identity.service.PasswordTokenService;
import br.edu.ucsal.as.scea.identity.service.dto.DefinePasswordRequest;
import br.edu.ucsal.as.scea.identity.service.dto.ForgotPasswordRequest;
import br.edu.ucsal.as.scea.identity.service.dto.LoginRequest;
import br.edu.ucsal.as.scea.identity.service.dto.LoginResponse;
import br.edu.ucsal.as.scea.shared.security.AccessProfiles;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

/**
 * Login (IDA-02, RF001), logout (IDA-04, RF003) and definition of the password through the e-mail
 * link (IDA-07, RF048) and "forgot my password" (IDA-09, RF050). Login, password definition and
 * forgot password are the only routes open without a token (RNF011); the logout needs the token it ends.
 *
 * <p>Only translates HTTP to the services: the checks are in {@link AuthService} and
 * {@link PasswordTokenService} (RNF022).
 */
@RestController
@RequestMapping("/auth")
@Tag(name = "Autenticação", description = "Login com e-mail e senha (RF001), logout (RF003) e definição da senha pelo link do e-mail (RF048)")
public class AuthController {

    private final AuthService service;
    private final PasswordTokenService passwordTokens;
    private final PasswordResetService passwordResets;

    public AuthController(AuthService service, PasswordTokenService passwordTokens, PasswordResetService passwordResets) {
        this.service = service;
        this.passwordTokens = passwordTokens;
        this.passwordResets = passwordResets;
    }

    @PostMapping("/login")
    @Operation(summary = "Autentica com e-mail e senha e devolve o token JWT e os perfis da conta")
    public LoginResponse login(@Valid @RequestBody LoginRequest request) {
        return service.login(request);
    }

    /**
     * Ends the session: every token of the account stops working on the server (RF003, IDA-04).
     * The account comes from the token ({@code sub}), never from the request body.
     */
    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @PreAuthorize(AccessProfiles.AUTHENTICATED)
    @Operation(summary = "Encerra a sessão: invalida no servidor todos os tokens da conta logada")
    public void logout(@AuthenticationPrincipal Jwt token) {
        service.logout(UUID.fromString(token.getSubject()));
    }

    /**
     * Defines the password with the token of the invitation or reset link (RF048, RN026, D25).
     * Open without a token: whoever has the link is the owner of the e-mail.
     */
    @PostMapping("/password")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Operation(summary = "Define a senha pelo token do link de convite ou de redefinição enviado por e-mail")
    public void definePassword(@Valid @RequestBody DefinePasswordRequest request) {
        passwordTokens.definePassword(request);
    }

    /**
     * "Forgot my password" (RF050, D25). Open without a token and always 204, whether or not the
     * e-mail has an account, so the answer does not reveal who is registered.
     */
    @PostMapping("/password/forgot")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Operation(summary = "Pede o link de redefinição de senha; a resposta é a mesma exista ou não conta para o e-mail")
    public void forgotPassword(@Valid @RequestBody ForgotPasswordRequest request) {
        passwordResets.forgotPassword(request);
    }
}
