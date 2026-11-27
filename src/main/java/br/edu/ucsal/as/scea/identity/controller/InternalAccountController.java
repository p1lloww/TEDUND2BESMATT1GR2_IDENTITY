package br.edu.ucsal.as.scea.identity.controller;

import br.edu.ucsal.as.scea.identity.api.AccountsApi;
import br.edu.ucsal.as.scea.identity.api.CreateAccountCommand;
import br.edu.ucsal.as.scea.identity.api.CreatedAccount;
import br.edu.ucsal.as.scea.identity.service.dto.AccountIdsRequest;
import br.edu.ucsal.as.scea.identity.service.dto.AccountIdsResponse;
import br.edu.ucsal.as.scea.identity.service.dto.ChangeLoginRequest;
import br.edu.ucsal.as.scea.identity.service.dto.CreateProfessorAccountRequest;
import br.edu.ucsal.as.scea.identity.service.dto.CreatedProfessorAccountResponse;
import br.edu.ucsal.as.scea.identity.service.dto.LoginEmailResponse;
import br.edu.ucsal.as.scea.identity.service.dto.ProfessorOfAccountResponse;
import br.edu.ucsal.as.scea.shared.security.AccessProfiles;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/**
 * The {@link AccountsApi} of the monolith over HTTP (IDA-04, D47): the writes for the sagas of the
 * orchestrator (ORQ-02 to ORQ-04) and the reads for the academic-service (EST-04). The rules stay in the
 * implementation of the monolith; this class only translates HTTP.
 *
 * <p>Internal route: the gateway never exposes {@code /internal/**}. It needs a valid token, of whatever
 * profile, forwarded by the calling service (D54). Not transactional on purpose: the account is committed
 * inside {@link AccountsApi#createForProfessor}, the invitation leaves after that commit, and only then is
 * its outcome read for the answer (IDA-11 of the monolith).
 */
@RestController
@RequestMapping("/internal/accounts")
@PreAuthorize(AccessProfiles.AUTHENTICATED)
@Tag(name = "Interno", description = "Rotas entre serviços, nunca expostas pelo gateway (D47)")
public class InternalAccountController {

    private final AccountsApi accounts;

    public InternalAccountController(AccountsApi accounts) {
        this.accounts = accounts;
    }

    @PostMapping("/professors")
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Cria a conta do docente, sem senha e com o perfil Usuário, e envia o convite (RF015, D25). "
            + "409 se o e-mail já é login de outra conta (RN027)")
    public CreatedProfessorAccountResponse create(@Valid @RequestBody CreateProfessorAccountRequest request) {
        CreatedAccount created = accounts.createForProfessor(new CreateAccountCommand(request.professorId(), request.email()));
        return new CreatedProfessorAccountResponse(created.accountId(), created.invitation().wasSent());
    }

    @PutMapping("/professors/{professorId}/login")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Operation(summary = "Troca o login para o novo e-mail do docente; convite pendente vai ao e-mail novo (RF016, D25). "
            + "409 se o e-mail já é login de outra conta; 404 se o docente não tem conta")
    public void changeLogin(@PathVariable UUID professorId, @Valid @RequestBody ChangeLoginRequest request) {
        accounts.updateLogin(professorId, request.email());
    }

    @PatchMapping("/professors/{professorId}/deactivate")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Operation(summary = "Bloqueia o login da conta do docente e revoga convites, links e tokens (RF017, RN028). "
            + "404 se o docente não tem conta")
    public void deactivate(@PathVariable UUID professorId) {
        accounts.deactivateAccount(professorId);
    }

    @GetMapping("/{accountId}/professor")
    @Operation(summary = "Docente da conta; professorId nulo se a conta não existe ou não tem docente (D15)")
    public ProfessorOfAccountResponse professor(@PathVariable UUID accountId) {
        return new ProfessorOfAccountResponse(accounts.findProfessorId(accountId).orElse(null));
    }

    @GetMapping("/{accountId}/login-email")
    @Operation(summary = "E-mail de login da conta, em qualquer situação (RN010, D41); nulo se a conta não existe")
    public LoginEmailResponse loginEmail(@PathVariable UUID accountId) {
        return new LoginEmailResponse(accounts.findLoginEmail(accountId).orElse(null));
    }

    /** A query with a body: a page of professors sends up to 100 ids, too many for a URL. */
    @PostMapping("/by-professors")
    @Operation(summary = "Contas dos docentes informados, numa consulta só (EST-11); docente sem conta fica de fora")
    public AccountIdsResponse accountIds(@Valid @RequestBody AccountIdsRequest request) {
        return new AccountIdsResponse(accounts.findAccountIds(request.professorIds()));
    }
}
