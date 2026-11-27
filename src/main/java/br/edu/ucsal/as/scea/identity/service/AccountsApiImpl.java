package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.api.AccountsApi;
import br.edu.ucsal.as.scea.identity.api.CreateAccountCommand;
import br.edu.ucsal.as.scea.identity.api.CreatedAccount;
import br.edu.ucsal.as.scea.identity.persistence.PasswordTokenPurpose;
import br.edu.ucsal.as.scea.identity.persistence.ProfessorAccountId;
import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import br.edu.ucsal.as.scea.shared.exception.ConflictException;
import br.edu.ucsal.as.scea.shared.exception.ResourceNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.Collection;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;
import java.util.UUID;

/**
 * Implementation of {@link AccountsApi} (IDA-07, D15, D25). The write methods join the transaction
 * of the professor registration: if anything here refuses, the registration is undone too, and
 * the invitation e-mail only leaves after the commit.
 */
@Service
class AccountsApiImpl implements AccountsApi {

    static final String LOGIN_TAKEN = "Este e-mail já é o login de outra conta.";

    private final UserAccountRepository accounts;
    private final PasswordTokenService passwordTokens;
    private final Clock clock;

    AccountsApiImpl(UserAccountRepository accounts, PasswordTokenService passwordTokens, Clock clock) {
        this.accounts = accounts;
        this.passwordTokens = passwordTokens;
        this.clock = clock;
    }

    @Override
    @Transactional
    public CreatedAccount createForProfessor(CreateAccountCommand command) {
        // Other professors are checked by the registration; this also covers the initial administrator.
        if (accounts.existsByLoginIgnoreCase(command.email().strip())) {
            throw new ConflictException("email", LOGIN_TAKEN);
        }
        UserAccount account = accounts.saveAndFlush(
                UserAccount.forProfessor(command.professorId(), command.email(), clock.instant()));
        PasswordLinkDelivery invitation = passwordTokens.issue(account, PasswordTokenPurpose.INVITE);
        return new CreatedAccount(account.getId(), invitation);
    }

    @Override
    @Transactional
    public void updateLogin(UUID professorId, String newEmail) {
        UserAccount account = findByProfessor(professorId);
        if (accounts.existsByLoginIgnoreCaseAndIdNot(newEmail.strip(), account.getId())) {
            throw new ConflictException("email", LOGIN_TAKEN);
        }
        account.changeLogin(newEmail);
        accounts.saveAndFlush(account);
        if (account.isActive() && !account.hasPassword()) {
            // Invitation still pending: the old link is revoked and a new one goes to the new e-mail (RF016).
            passwordTokens.issue(account, PasswordTokenPurpose.INVITE);
        } else {
            // A reset link sent to the old e-mail must not keep working.
            passwordTokens.revokeOpen(account.getId());
        }
    }

    @Override
    @Transactional
    public void deactivateAccount(UUID professorId) {
        UserAccount account = findByProfessor(professorId);
        account.deactivate();
        passwordTokens.revokeOpen(account.getId());
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<UUID> findProfessorId(UUID accountId) {
        return accounts.findById(accountId).flatMap(UserAccount::getProfessorId);
    }

    @Override
    @Transactional(readOnly = true)
    public Optional<String> findLoginEmail(UUID accountId) {
        return accounts.findById(accountId).map(UserAccount::getLogin);
    }

    @Override
    @Transactional(readOnly = true)
    public Map<UUID, UUID> findAccountIds(Collection<UUID> professorIds) {
        if (professorIds.isEmpty()) {
            return Map.of();
        }
        return accounts.findAccountIdsByProfessorIdIn(professorIds).stream()
                .collect(Collectors.toMap(ProfessorAccountId::professorId, ProfessorAccountId::accountId));
    }

    private UserAccount findByProfessor(UUID professorId) {
        return accounts.findByProfessorId(professorId)
                .orElseThrow(() -> new ResourceNotFoundException("Conta de acesso do docente não encontrada."));
    }
}
