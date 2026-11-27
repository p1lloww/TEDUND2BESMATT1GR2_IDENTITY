package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.persistence.AccountStatus;
import br.edu.ucsal.as.scea.identity.persistence.Role;
import br.edu.ucsal.as.scea.identity.persistence.UserAccount;
import br.edu.ucsal.as.scea.identity.persistence.UserAccountRepository;
import br.edu.ucsal.as.scea.identity.service.dto.AccountResponse;
import br.edu.ucsal.as.scea.shared.audit.AuditEvent;
import br.edu.ucsal.as.scea.shared.audit.OperationType;
import br.edu.ucsal.as.scea.shared.exception.BusinessRuleException;
import br.edu.ucsal.as.scea.shared.exception.ResourceNotFoundException;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Reads the account and assigns and revokes its profiles (RF019, IDA-05, EST-11, D04, D15).
 *
 * <p>Administrator only (the controller checks it). The rules that depend on the account alone are
 * in {@link UserAccount#grant} and {@link UserAccount#revoke} (D24): an account without a professor
 * can only be administrator, every professor keeps the Usuário profile and no account is left
 * without a profile. What depends on other accounts is here: the system always keeps at least one
 * active administrator. Revoking a profile ends the account's sessions, so a token never carries a
 * profile the account no longer has (RF003, IDA-04). Every change goes to the audit log (RF021).
 */
@Service
public class AccountRolesService {

    static final String ACCOUNT_NOT_FOUND = "Conta não encontrada.";
    static final String LAST_ADMINISTRATOR =
            "Não é possível retirar o perfil Administrador do último administrador ativo.";

    private final UserAccountRepository accounts;
    private final ApplicationEventPublisher events;
    private final Clock clock;

    AccountRolesService(UserAccountRepository accounts, ApplicationEventPublisher events, Clock clock) {
        this.accounts = accounts;
        this.events = events;
        this.clock = clock;
    }

    /**
     * The account with its profiles and whether the password was already defined (EST-11), for the
     * professor screen to show the current profiles and choose between resending the invitation and
     * sending a reset link (D25).
     */
    @Transactional(readOnly = true)
    public AccountResponse get(UUID accountId) {
        return response(find(accountId));
    }

    /** Adds the profile to the account. Collaborator is given by hand, never automatically (D15). */
    @Transactional
    public AccountResponse grant(UUID administratorId, UUID accountId, Role role) {
        UserAccount account = find(accountId);
        String before = rolesOf(account);
        account.grant(role);
        return saveAndAudit(administratorId, account, before);
    }

    /** Removes the profile from the account, keeping at least one active administrator. */
    @Transactional
    public AccountResponse revoke(UUID administratorId, UUID accountId, Role role) {
        UserAccount account = find(accountId);
        if (role == Role.ADMIN && account.hasRole(Role.ADMIN) && account.isActive()) {
            requireAnotherActiveAdministrator();
        }
        String before = rolesOf(account);
        account.revoke(role);
        return saveAndAudit(administratorId, account, before);
    }

    private UserAccount find(UUID accountId) {
        return accounts.findById(accountId).orElseThrow(() -> new ResourceNotFoundException(ACCOUNT_NOT_FOUND));
    }

    /**
     * Locks the active administrators first, so two simultaneous revocations run one after the other,
     * and only then counts them with a new query: the locked rows may be stale for the request that
     * waited, and the count already sees the profile the other request removed.
     */
    private void requireAnotherActiveAdministrator() {
        accounts.findByRolesContainingAndStatusOrderById(Role.ADMIN, AccountStatus.ACTIVE);
        if (accounts.countByRolesContainingAndStatus(Role.ADMIN, AccountStatus.ACTIVE) <= 1) {
            throw new BusinessRuleException("role", LAST_ADMINISTRATOR);
        }
    }

    private AccountResponse saveAndAudit(UUID administratorId, UserAccount account, String before) {
        UserAccount saved = accounts.saveAndFlush(account);
        events.publishEvent(new AuditEvent(administratorId, clock.instant(), OperationType.UPDATE,
                AuthService.ENTITY_TYPE, saved.getId(), Map.of("roles", before), Map.of("roles", rolesOf(saved))));
        return response(saved);
    }

    private static AccountResponse response(UserAccount account) {
        return new AccountResponse(account.getId(), account.getLogin(), account.isActive(), sortedRoles(account),
                account.hasPassword());
    }

    private static List<Role> sortedRoles(UserAccount account) {
        return account.getRoles().stream().sorted(Comparator.comparing(Role::name)).toList();
    }

    private static String rolesOf(UserAccount account) {
        return sortedRoles(account).stream().map(Role::name).collect(Collectors.joining(","));
    }
}
