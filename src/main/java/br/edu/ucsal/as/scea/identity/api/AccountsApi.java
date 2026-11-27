package br.edu.ucsal.as.scea.identity.api;

import java.util.Collection;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Public API for the access accounts of the Identity and Access module (D16).
 *
 * <p>Called by the Academic Structure module when a professor is registered, in the same
 * transaction (D15), and by Spaces to find the professor of the logged-in account (RN015). No
 * password crosses this API (D25).
 */
public interface AccountsApi {

    /**
     * Creates the access account of a professor, without a password and with the Usuário profile,
     * and schedules the invitation e-mail to be sent after the commit (RF015, RN026, RN029, D25).
     * The e-mail must be unique among accounts, ignoring case (RN027). The result carries the
     * outcome of the e-mail, to read after the caller's transaction ends (IDA-11).
     */
    CreatedAccount createForProfessor(CreateAccountCommand command);

    /**
     * Updates the login of the professor's account to the new contact e-mail, in the same
     * transaction as the edition of the professor (RF016, RN027, D15). If an invitation is still
     * pending, it is revoked and a new one goes to the new e-mail after the commit (D25).
     *
     * @throws br.edu.ucsal.as.scea.shared.exception.ConflictException when the e-mail is already
     *     the login of another account, ignoring case; the caller's transaction is then undone
     */
    void updateLogin(UUID professorId, String newEmail);

    /**
     * Blocks the login of the professor's account and revokes its pending invitation and reset
     * links, in the same transaction as the deactivation of the professor (RF017, RN028, D25).
     */
    void deactivateAccount(UUID professorId);

    /**
     * Professor linked to an access account (D15).
     *
     * @return empty when the account does not exist or has no professor, like the initial administrator
     */
    Optional<UUID> findProfessorId(UUID accountId);

    /**
     * Login e-mail of an access account, in any status. It identifies who did something when the
     * account has no professor, like the initial administrator (RN010, D41).
     *
     * @return empty when the account does not exist
     */
    Optional<String> findLoginEmail(UUID accountId);

    /**
     * Access accounts of the professors, in one query (EST-11). Academic Structure shows the id in
     * the professor data, so the administrator screen can call the account routes (RF019, D25).
     *
     * @return professor id → account id; a professor without account is left out
     */
    Map<UUID, UUID> findAccountIds(Collection<UUID> professorIds);
}
