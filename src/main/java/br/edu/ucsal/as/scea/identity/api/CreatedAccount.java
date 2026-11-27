package br.edu.ucsal.as.scea.identity.api;

import java.util.UUID;

/**
 * Result of the creation of an access account (D25).
 *
 * <p>No password crosses the module boundary: the account is created without one and the
 * professor defines it through the invitation e-mail (RF048, RN026).
 *
 * @param accountId id of the new account (D21)
 * @param invitation outcome of the invitation e-mail, which leaves after the commit: the caller
 *     reads it once its transaction has ended, to tell the administrator whether it went (RN029, IDA-11)
 */
public record CreatedAccount(UUID accountId, LinkDelivery invitation) {}
