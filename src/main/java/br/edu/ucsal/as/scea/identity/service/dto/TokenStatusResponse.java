package br.edu.ucsal.as.scea.identity.service.dto;

import java.util.UUID;

/**
 * The session of a token that is still valid (IDA-03): only a token not revoked reaches the route
 * that answers this, so {@code active} is always {@code true} here; it is kept for whoever reads it.
 *
 * @param accountId account of the token (its {@code sub})
 * @param active whether the account may still authenticate (RN028)
 * @param tokenVersion current token version of the account: the logout and the profile changes raise it
 * @param professorId professor of the account; {@code null} for an account without professor (D15)
 */
public record TokenStatusResponse(UUID accountId, boolean active, int tokenVersion, UUID professorId) {
}
