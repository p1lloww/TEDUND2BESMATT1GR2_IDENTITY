package br.edu.ucsal.as.scea.identity.api;

import java.util.UUID;

/**
 * Data needed to create the access account of a professor (D15, D25, RF015).
 *
 * @param professorId id of the professor registered in the Academic Structure module (D21)
 * @param email professor's contact e-mail, used as the login and to receive the invitation (RN027)
 */
public record CreateAccountCommand(UUID professorId, String email) {}
