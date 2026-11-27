package br.edu.ucsal.as.scea.identity.service.dto;

import java.util.UUID;

/** Professor of an account; {@code null} when the account does not exist or has none, like the initial administrator (D15). */
public record ProfessorOfAccountResponse(UUID professorId) {
}
