package br.edu.ucsal.as.scea.identity.service.dto;

import java.util.UUID;

/**
 * The account created and whether the invitation e-mail left (IDA-04, IDA-11 of the monolith). The answer
 * comes after the commit and the sending, so {@code invitationSent} is the real outcome: when it is
 * {@code false} the account and the link stay valid and the administrator resends it (RN029, RF049).
 */
public record CreatedProfessorAccountResponse(UUID accountId, boolean invitationSent) {
}
