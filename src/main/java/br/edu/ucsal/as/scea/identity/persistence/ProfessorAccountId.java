package br.edu.ucsal.as.scea.identity.persistence;

import java.util.UUID;

/**
 * Id of the account of a professor (EST-11): only the two ids, read without loading the account
 * and its profiles.
 */
public record ProfessorAccountId(UUID professorId, UUID accountId) {
}
