package br.edu.ucsal.as.scea.identity.service.dto;

import br.edu.ucsal.as.scea.identity.persistence.Role;

import java.util.List;
import java.util.UUID;

/**
 * Access account as the administrator sees it (RF019, EST-11): answer of {@code GET /accounts/{id}}
 * and of the profile routes. No password hash or token data (RNF009).
 *
 * @param id account id
 * @param login login of the account, the e-mail of the professor (RN027)
 * @param active whether the account can log in (RN028)
 * @param roles profiles of the account, in alphabetical order
 * @param passwordDefined whether the password was already defined (D25): {@code false} while the
 *     invitation is pending, so the screen offers "Reenviar convite"; {@code true} offers
 *     "Enviar link de redefinição"
 */
public record AccountResponse(UUID id, String login, boolean active, List<Role> roles, boolean passwordDefined) {
}
