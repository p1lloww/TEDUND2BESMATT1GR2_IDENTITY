package br.edu.ucsal.as.scea.identity.service.dto;

import br.edu.ucsal.as.scea.identity.persistence.PasswordTokenPurpose;

/**
 * What the administrator's request sent (RF049): the invitation again, for an account that has
 * not defined the password yet, or a reset link, for one that has. Never the token (D25).
 *
 * @param emailSent whether the SMTP server accepted the e-mail. {@code false} does not undo the link:
 *     it stays valid and the administrator can send it again (RN029, IDA-11)
 */
public record PasswordLinkResponse(PasswordTokenPurpose purpose, boolean emailSent) {
}
