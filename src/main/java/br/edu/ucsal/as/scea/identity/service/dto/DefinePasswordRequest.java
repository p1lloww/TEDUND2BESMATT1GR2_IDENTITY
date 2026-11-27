package br.edu.ucsal.as.scea.identity.service.dto;

import br.edu.ucsal.as.scea.shared.web.sanitization.NoSanitization;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Definition of the password through the link of the invitation or the reset (RF048, D25).
 *
 * @param token the value of the {@code token} parameter of the link
 * @param newPassword exactly as typed, so it is not sanitized; 8 to 72 characters (D31), and
 *     BCrypt reads at most 72 bytes (RNF009)
 */
public record DefinePasswordRequest(
        @NoSanitization @NotBlank @Size(max = 100) String token,
        @NoSanitization @NotBlank @Size(min = 8, max = 72, message = "A senha deve ter de 8 a 72 caracteres.")
        String newPassword) {

    /** Keeps the token and the password out of logs and debugger views. */
    @Override
    public String toString() {
        return "DefinePasswordRequest[token=***, newPassword=***]";
    }
}
