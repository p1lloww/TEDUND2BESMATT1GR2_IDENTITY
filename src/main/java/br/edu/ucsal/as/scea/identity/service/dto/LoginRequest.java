package br.edu.ucsal.as.scea.identity.service.dto;

import br.edu.ucsal.as.scea.shared.web.sanitization.NoSanitization;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Credentials of the login (RF001). The e-mail is compared ignoring case (RN027).
 *
 * @param password exactly as typed, so it is not sanitized; BCrypt reads at most 72 bytes (RNF009)
 */
public record LoginRequest(
        @NotBlank @Email @Size(max = 254) String email,
        @NoSanitization @NotBlank @Size(max = 72) String password) {

    /** Keeps the password out of logs and debugger views. */
    @Override
    public String toString() {
        return "LoginRequest[email=" + email + ", password=***]";
    }
}
