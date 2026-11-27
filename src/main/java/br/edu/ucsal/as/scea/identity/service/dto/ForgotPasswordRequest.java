package br.edu.ucsal.as.scea.identity.service.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * "Forgot my password" (RF050): only the login e-mail, compared ignoring case (RN027).
 */
public record ForgotPasswordRequest(@NotBlank @Email @Size(max = 254) String email) {
}
