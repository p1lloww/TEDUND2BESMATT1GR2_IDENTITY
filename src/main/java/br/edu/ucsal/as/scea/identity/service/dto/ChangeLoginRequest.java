package br.edu.ucsal.as.scea.identity.service.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** New contact e-mail of the professor, which becomes the login of the account (RF016, RN027, saga ORQ-03). */
public record ChangeLoginRequest(@NotBlank @Email @Size(max = 254) String email) {
}
