package br.edu.ucsal.as.scea.identity.service.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.UUID;

/**
 * Account of a professor just registered in the academic-service (IDA-04, step of the saga ORQ-02).
 *
 * @param professorId the professor, in the academic-service (D16: only the id)
 * @param email the contact e-mail of the professor, which becomes the login (RN027)
 */
public record CreateProfessorAccountRequest(
        @NotNull UUID professorId,
        @NotBlank @Email @Size(max = 254) String email) {
}
