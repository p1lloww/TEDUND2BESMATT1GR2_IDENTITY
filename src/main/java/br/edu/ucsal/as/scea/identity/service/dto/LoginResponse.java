package br.edu.ucsal.as.scea.identity.service.dto;

import io.swagger.v3.oas.annotations.media.Schema;

import java.time.OffsetDateTime;
import java.util.List;

/**
 * Result of a successful login (RF001, RF002). The front sends the token in the
 * {@code Authorization: Bearer <token>} header and builds the menus from the profiles.
 *
 * @param token signed JWT
 * @param tokenType always {@code Bearer}
 * @param expiresAt when the token stops being accepted, in the institution's time zone
 * @param roles accumulated profiles of the account (D04)
 */
public record LoginResponse(
        String token,
        @Schema(example = "Bearer") String tokenType,
        OffsetDateTime expiresAt,
        @Schema(example = "[\"COLLABORATOR\", \"USER\"]") List<String> roles) {
}
