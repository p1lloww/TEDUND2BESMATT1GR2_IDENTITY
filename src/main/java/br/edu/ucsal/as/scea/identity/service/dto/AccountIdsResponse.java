package br.edu.ucsal.as.scea.identity.service.dto;

import java.util.Map;
import java.util.UUID;

/** Professor id → account id; a professor without account is left out (EST-11). */
public record AccountIdsResponse(Map<UUID, UUID> accountIds) {
}
