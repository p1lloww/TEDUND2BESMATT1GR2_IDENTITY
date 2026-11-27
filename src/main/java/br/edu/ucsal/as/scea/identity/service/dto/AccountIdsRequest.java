package br.edu.ucsal.as.scea.identity.service.dto;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.Set;
import java.util.UUID;

/** Professors of a page of the professor list (EST-11): up to one page of the academic-service. */
public record AccountIdsRequest(@NotNull @Size(max = 200) Set<@NotNull UUID> professorIds) {
}
