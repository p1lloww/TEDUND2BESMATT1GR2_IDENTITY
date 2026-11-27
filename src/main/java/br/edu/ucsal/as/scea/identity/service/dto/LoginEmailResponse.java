package br.edu.ucsal.as.scea.identity.service.dto;

/** Login e-mail of an account, in any status (RN010, D41); {@code null} when the account does not exist. */
public record LoginEmailResponse(String email) {
}
