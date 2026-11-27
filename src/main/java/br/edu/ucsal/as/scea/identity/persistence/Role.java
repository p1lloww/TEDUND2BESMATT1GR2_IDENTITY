package br.edu.ucsal.as.scea.identity.persistence;

/**
 * Access profile of an account (RF002, D04). Profiles accumulate: a CA coordinator has
 * {@link #USER} and {@link #COLLABORATOR}. The list is fixed, so it is an enum checked by the
 * database, not a table of its own.
 */
public enum Role {
    /** Administrador: manages the academic structure, accounts and profiles. */
    ADMIN,
    /** Colaborador: CA coordinator, manages the spaces of the CA (RN015). */
    COLLABORATOR,
    /** Usuário: every active professor (D04). */
    USER
}
