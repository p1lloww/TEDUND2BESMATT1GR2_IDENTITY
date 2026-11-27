/**
 * Identity and Access module (D16).
 *
 * <p>Owns UserAccount (login, password hash), Role, the password tokens of the invitation and
 * reset links (D25) and authentication. A UserAccount references the professor by id only, without
 * accessing the Academic Structure tables.
 */
package br.edu.ucsal.as.scea.identity;
