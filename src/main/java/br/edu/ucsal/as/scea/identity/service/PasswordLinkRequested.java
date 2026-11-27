package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.persistence.PasswordTokenPurpose;

import java.util.UUID;

/**
 * A password link must go to the e-mail once the transaction that created it commits (RN029, D25).
 * Internal to the module: only {@link PasswordLinkMailer} listens to it.
 *
 * @param requestedByOwner the person's own "forgot my password": the e-mail is sent off the request
 *     thread, so the response time does not tell whether the account exists (IDA-10, D34)
 * @param token the token itself, which exists only in memory; the database keeps only its hash
 *     (RN026), so it never appears in {@link #toString()} or in logs
 * @param delivery where the mailer records whether the e-mail left, for the caller to read after
 *     the commit (IDA-11)
 */
record PasswordLinkRequested(UUID accountId, String email, PasswordTokenPurpose purpose, String token,
                             boolean requestedByOwner, PasswordLinkDelivery delivery) {

    @Override
    public String toString() {
        return "PasswordLinkRequested[accountId=" + accountId + ", email=" + email + ", purpose=" + purpose
                + ", requestedByOwner=" + requestedByOwner + "]";
    }
}
