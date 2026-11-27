package br.edu.ucsal.as.scea.identity.api;

/**
 * Outcome of the e-mail of a password link (RN029, D25, IDA-11). The e-mail leaves after the commit
 * of the transaction that created the link, so the outcome only exists once that transaction ends:
 * read it after the commit, never inside the transaction.
 */
public interface LinkDelivery {

    /**
     * @return {@code true} if the SMTP server accepted the e-mail; {@code false} if the sending
     *     failed or did not happen. In both cases the account and the link stay valid and the
     *     administrator can send the link again (RN029, RF049).
     */
    boolean wasSent();
}
