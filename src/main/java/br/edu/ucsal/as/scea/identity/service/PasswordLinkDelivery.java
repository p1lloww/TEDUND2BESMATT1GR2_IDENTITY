package br.edu.ucsal.as.scea.identity.service;

import br.edu.ucsal.as.scea.identity.api.LinkDelivery;

/**
 * Carries the outcome of the e-mail from {@link PasswordLinkMailer}, which runs after the commit,
 * back to the caller that issued the link (IDA-11). It starts as "not sent" and only the mailer
 * changes it. The caller reads it after its own transaction has ended.
 */
final class PasswordLinkDelivery implements LinkDelivery {

    private volatile boolean sent;

    void markSent(boolean sent) {
        this.sent = sent;
    }

    @Override
    public boolean wasSent() {
        return sent;
    }
}
