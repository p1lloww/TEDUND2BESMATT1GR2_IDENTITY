package br.edu.ucsal.as.scea.shared.mail;

/**
 * Sends e-mails through the SMTP server configured by environment variables (GES-10, RNF029).
 *
 * <p>A failure never throws: the caller already committed its work (the e-mail goes out after the
 * commit, D25) and decides what to do, such as warning the administrator to resend the invite.
 */
public interface EmailSender {

    /**
     * Sends the message.
     *
     * @return {@code true} if the SMTP server accepted it; {@code false} if the sending failed,
     *     which is logged without the body
     */
    boolean send(EmailMessage message);
}
