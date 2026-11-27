package br.edu.ucsal.as.scea.shared.mail;

import java.util.Objects;

/**
 * An e-mail to be sent, in plain text and in Portuguese (RNF003).
 *
 * @param to recipient address
 * @param subject subject line
 * @param body text of the message; may carry a link with a token, so it never appears in
 *     {@link #toString()} or in logs (RNF009, D25)
 */
public record EmailMessage(String to, String subject, String body) {

    public EmailMessage {
        requireText(to, "to");
        requireText(subject, "subject");
        requireText(body, "body");
    }

    private static void requireText(String value, String field) {
        Objects.requireNonNull(value, field);
        if (value.isBlank()) {
            throw new IllegalArgumentException(field + " must not be blank");
        }
    }

    /** Leaves the body out: it may carry the invite or password reset token. */
    @Override
    public String toString() {
        return "EmailMessage[to=" + to + ", subject=" + subject + "]";
    }
}
