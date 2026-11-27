package br.edu.ucsal.as.scea.identity.persistence;

import java.time.Duration;

/** What a password link is for, and how long it lasts (RN026, D25). */
public enum PasswordTokenPurpose {
    /** Sent when the professor is registered or the e-mail changes before the first access (IDA-07). */
    INVITE(Duration.ofHours(48)),
    /** "Forgot my password" and the link sent by the administrator (IDA-09). */
    RESET(Duration.ofHours(1));

    private final Duration validity;

    PasswordTokenPurpose(Duration validity) {
        this.validity = validity;
    }

    public Duration getValidity() {
        return validity;
    }
}
