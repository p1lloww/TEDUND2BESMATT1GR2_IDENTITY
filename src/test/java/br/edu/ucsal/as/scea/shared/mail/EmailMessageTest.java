package br.edu.ucsal.as.scea.shared.mail;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class EmailMessageTest {

    @Test
    void toStringLeavesTheBodyOut() {
        EmailMessage message = new EmailMessage("joao@ucsal.br", "Convite para o SCEA",
                "Defina sua senha: http://localhost:4200/set-password?token=abc123");

        assertTrue(message.toString().contains("joao@ucsal.br"));
        assertFalse(message.toString().contains("abc123"));
    }

    @Test
    void refusesMissingOrBlankFields() {
        assertThrows(NullPointerException.class, () -> new EmailMessage(null, "Assunto", "Corpo"));
        assertThrows(IllegalArgumentException.class, () -> new EmailMessage("a@b.c", " ", "Corpo"));
        assertThrows(IllegalArgumentException.class, () -> new EmailMessage("a@b.c", "Assunto", ""));
    }
}
