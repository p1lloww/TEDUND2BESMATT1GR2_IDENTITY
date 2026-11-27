package br.edu.ucsal.as.scea.shared.mail;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import jakarta.mail.Session;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;
import java.net.ConnectException;
import java.util.Properties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mail.MailSendException;
import org.springframework.mail.javamail.JavaMailSender;

@ExtendWith(OutputCaptureExtension.class)
class SmtpEmailSenderTest {

    private static final String TOKEN = "f3a9c1-token-secreto";
    private static final EmailMessage INVITE = new EmailMessage("joao@ucsal.br",
            "Convite para o SCEA",
            "Olá, João. Defina sua senha: http://localhost:4200/set-password?token=" + TOKEN);

    private JavaMailSender mailSender;
    private SmtpEmailSender sender;

    @BeforeEach
    void setUp() {
        mailSender = mock(JavaMailSender.class);
        when(mailSender.createMimeMessage())
                .thenAnswer(i -> new MimeMessage(Session.getInstance(new Properties())));
        sender = new SmtpEmailSender(mailSender, "SCEA <nao-responda@scea.local>");
    }

    @Test
    void sendsPlainTextInUtf8WithSenderRecipientAndSubject() throws Exception {
        assertTrue(sender.send(INVITE));

        ArgumentCaptor<MimeMessage> captor = ArgumentCaptor.forClass(MimeMessage.class);
        verify(mailSender).send(captor.capture());
        MimeMessage sent = captor.getValue();
        sent.saveChanges(); // computes the headers, as JavaMailSender does before the SMTP call
        assertEquals("nao-responda@scea.local", ((InternetAddress) sent.getFrom()[0]).getAddress());
        assertEquals("joao@ucsal.br", sent.getAllRecipients()[0].toString());
        assertEquals("Convite para o SCEA", sent.getSubject());
        assertEquals(INVITE.body(), sent.getContent());
        assertTrue(sent.getContentType().contains("UTF-8"));
    }

    @Test
    void smtpFailureReturnsFalseInsteadOfThrowing() {
        doThrow(new MailSendException("Mail server connection failed",
                new ConnectException("Connection refused")))
                .when(mailSender).send(any(MimeMessage.class));

        assertFalse(sender.send(INVITE));
    }

    @Test
    void smtpFailureIsLoggedWithRecipientAndCauseButWithoutLinkOrToken(CapturedOutput output) {
        doThrow(new MailSendException("Mail server connection failed",
                new ConnectException("Connection refused")))
                .when(mailSender).send(any(MimeMessage.class));

        sender.send(INVITE);

        assertTrue(output.getAll().contains("E-mail not sent to joao@ucsal.br"));
        assertTrue(output.getAll().contains("Connection refused"));
        assertFalse(output.getAll().contains(TOKEN));
        assertFalse(output.getAll().contains("set-password"));
    }

    @Test
    void successIsLoggedWithoutLinkOrToken(CapturedOutput output) {
        sender.send(INVITE);

        assertTrue(output.getAll().contains("E-mail sent to joao@ucsal.br"));
        assertFalse(output.getAll().contains(TOKEN));
    }
}
