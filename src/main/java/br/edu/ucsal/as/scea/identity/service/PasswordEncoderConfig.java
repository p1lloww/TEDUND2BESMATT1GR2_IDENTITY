package br.edu.ucsal.as.scea.identity.service;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Password hashing with BCrypt (RNF009, RN026). Only the hash is stored, never the password.
 *
 * <p>Used by the initial administrator seed now, and by the login (IDA-02) and the password
 * definition through the invitation (IDA-07) later.
 */
@Configuration
public class PasswordEncoderConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
