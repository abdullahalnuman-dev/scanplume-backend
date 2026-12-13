package com.scanplume.api.auth;

import com.scanplume.api.common.AppProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Component;

@Component
public class ResetMailer {
    private static final Logger log = LoggerFactory.getLogger(ResetMailer.class);
    private final JavaMailSender sender;
    private final AppProperties props;
    private final String host;

    ResetMailer(JavaMailSender sender, AppProperties props, @Value("${spring.mail.host:}") String host) {
        this.sender = sender;
        this.props = props;
        this.host = host;
    }

    public boolean ready() {
        return !host.isBlank();
    }

    /** Runs off the request thread so response time does not reveal whether the email has an account. */
    public void send(String email, String code) {
        if (props.logResetCodes()) log.info("DEV reset code for {}: {}", email, code);
        if (host.isBlank()) return;
        Thread.startVirtualThread(() -> {
            try {
                var m = new SimpleMailMessage();
                m.setFrom(props.mailFrom());
                m.setTo(email);
                m.setSubject("Your Scanplume reset code");
                m.setText("Your code is " + code + ". It works for 15 minutes.\n\nIf you did not ask for it, you can ignore this email.");
                sender.send(m);
            } catch (Exception e) {
                log.error("Could not send a reset email: {}", e.getMessage());
            }
        });
    }
}
