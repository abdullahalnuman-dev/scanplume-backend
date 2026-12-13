package com.scanplume.api.auth;

import com.scanplume.api.common.ApiException;
import com.scanplume.api.common.AppProperties;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.stereotype.Component;

/** Verifies Google ID tokens: signature, expiry, issuer, and that they were issued for one of our client IDs. */
@Component
public class GoogleIdentity {
    public record Profile(String sub, String email, boolean emailVerified, String name) {}

    private static final List<String> ISSUERS = List.of("https://accounts.google.com", "accounts.google.com");
    private final NimbusJwtDecoder decoder;
    private final boolean configured;

    GoogleIdentity(AppProperties props) {
        var ids = props.googleClientIds() == null ? List.<String>of()
                : props.googleClientIds().stream().filter(s -> !s.isBlank()).toList();
        configured = !ids.isEmpty();
        decoder = NimbusJwtDecoder.withJwkSetUri("https://www.googleapis.com/oauth2/v3/certs").build();
        OAuth2TokenValidator<Jwt> ours = jwt ->
                ISSUERS.contains(jwt.getClaimAsString("iss")) && jwt.getAudience().stream().anyMatch(ids::contains)
                        ? OAuth2TokenValidatorResult.success()
                        : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token"));
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(new JwtTimestampValidator(), ours));
    }

    public boolean ready() {
        return configured;
    }

    public Profile verify(String idToken) {
        if (!configured) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "GOOGLE_NOT_CONFIGURED", "Google sign-in is not set up on this server.");
        }
        try {
            var t = decoder.decode(idToken);
            return new Profile(t.getSubject(), t.getClaimAsString("email"),
                    Boolean.TRUE.equals(t.getClaimAsBoolean("email_verified")), t.getClaimAsString("name"));
        } catch (JwtException e) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "GOOGLE_TOKEN_INVALID", "Google sign-in did not work. Try again.");
        }
    }
}
