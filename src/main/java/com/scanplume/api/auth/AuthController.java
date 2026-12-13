package com.scanplume.api.auth;

import com.scanplume.api.auth.AuthService.Session;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {
    private static final String PW = "Use 8 to 64 characters for the password."; // bcrypt reads at most 72 bytes

    record Register(
            @NotNull(message = "Choose a username.")
            @Pattern(regexp = "[A-Za-z0-9_.]{3,30}", message = "Use 3 to 30 letters, numbers, dots or underscores.") String username,
            @NotBlank(message = "Enter your email.") @Email(message = "Check the email address.") @Size(max = 254) String email,
            @NotNull(message = PW) @Size(min = 8, max = 64, message = PW) String password) {}
    record Login(@NotBlank(message = "Enter your username or email.") String identifier,
                 @NotBlank(message = "Enter your password.") String password) {}
    record Google(@NotBlank String idToken) {}
    record Refresh(@NotBlank String refreshToken) {}
    record Forgot(@NotBlank(message = "Enter your email.") String email) {}
    record Reset(@NotBlank String email, @NotBlank(message = "Enter the code from the email.") String code,
                 @NotNull(message = PW) @Size(min = 8, max = 64, message = PW) String newPassword) {}

    private final AuthService auth;

    AuthController(AuthService auth) {
        this.auth = auth;
    }

    @PostMapping("/register") @ResponseStatus(HttpStatus.CREATED)
    Session register(@Valid @RequestBody Register b) { return auth.register(b.username(), b.email(), b.password()); }

    @PostMapping("/login")
    Session login(@Valid @RequestBody Login b) { return auth.login(b.identifier(), b.password()); }

    @PostMapping("/google")
    Session google(@Valid @RequestBody Google b) { return auth.google(b.idToken()); }

    @PostMapping("/refresh")
    Session refresh(@Valid @RequestBody Refresh b) { return auth.refresh(b.refreshToken()); }

    @PostMapping("/logout") @ResponseStatus(HttpStatus.NO_CONTENT)
    void logout(@Valid @RequestBody Refresh b) { auth.logout(b.refreshToken()); }

    /** Same answer whether or not the email has an account. */
    @PostMapping("/password/forgot") @ResponseStatus(HttpStatus.NO_CONTENT)
    void forgot(@Valid @RequestBody Forgot b) { auth.forgot(b.email()); }

    @PostMapping("/password/reset") @ResponseStatus(HttpStatus.NO_CONTENT)
    void reset(@Valid @RequestBody Reset b) { auth.reset(b.email(), b.code(), b.newPassword()); }
}
