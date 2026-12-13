package com.scanplume.api.user;

import com.scanplume.api.auth.AuthService;
import com.scanplume.api.common.ApiException;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/me")
@Transactional
public class MeController {
    record UpdateMe(@NotBlank(message = "Enter a name.") @Size(max = 80, message = "Use 80 characters or fewer.") String displayName) {}

    private static final String PW = "Use 8 to 64 characters for the new password.";
    record ChangePassword(@NotBlank(message = "Enter your current password.") String currentPassword,
                          @NotNull(message = PW) @Size(min = 8, max = 64, message = PW) String newPassword) {}

    private final UserRepository users;
    private final AuthService auth;

    MeController(UserRepository users, AuthService auth) {
        this.users = users;
        this.auth = auth;
    }

    @GetMapping
    UserView get(@AuthenticationPrincipal Jwt jwt) {
        return UserView.of(load(jwt));
    }

    @PatchMapping
    UserView update(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody UpdateMe body) {
        var u = load(jwt);
        u.displayName = body.displayName().trim();
        return UserView.of(u);
    }

    @PostMapping("/password")
    AuthService.Session password(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody ChangePassword b) {
        return auth.changePassword(UUID.fromString(jwt.getSubject()), b.currentPassword(), b.newPassword());
    }

    /** Deletes the account and, by cascade, its tokens. Documents never reach this server. */
    @DeleteMapping
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void delete(@AuthenticationPrincipal Jwt jwt) {
        users.delete(load(jwt));
    }

    private User load(Jwt jwt) {
        return users.findById(UUID.fromString(jwt.getSubject())).filter(u -> u.enabled)
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "ACCOUNT_GONE", "This account is no longer active."));
    }
}
