package com.scanplume.api.admin;

import com.scanplume.api.auth.RefreshTokenRepository;
import com.scanplume.api.common.ApiException;
import com.scanplume.api.user.UserRepository;
import com.scanplume.api.user.UserView;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/admin")
@Transactional
public class AdminController {
    record Stats(long users, long newThisWeek, long activeThisMonth, long googleLinked) {}
    record UserPage(List<UserView> items, int page, int pages, long total) {}
    record UpdateUser(@NotNull Boolean enabled) {}

    private final UserRepository users;
    private final RefreshTokenRepository tokens;

    AdminController(UserRepository users, RefreshTokenRepository tokens) {
        this.users = users;
        this.tokens = tokens;
    }

    @GetMapping("/stats")
    Stats stats() {
        var now = Instant.now();
        return new Stats(users.count(), users.countByCreatedAtAfter(now.minus(Duration.ofDays(7))),
                users.countByLastSeenAtAfter(now.minus(Duration.ofDays(30))), users.countByGoogleSubNotNull());
    }

    @GetMapping("/users")
    UserPage list(@RequestParam(defaultValue = "") String q, @RequestParam(defaultValue = "0") int page) {
        var p = users.search(q.trim().toLowerCase(Locale.ROOT), PageRequest.of(Math.max(page, 0), 25, Sort.by("createdAt").descending()));
        return new UserPage(p.map(UserView::of).getContent(), p.getNumber(), p.getTotalPages(), p.getTotalElements());
    }

    @PatchMapping("/users/{id}")
    UserView update(@PathVariable UUID id, @Valid @RequestBody UpdateUser b, @AuthenticationPrincipal Jwt me) {
        if (id.toString().equals(me.getSubject())) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "SELF_CHANGE", "You cannot turn off your own account.");
        }
        var u = users.findById(id).orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "NOT_FOUND", "No such user."));
        u.enabled = b.enabled();
        if (!u.enabled) tokens.revokeUser(id, Instant.now());
        return UserView.of(u);
    }
}
