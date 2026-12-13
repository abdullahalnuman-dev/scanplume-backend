package com.scanplume.api.user;

import java.time.Instant;
import java.util.UUID;

public record UserView(UUID id, String username, String email, String displayName, User.Role role, User.Plan plan,
                       Instant premiumUntil, boolean hasPassword, boolean googleLinked, boolean enabled,
                       Instant createdAt, Instant lastSeenAt) {
    public static UserView of(User u) {
        return new UserView(u.id, u.username, u.email, u.displayName, u.role, u.activePlan(), u.premiumUntil,
                u.passwordHash != null, u.googleSub != null, u.enabled, u.createdAt, u.lastSeenAt);
    }
}
