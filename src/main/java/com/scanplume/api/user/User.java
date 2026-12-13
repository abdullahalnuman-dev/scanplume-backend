package com.scanplume.api.user;

import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "users")
public class User {
    public enum Role { USER, ADMIN }
    public enum Plan { FREE, PREMIUM }

    @Id public UUID id = UUID.randomUUID();
    public String username;
    public String email;
    public boolean emailVerified;
    public String passwordHash;
    public String googleSub;
    public String displayName;
    @Enumerated(EnumType.STRING) public Role role = Role.USER;
    @Enumerated(EnumType.STRING) public Plan plan = Plan.FREE;
    public Instant premiumUntil;
    public boolean enabled = true;
    public Instant createdAt = Instant.now();
    public Instant lastSeenAt = Instant.now();

    /** An expired subscription counts as free even if nothing has reset the column yet. */
    public Plan activePlan() {
        return plan == Plan.PREMIUM && (premiumUntil == null || premiumUntil.isAfter(Instant.now())) ? Plan.PREMIUM : Plan.FREE;
    }
}
