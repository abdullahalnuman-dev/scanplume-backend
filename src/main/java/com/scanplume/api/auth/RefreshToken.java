package com.scanplume.api.auth;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "refresh_tokens")
public class RefreshToken {
    @Id public UUID id = UUID.randomUUID();
    public UUID userId;
    public UUID familyId;
    public String tokenHash;
    public Instant expiresAt;
    public Instant revokedAt;
}
