package com.scanplume.api.auth;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "password_resets")
public class PasswordReset {
    @Id public UUID userId;
    public String codeHash;
    public Instant expiresAt;
    public int attempts;
}
