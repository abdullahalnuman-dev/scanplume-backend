package com.scanplume.api.auth;

import java.time.Instant;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

public interface PasswordResetRepository extends JpaRepository<PasswordReset, UUID> {
    @Modifying
    @Query("delete from PasswordReset r where r.expiresAt < :now")
    void deleteExpired(Instant now);
}
