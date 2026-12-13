package com.scanplume.api.common;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties("scanplume")
public record AppProperties(
        @NotNull @Size(min = 32, message = "JWT_SECRET must be at least 32 characters") String jwtSecret,
        Duration accessTtl,
        Duration refreshTtl,
        List<String> googleClientIds,
        List<String> webOrigins,
        String mailFrom,
        String adminEmail,
        String adminPassword,
        boolean logResetCodes,
        int authRequestsPerMinute) {}
