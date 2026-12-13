package com.scanplume.api.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@Transactional
public class ConfigController {
    /** The lower bounds stop an admin from setting a pace that would annoy people or break ad policy. */
    record ConfigBody(
            boolean adsEnabled,
            @Min(value = 2, message = "Allow at least 2 actions between ads.") @Max(50) int actionsBetweenInterstitials,
            @Min(value = 60, message = "Allow at least 60 seconds between ads.") @Max(86400) int minSecondsBetweenInterstitials,
            @Min(0) @Max(86400) int quietSecondsAfterReward,
            @Min(0) @Max(value = 20, message = "20 a day is the most allowed.") int maxInterstitialsPerDay,
            @Min(0) @Max(50) int graceActions,
            @Min(1) int minSupportedVersion) {
        static ConfigBody of(AppConfig c) {
            return new ConfigBody(c.adsEnabled, c.actionsBetweenInterstitials, c.minSecondsBetweenInterstitials,
                    c.quietSecondsAfterReward, c.maxInterstitialsPerDay, c.graceActions, c.minSupportedVersion);
        }
    }

    private final AppConfigRepository repo;

    ConfigController(AppConfigRepository repo) {
        this.repo = repo;
    }

    @GetMapping("/api/v1/config")
    ConfigBody get() {
        return ConfigBody.of(repo.findById(1).orElseThrow());
    }

    @PutMapping("/api/v1/admin/config")
    ConfigBody put(@Valid @RequestBody ConfigBody b) {
        var c = repo.findById(1).orElseThrow();
        c.adsEnabled = b.adsEnabled();
        c.actionsBetweenInterstitials = b.actionsBetweenInterstitials();
        c.minSecondsBetweenInterstitials = b.minSecondsBetweenInterstitials();
        c.quietSecondsAfterReward = b.quietSecondsAfterReward();
        c.maxInterstitialsPerDay = b.maxInterstitialsPerDay();
        c.graceActions = b.graceActions();
        c.minSupportedVersion = b.minSupportedVersion();
        return ConfigBody.of(c);
    }
}
