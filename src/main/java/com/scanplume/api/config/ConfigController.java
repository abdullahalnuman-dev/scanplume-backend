package com.scanplume.api.config;

import com.scanplume.api.admin.AdminLog;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import java.util.StringJoiner;
import java.util.UUID;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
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
    private final AdminLog log;

    ConfigController(AppConfigRepository repo, AdminLog log) {
        this.repo = repo;
        this.log = log;
    }

    @GetMapping("/api/v1/config")
    ConfigBody get() {
        return ConfigBody.of(repo.findById(1).orElseThrow());
    }

    @PutMapping("/api/v1/admin/config")
    ConfigBody put(@Valid @RequestBody ConfigBody b, @AuthenticationPrincipal Jwt me) {
        var c = repo.findById(1).orElseThrow();
        String changes = changes(ConfigBody.of(c), b);
        c.adsEnabled = b.adsEnabled();
        c.actionsBetweenInterstitials = b.actionsBetweenInterstitials();
        c.minSecondsBetweenInterstitials = b.minSecondsBetweenInterstitials();
        c.quietSecondsAfterReward = b.quietSecondsAfterReward();
        c.maxInterstitialsPerDay = b.maxInterstitialsPerDay();
        c.graceActions = b.graceActions();
        c.minSupportedVersion = b.minSupportedVersion();
        if (!changes.isEmpty()) log.add(UUID.fromString(me.getSubject()), AdminLog.Action.SETTINGS, null, changes);
        return ConfigBody.of(c);
    }

    /** For example "graceActions 2 to 3, adsEnabled true to false". */
    private static String changes(ConfigBody before, ConfigBody after) {
        var out = new StringJoiner(", ");
        try {
            for (var f : ConfigBody.class.getRecordComponents()) {
                Object a = f.getAccessor().invoke(before), b = f.getAccessor().invoke(after);
                if (!a.equals(b)) out.add(f.getName() + " " + a + " to " + b);
            }
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
        return out.toString();
    }
}
