package com.scanplume.api.config;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

@Entity
@Table(name = "app_config")
public class AppConfig {
    @Id public int id = 1;
    public boolean adsEnabled;
    public int actionsBetweenInterstitials;
    public int minSecondsBetweenInterstitials;
    public int quietSecondsAfterReward;
    public int maxInterstitialsPerDay;
    public int graceActions;
    public int minSupportedVersion;
}
