package com.passkeylogin.privacy;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

@ConfigurationProperties("app.privacy")
public record PrivacyProperties(Duration loginEventRetention) {

    public PrivacyProperties {
        if (loginEventRetention == null) {
            loginEventRetention = Duration.ofDays(30);
        }
    }
}
