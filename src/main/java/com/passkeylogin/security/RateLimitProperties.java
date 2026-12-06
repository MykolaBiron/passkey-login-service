package com.passkeylogin.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("app.rate-limit")
public record RateLimitProperties(long ceremonyPerMinute, long exportPerHour, long apiPerMinute) {
}
