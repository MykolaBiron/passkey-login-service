package com.passkeylogin.webauthn;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;
import java.util.Set;

@Validated
@ConfigurationProperties("app.webauthn")
public record WebAuthnProperties(
        @NotBlank String rpId,
        @NotBlank String rpName,
        @NotEmpty Set<String> origins,
        Duration ceremonyTimeout) {

    public WebAuthnProperties {
        if (ceremonyTimeout == null) {
            ceremonyTimeout = Duration.ofMinutes(2);
        }
    }
}
