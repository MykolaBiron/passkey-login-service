package com.passkeylogin.observability;

import com.passkeylogin.support.ApiClient;
import com.passkeylogin.support.IntegrationTest;
import com.passkeylogin.support.SoftwareAuthenticator;
import io.micrometer.core.instrument.MeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import static org.assertj.core.api.Assertions.assertThat;

class AuthMetricsTest extends IntegrationTest {

    @Autowired
    MeterRegistry registry;

    @Test
    void countsLoginOutcomesWithoutUserLabels() {
        double successBefore = count("passkey.logins", "success");
        double phishBefore = count("passkey.logins", "verification_failed");
        SoftwareAuthenticator passkey = syncedPasskey();
        ApiClient browser = newBrowser();
        register(browser, passkey);
        login(browser, passkey);
        login(newBrowser(), passkey.withOrigin("https://evil.example"));

        assertThat(count("passkey.logins", "success") - successBefore).isEqualTo(1);
        assertThat(count("passkey.logins", "verification_failed") - phishBefore).isEqualTo(1);
        assertThat(registry.find("passkey.logins").meters())
                .allSatisfy(m -> assertThat(m.getId().getTags())
                        .extracting(io.micrometer.core.instrument.Tag::getKey)
                        .containsOnly("application", "outcome"));
    }

    @Test
    void loginLatencyHasAnExactSloBucket() {
        ApiClient browser = newBrowser();
        SoftwareAuthenticator passkey = syncedPasskey();
        register(browser, passkey);
        login(browser, passkey);

        var timer = registry.find("http.server.requests").tag("uri", "/api/webauthn/login/verify").timer();
        assertThat(timer).isNotNull();
        assertThat(timer.takeSnapshot().histogramCounts())
                .anySatisfy(bucket -> assertThat(bucket.bucket(java.util.concurrent.TimeUnit.MILLISECONDS))
                        .isEqualTo(300.0));
    }

    private double count(String name, String outcome) {
        var counter = registry.find(name).tag("outcome", outcome).counter();
        return counter == null ? 0 : counter.count();
    }
}
