package com.passkeylogin.security;

import com.passkeylogin.support.ApiClient;
import com.passkeylogin.support.IntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.test.context.TestPropertySource;

import static org.assertj.core.api.Assertions.assertThat;

@TestPropertySource(properties = {
        "app.rate-limit.ceremony-per-minute=5",
        "app.rate-limit.export-per-hour=2",
        "app.rate-limit.api-per-minute=1000"})
class RateLimitTest extends IntegrationTest {

    @Test
    void ceremonyEndpointsAreLimitedPerClient() {
        ApiClient attacker = browserFrom("198.51.100.7");
        for (int i = 0; i < 5; i++) {
            assertThat(attacker.post("/api/webauthn/login/options", null).status()).isEqualTo(200);
        }

        ApiClient.Response limited = attacker.post("/api/webauthn/login/options", null);

        assertThat(limited.status()).isEqualTo(429);
        assertThat(limited.json().path("code").asText()).isEqualTo("rate_limited");
        assertThat(browserFrom("198.51.100.8").post("/api/webauthn/login/options", null).status())
                .as("another client is unaffected").isEqualTo(200);
    }

    @Test
    void dataExportHasItsOwnStricterLimit() {
        ApiClient browser = browserFrom("198.51.100.9");
        register(browser, syncedPasskey());

        assertThat(browser.get("/api/account/export").status()).isEqualTo(200);
        assertThat(browser.get("/api/account/export").status()).isEqualTo(200);
        assertThat(browser.get("/api/account/export").status()).isEqualTo(429);
        assertThat(browser.get("/api/account").status()).isEqualTo(200);
    }

    private ApiClient browserFrom(String address) {
        ApiClient client = new ApiClient(mvc).fromAddress(address);
        client.get("/api/session");
        return client;
    }
}
