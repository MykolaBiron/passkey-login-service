package com.passkeylogin.support;

import com.passkeylogin.TestcontainersConfiguration;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;

/** Full application against a real Postgres (Testcontainers), driven through MockMvc. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import({TestcontainersConfiguration.class, IntegrationTest.TestClockConfig.class})
public abstract class IntegrationTest {

    protected static final String ORIGIN = "http://localhost:8080";
    protected static final String RP_ID = "localhost";
    protected static final Instant START = Instant.parse("2026-12-01T10:00:00Z");

    @TestConfiguration(proxyBeanMethods = false)
    static class TestClockConfig {
        @Bean
        @Primary
        MutableClock testClock() {
            return new MutableClock(START);
        }
    }

    @Autowired
    protected MockMvc mvc;

    @Autowired
    protected JdbcTemplate jdbc;

    @Autowired
    protected MutableClock clock;

    @BeforeEach
    void resetState() {
        clock.set(START);
        jdbc.execute("TRUNCATE app_user, login_event, spring_session CASCADE");
    }

    protected ApiClient newBrowser() {
        ApiClient client = new ApiClient(mvc);
        client.get("/api/session");
        return client;
    }

    protected SoftwareAuthenticator syncedPasskey() {
        return SoftwareAuthenticator.syncedPasskey(ORIGIN, RP_ID);
    }

    protected SoftwareAuthenticator securityKey() {
        return SoftwareAuthenticator.securityKey(ORIGIN, RP_ID);
    }

    protected ApiClient.Response register(ApiClient browser, SoftwareAuthenticator authenticator) {
        ApiClient.Response options = browser.post("/api/webauthn/register/options",
                java.util.Map.of("accountLabel", "Test account"));
        if (options.status() != 200) {
            return options;
        }
        var credential = authenticator.create(options.json().path("publicKey"));
        return browser.post("/api/webauthn/register/verify", java.util.Map.of("credential", credential));
    }

    protected ApiClient.Response login(ApiClient browser, SoftwareAuthenticator authenticator) {
        ApiClient.Response options = browser.post("/api/webauthn/login/options", null);
        if (options.status() != 200) {
            return options;
        }
        var credential = authenticator.get(options.json().path("publicKey"));
        return browser.post("/api/webauthn/login/verify",
                java.util.Map.of("credential", credential, "timeZone", "Europe/Berlin"));
    }

    protected boolean signedIn(ApiClient browser) {
        return browser.get("/api/session").json().path("signedIn").asBoolean();
    }
}
