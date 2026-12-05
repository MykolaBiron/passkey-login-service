package com.passkeylogin.observability;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.IThrowableProxy;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.JsonNode;
import com.passkeylogin.support.ApiClient;
import com.passkeylogin.support.IntegrationTest;
import com.passkeylogin.support.SoftwareAuthenticator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpMethod;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Runs a whole user lifecycle (including failures) with DEBUG logging for our code and checks
 * that no captured log event contains personal data. Events are checked before the JSON scrubber
 * runs, so this proves the code itself does not log PII; the scrubber is only a safety net.
 */
class NoPiiInLogsTest extends IntegrationTest {

    private static final Pattern EMAIL_SHAPE = Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");

    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
    private final Logger root = (Logger) LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME);
    private final Logger ours = (Logger) LoggerFactory.getLogger("com.passkeylogin");
    private Level previousLevel;

    @BeforeEach
    void captureLogs() {
        previousLevel = ours.getLevel();
        ours.setLevel(Level.DEBUG);
        appender.start();
        root.addAppender(appender);
    }

    @AfterEach
    void stopCapturing() {
        root.detachAppender(appender);
        ours.setLevel(previousLevel);
    }

    @Test
    void fullLifecycleLogsNoPersonalData() {
        String email = "grace.hopper@example.org";
        Set<String> secrets = new LinkedHashSet<>(List.of(email, "127.0.0.1"));
        SoftwareAuthenticator phone = syncedPasskey();
        SoftwareAuthenticator key = securityKey();

        ApiClient browser = newBrowser();
        JsonNode options = browser.post("/api/webauthn/register/options",
                Map.of("accountLabel", "Grace's account", "email", email)).json().path("publicKey");
        secrets.add(options.path("user").path("id").asText());
        secrets.add("Grace's account");
        browser.post("/api/webauthn/register/verify", Map.of("credential", phone.create(options)));
        register(browser, key);
        UUID userId = jdbc.queryForObject("SELECT id FROM app_user", UUID.class);
        secrets.add(userId.toString());
        phone.keys().forEach(k -> secrets.add(k.credentialIdB64()));
        key.keys().forEach(k -> secrets.add(k.credentialIdB64()));

        browser.post("/api/auth/logout", null);
        browser.get("/api/session");
        login(browser, phone);
        String sessionCookie = browser.cookies().get("__Host-SID");
        secrets.add(sessionCookie);
        secrets.add(new String(Base64.getDecoder().decode(sessionCookie), StandardCharsets.UTF_8));

        String passkeyId = browser.get("/api/account").json().path("passkeys").get(1).path("id").asText();
        secrets.add(passkeyId);
        browser.patch("/api/account/passkeys/" + passkeyId, Map.of("nickname", "Grace's YubiKey"));
        secrets.add("Grace's YubiKey");
        browser.send(HttpMethod.PUT, "/api/account/email", Map.of("email", "g.hopper@example.net"));
        secrets.add("g.hopper@example.net");
        browser.get("/api/account/export");

        ApiClient attacker = newBrowser();
        login(attacker, phone.withOrigin("https://evil.example"));
        key.lastKey().setCounter(0);
        login(attacker, key);

        browser.delete("/api/account");

        List<String> logged = loggedText();
        assertThat(logged).as("captured log events").isNotEmpty();
        for (String line : logged) {
            for (String secret : secrets) {
                assertThat(line).as("log line leaks personal data").doesNotContain(secret);
            }
            assertThat(EMAIL_SHAPE.matcher(line).find()).as("email-shaped text in: %s", line).isFalse();
        }
    }

    private List<String> loggedText() {
        List<String> out = new ArrayList<>();
        for (ILoggingEvent event : appender.list) {
            StringBuilder text = new StringBuilder(event.getFormattedMessage());
            event.getMDCPropertyMap().forEach((k, v) -> text.append(' ').append(k).append('=').append(v));
            for (IThrowableProxy t = event.getThrowableProxy(); t != null; t = t.getCause()) {
                text.append(' ').append(t.getMessage());
            }
            out.add(text.toString());
        }
        return out;
    }
}
