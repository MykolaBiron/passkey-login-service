package com.passkeylogin.webauthn;

import com.fasterxml.jackson.databind.JsonNode;
import com.passkeylogin.support.ApiClient;
import com.passkeylogin.support.IntegrationTest;
import com.passkeylogin.support.SoftwareAuthenticator;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class PasskeyCeremonyTest extends IntegrationTest {

    @Test
    void registeringCreatesAccountAndSignsIn() {
        ApiClient browser = newBrowser();
        SoftwareAuthenticator passkey = syncedPasskey();

        ApiClient.Response response = register(browser, passkey);

        assertThat(response.status()).isEqualTo(200);
        assertThat(response.json().path("newAccount").asBoolean()).isTrue();
        assertThat(signedIn(browser)).isTrue();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM app_user", Long.class)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM passkey_credential", Long.class)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT email_enc FROM app_user", byte[].class)).isNull();
    }

    @Test
    void optionalEmailIsStoredEncrypted() {
        ApiClient browser = newBrowser();
        ApiClient.Response options = browser.post("/api/webauthn/register/options",
                Map.of("accountLabel", "Test account", "email", "ada@example.com"));
        browser.post("/api/webauthn/register/verify",
                Map.of("credential", syncedPasskey().create(options.json().path("publicKey"))));

        byte[] stored = jdbc.queryForObject("SELECT email_enc FROM app_user", byte[].class);
        assertThat(stored).isNotNull();
        assertThat(new String(stored, java.nio.charset.StandardCharsets.ISO_8859_1)).doesNotContain("ada@example.com");
    }

    @Test
    void usernamelessLoginAfterLogout() {
        ApiClient browser = newBrowser();
        SoftwareAuthenticator passkey = syncedPasskey();
        register(browser, passkey);

        assertThat(browser.post("/api/auth/logout", null).status()).isEqualTo(204);
        assertThat(signedIn(browser)).isFalse();

        assertThat(login(browser, passkey).status()).isEqualTo(204);
        assertThat(signedIn(browser)).isTrue();
        assertThat(jdbc.queryForObject(
                "SELECT region FROM login_event WHERE outcome = 'SUCCESS'", String.class)).isEqualTo("Europe");
        assertThat(jdbc.queryForObject("SELECT last_used_on FROM passkey_credential", String.class))
                .isEqualTo("2026-12-01");
    }

    @Test
    void sessionIdRotatesOnLogin() {
        ApiClient browser = newBrowser();
        SoftwareAuthenticator passkey = syncedPasskey();
        register(browser, passkey);
        browser.post("/api/auth/logout", null);
        browser.get("/api/session");
        browser.post("/api/webauthn/login/options", null);
        String before = browser.cookies().get("__Host-SID");

        login(browser, passkey);

        assertThat(browser.cookies().get("__Host-SID")).isNotNull().isNotEqualTo(before);
    }

    @Test
    void replayedAssertionIsRejected() {
        ApiClient browser = newBrowser();
        SoftwareAuthenticator passkey = syncedPasskey();
        register(browser, passkey);

        JsonNode options = browser.post("/api/webauthn/login/options", null).json().path("publicKey");
        var assertion = passkey.get(options);
        Map<String, Object> body = Map.of("credential", assertion, "timeZone", "Europe/Berlin");

        assertThat(browser.post("/api/webauthn/login/verify", body).status()).isEqualTo(204);
        ApiClient.Response replay = browser.post("/api/webauthn/login/verify", body);

        assertThat(replay.status()).isEqualTo(400);
        assertThat(replay.json().path("code").asText()).isEqualTo("ceremony_expired");
    }

    @Test
    void expiredChallengeIsRejected() {
        ApiClient browser = newBrowser();
        SoftwareAuthenticator passkey = syncedPasskey();
        register(browser, passkey);

        JsonNode options = browser.post("/api/webauthn/login/options", null).json().path("publicKey");
        clock.advance(Duration.ofMinutes(3));
        ApiClient.Response response = browser.post("/api/webauthn/login/verify",
                Map.of("credential", passkey.get(options)));

        assertThat(response.status()).isEqualTo(400);
        assertThat(response.json().path("code").asText()).isEqualTo("ceremony_expired");
    }

    @Test
    void phishingOriginIsRejected() {
        ApiClient browser = newBrowser();
        SoftwareAuthenticator phished = syncedPasskey().withOrigin("https://passkey-login.evil.example");

        ApiClient.Response response = register(browser, phished);

        assertThat(response.status()).isEqualTo(400);
        assertThat(response.json().path("code").asText()).isEqualTo("verification_failed");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM app_user", Long.class)).isZero();
    }

    @Test
    void assertionForAnotherRpIdIsRejected() {
        ApiClient browser = newBrowser();
        SoftwareAuthenticator passkey = syncedPasskey();
        register(browser, passkey);
        browser.post("/api/auth/logout", null);
        browser.get("/api/session");

        ApiClient.Response response = login(browser, passkey.withRpId("evil.example"));

        assertThat(response.status()).isEqualTo(400);
        assertThat(signedIn(browser)).isFalse();
        assertThat(jdbc.queryForObject(
                "SELECT count(*) FROM login_event WHERE outcome = 'FAILURE'", Long.class)).isEqualTo(1);
    }

    @Test
    void clonedSecurityKeyIsDetectedBySignatureCounter() {
        ApiClient browser = newBrowser();
        SoftwareAuthenticator key = securityKey();
        register(browser, key);
        browser.post("/api/auth/logout", null);
        browser.get("/api/session");
        assertThat(login(browser, key).status()).isEqualTo(204);
        browser.post("/api/auth/logout", null);
        browser.get("/api/session");

        key.lastKey().setCounter(0);
        ApiClient.Response response = login(browser, key);

        assertThat(response.status()).isEqualTo(400);
        assertThat(response.json().path("code").asText()).isEqualTo("signature_counter_invalid");
        assertThat(jdbc.queryForObject(
                "SELECT count(*) FROM login_event WHERE outcome = 'SIGN_COUNT_INVALID'", Long.class)).isEqualTo(1);
    }

    @Test
    void syncedPasskeysWithZeroCounterKeepWorking() {
        ApiClient browser = newBrowser();
        SoftwareAuthenticator passkey = syncedPasskey();
        register(browser, passkey);

        for (int i = 0; i < 3; i++) {
            browser.post("/api/auth/logout", null);
            browser.get("/api/session");
            assertThat(login(browser, passkey).status()).isEqualTo(204);
        }
    }

    @Test
    void secondPasskeyCanBeAddedWhileSignedIn() {
        ApiClient browser = newBrowser();
        SoftwareAuthenticator phone = syncedPasskey();
        SoftwareAuthenticator laptop = securityKey();
        register(browser, phone);

        ApiClient.Response options = browser.post("/api/webauthn/register/options",
                Map.of("accountLabel", "Test account"));
        JsonNode excluded = options.json().path("publicKey").path("excludeCredentials");
        assertThat(excluded).hasSize(1);
        assertThat(excluded.get(0).path("id").asText()).isEqualTo(phone.lastKey().credentialIdB64());

        ApiClient.Response added = browser.post("/api/webauthn/register/verify",
                Map.of("credential", laptop.create(options.json().path("publicKey")), "nickname", "Laptop key"));
        assertThat(added.json().path("newAccount").asBoolean()).isFalse();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM app_user", Long.class)).isEqualTo(1);

        browser.post("/api/auth/logout", null);
        browser.get("/api/session");
        assertThat(login(browser, laptop).status()).isEqualTo(204);
    }

    @Test
    void stateChangingRequestsRequireCsrfToken() {
        ApiClient browser = newBrowser().withoutCsrfHeader();

        assertThat(browser.post("/api/webauthn/login/options", null).status()).isEqualTo(403);
    }
}
