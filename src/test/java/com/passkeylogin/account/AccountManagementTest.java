package com.passkeylogin.account;

import com.passkeylogin.support.ApiClient;
import com.passkeylogin.support.IntegrationTest;
import com.passkeylogin.support.SoftwareAuthenticator;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class AccountManagementTest extends IntegrationTest {

    @Test
    void accountRequiresSignIn() {
        assertThat(newBrowser().get("/api/account").status()).isEqualTo(401);
    }

    @Test
    void listsAndRenamesPasskeys() {
        ApiClient browser = newBrowser();
        register(browser, syncedPasskey());

        var passkeys = browser.get("/api/account").json().path("passkeys");
        assertThat(passkeys).hasSize(1);
        assertThat(passkeys.get(0).path("synced").asBoolean()).isTrue();

        String id = passkeys.get(0).path("id").asText();
        assertThat(browser.patch("/api/account/passkeys/" + id, Map.of("nickname", "My phone")).status())
                .isEqualTo(204);
        assertThat(browser.get("/api/account").json().path("passkeys").get(0).path("nickname").asText())
                .isEqualTo("My phone");
    }

    @Test
    void lastPasskeyCannotBeRemoved() {
        ApiClient browser = newBrowser();
        register(browser, syncedPasskey());
        String id = browser.get("/api/account").json().path("passkeys").get(0).path("id").asText();

        ApiClient.Response response = browser.delete("/api/account/passkeys/" + id);

        assertThat(response.status()).isEqualTo(409);
        assertThat(response.json().path("code").asText()).isEqualTo("last_passkey");
    }

    @Test
    void cannotTouchAnotherUsersPasskey() {
        ApiClient alice = newBrowser();
        register(alice, syncedPasskey());
        ApiClient bob = newBrowser();
        register(bob, syncedPasskey());
        register(bob, syncedPasskey());
        String bobsPasskey = bob.get("/api/account").json().path("passkeys").get(0).path("id").asText();

        assertThat(alice.delete("/api/account/passkeys/" + bobsPasskey).status()).isEqualTo(404);
        assertThat(alice.patch("/api/account/passkeys/" + bobsPasskey, Map.of("nickname", "x")).status())
                .isEqualTo(404);
    }

    @Test
    void emailCanBeSetAndRemoved() {
        ApiClient browser = newBrowser();
        register(browser, syncedPasskey());

        browser.send(org.springframework.http.HttpMethod.PUT, "/api/account/email", Map.of("email", "ada@example.com"));
        assertThat(browser.get("/api/account").json().path("email").asText()).isEqualTo("ada@example.com");

        Map<String, Object> remove = new HashMap<>();
        remove.put("email", null);
        browser.send(org.springframework.http.HttpMethod.PUT, "/api/account/email", remove);
        assertThat(browser.get("/api/account").json().path("email").isNull()).isTrue();
        assertThat(jdbc.queryForObject("SELECT email_enc FROM app_user", byte[].class)).isNull();
    }

    @Test
    void signOutEverywhereEndsSessionsOnAllDevices() {
        SoftwareAuthenticator passkey = syncedPasskey();
        ApiClient laptop = newBrowser();
        register(laptop, passkey);
        ApiClient phone = newBrowser();
        login(phone, passkey);
        assertThat(signedIn(phone)).isTrue();

        assertThat(laptop.post("/api/account/signout-all", null).status()).isEqualTo(204);

        assertThat(signedIn(laptop)).isFalse();
        assertThat(signedIn(phone)).isFalse();
        assertThat(jdbc.queryForObject(
                "SELECT count(*) FROM spring_session WHERE principal_name IS NOT NULL", Long.class)).isZero();
    }
}
