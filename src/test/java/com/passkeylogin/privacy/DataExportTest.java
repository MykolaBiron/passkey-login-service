package com.passkeylogin.privacy;

import com.fasterxml.jackson.databind.JsonNode;
import com.passkeylogin.support.ApiClient;
import com.passkeylogin.support.IntegrationTest;
import com.passkeylogin.support.SoftwareAuthenticator;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class DataExportTest extends IntegrationTest {

    @Test
    void exportContainsEverythingStoredAboutTheUser() {
        SoftwareAuthenticator passkey = syncedPasskey();
        ApiClient browser = newBrowser();
        register(browser, passkey);
        register(browser, securityKey());
        browser.send(HttpMethod.PUT, "/api/account/email", Map.of("email", "ada@example.com"));
        browser.post("/api/auth/logout", null);
        browser.get("/api/session");
        login(browser, passkey);

        ApiClient.Response response = browser.get("/api/account/export");
        JsonNode export = response.json();

        assertThat(response.status()).isEqualTo(200);
        assertThat(export.path("account").path("email").asText()).isEqualTo("ada@example.com");
        assertThat(export.path("identifiers").path("webauthnUserHandle").asText()).isNotBlank();
        assertThat(export.path("passkeys")).hasSize(2);
        assertThat(export.path("passkeys").get(0).path("credentialId").asText())
                .isEqualTo(passkey.lastKey().credentialIdB64());
        assertThat(export.path("loginEvents")).hasSize(1);
        assertThat(export.path("loginEvents").get(0).path("region").asText()).isEqualTo("Europe");
        assertThat(export.path("policy").path("loginEventRetentionDays").asLong()).isEqualTo(30);
    }

    @Test
    void exportRequiresSignIn() {
        assertThat(newBrowser().get("/api/account/export").status()).isEqualTo(401);
    }
}
