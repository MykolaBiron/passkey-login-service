package com.passkeylogin.account;

import com.passkeylogin.support.ApiClient;
import com.passkeylogin.support.IntegrationTest;
import com.passkeylogin.support.SoftwareAuthenticator;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class DeletionCompletenessTest extends IntegrationTest {

    @Test
    void deletingAnAccountLeavesNoRowLinkedToTheUserInAnyTable() {
        SoftwareAuthenticator passkey = syncedPasskey();
        ApiClient browser = newBrowser();
        register(browser, passkey);
        register(browser, securityKey());
        browser.send(org.springframework.http.HttpMethod.PUT, "/api/account/email", Map.of("email", "ada@example.com"));
        assertThat(jdbc.queryForObject("SELECT email_enc FROM app_user", byte[].class)).isNotNull();
        ApiClient otherDevice = newBrowser();
        login(otherDevice, passkey);
        UUID userId = jdbc.queryForObject("SELECT id FROM app_user", UUID.class);

        ApiClient.Response response = browser.delete("/api/account");

        assertThat(response.status()).isEqualTo(204);
        assertThat(rowsLinkedTo(userId)).as("rows per table still linked to the deleted user").isEmpty();
        assertThat(signedIn(browser)).isFalse();
        assertThat(signedIn(otherDevice)).isFalse();
    }

    @Test
    void deletionRequiresARecentPasskeyCheck() {
        SoftwareAuthenticator passkey = syncedPasskey();
        ApiClient browser = newBrowser();
        register(browser, passkey);
        clock.advance(Duration.ofMinutes(10));

        ApiClient.Response refused = browser.delete("/api/account");
        assertThat(refused.status()).isEqualTo(403);
        assertThat(refused.json().path("code").asText()).isEqualTo("step_up_required");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM app_user", Long.class)).isEqualTo(1);

        assertThat(login(browser, passkey).status()).isEqualTo(204);
        assertThat(browser.delete("/api/account").status()).isEqualTo(204);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM app_user", Long.class)).isZero();
    }

    @Test
    void otherUsersAreUntouched() {
        ApiClient alice = newBrowser();
        register(alice, syncedPasskey());
        ApiClient bob = newBrowser();
        register(bob, syncedPasskey());

        bob.delete("/api/account");

        assertThat(jdbc.queryForObject("SELECT count(*) FROM app_user", Long.class)).isEqualTo(1);
        assertThat(signedIn(alice)).isTrue();
    }

    /**
     * Discovers user-linked tables from the schema instead of a hard-coded list, so a table added
     * by a future migration is covered without anyone remembering to update this test.
     */
    private Map<String, Long> rowsLinkedTo(UUID userId) {
        List<String> tables = jdbc.queryForList("""
                SELECT table_name FROM information_schema.columns
                WHERE table_schema = 'public' AND column_name = 'user_id'
                """, String.class);
        assertThat(tables).contains("passkey_credential", "login_event");

        var remaining = new java.util.TreeMap<String, Long>();
        for (String table : tables) {
            long count = jdbc.queryForObject("SELECT count(*) FROM " + table + " WHERE user_id = ?", Long.class, userId);
            if (count > 0) {
                remaining.put(table, count);
            }
        }
        long users = jdbc.queryForObject("SELECT count(*) FROM app_user WHERE id = ?", Long.class, userId);
        if (users > 0) {
            remaining.put("app_user", users);
        }
        long sessions = jdbc.queryForObject(
                "SELECT count(*) FROM spring_session WHERE principal_name = ?", Long.class, userId.toString());
        if (sessions > 0) {
            remaining.put("spring_session", sessions);
        }
        return remaining;
    }
}
