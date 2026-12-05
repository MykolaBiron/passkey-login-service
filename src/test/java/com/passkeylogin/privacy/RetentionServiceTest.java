package com.passkeylogin.privacy;

import com.passkeylogin.support.ApiClient;
import com.passkeylogin.support.IntegrationTest;
import com.passkeylogin.support.SoftwareAuthenticator;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

class RetentionServiceTest extends IntegrationTest {

    @Autowired
    RetentionService retention;

    @Test
    void deletesLoginEventsOlderThanThirtyDaysAndKeepsNewerOnes() {
        SoftwareAuthenticator passkey = syncedPasskey();
        ApiClient browser = newBrowser();
        register(browser, passkey);
        login(browser, passkey);
        clock.advance(Duration.ofDays(20));
        login(browser, passkey);
        clock.advance(Duration.ofDays(11));

        RetentionService.Result result = retention.purge();

        assertThat(result.loginEventsDeleted()).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM login_event", Long.class)).isEqualTo(1);
    }

    @Test
    void deletesExpiredSessions() {
        ApiClient browser = newBrowser();
        register(browser, syncedPasskey());
        jdbc.update("UPDATE spring_session SET expiry_time = ?", clock.millis() - 1);

        assertThat(retention.purge().sessionsDeleted()).isEqualTo(1);
        assertThat(signedIn(browser)).isFalse();
    }
}
