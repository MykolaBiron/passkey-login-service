package com.passkeylogin.privacy;

import com.passkeylogin.observability.AuthMetrics;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;

/** Deletes data once it is no longer needed: old login events and expired sessions. */
@Service
public class RetentionService {

    private static final Logger log = LoggerFactory.getLogger(RetentionService.class);

    public record Result(int loginEventsDeleted, int sessionsDeleted) {
    }

    private final JdbcTemplate jdbc;
    private final PrivacyProperties privacy;
    private final AuthMetrics metrics;
    private final Clock clock;

    RetentionService(JdbcTemplate jdbc, PrivacyProperties privacy, AuthMetrics metrics, Clock clock) {
        this.jdbc = jdbc;
        this.privacy = privacy;
        this.metrics = metrics;
        this.clock = clock;
    }

    @Transactional
    public Result purge() {
        Instant now = clock.instant();
        Instant cutoff = now.minus(privacy.loginEventRetention());
        int events = jdbc.update("DELETE FROM login_event WHERE occurred_at < ?", Timestamp.from(cutoff));
        int sessions = jdbc.update("DELETE FROM spring_session WHERE expiry_time < ?", now.toEpochMilli());
        metrics.retentionDeleted("login_event", events);
        metrics.retentionDeleted("session", sessions);
        log.info("retention purge finished: loginEventsDeleted={} sessionsDeleted={}", events, sessions);
        return new Result(events, sessions);
    }
}
