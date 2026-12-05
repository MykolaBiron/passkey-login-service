package com.passkeylogin.account;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.util.UUID;

/**
 * Ends every session of a user on every device. Spring Session JDBC indexes sessions by principal
 * name; attributes are removed by ON DELETE CASCADE. Plain SQL keeps this usable from the
 * non-web job mode too.
 */
@Component
public class SessionRevoker {

    private final JdbcTemplate jdbc;

    SessionRevoker(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public int revokeAll(UUID userId) {
        return jdbc.update("DELETE FROM spring_session WHERE principal_name = ?", userId.toString());
    }
}
