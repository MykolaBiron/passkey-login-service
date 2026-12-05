package com.passkeylogin.webauthn;

import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Component;

import java.io.Serializable;
import java.time.Clock;
import java.util.Optional;
import java.util.UUID;

/**
 * Keeps the server-side half of a WebAuthn ceremony (the challenge) in the session.
 * Each ceremony can be completed at most once and only before it expires.
 */
@Component
class CeremonyStore {

    static final String REGISTRATION = "webauthn.registration";
    static final String AUTHENTICATION = "webauthn.authentication";

    /** What the ceremony is for; registration needs to know which account the passkey belongs to. */
    record Context(UUID userId, boolean newAccount, byte[] emailEncrypted) implements Serializable {
        static final Context NONE = new Context(null, false, null);
    }

    record Pending(String requestJson, long expiresAtMillis, Context context) implements Serializable {
    }

    private final Clock clock;
    private final WebAuthnProperties props;

    CeremonyStore(Clock clock, WebAuthnProperties props) {
        this.clock = clock;
        this.props = props;
    }

    void put(HttpSession session, String key, String requestJson, Context context) {
        long expiresAt = clock.millis() + props.ceremonyTimeout().toMillis();
        session.setAttribute(key, new Pending(requestJson, expiresAt, context));
    }

    Pending take(HttpSession session, String key) {
        Object value = session == null ? null : session.getAttribute(key);
        if (session != null) {
            session.removeAttribute(key);
        }
        return Optional.ofNullable(value)
                .filter(Pending.class::isInstance)
                .map(Pending.class::cast)
                .filter(p -> clock.millis() <= p.expiresAtMillis())
                .orElseThrow(() -> new CeremonyException("ceremony_expired"));
    }
}
