-- Data-minimised schema: no usernames, passwords, names or IP addresses are stored.

CREATE TABLE app_user (
    id          UUID PRIMARY KEY,
    -- Random WebAuthn user.id; carries no meaning outside this service.
    user_handle BYTEA       NOT NULL UNIQUE,
    -- Optional contact email, AES-GCM encrypted by the application.
    email_enc   BYTEA,
    created_at  TIMESTAMPTZ NOT NULL
);

CREATE TABLE passkey_credential (
    id              UUID PRIMARY KEY,
    credential_id   BYTEA       NOT NULL UNIQUE,
    user_id         UUID        NOT NULL REFERENCES app_user (id) ON DELETE CASCADE,
    public_key_cose BYTEA       NOT NULL,
    sign_count      BIGINT      NOT NULL,
    aaguid          BYTEA,
    transports      VARCHAR(128),
    backup_eligible BOOLEAN     NOT NULL,
    backup_state    BOOLEAN     NOT NULL,
    nickname        VARCHAR(64) NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL,
    -- Day granularity on purpose: enough for "last used" UX, too coarse for tracking.
    last_used_on    DATE
);

CREATE INDEX passkey_credential_user_idx ON passkey_credential (user_id);

CREATE TABLE login_event (
    id          BIGSERIAL PRIMARY KEY,
    user_id     UUID REFERENCES app_user (id) ON DELETE CASCADE,
    occurred_at TIMESTAMPTZ NOT NULL,
    outcome     VARCHAR(32) NOT NULL,
    -- Coarse region (IANA time zone area such as "Europe"), never an IP address.
    region      VARCHAR(16) NOT NULL
);

CREATE INDEX login_event_occurred_idx ON login_event (occurred_at);
CREATE INDEX login_event_user_idx ON login_event (user_id);

-- Spring Session JDBC (schema-postgresql.sql from spring-session-jdbc).
CREATE TABLE spring_session (
    primary_id            CHAR(36) NOT NULL,
    session_id            CHAR(36) NOT NULL,
    creation_time         BIGINT   NOT NULL,
    last_access_time      BIGINT   NOT NULL,
    max_inactive_interval INT      NOT NULL,
    expiry_time           BIGINT   NOT NULL,
    principal_name        VARCHAR(100),
    CONSTRAINT spring_session_pk PRIMARY KEY (primary_id)
);

CREATE UNIQUE INDEX spring_session_ix1 ON spring_session (session_id);
CREATE INDEX spring_session_ix2 ON spring_session (expiry_time);
CREATE INDEX spring_session_ix3 ON spring_session (principal_name);

CREATE TABLE spring_session_attributes (
    session_primary_id CHAR(36)     NOT NULL,
    attribute_name     VARCHAR(200) NOT NULL,
    attribute_bytes    BYTEA        NOT NULL,
    CONSTRAINT spring_session_attributes_pk PRIMARY KEY (session_primary_id, attribute_name),
    CONSTRAINT spring_session_attributes_fk FOREIGN KEY (session_primary_id)
        REFERENCES spring_session (primary_id) ON DELETE CASCADE
);
