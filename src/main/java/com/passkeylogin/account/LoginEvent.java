package com.passkeylogin.account;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "login_event")
public class LoginEvent {

    public enum Outcome { SUCCESS, FAILURE, SIGN_COUNT_INVALID }

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "user_id")
    private UUID userId;

    @Column(name = "occurred_at", nullable = false)
    private Instant occurredAt;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private Outcome outcome;

    @Column(nullable = false, length = 16)
    private String region;

    protected LoginEvent() {
    }

    public LoginEvent(UUID userId, Instant occurredAt, Outcome outcome, String region) {
        this.userId = userId;
        this.occurredAt = occurredAt;
        this.outcome = outcome;
        this.region = region;
    }

    public UUID getUserId() {
        return userId;
    }

    public Instant getOccurredAt() {
        return occurredAt;
    }

    public Outcome getOutcome() {
        return outcome;
    }

    public String getRegion() {
        return region;
    }
}
