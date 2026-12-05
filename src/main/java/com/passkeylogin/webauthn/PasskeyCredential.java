package com.passkeylogin.webauthn;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

@Entity
@Table(name = "passkey_credential")
public class PasskeyCredential {

    @Id
    private UUID id;

    @Column(name = "credential_id", nullable = false, unique = true)
    private byte[] credentialId;

    @Column(name = "user_id", nullable = false)
    private UUID userId;

    @Column(name = "public_key_cose", nullable = false)
    private byte[] publicKeyCose;

    @Column(name = "sign_count", nullable = false)
    private long signCount;

    @Column(name = "aaguid")
    private byte[] aaguid;

    @Column(name = "transports", length = 128)
    private String transports;

    @Column(name = "backup_eligible", nullable = false)
    private boolean backupEligible;

    @Column(name = "backup_state", nullable = false)
    private boolean backupState;

    @Column(name = "nickname", nullable = false, length = 64)
    private String nickname;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "last_used_on")
    private LocalDate lastUsedOn;

    protected PasskeyCredential() {
    }

    public PasskeyCredential(UUID id, byte[] credentialId, UUID userId, byte[] publicKeyCose, long signCount,
                             byte[] aaguid, String transports, boolean backupEligible, boolean backupState,
                             String nickname, Instant createdAt) {
        this.id = id;
        this.credentialId = credentialId.clone();
        this.userId = userId;
        this.publicKeyCose = publicKeyCose.clone();
        this.signCount = signCount;
        this.aaguid = aaguid;
        this.transports = transports;
        this.backupEligible = backupEligible;
        this.backupState = backupState;
        this.nickname = nickname;
        this.createdAt = createdAt;
    }

    public void recordUse(long newSignCount, boolean newBackupState, LocalDate today) {
        this.signCount = newSignCount;
        this.backupState = newBackupState;
        this.lastUsedOn = today;
    }

    public void rename(String nickname) {
        this.nickname = nickname;
    }

    public UUID getId() {
        return id;
    }

    public byte[] getCredentialId() {
        return credentialId.clone();
    }

    public UUID getUserId() {
        return userId;
    }

    public byte[] getPublicKeyCose() {
        return publicKeyCose.clone();
    }

    public long getSignCount() {
        return signCount;
    }

    public byte[] getAaguid() {
        return aaguid == null ? null : aaguid.clone();
    }

    public String getTransports() {
        return transports;
    }

    public boolean isBackupEligible() {
        return backupEligible;
    }

    public boolean isBackupState() {
        return backupState;
    }

    public String getNickname() {
        return nickname;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public LocalDate getLastUsedOn() {
        return lastUsedOn;
    }

    @Override
    public String toString() {
        return "PasskeyCredential[redacted]";
    }
}
