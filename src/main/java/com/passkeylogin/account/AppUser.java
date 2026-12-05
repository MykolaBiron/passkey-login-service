package com.passkeylogin.account;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "app_user")
public class AppUser {

    @Id
    private UUID id;

    @Column(name = "user_handle", nullable = false, unique = true)
    private byte[] userHandle;

    @Column(name = "email_enc")
    private byte[] emailEncrypted;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected AppUser() {
    }

    public AppUser(UUID id, byte[] userHandle, Instant createdAt) {
        this.id = id;
        this.userHandle = userHandle.clone();
        this.createdAt = createdAt;
    }

    public UUID getId() {
        return id;
    }

    public byte[] getUserHandle() {
        return userHandle.clone();
    }

    public byte[] getEmailEncrypted() {
        return emailEncrypted == null ? null : emailEncrypted.clone();
    }

    public void setEmailEncrypted(byte[] emailEncrypted) {
        this.emailEncrypted = emailEncrypted == null ? null : emailEncrypted.clone();
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    @Override
    public String toString() {
        return "AppUser[redacted]";
    }
}
