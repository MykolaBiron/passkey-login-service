package com.passkeylogin.webauthn;

import com.passkeylogin.account.AppUserRepository;
import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.AuthenticatorTransport;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Adapts our tables to Yubico's {@link CredentialRepository}. The library's "username"
 * is our internal user UUID: we never store a username.
 */
@Component
@Transactional(readOnly = true)
public class JpaCredentialRepository implements CredentialRepository {

    private final AppUserRepository users;
    private final PasskeyCredentialRepository credentials;

    JpaCredentialRepository(AppUserRepository users, PasskeyCredentialRepository credentials) {
        this.users = users;
        this.credentials = credentials;
    }

    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        return parseUserId(username)
                .map(id -> credentials.findByUserIdOrderByCreatedAt(id).stream()
                        .map(JpaCredentialRepository::toDescriptor)
                        .collect(Collectors.toSet()))
                .orElseGet(Set::of);
    }

    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        return parseUserId(username)
                .flatMap(users::findById)
                .map(u -> new ByteArray(u.getUserHandle()));
    }

    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        return users.findByUserHandle(userHandle.getBytes()).map(u -> u.getId().toString());
    }

    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        return credentials.findByCredentialId(credentialId.getBytes())
                .flatMap(c -> users.findById(c.getUserId())
                        .filter(u -> Arrays.equals(u.getUserHandle(), userHandle.getBytes()))
                        .map(u -> toRegistered(c, u.getUserHandle())));
    }

    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        return credentials.findByCredentialId(credentialId.getBytes())
                .flatMap(c -> users.findById(c.getUserId()).map(u -> toRegistered(c, u.getUserHandle())))
                .map(Set::of)
                .orElseGet(Set::of);
    }

    static PublicKeyCredentialDescriptor toDescriptor(PasskeyCredential c) {
        return PublicKeyCredentialDescriptor.builder()
                .id(new ByteArray(c.getCredentialId()))
                .transports(parseTransports(c.getTransports()))
                .build();
    }

    static String formatTransports(Set<AuthenticatorTransport> transports) {
        if (transports == null || transports.isEmpty()) {
            return null;
        }
        return transports.stream().map(AuthenticatorTransport::getId).sorted().collect(Collectors.joining(","));
    }

    private static Optional<Set<AuthenticatorTransport>> parseTransports(String csv) {
        if (csv == null || csv.isBlank()) {
            return Optional.empty();
        }
        return Optional.of(Arrays.stream(csv.split(","))
                .map(AuthenticatorTransport::of)
                .collect(Collectors.toSet()));
    }

    private static RegisteredCredential toRegistered(PasskeyCredential c, byte[] userHandle) {
        return RegisteredCredential.builder()
                .credentialId(new ByteArray(c.getCredentialId()))
                .userHandle(new ByteArray(userHandle))
                .publicKeyCose(new ByteArray(c.getPublicKeyCose()))
                .signatureCount(c.getSignCount())
                .backupEligible(c.isBackupEligible())
                .backupState(c.isBackupState())
                .build();
    }

    private static Optional<UUID> parseUserId(String username) {
        try {
            return Optional.of(UUID.fromString(username));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }
}
