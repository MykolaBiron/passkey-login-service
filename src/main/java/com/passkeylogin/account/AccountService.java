package com.passkeylogin.account;

import com.passkeylogin.privacy.EmailCrypto;
import com.passkeylogin.web.ApiException;
import com.passkeylogin.webauthn.PasskeyCredential;
import com.passkeylogin.webauthn.PasskeyCredentialRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.UUID;

@Service
public class AccountService {

    public record PasskeyView(UUID id, String nickname, Instant createdAt, LocalDate lastUsedOn, boolean synced) {
    }

    public record AccountView(Instant createdAt, String email, List<PasskeyView> passkeys) {
    }

    private final AppUserRepository users;
    private final PasskeyCredentialRepository credentials;
    private final EmailCrypto emailCrypto;

    AccountService(AppUserRepository users, PasskeyCredentialRepository credentials, EmailCrypto emailCrypto) {
        this.users = users;
        this.credentials = credentials;
        this.emailCrypto = emailCrypto;
    }

    @Transactional(readOnly = true)
    public AccountView view(UUID userId) {
        AppUser user = requireUser(userId);
        List<PasskeyView> passkeys = credentials.findByUserIdOrderByCreatedAt(userId).stream()
                .map(c -> new PasskeyView(c.getId(), c.getNickname(), c.getCreatedAt(), c.getLastUsedOn(),
                        c.isBackupEligible()))
                .toList();
        return new AccountView(user.getCreatedAt(), email(user), passkeys);
    }

    @Transactional
    public void setEmail(UUID userId, String email) {
        AppUser user = requireUser(userId);
        user.setEmailEncrypted(email == null || email.isBlank() ? null : emailCrypto.encrypt(email.strip(), userId));
    }

    @Transactional
    public void renamePasskey(UUID userId, UUID passkeyId, String nickname) {
        ownedPasskey(userId, passkeyId).rename(nickname.strip());
    }

    @Transactional
    public void removePasskey(UUID userId, UUID passkeyId) {
        PasskeyCredential passkey = ownedPasskey(userId, passkeyId);
        if (credentials.countByUserId(userId) <= 1) {
            // Removing the last passkey would lock the user out; account deletion is the explicit path.
            throw new ApiException(HttpStatus.CONFLICT, "last_passkey");
        }
        credentials.delete(passkey);
    }

    String email(AppUser user) {
        byte[] encrypted = user.getEmailEncrypted();
        return encrypted == null ? null : emailCrypto.decrypt(encrypted, user.getId());
    }

    AppUser requireUser(UUID userId) {
        return users.findById(userId).orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "unknown_account"));
    }

    private PasskeyCredential ownedPasskey(UUID userId, UUID passkeyId) {
        return credentials.findById(passkeyId)
                .filter(c -> c.getUserId().equals(userId))
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "passkey_not_found"));
    }
}
