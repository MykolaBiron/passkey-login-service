package com.passkeylogin.privacy;

import com.passkeylogin.account.AppUser;
import com.passkeylogin.account.AppUserRepository;
import com.passkeylogin.account.LoginEventRepository;
import com.passkeylogin.web.ApiException;
import com.passkeylogin.webauthn.PasskeyCredentialRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

/** GDPR Art. 15/20: everything we hold about the user, in a machine-readable format. */
@Service
public class DataExportService {

    public record Identifiers(UUID accountId, String webauthnUserHandle) {
    }

    public record Account(Instant createdAt, String email) {
    }

    public record Passkey(String nickname, Instant createdAt, LocalDate lastUsedOn, String credentialId,
                          String publicKeyCose, long signatureCount, String providerAaguid, String transports,
                          boolean backupEligible, boolean backedUp) {
    }

    public record LoginEntry(Instant occurredAt, String outcome, String region) {
    }

    public record Policy(long loginEventRetentionDays, List<String> neverStored) {
    }

    public record Export(Instant exportedAt, Identifiers identifiers, Account account, List<Passkey> passkeys,
                         List<LoginEntry> loginEvents, Policy policy) {
    }

    private static final List<String> NEVER_STORED = List.of(
            "passwords", "names", "usernames", "IP addresses", "user agents", "device attestation",
            "precise location");

    private final AppUserRepository users;
    private final PasskeyCredentialRepository credentials;
    private final LoginEventRepository loginEvents;
    private final EmailCrypto emailCrypto;
    private final PrivacyProperties privacy;
    private final Clock clock;

    DataExportService(AppUserRepository users, PasskeyCredentialRepository credentials,
                      LoginEventRepository loginEvents, EmailCrypto emailCrypto, PrivacyProperties privacy,
                      Clock clock) {
        this.users = users;
        this.credentials = credentials;
        this.loginEvents = loginEvents;
        this.emailCrypto = emailCrypto;
        this.privacy = privacy;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public Export export(UUID userId) {
        AppUser user = users.findById(userId)
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, "unknown_account"));
        Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();

        String email = user.getEmailEncrypted() == null ? null : emailCrypto.decrypt(user.getEmailEncrypted(), userId);
        List<Passkey> passkeys = credentials.findByUserIdOrderByCreatedAt(userId).stream()
                .map(c -> new Passkey(c.getNickname(), c.getCreatedAt(), c.getLastUsedOn(),
                        b64.encodeToString(c.getCredentialId()), b64.encodeToString(c.getPublicKeyCose()),
                        c.getSignCount(), c.getAaguid() == null ? null : HexFormat.of().formatHex(c.getAaguid()),
                        c.getTransports(), c.isBackupEligible(), c.isBackupState()))
                .toList();
        List<LoginEntry> logins = loginEvents.findByUserIdOrderByOccurredAtDesc(userId).stream()
                .map(e -> new LoginEntry(e.getOccurredAt(), e.getOutcome().name(), e.getRegion()))
                .toList();

        return new Export(
                clock.instant(),
                new Identifiers(userId, b64.encodeToString(user.getUserHandle())),
                new Account(user.getCreatedAt(), email),
                passkeys,
                logins,
                new Policy(privacy.loginEventRetention().toDays(), NEVER_STORED));
    }
}
