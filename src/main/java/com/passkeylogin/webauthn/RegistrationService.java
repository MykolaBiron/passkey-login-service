package com.passkeylogin.webauthn;

import com.passkeylogin.account.AppUser;
import com.passkeylogin.account.AppUserRepository;
import com.passkeylogin.observability.AuthMetrics;
import com.passkeylogin.privacy.EmailCrypto;
import com.yubico.webauthn.FinishRegistrationOptions;
import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.AuthenticatorAttestationResponse;
import com.yubico.webauthn.data.AuthenticatorSelectionCriteria;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.ClientRegistrationExtensionOutputs;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import com.yubico.webauthn.data.ResidentKeyRequirement;
import com.yubico.webauthn.data.UserIdentity;
import com.yubico.webauthn.data.UserVerificationRequirement;
import com.yubico.webauthn.exception.RegistrationFailedException;
import jakarta.servlet.http.HttpSession;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.UUID;

@Service
public class RegistrationService {

    private static final int USER_HANDLE_BYTES = 32;

    public record Registered(UUID userId, UUID passkeyId, boolean newAccount) {
    }

    private final RelyingParty relyingParty;
    private final CeremonyStore ceremonies;
    private final JpaCredentialRepository credentialRepository;
    private final AppUserRepository users;
    private final PasskeyCredentialRepository credentials;
    private final WebAuthnProperties props;
    private final EmailCrypto emailCrypto;
    private final AuthMetrics metrics;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    RegistrationService(RelyingParty relyingParty, CeremonyStore ceremonies,
                        JpaCredentialRepository credentialRepository, AppUserRepository users,
                        PasskeyCredentialRepository credentials, WebAuthnProperties props,
                        EmailCrypto emailCrypto, AuthMetrics metrics, Clock clock) {
        this.relyingParty = relyingParty;
        this.ceremonies = ceremonies;
        this.credentialRepository = credentialRepository;
        this.users = users;
        this.credentials = credentials;
        this.props = props;
        this.emailCrypto = emailCrypto;
        this.metrics = metrics;
        this.clock = clock;
    }

    /**
     * Starts registration for a new account ({@code existingUserId == null}) or a new passkey on an
     * existing account. {@code accountLabel} is only sent to the authenticator so the user can recognise
     * the passkey in their password manager; it is never stored. {@code email} is optional and only
     * used for new accounts; it is encrypted before it is even held in the session.
     */
    public String start(HttpSession session, String accountLabel, String email, UUID existingUserId) {
        ByteArray userHandle = existingUserId == null
                ? newUserHandle()
                : credentialRepository.getUserHandleForUsername(existingUserId.toString())
                        .orElseThrow(() -> new CeremonyException("unknown_account"));

        PublicKeyCredentialCreationOptions options = relyingParty.startRegistration(StartRegistrationOptions.builder()
                .user(UserIdentity.builder()
                        .name(accountLabel)
                        .displayName(accountLabel)
                        .id(userHandle)
                        .build())
                .authenticatorSelection(AuthenticatorSelectionCriteria.builder()
                        .residentKey(ResidentKeyRequirement.REQUIRED)
                        .userVerification(UserVerificationRequirement.REQUIRED)
                        .build())
                .timeout(props.ceremonyTimeout().toMillis())
                .build());

        if (existingUserId != null) {
            options = options.toBuilder()
                    .excludeCredentials(credentialRepository.getCredentialIdsForUsername(existingUserId.toString()))
                    .build();
        }

        try {
            CeremonyStore.Context context;
            if (existingUserId == null) {
                UUID newUserId = UUID.randomUUID();
                byte[] emailEncrypted = email == null || email.isBlank()
                        ? null
                        : emailCrypto.encrypt(email.strip(), newUserId);
                context = new CeremonyStore.Context(newUserId, true, emailEncrypted);
            } else {
                context = new CeremonyStore.Context(existingUserId, false, null);
            }
            ceremonies.put(session, CeremonyStore.REGISTRATION, options.toJson(), context);
            return options.toCredentialsCreateJson();
        } catch (IOException e) {
            throw new IllegalStateException("could not serialise registration options", e);
        }
    }

    @Transactional
    public Registered finish(HttpSession session, String credentialJson, String nickname) {
        try {
            Registered registered = verify(session, credentialJson, nickname);
            metrics.registration(registered.newAccount() ? "new_account" : "added_passkey");
            return registered;
        } catch (CeremonyException e) {
            metrics.registration(e.code());
            throw e;
        }
    }

    private Registered verify(HttpSession session, String credentialJson, String nickname) {
        CeremonyStore.Pending pending = ceremonies.take(session, CeremonyStore.REGISTRATION);
        try {
            PublicKeyCredentialCreationOptions request = PublicKeyCredentialCreationOptions.fromJson(pending.requestJson());
            PublicKeyCredential<AuthenticatorAttestationResponse, ClientRegistrationExtensionOutputs> response =
                    PublicKeyCredential.parseRegistrationResponseJson(credentialJson);

            RegistrationResult result = relyingParty.finishRegistration(FinishRegistrationOptions.builder()
                    .request(request)
                    .response(response)
                    .build());

            CeremonyStore.Context context = pending.context();
            UUID userId = context.userId();
            if (context.newAccount()) {
                AppUser user = new AppUser(userId, request.getUser().getId().getBytes(), clock.instant());
                user.setEmailEncrypted(context.emailEncrypted());
                users.save(user);
            }

            PasskeyCredential credential = credentials.save(new PasskeyCredential(
                    UUID.randomUUID(),
                    result.getKeyId().getId().getBytes(),
                    userId,
                    result.getPublicKeyCose().getBytes(),
                    result.getSignatureCount(),
                    result.getAaguid().getBytes(),
                    JpaCredentialRepository.formatTransports(response.getResponse().getTransports()),
                    result.isBackupEligible(),
                    result.isBackedUp(),
                    PasskeyNames.nicknameOrDefault(nickname, result.getAaguid()),
                    clock.instant()));

            return new Registered(userId, credential.getId(), context.newAccount());
        } catch (RegistrationFailedException e) {
            throw new CeremonyException("verification_failed", e);
        } catch (IOException e) {
            throw new CeremonyException("malformed_response", e);
        }
    }

    private ByteArray newUserHandle() {
        byte[] handle = new byte[USER_HANDLE_BYTES];
        random.nextBytes(handle);
        return new ByteArray(handle);
    }
}
