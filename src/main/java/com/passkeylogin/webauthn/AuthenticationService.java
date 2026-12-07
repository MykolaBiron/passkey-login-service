package com.passkeylogin.webauthn;

import com.passkeylogin.account.LoginEvent;
import com.passkeylogin.account.LoginEventRepository;
import com.passkeylogin.account.Regions;
import com.passkeylogin.observability.AuthMetrics;
import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.AssertionResult;
import com.yubico.webauthn.FinishAssertionOptions;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartAssertionOptions;
import com.yubico.webauthn.data.AuthenticatorAssertionResponse;
import com.yubico.webauthn.data.ClientAssertionExtensionOutputs;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.UserVerificationRequirement;
import com.yubico.webauthn.exception.AssertionFailedException;
import jakarta.servlet.http.HttpSession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.time.Clock;
import java.time.LocalDate;
import java.util.UUID;

@Service
public class AuthenticationService {

    private static final Logger log = LoggerFactory.getLogger(AuthenticationService.class);

    private final RelyingParty relyingParty;
    private final CeremonyStore ceremonies;
    private final PasskeyCredentialRepository credentials;
    private final LoginEventRepository loginEvents;
    private final WebAuthnProperties props;
    private final AuthMetrics metrics;
    private final Clock clock;

    AuthenticationService(RelyingParty relyingParty, CeremonyStore ceremonies, PasskeyCredentialRepository credentials,
                          LoginEventRepository loginEvents, WebAuthnProperties props, AuthMetrics metrics,
                          Clock clock) {
        this.relyingParty = relyingParty;
        this.ceremonies = ceremonies;
        this.credentials = credentials;
        this.loginEvents = loginEvents;
        this.props = props;
        this.metrics = metrics;
        this.clock = clock;
    }

    /** Usernameless: no allowCredentials, so the browser offers whichever passkeys it holds for this RP. */
    public String start(HttpSession session) {
        AssertionRequest request = relyingParty.startAssertion(StartAssertionOptions.builder()
                .userVerification(UserVerificationRequirement.REQUIRED)
                .timeout(props.ceremonyTimeout().toMillis())
                .build());
        try {
            ceremonies.put(session, CeremonyStore.AUTHENTICATION, request.toJson(), CeremonyStore.Context.NONE);
            return request.toCredentialsGetJson();
        } catch (IOException e) {
            throw new IllegalStateException("could not serialise assertion request", e);
        }
    }

    /** Returns the authenticated user's id. Failed attempts are recorded without a user link. */
    @Transactional(noRollbackFor = CeremonyException.class)
    public UUID finish(HttpSession session, String credentialJson, String region) {
        try {
            UUID userId = verify(session, credentialJson, region);
            metrics.login("success");
            return userId;
        } catch (CeremonyException e) {
            metrics.login(e.code());
            throw e;
        }
    }

    private UUID verify(HttpSession session, String credentialJson, String region) {
        CeremonyStore.Pending pending = ceremonies.take(session, CeremonyStore.AUTHENTICATION);
        AssertionResult result;
        try {
            AssertionRequest request = AssertionRequest.fromJson(pending.requestJson());
            PublicKeyCredential<AuthenticatorAssertionResponse, ClientAssertionExtensionOutputs> response =
                    PublicKeyCredential.parseAssertionResponseJson(credentialJson);
            result = relyingParty.finishAssertion(FinishAssertionOptions.builder()
                    .request(request)
                    .response(response)
                    .build());
        } catch (AssertionFailedException e) {
            record(null, LoginEvent.Outcome.FAILURE, region);
            throw new CeremonyException("verification_failed", e);
        } catch (IOException e) {
            record(null, LoginEvent.Outcome.FAILURE, region);
            throw new CeremonyException("malformed_response", e);
        }

        if (!result.isSuccess()) {
            record(null, LoginEvent.Outcome.FAILURE, region);
            throw new CeremonyException("verification_failed");
        }

        UUID userId = UUID.fromString(result.getUsername());
        if (!result.isSignatureCounterValid()) {
            // Counter went backwards: the private key may have been cloned. Synced passkeys always
            // report 0 and so never reach this branch.
            log.warn("passkey rejected: signature counter regression");
            record(userId, LoginEvent.Outcome.SIGN_COUNT_INVALID, region);
            throw new CeremonyException("signature_counter_invalid");
        }

        PasskeyCredential credential = credentials.findByCredentialId(result.getCredentialId().getBytes())
                .orElseThrow(() -> new CeremonyException("verification_failed"));
        credential.recordUse(result.getSignatureCount(), result.isBackedUp(), LocalDate.now(clock));
        record(userId, LoginEvent.Outcome.SUCCESS, region);
        return userId;
    }

    private void record(UUID userId, LoginEvent.Outcome outcome, String region) {
        loginEvents.save(new LoginEvent(userId, clock.instant(), outcome, Regions.normalize(region)));
    }
}
