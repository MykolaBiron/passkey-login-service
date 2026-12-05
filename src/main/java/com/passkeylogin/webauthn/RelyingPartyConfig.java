package com.passkeylogin.webauthn;

import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.data.AttestationConveyancePreference;
import com.yubico.webauthn.data.RelyingPartyIdentity;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
class RelyingPartyConfig {

    @Bean
    RelyingParty relyingParty(WebAuthnProperties props, JpaCredentialRepository credentialRepository) {
        return RelyingParty.builder()
                .identity(RelyingPartyIdentity.builder()
                        .id(props.rpId())
                        .name(props.rpName())
                        .build())
                .credentialRepository(credentialRepository)
                .origins(props.origins())
                .allowOriginPort(false)
                .allowOriginSubdomain(false)
                // We never request device attestation: it would identify the authenticator model.
                .attestationConveyancePreference(AttestationConveyancePreference.NONE)
                .allowUntrustedAttestation(true)
                // Enforced in AuthenticationService so a clone attempt is recorded as its own outcome.
                .validateSignatureCounter(false)
                .build();
    }
}
