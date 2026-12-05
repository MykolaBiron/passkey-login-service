package com.passkeylogin.webauthn;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface PasskeyCredentialRepository extends JpaRepository<PasskeyCredential, UUID> {

    Optional<PasskeyCredential> findByCredentialId(byte[] credentialId);

    List<PasskeyCredential> findByUserIdOrderByCreatedAt(UUID userId);

    long countByUserId(UUID userId);
}
