package com.passkeylogin.privacy;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EmailCryptoTest {

    private final EmailCrypto crypto = new EmailCrypto("dGVzdC1vbmx5LWVtYWlsLWtleS0zMi1ieXRlcyEhISE=");

    @Test
    void roundTripsAndNeverStoresPlaintext() {
        UUID user = UUID.randomUUID();
        byte[] blob = crypto.encrypt("ada@example.com", user);

        assertThat(new String(blob, StandardCharsets.ISO_8859_1)).doesNotContain("ada@example.com");
        assertThat(crypto.decrypt(blob, user)).isEqualTo("ada@example.com");
    }

    @Test
    void sameEmailEncryptsDifferentlyEachTime() {
        UUID user = UUID.randomUUID();
        assertThat(crypto.encrypt("ada@example.com", user)).isNotEqualTo(crypto.encrypt("ada@example.com", user));
    }

    @Test
    void ciphertextCannotBeMovedToAnotherUser() {
        byte[] blob = crypto.encrypt("ada@example.com", UUID.randomUUID());

        assertThatThrownBy(() -> crypto.decrypt(blob, UUID.randomUUID())).isInstanceOf(IllegalStateException.class);
    }
}
