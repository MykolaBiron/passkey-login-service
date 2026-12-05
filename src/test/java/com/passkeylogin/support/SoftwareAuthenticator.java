package com.passkeylogin.support;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORGenerator;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * A minimal in-memory FIDO2 authenticator for tests: it produces the same JSON a browser's
 * {@code PublicKeyCredential.toJSON()} returns, with "none" attestation and ES256 keys.
 */
public final class SoftwareAuthenticator {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final CBORFactory CBOR = new CBORFactory();
    private static final SecureRandom RANDOM = new SecureRandom();

    private static final int UP = 0x01;
    private static final int UV = 0x04;
    private static final int BE = 0x08;
    private static final int BS = 0x10;
    private static final int AT = 0x40;

    public static final class StoredKey {
        private final byte[] credentialId;
        private final KeyPair keyPair;
        private final byte[] userHandle;
        private long counter;

        private StoredKey(byte[] credentialId, KeyPair keyPair, byte[] userHandle) {
            this.credentialId = credentialId;
            this.keyPair = keyPair;
            this.userHandle = userHandle;
        }

        public String credentialIdB64() {
            return b64(credentialId);
        }

        public long counter() {
            return counter;
        }

        public void setCounter(long counter) {
            this.counter = counter;
        }
    }

    private final boolean synced;
    private final List<StoredKey> keys = new ArrayList<>();
    private String origin;
    private String rpId;

    private SoftwareAuthenticator(boolean synced, String origin, String rpId) {
        this.synced = synced;
        this.origin = origin;
        this.rpId = rpId;
    }

    /** Like a password-manager passkey: backed up, counter always 0. */
    public static SoftwareAuthenticator syncedPasskey(String origin, String rpId) {
        return new SoftwareAuthenticator(true, origin, rpId);
    }

    /** Like a hardware security key: device-bound, counter increments on every use. */
    public static SoftwareAuthenticator securityKey(String origin, String rpId) {
        return new SoftwareAuthenticator(false, origin, rpId);
    }

    public SoftwareAuthenticator withOrigin(String origin) {
        this.origin = origin;
        return this;
    }

    public SoftwareAuthenticator withRpId(String rpId) {
        this.rpId = rpId;
        return this;
    }

    public List<StoredKey> keys() {
        return keys;
    }

    public StoredKey lastKey() {
        return keys.getLast();
    }

    /** {@code navigator.credentials.create()}; takes the {@code publicKey} member of the options. */
    public ObjectNode create(JsonNode options) {
        try {
            byte[] credentialId = random(32);
            byte[] userHandle = Base64.getUrlDecoder().decode(options.path("user").path("id").asText());
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            StoredKey key = new StoredKey(credentialId, generator.generateKeyPair(), userHandle);

            byte[] clientData = clientData("webauthn.create", options.path("challenge").asText());
            byte[] authData = ByteBuffer.allocate(37 + 16 + 2 + credentialId.length + 77)
                    .put(sha256(rpId.getBytes(StandardCharsets.UTF_8)))
                    .put((byte) (UP | UV | AT | backupFlags()))
                    .putInt((int) key.counter)
                    .put(new byte[16])
                    .putShort((short) credentialId.length)
                    .put(credentialId)
                    .put(coseKey((ECPublicKey) key.keyPair.getPublic()))
                    .array();
            keys.add(key);

            ObjectNode response = JSON.createObjectNode()
                    .put("clientDataJSON", b64(clientData))
                    .put("attestationObject", b64(attestationObject(authData)))
                    .put("authenticatorData", b64(authData))
                    .put("publicKey", b64(key.keyPair.getPublic().getEncoded()))
                    .put("publicKeyAlgorithm", -7);
            response.putArray("transports").add("hybrid").add("internal");
            return credential(credentialId, response);
        } catch (GeneralSecurityException | IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** {@code navigator.credentials.get()} using the most recently created passkey. */
    public ObjectNode get(JsonNode options) {
        return get(options, lastKey());
    }

    public ObjectNode get(JsonNode options, StoredKey key) {
        try {
            if (!synced) {
                key.counter++;
            }
            byte[] clientData = clientData("webauthn.get", options.path("challenge").asText());
            byte[] authData = ByteBuffer.allocate(37)
                    .put(sha256(rpId.getBytes(StandardCharsets.UTF_8)))
                    .put((byte) (UP | UV | backupFlags()))
                    .putInt((int) key.counter)
                    .array();

            Signature signer = Signature.getInstance("SHA256withECDSA");
            signer.initSign(key.keyPair.getPrivate());
            signer.update(authData);
            signer.update(sha256(clientData));

            ObjectNode response = JSON.createObjectNode()
                    .put("clientDataJSON", b64(clientData))
                    .put("authenticatorData", b64(authData))
                    .put("signature", b64(signer.sign()))
                    .put("userHandle", b64(key.userHandle));
            return credential(key.credentialId, response);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private int backupFlags() {
        return synced ? BE | BS : 0;
    }

    private ObjectNode credential(byte[] credentialId, ObjectNode response) {
        ObjectNode credential = JSON.createObjectNode()
                .put("id", b64(credentialId))
                .put("rawId", b64(credentialId))
                .put("type", "public-key")
                .put("authenticatorAttachment", "platform");
        credential.set("response", response);
        credential.putObject("clientExtensionResults");
        return credential;
    }

    private byte[] clientData(String type, String challenge) {
        ObjectNode node = JSON.createObjectNode()
                .put("type", type)
                .put("challenge", challenge)
                .put("origin", origin)
                .put("crossOrigin", false);
        return node.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] coseKey(ECPublicKey publicKey) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (CBORGenerator g = CBOR.createGenerator(out)) {
            g.writeStartObject(null, 5);
            g.writeFieldId(1);
            g.writeNumber(2);
            g.writeFieldId(3);
            g.writeNumber(-7);
            g.writeFieldId(-1);
            g.writeNumber(1);
            g.writeFieldId(-2);
            g.writeBinary(unsigned32(publicKey.getW().getAffineX()));
            g.writeFieldId(-3);
            g.writeBinary(unsigned32(publicKey.getW().getAffineY()));
            g.writeEndObject();
        }
        return out.toByteArray();
    }

    private static byte[] attestationObject(byte[] authData) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (CBORGenerator g = CBOR.createGenerator(out)) {
            g.writeStartObject(null, 3);
            g.writeStringField("fmt", "none");
            g.writeFieldName("attStmt");
            g.writeStartObject(null, 0);
            g.writeEndObject();
            g.writeFieldName("authData");
            g.writeBinary(authData);
            g.writeEndObject();
        }
        return out.toByteArray();
    }

    private static byte[] unsigned32(BigInteger value) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[32];
        int copy = Math.min(raw.length, 32);
        System.arraycopy(raw, raw.length - copy, out, 32 - copy, copy);
        return out;
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] random(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
