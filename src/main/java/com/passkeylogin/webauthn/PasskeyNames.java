package com.passkeylogin.webauthn;

import com.yubico.webauthn.data.ByteArray;

import java.util.Map;

/** Suggests a friendly passkey name from the provider AAGUID, as account settings pages commonly do. */
final class PasskeyNames {

    private static final Map<String, String> KNOWN_PROVIDERS = Map.of(
            "ea9b8d664d011d213ce4b6b48cb575d4", "Google Password Manager",
            "fbfc3007154e4ecc8c0b6e020557d7bd", "iCloud Keychain",
            "08987058cadc4b81b6e130de50dcbe96", "Windows Hello",
            "9ddd1817af5a4672a2b93e3dd95000a9", "Windows Hello",
            "6028b017b1d44c02b4b3afcdafc96bb2", "Windows Hello",
            "bada5566a7aa401fbd96457f2d2f8b52", "1Password",
            "d548826e79b4db40a3d811116f7e8349", "Bitwarden");

    private PasskeyNames() {
    }

    static String nicknameOrDefault(String requested, ByteArray aaguid) {
        if (requested != null && !requested.isBlank()) {
            String trimmed = requested.strip();
            return trimmed.length() > 64 ? trimmed.substring(0, 64) : trimmed;
        }
        return KNOWN_PROVIDERS.getOrDefault(aaguid.getHex(), "Passkey");
    }
}
