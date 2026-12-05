package com.passkeylogin.webauthn;

/** A WebAuthn ceremony was rejected. The code is safe to show to clients and to log. */
public class CeremonyException extends RuntimeException {

    private final String code;

    public CeremonyException(String code) {
        super(code);
        this.code = code;
    }

    public CeremonyException(String code, Throwable cause) {
        super(code, cause);
        this.code = code;
    }

    public String code() {
        return code;
    }
}
