package com.passkeylogin.webauthn;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
class WebAuthnExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(WebAuthnExceptionHandler.class);

    @ExceptionHandler(CeremonyException.class)
    ProblemDetail ceremonyFailed(CeremonyException e) {
        // Only the code is logged: library messages can echo credential IDs or client data.
        log.info("webauthn ceremony rejected: code={}", e.code());
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, "Passkey ceremony failed");
        problem.setProperty("code", e.code());
        return problem;
    }
}
