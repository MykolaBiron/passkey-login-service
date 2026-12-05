package com.passkeylogin.web;

import com.passkeylogin.webauthn.CeremonyException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
class ApiExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(ApiExceptionHandler.class);

    @ExceptionHandler(CeremonyException.class)
    ProblemDetail ceremonyFailed(CeremonyException e) {
        // Only the code is logged: library messages can echo credential IDs or client data.
        log.info("webauthn ceremony rejected: code={}", e.code());
        return problem(HttpStatus.BAD_REQUEST, "Passkey ceremony failed", e.code());
    }

    @ExceptionHandler(ApiException.class)
    ProblemDetail apiError(ApiException e) {
        log.info("request rejected: code={}", e.code());
        return problem(e.status(), e.status().getReasonPhrase(), e.code());
    }

    private static ProblemDetail problem(HttpStatus status, String detail, String code) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(status, detail);
        problem.setProperty("code", code);
        return problem;
    }
}
