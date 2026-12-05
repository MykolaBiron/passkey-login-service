package com.passkeylogin.webauthn;

import com.passkeylogin.security.SessionAuthenticator;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;

import java.util.UUID;

@RestController
@RequestMapping("/api/webauthn/login")
class AuthenticationController {

    record VerifyRequest(@NotNull JsonNode credential, @Size(max = 64) String timeZone) {
    }

    private final AuthenticationService authentication;
    private final SessionAuthenticator sessions;

    AuthenticationController(AuthenticationService authentication, SessionAuthenticator sessions) {
        this.authentication = authentication;
        this.sessions = sessions;
    }

    @PostMapping(path = "/options", produces = MediaType.APPLICATION_JSON_VALUE)
    String options(HttpServletRequest request) {
        return authentication.start(request.getSession(true));
    }

    @PostMapping("/verify")
    ResponseEntity<Void> verify(@Valid @RequestBody VerifyRequest body, HttpServletRequest request,
                                HttpServletResponse response) {
        UUID userId = authentication.finish(request.getSession(false), body.credential().toString(), body.timeZone());
        sessions.signIn(userId, request, response);
        return ResponseEntity.noContent().build();
    }
}
