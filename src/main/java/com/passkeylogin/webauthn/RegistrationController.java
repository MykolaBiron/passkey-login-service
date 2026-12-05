package com.passkeylogin.webauthn;

import com.passkeylogin.security.CurrentUser;
import com.passkeylogin.security.SessionAuthenticator;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;

import java.util.UUID;

@RestController
@RequestMapping("/api/webauthn/register")
class RegistrationController {

    record OptionsRequest(@NotBlank @Size(max = 64) String accountLabel, @Email @Size(max = 254) String email) {
    }

    record VerifyRequest(@NotNull JsonNode credential, @Size(max = 64) String nickname) {
    }

    record VerifyResponse(UUID passkeyId, boolean newAccount) {
    }

    private final RegistrationService registration;
    private final SessionAuthenticator sessions;

    RegistrationController(RegistrationService registration, SessionAuthenticator sessions) {
        this.registration = registration;
        this.sessions = sessions;
    }

    @PostMapping(path = "/options", produces = MediaType.APPLICATION_JSON_VALUE)
    String options(@Valid @RequestBody OptionsRequest body, HttpServletRequest request) {
        UUID existingUser = CurrentUser.id().orElse(null);
        return registration.start(request.getSession(true), body.accountLabel(), body.email(), existingUser);
    }

    @PostMapping("/verify")
    VerifyResponse verify(@Valid @RequestBody VerifyRequest body, HttpServletRequest request,
                          HttpServletResponse response) {
        RegistrationService.Registered result =
                registration.finish(request.getSession(false), body.credential().toString(), body.nickname());
        if (result.newAccount()) {
            sessions.signIn(result.userId(), request, response);
        }
        return new VerifyResponse(result.passkeyId(), result.newAccount());
    }
}
