package com.passkeylogin.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.UUID;

/** Turns a verified passkey ceremony into an authenticated session. */
@Component
public class SessionAuthenticator {

    static final String AUTH_TIME = "auth.time";

    private final SecurityContextRepository contextRepository;
    private final Clock clock;

    SessionAuthenticator(SecurityContextRepository contextRepository, Clock clock) {
        this.contextRepository = contextRepository;
        this.clock = clock;
    }

    public void signIn(UUID userId, HttpServletRequest request, HttpServletResponse response) {
        request.getSession(true);
        request.changeSessionId();

        var authentication = UsernamePasswordAuthenticationToken.authenticated(
                userId.toString(), null, List.of(new SimpleGrantedAuthority("ROLE_USER")));
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);
        contextRepository.saveContext(context, request, response);

        request.getSession().setAttribute(AUTH_TIME, clock.millis());
    }

    /** True if the session's user proved possession of a passkey within {@code maxAge}. */
    public boolean authenticatedWithin(HttpSession session, Duration maxAge) {
        Object authTime = session == null ? null : session.getAttribute(AUTH_TIME);
        return authTime instanceof Long t && clock.millis() - t <= maxAge.toMillis();
    }
}
