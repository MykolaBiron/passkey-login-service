package com.passkeylogin.security;

import com.passkeylogin.support.IntegrationTest;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

class SessionCookieTest extends IntegrationTest {

    @Test
    void sessionCookieIsHostPrefixedHttpOnlySecureAndStrict() throws Exception {
        String xsrf = newBrowser().cookies().get("XSRF-TOKEN");

        String setCookie = mvc.perform(post("/api/webauthn/login/options").secure(true)
                        .cookie(new Cookie("XSRF-TOKEN", xsrf))
                        .header("X-XSRF-TOKEN", xsrf))
                .andReturn().getResponse().getHeaders("Set-Cookie").stream()
                .filter(h -> h.startsWith("__Host-SID="))
                .findFirst().orElseThrow();

        assertThat(setCookie).contains("Path=/", "Secure", "HttpOnly", "SameSite=Strict").doesNotContain("Domain=");
    }
}
