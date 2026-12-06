package com.passkeylogin.security;

import com.passkeylogin.support.IntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

class SecurityHeadersTest extends IntegrationTest {

    @Test
    void responsesCarryHardeningHeaders() throws Exception {
        MockHttpServletResponse response = mvc.perform(get("/api/session").secure(true)).andReturn().getResponse();

        assertThat(response.getHeader("Content-Security-Policy"))
                .contains("default-src 'self'", "script-src 'self'", "frame-ancestors 'none'")
                .doesNotContain("unsafe-inline", "unsafe-eval");
        assertThat(response.getHeader("Strict-Transport-Security")).contains("max-age=31536000", "includeSubDomains");
        assertThat(response.getHeader("Permissions-Policy")).contains("publickey-credentials-get=(self)");
        assertThat(response.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
        assertThat(response.getHeader("Cross-Origin-Opener-Policy")).isEqualTo("same-origin");
        assertThat(response.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
        assertThat(response.getHeader("X-Frame-Options")).isEqualTo("DENY");
    }

    @Test
    void metricsAndInternalsAreNotPublic() throws Exception {
        assertThat(mvc.perform(get("/actuator/prometheus").secure(true)).andReturn().getResponse().getStatus())
                .isEqualTo(401);
        assertThat(mvc.perform(get("/actuator/health").secure(true)).andReturn().getResponse().getStatus())
                .isEqualTo(200);
    }
}
