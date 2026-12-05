package com.passkeylogin.observability;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PiiScrubberTest {

    @Test
    void masksPersonalData() {
        String line = "user ada.lovelace+x@example.co.uk from 203.0.113.7 / 2001:db8:0:0:0:0:2:1 "
                + "id=3f2b7c1e-9a4d-4c55-8e21-0d6f2a9b1c44 cred=Q2xhdWRlUGFzc2tleUNyZWRlbnRpYWxJZDEyMzQ1Ng";

        assertThat(PiiScrubber.scrub(line)).isEqualTo(
                "user [email] from [ip] / [ip] id=[id] cred=[token]");
    }

    @Test
    void leavesOrdinaryLogLinesAlone() {
        String line = "Started PasskeyLoginServiceApplicationTests in 4.2 seconds (Spring Boot 4.2.0)";

        assertThat(PiiScrubber.scrub(line)).isEqualTo(line);
    }
}
