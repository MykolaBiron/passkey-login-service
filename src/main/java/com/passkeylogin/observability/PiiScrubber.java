package com.passkeylogin.observability;

import java.util.regex.Pattern;

/**
 * Defence in depth for logs. The code is written not to log personal data (NoPiiInLogsTest checks
 * that); this masks anything that slips through, such as an email echoed in a library message.
 */
public final class PiiScrubber {

    private static final Pattern EMAIL = Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}");
    private static final Pattern IPV4 = Pattern.compile("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b");
    private static final Pattern IPV6 = Pattern.compile("\\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\\b");
    private static final Pattern UUID = Pattern.compile(
            "\\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\\b");
    // Credential IDs, user handles and session tokens: long base64url runs mixing letters and digits.
    private static final Pattern TOKEN = Pattern.compile(
            "(?=[A-Za-z0-9_-]*\\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{32,}={0,2}");

    private PiiScrubber() {
    }

    public static String scrub(String value) {
        if (value == null || value.isEmpty()) {
            return value;
        }
        String out = EMAIL.matcher(value).replaceAll("[email]");
        out = UUID.matcher(out).replaceAll("[id]");
        out = IPV4.matcher(out).replaceAll("[ip]");
        out = IPV6.matcher(out).replaceAll("[ip]");
        return TOKEN.matcher(out).replaceAll("[token]");
    }
}
