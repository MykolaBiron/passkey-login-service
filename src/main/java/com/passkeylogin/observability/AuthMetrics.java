package com.passkeylogin.observability;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.stereotype.Component;

/**
 * Business metrics with deliberately low-cardinality tags (an outcome or a group, never a user).
 * The SLIs themselves come from http.server.requests; these explain why a request failed.
 */
@Component
public class AuthMetrics {

    private final MeterRegistry registry;

    public AuthMetrics(MeterRegistry registry) {
        this.registry = registry;
    }

    public void login(String outcome) {
        counter("passkey.logins", "outcome", outcome).increment();
    }

    public void registration(String outcome) {
        counter("passkey.registrations", "outcome", outcome).increment();
    }

    public void rateLimited(String group) {
        counter("passkey.rate.limited", "group", group).increment();
    }

    public void retentionDeleted(String kind, int count) {
        counter("passkey.retention.deleted", "kind", kind).increment(count);
    }

    private Counter counter(String name, String tag, String value) {
        return Counter.builder(name).tag(tag, value).register(registry);
    }
}
