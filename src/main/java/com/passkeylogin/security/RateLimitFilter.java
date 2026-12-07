package com.passkeylogin.security;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.passkeylogin.observability.AuthMetrics;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.ConsumptionProbe;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.HexFormat;
import java.util.concurrent.TimeUnit;

/**
 * Token-bucket limits per client and endpoint group. Clients are keyed by an HMAC of their IP
 * under a per-process random key, so raw IPs are never kept, not even in memory.
 * Buckets are per instance: N replicas allow up to N times the limit (see the threat model).
 */
public class RateLimitFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(RateLimitFilter.class);

    enum Group { CEREMONY, EXPORT, API }

    private final RateLimitProperties limits;
    private final AuthMetrics metrics;
    private final Cache<String, Bucket> buckets = Caffeine.newBuilder()
            .maximumSize(100_000)
            .expireAfterAccess(1, TimeUnit.HOURS)
            .build();
    private final SecretKeySpec hmacKey;

    public RateLimitFilter(RateLimitProperties limits, AuthMetrics metrics) {
        this.limits = limits;
        this.metrics = metrics;
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        this.hmacKey = new SecretKeySpec(key, "HmacSHA256");
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !request.getRequestURI().startsWith("/api/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Group group = groupOf(request);
        Bucket bucket = buckets.get(group + ":" + clientKey(request.getRemoteAddr()), k -> newBucket(group));
        ConsumptionProbe probe = bucket.tryConsumeAndReturnRemaining(1);
        if (probe.isConsumed()) {
            chain.doFilter(request, response);
            return;
        }
        long retryAfter = Math.max(1, TimeUnit.NANOSECONDS.toSeconds(probe.getNanosToWaitForRefill()));
        log.info("rate limit exceeded: group={}", group);
        metrics.rateLimited(group.name().toLowerCase());
        response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
        response.setHeader("Retry-After", Long.toString(retryAfter));
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        response.getWriter().write("{\"status\":429,\"title\":\"Too Many Requests\",\"code\":\"rate_limited\"}");
    }

    static Group groupOf(HttpServletRequest request) {
        String path = request.getRequestURI();
        if (path.startsWith("/api/webauthn/")) {
            return Group.CEREMONY;
        }
        if (path.equals("/api/account/export")) {
            return Group.EXPORT;
        }
        return Group.API;
    }

    private Bucket newBucket(Group group) {
        Bandwidth bandwidth = switch (group) {
            case CEREMONY -> perPeriod(limits.ceremonyPerMinute(), Duration.ofMinutes(1));
            case EXPORT -> perPeriod(limits.exportPerHour(), Duration.ofHours(1));
            case API -> perPeriod(limits.apiPerMinute(), Duration.ofMinutes(1));
        };
        return Bucket.builder().addLimit(bandwidth).build();
    }

    private static Bandwidth perPeriod(long capacity, Duration period) {
        return Bandwidth.builder().capacity(capacity).refillGreedy(capacity, period).build();
    }

    private String clientKey(String ip) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(hmacKey);
            return HexFormat.of().formatHex(mac.doFinal(String.valueOf(ip).getBytes(StandardCharsets.UTF_8)), 0, 16);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
