package com.scanplume.api.common;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/** Fixed one-minute window per IP on the auth routes. In memory, so it is per instance; use Redis when running several. */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class AuthRateLimit extends OncePerRequestFilter {
    private final Map<String, AtomicInteger> hits = new ConcurrentHashMap<>();
    private final int limit;

    AuthRateLimit(AppProperties props) {
        this.limit = props.authRequestsPerMinute();
    }

    @Scheduled(fixedRate = 60_000)
    void reset() {
        hits.clear();
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest r) {
        String uri = r.getRequestURI();
        return !(uri.startsWith("/api/v1/auth/") || uri.equals("/api/v1/me/password")) || "OPTIONS".equals(r.getMethod());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        if (hits.computeIfAbsent(req.getRemoteAddr(), k -> new AtomicInteger()).incrementAndGet() > limit) {
            res.setStatus(429);
            res.setHeader("Retry-After", "60");
            res.setContentType("application/json");
            res.getWriter().write("{\"code\":\"TOO_MANY_REQUESTS\",\"message\":\"Too many tries. Wait a minute and try again.\"}");
            return;
        }
        chain.doFilter(req, res);
    }
}
