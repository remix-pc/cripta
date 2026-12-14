package io.github.remixpc.cripta.spring;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

/** Loaded only when Spring Security is on the classpath. */
final class SecurityPrincipal {
    private SecurityPrincipal() {
    }

    static String current() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return auth == null || !auth.isAuthenticated() ? null : auth.getName();
    }
}
