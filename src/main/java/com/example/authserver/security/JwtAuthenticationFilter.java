package com.example.authserver.security;

import com.example.authserver.exception.AuthException;
import com.nimbusds.jwt.JWTClaimsSet;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.text.ParseException;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Resolves the caller's identity from a Bearer access token on every request. Validation is
 * purely local (signature + expiry against the RSA public key) - no database round trip.
 */
@Component
@Slf4j
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final String BEARER_PREFIX = "Bearer ";

    private final JwtTokenProvider jwtTokenProvider;

    public JwtAuthenticationFilter(JwtTokenProvider jwtTokenProvider) {
        this.jwtTokenProvider = jwtTokenProvider;
    }

    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request,
                                     @NonNull HttpServletResponse response,
                                     @NonNull FilterChain filterChain) throws ServletException, IOException {
        String header = request.getHeader("Authorization");

        if (header != null && header.startsWith(BEARER_PREFIX)) {
            String token = header.substring(BEARER_PREFIX.length());
            try {
                JWTClaimsSet claims = jwtTokenProvider.validateAndParse(token);
                UsernamePasswordAuthenticationToken authentication = buildAuthentication(claims);
                SecurityContextHolder.getContext().setAuthentication(authentication);
            } catch (AuthException e) {
                log.debug("Rejected access token: {}", e.getMessage());
                SecurityContextHolder.clearContext();
            } catch (ParseException e) {
                log.debug("Malformed access token claims");
                SecurityContextHolder.clearContext();
            }
        }

        filterChain.doFilter(request, response);
    }

    private UsernamePasswordAuthenticationToken buildAuthentication(JWTClaimsSet claims) throws ParseException {
        UUID userId = UUID.fromString(claims.getSubject());
        String email = claims.getStringClaim("email");
        List<String> roles = claims.getStringListClaim("roles");

        List<GrantedAuthority> authorities = roles.stream()
                .map(SimpleGrantedAuthority::new)
                .collect(Collectors.toList());

        JwtPrincipal principal = new JwtPrincipal(userId, email, roles, claims.getExpirationTime().toInstant());
        return new UsernamePasswordAuthenticationToken(principal, null, authorities);
    }
}
