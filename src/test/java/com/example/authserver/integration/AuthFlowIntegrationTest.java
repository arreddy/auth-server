package com.example.authserver.integration;

import com.example.authserver.model.dto.*;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

@Testcontainers
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AuthFlowIntegrationTest {

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("authserver")
            .withUsername("authserver")
            .withPassword("authserver");

    @DynamicPropertySource
    static void datasourceProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("spring.datasource.driver-class-name", () -> "org.postgresql.Driver");
    }

    @LocalServerPort
    private int port;

    @Autowired
    private TestRestTemplate restTemplate;

    private String url(String path) {
        return "http://localhost:" + port + path;
    }

    private String uniqueEmail() {
        return "user-" + UUID.randomUUID() + "@example.com";
    }

    private TokenResponse registerAndLogin(String email, String password) {
        restTemplate.postForEntity(url("/api/auth/register"), new RegisterRequest(email, password), RegisterResponse.class);
        ResponseEntity<TokenResponse> login = restTemplate.postForEntity(
                url("/api/auth/login"), new LoginRequest(email, password), TokenResponse.class);
        assertThat(login.getStatusCode()).isEqualTo(HttpStatus.OK);
        return login.getBody();
    }

    private HttpEntity<Void> bearer(String accessToken) {
        HttpHeaders headers = new HttpHeaders();
        headers.setBearerAuth(accessToken);
        return new HttpEntity<>(headers);
    }

    @Test
    void registerThenLoginThenAccessProtectedResource() {
        String email = uniqueEmail();
        TokenResponse tokens = registerAndLogin(email, "P@ssw0rd123");

        assertThat(tokens.accessToken()).isNotBlank();
        assertThat(tokens.refreshToken()).isNotBlank();
        assertThat(tokens.tokenType()).isEqualTo("Bearer");

        ResponseEntity<UserProfileResponse> me = restTemplate.exchange(
                url("/api/users/me"), org.springframework.http.HttpMethod.GET, bearer(tokens.accessToken()), UserProfileResponse.class);

        assertThat(me.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(me.getBody().email()).isEqualTo(email);
        assertThat(me.getBody().roles()).contains("ROLE_USER");
    }

    @Test
    void protectedResourceRejectsMissingOrInvalidToken() {
        ResponseEntity<String> noToken = restTemplate.getForEntity(url("/api/users/me"), String.class);
        assertThat(noToken.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);

        ResponseEntity<String> badToken = restTemplate.exchange(
                url("/api/users/me"), org.springframework.http.HttpMethod.GET, bearer("not-a-real-jwt"), String.class);
        assertThat(badToken.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void duplicateRegistrationIsRejected() {
        String email = uniqueEmail();
        restTemplate.postForEntity(url("/api/auth/register"), new RegisterRequest(email, "P@ssw0rd123"), RegisterResponse.class);

        ResponseEntity<Map> second = restTemplate.postForEntity(
                url("/api/auth/register"), new RegisterRequest(email, "P@ssw0rd123"), Map.class);

        assertThat(second.getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
        assertThat(second.getBody().get("error")).isEqualTo("EMAIL_ALREADY_EXISTS");
    }

    @Test
    void loginWithWrongPasswordIsRejected() {
        String email = uniqueEmail();
        restTemplate.postForEntity(url("/api/auth/register"), new RegisterRequest(email, "P@ssw0rd123"), RegisterResponse.class);

        ResponseEntity<Map> response = restTemplate.postForEntity(
                url("/api/auth/login"), new LoginRequest(email, "wrong-password"), Map.class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void refreshRotatesTokenAndOldTokenReuseRevokesFamily() {
        TokenResponse initial = registerAndLogin(uniqueEmail(), "P@ssw0rd123");

        ResponseEntity<TokenResponse> refreshed = restTemplate.postForEntity(
                url("/api/auth/refresh"), new RefreshRequest(initial.refreshToken()), TokenResponse.class);
        assertThat(refreshed.getStatusCode()).isEqualTo(HttpStatus.OK);
        TokenResponse rotated = refreshed.getBody();
        assertThat(rotated.refreshToken()).isNotEqualTo(initial.refreshToken());

        // Reusing the now-revoked original refresh token must be rejected and must
        // also invalidate the token that replaced it (whole family compromised).
        ResponseEntity<Map> reuseAttempt = restTemplate.postForEntity(
                url("/api/auth/refresh"), new RefreshRequest(initial.refreshToken()), Map.class);
        assertThat(reuseAttempt.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(reuseAttempt.getBody().get("error")).isEqualTo("REFRESH_TOKEN_REUSED");

        ResponseEntity<Map> rotatedNowRevoked = restTemplate.postForEntity(
                url("/api/auth/refresh"), new RefreshRequest(rotated.refreshToken()), Map.class);
        assertThat(rotatedNowRevoked.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void logoutRevokesRefreshToken() {
        TokenResponse tokens = registerAndLogin(uniqueEmail(), "P@ssw0rd123");

        ResponseEntity<Void> logout = restTemplate.postForEntity(
                url("/api/auth/logout"), new RefreshRequest(tokens.refreshToken()), Void.class);
        assertThat(logout.getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);

        ResponseEntity<Map> refreshAfterLogout = restTemplate.postForEntity(
                url("/api/auth/refresh"), new RefreshRequest(tokens.refreshToken()), Map.class);
        assertThat(refreshAfterLogout.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void jwksEndpointExposesPublicSigningKey() {
        ResponseEntity<Map> jwks = restTemplate.getForEntity(url("/.well-known/jwks.json"), Map.class);
        assertThat(jwks.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(jwks.getBody()).containsKey("keys");
    }
}
