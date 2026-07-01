# Auth Server — Spring Boot JWT Service Spec

## 1. Purpose

A standalone authentication service that:
- Registers and authenticates users (username/email + password).
- Issues signed JWT access tokens and opaque/JWT refresh tokens on successful login.
- Validates access tokens for protected resource access.
- Supports refresh-token rotation and revocation (logout / logout-all).

## 2. Tech Stack

| Concern | Choice |
|---|---|
| Language / Runtime | Java 21, Spring Boot 3.3.x |
| Build | Maven |
| Web | Spring Web (MVC, REST) |
| Security | Spring Security 6 |
| Persistence | Spring Data JPA + H2 (dev/test) + PostgreSQL (prod) |
| JWT library | `com.nimbusds:nimbus-jose-jwt` (or `io.jsonwebtoken:jjwt` — pick one; spec assumes Nimbus for RSA/JWK support) |
| Password hashing | BCrypt (`BCryptPasswordEncoder`) |
| Migrations | Flyway |
| Validation | Jakarta Bean Validation |
| Docs | springdoc-openapi (Swagger UI) |
| Test | JUnit 5, Spring Boot Test, Testcontainers (Postgres) |

## 3. Signing Strategy — RS256

- App generates/holds an RSA key pair (2048-bit minimum). In dev, generate on startup or load from `src/main/resources/keys/`; in prod, load from env-configured PEM files or a secrets manager.
- Access tokens signed with the **private key** (RS256).
- Public key exposed via a JWKS endpoint (`/.well-known/jwks.json`) so other services can validate tokens independently without contacting this service or sharing secrets.
- Support key rotation: each key has a `kid` (key ID); JWKS can publish multiple active public keys during rotation windows.

## 4. Data Model

### `users`
| Column | Type | Notes |
|---|---|---|
| id | UUID PK | |
| email | varchar, unique, not null | login identifier |
| password_hash | varchar, not null | BCrypt |
| roles | varchar[] / join table | e.g. `ROLE_USER`, `ROLE_ADMIN` |
| enabled | boolean, default true | for disable/ban |
| created_at | timestamp | |
| updated_at | timestamp | |

### `refresh_tokens`
| Column | Type | Notes |
|---|---|---|
| id | UUID PK | |
| user_id | UUID FK -> users | |
| token_hash | varchar, unique | store SHA-256 hash, never raw token |
| issued_at | timestamp | |
| expires_at | timestamp | |
| revoked_at | timestamp, nullable | set on logout/rotation |
| replaced_by | UUID, nullable | for rotation chain / reuse detection |
| device_info | varchar, nullable | optional, user-agent/IP for session listing |

## 5. Token Design

### Access Token (JWT, RS256)
- Lifetime: 15 minutes (configurable via `jwt.access-token-ttl`).
- Claims:
  - `sub`: user id
  - `email`
  - `roles`
  - `iat`, `exp`, `iss` (`auth-server`), `jti` (unique id)
  - `kid` in header for key rotation.
- Stateless — validated purely via signature + expiry, no DB lookup required.

### Refresh Token
- Lifetime: 7 days (configurable via `jwt.refresh-token-ttl`).
- Opaque random value (e.g. 256-bit random, base64url-encoded) returned to client; only its SHA-256 hash is persisted in `refresh_tokens`.
- Rotation: every refresh issues a new refresh token and revokes the old one (`replaced_by` chain). Reuse of a revoked token triggers revocation of the entire token family (breach detection) and forces re-login.

## 6. API Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/api/auth/register` | none | Create user, hash password, return 201 |
| POST | `/api/auth/login` | none | Verify credentials, return access + refresh token |
| POST | `/api/auth/refresh` | refresh token (body/cookie) | Rotate refresh token, issue new access token |
| POST | `/api/auth/logout` | refresh token | Revoke the given refresh token |
| POST | `/api/auth/logout-all` | access token | Revoke all refresh tokens for the user |
| GET | `/api/auth/validate` | access token (Bearer) | Introspect token, return claims + validity (for services that can't do local JWKS validation) |
| GET | `/.well-known/jwks.json` | none | Public key set for independent JWT verification |
| GET | `/api/users/me` | access token | Return current user profile (example protected resource) |

### Request/Response sketches

**POST /api/auth/register**
```json
// req
{ "email": "user@example.com", "password": "P@ssw0rd123" }
// 201 res
{ "id": "uuid", "email": "user@example.com" }
```

**POST /api/auth/login**
```json
// req
{ "email": "user@example.com", "password": "P@ssw0rd123" }
// 200 res
{
  "accessToken": "eyJ...",
  "refreshToken": "base64url...",
  "tokenType": "Bearer",
  "expiresIn": 900
}
```

**POST /api/auth/refresh**
```json
// req
{ "refreshToken": "base64url..." }
// 200 res — same shape as login
```

## 7. Security Configuration

- `SecurityFilterChain`:
  - Public: `/api/auth/**`, `/.well-known/jwks.json`, `/swagger-ui/**`, `/v3/api-docs/**`.
  - All other endpoints require a valid Bearer access token.
- Custom `JwtAuthenticationFilter` (OncePerRequestFilter):
  - Extracts `Authorization: Bearer <token>`, validates signature via public key + `exp`, sets `SecurityContext` with authorities from `roles` claim.
- Stateless session (`SessionCreationPolicy.STATELESS`), CSRF disabled (token-based auth, not cookie sessions — unless refresh token is delivered via HttpOnly cookie, in which case CSRF protection is needed for `/api/auth/refresh`).
- Refresh token delivery: recommend HttpOnly, Secure, SameSite=Strict cookie (mitigates XSS token theft) rather than JSON body, though spec supports either — decide per client type (web vs mobile/service).
- Rate limiting on `/api/auth/login` and `/api/auth/register` (e.g. bucket4j) to mitigate brute force.
- Password policy enforced via Bean Validation (`@Size(min=8)`, complexity rule) at registration.

## 8. Error Handling

Centralized `@ControllerAdvice` mapping to a consistent error body:
```json
{ "timestamp": "...", "status": 401, "error": "INVALID_CREDENTIALS", "message": "..." }
```
Key cases: `INVALID_CREDENTIALS` (401), `EMAIL_ALREADY_EXISTS` (409), `TOKEN_EXPIRED` (401), `TOKEN_INVALID` (401), `REFRESH_TOKEN_REUSED` (401, triggers family revocation), `VALIDATION_ERROR` (400).

## 9. Configuration (`application.yml`)

```yaml
jwt:
  issuer: auth-server
  access-token-ttl: PT15M
  refresh-token-ttl: P7D
  private-key-path: classpath:keys/private.pem
  public-key-path: classpath:keys/public.pem
  kid: key-2026-07

spring:
  datasource:
    url: jdbc:postgresql://localhost:5432/authserver
  jpa:
    hibernate:
      ddl-auto: validate
  flyway:
    enabled: true
```

Secrets (DB credentials, key paths) sourced from environment variables in prod, never committed.

## 10. Project Structure

```
src/main/java/com/example/authserver/
├── AuthServerApplication.java
├── config/          SecurityConfig, JwtConfig, OpenApiConfig
├── controller/       AuthController, UserController, JwksController
├── service/          AuthService, TokenService, UserService
├── repository/       UserRepository, RefreshTokenRepository
├── model/entity/      User, RefreshToken
├── model/dto/         RegisterRequest, LoginRequest, TokenResponse, RefreshRequest
├── security/          JwtAuthenticationFilter, JwtTokenProvider
├── exception/         GlobalExceptionHandler, custom exceptions
src/main/resources/
├── application.yml
├── db/migration/      V1__create_users.sql, V2__create_refresh_tokens.sql
├── keys/               private.pem, public.pem (dev only, gitignored)
src/test/java/...       unit + integration tests (Testcontainers)
```

## 11. Testing Plan

- Unit: `JwtTokenProvider` (sign/verify/expiry), `AuthService` (register/login logic, password hashing), rotation/reuse-detection logic.
- Integration (Testcontainers + Postgres): full register → login → access protected endpoint → refresh → logout flow.
- Security tests: expired token rejected, tampered signature rejected, revoked refresh token rejected, reused refresh token revokes family.

## 12. Out of Scope (note for future iterations)

- OAuth2/OIDC federation (Google/GitHub login).
- Multi-tenancy.
- Email verification / password reset flows.
- Admin user-management UI.
