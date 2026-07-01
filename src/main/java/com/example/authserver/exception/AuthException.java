package com.example.authserver.exception;

import org.springframework.http.HttpStatus;

public class AuthException extends RuntimeException {

    private final String errorCode;
    private final HttpStatus status;

    public AuthException(String errorCode, HttpStatus status, String message) {
        super(message);
        this.errorCode = errorCode;
        this.status = status;
    }

    public String getErrorCode() {
        return errorCode;
    }

    public HttpStatus getStatus() {
        return status;
    }

    public static AuthException emailAlreadyExists(String email) {
        return new AuthException("EMAIL_ALREADY_EXISTS", HttpStatus.CONFLICT, "An account with email '" + email + "' already exists");
    }

    public static AuthException invalidCredentials() {
        return new AuthException("INVALID_CREDENTIALS", HttpStatus.UNAUTHORIZED, "Invalid email or password");
    }

    public static AuthException tokenExpired() {
        return new AuthException("TOKEN_EXPIRED", HttpStatus.UNAUTHORIZED, "Token has expired");
    }

    public static AuthException tokenInvalid() {
        return new AuthException("TOKEN_INVALID", HttpStatus.UNAUTHORIZED, "Token is invalid");
    }

    public static AuthException refreshTokenReused() {
        return new AuthException("REFRESH_TOKEN_REUSED", HttpStatus.UNAUTHORIZED,
                "Refresh token reuse detected; all sessions for this token family have been revoked");
    }

    public static AuthException userNotFound() {
        return new AuthException("USER_NOT_FOUND", HttpStatus.NOT_FOUND, "User not found");
    }
}
