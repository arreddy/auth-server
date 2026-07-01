package com.example.authserver.security;

import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

/** Holds the RSA key pair used to sign (private) and verify/publish (public) access tokens, tagged with a key id for rotation. */
public record RsaKeyMaterial(RSAPrivateKey privateKey, RSAPublicKey publicKey, String kid) {
}
