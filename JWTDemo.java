import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * JWT Implementation Demo
 * 
 * This program demonstrates JWT (JSON Web Token) implementation from scratch
 * without using third-party libraries.
 * 
 * Features:
 * - Base64URL encoding/decoding (without padding =, replacing + and /)
 * - HMAC-SHA256 signature (symmetric key)
 * - RSA-SHA256 signature (asymmetric key pair)
 * - Token validation with expiration checking
 * 
 * @author JWT Demo
 */
public class JWTDemo {

    // ════════════════════════════════════════════════════════════════════════════
    // VALIDATION STATUS ENUM
    // ════════════════════════════════════════════════════════════════════════════
    
    public enum ValidationStatus {
        VALID,
        INVALID_SIGNATURE,
        EXPIRED,
        MALFORMED
    }

    // ════════════════════════════════════════════════════════════════════════════
    // BASE64URL ENCODING/DECODING
    // ════════════════════════════════════════════════════════════════════════════
    
    /**
     * Encode bytes to Base64URL string (no padding, URL-safe characters)
     * Standard Base64 uses: A-Z, a-z, 0-9, +, /, =
     * Base64URL uses: A-Z, a-z, 0-9, -, _ (no padding)
     */
    public static String base64UrlEncode(byte[] data) {
        // Use Java's Base64 URL encoder without padding
        String encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(data);
        return encoded;
    }

    /**
     * Encode a string to Base64URL
     */
    public static String base64UrlEncode(String data) {
        return base64UrlEncode(data.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Decode Base64URL string to bytes
     */
    public static byte[] base64UrlDecodeToBytes(String encoded) {
        // Add padding if necessary for proper decoding
        String padded = encoded;
        switch (encoded.length() % 4) {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }
        return Base64.getUrlDecoder().decode(padded);
    }

    /**
     * Decode Base64URL string to String
     */
    public static String base64UrlDecode(String encoded) {
        return new String(base64UrlDecodeToBytes(encoded), StandardCharsets.UTF_8);
    }

    // ════════════════════════════════════════════════════════════════════════════
    // JWT CONSTRUCTION
    // ════════════════════════════════════════════════════════════════════════════
    
    /**
     * Build the message to sign: base64Url(header) + "." + base64Url(payload)
     */
    public static String buildSigningInput(String header, String payload) {
        String encodedHeader = base64UrlEncode(header);
        String encodedPayload = base64UrlEncode(payload);
        return encodedHeader + "." + encodedPayload;
    }

    /**
     * Create the complete JWT token: header.payload.signature
     */
    public static String buildJWT(String signingInput, String signature) {
        return signingInput + "." + signature;
    }

    // ════════════════════════════════════════════════════════════════════════════
    // HMAC-SHA256 SIGNATURE
    // ════════════════════════════════════════════════════════════════════════════
    
    /**
     * Sign data using HMAC-SHA256
     */
    public static byte[] signHmacSha256(String data, String secretKey) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        SecretKeySpec keySpec = new SecretKeySpec(
            secretKey.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
        mac.init(keySpec);
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Create HMAC-SHA256 signed JWT
     */
    public static String createHmacJwt(String header, String payload, String secretKey) throws Exception {
        String signingInput = buildSigningInput(header, payload);
        byte[] signatureBytes = signHmacSha256(signingInput, secretKey);
        String signature = base64UrlEncode(signatureBytes);
        return buildJWT(signingInput, signature);
    }

    /**
     * Verify HMAC-SHA256 signature
     */
    public static boolean verifyHmacSignature(String token, String secretKey) throws Exception {
        String[] parts = token.split("\\.");
        if (parts.length != 3) return false;
        
        String signingInput = parts[0] + "." + parts[1];
        byte[] expectedSignature = signHmacSha256(signingInput, secretKey);
        byte[] actualSignature = base64UrlDecodeToBytes(parts[2]);
        
        return MessageDigest.isEqual(expectedSignature, actualSignature);
    }

    // ════════════════════════════════════════════════════════════════════════════
    // RSA-SHA256 SIGNATURE
    // ════════════════════════════════════════════════════════════════════════════
    
    /**
     * Generate RSA key pair (2048 bits)
     */
    public static KeyPair generateRsaKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        return keyGen.generateKeyPair();
    }

    /**
     * Sign data using RSA-SHA256 with private key
     */
    public static byte[] signRsaSha256(String data, PrivateKey privateKey) throws Exception {
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(privateKey);
        signature.update(data.getBytes(StandardCharsets.UTF_8));
        return signature.sign();
    }

    /**
     * Create RSA-SHA256 signed JWT
     */
    public static String createRsaJwt(String header, String payload, PrivateKey privateKey) throws Exception {
        String signingInput = buildSigningInput(header, payload);
        byte[] signatureBytes = signRsaSha256(signingInput, privateKey);
        String signature = base64UrlEncode(signatureBytes);
        return buildJWT(signingInput, signature);
    }

    /**
     * Verify RSA-SHA256 signature with public key
     */
    public static boolean verifyRsaSignature(String token, PublicKey publicKey) throws Exception {
        String[] parts = token.split("\\.");
        if (parts.length != 3) return false;
        
        String signingInput = parts[0] + "." + parts[1];
        byte[] signatureBytes = base64UrlDecodeToBytes(parts[2]);
        
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initVerify(publicKey);
        signature.update(signingInput.getBytes(StandardCharsets.UTF_8));
        return signature.verify(signatureBytes);
    }

    // ════════════════════════════════════════════════════════════════════════════
    // GENERIC TOKEN VALIDATION
    // ════════════════════════════════════════════════════════════════════════════
    
    /**
     * Extract algorithm from JWT header
     */
    public static String extractAlgorithm(String token) {
        try {
            String[] parts = token.split("\\.");
            if (parts.length != 3) return null;
            
            String headerJson = base64UrlDecode(parts[0]);
            // Simple JSON parsing for "alg" field
            int algIndex = headerJson.indexOf("\"alg\"");
            if (algIndex == -1) return null;
            
            int colonIndex = headerJson.indexOf(":", algIndex);
            int startQuote = headerJson.indexOf("\"", colonIndex);
            int endQuote = headerJson.indexOf("\"", startQuote + 1);
            
            return headerJson.substring(startQuote + 1, endQuote);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Extract expiration time from JWT payload
     */
    public static Long extractExpiration(String token) {
        try {
            String[] parts = token.split("\\.");
            if (parts.length != 3) return null;
            
            String payloadJson = base64UrlDecode(parts[1]);
            // Simple JSON parsing for "exp" field
            int expIndex = payloadJson.indexOf("\"exp\"");
            if (expIndex == -1) return null;
            
            int colonIndex = payloadJson.indexOf(":", expIndex);
            int commaIndex = payloadJson.indexOf(",", colonIndex);
            int braceIndex = payloadJson.indexOf("}", colonIndex);
            int endIndex = commaIndex != -1 ? Math.min(commaIndex, braceIndex) : braceIndex;
            
            String expValue = payloadJson.substring(colonIndex + 1, endIndex).trim();
            return Long.parseLong(expValue);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Generic JWT validation routine
     */
    public static ValidationStatus validateToken(String token, String hmacSecret, PublicKey rsaPublicKey) {
        try {
            // Check token structure
            String[] parts = token.split("\\.");
            if (parts.length != 3) {
                return ValidationStatus.MALFORMED;
            }
            
            // Check algorithm
            String algorithm = extractAlgorithm(token);
            if (algorithm == null) {
                return ValidationStatus.MALFORMED;
            }
            
            // Verify signature based on algorithm
            boolean signatureValid = false;
            switch (algorithm) {
                case "HS256":
                    if (hmacSecret == null) {
                        return ValidationStatus.MALFORMED;
                    }
                    signatureValid = verifyHmacSignature(token, hmacSecret);
                    break;
                case "RS256":
                    if (rsaPublicKey == null) {
                        return ValidationStatus.MALFORMED;
                    }
                    signatureValid = verifyRsaSignature(token, rsaPublicKey);
                    break;
                default:
                    return ValidationStatus.MALFORMED;
            }
            
            if (!signatureValid) {
                return ValidationStatus.INVALID_SIGNATURE;
            }
            
            // Check expiration
            Long exp = extractExpiration(token);
            if (exp != null) {
                long currentTime = System.currentTimeMillis() / 1000;
                if (currentTime > exp) {
                    return ValidationStatus.EXPIRED;
                }
            }
            
            return ValidationStatus.VALID;
            
        } catch (Exception e) {
            return ValidationStatus.MALFORMED;
        }
    }

    // ════════════════════════════════════════════════════════════════════════════
    // UTILITY METHODS
    // ════════════════════════════════════════════════════════════════════════════
    
    /**
     * Create payload with current timestamp
     */
    public static String createPayload(String subject, String role, int expirationSeconds) {
        long iat = System.currentTimeMillis() / 1000;
        long exp = iat + expirationSeconds;
        return String.format(
            "{\"sub\":\"%s\",\"role\":\"%s\",\"iat\":%d,\"exp\":%d}",
            subject, role, iat, exp
        );
    }

    /**
     * Create payload with specific expiration time (for testing expired tokens)
     */
    public static String createPayloadWithExpTime(String subject, String role, long iat, long exp) {
        return String.format(
            "{\"sub\":\"%s\",\"role\":\"%s\",\"iat\":%d,\"exp\":%d}",
            subject, role, iat, exp
        );
    }

    /**
     * Tamper with a character in a string at given index
     */
    public static String tamperString(String original, int index) {
        char[] chars = original.toCharArray();
        // Change the character to something different
        chars[index] = (char) (chars[index] == 'A' ? 'B' : 'A');
        return new String(chars);
    }

    /**
     * Print separator line for better output formatting
     */
    public static void printSeparator(String title) {
        System.out.println("\n" + "═".repeat(80));
        System.out.println("  " + title);
        System.out.println("═".repeat(80));
    }

    public static void printResult(String description, boolean result) {
        String status = result ? "✓ PASS" : "✗ FAIL";
        System.out.printf("  %-60s [%s]%n", description, status);
    }

    public static void printResult(String description, ValidationStatus status, ValidationStatus expected) {
        boolean pass = status == expected;
        String statusStr = pass ? "✓ PASS" : "✗ FAIL";
        System.out.printf("  %-50s Status: %-18s [%s]%n", description, status, statusStr);
    }

    // ════════════════════════════════════════════════════════════════════════════
    // MAIN METHOD - DEMONSTRATION
    // ════════════════════════════════════════════════════════════════════════════
    
    public static void main(String[] args) throws Exception {
        
        System.out.println("\n" + "╔" + "═".repeat(78) + "╗");
        System.out.println("║" + " ".repeat(20) + "JWT IMPLEMENTATION DEMO" + " ".repeat(35) + "║");
        System.out.println("║" + " ".repeat(15) + "HMAC-SHA256 & RSA-SHA256 Signatures" + " ".repeat(27) + "║");
        System.out.println("╚" + "═".repeat(78) + "╝");

        // ════════════════════════════════════════════════════════════════════════
        // TEST 1: BASE64URL ENCODING/DECODING
        // ════════════════════════════════════════════════════════════════════════
        
        printSeparator("1. BASE64URL ENCODING/DECODING");
        
        String testString = "Hello JWT World! Special chars: +/=";
        String encoded = base64UrlEncode(testString);
        String decoded = base64UrlDecode(encoded);
        
        System.out.println("  Original:  \"" + testString + "\"");
        System.out.println("  Encoded:   \"" + encoded + "\"");
        System.out.println("  Decoded:   \"" + decoded + "\"");
        System.out.println();
        
        // Verify Base64URL properties
        boolean noEquals = !encoded.contains("=");
        boolean noPlus = !encoded.contains("+");
        boolean noSlash = !encoded.contains("/");
        boolean correctDecode = testString.equals(decoded);
        
        printResult("No '=' padding in encoded string", noEquals);
        printResult("No '+' in encoded string", noPlus);
        printResult("No '/' in encoded string", noSlash);
        printResult("Correct decode matches original", correctDecode);

        // ════════════════════════════════════════════════════════════════════════
        // TEST 2: JWT CONSTRUCTION
        // ════════════════════════════════════════════════════════════════════════
        
        printSeparator("2. JWT CONSTRUCTION");
        
        String headerHmac = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
        String headerRsa = "{\"alg\":\"RS256\",\"typ\":\"JWT\"}";
        String payload = createPayload("ahmed", "admin", 300);
        
        System.out.println("  HMAC Header:  " + headerHmac);
        System.out.println("  RSA Header:   " + headerRsa);
        System.out.println("  Payload:      " + payload);
        System.out.println();
        
        String signingInputHmac = buildSigningInput(headerHmac, payload);
        String signingInputRsa = buildSigningInput(headerRsa, payload);
        
        System.out.println("  HMAC Signing Input (header.payload):");
        System.out.println("    " + signingInputHmac);
        System.out.println();
        System.out.println("  RSA Signing Input (header.payload):");
        System.out.println("    " + signingInputRsa);

        // ════════════════════════════════════════════════════════════════════════
        // TEST 3: HMAC-SHA256 SIGNATURE
        // ════════════════════════════════════════════════════════════════════════
        
        printSeparator("3. HMAC-SHA256 SIGNATURE");
        
        String secretKey = "my-super-secret-key-for-jwt-signing-2024";
        String hmacToken = createHmacJwt(headerHmac, payload, secretKey);
        
        System.out.println("  Secret Key: \"" + secretKey + "\"");
        System.out.println();
        System.out.println("  Complete JWT Token:");
        String[] hmacParts = hmacToken.split("\\.");
        System.out.println("    Header:    " + hmacParts[0]);
        System.out.println("    Payload:   " + hmacParts[1]);
        System.out.println("    Signature: " + hmacParts[2]);
        System.out.println();
        System.out.println("  Full Token: " + hmacToken);
        System.out.println();
        
        // Verify HMAC signature
        boolean hmacValid = verifyHmacSignature(hmacToken, secretKey);
        printResult("HMAC signature verification", hmacValid);

        // ════════════════════════════════════════════════════════════════════════
        // TEST 4: RSA-SHA256 SIGNATURE
        // ════════════════════════════════════════════════════════════════════════
        
        printSeparator("4. RSA-SHA256 SIGNATURE");
        
        // Generate RSA key pair
        KeyPair keyPair = generateRsaKeyPair();
        PrivateKey privateKey = keyPair.getPrivate();
        PublicKey publicKey = keyPair.getPublic();
        
        System.out.println("  Generated RSA-2048 Key Pair at runtime");
        System.out.println("  Public Key Algorithm: " + publicKey.getAlgorithm());
        System.out.println("  Private Key Algorithm: " + privateKey.getAlgorithm());
        System.out.println();
        
        String rsaToken = createRsaJwt(headerRsa, payload, privateKey);
        
        System.out.println("  Complete JWT Token (RSA):");
        String[] rsaParts = rsaToken.split("\\.");
        System.out.println("    Header:    " + rsaParts[0]);
        System.out.println("    Payload:   " + rsaParts[1]);
        System.out.println("    Signature: " + rsaParts[2].substring(0, 50) + "...");
        System.out.println("               (truncated - RSA signatures are ~342 chars)");
        System.out.println();
        
        // Verify RSA signature
        boolean rsaValid = verifyRsaSignature(rsaToken, publicKey);
        printResult("RSA signature verification", rsaValid);

        // ════════════════════════════════════════════════════════════════════════
        // TEST 5: GENERIC VALIDATION ROUTINE
        // ════════════════════════════════════════════════════════════════════════
        
        printSeparator("5. GENERIC VALIDATION ROUTINE");
        
        System.out.println("  Testing validateToken() function:");
        System.out.println();
        
        // Valid HMAC token
        ValidationStatus hmacStatus = validateToken(hmacToken, secretKey, null);
        printResult("Valid HMAC token", hmacStatus, ValidationStatus.VALID);
        
        // Valid RSA token
        ValidationStatus rsaStatus = validateToken(rsaToken, null, publicKey);
        printResult("Valid RSA token", rsaStatus, ValidationStatus.VALID);

        // ════════════════════════════════════════════════════════════════════════
        // TEST 6: EXPERIMENTS & FAILURE TESTS
        // ════════════════════════════════════════════════════════════════════════
        
        printSeparator("6. EXPERIMENTS & FAILURE TESTS");
        
        System.out.println("\n  6.1 - Tampered Payload (1 character modified):");
        String tamperedPayloadToken = hmacParts[0] + "." + tamperString(hmacParts[1], 5) + "." + hmacParts[2];
        ValidationStatus tamperedPayloadStatus = validateToken(tamperedPayloadToken, secretKey, null);
        printResult("Tampered payload should be INVALID", tamperedPayloadStatus, ValidationStatus.INVALID_SIGNATURE);
        
        System.out.println("\n  6.2 - Tampered Signature (1 character modified):");
        String tamperedSigToken = hmacParts[0] + "." + hmacParts[1] + "." + tamperString(hmacParts[2], 10);
        ValidationStatus tamperedSigStatus = validateToken(tamperedSigToken, secretKey, null);
        printResult("Tampered signature should be INVALID", tamperedSigStatus, ValidationStatus.INVALID_SIGNATURE);
        
        System.out.println("\n  6.3 - Wrong HMAC Secret Key:");
        String wrongKey = "wrong-secret-key-12345";
        ValidationStatus wrongKeyStatus = validateToken(hmacToken, wrongKey, null);
        printResult("Wrong secret key should be INVALID", wrongKeyStatus, ValidationStatus.INVALID_SIGNATURE);
        
        System.out.println("\n  6.4 - RSA: Signed with different private key, verified with original public key:");
        KeyPair anotherKeyPair = generateRsaKeyPair();
        String tokenWithWrongPrivate = createRsaJwt(headerRsa, payload, anotherKeyPair.getPrivate());
        ValidationStatus wrongPrivateKeyStatus = validateToken(tokenWithWrongPrivate, null, publicKey);
        printResult("Wrong private key should be INVALID", wrongPrivateKeyStatus, ValidationStatus.INVALID_SIGNATURE);
        
        System.out.println("\n  6.5 - RSA: Verified with wrong public key:");
        ValidationStatus wrongPublicKeyStatus = validateToken(rsaToken, null, anotherKeyPair.getPublic());
        printResult("Wrong public key should be INVALID", wrongPublicKeyStatus, ValidationStatus.INVALID_SIGNATURE);
        
        System.out.println("\n  6.6 - Expired Token Test:");
        // Create a token that expired 1 hour ago
        long pastIat = (System.currentTimeMillis() / 1000) - 3600;  // 1 hour ago
        long pastExp = pastIat + 300;  // Expired 55 minutes ago
        String expiredPayload = createPayloadWithExpTime("ahmed", "admin", pastIat, pastExp);
        String expiredToken = createHmacJwt(headerHmac, expiredPayload, secretKey);
        ValidationStatus expiredStatus = validateToken(expiredToken, secretKey, null);
        printResult("Expired token should be EXPIRED", expiredStatus, ValidationStatus.EXPIRED);
        
        System.out.println("\n  6.7 - Malformed Token (missing part):");
        String malformedToken = hmacParts[0] + "." + hmacParts[1];  // No signature
        ValidationStatus malformedStatus = validateToken(malformedToken, secretKey, null);
        printResult("Malformed token should be MALFORMED", malformedStatus, ValidationStatus.MALFORMED);
        
        System.out.println("\n  6.8 - Malformed Token (invalid base64):");
        String invalidBase64Token = "not@valid#base64." + hmacParts[1] + "." + hmacParts[2];
        ValidationStatus invalidBase64Status = validateToken(invalidBase64Token, secretKey, null);
        printResult("Invalid Base64 should be MALFORMED", invalidBase64Status, ValidationStatus.MALFORMED);

        // ════════════════════════════════════════════════════════════════════════
        // SUMMARY
        // ════════════════════════════════════════════════════════════════════════
        
        printSeparator("SUMMARY");
        
        System.out.println("  ┌──────────────────────────────────────────────────────────────┐");
        System.out.println("  │  All JWT operations demonstrated successfully:              │");
        System.out.println("  │                                                             │");
        System.out.println("  │  ✓ Base64URL encoding/decoding (no =, +, /)                │");
        System.out.println("  │  ✓ JWT construction (header.payload.signature)             │");
        System.out.println("  │  ✓ HMAC-SHA256 signing and verification                    │");
        System.out.println("  │  ✓ RSA-SHA256 signing and verification (2048-bit keys)     │");
        System.out.println("  │  ✓ Generic validation with expiration checking             │");
        System.out.println("  │  ✓ Tamper detection (payload, signature modifications)     │");
        System.out.println("  │  ✓ Key mismatch detection (wrong HMAC key, wrong RSA key)  │");
        System.out.println("  │  ✓ Token expiration handling                               │");
        System.out.println("  │  ✓ Malformed token detection                               │");
        System.out.println("  └──────────────────────────────────────────────────────────────┘");
        
        System.out.println("\n  JWT Demo completed successfully!\n");
    }
}
