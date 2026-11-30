package com.stegdetect.util;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Utility class for computing SHA-256 cryptographic hashes.
 *
 * SHA-256 (Secure Hash Algorithm 256-bit) produces a fixed-size 256-bit (32-byte)
 * hash value. In digital forensics, it is used to verify evidence integrity:
 * - Any modification to the file changes the hash.
 * - Two files with the same hash are considered identical.
 * - The hash serves as a digital fingerprint for chain-of-custody verification.
 */
public class HashUtil {

    private static final int BUFFER_SIZE = 8192;

    /**
     * Computes the SHA-256 hash of a file.
     *
     * @param filePath the path to the file
     * @return hex-encoded SHA-256 hash string
     * @throws IOException if the file cannot be read
     */
    public static String computeSha256(Path filePath) throws IOException {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (InputStream fis = Files.newInputStream(filePath)) {
                byte[] buffer = new byte[BUFFER_SIZE];
                int bytesRead;
                while ((bytesRead = fis.read(buffer)) != -1) {
                    digest.update(buffer, 0, bytesRead);
                }
            }
            return bytesToHex(digest.digest());
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 is guaranteed to be available in every Java implementation
            throw new RuntimeException("SHA-256 algorithm not available", e);
        }
    }

    /**
     * Converts a byte array to a hexadecimal string.
     */
    private static String bytesToHex(byte[] bytes) {
        StringBuilder hex = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            hex.append(String.format("%02x", b));
        }
        return hex.toString();
    }
}

