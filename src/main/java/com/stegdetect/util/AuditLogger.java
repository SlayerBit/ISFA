package com.stegdetect.util;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

/**
 * Structured, tamper-evident hash-chained forensic audit logging utility.
 *
 * Each log entry includes a SHA-256 chain hash computed over (prevHash + "|" + payload),
 * allowing `verify-case` to detect accidental corruption or unlogged edits to the log file.
 *
 * Academic Forensics Notice:
 * Local hash-chaining provides tamper-evidence against casual edits, NOT independent
 * cryptographic non-repudiation (which requires an external HSM/PKI signing key).
 */
public class AuditLogger {

    public static final String OP_CASE_CREATED = "CASE_CREATED";
    public static final String OP_EVIDENCE_REGISTERED = "EVIDENCE_REGISTERED";
    public static final String OP_HASH_CALCULATED = "HASH_CALCULATED";
    public static final String OP_EVIDENCE_COPIED = "EVIDENCE_COPIED";
    public static final String OP_HASH_VERIFIED = "HASH_VERIFIED";
    public static final String OP_METADATA_EXTRACTED = "METADATA_EXTRACTED";
    public static final String OP_ENTROPY_ANALYZED = "ENTROPY_ANALYZED";
    public static final String OP_LSB_ANALYZED = "LSB_ANALYZED";
    public static final String OP_JPEG_ANALYZED = "JPEG_ANALYZED";
    public static final String OP_FINDINGS_GENERATED = "FINDINGS_GENERATED";
    public static final String OP_REPORT_GENERATED = "REPORT_GENERATED";
    public static final String OP_ERROR = "ERROR";

    public static final String GENESIS_HASH = "0".repeat(64);
    private static final DateTimeFormatter ISO_FMT = DateTimeFormatter.ISO_OFFSET_DATE_TIME;
    private final Path logFile;
    private String lastHash = GENESIS_HASH;

    public AuditLogger(Path caseDirectory) throws IOException {
        this.logFile = caseDirectory.resolve("audit_log.txt");
        if (!Files.exists(logFile)) {
            Files.createDirectories(logFile.getParent());
            Files.createFile(logFile);
            appendRaw("================================================================================");
            appendRaw("                       STEGDETECT FORENSIC AUDIT LOG");
            appendRaw("  Academic Forensic Demonstration — Hash-chained local tamper-evident log");
            appendRaw("  Log Initialized: " + OffsetDateTime.now().format(ISO_FMT));
            appendRaw("================================================================================");
        } else {
            recoverLastHash();
        }
    }

    private void recoverLastHash() throws IOException {
        List<String> lines = Files.readAllLines(logFile, StandardCharsets.UTF_8);
        for (int i = lines.size() - 1; i >= 0; i--) {
            String line = lines.get(i);
            int idx = line.indexOf("[HASH:");
            if (idx != -1) {
                int end = line.indexOf(']', idx);
                if (end > idx + 6) {
                    lastHash = line.substring(idx + 6, end).trim();
                    return;
                }
            }
        }
        lastHash = GENESIS_HASH;
    }

    public synchronized void log(String operationCode, String message) throws IOException {
        String timestamp = OffsetDateTime.now().format(ISO_FMT);
        String sanitizedMsg = message == null ? "" : message.replace("\n", " ").replace("\r", " ");
        String payload = String.format("[%s] [%-20s] %s", timestamp, operationCode, sanitizedMsg);
        String nextHash = sha256Hex(lastHash + "|" + payload);
        String entry = payload + " [PREV:" + lastHash + "] [HASH:" + nextHash + "]";
        appendRaw(entry);
        lastHash = nextHash;
    }

    public synchronized void logError(String operationCode, String errorMessage, Throwable t) {
        try {
            String detail = (t != null)
                    ? (errorMessage + " -> " + t.getClass().getSimpleName() + ": " + t.getMessage())
                    : errorMessage;
            log(OP_ERROR, "[" + operationCode + "] " + detail);
        } catch (IOException ignored) {
            // Best-effort error logging
        }
    }

    public static boolean verifyLogIntegrity(Path logPath) throws IOException {
        if (!Files.exists(logPath)) return false;
        List<String> lines = Files.readAllLines(logPath, StandardCharsets.UTF_8);
        String expectedPrev = GENESIS_HASH;
        int verifiedEntries = 0;

        for (String line : lines) {
            int prevIdx = line.indexOf(" [PREV:");
            int hashIdx = line.indexOf(" [HASH:");
            if (prevIdx == -1 || hashIdx == -1) continue;
            if (hashIdx <= prevIdx) return false;
            if (prevIdx + 7 + 64 > line.length() || hashIdx + 7 + 64 > line.length()) {
                return false;
            }

            String payload = line.substring(0, prevIdx);
            String recordedPrev = line.substring(prevIdx + 7, prevIdx + 7 + 64);
            String recordedHash = line.substring(hashIdx + 7, hashIdx + 7 + 64);
            if (!recordedPrev.matches("^[0-9a-f]{64}$") || !recordedHash.matches("^[0-9a-f]{64}$")) {
                return false;
            }

            if (!expectedPrev.equals(recordedPrev)) return false;
            String computedHash = sha256Hex(recordedPrev + "|" + payload);
            if (!computedHash.equals(recordedHash)) return false;

            expectedPrev = recordedHash;
            verifiedEntries++;
        }
        return verifiedEntries > 0;
    }

    public static String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] bytes = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(bytes.length * 2);
            for (byte b : bytes) hex.append(String.format("%02x", b));
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 unavailable", e);
        }
    }

    private void appendRaw(String line) throws IOException {
        Files.writeString(logFile, line + System.lineSeparator(),
                StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }

    public Path getLogFile() { return logFile; }
    public String getLastHash() { return lastHash; }
}
