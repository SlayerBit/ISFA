package com.stegdetect.evidence;

import com.stegdetect.util.AuditLogger;
import com.stegdetect.util.HashUtil;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Verifies forensic case integrity:
 * 1. Forensic evidence copy presence and SHA-256 against recorded case_manifest.json
 * 2. Hash-chained audit_log.txt integrity
 * 3. Deliverable SHA-256 verification (forensic_report.txt, analysis_summary.json, forensic_report.html)
 */
public class CaseVerifier {

    public static class VerificationSummary {
        public final boolean overallPass;
        public final boolean auditLogIntact;
        public final boolean forensicCopyVerified;
        public final int deliverablesChecked;
        public final int deliverablesFailed;
        public final String details;

        public VerificationSummary(boolean overallPass, boolean auditLogIntact,
                                   boolean forensicCopyVerified, int deliverablesChecked,
                                   int deliverablesFailed, String details) {
            this.overallPass = overallPass;
            this.auditLogIntact = auditLogIntact;
            this.forensicCopyVerified = forensicCopyVerified;
            this.deliverablesChecked = deliverablesChecked;
            this.deliverablesFailed = deliverablesFailed;
            this.details = details;
        }
    }

    public VerificationSummary verifyCase(Path caseDir) throws IOException {
        StringBuilder sb = new StringBuilder();
        if (!Files.isDirectory(caseDir)) {
            return new VerificationSummary(false, false, false, 0, 0,
                    "Case directory does not exist: " + caseDir);
        }

        Path manifestJson = caseDir.resolve("case_manifest.json");
        Path auditLog = caseDir.resolve("audit_log.txt");

        boolean auditIntact = Files.exists(auditLog) && AuditLogger.verifyLogIntegrity(auditLog);
        sb.append(String.format("  Audit Log Hash-Chain : %s%n", auditIntact ? "PASS" : "FAIL / TAMPERED OR LEGACY"));

        boolean copyVerified = false;
        int checked = 0;
        int failed = 0;

        if (Files.exists(manifestJson)) {
            String json = Files.readString(manifestJson);
            String recordedHash = extractJsonString(json, "sha256Hash");
            String origName = extractJsonString(json, "originalFileName");

            if (recordedHash != null && origName != null) {
                Path copyPath = caseDir.resolve("evidence").resolve("forensic_copy_" + origName);
                if (!Files.exists(copyPath)) {
                    // Fallback: scan evidence dir
                    try (var s = Files.list(caseDir.resolve("evidence"))) {
                        copyPath = s.filter(Files::isRegularFile).findFirst().orElse(copyPath);
                    } catch (IOException ignored) {}
                }
                if (Files.exists(copyPath)) {
                    String actualCopyHash = HashUtil.computeSha256(copyPath);
                    copyVerified = recordedHash.equalsIgnoreCase(actualCopyHash);
                    sb.append(String.format("  Evidence Forensic Copy: %s (%s)%n",
                            copyVerified ? "PASS" : "FAIL", copyPath.getFileName()));
                } else {
                    sb.append("  Evidence Forensic Copy: FAIL (file missing)\n");
                }
            }

            // Cross-check manifest sha256Hash against intact audit_log HASH_CALCULATED entry
            String loggedEvidenceHash = auditIntact ? extractAuditEvidenceHash(auditLog) : null;
            if (auditIntact && (recordedHash == null || loggedEvidenceHash == null || !recordedHash.equalsIgnoreCase(loggedEvidenceHash))) {
                copyVerified = false;
                sb.append("  Manifest vs Audit Hash: FAIL (manifest sha256Hash mismatches audit log)\n");
            } else if (auditIntact) {
                sb.append("  Manifest vs Audit Hash: PASS\n");
            }

            Map<String, String> recordedDeliverables = extractDeliverableHashes(json);
            if (recordedDeliverables.isEmpty()) {
                failed++;
                sb.append("  Deliverable Hashes    : FAIL (missing or malformed deliverableHashes in case_manifest.json)\n");
            }
            for (Map.Entry<String, String> e : recordedDeliverables.entrySet()) {
                checked++;
                Path target = caseDir.resolve(e.getKey());
                if (!Files.exists(target)) {
                    failed++;
                    sb.append(String.format("  Deliverable %-22s: FAIL (missing)%n", e.getKey()));
                } else {
                    String actual = HashUtil.computeSha256(target);
                    boolean match = actual.equalsIgnoreCase(e.getValue());
                    if (!match) failed++;
                    sb.append(String.format("  Deliverable %-22s: %s%n", e.getKey(), match ? "PASS" : "FAIL (HASH MISMATCH)"));
                }
            }
        } else {
            sb.append("  Case Manifest JSON   : FAIL (missing case_manifest.json)\n");
        }

        boolean pass = auditIntact && copyVerified && (checked > 0) && (failed == 0);
        return new VerificationSummary(pass, auditIntact, copyVerified, checked, failed, sb.toString());
    }

    private static String extractAuditEvidenceHash(Path auditLog) throws IOException {
        if (!Files.exists(auditLog)) return null;
        Pattern p = Pattern.compile("Original evidence SHA-256:\\s*([0-9a-fA-F]{64})");
        for (String line : Files.readAllLines(auditLog)) {
            if (line.contains("[" + AuditLogger.OP_HASH_CALCULATED)) {
                Matcher m = p.matcher(line);
                if (m.find()) return m.group(1);
            }
        }
        return null;
    }

    private static String extractJsonString(String json, String key) {
        Matcher m = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1) : null;
    }

    private static Map<String, String> extractDeliverableHashes(String json) {
        Map<String, String> map = new LinkedHashMap<>();
        int idx = json.indexOf("\"deliverableHashes\"");
        if (idx == -1) return map;
        int start = json.indexOf('{', idx);
        int end = json.indexOf('}', start);
        if (start == -1 || end == -1) return map;
        String block = json.substring(start + 1, end);
        Matcher m = Pattern.compile("\"([^\"]+)\"\\s*:\\s*\"([0-9a-fA-F]{64})\"").matcher(block);
        while (m.find()) {
            map.put(m.group(1), m.group(2));
        }
        return map;
    }
}
