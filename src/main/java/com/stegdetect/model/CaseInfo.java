package com.stegdetect.model;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Represents case information, evidence inventory, and chain-of-custody tracking.
 */
public class CaseInfo {

    public static class EvidenceItem {
        private final String evidenceId;
        private final String originalFileName;
        private final String originalFilePath;
        private final String forensicCopyPath;
        private final String sha256Hash;
        private final String format;
        private final int width;
        private final int height;
        private final long fileSizeBytes;

        public EvidenceItem(String evidenceId, String originalFileName, String originalFilePath,
                            String forensicCopyPath, String sha256Hash, String format,
                            int width, int height, long fileSizeBytes) {
            this.evidenceId = evidenceId;
            this.originalFileName = originalFileName;
            this.originalFilePath = originalFilePath;
            this.forensicCopyPath = forensicCopyPath;
            this.sha256Hash = sha256Hash;
            this.format = format;
            this.width = width;
            this.height = height;
            this.fileSizeBytes = fileSizeBytes;
        }

        public String getEvidenceId() { return evidenceId; }
        public String getOriginalFileName() { return originalFileName; }
        public String getOriginalFilePath() { return originalFilePath; }
        public String getForensicCopyPath() { return forensicCopyPath; }
        public String getSha256Hash() { return sha256Hash; }
        public String getFormat() { return format; }
        public int getWidth() { return width; }
        public int getHeight() { return height; }
        public long getFileSizeBytes() { return fileSizeBytes; }
    }

    private static final Pattern VALID_CASE_ID_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{1,64}$");
    public static final DateTimeFormatter ISO_FORMATTER = DateTimeFormatter.ISO_OFFSET_DATE_TIME;
    public static final DateTimeFormatter HUMAN_FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss XXX");

    private final String caseId;
    private final String evidenceId;
    private final String examinerName;

    private final OffsetDateTime acquisitionTimestamp;
    private OffsetDateTime analysisStartTimestamp;
    private OffsetDateTime analysisCompletionTimestamp;

    private String originalFilename;
    private String originalFilePath;
    private String sha256Hash;
    private final List<EvidenceItem> evidenceItems = new ArrayList<>();

    public CaseInfo(String caseId, String examinerName) {
        if (caseId == null || !VALID_CASE_ID_PATTERN.matcher(caseId.trim()).matches()) {
            throw new IllegalArgumentException("Invalid Case ID: '" + caseId
                    + "'. Case ID must be 1-64 alphanumeric characters, underscores, or hyphens.");
        }
        this.caseId = caseId.trim();
        this.examinerName = (examinerName != null && !examinerName.isBlank()) ? examinerName.trim() : "Examiner";
        this.acquisitionTimestamp = OffsetDateTime.now();
        this.evidenceId = generateUniqueEvidenceId();
    }

    public static String generateUniqueEvidenceId() {
        String ts = OffsetDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMddHHmmss"));
        String shortUuid = UUID.randomUUID().toString().substring(0, 6).toUpperCase();
        return "EVD-" + ts + "-" + shortUuid;
    }

    public void addEvidenceItem(EvidenceItem item) {
        if (item != null) {
            evidenceItems.add(item);
        }
    }

    public List<EvidenceItem> getEvidenceItems() {
        return evidenceItems;
    }

    public String getCaseId() { return caseId; }
    public String getEvidenceId() { return evidenceId; }
    public String getExaminerName() { return examinerName; }
    public OffsetDateTime getAcquisitionTimestamp() { return acquisitionTimestamp; }

    public String getAcquisitionTimestampLocal() {
        return acquisitionTimestamp.format(HUMAN_FORMATTER);
    }

    public String getAcquisitionTimestampUtc() {
        return acquisitionTimestamp.withOffsetSameInstant(ZoneOffset.UTC).format(HUMAN_FORMATTER);
    }

    public OffsetDateTime getAnalysisStartTimestamp() { return analysisStartTimestamp; }
    public void setAnalysisStartTimestamp(OffsetDateTime timestamp) { this.analysisStartTimestamp = timestamp; }

    public OffsetDateTime getAnalysisCompletionTimestamp() { return analysisCompletionTimestamp; }
    public void setAnalysisCompletionTimestamp(OffsetDateTime timestamp) { this.analysisCompletionTimestamp = timestamp; }

    public String getAnalysisCompletionTimestampLocal() {
        return (analysisCompletionTimestamp != null) ? analysisCompletionTimestamp.format(HUMAN_FORMATTER) : "N/A";
    }

    public String getAnalysisCompletionTimestampUtc() {
        return (analysisCompletionTimestamp != null)
                ? analysisCompletionTimestamp.withOffsetSameInstant(ZoneOffset.UTC).format(HUMAN_FORMATTER)
                : "N/A";
    }

    public String getOriginalFilename() { return originalFilename; }
    public void setOriginalFilename(String originalFilename) { this.originalFilename = originalFilename; }

    public String getOriginalFilePath() { return originalFilePath; }
    public void setOriginalFilePath(String originalFilePath) { this.originalFilePath = originalFilePath; }

    public String getSha256Hash() { return sha256Hash; }
    public void setSha256Hash(String sha256Hash) { this.sha256Hash = sha256Hash; }

    @Override
    public String toString() {
        return String.format(
                "Case ID: %s | Evidence ID: %s | Examiner: %s | Acquired: %s",
                caseId, evidenceId, examinerName, getAcquisitionTimestampLocal()
        );
    }
}
