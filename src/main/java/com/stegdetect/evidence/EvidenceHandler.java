package com.stegdetect.evidence;

import com.stegdetect.model.CaseInfo;
import com.stegdetect.model.ImageInfo;
import com.stegdetect.util.AuditLogger;
import com.stegdetect.util.HashUtil;

import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Iterator;
import java.util.Locale;
import java.util.Map;

/**
 * Handles forensic evidence identification, dimension-safe validation, preservation,
 * SHA-256 verification, and chain-of-custody documentation.
 */
public class EvidenceHandler {

    /** Safety limit against decompression bombs: 100 megapixels */
    public static final long MAX_IMAGE_PIXELS = 100_000_000L;
    /** Safety limit against oversized evidence files in CLI memory: 512 MB */
    public static final long MAX_FILE_SIZE_BYTES = 512L * 1024L * 1024L;
    public static final int MAX_DIMENSION = 32768;

    private final CaseInfo caseInfo;
    private final Path caseDirectory;
    private final Path evidenceDirectory;
    private final AuditLogger auditLogger;

    public EvidenceHandler(CaseInfo caseInfo, Path baseOutputDirectory) throws IOException {
        this.caseInfo = caseInfo;

        String safeCaseId = caseInfo.getCaseId().replaceAll("[^a-zA-Z0-9_-]", "_");
        this.caseDirectory = baseOutputDirectory.resolve(safeCaseId);

        boolean caseExisted = Files.exists(caseDirectory);
        this.evidenceDirectory = caseDirectory.resolve("evidence");
        Files.createDirectories(evidenceDirectory);

        this.auditLogger = new AuditLogger(caseDirectory);

        if (caseExisted) {
            auditLogger.log(AuditLogger.OP_CASE_CREATED,
                    "Re-opened existing case directory: " + caseDirectory.toAbsolutePath());
        } else {
            auditLogger.log(AuditLogger.OP_CASE_CREATED,
                    "New case directory initialized: " + caseDirectory.toAbsolutePath());
        }
    }

    public ImageInfo identifyImage(Path imagePath) throws IOException {
        if (!Files.exists(imagePath)) {
            auditLogger.log(AuditLogger.OP_ERROR, "Target image file not found: " + imagePath);
            throw new IOException("File not found: " + imagePath);
        }
        if (!Files.isRegularFile(imagePath)) {
            auditLogger.log(AuditLogger.OP_ERROR, "Path is not a regular file: " + imagePath);
            throw new IOException("Not a regular file: " + imagePath);
        }

        long fileSize = Files.size(imagePath);
        if (fileSize <= 0) {
            auditLogger.log(AuditLogger.OP_ERROR, "Empty file (0 bytes): " + imagePath);
            throw new IOException("Empty file: " + imagePath);
        }
        if (fileSize > MAX_FILE_SIZE_BYTES) {
            auditLogger.log(AuditLogger.OP_ERROR, "File exceeds maximum allowed size: " + fileSize + " bytes");
            throw new IOException("File exceeds maximum safety limit (" + MAX_FILE_SIZE_BYTES + " bytes): " + imagePath);
        }

        String format = detectAndValidateBounds(imagePath);

        BufferedImage image = ImageIO.read(imagePath.toFile());
        if (image == null) {
            auditLogger.log(AuditLogger.OP_ERROR, "ImageIO failed to decode image pixels: " + imagePath);
            throw new IOException("Failed to decode image data: " + imagePath);
        }

        String fileName = sanitizeFileName(imagePath.getFileName().toString());
        String absPath = imagePath.toAbsolutePath().toString();

        ImageInfo imageInfo = new ImageInfo(fileName, absPath, format, fileSize, image.getWidth(), image.getHeight());
        caseInfo.setOriginalFilename(fileName);
        caseInfo.setOriginalFilePath(absPath);

        auditLogger.log(AuditLogger.OP_EVIDENCE_REGISTERED,
                String.format(Locale.ROOT, "Evidence registered: %s | Format: %s | Dimensions: %dx%d | Size: %s",
                        fileName, format.toUpperCase(Locale.ROOT), image.getWidth(), image.getHeight(),
                        imageInfo.getFileSizeFormatted()));

        return imageInfo;
    }

    /**
     * Reads format and pixel dimensions from the image header BEFORE allocating pixel buffers,
     * protecting against integer overflows and image decompression bombs.
     */
    private String detectAndValidateBounds(Path imagePath) throws IOException {
        try (ImageInputStream iis = ImageIO.createImageInputStream(imagePath.toFile())) {
            if (iis == null) {
                auditLogger.log(AuditLogger.OP_ERROR, "Could not open image input stream: " + imagePath);
                throw new IOException("Unsupported or unreadable image stream: " + imagePath);
            }
            Iterator<ImageReader> readers = ImageIO.getImageReaders(iis);
            if (!readers.hasNext()) {
                auditLogger.log(AuditLogger.OP_ERROR, "Unrecognized or unsupported image magic headers: " + imagePath);
                throw new IOException("Unsupported or unrecognized image format: " + imagePath);
            }
            ImageReader reader = readers.next();
            try {
                reader.setInput(iis, true, true);
                String format = reader.getFormatName().toLowerCase(Locale.ROOT);
                int w = reader.getWidth(0);
                int h = reader.getHeight(0);
                if (w <= 0 || h <= 0 || w > MAX_DIMENSION || h > MAX_DIMENSION) {
                    throw new IOException(String.format("Image dimensions %dx%d out of safe bounds [1..%d]",
                            w, h, MAX_DIMENSION));
                }
                long pixels = (long) w * (long) h;
                if (pixels > MAX_IMAGE_PIXELS || pixels * 3L > Integer.MAX_VALUE) {
                    throw new IOException(String.format("Image pixel count %,d exceeds safety threshold %,d",
                            pixels, MAX_IMAGE_PIXELS));
                }
                return format;
            } finally {
                reader.dispose();
            }
        }
    }

    private static String sanitizeFileName(String name) {
        return name.replaceAll("[^a-zA-Z0-9._-]", "_");
    }

    public String computeHash(Path imagePath) throws IOException {
        String hash = HashUtil.computeSha256(imagePath);
        caseInfo.setSha256Hash(hash);
        auditLogger.log(AuditLogger.OP_HASH_CALCULATED,
                "Original evidence SHA-256: " + hash + " (" + imagePath.getFileName() + ")");
        return hash;
    }

    public Path preserveEvidence(Path originalPath) throws IOException {
        String fileName = sanitizeFileName(originalPath.getFileName().toString());
        Path copyPath = evidenceDirectory.resolve("forensic_copy_" + fileName).normalize();
        if (!copyPath.startsWith(evidenceDirectory.normalize())) {
            throw new IOException("Invalid forensic copy target path");
        }

        if (Files.exists(copyPath)) {
            String existingHash = HashUtil.computeSha256(copyPath);
            String origHash = caseInfo.getSha256Hash();
            if (origHash != null && origHash.equalsIgnoreCase(existingHash)) {
                auditLogger.log(AuditLogger.OP_EVIDENCE_COPIED,
                        "Pre-existing verified forensic copy re-utilized: " + copyPath.getFileName());
                return copyPath;
            }
        }

        Files.copy(originalPath, copyPath, StandardCopyOption.REPLACE_EXISTING);
        auditLogger.log(AuditLogger.OP_EVIDENCE_COPIED,
                "Forensic bitstream copy generated at: " + copyPath.getFileName());

        String origHash = caseInfo.getSha256Hash();
        if (origHash == null) {
            origHash = computeHash(originalPath);
        }

        String copyHash = HashUtil.computeSha256(copyPath);
        if (!origHash.equalsIgnoreCase(copyHash)) {
            auditLogger.log(AuditLogger.OP_ERROR,
                    String.format("INTEGRITY COMPROMISED! Original Hash: %s != Copy Hash: %s", origHash, copyHash));
            throw new IOException("Forensic integrity verification failed! Copy hash does not match original.");
        }

        auditLogger.log(AuditLogger.OP_HASH_VERIFIED,
                "Bitstream integrity verified. Copy SHA-256 matches original: " + copyHash);
        return copyPath;
    }

    public BufferedImage loadForensicCopy(Path forensicCopyPath) throws IOException {
        BufferedImage image = ImageIO.read(forensicCopyPath.toFile());
        if (image == null) {
            auditLogger.log(AuditLogger.OP_ERROR, "Failed to decode forensic copy: " + forensicCopyPath);
            throw new IOException("Failed to read forensic copy: " + forensicCopyPath);
        }
        return image;
    }

    public void writeCaseManifest(ImageInfo imageInfo) throws IOException {
        writeCaseManifest(imageInfo, Map.of());
    }

    public void writeCaseManifest(ImageInfo imageInfo, Map<String, String> deliverableHashes) throws IOException {
        Path txtPath = caseDirectory.resolve("case_manifest.txt");
        StringBuilder sb = new StringBuilder();
        sb.append("========================================================================\n");
        sb.append("                       FORENSIC CASE MANIFEST\n");
        sb.append("========================================================================\n\n");
        sb.append("Case ID                  : ").append(caseInfo.getCaseId()).append("\n");
        sb.append("Evidence ID              : ").append(caseInfo.getEvidenceId()).append("\n");
        sb.append("Lead Examiner            : ").append(caseInfo.getExaminerName()).append("\n");
        sb.append("Original File Name       : ").append(caseInfo.getOriginalFilename()).append("\n");
        sb.append("Original File Path       : ").append(caseInfo.getOriginalFilePath()).append("\n");
        if (imageInfo != null) {
            sb.append("Image Dimensions         : ").append(imageInfo.getWidth()).append(" x ")
                    .append(imageInfo.getHeight()).append(" pixels\n");
            sb.append("Image Format             : ").append(imageInfo.getFormat().toUpperCase(Locale.ROOT)).append("\n");
            sb.append("File Size                : ").append(imageInfo.getFileSizeFormatted()).append("\n");
        }
        sb.append("SHA-256 Fingerprint      : ").append(caseInfo.getSha256Hash()).append("\n");
        sb.append("Acquisition Timestamp    : ").append(caseInfo.getAcquisitionTimestampLocal()).append("\n");
        sb.append("Acquisition (UTC)        : ").append(caseInfo.getAcquisitionTimestampUtc()).append("\n");
        sb.append("Analysis Start           : ").append(caseInfo.getAnalysisStartTimestamp() != null
                ? caseInfo.getAnalysisStartTimestamp().format(CaseInfo.HUMAN_FORMATTER) : "N/A").append("\n");
        sb.append("Analysis Completion      : ").append(caseInfo.getAnalysisCompletionTimestampLocal()).append("\n");
        sb.append("Analysis Completion (UTC): ").append(caseInfo.getAnalysisCompletionTimestampUtc()).append("\n");
        if (!deliverableHashes.isEmpty()) {
            sb.append("\nDeliverable SHA-256 Hashes:\n");
            for (Map.Entry<String, String> e : deliverableHashes.entrySet()) {
                sb.append("  ").append(String.format("%-26s: %s%n", e.getKey(), e.getValue()));
            }
        }
        sb.append("\n========================================================================\n");
        sb.append("  ACADEMIC FORENSICS DISCLAIMER: This case manifest is an academic\n");
        sb.append("  demonstration of chain-of-custody principles and does not claim\n");
        sb.append("  statutory or legal evidentiary certification.\n");
        sb.append("========================================================================\n");

        Files.writeString(txtPath, sb.toString());

        Path jsonPath = caseDirectory.resolve("case_manifest.json");
        StringBuilder json = new StringBuilder();
        json.append("{\n");
        json.append("  \"caseId\": \"").append(escapeJson(caseInfo.getCaseId())).append("\",\n");
        json.append("  \"evidenceId\": \"").append(escapeJson(caseInfo.getEvidenceId())).append("\",\n");
        json.append("  \"examiner\": \"").append(escapeJson(caseInfo.getExaminerName())).append("\",\n");
        json.append("  \"toolVersion\": \"ISFA-StegDetect-2.0.0\",\n");
        json.append("  \"originalFileName\": \"").append(escapeJson(caseInfo.getOriginalFilename())).append("\",\n");
        json.append("  \"originalFilePath\": \"").append(escapeJson(caseInfo.getOriginalFilePath())).append("\",\n");
        if (imageInfo != null) {
            json.append("  \"imageFormat\": \"").append(escapeJson(imageInfo.getFormat())).append("\",\n");
            json.append("  \"width\": ").append(imageInfo.getWidth()).append(",\n");
            json.append("  \"height\": ").append(imageInfo.getHeight()).append(",\n");
            json.append("  \"fileSizeBytes\": ").append(imageInfo.getFileSizeBytes()).append(",\n");
        }
        json.append("  \"sha256Hash\": \"").append(escapeJson(caseInfo.getSha256Hash())).append("\",\n");
        json.append("  \"acquisitionTimestamp\": \"").append(caseInfo.getAcquisitionTimestamp().format(CaseInfo.ISO_FORMATTER)).append("\",\n");
        if (caseInfo.getAnalysisStartTimestamp() != null) {
            json.append("  \"analysisStartTimestamp\": \"").append(caseInfo.getAnalysisStartTimestamp().format(CaseInfo.ISO_FORMATTER)).append("\",\n");
        }
        if (caseInfo.getAnalysisCompletionTimestamp() != null) {
            json.append("  \"analysisCompletionTimestamp\": \"").append(caseInfo.getAnalysisCompletionTimestamp().format(CaseInfo.ISO_FORMATTER)).append("\",\n");
        }
        if (!deliverableHashes.isEmpty()) {
            json.append("  \"deliverableHashes\": {\n");
            int idx = 0;
            for (Map.Entry<String, String> e : deliverableHashes.entrySet()) {
                json.append("    \"").append(escapeJson(e.getKey())).append("\": \"")
                        .append(escapeJson(e.getValue())).append("\"")
                        .append(++idx < deliverableHashes.size() ? ",\n" : "\n");
            }
            json.append("  },\n");
        }
        json.append("  \"academicDisclaimer\": true\n");
        json.append("}\n");

        Files.writeString(jsonPath, json.toString());

        auditLogger.log(AuditLogger.OP_CASE_CREATED,
                "Case manifests written: " + txtPath.getFileName() + " and " + jsonPath.getFileName());
    }

    private String escapeJson(String s) {
        if (s == null) return "";
        StringBuilder out = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\' -> out.append("\\\\");
                case '"' -> out.append("\\\"");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                default -> {
                    if (c < 0x20) out.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    else out.append(c);
                }
            }
        }
        return out.toString();
    }

    public CaseInfo getCaseInfo() { return caseInfo; }
    public Path getCaseDirectory() { return caseDirectory; }
    public Path getEvidenceDirectory() { return evidenceDirectory; }
    public AuditLogger getAuditLogger() { return auditLogger; }
}
