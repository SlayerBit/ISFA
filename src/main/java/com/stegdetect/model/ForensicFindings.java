package com.stegdetect.model;

import java.util.ArrayList;
import java.util.List;

/**
 * Aggregates all forensic analysis results, structured findings, and final classification.
 */
public class ForensicFindings {

    /**
     * Overall suspicion levels based on multi-indicator statistical evidence.
     */
    public enum SuspicionLevel {
        NO_SIGNIFICANT_EVIDENCE, // Metrics conform to clean reference behavior
        LOW_SUSPICION,           // Minor statistical deviation; likely benign variation or low noise
        MEDIUM_SUSPICION,        // Notable anomaly in at least one statistical detector
        HIGH_SUSPICION,          // Multiple independent detectors corroborate anomaly or high payload estimated
        INCONCLUSIVE             // Format or evidence state prevents reliable conclusion (e.g. lossy JPEG)
    }

    /**
     * A structured forensic finding containing method, measurements, reasoning, and limitations.
     */
    public static class Finding {
        private final SuspicionLevel severity;
        private final String category;
        private final String detectionMethod;
        private final String observedMeasurement;
        private final String expectedBehavior;
        private final String reasoning;
        private final String confidenceLimitations;
        private final String description;

        public Finding(SuspicionLevel severity, String category, String detectionMethod,
                       String observedMeasurement, String expectedBehavior,
                       String reasoning, String confidenceLimitations,
                       String description) {
            this.severity = severity;
            this.category = category;
            this.detectionMethod = detectionMethod;
            this.observedMeasurement = observedMeasurement;
            this.expectedBehavior = expectedBehavior;
            this.reasoning = reasoning;
            this.confidenceLimitations = confidenceLimitations;
            this.description = description;
        }

        public SuspicionLevel getSeverity() { return severity; }
        public String getCategory() { return category; }
        public String getDetectionMethod() { return detectionMethod; }
        public String getObservedMeasurement() { return observedMeasurement; }
        public String getExpectedBehavior() { return expectedBehavior; }
        public String getReasoning() { return reasoning; }
        public String getConfidenceLimitations() { return confidenceLimitations; }
        public String getDescription() { return description; }

        @Override
        public String toString() {
            return String.format("[%s] %s | Method: %s | %s",
                    severity, category, detectionMethod, description);
        }
    }

    private CaseInfo caseInfo;
    private ImageInfo imageInfo;
    private MetadataResult metadataResult;
    private EntropyResult entropyResult;
    private LsbResult lsbResult;
    private SpatialFeatureResult spatialFeatureResult;
    private JpegResult jpegResult;
    private final List<Finding> findings;
    private SuspicionLevel overallSuspicionLevel;
    private String overallConclusion;

    public ForensicFindings() {
        this.findings = new ArrayList<>();
        this.overallSuspicionLevel = SuspicionLevel.NO_SIGNIFICANT_EVIDENCE;
    }

    public CaseInfo getCaseInfo() { return caseInfo; }
    public void setCaseInfo(CaseInfo caseInfo) { this.caseInfo = caseInfo; }

    public ImageInfo getImageInfo() { return imageInfo; }
    public void setImageInfo(ImageInfo imageInfo) { this.imageInfo = imageInfo; }

    public MetadataResult getMetadataResult() { return metadataResult; }
    public void setMetadataResult(MetadataResult metadataResult) { this.metadataResult = metadataResult; }

    public EntropyResult getEntropyResult() { return entropyResult; }
    public void setEntropyResult(EntropyResult entropyResult) { this.entropyResult = entropyResult; }

    public LsbResult getLsbResult() { return lsbResult; }
    public void setLsbResult(LsbResult lsbResult) { this.lsbResult = lsbResult; }

    public SpatialFeatureResult getSpatialFeatureResult() { return spatialFeatureResult; }
    public void setSpatialFeatureResult(SpatialFeatureResult spatialFeatureResult) { this.spatialFeatureResult = spatialFeatureResult; }

    public JpegResult getJpegResult() { return jpegResult; }
    public void setJpegResult(JpegResult jpegResult) { this.jpegResult = jpegResult; }

    public List<Finding> getFindings() { return findings; }

    public void addFinding(Finding finding) {
        findings.add(finding);
    }

    public void addFinding(SuspicionLevel severity, String category, String detectionMethod,
                           String observedMeasurement, String expectedBehavior,
                           String reasoning, String confidenceLimitations,
                           String description) {
        findings.add(new Finding(severity, category, detectionMethod, observedMeasurement,
                expectedBehavior, reasoning, confidenceLimitations, description));
    }

    public SuspicionLevel getOverallSuspicionLevel() { return overallSuspicionLevel; }
    public void setOverallSuspicionLevel(SuspicionLevel level) { this.overallSuspicionLevel = level; }

    public String getOverallConclusion() { return overallConclusion; }
    public void setOverallConclusion(String conclusion) { this.overallConclusion = conclusion; }
}
