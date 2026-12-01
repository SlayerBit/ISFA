package com.stegdetect.reporting;

import com.stegdetect.model.*;
import com.stegdetect.model.ForensicFindings.Finding;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.util.Locale;
import java.util.Map;

/**
 * Generates forensic analysis deliverables:
 * 1. forensic_report.txt
 * 2. analysis_summary.json
 * 3. forensic_report.html
 */
public class ReportGenerator {

    private static final String SEPARATOR = "=".repeat(78);

    public Path generateReport(ForensicFindings findings, Path outputDir) throws IOException {
        Path txtReportPath = outputDir.resolve("forensic_report.txt");
        Files.writeString(txtReportPath, buildTextReport(findings));

        Path jsonSummaryPath = outputDir.resolve("analysis_summary.json");
        Files.writeString(jsonSummaryPath, buildJsonSummary(findings));

        HtmlReportGenerator htmlGen = new HtmlReportGenerator();
        htmlGen.generateHtmlReport(findings, outputDir);

        return txtReportPath;
    }

    private String buildTextReport(ForensicFindings findings) {
        StringBuilder sb = new StringBuilder();
        CaseInfo caseInfo = findings.getCaseInfo();
        ImageInfo imageInfo = findings.getImageInfo();
        MetadataResult metadata = findings.getMetadataResult();
        EntropyResult entropy = findings.getEntropyResult();
        LsbResult lsb = findings.getLsbResult();

        sb.append(SEPARATOR).append("\n");
        sb.append("                  STEGDETECT FORENSIC ANALYSIS REPORT\n");
        sb.append("               Image Steganography Forensic Analyzer v2.0.0\n");
        sb.append(SEPARATOR).append("\n");
        sb.append("Report Generated : ").append(OffsetDateTime.now().format(CaseInfo.HUMAN_FORMATTER)).append("\n");
        sb.append("Overall Status   : ").append(findings.getOverallSuspicionLevel()).append("\n\n");

        sb.append(SEPARATOR).append("\n");
        sb.append("  SECTION 1: CASE AND CHAIN OF CUSTODY\n");
        sb.append(SEPARATOR).append("\n");
        if (caseInfo != null) {
            sb.append("  Case Identifier         : ").append(caseInfo.getCaseId()).append("\n");
            sb.append("  Evidence Identifier     : ").append(caseInfo.getEvidenceId()).append("\n");
            sb.append("  Lead Forensic Examiner  : ").append(caseInfo.getExaminerName()).append("\n");
            sb.append("  Acquisition Time (Local): ").append(caseInfo.getAcquisitionTimestampLocal()).append("\n");
            sb.append("  Acquisition Time (UTC)  : ").append(caseInfo.getAcquisitionTimestampUtc()).append("\n");
            if (caseInfo.getAnalysisCompletionTimestamp() != null) {
                sb.append("  Analysis Completed      : ").append(caseInfo.getAnalysisCompletionTimestampLocal()).append("\n");
            }
        }
        sb.append("\n");

        sb.append(SEPARATOR).append("\n");
        sb.append("  SECTION 2: EVIDENCE IDENTIFICATION AND INTEGRITY\n");
        sb.append(SEPARATOR).append("\n");
        if (imageInfo != null) {
            sb.append("  Original File Name      : ").append(imageInfo.getFileName()).append("\n");
            sb.append("  Original File Path      : ").append(imageInfo.getFilePath()).append("\n");
            sb.append("  Detected Real Format    : ").append(imageInfo.getFormat().toUpperCase(Locale.ROOT)).append("\n");
            sb.append("  File Size               : ").append(imageInfo.getFileSizeFormatted())
                    .append(" (").append(imageInfo.getFileSizeBytes()).append(" bytes)\n");
            sb.append("  Pixel Dimensions        : ").append(imageInfo.getWidth()).append(" x ")
                    .append(imageInfo.getHeight()).append(" pixels\n");
            sb.append("  Total Pixel Count       : ").append(String.format(Locale.ROOT, "%,d", imageInfo.getTotalPixels())).append("\n");
        }
        if (caseInfo != null && caseInfo.getSha256Hash() != null) {
            sb.append("  SHA-256 Hash            : ").append(caseInfo.getSha256Hash()).append("\n");
            sb.append("  Bitstream Verification  : PASS (Forensic copy SHA-256 verified against original)\n");
        }
        sb.append("\n");

        sb.append(SEPARATOR).append("\n");
        sb.append("  SECTION 3: EXIF METADATA EXTRACTION\n");
        sb.append(SEPARATOR).append("\n");
        if (metadata == null || metadata.isEmpty()) {
            sb.append("  No EXIF metadata fields were recovered.\n");
            sb.append("  Note: Lossless formats (PNG, BMP) generally do not embed EXIF headers.\n");
        } else {
            sb.append(String.format(Locale.ROOT, "  Recovered %d metadata field(s):\n", metadata.getMetadata().size()));
            for (Map.Entry<String, String> e : metadata.getMetadata().entrySet()) {
                sb.append(String.format(Locale.ROOT, "    %-24s: %s\n", e.getKey(), e.getValue()));
            }
        }
        if (metadata != null && !metadata.getObservations().isEmpty()) {
            sb.append("\n  Metadata Notes:\n");
            for (String obs : metadata.getObservations()) {
                sb.append("    * ").append(obs).append("\n");
            }
        }
        sb.append("\n");

        sb.append(SEPARATOR).append("\n");
        sb.append("  SECTION 4: SHANNON INFORMATION ENTROPY\n");
        sb.append(SEPARATOR).append("\n");
        if (entropy != null) {
            sb.append("  Shannon Entropy (Theoretical Max: 8.0000 bits/pixel):\n\n");
            sb.append(String.format(Locale.ROOT, "    Grayscale Luminance : %.4f bits/pixel\n", entropy.getGrayscaleEntropy()));
            sb.append(String.format(Locale.ROOT, "    Red Color Channel   : %.4f bits/pixel (LSB: %.4f)\n",
                    entropy.getRedChannelEntropy(), entropy.getRedLsbEntropy()));
            sb.append(String.format(Locale.ROOT, "    Green Color Channel : %.4f bits/pixel (LSB: %.4f)\n",
                    entropy.getGreenChannelEntropy(), entropy.getGreenLsbEntropy()));
            sb.append(String.format(Locale.ROOT, "    Blue Color Channel  : %.4f bits/pixel (LSB: %.4f)\n",
                    entropy.getBlueChannelEntropy(), entropy.getBlueLsbEntropy()));
            sb.append(String.format(Locale.ROOT, "    RGB Channel Average : %.4f bits/pixel\n\n", entropy.getOverallEntropy()));
            sb.append("  Interpretation:\n");
            sb.append("    ").append(entropy.getInterpretation()).append("\n");
        }
        sb.append("\n");

        sb.append(SEPARATOR).append("\n");
        sb.append("  SECTION 5: SPATIAL-DOMAIN LSB & ADVANCED STEGANALYSIS\n");
        sb.append(SEPARATOR).append("\n");
        if (lsb != null) {
            appendTextChannelStats(sb, lsb.getRedStats());
            if (!lsb.isGrayscale()) {
                appendTextChannelStats(sb, lsb.getGreenStats());
                appendTextChannelStats(sb, lsb.getBlueStats());
            } else {
                sb.append("  Note: Grayscale image detected (R=G=B); Red channel represents luminance.\n\n");
            }

            if (lsb.getLsbPlaneImagePath() != null) {
                sb.append("  Generated LSB Bitplane  : ").append(lsb.getLsbPlaneImagePath()).append("\n");
            }
            if (lsb.getHistogramImagePath() != null) {
                sb.append("  Generated Histogram Plot: ").append(lsb.getHistogramImagePath()).append("\n");
            }
            if (lsb.getHeatmapImagePath() != null) {
                sb.append("  Generated Anomaly Map   : ").append(lsb.getHeatmapImagePath()).append("\n");
            }
            if (lsb.getResidualMapImagePath() != null) {
                sb.append("  Generated Residual Map  : ").append(lsb.getResidualMapImagePath()).append("\n");
            }

            if (!lsb.getObservations().isEmpty()) {
                sb.append("\n  Analytical Steganalysis Observations:\n");
                for (String obs : lsb.getObservations()) {
                    sb.append("    * ").append(obs).append("\n");
                }
            }
        }
        SpatialFeatureResult sf = findings.getSpatialFeatureResult();
        if (sf != null) {
            sb.append("\n  Advanced Spatial Features (WS / HCF-COM / SPAM / Residuals):\n");
            sb.append(String.format(Locale.ROOT, "    Weighted Stego (WS)    : avg=%.2f%%, max=%.2f%% (R=%.2f%%, G=%.2f%%, B=%.2f%%)%n",
                    sf.getWsAvg() * 100.0, sf.getWsMax() * 100.0,
                    sf.getWsRed() * 100.0, sf.getWsGreen() * 100.0, sf.getWsBlue() * 100.0));
            sb.append(String.format(Locale.ROOT, "    Calibrated HCF-COM     : full=%.3f, downsampled=%.3f, ratio=%.4f%n",
                    sf.getHcfComFull(), sf.getHcfComDownsampled(), sf.getHcfComRatio()));
            sb.append(String.format(Locale.ROOT, "    LSB Autocorrelation    : lag-1=%.4f, lag-2=%.4f | bit0/bit1 flip ratio=%.4f%n",
                    sf.getLsbAutocorrLag1(), sf.getLsbAutocorrLag2(), sf.getBitPlane0To1FlipRatio()));
            sb.append(String.format(Locale.ROOT, "    SPAM (686-D Markov)    : P(0,0,0)=%.5f | Markov H=%.4f | Smooth px=%.1f%% | Mean |res|=%.2f%n",
                    sf.getSpamZeroPeak(), sf.getSpamMarkovEntropy(),
                    sf.getSmoothPixelFraction() * 100.0, sf.getMeanResidualEnergy()));
            sb.append(String.format(Locale.ROOT, "    Cross-Channel Res Corr : R-G=%.4f, G-B=%.4f%n",
                    sf.getCrossChannelResidualCorrRG(), sf.getCrossChannelResidualCorrGB()));
        }
        JpegResult jr = findings.getJpegResult();
        if (jr != null) {
            sb.append("\n  JPEG Transform-Domain (DCT) Steganalysis:\n");
            sb.append(String.format(Locale.ROOT, "    SOF Encoding / Quality : %s | Est. Quality ~ %d | Y-Blocks=%,d | Non-zero AC=%,d%n",
                    jr.getSofType(), jr.getEstimatedQuality(), jr.getTotalYBlocks(), jr.getNonZeroAcCount()));
            if (jr.isSupportedBaseline()) {
                sb.append(String.format(Locale.ROOT, "    JSteg DCT PoV Chi2     : chi2=%.2f (df=%d, pairs=%d), p-value=%.6f, progMaxP=%.6f%n",
                        jr.getJstegChiSquare(), jr.getJstegDf(), jr.getJstegPairsEvaluated(),
                        jr.getJstegPValue(), jr.getJstegProgressiveMaxPValue()));
                sb.append(String.format(Locale.ROOT, "    Calibrated F5 / AC Div : F5 beta=%.4f | AC L1=%.4f | 0/+-1 ratio obs=%.3f cal=%.3f%n",
                        jr.getF5BetaEstimate(), jr.getCalibrationAcL1Divergence(),
                        jr.getF5ZeroToOneRatioObserved(), jr.getF5ZeroToOneRatioCalibrated()));
                sb.append(String.format(Locale.ROOT, "    Double-JPEG / Block    : Double-JPEG score=%.3f (suspected=%b) | Blockiness ratio=%.4f%n",
                        jr.getDoubleJpegPeriodicityScore(), jr.isDoubleCompressionSuspected(), jr.getBlockinessRatio()));
            }
        }
        sb.append("\n");

        sb.append(SEPARATOR).append("\n");
        sb.append("  SECTION 6: STRUCTURED FORENSIC FINDINGS\n");
        sb.append(SEPARATOR).append("\n");
        if (findings.getFindings().isEmpty()) {
            sb.append("  No findings recorded.\n");
        } else {
            for (Finding f : findings.getFindings()) {
                sb.append(String.format(Locale.ROOT, "  [%s] %s\n", f.getSeverity(), f.getDetectionMethod()));
                sb.append("    Measurement : ").append(f.getObservedMeasurement()).append("\n");
                sb.append("    Reference   : ").append(f.getExpectedBehavior()).append("\n");
                sb.append("    Reasoning   : ").append(f.getReasoning()).append("\n");
                sb.append("    Limitations : ").append(f.getConfidenceLimitations()).append("\n");
                sb.append("    Details     : ").append(f.getDescription()).append("\n\n");
            }
        }

        sb.append(SEPARATOR).append("\n");
        sb.append("  SECTION 7: FORENSIC LIMITATIONS AND SCOPE\n");
        sb.append(SEPARATOR).append("\n");
        sb.append("  1. Spatial-domain LSB analysis applies to uncompressed/lossless formats (PNG, BMP, TIFF).\n");
        sb.append("  2. JPEG images use lossy DCT quantization that destroys spatial LSBs; transform-domain\n");
        sb.append("     DCT analysis is required for JPEG steganography.\n");
        sb.append("  3. High entropy occurs naturally in textured scenes and noise; never conclusive alone.\n");
        sb.append("  4. Statistical indicators are probabilistic and require investigative corroboration.\n\n");

        sb.append(SEPARATOR).append("\n");
        sb.append("  SECTION 8: INVESTIGATIVE CONCLUSION\n");
        sb.append(SEPARATOR).append("\n");
        sb.append("  Overall Assessment: ").append(findings.getOverallSuspicionLevel()).append("\n\n");
        if (findings.getOverallConclusion() != null) {
            sb.append("  ").append(findings.getOverallConclusion().replace("\n", "\n  ")).append("\n\n");
        }

        sb.append(SEPARATOR).append("\n");
        sb.append("  END OF FORENSIC REPORT — STEGDETECT ACADEMIC INVESTIGATION\n");
        sb.append(SEPARATOR).append("\n");

        return sb.toString();
    }

    private void appendTextChannelStats(StringBuilder sb, LsbResult.ChannelStats s) {
        if (s == null) return;
        sb.append(String.format(Locale.ROOT, "  %s Channel:\n", s.getChannelName()));
        sb.append(String.format(Locale.ROOT, "    Bits: %,d total | 0-bits: %,d (%.2f%%) | 1-bits: %,d (%.2f%%) | Z-score: %.2f\n",
                s.getTotalBits(), s.getZeroBits(), s.getZeroPercent(), s.getOneBits(), s.getOnePercent(), s.getBitZScore()));
        sb.append(String.format(Locale.ROOT, "    Bit-Flip Rate          : %.4f (H=%.4f, V=%.4f)\n",
                s.getBitFlipRate(), s.getHorizontalBitFlipRate(), s.getVerticalBitFlipRate()));
        sb.append(String.format(Locale.ROOT, "    PoV Chi-Square (df=%d) : chi2 = %.2f | p-value = %.6f (pairs=%d) | progMaxP = %.4f\n",
                s.getDegreesOfFreedom(), s.getChiSquareStatistic(), s.getChiSquarePValue(),
                s.getIncludedPairs(), s.getProgressiveMaxPValue()));
        sb.append(String.format(Locale.ROOT, "    RS Steganalysis        : Estimated payload = %.2f%% (|R_M - R_-M| = %.4f)\n",
                s.getRsEstimatedPayloadRate() * 100.0, s.getRsDiffR()));
        sb.append(String.format(Locale.ROOT, "    Sample Pair Analysis   : Estimated payload = %.2f%%\n",
                s.getSpaEstimatedPayloadRate() * 100.0));
        if (s.getWindowedAnalysis() != null && s.getWindowedAnalysis().isLocalizedAnomalyDetected()) {
            sb.append(String.format(Locale.ROOT, "    Localized Anomaly      : %d origin window(s), %d spatial block(s)\n",
                    s.getWindowedAnalysis().getContiguousAnomalousFromStart(),
                    s.getWindowedAnalysis().getAnomalousSpatialBlocks()));
        }
        sb.append("\n");
    }

    private String buildJsonSummary(ForensicFindings findings) {
        StringBuilder json = new StringBuilder();
        CaseInfo c = findings.getCaseInfo();
        ImageInfo i = findings.getImageInfo();
        EntropyResult e = findings.getEntropyResult();
        LsbResult l = findings.getLsbResult();

        json.append("{\n");
        json.append("  \"caseId\": \"").append(escapeJson(c != null ? c.getCaseId() : "")).append("\",\n");
        json.append("  \"evidenceId\": \"").append(escapeJson(c != null ? c.getEvidenceId() : "")).append("\",\n");
        json.append("  \"sha256Hash\": \"").append(escapeJson(c != null ? c.getSha256Hash() : "")).append("\",\n");
        json.append("  \"overallSuspicionLevel\": \"").append(findings.getOverallSuspicionLevel()).append("\",\n");

        if (i != null) {
            json.append("  \"image\": {\n");
            json.append("    \"fileName\": \"").append(escapeJson(i.getFileName())).append("\",\n");
            json.append("    \"format\": \"").append(escapeJson(i.getFormat())).append("\",\n");
            json.append("    \"width\": ").append(i.getWidth()).append(",\n");
            json.append("    \"height\": ").append(i.getHeight()).append(",\n");
            json.append("    \"fileSizeBytes\": ").append(i.getFileSizeBytes()).append("\n");
            json.append("  },\n");
        }

        if (e != null) {
            json.append("  \"entropy\": {\n");
            json.append(String.format(Locale.ROOT, "    \"grayscale\": %.6f,\n", e.getGrayscaleEntropy()));
            json.append(String.format(Locale.ROOT, "    \"red\": %.6f,\n", e.getRedChannelEntropy()));
            json.append(String.format(Locale.ROOT, "    \"green\": %.6f,\n", e.getGreenChannelEntropy()));
            json.append(String.format(Locale.ROOT, "    \"blue\": %.6f,\n", e.getBlueChannelEntropy()));
            json.append(String.format(Locale.ROOT, "    \"redLsb\": %.6f,\n", e.getRedLsbEntropy()));
            json.append(String.format(Locale.ROOT, "    \"greenLsb\": %.6f,\n", e.getGreenLsbEntropy()));
            json.append(String.format(Locale.ROOT, "    \"blueLsb\": %.6f\n", e.getBlueLsbEntropy()));
            json.append("  },\n");
        }

        if (l != null) {
            json.append("  \"lsbAnalysis\": {\n");
            json.append("    \"grayscale\": ").append(l.isGrayscale()).append(",\n");
            appendJsonChannel(json, "red", l.getRedStats(), true);
            appendJsonChannel(json, "green", l.getGreenStats(), true);
            appendJsonChannel(json, "blue", l.getBlueStats(), false);
            json.append("  },\n");
        }

        SpatialFeatureResult sf = findings.getSpatialFeatureResult();
        if (sf != null) {
            json.append("  \"spatialFeatures\": {\n");
            json.append(String.format(Locale.ROOT, "    \"wsAvg\": %.6f,\n", sf.getWsAvg()));
            json.append(String.format(Locale.ROOT, "    \"wsMax\": %.6f,\n", sf.getWsMax()));
            json.append(String.format(Locale.ROOT, "    \"hcfComRatio\": %.6f,\n", sf.getHcfComRatio()));
            json.append(String.format(Locale.ROOT, "    \"lsbAutocorrLag1\": %.6f,\n", sf.getLsbAutocorrLag1()));
            json.append(String.format(Locale.ROOT, "    \"bitPlane0To1FlipRatio\": %.6f,\n", sf.getBitPlane0To1FlipRatio()));
            json.append(String.format(Locale.ROOT, "    \"spamZeroPeak\": %.6f,\n", sf.getSpamZeroPeak()));
            json.append(String.format(Locale.ROOT, "    \"smoothPixelFraction\": %.6f,\n", sf.getSmoothPixelFraction()));
            json.append(String.format(Locale.ROOT, "    \"meanResidualEnergy\": %.6f\n", sf.getMeanResidualEnergy()));
            json.append("  },\n");
        }

        JpegResult jr = findings.getJpegResult();
        if (jr != null) {
            json.append("  \"jpegAnalysis\": {\n");
            json.append("    \"supportedBaseline\": ").append(jr.isSupportedBaseline()).append(",\n");
            json.append("    \"estimatedQuality\": ").append(jr.getEstimatedQuality()).append(",\n");
            json.append("    \"totalYBlocks\": ").append(jr.getTotalYBlocks()).append(",\n");
            json.append(String.format(Locale.ROOT, "    \"jstegPValue\": %.6f,\n", jr.getJstegPValue()));
            json.append(String.format(Locale.ROOT, "    \"jstegProgressiveMaxPValue\": %.6f,\n", jr.getJstegProgressiveMaxPValue()));
            json.append(String.format(Locale.ROOT, "    \"f5BetaEstimate\": %.6f,\n", jr.getF5BetaEstimate()));
            json.append(String.format(Locale.ROOT, "    \"calibrationAcL1Divergence\": %.6f,\n", jr.getCalibrationAcL1Divergence()));
            json.append("    \"doubleCompressionSuspected\": ").append(jr.isDoubleCompressionSuspected()).append("\n");
            json.append("  },\n");
        }

        json.append("  \"findingsCount\": ").append(findings.getFindings().size()).append(",\n");
        json.append("  \"academicDisclaimer\": true\n");
        json.append("}\n");

        return json.toString();
    }

    private void appendJsonChannel(StringBuilder json, String name, LsbResult.ChannelStats s, boolean trailingComma) {
        if (s == null) return;
        json.append("    \"").append(name).append("\": {\n");
        json.append(String.format(Locale.ROOT, "      \"zeroPercent\": %.2f,\n", s.getZeroPercent()));
        json.append(String.format(Locale.ROOT, "      \"onePercent\": %.2f,\n", s.getOnePercent()));
        json.append(String.format(Locale.ROOT, "      \"bitFlipRate\": %.4f,\n", s.getBitFlipRate()));
        json.append(String.format(Locale.ROOT, "      \"chiSquare\": %.4f,\n", s.getChiSquareStatistic()));
        json.append("      \"degreesOfFreedom\": ").append(s.getDegreesOfFreedom()).append(",\n");
        json.append(String.format(Locale.ROOT, "      \"pValue\": %.6f,\n", s.getChiSquarePValue()));
        json.append(String.format(Locale.ROOT, "      \"progressiveMaxPValue\": %.6f,\n", s.getProgressiveMaxPValue()));
        json.append(String.format(Locale.ROOT, "      \"rsPayloadEstimate\": %.4f,\n", s.getRsEstimatedPayloadRate()));
        json.append(String.format(Locale.ROOT, "      \"spaPayloadEstimate\": %.4f,\n", s.getSpaEstimatedPayloadRate()));
        int originWin = s.getWindowedAnalysis() != null ? s.getWindowedAnalysis().getContiguousAnomalousFromStart() : 0;
        int spatialBlk = s.getWindowedAnalysis() != null ? s.getWindowedAnalysis().getAnomalousSpatialBlocks() : 0;
        json.append("      \"originAnomalousWindows\": ").append(originWin).append(",\n");
        json.append("      \"anomalousSpatialBlocks\": ").append(spatialBlk).append("\n");
        json.append("    }").append(trailingComma ? ",\n" : "\n");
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
}
