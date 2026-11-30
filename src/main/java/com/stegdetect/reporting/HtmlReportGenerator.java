package com.stegdetect.reporting;

import com.stegdetect.model.*;
import com.stegdetect.model.ForensicFindings.Finding;
import com.stegdetect.model.ForensicFindings.SuspicionLevel;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.util.Locale;

/**
 * Generates a self-contained, offline-compatible HTML forensic analysis report (forensic_report.html).
 */
public class HtmlReportGenerator {

    public Path generateHtmlReport(ForensicFindings findings, Path outputDir) throws IOException {
        StringBuilder html = new StringBuilder();
        CaseInfo caseInfo = findings.getCaseInfo();
        ImageInfo imageInfo = findings.getImageInfo();
        EntropyResult entropy = findings.getEntropyResult();
        LsbResult lsb = findings.getLsbResult();
        SuspicionLevel overall = findings.getOverallSuspicionLevel();

        html.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
        html.append("  <meta charset=\"UTF-8\">\n");
        html.append("  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n");
        html.append("  <title>StegDetect Forensic Report - ").append(escapeHtml(caseInfo != null ? caseInfo.getCaseId() : "Case")).append("</title>\n");
        html.append("  <style>\n");
        html.append("    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background: #f6f8fa; color: #24292f; margin: 0; padding: 24px; line-height: 1.5; }\n");
        html.append("    .container { max-width: 1120px; margin: 0 auto; background: #ffffff; border: 1px solid #d0d7de; border-radius: 8px; box-shadow: 0 3px 12px rgba(0,0,0,0.06); padding: 32px; }\n");
        html.append("    header { border-bottom: 2px solid #0969da; padding-bottom: 16px; margin-bottom: 24px; }\n");
        html.append("    h1 { margin: 0 0 8px 0; font-size: 26px; color: #1f2328; }\n");
        html.append("    .subtitle { color: #57606a; font-size: 14px; margin: 0; }\n");
        html.append("    .badge { display: inline-block; padding: 6px 14px; border-radius: 20px; font-weight: 600; font-size: 13px; text-transform: uppercase; letter-spacing: 0.5px; }\n");
        html.append("    .badge-no_significant_evidence { background: #dafbe1; color: #1a7f37; border: 1px solid #aceebb; }\n");
        html.append("    .badge-low_suspicion { background: #ddf4ff; color: #0969da; border: 1px solid #54aeff; }\n");
        html.append("    .badge-medium_suspicion { background: #fff8c5; color: #9a6700; border: 1px solid #d4a72c; }\n");
        html.append("    .badge-high_suspicion { background: #ffebe9; color: #cf222e; border: 1px solid #ff8182; }\n");
        html.append("    .badge-inconclusive { background: #f6f8fa; color: #57606a; border: 1px solid #d0d7de; }\n");
        html.append("    .section-title { font-size: 18px; font-weight: 600; color: #1f2328; margin: 28px 0 14px 0; border-bottom: 1px solid #d0d7de; padding-bottom: 6px; }\n");
        html.append("    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }\n");
        html.append("    .card { background: #f6f8fa; border: 1px solid #d0d7de; border-radius: 6px; padding: 14px 18px; }\n");
        html.append("    .card-title { font-size: 12px; font-weight: 600; color: #57606a; text-transform: uppercase; margin-bottom: 4px; }\n");
        html.append("    .card-value { font-size: 15px; font-weight: 500; color: #1f2328; word-break: break-all; }\n");
        html.append("    table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }\n");
        html.append("    th, td { padding: 10px 12px; text-align: left; border: 1px solid #d0d7de; }\n");
        html.append("    th { background: #f6f8fa; font-weight: 600; color: #24292f; }\n");
        html.append("    .img-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 20px; margin-top: 16px; }\n");
        html.append("    .img-box { border: 1px solid #d0d7de; border-radius: 6px; overflow: hidden; background: #ffffff; text-align: center; }\n");
        html.append("    .img-box img { max-width: 100%; height: auto; display: block; margin: 0 auto; }\n");
        html.append("    .img-caption { padding: 8px 12px; font-size: 12px; color: #57606a; background: #f6f8fa; border-top: 1px solid #d0d7de; font-weight: 500; }\n");
        html.append("    .finding-item { background: #ffffff; border: 1px solid #d0d7de; border-left: 4px solid #0969da; border-radius: 4px; padding: 12px 16px; margin-bottom: 12px; }\n");
        html.append("    .finding-HIGH_SUSPICION { border-left-color: #cf222e; background: #fff5f5; }\n");
        html.append("    .finding-MEDIUM_SUSPICION { border-left-color: #d4a72c; background: #fffdf5; }\n");
        html.append("    .finding-LOW_SUSPICION { border-left-color: #0969da; }\n");
        html.append("    .finding-NO_SIGNIFICANT_EVIDENCE { border-left-color: #1a7f37; }\n");
        html.append("    .finding-INCONCLUSIVE { border-left-color: #6e7781; }\n");
        html.append("    .disclaimer-box { background: #fff8c5; border: 1px solid #d4a72c; border-radius: 6px; padding: 14px 18px; font-size: 13px; color: #57606a; margin-top: 24px; }\n");
        html.append("    footer { margin-top: 36px; padding-top: 16px; border-top: 1px solid #d0d7de; font-size: 12px; color: #6e7781; text-align: center; }\n");
        html.append("  </style>\n</head>\n<body>\n");

        html.append("<div class=\"container\">\n");
        html.append("<header>\n");
        html.append("  <div style=\"display:flex; justify-content:space-between; align-items:center;\">\n");
        html.append("    <div>\n");
        html.append("      <h1>StegDetect Forensic Analysis Report</h1>\n");
        html.append("      <p class=\"subtitle\">Image Steganography Forensic Analyzer v2.0.0 | Academic Digital Forensics</p>\n");
        html.append("    </div>\n");
        html.append("    <div>\n");
        String badgeClass = "badge badge-" + (overall != null ? overall.name().toLowerCase(Locale.ROOT) : "inconclusive");
        html.append("      <span class=\"").append(badgeClass).append("\">")
                .append(overall != null ? overall.name().replace("_", " ") : "UNKNOWN")
                .append("</span>\n");
        html.append("    </div>\n");
        html.append("  </div>\n");
        html.append("</header>\n");

        html.append("<div class=\"section-title\">Case &amp; Evidence Identity</div>\n");
        html.append("<div class=\"grid\">\n");
        html.append("  <div class=\"card\"><div class=\"card-title\">Case ID</div><div class=\"card-value\">")
                .append(escapeHtml(caseInfo != null ? caseInfo.getCaseId() : "N/A")).append("</div></div>\n");
        html.append("  <div class=\"card\"><div class=\"card-title\">Evidence ID</div><div class=\"card-value\">")
                .append(escapeHtml(caseInfo != null ? caseInfo.getEvidenceId() : "N/A")).append("</div></div>\n");
        html.append("  <div class=\"card\"><div class=\"card-title\">Lead Examiner</div><div class=\"card-value\">")
                .append(escapeHtml(caseInfo != null ? caseInfo.getExaminerName() : "N/A")).append("</div></div>\n");
        html.append("  <div class=\"card\"><div class=\"card-title\">File Name / Format</div><div class=\"card-value\">")
                .append(escapeHtml(imageInfo != null ? imageInfo.getFileName() + " (" + imageInfo.getFormat().toUpperCase(Locale.ROOT) + ")" : "N/A")).append("</div></div>\n");
        html.append("  <div class=\"card\"><div class=\"card-title\">Dimensions / Size</div><div class=\"card-value\">")
                .append(imageInfo != null ? imageInfo.getWidth() + " &times; " + imageInfo.getHeight() + " px (" + imageInfo.getFileSizeFormatted() + ")" : "N/A").append("</div></div>\n");
        html.append("  <div class=\"card\"><div class=\"card-title\">Acquisition Timestamp</div><div class=\"card-value\">")
                .append(escapeHtml(caseInfo != null ? caseInfo.getAcquisitionTimestampLocal() : "N/A")).append("</div></div>\n");
        html.append("</div>\n");

        html.append("<div style=\"margin-top:14px;\" class=\"card\">\n");
        html.append("  <div class=\"card-title\">SHA-256 Evidence Fingerprint</div>\n");
        html.append("  <div style=\"font-family: monospace; font-size:14px; font-weight:600; color:#0969da;\" class=\"card-value\">")
                .append(escapeHtml(caseInfo != null ? caseInfo.getSha256Hash() : "N/A")).append("</div>\n");
        html.append("</div>\n");

        if (lsb != null) {
            html.append("<div class=\"section-title\">Spatial LSB Statistical Metrics</div>\n");
            html.append("<table>\n");
            html.append("  <thead><tr><th>Channel</th><th>Total Bits</th><th>0-Bits / 1-Bits</th><th>Bit-Flip Rate</th><th>PoV Chi&sup2; (df)</th><th>PoV p-value</th><th>RS Payload Est.</th><th>SPA Payload Est.</th></tr></thead>\n");
            html.append("  <tbody>\n");
            appendChannelRow(html, lsb.getRedStats());
            if (!lsb.isGrayscale()) {
                appendChannelRow(html, lsb.getGreenStats());
                appendChannelRow(html, lsb.getBlueStats());
            }
            html.append("  </tbody>\n</table>\n");
        }

        SpatialFeatureResult sf = findings.getSpatialFeatureResult();
        if (sf != null) {
            html.append("<div class=\"section-title\">Advanced Spatial Steganalysis Features</div>\n");
            html.append("<div class=\"grid\">\n");
            html.append("  <div class=\"card\"><div class=\"card-title\">Weighted Stego (WS) Avg / Max</div><div class=\"card-value\">")
                    .append(String.format(Locale.ROOT, "%.2f%% / %.2f%%", sf.getWsAvg() * 100.0, sf.getWsMax() * 100.0)).append("</div></div>\n");
            html.append("  <div class=\"card\"><div class=\"card-title\">Calibrated HCF-COM Ratio</div><div class=\"card-value\">")
                    .append(String.format(Locale.ROOT, "%.4f", sf.getHcfComRatio())).append("</div></div>\n");
            html.append("  <div class=\"card\"><div class=\"card-title\">LSB Autocorrelation (Lag-1)</div><div class=\"card-value\">")
                    .append(String.format(Locale.ROOT, "%.4f", sf.getLsbAutocorrLag1())).append("</div></div>\n");
            html.append("  <div class=\"card\"><div class=\"card-title\">SPAM P(0,0,0) / Smoothness</div><div class=\"card-value\">")
                    .append(String.format(Locale.ROOT, "%.5f / %.1f%%", sf.getSpamZeroPeak(), sf.getSmoothPixelFraction() * 100.0)).append("</div></div>\n");
            html.append("</div>\n");
        }

        JpegResult jr = findings.getJpegResult();
        if (jr != null && jr.isSupportedBaseline()) {
            html.append("<div class=\"section-title\">JPEG Transform-Domain (DCT) Metrics</div>\n");
            html.append("<div class=\"grid\">\n");
            html.append("  <div class=\"card\"><div class=\"card-title\">Encoding / Est. Quality</div><div class=\"card-value\">")
                    .append(escapeHtml(jr.getSofType())).append(" (Q~").append(jr.getEstimatedQuality()).append(")</div></div>\n");
            html.append("  <div class=\"card\"><div class=\"card-title\">JSteg DCT PoV (Global / Prog)</div><div class=\"card-value\">")
                    .append(String.format(Locale.ROOT, "p=%.4f / %.4f", jr.getJstegPValue(), jr.getJstegProgressiveMaxPValue())).append("</div></div>\n");
            html.append("  <div class=\"card\"><div class=\"card-title\">F5 Beta / AC L1 Divergence</div><div class=\"card-value\">")
                    .append(String.format(Locale.ROOT, "%.4f / %.4f", jr.getF5BetaEstimate(), jr.getCalibrationAcL1Divergence())).append("</div></div>\n");
            html.append("  <div class=\"card\"><div class=\"card-title\">Double-JPEG Score</div><div class=\"card-value\">")
                    .append(String.format(Locale.ROOT, "%.3f (suspected=%b)", jr.getDoubleJpegPeriodicityScore(), jr.isDoubleCompressionSuspected())).append("</div></div>\n");
            html.append("</div>\n");
        }

        if (entropy != null) {
            html.append("<div class=\"section-title\">Shannon Information Entropy</div>\n");
            html.append("<div class=\"grid\">\n");
            html.append("  <div class=\"card\"><div class=\"card-title\">Grayscale Entropy</div><div class=\"card-value\">")
                    .append(String.format(Locale.ROOT, "%.4f", entropy.getGrayscaleEntropy())).append(" bits/pixel</div></div>\n");
            html.append("  <div class=\"card\"><div class=\"card-title\">Red Channel Entropy</div><div class=\"card-value\">")
                    .append(String.format(Locale.ROOT, "%.4f", entropy.getRedChannelEntropy())).append(" bits/pixel</div></div>\n");
            html.append("  <div class=\"card\"><div class=\"card-title\">Green Channel Entropy</div><div class=\"card-value\">")
                    .append(String.format(Locale.ROOT, "%.4f", entropy.getGreenChannelEntropy())).append(" bits/pixel</div></div>\n");
            html.append("  <div class=\"card\"><div class=\"card-title\">Blue Channel Entropy</div><div class=\"card-value\">")
                    .append(String.format(Locale.ROOT, "%.4f", entropy.getBlueChannelEntropy())).append(" bits/pixel</div></div>\n");
            html.append("</div>\n");
        }

        html.append("<div class=\"section-title\">Forensic Visual Artifacts</div>\n");
        html.append("<div class=\"img-grid\">\n");
        if (Files.exists(outputDir.resolve("lsb_plane.png"))) {
            html.append("  <div class=\"img-box\"><img src=\"lsb_plane.png\" alt=\"LSB Plane Visualization\"><div class=\"img-caption\">LSB Bitplane Visualization (lsb_plane.png)</div></div>\n");
        }
        if (Files.exists(outputDir.resolve("histogram.png"))) {
            html.append("  <div class=\"img-box\"><img src=\"histogram.png\" alt=\"Pixel Intensity Histogram\"><div class=\"img-caption\">Channel Intensity Histogram (histogram.png)</div></div>\n");
        }
        if (Files.exists(outputDir.resolve("anomaly_heatmap.png"))) {
            html.append("  <div class=\"img-box\"><img src=\"anomaly_heatmap.png\" alt=\"Local Anomaly Heatmap\"><div class=\"img-caption\">Spatial Block Anomaly Heatmap (anomaly_heatmap.png)</div></div>\n");
        }
        if (Files.exists(outputDir.resolve("residual_map.png"))) {
            html.append("  <div class=\"img-box\"><img src=\"residual_map.png\" alt=\"Spatial Noise Residual Map\"><div class=\"img-caption\">Spatial High-Pass Residual Map (residual_map.png)</div></div>\n");
        }
        html.append("</div>\n");

        html.append("<div class=\"section-title\">Structured Forensic Findings</div>\n");
        if (findings.getFindings().isEmpty()) {
            html.append("<p>No findings recorded.</p>\n");
        } else {
            for (Finding f : findings.getFindings()) {
                html.append("<div class=\"finding-item finding-").append(f.getSeverity().name()).append("\">\n");
                html.append("  <div style=\"display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;\">\n");
                html.append("    <strong style=\"font-size:14px;\">").append(escapeHtml(f.getDetectionMethod())).append("</strong>\n");
                html.append("    <span class=\"badge badge-").append(f.getSeverity().name().toLowerCase(Locale.ROOT)).append("\">")
                        .append(f.getSeverity().name().replace("_", " ")).append("</span>\n");
                html.append("  </div>\n");
                html.append("  <div style=\"font-size:13px; color:#1f2328; margin-bottom:4px;\"><strong>Observed:</strong> ")
                        .append(escapeHtml(f.getObservedMeasurement())).append("</div>\n");
                html.append("  <div style=\"font-size:12px; color:#57606a; margin-bottom:4px;\"><strong>Reasoning:</strong> ")
                        .append(escapeHtml(f.getReasoning())).append("</div>\n");
                html.append("  <div style=\"font-size:12px; color:#cf222e;\"><strong>Limitations:</strong> ")
                        .append(escapeHtml(f.getConfidenceLimitations())).append("</div>\n");
                html.append("</div>\n");
            }
        }

        html.append("<div class=\"section-title\">Investigative Conclusion</div>\n");
        html.append("<div class=\"card\" style=\"background:#ffffff; border-left:4px solid #0969da;\">\n");
        html.append("  <p style=\"font-size:14px; margin:0;\">")
                .append(escapeHtml(findings.getOverallConclusion()).replace("\n", "<br>")).append("</p>\n");
        html.append("</div>\n");

        html.append("<div class=\"disclaimer-box\">\n");
        html.append("  <strong>Academic Forensic Disclaimer:</strong> StegDetect is an academic research and education tool. ")
                .append("Statistical steganalysis produces probabilistic indicators, not legal certification.");
        html.append("</div>\n");

        html.append("<footer>\n");
        html.append("  Generated by StegDetect v2.0.0 &bull; Timestamp: ")
                .append(OffsetDateTime.now().format(CaseInfo.HUMAN_FORMATTER)).append("\n");
        html.append("</footer>\n");

        html.append("</div>\n</body>\n</html>\n");

        Path htmlPath = outputDir.resolve("forensic_report.html");
        Files.writeString(htmlPath, html.toString());
        return htmlPath;
    }

    private void appendChannelRow(StringBuilder html, LsbResult.ChannelStats stats) {
        if (stats == null) return;
        html.append("<tr>\n");
        html.append("  <td><strong>").append(escapeHtml(stats.getChannelName())).append("</strong></td>\n");
        html.append("  <td>").append(String.format(Locale.ROOT, "%,d", stats.getTotalBits())).append("</td>\n");
        html.append("  <td>").append(String.format(Locale.ROOT, "%.2f%% / %.2f%%", stats.getZeroPercent(), stats.getOnePercent())).append("</td>\n");
        html.append("  <td>").append(String.format(Locale.ROOT, "%.4f", stats.getBitFlipRate())).append("</td>\n");
        html.append("  <td>").append(String.format(Locale.ROOT, "%.2f (%d)", stats.getChiSquareStatistic(), stats.getDegreesOfFreedom())).append("</td>\n");
        html.append("  <td>").append(String.format(Locale.ROOT, "%.6f", stats.getChiSquarePValue())).append("</td>\n");
        html.append("  <td><strong>").append(String.format(Locale.ROOT, "%.2f%%", stats.getRsEstimatedPayloadRate() * 100.0)).append("</strong></td>\n");
        html.append("  <td><strong>").append(String.format(Locale.ROOT, "%.2f%%", stats.getSpaEstimatedPayloadRate() * 100.0)).append("</strong></td>\n");
        html.append("</tr>\n");
    }

    private String escapeHtml(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
    }
}
