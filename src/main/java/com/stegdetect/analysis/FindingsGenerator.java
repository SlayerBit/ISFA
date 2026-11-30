package com.stegdetect.analysis;

import com.stegdetect.model.*;
import com.stegdetect.model.ForensicFindings.SuspicionLevel;

import java.util.Locale;
import java.util.Set;

/**
 * Multi-indicator rule-based forensic findings and classification generator.
 *
 * Combines independent indicators across:
 * 1. Spatial LSB detectors (PoV global & progressive, RS, SPA, Windowed/2D Spatial Blocks)
 * 2. Advanced spatial features (Weighted Stego WS, Calibrated HCF-COM, SPAM Markov, texture metrics)
 * 3. JPEG transform-domain DCT detectors (JSteg PoV, F5 calibration shrinkage, AC L1, Double-JPEG)
 * 4. Shannon entropy (intensity & LSB plane) and EXIF metadata
 */
public class FindingsGenerator {

    public void generateFindings(ForensicFindings findings) {
        generateFindings(findings, "balanced", null);
    }

    public void generateFindings(ForensicFindings findings, String profile, Set<String> detectorFilter) {
        boolean isJpeg = isJpegFormat(findings.getImageInfo());
        String prof = (profile == null) ? "balanced" : profile.toLowerCase(Locale.ROOT);
        double profileOffset = switch (prof) {
            case "strict", "high-precision" -> 0.025;
            case "sensitive", "low-rate" -> -0.015;
            default -> 0.0;
        };

        if (isEnabled(detectorFilter, "metadata", "exif")) {
            analyzeMetadata(findings);
        }
        if (isEnabled(detectorFilter, "entropy")) {
            analyzeEntropy(findings);
        }
        if (isJpeg) {
            analyzeJpeg(findings, detectorFilter);
            analyzeLsb(findings, true, profileOffset, detectorFilter);
        } else {
            analyzeLsb(findings, false, profileOffset, detectorFilter);
            analyzeSpatialFeatures(findings, profileOffset, detectorFilter);
        }
        computeOverallSuspicion(findings, isJpeg);
    }

    private boolean isEnabled(Set<String> filter, String... keys) {
        if (filter == null || filter.isEmpty()) return true;
        for (String k : keys) {
            if (filter.contains(k.toLowerCase(Locale.ROOT))) return true;
        }
        return false;
    }

    private boolean isJpegFormat(ImageInfo info) {
        if (info == null) return false;
        String fmt = info.getFormat().toLowerCase(Locale.ROOT);
        return fmt.contains("jpeg") || fmt.contains("jpg");
    }

    private void analyzeMetadata(ForensicFindings findings) {
        MetadataResult metadata = findings.getMetadataResult();
        if (metadata == null) return;

        if (metadata.isEmpty()) {
            findings.addFinding(
                    SuspicionLevel.NO_SIGNIFICANT_EVIDENCE,
                    "Metadata",
                    "EXIF Metadata Inspection",
                    "No EXIF metadata fields present",
                    "Lossless web/graphics formats (PNG, BMP) typically omit EXIF headers",
                    "Absence of EXIF metadata is standard for synthetic, exported, or privacy-scrubbed images",
                    "Cannot infer manipulation solely from absent metadata",
                    "No EXIF metadata was found. This is standard behavior for PNG/BMP files."
            );
        } else {
            findings.addFinding(
                    SuspicionLevel.NO_SIGNIFICANT_EVIDENCE,
                    "Metadata",
                    "EXIF Metadata Inspection",
                    metadata.getMetadata().size() + " metadata field(s) extracted",
                    "Original camera captures contain standard EXIF tags (Make, Model, Exposure)",
                    "Metadata structure successfully parsed",
                    "Metadata can be modified or scrubbed independently of pixel payloads",
                    "EXIF metadata is present and was successfully extracted."
            );

            if (metadata.getValue("Software") != null) {
                findings.addFinding(
                        SuspicionLevel.LOW_SUSPICION,
                        "Metadata",
                        "EXIF Software Tag Inspection",
                        "Software: " + metadata.getValue("Software"),
                        "Direct camera captures typically record firmware rather than editing software",
                        "Software tag indicates post-capture processing or re-saving",
                        "Editing software tags are routine in legitimate workflows and never prove steganography",
                        "Image was processed or saved by software: " + metadata.getValue("Software")
                );
            }

            if (metadata.getValue("GPS Latitude") != null) {
                findings.addFinding(
                        SuspicionLevel.NO_SIGNIFICANT_EVIDENCE,
                        "Metadata",
                        "EXIF Geolocation Extraction",
                        String.format(Locale.ROOT, "Lat: %s, Lon: %s",
                                metadata.getValue("GPS Latitude"), metadata.getValue("GPS Longitude")),
                        "Camera/smartphone capture with location services enabled",
                        "Geolocation tags present",
                        "GPS tags can be altered independently of pixel data",
                        "Image contains embedded GPS coordinates."
                );
            }
        }
    }

    private void analyzeEntropy(ForensicFindings findings) {
        EntropyResult entropy = findings.getEntropyResult();
        if (entropy == null) return;

        double grayH = entropy.getGrayscaleEntropy();
        findings.addFinding(
                SuspicionLevel.NO_SIGNIFICANT_EVIDENCE,
                "Entropy",
                "Shannon Information Entropy",
                String.format(Locale.ROOT, "Grayscale H = %.4f bits/pixel (LSB H: R=%.4f, G=%.4f, B=%.4f)",
                        grayH, entropy.getRedLsbEntropy(), entropy.getGreenLsbEntropy(), entropy.getBlueLsbEntropy()),
                "Natural photographs typically exhibit H in [6.0, 7.5]; simple graphics < 4.0; noise > 7.7",
                "Shannon entropy quantifies pixel intensity uncertainty across the image",
                "High entropy occurs naturally in textured photographs and random noise; never conclusive on its own",
                String.format(Locale.ROOT, "Grayscale entropy is %.4f bits/pixel. %s", grayH, entropy.getInterpretation())
        );

        double maxChannelH = Math.max(entropy.getRedChannelEntropy(),
                Math.max(entropy.getGreenChannelEntropy(), entropy.getBlueChannelEntropy()));

        if (grayH >= 7.60 || maxChannelH >= 7.85) {
            findings.addFinding(
                    SuspicionLevel.LOW_SUSPICION,
                    "Entropy",
                    "High-Entropy Anomaly Detector",
                    String.format(Locale.ROOT, "Grayscale H = %.4f bits/pixel, Max Channel H = %.4f", grayH, maxChannelH),
                    "Natural photographs usually have H in [6.0, 7.5] unless heavily textured or noisy",
                    "Pixel distribution is close to maximum theoretical randomness (uniform distribution)",
                    "High entropy can be caused by random noise, heavy sensor grain, or dense textures",
                    "Elevated entropy observed. Consistent with random noise, dense texture, or high-rate encrypted data."
            );
        }
    }

    private void analyzeJpeg(ForensicFindings findings, Set<String> detectorFilter) {
        JpegResult j = findings.getJpegResult();
        if (j == null) return;

        if (!j.isSupportedBaseline()) {
            findings.addFinding(
                    SuspicionLevel.INCONCLUSIVE,
                    "JPEG Steganalysis",
                    "JPEG Bitstream DCT Parser",
                    "SOF Type: " + j.getSofType(),
                    "Baseline sequential JPEG (SOF0) required for direct DCT coefficient decoding",
                    "Non-baseline/progressive JPEG encoding requires multi-scan progressive decoding",
                    "Progressive DCT decoding is not supported in this version",
                    "Non-baseline JPEG detected (" + j.getSofType() + "); transform-domain DCT analysis inconclusive."
            );
            return;
        }

        // 1. JSteg PoV Chi-Square on quantized AC coefficients
        if (isEnabled(detectorFilter, "jpeg", "jsteg", "jsteg-dct")) {
            double pVal = Math.max(j.getJstegPValue(), j.getJstegProgressiveMaxPValue());
            boolean jstegHit = (j.getJstegPValue() >= 0.95 && j.getJstegPairsEvaluated() >= 6)
                    || j.getJstegProgressiveMaxPValue() >= 0.90
                    || (j.getJstegProgressiveMaxPValue() >= 0.45 && j.getCalibrationAcL1Divergence() >= 0.05)
                    || j.getCalibrationAcL1Divergence() >= 0.072;
            if (jstegHit && (j.getJstegPValue() >= 0.50 || j.getJstegProgressiveMaxPValue() >= 0.45 || j.getF5BetaEstimate() < 0.05)) {
                SuspicionLevel lvl = (pVal >= 0.98 || j.getCalibrationAcL1Divergence() >= 0.085)
                        ? SuspicionLevel.HIGH_SUSPICION : SuspicionLevel.MEDIUM_SUSPICION;
                findings.addFinding(
                        lvl,
                        "JPEG Steganalysis",
                        "JSteg DCT Pairs-of-Values Chi-Square",
                        String.format(Locale.ROOT, "Global p=%.6f, Progressive max p=%.6f (chi2=%.2f, df=%d, Q~%d, AC L1=%.4f)",
                                j.getJstegPValue(), j.getJstegProgressiveMaxPValue(),
                                j.getJstegChiSquare(), j.getJstegDf(), j.getEstimatedQuality(),
                                j.getCalibrationAcL1Divergence()),
                        "Clean JPEG images show natural geometric decay across quantized AC pairs (p < 0.05)",
                        "JSteg replaces LSBs of quantized AC coefficients (|c| >= 2), equalizing {2k, 2k+1} counts",
                        "Very small JSteg payloads (<10% bpnac) or very high compression can reduce chi-square power",
                        "Quantized DCT AC pair frequencies match JSteg steganographic equalization."
                );
            }
        }

        // 2. Calibrated F5 / AC Histogram Divergence
        if (isEnabled(detectorFilter, "jpeg", "f5", "f5-cal", "double-jpg")) {
            if (j.getF5BetaEstimate() >= 0.07 || j.getCalibrationAcL1Divergence() >= 0.08) {
                if (j.isDoubleCompressionSuspected() && j.getDoubleJpegPeriodicityScore() >= 0.35) {
                    findings.addFinding(
                            SuspicionLevel.MEDIUM_SUSPICION,
                            "JPEG Steganalysis",
                            "Double-JPEG Compression & Calibration Divergence",
                            String.format(Locale.ROOT, "Double-JPEG periodicity=%.3f, AC L1=%.4f, F5 beta=%.3f, blockiness=%.3f",
                                    j.getDoubleJpegPeriodicityScore(), j.getCalibrationAcL1Divergence(),
                                    j.getF5BetaEstimate(), j.getBlockinessRatio()),
                            "Single-compressed JPEGs have periodicity < 0.25 and AC L1 < 0.05",
                            "Double quantization creates periodic comb gaps in AC histograms and elevates calibration divergence",
                            "Re-saving a JPEG at a different quality causes double-JPEG artifacts without steganography",
                            "Double-JPEG compression signature detected; elevated calibration divergence may stem from re-compression or F5/UERD."
                    );
                } else {
                    SuspicionLevel lvl = (j.getF5BetaEstimate() >= 0.12 || j.getCalibrationAcL1Divergence() >= 0.12)
                            ? SuspicionLevel.HIGH_SUSPICION : SuspicionLevel.MEDIUM_SUSPICION;
                    findings.addFinding(
                            lvl,
                            "JPEG Steganalysis",
                            "Calibrated DCT Histogram & F5 Shrinkage Analysis",
                            String.format(Locale.ROOT, "F5 beta=%.4f, AC L1=%.4f, 0/+-1 ratio obs=%.3f vs cal=%.3f",
                                    j.getF5BetaEstimate(), j.getCalibrationAcL1Divergence(),
                                    j.getF5ZeroToOneRatioObserved(), j.getF5ZeroToOneRatioCalibrated()),
                            "Single-compressed clean JPEGs yield F5 beta < 0.05 and AC L1 divergence < 0.05",
                            "4x4 cropped calibration reconstructs the cover AC distribution; F5 shrinkage increases zeros while UERD/J-UNIWARD perturb AC tails",
                            "Extreme high-frequency textures or non-standard quantization tables can shift calibrated AC distributions",
                            "Calibrated quantized DCT AC distribution deviates significantly from expected clean JPEG baseline."
                    );
                }
            } else if (j.isDoubleCompressionSuspected()) {
                findings.addFinding(
                        SuspicionLevel.LOW_SUSPICION,
                        "JPEG Steganalysis",
                        "Double-JPEG Quantization Periodicity",
                        String.format(Locale.ROOT, "Periodicity score = %.3f (Q~%d)",
                                j.getDoubleJpegPeriodicityScore(), j.getEstimatedQuality()),
                        "Single-compressed JPEGs yield periodicity < 0.25",
                        "Alternating empty/spiked AC histogram bins indicate prior quantization at a different quality factor",
                        "Double compression indicates re-saving/editing, not necessarily steganography",
                        "Double-JPEG compression artifacts observed."
                );
            }
        }
    }

    private void analyzeLsb(ForensicFindings findings, boolean isJpeg, double profileOffset, Set<String> detectorFilter) {
        LsbResult lsb = findings.getLsbResult();
        if (lsb == null) return;

        if (isJpeg) {
            findings.addFinding(
                    SuspicionLevel.NO_SIGNIFICANT_EVIDENCE,
                    "Spatial Caveat",
                    "Spatial-Domain LSB Applicability Check",
                    "JPEG Lossy Format Detected",
                    "Spatial-domain LSB steganography requires lossless representation (PNG, BMP, TIFF)",
                    "JPEG compression applies 8x8 DCT quantization, destroying spatial LSBs; transform-domain DCT detectors were executed instead",
                    "Spatial pixel metrics on decoded JPEGs are informational only",
                    "Spatial LSB detectors skipped/informational for JPEG; rely on JPEG DCT-domain indicators."
            );
            return;
        }

        LsbResult.ChannelStats r = lsb.getRedStats();
        LsbResult.ChannelStats g = lsb.getGreenStats();
        LsbResult.ChannelStats b = lsb.getBlueStats();
        boolean isGray = lsb.isGrayscale();

        // Cover texture awareness from SpatialFeatureResult (if computed)
        SpatialFeatureResult sf = findings.getSpatialFeatureResult();
        double resEnergy = (sf != null) ? sf.getMeanResidualEnergy() : 0.0;
        double smoothFrac = (sf != null) ? sf.getSmoothPixelFraction() : 0.6;
        boolean heavyTexture = (resEnergy >= 5.2 || smoothFrac <= 0.38);
        double textureMargin = heavyTexture ? Math.min(0.14, 0.025 * Math.max(0.0, resEnergy - 3.8)) : 0.0;

        // 1. Pairs-of-Values (PoV) Chi-Square test
        double maxPoVPVal = isGray ? r.getChiSquarePValue()
                : Math.max(r.getChiSquarePValue(), Math.max(g.getChiSquarePValue(), b.getChiSquarePValue()));
        int bestPairs = isGray ? r.getIncludedPairs()
                : Math.max(r.getIncludedPairs(), Math.max(g.getIncludedPairs(), b.getIncludedPairs()));

        double maxProgPVal = isGray ? r.getProgressiveMaxPValue()
                : Math.max(r.getProgressiveMaxPValue(), Math.max(g.getProgressiveMaxPValue(), b.getProgressiveMaxPValue()));
        boolean progDetected = r.isProgressiveSequentialDetected()
                || (!isGray && (g.isProgressiveSequentialDetected() || b.isProgressiveSequentialDetected()));

        if (isEnabled(detectorFilter, "pov")) {
            if (maxPoVPVal >= 0.95 && bestPairs >= 10) {
                SuspicionLevel level = (maxPoVPVal >= 0.99) ? SuspicionLevel.HIGH_SUSPICION : SuspicionLevel.MEDIUM_SUSPICION;
                findings.addFinding(
                        level,
                        "LSB Steganalysis",
                        "Pairs-of-Values Chi-Square Test (Westfeld & Pfitzmann)",
                        String.format(Locale.ROOT, "Global PoV p-value = %.6f (R=%.4f, G=%.4f, B=%.4f)", maxPoVPVal,
                                r.getChiSquarePValue(), g.getChiSquarePValue(), b.getChiSquarePValue()),
                        "Clean natural images typically yield p-value < 0.05 (adjacent pairs differ naturally)",
                        "LSB replacement equalizes counts within {2i, 2i+1} pairs",
                        "Flat/quantized graphics or pure random noise can also equalize pair counts",
                        "Global Pairs-of-Values chi-square test aligns with the LSB replacement model."
                );
            } else if (progDetected && maxProgPVal >= 0.95) {
                findings.addFinding(
                        SuspicionLevel.MEDIUM_SUSPICION,
                        "LSB Steganalysis",
                        "Progressive Prefix PoV Chi-Square Scan",
                        String.format(Locale.ROOT, "Prefix peak p-value = %.6f (R=%.4f, G=%.4f, B=%.4f)",
                                maxProgPVal, r.getProgressiveMaxPValue(), g.getProgressiveMaxPValue(), b.getProgressiveMaxPValue()),
                        "Clean images reject pair equality across raster prefixes (p < 0.05)",
                        "Sequential LSB embedding equalizes PoV pairs inside the initial payload prefix before dropping",
                        "Highly uniform borders can yield few valid pairs; corroborated with windowed metrics",
                        "Progressive prefix PoV scan detected sequential pair-equalization near the image origin."
                );
            }
        }

        // 2. RS & SPA structural detectors (texture-calibrated)
        double maxRs = isGray ? r.getRsEstimatedPayloadRate()
                : Math.max(r.getRsEstimatedPayloadRate(), Math.max(g.getRsEstimatedPayloadRate(), b.getRsEstimatedPayloadRate()));
        double maxSpa = isGray ? r.getSpaEstimatedPayloadRate()
                : Math.max(r.getSpaEstimatedPayloadRate(), Math.max(g.getSpaEstimatedPayloadRate(), b.getSpaEstimatedPayloadRate()));

        double avgRs = isGray ? r.getRsEstimatedPayloadRate()
                : (r.getRsEstimatedPayloadRate() + g.getRsEstimatedPayloadRate() + b.getRsEstimatedPayloadRate()) / 3.0;
        double avgSpa = isGray ? r.getSpaEstimatedPayloadRate()
                : (r.getSpaEstimatedPayloadRate() + g.getSpaEstimatedPayloadRate() + b.getSpaEstimatedPayloadRate()) / 3.0;

        double rsHighThresh = Math.max(0.06, 0.12 + textureMargin + profileOffset);
        double rsMedThresh = Math.max(0.04, 0.075 + textureMargin + profileOffset);
        double spaHighThresh = Math.max(0.055, 0.11 + textureMargin + profileOffset);
        double spaMedThresh = Math.max(0.035, 0.065 + textureMargin + profileOffset);

        if (isEnabled(detectorFilter, "rs")) {
            if (maxRs >= rsHighThresh || (maxRs >= rsMedThresh && avgRs >= Math.max(0.03, 0.055 + 0.6 * textureMargin + 0.6 * profileOffset))) {
                SuspicionLevel lvl = (maxRs >= rsHighThresh && (maxSpa >= 0.055 + 0.5 * textureMargin || avgRs >= 0.10 + textureMargin))
                        ? SuspicionLevel.HIGH_SUSPICION : SuspicionLevel.MEDIUM_SUSPICION;
                findings.addFinding(
                        lvl,
                        "LSB Steganalysis",
                        "RS Steganalysis (Fridrich et al.)",
                        String.format(Locale.ROOT, "RS max=%.1f%%, avg=%.1f%% (R=%.1f%%, G=%.1f%%, B=%.1f%%)",
                                maxRs * 100.0, avgRs * 100.0,
                                r.getRsEstimatedPayloadRate() * 100.0,
                                g.getRsEstimatedPayloadRate() * 100.0,
                                b.getRsEstimatedPayloadRate() * 100.0),
                        String.format(Locale.ROOT, "Expected clean baseline < %.1f%% (texture-adjusted)", rsMedThresh * 100.0),
                        "RS measures divergence between regular/singular groups under dual flipping masks M and -M",
                        "Extreme synthetic patterns, film grain, or pure random noise elevate baseline estimates",
                        String.format(Locale.ROOT, "RS Steganalysis estimates %.1f%% (max channel) modified LSB capacity.", maxRs * 100.0)
                );
            } else if (maxRs >= Math.max(0.035, 0.055 + profileOffset) && (avgRs >= 0.035 || maxSpa >= 0.025) && !heavyTexture) {
                findings.addFinding(
                        SuspicionLevel.LOW_SUSPICION,
                        "LSB Steganalysis",
                        "RS Steganalysis (Fridrich et al.)",
                        String.format(Locale.ROOT, "RS max=%.1f%% (R=%.1f%%, G=%.1f%%, B=%.1f%%)",
                                maxRs * 100.0,
                                r.getRsEstimatedPayloadRate() * 100.0,
                                g.getRsEstimatedPayloadRate() * 100.0,
                                b.getRsEstimatedPayloadRate() * 100.0),
                        "Clean natural photographs typically yield RS estimates < 5.0%",
                        "Mild RS divergence observed",
                        "Natural high-frequency textures can produce 3%-6% RS variance",
                        "Mild RS signal observed; requires corroboration from SPA/WS/localized detectors."
                );
            }
        }

        if (isEnabled(detectorFilter, "spa")) {
            if (maxSpa >= spaHighThresh || (maxSpa >= spaMedThresh && avgSpa >= Math.max(0.03, 0.05 + 0.6 * textureMargin + 0.6 * profileOffset))) {
                SuspicionLevel lvl = (maxSpa >= spaHighThresh && (maxRs >= 0.055 + 0.5 * textureMargin || avgSpa >= 0.09 + textureMargin))
                        ? SuspicionLevel.HIGH_SUSPICION : SuspicionLevel.MEDIUM_SUSPICION;
                findings.addFinding(
                        lvl,
                        "LSB Steganalysis",
                        "Sample Pair Analysis (Dumitrescu et al.)",
                        String.format(Locale.ROOT, "SPA max=%.1f%%, avg=%.1f%% (R=%.1f%%, G=%.1f%%, B=%.1f%%)",
                                maxSpa * 100.0, avgSpa * 100.0,
                                r.getSpaEstimatedPayloadRate() * 100.0,
                                g.getSpaEstimatedPayloadRate() * 100.0,
                                b.getSpaEstimatedPayloadRate() * 100.0),
                        String.format(Locale.ROOT, "Expected clean baseline < %.1f%% (texture-adjusted)", spaMedThresh * 100.0),
                        "SPA detects parity asymmetry disruptions among horizontally and vertically adjacent pixel pairs",
                        "Synthetic step edges, dense grain, or noise carriers can bias pair symmetry",
                        String.format(Locale.ROOT, "Sample Pair Analysis estimates %.1f%% (max channel) LSB replacement rate.", maxSpa * 100.0)
                );
            } else if (maxSpa >= Math.max(0.035, 0.055 + profileOffset) && (avgSpa >= 0.035 || maxRs >= 0.025) && !heavyTexture) {
                findings.addFinding(
                        SuspicionLevel.LOW_SUSPICION,
                        "LSB Steganalysis",
                        "Sample Pair Analysis (Dumitrescu et al.)",
                        String.format(Locale.ROOT, "SPA max=%.1f%% (R=%.1f%%, G=%.1f%%, B=%.1f%%)",
                                maxSpa * 100.0,
                                r.getSpaEstimatedPayloadRate() * 100.0,
                                g.getSpaEstimatedPayloadRate() * 100.0,
                                b.getSpaEstimatedPayloadRate() * 100.0),
                        "Clean natural photographs typically yield SPA estimates < 4.5%",
                        "Borderline SPA parity offset detected",
                        "Fine textures can create small SPA offsets",
                        "Borderline SPA estimate observed; insufficient on its own for high confidence."
                );
            }
        }

        // Corroborated low-rate consensus between RS and SPA on non-heavy-texture images
        if (isEnabled(detectorFilter, "rs", "spa")) {
            if (!heavyTexture && avgRs >= Math.max(0.015, 0.025 + 0.5 * profileOffset)
                    && avgSpa >= Math.max(0.015, 0.025 + 0.5 * profileOffset)
                    && maxRs < rsMedThresh && maxSpa < spaMedThresh) {
                findings.addFinding(
                        SuspicionLevel.MEDIUM_SUSPICION,
                        "LSB Steganalysis",
                        "Corroborated RS + SPA Low-Rate Consensus",
                        String.format(Locale.ROOT, "Consensus low-rate estimate: RS avg=%.2f%%, SPA avg=%.2f%%",
                                avgRs * 100.0, avgSpa * 100.0),
                        "Clean smooth/moderate photographs typically yield < 2.5% on both RS and SPA",
                        "Consistent positive payload estimates across both independent structural estimators suggest low-rate LSB modification",
                        "Borderline 2.5%-5% estimates can occasionally arise from film grain or post-processing",
                        String.format(Locale.ROOT, "RS (%.2f%%) and SPA (%.2f%%) jointly indicate low-rate LSB modification.",
                                avgRs * 100.0, avgSpa * 100.0)
                );
            }

            // Detector disagreement diagnostic
            if (Math.abs(maxRs - maxSpa) >= 0.25 && Math.max(maxRs, maxSpa) >= 0.25) {
                findings.addFinding(
                        SuspicionLevel.NO_SIGNIFICANT_EVIDENCE,
                        "Diagnostics",
                        "Detector Agreement Check (RS vs SPA)",
                        String.format(Locale.ROOT, "Divergence |RS_max - SPA_max| = %.1f%% (RS=%.1f%%, SPA=%.1f%%)",
                                Math.abs(maxRs - maxSpa) * 100.0, maxRs * 100.0, maxSpa * 100.0),
                        "True uniform LSB replacement produces consistent RS and SPA estimates",
                        "Large divergence between RS and SPA often occurs on synthetic graphics or structured textures",
                        "Do not interpret single-detector spikes on artificial patterns as conclusive steganography",
                        "RS and SPA estimates diverge substantially, indicating possible synthetic/textured cover effects."
                );
            }
        }

        // 3. Windowed Sequential & 2D Spatial Block Anomaly Detection
        if (isEnabled(detectorFilter, "windowed", "pov")) {
            int seqLen = 0;
            int totalSpatialBlocks = 0;
            int maxSpatialBlocks = 0;
            int seqChannels = 0;
            int blkChannels = 0;
            int blockPovChannels = 0;
            int totalBlockPovCount = 0;
            for (LsbResult.ChannelStats cs : isGray ? new LsbResult.ChannelStats[]{r} : new LsbResult.ChannelStats[]{r, g, b}) {
                if (cs.getWindowedAnalysis() != null) {
                    int s = cs.getWindowedAnalysis().getContiguousAnomalousFromStart();
                    int bl = cs.getWindowedAnalysis().getAnomalousSpatialBlocks();
                    if (s > 0) seqChannels++;
                    if (bl > 0) blkChannels++;
                    seqLen = Math.max(seqLen, s);
                    totalSpatialBlocks += bl;
                    maxSpatialBlocks = Math.max(maxSpatialBlocks, bl);
                    boolean chPov = false;
                    for (WindowedLsbAnalysis.WindowStats bs : cs.getWindowedAnalysis().getBlockStatsList()) {
                        if (bs.isAnomalous() && bs.getChiSquarePValue() >= 0.95) {
                            chPov = true;
                            totalBlockPovCount++;
                        }
                    }
                    if (chPov) blockPovChannels++;
                }
            }

            boolean confirmedLocalized = isGray
                    ? (seqLen >= 1 || maxSpatialBlocks >= 2 || blockPovChannels >= 1)
                    : (seqChannels >= 2 || blkChannels >= 2 || blockPovChannels >= 2 || totalBlockPovCount >= 2 || progDetected);

            if (confirmedLocalized && (seqLen >= 1 || maxSpatialBlocks >= 1)) {
                SuspicionLevel winLevel = (seqChannels >= 2 || blkChannels >= 2 || maxSpatialBlocks >= 2 || progDetected || blockPovChannels >= 2)
                        ? SuspicionLevel.HIGH_SUSPICION : SuspicionLevel.MEDIUM_SUSPICION;
                findings.addFinding(
                        winLevel,
                        "LSB Steganalysis",
                        "Windowed & 2D Spatial Block LSB Analysis",
                        String.format(Locale.ROOT, "Origin sequential windows=%d (ch=%d), anomalous 2D spatial blocks=%d max/%d total (ch=%d, PoV blk=%d)",
                                seqLen, seqChannels, maxSpatialBlocks, totalSpatialBlocks, blkChannels, totalBlockPovCount),
                        "Clean natural images maintain consistent local PoV and pair statistics across channels and blocks",
                        "Localized embedding alters LSB pair equality and structural statistics inside specific windows/blocks relative to image baseline",
                        "Small sample windows have higher variance; localized anomalies are confirmed via multi-channel consensus or Bonferroni PoV",
                        String.format(Locale.ROOT, "Localized LSB anomaly detected (%d origin window(s), %d spatial block(s)).",
                                seqLen, maxSpatialBlocks)
                );
            }
        }

        // 4. Bit-flip transition rate across all active channels
        if (isEnabled(detectorFilter, "lsb", "bitflip")) {
            boolean highFlip = isGray ? r.getBitFlipRate() >= 0.492
                    : (r.getBitFlipRate() >= 0.492 && g.getBitFlipRate() >= 0.492 && b.getBitFlipRate() >= 0.492);
            if (highFlip) {
                findings.addFinding(
                        SuspicionLevel.MEDIUM_SUSPICION,
                        "LSB Steganalysis",
                        "Adjacent Bit Transition Rate",
                        String.format(Locale.ROOT, "Bit-flip rates: R=%.4f, G=%.4f, B=%.4f",
                                r.getBitFlipRate(), g.getBitFlipRate(), b.getBitFlipRate()),
                        "Natural continuous-tone images typically show spatial LSB correlation (< 0.485); uncorrelated bits ~0.500",
                        "Near-0.50 transition rate indicates independent LSBs across horizontal and vertical neighbors",
                        "High-ISO camera noise, film grain, and pure white noise also yield ~0.50 bit-flip rates",
                        "LSB transition rates match uncorrelated random data."
                );
            }
        }
    }

    private void analyzeSpatialFeatures(ForensicFindings findings, double profileOffset, Set<String> detectorFilter) {
        if (!isEnabled(detectorFilter, "ws", "spam", "hcf")) return;
        SpatialFeatureResult sf = findings.getSpatialFeatureResult();
        if (sf == null) return;

        if (isEnabled(detectorFilter, "ws")) {
            boolean heavyTexture = (sf.getMeanResidualEnergy() >= 5.2 || sf.getSmoothPixelFraction() <= 0.38);
            double wsThresh = Math.max(0.035, (heavyTexture ? 0.115 : 0.065) + profileOffset);

            if (sf.getWsAvg() >= wsThresh || (sf.getWsMax() >= wsThresh + 0.04 && sf.getWsAvg() >= Math.max(0.025, 0.05 + profileOffset) && !heavyTexture)) {
                SuspicionLevel lvl = (sf.getWsAvg() >= wsThresh + 0.04) ? SuspicionLevel.HIGH_SUSPICION : SuspicionLevel.MEDIUM_SUSPICION;
                findings.addFinding(
                        lvl,
                        "Advanced Steganalysis",
                        "Weighted Stego (WS) Estimator (Fridrich & Goljan)",
                        String.format(Locale.ROOT, "WS avg=%.2f%%, max=%.2f%% (R=%.2f%%, G=%.2f%%, B=%.2f%%) | smooth=%.1f%%",
                                sf.getWsAvg() * 100.0, sf.getWsMax() * 100.0,
                                sf.getWsRed() * 100.0, sf.getWsGreen() * 100.0, sf.getWsBlue() * 100.0,
                                sf.getSmoothPixelFraction() * 100.0),
                        String.format(Locale.ROOT, "Clean covers yield WS < %.1f%% (texture-calibrated)", wsThresh * 100.0),
                        "WS weights local linear prediction residuals by inverse local variance, minimizing noise in smooth regions",
                        "Clipped highlights (254/255) or dense film grain can introduce small positive WS parity bias",
                        String.format(Locale.ROOT, "Weighted Stego estimator indicates %.2f%% average LSB modification.", sf.getWsAvg() * 100.0)
                );
            }
        }
    }

    private void computeOverallSuspicion(ForensicFindings findings, boolean isJpeg) {
        int highCount = 0;
        int medCount = 0;
        int lowStegCount = 0;
        int nonStegLowCount = 0;

        for (ForensicFindings.Finding f : findings.getFindings()) {
            boolean isSteg = "LSB Steganalysis".equals(f.getCategory())
                    || "Advanced Steganalysis".equals(f.getCategory())
                    || "JPEG Steganalysis".equals(f.getCategory());
            if (isSteg) {
                if (f.getSeverity() == SuspicionLevel.HIGH_SUSPICION) highCount++;
                else if (f.getSeverity() == SuspicionLevel.MEDIUM_SUSPICION) medCount++;
                else if (f.getSeverity() == SuspicionLevel.LOW_SUSPICION) lowStegCount++;
            } else if (f.getSeverity() == SuspicionLevel.LOW_SUSPICION) {
                nonStegLowCount++;
            }
        }

        if (isJpeg) {
            JpegResult j = findings.getJpegResult();
            if (j == null || !j.isSupportedBaseline()) {
                findings.setOverallSuspicionLevel(SuspicionLevel.INCONCLUSIVE);
                findings.setOverallConclusion(
                        "IMAGE FORMAT LIMITATION: Non-baseline or unreadable JPEG stream; "
                                + "spatial-domain LSB analysis is inapplicable and DCT coefficients could not be decoded."
                );
                return;
            }
            if (highCount >= 1 || medCount >= 2) {
                findings.setOverallSuspicionLevel(SuspicionLevel.HIGH_SUSPICION);
                findings.setOverallConclusion(
                        "HIGH SUSPICION OF JPEG-DOMAIN STEGANOGRAPHY: Transform-domain DCT analysis detected "
                                + "significant anomalies in quantized AC coefficient statistics (JSteg PoV and/or F5 calibration).");
            } else if (medCount == 1) {
                findings.setOverallSuspicionLevel(SuspicionLevel.MEDIUM_SUSPICION);
                findings.setOverallConclusion(
                        "MEDIUM SUSPICION IN JPEG DCT DOMAIN: Moderate deviations observed in quantized DCT AC distributions "
                                + "or double-JPEG calibration metrics. Re-compression or adaptive embedding may contribute.");
            } else if (lowStegCount >= 1 || nonStegLowCount >= 1) {
                findings.setOverallSuspicionLevel(SuspicionLevel.LOW_SUSPICION);
                findings.setOverallConclusion(
                        "LOW SUSPICION (JPEG DCT DOMAIN): Minor re-compression or metadata indicators noted, "
                                + "without strong JSteg or F5 DCT anomalies.");
            } else {
                findings.setOverallSuspicionLevel(SuspicionLevel.NO_SIGNIFICANT_EVIDENCE);
                findings.setOverallConclusion(
                        "NO SIGNIFICANT EVIDENCE OF JPEG STEGANOGRAPHY: Quantized DCT coefficient distributions, "
                                + "JSteg PoV chi-square, and calibrated F5 metrics conform to clean single-compressed JPEG baselines.");
            }
            return;
        }

        SuspicionLevel overall;
        StringBuilder conclusion = new StringBuilder();

        if (highCount >= 1 || medCount >= 2) {
            overall = SuspicionLevel.HIGH_SUSPICION;
            if (highCount + medCount >= 2) {
                conclusion.append("HIGH SUSPICION OF STEGANOGRAPHY: Multiple independent statistical detectors (")
                        .append(highCount + medCount)
                        .append(" corroborating indicators) detected significant deviations from clean natural image statistics.");
            } else {
                conclusion.append("HIGH SUSPICION OF STEGANOGRAPHY: A primary statistical steganalysis detector ")
                        .append("identified a strong anomaly consistent with LSB data embedding. ")
                        .append("Because only one primary detector reached the high threshold, corroboration with ")
                        .append("cover-content inspection (noise/texture check) is advised.");
            }
        } else if (medCount == 1 || lowStegCount >= 2) {
            overall = SuspicionLevel.MEDIUM_SUSPICION;
            conclusion.append("MEDIUM SUSPICION OF STEGANOGRAPHIC MODIFICATION: Statistical steganalysis detected ")
                    .append("a moderate deviation from expected natural image baselines. Natural high-frequency textures, ")
                    .append("sensor noise, or low-rate embedding can produce this signature.");
        } else if (lowStegCount == 1 || nonStegLowCount >= 1) {
            overall = SuspicionLevel.LOW_SUSPICION;
            if (lowStegCount == 0) {
                conclusion.append("LOW SUSPICION (INFORMATIONAL): Post-processing metadata or elevated global entropy ")
                        .append("was observed, while all spatial-domain LSB detectors remained within clean baseline ranges.");
            } else {
                conclusion.append("LOW SUSPICION: A borderline statistical variation was noted in one detector, ")
                        .append("without corroborating anomalies across remaining LSB metrics.");
            }
        } else {
            overall = SuspicionLevel.NO_SIGNIFICANT_EVIDENCE;
            conclusion.append("NO SIGNIFICANT EVIDENCE OF STEGANOGRAPHY: Evaluated metrics—including ")
                    .append("Pairs-of-Values Chi-Square (global & progressive), Regular-Singular (RS) Analysis, ")
                    .append("Sample Pair Analysis (SPA), Weighted Stego (WS), and spatial block statistics—conform to clean image baselines.");
        }

        conclusion.append("\n\nFORENSIC DISCLAIMER: Statistical steganalysis identifies probabilistic deviations ")
                .append("and does not constitute certified proof of the presence or absence of hidden data.");

        findings.setOverallSuspicionLevel(overall);
        findings.setOverallConclusion(conclusion.toString());
    }
}
