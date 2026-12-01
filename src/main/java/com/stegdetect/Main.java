package com.stegdetect;

import com.stegdetect.analysis.*;
import com.stegdetect.cli.CliParser;
import com.stegdetect.data.DatasetManager;
import com.stegdetect.evaluation.BenchmarkRunner;
import com.stegdetect.evaluation.DatasetEvaluator;
import com.stegdetect.evidence.CaseVerifier;
import com.stegdetect.evidence.EvidenceHandler;
import com.stegdetect.jpeg.JpegStegAnalyzer;
import com.stegdetect.metadata.ExifExtractor;
import com.stegdetect.model.*;
import com.stegdetect.reporting.HeatmapGenerator;
import com.stegdetect.reporting.ReportGenerator;
import com.stegdetect.util.AuditLogger;
import com.stegdetect.util.HashUtil;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.OffsetDateTime;
import java.util.*;

/**
 * ISFA / StegDetect v2.0.0 — CLI Forensic Image Steganalysis Orchestrator.
 */
public class Main {

    private static final String BANNER = """
            ╔══════════════════════════════════════════════════════════════════╗
            ║        ISFA / StegDetect v2.0.0 — Forensic Steganalyzer         ║
            ║    Spatial & JPEG-Domain Image Steganalysis & Evidence Suite     ║
            ╚══════════════════════════════════════════════════════════════════╝
            """;

    public static void main(String[] args) {
        CliParser cli = new CliParser();

        if (!cli.parse(args)) {
            System.err.println("Error: " + cli.getErrorMessage());
            System.err.println("Use --help for usage information.");
            System.exit(1);
        }

        if (cli.isShowHelp()) {
            System.out.println(CliParser.getHelpText());
            return;
        }
        if (cli.isShowVersion()) {
            System.out.println(CliParser.getVersionText());
            return;
        }

        String cmd = cli.getCommand();
        try {
            switch (cmd) {
                case "list-detectors" -> printDetectors();
                case "doctor" -> runDoctor();
                case "evaluate" -> {
                    Path manifestPath = (cli.getManifestPath() != null)
                            ? cli.getManifestPath()
                            : Paths.get("data/manifests/dataset_manifest.json");
                    new DatasetEvaluator().evaluate(manifestPath);
                }
                case "generate-dataset" -> {
                    Path baseDir = (cli.getOutputDirectory() != null) ? cli.getOutputDirectory() : Paths.get("data");
                    new DatasetManager(baseDir).generateStandardDataset();
                }
                case "benchmark" -> {
                    Path out = (cli.getOutputDirectory() != null)
                            ? cli.getOutputDirectory()
                            : Paths.get("results/benchmark_sweep");
                    new BenchmarkRunner().runPayloadSweep(cli.getRawDirectory(), out);
                }
                case "compare" -> runCompare(cli);
                case "batch" -> runBatch(cli);
                case "verify-case" -> runVerifyCase(cli);
                case "analyze" -> {
                    System.out.println(BANNER);
                    runAnalysis(cli);
                }
                default -> {
                    System.err.println("Unsupported command: " + cmd);
                    System.exit(1);
                }
            }
        } catch (Exception e) {
            System.err.println("\n[ERROR] Command '" + cmd + "' failed: " + e.getMessage());
            e.printStackTrace();
            System.exit(2);
        }
    }

    private static void runAnalysis(CliParser cli) throws IOException {
        Path imagePath = cli.getImagePath().toAbsolutePath();

        System.out.println("[*] Initializing forensic investigation...");
        System.out.println("[*] Evidence File : " + imagePath);
        System.out.println("[*] Case ID       : " + cli.getCaseId());
        System.out.println("[*] Examiner      : " + cli.getExaminerName());
        System.out.println("[*] Analysis Mode : " + (cli.isFullAnalysis() ? "Full Forensic Steganalysis" : "Basic Identification & Hashing"));
        System.out.println();

        CaseInfo caseInfo = new CaseInfo(cli.getCaseId(), cli.getExaminerName());
        caseInfo.setAnalysisStartTimestamp(OffsetDateTime.now());
        EvidenceHandler evidenceHandler = new EvidenceHandler(caseInfo, cli.getOutputDirectory());
        AuditLogger auditLogger = evidenceHandler.getAuditLogger();

        System.out.println("[1/7] Identifying evidence properties...");
        ImageInfo imageInfo = evidenceHandler.identifyImage(imagePath);
        System.out.println("      " + imageInfo);

        System.out.println("[2/7] Computing SHA-256 evidence fingerprint...");
        String hash = evidenceHandler.computeHash(imagePath);
        System.out.println("      SHA-256: " + hash);

        System.out.println("[3/7] Preserving evidence (creating verified forensic copy)...");
        Path forensicCopy = evidenceHandler.preserveEvidence(imagePath);
        System.out.println("      Forensic copy preserved: " + forensicCopy.getFileName());
        System.out.println("      Hash integrity verified: PASS");

        caseInfo.addEvidenceItem(new CaseInfo.EvidenceItem(
                caseInfo.getEvidenceId(), imageInfo.getFileName(), imageInfo.getFilePath(),
                forensicCopy.toAbsolutePath().toString(), hash, imageInfo.getFormat(),
                imageInfo.getWidth(), imageInfo.getHeight(), imageInfo.getFileSizeBytes()
        ));

        BufferedImage image = evidenceHandler.loadForensicCopy(forensicCopy);

        ForensicFindings findings = new ForensicFindings();
        findings.setCaseInfo(caseInfo);
        findings.setImageInfo(imageInfo);

        System.out.println("[4/7] Extracting EXIF metadata...");
        ExifExtractor exifExtractor = new ExifExtractor();
        MetadataResult metadataResult = exifExtractor.extract(forensicCopy);
        findings.setMetadataResult(metadataResult);
        auditLogger.log(AuditLogger.OP_METADATA_EXTRACTED,
                "Extracted " + metadataResult.getMetadata().size() + " metadata field(s)");

        if (metadataResult.isEmpty()) {
            System.out.println("      No EXIF metadata found.");
        } else {
            System.out.println("      Recovered " + metadataResult.getMetadata().size() + " metadata field(s).");
        }

        boolean isJpeg = imageInfo.getFormat().toLowerCase(Locale.ROOT).contains("jpeg")
                || imageInfo.getFormat().toLowerCase(Locale.ROOT).contains("jpg");

        if (cli.isFullAnalysis()) {
            System.out.println("[5/7] Executing Shannon intensity & LSB bit-plane entropy analysis...");
            EntropyAnalyzer entropyAnalyzer = new EntropyAnalyzer();
            EntropyResult entropyResult = entropyAnalyzer.analyze(image);
            findings.setEntropyResult(entropyResult);
            auditLogger.log(AuditLogger.OP_ENTROPY_ANALYZED,
                    String.format(Locale.ROOT, "Grayscale H=%.4f bits/pixel, RGB avg=%.4f",
                            entropyResult.getGrayscaleEntropy(), entropyResult.getOverallEntropy()));
            System.out.printf(Locale.ROOT, "      Grayscale Entropy: %.4f bits/pixel%n", entropyResult.getGrayscaleEntropy());

            if (isJpeg) {
                System.out.println("[6/7] Executing JPEG transform-domain (DCT) steganalysis...");
                JpegStegAnalyzer jpegAnalyzer = new JpegStegAnalyzer();
                JpegResult jpegResult = jpegAnalyzer.analyze(forensicCopy);
                findings.setJpegResult(jpegResult);
                auditLogger.log(AuditLogger.OP_JPEG_ANALYZED,
                        String.format(Locale.ROOT, "Baseline=%b Q~%d JStegP=%.4f F5Beta=%.4f ACL1=%.4f DoubleJPEG=%b",
                                jpegResult.isSupportedBaseline(), jpegResult.getEstimatedQuality(),
                                jpegResult.getJstegPValue(), jpegResult.getF5BetaEstimate(),
                                jpegResult.getCalibrationAcL1Divergence(), jpegResult.isDoubleCompressionSuspected()));
                System.out.printf(Locale.ROOT, "      JPEG DCT: %s | Q~%d | JSteg p=%.4f | F5 beta=%.4f | AC L1=%.4f%n",
                        jpegResult.getSofType(), jpegResult.getEstimatedQuality(),
                        jpegResult.getJstegPValue(), jpegResult.getF5BetaEstimate(),
                        jpegResult.getCalibrationAcL1Divergence());

                // Informational decoded spatial visuals
                LsbResult lsbResult = new LsbAnalyzer().analyze(image, evidenceHandler.getCaseDirectory(), true, true);
                findings.setLsbResult(lsbResult);
            } else {
                System.out.println("[6/7] Performing spatial-domain multi-detector steganalysis (PoV, RS, SPA, WS, SPAM, Windowed)...");
                LsbAnalyzer lsbAnalyzer = new LsbAnalyzer();
                LsbResult lsbResult = lsbAnalyzer.analyze(image, evidenceHandler.getCaseDirectory(), false, true);
                findings.setLsbResult(lsbResult);

                SpatialFeatureAnalyzer spatialAnalyzer = new SpatialFeatureAnalyzer();
                SpatialFeatureResult spatialResult = spatialAnalyzer.analyze(image, evidenceHandler.getCaseDirectory(), true);
                Path heatmapPath = new HeatmapGenerator().generateHeatmap(
                        image.getWidth(), image.getHeight(), lsbResult, evidenceHandler.getCaseDirectory());
                lsbResult.setHeatmapImagePath(heatmapPath);
                lsbResult.setResidualMapImagePath(spatialResult.getResidualMapPath());
                spatialResult.setAnomalyHeatmapPath(heatmapPath);
                findings.setSpatialFeatureResult(spatialResult);

                auditLogger.log(AuditLogger.OP_LSB_ANALYZED,
                        String.format(Locale.ROOT, "PoV p=(%.4f,%.4f,%.4f) | RS max=%.1f%% | SPA max=%.1f%% | WS avg=%.2f%%",
                                lsbResult.getRedStats().getChiSquarePValue(),
                                lsbResult.getGreenStats().getChiSquarePValue(),
                                lsbResult.getBlueStats().getChiSquarePValue(),
                                Math.max(lsbResult.getRedStats().getRsEstimatedPayloadRate(),
                                        Math.max(lsbResult.getGreenStats().getRsEstimatedPayloadRate(),
                                                lsbResult.getBlueStats().getRsEstimatedPayloadRate())) * 100.0,
                                Math.max(lsbResult.getRedStats().getSpaEstimatedPayloadRate(),
                                        Math.max(lsbResult.getGreenStats().getSpaEstimatedPayloadRate(),
                                                lsbResult.getBlueStats().getSpaEstimatedPayloadRate())) * 100.0,
                                spatialResult.getWsAvg() * 100.0));
                System.out.println("      Spatial analysis complete. Visual artifacts (lsb_plane, histogram, heatmap, residual) generated.");
            }
        } else {
            System.out.println("[5/7] Entropy analysis skipped (pass --full for complete steganalysis).");
            System.out.println("[6/7] Steganalysis detectors skipped (pass --full for complete steganalysis).");
        }

        System.out.println("[7/7] Generating forensic findings, case manifests, and reports...");
        caseInfo.setAnalysisCompletionTimestamp(OffsetDateTime.now());

        FindingsGenerator findingsGenerator = new FindingsGenerator();
        Set<String> filterSet = null;
        if (cli.getDetectorsFilter() != null && !cli.getDetectorsFilter().isBlank()) {
            filterSet = new HashSet<>();
            for (String tok : cli.getDetectorsFilter().split(",")) {
                String t = tok.trim().toLowerCase(Locale.ROOT);
                if (!t.isEmpty()) filterSet.add(t);
            }
        }
        findingsGenerator.generateFindings(findings, cli.getProfile(), filterSet);
        auditLogger.log(AuditLogger.OP_FINDINGS_GENERATED,
                "Overall Suspicion Level: " + findings.getOverallSuspicionLevel());

        ReportGenerator reportGenerator = new ReportGenerator();
        Path reportPath = reportGenerator.generateReport(findings, evidenceHandler.getCaseDirectory());
        auditLogger.log(AuditLogger.OP_REPORT_GENERATED,
                "Reports written: forensic_report.txt, analysis_summary.json, forensic_report.html");

        Map<String, String> deliverableHashes = new LinkedHashMap<>();
        for (String name : new String[]{"forensic_report.txt", "analysis_summary.json", "forensic_report.html"}) {
            Path p = evidenceHandler.getCaseDirectory().resolve(name);
            if (Files.exists(p)) deliverableHashes.put(name, HashUtil.computeSha256(p));
        }
        evidenceHandler.writeCaseManifest(imageInfo, deliverableHashes);

        System.out.println();
        System.out.println("═".repeat(66));
        System.out.println("  FORENSIC INVESTIGATION SUMMARY");
        System.out.println("═".repeat(66));
        System.out.println("  Case Directory     : " + evidenceHandler.getCaseDirectory());
        System.out.println("  Overall Assessment : " + findings.getOverallSuspicionLevel());
        System.out.println("  Text Report        : " + reportPath);
        System.out.println("  HTML Report        : " + evidenceHandler.getCaseDirectory().resolve("forensic_report.html"));
        System.out.println("  JSON Summary       : " + evidenceHandler.getCaseDirectory().resolve("analysis_summary.json"));
        System.out.println("  Audit Log          : " + auditLogger.getLogFile());
        System.out.println("  Case Manifest      : " + evidenceHandler.getCaseDirectory().resolve("case_manifest.json"));
        System.out.println("  Forensic Copy      : " + forensicCopy);
        if (findings.getLsbResult() != null && findings.getLsbResult().getLsbPlaneImagePath() != null) {
            System.out.println("  LSB Plane Artifact : " + findings.getLsbResult().getLsbPlaneImagePath());
            System.out.println("  Histogram Artifact : " + findings.getLsbResult().getHistogramImagePath());
            if (findings.getLsbResult().getHeatmapImagePath() != null) {
                System.out.println("  Anomaly Heatmap    : " + findings.getLsbResult().getHeatmapImagePath());
            }
            if (findings.getLsbResult().getResidualMapImagePath() != null) {
                System.out.println("  Residual Map       : " + findings.getLsbResult().getResidualMapImagePath());
            }
        }
        System.out.println();

        if (cli.isDetailedOutput()) {
            printDetailedMetrics(findings);
        }

        System.out.println("  Key Observations:");
        for (ForensicFindings.Finding f : findings.getFindings()) {
            if (f.getSeverity() != ForensicFindings.SuspicionLevel.NO_SIGNIFICANT_EVIDENCE) {
                System.out.println("    [" + f.getSeverity() + "] " + f.getDetectionMethod() + " — " + f.getDescription());
            }
        }
        if (findings.getOverallSuspicionLevel() == ForensicFindings.SuspicionLevel.NO_SIGNIFICANT_EVIDENCE) {
            System.out.println("    No significant anomalies detected. Conforms to clean image baseline.");
        } else if (findings.getOverallSuspicionLevel() == ForensicFindings.SuspicionLevel.INCONCLUSIVE) {
            System.out.println("    Analysis inconclusive due to format/encoding constraints.");
        }
        System.out.println();
    }

    private static void printDetailedMetrics(ForensicFindings f) {
        System.out.println("  Detailed Detector Breakdown:");
        if (f.getLsbResult() != null && !isJpegInfo(f.getImageInfo())) {
            System.out.println(f.getLsbResult().toString());
        }
        if (f.getSpatialFeatureResult() != null) {
            SpatialFeatureResult sf = f.getSpatialFeatureResult();
            System.out.printf(Locale.ROOT, "  Advanced Spatial: WS_avg=%.2f%% WS_max=%.2f%% | HCF_ratio=%.4f | AC1=%.4f | SPAM_P0=%.5f | Smooth=%.1f%%%n",
                    sf.getWsAvg() * 100.0, sf.getWsMax() * 100.0, sf.getHcfComRatio(),
                    sf.getLsbAutocorrLag1(), sf.getSpamZeroPeak(), sf.getSmoothPixelFraction() * 100.0);
        }
        if (f.getJpegResult() != null) {
            JpegResult j = f.getJpegResult();
            System.out.printf(Locale.ROOT, "  JPEG DCT: %s Q~%d | JSteg p=%.4f (prog=%.4f) | F5 beta=%.4f | AC L1=%.4f | DoubleJPEG=%.3f%n",
                    j.getSofType(), j.getEstimatedQuality(), j.getJstegPValue(), j.getJstegProgressiveMaxPValue(),
                    j.getF5BetaEstimate(), j.getCalibrationAcL1Divergence(), j.getDoubleJpegPeriodicityScore());
        }
        System.out.println();
    }

    private static boolean isJpegInfo(ImageInfo info) {
        if (info == null) return false;
        String fmt = info.getFormat().toLowerCase(Locale.ROOT);
        return fmt.contains("jpeg") || fmt.contains("jpg");
    }

    private static void runCompare(CliParser cli) throws IOException {
        System.out.println(BANNER);
        System.out.println("[*] Running known-cover image comparison...");
        ImageComparator comparator = new ImageComparator();
        ComparisonResult res = comparator.compare(cli.getImagePath(), cli.getSuspectPath(), cli.getOutputDirectory());
        System.out.println("  Original SHA-256 : " + res.getOriginalSha256());
        System.out.println("  Suspect SHA-256  : " + res.getSuspectSha256());
        System.out.println("  Identical Bytes  : " + res.isIdenticalBytes());
        if (res.isDimensionMismatch()) {
            System.out.printf("  DIMENSION MISMATCH: %dx%d vs %dx%d%n",
                    res.getWidth(), res.getHeight(), res.getSuspectWidth(), res.getSuspectHeight());
            return;
        }
        System.out.printf(Locale.ROOT, "  Changed Pixels   : %,d / %,d (%.4f%%)%n",
                res.getChangedPixels(), res.getTotalPixels(), res.getChangedPixelPercent());
        System.out.printf(Locale.ROOT, "  Changed LSBs     : R=%,d, G=%,d, B=%,d (%.4f%%)%n",
                res.getChangedRedLsbs(), res.getChangedGreenLsbs(), res.getChangedBlueLsbs(), res.getChangedLsbPercent());
        System.out.printf(Locale.ROOT, "  +/-1 Changes     : %,d | >1 Changes: %,d | Max Delta: %d | PSNR: %s dB%n",
                res.getPlusMinusOneChanges(), res.getLargerThanOneChanges(), res.getMaxAbsDelta(),
                Double.isInfinite(res.getPsnrDb()) ? "INF" : String.format(Locale.ROOT, "%.2f", res.getPsnrDb()));
        if (!res.getSuspiciousRegions().isEmpty()) {
            System.out.println("  Top Suspicious Regions:");
            int lim = Math.min(5, res.getSuspiciousRegions().size());
            for (int i = 0; i < lim; i++) {
                ComparisonResult.SuspiciousRegion r = res.getSuspiciousRegions().get(i);
                System.out.printf(Locale.ROOT, "    (%d, %d) %dx%d : %,d LSBs (%.2f%%)%n",
                        r.getX(), r.getY(), r.getWidth(), r.getHeight(), r.getChangedLsbs(), r.getChangedLsbPercent());
            }
        }
        System.out.println("  Artifacts saved  : " + cli.getOutputDirectory());
    }

    private static void runBatch(CliParser cli) throws IOException {
        Path inDir = cli.getInputDirectory();
        if (!Files.isDirectory(inDir)) {
            throw new IOException("Batch input is not a directory: " + inDir);
        }
        Path outDir = cli.getOutputDirectory();
        Files.createDirectories(outDir);

        List<Path> files = new ArrayList<>();
        try (var s = Files.walk(inDir, 3)) {
            s.filter(Files::isRegularFile)
                    .filter(p -> {
                        String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
                        return n.endsWith(".png") || n.endsWith(".bmp") || n.endsWith(".tif")
                                || n.endsWith(".tiff") || n.endsWith(".jpg") || n.endsWith(".jpeg");
                    })
                    .sorted()
                    .forEach(files::add);
        }

        System.out.printf("[*] Batch triage on %d image(s) in %s...%n", files.size(), inDir);
        EntropyAnalyzer ent = new EntropyAnalyzer();
        LsbAnalyzer lsb = new LsbAnalyzer();
        SpatialFeatureAnalyzer sfa = new SpatialFeatureAnalyzer();
        JpegStegAnalyzer jsa = new JpegStegAnalyzer();
        FindingsGenerator fg = new FindingsGenerator();

        StringBuilder csv = new StringBuilder();
        csv.append("file,format,width,height,sha256,suspicion_level,max_rs,max_spa,ws_avg,jpeg_jsteg_p,jpeg_f5_beta\n");

        List<String> jsonEntries = new ArrayList<>();
        for (Path p : files) {
            String fName = p.getFileName().toString();
            try {
                long fSize = Files.size(p);
                if (fSize <= 0 || fSize > EvidenceHandler.MAX_FILE_SIZE_BYTES) {
                    throw new IOException("File size out of safe bounds: " + fSize);
                }
                BufferedImage img = ImageIO.read(p.toFile());
                if (img == null) {
                    System.out.printf("  %-32s -> ERROR (Corrupt or unreadable image)%n", fName);
                    csv.append(escapeCsv(fName)).append(",CORRUPT,0,0,,ERROR,0,0,0,0,0\n");
                    jsonEntries.add(String.format(Locale.ROOT,
                            "  {\"file\": \"%s\", \"format\": \"CORRUPT\", \"width\": 0, \"height\": 0, \"suspicionLevel\": \"ERROR\"}",
                            escapeJson(fName)));
                    continue;
                }
                String n = fName.toLowerCase(Locale.ROOT);
                boolean isJpg = n.endsWith(".jpg") || n.endsWith(".jpeg");
                String fmt = isJpg ? "JPEG" : (n.endsWith(".bmp") ? "BMP" : ((n.endsWith(".tif") || n.endsWith(".tiff")) ? "TIFF" : "PNG"));
                ForensicFindings ff = new ForensicFindings();
                ff.setImageInfo(new ImageInfo(fName, p.toString(), fmt, fSize, img.getWidth(), img.getHeight()));
                ff.setEntropyResult(ent.analyze(img));

                double maxRs = 0, maxSpa = 0, wsAvg = 0, jP = 0, f5B = 0;
                if (isJpg) {
                    JpegResult jr = jsa.analyze(p);
                    ff.setJpegResult(jr);
                    jP = jr.getJstegPValue();
                    f5B = jr.getF5BetaEstimate();
                } else {
                    LsbResult lr = lsb.analyze(img, null, false, false);
                    SpatialFeatureResult sfr = sfa.analyze(img, null, false);
                    ff.setLsbResult(lr);
                    ff.setSpatialFeatureResult(sfr);
                    maxRs = Math.max(lr.getRedStats().getRsEstimatedPayloadRate(),
                            Math.max(lr.getGreenStats().getRsEstimatedPayloadRate(), lr.getBlueStats().getRsEstimatedPayloadRate()));
                    maxSpa = Math.max(lr.getRedStats().getSpaEstimatedPayloadRate(),
                            Math.max(lr.getGreenStats().getSpaEstimatedPayloadRate(), lr.getBlueStats().getSpaEstimatedPayloadRate()));
                    wsAvg = sfr.getWsAvg();
                }
                fg.generateFindings(ff, cli.getProfile(), null);
                String sha = HashUtil.computeSha256(p);
                System.out.printf(Locale.ROOT, "  %-32s [%-4s %4dx%-4d] -> %s%n",
                        fName, fmt, img.getWidth(), img.getHeight(), ff.getOverallSuspicionLevel());
                csv.append(String.format(Locale.ROOT, "%s,%s,%d,%d,%s,%s,%.4f,%.4f,%.4f,%.4f,%.4f%n",
                        escapeCsv(fName), fmt, img.getWidth(), img.getHeight(), sha,
                        ff.getOverallSuspicionLevel(), maxRs, maxSpa, wsAvg, jP, f5B));
                jsonEntries.add(String.format(Locale.ROOT,
                        "  {\"file\": \"%s\", \"format\": \"%s\", \"width\": %d, \"height\": %d, \"sha256\": \"%s\", "
                                + "\"suspicionLevel\": \"%s\", \"maxRs\": %.4f, \"maxSpa\": %.4f, \"wsAvg\": %.4f, "
                                + "\"jpegJstegP\": %.4f, \"jpegF5Beta\": %.4f}",
                        escapeJson(fName), fmt, img.getWidth(), img.getHeight(), sha,
                        ff.getOverallSuspicionLevel(), maxRs, maxSpa, wsAvg, jP, f5B));
            } catch (Exception ex) {
                System.out.printf("  %-32s -> ERROR (%s)%n", fName, ex.getMessage());
                csv.append(escapeCsv(fName)).append(",CORRUPT,0,0,,ERROR,0,0,0,0,0\n");
                jsonEntries.add(String.format(Locale.ROOT,
                        "  {\"file\": \"%s\", \"format\": \"CORRUPT\", \"width\": 0, \"height\": 0, \"suspicionLevel\": \"ERROR\", \"error\": \"%s\"}",
                        escapeJson(fName), escapeJson(ex.getMessage())));
            }
        }

        Path outCsv = outDir.resolve("batch_results.csv");
        Files.writeString(outCsv, csv.toString());
        Path outJson = outDir.resolve("batch_summary.json");
        Files.writeString(outJson, "[\n" + String.join(",\n", jsonEntries) + "\n]\n");
        System.out.println("[+] Batch CSV report saved to : " + outCsv);
        System.out.println("[+] Batch JSON report saved to: " + outJson);
    }

    private static String escapeCsv(String field) {
        if (field == null) return "";
        if (field.contains(",") || field.contains("\"") || field.contains("\n") || field.contains("\r")) {
            return "\"" + field.replace("\"", "\"\"") + "\"";
        }
        return field;
    }

    private static String escapeJson(String s) {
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

    private static void runVerifyCase(CliParser cli) throws IOException {
        Path candidate = Paths.get(cli.getVerifyTarget());
        if (!Files.isDirectory(candidate)) {
            candidate = cli.getOutputDirectory().resolve(cli.getVerifyTarget());
        }
        System.out.println("[*] Verifying forensic case integrity: " + candidate.toAbsolutePath());
        CaseVerifier.VerificationSummary sum = new CaseVerifier().verifyCase(candidate);
        System.out.print(sum.details);
        System.out.println("  OVERALL CASE VERIFICATION: " + (sum.overallPass ? "PASS" : "FAIL"));
        if (!sum.overallPass) System.exit(3);
    }

    private static void printDetectors() {
        System.out.println("ISFA StegDetect v2.0.0 — Registered Detectors:");
        System.out.println("  [Spatial] pov        Pairs-of-Values Chi-Square (Global & Progressive Prefix)");
        System.out.println("  [Spatial] rs         Regular-Singular (RS) Dual-Mask H+V Steganalysis");
        System.out.println("  [Spatial] spa        Sample Pair Analysis (Dumitrescu et al. H+V)");
        System.out.println("  [Spatial] ws         Weighted Stego (WS) Variance-Weighted Predictor");
        System.out.println("  [Spatial] windowed   Multi-Scale Origin Prefix & 2D Spatial Block Anomaly Scan");
        System.out.println("  [Spatial] hcf        Calibrated Histogram Characteristic Function Center-of-Mass");
        System.out.println("  [Spatial] spam       SPAM 686-D 2nd-Order Markov Difference Transitions & Residuals");
        System.out.println("  [Spatial] entropy    Shannon Intensity & LSB Bit-Plane Entropy");
        System.out.println("  [JPEG]    jsteg-dct  Direct Quantized AC Pairs-of-Values Chi-Square (Global & Prog)");
        System.out.println("  [JPEG]    f5-cal     4x4 Cropped Re-Compression Calibration & F5 Shrinkage Beta");
        System.out.println("  [JPEG]    double-jpg Double-JPEG Quantization Comb Periodicity Detector");
        System.out.println("  [Compare] diff       Known-Cover Pixel/LSB/Bit-Plane & Region Comparator");
    }

    private static void runDoctor() {
        System.out.println("ISFA Environment & Readiness Check:");
        System.out.println("  Java Version   : " + System.getProperty("java.version"));
        System.out.println("  OS / Arch      : " + System.getProperty("os.name") + " (" + System.getProperty("os.arch") + ")");
        System.out.println("  ImageIO Formats: " + Arrays.toString(ImageIO.getReaderFormatNames()));
        System.out.println("  Commons Imaging: " + ExifExtractor.class.getPackage().getName() + " loaded");
        Path kodak = Paths.get("data/raw/kodak");
        long kodakCount = 0;
        if (Files.isDirectory(kodak)) {
            try (var s = Files.list(kodak)) {
                kodakCount = s.filter(p -> p.toString().endsWith(".png")).count();
            } catch (IOException ignored) {}
        }
        System.out.println("  Kodak Corpus   : " + kodakCount + " PNG images in " + kodak);
        System.out.println("  Working Dir    : " + Paths.get("").toAbsolutePath());
    }
}
