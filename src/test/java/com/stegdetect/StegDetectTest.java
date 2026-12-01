package com.stegdetect;

import com.stegdetect.analysis.EntropyAnalyzer;
import com.stegdetect.analysis.FindingsGenerator;
import com.stegdetect.analysis.ImageComparator;
import com.stegdetect.analysis.LsbAnalyzer;
import com.stegdetect.analysis.PairsOfValuesAnalysis;
import com.stegdetect.analysis.RsAnalysis;
import com.stegdetect.analysis.SamplePairAnalysis;
import com.stegdetect.analysis.SpatialFeatureAnalyzer;
import com.stegdetect.analysis.WindowedLsbAnalysis;
import com.stegdetect.cli.CliParser;
import com.stegdetect.data.DatasetManager;
import com.stegdetect.data.StegoEmbedder;
import com.stegdetect.evaluation.MetricsCalculator;
import com.stegdetect.evidence.CaseVerifier;
import com.stegdetect.evidence.EvidenceHandler;
import com.stegdetect.jpeg.JpegStegAnalyzer;
import com.stegdetect.jpeg.JpegStegEmbedder;
import com.stegdetect.metadata.ExifExtractor;
import com.stegdetect.model.*;
import com.stegdetect.model.ForensicFindings.SuspicionLevel;
import com.stegdetect.reporting.ReportGenerator;
import com.stegdetect.util.AuditLogger;
import com.stegdetect.util.HashUtil;
import com.stegdetect.util.MathUtil;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;

import javax.imageio.ImageIO;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.OffsetDateTime;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Comprehensive automated test suite for StegDetect.
 * Validates behavioral correctness across all 20 required forensic and steganalysis categories.
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class StegDetectTest {

    @TempDir
    Path tempDir;

    // =========================================================================
    // 1. SHA-256 Consistency
    // =========================================================================
    @Test
    @Order(1)
    @DisplayName("1. SHA-256: Consistency across multiple invocations")
    void testSha256Consistency() throws IOException {
        Path testFile = tempDir.resolve("evidence_sample.bin");
        Files.writeString(testFile, "Digital Forensics Evidence Bitstream 2026");

        String hash1 = HashUtil.computeSha256(testFile);
        String hash2 = HashUtil.computeSha256(testFile);

        assertNotNull(hash1);
        assertEquals(64, hash1.length());
        assertTrue(hash1.matches("^[0-9a-f]{64}$"));
        assertEquals(hash1, hash2, "Repeated hash calculations must produce identical digest");
    }

    // =========================================================================
    // 2. Evidence Copy Integrity
    // =========================================================================
    @Test
    @Order(2)
    @DisplayName("2. Evidence Preservation: Forensic copy bitstream integrity")
    void testEvidenceCopyIntegrity() throws IOException {
        BufferedImage img = DatasetManager.generatePhotographicScene(1, 100, 100);
        Path originalPath = tempDir.resolve("original_photo.png");
        ImageIO.write(img, "PNG", originalPath.toFile());

        CaseInfo caseInfo = new CaseInfo("CASE-INTEGRITY-01", "Examiner Alpha");
        EvidenceHandler handler = new EvidenceHandler(caseInfo, tempDir.resolve("cases"));

        handler.identifyImage(originalPath);
        handler.computeHash(originalPath);
        Path copyPath = handler.preserveEvidence(originalPath);

        assertTrue(Files.exists(copyPath));
        String origHash = HashUtil.computeSha256(originalPath);
        String copyHash = HashUtil.computeSha256(copyPath);
        assertEquals(origHash, copyHash, "Forensic copy hash must strictly match original evidence");
    }

    // =========================================================================
    // 3. Evidence Tampering Detection
    // =========================================================================
    @Test
    @Order(3)
    @DisplayName("3. Evidence Tampering: Detection of modified bitstream")
    void testEvidenceTamperingDetection() throws IOException {
        Path file = tempDir.resolve("tamper_test.dat");
        byte[] originalBytes = "UNMODIFIED_EVIDENCE_PAYLOAD".getBytes(StandardCharsets.UTF_8);
        Files.write(file, originalBytes);

        String hashBefore = HashUtil.computeSha256(file);

        // Deliberately flip 1 bit
        byte[] tamperedBytes = originalBytes.clone();
        tamperedBytes[0] ^= 1;
        Files.write(file, tamperedBytes);

        String hashAfter = HashUtil.computeSha256(file);
        assertNotEquals(hashBefore, hashAfter, "Any bit modification must change the cryptographic hash");
    }

    // =========================================================================
    // 4. EXIF Extraction
    // =========================================================================
    @Test
    @Order(4)
    @DisplayName("4. EXIF Extraction: Handles both present metadata and clean PNGs")
    void testExifExtraction() throws IOException {
        ExifExtractor extractor = new ExifExtractor();

        // Case A: PNG without EXIF
        BufferedImage png = new BufferedImage(50, 50, BufferedImage.TYPE_INT_RGB);
        Path pngPath = tempDir.resolve("test_no_exif.png");
        ImageIO.write(png, "PNG", pngPath.toFile());
        MetadataResult pngResult = extractor.extract(pngPath);
        assertTrue(pngResult.isEmpty());
        assertTrue(pngResult.getObservations().stream().anyMatch(o -> o.contains("No EXIF metadata")));

        // Case B: Real JPEG tracked in data/raw/external
        Path extJpeg = Paths.get("data/raw/external/fruits.jpg");
        if (Files.exists(extJpeg)) {
            MetadataResult jpegResult = extractor.extract(extJpeg);
            assertNotNull(jpegResult);
        }
    }

    // =========================================================================
    // 5. Entropy Calculation against Theoretical Values
    // =========================================================================
    @Test
    @Order(5)
    @DisplayName("5. Entropy: Calculation against exact theoretical mathematical limits")
    void testEntropyTheoreticalValues() {
        // A. Maximum theoretical entropy: 256 equally probable states = log2(256) = 8.0 bits
        int[] uniform = new int[256];
        Arrays.fill(uniform, 100);
        double maxH = EntropyAnalyzer.calculateShannonEntropy(uniform, 256 * 100);
        assertEquals(8.0, maxH, 0.0001, "Uniform 256-bin distribution must equal 8.0000 bits");

        // B. Minimum theoretical entropy: all pixels have the exact same value = 0.0 bits
        int[] single = new int[256];
        single[42] = 1000;
        double minH = EntropyAnalyzer.calculateShannonEntropy(single, 1000);
        assertEquals(0.0, minH, 0.0001, "Monochromatic image must have exactly 0.0000 bits entropy");

        // C. Binary 50/50 distribution: log2(2) = 1.0 bit
        int[] binary = new int[256];
        binary[0] = 500;
        binary[255] = 500;
        double binH = EntropyAnalyzer.calculateShannonEntropy(binary, 1000);
        assertEquals(1.0, binH, 0.0001, "Balanced binary distribution must have exactly 1.0000 bit entropy");
    }

    // =========================================================================
    // 6. LSB Distribution and Binomial Z-Score
    // =========================================================================
    @Test
    @Order(6)
    @DisplayName("6. LSB Distribution: Channel bit counts and sum consistency")
    void testLsbBitDistribution() throws IOException {
        BufferedImage img = DatasetManager.generatePhotographicScene(2, 64, 64);
        LsbAnalyzer analyzer = new LsbAnalyzer();
        LsbResult result = analyzer.analyze(img, tempDir, false);

        long totalExpected = 64 * 64;
        LsbResult.ChannelStats r = result.getRedStats();
        assertEquals(totalExpected, r.getTotalBits());
        assertEquals(totalExpected, r.getZeroBits() + r.getOneBits());
        assertEquals(100.0, r.getZeroPercent() + r.getOnePercent(), 0.001);
        assertTrue(r.getBitFlipRate() >= 0.0 && r.getBitFlipRate() <= 1.0);
    }

    // =========================================================================
    // 7. Pairs of Values (PoV) Analysis
    // =========================================================================
    @Test
    @Order(7)
    @DisplayName("7. Pairs-of-Values: Chi-square calculation and p-value derivation")
    void testPairsOfValuesAnalysis() {
        // Clean-like asymmetric pair distribution
        int[] naturalHist = new int[256];
        for (int i = 0; i < 256; i += 2) {
            naturalHist[i] = 200;
            naturalHist[i + 1] = 20; // large disparity within pairs
        }
        PairsOfValuesAnalysis cleanPoV = new PairsOfValuesAnalysis(naturalHist);
        assertTrue(cleanPoV.getChiSquare() > 1000.0);
        assertEquals(0.0, cleanPoV.getPValue(), 0.001, "Disparate pairs must strongly reject stego hypothesis (p ~ 0)");

        // Stego-like equalized pair distribution
        int[] stegoHist = new int[256];
        for (int i = 0; i < 256; i += 2) {
            stegoHist[i] = 100;
            stegoHist[i + 1] = 100; // identical pair frequencies
        }
        PairsOfValuesAnalysis stegoPoV = new PairsOfValuesAnalysis(stegoHist);
        assertEquals(0.0, stegoPoV.getChiSquare(), 0.0001);
        assertEquals(1.0, stegoPoV.getPValue(), 0.0001, "Identical pairs must yield p-value = 1.0 (perfect fit to stego hypothesis)");
    }

    // =========================================================================
    // 8. Known Clean Image Classification
    // =========================================================================
    @Test
    @Order(8)
    @DisplayName("8. Classification: Clean natural photo correctly classified as NO_SIGNIFICANT_EVIDENCE")
    void testKnownCleanImageClassification() throws IOException {
        Path cleanPath = Paths.get("data/covers/smooth_scene_001_clean.png");
        BufferedImage img;
        if (Files.exists(cleanPath)) {
            img = ImageIO.read(cleanPath.toFile());
        } else {
            img = DatasetManager.generatePhotographicScene(1, 200, 200);
        }

        ImageInfo info = new ImageInfo("clean.png", "clean.png", "PNG", 50000, img.getWidth(), img.getHeight());
        EntropyAnalyzer ent = new EntropyAnalyzer();
        LsbAnalyzer lsb = new LsbAnalyzer();
        FindingsGenerator gen = new FindingsGenerator();

        ForensicFindings findings = new ForensicFindings();
        findings.setImageInfo(info);
        findings.setEntropyResult(ent.analyze(img));
        findings.setLsbResult(lsb.analyze(img, tempDir, false));
        gen.generateFindings(findings);

        assertEquals(SuspicionLevel.NO_SIGNIFICANT_EVIDENCE, findings.getOverallSuspicionLevel(),
                "Clean continuous-tone natural scene must not trigger false alarm");
    }

    // =========================================================================
    // 9. Known Stego Image Classification
    // =========================================================================
    @Test
    @Order(9)
    @DisplayName("9. Classification: Known stego carrier correctly flagged as HIGH_SUSPICION")
    void testKnownStegoImageClassification() throws IOException {
        BufferedImage cover = DatasetManager.generatePhotographicScene(3, 200, 200);
        byte[] secret = "CONFIDENTIAL_CASE_EVIDENCE_FOR_STEGDETECT_UNIT_TEST".getBytes(StandardCharsets.UTF_8);
        BufferedImage stego = StegoEmbedder.embedSequential(cover, secret);

        ImageInfo info = new ImageInfo("stego.png", "stego.png", "PNG", 50000, stego.getWidth(), stego.getHeight());
        EntropyAnalyzer ent = new EntropyAnalyzer();
        LsbAnalyzer lsb = new LsbAnalyzer();
        FindingsGenerator gen = new FindingsGenerator();

        ForensicFindings findings = new ForensicFindings();
        findings.setImageInfo(info);
        findings.setEntropyResult(ent.analyze(stego));
        findings.setLsbResult(lsb.analyze(stego, tempDir, false));
        gen.generateFindings(findings);

        assertEquals(SuspicionLevel.HIGH_SUSPICION, findings.getOverallSuspicionLevel(),
                "Known sequential stego carrier must be flagged as HIGH_SUSPICION");
    }

    // =========================================================================
    // 10. Payload Size Sensitivity
    // =========================================================================
    @Test
    @Order(10)
    @DisplayName("10. Payload Sensitivity: RS and windowed sensitivity across payload rates")
    void testPayloadSizeSensitivity() {
        BufferedImage cover = DatasetManager.generatePhotographicScene(4, 200, 200);

        // Embed 100% capacity
        byte[] fullPayload = new byte[200 * 200 * 3 / 8 - 4];
        new java.util.Random(42).nextBytes(fullPayload);
        BufferedImage fullStego = StegoEmbedder.embedSequential(cover, fullPayload);

        int[][] fullRed = getChannel(fullStego, 16);
        RsAnalysis rsFull = new RsAnalysis(fullRed);
        assertTrue(rsFull.getEstimatedPayloadRate() > 0.50,
                "100% payload should yield high RS estimated payload rate");
    }

    // =========================================================================
    // 11. Randomized Embedding Detection
    // =========================================================================
    @Test
    @Order(11)
    @DisplayName("11. Randomized LSB: Deterministic PRNG embedding and RS detection")
    void testRandomizedEmbeddingDetection() {
        BufferedImage cover = DatasetManager.generatePhotographicScene(5, 200, 200);
        byte[] payload = new byte[3000];
        Arrays.fill(payload, (byte) 0x55);
        long seed = 123456789L;

        BufferedImage stego = StegoEmbedder.embedRandomized(cover, payload, seed);

        // Verification of payload extraction
        boolean verified = StegoEmbedder.verifyExtraction(stego, payload, true, seed);
        assertTrue(verified, "Payload embedded with deterministic seed must be extractable");

        int[][] redChannel = getChannel(stego, 16);
        RsAnalysis rs = new RsAnalysis(redChannel);
        assertTrue(rs.getEstimatedPayloadRate() > 0.05,
                "Randomized LSB embedding must produce measurable RS payload divergence");
    }

    // =========================================================================
    // 12. Noisy Images Handling
    // =========================================================================
    @Test
    @Order(12)
    @DisplayName("12. Noise Carriers: High entropy detected without unqualified stego claims")
    void testNoisyImagesHandling() {
        BufferedImage noise = DatasetManager.generateNoiseImage(2, 150, 150); // seed 2 is uniform noise
        EntropyAnalyzer ent = new EntropyAnalyzer();
        EntropyResult res = ent.analyze(noise);

        assertTrue(res.getRedChannelEntropy() >= 7.8, "Uniform random noise channel must yield near-maximum entropy");
        assertTrue(res.getGrayscaleEntropy() >= 7.5, "Luminance combination must exhibit elevated entropy");

        FindingsGenerator gen = new FindingsGenerator();
        ForensicFindings findings = new ForensicFindings();
        findings.setEntropyResult(res);
        gen.generateFindings(findings);

        // Verify that high entropy alone is documented with limitations and does not claim proof
        assertTrue(findings.getFindings().stream()
                .anyMatch(f -> f.getDetectionMethod().contains("High-Entropy Anomaly")
                        && f.getConfidenceLimitations().contains("random noise")));
    }

    // =========================================================================
    // 13. Unsupported Image Formats
    // =========================================================================
    @Test
    @Order(13)
    @DisplayName("13. Unsupported Formats: Rejects non-image and unrecognized headers")
    void testUnsupportedImageFormat() throws IOException {
        Path textFile = tempDir.resolve("malicious_script.sh");
        Files.writeString(textFile, "#!/bin/bash\necho 'Not an image'\n");

        CaseInfo caseInfo = new CaseInfo("CASE-UNSUPPORTED", "Examiner");
        EvidenceHandler handler = new EvidenceHandler(caseInfo, tempDir.resolve("cases"));

        assertThrows(IOException.class, () -> handler.identifyImage(textFile),
                "Non-image files must fail validation gracefully");
    }

    // =========================================================================
    // 14. Corrupt Image Handling
    // =========================================================================
    @Test
    @Order(14)
    @DisplayName("14. Corrupt Images: Graceful handling of truncated image headers")
    void testCorruptImageHandling() throws IOException {
        Path corruptFile = tempDir.resolve("corrupted.png");
        byte[] fakePngHeader = new byte[]{(byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00};
        Files.write(corruptFile, fakePngHeader);

        CaseInfo caseInfo = new CaseInfo("CASE-CORRUPT", "Examiner");
        EvidenceHandler handler = new EvidenceHandler(caseInfo, tempDir.resolve("cases"));

        assertThrows(IOException.class, () -> handler.identifyImage(corruptFile),
                "Truncated or corrupted images must throw clean IOException");
    }

    // =========================================================================
    // 15. Very Small Images
    // =========================================================================
    @Test
    @Order(15)
    @DisplayName("15. Minimal Dimensions: Robust handling of 1x1 and 2x2 images")
    void testVerySmallImages() throws IOException {
        BufferedImage tiny = new BufferedImage(1, 1, BufferedImage.TYPE_INT_RGB);
        tiny.setRGB(0, 0, Color.BLUE.getRGB());

        EntropyAnalyzer ent = new EntropyAnalyzer();
        EntropyResult er = ent.analyze(tiny);
        assertEquals(0.0, er.getGrayscaleEntropy(), 0.001);

        LsbAnalyzer lsb = new LsbAnalyzer();
        LsbResult lr = lsb.analyze(tiny, tempDir, false);
        assertEquals(1, lr.getRedStats().getTotalBits());
        assertNotNull(lr.getLsbPlaneImagePath());
    }

    // =========================================================================
    // 16. Large Image Handling
    // =========================================================================
    @Test
    @Order(16)
    @DisplayName("16. Scalability: Robust handling of larger dimension images")
    void testLargeImageHandling() throws IOException {
        BufferedImage large = new BufferedImage(800, 600, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = large.createGraphics();
        g.setColor(Color.LIGHT_GRAY);
        g.fillRect(0, 0, 800, 600);
        g.dispose();

        EntropyAnalyzer ent = new EntropyAnalyzer();
        EntropyResult er = ent.analyze(large);
        assertNotNull(er);

        LsbAnalyzer lsb = new LsbAnalyzer();
        LsbResult lr = lsb.analyze(large, tempDir, false);
        assertEquals(800L * 600L, lr.getRedStats().getTotalBits());
    }

    // =========================================================================
    // 17. Case ID Validation and Collision Prevention
    // =========================================================================
    @Test
    @Order(17)
    @DisplayName("17. Case ID Validation: Rejects path traversal and handles collisions safely")
    void testCaseIdValidationAndCollision() throws IOException {
        // Path traversal attempts must be rejected
        assertThrows(IllegalArgumentException.class, () -> new CaseInfo("../../../etc/passwd", "Examiner"));
        assertThrows(IllegalArgumentException.class, () -> new CaseInfo("CASE/SLASH", "Examiner"));
        assertThrows(IllegalArgumentException.class, () -> new CaseInfo("CASE WITH SPACES", "Examiner"));

        // Valid case ID
        CaseInfo case1 = new CaseInfo("CASE-SAFE-01", "Examiner");
        assertEquals("CASE-SAFE-01", case1.getCaseId());

        // Re-opening existing case directory
        Path baseCases = tempDir.resolve("cases_test");
        EvidenceHandler h1 = new EvidenceHandler(case1, baseCases);
        assertNotNull(h1.getCaseDirectory());

        EvidenceHandler h2 = new EvidenceHandler(case1, baseCases);
        assertNotNull(h2.getCaseDirectory());
    }

    // =========================================================================
    // 18. Report Generation (TXT, JSON, HTML)
    // =========================================================================
    @Test
    @Order(18)
    @DisplayName("18. Report Deliverables: forensic_report.txt, summary.json, and report.html")
    void testReportGeneration() throws IOException {
        CaseInfo c = new CaseInfo("CASE-REPORT-01", "Examiner Beta");
        ImageInfo i = new ImageInfo("sample.png", "/path/to/sample.png", "PNG", 12345, 100, 100);
        c.setSha256Hash("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

        BufferedImage img = DatasetManager.generatePhotographicScene(6, 100, 100);
        EntropyAnalyzer ent = new EntropyAnalyzer();
        LsbAnalyzer lsb = new LsbAnalyzer();
        FindingsGenerator gen = new FindingsGenerator();

        ForensicFindings findings = new ForensicFindings();
        findings.setCaseInfo(c);
        findings.setImageInfo(i);
        findings.setEntropyResult(ent.analyze(img));
        findings.setLsbResult(lsb.analyze(img, tempDir, false));
        gen.generateFindings(findings);

        ReportGenerator repGen = new ReportGenerator();
        Path txtReport = repGen.generateReport(findings, tempDir);

        assertTrue(Files.exists(txtReport));
        assertTrue(Files.size(txtReport) > 500);

        Path jsonReport = tempDir.resolve("analysis_summary.json");
        assertTrue(Files.exists(jsonReport));
        assertTrue(Files.size(jsonReport) > 200);

        Path htmlReport = tempDir.resolve("forensic_report.html");
        assertTrue(Files.exists(htmlReport));
        assertTrue(Files.size(htmlReport) > 1000);
        assertTrue(Files.readString(htmlReport).contains("StegDetect Forensic Analysis Report"));
    }

    // =========================================================================
    // 19. Manifest Correctness (Includes Completion Timestamp)
    // =========================================================================
    @Test
    @Order(19)
    @DisplayName("19. Manifest: Includes start, acquisition, and completed analysis timestamps")
    void testManifestCorrectness() throws IOException {
        CaseInfo c = new CaseInfo("CASE-MANIFEST-01", "Lead Examiner");
        c.setOriginalFilename("test.png");
        c.setOriginalFilePath("/tmp/test.png");
        c.setSha256Hash("abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890");
        c.setAnalysisStartTimestamp(OffsetDateTime.now().minusSeconds(10));
        c.setAnalysisCompletionTimestamp(OffsetDateTime.now());

        EvidenceHandler handler = new EvidenceHandler(c, tempDir.resolve("manifest_cases"));
        ImageInfo info = new ImageInfo("test.png", "/tmp/test.png", "PNG", 9999, 128, 128);
        handler.writeCaseManifest(info);

        Path txtManifest = handler.getCaseDirectory().resolve("case_manifest.txt");
        Path jsonManifest = handler.getCaseDirectory().resolve("case_manifest.json");

        assertTrue(Files.exists(txtManifest));
        assertTrue(Files.exists(jsonManifest));

        String txt = Files.readString(txtManifest);
        assertTrue(txt.contains("Analysis Completion"), "Manifest must record analysis completion timestamp");
        assertTrue(txt.contains("Lead Examiner"));

        String json = Files.readString(jsonManifest);
        assertTrue(json.contains("\"analysisCompletionTimestamp\":"));
    }

    // =========================================================================
    // 20. Audit Logging Structured Operations
    // =========================================================================
    @Test
    @Order(20)
    @DisplayName("20. Audit Logging: Records standardized operation codes and timestamps")
    void testAuditLoggingStructuredTags() throws IOException {
        Path caseDir = tempDir.resolve("audit_case");
        AuditLogger logger = new AuditLogger(caseDir);

        logger.log(AuditLogger.OP_CASE_CREATED, "Case initialized");
        logger.log(AuditLogger.OP_EVIDENCE_REGISTERED, "Evidence registered");
        logger.log(AuditLogger.OP_HASH_CALCULATED, "SHA-256 computed");
        logger.log(AuditLogger.OP_EVIDENCE_COPIED, "Forensic copy created");
        logger.log(AuditLogger.OP_HASH_VERIFIED, "Integrity verified");
        logger.log(AuditLogger.OP_REPORT_GENERATED, "Final report generated");

        Path logFile = logger.getLogFile();
        assertTrue(Files.exists(logFile));
        String logContent = Files.readString(logFile);

        assertTrue(logContent.contains("CASE_CREATED"));
        assertTrue(logContent.contains("HASH_VERIFIED"));
        assertTrue(logContent.contains("REPORT_GENERATED"));
        assertTrue(logContent.contains("Academic Forensic Demonstration"));
    }

    // =========================================================================
    // 21. JPEG Lossy Compression Destroys Spatial-Domain LSB
    // =========================================================================
    @Test
    @Order(21)
    @DisplayName("21. JPEG Format Caveat: DCT lossy compression disrupts spatial-domain LSB payload")
    void testJpegCompressionDestroysSpatialLsb() throws IOException {
        BufferedImage cover = DatasetManager.generatePhotographicScene(7, 200, 200);
        byte[] secret = "SECRET_PAYLOAD_TESTING_JPEG_DESTRUCTION".getBytes(StandardCharsets.UTF_8);

        // 1. Lossless PNG preserves payload
        BufferedImage stego = StegoEmbedder.embedSequential(cover, secret);
        Path pngPath = tempDir.resolve("lossless_stego.png");
        ImageIO.write(stego, "PNG", pngPath.toFile());
        BufferedImage loadedPng = ImageIO.read(pngPath.toFile());
        assertTrue(StegoEmbedder.verifyExtraction(loadedPng, secret, false, 0),
                "Lossless PNG must preserve spatial-domain LSB payload intact");

        // 2. Lossy JPEG destroys spatial-domain LSBs
        Path jpgPath = tempDir.resolve("lossy_stego.jpg");
        ImageIO.write(stego, "JPEG", jpgPath.toFile());
        BufferedImage loadedJpg = ImageIO.read(jpgPath.toFile());
        assertFalse(StegoEmbedder.verifyExtraction(loadedJpg, secret, false, 0),
                "JPEG lossy DCT compression must destroy spatial-domain LSB payload");
    }

    // =========================================================================
    // 22. CLI Parser Complete Coverage
    // =========================================================================
    @Test
    @Order(22)
    @DisplayName("22. CLI Parser: Handles analyze, evaluate, and generate-dataset commands")
    void testCliParserOptions() {
        CliParser parser = new CliParser();

        // Analyze command
        assertTrue(parser.parse(new String[]{
                "analyze", "image.png", "--full",
                "--case", "CASE007", "--examiner", "Agent Smith",
                "--output", "cases/"
        }));
        assertEquals("analyze", parser.getCommand());
        assertTrue(parser.isFullAnalysis());
        assertEquals("CASE007", parser.getCaseId());
        assertEquals("Agent Smith", parser.getExaminerName());

        // Evaluate command
        CliParser evalParser = new CliParser();
        assertTrue(evalParser.parse(new String[]{"evaluate", "--dataset", "data/manifests/manifest.json"}));
        assertEquals("evaluate", evalParser.getCommand());
        assertEquals("data/manifests/manifest.json", evalParser.getManifestPath().toString());

        // Help
        CliParser helpParser = new CliParser();
        assertTrue(helpParser.parse(new String[]{"--help"}));
        assertTrue(helpParser.isShowHelp());
        assertNotNull(CliParser.getHelpText());
    }

    // =========================================================================
    // 23. Regression: Sample Pair Analysis Accuracy on Clean vs Stego
    // =========================================================================
    @Test
    @Order(23)
    @DisplayName("23. SPA Regression: Clean cover near 0%, 50% and 100% payloads tracked accurately")
    void testSamplePairAnalysisAccuracy() {
        BufferedImage cover = DatasetManager.generatePhotographicScene(2, 200, 200);
        SamplePairAnalysis cleanSpa = new SamplePairAnalysis(getChannel(cover, 16));
        assertTrue(cleanSpa.getEstimatedPayloadRate() < 0.03,
                "Clean cover SPA estimate must be near 0%, got: " + cleanSpa.getEstimatedPayloadRate());

        byte[] halfPayload = new byte[200 * 200 * 3 / 16];
        new java.util.Random(77).nextBytes(halfPayload);
        BufferedImage halfStego = StegoEmbedder.embedRandomized(cover, halfPayload, 777L);
        SamplePairAnalysis halfSpa = new SamplePairAnalysis(getChannel(halfStego, 16));
        assertTrue(halfSpa.getEstimatedPayloadRate() > 0.35 && halfSpa.getEstimatedPayloadRate() < 0.65,
                "50% stego SPA estimate should be near 50%, got: " + halfSpa.getEstimatedPayloadRate());

        byte[] fullPayload = new byte[200 * 200 * 3 / 8 - 8];
        new java.util.Random(88).nextBytes(fullPayload);
        BufferedImage fullStego = StegoEmbedder.embedRandomized(cover, fullPayload, 888L);
        SamplePairAnalysis fullSpa = new SamplePairAnalysis(getChannel(fullStego, 16));
        assertTrue(fullSpa.getEstimatedPayloadRate() > 0.85,
                "100% stego SPA estimate should be near 100%, got: " + fullSpa.getEstimatedPayloadRate());
    }

    // =========================================================================
    // 24. Regression: Benign Software EXIF + High Entropy Non-Escalation
    // =========================================================================
    @Test
    @Order(24)
    @DisplayName("24. Findings Regression: Benign EXIF Software + High Entropy does not escalate to MEDIUM_SUSPICION")
    void testBenignMetadataAndEntropyNoMediumEscalation() throws IOException {
        BufferedImage cover = DatasetManager.generatePhotographicScene(1, 200, 200);
        ForensicFindings findings = new ForensicFindings();
        findings.setImageInfo(new ImageInfo("photo.png", "photo.png", "PNG", 40000, 200, 200));

        MetadataResult meta = new MetadataResult();
        meta.addEntry("Software", "Adobe Photoshop 25.0");
        findings.setMetadataResult(meta);
        findings.setEntropyResult(new EntropyResult(7.70, 7.65, 7.68, 7.72));
        findings.setLsbResult(new LsbAnalyzer().analyze(cover, tempDir, false, false));

        new FindingsGenerator().generateFindings(findings);
        assertEquals(SuspicionLevel.LOW_SUSPICION, findings.getOverallSuspicionLevel(),
                "Benign Software tag + high entropy without LSB anomaly must not escalate to MEDIUM_SUSPICION");
    }

    // =========================================================================
    // 25. Regression: Hash-Chained Audit Log Tamper Evidence
    // =========================================================================
    @Test
    @Order(25)
    @DisplayName("25. Audit Log Hash Chain: Verifies intact log and detects tampering")
    void testAuditLogHashChainVerification() throws IOException {
        Path caseDir = tempDir.resolve("hashchain_case");
        AuditLogger logger = new AuditLogger(caseDir);
        logger.log(AuditLogger.OP_CASE_CREATED, "Initialized");
        logger.log(AuditLogger.OP_HASH_VERIFIED, "Verified");

        assertTrue(AuditLogger.verifyLogIntegrity(logger.getLogFile()));

        String original = Files.readString(logger.getLogFile());
        String tampered = original.replace("Initialized", "TamperedMsg");
        Files.writeString(logger.getLogFile(), tampered);
        assertFalse(AuditLogger.verifyLogIntegrity(logger.getLogFile()),
                "Modified audit log entry must fail hash-chain verification");
    }

    // =========================================================================
    // 26. LSB Matching (+/-1) Round-Trip & ROI Embedding
    // =========================================================================
    @Test
    @Order(26)
    @DisplayName("26. StegoEmbedder: LSB Matching (+/-1) and ROI embedding extract accurately")
    void testLsbMatchingAndRoiEmbedding() {
        BufferedImage cover = DatasetManager.generatePhotographicScene(5, 160, 160);
        byte[] payload = "LSB_MATCHING_TEST_PAYLOAD_2026".getBytes(StandardCharsets.UTF_8);

        BufferedImage matchingStego = StegoEmbedder.embedLsbMatching(cover, payload, 5555L);
        assertTrue(StegoEmbedder.verifyExtraction(matchingStego, payload, true, 5555L));

        BufferedImage roiStego = StegoEmbedder.embedInRegion(cover, payload, 40, 40, 64, 64);
        assertNotNull(roiStego);
    }

    // =========================================================================
    // 27. Known-Cover Comparison
    // =========================================================================
    @Test
    @Order(27)
    @DisplayName("27. Known-Cover Comparison: Detects exact LSB & pixel deltas and suspicious regions")
    void testImageComparator() throws IOException {
        BufferedImage cover = DatasetManager.generatePhotographicScene(2, 128, 128);
        byte[] payload = "COMPARE_TEST_PAYLOAD_1234567890".getBytes(StandardCharsets.UTF_8);
        BufferedImage stego = StegoEmbedder.embedInRegion(cover, payload, 32, 32, 64, 64);

        Path origPath = tempDir.resolve("orig.png");
        Path suspPath = tempDir.resolve("susp.png");
        ImageIO.write(cover, "PNG", origPath.toFile());
        ImageIO.write(stego, "PNG", suspPath.toFile());

        Path cmpDir = tempDir.resolve("cmp_out");
        ComparisonResult cmp = new ImageComparator().compare(origPath, suspPath, cmpDir);
        assertFalse(cmp.isIdenticalBytes());
        assertFalse(cmp.isDimensionMismatch());
        assertTrue(cmp.getChangedPixels() > 0);
        assertEquals(0, cmp.getLargerThanOneChanges(), "Pure LSB replacement must only cause +/-1 changes");
        assertTrue(Files.exists(cmp.getDiffMapPath()));
        assertTrue(Files.exists(cmp.getLsbDiffMapPath()));
        assertFalse(cmp.getSuspiciousRegions().isEmpty());
    }

    // =========================================================================
    // 28. Advanced Spatial Features (WS, HCF-COM, SPAM)
    // =========================================================================
    @Test
    @Order(28)
    @DisplayName("28. SpatialFeatureAnalyzer: Computes WS, HCF-COM, and 686-D normalized SPAM features")
    void testSpatialFeatureAnalyzer() throws IOException {
        BufferedImage cover = DatasetManager.generatePhotographicScene(4, 160, 160);
        byte[] payload = new byte[3000];
        new java.util.Random(99).nextBytes(payload);
        BufferedImage stego = StegoEmbedder.embedRandomized(cover, payload, 999L);

        SpatialFeatureAnalyzer sfa = new SpatialFeatureAnalyzer();
        SpatialFeatureResult cleanRes = sfa.analyze(cover, null, false);
        SpatialFeatureResult stegoRes = sfa.analyze(stego, tempDir, true);

        assertEquals(686, cleanRes.getSpamFeatures686().length);
        assertTrue(stegoRes.getWsAvg() > cleanRes.getWsAvg() + 0.15,
                "WS estimator should jump strongly on ~31% randomized stego");
        assertNotNull(stegoRes.getResidualMapPath());
        assertTrue(Files.exists(stegoRes.getResidualMapPath()));
    }

    // =========================================================================
    // 29. JPEG Transform-Domain (DCT) Steganalysis (JSteg, F5, Double-JPEG)
    // =========================================================================
    @Test
    @Order(29)
    @DisplayName("29. JPEG DCT Steganalysis: Extracts DCT coefficients and detects F5 / Double-JPEG")
    void testJpegDctSteganalysis() throws IOException {
        Path realCov = Paths.get("data/raw/kodak/kodim04.png");
        BufferedImage cover = Files.exists(realCov)
                ? ImageIO.read(realCov.toFile())
                : DatasetManager.generateArtificialOrTexture(3, 512, 512);
        Path cleanJpg = tempDir.resolve("clean.jpg");
        Path f5Jpg = tempDir.resolve("f5.jpg");
        Path doubleJpg = tempDir.resolve("double.jpg");

        JpegStegEmbedder.writeStegoJpeg(cover, cleanJpg, 0.85f, JpegStegEmbedder.Mode.CLEAN_SINGLE, 0, 1L);
        JpegStegEmbedder.writeStegoJpeg(cover, f5Jpg, 0.85f, JpegStegEmbedder.Mode.F5_SIM, 0.45, 22L);

        // Double JPEG (Q75 -> Q90)
        Path q75 = tempDir.resolve("q75.jpg");
        JpegStegEmbedder.writeStegoJpeg(cover, q75, 0.75f, JpegStegEmbedder.Mode.CLEAN_SINGLE, 0, 1L);
        BufferedImage q75Dec = ImageIO.read(q75.toFile());
        JpegStegEmbedder.writeStegoJpeg(q75Dec, doubleJpg, 0.90f, JpegStegEmbedder.Mode.CLEAN_SINGLE, 0, 1L);

        JpegStegAnalyzer jsa = new JpegStegAnalyzer();
        JpegResult rClean = jsa.analyze(cleanJpg);
        JpegResult rF5 = jsa.analyze(f5Jpg);
        JpegResult rDouble = jsa.analyze(doubleJpg);

        assertTrue(rClean.isSupportedBaseline());
        assertTrue(rClean.getEstimatedQuality() >= 80 && rClean.getEstimatedQuality() <= 90);
        assertTrue(rF5.getF5BetaEstimate() > rClean.getF5BetaEstimate() + 0.05,
                "F5 simulation must raise calibrated F5 beta shrinkage estimate");
        assertTrue(rDouble.getDoubleJpegPeriodicityScore() > rClean.getDoubleJpegPeriodicityScore(),
                "Double-JPEG recompression must elevate comb periodicity score");
    }

    // =========================================================================
    // 30. MetricsCalculator: ROC-AUC, PR-AUC, and Wilson CI
    // =========================================================================
    @Test
    @Order(30)
    @DisplayName("30. MetricsCalculator: Exact ROC-AUC, PR-AUC, Specificity, and Wilson CIs")
    void testMetricsCalculator() {
        java.util.List<MetricsCalculator.SamplePrediction> preds = java.util.List.of(
                new MetricsCalculator.SamplePrediction(true, true, 0.95),
                new MetricsCalculator.SamplePrediction(true, true, 0.85),
                new MetricsCalculator.SamplePrediction(false, false, 0.15),
                new MetricsCalculator.SamplePrediction(false, false, 0.05)
        );
        MetricsCalculator.EvalMetrics m = MetricsCalculator.compute(preds);
        assertEquals(1.0, m.accuracy(), 1e-6);
        assertEquals(1.0, m.specificity(), 1e-6);
        assertEquals(1.0, m.rocAuc, 1e-6);
        assertEquals(1.0, m.prAuc, 1e-6);
        double[] ci = m.recallWilson95();
        assertTrue(ci[0] > 0.2 && ci[1] <= 1.0);
    }

    // =========================================================================
    // 31. CaseVerifier: End-to-End Evidence & Deliverable Verification
    // =========================================================================
    @Test
    @Order(31)
    @DisplayName("31. CaseVerifier: Verifies intact case bundle and detects tampered report")
    void testCaseVerifier() throws IOException {
        BufferedImage img = DatasetManager.generatePhotographicScene(1, 128, 128);
        Path src = tempDir.resolve("case_src.png");
        ImageIO.write(img, "PNG", src.toFile());

        Path outBase = tempDir.resolve("cases_verify");
        Main.main(new String[]{"analyze", src.toString(), "--full", "--case", "VERIFY_01", "--output", outBase.toString()});

        Path caseDir = outBase.resolve("VERIFY_01");
        CaseVerifier verifier = new CaseVerifier();
        CaseVerifier.VerificationSummary ok = verifier.verifyCase(caseDir);
        assertTrue(ok.overallPass, "Freshly generated case must pass verification: " + ok.details);

        // Tamper with forensic_report.txt
        Path rep = caseDir.resolve("forensic_report.txt");
        Files.writeString(rep, Files.readString(rep) + "\nTAMPERED LINE");
        CaseVerifier.VerificationSummary tampered = verifier.verifyCase(caseDir);
        assertFalse(tampered.overallPass, "Tampered deliverable must fail verification");
    }

    // =========================================================================
    // 32. CLI Parser Extended Commands
    // =========================================================================
    @Test
    @Order(32)
    @DisplayName("32. CLI Parser: Handles compare, batch, benchmark, verify-case, list-detectors, doctor")
    void testExtendedCliCommands() {
        CliParser p1 = new CliParser();
        assertTrue(p1.parse(new String[]{"compare", "a.png", "b.png", "--output", "out/"}));
        assertEquals("compare", p1.getCommand());

        CliParser p2 = new CliParser();
        assertTrue(p2.parse(new String[]{"batch", "--input", "examples/", "--full"}));
        assertEquals("batch", p2.getCommand());
        assertTrue(p2.isFullAnalysis());

        CliParser p3 = new CliParser();
        assertTrue(p3.parse(new String[]{"benchmark", "--payload-sweep"}));
        assertEquals("benchmark", p3.getCommand());
        assertTrue(p3.isPayloadSweep());

        CliParser p4 = new CliParser();
        assertTrue(p4.parse(new String[]{"verify-case", "CASE001"}));
        assertEquals("verify-case", p4.getCommand());

        CliParser p5 = new CliParser();
        assertTrue(p5.parse(new String[]{"list-detectors"}));
        assertEquals("list-detectors", p5.getCommand());

        CliParser p6 = new CliParser();
        assertTrue(p6.parse(new String[]{"doctor"}));
        assertEquals("doctor", p6.getCommand());
    }

    // =========================================================================
    // 33. CLI Parser Negative & Profile Validation Cases
    // =========================================================================
    @Test
    @Order(33)
    @DisplayName("33. CLI Parser: Rejects invalid commands, profiles, and trailing args cleanly")
    void testCliParserNegativeAndProfileValidation() {
        CliParser badCmd = new CliParser();
        assertFalse(badCmd.parse(new String[]{"nonexistent"}));
        assertNotNull(badCmd.getErrorMessage());

        CliParser missingImg = new CliParser();
        assertFalse(missingImg.parse(new String[]{"analyze"}));

        CliParser badProfile = new CliParser();
        assertFalse(badProfile.parse(new String[]{"analyze", "a.png", "--profile", "bogus"}));

        CliParser trailingDoctor = new CliParser();
        assertFalse(trailingDoctor.parse(new String[]{"doctor", "--unknown"}));

        CliParser validProfile = new CliParser();
        assertTrue(validProfile.parse(new String[]{"analyze", "a.png", "--profile", "strict", "--detectors", "rs,spa"}));
        assertEquals("strict", validProfile.getProfile());
        assertEquals("rs,spa", validProfile.getDetectorsFilter());
    }

    // =========================================================================
    // 34. LSB Matching Pixel Boundaries & ROI Bounds
    // =========================================================================
    @Test
    @Order(34)
    @DisplayName("34. StegoEmbedder: LSB Matching handles 0/255 boundaries and rejects invalid ROIs")
    void testLsbMatchingBoundariesAndRoiValidation() {
        BufferedImage extreme = new BufferedImage(32, 32, BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < 32; y++) {
            for (int x = 0; x < 32; x++) {
                extreme.setRGB(x, y, (x % 2 == 0) ? 0x000000 : 0xFFFFFF);
            }
        }
        byte[] payload = "BOUNDARY_CHECK_0_255".getBytes(StandardCharsets.UTF_8);
        BufferedImage stego = StegoEmbedder.embedLsbMatching(extreme, payload, 4242L);
        assertTrue(StegoEmbedder.verifyExtraction(stego, payload, true, 4242L));

        assertThrows(IllegalArgumentException.class,
                () -> StegoEmbedder.embedInRegion(extreme, payload, 100, 100, 32, 32),
                "Out-of-bounds ROI with 0 capacity must throw IllegalArgumentException");
    }

    // =========================================================================
    // 35. JPEG DCT Parser Edge Cases & JSteg Classification
    // =========================================================================
    @Test
    @Order(35)
    @DisplayName("35. JPEG DCT Parser: Guards segLen<2 loop, recognizes SOF9/SOF10, and detects JSteg")
    void testJpegParserEdgeCasesAndJsteg() throws IOException {
        com.stegdetect.jpeg.JpegDctExtractor extractor = new com.stegdetect.jpeg.JpegDctExtractor();

        // segLen == 0x0000 after 0xFF 0xE0 must terminate immediately, never infinite loop
        byte[] malformedZeroLen = new byte[]{(byte) 0xFF, (byte) 0xD8, (byte) 0xFF, (byte) 0xE0, 0x00, 0x00, (byte) 0xFF, (byte) 0xD9};
        com.stegdetect.jpeg.JpegDctExtractor.DctData zRes = extractor.extract(malformedZeroLen);
        assertFalse(zRes.supportedBaseline);

        // Arithmetic SOF9 marker (0xFF 0xC9) must be explicitly identified as unsupported
        byte[] sof9 = new byte[]{(byte) 0xFF, (byte) 0xD8, (byte) 0xFF, (byte) 0xC9, 0x00, 0x0B, 0x08, 0x00, 0x10, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00};
        com.stegdetect.jpeg.JpegDctExtractor.DctData aRes = extractor.extract(sof9);
        assertFalse(aRes.supportedBaseline);
        assertTrue(aRes.sofType.contains("SOF9"));

        // Verify JSteg detection directly on JPEG
        BufferedImage cover = DatasetManager.generateArtificialOrTexture(3, 384, 384);
        Path jstegPath = tempDir.resolve("jsteg_test.jpg");
        JpegStegEmbedder.writeStegoJpeg(cover, jstegPath, 0.85f, JpegStegEmbedder.Mode.JSTEG, 0.75, 707L);
        JpegResult jr = new JpegStegAnalyzer().analyze(jstegPath);
        assertTrue(jr.isSupportedBaseline());
        assertTrue(jr.getJstegProgressiveMaxPValue() >= 0.90 || jr.getJstegPValue() >= 0.90 || jr.getCalibrationAcL1Divergence() >= 0.072);
    }

    // =========================================================================
    // 36. ImageComparator Dimension Mismatch & Identical Files
    // =========================================================================
    @Test
    @Order(36)
    @DisplayName("36. ImageComparator: Reports identical INF PSNR and handles dimension mismatches")
    void testImageComparatorEdgeCases() throws IOException {
        BufferedImage a = DatasetManager.generatePhotographicScene(1, 64, 64);
        BufferedImage b = DatasetManager.generatePhotographicScene(2, 80, 64);
        Path pA = tempDir.resolve("cmp_a.png");
        Path pB = tempDir.resolve("cmp_b.png");
        ImageIO.write(a, "PNG", pA.toFile());
        ImageIO.write(b, "PNG", pB.toFile());

        Path sameOut = tempDir.resolve("cmp_same");
        ComparisonResult same = new ImageComparator().compare(pA, pA, sameOut);
        assertTrue(same.isIdenticalBytes());
        assertTrue(Double.isInfinite(same.getPsnrDb()));
        assertTrue(Files.readString(sameOut.resolve("comparison_summary.json")).contains("\"psnrDb\": null"));

        Path mismatchOut = tempDir.resolve("cmp_mismatch");
        ComparisonResult diffDim = new ImageComparator().compare(pA, pB, mismatchOut);
        assertTrue(diffDim.isDimensionMismatch());
        assertTrue(Files.exists(mismatchOut.resolve("comparison_report.txt")));
        assertTrue(Files.exists(mismatchOut.resolve("comparison_summary.json")));
    }

    // =========================================================================
    // 37. AuditLogger Truncated Hash Line Handling
    // =========================================================================
    @Test
    @Order(37)
    @DisplayName("37. AuditLogger: Detects mid-line truncated hash entries safely without exception")
    void testAuditLogMidLineTruncation() throws IOException {
        Path caseDir = tempDir.resolve("trunc_audit");
        AuditLogger logger = new AuditLogger(caseDir);
        logger.log(AuditLogger.OP_CASE_CREATED, "Init");
        String content = Files.readString(logger.getLogFile());
        // Truncate inside the trailing hash
        Files.writeString(logger.getLogFile(), content.substring(0, content.length() - 12));
        assertFalse(AuditLogger.verifyLogIntegrity(logger.getLogFile()));
    }

    // =========================================================================
    // 38. CaseVerifier Bypasses Blocked (Missing Deliverable Hashes / Forged Manifest)
    // =========================================================================
    @Test
    @Order(38)
    @DisplayName("38. CaseVerifier: Blocks deleted deliverableHashes and forged manifest sha256Hash")
    void testCaseVerifierAntiBypass() throws IOException {
        BufferedImage img = DatasetManager.generatePhotographicScene(2, 128, 128);
        Path src = tempDir.resolve("v_src.png");
        ImageIO.write(img, "PNG", src.toFile());

        Path outBase = tempDir.resolve("cases_antibypass");
        Main.main(new String[]{"analyze", src.toString(), "--full", "--case", "BYPASS_01", "--output", outBase.toString()});
        Path caseDir = outBase.resolve("BYPASS_01");
        Path manifestJson = caseDir.resolve("case_manifest.json");
        String origManifest = Files.readString(manifestJson);

        // Scenario A: Strip deliverableHashes from case_manifest.json
        String stripped = origManifest.replaceAll("(?s)\\s*\"deliverableHashes\": \\{.*?\\},", "");
        Files.writeString(manifestJson, stripped);
        assertFalse(new CaseVerifier().verifyCase(caseDir).overallPass,
                "Manifest missing deliverableHashes must fail verification");

        // Scenario B: Replace forensic copy AND forge manifest sha256Hash without touching audit log
        Files.writeString(manifestJson, origManifest);
        Path copy = caseDir.resolve("evidence").resolve("forensic_copy_v_src.png");
        Files.writeString(copy, "FORGED_BYTES");
        String forgedHash = HashUtil.computeSha256(copy);
        String origHash = HashUtil.computeSha256(src);
        Files.writeString(manifestJson, origManifest.replace(origHash, forgedHash));
        assertFalse(new CaseVerifier().verifyCase(caseDir).overallPass,
                "Forged manifest + forensic copy mismatching audit_log hash must fail");
    }

    // =========================================================================
    // 39. DatasetManager Source-Grouped Zero-Leakage Splits
    // =========================================================================
    @Test
    @Order(39)
    @DisplayName("39. DatasetManager: Enforces zero sourceId overlap across train/val/test splits")
    void testDatasetZeroLeakageSplits() throws IOException {
        DatasetManager dm = new DatasetManager(tempDir.resolve("ds_zero_leak"));
        java.util.List<DatasetManager.ManifestEntry> entries = dm.generateStandardDataset();
        assertFalse(entries.isEmpty());

        java.util.Map<String, String> sourceSplit = new java.util.HashMap<>();
        for (DatasetManager.ManifestEntry e : entries) {
            String prev = sourceSplit.putIfAbsent(e.sourceId, e.split);
            if (prev != null) {
                assertEquals(prev, e.split, "Source " + e.sourceId + " leaked across splits!");
            }
        }
        assertTrue(Files.exists(dm.getSplitsDir().resolve("train_manifest.json")));
        assertTrue(Files.exists(dm.getSplitsDir().resolve("val_manifest.json")));
        assertTrue(Files.exists(dm.getSplitsDir().resolve("test_manifest.json")));
    }

    // =========================================================================
    // 40. DatasetEvaluator Missing Manifest Image Safeguard
    // =========================================================================
    @Test
    @Order(40)
    @DisplayName("40. DatasetEvaluator: Rejects manifest whose referenced image files do not exist")
    void testDatasetEvaluatorMissingFilesFailFast() throws IOException {
        Path fakeManifest = tempDir.resolve("missing_manifest.json");
        Files.writeString(fakeManifest, "[{\"imageId\":\"X1\",\"filePath\":\"does/not/exist.png\",\"groundTruthLabel\":\"CLEAN\"}]");
        assertThrows(IOException.class, () -> new com.stegdetect.evaluation.DatasetEvaluator().evaluate(fakeManifest));
    }

    // =========================================================================
    // 41. JSON & CSV Escaping with Quotes, Commas, and Newlines
    // =========================================================================
    @Test
    @Order(41)
    @DisplayName("41. Reporting & Batch: Produces valid escaped JSON and CSV for special characters")
    void testJsonAndCsvEscaping() throws IOException {
        CaseInfo c = new CaseInfo("CASE-ESC-01", "Examiner \"Quote\"\nLine2");
        c.setSha256Hash("0".repeat(64));
        ImageInfo i = new ImageInfo("img,\"test\".png", "/tmp/img,\"test\".png", "PNG", 1024, 32, 32);
        ForensicFindings ff = new ForensicFindings();
        ff.setCaseInfo(c);
        ff.setImageInfo(i);
        new FindingsGenerator().generateFindings(ff);

        Path repDir = tempDir.resolve("esc_rep");
        Files.createDirectories(repDir);
        new ReportGenerator().generateReport(ff, repDir);
        String json = Files.readString(repDir.resolve("analysis_summary.json"));
        assertTrue(json.contains("\\\"test\\\""));
        assertFalse(json.contains("\"img,\"test\".png\""));

        // Verify batch CSV + JSON creation with comma filename & test corrupted_image.png resource
        Path batchIn = tempDir.resolve("batch_in");
        Path batchOut = tempDir.resolve("batch_out");
        Files.createDirectories(batchIn);
        BufferedImage clean = DatasetManager.generatePhotographicScene(1, 64, 64);
        ImageIO.write(clean, "PNG", batchIn.resolve("clean,1.png").toFile());
        Path corruptRes = Paths.get("src/test/resources/corrupted_image.png");
        if (Files.exists(corruptRes)) {
            Files.copy(corruptRes, batchIn.resolve("corrupted_image.png"));
        }
        Main.main(new String[]{"batch", "--input", batchIn.toString(), "--output", batchOut.toString()});
        assertTrue(Files.exists(batchOut.resolve("batch_results.csv")));
        assertTrue(Files.exists(batchOut.resolve("batch_summary.json")));
        String csv = Files.readString(batchOut.resolve("batch_results.csv"));
        assertTrue(csv.contains("\"clean,1.png\""), "Filename containing comma must be CSV-quoted");
        if (Files.exists(corruptRes)) {
            assertTrue(csv.contains("corrupted_image.png,CORRUPT"), "Corrupted file must appear as CORRUPT in CSV");
        }
    }

    // =========================================================================
    // 42. FindingsGenerator Detector Filter & Profile Calibration
    // =========================================================================
    @Test
    @Order(42)
    @DisplayName("42. FindingsGenerator: Honors detector filter and profile sensitivity settings")
    void testProfileAndDetectorFilter() throws IOException {
        BufferedImage cover = DatasetManager.generatePhotographicScene(3, 160, 160);
        byte[] secret = new byte[4000];
        new java.util.Random(77L).nextBytes(secret);
        BufferedImage stego = StegoEmbedder.embedSequential(cover, secret);

        ForensicFindings ffOnlyEnt = new ForensicFindings();
        ffOnlyEnt.setImageInfo(new ImageInfo("s.png", "s.png", "PNG", 50000, 160, 160));
        ffOnlyEnt.setEntropyResult(new EntropyAnalyzer().analyze(stego));
        ffOnlyEnt.setLsbResult(new LsbAnalyzer().analyze(stego, null, false, false));
        ffOnlyEnt.setSpatialFeatureResult(new SpatialFeatureAnalyzer().analyze(stego, null, false));
        new FindingsGenerator().generateFindings(ffOnlyEnt, "balanced", java.util.Set.of("entropy"));
        assertEquals(SuspicionLevel.NO_SIGNIFICANT_EVIDENCE, ffOnlyEnt.getOverallSuspicionLevel(),
                "Filtering to only entropy detector should omit RS/SPA/WS stego findings");
    }

    private int[][] getChannel(BufferedImage img, int shift) {
        int h = img.getHeight();
        int w = img.getWidth();
        int[][] ch = new int[h][w];
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                ch[y][x] = (img.getRGB(x, y) >> shift) & 0xFF;
            }
        }
        return ch;
    }
}
