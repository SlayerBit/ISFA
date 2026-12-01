package com.stegdetect.evaluation;

import com.stegdetect.analysis.*;
import com.stegdetect.evaluation.MetricsCalculator.EvalMetrics;
import com.stegdetect.evaluation.MetricsCalculator.SamplePrediction;
import com.stegdetect.jpeg.JpegStegAnalyzer;
import com.stegdetect.model.*;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

/**
 * Rigorous benchmark evaluator for ground-truth dataset manifests.
 * Computes TP, TN, FP, FN, Accuracy, Precision, Recall, Specificity, FPR, F1,
 * ROC-AUC, PR-AUC, and 95% Wilson confidence intervals across matched controls and categories.
 */
public class DatasetEvaluator {

    public static class EvaluationSummary {
        public EvalMetrics overall = new EvalMetrics();
        public EvalMetrics spatialAll = new EvalMetrics();
        public EvalMetrics jpegAll = new EvalMetrics();
        public EvalMetrics realPhotos = new EvalMetrics();
        public EvalMetrics smoothImages = new EvalMetrics();
        public EvalMetrics syntheticImages = new EvalMetrics();
        public EvalMetrics noisyImages = new EvalMetrics();

        // Stego recall vs matched cover category (always records clean controls if paired!)
        public EvalMetrics sequentialLsb = new EvalMetrics();
        public EvalMetrics randomizedLsb = new EvalMetrics();
        public EvalMetrics matchingLsb = new EvalMetrics();
        public EvalMetrics lowPayload = new EvalMetrics();
        public EvalMetrics mediumPayload = new EvalMetrics();
        public EvalMetrics highPayload = new EvalMetrics();
    }

    public EvaluationSummary evaluate(Path manifestPath) throws IOException {
        System.out.println("[*] Loading ground-truth evaluation manifest: " + manifestPath);
        String jsonContent = Files.readString(manifestPath);
        List<Map<String, String>> items = parseSimpleJsonArray(jsonContent);
        System.out.printf("[*] Found %d manifest samples. Running steganalysis engine...%n", items.size());

        EntropyAnalyzer entropyAnalyzer = new EntropyAnalyzer();
        LsbAnalyzer lsbAnalyzer = new LsbAnalyzer();
        SpatialFeatureAnalyzer spatialAnalyzer = new SpatialFeatureAnalyzer();
        JpegStegAnalyzer jpegAnalyzer = new JpegStegAnalyzer();
        FindingsGenerator findingsGenerator = new FindingsGenerator();

        List<SamplePrediction> allPreds = new ArrayList<>();
        List<SamplePrediction> spatialPreds = new ArrayList<>();
        List<SamplePrediction> jpegPreds = new ArrayList<>();
        List<SamplePrediction> realPreds = new ArrayList<>();
        List<SamplePrediction> smoothPreds = new ArrayList<>();
        List<SamplePrediction> synthPreds = new ArrayList<>();
        List<SamplePrediction> noisyPreds = new ArrayList<>();

        List<SamplePrediction> seqPreds = new ArrayList<>();
        List<SamplePrediction> randPreds = new ArrayList<>();
        List<SamplePrediction> matchPreds = new ArrayList<>();
        List<SamplePrediction> lowPreds = new ArrayList<>();
        List<SamplePrediction> medPreds = new ArrayList<>();
        List<SamplePrediction> highPreds = new ArrayList<>();

        int processed = 0;
        int missingFiles = 0;
        for (Map<String, String> item : items) {
            String filePathStr = item.get("filePath");
            if (filePathStr == null) continue;
            Path imagePath = Paths.get(filePathStr);
            if (!Files.exists(imagePath)) {
                Path alt = (manifestPath.getParent() != null && manifestPath.getParent().getParent() != null)
                        ? manifestPath.getParent().getParent().resolve(filePathStr) : null;
                if (alt == null || !Files.exists(alt)) {
                    missingFiles++;
                    continue;
                }
                imagePath = alt;
            }

            String groundTruth = item.getOrDefault("groundTruthLabel", "CLEAN");
            String algo = item.getOrDefault("embeddingAlgorithm", "NONE");
            String category = item.getOrDefault("coverCategory", "");
            String format = item.getOrDefault("format", "PNG");
            String imageId = item.getOrDefault("imageId", "");
            boolean isJpeg = format.equalsIgnoreCase("JPEG") || format.equalsIgnoreCase("JPG")
                    || filePathStr.toLowerCase(Locale.ROOT).endsWith(".jpg");

            BufferedImage img = ImageIO.read(imagePath.toFile());
            if (img == null) continue;

            ImageInfo imgInfo = new ImageInfo(imagePath.getFileName().toString(),
                    imagePath.toAbsolutePath().toString(), format,
                    Files.size(imagePath), img.getWidth(), img.getHeight());

            ForensicFindings findings = new ForensicFindings();
            findings.setImageInfo(imgInfo);
            findings.setEntropyResult(entropyAnalyzer.analyze(img));

            double score;
            if (isJpeg) {
                JpegResult jr = jpegAnalyzer.analyze(imagePath);
                findings.setJpegResult(jr);
                score = computeContinuousJpegScore(jr);
            } else {
                LsbResult lr = lsbAnalyzer.analyze(img, null, false, false);
                SpatialFeatureResult sfr = spatialAnalyzer.analyze(img, null, false);
                findings.setLsbResult(lr);
                findings.setSpatialFeatureResult(sfr);
                score = computeContinuousSpatialScore(lr, sfr);
            }

            findingsGenerator.generateFindings(findings);

            boolean predictedStego = (findings.getOverallSuspicionLevel() == ForensicFindings.SuspicionLevel.HIGH_SUSPICION
                    || findings.getOverallSuspicionLevel() == ForensicFindings.SuspicionLevel.MEDIUM_SUSPICION);
            boolean actualStego = "STEGO".equalsIgnoreCase(groundTruth);

            SamplePrediction pred = new SamplePrediction(actualStego, predictedStego, score);
            allPreds.add(pred);

            if (isJpeg) jpegPreds.add(pred);
            else spatialPreds.add(pred);

            if ("REAL_PHOTO".equalsIgnoreCase(category) || imageId.startsWith("REAL")) realPreds.add(pred);
            else if ("SMOOTH".equalsIgnoreCase(category) || imageId.startsWith("SMOOTH") || imageId.startsWith("NAT")) smoothPreds.add(pred);
            else if ("SYNTHETIC".equalsIgnoreCase(category) || imageId.startsWith("SYN") || imageId.startsWith("ART")) synthPreds.add(pred);
            else if ("NOISY".equalsIgnoreCase(category) || imageId.startsWith("NOISE")) noisyPreds.add(pred);

            if (!actualStego && !isJpeg && ("REAL_PHOTO".equalsIgnoreCase(category) || "SMOOTH".equalsIgnoreCase(category))) {
                // Include clean natural controls in payload/algorithm metrics so FPR is never hidden!
                seqPreds.add(pred);
                randPreds.add(pred);
                matchPreds.add(pred);
                lowPreds.add(pred);
                medPreds.add(pred);
                highPreds.add(pred);
            } else if (actualStego && !isJpeg) {
                if ("LSB_SEQUENTIAL".equalsIgnoreCase(algo)) seqPreds.add(pred);
                else if ("LSB_RANDOM".equalsIgnoreCase(algo)) randPreds.add(pred);
                else if ("LSB_MATCHING".equalsIgnoreCase(algo)) matchPreds.add(pred);

                double bpp = 0.0;
                try { bpp = Double.parseDouble(item.getOrDefault("payloadBpp", "0.0")); } catch (NumberFormatException ignored) {}
                if (bpp < 0.15) lowPreds.add(pred);
                else if (bpp <= 0.60) medPreds.add(pred);
                else highPreds.add(pred);
            }

            processed++;
            if (processed % 15 == 0 || processed == items.size()) {
                System.out.printf("    Evaluated %d/%d images...%n", processed, items.size());
            }
        }

        if (missingFiles > 0) {
            System.out.printf("[!] Warning: %d manifest image file(s) were missing on disk.%n", missingFiles);
        }
        if (processed == 0 && !items.isEmpty()) {
            throw new IOException("No image files referenced by manifest were found on disk ("
                    + missingFiles + " missing). Run 'bash scripts/fetch_datasets.sh' and 'generate-dataset' first.");
        }

        EvaluationSummary s = new EvaluationSummary();
        s.overall = MetricsCalculator.compute(allPreds);
        s.spatialAll = MetricsCalculator.compute(spatialPreds);
        s.jpegAll = MetricsCalculator.compute(jpegPreds);
        s.realPhotos = MetricsCalculator.compute(realPreds);
        s.smoothImages = MetricsCalculator.compute(smoothPreds);
        s.syntheticImages = MetricsCalculator.compute(synthPreds);
        s.noisyImages = MetricsCalculator.compute(noisyPreds);
        s.sequentialLsb = MetricsCalculator.compute(seqPreds);
        s.randomizedLsb = MetricsCalculator.compute(randPreds);
        s.matchingLsb = MetricsCalculator.compute(matchPreds);
        s.lowPayload = MetricsCalculator.compute(lowPreds);
        s.mediumPayload = MetricsCalculator.compute(medPreds);
        s.highPayload = MetricsCalculator.compute(highPreds);

        String report = formatEvaluationReport(s);
        System.out.println();
        System.out.print(report);

        Path outTxt = manifestPath.getParent().resolve("evaluation_results.txt");
        Files.writeString(outTxt, report);
        System.out.println("[+] Evaluation report saved to: " + outTxt);
        return s;
    }

    public static double computeContinuousSpatialScore(LsbResult l, SpatialFeatureResult sf) {
        if (l == null) return 0.0;
        double maxPoV = Math.max(l.getRedStats().getChiSquarePValue(),
                Math.max(l.getGreenStats().getChiSquarePValue(), l.getBlueStats().getChiSquarePValue()));
        double progPoV = Math.max(l.getRedStats().getProgressiveMaxPValue(),
                Math.max(l.getGreenStats().getProgressiveMaxPValue(), l.getBlueStats().getProgressiveMaxPValue()));
        double avgRs = (l.getRedStats().getRsEstimatedPayloadRate()
                + l.getGreenStats().getRsEstimatedPayloadRate()
                + l.getBlueStats().getRsEstimatedPayloadRate()) / 3.0;
        double avgSpa = (l.getRedStats().getSpaEstimatedPayloadRate()
                + l.getGreenStats().getSpaEstimatedPayloadRate()
                + l.getBlueStats().getSpaEstimatedPayloadRate()) / 3.0;
        double ws = (sf != null) ? sf.getWsAvg() : 0.0;
        double structural = Math.min(1.0, (avgRs + avgSpa + ws) * 2.0);
        return Math.max(Math.max(maxPoV, progPoV * 0.9), structural);
    }

    public static double computeContinuousJpegScore(JpegResult j) {
        if (j == null || !j.isSupportedBaseline()) return 0.0;
        double jsteg = Math.max(j.getJstegPValue(), j.getJstegProgressiveMaxPValue());
        double cal = Math.min(1.0, (j.getF5BetaEstimate() * 3.0 + j.getCalibrationAcL1Divergence() * 2.5));
        return Math.max(jsteg, cal);
    }

    public String formatEvaluationReport(EvaluationSummary s) {
        StringBuilder sb = new StringBuilder();
        sb.append("====================================================================================================\n");
        sb.append("                         STEGDETECT BENCHMARK EVALUATION REPORT\n");
        sb.append("====================================================================================================\n\n");
        sb.append(String.format(Locale.ROOT, "GLOBAL: N=%d | TP=%d TN=%d FP=%d FN=%d | Acc=%.2f%% Prec=%.2f%% Rec=%.2f%% Spec=%.2f%% F1=%.2f%% FPR=%.2f%% | ROC-AUC=%s PR-AUC=%s%n%n",
                s.overall.total(), s.overall.tp, s.overall.tn, s.overall.fp, s.overall.fn,
                s.overall.accuracy() * 100.0, s.overall.precision() * 100.0, s.overall.recall() * 100.0,
                s.overall.specificity() * 100.0, s.overall.f1() * 100.0, s.overall.fpr() * 100.0,
                fmtAuc(s.overall.rocAuc), fmtAuc(s.overall.prAuc)));

        sb.append(String.format(Locale.ROOT, "%-30s | %4s %4s %4s %4s | %7s %7s %7s %7s | %7s %7s%n",
                "Category (with Neg Controls)", "TP", "TN", "FP", "FN", "Acc", "Recall", "Spec", "F1", "ROC-AUC", "PR-AUC"));
        sb.append("-".repeat(100)).append("\n");

        appendRow(sb, "Spatial Domain (All)", s.spatialAll);
        appendRow(sb, "JPEG DCT Domain (All)", s.jpegAll);
        appendRow(sb, "Real Photographs (Kodak/Raw)", s.realPhotos);
        appendRow(sb, "Smooth Controlled Scenes", s.smoothImages);
        appendRow(sb, "Synthetic Graphics", s.syntheticImages);
        appendRow(sb, "Noisy Carriers", s.noisyImages);
        appendRow(sb, "Sequential LSB (vs Clean)", s.sequentialLsb);
        appendRow(sb, "Randomized LSB (vs Clean)", s.randomizedLsb);
        appendRow(sb, "LSB Matching +/-1 (vs Clean)", s.matchingLsb);
        appendRow(sb, "Low Payload <0.15bpp (vs Cln)", s.lowPayload);
        appendRow(sb, "Medium Payload 0.15-0.60bpp", s.mediumPayload);
        appendRow(sb, "High Payload >0.60bpp", s.highPayload);
        sb.append("====================================================================================================\n");
        return sb.toString();
    }

    private void appendRow(StringBuilder sb, String name, EvalMetrics m) {
        if (m.total() == 0) return;
        sb.append(String.format(Locale.ROOT, "%-30s | %4d %4d %4d %4d | %6.1f%% %6.1f%% %6.1f%% %6.1f%% | %7s %7s%n",
                name, m.tp, m.tn, m.fp, m.fn,
                m.accuracy() * 100.0, m.recall() * 100.0, m.specificity() * 100.0, m.f1() * 100.0,
                fmtAuc(m.rocAuc), fmtAuc(m.prAuc)));
    }

    private static String fmtAuc(double v) {
        return Double.isNaN(v) ? "   N/A " : String.format(Locale.ROOT, " %.3f ", v);
    }

    private List<Map<String, String>> parseSimpleJsonArray(String json) {
        List<Map<String, String>> list = new ArrayList<>();
        int idx = 0, len = json.length();
        while (idx < len) {
            int startObj = json.indexOf('{', idx);
            if (startObj == -1) break;
            int endObj = json.indexOf('}', startObj);
            if (endObj == -1) break;
            String objStr = json.substring(startObj + 1, endObj);
            Map<String, String> map = new HashMap<>();
            String[] lines = objStr.split(",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)");
            for (String line : lines) {
                int colon = line.indexOf(':');
                if (colon != -1) {
                    String k = line.substring(0, colon).trim().replaceAll("^\"|\"$", "");
                    String v = line.substring(colon + 1).trim().replaceAll("^\"|\"$", "");
                    map.put(k, v);
                }
            }
            list.add(map);
            idx = endObj + 1;
        }
        return list;
    }
}
