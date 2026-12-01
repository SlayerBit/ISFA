package com.stegdetect.evaluation;

import com.stegdetect.analysis.*;
import com.stegdetect.data.DatasetManager;
import com.stegdetect.data.StegoEmbedder;
import com.stegdetect.evaluation.MetricsCalculator.EvalMetrics;
import com.stegdetect.evaluation.MetricsCalculator.SamplePrediction;
import com.stegdetect.jpeg.JpegStegAnalyzer;
import com.stegdetect.jpeg.JpegStegEmbedder;
import com.stegdetect.model.*;
import com.stegdetect.reporting.ChartGenerator;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;

/**
 * Controlled tiny-payload sweep & real-world photographic benchmark runner.
 *
 * Sweeps [0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.10] bpp across sequential LSB replacement,
 * randomized LSB replacement, LSB matching (+/-1), localized ROI embedding, and JPEG DCT methods,
 * always pairing stego samples with matched clean negative controls and enforcing source-image
 * train/test splits for SpamClassifier (zero leakage).
 */
public class BenchmarkRunner {

    public static final double[] PAYLOAD_SWEEP_BPPS = {0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.10};

    public void runPayloadSweep(Path rawPhotoDir, Path outputDir) throws IOException {
        Files.createDirectories(outputDir);
        DatasetManager dm = new DatasetManager(Paths.get("data"));
        List<Path> photos = (rawPhotoDir != null && Files.exists(rawPhotoDir))
                ? listPhotosInDir(rawPhotoDir)
                : dm.discoverRealPhotos();

        if (photos.isEmpty()) {
            System.out.println("[!] No real photographs found in data/raw/; generating 12 synthetic covers for sweep.");
            photos = new ArrayList<>();
            Path fallbackDir = outputDir.resolve("fallback_covers");
            Files.createDirectories(fallbackDir);
            for (int i = 1; i <= 12; i++) {
                Path p = fallbackDir.resolve(String.format("scene_%02d.png", i));
                ImageIO.write(DatasetManager.generatePhotographicScene(i, 512, 512), "PNG", p.toFile());
                photos.add(p);
            }
        }

        // Source-grouped split: first 60% train, remaining 40% unseen test
        int splitIdx = Math.max(1, (int) Math.floor(photos.size() * 0.6));
        List<Path> trainPhotos = photos.subList(0, splitIdx);
        List<Path> testPhotos = photos.subList(splitIdx, photos.size());
        if (testPhotos.isEmpty()) {
            System.out.println("[!] Warning: < 2 images supplied; disjoint train/test split not possible (train/test overlap).");
            testPhotos = trainPhotos;
        }

        System.out.printf("[*] Real-Photo Payload Sweep Benchmark: %d total sources (%d train, %d unseen test)%n",
                photos.size(), trainPhotos.size(), testPhotos.size());

        LsbAnalyzer lsb = new LsbAnalyzer();
        SpatialFeatureAnalyzer sfa = new SpatialFeatureAnalyzer();
        EntropyAnalyzer ent = new EntropyAnalyzer();
        FindingsGenerator fg = new FindingsGenerator();

        // 1. Train SpamClassifier strictly on trainPhotos (clean vs 0.05 & 0.10 bpp repl + matching)
        SpamClassifier spamClassifier = new SpamClassifier();
        List<double[]> trainX = new ArrayList<>();
        List<Integer> trainY = new ArrayList<>();
        for (int i = 0; i < trainPhotos.size(); i++) {
            BufferedImage cover = ImageIO.read(trainPhotos.get(i).toFile());
            if (cover == null) continue;
            LsbResult lc = lsb.analyze(cover, null, false, false);
            SpatialFeatureResult sc = sfa.analyze(cover, null, false);
            trainX.add(SpamClassifier.extractFeatureVector(lc, sc));
            trainY.add(0);

            for (double bpp : new double[]{0.05, 0.10}) {
                byte[] payload = randomPayloadForBpp(cover, bpp, 7000L + i);
                BufferedImage stRepl = StegoEmbedder.embedRandomized(cover, payload, 7100L + i);
                trainX.add(SpamClassifier.extractFeatureVector(
                        lsb.analyze(stRepl, null, false, false),
                        sfa.analyze(stRepl, null, false)));
                trainY.add(1);

                BufferedImage stMatch = StegoEmbedder.embedLsbMatching(cover, payload, 7200L + i);
                trainX.add(SpamClassifier.extractFeatureVector(
                        lsb.analyze(stMatch, null, false, false),
                        sfa.analyze(stMatch, null, false)));
                trainY.add(1);
            }
        }
        spamClassifier.fit(trainX, trainY, 0.05, 400);

        // 2. Evaluate unseen testPhotos: matched clean controls first
        List<SamplePrediction> cleanRulePreds = new ArrayList<>();
        List<Double> cleanRuleScores = new ArrayList<>();
        List<Double> cleanSpamScores = new ArrayList<>();
        List<BufferedImage> testCovers = new ArrayList<>();
        List<String> testNames = new ArrayList<>();

        for (Path tp : testPhotos) {
            BufferedImage cover = ImageIO.read(tp.toFile());
            if (cover == null) continue;
            testCovers.add(cover);
            testNames.add(tp.getFileName().toString());

            ForensicFindings ff = runSingleSpatial(tp.getFileName().toString(), cover, ent, lsb, sfa, fg);
            boolean predStego = isSuspicious(ff);
            double rScore = DatasetEvaluator.computeContinuousSpatialScore(ff.getLsbResult(), ff.getSpatialFeatureResult());
            double sScore = spamClassifier.predictProbability(
                    SpamClassifier.extractFeatureVector(ff.getLsbResult(), ff.getSpatialFeatureResult()));

            cleanRulePreds.add(new SamplePrediction(false, predStego, rScore));
            cleanRuleScores.add(rScore);
            cleanSpamScores.add(sScore);
        }

        StringBuilder report = new StringBuilder();
        report.append("============================================================================================================\n");
        report.append("               ISFA TINY-PAYLOAD SWEEP & REAL-PHOTOGRAPH BENCHMARK REPORT\n");
        report.append("============================================================================================================\n");
        report.append(String.format(Locale.ROOT, "Corpus: %d train sources, %d unseen test sources (Matched clean controls at every bpp)%n",
                trainPhotos.size(), testCovers.size()));

        EvalMetrics cleanOnly = MetricsCalculator.compute(cleanRulePreds);
        List<SamplePrediction> cleanSpamPreds = new ArrayList<>();
        for (Double sp : cleanSpamScores) {
            cleanSpamPreds.add(new SamplePrediction(false, sp >= 0.50, sp));
        }
        EvalMetrics cleanSpamOnly = MetricsCalculator.compute(cleanSpamPreds);
        report.append(String.format(Locale.ROOT,
                "Unseen Clean Controls (N=%d): Rule Spec=%.1f%% (FPR=%.1f%%, FP=%d/%d) | SPAM+ML Spec=%.1f%% (FPR=%.1f%%, FP=%d/%d)%n%n",
                cleanOnly.total(), cleanOnly.specificity() * 100.0, cleanOnly.fpr() * 100.0,
                cleanOnly.fp, cleanOnly.negatives(),
                cleanSpamOnly.specificity() * 100.0, cleanSpamOnly.fpr() * 100.0,
                cleanSpamOnly.fp, cleanSpamOnly.negatives()));

        report.append(String.format(Locale.ROOT, "%-8s | %-20s | %-20s | %-20s | %-18s%n",
                "BPP", "Seq LSB (Rec / AUC)", "Rand LSB (Rec / AUC)", "Match +/-1 (Rec/AUC)", "SPAM+ML (Rec/AUC)"));
        report.append("-".repeat(108)).append("\n");

        List<String> bppLabels = new ArrayList<>();
        List<Double> seqRecs = new ArrayList<>();
        List<Double> randRecs = new ArrayList<>();
        List<Double> matchRecs = new ArrayList<>();
        List<Double> spamAucs = new ArrayList<>();

        for (double bpp : PAYLOAD_SWEEP_BPPS) {
            List<SamplePrediction> seqList = new ArrayList<>(cleanRulePreds);
            List<SamplePrediction> randList = new ArrayList<>(cleanRulePreds);
            List<SamplePrediction> matchList = new ArrayList<>();
            List<SamplePrediction> spamList = new ArrayList<>();

            for (int i = 0; i < testCovers.size(); i++) {
                spamList.add(new SamplePrediction(false, cleanSpamScores.get(i) >= 0.50, cleanSpamScores.get(i)));
                matchList.add(new SamplePrediction(false, cleanRulePreds.get(i).predictedStego || cleanSpamScores.get(i) >= 0.60,
                        Math.max(cleanRuleScores.get(i), cleanSpamScores.get(i))));
            }

            for (int i = 0; i < testCovers.size(); i++) {
                BufferedImage cover = testCovers.get(i);
                byte[] payload = randomPayloadForBpp(cover, bpp, (long) (bpp * 1_000_000) + i);

                // Sequential LSB
                BufferedImage seqImg = StegoEmbedder.embedSequential(cover, payload);
                ForensicFindings ffSeq = runSingleSpatial("seq_" + i, seqImg, ent, lsb, sfa, fg);
                seqList.add(new SamplePrediction(true, isSuspicious(ffSeq),
                        DatasetEvaluator.computeContinuousSpatialScore(ffSeq.getLsbResult(), ffSeq.getSpatialFeatureResult())));

                // Randomized LSB
                BufferedImage randImg = StegoEmbedder.embedRandomized(cover, payload, 1000L + i);
                ForensicFindings ffRand = runSingleSpatial("rand_" + i, randImg, ent, lsb, sfa, fg);
                double rScore = DatasetEvaluator.computeContinuousSpatialScore(ffRand.getLsbResult(), ffRand.getSpatialFeatureResult());
                double sProbRand = spamClassifier.predictProbability(
                        SpamClassifier.extractFeatureVector(ffRand.getLsbResult(), ffRand.getSpatialFeatureResult()));
                randList.add(new SamplePrediction(true, isSuspicious(ffRand), rScore));
                spamList.add(new SamplePrediction(true, sProbRand >= 0.50, sProbRand));

                // LSB Matching +/-1
                BufferedImage matchImg = StegoEmbedder.embedLsbMatching(cover, payload, 2000L + i);
                ForensicFindings ffMatch = runSingleSpatial("match_" + i, matchImg, ent, lsb, sfa, fg);
                double mRuleScore = DatasetEvaluator.computeContinuousSpatialScore(ffMatch.getLsbResult(), ffMatch.getSpatialFeatureResult());
                double mSpamProb = spamClassifier.predictProbability(
                        SpamClassifier.extractFeatureVector(ffMatch.getLsbResult(), ffMatch.getSpatialFeatureResult()));
                matchList.add(new SamplePrediction(true, isSuspicious(ffMatch) || mSpamProb >= 0.60,
                        Math.max(mRuleScore, mSpamProb)));
            }

            EvalMetrics mSeq = MetricsCalculator.compute(seqList);
            EvalMetrics mRand = MetricsCalculator.compute(randList);
            EvalMetrics mMatch = MetricsCalculator.compute(matchList);
            EvalMetrics mSpam = MetricsCalculator.compute(spamList);

            bppLabels.add(String.format(Locale.ROOT, "%.3f", bpp));
            seqRecs.add(mSeq.recall());
            randRecs.add(mRand.recall());
            matchRecs.add(mMatch.recall());
            spamAucs.add(mSpam.rocAuc);

            report.append(String.format(Locale.ROOT,
                    "%-8.3f | %5.1f%% / AUC=%.3f   | %5.1f%% / AUC=%.3f   | %5.1f%% / AUC=%.3f   | %5.1f%% / AUC=%.3f%n",
                    bpp,
                    mSeq.recall() * 100.0, mSeq.rocAuc,
                    mRand.recall() * 100.0, mRand.rocAuc,
                    mMatch.recall() * 100.0, mMatch.rocAuc,
                    mSpam.recall() * 100.0, mSpam.rocAuc));
        }

        // 3. Localized ROI & JPEG DCT Benchmark on testCovers
        report.append("\n--- Localized ROI & JPEG DCT-Domain Validation (Unseen Test Sources) ---\n");
        List<SamplePrediction> roiPreds = new ArrayList<>(cleanRulePreds);
        List<SamplePrediction> jpegCleanPreds = new ArrayList<>();
        List<SamplePrediction> jpegJstegPreds = new ArrayList<>();
        List<SamplePrediction> jpegF5Preds = new ArrayList<>();

        Path tmpJpg = Files.createTempDirectory("isfa_jpg_bench_");
        try {
            JpegStegAnalyzer jAnalyzer = new JpegStegAnalyzer();
            for (int i = 0; i < testCovers.size(); i++) {
                BufferedImage cover = testCovers.get(i);
                int rx = Math.max(0, cover.getWidth() / 2 - 48);
                int ry = Math.max(0, cover.getHeight() / 2 - 48);
                byte[] roiPayload = new byte[1200];
                new Random(333L + i).nextBytes(roiPayload);
                BufferedImage roiImg = StegoEmbedder.embedInRegion(cover, roiPayload, rx, ry, 96, 96);
                ForensicFindings ffRoi = runSingleSpatial("roi_" + i, roiImg, ent, lsb, sfa, fg);
                roiPreds.add(new SamplePrediction(true, isSuspicious(ffRoi),
                        DatasetEvaluator.computeContinuousSpatialScore(ffRoi.getLsbResult(), ffRoi.getSpatialFeatureResult())));

                // JPEG clean Q85
                Path jc = tmpJpg.resolve("c_" + i + ".jpg");
                JpegStegEmbedder.writeStegoJpeg(cover, jc, 0.85f, JpegStegEmbedder.Mode.CLEAN_SINGLE, 0, 1L);
                JpegResult jrC = jAnalyzer.analyze(jc);
                ForensicFindings ffJc = runSingleJpeg("jc_" + i, jc, jrC, ent, fg);
                SamplePrediction pJc = new SamplePrediction(false, isSuspicious(ffJc), DatasetEvaluator.computeContinuousJpegScore(jrC));
                jpegCleanPreds.add(pJc);
                jpegJstegPreds.add(pJc);
                jpegF5Preds.add(pJc);

                // JPEG JSteg 0.50 bpnac
                Path jj = tmpJpg.resolve("jsteg_" + i + ".jpg");
                JpegStegEmbedder.writeStegoJpeg(cover, jj, 0.85f, JpegStegEmbedder.Mode.JSTEG, 0.50, 400L + i);
                JpegResult jrJ = jAnalyzer.analyze(jj);
                ForensicFindings ffJj = runSingleJpeg("jj_" + i, jj, jrJ, ent, fg);
                jpegJstegPreds.add(new SamplePrediction(true, isSuspicious(ffJj), DatasetEvaluator.computeContinuousJpegScore(jrJ)));

                // JPEG F5-sim 0.40 bpnac
                Path jf = tmpJpg.resolve("f5_" + i + ".jpg");
                JpegStegEmbedder.writeStegoJpeg(cover, jf, 0.85f, JpegStegEmbedder.Mode.F5_SIM, 0.40, 500L + i);
                JpegResult jrF = jAnalyzer.analyze(jf);
                ForensicFindings ffJf = runSingleJpeg("jf_" + i, jf, jrF, ent, fg);
                jpegF5Preds.add(new SamplePrediction(true, isSuspicious(ffJf), DatasetEvaluator.computeContinuousJpegScore(jrF)));
            }
        } finally {
            deleteDirQuietly(tmpJpg);
        }

        EvalMetrics mRoi = MetricsCalculator.compute(roiPreds);
        EvalMetrics mJsteg = MetricsCalculator.compute(jpegJstegPreds);
        EvalMetrics mF5 = MetricsCalculator.compute(jpegF5Preds);
        report.append(String.format(Locale.ROOT, "Localized ROI (96x96 patch): Recall=%.1f%% Spec=%.1f%% ROC-AUC=%.3f%n",
                mRoi.recall() * 100.0, mRoi.specificity() * 100.0, mRoi.rocAuc));
        report.append(String.format(Locale.ROOT, "JPEG JSteg (0.50 bpnac):     Recall=%.1f%% Spec=%.1f%% ROC-AUC=%.3f%n",
                mJsteg.recall() * 100.0, mJsteg.specificity() * 100.0, mJsteg.rocAuc));
        report.append(String.format(Locale.ROOT, "JPEG F5-Sim (0.40 bpnac):    Recall=%.1f%% Spec=%.1f%% ROC-AUC=%.3f%n",
                mF5.recall() * 100.0, mF5.specificity() * 100.0, mF5.rocAuc));
        report.append("============================================================================================================\n");

        String outStr = report.toString();
        System.out.println();
        System.out.print(outStr);

        Files.writeString(outputDir.resolve("payload_sweep_report.txt"), outStr);
        Path chartPath = outputDir.resolve("payload_sweep_chart.png");
        ChartGenerator.generatePayloadSweepChart(bppLabels, seqRecs, randRecs, matchRecs, spamAucs, chartPath);
        System.out.println("[+] Payload sweep report & chart saved to: " + outputDir);
    }

    private static ForensicFindings runSingleSpatial(String name, BufferedImage img,
                                                   EntropyAnalyzer ent, LsbAnalyzer lsb,
                                                   SpatialFeatureAnalyzer sfa, FindingsGenerator fg) throws IOException {
        ForensicFindings ff = new ForensicFindings();
        ff.setImageInfo(new ImageInfo(name, name, "PNG", 0, img.getWidth(), img.getHeight()));
        ff.setEntropyResult(ent.analyze(img));
        ff.setLsbResult(lsb.analyze(img, null, false, false));
        ff.setSpatialFeatureResult(sfa.analyze(img, null, false));
        fg.generateFindings(ff);
        return ff;
    }

    private static ForensicFindings runSingleJpeg(String name, Path p, JpegResult jr,
                                                EntropyAnalyzer ent, FindingsGenerator fg) throws IOException {
        ForensicFindings ff = new ForensicFindings();
        BufferedImage dec = ImageIO.read(p.toFile());
        ff.setImageInfo(new ImageInfo(name, p.toString(), "JPEG", Files.size(p), jr.getWidth(), jr.getHeight()));
        if (dec != null) ff.setEntropyResult(ent.analyze(dec));
        ff.setJpegResult(jr);
        fg.generateFindings(ff);
        return ff;
    }

    private static boolean isSuspicious(ForensicFindings ff) {
        return ff.getOverallSuspicionLevel() == ForensicFindings.SuspicionLevel.HIGH_SUSPICION
                || ff.getOverallSuspicionLevel() == ForensicFindings.SuspicionLevel.MEDIUM_SUSPICION;
    }

    private static byte[] randomPayloadForBpp(BufferedImage cover, double bpp, long seed) {
        long totalBits = Math.max(48L, Math.round((double) cover.getWidth() * cover.getHeight() * bpp));
        int bytes = Math.max(4, (int) ((totalBits - 32) / 8));
        byte[] p = new byte[bytes];
        new Random(seed).nextBytes(p);
        return p;
    }

    private static List<Path> listPhotosInDir(Path dir) throws IOException {
        List<Path> list = new ArrayList<>();
        try (var s = Files.walk(dir, 2)) {
            s.filter(Files::isRegularFile)
                    .filter(p -> {
                        String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
                        return n.endsWith(".png") || n.endsWith(".bmp") || n.endsWith(".tif");
                    })
                    .sorted()
                    .forEach(list::add);
        }
        return list;
    }

    private static void deleteDirQuietly(Path dir) {
        try (var s = Files.walk(dir)) {
            s.sorted(Comparator.reverseOrder()).forEach(p -> {
                try { Files.deleteIfExists(p); } catch (IOException ignored) {}
            });
        } catch (IOException ignored) {}
    }
}
