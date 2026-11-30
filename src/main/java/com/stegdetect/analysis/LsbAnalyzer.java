package com.stegdetect.analysis;

import com.stegdetect.model.LsbResult;
import com.stegdetect.model.LsbResult.ChannelStats;
import com.stegdetect.reporting.HistogramGenerator;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Path;

/**
 * Performs comprehensive spatial-domain Least Significant Bit (LSB) steganalysis.
 * Supports artifact-free in-memory evaluation (when outputDir is null) as well as
 * full case deliverable generation (lsb_plane.png, histogram.png).
 */
public class LsbAnalyzer {

    public LsbResult analyze(BufferedImage image, Path outputDir, boolean isJpeg) throws IOException {
        return analyze(image, outputDir, isJpeg, outputDir != null);
    }

    public LsbResult analyze(BufferedImage image, Path outputDir, boolean isJpeg, boolean generateVisuals) throws IOException {
        int width = image.getWidth();
        int height = image.getHeight();
        long totalPixels = (long) width * height;
        int totalIntPixels = width * height;

        int[][] redChannel = new int[height][width];
        int[][] greenChannel = new int[height][width];
        int[][] blueChannel = new int[height][width];

        int[] redRaster = new int[totalIntPixels];
        int[] greenRaster = new int[totalIntPixels];
        int[] blueRaster = new int[totalIntPixels];

        int[] redHist = new int[256];
        int[] greenHist = new int[256];
        int[] blueHist = new int[256];
        int[] grayHist = new int[256];

        long redZeros = 0, redOnes = 0;
        long greenZeros = 0, greenOnes = 0;
        long blueZeros = 0, blueOnes = 0;

        boolean allChannelsEqual = true;
        long sameLsbRG = 0;
        long sameLsbGB = 0;

        int idx = 0;
        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                int rgb = image.getRGB(x, y);

                int r = (rgb >> 16) & 0xFF;
                int g = (rgb >> 8) & 0xFF;
                int b = rgb & 0xFF;
                if (r != g || g != b) allChannelsEqual = false;

                int gray = (int) Math.min(255, Math.max(0, Math.round(0.299 * r + 0.587 * g + 0.114 * b)));

                redChannel[y][x] = r;
                greenChannel[y][x] = g;
                blueChannel[y][x] = b;

                redRaster[idx] = r;
                greenRaster[idx] = g;
                blueRaster[idx] = b;
                idx++;

                redHist[r]++;
                greenHist[g]++;
                blueHist[b]++;
                grayHist[gray]++;

                int rLsb = r & 1;
                int gLsb = g & 1;
                int bLsb = b & 1;

                if (rLsb == 0) redZeros++; else redOnes++;
                if (gLsb == 0) greenZeros++; else greenOnes++;
                if (bLsb == 0) blueZeros++; else blueOnes++;

                if (rLsb == gLsb) sameLsbRG++;
                if (gLsb == bLsb) sameLsbGB++;
            }
        }

        // Compute horizontal and vertical LSB bit-flip rates WITHOUT wrapping across row boundaries
        double[] rFlips = computeDirectionalFlipRates(redChannel, height, width);
        double[] gFlips = allChannelsEqual ? rFlips : computeDirectionalFlipRates(greenChannel, height, width);
        double[] bFlips = allChannelsEqual ? rFlips : computeDirectionalFlipRates(blueChannel, height, width);

        // 1. Pairs-of-Values Chi-Square Analysis (global + progressive prefix scan)
        PairsOfValuesAnalysis redPoV = new PairsOfValuesAnalysis(redHist);
        PairsOfValuesAnalysis.ProgressiveResult redProg = PairsOfValuesAnalysis.progressivePrefixScan(redRaster);

        PairsOfValuesAnalysis greenPoV = allChannelsEqual ? redPoV : new PairsOfValuesAnalysis(greenHist);
        PairsOfValuesAnalysis.ProgressiveResult greenProg = allChannelsEqual ? redProg : PairsOfValuesAnalysis.progressivePrefixScan(greenRaster);

        PairsOfValuesAnalysis bluePoV = allChannelsEqual ? redPoV : new PairsOfValuesAnalysis(blueHist);
        PairsOfValuesAnalysis.ProgressiveResult blueProg = allChannelsEqual ? redProg : PairsOfValuesAnalysis.progressivePrefixScan(blueRaster);

        // 2. RS Steganalysis (Fridrich et al., 2001)
        RsAnalysis redRs = new RsAnalysis(redChannel);
        RsAnalysis greenRs = allChannelsEqual ? redRs : new RsAnalysis(greenChannel);
        RsAnalysis blueRs = allChannelsEqual ? redRs : new RsAnalysis(blueChannel);

        // 3. Sample Pair Analysis (Dumitrescu et al., 2003)
        SamplePairAnalysis redSpa = new SamplePairAnalysis(redChannel);
        SamplePairAnalysis greenSpa = allChannelsEqual ? redSpa : new SamplePairAnalysis(greenChannel);
        SamplePairAnalysis blueSpa = allChannelsEqual ? redSpa : new SamplePairAnalysis(blueChannel);

        // 4. Windowed & 2D spatial block LSB analysis
        int windowSize = Math.max(256, Math.min(512, (int) (totalPixels / 32)));
        WindowedLsbAnalysis redWin = new WindowedLsbAnalysis(redChannel, windowSize);
        WindowedLsbAnalysis greenWin = allChannelsEqual ? redWin : new WindowedLsbAnalysis(greenChannel, windowSize);
        WindowedLsbAnalysis blueWin = allChannelsEqual ? redWin : new WindowedLsbAnalysis(blueChannel, windowSize);

        ChannelStats redStats = new ChannelStats("Red", totalPixels, redZeros, redOnes,
                rFlips[2], rFlips[0], rFlips[1], redPoV, redProg, redRs, redSpa, redWin);
        ChannelStats greenStats = new ChannelStats("Green", totalPixels, greenZeros, greenOnes,
                gFlips[2], gFlips[0], gFlips[1], greenPoV, greenProg, greenRs, greenSpa, greenWin);
        ChannelStats blueStats = new ChannelStats("Blue", totalPixels, blueZeros, blueOnes,
                bFlips[2], bFlips[0], bFlips[1], bluePoV, blueProg, blueRs, blueSpa, blueWin);

        double rgCorr = totalPixels > 0 ? (2.0 * sameLsbRG / totalPixels) - 1.0 : 0.0;
        double gbCorr = totalPixels > 0 ? (2.0 * sameLsbGB / totalPixels) - 1.0 : 0.0;

        LsbResult result = new LsbResult(redStats, greenStats, blueStats, allChannelsEqual, rgCorr, gbCorr);

        if (generateVisuals && outputDir != null) {
            Path lsbPlanePath = generateLsbPlane(image, outputDir);
            result.setLsbPlaneImagePath(lsbPlanePath);

            HistogramGenerator histGen = new HistogramGenerator();
            Path histPath = histGen.generateHistogramImage(redHist, greenHist, blueHist, grayHist, outputDir);
            result.setHistogramImagePath(histPath);
        }

        generateInterpretiveObservations(result, isJpeg);
        return result;
    }

    private static double[] computeDirectionalFlipRates(int[][] channel, int height, int width) {
        long hFlips = 0, hPairs = 0;
        long vFlips = 0, vPairs = 0;

        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width - 1; x++) {
                hPairs++;
                if ((channel[y][x] & 1) != (channel[y][x + 1] & 1)) hFlips++;
            }
        }
        for (int y = 0; y < height - 1; y++) {
            for (int x = 0; x < width; x++) {
                vPairs++;
                if ((channel[y][x] & 1) != (channel[y + 1][x] & 1)) vFlips++;
            }
        }

        double hRate = hPairs > 0 ? (double) hFlips / hPairs : 0.0;
        double vRate = vPairs > 0 ? (double) vFlips / vPairs : 0.0;
        long totalPairs = hPairs + vPairs;
        double combined = totalPairs > 0 ? (double) (hFlips + vFlips) / totalPairs : 0.0;
        return new double[]{hRate, vRate, combined};
    }

    private Path generateLsbPlane(BufferedImage image, Path outputDir) throws IOException {
        int width = image.getWidth();
        int height = image.getHeight();
        BufferedImage lsbPlane = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);

        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                int rgb = image.getRGB(x, y);
                int rLsb = ((rgb >> 16) & 1) * 255;
                int gLsb = ((rgb >> 8) & 1) * 255;
                int bLsb = (rgb & 1) * 255;
                lsbPlane.setRGB(x, y, (rLsb << 16) | (gLsb << 8) | bLsb);
            }
        }

        Path lsbPath = outputDir.resolve("lsb_plane.png");
        ImageIO.write(lsbPlane, "PNG", lsbPath.toFile());
        return lsbPath;
    }

    private void generateInterpretiveObservations(LsbResult result, boolean isJpeg) {
        if (isJpeg) {
            result.addObservation("JPEG format detected: Lossy DCT quantization disrupts spatial LSBs. "
                    + "Decoded spatial pixel statistics are informational only; see JPEG DCT-domain analysis for transform-domain results.");
            return;
        }

        ChannelStats r = result.getRedStats();
        ChannelStats g = result.getGreenStats();
        ChannelStats b = result.getBlueStats();

        if (r.getChiSquarePValue() >= 0.95 && r.getIncludedPairs() >= 10) {
            result.addObservation(String.format("Red channel PoV Chi-Square p-value = %.6f (chi2=%.2f, df=%d): "
                    + "Observed pair frequencies match the uniform distribution expected under LSB replacement.",
                    r.getChiSquarePValue(), r.getChiSquareStatistic(), r.getDegreesOfFreedom()));
        }
        if (!result.isGrayscale() && g.getChiSquarePValue() >= 0.95 && g.getIncludedPairs() >= 10) {
            result.addObservation(String.format("Green channel PoV Chi-Square p-value = %.6f (chi2=%.2f, df=%d): "
                    + "Observed pair frequencies match the uniform distribution expected under LSB replacement.",
                    g.getChiSquarePValue(), g.getChiSquareStatistic(), g.getDegreesOfFreedom()));
        }
        if (!result.isGrayscale() && b.getChiSquarePValue() >= 0.95 && b.getIncludedPairs() >= 10) {
            result.addObservation(String.format("Blue channel PoV Chi-Square p-value = %.6f (chi2=%.2f, df=%d): "
                    + "Observed pair frequencies match the uniform distribution expected under LSB replacement.",
                    b.getChiSquarePValue(), b.getChiSquareStatistic(), b.getDegreesOfFreedom()));
        }

        double maxRs = Math.max(r.getRsEstimatedPayloadRate(),
                Math.max(g.getRsEstimatedPayloadRate(), b.getRsEstimatedPayloadRate()));
        double maxSpa = Math.max(r.getSpaEstimatedPayloadRate(),
                Math.max(g.getSpaEstimatedPayloadRate(), b.getSpaEstimatedPayloadRate()));

        if (maxRs >= 0.05 || maxSpa >= 0.05) {
            result.addObservation(String.format(
                    "Structural LSB estimators: RS max=%.1f%% (R=%.1f%%, G=%.1f%%, B=%.1f%%) | "
                            + "SPA max=%.1f%% (R=%.1f%%, G=%.1f%%, B=%.1f%%).",
                    maxRs * 100.0, r.getRsEstimatedPayloadRate() * 100.0,
                    g.getRsEstimatedPayloadRate() * 100.0, b.getRsEstimatedPayloadRate() * 100.0,
                    maxSpa * 100.0, r.getSpaEstimatedPayloadRate() * 100.0,
                    g.getSpaEstimatedPayloadRate() * 100.0, b.getSpaEstimatedPayloadRate() * 100.0));
        }

        boolean progSeq = r.isProgressiveSequentialDetected()
                || (!result.isGrayscale() && (g.isProgressiveSequentialDetected() || b.isProgressiveSequentialDetected()));
        if (progSeq) {
            double maxFrac = Math.max(r.getProgressivePrefixFraction(),
                    Math.max(g.getProgressivePrefixFraction(), b.getProgressivePrefixFraction()));
            result.addObservation(String.format(
                    "Progressive PoV prefix scan detected sequential embedding signature up to ~%.0f%% of raster capacity.",
                    maxFrac * 100.0));
        }

        boolean localized = (r.getWindowedAnalysis() != null && r.getWindowedAnalysis().isLocalizedAnomalyDetected())
                || (!result.isGrayscale() && g.getWindowedAnalysis() != null && g.getWindowedAnalysis().isLocalizedAnomalyDetected())
                || (!result.isGrayscale() && b.getWindowedAnalysis() != null && b.getWindowedAnalysis().isLocalizedAnomalyDetected());

        if (localized) {
            int seqLen = 0;
            int blocks = 0;
            if (r.getWindowedAnalysis() != null) {
                seqLen = Math.max(seqLen, r.getWindowedAnalysis().getContiguousAnomalousFromStart());
                blocks = Math.max(blocks, r.getWindowedAnalysis().getAnomalousSpatialBlocks());
            }
            if (!result.isGrayscale() && g.getWindowedAnalysis() != null) {
                seqLen = Math.max(seqLen, g.getWindowedAnalysis().getContiguousAnomalousFromStart());
                blocks = Math.max(blocks, g.getWindowedAnalysis().getAnomalousSpatialBlocks());
            }
            if (!result.isGrayscale() && b.getWindowedAnalysis() != null) {
                seqLen = Math.max(seqLen, b.getWindowedAnalysis().getContiguousAnomalousFromStart());
                blocks = Math.max(blocks, b.getWindowedAnalysis().getAnomalousSpatialBlocks());
            }
            result.addObservation(String.format(
                    "Localized windowed/spatial block analysis detected anomaly (%d origin window(s), %d spatial block(s)).",
                    seqLen, blocks));
        }

        if (result.getObservations().isEmpty()) {
            result.addObservation("LSB statistical distributions and pixel correlations fall within expected natural ranges. "
                    + "No significant spatial-domain LSB anomaly detected.");
        }
    }
}
