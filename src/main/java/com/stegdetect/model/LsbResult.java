package com.stegdetect.model;

import com.stegdetect.analysis.PairsOfValuesAnalysis;
import com.stegdetect.analysis.RsAnalysis;
import com.stegdetect.analysis.SamplePairAnalysis;
import com.stegdetect.analysis.WindowedLsbAnalysis;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Stores comprehensive results of spatial-domain LSB steganalysis.
 */
public class LsbResult {

    public static class ChannelStats {
        private final String channelName;
        private final long totalBits;
        private final long zeroBits;
        private final long oneBits;
        private final double zeroPercent;
        private final double onePercent;
        private final double bitZScore;
        private final double bitFlipRate;
        private final double horizontalBitFlipRate;
        private final double verticalBitFlipRate;

        // Westfeld & Pfitzmann Pairs of Values Chi-Square (global + progressive prefix)
        private final double chiSquareStatistic;
        private final int degreesOfFreedom;
        private final double chiSquarePValue;
        private final int includedPairs;
        private final double progressiveMaxPValue;
        private final double progressivePrefixFraction;
        private final boolean progressiveSequentialDetected;

        // RS Steganalysis (Fridrich et al.)
        private final double rsEstimatedPayloadRate;
        private final double rsDiffR;
        private final double rsDiffS;

        // Sample Pair Analysis (Dumitrescu et al.)
        private final double spaEstimatedPayloadRate;

        // Windowed & 2D spatial block analysis
        private final WindowedLsbAnalysis windowedAnalysis;

        public ChannelStats(String channelName, long totalBits, long zeroBits, long oneBits,
                            double bitFlipRate,
                            PairsOfValuesAnalysis pov,
                            RsAnalysis rs,
                            SamplePairAnalysis spa,
                            WindowedLsbAnalysis windowedAnalysis) {
            this(channelName, totalBits, zeroBits, oneBits, bitFlipRate, bitFlipRate, bitFlipRate,
                    pov, null, rs, spa, windowedAnalysis);
        }

        public ChannelStats(String channelName, long totalBits, long zeroBits, long oneBits,
                            double bitFlipRate, double horizontalBitFlipRate, double verticalBitFlipRate,
                            PairsOfValuesAnalysis pov,
                            PairsOfValuesAnalysis.ProgressiveResult progressivePov,
                            RsAnalysis rs,
                            SamplePairAnalysis spa,
                            WindowedLsbAnalysis windowedAnalysis) {
            this.channelName = channelName;
            this.totalBits = totalBits;
            this.zeroBits = zeroBits;
            this.oneBits = oneBits;
            this.zeroPercent = (totalBits > 0) ? (zeroBits * 100.0 / totalBits) : 0;
            this.onePercent = (totalBits > 0) ? (oneBits * 100.0 / totalBits) : 0;

            double expected = totalBits * 0.5;
            double stdDev = 0.5 * Math.sqrt(Math.max(1, totalBits));
            this.bitZScore = (oneBits - expected) / stdDev;
            this.bitFlipRate = bitFlipRate;
            this.horizontalBitFlipRate = horizontalBitFlipRate;
            this.verticalBitFlipRate = verticalBitFlipRate;

            if (pov != null) {
                this.chiSquareStatistic = pov.getChiSquare();
                this.degreesOfFreedom = pov.getDegreesOfFreedom();
                this.chiSquarePValue = pov.getPValue();
                this.includedPairs = pov.getIncludedPairs();
            } else {
                this.chiSquareStatistic = 0.0;
                this.degreesOfFreedom = 0;
                this.chiSquarePValue = 0.0;
                this.includedPairs = 0;
            }

            if (progressivePov != null) {
                this.progressiveMaxPValue = progressivePov.getMaxPValue();
                this.progressivePrefixFraction = progressivePov.getEstimatedPrefixFraction();
                this.progressiveSequentialDetected = progressivePov.isSequentialSignatureDetected();
            } else {
                this.progressiveMaxPValue = 0.0;
                this.progressivePrefixFraction = 0.0;
                this.progressiveSequentialDetected = false;
            }

            if (rs != null) {
                this.rsEstimatedPayloadRate = rs.getEstimatedPayloadRate();
                this.rsDiffR = rs.getDiffR();
                this.rsDiffS = rs.getDiffS();
            } else {
                this.rsEstimatedPayloadRate = 0.0;
                this.rsDiffR = 0.0;
                this.rsDiffS = 0.0;
            }

            this.spaEstimatedPayloadRate = (spa != null) ? spa.getEstimatedPayloadRate() : 0.0;
            this.windowedAnalysis = windowedAnalysis;
        }

        public String getChannelName() { return channelName; }
        public long getTotalBits() { return totalBits; }
        public long getZeroBits() { return zeroBits; }
        public long getOneBits() { return oneBits; }
        public double getZeroPercent() { return zeroPercent; }
        public double getOnePercent() { return onePercent; }
        public double getBitZScore() { return bitZScore; }
        public double getBitFlipRate() { return bitFlipRate; }
        public double getHorizontalBitFlipRate() { return horizontalBitFlipRate; }
        public double getVerticalBitFlipRate() { return verticalBitFlipRate; }
        public double getChiSquareStatistic() { return chiSquareStatistic; }
        public int getDegreesOfFreedom() { return degreesOfFreedom; }
        public double getChiSquarePValue() { return chiSquarePValue; }
        public int getIncludedPairs() { return includedPairs; }
        public double getProgressiveMaxPValue() { return progressiveMaxPValue; }
        public double getProgressivePrefixFraction() { return progressivePrefixFraction; }
        public boolean isProgressiveSequentialDetected() { return progressiveSequentialDetected; }
        public double getRsEstimatedPayloadRate() { return rsEstimatedPayloadRate; }
        public double getRsDiffR() { return rsDiffR; }
        public double getRsDiffS() { return rsDiffS; }
        public double getSpaEstimatedPayloadRate() { return spaEstimatedPayloadRate; }
        public WindowedLsbAnalysis getWindowedAnalysis() { return windowedAnalysis; }

        @Override
        public String toString() {
            return String.format(
                    "  %s Channel:\n"
                            + "    0-bits: %,d (%.2f%%) | 1-bits: %,d (%.2f%%) | Z-score: %.2f\n"
                            + "    Bit-Flip Rate: %.4f (H=%.4f, V=%.4f)\n"
                            + "    PoV Chi-Square: %.2f (df=%d, p-value=%.6f, pairs=%d)\n"
                            + "    RS Estimated Payload: %.2f%% (|R_M - R_-M| = %.4f)\n"
                            + "    SPA Estimated Payload: %.2f%%%s",
                    channelName, zeroBits, zeroPercent, oneBits, onePercent, bitZScore,
                    bitFlipRate, horizontalBitFlipRate, verticalBitFlipRate,
                    chiSquareStatistic, degreesOfFreedom, chiSquarePValue, includedPairs,
                    rsEstimatedPayloadRate * 100.0, rsDiffR,
                    spaEstimatedPayloadRate * 100.0,
                    (windowedAnalysis != null && windowedAnalysis.isLocalizedAnomalyDetected())
                            ? String.format("\n    Localized Anomaly: %d origin window(s), %d spatial block(s)",
                            windowedAnalysis.getContiguousAnomalousFromStart(),
                            windowedAnalysis.getAnomalousSpatialBlocks())
                            : ""
            );
        }
    }

    private final ChannelStats redStats;
    private final ChannelStats greenStats;
    private final ChannelStats blueStats;
    private final boolean grayscale;
    private final double crossChannelRgCorr;
    private final double crossChannelGbCorr;
    private final List<String> observations;
    private Path lsbPlaneImagePath;
    private Path histogramImagePath;
    private Path heatmapImagePath;
    private Path residualMapImagePath;

    public LsbResult(ChannelStats redStats, ChannelStats greenStats, ChannelStats blueStats) {
        this(redStats, greenStats, blueStats, false, 0.0, 0.0);
    }

    public LsbResult(ChannelStats redStats, ChannelStats greenStats, ChannelStats blueStats,
                     boolean grayscale, double crossChannelRgCorr, double crossChannelGbCorr) {
        this.redStats = redStats;
        this.greenStats = greenStats;
        this.blueStats = blueStats;
        this.grayscale = grayscale;
        this.crossChannelRgCorr = crossChannelRgCorr;
        this.crossChannelGbCorr = crossChannelGbCorr;
        this.observations = new ArrayList<>();
    }

    public ChannelStats getRedStats() { return redStats; }
    public ChannelStats getGreenStats() { return greenStats; }
    public ChannelStats getBlueStats() { return blueStats; }
    public boolean isGrayscale() { return grayscale; }
    public double getCrossChannelRgCorr() { return crossChannelRgCorr; }
    public double getCrossChannelGbCorr() { return crossChannelGbCorr; }
    public List<String> getObservations() { return observations; }

    public void addObservation(String observation) { observations.add(observation); }

    public Path getLsbPlaneImagePath() { return lsbPlaneImagePath; }
    public void setLsbPlaneImagePath(Path path) { this.lsbPlaneImagePath = path; }

    public Path getHistogramImagePath() { return histogramImagePath; }
    public void setHistogramImagePath(Path path) { this.histogramImagePath = path; }

    public Path getHeatmapImagePath() { return heatmapImagePath; }
    public void setHeatmapImagePath(Path path) { this.heatmapImagePath = path; }

    public Path getResidualMapImagePath() { return residualMapImagePath; }
    public void setResidualMapImagePath(Path path) { this.residualMapImagePath = path; }

    public boolean hasStatisticalAnomaly() {
        boolean povAnomaly = (redStats.getChiSquarePValue() >= 0.95 && redStats.getIncludedPairs() >= 10)
                || (greenStats.getChiSquarePValue() >= 0.95 && greenStats.getIncludedPairs() >= 10)
                || (blueStats.getChiSquarePValue() >= 0.95 && blueStats.getIncludedPairs() >= 10);

        boolean rsAnomaly = redStats.getRsEstimatedPayloadRate() >= 0.05
                || greenStats.getRsEstimatedPayloadRate() >= 0.05
                || blueStats.getRsEstimatedPayloadRate() >= 0.05;

        boolean spaAnomaly = redStats.getSpaEstimatedPayloadRate() >= 0.05
                || greenStats.getSpaEstimatedPayloadRate() >= 0.05
                || blueStats.getSpaEstimatedPayloadRate() >= 0.05;

        boolean windowAnomaly = (redStats.getWindowedAnalysis() != null && redStats.getWindowedAnalysis().isLocalizedAnomalyDetected())
                || (greenStats.getWindowedAnalysis() != null && greenStats.getWindowedAnalysis().isLocalizedAnomalyDetected())
                || (blueStats.getWindowedAnalysis() != null && blueStats.getWindowedAnalysis().isLocalizedAnomalyDetected());

        return povAnomaly || rsAnomaly || spaAnomaly || windowAnomaly;
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        sb.append("LSB Analysis Results").append(grayscale ? " (Grayscale)" : " (RGB)").append(":\n");
        sb.append(redStats).append("\n");
        if (!grayscale) {
            sb.append(greenStats).append("\n");
            sb.append(blueStats).append("\n");
        }
        if (lsbPlaneImagePath != null) sb.append("  LSB Plane Image: ").append(lsbPlaneImagePath).append("\n");
        if (histogramImagePath != null) sb.append("  Histogram Image: ").append(histogramImagePath).append("\n");
        if (!observations.isEmpty()) {
            sb.append("  Observations:\n");
            for (String obs : observations) sb.append("    - ").append(obs).append("\n");
        }
        return sb.toString();
    }
}
