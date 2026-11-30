package com.stegdetect.model;

import java.nio.file.Path;

/**
 * Holds advanced spatial-domain statistical steganalysis features:
 * - Weighted Stego (WS) payload estimates (Fridrich & Goljan / Ker & Boehme)
 * - Calibrated Histogram Characteristic Function Center of Mass (HCF-COM, Ker 2005)
 * - Subtractive Pixel Adjacency Matrix (SPAM, Pevny et al. 2010) 686-D Markov features & summaries
 * - High-pass residual statistics, LSB autocorrelation, and cross-channel residual correlation
 */
public class SpatialFeatureResult {

    private final double wsRed;
    private final double wsGreen;
    private final double wsBlue;
    private final double wsMax;
    private final double wsAvg;

    private final double hcfComFull;
    private final double hcfComDownsampled;
    private final double hcfComRatio; // downsampled / full (> 1.0 indicates high-freq histogram smoothing)

    private final double lsbAutocorrLag1;
    private final double lsbAutocorrLag2;
    private final double bitPlane0To1FlipRatio;
    private final double crossChannelResidualCorrRG;
    private final double crossChannelResidualCorrGB;

    private final double meanResidualEnergy;
    private final double smoothPixelFraction;
    private final double spamZeroPeak;
    private final double spamMarkovEntropy;
    private final double[] spamFeatures686;

    private Path residualMapPath;
    private Path anomalyHeatmapPath;

    public SpatialFeatureResult(double wsRed, double wsGreen, double wsBlue,
                                double hcfComFull, double hcfComDownsampled,
                                double lsbAutocorrLag1, double lsbAutocorrLag2,
                                double bitPlane0To1FlipRatio,
                                double crossChannelResidualCorrRG, double crossChannelResidualCorrGB,
                                double meanResidualEnergy, double smoothPixelFraction,
                                double spamZeroPeak, double spamMarkovEntropy,
                                double[] spamFeatures686) {
        this.wsRed = wsRed;
        this.wsGreen = wsGreen;
        this.wsBlue = wsBlue;
        this.wsMax = Math.max(wsRed, Math.max(wsGreen, wsBlue));
        this.wsAvg = (wsRed + wsGreen + wsBlue) / 3.0;
        this.hcfComFull = hcfComFull;
        this.hcfComDownsampled = hcfComDownsampled;
        this.hcfComRatio = (hcfComFull > 1e-9) ? (hcfComDownsampled / hcfComFull) : 1.0;
        this.lsbAutocorrLag1 = lsbAutocorrLag1;
        this.lsbAutocorrLag2 = lsbAutocorrLag2;
        this.bitPlane0To1FlipRatio = bitPlane0To1FlipRatio;
        this.crossChannelResidualCorrRG = crossChannelResidualCorrRG;
        this.crossChannelResidualCorrGB = crossChannelResidualCorrGB;
        this.meanResidualEnergy = meanResidualEnergy;
        this.smoothPixelFraction = smoothPixelFraction;
        this.spamZeroPeak = spamZeroPeak;
        this.spamMarkovEntropy = spamMarkovEntropy;
        this.spamFeatures686 = spamFeatures686;
    }

    public double getWsRed() { return wsRed; }
    public double getWsGreen() { return wsGreen; }
    public double getWsBlue() { return wsBlue; }
    public double getWsMax() { return wsMax; }
    public double getWsAvg() { return wsAvg; }
    public double getHcfComFull() { return hcfComFull; }
    public double getHcfComDownsampled() { return hcfComDownsampled; }
    public double getHcfComRatio() { return hcfComRatio; }
    public double getLsbAutocorrLag1() { return lsbAutocorrLag1; }
    public double getLsbAutocorrLag2() { return lsbAutocorrLag2; }
    public double getBitPlane0To1FlipRatio() { return bitPlane0To1FlipRatio; }
    public double getCrossChannelResidualCorrRG() { return crossChannelResidualCorrRG; }
    public double getCrossChannelResidualCorrGB() { return crossChannelResidualCorrGB; }
    public double getMeanResidualEnergy() { return meanResidualEnergy; }
    public double getSmoothPixelFraction() { return smoothPixelFraction; }
    public double getSpamZeroPeak() { return spamZeroPeak; }
    public double getSpamMarkovEntropy() { return spamMarkovEntropy; }
    public double[] getSpamFeatures686() { return spamFeatures686; }
    public Path getResidualMapPath() { return residualMapPath; }
    public void setResidualMapPath(Path residualMapPath) { this.residualMapPath = residualMapPath; }
    public Path getAnomalyHeatmapPath() { return anomalyHeatmapPath; }
    public void setAnomalyHeatmapPath(Path anomalyHeatmapPath) { this.anomalyHeatmapPath = anomalyHeatmapPath; }
}
