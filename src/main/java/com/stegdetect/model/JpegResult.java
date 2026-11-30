package com.stegdetect.model;

/**
 * Stores JPEG transform-domain (DCT) steganalysis metrics extracted directly from
 * quantized 8x8 DCT coefficients and quantization tables.
 */
public class JpegResult {

    private final boolean supportedBaseline;
    private final String sofType;
    private final int width;
    private final int height;
    private final int numComponents;
    private final int totalYBlocks;
    private final long nonZeroAcCount;
    private final int estimatedQuality;
    private final int[][] luminanceQuantTable;

    // JSteg / DCT PoV Chi-Square
    private final double jstegChiSquare;
    private final int jstegDf;
    private final double jstegPValue;
    private final int jstegPairsEvaluated;
    private final double jstegProgressiveMaxPValue;

    // Calibration / F5 / UERD divergence metrics
    private final double calibrationAcL1Divergence;
    private final double f5ZeroToOneRatioObserved;
    private final double f5ZeroToOneRatioCalibrated;
    private final double f5BetaEstimate;
    private final double blockinessRatio;

    // Double-JPEG compression indicator
    private final double doubleJpegPeriodicityScore;
    private final boolean doubleCompressionSuspected;

    public JpegResult(boolean supportedBaseline, String sofType, int width, int height,
                      int numComponents, int totalYBlocks, long nonZeroAcCount,
                      int estimatedQuality, int[][] luminanceQuantTable,
                      double jstegChiSquare, int jstegDf, double jstegPValue,
                      int jstegPairsEvaluated, double jstegProgressiveMaxPValue,
                      double calibrationAcL1Divergence, double f5ZeroToOneRatioObserved,
                      double f5ZeroToOneRatioCalibrated, double f5BetaEstimate,
                      double blockinessRatio, double doubleJpegPeriodicityScore,
                      boolean doubleCompressionSuspected) {
        this.supportedBaseline = supportedBaseline;
        this.sofType = sofType;
        this.width = width;
        this.height = height;
        this.numComponents = numComponents;
        this.totalYBlocks = totalYBlocks;
        this.nonZeroAcCount = nonZeroAcCount;
        this.estimatedQuality = estimatedQuality;
        this.luminanceQuantTable = luminanceQuantTable;
        this.jstegChiSquare = jstegChiSquare;
        this.jstegDf = jstegDf;
        this.jstegPValue = jstegPValue;
        this.jstegPairsEvaluated = jstegPairsEvaluated;
        this.jstegProgressiveMaxPValue = jstegProgressiveMaxPValue;
        this.calibrationAcL1Divergence = calibrationAcL1Divergence;
        this.f5ZeroToOneRatioObserved = f5ZeroToOneRatioObserved;
        this.f5ZeroToOneRatioCalibrated = f5ZeroToOneRatioCalibrated;
        this.f5BetaEstimate = f5BetaEstimate;
        this.blockinessRatio = blockinessRatio;
        this.doubleJpegPeriodicityScore = doubleJpegPeriodicityScore;
        this.doubleCompressionSuspected = doubleCompressionSuspected;
    }

    public boolean isSupportedBaseline() { return supportedBaseline; }
    public String getSofType() { return sofType; }
    public int getWidth() { return width; }
    public int getHeight() { return height; }
    public int getNumComponents() { return numComponents; }
    public int getTotalYBlocks() { return totalYBlocks; }
    public long getNonZeroAcCount() { return nonZeroAcCount; }
    public int getEstimatedQuality() { return estimatedQuality; }
    public int[][] getLuminanceQuantTable() { return luminanceQuantTable; }
    public double getJstegChiSquare() { return jstegChiSquare; }
    public int getJstegDf() { return jstegDf; }
    public double getJstegPValue() { return jstegPValue; }
    public int getJstegPairsEvaluated() { return jstegPairsEvaluated; }
    public double getJstegProgressiveMaxPValue() { return jstegProgressiveMaxPValue; }
    public double getCalibrationAcL1Divergence() { return calibrationAcL1Divergence; }
    public double getF5ZeroToOneRatioObserved() { return f5ZeroToOneRatioObserved; }
    public double getF5ZeroToOneRatioCalibrated() { return f5ZeroToOneRatioCalibrated; }
    public double getF5BetaEstimate() { return f5BetaEstimate; }
    public double getBlockinessRatio() { return blockinessRatio; }
    public double getDoubleJpegPeriodicityScore() { return doubleJpegPeriodicityScore; }
    public boolean isDoubleCompressionSuspected() { return doubleCompressionSuspected; }
}
