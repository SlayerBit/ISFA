package com.stegdetect.analysis;

import com.stegdetect.util.MathUtil;

/**
 * Implements the Westfeld and Pfitzmann (1999) Pairs-of-Values (PoV) Chi-Square test,
 * including both full-image PoV and progressive prefix PoV scanning for sequential LSB embedding.
 *
 * Mathematical Foundation:
 * Value pairs are defined as P_i = {2i, 2i+1} for i in [0, 127].
 * Under uniform random LSB replacement, E(2i) = E(2i+1) = (h(2i) + h(2i+1)) / 2.
 *
 * Conditioned on the fixed pair totals n_i = h(2i) + h(2i+1), each included pair (n_i >= 5)
 * contributes 1 independent degree of freedom, so df = k (where k is the count of valid pairs).
 */
public class PairsOfValuesAnalysis {

    private final double chiSquare;
    private final int degreesOfFreedom;
    private final double pValue;
    private final int includedPairs;
    private final int totalPairs;

    public PairsOfValuesAnalysis(int[] histogram) {
        double sumChi = 0.0;
        int validPairs = 0;

        for (int i = 0; i < 256; i += 2) {
            int n = histogram[i] + histogram[i + 1];
            // Chi-Square regularity rule: pair total >= 5 (expected frequency >= 2.5 per cell, standard PoV cutoff)
            if (n >= 5) {
                double diff = histogram[i] - histogram[i + 1];
                sumChi += (diff * diff) / (double) n;
                validPairs++;
            }
        }

        this.chiSquare = sumChi;
        this.includedPairs = validPairs;
        this.totalPairs = 128;
        this.degreesOfFreedom = Math.max(1, validPairs);
        this.pValue = (validPairs >= 1)
                ? MathUtil.chiSquarePValue(this.chiSquare, this.degreesOfFreedom)
                : 0.0;
    }

    /**
     * Progressive prefix PoV scan (Westfeld & Pfitzmann, 1999) across a raster pixel stream.
     * Evaluates prefix fractions from small payloads (1%) up to 100% to detect sequential
     * LSB embedding that stops before the end of the image.
     *
     * @param rasterValues 1D raster stream of single-channel pixel intensities in [0, 255]
     * @return ProgressiveResult summarizing peak prefix p-value and estimated sequential span
     */
    public static ProgressiveResult progressivePrefixScan(int[] rasterValues) {
        if (rasterValues == null || rasterValues.length < 512) {
            return new ProgressiveResult(0.0, 0.0, 0, false);
        }

        double[] fractions = {
                0.008, 0.012, 0.017, 0.025,
                0.035, 0.05, 0.075, 0.10, 0.15, 0.25, 0.40, 0.60, 0.80, 1.00
        };
        int[] hist = new int[256];
        int currentIdx = 0;

        double maxPrefixP = 0.0;
        double peakFraction = 0.0;
        int peakPairs = 0;
        double lastHighFraction = 0.0;
        boolean dropObserved = false;

        for (double frac : fractions) {
            int targetEnd = Math.min(rasterValues.length, (int) Math.round(rasterValues.length * frac));
            while (currentIdx < targetEnd) {
                hist[rasterValues[currentIdx++]]++;
            }
            if (targetEnd < 1024) continue;

            PairsOfValuesAnalysis pov = new PairsOfValuesAnalysis(hist);
            if (pov.getIncludedPairs() >= 18) {
                double p = pov.getPValue();
                if (p > maxPrefixP) {
                    maxPrefixP = p;
                    peakFraction = frac;
                    peakPairs = pov.getIncludedPairs();
                }
                if (p >= 0.95) {
                    lastHighFraction = frac;
                } else if (lastHighFraction > 0.0 && p < 0.05) {
                    dropObserved = true;
                }
            }
        }

        boolean detected = (maxPrefixP >= 0.99 && peakPairs >= 20)
                || (maxPrefixP >= 0.97 && dropObserved && peakPairs >= 18);
        return new ProgressiveResult(maxPrefixP, lastHighFraction > 0 ? lastHighFraction : peakFraction,
                peakPairs, detected);
    }

    public static class ProgressiveResult {
        private final double maxPValue;
        private final double estimatedPrefixFraction;
        private final int evaluatedPairsAtPeak;
        private final boolean sequentialSignatureDetected;

        public ProgressiveResult(double maxPValue, double estimatedPrefixFraction,
                                 int evaluatedPairsAtPeak, boolean sequentialSignatureDetected) {
            this.maxPValue = maxPValue;
            this.estimatedPrefixFraction = estimatedPrefixFraction;
            this.evaluatedPairsAtPeak = evaluatedPairsAtPeak;
            this.sequentialSignatureDetected = sequentialSignatureDetected;
        }

        public double getMaxPValue() { return maxPValue; }
        public double getEstimatedPrefixFraction() { return estimatedPrefixFraction; }
        public int getEvaluatedPairsAtPeak() { return evaluatedPairsAtPeak; }
        public boolean isSequentialSignatureDetected() { return sequentialSignatureDetected; }
    }

    public double getChiSquare() {
        return chiSquare;
    }

    public int getDegreesOfFreedom() {
        return degreesOfFreedom;
    }

    public double getPValue() {
        return pValue;
    }

    public int getIncludedPairs() {
        return includedPairs;
    }

    public int getTotalPairs() {
        return totalPairs;
    }

    public boolean indicatesSteganography() {
        return includedPairs >= 10 && pValue >= 0.95;
    }

    @Override
    public String toString() {
        return String.format("Chi2: %.4f | df: %d | p-value: %.6f (pairs: %d/%d)",
                chiSquare, degreesOfFreedom, pValue, includedPairs, totalPairs);
    }
}
