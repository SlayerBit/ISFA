package com.stegdetect.analysis;

import com.stegdetect.model.LsbResult;
import com.stegdetect.model.SpatialFeatureResult;

import java.util.List;

/**
 * Compact, leak-free L2-regularized Logistic Regression classifier over pooled
 * SPAM Markov transitions, Weighted Stego (WS), RS, SPA, HCF-COM, and cover-texture features.
 *
 * Designed to avoid high-dimensional overfitting on small/medium photographic corpora
 * while providing a calibrated probabilistic score P(stego | features) in [0, 1].
 */
public class SpamClassifier {

    public static final int FEATURE_DIM = 14;

    private final double[] weights = new double[FEATURE_DIM];
    private final double[] mean = new double[FEATURE_DIM];
    private final double[] std = new double[FEATURE_DIM];
    private double bias = 0.0;
    private boolean trained = false;

    public static double[] extractFeatureVector(LsbResult lsb, SpatialFeatureResult sf) {
        double[] v = new double[FEATURE_DIM];
        if (lsb == null || sf == null) return v;

        double rsAvg = (lsb.getRedStats().getRsEstimatedPayloadRate()
                + lsb.getGreenStats().getRsEstimatedPayloadRate()
                + lsb.getBlueStats().getRsEstimatedPayloadRate()) / 3.0;
        double spaAvg = (lsb.getRedStats().getSpaEstimatedPayloadRate()
                + lsb.getGreenStats().getSpaEstimatedPayloadRate()
                + lsb.getBlueStats().getSpaEstimatedPayloadRate()) / 3.0;
        double flipAvg = (lsb.getRedStats().getBitFlipRate()
                + lsb.getGreenStats().getBitFlipRate()
                + lsb.getBlueStats().getBitFlipRate()) / 3.0;

        double[] spam = sf.getSpamFeatures686();
        // Pooled SPAM summary statistics (cardinal & diagonal center mass, parity transition asymmetry)
        double cardCenter = 0.0, diagCenter = 0.0, cardEdge = 0.0, parityAsym = 0.0;
        if (spam != null && spam.length == 686) {
            for (int d1 = -1; d1 <= 1; d1++) {
                for (int d2 = -1; d2 <= 1; d2++) {
                    for (int d3 = -1; d3 <= 1; d3++) {
                        int idx = ((d1 + 3) * 7 + (d2 + 3)) * 7 + (d3 + 3);
                        cardCenter += spam[idx];
                        diagCenter += spam[343 + idx];
                    }
                }
            }
            for (int i = 0; i < 343; i++) {
                int j = 342 - i;
                parityAsym += Math.abs(spam[i] - spam[j]);
                if (i < 49 || i >= 294) cardEdge += spam[i];
            }
        }

        v[0] = sf.getWsAvg();
        v[1] = sf.getWsMax();
        v[2] = rsAvg;
        v[3] = spaAvg;
        v[4] = flipAvg;
        v[5] = sf.getLsbAutocorrLag1();
        v[6] = sf.getBitPlane0To1FlipRatio();
        v[7] = sf.getHcfComRatio();
        v[8] = sf.getSpamZeroPeak();
        v[9] = cardCenter;
        v[10] = diagCenter;
        v[11] = parityAsym;
        v[12] = sf.getSmoothPixelFraction();
        v[13] = sf.getMeanResidualEnergy();
        return v;
    }

    /**
     * Trains L2-regularized logistic regression on a training split ONLY.
     */
    public void fit(List<double[]> trainFeatures, List<Integer> trainLabels, double l2Lambda, int epochs) {
        if (trainFeatures.isEmpty() || trainFeatures.size() != trainLabels.size()) return;
        int n = trainFeatures.size();

        for (int j = 0; j < FEATURE_DIM; j++) {
            double s = 0;
            for (double[] x : trainFeatures) s += x[j];
            mean[j] = s / n;
        }
        for (int j = 0; j < FEATURE_DIM; j++) {
            double s2 = 0;
            for (double[] x : trainFeatures) {
                double d = x[j] - mean[j];
                s2 += d * d;
            }
            std[j] = Math.max(1e-6, Math.sqrt(s2 / n));
        }

        java.util.Arrays.fill(weights, 0.0);
        bias = 0.0;

        int posCount = 0, negCount = 0;
        for (int y : trainLabels) {
            if (y == 1) posCount++;
            else negCount++;
        }
        double posW = (posCount > 0) ? (double) n / (2.0 * posCount) : 1.0;
        double negW = (negCount > 0) ? (double) n / (2.0 * negCount) : 1.0;

        double lr = 0.08;
        for (int ep = 0; ep < epochs; ep++) {
            double[] gradW = new double[FEATURE_DIM];
            double gradB = 0.0;
            for (int i = 0; i < n; i++) {
                double[] x = trainFeatures.get(i);
                int y = trainLabels.get(i);
                double wSample = (y == 1) ? posW : negW;
                double z = bias;
                for (int j = 0; j < FEATURE_DIM; j++) {
                    z += weights[j] * ((x[j] - mean[j]) / std[j]);
                }
                double pred = sigmoid(z);
                double err = (pred - y) * wSample;
                gradB += err;
                for (int j = 0; j < FEATURE_DIM; j++) {
                    gradW[j] += err * ((x[j] - mean[j]) / std[j]);
                }
            }
            bias -= lr * (gradB / n);
            for (int j = 0; j < FEATURE_DIM; j++) {
                weights[j] -= lr * ((gradW[j] / n) + l2Lambda * weights[j]);
            }
        }
        this.trained = true;
    }

    public double predictProbability(double[] features) {
        if (!trained) return 0.5;
        double z = bias;
        for (int j = 0; j < FEATURE_DIM; j++) {
            z += weights[j] * ((features[j] - mean[j]) / std[j]);
        }
        return sigmoid(z);
    }

    public boolean isTrained() { return trained; }

    private static double sigmoid(double z) {
        if (z > 30.0) return 1.0;
        if (z < -30.0) return 0.0;
        return 1.0 / (1.0 + Math.exp(-z));
    }
}
