package com.stegdetect.evaluation;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Computes rigorous binary classification metrics for steganalysis benchmarks:
 * TP, TN, FP, FN, Accuracy, Precision, Recall, Specificity, F1, FPR,
 * 95% Wilson score confidence intervals, ROC-AUC, and PR-AUC.
 */
public class MetricsCalculator {

    public static class SamplePrediction {
        public final boolean actualStego;
        public final boolean predictedStego;
        public final double score; // continuous suspicion score in [0, 1]

        public SamplePrediction(boolean actualStego, boolean predictedStego, double score) {
            this.actualStego = actualStego;
            this.predictedStego = predictedStego;
            this.score = score;
        }
    }

    public static class EvalMetrics {
        public int tp, tn, fp, fn;
        public double rocAuc;
        public double prAuc;

        public int total() { return tp + tn + fp + fn; }
        public int positives() { return tp + fn; }
        public int negatives() { return tn + fp; }

        public double accuracy() {
            int t = total();
            return t > 0 ? (double) (tp + tn) / t : 0.0;
        }

        public double precision() {
            int d = tp + fp;
            return d > 0 ? (double) tp / d : 0.0;
        }

        public double recall() {
            int d = tp + fn;
            return d > 0 ? (double) tp / d : 0.0;
        }

        public double specificity() {
            int d = tn + fp;
            return d > 0 ? (double) tn / d : 0.0;
        }

        public double fpr() {
            int d = tn + fp;
            return d > 0 ? (double) fp / d : 0.0;
        }

        public double f1() {
            double p = precision();
            double r = recall();
            return (p + r) > 0 ? (2.0 * p * r) / (p + r) : 0.0;
        }

        public double[] recallWilson95() {
            return wilsonInterval(tp, tp + fn);
        }

        public double[] specificityWilson95() {
            return wilsonInterval(tn, tn + fp);
        }

        public double[] accuracyWilson95() {
            return wilsonInterval(tp + tn, total());
        }
    }

    public static EvalMetrics compute(List<SamplePrediction> preds) {
        EvalMetrics m = new EvalMetrics();
        for (SamplePrediction p : preds) {
            if (p.actualStego && p.predictedStego) m.tp++;
            else if (!p.actualStego && !p.predictedStego) m.tn++;
            else if (!p.actualStego && p.predictedStego) m.fp++;
            else m.fn++;
        }
        if (m.positives() > 0 && m.negatives() > 0) {
            m.rocAuc = computeRocAuc(preds);
            m.prAuc = computePrAuc(preds);
        } else {
            m.rocAuc = Double.NaN;
            m.prAuc = Double.NaN;
        }
        return m;
    }

    /**
     * Exact Mann-Whitney / trapezoidal ROC-AUC handling tied scores.
     */
    public static double computeRocAuc(List<SamplePrediction> preds) {
        List<SamplePrediction> sorted = new ArrayList<>(preds);
        sorted.sort(Comparator.comparingDouble((SamplePrediction p) -> p.score).reversed());

        int totalPos = 0, totalNeg = 0;
        for (SamplePrediction p : sorted) {
            if (p.actualStego) totalPos++;
            else totalNeg++;
        }
        if (totalPos == 0 || totalNeg == 0) return Double.NaN;

        double auc = 0.0;
        double tp = 0.0, fp = 0.0;
        double prevTp = 0.0, prevFp = 0.0;

        int i = 0;
        while (i < sorted.size()) {
            double s = sorted.get(i).score;
            while (i < sorted.size() && Double.compare(sorted.get(i).score, s) == 0) {
                if (sorted.get(i).actualStego) tp += 1.0;
                else fp += 1.0;
                i++;
            }
            auc += 0.5 * (fp - prevFp) * (tp + prevTp);
            prevTp = tp;
            prevFp = fp;
        }
        return auc / ((double) totalPos * totalNeg);
    }

    /**
     * Trapezoidal Precision-Recall AUC (Average Precision).
     */
    public static double computePrAuc(List<SamplePrediction> preds) {
        List<SamplePrediction> sorted = new ArrayList<>(preds);
        sorted.sort(Comparator.comparingDouble((SamplePrediction p) -> p.score).reversed());

        int totalPos = 0;
        for (SamplePrediction p : sorted) if (p.actualStego) totalPos++;
        if (totalPos == 0) return Double.NaN;

        double prAuc = 0.0;
        int tp = 0, fp = 0;
        double prevRecall = 0.0;

        int i = 0;
        while (i < sorted.size()) {
            double s = sorted.get(i).score;
            while (i < sorted.size() && Double.compare(sorted.get(i).score, s) == 0) {
                if (sorted.get(i).actualStego) tp++;
                else fp++;
                i++;
            }
            double recall = (double) tp / totalPos;
            double precision = (double) tp / Math.max(1, tp + fp);
            prAuc += (recall - prevRecall) * precision;
            prevRecall = recall;
        }
        return prAuc;
    }

    /**
     * 95% Wilson score confidence interval (z = 1.96).
     */
    public static double[] wilsonInterval(int successes, int n) {
        if (n <= 0) return new double[]{0.0, 0.0};
        double z = 1.96;
        double z2 = z * z;
        double p = (double) successes / n;
        double denom = 1.0 + z2 / n;
        double center = (p + z2 / (2.0 * n)) / denom;
        double half = (z * Math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom;
        return new double[]{Math.max(0.0, center - half), Math.min(1.0, center + half)};
    }
}
