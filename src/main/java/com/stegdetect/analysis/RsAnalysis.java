package com.stegdetect.analysis;

/**
 * Implements Regular-Singular (RS) Steganalysis for spatial-domain LSB detection.
 *
 * Reference:
 * J. Fridrich, M. Goljan, and R. Du,
 * "Detecting LSB steganography in color and gray-scale images,"
 * IEEE Multimedia, vol. 8, no. 4, pp. 22-28, 2001.
 *
 * Evaluates both horizontal (1x4) and vertical (4x1) non-overlapping pixel groups
 * using mask M = [0, 1, 1, 0] and dual mask -M, plus full-LSB-inverted groups G'.
 */
public class RsAnalysis {

    private final double estimatedPayloadRate; // in [0.0, 1.0]
    private final double rM;
    private final double rNegM;
    private final double sM;
    private final double sNegM;
    private final double diffR;
    private final double diffS;
    private final int totalGroups;

    public RsAnalysis(int[][] channel) {
        if (channel == null || channel.length == 0 || channel[0].length == 0) {
            this.rM = 0; this.rNegM = 0; this.sM = 0; this.sNegM = 0;
            this.diffR = 0; this.diffS = 0;
            this.totalGroups = 0;
            this.estimatedPayloadRate = 0;
            return;
        }

        int height = channel.length;
        int width = channel[0].length;
        int[] M = {0, 1, 1, 0};

        long[] counts = new long[9]; // rm, sm, r_m, s_m, rm1, sm1, r_m1, s_m1, groups

        // Horizontal 1x4 groups
        for (int y = 0; y < height; y++) {
            for (int x = 0; x <= width - 4; x += 4) {
                evaluateGroup(channel[y][x], channel[y][x + 1], channel[y][x + 2], channel[y][x + 3], M, counts);
            }
        }

        // Vertical 4x1 groups
        for (int y = 0; y <= height - 4; y += 4) {
            for (int x = 0; x < width; x++) {
                evaluateGroup(channel[y][x], channel[y + 1][x], channel[y + 2][x], channel[y + 3][x], M, counts);
            }
        }

        long rm = counts[0], sm = counts[1], r_m = counts[2], s_m = counts[3];
        long rm1 = counts[4], sm1 = counts[5], r_m1 = counts[6], s_m1 = counts[7];
        long groups = counts[8];

        this.totalGroups = (int) Math.min(Integer.MAX_VALUE, groups);
        if (groups == 0) {
            this.rM = 0; this.rNegM = 0; this.sM = 0; this.sNegM = 0;
            this.diffR = 0; this.diffS = 0;
            this.estimatedPayloadRate = 0;
            return;
        }

        this.rM = (double) rm / groups;
        this.sM = (double) sm / groups;
        this.rNegM = (double) r_m / groups;
        this.sNegM = (double) s_m / groups;

        this.diffR = Math.abs(this.rM - this.rNegM);
        this.diffS = Math.abs(this.sM - this.sNegM);

        double d0 = this.rM - this.sM;
        double d_0 = this.rNegM - this.sNegM;
        double d1 = (double) (rm1 - sm1) / groups;
        double d_1 = (double) (r_m1 - s_m1) / groups;

        this.estimatedPayloadRate = solveFridrichQuadratic(d0, d_0, d1, d_1);
    }

    private void evaluateGroup(int p0, int p1, int p2, int p3, int[] M, long[] counts) {
        counts[8]++;
        double f0 = f(p0, p1, p2, p3);

        double fM = f(flip(p0, M[0]), flip(p1, M[1]), flip(p2, M[2]), flip(p3, M[3]));
        double fNegM = f(flipNeg(p0, M[0]), flipNeg(p1, M[1]), flipNeg(p2, M[2]), flipNeg(p3, M[3]));
        if (fM > f0) counts[0]++;
        else if (fM < f0) counts[1]++;
        if (fNegM > f0) counts[2]++;
        else if (fNegM < f0) counts[3]++;

        // Inverted group G' (all LSBs flipped)
        int i0 = p0 ^ 1, i1 = p1 ^ 1, i2 = p2 ^ 1, i3 = p3 ^ 1;
        double fInv0 = f(i0, i1, i2, i3);
        double fInvM = f(flip(i0, M[0]), flip(i1, M[1]), flip(i2, M[2]), flip(i3, M[3]));
        double fInvNegM = f(flipNeg(i0, M[0]), flipNeg(i1, M[1]), flipNeg(i2, M[2]), flipNeg(i3, M[3]));
        if (fInvM > fInv0) counts[4]++;
        else if (fInvM < fInv0) counts[5]++;
        if (fInvNegM > fInv0) counts[6]++;
        else if (fInvNegM < fInv0) counts[7]++;
    }

    private double solveFridrichQuadratic(double d0, double d_0, double d1, double d_1) {
        double a = 2.0 * (d1 + d0);
        double b = d_0 - d_1 - d1 - 3.0 * d0;
        double c = d0 - d_0;

        if (Math.abs(a) < 1e-7) {
            if (Math.abs(b) < 1e-7) {
                // At p ~ 1.0, d0 ~ 0, d1 ~ 0, d_0 ~ d_1 -> R_M ~ S_M while R_-M != S_-M
                if (Math.abs(d0) < 0.02 && Math.abs(d1) < 0.02 && Math.abs(d_0) > 0.03) {
                    return 1.0;
                }
                return 0.0;
            }
            return normalizeRoot(-c / b);
        }

        double disc = b * b - 4.0 * a * c;
        if (disc < 0) {
            // Near 100% embedding, sampling noise can push discriminant slightly negative
            if (Math.abs(d0) < 0.02 && Math.abs(d1) < 0.02 && Math.abs(d_0) > 0.03) {
                return 1.0;
            }
            return 0.0;
        }

        double sqrtD = Math.sqrt(disc);
        double r1 = (-b + sqrtD) / (2.0 * a);
        double r2 = (-b - sqrtD) / (2.0 * a);

        // For physical embedding rate alpha in [0, 1), the root x = alpha / (2*(alpha - 1)) is <= 0.
        // Only roots <= 0 map to [0, 1) via x / (x - 0.5).
        boolean r1NonPos = r1 <= 1e-6;
        boolean r2NonPos = r2 <= 1e-6;

        double chosen;
        if (r1NonPos && r2NonPos) {
            chosen = (Math.abs(r1) < Math.abs(r2)) ? r1 : r2;
        } else if (r1NonPos) {
            chosen = r1;
        } else if (r2NonPos) {
            chosen = r2;
        } else {
            chosen = (Math.abs(r1) < Math.abs(r2)) ? r1 : r2;
        }
        return normalizeRoot(chosen);
    }

    private double normalizeRoot(double root) {
        double denom = root - 0.5;
        if (Math.abs(denom) < 1e-7) return 1.0;
        double alpha = root / denom;
        if (Double.isNaN(alpha) || alpha < 0.0) return 0.0;
        if (alpha > 1.0) return 1.0;
        return alpha;
    }

    private static double f(int x0, int x1, int x2, int x3) {
        return Math.abs(x0 - x1) + Math.abs(x1 - x2) + Math.abs(x2 - x3);
    }

    private static int flip(int val, int m) {
        return m == 0 ? val : (val ^ 1);
    }

    private static int flipNeg(int val, int m) {
        if (m == 0) return val;
        return ((val & 1) == 0) ? val - 1 : val + 1;
    }

    public double getEstimatedPayloadRate() {
        return estimatedPayloadRate;
    }

    public double getRM() { return rM; }
    public double getRNegM() { return rNegM; }
    public double getSM() { return sM; }
    public double getSNegM() { return sNegM; }
    public double getDiffR() { return diffR; }
    public double getDiffS() { return diffS; }
    public int getTotalGroups() { return totalGroups; }

    @Override
    public String toString() {
        return String.format("RS Analysis: Estimated Payload = %.2f%% | |R_M - R_-M| = %.4f, |S_M - S_-M| = %.4f",
                estimatedPayloadRate * 100.0, diffR, diffS);
    }
}
