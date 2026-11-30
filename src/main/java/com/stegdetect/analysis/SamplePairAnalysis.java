package com.stegdetect.analysis;

/**
 * Implements Sample Pair Analysis (SPA) for spatial-domain LSB replacement steganalysis.
 *
 * Reference:
 * S. Dumitrescu, X. Wu, and Z. Wang,
 * "Detection of LSB steganography via sample pair analysis,"
 * IEEE Transactions on Signal Processing, vol. 51, no. 7, pp. 1995-2007, 2003.
 *
 * Mathematical Formulation:
 * Examines horizontally and vertically adjacent pixel pairs (u, v) and partitions them
 * into trace multisets based on value ordering and parity:
 *   X = |{(u, v) : (u < v and v is even) or (u > v and v is odd)}|
 *   Y = |{(u, v) : (u < v and v is odd)  or (u > v and v is even)}|
 *   W = |{(u, v) : (u >> 1) == (v >> 1) and u != v}|   (subset of Y)
 *   Z = |{(u, v) : u == v}|
 *
 * In continuous-tone natural images, E[X] = E[Y] due to parity symmetry around differences.
 * Under random LSB replacement at embedding rate p in [0, 1] (flip probability p/2),
 * pairs satisfy the quadratic equation:
 *   0.5 * (W' + Z') * p^2 - (Z' + Y' - X') * p + (Y' - X') = 0
 *
 * Note: SPA assumes natural spatial correlation and targets LSB replacement;
 * pure white noise, synthetic grids, or LSB matching (+/-1) violate its assumptions.
 */
public class SamplePairAnalysis {

    private final double estimatedPayloadRate; // in [0.0, 1.0]
    private final double rawEstimate;          // unclamped root for diagnostic inspection
    private final long totalPairsEvaluated;
    private final long xCount;
    private final long yCount;
    private final long zCount;
    private final long wCount;

    /**
     * Performs Sample Pair Analysis on a 2D single-channel intensity array.
     *
     * @param channel 2D array of pixel intensities [height][width] in [0, 255]
     */
    public SamplePairAnalysis(int[][] channel) {
        if (channel == null || channel.length == 0 || channel[0].length == 0) {
            this.totalPairsEvaluated = 0;
            this.xCount = 0;
            this.yCount = 0;
            this.zCount = 0;
            this.wCount = 0;
            this.rawEstimate = 0.0;
            this.estimatedPayloadRate = 0.0;
            return;
        }

        int height = channel.length;
        int width = channel[0].length;

        long x = 0;
        long y = 0;
        long z = 0;
        long w = 0;
        long totalPairs = 0;

        // Horizontal adjacent pairs (u, v) = (channel[r][c], channel[r][c + 1])
        for (int r = 0; r < height; r++) {
            for (int c = 0; c < width - 1; c++) {
                int u = channel[r][c];
                int v = channel[r][c + 1];
                totalPairs++;

                if ((u < v && (v & 1) == 0) || (u > v && (v & 1) == 1)) {
                    x++;
                }
                if ((u < v && (v & 1) == 1) || (u > v && (v & 1) == 0)) {
                    y++;
                }
                if ((u >> 1) == (v >> 1)) {
                    if (u == v) {
                        z++;
                    } else {
                        w++;
                    }
                }
            }
        }

        // Vertical adjacent pairs (u, v) = (channel[r][c], channel[r + 1][c])
        for (int r = 0; r < height - 1; r++) {
            for (int c = 0; c < width; c++) {
                int u = channel[r][c];
                int v = channel[r + 1][c];
                totalPairs++;

                if ((u < v && (v & 1) == 0) || (u > v && (v & 1) == 1)) {
                    x++;
                }
                if ((u < v && (v & 1) == 1) || (u > v && (v & 1) == 0)) {
                    y++;
                }
                if ((u >> 1) == (v >> 1)) {
                    if (u == v) {
                        z++;
                    } else {
                        w++;
                    }
                }
            }
        }

        this.totalPairsEvaluated = totalPairs;
        this.xCount = x;
        this.yCount = y;
        this.zCount = z;
        this.wCount = w;

        this.rawEstimate = solveEmbeddingRateRaw(x, y, z, w);
        this.estimatedPayloadRate = clamp(this.rawEstimate);
    }

    /**
     * Solves 0.5*(W'+Z')*p^2 - (Z'+Y'-X')*p + (Y'-X') = 0 for embedding rate p.
     */
    private double solveEmbeddingRateRaw(long x, long y, long z, long w) {
        long wz = w + z;
        if (wz == 0) {
            return 0.0;
        }

        double a = 0.5 * wz;
        double b = -((double) z + y - x);
        double c = (double) (y - x);

        if (Math.abs(a) < 1e-9) {
            if (Math.abs(b) < 1e-9) return 0.0;
            return -c / b;
        }

        double discriminant = b * b - 4.0 * a * c;
        if (discriminant < 0.0) {
            // If c > 0 and b < 0 (strong Y > X stego asymmetry with W slightly > Z), return vertex
            if (c > 0.0 && b < 0.0 && c > 0.1 * a) {
                return -b / (2.0 * a);
            }
            return 0.0;
        }

        double sqrtD = Math.sqrt(discriminant);
        double root1 = (-b + sqrtD) / (2.0 * a);
        double root2 = (-b - sqrtD) / (2.0 * a);

        // Because a > 0, root2 <= root1. For natural images (Z > W), the physical root in [0, 1]
        // is the smaller root (root2) when b < 0, since the larger root is ~2*Z/(W+Z) > 1.
        boolean r1InRange = root1 >= -0.05 && root1 <= 1.05;
        boolean r2InRange = root2 >= -0.05 && root2 <= 1.05;

        if (r2InRange && r1InRange) {
            return Math.min(root1, root2);
        } else if (r2InRange) {
            return root2;
        } else if (r1InRange) {
            return root1;
        }

        // If both roots fall outside [-0.05, 1.05], check if it's near 1.0 or 0.0
        double closest = (Math.abs(root2) < Math.abs(root1)) ? root2 : root1;
        return closest;
    }

    private static double clamp(double val) {
        if (Double.isNaN(val) || val < 0.0) return 0.0;
        if (val > 1.0) return 1.0;
        return val;
    }

    public double getEstimatedPayloadRate() {
        return estimatedPayloadRate;
    }

    public double getRawEstimate() {
        return rawEstimate;
    }

    public long getTotalPairsEvaluated() {
        return totalPairsEvaluated;
    }

    public long getXCount() {
        return xCount;
    }

    public long getYCount() {
        return yCount;
    }

    public long getZCount() {
        return zCount;
    }

    public long getWCount() {
        return wCount;
    }

    @Override
    public String toString() {
        return String.format("SPA Estimated Payload: %.2f%% (X=%d, Y=%d, Z=%d, W=%d, pairs=%d)",
                estimatedPayloadRate * 100.0, xCount, yCount, zCount, wCount, totalPairsEvaluated);
    }
}
