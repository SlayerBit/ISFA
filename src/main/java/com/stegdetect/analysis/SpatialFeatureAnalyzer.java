package com.stegdetect.analysis;

import com.stegdetect.model.SpatialFeatureResult;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Path;

/**
 * Advanced spatial-domain statistical steganalysis feature extractor:
 * 1. Weighted Stego (WS) estimator (Fridrich & Goljan, 2004)
 * 2. Calibrated HCF-COM (Harmsen & Pearlman, 2003 / Ker, 2005) for LSB Matching (+/-1)
 * 3. Subtractive Pixel Adjacency Matrix (SPAM, Pevny et al., 2010) 686-D Markov features
 * 4. High-pass spatial residual map, LSB autocorrelation, bit-plane 0/1 flip ratio,
 *    and RGB cross-channel residual correlation.
 */
public class SpatialFeatureAnalyzer {

    private static final int SPAM_T = 3;
    private static final int SPAM_BINS = 2 * SPAM_T + 1; // 7 bins in [-3, 3]

    public SpatialFeatureResult analyze(BufferedImage image, Path outputDir, boolean generateVisuals) throws IOException {
        int width = image.getWidth();
        int height = image.getHeight();

        int[][] r = new int[height][width];
        int[][] g = new int[height][width];
        int[][] b = new int[height][width];
        int[][] gray = new int[height][width];

        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                int rgb = image.getRGB(x, y);
                r[y][x] = (rgb >> 16) & 0xFF;
                g[y][x] = (rgb >> 8) & 0xFF;
                b[y][x] = rgb & 0xFF;
                gray[y][x] = (int) Math.min(255, Math.max(0, Math.round(0.299 * r[y][x] + 0.587 * g[y][x] + 0.114 * b[y][x])));
            }
        }

        // 1. Weighted Stego (WS) per channel
        double wsR = computeWeightedStego(r);
        double wsG = computeWeightedStego(g);
        double wsB = computeWeightedStego(b);

        // 2. Calibrated HCF-COM on luminance (and max across channels)
        double[] hcfGray = computeCalibratedHcfCom(gray);

        // 3. LSB Autocorrelation (lag-1 and lag-2) & bit-plane 0 vs 1 flip ratio
        double[] autocorr = computeLsbAutocorrelation(gray);
        double bpRatio = computeBitPlane0To1FlipRatio(gray);

        // 4. High-pass residuals & cross-channel residual correlations
        double[] resStats = computeResidualStats(r, g, b, gray);

        // 5. SPAM 686-D Markov transition features on luminance
        double[] spam686 = computeSpam686(gray);
        int centerIdx = (SPAM_T * SPAM_BINS + SPAM_T) * SPAM_BINS + SPAM_T; // (0,0,0)
        double spamZeroPeak = 0.5 * (spam686[centerIdx] + spam686[343 + centerIdx]);
        double spamEntropy = computeFeatureEntropy(spam686);

        SpatialFeatureResult result = new SpatialFeatureResult(
                wsR, wsG, wsB,
                hcfGray[0], hcfGray[1],
                autocorr[0], autocorr[1],
                bpRatio,
                resStats[0], resStats[1],
                resStats[2], resStats[3],
                spamZeroPeak, spamEntropy, spam686
        );

        if (generateVisuals && outputDir != null) {
            Path resMapPath = writeResidualMap(gray, outputDir);
            result.setResidualMapPath(resMapPath);
        }

        return result;
    }

    /**
     * Weighted Stego (WS) estimator using 4-neighbor linear prediction and local-variance weights.
     */
    public static double computeWeightedStego(int[][] c) {
        int h = c.length;
        int w = c[0].length;
        if (h < 3 || w < 3) return 0.0;

        double num = 0.0;
        double den = 0.0;

        for (int y = 1; y < h - 1; y++) {
            for (int x = 1; x < w - 1; x++) {
                int val = c[y][x];
                int flipped = val ^ 1;
                double pred = 0.25 * (c[y - 1][x] + c[y + 1][x] + c[y][x - 1] + c[y][x + 1]);
                double d1 = c[y - 1][x] - pred;
                double d2 = c[y + 1][x] - pred;
                double d3 = c[y][x - 1] - pred;
                double d4 = c[y][x + 1] - pred;
                double var = 0.25 * (d1 * d1 + d2 * d2 + d3 * d3 + d4 * d4);

                double weight = 1.0 / (5.0 + var);
                num += weight * 2.0 * (val - flipped) * (val - pred);
                den += weight;
            }
        }
        if (den <= 0.0) return 0.0;
        double est = num / den;
        return Math.max(0.0, Math.min(1.0, est));
    }

    /**
     * Computes Calibrated HCF-COM (Harmsen & Pearlman 2003 / Ker 2005).
     * Returns {comFull, comDownsampled}.
     */
    public static double[] computeCalibratedHcfCom(int[][] ch) {
        int h = ch.length;
        int w = ch[0].length;
        int[] histFull = new int[256];
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                histFull[ch[y][x]]++;
            }
        }
        double comFull = histogramCenterOfMass(histFull);

        if (h < 4 || w < 4) {
            return new double[]{comFull, comFull};
        }

        int[] histDown = new int[256];
        for (int y = 0; y + 1 < h; y += 2) {
            for (int x = 0; x + 1 < w; x += 2) {
                int avg = (ch[y][x] + ch[y][x + 1] + ch[y + 1][x] + ch[y + 1][x + 1]) >> 2;
                histDown[avg]++;
            }
        }
        double comDown = histogramCenterOfMass(histDown);
        return new double[]{comFull, comDown};
    }

    private static double histogramCenterOfMass(int[] hist) {
        int N = 256;
        double num = 0.0;
        double den = 0.0;
        for (int k = 1; k < N / 2; k++) {
            double re = 0.0;
            double im = 0.0;
            double angleStep = -2.0 * Math.PI * k / N;
            for (int n = 0; n < N; n++) {
                if (hist[n] == 0) continue;
                double ang = angleStep * n;
                re += hist[n] * Math.cos(ang);
                im += hist[n] * Math.sin(ang);
            }
            double mag = Math.hypot(re, im);
            num += k * mag;
            den += mag;
        }
        return den > 0.0 ? num / den : 0.0;
    }

    private static double[] computeLsbAutocorrelation(int[][] ch) {
        int h = ch.length;
        int w = ch[0].length;
        if (h < 3 || w < 3) return new double[]{0.0, 0.0};

        long sum = 0, count = 0;
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                sum += (ch[y][x] & 1);
                count++;
            }
        }
        double mean = (double) sum / count;
        double var = mean * (1.0 - mean);
        if (var < 1e-9) return new double[]{0.0, 0.0};

        double cov1 = 0.0, n1 = 0;
        double cov2 = 0.0, n2 = 0;
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w - 1; x++) {
                double a = (ch[y][x] & 1) - mean;
                double b1 = (ch[y][x + 1] & 1) - mean;
                cov1 += a * b1;
                n1++;
                if (x < w - 2) {
                    double b2 = (ch[y][x + 2] & 1) - mean;
                    cov2 += a * b2;
                    n2++;
                }
            }
        }
        for (int y = 0; y < h - 1; y++) {
            for (int x = 0; x < w; x++) {
                double a = (ch[y][x] & 1) - mean;
                double b1 = (ch[y + 1][x] & 1) - mean;
                cov1 += a * b1;
                n1++;
                if (y < h - 2) {
                    double b2 = (ch[y + 2][x] & 1) - mean;
                    cov2 += a * b2;
                    n2++;
                }
            }
        }

        double ac1 = n1 > 0 ? (cov1 / n1) / var : 0.0;
        double ac2 = n2 > 0 ? (cov2 / n2) / var : 0.0;
        return new double[]{ac1, ac2};
    }

    private static double computeBitPlane0To1FlipRatio(int[][] ch) {
        int h = ch.length;
        int w = ch[0].length;
        long f0 = 0, f1 = 0, pairs = 0;
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w - 1; x++) {
                int a = ch[y][x], b = ch[y][x + 1];
                pairs++;
                if ((a & 1) != (b & 1)) f0++;
                if (((a >> 1) & 1) != ((b >> 1) & 1)) f1++;
            }
        }
        if (pairs == 0 || f1 == 0) return 1.0;
        return (double) f0 / (double) f1;
    }

    private static double[] computeResidualStats(int[][] r, int[][] g, int[][] b, int[][] gray) {
        int h = gray.length;
        int w = gray[0].length;
        if (h < 3 || w < 3) return new double[]{0, 0, 0, 1};

        double sumAbs = 0;
        long smoothCount = 0;
        long count = 0;

        double sumRR = 0, sumGG = 0, sumBB = 0, sumRG = 0, sumGB = 0;
        for (int y = 1; y < h - 1; y++) {
            for (int x = 1; x < w - 1; x++) {
                double resGray = gray[y][x] - 0.25 * (gray[y - 1][x] + gray[y + 1][x] + gray[y][x - 1] + gray[y][x + 1]);
                sumAbs += Math.abs(resGray);

                int minN = Math.min(Math.min(gray[y - 1][x], gray[y + 1][x]), Math.min(gray[y][x - 1], gray[y][x + 1]));
                int maxN = Math.max(Math.max(gray[y - 1][x], gray[y + 1][x]), Math.max(gray[y][x - 1], gray[y][x + 1]));
                if (maxN - minN <= 8) smoothCount++;

                double resR = r[y][x] - 0.25 * (r[y - 1][x] + r[y + 1][x] + r[y][x - 1] + r[y][x + 1]);
                double resG = g[y][x] - 0.25 * (g[y - 1][x] + g[y + 1][x] + g[y][x - 1] + g[y][x + 1]);
                double resB = b[y][x] - 0.25 * (b[y - 1][x] + b[y + 1][x] + b[y][x - 1] + b[y][x + 1]);

                sumRR += resR * resR;
                sumGG += resG * resG;
                sumBB += resB * resB;
                sumRG += resR * resG;
                sumGB += resG * resB;
                count++;
            }
        }

        double corrRG = (sumRR > 1e-9 && sumGG > 1e-9) ? sumRG / Math.sqrt(sumRR * sumGG) : 0.0;
        double corrGB = (sumGG > 1e-9 && sumBB > 1e-9) ? sumGB / Math.sqrt(sumGG * sumBB) : 0.0;
        double meanEnergy = count > 0 ? sumAbs / count : 0.0;
        double smoothFrac = count > 0 ? (double) smoothCount / count : 0.0;
        return new double[]{corrRG, corrGB, meanEnergy, smoothFrac};
    }

    /**
     * Computes 686-D SPAM features (343 cardinal + 343 diagonal 2nd-order Markov transitions, T=3).
     */
    public static double[] computeSpam686(int[][] ch) {
        double[] features = new double[686];
        int h = ch.length;
        int w = ch[0].length;
        if (h < 5 || w < 5) return features;

        double[] cardinal = new double[343];
        double[] diagonal = new double[343];
        long cardTotal = 0;
        long diagTotal = 0;

        // Horizontal (right & left)
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w - 3; x++) {
                int d1 = clampT(ch[y][x] - ch[y][x + 1]);
                int d2 = clampT(ch[y][x + 1] - ch[y][x + 2]);
                int d3 = clampT(ch[y][x + 2] - ch[y][x + 3]);
                cardinal[spamIdx(d1, d2, d3)]++;
                cardinal[spamIdx(-d3, -d2, -d1)]++;
                cardTotal += 2;
            }
        }
        // Vertical (down & up)
        for (int y = 0; y < h - 3; y++) {
            for (int x = 0; x < w; x++) {
                int d1 = clampT(ch[y][x] - ch[y + 1][x]);
                int d2 = clampT(ch[y + 1][x] - ch[y + 2][x]);
                int d3 = clampT(ch[y + 2][x] - ch[y + 3][x]);
                cardinal[spamIdx(d1, d2, d3)]++;
                cardinal[spamIdx(-d3, -d2, -d1)]++;
                cardTotal += 2;
            }
        }
        // Major diagonal & minor diagonal
        for (int y = 0; y < h - 3; y++) {
            for (int x = 0; x < w - 3; x++) {
                int d1 = clampT(ch[y][x] - ch[y + 1][x + 1]);
                int d2 = clampT(ch[y + 1][x + 1] - ch[y + 2][x + 2]);
                int d3 = clampT(ch[y + 2][x + 2] - ch[y + 3][x + 3]);
                diagonal[spamIdx(d1, d2, d3)]++;
                diagonal[spamIdx(-d3, -d2, -d1)]++;

                int a1 = clampT(ch[y][x + 3] - ch[y + 1][x + 2]);
                int a2 = clampT(ch[y + 1][x + 2] - ch[y + 2][x + 1]);
                int a3 = clampT(ch[y + 2][x + 1] - ch[y + 3][x]);
                diagonal[spamIdx(a1, a2, a3)]++;
                diagonal[spamIdx(-a3, -a2, -a1)]++;
                diagTotal += 4;
            }
        }

        if (cardTotal > 0) {
            for (int i = 0; i < 343; i++) features[i] = cardinal[i] / cardTotal;
        }
        if (diagTotal > 0) {
            for (int i = 0; i < 343; i++) features[343 + i] = diagonal[i] / diagTotal;
        }
        return features;
    }

    private static int clampT(int d) {
        if (d < -SPAM_T) return -SPAM_T;
        if (d > SPAM_T) return SPAM_T;
        return d;
    }

    private static int spamIdx(int d1, int d2, int d3) {
        return ((d1 + SPAM_T) * SPAM_BINS + (d2 + SPAM_T)) * SPAM_BINS + (d3 + SPAM_T);
    }

    private static double computeFeatureEntropy(double[] probs) {
        double h = 0.0;
        double log2 = Math.log(2.0);
        for (double p : probs) {
            double pn = p * 0.5; // two normalized 343-blocks
            if (pn > 1e-12) {
                h -= pn * (Math.log(pn) / log2);
            }
        }
        return h;
    }

    private Path writeResidualMap(int[][] gray, Path outputDir) throws IOException {
        int h = gray.length;
        int w = gray[0].length;
        BufferedImage map = new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                int v;
                if (y == 0 || y == h - 1 || x == 0 || x == w - 1) {
                    v = 0;
                } else {
                    int lap = Math.abs(4 * gray[y][x] - gray[y - 1][x] - gray[y + 1][x] - gray[y][x - 1] - gray[y][x + 1]);
                    v = Math.min(255, lap * 12);
                }
                map.setRGB(x, y, (v << 16) | (v << 8) | v);
            }
        }
        Path path = outputDir.resolve("residual_map.png");
        ImageIO.write(map, "PNG", path.toFile());
        return path;
    }
}
