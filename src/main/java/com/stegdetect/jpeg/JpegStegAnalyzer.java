package com.stegdetect.jpeg;

import com.stegdetect.model.JpegResult;
import com.stegdetect.util.MathUtil;

import javax.imageio.IIOImage;
import javax.imageio.ImageIO;
import javax.imageio.ImageWriteParam;
import javax.imageio.ImageWriter;
import javax.imageio.plugins.jpeg.JPEGImageWriteParam;
import javax.imageio.plugins.jpeg.JPEGQTable;
import javax.imageio.stream.MemoryCacheImageOutputStream;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

/**
 * Performs genuine JPEG transform-domain (DCT) steganalysis directly on quantized
 * 8x8 DCT coefficients and quantization tables:
 * 1. JSteg / Sequential DCT PoV Chi-Square (global + progressive prefix across AC coefficients)
 * 2. Fridrich-style 4x4 cropped calibration using the exact extracted quantization tables
 *    for F5 shrinkage ratio estimation and AC histogram L1 divergence
 * 3. Inter-block boundary blockiness ratio vs calibrated cover
 * 4. Double-JPEG compression periodicity analysis on low-frequency AC modes
 */
public class JpegStegAnalyzer {

    // IJG standard luminance quantization table at Q=50
    private static final int[] STD_LUM_Q50 = {
            16, 11, 10, 16, 24, 40, 51, 61,
            12, 12, 14, 19, 26, 58, 60, 55,
            14, 13, 16, 24, 40, 57, 69, 56,
            14, 17, 22, 29, 51, 87, 80, 62,
            18, 22, 37, 56, 68, 109, 103, 77,
            24, 35, 55, 64, 81, 104, 113, 92,
            49, 64, 78, 87, 103, 121, 120, 101,
            72, 92, 95, 98, 112, 100, 103, 99
    };

    private static final int HIST_MIN = -64;
    private static final int HIST_MAX = 64;
    private static final int HIST_LEN = HIST_MAX - HIST_MIN + 1;

    public JpegResult analyze(Path jpegPath) throws IOException {
        JpegDctExtractor extractor = new JpegDctExtractor();
        JpegDctExtractor.DctData dct = extractor.extract(jpegPath);

        if (!dct.supportedBaseline || dct.yBlocks.length == 0) {
            return new JpegResult(false, dct.sofType, dct.width, dct.height,
                    dct.components.size(), 0, 0, estimateQuality(dct.quantTables[0]),
                    dct.quantTables[0], 0, 1, 0, 0, 0, 0, 0, 0, 0, 1.0, 0, false);
        }

        int estQuality = estimateQuality(dct.quantTables[0]);
        int[] obsHist = new int[HIST_LEN];
        long nonZeroAc = 0;

        for (int[] blk : dct.yBlocks) {
            for (int k = 1; k < 64; k++) {
                int c = blk[k];
                if (c != 0) nonZeroAc++;
                if (c >= HIST_MIN && c <= HIST_MAX) {
                    obsHist[c - HIST_MIN]++;
                }
            }
        }

        // 1. JSteg PoV Chi-Square (pairs {2k, 2k+1} for k>=1, and {-2k, -2k-1} for k>=1)
        double[] jstegGlobal = computeJstegPov(obsHist);
        double jstegProgMaxP = computeProgressiveJstegMaxP(dct.yBlocks);

        // 2. Calibrated reference JPEG (crop 4x4 pixels, recompress with identical Q-tables)
        BufferedImage decoded = ImageIO.read(jpegPath.toFile());
        double acL1Div = 0.0;
        double f5RatioObs = 0.0;
        double f5RatioCal = 0.0;
        double f5Beta = 0.0;
        double blockinessRatio = 1.0;

        if (decoded != null && decoded.getWidth() >= 24 && decoded.getHeight() >= 24) {
            BufferedImage cropped = decoded.getSubimage(4, 4, decoded.getWidth() - 8, decoded.getHeight() - 8);
            byte[] calBytes = recompressWithSameQTables(cropped, dct, estQuality);
            JpegDctExtractor.DctData calDct = extractor.extract(calBytes);

            if (calDct.supportedBaseline && calDct.yBlocks.length > 0) {
                int[] calHist = new int[HIST_LEN];
                for (int[] blk : calDct.yBlocks) {
                    for (int k = 1; k < 64; k++) {
                        int c = blk[k];
                        if (c >= HIST_MIN && c <= HIST_MAX) calHist[c - HIST_MIN]++;
                    }
                }
                acL1Div = computeNormalizedAcL1(obsHist, calHist);
                f5RatioObs = zeroToOneRatio(obsHist);
                f5RatioCal = zeroToOneRatio(calHist);
                f5Beta = estimateF5Beta(obsHist, calHist);
            }

            double obsBlockiness = computeSpatialBlockiness(decoded);
            BufferedImage calDecoded = ImageIO.read(new java.io.ByteArrayInputStream(calBytes));
            if (calDecoded != null) {
                double calBlockiness = computeSpatialBlockiness(calDecoded);
                if (calBlockiness > 1e-6) blockinessRatio = obsBlockiness / calBlockiness;
            }
        }

        // 3. Double-JPEG compression periodicity check across low-frequency AC modes (1, 8, 9, 2, 16)
        double doubleJpegScore = computeDoubleJpegPeriodicity(dct.yBlocks);
        boolean doubleComp = doubleJpegScore >= 0.35;

        return new JpegResult(
                true, dct.sofType, dct.width, dct.height, dct.components.size(),
                dct.yBlocks.length, nonZeroAc, estQuality, dct.quantTables[0],
                jstegGlobal[0], (int) jstegGlobal[1], jstegGlobal[2], (int) jstegGlobal[3],
                jstegProgMaxP, acL1Div, f5RatioObs, f5RatioCal, f5Beta,
                blockinessRatio, doubleJpegScore, doubleComp
        );
    }

    private static double[] computeJstegPov(int[] hist) {
        double chi2 = 0.0;
        int pairs = 0;
        // Positive pairs {2,3}, {4,5}, ..., {62,63}
        for (int v = 2; v <= 62; v += 2) {
            int c0 = hist[v - HIST_MIN];
            int c1 = hist[(v + 1) - HIST_MIN];
            int n = c0 + c1;
            if (n >= 5) {
                double diff = c0 - c1;
                chi2 += (diff * diff) / (double) n;
                pairs++;
            }
        }
        // Negative pairs {-2,-3}, {-4,-5}, ..., {-62,-63}
        for (int v = 2; v <= 62; v += 2) {
            int c0 = hist[-v - HIST_MIN];
            int c1 = hist[-(v + 1) - HIST_MIN];
            int n = c0 + c1;
            if (n >= 5) {
                double diff = c0 - c1;
                chi2 += (diff * diff) / (double) n;
                pairs++;
            }
        }
        int df = Math.max(1, pairs);
        double pVal = (pairs >= 4) ? MathUtil.chiSquarePValue(chi2, df) : 0.0;
        return new double[]{chi2, df, pVal, pairs};
    }

    private static double computeProgressiveJstegMaxP(int[][] yBlocks) {
        // Scan in exact JSteg embedding order over |c| >= 2 AC coefficients
        List<Integer> eligibleAc = new ArrayList<>();
        for (int[] blk : yBlocks) {
            for (int k = 1; k < 64; k++) {
                if (Math.abs(blk[k]) >= 2) {
                    eligibleAc.add(blk[k]);
                }
            }
        }
        if (eligibleAc.size() < 40) return 0.0;

        double[] fractions = {0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.40, 0.50, 0.60, 0.75, 0.90, 1.00};
        int[] hist = new int[HIST_LEN];
        int cursor = 0;
        double maxP = 0.0;
        for (double f : fractions) {
            int endIdx = Math.min(eligibleAc.size(), (int) Math.round(eligibleAc.size() * f));
            while (cursor < endIdx) {
                int c = eligibleAc.get(cursor++);
                if (c >= HIST_MIN && c <= HIST_MAX) hist[c - HIST_MIN]++;
            }
            double[] res = computeJstegPov(hist);
            if (res[3] >= 6 && res[2] > maxP) {
                maxP = res[2];
            }
        }
        return maxP;
    }

    private static byte[] recompressWithSameQTables(BufferedImage cropped, JpegDctExtractor.DctData dct, int estQ) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        Iterator<ImageWriter> writers = ImageIO.getImageWritersByFormatName("jpeg");
        if (!writers.hasNext()) return new byte[0];
        ImageWriter writer = writers.next();
        try (MemoryCacheImageOutputStream mos = new MemoryCacheImageOutputStream(baos)) {
            writer.setOutput(mos);
            JPEGImageWriteParam param = new JPEGImageWriteParam(null);
            param.setCompressionMode(ImageWriteParam.MODE_EXPLICIT);

            int[] lumQ = new int[64];
            for (int r = 0; r < 8; r++) {
                for (int c = 0; c < 8; c++) {
                    lumQ[r * 8 + c] = Math.max(1, Math.min(255, dct.quantTables[0][r][c]));
                }
            }
            int[] chrQ = new int[64];
            int chrId = (dct.components.size() > 1) ? dct.components.get(1).quantTableId : 0;
            for (int r = 0; r < 8; r++) {
                for (int c = 0; c < 8; c++) {
                    chrQ[r * 8 + c] = Math.max(1, Math.min(255, dct.quantTables[chrId][r][c]));
                }
            }
            JPEGQTable[] qTables = {new JPEGQTable(lumQ), new JPEGQTable(chrQ)};
            param.setEncodeTables(qTables, null, null);
            writer.write(null, new IIOImage(cropped, null, null), param);
        } catch (Exception e) {
            // Fallback to quality-based compression if custom Q-table fails
            return JpegStegEmbedder.encodeCleanBaselineJpeg(cropped, estQ / 100.0f);
        } finally {
            writer.dispose();
        }
        return baos.toByteArray();
    }

    private static double computeNormalizedAcL1(int[] obs, int[] cal) {
        double sumObs = 0, sumCal = 0;
        for (int v = -10; v <= 10; v++) {
            if (v == 0) continue;
            sumObs += obs[v - HIST_MIN];
            sumCal += cal[v - HIST_MIN];
        }
        if (sumObs < 100 || sumCal < 100) return 0.0;
        double l1 = 0.0;
        for (int v = -10; v <= 10; v++) {
            if (v == 0) continue;
            double po = obs[v - HIST_MIN] / sumObs;
            double pc = cal[v - HIST_MIN] / sumCal;
            l1 += Math.abs(po - pc);
        }
        return l1;
    }

    private static double zeroToOneRatio(int[] hist) {
        int z = hist[-HIST_MIN];
        int o = hist[-1 - HIST_MIN] + hist[1 - HIST_MIN];
        return o > 0 ? (double) z / o : 0.0;
    }

    private static double estimateF5Beta(int[] obs, int[] cal) {
        double sumObs = 0, sumCal = 0;
        for (int i = 0; i < HIST_LEN; i++) {
            sumObs += obs[i];
            sumCal += cal[i];
        }
        if (sumObs < 100 || sumCal < 100) return 0.0;

        // Fridrich et al. (2002) F5 shrinkage estimator:
        // Under F5 with beta, h_obs(0) = h_cal(0) + beta * h_cal(+-1), h_obs(+-1) = (1 - beta) * h_cal(+-1) + beta * h_cal(+-2)
        double hObs0 = obs[-HIST_MIN] / sumObs;
        double hCal0 = cal[-HIST_MIN] / sumCal;
        double hCal1 = (cal[-1 - HIST_MIN] + cal[1 - HIST_MIN]) / sumCal;
        double hObs1 = (obs[-1 - HIST_MIN] + obs[1 - HIST_MIN]) / sumObs;
        double hCal2 = (cal[-2 - HIST_MIN] + cal[2 - HIST_MIN]) / sumCal;

        double num = (hCal1 * (hObs0 - hCal0)) + ((hCal1 - hCal2) * (hCal1 - hObs1));
        double den = (hCal1 * hCal1) + ((hCal1 - hCal2) * (hCal1 - hCal2));
        if (den < 1e-9) return 0.0;
        double beta = num / den;
        return Math.max(0.0, Math.min(1.0, beta));
    }

    private static double computeSpatialBlockiness(BufferedImage img) {
        int w = img.getWidth();
        int h = img.getHeight();
        double boundaryDiff = 0;
        long boundaryCount = 0;
        double innerDiff = 0;
        long innerCount = 0;

        for (int y = 0; y < h; y++) {
            for (int x = 1; x < w; x++) {
                int l1 = luminance(img.getRGB(x - 1, y));
                int l2 = luminance(img.getRGB(x, y));
                int d = Math.abs(l1 - l2);
                if (x % 8 == 0) {
                    boundaryDiff += d;
                    boundaryCount++;
                } else {
                    innerDiff += d;
                    innerCount++;
                }
            }
        }
        double bMean = boundaryCount > 0 ? boundaryDiff / boundaryCount : 0;
        double iMean = innerCount > 0 ? innerDiff / innerCount : 1;
        return iMean > 1e-6 ? bMean / iMean : 1.0;
    }

    private static int luminance(int rgb) {
        int r = (rgb >> 16) & 0xFF;
        int g = (rgb >> 8) & 0xFF;
        int b = rgb & 0xFF;
        return (int) Math.round(0.299 * r + 0.587 * g + 0.114 * b);
    }

    private static double computeDoubleJpegPeriodicity(int[][] yBlocks) {
        if (yBlocks.length < 64) return 0.0;
        int[] modes = {1, 8, 9, 2, 16}; // low-frequency AC indices
        double maxGapScore = 0.0;
        for (int m : modes) {
            int[] hist = new int[41]; // [-20..20]
            for (int[] blk : yBlocks) {
                int v = blk[m];
                if (v >= -20 && v <= 20) hist[v + 20]++;
            }
            // Measure alternating bin dropouts / peaks (double quantization comb signature)
            int localPeaks = 0;
            int evaluated = 0;
            for (int v = 2; v <= 14; v++) {
                int posC = hist[20 + v];
                int posL = hist[20 + v - 1];
                int posR = hist[20 + v + 1];
                if (posL + posC + posR >= 15) {
                    evaluated++;
                    if (posC == 0 && posL >= 4 && posR >= 4) localPeaks++;
                    else if (posC > 2.5 * (posL + posR + 1) * 0.5 && posL <= 2 && posR <= 2) localPeaks++;
                }
            }
            if (evaluated >= 4) {
                double score = (double) localPeaks / evaluated;
                if (score > maxGapScore) maxGapScore = score;
            }
        }
        return maxGapScore;
    }

    public static int estimateQuality(int[][] lumTable) {
        if (lumTable == null || lumTable.length != 8) return -1;
        double sumRatio = 0.0;
        int count = 0;
        for (int r = 0; r < 8; r++) {
            for (int c = 0; c < 8; c++) {
                int q = lumTable[r][c];
                if (q > 0) {
                    sumRatio += (double) q / STD_LUM_Q50[r * 8 + c];
                    count++;
                }
            }
        }
        if (count == 0) return -1;
        double avgScale = (sumRatio / count) * 100.0;
        if (avgScale <= 1.0) return 100;
        int q = (avgScale < 100.0) ? (int) Math.round((200.0 - avgScale) / 2.0) : (int) Math.round(5000.0 / avgScale);
        return Math.max(1, Math.min(100, q));
    }
}
