package com.stegdetect.analysis;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Calibrated multi-scale sequential and 2D spatial block LSB analysis.
 *
 * Combines:
 * 1. Multi-scale sequential origin prefix check (128, 256, 512 pixels) against clean-tail baseline.
 * 2. 1D raster window scan (avoiding row-boundary wrap bias).
 * 3. 2D spatial block scan across the entire image with Bonferroni PoV control and
 *    background MAD outlier checks (filtering out smooth noiseless gradients).
 */
public class WindowedLsbAnalysis {

    public static class WindowStats {
        private final int windowIndex;
        private final int startPixel;
        private final int pixelCount;
        private final int regionX;
        private final int regionY;
        private final int regionWidth;
        private final int regionHeight;
        private final double zeroPercent;
        private final double onePercent;
        private final double bitFlipRate;
        private final double chiSquarePValue;
        private final double localSpaEstimate;
        private final double localRsEstimate;
        private final boolean anomalous;

        public WindowStats(int windowIndex, int startPixel, int pixelCount,
                           double zeroPercent, double onePercent,
                           double bitFlipRate, double chiSquarePValue,
                           boolean anomalous) {
            this(windowIndex, startPixel, pixelCount, 0, 0, 0, 0,
                    zeroPercent, onePercent, bitFlipRate, chiSquarePValue, 0.0, 0.0, anomalous);
        }

        public WindowStats(int windowIndex, int startPixel, int pixelCount,
                           int regionX, int regionY, int regionWidth, int regionHeight,
                           double zeroPercent, double onePercent,
                           double bitFlipRate, double chiSquarePValue,
                           double localSpaEstimate, double localRsEstimate,
                           boolean anomalous) {
            this.windowIndex = windowIndex;
            this.startPixel = startPixel;
            this.pixelCount = pixelCount;
            this.regionX = regionX;
            this.regionY = regionY;
            this.regionWidth = regionWidth;
            this.regionHeight = regionHeight;
            this.zeroPercent = zeroPercent;
            this.onePercent = onePercent;
            this.bitFlipRate = bitFlipRate;
            this.chiSquarePValue = chiSquarePValue;
            this.localSpaEstimate = localSpaEstimate;
            this.localRsEstimate = localRsEstimate;
            this.anomalous = anomalous;
        }

        public int getWindowIndex() { return windowIndex; }
        public int getStartPixel() { return startPixel; }
        public int getPixelCount() { return pixelCount; }
        public int getRegionX() { return regionX; }
        public int getRegionY() { return regionY; }
        public int getRegionWidth() { return regionWidth; }
        public int getRegionHeight() { return regionHeight; }
        public double getZeroPercent() { return zeroPercent; }
        public double getOnePercent() { return onePercent; }
        public double getBitFlipRate() { return bitFlipRate; }
        public double getChiSquarePValue() { return chiSquarePValue; }
        public double getLocalSpaEstimate() { return localSpaEstimate; }
        public double getLocalRsEstimate() { return localRsEstimate; }
        public boolean isAnomalous() { return anomalous; }
    }

    private final int windowSize;
    private final List<WindowStats> windowStatsList;
    private final List<WindowStats> blockStatsList;
    private final int totalWindows;
    private final int anomalousWindows;
    private final int contiguousAnomalousFromStart;
    private final double estimatedSequentialPayloadPixels;
    private final boolean localizedAnomalyDetected;
    private final int anomalousSpatialBlocks;
    private final double maxBlockAnomalyScore;

    public WindowedLsbAnalysis(int[][] channel, int windowSize) {
        this.windowSize = Math.max(128, windowSize);
        this.windowStatsList = new ArrayList<>();
        this.blockStatsList = new ArrayList<>();

        if (channel == null || channel.length == 0 || channel[0].length == 0) {
            this.totalWindows = 0;
            this.anomalousWindows = 0;
            this.contiguousAnomalousFromStart = 0;
            this.estimatedSequentialPayloadPixels = 0.0;
            this.localizedAnomalyDetected = false;
            this.anomalousSpatialBlocks = 0;
            this.maxBlockAnomalyScore = 0.0;
            return;
        }

        int height = channel.length;
        int width = channel[0].length;
        int totalPixels = height * width;

        int[] pixels = new int[totalPixels];
        int idx = 0;
        for (int r = 0; r < height; r++) {
            for (int c = 0; c < width; c++) {
                pixels[idx++] = channel[r][c];
            }
        }

        // ---------------------------------------------------------------------
        // 1. Sequential 1D raster window scan + fine origin prefix probe
        // ---------------------------------------------------------------------
        int numWindows = totalPixels / this.windowSize;
        int seqRun = 0;
        double estSeqPixels = 0.0;

        if (numWindows >= 2) {
            double[] flipRates = new double[numWindows];
            double[] zeroPcts = new double[numWindows];
            double[] pValues = new double[numWindows];
            int[] validPairsArr = new int[numWindows];
            double[] localSpaArr = new double[numWindows];

            for (int w = 0; w < numWindows; w++) {
                int start = w * this.windowSize;
                int end = start + this.windowSize;
                WindowMetrics m = computeRasterSliceMetrics(pixels, start, end, width);
                zeroPcts[w] = m.zeroPct;
                flipRates[w] = m.flipRate;
                pValues[w] = m.povPVal;
                validPairsArr[w] = m.validPairs;
                localSpaArr[w] = m.spa;
            }

            double tailFlipMedian = medianTail(flipRates, Math.max(1, numWindows / 2));
            double tailSpaMedian = medianTail(localSpaArr, Math.max(1, numWindows / 2));

            int scanLimit = numWindows - 1;
            for (int w = 0; w < scanLimit; w++) {
                boolean povStrong = validPairsArr[w] >= 10 && pValues[w] >= 0.95 && flipRates[w] >= 0.38;
                boolean spaElevated = localSpaArr[w] >= Math.max(0.58, tailSpaMedian + 0.40) && flipRates[w] >= 0.42;
                boolean flipElevated = localSpaArr[w] >= Math.max(0.45, tailSpaMedian + 0.30)
                        && flipRates[w] >= Math.max(0.42, tailFlipMedian + 0.18);
                if (povStrong || spaElevated || flipElevated) {
                    seqRun = w + 1;
                } else {
                    break;
                }
            }

            if (seqRun > 0 && seqRun < numWindows) {
                boolean anyPovConfirmed = false;
                for (int w = 0; w < seqRun; w++) {
                    if (validPairsArr[w] >= 10 && pValues[w] >= 0.95 && flipRates[w] >= 0.38) {
                        anyPovConfirmed = true;
                        break;
                    }
                }
                double nextSpa = localSpaArr[seqRun];
                double nextFlip = flipRates[seqRun];
                boolean clearDrop = (localSpaArr[seqRun - 1] - nextSpa >= 0.35)
                        || (flipRates[seqRun - 1] - nextFlip >= 0.18 && localSpaArr[seqRun - 1] - nextSpa >= 0.25);
                if (!anyPovConfirmed && !clearDrop) {
                    seqRun = 0;
                }
            } else if (seqRun >= numWindows - 1) {
                boolean povConfirmed = validPairsArr[0] >= 10 && pValues[0] >= 0.95 && flipRates[0] >= 0.38;
                if (!povConfirmed) {
                    seqRun = 0;
                }
            }

            if (seqRun > 0) {
                estSeqPixels = (double) seqRun * this.windowSize;
            } else if (totalPixels >= 1024) {
                // Fine-grained origin prefix probe (128 & 256 px) for tiny sequential payloads
                int[] fineSizes = {128, 256};
                for (int fSize : fineSizes) {
                    if (fSize * 4 >= totalPixels) continue;
                    WindowMetrics head = computeRasterSliceMetrics(pixels, 0, fSize, width);
                    WindowMetrics next = computeRasterSliceMetrics(pixels, fSize, fSize * 2, width);
                    WindowMetrics follow = computeRasterSliceMetrics(pixels, fSize * 2, fSize * 4, width);

                    boolean quietFollow = follow.flipRate <= 0.06 && follow.spa <= 0.08;
                    boolean headSharpDrop = (head.flipRate - next.flipRate >= 0.18)
                            && (head.flipRate - follow.flipRate >= 0.30);
                    boolean headStrong = head.flipRate >= 0.35
                            && (head.spa >= 0.45 || (head.validPairs >= 8 && head.povPVal >= 0.90));
                    if (quietFollow && headSharpDrop && headStrong) {
                        seqRun = 1;
                        estSeqPixels = fSize;
                        break;
                    }
                }
            }

            for (int w = 0; w < numWindows; w++) {
                boolean isAnom = (w < seqRun);
                windowStatsList.add(new WindowStats(w, w * this.windowSize, this.windowSize,
                        0, 0, 0, 0,
                        zeroPcts[w], 100.0 - zeroPcts[w], flipRates[w], pValues[w],
                        localSpaArr[w], 0.0, isAnom));
            }
        }

        // ---------------------------------------------------------------------
        // 2. 2D Spatial Block Scan (whole-frame localization)
        // ---------------------------------------------------------------------
        int blockDim = chooseBlockDim(width, height);
        int blocksX = width / blockDim;
        int blocksY = height / blockDim;
        int totalBlocks = blocksX * blocksY;
        int spatialAnomCount = 0;
        double peakBlockScore = 0.0;

        if (totalBlocks >= 4) {
            double[] blockSpa = new double[totalBlocks];
            double[] blockRs = new double[totalBlocks];
            double[] blockPVal = new double[totalBlocks];
            int[] blockPairs = new int[totalBlocks];
            double[] blockFlip = new double[totalBlocks];
            double[] blockBit1Flip = new double[totalBlocks];
            double[] blockZeroPct = new double[totalBlocks];
            int[] blockX = new int[totalBlocks];
            int[] blockY = new int[totalBlocks];

            int bIdx = 0;
            for (int by = 0; by < blocksY; by++) {
                for (int bx = 0; bx < blocksX; bx++) {
                    int rx = bx * blockDim;
                    int ry = by * blockDim;
                    int[][] sub = new int[blockDim][blockDim];
                    int[] hist = new int[256];
                    int zeros = 0;
                    int flips = 0;
                    int bit1Flips = 0;
                    int pairs = 0;

                    for (int y = 0; y < blockDim; y++) {
                        for (int x = 0; x < blockDim; x++) {
                            int v = channel[ry + y][rx + x];
                            sub[y][x] = v;
                            hist[v]++;
                            if ((v & 1) == 0) zeros++;
                            if (x + 1 < blockDim) {
                                int vn = channel[ry + y][rx + x + 1];
                                pairs++;
                                if ((v & 1) != (vn & 1)) flips++;
                                if (((v >> 1) & 1) != ((vn >> 1) & 1)) bit1Flips++;
                            }
                            if (y + 1 < blockDim) {
                                int vn = channel[ry + y + 1][rx + x];
                                pairs++;
                                if ((v & 1) != (vn & 1)) flips++;
                                if (((v >> 1) & 1) != ((vn >> 1) & 1)) bit1Flips++;
                            }
                        }
                    }

                    PairsOfValuesAnalysis pov = new PairsOfValuesAnalysis(hist);
                    SamplePairAnalysis spa = new SamplePairAnalysis(sub);
                    RsAnalysis rs = new RsAnalysis(sub);

                    blockX[bIdx] = rx;
                    blockY[bIdx] = ry;
                    blockPVal[bIdx] = pov.getPValue();
                    blockPairs[bIdx] = pov.getIncludedPairs();
                    blockSpa[bIdx] = spa.getEstimatedPayloadRate();
                    blockRs[bIdx] = rs.getEstimatedPayloadRate();
                    blockFlip[bIdx] = (pairs > 0) ? (double) flips / pairs : 0.0;
                    blockBit1Flip[bIdx] = (pairs > 0) ? (double) bit1Flips / pairs : 0.0;
                    blockZeroPct[bIdx] = (zeros * 100.0) / (blockDim * blockDim);
                    bIdx++;
                }
            }

            double medSpa = median(blockSpa);
            double medRs = median(blockRs);
            double madSpa = mad(blockSpa, medSpa);
            double madRs = mad(blockRs, medRs);

            double bonferroniCutoff = 1.0 - Math.min(0.01, 0.05 / Math.max(1, totalBlocks));

            for (int i = 0; i < totalBlocks; i++) {
                // Smooth linear ramps can equalize PoV counts with near-zero horizontal flips;
                // require non-trivial LSB transition rate + structural support.
                boolean povOutlier = blockPairs[i] >= 16 && blockPVal[i] >= Math.max(0.999, bonferroniCutoff)
                        && blockFlip[i] >= 0.42 && blockSpa[i] >= 0.40 && blockRs[i] >= 0.30;
                // Additive multi-bit sensor/synthetic noise elevates bit1Flip alongside bit0Flip;
                // LSB steganography elevates bit0Flip noticeably above bit1Flip or equalizes PoV.
                boolean lsbExcessOverBit1 = (blockFlip[i] - blockBit1Flip[i] >= 0.15) || (blockPVal[i] >= 0.90);
                boolean estOutlier = lsbExcessOverBit1
                        && (blockSpa[i] - medSpa) >= Math.max(0.50, 5.5 * madSpa)
                        && (blockRs[i] - medRs) >= Math.max(0.45, 4.5 * madRs)
                        && blockSpa[i] >= 0.65 && blockRs[i] >= 0.50 && blockFlip[i] >= 0.44;
                boolean isAnom = povOutlier || estOutlier;
                if (isAnom) spatialAnomCount++;

                double score = Math.max(povOutlier ? blockPVal[i] : 0.0, 0.5 * (blockSpa[i] + blockRs[i]));
                if (score > peakBlockScore) peakBlockScore = score;

                blockStatsList.add(new WindowStats(
                        i, blockY[i] * width + blockX[i], blockDim * blockDim,
                        blockX[i], blockY[i], blockDim, blockDim,
                        blockZeroPct[i], 100.0 - blockZeroPct[i],
                        blockFlip[i], blockPVal[i], blockSpa[i], blockRs[i], isAnom));
            }
        }

        this.totalWindows = numWindows;
        this.anomalousWindows = seqRun;
        this.contiguousAnomalousFromStart = seqRun;
        this.estimatedSequentialPayloadPixels = estSeqPixels;
        this.anomalousSpatialBlocks = spatialAnomCount;
        this.maxBlockAnomalyScore = peakBlockScore;
        this.localizedAnomalyDetected = (seqRun >= 1) || (spatialAnomCount >= 1);
    }

    private static class WindowMetrics {
        double zeroPct;
        double flipRate;
        double povPVal;
        int validPairs;
        double spa;
    }

    private static WindowMetrics computeRasterSliceMetrics(int[] pixels, int start, int end, int width) {
        WindowMetrics m = new WindowMetrics();
        int len = end - start;
        if (len <= 0) return m;

        int zeros = 0;
        int bitFlips = 0;
        int flipPairs = 0;
        int[] localHistogram = new int[256];
        long x = 0, y = 0, z = 0, wCnt = 0;

        for (int i = start; i < end; i++) {
            int val = pixels[i];
            localHistogram[val]++;
            if ((val & 1) == 0) zeros++;

            if (i + 1 < end && (i % width) != (width - 1)) {
                int u = val;
                int v = pixels[i + 1];
                flipPairs++;
                if ((u & 1) != (v & 1)) bitFlips++;

                if ((u < v && (v & 1) == 0) || (u > v && (v & 1) == 1)) x++;
                if ((u < v && (v & 1) == 1) || (u > v && (v & 1) == 0)) y++;
                if ((u >> 1) == (v >> 1)) {
                    if (u == v) z++; else wCnt++;
                }
            }
        }

        m.zeroPct = (zeros * 100.0) / len;
        m.flipRate = (flipPairs > 0) ? (double) bitFlips / flipPairs : 0.0;
        PairsOfValuesAnalysis localPoV = new PairsOfValuesAnalysis(localHistogram);
        m.povPVal = localPoV.getPValue();
        m.validPairs = localPoV.getIncludedPairs();
        m.spa = solveMiniSpa(x, y, z, wCnt);
        return m;
    }

    private static int chooseBlockDim(int width, int height) {
        int minDim = Math.min(width, height);
        if (minDim >= 512) return 64;
        if (minDim >= 128) return 32;
        if (minDim >= 64) return 16;
        return Math.max(8, minDim);
    }

    private static double solveMiniSpa(long x, long y, long z, long w) {
        long wz = w + z;
        if (wz == 0) return 0.0;
        double a = 0.5 * wz;
        double b = -((double) z + y - x);
        double c = (double) (y - x);
        double disc = b * b - 4.0 * a * c;
        if (disc < 0) {
            if (c > 0.0 && b < 0.0 && c > 0.1 * a) {
                return Math.min(1.0, Math.max(0.0, -b / (2.0 * a)));
            }
            return 0.0;
        }
        double sqrtD = Math.sqrt(disc);
        double r2 = (-b - sqrtD) / (2.0 * a);
        double r1 = (-b + sqrtD) / (2.0 * a);
        double p = (r2 >= -0.05 && r2 <= 1.05) ? r2 : r1;
        if (Double.isNaN(p) || p < 0.0) return 0.0;
        return Math.min(1.0, p);
    }

    private static double medianTail(double[] arr, int startIdx) {
        if (startIdx >= arr.length) return 0.0;
        double[] slice = Arrays.copyOfRange(arr, startIdx, arr.length);
        Arrays.sort(slice);
        return slice[slice.length / 2];
    }

    private static double median(double[] arr) {
        if (arr.length == 0) return 0.0;
        double[] copy = arr.clone();
        Arrays.sort(copy);
        int mid = copy.length / 2;
        return (copy.length % 2 == 0) ? 0.5 * (copy[mid - 1] + copy[mid]) : copy[mid];
    }

    private static double mad(double[] arr, double med) {
        if (arr.length == 0) return 0.0;
        double[] dev = new double[arr.length];
        for (int i = 0; i < arr.length; i++) {
            dev[i] = Math.abs(arr[i] - med);
        }
        return median(dev);
    }

    public int getWindowSize() { return windowSize; }
    public List<WindowStats> getWindowStatsList() { return windowStatsList; }
    public List<WindowStats> getBlockStatsList() { return blockStatsList; }
    public int getTotalWindows() { return totalWindows; }
    public int getAnomalousWindows() { return anomalousWindows; }
    public int getContiguousAnomalousFromStart() { return contiguousAnomalousFromStart; }
    public double getEstimatedSequentialPayloadPixels() { return estimatedSequentialPayloadPixels; }
    public boolean isLocalizedAnomalyDetected() { return localizedAnomalyDetected; }
    public int getAnomalousSpatialBlocks() { return anomalousSpatialBlocks; }
    public double getMaxBlockAnomalyScore() { return maxBlockAnomalyScore; }

    @Override
    public String toString() {
        return String.format(
                "Windowed Analysis: %d sequential origin window(s), %d anomalous 2D spatial block(s) (localized=%b)",
                contiguousAnomalousFromStart, anomalousSpatialBlocks, localizedAnomalyDetected);
    }
}
