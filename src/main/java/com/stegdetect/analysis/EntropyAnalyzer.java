package com.stegdetect.analysis;

import com.stegdetect.model.EntropyResult;

import java.awt.image.BufferedImage;

/**
 * Performs Shannon entropy analysis on image pixel intensities and LSB bit-planes.
 *
 * Shannon Entropy Formula:
 *   H = -sum p(x) * log2(p(x))
 */
public class EntropyAnalyzer {

    /**
     * Performs full entropy analysis on an image.
     *
     * @param image the BufferedImage to analyze
     * @return EntropyResult with per-channel, grayscale, and LSB plane entropy values
     */
    public EntropyResult analyze(BufferedImage image) {
        int width = image.getWidth();
        int height = image.getHeight();
        int totalPixels = width * height;

        int[] grayFreq = new int[256];
        int[] redFreq = new int[256];
        int[] greenFreq = new int[256];
        int[] blueFreq = new int[256];

        long redLsbOnes = 0;
        long greenLsbOnes = 0;
        long blueLsbOnes = 0;

        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                int rgb = image.getRGB(x, y);

                int red = (rgb >> 16) & 0xFF;
                int green = (rgb >> 8) & 0xFF;
                int blue = rgb & 0xFF;

                int gray = (int) Math.min(255, Math.max(0, Math.round(0.299 * red + 0.587 * green + 0.114 * blue)));

                grayFreq[gray]++;
                redFreq[red]++;
                greenFreq[green]++;
                blueFreq[blue]++;

                if ((red & 1) == 1) redLsbOnes++;
                if ((green & 1) == 1) greenLsbOnes++;
                if ((blue & 1) == 1) blueLsbOnes++;
            }
        }

        double grayEntropy = calculateShannonEntropy(grayFreq, totalPixels);
        double redEntropy = calculateShannonEntropy(redFreq, totalPixels);
        double greenEntropy = calculateShannonEntropy(greenFreq, totalPixels);
        double blueEntropy = calculateShannonEntropy(blueFreq, totalPixels);

        double redLsbH = binaryEntropy(redLsbOnes, totalPixels);
        double greenLsbH = binaryEntropy(greenLsbOnes, totalPixels);
        double blueLsbH = binaryEntropy(blueLsbOnes, totalPixels);

        return new EntropyResult(grayEntropy, redEntropy, greenEntropy, blueEntropy,
                redLsbH, greenLsbH, blueLsbH);
    }

    public static double binaryEntropy(long ones, long total) {
        if (total <= 0 || ones <= 0 || ones >= total) return 0.0;
        double p1 = (double) ones / total;
        double p0 = 1.0 - p1;
        double log2 = Math.log(2.0);
        return -(p1 * (Math.log(p1) / log2) + p0 * (Math.log(p0) / log2));
    }

    public static double calculateShannonEntropy(int[] frequencies, int totalPixels) {
        if (totalPixels == 0) return 0.0;

        double entropy = 0.0;
        double logBase2 = Math.log(2.0);

        for (int freq : frequencies) {
            if (freq > 0) {
                double probability = (double) freq / totalPixels;
                entropy -= probability * (Math.log(probability) / logBase2);
            }
        }

        return entropy;
    }
}
