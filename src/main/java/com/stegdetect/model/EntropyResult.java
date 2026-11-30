package com.stegdetect.model;

/**
 * Stores the results of Shannon entropy analysis on an image and its LSB planes.
 */
public class EntropyResult {

    private final double grayscaleEntropy;
    private final double redChannelEntropy;
    private final double greenChannelEntropy;
    private final double blueChannelEntropy;
    private final double overallEntropy;
    private final double redLsbEntropy;
    private final double greenLsbEntropy;
    private final double blueLsbEntropy;

    public EntropyResult(double grayscaleEntropy, double redChannelEntropy,
                         double greenChannelEntropy, double blueChannelEntropy) {
        this(grayscaleEntropy, redChannelEntropy, greenChannelEntropy, blueChannelEntropy, 0.0, 0.0, 0.0);
    }

    public EntropyResult(double grayscaleEntropy, double redChannelEntropy,
                         double greenChannelEntropy, double blueChannelEntropy,
                         double redLsbEntropy, double greenLsbEntropy, double blueLsbEntropy) {
        this.grayscaleEntropy = grayscaleEntropy;
        this.redChannelEntropy = redChannelEntropy;
        this.greenChannelEntropy = greenChannelEntropy;
        this.blueChannelEntropy = blueChannelEntropy;
        this.overallEntropy = (redChannelEntropy + greenChannelEntropy + blueChannelEntropy) / 3.0;
        this.redLsbEntropy = redLsbEntropy;
        this.greenLsbEntropy = greenLsbEntropy;
        this.blueLsbEntropy = blueLsbEntropy;
    }

    public double getGrayscaleEntropy() { return grayscaleEntropy; }
    public double getRedChannelEntropy() { return redChannelEntropy; }
    public double getGreenChannelEntropy() { return greenChannelEntropy; }
    public double getBlueChannelEntropy() { return blueChannelEntropy; }
    public double getOverallEntropy() { return overallEntropy; }
    public double getRedLsbEntropy() { return redLsbEntropy; }
    public double getGreenLsbEntropy() { return greenLsbEntropy; }
    public double getBlueLsbEntropy() { return blueLsbEntropy; }

    public String getInterpretation() {
        if (grayscaleEntropy < 3.0) {
            return "Low entropy — image has limited complexity (e.g., simple graphics or solid colors).";
        } else if (grayscaleEntropy < 5.0) {
            return "Moderate entropy — image has moderate complexity.";
        } else if (grayscaleEntropy < 7.0) {
            return "Moderately high entropy — typical of natural photographs and detailed images.";
        } else if (grayscaleEntropy < 7.8) {
            return "High entropy — image contains complex or highly detailed content. "
                    + "This is common in natural photographs and does not by itself indicate steganography.";
        } else {
            return "Very high entropy — image data is close to maximum randomness. "
                    + "While this can occur in encrypted or steganographic data, "
                    + "it can also result from noisy images or complex scenes. "
                    + "Further analysis is recommended.";
        }
    }

    @Override
    public String toString() {
        return String.format(
                "Entropy Analysis:\n"
                        + "  Grayscale Entropy : %.4f bits/pixel\n"
                        + "  Red Channel       : %.4f bits/pixel (LSB: %.4f)\n"
                        + "  Green Channel     : %.4f bits/pixel (LSB: %.4f)\n"
                        + "  Blue Channel      : %.4f bits/pixel (LSB: %.4f)\n"
                        + "  Overall (RGB avg) : %.4f bits/pixel\n"
                        + "  Maximum possible  : 8.0000 bits/pixel\n"
                        + "  Interpretation    : %s",
                grayscaleEntropy, redChannelEntropy, redLsbEntropy,
                greenChannelEntropy, greenLsbEntropy,
                blueChannelEntropy, blueLsbEntropy,
                overallEntropy, getInterpretation()
        );
    }
}
