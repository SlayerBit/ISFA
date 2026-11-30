package com.stegdetect.reporting;

import javax.imageio.ImageIO;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Path;

/**
 * Generates an intensity histogram visualization image (histogram.png).
 * Plots RGB channel and luminance distributions with axes, gridlines, and legend.
 */
public class HistogramGenerator {

    private static final int WIDTH = 800;
    private static final int HEIGHT = 450;
    private static final int MARGIN_LEFT = 60;
    private static final int MARGIN_RIGHT = 30;
    private static final int MARGIN_TOP = 40;
    private static final int MARGIN_BOTTOM = 60;

    /**
     * Renders and saves the histogram plot.
     *
     * @param redHist red channel histogram (256 bins)
     * @param greenHist green channel histogram (256 bins)
     * @param blueHist blue channel histogram (256 bins)
     * @param grayHist grayscale/luminance histogram (256 bins)
     * @param outputDir directory to save histogram.png
     * @return Path to generated histogram.png
     * @throws IOException if saving fails
     */
    public Path generateHistogramImage(int[] redHist, int[] greenHist, int[] blueHist,
                                       int[] grayHist, Path outputDir) throws IOException {
        BufferedImage image = new BufferedImage(WIDTH, HEIGHT, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = image.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

        // Background
        g.setColor(new Color(248, 249, 250));
        g.fillRect(0, 0, WIDTH, HEIGHT);

        int plotWidth = WIDTH - MARGIN_LEFT - MARGIN_RIGHT;
        int plotHeight = HEIGHT - MARGIN_TOP - MARGIN_BOTTOM;

        // Find max frequency for Y scaling
        int maxVal = 1;
        for (int i = 0; i < 256; i++) {
            if (redHist[i] > maxVal) maxVal = redHist[i];
            if (greenHist[i] > maxVal) maxVal = greenHist[i];
            if (blueHist[i] > maxVal) maxVal = blueHist[i];
            if (grayHist != null && grayHist[i] > maxVal) maxVal = grayHist[i];
        }

        // Plot area background
        g.setColor(Color.WHITE);
        g.fillRect(MARGIN_LEFT, MARGIN_TOP, plotWidth, plotHeight);
        g.setColor(new Color(222, 226, 230));
        g.drawRect(MARGIN_LEFT, MARGIN_TOP, plotWidth, plotHeight);

        // Gridlines
        g.setColor(new Color(240, 242, 245));
        for (int yStep = 1; yStep <= 4; yStep++) {
            int y = MARGIN_TOP + plotHeight - (plotHeight * yStep / 4);
            g.drawLine(MARGIN_LEFT, y, MARGIN_LEFT + plotWidth, y);
        }
        for (int xStep = 64; xStep < 256; xStep += 64) {
            int x = MARGIN_LEFT + (plotWidth * xStep / 255);
            g.drawLine(x, MARGIN_TOP, x, MARGIN_TOP + plotHeight);
        }

        // Plot channel curves
        if (grayHist != null) {
            drawChannelCurve(g, grayHist, maxVal, plotWidth, plotHeight, new Color(108, 117, 125, 180), 1.5f);
        }
        drawChannelCurve(g, redHist, maxVal, plotWidth, plotHeight, new Color(220, 53, 69, 200), 1.8f);
        drawChannelCurve(g, greenHist, maxVal, plotWidth, plotHeight, new Color(40, 167, 69, 200), 1.8f);
        drawChannelCurve(g, blueHist, maxVal, plotWidth, plotHeight, new Color(0, 123, 255, 200), 1.8f);

        // Axes and Labels
        g.setColor(new Color(33, 37, 41));
        g.setFont(new Font("SansSerif", Font.BOLD, 14));
        g.drawString("Pixel Value Intensity Histogram", MARGIN_LEFT, MARGIN_TOP - 15);

        g.setFont(new Font("SansSerif", Font.PLAIN, 11));
        // X-axis ticks
        for (int xVal = 0; xVal <= 256; xVal += 64) {
            int tickVal = Math.min(255, xVal);
            int x = MARGIN_LEFT + (plotWidth * tickVal / 255);
            g.drawLine(x, MARGIN_TOP + plotHeight, x, MARGIN_TOP + plotHeight + 5);
            String label = String.valueOf(tickVal);
            int strW = g.getFontMetrics().stringWidth(label);
            g.drawString(label, x - strW / 2, MARGIN_TOP + plotHeight + 20);
        }
        g.drawString("Intensity Value (0 - 255)", MARGIN_LEFT + plotWidth / 2 - 60, MARGIN_TOP + plotHeight + 40);

        // Y-axis label
        g.drawString(String.format("Max: %,d", maxVal), MARGIN_LEFT + 5, MARGIN_TOP + 15);

        // Legend
        int legX = WIDTH - MARGIN_RIGHT - 260;
        int legY = MARGIN_TOP - 18;
        drawLegendItem(g, legX, legY, "Red", new Color(220, 53, 69));
        drawLegendItem(g, legX + 60, legY, "Green", new Color(40, 167, 69));
        drawLegendItem(g, legX + 130, legY, "Blue", new Color(0, 123, 255));
        if (grayHist != null) {
            drawLegendItem(g, legX + 195, legY, "Gray", new Color(108, 117, 125));
        }

        g.dispose();

        Path histPath = outputDir.resolve("histogram.png");
        ImageIO.write(image, "PNG", histPath.toFile());
        return histPath;
    }

    private void drawChannelCurve(Graphics2D g, int[] hist, int maxVal, int plotWidth,
                                  int plotHeight, Color color, float strokeWidth) {
        g.setColor(color);
        g.setStroke(new BasicStroke(strokeWidth, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));

        int prevX = -1;
        int prevY = -1;

        for (int i = 0; i < 256; i++) {
            int x = MARGIN_LEFT + (plotWidth * i / 255);
            int y = MARGIN_TOP + plotHeight - (int) ((double) hist[i] / maxVal * plotHeight);

            if (prevX != -1) {
                g.drawLine(prevX, prevY, x, y);
            }
            prevX = x;
            prevY = y;
        }
    }

    private void drawLegendItem(Graphics2D g, int x, int y, String label, Color color) {
        g.setColor(color);
        g.fillRect(x, y - 9, 10, 10);
        g.setColor(new Color(73, 80, 87));
        g.setFont(new Font("SansSerif", Font.PLAIN, 11));
        g.drawString(label, x + 14, y);
    }
}

