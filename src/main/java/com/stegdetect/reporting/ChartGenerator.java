package com.stegdetect.reporting;

import javax.imageio.ImageIO;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

/**
 * Generates publication-grade Java2D PNG charts for benchmark payload sweeps and ROC curves.
 */
public class ChartGenerator {

    public static void generatePayloadSweepChart(List<String> bppLabels,
                                                 List<Double> seqRecalls,
                                                 List<Double> randRecalls,
                                                 List<Double> matchRecalls,
                                                 List<Double> spamAucs,
                                                 Path outPath) throws IOException {
        int W = 900, H = 500;
        int ml = 70, mr = 30, mt = 55, mb = 70;
        int pw = W - ml - mr, ph = H - mt - mb;

        BufferedImage img = new BufferedImage(W, H, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);

        g.setColor(new Color(248, 249, 250));
        g.fillRect(0, 0, W, H);
        g.setColor(Color.WHITE);
        g.fillRect(ml, mt, pw, ph);
        g.setColor(new Color(210, 215, 220));
        g.drawRect(ml, mt, pw, ph);

        // Grid & Y labels (0%..100%)
        g.setFont(new Font("SansSerif", Font.PLAIN, 11));
        for (int p = 0; p <= 100; p += 20) {
            int y = mt + ph - (ph * p / 100);
            g.setColor(new Color(235, 238, 242));
            g.drawLine(ml, y, ml + pw, y);
            g.setColor(new Color(60, 65, 70));
            g.drawString(p + "%", ml - 38, y + 4);
        }

        int n = bppLabels.size();
        if (n >= 2) {
            for (int i = 0; i < n; i++) {
                int x = ml + (pw * i) / (n - 1);
                g.setColor(new Color(235, 238, 242));
                g.drawLine(x, mt, x, mt + ph);
                g.setColor(new Color(60, 65, 70));
                String lbl = bppLabels.get(i);
                int sw = g.getFontMetrics().stringWidth(lbl);
                g.drawString(lbl, x - sw / 2, mt + ph + 20);
            }

            drawSeries(g, seqRecalls, ml, mt, pw, ph, new Color(220, 53, 69));
            drawSeries(g, randRecalls, ml, mt, pw, ph, new Color(0, 123, 255));
            drawSeries(g, matchRecalls, ml, mt, pw, ph, new Color(40, 167, 69));
            drawSeries(g, spamAucs, ml, mt, pw, ph, new Color(155, 89, 182));
        }

        g.setColor(new Color(30, 35, 40));
        g.setFont(new Font("SansSerif", Font.BOLD, 15));
        g.drawString("Tiny-Payload Detection Sensitivity & ROC-AUC Sweep (Real Photographs)", ml, 28);

        g.setFont(new Font("SansSerif", Font.PLAIN, 12));
        g.drawString("Embedded Payload Rate (bpp)", ml + pw / 2 - 80, H - 18);

        // Legend
        int lx = ml + 15, ly = mt + 18;
        drawLegend(g, lx, ly, "Sequential LSB (Rule Recall)", new Color(220, 53, 69));
        drawLegend(g, lx + 200, ly, "Randomized LSB (Rule Recall)", new Color(0, 123, 255));
        drawLegend(g, lx + 410, ly, "LSB Matching (SPAM+WS Recall)", new Color(40, 167, 69));
        drawLegend(g, lx + 630, ly, "SPAM Classifier AUC", new Color(155, 89, 182));

        g.dispose();
        ImageIO.write(img, "PNG", outPath.toFile());
    }

    private static void drawSeries(Graphics2D g, List<Double> vals, int ml, int mt, int pw, int ph, Color col) {
        if (vals == null || vals.size() < 2) return;
        g.setColor(col);
        g.setStroke(new BasicStroke(2.5f));
        int n = vals.size();
        int prevX = -1, prevY = -1;
        for (int i = 0; i < n; i++) {
            double v = Double.isNaN(vals.get(i)) ? 0.0 : Math.max(0.0, Math.min(1.0, vals.get(i)));
            int x = ml + (pw * i) / (n - 1);
            int y = mt + ph - (int) Math.round(v * ph);
            if (prevX != -1) g.drawLine(prevX, prevY, x, y);
            g.fillOval(x - 4, y - 4, 8, 8);
            prevX = x;
            prevY = y;
        }
    }

    private static void drawLegend(Graphics2D g, int x, int y, String text, Color c) {
        g.setColor(c);
        g.fillRect(x, y - 9, 12, 12);
        g.setColor(new Color(40, 45, 50));
        g.setFont(new Font("SansSerif", Font.PLAIN, 11));
        g.drawString(text, x + 16, y + 1);
    }

    public static String formatPctWithCi(double val, double[] ci) {
        return String.format(Locale.ROOT, "%.1f%% [%.1f%%, %.1f%%]",
                val * 100.0, ci[0] * 100.0, ci[1] * 100.0);
    }
}
