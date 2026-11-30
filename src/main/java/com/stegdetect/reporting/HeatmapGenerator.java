package com.stegdetect.reporting;

import com.stegdetect.analysis.WindowedLsbAnalysis.WindowStats;
import com.stegdetect.model.LsbResult;

import javax.imageio.ImageIO;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

/**
 * Generates a spatial anomaly heatmap (anomaly_heatmap.png) from 2D block statistics.
 */
public class HeatmapGenerator {

    public Path generateHeatmap(int width, int height, LsbResult lsbResult, Path outputDir) throws IOException {
        BufferedImage heatmap = new BufferedImage(Math.max(64, width), Math.max(64, height), BufferedImage.TYPE_INT_RGB);
        Graphics2D g = heatmap.createGraphics();
        g.setColor(new Color(20, 28, 40));
        g.fillRect(0, 0, heatmap.getWidth(), heatmap.getHeight());

        if (lsbResult != null && lsbResult.getRedStats() != null
                && lsbResult.getRedStats().getWindowedAnalysis() != null) {
            List<WindowStats> blocks = lsbResult.getRedStats().getWindowedAnalysis().getBlockStatsList();
            List<WindowStats> gBlocks = lsbResult.getGreenStats() != null && lsbResult.getGreenStats().getWindowedAnalysis() != null
                    ? lsbResult.getGreenStats().getWindowedAnalysis().getBlockStatsList() : List.of();
            List<WindowStats> bBlocks = lsbResult.getBlueStats() != null && lsbResult.getBlueStats().getWindowedAnalysis() != null
                    ? lsbResult.getBlueStats().getWindowedAnalysis().getBlockStatsList() : List.of();

            for (int i = 0; i < blocks.size(); i++) {
                WindowStats rb = blocks.get(i);
                double score = Math.max(rb.getLocalSpaEstimate(), rb.getLocalRsEstimate());
                if (rb.getChiSquarePValue() >= 0.90) score = Math.max(score, rb.getChiSquarePValue());
                if (i < gBlocks.size()) {
                    WindowStats gb = gBlocks.get(i);
                    score = Math.max(score, Math.max(gb.getLocalSpaEstimate(), gb.getLocalRsEstimate()));
                }
                if (i < bBlocks.size()) {
                    WindowStats bb = bBlocks.get(i);
                    score = Math.max(score, Math.max(bb.getLocalSpaEstimate(), bb.getLocalRsEstimate()));
                }

                boolean anom = rb.isAnomalous()
                        || (i < gBlocks.size() && gBlocks.get(i).isAnomalous())
                        || (i < bBlocks.size() && bBlocks.get(i).isAnomalous());

                Color fill = colorForScore(Math.min(1.0, Math.max(0.0, score)));
                g.setColor(fill);
                g.fillRect(rb.getRegionX(), rb.getRegionY(), rb.getRegionWidth(), rb.getRegionHeight());

                g.setColor(anom ? Color.WHITE : new Color(40, 50, 65));
                g.setStroke(new BasicStroke(anom ? 2.0f : 0.8f));
                g.drawRect(rb.getRegionX(), rb.getRegionY(), rb.getRegionWidth(), rb.getRegionHeight());
            }
        }

        g.dispose();
        Path out = outputDir.resolve("anomaly_heatmap.png");
        ImageIO.write(heatmap, "PNG", out.toFile());
        return out;
    }

    private static Color colorForScore(double t) {
        // Blue (clean) -> Amber -> Red (anomalous)
        if (t < 0.5) {
            double u = t * 2.0;
            int r = (int) (24 + u * 220);
            int gr = (int) (60 + u * 120);
            int b = (int) (140 - u * 100);
            return new Color(clamp(r), clamp(gr), clamp(b));
        } else {
            double u = (t - 0.5) * 2.0;
            int r = (int) (244 - u * 20);
            int gr = (int) (180 - u * 145);
            int b = (int) (40 - u * 15);
            return new Color(clamp(r), clamp(gr), clamp(b));
        }
    }

    private static int clamp(int v) {
        return Math.max(0, Math.min(255, v));
    }
}
