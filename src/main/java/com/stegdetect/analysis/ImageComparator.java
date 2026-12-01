package com.stegdetect.analysis;

import com.stegdetect.evidence.EvidenceHandler;
import com.stegdetect.model.ComparisonResult;
import com.stegdetect.model.ComparisonResult.SuspiciousRegion;
import com.stegdetect.util.HashUtil;

import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.Iterator;
import java.util.Locale;

/**
 * Known-cover forensic image comparator.
 *
 * Distinct from blind steganalysis: requires both an original reference cover and a suspect
 * image, measuring exact pixel/RGB/LSB deltas, bit-plane changes, PSNR, suspicious region
 * coordinates, and producing visual difference maps.
 */
public class ImageComparator {

    public ComparisonResult compare(Path originalPath, Path suspectPath, Path outputDir) throws IOException {
        ComparisonResult res = new ComparisonResult();
        res.setOriginalPath(originalPath.toAbsolutePath().toString());
        res.setSuspectPath(suspectPath.toAbsolutePath().toString());

        validateSafeImage(originalPath);
        validateSafeImage(suspectPath);

        String origHash = HashUtil.computeSha256(originalPath);
        String suspHash = HashUtil.computeSha256(suspectPath);
        res.setOriginalSha256(origHash);
        res.setSuspectSha256(suspHash);
        res.setIdenticalBytes(origHash.equalsIgnoreCase(suspHash));

        BufferedImage orig = ImageIO.read(originalPath.toFile());
        BufferedImage susp = ImageIO.read(suspectPath.toFile());
        if (orig == null) throw new IOException("Could not decode original image: " + originalPath);
        if (susp == null) throw new IOException("Could not decode suspect image: " + suspectPath);

        int w = orig.getWidth();
        int h = orig.getHeight();
        res.setWidth(w);
        res.setHeight(h);
        res.setSuspectWidth(susp.getWidth());
        res.setSuspectHeight(susp.getHeight());
        res.setTotalPixels((long) w * h);

        if (w != susp.getWidth() || h != susp.getHeight()) {
            res.setDimensionMismatch(true);
            if (outputDir != null) {
                Files.createDirectories(outputDir);
                writeComparisonReport(res, outputDir);
            }
            return res;
        }

        BufferedImage diffMap = (outputDir != null) ? new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB) : null;
        BufferedImage lsbDiffMap = (outputDir != null) ? new BufferedImage(w, h, BufferedImage.TYPE_INT_RGB) : null;

        long changedPixels = 0;
        long rLsbDiff = 0, gLsbDiff = 0, bLsbDiff = 0;
        long pmOne = 0, gtOne = 0;
        long sumAbs = 0;
        long sumSq = 0;
        int maxDelta = 0;

        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                int rgb1 = orig.getRGB(x, y);
                int rgb2 = susp.getRGB(x, y);

                int r1 = (rgb1 >> 16) & 0xFF, g1 = (rgb1 >> 8) & 0xFF, b1 = rgb1 & 0xFF;
                int r2 = (rgb2 >> 16) & 0xFF, g2 = (rgb2 >> 8) & 0xFF, b2 = rgb2 & 0xFF;

                int dr = Math.abs(r1 - r2);
                int dg = Math.abs(g1 - g2);
                int db = Math.abs(b1 - b2);

                if (dr > 0 || dg > 0 || db > 0) {
                    changedPixels++;
                }

                int[] deltas = {dr, dg, db};
                int[] v1 = {r1, g1, b1};
                int[] v2 = {r2, g2, b2};
                for (int c = 0; c < 3; c++) {
                    int d = deltas[c];
                    sumAbs += d;
                    sumSq += (long) d * d;
                    if (d > maxDelta) maxDelta = d;
                    if (d == 1) pmOne++;
                    else if (d > 1) gtOne++;

                    int xor = v1[c] ^ v2[c];
                    for (int bit = 0; bit < 8; bit++) {
                        if (((xor >> bit) & 1) == 1) {
                            res.getBitPlaneChangedCounts()[bit]++;
                        }
                    }
                }

                int rl = (r1 ^ r2) & 1;
                int gl = (g1 ^ g2) & 1;
                int bl = (b1 ^ b2) & 1;
                rLsbDiff += rl;
                gLsbDiff += gl;
                bLsbDiff += bl;

                if (diffMap != null) {
                    int ampR = Math.min(255, dr * 40);
                    int ampG = Math.min(255, dg * 40);
                    int ampB = Math.min(255, db * 40);
                    diffMap.setRGB(x, y, (ampR << 16) | (ampG << 8) | ampB);
                }
                if (lsbDiffMap != null) {
                    lsbDiffMap.setRGB(x, y, ((rl * 255) << 16) | ((gl * 255) << 8) | (bl * 255));
                }
            }
        }

        long totalSamples = (long) w * h * 3L;
        res.setChangedPixels(changedPixels);
        res.setChangedPixelPercent(res.getTotalPixels() > 0 ? (changedPixels * 100.0) / res.getTotalPixels() : 0.0);
        res.setChangedRedLsbs(rLsbDiff);
        res.setChangedGreenLsbs(gLsbDiff);
        res.setChangedBlueLsbs(bLsbDiff);
        long totalLsbChanges = rLsbDiff + gLsbDiff + bLsbDiff;
        res.setChangedLsbPercent(totalSamples > 0 ? (totalLsbChanges * 100.0) / totalSamples : 0.0);
        res.setPlusMinusOneChanges(pmOne);
        res.setLargerThanOneChanges(gtOne);
        res.setMaxAbsDelta(maxDelta);

        double mae = totalSamples > 0 ? (double) sumAbs / totalSamples : 0.0;
        double mse = totalSamples > 0 ? (double) sumSq / totalSamples : 0.0;
        res.setMae(mae);
        res.setPsnrDb(mse > 0 ? 10.0 * Math.log10((255.0 * 255.0) / mse) : Double.POSITIVE_INFINITY);

        // Identify suspicious localized regions on a 32x32 grid
        int blockSize = (Math.min(w, h) >= 128) ? 32 : 16;
        for (int ry = 0; ry < h; ry += blockSize) {
            for (int rx = 0; rx < w; rx += blockSize) {
                int bw = Math.min(blockSize, w - rx);
                int bh = Math.min(blockSize, h - ry);
                long blkLsb = 0;
                int blkMaxD = 0;
                for (int y = ry; y < ry + bh; y++) {
                    for (int x = rx; x < rx + bw; x++) {
                        int rgb1 = orig.getRGB(x, y);
                        int rgb2 = susp.getRGB(x, y);
                        int r1 = (rgb1 >> 16) & 0xFF, g1 = (rgb1 >> 8) & 0xFF, b1 = rgb1 & 0xFF;
                        int r2 = (rgb2 >> 16) & 0xFF, g2 = (rgb2 >> 8) & 0xFF, b2 = rgb2 & 0xFF;
                        blkLsb += ((r1 ^ r2) & 1) + ((g1 ^ g2) & 1) + ((b1 ^ b2) & 1);
                        blkMaxD = Math.max(blkMaxD, Math.max(Math.abs(r1 - r2), Math.max(Math.abs(g1 - g2), Math.abs(b1 - b2))));
                    }
                }
                if (blkLsb > 0 || blkMaxD > 0) {
                    double pct = (blkLsb * 100.0) / ((long) bw * bh * 3L);
                    res.getSuspiciousRegions().add(new SuspiciousRegion(rx, ry, bw, bh, blkLsb, pct, blkMaxD));
                }
            }
        }
        res.getSuspiciousRegions().sort(Comparator.comparingLong(SuspiciousRegion::getChangedLsbs).reversed());

        if (outputDir != null) {
            Files.createDirectories(outputDir);
            Path dmPath = outputDir.resolve("diff_map.png");
            Path ldmPath = outputDir.resolve("lsb_diff_map.png");
            ImageIO.write(diffMap, "PNG", dmPath.toFile());
            ImageIO.write(lsbDiffMap, "PNG", ldmPath.toFile());
            res.setDiffMapPath(dmPath);
            res.setLsbDiffMapPath(ldmPath);
            writeComparisonReport(res, outputDir);
        }

        return res;
    }

    private void writeComparisonReport(ComparisonResult res, Path outputDir) throws IOException {
        StringBuilder txt = new StringBuilder();
        txt.append("========================================================================\n");
        txt.append("              STEGDETECT KNOWN-COVER IMAGE COMPARISON REPORT\n");
        txt.append("========================================================================\n");
        txt.append("Original Image      : ").append(res.getOriginalPath()).append("\n");
        txt.append("Original SHA-256    : ").append(res.getOriginalSha256()).append("\n");
        txt.append("Suspect Image       : ").append(res.getSuspectPath()).append("\n");
        txt.append("Suspect SHA-256     : ").append(res.getSuspectSha256()).append("\n");
        txt.append("Exact File Match    : ").append(res.isIdenticalBytes()).append("\n");
        if (res.isDimensionMismatch()) {
            txt.append(String.format(Locale.ROOT, "DIMENSION MISMATCH  : %dx%d vs %dx%d%n",
                    res.getWidth(), res.getHeight(), res.getSuspectWidth(), res.getSuspectHeight()));
        } else {
            txt.append(String.format(Locale.ROOT, "Dimensions          : %dx%d (%,d pixels)%n",
                    res.getWidth(), res.getHeight(), res.getTotalPixels()));
            txt.append(String.format(Locale.ROOT, "Changed Pixels      : %,d (%.4f%%)%n",
                    res.getChangedPixels(), res.getChangedPixelPercent()));
            txt.append(String.format(Locale.ROOT, "Changed LSBs (RGB)  : R=%,d, G=%,d, B=%,d (%.4f%% of samples)%n",
                    res.getChangedRedLsbs(), res.getChangedGreenLsbs(), res.getChangedBlueLsbs(), res.getChangedLsbPercent()));
            txt.append(String.format(Locale.ROOT, "Delta Magnitude     : +/-1 changes=%,d | >1 changes=%,d | maxDelta=%d%n",
                    res.getPlusMinusOneChanges(), res.getLargerThanOneChanges(), res.getMaxAbsDelta()));
            txt.append(String.format(Locale.ROOT, "MAE / PSNR          : MAE=%.6f | PSNR=%s dB%n",
                    res.getMae(), Double.isInfinite(res.getPsnrDb()) ? "INF" : String.format(Locale.ROOT, "%.2f", res.getPsnrDb())));
            txt.append("\nBit-Plane Changes (0=LSB .. 7=MSB):\n");
            for (int b = 0; b < 8; b++) {
                txt.append(String.format(Locale.ROOT, "  Plane %d: %,d channel samples modified%n",
                        b, res.getBitPlaneChangedCounts()[b]));
            }
            txt.append("\nTop Modified Spatial Regions (up to 10):\n");
            int limit = Math.min(10, res.getSuspiciousRegions().size());
            for (int i = 0; i < limit; i++) {
                SuspiciousRegion r = res.getSuspiciousRegions().get(i);
                txt.append(String.format(Locale.ROOT, "  (%4d, %4d) %dx%d : %,d LSBs modified (%.2f%%), maxDelta=%d%n",
                        r.getX(), r.getY(), r.getWidth(), r.getHeight(),
                        r.getChangedLsbs(), r.getChangedLsbPercent(), r.getMaxChannelDelta()));
            }
        }
        Files.writeString(outputDir.resolve("comparison_report.txt"), txt.toString());

        StringBuilder json = new StringBuilder();
        json.append("{\n");
        json.append("  \"originalSha256\": \"").append(escapeJson(res.getOriginalSha256())).append("\",\n");
        json.append("  \"suspectSha256\": \"").append(escapeJson(res.getSuspectSha256())).append("\",\n");
        json.append("  \"identicalBytes\": ").append(res.isIdenticalBytes()).append(",\n");
        json.append("  \"dimensionMismatch\": ").append(res.isDimensionMismatch()).append(",\n");
        json.append("  \"originalWidth\": ").append(res.getWidth()).append(",\n");
        json.append("  \"originalHeight\": ").append(res.getHeight()).append(",\n");
        json.append("  \"suspectWidth\": ").append(res.getSuspectWidth()).append(",\n");
        json.append("  \"suspectHeight\": ").append(res.getSuspectHeight()).append(",\n");
        json.append("  \"changedPixels\": ").append(res.getChangedPixels()).append(",\n");
        json.append(String.format(Locale.ROOT, "  \"changedPixelPercent\": %.6f,\n", res.getChangedPixelPercent()));
        json.append(String.format(Locale.ROOT, "  \"changedLsbPercent\": %.6f,\n", res.getChangedLsbPercent()));
        json.append("  \"plusMinusOneChanges\": ").append(res.getPlusMinusOneChanges()).append(",\n");
        json.append("  \"largerThanOneChanges\": ").append(res.getLargerThanOneChanges()).append(",\n");
        json.append("  \"maxAbsDelta\": ").append(res.getMaxAbsDelta()).append(",\n");
        json.append(String.format(Locale.ROOT, "  \"mae\": %.6f,\n", res.getMae()));
        json.append("  \"psnrDb\": ").append(Double.isInfinite(res.getPsnrDb()) || Double.isNaN(res.getPsnrDb())
                ? "null" : String.format(Locale.ROOT, "%.4f", res.getPsnrDb())).append(",\n");
        json.append("  \"suspiciousRegionCount\": ").append(res.getSuspiciousRegions().size()).append("\n");
        json.append("}\n");
        Files.writeString(outputDir.resolve("comparison_summary.json"), json.toString());
    }

    private static void validateSafeImage(Path path) throws IOException {
        if (!Files.isRegularFile(path)) {
            throw new IOException("Image path does not exist or is not a regular file: " + path);
        }
        long size = Files.size(path);
        if (size <= 0 || size > EvidenceHandler.MAX_FILE_SIZE_BYTES) {
            throw new IOException("Image file size out of safe bounds (" + size + " bytes): " + path);
        }
        try (ImageInputStream iis = ImageIO.createImageInputStream(path.toFile())) {
            if (iis == null) throw new IOException("Unreadable image stream: " + path);
            Iterator<ImageReader> readers = ImageIO.getImageReaders(iis);
            if (!readers.hasNext()) throw new IOException("Unsupported or unrecognized image format: " + path);
            ImageReader reader = readers.next();
            try {
                reader.setInput(iis, true, true);
                int w = reader.getWidth(0);
                int h = reader.getHeight(0);
                long pixels = (long) w * h;
                if (w <= 0 || h <= 0 || w > EvidenceHandler.MAX_DIMENSION || h > EvidenceHandler.MAX_DIMENSION
                        || pixels > EvidenceHandler.MAX_IMAGE_PIXELS) {
                    throw new IOException("Image dimensions out of safe bounds: " + w + "x" + h);
                }
            } finally {
                reader.dispose();
            }
        }
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        StringBuilder out = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\' -> out.append("\\\\");
                case '"' -> out.append("\\\"");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                default -> {
                    if (c < 0x20) out.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    else out.append(c);
                }
            }
        }
        return out.toString();
    }
}
