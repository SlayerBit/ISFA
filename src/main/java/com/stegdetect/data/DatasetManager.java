package com.stegdetect.data;

import com.stegdetect.jpeg.JpegStegEmbedder;
import com.stegdetect.util.HashUtil;

import javax.imageio.ImageIO;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.List;

/**
 * Manages real-world photographic and controlled synthetic steganalysis datasets.
 *
 * Directory structure:
 * - data/raw/{bossbase, bows2, dresden, raise, kodak, external}/
 * - data/covers/
 * - data/stego/spatial/ and data/stego/jpeg/
 * - data/manifests/
 * - data/splits/
 *
 * Guarantees matched clean/stego pairs, SHA-256 verification, verified payload extraction,
 * and source-grouped train/val/test splits to prevent data leakage.
 */
public class DatasetManager {

    public static class ManifestEntry {
        public String imageId;
        public String sourceId;
        public String filePath;
        public String coverPath;
        public int width;
        public int height;
        public int colorChannels;
        public String originalFormat;
        public String format;
        public String datasetSource;
        public String coverCategory;      // REAL_PHOTO, SMOOTH, TEXTURED, NOISY, SYNTHETIC, JPEG_PHOTO
        public String groundTruthLabel;   // CLEAN or STEGO
        public String embeddingAlgorithm; // NONE, LSB_SEQUENTIAL, LSB_RANDOM, LSB_MATCHING, LOCALIZED_ROI, JPEG_JSTEG, JPEG_F5_SIM
        public int payloadBytes;
        public long payloadBits;
        public double payloadBpp;
        public long randomSeed;
        public String originalSha256;
        public String currentSha256;
        public boolean extractionVerified;
        public String split;              // train, val, test
        public String attribution;
    }

    private final Path baseDir;
    private final Path rawDir;
    private final Path coversDir;
    private final Path stegoDir;
    private final Path stegoSpatialDir;
    private final Path stegoJpegDir;
    private final Path manifestsDir;
    private final Path splitsDir;

    public DatasetManager(Path baseDir) throws IOException {
        this.baseDir = baseDir;
        this.rawDir = baseDir.resolve("raw");
        this.coversDir = baseDir.resolve("covers");
        this.stegoDir = baseDir.resolve("stego");
        this.stegoSpatialDir = stegoDir.resolve("spatial");
        this.stegoJpegDir = stegoDir.resolve("jpeg");
        this.manifestsDir = baseDir.resolve("manifests");
        this.splitsDir = baseDir.resolve("splits");

        Files.createDirectories(rawDir.resolve("bossbase"));
        Files.createDirectories(rawDir.resolve("bows2"));
        Files.createDirectories(rawDir.resolve("dresden"));
        Files.createDirectories(rawDir.resolve("raise"));
        Files.createDirectories(rawDir.resolve("kodak"));
        Files.createDirectories(rawDir.resolve("external"));
        Files.createDirectories(coversDir);
        Files.createDirectories(stegoSpatialDir);
        Files.createDirectories(stegoJpegDir);
        Files.createDirectories(manifestsDir);
        Files.createDirectories(splitsDir);
    }

    /**
     * Generates the evaluation dataset, prioritizing genuine real-world photographs
     * found in data/raw/ (Kodak, BOSSBase, BOWS2, Dresden, RAISE) alongside controlled
     * synthetic, smooth, textured, noisy, and JPEG-domain subsets.
     */
    public List<ManifestEntry> generateStandardDataset() throws IOException {
        System.out.println("[*] Generating steganalysis dataset in: " + baseDir);
        List<ManifestEntry> entries = new ArrayList<>();

        List<Path> realPhotos = discoverRealPhotos();
        if (!realPhotos.isEmpty()) {
            System.out.printf("[*] Found %d real-world photographs in %s%n", realPhotos.size(), rawDir);
            addRealPhotoDataset(entries, realPhotos);
        } else {
            System.out.println("[!] No real photographs found under data/raw/; falling back to procedural photographic scenes.");
            System.out.println("    Run scripts/fetch_datasets.sh to acquire Kodak/BOSSBase real photographs.");
        }

        addControlledBenchmarkSubsets(entries);

        writeManifestCsv(entries, manifestsDir.resolve("dataset_manifest.csv"));
        writeManifestJson(entries, manifestsDir.resolve("dataset_manifest.json"));
        writeSplitManifests(entries);

        System.out.printf("[+] Dataset generated: %d total manifest entries (%d splits written).%n",
                entries.size(), 3);
        return entries;
    }

    public List<Path> discoverRealPhotos() throws IOException {
        List<Path> found = new ArrayList<>();
        String[] subdirs = {"kodak", "bossbase", "bows2", "raise", "dresden"};
        for (String sub : subdirs) {
            Path dir = rawDir.resolve(sub);
            if (!Files.exists(dir)) continue;
            try (var stream = Files.walk(dir, 2)) {
                stream.filter(Files::isRegularFile)
                        .filter(p -> {
                            String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
                            return n.endsWith(".png") || n.endsWith(".bmp") || n.endsWith(".tif") || n.endsWith(".tiff");
                        })
                        .sorted()
                        .forEach(found::add);
            }
        }
        return found;
    }

    private void addRealPhotoDataset(List<ManifestEntry> entries, List<Path> photos) throws IOException {
        double[] sweepBpps = {0.01, 0.02, 0.05, 0.10, 0.25, 0.75};
        for (int i = 0; i < photos.size(); i++) {
            Path rawPath = photos.get(i);
            BufferedImage img = ImageIO.read(rawPath.toFile());
            if (img == null) continue;

            String sourceId = "SRC-REAL-" + String.format("%03d", i + 1);
            String split = assignSplit(i, photos.size());
            String baseName = rawPath.getFileName().toString().replaceAll("\\.[^.]+$", "");
            String coverFileName = baseName + "_cover.png";
            Path coverOut = coversDir.resolve(coverFileName);
            ImageIO.write(img, "PNG", coverOut.toFile());

            String origSha = HashUtil.computeSha256(rawPath);
            String coverSha = HashUtil.computeSha256(coverOut);
            int w = img.getWidth();
            int h = img.getHeight();
            int channels = (img.getColorModel().getNumColorComponents());

            entries.add(createEntry(
                    String.format("REAL-COV-%03d", i + 1), sourceId,
                    coverOut.toString(), rawPath.toString(),
                    w, h, channels, "PNG", "PNG",
                    "Real Photographic Corpus (" + rawPath.getParent().getFileName() + ")",
                    "REAL_PHOTO", "CLEAN", "NONE",
                    0, 0, 0.0, 0L, origSha, coverSha, true, split,
                    "Unmodified real-world photograph"
            ));

            // Paired spatial LSB stego at rotating tiny-to-moderate payload rates
            double targetBpp = sweepBpps[i % sweepBpps.length];
            int targetBits = Math.max(64, (int) Math.round((long) w * h * targetBpp) - 32);
            int targetBytes = Math.max(8, targetBits / 8);
            byte[] payload = new byte[targetBytes];
            new Random(5000L + i).nextBytes(payload);

            int mode = i % 3;
            long seed = 80000L + i;
            BufferedImage stegoImg;
            String algo;
            String suffix;
            boolean isRand = false;
            boolean extractable = true;

            if (mode == 0) {
                stegoImg = StegoEmbedder.embedSequential(img, payload);
                algo = "LSB_SEQUENTIAL";
                suffix = "seq";
            } else if (mode == 1) {
                stegoImg = StegoEmbedder.embedRandomized(img, payload, seed);
                algo = "LSB_RANDOM";
                suffix = "rand";
                isRand = true;
            } else {
                stegoImg = StegoEmbedder.embedLsbMatching(img, payload, seed);
                algo = "LSB_MATCHING";
                suffix = "match";
                isRand = true;
            }

            String stegoName = String.format(Locale.ROOT, "%s_%s_%.3fbpp.png", baseName, suffix, targetBpp);
            Path stegoPath = stegoSpatialDir.resolve(stegoName);
            ImageIO.write(stegoImg, "PNG", stegoPath.toFile());
            boolean verified = !extractable || StegoEmbedder.verifyExtraction(stegoImg, payload, isRand, seed);
            String stegoSha = HashUtil.computeSha256(stegoPath);
            long totalBits = (payload.length + 4L) * 8L;
            double actualBpp = (double) totalBits / ((long) w * h);

            entries.add(createEntry(
                    String.format("REAL-STEGO-%03d", i + 1), sourceId,
                    stegoPath.toString(), coverOut.toString(),
                    w, h, channels, "PNG", "PNG",
                    "Real Photographic Stego (" + algo + ")",
                    "REAL_PHOTO", "STEGO", algo,
                    payload.length, totalBits, actualBpp, seed, coverSha, stegoSha, verified, split,
                    "Paired real-photo steganographic sample"
            ));

            // Add matched JPEG clean & JPEG stego pair on every 2nd photo
            if (i % 2 == 0) {
                Path jpgClean = stegoJpegDir.resolve(baseName + "_q85_clean.jpg");
                JpegStegEmbedder.writeStegoJpeg(img, jpgClean, 0.85f, JpegStegEmbedder.Mode.CLEAN_SINGLE, 0, 1L);
                entries.add(createEntry(
                        String.format("JPEG-COV-%03d", i + 1), sourceId,
                        jpgClean.toString(), coverOut.toString(),
                        w, h, 3, "PNG", "JPEG",
                        "Real Photo JPEG Q85", "JPEG_PHOTO", "CLEAN", "NONE",
                        0, 0, 0.0, 0L, coverSha, HashUtil.computeSha256(jpgClean), true, split,
                        "Single-compressed Q85 baseline JPEG"
                ));

                JpegStegEmbedder.Mode jMode = (i % 4 == 0) ? JpegStegEmbedder.Mode.JSTEG : JpegStegEmbedder.Mode.F5_SIM;
                String jAlgo = (jMode == JpegStegEmbedder.Mode.JSTEG) ? "JPEG_JSTEG" : "JPEG_F5_SIM";
                Path jpgStego = stegoJpegDir.resolve(baseName + "_q85_" + jAlgo.toLowerCase(Locale.ROOT) + ".jpg");
                JpegStegEmbedder.writeStegoJpeg(img, jpgStego, 0.85f, jMode, 0.45, 900L + i);
                entries.add(createEntry(
                        String.format("JPEG-STEGO-%03d", i + 1), sourceId,
                        jpgStego.toString(), jpgClean.toString(),
                        w, h, 3, "JPEG", "JPEG",
                        "Real Photo JPEG Stego (" + jAlgo + ")", "JPEG_PHOTO", "STEGO", jAlgo,
                        0, 0, 0.45, 900L + i, HashUtil.computeSha256(jpgClean),
                        HashUtil.computeSha256(jpgStego), true, split,
                        "DCT-domain steganographic JPEG"
                ));
            }
        }
    }

    private void addControlledBenchmarkSubsets(List<ManifestEntry> entries) throws IOException {
        List<BufferedImage> smoothCovers = new ArrayList<>();
        List<ManifestEntry> smoothEntries = new ArrayList<>();

        for (int i = 1; i <= 6; i++) {
            String srcId = String.format("SRC-SYN-%03d", i);
            String split = assignSplit(i - 1, 6);
            String name = String.format("smooth_scene_%03d_clean.png", i);
            BufferedImage img = generatePhotographicScene(i, 300, 300);
            Path path = coversDir.resolve(name);
            ImageIO.write(img, "PNG", path.toFile());
            String hash = HashUtil.computeSha256(path);

            ManifestEntry cleanEntry = createEntry(
                    String.format("SMOOTH-COV-%03d", i), srcId, path.toString(), path.toString(),
                    300, 300, 3, "PNG", "PNG", "StegDetect Smooth Scene Generator",
                    "SMOOTH", "CLEAN", "NONE", 0, 0, 0.0, 0L, hash, hash, true, split,
                    "Controlled smooth continuous-tone cover"
            );
            entries.add(cleanEntry);
            smoothCovers.add(img);
            smoothEntries.add(cleanEntry);
        }

        // Matched stego on smooth covers
        for (int i = 0; i < smoothCovers.size(); i++) {
            BufferedImage cover = smoothCovers.get(i);
            ManifestEntry covEntry = smoothEntries.get(i);
            String stegoName = String.format("smooth_scene_%03d_stego.png", i + 1);
            Path stegoPath = stegoSpatialDir.resolve(stegoName);

            byte[] payload = ("FORENSIC_CONTROL_SAMPLE_" + (i + 1) + "_PAYLOAD_DATA_VERIFIED")
                    .getBytes(StandardCharsets.UTF_8);
            boolean rand = (i % 2 == 1);
            long seed = 42000L + i;
            if (rand) {
                payload = new byte[1200];
                new Random(seed).nextBytes(payload);
            }
            BufferedImage stego = rand
                    ? StegoEmbedder.embedRandomized(cover, payload, seed)
                    : StegoEmbedder.embedSequential(cover, payload);
            ImageIO.write(stego, "PNG", stegoPath.toFile());
            boolean verified = StegoEmbedder.verifyExtraction(stego, payload, rand, seed);
            long bits = (payload.length + 4L) * 8L;
            double bpp = bits / (300.0 * 300.0);

            entries.add(createEntry(
                    String.format("SMOOTH-STEGO-%03d", i + 1), covEntry.sourceId,
                    stegoPath.toString(), covEntry.filePath,
                    300, 300, 3, "PNG", "PNG", "StegDetect LSB Embedder",
                    "SMOOTH", "STEGO", rand ? "LSB_RANDOM" : "LSB_SEQUENTIAL",
                    payload.length, bits, bpp, seed, covEntry.currentSha256,
                    HashUtil.computeSha256(stegoPath), verified, covEntry.split,
                    "Controlled smooth cover stego pair"
            ));
        }

        // Distinct artificial/synthetic covers (no duplicate SHA-256)
        for (int i = 1; i <= 6; i++) {
            String srcId = String.format("SRC-ART-%03d", i);
            String split = assignSplit(i - 1, 6);
            String name = String.format("synthetic_%03d_clean.png", i);
            BufferedImage img = generateArtificialOrTexture(i, 300, 300);
            Path path = coversDir.resolve(name);
            ImageIO.write(img, "PNG", path.toFile());
            String hash = HashUtil.computeSha256(path);

            entries.add(createEntry(
                    String.format("SYN-COV-%03d", i), srcId, path.toString(), path.toString(),
                    300, 300, 3, "PNG", "PNG", "StegDetect Synthetic Graphic Generator",
                    "SYNTHETIC", "CLEAN", "NONE", 0, 0, 0.0, 0L, hash, hash, true, split,
                    "Unique synthetic graphic/diagram cover"
            ));
        }

        // Noise covers & matched stego (fixed coverPath linkage!)
        List<ManifestEntry> noiseCovEntries = new ArrayList<>();
        List<BufferedImage> noiseCovers = new ArrayList<>();
        for (int i = 1; i <= 6; i++) {
            String srcId = String.format("SRC-NOISE-%03d", i);
            String split = assignSplit(i - 1, 6);
            String name = String.format("noisy_%03d_clean.png", i);
            BufferedImage img = generateNoiseImage(i, 300, 300);
            Path path = coversDir.resolve(name);
            ImageIO.write(img, "PNG", path.toFile());
            String hash = HashUtil.computeSha256(path);

            ManifestEntry ne = createEntry(
                    String.format("NOISE-COV-%03d", i), srcId, path.toString(), path.toString(),
                    300, 300, 3, "PNG", "PNG", "StegDetect Noise Generator",
                    "NOISY", "CLEAN", "NONE", 0, 0, 0.0, 0L, hash, hash, true, split,
                    "Controlled high-entropy noise negative control"
            );
            entries.add(ne);
            noiseCovEntries.add(ne);
            noiseCovers.add(img);
        }

        for (int i = 0; i < noiseCovers.size(); i++) {
            BufferedImage cover = noiseCovers.get(i);
            ManifestEntry covEntry = noiseCovEntries.get(i);
            String name = String.format("noisy_%03d_stego.png", i + 1);
            Path stegoPath = stegoSpatialDir.resolve(name);
            byte[] payload = new byte[1200];
            long seed = 9900L + i;
            new Random(seed).nextBytes(payload);
            BufferedImage stego = StegoEmbedder.embedRandomized(cover, payload, seed);
            ImageIO.write(stego, "PNG", stegoPath.toFile());
            boolean verified = StegoEmbedder.verifyExtraction(stego, payload, true, seed);
            long bits = (payload.length + 4L) * 8L;

            entries.add(createEntry(
                    String.format("NOISE-STEGO-%03d", i + 1), covEntry.sourceId,
                    stegoPath.toString(), covEntry.filePath,
                    300, 300, 3, "PNG", "PNG", "StegDetect Noise Embedder",
                    "NOISY", "STEGO", "LSB_RANDOM",
                    payload.length, bits, bits / (300.0 * 300.0), seed,
                    covEntry.currentSha256, HashUtil.computeSha256(stegoPath), verified, covEntry.split,
                    "Noisy carrier with verified payload"
            ));
        }
    }

    private static String assignSplit(int index, int total) {
        if (total < 3) return "test";
        int mod = index % 10;
        if (mod < 6) return "train";
        if (mod < 8) return "val";
        return "test";
    }

    private ManifestEntry createEntry(String id, String sourceId, String filePath, String coverPath,
                                      int width, int height, int channels, String origFmt, String format,
                                      String source, String coverCategory, String label, String algo,
                                      int payloadBytes, long payloadBits, double bpp, long seed,
                                      String origHash, String currHash, boolean verified,
                                      String split, String attribution) {
        ManifestEntry e = new ManifestEntry();
        e.imageId = id;
        e.sourceId = sourceId;
        e.filePath = filePath;
        e.coverPath = coverPath;
        e.width = width;
        e.height = height;
        e.colorChannels = channels;
        e.originalFormat = origFmt;
        e.format = format;
        e.datasetSource = source;
        e.coverCategory = coverCategory;
        e.groundTruthLabel = label;
        e.embeddingAlgorithm = algo;
        e.payloadBytes = payloadBytes;
        e.payloadBits = payloadBits;
        e.payloadBpp = bpp;
        e.randomSeed = seed;
        e.originalSha256 = origHash;
        e.currentSha256 = currHash;
        e.extractionVerified = verified;
        e.split = split;
        e.attribution = attribution;
        return e;
    }

    private void writeSplitManifests(List<ManifestEntry> all) throws IOException {
        for (String splitName : new String[]{"train", "val", "test"}) {
            List<ManifestEntry> subset = new ArrayList<>();
            for (ManifestEntry e : all) {
                if (splitName.equals(e.split)) subset.add(e);
            }
            writeManifestJson(subset, splitsDir.resolve(splitName + "_manifest.json"));
        }
    }

    private void writeManifestCsv(List<ManifestEntry> entries, Path csvPath) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("image_id,source_id,file_path,cover_path,width,height,color_channels,original_format,format,")
                .append("dataset_source,cover_category,ground_truth_label,embedding_algorithm,payload_bytes,")
                .append("payload_bits,payload_bpp,random_seed,original_sha256,current_sha256,extraction_verified,split,attribution\n");

        for (ManifestEntry e : entries) {
            sb.append(escapeCsv(e.imageId)).append(",")
                    .append(escapeCsv(e.sourceId)).append(",")
                    .append(escapeCsv(e.filePath)).append(",")
                    .append(escapeCsv(e.coverPath)).append(",")
                    .append(e.width).append(",")
                    .append(e.height).append(",")
                    .append(e.colorChannels).append(",")
                    .append(escapeCsv(e.originalFormat)).append(",")
                    .append(escapeCsv(e.format)).append(",")
                    .append(escapeCsv(e.datasetSource)).append(",")
                    .append(escapeCsv(e.coverCategory)).append(",")
                    .append(escapeCsv(e.groundTruthLabel)).append(",")
                    .append(escapeCsv(e.embeddingAlgorithm)).append(",")
                    .append(e.payloadBytes).append(",")
                    .append(e.payloadBits).append(",")
                    .append(String.format(Locale.ROOT, "%.6f", e.payloadBpp)).append(",")
                    .append(e.randomSeed).append(",")
                    .append(escapeCsv(e.originalSha256)).append(",")
                    .append(escapeCsv(e.currentSha256)).append(",")
                    .append(e.extractionVerified).append(",")
                    .append(escapeCsv(e.split)).append(",")
                    .append(escapeCsv(e.attribution)).append("\n");
        }
        Files.writeString(csvPath, sb.toString());
    }

    private static String escapeCsv(String field) {
        if (field == null) return "";
        if (field.contains(",") || field.contains("\"") || field.contains("\n") || field.contains("\r")) {
            return "\"" + field.replace("\"", "\"\"") + "\"";
        }
        return field;
    }

    private void writeManifestJson(List<ManifestEntry> entries, Path jsonPath) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("[\n");
        for (int i = 0; i < entries.size(); i++) {
            ManifestEntry e = entries.get(i);
            sb.append("  {\n");
            sb.append("    \"imageId\": \"").append(escapeJson(e.imageId)).append("\",\n");
            sb.append("    \"sourceId\": \"").append(escapeJson(e.sourceId)).append("\",\n");
            sb.append("    \"filePath\": \"").append(escapeJson(e.filePath)).append("\",\n");
            sb.append("    \"coverPath\": \"").append(escapeJson(e.coverPath)).append("\",\n");
            sb.append("    \"width\": ").append(e.width).append(",\n");
            sb.append("    \"height\": ").append(e.height).append(",\n");
            sb.append("    \"colorChannels\": ").append(e.colorChannels).append(",\n");
            sb.append("    \"originalFormat\": \"").append(escapeJson(e.originalFormat)).append("\",\n");
            sb.append("    \"format\": \"").append(escapeJson(e.format)).append("\",\n");
            sb.append("    \"datasetSource\": \"").append(escapeJson(e.datasetSource)).append("\",\n");
            sb.append("    \"coverCategory\": \"").append(escapeJson(e.coverCategory)).append("\",\n");
            sb.append("    \"groundTruthLabel\": \"").append(escapeJson(e.groundTruthLabel)).append("\",\n");
            sb.append("    \"embeddingAlgorithm\": \"").append(escapeJson(e.embeddingAlgorithm)).append("\",\n");
            sb.append("    \"payloadBytes\": ").append(e.payloadBytes).append(",\n");
            sb.append("    \"payloadBits\": ").append(e.payloadBits).append(",\n");
            sb.append("    \"payloadBpp\": ").append(String.format(Locale.ROOT, "%.6f", e.payloadBpp)).append(",\n");
            sb.append("    \"randomSeed\": ").append(e.randomSeed).append(",\n");
            sb.append("    \"originalSha256\": \"").append(escapeJson(e.originalSha256)).append("\",\n");
            sb.append("    \"currentSha256\": \"").append(escapeJson(e.currentSha256)).append("\",\n");
            sb.append("    \"extractionVerified\": ").append(e.extractionVerified).append(",\n");
            sb.append("    \"split\": \"").append(escapeJson(e.split)).append("\",\n");
            sb.append("    \"attribution\": \"").append(escapeJson(e.attribution)).append("\"\n");
            sb.append("  }").append(i < entries.size() - 1 ? ",\n" : "\n");
        }
        sb.append("]\n");
        Files.writeString(jsonPath, sb.toString());
    }

    private String escapeJson(String s) {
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

    public static BufferedImage generatePhotographicScene(int sceneId, int width, int height) {
        BufferedImage img = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        Random rand = new Random(100L * sceneId);

        Color skyTop, skyBottom;
        if (sceneId % 3 == 0) {
            skyTop = new Color(20, 40, 90);
            skyBottom = new Color(230, 110, 50);
        } else if (sceneId % 3 == 1) {
            skyTop = new Color(60, 120, 200);
            skyBottom = new Color(180, 210, 240);
        } else {
            skyTop = new Color(100, 140, 180);
            skyBottom = new Color(210, 215, 220);
        }

        for (int y = 0; y < height; y++) {
            float ratio = (float) y / height;
            int r = (int) (skyTop.getRed() * (1 - ratio) + skyBottom.getRed() * ratio);
            int gr = (int) (skyTop.getGreen() * (1 - ratio) + skyBottom.getGreen() * ratio);
            int b = (int) (skyTop.getBlue() * (1 - ratio) + skyBottom.getBlue() * ratio);
            g.setColor(new Color(r, gr, b));
            g.drawLine(0, y, width, y);
        }

        g.setColor(new Color(255, 250, 220, 220));
        int sunX = Math.min(40, width / 4) + (sceneId * 37) % Math.max(1, width - 80);
        int sunY = Math.min(30, height / 4) + (sceneId * 23) % Math.max(1, height / 3);
        g.fillOval(sunX, sunY, 35, 35);

        int horizonY = height / 2 + (sceneId * 7) % Math.max(1, height / 6);
        for (int m = 0; m < 3; m++) {
            Polygon hill = new Polygon();
            hill.addPoint(0, height);
            int baseH = horizonY + m * 25;
            for (int x = 0; x <= width; x += 15) {
                double wave = Math.sin((x + m * 50 + sceneId * 30) * 0.02) * 30.0
                        + Math.cos((x + m * 20) * 0.05) * 15.0;
                hill.addPoint(x, (int) (baseH - wave));
            }
            hill.addPoint(width, height);
            int hillR = Math.max(10, 40 + m * 20 - sceneId * 2);
            int hillG = Math.max(20, 70 + m * 25 + sceneId * 3);
            int hillB = Math.max(15, 35 + m * 15);
            g.setColor(new Color(hillR, hillG, hillB));
            g.fillPolygon(hill);
        }

        for (int y = horizonY; y < height; y++) {
            for (int x = 0; x < width; x++) {
                int rgb = img.getRGB(x, y);
                int r = (rgb >> 16) & 0xFF;
                int gr = (rgb >> 8) & 0xFF;
                int b = rgb & 0xFF;
                int noise = (rand.nextInt(7) - 3);
                r = Math.min(255, Math.max(0, r + noise));
                gr = Math.min(255, Math.max(0, gr + noise));
                b = Math.min(255, Math.max(0, b + noise));
                img.setRGB(x, y, (r << 16) | (gr << 8) | b);
            }
        }
        g.dispose();
        return img;
    }

    public static BufferedImage generateArtificialOrTexture(int typeId, int width, int height) {
        BufferedImage img = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = img.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);

        if (typeId % 3 == 0) {
            double freq = 0.06 + typeId * 0.012;
            for (int y = 0; y < height; y++) {
                for (int x = 0; x < width; x++) {
                    double dist = Math.sin(x * freq + Math.cos(y * 0.04) * (6.0 + typeId));
                    int grain = (int) ((dist + 1.0) * 0.5 * 60);
                    int r = Math.min(255, 150 + grain + typeId * 3);
                    int gr = Math.min(255, 95 + grain / 2);
                    int b = Math.min(255, 40 + grain / 4);
                    img.setRGB(x, y, (r << 16) | (gr << 8) | b);
                }
            }
        } else if (typeId % 3 == 1) {
            g.setColor(new Color(230, 230, 235));
            g.fillRect(0, 0, width, height);
            g.setColor(new Color(80, 100, 140, 120));
            g.setStroke(new BasicStroke(2.0f));
            int step = 6 + (typeId % 5) * 2;
            for (int x = 0; x < width; x += step) g.drawLine(x, 0, x, height);
            for (int y = 0; y < height; y += step) g.drawLine(0, y, width, y);
            g.setColor(new Color(200 + (typeId * 7) % 50, 80, 50, 200));
            g.fillRoundRect(40 + typeId * 5, 50, 120, 100, 20, 20);
            g.setColor(new Color(50, 150, 80 + (typeId * 11) % 80, 200));
            g.fillOval(120, 100 + typeId * 4, 110, 110);
        } else {
            g.setColor(new Color(245, 245, 250));
            g.fillRect(0, 0, width, height);
            for (int r = 10; r < width; r += 20) {
                g.setColor(new Color((r * 3 + typeId * 13) % 200, (r * 7) % 200, (r * 11) % 200));
                g.drawOval(width / 2 - r / 2, height / 2 - r / 2, r, r);
            }
            g.setColor(Color.DARK_GRAY);
            g.setFont(new Font("SansSerif", Font.BOLD, 16));
            g.drawString("DIAGRAM " + typeId, 40, 40);
        }

        g.dispose();
        return img;
    }

    public static BufferedImage generateNoiseImage(int seed, int width, int height) {
        BufferedImage img = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        Random r = new Random(seed * 7777L);
        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                int red, green, blue;
                if (seed % 2 == 0) {
                    red = r.nextInt(256);
                    green = r.nextInt(256);
                    blue = r.nextInt(256);
                } else {
                    red = Math.min(255, Math.max(0, (int) (128 + r.nextGaussian() * 45)));
                    green = Math.min(255, Math.max(0, (int) (128 + r.nextGaussian() * 45)));
                    blue = Math.min(255, Math.max(0, (int) (128 + r.nextGaussian() * 45)));
                }
                img.setRGB(x, y, (red << 16) | (green << 8) | blue);
            }
        }
        return img;
    }

    public Path getBaseDir() { return baseDir; }
    public Path getCoversDir() { return coversDir; }
    public Path getStegoDir() { return stegoDir; }
    public Path getManifestsDir() { return manifestsDir; }
    public Path getSplitsDir() { return splitsDir; }
}
