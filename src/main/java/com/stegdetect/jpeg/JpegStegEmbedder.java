package com.stegdetect.jpeg;

import javax.imageio.IIOImage;
import javax.imageio.ImageIO;
import javax.imageio.ImageWriteParam;
import javax.imageio.ImageWriter;
import javax.imageio.stream.MemoryCacheImageOutputStream;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

/**
 * Controlled research JPEG transform-domain embedder and baseline JPEG encoder.
 *
 * Compresses a cover image to a baseline JPEG (at a specified quality factor), extracts
 * quantized 8x8 DCT blocks via JpegDctExtractor, applies controlled DCT-domain embedding:
 * - JSTEG: LSB replacement on quantized AC coefficients with |c| >= 2 (equalizing {2k, 2k+1})
 * - F5:    Shrinkage-based decrement toward zero on non-zero AC coefficients
 * - UERD:  +/-1 AC perturbation weighted across non-zero AC blocks (simulating adaptive JPEG)
 * and re-encodes the quantized DCT coefficients losslessly into a valid baseline JPEG.
 */
public class JpegStegEmbedder {

    public enum Mode {
        CLEAN_SINGLE,
        JSTEG,
        F5_SIM,
        UERD_SIM
    }

    // Standard JPEG Annex K Huffman tables (Luminance DC, Chrominance DC, Luminance AC, Chrominance AC)
    private static final int[] LUM_DC_BITS = {0, 0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0};
    private static final int[] LUM_DC_VALS = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};

    private static final int[] CHR_DC_BITS = {0, 0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0};
    private static final int[] CHR_DC_VALS = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};

    private static final int[] LUM_AC_BITS = {0, 0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7d};
    private static final int[] LUM_AC_VALS = {
            0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
            0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0,
            0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28,
            0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
            0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
            0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
            0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
            0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5,
            0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2,
            0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
            0xf9, 0xfa
    };

    private static final int[] CHR_AC_BITS = {0, 0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 0x77};
    private static final int[] CHR_AC_VALS = {
            0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71,
            0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33, 0x52, 0xf0,
            0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18, 0x19, 0x1a, 0x26,
            0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
            0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
            0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
            0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5,
            0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3,
            0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda,
            0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
            0xf9, 0xfa
    };

    public static byte[] encodeCleanBaselineJpeg(BufferedImage img, float quality) throws IOException {
        BufferedImage rgb = img;
        if (img.getType() != BufferedImage.TYPE_INT_RGB) {
            rgb = new BufferedImage(img.getWidth(), img.getHeight(), BufferedImage.TYPE_INT_RGB);
            rgb.getGraphics().drawImage(img, 0, 0, null);
        }
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        Iterator<ImageWriter> writers = ImageIO.getImageWritersByFormatName("jpeg");
        if (!writers.hasNext()) throw new IOException("No JPEG ImageWriter available");
        ImageWriter writer = writers.next();
        try (MemoryCacheImageOutputStream mos = new MemoryCacheImageOutputStream(baos)) {
            writer.setOutput(mos);
            ImageWriteParam param = writer.getDefaultWriteParam();
            param.setCompressionMode(ImageWriteParam.MODE_EXPLICIT);
            param.setCompressionQuality(Math.max(0.1f, Math.min(1.0f, quality)));
            writer.write(null, new IIOImage(rgb, null, null), param);
        } finally {
            writer.dispose();
        }
        return baos.toByteArray();
    }

    public static void writeStegoJpeg(BufferedImage cover, Path outPath, float quality,
                                      Mode mode, double bpnacRate, long seed) throws IOException {
        byte[] baseJpeg = encodeCleanBaselineJpeg(cover, quality);
        if (mode == Mode.CLEAN_SINGLE) {
            Files.write(outPath, baseJpeg);
            return;
        }
        JpegDctExtractor extractor = new JpegDctExtractor();
        JpegDctExtractor.DctData dct = extractor.extract(baseJpeg);
        if (!dct.supportedBaseline || dct.yBlocks.length == 0) {
            throw new IOException("Could not parse clean baseline JPEG DCT coefficients");
        }

        applyEmbedding(dct, mode, bpnacRate, seed);
        byte[] stegoBytes = encodeFromDct(dct);
        Files.write(outPath, stegoBytes);
    }

    private static void applyEmbedding(JpegDctExtractor.DctData dct, Mode mode, double bpnacRate, long seed) {
        Random rng = new Random(seed);
        List<int[]> slots = new ArrayList<>();
        for (int b = 0; b < dct.yBlocks.length; b++) {
            int[] blk = dct.yBlocks[b];
            for (int k = 1; k < 64; k++) {
                int val = blk[k];
                if (mode == Mode.JSTEG && Math.abs(val) >= 2) {
                    slots.add(new int[]{b, k});
                } else if ((mode == Mode.F5_SIM || mode == Mode.UERD_SIM) && val != 0) {
                    slots.add(new int[]{b, k});
                }
            }
        }

        int targetCount = Math.min(slots.size(), (int) Math.round(slots.size() * Math.max(0.0, Math.min(1.0, bpnacRate))));
        if (mode == Mode.JSTEG) {
            // Sequential DCT embedding (classic JSteg signature)
            for (int i = 0; i < targetCount; i++) {
                int[] loc = slots.get(i);
                int c = dct.yBlocks[loc[0]][loc[1]];
                int bit = rng.nextInt(2);
                int abs = (Math.abs(c) & ~1) | bit;
                dct.yBlocks[loc[0]][loc[1]] = (c >= 0) ? abs : -abs;
            }
        } else {
            Collections.shuffle(slots, rng);
            for (int i = 0; i < targetCount; i++) {
                int[] loc = slots.get(i);
                int c = dct.yBlocks[loc[0]][loc[1]];
                int bit = rng.nextInt(2);
                if (mode == Mode.F5_SIM) {
                    int parity = Math.abs(c) & 1;
                    if (parity != bit) {
                        c = (c > 0) ? (c - 1) : (c + 1); // Shrinkage toward 0
                        dct.yBlocks[loc[0]][loc[1]] = c;
                    }
                } else { // UERD_SIM (+/-1 perturbation)
                    int parity = Math.abs(c) & 1;
                    if (parity != bit) {
                        c += rng.nextBoolean() ? 1 : -1;
                        dct.yBlocks[loc[0]][loc[1]] = c;
                    }
                }
            }
        }
    }

    public static byte[] encodeFromDct(JpegDctExtractor.DctData dct) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // SOI
        out.write(0xFF); out.write(0xD8);
        // APP0 JFIF
        byte[] app0 = {0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00};
        writeMarker(out, 0xE0, app0);

        // DQT for each unique quantTableId
        Set<Integer> qIds = new TreeSet<>();
        for (JpegDctExtractor.ComponentInfo ci : dct.components) qIds.add(ci.quantTableId);
        for (int qId : qIds) {
            ByteArrayOutputStream qSeg = new ByteArrayOutputStream();
            qSeg.write(qId & 0x0F);
            int[][] qt = dct.quantTables[qId];
            for (int k = 0; k < 64; k++) {
                int nat = JpegDctExtractor.ZIGZAG_TO_NATURAL[k];
                int v = Math.max(1, Math.min(255, qt[nat / 8][nat % 8]));
                qSeg.write(v);
            }
            writeMarker(out, 0xDB, qSeg.toByteArray());
        }

        // SOF0
        ByteArrayOutputStream sof = new ByteArrayOutputStream();
        sof.write(8); // precision
        sof.write((dct.height >> 8) & 0xFF); sof.write(dct.height & 0xFF);
        sof.write((dct.width >> 8) & 0xFF); sof.write(dct.width & 0xFF);
        sof.write(dct.components.size());
        for (JpegDctExtractor.ComponentInfo ci : dct.components) {
            sof.write(ci.id);
            sof.write(((ci.hSample & 0x0F) << 4) | (ci.vSample & 0x0F));
            sof.write(ci.quantTableId);
        }
        writeMarker(out, 0xC0, sof.toByteArray());

        // DHT (standard Annex K tables)
        writeDht(out, 0x00, LUM_DC_BITS, LUM_DC_VALS);
        writeDht(out, 0x10, LUM_AC_BITS, LUM_AC_VALS);
        if (dct.components.size() > 1) {
            writeDht(out, 0x01, CHR_DC_BITS, CHR_DC_VALS);
            writeDht(out, 0x11, CHR_AC_BITS, CHR_AC_VALS);
        }

        // SOS
        ByteArrayOutputStream sos = new ByteArrayOutputStream();
        sos.write(dct.components.size());
        for (int i = 0; i < dct.components.size(); i++) {
            JpegDctExtractor.ComponentInfo ci = dct.components.get(i);
            int tblId = (i == 0) ? 0 : 1;
            sos.write(ci.id);
            sos.write((tblId << 4) | tblId);
        }
        sos.write(0); sos.write(63); sos.write(0);
        writeMarker(out, 0xDA, sos.toByteArray());

        // Entropy encode scan using Annex K tables
        EncTable lumDc = buildEncTable(LUM_DC_BITS, LUM_DC_VALS);
        EncTable lumAc = buildEncTable(LUM_AC_BITS, LUM_AC_VALS);
        EncTable chrDc = buildEncTable(CHR_DC_BITS, CHR_DC_VALS);
        EncTable chrAc = buildEncTable(CHR_AC_BITS, CHR_AC_VALS);

        int maxH = 1, maxV = 1;
        for (JpegDctExtractor.ComponentInfo ci : dct.components) {
            maxH = Math.max(maxH, ci.hSample);
            maxV = Math.max(maxV, ci.vSample);
        }
        int mcusX = (dct.width + maxH * 8 - 1) / (maxH * 8);
        int mcusY = (dct.height + maxV * 8 - 1) / (maxV * 8);
        int totalMcus = mcusX * mcusY;

        int numComps = dct.components.size();
        int[] prevDc = new int[numComps];
        int[] cursor = new int[numComps];
        BitWriter bw = new BitWriter(out);

        for (int mcu = 0; mcu < totalMcus; mcu++) {
            for (int c = 0; c < numComps; c++) {
                JpegDctExtractor.ComponentInfo ci = dct.components.get(c);
                EncTable dcT = (c == 0) ? lumDc : chrDc;
                EncTable acT = (c == 0) ? lumAc : chrAc;
                int repeat = ci.hSample * ci.vSample;
                int[][] blocks = dct.allComponentBlocks.get(c);
                for (int r = 0; r < repeat; r++) {
                    int[] blk = blocks[cursor[c]++];
                    int diff = blk[0] - prevDc[c];
                    prevDc[c] = blk[0];
                    writeDc(bw, dcT, diff);
                    writeAc(bw, acT, blk);
                }
            }
        }
        bw.flush();

        // EOI
        out.write(0xFF); out.write(0xD9);
        return out.toByteArray();
    }

    private static void writeMarker(ByteArrayOutputStream out, int marker, byte[] payload) throws IOException {
        out.write(0xFF);
        out.write(marker);
        int len = payload.length + 2;
        out.write((len >> 8) & 0xFF);
        out.write(len & 0xFF);
        out.write(payload);
    }

    private static void writeDht(ByteArrayOutputStream out, int tableInfo, int[] bits, int[] vals) throws IOException {
        ByteArrayOutputStream seg = new ByteArrayOutputStream();
        seg.write(tableInfo);
        for (int i = 1; i <= 16; i++) seg.write(bits[i]);
        for (int v : vals) seg.write(v);
        writeMarker(out, 0xC4, seg.toByteArray());
    }

    private static class EncTable {
        final int[] code = new int[256];
        final int[] len = new int[256];
    }

    private static EncTable buildEncTable(int[] bits, int[] vals) {
        EncTable t = new EncTable();
        int c = 0;
        int p = 0;
        for (int l = 1; l <= 16; l++) {
            for (int j = 0; j < bits[l]; j++) {
                int sym = vals[p++];
                t.code[sym] = c;
                t.len[sym] = l;
                c++;
            }
            c <<= 1;
        }
        return t;
    }

    private static void writeDc(BitWriter bw, EncTable dcT, int diff) {
        int abs = Math.abs(diff);
        int nBits = (abs == 0) ? 0 : (32 - Integer.numberOfLeadingZeros(abs));
        bw.writeBits(dcT.code[nBits], dcT.len[nBits]);
        if (nBits > 0) {
            int encoded = (diff > 0) ? diff : (diff + (1 << nBits) - 1);
            bw.writeBits(encoded, nBits);
        }
    }

    private static void writeAc(BitWriter bw, EncTable acT, int[] blk) {
        int lastNonZero = 0;
        for (int k = 63; k >= 1; k--) {
            if (blk[JpegDctExtractor.ZIGZAG_TO_NATURAL[k]] != 0) {
                lastNonZero = k;
                break;
            }
        }
        int zeroRun = 0;
        for (int k = 1; k <= lastNonZero; k++) {
            int v = blk[JpegDctExtractor.ZIGZAG_TO_NATURAL[k]];
            if (v == 0) {
                zeroRun++;
                if (zeroRun == 16) {
                    bw.writeBits(acT.code[0xF0], acT.len[0xF0]); // ZRL
                    zeroRun = 0;
                }
            } else {
                int abs = Math.abs(v);
                int size = 32 - Integer.numberOfLeadingZeros(abs);
                int sym = (zeroRun << 4) | size;
                bw.writeBits(acT.code[sym], acT.len[sym]);
                int encoded = (v > 0) ? v : (v + (1 << size) - 1);
                bw.writeBits(encoded, size);
                zeroRun = 0;
            }
        }
        if (lastNonZero < 63) {
            bw.writeBits(acT.code[0x00], acT.len[0x00]); // EOB
        }
    }

    private static class BitWriter {
        private final ByteArrayOutputStream out;
        private int buf = 0;
        private int count = 0;

        BitWriter(ByteArrayOutputStream out) {
            this.out = out;
        }

        void writeBits(int val, int nBits) {
            for (int i = nBits - 1; i >= 0; i--) {
                buf = (buf << 1) | ((val >> i) & 1);
                count++;
                if (count == 8) {
                    emitByte(buf);
                    buf = 0;
                    count = 0;
                }
            }
        }

        void flush() {
            if (count > 0) {
                buf = (buf << (8 - count)) | ((1 << (8 - count)) - 1);
                emitByte(buf);
                buf = 0;
                count = 0;
            }
        }

        private void emitByte(int b) {
            out.write(b & 0xFF);
            if ((b & 0xFF) == 0xFF) out.write(0x00);
        }
    }
}
