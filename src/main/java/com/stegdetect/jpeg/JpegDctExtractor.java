package com.stegdetect.jpeg;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Pure-Java baseline sequential JPEG (SOF0) bitstream parser that extracts
 * DQT quantization tables and Huffman-decoded quantized 8x8 DCT coefficients
 * directly from the JPEG entropy-coded scan segment.
 */
public class JpegDctExtractor {

    public static final int[] ZIGZAG_TO_NATURAL = {
            0,  1,  8, 16,  9,  2,  3, 10,
            17, 24, 32, 25, 18, 11,  4,  5,
            12, 19, 26, 33, 40, 48, 41, 34,
            27, 20, 13,  6,  7, 14, 21, 28,
            35, 42, 49, 56, 57, 50, 43, 36,
            29, 22, 15, 23, 30, 37, 44, 51,
            58, 59, 52, 45, 38, 31, 39, 46,
            53, 60, 61, 54, 47, 55, 62, 63
    };

    public static class ComponentInfo {
        public final int id;
        public final int hSample;
        public final int vSample;
        public final int quantTableId;
        public int dcTableId;
        public int acTableId;

        public ComponentInfo(int id, int hSample, int vSample, int quantTableId) {
            this.id = id;
            this.hSample = hSample;
            this.vSample = vSample;
            this.quantTableId = quantTableId;
        }
    }

    private static class HuffmanTable {
        final int[] maxCode = new int[17];
        final int[] minCode = new int[17];
        final int[] valPtr = new int[17];
        final int[] huffVal;

        HuffmanTable(int[] bits, int[] vals) {
            this.huffVal = vals;
            int code = 0;
            int p = 0;
            for (int l = 1; l <= 16; l++) {
                if (bits[l] == 0) {
                    maxCode[l] = -1;
                } else {
                    valPtr[l] = p;
                    minCode[l] = code;
                    p += bits[l];
                    code += bits[l];
                    maxCode[l] = code - 1;
                }
                code <<= 1;
            }
        }
    }

    public static class DctData {
        public final boolean supportedBaseline;
        public final String sofType;
        public final int width;
        public final int height;
        public final List<ComponentInfo> components;
        public final int[][][] quantTables; // [id][row][col]
        public final int[] rawLuminanceQTableZigzag;
        public final int[][] yBlocks;        // [numYBlocks][64] in natural 8x8 order
        public final List<int[][]> allComponentBlocks; // per component

        public DctData(boolean supportedBaseline, String sofType, int width, int height,
                       List<ComponentInfo> components, int[][][] quantTables,
                       int[] rawLuminanceQTableZigzag, int[][] yBlocks,
                       List<int[][]> allComponentBlocks) {
            this.supportedBaseline = supportedBaseline;
            this.sofType = sofType;
            this.width = width;
            this.height = height;
            this.components = components;
            this.quantTables = quantTables;
            this.rawLuminanceQTableZigzag = rawLuminanceQTableZigzag;
            this.yBlocks = yBlocks;
            this.allComponentBlocks = allComponentBlocks;
        }
    }

    public DctData extract(Path jpegPath) throws IOException {
        long size = Files.size(jpegPath);
        if (size <= 0 || size > com.stegdetect.evidence.EvidenceHandler.MAX_FILE_SIZE_BYTES) {
            throw new IOException("JPEG file size out of safe bounds: " + size + " bytes");
        }
        byte[] data = Files.readAllBytes(jpegPath);
        return extract(data);
    }

    public DctData extract(byte[] data) throws IOException {
        if (data == null || data.length < 4 || (data[0] & 0xFF) != 0xFF || (data[1] & 0xFF) != 0xD8) {
            throw new IOException("Not a valid JPEG SOI header");
        }

        int[][][] quantTables = new int[4][8][8];
        int[] rawLumQ = new int[64];
        HuffmanTable[] dcTables = new HuffmanTable[4];
        HuffmanTable[] acTables = new HuffmanTable[4];
        List<ComponentInfo> components = new ArrayList<>();
        int width = 0, height = 0;
        int restartInterval = 0;
        String sofType = "UNKNOWN";
        boolean isBaseline = false;

        int pos = 2;
        while (pos + 1 < data.length) {
            if ((data[pos] & 0xFF) != 0xFF) {
                pos++;
                continue;
            }
            while (pos < data.length && (data[pos] & 0xFF) == 0xFF) {
                pos++;
            }
            if (pos >= data.length) break;
            int marker = data[pos++] & 0xFF;

            if (marker == 0x00 || (marker >= 0xD0 && marker <= 0xD7)) continue;
            if (marker == 0xD9) break; // EOI

            if (pos + 1 >= data.length) break;
            int segLen = ((data[pos] & 0xFF) << 8) | (data[pos + 1] & 0xFF);
            if (segLen < 2) break; // Malformed segment length: prevents backward jump / infinite loop
            int segStart = pos + 2;
            int segEnd = pos + segLen;
            if (segEnd > data.length) break;

            if (marker == 0xDB) { // DQT
                int p = segStart;
                while (p < segEnd) {
                    int info = data[p++] & 0xFF;
                    int precision = (info >> 4) & 0x0F; // 0 = 8-bit, 1 = 16-bit
                    int tableId = info & 0x0F;
                    if (tableId < 4) {
                        for (int k = 0; k < 64 && (precision == 0 ? p < segEnd : p + 1 < segEnd); k++) {
                            int qVal;
                            if (precision == 0) {
                                qVal = data[p++] & 0xFF;
                            } else {
                                qVal = ((data[p] & 0xFF) << 8) | (data[p + 1] & 0xFF);
                                p += 2;
                            }
                            int nat = ZIGZAG_TO_NATURAL[k];
                            quantTables[tableId][nat / 8][nat % 8] = qVal;
                            if (tableId == 0) rawLumQ[nat] = qVal;
                        }
                    } else {
                        p += (precision == 0 ? 64 : 128);
                    }
                }
            } else if ((marker >= 0xC0 && marker <= 0xCF) && marker != 0xC4 && marker != 0xC8 && marker != 0xCC) {
                sofType = switch (marker) {
                    case 0xC0 -> "SOF0 (Baseline)";
                    case 0xC1 -> "SOF1 (Extended Sequential)";
                    case 0xC2 -> "SOF2 (Progressive)";
                    case 0xC3 -> "SOF3 (Lossless)";
                    case 0xC9 -> "SOF9 (Arithmetic Sequential)";
                    case 0xCA -> "SOF10 (Arithmetic Progressive)";
                    case 0xCB -> "SOF11 (Arithmetic Lossless)";
                    default -> String.format("SOF%d (Non-Baseline)", marker - 0xC0);
                };
                isBaseline = (marker == 0xC0 || marker == 0xC1);
                if (segStart + 6 <= segEnd) {
                    height = ((data[segStart + 1] & 0xFF) << 8) | (data[segStart + 2] & 0xFF);
                    width = ((data[segStart + 3] & 0xFF) << 8) | (data[segStart + 4] & 0xFF);
                    int numComp = data[segStart + 5] & 0xFF;
                    components.clear();
                    int p = segStart + 6;
                    for (int c = 0; c < numComp && p + 2 < segEnd; c++) {
                        int cid = data[p++] & 0xFF;
                        int samp = data[p++] & 0xFF;
                        int qt = data[p++] & 0xFF;
                        int hSamp = (samp >> 4) & 0x0F;
                        int vSamp = samp & 0x0F;
                        if (hSamp < 1 || hSamp > 4 || vSamp < 1 || vSamp > 4 || qt >= 4) {
                            return new DctData(false, sofType, width, height, components, quantTables, rawLumQ, new int[0][0], List.of());
                        }
                        components.add(new ComponentInfo(cid, hSamp, vSamp, qt));
                    }
                }
                if (!isBaseline || width <= 0 || height <= 0
                        || (long) width * height > com.stegdetect.evidence.EvidenceHandler.MAX_IMAGE_PIXELS) {
                    return new DctData(false, sofType, width, height, components, quantTables, rawLumQ, new int[0][0], List.of());
                }
            } else if (marker == 0xC4) { // DHT
                int p = segStart;
                while (p < segEnd) {
                    int info = data[p++] & 0xFF;
                    int tableClass = (info >> 4) & 0x0F; // 0=DC, 1=AC
                    int tableId = info & 0x0F;
                    int[] bits = new int[17];
                    int totalSyms = 0;
                    for (int i = 1; i <= 16 && p < segEnd; i++) {
                        bits[i] = data[p++] & 0xFF;
                        totalSyms += bits[i];
                    }
                    if (totalSyms > 256 || p + totalSyms > segEnd) {
                        break;
                    }
                    int[] vals = new int[totalSyms];
                    for (int i = 0; i < totalSyms; i++) {
                        vals[i] = data[p++] & 0xFF;
                    }
                    if (tableId < 4) {
                        HuffmanTable ht = new HuffmanTable(bits, vals);
                        if (tableClass == 0) dcTables[tableId] = ht;
                        else acTables[tableId] = ht;
                    }
                }
            } else if (marker == 0xDD) { // DRI
                if (segStart + 1 < segEnd) {
                    restartInterval = ((data[segStart] & 0xFF) << 8) | (data[segStart + 1] & 0xFF);
                }
            } else if (marker == 0xDA) { // SOS
                if (segStart >= segEnd) break;
                int numScanComp = data[segStart] & 0xFF;
                int p = segStart + 1;
                List<ComponentInfo> scanComps = new ArrayList<>();
                for (int c = 0; c < numScanComp && p + 1 < segEnd; c++) {
                    int cid = data[p++] & 0xFF;
                    int tbl = data[p++] & 0xFF;
                    int dcId = (tbl >> 4) & 0x0F;
                    int acId = tbl & 0x0F;
                    if (dcId >= 4 || acId >= 4) {
                        return new DctData(false, sofType, width, height, components, quantTables, rawLumQ, new int[0][0], List.of());
                    }
                    for (ComponentInfo ci : components) {
                        if (ci.id == cid) {
                            ci.dcTableId = dcId;
                            ci.acTableId = acId;
                            scanComps.add(ci);
                            break;
                        }
                    }
                }
                if (!isBaseline || width <= 0 || height <= 0 || scanComps.isEmpty()) {
                    return new DctData(false, sofType, width, height, components, quantTables, rawLumQ, new int[0][0], List.of());
                }
                return decodeScan(data, segEnd, width, height, scanComps, dcTables, acTables,
                        quantTables, rawLumQ, restartInterval, sofType);
            }

            pos = segEnd;
        }

        return new DctData(false, sofType, width, height, components, quantTables, rawLumQ, new int[0][0], List.of());
    }

    private DctData decodeScan(byte[] data, int scanStart, int width, int height,
                               List<ComponentInfo> scanComps,
                               HuffmanTable[] dcTables, HuffmanTable[] acTables,
                               int[][][] quantTables, int[] rawLumQ,
                               int restartInterval, String sofType) {
        int maxH = 1, maxV = 1;
        for (ComponentInfo ci : scanComps) {
            maxH = Math.max(maxH, ci.hSample);
            maxV = Math.max(maxV, ci.vSample);
        }
        int mcuW = maxH * 8;
        int mcuH = maxV * 8;
        int mcusX = (width + mcuW - 1) / mcuW;
        int mcusY = (height + mcuH - 1) / mcuH;
        int totalMcus = mcusX * mcusY;

        int numComps = scanComps.size();
        int[] blocksPerComp = new int[numComps];
        List<int[][]> compBlocks = new ArrayList<>();
        for (int c = 0; c < numComps; c++) {
            ComponentInfo ci = scanComps.get(c);
            int nBlocks = totalMcus * ci.hSample * ci.vSample;
            blocksPerComp[c] = nBlocks;
            compBlocks.add(new int[nBlocks][64]);
        }

        BitReader br = new BitReader(data, scanStart);
        int[] prevDc = new int[numComps];
        int[] blockCursor = new int[numComps];
        int mcuCount = 0;

        for (int mcu = 0; mcu < totalMcus; mcu++) {
            if (restartInterval > 0 && mcuCount > 0 && (mcuCount % restartInterval) == 0) {
                br.alignAndSkipRestartMarker();
                Arrays.fill(prevDc, 0);
            }
            for (int c = 0; c < numComps; c++) {
                ComponentInfo ci = scanComps.get(c);
                HuffmanTable dcHuff = dcTables[ci.dcTableId];
                HuffmanTable acHuff = acTables[ci.acTableId];
                if (dcHuff == null || acHuff == null) {
                    return new DctData(false, sofType, width, height, scanComps, quantTables, rawLumQ, new int[0][0], List.of());
                }
                int repeat = ci.hSample * ci.vSample;
                for (int r = 0; r < repeat; r++) {
                    int[] block = compBlocks.get(c)[blockCursor[c]++];
                    // Decode DC
                    int dcCat = decodeSymbol(br, dcHuff);
                    if (dcCat < 0) break;
                    int dcDiff = receiveExtend(br, dcCat);
                    prevDc[c] += dcDiff;
                    block[0] = prevDc[c];

                    // Decode 63 AC coefficients
                    int k = 1;
                    while (k < 64) {
                        int rs = decodeSymbol(br, acHuff);
                        if (rs < 0) break;
                        int run = (rs >> 4) & 0x0F;
                        int size = rs & 0x0F;
                        if (size == 0) {
                            if (run == 15) {
                                k += 16; // ZRL
                            } else {
                                break; // EOB
                            }
                        } else {
                            k += run;
                            if (k >= 64) break;
                            int acVal = receiveExtend(br, size);
                            block[ZIGZAG_TO_NATURAL[k]] = acVal;
                            k++;
                        }
                    }
                }
            }
            mcuCount++;
        }

        int[][] yBlocks = compBlocks.isEmpty() ? new int[0][0] : compBlocks.get(0);
        return new DctData(true, sofType, width, height, scanComps, quantTables, rawLumQ, yBlocks, compBlocks);
    }

    private static int decodeSymbol(BitReader br, HuffmanTable table) {
        int code = 0;
        for (int len = 1; len <= 16; len++) {
            int bit = br.readBit();
            if (bit < 0) return -1;
            code = (code << 1) | bit;
            if (table.maxCode[len] >= 0 && code <= table.maxCode[len]) {
                int idx = table.valPtr[len] + (code - table.minCode[len]);
                if (idx >= 0 && idx < table.huffVal.length) {
                    return table.huffVal[idx];
                }
                return -1;
            }
        }
        return -1;
    }

    private static int receiveExtend(BitReader br, int nBits) {
        if (nBits == 0) return 0;
        int val = br.readBits(nBits);
        if (val < 0) return 0;
        int threshold = 1 << (nBits - 1);
        if (val < threshold) {
            return val - (1 << nBits) + 1;
        }
        return val;
    }

    private static class BitReader {
        private final byte[] data;
        private int bytePos;
        private int bitBuf = 0;
        private int bitsLeft = 0;

        BitReader(byte[] data, int startPos) {
            this.data = data;
            this.bytePos = startPos;
        }

        int readBit() {
            if (bitsLeft == 0) {
                if (bytePos >= data.length) return -1;
                int b = data[bytePos++] & 0xFF;
                if (b == 0xFF) {
                    if (bytePos >= data.length) return -1;
                    int next = data[bytePos] & 0xFF;
                    if (next == 0x00) {
                        bytePos++; // Stuffed 0xFF 0x00 -> literal 0xFF
                    } else if (next >= 0xD0 && next <= 0xD7) {
                        bytePos++; // Unexpected RST marker, consume and read next byte
                        return readBit();
                    } else {
                        return -1; // EOI or next marker
                    }
                }
                bitBuf = b;
                bitsLeft = 8;
            }
            bitsLeft--;
            return (bitBuf >> bitsLeft) & 1;
        }

        int readBits(int n) {
            int val = 0;
            for (int i = 0; i < n; i++) {
                int bit = readBit();
                if (bit < 0) return -1;
                val = (val << 1) | bit;
            }
            return val;
        }

        void alignAndSkipRestartMarker() {
            bitsLeft = 0;
            bitBuf = 0;
            if (bytePos + 1 < data.length && (data[bytePos] & 0xFF) == 0xFF) {
                int next = data[bytePos + 1] & 0xFF;
                if (next >= 0xD0 && next <= 0xD7) {
                    bytePos += 2;
                }
            }
        }
    }
}
