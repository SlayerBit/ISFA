package com.stegdetect.data;

import java.awt.image.BufferedImage;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Random;

/**
 * Reproducible spatial-domain LSB steganographic embedder and extractor.
 *
 * Supports:
 * 1. Sequential RGB LSB replacement (raster scan order)
 * 2. Deterministic PRNG-seeded randomized RGB LSB replacement (O(k) memory sparse Fisher-Yates)
 * 3. Deterministic PRNG-seeded randomized RGB LSB matching (+/-1 embedding)
 * 4. Exact bit-for-bit payload extraction and verification
 */
public class StegoEmbedder {

    public static BufferedImage embedSequential(BufferedImage cover, byte[] payload) {
        int width = cover.getWidth();
        int height = cover.getHeight();
        long totalCapacityBits = (long) width * height * 3L;

        byte[] dataWithHeader = createDataWithHeader(payload);
        long totalBitsToEmbed = (long) dataWithHeader.length * 8L;

        if (totalBitsToEmbed > totalCapacityBits) {
            throw new IllegalArgumentException(String.format(
                    "Payload exceeds image capacity: %d bits required, %d bits available",
                    totalBitsToEmbed, totalCapacityBits));
        }

        BufferedImage stego = copyImage(cover);
        int bitIdx = 0;

        for (int y = 0; y < height && bitIdx < totalBitsToEmbed; y++) {
            for (int x = 0; x < width && bitIdx < totalBitsToEmbed; x++) {
                int rgb = stego.getRGB(x, y);
                int r = (rgb >> 16) & 0xFF;
                int g = (rgb >> 8) & 0xFF;
                int b = rgb & 0xFF;

                if (bitIdx < totalBitsToEmbed) r = setLsb(r, getBit(dataWithHeader, bitIdx++));
                if (bitIdx < totalBitsToEmbed) g = setLsb(g, getBit(dataWithHeader, bitIdx++));
                if (bitIdx < totalBitsToEmbed) b = setLsb(b, getBit(dataWithHeader, bitIdx++));

                stego.setRGB(x, y, (r << 16) | (g << 8) | b);
            }
        }
        return stego;
    }

    public static byte[] extractSequential(BufferedImage stego) {
        int width = stego.getWidth();
        int height = stego.getHeight();
        long totalCapacityBits = (long) width * height * 3L;
        if (totalCapacityBits < 32) return new byte[0];

        byte[] headerBytes = new byte[4];
        int bitIdx = 0;

        outerHeader:
        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                int rgb = stego.getRGB(x, y);
                int[] channels = {(rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF, rgb & 0xFF};
                for (int c : channels) {
                    if (bitIdx < 32) {
                        setBit(headerBytes, bitIdx++, c & 1);
                    } else {
                        break outerHeader;
                    }
                }
            }
        }

        int payloadLength = ByteBuffer.wrap(headerBytes).getInt();
        if (payloadLength < 0 || ((long) payloadLength + 4L) * 8L > totalCapacityBits) {
            return new byte[0];
        }

        byte[] payload = new byte[payloadLength];
        int targetBit = 0;
        int totalPayloadBits = payloadLength * 8;
        int currentBit = 0;

        outerPayload:
        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                int rgb = stego.getRGB(x, y);
                int[] channels = {(rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF, rgb & 0xFF};
                for (int c : channels) {
                    if (currentBit < 32) {
                        currentBit++;
                    } else if (targetBit < totalPayloadBits) {
                        setBit(payload, targetBit++, c & 1);
                        currentBit++;
                    } else {
                        break outerPayload;
                    }
                }
            }
        }
        return payload;
    }

    public static BufferedImage embedRandomized(BufferedImage cover, byte[] payload, long seed) {
        return embedRandomizedInternal(cover, payload, seed, false);
    }

    /**
     * Embeds a payload using LSB Matching (+/-1 embedding) at pseudo-random RGB positions.
     * Avoids PoV pair-equalization asymmetry by randomly incrementing or decrementing +/-1
     * when the pixel LSB does not match the target bit.
     */
    public static BufferedImage embedLsbMatching(BufferedImage cover, byte[] payload, long seed) {
        return embedRandomizedInternal(cover, payload, seed, true);
    }

    private static BufferedImage embedRandomizedInternal(BufferedImage cover, byte[] payload,
                                                         long seed, boolean matchingMode) {
        int width = cover.getWidth();
        int height = cover.getHeight();
        long totalSlotsLong = (long) width * height * 3L;
        if (totalSlotsLong > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("Image too large for slot indexing");
        }
        int totalSlots = (int) totalSlotsLong;

        byte[] dataWithHeader = createDataWithHeader(payload);
        long totalBitsLong = (long) dataWithHeader.length * 8L;
        if (totalBitsLong > totalSlotsLong) {
            throw new IllegalArgumentException("Payload exceeds capacity");
        }
        int totalBitsToEmbed = (int) totalBitsLong;

        int[] selectedSlots = sampleRandomSlots(totalSlots, totalBitsToEmbed, seed);
        Random stepRng = new Random(seed ^ 0x9E3779B97F4A7C15L);

        BufferedImage stego = copyImage(cover);
        for (int b = 0; b < totalBitsToEmbed; b++) {
            int slot = selectedSlots[b];
            int pixelIdx = slot / 3;
            int channelIdx = slot % 3;
            int x = pixelIdx % width;
            int y = pixelIdx / width;

            int rgb = stego.getRGB(x, y);
            int r = (rgb >> 16) & 0xFF;
            int g = (rgb >> 8) & 0xFF;
            int bChannel = rgb & 0xFF;

            int bitVal = getBit(dataWithHeader, b);
            if (matchingMode) {
                if (channelIdx == 0) r = matchLsb(r, bitVal, stepRng);
                else if (channelIdx == 1) g = matchLsb(g, bitVal, stepRng);
                else bChannel = matchLsb(bChannel, bitVal, stepRng);
            } else {
                if (channelIdx == 0) r = setLsb(r, bitVal);
                else if (channelIdx == 1) g = setLsb(g, bitVal);
                else bChannel = setLsb(bChannel, bitVal);
            }
            stego.setRGB(x, y, (r << 16) | (g << 8) | bChannel);
        }
        return stego;
    }

    /**
     * Embeds a payload into a specific rectangular region (ROI) for localized anomaly testing.
     */
    public static BufferedImage embedInRegion(BufferedImage cover, byte[] payload,
                                              int regionX, int regionY, int regionW, int regionH) {
        int width = cover.getWidth();
        int height = cover.getHeight();
        int x0 = Math.max(0, regionX);
        int y0 = Math.max(0, regionY);
        int x1 = Math.min(width, regionX + regionW);
        int y1 = Math.min(height, regionY + regionH);

        long capBits = (long) Math.max(0, x1 - x0) * Math.max(0, y1 - y0) * 3L;
        byte[] dataWithHeader = createDataWithHeader(payload);
        long totalBits = (long) dataWithHeader.length * 8L;
        if (totalBits > capBits) {
            throw new IllegalArgumentException("Payload exceeds ROI capacity");
        }

        BufferedImage stego = copyImage(cover);
        int bitIdx = 0;
        for (int y = y0; y < y1 && bitIdx < totalBits; y++) {
            for (int x = x0; x < x1 && bitIdx < totalBits; x++) {
                int rgb = stego.getRGB(x, y);
                int r = (rgb >> 16) & 0xFF;
                int g = (rgb >> 8) & 0xFF;
                int b = rgb & 0xFF;
                if (bitIdx < totalBits) r = setLsb(r, getBit(dataWithHeader, bitIdx++));
                if (bitIdx < totalBits) g = setLsb(g, getBit(dataWithHeader, bitIdx++));
                if (bitIdx < totalBits) b = setLsb(b, getBit(dataWithHeader, bitIdx++));
                stego.setRGB(x, y, (r << 16) | (g << 8) | b);
            }
        }
        return stego;
    }

    public static byte[] extractRandomized(BufferedImage stego, long seed) {
        int width = stego.getWidth();
        int height = stego.getHeight();
        long totalSlotsLong = (long) width * height * 3L;
        if (totalSlotsLong < 32 || totalSlotsLong > Integer.MAX_VALUE) return new byte[0];
        int totalSlots = (int) totalSlotsLong;

        // First sample 32 header slots with sparse Fisher-Yates
        Random rng = new Random(seed);
        Map<Integer, Integer> swapped = new HashMap<>(64);
        byte[] headerBytes = new byte[4];
        for (int b = 0; b < 32; b++) {
            int j = b + rng.nextInt(totalSlots - b);
            int valB = swapped.getOrDefault(b, b);
            int valJ = swapped.getOrDefault(j, j);
            swapped.put(j, valB);
            int slot = valJ;
            setBit(headerBytes, b, readSlotLsb(stego, slot, width));
        }

        int payloadLength = ByteBuffer.wrap(headerBytes).getInt();
        if (payloadLength < 0 || ((long) payloadLength + 4L) * 8L > totalSlotsLong) {
            return new byte[0];
        }

        byte[] payload = new byte[payloadLength];
        int totalBits = payloadLength * 8;
        for (int b = 0; b < totalBits; b++) {
            int step = 32 + b;
            int j = step + rng.nextInt(totalSlots - step);
            int valStep = swapped.getOrDefault(step, step);
            int valJ = swapped.getOrDefault(j, j);
            swapped.put(j, valStep);
            setBit(payload, b, readSlotLsb(stego, valJ, width));
        }

        return payload;
    }

    /**
     * Samples k distinct indices from [0, totalSlots) using sparse Fisher-Yates in O(k) memory.
     */
    private static int[] sampleRandomSlots(int totalSlots, int k, long seed) {
        Random rng = new Random(seed);
        Map<Integer, Integer> swapped = new HashMap<>(Math.min(totalSlots, Math.max(64, k * 2)));
        int[] result = new int[k];
        for (int i = 0; i < k; i++) {
            int j = i + rng.nextInt(totalSlots - i);
            int valI = swapped.getOrDefault(i, i);
            int valJ = swapped.getOrDefault(j, j);
            swapped.put(j, valI);
            swapped.remove(i);
            result[i] = valJ;
        }
        return result;
    }

    private static int readSlotLsb(BufferedImage img, int slot, int width) {
        int pixelIdx = slot / 3;
        int channelIdx = slot % 3;
        int x = pixelIdx % width;
        int y = pixelIdx / width;
        int rgb = img.getRGB(x, y);
        if (channelIdx == 0) return (rgb >> 16) & 1;
        if (channelIdx == 1) return (rgb >> 8) & 1;
        return rgb & 1;
    }

    public static boolean verifyExtraction(BufferedImage stego, byte[] originalPayload,
                                           boolean randomized, long seed) {
        byte[] extracted = randomized
                ? extractRandomized(stego, seed)
                : extractSequential(stego);
        return Arrays.equals(extracted, originalPayload);
    }

    private static byte[] createDataWithHeader(byte[] payload) {
        byte[] data = new byte[4 + payload.length];
        data[0] = (byte) ((payload.length >> 24) & 0xFF);
        data[1] = (byte) ((payload.length >> 16) & 0xFF);
        data[2] = (byte) ((payload.length >> 8) & 0xFF);
        data[3] = (byte) (payload.length & 0xFF);
        System.arraycopy(payload, 0, data, 4, payload.length);
        return data;
    }

    private static int getBit(byte[] data, int bitIndex) {
        int byteIndex = bitIndex / 8;
        int bitOffset = 7 - (bitIndex % 8);
        return (data[byteIndex] >> bitOffset) & 1;
    }

    private static void setBit(byte[] data, int bitIndex, int bitValue) {
        int byteIndex = bitIndex / 8;
        int bitOffset = 7 - (bitIndex % 8);
        if (bitValue == 1) {
            data[byteIndex] |= (1 << bitOffset);
        } else {
            data[byteIndex] &= ~(1 << bitOffset);
        }
    }

    private static int setLsb(int val, int bit) {
        return (val & 0xFE) | (bit & 1);
    }

    private static int matchLsb(int val, int bit, Random rng) {
        if ((val & 1) == bit) return val;
        if (val == 0) return 1;
        if (val == 255) return 254;
        return rng.nextBoolean() ? val + 1 : val - 1;
    }

    private static BufferedImage copyImage(BufferedImage src) {
        BufferedImage copy = new BufferedImage(src.getWidth(), src.getHeight(), BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < src.getHeight(); y++) {
            for (int x = 0; x < src.getWidth(); x++) {
                copy.setRGB(x, y, src.getRGB(x, y));
            }
        }
        return copy;
    }
}
