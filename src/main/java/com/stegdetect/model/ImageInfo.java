package com.stegdetect.model;

/**
 * Holds basic image properties identified during evidence acquisition.
 * Includes file name, format, size, dimensions, and file path.
 */
public class ImageInfo {

    private final String fileName;
    private final String filePath;
    private final String format;
    private final long fileSizeBytes;
    private final int width;
    private final int height;

    public ImageInfo(String fileName, String filePath, String format,
                     long fileSizeBytes, int width, int height) {
        this.fileName = fileName;
        this.filePath = filePath;
        this.format = format;
        this.fileSizeBytes = fileSizeBytes;
        this.width = width;
        this.height = height;
    }

    public String getFileName() {
        return fileName;
    }

    public String getFilePath() {
        return filePath;
    }

    public String getFormat() {
        return format;
    }

    public long getFileSizeBytes() {
        return fileSizeBytes;
    }

    /**
     * Returns a human-readable file size string.
     */
    public String getFileSizeFormatted() {
        if (fileSizeBytes < 1024) return fileSizeBytes + " bytes";
        double kb = fileSizeBytes / 1024.0;
        if (kb < 1024) return String.format(java.util.Locale.ROOT, "%.2f KB", kb);
        double mb = kb / 1024.0;
        return String.format(java.util.Locale.ROOT, "%.2f MB", mb);
    }

    public int getWidth() {
        return width;
    }

    public int getHeight() {
        return height;
    }

    public long getTotalPixels() {
        return (long) width * height;
    }

    @Override
    public String toString() {
        return String.format("%s (%s) — %dx%d — %s",
                fileName, format.toUpperCase(), width, height, getFileSizeFormatted());
    }
}

