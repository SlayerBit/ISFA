package com.stegdetect.model;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Holds results of a known-cover vs suspect image forensic comparison.
 */
public class ComparisonResult {

    public static class SuspiciousRegion {
        private final int x;
        private final int y;
        private final int width;
        private final int height;
        private final long changedLsbs;
        private final double changedLsbPercent;
        private final int maxChannelDelta;

        public SuspiciousRegion(int x, int y, int width, int height,
                                long changedLsbs, double changedLsbPercent, int maxChannelDelta) {
            this.x = x;
            this.y = y;
            this.width = width;
            this.height = height;
            this.changedLsbs = changedLsbs;
            this.changedLsbPercent = changedLsbPercent;
            this.maxChannelDelta = maxChannelDelta;
        }

        public int getX() { return x; }
        public int getY() { return y; }
        public int getWidth() { return width; }
        public int getHeight() { return height; }
        public long getChangedLsbs() { return changedLsbs; }
        public double getChangedLsbPercent() { return changedLsbPercent; }
        public int getMaxChannelDelta() { return maxChannelDelta; }
    }

    private String originalPath;
    private String suspectPath;
    private String originalSha256;
    private String suspectSha256;
    private boolean identicalBytes;
    private int width;
    private int height;
    private boolean dimensionMismatch;
    private int suspectWidth;
    private int suspectHeight;

    private long totalPixels;
    private long changedPixels;
    private double changedPixelPercent;
    private long changedRedLsbs;
    private long changedGreenLsbs;
    private long changedBlueLsbs;
    private double changedLsbPercent;
    private long plusMinusOneChanges;
    private long largerThanOneChanges;
    private int maxAbsDelta;
    private double mae;
    private double psnrDb;
    private final long[] bitPlaneChangedCounts = new long[8];
    private final List<SuspiciousRegion> suspiciousRegions = new ArrayList<>();

    private Path diffMapPath;
    private Path lsbDiffMapPath;

    public String getOriginalPath() { return originalPath; }
    public void setOriginalPath(String originalPath) { this.originalPath = originalPath; }
    public String getSuspectPath() { return suspectPath; }
    public void setSuspectPath(String suspectPath) { this.suspectPath = suspectPath; }
    public String getOriginalSha256() { return originalSha256; }
    public void setOriginalSha256(String originalSha256) { this.originalSha256 = originalSha256; }
    public String getSuspectSha256() { return suspectSha256; }
    public void setSuspectSha256(String suspectSha256) { this.suspectSha256 = suspectSha256; }
    public boolean isIdenticalBytes() { return identicalBytes; }
    public void setIdenticalBytes(boolean identicalBytes) { this.identicalBytes = identicalBytes; }
    public int getWidth() { return width; }
    public void setWidth(int width) { this.width = width; }
    public int getHeight() { return height; }
    public void setHeight(int height) { this.height = height; }
    public boolean isDimensionMismatch() { return dimensionMismatch; }
    public void setDimensionMismatch(boolean dimensionMismatch) { this.dimensionMismatch = dimensionMismatch; }
    public int getSuspectWidth() { return suspectWidth; }
    public void setSuspectWidth(int suspectWidth) { this.suspectWidth = suspectWidth; }
    public int getSuspectHeight() { return suspectHeight; }
    public void setSuspectHeight(int suspectHeight) { this.suspectHeight = suspectHeight; }
    public long getTotalPixels() { return totalPixels; }
    public void setTotalPixels(long totalPixels) { this.totalPixels = totalPixels; }
    public long getChangedPixels() { return changedPixels; }
    public void setChangedPixels(long changedPixels) { this.changedPixels = changedPixels; }
    public double getChangedPixelPercent() { return changedPixelPercent; }
    public void setChangedPixelPercent(double changedPixelPercent) { this.changedPixelPercent = changedPixelPercent; }
    public long getChangedRedLsbs() { return changedRedLsbs; }
    public void setChangedRedLsbs(long changedRedLsbs) { this.changedRedLsbs = changedRedLsbs; }
    public long getChangedGreenLsbs() { return changedGreenLsbs; }
    public void setChangedGreenLsbs(long changedGreenLsbs) { this.changedGreenLsbs = changedGreenLsbs; }
    public long getChangedBlueLsbs() { return changedBlueLsbs; }
    public void setChangedBlueLsbs(long changedBlueLsbs) { this.changedBlueLsbs = changedBlueLsbs; }
    public double getChangedLsbPercent() { return changedLsbPercent; }
    public void setChangedLsbPercent(double changedLsbPercent) { this.changedLsbPercent = changedLsbPercent; }
    public long getPlusMinusOneChanges() { return plusMinusOneChanges; }
    public void setPlusMinusOneChanges(long plusMinusOneChanges) { this.plusMinusOneChanges = plusMinusOneChanges; }
    public long getLargerThanOneChanges() { return largerThanOneChanges; }
    public void setLargerThanOneChanges(long largerThanOneChanges) { this.largerThanOneChanges = largerThanOneChanges; }
    public int getMaxAbsDelta() { return maxAbsDelta; }
    public void setMaxAbsDelta(int maxAbsDelta) { this.maxAbsDelta = maxAbsDelta; }
    public double getMae() { return mae; }
    public void setMae(double mae) { this.mae = mae; }
    public double getPsnrDb() { return psnrDb; }
    public void setPsnrDb(double psnrDb) { this.psnrDb = psnrDb; }
    public long[] getBitPlaneChangedCounts() { return bitPlaneChangedCounts; }
    public List<SuspiciousRegion> getSuspiciousRegions() { return suspiciousRegions; }
    public Path getDiffMapPath() { return diffMapPath; }
    public void setDiffMapPath(Path diffMapPath) { this.diffMapPath = diffMapPath; }
    public Path getLsbDiffMapPath() { return lsbDiffMapPath; }
    public void setLsbDiffMapPath(Path lsbDiffMapPath) { this.lsbDiffMapPath = lsbDiffMapPath; }
}
