package com.stegdetect.metadata;

import com.stegdetect.model.MetadataResult;
import org.apache.commons.imaging.Imaging;
import org.apache.commons.imaging.common.ImageMetadata;
import org.apache.commons.imaging.formats.jpeg.JpegImageMetadata;
import org.apache.commons.imaging.formats.tiff.TiffField;
import org.apache.commons.imaging.formats.tiff.TiffImageMetadata;
import org.apache.commons.imaging.formats.tiff.constants.ExifTagConstants;
import org.apache.commons.imaging.formats.tiff.constants.GpsTagConstants;
import org.apache.commons.imaging.formats.tiff.constants.TiffTagConstants;
import org.apache.commons.imaging.formats.tiff.taginfos.TagInfo;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;

/**
 * Extracts EXIF metadata from image files using Apache Commons Imaging.
 *
 * EXIF (Exchangeable Image File Format) metadata can contain:
 * - Camera make and model
 * - Date and time the photo was taken
 * - GPS coordinates (latitude/longitude)
 * - Software used to edit the image
 * - Exposure settings, focal length, etc.
 *
 * In digital forensics, metadata analysis can help:
 * - Establish when and where an image was created
 * - Identify the device used
 * - Detect if an image has been processed by software
 * - Note if metadata has been stripped (which may or may not be significant)
 */
public class ExifExtractor {

    /**
     * Extracts EXIF metadata from the given image file.
     *
     * @param imagePath path to the image file
     * @return MetadataResult containing extracted metadata and observations
     */
    public MetadataResult extract(Path imagePath) {
        MetadataResult result = new MetadataResult();
        File file = imagePath.toFile();

        try {
            ImageMetadata rawMetadata = Imaging.getMetadata(file);

            if (rawMetadata == null) {
                result.addObservation("No EXIF metadata found in this image.");
                result.addObservation("Note: Many image formats (PNG, BMP) typically do not contain EXIF data. "
                        + "Absence of metadata does not necessarily indicate tampering.");
                return result;
            }

            if (rawMetadata instanceof JpegImageMetadata jpegMetadata) {
                extractJpegExif(jpegMetadata, result);
            } else if (rawMetadata instanceof TiffImageMetadata tiffMetadata) {
                extractTiffExif(tiffMetadata, result);
            } else {
                // For other formats, try to extract available items
                extractGenericMetadata(rawMetadata, result);
            }

            // Add observations about completeness
            if (result.isEmpty()) {
                result.addObservation("Metadata structure was present but contained no readable fields.");
            }

        } catch (Exception e) {
            result.addObservation("Metadata extraction encountered an error: " + e.getMessage());
            result.addObservation("This may indicate an unsupported format or corrupted metadata.");
        }

        return result;
    }

    /**
     * Extracts EXIF fields from a JPEG image.
     */
    private void extractJpegExif(JpegImageMetadata jpegMetadata, MetadataResult result) {
        // Camera information
        extractTagSafe(jpegMetadata, TiffTagConstants.TIFF_TAG_MAKE, "Camera Make", result);
        extractTagSafe(jpegMetadata, TiffTagConstants.TIFF_TAG_MODEL, "Camera Model", result);

        // Date and time
        extractTagSafe(jpegMetadata, TiffTagConstants.TIFF_TAG_DATE_TIME, "Date/Time", result);
        extractTagSafe(jpegMetadata, ExifTagConstants.EXIF_TAG_DATE_TIME_ORIGINAL,
                "Date/Time Original", result);
        extractTagSafe(jpegMetadata, ExifTagConstants.EXIF_TAG_DATE_TIME_DIGITIZED,
                "Date/Time Digitized", result);

        // Software
        extractTagSafe(jpegMetadata, TiffTagConstants.TIFF_TAG_SOFTWARE, "Software", result);

        // Image details
        extractTagSafe(jpegMetadata, ExifTagConstants.EXIF_TAG_EXIF_IMAGE_WIDTH,
                "EXIF Image Width", result);
        extractTagSafe(jpegMetadata, ExifTagConstants.EXIF_TAG_EXIF_IMAGE_LENGTH,
                "EXIF Image Height", result);
        extractTagSafe(jpegMetadata, TiffTagConstants.TIFF_TAG_IMAGE_DESCRIPTION,
                "Image Description", result);
        extractTagSafe(jpegMetadata, TiffTagConstants.TIFF_TAG_ARTIST, "Artist", result);
        extractTagSafe(jpegMetadata, TiffTagConstants.TIFF_TAG_COPYRIGHT, "Copyright", result);

        // Exposure info
        extractTagSafe(jpegMetadata, ExifTagConstants.EXIF_TAG_EXPOSURE_TIME,
                "Exposure Time", result);
        extractTagSafe(jpegMetadata, ExifTagConstants.EXIF_TAG_FNUMBER, "F-Number", result);
        extractTagSafe(jpegMetadata, ExifTagConstants.EXIF_TAG_ISO, "ISO", result);
        extractTagSafe(jpegMetadata, ExifTagConstants.EXIF_TAG_FOCAL_LENGTH,
                "Focal Length", result);

        // GPS information
        extractGpsInfo(jpegMetadata, result);

        // Observations about missing fields
        if (result.getValue("Camera Make") == null && result.getValue("Camera Model") == null) {
            result.addObservation("No camera make/model information found. "
                    + "This may indicate the image was created by software or that metadata was stripped.");
        }
        if (result.getValue("Date/Time Original") == null) {
            result.addObservation("Original capture date/time is not available.");
        }
        if (result.getValue("Software") != null) {
            result.addObservation("Software field present: " + result.getValue("Software")
                    + " — this indicates the image may have been processed or edited.");
        }
    }

    /**
     * Extracts EXIF from TIFF metadata.
     */
    private void extractTiffExif(TiffImageMetadata tiffMetadata, MetadataResult result) {
        try {
            for (TiffField field : tiffMetadata.getAllFields()) {
                String name = field.getTagInfo().name;
                String value = field.getValueDescription();
                if (value != null && !value.isBlank()) {
                    result.addEntry(name, value);
                }
            }
        } catch (Exception e) {
            result.addObservation("Error reading TIFF metadata fields: " + e.getMessage());
        }
    }

    /**
     * Extracts metadata from formats that provide generic metadata items.
     */
    private void extractGenericMetadata(ImageMetadata rawMetadata, MetadataResult result) {
        try {
            for (ImageMetadata.ImageMetadataItem item : rawMetadata.getItems()) {
                String text = item.toString();
                // Attempt to split "key: value" pairs
                int colonIdx = text.indexOf(':');
                if (colonIdx > 0) {
                    String key = text.substring(0, colonIdx).trim();
                    String value = text.substring(colonIdx + 1).trim();
                    result.addEntry(key, value);
                } else {
                    result.addEntry("Metadata", text);
                }
            }
        } catch (Exception e) {
            result.addObservation("Error reading generic metadata: " + e.getMessage());
        }
    }

    /**
     * Safely extracts a single EXIF tag value.
     */
    private void extractTagSafe(JpegImageMetadata jpegMetadata, TagInfo tagInfo,
                                String displayName, MetadataResult result) {
        try {
            TiffField field = jpegMetadata.findExifValueWithExactMatch(tagInfo);
            if (field != null) {
                String value = field.getValueDescription();
                if (value != null && !value.isBlank()) {
                    result.addEntry(displayName, value.replace("'", "").trim());
                }
            }
        } catch (Exception e) {
            // Silently skip fields that cannot be read
        }
    }

    /**
     * Extracts GPS coordinates from JPEG EXIF metadata.
     */
    private void extractGpsInfo(JpegImageMetadata jpegMetadata, MetadataResult result) {
        try {
            TiffImageMetadata exifMetadata = jpegMetadata.getExif();
            if (exifMetadata != null) {
                TiffImageMetadata.GpsInfo gpsInfo = exifMetadata.getGpsInfo();
                if (gpsInfo != null) {
                    double latitude = gpsInfo.getLatitudeAsDegreesNorth();
                    double longitude = gpsInfo.getLongitudeAsDegreesEast();
                    result.addEntry("GPS Latitude", String.format(java.util.Locale.ROOT, "%.6f", latitude));
                    result.addEntry("GPS Longitude", String.format(java.util.Locale.ROOT, "%.6f", longitude));
                    result.addObservation(String.format(java.util.Locale.ROOT,
                            "GPS coordinates found: %.6f, %.6f — "
                                    + "the image contains geolocation information.",
                            latitude, longitude));
                } else {
                    result.addObservation("No GPS coordinates embedded in this image.");
                }
            }
        } catch (Exception e) {
            result.addObservation("Could not extract GPS data: " + e.getMessage());
        }
    }
}
