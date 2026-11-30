package com.stegdetect.model;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Stores EXIF metadata extracted from an image.
 * Uses a LinkedHashMap to preserve insertion order for display.
 */
public class MetadataResult {

    private final Map<String, String> metadata;
    private final java.util.List<String> observations;

    public MetadataResult() {
        this.metadata = new LinkedHashMap<>();
        this.observations = new java.util.ArrayList<>();
    }

    public void addEntry(String key, String value) {
        metadata.put(key, value);
    }

    public void addObservation(String observation) {
        observations.add(observation);
    }

    public Map<String, String> getMetadata() {
        return metadata;
    }

    public java.util.List<String> getObservations() {
        return observations;
    }

    public boolean isEmpty() {
        return metadata.isEmpty();
    }

    public String getValue(String key) {
        return metadata.get(key);
    }
}

