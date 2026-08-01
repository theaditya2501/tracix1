package com.tracix.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

public class InspectionResult {

    // LinkedHashMap preserves insertion order (Frame -> Ethernet -> IPv4 -> TCP)
    private final LinkedHashMap<String, Map<String, String>> layers = new LinkedHashMap<>();

    public void addLayer(String layerName, Map<String, String> fields) {
        if (layerName != null && fields != null) {
            layers.put(layerName, fields);
        }
    }

    public Map<String, Map<String, String>> getLayers() {
        return Collections.unmodifiableMap(layers);
    }
}