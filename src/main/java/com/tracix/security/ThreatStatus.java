package com.tracix.security;

public enum ThreatStatus {
    NEW("New", "#EF4444"),
    INVESTIGATING("Investigating", "#F59E0B"),
    CONFIRMED("Confirmed", "#F97316"),
    RESOLVED("Resolved", "#10B981"),
    FALSE_POSITIVE("False Positive", "#64748B");

    private final String displayName;
    private final String colorHex;

    ThreatStatus(String displayName, String colorHex) {
        this.displayName = displayName;
        this.colorHex = colorHex;
    }

    public String getDisplayName() {
        return displayName;
    }

    public String getColorHex() {
        return colorHex;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
