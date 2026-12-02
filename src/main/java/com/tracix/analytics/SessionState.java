package com.tracix.analytics;

public enum SessionState {
    NEW("New", "#38BDF8"),
    ACTIVE("Active", "#10B981"),
    IDLE("Idle", "#F59E0B"),
    CLOSED("Closed", "#64748B"),
    EXPIRED("Expired", "#475569");

    private final String displayName;
    private final String colorHex;

    SessionState(String displayName, String colorHex) {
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
