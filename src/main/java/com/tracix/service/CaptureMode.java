package com.tracix.service;

import org.pcap4j.core.PcapNetworkInterface.PromiscuousMode;

public enum CaptureMode {
    STANDARD("Standard (Host Monitoring)", PromiscuousMode.NONPROMISCUOUS, "Captures traffic destined to or sent by this local adapter."),
    PROMISCUOUS("Promiscuous (LAN Security Monitoring)", PromiscuousMode.PROMISCUOUS, "Captures all packets on the network wire regardless of destination. Requires NPcap promiscuous support / Admin privileges.");

    private final String displayName;
    private final PromiscuousMode pcapMode;
    private final String description;

    CaptureMode(String displayName, PromiscuousMode pcapMode, String description) {
        this.displayName = displayName;
        this.pcapMode = pcapMode;
        this.description = description;
    }

    public String getDisplayName() {
        return displayName;
    }

    public PromiscuousMode getPcapMode() {
        return pcapMode;
    }

    public String getDescription() {
        return description;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
