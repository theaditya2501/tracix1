package com.tracix.security;

public enum ThreatType {
    PORT_SCAN,
    SYN_FLOOD,
    ARP_SPOOF,
    DNS_SPOOF,
    MITM,
    BEACONING,
    DATA_EXFILTRATION,
    DDOS,
    WEAK_TLS,
    INSECURE_HTTP,
    SUSPICIOUS_DOMAIN,
    NEW_DEVICE // Changed from ROGUE_DEVICE
}