package com.tracix.security;

public enum ThreatLevel {
    INFO,       // e.g., New device joined
    LOW,        // e.g., Insecure HTTP
    MEDIUM,     // e.g., Weak TLS
    HIGH,       // e.g., Port Scan
    CRITICAL    // e.g., ARP Spoof / MITM
}