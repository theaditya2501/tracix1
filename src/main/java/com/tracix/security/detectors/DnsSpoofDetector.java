package com.tracix.security.detectors;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.*;
import org.pcap4j.packet.UdpPacket;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public class DnsSpoofDetector implements RuleEngine {
    private static final Logger logger = LoggerFactory.getLogger(DnsSpoofDetector.class);

    private final ThreatEngine threatEngine;

    // Track historical resolutions for domain -> list of observed IPs
    private final Map<String, Set<String>> domainResolutionHistory = new ConcurrentHashMap<>();

    // Known public domains often targeted or tested
    private static final List<String> SENSITIVE_DOMAINS = List.of(
            "google.com", "accounts.google.com", "microsoft.com", "login.microsoftonline.com",
            "apple.com", "icloud.com", "amazon.com", "github.com", "bank", "paypal.com"
    );

    public DnsSpoofDetector(ThreatEngine threatEngine) {
        this.threatEngine = threatEngine;
    }

    @Override
    public void processPacket(CapturedPacket packet, List<Connection> activeConnections) {
        if (packet == null || packet.getRawPacket() == null) return;

        UdpPacket udp = packet.getRawPacket().get(UdpPacket.class);
        if (udp == null || udp.getPayload() == null || udp.getHeader() == null) return;

        int srcPort = udp.getHeader().getSrcPort().valueAsInt();
        if (srcPort != 53) return; // Must be DNS response

        byte[] payload = udp.getPayload().getRawData();
        if (payload.length < 12) return;

        try {
            boolean isResponse = (payload[2] & 0x80) != 0;
            if (!isResponse) return;

            int questionCount = ((payload[4] & 0xFF) << 8) | (payload[5] & 0xFF);
            int answerCount = ((payload[6] & 0xFF) << 8) | (payload[7] & 0xFF);
            if (questionCount == 0 || answerCount == 0) return;

            int ptr = 12;

            // Extract Domain Name from Question Section
            StringBuilder domainBuilder = new StringBuilder();
            for (int i = 0; i < questionCount; i++) {
                while (ptr < payload.length && payload[ptr] != 0) {
                    int labelLen = payload[ptr] & 0xFF;
                    ptr++;
                    if (ptr + labelLen > payload.length) break;
                    domainBuilder.append(new String(payload, ptr, labelLen)).append(".");
                    ptr += labelLen;
                }
                if (ptr < payload.length && payload[ptr] == 0) ptr++; // Skip zero terminator
            }
            String domain = domainBuilder.toString().toLowerCase(Locale.ROOT);
            if (domain.endsWith(".")) domain = domain.substring(0, domain.length() - 1);

            // Skip remainder of question section (Type: 2 bytes, Class: 2 bytes)
            ptr += 4;

            String dnsServerIp = packet.getSource();
            String queryClientIp = packet.getDestination();

            // Read Answers
            for (int i = 0; i < answerCount; i++) {
                if (ptr >= payload.length) break;

                // Handle DNS name compression or uncompressed name
                if ((payload[ptr] & 0xC0) == 0xC0) {
                    ptr += 2;
                } else {
                    while (ptr < payload.length && payload[ptr] != 0) {
                        ptr += (payload[ptr] & 0xFF) + 1;
                    }
                    ptr += 1;
                }

                if (ptr + 10 > payload.length) break;
                int type = ((payload[ptr] & 0xFF) << 8) | (payload[ptr + 1] & 0xFF);
                ptr += 2; // type
                ptr += 2; // class
                ptr += 4; // TTL
                int rdLength = ((payload[ptr] & 0xFF) << 8) | (payload[ptr + 1] & 0xFF);
                ptr += 2;

                if (type == 1 && rdLength == 4 && ptr + 4 <= payload.length) { // Type A (IPv4)
                    byte[] ipBytes = new byte[4];
                    System.arraycopy(payload, ptr, ipBytes, 0, 4);
                    String resolvedIp = InetAddress.getByAddress(ipBytes).getHostAddress();

                    analyzeDnsResolution(dnsServerIp, queryClientIp, domain, resolvedIp, packet);
                }
                ptr += rdLength;
            }
        } catch (Exception e) {
            // Ignore malformed or truncated packets
        }
    }

    private void analyzeDnsResolution(String dnsServerIp, String clientIp, String domain, String resolvedIp, CapturedPacket packet) {
        if (domain.isEmpty() || resolvedIp == null) return;

        // 1. Sinkhole detection (Pi-hole, AdGuard Home, 0.0.0.0 or 127.0.0.1)
        if (resolvedIp.equals("0.0.0.0") || resolvedIp.equals("127.0.0.1")) {
            logger.debug("DNS sinkhole resolution: {} -> {}", domain, resolvedIp);
            return; // Normal ad-blocker / sinkhole behavior, not a spoof
        }

        boolean isPrivateResolved = isPrivateIp(resolvedIp);
        boolean isPrivateServer = isPrivateIp(dnsServerIp);
        boolean isGatewayServer = isLikelyGatewayOrDnsServer(dnsServerIp);

        boolean isTargetDomain = SENSITIVE_DOMAINS.stream().anyMatch(domain::contains);

        // Record history with capacity bounds
        if (domainResolutionHistory.size() >= 500 && !domainResolutionHistory.containsKey(domain)) {
            Iterator<String> it = domainResolutionHistory.keySet().iterator();
            int toRemove = 50;
            while (it.hasNext() && toRemove > 0) {
                it.next();
                it.remove();
                toRemove--;
            }
        }
        Set<String> history = domainResolutionHistory.computeIfAbsent(domain, k -> ConcurrentHashMap.newKeySet());
        if (history.size() < 5) {
            history.add(resolvedIp);
        }

        // Item 2: Nuanced analysis instead of automatic CRITICAL spoof
        if (isTargetDomain && isPrivateResolved) {
            if (isGatewayServer) {
                // Resolution through default router / local gateway (Pi-hole / split DNS / dev proxy / captive portal)
                String correlationKey = "DNS_ANOMALY_LOCAL:" + domain + ":" + dnsServerIp;
                threatEngine.addThreat(new Threat(
                        ThreatType.DNS_SPOOF,
                        ThreatLevel.MEDIUM,
                        dnsServerIp,
                        String.format("Possible DNS Anomaly (Confidence: 68%%): Public domain %s resolved to private IP %s via gateway resolver %s. Likely split-horizon DNS, enterprise proxy, or Pi-hole sinkhole.",
                                domain, resolvedIp, dnsServerIp),
                        "Verify internal DNS routing table, captive portal redirect, or corporate proxy settings.",
                        correlationKey,
                        packet
                ));
            } else if (isPrivateServer) {
                // Response came from a non-gateway private IP (possible rogue DNS server on LAN)
                String correlationKey = "DNS_SPOOF_ROGUE:" + domain + ":" + dnsServerIp;
                threatEngine.addThreat(new Threat(
                        ThreatType.DNS_SPOOF,
                        ThreatLevel.CRITICAL,
                        dnsServerIp,
                        String.format("Critical DNS spoofing (Confidence: 94%%): Rogue LAN host %s answered DNS query for %s with private redirect to %s.",
                                dnsServerIp, domain, resolvedIp),
                        "Isolate host " + dnsServerIp + " immediately. Inspect LAN for rogue DHCP or unauthorized DNS service.",
                        correlationKey,
                        packet
                ));
            }
        }
    }

    private boolean isPrivateIp(String ip) {
        if (ip == null) return false;
        return ip.startsWith("192.168.") || ip.startsWith("10.") || ip.startsWith("172.16.")
                || ip.startsWith("172.17.") || ip.startsWith("172.18.") || ip.startsWith("172.19.")
                || ip.startsWith("172.20.") || ip.startsWith("172.21.") || ip.startsWith("172.22.")
                || ip.startsWith("172.23.") || ip.startsWith("172.24.") || ip.startsWith("172.25.")
                || ip.startsWith("172.26.") || ip.startsWith("172.27.") || ip.startsWith("172.28.")
                || ip.startsWith("172.29.") || ip.startsWith("172.30.") || ip.startsWith("172.31.")
                || ip.startsWith("127.");
    }

    private boolean isLikelyGatewayOrDnsServer(String ip) {
        if (ip == null) return false;
        // Common router/gateway/local resolver IPs (x.x.x.1, x.x.x.254, or well known DNS)
        return ip.endsWith(".1") || ip.endsWith(".254") || ip.equals("127.0.0.1")
                || ip.equals("1.1.1.1") || ip.equals("8.8.8.8") || ip.equals("8.8.4.4") || ip.equals("9.9.9.9");
    }

    public void clear() {
        domainResolutionHistory.clear();
    }
}