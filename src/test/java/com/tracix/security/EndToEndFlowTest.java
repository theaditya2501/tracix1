package com.tracix.security;

import com.tracix.ai.AIEngine;
import com.tracix.ai.ConfigLoader;
import com.tracix.ai.engine.ReportInsightEngine;
import com.tracix.ai.model.AIReport;
import com.tracix.analytics.AnalyticsService;
import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.detectors.DnsSpoofDetector;
import com.tracix.security.detectors.SynFloodDetector;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.*;
import org.pcap4j.packet.namednumber.*;
import org.pcap4j.util.MacAddress;

import java.io.File;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * End-to-end integration verification tests for critical TRACIX workflows:
 * - Whitelist lifecycle: UI Action -> Service -> WhitelistManager -> Storage -> Resolution -> Score -> Restart -> Suppression.
 * - Threat lifecycle transitions (NEW -> INVESTIGATING -> CONFIRMED -> RESOLVED, FALSE_POSITIVE).
 * - Single-source vs. Distributed SYN flood attack attribution.
 * - Telemetry threshold guard and buffer reset behavior.
 * - DNS anomaly (split-horizon / gateway) vs. Critical rogue DNS spoofing.
 * - Settings persistence and backend feature wiring.
 */
class EndToEndFlowTest {

    private File tempWhitelistFile;
    private WhitelistManager whitelistManager;
    private ThreatEngine threatEngine;
    private SecurityService securityService;

    @BeforeEach
    void setUp() throws Exception {
        tempWhitelistFile = File.createTempFile("tracix-e2e-whitelist", ".json");
        tempWhitelistFile.deleteOnExit();
        whitelistManager = new WhitelistManager(tempWhitelistFile);
        threatEngine = new ThreatEngine(whitelistManager);
        securityService = new SecurityService(threatEngine);
    }

    @AfterEach
    void tearDown() {
        if (tempWhitelistFile != null && tempWhitelistFile.exists()) {
            tempWhitelistFile.delete();
        }
    }

    private CapturedPacket createTcpPacket(String srcIp, String dstIp, int dstPort, boolean syn, boolean ack) throws Exception {
        Inet4Address src = (Inet4Address) InetAddress.getByName(srcIp);
        Inet4Address dst = (Inet4Address) InetAddress.getByName(dstIp);

        TcpPacket.Builder tcp = new TcpPacket.Builder()
                .srcPort(TcpPort.getInstance((short) 49152))
                .dstPort(TcpPort.getInstance((short) dstPort))
                .srcAddr(src)
                .dstAddr(dst)
                .sequenceNumber(100)
                .acknowledgmentNumber(ack ? 101 : 0)
                .syn(syn)
                .ack(ack)
                .correctChecksumAtBuild(false)
                .correctLengthAtBuild(true)
                .payloadBuilder(new UnknownPacket.Builder().rawData(new byte[]{}));

        IpV4Packet.Builder ipv4 = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .ttl((byte) 64)
                .protocol(IpNumber.TCP)
                .srcAddr(src)
                .dstAddr(dst)
                .correctChecksumAtBuild(false)
                .correctLengthAtBuild(true)
                .payloadBuilder(tcp);

        EthernetPacket.Builder eth = new EthernetPacket.Builder()
                .srcAddr(MacAddress.getByName("00:11:22:33:44:55"))
                .dstAddr(MacAddress.getByName("66:77:88:99:aa:bb"))
                .type(EtherType.IPV4)
                .payloadBuilder(ipv4)
                .paddingAtBuild(true);

        Packet p = eth.build();
        return new CapturedPacket(1, "12:00:00", srcIp, "49152", dstIp, String.valueOf(dstPort), "TCP", "SYN", p.length(), p);
    }

    private CapturedPacket createDnsResponsePacket(String serverIp, String clientIp, String domain, String answerIp) throws Exception {
        Inet4Address src = (Inet4Address) InetAddress.getByName(serverIp);
        Inet4Address dst = (Inet4Address) InetAddress.getByName(clientIp);

        byte[] domainBytes = encodeDnsDomain(domain);
        byte[] answerIpBytes = InetAddress.getByName(answerIp).getAddress();

        byte[] payload = new byte[12 + domainBytes.length + 4 + 2 + 2 + 2 + 4 + 2 + answerIpBytes.length];
        // Header
        payload[0] = 0x12; payload[1] = 0x34; // ID
        payload[2] = (byte) 0x81; payload[3] = (byte) 0x80; // QR=1 (Response), RD=1, RA=1
        payload[4] = 0x00; payload[5] = 0x01; // QDCOUNT = 1
        payload[6] = 0x00; payload[7] = 0x01; // ANCOUNT = 1

        // Question
        System.arraycopy(domainBytes, 0, payload, 12, domainBytes.length);
        int ptr = 12 + domainBytes.length;
        payload[ptr++] = 0x00; payload[ptr++] = 0x01; // QTYPE = A
        payload[ptr++] = 0x00; payload[ptr++] = 0x01; // QCLASS = IN

        // Answer
        payload[ptr++] = (byte) 0xC0; payload[ptr++] = 0x0C; // Pointer to domain
        payload[ptr++] = 0x00; payload[ptr++] = 0x01; // TYPE = A
        payload[ptr++] = 0x00; payload[ptr++] = 0x01; // CLASS = IN
        payload[ptr++] = 0x00; payload[ptr++] = 0x00; payload[ptr++] = 0x00; payload[ptr++] = 0x3C; // TTL = 60
        payload[ptr++] = 0x00; payload[ptr++] = 0x04; // RDLENGTH = 4
        System.arraycopy(answerIpBytes, 0, payload, ptr, 4);

        UdpPacket.Builder udp = new UdpPacket.Builder()
                .srcPort(UdpPort.getInstance((short) 53))
                .dstPort(UdpPort.getInstance((short) 54321))
                .srcAddr(src)
                .dstAddr(dst)
                .correctChecksumAtBuild(false)
                .correctLengthAtBuild(true)
                .payloadBuilder(new UnknownPacket.Builder().rawData(payload));

        IpV4Packet.Builder ipv4 = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .ttl((byte) 64)
                .protocol(IpNumber.UDP)
                .srcAddr(src)
                .dstAddr(dst)
                .correctChecksumAtBuild(false)
                .correctLengthAtBuild(true)
                .payloadBuilder(udp);

        EthernetPacket.Builder eth = new EthernetPacket.Builder()
                .srcAddr(MacAddress.getByName("00:11:22:33:44:55"))
                .dstAddr(MacAddress.getByName("66:77:88:99:aa:bb"))
                .type(EtherType.IPV4)
                .payloadBuilder(ipv4)
                .paddingAtBuild(true);

        Packet p = eth.build();
        return new CapturedPacket(1, "12:00:00", serverIp, "53", clientIp, "54321", "DNS", "DNS Response", p.length(), p);
    }

    private byte[] encodeDnsDomain(String domain) {
        String[] labels = domain.split("\\.");
        byte[] bytes = new byte[domain.length() + 2];
        int pos = 0;
        for (String label : labels) {
            bytes[pos++] = (byte) label.length();
            for (char c : label.toCharArray()) bytes[pos++] = (byte) c;
        }
        bytes[pos] = 0;
        return bytes;
    }

    @Test
    @DisplayName("End-to-End Whitelist Flow: UI Action -> Service -> WhitelistManager -> Storage -> Resolution -> Score -> Restart -> Suppression")
    void testCompleteWhitelistLifecycleEndToEnd() throws Exception {
        // 1. Initial State: Feed enough telemetry packets to establish baseline
        for (int i = 0; i < 30; i++) {
            securityService.processPacket(createTcpPacket("10.0.0.10", "10.0.0.1", 80, false, true), List.of());
        }

        SecurityRiskReport cleanReport = securityService.getRiskReport();
        assertTrue(cleanReport.isAssessmentAvailable(), "Baseline should be established after 30 packets");
        assertEquals(100, cleanReport.getSecurityScore(), "Baseline score with no threats should be 100");

        // Clear discovery/info events (e.g. NEW_DEVICE) from baseline packet processing
        threatEngine.clear();

        // 2. Introduce Threat from Host 10.0.0.50
        Threat threat = new Threat(ThreatType.ARP_SPOOF, ThreatLevel.CRITICAL, "10.0.0.50", "ARP spoof detected", "Isolate Host", "ARP_SPOOF:10.0.0.50", null);
        threatEngine.addThreat(threat);

        assertEquals(1, securityService.getActiveThreats().size());
        assertEquals("10.0.0.50", securityService.getActiveThreats().get(0).getSourceIp());

        // Score should drop due to Critical threat (-25 pts + hygiene credits)
        SecurityRiskReport penalizedReport = securityService.getRiskReport();
        assertTrue(penalizedReport.getSecurityScore() < 100, "Score must drop when active Critical threat exists");
        assertEquals(85, penalizedReport.getSecurityScore());

        // 3. User clicks "Whitelist Host" on Threat row
        securityService.whitelistIp("10.0.0.50", "authorized-scanner.local", "Approved vulnerability testing");

        // 4. Verify Whitelist Entry was recorded
        assertTrue(securityService.isWhitelisted("10.0.0.50"), "IP should now be whitelisted");
        assertEquals(1, whitelistManager.getEntries().size());
        assertEquals("10.0.0.50", whitelistManager.getEntries().get(0).getIp());
        assertEquals("Approved vulnerability testing", whitelistManager.getEntries().get(0).getReason());

        // 5. Verify Active Incidents for this host were automatically resolved
        Threat updatedThreat = securityService.getActiveThreats().get(0);
        assertTrue(updatedThreat.isResolved(), "Active threat from whitelisted host must be marked RESOLVED");
        assertEquals(ThreatStatus.RESOLVED, updatedThreat.getStatus());

        // 6. Verify Security Posture Score recalculates cleanly
        SecurityRiskReport recoveredReport = securityService.getRiskReport();
        assertEquals(100, recoveredReport.getSecurityScore(), "Score should recover to 100 when all threats are resolved");

        // 7. Verify Whitelist Persistence to File
        assertTrue(tempWhitelistFile.exists() && tempWhitelistFile.length() > 0, "Whitelist file must be written to disk");

        // 8. Simulate Application Restart: New WhitelistManager loading from same storage
        WhitelistManager restartedManager = new WhitelistManager(tempWhitelistFile);
        assertTrue(restartedManager.isWhitelisted("10.0.0.50"), "Whitelist entry must persist across restart");
        assertEquals(1, restartedManager.getEntries().size());

        // 9. Generate New Traffic from same IP: Alerts must be suppressed
        ThreatEngine restartedThreatEngine = new ThreatEngine(restartedManager);
        restartedThreatEngine.addThreat(new Threat(ThreatType.PORT_SCAN, ThreatLevel.HIGH, "10.0.0.50", "Repeated scan", "Block", "PORT_SCAN:10.0.0.50:2", null));
        assertEquals(0, restartedThreatEngine.getActiveThreats().size(), "New threats from whitelisted IP must be suppressed");

        // 10. Verify unrelated IP is NOT suppressed
        restartedThreatEngine.addThreat(new Threat(ThreatType.PORT_SCAN, ThreatLevel.HIGH, "10.0.0.99", "Scan from unwhitelisted IP", "Block", "PORT_SCAN:10.0.0.99", null));
        assertEquals(1, restartedThreatEngine.getActiveThreats().size(), "Unrelated IPs must NOT be suppressed by whitelist");
    }

    @Test
    @DisplayName("Threat Lifecycle Status Transitions: NEW -> INVESTIGATING -> CONFIRMED -> RESOLVED / FALSE_POSITIVE")
    void testThreatLifecycleStatusTransitions() {
        Threat threat = new Threat(ThreatType.MITM, ThreatLevel.CRITICAL, "10.0.0.22", "ARP Cache Poisoning MITM", "Isolate host", "MITM:10.0.0.22", null);
        threatEngine.addThreat(threat);

        assertEquals(ThreatStatus.NEW, threat.getStatus(), "Initial status must be NEW");
        assertFalse(threat.isResolved());

        // Transition to INVESTIGATING
        securityService.setThreatStatus(threat, ThreatStatus.INVESTIGATING);
        assertEquals(ThreatStatus.INVESTIGATING, threat.getStatus());
        assertFalse(threat.isResolved());

        // Transition to CONFIRMED
        securityService.setThreatStatus(threat, ThreatStatus.CONFIRMED);
        assertEquals(ThreatStatus.CONFIRMED, threat.getStatus());
        assertFalse(threat.isResolved());

        // Transition to RESOLVED
        securityService.setThreatStatus(threat, ThreatStatus.RESOLVED);
        assertEquals(ThreatStatus.RESOLVED, threat.getStatus());
        assertTrue(threat.isResolved(), "Resolved threats must report isResolved() == true");

        // Alternative lifecycle: FALSE_POSITIVE
        Threat threat2 = new Threat(ThreatType.SUSPICIOUS_DOMAIN, ThreatLevel.LOW, "10.0.0.33", "Suspicious TLD", "Inspect", "SUSP:10.0.0.33", null);
        threatEngine.addThreat(threat2);
        securityService.setThreatStatus(threat2, ThreatStatus.FALSE_POSITIVE);
        assertEquals(ThreatStatus.FALSE_POSITIVE, threat2.getStatus());
        assertTrue(threat2.isResolved(), "False positive threats must be considered resolved");
    }

    @Test
    @DisplayName("SYN Flood Discrimination: Single-Source vs Distributed Attack Attribution")
    void testSingleSourceVsDistributedSynFloodAttribution() throws Exception {
        SynFloodDetector detector = new SynFloodDetector(threatEngine);

        // 1. Single-source SYN Flood: 36 SYNs from 192.168.1.100 to target port 80
        for (int i = 0; i < 36; i++) {
            detector.processPacket(createTcpPacket("192.168.1.100", "192.168.1.200", 80, true, false), List.of());
        }

        List<Threat> threats = threatEngine.getActiveThreats();
        assertEquals(1, threats.size());
        Threat singleThreat = threats.get(0);
        assertEquals(ThreatType.SYN_FLOOD, singleThreat.getType());
        assertEquals("192.168.1.100", singleThreat.getSourceIp(), "Single-source SYN flood must be attributed to offending IP");
        assertTrue(singleThreat.getDescription().contains("Single-Source SYN Flood"));

        threatEngine.clear();

        // 2. Distributed SYN Flood: 80 aggregate SYNs to port 443 from 4 distinct IPs (20 each)
        for (int i = 0; i < 20; i++) {
            detector.processPacket(createTcpPacket("10.0.0.1", "192.168.1.200", 443, true, false), List.of());
            detector.processPacket(createTcpPacket("10.0.0.2", "192.168.1.200", 443, true, false), List.of());
            detector.processPacket(createTcpPacket("10.0.0.3", "192.168.1.200", 443, true, false), List.of());
            detector.processPacket(createTcpPacket("10.0.0.4", "192.168.1.200", 443, true, false), List.of());
        }

        List<Threat> distThreats = threatEngine.getActiveThreats();
        assertFalse(distThreats.isEmpty());
        Threat distThreat = distThreats.stream().filter(t -> t.getDescription().contains("Distributed SYN Flood")).findFirst().orElse(null);
        assertNotNull(distThreat, "Distributed SYN flood threat must be generated");
        assertTrue(distThreat.getSourceIp().contains("Distributed"), "Source IP should reflect distributed nature rather than falsely blaming a single host");
        assertTrue(distThreat.getDescription().contains("10.0.0."), "Description must identify observed participating source IPs");
    }

    @Test
    @DisplayName("Telemetry Guard & Reset State: 0 packets -> Awaiting Telemetry -> 25 packets -> Established -> clear() -> Awaiting Telemetry")
    void testTelemetryGuardAndResetState() throws Exception {
        // Initial empty state
        SecurityRiskReport emptyReport = securityService.getRiskReport();
        assertFalse(emptyReport.isAssessmentAvailable(), "Assessment must NOT be available with 0 packets");
        assertEquals("Awaiting sufficient telemetry", emptyReport.getPostureStatus());
        assertEquals(0, emptyReport.getSecurityScore());

        // Feed 24 packets (still under minimum 25 threshold)
        for (int i = 0; i < 24; i++) {
            securityService.processPacket(createTcpPacket("10.0.0.1", "10.0.0.2", 80, false, true), List.of());
        }
        SecurityRiskReport lowReport = securityService.getRiskReport();
        assertFalse(lowReport.isAssessmentAvailable(), "Assessment must not be available under 25 packets");

        // Feed 25th packet (meets baseline threshold)
        securityService.processPacket(createTcpPacket("10.0.0.1", "10.0.0.2", 80, false, true), List.of());
        SecurityRiskReport establishedReport = securityService.getRiskReport();
        assertTrue(establishedReport.isAssessmentAvailable(), "Assessment should become available at >= 25 packets");
        assertEquals(100, establishedReport.getSecurityScore());
        assertEquals("SECURE", establishedReport.getPostureStatus());

        // Execute clear() (User clicks 'Clear' or imports new capture)
        securityService.clear();

        // Verify totalProcessedPackets was reset and posture returns to awaiting telemetry
        SecurityRiskReport clearedReport = securityService.getRiskReport();
        assertFalse(clearedReport.isAssessmentAvailable(), "Assessment must return to false after clear()");
        assertEquals("Awaiting sufficient telemetry", clearedReport.getPostureStatus());
        assertEquals(0, clearedReport.getSecurityScore());
    }

    @Test
    @DisplayName("DNS Anomaly Discrimination: Gateway Split-Horizon (Possible DNS Anomaly) vs. Rogue Server (Critical DNS Spoofing)")
    void testDnsSpoofAnomalyVsCriticalRogue() throws Exception {
        DnsSpoofDetector detector = new DnsSpoofDetector(threatEngine);

        // 1. Gateway resolver (192.168.1.1) resolving google.com to private IP 192.168.1.100 (e.g. Pi-hole sinkhole or split-DNS)
        CapturedPacket gatewayDns = createDnsResponsePacket("192.168.1.1", "192.168.1.50", "google.com", "192.168.1.100");
        detector.processPacket(gatewayDns, List.of());

        List<Threat> threats = threatEngine.getActiveThreats();
        assertEquals(1, threats.size());
        Threat gatewayThreat = threats.get(0);
        assertEquals(ThreatLevel.MEDIUM, gatewayThreat.getLevel(), "Gateway resolution should be MEDIUM severity");
        assertTrue(gatewayThreat.getDescription().startsWith("Possible DNS Anomaly"), "Must use 'Possible DNS Anomaly' terminology for gateway resolver");

        threatEngine.clear();

        // 2. Rogue private LAN server (192.168.1.77, not a gateway) answering google.com query
        CapturedPacket rogueDns = createDnsResponsePacket("192.168.1.77", "192.168.1.50", "accounts.google.com", "192.168.1.77");
        detector.processPacket(rogueDns, List.of());

        List<Threat> rogueThreats = threatEngine.getActiveThreats();
        assertEquals(1, rogueThreats.size());
        Threat rogueThreat = rogueThreats.get(0);
        assertEquals(ThreatLevel.CRITICAL, rogueThreat.getLevel(), "Rogue LAN DNS server must trigger CRITICAL severity");
        assertTrue(rogueThreat.getDescription().contains("Critical DNS spoofing"), "Must use 'DNS spoofing' terminology for verified rogue server");
    }

    @Test
    @DisplayName("Settings Persistence and Passive DNS Toggle Backend Wiring")
    void testSettingsPersistenceAndPassiveDnsToggle() {
        // Test passive DNS toggle persistence
        ConfigLoader.saveSetting("dns.passive.resolution", "false");
        assertFalse(ConfigLoader.isPassiveDnsEnabled());

        ConfigLoader.saveSetting("dns.passive.resolution", "true");
        assertTrue(ConfigLoader.isPassiveDnsEnabled());
    }

    @Test
    @DisplayName("Report Title Standardization: Network Security Assessment")
    void testReportTitleAndFormat() {
        AnalyticsService analytics = new AnalyticsService();
        SecurityService security = new SecurityService();
        AIEngine dummyAi = new AIEngine(); // unconfigured

        AIReport report = ReportInsightEngine.generate(dummyAi, analytics, security);
        assertEquals("Network Security Assessment", report.getTitle(), "Report title must be 'Network Security Assessment'");
    }
}
