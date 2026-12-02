package com.tracix.security;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import com.tracix.security.detectors.ArpSpoofDetector;
import com.tracix.security.detectors.BaselineAnomalyDetector;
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

class SecurityDetectorsTest {

    private File tempWhitelistFile;
    private WhitelistManager whitelistManager;
    private ThreatEngine threatEngine;

    @BeforeEach
    void setUp() throws Exception {
        tempWhitelistFile = File.createTempFile("tracix-test-whitelist", ".json");
        tempWhitelistFile.deleteOnExit();
        whitelistManager = new WhitelistManager(tempWhitelistFile);
        threatEngine = new ThreatEngine(whitelistManager);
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

        Packet raw = ipv4.build();
        return new CapturedPacket(1, "12:00:00", srcIp, "49152", dstIp, String.valueOf(dstPort), "TCP", syn ? "[SYN]" : "[ACK]", raw.length(), raw);
    }

    private CapturedPacket createDnsResponsePacket(String serverIp, String clientIp, byte[] dnsPayload) throws Exception {
        Inet4Address src = (Inet4Address) InetAddress.getByName(serverIp);
        Inet4Address dst = (Inet4Address) InetAddress.getByName(clientIp);

        UdpPacket.Builder udp = new UdpPacket.Builder()
                .srcPort(UdpPort.getInstance((short) 53))
                .dstPort(UdpPort.getInstance((short) 54321))
                .srcAddr(src)
                .dstAddr(dst)
                .correctChecksumAtBuild(false)
                .correctLengthAtBuild(true)
                .payloadBuilder(new UnknownPacket.Builder().rawData(dnsPayload));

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

        Packet raw = ipv4.build();
        return new CapturedPacket(1, "12:00:00", serverIp, "53", clientIp, "54321", "DNS", "Standard query response", raw.length(), raw);
    }

    @Test
    @DisplayName("Item 1: Single-source SYN flood triggers after 35 SYNs")
    void testSingleSourceSynFlood() throws Exception {
        SynFloodDetector detector = new SynFloodDetector(threatEngine);
        List<Connection> connections = new ArrayList<>();

        // Normal traffic (syn=true, ack=true) does not trigger
        for (int i = 0; i < 40; i++) {
            CapturedPacket pkt = createTcpPacket("172.16.50.99", "192.168.1.1", 80, true, true);
            detector.processPacket(pkt, connections);
        }
        assertTrue(threatEngine.getActiveThreats().isEmpty());

        // 34 SYNs without ACK does not yet cross threshold 35
        for (int i = 0; i < 34; i++) {
            CapturedPacket pkt = createTcpPacket("172.16.50.99", "192.168.1.1", 80, true, false);
            detector.processPacket(pkt, connections);
        }
        assertTrue(threatEngine.getActiveThreats().isEmpty());

        // 35th SYN crosses threshold
        CapturedPacket syn35 = createTcpPacket("172.16.50.99", "192.168.1.1", 80, true, false);
        detector.processPacket(syn35, connections);

        List<Threat> threats = threatEngine.getActiveThreats();
        assertEquals(1, threats.size());
        Threat threat = threats.get(0);
        assertEquals(ThreatType.SYN_FLOOD, threat.getType());
        assertEquals("172.16.50.99", threat.getSourceIp());
        assertEquals(ThreatLevel.CRITICAL, threat.getLevel());
        assertTrue(threat.getDescription().contains("Single-Source SYN Flood"));
    }

    @Test
    @DisplayName("Item 1: Distributed SYN flood triggers with multiple sources")
    void testDistributedSynFlood() throws Exception {
        SynFloodDetector detector = new SynFloodDetector(threatEngine);
        List<Connection> connections = new ArrayList<>();

        // Send 75 SYNs across 4 distinct IPs (20 from IP 1, 20 from IP 2, 20 from IP 3, 15 from IP 4)
        // Each IP stays below single-source threshold 35, but total >= 75
        String[] sources = {"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"};
        for (int i = 0; i < 75; i++) {
            String src = sources[i % sources.length];
            CapturedPacket pkt = createTcpPacket(src, "192.168.1.100", 443, true, false);
            detector.processPacket(pkt, connections);
        }

        List<Threat> threats = threatEngine.getActiveThreats();
        assertFalse(threats.isEmpty());
        boolean hasDistributed = threats.stream().anyMatch(t -> t.getDescription().contains("Distributed SYN Flood"));
        assertTrue(hasDistributed);
    }

    @Test
    @DisplayName("Item 2: DNS Spoof Detector distinguishes gateway anomaly vs rogue resolver")
    void testDnsSpoofDetection() throws Exception {
        DnsSpoofDetector detector = new DnsSpoofDetector(threatEngine);
        List<Connection> connections = new ArrayList<>();

        // DNS response payload for google.com -> 192.168.1.150 (Private IP)
        byte[] payload = new byte[]{
                (byte) 0x12, (byte) 0x34,
                (byte) 0x81, (byte) 0x80,
                (byte) 0x00, (byte) 0x01,
                (byte) 0x00, (byte) 0x01,
                (byte) 0x00, (byte) 0x00,
                (byte) 0x00, (byte) 0x00,
                6, 'g', 'o', 'o', 'g', 'l', 'e',
                3, 'c', 'o', 'm',
                0,
                0, 1,
                0, 1,
                (byte) 0xC0, (byte) 0x0C,
                0, 1,
                0, 1,
                0, 0, 0, 60,
                0, 4,
                (byte) 192, (byte) 168, 1, (byte) 150
        };

        // 1. Gateway resolver (192.168.1.1) produces MEDIUM confidence DNS Anomaly (split-horizon / pi-hole)
        CapturedPacket gwPkt = createDnsResponsePacket("192.168.1.1", "192.168.1.20", payload);
        detector.processPacket(gwPkt, connections);

        List<Threat> threats = threatEngine.getActiveThreats();
        assertEquals(1, threats.size());
        Threat gwThreat = threats.get(0);
        assertEquals(ThreatType.DNS_SPOOF, gwThreat.getType());
        assertEquals(ThreatLevel.MEDIUM, gwThreat.getLevel());
        assertTrue(gwThreat.getDescription().contains("DNS Anomaly"));

        // 2. Rogue DNS server (192.168.1.200) produces CRITICAL Rogue DNS Server Spoofing
        threatEngine.clear();
        CapturedPacket roguePkt = createDnsResponsePacket("192.168.1.200", "192.168.1.20", payload);
        detector.processPacket(roguePkt, connections);

        List<Threat> rogueThreats = threatEngine.getActiveThreats();
        assertEquals(1, rogueThreats.size());
        Threat rogueThreat = rogueThreats.get(0);
        assertEquals(ThreatType.DNS_SPOOF, rogueThreat.getType());
        assertEquals(ThreatLevel.CRITICAL, rogueThreat.getLevel());
        assertTrue(rogueThreat.getDescription().contains("Rogue LAN host"));
    }

    @Test
    @DisplayName("Item 14 & 15: WhitelistManager suppresses threats and handles temporary expiration")
    void testWhitelistManager() {
        whitelistManager.addEntry(WhitelistEntry.permanent("192.168.1.50", "server.local", "Authorized Dev Server"));

        assertTrue(whitelistManager.isWhitelisted("192.168.1.50"));
        assertFalse(whitelistManager.isWhitelisted("192.168.1.51"));

        // Temporary entry with 1 second duration
        whitelistManager.addEntry(WhitelistEntry.temporary("10.0.0.99", "temp-tester", "Penetration Testing", 1));
        assertTrue(whitelistManager.isWhitelisted("10.0.0.99"));

        // Wait 1.1 seconds for expiration
        try {
            Thread.sleep(1100);
        } catch (InterruptedException ignored) {}

        assertFalse(whitelistManager.isWhitelisted("10.0.0.99"));
    }

    @Test
    @DisplayName("Item 14: Threat SOC Lifecycle state management and deduplication")
    void testThreatSocLifecycle() {
        Threat threat = new Threat(ThreatType.PORT_SCAN, ThreatLevel.HIGH, "10.0.0.5", "Port scan test", null);
        assertEquals(ThreatStatus.NEW, threat.getStatus());
        assertFalse(threat.isResolved());
        assertEquals(1, threat.getOccurrences());

        // Increment occurrences
        threat.incrementOccurrences();
        assertEquals(2, threat.getOccurrences());

        // Transition to INVESTIGATING
        threatEngine.setThreatStatus(threat, ThreatStatus.INVESTIGATING);
        assertEquals(ThreatStatus.INVESTIGATING, threat.getStatus());
        assertFalse(threat.isResolved());

        // Transition to CONFIRMED
        threatEngine.setThreatStatus(threat, ThreatStatus.CONFIRMED);
        assertEquals(ThreatStatus.CONFIRMED, threat.getStatus());
        assertFalse(threat.isResolved());

        // Transition to FALSE_POSITIVE (counts as resolved)
        threatEngine.setThreatStatus(threat, ThreatStatus.FALSE_POSITIVE);
        assertEquals(ThreatStatus.FALSE_POSITIVE, threat.getStatus());
        assertTrue(threat.isResolved());

        // Resolve threat explicitly
        threatEngine.resolveThreat(threat);
        assertEquals(ThreatStatus.RESOLVED, threat.getStatus());
        assertTrue(threat.isResolved());
    }

    @Test
    @DisplayName("Item 15 & 16: SecurityService whitelist suppression prevents threats")
    void testSecurityServiceWhitelistSuppression() throws Exception {
        SecurityService securityService = new SecurityService(threatEngine);
        securityService.whitelistIp("10.0.0.99", "admin-box", "Whitelisted Admin");

        // Send 40 SYN packets from whitelisted IP 10.0.0.99
        for (int i = 0; i < 40; i++) {
            CapturedPacket pkt = createTcpPacket("10.0.0.99", "192.168.1.1", 80, true, false);
            securityService.processPacket(pkt, new ArrayList<>());
        }

        // Threat should have been suppressed by ThreatEngine due to whitelist
        assertTrue(securityService.getActiveThreats().isEmpty());
    }

    @Test
    @DisplayName("Item 27: Baseline anomaly detector tracks traffic without false positives on low volume")
    void testBaselineAnomalyLowVolume() {
        BaselineAnomalyDetector detector = new BaselineAnomalyDetector(threatEngine);
        List<Connection> connections = new ArrayList<>();

        // Normal small packets do not trigger spike
        for (int i = 0; i < 100; i++) {
            CapturedPacket pkt = new CapturedPacket(i, "12:00:00", "192.168.1.25", "5000", "192.168.1.1", "80", "TCP", "info", 500, null);
            detector.processPacket(pkt, connections);
        }

        assertTrue(threatEngine.getActiveThreats().isEmpty());
    }

    private CapturedPacket createArpReplyPacket(String senderIp, String senderMacStr, String targetIp) throws Exception {
        MacAddress senderMac = MacAddress.getByName(senderMacStr);
        MacAddress targetMac = MacAddress.getByName("11:22:33:44:55:66");
        Inet4Address srcIp = (Inet4Address) InetAddress.getByName(senderIp);
        Inet4Address dstIp = (Inet4Address) InetAddress.getByName(targetIp);

        ArpPacket.Builder arp = new ArpPacket.Builder()
                .hardwareType(ArpHardwareType.ETHERNET)
                .protocolType(EtherType.IPV4)
                .hardwareAddrLength((byte) 6)
                .protocolAddrLength((byte) 4)
                .operation(ArpOperation.REPLY)
                .srcHardwareAddr(senderMac)
                .srcProtocolAddr(srcIp)
                .dstHardwareAddr(targetMac)
                .dstProtocolAddr(dstIp);

        EthernetPacket.Builder eth = new EthernetPacket.Builder()
                .srcAddr(senderMac)
                .dstAddr(targetMac)
                .type(EtherType.ARP)
                .paddingAtBuild(true)
                .payloadBuilder(arp);

        Packet raw = eth.build();
        return new CapturedPacket(1, "12:00:00", senderIp, "-", targetIp, "-", "ARP", "Reply " + senderIp + " is-at " + senderMacStr, raw.length(), raw);
    }

    @Test
    @DisplayName("Item 4: Normal TCP burst with ACK flag does not trigger SYN flood")
    void testNormalTcpBurstNoSynFlood() throws Exception {
        SynFloodDetector detector = new SynFloodDetector(threatEngine);
        List<Connection> connections = new ArrayList<>();

        // Send 100 normal packets with SYN=true and ACK=true (e.g. established connection handshake)
        for (int i = 0; i < 100; i++) {
            CapturedPacket pkt = createTcpPacket("192.168.1.50", "192.168.1.1", 80, true, true);
            detector.processPacket(pkt, connections);
        }

        assertTrue(threatEngine.getActiveThreats().isEmpty());
    }

    @Test
    @DisplayName("Item 4: Multiple independent sources below threshold do not trigger flood")
    void testMultipleIndependentSourcesNoSynFlood() throws Exception {
        SynFloodDetector detector = new SynFloodDetector(threatEngine);
        List<Connection> connections = new ArrayList<>();

        // 10 distinct sources each sending 10 SYNs to 10 distinct destinations
        for (int s = 1; s <= 10; s++) {
            for (int p = 0; p < 10; p++) {
                CapturedPacket pkt = createTcpPacket("10.0.0." + s, "192.168.1." + (100 + s), 443, true, false);
                detector.processPacket(pkt, connections);
            }
        }

        // Neither single source (>35) nor single destination (>75) threshold is reached
        assertTrue(threatEngine.getActiveThreats().isEmpty());
    }

    @Test
    @DisplayName("Item 4: ARP Spoof detector triggers CRITICAL threat on MAC address change")
    void testArpSpoofDetection() throws Exception {
        ArpSpoofDetector detector = new ArpSpoofDetector(threatEngine);
        List<Connection> connections = new ArrayList<>();

        // 1. First legitimate ARP reply from Gateway 192.168.1.1 with MAC 00:11:22:33:44:55
        CapturedPacket legitPkt = createArpReplyPacket("192.168.1.1", "00:11:22:33:44:55", "192.168.1.20");
        detector.processPacket(legitPkt, connections);
        assertTrue(threatEngine.getActiveThreats().isEmpty());

        // 2. Subsequent normal ARP reply with same MAC
        CapturedPacket legitPkt2 = createArpReplyPacket("192.168.1.1", "00:11:22:33:44:55", "192.168.1.20");
        detector.processPacket(legitPkt2, connections);
        assertTrue(threatEngine.getActiveThreats().isEmpty());

        // 3. Attacker spoofing 192.168.1.1 with rogue MAC 66:77:88:99:AA:BB
        CapturedPacket spoofPkt = createArpReplyPacket("192.168.1.1", "66:77:88:99:aa:bb", "192.168.1.20");
        detector.processPacket(spoofPkt, connections);

        List<Threat> threats = threatEngine.getActiveThreats();
        assertEquals(1, threats.size());
        Threat threat = threats.get(0);
        assertEquals(ThreatType.ARP_SPOOF, threat.getType());
        assertEquals(ThreatLevel.CRITICAL, threat.getLevel());
        assertEquals("192.168.1.1", threat.getSourceIp());
        assertTrue(threat.getDescription().contains("ARP Spoofing detected"));
    }
}
