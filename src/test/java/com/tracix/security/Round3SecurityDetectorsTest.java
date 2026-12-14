package com.tracix.security;

import com.tracix.model.CapturedPacket;
import com.tracix.security.detectors.ArpSpoofDetector;
import com.tracix.security.detectors.DnsSpoofDetector;
import com.tracix.security.detectors.PortScanDetector;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.*;
import org.pcap4j.packet.namednumber.*;
import org.pcap4j.util.MacAddress;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class Round3SecurityDetectorsTest {

    private static CapturedPacket tcpProbe(String src, String dst, int dstPort, boolean syn, boolean fin, boolean psh, boolean urg, Instant ts) throws Exception {
        Inet4Address sAddr = (Inet4Address) InetAddress.getByName(src);
        Inet4Address dAddr = (Inet4Address) InetAddress.getByName(dst);
        TcpPacket.Builder tcp = new TcpPacket.Builder()
                .srcPort(TcpPort.getInstance((short) 40000))
                .dstPort(TcpPort.getInstance((short) dstPort))
                .srcAddr(sAddr).dstAddr(dAddr)
                .syn(syn).fin(fin).psh(psh).urg(urg)
                .correctChecksumAtBuild(false).correctLengthAtBuild(true);
        IpV4Packet.Builder ip = new IpV4Packet.Builder()
                .version(IpVersion.IPV4).tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .ttl((byte) 64).protocol(IpNumber.TCP).srcAddr(sAddr).dstAddr(dAddr)
                .correctChecksumAtBuild(false).correctLengthAtBuild(true)
                .payloadBuilder(tcp);
        Packet raw = new EthernetPacket.Builder()
                .srcAddr(MacAddress.getByName("00:11:22:33:44:55"))
                .dstAddr(MacAddress.getByName("66:77:88:99:aa:bb"))
                .type(EtherType.IPV4).payloadBuilder(ip).paddingAtBuild(true).build();
        return new CapturedPacket(1, "12:00:00", src, "40000", dst, String.valueOf(dstPort), "TCP", "probe", raw.length(), raw, ts);
    }

    private static CapturedPacket udpProbe(String src, String dst, int srcPort, int dstPort, Instant ts) throws Exception {
        Inet4Address sAddr = (Inet4Address) InetAddress.getByName(src);
        Inet4Address dAddr = (Inet4Address) InetAddress.getByName(dst);
        UdpPacket.Builder udp = new UdpPacket.Builder()
                .srcPort(UdpPort.getInstance((short) srcPort))
                .dstPort(UdpPort.getInstance((short) dstPort))
                .srcAddr(sAddr).dstAddr(dAddr)
                .correctChecksumAtBuild(false).correctLengthAtBuild(true)
                .payloadBuilder(new UnknownPacket.Builder().rawData(new byte[]{1, 2, 3, 4}));
        IpV4Packet.Builder ip = new IpV4Packet.Builder()
                .version(IpVersion.IPV4).tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .ttl((byte) 64).protocol(IpNumber.UDP).srcAddr(sAddr).dstAddr(dAddr)
                .correctChecksumAtBuild(false).correctLengthAtBuild(true)
                .payloadBuilder(udp);
        Packet raw = new EthernetPacket.Builder()
                .srcAddr(MacAddress.getByName("00:11:22:33:44:55"))
                .dstAddr(MacAddress.getByName("66:77:88:99:aa:bb"))
                .type(EtherType.IPV4).payloadBuilder(ip).paddingAtBuild(true).build();
        return new CapturedPacket(1, "12:00:00", src, String.valueOf(srcPort), dst, String.valueOf(dstPort), "UDP", "probe", raw.length(), raw, ts);
    }

    private static CapturedPacket dnsMultiAnswerPacket(String src, String dst, int srcPort, int dstPort, int txId, String domain, List<String> answerIps, Instant ts) throws Exception {
        byte[] labels = encodeDomain(domain);
        int qLen = labels.length + 4;
        int aLen = answerIps.size() * (2 + 10 + 4);
        byte[] dns = new byte[12 + qLen + aLen];
        dns[0] = (byte) ((txId >> 8) & 0xFF);
        dns[1] = (byte) (txId & 0xFF);
        dns[2] = (byte) 0x81;
        dns[5] = 1;
        dns[7] = (byte) answerIps.size();
        System.arraycopy(labels, 0, dns, 12, labels.length);
        int ptr = 12 + labels.length;
        dns[ptr + 1] = 1;
        dns[ptr + 3] = 1;
        ptr += 4;
        for (String answerIp : answerIps) {
            dns[ptr] = (byte) 0xC0;
            dns[ptr + 1] = 12;
            dns[ptr + 3] = 1;
            dns[ptr + 5] = 1;
            dns[ptr + 11] = 4;
            byte[] ipBytes = InetAddress.getByName(answerIp).getAddress();
            System.arraycopy(ipBytes, 0, dns, ptr + 12, 4);
            ptr += 16;
        }
        Inet4Address sAddr = (Inet4Address) InetAddress.getByName(src);
        Inet4Address dAddr = (Inet4Address) InetAddress.getByName(dst);
        UdpPacket.Builder udp = new UdpPacket.Builder()
                .srcPort(UdpPort.getInstance((short) srcPort))
                .dstPort(UdpPort.getInstance((short) dstPort))
                .srcAddr(sAddr).dstAddr(dAddr)
                .correctChecksumAtBuild(false).correctLengthAtBuild(true)
                .payloadBuilder(new UnknownPacket.Builder().rawData(dns));
        IpV4Packet.Builder ip = new IpV4Packet.Builder()
                .version(IpVersion.IPV4).tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .ttl((byte) 64).protocol(IpNumber.UDP).srcAddr(sAddr).dstAddr(dAddr)
                .correctChecksumAtBuild(false).correctLengthAtBuild(true)
                .payloadBuilder(udp);
        Packet raw = new EthernetPacket.Builder()
                .srcAddr(MacAddress.getByName("00:11:22:33:44:55"))
                .dstAddr(MacAddress.getByName("66:77:88:99:aa:bb"))
                .type(EtherType.IPV4).payloadBuilder(ip).paddingAtBuild(true).build();
        return new CapturedPacket(1, "12:00:00", src, String.valueOf(srcPort), dst, String.valueOf(dstPort), "DNS", domain, raw.length(), raw, ts);
    }

    private static CapturedPacket arpReply(String senderIp, String senderMac) throws Exception {
        Inet4Address sAddr = (Inet4Address) InetAddress.getByName(senderIp);
        Inet4Address tAddr = (Inet4Address) InetAddress.getByName("192.168.1.50");
        MacAddress sMac = MacAddress.getByName(senderMac);
        MacAddress tMac = MacAddress.getByName("aa:bb:cc:dd:ee:ff");
        ArpPacket.Builder arp = new ArpPacket.Builder()
                .hardwareType(ArpHardwareType.ETHERNET)
                .protocolType(EtherType.IPV4)
                .hardwareAddrLength((byte) 6)
                .protocolAddrLength((byte) 4)
                .operation(ArpOperation.REPLY)
                .srcHardwareAddr(sMac).srcProtocolAddr(sAddr)
                .dstHardwareAddr(tMac).dstProtocolAddr(tAddr);
        Packet raw = new EthernetPacket.Builder()
                .srcAddr(sMac).dstAddr(tMac).type(EtherType.ARP).payloadBuilder(arp).paddingAtBuild(true).build();
        return new CapturedPacket(1, "12:00:00", senderIp, "-", "192.168.1.50", "-", "ARP", "ARP Reply", raw.length(), raw, Instant.now());
    }

    private static CapturedPacket dnsPacket(String src, String dst, int srcPort, int dstPort, int txId, boolean response, String domain, String answerIp, Instant ts) throws Exception {
        byte[] labels = encodeDomain(domain);
        int qLen = labels.length + 4;
        int aLen = response ? (2 + 10 + 4) : 0;
        byte[] dns = new byte[12 + qLen + aLen];
        dns[0] = (byte) ((txId >> 8) & 0xFF);
        dns[1] = (byte) (txId & 0xFF);
        dns[2] = (byte) (response ? 0x81 : 0x01);
        dns[5] = 1; // QDCOUNT = 1
        dns[7] = (byte) (response ? 1 : 0); // ANCOUNT
        System.arraycopy(labels, 0, dns, 12, labels.length);
        int ptr = 12 + labels.length;
        dns[ptr + 1] = 1; // QTYPE A
        dns[ptr + 3] = 1; // QCLASS IN
        if (response) {
            ptr += 4;
            dns[ptr] = (byte) 0xC0;
            dns[ptr + 1] = 12; // pointer to domain
            dns[ptr + 3] = 1;  // TYPE A
            dns[ptr + 5] = 1;  // CLASS IN
            dns[ptr + 11] = 4; // RDLENGTH
            byte[] ipBytes = InetAddress.getByName(answerIp).getAddress();
            System.arraycopy(ipBytes, 0, dns, ptr + 12, 4);
        }

        Inet4Address sAddr = (Inet4Address) InetAddress.getByName(src);
        Inet4Address dAddr = (Inet4Address) InetAddress.getByName(dst);
        UdpPacket.Builder udp = new UdpPacket.Builder()
                .srcPort(UdpPort.getInstance((short) srcPort))
                .dstPort(UdpPort.getInstance((short) dstPort))
                .srcAddr(sAddr).dstAddr(dAddr)
                .correctChecksumAtBuild(false).correctLengthAtBuild(true)
                .payloadBuilder(new UnknownPacket.Builder().rawData(dns));
        IpV4Packet.Builder ip = new IpV4Packet.Builder()
                .version(IpVersion.IPV4).tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .ttl((byte) 64).protocol(IpNumber.UDP).srcAddr(sAddr).dstAddr(dAddr)
                .correctChecksumAtBuild(false).correctLengthAtBuild(true)
                .payloadBuilder(udp);
        Packet raw = new EthernetPacket.Builder()
                .srcAddr(MacAddress.getByName("00:11:22:33:44:55"))
                .dstAddr(MacAddress.getByName("66:77:88:99:aa:bb"))
                .type(EtherType.IPV4).payloadBuilder(ip).paddingAtBuild(true).build();
        return new CapturedPacket(1, "12:00:00", src, String.valueOf(srcPort), dst, String.valueOf(dstPort), "DNS", domain, raw.length(), raw, ts);
    }

    private static byte[] encodeDomain(String domain) {
        String[] parts = domain.split("\\.");
        int len = 1;
        for (String p : parts) len += 1 + p.length();
        byte[] out = new byte[len];
        int i = 0;
        for (String p : parts) {
            out[i++] = (byte) p.length();
            for (char c : p.toCharArray()) out[i++] = (byte) c;
        }
        out[i] = 0;
        return out;
    }

    @Test
    void networkSweepOnSinglePortAcross15HostsAlerts() throws Exception {
        ThreatEngine engine = new ThreatEngine();
        PortScanDetector detector = new PortScanDetector(engine);
        Instant base = Instant.parse("2026-01-01T00:00:00Z");
        for (int i = 1; i <= 16; i++) {
            detector.processPacket(tcpProbe("192.168.1.99", "192.168.1." + i, 445, true, false, false, false, base.plusMillis(i * 100L)), List.of());
        }
        assertTrue(engine.getActiveThreats().stream().anyMatch(t -> t.getType() == ThreatType.PORT_SCAN && t.getDescription().contains("445")));
    }

    @Test
    void stealthXmasAndNullProbesAlertAfter3Packets() throws Exception {
        ThreatEngine engine = new ThreatEngine();
        PortScanDetector detector = new PortScanDetector(engine);
        Instant base = Instant.parse("2026-01-01T00:00:00Z");
        for (int i = 0; i < 3; i++) {
            detector.processPacket(tcpProbe("192.168.1.88", "192.168.1.10", 80 + i, false, true, true, true, base.plusMillis(i * 50L)), List.of());
        }
        assertTrue(engine.getActiveThreats().stream().anyMatch(t -> t.getType() == ThreatType.PORT_SCAN && t.getDescription().contains("Stealth")));
    }

    @Test
    void dnsUnsolicitedServerAndCompetingAnswersAlert() throws Exception {
        ThreatEngine engine = new ThreatEngine();
        DnsSpoofDetector detector = new DnsSpoofDetector(engine);
        Instant t0 = Instant.parse("2026-01-01T00:00:00Z");

        // Query sent to 8.8.8.8
        detector.processPacket(dnsPacket("192.168.1.50", "8.8.8.8", 55555, 53, 0x1234, false, "example.com", null, t0), List.of());
        // Answer from unasked 192.168.1.200
        detector.processPacket(dnsPacket("192.168.1.200", "192.168.1.50", 53, 55555, 0x1234, true, "example.com", "93.184.216.34", t0.plusMillis(10)), List.of());
        // Competing answer with different IP within 5s
        detector.processPacket(dnsPacket("8.8.8.8", "192.168.1.50", 53, 55555, 0x1234, true, "example.com", "1.2.3.4", t0.plusMillis(30)), List.of());

        assertTrue(engine.getActiveThreats().stream().anyMatch(t -> t.getDescription().contains("Unsolicited DNS response")));
        assertTrue(engine.getActiveThreats().stream().anyMatch(t -> t.getDescription().contains("Competing DNS responses")));
    }

    @Test
    void arpGatewayKeepsFirstPinnedMacAfterSpoof() throws Exception {
        ThreatEngine engine = new ThreatEngine();
        ArpSpoofDetector detector = new ArpSpoofDetector(engine);
        String gwIp = com.tracix.service.NetworkService.getDefaultGatewayIp();
        if (gwIp == null || gwIp.isBlank()) return;

        detector.processPacket(arpReply(gwIp, "aa:aa:aa:aa:aa:01"), List.of());
        detector.processPacket(arpReply(gwIp, "bb:bb:bb:bb:bb:02"), List.of());
        // Returning to original legitimate MAC must NOT alert because original MAC remained pinned
        detector.processPacket(arpReply(gwIp, "aa:aa:aa:aa:aa:01"), List.of());

        long criticalCount = engine.getActiveThreats().stream()
                .filter(t -> t.getType() == ThreatType.ARP_SPOOF)
                .mapToInt(Threat::getOccurrences)
                .sum();
        assertEquals(1, criticalCount, "Returning to original pinned gateway MAC should not trigger a second spoof");
    }

    @Test
    void netbiosLookupsDoNotTriggerSweepButPort137ScannerDoes() throws Exception {
        ThreatEngine netbiosEngine = new ThreatEngine();
        PortScanDetector netbiosDetector = new PortScanDetector(netbiosEngine);
        Instant base = Instant.parse("2026-01-01T00:00:00Z");
        for (int i = 1; i <= 20; i++) {
            netbiosDetector.processPacket(udpProbe("192.168.1.42", "192.168.1." + i, 137, 137, base.plusMillis(i * 50L)), List.of());
        }
        assertTrue(netbiosEngine.getActiveThreats().isEmpty(), "Windows NetBIOS 137->137 lookups should not alert");

        ThreatEngine scanEngine = new ThreatEngine();
        PortScanDetector scanDetector = new PortScanDetector(scanEngine);
        for (int i = 1; i <= 16; i++) {
            scanDetector.processPacket(udpProbe("192.168.1.99", "192.168.1." + i, 54000 + i, 137, base.plusMillis(i * 50L)), List.of());
        }
        assertTrue(scanEngine.getActiveThreats().stream().anyMatch(t -> t.getType() == ThreatType.PORT_SCAN && t.getDescription().contains("137")));
    }

    @Test
    void dnsMultiARecordAndRepeatDoNotAlertWhileRealConflictDoes() throws Exception {
        ThreatEngine engine = new ThreatEngine();
        DnsSpoofDetector detector = new DnsSpoofDetector(engine);
        Instant t0 = Instant.parse("2026-01-01T00:00:00Z");

        detector.processPacket(dnsPacket("192.168.1.50", "8.8.8.8", 55556, 53, 0x2222, false, "example.com", null, t0), List.of());
        // Multi-A-record answer in one packet: must NOT alert
        detector.processPacket(dnsMultiAnswerPacket("8.8.8.8", "192.168.1.50", 53, 55556, 0x2222, "example.com",
                List.of("93.184.216.34", "93.184.216.35"), t0.plusMillis(10)), List.of());
        // Repeat of same addresses: must NOT alert
        detector.processPacket(dnsMultiAnswerPacket("8.8.8.8", "192.168.1.50", 53, 55556, 0x2222, "example.com",
                List.of("93.184.216.34", "93.184.216.35"), t0.plusMillis(20)), List.of());
        assertFalse(engine.getActiveThreats().stream().anyMatch(t -> t.getDescription().contains("Competing DNS")));

        // Real conflicting answer within 5s: MUST alert
        detector.processPacket(dnsMultiAnswerPacket("8.8.8.8", "192.168.1.50", 53, 55556, 0x2222, "example.com",
                List.of("1.2.3.4"), t0.plusMillis(30)), List.of());
        assertTrue(engine.getActiveThreats().stream().anyMatch(t -> t.getDescription().contains("Competing DNS")));
    }
}
