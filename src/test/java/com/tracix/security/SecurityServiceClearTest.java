package com.tracix.security;

import com.tracix.analytics.Connection;
import com.tracix.model.CapturedPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.EthernetPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.namednumber.EtherType;
import org.pcap4j.packet.namednumber.IpNumber;
import org.pcap4j.packet.namednumber.IpVersion;
import org.pcap4j.packet.namednumber.TcpPort;
import org.pcap4j.util.MacAddress;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class SecurityServiceClearTest {

    private CapturedPacket createHttpPacket(String srcIp, String dstIp) throws Exception {
        Inet4Address src = (Inet4Address) InetAddress.getByName(srcIp);
        Inet4Address dst = (Inet4Address) InetAddress.getByName(dstIp);

        byte[] httpPayload = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n".getBytes();

        TcpPacket.Builder tcp = new TcpPacket.Builder()
                .srcPort(TcpPort.getInstance((short) 54321))
                .dstPort(TcpPort.getInstance((short) 80))
                .srcAddr(src)
                .dstAddr(dst)
                .sequenceNumber(1)
                .correctChecksumAtBuild(false)
                .correctLengthAtBuild(true)
                .payloadBuilder(new org.pcap4j.packet.UnknownPacket.Builder().rawData(httpPayload));

        IpV4Packet.Builder ip = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(org.pcap4j.packet.IpV4Rfc791Tos.newInstance((byte) 0))
                .identification((short) 1)
                .ttl((byte) 64)
                .protocol(IpNumber.TCP)
                .srcAddr(src)
                .dstAddr(dst)
                .correctChecksumAtBuild(false)
                .correctLengthAtBuild(true)
                .payloadBuilder(tcp);

        Packet raw = ip.build();
        return new CapturedPacket(1, "12:00:00", srcIp, "54321", dstIp, "80", "HTTP", "GET /index.html", raw.length(), raw);
    }

    @Test
    @DisplayName("Verify SecurityService.clear() resets threat engine and all detector states")
    void testSecurityServiceClearCompleteness() throws Exception {
        SecurityService securityService = new SecurityService();

        // 1. Initially no threats
        assertEquals(0, securityService.getActiveThreats().size());

        // 2. Feed an insecure HTTP packet to trigger HttpWarningDetector
        CapturedPacket httpPkt = createHttpPacket("192.168.1.100", "93.184.216.34");
        securityService.processPacket(httpPkt, List.of());

        // Verify threat was detected
        List<Threat> threats = securityService.getActiveThreats();
        assertEquals(1, threats.size());
        assertEquals(ThreatType.INSECURE_HTTP, threats.get(0).getType());

        // Feeding the same packet again should be deduplicated by alertedHostPairs
        securityService.processPacket(httpPkt, List.of());
        assertEquals(1, securityService.getActiveThreats().size());

        // 3. Clear the SecurityService
        securityService.clear();

        // Verify threats are wiped
        assertEquals(0, securityService.getActiveThreats().size());

        // 4. Feeding the packet again after clear() should trigger detection fresh
        // because HttpWarningDetector.clear() was invoked!
        securityService.processPacket(httpPkt, List.of());
        assertEquals(1, securityService.getActiveThreats().size());
        assertEquals(ThreatType.INSECURE_HTTP, securityService.getActiveThreats().get(0).getType());
    }
}
