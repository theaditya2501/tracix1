package com.tracix.parser;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.*;
import org.pcap4j.packet.namednumber.IpNumber;
import org.pcap4j.packet.namednumber.IpVersion;
import org.pcap4j.packet.namednumber.TcpPort;
import org.pcap4j.packet.namednumber.UdpPort;

import java.net.Inet4Address;
import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.*;

class PacketParserTest {

    private Packet buildUdpPacket(int srcPort, int dstPort) throws Exception {
        Inet4Address src = (Inet4Address) InetAddress.getByName("192.168.1.10");
        Inet4Address dst = (Inet4Address) InetAddress.getByName("192.168.1.1");

        UdpPacket.Builder udp = new UdpPacket.Builder()
                .srcPort(UdpPort.getInstance((short) srcPort))
                .dstPort(UdpPort.getInstance((short) dstPort))
                .srcAddr(src)
                .dstAddr(dst)
                .correctChecksumAtBuild(false)
                .correctLengthAtBuild(true)
                .payloadBuilder(new UnknownPacket.Builder().rawData(new byte[]{0, 1, 2, 3}));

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

        return ipv4.build();
    }

    private Packet buildTcpPacket(int srcPort, int dstPort) throws Exception {
        Inet4Address src = (Inet4Address) InetAddress.getByName("10.0.0.5");
        Inet4Address dst = (Inet4Address) InetAddress.getByName("10.0.0.1");

        TcpPacket.Builder tcp = new TcpPacket.Builder()
                .srcPort(TcpPort.getInstance((short) srcPort))
                .dstPort(TcpPort.getInstance((short) dstPort))
                .srcAddr(src)
                .dstAddr(dst)
                .sequenceNumber(100)
                .acknowledgmentNumber(0)
                .syn(true)
                .correctChecksumAtBuild(false)
                .correctLengthAtBuild(true)
                .payloadBuilder(new UnknownPacket.Builder().rawData(new byte[]{}));

        IpV4Packet.Builder ipv4 = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .ttl((byte) 128)
                .protocol(IpNumber.TCP)
                .srcAddr(src)
                .dstAddr(dst)
                .correctChecksumAtBuild(false)
                .correctLengthAtBuild(true)
                .payloadBuilder(tcp);

        return ipv4.build();
    }

    @Test
    @DisplayName("Null packet returns safe defaults")
    void testNullPacket() {
        assertEquals("Unknown", PacketParser.getProtocol(null));
        assertEquals("-", PacketParser.getSource(null));
        assertEquals("-", PacketParser.getDestination(null));
        assertEquals("-", PacketParser.getSourcePort(null));
        assertEquals("-", PacketParser.getDestinationPort(null));
        assertEquals("-", PacketParser.getInfo(null));
    }

    @Test
    @DisplayName("Item 21: Detect QUIC protocol on UDP port 443")
    void testQuicProtocol() throws Exception {
        Packet pkt = buildUdpPacket(54321, 443);
        assertEquals("QUIC", PacketParser.getProtocol(pkt));
    }

    @Test
    @DisplayName("Item 21: Detect DNS protocol on UDP port 53")
    void testDnsProtocol() throws Exception {
        Packet pkt = buildUdpPacket(54321, 53);
        assertEquals("DNS", PacketParser.getProtocol(pkt));
    }

    @Test
    @DisplayName("Item 21: Detect DHCP protocol on UDP ports 67/68")
    void testDhcpProtocol() throws Exception {
        Packet clientPkt = buildUdpPacket(68, 67);
        assertEquals("DHCP", PacketParser.getProtocol(clientPkt));

        Packet serverPkt = buildUdpPacket(67, 68);
        assertEquals("DHCP", PacketParser.getProtocol(serverPkt));
    }

    @Test
    @DisplayName("Item 21: Detect NTP protocol on UDP port 123")
    void testNtpProtocol() throws Exception {
        Packet pkt = buildUdpPacket(123, 123);
        assertEquals("NTP", PacketParser.getProtocol(pkt));
    }

    @Test
    @DisplayName("Item 21: Detect mDNS protocol on UDP port 5353")
    void testMdnsProtocol() throws Exception {
        Packet pkt = buildUdpPacket(5353, 5353);
        assertEquals("mDNS", PacketParser.getProtocol(pkt));
    }

    @Test
    @DisplayName("Item 21: Detect LLMNR protocol on UDP port 5355")
    void testLlmnrProtocol() throws Exception {
        Packet pkt = buildUdpPacket(52000, 5355);
        assertEquals("LLMNR", PacketParser.getProtocol(pkt));
    }

    @Test
    @DisplayName("Item 21: Detect SSDP protocol on UDP port 1900")
    void testSsdpProtocol() throws Exception {
        Packet pkt = buildUdpPacket(45000, 1900);
        assertEquals("SSDP", PacketParser.getProtocol(pkt));
    }

    @Test
    @DisplayName("Item 21: Detect STUN, WireGuard, and OpenVPN over UDP")
    void testVpnAndStunProtocols() throws Exception {
        assertEquals("STUN", PacketParser.getProtocol(buildUdpPacket(40000, 3478)));
        assertEquals("WireGuard", PacketParser.getProtocol(buildUdpPacket(50000, 51820)));
        assertEquals("OpenVPN", PacketParser.getProtocol(buildUdpPacket(50000, 1194)));
        assertEquals("UDP", PacketParser.getProtocol(buildUdpPacket(50000, 9999)));
    }

    @Test
    @DisplayName("Detect TCP standard protocols: HTTP, HTTPS, SSH, SMB, RDP")
    void testTcpProtocols() throws Exception {
        assertEquals("HTTP", PacketParser.getProtocol(buildTcpPacket(50000, 80)));
        assertEquals("HTTPS", PacketParser.getProtocol(buildTcpPacket(50000, 443)));
        assertEquals("SSH", PacketParser.getProtocol(buildTcpPacket(50000, 22)));
        assertEquals("SMB", PacketParser.getProtocol(buildTcpPacket(50000, 445)));
        assertEquals("RDP", PacketParser.getProtocol(buildTcpPacket(50000, 3389)));
        assertEquals("TCP", PacketParser.getProtocol(buildTcpPacket(50000, 8080)));
    }

    @Test
    @DisplayName("Extract Source, Destination, Ports, and Info correctly")
    void testAddressAndPortExtraction() throws Exception {
        Packet pkt = buildUdpPacket(53000, 53);
        assertEquals("192.168.1.10", PacketParser.getSource(pkt));
        assertEquals("192.168.1.1", PacketParser.getDestination(pkt));
        assertEquals("53000", PacketParser.getSourcePort(pkt));
        assertEquals("53", PacketParser.getDestinationPort(pkt));
        assertNotNull(PacketParser.getInfo(pkt));
        assertTrue(PacketParser.getInfo(pkt).contains("53"));
    }

    private Packet tcpWithPayload(int srcPort, int dstPort, byte[] payload) throws Exception {
        Inet4Address src = (Inet4Address) InetAddress.getByName("192.168.0.131");
        Inet4Address dst = (Inet4Address) InetAddress.getByName("192.168.0.1");
        TcpPacket.Builder tcp = new TcpPacket.Builder()
                .srcPort(TcpPort.getInstance((short) srcPort)).dstPort(TcpPort.getInstance((short) dstPort))
                .srcAddr(src).dstAddr(dst).sequenceNumber(1).ack(true).psh(true).window((short) 1024)
                .correctChecksumAtBuild(false).correctLengthAtBuild(true)
                .payloadBuilder(new UnknownPacket.Builder().rawData(payload));
        return new IpV4Packet.Builder().version(IpVersion.IPV4).tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .ttl((byte) 64).protocol(IpNumber.TCP).srcAddr(src).dstAddr(dst)
                .correctChecksumAtBuild(false).correctLengthAtBuild(true).payloadBuilder(tcp).build();
    }

    private static byte[] clientHello(String sni) {
        byte[] host = sni.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        java.io.ByteArrayOutputStream ext = new java.io.ByteArrayOutputStream();
        int listLen = host.length + 3;
        ext.write(0); ext.write(0); ext.write((listLen + 2) >> 8); ext.write(listLen + 2);
        ext.write(listLen >> 8); ext.write(listLen); ext.write(0); ext.write(host.length >> 8); ext.write(host.length);
        ext.writeBytes(host);
        byte[] extensions = ext.toByteArray();
        java.io.ByteArrayOutputStream body = new java.io.ByteArrayOutputStream();
        body.write(3); body.write(3); body.writeBytes(new byte[32]); body.write(0);
        body.write(0); body.write(2); body.write(0x13); body.write(0x01); body.write(1); body.write(0);
        body.write(extensions.length >> 8); body.write(extensions.length); body.writeBytes(extensions);
        byte[] b = body.toByteArray();
        java.io.ByteArrayOutputStream rec = new java.io.ByteArrayOutputStream();
        rec.write(22); rec.write(3); rec.write(1); rec.write((b.length + 4) >> 8); rec.write(b.length + 4);
        rec.write(1); rec.write(0); rec.write(b.length >> 8); rec.write(b.length); rec.writeBytes(b);
        return rec.toByteArray();
    }

    @Test
    @DisplayName("TLS is recognised from the record header on any port, with its SNI")
    void detectsTlsOnNonStandardPorts() throws Exception {
        for (int port : new int[]{8443, 80, 5001}) {
            Packet p = tcpWithPayload(50100, port, clientHello("example.com"));
            assertEquals("TLS", PacketParser.getProtocol(p), "port " + port);
            assertTrue(PacketParser.getInfo(p).contains("TLS ClientHello: example.com"), PacketParser.getInfo(p));
        }
        Packet http = tcpWithPayload(50100, 80, "GET / HTTP/1.1\r\nHost: router.lan\r\n\r\n".getBytes());
        assertEquals("HTTP", PacketParser.getProtocol(http));
        assertTrue(PacketParser.getInfo(http).contains("HTTP Host: router.lan"));
        assertEquals("TCP", PacketParser.getProtocol(tcpWithPayload(50100, 9000, new byte[]{1, 2, 3, 4, 5, 6})));
    }
}
