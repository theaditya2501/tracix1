package com.tracix.model;

import org.junit.jupiter.api.Test;
import org.pcap4j.packet.*;
import org.pcap4j.packet.namednumber.EtherType;
import org.pcap4j.packet.namednumber.IpNumber;
import org.pcap4j.packet.namednumber.IpVersion;
import org.pcap4j.packet.namednumber.TcpPort;
import org.pcap4j.util.MacAddress;

import java.net.Inet4Address;
import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.*;

class CapturedPacketCompactTest {

    private static Packet ethernetTcpFrame() throws Exception {
        Inet4Address src = (Inet4Address) InetAddress.getByName("10.0.0.5");
        Inet4Address dst = (Inet4Address) InetAddress.getByName("10.0.0.1");
        TcpPacket.Builder tcp = new TcpPacket.Builder()
                .srcPort(TcpPort.getInstance((short) 51000))
                .dstPort(TcpPort.HTTPS)
                .srcAddr(src).dstAddr(dst)
                .sequenceNumber(42).syn(true).window((short) 1024)
                .correctChecksumAtBuild(true).correctLengthAtBuild(true)
                .payloadBuilder(new UnknownPacket.Builder().rawData(new byte[]{1, 2, 3, 4, 5}));
        IpV4Packet.Builder ip = new IpV4Packet.Builder()
                .version(IpVersion.IPV4).tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .ttl((byte) 64).protocol(IpNumber.TCP)
                .srcAddr(src).dstAddr(dst)
                .correctChecksumAtBuild(true).correctLengthAtBuild(true)
                .payloadBuilder(tcp);
        return new EthernetPacket.Builder()
                .srcAddr(MacAddress.getByName("aa:bb:cc:00:00:01"))
                .dstAddr(MacAddress.getByName("aa:bb:cc:00:00:02"))
                .type(EtherType.IPV4)
                .payloadBuilder(ip)
                .paddingAtBuild(true)
                .build();
    }

    private static CapturedPacket wrap(Packet packet) {
        return new CapturedPacket(1, "00:00:00", "10.0.0.5", "51000", "10.0.0.1", "443",
                "TCP", "SYN", packet.length(), packet);
    }

    @Test
    void compactKeepsFullFrameAndRebuildsParsedPacket() throws Exception {
        Packet original = ethernetTcpFrame();
        CapturedPacket captured = wrap(original);

        captured.compact();

        assertArrayEquals(original.getRawData(), captured.getRawData(), "raw frame bytes must be kept intact");
        Packet rebuilt = captured.getRawPacket();
        assertNotNull(rebuilt);
        assertArrayEquals(original.getRawData(), rebuilt.getRawData());
        TcpPacket tcp = rebuilt.get(TcpPacket.class);
        assertNotNull(tcp, "re-parsed frame must expose the TCP layer");
        assertEquals(443, tcp.getHeader().getDstPort().valueAsInt());
        assertTrue(tcp.getHeader().getSyn());
        assertEquals("10.0.0.1", rebuilt.get(IpV4Packet.class).getHeader().getDstAddr().getHostAddress());
    }

    @Test
    void rawIpPacketsAlsoRoundTrip() throws Exception {
        Packet ipOnly = ethernetTcpFrame().getPayload();
        CapturedPacket captured = wrap(ipOnly);

        captured.compact();

        Packet rebuilt = captured.getRawPacket();
        assertNotNull(rebuilt);
        assertNotNull(rebuilt.get(TcpPacket.class));
    }

    @Test
    void unknownLinkTypeIsNeverDropped() {
        Packet unknown = UnknownPacket.newPacket(new byte[]{9, 9, 9}, 0, 3);
        CapturedPacket captured = wrap(unknown);

        captured.compact();

        assertSame(unknown, captured.getRawPacket(), "frames that can't be rebuilt keep the parsed object");
    }

    @Test
    void nullPacketIsHandled() {
        CapturedPacket captured = new CapturedPacket(1, "t", "a", "", "b", "", "X", "", 0, null);
        captured.compact();
        assertNull(captured.getRawPacket());
        assertNull(captured.getRawData());
    }
}
