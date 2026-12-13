package com.tracix.service;

import com.tracix.analytics.HostStat;
import com.tracix.model.CapturedPacket;
import com.tracix.security.Threat;
import com.tracix.security.ThreatLevel;
import com.tracix.security.ThreatType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.*;
import org.pcap4j.packet.namednumber.*;
import org.pcap4j.util.MacAddress;

import java.io.File;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ExportServiceTest {

    @TempDir
    Path tempDir;

    private Packet createSampleEthernetPacket(int number) throws Exception {
        Inet4Address src = (Inet4Address) InetAddress.getByName("192.168.1." + (10 + number));
        Inet4Address dst = (Inet4Address) InetAddress.getByName("192.168.1.1");

        UdpPacket.Builder udp = new UdpPacket.Builder()
                .srcPort(UdpPort.getInstance((short) (5000 + number)))
                .dstPort(UdpPort.getInstance((short) 53))
                .srcAddr(src)
                .dstAddr(dst)
                .correctChecksumAtBuild(false)
                .correctLengthAtBuild(true)
                .payloadBuilder(new UnknownPacket.Builder().rawData(new byte[]{1, 2, 3, 4, 5}));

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

        EthernetPacket.Builder ether = new EthernetPacket.Builder()
                .dstAddr(MacAddress.getByName("00:11:22:33:44:55"))
                .srcAddr(MacAddress.getByName("66:77:88:99:aa:bb"))
                .type(EtherType.IPV4)
                .payloadBuilder(ipv4)
                .paddingAtBuild(true);

        return ether.build();
    }

    @Test
    @DisplayName("Export raw packets to PCAP and verify file re-read validity")
    void testExportToPcapAndReRead() throws Exception {
        File pcapFile = tempDir.resolve("test_export.pcap").toFile();

        List<CapturedPacket> packetList = new ArrayList<>();
        Instant baseTime = Instant.now().minusSeconds(100);

        for (int i = 1; i <= 5; i++) {
            Packet raw = createSampleEthernetPacket(i);
            Instant pktTime = baseTime.plusSeconds(i * 10);
            CapturedPacket cp = new CapturedPacket(
                    i,
                    "12:00:0" + i,
                    "192.168.1." + (10 + i),
                    String.valueOf(5000 + i),
                    "192.168.1.1",
                    "53",
                    "UDP",
                    "DNS query test",
                    raw.length(),
                    raw,
                    pktTime
            );
            packetList.add(cp);
        }

        // Export to PCAP
        ExportService.exportToPcap(pcapFile.getAbsolutePath(), packetList);

        assertTrue(pcapFile.exists(), "Exported PCAP file must exist");
        assertTrue(pcapFile.length() > 0, "Exported PCAP file must not be empty");

        // Verify PCAP by opening and re-reading through Pcap4j
        try (PcapHandle handle = Pcaps.openOffline(pcapFile.getAbsolutePath())) {
            assertNotNull(handle, "PcapHandle must successfully open exported file");

            int reReadCount = 0;
            Packet pkt;
            while ((pkt = handle.getNextPacket()) != null) {
                reReadCount++;
                assertNotNull(pkt.get(EthernetPacket.class), "Each packet must contain Ethernet layer");
                assertNotNull(pkt.get(IpV4Packet.class), "Each packet must contain IPv4 layer");
            }
            assertEquals(5, reReadCount, "Offline reader must recover exact number of exported packets");
        }
    }

    @Test
    @DisplayName("Live session archive retains every appended packet and creates an exportable snapshot")
    void sessionArchiveRetainsCompletePacketStream() throws Exception {
        Path archiveDirectory = tempDir.resolve("session-archive");
        Path snapshot = tempDir.resolve("session-snapshot.pcap");
        SessionPacketArchive archive = new SessionPacketArchive(archiveDirectory);

        assertTrue(archive.start());
        for (int i = 1; i <= 5; i++) {
            assertTrue(archive.append(createSampleEthernetPacket(i), Instant.now().plusMillis(i)));
        }
        assertEquals(5, archive.getStoredPackets());
        assertEquals(0, archive.getWriteFailures());
        assertTrue(archive.copySnapshot(snapshot));
        archive.close();

        int packetCount = 0;
        try (PcapHandle handle = Pcaps.openOffline(snapshot.toString())) {
            while (handle.getNextPacket() != null) packetCount++;
        }
        assertEquals(5, packetCount);
    }

    @Test
    @DisplayName("Export discovered hosts to CSV with valid format")
    void testExportHostsToCsv() throws Exception {
        File csvFile = tempDir.resolve("test_hosts.csv").toFile();

        List<HostStat> hosts = new ArrayList<>();
        HostStat h1 = new HostStat("192.168.1.100");
        h1.setHostname("desktop-workstation");
        h1.setVendor("Intel Corporate");
        h1.setOperatingSystem("Windows 11", 3, "Direct fingerprint", "TCP/IP Stack");
        h1.addUpload(5000, "TCP");
        hosts.add(h1);

        ExportService.exportHostsToCsv(csvFile.getAbsolutePath(), hosts);

        assertTrue(csvFile.exists());
        List<String> lines = Files.readAllLines(csvFile.toPath());
        assertFalse(lines.isEmpty());
        assertTrue(lines.get(0).contains("IP,Hostname,Vendor,Device Type,Operating System,Evidence Strength"));
        assertTrue(lines.get(1).contains("192.168.1.100"));
        assertTrue(lines.get(1).contains("desktop-workstation"));
        assertTrue(lines.get(1).contains("Windows 11"));
    }

    @Test
    @DisplayName("Export threats to JSON with valid format")
    void testExportThreatsToJson() throws Exception {
        File jsonFile = tempDir.resolve("test_threats.json").toFile();

        List<Threat> threats = new ArrayList<>();
        Threat t1 = new Threat(
                ThreatType.PORT_SCAN,
                ThreatLevel.HIGH,
                "10.0.0.99",
                "Horizontal Port Scan detected",
                "Block IP at edge",
                null
        );
        threats.add(t1);

        ExportService.exportThreatsToJson(jsonFile.getAbsolutePath(), threats);

        assertTrue(jsonFile.exists());
        String content = Files.readString(jsonFile.toPath());
        assertTrue(content.contains("PORT_SCAN"));
        assertTrue(content.contains("10.0.0.99"));
        assertTrue(content.contains("HIGH"));
    }

    @Test
    @DisplayName("CSV export neutralizes formula injection prefixes while preserving plain '-'")
    void testCsvFormulaInjection() {
        assertEquals("'=cmd|'/C calc'!A0", ExportService.escapeCsv("=cmd|'/C calc'!A0"));
        assertEquals("'+1+1", ExportService.escapeCsv("+1+1"));
        assertEquals("'-1+1", ExportService.escapeCsv("-1+1"));
        assertEquals("'@SUM(1+1)", ExportService.escapeCsv("@SUM(1+1)"));
        assertEquals("'\t1+1", ExportService.escapeCsv("\t1+1"));
        assertEquals("'\r1+1", ExportService.escapeCsv("\r1+1"));
        assertEquals("-", ExportService.escapeCsv("-"));
        assertEquals("normal.host", ExportService.escapeCsv("normal.host"));
    }
}
