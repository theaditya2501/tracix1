package com.tracix.analytics;

import com.tracix.analytics.os.MacVendorLookup;
import com.tracix.analytics.os.OSIdentifier;
import com.tracix.model.CapturedPacket;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;
import org.pcap4j.packet.UnknownPacket;
import org.pcap4j.packet.namednumber.TcpPort;
import org.pcap4j.packet.namednumber.UdpPort;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class OSIdentifierTest {

    private OSIdentifier osIdentifier;
    private HostStat host;

    @BeforeEach
    void setUp() {
        osIdentifier = new OSIdentifier();
        host = new HostStat("192.168.1.50");
    }

    @Test
    @DisplayName("Initial HostStat has default values")
    void testInitialHostStat() {
        assertEquals("192.168.1.50", host.getIp());
        assertEquals("OS identification unavailable", host.getOperatingSystem());
        assertEquals("-", host.getHostname());
        assertEquals("-", host.getMacAddress());
        assertEquals("Unknown", host.getVendor());
        assertEquals("Generic Device", host.getDeviceType());
        assertEquals("Awaiting traffic for passive TCP/IP stack fingerprinting", host.getOsDetails());
        assertEquals("Passive Traffic Inspection", host.getDetectionMethod());
        assertEquals("Awaiting telemetry", host.getConfidenceString());
    }

    @Test
    @DisplayName("UPnP description enriches friendly name, manufacturer, and exact model")
    void testUpnpDeviceDescription() {
        String xml = """
                <root><device>
                  <friendlyName>Living Room TV</friendlyName>
                  <manufacturer>Sony</manufacturer>
                  <modelName>BRAVIA</modelName>
                  <modelNumber>XR-55X90L</modelNumber>
                </device></root>
                """;

        OSIdentifier.applyUpnpDescription(xml, host);

        assertEquals("Living Room TV", host.getHostname());
        assertEquals("Sony", host.getDeviceBrand());
        assertEquals("BRAVIA XR-55X90L", host.getDeviceModel());
        assertEquals("Sony BRAVIA XR-55X90L", host.getBestDisplayName());
    }

    @Test
    @DisplayName("MAC Vendor lookup identifies Apple devices")
    void testMacVendorApple() {
        String vendor = MacVendorLookup.getVendor("F0:18:98:12:34:56");
        assertEquals("Apple, Inc.", vendor);

        String vendorHyphen = MacVendorLookup.getVendor("f0-18-98-ab-cd-ef");
        assertEquals("Apple, Inc.", vendorHyphen);
    }

    @Test
    @DisplayName("MAC Vendor lookup identifies Microsoft devices")
    void testMacVendorMicrosoft() {
        String vendor = MacVendorLookup.getVendor("00:15:5D:11:22:33");
        assertEquals("Microsoft Hyper-V", vendor);
    }

    @Test
    @DisplayName("MAC Vendor lookup identifies Intel and Raspberry Pi")
    void testMacVendorIntelAndRaspberryPi() {
        assertEquals("Intel Corporation", MacVendorLookup.getVendor("00:02:B3:AA:BB:CC"));
        assertEquals("Raspberry Pi Foundation", MacVendorLookup.getVendor("B8:27:EB:11:22:33"));
    }

    @Test
    @DisplayName("MAC Vendor lookup detects IEEE 802 LAA Randomized Private MACs")
    void testMacVendorRandomizedLaa() {
        // First byte has bit 1 set (e.g. 02, DA, EE)
        assertEquals("Randomized / Private MAC (Wi-Fi Privacy)", MacVendorLookup.getVendor("DA:A1:19:62:34:56"));
        assertEquals("Randomized / Private MAC (Wi-Fi Privacy)", MacVendorLookup.getVendor("02:50:F2:00:00:01"));
        assertEquals("Randomized / Private MAC (Wi-Fi Privacy)", MacVendorLookup.getVendor("EE:FF:12:34:56:78"));
    }

    @Test
    @DisplayName("MAC Vendor lookup handles unknown and invalid inputs safely")
    void testMacVendorUnknownAndEdgeCases() {
        assertEquals("Generic Network Device", MacVendorLookup.getVendor("90:90:90:11:22:33"));
        assertEquals("Unknown", MacVendorLookup.getVendor(null));
        assertEquals("Unknown", MacVendorLookup.getVendor(""));
        assertEquals("Unknown", MacVendorLookup.getVendor("-"));
    }

    @Test
    @DisplayName("EUI-64 IPv6 Link-Local SLAAC MAC extraction")
    void testEui64Derivation() {
        // e.g., fe80:0:0:0:ac8b:7aff:fe27:c972 -> MAC: AE:8B:7A:27:C9:72
        // Invert bit 1 of AC: 0xAC ^ 0x02 = 0xAE
        String mac = OSIdentifier.deriveMacFromEui64("fe80:0:0:0:ac8b:7aff:fe27:c972");
        assertNotNull(mac);
        assertEquals("AE:8B:7A:27:C9:72", mac);

        // e.g. fe80:0:0:0:10b3:c3ff:fe78:87c4 -> MAC: 12:B3:C3:78:87:C4 (0x10 ^ 0x02 = 0x12)
        String mac2 = OSIdentifier.deriveMacFromEui64("fe80:0:0:0:10b3:c3ff:fe78:87c4");
        assertNotNull(mac2);
        assertEquals("12:B3:C3:78:87:C4", mac2);
    }

    @Test
    @DisplayName("Classify Windows 10/11 from HTTP User-Agent")
    void testUserAgentWindows() {
        String ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
        boolean matched = osIdentifier.classifyFromUserAgent(ua, host);

        assertTrue(matched);
        assertEquals("Windows 11 / 10", host.getOperatingSystem());
        assertEquals("Desktop / Laptop", host.getDeviceType());
        assertEquals(3, host.getOsConfidence());
        assertTrue(host.getOsDetails().contains("Windows NT 10.0"));
    }

    @Test
    @DisplayName("Classify macOS and iOS from HTTP User-Agent")
    void testUserAgentApple() {
        String macUa = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15";
        assertTrue(osIdentifier.classifyFromUserAgent(macUa, host));
        assertEquals("macOS (Apple)", host.getOperatingSystem());
        assertEquals("Desktop / Laptop", host.getDeviceType());

        HostStat iphoneHost = new HostStat("192.168.1.60");
        String iosUa = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15";
        assertTrue(osIdentifier.classifyFromUserAgent(iosUa, iphoneHost));
        assertEquals("iOS (Apple)", iphoneHost.getOperatingSystem());
        assertEquals("Mobile Device", iphoneHost.getDeviceType());
    }

    @Test
    @DisplayName("Classify Android and Linux from HTTP User-Agent")
    void testUserAgentAndroidAndLinux() {
        String androidUa = "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36";
        assertTrue(osIdentifier.classifyFromUserAgent(androidUa, host));
        assertEquals("Android", host.getOperatingSystem());
        assertEquals("Mobile Device", host.getDeviceType());

        HostStat linuxHost = new HostStat("192.168.1.70");
        String ubuntuUa = "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/119.0";
        assertTrue(osIdentifier.classifyFromUserAgent(ubuntuUa, linuxHost));
        assertEquals("Linux (Ubuntu)", linuxHost.getOperatingSystem());
    }

    @Test
    @DisplayName("Classify Windows from initial TTL 128 and SYN Window Size")
    void testTtlWindows() {
        osIdentifier.classifyFromTtlAndTcp(128, 64240, true, host);
        assertEquals("Windows 11 / 10", host.getOperatingSystem());
        assertEquals("Desktop / Laptop", host.getDeviceType());
        assertEquals(1, host.getOsConfidence());
        assertTrue(host.getOsDetails().contains("Microsoft Windows 11 / 10"));
        assertEquals("Passive TCP/IP SYN Heuristic", host.getDetectionMethod());
    }

    @Test
    @DisplayName("Classify Linux from initial TTL 64 and Linux SYN Window Size")
    void testTtlLinux() {
        osIdentifier.classifyFromTtlAndTcp(64, 29200, true, host);
        assertEquals("Linux", host.getOperatingSystem());
        assertEquals("Linux PC / Server", host.getDeviceType());
        assertTrue(host.getOsDetails().contains("GNU/Linux Kernel Stack"));
    }

    @Test
    @DisplayName("Classify macOS/iOS from initial TTL 64 when vendor is Apple")
    void testTtlAppleVendor() {
        host.setVendor("Apple, Inc.");
        osIdentifier.classifyFromTtlAndTcp(64, 65535, true, host);
        assertEquals("macOS / iOS (Apple)", host.getOperatingSystem());
        assertEquals("Apple Device", host.getDeviceType());
        assertTrue(host.getOsDetails().contains("Apple Darwin BSD Stack"));
    }

    @Test
    @DisplayName("Classify Network Device from initial TTL 255")
    void testTtlRouter() {
        osIdentifier.classifyFromTtlAndTcp(255, 4128, false, host);
        assertEquals("Network Device / Gateway", host.getOperatingSystem());
        assertEquals("Network Infrastructure", host.getDeviceType());
    }

    @Test
    @DisplayName("High confidence classification prevents low confidence overwrite")
    void testConfidenceHierarchy() {
        // High confidence match from User-Agent (level 3)
        String ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)";
        osIdentifier.classifyFromUserAgent(ua, host);
        assertEquals("Windows 11 / 10", host.getOperatingSystem());
        assertEquals(3, host.getOsConfidence());

        // Low confidence match (level 1) from TTL heuristic should not overwrite it
        osIdentifier.classifyFromTtlAndTcp(64, 29200, true, host);
        assertEquals("Windows 11 / 10", host.getOperatingSystem());
        assertEquals(3, host.getOsConfidence());
    }

    @Test
    @DisplayName("Hostname guard prevents overwriting hostname with raw IP addresses")
    void testHostnameGuardAgainstRawIp() {
        host.setHostname("Workstation-Alpha");
        assertEquals("Workstation-Alpha", host.getHostname());

        // Attempting to set raw IPv4 or IPv6 should be rejected
        host.setHostname("192.168.1.50");
        assertEquals("Workstation-Alpha", host.getHostname());

        host.setHostname("fe80::ac8b:7aff:fe27:c972");
        assertEquals("Workstation-Alpha", host.getHostname());
    }

    @Test
    @DisplayName("Observed services tracking and summary")
    void testObservedServices() {
        host.addObservedService("SMB (445)");
        host.addObservedService("LLMNR (5355)");
        host.addObservedService("HTTPS (443)");

        String summary = host.getActiveServicesSummary();
        assertTrue(summary.contains("SMB (445)"));
        assertTrue(summary.contains("LLMNR (5355)"));
        assertTrue(summary.contains("HTTPS (443)"));
    }

    @Test
    @DisplayName("Identify Smartphone from Android and iPhone hostnames")
    void testMobileHostnameDetection() {
        HostStat phoneHost1 = new HostStat("192.168.1.101");
        OSIdentifier.inspectMobileHostname("Galaxy-S24-Ultra", phoneHost1);
        assertEquals("Android (Smartphone)", phoneHost1.getOperatingSystem());
        assertEquals("Smartphone (Android)", phoneHost1.getDeviceType());
        assertTrue(phoneHost1.getOsConfidencePercent() >= 95);

        HostStat phoneHost2 = new HostStat("192.168.1.102");
        OSIdentifier.inspectMobileHostname("Johns-iPhone-15", phoneHost2);
        assertEquals("iOS (iPhone)", phoneHost2.getOperatingSystem());
        assertEquals("Smartphone (iPhone)", phoneHost2.getDeviceType());
        assertTrue(phoneHost2.getOsConfidencePercent() >= 95);
    }

    @Test
    @DisplayName("Do not infer a smartphone from a private MAC and TTL alone")
    void testRandomizedMacIsNotEnoughToClassifyMobile() {
        HostStat phoneHost = new HostStat("192.168.1.105");
        phoneHost.setVendor("Randomized / Private MAC (IEEE 802 LAA)");
        osIdentifier.classifyFromTtlAndTcp(64, 65535, false, phoneHost);
        assertEquals("Linux / Unix-like (Private MAC)", phoneHost.getOperatingSystem());
        assertEquals("Wi-Fi Device (Private MAC)", phoneHost.getDeviceType());
        assertEquals(65, phoneHost.getOsConfidencePercent());
        assertFalse(phoneHost.isMobileDevice());
    }

    @Test
    @DisplayName("Modern TCP SYN Options - Windows 11/10 (WScale=8, No Timestamps)")
    void testModernTcpSynWindowsOptions() {
        osIdentifier.classifyFromTtlAndTcp(128, 64240, true, 1460, 8, true, false, host);
        assertEquals("Windows 11 / 10", host.getOperatingSystem());
        assertEquals("Desktop / Laptop", host.getDeviceType());
        assertEquals(94, host.getOsConfidencePercent());
        assertTrue(host.getOsDetails().contains("Modern TCP/IP Stack"));
    }

    @Test
    @DisplayName("Modern TCP SYN Options - Linux (WScale=7, Timestamps active)")
    void testModernTcpSynLinuxOptions() {
        osIdentifier.classifyFromTtlAndTcp(64, 29200, true, 1460, 7, true, true, host);
        assertEquals("Linux", host.getOperatingSystem());
        assertEquals("Linux PC / Server", host.getDeviceType());
        assertEquals(88, host.getOsConfidencePercent());
        assertTrue(host.getOsDetails().contains("GNU/Linux Kernel Stack"));
    }

    @Test
    @DisplayName("Modern TCP SYN Options - Apple Darwin (Win=65535, WScale=6, Timestamps active)")
    void testModernTcpSynAppleOptions() {
        osIdentifier.classifyFromTtlAndTcp(64, 65535, true, 1440, 6, true, true, host);
        assertEquals("macOS / iOS", host.getOperatingSystem());
        assertEquals("Apple Device", host.getDeviceType());
        assertEquals(90, host.getOsConfidencePercent());
        assertTrue(host.getOsDetails().contains("Apple Darwin Stack Signature"));
    }

    @Test
    @DisplayName("SSDP UPnP Server header fingerprinting")
    void testSsdpHeaderFingerprinting() {
        // Windows SSDP
        osIdentifier.classifyFromSsdpServer("Microsoft-Windows/10.0 UPnP/1.0", host);
        assertEquals("Windows 11 / 10", host.getOperatingSystem());
        assertEquals("Desktop / Laptop", host.getDeviceType());
        assertEquals(98, host.getOsConfidencePercent());

        // Linux SSDP (e.g. Sonos / Embedded device)
        HostStat host2 = new HostStat("192.168.1.51");
        osIdentifier.classifyFromSsdpServer("Linux/5.15.0 UPnP/1.0 Sonos/15.8", host2);
        assertEquals("Linux (UPnP)", host2.getOperatingSystem());
        assertEquals(92, host2.getOsConfidencePercent());
    }

    @Test
    @DisplayName("DHCP Option 55 Parameter Sequence fingerprinting")
    void testDhcpOption55Fingerprinting() {
        // Windows 10/11
        osIdentifier.classifyFromDhcpParams("1,3,6,15,31,33,43,44,46,47,119,121,249,252", host);
        assertEquals("Windows 11 / 10 (DHCP)", host.getOperatingSystem());
        assertEquals("Desktop / Laptop", host.getDeviceType());
        assertEquals(98, host.getOsConfidencePercent());

        // Apple Darwin iOS / macOS
        HostStat appleHost = new HostStat("192.168.1.52");
        osIdentifier.classifyFromDhcpParams("1,121,3,6,15,119,252", appleHost);
        assertEquals("Apple iOS / macOS (DHCP)", appleHost.getOperatingSystem());
        assertEquals("Apple Device", appleHost.getDeviceType());
        assertEquals(98, appleHost.getOsConfidencePercent());

        // Android Linux Platform
        HostStat androidHost = new HostStat("192.168.1.53");
        osIdentifier.classifyFromDhcpParams("1,3,6,15,26,28,51,58,59,43", androidHost);
        assertEquals("Android (DHCP)", androidHost.getOperatingSystem());
        assertEquals("Mobile Device (Android)", androidHost.getDeviceType());
        assertEquals(98, androidHost.getOsConfidencePercent());
    }

    @Test
    @DisplayName("Cloud and OS telemetry endpoint identification")
    void testCloudTelemetryEndpoints() {
        // Windows Telemetry
        CapturedPacket winPkt = new CapturedPacket(1, "12:00:00", host.getIp(), "54321", "20.189.173.1", "443", "TLSv1.3", "Application Data, events.data.microsoft.com", 120, null);
        osIdentifier.inspectMobileCloudEndpoints(winPkt, host);
        assertEquals("Windows 11 / 10", host.getOperatingSystem());
        assertEquals(96, host.getOsConfidencePercent());
        assertEquals("Desktop / Laptop", host.getDeviceType());

        // Ubuntu Linux Repository
        HostStat uHost = new HostStat("192.168.1.80");
        CapturedPacket uPkt = new CapturedPacket(2, "12:00:01", uHost.getIp(), "54322", "91.189.91.38", "80", "HTTP", "GET /ubuntu archive.ubuntu.com", 100, null);
        osIdentifier.inspectMobileCloudEndpoints(uPkt, uHost);
        assertEquals("Linux (Ubuntu)", uHost.getOperatingSystem());
        assertEquals(96, uHost.getOsConfidencePercent());

        // Android Connectivity Check
        HostStat aHost = new HostStat("192.168.1.81");
        CapturedPacket aPkt = new CapturedPacket(3, "12:00:02", aHost.getIp(), "54323", "142.250.190.46", "80", "HTTP", "GET /generate_204 connectivitycheck.gstatic.com", 80, null);
        osIdentifier.inspectMobileCloudEndpoints(aPkt, aHost);
        assertEquals("Android (Smartphone)", aHost.getOperatingSystem());
        assertEquals(94, aHost.getOsConfidencePercent());
    }

    @Test
    @DisplayName("IP Security Camera OUI vendor identification")
    void testCameraMacVendorLookup() {
        assertEquals("Hikvision Digital Technology", MacVendorLookup.getVendor("00:12:12:AA:BB:CC"));
        assertEquals("Dahua Technology (Camera)", MacVendorLookup.getVendor("3C:EF:8C:11:22:33"));
        assertEquals("TP-Link Tapo / Kasa", MacVendorLookup.getVendor("50:C7:BF:44:55:66"));
        assertEquals("Wyze Labs (Smart Cam)", MacVendorLookup.getVendor("2C:AA:8E:77:88:99"));
        assertEquals("Reolink Technology (IP Camera)", MacVendorLookup.getVendor("EC:71:DB:01:02:03"));
        assertEquals("Ring Doorbell / Camera", MacVendorLookup.getVendor("04:E8:B9:12:34:56"));
        assertEquals("Tuya Smart IoT / Camera", MacVendorLookup.getVendor("10:5A:F7:AB:CD:EF"));
    }

    @Test
    @DisplayName("Security camera identification via SSDP UPnP server header")
    void testCameraSsdpHeader() {
        HostStat camHost = new HostStat("192.168.1.200");
        osIdentifier.classifyFromSsdpServer("Hikvision-UPnP/1.0", camHost);
        assertEquals("Embedded Linux (IP Camera)", camHost.getOperatingSystem());
        assertEquals("IP Security Camera", camHost.getDeviceType());
        assertEquals(98, camHost.getOsConfidencePercent());
    }

    @Test
    @DisplayName("Host confirmation state differentiates real devices from unconfirmed probe targets")
    void testHostConfirmationState() {
        HostStat unconfirmed = new HostStat("192.168.15.100");
        // Only downloaded traffic received (destination target), 0 upload from this host, no MAC
        unconfirmed.addDownload(120, "TCP");
        assertFalse(unconfirmed.isConfirmed(), "Destination-only target without upload or MAC should not be confirmed");
        assertEquals("Unconfirmed Target", unconfirmed.getConfidenceString());

        // When host transmits traffic or has MAC address
        HostStat confirmed = new HostStat("192.168.1.50");
        confirmed.addUpload(200, "TCP");
        assertTrue(confirmed.isConfirmed(), "Host that communicated packets is confirmed");

        HostStat macHost = new HostStat("192.168.1.60");
        macHost.setMacAddress("00:12:12:11:22:33");
        assertTrue(macHost.isConfirmed(), "Host with verified physical MAC is confirmed");
    }

    @Test
    @DisplayName("Outbound automatic ONVIF probe does not identify sender as a camera")
    void outboundOnvifProbeIsNotCameraEvidence() {
        String probe = "<Envelope><Body><Probe><Types>dn:NetworkVideoTransmitter</Types></Probe></Body></Envelope>";
        CapturedPacket packet = udpPacket(host.getIp(), "239.255.255.250", 49152, 3702, probe);

        osIdentifier.processPacket(packet, host);

        assertNotEquals("Embedded Linux (ONVIF Camera)", host.getOperatingSystem());
        assertFalse(host.getDeviceType().toLowerCase().contains("camera"));
    }

    @Test
    @DisplayName("Well-known service ports are attributed to the server endpoint")
    void servicePortBelongsToServerNotClient() {
        HostStat client = new HostStat("192.168.1.210");
        HostStat server = new HostStat("192.168.1.211");
        CapturedPacket packet = tcpPacket(client.getIp(), server.getIp(), 52144, 445);

        osIdentifier.processPacket(packet, client);
        osIdentifier.processPacket(packet, server);

        assertFalse(client.getObservedServices().contains("SMB (445)"));
        assertTrue(server.getObservedServices().contains("SMB (445)"));
    }

    @Test
    @DisplayName("LLMNR query target is not assigned as the querying device name")
    void llmnrQueryDoesNotRenameQueryingHost() {
        byte[] query = new byte[17];
        query[12] = 4;
        query[13] = 'K';
        query[14] = 'a';
        query[15] = 'j';
        query[16] = 'u';
        CapturedPacket packet = udpPacket(host.getIp(), "224.0.0.252", 52144, 5355, query);

        osIdentifier.processPacket(packet, host);

        assertEquals("-", host.getHostname());
    }

    @Test
    @DisplayName("DHCP server reply cannot copy the client hostname onto the gateway")
    void dhcpReplyDoesNotRenameServer() {
        HostStat gateway = new HostStat("192.168.1.1");
        byte[] reply = new byte[247];
        reply[240] = 12;
        reply[241] = 4;
        reply[242] = 'K';
        reply[243] = 'a';
        reply[244] = 'j';
        reply[245] = 'u';
        reply[246] = (byte) 255;
        CapturedPacket packet = udpPacket(gateway.getIp(), "255.255.255.255", 67, 68, reply);

        osIdentifier.processPacket(packet, gateway);

        assertEquals("-", gateway.getHostname());
        assertTrue(gateway.getObservedServices().contains("DHCP Server (67)"));
    }

    @Test
    @DisplayName("Weak private-MAC heuristic cannot downgrade a known Android device type")
    void weakHeuristicCannotDowngradeSpecificDeviceType() {
        HostStat phone = new HostStat("192.168.1.212");
        phone.setVendor("Randomized / Private MAC (Wi-Fi Privacy)");
        OSIdentifier.inspectMobileHostname("Kaju-Pixel", phone);

        osIdentifier.classifyFromTtlAndTcp(64, 65535, false, phone);

        assertEquals("Smartphone (Android)", phone.getDeviceType());
        assertEquals("Android (Smartphone)", phone.getOperatingSystem());
    }

    @Test
    @DisplayName("ONVIF ProbeMatch response identifies responding camera")
    void onvifProbeMatchIsCameraEvidence() {
        String response = "<Envelope><Body><ProbeMatches><ProbeMatch>" +
                "<Types>dn:NetworkVideoTransmitter</Types></ProbeMatch></ProbeMatches></Body></Envelope>";
        CapturedPacket packet = udpPacket(host.getIp(), "192.168.1.36", 3702, 49152, response);

        osIdentifier.processPacket(packet, host);

        assertEquals("Embedded Linux (ONVIF Camera)", host.getOperatingSystem());
        assertTrue(host.getDeviceType().contains("Camera"));
    }

    private static CapturedPacket udpPacket(String source, String destination, int sourcePort,
                                            int destinationPort, String payload) {
        return udpPacket(source, destination, sourcePort, destinationPort,
                payload.getBytes(StandardCharsets.UTF_8));
    }

    private static CapturedPacket udpPacket(String source, String destination, int sourcePort,
                                            int destinationPort, byte[] payload) {
        Packet raw = new UdpPacket.Builder()
                .srcPort(UdpPort.getInstance((short) sourcePort))
                .dstPort(UdpPort.getInstance((short) destinationPort))
                .correctLengthAtBuild(true)
                .correctChecksumAtBuild(false)
                .payloadBuilder(new UnknownPacket.Builder().rawData(payload))
                .build();
        return new CapturedPacket(1, "12:00:00", source, String.valueOf(sourcePort), destination,
                String.valueOf(destinationPort), "UDP", "Discovery", raw.length(), raw);
    }

    private static CapturedPacket tcpPacket(String source, String destination, int sourcePort, int destinationPort) {
        Packet raw = new TcpPacket.Builder()
                .srcPort(TcpPort.getInstance((short) sourcePort))
                .dstPort(TcpPort.getInstance((short) destinationPort))
                .sequenceNumber(1)
                .acknowledgmentNumber(0)
                .dataOffset((byte) 5)
                .reserved((byte) 0)
                .urg(false).ack(false).psh(false).rst(false).syn(true).fin(false)
                .window((short) 64240)
                .urgentPointer((short) 0)
                .correctChecksumAtBuild(false)
                .correctLengthAtBuild(true)
                .build();
        return new CapturedPacket(1, "12:00:00", source, String.valueOf(sourcePort), destination,
                String.valueOf(destinationPort), "TCP", "SYN", raw.length(), raw);
    }
}

