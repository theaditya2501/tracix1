package com.tracix.analytics;

import com.tracix.model.CapturedPacket;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.ArpPacket;
import org.pcap4j.packet.EthernetPacket;
import org.pcap4j.packet.Packet;
import org.pcap4j.util.MacAddress;
import org.pcap4j.packet.namednumber.ArpHardwareType;
import org.pcap4j.packet.namednumber.ArpOperation;
import org.pcap4j.packet.namednumber.EtherType;

import java.net.Inet4Address;
import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.*;

class HostIdentityTest {

    @Test
    void prefersAdvertisedModelAndBrand() {
        HostStat host = new HostStat("192.168.1.20");
        host.setHostname("living-room-tv.local");
        host.setDeviceBrand("Sony");
        host.setDeviceModel("BRAVIA XR-55X90L");

        assertEquals("Sony BRAVIA XR-55X90L", host.getBestDisplayName());
        assertTrue(host.getIdentitySummary().contains("living-room-tv"));
        assertTrue(host.getIdentitySummary().contains("BRAVIA XR-55X90L"));
    }

    @Test
    void syntheticMacHostnameIsNotPresentedAsDeviceName() {
        HostStat host = new HostStat("192.168.1.21");
        host.setHostname("MAC-1B65AC");
        host.setDeviceType("Wi-Fi Device");

        assertFalse(host.hasMeaningfulHostname());
        assertEquals("Unidentified wi-fi device", host.getBestDisplayName());
    }

    @Test
    void protocolTokensAndNumericLabelsAreRejectedAsHostnames() {
        HostStat host = new HostStat("192.168.1.37");

        host.setHostname("*");
        host.setHostname("0");
        host.setHostname("_services._dns-sd._udp.local");

        assertEquals("-", host.getHostname());
        assertFalse(host.hasMeaningfulHostname());
        assertTrue(host.getBestDisplayName().startsWith("Unidentified"));
    }

    @Test
    void osEvidenceStrengthIsNotPresentedAsAStatisticalProbability() {
        HostStat host = new HostStat("192.168.1.38");
        host.setOperatingSystem("Windows 11 / 10", 2, "NetBIOS and TCP stack", "Passive fingerprint");
        host.setOsConfidencePercent(88);
        host.setOsConfidencePercent(65);

        assertEquals(88, host.getOsConfidencePercent());
        assertEquals("Corroborated evidence", host.getConfidenceString());
        assertFalse(host.getConfidenceString().contains("%"));
    }

    @Test
    void correlatedAddressesAreRetained() {
        HostStat host = new HostStat("192.168.1.22");
        host.addObservedAddress("fe80::1234");

        assertTrue(host.getAddressSummary().startsWith("192.168.1.22"));
        assertTrue(host.getAddressSummary().contains("fe80::1234"));
    }

    @Test
    void defaultGatewayIdentityCannotBeOverwrittenByEndpointHeuristics() {
        HostStat host = new HostStat("192.168.1.1");
        host.setHostname("Kaju", "Reverse DNS (PTR)", 25);

        host.markAsDefaultGateway();
        host.setHostname("Kaju", "mDNS local hostname", 65);
        host.setOperatingSystem("Linux", 3, "TCP fingerprint", "Passive TCP SYN Fingerprint");
        host.setDeviceType("Generic Network Device");

        assertTrue(host.isDefaultGateway());
        assertEquals("Network Gateway", host.getBestDisplayName());
        assertEquals("-", host.getHostname());
        assertEquals("Network Gateway / Router", host.getOperatingSystem());
        assertEquals("Network Gateway / Router", host.getDeviceType());
        assertEquals("System Default Route", host.getDetectionMethod());
    }

    @Test
    void strongerAdvertisedHostnameWinsOverReverseDns() {
        HostStat host = new HostStat("192.168.1.37");
        host.setHostname("Kaju-Phone", "DHCP client hostname", 95);
        host.setHostname("generic-ptr-name", "Reverse DNS (PTR)", 25);

        assertEquals("Kaju-Phone", host.getHostname());
        assertEquals("DHCP client hostname", host.getHostnameSource());
        assertEquals(95, host.getHostnameConfidence());
    }

    @Test
    void customMemberLabelIsThePreferredDisplayIdentity() {
        HostStat host = new HostStat("192.168.1.38");
        host.setHostname("android-a19c42", "DHCP client hostname", 95);
        host.setCustomName("Kaju's phone");

        assertEquals("Kaju's phone", host.getBestDisplayName());
        assertTrue(host.getIdentitySummary().contains("Label: Kaju's phone"));
    }

    @Test
    void sameMacAcrossAddressesProducesOneCanonicalDevice() throws Exception {
        HostManager manager = new HostManager();
        String mac = "24:6A:0E:D5:5E:B6";

        manager.processPacket(arpAnnouncement("192.168.1.36", mac));
        manager.processPacket(arpAnnouncement("192.168.1.42", mac));

        var matching = manager.getActiveHosts().stream()
                .filter(host -> mac.equalsIgnoreCase(host.getMacAddress()))
                .toList();

        assertEquals(1, matching.size());
        assertTrue(matching.get(0).getObservedAddresses().contains("192.168.1.36"));
        assertTrue(matching.get(0).getObservedAddresses().contains("192.168.1.42"));
        assertSame(manager.getHost("192.168.1.36"), manager.getHost("192.168.1.42"));
        assertEquals(2, matching.get(0).getPacketCount());
    }

    @Test
    void gatewayDiscoveredBeforeRouteLookupIsCorrectedInPlace() throws Exception {
        HostManager manager = new HostManager();
        manager.processPacket(arpAnnouncement("192.168.1.1", "B4:86:18:9E:6E:B6"));
        HostStat gateway = manager.getHost("192.168.1.1");
        gateway.setHostname("Kaju", "Reverse DNS (PTR)", 25);

        manager.setGatewayIp("192.168.1.1");

        assertSame(gateway, manager.getHost("192.168.1.1"));
        assertTrue(gateway.isDefaultGateway());
        assertEquals("Network Gateway", gateway.getBestDisplayName());
        assertEquals("-", gateway.getHostname());
    }

    @Test
    void changingRoutesRemovesTheOldGatewayRole() throws Exception {
        HostManager manager = new HostManager();
        manager.processPacket(arpAnnouncement("192.168.1.1", "B4:86:18:9E:6E:B6"));
        manager.processPacket(arpAnnouncement("192.168.1.254", "24:6A:0E:D5:5E:B6"));

        manager.setGatewayIp("192.168.1.1");
        manager.setGatewayIp("192.168.1.254");

        assertFalse(manager.getHost("192.168.1.1").isDefaultGateway());
        assertTrue(manager.getHost("192.168.1.254").isDefaultGateway());
        assertEquals("Generic Device", manager.getHost("192.168.1.1").getDeviceType());
    }

    private static CapturedPacket arpAnnouncement(String sourceIp, String sourceMac) throws Exception {
        MacAddress senderMac = MacAddress.getByName(sourceMac);
        MacAddress targetMac = MacAddress.getByName("FF:FF:FF:FF:FF:FF");
        Inet4Address src = (Inet4Address) InetAddress.getByName(sourceIp);
        Inet4Address dst = (Inet4Address) InetAddress.getByName("192.168.1.254");

        ArpPacket.Builder arp = new ArpPacket.Builder()
                .hardwareType(ArpHardwareType.ETHERNET)
                .protocolType(EtherType.IPV4)
                .hardwareAddrLength((byte) 6)
                .protocolAddrLength((byte) 4)
                .operation(ArpOperation.REPLY)
                .srcHardwareAddr(senderMac)
                .srcProtocolAddr(src)
                .dstHardwareAddr(targetMac)
                .dstProtocolAddr(dst);

        Packet raw = new EthernetPacket.Builder()
                .srcAddr(senderMac)
                .dstAddr(targetMac)
                .type(EtherType.ARP)
                .paddingAtBuild(true)
                .payloadBuilder(arp)
                .build();
        return new CapturedPacket(1, "12:00:00", sourceIp, "-", "192.168.1.254", "-",
                "ARP", "ARP announcement", raw.length(), raw);
    }
}
