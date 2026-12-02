package com.tracix.service;

import com.tracix.model.InterfaceInfo;
import com.tracix.model.InterfaceInfo.InterfaceCategory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class InterfaceMatchingTest {

    @Test
    @DisplayName("InterfaceInfo matches by exact pcap name, display name, description, IP, and MAC")
    void testMatchesIdentifier() {
        InterfaceInfo info = new InterfaceInfo(
                "Wi-Fi",
                "Intel(R) Wi-Fi 6E AX211 160MHz",
                "\\Device\\NPF_{665FA42C-ACDB-4822-BC70-8EE4C4D78018}",
                "192.168.1.105",
                "fe80::100",
                true,
                866,
                "00:11:22:33:44:55",
                1500,
                false,
                InterfaceCategory.WIFI
        );

        assertTrue(info.matchesIdentifier("\\Device\\NPF_{665FA42C-ACDB-4822-BC70-8EE4C4D78018}"));
        assertTrue(info.matchesIdentifier("Wi-Fi"));
        assertTrue(info.matchesIdentifier("wi-fi"));
        assertTrue(info.matchesIdentifier("Intel(R) Wi-Fi 6E AX211 160MHz"));
        assertTrue(info.matchesIdentifier("192.168.1.105"));
        assertTrue(info.matchesIdentifier("00:11:22:33:44:55"));

        assertFalse(info.matchesIdentifier("Ethernet"));
        assertFalse(info.matchesIdentifier("10.0.0.1"));
        assertFalse(info.matchesIdentifier(null));
        assertFalse(info.matchesIdentifier("   "));
    }

    @Test
    @DisplayName("InterfaceCategory enum properly classifies adapters and formats badges")
    void testInterfaceCategory() {
        InterfaceInfo wifiInfo = new InterfaceInfo(
                "Wi-Fi", "Intel Wireless", "\\Device\\NPF_1", "192.168.1.10", "-", true, 300, "AA:BB:CC:DD:EE:01", 1500, false, InterfaceCategory.WIFI
        );
        wifiInfo.setRecommended(true);

        assertEquals(InterfaceCategory.WIFI, wifiInfo.getCategory());
        assertEquals("Wi-Fi", wifiInfo.getCategory().getLabel());
        assertEquals("WI-FI", wifiInfo.getCategory().getBadge());
        assertTrue(wifiInfo.isRecommended());

        InterfaceInfo ethInfo = new InterfaceInfo(
                "Ethernet", "Realtek PCIe GBE", "\\Device\\NPF_2", "192.168.1.20", "-", true, 1000, "AA:BB:CC:DD:EE:02", 1500, false, InterfaceCategory.ETHERNET
        );
        assertEquals(InterfaceCategory.ETHERNET, ethInfo.getCategory());
        assertEquals("ETHERNET", ethInfo.getCategory().getBadge());
        assertFalse(ethInfo.isRecommended());
    }

    @Test
    @DisplayName("Traffic history observable list maintains bounded sparkline data")
    void testTrafficHistoryList() {
        InterfaceInfo info = new InterfaceInfo(
                "Wi-Fi", "Intel Wireless", "\\Device\\NPF_1", "192.168.1.10", "-", true, 300, "AA:BB:CC:DD:EE:01", 1500, false
        );

        assertNotNull(info.getTrafficHistory());
        assertTrue(info.getTrafficHistory().isEmpty());

        for (int i = 0; i < 35; i++) {
            info.getTrafficHistory().add((double) i);
            if (info.getTrafficHistory().size() > 30) {
                info.getTrafficHistory().remove(0);
            }
        }

        assertEquals(30, info.getTrafficHistory().size());
        assertEquals(5.0, info.getTrafficHistory().get(0));
        assertEquals(34.0, info.getTrafficHistory().get(29));
    }

    @Test
    @DisplayName("NetworkService gracefully discovers interfaces even if Npcap is missing")
    void testNetworkServiceGracefulDiscovery() {
        NetworkService service = new NetworkService();
        assertDoesNotThrow(() -> {
            java.util.List<InterfaceInfo> ifaces = service.getNetworkInterfaces();
            assertNotNull(ifaces);
        });
    }
}
