package com.tracix.service;

import com.tracix.model.WifiInfo;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class WifiServiceTest {

    @Test
    @DisplayName("WifiInfo disconnected default constructor behavior")
    void testDisconnectedWifiInfo() {
        WifiInfo disconnected = WifiInfo.disconnected();
        assertFalse(disconnected.isConnected());
        assertEquals("No Wi-Fi", disconnected.getSsid());
        assertEquals(0, disconnected.getSignalPercent());
        assertEquals(-100, disconnected.getRssiDbm());
        assertEquals("Wi-Fi: Disconnected", disconnected.getSummary());
    }

    @Test
    @DisplayName("WifiInfo connected custom parameters behavior")
    void testConnectedWifiInfo() {
        WifiInfo wifi = new WifiInfo(
                true,
                "CyberNet_5G",
                "00:11:22:33:44:55",
                "5 GHz",
                36,
                92,
                -54,
                "802.11ax",
                "WPA3-Personal",
                "GCMP-256",
                1201.0,
                1201.0,
                "Intel(R) Wi-Fi 6 AX201"
        );

        assertTrue(wifi.isConnected());
        assertEquals("CyberNet_5G", wifi.getSsid());
        assertEquals("00:11:22:33:44:55", wifi.getBssid());
        assertEquals("5 GHz", wifi.getBand());
        assertEquals(36, wifi.getChannel());
        assertEquals(92, wifi.getSignalPercent());
        assertEquals(-54, wifi.getRssiDbm());
        assertEquals("802.11ax", wifi.getRadioType());
        assertEquals("WPA3-Personal", wifi.getAuthentication());
        assertEquals("GCMP-256", wifi.getCipher());
        assertEquals(1201.0, wifi.getRxRateMbps());
        assertEquals(1201.0, wifi.getTxRateMbps());
        assertEquals("Intel(R) Wi-Fi 6 AX201", wifi.getAdapterDescription());
        assertEquals("CyberNet_5G (5 GHz · 92%)", wifi.getSummary());
    }

    @Test
    @DisplayName("WifiService.getCurrentWifiInfo returns non-null cached or live info")
    void testGetCurrentWifiInfoNotNull() {
        WifiInfo info = WifiService.getCurrentWifiInfo();
        assertNotNull(info);
        assertNotNull(info.getSsid());
        assertNotNull(info.getSummary());
    }
}
