package com.tracix.ui;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class DashboardFilterTest {

    @Test
    void testNormalizeQueryComparisonOperators() {
        assertEquals("ip.src==192.168.1.1", DashboardView.normalizeQuery("ip.src == 192.168.1.1"));
        assertEquals("ip.dst==10.0.0.1", DashboardView.normalizeQuery("ip.dst == 10.0.0.1"));
        assertEquals("port==443", DashboardView.normalizeQuery("port == 443"));
        assertEquals("proto==tcp", DashboardView.normalizeQuery("proto == tcp"));
        assertEquals("len>=1024", DashboardView.normalizeQuery("len >= 1024"));
        assertEquals("len<64", DashboardView.normalizeQuery("len < 64"));
    }

    @Test
    void testNormalizeQueryShorthands() {
        assertEquals("port==80", DashboardView.normalizeQuery("port 80"));
        assertEquals("proto==udp", DashboardView.normalizeQuery("proto udp"));
        assertEquals("ip.src==192.168.1.10", DashboardView.normalizeQuery("ip.src 192.168.1.10"));
        assertEquals("ip==8.8.8.8", DashboardView.normalizeQuery("ip 8.8.8.8"));
    }

    @Test
    void testNormalizeQueryConjunctionsAndDisjunctions() {
        assertEquals("ip.src==192.168.1.5 and port==53", DashboardView.normalizeQuery("ip.src == 192.168.1.5 and port == 53"));
        assertEquals("port==80 || port==443", DashboardView.normalizeQuery("port == 80 || port == 443"));
    }
}
