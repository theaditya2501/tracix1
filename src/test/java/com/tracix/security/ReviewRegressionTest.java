package com.tracix.security;

import com.tracix.security.detectors.WeakTlsDetector;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ReviewRegressionTest {

    @Test
    void criticalThreatSurvivesFloodOfInfoAlerts() {
        ThreatEngine engine = new ThreatEngine();
        engine.addThreat(new Threat(
                ThreatType.ARP_SPOOF,
                ThreatLevel.CRITICAL,
                "192.168.1.1",
                "Critical ARP spoofing on gateway",
                "Check ARP table",
                "ARP_SPOOF:192.168.1.1",
                null
        ));

        for (int i = 0; i < 250; i++) {
            engine.addThreat(new Threat(
                    ThreatType.NEW_DEVICE,
                    ThreatLevel.INFO,
                    "192.168.1." + (10 + (i % 200)),
                    "New device observed #" + i,
                    "Verify device",
                    "ROGUE:" + i,
                    null
            ));
        }

        List<Threat> active = engine.getActiveThreats();
        assertTrue(active.stream().anyMatch(t ->
                t.getLevel() == ThreatLevel.CRITICAL && "ARP_SPOOF:192.168.1.1".equals(t.getCorrelationKey())),
                "CRITICAL threat must not be evicted by INFO flood");
    }

    @Test
    void whitelistDoesNotHideArpSpoofingOrMitm() {
        ThreatEngine engine = new ThreatEngine();
        // Clean up any leftover 192.168.1.1 entry from earlier test runs and use TEST-NET-1
        engine.removeWhitelistIp("192.168.1.1");
        String testIp = "192.0.2.99";
        try {
            engine.whitelistIp(testIp);

            engine.addThreat(new Threat(
                    ThreatType.ARP_SPOOF,
                    ThreatLevel.CRITICAL,
                    testIp,
                    "Gateway ARP spoof",
                    "Inspect ARP",
                    "ARP_SPOOF:" + testIp,
                    null
            ));

            assertEquals(1, engine.getActiveThreats().size());
            assertEquals(ThreatType.ARP_SPOOF, engine.getActiveThreats().get(0).getType());
        } finally {
            engine.removeWhitelistIp(testIp);
        }
    }

    @Test
    void weakTlsServerHelloParserHandlesTlsVersionsAndSupportedVersionsExtension() {
        // ServerHello with legacy version 0x0303 (TLS 1.2) + supported_versions extension 0x0304 (TLS 1.3)
        byte[] tls13ServerHello = new byte[]{
                22, 0x03, 0x03, 0x00, 50,        // TLS record header (length 50)
                2, 0x00, 0x00, 46,               // Handshake ServerHello (length 46)
                0x03, 0x03,                      // legacy_version = TLS 1.2
                // 32 bytes random
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0,                               // session_id_length = 0
                0x13, 0x01,                      // cipher_suite
                0x00,                            // compression_method
                0x00, 0x06,                      // extensions_length = 6
                0x00, 0x2B, 0x00, 0x02, 0x03, 0x04 // supported_versions = 0x0304 (TLS 1.3)
        };
        assertEquals("TLS 1.3", WeakTlsDetector.negotiatedVersionFromServerHello(tls13ServerHello));

        // ServerHello with TLS 1.0 (0x0301)
        byte[] tls10ServerHello = new byte[]{
                22, 0x03, 0x01, 0x00, 42,
                2, 0x00, 0x00, 38,
                0x03, 0x01,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0,
                0x00, 0x2F,
                0x00
        };
        assertEquals("TLS 1.0", WeakTlsDetector.negotiatedVersionFromServerHello(tls10ServerHello));
    }
}
