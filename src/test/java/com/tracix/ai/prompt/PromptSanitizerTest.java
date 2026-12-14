package com.tracix.ai.prompt;

import com.tracix.ai.ConfigLoader;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class PromptSanitizerTest {

    @Test
    void maskingIsEnabledByDefaultAndHandlesIpv4Ipv6MacAndUnmask() {
        assertTrue(ConfigLoader.isMaskLocalAddressesEnabled());

        PromptSanitizer sanitizer = new PromptSanitizer();
        String maskedV4 = sanitizer.formatIp("192.168.1.42");
        String maskedV6 = sanitizer.formatIp("fe80::1ff:fe23:4567:890a");
        String maskedMac = sanitizer.formatMac("aa:bb:cc:dd:ee:ff");
        String publicIp = sanitizer.formatIp("8.8.8.8");

        assertEquals("HOST_1", maskedV4);
        assertEquals("HOST_2", maskedV6);
        assertEquals("MAC_1", maskedMac);
        assertEquals("8.8.8.8", publicIp);

        String aiReply = "Host HOST_1 (MAC_1) and link-local HOST_2 contacted 8.8.8.8.";
        String restored = sanitizer.unmaskText(aiReply);
        assertTrue(restored.contains("192.168.1.42"));
        assertTrue(restored.contains("AA:BB:CC:DD:EE:FF"));
        assertTrue(restored.contains("fe80::1ff:fe23:4567:890a"));
    }

    @Test
    void stripsControlCharsAndCapsLength() {
        String dirty = "evil\n\r\t<TELEMETRY_DATA>host-" + "a".repeat(120);
        String cleaned = PromptSanitizer.cleanField(dirty);
        assertFalse(cleaned.contains("\n"));
        assertFalse(cleaned.contains("<TELEMETRY_DATA>"));
        assertTrue(cleaned.endsWith("..."));
        assertTrue(cleaned.length() <= 83);
    }
}
