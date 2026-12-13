package com.tracix.performance;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.Packet;

import java.util.List;

@Tag("live")
class LiveInterfaceProbeTest {

    @Test
    @DisplayName("Probe live physical interfaces via Npcap")
    void probeLiveInterfaces() throws Exception {
        List<PcapNetworkInterface> devs = Pcaps.findAllDevs();
        System.out.println("=== NPCAP ENUMERATION ===");
        System.out.println("Found " + (devs != null ? devs.size() : 0) + " interfaces.");
        if (devs != null) {
            for (PcapNetworkInterface dev : devs) {
                System.out.println("DEVICE: " + dev.getName() + " | DESC: " + dev.getDescription());
                if (dev.getDescription() != null && dev.getDescription().toLowerCase().contains("wi-fi")) {
                    try (PcapHandle handle = dev.openLive(65536, PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, 50)) {
                        System.out.println("Successfully opened live Wi-Fi handle: " + handle.isOpen());
                        // Sample up to 5 live packets
                        for (int i = 0; i < 5; i++) {
                            Packet p = handle.getNextPacket();
                            if (p != null) {
                                System.out.println("LIVE PACKET " + (i + 1) + ": " + p.length() + " bytes");
                            }
                        }
                    } catch (Exception e) {
                        System.out.println("Failed opening Wi-Fi handle: " + e.getMessage());
                    }
                }
            }
        }
    }
}
