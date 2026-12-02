package com.tracix.service;

import com.tracix.model.CapturedPacket;
import com.tracix.model.InspectionResult;
import com.tracix.parser.inspector.*;

public class PacketInspectionService {

    public InspectionResult inspect(CapturedPacket capturedPacket) {

        InspectionResult result = new InspectionResult();

        if (capturedPacket == null) {
            return result;
        }

        // 1. Frame
        result.addLayer("Frame", FrameInspector.inspect(capturedPacket));

        if (capturedPacket.getRawPacket() == null) {
            return result;
        }

        // 2. Ethernet
        result.addLayer("Ethernet", EthernetInspector.inspect(capturedPacket));

        // 3. IPv4
        result.addLayer("IPv4", IPv4Inspector.inspect(capturedPacket));

        // 4. IPv6 (Sprint 2.4)
        result.addLayer("IPv6", IPv6Inspector.inspect(capturedPacket));

        // 5. TCP
        result.addLayer("TCP", TCPInspector.inspect(capturedPacket));

        // 6. UDP
        result.addLayer("UDP", UDPInspector.inspect(capturedPacket));

        // 7. ARP
        result.addLayer("ARP", ARPInspector.inspect(capturedPacket));

        // 8. ICMP
        result.addLayer("ICMP", ICMPInspector.inspect(capturedPacket));

        // 9. DNS (FIX 3: Wired up DNS Inspector)
        result.addLayer("DNS", DNSInspector.inspect(capturedPacket));

        // 10. HTTP (Sprint 2.6)
        result.addLayer("HTTP", HTTPInspector.inspect(capturedPacket));

        // 11. TLS (Sprint 2.6)
        result.addLayer("TLS", TLSInspector.inspect(capturedPacket));

        return result;
    }
}