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

        // 4. TCP
        result.addLayer("TCP", TCPInspector.inspect(capturedPacket));

        // 5. UDP
        result.addLayer("UDP", UDPInspector.inspect(capturedPacket));

        // Future: DNS, HTTP, ARP, ICMP will go here

        return result;
    }
}