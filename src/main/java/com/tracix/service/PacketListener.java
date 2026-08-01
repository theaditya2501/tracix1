package com.tracix.service;

import org.pcap4j.packet.Packet;

public interface PacketListener {

    void onPacketCaptured(Packet packet);

}