package com.tracix.security;

import com.tracix.model.CapturedPacket;
import com.tracix.analytics.Connection;

import java.util.List;

public interface RuleEngine {
    // Pass the packet and the current list of active connections
    void processPacket(CapturedPacket packet, List<Connection> activeConnections);

    // Reset internal detector state across capture sessions
    default void clear() {}
}