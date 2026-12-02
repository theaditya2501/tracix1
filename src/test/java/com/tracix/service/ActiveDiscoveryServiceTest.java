package com.tracix.service;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ActiveDiscoveryServiceTest {

    @Test
    void buildsValidMdnsPtrQuestion() throws Exception {
        byte[] query = ActiveDiscoveryService.buildDnsQuery("_device-info._tcp.local", 12);

        assertTrue(query.length > 20);
        assertEquals(0, query[0]);
        assertEquals(0, query[1]);
        assertEquals(1, query[5]); // QDCOUNT low byte
        assertEquals(12, query[query.length - 3]); // QTYPE low byte
        assertEquals(1, query[query.length - 1]);  // QCLASS low byte
    }
}
