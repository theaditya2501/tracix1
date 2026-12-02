package com.tracix.utils;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NetworkUtilsTest {

    @Test
    void validatesSubnetScopeWithoutTreatingAllPrivateAddressesAsLocalTargets() {
        assertTrue(NetworkUtils.isAddressInSubnet("192.168.10.42", "192.168.10.5", 24));
        assertFalse(NetworkUtils.isAddressInSubnet("192.168.11.42", "192.168.10.5", 24));
        assertTrue(NetworkUtils.isAddressInSubnet("10.20.31.9", "10.20.16.1", 20));
        assertFalse(NetworkUtils.isAddressInSubnet("10.20.32.9", "10.20.16.1", 20));
        assertFalse(NetworkUtils.isAddressInSubnet("2001:db8:2::1", "2001:db8:1::1", 64));
    }

    @Test
    void comparesIpv6NetworkPrefixesWithoutTreatingRemotePrefixesAsLocal() throws Exception {
        byte[] local = InetAddress.getByName("2406:b400:75:62be::1").getAddress();
        byte[] neighbor = InetAddress.getByName("2406:b400:75:62be:1234::5").getAddress();
        byte[] remote = InetAddress.getByName("2606:4700:4700::1111").getAddress();

        assertTrue(NetworkUtils.samePrefix(neighbor, local, 64));
        assertFalse(NetworkUtils.samePrefix(remote, local, 64));
    }

    @Test
    void comparesNonByteAlignedPrefixes() throws Exception {
        byte[] local = InetAddress.getByName("10.16.0.1").getAddress();
        byte[] inside = InetAddress.getByName("10.31.255.254").getAddress();
        byte[] outside = InetAddress.getByName("10.32.0.1").getAddress();

        assertTrue(NetworkUtils.samePrefix(inside, local, 12));
        assertFalse(NetworkUtils.samePrefix(outside, local, 12));
    }
}
