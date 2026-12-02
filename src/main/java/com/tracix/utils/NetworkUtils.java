package com.tracix.utils;

import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Shared network utility methods used across analytics and security modules.
 * Centralizes IP classification logic to avoid duplicate implementations.
 */
public final class NetworkUtils {

    private static final long SUBNET_CACHE_MS = 30_000;
    private static volatile long subnetCacheTime;
    private static volatile List<LocalSubnet> localSubnets = List.of();

    private NetworkUtils() {} // Utility class

    /**
     * Determines if the given IP address belongs to a private/local network.
     * Covers RFC 1918 (IPv4), link-local, loopback, and IPv6 ULA/link-local ranges.
     */
    public static boolean isLocalIp(String ip) {
        if (ip == null || ip.equals("-") || ip.isBlank()) return false;

        // IPv4 private ranges (RFC 1918)
        if (ip.startsWith("192.168.") || ip.startsWith("10.") || ip.startsWith("127.")) return true;

        // RFC 1918 Class B: 172.16.0.0/12 (172.16.x.x - 172.31.x.x)
        if (ip.startsWith("172.")) {
            try {
                int secondOctet = Integer.parseInt(ip.split("\\.")[1]);
                if (secondOctet >= 16 && secondOctet <= 31) return true;
            } catch (Exception ignored) {}
        }

        // Link-local IPv4 (169.254.0.0/16)
        if (ip.startsWith("169.254.")) return true;

        // IPv6 loopback, link-local, and unique local address (ULA)
        String lower = ip.toLowerCase(Locale.ROOT);
        if (lower.equals("::1") || lower.startsWith("fe80:") || lower.startsWith("fc00:") || lower.startsWith("fd")) return true;

        // Globally scoped IPv6 addresses can still belong to devices on the
        // directly connected LAN. Compare against the machine's real interface
        // prefixes instead of treating every global IPv6 address as external.
        return isOnDirectlyConnectedSubnet(ip);
    }

    /**
     * Determines if the IP address represents an individual physical host or device,
     * excluding broadcast addresses (.255), multicast (224-239/ff), loopback, and wildcards.
     */
    public static boolean isPhysicalHostIp(String ip) {
        if (!isLocalIp(ip)) return false;
        if (ip.startsWith("127.") || ip.equals("::1") || ip.equals("0.0.0.0") || ip.equals("255.255.255.255")) return false;
        if (ip.endsWith(".255") || ip.endsWith(".0")) return false;
        String lower = ip.toLowerCase(Locale.ROOT);
        if (lower.startsWith("ff") || lower.startsWith("224.") || lower.startsWith("239.")) return false;
        return true;
    }

    /**
     * Returns true when the target is an individual host on the subnet of the
     * selected capture address. This is deliberately stricter than
     * {@link #isLocalIp(String)} so probes cannot follow routed RFC1918 traffic.
     */
    public static boolean isDirectlyConnectedHost(String targetIp, String localIp) {
        if (!isPhysicalHostIp(targetIp) || localIp == null || localIp.isBlank() || "-".equals(localIp)) return false;
        String target = targetIp.split("%", 2)[0];
        String local = localIp.split("%", 2)[0];
        if (target.equalsIgnoreCase(local)) return false;
        try {
            InetAddress targetAddress = InetAddress.getByName(target);
            InetAddress localAddress = InetAddress.getByName(local);
            for (NetworkInterface networkInterface : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                for (InterfaceAddress interfaceAddress : networkInterface.getInterfaceAddresses()) {
                    InetAddress assigned = interfaceAddress.getAddress();
                    if (assigned == null || !assigned.equals(localAddress)) continue;
                    short prefix = interfaceAddress.getNetworkPrefixLength();
                    return prefix > 0 && samePrefix(targetAddress.getAddress(), assigned.getAddress(), prefix);
                }
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    /** Pure subnet helper used by validation and tests. */
    public static boolean isAddressInSubnet(String targetIp, String networkAddress, int prefixLength) {
        try {
            InetAddress target = InetAddress.getByName(targetIp.split("%", 2)[0]);
            InetAddress network = InetAddress.getByName(networkAddress.split("%", 2)[0]);
            int maxBits = target.getAddress().length * 8;
            return prefixLength >= 0 && prefixLength <= maxBits
                    && samePrefix(target.getAddress(), network.getAddress(), prefixLength);
        } catch (Exception ignored) {
            return false;
        }
    }

    /** Finds the local interface address whose subnet contains the target. */
    public static String findLocalAddressForTarget(String targetIp) {
        if (targetIp == null || targetIp.isBlank()) return null;
        try {
            InetAddress target = InetAddress.getByName(targetIp.split("%", 2)[0]);
            for (NetworkInterface networkInterface : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!networkInterface.isUp() || networkInterface.isLoopback()) continue;
                for (InterfaceAddress interfaceAddress : networkInterface.getInterfaceAddresses()) {
                    InetAddress local = interfaceAddress.getAddress();
                    short prefix = interfaceAddress.getNetworkPrefixLength();
                    if (local != null && prefix > 0 && target.getAddress().length == local.getAddress().length
                            && samePrefix(target.getAddress(), local.getAddress(), prefix)) {
                        return local.getHostAddress().split("%", 2)[0];
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    /** Returns true only when the address is assigned to this machine. */
    public static boolean isLocalInterfaceAddress(String ip) {
        if (ip == null || ip.isBlank() || "-".equals(ip)) return false;
        String candidate = ip.split("%", 2)[0];
        try {
            for (NetworkInterface networkInterface : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (!networkInterface.isUp()) continue;
                for (InetAddress address : Collections.list(networkInterface.getInetAddresses())) {
                    if (candidate.equalsIgnoreCase(address.getHostAddress().split("%", 2)[0])) return true;
                }
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    private static boolean isOnDirectlyConnectedSubnet(String ip) {
        try {
            InetAddress candidate = InetAddress.getByName(ip.split("%", 2)[0]);
            for (LocalSubnet subnet : getLocalSubnets()) {
                if (samePrefix(candidate.getAddress(), subnet.address(), subnet.prefixLength())) {
                    return true;
                }
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    private static List<LocalSubnet> getLocalSubnets() {
        long now = System.currentTimeMillis();
        if (now - subnetCacheTime < SUBNET_CACHE_MS && !localSubnets.isEmpty()) {
            return localSubnets;
        }
        synchronized (NetworkUtils.class) {
            if (now - subnetCacheTime < SUBNET_CACHE_MS && !localSubnets.isEmpty()) {
                return localSubnets;
            }
            List<LocalSubnet> discovered = new ArrayList<>();
            try {
                for (NetworkInterface networkInterface : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                    if (!networkInterface.isUp() || networkInterface.isLoopback()) continue;
                    for (InterfaceAddress interfaceAddress : networkInterface.getInterfaceAddresses()) {
                        InetAddress address = interfaceAddress.getAddress();
                        short prefix = interfaceAddress.getNetworkPrefixLength();
                        if (address != null && prefix > 0) {
                            discovered.add(new LocalSubnet(address.getAddress(), prefix));
                        }
                    }
                }
            } catch (Exception ignored) {
            }
            localSubnets = List.copyOf(discovered);
            subnetCacheTime = now;
            return localSubnets;
        }
    }

    static boolean samePrefix(byte[] candidate, byte[] localAddress, int prefixLength) {
        if (candidate == null || localAddress == null || candidate.length != localAddress.length) return false;
        int fullBytes = prefixLength / 8;
        int remainingBits = prefixLength % 8;
        for (int i = 0; i < fullBytes; i++) {
            if (candidate[i] != localAddress[i]) return false;
        }
        if (remainingBits == 0) return true;
        int mask = (0xFF << (8 - remainingBits)) & 0xFF;
        return (candidate[fullBytes] & mask) == (localAddress[fullBytes] & mask);
    }

    private record LocalSubnet(byte[] address, int prefixLength) {}
}
