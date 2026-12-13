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
        String candidate = ip.split("%", 2)[0].toLowerCase(Locale.ROOT);
        return getLocalInterfaceAddresses().contains(candidate);
    }

    // Enumerating adapters costs milliseconds on Windows and this check runs
    // for every packet, so the address set is cached and refreshed periodically.
    private static final long LOCAL_ADDRESS_CACHE_MS = 5_000;
    private static volatile long localAddressCacheTime;
    private static volatile java.util.Set<String> localAddresses = java.util.Set.of();

    private static java.util.Set<String> getLocalInterfaceAddresses() {
        long now = System.currentTimeMillis();
        if (now - localAddressCacheTime < LOCAL_ADDRESS_CACHE_MS) return localAddresses;
        synchronized (NetworkUtils.class) {
            if (now - localAddressCacheTime < LOCAL_ADDRESS_CACHE_MS) return localAddresses;
            java.util.Set<String> fresh = new java.util.HashSet<>();
            try {
                for (NetworkInterface networkInterface : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                    if (!networkInterface.isUp()) continue;
                    for (InetAddress address : Collections.list(networkInterface.getInetAddresses())) {
                        fresh.add(address.getHostAddress().split("%", 2)[0].toLowerCase(Locale.ROOT));
                    }
                }
                localAddresses = java.util.Set.copyOf(fresh);
            } catch (Exception ignored) {
                // keep the previous set
            }
            localAddressCacheTime = System.currentTimeMillis();
            return localAddresses;
        }
    }

    // isLocalIp runs many times per packet across analytics and detectors, and
    // the same few thousand addresses repeat constantly. Memoise subnet
    // membership; the memo is dropped whenever the subnet list is refreshed.
    private static final int SUBNET_MEMO_LIMIT = 8_192;
    private static final java.util.concurrent.ConcurrentHashMap<String, Boolean> subnetMemo = new java.util.concurrent.ConcurrentHashMap<>();
    private static volatile List<LocalSubnet> subnetMemoSource = List.of();

    private static boolean isOnDirectlyConnectedSubnet(String ip) {
        List<LocalSubnet> subnets = getLocalSubnets();
        if (subnets != subnetMemoSource) {
            subnetMemo.clear();
            subnetMemoSource = subnets;
        }
        Boolean known = subnetMemo.get(ip);
        if (known != null) return known;

        boolean onSubnet = computeOnSubnet(ip, subnets);
        if (subnetMemo.size() >= SUBNET_MEMO_LIMIT) subnetMemo.clear();
        subnetMemo.put(ip, onSubnet);
        return onSubnet;
    }

    private static boolean computeOnSubnet(String ip, List<LocalSubnet> subnets) {
        String literal = ip.split("%", 2)[0];
        // Only parse IP literals: InetAddress.getByName on anything else
        // (a hostname, a MAC) would trigger a blocking DNS lookup.
        if (!isIpLiteral(literal)) return false;
        try {
            InetAddress candidate = InetAddress.getByName(literal);
            for (LocalSubnet subnet : subnets) {
                if (samePrefix(candidate.getAddress(), subnet.address(), subnet.prefixLength())) {
                    return true;
                }
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    static boolean isIpLiteral(String s) {
        if (s == null || s.isEmpty()) return false;
        if (s.indexOf(':') >= 0) {
            // IPv6: hex digits, colons, optional embedded IPv4 dots; a MAC has exactly 5 colons and no "::"
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (!(Character.digit(c, 16) >= 0 || c == ':' || c == '.')) return false;
            }
            long colons = s.chars().filter(c -> c == ':').count();
            return s.contains("::") || colons == 7 || (colons == 6 && s.indexOf('.') > 0);
        }
        int dots = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '.') dots++;
            else if (c < '0' || c > '9') return false;
        }
        return dots == 3;
    }

    // An empty result (offline, adapter changing) is retried sooner, but still
    // cached: re-enumerating adapters on every call stalls packet processing.
    private static long subnetCacheTtl() {
        return localSubnets.isEmpty() ? 3_000 : SUBNET_CACHE_MS;
    }

    private static List<LocalSubnet> getLocalSubnets() {
        long now = System.currentTimeMillis();
        if (now - subnetCacheTime < subnetCacheTtl()) {
            return localSubnets;
        }
        synchronized (NetworkUtils.class) {
            if (now - subnetCacheTime < subnetCacheTtl()) {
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
