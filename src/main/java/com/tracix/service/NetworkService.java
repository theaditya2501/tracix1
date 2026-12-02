package com.tracix.service;

import com.tracix.model.InterfaceInfo;
import org.pcap4j.core.PcapAddress;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class NetworkService {
    private static final Logger logger = LoggerFactory.getLogger(NetworkService.class);

    private static volatile List<InterfaceInfo> cachedInterfaces = null;
    private static volatile long lastCacheTime = 0;
    private static final long CACHE_TTL_MS = 2500;
    private static final Object LOCK = new Object();

    private static volatile Boolean pcapAvailable = null;
    private static volatile boolean searchPathInitialized = false;
    private static volatile String cachedDefaultGateway = null;
    private static volatile long defaultGatewayCacheTime = 0;

    /**
     * Configures JNA search path on Windows so wpcap.dll and Packet.dll
     * can be located even if Npcap was installed without WinPcap-compatibility mode.
     */
    public static void initWindowsNpcapSearchPath() {
        if (searchPathInitialized) return;
        synchronized (LOCK) {
            if (searchPathInitialized) return;
            searchPathInitialized = true;
            try {
                String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
                if (os.contains("win")) {
                    List<String> pathsToAdd = new ArrayList<>();
                    String systemRoot = System.getenv("SystemRoot");
                    if (systemRoot != null) {
                        File npcapSys32 = new File(systemRoot, "System32\\Npcap");
                        if (npcapSys32.isDirectory()) {
                            pathsToAdd.add(npcapSys32.getAbsolutePath());
                        }
                    }
                    File npcapProgFiles = new File("C:\\Program Files\\Npcap");
                    if (npcapProgFiles.isDirectory()) {
                        pathsToAdd.add(npcapProgFiles.getAbsolutePath());
                    }

                    if (!pathsToAdd.isEmpty()) {
                        String existingJnaPath = System.getProperty("jna.library.path", "");
                        StringBuilder sb = new StringBuilder(existingJnaPath);
                        for (String p : pathsToAdd) {
                            if (!existingJnaPath.contains(p)) {
                                if (sb.length() > 0) sb.append(File.pathSeparator);
                                sb.append(p);
                            }
                        }
                        System.setProperty("jna.library.path", sb.toString());
                        logger.info("Configured jna.library.path for Npcap: {}", sb.toString());

                        // Also try to invoke NativeLibrary.addSearchPath via reflection if JNA is loaded
                        try {
                            Class<?> nativeLibClass = Class.forName("com.sun.jna.NativeLibrary");
                            java.lang.reflect.Method addSearchPathMethod = nativeLibClass.getMethod("addSearchPath", String.class, String.class);
                            for (String p : pathsToAdd) {
                                addSearchPathMethod.invoke(null, "wpcap", p);
                                addSearchPathMethod.invoke(null, "Packet", p);
                            }
                        } catch (Throwable ignored) {}
                    }
                }
            } catch (Throwable t) {
                logger.debug("Npcap search path auto-detection skipped: {}", t.getMessage());
            }
        }
    }

    /**
     * Verifies if the native packet capture library (Npcap / wpcap.dll on Windows, libpcap on Linux/macOS)
     * is installed and loadable by the JVM.
     */
    public static boolean isPcapAvailable() {
        if (pcapAvailable != null) {
            return pcapAvailable;
        }
        synchronized (LOCK) {
            if (pcapAvailable != null) {
                return pcapAvailable;
            }
            initWindowsNpcapSearchPath();
            try {
                List<PcapNetworkInterface> devs = Pcaps.findAllDevs();
                pcapAvailable = (devs != null);
                logger.info("Native packet capture subsystem initialized successfully (Npcap/libpcap present).");
            } catch (Throwable t) {
                logger.warn("Native packet capture library (wpcap/libpcap) not found: {}. TRACIX will use standard network discovery fallback.", t.getMessage());
                pcapAvailable = false;
            }
            return pcapAvailable;
        }
    }

    public List<InterfaceInfo> getNetworkInterfaces() {
        return getNetworkInterfaces(false);
    }

    public List<InterfaceInfo> getNetworkInterfaces(boolean forceRefresh) {
        long now = System.currentTimeMillis();
        if (!forceRefresh && cachedInterfaces != null && (now - lastCacheTime) < CACHE_TTL_MS) {
            return new ArrayList<>(cachedInterfaces);
        }

        synchronized (LOCK) {
            if (!forceRefresh && cachedInterfaces != null && (now - lastCacheTime) < CACHE_TTL_MS) {
                return new ArrayList<>(cachedInterfaces);
            }

            List<InterfaceInfo> interfaces = new ArrayList<>();
            Map<String, Integer> measuredLinkSpeeds = readMeasuredLinkSpeeds();

            // 1. Attempt discovery via native Pcaps (Npcap / libpcap)
            if (isPcapAvailable()) {
                try {
                    List<PcapNetworkInterface> devices = Pcaps.findAllDevs();

                    if (devices != null) {
                        for (PcapNetworkInterface device : devices) {
                            String rawDesc = device.getDescription();
                            if (rawDesc == null || rawDesc.isBlank()) rawDesc = device.getName();
                            String descLower = rawDesc.toLowerCase(Locale.ROOT);
                            String nameLower = device.getName().toLowerCase(Locale.ROOT);

                            // Filter out virtual kernel/etw/wan miniport monitor noise
                            if (descLower.contains("wan miniport") || descLower.contains("etw")) {
                                continue;
                            }

                            // Interface Category Identification
                            InterfaceInfo.InterfaceCategory category = InterfaceInfo.InterfaceCategory.OTHER;
                            boolean isVirtual = false;

                            if (descLower.contains("loopback") || nameLower.contains("loopback")) {
                                category = InterfaceInfo.InterfaceCategory.LOOPBACK;
                            } else if (descLower.contains("wireguard") || descLower.contains("tap-windows") || descLower.contains("vpn") || descLower.contains("nordlynx") || descLower.contains("tailscale") || descLower.contains("openvpn")) {
                                category = InterfaceInfo.InterfaceCategory.VPN;
                            } else if (descLower.contains("virtualbox") || descLower.contains("vmware") || descLower.contains("hyper-v") || descLower.contains("vethernet") || descLower.contains("docker") || descLower.contains("wsl") || descLower.contains("virtual") || descLower.contains("direct") || descLower.contains("bluetooth")) {
                                category = InterfaceInfo.InterfaceCategory.VIRTUAL;
                                isVirtual = true;
                            } else if (descLower.contains("wi-fi") || descLower.contains("wireless") || descLower.contains("802.11") || descLower.contains("wlan")) {
                                category = InterfaceInfo.InterfaceCategory.WIFI;
                            } else if (descLower.contains("ethernet") || descLower.contains("gbe") || descLower.contains("gigabit") || descLower.contains("realtek") || descLower.contains("intel(r) ethernet") || descLower.contains("lan")) {
                                category = InterfaceInfo.InterfaceCategory.ETHERNET;
                            }

                            // Friendly name
                            String friendlyName;
                            switch (category) {
                                case WIFI -> friendlyName = "Wi-Fi";
                                case ETHERNET -> friendlyName = "Ethernet";
                                case VIRTUAL -> {
                                    if (descLower.contains("virtualbox")) friendlyName = "VirtualBox Host-Only";
                                    else if (descLower.contains("vmware")) friendlyName = "VMware Adapter";
                                    else if (descLower.contains("wsl")) friendlyName = "WSL Adapter";
                                    else friendlyName = "Virtual Adapter";
                                }
                                case VPN -> friendlyName = "VPN Adapter";
                                case LOOPBACK -> friendlyName = "Loopback Adapter";
                                default -> friendlyName = rawDesc;
                            }

                            String ipv4 = "-";
                            String ipv6 = "-";
                            if (!device.getAddresses().isEmpty()) {
                                for (PcapAddress addr : device.getAddresses()) {
                                    if (addr.getAddress() != null) {
                                        String addrStr = addr.getAddress().getHostAddress();
                                        if (addrStr.contains(":")) {
                                            int zoneIdx = addrStr.indexOf('%');
                                            if (zoneIdx != -1) addrStr = addrStr.substring(0, zoneIdx);
                                            if (ipv6.equals("-")) ipv6 = addrStr;
                                        } else {
                                            if (ipv4.equals("-")) ipv4 = addrStr;
                                        }
                                    }
                                }
                            }

                            String mac = "-";
                            if (device.getLinkLayerAddresses() != null && !device.getLinkLayerAddresses().isEmpty()) {
                                mac = device.getLinkLayerAddresses().get(0).toString().toUpperCase(Locale.ROOT);
                            }

                            int mtu = 1500;
                            int linkSpeed = findMeasuredLinkSpeed(measuredLinkSpeeds, mac, rawDesc, device.getName());

                            boolean isConnected = (device.isUp() || !ipv4.equals("-")) && !ipv4.equals("0.0.0.0");

                            InterfaceInfo info = new InterfaceInfo(
                                    friendlyName,
                                    rawDesc,
                                    device.getName(),
                                    ipv4,
                                    ipv6,
                                    isConnected,
                                    linkSpeed,
                                    mac,
                                    mtu,
                                    isVirtual,
                                    category
                            );
                            interfaces.add(info);
                        }
                    }
                } catch (Throwable t) {
                    logger.warn("Pcaps discovery encountered error, falling back to Java network interfaces: {}", t.getMessage());
                    pcapAvailable = false;
                }
            }

            // 2. Fallback: If Pcaps is unavailable or yielded no devices, use java.net.NetworkInterface
            if (interfaces.isEmpty()) {
                interfaces = getNetworkInterfacesFromJavaNet(measuredLinkSpeeds);
            }

            // Distinguish multiple interfaces with same friendly name
            Map<String, Integer> nameCounts = new HashMap<>();
            for (InterfaceInfo iface : interfaces) {
                nameCounts.merge(iface.getDisplayName(), 1, Integer::sum);
            }

            // Discover active default route IP to identify the true primary internet adapter
            String activeRouteIp = getActiveDefaultRouteIp();

            for (InterfaceInfo iface : interfaces) {
                if (activeRouteIp != null && activeRouteIp.equalsIgnoreCase(iface.getIp())) {
                    iface.setActiveRoute(true);
                }
            }

            // Priority sorting:
            // 0. Active Outbound Default Route (Internet Gateway Route)
            // 1. Actively connected Wi-Fi (if system is currently on Wi-Fi)
            // 2. Real physical Wi-Fi/Ethernet with valid non-APIPA IP and isUp
            // 3. Real physical connected
            // 4. Other real adapters
            // 5. Virtual / Loopback adapters
            interfaces.sort((i1, i2) -> {
                if (activeRouteIp != null) {
                    boolean i1IsRoute = activeRouteIp.equalsIgnoreCase(i1.getIp());
                    boolean i2IsRoute = activeRouteIp.equalsIgnoreCase(i2.getIp());
                    if (i1IsRoute != i2IsRoute) return Boolean.compare(i2IsRoute, i1IsRoute);
                }

                // If Wi-Fi is actively connected via system Wi-Fi service, prioritize Wi-Fi over an idle/unplugged Ethernet
                try {
                    boolean wifiConnected = com.tracix.service.WifiService.getCurrentWifiInfo().isConnected();
                    if (wifiConnected) {
                        boolean i1IsWifi = i1.getCategory() == InterfaceInfo.InterfaceCategory.WIFI;
                        boolean i2IsWifi = i2.getCategory() == InterfaceInfo.InterfaceCategory.WIFI;
                        if (i1IsWifi != i2IsWifi && i1.isUp() && i2.isUp()) {
                            return Boolean.compare(i2IsWifi, i1IsWifi);
                        }
                    }
                } catch (Throwable ignored) {}

                boolean i1RealConnected = !i1.isVirtual() && i1.isUp() && !"-".equals(i1.getIp()) && !i1.getIp().startsWith("169.254.");
                boolean i2RealConnected = !i2.isVirtual() && i2.isUp() && !"-".equals(i2.getIp()) && !i2.getIp().startsWith("169.254.");
                if (i1RealConnected != i2RealConnected) return Boolean.compare(i2RealConnected, i1RealConnected);

                int upCmp = Boolean.compare(i2.isUp(), i1.isUp());
                if (upCmp != 0) return upCmp;

                int virtCmp = Boolean.compare(i1.isVirtual(), i2.isVirtual());
                if (virtCmp != 0) return virtCmp;

                return i1.getDisplayName().compareTo(i2.getDisplayName());
            });

            // Mark top candidate as recommended
            for (InterfaceInfo iface : interfaces) {
                iface.setRecommended(false);
            }
            if (!interfaces.isEmpty()) {
                InterfaceInfo top = interfaces.get(0);
                if (top.isUp() && !"-".equals(top.getIp()) && !top.isVirtual()) {
                    top.setRecommended(true);
                }
            }

            cachedInterfaces = interfaces;
            lastCacheTime = System.currentTimeMillis();
            return new ArrayList<>(interfaces);
        }
    }

    /**
     * Robust Java-native fallback to discover system network adapters
     * when native packet capture drivers (Npcap/libpcap) are missing or fail.
     */
    private List<InterfaceInfo> getNetworkInterfacesFromJavaNet(Map<String, Integer> measuredLinkSpeeds) {
        List<InterfaceInfo> interfaces = new ArrayList<>();
        try {
            Enumeration<NetworkInterface> netInterfaces = NetworkInterface.getNetworkInterfaces();
            if (netInterfaces != null) {
                for (NetworkInterface nif : Collections.list(netInterfaces)) {
                    String rawDesc = nif.getDisplayName();
                    if (rawDesc == null || rawDesc.isBlank()) rawDesc = nif.getName();
                    String descLower = rawDesc.toLowerCase(Locale.ROOT);
                    String nameLower = nif.getName().toLowerCase(Locale.ROOT);

                    // Filter out virtual kernel/etw/wan miniport monitor noise
                    if (descLower.contains("wan miniport") || descLower.contains("etw") || descLower.contains("teredo") || descLower.contains("isatap")) {
                        continue;
                    }

                    // Interface Category Identification
                    InterfaceInfo.InterfaceCategory category = InterfaceInfo.InterfaceCategory.OTHER;
                    boolean isVirtual = false;

                    if (nif.isLoopback() || descLower.contains("loopback") || nameLower.contains("loopback")) {
                        category = InterfaceInfo.InterfaceCategory.LOOPBACK;
                    } else if (descLower.contains("wireguard") || descLower.contains("tap-windows") || descLower.contains("vpn") || descLower.contains("nordlynx") || descLower.contains("tailscale") || descLower.contains("openvpn")) {
                        category = InterfaceInfo.InterfaceCategory.VPN;
                    } else if (nif.isVirtual() || descLower.contains("virtualbox") || descLower.contains("vmware") || descLower.contains("hyper-v") || descLower.contains("vethernet") || descLower.contains("docker") || descLower.contains("wsl") || descLower.contains("virtual") || descLower.contains("direct") || descLower.contains("bluetooth")) {
                        category = InterfaceInfo.InterfaceCategory.VIRTUAL;
                        isVirtual = true;
                    } else if (descLower.contains("wi-fi") || descLower.contains("wireless") || descLower.contains("802.11") || descLower.contains("wlan") || nameLower.startsWith("wlan")) {
                        category = InterfaceInfo.InterfaceCategory.WIFI;
                    } else if (descLower.contains("ethernet") || descLower.contains("gbe") || descLower.contains("gigabit") || descLower.contains("realtek") || descLower.contains("intel(r) ethernet") || descLower.contains("lan") || nameLower.startsWith("eth")) {
                        category = InterfaceInfo.InterfaceCategory.ETHERNET;
                    }

                    // Friendly name
                    String friendlyName;
                    switch (category) {
                        case WIFI -> friendlyName = "Wi-Fi";
                        case ETHERNET -> friendlyName = "Ethernet";
                        case VIRTUAL -> {
                            if (descLower.contains("virtualbox")) friendlyName = "VirtualBox Host-Only";
                            else if (descLower.contains("vmware")) friendlyName = "VMware Adapter";
                            else if (descLower.contains("wsl")) friendlyName = "WSL Adapter";
                            else friendlyName = "Virtual Adapter";
                        }
                        case VPN -> friendlyName = "VPN Adapter";
                        case LOOPBACK -> friendlyName = "Loopback Adapter";
                        default -> friendlyName = rawDesc;
                    }

                    String ipv4 = "-";
                    String ipv6 = "-";
                    Enumeration<InetAddress> addrs = nif.getInetAddresses();
                    while (addrs.hasMoreElements()) {
                        InetAddress addr = addrs.nextElement();
                        String addrStr = addr.getHostAddress();
                        if (addrStr.contains(":")) {
                            int zoneIdx = addrStr.indexOf('%');
                            if (zoneIdx != -1) addrStr = addrStr.substring(0, zoneIdx);
                            if (ipv6.equals("-")) ipv6 = addrStr;
                        } else {
                            if (ipv4.equals("-")) ipv4 = addrStr;
                        }
                    }

                    String mac = "-";
                    try {
                        byte[] macBytes = nif.getHardwareAddress();
                        if (macBytes != null && macBytes.length > 0) {
                            StringBuilder sb = new StringBuilder();
                            for (int i = 0; i < macBytes.length; i++) {
                                sb.append(String.format("%02X%s", macBytes[i], (i < macBytes.length - 1) ? ":" : ""));
                            }
                            mac = sb.toString();
                        }
                    } catch (Throwable ignored) {}

                    int mtu = 1500;
                    try {
                        mtu = nif.getMTU();
                        if (mtu <= 0) mtu = 1500;
                    } catch (Throwable ignored) {}

                    int linkSpeed = findMeasuredLinkSpeed(measuredLinkSpeeds, mac, rawDesc, nif.getName());

                    boolean isConnected = false;
                    try {
                        isConnected = (nif.isUp() || !ipv4.equals("-")) && !ipv4.equals("0.0.0.0") && !ipv4.equals("127.0.0.1");
                    } catch (Throwable ignored) {}

                    InterfaceInfo info = new InterfaceInfo(
                            friendlyName,
                            rawDesc,
                            nif.getName(),
                            ipv4,
                            ipv6,
                            isConnected,
                            linkSpeed,
                            mac,
                            mtu,
                            isVirtual,
                            category
                    );
                    interfaces.add(info);
                }
            }
        } catch (Throwable t) {
            logger.error("Failed to discover network interfaces via java.net fallback: {}", t.getMessage(), t);
        }
        return interfaces;
    }

    private static Map<String, Integer> readMeasuredLinkSpeeds() {
        Map<String, Integer> speeds = new HashMap<>();
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);

        if (os.contains("win")) {
            String script = "Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | ForEach-Object { " +
                    "'{0}|{1}|{2}' -f $_.MacAddress,$_.InterfaceDescription,[math]::Round($_.ReceiveLinkSpeed/1000000) }";
            try {
                Process process = new ProcessBuilder("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
                        .redirectErrorStream(true).start();
                try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        String[] parts = line.trim().split("\\|", 3);
                        if (parts.length != 3) continue;
                        int mbps;
                        try { mbps = Integer.parseInt(parts[2].trim()); } catch (NumberFormatException ignored) { continue; }
                        if (mbps <= 0) continue;
                        speeds.put("mac:" + normalizeMac(parts[0]), mbps);
                        speeds.put("desc:" + parts[1].trim().toLowerCase(Locale.ROOT), mbps);
                    }
                }
                if (!process.waitFor(3, java.util.concurrent.TimeUnit.SECONDS)) process.destroyForcibly();
            } catch (Exception e) {
                logger.debug("Unable to read measured Windows adapter link speeds: {}", e.getMessage());
            }
        } else if (os.contains("linux")) {
            try {
                Enumeration<NetworkInterface> all = NetworkInterface.getNetworkInterfaces();
                while (all != null && all.hasMoreElements()) {
                    NetworkInterface nif = all.nextElement();
                    java.nio.file.Path path = java.nio.file.Path.of("/sys/class/net", nif.getName(), "speed");
                    if (!java.nio.file.Files.isRegularFile(path)) continue;
                    int mbps = Integer.parseInt(java.nio.file.Files.readString(path).trim());
                    if (mbps > 0) speeds.put("name:" + nif.getName().toLowerCase(Locale.ROOT), mbps);
                }
            } catch (Exception e) {
                logger.debug("Unable to read measured Linux adapter link speeds: {}", e.getMessage());
            }
        }
        return speeds;
    }

    private static int findMeasuredLinkSpeed(Map<String, Integer> speeds, String mac, String description, String name) {
        if (speeds == null || speeds.isEmpty()) return 0;
        Integer value = speeds.get("mac:" + normalizeMac(mac));
        if (value == null && description != null) value = speeds.get("desc:" + description.trim().toLowerCase(Locale.ROOT));
        if (value == null && name != null) value = speeds.get("name:" + name.trim().toLowerCase(Locale.ROOT));
        return value != null && value > 0 ? value : 0;
    }

    private static String normalizeMac(String mac) {
        return mac == null ? "" : mac.replaceAll("[^0-9A-Fa-f]", "").toUpperCase(Locale.ROOT);
    }

    /** Returns the gateway selected by the operating system's active IPv4 default route. */
    public static String getDefaultGatewayIp() {
        long now = System.currentTimeMillis();
        if (now - defaultGatewayCacheTime < 10_000) return cachedDefaultGateway;

        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        String gateway = null;
        try {
            Process process;
            if (os.contains("win")) {
                String script = "$r=Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | " +
                        "Where-Object {$_.NextHop -ne '0.0.0.0'} | Sort-Object RouteMetric,InterfaceMetric | " +
                        "Select-Object -First 1; if($r){$r.NextHop}";
                process = new ProcessBuilder("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
                        .redirectErrorStream(true).start();
            } else if (os.contains("linux")) {
                process = new ProcessBuilder("ip", "route", "show", "default").redirectErrorStream(true).start();
            } else {
                process = new ProcessBuilder("route", "-n", "get", "default").redirectErrorStream(true).start();
            }

            if (!process.waitFor(3, java.util.concurrent.TimeUnit.SECONDS)) {
                process.destroyForcibly();
                return null;
            }
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null && gateway == null) {
                    String trimmed = line.trim();
                    if (os.contains("win") && trimmed.matches("^\\d{1,3}(?:\\.\\d{1,3}){3}$")) gateway = trimmed;
                    else if (os.contains("linux")) {
                        java.util.regex.Matcher matcher = java.util.regex.Pattern.compile("(?:^|\\s)via\\s+(\\d{1,3}(?:\\.\\d{1,3}){3})").matcher(trimmed);
                        if (matcher.find()) gateway = matcher.group(1);
                    } else if (trimmed.toLowerCase(Locale.ROOT).startsWith("gateway:")) {
                        gateway = trimmed.substring(trimmed.indexOf(':') + 1).trim();
                    }
                }
            }
        } catch (Exception e) {
            logger.debug("Unable to read the operating system default gateway: {}", e.getMessage());
        }

        cachedDefaultGateway = gateway;
        defaultGatewayCacheTime = now;
        return gateway;
    }

    /**
     * Determines the operating system's active default route IP address.
     * Uses kernel routing lookup via UDP socket binding without transmitting any packets.
     */
    public static String getActiveDefaultRouteIp() {
        try (java.net.DatagramSocket socket = new java.net.DatagramSocket()) {
            socket.connect(java.net.InetAddress.getByName("8.8.8.8"), 53);
            java.net.InetAddress local = socket.getLocalAddress();
            if (local != null && !local.isAnyLocalAddress() && !local.isLoopbackAddress()) {
                return local.getHostAddress();
            }
        } catch (Throwable ignored) {}
        try (java.net.DatagramSocket socket = new java.net.DatagramSocket()) {
            socket.connect(java.net.InetAddress.getByName("1.1.1.1"), 53);
            java.net.InetAddress local = socket.getLocalAddress();
            if (local != null && !local.isAnyLocalAddress() && !local.isLoopbackAddress()) {
                return local.getHostAddress();
            }
        } catch (Throwable ignored) {}
        return null;
    }
}
