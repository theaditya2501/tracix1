package com.tracix.analytics.os;

import com.tracix.analytics.HostStat;
import com.tracix.model.CapturedPacket;
import com.tracix.parser.inspector.TLSInspector;
import org.pcap4j.packet.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class OSIdentifier {
    private static final Logger logger = LoggerFactory.getLogger(OSIdentifier.class);

    private static final ExecutorService DNS_RESOLVER_POOL = Executors.newFixedThreadPool(2, r -> {
        Thread t = new Thread(r, "tracix-dns-os-resolver");
        t.setDaemon(true);
        return t;
    });

    // Cache of verified resolved hostnames
    private static final ConcurrentHashMap<String, String> HOSTNAME_CACHE = new ConcurrentHashMap<>();
    // Track IPs that failed reverse DNS so we don't spam lookups
    private static final Set<String> FAILED_DNS_IPS = ConcurrentHashMap.newKeySet();
    // Item 7: Track in-progress lookups to prevent thread-pool saturation
    private static final Set<String> LOOKUP_IN_PROGRESS = ConcurrentHashMap.newKeySet();
    private static final int MAX_UPNP_DESCRIPTIONS_SEEN = 1024;
    private static final Set<String> UPNP_DESCRIPTIONS_SEEN = ConcurrentHashMap.newKeySet();
    private static final ExecutorService DEVICE_DESCRIPTION_POOL = new java.util.concurrent.ThreadPoolExecutor(
            2, 2, 0L, java.util.concurrent.TimeUnit.MILLISECONDS,
            new java.util.concurrent.ArrayBlockingQueue<>(64),
            r -> {
                Thread t = new Thread(r, "tracix-upnp-description");
                t.setDaemon(true);
                return t;
            },
            new java.util.concurrent.ThreadPoolExecutor.DiscardPolicy());

    public void processPacket(CapturedPacket packet, HostStat host) {
        if (packet == null || host == null) return;

        Packet raw = packet.getRawPacket();
        if (raw == null) return;

        String hostIp = host.getIp();
        String srcIp = packet.getSource();
        boolean isSourceHost = hostIp.equals(srcIp);

        identifyLocalComputer(host);

        // 1. MAC Address & Hardware Vendor (Ethernet, ARP, or IPv6 SLAAC EUI-64)
        extractMacAndVendor(raw, host, isSourceHost);

        // 2. Track observed ports/services
        trackObservedPorts(raw, host, isSourceHost);

        // 3. Asynchronous Hostname Resolution (Reverse DNS - Item 7 bounded)
        resolveHostnameIfMissing(host);

        // 4. Inspection of packet payload & headers (when packet originates from this host)
        if (isSourceHost) {
            // A. TLS ClientHello Fingerprinting (Item 4 & Item 22: Essential for modern HTTPS traffic)
            inspectTlsClientHello(raw, host);

            // B. HTTP User-Agent (Highest confidence: Direct Browser String)
            inspectHttpUserAgent(raw, host);

            // C. NetBIOS, mDNS, LLMNR, DHCP (High confidence stack signatures)
            inspectServiceSignatures(raw, host);

            // D. TCP SYN & IP TTL / Hop Limit Fingerprinting (Passive IP heuristics)
            inspectTcpIpFingerprint(raw, host);

            // E. Mobile Cloud & Connectivity Telemetry (High confidence for Android & iOS)
            inspectMobileCloudEndpoints(packet, host);

            // F. Embedded Web Server, RTSP & Security Camera Profiles
            inspectEmbeddedWebServerAndRtsp(raw, host);
        }
    }

    private void identifyLocalComputer(HostStat host) {
        if ("This Computer".equals(host.getDeviceType())) return; // already identified
        if (!com.tracix.utils.NetworkUtils.isLocalInterfaceAddress(host.getIp())) return;
        try {
            String hostname = System.getenv("COMPUTERNAME");
            if (hostname == null || hostname.isBlank()) hostname = InetAddress.getLocalHost().getHostName();
            host.setHostname(hostname, "Local interface identity", 100);

            String osName = System.getProperty("os.name", "Local operating system");
            String osVersion = System.getProperty("os.version", "");
            host.setOperatingSystem((osName + " " + osVersion).trim(), 3,
                    "Address is assigned to the capture machine", "Local Interface Identity");
            host.setOsConfidencePercent(100);
            host.setDeviceType("This Computer");
            host.addOsEvidence("• Local interface address belongs to this capture computer");
        } catch (Exception ignored) {
        }
    }

    private void extractMacAndVendor(Packet raw, HostStat host, boolean isSourceHost) {
        if (isSourceHost && raw.contains(EthernetPacket.class)) {
            EthernetPacket eth = raw.get(EthernetPacket.class);
            if (eth != null && eth.getHeader() != null && eth.getHeader().getSrcAddr() != null) {
                String mac = eth.getHeader().getSrcAddr().toString();
                if (!mac.equalsIgnoreCase("ff:ff:ff:ff:ff:ff") && !mac.startsWith("01:00:5e") && !mac.startsWith("33:33")) {
                    applyMac(host, mac);
                }
            }
        }

        if (raw.contains(ArpPacket.class)) {
            ArpPacket arp = raw.get(ArpPacket.class);
            if (arp != null && arp.getHeader() != null) {
                String senderIp = arp.getHeader().getSrcProtocolAddr() != null ? arp.getHeader().getSrcProtocolAddr().getHostAddress() : null;
                if (host.getIp().equals(senderIp) && arp.getHeader().getSrcHardwareAddr() != null) {
                    String mac = arp.getHeader().getSrcHardwareAddr().toString();
                    applyMac(host, mac);
                }
            }
        }

        if (host.getMacAddress().equals("-") && host.getIp().toLowerCase(Locale.ROOT).startsWith("fe80:")) {
            String derivedMac = deriveMacFromEui64(host.getIp());
            if (derivedMac != null) {
                applyMac(host, derivedMac);
                host.addOsEvidence("• Derived MAC from IPv6 SLAAC EUI-64: " + derivedMac);
            }
        }
    }

    private void applyMac(HostStat host, String mac) {
        host.setMacAddress(mac);
        String vendor = MacVendorLookup.getVendor(mac);
        if (!vendor.equals("Unknown")) {
            host.setVendor(vendor);
            host.addOsEvidence("• Hardware Vendor OUI: " + vendor + " (MAC: " + mac + ")");
            // Treat MAC vendor as supporting evidence and mobile brand classifier
            inferDeviceTypeFromEvidence(host, vendor);
            detectMobileBrandAndModel(host, null, null, vendor, null);
        }
    }

    public static String deriveMacFromEui64(String ipv6) {
        try {
            String[] parts = ipv6.toLowerCase(Locale.ROOT).split(":");
            if (parts.length >= 4) {
                for (int i = 0; i < parts.length - 1; i++) {
                    String p1 = parts[i];
                    String p2 = parts[i + 1];
                    if (p1.endsWith("ff") && p2.startsWith("fe") && p1.length() == 4 && p2.length() == 4) {
                        if (i >= 1 && i + 2 < parts.length) {
                            String p0 = parts[i - 1];
                            while (p0.length() < 4) p0 = "0" + p0;
                            int b0 = Integer.parseInt(p0.substring(0, 2), 16) ^ 0x02;
                            String b1 = p0.substring(2, 4);
                            String b2 = p1.substring(0, 2);
                            String b3 = p2.substring(2, 4);
                            String p3 = parts[i + 2];
                            while (p3.length() < 4) p3 = "0" + p3;
                            String b4 = p3.substring(0, 2);
                            String b5 = p3.substring(2, 4);
                            return String.format("%02X:%s:%s:%s:%s:%s", b0, b1, b2, b3, b4, b5).toUpperCase(Locale.ROOT);
                        }
                    }
                }
            }
        } catch (Exception ignored) {}
        return null;
    }

    private void trackObservedPorts(Packet raw, HostStat host, boolean isSourceHost) {
        int port = -1;
        if (raw.contains(TcpPacket.class)) {
            TcpPacket tcp = raw.get(TcpPacket.class);
            if (tcp != null && tcp.getHeader() != null) {
                // Attribute a service to the endpoint that owns the
                // well-known port. Reversing this makes clients look like
                // they host the DNS/SMB/HTTPS service they contacted.
                port = isSourceHost ? tcp.getHeader().getSrcPort().valueAsInt() : tcp.getHeader().getDstPort().valueAsInt();
            }
        } else if (raw.contains(UdpPacket.class)) {
            UdpPacket udp = raw.get(UdpPacket.class);
            if (udp != null && udp.getHeader() != null) {
                port = isSourceHost ? udp.getHeader().getSrcPort().valueAsInt() : udp.getHeader().getDstPort().valueAsInt();
            }
        }

        if (port > 0) {
            switch (port) {
                case 445 -> {
                    host.addObservedService("SMB (445)");
                    host.addOsEvidence("• Active Service: SMB Port 445 (Strong Windows Indicator)");
                }
                case 137 -> {
                    host.addObservedService("NetBIOS (137)");
                    host.addOsEvidence("• Active Service: NetBIOS Name Service (137)");
                }
                case 138 -> host.addObservedService("NetBIOS Datagram (138)");
                case 139 -> host.addObservedService("NetBIOS Session (139)");
                case 5355 -> {
                    host.addObservedService("LLMNR (5355)");
                    host.addOsEvidence("• Active Service: LLMNR Port 5355 (Windows Name Protocol)");
                }
                case 5353 -> {
                    host.addObservedService("mDNS (5353)");
                    host.addOsEvidence("• Active Service: mDNS / Bonjour (5353)");
                }
                case 1900 -> host.addObservedService("SSDP / UPnP (1900)");
                case 3389 -> {
                    host.addObservedService("RDP (3389)");
                    host.addOsEvidence("• Active Service: Remote Desktop RDP (3389)");
                }
                case 22 -> {
                    host.addObservedService("SSH (22)");
                    host.addOsEvidence("• Active Service: Secure Shell SSH (22)");
                }
                case 80 -> host.addObservedService("HTTP (80)");
                case 443 -> host.addObservedService("HTTPS (443)");
                case 53 -> host.addObservedService("DNS (53)");
                case 67 -> host.addObservedService("DHCP Server (67)");
            }
        }
    }

    // Item 7: Prevent reverse DNS spamming by tracking in-progress queries
    private void resolveHostnameIfMissing(HostStat host) {
        if (!com.tracix.ai.ConfigLoader.isPassiveDnsEnabled()) {
            return;
        }
        if (!host.getHostname().equals("-") && !host.getHostname().equals(host.getIp())) {
            return;
        }

        String ip = host.getIp();
        String cached = HOSTNAME_CACHE.get(ip);
        if (cached != null) {
            host.setHostname(cached, "Reverse DNS cache", 25);
            host.addOsEvidence("• Resolved Hostname via DNS Cache: " + cached);
            return;
        }

        if (FAILED_DNS_IPS.contains(ip)) {
            return;
        }

        // Check if query is already executing
        if (!LOOKUP_IN_PROGRESS.add(ip)) {
            return;
        }

        DNS_RESOLVER_POOL.submit(() -> {
            try {
                InetAddress addr = InetAddress.getByName(ip);
                String hostName = addr.getHostName();
                if (HostStat.isUsableHostname(hostName) && !hostName.equalsIgnoreCase(ip)) {
                    HOSTNAME_CACHE.put(ip, hostName);
                    host.setHostname(hostName, "Reverse DNS (PTR)", 25);
                    host.addOsEvidence("• Resolved Reverse DNS Hostname: " + hostName);
                    // PTR records are weak, administratively assigned names;
                    // they cannot support high-confidence phone/OS inference.
                } else {
                    FAILED_DNS_IPS.add(ip);
                }
            } catch (Exception e) {
                FAILED_DNS_IPS.add(ip);
            } finally {
                LOOKUP_IN_PROGRESS.remove(ip);
            }
        });
    }

    // Item 4 & 22: Inspect TLS ClientHello for JA3 fingerprint and browser family
    private void inspectTlsClientHello(Packet raw, HostStat host) {
        if (!raw.contains(TcpPacket.class)) return;
        TcpPacket tcp = raw.get(TcpPacket.class);
        if (tcp == null || tcp.getPayload() == null) return;

        byte[] payload = tcp.getPayload().getRawData();
        if (payload == null || payload.length < 44) return;

        if ((payload[0] & 0xFF) == 22 && (payload[5] & 0xFF) == 1) { // Handshake -> ClientHello
            TLSInspector.TlsClientHelloInfo helloInfo = TLSInspector.parseClientHello(payload);
            if (helloInfo != null) {
                if (helloInfo.getJa3Hash() != null) {
                    host.setTlsFingerprint(helloInfo.getJa3Hash());
                }
                if (helloInfo.getClientFamily() != null) {
                    host.setClientFamily(helloInfo.getClientFamily());
                    host.addOsEvidence(String.format("• TLS ClientHello JA3 Fingerprint: %s (%s)",
                            helloInfo.getJa3Hash(),
                            helloInfo.getClientFamily()));
                }
            }
        }
    }

    private boolean inspectHttpUserAgent(Packet raw, HostStat host) {
        if (!raw.contains(TcpPacket.class)) return false;
        TcpPacket tcp = raw.get(TcpPacket.class);
        if (tcp == null || tcp.getPayload() == null) return false;

        byte[] data = tcp.getPayload().getRawData();
        if (data == null || data.length < 16) return false;

        String text = new String(data, StandardCharsets.US_ASCII);
        int uaIndex = text.indexOf("User-Agent:");
        if (uaIndex == -1) {
            uaIndex = text.indexOf("user-agent:");
        }
        if (uaIndex == -1) return false;

        int end = text.indexOf("\r\n", uaIndex);
        if (end == -1) end = Math.min(text.length(), uaIndex + 200);

        String ua = text.substring(uaIndex + 11, end).trim();
        if (ua.isEmpty()) return false;

        return classifyFromUserAgent(ua, host);
    }

    public boolean classifyFromUserAgent(String ua, HostStat host) {
        if (ua == null) return false;
        String lower = ua.toLowerCase(Locale.ROOT);

        host.addOsEvidence("• HTTP User-Agent Header: " + (ua.length() > 300 ? ua.substring(0, 300) + "…" : ua));

        if (lower.contains("windows nt 10.0")) {
            host.setOperatingSystem("Windows 11 / 10", 3,
                    "Microsoft Windows NT 10.0 (x64/ARM64) | Identified via HTTP User-Agent",
                    "HTTP User-Agent Header");
            host.setOsConfidencePercent(96);
            refineDeviceType(host, "Desktop / Laptop");
            return true;
        } else if (lower.contains("windows nt 6.3")) {
            host.setOperatingSystem("Windows 8.1", 3,
                    "Microsoft Windows NT 6.3 | Identified via HTTP User-Agent",
                    "HTTP User-Agent Header");
            host.setOsConfidencePercent(95);
            refineDeviceType(host, "Desktop / Laptop");
            return true;
        } else if (lower.contains("windows nt 6.1")) {
            host.setOperatingSystem("Windows 7", 3,
                    "Microsoft Windows NT 6.1 | Identified via HTTP User-Agent",
                    "HTTP User-Agent Header");
            host.setOsConfidencePercent(95);
            refineDeviceType(host, "Desktop / Laptop");
            return true;
        } else if (lower.contains("windows nt")) {
            host.setOperatingSystem("Windows", 3,
                    "Microsoft Windows NT Platform | Identified via HTTP User-Agent",
                    "HTTP User-Agent Header");
            host.setOsConfidencePercent(92);
            refineDeviceType(host, "Desktop / Laptop");
            return true;
        } else if (lower.contains("iphone") || lower.contains("ipad") || lower.contains("cpu iphone os") || lower.contains("cpu os ")) {
            host.setOperatingSystem(lower.contains("ipad") ? "iPadOS (Apple)" : "iOS (Apple)", 3,
                    "Apple iOS/iPadOS Mobile Platform | Identified via Safari/WebKit User-Agent",
                    "HTTP User-Agent Header");
            host.setOsConfidencePercent(98);
            refineDeviceType(host, "Mobile Device");
            detectMobileBrandAndModel(host, ua, null, null, null);
            return true;
        } else if (lower.contains("macintosh") || lower.contains("mac os x")) {
            host.setOperatingSystem("macOS (Apple)", 3,
                    "Apple macOS (Darwin BSD Kernel) | Identified via Safari/Chrome User-Agent",
                    "HTTP User-Agent Header");
            host.setOsConfidencePercent(96);
            refineDeviceType(host, "Desktop / Laptop");
            return true;
        } else if (lower.contains("android")) {
            host.setOperatingSystem("Android", 3,
                    "Google Android Mobile Operating System | Identified via Web Browser User-Agent",
                    "HTTP User-Agent Header");
            host.setOsConfidencePercent(96);
            refineDeviceType(host, "Mobile Device");
            detectMobileBrandAndModel(host, ua, null, null, null);
            return true;
        } else if (lower.contains("ubuntu")) {
            host.setOperatingSystem("Linux (Ubuntu)", 3,
                    "Ubuntu Linux Distribution | Identified via Web Browser User-Agent",
                    "HTTP User-Agent Header");
            host.setOsConfidencePercent(94);
            refineDeviceType(host, "Linux PC / Server");
            return true;
        } else if (lower.contains("debian")) {
            host.setOperatingSystem("Linux (Debian)", 3,
                    "Debian GNU/Linux | Identified via Web Browser User-Agent",
                    "HTTP User-Agent Header");
            host.setOsConfidencePercent(94);
            refineDeviceType(host, "Linux PC / Server");
            return true;
        } else if (lower.contains("fedora")) {
            host.setOperatingSystem("Linux (Fedora)", 3,
                    "Fedora Red Hat Linux | Identified via Web Browser User-Agent",
                    "HTTP User-Agent Header");
            host.setOsConfidencePercent(94);
            refineDeviceType(host, "Linux PC / Server");
            return true;
        } else if (lower.contains("cros") || lower.contains("chromebook")) {
            host.setOperatingSystem("Chrome OS", 3,
                    "Google Chrome OS | Identified via Chromebook User-Agent",
                    "HTTP User-Agent Header");
            host.setOsConfidencePercent(95);
            refineDeviceType(host, "Chromebook / Laptop");
            return true;
        } else if (lower.contains("linux") || lower.contains("x11")) {
            host.setOperatingSystem("Linux", 3,
                    "Generic Linux Platform | Identified via Web Browser User-Agent",
                    "HTTP User-Agent Header");
            host.setOsConfidencePercent(90);
            refineDeviceType(host, "Linux PC / Server");
            return true;
        }

        return false;
    }

    private boolean inspectServiceSignatures(Packet raw, HostStat host) {
        if (!raw.contains(UdpPacket.class)) return false;
        UdpPacket udp = raw.get(UdpPacket.class);
        if (udp == null || udp.getHeader() == null) return false;

        int srcPort = udp.getHeader().getSrcPort().valueAsInt();
        int dstPort = udp.getHeader().getDstPort().valueAsInt();

        // LLMNR (port 5355)
        if (dstPort == 5355 || srcPort == 5355) {
            host.setOperatingSystem("Windows-compatible endpoint (LLMNR)", 1,
                    "LLMNR is common on Windows but is also available on Linux and other platforms",
                    "LLMNR Discovery");
            host.setOsConfidencePercent(65);
            host.addOsEvidence("• LLMNR Multicast protocol signature (Default Windows behavior)");
            if (isDnsResponse(udp)) extractLlmnrName(udp, host);
            return true;
        }

        // NetBIOS (port 137)
        if (dstPort == 137 || srcPort == 137) {
            host.setOperatingSystem("Windows (NetBIOS)", 2,
                    "Microsoft Windows Stack | NetBIOS Name Service Active (Port 137)",
                    "NetBIOS Name Service");
            host.setOsConfidencePercent(82);
            host.addOsEvidence("• NetBIOS Name Query signature (Microsoft Windows)");
            refineDeviceType(host, "Desktop / Laptop");
            if (isDnsResponse(udp)) extractNetBiosName(udp, host);
            return true;
        }

        // mDNS (port 5353)
        if (dstPort == 5353 || srcPort == 5353) {
            boolean response = isDnsResponse(udp);
            if (!response) {
                // A query only proves that the sender asked for discovery. Our
                // own automatic query must never fingerprint this computer as
                // an Apple/Linux endpoint.
                return true;
            }
            String vendor = host.getVendor();
            if (vendor.contains("Apple")) {
                host.setOperatingSystem("Apple macOS / iOS", 2,
                        "Apple Darwin Network Stack | Bonjour / mDNS Service Active (Port 5353)",
                        "mDNS Protocol");
                host.setOsConfidencePercent(86);
                host.addOsEvidence("• Apple Bonjour mDNS signature (Port 5353)");
            } else {
                host.addOsEvidence("• mDNS response observed; platform remains undetermined");
            }
            extractMdnsName(udp, host);
            return true;
        }

        // DHCP (ports 67, 68)
        if (srcPort == 68 && dstPort == 67) {
            extractDhcpOptions(udp, host);
            return true;
        }
        if (srcPort == 67 && dstPort == 68) {
            // Replies can echo client options; do not assign those identities
            // to the DHCP server (which is commonly the gateway).
            host.addObservedService("DHCP Server (67)");
            return true;
        }

        // SSDP / UPnP (port 1900)
        if (dstPort == 1900 || srcPort == 1900) {
            extractSsdpHeaders(udp, host);
            return true;
        }

        // ONVIF WS-Discovery (port 3702) - Security Camera Standard
        if (dstPort == 3702 || srcPort == 3702) {
            byte[] payload = udp.getPayload() != null ? udp.getPayload().getRawData() : null;
            String xml = payload == null ? "" : new String(payload, StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
            boolean isDeviceResponse = xml.contains("probematches") || xml.contains("probematch") ||
                    (xml.contains("<hello") && xml.contains("networkvideotransmitter"));
            if (isDeviceResponse) {
                host.setOperatingSystem("Embedded Linux (ONVIF Camera)", 3,
                        "ONVIF WS-Discovery camera response received", "ONVIF Discovery Response");
                host.setOsConfidencePercent(96);
                host.addObservedService("ONVIF Camera (3702)");
                host.addOsEvidence("• ONVIF ProbeMatch response advertised a network video transmitter");
                refineDeviceType(host, "IP Security Camera (ONVIF)");
            }
            return true;
        }

        return false;
    }

    private static boolean isDnsResponse(UdpPacket udp) {
        byte[] data = udp != null && udp.getPayload() != null ? udp.getPayload().getRawData() : null;
        return data != null && data.length >= 4 && (data[2] & 0x80) != 0;
    }

    private void extractLlmnrName(UdpPacket udp, HostStat host) {
        try {
            if (udp.getPayload() == null) return;
            byte[] data = udp.getPayload().getRawData();
            if (data == null || data.length < 13) return;

            int offset = 12;
            StringBuilder qname = new StringBuilder();
            while (offset < data.length) {
                int len = data[offset] & 0xFF;
                if (len == 0) break;
                offset++;
                if (offset + len > data.length) break;
                if (qname.length() > 0) qname.append(".");
                qname.append(new String(data, offset, len, StandardCharsets.UTF_8));
                offset += len;
            }

            String name = qname.toString().trim();
            if (HostStat.isUsableHostname(name) && !name.toLowerCase().contains(".arpa") && !name.contains("..")) {
                {
                    host.setHostname(name, "LLMNR response", 70);
                    host.addOsEvidence("• Discovered Computer Name via LLMNR: " + name);
                    inspectMobileHostname(name, host, 70, "LLMNR response hostname");
                }
            }
        } catch (Exception ignored) {}
    }

    private void extractMdnsName(UdpPacket udp, HostStat host) {
        try {
            if (udp.getPayload() == null) return;
            byte[] data = udp.getPayload().getRawData();
            if (data == null || data.length < 13) return;

            String payloadStr = new String(data, StandardCharsets.UTF_8);
            String payloadLower = payloadStr.toLowerCase(Locale.ROOT);

            // Common DNS-SD TXT identity fields used by Google Cast, AirPlay,
            // printers, smart-home devices, and Apple _device-info records.
            String advertisedName = extractTxtValue(payloadStr, "fn", "name", "hostname");
            String advertisedModel = extractTxtValue(payloadStr, "md", "model", "modelname");
            String advertisedManufacturer = extractTxtValue(payloadStr, "manufacturer", "vendor", "brand");

            if (HostStat.isUsableHostname(advertisedName)) {
                host.setHostname(advertisedName, "mDNS/DNS-SD advertised name", 85);
                host.addOsEvidence("• Device name advertised via mDNS/DNS-SD: " + advertisedName);
                inspectMobileHostname(advertisedName, host, 85, "mDNS/DNS-SD advertised name");
            }
            if (advertisedModel != null) {
                host.setDeviceModel(advertisedModel);
                host.addOsEvidence("• Hardware model advertised via mDNS/DNS-SD: " + advertisedModel);
                inferBrandFromAdvertisedIdentity(host, advertisedModel);
            }
            if (advertisedManufacturer != null) {
                host.setDeviceBrand(advertisedManufacturer);
                host.addOsEvidence("• Manufacturer advertised via mDNS/DNS-SD: " + advertisedManufacturer);
            }

            // Apple Model & Service Detection via mDNS TXT records
            if (payloadLower.contains("model=iphone")) {
                host.setOperatingSystem("iOS (iPhone)", 3,
                        "Apple iPhone | Discovered via mDNS _device-info TXT Record",
                        "mDNS Device Info");
                host.setOsConfidencePercent(99);
                refineDeviceType(host, "Smartphone (iPhone)");
                host.addOsEvidence("• Apple iPhone Model discovered via mDNS TXT record");
            } else if (payloadLower.contains("model=macbook") || payloadLower.contains("model=imac") || payloadLower.contains("model=macmini")) {
                host.setOperatingSystem("macOS (Apple)", 3,
                        "Apple Mac | Discovered via mDNS _device-info TXT Record",
                        "mDNS Device Info");
                host.setOsConfidencePercent(99);
                refineDeviceType(host, "Desktop / Laptop (Mac)");
                host.addOsEvidence("• Apple Mac Model discovered via mDNS TXT record");
            } else if (payloadLower.contains("model=ipad")) {
                host.setOperatingSystem("iPadOS (Apple)", 3,
                        "Apple iPad | Discovered via mDNS _device-info TXT Record",
                        "mDNS Device Info");
                host.setOsConfidencePercent(99);
                refineDeviceType(host, "Tablet (iPad)");
                host.addOsEvidence("• Apple iPad Model discovered via mDNS TXT record");
            } else if (payloadLower.contains("_googlecast._tcp")) {
                host.setOperatingSystem("Android / Google TV", 2,
                        "Google Cast Stack | Discovered via mDNS _googlecast Service",
                        "mDNS Google Cast");
                host.setOsConfidencePercent(94);
                refineDeviceType(host, "Smart Media / Google TV");
                host.addOsEvidence("• Google Cast mDNS protocol service active");
            }

            int offset = 12;
            StringBuilder qname = new StringBuilder();
            while (offset < data.length) {
                int len = data[offset] & 0xFF;
                if (len == 0) break;
                offset++;
                if (offset + len > data.length) break;
                if (qname.length() > 0) qname.append(".");
                qname.append(new String(data, offset, len, StandardCharsets.UTF_8));
                offset += len;
            }

            String name = qname.toString().trim();
            if (name.endsWith(".local") && !name.contains("_") && host.getHostname().equals("-")) {
                String clean = name.replace(".local", "");
                if (HostStat.isUsableHostname(clean)) {
                    host.setHostname(clean, "mDNS local hostname", 65);
                    host.addOsEvidence("• Discovered Local Hostname via mDNS: " + clean);
                    inspectMobileHostname(clean, host, 65, "mDNS response hostname");
                }
            }
        } catch (Exception ignored) {}
    }

    private static String extractTxtValue(String payload, String... keys) {
        if (payload == null || payload.isBlank()) return null;
        for (String key : keys) {
            java.util.regex.Pattern pattern = java.util.regex.Pattern.compile(
                    "(?i)(?:^|[^a-z0-9_-])" + java.util.regex.Pattern.quote(key) +
                            "=([a-z0-9][a-z0-9 ._()\\-/]{0,63})");
            java.util.regex.Matcher matcher = pattern.matcher(payload);
            if (matcher.find()) {
                String value = matcher.group(1).trim().replaceAll("[\\x00-\\x1F]+$", "");
                if (!value.isBlank() && !value.equalsIgnoreCase("unknown")) return value;
            }
        }
        return null;
    }

    private static void inferBrandFromAdvertisedIdentity(HostStat host, String identity) {
        String lower = identity.toLowerCase(Locale.ROOT);
        if (lower.contains("chromecast") || lower.contains("google")) host.setDeviceBrand("Google");
        else if (lower.contains("iphone") || lower.contains("ipad") || lower.contains("macbook") ||
                lower.contains("imac") || lower.contains("apple tv")) host.setDeviceBrand("Apple");
        else if (lower.contains("samsung") || lower.matches(".*sm-[a-z0-9]+.*")) host.setDeviceBrand("Samsung");
        else if (lower.contains("roku")) host.setDeviceBrand("Roku");
        else if (lower.contains("sonos")) host.setDeviceBrand("Sonos");
        else if (lower.contains("bravia")) host.setDeviceBrand("Sony");
    }

    private void extractNetBiosName(UdpPacket udp, HostStat host) {
        try {
            if (udp.getPayload() == null) return;
            byte[] data = udp.getPayload().getRawData();
            if (data == null || data.length < 45) return;

            if (data.length >= 45 && data[12] == 0x20) {
                StringBuilder sb = new StringBuilder();
                for (int i = 13; i < 45; i += 2) {
                    int c1 = data[i] - 'A';
                    int c2 = data[i + 1] - 'A';
                    char ch = (char) ((c1 << 4) | c2);
                    if (ch <= 32 || ch > 126) break;
                    sb.append(ch);
                }
                String name = sb.toString().trim();
                if (HostStat.isUsableHostname(name) && !name.startsWith("IS~") && !name.contains("..")) {
                    host.setHostname(name, "NetBIOS name service", 75);
                    host.addOsEvidence("• Discovered NetBIOS Computer Name: " + name);
                    inspectMobileHostname(name, host, 75, "NetBIOS response hostname");
                }
            }
        } catch (Exception ignored) {}
    }

    private void extractSsdpHeaders(UdpPacket udp, HostStat host) {
        try {
            if (udp.getPayload() == null) return;
            byte[] data = udp.getPayload().getRawData();
            if (data == null || data.length < 20) return;

            String text = new String(data, StandardCharsets.UTF_8);
            String lower = text.toLowerCase(Locale.ROOT);

            int serverIdx = lower.indexOf("server:");
            if (serverIdx != -1) {
                int end = text.indexOf("\r\n", serverIdx);
                if (end == -1) end = text.length();
                String server = text.substring(serverIdx + 7, end).trim();
                classifyFromSsdpServer(server, host);
            }

            int uaIdx = lower.indexOf("user-agent:");
            if (uaIdx != -1) {
                int end = text.indexOf("\r\n", uaIdx);
                if (end == -1) end = text.length();
                String ua = text.substring(uaIdx + 11, end).trim();
                classifyFromUserAgent(ua, host);
            }

            String location = extractHttpHeader(text, "location");
            if (location != null) {
                fetchUpnpDescription(location, host);
            }
        } catch (Exception ignored) {}
    }

    private static String extractHttpHeader(String text, String headerName) {
        java.util.regex.Matcher matcher = java.util.regex.Pattern.compile(
                "(?im)^" + java.util.regex.Pattern.quote(headerName) + "\\s*:\\s*([^\\r\\n]+)")
                .matcher(text);
        return matcher.find() ? matcher.group(1).trim() : null;
    }

    static boolean isSafeUpnpLocation(String location, String senderIp) {
        if (location == null || location.isBlank() || senderIp == null || senderIp.isBlank()) return false;
        try {
            URI uri = URI.create(location.trim());
            if (!"http".equalsIgnoreCase(uri.getScheme())) return false;
            String host = uri.getHost();
            if (host == null || host.isBlank()) return false;
            // Strip IPv6 brackets if present
            String normalizedHost = (host.startsWith("[") && host.endsWith("]"))
                    ? host.substring(1, host.length() - 1) : host;
            // Must be an IP literal matching the sender's IP (no hostnames / DNS lookup / rebinding)
            if (!isIpLiteral(normalizedHost)) return false;
            InetAddress addr = InetAddress.getByName(normalizedHost);
            if (addr.isLoopbackAddress() || addr.isLinkLocalAddress() || addr.isMulticastAddress() || addr.isAnyLocalAddress()) {
                return false;
            }
            if (!com.tracix.utils.NetworkUtils.isLocalIp(addr.getHostAddress())) return false;
            return addr.getHostAddress().equalsIgnoreCase(InetAddress.getByName(senderIp).getHostAddress());
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean isIpLiteral(String host) {
        if (host.indexOf(':') >= 0) return true; // IPv6 literal (brackets already stripped)
        String[] parts = host.split("\\.");
        if (parts.length != 4) return false;
        for (String p : parts) {
            if (p.isEmpty() || p.length() > 3) return false;
            for (int i = 0; i < p.length(); i++) {
                if (!Character.isDigit(p.charAt(i))) return false;
            }
            int v = Integer.parseInt(p);
            if (v < 0 || v > 255) return false;
        }
        return true;
    }

    private static void fetchUpnpDescription(String location, HostStat host) {
        if (!com.tracix.ai.ConfigLoader.isActiveDiscoveryEnabled()) return;
        if (location == null || host == null) return;
        if (!isSafeUpnpLocation(location, host.getIp())) return;
        if (UPNP_DESCRIPTIONS_SEEN.size() >= MAX_UPNP_DESCRIPTIONS_SEEN) return;
        if (!UPNP_DESCRIPTIONS_SEEN.add(location)) return;
        DEVICE_DESCRIPTION_POOL.submit(() -> {
            HttpURLConnection connection = null;
            try {
                URI uri = URI.create(location.trim());
                connection = (HttpURLConnection) uri.toURL().openConnection();
                connection.setConnectTimeout(1500);
                connection.setReadTimeout(2000);
                connection.setInstanceFollowRedirects(false);
                connection.setRequestProperty("Accept", "application/xml,text/xml");
                if (connection.getResponseCode() / 100 != 2) return;

                byte[] body;
                try (java.io.InputStream input = connection.getInputStream()) {
                    body = input.readNBytes(128 * 1024);
                }
                applyUpnpDescription(new String(body, StandardCharsets.UTF_8), host);
            } catch (Exception e) {
                logger.debug("Unable to read UPnP description {}: {}", location, e.getMessage());
            } finally {
                if (connection != null) connection.disconnect();
            }
        });
    }

    public static void applyUpnpDescription(String xml, HostStat host) {
        if (xml == null || host == null) return;
        String friendlyName = extractXmlTag(xml, "friendlyName");
        String manufacturer = extractXmlTag(xml, "manufacturer");
        String modelName = extractXmlTag(xml, "modelName");
        String modelNumber = extractXmlTag(xml, "modelNumber");

        if (HostStat.isUsableHostname(friendlyName)) {
            host.setHostname(friendlyName, "UPnP device description", 85);
        }
        if (manufacturer != null) host.setDeviceBrand(manufacturer);
        if (modelName != null) {
            String model = modelNumber != null && !modelName.contains(modelNumber)
                    ? modelName + " " + modelNumber : modelName;
            host.setDeviceModel(model);
        }
        if (friendlyName != null || manufacturer != null || modelName != null) {
            host.addOsEvidence("• UPnP identity: " +
                    java.util.stream.Stream.of(manufacturer, modelName, modelNumber, friendlyName)
                            .filter(java.util.Objects::nonNull)
                            .collect(java.util.stream.Collectors.joining(" | ")));
        }
    }

    private static String extractXmlTag(String xml, String tag) {
        java.util.regex.Matcher matcher = java.util.regex.Pattern.compile(
                "(?is)<(?:[a-z0-9_-]+:)?" + java.util.regex.Pattern.quote(tag) + "[^>]*>(.*?)</(?:[a-z0-9_-]+:)?" +
                        java.util.regex.Pattern.quote(tag) + ">").matcher(xml);
        if (!matcher.find()) return null;
        String value = matcher.group(1).replaceAll("<[^>]+>", " ")
                .replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
                .replaceAll("\\s+", " ").trim();
        return value.isBlank() ? null : value;
    }

    public void classifyFromSsdpServer(String server, HostStat host) {
        if (server == null || host == null) return;
        host.addOsEvidence("• SSDP UPnP Server Header: " + server);

        String serverLower = server.toLowerCase(Locale.ROOT);
        if (serverLower.contains("windows/10") || serverLower.contains("microsoft-windows/10") || serverLower.contains("windows nt 10")) {
            host.setOperatingSystem("Windows 11 / 10", 3,
                    "Microsoft Windows 11 / 10 UPnP Stack | Server: " + server,
                    "SSDP Discovery");
            host.setOsConfidencePercent(98);
            refineDeviceType(host, "Desktop / Laptop");
        } else if (serverLower.contains("darwin/") || serverLower.contains("mac os x") || serverLower.contains("ios/")) {
            host.setOperatingSystem("Apple macOS / iOS", 3,
                    "Apple Darwin UPnP Stack | Server: " + server,
                    "SSDP Discovery");
            host.setOsConfidencePercent(98);
            refineDeviceType(host, "Apple Device");
        } else if (serverLower.contains("android/")) {
            host.setOperatingSystem("Android (UPnP)", 3,
                    "Google Android UPnP Stack | Server: " + server,
                    "SSDP Discovery");
            host.setOsConfidencePercent(98);
            refineDeviceType(host, "Smartphone (Android)");
        } else if (serverLower.contains("camera") || serverLower.contains("ipcam") || serverLower.contains("hikvision") ||
                   serverLower.contains("dahua") || serverLower.contains("nvr") || serverLower.contains("dvr")) {
            host.setOperatingSystem("Embedded Linux (IP Camera)", 3,
                    "Security Camera / NVR UPnP Profile | Server: " + server, "SSDP Camera Discovery");
            host.setOsConfidencePercent(98);
            refineDeviceType(host, "IP Security Camera");
        } else if (serverLower.contains("linux/")) {
            host.setOperatingSystem("Linux (UPnP)", 2,
                    "Linux Embedded UPnP Stack | Server: " + server,
                    "SSDP Discovery");
            host.setOsConfidencePercent(92);
        }
    }

    public void classifyFromDhcpParams(String paramList, HostStat host) {
        if (paramList == null || host == null) return;
        host.addOsEvidence("• DHCP Option 55 Parameter Request List: [" + paramList + "]");

        // Windows 10/11 signature: contains 1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252
        if (paramList.contains("43,44,46,47") || (paramList.contains("15,31,33") && paramList.contains("249,252"))) {
            host.setOperatingSystem("Windows 11 / 10 (DHCP)", 3,
                    "Microsoft Windows 11 / 10 | Fingerprinted via DHCP Option 55 Parameter List",
                    "DHCP Stack Signature");
            host.setOsConfidencePercent(98);
            refineDeviceType(host, "Desktop / Laptop");
        } else if (paramList.startsWith("1,121,3,6,15,119,252") || paramList.startsWith("1,3,6,15,119,252")) {
            host.setOperatingSystem("Apple iOS / macOS (DHCP)", 3,
                    "Apple Darwin Network Stack | Fingerprinted via DHCP Option 55 Parameter List",
                    "DHCP Stack Signature");
            host.setOsConfidencePercent(98);
            refineDeviceType(host, "Apple Device");
        } else if (paramList.contains("26,28,51,58,59")) {
            host.setOperatingSystem("Android (DHCP)", 3,
                    "Android Linux Platform | Fingerprinted via DHCP Option 55 Parameter List",
                    "DHCP Stack Signature");
            host.setOsConfidencePercent(98);
            refineDeviceType(host, "Mobile Device (Android)");
        }
    }

    private void extractDhcpOptions(UdpPacket udp, HostStat host) {
        try {
            if (udp.getPayload() == null) return;
            byte[] data = udp.getPayload().getRawData();
            if (data.length < 240) return;
            if ((data[236] & 0xFF) != 99 || (data[237] & 0xFF) != 130 ||
                    (data[238] & 0xFF) != 83 || (data[239] & 0xFF) != 99) return;
            int idx = 240;
            while (idx < data.length) {
                int optCode = data[idx] & 0xFF;
                if (optCode == 255) break;
                if (optCode == 0) { idx++; continue; }
                if (idx + 1 >= data.length) break;
                int optLen = data[idx + 1] & 0xFF;
                int optStart = idx + 2;
                if (optStart + optLen > data.length) break;

                // Option 12: Host Name
                if (optCode == 12 && optLen > 0) {
                    String hostname = new String(data, optStart, optLen, StandardCharsets.UTF_8).trim();
                    if (HostStat.isUsableHostname(hostname)) {
                        host.setHostname(hostname, "DHCP client hostname", 95);
                        host.addOsEvidence("• DHCP Option 12 Client Hostname: " + hostname);
                        inspectMobileHostname(hostname, host, 95, "DHCP client hostname");
                    }
                }
                // Option 55: Parameter Request List
                else if (optCode == 55 && optLen > 0) {
                    StringBuilder params = new StringBuilder();
                    for (int p = 0; p < optLen; p++) {
                        if (p > 0) params.append(",");
                        params.append(data[optStart + p] & 0xFF);
                    }
                    classifyFromDhcpParams(params.toString(), host);
                }
                // Option 60: Vendor Class Identifier
                else if (optCode == 60 && optLen > 0) {
                    String vci = new String(data, optStart, optLen, StandardCharsets.UTF_8).trim().toLowerCase(Locale.ROOT);
                    host.addOsEvidence("• DHCP Option 60 Vendor Class ID: " + vci);
                    if (vci.contains("msft")) {
                        host.setOperatingSystem("Windows (DHCP)", 3,
                                "Microsoft Windows Operating System | Verified via DHCP Option 60",
                                "DHCP Vendor Class ID");
                        host.setOsConfidencePercent(95);
                        refineDeviceType(host, "Desktop / Laptop");
                    } else if (vci.contains("android")) {
                        host.setOperatingSystem("Android (DHCP)", 3,
                                "Google Android Platform | Verified via DHCP Option 60",
                                "DHCP Vendor Class ID");
                        host.setOsConfidencePercent(95);
                        refineDeviceType(host, "Mobile Device (Android)");
                    } else if (vci.contains("apple")) {
                        host.setOperatingSystem("Apple (DHCP)", 3,
                                "Apple Device | Verified via DHCP Option 60",
                                "DHCP Vendor Class ID");
                        host.setOsConfidencePercent(95);
                        refineDeviceType(host, "Apple Device");
                    }
                }
                idx = optStart + optLen;
            }
        } catch (Exception ignored) {}
    }

    private void inspectTcpIpFingerprint(Packet raw, HostStat host) {
        int ttl = -1;
        String ipVersion = "IPv4";

        if (raw.contains(IpV4Packet.class)) {
            IpV4Packet ipv4 = raw.get(IpV4Packet.class);
            if (ipv4 != null && ipv4.getHeader() != null) {
                ttl = ipv4.getHeader().getTtlAsInt();
            }
        } else if (raw.contains(IpV6Packet.class)) {
            IpV6Packet ipv6 = raw.get(IpV6Packet.class);
            if (ipv6 != null && ipv6.getHeader() != null) {
                ipVersion = "IPv6";
                if (!raw.contains(IcmpV6CommonPacket.class)) {
                    ttl = ipv6.getHeader().getHopLimitAsInt();
                } else {
                    host.setTcpFingerprint("Hop Limit: 255 | ICMPv6 NDP | IPv6");
                }
            }
        }

        int windowSize = -1;
        boolean isSyn = false;
        int mss = -1;
        int wscale = -1;
        boolean sackOk = false;
        boolean hasTimestamps = false;

        if (raw.contains(TcpPacket.class)) {
            TcpPacket tcp = raw.get(TcpPacket.class);
            if (tcp != null && tcp.getHeader() != null) {
                windowSize = tcp.getHeader().getWindowAsInt();
                isSyn = tcp.getHeader().getSyn() && !tcp.getHeader().getAck();

                if (isSyn) {
                    byte[] tcpBytes = tcp.getHeader().getRawData();
                    if (tcpBytes != null && tcpBytes.length >= 20) {
                        int dataOffset = (tcpBytes[12] >> 4) & 0x0F;
                        int optEnd = Math.min(tcpBytes.length, dataOffset * 4);
                        int o = 20;
                        while (o < optEnd) {
                            int kind = tcpBytes[o] & 0xFF;
                            if (kind == 0) break; // EOL
                            if (kind == 1) { o++; continue; } // NOP
                            if (o + 1 >= optEnd) break;
                            int len = tcpBytes[o + 1] & 0xFF;
                            if (len < 2 || o + len > optEnd) break;

                            if (kind == 2 && len == 4) { // MSS
                                mss = ((tcpBytes[o + 2] & 0xFF) << 8) | (tcpBytes[o + 3] & 0xFF);
                            } else if (kind == 3 && len == 3) { // Window Scale
                                wscale = tcpBytes[o + 2] & 0xFF;
                            } else if (kind == 4 && len == 2) { // SACK Permitted
                                sackOk = true;
                            } else if (kind == 8 && len >= 10) { // Timestamps
                                hasTimestamps = true;
                            }
                            o += len;
                        }
                    }
                }
            }
        }

        if (ttl > 0) {
            StringBuilder fp = new StringBuilder();
            fp.append(String.format("Initial %s: %d | Window: %s",
                    ipVersion.equals("IPv6") ? "Hop Limit" : "TTL",
                    ttl,
                    windowSize > 0 ? String.valueOf(windowSize) : "N/A"));
            if (isSyn) {
                fp.append(" (SYN");
                if (mss > 0) fp.append(", MSS:").append(mss);
                if (wscale >= 0) fp.append(", WS:").append(wscale);
                if (hasTimestamps) fp.append(", TS");
                fp.append(")");
            }
            fp.append(" | ").append(ipVersion);
            host.setTcpFingerprint(fp.toString());
        }

        classifyFromTtlAndTcp(ttl, windowSize, isSyn, mss, wscale, sackOk, hasTimestamps, host);
    }

    public void classifyFromTtlAndTcp(int ttl, int windowSize, boolean isSyn, HostStat host) {
        classifyFromTtlAndTcp(ttl, windowSize, isSyn, -1, -1, false, false, host);
    }

    public void classifyFromTtlAndTcp(int ttl, int windowSize, boolean isSyn, int mss, int wscale, boolean sackOk, boolean hasTimestamps, HostStat host) {
        if (ttl <= 0) return;

        String vendor = host.getVendor();

        // 1. Windows: Default initial TTL/Hop Limit is 128 (observed: 65..128)
        if (ttl > 64 && ttl <= 128) {
            host.addOsEvidence("• TCP/IP TTL: " + ttl + " (Consistent with Microsoft Windows initial TTL=128)");
            String os = "Windows";
            String details = String.format("Microsoft Windows Stack | Observed TTL: %d (Initial: 128) | Window: %d", ttl, windowSize);
            int confidence = 70;

            if (isSyn && (wscale == 8 || windowSize == 64240 || (!hasTimestamps && (windowSize == 64240 || windowSize == 65535 || windowSize == 8192)))) {
                os = "Windows 11 / 10";
                confidence = (wscale == 8 && !hasTimestamps) ? 94 : 88;
                details = String.format("Microsoft Windows 11 / 10 | Modern TCP/IP Stack (TTL: %d, SYN Win: %d, WScale: %s, No Timestamps)",
                        ttl, windowSize, wscale >= 0 ? String.valueOf(wscale) : "Auto");
                host.addOsEvidence("• SYN Window Size " + windowSize + " (Standard Windows 10/11 TCP handshake: WScale=" + (wscale >= 0 ? wscale : 8) + ", RFC 1323 Timestamps absent)");
            } else if (windowSize == 64240 || windowSize == 8192 || windowSize == 65535) {
                os = "Windows 11 / 10";
                confidence = 82;
                details = String.format("Microsoft Windows 11 / 10 | Modern TCP/IP Stack (TTL: %d, SYN Win: %d)", ttl, windowSize);
                host.addOsEvidence("• SYN Window Size " + windowSize + " (Standard Windows 10/11 TCP handshake)");
            }

            host.setOperatingSystem(os, 1, details, "Passive TCP/IP SYN Heuristic");
            if (host.getOsConfidencePercent() < confidence) {
                host.setOsConfidencePercent(confidence);
            }
            refineDeviceType(host, "Desktop / Laptop");
            return;
        }

        // 2. Linux / macOS / iOS / Android: Default initial TTL/Hop Limit is 64 (observed: 1..64)
        if (ttl <= 64) {
            host.addOsEvidence("• TCP/IP TTL: " + ttl + " (Consistent with Unix/Linux/Darwin initial TTL=64)");
            if (vendor.contains("Apple")) {
                host.setOperatingSystem("macOS / iOS (Apple)", 2,
                        String.format("Apple Darwin BSD Stack | Observed TTL: %d (Initial: 64) | Apple Hardware", ttl),
                        "Apple OUI + TCP/IP Stack");
                host.setOsConfidencePercent(88);
                refineDeviceType(host, "Apple Device");
            } else if (vendor.contains("Samsung") || vendor.contains("Xiaomi") || vendor.contains("Huawei") || vendor.contains("Google") ||
                       vendor.contains("OnePlus") || vendor.contains("Oppo") || vendor.contains("Vivo") || vendor.contains("Realme") || vendor.contains("Motorola")) {
                host.setOperatingSystem("Android (Smartphone)", 2,
                        String.format("Android Linux Stack | Observed TTL: %d (Initial: 64) | Mobile Vendor: %s", ttl, vendor),
                        "Mobile OUI + TCP/IP Stack");
                host.setOsConfidencePercent(90);
                refineDeviceType(host, "Smartphone (Android)");
            } else if (vendor.contains("Raspberry Pi")) {
                host.setOperatingSystem("Linux (Raspberry Pi)", 2,
                        String.format("Raspberry Pi OS (Linux Kernel) | Observed TTL: %d (Initial: 64)", ttl),
                        "Raspberry Pi OUI + TCP/IP Stack");
                host.setOsConfidencePercent(90);
                refineDeviceType(host, "Single Board Computer");
            } else if (vendor.contains("Randomized") || vendor.contains("Private")) {
                host.setOperatingSystem("Linux / Unix-like (Private MAC)", 1,
                        String.format("Unix/Linux-like stack | Observed TTL: %d (Initial: 64) | Private MAC does not identify the device class", ttl),
                        "Private MAC + TCP/IP Heuristic");
                host.setOsConfidencePercent(65);
                refineDeviceType(host, "Wi-Fi Device (Private MAC)");
                host.addOsEvidence("• Private/randomized MAC and TTL 64 are inconclusive; the device may be a phone, computer, or IoT device");
            } else if (isSyn && (wscale == 6 || (windowSize == 65535 && hasTimestamps))) {
                host.setOperatingSystem("macOS / iOS", 2,
                        String.format("Apple Darwin Stack Signature | Observed TTL: %d | Win: %d | WScale: 6 | Timestamps: Active", ttl, windowSize),
                        "Passive TCP SYN Fingerprint");
                host.setOsConfidencePercent(90);
                refineDeviceType(host, "Apple Device");
                host.addOsEvidence("• TCP SYN Stack matches Apple Darwin: Win 65535, WScale 6, Timestamps active");
            } else if (isSyn && (wscale == 7 || windowSize == 29200 || windowSize == 5840 || windowSize == 14600 || windowSize == 32120)) {
                host.setOperatingSystem("Linux", 2,
                        String.format("GNU/Linux Kernel Stack | Observed TTL: %d | Win: %d | WScale: %s | Timestamps: %s",
                                ttl, windowSize, wscale >= 0 ? String.valueOf(wscale) : "7", hasTimestamps ? "Active" : "None"),
                        "Passive TCP SYN Fingerprint");
                host.setOsConfidencePercent(88);
                refineDeviceType(host, "Linux PC / Server");
                host.addOsEvidence("• TCP SYN Stack matches Linux: Initial TTL 64, Win " + windowSize + (hasTimestamps ? ", Timestamps active" : ""));
            } else if (windowSize == 65535) {
                host.setOperatingSystem("macOS / iOS", 1,
                        String.format("Apple Darwin Stack Heuristic | Observed TTL: %d | Window: 65535", ttl),
                        "Passive TCP SYN Heuristic");
                host.setOsConfidencePercent(75);
                refineDeviceType(host, "Apple / Darwin System");
            } else if (windowSize == 29200 || windowSize == 5840 || windowSize == 14600) {
                host.setOperatingSystem("Linux", 1,
                        String.format("GNU/Linux Kernel Stack | Observed TTL: %d | Window: %d", ttl, windowSize),
                        "Passive TCP SYN Heuristic");
                host.setOsConfidencePercent(78);
                refineDeviceType(host, "Linux PC / Server");
            } else {
                host.setOperatingSystem("Linux / Mobile", 1,
                        String.format("Unix/Linux/Mobile Stack | Observed TTL: %d (Initial: 64)", ttl),
                        "Passive TCP/IP Heuristic");
                host.setOsConfidencePercent(65);
                if (host.getDeviceType().equals("Generic Device")) {
                    refineDeviceType(host, "Smartphone / Linux Device");
                }
            }
            return;
        }

        // 3. Network Infrastructure: Default initial TTL is 255 (observed: 129..255)
        if (ttl > 128) {
            host.addOsEvidence("• Network Infrastructure TTL: " + ttl + " (Initial TTL=255)");
            if (vendor.contains("Cisco")) {
                host.setOperatingSystem("Cisco IOS / Router", 2,
                        String.format("Cisco Network Operating System | Observed TTL: %d (Initial: 255)", ttl),
                        "Cisco OUI + Routing TTL");
                host.setOsConfidencePercent(85);
                host.setDeviceType("Network Infrastructure");
            } else {
                host.setOperatingSystem("Network Device / Gateway", 1,
                        String.format("Network Equipment / Router Stack | Observed TTL: %d (Initial: 255)", ttl),
                        "Network Routing TTL Heuristic");
                host.setOsConfidencePercent(70);
                host.setDeviceType("Network Infrastructure");
            }
        }
    }

    // Item 5: MAC vendor treated as evidence, not final device type
    private void inferDeviceTypeFromEvidence(HostStat host, String vendor) {
        if (!host.getDeviceType().equals("Generic Device")) return;

        if (vendor.contains("Apple")) {
            host.setDeviceType("Apple Hardware");
        } else if (vendor.contains("Microsoft")) {
            host.setDeviceType("PC / Workstation");
        } else if (vendor.contains("Intel")) {
            host.setDeviceType("PC / Workstation (Intel)");
        } else if (vendor.contains("Dell") || vendor.contains("Hewlett Packard") || vendor.contains("HP") || vendor.contains("Lenovo") || vendor.contains("ASUS") || vendor.contains("Acer") || vendor.contains("MSI")) {
            host.setDeviceType("PC / Workstation");
        } else if (vendor.contains("Samsung") || vendor.contains("Xiaomi") || vendor.contains("Huawei") || vendor.contains("Google") ||
                   vendor.contains("OnePlus") || vendor.contains("Oppo") || vendor.contains("Vivo") || vendor.contains("Realme") || vendor.contains("Motorola")) {
            host.setDeviceType("Smartphone / Mobile");
        } else if (vendor.contains("Cisco") || vendor.contains("Netgear") || vendor.contains("TP-Link") || vendor.contains("Ubiquiti")) {
            host.setDeviceType("Network Router / AP");
        } else if (vendor.contains("VMware") || vendor.contains("VirtualBox") || vendor.contains("QEMU")) {
            host.setDeviceType("Virtual Machine");
        } else if (vendor.contains("Hikvision") || vendor.contains("Dahua") || vendor.contains("Wyze") ||
                   vendor.contains("Reolink") || vendor.contains("Ring") || vendor.contains("Blink") ||
                   vendor.contains("Axis") || vendor.contains("Foscam") || vendor.contains("CP PLUS") ||
                   vendor.contains("Tapo") || vendor.contains("Hanwha") || vendor.contains("Samsung Techwin")) {
            host.setDeviceType("IP Security Camera / IoT");
            if (host.getOsConfidencePercent() < 88) {
                host.setOperatingSystem("Embedded Linux (Camera Firmware)", 2,
                        "Security Camera Hardware Vendor: " + vendor, "Camera OUI Fingerprint");
                host.setOsConfidencePercent(88);
            }
        } else if (vendor.contains("Espressif")) {
            host.setDeviceType("IoT Device (ESP)");
        } else if (vendor.contains("Sony") || vendor.contains("Amazon") || vendor.contains("Roku")) {
            host.setDeviceType("Smart Media Device");
        } else if (vendor.contains("Randomized") || vendor.contains("Private")) {
            host.setDeviceType("Wi-Fi Device (Private MAC)");
        }
    }

    private void refineDeviceType(HostStat host, String refinedType) {
        if (refinedType != null && !refinedType.isEmpty()) {
            host.setDeviceType(refinedType);
        }
    }

    public static boolean inspectMobileHostname(String name, HostStat host) {
        return inspectMobileHostname(name, host, 95, "Advertised device hostname");
    }

    static boolean inspectMobileHostname(String name, HostStat host, int evidenceConfidence, String source) {
        if (name == null || host == null) return false;
        String lower = name.toLowerCase(Locale.ROOT);
        boolean matched = false;
        int boundedConfidence = Math.max(0, Math.min(100, evidenceConfidence));
        int osLevel = boundedConfidence >= 85 ? 3 : boundedConfidence >= 65 ? 2 : 1;
        int osPercent = boundedConfidence >= 85 ? Math.min(98, boundedConfidence + 3)
                : boundedConfidence >= 65 ? Math.min(84, boundedConfidence + 8)
                : Math.min(60, boundedConfidence + 20);
        String method = source == null || source.isBlank() ? "Advertised device hostname" : source;

        if (lower.contains("iphone")) {
            host.setOperatingSystem("iOS (iPhone)", osLevel,
                    "Apple iOS Mobile Device | Discovered via Hostname: " + name,
                    method);
            host.setDeviceType("Smartphone (iPhone)");
            host.setOsConfidencePercent(osPercent);
            host.addOsEvidence("• Apple iPhone device hostname signature (" + name + ")");
            matched = true;
        } else if (lower.contains("ipad")) {
            host.setOperatingSystem("iPadOS (Apple)", osLevel,
                    "Apple iPad Mobile Device | Discovered via Hostname: " + name,
                    method);
            host.setDeviceType("Tablet (iPad)");
            host.setOsConfidencePercent(osPercent);
            host.addOsEvidence("• Apple iPad device hostname signature (" + name + ")");
            matched = true;
        } else if (lower.contains("galaxy") || lower.contains("android") || lower.contains("pixel") ||
                lower.contains("redmi") || lower.contains("xiaomi") || lower.contains("oneplus") ||
                lower.contains("oppo") || lower.contains("vivo") || lower.contains("realme") || lower.contains("huawei") ||
                lower.contains("honor") || lower.contains("poco")) {
            host.setOperatingSystem("Android (Smartphone)", osLevel,
                    "Android Mobile Device | Discovered via Hostname: " + name,
                    method);
            host.setDeviceType("Smartphone (Android)");
            host.setOsConfidencePercent(osPercent);
            host.addOsEvidence("• Android device hostname signature (" + name + ")");
            matched = true;
        }

        boolean brandMatched = detectMobileBrandAndModel(host, null, name, null, null);
        return matched || brandMatched;
    }

    public void inspectMobileCloudEndpoints(CapturedPacket packet, HostStat host) {
        String info = packet.getInfo() != null ? packet.getInfo().toLowerCase(Locale.ROOT) : "";
        detectMobileBrandAndModel(host, null, null, null, info);

        // Microsoft Windows Update & Cloud Telemetry
        if (info.contains("events.data.microsoft.com") || info.contains("watson.telemetry.microsoft.com") ||
            info.contains("settings-win.data.microsoft.com") || info.contains("windowsupdate.com") ||
            info.contains("update.microsoft.com") || info.contains("slscr.update.microsoft.com") ||
            info.contains("time.windows.com")) {
            if (host.getOsConfidencePercent() < 95) {
                host.setOperatingSystem("Windows 11 / 10", 2,
                        "Microsoft Windows 11 / 10 Cloud Services | Detected via Windows Telemetry / Update Endpoint",
                        "Windows Telemetry Endpoint");
                host.setOsConfidencePercent(96);
                refineDeviceType(host, "Desktop / Laptop");
                host.addOsEvidence("• Observed Windows Update / Telemetry cloud endpoint: " + info);
            }
        }
        // Linux Distribution Repositories
        else if (info.contains("archive.ubuntu.com") || info.contains("security.ubuntu.com") || info.contains("motd.ubuntu.com")) {
            if (host.getOsConfidencePercent() < 95) {
                host.setOperatingSystem("Linux (Ubuntu)", 2,
                        "Ubuntu Linux Distribution | Detected via Canonical Repository Endpoint",
                        "Linux Repository Telemetry");
                host.setOsConfidencePercent(96);
                refineDeviceType(host, "Linux PC / Server");
                host.addOsEvidence("• Observed Ubuntu package repository endpoint: " + info);
            }
        } else if (info.contains("deb.debian.org")) {
            if (host.getOsConfidencePercent() < 95) {
                host.setOperatingSystem("Linux (Debian)", 2,
                        "Debian GNU/Linux | Detected via Debian Repository Endpoint",
                        "Linux Repository Telemetry");
                host.setOsConfidencePercent(96);
                refineDeviceType(host, "Linux PC / Server");
                host.addOsEvidence("• Observed Debian package repository endpoint: " + info);
            }
        } else if (info.contains("fedoraproject.org")) {
            if (host.getOsConfidencePercent() < 95) {
                host.setOperatingSystem("Linux (Fedora)", 2,
                        "Fedora Red Hat Linux | Detected via Fedora Repository Endpoint",
                        "Linux Repository Telemetry");
                host.setOsConfidencePercent(96);
                refineDeviceType(host, "Linux PC / Server");
                host.addOsEvidence("• Observed Fedora package repository endpoint: " + info);
            }
        } else if (info.contains("archlinux.org")) {
            if (host.getOsConfidencePercent() < 95) {
                host.setOperatingSystem("Linux (Arch)", 2,
                        "Arch Linux Distribution | Detected via Arch Linux Repository Endpoint",
                        "Linux Repository Telemetry");
                host.setOsConfidencePercent(96);
                refineDeviceType(host, "Linux PC / Server");
                host.addOsEvidence("• Observed Arch Linux package repository endpoint: " + info);
            }
        }
        // Android Google Mobile Services
        else if (info.contains("connectivitycheck.gstatic.com") || info.contains("mtalk.google.com") ||
            info.contains("android.clients.google.com") || info.contains("play.googleapis.com") ||
            info.contains("clients3.google.com/generate_204") || info.contains("connectivitycheck.android.com")) {
            if (host.getOsConfidencePercent() < 92) {
                host.setOperatingSystem("Android (Smartphone)", 2,
                        "Google Android Mobile Services Telemetry | Detected via Android Cloud Endpoint",
                        "Android Network Telemetry");
                host.setOsConfidencePercent(94);
                refineDeviceType(host, "Smartphone (Android)");
                host.addOsEvidence("• Observed Android connectivity check / Google Cloud endpoint: " + info);
            }
        }
        // Apple Captive Portal / APNs / iCloud
        else if (info.contains("captive.apple.com") || info.contains("push.apple.com") ||
                   info.contains("gsp-ssl.ls.apple.com") || info.contains("configuration.apple.com") ||
                   info.contains("courier.push.apple.com") || info.contains("weather-data.apple.com") ||
                   info.contains("gateway.icloud.com")) {
            if (host.getOsConfidencePercent() < 92) {
                host.setOperatingSystem("Apple iOS / macOS", 2,
                        "Apple services observed; traffic alone cannot distinguish iPhone, iPad, and Mac",
                        "Apple Push / Captive Portal Telemetry");
                host.setOsConfidencePercent(94);
                refineDeviceType(host, "Apple Device");
                host.addOsEvidence("• Observed Apple Captive Portal / APNs endpoint: " + info);
            }
        } else if (info.contains("samsungcloud.com") || info.contains("push.samsung.com") || info.contains("samsungosp.com")) {
            if (host.getOsConfidencePercent() < 92) {
                host.setOperatingSystem("Android (Samsung Galaxy)", 2,
                        "Samsung OneUI Android Stack | Detected via Samsung Cloud Services",
                        "Samsung Cloud Telemetry");
                host.setOsConfidencePercent(95);
                refineDeviceType(host, "Smartphone (Samsung Galaxy)");
                host.addOsEvidence("• Observed Samsung Cloud mobile endpoint: " + info);
            }
        } else if (info.contains("xiaomi.net") || info.contains("mi.com") || info.contains("miui.com")) {
            if (host.getOsConfidencePercent() < 92) {
                host.setOperatingSystem("Android (Xiaomi)", 2,
                        "Xiaomi HyperOS / MIUI Android Stack | Detected via Xiaomi Telemetry",
                        "Xiaomi Cloud Telemetry");
                host.setOsConfidencePercent(95);
                refineDeviceType(host, "Smartphone (Xiaomi)");
                host.addOsEvidence("• Observed Xiaomi mobile endpoint: " + info);
            }
        }
    }

    public void inspectEmbeddedWebServerAndRtsp(Packet raw, HostStat host) {
        if (raw == null || host == null || !raw.contains(TcpPacket.class)) return;
        TcpPacket tcp = raw.get(TcpPacket.class);
        if (tcp == null || tcp.getPayload() == null) return;
        byte[] data = tcp.getPayload().getRawData();
        if (data == null || data.length < 14) return;

        String ascii = new String(data, 0, Math.min(data.length, 1024), StandardCharsets.US_ASCII);
        String lower = ascii.toLowerCase(Locale.ROOT);

        // 1. RTSP Video Streaming Protocol (Port 554 / 8554 or RTSP Header)
        if (ascii.startsWith("RTSP/1.0") || ascii.startsWith("DESCRIBE rtsp:") || ascii.startsWith("SETUP rtsp:") || ascii.startsWith("PLAY rtsp:")) {
            host.setOperatingSystem("Embedded Linux (IP Camera)", 3,
                    "RTSP Real-Time Streaming Protocol active (IP Security Camera)",
                    "RTSP Protocol Inspection");
            host.setOsConfidencePercent(96);
            refineDeviceType(host, "IP Security Camera");
            host.addObservedService("RTSP Video Stream (554)");
            host.addOsEvidence("• RTSP Real-Time Streaming Protocol active (IP Camera Stream)");
            return;
        }

        // 2. HTTP Server: headers (Embedded web server on cameras, routers, and IoT)
        int serverIdx = lower.indexOf("server:");
        if (serverIdx != -1) {
            int end = ascii.indexOf("\r\n", serverIdx);
            if (end == -1) end = ascii.length();
            String server = ascii.substring(serverIdx + 7, end).trim();
            host.addOsEvidence("• HTTP Server Header: " + server);
            String serverLower = server.toLowerCase(Locale.ROOT);

            if (serverLower.contains("hikvision-webs") || serverLower.contains("dvrdvs-webs")) {
                host.setOperatingSystem("Embedded Linux (Hikvision Camera)", 3,
                        "Hikvision IP Camera / DVR Web Server | Server: " + server, "Camera Web Header");
                host.setOsConfidencePercent(98);
                refineDeviceType(host, "IP Security Camera (Hikvision)");
            } else if (serverLower.contains("dahua") || serverLower.contains("dvr")) {
                host.setOperatingSystem("Embedded Linux (Dahua Camera)", 3,
                        "Dahua IP Camera / NVR Web Server | Server: " + server, "Camera Web Header");
                host.setOsConfidencePercent(98);
                refineDeviceType(host, "IP Security Camera (Dahua)");
            } else if (serverLower.contains("uc-httpd") || serverLower.contains("app-webs") || serverLower.contains("netwave")) {
                host.setOperatingSystem("Embedded Linux (IP Camera)", 3,
                        "IP Camera Video Server | Server: " + server, "Camera Web Header");
                host.setOsConfidencePercent(95);
                refineDeviceType(host, "IP Security Camera");
            } else if (serverLower.contains("gsoap")) {
                host.setOperatingSystem("Embedded Linux (ONVIF Camera)", 3,
                        "ONVIF Camera SOAP Web Service | Server: " + server, "ONVIF Web Header");
                host.setOsConfidencePercent(95);
                refineDeviceType(host, "IP Security Camera (ONVIF)");
            } else if (serverLower.contains("boa") || serverLower.contains("micro_httpd") || serverLower.contains("mini web server")) {
                host.setOperatingSystem("Embedded network appliance", 1,
                        "Generic embedded web server; router, access point, camera, or IoT class remains unresolved | Server: " + server,
                        "Embedded Web Header");
                host.setOsConfidencePercent(68);
                if (host.getDeviceType().equals("Generic Device")) {
                    refineDeviceType(host, "Network Appliance");
                }
            } else if (serverLower.contains("live555")) {
                host.setOperatingSystem("Embedded Linux (Media/Camera Server)", 3,
                        "Live555 Streaming Media Server | Server: " + server, "Media Streaming Server");
                host.setOsConfidencePercent(95);
                refineDeviceType(host, "IP Security Camera / Media Server");
            }
        }
    }

    // =========================================================================
    // Specialized Mobile Brand, Model, and Commercial Identity Fingerprinting
    // =========================================================================
    public static boolean detectMobileBrandAndModel(HostStat host, String userAgent, String hostname, String macVendor, String cloudDomain) {
        if (host == null) return false;
        boolean detected = false;

        if (userAgent != null && !userAgent.isBlank()) {
            detected |= parseUserAgentForMobile(userAgent, host);
        }
        if (hostname != null && !hostname.isBlank() && !hostname.equals("-")) {
            detected |= parseHostnameForMobile(hostname, host);
        }
        if (macVendor != null && !macVendor.isBlank() && !macVendor.equals("Unknown")) {
            detected |= parseVendorForMobile(macVendor, host);
        }
        if (cloudDomain != null && !cloudDomain.isBlank()) {
            detected |= parseCloudDomainForMobile(cloudDomain, host);
        }

        return detected;
    }

    private static void applyMobileOsAndType(HostStat host, String defaultOs, String defaultType) {
        String curOs = host.getOperatingSystem();
        if (curOs == null || curOs.isEmpty() || curOs.equals("OS identification unavailable") || curOs.equals("Unknown") || curOs.equals("-")) {
            host.setOperatingSystem(defaultOs);
        }
        String curType = host.getDeviceType();
        if (curType == null || curType.isEmpty() || curType.equals("Generic Device") || curType.equals("Unknown") || curType.equals("-")) {
            host.setDeviceType(defaultType);
        }
    }

    private static boolean parseUserAgentForMobile(String ua, HostStat host) {
        String lower = ua.toLowerCase(Locale.ROOT);

        // Apple iOS
        if (lower.contains("iphone")) {
            host.setDeviceBrand("Apple");
            if (host.getDeviceModel().equals("-")) host.setDeviceModel("iPhone");
            applyMobileOsAndType(host, "iOS (Apple)", "Mobile Device");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Detected Apple iPhone via HTTP User-Agent");
            return true;
        } else if (lower.contains("ipad")) {
            host.setDeviceBrand("Apple");
            if (host.getDeviceModel().equals("-")) host.setDeviceModel("iPad");
            applyMobileOsAndType(host, "iPadOS (Apple)", "Mobile Device");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Detected Apple iPad via HTTP User-Agent");
            return true;
        }

        if (!lower.contains("android")) return false;

        String modelToken = "";
        try {
            int androidIdx = lower.indexOf("android");
            if (androidIdx != -1) {
                int semi = ua.indexOf(';', androidIdx);
                if (semi != -1) {
                    int buildIdx = ua.indexOf("Build/", semi);
                    int closeParen = ua.indexOf(')', semi);
                    int end = (buildIdx != -1) ? buildIdx : closeParen;
                    if (end != -1 && end > semi) {
                        String candidate = ua.substring(semi + 1, end).trim();
                        if (candidate.contains(";")) {
                            candidate = candidate.substring(candidate.lastIndexOf(';') + 1).trim();
                        }
                        modelToken = candidate;
                    }
                }
            }
        } catch (Exception ignored) {}

        String checkToken = modelToken.isEmpty() ? ua : modelToken;
        String tokenUpper = checkToken.toUpperCase(Locale.ROOT);

        // Samsung Galaxy
        if (tokenUpper.contains("SM-") || tokenUpper.contains("GALAXY") || tokenUpper.contains("SAMSUNG")) {
            host.setDeviceBrand("Samsung");
            String friendlyModel = mapSamsungModel(tokenUpper);
            host.setDeviceModel(friendlyModel);
            applyMobileOsAndType(host, "Android", "Mobile Device");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Detected Samsung Galaxy model from User-Agent: " + friendlyModel);
            return true;
        }

        // Google Pixel
        if (tokenUpper.contains("PIXEL")) {
            host.setDeviceBrand("Google");
            String pixelModel = "Pixel Smartphone";
            if (tokenUpper.contains("PIXEL 8 PRO")) pixelModel = "Pixel 8 Pro";
            else if (tokenUpper.contains("PIXEL 8A")) pixelModel = "Pixel 8a";
            else if (tokenUpper.contains("PIXEL 8")) pixelModel = "Pixel 8";
            else if (tokenUpper.contains("PIXEL 7 PRO")) pixelModel = "Pixel 7 Pro";
            else if (tokenUpper.contains("PIXEL 7A")) pixelModel = "Pixel 7a";
            else if (tokenUpper.contains("PIXEL 7")) pixelModel = "Pixel 7";
            else if (tokenUpper.contains("PIXEL 6 PRO")) pixelModel = "Pixel 6 Pro";
            else if (tokenUpper.contains("PIXEL 6A")) pixelModel = "Pixel 6a";
            else if (tokenUpper.contains("PIXEL 6")) pixelModel = "Pixel 6";
            host.setDeviceModel(pixelModel);
            applyMobileOsAndType(host, "Android", "Mobile Device");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Detected Google Pixel model from User-Agent: " + pixelModel);
            return true;
        }

        // Xiaomi / Redmi / POCO
        if (tokenUpper.contains("REDMI") || tokenUpper.contains("POCO") || tokenUpper.contains("XIAOMI") ||
            tokenUpper.contains("MI ") || tokenUpper.matches(".*\\b(2[1-4][0-9]{5}[A-Z]|M2[0-9]{7}[A-Z])\\b.*")) {
            host.setDeviceBrand("Xiaomi");
            String xiaomiModel = "Xiaomi Smartphone";
            if (tokenUpper.contains("REDMI")) xiaomiModel = "Redmi " + extractSubModel(tokenUpper, "REDMI");
            else if (tokenUpper.contains("POCO")) xiaomiModel = "POCO " + extractSubModel(tokenUpper, "POCO");
            else if (!modelToken.isEmpty()) xiaomiModel = modelToken;
            host.setDeviceModel(xiaomiModel);
            applyMobileOsAndType(host, "Android", "Mobile Device");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Detected Xiaomi/Redmi model from User-Agent: " + xiaomiModel);
            return true;
        }

        // OnePlus
        if (tokenUpper.contains("ONEPLUS") || tokenUpper.matches(".*\\b(CPH2[0-9]{3}|NE22[0-9]{2}|IN20[0-9]{2}|KB20[0-9]{2})\\b.*")) {
            host.setDeviceBrand("OnePlus");
            String opModel = mapOnePlusModel(tokenUpper);
            host.setDeviceModel(opModel);
            applyMobileOsAndType(host, "Android", "Mobile Device");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Detected OnePlus model from User-Agent: " + opModel);
            return true;
        }

        // Vivo / iQOO
        if (tokenUpper.contains("VIVO") || tokenUpper.contains("IQOO") || tokenUpper.matches(".*\\bV2[0-9]{3}[A-Z]?\\b.*")) {
            host.setDeviceBrand("Vivo");
            String vModel = tokenUpper.contains("IQOO") ? "iQOO Smartphone" : "vivo Smartphone";
            if (!modelToken.isEmpty()) vModel = modelToken;
            host.setDeviceModel(vModel);
            applyMobileOsAndType(host, "Android", "Mobile Device");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Detected Vivo/iQOO model from User-Agent: " + vModel);
            return true;
        }

        // Oppo
        if (tokenUpper.contains("OPPO") || tokenUpper.contains("RENO") || tokenUpper.contains("FIND")) {
            host.setDeviceBrand("Oppo");
            String oppoModel = !modelToken.isEmpty() ? modelToken : "OPPO Smartphone";
            host.setDeviceModel(oppoModel);
            applyMobileOsAndType(host, "Android", "Mobile Device");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Detected OPPO model from User-Agent: " + oppoModel);
            return true;
        }

        // Realme
        if (tokenUpper.contains("REALME") || tokenUpper.matches(".*\\bRMX[0-9]{4}\\b.*")) {
            host.setDeviceBrand("Realme");
            String realmeModel = !modelToken.isEmpty() ? modelToken : "Realme Smartphone";
            host.setDeviceModel(realmeModel);
            applyMobileOsAndType(host, "Android", "Mobile Device");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Detected Realme model from User-Agent: " + realmeModel);
            return true;
        }

        // Motorola
        if (tokenUpper.contains("MOTO") || tokenUpper.contains("MOTOROLA")) {
            host.setDeviceBrand("Motorola");
            String motoModel = !modelToken.isEmpty() ? modelToken : "Moto Smartphone";
            host.setDeviceModel(motoModel);
            applyMobileOsAndType(host, "Android", "Mobile Device");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Detected Motorola model from User-Agent: " + motoModel);
            return true;
        }

        if (!modelToken.isEmpty() && modelToken.length() < 30) {
            host.setDeviceModel(modelToken);
            applyMobileOsAndType(host, "Android", "Mobile Device");
            host.setOsConfidencePercent(96);
            return true;
        }

        return false;
    }

    private static String mapSamsungModel(String token) {
        if (token.contains("SM-S928")) return "Galaxy S24 Ultra";
        if (token.contains("SM-S926")) return "Galaxy S24+";
        if (token.contains("SM-S921")) return "Galaxy S24";
        if (token.contains("SM-S918")) return "Galaxy S23 Ultra";
        if (token.contains("SM-S916")) return "Galaxy S23+";
        if (token.contains("SM-S911")) return "Galaxy S23";
        if (token.contains("SM-S908")) return "Galaxy S22 Ultra";
        if (token.contains("SM-S906")) return "Galaxy S22+";
        if (token.contains("SM-S901")) return "Galaxy S22";
        if (token.contains("SM-G998")) return "Galaxy S21 Ultra";
        if (token.contains("SM-G996")) return "Galaxy S21+";
        if (token.contains("SM-G991")) return "Galaxy S21";
        if (token.contains("SM-F946")) return "Galaxy Z Fold 5";
        if (token.contains("SM-F731")) return "Galaxy Z Flip 5";
        if (token.contains("SM-F936")) return "Galaxy Z Fold 4";
        if (token.contains("SM-F721")) return "Galaxy Z Flip 4";
        if (token.contains("SM-A546")) return "Galaxy A54 5G";
        if (token.contains("SM-A536")) return "Galaxy A53 5G";
        if (token.contains("SM-A528") || token.contains("SM-A525")) return "Galaxy A52";
        if (token.contains("SM-A346")) return "Galaxy A34 5G";
        if (token.contains("SM-A156")) return "Galaxy A15 5G";
        if (token.contains("SM-A146")) return "Galaxy A14 5G";
        if (token.contains("SM-S")) return "Galaxy S Series";
        if (token.contains("SM-A")) return "Galaxy A Series";
        if (token.contains("SM-M")) return "Galaxy M Series";
        if (token.contains("SM-F")) return "Galaxy Z Fold/Flip";
        return token.replaceAll(".*(SM-[A-Z0-9]+).*", "$1");
    }

    private static String mapOnePlusModel(String token) {
        if (token.contains("CPH2449") || token.contains("CPH2451")) return "OnePlus 11";
        if (token.contains("CPH2415") || token.contains("CPH2417")) return "OnePlus 10T";
        if (token.contains("NE2210") || token.contains("NE2211")) return "OnePlus 10 Pro";
        if (token.contains("KB2001") || token.contains("KB2000")) return "OnePlus 8T";
        if (token.contains("IN2011") || token.contains("IN2010")) return "OnePlus 8";
        if (token.contains("CPH2491") || token.contains("CPH2493")) return "OnePlus Nord CE 3";
        return "OnePlus Smartphone";
    }

    private static String extractSubModel(String text, String prefix) {
        try {
            int idx = text.indexOf(prefix);
            if (idx != -1) {
                String sub = text.substring(idx + prefix.length()).trim();
                String[] parts = sub.split("[\\s,;\\)/]+");
                if (parts.length > 0 && !parts[0].isBlank()) {
                    return (parts.length > 1 ? parts[0] + " " + parts[1] : parts[0]).trim();
                }
            }
        } catch (Exception ignored) {}
        return "";
    }

    private static boolean parseHostnameForMobile(String name, HostStat host) {
        String clean = name.trim();
        String lower = clean.toLowerCase(Locale.ROOT);

        // Apple iPhone / iPad
        if (lower.contains("iphone")) {
            host.setDeviceBrand("Apple");
            String model = clean.replace("-", " ");
            host.setDeviceModel(model.contains("iPhone") ? model : "Apple iPhone");
            applyMobileOsAndType(host, "iOS (iPhone)", "Smartphone (iPhone)");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Hostname indicates Apple iPhone: " + name);
            return true;
        } else if (lower.contains("ipad")) {
            host.setDeviceBrand("Apple");
            host.setDeviceModel("Apple iPad");
            applyMobileOsAndType(host, "iPadOS (Apple)", "Tablet (iPad)");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Hostname indicates Apple iPad: " + name);
            return true;
        }

        // Samsung Galaxy
        if (lower.contains("galaxy") || lower.startsWith("sm-") || lower.contains("samsung")) {
            host.setDeviceBrand("Samsung");
            String model = clean.replace("-", " ");
            if (lower.startsWith("sm-")) {
                model = mapSamsungModel(clean.toUpperCase(Locale.ROOT));
            }
            host.setDeviceModel(model);
            applyMobileOsAndType(host, "Android (Smartphone)", "Smartphone (Android)");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Hostname indicates Samsung Galaxy smartphone: " + name);
            return true;
        }

        // Xiaomi / Redmi / POCO
        if (lower.contains("redmi") || lower.contains("poco") || lower.contains("xiaomi")) {
            host.setDeviceBrand("Xiaomi");
            String model = clean.replace("-", " ");
            host.setDeviceModel(model);
            applyMobileOsAndType(host, "Android (Smartphone)", "Smartphone (Android)");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Hostname indicates Xiaomi/Redmi smartphone: " + name);
            return true;
        }

        // OnePlus
        if (lower.contains("oneplus")) {
            host.setDeviceBrand("OnePlus");
            String model = clean.replace("-", " ");
            host.setDeviceModel(model);
            applyMobileOsAndType(host, "Android (Smartphone)", "Smartphone (Android)");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Hostname indicates OnePlus smartphone: " + name);
            return true;
        }

        // Vivo / iQOO
        if (lower.contains("vivo") || lower.contains("iqoo")) {
            host.setDeviceBrand("Vivo");
            String model = clean.replace("-", " ");
            host.setDeviceModel(model);
            applyMobileOsAndType(host, "Android (Smartphone)", "Smartphone (Android)");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Hostname indicates Vivo/iQOO smartphone: " + name);
            return true;
        }

        // Oppo
        if (lower.contains("oppo") || lower.contains("reno")) {
            host.setDeviceBrand("Oppo");
            String model = clean.replace("-", " ");
            host.setDeviceModel(model);
            applyMobileOsAndType(host, "Android (Smartphone)", "Smartphone (Android)");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Hostname indicates OPPO smartphone: " + name);
            return true;
        }

        // Realme
        if (lower.contains("realme")) {
            host.setDeviceBrand("Realme");
            String model = clean.replace("-", " ");
            host.setDeviceModel(model);
            applyMobileOsAndType(host, "Android (Smartphone)", "Smartphone (Android)");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Hostname indicates Realme smartphone: " + name);
            return true;
        }

        // Google Pixel
        if (lower.contains("pixel")) {
            host.setDeviceBrand("Google");
            String model = clean.replace("-", " ");
            host.setDeviceModel(model);
            applyMobileOsAndType(host, "Android (Smartphone)", "Smartphone (Android)");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Hostname indicates Google Pixel smartphone: " + name);
            return true;
        }

        // Motorola
        if (lower.contains("motorola") || lower.startsWith("moto-")) {
            host.setDeviceBrand("Motorola");
            String model = clean.replace("-", " ");
            host.setDeviceModel(model);
            applyMobileOsAndType(host, "Android (Smartphone)", "Smartphone (Android)");
            host.setOsConfidencePercent(98);
            host.addOsEvidence("• Hostname indicates Motorola smartphone: " + name);
            return true;
        }

        // Generic Android hostnames
        if (lower.startsWith("android-") || lower.contains("android")) {
            if (host.getDeviceBrand().equals("-")) host.setDeviceBrand("Android");
            if (host.getDeviceModel().equals("-")) host.setDeviceModel("Smartphone");
            applyMobileOsAndType(host, "Android (Smartphone)", "Smartphone (Android)");
            host.setOsConfidencePercent(96);
            host.setDeviceType("Smartphone (Android)");
            host.addOsEvidence("• Hostname indicates Android Device: " + name);
            return true;
        }

        return false;
    }

    private static boolean parseVendorForMobile(String vendor, HostStat host) {
        if (vendor == null) return false;
        String lower = vendor.toLowerCase(Locale.ROOT);
        if (lower.contains("samsung")) {
            host.setDeviceBrand("Samsung");
            if (host.getDeviceModel().equals("-")) host.setDeviceModel("Galaxy Smartphone");
            if (host.getDeviceType().equals("Generic Device")) host.setDeviceType("Smartphone (Samsung)");
            return true;
        } else if (lower.contains("xiaomi")) {
            host.setDeviceBrand("Xiaomi");
            if (host.getDeviceModel().equals("-")) host.setDeviceModel("Redmi / Xiaomi Smartphone");
            if (host.getDeviceType().equals("Generic Device")) host.setDeviceType("Smartphone (Xiaomi)");
            return true;
        } else if (lower.contains("apple")) {
            host.setDeviceBrand("Apple");
            if (host.getDeviceModel().equals("-")) host.setDeviceModel("Apple Device");
            return true;
        } else if (lower.contains("oneplus")) {
            host.setDeviceBrand("OnePlus");
            if (host.getDeviceModel().equals("-")) host.setDeviceModel("OnePlus Smartphone");
            if (host.getDeviceType().equals("Generic Device")) host.setDeviceType("Smartphone (OnePlus)");
            return true;
        } else if (lower.contains("oppo")) {
            host.setDeviceBrand("Oppo");
            if (host.getDeviceModel().equals("-")) host.setDeviceModel("OPPO Smartphone");
            if (host.getDeviceType().equals("Generic Device")) host.setDeviceType("Smartphone (Oppo)");
            return true;
        } else if (lower.contains("vivo")) {
            host.setDeviceBrand("Vivo");
            if (host.getDeviceModel().equals("-")) host.setDeviceModel("Vivo / iQOO Smartphone");
            if (host.getDeviceType().equals("Generic Device")) host.setDeviceType("Smartphone (Vivo)");
            return true;
        } else if (lower.contains("realme")) {
            host.setDeviceBrand("Realme");
            if (host.getDeviceModel().equals("-")) host.setDeviceModel("Realme Smartphone");
            if (host.getDeviceType().equals("Generic Device")) host.setDeviceType("Smartphone (Realme)");
            return true;
        } else if (lower.contains("motorola")) {
            host.setDeviceBrand("Motorola");
            if (host.getDeviceModel().equals("-")) host.setDeviceModel("Moto Smartphone");
            if (host.getDeviceType().equals("Generic Device")) host.setDeviceType("Smartphone (Motorola)");
            return true;
        } else if (lower.contains("pixel") || lower.contains("google")) {
            host.setDeviceBrand("Google");
            if (host.getDeviceModel().equals("-")) host.setDeviceModel("Pixel Device");
            if (host.getDeviceType().equals("Generic Device")) host.setDeviceType("Smartphone (Google Pixel)");
            return true;
        }
        return false;
    }

    private static boolean parseCloudDomainForMobile(String domain, HostStat host) {
        if (domain == null) return false;
        String lower = domain.toLowerCase(Locale.ROOT);
        if (lower.contains("samsungcloud.com") || lower.contains("sec.samsung.net") || lower.contains("samsungosp.com")) {
            host.setDeviceBrand("Samsung");
            if (host.getDeviceModel().equals("-")) host.setDeviceModel("Galaxy Smartphone");
            host.setOperatingSystem("Android (Samsung Galaxy)", 2, "Samsung OneUI Cloud Services active", "Samsung Cloud Telemetry");
            host.setOsConfidencePercent(95);
            host.setDeviceType("Smartphone (Samsung Galaxy)");
            return true;
        } else if (lower.contains("mi.com") || lower.contains("miui.com") || lower.contains("xiaomi.net")) {
            host.setDeviceBrand("Xiaomi");
            if (host.getDeviceModel().equals("-")) host.setDeviceModel("Redmi / Xiaomi Smartphone");
            host.setOperatingSystem("Android (Xiaomi HyperOS / MIUI)", 2, "Xiaomi HyperOS / MIUI Cloud Telemetry active", "Xiaomi Cloud Telemetry");
            host.setOsConfidencePercent(95);
            host.setDeviceType("Smartphone (Xiaomi)");
            return true;
        } else if (lower.contains("heytapmobile.com") || lower.contains("oppomobile.com") || lower.contains("oneplus.com")) {
            host.setDeviceBrand("OnePlus / Oppo");
            if (host.getDeviceModel().equals("-")) host.setDeviceModel("ColorOS / OxygenOS Smartphone");
            host.setOperatingSystem("Android (Oppo / OnePlus)", 2, "HeyTap / ColorOS Cloud Telemetry active", "Oppo Cloud Telemetry");
            host.setOsConfidencePercent(95);
            host.setDeviceType("Smartphone (Oppo / OnePlus)");
            return true;
        } else if (lower.contains("vivoglobal.com") || lower.contains("vivo.com") || lower.contains("iqoo.com")) {
            host.setDeviceBrand("Vivo");
            if (host.getDeviceModel().equals("-")) host.setDeviceModel("Vivo / iQOO Smartphone");
            host.setOperatingSystem("Android (Vivo / iQOO)", 2, "Vivo Global Cloud Telemetry active", "Vivo Cloud Telemetry");
            host.setOsConfidencePercent(95);
            host.setDeviceType("Smartphone (Vivo)");
            return true;
        } else if (lower.contains("realme.com")) {
            host.setDeviceBrand("Realme");
            if (host.getDeviceModel().equals("-")) host.setDeviceModel("Realme Smartphone");
            host.setOperatingSystem("Android (Realme)", 2, "Realme Cloud Telemetry active", "Realme Cloud Telemetry");
            host.setOsConfidencePercent(95);
            host.setDeviceType("Smartphone (Realme)");
            return true;
        }
        return false;
    }
}
