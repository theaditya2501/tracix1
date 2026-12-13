package com.tracix.parser;

import com.tracix.analytics.app.AppInfo;
import com.tracix.analytics.app.ApplicationClassifier;
import com.tracix.parser.inspector.TLSInspector;
import org.pcap4j.packet.*;

public class PacketParser {

    /**
     * True when the TCP payload starts with a TLS record header: content type
     * 20-23 (change_cipher_spec, alert, handshake, application_data) followed by
     * protocol version 3.0-3.4. Plain-text protocols never start with these bytes.
     */
    static boolean looksLikeTlsRecord(TcpPacket tcp) {
        if (tcp == null || tcp.getPayload() == null || tcp.getPayload().length() < 5) return false;
        byte[] data = tcp.getPayload().getRawData();
        int type = data[0] & 0xFF;
        return type >= 20 && type <= 23 && data[1] == 3 && (data[2] & 0xFF) <= 4;
    }

    public static String getProtocol(Packet packet) {
        if (packet == null) return "Unknown";

        if (packet.contains(UdpPacket.class)) {
            UdpPacket udp = packet.get(UdpPacket.class);
            if (udp != null && udp.getHeader() != null) {
                int srcPort = udp.getHeader().getSrcPort().valueAsInt();
                int dstPort = udp.getHeader().getDstPort().valueAsInt();

                // Item 21: Enhanced network protocol detection
                if (srcPort == 443 || dstPort == 443) return "QUIC";
                if (srcPort == 53 || dstPort == 53) return "DNS";
                if (srcPort == 67 || dstPort == 67 || srcPort == 68 || dstPort == 68) return "DHCP";
                if (srcPort == 123 || dstPort == 123) return "NTP";
                if (srcPort == 5353 || dstPort == 5353) return "mDNS";
                if (srcPort == 5355 || dstPort == 5355) return "LLMNR";
                if (srcPort == 1900 || dstPort == 1900) return "SSDP";
                if (srcPort == 3478 || dstPort == 3478 || srcPort == 5349 || dstPort == 5349) return "STUN";
                if (srcPort == 51820 || dstPort == 51820) return "WireGuard";
                if (srcPort == 1194 || dstPort == 1194) return "OpenVPN";

                return "UDP";
            }
        }

        if (packet.contains(TcpPacket.class)) {
            TcpPacket tcp = packet.get(TcpPacket.class);
            if (tcp != null && tcp.getHeader() != null) {
                int srcPort = tcp.getHeader().getSrcPort().valueAsInt();
                int dstPort = tcp.getHeader().getDstPort().valueAsInt();

                if (srcPort == 443 || dstPort == 443) return "HTTPS";
                // TLS on any other port (8443, 853, custom services, even 80) is
                // recognised from its record header rather than the port number.
                if (looksLikeTlsRecord(tcp)) return "TLS";
                if (srcPort == 80 || dstPort == 80) return "HTTP";
                if (srcPort == 22 || dstPort == 22) return "SSH";
                if (srcPort == 445 || dstPort == 445) return "SMB";
                if (srcPort == 3389 || dstPort == 3389) return "RDP";
                if (srcPort == 1194 || dstPort == 1194) return "OpenVPN";

                return "TCP";
            }
        }

        if (packet.contains(IcmpV4CommonPacket.class) || packet.contains(IcmpV6CommonPacket.class))
            return "ICMP";

        if (packet.contains(ArpPacket.class))
            return "ARP";

        if (packet.contains(IpV6Packet.class))
            return "IPv6";

        if (packet.contains(IpV4Packet.class))
            return "IPv4";

        return "Unknown";
    }

    public static String getSource(Packet packet) {
        if (packet == null) return "-";
        IpV4Packet ipv4 = packet.get(IpV4Packet.class);
        if (ipv4 != null && ipv4.getHeader() != null) {
            return ipv4.getHeader().getSrcAddr().getHostAddress();
        }

        IpV6Packet ipv6 = packet.get(IpV6Packet.class);
        if (ipv6 != null && ipv6.getHeader() != null) {
            return ipv6.getHeader().getSrcAddr().getHostAddress();
        }

        if (packet.contains(ArpPacket.class)) {
            ArpPacket arp = packet.get(ArpPacket.class);
            if (arp != null && arp.getHeader() != null && arp.getHeader().getSrcProtocolAddr() != null) {
                return arp.getHeader().getSrcProtocolAddr().getHostAddress();
            }
        }

        return "-";
    }

    public static String getDestination(Packet packet) {
        if (packet == null) return "-";
        IpV4Packet ipv4 = packet.get(IpV4Packet.class);
        if (ipv4 != null && ipv4.getHeader() != null) {
            return ipv4.getHeader().getDstAddr().getHostAddress();
        }

        IpV6Packet ipv6 = packet.get(IpV6Packet.class);
        if (ipv6 != null && ipv6.getHeader() != null) {
            return ipv6.getHeader().getDstAddr().getHostAddress();
        }

        if (packet.contains(ArpPacket.class)) {
            ArpPacket arp = packet.get(ArpPacket.class);
            if (arp != null && arp.getHeader() != null && arp.getHeader().getDstProtocolAddr() != null) {
                return arp.getHeader().getDstProtocolAddr().getHostAddress();
            }
        }

        return "-";
    }

    public static String getSourcePort(Packet packet) {
        if (packet == null) return "-";
        if (packet.contains(TcpPacket.class)) {
            TcpPacket tcp = packet.get(TcpPacket.class);
            if (tcp != null && tcp.getHeader() != null) {
                return String.valueOf(tcp.getHeader().getSrcPort().valueAsInt());
            }
        }

        if (packet.contains(UdpPacket.class)) {
            UdpPacket udp = packet.get(UdpPacket.class);
            if (udp != null && udp.getHeader() != null) {
                return String.valueOf(udp.getHeader().getSrcPort().valueAsInt());
            }
        }

        return "-";
    }

    public static String getDestinationPort(Packet packet) {
        if (packet == null) return "-";
        if (packet.contains(TcpPacket.class)) {
            TcpPacket tcp = packet.get(TcpPacket.class);
            if (tcp != null && tcp.getHeader() != null) {
                return String.valueOf(tcp.getHeader().getDstPort().valueAsInt());
            }
        }

        if (packet.contains(UdpPacket.class)) {
            UdpPacket udp = packet.get(UdpPacket.class);
            if (udp != null && udp.getHeader() != null) {
                return String.valueOf(udp.getHeader().getDstPort().valueAsInt());
            }
        }

        return "-";
    }

    public static String getTcpFlags(Packet packet) {
        if (packet == null || !packet.contains(TcpPacket.class)) {
            return "";
        }

        TcpPacket tcp = packet.get(TcpPacket.class);
        if (tcp == null || tcp.getHeader() == null) return "";

        StringBuilder flags = new StringBuilder();

        if (tcp.getHeader().getSyn()) flags.append("SYN, ");
        if (tcp.getHeader().getAck()) flags.append("ACK, ");
        if (tcp.getHeader().getFin()) flags.append("FIN, ");
        if (tcp.getHeader().getRst()) flags.append("RST, ");
        if (tcp.getHeader().getPsh()) flags.append("PSH, ");
        if (tcp.getHeader().getUrg()) flags.append("URG, ");

        if (flags.length() > 2) {
            flags.setLength(flags.length() - 2); // Remove last ", "
        }

        return flags.toString();
    }

    public static String getInfo(Packet packet) {
        if (packet == null) return "-";
        String protocol = getProtocol(packet);

        switch (protocol) {
            case "HTTPS":
            case "TLS":
            case "TCP": {
                if (packet.contains(TcpPacket.class)) {
                    TcpPacket tcp = packet.get(TcpPacket.class);
                    if (tcp != null && tcp.getPayload() != null) {
                        byte[] data = tcp.getPayload().getRawData();
                        if (data != null && data.length > 44 && (data[0] & 0xFF) == 22 && (data[5] & 0xFF) == 1) {
                            try {
                                TLSInspector.TlsClientHelloInfo hello = TLSInspector.parseClientHello(data);
                                if (hello != null && hello.getSni() != null && !hello.getSni().isBlank()) {
                                    AppInfo app = ApplicationClassifier.classifyDomain(hello.getSni());
                                    String appSuffix = (app != null) ? " (" + app.getName() + ")" : "";
                                    return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [TLS ClientHello: " + hello.getSni() + "]" + appSuffix;
                                }
                            } catch (Exception ignored) {}
                        }
                    }
                }
                if ("HTTPS".equals(protocol) || "TLS".equals(protocol)) {
                    return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [TLS Encrypted Application Data]";
                }
                return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [" + getTcpFlags(packet) + "]";
            }
            case "HTTP": {
                if (packet.contains(TcpPacket.class)) {
                    TcpPacket tcp = packet.get(TcpPacket.class);
                    if (tcp != null && tcp.getPayload() != null) {
                        byte[] data = tcp.getPayload().getRawData();
                        if (data != null && data.length > 16) {
                            String ascii = new String(data, 0, Math.min(data.length, 512), java.nio.charset.StandardCharsets.US_ASCII);
                            int hostIdx = ascii.indexOf("Host: ");
                            if (hostIdx == -1) hostIdx = ascii.indexOf("host: ");
                            if (hostIdx != -1) {
                                int end = ascii.indexOf("\r\n", hostIdx);
                                if (end != -1) {
                                    String host = ascii.substring(hostIdx + 6, end).trim();
                                    int colon = host.indexOf(':');
                                    if (colon != -1) host = host.substring(0, colon);
                                    AppInfo app = ApplicationClassifier.classifyDomain(host);
                                    String appSuffix = (app != null) ? " (" + app.getName() + ")" : "";
                                    return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [HTTP Host: " + host + "]" + appSuffix;
                                }
                            }
                        }
                    }
                }
                return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [Cleartext HTTP Payload]";
            }
            case "DNS": {
                if (packet.contains(UdpPacket.class)) {
                    UdpPacket udp = packet.get(UdpPacket.class);
                    if (udp != null && udp.getPayload() != null) {
                        byte[] data = udp.getPayload().getRawData();
                        if (data != null && data.length > 12) {
                            int offset = 12;
                            StringBuilder qname = new StringBuilder();
                            while (offset < data.length) {
                                int len = data[offset] & 0xFF;
                                if (len == 0) break;
                                offset++;
                                if (offset + len > data.length) break;
                                if (qname.length() > 0) qname.append(".");
                                qname.append(new String(data, offset, len, java.nio.charset.StandardCharsets.UTF_8));
                                offset += len;
                            }
                            String query = qname.toString().trim();
                            if (!query.isBlank()) {
                                AppInfo app = ApplicationClassifier.classifyDomain(query);
                                String appSuffix = (app != null) ? " (" + app.getName() + ")" : "";
                                return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [DNS Query: " + query + "]" + appSuffix;
                            }
                        }
                    }
                }
                return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [DNS Query/Response]";
            }
            case "QUIC": {
                if (packet.contains(UdpPacket.class)) {
                    UdpPacket udp = packet.get(UdpPacket.class);
                    if (udp != null && udp.getPayload() != null) {
                        byte[] data = udp.getPayload().getRawData();
                        if (data != null && data.length > 50) {
                            String ascii = new String(data, java.nio.charset.StandardCharsets.ISO_8859_1);
                            if (ascii.contains("youtube.com") || ascii.contains("googlevideo.com")) {
                                return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [QUIC / HTTP3: YouTube Stream] (YouTube)";
                            }
                        }
                    }
                }
                return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [QUIC/HTTP3 Initial/Data]";
            }
            case "UDP":
                return getSourcePort(packet) + " → " + getDestinationPort(packet) + " Len=" + packet.length();
            case "DHCP":
                return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [DHCP Request/Offer]";
            case "NTP":
                return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [NTP Time Sync]";
            case "mDNS":
                return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [mDNS Multicast Query]";
            case "LLMNR":
                return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [LLMNR Link-Local Name Query]";
            case "SSDP":
                return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [SSDP UPnP Discovery]";
            case "SMB":
                return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [SMB File Share/RPC]";
            case "RDP":
                return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [RDP Remote Desktop Session]";
            case "WireGuard":
                return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [WireGuard Encrypted Tunnel]";
            case "OpenVPN":
                return getSourcePort(packet) + " → " + getDestinationPort(packet) + " [OpenVPN Tunnel]";
            case "ARP":
                return "ARP Request/Reply Frame";
            case "ICMP":
                return "ICMP Control Message (Ping/Echo/Unreachable)";
            default:
                return protocol + " Packet (" + packet.length() + " bytes)";
        }
    }
}