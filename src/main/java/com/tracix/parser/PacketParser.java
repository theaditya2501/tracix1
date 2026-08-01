package com.tracix.parser;

import org.pcap4j.packet.*;

public class PacketParser {

    public static String getProtocol(Packet packet) {

        if (packet.contains(UdpPacket.class)) {

            UdpPacket udp = packet.get(UdpPacket.class);

            int srcPort = udp.getHeader().getSrcPort().valueAsInt();
            int dstPort = udp.getHeader().getDstPort().valueAsInt();

            if (srcPort == 53 || dstPort == 53)
                return "DNS";

            if (srcPort == 67 || dstPort == 67
                    || srcPort == 68 || dstPort == 68)
                return "DHCP";

            return "UDP";
        }

        if (packet.contains(TcpPacket.class)) {

            TcpPacket tcp = packet.get(TcpPacket.class);

            int srcPort = tcp.getHeader().getSrcPort().valueAsInt();
            int dstPort = tcp.getHeader().getDstPort().valueAsInt();

            if (srcPort == 80 || dstPort == 80)
                return "HTTP";

            if (srcPort == 443 || dstPort == 443)
                return "HTTPS";

            if (srcPort == 22 || dstPort == 22)
                return "SSH";

            return "TCP";
        }

        if (packet.contains(IcmpV4CommonPacket.class))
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

        IpV4Packet ipv4 = packet.get(IpV4Packet.class);

        if (ipv4 != null) {
            return ipv4.getHeader().getSrcAddr().getHostAddress();
        }

        IpV6Packet ipv6 = packet.get(IpV6Packet.class);

        if (ipv6 != null) {
            return ipv6.getHeader().getSrcAddr().getHostAddress();
        }

        return "-";
    }

    public static String getDestination(Packet packet) {

        IpV4Packet ipv4 = packet.get(IpV4Packet.class);

        if (ipv4 != null) {
            return ipv4.getHeader().getDstAddr().getHostAddress();
        }

        IpV6Packet ipv6 = packet.get(IpV6Packet.class);

        if (ipv6 != null) {
            return ipv6.getHeader().getDstAddr().getHostAddress();
        }

        return "-";
    }

    public static String getSourcePort(Packet packet) {

        if (packet.contains(TcpPacket.class)) {

            TcpPacket tcp = packet.get(TcpPacket.class);

            return String.valueOf(
                    tcp.getHeader().getSrcPort().valueAsInt()
            );
        }

        if (packet.contains(UdpPacket.class)) {

            UdpPacket udp = packet.get(UdpPacket.class);

            return String.valueOf(
                    udp.getHeader().getSrcPort().valueAsInt()
            );
        }

        return "-";
    }
    public static String getTcpFlags(Packet packet) {

        if (!packet.contains(TcpPacket.class)) {
            return "";
        }

        TcpPacket tcp = packet.get(TcpPacket.class);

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

        String protocol = getProtocol(packet);

        switch (protocol) {

            case "TCP":
                return getSourcePort(packet)
                        + " → "
                        + getDestinationPort(packet)
                        + " [" + getTcpFlags(packet) + "]";

            case "UDP":
                return getSourcePort(packet)
                        + " → "
                        + getDestinationPort(packet);

            case "HTTP":
                return "HTTP Data";

            case "HTTPS":
                return "HTTPS Data";

            case "DNS":
                return "DNS Query";

            case "ARP":
                return "ARP Packet";

            case "ICMP":
                return "ICMP Packet";

            default:
                return "-";
        }
    }

    public static String getDestinationPort(Packet packet) {

        if (packet.contains(TcpPacket.class)) {

            TcpPacket tcp = packet.get(TcpPacket.class);

            return String.valueOf(
                    tcp.getHeader().getDstPort().valueAsInt()
            );
        }

        if (packet.contains(UdpPacket.class)) {

            UdpPacket udp = packet.get(UdpPacket.class);

            return String.valueOf(
                    udp.getHeader().getDstPort().valueAsInt()
            );
        }

        return "-";
    }

}