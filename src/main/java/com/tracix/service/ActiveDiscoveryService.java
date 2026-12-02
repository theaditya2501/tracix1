package com.tracix.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.*;
import java.nio.charset.StandardCharsets;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.util.concurrent.*;
import java.util.function.Consumer;

/**
 * Local device discovery using ONVIF, SSDP/UPnP, and mDNS/DNS-SD multicast probes.
 */
public class ActiveDiscoveryService {
    private static final Logger logger = LoggerFactory.getLogger(ActiveDiscoveryService.class);

    private static final ExecutorService SCAN_EXECUTOR = Executors.newFixedThreadPool(24, r -> {
        Thread t = new Thread(r, "tracix-active-discovery");
        t.setDaemon(true);
        return t;
    });

    /**
     * Sends standards-based multicast discovery probes without sweeping ports.
     * Responses are observed by the existing capture pipeline and enrich host identity.
     */
    public static void scanSubnet(String localIp, Consumer<String> statusCallback) {
        if (localIp == null || localIp.isBlank() || localIp.equals("-")) {
            if (statusCallback != null) statusCallback.accept("Unable to determine local network subnet.");
            return;
        }

        SCAN_EXECUTOR.submit(() -> {
            try {
                if (statusCallback != null) {
                    statusCallback.accept("Requesting device names, models, and advertised services...");
                }
                sendOnvifProbe(localIp);
                sendSsdpProbe(localIp);
                sendMdnsDiscovery(localIp);

                if (statusCallback != null) {
                    statusCallback.accept("Discovery requests sent. Details appear as devices respond via mDNS, UPnP, or ONVIF.");
                }
            } catch (Exception e) {
                logger.warn("Active discovery error", e);
                if (statusCallback != null) statusCallback.accept("Discovery completed with warnings.");
            }
        });
    }

    private static void sendOnvifProbe(String localIp) {
        try {
            String onvifXml = """
                <?xml version="1.0" encoding="utf-8"?>
                <Envelope xmlns="http://www.w3.org/2003/05/soap-envelope" xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
                  <Header><Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</Action></Header>
                  <Body><Probe><Types>dn:NetworkVideoTransmitter</Types></Probe></Body>
                </Envelope>
                """;
            byte[] bytes = onvifXml.getBytes(StandardCharsets.UTF_8);
            try (DatagramSocket socket = new DatagramSocket(null)) {
                socket.bind(new InetSocketAddress(InetAddress.getByName(localIp), 0));
                socket.setBroadcast(true);
                DatagramPacket packet = new DatagramPacket(bytes, bytes.length, InetAddress.getByName("239.255.255.250"), 3702);
                socket.send(packet);
            }
        } catch (Exception ignored) {}
    }

    private static void sendSsdpProbe(String localIp) {
        try {
            try (DatagramSocket socket = new DatagramSocket(null)) {
                socket.bind(new InetSocketAddress(InetAddress.getByName(localIp), 0));
                socket.setBroadcast(true);
                for (String searchTarget : new String[]{
                        "ssdp:all",
                        "upnp:rootdevice",
                        "urn:schemas-upnp-org:device:DigitalSecurityCamera:1"
                }) {
                    String ssdp = "M-SEARCH * HTTP/1.1\r\n" +
                            "HOST: 239.255.255.250:1900\r\n" +
                            "MAN: \"ssdp:discover\"\r\n" +
                            "MX: 2\r\n" +
                            "ST: " + searchTarget + "\r\n\r\n";
                    byte[] bytes = ssdp.getBytes(StandardCharsets.US_ASCII);
                    socket.send(new DatagramPacket(bytes, bytes.length,
                            InetAddress.getByName("239.255.255.250"), 1900));
                }
            }
        } catch (Exception ignored) {}
    }

    private static void sendMdnsDiscovery(String localIp) {
        String[] serviceNames = {
                "_services._dns-sd._udp.local",
                "_device-info._tcp.local",
                "_workstation._tcp.local",
                "_googlecast._tcp.local",
                "_airplay._tcp.local",
                "_ipp._tcp.local"
        };
        try (DatagramSocket socket = new DatagramSocket(null)) {
            socket.bind(new InetSocketAddress(InetAddress.getByName(localIp), 0));
            InetAddress multicast = InetAddress.getByName("224.0.0.251");
            for (String serviceName : serviceNames) {
                byte[] query = buildDnsQuery(serviceName, 12); // PTR
                socket.send(new DatagramPacket(query, query.length, multicast, 5353));
            }
        } catch (Exception e) {
            logger.debug("mDNS discovery unavailable on {}: {}", localIp, e.getMessage());
        }
    }

    static byte[] buildDnsQuery(String name, int recordType) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            out.writeShort(0);       // mDNS transaction ID
            out.writeShort(0);       // standard query
            out.writeShort(1);       // one question
            out.writeShort(0);
            out.writeShort(0);
            out.writeShort(0);
            for (String label : name.split("\\.")) {
                byte[] encoded = label.getBytes(StandardCharsets.UTF_8);
                out.writeByte(encoded.length);
                out.write(encoded);
            }
            out.writeByte(0);
            out.writeShort(recordType);
            out.writeShort(1);       // IN class
        }
        return bytes.toByteArray();
    }
}
