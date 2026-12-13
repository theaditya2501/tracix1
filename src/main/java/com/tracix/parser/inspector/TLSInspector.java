package com.tracix.parser.inspector;

import com.tracix.model.CapturedPacket;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.stream.Collectors;

public class TLSInspector {

    public static class TlsClientHelloInfo {
        private final String sni;
        private final String ja3String;
        private final String ja3Hash;
        private final String clientFamily;

        public TlsClientHelloInfo(String sni, String ja3String, String ja3Hash, String clientFamily) {
            this.sni = sni;
            this.ja3String = ja3String;
            this.ja3Hash = ja3Hash;
            this.clientFamily = clientFamily;
        }

        public String getSni() { return sni; }
        public String getJa3String() { return ja3String; }
        public String getJa3Hash() { return ja3Hash; }
        public String getClientFamily() { return clientFamily; }
    }

    public static Map<String, String> inspect(CapturedPacket capturedPacket) {
        Map<String, String> data = new LinkedHashMap<>();

        Packet rawPacket = capturedPacket.getRawPacket();
        if (rawPacket == null) return null;

        TcpPacket tcp = rawPacket.get(TcpPacket.class);
        if (tcp == null || tcp.getPayload() == null) return null;

        byte[] payload = tcp.getPayload().getRawData();
        if (payload.length < 5) return null;

        int contentType = payload[0] & 0xFF;

        if (contentType == 22) { // 22 = Handshake
            if (payload.length > 5 && (payload[5] & 0xFF) == 1) { // 1 = Client Hello
                data.put("Type", "Client Hello");

                TlsClientHelloInfo info = parseClientHello(payload);
                if (info != null) {
                    if (info.getSni() != null) {
                        data.put("SNI (Server Name)", info.getSni());
                    }
                    if (info.getJa3Hash() != null) {
                        data.put("JA3 Fingerprint", info.getJa3Hash());
                    }
                    if (info.getClientFamily() != null) {
                        data.put("Inferred Client Family", info.getClientFamily());
                    }
                    if (info.getJa3String() != null) {
                        data.put("JA3 Raw String", info.getJa3String());
                    }
                }
                return data;
            } else {
                data.put("Type", "TLS Handshake");
                return data;
            }
        }
        return null;
    }

    public static TlsClientHelloInfo parseClientHello(byte[] data) {
        try {
            if (data.length < 44) return null;

            // TLS Version in ClientHello record / handshake
            int clientVersion = ((data[9] & 0xFF) << 8) | (data[10] & 0xFF);

            int ptr = 43; // Skip record header (5), handshake header (4), version (2), random (32)
            if (ptr >= data.length) return null;

            int sessionIdLength = data[ptr] & 0xFF;
            ptr += 1 + sessionIdLength;
            if (ptr + 2 > data.length) return null;

            // Cipher Suites
            int cipherSuitesLength = ((data[ptr] & 0xFF) << 8) | (data[ptr + 1] & 0xFF);
            ptr += 2;
            List<Integer> ciphers = new ArrayList<>();
            int ciphersEnd = ptr + cipherSuitesLength;
            while (ptr + 1 < ciphersEnd && ptr + 1 < data.length) {
                int cipher = ((data[ptr] & 0xFF) << 8) | (data[ptr + 1] & 0xFF);
                if (!isGrease(cipher)) {
                    ciphers.add(cipher);
                }
                ptr += 2;
            }
            ptr = ciphersEnd;

            if (ptr >= data.length) return null;
            int compressionMethodsLength = data[ptr] & 0xFF;
            ptr += 1 + compressionMethodsLength;

            if (ptr + 2 > data.length) {
                // No extensions
                String ja3 = clientVersion + "," + joinInts(ciphers) + ",,,";
                String md5 = md5Hex(ja3);
                return new TlsClientHelloInfo(null, ja3, md5, inferClientFamily(ciphers, Collections.emptyList()));
            }

            int extensionsLength = ((data[ptr] & 0xFF) << 8) | (data[ptr + 1] & 0xFF);
            ptr += 2;

            List<Integer> extensions = new ArrayList<>();
            List<Integer> ellipticCurves = new ArrayList<>();
            List<Integer> ecPointFormats = new ArrayList<>();
            String sni = null;

            int extensionsEnd = Math.min(data.length, ptr + extensionsLength);
            while (ptr + 4 <= extensionsEnd) {
                int extType = ((data[ptr] & 0xFF) << 8) | (data[ptr + 1] & 0xFF);
                int extLen = ((data[ptr + 2] & 0xFF) << 8) | (data[ptr + 3] & 0xFF);
                ptr += 4;

                if (!isGrease(extType)) {
                    extensions.add(extType);
                }

                if (extType == 0 && ptr + extLen <= extensionsEnd) { // SNI
                    sni = extractSni(data, ptr, extLen);
                } else if (extType == 10 && ptr + extLen <= extensionsEnd) { // Supported Elliptic Curves
                    if (extLen >= 2) {
                        int curvesLen = ((data[ptr] & 0xFF) << 8) | (data[ptr + 1] & 0xFF);
                        int cPtr = ptr + 2;
                        while (cPtr + 1 < ptr + 2 + curvesLen && cPtr + 1 <= extensionsEnd) {
                            int curve = ((data[cPtr] & 0xFF) << 8) | (data[cPtr + 1] & 0xFF);
                            if (!isGrease(curve)) {
                                ellipticCurves.add(curve);
                            }
                            cPtr += 2;
                        }
                    }
                } else if (extType == 11 && ptr + extLen <= extensionsEnd) { // EC Point Formats
                    if (extLen >= 1) {
                        int formatsLen = data[ptr] & 0xFF;
                        int fPtr = ptr + 1;
                        while (fPtr < ptr + 1 + formatsLen && fPtr <= extensionsEnd) {
                            ecPointFormats.add(data[fPtr] & 0xFF);
                            fPtr++;
                        }
                    }
                }

                ptr += extLen;
            }

            String ja3String = String.format("%d,%s,%s,%s,%s",
                    clientVersion,
                    joinInts(ciphers),
                    joinInts(extensions),
                    joinInts(ellipticCurves),
                    joinInts(ecPointFormats)
            );

            String ja3Hash = md5Hex(ja3String);
            String clientFamily = inferClientFamily(ciphers, extensions);

            return new TlsClientHelloInfo(sni, ja3String, ja3Hash, clientFamily);

        } catch (Exception e) {
            return null;
        }
    }

    private static String extractSni(byte[] data, int offset, int length) {
        try {
            if (length < 5) return null;
            int nameType = data[offset + 2] & 0xFF;
            int nameLen = ((data[offset + 3] & 0xFF) << 8) | (data[offset + 4] & 0xFF);
            if (nameType == 0 && offset + 5 + nameLen <= data.length) {
                return new String(data, offset + 5, nameLen, StandardCharsets.US_ASCII);
            }
        } catch (Exception ignored) {}
        return null;
    }

    private static boolean isGrease(int val) {
        // GREASE values have 0x?a?a format: 0x0a0a, 0x1a1a, ..., 0xfafa
        return (val & 0x0F0F) == 0x0A0A && ((val >> 8) == (val & 0xFF));
    }

    private static String joinInts(List<Integer> list) {
        if (list == null || list.isEmpty()) return "";
        return list.stream().map(String::valueOf).collect(Collectors.joining("-"));
    }

    // JA3 strings repeat constantly (one per client stack), and a ClientHello
    // is parsed by several analysers, so memoise hashes and reuse the digest.
    private static final int MD5_MEMO_LIMIT = 4_096;
    private static final java.util.concurrent.ConcurrentHashMap<String, String> MD5_MEMO = new java.util.concurrent.ConcurrentHashMap<>();
    private static final ThreadLocal<MessageDigest> MD5 = ThreadLocal.withInitial(() -> {
        try {
            return MessageDigest.getInstance("MD5");
        } catch (Exception e) {
            return null;
        }
    });
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    public static String md5Hex(String input) {
        if (input == null) return "";
        String memo = MD5_MEMO.get(input);
        if (memo != null) return memo;
        MessageDigest md = MD5.get();
        if (md == null) return "";
        md.reset();
        byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
        char[] out = new char[digest.length * 2];
        for (int i = 0; i < digest.length; i++) {
            out[i * 2] = HEX[(digest[i] >> 4) & 0xF];
            out[i * 2 + 1] = HEX[digest[i] & 0xF];
        }
        String hex = new String(out);
        if (MD5_MEMO.size() >= MD5_MEMO_LIMIT) MD5_MEMO.clear();
        MD5_MEMO.put(input, hex);
        return hex;
    }

    private static String inferClientFamily(List<Integer> ciphers, List<Integer> extensions) {
        // Modern Chromium browsers (Chrome, Edge, Brave) send ALPN, Supported Versions, Key Share
        boolean hasAlpn = extensions.contains(16);
        boolean hasKeyShare = extensions.contains(51);
        boolean hasSupportedVersions = extensions.contains(43);
        boolean hasPadding = extensions.contains(21);
        boolean hasCompressCert = extensions.contains(27);

        if (hasSupportedVersions && hasKeyShare && hasAlpn) {
            if (hasCompressCert) {
                return "Chromium / Chrome / Edge Browser";
            }
            if (extensions.contains(34)) { // delegated_credentials typical in Firefox
                return "Mozilla Firefox";
            }
            return "Modern TLS 1.3 Web Browser";
        }

        if (extensions.isEmpty()) {
            return "CLI / Embedded Script (Python / Curl / Go)";
        }

        if (ciphers.size() < 6) {
            return "Lightweight Client (Go HTTP / Curl / IoT)";
        }

        return "Standard TLS Client";
    }
}