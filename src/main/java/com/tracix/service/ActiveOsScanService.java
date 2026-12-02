package com.tracix.service;

import com.tracix.analytics.HostStat;
import com.tracix.utils.NetworkUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Rate-limited, low-impact OS fingerprint scan for local devices. It can run
 * automatically for newly discovered hosts or be requested manually. Results are
 * evidence, not guarantees: service banners and combinations of open ports are
 * applied with different evidence strengths.
 */
public final class ActiveOsScanService {
    private static final Logger logger = LoggerFactory.getLogger(ActiveOsScanService.class);
    private static final int CONNECT_TIMEOUT_MS = 350;
    private static final int READ_TIMEOUT_MS = 500;
    private static final int[] TCP_PORTS = {22, 80, 445, 3389, 548, 554, 631, 5985, 62078};
    private static final Pattern TTL_PATTERN = Pattern.compile("(?i)ttl[= :]([0-9]{1,3})");
    private static final ExecutorService EXECUTOR = Executors.newFixedThreadPool(12, runnable -> {
        Thread thread = new Thread(runnable, "tracix-active-os-scan");
        thread.setDaemon(true);
        return thread;
    });

    private ActiveOsScanService() {}

    public record ScanResult(String ip, boolean reachable, List<Integer> openPorts,
                             String bannerSummary, String message) {}

    public static CompletableFuture<ScanResult> scanHost(HostStat host, String localIp, Consumer<String> statusCallback) {
        return CompletableFuture.supplyAsync(() -> scan(host, localIp, statusCallback), EXECUTOR);
    }

    public static CompletableFuture<ScanResult> scanHost(HostStat host, Consumer<String> statusCallback) {
        String targetIp = host != null ? host.getIp() : null;
        return scanHost(host, NetworkUtils.findLocalAddressForTarget(targetIp), statusCallback);
    }

    private static ScanResult scan(HostStat host, String localIp, Consumer<String> statusCallback) {
        if (host == null || !NetworkUtils.isDirectlyConnectedHost(host.getIp(), localIp)) {
            return new ScanResult(host != null ? host.getIp() : "-", false, List.of(), "",
                    "Skipped: target is not a directly connected local device.");
        }

        String ip = host.getIp();
        if (statusCallback != null) statusCallback.accept("Actively fingerprinting " + ip + "...");
        try {
            InetAddress address = InetAddress.getByName(ip.split("%", 2)[0]);
            Integer ttl = probePingTtl(address);
            boolean reachable = ttl != null || address.isReachable(700);
            if (ttl != null) {
                host.addOsEvidence("• Active ICMP reply: TTL " + ttl);
                host.setTcpFingerprint("Active ICMP TTL=" + ttl);
            } else if (reachable) {
                host.addOsEvidence("• Active reachability probe succeeded");
            }

            Map<Integer, String> banners = new LinkedHashMap<>();
            List<Integer> openPorts = new ArrayList<>();
            for (int port : TCP_PORTS) {
                String banner = probeTcp(address, port);
                if (banner != null) {
                    reachable = true;
                    openPorts.add(port);
                    host.addObservedService(serviceName(port));
                    if (!banner.isBlank()) banners.put(port, banner);
                }
            }

            String snmpDescription = probeSnmp(address);
            if (snmpDescription != null) {
                reachable = true;
                host.addObservedService("SNMP (161/UDP)");
                host.addOsEvidence("• Active SNMP sysDescr: " + snmpDescription);
            }

            applyEvidence(host, ttl, openPorts, banners, snmpDescription);
            String summary = banners.entrySet().stream()
                    .map(entry -> entry.getKey() + ": " + entry.getValue())
                    .reduce((left, right) -> left + " | " + right).orElse("");
            String message = reachable
                    ? "Active OS scan completed for " + ip + ": " + openPorts.size() + " TCP services responded."
                    : "No active response from " + ip + "; passive identification will continue.";
            if (statusCallback != null) statusCallback.accept(message);
            return new ScanResult(ip, reachable, List.copyOf(openPorts), summary, message);
        } catch (Exception error) {
            logger.debug("Active OS scan failed for {}: {}", ip, error.getMessage());
            String message = "Active OS scan could not complete for " + ip + ".";
            if (statusCallback != null) statusCallback.accept(message);
            return new ScanResult(ip, false, List.of(), "", message);
        }
    }

    private static String probeTcp(InetAddress address, int port) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(address, port), CONNECT_TIMEOUT_MS);
            socket.setSoTimeout(READ_TIMEOUT_MS);

            if (port == 80 || port == 5985) {
                OutputStream out = socket.getOutputStream();
                out.write(("HEAD / HTTP/1.0\r\nHost: " + address.getHostAddress() + "\r\nConnection: close\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                out.flush();
            } else if (port == 554) {
                OutputStream out = socket.getOutputStream();
                out.write(("OPTIONS rtsp://" + address.getHostAddress() + "/ RTSP/1.0\r\nCSeq: 1\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                out.flush();
            }

            if (port == 22 || port == 80 || port == 554 || port == 5985) {
                return sanitizeBanner(readAvailable(socket.getInputStream()));
            }
            return "";
        } catch (Exception ignored) {
            return null;
        }
    }

    private static byte[] readAvailable(InputStream input) throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[512];
        int read = input.read(buffer);
        if (read > 0) output.write(buffer, 0, read);
        return output.toByteArray();
    }

    private static String sanitizeBanner(byte[] bytes) {
        if (bytes == null || bytes.length == 0) return "";
        String text = new String(bytes, StandardCharsets.ISO_8859_1)
                .replaceAll("[\\r\\n]+", " ")
                .replaceAll("[^\\x20-\\x7E]", " ")
                .replaceAll("\\s+", " ").trim();
        return text.length() > 180 ? text.substring(0, 180) : text;
    }

    private static Integer probePingTtl(InetAddress address) {
        Process process = null;
        try {
            boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
            ProcessBuilder builder = windows
                    ? new ProcessBuilder("ping", "-n", "1", "-w", "800", address.getHostAddress())
                    : new ProcessBuilder("ping", "-c", "1", "-W", "1", address.getHostAddress());
            builder.redirectErrorStream(true);
            process = builder.start();
            boolean completed = process.waitFor(2, TimeUnit.SECONDS);
            if (!completed) process.destroyForcibly();
            String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            Matcher matcher = TTL_PATTERN.matcher(output);
            return matcher.find() ? Integer.parseInt(matcher.group(1)) : null;
        } catch (Exception ignored) {
            return null;
        } finally {
            if (process != null && process.isAlive()) process.destroyForcibly();
        }
    }

    private static String probeSnmp(InetAddress address) {
        byte[] request = {
                0x30, 0x29, 0x02, 0x01, 0x00, 0x04, 0x06,
                'p', 'u', 'b', 'l', 'i', 'c', (byte) 0xA0, 0x1C,
                0x02, 0x04, 0x12, 0x34, 0x56, 0x78, 0x02, 0x01, 0x00,
                0x02, 0x01, 0x00, 0x30, 0x0E, 0x30, 0x0C, 0x06, 0x08,
                0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00
        };
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(READ_TIMEOUT_MS);
            socket.send(new DatagramPacket(request, request.length, address, 161));
            byte[] response = new byte[1400];
            DatagramPacket packet = new DatagramPacket(response, response.length);
            socket.receive(packet);
            String printable = new String(packet.getData(), 0, packet.getLength(), StandardCharsets.ISO_8859_1)
                    .replaceAll("[^\\x20-\\x7E]", " ").replaceAll("\\s+", " ").trim();
            if (printable.equals("public") || printable.length() < 5) return null;
            if (printable.startsWith("public ")) printable = printable.substring(7).trim();
            return printable.length() > 220 ? printable.substring(0, 220) : printable;
        } catch (Exception ignored) {
            return null;
        }
    }

    static void applyEvidence(HostStat host, Integer ttl, List<Integer> ports,
                              Map<Integer, String> banners, String snmpDescription) {
        String evidence = ((snmpDescription == null ? "" : snmpDescription + " ")
                + String.join(" ", banners.values())).toLowerCase(Locale.ROOT);
        if (!evidence.isBlank()) host.addOsEvidence("• Active service banner: " + evidence);

        if (evidence.contains("microsoft-iis") || evidence.contains("windows") || ports.contains(5985)) {
            host.setOperatingSystem("Microsoft Windows", 3,
                    "Windows-specific active service response", "Active Service Fingerprint");
            host.addOsEvidence("• Windows service fingerprint observed");
            host.setDeviceType("Desktop / Laptop");
        } else if (evidence.contains("ubuntu")) {
            host.setOperatingSystem("Linux (Ubuntu)", 3,
                    "Ubuntu service banner observed", "Active Service Banner");
            host.setDeviceType("Linux Computer / Server");
        } else if (evidence.contains("debian")) {
            host.setOperatingSystem("Linux (Debian)", 3,
                    "Debian service banner observed", "Active Service Banner");
            host.setDeviceType("Linux Computer / Server");
        } else if (evidence.contains("linux")) {
            host.setOperatingSystem("Linux", 3,
                    "Linux kernel or service banner observed", "Active Service Banner");
        } else if (evidence.contains("darwin") || evidence.contains("mac os") || evidence.contains("apple")) {
            host.setOperatingSystem("Apple macOS / iOS", 3,
                    "Apple platform service banner observed", "Active Service Banner");
            host.setDeviceType("Apple Device");
        } else if (ports.contains(445) && ports.contains(3389)) {
            host.setOperatingSystem("Microsoft Windows", 2,
                    "SMB and Remote Desktop services responded", "Active Port Correlation");
            host.addOsEvidence("• SMB (445) and RDP (3389) responded");
            host.setDeviceType("Desktop / Laptop");
        } else if (ports.contains(62078) || ports.contains(548)) {
            host.setOperatingSystem("Apple macOS / iOS", 2,
                    "Apple file-sharing or lockdown service responded", "Active Port Correlation");
            host.addOsEvidence("• Apple-associated service responded");
            host.setDeviceType("Apple Device");
        } else if (ports.contains(22)) {
            host.setOperatingSystem("Linux / Unix-like", 1,
                    "SSH service responded without an OS-specific banner", "Active Service Heuristic");
            host.addOsEvidence("• SSH service responded; OS family remains heuristic");
        } else if (ttl != null) {
            if (ttl > 96 && ttl <= 128) {
                host.setOperatingSystem("Windows-family network stack", 1,
                        "Active ICMP TTL suggests an initial TTL near 128", "Active ICMP Heuristic");
            } else if (ttl > 32 && ttl <= 64) {
                host.setOperatingSystem("Linux / Unix-like network stack", 1,
                        "Active ICMP TTL suggests an initial TTL near 64", "Active ICMP Heuristic");
            } else if (ttl > 128) {
                host.setOperatingSystem("Network appliance / Unix-like", 1,
                        "Active ICMP TTL suggests a high initial TTL", "Active ICMP Heuristic");
            }
        }
    }

    private static String serviceName(int port) {
        return switch (port) {
            case 22 -> "SSH (22)";
            case 80 -> "HTTP (80)";
            case 445 -> "SMB (445)";
            case 3389 -> "RDP (3389)";
            case 548 -> "AFP (548)";
            case 554 -> "RTSP (554)";
            case 631 -> "IPP Printing (631)";
            case 5985 -> "WinRM (5985)";
            case 62078 -> "Apple Lockdown (62078)";
            default -> "TCP " + port;
        };
    }
}
