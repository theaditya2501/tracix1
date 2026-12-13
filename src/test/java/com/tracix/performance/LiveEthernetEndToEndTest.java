package com.tracix.performance;

import com.tracix.analytics.Connection;
import com.tracix.analytics.DomainStat;
import com.tracix.analytics.HostStat;
import com.tracix.analytics.Session;
import com.tracix.controller.DashboardController;
import com.tracix.model.CapturedPacket;
import com.tracix.model.InspectionResult;
import com.tracix.model.InterfaceInfo;
import com.tracix.security.SecurityRiskReport;
import com.tracix.security.Threat;
import com.tracix.service.ExportService;
import com.tracix.service.NetworkService;
import com.tracix.service.PacketInspectionService;
import com.tracix.service.PcapReplayService;
import com.tracix.ui.StatusBarView;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

/**
 * End-to-end check of the whole app pipeline on a real adapter (Ethernet by
 * default). Starts the real DashboardController capture, generates known
 * traffic (ICMP, DNS, HTTPS, HTTP), then verifies every subsystem saw it.
 *
 * <p>Run: {@code gradlew test -Plive --tests "*LiveEthernetEndToEndTest"}.
 * Writes {@code build/live-report.txt}.</p>
 */
@Tag("live")
class LiveEthernetEndToEndTest {

    private final List<String> report = new ArrayList<>();
    private final List<String> failures = new ArrayList<>();

    private void check(String name, boolean ok, String detail) {
        report.add(String.format("[%s] %-46s %s", ok ? "PASS" : "FAIL", name, detail));
        if (!ok) failures.add(name + " - " + detail);
    }

    private void info(String name, String detail) {
        report.add(String.format("[INFO] %-46s %s", name, detail));
    }

    private void warn(String name, String detail) {
        report.add(String.format("[WARN] %-46s %s", name, detail));
    }

    private static <T> T onFx(Callable<T> action) throws Exception {
        CompletableFuture<T> f = new CompletableFuture<>();
        Platform.runLater(() -> {
            try { f.complete(action.call()); } catch (Throwable t) { f.completeExceptionally(t); }
        });
        return f.get(60, TimeUnit.SECONDS);
    }

    private static String run(String... command) {
        try {
            Process p = new ProcessBuilder(command).redirectErrorStream(true).start();
            StringBuilder out = new StringBuilder();
            try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) out.append(line).append('\n');
            }
            p.waitFor(30, TimeUnit.SECONDS);
            return out.toString();
        } catch (Exception e) {
            return "ERROR " + e.getMessage();
        }
    }

    /** Windows' own packet counters for the adapter holding {@code ip}: [received, sent]. */
    private static long[] adapterCounters(String ip) {
        String out = run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                "$s = Get-NetIPAddress -IPAddress '" + ip + "' | Get-NetAdapter | Get-NetAdapterStatistics; "
                        + "'{0}|{1}' -f ($s.ReceivedUnicastPackets + $s.ReceivedMulticastPackets + $s.ReceivedBroadcastPackets), "
                        + "($s.SentUnicastPackets + $s.SentMulticastPackets + $s.SentBroadcastPackets)");
        try {
            String[] parts = out.trim().split("\\|");
            return new long[]{Long.parseLong(parts[0].trim()), Long.parseLong(parts[1].trim())};
        } catch (Exception e) {
            return null;
        }
    }

    private InterfaceInfo pickInterface(List<InterfaceInfo> all, String wanted) {
        for (InterfaceInfo i : all) {
            info("adapter", String.format("%-40s cat=%-9s ip=%-15s up=%s route=%s pcap=%s",
                    i.getDisplayName(), i.getCategory(), i.getIp(), i.isUp(), i.isActiveRoute(), i.getPcapName()));
        }
        String w = wanted.toLowerCase(Locale.ROOT);
        for (InterfaceInfo i : all) {
            boolean byCategory = w.equals("ethernet") && i.getCategory() == InterfaceInfo.InterfaceCategory.ETHERNET;
            boolean byName = i.getDisplayName() != null && i.getDisplayName().toLowerCase(Locale.ROOT).contains(w);
            boolean byIp = w.equals(i.getIp());
            if ((byCategory || byName || byIp) && i.isUp() && i.getIp() != null && !i.getIp().isBlank() && !"N/A".equals(i.getIp())) {
                return i;
            }
        }
        return null;
    }

    @Test
    void wholePipelineWorksOnRealAdapter() throws Exception {
        String wanted = System.getProperty("tracix.live.iface", "ethernet");
        int seconds = Integer.getInteger("tracix.live.seconds", 25);

        CountDownLatch fx = new CountDownLatch(1);
        try { Platform.startup(fx::countDown); } catch (IllegalStateException running) { fx.countDown(); }
        assertTrue(fx.await(10, TimeUnit.SECONDS));
        Platform.setImplicitExit(false);

        // ---------------------------------------------------------- 1. adapter
        check("Npcap packet driver available", NetworkService.isPcapAvailable(), "");
        List<InterfaceInfo> adapters = new NetworkService().getNetworkInterfaces(true);
        InterfaceInfo iface = pickInterface(adapters, wanted);
        assertNotNull(iface, "no connected adapter matching '" + wanted + "'");
        String localIp = iface.getIp();
        String gateway = NetworkService.getDefaultGatewayIp();
        check("Selected adapter", iface.isUp(), iface.getDisplayName() + " (" + localIp + ")");
        info("Default gateway", String.valueOf(gateway));
        boolean gatewayOnAdapter = com.tracix.utils.NetworkUtils.isDirectlyConnectedHost(gateway, localIp);
        check("Gateway is on this adapter's subnet", gatewayOnAdapter, String.valueOf(gateway));
        // Windows may send internet traffic through another adapter (e.g. when
        // this LAN has no internet). Tracix's own route detection should agree
        // with Windows; internet checks are only meaningful on the internet route.
        String winRoute = run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                "(Find-NetRoute -RemoteIPAddress 1.1.1.1 | Select-Object -Last 1).InterfaceIndex -eq "
                        + "(Get-NetIPAddress -IPAddress '" + localIp + "').InterfaceIndex").trim();
        boolean internetRoute = "True".equalsIgnoreCase(winRoute);
        check("Tracix route detection matches Windows", iface.isActiveRoute() == internetRoute,
                "Windows internet route via this adapter: " + internetRoute + ", Tracix: " + iface.isActiveRoute());
        if (!internetRoute) warn("Internet traffic uses another adapter", "this LAN has no internet route; internet checks are informational");

        // --------------------------------------------------------- 2. capture
        DashboardController controller = new DashboardController();
        ObservableList<CapturedPacket> packets = FXCollections.observableArrayList();
        Label status = onFx(Label::new);
        StatusBarView statusBar = onFx(StatusBarView::new);
        Button start = onFx(Button::new), stop = onFx(Button::new), pause = onFx(Button::new), resume = onFx(Button::new);

        long captureStart = System.nanoTime();
        onFx(() -> { controller.startCapture(iface, status, statusBar, start, stop, pause, resume, packets); return null; });
        // Align the Windows counter window with Tracix's: start once packets flow.
        long waitStart = System.currentTimeMillis();
        while (controller.getCapturedPacketCount() == 0 && System.currentTimeMillis() - waitStart < 10_000) Thread.sleep(20);
        long[] countersBefore = adapterCounters(localIp);
        long capturedAtBefore = controller.getCapturedPacketCount();
        Thread.sleep(500);
        check("Capture started", controller.isCapturing(), "status label: " + onFx(status::getText));

        // ------------------------------------------------- 3. known traffic
        Map<String, String> generated = new LinkedHashMap<>();
        HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8))
                .followRedirects(HttpClient.Redirect.NEVER).build();
        if (gateway != null) {
            String ping = run("ping", "-n", "4", gateway);
            generated.put("ICMP ping gateway", ping.contains("TTL=") ? "replies received" : "no reply");
        }
        String ns = run("nslookup", "example.org");
        generated.put("DNS lookup example.org", ns.contains("Address") ? "resolved" : ns.trim());
        try {
            HttpResponse<Void> r = http.send(HttpRequest.newBuilder(URI.create("https://example.com/")).GET()
                    .timeout(Duration.ofSeconds(10)).build(), HttpResponse.BodyHandlers.discarding());
            generated.put("HTTPS GET example.com", "HTTP " + r.statusCode());
        } catch (Exception e) {
            generated.put("HTTPS GET example.com", "failed: " + e.getMessage());
        }
        try {
            HttpResponse<Void> r = http.send(HttpRequest.newBuilder(URI.create("http://example.com/")).GET()
                    .timeout(Duration.ofSeconds(10)).build(), HttpResponse.BodyHandlers.discarding());
            generated.put("HTTP GET example.com", "HTTP " + r.statusCode());
        } catch (Exception e) {
            generated.put("HTTP GET example.com", "failed: " + e.getMessage());
        }
        // Traffic pinned to this adapter: sockets bound to its address, to the
        // gateway, so it crosses this wire even when the internet route doesn't.
        if (gateway != null && gatewayOnAdapter) {
            try (java.net.Socket sock = new java.net.Socket()) {
                sock.bind(new java.net.InetSocketAddress(localIp, 0));
                sock.connect(new java.net.InetSocketAddress(gateway, 80), 3000);
                sock.setSoTimeout(3000);
                sock.getOutputStream().write(("GET /tracix-probe HTTP/1.1\r\nHost: tracix-test.example\r\n"
                        + "User-Agent: Tracix-Live-Test\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
                byte[] buf = new byte[256];
                int n = sock.getInputStream().read(buf);
                generated.put("LAN HTTP GET gateway:80", n > 0 ? new String(buf, 0, Math.min(n, 15), StandardCharsets.US_ASCII).trim() : "no reply");
            } catch (Exception e) {
                generated.put("LAN HTTP GET gateway:80", "failed: " + e.getMessage());
            }
            try (java.net.Socket plain = new java.net.Socket()) {
                plain.bind(new java.net.InetSocketAddress(localIp, 0));
                plain.connect(new java.net.InetSocketAddress(gateway, 80), 3000);
                plain.setSoTimeout(3000);
                javax.net.ssl.SSLSocket tls = (javax.net.ssl.SSLSocket) ((javax.net.ssl.SSLSocketFactory) javax.net.ssl.SSLSocketFactory.getDefault())
                        .createSocket(plain, "example.com", 80, true);
                javax.net.ssl.SSLParameters params = tls.getSSLParameters();
                params.setServerNames(List.of(new javax.net.ssl.SNIHostName("example.com")));
                tls.setSSLParameters(params);
                try {
                    tls.startHandshake();
                    generated.put("LAN TLS ClientHello (SNI example.com)", "handshake completed");
                } catch (Exception expected) {
                    generated.put("LAN TLS ClientHello (SNI example.com)", "sent; server rejected as expected");
                }
            } catch (Exception e) {
                generated.put("LAN TLS ClientHello (SNI example.com)", "failed: " + e.getMessage());
            }
        }
        generated.forEach((k, v) -> info("generated: " + k, v));

        // Pause / resume while running.
        onFx(() -> { controller.pauseCapture(status, statusBar, pause, resume); return null; });
        Thread.sleep(1000);
        boolean pausedOk = onFx(() -> status.getText()).toLowerCase(Locale.ROOT).contains("paus");
        onFx(() -> { controller.resumeCapture(status, statusBar, pause, resume); return null; });
        check("Pause / resume", pausedOk && controller.isCapturing(),
                "discarded while paused: " + controller.getPausedDiscardedPacketCount());

        // Let background traffic accumulate for the remaining window.
        long elapsedMs = (System.nanoTime() - captureStart) / 1_000_000;
        long remaining = seconds * 1000L - elapsedMs;
        AtomicLong peakQueue = new AtomicLong();
        long until = System.currentTimeMillis() + Math.max(0, remaining);
        while (System.currentTimeMillis() < until) {
            peakQueue.accumulateAndGet(controller.getQueuedPacketCount(), Math::max);
            Thread.sleep(200);
        }
        double ppsDuringCapture = controller.getPacketsPerSecond();

        long[] countersAfter = adapterCounters(localIp);
        Thread.sleep(300); // let the driver hand over packets counted by Windows above
        long capturedAtAfter = controller.getCapturedPacketCount();
        long pausedAtAfter = controller.getPausedDiscardedPacketCount();
        onFx(() -> { controller.stopCapture(status, statusBar, start, stop, pause, resume); return null; });
        long drainStart = System.currentTimeMillis();
        while (controller.getQueuedPacketCount() > 0 && System.currentTimeMillis() - drainStart < 15_000) Thread.sleep(100);
        Thread.sleep(600); // final UI batch
        check("Capture stopped cleanly", !controller.isCapturing(), "status label: " + onFx(status::getText));

        // ------------------------------------------------------ 4. counting
        long captured = controller.getCapturedPacketCount();
        long processed = controller.getTotalPackets();
        int inTable = onFx(packets::size);
        check("Packets captured", captured > 50, captured + " packets in " + seconds + " s");
        check("Every captured packet was analysed", processed == captured,
                "captured " + captured + ", analysed " + processed);
        check("Table shows every analysed packet", inTable == processed - controller.getOmittedFromLiveViewCount(),
                "table " + inTable + ", omitted " + controller.getOmittedFromLiveViewCount());
        check("No processing drops", controller.getProcessingDroppedPacketCount() == 0,
                String.valueOf(controller.getProcessingDroppedPacketCount()));
        check("No capture-driver drops", controller.getDriverDroppedPacketCount() == 0,
                String.valueOf(controller.getDriverDroppedPacketCount()));
        info("Peak analysis queue", peakQueue.get() + " packets; " + String.format("%.1f pkt/s at end", ppsDuringCapture));

        String archivePath = controller.getSessionArchivePath();
        File archive = archivePath != null ? new File(archivePath) : null;
        long archived = controller.getArchivedPacketCount();
        check("Session PCAP archive written", archive != null && archive.isFile() && archive.length() > 0,
                archivePath + " (" + (archive != null ? archive.length() : 0) + " bytes)");
        check("Archive holds every captured packet", archived == captured, "archived " + archived + ", captured " + captured);
        check("No archive write failures", controller.getArchiveWriteFailures() == 0, String.valueOf(controller.getArchiveWriteFailures()));
        if (archive != null && archive.isFile()) {
            long replayed = PcapReplayService.replay(archive, (p, t) -> {});
            check("Archive re-reads as valid PCAP", replayed == archived, "replayed " + replayed);
        }

        if (countersBefore != null && countersAfter != null) {
            long osPackets = (countersAfter[0] - countersBefore[0]) + (countersAfter[1] - countersBefore[1]);
            long tracixPlusPaused = (capturedAtAfter - capturedAtBefore) + pausedAtAfter;
            double ratio = osPackets > 0 ? (double) tracixPlusPaused / osPackets : 0;
            String detail = String.format("Windows counted %,d, Tracix %,d (%.0f%%)", osPackets, tracixPlusPaused, ratio * 100);
            // Large-send/receive offload can merge segments, so allow some slack either way.
            if (ratio >= 0.85 && ratio <= 1.25) check("Capture completeness vs Windows counters", true, detail);
            else warn("Capture completeness vs Windows counters", detail + " (offload/timing can skew this)");
        }

        List<CapturedPacket> snapshot = onFx(() -> new ArrayList<>(packets));

        // ----------------------------------------------------- 5. protocols
        boolean icmp = snapshot.stream().anyMatch(p -> p.getProtocol() != null && p.getProtocol().toUpperCase().contains("ICMP")
                && (gateway == null || gateway.equals(p.getDestination()) || gateway.equals(p.getSource())));
        check("ICMP ping to gateway seen", icmp, "");
        boolean dns = snapshot.stream().anyMatch(p -> p.getInfo() != null && p.getInfo().toLowerCase().contains("example.org"));
        check("DNS query for example.org decoded", dns, "");
        boolean tcpSeen = snapshot.stream().anyMatch(p -> p.getRawPacket() != null
                && p.getRawPacket().contains(org.pcap4j.packet.TcpPacket.class));
        check("TCP traffic captured", tcpSeen, "");
        CapturedPacket hello = snapshot.stream().filter(p -> localIp.equals(p.getSource()) && p.getInfo() != null
                && p.getInfo().toLowerCase().contains("example.com")
                && ("80".equals(p.getDestinationPort()) || "443".equals(p.getDestinationPort()))).findFirst().orElse(null);
        check("TLS ClientHello SNI example.com decoded", hello != null, hello == null ? "" : hello.getProtocol() + ": " + hello.getInfo());
        CapturedPacket get = snapshot.stream().filter(p -> "80".equals(p.getDestinationPort()) && p.getInfo() != null
                && (p.getInfo().contains("tracix-test.example") || p.getInfo().contains("/tracix-probe"))).findFirst().orElse(null);
        check("HTTP request decoded", get != null, get == null ? "" : get.getProtocol() + ": " + get.getInfo());
        Map<String, Long> protoMix = new TreeMap<>();
        snapshot.forEach(p -> protoMix.merge(String.valueOf(p.getProtocol()), 1L, Long::sum));
        info("Protocol mix", protoMix.toString());

        // ------------------------------------------------------ 6. analytics
        List<HostStat> hosts = controller.getActiveHosts();
        HostStat self = hosts.stream().filter(h -> localIp.equals(h.getIp())).findFirst().orElse(null);
        check("This computer identified", self != null && "This Computer".equals(self.getDeviceType()),
                self == null ? "missing" : self.getHostname() + " / " + self.getDeviceType() + " / " + self.getOperatingSystem());
        HostStat gw = hosts.stream().filter(h -> h.getIp().equals(gateway)).findFirst().orElse(null);
        check("Gateway host discovered", gw != null,
                gw == null ? "missing" : "MAC " + gw.getMacAddress() + ", vendor " + gw.getVendor() + ", type " + gw.getDeviceType());
        info("Hosts discovered", String.valueOf(hosts.size()));

        List<Connection> flows = controller.getActiveConnections();
        Connection namedFlow = flows.stream().filter(c -> c.getDomain() != null
                && (c.getDomain().contains("example.com") || c.getDomain().contains("tracix-test"))).findFirst().orElse(null);
        check("Flow attributed to its TLS/HTTP name", namedFlow != null,
                namedFlow == null ? flows.size() + " flows, none named" : namedFlow.getDomain() + " (" + namedFlow.getSourceIp() + " -> "
                        + namedFlow.getDestinationIp() + ":" + namedFlow.getDestinationPort() + ")");
        List<DomainStat> domains = controller.getTopDomains();
        check("Named destination in domain statistics", domains.stream().anyMatch(d -> d.getDomain().contains("example.com")
                || d.getDomain().contains("tracix-test")), domains.size() + " domains: "
                + domains.stream().limit(5).map(DomainStat::getDomain).toList());
        List<Session> sessions = controller.getActiveSessions();
        check("Sessions tracked", !sessions.isEmpty(), sessions.size() + " sessions");
        info("Flows tracked", String.valueOf(flows.size()));

        // ----------------------------------------------------- 7. inspector
        CapturedPacket tcpPacket = snapshot.stream().filter(p -> p.getRawPacket() != null
                && p.getRawPacket().contains(org.pcap4j.packet.TcpPacket.class)).findFirst().orElse(null);
        if (tcpPacket != null) {
            InspectionResult layers = new PacketInspectionService().inspect(tcpPacket);
            Set<String> names = new LinkedHashSet<>();
            layers.getLayers().forEach((k, v) -> { if (v != null && !v.isEmpty()) names.add(k); });
            check("Packet inspector decodes stored rows", names.contains("Ethernet") && (names.contains("IPv4") || names.contains("IPv6"))
                    && names.contains("TCP"), "layers " + names);
            byte[] raw = tcpPacket.getRawData();
            check("Full frame bytes kept for hex view", raw != null && raw.length == tcpPacket.getLength(),
                    "raw " + (raw == null ? 0 : raw.length) + " / length " + tcpPacket.getLength());
        } else {
            check("Packet inspector decodes stored rows", false, "no TCP packet captured");
        }

        // -------------------------------------------------------- 8. exports
        Path out = Files.createTempDirectory("tracix-live-export");
        File pcap = out.resolve("table.pcap").toFile();
        ExportService.exportToPcap(pcap.getAbsolutePath(), snapshot);
        long reread = PcapReplayService.replay(pcap, (p, t) -> {});
        check("PCAP export round-trips", reread == snapshot.size(), "exported " + snapshot.size() + ", re-read " + reread);
        File hostsCsv = out.resolve("hosts.csv").toFile();
        ExportService.exportHostsToCsv(hostsCsv.getAbsolutePath(), hosts);
        File flowsCsv = out.resolve("flows.csv").toFile();
        ExportService.exportFlowsToCsv(flowsCsv.getAbsolutePath(), flows, ip -> ip);
        File threatsJson = out.resolve("threats.json").toFile();
        ExportService.exportThreatsToJson(threatsJson.getAbsolutePath(), controller.getActiveThreats());
        check("CSV / JSON exports written", hostsCsv.length() > 0 && flowsCsv.length() > 0 && threatsJson.length() > 0,
                String.format("hosts %d B, flows %d B, threats %d B", hostsCsv.length(), flowsCsv.length(), threatsJson.length()));

        // ------------------------------------------------------- 9. security
        SecurityRiskReport risk = controller.getRiskReport();
        List<Threat> threats = controller.getActiveThreats();
        info("Risk score", risk.getSecurityScore() + " (" + risk.getPostureStatus() + "), " + threats.size() + " threat(s)");
        for (Threat t : threats) {
            String line = t.getLevel() + " " + t.getType() + " " + t.getSourceIp() + ": " + t.getDescription();
            boolean serious = t.getLevel().name().equals("HIGH") || t.getLevel().name().equals("CRITICAL");
            if (serious) warn("Threat on normal traffic (check for false positive)", line);
            else info("threat", line);
        }

        // ------------------------------------------------ 10. restart & clear
        onFx(() -> { controller.startCapture(iface, status, statusBar, start, stop, pause, resume, packets); return null; });
        long before = controller.getCapturedPacketCount();
        run("ping", "-n", "2", gateway != null ? gateway : "1.1.1.1");
        Thread.sleep(1500);
        boolean restarted = controller.isCapturing() && controller.getCapturedPacketCount() > before;
        onFx(() -> { controller.stopCapture(status, statusBar, start, stop, pause, resume); return null; });
        check("Second capture after stop", restarted, "captured " + (controller.getCapturedPacketCount() - before) + " more");
        onFx(() -> { controller.clearPackets(packets, () -> {}); return null; });
        Thread.sleep(300);
        check("Clear resets counters and table", controller.getTotalPackets() == 0 && onFx(packets::size) == 0
                        && controller.getActiveHosts().isEmpty(),
                "packets " + controller.getTotalPackets() + ", table " + onFx(packets::size) + ", hosts " + controller.getActiveHosts().size());

        controller.shutdown();
        check("Shutdown", true, "controller shut down without error");

        // ---------------------------------------------------------- report
        String text = "Tracix live end-to-end test on " + iface.getDisplayName() + " (" + localIp + "), "
                + seconds + " s capture\n" + String.join("\n", report)
                + "\n\n" + (failures.isEmpty() ? "ALL CHECKS PASSED" : failures.size() + " CHECK(S) FAILED") + "\n";
        System.out.println(text);
        Path reportFile = Path.of("build", "live-report.txt");
        Files.createDirectories(reportFile.getParent());
        Files.writeString(reportFile, text);
        assertTrue(failures.isEmpty(), "failed checks:\n" + String.join("\n", failures));
    }
}
