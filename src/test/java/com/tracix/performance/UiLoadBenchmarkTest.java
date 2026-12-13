package com.tracix.performance;

import com.tracix.ai.ConfigLoader;
import com.tracix.controller.DashboardController;
import com.tracix.model.CapturedPacket;
import com.tracix.ui.AnalyticsView;
import com.tracix.ui.ConnectionsView;
import com.tracix.ui.HostsView;
import com.tracix.ui.SecurityView;
import com.tracix.ui.SessionsView;
import javafx.animation.AnimationTimer;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyObjectWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.scene.Scene;
import javafx.scene.control.SplitPane;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.stage.Stage;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.pcap4j.packet.*;
import org.pcap4j.packet.namednumber.*;
import org.pcap4j.util.MacAddress;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Method;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Heavy-load lag benchmark. Drives realistic Ethernet frames through the real
 * analysis pipeline and the real packet table / dashboard views in a visible
 * JavaFX window, and measures UI-thread stalls at increasing traffic rates.
 *
 * <p>Run with: {@code gradlew test -Ploadtest --tests "*UiLoadBenchmarkTest"}.
 * The report is printed and written to {@code build/load-report.txt}.</p>
 */
@Tag("load")
class UiLoadBenchmarkTest {

    private static final int PHASE_SECONDS = Integer.getInteger("tracix.load.seconds", 15);

    // ---------------------------------------------------------------- frames

    private static final MacAddress GATEWAY_MAC = MacAddress.getByName("00:11:22:33:44:01");
    private final Random random = new Random(7);

    private Inet4Address ip(String s) throws Exception {
        return (Inet4Address) InetAddress.getByName(s);
    }

    private MacAddress hostMac(int host) {
        return MacAddress.getByAddress(new byte[]{0x02, 0x00, 0x00, 0x00, (byte) (host >> 8), (byte) host});
    }

    private Packet ethernet(int host, boolean outbound, Packet.Builder payload, EtherType type) throws Exception {
        Packet built = new EthernetPacket.Builder()
                .srcAddr(outbound ? hostMac(host) : GATEWAY_MAC)
                .dstAddr(outbound ? GATEWAY_MAC : hostMac(host))
                .type(type)
                .payloadBuilder(payload)
                .paddingAtBuild(true)
                .build();
        // Re-parse from bytes so every layer (DNS, etc.) is decoded exactly as a live capture would be.
        byte[] raw = built.getRawData();
        return EthernetPacket.newPacket(raw, 0, raw.length);
    }

    private IpV4Packet.Builder ipv4(Inet4Address src, Inet4Address dst, IpNumber proto, Packet.Builder l4) {
        return new IpV4Packet.Builder()
                .version(IpVersion.IPV4).tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .ttl((byte) 64).protocol(proto).identification((short) random.nextInt())
                .srcAddr(src).dstAddr(dst)
                .correctChecksumAtBuild(true).correctLengthAtBuild(true)
                .payloadBuilder(l4);
    }

    private TcpPacket.Builder tcp(Inet4Address src, Inet4Address dst, int sport, int dport, byte[] data, boolean syn) {
        TcpPacket.Builder b = new TcpPacket.Builder()
                .srcPort(TcpPort.getInstance((short) sport)).dstPort(TcpPort.getInstance((short) dport))
                .srcAddr(src).dstAddr(dst)
                .sequenceNumber(random.nextInt()).acknowledgmentNumber(syn ? 0 : random.nextInt())
                .syn(syn).ack(!syn).psh(data.length > 0).window((short) 64240)
                .correctChecksumAtBuild(true).correctLengthAtBuild(true);
        if (data.length > 0) b.payloadBuilder(new UnknownPacket.Builder().rawData(data));
        return b;
    }

    private UdpPacket.Builder udp(Inet4Address src, Inet4Address dst, int sport, int dport, byte[] data) {
        return new UdpPacket.Builder()
                .srcPort(UdpPort.getInstance((short) sport)).dstPort(UdpPort.getInstance((short) dport))
                .srcAddr(src).dstAddr(dst)
                .correctChecksumAtBuild(true).correctLengthAtBuild(true)
                .payloadBuilder(new UnknownPacket.Builder().rawData(data));
    }

    private static byte[] dnsQuery(String name) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int id = name.hashCode();
        out.write(id >> 8); out.write(id);
        out.write(0x01); out.write(0x00);          // standard query, RD
        out.write(0); out.write(1);                 // QDCOUNT
        out.write(0); out.write(0); out.write(0); out.write(0); out.write(0); out.write(0);
        for (String label : name.split("\\.")) {
            out.write(label.length());
            out.writeBytes(label.getBytes(StandardCharsets.US_ASCII));
        }
        out.write(0);
        out.write(0); out.write(1); out.write(0); out.write(1); // A, IN
        return out.toByteArray();
    }

    private static byte[] tlsClientHello(String sni) {
        byte[] host = sni.getBytes(StandardCharsets.US_ASCII);
        ByteArrayOutputStream ext = new ByteArrayOutputStream();
        // server_name extension
        ext.write(0); ext.write(0);
        int listLen = host.length + 3;
        ext.write((listLen + 2) >> 8); ext.write(listLen + 2);
        ext.write(listLen >> 8); ext.write(listLen);
        ext.write(0); ext.write(host.length >> 8); ext.write(host.length);
        ext.writeBytes(host);
        byte[] extensions = ext.toByteArray();

        ByteArrayOutputStream hello = new ByteArrayOutputStream();
        hello.write(0x03); hello.write(0x03);           // TLS 1.2 legacy version
        hello.writeBytes(new byte[32]);                 // random
        hello.write(0);                                 // session id
        hello.write(0); hello.write(4);                 // cipher suites
        hello.write(0x13); hello.write(0x01); hello.write(0xC0); hello.write(0x2F);
        hello.write(1); hello.write(0);                 // compression
        hello.write(extensions.length >> 8); hello.write(extensions.length);
        hello.writeBytes(extensions);
        byte[] body = hello.toByteArray();

        ByteArrayOutputStream record = new ByteArrayOutputStream();
        record.write(0x16); record.write(0x03); record.write(0x01);
        int hsLen = body.length + 4;
        record.write(hsLen >> 8); record.write(hsLen);
        record.write(0x01); record.write(0); record.write(body.length >> 8); record.write(body.length);
        record.writeBytes(body);
        return record.toByteArray();
    }

    /** A pool of distinct, realistic frames: 250 LAN hosts talking to 3,000 remote endpoints. */
    private List<Packet> buildFramePool(int size) throws Exception {
        String[] sites = {"google.com", "youtube.com", "netflix.com", "github.com", "microsoft.com",
                "whatsapp.net", "instagram.com", "amazonaws.com", "cloudflare.com", "spotify.com"};
        List<Packet> pool = new ArrayList<>(size);
        for (int i = 0; i < size; i++) {
            int host = 2 + (i % 250);
            Inet4Address lan = ip("192.168.1." + host);
            Inet4Address remote = ip("34." + (i % 12) + "." + ((i / 12) % 250) + "." + (1 + i % 250));
            int sport = 49152 + (i % 16000);
            String site = "cdn" + (i % 300) + "." + sites[i % sites.length];
            int kind = i % 20;
            Packet frame;
            if (kind < 8) {          // bulk HTTPS data, mostly inbound
                boolean out = kind < 2;
                byte[] data = new byte[out ? 200 + random.nextInt(400) : 1200 + random.nextInt(248)];
                random.nextBytes(data);
                data[0] = 0x17; data[1] = 0x03; data[2] = 0x03;
                frame = out
                        ? ethernet(host, true, ipv4(lan, remote, IpNumber.TCP, tcp(lan, remote, sport, 443, data, false)), EtherType.IPV4)
                        : ethernet(host, false, ipv4(remote, lan, IpNumber.TCP, tcp(remote, lan, 443, sport, data, false)), EtherType.IPV4);
            } else if (kind < 10) {  // TLS ClientHello with SNI
                frame = ethernet(host, true, ipv4(lan, remote, IpNumber.TCP, tcp(lan, remote, sport, 443, tlsClientHello(site), false)), EtherType.IPV4);
            } else if (kind < 13) {  // DNS
                frame = ethernet(host, true, ipv4(lan, ip("192.168.1.1"), IpNumber.UDP, udp(lan, ip("192.168.1.1"), sport, 53, dnsQuery(site))), EtherType.IPV4);
            } else if (kind < 14) {  // plain HTTP
                byte[] get = ("GET /asset/" + i + " HTTP/1.1\r\nHost: " + site + "\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
                frame = ethernet(host, true, ipv4(lan, remote, IpNumber.TCP, tcp(lan, remote, sport, 80, get, false)), EtherType.IPV4);
            } else if (kind < 17) {  // QUIC / UDP 443
                byte[] data = new byte[1100 + random.nextInt(250)];
                random.nextBytes(data);
                frame = ethernet(host, false, ipv4(remote, lan, IpNumber.UDP, udp(remote, lan, 443, sport, data)), EtherType.IPV4);
            } else if (kind < 18) {  // SYN sweep from a few hosts (drives port-scan / SYN detectors)
                Inet4Address target = ip("192.168.1." + (2 + random.nextInt(250)));
                frame = ethernet(host, true, ipv4(lan, target, IpNumber.TCP, tcp(lan, target, sport, 1 + (i % 1024), new byte[0], true)), EtherType.IPV4);
            } else if (kind < 19) {  // ARP
                ArpPacket.Builder arp = new ArpPacket.Builder()
                        .hardwareType(ArpHardwareType.ETHERNET).protocolType(EtherType.IPV4)
                        .hardwareAddrLength((byte) 6).protocolAddrLength((byte) 4)
                        .operation(ArpOperation.REQUEST)
                        .srcHardwareAddr(hostMac(host)).srcProtocolAddr(lan)
                        .dstHardwareAddr(MacAddress.ETHER_BROADCAST_ADDRESS)
                        .dstProtocolAddr(ip("192.168.1." + (2 + random.nextInt(250))));
                frame = EthernetPacket.newPacket(new EthernetPacket.Builder()
                        .srcAddr(hostMac(host)).dstAddr(MacAddress.ETHER_BROADCAST_ADDRESS)
                        .type(EtherType.ARP).payloadBuilder(arp).paddingAtBuild(true).build().getRawData(), 0, 60);
            } else {                 // mDNS multicast
                frame = ethernet(host, true, ipv4(lan, ip("224.0.0.251"), IpNumber.UDP, udp(lan, ip("224.0.0.251"), 5353, 5353, dnsQuery("_googlecast._tcp.local"))), EtherType.IPV4);
            }
            pool.add(frame);
        }
        return pool;
    }

    // ------------------------------------------------------------- harness

    private static final class Stats {
        final List<Double> frameGapsMs = Collections.synchronizedList(new ArrayList<>());
        final List<Double> pingMs = Collections.synchronizedList(new ArrayList<>());
        final Map<String, Double> slowestRefreshMs = new ConcurrentHashMap<>();

        void reset() {
            frameGapsMs.clear();
            pingMs.clear();
            slowestRefreshMs.clear();
        }
    }

    private static double pct(List<Double> values, double p) {
        List<Double> copy;
        synchronized (values) { copy = new ArrayList<>(values); }
        if (copy.isEmpty()) return 0;
        Collections.sort(copy);
        return copy.get(Math.min(copy.size() - 1, (int) Math.ceil(p / 100.0 * copy.size()) - 1));
    }

    private static long count(List<Double> values, double over) {
        synchronized (values) { return values.stream().filter(v -> v > over).count(); }
    }

    private static <T> T onFx(Callable<T> action) throws Exception {
        CompletableFuture<T> result = new CompletableFuture<>();
        Platform.runLater(() -> {
            try { result.complete(action.call()); } catch (Throwable t) { result.completeExceptionally(t); }
        });
        return result.get(60, TimeUnit.SECONDS);
    }

    private static long usedHeapMb() {
        Runtime rt = Runtime.getRuntime();
        return (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024);
    }

    @Test
    void uiStaysResponsiveUnderHeavyLoad() throws Exception {
        CountDownLatch fxStarted = new CountDownLatch(1);
        try {
            Platform.startup(fxStarted::countDown);
        } catch (IllegalStateException alreadyRunning) {
            fxStarted.countDown();
        }
        assertTrue(fxStarted.await(10, TimeUnit.SECONDS));
        Platform.setImplicitExit(false);

        List<Packet> pool = buildFramePool(20_000);

        Stats stats = new Stats();
        DashboardController controller = new DashboardController();
        ObservableList<CapturedPacket> packetData = FXCollections.observableArrayList();
        FilteredList<CapturedPacket>[] filtered = new FilteredList[1];
        TableView<CapturedPacket>[] tableRef = new TableView[1];
        AnalyticsView analytics = onFx(() -> new AnalyticsView(ip -> ip));
        SecurityView security = onFx(SecurityView::new);
        HostsView hosts = onFx(HostsView::new);
        ConnectionsView connections = onFx(() -> new ConnectionsView(ip -> ip));
        SessionsView sessions = onFx(SessionsView::new);
        Stage[] stage = new Stage[1];
        AnimationTimer[] timer = new AnimationTimer[1];

        onFx(() -> {
            TableView<CapturedPacket> table = new TableView<>();
            filtered[0] = new FilteredList<>(packetData, p -> true);
            table.setItems(filtered[0]);
            table.setFixedCellSize(28);
            String[] names = {"No.", "Time", "Source", "Src Port", "Destination", "Dst Port", "Protocol", "Info", "Length"};
            List<java.util.function.Function<CapturedPacket, Object>> getters = List.of(
                    CapturedPacket::getNumber, CapturedPacket::getTime, CapturedPacket::getSource,
                    CapturedPacket::getSourcePort, CapturedPacket::getDestination, CapturedPacket::getDestinationPort,
                    CapturedPacket::getProtocol, CapturedPacket::getInfo, CapturedPacket::getLength);
            for (int c = 0; c < names.length; c++) {
                TableColumn<CapturedPacket, Object> col = new TableColumn<>(names[c]);
                var getter = getters.get(c);
                col.setCellValueFactory(d -> new ReadOnlyObjectWrapper<>(getter.apply(d.getValue())));
                col.setPrefWidth(c == 7 ? 380 : 100);
                table.getColumns().add(col);
            }
            tableRef[0] = table;
            SplitPane root = new SplitPane(table, analytics.getView());
            stage[0] = new Stage();
            stage[0].setTitle("Tracix load benchmark");
            stage[0].setScene(new Scene(root, 1500, 850));
            stage[0].show();

            // UI-thread health: gap between rendered frames (60 fps = 16.7 ms).
            timer[0] = new AnimationTimer() {
                long last;
                @Override public void handle(long now) {
                    if (last != 0) stats.frameGapsMs.add((now - last) / 1e6);
                    last = now;
                }
            };
            timer[0].start();
            return null;
        });

        // Same 250 ms batching the real dashboard uses.
        Method startUiBatching = DashboardController.class.getDeclaredMethod("startUiBatching", ObservableList.class);
        startUiBatching.setAccessible(true);
        onFx(() -> startUiBatching.invoke(controller, packetData));

        // Input latency probe: how long a posted UI task waits for the FX thread.
        ScheduledExecutorService probes = Executors.newScheduledThreadPool(2);
        probes.scheduleAtFixedRate(() -> {
            long posted = System.nanoTime();
            Platform.runLater(() -> stats.pingMs.add((System.nanoTime() - posted) / 1e6));
        }, 100, 25, TimeUnit.MILLISECONDS);

        // Dashboard refresh, as DashboardView does: every 2 s refresh the views
        // from fresh controller snapshots, all on the FX thread.
        AtomicLong refreshTick = new AtomicLong();
        probes.scheduleAtFixedRate(() -> Platform.runLater(() -> {
            long tick = refreshTick.incrementAndGet();
            timed(stats, "dashboard (domains/conns/apps/stats)", () -> {
                var conns = controller.getActiveConnections();
                analytics.updateTopDomains(controller.getTopDomains());
                analytics.updateTopConnections(conns);
                analytics.updateTopApplications(controller.getActiveSessions());
                analytics.updateQuickStats(controller.getActiveHosts().size(), conns.size(),
                        (int) controller.getPacketsPerSecond(), controller.getTotalPackets(),
                        controller.getRiskReport(), controller.getActiveThreats().size());
            });
            switch ((int) (tick % 4)) {
                case 0 -> timed(stats, "security tab", () -> security.updateSecurity(
                        controller.getActiveThreats(), controller.getRiskReport(), controller.getTopRiskHosts()));
                case 1 -> timed(stats, "hosts tab", () -> hosts.updateHosts(controller.getActiveHosts(),
                        controller.getCapturedPacketCount(), controller.getDeviceAttributedPacketCount()));
                case 2 -> timed(stats, "connections tab", () -> connections.updateConnections(controller.getActiveConnections()));
                default -> timed(stats, "sessions tab", () -> sessions.updateSessions(controller.getActiveSessions()));
            }
        }), 2, 2, TimeUnit.SECONDS);

        StringBuilder report = new StringBuilder();
        report.append(String.format("Tracix UI load benchmark  (%d s per phase, table limit %,d rows, max heap %,d MB)%n",
                PHASE_SECONDS, ConfigLoader.getMaxPacketsInUi(), Runtime.getRuntime().maxMemory() / (1024 * 1024)));
        report.append(String.format("%-22s %9s %9s %8s %8s %8s %7s %7s %8s %8s %8s %7s%n",
                "phase", "offered", "handled", "fps", "frame99", "frameMax", ">100ms", ">250ms",
                "ping99", "pingMax", "rows", "heapMB"));

        int[] rates = {5_000, 20_000, 50_000, 0};
        String[] names = {"busy (5k pkt/s)", "heavy (20k pkt/s)", "very heavy (50k/s)", "flood (max rate)"};
        Map<String, Double> slowestOverall = new LinkedHashMap<>();
        for (int phase = 0; phase < rates.length; phase++) {
            stats.reset();
            long before = controller.getTotalPackets();
            long offered = feed(controller, pool, rates[phase], PHASE_SECONDS);
            long handled = controller.getTotalPackets() - before;
            appendRow(report, names[phase], offered / (double) PHASE_SECONDS, handled / (double) PHASE_SECONDS,
                    stats, packetData.size(), usedHeapMb());
            stats.slowestRefreshMs.forEach((k, v) -> slowestOverall.merge(k, v, Math::max));
        }

        // Drain: how long until the table has caught up once traffic stops.
        long drainStart = System.nanoTime();
        while (controller.getQueuedPacketCount() > 0 && System.nanoTime() - drainStart < 30_000_000_000L) {
            Thread.sleep(50);
        }
        double drainMs = (System.nanoTime() - drainStart) / 1e6;

        // Interaction on a full table.
        double filterMs = onFx(() -> {
            long t = System.nanoTime();
            filtered[0].setPredicate(p -> p.getInfo() != null && p.getInfo().contains("443"));
            tableRef[0].layout();
            return (System.nanoTime() - t) / 1e6;
        });
        int filteredRows = onFx(() -> filtered[0].size());
        double clearFilterMs = onFx(() -> {
            long t = System.nanoTime();
            filtered[0].setPredicate(p -> true);
            tableRef[0].scrollTo(filtered[0].size() - 1);
            tableRef[0].layout();
            return (System.nanoTime() - t) / 1e6;
        });
        double detailMs = onFx(() -> {
            long t = System.nanoTime();
            CapturedPacket p = packetData.get(packetData.size() / 2);
            assertNotNull(p.getRawPacket(), "compacted rows must still open in the inspector");
            new com.tracix.service.PacketInspectionService().inspect(p);
            return (System.nanoTime() - t) / 1e6;
        });

        System.gc();
        Thread.sleep(500);
        report.append(String.format("%nAfter load: table caught up in %.0f ms; %,d rows retained; %,d omitted from view; %,d processing drops%n",
                drainMs, packetData.size(), controller.getOmittedFromLiveViewCount(), controller.getProcessingDroppedPacketCount()));
        report.append(String.format("Heap after GC with full table: %,d MB%n", usedHeapMb()));
        report.append(String.format("Filter full table (%,d -> %,d rows): %.0f ms | clear filter + scroll to end: %.0f ms | open packet details: %.1f ms%n",
                packetData.size(), filteredRows, filterMs, clearFilterMs, detailMs));
        report.append("Slowest view refresh on the UI thread (ms):\n");
        slowestOverall.forEach((k, v) -> report.append(String.format("  %-38s %7.1f%n", k, v)));

        probes.shutdownNow();
        onFx(() -> { timer[0].stop(); stage[0].close(); return null; });
        controller.shutdown();

        System.out.println(report);
        Path out = Path.of("build", "load-report.txt");
        Files.createDirectories(out.getParent());
        Files.writeString(out, report.toString());

        assertTrue(packetData.size() > 0);
    }

    private static void timed(Stats stats, String name, Runnable action) {
        long t = System.nanoTime();
        try {
            action.run();
        } catch (RuntimeException e) {
            System.err.println(name + " refresh failed: " + e);
        }
        stats.slowestRefreshMs.merge(name, (System.nanoTime() - t) / 1e6, Math::max);
    }

    private static void appendRow(StringBuilder report, String name, double offered, double handled,
                                  Stats stats, int rows, long heapMb) {
        double avgGap = 0;
        synchronized (stats.frameGapsMs) {
            avgGap = stats.frameGapsMs.stream().mapToDouble(Double::doubleValue).average().orElse(0);
        }
        report.append(String.format("%-22s %9.0f %9.0f %8.1f %8.1f %8.1f %7d %7d %8.1f %8.1f %8d %7d%n",
                name, offered, handled, avgGap > 0 ? 1000 / avgGap : 0,
                pct(stats.frameGapsMs, 99), pct(stats.frameGapsMs, 100),
                count(stats.frameGapsMs, 100), count(stats.frameGapsMs, 250),
                pct(stats.pingMs, 99), pct(stats.pingMs, 100), rows, heapMb));
    }

    /**
     * Feeds frames on one thread, exactly like the app's single processor
     * thread. {@code rate == 0} means as fast as the pipeline can go.
     * Returns the number of frames offered.
     */
    private static long feed(DashboardController controller, List<Packet> pool, int rate, int seconds) {
        long start = System.nanoTime();
        long end = start + seconds * 1_000_000_000L;
        long sent = 0;
        int i = 0;
        while (true) {
            long now = System.nanoTime();
            if (now >= end) break;
            if (rate > 0) {
                long due = (long) ((now - start) / 1e9 * rate);
                if (sent >= due) {
                    Thread.onSpinWait();
                    continue;
                }
            }
            controller.processPacket(pool.get(i), Instant.now());
            i = (i + 1) % pool.size();
            sent++;
        }
        return sent;
    }
}
