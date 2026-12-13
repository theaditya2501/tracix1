package com.tracix.ui;

import com.tracix.analytics.Connection;
import com.tracix.analytics.DomainStat;
import com.tracix.analytics.app.ApplicationClassifier;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.image.PixelReader;
import javafx.scene.image.WritableImage;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.StackPane;
import org.junit.jupiter.api.Test;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.File;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AdaptiveRowTest {

    private static Label label(String text) {
        Label l = new Label(text);
        l.setMinWidth(javafx.scene.layout.Region.USE_PREF_SIZE);
        return l;
    }

    private static void layout(Parent root, double width, double height) {
        Scene scene = new Scene(root, width, height);
        root.applyCss();
        root.layout();
        // A second pass lets AdaptiveRow's swap settle, as the next pulse would.
        root.applyCss();
        root.layout();
        assertNotNull(scene);
    }

    @Test
    void collapsesPartsInOrderAndNeverTruncates() throws Exception {
        JavaFxTestSupport.runAndWait(() -> {
            for (double width : new double[]{600, 260, 200, 150}) {
                HBox row = new HBox(6);
                Label name = new Label("cdn-video-edge-17.netflix.com");
                name.setMaxWidth(Double.MAX_VALUE);
                HBox.setHgrow(name, Priority.ALWAYS);
                AdaptiveRow adaptive = AdaptiveRow.of(row).flexible(name, 60);
                Node spark = adaptive.part(label("~~~~~~~~"), null);
                Node scope = adaptive.part(label("WAN"), null);
                Node proto = adaptive.part(label("HTTPS"), label("•"));
                Label bytes = label("21.04 MB");
                row.getChildren().addAll(label("NF"), name, scope, proto, spark, bytes);
                adaptive.install(0);

                layout(new StackPane(row), width, 40);

                if (width >= 600) assertEquals(0, adaptive.getLevel(), "wide row shows everything");
                if (width <= 200) assertTrue(adaptive.getLevel() >= 2, "narrow row collapses the optional parts");
                assertFalse(TextOverflowTooltips.isTruncated(bytes, bytes.getText()), "bytes must never be cut at " + width);
                for (Node holder : List.of(scope, proto, spark)) {
                    holder.lookupAll(".label").forEach(n -> {
                        if (n instanceof Label l && l.isVisible()) {
                            assertFalse(TextOverflowTooltips.isTruncated(l, l.getText()),
                                    "'" + l.getText() + "' cut at width " + width);
                        }
                    });
                }
            }
        });
    }

    @Test
    void registrableDomainKeepsMeaningfulSuffix() {
        assertEquals("netflix.com", AnalyticsView.registrableDomain("cdn3.eu.netflix.com"));
        assertEquals("bbc.co.uk", AnalyticsView.registrableDomain("www.news.bbc.co.uk"));
        assertEquals("github.com", AnalyticsView.registrableDomain("github.com"));
        assertEquals("10.0.0.5", AnalyticsView.registrableDomain("10.0.0.5"));
    }

    /**
     * Renders the real dashboard cards at several window widths, writes PNG
     * snapshots to build/ui-snapshots for visual review, and fails if any
     * visible label inside the connection or domain cards is cut short.
     */
    @Test
    void dashboardCardsFitAtCommonWindowSizes() throws Exception {
        File outDir = new File("build/ui-snapshots");
        outDir.mkdirs();
        JavaFxTestSupport.runAndWait(() -> {
            for (double[] size : new double[][]{{1500, 900}, {1200, 800}, {1000, 700}, {820, 640}}) {
                AnalyticsView view = new AnalyticsView(ip -> ip);
                view.updateTopConnections(sampleConnections());
                view.updateTopDomains(sampleDomains());

                Parent root = view.getView();
                StackPane holder = new StackPane(root);
                holder.setStyle("-fx-background-color: #000000;");
                Scene scene = new Scene(holder, size[0], size[1]);
                scene.getStylesheets().add(AdaptiveRowTest.class.getResource("/dark-theme.css").toExternalForm());
                for (int pass = 0; pass < 3; pass++) {
                    holder.applyCss();
                    holder.layout();
                }

                WritableImage image = holder.snapshot(null, null);
                save(image, new File(outDir, String.format("dashboard-%dx%d.png", (int) size[0], (int) size[1])));

                List<String> cut = new ArrayList<>();
                int checked = 0;
                for (Node row : holder.lookupAll(".adaptive-row")) {
                    if (!treeVisible(row)) continue;
                    for (Node node : row.lookupAll(".label")) {
                        if (!(node instanceof Label l) || !treeVisible(l) || l.getText() == null || l.getText().isBlank()) continue;
                        checked++;
                        if (TextOverflowTooltips.isTruncated(l, l.getText()) && !isAllowedToEllipsize(l)) {
                            cut.add(l.getText());
                        }
                    }
                }
                assertTrue(checked > 20, "expected adaptive rows to be laid out, checked " + checked);
                assertTrue(cut.isEmpty(), "labels cut short at " + (int) size[0] + "px: " + cut);
            }
        });
    }

    @Test
    void topologyCardsShortenNamesInsteadOfCutting() throws Exception {
        File outDir = new File("build/ui-snapshots");
        outDir.mkdirs();
        JavaFxTestSupport.runAndWait(() -> {
            List<com.tracix.analytics.HostStat> hosts = new ArrayList<>();
            String[][] spec = {
                    {"192.168.1.20", "DESKTOP-7KQ2LMNOPQ.home.arpa.localdomain"},
                    {"192.168.1.31", "Living-Room-Chromecast-Ultra.lan"},
                    {"fe80::1c2b:3d4e:5f60:7182", "iPhone"},
                    {"192.168.1.44", "printer"},
            };
            for (String[] h : spec) {
                com.tracix.analytics.HostStat host = new com.tracix.analytics.HostStat(h[0]);
                host.setHostname(h[1]);
                host.addUpload(123_456_789L, "TCP");
                hosts.add(host);
            }
            TopologyView view = new TopologyView(() -> hosts, List::of, List::of, host -> {});
            view.renderTopology();
            StackPane holder = new StackPane(view.getView());
            Scene scene = new Scene(holder, 1200, 800);
            scene.getStylesheets().add(AdaptiveRowTest.class.getResource("/dark-theme.css").toExternalForm());
            for (int pass = 0; pass < 3; pass++) {
                holder.applyCss();
                holder.layout();
            }
            save(holder.snapshot(null, null), new File(outDir, "topology-1200x800.png"));

            List<String> cut = new ArrayList<>();
            int checked = 0;
            for (Node row : holder.lookupAll(".adaptive-row")) {
                if (!treeVisible(row)) continue;
                for (Node node : row.lookupAll(".label")) {
                    if (!(node instanceof Label l) || !treeVisible(l) || l.getText() == null || l.getText().isBlank()) continue;
                    checked++;
                    if (TextOverflowTooltips.isTruncated(l, l.getText())) cut.add(l.getText());
                }
            }
            assertTrue(checked >= 8, "expected topology cards to render, checked " + checked);
            // A last-resort cut is allowed only after the short form was tried.
            for (String text : cut) {
                assertFalse(text.contains("."), "full hostname was cut instead of using its short form: " + text);
            }
        });
    }

    private static boolean isAllowedToEllipsize(Label l) {
        // The flexible name in a connection row may shorten as a last resort,
        // always from the left so the meaningful end stays visible.
        return l.getTextOverrun() == javafx.scene.control.OverrunStyle.LEADING_ELLIPSIS;
    }

    private static boolean treeVisible(Node node) {
        for (Node p = node; p != null; p = p.getParent()) {
            if (!p.isVisible()) return false;
        }
        return true;
    }

    private static List<Connection> sampleConnections() {
        String[][] flows = {
                {"192.168.1.20", "52.94.236.248", "54012", "443", "TCP", "www.netflix.com"},
                {"192.168.1.20", "142.250.183.14", "54013", "443", "UDP", "rr5---sn-ci5gup-qxae.googlevideo.com"},
                {"192.168.1.31", "224.0.0.251", "5353", "5353", "mDNS", null},
                {"192.168.1.20", "2606:4700:4700:0000:0000:0000:0000:1111", "54020", "443", "TCP", "cloudflare-dns.com"},
                {"192.168.1.44", "157.240.16.52", "54100", "443", "TCP", "scontent.cdninstagram.com"},
                {"192.168.1.20", "13.107.42.14", "54101", "443", "TCP", null},
        };
        List<Connection> list = new ArrayList<>();
        int i = 1;
        for (String[] f : flows) {
            Connection c = new Connection(f[0], f[1], f[2], f[3], f[4]);
            c.addPacket(f[0], 1_000_000 * i++);
            if (f[5] != null) {
                c.setDomain(f[5]);
                c.setApplication(ApplicationClassifier.classifyDomain(f[5]));
            }
            list.add(c);
        }
        return list;
    }

    private static List<DomainStat> sampleDomains() {
        List<DomainStat> list = new ArrayList<>();
        String[] names = {"rr5---sn-ci5gup-qxae.googlevideo.com", "www.netflix.com", "scontent.cdninstagram.com",
                "edge-chat.facebook.com", "news.bbc.co.uk"};
        for (int i = 0; i < names.length; i++) {
            DomainStat d = new DomainStat(names[i]);
            d.addBytes(10_000_000L / (i + 1));
            list.add(d);
        }
        return list;
    }

    private static void save(WritableImage image, File file) {
        int w = (int) image.getWidth(), h = (int) image.getHeight();
        BufferedImage out = new BufferedImage(w, h, BufferedImage.TYPE_INT_ARGB);
        PixelReader reader = image.getPixelReader();
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                out.setRGB(x, y, reader.getArgb(x, y));
            }
        }
        try {
            ImageIO.write(out, "png", file);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
