package com.tracix.ui;

import com.tracix.controller.DashboardController;
import com.tracix.analytics.Connection;
import com.tracix.analytics.HostStat;
import com.tracix.analytics.app.AppInfo;
import com.tracix.analytics.Session;
import com.tracix.analytics.TimelineEvent;
import com.tracix.model.CapturedPacket;
import com.tracix.security.RiskEngine;
import com.tracix.security.SecurityRiskReport;
import com.tracix.security.Threat;
import com.tracix.ai.model.AIInsight;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleLongProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.*;
import javafx.scene.paint.Color;
import javafx.stage.Stage;

import java.awt.Desktop;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

public class HostDashboardWindow {

    private static final Map<String, Stage> OPEN_WINDOWS = new ConcurrentHashMap<>();
    private static final String TAB_PANE_KEY = "tracix.device-intelligence.tabs";

    public static void show(DashboardController controller, HostStat host, List<Connection> allConnections,
                            List<Session> allSessions, ObservableList<CapturedPacket> allPackets,
                            Function<String, String> domainResolver, List<TimelineEvent> timeline,
                            List<Threat> hostThreats) {
        show(controller, host, allConnections, allSessions, allPackets, domainResolver, timeline, hostThreats, 0);
    }

    public static void show(DashboardController controller, HostStat host, List<Connection> allConnections,
                            List<Session> allSessions, ObservableList<CapturedPacket> allPackets,
                            Function<String, String> domainResolver, List<TimelineEvent> timeline,
                            List<Threat> hostThreats, int initialTabIndex) {
        String windowKey = deviceWindowKey(host);
        Stage existing = OPEN_WINDOWS.get(windowKey);
        if (existing != null && existing.isShowing()) {
            Object tabs = existing.getProperties().get(TAB_PANE_KEY);
            if (tabs instanceof TabPane existingTabs && initialTabIndex >= 0 && initialTabIndex < existingTabs.getTabs().size()) {
                existingTabs.getSelectionModel().select(initialTabIndex);
            }
            // Respect the user's window state. Background refreshes must never
            // restore a minimized Device Intelligence window.
            if (!existing.isIconified()) {
                existing.toFront();
                existing.requestFocus();
            }
            return;
        }

        Stage stage = new Stage();
        OPEN_WINDOWS.put(windowKey, stage);
        stage.setOnHidden(event -> OPEN_WINDOWS.remove(windowKey, stage));
        stage.setTitle("Host Intelligence — " + host.getIp());

        VBox root = new VBox(16);
        root.setPadding(new Insets(20));
        root.setStyle("-fx-background-color: #070707;");

        // --- Luxury Device Identity Hero Card ---
        HBox heroCard = new HBox(18);
        heroCard.setAlignment(Pos.CENTER_LEFT);
        heroCard.setPadding(new Insets(16, 22, 16, 22));
        heroCard.setStyle("-fx-background-color: linear-gradient(to bottom right, rgba(19, 27, 46, 0.95), rgba(11, 15, 27, 0.98)); " +
                "-fx-background-radius: 14px; -fx-border-color: rgba(214, 184, 117, 0.25); -fx-border-radius: 14px; -fx-border-width: 1px; " +
                "-fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.45), 18, 0, 0, 5);");

        StackPane avatar = new StackPane();
        avatar.setPrefSize(52, 52);
        avatar.setMaxSize(52, 52);
        avatar.setStyle("-fx-background-color: linear-gradient(to bottom right, rgba(14, 165, 233, 0.22), rgba(139, 92, 246, 0.22)); " +
                "-fx-background-radius: 12px; -fx-border-color: rgba(214, 184, 117, 0.45); -fx-border-radius: 12px; -fx-border-width: 1px;");
        Label glyphLabel = new Label(host.getDeviceGlyph());
        glyphLabel.setStyle("-fx-font-size: 26px;");
        avatar.getChildren().add(glyphLabel);

        VBox heroInfo = new VBox(4);
        HBox titleRow = new HBox(10);
        titleRow.setAlignment(Pos.CENTER_LEFT);

        Label heroDeviceName = new Label(host.getFullDeviceName());
        heroDeviceName.setStyle("-fx-font-size: 19px; -fx-font-weight: 800; -fx-text-fill: #F8FAFC; -fx-letter-spacing: 0.3px;");

        if (!host.getDeviceBrand().equals("-")) {
            Label brandBadge = new Label(host.getDeviceBrand().toUpperCase(Locale.ROOT));
            brandBadge.setStyle("-fx-background-color: rgba(214, 184, 117, 0.16); -fx-text-fill: #D6B875; -fx-font-size: 10px; -fx-font-weight: 800; -fx-padding: 2 8; -fx-background-radius: 6px; -fx-border-color: rgba(214, 184, 117, 0.35); -fx-border-radius: 6px;");
            titleRow.getChildren().addAll(heroDeviceName, brandBadge);
        } else {
            titleRow.getChildren().add(heroDeviceName);
        }

        HBox metaRow = new HBox(10);
        metaRow.setAlignment(Pos.CENTER_LEFT);
        Label ipBadge = new Label("IP: " + host.getIp());
        ipBadge.setStyle("-fx-font-size: 11.5px; -fx-text-fill: #94A3B8; -fx-font-family: monospace;");
        Label macBadge = new Label("MAC: " + host.getMacAddress());
        macBadge.setStyle("-fx-font-size: 11.5px; -fx-text-fill: #64748B; -fx-font-family: monospace;");
        Label osBadge = new Label("OS: " + host.getOperatingSystem());
        osBadge.setStyle("-fx-font-size: 11.5px; -fx-text-fill: #00D2FF; -fx-font-weight: 700;");

        Label dot1 = new Label("•"); dot1.setStyle("-fx-text-fill: #334155;");
        Label dot2 = new Label("•"); dot2.setStyle("-fx-text-fill: #334155;");
        metaRow.getChildren().addAll(ipBadge, dot1, macBadge, dot2, osBadge);
        heroInfo.getChildren().addAll(titleRow, metaRow);

        Region heroSpacer = new Region();
        HBox.setHgrow(heroSpacer, Priority.ALWAYS);

        VBox rightHero = new VBox(3);
        rightHero.setAlignment(Pos.CENTER_RIGHT);
        Label bwLabel = new Label(formatBytes(host.getTotalBytes()));
        bwLabel.setStyle("-fx-font-size: 17px; -fx-font-weight: 800; -fx-text-fill: #00D2FF; -fx-font-family: monospace;");
        Label pktLabel = new Label(String.format("%,d packets analyzed", host.getPacketCount()));
        pktLabel.setStyle("-fx-font-size: 11px; -fx-text-fill: #64748B;");
        rightHero.getChildren().addAll(bwLabel, pktLabel);

        heroCard.getChildren().addAll(avatar, heroInfo, heroSpacer, rightHero);

        TabPane tabPane = new TabPane();
        tabPane.setStyle("-fx-background-color: transparent;");
        stage.getProperties().put(TAB_PANE_KEY, tabPane);

        // ==========================================
        // 1. OVERVIEW TAB (Item 28)
        // ==========================================
        VBox overviewBox = new VBox(14);
        overviewBox.setPadding(new Insets(16));

        // Identity Card
        VBox idCard = createCard("Device Identity & Posture");
        HBox modelRow = createStatRow("Device Brand / Model", host.getFullDeviceName());
        HBox osRow = createStatRow("Operating System", host.getOperatingSystem());
        Label confBadge = new Label(host.getConfidenceString());
        confBadge.setStyle("-fx-background-color: rgba(214, 184, 117, 0.15); -fx-text-fill: #D6B875; -fx-font-weight: 800; -fx-padding: 2 7; -fx-background-radius: 4px; -fx-font-size: 11px;");
        osRow.getChildren().add(confBadge);

        HBox devTypeRow = createStatRow("Device Type", host.getDeviceType());

        // Groq AI Identification Action
        Button aiOsBtn = new Button("AI-assisted identification");
        aiOsBtn.setStyle("-fx-font-size: 11px; -fx-font-weight: bold; -fx-background-color: rgba(124, 58, 237, 0.25); -fx-text-fill: #C4B5FD; -fx-border-color: #8B5CF6; -fx-border-radius: 4px; -fx-background-radius: 4px; -fx-cursor: hand; -fx-padding: 3 9;");
        Label aiOsStatus = new Label();
        aiOsStatus.setStyle("-fx-font-size: 11px; -fx-text-fill: #D6B875;");

        aiOsBtn.setOnAction(e -> {
            aiOsBtn.setDisable(true);
            aiOsStatus.setText("Analyzing collected telemetry with the configured AI model");
            controller.identifyHostWithAI(host, success -> javafx.application.Platform.runLater(() -> {
                aiOsBtn.setDisable(false);
                if (success) {
                    aiOsStatus.setText("AI classification received: " + host.getFullDeviceName());
                    aiOsStatus.setStyle("-fx-font-size: 11px; -fx-text-fill: #22C55E; -fx-font-weight: bold;");
                    heroDeviceName.setText(host.getFullDeviceName());
                    glyphLabel.setText(host.getDeviceGlyph());
                    osBadge.setText("OS: " + host.getOperatingSystem());
                    if (modelRow.getChildren().size() > 1 && modelRow.getChildren().get(1) instanceof Label) {
                        ((Label) modelRow.getChildren().get(1)).setText(host.getFullDeviceName());
                    }
                    if (osRow.getChildren().size() > 1 && osRow.getChildren().get(1) instanceof Label) {
                        ((Label) osRow.getChildren().get(1)).setText(host.getOperatingSystem());
                    }
                    if (devTypeRow.getChildren().size() > 1 && devTypeRow.getChildren().get(1) instanceof Label) {
                        ((Label) devTypeRow.getChildren().get(1)).setText(host.getDeviceType());
                    }
                    confBadge.setText(host.getConfidenceString());
                    confBadge.setStyle("-fx-background-color: rgba(34, 197, 94, 0.2); -fx-text-fill: #22C55E; -fx-font-weight: 800; -fx-padding: 2 7; -fx-background-radius: 4px; -fx-font-size: 11px;");
                } else {
                    aiOsStatus.setText("AI identification inconclusive or API unreachable.");
                    aiOsStatus.setStyle("-fx-font-size: 11px; -fx-text-fill: #F59E0B;");
                }
            }));
        });

        HBox aiRow = new HBox(8, new Label("Groq AI Engine:"), aiOsBtn, aiOsStatus);
        aiRow.setAlignment(Pos.CENTER_LEFT);
        aiRow.getChildren().get(0).setStyle("-fx-font-weight: bold; -fx-font-size: 13px; -fx-min-width: 160px; -fx-text-fill: #94A3B8;");

        String riskText;
        String riskColor;
        if (hostThreats == null || hostThreats.isEmpty()) {
            if (host.getPacketCount() < 25) {
                riskText = "Awaiting Telemetry";
                riskColor = "#94A3B8";
            } else {
                riskText = "No Anomalous Indicators Observed";
                riskColor = "#10B981";
            }
        } else {
            riskText = hostThreats.size() + " Alert" + (hostThreats.size() > 1 ? "s" : "") + " Observed";
            riskColor = "#EF4444";
        }
        HBox riskRow = createStatRow("Security Risk Posture", riskText);
        riskRow.getChildren().get(1).setStyle("-fx-font-weight: bold; -fx-text-fill: " + riskColor + ";");

        idCard.getChildren().addAll(
                modelRow,
                createStatRow("IP Address", host.getIp()),
                createStatRow("Hostname", host.hasMeaningfulHostname() ? host.getHostname() : "Not advertised"),
                devTypeRow,
                osRow,
                aiRow,
                createStatRow("Hardware Vendor", host.getVendor()),
                riskRow
        );

        // Quick Traffic Card
        VBox trafficCard = createCard("Traffic Volume & Activity");
        trafficCard.getChildren().addAll(
                createStatRow("Total Volume", formatBytes(host.getTotalBytes())),
                createStatRow("Upload Volume", formatBytes(host.getUploadBytes())),
                createStatRow("Download Volume", formatBytes(host.getDownloadBytes())),
                createStatRow("Total Packets", String.format("%,d", host.getPacketCount())),
                createStatRow("Active Connections", String.valueOf(host.getConnectionCount())),
                createStatRow("Current State", host.isActiveNow() ? "Active Now" : "Idle")
        );

        HBox topGrid = new HBox(14, idCard, trafficCard);
        HBox.setHgrow(idCard, Priority.ALWAYS);
        HBox.setHgrow(trafficCard, Priority.ALWAYS);

        // Device Security Assessment Card
        VBox aiCard = createCard("Device Security Assessment");
        Button aiButton = new Button("Analyze Device Security");
        aiButton.getStyleClass().addAll("button", "btn-ai");
        aiButton.setStyle("-fx-font-size: 12px; -fx-pref-width: 220px; -fx-background-color: #6D28D9; -fx-text-fill: #FFFFFF; -fx-border-color: #7C3AED; -fx-cursor: hand;");

        VBox aiContentBox = new VBox(5);
        Label aiPlaceholder = new Label("Click above to synthesize this device's traffic profile, active services, and behavioral anomalies.");
        aiPlaceholder.setWrapText(true);
        aiPlaceholder.setStyle("-fx-font-size: 13px; -fx-text-fill: #64748B;");
        aiContentBox.getChildren().add(aiPlaceholder);

        aiButton.setOnAction(e -> {
            aiButton.setDisable(true);
            aiContentBox.getChildren().clear();
            Label loading = new Label("Synthesizing device telemetry...");
            loading.setStyle("-fx-text-fill: #D6B875;");
            aiContentBox.getChildren().add(loading);

            controller.generateHostInsights(host.getIp(), report -> {
                aiContentBox.getChildren().clear();
                if (report != null && !report.getInsights().isEmpty()) {
                    for (AIInsight insight : report.getInsights()) {
                        Label bullet = new Label("• " + insight.getContent());
                        bullet.setWrapText(true);
                        bullet.setStyle("-fx-font-size: 13px; -fx-text-fill: #E2E8F0;");
                        aiContentBox.getChildren().add(bullet);
                    }
                } else {
                    aiContentBox.getChildren().add(new Label("No device insights generated."));
                }
                aiButton.setDisable(false);
            });
        });

        aiCard.getChildren().addAll(aiButton, aiContentBox);

        // Application Breakdown Card
        VBox appsCard = createCard("Observed Applications & Behavioral Activity");
        if (host.getDetectedApplications().isEmpty()) {
            Label noApps = new Label("No specific web applications identified on this device yet. Live telemetry will automatically classify flows from YouTube, Discord, Spotify, GitHub, Netflix, Steam, etc.");
            noApps.setWrapText(true);
            noApps.setStyle("-fx-text-fill: #64748B; -fx-font-size: 12px;");
            appsCard.getChildren().add(noApps);
        } else {
            long hostTotal = Math.max(1, host.getTotalBytes());
            for (AppInfo app : host.getDetectedApplications()) {
                long bytes = host.getApplicationBytes().getOrDefault(app.getName(), 0L);
                double pct = (double) bytes / hostTotal;
                String color = app.getColorHex();

                Label mono = new Label(app.getMonogram());
                mono.setStyle("-fx-background-color: " + color + "33; -fx-text-fill: " + color + "; -fx-font-weight: 900; -fx-font-size: 10px; -fx-padding: 2 6; -fx-background-radius: 4px; -fx-border-color: " + color + "; -fx-border-radius: 4px; -fx-border-width: 0.8px;");

                Label name = new Label(app.getName());
                name.setStyle("-fx-text-fill: #F8FAFC; -fx-font-weight: bold; -fx-font-size: 12.5px;");

                Label cat = new Label(app.getCategory());
                cat.setStyle("-fx-text-fill: " + color + "; -fx-font-size: 9.5px; -fx-font-weight: bold; -fx-background-color: " + color + "18; -fx-padding: 1 5; -fx-background-radius: 4px;");

                Region sp = new Region();
                HBox.setHgrow(sp, Priority.ALWAYS);

                Label bLabel = new Label(formatBytes(bytes) + " (" + String.format("%.1f%%", pct * 100) + ")");
                bLabel.setStyle("-fx-text-fill: #D6B875; -fx-font-family: monospace; -fx-font-weight: bold; -fx-font-size: 12px;");

                HBox appHeader = new HBox(8, mono, name, cat, sp, bLabel);
                appHeader.setAlignment(Pos.CENTER_LEFT);

                ProgressBar pb = new ProgressBar(pct);
                pb.setStyle("-fx-accent: " + color + "; -fx-background-color: rgba(255, 255, 255, 0.08); -fx-background-radius: 3px; -fx-pref-height: 4px;");
                pb.setMaxWidth(Double.MAX_VALUE);

                VBox appRow = new VBox(4, appHeader, pb);
                appRow.setStyle("-fx-background-color: rgba(255, 255, 255, 0.025); -fx-padding: 6 10; -fx-background-radius: 8px; -fx-border-color: rgba(255, 255, 255, 0.06); -fx-border-radius: 8px; -fx-border-width: 1px;");
                appsCard.getChildren().add(appRow);
            }
        }

        // Camera Live Feed & Control Card
        boolean isCamera = (host.getDeviceType() + " " + host.getOperatingSystem() + " " + host.getVendor() + " " + host.getActiveServicesSummary() + " " + host.getTopApplicationSummary()).toLowerCase(Locale.ROOT).contains("camera") ||
                (host.getDeviceType() + " " + host.getOperatingSystem() + " " + host.getVendor() + " " + host.getActiveServicesSummary()).toLowerCase(Locale.ROOT).contains("onvif") ||
                (host.getDeviceType() + " " + host.getOperatingSystem() + " " + host.getVendor() + " " + host.getActiveServicesSummary()).toLowerCase(Locale.ROOT).contains("rtsp") ||
                host.getVendor().toLowerCase(Locale.ROOT).contains("hikvision") ||
                host.getVendor().toLowerCase(Locale.ROOT).contains("dahua") ||
                host.getVendor().toLowerCase(Locale.ROOT).contains("tapo") ||
                host.getVendor().toLowerCase(Locale.ROOT).contains("reolink") ||
                host.getVendor().toLowerCase(Locale.ROOT).contains("tuya");

        if (isCamera) {
            VBox cameraCard = createCard("📷 Camera Live Feeds & Management Hub");
            Label camDesc = new Label("Discovered ONVIF/RTSP surveillance camera or smart streaming device on local network.");
            camDesc.setStyle("-fx-text-fill: #94A3B8; -fx-font-size: 12px;");

            String mainRtsp = "rtsp://" + host.getIp() + ":554/live/ch0";
            String subRtsp = "rtsp://" + host.getIp() + ":554/stream1";
            String tapoRtsp = "rtsp://admin:admin@" + host.getIp() + ":554/stream1";
            String hikRtsp = "rtsp://admin:admin@" + host.getIp() + ":554/Streaming/Channels/101";

            Button openWebBtn = new Button("🌐 Open Web Console");
            openWebBtn.setStyle("-fx-background-color: #A88A4B; -fx-text-fill: #FFFFFF; -fx-font-weight: bold; -fx-font-size: 11px; -fx-cursor: hand; -fx-padding: 4 10; -fx-background-radius: 4px;");
            openWebBtn.setOnAction(e -> {
                try {
                    if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                        Desktop.getDesktop().browse(new URI("http://" + host.getIp()));
                    }
                } catch (Exception ignored) {}
            });

            Button copyMainBtn = new Button("📋 Copy Main RTSP");
            copyMainBtn.setStyle("-fx-background-color: rgba(214, 184, 117, 0.12); -fx-text-fill: #D6B875; -fx-border-color: rgba(214, 184, 117, 0.35); -fx-font-size: 11px; -fx-cursor: hand; -fx-padding: 4 10; -fx-background-radius: 6px; -fx-border-radius: 6px;");
            copyMainBtn.setOnAction(e -> {
                ClipboardContent content = new ClipboardContent();
                content.putString(mainRtsp);
                Clipboard.getSystemClipboard().setContent(content);
                copyMainBtn.setText("✓ Copied!");
            });

            Button copySubBtn = new Button("📋 Copy Sub RTSP");
            copySubBtn.setStyle("-fx-background-color: rgba(167, 139, 250, 0.12); -fx-text-fill: #A78BFA; -fx-border-color: rgba(167, 139, 250, 0.35); -fx-font-size: 11px; -fx-cursor: hand; -fx-padding: 4 10; -fx-background-radius: 6px; -fx-border-radius: 6px;");
            copySubBtn.setOnAction(e -> {
                ClipboardContent content = new ClipboardContent();
                content.putString(subRtsp);
                Clipboard.getSystemClipboard().setContent(content);
                copySubBtn.setText("✓ Copied!");
            });

            Button launchVlcBtn = new Button("🎬 Test Stream in VLC");
            launchVlcBtn.setStyle("-fx-background-color: #D97706; -fx-text-fill: #FFFFFF; -fx-font-weight: bold; -fx-font-size: 11px; -fx-cursor: hand; -fx-padding: 4 10; -fx-background-radius: 4px;");
            launchVlcBtn.setOnAction(e -> {
                try {
                    new ProcessBuilder("cmd", "/c", "start", "vlc", mainRtsp).start();
                } catch (Exception ex) {
                    ClipboardContent content = new ClipboardContent();
                    content.putString("vlc " + mainRtsp);
                    Clipboard.getSystemClipboard().setContent(content);
                    launchVlcBtn.setText("✓ VLC Command Copied!");
                }
            });

            HBox camButtons = new HBox(10, openWebBtn, copyMainBtn, copySubBtn, launchVlcBtn);
            camButtons.setAlignment(Pos.CENTER_LEFT);

            VBox urlList = new VBox(4);
            urlList.setPadding(new Insets(6, 0, 0, 0));
            urlList.getChildren().addAll(
                    createStatRow("Main RTSP Stream", mainRtsp),
                    createStatRow("Sub RTSP Stream", subRtsp),
                    createStatRow("Tapo / Tuya Preset", tapoRtsp),
                    createStatRow("Hikvision / Dahua Preset", hikRtsp),
                    createStatRow("ONVIF Port", "3702 (WS-Discovery) / 2020 / 80")
            );

            cameraCard.getChildren().addAll(camDesc, camButtons, urlList);
            overviewBox.getChildren().addAll(topGrid, cameraCard, appsCard, aiCard);
        } else {
            overviewBox.getChildren().addAll(topGrid, appsCard, aiCard);
        }

        ScrollPane overviewScroll = new ScrollPane(overviewBox);
        overviewScroll.setFitToWidth(true);
        overviewScroll.setStyle("-fx-background: #090C15; -fx-background-color: #090C15;");

        Tab overviewTab = new Tab("Overview");
        overviewTab.setContent(overviewScroll);
        overviewTab.setClosable(false);

        // ==========================================
        // 2. UPGRADED PER-DEVICE PACKETS TAB
        // ==========================================
        VBox packetsBox = new VBox(10);
        packetsBox.setPadding(new Insets(14));

        String hostIp = host.getIp();

        // 6. Live Throughput & Packet Gauge Bar
        HBox gaugeBar = new HBox(12);
        gaugeBar.setAlignment(Pos.CENTER_LEFT);
        gaugeBar.setStyle("-fx-background-color: linear-gradient(to right, #0F1424, #0B0F1A); -fx-padding: 9 16; -fx-background-radius: 8px; -fx-border-color: #1A2438; -fx-border-radius: 8px;");

        Label gaugeVol = new Label("Total Volume: " + formatBytes(host.getTotalBytes()));
        gaugeVol.setStyle("-fx-text-fill: #F8FAFC; -fx-font-weight: bold; -fx-font-size: 11.5px;");

        Label gaugeUp = new Label("▲ Upload: " + formatBytes(host.getUploadBytes()));
        gaugeUp.setStyle("-fx-text-fill: #D6B875; -fx-font-weight: bold; -fx-font-size: 11px;");

        Label gaugeDown = new Label("▼ Download: " + formatBytes(host.getDownloadBytes()));
        gaugeDown.setStyle("-fx-text-fill: #10B981; -fx-font-weight: bold; -fx-font-size: 11px;");

        Label gaugePkts = new Label("Packets: " + String.format("%,d", host.getPacketCount()));
        gaugePkts.setStyle("-fx-text-fill: #C4B5FD; -fx-font-weight: bold; -fx-font-size: 11px;");

        Region gaugeSpacer = new Region();
        HBox.setHgrow(gaugeSpacer, Priority.ALWAYS);

        ToggleButton autoScrollToggle = new ToggleButton("⏺ Auto-Scroll: LIVE");
        autoScrollToggle.setSelected(true);
        autoScrollToggle.setStyle("-fx-font-size: 10.5px; -fx-padding: 3 9; -fx-background-color: rgba(16, 185, 129, 0.16); -fx-text-fill: #34D399; -fx-border-color: #059669; -fx-border-radius: 4px; -fx-background-radius: 4px; -fx-font-weight: bold; -fx-cursor: hand;");
        autoScrollToggle.setTooltip(new Tooltip("Auto-scroll is active. Click any packet to pause inspection, or click to toggle."));

        gaugeBar.getChildren().addAll(gaugeVol, new Separator(javafx.geometry.Orientation.VERTICAL), gaugeUp, gaugeDown, gaugePkts, gaugeSpacer, autoScrollToggle);

        // 5. Quick Protocol Filter Chips
        HBox chipBox = new HBox(8);
        chipBox.setAlignment(Pos.CENTER_LEFT);

        String[] chipLabels = {"All", "🌐 Web (HTTP/TLS)", "📹 Video (RTSP/ONVIF)", "🔍 DNS", "🔑 Credentials", "⚡ TCP/UDP"};
        final String[] selectedChip = {"All"};

        // Filter controls
        TextField packetSearch = new TextField();
        packetSearch.setPromptText("Search protocol, port, or payload info...");
        packetSearch.setPrefWidth(260);
        packetSearch.setStyle("-fx-background-color: #0F172A; -fx-text-fill: #E2E8F0; -fx-border-color: #334155; -fx-border-radius: 4px; -fx-background-radius: 4px; -fx-font-size: 11px;");

        ComboBox<String> directionFilter = new ComboBox<>();
        directionFilter.getItems().addAll("All Device Flows", "Outgoing Only (Sent ↑)", "Incoming Only (Recv ↓)");
        directionFilter.setValue("All Device Flows");
        directionFilter.setStyle("-fx-font-size: 11px;");

        Label packetStatsLabel = new Label();
        packetStatsLabel.setStyle("-fx-font-size: 11px; -fx-text-fill: #D6B875; -fx-font-weight: bold;");

        FilteredList<CapturedPacket> hostPackets = new FilteredList<>(allPackets, p ->
                hostIp.equalsIgnoreCase(p.getSource()) || hostIp.equalsIgnoreCase(p.getDestination())
        );

        Runnable applyPktFilter = () -> {
            String q = packetSearch.getText() != null ? packetSearch.getText().trim().toLowerCase(Locale.ROOT) : "";
            String dir = directionFilter.getValue();
            String chip = selectedChip[0];

            hostPackets.setPredicate(p -> {
                boolean isSrc = hostIp.equalsIgnoreCase(p.getSource());
                boolean isDst = hostIp.equalsIgnoreCase(p.getDestination());
                if (!isSrc && !isDst) return false;

                if ("Outgoing Only (Sent ↑)".equals(dir) && !isSrc) return false;
                if ("Incoming Only (Recv ↓)".equals(dir) && !isDst) return false;

                String proto = p.getProtocol() != null ? p.getProtocol().toLowerCase(Locale.ROOT) : "";
                String info = p.getInfo() != null ? p.getInfo().toLowerCase(Locale.ROOT) : "";
                String sPort = p.getSourcePort() != null ? p.getSourcePort() : "";
                String dPort = p.getDestinationPort() != null ? p.getDestinationPort() : "";

                if ("🌐 Web (HTTP/TLS)".equals(chip)) {
                    if (!proto.contains("http") && !proto.contains("tls") && !proto.contains("ssl") && !sPort.equals("80") && !dPort.equals("80") && !sPort.equals("443") && !dPort.equals("443")) return false;
                } else if ("📹 Video (RTSP/ONVIF)".equals(chip)) {
                    if (!proto.contains("rtsp") && !proto.contains("onvif") && !proto.contains("rtmp") && !sPort.equals("554") && !dPort.equals("554") && !sPort.equals("3702") && !dPort.equals("3702")) return false;
                } else if ("🔍 DNS".equals(chip)) {
                    if (!proto.contains("dns") && !sPort.equals("53") && !dPort.equals("53")) return false;
                } else if ("🔑 Credentials".equals(chip)) {
                    if (detectPlaintextCredentials(p) == null) return false;
                } else if ("⚡ TCP/UDP".equals(chip)) {
                    if (!proto.contains("tcp") && !proto.contains("udp")) return false;
                }

                if (q.isEmpty()) return true;

                String remote = isSrc ? p.getDestination() : p.getSource();
                return proto.contains(q) || info.contains(q) || sPort.contains(q) || dPort.contains(q) ||
                        (remote != null && remote.toLowerCase(Locale.ROOT).contains(q));
            });

            long outCount = hostPackets.stream().filter(p -> hostIp.equalsIgnoreCase(p.getSource())).count();
            long inCount = hostPackets.stream().filter(p -> hostIp.equalsIgnoreCase(p.getDestination())).count();
            packetStatsLabel.setText(String.format("Showing %,d Packets (%,d Sent ↑, %,d Recv ↓)", hostPackets.size(), outCount, inCount));
        };

        for (String cLabel : chipLabels) {
            Button chip = new Button(cLabel);
            chip.setStyle("-fx-background-color: rgba(255, 255, 255, 0.05); -fx-text-fill: #E2E8F0; -fx-font-size: 10.5px; -fx-padding: 3 9; -fx-background-radius: 12px; -fx-border-color: rgba(255, 255, 255, 0.08); -fx-border-radius: 12px; -fx-cursor: hand;");
            if (cLabel.equals("All")) {
                chip.setStyle("-fx-background-color: #A88A4B; -fx-text-fill: #FFFFFF; -fx-font-weight: bold; -fx-font-size: 10.5px; -fx-padding: 3 9; -fx-background-radius: 12px; -fx-border-color: #D6B875; -fx-border-radius: 12px; -fx-cursor: hand;");
            }
            chip.setOnAction(e -> {
                selectedChip[0] = cLabel;
                for (javafx.scene.Node n : chipBox.getChildren()) {
                    if (n instanceof Button b) {
                        if (b.getText().equals(cLabel)) {
                            b.setStyle("-fx-background-color: #A88A4B; -fx-text-fill: #FFFFFF; -fx-font-weight: bold; -fx-font-size: 10.5px; -fx-padding: 3 9; -fx-background-radius: 12px; -fx-border-color: #D6B875; -fx-border-radius: 12px; -fx-cursor: hand;");
                        } else {
                            b.setStyle("-fx-background-color: rgba(255, 255, 255, 0.05); -fx-text-fill: #E2E8F0; -fx-font-size: 10.5px; -fx-padding: 3 9; -fx-background-radius: 12px; -fx-border-color: rgba(255, 255, 255, 0.08); -fx-border-radius: 12px; -fx-cursor: hand;");
                        }
                    }
                }
                applyPktFilter.run();
            });
            chipBox.getChildren().add(chip);
        }

        packetSearch.textProperty().addListener((o, ov, nv) -> applyPktFilter.run());
        directionFilter.setOnAction(e -> applyPktFilter.run());

        Region tbSpacer = new Region();
        HBox.setHgrow(tbSpacer, Priority.ALWAYS);

        HBox pktToolbar = new HBox(10, packetSearch, directionFilter, chipBox, tbSpacer, packetStatsLabel);
        pktToolbar.setAlignment(Pos.CENTER_LEFT);

        // Packet Table
        TableView<CapturedPacket> packetTable = new TableView<>(hostPackets);
        packetTable.setStyle("-fx-background-color: #070707; -fx-border-color: rgba(255, 255, 255, 0.06); -fx-border-radius: 10px;");

        TableColumn<CapturedPacket, Number> pNumCol = new TableColumn<>("#");
        pNumCol.setCellValueFactory(c -> new SimpleIntegerProperty(c.getValue().getNumber()));
        pNumCol.setPrefWidth(55);

        TableColumn<CapturedPacket, String> pTimeCol = new TableColumn<>("Time");
        pTimeCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getTime()));
        pTimeCol.setPrefWidth(85);

        TableColumn<CapturedPacket, String> pDirCol = new TableColumn<>("Flow");
        pDirCol.setPrefWidth(75);
        pDirCol.setCellValueFactory(c -> {
            boolean isSrc = hostIp.equalsIgnoreCase(c.getValue().getSource());
            return new SimpleStringProperty(isSrc ? "SENT ↑" : "RECV ↓");
        });
        pDirCol.setCellFactory(col -> new TableCell<CapturedPacket, String>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setStyle("");
                } else {
                    setText(item);
                    if (item.contains("SENT")) {
                        setStyle("-fx-text-fill: #D6B875; -fx-font-weight: bold; -fx-font-size: 11px;");
                    } else {
                        setStyle("-fx-text-fill: #10B981; -fx-font-weight: bold; -fx-font-size: 11px;");
                    }
                }
            }
        });

        TableColumn<CapturedPacket, String> pEndpointCol = new TableColumn<>("Remote Endpoint");
        pEndpointCol.setPrefWidth(210);
        pEndpointCol.setCellValueFactory(c -> {
            CapturedPacket p = c.getValue();
            boolean isSrc = hostIp.equalsIgnoreCase(p.getSource());
            String remoteIp = isSrc ? p.getDestination() : p.getSource();
            String remotePort = isSrc ? p.getDestinationPort() : p.getSourcePort();
            String domain = domainResolver != null ? domainResolver.apply(remoteIp) : null;
            String portStr = (remotePort != null && !remotePort.isEmpty()) ? ":" + remotePort : "";
            if (domain != null && !domain.isEmpty()) {
                return new SimpleStringProperty(domain + portStr);
            }
            return new SimpleStringProperty((remoteIp != null ? remoteIp : "-") + portStr);
        });

        TableColumn<CapturedPacket, String> pProtoCol = new TableColumn<>("Protocol");
        pProtoCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getProtocol()));
        pProtoCol.setPrefWidth(80);
        pProtoCol.setCellFactory(col -> new TableCell<CapturedPacket, String>() {
            @Override
            protected void updateItem(String proto, boolean empty) {
                super.updateItem(proto, empty);
                if (empty || proto == null) {
                    setText(null);
                    setGraphic(null);
                } else {
                    Label l = new Label(proto);
                    l.setStyle("-fx-background-color: rgba(99, 102, 241, 0.2); -fx-text-fill: #818CF8; -fx-font-weight: bold; -fx-padding: 2 6; -fx-background-radius: 4; -fx-font-size: 10px;");
                    setGraphic(l);
                    setText(null);
                }
            }
        });

        // 2. Plaintext Credentials & Security Column
        TableColumn<CapturedPacket, String> pSecCol = new TableColumn<>("Security / Auth");
        pSecCol.setPrefWidth(125);
        pSecCol.setCellValueFactory(c -> {
            CapturedPacket p = c.getValue();
            String cred = detectPlaintextCredentials(p);
            if (cred != null) return new SimpleStringProperty("CREDENTIAL");
            String proto = p.getProtocol() != null ? p.getProtocol().toUpperCase(Locale.ROOT) : "";
            if (proto.contains("TLS") || proto.contains("SSL") || "443".equals(p.getDestinationPort())) {
                return new SimpleStringProperty("ENCRYPTED");
            }
            return new SimpleStringProperty("CLEARTEXT");
        });
        pSecCol.setCellFactory(col -> new TableCell<CapturedPacket, String>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setGraphic(null);
                } else {
                    Label l = new Label();
                    if ("CREDENTIAL".equals(item)) {
                        l.setText("🔑 CREDENTIAL");
                        l.setStyle("-fx-background-color: rgba(239, 68, 68, 0.25); -fx-text-fill: #F87171; -fx-font-weight: 800; -fx-padding: 2 6; -fx-background-radius: 4; -fx-font-size: 10px; -fx-border-color: #EF4444; -fx-border-radius: 4px;");
                    } else if ("ENCRYPTED".equals(item)) {
                        l.setText("🔒 TLS Encrypted");
                        l.setStyle("-fx-background-color: rgba(16, 185, 129, 0.15); -fx-text-fill: #10B981; -fx-font-size: 10px; -fx-padding: 2 5; -fx-background-radius: 4;");
                    } else {
                        l.setText("Cleartext Wire");
                        l.setStyle("-fx-text-fill: #64748B; -fx-font-size: 10px;");
                    }
                    setGraphic(l);
                    setText(null);
                }
            }
        });

        TableColumn<CapturedPacket, String> pLenCol = new TableColumn<>("Length");
        pLenCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getLength() + " B"));
        pLenCol.setPrefWidth(75);

        TableColumn<CapturedPacket, String> pInfoCol = new TableColumn<>("Packet Summary / Telemetry");
        pInfoCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getInfo()));
        pInfoCol.setPrefWidth(320);

        packetTable.getColumns().addAll(pNumCol, pTimeCol, pDirCol, pEndpointCol, pProtoCol, pSecCol, pLenCol, pInfoCol);

        // 1. Wireshark-Style Hex & Payload Inspector Pane
        VBox inspectorBox = new VBox(6);
        inspectorBox.setPadding(new Insets(10));
        inspectorBox.setStyle("-fx-background-color: #070707; -fx-border-color: rgba(255, 255, 255, 0.06); -fx-border-radius: 10px;");

        Label inspectorTitle = new Label("Select a packet above to inspect wire frames, raw hex payload, and decoded protocols.");
        inspectorTitle.setStyle("-fx-text-fill: #94A3B8; -fx-font-size: 11.5px; -fx-font-weight: bold;");

        // Credential Alert Box
        VBox credAlertBox = new VBox(4);
        credAlertBox.setStyle("-fx-background-color: rgba(239, 68, 68, 0.15); -fx-border-color: #EF4444; -fx-border-radius: 6px; -fx-background-radius: 6px; -fx-padding: 8 12;");
        credAlertBox.setVisible(false);
        credAlertBox.setManaged(false);

        Label credAlertHeader = new Label("⚠️ PLAINTEXT LOGIN CREDENTIALS INTERCEPTED ON WIRE:");
        credAlertHeader.setStyle("-fx-text-fill: #F87171; -fx-font-weight: 800; -fx-font-size: 11.5px;");
        Label credAlertContent = new Label();
        credAlertContent.setStyle("-fx-text-fill: #FCA5A5; -fx-font-size: 12px; -fx-font-family: monospace;");
        credAlertBox.getChildren().addAll(credAlertHeader, credAlertContent);

        TabPane inspectorTabs = new TabPane();
        inspectorTabs.setStyle("-fx-background-color: transparent;");

        // Tab: Hex Dump
        TextArea hexTextArea = new TextArea("No packet selected.");
        hexTextArea.setEditable(false);
        hexTextArea.setStyle("-fx-font-family: monospace; -fx-font-size: 11px; -fx-text-fill: #D6B875; -fx-control-inner-background: #060606; -fx-background-color: #060606;");
        Tab hexTab = new Tab("Hex / ASCII Dump", hexTextArea);
        hexTab.setClosable(false);

        // Tab: Decoded Layer Tree
        TreeView<String> layerTree = new TreeView<>(new TreeItem<>("No packet selected"));
        layerTree.setStyle("-fx-background-color: #060606; -fx-font-size: 11.5px;");
        Tab treeTab = new Tab("Decoded Protocol Layers", layerTree);
        treeTab.setClosable(false);

        // Tab: Raw Text Preview
        TextArea rawTextArea = new TextArea("No packet payload selected.");
        rawTextArea.setEditable(false);
        rawTextArea.setWrapText(true);
        rawTextArea.setStyle("-fx-font-family: monospace; -fx-font-size: 11px; -fx-text-fill: #E2E8F0; -fx-control-inner-background: #060606; -fx-background-color: #060606;");
        Tab rawTextTab = new Tab("Decoded Payload Text", rawTextArea);
        rawTextTab.setClosable(false);

        inspectorTabs.getTabs().addAll(hexTab, treeTab, rawTextTab);
        VBox.setVgrow(inspectorTabs, Priority.ALWAYS);

        inspectorBox.getChildren().addAll(inspectorTitle, credAlertBox, inspectorTabs);

        // Packet selection handler
        packetTable.getSelectionModel().selectedItemProperty().addListener((obs, oldP, p) -> {
            if (p != null) {
                inspectorTitle.setText(String.format("Frame #%d | %s | %s:%s -> %s:%s | %s | %d bytes",
                        p.getNumber(), p.getTime(), p.getSource(), p.getSourcePort(), p.getDestination(), p.getDestinationPort(), p.getProtocol(), p.getLength()));

                byte[] raw = p.getRawPacket() != null ? p.getRawPacket().getRawData() : null;
                hexTextArea.setText(formatHexDump(raw));
                layerTree.setRoot(buildLayerTree(p));
                rawTextArea.setText(extractPayloadString(p));

                String cred = detectPlaintextCredentials(p);
                if (cred != null) {
                    credAlertContent.setText(cred);
                    credAlertBox.setVisible(true);
                    credAlertBox.setManaged(true);
                } else {
                    credAlertBox.setVisible(false);
                    credAlertBox.setManaged(false);
                }
            }
        });

        // Smart Auto-scroll system
        final boolean[] userScrolledHostTable = {false};
        java.util.function.Consumer<Boolean> setHostAutoScrollState = active -> {
            if (active) {
                autoScrollToggle.setSelected(true);
                autoScrollToggle.setText("⏺ Auto-Scroll: LIVE");
                autoScrollToggle.setStyle("-fx-font-size: 10.5px; -fx-padding: 3 9; -fx-background-color: rgba(16, 185, 129, 0.16); -fx-text-fill: #34D399; -fx-border-color: #059669; -fx-border-radius: 4px; -fx-background-radius: 4px; -fx-font-weight: bold; -fx-cursor: hand;");
                autoScrollToggle.setTooltip(new Tooltip("Auto-scroll is active. Click any packet to pause inspection, or click to toggle."));
            } else {
                autoScrollToggle.setSelected(false);
                autoScrollToggle.setText("⏸ Auto-Scroll: PAUSED");
                autoScrollToggle.setStyle("-fx-font-size: 10.5px; -fx-padding: 3 9; -fx-background-color: rgba(245, 158, 11, 0.16); -fx-text-fill: #FBBF24; -fx-border-color: rgba(245, 158, 11, 0.5); -fx-border-radius: 4px; -fx-background-radius: 4px; -fx-font-weight: bold; -fx-cursor: hand;");
                autoScrollToggle.setTooltip(new Tooltip("Auto-scroll is paused for inspection. Scroll to the bottom or turn auto-scroll on to follow new packets."));
            }
        };

        autoScrollToggle.setOnAction(e -> {
            boolean active = autoScrollToggle.isSelected();
            setHostAutoScrollState.accept(active);
            if (active && !hostPackets.isEmpty()) {
                packetTable.scrollTo(hostPackets.size() - 1);
            }
        });

        // Click any row to pause auto-scroll and inspect details
        packetTable.setOnMouseClicked(e -> {
            if (packetTable.getSelectionModel().getSelectedItem() != null) {
                userScrolledHostTable[0] = false;
                setHostAutoScrollState.accept(false);
            }
        });

        // User scrolling up pauses auto-scroll
        packetTable.addEventFilter(javafx.scene.input.ScrollEvent.SCROLL, e -> {
            userScrolledHostTable[0] = true;
            if (e.getDeltaY() > 0 && autoScrollToggle.isSelected()) {
                setHostAutoScrollState.accept(false);
            }
        });

        // Scrollbar listener to resume auto-scroll on reaching the bottom
        Runnable attachHostScrollListener = () -> {
            ScrollBar vBar = (ScrollBar) packetTable.lookup(".scroll-bar:vertical");
            if (vBar != null) {
                vBar.pressedProperty().addListener((pObs, wasP, isP) -> {
                    if (isP) userScrolledHostTable[0] = true;
                });
                vBar.valueProperty().addListener((vObs, oldVal, newVal) -> {
                    double max = vBar.getMax();
                    double val = newVal.doubleValue();
                    if (packetTable.getSelectionModel().getSelectedItem() != null) {
                        return;
                    }
                    if (max > 0 && val >= (max - 0.04)) {
                        if (userScrolledHostTable[0] || !autoScrollToggle.isSelected()) {
                            userScrolledHostTable[0] = false;
                            setHostAutoScrollState.accept(true);
                        }
                    }
                });
            }
        };

        if (packetTable.getSkin() != null) {
            javafx.application.Platform.runLater(attachHostScrollListener);
        } else {
            packetTable.skinProperty().addListener((sObs, oldSkin, newSkin) -> {
                if (newSkin != null) {
                    javafx.application.Platform.runLater(attachHostScrollListener);
                }
            });
        }

        // Auto-scroll listener for incoming packets (removed when window closes)
        final javafx.collections.ListChangeListener<CapturedPacket> packetListener = c -> {
            if (autoScrollToggle.isSelected()) {
                javafx.application.Platform.runLater(() -> {
                    if (!hostPackets.isEmpty()) {
                        packetTable.scrollTo(hostPackets.size() - 1);
                    }
                });
            }
        };
        allPackets.addListener(packetListener);
        stage.setOnHidden(event -> {
            OPEN_WINDOWS.remove(windowKey, stage);
            allPackets.removeListener(packetListener);
        });

        SplitPane splitPane = new SplitPane(packetTable, inspectorBox);
        splitPane.setOrientation(javafx.geometry.Orientation.VERTICAL);
        splitPane.setDividerPositions(0.60);
        VBox.setVgrow(splitPane, Priority.ALWAYS);

        packetsBox.getChildren().addAll(gaugeBar, pktToolbar, splitPane);

        Tab packetsTab = new Tab("Device Packets");
        packetsTab.setContent(packetsBox);
        packetsTab.setClosable(false);

        applyPktFilter.run();

        // ==========================================
        // 3. ACTIVITY TAB (Item 28: domains, sessions, traffic, timeline)
        // ==========================================
        VBox activityBox = new VBox(14);
        activityBox.setPadding(new Insets(16));

        // Application Usage & Time Periods (Aggregated per Application + Call Flag)
        VBox appUsageCard = createCard("Application Usage, Time Periods & Call Flags");
        record HostAppUsage(
                String name,
                String category,
                long firstSeen,
                long lastSeen,
                long uploadBytes,
                long downloadBytes,
                int packets,
                boolean callDetected,
                String activitySummary,
                String domains
        ) {
            long totalBytes() { return uploadBytes + downloadBytes; }
            String fromTime() {
                return firstSeen > 0
                        ? java.time.LocalTime.ofInstant(java.time.Instant.ofEpochMilli(firstSeen), java.time.ZoneId.systemDefault())
                                .format(java.time.format.DateTimeFormatter.ofPattern("HH:mm:ss"))
                        : "-";
            }
            String toTime() {
                return lastSeen > 0
                        ? java.time.LocalTime.ofInstant(java.time.Instant.ofEpochMilli(lastSeen), java.time.ZoneId.systemDefault())
                                .format(java.time.format.DateTimeFormatter.ofPattern("HH:mm:ss"))
                        : "-";
            }
            String durationText() {
                if (firstSeen <= 0 || lastSeen <= firstSeen) return "1s";
                long secs = Math.max(1, (lastSeen - firstSeen) / 1000);
                long mins = secs / 60;
                long rem = secs % 60;
                return mins > 0 ? mins + "m " + rem + "s" : secs + "s";
            }
        }

        class AppUsageAcc {
            String name;
            String category = "Network";
            long firstSeen = Long.MAX_VALUE;
            long lastSeen = 0;
            long uploadBytes = 0;
            long downloadBytes = 0;
            int packets = 0;
            boolean callDetected = false;
            final java.util.LinkedHashSet<String> activities = new java.util.LinkedHashSet<>();
            final java.util.LinkedHashSet<String> domains = new java.util.LinkedHashSet<>();
        }

        Map<String, AppUsageAcc> appAccMap = new java.util.LinkedHashMap<>();
        List<Session> hostSessions = allSessions.stream().filter(s -> host.getIp().equals(s.getHostIp())).toList();
        for (Session s : hostSessions) {
            com.tracix.analytics.app.AppInfo app = s.getAppInfo();
            String appName = app != null ? app.getName()
                    : (s.getActivity() != null && !s.getActivity().isBlank() ? s.getActivity() : "Web / Unclassified");
            AppUsageAcc acc = appAccMap.computeIfAbsent(appName, k -> {
                AppUsageAcc a = new AppUsageAcc();
                a.name = k;
                if (app != null) a.category = app.getCategory();
                return a;
            });
            acc.firstSeen = Math.min(acc.firstSeen, s.getStartTime());
            acc.lastSeen = Math.max(acc.lastSeen, s.getLastSeen());
            acc.uploadBytes += s.getUploadBytes();
            acc.downloadBytes += s.getDownloadBytes();
            acc.packets += s.getPacketCount();
            if (s.isCallActivity()) acc.callDetected = true;
            if (s.getActivity() != null && !s.getActivity().isBlank()) acc.activities.add(s.getActivity());
            if (s.getDomain() != null && !s.getDomain().isBlank() && !s.getDomain().equals(host.getIp())) {
                acc.domains.add(s.getDomain());
            }
        }
        // Also include STUN / VoIP / app-tagged flows from active connections if not already in sessions
        for (Connection conn : allConnections) {
            if (!conn.getSourceIp().equals(host.getIp()) && !conn.getDestinationIp().equals(host.getIp())) continue;
            com.tracix.analytics.app.AppInfo app = conn.getApplication();
            String appName = app != null ? app.getName() : null;
            if (appName == null) continue;
            AppUsageAcc acc = appAccMap.computeIfAbsent(appName, k -> {
                AppUsageAcc a = new AppUsageAcc();
                a.name = k;
                a.category = app.getCategory();
                return a;
            });
            if (acc.firstSeen == Long.MAX_VALUE) acc.firstSeen = conn.getFirstSeen();
            else acc.firstSeen = Math.min(acc.firstSeen, conn.getFirstSeen());
            acc.lastSeen = Math.max(acc.lastSeen, conn.getLastSeen());
            if ("STUN".equalsIgnoreCase(conn.getProtocol()) || "SIP".equalsIgnoreCase(conn.getProtocol())) {
                acc.callDetected = true;
                acc.activities.add("VoIP / Media Call (" + conn.getProtocol() + ")");
            }
            if (conn.getDomain() != null && !conn.getDomain().isBlank()) acc.domains.add(conn.getDomain());
        }
        // Ensure any host.getApplicationBytes() entries without a Session are still listed
        for (Map.Entry<String, Long> entry : host.getApplicationBytes().entrySet()) {
            appAccMap.computeIfAbsent(entry.getKey(), k -> {
                AppUsageAcc a = new AppUsageAcc();
                a.name = k;
                a.firstSeen = host.getFirstSeenMillis();
                a.lastSeen = host.getLastSeenMillis();
                a.downloadBytes = entry.getValue();
                return a;
            });
        }

        List<HostAppUsage> appUsageRows = appAccMap.values().stream()
                .map(a -> new HostAppUsage(
                        a.name,
                        a.category,
                        a.firstSeen == Long.MAX_VALUE ? 0 : a.firstSeen,
                        a.lastSeen,
                        a.uploadBytes,
                        a.downloadBytes,
                        a.packets,
                        a.callDetected,
                        a.activities.isEmpty() ? "-" : String.join(", ", a.activities),
                        a.domains.isEmpty() ? "-" : String.join(", ", a.domains.stream().limit(4).toList())))
                .sorted((a, b) -> Long.compare(b.totalBytes(), a.totalBytes()))
                .toList();

        TableView<HostAppUsage> appUsageTable = new TableView<>(FXCollections.observableArrayList(appUsageRows));
        appUsageTable.setStyle("-fx-background-color: #070707; -fx-border-color: rgba(255, 255, 255, 0.06); -fx-border-radius: 10px;");
        appUsageTable.setPrefHeight(200);
        appUsageTable.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);

        TableColumn<HostAppUsage, String> appNameCol = new TableColumn<>("Application");
        appNameCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().name() + " (" + c.getValue().category() + ")"));
        appNameCol.setPrefWidth(210);

        TableColumn<HostAppUsage, String> appFlagCol = new TableColumn<>("Call / Activity Flag");
        appFlagCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().callDetected() ? "CALL DETECTED" : c.getValue().activitySummary()));
        appFlagCol.setPrefWidth(190);
        appFlagCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setGraphic(null);
                } else if ("CALL DETECTED".equals(item)) {
                    Label badge = new Label("📞 CALL DETECTED");
                    badge.setStyle("-fx-background-color: rgba(244, 63, 94, 0.22); -fx-text-fill: #FB7185; -fx-border-color: #F43F5E; -fx-border-radius: 4px; -fx-background-radius: 4px; -fx-padding: 2 7; -fx-font-size: 10.5px; -fx-font-weight: 800;");
                    setGraphic(badge);
                    setText(null);
                } else {
                    setText(item);
                    setStyle("-fx-text-fill: #E2E8F0; -fx-font-size: 11px;");
                    setGraphic(null);
                }
            }
        });

        TableColumn<HostAppUsage, String> appFromCol = new TableColumn<>("From");
        appFromCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().fromTime()));
        appFromCol.setPrefWidth(80);

        TableColumn<HostAppUsage, String> appToCol = new TableColumn<>("To");
        appToCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().toTime()));
        appToCol.setPrefWidth(80);

        TableColumn<HostAppUsage, String> appDurCol = new TableColumn<>("Duration");
        appDurCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().durationText()));
        appDurCol.setPrefWidth(80);

        TableColumn<HostAppUsage, String> appTrafficCol = new TableColumn<>("Traffic (Up / Down)");
        appTrafficCol.setCellValueFactory(c -> new SimpleStringProperty(
                formatBytes(c.getValue().totalBytes()) + " (↑ " + formatBytes(c.getValue().uploadBytes()) + " / ↓ " + formatBytes(c.getValue().downloadBytes()) + ")"));
        appTrafficCol.setPrefWidth(210);

        TableColumn<HostAppUsage, String> appDomainsCol = new TableColumn<>("Domains");
        appDomainsCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().domains()));
        appDomainsCol.setPrefWidth(220);

        appUsageTable.getColumns().addAll(appNameCol, appFlagCol, appFromCol, appToCol, appDurCol, appTrafficCol, appDomainsCol);
        TableHeaderWidths.fitHeaders(appUsageTable);
        appUsageCard.getChildren().add(appUsageTable);

        // Application Sessions Table
        VBox sessionsCard = createCard("Inferred Application Sessions");
        TableView<Session> behaviorTable = new TableView<>();
        behaviorTable.setStyle("-fx-background-color: #070707; -fx-border-color: rgba(255, 255, 255, 0.06); -fx-border-radius: 10px;");
        behaviorTable.setPrefHeight(180);
        behaviorTable.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        ObservableList<Session> sessionData = FXCollections.observableArrayList(hostSessions);
        behaviorTable.setItems(sessionData);

        TableColumn<Session, String> sAppCol = new TableColumn<>("Application");
        sAppCol.setCellValueFactory(c -> new SimpleStringProperty(
                c.getValue().getAppInfo() != null ? c.getValue().getAppInfo().getName() : "-"));
        sAppCol.setPrefWidth(130);

        TableColumn<Session, String> actCol = new TableColumn<>("Inferred Activity");
        actCol.setCellValueFactory(c -> new SimpleStringProperty(
                (c.getValue().isCallActivity() ? "📞 " : "") + c.getValue().getActivity()));
        actCol.setPrefWidth(210);

        TableColumn<Session, String> sDomCol = new TableColumn<>("Domain");
        sDomCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getDomain()));
        sDomCol.setPrefWidth(190);

        TableColumn<Session, String> sFromCol = new TableColumn<>("From");
        sFromCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getStartTimeString()));
        sFromCol.setPrefWidth(80);

        TableColumn<Session, String> sToCol = new TableColumn<>("To");
        sToCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getLastSeenString()));
        sToCol.setPrefWidth(80);

        TableColumn<Session, String> sDurCol = new TableColumn<>("Duration");
        sDurCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getDurationSeconds() + "s"));
        sDurCol.setPrefWidth(80);

        TableColumn<Session, Number> sBytesCol = new TableColumn<>("Total Bytes");
        sBytesCol.setCellValueFactory(c -> new SimpleLongProperty(c.getValue().getTotalBytes()));
        sBytesCol.setPrefWidth(110);

        TableColumn<Session, String> sStateCol = new TableColumn<>("State");
        sStateCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getState().name()));
        sStateCol.setPrefWidth(80);

        behaviorTable.getColumns().addAll(sAppCol, actCol, sDomCol, sFromCol, sToCol, sDurCol, sBytesCol, sStateCol);
        TableHeaderWidths.fitHeaders(behaviorTable);
        sessionsCard.getChildren().add(behaviorTable);

        // Connections Table
        VBox connsCard = createCard("Active Network Connections");
        TableView<Connection> connTable = new TableView<>();
        connTable.setStyle("-fx-background-color: #070707; -fx-border-color: rgba(255, 255, 255, 0.06); -fx-border-radius: 10px;");
        connTable.setPrefHeight(160);
        ObservableList<Connection> connData = FXCollections.observableArrayList(
                allConnections.stream().filter(c -> c.getSourceIp().equals(host.getIp()) || c.getDestinationIp().equals(host.getIp())).toList()
        );
        connTable.setItems(connData);

        TableColumn<Connection, String> connSrcCol = new TableColumn<>("Source");
        connSrcCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSourceIp()));
        connSrcCol.setPrefWidth(140);

        TableColumn<Connection, String> connDstCol = new TableColumn<>("Destination");
        connDstCol.setCellValueFactory(c -> {
            String ip = c.getValue().getDestinationIp();
            String domain = domainResolver.apply(ip);
            return new SimpleStringProperty(domain != null ? domain + " (" + ip + ")" : ip);
        });
        connDstCol.setPrefWidth(240);

        TableColumn<Connection, String> connProtoCol = new TableColumn<>("Protocol");
        connProtoCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getProtocol()));
        connProtoCol.setPrefWidth(90);

        TableColumn<Connection, Number> connBytesCol = new TableColumn<>("Total Bytes");
        connBytesCol.setCellValueFactory(c -> new SimpleLongProperty(c.getValue().getTotalBytes()));
        connBytesCol.setPrefWidth(110);

        connTable.getColumns().addAll(connSrcCol, connDstCol, connProtoCol, connBytesCol);
        connsCard.getChildren().add(connTable);

        // Domains Visited
        VBox domainsCard = createCard("Top Domains Visited");
        VBox domainsList = new VBox(6);
        Map<String, Long> hostDomainBytes = new HashMap<>();
        for (Connection conn : allConnections) {
            if (conn.getSourceIp().equals(host.getIp()) || conn.getDestinationIp().equals(host.getIp())) {
                String dstIp = conn.getDestinationIp();
                String srcIp = conn.getSourceIp();
                String domain = domainResolver.apply(dstIp);
                if (domain == null) domain = domainResolver.apply(srcIp);
                if (domain != null) {
                    hostDomainBytes.merge(domain, conn.getTotalBytes(), Long::sum);
                }
            }
        }
        hostDomainBytes.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .limit(10)
                .forEach(entry -> domainsList.getChildren().add(createStatRow(entry.getKey(), formatBytes(entry.getValue()))));

        if (hostDomainBytes.isEmpty()) {
            domainsList.getChildren().add(new Label("No external domain resolutions observed for this host."));
            domainsList.getChildren().get(0).setStyle("-fx-text-fill: #64748B; -fx-font-size: 12px;");
        }
        domainsCard.getChildren().add(domainsList);

        activityBox.getChildren().addAll(appUsageCard, sessionsCard, connsCard, domainsCard);
        ScrollPane activityScroll = new ScrollPane(activityBox);
        activityScroll.setFitToWidth(true);
        activityScroll.setStyle("-fx-background: #080808; -fx-background-color: #080808;");

        Tab activityTab = new Tab("Activity");
        activityTab.setContent(activityScroll);
        activityTab.setClosable(false);

        // ==========================================
        // 3. NETWORK TAB (Item 28: IP, IPv6, MAC, vendor, services, TLS)
        // ==========================================
        VBox networkBox = new VBox(14);
        networkBox.setPadding(new Insets(16));

        VBox netCoordsCard = createCard("Network Coordinates & Addressing");
        netCoordsCard.getChildren().addAll(
                createStatRow("IPv4 Address", host.getIp()),
                createStatRow("MAC Address", host.getMacAddress()),
                createStatRow("Hardware Vendor", host.getVendor()),
                createStatRow("Resolved Hostname", host.hasMeaningfulHostname() ? host.getHostname() : "Not advertised"),
                createStatRow("First Discovered", host.getFirstSeenString()),
                createStatRow("Last Active", host.getLastSeenString())
        );

        VBox servicesCard = createCard("Observed Network Services & Signatures");
        servicesCard.getChildren().addAll(
                createStatRow("Observed Services", host.getActiveServicesSummary()),
                createStatRow("Client Family", host.getClientFamily()),
                createStatRow("TLS JA3 Fingerprint", host.getTlsFingerprint()),
                createStatRow("TCP/IP Stack Profile", host.getTcpFingerprint())
        );

        networkBox.getChildren().addAll(netCoordsCard, servicesCard);
        ScrollPane networkScroll = new ScrollPane(networkBox);
        networkScroll.setFitToWidth(true);
        networkScroll.setStyle("-fx-background: #080808; -fx-background-color: #080808;");

        Tab networkTab = new Tab("Network");
        networkTab.setContent(networkScroll);
        networkTab.setClosable(false);

        // ==========================================
        // 4. SECURITY TAB (Item 28: risk, threats, anomalies, score)
        // ==========================================
        VBox securityBox = new VBox(14);
        securityBox.setPadding(new Insets(16));

        SecurityRiskReport riskReport = RiskEngine.calculateRisk(hostThreats, host.getPacketCount());

        VBox securityCard = createCard("Host Risk Score & Threat Breakdown");
        Label riskScoreLabel = new Label("Security Score: " + (riskReport.isAssessmentAvailable() ? riskReport.getSecurityScore() + " / 100" : "Awaiting Telemetry"));
        riskScoreLabel.setStyle("-fx-font-size: 18px; -fx-font-weight: 800; -fx-text-fill: " + (riskReport.getSecurityScore() >= 80 ? "#10B981" : (riskReport.getSecurityScore() >= 50 ? "#F59E0B" : "#EF4444")) + ";");

        securityCard.getChildren().addAll(
                riskScoreLabel,
                createStatRow("Total Threats Flagged", String.valueOf(riskReport.getTotalThreats())),
                createStatRow("Critical Threats", String.valueOf(riskReport.getCriticalCount())),
                createStatRow("High Threats", String.valueOf(riskReport.getHighCount())),
                createStatRow("Medium Threats", String.valueOf(riskReport.getMediumCount())),
                createStatRow("Low Warnings", String.valueOf(riskReport.getLowCount()))
        );

        VBox incidentsCard = createCard("Observed Threats for this Host");
        ListView<String> threatList = new ListView<>();
        threatList.setPrefHeight(200);
        threatList.setStyle("-fx-background-color: #070707; -fx-border-color: rgba(255, 255, 255, 0.06); -fx-border-radius: 10px;");
        if (hostThreats.isEmpty()) {
            threatList.getItems().add("No active threats or suspicious behaviors observed for this host.");
        } else {
            for (Threat t : hostThreats) {
                threatList.getItems().add(t.getTimestamp() + " | " + t.getLevel() + " | " + t.getType().toString().replace("_", " ") + " | " + t.getDescription());
            }
        }
        incidentsCard.getChildren().add(threatList);

        securityBox.getChildren().addAll(securityCard, incidentsCard);
        ScrollPane securityScroll = new ScrollPane(securityBox);
        securityScroll.setFitToWidth(true);
        securityScroll.setStyle("-fx-background: #080808; -fx-background-color: #080808;");

        Tab securityTab = new Tab("Security");
        securityTab.setContent(securityScroll);
        securityTab.setClosable(false);

        // ==========================================
        // 5. EVIDENCE TAB (Item 28: OS evidence, TLS evidence, network evidence, detection method)
        // ==========================================
        VBox evidenceBox = new VBox(14);
        evidenceBox.setPadding(new Insets(16));

        VBox osEvCard = createCard("Host Profiling & Stack Evidence");
        osEvCard.getChildren().addAll(
                createStatRow("Detection Method", host.getDetectionMethod()),
                createStatRow("Stack Details", host.getOsDetails()),
                createStatRow("Evidence Strength", host.getConfidenceString())
        );

        if (!host.getOsEvidence().isEmpty()) {
            VBox evList = new VBox(4);
            evList.setPadding(new Insets(6, 0, 0, 10));
            Label evHeading = new Label("Detailed Telemetry Evidence Items:");
            evHeading.setStyle("-fx-font-size: 11px; -fx-font-weight: bold; -fx-text-fill: #94A3B8;");
            evList.getChildren().add(evHeading);
            for (String ev : host.getOsEvidence()) {
                Label item = new Label(ev);
                item.setStyle("-fx-font-size: 11px; -fx-text-fill: #CBD5E1;");
                evList.getChildren().add(item);
            }
            osEvCard.getChildren().add(evList);
        }

        evidenceBox.getChildren().add(osEvCard);
        ScrollPane evidenceScroll = new ScrollPane(evidenceBox);
        evidenceScroll.setFitToWidth(true);
        evidenceScroll.setStyle("-fx-background: #080808; -fx-background-color: #080808;");

        Tab evidenceTab = new Tab("Evidence");
        evidenceTab.setContent(evidenceScroll);
        evidenceTab.setClosable(false);

        tabPane.getTabs().addAll(overviewTab, packetsTab, activityTab, networkTab, securityTab, evidenceTab);
        if (initialTabIndex >= 0 && initialTabIndex < tabPane.getTabs().size()) {
            tabPane.getSelectionModel().select(initialTabIndex);
        }

        VBox.setVgrow(tabPane, Priority.ALWAYS);
        root.getChildren().addAll(heroCard, tabPane);

        Scene scene = new Scene(root, 980, 700);
        scene.setFill(Color.web("#070707"));

        // Apply global CSS
        String css = HostDashboardWindow.class.getResource("/dark-theme.css").toExternalForm();
        scene.getStylesheets().add(css);

        stage.setScene(scene);
        stage.show();
    }

    private static String deviceWindowKey(HostStat host) {
        if (host == null) return "unknown-device";
        String mac = host.getMacAddress();
        if (mac != null && !mac.isBlank() && !"-".equals(mac)) {
            return "mac:" + mac.toUpperCase(Locale.ROOT);
        }
        return "ip:" + host.getIp().toLowerCase(Locale.ROOT);
    }

    private static VBox createCard(String title) {
        VBox card = new VBox(10);
        card.setPadding(new Insets(16));
        card.setStyle("-fx-background-color: linear-gradient(to bottom right, #101010 0%, #0B0B0B 100%); " +
                "-fx-border-color: rgba(255, 255, 255, 0.06); -fx-border-width: 1px; " +
                "-fx-border-radius: 14px; -fx-background-radius: 14px; " +
                "-fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.35), 14, 0, 0, 3);");
        Label header = new Label(title);
        header.setStyle("-fx-font-size: 13px; -fx-font-weight: 800; -fx-text-fill: #F8FAFC; -fx-letter-spacing: 0.4px; -fx-padding: 0 0 6 0;");
        card.getChildren().add(header);
        return card;
    }

    private static HBox createStatRow(String label, String value) {
        Label l1 = new Label(label + ":");
        l1.setStyle("-fx-font-weight: 700; -fx-font-size: 12.5px; -fx-min-width: 170px; -fx-text-fill: #94A3B8;");
        Label l2 = new Label(value != null ? value : "-");
        l2.setStyle("-fx-font-size: 13px; -fx-text-fill: #F8FAFC; -fx-font-weight: 600;");
        HBox box = new HBox(12, l1, l2);
        box.setAlignment(Pos.CENTER_LEFT);
        box.setPadding(new Insets(2, 0, 2, 0));
        return box;
    }

    private static String formatBytes(long bytes) {
        if (bytes >= 1_073_741_824) return String.format("%.2f GB", bytes / 1_073_741_824.0);
        if (bytes >= 1_048_576) return String.format("%.2f MB", bytes / 1_048_576.0);
        if (bytes >= 1024) return String.format("%.2f KB", bytes / 1024.0);
        return bytes + " B";
    }

    public static String detectPlaintextCredentials(CapturedPacket packet) {
        if (packet == null) return null;
        byte[] raw = packet.getRawPacket() != null ? packet.getRawPacket().getRawData() : null;
        String text = raw != null ? new String(raw, StandardCharsets.ISO_8859_1) : packet.getInfo();
        if (text == null) return null;

        // 1. HTTP Basic Authentication
        int authIdx = text.indexOf("Authorization: Basic ");
        if (authIdx != -1) {
            int end = text.indexOf("\r\n", authIdx);
            if (end == -1) end = text.indexOf('\n', authIdx);
            if (end == -1) end = Math.min(text.length(), authIdx + 80);
            String b64 = text.substring(authIdx + 21, end).trim();
            try {
                byte[] decoded = Base64.getDecoder().decode(b64);
                return "HTTP Basic Auth -> " + new String(decoded, StandardCharsets.UTF_8);
            } catch (Exception ignored) {
                return "HTTP Basic Auth [Base64: " + b64 + "]";
            }
        }

        // 2. HTTP POST Passwords
        String lower = text.toLowerCase(Locale.ROOT);
        String[] passTokens = {"password=", "&pass=", "passwd=", "&pwd="};
        for (String tok : passTokens) {
            int pIdx = lower.indexOf(tok);
            if (pIdx != -1) {
                int start = pIdx + tok.length();
                int end = text.indexOf('&', start);
                if (end == -1) end = text.indexOf('\r', start);
                if (end == -1) end = text.indexOf('\n', start);
                if (end == -1) end = Math.min(text.length(), start + 40);
                String val = text.substring(start, end).trim();
                return "HTTP POST Password -> " + val;
            }
        }

        // 3. FTP / Telnet Plaintext Passwords
        if (text.startsWith("PASS ") || text.contains("\r\nPASS ") || text.contains("\nPASS ")) {
            int pIdx = text.indexOf("PASS ");
            int end = text.indexOf("\r\n", pIdx);
            if (end == -1) end = text.indexOf('\n', pIdx);
            if (end == -1) end = text.length();
            return "FTP/Telnet Plaintext " + text.substring(pIdx, end).trim();
        }
        if (text.startsWith("USER ") || text.contains("\r\nUSER ") || text.contains("\nUSER ")) {
            int uIdx = text.indexOf("USER ");
            int end = text.indexOf("\r\n", uIdx);
            if (end == -1) end = text.indexOf('\n', uIdx);
            if (end == -1) end = text.length();
            return "FTP/Telnet Plaintext " + text.substring(uIdx, end).trim();
        }

        return null;
    }

    public static String formatHexDump(byte[] data) {
        if (data == null || data.length == 0) return "No raw packet bytes available on wire.";
        StringBuilder sb = new StringBuilder();
        int max = Math.min(data.length, 2048);
        for (int i = 0; i < max; i += 16) {
            sb.append(String.format("%04X   ", i));
            for (int j = 0; j < 16; j++) {
                if (i + j < max) {
                    sb.append(String.format("%02X ", data[i + j]));
                } else {
                    sb.append("   ");
                }
                if (j == 7) sb.append(" ");
            }
            sb.append("  |");
            for (int j = 0; j < 16; j++) {
                if (i + j < max) {
                    byte b = data[i + j];
                    char c = (b >= 32 && b <= 126) ? (char) b : '.';
                    sb.append(c);
                } else {
                    sb.append(' ');
                }
            }
            sb.append("|\n");
        }
        if (data.length > 2048) {
            sb.append(String.format("\n... [%d more bytes truncated for preview] ...\n", data.length - 2048));
        }
        return sb.toString();
    }

    public static TreeItem<String> buildLayerTree(CapturedPacket packet) {
        if (packet == null) return new TreeItem<>("No packet selected");
        TreeItem<String> root = new TreeItem<>(String.format("Frame #%d (%d bytes on wire)", packet.getNumber(), packet.getLength()));
        root.setExpanded(true);

        TreeItem<String> eth = new TreeItem<>("Ethernet II (Link Layer)");
        eth.getChildren().add(new TreeItem<>("Source Endpoint: " + packet.getSource() + (packet.getSourcePort() != null ? ":" + packet.getSourcePort() : "")));
        eth.getChildren().add(new TreeItem<>("Destination Endpoint: " + packet.getDestination() + (packet.getDestinationPort() != null ? ":" + packet.getDestinationPort() : "")));
        eth.setExpanded(true);

        TreeItem<String> ip = new TreeItem<>("Internet Protocol (Network Layer)");
        ip.getChildren().add(new TreeItem<>("Protocol: " + packet.getProtocol()));
        ip.getChildren().add(new TreeItem<>("Source IP: " + packet.getSource()));
        ip.getChildren().add(new TreeItem<>("Destination IP: " + packet.getDestination()));
        ip.setExpanded(true);

        TreeItem<String> trans = new TreeItem<>("Transport & Application Layer");
        trans.getChildren().add(new TreeItem<>("Protocol Name: " + packet.getProtocol()));
        if (packet.getSourcePort() != null && !packet.getSourcePort().isEmpty()) {
            trans.getChildren().add(new TreeItem<>("Source Port: " + packet.getSourcePort()));
        }
        if (packet.getDestinationPort() != null && !packet.getDestinationPort().isEmpty()) {
            trans.getChildren().add(new TreeItem<>("Destination Port: " + packet.getDestinationPort()));
        }
        trans.getChildren().add(new TreeItem<>("Summary: " + packet.getInfo()));
        trans.setExpanded(true);

        root.getChildren().addAll(eth, ip, trans);
        return root;
    }

    public static String extractPayloadString(CapturedPacket packet) {
        if (packet == null) return "";
        byte[] raw = packet.getRawPacket() != null ? packet.getRawPacket().getRawData() : null;
        if (raw == null) return packet.getInfo() != null ? packet.getInfo() : "";
        StringBuilder sb = new StringBuilder();
        for (byte b : raw) {
            if ((b >= 32 && b <= 126) || b == '\n' || b == '\r' || b == '\t') {
                sb.append((char) b);
            } else {
                sb.append('.');
            }
        }
        return sb.toString().trim();
    }
}
