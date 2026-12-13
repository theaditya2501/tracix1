package com.tracix.ui;

import com.tracix.ai.ConfigLoader;
import com.tracix.analytics.Connection;
import com.tracix.analytics.HostStat;
import com.tracix.analytics.Session;
import com.tracix.controller.DashboardController;
import com.tracix.model.CapturedPacket;
import com.tracix.model.InterfaceInfo;
import com.tracix.security.Threat;
import javafx.animation.KeyFrame;
import javafx.animation.PauseTransition;
import javafx.animation.Timeline;
import javafx.application.Platform;
import javafx.beans.property.ReadOnlyObjectWrapper;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.Parent;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.collections.ListChangeListener;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.MouseButton;
import javafx.scene.input.KeyCode;
import javafx.scene.input.ScrollEvent;
import javafx.scene.paint.Color;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import javafx.util.Duration;

import java.io.File;
import java.util.List;
import java.util.Locale;

public class DashboardView {

    static {
        try {
            java.util.logging.Logger.getLogger("javafx.scene.control.skin.VirtualFlow").setLevel(java.util.logging.Level.WARNING);
            java.util.logging.Logger.getLogger("javafx.scene.control.skin").setLevel(java.util.logging.Level.WARNING);
        } catch (Exception ignored) {}
    }

    private Timeline pulseTimeline;
    private Timeline statusRefresh;
    private Timeline dataRefresh;
    private DashboardController controller;
    private InterfaceInfo currentInterface;
    private boolean windowMinimized;

    public Parent createView(InterfaceInfo interfaceInfo, Runnable onChangeInterface) {
        this.controller = new DashboardController();
        this.currentInterface = interfaceInfo;

        BorderPane root = new BorderPane();
        root.setStyle("-fx-background-color: #000000;");

        // =========================
        // Top App Toolbar
        // =========================
        VBox logoBox = new VBox(2);
        logoBox.setMinWidth(Region.USE_PREF_SIZE);
        Label logo = new Label("◈ TRACIX");
        logo.setStyle("-fx-font-size: 17px; -fx-font-weight: 900; -fx-text-fill: #FFFFFF; -fx-letter-spacing: 1.6px; -fx-effect: dropshadow(gaussian, rgba(214, 184, 117, 0.22), 10, 0.25, 0, 0);");
        logo.setMinWidth(Region.USE_PREF_SIZE);
        Label subtitle = new Label("NETWORK SECURITY SUITE · MADE BY LOGDEV");
        subtitle.setStyle("-fx-font-size: 8px; -fx-font-weight: 700; -fx-text-fill: #D6B875; -fx-letter-spacing: 0.7px;");
        subtitle.setMinWidth(Region.USE_PREF_SIZE);
        logoBox.getChildren().addAll(logo, subtitle);

        Label status = new Label("● STANDBY");
        status.setStyle("-fx-text-fill: #E7EEF8; -fx-font-weight: bold; -fx-font-size: 11px; -fx-background-color: #263850; -fx-background-radius: 12px; -fx-border-color: rgba(203, 213, 225, 0.25); -fx-border-radius: 12px; -fx-padding: 3 10 3 10;");
        status.setMinWidth(Region.USE_PREF_SIZE);
        status.setAlignment(Pos.CENTER);

        Button startBtn = new Button("Start");
        startBtn.setTooltip(new Tooltip("Start Live Capture"));
        Button stopBtn = new Button("Stop");
        stopBtn.setTooltip(new Tooltip("Stop Live Capture"));
        Button pauseBtn = new Button("Pause");
        pauseBtn.setTooltip(new Tooltip("Pause Packet Processing"));
        Button resumeBtn = new Button("Resume");
        resumeBtn.setTooltip(new Tooltip("Resume Packet Processing"));

        startBtn.getStyleClass().addAll("toolbar-btn", "btn-primary");
        stopBtn.getStyleClass().addAll("toolbar-btn", "btn-danger");
        pauseBtn.getStyleClass().addAll("toolbar-btn", "btn-warning");
        resumeBtn.getStyleClass().addAll("toolbar-btn", "btn-primary");

        HBox captureControls = new HBox(5, startBtn, pauseBtn, resumeBtn, stopBtn);
        captureControls.setAlignment(Pos.CENTER_LEFT);

        Button clearBtn = new Button("Clear");
        clearBtn.setTooltip(new Tooltip("Clear Session"));
        MenuButton exportMenuBtn = new MenuButton("Export ▾");
        exportMenuBtn.setTooltip(new Tooltip("Export Packets, Devices, or Reports"));
        MenuItem exportPcapItem = new MenuItem("Capture Packets (.pcap)");
        MenuItem exportHostsItem = new MenuItem("Discovered Devices (.csv)");
        MenuItem exportFlowsItem = new MenuItem("Active Flows (.csv)");
        MenuItem exportThreatsItem = new MenuItem("Security Threats (.json)");
        MenuItem exportReportItem = new MenuItem("Executive Report (.html)");
        exportMenuBtn.getItems().addAll(exportPcapItem, exportHostsItem, exportFlowsItem, exportThreatsItem, exportReportItem);

        Button openBtn = new Button("Import");
        openBtn.setTooltip(new Tooltip("Import PCAP File"));
        Button settingsBtn = new Button("Settings");
        settingsBtn.setTooltip(new Tooltip("Configure Settings & Preferences"));
        MenuButton ifaceMenuBtn = new MenuButton();
        ifaceMenuBtn.setTooltip(new Tooltip("Current capture adapter. Click to switch to another adapter or scan."));
        updateIfaceMenuBtn(ifaceMenuBtn, interfaceInfo);

        clearBtn.getStyleClass().add("toolbar-util-btn");
        exportMenuBtn.getStyleClass().add("toolbar-util-btn");
        openBtn.getStyleClass().add("toolbar-util-btn");
        settingsBtn.getStyleClass().add("toolbar-util-btn");
        Button wifiBtn = new Button("Wi-Fi");
        wifiBtn.getStyleClass().add("toolbar-util-btn");
        wifiBtn.setTooltip(new Tooltip("View Live 802.11 Wi-Fi Link Telemetry"));
        wifiBtn.setOnAction(e -> WifiDetailsDialog.show());

        HBox sessionActions = new HBox(4, clearBtn, openBtn, exportMenuBtn);
        sessionActions.setAlignment(Pos.CENTER_LEFT);

        Separator utilSep = new Separator(Orientation.VERTICAL);
        utilSep.setStyle("-fx-opacity: 0.3;");

        HBox systemActions = new HBox(4, wifiBtn, ifaceMenuBtn, settingsBtn);
        systemActions.setAlignment(Pos.CENTER_LEFT);

        HBox utilControls = new HBox(8, sessionActions, utilSep, systemActions);
        utilControls.setAlignment(Pos.CENTER_RIGHT);

        stopBtn.setDisable(true);
        pauseBtn.setDisable(true);
        resumeBtn.setDisable(true);

        Label durationLabel = new Label("00:00:00");
        durationLabel.setStyle("-fx-text-fill: #CBD5E1; -fx-font-size: 11px; -fx-font-weight: bold; -fx-font-family: monospace;");
        Label pktCountLabel = new Label("0 packets");
        pktCountLabel.setStyle("-fx-text-fill: #D6B875; -fx-font-size: 11px; -fx-font-weight: bold;");
        pktCountLabel.setMinWidth(Region.USE_PREF_SIZE);

        Separator metricSep = new Separator(Orientation.VERTICAL);
        metricSep.setStyle("-fx-opacity: 0.3;");

        HBox metricsBox = new HBox(6, durationLabel, metricSep, pktCountLabel);
        metricsBox.setAlignment(Pos.CENTER);
        metricsBox.setPadding(new Insets(3, 8, 3, 8));
        metricsBox.setStyle("-fx-background-color: rgba(148, 163, 184, 0.05); -fx-background-radius: 16px; -fx-border-color: rgba(148, 163, 184, 0.18); -fx-border-radius: 16px;");

        HBox telemetryGroup = new HBox(6, status, metricsBox);
        telemetryGroup.setAlignment(Pos.CENTER_LEFT);

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        spacer.setMinWidth(8);

        HBox toolbar = new HBox(10,
                logoBox, new Separator(Orientation.VERTICAL),
                captureControls,
                new Separator(Orientation.VERTICAL),
                telemetryGroup,
                spacer,
                utilControls
        );
        toolbar.setAlignment(Pos.CENTER_LEFT);
        toolbar.setPadding(new Insets(6, 14, 6, 14));
        toolbar.setStyle("-fx-background-color: #090909; -fx-border-color: #292929; -fx-border-width: 0 0 1px 0;");

        // =========================
        // Data Collections & Center Tabs
        // =========================
        ObservableList<CapturedPacket> packetData = FXCollections.observableArrayList();

        AnalyticsView analyticsView = new AnalyticsView(ip -> controller.getDomainForIp(ip));
        ConnectionsView connectionsView = new ConnectionsView(ip -> controller.getDomainForIp(ip));
        SessionsView sessionsView = new SessionsView();
        HostsView hostsView = new HostsView();
        SecurityView securityView = new SecurityView();
        ReportView reportView = new ReportView();

        // Item 24: Interactive Network Topology View
        TopologyView topologyView = new TopologyView(
                controller::getActiveHosts,
                controller::getActiveConnections,
                controller::getActiveThreats,
                host -> {
                    HostDashboardWindow.show(
                            controller,
                            host,
                            controller.getActiveConnections(),
                            controller.getActiveSessions(),
                            packetData,
                            ip -> controller.getDomainForIp(ip),
                            controller.getTimelineForHost(host.getIp()),
                            controller.getThreatsForHost(host.getIp())
                    );
                }
        );

        // --- Enterprise Tabs ---
        Tab dashboardTab = new Tab("Overview");
        dashboardTab.setContent(analyticsView.getView());
        dashboardTab.setClosable(false);

        Tab securityTab = new Tab("Threat Radar");
        securityTab.setContent(securityView.getView());
        securityTab.setClosable(false);

        Tab sessionsTab = new Tab("Application Sessions");
        sessionsTab.setContent(sessionsView.getView());
        sessionsTab.setClosable(false);

        Tab hostsTab = new Tab("Network Devices");
        hostsTab.setContent(hostsView.getView());
        hostsTab.setClosable(false);

        Tab topologyTab = new Tab("Network Topology");
        topologyTab.setContent(topologyView.getView());
        topologyTab.setClosable(false);
        topologyTab.setOnSelectionChanged(e -> {
            if (topologyTab.isSelected()) {
                topologyView.renderTopology();
            }
        });

        Tab connectionsTab = new Tab("Active Flows");
        connectionsTab.setContent(connectionsView.getView());
        connectionsTab.setClosable(false);

        Tab packetsTab = new Tab("Packet Inspector");
        packetsTab.setClosable(false);

        Tab reportsTab = new Tab("Security Assessment");
        reportsTab.setContent(reportView.getView());
        reportsTab.setClosable(false);

        TabPane centerTabPane = new TabPane(dashboardTab, securityTab, sessionsTab, hostsTab, topologyTab, connectionsTab, packetsTab, reportsTab);

        securityView.setOnResolveThreat(threat -> {
            controller.resolveThreat(threat);
            securityView.updateSecurity(controller.getActiveThreats(), controller.getRiskReport(), controller.getTopRiskHosts());
        });
        securityView.setOnSetThreatStatus((threat, newStatus) -> {
            controller.setThreatStatus(threat, newStatus);
            securityView.updateSecurity(controller.getActiveThreats(), controller.getRiskReport(), controller.getTopRiskHosts());
        });
        securityView.setOnWhitelistIp(ip -> {
            controller.whitelistIp(ip);
            securityView.updateSecurity(controller.getActiveThreats(), controller.getRiskReport(), controller.getTopRiskHosts());
        });
        securityView.setOnInspectHost(ip -> {
            centerTabPane.getSelectionModel().select(hostsTab);
            hostsView.selectAndHighlightHost(ip);
        });

        // --- Packets Tab Setup ---
        TableView<CapturedPacket> packetTable = new TableView<>();
        FilteredList<CapturedPacket> filteredPackets = new FilteredList<>(packetData, p -> true);
        packetTable.setItems(filteredPackets);
        packetTable.setFixedCellSize(28.0);
        packetTable.setPlaceholder(createEmptyPlaceholder("No packets captured yet", "Start a live capture or import a PCAP file to inspect wire frames."));

        TableColumn<CapturedPacket, Number> numberCol = new TableColumn<>("No.");
        numberCol.setCellValueFactory(data -> new ReadOnlyObjectWrapper<>(data.getValue().getNumber()));
        numberCol.setPrefWidth(65);
        numberCol.setMinWidth(55);

        TableColumn<CapturedPacket, String> timeCol = new TableColumn<>("Time");
        timeCol.setCellValueFactory(data -> new ReadOnlyObjectWrapper<>(data.getValue().getTime()));
        timeCol.setPrefWidth(95);
        timeCol.setMinWidth(85);

        TableColumn<CapturedPacket, String> sourceCol = new TableColumn<>("Source");
        sourceCol.setCellValueFactory(data -> new ReadOnlyObjectWrapper<>(data.getValue().getSource()));
        sourceCol.setPrefWidth(160);
        sourceCol.setMinWidth(130);
        sourceCol.setCellFactory(col -> createIpAddressCell());

        TableColumn<CapturedPacket, String> sourcePortCol = new TableColumn<>("Src Port");
        sourcePortCol.setCellValueFactory(data -> new ReadOnlyObjectWrapper<>(data.getValue().getSourcePort()));
        sourcePortCol.setPrefWidth(75);
        sourcePortCol.setMinWidth(65);

        TableColumn<CapturedPacket, String> destCol = new TableColumn<>("Destination");
        destCol.setCellValueFactory(data -> new ReadOnlyObjectWrapper<>(data.getValue().getDestination()));
        destCol.setPrefWidth(160);
        destCol.setMinWidth(130);
        destCol.setCellFactory(col -> createIpAddressCell());

        TableColumn<CapturedPacket, String> destPortCol = new TableColumn<>("Dst Port");
        destPortCol.setCellValueFactory(data -> new ReadOnlyObjectWrapper<>(data.getValue().getDestinationPort()));
        destPortCol.setPrefWidth(75);
        destPortCol.setMinWidth(65);

        TableColumn<CapturedPacket, String> protoCol = new TableColumn<>("Protocol");
        protoCol.setCellValueFactory(data -> new ReadOnlyObjectWrapper<>(data.getValue().getProtocol()));
        protoCol.setPrefWidth(85);
        protoCol.setMinWidth(75);

        TableColumn<CapturedPacket, String> infoCol = new TableColumn<>("Info");
        infoCol.setCellValueFactory(data -> new ReadOnlyObjectWrapper<>(data.getValue().getInfo()));
        infoCol.setPrefWidth(380);
        infoCol.setMinWidth(220);

        TableColumn<CapturedPacket, Number> lengthCol = new TableColumn<>("Length");
        lengthCol.setCellValueFactory(data -> new ReadOnlyObjectWrapper<>(data.getValue().getLength()));
        lengthCol.setPrefWidth(75);
        lengthCol.setMinWidth(65);

        packetTable.getColumns().addAll(numberCol, timeCol, sourceCol, sourcePortCol, destCol, destPortCol, protoCol, infoCol, lengthCol);

        // Give the Info column all spare width so packet summaries aren't cut
        // short on wide windows. It only grows, so a manual resize still sticks
        // and narrow windows keep a horizontal scrollbar instead of squashing.
        packetTable.widthProperty().addListener((obs, oldW, newW) -> {
            double others = 0;
            for (TableColumn<CapturedPacket, ?> col : packetTable.getColumns()) {
                if (col != infoCol && col.isVisible()) others += col.getWidth();
            }
            double spare = newW.doubleValue() - others - 20; // vertical scrollbar
            if (spare > infoCol.getWidth()) infoCol.setPrefWidth(spare);
        });

        // --- Advanced Packet Inspector Filter Console ---
        TextField searchField = new TextField();
        searchField.setPromptText("Filter packets: ip.src == 192.168.1.1, port 443, proto == tcp, len > 100, syn, rst, or text...");
        searchField.setStyle("-fx-background-color: #070707; -fx-text-fill: #F8FAFC; -fx-prompt-text-fill: #64748B; " +
                "-fx-border-color: #171717; -fx-border-radius: 6px; -fx-background-radius: 6px; -fx-padding: 6 30 6 10; -fx-font-size: 11.5px;");
        HBox.setHgrow(searchField, Priority.ALWAYS);

        Button clearSearchBtn = new Button("✕");
        clearSearchBtn.setStyle("-fx-background-color: transparent; -fx-text-fill: #64748B; -fx-font-size: 11px; -fx-cursor: hand; -fx-padding: 0 8 0 0;");
        clearSearchBtn.setVisible(false);
        clearSearchBtn.setOnAction(e -> {
            searchField.clear();
            searchField.requestFocus();
        });
        searchField.textProperty().addListener((obs, old, text) -> {
            clearSearchBtn.setVisible(text != null && !text.isEmpty());
        });

        StackPane searchContainer = new StackPane(searchField, clearSearchBtn);
        StackPane.setAlignment(clearSearchBtn, Pos.CENTER_RIGHT);
        HBox.setHgrow(searchContainer, Priority.ALWAYS);

        ComboBox<String> directionFilter = new ComboBox<>();
        directionFilter.getItems().addAll(
                "🌐 All Directions",
                "⬇ Inbound (WAN → LAN)",
                "⬆ Outbound (LAN → WAN)",
                "↔ Local LAN",
                "📡 Broadcast / Multicast"
        );
        directionFilter.setValue("🌐 All Directions");
        directionFilter.setPrefWidth(165);
        directionFilter.setStyle("-fx-background-color: #070707; -fx-border-color: #171717; -fx-border-radius: 6px; -fx-background-radius: 6px; -fx-font-size: 11px; -fx-cursor: hand;");

        ComboBox<String> protocolFilter = new ComboBox<>();
        protocolFilter.getItems().addAll(
                "All Protocols",
                "TCP",
                "UDP",
                "DNS / mDNS",
                "HTTP",
                "HTTPS / TLS",
                "ARP",
                "ICMP",
                "QUIC",
                "DHCP"
        );
        protocolFilter.setValue("All Protocols");
        protocolFilter.setPrefWidth(125);
        protocolFilter.setStyle("-fx-background-color: #070707; -fx-border-color: #171717; -fx-border-radius: 6px; -fx-background-radius: 6px; -fx-font-size: 11px; -fx-cursor: hand;");

        ComboBox<String> eventFilter = new ComboBox<>();
        eventFilter.getItems().addAll(
                "All Events",
                "🔥 SYN (Handshake)",
                "⚠️ RST / FIN (Reset)",
                "🚨 Retransmit / Error",
                "📦 Payload Data"
        );
        eventFilter.setValue("All Events");
        eventFilter.setPrefWidth(155);
        eventFilter.setStyle("-fx-background-color: #070707; -fx-border-color: #171717; -fx-border-radius: 6px; -fx-background-radius: 6px; -fx-font-size: 11px; -fx-cursor: hand;");

        Label counterBadge = new Label("0 captured · 0 live");
        counterBadge.setMinWidth(Region.USE_PREF_SIZE);
        Tooltip counterTooltip = new Tooltip();
        counterBadge.setTooltip(counterTooltip);
        counterBadge.setStyle("-fx-background-color: rgba(214, 184, 117, 0.12); -fx-text-fill: #D6B875; -fx-border-color: rgba(214, 184, 117, 0.35); -fx-border-radius: 12px; -fx-background-radius: 12px; -fx-padding: 4 10; -fx-font-size: 11px; -fx-font-weight: bold;");

        Button syntaxHelpBtn = new Button("?");
        syntaxHelpBtn.setStyle("-fx-background-color: #171717; -fx-text-fill: #94A3B8; -fx-border-color: #334155; -fx-border-radius: 12px; -fx-background-radius: 12px; -fx-font-size: 11px; -fx-font-weight: bold; -fx-padding: 3 8; -fx-cursor: hand;");
        syntaxHelpBtn.setTooltip(new Tooltip(
                "Wireshark-Grade Filter Syntax Guide:\n" +
                "• ip.src == 192.168.1.1  or  ip.dst == 8.8.8.8\n" +
                "• ip == 192.168.1.5  (matches either src or dst)\n" +
                "• port == 443, port.src == 80, port.dst == 53\n" +
                "• proto == tcp, proto == udp, proto == dns\n" +
                "• len > 100, len >= 1500, len < 64\n" +
                "• syn, rst, fin, ack (TCP flags)\n" +
                "• Combine expressions or search any keyword!"
        ));

        HBox primaryFilterBar = new HBox(8, searchContainer, directionFilter, protocolFilter, eventFilter, counterBadge, syntaxHelpBtn);
        primaryFilterBar.setAlignment(Pos.CENTER_LEFT);

        // Quick Preset Filter Chips Row
        Label presetTitle = new Label("Quick Presets:");
        presetTitle.setStyle("-fx-font-size: 10.5px; -fx-text-fill: #64748B; -fx-font-weight: 700; -fx-padding: 0 4 0 2;");

        Button chipWeb = createFilterChip("🌐 Web (80, 443)", () -> {
            searchField.setText("port == 80 || port == 443");
        });
        Button chipDns = createFilterChip("🔍 DNS (53)", () -> {
            protocolFilter.setValue("DNS / mDNS");
            searchField.clear();
        });
        Button chipErrors = createFilterChip("⚠️ RST & Errors", () -> {
            eventFilter.setValue("🚨 Errors & Retransmissions");
            searchField.clear();
        });
        Button chipBroadcast = createFilterChip("📡 Broadcast", () -> {
            directionFilter.setValue("📡 Broadcast / Multicast");
            searchField.clear();
        });
        Button chipTls = createFilterChip("🔒 TLS & QUIC", () -> {
            searchField.setText("tls || quic");
        });
        Button chipHighVol = createFilterChip("⚡ Large Frames (>1 KB)", () -> {
            searchField.setText("len >= 1024");
        });

        Region chipSpacer = new Region();
        HBox.setHgrow(chipSpacer, Priority.ALWAYS);

        Button clearAllFiltersBtn = new Button("✕ Clear All Filters");
        clearAllFiltersBtn.setStyle("-fx-background-color: transparent; -fx-text-fill: #F43F5E; -fx-font-size: 10.5px; -fx-font-weight: bold; -fx-cursor: hand; -fx-padding: 3 8;");
        clearAllFiltersBtn.setOnAction(e -> {
            searchField.clear();
            directionFilter.setValue("🌐 All Directions");
            protocolFilter.setValue("All Protocols");
            eventFilter.setValue("All Events");
        });

        HBox quickChipsBar = new HBox(6, presetTitle, chipWeb, chipDns, chipErrors, chipBroadcast, chipTls, chipHighVol, chipSpacer, clearAllFiltersBtn);
        quickChipsBar.setAlignment(Pos.CENTER_LEFT);

        VBox filterSection = new VBox(6, primaryFilterBar, quickChipsBar);
        filterSection.setPadding(new Insets(2, 0, 4, 0));

        // --- Wireshark-Grade Row Color Coding and Right-Click Context Menu ---
        packetTable.setRowFactory(tv -> {
            TableRow<CapturedPacket> row = new TableRow<>() {
                {
                    setPrefHeight(28.0);
                    setMinHeight(28.0);
                    setMaxHeight(28.0);
                }

                @Override
                protected void updateItem(CapturedPacket packet, boolean empty) {
                    super.updateItem(packet, empty);
                    if (empty || packet == null) {
                        setStyle("");
                    } else {
                        String proto = packet.getProtocol() != null ? packet.getProtocol().toUpperCase() : "";
                        String info = packet.getInfo() != null ? packet.getInfo().toUpperCase() : "";

                        // Wireshark dark-theme tailored color bands
                        if (info.contains("RST") || info.contains("[RST") || proto.contains("FAIL") || info.contains("MALFORMED") || info.contains("BAD")) {
                            setStyle("-fx-background-color: rgba(239, 68, 68, 0.22);"); // Crimson / error
                        } else if (proto.contains("DNS") || proto.contains("MDNS") || proto.contains("LLMNR")) {
                            setStyle("-fx-background-color: rgba(6, 182, 212, 0.16);"); // Cyan
                        } else if (proto.contains("HTTP") && !proto.contains("HTTPS")) {
                            setStyle("-fx-background-color: rgba(34, 197, 94, 0.15);"); // Green
                        } else if (proto.contains("TLS") || proto.contains("HTTPS") || proto.contains("SSL")) {
                            setStyle("-fx-background-color: rgba(139, 92, 246, 0.16);"); // Purple / Violet
                        } else if (proto.contains("ARP")) {
                            setStyle("-fx-background-color: rgba(245, 158, 11, 0.18);"); // Amber
                        } else if (proto.contains("ICMP")) {
                            setStyle("-fx-background-color: rgba(244, 63, 94, 0.18);"); // Rose
                        } else if (proto.contains("TCP")) {
                            setStyle("-fx-background-color: rgba(59, 130, 246, 0.10);"); // Slate blue
                        } else if (proto.contains("UDP")) {
                            setStyle("-fx-background-color: rgba(14, 165, 233, 0.12);"); // Sky blue
                        } else {
                            setStyle("");
                        }
                    }
                }
            };

            ContextMenu contextMenu = new ContextMenu();

            MenuItem filterSrcItem = new MenuItem("Filter by Source IP (ip.src == ...)");
            filterSrcItem.setOnAction(e -> {
                CapturedPacket pkt = row.getItem();
                if (pkt != null && pkt.getSource() != null) {
                    searchField.setText("ip.src == " + pkt.getSource());
                }
            });

            MenuItem filterDstItem = new MenuItem("Filter by Destination IP (ip.dst == ...)");
            filterDstItem.setOnAction(e -> {
                CapturedPacket pkt = row.getItem();
                if (pkt != null && pkt.getDestination() != null) {
                    searchField.setText("ip.dst == " + pkt.getDestination());
                }
            });

            MenuItem filterHostItem = new MenuItem("Filter by Host (Either Direction)");
            filterHostItem.setOnAction(e -> {
                CapturedPacket pkt = row.getItem();
                if (pkt != null && pkt.getSource() != null) {
                    searchField.setText("ip == " + pkt.getSource());
                }
            });

            MenuItem filterSrcPortItem = new MenuItem("Filter by Source Port");
            filterSrcPortItem.setOnAction(e -> {
                CapturedPacket pkt = row.getItem();
                if (pkt != null && pkt.getSourcePort() != null && !pkt.getSourcePort().isEmpty()) {
                    searchField.setText("port.src == " + pkt.getSourcePort());
                }
            });

            MenuItem filterDstPortItem = new MenuItem("Filter by Destination Port");
            filterDstPortItem.setOnAction(e -> {
                CapturedPacket pkt = row.getItem();
                if (pkt != null && pkt.getDestinationPort() != null && !pkt.getDestinationPort().isEmpty()) {
                    searchField.setText("port.dst == " + pkt.getDestinationPort());
                }
            });

            MenuItem filterPortItem = new MenuItem("Filter by Port");
            filterPortItem.setOnAction(e -> {
                CapturedPacket pkt = row.getItem();
                if (pkt != null) {
                    String sp = pkt.getSourcePort();
                    String dp = pkt.getDestinationPort();
                    if (sp != null && !sp.isEmpty() && dp != null && !dp.isEmpty()) {
                        try {
                            int s = Integer.parseInt(sp);
                            int d = Integer.parseInt(dp);
                            if (d <= 1024 && s > 1024) {
                                searchField.setText("port == " + dp);
                                return;
                            } else if (s <= 1024 && d > 1024) {
                                searchField.setText("port == " + sp);
                                return;
                            }
                        } catch (NumberFormatException ignored) {}
                        searchField.setText("port == " + dp);
                    } else if (dp != null && !dp.isEmpty()) {
                        searchField.setText("port == " + dp);
                    } else if (sp != null && !sp.isEmpty()) {
                        searchField.setText("port == " + sp);
                    }
                }
            });

            MenuItem filterProtoItem = new MenuItem("Filter by Protocol");
            filterProtoItem.setOnAction(e -> {
                CapturedPacket pkt = row.getItem();
                if (pkt != null && pkt.getProtocol() != null) {
                    String p = pkt.getProtocol().trim();
                    boolean matched = false;
                    for (String item : protocolFilter.getItems()) {
                        if ("All Protocols".equalsIgnoreCase(item)) continue;
                        String itemUpper = item.toUpperCase(Locale.ROOT);
                        String pUpper = p.toUpperCase(Locale.ROOT);
                        if (itemUpper.equalsIgnoreCase(pUpper)
                                || itemUpper.contains(pUpper)
                                || pUpper.contains(itemUpper)
                                || (itemUpper.contains("HTTPS") && (pUpper.equals("TLS") || pUpper.equals("SSL")))
                                || (itemUpper.contains("DNS") && (pUpper.equals("MDNS") || pUpper.equals("LLMNR")))) {
                            protocolFilter.setValue(item);
                            searchField.clear();
                            matched = true;
                            break;
                        }
                    }
                    if (!matched) {
                        protocolFilter.setValue("All Protocols");
                        searchField.setText("proto == " + p.toLowerCase(Locale.ROOT));
                    }
                }
            });

            MenuItem copySrcItem = new MenuItem("Copy Source IP");
            copySrcItem.setOnAction(e -> {
                CapturedPacket pkt = row.getItem();
                if (pkt != null && pkt.getSource() != null) {
                    ClipboardContent content = new ClipboardContent();
                    content.putString(pkt.getSource());
                    Clipboard.getSystemClipboard().setContent(content);
                }
            });

            MenuItem copyDstItem = new MenuItem("Copy Destination IP");
            copyDstItem.setOnAction(e -> {
                CapturedPacket pkt = row.getItem();
                if (pkt != null && pkt.getDestination() != null) {
                    ClipboardContent content = new ClipboardContent();
                    content.putString(pkt.getDestination());
                    Clipboard.getSystemClipboard().setContent(content);
                }
            });

            MenuItem copySummaryItem = new MenuItem("Copy Packet Summary");
            copySummaryItem.setOnAction(e -> {
                CapturedPacket pkt = row.getItem();
                if (pkt != null) {
                    ClipboardContent content = new ClipboardContent();
                    content.putString(String.format("Frame #%d: %s -> %s [%s] Length: %d bytes | %s",
                            pkt.getNumber(), pkt.getSource(), pkt.getDestination(),
                            pkt.getProtocol(), pkt.getLength(), pkt.getInfo()));
                    Clipboard.getSystemClipboard().setContent(content);
                }
            });

            MenuItem inspectSrcHostItem = new MenuItem("Inspect Source Host in Network Devices");
            inspectSrcHostItem.setOnAction(e -> {
                CapturedPacket pkt = row.getItem();
                if (pkt != null && pkt.getSource() != null) {
                    centerTabPane.getSelectionModel().select(hostsTab);
                    hostsView.selectAndHighlightHost(pkt.getSource());
                }
            });

            MenuItem inspectDstHostItem = new MenuItem("Inspect Destination Host in Network Devices");
            inspectDstHostItem.setOnAction(e -> {
                CapturedPacket pkt = row.getItem();
                if (pkt != null && pkt.getDestination() != null) {
                    centerTabPane.getSelectionModel().select(hostsTab);
                    hostsView.selectAndHighlightHost(pkt.getDestination());
                }
            });

            contextMenu.setOnShowing(ev -> {
                CapturedPacket pkt = row.getItem();
                if (pkt != null) {
                    filterSrcItem.setText("Filter by Source IP (" + safe(pkt.getSource()) + ")");
                    filterDstItem.setText("Filter by Destination IP (" + safe(pkt.getDestination()) + ")");
                    filterHostItem.setText("Filter by Host (" + safe(pkt.getSource()) + ")");

                    boolean hasSrcPort = pkt.getSourcePort() != null && !pkt.getSourcePort().isEmpty();
                    boolean hasDstPort = pkt.getDestinationPort() != null && !pkt.getDestinationPort().isEmpty();
                    filterSrcPortItem.setVisible(hasSrcPort);
                    filterDstPortItem.setVisible(hasDstPort);
                    filterPortItem.setVisible(hasSrcPort || hasDstPort);

                    if (hasSrcPort) {
                        filterSrcPortItem.setText("Filter by Source Port (" + pkt.getSourcePort() + ")");
                    }
                    if (hasDstPort) {
                        filterDstPortItem.setText("Filter by Destination Port (" + pkt.getDestinationPort() + ")");
                    }
                    if (hasSrcPort || hasDstPort) {
                        String displayPort = hasDstPort ? pkt.getDestinationPort() : pkt.getSourcePort();
                        filterPortItem.setText("Filter by Port (" + displayPort + ")");
                    }

                    filterProtoItem.setText("Filter by Protocol (" + safe(pkt.getProtocol()) + ")");
                }
            });

            contextMenu.getItems().addAll(
                    filterSrcItem, filterDstItem, filterHostItem,
                    filterSrcPortItem, filterDstPortItem, filterPortItem,
                    filterProtoItem,
                    new SeparatorMenuItem(),
                    copySrcItem, copyDstItem, copySummaryItem,
                    new SeparatorMenuItem(),
                    inspectSrcHostItem, inspectDstHostItem
            );

            row.contextMenuProperty().bind(
                    javafx.beans.binding.Bindings.when(row.emptyProperty())
                            .then((ContextMenu) null)
                            .otherwise(contextMenu)
            );

            return row;
        });

        PacketDetailsView packetDetailsView = new PacketDetailsView();
        PacketTreeView packetTreeView = new PacketTreeView();
        HexViewerView hexViewerView = new HexViewerView();

        SplitPane packetInspector = new SplitPane();
        packetInspector.setOrientation(Orientation.VERTICAL);
        packetInspector.getItems().addAll(packetDetailsView.getView(), packetTreeView.getView(), hexViewerView.getView());
        packetInspector.setDividerPositions(0.33, 0.66);

        // Floating Lock Indicator Pill
        HBox lockedBanner = new HBox(12);
        lockedBanner.setAlignment(Pos.CENTER);
        lockedBanner.setMaxWidth(Region.USE_PREF_SIZE);
        lockedBanner.setMaxHeight(Region.USE_PREF_SIZE);
        lockedBanner.setPadding(new Insets(7, 18, 7, 18));
        lockedBanner.setStyle(
                "-fx-background-color: rgba(25, 38, 57, 0.98); " +
                "-fx-background-radius: 24px; " +
                "-fx-border-color: rgba(245, 158, 11, 0.55); " +
                "-fx-border-radius: 24px; " +
                "-fx-border-width: 1px; " +
                "-fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.35), 10, 0.1, 0, 3);"
        );
        lockedBanner.setVisible(false);
        lockedBanner.setManaged(false);

        Label lockIcon = new Label("⏸");
        lockIcon.setStyle("-fx-font-size: 13px; -fx-text-fill: #F59E0B;");

        Label lockTitle = new Label("Reviewing packet history");
        lockTitle.setStyle("-fx-font-size: 11.5px; -fx-font-weight: 700; -fx-text-fill: #FDE68A;");

        Label lockTicker = new Label("Live capture continues: 0 packets");
        lockTicker.setStyle("-fx-font-size: 11px; -fx-font-weight: 600; -fx-text-fill: #34D399;");

        Button jumpToLatestBtn = new Button("Jump to latest ↓");
        jumpToLatestBtn.setTooltip(new Tooltip("Return to the newest captured packet"));
        jumpToLatestBtn.setStyle("-fx-background-color: #B89A58; -fx-text-fill: #FFFFFF; -fx-font-size: 11px; -fx-font-weight: 700; -fx-padding: 5 12; -fx-background-radius: 12px; -fx-cursor: hand;");

        Button dismissLockBtn = new Button("✕");
        dismissLockBtn.setStyle("-fx-background-color: transparent; -fx-text-fill: #94A3B8; -fx-font-size: 12px; -fx-cursor: hand; -fx-padding: 2 4;");

        lockedBanner.getChildren().addAll(lockIcon, lockTitle, lockTicker, jumpToLatestBtn, dismissLockBtn);

        StackPane tableContainer = new StackPane(packetTable, lockedBanner);
        StackPane.setAlignment(lockedBanner, Pos.BOTTOM_CENTER);
        StackPane.setMargin(lockedBanner, new Insets(0, 0, 18, 0));

        SplitPane packetsSplit = new SplitPane();
        packetsSplit.setOrientation(Orientation.HORIZONTAL);
        packetsSplit.getItems().addAll(tableContainer, packetInspector);
        packetsSplit.setDividerPositions(0.5);

        VBox packetsTabContent = new VBox(8, filterSection, packetsSplit);
        packetsTabContent.setPadding(new Insets(10));
        VBox.setVgrow(packetsSplit, Priority.ALWAYS);
        packetsTab.setContent(packetsTabContent);

        // =========================
        // Zero-Traffic Diagnostic Advisory Banner
        // =========================
        HBox zeroTrafficBanner = new HBox(12);
        zeroTrafficBanner.setAlignment(Pos.CENTER_LEFT);
        zeroTrafficBanner.getStyleClass().add("advisory-banner");
        zeroTrafficBanner.setVisible(false);
        zeroTrafficBanner.setManaged(false);

        Label zeroTrafficIcon = new Label("⚡");
        zeroTrafficIcon.setStyle("-fx-font-size: 16px; -fx-text-fill: #F59E0B;");

        Label zeroTrafficLabel = new Label("0 packets detected on current adapter.");
        zeroTrafficLabel.setStyle("-fx-font-size: 12px; -fx-text-fill: #FDE68A; -fx-font-weight: 700;");
        HBox.setHgrow(zeroTrafficLabel, Priority.ALWAYS);

        Button zeroTrafficActionBtn = new Button("Switch Adapter");
        zeroTrafficActionBtn.setStyle("-fx-background-color: linear-gradient(to bottom right, #00D2FF 0%, #A88A4B 100%); -fx-text-fill: #060D1A; -fx-font-weight: 800; -fx-font-size: 11.5px; -fx-padding: 6 16; -fx-background-radius: 6px; -fx-cursor: hand;");

        Button zeroTrafficDismissBtn = new Button("✕");
        zeroTrafficDismissBtn.setStyle("-fx-background-color: transparent; -fx-text-fill: #94A3B8; -fx-font-size: 12px; -fx-cursor: hand;");
        zeroTrafficDismissBtn.setOnAction(e -> {
            zeroTrafficBanner.setVisible(false);
            zeroTrafficBanner.setManaged(false);
        });

        zeroTrafficBanner.getChildren().addAll(zeroTrafficIcon, zeroTrafficLabel, zeroTrafficActionBtn, zeroTrafficDismissBtn);

        VBox centerContainer = new VBox(zeroTrafficBanner, centerTabPane);
        VBox.setVgrow(centerTabPane, Priority.ALWAYS);

        // =========================
        // Bottom Status Bar
        // =========================
        StatusBarView statusBar = new StatusBarView();

        // =========================
        // Assemble Root
        // =========================
        root.setTop(toolbar);
        root.setCenter(centerContainer);
        root.setBottom(statusBar.getView());

        // =========================
        // Listeners & Actions
        // =========================
        final CapturedPacket[] pinnedSelection = {null};
        final boolean[] isTableLocked = {false};
        final boolean[] userBrowsingHistory = {false};
        final boolean[] scrollPending = {false};
        final boolean[] userScrolled = {false};

        Runnable syncInspector = () -> {
            CapturedPacket selected = packetTable.getSelectionModel().getSelectedItem();
            pinnedSelection[0] = selected;
            packetDetailsView.showPacket(selected);
            packetTreeView.showPacket(selected);
            hexViewerView.showPacket(selected);
        };

        Runnable updateLockBannerTicker = () ->
                lockTicker.setText(String.format("Live capture continues: %,d packets", controller.getTotalPackets()));

        Runnable updateLockBanner = () -> {
            if (pinnedSelection[0] != null) {
                CapturedPacket p = pinnedSelection[0];
                lockTitle.setText(String.format("Reviewing packet #%d · %s", p.getNumber(), safe(p.getProtocol())));
            } else {
                lockTitle.setText("Reviewing packet history");
            }
            updateLockBannerTicker.run();
            lockedBanner.setVisible(true);
            lockedBanner.setManaged(true);
        };

        Runnable unlockHistoryAndShowLatest = () -> {
            isTableLocked[0] = false;
            pinnedSelection[0] = null;
            userBrowsingHistory[0] = false;
            userScrolled[0] = false;
            packetTable.getSelectionModel().clearSelection();
            syncInspector.run();
            lockedBanner.setVisible(false);
            lockedBanner.setManaged(false);
            scrollToLatestPacket(packetTable, filteredPackets);
        };

        jumpToLatestBtn.setOnAction(e -> unlockHistoryAndShowLatest.run());
        dismissLockBtn.setOnAction(e -> {
            lockedBanner.setVisible(false);
            lockedBanner.setManaged(false);
        });

        // When user clicks anywhere on the packet table: lock view on that packet
        packetTable.setOnMouseClicked(e -> {
            CapturedPacket selected = packetTable.getSelectionModel().getSelectedItem();
            if (selected != null) {
                userScrolled[0] = false;
                userBrowsingHistory[0] = false;
                isTableLocked[0] = true;
                pinnedSelection[0] = selected;
                syncInspector.run();
                updateLockBanner.run();
            }
        });

        // When selection moves via arrow keys
        packetTable.getSelectionModel().selectedItemProperty().addListener((obs, old, selected) -> {
            if (selected != null) {
                pinnedSelection[0] = selected;
                isTableLocked[0] = true;
                syncInspector.run();
                updateLockBanner.run();
            }
        });

        // Escape returns to the newest packet.
        packetTable.setOnKeyPressed(e -> {
            if (e.getCode() == KeyCode.ESCAPE) {
                unlockHistoryAndShowLatest.run();
            }
        });

        // Detect user scrolling with mouse wheel or trackpad
        packetTable.addEventFilter(javafx.scene.input.ScrollEvent.SCROLL, e -> {
            userScrolled[0] = true;
            if (e.getDeltaY() > 0) {
                // User scrolling upwards to review past frames
                isTableLocked[0] = true;
                userBrowsingHistory[0] = true;
                updateLockBanner.run();
            }
        });

        // Attach listener to vertical scrollbar
        Runnable attachScrollListener = () -> {
            ScrollBar vBar = (ScrollBar) packetTable.lookup(".scroll-bar:vertical");
            if (vBar != null) {
                vBar.pressedProperty().addListener((pObs, wasP, isP) -> {
                    if (isP) userScrolled[0] = true;
                });
                vBar.valueProperty().addListener((vObs, oldVal, newVal) -> {
                    // Under NO circumstances break lock if user has selected a packet!
                    if (pinnedSelection[0] != null) {
                        return;
                    }
                    double max = vBar.getMax();
                    double val = newVal.doubleValue();
                    if (max > 0 && val >= (max - 0.015)) {
                        // User was scrolling history without a selected packet, and reached bottom:
                        if (userBrowsingHistory[0] && isTableLocked[0]) {
                            isTableLocked[0] = false;
                            userBrowsingHistory[0] = false;
                            userScrolled[0] = false;
                            lockedBanner.setVisible(false);
                            lockedBanner.setManaged(false);
                        }
                    }
                });
            }
        };

        if (packetTable.getSkin() != null) {
            Platform.runLater(attachScrollListener);
        } else {
            packetTable.skinProperty().addListener((sObs, oldSkin, newSkin) -> {
                if (newSkin != null) {
                    Platform.runLater(attachScrollListener);
                }
            });
        }

        Runnable updateCounterBadge = () -> {
            long captured = controller.getCapturedPacketCount();
            long queued = controller.getQueuedPacketCount();
            long processingDropped = controller.getProcessingDroppedPacketCount();
            long driverDropped = controller.getDriverDroppedPacketCount();
            long dropped = processingDropped + driverDropped;
            long omittedFromView = controller.getOmittedFromLiveViewCount();
            int displayed = filteredPackets.size();

            counterBadge.setText(String.format("%,d captured · %,d live", captured, displayed));

            String archivePath = controller.getSessionArchivePath();
            int liveViewLimit = ConfigLoader.getMaxPacketsInUi();
            String liveViewDescription = liveViewLimit > 0
                    ? String.format("Live view retains the most recent %,d packets.", liveViewLimit)
                    : "Live view is unlimited; memory usage will grow with the capture.";
            counterTooltip.setText(String.format(
                    "Session archive (excludes paused periods): %s\nArchived packets: %,d\nArchive write failures: %,d\nProcessing loss: %,d\nCapture-driver loss: %,d\nDiscarded while paused: %,d\nOmitted from live view under UI pressure: %,d\n%s",
                    archivePath, controller.getArchivedPacketCount(), controller.getArchiveWriteFailures(),
                    processingDropped, driverDropped, controller.getPausedDiscardedPacketCount(),
                    omittedFromView, liveViewDescription));

            if (captured == 0) {
                counterBadge.setStyle("-fx-background-color: rgba(148, 163, 184, 0.12); -fx-text-fill: #94A3B8; -fx-border-color: rgba(148, 163, 184, 0.3); -fx-border-radius: 12px; -fx-background-radius: 12px; -fx-padding: 4 10; -fx-font-size: 11px; -fx-font-weight: bold;");
            } else if (dropped > 0 || controller.getArchiveWriteFailures() > 0) {
                counterBadge.setStyle("-fx-background-color: rgba(239, 68, 68, 0.15); -fx-text-fill: #F87171; -fx-border-color: rgba(239, 68, 68, 0.45); -fx-border-radius: 12px; -fx-background-radius: 12px; -fx-padding: 4 10; -fx-font-size: 11px; -fx-font-weight: bold;");
            } else if (queued > 0 || displayed == 0 || omittedFromView > 0) {
                counterBadge.setStyle("-fx-background-color: rgba(245, 158, 11, 0.15); -fx-text-fill: #FBBF24; -fx-border-color: rgba(245, 158, 11, 0.4); -fx-border-radius: 12px; -fx-background-radius: 12px; -fx-padding: 4 10; -fx-font-size: 11px; -fx-font-weight: bold;");
            } else {
                counterBadge.setStyle("-fx-background-color: rgba(214, 184, 117, 0.12); -fx-text-fill: #D6B875; -fx-border-color: rgba(214, 184, 117, 0.35); -fx-border-radius: 12px; -fx-background-radius: 12px; -fx-padding: 4 10; -fx-font-size: 11px; -fx-font-weight: bold;");
            }
        };

        Runnable updatePacketFilter = () -> {
            String search = searchField.getText();
            String dir = directionFilter.getValue();
            String proto = protocolFilter.getValue();
            String event = eventFilter.getValue();
            java.util.function.Predicate<CapturedPacket> searchPred = compileSearchPredicate(search);

            filteredPackets.setPredicate(packet ->
                    matchesDirection(packet, dir) &&
                    matchesProtocol(packet, proto) &&
                    matchesEvent(packet, event) &&
                    searchPred.test(packet)
            );

            updateCounterBadge.run();

            if (pinnedSelection[0] != null) {
                if (filteredPackets.contains(pinnedSelection[0])) {
                    packetTable.getSelectionModel().select(pinnedSelection[0]);
                } else {
                    unlockHistoryAndShowLatest.run();
                }
            }
        };

        PauseTransition searchDebounce = new PauseTransition(Duration.millis(150));
        searchDebounce.setOnFinished(e -> updatePacketFilter.run());

        searchField.textProperty().addListener((obs, oldVal, newVal) -> {
            if (newVal == null || newVal.isEmpty()) {
                searchDebounce.stop();
                updatePacketFilter.run();
            } else {
                searchDebounce.playFromStart();
            }
        });
        directionFilter.setOnAction(e -> updatePacketFilter.run());
        protocolFilter.setOnAction(e -> updatePacketFilter.run());
        eventFilter.setOnAction(e -> updatePacketFilter.run());

        packetData.addListener((ListChangeListener<CapturedPacket>) change -> {
            boolean hasAdded = false;
            while (change.next()) {
                if (change.wasAdded()) {
                    hasAdded = true;
                }
            }

            updateCounterBadge.run();
            if (isTableLocked[0]) {
                updateLockBannerTicker.run();
            }

            // Smoothly auto-scroll ONLY when NOT locked and NOT browsing history
            if (hasAdded && !isTableLocked[0] && !userBrowsingHistory[0]) {
                if (!scrollPending[0]) {
                    scrollPending[0] = true;
                    Platform.runLater(() -> {
                        scrollPending[0] = false;
                        if (!isTableLocked[0] && !userBrowsingHistory[0]) {
                            scrollToLatestPacket(packetTable, filteredPackets);
                        }
                    });
                }
            }
        });

        exportPcapItem.setOnAction(e -> controller.exportPackets(packetData));
        exportHostsItem.setOnAction(e -> controller.exportHostsToCsv());
        exportFlowsItem.setOnAction(e -> controller.exportFlowsToCsv());
        exportThreatsItem.setOnAction(e -> controller.exportThreatsToJson());
        exportReportItem.setOnAction(e -> controller.exportExecutiveReportHtml(reportView.getCurrentReport()));
        settingsBtn.setOnAction(e -> SettingsDialog.show(controller.getWhitelistManager(), controller::reloadConfig));
        populateIfaceMenu(ifaceMenuBtn, onChangeInterface, status, statusBar, startBtn, stopBtn, pauseBtn, resumeBtn, packetData, () -> {
            unlockHistoryAndShowLatest.run();
        });

        openBtn.setOnAction(e -> {
            FileChooser fileChooser = new FileChooser();
            fileChooser.setTitle("Open PCAP File");
            fileChooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("PCAP Files", "*.pcap"));
            File file = fileChooser.showOpenDialog(new Stage());
            if (file != null) {
                controller.importPcap(file, status, statusBar, startBtn, stopBtn, pauseBtn, resumeBtn, packetData);
            }
        });

        startBtn.setOnAction(e -> controller.startCapture(this.currentInterface, status, statusBar, startBtn, stopBtn, pauseBtn, resumeBtn, packetData));
        stopBtn.setOnAction(e -> controller.stopCapture(status, statusBar, startBtn, stopBtn, pauseBtn, resumeBtn));
        pauseBtn.setOnAction(e -> controller.pauseCapture(status, statusBar, pauseBtn, resumeBtn));
        resumeBtn.setOnAction(e -> controller.resumeCapture(status, statusBar, pauseBtn, resumeBtn));
        clearBtn.setOnAction(e -> controller.clearPackets(packetData, () -> {
            pinnedSelection[0] = null;
            userBrowsingHistory[0] = false;
            packetTable.getSelectionModel().clearSelection();
            syncInspector.run();
        }));

        analyticsView.getGenerateAiBtn().setOnAction(e -> {
            analyticsView.getGenerateAiBtn().setDisable(true);
            analyticsView.setAiLoading("Analyzing observed security signals…");
            controller.generateDashboardInsights(report -> {
                analyticsView.setAiReport(report);
                analyticsView.getGenerateAiBtn().setDisable(false);
            });
        });

        securityView.getAiButton().setOnAction(e -> {
            securityView.getAiButton().setDisable(true);
            securityView.setAiLoading("Analyzing observed security signals…");
            controller.generateSecurityInsights(report -> {
                securityView.setAiReport(report);
                securityView.getAiButton().setDisable(false);
            });
        });

        reportView.getGenerateButton().setOnAction(e -> {
            reportView.getGenerateButton().setDisable(true);
            reportView.setReportLoading("Analyzing network evidence and compiling security assessment…");
            controller.generateExecutiveReport(report -> {
                reportView.setAiReport(report);
                reportView.getGenerateButton().setDisable(false);
            });
        });

        reportView.getExportHtmlButton().setOnAction(e -> {
            controller.exportExecutiveReportHtml(reportView.getCurrentReport());
        });

        hostsView.setOnInspectHost(host -> {
            HostDashboardWindow.show(
                    controller,
                    host,
                    controller.getActiveConnections(),
                    controller.getActiveSessions(),
                    packetData,
                    ip -> controller.getDomainForIp(ip),
                    controller.getTimelineForHost(host.getIp()),
                    controller.getThreatsForHost(host.getIp()),
                    0
            );
        });

        hostsView.setOnInspectPackets(host -> {
            HostDashboardWindow.show(
                    controller,
                    host,
                    controller.getActiveConnections(),
                    controller.getActiveSessions(),
                    packetData,
                    ip -> controller.getDomainForIp(ip),
                    controller.getTimelineForHost(host.getIp()),
                    controller.getThreatsForHost(host.getIp()),
                    1 // Select Packets tab
            );
        });

        hostsView.setOnIdentifyWithAi(host -> {
            controller.identifyHostWithAI(host, success -> {
                javafx.application.Platform.runLater(() -> {
                    hostsView.getTable().refresh();
                });
            });
        });

        hostsView.setOnActiveOsScan(host ->
                controller.startActiveOsScan(host, scanStatus -> hostsView.getTable().refresh()));

        // =========================
        // Timelines & Auto-Start
        // =========================
        Tooltip packetSummaryTooltip = new Tooltip();
        pktCountLabel.setTooltip(packetSummaryTooltip);
        // One interface probe at a time, at most every 30 s: each probe enumerates
        // adapters (PowerShell on Windows), which is far too heavy for 1 Hz.
        final java.util.concurrent.atomic.AtomicBoolean zeroProbeRunning = new java.util.concurrent.atomic.AtomicBoolean(false);
        final long[] lastZeroProbeAt = {0};
        final String[] lastWifiText = {null};
        Tooltip wifiTooltip = new Tooltip();
        wifiBtn.setTooltip(wifiTooltip);
        statusRefresh = new Timeline(new KeyFrame(Duration.seconds(1), e -> {
            controller.refreshStatusBar(statusBar);
            updateCounterBadge.run();
            long totalWire = controller.getCapturedPacketCount();
            int currentTable = packetData.size();
            long displayCount = Math.max(totalWire, currentTable);
            pktCountLabel.setText(String.format("%,d packets", displayCount));
            if (totalWire > currentTable) {
                packetSummaryTooltip.setText(String.format(
                        "Captured: %,d packets\nDisplayed: %,d packets\nQueued: %,d packets\nDropped from processing: %,d packets\nSession PCAP: %s",
                        totalWire, currentTable, controller.getQueuedPacketCount(),
                        controller.getDroppedPacketCount(), controller.getSessionArchivePath()));
            } else {
                packetSummaryTooltip.setText(String.format(
                        "Captured: %,d packets\nArchived: %,d packets\nSession PCAP: %s",
                        displayCount, controller.getArchivedPacketCount(), controller.getSessionArchivePath()));
            }

            com.tracix.model.WifiInfo wifi = com.tracix.service.WifiService.getCurrentWifiInfo();
            // SSIDs are at most 32 characters, so show the full name rather than
            // cutting it mid-word. Only touch the node when something changed:
            // restyling every second forces a CSS pass on the toolbar.
            String wifiText = wifi.isConnected()
                    ? String.format("Wi-Fi · %s · %d%%", wifi.getSsid() != null ? wifi.getSsid() : "Connected", wifi.getSignalPercent())
                    : "Wi-Fi";
            if (!wifiText.equals(lastWifiText[0])) {
                lastWifiText[0] = wifiText;
                wifiBtn.setText(wifiText);
                if (wifi.isConnected()) {
                    wifiBtn.setStyle("-fx-background-color: #0E0E0E; -fx-text-fill: #D6B875; -fx-border-color: #343434; -fx-border-radius: 6px; -fx-background-radius: 6px; -fx-font-size: 11px; -fx-font-weight: 600; -fx-padding: 5 10; -fx-cursor: hand;");
                    wifiTooltip.setText(String.format("Wi-Fi Network: %s\nSignal Quality: %d%%\nClick for live 802.11 link telemetry", wifi.getSsid(), wifi.getSignalPercent()));
                } else {
                    wifiBtn.setStyle("");
                    wifiTooltip.setText("Wi-Fi telemetry (Offline / Disconnected)");
                }
            }

            if (controller.isCapturing()) {
                long secs = controller.getRunningTimeSeconds();
                long hrs = secs / 3600;
                long mins = (secs % 3600) / 60;
                long s = secs % 60;
                durationLabel.setText(String.format("%02d:%02d:%02d", hrs, mins, s));

                // Intelligent Zero-Traffic Diagnostic Alert (Background probe to avoid UI lag)
                if (secs >= 4 && totalWire == 0 && !zeroTrafficBanner.isVisible()
                        && System.currentTimeMillis() - lastZeroProbeAt[0] >= 30_000
                        && zeroProbeRunning.compareAndSet(false, true)) {
                    lastZeroProbeAt[0] = System.currentTimeMillis();
                    Thread probeThread = new Thread(() -> {
                      try {
                        List<InterfaceInfo> ifaces = new com.tracix.service.NetworkService().getNetworkInterfaces();
                        InterfaceInfo alt = ifaces.stream().filter(i -> i.isActiveRoute() && !i.getDisplayName().equalsIgnoreCase(currentInterface.getDisplayName())).findFirst().orElse(null);
                        if (alt == null) {
                            alt = ifaces.stream().filter(i -> i.getCategory() == InterfaceInfo.InterfaceCategory.WIFI && i.isUp() && !i.getDisplayName().equalsIgnoreCase(currentInterface.getDisplayName())).findFirst().orElse(null);
                        }

                        if (alt != null) {
                            final InterfaceInfo candidate = alt;
                            Platform.runLater(() -> {
                                zeroTrafficLabel.setText("⚠️ 0 packets detected on '" + currentInterface.getDisplayName() + "'. Active network traffic detected on '" + candidate.getDisplayName() + "'.");
                                zeroTrafficActionBtn.setText("⚡ Switch to " + candidate.getDisplayName() + " Now");
                                zeroTrafficActionBtn.setOnAction(ev -> {
                                    switchCaptureInterface(candidate, status, statusBar, startBtn, stopBtn, pauseBtn, resumeBtn, packetData, ifaceMenuBtn, () -> {
                                        pinnedSelection[0] = null;
                                        userBrowsingHistory[0] = false;
                                        packetTable.getSelectionModel().clearSelection();
                                        syncInspector.run();
                                    });
                                });
                                zeroTrafficBanner.setVisible(true);
                                zeroTrafficBanner.setManaged(true);
                            });
                        }
                      } finally {
                        zeroProbeRunning.set(false);
                      }
                    }, "tracix-zero-traffic-probe");
                    probeThread.setDaemon(true);
                    probeThread.start();
                } else if (totalWire > 0 && zeroTrafficBanner.isVisible()) {
                    zeroTrafficBanner.setVisible(false);
                    zeroTrafficBanner.setManaged(false);
                }
            } else {
                if (zeroTrafficBanner.isVisible()) {
                    zeroTrafficBanner.setVisible(false);
                    zeroTrafficBanner.setManaged(false);
                }
            }
        }));
        statusRefresh.setCycleCount(Timeline.INDEFINITE);
        statusRefresh.play();

        final long[] lastTotalUp = {0};
        final long[] lastTotalDown = {0};
        final int[] dataRefreshTick = {0};

        Runnable refreshSelectedTab = () -> {
            Tab selected = centerTabPane.getSelectionModel().getSelectedItem();
            if (selected == dashboardTab) {
                List<Connection> connections = controller.getActiveConnections();
                List<Session> sessions = controller.getActiveSessions();
                List<HostStat> hosts = controller.getActiveHosts();
                List<Threat> threats = controller.getActiveThreats();
                analyticsView.updateTopDomains(controller.getTopDomains());
                analyticsView.updateTopConnections(connections);
                analyticsView.updateTopApplications(sessions);
                analyticsView.updateQuickStats(
                        hosts.size(),
                        connections.size(),
                        (int) controller.getPacketsPerSecond(),
                        Math.max(controller.getTotalPackets(), packetData.size()),
                        controller.getRiskReport(),
                        threats.size()
                );
            } else if (selected == securityTab) {
                securityView.updateSecurity(controller.getActiveThreats(), controller.getRiskReport(), controller.getTopRiskHosts());
            } else if (selected == sessionsTab) {
                sessionsView.updateSessions(controller.getActiveSessions());
            } else if (selected == hostsTab) {
                hostsView.updateHosts(
                        controller.getActiveHosts(),
                        controller.getCapturedPacketCount(),
                        controller.getDeviceAttributedPacketCount());
            } else if (selected == topologyTab) {
                topologyView.renderTopology();
            } else if (selected == connectionsTab) {
                connectionsView.updateConnections(controller.getActiveConnections());
            }
        };

        centerTabPane.getSelectionModel().selectedItemProperty().addListener((obs, oldTab, newTab) -> {
            refreshSelectedTab.run();
        });

        dataRefresh = new Timeline(new KeyFrame(Duration.seconds(1), e -> {
            dataRefreshTick[0]++;
            Tab selected = centerTabPane.getSelectionModel().getSelectedItem();
            // Tables/cards are expensive to reconstruct and do not need a 1 Hz
            // cadence. Topology is especially costly because it rebuilds every
            // visual node, so refresh it every five seconds while selected.
            if ((selected == topologyTab && dataRefreshTick[0] % 5 == 0)
                    || (selected != topologyTab && dataRefreshTick[0] % 2 == 0)) {
                refreshSelectedTab.run();
            }

            if (dashboardTab.isSelected()) {
                List<Connection> connections = controller.getActiveConnections();
                long up = 0, down = 0;
                for (Connection conn : connections) {
                    up += conn.getUploadBytes();
                    down += conn.getDownloadBytes();
                }

                long upRate = up - lastTotalUp[0];
                long downRate = down - lastTotalDown[0];
                analyticsView.updateBandwidthGraph(upRate, downRate, controller.getPacketsPerSecond());
                lastTotalUp[0] = up;
                lastTotalDown[0] = down;
            }
        }));
        dataRefresh.setCycleCount(Timeline.INDEFINITE);
        dataRefresh.play();

        // Pulsing Capture Animation
        setupPulseAnimation(status);

        // Auto-start capture
        controller.startCapture(interfaceInfo, status, statusBar, startBtn, stopBtn, pauseBtn, resumeBtn, packetData);

        return root;
    }

    private void setupPulseAnimation(Label statusLabel) {
        pulseTimeline = new Timeline(
                new KeyFrame(Duration.seconds(0), e -> statusLabel.setTextFill(Color.web("#22C55E"))),
                new KeyFrame(Duration.seconds(0.5), e -> statusLabel.setTextFill(Color.web("#C9AE71"))),
                new KeyFrame(Duration.seconds(1), e -> statusLabel.setTextFill(Color.web("#22C55E")))
        );
        pulseTimeline.setCycleCount(Timeline.INDEFINITE);

        statusLabel.textProperty().addListener((obs, old, newVal) -> {
            if (newVal.contains("Capturing")) {
                pulseTimeline.play();
            } else {
                pulseTimeline.stop();
                if (newVal.contains("Paused")) {
                    statusLabel.setTextFill(Color.web("#F59E0B"));
                } else if (newVal.contains("Stopped") || newVal.contains("Failed")) {
                    statusLabel.setTextFill(Color.web("#EF4444"));
                } else {
                    statusLabel.setTextFill(Color.web("#98A7BF"));
                }
            }
        });
    }

    private void scrollToLatestPacket(TableView<CapturedPacket> table, FilteredList<CapturedPacket> items) {
        int count = items.size();
        if (count > 0) {
            table.scrollTo(count - 1);
        }
    }

    private boolean matchesDirection(CapturedPacket packet, String direction) {
        if (direction == null || direction.isEmpty() || direction.contains("All")) return true;
        String src = safe(packet.getSource());
        String dst = safe(packet.getDestination());

        if (direction.contains("Inbound")) {
            return !isPrivateOrLocalIp(src) && isPrivateOrLocalIp(dst);
        } else if (direction.contains("Outbound")) {
            return isPrivateOrLocalIp(src) && !isPrivateOrLocalIp(dst);
        } else if (direction.contains("Local LAN")) {
            return isPrivateOrLocalIp(src) && isPrivateOrLocalIp(dst) && !isBroadcastOrMulticastIp(dst);
        } else if (direction.contains("Broadcast")) {
            return isBroadcastOrMulticastIp(dst) || isBroadcastOrMulticastIp(src);
        }
        return true;
    }

    private boolean matchesProtocol(CapturedPacket packet, String selectedProtocol) {
        if (selectedProtocol == null || selectedProtocol.isEmpty() || selectedProtocol.equalsIgnoreCase("All") || selectedProtocol.equalsIgnoreCase("All Protocols")) {
            return true;
        }
        String p = safe(packet.getProtocol()).toUpperCase(Locale.ROOT);
        String filter = selectedProtocol.toUpperCase(Locale.ROOT);

        if (filter.contains("DNS")) {
            return p.contains("DNS") || p.contains("MDNS") || p.contains("LLMNR") ||
                    safe(packet.getSourcePort()).equals("53") || safe(packet.getDestinationPort()).equals("53") ||
                    safe(packet.getSourcePort()).equals("5353") || safe(packet.getDestinationPort()).equals("5353");
        } else if (filter.contains("HTTPS") || filter.contains("TLS")) {
            return p.contains("TLS") || p.contains("HTTPS") || p.contains("SSL") ||
                    safe(packet.getSourcePort()).equals("443") || safe(packet.getDestinationPort()).equals("443");
        } else if (filter.equals("HTTP")) {
            return (p.contains("HTTP") && !p.contains("HTTPS")) ||
                    safe(packet.getSourcePort()).equals("80") || safe(packet.getDestinationPort()).equals("80");
        } else if (filter.contains("QUIC")) {
            return p.contains("QUIC") || safe(packet.getInfo()).toUpperCase(Locale.ROOT).contains("QUIC");
        } else if (filter.contains("DHCP")) {
            return p.contains("DHCP") || p.contains("BOOTP") ||
                    safe(packet.getSourcePort()).equals("67") || safe(packet.getSourcePort()).equals("68") ||
                    safe(packet.getDestinationPort()).equals("67") || safe(packet.getDestinationPort()).equals("68");
        } else if (filter.contains("ICMP")) {
            return p.contains("ICMP");
        } else if (filter.contains("ARP")) {
            return p.contains("ARP");
        } else if (filter.contains("TCP")) {
            return p.contains("TCP");
        } else if (filter.contains("UDP")) {
            return p.contains("UDP");
        }
        return p.contains(filter);
    }

    private boolean matchesEvent(CapturedPacket packet, String eventFilter) {
        if (eventFilter == null || eventFilter.isEmpty() || eventFilter.contains("All")) return true;
        String info = safe(packet.getInfo()).toUpperCase(Locale.ROOT);
        String proto = safe(packet.getProtocol()).toUpperCase(Locale.ROOT);

        if (eventFilter.contains("SYN")) {
            return info.contains("SYN") || info.contains("[SYN");
        } else if (eventFilter.contains("RST") || eventFilter.contains("FIN")) {
            return info.contains("RST") || info.contains("[RST") || info.contains("FIN") || info.contains("[FIN");
        } else if (eventFilter.contains("Errors") || eventFilter.contains("Error") || eventFilter.contains("Retransmit")) {
            return info.contains("RST") || info.contains("BAD") || info.contains("MALFORMED") ||
                    info.contains("RETRANSMISSION") || info.contains("DUP ACK") || proto.contains("FAIL") ||
                    info.contains("CHECKSUM");
        } else if (eventFilter.contains("Payload")) {
            return packet.getLength() > 66;
        }
        return true;
    }

    static String normalizeQuery(String raw) {
        if (raw == null) return "";
        String q = raw.trim();
        // Collapse spaces around comparison operators: ==, !=, >=, <=, >, <
        q = q.replaceAll("\\s*(==|!=|>=|<=|>|<)\\s*", "$1");
        // Normalize shorthand syntax: "port 443" -> "port==443", "proto tcp" -> "proto==tcp"
        q = q.replaceAll("(?i)\\bport\\s+(\\d+)\\b", "port==$1");
        q = q.replaceAll("(?i)\\bproto\\s+([a-zA-Z0-9]+)\\b", "proto==$1");
        q = q.replaceAll("(?i)\\b(ip\\.src|src)\\s+([0-9a-fA-F.:]+)\\b", "ip.src==$2");
        q = q.replaceAll("(?i)\\b(ip\\.dst|dst)\\s+([0-9a-fA-F.:]+)\\b", "ip.dst==$2");
        q = q.replaceAll("(?i)\\b(ip|host)\\s+([0-9a-fA-F.:]+)\\b", "ip==$2");
        return q;
    }

    private java.util.function.Predicate<CapturedPacket> compileSearchPredicate(String searchText) {
        if (searchText == null) return p -> true;
        String query = searchText.trim();
        if (query.isEmpty()) return p -> true;

        String normalized = normalizeQuery(query);
        if (normalized.contains("||") || normalized.toLowerCase(Locale.ROOT).contains(" or ")) {
            String[] rawOr = normalized.split("\\|\\||(?i)\\s+or\\s+");
            java.util.List<String[]> orGroups = new java.util.ArrayList<>();
            for (String orToken : rawOr) {
                String sub = orToken.trim();
                if (!sub.isEmpty()) {
                    orGroups.add(splitConjunctionTokens(sub));
                }
            }
            if (orGroups.isEmpty()) return p -> true;
            return packet -> {
                for (String[] group : orGroups) {
                    if (matchesAllTokens(packet, group)) return true;
                }
                return false;
            };
        }

        String[] tokens = splitConjunctionTokens(normalized);
        return packet -> matchesAllTokens(packet, tokens);
    }

    private static String[] splitConjunctionTokens(String expr) {
        return expr.split("&&|(?i)\\s+and\\s+|\\s+");
    }

    private boolean matchesAllTokens(CapturedPacket packet, String[] tokens) {
        for (String rawToken : tokens) {
            String token = rawToken.trim();
            if (token.isEmpty()) continue;
            if (!matchesToken(packet, token)) return false;
        }
        return true;
    }

    private boolean matchesSearch(CapturedPacket packet, String searchText) {
        return compileSearchPredicate(searchText).test(packet);
    }

    private boolean matchesToken(CapturedPacket packet, String token) {
        String lowerToken = token.toLowerCase(Locale.ROOT);

        // 1. IP Source
        if (lowerToken.startsWith("ip.src==") || lowerToken.startsWith("ip.src ==") || lowerToken.startsWith("src==")) {
            String target = extractValue(token);
            return safe(packet.getSource()).toLowerCase(Locale.ROOT).contains(target);
        }
        // 2. IP Destination
        if (lowerToken.startsWith("ip.dst==") || lowerToken.startsWith("ip.dst ==") || lowerToken.startsWith("dst==")) {
            String target = extractValue(token);
            return safe(packet.getDestination()).toLowerCase(Locale.ROOT).contains(target);
        }
        // 3. IP / Host
        if (lowerToken.startsWith("ip==") || lowerToken.startsWith("ip ==") || lowerToken.startsWith("host==")) {
            String target = extractValue(token);
            return safe(packet.getSource()).toLowerCase(Locale.ROOT).contains(target)
                    || safe(packet.getDestination()).toLowerCase(Locale.ROOT).contains(target);
        }
        // 4. Source Port
        if (lowerToken.startsWith("port.src==") || lowerToken.startsWith("srcport==") || lowerToken.startsWith("sport==")) {
            String target = extractValue(token);
            return safe(packet.getSourcePort()).equalsIgnoreCase(target);
        }
        // 5. Dest Port
        if (lowerToken.startsWith("port.dst==") || lowerToken.startsWith("dstport==") || lowerToken.startsWith("dport==")) {
            String target = extractValue(token);
            return safe(packet.getDestinationPort()).equalsIgnoreCase(target);
        }
        // 6. Port
        if (lowerToken.startsWith("port==") || lowerToken.startsWith("port ==")) {
            String target = extractValue(token);
            return safe(packet.getSourcePort()).equalsIgnoreCase(target)
                    || safe(packet.getDestinationPort()).equalsIgnoreCase(target);
        }
        // 7. Protocol
        if (lowerToken.startsWith("proto==") || lowerToken.startsWith("proto ==") || lowerToken.startsWith("protocol==")) {
            String target = extractValue(token);
            return safe(packet.getProtocol()).toLowerCase(Locale.ROOT).contains(target);
        }
        // 8. Length comparisons: len > X, len >= X, len < X, len <= X, len == X
        if (lowerToken.startsWith("len") || lowerToken.startsWith("length")) {
            Boolean lenMatch = evaluateLengthComparison(packet.getLength(), token);
            if (lenMatch != null) return lenMatch;
        }
        // 9. Flag / Keyword shorthands
        if (lowerToken.equals("syn") || lowerToken.equals("tcp.flags.syn")) {
            return safe(packet.getInfo()).toUpperCase(Locale.ROOT).contains("SYN");
        }
        if (lowerToken.equals("rst") || lowerToken.equals("tcp.flags.reset")) {
            return safe(packet.getInfo()).toUpperCase(Locale.ROOT).contains("RST");
        }
        if (lowerToken.equals("fin") || lowerToken.equals("tcp.flags.fin")) {
            return safe(packet.getInfo()).toUpperCase(Locale.ROOT).contains("FIN");
        }
        if (lowerToken.equals("ack") || lowerToken.equals("tcp.flags.ack")) {
            return safe(packet.getInfo()).toUpperCase(Locale.ROOT).contains("ACK");
        }
        if (lowerToken.equals("dns")) {
            return safe(packet.getProtocol()).equalsIgnoreCase("DNS") ||
                    safe(packet.getSourcePort()).equals("53") || safe(packet.getDestinationPort()).equals("53");
        }
        if (lowerToken.equals("http")) {
            return safe(packet.getProtocol()).equalsIgnoreCase("HTTP") ||
                    safe(packet.getSourcePort()).equals("80") || safe(packet.getDestinationPort()).equals("80");
        }
        if (lowerToken.equals("tls") || lowerToken.equals("https") || lowerToken.equals("ssl")) {
            return safe(packet.getProtocol()).equalsIgnoreCase("HTTPS") ||
                    safe(packet.getProtocol()).equalsIgnoreCase("TLS") ||
                    safe(packet.getSourcePort()).equals("443") || safe(packet.getDestinationPort()).equals("443");
        }
        if (lowerToken.equals("arp")) {
            return safe(packet.getProtocol()).equalsIgnoreCase("ARP");
        }
        if (lowerToken.equals("icmp")) {
            return safe(packet.getProtocol()).equalsIgnoreCase("ICMP") || safe(packet.getProtocol()).equalsIgnoreCase("ICMPv6");
        }
        if (lowerToken.equals("quic")) {
            return safe(packet.getProtocol()).equalsIgnoreCase("QUIC") || safe(packet.getInfo()).toUpperCase(Locale.ROOT).contains("QUIC");
        }

        // 10. Default freeform keyword search across all fields
        String searchableText = String.join(" ",
                String.valueOf(packet.getNumber()), safe(packet.getTime()), safe(packet.getSource()), safe(packet.getSourcePort()),
                safe(packet.getDestination()), safe(packet.getDestinationPort()), safe(packet.getProtocol()), safe(packet.getInfo()),
                String.valueOf(packet.getLength())
        ).toLowerCase(Locale.ROOT);

        return searchableText.contains(lowerToken);
    }

    private String extractValue(String token) {
        int idx = token.indexOf("==");
        if (idx != -1 && idx + 2 < token.length()) {
            return token.substring(idx + 2).trim().toLowerCase(Locale.ROOT).replace("\"", "").replace("'", "");
        }
        return token.trim().toLowerCase(Locale.ROOT);
    }

    private Boolean evaluateLengthComparison(int actualLength, String token) {
        try {
            if (token.contains(">=")) {
                int val = Integer.parseInt(token.substring(token.indexOf(">=") + 2).trim());
                return actualLength >= val;
            } else if (token.contains("<=")) {
                int val = Integer.parseInt(token.substring(token.indexOf("<=") + 2).trim());
                return actualLength <= val;
            } else if (token.contains(">")) {
                int val = Integer.parseInt(token.substring(token.indexOf(">") + 1).trim());
                return actualLength > val;
            } else if (token.contains("<")) {
                int val = Integer.parseInt(token.substring(token.indexOf("<") + 1).trim());
                return actualLength < val;
            } else if (token.contains("==")) {
                int val = Integer.parseInt(token.substring(token.indexOf("==") + 2).trim());
                return actualLength == val;
            }
        } catch (NumberFormatException ignored) {}
        return null;
    }

    private static boolean isPrivateOrLocalIp(String ip) {
        if (ip == null || ip.isEmpty()) return false;
        if (ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("127.") || ip.startsWith("169.254.")) return true;
        if (ip.startsWith("172.")) {
            String[] parts = ip.split("\\.");
            if (parts.length > 1) {
                try {
                    int second = Integer.parseInt(parts[1]);
                    if (second >= 16 && second <= 31) return true;
                } catch (NumberFormatException ignored) {}
            }
        }
        if (ip.equalsIgnoreCase("localhost") || ip.equals("::1") || ip.startsWith("fe80:")) return true;
        return false;
    }

    private static boolean isBroadcastOrMulticastIp(String ip) {
        if (ip == null || ip.isEmpty()) return false;
        if (ip.equals("255.255.255.255") || ip.endsWith(".255")) return true;
        if (ip.startsWith("224.") || ip.startsWith("239.") || ip.startsWith("ff02:")) return true;
        return false;
    }

    private static Button createFilterChip(String text, Runnable action) {
        Button chip = new Button(text);
        chip.setStyle(
                "-fx-font-size: 10.5px; -fx-font-weight: 600; -fx-padding: 3 10; " +
                "-fx-background-color: #111827; -fx-text-fill: #94A3B8; " +
                "-fx-border-color: #334155; -fx-border-radius: 12px; " +
                "-fx-background-radius: 12px; -fx-cursor: hand;"
        );
        chip.setOnMouseEntered(e -> chip.setStyle(
                "-fx-font-size: 10.5px; -fx-font-weight: 600; -fx-padding: 3 10; " +
                "-fx-background-color: #171717; -fx-text-fill: #D6B875; " +
                "-fx-border-color: #D6B875; -fx-border-radius: 12px; " +
                "-fx-background-radius: 12px; -fx-cursor: hand;"
        ));
        chip.setOnMouseExited(e -> chip.setStyle(
                "-fx-font-size: 10.5px; -fx-font-weight: 600; -fx-padding: 3 10; " +
                "-fx-background-color: #111827; -fx-text-fill: #94A3B8; " +
                "-fx-border-color: #334155; -fx-border-radius: 12px; " +
                "-fx-background-radius: 12px; -fx-cursor: hand;"
        ));
        chip.setOnAction(e -> action.run());
        return chip;
    }

    private String safe(String value) { return value == null ? "" : value; }

    private static VBox createEmptyPlaceholder(String title, String subtitle) {
        VBox box = new VBox(6);
        box.setAlignment(Pos.CENTER);
        box.setPadding(new Insets(24));
        Label t = new Label(title);
        t.setStyle("-fx-font-size: 13px; -fx-font-weight: bold; -fx-text-fill: #94A3B8;");
        Label s = new Label(subtitle);
        s.setStyle("-fx-font-size: 11px; -fx-text-fill: #64748B;");
        box.getChildren().addAll(t, s);
        return box;
    }

    private static TableCell<CapturedPacket, String> createIpAddressCell() {
        return new TableCell<>() {
            private final Tooltip tooltip = new Tooltip();

            @Override
            protected void updateItem(String ip, boolean empty) {
                super.updateItem(ip, empty);
                if (empty || ip == null) {
                    setText(null);
                    setTooltip(null);
                } else {
                    setText(compactIpAddress(ip));
                    tooltip.setText(ip);
                    setTooltip(tooltip);
                }
            }
        };
    }

    public static String compactIpAddress(String ip) {
        if (ip == null || ip.isBlank()) return "-";
        return ip;
    }

    public void shutdown() {
        if (statusRefresh != null) {
            statusRefresh.stop();
        }
        if (dataRefresh != null) {
            dataRefresh.stop();
        }
        if (pulseTimeline != null) {
            pulseTimeline.stop();
        }
        if (controller != null) {
            controller.shutdown();
        }
    }

    /**
     * Stops visual-only work while minimized. Capture, analytics, security
     * detection, and session archiving remain active in the controller.
     */
    public void setWindowMinimized(boolean minimized) {
        if (windowMinimized == minimized) return;
        windowMinimized = minimized;

        if (controller != null) {
            controller.setUiSuspended(minimized);
        }

        if (minimized) {
            if (statusRefresh != null) statusRefresh.pause();
            if (dataRefresh != null) dataRefresh.pause();
            if (pulseTimeline != null) pulseTimeline.pause();
        } else {
            if (statusRefresh != null) statusRefresh.play();
            if (dataRefresh != null) dataRefresh.play();
            if (pulseTimeline != null && controller != null && controller.isCapturing()) {
                pulseTimeline.play();
            }
        }
    }

    public DashboardController getController() {
        return controller;
    }

    private void updateIfaceMenuBtn(MenuButton ifaceMenuBtn, InterfaceInfo iface) {
        String name = iface != null ? iface.getDisplayName() : "Interface";
        ifaceMenuBtn.setText("📡 " + name);
        ifaceMenuBtn.setMinWidth(Region.USE_PREF_SIZE); // show the whole adapter name
        if (iface != null && (iface.isActiveRoute() || iface.isRecommended())) {
            ifaceMenuBtn.setStyle("-fx-background-color: rgba(16, 185, 129, 0.15); -fx-text-fill: #34D399; -fx-border-color: rgba(16, 185, 129, 0.5); -fx-border-radius: 6px; -fx-background-radius: 6px; -fx-font-size: 11px; -fx-font-weight: 700; -fx-padding: 4 8; -fx-cursor: hand;");
        } else {
            ifaceMenuBtn.setStyle("-fx-background-color: #0E0E0E; -fx-text-fill: #D6B875; -fx-border-color: #343434; -fx-border-radius: 6px; -fx-background-radius: 6px; -fx-font-size: 11px; -fx-font-weight: 600; -fx-padding: 4 8; -fx-cursor: hand;");
        }
    }

    private void switchCaptureInterface(InterfaceInfo newIface, Label status, StatusBarView statusBar,
                                       Button startBtn, Button stopBtn, Button pauseBtn, Button resumeBtn,
                                       ObservableList<CapturedPacket> packetData,
                                       MenuButton ifaceMenuBtn, Runnable onResetSelection) {
        if (newIface == null) return;
        boolean wasCapturing = controller.isCapturing();
        if (wasCapturing) {
            controller.stopCapture(status, statusBar, startBtn, stopBtn, pauseBtn, resumeBtn);
        }

        this.currentInterface = newIface;
        updateIfaceMenuBtn(ifaceMenuBtn, newIface);

        controller.clearPackets(packetData, onResetSelection);

        // Start capture on new interface immediately
        controller.startCapture(this.currentInterface, status, statusBar, startBtn, stopBtn, pauseBtn, resumeBtn, packetData);
    }

    private void populateIfaceMenu(MenuButton ifaceMenuBtn, Runnable onChangeInterface,
                                  Label status, StatusBarView statusBar,
                                  Button startBtn, Button stopBtn, Button pauseBtn, Button resumeBtn,
                                  ObservableList<CapturedPacket> packetData,
                                  Runnable onResetSelection) {
        ifaceMenuBtn.setOnShowing(ev -> {
            ifaceMenuBtn.getItems().clear();
            MenuItem loadingItem = new MenuItem("Scanning network adapters…");
            loadingItem.setDisable(true);
            MenuItem fullScannerItem = new MenuItem("↻ Open Mission Control Interface Scanner…");
            fullScannerItem.setOnAction(e -> {
                shutdown();
                onChangeInterface.run();
            });
            ifaceMenuBtn.getItems().addAll(loadingItem, new SeparatorMenuItem(), fullScannerItem);

            Thread scanThread = new Thread(() -> {
                List<InterfaceInfo> ifaces = new com.tracix.service.NetworkService().getNetworkInterfaces();
                Platform.runLater(() -> {
                    ifaceMenuBtn.getItems().clear();
                    for (InterfaceInfo iface : ifaces) {
                        boolean isCur = currentInterface != null && iface.getDisplayName().equalsIgnoreCase(currentInterface.getDisplayName());
                        String label = (isCur ? "✓ " : "   ") + iface.getDisplayName();
                        if (iface.isActiveRoute()) {
                            label += " ★ ACTIVE INTERNET ROUTE";
                        } else if (iface.isRecommended()) {
                            label += " ★ RECOMMENDED";
                        } else if (!"-".equals(iface.getIp())) {
                            label += " (" + iface.getIp() + ")";
                        }

                        MenuItem item = new MenuItem(label);
                        if (isCur) {
                            item.setStyle("-fx-font-weight: 800; -fx-text-fill: #D6B875;");
                        }
                        item.setOnAction(e -> {
                            if (!isCur) {
                                switchCaptureInterface(iface, status, statusBar, startBtn, stopBtn, pauseBtn, resumeBtn, packetData, ifaceMenuBtn, onResetSelection);
                            }
                        });
                        ifaceMenuBtn.getItems().add(item);
                    }
                    ifaceMenuBtn.getItems().addAll(new SeparatorMenuItem(), fullScannerItem);
                });
            }, "tracix-iface-menu-scan");
            scanThread.setDaemon(true);
            scanThread.start();
        });

        // Trigger once to pre-populate items for keyboard/accessibility
        ifaceMenuBtn.getOnShowing().handle(null);
    }
}
