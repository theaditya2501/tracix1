package com.tracix.ui;

import com.tracix.analytics.Connection;
import com.tracix.analytics.HostStat;
import com.tracix.security.Threat;
import com.tracix.service.NetworkService;
import com.tracix.utils.NetworkUtils;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.scene.paint.Color;
import javafx.scene.shape.Line;

import java.util.*;
import java.util.function.Consumer;
import java.util.function.Supplier;

public class TopologyView {

    private final VBox root;
    private final Pane canvasPane;
    private final Supplier<List<HostStat>> hostSupplier;
    private final Supplier<List<Connection>> connectionSupplier;
    private final Supplier<List<Threat>> threatSupplier;
    private final Consumer<HostStat> onInspectHost;

    private HostStat selectedHost = null;
    private final Label selectedNodeLabel;
    private final Button inspectButton;

    // Checkbox-based category filters
    private final CheckBox filterAllCheckBox;
    private final CheckBox filterMobileCheckBox;
    private final CheckBox filterComputersCheckBox;
    private final CheckBox filterGatewaysCheckBox;
    private final CheckBox filterThreatsCheckBox;
    private final TextField searchField;

    public TopologyView(Supplier<List<HostStat>> hostSupplier,
                        Supplier<List<Connection>> connectionSupplier,
                        Supplier<List<Threat>> threatSupplier,
                        Consumer<HostStat> onInspectHost) {
        this.hostSupplier = hostSupplier;
        this.connectionSupplier = connectionSupplier;
        this.threatSupplier = threatSupplier;
        this.onInspectHost = onInspectHost;

        root = new VBox(12);
        root.setPadding(new Insets(16));
        root.setStyle("-fx-background-color: #080808;");

        // Header
        Label title = new Label("Network Topology");
        title.setStyle("-fx-font-size: 18px; -fx-font-weight: 800; -fx-text-fill: #F8FAFC;");

        Label subtitle = new Label("Evidence-based map of the operating-system default route, captured local endpoints, and observed external flows.");
        subtitle.setStyle("-fx-font-size: 12px; -fx-text-fill: #64748B;");

        Button refreshBtn = new Button("Refresh");
        refreshBtn.getStyleClass().addAll("button", "btn-primary");
        refreshBtn.setOnAction(e -> renderTopology());

        // Category Filter Checkboxes (Professional labels without emojis)
        filterAllCheckBox = new CheckBox("All");
        filterAllCheckBox.setSelected(true);
        filterAllCheckBox.setStyle("-fx-text-fill: #D6B875; -fx-font-weight: bold; -fx-font-size: 11px;");

        filterMobileCheckBox = new CheckBox("Mobile Devices");
        filterMobileCheckBox.setStyle("-fx-text-fill: #E2E8F0; -fx-font-size: 11px;");

        filterComputersCheckBox = new CheckBox("Workstations");
        filterComputersCheckBox.setStyle("-fx-text-fill: #E2E8F0; -fx-font-size: 11px;");

        filterGatewaysCheckBox = new CheckBox("Gateways");
        filterGatewaysCheckBox.setStyle("-fx-text-fill: #E2E8F0; -fx-font-size: 11px;");

        filterThreatsCheckBox = new CheckBox("Threats");
        filterThreatsCheckBox.setStyle("-fx-text-fill: #EF4444; -fx-font-weight: bold; -fx-font-size: 11px;");

        // Checkbox interaction bindings
        filterAllCheckBox.setOnAction(e -> {
            if (filterAllCheckBox.isSelected()) {
                filterMobileCheckBox.setSelected(false);
                filterComputersCheckBox.setSelected(false);
                filterGatewaysCheckBox.setSelected(false);
                filterThreatsCheckBox.setSelected(false);
            }
            renderTopology();
        });

        Runnable onSpecificFilterChanged = () -> {
            boolean anySpecific = filterMobileCheckBox.isSelected() || filterComputersCheckBox.isSelected()
                    || filterGatewaysCheckBox.isSelected() || filterThreatsCheckBox.isSelected();
            if (anySpecific) {
                filterAllCheckBox.setSelected(false);
            } else {
                filterAllCheckBox.setSelected(true);
            }
            renderTopology();
        };

        filterMobileCheckBox.setOnAction(e -> onSpecificFilterChanged.run());
        filterComputersCheckBox.setOnAction(e -> onSpecificFilterChanged.run());
        filterGatewaysCheckBox.setOnAction(e -> onSpecificFilterChanged.run());
        filterThreatsCheckBox.setOnAction(e -> onSpecificFilterChanged.run());

        searchField = new TextField();
        searchField.setPromptText("Search IP / Hostname...");
        searchField.setPrefWidth(150);
        searchField.textProperty().addListener((obs, oldVal, newVal) -> renderTopology());

        selectedNodeLabel = new Label("Selected: None");
        selectedNodeLabel.setStyle("-fx-text-fill: #94A3B8; -fx-font-size: 12px; -fx-font-weight: bold;");

        inspectButton = new Button("Inspect Host");
        inspectButton.getStyleClass().addAll("button", "btn-secondary");
        inspectButton.setDisable(true);
        inspectButton.setOnAction(e -> {
            if (selectedHost != null && onInspectHost != null) {
                onInspectHost.accept(selectedHost);
            }
        });

        // Legend (Item 14 & 42: Observed, Inferred, Suspicious, Unknown)
        HBox legend = buildLegend();

        HBox filterBox = new HBox(8, new Label("Filter:"), filterAllCheckBox, filterMobileCheckBox, filterComputersCheckBox, filterGatewaysCheckBox, filterThreatsCheckBox);
        filterBox.setAlignment(Pos.CENTER_LEFT);
        filterBox.getChildren().get(0).setStyle("-fx-text-fill: #64748B; -fx-font-size: 11px; -fx-font-weight: bold;");

        // The toolbar wraps whole groups onto a second line when the window is
        // narrow, instead of squeezing every checkbox and button to "…".
        selectedNodeLabel.setWrapText(true);
        selectedNodeLabel.setMaxWidth(360);
        HBox selectionGroup = new HBox(10, selectedNodeLabel, inspectButton);
        selectionGroup.setAlignment(Pos.CENTER_LEFT);

        FlowPane controls = new FlowPane(18, 8);
        for (Region group : List.of(refreshBtn, filterBox, searchField, selectionGroup, legend)) {
            group.setMinWidth(Region.USE_PREF_SIZE);
            controls.getChildren().add(group);
        }
        controls.setAlignment(Pos.CENTER_LEFT);
        controls.setPadding(new Insets(6, 12, 6, 12));
        controls.setStyle("-fx-background-color: linear-gradient(to bottom right, #101010 0%, #0B0B0B 100%); -fx-background-radius: 12px; -fx-border-color: rgba(255, 255, 255, 0.07); -fx-border-radius: 12px; -fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.2), 10, 0.1, 0, 3);");

        canvasPane = new Pane();
        canvasPane.setStyle("-fx-background-color: #070707; -fx-border-color: rgba(255, 255, 255, 0.05); -fx-border-width: 1px; -fx-border-radius: 12px; -fx-background-radius: 12px;");
        canvasPane.setPrefHeight(650);
        canvasPane.setMinHeight(500);

        canvasPane.widthProperty().addListener((obs, oldV, newV) -> {
            if (newV.doubleValue() > 0 && Math.abs(newV.doubleValue() - oldV.doubleValue()) > 20) {
                renderTopology();
            }
        });

        ScrollPane scrollPane = new ScrollPane(canvasPane);
        scrollPane.setFitToWidth(true);
        scrollPane.setStyle("-fx-background: #090909; -fx-background-color: #090909;");
        VBox.setVgrow(scrollPane, Priority.ALWAYS);

        root.getChildren().addAll(title, subtitle, controls, scrollPane);

        renderTopology();
    }

    private HBox buildLegend() {
        HBox box = new HBox(10);
        box.setAlignment(Pos.CENTER_LEFT);

        Label obsL = makeLegendItem("#10B981", "— Observed");
        Label infL = makeLegendItem("#94A3B8", "-- Inferred");
        Label threatL = makeLegendItem("#EF4444", "— Suspicious");
        Label unkL = makeLegendItem("#64748B", "● Unknown");

        box.getChildren().addAll(obsL, infL, threatL, unkL);
        return box;
    }

    private Label makeLegendItem(String colorHex, String text) {
        Label lbl = new Label(text);
        lbl.setStyle("-fx-font-size: 11px; -fx-text-fill: " + colorHex + "; -fx-font-weight: bold;");
        return lbl;
    }

    public void renderTopology() {
        canvasPane.getChildren().clear();

        List<HostStat> hosts = hostSupplier.get();
        if (hosts == null) hosts = List.of();
        List<Threat> threats = threatSupplier.get();
        if (threats == null) threats = List.of();
        List<Connection> activeConns = connectionSupplier.get();
        if (activeConns == null) activeConns = List.of();

        Set<String> threatIps = new HashSet<>();
        for (Threat t : threats) {
            if (!t.isResolved() && t.getSourceIp() != null) {
                threatIps.add(t.getSourceIp().trim());
            }
        }

        Set<String> activeConnIps = new HashSet<>();
        for (Connection c : activeConns) {
            if (c.getSourceIp() != null) activeConnIps.add(c.getSourceIp().trim());
            if (c.getDestinationIp() != null) activeConnIps.add(c.getDestinationIp().trim());
        }

        String filter = searchField != null && searchField.getText() != null ? searchField.getText().trim().toLowerCase(Locale.ROOT) : "";

        double width = Math.max(920, canvasPane.getWidth() > 0 ? canvasPane.getWidth() : 920);
        double centerX = width / 2.0;

        if (hosts.isEmpty()) {
            VBox emptyCard = new VBox(8);
            emptyCard.setAlignment(Pos.CENTER);
            emptyCard.setPadding(new Insets(24, 30, 24, 30));
            emptyCard.setStyle("-fx-background-color: linear-gradient(to bottom right, #101010 0%, #0B0B0B 100%); -fx-border-color: rgba(255, 255, 255, 0.07); -fx-border-radius: 14px; -fx-background-radius: 14px; -fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.3), 16, 0.1, 0, 4);");
            Label emptyTitle = new Label("Awaiting Network Topology Telemetry");
            emptyTitle.setStyle("-fx-font-size: 14px; -fx-font-weight: bold; -fx-text-fill: #94A3B8;");
            Label emptySub = new Label("Start a live capture to begin discovering active endpoints, gateways, and link connections.");
            emptySub.setStyle("-fx-font-size: 12px; -fx-text-fill: #64748B;");
            emptyCard.getChildren().addAll(emptyTitle, emptySub);
            emptyCard.setLayoutX(centerX - 250);
            emptyCard.setLayoutY(160);
            emptyCard.setPrefWidth(500);
            canvasPane.getChildren().add(emptyCard);
            return;
        }

        boolean externalTrafficObserved = activeConns.stream().anyMatch(connection ->
                isPublicEndpoint(connection.getSourceIp()) || isPublicEndpoint(connection.getDestinationIp()));

        double routerY = externalTrafficObserved ? 145 : 55;
        if (externalTrafficObserved) {
            double wanY = 35;
            VBox wanNode = createCoreNodeBox("External network — Observed", "Public endpoints present in captured flows", "#D6B875");
            wanNode.setLayoutX(centerX - 115);
            wanNode.setLayoutY(wanY);
            Line wanToRouter = new Line(centerX, wanY + 46, centerX, routerY);
            wanToRouter.setStroke(Color.web("#D6B875"));
            wanToRouter.setStrokeWidth(2.0);
            canvasPane.getChildren().addAll(wanToRouter, wanNode);
        }

        // Read the actual next hop selected by the operating system. Never guess .1/.254.
        String gatewayIp = NetworkService.getDefaultGatewayIp();
        boolean gatewayObserved = gatewayIp != null && hosts.stream().anyMatch(h -> gatewayIp.equals(h.getIp()));
        String gwTitle = gatewayObserved ? "Gateway — Observed in capture"
                : (gatewayIp != null ? "Gateway — System route" : "Gateway — Unavailable");
        String gwSub = gatewayIp != null ? gatewayIp + " · OS default route" : "No active IPv4 default route reported";
        VBox routerNode = createCoreNodeBox(gwTitle, gwSub, gatewayObserved ? "#10B981" : "#94A3B8");
        routerNode.setLayoutX(centerX - 115);
        routerNode.setLayoutY(routerY);
        canvasPane.getChildren().add(routerNode);

        // Logical local segment derived from captured private-address traffic; not a claimed physical switch.
        double switchY = routerY + 110;
        VBox switchNode = createCoreNodeBox("Local network — Observed", hosts.size() + " local endpoints captured", "#6366F1");
        switchNode.setLayoutX(centerX - 115);
        switchNode.setLayoutY(switchY);

        Line routerToSwitch = new Line(centerX, routerY + 46, centerX, switchY);
        routerToSwitch.setStroke(Color.web(gatewayObserved ? "#10B981" : "#94A3B8"));
        routerToSwitch.setStrokeWidth(2.0);
        if (!gatewayObserved) routerToSwitch.getStrokeDashArray().addAll(6.0, 4.0);
        canvasPane.getChildren().addAll(routerToSwitch, switchNode);

        // 4. Endpoint Filtering
        boolean showAll = filterAllCheckBox.isSelected();
        boolean showMobile = filterMobileCheckBox.isSelected();
        boolean showComputers = filterComputersCheckBox.isSelected();
        boolean showGateways = filterGatewaysCheckBox.isSelected();
        boolean showThreats = filterThreatsCheckBox.isSelected();

        List<HostStat> filteredHosts = hosts.stream()
                .filter(h -> {
                    boolean isThreat = threatIps.contains(h.getIp());
                    if (showThreats && !isThreat) return false;

                    if (!showAll && !showThreats) {
                        boolean matches = false;
                        String dev = (h.getDeviceType() + " " + h.getOperatingSystem()).toLowerCase(Locale.ROOT);
                        if (showMobile && (dev.contains("phone") || dev.contains("mobile") || dev.contains("android") || dev.contains("ios") || dev.contains("ipad"))) {
                            matches = true;
                        }
                        if (showComputers && (dev.contains("pc") || dev.contains("laptop") || dev.contains("workstation") || dev.contains("desktop") || dev.contains("windows") || dev.contains("macintosh") || dev.contains("linux"))) {
                            matches = true;
                        }
                        if (showGateways && (dev.contains("router") || dev.contains("gateway") || dev.contains("infrastructure") || dev.contains("ap"))) {
                            matches = true;
                        }
                        if (!matches) return false;
                    }

                    if (!filter.isEmpty()) {
                        return h.getIp().toLowerCase(Locale.ROOT).contains(filter) ||
                               h.getHostname().toLowerCase(Locale.ROOT).contains(filter) ||
                               h.getOperatingSystem().toLowerCase(Locale.ROOT).contains(filter) ||
                               h.getDeviceType().toLowerCase(Locale.ROOT).contains(filter);
                    }
                    return true;
                })
                .toList();

        if (filteredHosts.isEmpty()) {
            Label noHosts = new Label(hosts.isEmpty() ? "Waiting for network discovery telemetry. Start capture to observe hosts." : "No devices match the selected category filters.");
            noHosts.setStyle("-fx-text-fill: #64748B; -fx-font-size: 13px; -fx-font-weight: bold;");
            noHosts.setLayoutX(centerX - 180);
            noHosts.setLayoutY(switchY + 90);
            canvasPane.getChildren().add(noHosts);
            return;
        }

        List<HostStat> displayHosts = filteredHosts.stream().limit(36).toList();
        int count = displayHosts.size();
        double startY = switchY + 110;
        double cardWidth = 205;
        double cardHeight = 130;
        int cols = Math.min(5, Math.max(2, (int) (width / (cardWidth + 20))));
        double spacingX = (width - 60) / Math.max(1, cols);

        for (int i = 0; i < count; i++) {
            HostStat host = displayHosts.get(i);
            int row = i / cols;
            int col = i % cols;

            double nodeX = 30 + (col * spacingX) + (spacingX / 2.0) - (cardWidth / 2.0);
            double nodeY = startY + (row * (cardHeight + 30));

            boolean isThreat = threatIps.contains(host.getIp());
            boolean isObservedActive = activeConnIps.contains(host.getIp()) || host.getPacketCount() > 5;
            String nodeColor = isThreat ? "#EF4444" : (host.isNewDevice() ? "#D6B875" : (isObservedActive ? "#10B981" : "#64748B"));

            VBox hostBox = createEndpointCard(host, nodeColor, isThreat, isObservedActive, cardWidth);
            hostBox.setLayoutX(nodeX);
            hostBox.setLayoutY(nodeY);

            // Connect line from Fabric to Host (Solid = Observed, Dashed = Inferred, Red = Suspicious)
            Line link = new Line(centerX, switchY + 46, nodeX + (cardWidth / 2.0), nodeY);
            if (isThreat) {
                link.setStroke(Color.web("#EF4444"));
                link.setStrokeWidth(2.5);
                link.getStrokeDashArray().addAll(6.0, 3.0);
            } else if (isObservedActive) {
                link.setStroke(Color.web("#D6B875"));
                link.setStrokeWidth(1.8);
            } else {
                link.setStroke(Color.web("#334155"));
                link.setStrokeWidth(1.2);
                link.getStrokeDashArray().addAll(4.0, 4.0); // Dashed = Inferred
            }

            canvasPane.getChildren().addAll(link, hostBox);
        }

        canvasPane.setPrefHeight(Math.max(650, startY + (((count - 1) / cols) + 1) * (cardHeight + 35) + 60));
    }

    private static boolean isPublicEndpoint(String value) {
        if (value == null || value.isBlank() || "-".equals(value) || NetworkUtils.isLocalIp(value)) return false;
        try {
            java.net.InetAddress address = java.net.InetAddress.getByName(value);
            return !address.isAnyLocalAddress() && !address.isLoopbackAddress() &&
                    !address.isLinkLocalAddress() && !address.isSiteLocalAddress() && !address.isMulticastAddress();
        } catch (Exception ignored) {
            return false;
        }
    }

    private VBox createCoreNodeBox(String title, String subtitle, String colorHex) {
        VBox box = new VBox(2);
        box.setAlignment(Pos.CENTER);
        box.setPadding(new Insets(6, 16, 6, 16));
        box.setPrefWidth(230);
        box.setStyle("-fx-background-color: #0D1527; -fx-border-color: " + colorHex + "; -fx-border-width: 1.5px; -fx-border-radius: 8px; -fx-background-radius: 8px;");

        Label tLabel = new Label(title);
        tLabel.setStyle("-fx-font-weight: 900; -fx-font-size: 12px; -fx-text-fill: #FFFFFF;");

        Label sLabel = new Label(subtitle);
        sLabel.setStyle("-fx-font-size: 10px; -fx-text-fill: " + colorHex + "; -fx-font-family: monospace;");

        box.getChildren().addAll(tLabel, sLabel);
        return box;
    }

    // Cards are rebuilt on refresh; new cards start at the last fitted level so
    // they don't flash their widest layout first.
    private int cardNameLevel, cardIpLevel, cardMetricsLevel;

    /** A label that is never squeezed: AdaptiveRow swaps it for a shorter form instead. */
    private static Label fitted(String text, String style) {
        Label label = new Label(text);
        label.setStyle(style);
        label.setMinWidth(Region.USE_PREF_SIZE);
        return label;
    }

    private VBox createEndpointCard(HostStat host, String colorHex, boolean isThreat, boolean isObservedActive, double cardWidth) {
        VBox box = new VBox(3);
        box.setAlignment(Pos.CENTER_LEFT);
        box.setPadding(new Insets(8, 12, 8, 12));
        box.setPrefWidth(cardWidth);
        box.setMaxWidth(cardWidth);

        String borderStyle = isThreat
                ? "-fx-border-color: #EF4444; -fx-border-width: 2px; -fx-background-color: rgba(239, 68, 68, 0.18);"
                : "-fx-border-color: " + colorHex + "; -fx-border-width: 1px; -fx-background-color: #0D1527;";

        box.setStyle(borderStyle + " -fx-background-radius: 8px; -fx-border-radius: 8px; -fx-cursor: hand;");

        // Row 1: Category Tag + Display Name
        String tag = getDeviceCategoryTag(host.getDeviceType() + " " + host.getOperatingSystem());
        String displayName = (!host.getHostname().equals("-") && !host.getHostname().equals(host.getIp()))
                ? host.getHostname()
                : host.getIp();

        Label tagLabel = new Label(tag);
        tagLabel.setStyle("-fx-font-size: 9px; -fx-font-weight: 800; -fx-text-fill: #D6B875; -fx-background-color: #131E35; -fx-padding: 1 4; -fx-background-radius: 3px;");

        // Name: full hostname -> short host label ("laptop" from "laptop.lan")
        // -> drop the category tag -> only then cut, as a last resort.
        String nameStyle = "-fx-font-weight: 800; -fx-font-size: 11px; -fx-text-fill: #FFFFFF;";
        String shortName = displayName.equals(host.getIp()) || displayName.indexOf('.') <= 0
                ? displayName : displayName.substring(0, displayName.indexOf('.'));
        Label nameFull = fitted(displayName, nameStyle);
        Label nameShort = fitted(shortName, nameStyle);
        tagLabel.setMinWidth(Region.USE_PREF_SIZE);

        // Order: full name -> short name -> drop the tag -> shorten the name.
        HBox topRow = new HBox(6);
        topRow.setAlignment(Pos.CENTER_LEFT);
        AdaptiveRow topAdaptive = AdaptiveRow.of(topRow);
        Node namePart = shortName.equals(displayName)
                ? topAdaptive.part(nameFull)
                : topAdaptive.part(nameFull, nameShort);
        Node tagPart = topAdaptive.part(tagLabel, null);
        topAdaptive.shrinkLast(namePart);
        topRow.getChildren().addAll(tagPart, namePart);
        topAdaptive.onLevelChanged(l -> cardNameLevel = l).install(cardNameLevel);

        // Row 2: IP Pill
        // IP: full address -> compressed IPv6 form
        String pillStyle = "-fx-font-family: monospace; -fx-font-size: 10px; -fx-text-fill: #94A3B8; -fx-background-color: #090909; -fx-padding: 1 5; -fx-background-radius: 4px;";
        String compactIp = DashboardView.compactIpAddress(host.getIp());
        HBox ipPill = new HBox();
        AdaptiveRow ipAdaptive = AdaptiveRow.of(ipPill);
        Node ipPart = compactIp.equals(host.getIp())
                ? ipAdaptive.part(fitted(host.getIp(), pillStyle))
                : ipAdaptive.part(fitted(host.getIp(), pillStyle), fitted(compactIp, pillStyle));
        ipAdaptive.shrinkLast(ipPart);
        ipPill.getChildren().add(ipPart);
        ipAdaptive.onLevelChanged(l -> cardIpLevel = l).install(cardIpLevel);

        // Row 3: OS / Profiling status
        String osText = host.getOperatingSystem();
        if ("Detecting...".equalsIgnoreCase(osText)) {
            osText = host.getDeviceType().equals("Generic Device") ? "Analyzing profile..." : host.getDeviceType();
        }
        Label osLabel = new Label(osText);
        String osColor = osText.toLowerCase().contains("android") || osText.toLowerCase().contains("phone") ? "#34D399"
                : (osText.toLowerCase().contains("ios") || osText.toLowerCase().contains("apple") ? "#C084FC"
                : (osText.toLowerCase().contains("windows") ? "#D6B875" : "#94A3B8"));
        osLabel.setStyle("-fx-font-size: 10px; -fx-text-fill: " + osColor + "; -fx-font-weight: bold;");
        osLabel.setMaxWidth(cardWidth - 24);
        osLabel.setTextOverrun(OverrunStyle.ELLIPSIS);

        // Row 4: Bandwidth & Telemetry Status
        // Traffic: "1.2 MB · 3,456 pkts" -> "1.2 MB"
        String metricsStyle = "-fx-font-size: 9px; -fx-text-fill: #64748B;";
        HBox metricsLabel = new HBox();
        AdaptiveRow metricsAdaptive = AdaptiveRow.of(metricsLabel);
        metricsLabel.getChildren().add(metricsAdaptive.part(
                fitted(formatBytes(host.getTotalBytes()) + " · " + String.format("%,d pkts", host.getPacketCount()), metricsStyle),
                fitted(formatBytes(host.getTotalBytes()), metricsStyle)));
        metricsAdaptive.onLevelChanged(l -> cardMetricsLevel = l).install(cardMetricsLevel);

        box.getChildren().addAll(topRow, ipPill, osLabel, metricsLabel);

        // Status Badges (Threat or New Asset or Observed/Inferred)
        HBox badgeRow = new HBox(4);
        badgeRow.setAlignment(Pos.CENTER_LEFT);

        if (isThreat) {
            Label threatBadge = new Label("SUSPICIOUS");
            threatBadge.setStyle("-fx-font-size: 8px; -fx-font-weight: 800; -fx-text-fill: #EF4444; -fx-padding: 1 4; -fx-background-color: rgba(239,68,68,0.3); -fx-background-radius: 3px;");
            badgeRow.getChildren().add(threatBadge);
        } else if (host.isNewDevice()) {
            Label newBadge = new Label("NEW ASSET");
            newBadge.setStyle("-fx-font-size: 8px; -fx-font-weight: 800; -fx-text-fill: #D6B875; -fx-padding: 1 4; -fx-background-color: rgba(56,189,248,0.25); -fx-background-radius: 3px;");
            badgeRow.getChildren().add(newBadge);
        }

        Label confBadge = new Label(isObservedActive ? "OBSERVED" : "INFERRED");
        String confColor = isObservedActive ? "#10B981" : "#64748B";
        confBadge.setStyle("-fx-font-size: 8px; -fx-font-weight: bold; -fx-text-fill: " + confColor + "; -fx-background-color: #090909; -fx-padding: 1 4; -fx-background-radius: 3px;");
        badgeRow.getChildren().add(confBadge);

        box.getChildren().add(badgeRow);

        // Tooltip on Hover
        Tooltip tt = new Tooltip(String.format(
                "Host: %s\nIP: %s\nObservation: %s\nMAC: %s (%s)\nOS: %s\nOS evidence: %s\nDevice Type: %s\nServices: %s\nTraffic: %s (%s pkts)",
                displayName, host.getIp(),
                isObservedActive ? "Direct Telemetry Observed" : "Inferred via Subnet Broadcast",
                host.getMacAddress(), host.getVendor(),
                host.getOperatingSystem(), host.getConfidenceString(),
                host.getDeviceType(), host.getActiveServicesSummary(),
                formatBytes(host.getTotalBytes()), String.format("%,d", host.getPacketCount())
        ));
        Tooltip.install(box, tt);

        box.setOnMouseClicked(e -> {
            this.selectedHost = host;
            selectedNodeLabel.setText("Selected: " + host.getIp() + " (" + displayName + ") · " + host.getOperatingSystem());
            selectedNodeLabel.setStyle("-fx-text-fill: #D6B875; -fx-font-size: 12px; -fx-font-weight: bold;");
            inspectButton.setDisable(false);

            if (e.getClickCount() == 2 && onInspectHost != null) {
                onInspectHost.accept(host);
            }
        });

        return box;
    }

    private String getDeviceCategoryTag(String devInfo) {
        if (devInfo == null) return "HOST";
        String lower = devInfo.toLowerCase(Locale.ROOT);
        if (lower.contains("phone") || lower.contains("mobile") || lower.contains("android") || lower.contains("ios") || lower.contains("iphone")) return "MOB";
        if (lower.contains("ipad") || lower.contains("tablet")) return "TAB";
        if (lower.contains("router") || lower.contains("gateway") || lower.contains("ap") || lower.contains("infrastructure")) return "GW";
        if (lower.contains("server") || lower.contains("linux pc")) return "SRV";
        if (lower.contains("iot") || lower.contains("esp") || lower.contains("board")) return "IOT";
        if (lower.contains("media") || lower.contains("tv") || lower.contains("smart")) return "MED";
        return "HOST";
    }

    private static String formatBytes(long bytes) {
        if (bytes >= 1_048_576) return String.format("%.1f MB", bytes / 1_048_576.0);
        if (bytes >= 1024) return String.format("%.1f KB", bytes / 1024.0);
        return bytes + " B";
    }

    public Parent getView() {
        return root;
    }
}
