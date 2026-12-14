package com.tracix.ui;

import com.tracix.ai.model.AIInsight;
import com.tracix.ai.model.AIReport;
import com.tracix.analytics.Connection;
import com.tracix.analytics.DomainStat;
import com.tracix.analytics.Session;
import com.tracix.security.SecurityRiskReport;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.chart.AreaChart;
import javafx.scene.chart.LineChart;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.PieChart;
import javafx.scene.chart.XYChart;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.OverrunStyle;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.Separator;
import javafx.scene.control.Tooltip;
import javafx.util.StringConverter;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.RowConstraints;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;

public class AnalyticsView {

    private final GridPane grid;
    private final PieChart domainsChart;
    private final Label donutCenterLabel;
    private final VBox customLegendBox;
    private final VBox connectionsList;
    private final AreaChart<Number, Number> bandwidthChart;
    private final LineChart<Number, Number> timelineChart;
    private final NumberAxis bandwidthXAxis;
    private final NumberAxis timelineXAxis;
    private final StackPane bandwidthStack;
    private final VBox bandwidthStandbyOverlay;
    private final StackPane timelineStack;
    private final VBox timelineStandbyOverlay;
    private final XYChart.Series<Number, Number> uploadSeries;
    private final XYChart.Series<Number, Number> downloadSeries;
    private final XYChart.Series<Number, Number> timelineSeries;
    private final VBox topAppsList;
    private int timeCounter = 0;

    private final Button generateAiBtn;
    private final VBox aiContentBox;

    // Quick Stats Cards & Labels
    private final VBox threatsCard;
    private final Label statThreatsLabel;
    private final Label statThreatsSub;
    private final Label statUsersLabel;
    private final Label statUsersSub;
    private final Label statConnsLabel;
    private final Label statConnsSub;
    private final Label statPktsLabel;
    private final Label statPktsSub;

    // Map to track connection history for sparklines
    private final Map<String, Long> lastConnBytes = new HashMap<>();
    private final Function<String, String> domainResolver;

    public AnalyticsView(Function<String, String> domainResolver) {
        this.domainResolver = domainResolver;
        grid = new GridPane();
        grid.setHgap(12);
        grid.setVgap(12);
        grid.setPadding(new Insets(12, 16, 12, 16));
        grid.setMinSize(0, 0);
        grid.setMaxSize(Double.MAX_VALUE, Double.MAX_VALUE);
        grid.getStyleClass().add("analytics-grid");

        // 12 Column Layout Constraints
        for (int i = 0; i < 12; i++) {
            ColumnConstraints col = new ColumnConstraints();
            col.setPercentWidth(100.0 / 12.0);
            col.setHgrow(Priority.ALWAYS);
            col.setFillWidth(true);
            grid.getColumnConstraints().add(col);
        }

        // Responsive Row Constraints
        RowConstraints row0 = new RowConstraints();
        row0.setPercentHeight(18);
        row0.setMinHeight(0);
        row0.setVgrow(Priority.ALWAYS);

        RowConstraints row1 = new RowConstraints();
        row1.setPercentHeight(40);
        row1.setMinHeight(0);
        row1.setVgrow(Priority.ALWAYS);

        RowConstraints row2 = new RowConstraints();
        row2.setPercentHeight(42);
        row2.setMinHeight(0);
        row2.setVgrow(Priority.ALWAYS);

        grid.getRowConstraints().addAll(row0, row1, row2);

        // =========================
        // Row 0: Quick Stats (Security Posture First — "Is my network safe?")
        // =========================
        statThreatsLabel = createStatValueLabel("—");
        statThreatsSub = new Label("Awaiting telemetry baseline");
        threatsCard = createStatCard("Security Posture", "POSTURE", statThreatsLabel, statThreatsSub, "#D6B875", "rgba(214, 184, 117, 0.12)");
        grid.add(threatsCard, 0, 0, 3, 1);

        statUsersLabel = createStatValueLabel("—");
        statUsersSub = new Label("Awaiting telemetry");
        VBox usersCard = createStatCard("Active Hosts", "LAN HOSTS", statUsersLabel, statUsersSub, "#D6B875", "rgba(214, 184, 117, 0.12)");
        grid.add(usersCard, 3, 0, 3, 1);

        statConnsLabel = createStatValueLabel("—");
        statConnsSub = new Label("Awaiting telemetry");
        VBox connsCard = createStatCard("Active Flows", "FLOWS", statConnsLabel, statConnsSub, "#D6B875", "rgba(214, 184, 117, 0.12)");
        grid.add(connsCard, 6, 0, 3, 1);

        statPktsLabel = createStatValueLabel("—");
        statPktsSub = new Label("Awaiting wire traffic");
        VBox pktsCard = createStatCard("Packet Rate", "WIRE RATE", statPktsLabel, statPktsSub, "#D6B875", "rgba(214, 184, 117, 0.12)");
        grid.add(pktsCard, 9, 0, 3, 1);

        // =========================
        // Row 1: 33% | 33% | 33%
        // =========================
        // 1. Top Domains (Donut Chart)
        VBox domainsCard = createCard("Top Domains by Bandwidth");
        domainsChart = new PieChart();
        domainsChart.setPrefSize(115, 115);
        domainsChart.setMaxSize(115, 115);
        domainsChart.setStyle("-fx-background-color: transparent;");
        domainsChart.setAnimated(false);
        domainsChart.setStartAngle(90);
        domainsChart.setLabelsVisible(false);
        domainsChart.setLegendVisible(false);

        // Donut Center Text
        donutCenterLabel = new Label("0 B");
        donutCenterLabel.setStyle("-fx-font-size: 12px; -fx-font-weight: bold; -fx-text-fill: #F8FAFC;");

        // Donut Hole Overlay
        Circle donutHole = new Circle(32, Color.web("#0A0A0A"));
        StackPane donutStack = new StackPane(domainsChart, donutHole, donutCenterLabel);
        donutStack.setAlignment(Pos.CENTER);
        // Keep the donut at its design size so the legend (logo + bytes) always has room.
        donutStack.setMinSize(115, 115);
        donutStack.setPrefSize(115, 115);
        donutStack.setMaxSize(115, 115);

        customLegendBox = new VBox(6);
        customLegendBox.setPadding(new Insets(0, 0, 0, 6));
        customLegendBox.setAlignment(Pos.CENTER_LEFT);

        Label initialDomainPlaceholder = new Label("Awaiting domain telemetry…");
        initialDomainPlaceholder.setStyle("-fx-text-fill: #64748B; -fx-font-size: 11.5px; -fx-padding: 8 0;");
        customLegendBox.getChildren().add(initialDomainPlaceholder);

        HBox chartLayout = new HBox(8, donutStack, customLegendBox);
        HBox.setHgrow(customLegendBox, Priority.ALWAYS);
        domainsCard.getChildren().add(chartLayout);
        grid.add(domainsCard, 0, 1, 4, 1);

        // 2. Top Connections
        VBox connectionsCard = createCard("Top Active Connections");
        connectionsList = new VBox(4);
        Label placeholderConns = new Label("Awaiting network telemetry...");
        placeholderConns.setStyle("-fx-text-fill: #64748B; -fx-font-size: 12px;");
        connectionsList.getChildren().add(placeholderConns);

        ScrollPane connectionsScroll = new ScrollPane(connectionsList);
        connectionsScroll.setFitToWidth(true);
        connectionsScroll.setStyle("-fx-background: transparent; -fx-background-color: transparent;");
        connectionsScroll.setMinHeight(0);
        connectionsScroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        connectionsScroll.setVbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);
        VBox.setVgrow(connectionsScroll, Priority.ALWAYS);

        connectionsCard.getChildren().add(connectionsScroll);
        grid.add(connectionsCard, 4, 1, 4, 1);

        // 3. Session Bandwidth
        VBox bandwidthCard = createCard("Session Bandwidth");
        bandwidthXAxis = new NumberAxis(0, 30, 5);
        NumberAxis yAxis = new NumberAxis();
        bandwidthXAxis.setLabel("Time (s)");
        yAxis.setLabel("Rate");
        bandwidthXAxis.setStyle("-fx-tick-label-fill: #64748B; -fx-font-size: 9px;");
        yAxis.setStyle("-fx-tick-label-fill: #64748B; -fx-font-size: 9px;");
        bandwidthXAxis.setTickMarkVisible(false);
        yAxis.setTickMarkVisible(false);

        StringConverter<Number> byteRateConverter = new StringConverter<>() {
            @Override
            public String toString(Number n) {
                long val = n.longValue();
                if (val <= 0) return "0";
                if (val >= 1_048_576) return String.format("%.1fM", val / 1_048_576.0);
                if (val >= 1024) return String.format("%.0fK", val / 1024.0);
                return val + "B";
            }
            @Override
            public Number fromString(String string) { return 0; }
        };
        yAxis.setTickLabelFormatter(byteRateConverter);

        bandwidthChart = new AreaChart<>(bandwidthXAxis, yAxis);
        bandwidthChart.setCreateSymbols(false);
        bandwidthChart.setStyle("-fx-background-color: transparent;");
        bandwidthChart.setAnimated(false);
        bandwidthChart.setVerticalGridLinesVisible(false);
        bandwidthChart.setPadding(new Insets(2, 4, 2, 0));
        bandwidthChart.setMinSize(0, 0);

        uploadSeries = new XYChart.Series<>();
        uploadSeries.setName("Upload");
        downloadSeries = new XYChart.Series<>();
        downloadSeries.setName("Download");
        bandwidthChart.getData().addAll(uploadSeries, downloadSeries);

        bandwidthStandbyOverlay = createChartStandbyOverlay("SESSION BANDWIDTH RADAR", "Awaiting live TCP/UDP session traffic on wire…");
        bandwidthStack = new StackPane(bandwidthChart, bandwidthStandbyOverlay);
        bandwidthStack.setMinSize(0, 0);
        VBox.setVgrow(bandwidthStack, Priority.ALWAYS);
        bandwidthCard.getChildren().add(bandwidthStack);
        grid.add(bandwidthCard, 8, 1, 4, 1);

        // =========================
        // Row 2: 40% | 30% | 30%
        // =========================
        VBox timelineCard = createCard("Network Activity Timeline");
        timelineXAxis = new NumberAxis(0, 60, 10);
        NumberAxis tAxisY = new NumberAxis();
        timelineXAxis.setLabel("Time (s)");
        tAxisY.setLabel("Traffic");
        timelineXAxis.setStyle("-fx-tick-label-fill: #64748B; -fx-font-size: 9px;");
        tAxisY.setStyle("-fx-tick-label-fill: #64748B; -fx-font-size: 9px;");
        timelineXAxis.setTickMarkVisible(false);
        tAxisY.setTickMarkVisible(false);
        tAxisY.setTickLabelFormatter(byteRateConverter);

        timelineChart = new LineChart<>(timelineXAxis, tAxisY);
        timelineChart.setCreateSymbols(false);
        timelineChart.setStyle("-fx-background-color: transparent;");
        timelineChart.setAnimated(false);
        timelineChart.setVerticalGridLinesVisible(false);
        timelineChart.setPadding(new Insets(2, 4, 2, 0));
        timelineChart.setMinSize(0, 0);

        timelineSeries = new XYChart.Series<>();
        timelineSeries.setName("Traffic");
        timelineChart.getData().add(timelineSeries);

        timelineStandbyOverlay = createChartStandbyOverlay("TRAFFIC TIMELINE RADAR", "Awaiting wire packets on selected network adapter…");
        timelineStack = new StackPane(timelineChart, timelineStandbyOverlay);
        timelineStack.setMinSize(0, 0);
        VBox.setVgrow(timelineStack, Priority.ALWAYS);
        timelineCard.getChildren().add(timelineStack);
        grid.add(timelineCard, 0, 2, 5, 1);

        VBox appsCard = createCard("Top Applications");
        topAppsList = new VBox(8);
        Label placeholderApps = new Label("Awaiting network telemetry...");
        placeholderApps.setStyle("-fx-text-fill: #64748B; -fx-font-size: 12px;");
        topAppsList.getChildren().add(placeholderApps);

        ScrollPane topAppsScroll = new ScrollPane(topAppsList);
        topAppsScroll.setFitToWidth(true);
        topAppsScroll.setStyle("-fx-background: transparent; -fx-background-color: transparent;");
        topAppsScroll.setMinHeight(0);
        topAppsScroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        topAppsScroll.setVbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);
        VBox.setVgrow(topAppsScroll, Priority.ALWAYS);

        appsCard.getChildren().add(topAppsScroll);
        grid.add(appsCard, 5, 2, 4, 1);

        // Priority 9: Security Intelligence
        VBox aiCard = createCard("Security Intelligence");
        generateAiBtn = new Button("Compile Security Intelligence");
        generateAiBtn.getStyleClass().addAll("button", "btn-primary");
        generateAiBtn.setStyle("-fx-font-size: 11px; -fx-font-weight: 700; -fx-pref-height: 32px; -fx-max-width: Infinity;");
        generateAiBtn.setMinWidth(0);
        AdaptiveRow.fitText(generateAiBtn, "Compile Security Intelligence", "Compile Intelligence", "Analyze");

        aiContentBox = new VBox(6);
        aiContentBox.setPadding(new Insets(4, 0, 4, 0));

        // Intentional professional empty state
        VBox emptyAiPlaceholder = new VBox(4);
        emptyAiPlaceholder.setAlignment(Pos.CENTER);
        emptyAiPlaceholder.setPadding(new Insets(18, 12, 18, 12));
        emptyAiPlaceholder.setStyle("-fx-background-color: rgba(255, 255, 255, 0.02); -fx-background-radius: 8px; -fx-border-color: rgba(255, 255, 255, 0.06); -fx-border-radius: 8px; -fx-border-width: 1px;");

        Label aiPromptTitle = new Label("Compile evidence-based security intelligence.");
        aiPromptTitle.setStyle("-fx-text-fill: #F1F5F9; -fx-font-size: 11.5px; -fx-font-weight: 600; -fx-text-alignment: center;");
        aiPromptTitle.setAlignment(Pos.CENTER);
        aiPromptTitle.setWrapText(true); // wraps onto two lines rather than "Compile evidence-base…"

        Label aiPromptSub = new Label("Synthesizes security indicators, host activity, and anomalous flows.");
        aiPromptSub.setWrapText(true);
        aiPromptSub.setStyle("-fx-text-fill: #64748B; -fx-font-size: 10px; -fx-text-alignment: center;");
        aiPromptSub.setAlignment(Pos.CENTER);

        emptyAiPlaceholder.getChildren().addAll(aiPromptTitle, aiPromptSub);
        aiContentBox.getChildren().add(emptyAiPlaceholder);

        ScrollPane aiScroll = new ScrollPane(aiContentBox);
        aiScroll.setFitToWidth(true);
        aiScroll.setStyle("-fx-background: transparent; -fx-background-color: transparent;");
        aiScroll.setMinHeight(0);
        aiScroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        aiScroll.setVbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);
        VBox.setVgrow(aiScroll, Priority.ALWAYS);

        aiCard.getChildren().addAll(generateAiBtn, aiScroll);
        grid.add(aiCard, 9, 2, 3, 1);
    }

    public Button getGenerateAiBtn() { return generateAiBtn; }

    public void updateQuickStats(int activeUsers, int activeConnections, int packetsPerSec, int activeThreats) {
        updateQuickStats(activeUsers, activeConnections, packetsPerSec, 0, null, activeThreats);
    }

    public void updateQuickStats(int activeUsers, int activeConnections, int packetsPerSec, int totalPackets, SecurityRiskReport riskReport, int activeThreats) {
        // 1. Hosts
        if (activeUsers == 0 && totalPackets == 0) {
            statUsersLabel.setText("—");
            statUsersSub.setText("Awaiting telemetry");
        } else {
            statUsersLabel.setText(String.valueOf(activeUsers));
            statUsersSub.setText(activeUsers == 1 ? "1 discovered LAN device" : activeUsers + " discovered LAN devices");
        }

        // 2. Flows
        if (activeConnections == 0 && totalPackets == 0) {
            statConnsLabel.setText("—");
            statConnsSub.setText("Awaiting telemetry");
        } else {
            statConnsLabel.setText(String.valueOf(activeConnections));
            statConnsSub.setText(activeConnections == 1 ? "1 active session" : activeConnections + " concurrent flows");
        }

        // 3. Packet Rate (Priority 5)
        if (packetsPerSec == 0 && totalPackets == 0) {
            statPktsLabel.setText("—");
            statPktsSub.setText("Awaiting wire traffic");
        } else {
            statPktsLabel.setText(packetsPerSec + " pkt/s");
            statPktsSub.setText(String.format("%,d packets captured", totalPackets));
        }

        // 4. Security Posture & Real Severity Context (Priority 4 & 6)
        boolean hasAssessment = (riskReport != null && riskReport.isAssessmentAvailable()) || totalPackets >= 25 || activeThreats > 0;
        if (!hasAssessment) {
            statThreatsLabel.setText("—");
            statThreatsLabel.setStyle("-fx-font-size: 20px; -fx-font-weight: 800; -fx-text-fill: #94A3B8; -fx-font-family: 'Segoe UI', sans-serif;");
            statThreatsSub.setText(totalPackets > 0 ? totalPackets + " / 25 baseline packets" : "Awaiting telemetry baseline");
            statThreatsSub.setStyle("-fx-font-size: 9.5px; -fx-text-fill: #64748B;");
            threatsCard.setStyle("-fx-background-color: #0A0A0A; -fx-border-color: #292929; -fx-border-width: 1px; -fx-border-radius: 12px; -fx-background-radius: 12px;");
            return;
        }

        if (activeThreats > 0) {
            statThreatsLabel.setText(activeThreats + " Active " + (activeThreats == 1 ? "Incident" : "Incidents"));

            // Real severity context from backend
            int crit = riskReport != null ? riskReport.getCriticalCount() : 0;
            int high = riskReport != null ? riskReport.getHighCount() : 0;
            int med = riskReport != null ? riskReport.getMediumCount() : 0;
            int low = riskReport != null ? riskReport.getLowCount() : 0;

            List<String> severities = new ArrayList<>();
            if (crit > 0) severities.add(crit + " Critical");
            if (high > 0) severities.add(high + " High");
            if (med > 0) severities.add(med + " Medium");
            if (low > 0) severities.add(low + " Low");

            String severitySummary = severities.isEmpty()
                    ? (activeThreats == 1 ? "1 active indicator" : activeThreats + " active indicators")
                    : String.join(" \u00B7 ", severities);

            statThreatsSub.setText(severitySummary);

            if (crit > 0) {
                statThreatsLabel.setStyle("-fx-font-size: 19px; -fx-font-weight: 800; -fx-text-fill: #EF4444; -fx-font-family: 'Segoe UI', sans-serif;");
                statThreatsSub.setStyle("-fx-font-size: 9.5px; -fx-text-fill: #EF4444; -fx-font-weight: 600;");
                threatsCard.setStyle("-fx-background-color: linear-gradient(to bottom right, #1D1115 0%, #0D0E19 100%); -fx-border-color: #EF4444; -fx-border-width: 1px 1px 1px 3.5px; -fx-border-radius: 12px; -fx-background-radius: 12px;");
            } else if (high > 0) {
                statThreatsLabel.setStyle("-fx-font-size: 19px; -fx-font-weight: 800; -fx-text-fill: #F97316; -fx-font-family: 'Segoe UI', sans-serif;");
                statThreatsSub.setStyle("-fx-font-size: 9.5px; -fx-text-fill: #F97316; -fx-font-weight: 600;");
                threatsCard.setStyle("-fx-background-color: linear-gradient(to bottom right, #1D1511 0%, #0D0E19 100%); -fx-border-color: #F97316; -fx-border-width: 1px 1px 1px 3.5px; -fx-border-radius: 12px; -fx-background-radius: 12px;");
            } else {
                statThreatsLabel.setStyle("-fx-font-size: 19px; -fx-font-weight: 800; -fx-text-fill: #F59E0B; -fx-font-family: 'Segoe UI', sans-serif;");
                statThreatsSub.setStyle("-fx-font-size: 9.5px; -fx-text-fill: #F59E0B; -fx-font-weight: 600;");
                threatsCard.setStyle("-fx-background-color: linear-gradient(to bottom right, #1C1811 0%, #0D0E19 100%); -fx-border-color: #F59E0B; -fx-border-width: 1px 1px 1px 3.5px; -fx-border-radius: 12px; -fx-background-radius: 12px;");
            }
        } else {
            int score = riskReport != null ? riskReport.getSecurityScore() : 100;
            statThreatsLabel.setText(score + " \u00B7 SECURE");
            statThreatsLabel.setStyle("-fx-font-size: 19px; -fx-font-weight: 800; -fx-text-fill: #10B981; -fx-font-family: 'Segoe UI', sans-serif;");
            statThreatsSub.setText("Perimeter clean \u00B7 0 threats detected");
            statThreatsSub.setStyle("-fx-font-size: 9.5px; -fx-text-fill: #10B981;");
            threatsCard.setStyle("-fx-background-color: linear-gradient(to bottom right, #0F1D1B 0%, #0B1218 100%); -fx-border-color: #10B981; -fx-border-width: 1px 1px 1px 3.5px; -fx-border-radius: 12px; -fx-background-radius: 12px;");
        }
    }

    public void updateTopDomains(List<DomainStat> domains) {
        if (domains == null || domains.isEmpty()) {
            domainsChart.setData(FXCollections.observableArrayList());
            customLegendBox.getChildren().clear();
            donutCenterLabel.setText("0 B");
            Label placeholder = new Label("Awaiting domain telemetry…");
            placeholder.setStyle("-fx-text-fill: #64748B; -fx-font-size: 11.5px; -fx-padding: 8 0;");
            customLegendBox.getChildren().add(placeholder);
            return;
        }

        List<DomainStat> top5 = domains.stream().limit(5).toList();
        ObservableList<PieChart.Data> currentData = domainsChart.getData();

        long totalBytes = top5.stream().mapToLong(DomainStat::getTotalBytes).sum();
        donutCenterLabel.setText(formatBytes(totalBytes));

        // Intelligent single-category presentation (Priority 7)
        if (top5.size() == 1) {
            Color singleColor = Color.web("#D6B875");
            if (currentData.size() != 1 || !currentData.get(0).getName().equals(top5.get(0).getDomain())) {
                PieChart.Data data = new PieChart.Data(top5.get(0).getDomain(), top5.get(0).getTotalBytes());
                domainsChart.setData(FXCollections.singletonObservableList(data));
                data.nodeProperty().addListener((obs, oldNode, newNode) -> {
                    if (newNode != null) {
                        newNode.setStyle("-fx-pie-color: " + toHexCode(singleColor) + ";");
                    }
                });
            } else {
                currentData.get(0).setPieValue(top5.get(0).getTotalBytes());
            }

            customLegendBox.getChildren().clear();
            DomainStat d = top5.get(0);

            HBox row = createDomainLegendRow(new Circle(4, singleColor), d, "12px", "#D6B875");

            Label singleNote = new Label("100% observed bandwidth \u00B7 Sole active destination");
            singleNote.setStyle("-fx-text-fill: #64748B; -fx-font-size: 10px; -fx-padding: 3 0 0 10;");

            customLegendBox.getChildren().addAll(row, singleNote);
            return;
        }

        // Multi-domain visualization with balanced semantic palette (no red)
        Color[] palette = {
                Color.web("#D6B875"), Color.web("#FFFFFF"), Color.web("#A3A3A3"), Color.web("#737373"), Color.web("#4A4A4A")
        };

        if (currentData.size() != top5.size()) {
            ObservableList<PieChart.Data> newData = FXCollections.observableArrayList();
            for (int i = 0; i < top5.size(); i++) {
                DomainStat d = top5.get(i);
                PieChart.Data data = new PieChart.Data(d.getDomain(), d.getTotalBytes());
                newData.add(data);

                final Color color = palette[i % palette.length];
                data.nodeProperty().addListener((obs, oldNode, newNode) -> {
                    if (newNode != null) {
                        newNode.setStyle("-fx-pie-color: " + toHexCode(color) + ";");
                    }
                });
            }
            domainsChart.setData(newData);
        } else {
            for (int i = 0; i < top5.size(); i++) {
                currentData.get(i).setPieValue(top5.get(i).getTotalBytes());
            }
        }

        customLegendBox.getChildren().clear();
        for (int i = 0; i < top5.size(); i++) {
            DomainStat d = top5.get(i);
            Color sliceColor = palette[i % palette.length];

            customLegendBox.getChildren().add(createDomainLegendRow(new Circle(4, sliceColor), d, "11.5px", "#98A7BF"));
        }
    }

    public void updateTopConnections(List<Connection> connections) {
        connectionsList.getChildren().clear();
        if (connections == null || connections.isEmpty()) {
            Label noConns = new Label("No active connections observed.");
            noConns.setStyle("-fx-text-fill: #64748B; -fx-font-size: 12px;");
            connectionsList.getChildren().add(noConns);
            return;
        }
        if (lastConnBytes.size() > 200) {
            lastConnBytes.clear();
        }

        // Aggregate connections by resolved name (never show raw IPs or duplicate names)
        class NamedFlowGroup {
            String displayName;
            boolean isDomain;
            Connection representative;
            long totalBytes;
        }

        Map<String, NamedFlowGroup> grouped = new java.util.LinkedHashMap<>();
        for (Connection conn : connections) {
            String resolvedDomain = resolveDomainName(conn);
            String displayName;
            boolean isDomain = false;
            if (resolvedDomain != null) {
                displayName = resolvedDomain;
                isDomain = true;
            } else if (conn.getApplication() != null && conn.getApplication().getName() != null
                    && !conn.getApplication().getName().isBlank()) {
                displayName = conn.getApplication().getName();
            } else if (conn.getServiceName() != null && !conn.getServiceName().isBlank()
                    && !"Unknown".equalsIgnoreCase(conn.getServiceName())
                    && !looksLikeIp(conn.getServiceName())) {
                displayName = conn.getServiceName();
            } else {
                continue; // skip unnamed raw-IP flows
            }

            String key = displayName.toLowerCase(Locale.ROOT);
            NamedFlowGroup group = grouped.get(key);
            if (group == null) {
                group = new NamedFlowGroup();
                group.displayName = displayName;
                group.isDomain = isDomain;
                group.representative = conn;
                group.totalBytes = conn.getTotalBytes();
                grouped.put(key, group);
            } else {
                group.totalBytes += conn.getTotalBytes();
                if (conn.getTotalBytes() > group.representative.getTotalBytes()) {
                    group.representative = conn;
                }
            }
        }

        if (grouped.isEmpty()) {
            Label noNamed = new Label("Awaiting named domain or service flows...");
            noNamed.setStyle("-fx-text-fill: #64748B; -fx-font-size: 12px;");
            connectionsList.getChildren().add(noNamed);
            return;
        }

        List<NamedFlowGroup> sorted = new ArrayList<>(grouped.values());
        sorted.sort((a, b) -> Long.compare(b.totalBytes, a.totalBytes));
        for (NamedFlowGroup group : sorted.stream().limit(15).toList()) {
            Connection conn = group.representative;
            long currentBytes = group.totalBytes;
            String rateKey = group.displayName.toLowerCase(Locale.ROOT);
            long lastBytes = lastConnBytes.getOrDefault(rateKey, currentBytes);
            long delta = Math.max(0, currentBytes - lastBytes);
            conn.addTrafficSample((double) delta);
            lastConnBytes.put(rateKey, currentBytes);

            connectionsList.getChildren().add(createConnectionRow(conn, group.displayName, group.isDomain, currentBytes));
        }
    }

    private String resolveDomainName(Connection conn) {
        String d = conn.getDomain();
        if (d != null && !d.isBlank() && !d.equals(conn.getDestinationIp()) && !looksLikeIp(d)) {
            return d;
        }
        if (domainResolver != null) {
            String dstDom = domainResolver.apply(conn.getDestinationIp());
            if (dstDom != null && !dstDom.isBlank() && !dstDom.equals(conn.getDestinationIp()) && !looksLikeIp(dstDom)) {
                return dstDom;
            }
            String srcDom = domainResolver.apply(conn.getSourceIp());
            if (srcDom != null && !srcDom.isBlank() && !srcDom.equals(conn.getSourceIp()) && !looksLikeIp(srcDom)) {
                return srcDom;
            }
        }
        return null;
    }

    private static boolean looksLikeIp(String value) {
        if (value == null || value.isBlank()) return false;
        return value.matches("^(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d+)?$") || value.contains(":");
    }

    public void updateBandwidthGraph(long upRate, long downRate, double pktRate) {
        timeCounter++;
        uploadSeries.getData().add(new XYChart.Data<>(timeCounter, upRate));
        downloadSeries.getData().add(new XYChart.Data<>(timeCounter, downRate));
        timelineSeries.getData().add(new XYChart.Data<>(timeCounter, upRate + downRate));

        if (uploadSeries.getData().size() > 30) uploadSeries.getData().remove(0);
        if (downloadSeries.getData().size() > 30) downloadSeries.getData().remove(0);
        if (timelineSeries.getData().size() > 60) timelineSeries.getData().remove(0);

        // Keep the retained samples stretched across the chart instead of anchoring
        // the axis at session time zero and compressing recent traffic at the right.
        updateRollingAxis(bandwidthXAxis, 30, 5);
        updateRollingAxis(timelineXAxis, 60, 10);

        boolean hasActiveTraffic = (upRate > 0 || downRate > 0 || pktRate > 0);
        if (bandwidthStandbyOverlay != null) {
            bandwidthStandbyOverlay.setVisible(!hasActiveTraffic && uploadSeries.getData().stream().allMatch(d -> d.getYValue().longValue() == 0));
        }
        if (timelineStandbyOverlay != null) {
            timelineStandbyOverlay.setVisible(!hasActiveTraffic && timelineSeries.getData().stream().allMatch(d -> d.getYValue().longValue() == 0));
        }
    }

    private void updateRollingAxis(NumberAxis axis, int windowSeconds, int tickSeconds) {
        double upperBound = Math.max(windowSeconds, timeCounter + 1);
        double lowerBound = Math.max(0, upperBound - windowSeconds);
        axis.setLowerBound(lowerBound);
        axis.setUpperBound(upperBound);
        axis.setTickUnit(tickSeconds);
    }

    public void updateTopApplications(List<Session> sessions) {
        topAppsList.getChildren().clear();
        if (sessions == null || sessions.isEmpty()) {
            Label placeholder = new Label("No application telemetry detected yet.");
            placeholder.setStyle("-fx-text-fill: #64748B; -fx-font-size: 12px;");
            topAppsList.getChildren().add(placeholder);
            return;
        }

        class AppStat {
            String name;
            String category;
            String color;
            String monogram;
            long totalBytes = 0;
            long uploadBytes = 0;
            long downloadBytes = 0;
            int packetCount = 0;
            int sessionCount = 0;
        }

        Map<String, AppStat> statsMap = new HashMap<>();
        long grandTotalBytes = 0;

        for (Session s : sessions) {
            com.tracix.analytics.app.AppInfo app = s.getAppInfo();
            String appName = (app != null) ? app.getName() : (s.getActivity() != null && !s.getActivity().isBlank() ? s.getActivity() : "Web Traffic");
            AppStat stat = statsMap.computeIfAbsent(appName, k -> {
                AppStat as = new AppStat();
                as.name = k;
                if (app != null) {
                    as.category = app.getCategory();
                    as.color = app.getColorHex();
                    as.monogram = app.getMonogram();
                } else {
                    as.category = inferAppCategory(s.getDomain(), k);
                    as.color = getCategoryColor(as.category);
                    as.monogram = getAppMonogram(k);
                }
                return as;
            });
            stat.totalBytes += s.getTotalBytes();
            stat.uploadBytes += s.getUploadBytes();
            stat.downloadBytes += s.getDownloadBytes();
            stat.packetCount += s.getPacketCount();
            stat.sessionCount++;
            grandTotalBytes += s.getTotalBytes();
        }

        if (grandTotalBytes <= 0) grandTotalBytes = 1;
        final long totalSum = grandTotalBytes;

        List<AppStat> topApps = statsMap.values().stream()
                .sorted((a, b) -> Long.compare(b.totalBytes, a.totalBytes))
                .limit(5)
                .toList();

        for (AppStat stat : topApps) {
            double sharePct = (double) stat.totalBytes / totalSum;

            String badgeLetters = stat.monogram != null ? stat.monogram : getAppMonogram(stat.name);
            Label badgeLabel = new Label(badgeLetters);
            double badgeWidth = badgeLetters.length() > 2 ? 36 : 30;
            badgeLabel.setMinWidth(badgeWidth);
            badgeLabel.setPrefWidth(badgeWidth);
            badgeLabel.setMinHeight(28);
            badgeLabel.setPrefHeight(28);
            badgeLabel.setAlignment(Pos.CENTER);

            String accentColor = stat.color != null ? stat.color : getCategoryColor(stat.category);
            badgeLabel.setStyle(String.format("-fx-background-color: %s22; -fx-text-fill: %s; -fx-font-size: 9.5px; -fx-font-weight: 900; -fx-background-radius: 6px; -fx-border-color: %s66; -fx-border-radius: 6px; -fx-border-width: 1px;", accentColor, accentColor, accentColor));

            Label nameLabel = new Label(stat.name);
            nameLabel.setStyle("-fx-text-fill: #F8FAFC; -fx-font-weight: bold; -fx-font-size: 13px;");

            Label catTag = new Label(stat.category);
            catTag.setStyle(String.format("-fx-text-fill: %s; -fx-font-size: 9px; -fx-font-weight: 800; -fx-background-color: %s18; -fx-padding: 1 5; -fx-background-radius: 4px;", accentColor, accentColor));

            // Name stays; the category tag is dropped first when space is short.
            catTag.setMinWidth(Region.USE_PREF_SIZE);
            nameLabel.setMaxWidth(Double.MAX_VALUE);
            HBox nameBox = new HBox(6);
            nameBox.setAlignment(Pos.CENTER_LEFT);
            AdaptiveRow nameAdaptive = AdaptiveRow.of(nameBox).flexible(nameLabel, 48);
            nameBox.getChildren().addAll(nameLabel, nameAdaptive.part(catTag, null));
            nameAdaptive.install(appRowLevel);

            // Detail line shortens in steps instead of being cut mid-word.
            String subStyle = "-fx-text-fill: #64748B; -fx-font-size: 10px;";
            Label subFull = new Label(String.format("%d sessions \u00B7 %,d pkts \u00B7 %.1f%% share",
                    stat.sessionCount, stat.packetCount, sharePct * 100));
            Label subMedium = new Label(String.format("%d sess \u00B7 %.0f%%", stat.sessionCount, sharePct * 100));
            Label subShort = new Label(String.format("%.0f%%", sharePct * 100));
            for (Label l : List.of(subFull, subMedium, subShort)) {
                l.setStyle(subStyle);
                l.setMinWidth(Region.USE_PREF_SIZE);
            }
            HBox subInfo = new HBox();
            subInfo.setAlignment(Pos.CENTER_LEFT);
            AdaptiveRow subAdaptive = AdaptiveRow.of(subInfo);
            subInfo.getChildren().add(subAdaptive.part(subFull, subMedium, subShort));
            subAdaptive.onLevelChanged(level -> appRowLevel = level).install(appRowLevel);

            VBox appInfo = new VBox(2, nameBox, subInfo);
            appInfo.setMinWidth(0);
            HBox.setHgrow(appInfo, Priority.ALWAYS);

            Label bytesLabel = new Label(formatBytes(stat.totalBytes));
            bytesLabel.setStyle(String.format("-fx-text-fill: %s; -fx-font-weight: bold; -fx-font-size: 12px; -fx-font-family: monospace;", accentColor));
            bytesLabel.setMinWidth(Region.USE_PREF_SIZE);

            HBox topRow = new HBox(8, badgeLabel, appInfo, bytesLabel);
            topRow.setAlignment(Pos.CENTER_LEFT);

            ProgressBar pb = new ProgressBar(sharePct);
            pb.setStyle(String.format("-fx-accent: %s; -fx-background-color: rgba(255, 255, 255, 0.08); -fx-background-radius: 3px; -fx-pref-height: 5px;", accentColor));
            pb.setMaxWidth(Double.MAX_VALUE);

            VBox rowContainer = new VBox(5, topRow, pb);
            rowContainer.setPadding(new Insets(5, 8, 6, 8));
            rowContainer.setStyle("-fx-background-color: rgba(255, 255, 255, 0.025); -fx-background-radius: 8px; -fx-border-color: rgba(255, 255, 255, 0.05); -fx-border-radius: 8px; -fx-border-width: 1px;");

            topAppsList.getChildren().add(rowContainer);
        }
    }

    private static String getAppMonogram(String name) {
        if (name == null || name.isBlank()) return "AP";
        String clean = name.replaceAll("[^A-Za-z0-9]", "");
        if (clean.length() >= 2) return clean.substring(0, 2).toUpperCase();
        return clean.toUpperCase();
    }

    private static String inferAppCategory(String domain, String activity) {
        String d = (domain != null ? domain : "").toLowerCase();
        String a = (activity != null ? activity : "").toLowerCase();
        if (d.contains("youtube") || d.contains("netflix") || d.contains("spotify") || d.contains("twitch") || a.contains("stream") || a.contains("video")) return "STREAMING";
        if (d.contains("github") || d.contains("gitlab") || d.contains("docker") || d.contains("aws") || a.contains("dev")) return "DEV & CLOUD";
        if (d.contains("discord") || d.contains("slack") || d.contains("whatsapp") || d.contains("telegram") || a.contains("chat")) return "MESSAGING";
        if (d.contains("cloudflare") || d.contains("dns") || d.contains("akamai") || a.contains("dns")) return "INFRA";
        return "WEB";
    }

    private static String getCategoryColor(String category) {
        switch (category) {
            case "STREAMING": return "#D6B875";
            case "DEV & CLOUD": return "#C9AE71";
            case "MESSAGING": return "#E2CC9A";
            case "INFRA": return "#A3A3A3";
            default: return "#FFFFFF";
        }
    }

    public void setAiReport(AIReport report) {
        aiContentBox.getChildren().clear();
        if (report == null || report.getInsights().isEmpty()) {
            Label empty = new Label("No actionable security anomalies identified in current telemetry window.");
            empty.setWrapText(true);
            empty.setStyle("-fx-text-fill: #64748B; -fx-font-size: 11px; -fx-padding: 8;");
            aiContentBox.getChildren().add(empty);
            return;
        }

        for (AIInsight insight : report.getInsights()) {
            HBox row = new HBox(6);
            row.setAlignment(Pos.TOP_LEFT);
            row.setPadding(new Insets(5, 8, 5, 8));
            row.setStyle("-fx-background-color: rgba(255, 255, 255, 0.025); -fx-background-radius: 8px; -fx-border-color: rgba(255, 255, 255, 0.05); -fx-border-radius: 8px; -fx-border-width: 1px;");

            Label icon = new Label("✦");
            icon.setStyle("-fx-text-fill: #D6B875; -fx-font-size: 11px; -fx-font-weight: bold;");

            Label text = new Label(insight.getContent());
            text.setWrapText(true);
            text.setStyle("-fx-font-size: 11.5px; -fx-text-fill: #E2E8F0; -fx-line-spacing: 1.5px;");
            HBox.setHgrow(text, Priority.ALWAYS);

            row.getChildren().addAll(icon, text);
            aiContentBox.getChildren().add(row);
        }
    }

    public void setAiLoading(String text) {
        aiContentBox.getChildren().clear();
        VBox loadingBox = new VBox(6);
        loadingBox.setAlignment(Pos.CENTER);
        loadingBox.setPadding(new Insets(20, 10, 20, 10));

        Label loadingLabel = new Label(text);
        loadingLabel.setWrapText(true);
        loadingLabel.setStyle("-fx-font-size: 11.5px; -fx-text-fill: #94A3B8; -fx-font-weight: 600;");
        loadingLabel.setAlignment(Pos.CENTER);

        Label subLabel = new Label("Synthesizing flows, protocols, and security posture…");
        subLabel.setStyle("-fx-font-size: 10px; -fx-text-fill: #64748B;");
        subLabel.setAlignment(Pos.CENTER);

        loadingBox.getChildren().addAll(loadingLabel, subLabel);
        aiContentBox.getChildren().add(loadingBox);
    }

    private VBox createCard(String title) {
        VBox card = new VBox(8);
        card.setPadding(new Insets(10, 12, 10, 12));
        card.setStyle("-fx-background-color: #0A0A0A; -fx-border-color: #292929; -fx-border-width: 1px; -fx-border-radius: 12px; -fx-background-radius: 12px; -fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.55), 10, 0.1, 0, 3);");
        card.setMaxWidth(Double.MAX_VALUE);
        card.setMaxHeight(Double.MAX_VALUE);
        card.setMinSize(0, 0);

        Label dot = new Label("◈");
        dot.setStyle("-fx-text-fill: #D6B875; -fx-font-size: 11px;");

        Label titleLabel = new Label(title);
        titleLabel.setStyle("-fx-font-size: 12px; -fx-font-weight: 800; -fx-text-fill: #F8FAFC; -fx-letter-spacing: 0.3px;");

        HBox header = new HBox(6, dot, titleLabel);
        header.setAlignment(Pos.CENTER_LEFT);

        card.getChildren().add(header);
        return card;
    }

    private VBox createChartStandbyOverlay(String title, String subtitle) {
        VBox overlay = new VBox(6);
        overlay.setAlignment(Pos.CENTER);
        overlay.setMouseTransparent(true);
        overlay.setStyle("-fx-background-color: rgba(0, 0, 0, 0.86); -fx-background-radius: 10px;");

        Label radarIcon = new Label("◈");
        radarIcon.setStyle("-fx-font-size: 22px; -fx-text-fill: #D6B875; -fx-effect: dropshadow(gaussian, rgba(214, 184, 117, 0.35), 12, 0.3, 0, 0);");

        Label titleLbl = new Label(title);
        titleLbl.setStyle("-fx-font-size: 11px; -fx-font-weight: 800; -fx-text-fill: #94A3B8; -fx-letter-spacing: 0.8px;");

        Label subLbl = new Label(subtitle);
        subLbl.setStyle("-fx-font-size: 10px; -fx-text-fill: #64748B;");

        overlay.getChildren().addAll(radarIcon, titleLbl, subLbl);
        return overlay;
    }

    private VBox createStatCard(String title, String iconBadge, Label valueLabel, Label subLabel, String accentColor, String badgeBgColor) {
        VBox card = new VBox(3);
        card.setPadding(new Insets(10, 14, 10, 14));
        card.setStyle(
                "-fx-background-color: #0A0A0A; " +
                "-fx-border-color: " + accentColor + "; -fx-border-width: 1px 1px 1px 3.5px; -fx-border-radius: 12px; -fx-background-radius: 12px; " +
                "-fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.3), 10, 0.1, 0, 2);"
        );
        card.setAlignment(Pos.CENTER_LEFT);
        card.setMinSize(0, 0);
        card.setMaxSize(Double.MAX_VALUE, Double.MAX_VALUE);

        Label titleLabel = new Label(title.toUpperCase(Locale.ROOT));
        titleLabel.setStyle("-fx-font-size: 9.5px; -fx-font-weight: 800; -fx-text-fill: #94A3B8; -fx-letter-spacing: 0.8px;");

        Label badge = new Label(iconBadge);
        badge.setStyle(
                "-fx-font-size: 8.5px; -fx-font-weight: 800; -fx-text-fill: " + accentColor + "; " +
                "-fx-background-color: " + badgeBgColor + "; -fx-border-color: " + accentColor + "; -fx-border-radius: 4px; -fx-background-radius: 4px; -fx-padding: 2 6;"
        );

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        HBox header = new HBox(titleLabel, spacer, badge);
        header.setAlignment(Pos.CENTER_LEFT);

        subLabel.setStyle("-fx-font-size: 10px; -fx-text-fill: #64748B;");

        card.getChildren().addAll(header, valueLabel, subLabel);

        card.setOnMouseEntered(e -> {
            card.setStyle(
                    "-fx-background-color: #121212; " +
                    "-fx-border-color: " + accentColor + "; -fx-border-width: 1px 1px 1px 3.5px; -fx-border-radius: 12px; -fx-background-radius: 12px; " +
                    "-fx-effect: dropshadow(gaussian, " + badgeBgColor + ", 16, 0.2, 0, 0);"
            );
        });
        card.setOnMouseExited(e -> {
            card.setStyle(
                    "-fx-background-color: #0A0A0A; " +
                    "-fx-border-color: " + accentColor + "; -fx-border-width: 1px 1px 1px 3.5px; -fx-border-radius: 12px; -fx-background-radius: 12px; " +
                    "-fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.3), 10, 0.1, 0, 2);"
            );
        });

        return card;
    }

    private Label createStatValueLabel(String text) {
        Label label = new Label(text);
        label.setStyle("-fx-font-size: 24px; -fx-font-weight: 800; -fx-text-fill: #F8FAFC; -fx-font-family: 'Segoe UI', sans-serif;");
        return label;
    }

    private VBox createConnectionRow(Connection conn, String displayName, boolean hasDomain, long totalBytes) {
        VBox wrapper = new VBox(3);
        wrapper.setPadding(new Insets(0, 0, 3, 0));

        HBox row = new HBox(6);
        row.setAlignment(Pos.CENTER_LEFT);
        row.setPadding(new Insets(3, 0, 3, 0));

        row.setOnMouseEntered(e -> row.setStyle("-fx-background-color: #171717; -fx-background-radius: 6px;"));
        row.setOnMouseExited(e -> row.setStyle("-fx-background-color: transparent;"));

        com.tracix.analytics.app.AppInfo app = conn.getApplication();
        String rawDestIp = conn.getDestinationIp();
        String fullDest = rawDestIp + ":" + conn.getDestinationPort();
        String scope = linkScope(rawDestIp);
        String proto = conn.getProtocol() != null ? conn.getProtocol() : "?";
        String protoColor = getProtocolColor(proto);

        // 1. App logo: always shown, it identifies the flow even in a narrow card.
        String logoText = app != null ? app.getMonogram() : getAppMonogram(displayName);
        String logoColor = app != null ? app.getColorHex() : "#64748B";
        Label logo = appLogo(logoText, logoColor, 20);

        // 2. Name: always a domain/app/service name (never raw IP, deduplicated).
        String nameStyle = "-fx-text-fill: #FFFFFF; -fx-font-size: 11.5px; -fx-font-weight: 600;";
        String fullName = displayName;
        String shortName = hasDomain ? registrableDomain(displayName) : displayName;
        Label nameFull = new Label(fullName);
        nameFull.setStyle(nameStyle);
        nameFull.setMinWidth(Region.USE_PREF_SIZE);
        Label nameShort = new Label(shortName);
        nameShort.setStyle(nameStyle);
        nameShort.setMinWidth(Region.USE_PREF_SIZE);
        Region nameSpacer = new Region();
        HBox.setHgrow(nameSpacer, Priority.ALWAYS);

        // 3. Scope badge (WAN / LAN / MCAST) – dropped when space is short.
        Label scopeBadge = new Label(scope);
        scopeBadge.setStyle("-fx-font-size: 9.5px; -fx-font-weight: 800; -fx-text-fill: #D6B875; -fx-background-color: rgba(214, 184, 117, 0.12); -fx-padding: 1 4; -fx-background-radius: 3px;");
        scopeBadge.setMinWidth(Region.USE_PREF_SIZE);

        // 4. Protocol badge – becomes a coloured dot when space is short.
        Label protoLabel = new Label(proto);
        protoLabel.setStyle("-fx-text-fill: " + protoColor + "; -fx-font-size: 9.5px; -fx-font-weight: bold; -fx-background-color: " + protoColor + "22; -fx-border-color: " + protoColor + "; -fx-background-radius: 4; -fx-border-radius: 4; -fx-padding: 1 5;");
        protoLabel.setMinWidth(Region.USE_PREF_SIZE);
        Circle protoDot = new Circle(4, Color.web(protoColor));

        // 5. Sparkline – the first thing to go.
        SparklineChart sparkline = new SparklineChart(conn.getTrafficHistorySnapshot(), 50, 14, Color.web("#D6B875"));

        // 6. Bytes – always shown in full.
        Label speedLabel = new Label(formatBytes(totalBytes));
        speedLabel.setStyle("-fx-text-fill: #D6B875; -fx-font-weight: bold; -fx-font-size: 11.5px; -fx-font-family: monospace;");
        speedLabel.setMinWidth(Region.USE_PREF_SIZE);

        // Collapse order: sparkline, scope badge, full -> short name, protocol -> dot,
        // and only then shorten the name itself.
        AdaptiveRow adaptive = AdaptiveRow.of(row);
        Node sparkPart = adaptive.part(sparkline, null);
        Node scopePart = adaptive.part(scopeBadge, null);
        Node namePart = shortName.equals(fullName) ? adaptive.part(nameFull) : adaptive.part(nameFull, nameShort);
        Node protoPart = adaptive.part(protoLabel, protoDot);
        adaptive.shrinkLast(namePart);
        row.getChildren().addAll(logo, namePart, nameSpacer, scopePart, protoPart, sparkPart, speedLabel);
        adaptive.onLevelChanged(level -> connectionRowLevel = level).install(connectionRowLevel);

        Tooltip.install(row, new Tooltip(String.format("%s\n%s\n%s · %s · %s%s\nTotal: %s",
                displayName, fullDest, scope, proto,
                app != null ? app.getName() : "Unclassified",
                conn.getActivity() != null && !conn.getActivity().isBlank() ? " · " + conn.getActivity() : "",
                formatBytes(totalBytes))));

        Separator sep = new Separator();
        sep.setStyle("-fx-background-color: rgba(255, 255, 255, 0.05); -fx-opacity: 0.5;");

        wrapper.getChildren().addAll(row, sep);
        return wrapper;
    }

    /** Rows are rebuilt every refresh; new rows start at the level the last ones settled on. */
    private int connectionRowLevel = 0;
    private int domainRowLevel = 0;
    private int appRowLevel = 0;

    /**
     * Legend row for a domain: full name -> short registrable name -> app logo,
     * whichever fits. The byte count and slice colour are always shown.
     */
    private HBox createDomainLegendRow(Circle dot, DomainStat d, String fontSize, String bytesColor) {
        String domain = d.getDomain() != null ? d.getDomain() : "?";
        String shortName = registrableDomain(domain);
        com.tracix.analytics.app.AppInfo app = com.tracix.analytics.app.ApplicationClassifier.classifyDomain(domain);

        Label fullName = new Label(domain);
        fullName.setStyle("-fx-text-fill: #FFFFFF; -fx-font-size: " + fontSize + "; -fx-font-weight: 600;");
        fullName.setMinWidth(Region.USE_PREF_SIZE);
        Label shortLabel = new Label(shortName);
        shortLabel.setStyle(fullName.getStyle());
        shortLabel.setMinWidth(Region.USE_PREF_SIZE);
        Label logo = appLogo(app != null ? app.getMonogram() : getAppMonogram(shortName),
                app != null ? app.getColorHex() : "#64748B", 18);

        Label bytesLabel = new Label(formatBytes(d.getTotalBytes()));
        bytesLabel.setStyle("-fx-text-fill: " + bytesColor + "; -fx-font-size: 11px; -fx-font-weight: bold; -fx-font-family: monospace;");
        bytesLabel.setMinWidth(Region.USE_PREF_SIZE);

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        HBox row = new HBox(6);
        row.setAlignment(Pos.CENTER_LEFT);
        AdaptiveRow adaptive = AdaptiveRow.of(row);
        Node name = shortName.equals(domain)
                ? adaptive.part(fullName, logo)
                : adaptive.part(fullName, shortLabel, logo);
        row.getChildren().addAll(dot, name, spacer, bytesLabel);
        adaptive.onLevelChanged(level -> domainRowLevel = level).install(domainRowLevel);
        Tooltip.install(row, new Tooltip(domain
                + (app != null ? "\n" + app.getName() : "")
                + "\nBandwidth: " + formatBytes(d.getTotalBytes())));
        return row;
    }

    /** "cdn3.eu.netflix.com" -> "netflix.com"; keeps "bbc.co.uk"-style suffixes. IPs unchanged. */
    static String registrableDomain(String domain) {
        if (domain == null) return "";
        String d = domain.endsWith(".") ? domain.substring(0, domain.length() - 1) : domain;
        if (d.indexOf(':') >= 0 || d.matches("[0-9.]+")) return d; // IP address
        String[] labels = d.split("\\.");
        if (labels.length <= 2) return d;
        String last = labels[labels.length - 1];
        String second = labels[labels.length - 2];
        boolean countrySecondLevel = last.length() == 2 && second.length() <= 3; // co.uk, com.au, ac.in
        int keep = countrySecondLevel ? 3 : 2;
        return String.join(".", java.util.Arrays.copyOfRange(labels, labels.length - keep, labels.length));
    }

    private static String linkScope(String ip) {
        if (ip == null) return "WAN";
        if (com.tracix.security.detectors.BeaconDetector.isMulticastOrBroadcast(ip)) return "MCAST";
        return com.tracix.utils.NetworkUtils.isLocalIp(ip) ? "LAN" : "WAN";
    }

    /** A small rounded logo tile with the app's monogram in its brand colour. */
    static Label appLogo(String monogram, String colorHex, double size) {
        String color = colorHex != null && colorHex.startsWith("#") && colorHex.length() == 7 ? colorHex : "#64748B";
        Label logo = new Label(monogram == null || monogram.isBlank() ? "?" : monogram);
        logo.setMinSize(size, size);
        logo.setPrefSize(size, size);
        logo.setMaxSize(size, size);
        logo.setAlignment(Pos.CENTER);
        logo.setStyle(String.format("-fx-background-color: %s26; -fx-text-fill: %s; -fx-font-size: %.1fpx; -fx-font-weight: 900; "
                + "-fx-background-radius: 5px; -fx-border-color: %s66; -fx-border-radius: 5px; -fx-border-width: 1px; -fx-padding: 0;",
                color, color, size * 0.42, color));
        return logo;
    }

    private static String compactIpAddress(String ip) {
        if (ip == null || ip.isBlank()) return "-";
        return ip;
    }

    private String getProtocolColor(String proto) {
        if (proto == null) return "#A3A3A3";
        switch (proto.toUpperCase()) {
            case "TCP": return "#D6B875";
            case "UDP": return "#E2CC9A";
            case "TLS":
            case "HTTPS": return "#D6B875";
            case "HTTP": return "#FFFFFF";
            case "DNS": return "#C9AE71";
            case "QUIC": return "#A3A3A3";
            default: return "#A3A3A3";
        }
    }

    private String toHexCode(Color color) {
        return String.format("#%02X%02X%02X",
                (int)(color.getRed() * 255),
                (int)(color.getGreen() * 255),
                (int)(color.getBlue() * 255));
    }

    private String formatBytes(long bytes) {
        if (bytes >= 1_073_741_824) return String.format("%.2f GB", bytes / 1_073_741_824.0);
        if (bytes >= 1_048_576) return String.format("%.2f MB", bytes / 1_048_576.0);
        if (bytes >= 1024) return String.format("%.2f KB", bytes / 1024.0);
        return bytes + " B";
    }

    public Parent getView() {
        // The dashboard itself is viewport-sized. Data-heavy cards keep their
        // own internal scrollers, so the page never develops a second scrollbar.
        return grid;
    }
}
