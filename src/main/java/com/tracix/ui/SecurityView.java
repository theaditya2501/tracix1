package com.tracix.ui;

import com.tracix.ai.model.AIInsight;
import com.tracix.ai.model.AIReport;
import com.tracix.security.ScoreFactor;
import com.tracix.security.SecurityRiskReport;
import com.tracix.security.Threat;
import com.tracix.security.ThreatStatus;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Parent;
import javafx.scene.control.*;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.MouseButton;
import javafx.scene.layout.*;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

public class SecurityView {

    private final VBox root;
    private final TableView<Threat> table;
    private final ObservableList<Threat> data = FXCollections.observableArrayList();

    private Consumer<Threat> onResolveThreat;
    private BiConsumer<Threat, ThreatStatus> onSetThreatStatus;
    private Consumer<String> onWhitelistIp;
    private Consumer<String> onInspectHost;

    private final Label scoreLabel;
    private final Label scoreStatusLabel;
    private final VBox scoreFactorsBox;
    private final Label totalThreatsLabel;
    private final Button aiButton;
    private final VBox aiContentBox;
    private final Label criticalLabel;
    private final Label highLabel;
    private final Label mediumLabel;
    private final Label lowLabel;
    private final Label infoLabel;
    private final VBox topRiskHostsBox;
    private final ListView<String> threatTimelineList;

    public Button getAiButton() { return aiButton; }

    public void setOnResolveThreat(Consumer<Threat> onResolveThreat) { this.onResolveThreat = onResolveThreat; }
    public void setOnSetThreatStatus(BiConsumer<Threat, ThreatStatus> onSetThreatStatus) { this.onSetThreatStatus = onSetThreatStatus; }
    public void setOnWhitelistIp(Consumer<String> onWhitelistIp) { this.onWhitelistIp = onWhitelistIp; }
    public void setOnInspectHost(Consumer<String> onInspectHost) { this.onInspectHost = onInspectHost; }

    public SecurityView() {
        root = new VBox(16);
        root.setPadding(new Insets(20));
        root.setStyle("-fx-background-color: #080808;");

        // ==========================================
        // Top Tier: 3-Card Security Operations Center
        // ==========================================
        HBox dashboardRow = new HBox(16);

        // Card 1: Posture Score (Width ~30%)
        VBox scoreCard = createCard("Security Score");
        scoreCard.setPrefWidth(300);
        scoreLabel = new Label("--");
        scoreLabel.setStyle("-fx-font-size: 38px; -fx-font-weight: 900; -fx-text-fill: #94A3B8; -fx-font-family: 'Segoe UI', sans-serif;");

        scoreStatusLabel = new Label("Awaiting sufficient telemetry");
        scoreStatusLabel.setStyle("-fx-font-size: 11px; -fx-font-weight: bold; -fx-text-fill: #94A3B8; -fx-background-color: rgba(255, 255, 255, 0.04); -fx-padding: 3 8; -fx-background-radius: 6px; -fx-border-color: rgba(255, 255, 255, 0.08); -fx-border-radius: 6px;");

        Label scoreDesc = new Label("Deterministic security score derived from active threats & hygiene:");
        scoreDesc.setStyle("-fx-font-size: 11px; -fx-text-fill: #64748B;");
        scoreDesc.setWrapText(true);

        HBox scoreHeader = new HBox(10, scoreLabel, scoreStatusLabel);
        scoreHeader.setAlignment(Pos.CENTER_LEFT);

        Tooltip scoreTooltip = new Tooltip("Security Score (0-100):\n• 95-100: SECURE\n• 80-94: LOW RISK\n• 60-79: ELEVATED RISK\n• 40-59: HIGH RISK\n• <40: CRITICAL\nRequires min 25 packets telemetry baseline.");
        Tooltip.install(scoreCard, scoreTooltip);

        scoreFactorsBox = new VBox(4);
        scoreFactorsBox.setPadding(new Insets(4, 0, 0, 0));
        ScrollPane factorsScroll = new ScrollPane(scoreFactorsBox);
        factorsScroll.setFitToWidth(true);
        factorsScroll.setPrefHeight(90);
        factorsScroll.setMaxHeight(110);
        factorsScroll.setStyle("-fx-background: transparent; -fx-background-color: transparent; -fx-border-color: transparent;");

        scoreCard.getChildren().addAll(scoreHeader, scoreDesc, factorsScroll);

        // Card 2: Severity Matrix Breakdown (Width ~45%)
        VBox matrixCard = createCard("Incident Severity Matrix");
        HBox.setHgrow(matrixCard, Priority.ALWAYS);

        criticalLabel = createMetricValue("0", "#EF4444");
        highLabel = createMetricValue("0", "#F59E0B");
        mediumLabel = createMetricValue("0", "#F1C40F");
        lowLabel = createMetricValue("0", "#94A3B8");
        infoLabel = createMetricValue("0", "#D6B875");
        totalThreatsLabel = createMetricValue("0", "#F8FAFC");

        HBox rowA = new HBox(12,
                createMetricCell(criticalLabel, "CRITICAL", "CRIT"),
                createMetricCell(highLabel, "HIGH"),
                createMetricCell(mediumLabel, "MEDIUM", "MED"),
                createMetricCell(lowLabel, "LOW / WARN", "LOW"),
                createMetricCell(infoLabel, "NEW ASSETS", "NEW"),
                createMetricCell(totalThreatsLabel, "TOTAL EVENTS", "TOTAL")
        );
        for (javafx.scene.Node n : rowA.getChildren()) HBox.setHgrow(n, Priority.ALWAYS);
        matrixCard.getChildren().add(rowA);

        // Card 3: Top Risk Hosts (Width ~25%)
        VBox riskHostsCard = createCard("High-Risk Assets");
        riskHostsCard.setPrefWidth(260);
        topRiskHostsBox = new VBox(6);
        Label noThreats = new Label("Awaiting network telemetry...");
        noThreats.setStyle("-fx-font-size: 12px; -fx-text-fill: #64748B;");
        topRiskHostsBox.getChildren().add(noThreats);
        riskHostsCard.getChildren().add(topRiskHostsBox);

        dashboardRow.getChildren().addAll(scoreCard, matrixCard, riskHostsCard);
        root.getChildren().add(dashboardRow);

        // ==========================================
        // Middle Tier: Security Intelligence Synthesis Panel
        // ==========================================
        VBox aiCard = createCard("Security Intelligence Synthesis");
        aiCard.setMaxWidth(Double.MAX_VALUE);

        aiButton = new Button("Synthesize Security Intelligence");
        aiButton.getStyleClass().addAll("button", "btn-ai");
        aiButton.setMinWidth(Region.USE_PREF_SIZE);
        aiButton.setStyle("-fx-font-size: 12px; -fx-pref-height: 36px; -fx-padding: 0 18; -fx-background-color: #6D28D9; -fx-text-fill: #FFFFFF; -fx-border-color: #7C3AED; -fx-cursor: hand;");

        aiContentBox = new VBox(6);
        Label placeholder = new Label("Click above to synthesize security intelligence from observed network anomalies and deterministic evidence.");
        placeholder.setWrapText(true);
        placeholder.setStyle("-fx-font-size: 13px; -fx-text-fill: #64748B;");
        aiContentBox.getChildren().add(placeholder);

        aiCard.getChildren().addAll(aiButton, aiContentBox);
        root.getChildren().add(aiCard);

        // ==========================================
        // Bottom Tier: Live Feed & Threat Timeline
        // ==========================================
        HBox bottomRow = new HBox(16);

        table = new TableView<>();
        table.setItems(data);
        table.setPlaceholder(createEmptyPlaceholder("No security incidents detected", "Security detectors are actively analyzing traffic for anomalies."));

        TableColumn<Threat, String> timeCol = new TableColumn<>("Time");
        timeCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getTimestamp()));
        timeCol.setPrefWidth(75);

        TableColumn<Threat, String> statusCol = new TableColumn<>("Lifecycle Status");
        statusCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getStatus().getDisplayName()));
        statusCol.setPrefWidth(110);
        statusCol.setCellFactory(col -> new TableCell<Threat, String>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setGraphic(null);
                } else {
                    Threat t = getTableRow() != null ? getTableRow().getItem() : null;
                    ThreatStatus s = t != null ? t.getStatus() : ThreatStatus.NEW;
                    Label pill = new Label(s.getDisplayName().toUpperCase(Locale.ROOT));
                    String color = s.getColorHex();
                    pill.setStyle(String.format("-fx-background-color: %s22; -fx-text-fill: %s; -fx-border-color: %s; -fx-border-radius: 4px; -fx-background-radius: 4px; -fx-padding: 2 6; -fx-font-size: 10px; -fx-font-weight: 800;", color, color, color));
                    setGraphic(pill);
                    setText(null);
                }
            }
        });

        TableColumn<Threat, String> levelCol = new TableColumn<>("Severity");
        levelCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getLevel().toString()));
        levelCol.setPrefWidth(80);

        TableColumn<Threat, String> typeCol = new TableColumn<>("Threat Type");
        typeCol.setCellValueFactory(c -> {
            Threat t = c.getValue();
            String name = t.getType().toString().replace("_", " ");
            if (t.getOccurrences() > 1) {
                return new SimpleStringProperty(name + " (x" + t.getOccurrences() + ")");
            }
            return new SimpleStringProperty(name);
        });
        typeCol.setPrefWidth(145);

        TableColumn<Threat, String> srcCol = new TableColumn<>("Source Host");
        srcCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSourceIp()));
        srcCol.setPrefWidth(125);

        TableColumn<Threat, String> descCol = new TableColumn<>("Evidence & Details");
        descCol.setCellValueFactory(c -> {
            Threat t = c.getValue();
            String desc = t.getDescription();
            if (t.getOccurrences() > 1) {
                desc += " [First: " + t.getTimestamp() + ", Last: " + t.getLastSeenTimeString() + "]";
            }
            return new SimpleStringProperty(desc);
        });
        descCol.setPrefWidth(260);

        TableColumn<Threat, String> remediationCol = new TableColumn<>("Recommended Remediation");
        remediationCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getRemediationAdvice()));
        remediationCol.setPrefWidth(260);
        remediationCol.setCellFactory(col -> new TableCell<Threat, String>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setGraphic(null);
                } else {
                    Threat t = getTableRow() != null ? getTableRow().getItem() : null;
                    if (t != null && t.isResolved()) {
                        Label resolvedBadge = new Label("RESOLVED");
                        resolvedBadge.setStyle("-fx-background-color: rgba(16, 185, 129, 0.2); -fx-text-fill: #34D399; -fx-font-size: 9px; -fx-font-weight: 800; -fx-padding: 2 6; -fx-background-radius: 4px;");
                        Label textLabel = new Label(item);
                        textLabel.setStyle("-fx-text-fill: #94A3B8; -fx-font-style: italic;");
                        HBox box = new HBox(6, resolvedBadge, textLabel);
                        box.setAlignment(Pos.CENTER_LEFT);
                        setGraphic(box);
                        setText(null);
                    } else {
                        setText(item);
                        setStyle("-fx-text-fill: #D6B875; -fx-font-size: 11px;");
                        setGraphic(null);
                    }
                }
            }
        });

        TableColumn<Threat, Void> actionCol = new TableColumn<>("Action");
        actionCol.setPrefWidth(95);
        actionCol.setCellFactory(col -> new TableCell<Threat, Void>() {
            private final MenuButton menuBtn = new MenuButton("Action");
            {
                menuBtn.setStyle("-fx-background-color: rgba(2, 132, 199, 0.15); -fx-text-fill: #D6B875; -fx-font-size: 11px; -fx-font-weight: bold; -fx-border-color: rgba(214, 184, 117, 0.35); -fx-border-radius: 6px; -fx-background-radius: 6px; -fx-padding: 2 6; -fx-cursor: hand;");
                MenuItem resItem = new MenuItem("Resolve");
                resItem.setOnAction(e -> {
                    Threat t = getTableRow() != null ? getTableRow().getItem() : null;
                    if (t != null && onSetThreatStatus != null) onSetThreatStatus.accept(t, ThreatStatus.RESOLVED);
                    else if (t != null && onResolveThreat != null) onResolveThreat.accept(t);
                });
                MenuItem invItem = new MenuItem("Investigate");
                invItem.setOnAction(e -> {
                    Threat t = getTableRow() != null ? getTableRow().getItem() : null;
                    if (t != null && onSetThreatStatus != null) onSetThreatStatus.accept(t, ThreatStatus.INVESTIGATING);
                });
                MenuItem confItem = new MenuItem("Confirm");
                confItem.setOnAction(e -> {
                    Threat t = getTableRow() != null ? getTableRow().getItem() : null;
                    if (t != null && onSetThreatStatus != null) onSetThreatStatus.accept(t, ThreatStatus.CONFIRMED);
                });
                MenuItem fpItem = new MenuItem("False Positive");
                fpItem.setOnAction(e -> {
                    Threat t = getTableRow() != null ? getTableRow().getItem() : null;
                    if (t != null && onSetThreatStatus != null) onSetThreatStatus.accept(t, ThreatStatus.FALSE_POSITIVE);
                });
                MenuItem wlItem = new MenuItem("Whitelist Host");
                wlItem.setOnAction(e -> {
                    Threat t = getTableRow() != null ? getTableRow().getItem() : null;
                    if (t != null && onWhitelistIp != null) onWhitelistIp.accept(t.getSourceIp());
                });
                menuBtn.getItems().addAll(resItem, invItem, confItem, fpItem, wlItem);
            }

            @Override
            protected void updateItem(Void item, boolean empty) {
                super.updateItem(item, empty);
                if (empty) {
                    setGraphic(null);
                } else {
                    setGraphic(menuBtn);
                }
            }
        });

        table.getColumns().addAll(timeCol, statusCol, levelCol, typeCol, srcCol, descCol, remediationCol, actionCol);
        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        TableHeaderWidths.fitHeaders(table);

        table.setRowFactory(tv -> {
            TableRow<Threat> row = new TableRow<>() {
                @Override
                protected void updateItem(Threat threat, boolean empty) {
                    super.updateItem(threat, empty);
                    if (empty || threat == null) {
                        setStyle("");
                    } else if (threat.isResolved()) {
                        setStyle("-fx-background-color: rgba(16, 185, 129, 0.08); -fx-opacity: 0.75;");
                    } else {
                        switch (threat.getLevel()) {
                            case CRITICAL: setStyle("-fx-background-color: rgba(239,68,68,0.18);"); break;
                            case HIGH: setStyle("-fx-background-color: rgba(245,158,11,0.15);"); break;
                            case MEDIUM: setStyle("-fx-background-color: rgba(245,158,11,0.12);"); break;
                            case INFO: setStyle("-fx-background-color: rgba(56,189,248,0.12);"); break;
                            default: setStyle("");
                        }
                    }
                }
            };

            ContextMenu contextMenu = new ContextMenu();

            Menu statusSubMenu = new Menu("Update Status");
            for (ThreatStatus s : ThreatStatus.values()) {
                MenuItem sItem = new MenuItem(s.getDisplayName());
                sItem.setOnAction(e -> {
                    Threat t = row.getItem();
                    if (t != null && onSetThreatStatus != null) {
                        onSetThreatStatus.accept(t, s);
                    }
                });
                statusSubMenu.getItems().add(sItem);
            }

            MenuItem resolveItem = new MenuItem("Mark Incident as Resolved");
            resolveItem.setOnAction(e -> {
                Threat t = row.getItem();
                if (t != null && onSetThreatStatus != null) onSetThreatStatus.accept(t, ThreatStatus.RESOLVED);
                else if (t != null && onResolveThreat != null) onResolveThreat.accept(t);
            });

            MenuItem whitelistItem = new MenuItem("Whitelist Source IP (Suppress Future Alerts)");
            whitelistItem.setOnAction(e -> {
                Threat t = row.getItem();
                if (t != null && onWhitelistIp != null) onWhitelistIp.accept(t.getSourceIp());
            });

            MenuItem copyIocItem = new MenuItem("Copy Indicator of Compromise (IoC)");
            copyIocItem.setOnAction(e -> {
                Threat t = row.getItem();
                if (t != null) {
                    ClipboardContent content = new ClipboardContent();
                    content.putString(String.format("TRACIX SECURITY INCIDENT\nTimestamp: %s\nType: %s (%s)\nHost: %s\nDetails: %s\nRemediation: %s",
                            t.getTimestamp(), t.getType(), t.getLevel(), t.getSourceIp(), t.getDescription(), t.getRemediationAdvice()));
                    Clipboard.getSystemClipboard().setContent(content);
                }
            });

            MenuItem inspectHostItem = new MenuItem("Inspect Host in Network Devices");
            inspectHostItem.setOnAction(e -> {
                Threat t = row.getItem();
                if (t != null && onInspectHost != null) onInspectHost.accept(t.getSourceIp());
            });

            MenuItem deepInspectItem = new MenuItem("Inspect Deep Packet Evidence");
            deepInspectItem.setOnAction(e -> {
                Threat t = row.getItem();
                if (t != null && t.getEvidencePacket() != null) {
                    ThreatEvidenceWindow.show(t.getEvidencePacket(), t.getDescription());
                }
            });

            contextMenu.getItems().addAll(
                    statusSubMenu,
                    new SeparatorMenuItem(),
                    resolveItem, whitelistItem,
                    new SeparatorMenuItem(),
                    copyIocItem, inspectHostItem,
                    new SeparatorMenuItem(),
                    deepInspectItem
            );

            row.contextMenuProperty().bind(
                    javafx.beans.binding.Bindings.when(row.emptyProperty())
                            .then((ContextMenu) null)
                            .otherwise(contextMenu)
            );

            return row;
        });

        table.setOnMouseClicked(event -> {
            if (event.getButton().equals(MouseButton.PRIMARY) && event.getClickCount() == 2) {
                Threat selectedThreat = table.getSelectionModel().getSelectedItem();
                if (selectedThreat != null && selectedThreat.getEvidencePacket() != null) {
                    ThreatEvidenceWindow.show(selectedThreat.getEvidencePacket(), selectedThreat.getDescription());
                }
            }
        });

        VBox tableBox = createCard("Live Security Incidents");
        Label tableSub = new Label("Double-click any incident row to inspect deep packet evidence.");
        tableSub.setStyle("-fx-font-size: 11px; -fx-text-fill: #64748B;");
        tableBox.getChildren().addAll(tableSub, table);
        HBox.setHgrow(tableBox, Priority.ALWAYS);

        VBox timelineCard = createCard("Incident Timeline");
        timelineCard.setPrefWidth(300);
        threatTimelineList = new ListView<>();
        threatTimelineList.setPrefHeight(250);
        timelineCard.getChildren().add(threatTimelineList);

        bottomRow.getChildren().addAll(tableBox, timelineCard);
        root.getChildren().add(bottomRow);
    }

    public void setAiReport(AIReport report) {
        aiContentBox.getChildren().clear();
        if (report == null || report.getInsights().isEmpty()) {
            aiContentBox.getChildren().add(new Label("No insights generated."));
            return;
        }
        for (AIInsight insight : report.getInsights()) {
            Label bullet = new Label("• " + insight.getContent());
            bullet.setWrapText(true);
            bullet.setStyle("-fx-font-size: 13px; -fx-text-fill: #E2E8F0; -fx-padding: 3 0;");
            aiContentBox.getChildren().add(bullet);
        }
    }

    public void setAiLoading(String text) {
        aiContentBox.getChildren().clear();
        Label loading = new Label(text);
        loading.setWrapText(true);
        loading.setStyle("-fx-font-size: 13px; -fx-text-fill: #94A3B8;");
        aiContentBox.getChildren().add(loading);
    }

    public void updateSecurity(List<Threat> threats, SecurityRiskReport report, Map<String, Integer> topRiskHosts) {
        data.setAll(threats);

        if (report == null || !report.isAssessmentAvailable()) {
            scoreLabel.setText("--");
            scoreLabel.setStyle("-fx-font-size: 38px; -fx-font-weight: 900; -fx-text-fill: #94A3B8;");
            scoreStatusLabel.setText("Awaiting sufficient telemetry");
            scoreStatusLabel.setStyle("-fx-font-size: 11px; -fx-font-weight: bold; -fx-text-fill: #94A3B8; -fx-background-color: rgba(255, 255, 255, 0.04); -fx-padding: 3 8; -fx-background-radius: 6px; -fx-border-color: rgba(255, 255, 255, 0.08); -fx-border-radius: 6px;");
        } else {
            int score = report.getSecurityScore();
            scoreLabel.setText(String.valueOf(score));
            String status = report.getPostureStatus();

            if ("SECURE".equalsIgnoreCase(status) || score >= 95) {
                scoreLabel.setStyle("-fx-font-size: 38px; -fx-font-weight: 900; -fx-text-fill: #10B981;");
                scoreStatusLabel.setText("SECURE");
                scoreStatusLabel.setStyle("-fx-font-size: 11px; -fx-font-weight: bold; -fx-text-fill: #34D399; -fx-background-color: #064E3B; -fx-padding: 3 8; -fx-background-radius: 6px; -fx-border-color: #059669; -fx-border-radius: 6px;");
            } else if ("LOW RISK".equalsIgnoreCase(status) || score >= 80) {
                scoreLabel.setStyle("-fx-font-size: 38px; -fx-font-weight: 900; -fx-text-fill: #D6B875;");
                scoreStatusLabel.setText("LOW RISK");
                scoreStatusLabel.setStyle("-fx-font-size: 11px; -fx-font-weight: bold; -fx-text-fill: #E2CC9A; -fx-background-color: #0C4A6E; -fx-padding: 3 8; -fx-background-radius: 6px; -fx-border-color: #A88A4B; -fx-border-radius: 6px;");
            } else if ("ELEVATED RISK".equalsIgnoreCase(status) || score >= 60) {
                scoreLabel.setStyle("-fx-font-size: 38px; -fx-font-weight: 900; -fx-text-fill: #F59E0B;");
                scoreStatusLabel.setText("ELEVATED RISK");
                scoreStatusLabel.setStyle("-fx-font-size: 11px; -fx-font-weight: bold; -fx-text-fill: #FDE68A; -fx-background-color: #78350F; -fx-padding: 3 8; -fx-background-radius: 6px; -fx-border-color: #D97706; -fx-border-radius: 6px;");
            } else if ("HIGH RISK".equalsIgnoreCase(status) || score >= 40) {
                scoreLabel.setStyle("-fx-font-size: 38px; -fx-font-weight: 900; -fx-text-fill: #F97316;");
                scoreStatusLabel.setText("HIGH RISK");
                scoreStatusLabel.setStyle("-fx-font-size: 11px; -fx-font-weight: bold; -fx-text-fill: #FFEDD5; -fx-background-color: #7C2D12; -fx-padding: 3 8; -fx-background-radius: 6px; -fx-border-color: #EA580C; -fx-border-radius: 6px;");
            } else {
                scoreLabel.setStyle("-fx-font-size: 38px; -fx-font-weight: 900; -fx-text-fill: #EF4444;");
                scoreStatusLabel.setText("CRITICAL");
                scoreStatusLabel.setStyle("-fx-font-size: 11px; -fx-font-weight: bold; -fx-text-fill: #FECDD3; -fx-background-color: #881337; -fx-padding: 3 8; -fx-background-radius: 6px; -fx-border-color: #BE123C; -fx-border-radius: 6px;");
            }
        }

        totalThreatsLabel.setText(String.valueOf(report != null ? report.getTotalThreats() : 0));
        criticalLabel.setText(String.valueOf(report != null ? report.getCriticalCount() : 0));
        highLabel.setText(String.valueOf(report != null ? report.getHighCount() : 0));
        mediumLabel.setText(String.valueOf(report != null ? report.getMediumCount() : 0));
        lowLabel.setText(String.valueOf(report != null ? report.getLowCount() : 0));
        infoLabel.setText(String.valueOf(report != null ? report.getInfoCount() : 0));

        scoreFactorsBox.getChildren().clear();
        if (report != null) {
            // Explainable factor metrics summary (Item 9)
            Label factorSummary = new Label(String.format(
                    "Factors: Critical: %d · High-Risk Hosts: %d · Anomalies: %d · Weak TLS: %d · Suspicious DNS: %d",
                    report.getCriticalThreatsCount(),
                    report.getHighRiskHostsCount(),
                    report.getActiveAnomaliesCount(),
                    report.getWeakTlsCount(),
                    report.getSuspiciousDnsCount()
            ));
            factorSummary.setStyle("-fx-font-size: 10px; -fx-font-weight: bold; -fx-text-fill: #94A3B8; -fx-padding: 0 0 3 0;");
            scoreFactorsBox.getChildren().add(factorSummary);

            if (report.getScoreFactors() != null && !report.getScoreFactors().isEmpty()) {
                for (ScoreFactor factor : report.getScoreFactors()) {
                    Label badge = new Label(factor.getFormattedBadge());
                    String badgeColor = factor.isDeduction() ? "#EF4444" : "#10B981";
                    String badgeBg = factor.isDeduction() ? "rgba(239, 68, 68, 0.15)" : "rgba(16, 185, 129, 0.15)";
                    badge.setStyle(String.format("-fx-background-color: %s; -fx-text-fill: %s; -fx-font-size: 10px; -fx-font-weight: 800; -fx-padding: 1 5; -fx-background-radius: 4px;", badgeBg, badgeColor));

                    Label desc = new Label(factor.getDescription());
                    desc.setStyle("-fx-text-fill: #CBD5E1; -fx-font-size: 11px;");
                    desc.setWrapText(true);

                    HBox factorRow = new HBox(6, badge, desc);
                    factorRow.setAlignment(Pos.CENTER_LEFT);
                    scoreFactorsBox.getChildren().add(factorRow);
                }
            } else if (report.isAssessmentAvailable()) {
                Label pristine = new Label("• Posture 100/100: No active security alerts or anomalies detected");
                pristine.setStyle("-fx-text-fill: #34D399; -fx-font-size: 11px;");
                scoreFactorsBox.getChildren().add(pristine);
            }
        }

        topRiskHostsBox.getChildren().clear();
        if (topRiskHosts == null || topRiskHosts.isEmpty()) {
            boolean ready = report != null && report.isAssessmentAvailable();
            Label clean = new Label(ready ? "No high-risk assets detected." : "Awaiting network telemetry...");
            clean.setStyle("-fx-font-size: 12px; -fx-text-fill: #64748B;");
            topRiskHostsBox.getChildren().add(clean);
        } else {
            for (Map.Entry<String, Integer> entry : topRiskHosts.entrySet()) {
                Label hostLabel = new Label(entry.getKey() + " (" + entry.getValue() + " alerts)");
                hostLabel.setStyle("-fx-font-size: 12px; -fx-text-fill: #EF4444; -fx-font-weight: bold;");
                topRiskHostsBox.getChildren().add(hostLabel);
            }
        }

        List<String> timelineItems = new java.util.ArrayList<>();
        if (threats != null) {
            int count = 0;
            for (int i = threats.size() - 1; i >= 0 && count < 20; i--, count++) {
                Threat t = threats.get(i);
                timelineItems.add(t.getTimestamp() + " - " + t.getType().toString().replace("_", " "));
            }
        }
        threatTimelineList.getItems().setAll(timelineItems);
    }

    private VBox createCard(String title) {
        VBox card = new VBox(8);
        card.setPadding(new Insets(14));
        card.setStyle("-fx-background-color: linear-gradient(to bottom right, #101010 0%, #0B0B0B 100%); -fx-border-color: rgba(255, 255, 255, 0.07); -fx-border-width: 1px; -fx-border-radius: 12px; -fx-background-radius: 12px; -fx-effect: dropshadow(gaussian, rgba(0, 0, 0, 0.25), 10, 0.1, 0, 3);");

        Label titleLabel = new Label(title);
        titleLabel.setStyle("-fx-font-size: 12px; -fx-font-weight: 800; -fx-text-fill: #E2E8F0;");
        titleLabel.setMinWidth(Region.USE_PREF_SIZE); // a card is never squeezed narrower than its title
        card.getChildren().add(titleLabel);
        return card;
    }

    /** A metric tile whose caption switches to a shorter wording when the tile is narrow. */
    private VBox createMetricCell(Label valueLabel, String... captions) {
        VBox box = new VBox(4);
        box.setAlignment(Pos.CENTER);
        box.setPadding(new Insets(8, 6, 8, 6));
        box.setMinWidth(0);
        box.setStyle("-fx-background-color: rgba(255, 255, 255, 0.025); -fx-border-color: rgba(255, 255, 255, 0.06); -fx-border-radius: 8px; -fx-background-radius: 8px;");
        Label l = new Label(captions[0]);
        l.setStyle("-fx-font-size: 9px; -fx-font-weight: bold; -fx-text-fill: #64748B;");
        l.setAlignment(Pos.CENTER);
        AdaptiveRow.fitText(l, captions);
        box.getChildren().addAll(valueLabel, l);
        return box;
    }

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

    private Label createMetricValue(String text, String color) {
        Label label = new Label(text);
        label.setStyle("-fx-font-size: 18px; -fx-font-weight: 800; -fx-text-fill: " + color + ";");
        return label;
    }

    public Parent getView() {
        ScrollPane scrollPane = new ScrollPane(root);
        scrollPane.setFitToWidth(true);
        scrollPane.setStyle("-fx-background: #080808; -fx-background-color: #080808;");
        return scrollPane;
    }
}