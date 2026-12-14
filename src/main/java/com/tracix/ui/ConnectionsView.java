package com.tracix.ui;

import com.tracix.analytics.Connection;
import com.tracix.analytics.app.AppInfo;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Parent;
import javafx.scene.control.*;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.util.List;
import java.util.function.Function;

public class ConnectionsView {

    private final VBox root;
    private final TableView<Connection> table;
    private final ObservableList<Connection> masterData = FXCollections.observableArrayList();
    private final FilteredList<Connection> filteredData;
    private final Function<String, String> domainResolver;
    private final Label flowSummaryLabel;

    public ConnectionsView(Function<String, String> domainResolver) {
        this.domainResolver = domainResolver;
        this.filteredData = new FilteredList<>(masterData, c -> true);

        table = new TableView<>();
        table.setItems(filteredData);
        table.setPlaceholder(createEmptyPlaceholder("No active network flows yet", "Start a live capture to begin monitoring transport connections and service traffic."));

        // 1. Service / Application Identification
        TableColumn<Connection, String> serviceCol = new TableColumn<>("Service / App");
        serviceCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getServiceName()));
        serviceCol.setPrefWidth(170);
        serviceCol.setCellFactory(col -> new TableCell<Connection, String>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setGraphic(null);
                    setTooltip(null);
                } else {
                    Connection conn = getTableRow() != null ? getTableRow().getItem() : null;
                    if (conn != null && conn.getApplication() != null) {
                        AppInfo app = conn.getApplication();
                        String color = app.getColorHex();
                        Label mono = new Label(app.getMonogram());
                        mono.setStyle("-fx-background-color: " + color + "33; -fx-text-fill: " + color + "; -fx-font-weight: 900; -fx-font-size: 10px; -fx-padding: 1 5; -fx-background-radius: 4px; -fx-border-color: " + color + "; -fx-border-radius: 4px; -fx-border-width: 0.8px;");

                        Label name = new Label(app.getName());
                        name.setStyle("-fx-text-fill: #F8FAFC; -fx-font-weight: bold; -fx-font-size: 12px;");

                        HBox badge = new HBox(6, mono, name);
                        badge.setAlignment(Pos.CENTER_LEFT);
                        setGraphic(badge);
                        setText(null);

                        if (conn.getActivity() != null) {
                            setTooltip(new Tooltip(conn.getActivity() + " · " + app.getCategory()));
                        }
                    } else {
                        Label badge = new Label(item);
                        badge.setStyle("-fx-background-color: rgba(2, 132, 199, 0.15); -fx-text-fill: #D6B875; -fx-font-weight: bold; -fx-font-size: 11px; -fx-padding: 3 8; -fx-background-radius: 6px; -fx-border-color: rgba(214, 184, 117, 0.3); -fx-border-radius: 6px; -fx-border-width: 1px;");
                        setGraphic(badge);
                        setText(null);
                        setTooltip(null);
                    }
                }
            }
        });

        // 1b. Inferred Activity / Behavior
        TableColumn<Connection, String> activityCol = new TableColumn<>("Activity / Behavior");
        activityCol.setCellValueFactory(c -> {
            String act = c.getValue().getActivity();
            return new SimpleStringProperty(act != null ? act : "—");
        });
        activityCol.setPrefWidth(185);
        activityCol.setCellFactory(col -> new TableCell<Connection, String>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null || "—".equals(item)) {
                    setText(empty ? null : "—");
                    setStyle("-fx-text-fill: #64748B; -fx-font-style: italic;");
                } else {
                    setText(item);
                    if (item.contains("Watching") || item.contains("Streaming") || item.contains("Call") || item.contains("Meeting")) {
                        setStyle("-fx-text-fill: #D6B875; -fx-font-weight: bold;");
                    } else if (item.contains("Download") || item.contains("Upload") || item.contains("Push") || item.contains("Pull")) {
                        setStyle("-fx-text-fill: #A78BFA; -fx-font-weight: bold;");
                    } else if (item.contains("Gaming") || item.contains("Gameplay")) {
                        setStyle("-fx-text-fill: #F43F5E; -fx-font-weight: bold;");
                    } else {
                        setStyle("-fx-text-fill: #E2E8F0;");
                    }
                }
            }
        });

        // 2. Flow Direction
        TableColumn<Connection, String> dirCol = new TableColumn<>("Direction");
        dirCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getFlowDirection()));
        dirCol.setPrefWidth(160);
        dirCol.setCellFactory(col -> new TableCell<Connection, String>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setStyle("");
                } else {
                    setText(item);
                    if (item.startsWith("Outbound")) {
                        setStyle("-fx-text-fill: #34D399; -fx-font-weight: bold;");
                    } else if (item.startsWith("Inbound")) {
                        setStyle("-fx-text-fill: #D6B875; -fx-font-weight: bold;");
                    } else {
                        setStyle("-fx-text-fill: #FBBF24; -fx-font-weight: bold;");
                    }
                }
            }
        });

        // 3. Source Host
        TableColumn<Connection, String> srcHostCol = new TableColumn<>("Source Host");
        srcHostCol.setCellValueFactory(c -> {
            String ip = c.getValue().getSourceIp();
            String port = c.getValue().getSourcePort();
            String domain = domainResolver.apply(ip);
            String label = domain != null ? domain : ip;
            return new SimpleStringProperty(label + ":" + port);
        });
        srcHostCol.setPrefWidth(210);

        // 4. Destination Host
        TableColumn<Connection, String> dstHostCol = new TableColumn<>("Destination Host");
        dstHostCol.setCellValueFactory(c -> {
            String ip = c.getValue().getDestinationIp();
            String port = c.getValue().getDestinationPort();
            String domain = domainResolver.apply(ip);
            String label = domain != null ? domain : ip;
            return new SimpleStringProperty(label + ":" + port);
        });
        dstHostCol.setPrefWidth(210);

        // 5. Protocol
        TableColumn<Connection, String> protoCol = new TableColumn<>("Protocol");
        protoCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getProtocol()));
        protoCol.setPrefWidth(85);
        protoCol.setMinWidth(80); // fits the "Protocol" header

        // 6. Status
        TableColumn<Connection, String> statusCol = new TableColumn<>("Status");
        statusCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getStatus()));
        statusCol.setPrefWidth(85);
        statusCol.setCellFactory(col -> new TableCell<Connection, String>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setGraphic(null);
                } else {
                    Label pill = new Label(item);
                    if ("ACTIVE".equalsIgnoreCase(item)) {
                        pill.setStyle("-fx-background-color: rgba(16, 185, 129, 0.15); -fx-text-fill: #10B981; -fx-font-size: 10px; -fx-font-weight: 800; -fx-padding: 2 6; -fx-background-radius: 4px; -fx-border-color: #059669; -fx-border-radius: 4px;");
                    } else if ("IDLE".equalsIgnoreCase(item)) {
                        pill.setStyle("-fx-background-color: rgba(148, 163, 184, 0.12); -fx-text-fill: #94A3B8; -fx-font-size: 10px; -fx-font-weight: bold; -fx-padding: 2 6; -fx-background-radius: 4px;");
                    } else {
                        pill.setStyle("-fx-background-color: rgba(245, 158, 11, 0.15); -fx-text-fill: #F59E0B; -fx-font-size: 10px; -fx-font-weight: bold; -fx-padding: 2 6; -fx-background-radius: 4px;");
                    }
                    setGraphic(pill);
                    setText(null);
                }
            }
        });

        // 7. Packets
        TableColumn<Connection, String> pktCountCol = new TableColumn<>("Packets");
        pktCountCol.setCellValueFactory(c -> new SimpleStringProperty(String.format("%,d", c.getValue().getPacketCount())));
        pktCountCol.setPrefWidth(85);

        // 8. Formatted Total Bandwidth
        TableColumn<Connection, String> bytesCol = new TableColumn<>("Bandwidth");
        bytesCol.setCellValueFactory(c -> new SimpleStringProperty(Connection.formatBytes(c.getValue().getTotalBytes())));
        bytesCol.setPrefWidth(110);
        bytesCol.setCellFactory(col -> new TableCell<Connection, String>() {
            private final Tooltip tooltip = new Tooltip();
            {
                tooltip.setStyle("-fx-font-size: 11px; -fx-background-color: #0F172A; -fx-text-fill: #F8FAFC; -fx-border-color: #D6B875;");
            }

            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setTooltip(null);
                } else {
                    setText(item);
                    setStyle("-fx-text-fill: #D6B875; -fx-font-weight: bold;");
                    Connection c = getTableRow() != null ? getTableRow().getItem() : null;
                    if (c != null) {
                        String tip = String.format("Upload: %s | Download: %s\nDuration: %ds | Packets: %,d",
                                Connection.formatBytes(c.getUploadBytes()),
                                Connection.formatBytes(c.getDownloadBytes()),
                                c.getDurationSeconds(),
                                c.getPacketCount());
                        tooltip.setText(tip);
                        setTooltip(tooltip);
                    } else {
                        setTooltip(null);
                    }
                }
            }
        });

        table.getColumns().addAll(serviceCol, activityCol, dirCol, srcHostCol, dstHostCol, protoCol, statusCol, pktCountCol, bytesCol);

        // Styling
        table.setStyle("-fx-background-color: #070707; -fx-border-color: rgba(255, 255, 255, 0.06); -fx-border-radius: 12px; -fx-background-radius: 12px;");
        table.setColumnResizePolicy(TableView.UNCONSTRAINED_RESIZE_POLICY);
        TableHeaderWidths.fitHeaders(table);
        table.getColumns().forEach(col -> col.setStyle("-fx-text-fill: #94A3B8; -fx-font-weight: bold; -fx-font-size: 11px;"));

        // Header controls
        Label heading = new Label("Active Network Flows & Sessions");
        heading.setStyle("-fx-font-size: 18px; -fx-font-weight: 800; -fx-text-fill: #F8FAFC; -fx-padding: 0 0 4 0;");

        Label subheading = new Label("Real-time transport layer flows enriched with automatic service discovery, flow telemetry, and directional analysis.");
        subheading.setStyle("-fx-font-size: 12px; -fx-text-fill: #64748B; -fx-padding: 0 0 14 0;");

        flowSummaryLabel = new Label("Awaiting Network Flows");
        flowSummaryLabel.setStyle("-fx-font-size: 11px; -fx-font-weight: bold; -fx-text-fill: #D6B875; -fx-background-color: rgba(255, 255, 255, 0.04); -fx-padding: 4 10; -fx-background-radius: 6px; -fx-border-color: rgba(255, 255, 255, 0.08); -fx-border-radius: 6px;");

        TextField filterInput = new TextField();
        filterInput.setPromptText("Filter flows by service, app, activity, IP, host, or port...");
        filterInput.setPrefWidth(280);

        ComboBox<String> timeWindowBox = new ComboBox<>();
        timeWindowBox.getItems().addAll("All Time", "Last 15 Minutes", "Last 5 Minutes", "Last 1 Minute");
        timeWindowBox.setValue("All Time");
        timeWindowBox.setStyle("-fx-font-size: 11px;");

        Runnable applyFilter = () -> {
            String term = filterInput.getText() != null ? filterInput.getText().trim().toLowerCase() : "";
            String timeWindow = timeWindowBox.getValue();
            long cutoff = switch (timeWindow != null ? timeWindow : "All Time") {
                case "Last 15 Minutes" -> System.currentTimeMillis() - (15 * 60 * 1000L);
                case "Last 5 Minutes" -> System.currentTimeMillis() - (5 * 60 * 1000L);
                case "Last 1 Minute" -> System.currentTimeMillis() - (60 * 1000L);
                default -> 0L;
            };

            filteredData.setPredicate(c -> {
                if (cutoff > 0 && c.getLastSeen() < cutoff) return false;
                if (term.isEmpty()) return true;
                return c.getSourceIp().toLowerCase().contains(term) ||
                       c.getDestinationIp().toLowerCase().contains(term) ||
                       c.getServiceName().toLowerCase().contains(term) ||
                       (c.getActivity() != null && c.getActivity().toLowerCase().contains(term)) ||
                       c.getProtocol().toLowerCase().contains(term) ||
                       c.getSourcePort().contains(term) ||
                       c.getDestinationPort().contains(term);
            });
        };

        filterInput.textProperty().addListener((obs, oldV, newV) -> applyFilter.run());
        timeWindowBox.setOnAction(e -> applyFilter.run());

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        HBox filterRow = new HBox(10, filterInput, timeWindowBox, spacer, flowSummaryLabel);
        filterRow.setAlignment(Pos.CENTER_LEFT);
        filterRow.setPadding(new Insets(0, 0, 10, 0));

        root = new VBox(0, heading, subheading, filterRow, table);
        VBox.setVgrow(table, Priority.ALWAYS);
        root.setPadding(new Insets(20));
        root.setStyle("-fx-background-color: #080808;");
    }

    public void updateConnections(List<Connection> connections) {
        if (hasSameItems(connections)) {
            // Connection objects are updated in place. Replacing thousands of
            // identical rows forces FilteredList/TableView to rebuild them all.
            table.refresh();
        } else {
            masterData.setAll(connections);
        }
        long totalBytes = connections.stream().mapToLong(Connection::getTotalBytes).sum();
        long activeCount = connections.stream().filter(c -> "ACTIVE".equals(c.getStatus())).count();
        flowSummaryLabel.setText(String.format("%,d Flows (%d Active) | %s Total Traffic",
                connections.size(), activeCount, Connection.formatBytes(totalBytes)));
    }

    private boolean hasSameItems(List<Connection> connections) {
        if (connections == null || masterData.size() != connections.size()) return false;
        for (int i = 0; i < connections.size(); i++) {
            if (masterData.get(i) != connections.get(i)) return false;
        }
        return true;
    }

    public Parent getView() {
        return root;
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
}
