package com.tracix.ui;

import com.tracix.analytics.Connection;
import com.tracix.analytics.Session;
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

public class SessionsView {

    private final VBox root;
    private final TableView<Session> table;
    private final ObservableList<Session> masterData = FXCollections.observableArrayList();
    private final FilteredList<Session> filteredData;
    private final Label sessionSummaryLabel;

    public SessionsView() {
        filteredData = new FilteredList<>(masterData, s -> true);

        table = new TableView<>();
        table.setItems(filteredData);
        table.setPlaceholder(createEmptyPlaceholder("No active application sessions yet", "Start a live capture to begin tracking application flows and inferred sessions."));

        // 1. App Category Badge
        TableColumn<Session, String> categoryCol = new TableColumn<>("Category");
        categoryCol.setCellValueFactory(c -> new SimpleStringProperty(inferCategory(c.getValue().getDomain(), c.getValue().getActivity())));
        categoryCol.setPrefWidth(130);
        categoryCol.setCellFactory(col -> new TableCell<Session, String>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setGraphic(null);
                } else {
                    Label pill = new Label(item);
                    String bg, fg, border;
                    switch (item) {
                        case "STREAMING":
                            bg = "rgba(168, 85, 247, 0.15)"; fg = "#C084FC"; border = "#9333EA"; break;
                        case "DEV & CLOUD":
                            bg = "rgba(245, 158, 11, 0.15)"; fg = "#FCD34D"; border = "#D97706"; break;
                        case "MESSAGING":
                            bg = "rgba(16, 185, 129, 0.15)"; fg = "#34D399"; border = "#059669"; break;
                        case "INFRA / CDN":
                            bg = "rgba(6, 182, 212, 0.15)"; fg = "#D6B875"; border = "#A88A4B"; break;
                        default:
                            bg = "rgba(148, 163, 184, 0.12)"; fg = "#94A3B8"; border = "#475569"; break;
                    }
                    pill.setStyle(String.format("-fx-background-color: %s; -fx-text-fill: %s; -fx-border-color: %s; -fx-font-size: 10px; -fx-font-weight: 800; -fx-padding: 3 7; -fx-background-radius: 4px; -fx-border-radius: 4px;", bg, fg, border));
                    setGraphic(pill);
                    setText(null);
                }
            }
        });

        // 2. Domain / Application Endpoint
        TableColumn<Session, String> domainCol = new TableColumn<>("Target Domain / Service");
        domainCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getDomain()));
        domainCol.setPrefWidth(210);

        // 3. Behavioral Pattern & Activity
        TableColumn<Session, String> activityCol = new TableColumn<>("Inferred Activity & Pattern");
        activityCol.setCellValueFactory(c -> new SimpleStringProperty(describeBehavior(c.getValue())));
        activityCol.setPrefWidth(240);
        activityCol.setCellFactory(col -> new TableCell<Session, String>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                } else {
                    setText(item);
                    setStyle("-fx-text-fill: #E2E8F0; -fx-font-weight: 500;");
                }
            }
        });

        // 4. Origin Host IP
        TableColumn<Session, String> hostCol = new TableColumn<>("Local Client");
        hostCol.setCellValueFactory(c -> {
            String ip = c.getValue().getHostIp();
            return new SimpleStringProperty(ip != null && !ip.isBlank() ? ip : "Local Endpoint");
        });
        hostCol.setPrefWidth(125);

        // 5. Status
        TableColumn<Session, String> statusCol = new TableColumn<>("State");
        statusCol.setCellValueFactory(c -> {
            c.getValue().evaluateLifecycle(System.currentTimeMillis());
            return new SimpleStringProperty(c.getValue().getState().name());
        });
        statusCol.setPrefWidth(90);
        statusCol.setCellFactory(col -> new TableCell<Session, String>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setGraphic(null);
                } else {
                    Label pill = new Label(item);
                    String bg, fg, border;
                    switch (item) {
                        case "NEW":
                            bg = "rgba(214, 184, 117, 0.15)"; fg = "#D6B875"; border = "#A88A4B"; break;
                        case "ACTIVE":
                            bg = "rgba(16, 185, 129, 0.15)"; fg = "#34D399"; border = "#059669"; break;
                        case "IDLE":
                            bg = "rgba(245, 158, 11, 0.15)"; fg = "#FCD34D"; border = "#D97706"; break;
                        case "CLOSED":
                            bg = "rgba(100, 116, 139, 0.15)"; fg = "#94A3B8"; border = "#475569"; break;
                        case "EXPIRED":
                        default:
                            bg = "rgba(71, 85, 105, 0.15)"; fg = "#64748B"; border = "#334155"; break;
                    }
                    pill.setStyle(String.format("-fx-background-color: %s; -fx-text-fill: %s; -fx-border-color: %s; -fx-font-size: 10px; -fx-font-weight: 800; -fx-padding: 2 7; -fx-background-radius: 4px; -fx-border-radius: 4px;", bg, fg, border));
                    setGraphic(pill);
                    setText(null);
                }
            }
        });

        // 6. Duration
        TableColumn<Session, String> durationCol = new TableColumn<>("Duration");
        durationCol.setCellValueFactory(c -> new SimpleStringProperty(formatDuration(c.getValue().getDurationSeconds())));
        durationCol.setPrefWidth(85);

        // 7. Data Volume
        TableColumn<Session, String> bytesCol = new TableColumn<>("Data Volume");
        bytesCol.setCellValueFactory(c -> new SimpleStringProperty(Connection.formatBytes(c.getValue().getTotalBytes())));
        bytesCol.setPrefWidth(110);
        bytesCol.setCellFactory(col -> new TableCell<Session, String>() {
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
                    Session s = getTableRow() != null ? getTableRow().getItem() : null;
                    if (s != null) {
                        String tip = String.format("Download: %s | Upload: %s\nPackets: %,d | Flows: %d",
                                Connection.formatBytes(s.getDownloadBytes()),
                                Connection.formatBytes(s.getUploadBytes()),
                                s.getPacketCount(),
                                s.getConnectionCount());
                        tooltip.setText(tip);
                        setTooltip(tooltip);
                    } else {
                        setTooltip(null);
                    }
                }
            }
        });

        table.getColumns().addAll(categoryCol, domainCol, activityCol, hostCol, statusCol, durationCol, bytesCol);

        // Styling
        table.setStyle("-fx-background-color: #070707; -fx-border-color: rgba(255, 255, 255, 0.06); -fx-border-radius: 12px; -fx-background-radius: 12px;");
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);
        table.getColumns().forEach(col -> col.setStyle("-fx-text-fill: #94A3B8; -fx-font-weight: bold; -fx-font-size: 11px;"));

        Label heading = new Label("Application Sessions & Behavioral Analysis");
        heading.setStyle("-fx-font-size: 18px; -fx-font-weight: 800; -fx-text-fill: #F8FAFC; -fx-padding: 0 0 4 0;");

        Label subheading = new Label("Intelligent protocol classification, domain clustering, and traffic pattern inference across endpoints.");
        subheading.setStyle("-fx-font-size: 12px; -fx-text-fill: #64748B; -fx-padding: 0 0 14 0;");

        sessionSummaryLabel = new Label("Awaiting Session Telemetry");
        sessionSummaryLabel.setStyle("-fx-font-size: 11px; -fx-font-weight: bold; -fx-text-fill: #D6B875; -fx-background-color: rgba(255, 255, 255, 0.04); -fx-padding: 4 10; -fx-background-radius: 6px; -fx-border-color: rgba(255, 255, 255, 0.08); -fx-border-radius: 6px;");

        TextField filterInput = new TextField();
        filterInput.setPromptText("Filter sessions by domain, category, client IP, or activity...");
        filterInput.setPrefWidth(300);
        filterInput.textProperty().addListener((obs, oldV, newV) -> {
            if (newV == null || newV.isBlank()) {
                filteredData.setPredicate(s -> true);
            } else {
                String term = newV.trim().toLowerCase();
                filteredData.setPredicate(s ->
                        s.getDomain().toLowerCase().contains(term) ||
                        s.getActivity().toLowerCase().contains(term) ||
                        (s.getHostIp() != null && s.getHostIp().contains(term)) ||
                        inferCategory(s.getDomain(), s.getActivity()).toLowerCase().contains(term)
                );
            }
        });

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        HBox filterRow = new HBox(12, filterInput, spacer, sessionSummaryLabel);
        filterRow.setAlignment(Pos.CENTER_LEFT);
        filterRow.setPadding(new Insets(0, 0, 10, 0));

        root = new VBox(0, heading, subheading, filterRow, table);
        VBox.setVgrow(table, Priority.ALWAYS);
        root.setPadding(new Insets(20));
        root.setStyle("-fx-background-color: #080808;");
    }

    public void updateSessions(List<Session> sessions) {
        if (hasSameItems(sessions)) {
            table.refresh();
        } else {
            masterData.setAll(sessions);
        }
        long activeCount = sessions.stream()
                .filter(s -> (System.currentTimeMillis() - s.getLastSeen()) < 15_000)
                .count();
        long totalBytes = sessions.stream().mapToLong(Session::getTotalBytes).sum();
        sessionSummaryLabel.setText(String.format("%,d Sessions (%d Active) | %s Volume",
                sessions.size(), activeCount, Connection.formatBytes(totalBytes)));
    }

    private boolean hasSameItems(List<Session> sessions) {
        if (sessions == null || masterData.size() != sessions.size()) return false;
        for (int i = 0; i < sessions.size(); i++) {
            if (masterData.get(i) != sessions.get(i)) return false;
        }
        return true;
    }

    public Parent getView() {
        return root;
    }

    private static String inferCategory(String domain, String activity) {
        if (domain == null) domain = "";
        String d = domain.toLowerCase();
        String act = activity != null ? activity.toLowerCase() : "";

        if (d.contains("youtube") || d.contains("netflix") || d.contains("spotify") || d.contains("twitch") || d.contains("video") || act.contains("streaming")) {
            return "STREAMING";
        }
        if (d.contains("github") || d.contains("gitlab") || d.contains("docker") || d.contains("aws") || d.contains("azure") || d.contains("api.") || act.contains("dev")) {
            return "DEV & CLOUD";
        }
        if (d.contains("discord") || d.contains("slack") || d.contains("whatsapp") || d.contains("telegram") || d.contains("zoom") || d.contains("teams") || act.contains("chat")) {
            return "MESSAGING";
        }
        if (d.contains("cloudflare") || d.contains("akamai") || d.contains("fastly") || d.contains("dns") || d.contains("ntp") || d.contains("googleusercontent")) {
            return "INFRA / CDN";
        }
        return "WEB / GENERAL";
    }

    private static String describeBehavior(Session session) {
        long up = session.getUploadBytes();
        long down = session.getDownloadBytes();
        long total = session.getTotalBytes();

        if (total > 5_000_000 && down > up * 4) {
            return "High-Throughput Downlink (Likely Streaming/Media)";
        }
        if (total > 1_000_000 && up > down * 2) {
            return "Elevated Outbound Traffic (Data Upload/Sync)";
        }
        if (session.getConnectionCount() > 8) {
            return "Multi-Socket Web Application Session";
        }
        if (session.getPacketCount() > 50 && total < 100_000) {
            return "Interactive Heartbeat / Low-Latency RPC";
        }
        return session.getActivity() != null ? session.getActivity() : "Standard Web Session";
    }

    private static String formatDuration(long seconds) {
        if (seconds < 60) return seconds + "s";
        long mins = seconds / 60;
        long rem = seconds % 60;
        return String.format("%dm %ds", mins, rem);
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
