package com.tracix.ui;

import com.tracix.analytics.DeviceAliasStore;
import com.tracix.analytics.HostStat;
import javafx.beans.property.ReadOnlyObjectWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Parent;
import javafx.scene.control.*;
import javafx.scene.layout.HBox;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;
import java.util.function.Function;
import javafx.scene.input.MouseButton;

public class HostsView {

    private final VBox root;
    private final TableView<HostStat> table;
    private final ObservableList<HostStat> masterData = FXCollections.observableArrayList();
    private final FilteredList<HostStat> filteredData;
    private final Label hostSummaryLabel;

    private Consumer<HostStat> onInspectHostHandler;
    private Consumer<HostStat> onInspectPacketsHandler;
    private Consumer<HostStat> onIdentifyWithAiHandler;
    private Consumer<HostStat> onActiveOsScanHandler;

    public HostsView() {
        filteredData = new FilteredList<>(masterData, h -> true);
        table = new TableView<>();
        table.setItems(filteredData);
        table.setPlaceholder(createEmptyPlaceholder("No network devices discovered yet", "Start a live capture to begin discovering local endpoints, gateways, and hardware vendors."));

        TableColumn<HostStat, HostStat> deviceCol = hostColumn("Device", 360, 230, HostsView::deviceCell);
        TableColumn<HostStat, HostStat> systemCol = hostColumn("System & fingerprint", 255, 160, HostsView::systemCell);
        TableColumn<HostStat, HostStat> activityCol = hostColumn("Observed activity", 310, 190, HostsView::activityCell);
        TableColumn<HostStat, HostStat> trafficCol = hostColumn("Traffic", 210, 150, HostsView::trafficCell);
        TableColumn<HostStat, HostStat> statusCol = hostColumn("Status", 145, 95, HostsView::statusCell);

        table.getColumns().addAll(deviceCol, systemCol, activityCol, trafficCol, statusCol);

        // Enterprise Styling
        table.getStyleClass().add("host-inventory-table");
        table.setFixedCellSize(82);
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);

        // Set column header text color to match theme
        table.getColumns().forEach(col -> {
            col.setStyle("-fx-text-fill: #94A3B8; -fx-font-weight: bold; -fx-font-size: 11px;");
        });

        Label heading = new Label("Network device inventory");
        heading.setStyle("-fx-font-size: 18px; -fx-font-weight: 800; -fx-text-fill: #F8FAFC; -fx-padding: 0 0 4 0;");

        Label subheading = new Label("Passive discovery runs automatically; active probing is opt-in. Add a member label when private MAC addressing hides device ownership.");
        subheading.setStyle("-fx-font-size: 12px; -fx-text-fill: #64748B; -fx-padding: 0 0 14 0;");

        // Search and Time-window/Lifecycle filter controls (Item 25 & 26)
        TextField searchInput = new TextField();
        searchInput.setPromptText("Filter by IP, name, operating system, vendor or model");
        searchInput.setPrefWidth(260);

        ComboBox<String> lifecycleFilter = new ComboBox<>();
        lifecycleFilter.getItems().addAll("Confirmed Devices Only", "All Devices", "Cameras & Smart IoT", "Active Now (Last 30s)", "New Assets Only", "Strong OS Evidence", "Unconfirmed Targets");
        lifecycleFilter.setValue("Confirmed Devices Only");
        lifecycleFilter.setStyle("-fx-font-size: 11px;");

        hostSummaryLabel = new Label("Awaiting Device Telemetry");
        hostSummaryLabel.setStyle("-fx-font-size: 11px; -fx-font-weight: bold; -fx-text-fill: #D6B875; -fx-background-color: rgba(255, 255, 255, 0.04); -fx-padding: 4 10; -fx-background-radius: 6px; -fx-border-color: rgba(255, 255, 255, 0.08); -fx-border-radius: 6px;");

        // Category filter checkboxes (Phones, Workstations, Cameras/IoT, Gateways)
        CheckBox cbAll = new CheckBox("All");
        cbAll.setSelected(true);
        cbAll.setStyle("-fx-text-fill: #D6B875; -fx-font-weight: bold; -fx-font-size: 11px;");
        cbAll.setMinWidth(Region.USE_PREF_SIZE);

        CheckBox cbPhones = new CheckBox("Phones");
        cbPhones.setStyle("-fx-text-fill: #E2E8F0; -fx-font-size: 11px;");
        cbPhones.setMinWidth(Region.USE_PREF_SIZE);

        CheckBox cbPcs = new CheckBox("Workstations");
        cbPcs.setStyle("-fx-text-fill: #E2E8F0; -fx-font-size: 11px;");
        cbPcs.setMinWidth(Region.USE_PREF_SIZE);

        CheckBox cbCameras = new CheckBox("Cameras / IoT");
        cbCameras.setStyle("-fx-text-fill: #E2E8F0; -fx-font-size: 11px;");
        cbCameras.setMinWidth(Region.USE_PREF_SIZE);

        CheckBox cbRouters = new CheckBox("Gateways / Routers");
        cbRouters.setStyle("-fx-text-fill: #E2E8F0; -fx-font-size: 11px;");
        cbRouters.setMinWidth(Region.USE_PREF_SIZE);

        CheckBox cbHideIpv6 = new CheckBox("Hide IPv6 Link-Local");
        cbHideIpv6.setSelected(true);
        cbHideIpv6.setStyle("-fx-text-fill: #94A3B8; -fx-font-size: 11px;");
        cbHideIpv6.setMinWidth(Region.USE_PREF_SIZE);

        Runnable onSpecificFilter = () -> {
            if (cbPhones.isSelected() || cbPcs.isSelected() || cbCameras.isSelected() || cbRouters.isSelected()) {
                cbAll.setSelected(false);
            } else {
                cbAll.setSelected(true);
            }
        };

        Label categoryLabel = new Label("SHOW");
        categoryLabel.getStyleClass().add("host-filter-label");
        FlowPane categoryBox = new FlowPane(14, 6, categoryLabel, cbAll, cbPhones, cbPcs, cbCameras, cbRouters, cbHideIpv6);
        categoryBox.setAlignment(Pos.CENTER_LEFT);
        categoryBox.getStyleClass().add("host-category-row");

        Runnable applyFilter = () -> {
            String term = searchInput.getText() != null ? searchInput.getText().trim().toLowerCase(Locale.ROOT) : "";
            String mode = lifecycleFilter.getValue();

            boolean showAll = cbAll.isSelected();
            boolean showPhones = cbPhones.isSelected();
            boolean showPcs = cbPcs.isSelected();
            boolean showCameras = cbCameras.isSelected();
            boolean showRouters = cbRouters.isSelected();
            boolean hideIpv6 = cbHideIpv6.isSelected();

            filteredData.setPredicate(h -> {
                if (hideIpv6 && (h.getIp().contains(":") || h.getIp().toLowerCase(Locale.ROOT).startsWith("fe80"))) return false;
                if ("Confirmed Devices Only".equals(mode) && !h.isConfirmed()) return false;
                if ("Unconfirmed Targets".equals(mode) && h.isConfirmed()) return false;
                if ("Active Now (Last 30s)".equals(mode) && !h.isActiveNow()) return false;
                if ("New Assets Only".equals(mode) && !h.isNewDevice()) return false;
                if ("Strong OS Evidence".equals(mode) && h.getOsConfidence() < 3 && h.getOsConfidencePercent() < 90) return false;

                if ("Cameras & Smart IoT".equals(mode)) {
                    String dev = (h.getDeviceType() + " " + h.getOperatingSystem() + " " + h.getVendor() + " " + h.getTopApplicationSummary() + " " + h.getActiveServicesSummary()).toLowerCase(Locale.ROOT);
                    if (!dev.contains("camera") && !dev.contains("iot") && !dev.contains("rtsp") && !dev.contains("onvif") &&
                        !dev.contains("hikvision") && !dev.contains("dahua") && !dev.contains("wyze") && !dev.contains("tapo") &&
                        !dev.contains("reolink") && !dev.contains("ring") && !dev.contains("tuya") && !dev.contains("foscam") &&
                        !dev.contains("554") && !dev.contains("3702") && !dev.contains("espressif")) {
                        return false;
                    }
                }

                if (!showAll) {
                    boolean catMatch = false;
                    String dev = (h.getDeviceType() + " " + h.getOperatingSystem() + " " + h.getVendor() + " " + h.getTopApplicationSummary() + " " + h.getActiveServicesSummary()).toLowerCase(Locale.ROOT);
                    if (showPhones && (dev.contains("phone") || dev.contains("mobile") || dev.contains("android") || dev.contains("ios") || dev.contains("ipad"))) catMatch = true;
                    if (showPcs && (dev.contains("pc") || dev.contains("workstation") || dev.contains("desktop") || dev.contains("laptop") || dev.contains("windows") || dev.contains("macintosh"))) catMatch = true;
                    if (showCameras && (dev.contains("camera") || dev.contains("iot") || dev.contains("rtsp") || dev.contains("onvif") || dev.contains("hikvision") || dev.contains("dahua") || dev.contains("wyze") || dev.contains("reolink") || dev.contains("ring") || dev.contains("tapo") || dev.contains("tuya") || dev.contains("foscam") || dev.contains("axis") || dev.contains("554") || dev.contains("3702"))) catMatch = true;
                    if (showRouters && (dev.contains("router") || dev.contains("gateway") || dev.contains("ap") || dev.contains("infrastructure"))) catMatch = true;
                    if (!catMatch) return false;
                }

                if (term.isEmpty()) return true;
                return h.getIp().toLowerCase(Locale.ROOT).contains(term) ||
                       h.getCustomName().toLowerCase(Locale.ROOT).contains(term) ||
                       h.getHostname().toLowerCase(Locale.ROOT).contains(term) ||
                       h.getOperatingSystem().toLowerCase(Locale.ROOT).contains(term) ||
                       h.getTopApplicationSummary().toLowerCase(Locale.ROOT).contains(term) ||
                       h.getVendor().toLowerCase(Locale.ROOT).contains(term) ||
                       h.getDeviceType().toLowerCase(Locale.ROOT).contains(term);
            });
        };

        cbAll.setOnAction(e -> {
            if (cbAll.isSelected()) {
                cbPhones.setSelected(false);
                cbPcs.setSelected(false);
                cbCameras.setSelected(false);
                cbRouters.setSelected(false);
            }
            applyFilter.run();
        });
        cbPhones.setOnAction(e -> { onSpecificFilter.run(); applyFilter.run(); });
        cbPcs.setOnAction(e -> { onSpecificFilter.run(); applyFilter.run(); });
        cbCameras.setOnAction(e -> { onSpecificFilter.run(); applyFilter.run(); });
        cbRouters.setOnAction(e -> { onSpecificFilter.run(); applyFilter.run(); });
        cbHideIpv6.setOnAction(e -> applyFilter.run());

        searchInput.textProperty().addListener((obs, oldV, newV) -> applyFilter.run());
        lifecycleFilter.setOnAction(e -> applyFilter.run());

        table.setRowFactory(tv -> {
            TableRow<HostStat> row = new TableRow<>();
            ContextMenu contextMenu = new ContextMenu();

            MenuItem inspectPacketsItem = new MenuItem("Inspect device packets");
            inspectPacketsItem.setOnAction(e -> {
                HostStat item = row.getItem();
                if (item != null && onInspectPacketsHandler != null) {
                    onInspectPacketsHandler.accept(item);
                }
            });

            MenuItem labelDeviceItem = new MenuItem("Set member / device label");
            labelDeviceItem.setOnAction(e -> {
                HostStat item = row.getItem();
                if (item == null) return;
                TextInputDialog dialog = new TextInputDialog("-".equals(item.getCustomName()) ? "" : item.getCustomName());
                dialog.setTitle("Identify this device");
                dialog.setHeaderText("Assign a private local label, for example: Kaju's phone");
                dialog.setContentText("Member / device label:");
                dialog.getEditor().setPromptText("Leave empty to remove the label");
                dialog.showAndWait().ifPresent(label -> {
                    DeviceAliasStore.save(item, label);
                    table.refresh();
                });
            });

            MenuItem aiOsItem = new MenuItem("Identify with external AI");
            aiOsItem.setOnAction(e -> {
                HostStat item = row.getItem();
                if (item != null && onIdentifyWithAiHandler != null) {
                    onIdentifyWithAiHandler.accept(item);
                }
            });

            MenuItem activeOsItem = new MenuItem("Run active OS scan");
            activeOsItem.setOnAction(e -> {
                HostStat item = row.getItem();
                if (item != null && onActiveOsScanHandler != null) {
                    onActiveOsScanHandler.accept(item);
                }
            });

            MenuItem deepInspectionItem = new MenuItem("Open device intelligence dashboard");
            deepInspectionItem.setOnAction(e -> {
                HostStat item = row.getItem();
                if (item != null && onInspectHostHandler != null) {
                    onInspectHostHandler.accept(item);
                }
            });

            contextMenu.getItems().addAll(labelDeviceItem, inspectPacketsItem, activeOsItem, aiOsItem,
                    new SeparatorMenuItem(), deepInspectionItem);

            row.contextMenuProperty().bind(
                    javafx.beans.binding.Bindings.when(row.emptyProperty())
                            .then((ContextMenu) null)
                            .otherwise(contextMenu)
            );

            row.setOnMouseClicked(event -> {
                if (event.getButton().equals(MouseButton.PRIMARY) && event.getClickCount() == 2 && !row.isEmpty()) {
                    HostStat item = row.getItem();
                    if (item != null && onInspectHostHandler != null) {
                        onInspectHostHandler.accept(item);
                    }
                }
            });

            return row;
        });

        VBox detailsContent = new VBox(9);
        detailsContent.getStyleClass().add("host-details-content");
        Label detailsPlaceholder = new Label("Select a device to view its complete identity and fingerprint evidence.");
        detailsPlaceholder.getStyleClass().add("host-details-placeholder");
        detailsContent.getChildren().add(detailsPlaceholder);

        TitledPane detailsPane = new TitledPane("Device intelligence", detailsContent);
        detailsPane.getStyleClass().add("host-details-pane");
        detailsPane.setExpanded(false);
        detailsPane.setAnimated(false);
        detailsPane.setMaxHeight(245);

        table.getSelectionModel().selectedItemProperty().addListener((obs, previous, selected) -> {
            if (selected != null) {
                populateDetails(detailsContent, selected);
                detailsPane.setText("Device intelligence — " + selected.getBestDisplayName());
            }
        });

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        HBox filterRow = new HBox(10, searchInput, lifecycleFilter, spacer, hostSummaryLabel);
        filterRow.setAlignment(Pos.CENTER_LEFT);
        filterRow.setPadding(new Insets(0, 0, 8, 0));
        filterRow.getStyleClass().add("host-filter-row");
        HBox.setHgrow(searchInput, Priority.ALWAYS);
        searchInput.setMaxWidth(Double.MAX_VALUE);
        searchInput.setMinWidth(220);
        lifecycleFilter.setMinWidth(175);

        applyFilter.run();

        root = new VBox(0, heading, subheading, filterRow, categoryBox, table, detailsPane);
        VBox.setMargin(categoryBox, new Insets(0, 0, 9, 0));
        VBox.setVgrow(table, Priority.ALWAYS);
        root.setPadding(new Insets(20));
        root.getStyleClass().add("host-inventory-root");
    }

    private static TableColumn<HostStat, HostStat> hostColumn(
            String title, double preferredWidth, double minimumWidth, Function<HostStat, VBox> renderer) {
        TableColumn<HostStat, HostStat> column = new TableColumn<>(title);
        column.setCellValueFactory(cell -> new ReadOnlyObjectWrapper<>(cell.getValue()));
        column.setPrefWidth(preferredWidth);
        column.setMinWidth(minimumWidth);
        column.setCellFactory(ignored -> new TableCell<>() {
            private final Tooltip tooltip = createConfiguredTooltip();

            @Override
            protected void updateItem(HostStat host, boolean empty) {
                super.updateItem(host, empty);
                if (empty || host == null) {
                    setText(null);
                    setGraphic(null);
                    setTooltip(null);
                } else {
                    setGraphic(renderer.apply(host));
                    setText(null);
                    tooltip.setText(buildHostTooltipText(host));
                    setTooltip(tooltip);
                }
            }
        });
        return column;
    }

    private static VBox deviceCell(HostStat host) {
        Label name = cellLabel(host.getDeviceGlyph() + "  " + host.getBestDisplayName(), "host-device-name");
        Label address = cellLabel(wrapAddress(host.getIp()), "host-device-address");
        if (host.isNewDevice()) {
            address.setText(address.getText() + "  ·  NEW");
        }
        Label identity = cellLabel(shortIdentity(host), "host-device-meta");
        return cellBox(name, address, identity);
    }

    private static VBox systemCell(HostStat host) {
        Label os = cellLabel(valueOrUnknown(host.getOperatingSystem()), "host-system-name");
        Label confidence = cellLabel(host.getConfidenceString(), confidenceStyle(host));
        Label method = cellLabel(shortValue(host.getDetectionMethod(), "Detection pending"), "host-device-meta");
        return cellBox(os, confidence, method);
    }

    private static VBox activityCell(HostStat host) {
        Label applications = cellLabel(compactApplications(host), "host-activity-primary");
        Label services = cellLabel(compactServices(host), "host-activity-secondary");
        return cellBox(applications, services);
    }

    private static VBox trafficCell(HostStat host) {
        Label total = cellLabel(formatBytes(host.getTotalBytes()), "host-traffic-total");
        Label direction = cellLabel("↑ " + formatBytes(host.getUploadBytes()) + "   ↓ " + formatBytes(host.getDownloadBytes()), "host-traffic-meta");
        Label packets = cellLabel(String.format("%,d packets", host.getPacketCount()), "host-device-meta");
        return cellBox(total, direction, packets);
    }

    private static VBox statusCell(HostStat host) {
        Label state = cellLabel(host.isActiveNow() ? "●  Active now" : "○  Idle", host.isActiveNow() ? "host-status-active" : "host-status-idle");
        Label seen = cellLabel("Seen " + host.getLastSeenString(), "host-device-meta");
        return cellBox(state, seen);
    }

    private static VBox cellBox(Label... labels) {
        VBox box = new VBox(3, labels);
        box.setAlignment(Pos.CENTER_LEFT);
        box.setFillWidth(true);
        return box;
    }

    private static Label cellLabel(String text, String styleClass) {
        Label label = new Label(text);
        label.setWrapText(true);
        label.setMaxWidth(Double.MAX_VALUE);
        label.getStyleClass().add(styleClass);
        return label;
    }

    private static String shortIdentity(HostStat host) {
        String hardware = valueOrUnknown(host.getVendor());
        String mac = valueOrUnknown(host.getMacAddress());
        if (!"Not advertised".equals(hardware)) return hardware + "  ·  " + mac;
        return host.getIdentitySummary().replace("  |  ", "  ·  ");
    }

    private static String compactApplications(HostStat host) {
        if (host.getApplicationBytes().isEmpty()) return "No application traffic observed";
        List<String> names = host.getApplicationBytes().entrySet().stream()
                .sorted(java.util.Map.Entry.<String, Long>comparingByValue().reversed())
                .map(java.util.Map.Entry::getKey)
                .toList();
        return compactList(names, 2);
    }

    private static String compactServices(HostStat host) {
        if (host.getObservedServices().isEmpty()) return "No services advertised";
        return "Services: " + compactList(host.getObservedServices().stream().sorted().toList(), 3);
    }

    private static String compactList(List<String> values, int visible) {
        String result = String.join(", ", values.stream().limit(visible).toList());
        int remaining = values.size() - visible;
        return remaining > 0 ? result + "  ·  +" + remaining + " more" : result;
    }

    private static String confidenceStyle(HostStat host) {
        if (host.getOsConfidencePercent() >= 85 || host.getOsConfidence() == 3) return "host-confidence-high";
        if (host.getOsConfidencePercent() >= 65 || host.getOsConfidence() >= 1) return "host-confidence-medium";
        return "host-confidence-pending";
    }

    private static String shortValue(String value, String fallback) {
        return value == null || value.isBlank() || "-".equals(value) ? fallback : value;
    }

    private static String wrapAddress(String value) {
        return value != null && value.contains(":") ? value.replace(":", ":\u200B") : value;
    }

    private static void populateDetails(VBox content, HostStat host) {
        content.getChildren().clear();

        Label title = new Label(host.getDeviceGlyph() + "  " + host.getBestDisplayName());
        title.getStyleClass().add("host-details-title");
        Label subtitle = new Label(host.hasMeaningfulHostname()
                ? host.getHostname() + "  •  " + host.getAddressSummary()
                : host.getAddressSummary());
        subtitle.setWrapText(true);
        subtitle.getStyleClass().add("host-details-subtitle");
        content.getChildren().addAll(title, subtitle);

        VBox identity = detailCard("IDENTITY",
                "Local label", host.getCustomName(),
                "Type", host.getDeviceType(),
                "Brand / model", joinKnown(host.getDeviceBrand(), host.getDeviceModel()),
                "MAC", host.getMacAddress(),
                "Network name evidence", hostnameEvidence(host));
        VBox fingerprint = detailCard("FINGERPRINT",
                "Operating system", host.getOperatingSystem(),
                "Confidence", host.getConfidenceString(),
                "Method", host.getDetectionMethod());
        VBox activity = detailCard("ACTIVITY",
                "Applications", compactApplications(host),
                "Services", compactServices(host),
                "Traffic", formatBytes(host.getTotalBytes()) + "  •  " + String.format("%,d packets", host.getPacketCount()));

        HBox cards = new HBox(10, identity, fingerprint, activity);
        cards.getStyleClass().add("host-detail-cards");
        HBox.setHgrow(identity, Priority.ALWAYS);
        HBox.setHgrow(fingerprint, Priority.ALWAYS);
        HBox.setHgrow(activity, Priority.ALWAYS);
        content.getChildren().add(cards);

        int evidenceCount = host.getOsEvidence().size();
        Label evidence = new Label(evidenceCount == 0
                ? "Identity evidence is still being collected. Discovery improves as the device advertises DHCP, mDNS, UPnP, or ONVIF data."
                : evidenceCount + " identity signal" + (evidenceCount == 1 ? "" : "s") + " collected  •  Double-click this device for the complete evidence view.");
        evidence.setWrapText(true);
        evidence.getStyleClass().add("host-evidence-summary");
        content.getChildren().add(evidence);
    }

    private static VBox detailCard(String heading, String... keyValues) {
        VBox card = new VBox(4);
        card.getStyleClass().add("host-detail-card");
        card.setMinWidth(0);
        card.setMaxWidth(Double.MAX_VALUE);
        Label section = new Label(heading);
        section.getStyleClass().add("host-details-section");
        card.getChildren().add(section);
        for (int i = 0; i + 1 < keyValues.length; i += 2) {
            Label line = new Label(keyValues[i] + ":  " + valueOrUnknown(keyValues[i + 1]));
            line.setWrapText(true);
            line.setMaxWidth(Double.MAX_VALUE);
            line.getStyleClass().add("host-detail-line");
            card.getChildren().add(line);
        }
        return card;
    }

    private static String joinKnown(String first, String second) {
        String a = valueOrUnknown(first);
        String b = valueOrUnknown(second);
        if ("Not advertised".equals(a)) return b;
        if ("Not advertised".equals(b)) return a;
        return a + " " + b;
    }

    private static String hostnameEvidence(HostStat host) {
        if (!host.hasMeaningfulHostname()) return host.getHostnameSource();
        return host.getHostname() + " via " + host.getHostnameSource() + " (" + host.getHostnameConfidence() + "/100)";
    }

    private static String valueOrUnknown(String value) {
        if (value == null || value.isBlank() || "-".equals(value) || "Unknown".equalsIgnoreCase(value)) {
            return "Not advertised";
        }
        return value.replaceAll("\\.{2,}$", "");
    }

    private static Tooltip createConfiguredTooltip() {
        Tooltip tt = new Tooltip();
        tt.setStyle("-fx-font-size: 12px; -fx-background-color: #0F172A; -fx-text-fill: #E2E8F0; -fx-border-color: #D6B875; -fx-border-radius: 4px; -fx-background-radius: 4px;");
        return tt;
    }

    private static String buildHostTooltipText(HostStat host) {
        StringBuilder sb = new StringBuilder();
        if (!host.getDeviceBrand().equals("-")) {
            sb.append("Brand: ").append(host.getDeviceBrand()).append("\n");
        }
        if (!host.getDeviceModel().equals("-")) {
            sb.append("Model: ").append(host.getDeviceModel()).append("\n");
        }
        sb.append("Device: ").append(host.getFullDeviceName()).append("\n");
        if (!"-".equals(host.getCustomName())) {
            sb.append("Local label: ").append(host.getCustomName()).append("\n");
        }
        if (host.hasMeaningfulHostname()) {
            sb.append("Network name: ").append(host.getHostname()).append(" via ")
                    .append(host.getHostnameSource()).append("\n");
        }
        sb.append("OS: ").append(host.getOperatingSystem()).append("\n");
        if (host.getOsDetails() != null && !host.getOsDetails().isEmpty()) {
            sb.append("Details: ").append(host.getOsDetails()).append("\n");
        }
        sb.append("Confidence: ").append(host.getConfidenceString()).append("\n");
        if (host.getDetectionMethod() != null && !host.getDetectionMethod().isEmpty()) {
            sb.append("Method: ").append(host.getDetectionMethod()).append("\n");
        }
        if (!host.getApplicationBytes().isEmpty()) {
            sb.append("Active Applications: ").append(host.getTopApplicationSummary()).append("\n");
        }
        if (!host.getOsEvidence().isEmpty()) {
            sb.append("\nEvidence Gathered:\n");
            for (String ev : host.getOsEvidence()) {
                sb.append(" • ").append(ev).append("\n");
            }
        }
        if (host.getTcpFingerprint() != null && !host.getTcpFingerprint().equals("-")) {
            sb.append("TCP Stack: ").append(host.getTcpFingerprint()).append("\n");
        }
        if (host.getTlsFingerprint() != null && !host.getTlsFingerprint().equals("-")) {
            sb.append("TLS JA3: ").append(host.getTlsFingerprint()).append("\n");
        }
        sb.append("Observed Services: ").append(host.getActiveServicesSummary()).append("\n");
        if (!host.isConfirmed()) {
            sb.append("\nStatus: Outbound destination only. No response packets or MAC frames received yet.");
        }
        return sb.toString().trim();
    }

    public void updateHosts(List<HostStat> hosts) {
        updateHosts(hosts, -1, -1);
    }

    public void updateHosts(List<HostStat> hosts, long capturedPackets, long attributedPackets) {
        if (hasSameItems(hosts)) {
            table.refresh();
        } else {
            masterData.setAll(hosts);
        }
        long confirmedCount = hosts.stream().filter(HostStat::isConfirmed).count();
        long activeCount = hosts.stream().filter(HostStat::isActiveNow).count();
        long newCount = hosts.stream().filter(HostStat::isNewDevice).count();
        String inventory = String.format("%,d confirmed  •  %,d active%s", confirmedCount, activeCount,
                newCount > 0 ? "  •  " + newCount + " new" : "");
        if (capturedPackets >= 0 && attributedPackets >= 0) {
            inventory += String.format("  •  %,d / %,d frames device-attributed", attributedPackets, capturedPackets);
        }
        hostSummaryLabel.setText(inventory);
        hostSummaryLabel.setTooltip(new Tooltip(
                "Packet Inspector counts every captured frame. Device attribution counts each frame once when at least one endpoint belongs to the local network.\n" +
                "A device row counts observations for that endpoint, so a LAN-to-LAN frame can appear on both device rows. Active filters may hide some rows."));
    }

    private boolean hasSameItems(List<HostStat> hosts) {
        if (hosts == null || masterData.size() != hosts.size()) return false;
        for (int i = 0; i < hosts.size(); i++) {
            if (masterData.get(i) != hosts.get(i)) return false;
        }
        return true;
    }

    public TableView<HostStat> getTable() {
        return table;
    }

    public Parent getView() {
        return root;
    }

    public void selectAndHighlightHost(String ip) {
        if (ip == null || ip.isBlank()) return;
        for (HostStat host : filteredData) {
            if (ip.equalsIgnoreCase(host.getIp())) {
                table.getSelectionModel().select(host);
                table.scrollTo(host);
                return;
            }
        }
    }

    public void setOnInspectHost(Consumer<HostStat> handler) {
        this.onInspectHostHandler = handler;
    }

    public void setOnInspectPackets(Consumer<HostStat> handler) {
        this.onInspectPacketsHandler = handler;
    }

    public void setOnIdentifyWithAi(Consumer<HostStat> handler) {
        this.onIdentifyWithAiHandler = handler;
    }

    public void setOnActiveOsScan(Consumer<HostStat> handler) {
        this.onActiveOsScanHandler = handler;
    }

    private static String formatBytes(long bytes) {
        if (bytes >= 1_073_741_824) return String.format("%.2f GB", bytes / 1_073_741_824.0);
        if (bytes >= 1_048_576) return String.format("%.2f MB", bytes / 1_048_576.0);
        if (bytes >= 1024) return String.format("%.2f KB", bytes / 1024.0);
        return bytes + " B";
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
