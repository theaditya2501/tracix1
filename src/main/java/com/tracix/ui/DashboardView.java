package com.tracix.ui;

import com.tracix.controller.DashboardController;
import com.tracix.model.CapturedPacket;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Platform;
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
import javafx.scene.input.ScrollEvent;
import javafx.util.Duration;

import java.util.Locale;

public class DashboardView {

    public Parent createView() {

        DashboardController controller = new DashboardController();

        BorderPane root = new BorderPane();
        root.setPadding(new Insets(10));

        // =========================
        // Top Toolbar
        // =========================

        Label title = new Label("Tracix");
        title.setStyle("-fx-font-size:24px; -fx-font-weight:bold;");

        Label status = new Label("● Ready");
        status.setStyle("-fx-text-fill:#228822;");

        StatusBarView statusBar = new StatusBarView();

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        HBox topBar = new HBox(10, title, spacer, status);
        topBar.setAlignment(Pos.CENTER_LEFT);
        topBar.setPadding(new Insets(10));

        // =========================
        // Statistics
        // =========================
        TextField searchField = new TextField();
        searchField.setPromptText("Search packet no, IP, port, protocol, info...");
        searchField.setPrefWidth(250);
        searchField.setMaxWidth(Double.MAX_VALUE);

        Label packets = new Label("Packets Captured : 0");
        Label tcpPackets = new Label("TCP Packets : 0");
        Label udpPackets = new Label("UDP Packets : 0");
        Label dnsPackets = new Label("DNS Packets : 0");
        Label arpPackets = new Label("ARP Packets : 0");
        VBox stats = new VBox(
                10,
                packets,
                tcpPackets,
                udpPackets,
                dnsPackets,
                arpPackets
        );

        // =========================
        // Packet Table
        // =========================

        TableView<CapturedPacket> packetTable = new TableView<>();

        ObservableList<CapturedPacket> packetData =
                FXCollections.observableArrayList();

        FilteredList<CapturedPacket> filteredPackets =
                new FilteredList<>(packetData, p -> true);

        packetTable.setItems(filteredPackets);

        // Packet Number
        TableColumn<CapturedPacket, Number> numberCol =
                new TableColumn<>("No.");

        numberCol.setCellValueFactory(data ->
                new SimpleIntegerProperty(data.getValue().getNumber()));

        // Time
        TableColumn<CapturedPacket, String> timeCol =
                new TableColumn<>("Time");

        timeCol.setCellValueFactory(data ->
                new SimpleStringProperty(data.getValue().getTime()));

        // Source IP
        TableColumn<CapturedPacket, String> sourceCol =
                new TableColumn<>("Source");

        sourceCol.setCellValueFactory(data ->
                new SimpleStringProperty(data.getValue().getSource()));

        // Source Port
        TableColumn<CapturedPacket, String> sourcePortCol =
                new TableColumn<>("Src Port");

        sourcePortCol.setCellValueFactory(data ->
                new SimpleStringProperty(data.getValue().getSourcePort()));

        // Destination IP
        TableColumn<CapturedPacket, String> destinationCol =
                new TableColumn<>("Destination");

        destinationCol.setCellValueFactory(data ->
                new SimpleStringProperty(data.getValue().getDestination()));

        // Destination Port
        TableColumn<CapturedPacket, String> destinationPortCol =
                new TableColumn<>("Dst Port");

        destinationPortCol.setCellValueFactory(data ->
                new SimpleStringProperty(data.getValue().getDestinationPort()));

        // Protocol
        TableColumn<CapturedPacket, String> protocolCol =
                new TableColumn<>("Protocol");
        TableColumn<CapturedPacket, String> infoCol =
                new TableColumn<>("Info");

        infoCol.setCellValueFactory(data ->
                new SimpleStringProperty(data.getValue().getInfo()));

        infoCol.setPrefWidth(250);

        protocolCol.setCellValueFactory(data ->
                new SimpleStringProperty(data.getValue().getProtocol()));

        // Length
        TableColumn<CapturedPacket, Number> lengthCol =
                new TableColumn<>("Length");

        lengthCol.setCellValueFactory(data ->
                new SimpleIntegerProperty(data.getValue().getLength()));

        // Column Widths
        numberCol.setPrefWidth(60);
        timeCol.setPrefWidth(90);
        sourceCol.setPrefWidth(170);
        sourcePortCol.setPrefWidth(90);
        destinationCol.setPrefWidth(170);
        destinationPortCol.setPrefWidth(90);
        protocolCol.setPrefWidth(100);
        lengthCol.setPrefWidth(80);

        packetTable.getColumns().addAll(
                numberCol,
                timeCol,
                sourceCol,
                sourcePortCol,
                destinationCol,
                destinationPortCol,
                protocolCol,
                infoCol,
                lengthCol
        );

        VBox.setVgrow(packetTable, Priority.ALWAYS);

        PacketDetailsView packetDetailsView = new PacketDetailsView();
        PacketTreeView packetTreeView = new PacketTreeView();
        HexViewerView hexViewerView = new HexViewerView();

        final CapturedPacket[] pinnedSelection = {null};

        Runnable syncInspectorToSelection = () -> {
            CapturedPacket selected = packetTable.getSelectionModel().getSelectedItem();
            pinnedSelection[0] = selected;
            packetDetailsView.showPacket(selected);
            packetTreeView.showPacket(selected);
            hexViewerView.showPacket(selected);
        };

        Runnable syncInspectorToPinned = () -> {
            packetDetailsView.showPacket(pinnedSelection[0]);
            packetTreeView.showPacket(pinnedSelection[0]);
            hexViewerView.showPacket(pinnedSelection[0]);
        };

        SplitPane packetInspector = new SplitPane();
        packetInspector.setOrientation(Orientation.VERTICAL);
        packetInspector.getItems().addAll(
                packetDetailsView.getView(),
                packetTreeView.getView(),
                hexViewerView.getView()
        );
        packetInspector.setDividerPositions(0.36, 0.68);
        packetInspector.setPrefWidth(440);

        CheckBox autoScrollCheckBox = new CheckBox("Auto Scroll");
        autoScrollCheckBox.setSelected(true);

        final boolean[] userBrowsingHistory = {false};
        final boolean[] programmaticScroll = {false};

        packetTable.getSelectionModel()
                .selectedItemProperty()
                .addListener((observable, oldPacket, selectedPacket) -> {
                    syncInspectorToSelection.run();

                    if (selectedPacket != null
                            && !filteredPackets.isEmpty()
                            && autoScrollCheckBox.isSelected()) {
                        CapturedPacket latest =
                                filteredPackets.get(filteredPackets.size() - 1);
                        if (selectedPacket != latest) {
                            userBrowsingHistory[0] = true;
                        }
                    }
                });

        autoScrollCheckBox.selectedProperty().addListener((obs, wasSelected, isSelected) -> {
            if (isSelected) {
                userBrowsingHistory[0] = false;
                scrollToLatestPacket(
                        packetTable,
                        packetData,
                        programmaticScroll
                );
            }
        });

        Runnable pauseAutoScrollFollow = () -> {
            if (autoScrollCheckBox.isSelected()) {
                userBrowsingHistory[0] = true;
            }
        };

        packetTable.addEventFilter(ScrollEvent.SCROLL, event -> {
            if (!programmaticScroll[0]) {
                pauseAutoScrollFollow.run();
            }
        });

        packetTable.skinProperty().addListener((obs, oldSkin, newSkin) -> {
            if (newSkin == null) {
                return;
            }

            ScrollBar verticalScrollBar =
                    (ScrollBar) packetTable.lookup(".scroll-bar:vertical");

            if (verticalScrollBar == null) {
                return;
            }

            verticalScrollBar.valueProperty().addListener((valueObs, oldValue, newValue) -> {
                if (programmaticScroll[0]) {
                    return;
                }

                if (isScrollBarAtBottom(verticalScrollBar)) {
                    if (autoScrollCheckBox.isSelected()) {
                        userBrowsingHistory[0] = false;
                    }
                } else {
                    pauseAutoScrollFollow.run();
                }
            });
        });

        packetData.addListener((ListChangeListener<CapturedPacket>) change -> {
            while (change.next()) {
                if (!change.wasAdded()
                        || !autoScrollCheckBox.isSelected()
                        || userBrowsingHistory[0]) {
                    continue;
                }

                Platform.runLater(() -> scrollToLatestPacket(
                        packetTable,
                        packetData,
                        programmaticScroll
                ));
            }
        });

        // =========================
        // Protocol Filter
        // =========================

        ComboBox<String> protocolFilter = new ComboBox<>();

        protocolFilter.getItems().addAll(
                "All",
                "TCP",
                "UDP",
                "HTTP",
                "HTTPS",
                "DNS",
                "ARP",
                "ICMP"
        );

        protocolFilter.setValue("All");

        HBox.setHgrow(searchField, Priority.ALWAYS);
        protocolFilter.setPrefWidth(130);

        Runnable updatePacketFilter = () -> {
            filteredPackets.setPredicate(packet ->
                    matchesProtocol(packet, protocolFilter.getValue())
                            && matchesSearch(packet, searchField.getText()));

            if (pinnedSelection[0] != null) {
                if (filteredPackets.contains(pinnedSelection[0])) {
                    packetTable.getSelectionModel().select(pinnedSelection[0]);
                } else {
                    packetTable.getSelectionModel().clearSelection();
                    syncInspectorToPinned.run();
                }
            }
        };

        protocolFilter.setOnAction(e -> updatePacketFilter.run());

        searchField.textProperty().addListener((observable, oldText, newText) ->
                updatePacketFilter.run());

        HBox filterBar = new HBox(10, searchField, protocolFilter, autoScrollCheckBox);
        filterBar.setAlignment(Pos.CENTER_LEFT);

        VBox centerPanel = new VBox(
                15,
                filterBar,
                stats,
                packetTable
        );

        centerPanel.setPadding(new Insets(10));

        // =========================
        // Left Panel
        // =========================

        Label interfaceHeading = new Label("Network Interfaces");

        ListView<String> interfaceList = new ListView<>();
        interfaceList.setPrefSize(20, 400);

        controller.loadInterfaces(interfaceList);

        Button refreshButton = new Button("Refresh");
        Button startCaptureButton = new Button("Start Capture");
        Button stopCaptureButton = new Button("Stop Capture");
        Button pauseCaptureButton = new Button("Pause Capture");
        Button resumeCaptureButton = new Button("Resume Capture");
        Button clearPacketsButton = new Button("Clear Packets");

        refreshButton.setMaxWidth(Double.MAX_VALUE);
        startCaptureButton.setMaxWidth(Double.MAX_VALUE);
        stopCaptureButton.setMaxWidth(Double.MAX_VALUE);
        pauseCaptureButton.setMaxWidth(Double.MAX_VALUE);
        resumeCaptureButton.setMaxWidth(Double.MAX_VALUE);
        clearPacketsButton.setMaxWidth(Double.MAX_VALUE);
        stopCaptureButton.setDisable(true);
        pauseCaptureButton.setDisable(true);
        resumeCaptureButton.setDisable(true);

        refreshButton.setOnAction(e ->
                controller.loadInterfaces(interfaceList));

        startCaptureButton.setOnAction(e ->
                controller.startCapture(
                        interfaceList,
                        packets,
                        tcpPackets,
                        udpPackets,
                        dnsPackets,
                        arpPackets,
                        status,
                        statusBar,
                        startCaptureButton,
                        stopCaptureButton,
                        pauseCaptureButton,
                        resumeCaptureButton,
                        packetData
                ));

        stopCaptureButton.setOnAction(e ->
                controller.stopCapture(
                        status,
                        statusBar,
                        startCaptureButton,
                        stopCaptureButton,
                        pauseCaptureButton,
                        resumeCaptureButton
                ));

        pauseCaptureButton.setOnAction(e ->
                controller.pauseCapture(
                        status,
                        statusBar,
                        pauseCaptureButton,
                        resumeCaptureButton
                ));

        resumeCaptureButton.setOnAction(e ->
                controller.resumeCapture(
                        status,
                        statusBar,
                        pauseCaptureButton,
                        resumeCaptureButton
                ));

        clearPacketsButton.setOnAction(e ->
                controller.clearPackets(
                        packetData,
                        packets,
                        tcpPackets,
                        udpPackets,
                        dnsPackets,
                        arpPackets,
                        statusBar,
                        () -> {
                            pinnedSelection[0] = null;
                            userBrowsingHistory[0] = false;
                            packetTable.getSelectionModel().clearSelection();
                            syncInspectorToPinned.run();
                        }
                ));

        Timeline statusRefreshTimeline = new Timeline(
                new KeyFrame(Duration.seconds(1), event ->
                        controller.refreshStatusBar(statusBar))
        );
        statusRefreshTimeline.setCycleCount(Timeline.INDEFINITE);
        statusRefreshTimeline.play();

        VBox leftPanel = new VBox(
                10,
                interfaceHeading,
                interfaceList,
                refreshButton,
                startCaptureButton,
                stopCaptureButton,
                pauseCaptureButton,
                resumeCaptureButton,
                clearPacketsButton
        );

        leftPanel.setPadding(new Insets(10));

        // =========================
        // Layout
        // =========================

        root.setTop(topBar);
        root.setLeft(leftPanel);
        root.setCenter(centerPanel);
        root.setRight(packetInspector);
        root.setBottom(statusBar.getView());

        return root;
    }

    private void scrollToLatestPacket(
            TableView<CapturedPacket> packetTable,
            ObservableList<CapturedPacket> packetData,
            boolean[] programmaticScroll
    ) {

        if (packetData.isEmpty()) {
            return;
        }

        CapturedPacket latest = packetData.get(packetData.size() - 1);
        programmaticScroll[0] = true;
        packetTable.getSelectionModel().select(latest);
        packetTable.scrollTo(latest);
        Platform.runLater(() ->
                Platform.runLater(() -> programmaticScroll[0] = false));
    }

    private boolean isScrollBarAtBottom(ScrollBar scrollBar) {
        return scrollBar.getValue() >= scrollBar.getMax();
    }

    private boolean matchesProtocol(CapturedPacket packet, String selectedProtocol) {

        if (selectedProtocol == null || "All".equals(selectedProtocol)) {
            return true;
        }

        return safe(packet.getProtocol()).equalsIgnoreCase(selectedProtocol);
    }

    private boolean matchesSearch(CapturedPacket packet, String searchText) {

        String query = safe(searchText).trim().toLowerCase(Locale.ROOT);

        if (query.isEmpty()) {
            return true;
        }

        String searchableText = String.join(
                " ",
                String.valueOf(packet.getNumber()),
                safe(packet.getTime()),
                safe(packet.getSource()),
                safe(packet.getSourcePort()),
                safe(packet.getDestination()),
                safe(packet.getDestinationPort()),
                safe(packet.getProtocol()),
                safe(packet.getInfo()),
                String.valueOf(packet.getLength())
        ).toLowerCase(Locale.ROOT);

        String[] terms = query.split("\\s+");

        for (String term : terms) {
            if (!searchableText.contains(term)) {
                return false;
            }
        }

        return true;
    }

    private String safe(String value) {

        if (value == null) {
            return "";
        }

        return value;
    }
}
