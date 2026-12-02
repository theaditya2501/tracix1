package com.tracix.startup;

import com.tracix.model.InterfaceInfo;
import com.tracix.service.NetworkService;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Parent;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.util.Duration;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class InterfaceSelectionView {
    private static final Logger logger = LoggerFactory.getLogger(InterfaceSelectionView.class);

    private final VBox root;
    private final Button startButton;
    private final Button refreshButton;
    private final CheckBox rememberCheckbox;
    private final CheckBox showVirtualCheckbox;
    private final TrafficMonitor trafficMonitor;
    private ObservableList<InterfaceInfo> interfacesData;

    private final VBox listContainer;
    private final Label countLabel;
    private final StackPane contentStack;
    private final VBox loadingBox;
    private final VBox emptyBox;
    private InterfaceRow selectedRow = null;

    private Runnable onStartMonitoringCallback;
    private Timeline autoSortTimeline;
    private final AtomicBoolean isRefreshing = new AtomicBoolean(false);

    public InterfaceSelectionView() {
        this(null);
    }

    public InterfaceSelectionView(List<InterfaceInfo> preloadedInterfaces) {
        root = new VBox(0);
        root.getStyleClass().add("interface-selection-root");

        trafficMonitor = new TrafficMonitor();

        // =========================
        // 1. Top Enterprise Header
        // =========================
        HBox brandBox = new HBox(12);
        brandBox.setAlignment(Pos.CENTER_LEFT);

        Label logo = new Label("TRACIX");

        Label badge = new Label("DESKTOP SENSOR");

        brandBox.getChildren().addAll(logo, badge);
        logo.getStyleClass().add("interface-brand");
        badge.getStyleClass().add("interface-product-badge");

        Region topSpacer = new Region();
        HBox.setHgrow(topSpacer, Priority.ALWAYS);

        refreshButton = new Button("Refresh");
        refreshButton.setOnAction(e -> loadInterfacesAsync());
        refreshButton.getStyleClass().setAll("button", "interface-secondary-button");

        HBox topBar = new HBox(20, brandBox, topSpacer, refreshButton);
        topBar.setAlignment(Pos.CENTER_LEFT);
        // Leave room for the borderless window controls layered at top-right.
        topBar.setPadding(new Insets(18, 112, 18, 40));
        topBar.getStyleClass().add("interface-topbar");

        // =========================
        // 2. Title & Guidance Section
        // =========================
        Label title = new Label("Choose a network interface");
        title.getStyleClass().add("interface-page-title");

        Label subtitle = new Label("Select the adapter TRACIX should monitor for live traffic and device activity.");
        subtitle.getStyleClass().add("interface-page-subtitle");

        countLabel = new Label("Scanning network interfaces...");
        countLabel.getStyleClass().add("interface-count");

        VBox titleBox = new VBox(7, title, subtitle, countLabel);
        titleBox.setPadding(new Insets(28, 40, 20, 40));

        // =========================
        // 3. Interface Cards Container & Stack
        // =========================
        listContainer = new VBox(10);
        listContainer.setPadding(new Insets(0, 40, 24, 40));

        ScrollPane scrollPane = new ScrollPane(listContainer);
        scrollPane.setFitToWidth(true);
        scrollPane.getStyleClass().add("interface-scroll-pane");
        scrollPane.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        scrollPane.setVbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);

        // Loading Overlay Box
        loadingBox = new VBox(14);
        loadingBox.setAlignment(Pos.CENTER);
        loadingBox.getStyleClass().add("interface-overlay");
        ProgressIndicator spinner = new ProgressIndicator();
        spinner.setMaxSize(36, 36);
        Label loadingLbl = new Label("Discovering network interfaces...");
        loadingBox.getChildren().addAll(spinner, loadingLbl);
        loadingLbl.getStyleClass().add("interface-loading-label");

        // Empty State Box
        emptyBox = new VBox(16);
        emptyBox.setAlignment(Pos.CENTER);
        emptyBox.setPadding(new Insets(40, 20, 40, 20));
        emptyBox.getStyleClass().add("interface-overlay");
        Label emptyTitle = new Label("No network interfaces found");
        Label emptyDesc = new Label("TRACIX could not detect any active network adapters.\n\n• Ensure Npcap 1.70+ is installed in WinPcap-compatible mode.\n• Run TRACIX with Administrator privileges to access raw sockets.\n• Verify physical or wireless network adapters are enabled.");
        emptyDesc.setWrapText(true);
        emptyDesc.setStyle("-fx-font-size: 12.5px; -fx-text-fill: #A3A3A3; -fx-text-alignment: center; -fx-line-spacing: 4px;");
        emptyDesc.setMaxWidth(500);
        Button emptyRetryBtn = new Button("Try again");
        emptyRetryBtn.setOnAction(e -> loadInterfacesAsync());
        emptyTitle.getStyleClass().add("interface-empty-title");
        emptyRetryBtn.getStyleClass().add("interface-secondary-button");
        emptyBox.getChildren().addAll(emptyTitle, emptyDesc, emptyRetryBtn);

        contentStack = new StackPane(scrollPane, loadingBox, emptyBox);
        VBox.setVgrow(contentStack, Priority.ALWAYS);

        // =========================
        // 4. Bottom Action Bar
        // =========================
        HBox bottomBar = new HBox(16);
        bottomBar.setAlignment(Pos.CENTER_LEFT);
        bottomBar.setPadding(new Insets(18, 40, 18, 40));
        bottomBar.getStyleClass().add("interface-actionbar");

        showVirtualCheckbox = new CheckBox("Show virtual adapters");
        showVirtualCheckbox.setSelected(false);
        showVirtualCheckbox.setOnAction(e -> filterDisplayRows());
        showVirtualCheckbox.getStyleClass().add("interface-checkbox");

        rememberCheckbox = new CheckBox("Remember this choice");
        rememberCheckbox.getStyleClass().add("interface-checkbox");

        Region bottomSpacer = new Region();
        HBox.setHgrow(bottomSpacer, Priority.ALWAYS);

        Button cancelButton = new Button("Cancel");
        cancelButton.setOnAction(e -> Platform.exit());
        cancelButton.getStyleClass().add("interface-quiet-button");

        startButton = new Button("Start capture");
        startButton.setDisable(true);
        startButton.setOnAction(e -> triggerStartMonitoring());
        startButton.getStyleClass().add("interface-primary-button");

        bottomBar.getChildren().addAll(showVirtualCheckbox, rememberCheckbox, bottomSpacer, cancelButton, startButton);

        root.getChildren().addAll(topBar, titleBox, contentStack, bottomBar);

        setupAutoSortTimeline();
        if (preloadedInterfaces != null && !preloadedInterfaces.isEmpty()) {
            applyInterfaces(preloadedInterfaces);
        } else {
            loadInterfacesAsync();
        }
    }

    private void setupAutoSortTimeline() {
        if (autoSortTimeline != null) autoSortTimeline.stop();
        autoSortTimeline = new Timeline(new KeyFrame(Duration.seconds(2), event -> sortListByTraffic()));
        autoSortTimeline.setCycleCount(Timeline.INDEFINITE);
        autoSortTimeline.play();
    }

    private void sortListByTraffic() {
        if (listContainer.getChildren().isEmpty() || isRefreshing.get()) return;

        List<InterfaceRow> rows = listContainer.getChildren().stream()
                .filter(c -> c instanceof InterfaceRow)
                .map(c -> (InterfaceRow) c)
                .collect(Collectors.toList());

        if (rows.isEmpty()) return;

        rows.sort((r1, r2) -> {
            InterfaceInfo i1 = r1.getInterfaceInfo();
            InterfaceInfo i2 = r2.getInterfaceInfo();

            // Selected always stays pinned
            if (r1.isSelected()) return -1;
            if (r2.isSelected()) return 1;

            // Recommended adapter prioritized
            int recCompare = Boolean.compare(i2.isRecommended(), i1.isRecommended());
            if (recCompare != 0) return recCompare;

            // Connected first
            int upCompare = Boolean.compare(i2.isUp(), i1.isUp());
            if (upCompare != 0) return upCompare;

            // Traffic rate
            int trafficCompare = Integer.compare(i2.getPacketsPerSecond(), i1.getPacketsPerSecond());
            if (trafficCompare != 0) return trafficCompare;

            // Non-virtual first
            int virtCompare = Boolean.compare(i1.isVirtual(), i2.isVirtual());
            if (virtCompare != 0) return virtCompare;

            return i1.getDisplayName().compareTo(i2.getDisplayName());
        });

        listContainer.getChildren().setAll(rows);
    }

    private List<InterfaceRow> allRows = new ArrayList<>();

    public void loadInterfacesAsync() {
        if (!isRefreshing.compareAndSet(false, true)) {
            return; // Duplicate refresh coalesced
        }

        refreshButton.setDisable(true);
        startButton.setDisable(true);
        loadingBox.setVisible(true);
        emptyBox.setVisible(false);

        trafficMonitor.stopMonitoring();

        Task<List<InterfaceInfo>> loadTask = new Task<>() {
            @Override
            protected List<InterfaceInfo> call() {
                NetworkService service = new NetworkService();
                return service.getNetworkInterfaces();
            }

            @Override
            protected void succeeded() {
                List<InterfaceInfo> interfaces = getValue();
                isRefreshing.set(false);
                refreshButton.setDisable(false);
                applyInterfaces(interfaces);
            }

            @Override
            protected void failed() {
                isRefreshing.set(false);
                refreshButton.setDisable(false);
                loadingBox.setVisible(false);
                emptyBox.setVisible(true);
                countLabel.setText("Interface detection error");
            }
        };

        Thread t = new Thread(loadTask, "tracix-interface-scanner");
        t.setDaemon(true);
        t.start();
    }

    private void applyInterfaces(List<InterfaceInfo> interfaces) {
        loadingBox.setVisible(false);
        if (interfaces == null || interfaces.isEmpty()) {
            emptyBox.setVisible(true);
            countLabel.setText("0 Interfaces Available");
            return;
        }

        emptyBox.setVisible(false);
        interfacesData = FXCollections.observableArrayList(interfaces);
        trafficMonitor.startMonitoring(interfacesData);
        allRows.clear();
        selectedRow = null;

        for (InterfaceInfo iface : interfaces) {
            InterfaceRow row = new InterfaceRow(iface);
            row.setOnMouseClicked(e -> selectRow(row));
            allRows.add(row);
        }
        filterDisplayRows();

        if (!NetworkService.isPcapAvailable()) {
            showErrorMessage(
                    "Npcap packet capture driver is not installed on this system (wpcap.dll missing).\n" +
                    "Network adapters are detected via standard Java fallback. Live packet capture requires Npcap (https://npcap.com) with 'WinPcap API-compatible Mode' enabled."
            );
        }
    }

    private HBox errorBanner;

    public void showErrorMessage(String message) {
        if (errorBanner == null) {
            errorBanner = new HBox(12);
            errorBanner.setAlignment(Pos.CENTER_LEFT);
            errorBanner.setPadding(new Insets(10, 16, 10, 16));
            errorBanner.setStyle("-fx-background-color: #111111; -fx-border-color: #525252; -fx-border-radius: 6px; -fx-background-radius: 6px; -fx-margin: 0 0 10 0;");

            Label errorIcon = new Label("⚠");
            errorIcon.setStyle("-fx-font-size: 14px; -fx-text-fill: #FFFFFF; -fx-font-weight: bold;");

            Label errorText = new Label(message);
            errorText.setStyle("-fx-font-size: 12px; -fx-text-fill: #D4D4D4;");
            errorText.setWrapText(true);
            HBox.setHgrow(errorText, Priority.ALWAYS);

            Button dismissBtn = new Button("✕");
            dismissBtn.setStyle("-fx-background-color: transparent; -fx-text-fill: #A3A3A3; -fx-font-size: 11px; -fx-cursor: hand;");
            dismissBtn.setOnAction(e -> listContainer.getChildren().remove(errorBanner));

            errorBanner.getChildren().addAll(errorIcon, errorText, dismissBtn);
        } else {
            Label errorText = (Label) errorBanner.getChildren().get(1);
            errorText.setText(message);
        }

        if (!listContainer.getChildren().contains(errorBanner)) {
            listContainer.getChildren().add(0, errorBanner);
        }
        startButton.setDisable(false);
        startButton.setText("Start capture");
    }

    private void filterDisplayRows() {
        listContainer.getChildren().clear();
        if (errorBanner != null && listContainer.getChildren().isEmpty()) {
            // Keep error banner if active
        }
        boolean showVirtual = showVirtualCheckbox.isSelected();

        int totalFound = allRows.size();
        int activeCount = 0;
        InterfaceRow recommendedCandidate = null;
        InterfaceRow autoSelectCandidate = null;

        for (InterfaceRow row : allRows) {
            InterfaceInfo iface = row.getInterfaceInfo();
            if (iface.isUp()) activeCount++;

            boolean visible = !iface.isVirtual() || showVirtual;
            if (visible) {
                listContainer.getChildren().add(row);
                if (iface.isRecommended() && recommendedCandidate == null) {
                    recommendedCandidate = row;
                } else if (autoSelectCandidate == null && iface.isUp() && !iface.getIp().equals("-")) {
                    autoSelectCandidate = row;
                }
            }
        }

        countLabel.setText(totalFound + " interfaces  |  " + activeCount + " connected");

        // Retain selection or select best active interface (Recommended first)
        if (selectedRow != null && listContainer.getChildren().contains(selectedRow)) {
            selectRow(selectedRow);
        } else if (recommendedCandidate != null) {
            selectRow(recommendedCandidate);
        } else if (autoSelectCandidate != null) {
            selectRow(autoSelectCandidate);
        } else if (!listContainer.getChildren().isEmpty()) {
            selectRow((InterfaceRow) listContainer.getChildren().get(0));
        } else {
            startButton.setDisable(true);
        }
    }

    private void selectRow(InterfaceRow row) {
        if (selectedRow != null) {
            selectedRow.setDeselectedStyle();
        }
        selectedRow = row;
        row.setSelectedStyle();
        startButton.setDisable(false);
    }

    private void triggerStartMonitoring() {
        if (selectedRow == null) return;
        if (onStartMonitoringCallback == null) {
            logger.warn("Start monitoring requested without a callback registration.");
            return;
        }

        if (!NetworkService.isPcapAvailable()) {
            showNpcapMissingDialog();
            return;
        }

        startButton.setDisable(true);
        startButton.setText("Starting Capture…");

        trafficMonitor.stopMonitoring();
        if (autoSortTimeline != null) autoSortTimeline.stop();

        Platform.runLater(onStartMonitoringCallback);
    }

    private void showNpcapMissingDialog() {
        if (onStartMonitoringCallback == null) {
            logger.warn("Npcap warning shown without startup callback.");
            return;
        }

        Alert alert = new Alert(Alert.AlertType.WARNING);
        alert.setTitle("TRACIX — Npcap Driver Required");
        alert.setHeaderText("Npcap Driver Not Detected");
        alert.setContentText(
                "TRACIX requires the Npcap packet capture driver to capture live network traffic on Windows.\n\n" +
                "To enable live packet capture:\n" +
                "1. Download Npcap from https://npcap.com/#download\n" +
                "2. Run the installer and check the box:\n" +
                "   'Install Npcap in WinPcap API-compatible Mode'\n" +
                "3. Restart TRACIX after installation.\n\n" +
                "You can still continue to the dashboard in Offline Mode to view previously captured PCAP files or assess network topology."
        );

        ButtonType downloadBtn = new ButtonType("Download Npcap");
        ButtonType continueBtn = new ButtonType("Continue to Dashboard (Offline Mode)");
        ButtonType cancelBtn = new ButtonType("Cancel", ButtonBar.ButtonData.CANCEL_CLOSE);

        alert.getButtonTypes().setAll(downloadBtn, continueBtn, cancelBtn);

        alert.showAndWait().ifPresent(response -> {
            if (response == downloadBtn) {
                try {
                    if (java.awt.Desktop.isDesktopSupported() && java.awt.Desktop.getDesktop().isSupported(java.awt.Desktop.Action.BROWSE)) {
                        java.awt.Desktop.getDesktop().browse(new java.net.URI("https://npcap.com/#download"));
                    }
                } catch (Throwable t) {
                    logger.warn("Could not open browser for Npcap download: {}", t.getMessage());
                }
            } else if (response == continueBtn) {
                startButton.setDisable(true);
                startButton.setText("Starting Dashboard…");
                trafficMonitor.stopMonitoring();
                if (autoSortTimeline != null) autoSortTimeline.stop();
                Platform.runLater(onStartMonitoringCallback);
            }
        });
    }

    public void setOnStartMonitoring(Runnable callback) {
        this.onStartMonitoringCallback = callback;
    }

    public void cleanup() {
        trafficMonitor.stopMonitoring();
        if (autoSortTimeline != null) autoSortTimeline.stop();
    }

    public Parent getView() { return root; }
    public Button getStartButton() { return startButton; }
    public Button getRefreshButton() { return refreshButton; }
    public InterfaceInfo getSelectedInterface() {
        return selectedRow != null ? selectedRow.getInterfaceInfo() : null;
    }
    public boolean isRememberSelected() { return rememberCheckbox.isSelected(); }
}
