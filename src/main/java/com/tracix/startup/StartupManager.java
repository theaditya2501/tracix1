package com.tracix.startup;

import com.tracix.ai.ConfigLoader;
import com.tracix.model.InterfaceInfo;
import com.tracix.service.NetworkService;
import com.tracix.ui.DashboardView;
import javafx.animation.FadeTransition;
import javafx.animation.ParallelTransition;
import javafx.application.Platform;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.geometry.Rectangle2D;
import javafx.stage.Screen;
import javafx.stage.Stage;
import javafx.stage.StageStyle;
import javafx.util.Duration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;

public class StartupManager {
    private static final Logger logger = LoggerFactory.getLogger(StartupManager.class);

    private final Stage stage;
    private final StackPane startupContainer;
    private final StackPane startupContent;
    private final HBox startupWindowControls;
    private final Scene startupScene;
    private Stage dashboardStage;
    private InterfaceSelectionView selectionView;
    private DashboardView currentDashboard;
    private SplashScreen currentSplash;
    private List<InterfaceInfo> preloadedInterfaces = List.of();

    public StartupManager(Stage stage) {
        this.stage = stage;
        this.stage.initStyle(StageStyle.UNDECORATED);
        this.startupContainer = new StackPane();
        this.startupContainer.setStyle("-fx-background-color: #000000;");
        this.startupContent = new StackPane();
        this.startupWindowControls = createStartupWindowControls();
        this.startupWindowControls.setOpacity(0);
        this.startupWindowControls.setMouseTransparent(true);
        this.startupContainer.getChildren().addAll(startupContent, startupWindowControls);
        this.startupScene = new Scene(startupContainer, 1000, 620);

        enableStartupWindowDragging();

        String css = getClass().getResource("/dark-theme.css").toExternalForm();
        this.startupScene.getStylesheets().add(css);
    }

    public void start() {
        stage.setTitle("TRACIX — Network Security & Intelligence");
        stage.setScene(startupScene);
        stage.setMinWidth(1000);
        stage.setMinHeight(600);
        stage.centerOnScreen();
        stage.show();

        showSplashScreen();
    }

    private void showSplashScreen() {
        SplashScreen splash = new SplashScreen();
        currentSplash = splash;
        startupContent.getChildren().setAll(splash.getView());

        Thread initThread = new Thread(() -> {
            try {
                // Stage 1: Security Engine Initialization
                Platform.runLater(() -> splash.updateProgress(0.20, "Initializing security detection engine…"));
                new com.tracix.security.SecurityService();

                // Stage 2: Network Interface Discovery & Cache Warming
                Platform.runLater(() -> splash.updateProgress(0.50, "Scanning network interfaces…"));
                NetworkService netService = new NetworkService();
                preloadedInterfaces = netService.getNetworkInterfaces();

                // Stage 3: Packet Telemetry Subsystem Verification
                Platform.runLater(() -> splash.updateProgress(0.75, "Verifying packet capture subsystem…"));
                try {
                    if (!NetworkService.isPcapAvailable()) {
                        logger.warn("Npcap packet capture subsystem check: wpcap library not available on system.");
                    } else {
                        if (preloadedInterfaces.isEmpty()) {
                            logger.warn("No Npcap-compatible network adapters found. Verify Npcap is installed.");
                        } else {
                            logger.info("Packet capture library available; {} network interfaces discovered.", preloadedInterfaces.size());
                        }
                    }
                } catch (Throwable t) {
                    logger.warn("Npcap packet capture subsystem check: {}", t.getMessage());
                }

                // Stage 4: Configuration & Intelligence Baseline
                Platform.runLater(() -> splash.updateProgress(0.90, "Loading security intelligence baseline…"));
                ConfigLoader.reload();

                // Stage 5: Ready
                Platform.runLater(() -> splash.updateProgress(1.00, "System ready."));
            } catch (Throwable e) {
                logger.error("Error during startup initialization", e);
            } finally {
                Platform.runLater(this::proceedToNextStep);
            }
        }, "tracix-startup-init");
        initThread.setDaemon(true);
        initThread.start();
    }

    private void proceedToNextStep() {
        if (ConfigLoader.isAutoStartEnabled() && !ConfigLoader.getPreferredInterface().isEmpty()) {
            InterfaceInfo preferred = preloadedInterfaces.stream()
                    .filter(i -> i.getDisplayName().equals(ConfigLoader.getPreferredInterface()))
                    .findFirst().orElse(null);

            if (preferred != null) {
                loadDashboard(preferred);
                return;
            }
        }
        showInterfaceSelection();
    }

    private void showInterfaceSelection() {
        if (selectionView != null) {
            selectionView.cleanup();
        }
        // Reuse startup discovery once. Returning here from the dashboard later
        // performs a fresh scan because adapters may have changed meanwhile.
        List<InterfaceInfo> initialInterfaces = currentSplash != null ? preloadedInterfaces : null;
        selectionView = new InterfaceSelectionView(initialInterfaces);
        Parent selectionRoot = selectionView.getView();

        // Cross-fade the already-populated interface view over the splash. This
        // avoids both a blank frame and a second interface discovery pass.
        FadeTransition fadeIn = new FadeTransition(Duration.millis(240), selectionRoot);
        fadeIn.setFromValue(0.0);
        fadeIn.setToValue(1.0);
        Parent outgoing = currentSplash != null ? currentSplash.getView() : null;
        if (outgoing != null && startupContent.getChildren().contains(outgoing)) {
            startupContent.getChildren().add(selectionRoot);
            FadeTransition fadeOut = new FadeTransition(Duration.millis(180), outgoing);
            fadeOut.setFromValue(1.0);
            fadeOut.setToValue(0.0);
            ParallelTransition transition = new ParallelTransition(fadeOut, fadeIn);
            transition.setOnFinished(event -> {
                startupContent.getChildren().setAll(selectionRoot);
                if (currentSplash != null) currentSplash.stopAnimations();
                currentSplash = null;
                showStartupWindowControls();
            });
            transition.play();
        } else {
            startupContent.getChildren().setAll(selectionRoot);
            showStartupWindowControls();
            fadeIn.play();
        }

        selectionView.setOnStartMonitoring(() -> {
            InterfaceInfo selected = selectionView.getSelectedInterface();
            if (selected == null) return;

            if (selectionView.isRememberSelected()) {
                ConfigLoader.saveSetting("startup.auto.start", "true");
                ConfigLoader.saveSetting("startup.preferred.interface", selected.getDisplayName());
            }

            if (selectionView != null) {
                selectionView.cleanup();
            }
            loadDashboard(selected);
        });
    }

    private HBox createStartupWindowControls() {
        Region dragRegion = new Region();
        HBox.setHgrow(dragRegion, Priority.ALWAYS);

        Button minimize = createWindowButton("—");
        minimize.setOnAction(event -> stage.setIconified(true));

        Button close = createWindowButton("×");
        close.setOnAction(event -> Platform.exit());

        HBox controls = new HBox(2, dragRegion, minimize, close);
        controls.setAlignment(Pos.TOP_RIGHT);
        controls.setPadding(new Insets(10, 12, 0, 12));
        controls.setMaxHeight(42);
        controls.setPickOnBounds(false);
        StackPane.setAlignment(controls, Pos.TOP_CENTER);
        return controls;
    }

    private static Button createWindowButton(String text) {
        Button button = new Button(text);
        String normal = "-fx-background-color: transparent; -fx-text-fill: #8A8A8A; " +
                "-fx-font-size: 17px; -fx-font-weight: 400; -fx-padding: 2 10; " +
                "-fx-background-radius: 7px; -fx-cursor: hand;";
        String hover = "-fx-background-color: #FFFFFF; -fx-text-fill: #000000; -fx-font-size: 17px; " +
                "-fx-padding: 2 10; -fx-background-radius: 7px; -fx-cursor: hand;";
        button.setStyle(normal);
        button.setFocusTraversable(false);
        button.setOnMouseEntered(event -> button.setStyle(hover));
        button.setOnMouseExited(event -> button.setStyle(normal));
        return button;
    }

    private void showStartupWindowControls() {
        startupWindowControls.setMouseTransparent(false);
        FadeTransition fade = new FadeTransition(Duration.millis(160), startupWindowControls);
        fade.setToValue(1);
        fade.play();
    }

    private void enableStartupWindowDragging() {
        final double[] dragOffset = new double[2];
        final boolean[] dragging = {false};
        startupContainer.setOnMousePressed(event -> {
            dragging[0] = event.getY() <= 52 && !(event.getTarget() instanceof Button);
            if (dragging[0]) {
                dragOffset[0] = event.getSceneX();
                dragOffset[1] = event.getSceneY();
            }
        });
        startupContainer.setOnMouseDragged(event -> {
            if (dragging[0]) {
                stage.setX(event.getScreenX() - dragOffset[0]);
                stage.setY(event.getScreenY() - dragOffset[1]);
            }
        });
        startupContainer.setOnMouseReleased(event -> dragging[0] = false);
    }

    private void loadDashboard(InterfaceInfo interfaceInfo) {
        Rectangle2D bounds = Screen.getPrimary().getVisualBounds();
        double initialWidth = Math.min(1366, bounds.getWidth() * 0.96);
        double initialHeight = Math.min(760, bounds.getHeight() * 0.94);

        if (currentDashboard != null) {
            currentDashboard.shutdown();
        }
        currentDashboard = new DashboardView();
        Scene scene = new Scene(currentDashboard.createView(interfaceInfo, () -> {
            Platform.runLater(() -> {
                stage.show();
                stage.setWidth(1000);
                stage.setHeight(620);
                stage.centerOnScreen();
                if (dashboardStage != null) dashboardStage.hide();
                showInterfaceSelection();
            });
        }), initialWidth, initialHeight);

        String css = getClass().getResource("/dark-theme.css").toExternalForm();
        scene.getStylesheets().add(css);

        if (dashboardStage == null) {
            dashboardStage = new Stage();
            dashboardStage.setOnCloseRequest(event -> {
                event.consume();
                Platform.exit();
            });
            dashboardStage.iconifiedProperty().addListener((observable, wasMinimized, isMinimized) -> {
                DashboardView dashboard = currentDashboard;
                if (dashboard != null) {
                    dashboard.setWindowMinimized(isMinimized);
                }
            });
        }
        dashboardStage.setTitle("TRACIX — Network Security & Intelligence [" + interfaceInfo.getDisplayName() + "]");
        dashboardStage.setScene(scene);
        dashboardStage.setMinWidth(1024);
        dashboardStage.setMinHeight(600);
        dashboardStage.setWidth(initialWidth);
        dashboardStage.setHeight(initialHeight);
        dashboardStage.centerOnScreen();
        dashboardStage.show();
        currentDashboard.setWindowMinimized(dashboardStage.isIconified());

        // Maximize to monitor to fit the screen
        dashboardStage.setMaximized(true);
        stage.hide();
    }

    public void shutdown() {
        logger.info("StartupManager shutdown initiated.");
        if (currentSplash != null) {
            currentSplash.stopAnimations();
        }
        if (selectionView != null) {
            selectionView.cleanup();
        }
        if (currentDashboard != null) {
            currentDashboard.shutdown();
        }
    }
}
