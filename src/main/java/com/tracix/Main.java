package com.tracix;

import com.tracix.startup.StartupManager;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.stage.Stage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class Main extends Application {
    private static final Logger logger = LoggerFactory.getLogger(Main.class);

    private StartupManager startupManager;

    @Override
    public void start(Stage stage) {
        // Trigger clean shutdown through Application lifecycle instead of System.exit(0)
        stage.setOnCloseRequest(e -> {
            e.consume(); // Prevent default close — we handle it ourselves
            shutdownAndExit();
        });
        // Any label/cell JavaFX has to cut short with "…" shows its full text on hover.
        com.tracix.ui.TextOverflowTooltips.installGlobally();
        // The StartupManager handles Splash -> Interface Selection -> Dashboard
        startupManager = new StartupManager(stage);
        startupManager.start();
    }

    @Override
    public void stop() {
        // Called by JavaFX after the last window closes or Platform.exit() is invoked.
        // Ensures DashboardController, executors, and capture handles are properly torn down.
        logger.info("Application stop() invoked — initiating clean shutdown.");
        if (startupManager != null) {
            startupManager.shutdown();
        }
    }

    private void shutdownAndExit() {
        logger.info("User requested application close.");
        Platform.exit(); // Triggers stop() then terminates the JavaFX runtime
    }

    public static void main(String[] args) {
        // Auto-configure Npcap library search path on Windows
        com.tracix.service.NetworkService.initWindowsNpcapSearchPath();

        // Suppress benign internal JavaFX VirtualFlow and skin layout debug/info logs
        try {
            java.util.logging.Logger.getLogger("javafx").setLevel(java.util.logging.Level.WARNING);
            java.util.logging.Logger.getLogger("javafx.scene.control.skin.VirtualFlow").setLevel(java.util.logging.Level.WARNING);
            java.util.logging.Logger.getLogger("javafx.scene.control.skin").setLevel(java.util.logging.Level.WARNING);
        } catch (Exception ignored) {}

        launch(args);
    }
}