package com.tracix.startup;

import javafx.animation.FadeTransition;
import javafx.animation.Interpolator;
import javafx.geometry.Pos;
import javafx.scene.Parent;
import javafx.scene.control.Label;
import javafx.scene.layout.StackPane;
import javafx.util.Duration;

/**
 * Minimal, low-cost startup introduction shown while local services and network
 * interfaces are prepared in the background.
 */
public final class SplashScreen {
    private final StackPane root;
    private final FadeTransition titleFade;

    public SplashScreen() {
        root = new StackPane();
        root.setAlignment(Pos.CENTER);
        root.setStyle("-fx-background-color: #000000;");

        Label title = new Label("TRACIX");
        title.setStyle(
                "-fx-font-family: 'Segoe UI', sans-serif;" +
                "-fx-font-size: 54px;" +
                "-fx-font-weight: 800;" +
                "-fx-letter-spacing: 9px;" +
                "-fx-text-fill: #FFFFFF;"
        );
        title.setOpacity(0);
        root.getChildren().add(title);

        titleFade = new FadeTransition(Duration.millis(420), title);
        titleFade.setFromValue(0);
        titleFade.setToValue(1);
        titleFade.setInterpolator(Interpolator.EASE_OUT);
        titleFade.play();
    }

    /** Startup progress is intentionally hidden to preserve the minimal design. */
    public void updateProgress(double progress, String statusText) {
        // Initialization continues on StartupManager's background worker.
    }

    public Parent getView() {
        return root;
    }

    public void stopAnimations() {
        titleFade.stop();
    }
}
