package com.tracix.ui;

import javafx.collections.ListChangeListener;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.Labeled;
import javafx.scene.control.Tooltip;
import javafx.scene.input.MouseEvent;
import javafx.scene.text.Text;
import javafx.stage.Window;
import javafx.util.Duration;

/**
 * App-wide safety net for text that does not fit: when JavaFX has to shorten a
 * label, button or table cell with "…", hovering it shows the full text.
 *
 * <p>Works on every window, including ones opened later, without each view
 * having to opt in. A tooltip the view set itself always wins.</p>
 */
public final class TextOverflowTooltips {
    private static final String MARKER = "tracix.overflowTooltip";
    private static boolean installed;

    private TextOverflowTooltips() {}

    /** Call once on the JavaFX thread, before or after windows are shown. */
    public static void installGlobally() {
        if (installed) return;
        installed = true;
        Window.getWindows().addListener((ListChangeListener<Window>) change -> {
            while (change.next()) {
                for (Window window : change.getAddedSubList()) {
                    attach(window);
                }
            }
        });
        Window.getWindows().forEach(TextOverflowTooltips::attach);
    }

    private static void attach(Window window) {
        if (window.getProperties().putIfAbsent(MARKER, Boolean.TRUE) != null) return;
        if (window.getScene() != null) install(window.getScene());
        window.sceneProperty().addListener((obs, oldScene, newScene) -> {
            if (newScene != null) install(newScene);
        });
    }

    public static void install(Scene scene) {
        if (scene.getProperties().putIfAbsent(MARKER, Boolean.TRUE) != null) return;
        scene.addEventFilter(MouseEvent.MOUSE_MOVED, event -> {
            Labeled labeled = findLabeled(event.getPickResult().getIntersectedNode());
            if (labeled != null) refresh(labeled);
        });
    }

    private static Labeled findLabeled(Node node) {
        for (int depth = 0; node != null && depth < 6; depth++, node = node.getParent()) {
            if (node instanceof Labeled labeled) return labeled;
        }
        return null;
    }

    static void refresh(Labeled labeled) {
        Tooltip existing = labeled.getTooltip();
        boolean ours = existing != null && existing.getProperties().containsKey(MARKER);
        if (existing != null && !ours) return; // the view's own tooltip wins

        String full = labeled.getText();
        if (full != null && !full.isBlank() && isTruncated(labeled, full)) {
            if (ours) {
                if (!full.equals(existing.getText())) existing.setText(full);
            } else {
                Tooltip tooltip = new Tooltip(full);
                tooltip.getProperties().put(MARKER, Boolean.TRUE);
                tooltip.setWrapText(true);
                tooltip.setMaxWidth(640);
                tooltip.setShowDelay(Duration.millis(350));
                labeled.setTooltip(tooltip);
            }
        } else if (ours) {
            labeled.setTooltip(null);
        }
    }

    /** True when the skin is rendering a shortened version of the text. */
    static boolean isTruncated(Labeled labeled, String full) {
        for (Node child : labeled.getChildrenUnmodifiable()) {
            if (child instanceof Text text && text.getStyleClass().contains("text")) {
                return !full.equals(text.getText());
            }
        }
        return false;
    }
}
