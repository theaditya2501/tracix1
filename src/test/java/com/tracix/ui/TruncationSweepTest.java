package com.tracix.ui;

import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Labeled;
import javafx.scene.layout.StackPane;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Supplier;

/** Regression guard: no label in the standalone views may be cut short with "…" at common window widths. */
class TruncationSweepTest {
    @Test
    void sweep() throws Exception {
        JavaFxTestSupport.runAndWait(() -> {
            Map<String, Supplier<Parent>> views = new LinkedHashMap<>();
            views.put("Hosts", () -> new HostsView().getView());
            views.put("Sessions", () -> new SessionsView().getView());
            views.put("Connections", () -> new ConnectionsView(ip -> ip).getView());
            views.put("Security", () -> new SecurityView().getView());
            for (double width : new double[]{1000, 1300}) {
                for (var e : views.entrySet()) {
                    StackPane holder = new StackPane(e.getValue().get());
                    Scene scene = new Scene(holder, width, 760);
                    scene.getStylesheets().add(getClass().getResource("/dark-theme.css").toExternalForm());
                    for (int i = 0; i < 3; i++) { holder.applyCss(); holder.layout(); }
                    StringBuilder cut = new StringBuilder();
                    for (Node n : holder.lookupAll("*")) {
                        if (n instanceof Labeled l && visible(l) && l.getText() != null && !l.getText().isBlank()
                                && TextOverflowTooltips.isTruncated(l, l.getText())) {
                            cut.append("\n    [").append(l.getClass().getSimpleName()).append("] ").append(l.getText().replace('\n', ' '));
                        }
                    }
                    org.junit.jupiter.api.Assertions.assertEquals(0, cut.length(),
                            e.getKey() + " view cuts labels at " + (int) width + "px:" + cut);
                }
            }
        });
    }
    private static boolean visible(Node n) { for (Node p = n; p != null; p = p.getParent()) if (!p.isVisible()) return false; return true; }
}
