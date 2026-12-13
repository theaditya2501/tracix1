package com.tracix.ui;

import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.Tooltip;
import javafx.scene.layout.StackPane;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class TextOverflowTooltipsTest {

    private static Label laidOut(String text, double width) {
        Label label = new Label(text);
        label.setMinWidth(width);
        label.setPrefWidth(width);
        label.setMaxWidth(width);
        StackPane root = new StackPane(label);
        new Scene(root, width, 40);
        root.applyCss();
        root.layout();
        return label;
    }

    @Test
    void truncatedLabelGetsFullTextTooltipAndLosesItWhenItFits() throws Exception {
        String full = "Intel(R) Wi-Fi 6E AX211 160MHz wireless network adapter on the office LAN";
        JavaFxTestSupport.runAndWait(() -> {
            Label label = laidOut(full, 60);
            assertTrue(TextOverflowTooltips.isTruncated(label, full), "60px cannot fit this text");

            TextOverflowTooltips.refresh(label);
            assertNotNull(label.getTooltip());
            assertEquals(full, label.getTooltip().getText());

            label.setMinWidth(2000);
            label.setPrefWidth(2000);
            label.setMaxWidth(2000);
            label.getParent().layout();
            TextOverflowTooltips.refresh(label);
            assertNull(label.getTooltip(), "tooltip is removed once the text fits");
        });
    }

    @Test
    void existingTooltipIsNeverReplaced() throws Exception {
        JavaFxTestSupport.runAndWait(() -> {
            Label label = laidOut("A very long piece of text that will not fit at all", 40);
            Tooltip own = new Tooltip("custom");
            label.setTooltip(own);

            TextOverflowTooltips.refresh(label);

            assertSame(own, label.getTooltip());
        });
    }
}
