package com.tracix.ui;

import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.text.Font;
import javafx.scene.text.FontWeight;
import javafx.scene.text.Text;

/**
 * Ensures TableView column headers have enough minimum/preferred width to
 * display their full header text across Windows, Linux, and macOS fonts.
 */
public final class TableHeaderWidths {
    private static final double HEADER_PADDING_PX = 32.0;

    private TableHeaderWidths() {}

    public static void fitHeaders(TableView<?> table) {
        if (table == null) return;
        Font headerFont = Font.font("System", FontWeight.BOLD, 12.0);
        for (TableColumn<?, ?> col : table.getColumns()) {
            String title = col.getText();
            if (title == null || title.isBlank()) continue;
            Text probe = new Text(title);
            probe.setFont(headerFont);
            double required = Math.ceil(probe.getLayoutBounds().getWidth() + HEADER_PADDING_PX);
            if (col.getMinWidth() < required) {
                col.setMinWidth(required);
            }
            if (col.getPrefWidth() < required) {
                col.setPrefWidth(required);
            }
        }
    }
}
