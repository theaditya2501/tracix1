package com.tracix.ui;

import javafx.geometry.Insets;
import javafx.scene.Node;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.IntConsumer;

/**
 * A row that degrades gracefully instead of cutting text to "…".
 *
 * <p>Each part is registered with one or more forms, widest first: for
 * example a full domain, then the short domain, then an app logo. A
 * {@code null} last form means "hide when space is short". When the row is too
 * narrow, parts step down to their next form one step at a time, in the order
 * they were registered, until the row fits. One optional "flexible" node
 * absorbs the remaining width but is guaranteed a readable minimum.</p>
 *
 * <p>The collapse level is reported through a callback so a list that rebuilds
 * its rows can start new rows at the right level and avoid a flash of
 * squeezed text.</p>
 */
public final class AdaptiveRow {

    private static final class Part {
        final StackPane holder;
        final List<Node> forms; // widest first; may end with null (= hidden)

        Part(StackPane holder, List<Node> forms) {
            this.holder = holder;
            this.forms = forms;
        }

        int steps() {
            return forms.size() - 1;
        }
    }

    /** Slack so rounding and sub-pixel font metrics never leave a row 1 px short. */
    private static final double FIT_MARGIN = 2;

    private final HBox row;
    private final List<Part> parts = new ArrayList<>();
    private Region flexible;
    private double flexibleMin;
    private int level = -1;
    private IntConsumer onLevelChanged = l -> {};

    private AdaptiveRow(HBox row) {
        this.row = row;
        row.setMinWidth(0);
        row.getStyleClass().add("adaptive-row");
    }

    public static AdaptiveRow of(HBox row) {
        return new AdaptiveRow(row);
    }

    /**
     * Registers a part and returns the node to place in the row. Forms are
     * listed widest first; pass {@code null} as the last form to hide the part
     * entirely when even its smallest form doesn't fit.
     */
    public Node part(Node... forms) {
        if (forms.length == 0 || forms[0] == null) throw new IllegalArgumentException("first form is required");
        StackPane holder = new StackPane();
        holder.setMinWidth(Region.USE_PREF_SIZE);
        holder.setAlignment(javafx.geometry.Pos.CENTER_LEFT);
        for (Node form : forms) {
            if (form != null) {
                holder.getChildren().add(form);
                show(form, false);
            }
        }
        show(forms[0], true);
        parts.add(new Part(holder, Arrays.asList(forms)));
        return holder;
    }

    /**
     * Allows a part (registered with {@link #part}) to shrink below its
     * smallest form once every step has been taken and the row still doesn't
     * fit. Its smallest form is then shortened from the left ("…netflix.com"),
     * keeping the most meaningful end visible. Use for at most one part.
     */
    public AdaptiveRow shrinkLast(Node partHolder) {
        int index = partIndexOf(partHolder);
        if (index < 0) throw new IllegalArgumentException("not a registered part");
        Part part = parts.get(index);
        part.holder.setMinWidth(0);
        Node last = null;
        for (Node form : part.forms) if (form != null) last = form;
        if (last instanceof javafx.scene.control.Labeled labeled) {
            labeled.setMinWidth(0);
            labeled.setTextOverrun(javafx.scene.control.OverrunStyle.LEADING_ELLIPSIS);
        }
        if (last instanceof Region region) region.setMinWidth(0);
        HBox.setHgrow(part.holder, javafx.scene.layout.Priority.SOMETIMES);
        return this;
    }

    /**
     * For a single label or button whose width is set by its container: shows
     * the longest of {@code wordings} (longest first) that fits, instead of
     * cutting it to "…". The full wording is always available as a tooltip.
     */
    public static void fitText(javafx.scene.control.Labeled labeled, String... wordings) {
        if (wordings.length == 0) return;
        labeled.setText(wordings[0]);
        // Fill the container so the label can grow back to a longer wording.
        labeled.setMinWidth(0);
        labeled.setMaxWidth(Double.MAX_VALUE);
        if (wordings.length > 1 && labeled.getTooltip() == null) {
            labeled.setTooltip(new javafx.scene.control.Tooltip(wordings[0]));
        }
        Runnable fit = () -> {
            double available = labeled.getWidth() - labeled.snappedLeftInset() - labeled.snappedRightInset()
                    - labeled.getGraphicTextGap() - 2;
            if (available <= 0) return;
            javafx.scene.text.Text probe = new javafx.scene.text.Text();
            probe.setFont(labeled.getFont());
            String chosen = wordings[wordings.length - 1];
            for (String wording : wordings) {
                probe.setText(wording);
                if (Math.ceil(probe.getLayoutBounds().getWidth()) <= available) {
                    chosen = wording;
                    break;
                }
            }
            if (!chosen.equals(labeled.getText())) labeled.setText(chosen);
        };
        labeled.widthProperty().addListener((obs, o, n) -> fit.run());
        labeled.fontProperty().addListener((obs, o, n) -> fit.run());
    }

    /** The node that takes up remaining width, kept at least {@code minWidth} wide. */
    public AdaptiveRow flexible(Region node, double minWidth) {
        this.flexible = node;
        this.flexibleMin = minWidth;
        node.setMinWidth(0);
        return this;
    }

    public AdaptiveRow onLevelChanged(IntConsumer callback) {
        this.onLevelChanged = callback != null ? callback : l -> {};
        return this;
    }

    /** Starts at a known level (e.g. where the previous rows settled) and tracks resizes. */
    public HBox install(int initialLevel) {
        applyLevel(Math.max(0, Math.min(initialLevel, maxLevel())));
        row.widthProperty().addListener((obs, oldW, newW) -> refit());
        row.sceneProperty().addListener((obs, oldScene, newScene) -> {
            if (newScene != null) refit();
        });
        return row;
    }

    public int getLevel() {
        return level;
    }

    int maxLevel() {
        int total = 0;
        for (Part part : parts) total += part.steps();
        return total;
    }

    /** Re-evaluates the level for the row's current width. */
    public void refit() {
        double width = row.getWidth();
        if (width <= 0) return;
        if (row.getScene() != null) row.applyCss(); // fixed children (bytes, logo) styled before measuring
        int max = maxLevel();
        int target = max;
        for (int candidate = 0; candidate <= max; candidate++) {
            if (requiredWidth(candidate) <= width) {
                target = candidate;
                break;
            }
        }
        if (target != level) {
            applyLevel(target);
            onLevelChanged.accept(target);
        }
    }

    /** Width the row needs at the given collapse level. */
    double requiredWidth(int atLevel) {
        int[] formIndex = formIndices(atLevel);
        Insets insets = row.getInsets();
        double total = insets.getLeft() + insets.getRight();
        int visible = 0;
        for (Node child : row.getChildren()) {
            double w;
            int index = partIndexOf(child);
            if (index >= 0) {
                Node shown = parts.get(index).forms.get(formIndex[index]);
                if (shown == null) continue; // hidden at this level
                w = measure(shown);
            } else if (child == flexible) {
                w = flexibleMin;
            } else if (!child.isManaged()) {
                continue;
            } else {
                w = child.prefWidth(-1);
            }
            // Layout snaps every child up to whole pixels; measure the same way.
            total += Math.ceil(w);
            visible++;
        }
        return total + Math.max(0, visible - 1) * Math.ceil(row.getSpacing()) + FIT_MARGIN;
    }

    /** Which form each part shows at a level: earlier parts step down first. */
    private int[] formIndices(int atLevel) {
        int[] indices = new int[parts.size()];
        int remaining = atLevel;
        for (int i = 0; i < parts.size() && remaining > 0; i++) {
            int step = Math.min(remaining, parts.get(i).steps());
            indices[i] = step;
            remaining -= step;
        }
        return indices;
    }

    private int partIndexOf(Node child) {
        for (int i = 0; i < parts.size(); i++) {
            if (parts.get(i).holder == child) return i;
        }
        return -1;
    }

    /**
     * Preferred width with styles applied. Hidden forms may not have had CSS
     * applied yet (inline font sizes are CSS), which would mis-measure them,
     * so they are made visible just long enough to be styled and measured.
     */
    private static double measure(Node node) {
        if (node.getScene() == null) return node.prefWidth(-1);
        boolean wasVisible = node.isVisible();
        if (!wasVisible) node.setVisible(true);
        node.applyCss();
        double width = node.prefWidth(-1);
        if (!wasVisible) node.setVisible(false);
        return width;
    }

    private void applyLevel(int newLevel) {
        level = newLevel;
        int[] formIndex = formIndices(newLevel);
        for (int i = 0; i < parts.size(); i++) {
            Part part = parts.get(i);
            Node shown = part.forms.get(formIndex[i]);
            for (Node form : part.forms) {
                if (form != null) show(form, form == shown);
            }
            show(part.holder, shown != null);
        }
    }

    private static void show(Node node, boolean visible) {
        node.setVisible(visible);
        node.setManaged(visible);
    }
}
