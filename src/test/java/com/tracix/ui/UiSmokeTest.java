package com.tracix.ui;

import javafx.scene.Parent;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;

class UiSmokeTest {
    @Test
    void corePacketAndStatusViewsConstructOnJavaFxThread() throws Exception {
        JavaFxTestSupport.runAndWait(() -> {
            Parent status = new StatusBarView().getView();
            Parent hex = new HexViewerView().getView();
            Parent tree = new PacketTreeView().getView();
            assertNotNull(status);
            assertNotNull(hex);
            assertNotNull(tree);
            assertFalse(status.getChildrenUnmodifiable().isEmpty());
        });
    }
}
