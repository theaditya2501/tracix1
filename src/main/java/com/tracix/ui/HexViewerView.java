package com.tracix.ui;

import com.tracix.model.CapturedPacket;
import javafx.geometry.Insets;
import javafx.scene.Parent;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.layout.VBox;
import javafx.scene.text.Font;
import org.pcap4j.packet.Packet;

public class HexViewerView {

    private static final int BYTES_PER_LINE = 16;
    private final VBox root;
    private final TextArea hexArea;

    public HexViewerView() {
        Label heading = new Label("Hex Viewer");
        heading.setStyle("-fx-font-size: 14px; -fx-font-weight: bold; -fx-text-fill: #FFFFFF; -fx-padding: 5 0;");

        hexArea = new TextArea();
        hexArea.setEditable(false);
        hexArea.setWrapText(false);
        hexArea.setFont(Font.font("Consolas", 13));
        hexArea.setStyle("-fx-control-inner-background: #0B1220; -fx-text-fill: #B8C5D6; -fx-background-insets: 0; -fx-border-color: #243244; -fx-border-radius: 8px;");

        root = new VBox(5, heading, hexArea);
        root.setPadding(new Insets(10));
        root.setStyle("-fx-background-color: #0B1220;");
        clear();
    }

    public void showPacket(CapturedPacket capturedPacket) {
        if (capturedPacket == null || capturedPacket.getRawPacket() == null) {
            clear();
            return;
        }

        Packet packet = capturedPacket.getRawPacket();
        byte[] rawData = packet.getRawData();

        if (rawData == null || rawData.length == 0) {
            hexArea.setText("Payload unavailable.");
            return;
        }

        hexArea.setText(formatHex(rawData));
        hexArea.positionCaret(0);
    }

    public void clear() {
        hexArea.setText("Select a packet to see raw bytes.");
    }

    public Parent getView() { return root; }

    private String formatHex(byte[] data) {
        StringBuilder builder = new StringBuilder();
        for (int offset = 0; offset < data.length; offset += BYTES_PER_LINE) {
            builder.append(String.format("%04X  ", offset));
            StringBuilder ascii = new StringBuilder();

            for (int i = 0; i < BYTES_PER_LINE; i++) {
                int index = offset + i;
                if (index < data.length) {
                    int value = Byte.toUnsignedInt(data[index]);
                    builder.append(String.format("%02X ", value));
                    ascii.append(toPrintableAscii(value));
                } else {
                    builder.append("   ");
                    ascii.append(" ");
                }
                if (i == 7) builder.append(" ");
            }
            builder.append(" |");
            builder.append(ascii);
            builder.append("|");
            builder.append(System.lineSeparator());
        }
        return builder.toString();
    }

    private char toPrintableAscii(int value) {
        if (value >= 32 && value <= 126) return (char) value;
        return '.';
    }
}