package com.tracix.controller;

import com.tracix.model.CapturedPacket;
import com.tracix.parser.PacketParser;
import com.tracix.service.CaptureService;
import com.tracix.service.NetworkService;
import com.tracix.service.PacketListener;
import com.tracix.statistics.StatisticsService;
import com.tracix.ui.StatusBarView;
import javafx.application.Platform;
import javafx.collections.ObservableList;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import org.pcap4j.packet.Packet;

import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.List;

public class DashboardController {

    private final NetworkService networkService = new NetworkService();
    private final CaptureService captureService = new CaptureService();
    private final StatisticsService statisticsService = new StatisticsService();

    private int packetCount = 0;
    private String activeInterface = "—";

    public void loadInterfaces(ListView<String> interfaceList) {

        interfaceList.getItems().clear();

        List<String> interfaces = networkService.getNetworkInterfaces();

        interfaceList.getItems().addAll(interfaces);
    }

    public void startCapture(
            ListView<String> interfaceList,
            Label packetLabel,
            Label tcpLabel,
            Label udpLabel,
            Label dnsLabel,
            Label arpLabel,
            Label toolbarStatusLabel,
            StatusBarView statusBar,
            Button startButton,
            Button stopButton,
            Button pauseButton,
            Button resumeButton,
            ObservableList<CapturedPacket> packetList
    ) {

        String selectedInterface =
                interfaceList.getSelectionModel().getSelectedItem();

        if (selectedInterface == null) {
            System.out.println("Please select a network interface first.");
            setCaptureState(toolbarStatusLabel, statusBar, "Select an interface", "#cc8800");
            return;
        }

        activeInterface = selectedInterface;

        boolean started = captureService.startCapture(selectedInterface, new PacketListener() {

            @Override
            public void onPacketCaptured(Packet packet) {

                packetCount++;

                String time = LocalTime.now()
                        .format(DateTimeFormatter.ofPattern("HH:mm:ss"));

                CapturedPacket capturedPacket = new CapturedPacket(
                        packetCount,
                        time,
                        PacketParser.getSource(packet),
                        PacketParser.getSourcePort(packet),
                        PacketParser.getDestination(packet),
                        PacketParser.getDestinationPort(packet),
                        PacketParser.getProtocol(packet),
                        PacketParser.getInfo(packet),
                        packet.length(),
                        packet
                );

                statisticsService.addPacket(capturedPacket);

                Platform.runLater(() -> {

                    updateStatLabels(
                            packetLabel,
                            tcpLabel,
                            udpLabel,
                            dnsLabel,
                            arpLabel
                    );

                    updateStatusBar(statusBar);

                    packetList.add(capturedPacket);

                });

            }

        });

        if (started) {
            setCaptureState(toolbarStatusLabel, statusBar, "Capturing", "#228822");
            setCaptureButtons(startButton, stopButton, pauseButton, resumeButton, true, false);
        } else {
            setCaptureState(toolbarStatusLabel, statusBar, "Capture already running", "#cc8800");
        }

    }

    public void stopCapture(
            Label toolbarStatusLabel,
            StatusBarView statusBar,
            Button startButton,
            Button stopButton,
            Button pauseButton,
            Button resumeButton
    ) {

        captureService.stopCapture();

        Platform.runLater(() -> {
            setCaptureState(toolbarStatusLabel, statusBar, "Ready", "#228822");
            setCaptureButtons(startButton, stopButton, pauseButton, resumeButton, false, false);
            updateStatusBar(statusBar);
        });
    }

    public void pauseCapture(
            Label toolbarStatusLabel,
            StatusBarView statusBar,
            Button pauseButton,
            Button resumeButton
    ) {

        if (!captureService.isCapturing() || captureService.isPaused()) {
            return;
        }

        captureService.pauseCapture();

        Platform.runLater(() -> {
            setCaptureState(toolbarStatusLabel, statusBar, "Paused", "#cc8800");
            pauseButton.setDisable(true);
            resumeButton.setDisable(false);
            updateStatusBar(statusBar);
        });
    }

    public void resumeCapture(
            Label toolbarStatusLabel,
            StatusBarView statusBar,
            Button pauseButton,
            Button resumeButton
    ) {

        if (!captureService.isCapturing() || !captureService.isPaused()) {
            return;
        }

        captureService.resumeCapture();

        Platform.runLater(() -> {
            setCaptureState(toolbarStatusLabel, statusBar, "Capturing", "#228822");
            pauseButton.setDisable(false);
            resumeButton.setDisable(true);
            updateStatusBar(statusBar);
        });
    }

    public void clearPackets(
            ObservableList<CapturedPacket> packetList,
            Label packetLabel,
            Label tcpLabel,
            Label udpLabel,
            Label dnsLabel,
            Label arpLabel,
            StatusBarView statusBar,
            Runnable clearSelectionViews
    ) {

        packetCount = 0;
        statisticsService.reset();
        packetList.clear();

        Platform.runLater(() -> {
            updateStatLabels(
                    packetLabel,
                    tcpLabel,
                    udpLabel,
                    dnsLabel,
                    arpLabel
            );
            updateStatusBar(statusBar);
            clearSelectionViews.run();
        });
    }

    public void refreshStatusBar(StatusBarView statusBar) {
        updateStatusBar(statusBar);
    }

    private void updateStatLabels(
            Label packetLabel,
            Label tcpLabel,
            Label udpLabel,
            Label dnsLabel,
            Label arpLabel
    ) {

        packetLabel.setText("Packets Captured : " + packetCount);
        tcpLabel.setText("TCP Packets : " + statisticsService.getTcpPackets());
        udpLabel.setText("UDP Packets : " + statisticsService.getUdpPackets());
        dnsLabel.setText("DNS Packets : " + statisticsService.getDnsPackets());
        arpLabel.setText("ARP Packets : " + statisticsService.getArpPackets());
    }

    private void updateStatusBar(StatusBarView statusBar) {

        statusBar.updateMetrics(
                activeInterface,
                statisticsService.getTotalPackets(),
                statisticsService.getPacketsPerSecond(),
                statisticsService.getBytesPerSecond(),
                statisticsService.getAveragePacketSize()
        );
    }

    private void setCaptureState(
            Label toolbarStatusLabel,
            StatusBarView statusBar,
            String state,
            String color
    ) {

        toolbarStatusLabel.setText("● " + state);
        toolbarStatusLabel.setStyle("-fx-text-fill:" + color + ";");
        statusBar.updateCaptureState(state, color);
    }

    private void setCaptureButtons(
            Button startButton,
            Button stopButton,
            Button pauseButton,
            Button resumeButton,
            boolean capturing,
            boolean paused
    ) {

        startButton.setDisable(capturing);
        stopButton.setDisable(!capturing);
        pauseButton.setDisable(!capturing || paused);
        resumeButton.setDisable(!capturing || !paused);
    }
}
