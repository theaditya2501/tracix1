package com.tracix.service;

import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.Packet;

import java.util.List;

public class CaptureService {

    private volatile boolean capturing = false;
    private volatile boolean paused = false;
    private PcapHandle handle;
    private Thread captureThread;

    public synchronized boolean startCapture(String selectedInterface,
                                             PacketListener listener) {

        if (capturing) {
            System.out.println("Capture is already running.");
            return false;
        }

        capturing = true;
        paused = false;

        captureThread = new Thread(() -> {

            try {

                List<PcapNetworkInterface> devices = Pcaps.findAllDevs();

                PcapNetworkInterface selectedDevice = null;

                for (PcapNetworkInterface device : devices) {

                    String name = device.getDescription();

                    if (name == null || name.isBlank()) {
                        name = device.getName();
                    }

                    if (name.equals(selectedInterface)) {
                        selectedDevice = device;
                        break;
                    }
                }

                if (selectedDevice == null) {
                    System.out.println("Interface not found.");
                    capturing = false;
                    return;
                }

                handle = selectedDevice.openLive(
                        65536,
                        PcapNetworkInterface.PromiscuousMode.NONPROMISCUOUS,
                        50
                );

                System.out.println("Capture Started: " + selectedInterface);

                while (capturing) {

                    Packet packet = handle.getNextPacket();

                    if (packet != null && !paused) {
                        listener.onPacketCaptured(packet);
                    }

                }

            } catch (Exception e) {
                e.printStackTrace();
            } finally {
                closeHandle();
                capturing = false;
                captureThread = null;
            }

        });

        captureThread.setDaemon(true);
        captureThread.start();

        return true;
    }

    public synchronized void stopCapture() {

        capturing = false;
        paused = false;

        if (captureThread != null) {
            captureThread.interrupt();
        }
    }

    public void pauseCapture() {
        paused = true;
    }

    public void resumeCapture() {
        paused = false;
    }

    public boolean isCapturing() {
        return capturing;
    }

    public boolean isPaused() {
        return paused;
    }

    private void closeHandle() {

        if (handle != null && handle.isOpen()) {
            handle.close();
        }

        handle = null;
    }
}
