package com.tracix.service;

import com.tracix.model.WifiInfo;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicReference;

public class WifiService {
    private static final Logger logger = LoggerFactory.getLogger(WifiService.class);
    private static final long CACHE_TTL_MILLIS = 3000;

    private static final AtomicReference<WifiInfo> CACHED_INFO = new AtomicReference<>(WifiInfo.disconnected());
    private static volatile long lastFetchTime = 0;
    private static volatile boolean isFetching = false;

    public static WifiInfo getCurrentWifiInfo() {
        long now = System.currentTimeMillis();
        if (now - lastFetchTime > CACHE_TTL_MILLIS && !isFetching) {
            refreshAsync();
        }
        return CACHED_INFO.get();
    }

    public static synchronized void refreshAsync() {
        if (isFetching) return;
        isFetching = true;

        Thread pollerThread = new Thread(() -> {
            try {
                WifiInfo info = fetchLiveWindowsWifi();
                CACHED_INFO.set(info);
                lastFetchTime = System.currentTimeMillis();
            } catch (Exception e) {
                logger.debug("Could not fetch Wi-Fi information: {}", e.getMessage());
            } finally {
                isFetching = false;
            }
        }, "tracix-wifi-poller");
        pollerThread.setDaemon(true);
        pollerThread.start();
    }

    public static WifiInfo fetchLiveWindowsWifi() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (!os.contains("win")) {
            return WifiInfo.disconnected();
        }

        try {
            ProcessBuilder pb = new ProcessBuilder("netsh", "wlan", "show", "interfaces");
            pb.redirectErrorStream(true);
            Process process = pb.start();

            boolean connected = false;
            String ssid = null;
            String bssid = null;
            String band = "5 GHz";
            int channel = 0;
            int signal = 0;
            int rssi = -60;
            String radio = "802.11";
            String auth = "WPA2-Personal";
            String cipher = "CCMP";
            double rxRate = 0;
            double txRate = 0;
            String description = "Wi-Fi Network Adapter";

            try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String trimmed = line.trim();
                    if (trimmed.isEmpty()) continue;

                    int colon = trimmed.indexOf(':');
                    if (colon == -1) continue;

                    String key = trimmed.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                    String val = trimmed.substring(colon + 1).trim();

                    switch (key) {
                        case "state" -> {
                            if (val.equalsIgnoreCase("connected")) connected = true;
                        }
                        case "ssid" -> ssid = val;
                        case "ap bssid", "bssid" -> bssid = val;
                        case "band" -> band = val;
                        case "channel" -> {
                            try { channel = Integer.parseInt(val.replaceAll("[^0-9]", "")); } catch (Exception ignored) {}
                        }
                        case "signal" -> {
                            try { signal = Integer.parseInt(val.replace("%", "").trim()); } catch (Exception ignored) {}
                        }
                        case "rssi" -> {
                            try { rssi = Integer.parseInt(val.replaceAll("[^0-9\\-]", "")); } catch (Exception ignored) {}
                        }
                        case "radio type" -> radio = val;
                        case "authentication" -> auth = val;
                        case "cipher" -> cipher = val;
                        case "receive rate (mbps)" -> {
                            try { rxRate = Double.parseDouble(val.trim()); } catch (Exception ignored) {}
                        }
                        case "transmit rate (mbps)" -> {
                            try { txRate = Double.parseDouble(val.trim()); } catch (Exception ignored) {}
                        }
                        case "description" -> description = val;
                    }
                }
            }

            boolean completed = process.waitFor(3, java.util.concurrent.TimeUnit.SECONDS);
            if (!completed) {
                process.destroyForcibly();
                logger.debug("netsh wlan process timed out and was forcibly terminated");
                return WifiInfo.disconnected();
            }

            if (connected && ssid != null && !ssid.isEmpty()) {
                return new WifiInfo(true, ssid, bssid, band, channel, signal, rssi, radio, auth, cipher, rxRate, txRate, description);
            }
        } catch (Exception e) {
            logger.debug("Failed executing netsh wlan: {}", e.getMessage());
        }

        return WifiInfo.disconnected();
    }
}
