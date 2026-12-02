package com.tracix.model;

public class WifiInfo {
    private final boolean connected;
    private final String ssid;
    private final String bssid;
    private final String band;
    private final int channel;
    private final int signalPercent;
    private final int rssiDbm;
    private final String radioType;
    private final String authentication;
    private final String cipher;
    private final double rxRateMbps;
    private final double txRateMbps;
    private final String adapterDescription;

    public WifiInfo(boolean connected, String ssid, String bssid, String band, int channel,
                    int signalPercent, int rssiDbm, String radioType, String authentication,
                    String cipher, double rxRateMbps, double txRateMbps, String adapterDescription) {
        this.connected = connected;
        this.ssid = ssid != null ? ssid : "Disconnected";
        this.bssid = bssid != null ? bssid : "-";
        this.band = band != null ? band : "N/A";
        this.channel = channel;
        this.signalPercent = signalPercent;
        this.rssiDbm = rssiDbm;
        this.radioType = radioType != null ? radioType : "802.11";
        this.authentication = authentication != null ? authentication : "Unknown";
        this.cipher = cipher != null ? cipher : "Unknown";
        this.rxRateMbps = rxRateMbps;
        this.txRateMbps = txRateMbps;
        this.adapterDescription = adapterDescription != null ? adapterDescription : "Wi-Fi Adapter";
    }

    public static WifiInfo disconnected() {
        return new WifiInfo(false, "No Wi-Fi", "-", "N/A", 0, 0, -100, "-", "-", "-", 0, 0, "No Wi-Fi Adapter");
    }

    public boolean isConnected() { return connected; }
    public String getSsid() { return ssid; }
    public String getBssid() { return bssid; }
    public String getBand() { return band; }
    public int getChannel() { return channel; }
    public int getSignalPercent() { return signalPercent; }
    public int getRssiDbm() { return rssiDbm; }
    public String getRadioType() { return radioType; }
    public String getAuthentication() { return authentication; }
    public String getCipher() { return cipher; }
    public double getRxRateMbps() { return rxRateMbps; }
    public double getTxRateMbps() { return txRateMbps; }
    public String getAdapterDescription() { return adapterDescription; }

    public String getSummary() {
        if (!connected) return "Wi-Fi: Disconnected";
        return String.format("%s (%s · %d%%)", ssid, band, signalPercent);
    }
}
