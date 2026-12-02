package com.tracix.model;

import javafx.beans.property.DoubleProperty;
import javafx.beans.property.IntegerProperty;
import javafx.beans.property.SimpleDoubleProperty;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;

public class InterfaceInfo {
    private final String displayName;
    private final String adapterDescription;
    private final String pcapName;
    private final String ip;
    private final String ipv6;
    private final boolean isUp;
    private final int linkSpeedMbps;
    private final String macAddress;
    private final int mtu;
    private final boolean isVirtual;

    private final DoubleProperty downMbps = new SimpleDoubleProperty(0);
    private final DoubleProperty upMbps = new SimpleDoubleProperty(0);
    private final DoubleProperty avgDownMbps = new SimpleDoubleProperty(0);
    private final DoubleProperty avgUpMbps = new SimpleDoubleProperty(0);
    private final DoubleProperty peakDownMbps = new SimpleDoubleProperty(0);
    private final DoubleProperty peakUpMbps = new SimpleDoubleProperty(0);
    private final IntegerProperty packetsPerSecond = new SimpleIntegerProperty(0);
    private final ObservableList<Double> trafficHistory = FXCollections.observableArrayList();
    private final javafx.beans.property.StringProperty statusMessage = new javafx.beans.property.SimpleStringProperty(null);

    public enum InterfaceCategory {
        WIFI("Wi-Fi", "WI-FI"),
        ETHERNET("Ethernet", "ETHERNET"),
        VIRTUAL("Virtual", "VIRTUAL"),
        VPN("VPN", "VPN"),
        LOOPBACK("Loopback", "LOOPBACK"),
        OTHER("Other", "OTHER");

        private final String label;
        private final String badge;

        InterfaceCategory(String label, String badge) {
            this.label = label;
            this.badge = badge;
        }

        public String getLabel() { return label; }
        public String getBadge() { return badge; }
    }

    private final InterfaceCategory category;
    private boolean isRecommended = false;
    private boolean isActiveRoute = false;

    public InterfaceInfo(String displayName, String adapterDescription, String pcapName, String ip, String ipv6, boolean isUp, int linkSpeedMbps, String macAddress, int mtu, boolean isVirtual, InterfaceCategory category) {
        this.displayName = displayName;
        this.adapterDescription = adapterDescription != null && !adapterDescription.isBlank() ? adapterDescription : displayName;
        this.pcapName = pcapName;
        this.ip = ip != null ? ip : "-";
        this.ipv6 = ipv6 != null ? ipv6 : "-";
        this.isUp = isUp;
        this.linkSpeedMbps = linkSpeedMbps;
        this.macAddress = macAddress != null ? macAddress : "-";
        this.mtu = mtu;
        this.isVirtual = isVirtual;
        this.category = category != null ? category : InterfaceCategory.OTHER;
    }

    public InterfaceInfo(String displayName, String adapterDescription, String pcapName, String ip, String ipv6, boolean isUp, int linkSpeedMbps, String macAddress, int mtu, boolean isVirtual) {
        this(displayName, adapterDescription, pcapName, ip, ipv6, isUp, linkSpeedMbps, macAddress, mtu, isVirtual, InterfaceCategory.OTHER);
    }

    public InterfaceInfo(String displayName, String pcapName, String ip, boolean isUp, int linkSpeedMbps, String macAddress, int mtu, boolean isVirtual) {
        this(displayName, displayName, pcapName, ip, "-", isUp, linkSpeedMbps, macAddress, mtu, isVirtual, InterfaceCategory.OTHER);
    }

    public String getDisplayName() { return displayName; }
    public String getAdapterDescription() { return adapterDescription; }
    public String getPcapName() { return pcapName; }
    public String getIp() { return ip; }
    public String getIpv6() { return ipv6; }
    public boolean isUp() { return isUp; }
    public int getLinkSpeedMbps() { return linkSpeedMbps; }
    public String getMacAddress() { return macAddress; }
    public int getMtu() { return mtu; }
    public boolean isVirtual() { return isVirtual; }

    public double getDownMbps() { return downMbps.get(); }
    public DoubleProperty downMbpsProperty() { return downMbps; }
    public void setDownMbps(double value) { downMbps.set(value); }

    public double getUpMbps() { return upMbps.get(); }
    public DoubleProperty upMbpsProperty() { return upMbps; }
    public void setUpMbps(double value) { upMbps.set(value); }

    public double getAvgDownMbps() { return avgDownMbps.get(); }
    public DoubleProperty avgDownMbpsProperty() { return avgDownMbps; }
    public void setAvgDownMbps(double value) { avgDownMbps.set(value); }

    public double getAvgUpMbps() { return avgUpMbps.get(); }
    public DoubleProperty avgUpMbpsProperty() { return avgUpMbps; }
    public void setAvgUpMbps(double value) { avgUpMbps.set(value); }

    public double getPeakDownMbps() { return peakDownMbps.get(); }
    public DoubleProperty peakDownMbpsProperty() { return peakDownMbps; }
    public void setPeakDownMbps(double value) { peakDownMbps.set(value); }

    public double getPeakUpMbps() { return peakUpMbps.get(); }
    public DoubleProperty peakUpMbpsProperty() { return peakUpMbps; }
    public void setPeakUpMbps(double value) { peakUpMbps.set(value); }

    public int getPacketsPerSecond() { return packetsPerSecond.get(); }
    public IntegerProperty packetsPerSecondProperty() { return packetsPerSecond; }
    public void setPacketsPerSecond(int value) { packetsPerSecond.set(value); }

    public ObservableList<Double> getTrafficHistory() { return trafficHistory; }
    public String getStatusMessage() { return statusMessage.get(); }
    public javafx.beans.property.StringProperty statusMessageProperty() { return statusMessage; }
    public void setStatusMessage(String msg) { statusMessage.set(msg); }

    public InterfaceCategory getCategory() { return category; }
    public boolean isRecommended() { return isRecommended; }
    public void setRecommended(boolean recommended) { this.isRecommended = recommended; }
    public boolean isActiveRoute() { return isActiveRoute; }
    public void setActiveRoute(boolean activeRoute) { this.isActiveRoute = activeRoute; }

    public boolean matchesDevice(org.pcap4j.core.PcapNetworkInterface dev) {
        if (dev == null) return false;
        // 1. Direct device pcap name match (\Device\NPF_{GUID})
        if (pcapName != null && pcapName.equalsIgnoreCase(dev.getName())) {
            return true;
        }
        // 2. Exact description match
        if (dev.getDescription() != null && !dev.getDescription().isBlank()) {
            if (dev.getDescription().equalsIgnoreCase(adapterDescription) || dev.getDescription().equalsIgnoreCase(displayName)) {
                return true;
            }
        }
        // 3. MAC address match
        if (macAddress != null && !macAddress.equals("-") && !macAddress.equals("N/A") && dev.getLinkLayerAddresses() != null) {
            for (org.pcap4j.util.LinkLayerAddress lla : dev.getLinkLayerAddresses()) {
                if (lla != null && lla.toString().equalsIgnoreCase(macAddress)) {
                    return true;
                }
            }
        }
        // 4. IP address match
        if (ip != null && !ip.equals("-") && dev.getAddresses() != null) {
            for (org.pcap4j.core.PcapAddress addr : dev.getAddresses()) {
                if (addr.getAddress() != null && addr.getAddress().getHostAddress().equalsIgnoreCase(ip)) {
                    return true;
                }
            }
        }
        return false;
    }

    public boolean matchesIdentifier(String identifier) {
        if (identifier == null || identifier.isBlank()) return false;
        String id = identifier.trim();
        return id.equalsIgnoreCase(pcapName)
                || id.equalsIgnoreCase(displayName)
                || id.equalsIgnoreCase(adapterDescription)
                || id.equalsIgnoreCase(ip)
                || id.equalsIgnoreCase(macAddress);
    }
}