package com.tracix.analytics;

import com.tracix.analytics.app.AppInfo;
import java.time.Instant;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

public class HostStat {
    private static final int MAX_IDENTITY_EVIDENCE = 100;
    private final String ip;
    private long uploadBytes;
    private long downloadBytes;
    private int packetCount;
    private int connectionCount;

    // Track protocol usage for this specific host
    private final Map<String, Long> protocolBytes = new ConcurrentHashMap<>();

    // Application Analysis tracking
    private final Map<String, Long> applicationBytes = new ConcurrentHashMap<>();
    private final Map<String, AppInfo> detectedApplications = new ConcurrentHashMap<>();

    // Device Identification fields
    private volatile String operatingSystem = "OS identification unavailable";
    private volatile int osConfidence = 0; // Legacy 0..3 level
    private volatile int osConfidencePercent = 0; // Item 3: 0..100% granular score
    private final List<String> osEvidence = new CopyOnWriteArrayList<>(); // Item 3: Evidence list

    private volatile String osDetails = "Awaiting traffic for passive TCP/IP stack fingerprinting";
    private volatile String detectionMethod = "Passive Traffic Inspection";
    private volatile String tcpFingerprint = "-";
    private volatile String tlsFingerprint = "-"; // Item 22: JA3
    private volatile String clientFamily = "Unknown"; // Item 22: Client family
    private volatile String hostname = "-";
    private volatile String hostnameSource = "Not advertised";
    private volatile int hostnameConfidence = 0;
    private volatile String customName = "-";
    private volatile boolean defaultGateway;
    private volatile String macAddress = "-";
    private volatile String vendor = "Unknown";
    private volatile String deviceType = "Generic Device";
    private volatile int deviceTypeSpecificity = 0;
    private volatile String deviceBrand = "-";
    private volatile String deviceModel = "-";
    private final Set<String> observedAddresses = ConcurrentHashMap.newKeySet();

    // Item 26: Discovery and Lifecycle state
    private volatile long firstSeenMillis;
    private volatile long lastSeenMillis;
    private volatile boolean isNewDevice = true;

    // Observed active network services / ports for this device
    private final Set<String> observedServices = ConcurrentHashMap.newKeySet();

    public HostStat(String ip) {
        this(ip, System.currentTimeMillis());
    }

    public HostStat(String ip, long firstSeenMillis) {
        this.ip = ip;
        this.uploadBytes = 0;
        this.downloadBytes = 0;
        this.packetCount = 0;
        this.connectionCount = 0;
        this.firstSeenMillis = firstSeenMillis;
        this.lastSeenMillis = firstSeenMillis;
        this.observedAddresses.add(ip);
    }

    public synchronized void addUpload(long bytes, String protocol) {
        addUpload(bytes, protocol, System.currentTimeMillis());
    }

    public synchronized void addUpload(long bytes, String protocol, long timestampMillis) {
        this.uploadBytes += bytes;
        this.packetCount++;
        this.lastSeenMillis = Math.max(this.lastSeenMillis, timestampMillis);
        protocolBytes.merge(protocol, bytes, Long::sum);
    }

    public synchronized void addDownload(long bytes, String protocol) {
        addDownload(bytes, protocol, System.currentTimeMillis());
    }

    public synchronized void addDownload(long bytes, String protocol, long timestampMillis) {
        this.downloadBytes += bytes;
        this.packetCount++;
        this.lastSeenMillis = Math.max(this.lastSeenMillis, timestampMillis);
        protocolBytes.merge(protocol, bytes, Long::sum);
    }

    public synchronized void incrementConnections() {
        this.connectionCount++;
        this.lastSeenMillis = System.currentTimeMillis();
    }

    public synchronized void setConnectionCount(int count) {
        this.connectionCount = count;
    }

    public synchronized void setOperatingSystem(String os, int confidence, String details, String method) {
        if (os == null || os.trim().isEmpty()) return;
        String normalizedOs = os.toLowerCase(Locale.ROOT);
        if (defaultGateway && !normalizedOs.contains("gateway") && !normalizedOs.contains("router")) return;
        // Higher or equal confidence updates the OS; lower confidence does not overwrite a stronger match
        if (confidence >= this.osConfidence || this.operatingSystem.equals("Detecting...")) {
            this.operatingSystem = os;
            this.osConfidence = confidence;
            if (details != null && !details.isEmpty()) this.osDetails = details;
            if (method != null && !method.isEmpty()) this.detectionMethod = method;

            int computedPercent = switch (confidence) {
                case 3 -> 95;
                case 2 -> 82;
                case 1 -> 65;
                default -> 30;
            };
            if (computedPercent > this.osConfidencePercent) {
                this.osConfidencePercent = computedPercent;
            }
        }
    }

    public void setOperatingSystem(String os, int confidence) {
        setOperatingSystem(os, confidence, null, null);
    }

    public void setOperatingSystem(String os) {
        setOperatingSystem(os, 1, null, null);
    }

    public synchronized void setOsConfidencePercent(int percent) {
        int bounded = Math.min(100, Math.max(0, percent));
        // New weak observations must not downgrade stronger evidence already collected.
        if (bounded > this.osConfidencePercent) this.osConfidencePercent = bounded;
    }

    public void addOsEvidence(String evidence) {
        if (evidence != null && !evidence.isBlank()) {
            if (osEvidence.size() < MAX_IDENTITY_EVIDENCE && !osEvidence.contains(evidence)) {
                osEvidence.add(evidence);
            }
        }
    }

    public List<String> getOsEvidence() {
        return Collections.unmodifiableList(osEvidence);
    }

    public void setOsDetails(String details) {
        if (details != null && !details.isEmpty()) {
            this.osDetails = details;
        }
    }

    public void setDetectionMethod(String method) {
        if (method != null && !method.isEmpty()) {
            this.detectionMethod = method;
        }
    }

    public void setTcpFingerprint(String tcpFingerprint) {
        if (tcpFingerprint != null && !tcpFingerprint.isEmpty()) {
            this.tcpFingerprint = tcpFingerprint;
        }
    }

    public void setTlsFingerprint(String tlsFingerprint) {
        if (tlsFingerprint != null && !tlsFingerprint.isEmpty()) {
            this.tlsFingerprint = tlsFingerprint;
        }
    }

    public void setClientFamily(String clientFamily) {
        if (clientFamily != null && !clientFamily.isEmpty()) {
            this.clientFamily = clientFamily;
        }
    }

    public void addObservedService(String service) {
        if (service != null && !service.isEmpty()) {
            this.observedServices.add(service);
        }
    }

    public void setHostname(String hostname) {
        setHostname(hostname, "Observed network name", 50);
    }

    public synchronized void setHostname(String hostname, String source, int confidence) {
        if (hostname == null) return;
        String h = hostname.trim();
        if (!isUsableHostname(h) || h.equalsIgnoreCase(this.ip)) return;
        if (defaultGateway && !looksLikeInfrastructureName(h)) return;
        if (confidence < this.hostnameConfidence) return;
        this.hostname = h;
        this.hostnameSource = source == null || source.isBlank() ? "Observed network name" : source;
        this.hostnameConfidence = Math.max(0, Math.min(100, confidence));
    }

    private static boolean looksLikeInfrastructureName(String value) {
        String name = value == null ? "" : value.toLowerCase(Locale.ROOT);
        return name.contains("router") || name.contains("gateway") || name.contains("fritz") ||
                name.contains("openwrt") || name.contains("dd-wrt") || name.contains("access-point") ||
                name.equals("home") || name.startsWith("router-") || name.startsWith("gateway-");
    }

    public synchronized void markAsDefaultGateway() {
        this.defaultGateway = true;
        if (!looksLikeInfrastructureName(this.hostname)) {
            this.hostname = "-";
            this.hostnameSource = "Protected gateway identity";
            this.hostnameConfidence = 100;
        }
        this.deviceType = "Network Gateway / Router";
        this.deviceTypeSpecificity = 100;
        this.operatingSystem = "Network Gateway / Router";
        this.osConfidence = 3;
        this.osConfidencePercent = 100;
        this.osDetails = "Address matches the operating system default IPv4 route";
        this.detectionMethod = "System Default Route";
        addOsEvidence("• Confirmed as the operating system default gateway");
    }

    public boolean isDefaultGateway() { return defaultGateway; }

    /** Removes route-derived identity when the selected capture route changes. */
    public synchronized void clearDefaultGateway() {
        if (!defaultGateway) return;
        defaultGateway = false;
        deviceType = "Generic Device";
        deviceTypeSpecificity = 0;
        operatingSystem = "OS identification unavailable";
        osConfidence = 0;
        osConfidencePercent = 0;
        osDetails = "Awaiting traffic for passive TCP/IP stack fingerprinting";
        detectionMethod = "Passive Traffic Inspection";
        if ("Protected gateway identity".equals(hostnameSource)) {
            hostnameSource = "Not advertised";
            hostnameConfidence = 0;
        }
    }

    public synchronized void setCustomName(String value) {
        String name = value == null ? "" : value.trim();
        this.customName = name.isEmpty() ? "-" : name.substring(0, Math.min(80, name.length()));
    }

    /** Reject DNS/NetBIOS control tokens and addresses before they reach device intelligence. */
    public static boolean isUsableHostname(String value) {
        if (value == null) return false;
        String h = value.trim();
        if (h.isEmpty() || h.length() > 255 || h.equals("-") || h.equals("*") || h.startsWith("_")) return false;

        String normalized = h.toLowerCase(Locale.ROOT);
        if (normalized.equals("unknown") || normalized.equals("none") || normalized.equals("null") ||
                normalized.equals("n/a") || normalized.equals("localhost")) return false;

        if (h.matches("^\\d{1,3}(?:\\.\\d{1,3}){3}$")) return false;
        if (h.contains(":") && h.matches("^[0-9a-fA-F:%]+$")) return false;
        if (h.matches("^\\d+$") || h.chars().anyMatch(Character::isISOControl)) return false;

        return h.codePoints().anyMatch(Character::isLetter);
    }

    public void setMacAddress(String macAddress) {
        if (macAddress != null && !macAddress.trim().isEmpty()) {
            this.macAddress = macAddress.trim().toUpperCase(Locale.ROOT);
        }
    }

    public void setVendor(String vendor) {
        if (vendor != null && !vendor.trim().isEmpty() && !vendor.equalsIgnoreCase("Unknown")) {
            this.vendor = vendor.trim();
        }
    }

    public synchronized void setDeviceType(String deviceType) {
        if (deviceType != null && !deviceType.trim().isEmpty()) {
            if (defaultGateway && !deviceType.toLowerCase(Locale.ROOT).matches(".*(gateway|router).*")) return;
            String candidate = deviceType.trim();
            int candidateSpecificity = deviceTypeSpecificity(candidate);
            if (candidateSpecificity < this.deviceTypeSpecificity) return;
            this.deviceType = candidate;
            this.deviceTypeSpecificity = candidateSpecificity;
        }
    }

    private static int deviceTypeSpecificity(String value) {
        String type = value.toLowerCase(Locale.ROOT);
        if (type.contains("this computer") || type.contains("gateway") || type.contains("router")) return 100;
        if (type.contains("camera") || type.contains("iphone") || type.contains("ipad") ||
                type.contains("android") || type.contains("chromebook") || type.contains("single board")) return 90;
        if (type.contains("smartphone") || type.contains("mobile") || type.contains("tablet") ||
                type.contains("workstation") || type.contains("desktop") || type.contains("laptop") ||
                type.contains("smart media") || type.contains("iot") || type.contains("virtual machine")) return 75;
        if (type.contains("apple") || type.contains("linux") || type.contains("network infrastructure") ||
                type.contains("access point") || type.contains("network device")) return 55;
        if (type.contains("private mac") || type.contains("wi-fi")) return 35;
        if (type.contains("generic")) return 0;
        return 45;
    }

    public void setNewDevice(boolean isNew) {
        this.isNewDevice = isNew;
    }

    public boolean isNewDevice() {
        // Automatically age out of new device state after 3 minutes
        if (isNewDevice && (System.currentTimeMillis() - firstSeenMillis > 180_000)) {
            isNewDevice = false;
        }
        return isNewDevice;
    }

    public boolean isActiveNow() {
        return (System.currentTimeMillis() - lastSeenMillis) < 30_000;
    }

    public long getFirstSeenMillis() { return firstSeenMillis; }
    public long getLastSeenMillis() { return lastSeenMillis; }

    public String getFirstSeenString() {
        return LocalTime.ofInstant(Instant.ofEpochMilli(firstSeenMillis), ZoneId.systemDefault())
                .format(DateTimeFormatter.ofPattern("HH:mm:ss"));
    }

    public String getLastSeenString() {
        return LocalTime.ofInstant(Instant.ofEpochMilli(lastSeenMillis), ZoneId.systemDefault())
                .format(DateTimeFormatter.ofPattern("HH:mm:ss"));
    }

    public boolean isConfirmed() {
        return uploadBytes > 0 || (macAddress != null && !macAddress.equals("-") && !macAddress.isEmpty()) || osConfidencePercent > 0;
    }

    public String getConfidenceString() {
        if (osConfidence >= 3 || osConfidencePercent >= 90) return "Strong direct evidence";
        if (osConfidence >= 2 || osConfidencePercent >= 75) return "Corroborated evidence";
        if (osConfidence >= 1 || osConfidencePercent > 0) return "Limited heuristic evidence";
        if (downloadBytes > 0 && uploadBytes == 0 && (macAddress == null || macAddress.equals("-") || macAddress.isEmpty())) {
            return "Unconfirmed Target";
        }
        return "Awaiting telemetry";
    }

    public String getActiveServicesSummary() {
        if (observedServices.isEmpty()) return "None observed yet";
        return String.join(", ", observedServices);
    }

    public String getIp() { return ip; }
    public synchronized long getUploadBytes() { return uploadBytes; }
    public synchronized long getDownloadBytes() { return downloadBytes; }
    public synchronized long getTotalBytes() { return uploadBytes + downloadBytes; }
    public synchronized int getPacketCount() { return packetCount; }
    public synchronized int getConnectionCount() { return connectionCount; }
    public Map<String, Long> getProtocolBytes() { return protocolBytes; }

    public String getOperatingSystem() { return operatingSystem; }
    public int getOsConfidence() { return osConfidence; }
    public int getOsConfidencePercent() { return osConfidencePercent; }
    public String getOsDetails() { return osDetails; }
    public String getDetectionMethod() { return detectionMethod; }
    public String getTcpFingerprint() { return tcpFingerprint; }
    public String getTlsFingerprint() { return tlsFingerprint; }
    public String getClientFamily() { return clientFamily; }
    public Set<String> getObservedServices() { return Collections.unmodifiableSet(observedServices); }
    public String getHostname() { return hostname; }
    public String getHostnameSource() { return hostnameSource; }
    public int getHostnameConfidence() { return hostnameConfidence; }
    public String getCustomName() { return customName; }
    public String getMacAddress() { return macAddress; }
    public String getVendor() { return vendor; }
    public String getDeviceType() { return deviceType; }
    public String getDeviceBrand() { return deviceBrand; }
    public synchronized void setDeviceBrand(String brand) {
        if (brand != null && !brand.isBlank()) this.deviceBrand = brand;
    }
    public String getDeviceModel() { return deviceModel; }
    public synchronized void setDeviceModel(String model) {
        if (model != null && !model.isBlank()) this.deviceModel = model;
    }

    public void addObservedAddress(String address) {
        if (address != null && !address.isBlank() && !"-".equals(address)) {
            observedAddresses.add(address);
        }
    }

    public Set<String> getObservedAddresses() {
        return Collections.unmodifiableSet(observedAddresses);
    }

    /**
     * Absorbs telemetry collected under another address belonging to this same
     * physical device. HostManager calls this once when a shared MAC address
     * proves that IPv4/IPv6 records represent one endpoint.
     */
    public synchronized void mergeFrom(HostStat other) {
        if (other == null || other == this) return;

        this.uploadBytes += other.getUploadBytes();
        this.downloadBytes += other.getDownloadBytes();
        this.packetCount += other.getPacketCount();
        this.connectionCount = Math.max(this.connectionCount, other.getConnectionCount());
        this.firstSeenMillis = Math.min(this.firstSeenMillis, other.getFirstSeenMillis());
        this.lastSeenMillis = Math.max(this.lastSeenMillis, other.getLastSeenMillis());
        this.isNewDevice = this.isNewDevice || other.isNewDevice;

        other.protocolBytes.forEach((key, value) -> this.protocolBytes.merge(key, value, Long::sum));
        other.applicationBytes.forEach((key, value) -> this.applicationBytes.merge(key, value, Long::sum));
        this.detectedApplications.putAll(other.detectedApplications);
        this.observedAddresses.addAll(other.observedAddresses);
        this.observedAddresses.add(other.getIp());
        this.observedServices.addAll(other.observedServices);
        for (String evidence : other.osEvidence) addOsEvidence(evidence);

        if (other.osConfidencePercent > this.osConfidencePercent ||
                (other.osConfidencePercent == this.osConfidencePercent && other.osConfidence > this.osConfidence)) {
            this.operatingSystem = other.operatingSystem;
            this.osConfidence = other.osConfidence;
            this.osConfidencePercent = other.osConfidencePercent;
            this.osDetails = other.osDetails;
            this.detectionMethod = other.detectionMethod;
            this.deviceType = other.deviceType;
            this.deviceTypeSpecificity = other.deviceTypeSpecificity;
        } else if ((this.deviceType == null || "Generic Device".equals(this.deviceType)) &&
                other.deviceType != null && !"Generic Device".equals(other.deviceType)) {
            setDeviceType(other.deviceType);
        }

        if (other.hostnameConfidence > this.hostnameConfidence ||
                (!this.hasMeaningfulHostname() && other.hasMeaningfulHostname())) {
            this.hostname = other.hostname;
            this.hostnameSource = other.hostnameSource;
            this.hostnameConfidence = other.hostnameConfidence;
        }
        if ("-".equals(this.customName) && !"-".equals(other.customName)) this.customName = other.customName;
        if (other.defaultGateway) markAsDefaultGateway();
        if ("-".equals(this.macAddress) && !"-".equals(other.macAddress)) this.macAddress = other.macAddress;
        if (("Unknown".equals(this.vendor) || this.vendor.startsWith("Generic")) &&
                !"Unknown".equals(other.vendor) && !other.vendor.startsWith("Generic")) this.vendor = other.vendor;
        if ("-".equals(this.deviceBrand) && !"-".equals(other.deviceBrand)) this.deviceBrand = other.deviceBrand;
        if ("-".equals(this.deviceModel) && !"-".equals(other.deviceModel)) this.deviceModel = other.deviceModel;
        if ("-".equals(this.tcpFingerprint) && !"-".equals(other.tcpFingerprint)) this.tcpFingerprint = other.tcpFingerprint;
        if ("-".equals(this.tlsFingerprint) && !"-".equals(other.tlsFingerprint)) this.tlsFingerprint = other.tlsFingerprint;
        if ("Unknown".equals(this.clientFamily) && !"Unknown".equals(other.clientFamily)) this.clientFamily = other.clientFamily;
        if (this.defaultGateway) markAsDefaultGateway();
    }

    public String getAddressSummary() {
        return observedAddresses.stream()
                .sorted(Comparator.comparing((String value) -> value.contains(":")))
                .collect(java.util.stream.Collectors.joining(", "));
    }

    /** True when a hostname contains useful user/vendor identity rather than a generated MAC label. */
    public boolean hasMeaningfulHostname() {
        if (!isUsableHostname(hostname)) return false;
        String normalized = hostname.toLowerCase(Locale.ROOT);
        return !normalized.matches("^(mac|device|host|unknown)[-_]?[0-9a-f]{4,12}(\\.local)?$") &&
                !normalized.matches("^android[-_][0-9a-f]{6,}$");
    }

    /** Best human-readable identity supported by currently observed evidence. */
    public String getBestDisplayName() {
        if (!"-".equals(customName)) return customName;
        if (defaultGateway) {
            if (!deviceModel.equals("-") && !deviceBrand.equals("-")) return deviceBrand + " " + deviceModel + " (Gateway)";
            if (!deviceBrand.equals("-")) return deviceBrand + " Gateway";
            return "Network Gateway";
        }
        if (!deviceModel.equals("-") && !deviceBrand.equals("-")) {
            return deviceModel.toLowerCase(Locale.ROOT).contains(deviceBrand.toLowerCase(Locale.ROOT))
                    ? deviceModel : deviceBrand + " " + deviceModel;
        }
        if (!deviceModel.equals("-")) return deviceModel;
        if (hasMeaningfulHostname()) return hostname.replace(".local", "");
        if (!deviceBrand.equals("-")) return deviceBrand + " " + friendlyDeviceType();
        if (!vendor.equals("Unknown") && !vendor.startsWith("Generic") && !vendor.contains("Randomized")) {
            return vendor + " " + friendlyDeviceType();
        }
        return "Unidentified " + friendlyDeviceType().toLowerCase(Locale.ROOT);
    }

    public String getIdentitySummary() {
        List<String> parts = new ArrayList<>();
        if (!"-".equals(customName)) parts.add("Label: " + customName);
        if (defaultGateway) parts.add("Role: Default Gateway");
        if (hasMeaningfulHostname()) parts.add("Name: " + hostname.replace(".local", ""));
        if (!deviceModel.equals("-")) parts.add("Model: " + deviceModel);
        if (!deviceBrand.equals("-")) parts.add("Brand: " + deviceBrand);
        if (!macAddress.equals("-")) parts.add("MAC: " + macAddress);
        return parts.isEmpty() ? "Identity not advertised" : String.join("  |  ", parts);
    }

    private String friendlyDeviceType() {
        if (deviceType == null || deviceType.isBlank() || "Generic Device".equals(deviceType)) return "device";
        return deviceType;
    }
    public boolean isMobileDevice() {
        String dt = deviceType.toLowerCase(Locale.ROOT);
        String b = deviceBrand.toLowerCase(Locale.ROOT);
        return dt.contains("smartphone") || dt.contains("mobile") || dt.contains("iphone") || dt.contains("ipad") ||
               dt.contains("tablet") || b.contains("samsung") || b.contains("xiaomi") || b.contains("apple") ||
               b.contains("oneplus") || b.contains("oppo") || b.contains("vivo") || b.contains("realme") ||
               b.contains("motorola") || b.contains("google");
    }

    public String getDeviceGlyph() {
        String dt = deviceType.toLowerCase(Locale.ROOT);
        String os = operatingSystem.toLowerCase(Locale.ROOT);
        String v = vendor.toLowerCase(Locale.ROOT);
        String b = deviceBrand.toLowerCase(Locale.ROOT);

        if (dt.contains("camera") || os.contains("camera") || v.contains("hikvision") || v.contains("dahua") || v.contains("tapo") || v.contains("wyze") || v.contains("reolink")) {
            return "📷";
        }
        if (b.contains("apple") || os.contains("ios") || dt.contains("iphone") || hostname.toLowerCase(Locale.ROOT).contains("iphone")) {
            return "🍎";
        }
        if (isMobileDevice() || dt.contains("android") || os.contains("android")) {
            return "📱";
        }
        if (dt.contains("router") || dt.contains("network") || dt.contains("gateway") || v.contains("cisco") || v.contains("tp-link") || v.contains("netgear")) {
            return "🌐";
        }
        if (dt.contains("iot") || dt.contains("appliance") || v.contains("espressif") || v.contains("tuya")) {
            return "⚡";
        }
        if (dt.contains("laptop") || dt.contains("desktop") || dt.contains("workstation") || dt.contains("pc") || os.contains("windows") || os.contains("linux") || os.contains("macos")) {
            return "💻";
        }
        return "🖥️";
    }

    public String getFullDeviceName() {
        return getBestDisplayName();
    }

    public void recordApplicationTraffic(AppInfo app, long bytes) {
        if (app == null) return;
        detectedApplications.put(app.getName(), app);
        applicationBytes.merge(app.getName(), bytes, Long::sum);
    }

    public Map<String, Long> getApplicationBytes() {
        return Collections.unmodifiableMap(applicationBytes);
    }

    public Collection<AppInfo> getDetectedApplications() {
        return Collections.unmodifiableCollection(detectedApplications.values());
    }

    public AppInfo getTopApplication() {
        return applicationBytes.entrySet().stream()
                .max(Map.Entry.comparingByValue())
                .map(entry -> detectedApplications.get(entry.getKey()))
                .orElse(null);
    }

    public String getTopApplicationSummary() {
        if (applicationBytes.isEmpty()) return "None observed yet";
        return applicationBytes.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .limit(3)
                .map(e -> e.getKey() + " (" + Connection.formatBytes(e.getValue()) + ")")
                .collect(java.util.stream.Collectors.joining(", "));
    }
}
