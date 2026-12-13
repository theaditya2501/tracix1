package com.tracix.analytics;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.concurrent.ConcurrentHashMap;
import java.util.prefs.Preferences;

/** Persistent operator labels used to associate privacy-preserving devices with people. */
public final class DeviceAliasStore {
    private static final Preferences PREFERENCES = Preferences.userRoot().node("com/tracix/device-aliases");
    private static final ConcurrentHashMap<String, String> CACHE = new ConcurrentHashMap<>();
    private static final String NO_ALIAS = "\u0000";

    private DeviceAliasStore() {}

    public static void apply(HostStat host) {
        if (host == null) return;
        String id = identity(host);
        String alias = CACHE.computeIfAbsent(id, key -> {
            String stored = read(key);
            return stored == null ? NO_ALIAS : stored;
        });
        if (!NO_ALIAS.equals(alias)) host.setCustomName(alias);
    }

    public static void save(HostStat host, String alias) {
        if (host == null) return;
        String value = alias == null ? "" : alias.trim();
        String primary = key(identity(host));
        if (value.isEmpty()) {
            PREFERENCES.remove(primary);
            CACHE.put(identity(host), NO_ALIAS);
            host.setCustomName("");
        } else {
            String bounded = value.substring(0, Math.min(80, value.length()));
            PREFERENCES.put(primary, bounded);
            CACHE.put(identity(host), bounded);
            host.setCustomName(bounded);
        }
    }

    /** Hex digits of a MAC, upper-cased (runs per packet, so no regex). */
    static String normalizeMac(String mac) {
        StringBuilder out = new StringBuilder(12);
        for (int i = 0; i < mac.length(); i++) {
            char c = mac.charAt(i);
            if (Character.digit(c, 16) >= 0) out.append(Character.toUpperCase(c));
        }
        return out.toString();
    }

    private static String identity(HostStat host) {
        String mac = host.getMacAddress();
        return mac != null && !mac.isBlank() && !"-".equals(mac)
                ? "mac:" + normalizeMac(mac)
                : "ip:" + host.getIp();
    }

    private static String read(String identity) {
        return PREFERENCES.get(key(identity), null);
    }

    private static String key(String identity) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(identity.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (Exception impossible) {
            return Integer.toHexString(identity.hashCode());
        }
    }
}
