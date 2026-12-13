package com.tracix.ai;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.Properties;

public class ConfigLoader {
    private static final Logger logger = LoggerFactory.getLogger(ConfigLoader.class);

    private static final Properties props = new Properties();
    private static final String configDir = System.getProperty("user.home") + File.separator + ".tracix";
    private static final String configFile = configDir + File.separator + "settings.properties";
    private static volatile String sessionGroqKeys = "";

    static {
        load();
    }

    private static void load() {
        try {
            // 1. Load classpath defaults first (config.properties bundled in JAR)
            try (InputStream classpathStream = ConfigLoader.class.getClassLoader().getResourceAsStream("config.properties")) {
                if (classpathStream != null) {
                    props.load(classpathStream);
                }
            }

            // 2. Override with user-home settings file (if it exists)
            File dir = new File(configDir);
            if (!dir.exists()) dir.mkdirs();

            File file = new File(configFile);
            boolean removeLegacySecret = false;
            if (file.exists()) {
                try (InputStream input = new FileInputStream(file)) {
                    props.load(input);
                }
                String legacyKeys = props.getProperty("groq.api.keys", "").trim();
                if (!legacyKeys.isEmpty()) {
                    sessionGroqKeys = legacyKeys;
                    removeLegacySecret = true;
                    logger.warn("Removed legacy plaintext Groq API key from Tracix settings; use GROQ_API_KEY for persistent configuration.");
                }
            } else {
                // Create default user settings file
                file.createNewFile();
                saveProperties();
            }

            // Secrets are never retained in the general properties collection.
            if (props.remove("groq.api.keys") != null || removeLegacySecret) {
                saveProperties();
            }

        } catch (Exception ex) {
            logger.error("Failed to load Tracix configuration", ex);
        }
    }

    /**
     * Reloads configuration from all sources. Call after settings are saved
     * to pick up changes without restarting the application.
     */
    public static void reload() {
        props.clear();
        load();
    }

    public static String getGroqKeys() {
        String envKey = System.getenv("GROQ_API_KEY");
        if (envKey != null && !envKey.isBlank()) {
            return envKey.trim();
        }
        return sessionGroqKeys;
    }

    /** Stores API keys in memory for the current process only. */
    public static void setSessionGroqKeys(String keys) {
        sessionGroqKeys = keys == null ? "" : keys.trim();
    }

    public static boolean isExternalAiEnabled() {
        return "true".equalsIgnoreCase(props.getProperty("ai.external.enabled", "false"));
    }
    public static boolean isMaskLocalAddressesEnabled() {
        return "true".equalsIgnoreCase(props.getProperty("ai.mask.local.addresses", "false"));
    }
    public static String getGroqModel() {
        String val = props.getProperty("groq.model", "openai/gpt-oss-20b");
        if (val == null || val.isBlank() || val.contains("llama-3.1") || val.equals("llama-3.1-8b-instant")) {
            return "openai/gpt-oss-20b";
        }
        return val;
    }
    public static String getDefaultInterface() { return props.getProperty("capture.default.interface", ""); }
    public static String getCaptureMode() { return props.getProperty("capture.mode", "STANDARD"); }
    public static int getMaxPacketsInUi() {
        try {
            // The complete stream is archived to PCAP. Keep only a recent window
            // of raw packet objects in JavaFX to prevent long captures exhausting
            // the application heap.
            return Integer.parseInt(props.getProperty("ui.max.packets", "100000"));
        } catch (Exception e) {
            return 100000;
        }
    }
    /** Whether raw packets are archived to ~/.tracix/captures during live capture. */
    public static boolean isArchiveEnabled() {
        return "true".equalsIgnoreCase(props.getProperty("capture.archive.enabled", "true"));
    }

    /** Maximum number of session capture archives kept in ~/.tracix/captures (including the active one). */
    public static int getArchiveMaxFiles() {
        try {
            return Math.max(1, Integer.parseInt(props.getProperty("capture.archive.max.files", "20").trim()));
        } catch (Exception e) {
            return 20;
        }
    }

    /** Maximum combined size of older session capture archives, in bytes. 0 disables the size cap. */
    public static long getArchiveMaxBytes() {
        try {
            long mb = Long.parseLong(props.getProperty("capture.archive.max.mb", "2048").trim());
            return mb <= 0 ? 0 : mb * 1024L * 1024L;
        } catch (Exception e) {
            return 2048L * 1024L * 1024L;
        }
    }

    public static String getExportFolder() { return props.getProperty("reports.export.folder", System.getProperty("user.home")); }

    // Startup Settings
    public static boolean isAutoStartEnabled() { return "true".equalsIgnoreCase(setting("startup.auto.start", "false")); }
    public static String getPreferredInterface() { return setting("startup.preferred.interface", ""); }

    /**
     * A JVM system property {@code -Dtracix.<key>=value} overrides the saved
     * setting for this run only (used for automated/headless launches), without
     * touching the user's settings file.
     */
    private static String setting(String key, String defaultValue) {
        String override = System.getProperty("tracix." + key);
        return override != null ? override : props.getProperty(key, defaultValue);
    }
    public static boolean isPassiveDnsEnabled() { return "true".equalsIgnoreCase(props.getProperty("dns.passive.resolution", "true")); }
    public static boolean isActiveDiscoveryEnabled() { return "true".equalsIgnoreCase(props.getProperty("discovery.active.enabled", "false")); }

    public static void saveSetting(String key, String value) {
        if ("groq.api.keys".equals(key)) {
            setSessionGroqKeys(value);
            return;
        }
        props.setProperty(key, value);
        saveProperties();
    }

    private static void saveProperties() {
        try (FileOutputStream out = new FileOutputStream(configFile)) {
            Properties safeProps = sanitizeForPersistence(props);
            safeProps.store(out, "Tracix Settings (secrets are never stored here)");
        } catch (Exception e) {
            logger.error("Failed to save Tracix settings to file", e);
        }
    }

    static Properties sanitizeForPersistence(Properties source) {
        Properties safeProps = new Properties();
        safeProps.putAll(source);
        safeProps.remove("groq.api.keys");
        return safeProps;
    }
}
