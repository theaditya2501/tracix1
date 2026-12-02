package com.tracix.security;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public class WhitelistManager {
    private static final Logger logger = LoggerFactory.getLogger(WhitelistManager.class);
    private static final ObjectMapper MAPPER = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    private final File storageFile;
    private final Map<String, WhitelistEntry> entries = new ConcurrentHashMap<>();

    public WhitelistManager() {
        this(new File(System.getProperty("user.home") + File.separator + ".tracix" + File.separator + "whitelist.json"));
    }

    public WhitelistManager(File storageFile) {
        this.storageFile = storageFile;
        load();
    }

    public synchronized void load() {
        if (!storageFile.exists() || storageFile.length() == 0) {
            return;
        }
        try {
            List<WhitelistEntry> list = MAPPER.readValue(storageFile, new TypeReference<List<WhitelistEntry>>() {});
            entries.clear();
            long now = System.currentTimeMillis();
            for (WhitelistEntry entry : list) {
                if (!entry.isExpired()) {
                    entries.put(entry.getIp().toLowerCase(Locale.ROOT), entry);
                }
            }
            logger.info("Loaded {} active whitelist entries from {}", entries.size(), storageFile.getAbsolutePath());
        } catch (Exception e) {
            logger.error("Failed to load whitelist from {}", storageFile.getAbsolutePath(), e);
        }
    }

    public synchronized void save() {
        try {
            File parent = storageFile.getParentFile();
            if (parent != null && !parent.exists()) {
                parent.mkdirs();
            }
            // Filter expired entries before saving
            cleanupExpired();
            MAPPER.writeValue(storageFile, new ArrayList<>(entries.values()));
            logger.debug("Persisted {} whitelist entries to {}", entries.size(), storageFile.getAbsolutePath());
        } catch (Exception e) {
            logger.error("Failed to persist whitelist to {}", storageFile.getAbsolutePath(), e);
        }
    }

    public boolean isWhitelisted(String ip) {
        if (ip == null || ip.isBlank()) return false;
        String key = ip.trim().toLowerCase(Locale.ROOT);
        WhitelistEntry entry = entries.get(key);
        if (entry == null) return false;

        if (entry.isExpired()) {
            entries.remove(key);
            return false;
        }
        return true;
    }

    public synchronized void addEntry(WhitelistEntry entry) {
        if (entry == null || entry.getIp().isBlank()) return;
        entries.put(entry.getIp().trim().toLowerCase(Locale.ROOT), entry);
        save();
    }

    public synchronized void removeEntry(String ip) {
        if (ip == null) return;
        if (entries.remove(ip.trim().toLowerCase(Locale.ROOT)) != null) {
            save();
        }
    }

    public synchronized void cleanupExpired() {
        entries.values().removeIf(WhitelistEntry::isExpired);
    }

    public List<WhitelistEntry> getEntries() {
        cleanupExpired();
        List<WhitelistEntry> list = new ArrayList<>(entries.values());
        list.sort(Comparator.comparing(WhitelistEntry::getCreatedAt).reversed());
        return list;
    }

    public Set<String> getWhitelistedIps() {
        cleanupExpired();
        return Collections.unmodifiableSet(new HashSet<>(entries.keySet()));
    }

    public void clear() {
        entries.clear();
        save();
    }
}
