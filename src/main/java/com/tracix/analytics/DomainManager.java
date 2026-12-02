package com.tracix.analytics;

import java.util.Iterator;
import java.util.concurrent.ConcurrentHashMap;

public class DomainManager {

    public static final int MAX_DOMAINS = 10_000;

    // Maps IP Address -> Domain Name
    private final ConcurrentHashMap<String, String> ipToDomainMap = new ConcurrentHashMap<>();

    public void addResolution(String ip, String domain) {
        if (ip != null && domain != null && !ip.isEmpty() && !domain.isEmpty()) {
            if (ipToDomainMap.size() >= MAX_DOMAINS && !ipToDomainMap.containsKey(ip)) {
                // Remove oldest entries to prevent unbounded growth
                int toRemove = 500;
                Iterator<String> it = ipToDomainMap.keySet().iterator();
                while (it.hasNext() && toRemove > 0) {
                    it.next();
                    it.remove();
                    toRemove--;
                }
            }
            ipToDomainMap.putIfAbsent(ip, domain);
        }
    }

    public String getDomain(String ip) {
        if (ip == null || ip.equals("-")) {
            return null;
        }
        return ipToDomainMap.get(ip);
    }

    public int getDomainCount() {
        return ipToDomainMap.size();
    }

    public void clear() {
        ipToDomainMap.clear();
    }
}