package com.tracix.service;

import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;

import java.util.ArrayList;
import java.util.List;

public class NetworkService {

    public List<String> getNetworkInterfaces() {

        List<String> interfaces = new ArrayList<>();

        try {

            List<PcapNetworkInterface> devices = Pcaps.findAllDevs();

            if (devices != null) {

                for (PcapNetworkInterface device : devices) {

                    String name = device.getDescription();

                    if (name == null || name.isBlank()) {
                        name = device.getName();
                    }

                    interfaces.add(name);
                }
            }

        } catch (Exception e) {
            interfaces.add("Error: " + e.getMessage());
        }

        return interfaces;
    }
}