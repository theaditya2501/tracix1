package com.tracix.parser.inspector;

import com.tracix.model.CapturedPacket;
import java.util.LinkedHashMap;
import java.util.Map;

public class FrameInspector {

    public static Map<String, String> inspect(CapturedPacket capturedPacket) {
        Map<String, String> data = new LinkedHashMap<>();

        data.put("Frame Number", String.valueOf(capturedPacket.getNumber()));
        data.put("Arrival Time", capturedPacket.getTime());
        data.put("Length", capturedPacket.getLength() + " bytes");

        if (capturedPacket.getRawPacket() != null) {
            data.put("Captured Length", capturedPacket.getRawPacket().getRawData().length + " bytes");
        } else {
            data.put("Captured Length", "-");
        }

        return data;
    }
}