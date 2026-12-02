package com.tracix.analytics.os;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

public class MacVendorLookup {

    private static final Map<String, String> OUI_MAP = new HashMap<>();

    static {
        // Hon Hai Precision / Foxconn (Major PC/laptop/motherboard/iPhone OEM)
        register("00:01:6C", "Foxconn / Hon Hai");
        register("00:1E:65", "Foxconn / Hon Hai");
        register("00:26:18", "Foxconn / Hon Hai");
        register("00:26:22", "Foxconn / Hon Hai");
        register("14:DA:E9", "Foxconn / Hon Hai");
        register("20:6A:8A", "Foxconn / Hon Hai");
        register("28:D2:44", "Foxconn / Hon Hai");
        register("38:59:F9", "Foxconn / Hon Hai");
        register("54:EE:75", "Foxconn / Hon Hai");
        register("6C:71:D9", "Foxconn / Hon Hai");
        register("80:56:F2", "Foxconn / Hon Hai");
        register("90:B1:1C", "Foxconn / Hon Hai");
        register("A4:DB:30", "Foxconn / Hon Hai");
        register("B0:D5:9D", "Foxconn / Hon Hai");
        register("B4:B6:76", "Foxconn / Hon Hai");
        register("BC:85:56", "Foxconn / Hon Hai");
        register("D8:5D:4C", "Foxconn / Hon Hai");
        register("E0:DB:55", "Foxconn / Hon Hai");
        register("E4:B3:18", "Foxconn / Hon Hai");
        register("EC:55:F9", "Foxconn / Hon Hai");
        register("F0:76:1C", "Foxconn / Hon Hai");
        register("F4:8E:38", "Foxconn / Hon Hai");

        // AzureWave (Broadcom/MediaTek Wi-Fi in Asus/Acer/HP/Lenovo laptops)
        register("00:15:AF", "AzureWave Technology");
        register("00:22:43", "AzureWave Technology");
        register("00:24:23", "AzureWave Technology");
        register("00:25:D3", "AzureWave Technology");
        register("10:7B:44", "AzureWave Technology");
        register("1C:4D:70", "AzureWave Technology");
        register("28:C2:DD", "AzureWave Technology");
        register("38:D5:47", "AzureWave Technology");
        register("44:6D:57", "AzureWave Technology");
        register("54:27:1E", "AzureWave Technology");
        register("60:57:18", "AzureWave Technology");
        register("74:C6:3B", "AzureWave Technology");
        register("80:9B:20", "AzureWave Technology");
        register("94:65:9C", "AzureWave Technology");
        register("A0:C5:89", "AzureWave Technology");
        register("B0:48:7A", "AzureWave Technology");
        register("C4:8E:8F", "AzureWave Technology");
        register("D8:F8:83", "AzureWave Technology");
        register("E0:9D:31", "AzureWave Technology");
        register("F4:6D:04", "AzureWave Technology");

        // Lite-On Technology (Dell, Lenovo, HP Wi-Fi & Ethernet)
        register("00:1A:6B", "Lite-On Technology");
        register("00:21:5C", "Lite-On Technology");
        register("00:26:5E", "Lite-On Technology");
        register("24:77:03", "Lite-On Technology");
        register("3C:A9:F4", "Lite-On Technology");
        register("68:5D:43", "Lite-On Technology");
        register("78:38:79", "Lite-On Technology");
        register("84:A9:3E", "Lite-On Technology");
        register("98:29:A6", "Lite-On Technology");
        register("A0:AF:BD", "Lite-On Technology");
        register("AC:D1:B8", "Lite-On Technology");
        register("B4:D5:BD", "Lite-On Technology");
        register("D4:25:8B", "Lite-On Technology");
        register("E8:2A:44", "Lite-On Technology");
        register("F0:D5:BF", "Lite-On Technology");

        // Realtek Semiconductor
        register("00:07:0E", "Realtek Semiconductor");
        register("00:E0:4C", "Realtek Semiconductor");
        register("00:14:D1", "Realtek Semiconductor");
        register("00:18:E7", "Realtek Semiconductor");
        register("00:1C:25", "Realtek Semiconductor");
        register("00:E0:66", "Realtek Semiconductor");
        register("04:42:1A", "Realtek Semiconductor");
        register("0C:84:DC", "Realtek Semiconductor");
        register("14:DD:A9", "Realtek Semiconductor");
        register("28:6E:D4", "Realtek Semiconductor");
        register("30:96:FB", "Realtek Semiconductor");
        register("40:16:7E", "Realtek Semiconductor");
        register("52:54:00", "Realtek / QEMU");
        register("58:11:22", "Realtek Semiconductor");
        register("70:4D:7B", "Realtek Semiconductor");
        register("88:25:93", "Realtek Semiconductor");
        register("90:2B:34", "Realtek Semiconductor");
        register("A0:B3:CC", "Realtek Semiconductor");
        register("B0:25:AA", "Realtek Semiconductor");
        register("BC:6A:29", "Realtek Semiconductor");
        register("C8:5A:CF", "Realtek Semiconductor");
        register("D0:AB:D5", "Realtek Semiconductor");
        register("E0:D5:5E", "Realtek Semiconductor");
        register("EC:08:6B", "Realtek Semiconductor");
        register("F8:32:E4", "Realtek Semiconductor");

        // Intel Corporation
        register("00:02:B3", "Intel Corporation");
        register("00:03:47", "Intel Corporation");
        register("00:04:23", "Intel Corporation");
        register("00:0E:0C", "Intel Corporation");
        register("00:11:11", "Intel Corporation");
        register("00:13:02", "Intel Corporation");
        register("00:13:20", "Intel Corporation");
        register("00:13:E8", "Intel Corporation");
        register("00:15:00", "Intel Corporation");
        register("00:15:17", "Intel Corporation");
        register("00:16:6F", "Intel Corporation");
        register("00:16:76", "Intel Corporation");
        register("00:18:DE", "Intel Corporation");
        register("00:19:D1", "Intel Corporation");
        register("00:1B:21", "Intel Corporation");
        register("00:1C:C0", "Intel Corporation");
        register("00:1D:E0", "Intel Corporation");
        register("00:1E:64", "Intel Corporation");
        register("00:1E:67", "Intel Corporation");
        register("00:21:6A", "Intel Corporation");
        register("00:22:FA", "Intel Corporation");
        register("00:23:14", "Intel Corporation");
        register("00:24:D7", "Intel Corporation");
        register("00:26:C6", "Intel Corporation");
        register("00:27:0E", "Intel Corporation");
        register("00:28:F8", "Intel Corporation");
        register("00:50:B6", "Intel Corporation");
        register("34:13:E8", "Intel Corporation");
        register("3C:FD:FE", "Intel Corporation");
        register("48:51:B7", "Intel Corporation");
        register("58:91:CF", "Intel Corporation");
        register("68:05:CA", "Intel Corporation");
        register("6C:88:14", "Intel Corporation");
        register("70:85:C2", "Intel Corporation");
        register("7C:57:58", "Intel Corporation");
        register("80:86:F2", "Intel Corporation");
        register("84:3A:4B", "Intel Corporation");
        register("88:AE:DD", "Intel Corporation");
        register("8C:8D:28", "Intel Corporation");
        register("94:E6:F7", "Intel Corporation");
        register("98:2C:BC", "Intel Corporation");
        register("A0:36:BC", "Intel Corporation");
        register("B4:96:91", "Intel Corporation");
        register("C8:5B:76", "Intel Corporation");
        register("DC:53:60", "Intel Corporation");
        register("E4:E7:49", "Intel Corporation");
        register("F4:4D:30", "Intel Corporation");
        register("FC:EC:DA", "Intel Corporation");

        // MediaTek / Ralink
        register("00:0C:43", "MediaTek Inc.");
        register("00:17:35", "MediaTek Inc.");
        register("00:26:CE", "MediaTek Inc.");
        register("08:60:6E", "MediaTek Inc.");
        register("10:6F:3F", "MediaTek Inc.");
        register("24:0B:88", "MediaTek Inc.");
        register("2C:B0:5D", "MediaTek Inc.");
        register("34:23:87", "MediaTek Inc.");
        register("40:45:DA", "MediaTek Inc.");
        register("54:A7:03", "MediaTek Inc.");
        register("78:32:1B", "MediaTek Inc.");
        register("80:D2:1D", "MediaTek Inc.");
        register("9C:28:40", "MediaTek Inc.");
        register("A8:9C:ED", "MediaTek Inc.");
        register("E0:B9:E5", "MediaTek Inc.");
        register("F8:E7:1E", "MediaTek Inc.");

        // Qualcomm / Atheros
        register("00:03:7F", "Qualcomm Atheros");
        register("00:13:74", "Qualcomm Atheros");
        register("00:1B:9E", "Qualcomm Atheros");
        register("00:21:63", "Qualcomm Atheros");
        register("00:24:2C", "Qualcomm Atheros");
        register("00:25:86", "Qualcomm Atheros");
        register("00:26:5A", "Qualcomm Atheros");
        register("04:F0:21", "Qualcomm Atheros");
        register("18:CF:5E", "Qualcomm Atheros");
        register("24:69:A5", "Qualcomm Atheros");
        register("34:64:A9", "Qualcomm Atheros");
        register("58:63:9A", "Qualcomm Atheros");
        register("70:F1:A1", "Qualcomm Atheros");
        register("80:2A:A8", "Qualcomm Atheros");
        register("90:CD:B6", "Qualcomm Atheros");
        register("A0:88:69", "Qualcomm Atheros");
        register("C4:93:00", "Qualcomm Atheros");
        register("E0:94:67", "Qualcomm Atheros");
        register("F4:F5:E8", "Qualcomm Atheros");

        // Microsoft
        register("00:03:FF", "Microsoft Corporation");
        register("00:12:5A", "Microsoft Corporation");
        register("00:15:5D", "Microsoft Hyper-V");
        register("00:50:F2", "Microsoft Corporation");
        register("28:18:78", "Microsoft Corporation");
        register("7C:1E:52", "Microsoft Corporation");
        register("DC:B4:C4", "Microsoft Corporation");
        register("EC:5C:68", "Microsoft Corporation");
        register("F4:39:09", "Microsoft Corporation");

        // Apple
        register("00:03:93", "Apple, Inc.");
        register("00:05:02", "Apple, Inc.");
        register("00:0A:95", "Apple, Inc.");
        register("00:0C:41", "Apple, Inc.");
        register("00:0D:93", "Apple, Inc.");
        register("00:10:FA", "Apple, Inc.");
        register("00:11:24", "Apple, Inc.");
        register("00:14:51", "Apple, Inc.");
        register("00:16:CB", "Apple, Inc.");
        register("00:17:F2", "Apple, Inc.");
        register("00:19:E3", "Apple, Inc.");
        register("00:1B:63", "Apple, Inc.");
        register("00:1C:B3", "Apple, Inc.");
        register("00:1D:4F", "Apple, Inc.");
        register("00:1E:52", "Apple, Inc.");
        register("00:1E:C2", "Apple, Inc.");
        register("00:1F:5B", "Apple, Inc.");
        register("00:1F:F3", "Apple, Inc.");
        register("00:21:E9", "Apple, Inc.");
        register("00:22:41", "Apple, Inc.");
        register("00:23:12", "Apple, Inc.");
        register("00:23:32", "Apple, Inc.");
        register("00:23:6C", "Apple, Inc.");
        register("00:24:36", "Apple, Inc.");
        register("00:25:00", "Apple, Inc.");
        register("00:25:4B", "Apple, Inc.");
        register("00:25:BC", "Apple, Inc.");
        register("00:26:08", "Apple, Inc.");
        register("00:26:4A", "Apple, Inc.");
        register("00:26:B0", "Apple, Inc.");
        register("00:26:BB", "Apple, Inc.");
        register("28:CF:E9", "Apple, Inc.");
        register("3C:22:FB", "Apple, Inc.");
        register("40:6C:8F", "Apple, Inc.");
        register("44:D8:84", "Apple, Inc.");
        register("5C:E9:1E", "Apple, Inc.");
        register("68:5B:35", "Apple, Inc.");
        register("70:56:81", "Apple, Inc.");
        register("78:4F:43", "Apple, Inc.");
        register("8C:85:90", "Apple, Inc.");
        register("98:01:A7", "Apple, Inc.");
        register("A4:83:E7", "Apple, Inc.");
        register("AC:DE:48", "Apple, Inc.");
        register("B8:17:C2", "Apple, Inc.");
        register("BC:54:36", "Apple, Inc.");
        register("C8:2A:14", "Apple, Inc.");
        register("D0:81:7A", "Apple, Inc.");
        register("E0:AC:CB", "Apple, Inc.");
        register("F0:18:98", "Apple, Inc.");
        register("F4:D4:88", "Apple, Inc.");

        // Dell
        register("00:06:5B", "Dell Inc.");
        register("00:08:74", "Dell Inc.");
        register("00:11:43", "Dell Inc.");
        register("00:14:22", "Dell Inc.");
        register("00:18:8B", "Dell Inc.");
        register("00:1A:A0", "Dell Inc.");
        register("00:1E:4F", "Dell Inc.");
        register("00:21:70", "Dell Inc.");
        register("00:22:19", "Dell Inc.");
        register("00:24:E8", "Dell Inc.");
        register("18:66:DA", "Dell Inc.");
        register("34:17:EB", "Dell Inc.");
        register("5C:F9:DD", "Dell Inc.");

        // HP
        register("00:01:E6", "HP Inc.");
        register("00:08:02", "HP Inc.");
        register("00:0E:7F", "HP Inc.");
        register("00:17:A4", "HP Inc.");
        register("00:1E:0B", "HP Inc.");
        register("00:21:5A", "HP Inc.");
        register("00:23:7D", "HP Inc.");
        register("00:25:B3", "HP Inc.");
        register("3C:D9:2B", "HP Inc.");
        register("A0:D3:C1", "HP Inc.");
        register("D8:9D:67", "HP Inc.");

        // Samsung
        register("00:00:F0", "Samsung Electronics");
        register("00:07:AB", "Samsung Electronics");
        register("00:12:47", "Samsung Electronics");
        register("00:13:77", "Samsung Electronics");
        register("00:15:99", "Samsung Electronics");
        register("00:16:32", "Samsung Electronics");
        register("00:17:D5", "Samsung Electronics");
        register("00:18:AF", "Samsung Electronics");
        register("00:1A:2B", "Samsung Electronics");
        register("00:23:D7", "Samsung Electronics");
        register("00:24:54", "Samsung Electronics");
        register("00:26:37", "Samsung Electronics");
        register("08:D4:6A", "Samsung Electronics");
        register("10:D5:42", "Samsung Electronics");
        register("14:49:E0", "Samsung Electronics");
        register("24:4B:03", "Samsung Electronics");
        register("28:BA:B5", "Samsung Electronics");
        register("30:CD:A7", "Samsung Electronics");
        register("34:C3:AC", "Samsung Electronics");
        register("38:01:46", "Samsung Electronics");
        register("40:4E:36", "Samsung Electronics");
        register("48:44:F7", "Samsung Electronics");
        register("50:01:D9", "Samsung Electronics");
        register("54:92:BE", "Samsung Electronics");
        register("5C:E8:EB", "Samsung Electronics");
        register("64:B5:C6", "Samsung Electronics");
        register("68:27:37", "Samsung Electronics");
        register("78:40:E4", "Samsung Electronics");
        register("84:25:DB", "Samsung Electronics");
        register("94:35:0A", "Samsung Electronics");
        register("A4:C3:F0", "Samsung Electronics");
        register("BC:44:86", "Samsung Electronics");
        register("C4:73:1E", "Samsung Electronics");
        register("CC:07:AB", "Samsung Electronics");
        register("D4:6E:5C", "Samsung Electronics");
        register("E4:7C:F9", "Samsung Electronics");
        register("F0:72:EA", "Samsung Electronics");

        // Google Pixel & Google Devices
        register("00:1A:11", "Google LLC (Pixel)");
        register("3C:5A:B4", "Google LLC (Pixel)");
        register("54:60:09", "Google LLC (Pixel)");
        register("70:2C:1F", "Google LLC (Pixel)");
        register("94:EB:CD", "Google LLC (Pixel)");
        register("F8:8F:C2", "Google LLC (Pixel)");
        register("AC:67:84", "Google LLC (Pixel)");
        register("E4:F0:42", "Google LLC (Pixel)");
        register("48:D6:D5", "Google LLC (Pixel)");

        // OnePlus & Oppo
        register("94:65:2D", "OnePlus Technology");
        register("A4:3B:FA", "OnePlus Technology");
        register("70:BF:92", "OnePlus Technology");
        register("88:C9:D0", "OnePlus Technology");
        register("E4:35:C8", "OnePlus Technology");
        register("1C:52:16", "Guangdong Oppo Mobile");
        register("20:47:DA", "Guangdong Oppo Mobile");
        register("40:4E:36", "Guangdong Oppo Mobile");
        register("48:74:6E", "Guangdong Oppo Mobile");
        register("6C:B7:49", "Guangdong Oppo Mobile");
        register("70:3E:AC", "Guangdong Oppo Mobile");
        register("84:4B:F5", "Guangdong Oppo Mobile");
        register("88:2D:B3", "Guangdong Oppo Mobile");
        register("B8:37:65", "Guangdong Oppo Mobile");
        register("C4:BE:84", "Guangdong Oppo Mobile");
        register("EC:2F:80", "Guangdong Oppo Mobile");

        // Vivo & iQOO
        register("00:9E:C8", "Vivo Mobile Communication");
        register("08:C5:E2", "Vivo Mobile Communication");
        register("20:79:18", "Vivo Mobile Communication");
        register("3C:07:71", "Vivo Mobile Communication");
        register("40:55:82", "Vivo Mobile Communication");
        register("60:F1:89", "Vivo Mobile Communication");
        register("78:A7:14", "Vivo Mobile Communication");
        register("9C:52:F8", "Vivo Mobile Communication");
        register("A0:93:47", "Vivo Mobile Communication");
        register("B8:B2:EB", "Vivo Mobile Communication");
        register("C0:7E:40", "Vivo Mobile Communication");
        register("F4:60:E2", "Vivo Mobile Communication");

        // Realme
        register("58:63:9A", "Realme Mobile");
        register("98:13:33", "Realme Mobile");
        register("B4:0B:44", "Realme Mobile");

        // Motorola Mobility
        register("00:0A:28", "Motorola Mobility");
        register("00:11:80", "Motorola Mobility");
        register("00:15:9A", "Motorola Mobility");
        register("00:1A:66", "Motorola Mobility");
        register("00:24:37", "Motorola Mobility");
        register("14:1A:A3", "Motorola Mobility");
        register("28:18:78", "Motorola Mobility");
        register("3C:91:57", "Motorola Mobility");
        register("50:56:A8", "Motorola Mobility");
        register("74:AC:5F", "Motorola Mobility");
        register("84:24:8D", "Motorola Mobility");
        register("90:68:C3", "Motorola Mobility");
        register("A4:70:D6", "Motorola Mobility");
        register("CC:C3:EA", "Motorola Mobility");
        register("EC:88:8F", "Motorola Mobility");
        register("F8:F1:B6", "Motorola Mobility");

        // Cisco
        register("00:00:0C", "Cisco Systems");
        register("00:01:42", "Cisco Systems");
        register("00:02:FC", "Cisco Systems");
        register("00:04:4D", "Cisco Systems");
        register("00:05:73", "Cisco Systems");
        register("00:06:52", "Cisco Systems");
        register("00:0B:46", "Cisco Systems");
        register("00:0C:CE", "Cisco Systems");
        register("00:10:07", "Cisco Systems");
        register("00:12:00", "Cisco Systems");
        register("78:72:5D", "Cisco Systems");
        register("F4:0F:1B", "Cisco Systems");

        // Virtualization
        register("00:05:69", "VMware, Inc.");
        register("00:0C:29", "VMware, Inc.");
        register("00:1C:14", "VMware, Inc.");
        register("00:50:56", "VMware, Inc.");
        register("08:00:27", "Oracle VirtualBox");
        register("0A:00:27", "Oracle VirtualBox");

        // Raspberry Pi
        register("28:CD:C1", "Raspberry Pi Foundation");
        register("B8:27:EB", "Raspberry Pi Foundation");
        register("DC:A6:32", "Raspberry Pi Foundation");
        register("E4:5F:01", "Raspberry Pi Foundation");

        // TP-Link
        register("00:1D:0F", "TP-Link");
        register("14:CC:20", "TP-Link");
        register("50:C7:BF", "TP-Link");
        register("70:4F:57", "TP-Link");
        register("C0:06:C3", "TP-Link");
        register("E8:48:B8", "TP-Link");

        // ASUS
        register("00:0C:6E", "ASUSTeK Computer");
        register("00:11:D8", "ASUSTeK Computer");
        register("00:1E:8C", "ASUSTeK Computer");
        register("10:BF:48", "ASUSTeK Computer");
        register("AC:9E:17", "ASUSTeK Computer");
        register("F0:79:59", "ASUSTeK Computer");

        // Netgear
        register("00:09:5B", "Netgear");
        register("00:14:6C", "Netgear");
        register("00:1E:2A", "Netgear");
        register("20:4E:7F", "Netgear");
        register("C4:04:15", "Netgear");

        // Ubiquiti
        register("00:15:6D", "Ubiquiti Networks");
        register("00:27:22", "Ubiquiti Networks");
        register("24:A4:3C", "Ubiquiti Networks");
        register("78:8A:20", "Ubiquiti Networks");
        register("B4:FB:E4", "Ubiquiti Networks");

        // Espressif
        register("18:FE:34", "Espressif Inc (IoT)");
        register("24:0A:C4", "Espressif Inc (IoT)");
        register("24:62:AB", "Espressif Inc (IoT)");
        register("30:AE:A4", "Espressif Inc (IoT)");
        register("84:F3:EB", "Espressif Inc (IoT)");
        register("A4:CF:12", "Espressif Inc (IoT)");
        register("CC:50:E3", "Espressif Inc (IoT)");

        // Xiaomi, Redmi, POCO
        register("00:EC:0A", "Xiaomi Communications");
        register("14:F6:5A", "Xiaomi Communications");
        register("18:F0:E4", "Xiaomi Communications");
        register("28:6C:07", "Xiaomi Communications");
        register("34:80:0D", "Xiaomi Communications");
        register("3C:CD:5D", "Xiaomi Communications");
        register("50:64:2B", "Xiaomi Communications");
        register("58:44:98", "Xiaomi Communications");
        register("64:09:80", "Xiaomi Communications");
        register("68:DF:DD", "Xiaomi Communications");
        register("74:23:44", "Xiaomi Communications");
        register("7C:49:EB", "Xiaomi Communications");
        register("8C:BE:BE", "Xiaomi Communications");
        register("98:FA:E3", "Xiaomi Communications");
        register("A0:86:C6", "Xiaomi Communications");
        register("AC:C1:EE", "Xiaomi Communications");
        register("B0:E2:35", "Xiaomi Communications");
        register("C4:0B:CB", "Xiaomi Communications");
        register("D4:97:0B", "Xiaomi Communications");
        register("E4:AA:EC", "Xiaomi Communications");
        register("F8:A4:50", "Xiaomi Communications");
        register("00:1E:10", "Huawei Technologies");
        register("00:25:68", "Huawei Technologies");
        register("20:F4:1B", "Huawei Technologies");
        register("00:01:4A", "Sony Corporation");
        register("70:9E:29", "Sony Corporation");
        register("00:FC:8B", "Amazon Technologies");
        register("38:F7:3D", "Amazon Technologies");
        register("74:C2:46", "Amazon Technologies");

        // IP Cameras & Smart IoT Vendors
        // Hikvision & EZVIZ
        register("00:12:12", "Hikvision Digital Technology");
        register("10:5B:AD", "Hikvision Digital Technology");
        register("18:68:CB", "Hikvision Digital Technology");
        register("28:57:BE", "Hikvision Digital Technology");
        register("40:16:3B", "Hikvision Digital Technology");
        register("44:19:B6", "Hikvision Digital Technology");
        register("44:55:B1", "Hikvision Digital Technology");
        register("48:EA:63", "Hikvision Digital Technology");
        register("54:C4:15", "Hikvision Digital Technology");
        register("70:B3:D5", "Hikvision Digital Technology");
        register("84:9A:40", "Hikvision Digital Technology");
        register("A4:14:37", "Hikvision Digital Technology");
        register("BC:5E:CD", "Hikvision Digital Technology");
        register("C0:56:E3", "Hikvision Digital Technology");

        // Dahua & Imou / Lorex
        register("3C:EF:8C", "Dahua Technology (Camera)");
        register("4C:11:BF", "Dahua Technology (Camera)");
        register("70:AF:6A", "Dahua Technology (Camera)");
        register("90:02:A9", "Dahua Technology (Camera)");
        register("A0:BD:1D", "Dahua Technology (Camera)");
        register("BC:32:53", "Dahua Technology (Camera)");
        register("E0:50:8B", "Dahua Technology (Camera)");
        register("F8:E4:3B", "Dahua Technology (Camera)");
        register("E4:24:6C", "Dahua Technology (Camera)");

        // TP-Link Tapo / Kasa (Smart Cameras & IoT)
        register("50:C7:BF", "TP-Link Tapo / Kasa");
        register("54:AF:97", "TP-Link Tapo / Kasa");
        register("60:A4:B7", "TP-Link Tapo / Kasa");
        register("70:4F:57", "TP-Link Tapo / Kasa");
        register("74:03:BD", "TP-Link Tapo / Kasa");
        register("84:D8:1B", "TP-Link Tapo / Kasa");
        register("98:25:4A", "TP-Link Tapo / Kasa");
        register("B0:4E:26", "TP-Link Tapo / Kasa");
        register("B0:95:75", "TP-Link Tapo / Kasa");
        register("C0:06:C3", "TP-Link Tapo / Kasa");
        register("E8:48:B8", "TP-Link Tapo / Kasa");

        // Wyze Labs
        register("2C:AA:8E", "Wyze Labs (Smart Cam)");
        register("7C:78:B2", "Wyze Labs (Smart Cam)");

        // Reolink
        register("EC:71:DB", "Reolink Technology (IP Camera)");

        // Ring & Blink (Amazon Home Security)
        register("04:E8:B9", "Ring Doorbell / Camera");
        register("18:74:2E", "Ring Doorbell / Camera");
        register("34:D2:70", "Ring Doorbell / Camera");
        register("44:65:0D", "Ring Doorbell / Camera");
        register("50:F5:DA", "Ring Doorbell / Camera");
        register("68:54:5A", "Ring Doorbell / Camera");
        register("74:75:48", "Ring Doorbell / Camera");
        register("84:D6:D0", "Ring Doorbell / Camera");
        register("A0:02:DC", "Ring Doorbell / Camera");
        register("B4:7C:9C", "Ring Doorbell / Camera");
        register("F0:81:73", "Ring Doorbell / Camera");
        register("FC:65:DE", "Ring Doorbell / Camera");

        // Axis Communications
        register("00:40:8C", "Axis Communications (IP Camera)");
        register("AC:CC:8E", "Axis Communications (IP Camera)");
        register("B8:A4:4F", "Axis Communications (IP Camera)");

        // Foscam
        register("00:62:6E", "Foscam Intelligent Technology");
        register("C0:E5:4E", "Foscam Intelligent Technology");
        register("E8:AB:FA", "Foscam Intelligent Technology");

        // Tuya Smart (IoT / Smart Cameras)
        register("10:5A:F7", "Tuya Smart IoT / Camera");
        register("68:57:2D", "Tuya Smart IoT / Camera");
        register("70:89:71", "Tuya Smart IoT / Camera");
        register("84:0D:8E", "Tuya Smart IoT / Camera");
        register("D4:D2:D6", "Tuya Smart IoT / Camera");
        register("D8:1F:12", "Tuya Smart IoT / Camera");

        // Espressif (ESP32/ESP8266 IoT & Smart Cameras)
        register("18:FE:34", "Espressif Systems (IoT)");
        register("24:0A:C4", "Espressif Systems (IoT)");
        register("24:62:AB", "Espressif Systems (IoT)");
        register("24:6F:28", "Espressif Systems (IoT)");
        register("2C:3A:E8", "Espressif Systems (IoT)");
        register("30:AE:A4", "Espressif Systems (IoT)");
        register("3C:61:05", "Espressif Systems (IoT)");
        register("3C:71:BF", "Espressif Systems (IoT)");
        register("40:22:D8", "Espressif Systems (IoT)");
        register("48:55:19", "Espressif Systems (IoT)");
        register("5C:CF:7F", "Espressif Systems (IoT)");
        register("60:01:94", "Espressif Systems (IoT)");
        register("68:C6:3A", "Espressif Systems (IoT)");
        register("7C:DF:A1", "Espressif Systems (IoT)");
        register("84:0D:8E", "Espressif Systems (IoT)");
        register("84:F3:EB", "Espressif Systems (IoT)");
        register("A4:CF:12", "Espressif Systems (IoT)");
        register("AC:D0:74", "Espressif Systems (IoT)");
        register("B4:E6:2D", "Espressif Systems (IoT)");
        register("C4:4F:33", "Espressif Systems (IoT)");
        register("CC:50:E3", "Espressif Systems (IoT)");
        register("D8:BC:38", "Espressif Systems (IoT)");
        register("EC:FA:BC", "Espressif Systems (IoT)");

        // CP PLUS
        register("6C:6C:D3", "CP PLUS (Security Camera)");
        register("88:86:03", "CP PLUS (Security Camera)");

        // Hanwha / Samsung Techwin
        register("00:16:6C", "Hanwha Techwin (CCTV Camera)");
        register("00:09:18", "Samsung Techwin (CCTV Camera)");
    }

    private static void register(String prefix, String vendor) {
        OUI_MAP.put(normalizePrefix(prefix), vendor);
    }

    private static String normalizePrefix(String mac) {
        if (mac == null) return "";
        String cleaned = mac.trim().toUpperCase(Locale.ROOT).replace("-", ":");
        String[] parts = cleaned.split(":");
        if (parts.length >= 3) {
            return String.format("%02X:%02X:%02X",
                    Integer.parseInt(parts[0], 16),
                    Integer.parseInt(parts[1], 16),
                    Integer.parseInt(parts[2], 16));
        }
        return cleaned;
    }

    public static String getVendor(String macAddress) {
        if (macAddress == null || macAddress.isEmpty() || macAddress.equals("-")) {
            return "Unknown";
        }
        try {
            String cleaned = macAddress.trim().toUpperCase(Locale.ROOT).replace("-", ":");
            String[] parts = cleaned.split(":");
            if (parts.length >= 1) {
                int firstByte = Integer.parseInt(parts[0], 16);
                // Bit 1 (0x02) of first octet signifies Locally Administered Address (LAA) / MAC Randomization
                // Used by modern Windows 10/11, iOS, and Android Wi-Fi privacy features!
                if ((firstByte & 0x02) != 0) {
                    return "Randomized / Private MAC (Wi-Fi Privacy)";
                }
            }

            String prefix = normalizePrefix(macAddress);
            return OUI_MAP.getOrDefault(prefix, "Generic Network Device");
        } catch (Exception e) {
            return "Unknown";
        }
    }
}
