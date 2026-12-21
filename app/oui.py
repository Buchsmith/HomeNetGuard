OUI = {
    "c0:bf:c0": "Huawei Router", "00:e0:fc": "Huawei", "48:46:fb": "Huawei", "d4:6a:a8": "Huawei", "70:72:3c": "Huawei",
    "e8:65:d4": "Tecno / Transsion", "c8:d9:d2": "Tecno / Infinix", "12:3d:5f": "Infinix / Tecno", "a4:50:46": "Xiaomi / Redmi",
    "28:6c:07": "Xiaomi / Redmi", "64:cc:2e": "Xiaomi / Redmi", "f8:a4:5f": "Xiaomi / Redmi", "34:ce:00": "Xiaomi / Redmi",
    "dc:8b:28": "Samsung", "f4:42:8f": "Samsung", "8c:f5:a3": "Samsung", "bc:14:85": "Samsung", "50:01:bb": "Samsung", "cc:07:ab": "Samsung",
    "3c:22:fb": "Apple", "f0:18:98": "Apple", "a4:83:e7": "Apple", "28:cf:e9": "Apple", "88:66:5a": "Apple", "ac:bc:32": "Apple",
    "2c:f0:5d": "Oppo", "a4:3b:fa": "Oppo", "c8:38:70": "Vivo", "48:83:b4": "Vivo", "50:eb:f6": "ASUS", "3c:52:82": "HP",
    "b4:b6:86": "Intel PC", "8c:8d:28": "Intel PC", "d8:9e:f3": "Dell", "54:e1:ad": "Lenovo", "50:3e:aa": "TP-Link", "b0:be:76": "TP-Link"
}

def lookup_vendor(mac: str) -> str:
    m = mac.lower().strip()
    if len(m) < 8: return ""
    if m[:8] in OUI: return OUI[m[:8]]
    try:
        if int(m.split(":")[0], 16) & 0x02:
            return "Phone (Private Wi-Fi)"
    except Exception:
        pass
    return ""
