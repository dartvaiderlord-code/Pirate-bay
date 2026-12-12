"""Exercise the actual APK on a clean, disposable Android emulator."""
import re
import subprocess
import time
import xml.etree.ElementTree as ET


def adb(*args):
    return subprocess.check_output(["adb", "-e", *args], timeout=25, text=True).strip()


def tap(label, role=None, timeout=35):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            raw = adb("exec-out", "uiautomator", "dump", "/dev/tty")
            xml = ET.fromstring(raw[:raw.index("</hierarchy>") + len("</hierarchy>")])
        except (ValueError, ET.ParseError, subprocess.CalledProcessError):
            time.sleep(1)
            continue
        for node in xml.iter("node"):
            attr = node.attrib
            if role and attr.get("class") != role:
                continue
            if label and label not in (attr.get("text", ""), attr.get("content-desc", ""),
                                      attr.get("resource-id", "")):
                continue
            x, y, right, bottom = map(int, re.findall(r"\d+", attr["bounds"]))
            if right > x and bottom > y:
                adb("shell", "input", "tap", str((x + right) // 2), str((y + bottom) // 2))
                print("Tapped", label or role, flush=True)
                time.sleep(1)
                return
        time.sleep(1)
    raise RuntimeError("UI element unavailable: " + str(label or role))


if adb("shell", "getprop", "ro.kernel.qemu") != "1":
    raise RuntimeError("Requires a disposable emulator")
adb("install", "-r", "-g", "dist/PirateBay-Android.apk")
adb("shell", "am", "start", "-W", "net.piratebay.mesh/net.piratebay.app.MainActivity")
tap("Создать сеть", timeout=65)
tap(None, "android.widget.EditText")
adb("shell", "input", "text", "Test")
if "mInputShown=true" in adb("shell", "dumpsys", "input_method"):
    adb("shell", "input", "keyevent", "KEYCODE_BACK")
tap("Создать и подключиться")
tap("android:id/button1")


def tunnel_address():
    # Android 14 permits the IPv4 address query but may reject RTM_GETLINK.
    addrs = adb("shell", "ip", "-4", "addr", "show")
    return re.search(r"inet 10\.\d+\.\d+\.\d+/16", addrs)


for _ in range(20):
    if tunnel_address():
        print("Android VPN interface ready")
        break
    time.sleep(1)
else:
    raise RuntimeError("No virtual IP")
tap("Закрыть")
tap("Отключить")
time.sleep(2)
if tunnel_address():
    raise RuntimeError("VPN did not stop")
print("Android VPN disconnected")
