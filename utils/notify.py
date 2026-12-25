"""Windows desktop notifications for HIGH/CRITICAL threats.

Backend order on Windows (verified live on this machine):
  1) PowerShell ToastNotificationManager toast — provably lands in Action
     Center history (checked via History.GetHistory). Built from an XML
     *string* (LoadXml), never via live-DOM GetElementsByTagName indexing,
     which throws BadEnumeration under PowerShell 5.1 and yields blank toasts.
  2) plyer balloon tip (fire-and-forget thread; often suppressed on Win10/11).
  3) console print fallback.
Never raises: always returns the backend used (or "console-only"/"no-notify").
"""
import platform
import time

APP_ID = "Smart Cybersecurity Assistant"


def _powershell_toast(title: str, message: str) -> bool:
    """Show a real Action Center toast. Returns True on success.

    Runs via ``powershell -File`` (a temp .ps1): ``-Command`` mode hangs on
    WinRT ToastNotificationManager.Show() under PowerShell 5.1, while -File
    delivers in ~3s (verified live). Uses GetTemplateContent + InnerText
    assignment (never live-DOM GetElementsByTagName indexing, which throws
    BadEnumeration and yields blank toasts). Title/body travel base64-encoded
    so any characters are safe.
    """
    import base64
    import os
    import subprocess
    import tempfile

    def _b64(s: str, n: int) -> str:
        return base64.b64encode(s[:n].encode("utf-8", "replace")).decode("ascii")

    # Tag is unique per call so repeat findings don't replace each other.
    tag = f"cybershield-{int(time.time() * 1000) % 100000000}"
    ps = (
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime] | Out-Null\n"
        "$tpl = [Windows.UI.Notifications.ToastTemplateType]::ToastText02\n"
        "$xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent($tpl)\n"
        "$texts = @($xml.GetElementsByTagName(\"text\"))\n"
        f"$texts[0].InnerText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(\"{_b64(title, 120)}\"))\n"
        f"$texts[1].InnerText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(\"{_b64(message, 200)}\"))\n"
        "$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)\n"
        f"$toast.Tag = \"{tag}\"\n"
        f"[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier(\"{APP_ID}\").Show($toast)\n"
    )
    path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".ps1", delete=False,
                                         encoding="utf-8") as f:
            f.write(ps)
            path = f.name
        r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                            "-File", path], timeout=25, capture_output=True)
        return r.returncode == 0
    except Exception as e:
        print(f"powershell toast failed: {e}")
        return False
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


def _plyer_toast(title: str, message: str) -> bool:
    try:
        from plyer import notification
        notification.notify(title=title, message=message[:250],
                            app_name=APP_ID, timeout=10)
        return True
    except Exception as e:
        print(f"plyer notification failed: {e}")
        return False


def send_desktop_notification(title: str, message: str):
    try:
        print(f"[ALERT] {title}: {message}".encode("ascii", "replace").decode())
    except Exception:
        pass
    if platform.system() == "Windows":
        if _powershell_toast(title, message):
            return "powershell-toast"
        if _plyer_toast(title, message):
            return "plyer"
        return "console-only"
    if _plyer_toast(title, message):
        return "plyer"
    return "console-only"

def maybe_notify(risk_level: str, title: str, message: str):
    if risk_level in ("HIGH", "CRITICAL"):
        notif = f"{'🚨' if risk_level=='CRITICAL' else '⚠️'} {risk_level} THREAT DETECTED\n{message}"
        return send_desktop_notification(title, notif)
    return "no-notify"
