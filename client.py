import json
import os
import queue
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, simpledialog, ttk

from proxy_profile import LOCAL_HOST, LOCAL_PORT, parse_profile


APP_NAME = "airhapp102"
APP_DIR = Path("~/Library/Application Support/Mojave Proxy").expanduser()
PROFILE_FILE = APP_DIR / "connection.txt"
RESOURCE_DIR = Path(__file__).resolve().parent
PROXY = f"http://{LOCAL_HOST}:{LOCAL_PORT}"
PROBE = "https://example.com/"


def save_profile(uri):
    APP_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8",
                                            dir=APP_DIR, delete=False)
    path = Path(temporary.name)
    try:
        with temporary:
            temporary.write(uri)
        path.replace(PROFILE_FILE)
    finally:
        path.unlink(missing_ok=True)


def xray_path():
    if os.environ.get("XRAY_PATH"):
        return Path(os.environ["XRAY_PATH"]).expanduser().resolve()
    bundled = RESOURCE_DIR / "xray"
    return bundled if bundled.is_file() else APP_DIR / "xray"


def proxy_open():
    try:
        with socket.create_connection((LOCAL_HOST, LOCAL_PORT), timeout=0.2):
            return True
    except OSError:
        return False


def probe_proxy(curl):
    result = subprocess.run(
        [curl, "-q", "--proxy", PROXY, "--noproxy", "", "--silent",
         "--output", os.devnull, "--write-out", "%{http_code}",
         "--connect-timeout", "4", "--max-time", "8", PROBE],
        capture_output=True, timeout=10,
    )
    return result.returncode == 0 and result.stdout == b"200"


class Connection:
    def __init__(self, profile, events):
        self.stop = threading.Event()
        self.events = events
        self.config = json.dumps(profile.config()).encode("utf-8")
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self):
        process = None
        reason = "Отключено."
        try:
            core = xray_path()
            curl = shutil.which("curl")
            if not core.is_file():
                raise RuntimeError("Ядро Xray не найдено. См. README.")
            if not curl:
                raise RuntimeError("Для проверки HTTPS нужна команда curl.")
            if proxy_open():
                raise RuntimeError(f"Порт {LOCAL_PORT} уже занят.")
            process = subprocess.Popen(
                [str(core), "run", "-config", "stdin:"], stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                process.stdin.write(self.config)
            finally:
                process.stdin.close()
            deadline = time.monotonic() + 5
            while not proxy_open():
                if self.stop.wait(0.1):
                    return
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("Xray не запустил прокси. Проверьте ядро и профиль.")

            self.events.put(("status", "Проверка HTTPS через сервер…"))
            if not self.stop.is_set() and not probe_proxy(curl):
                raise RuntimeError("Сайты недоступны через сервер. Проверьте профиль и сеть.")
            if not self.stop.is_set() and process.poll() is None:
                self.events.put(("ready", f"Подключено · {LOCAL_HOST}:{LOCAL_PORT}"))
            while process.poll() is None and not self.stop.wait(0.25):
                pass
            if not self.stop.is_set():
                reason = "Xray завершился. Подключитесь снова."
        except (OSError, subprocess.TimeoutExpired, RuntimeError) as error:
            if not self.stop.is_set():
                reason = (str(error) if isinstance(error, RuntimeError)
                          else "Не удалось запустить Xray или завершить проверку HTTPS.")
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            self.events.put(("stopped", reason))


def open_browser():
    browser = None
    for applications in (Path("/Applications"), Path.home() / "Applications"):
        for name, executable in (("Google Chrome", "Google Chrome"),
                                 ("Chromium", "Chromium"),
                                 ("Firefox", "firefox")):
            candidate = applications / f"{name}.app" / "Contents/MacOS" / executable
            if candidate.is_file():
                browser = candidate
                break
        if browser:
            break
    if browser is None:
        raise RuntimeError("Нужен Chrome, Chromium или Firefox. См. настройки прокси в README.")

    profile_dir = APP_DIR / f"Browser-{browser.name}"
    profile_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if browser.name == "firefox":
        prefs = {
            "network.proxy.type": 1,
            "network.proxy.http": LOCAL_HOST,
            "network.proxy.http_port": LOCAL_PORT,
            "network.proxy.ssl": LOCAL_HOST,
            "network.proxy.ssl_port": LOCAL_PORT,
            "network.proxy.no_proxies_on": "",
            "network.http.http3.enable": False,
        }
        (profile_dir / "user.js").write_text(
            "".join(f"user_pref({json.dumps(key)}, {json.dumps(value)});\n"
                    for key, value in prefs.items()), encoding="ascii",
        )
        args = ["-no-remote", "-profile", str(profile_dir), PROBE]
    else:
        args = [f"--user-data-dir={profile_dir}", f"--proxy-server={PROXY}",
                "--disable-quic", "--no-first-run", PROBE]
    subprocess.Popen([str(browser), *args], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class Client:
    def __init__(self, root):
        self.root = root
        self.events = queue.Queue()
        self.connection = None
        self.closing = False
        self.profile = None

        root.title(APP_NAME)
        root.resizable(False, False)
        root.protocol("WM_DELETE_WINDOW", self.close)
        if root.tk.call("tk", "windowingsystem") == "aqua":
            root.createcommand("tk::mac::Quit", self.close)
        content = ttk.Frame(root, padding=22)
        content.grid(sticky="nsew")
        self.name = tk.StringVar(value="Добавьте подключение")
        self.profile_protocol = tk.StringVar()
        self.status = tk.StringVar(value="Отключено.")
        ttk.Label(content, textvariable=self.name, font=("TkDefaultFont", 16, "bold"),
                  wraplength=435).grid(row=0, column=0, columnspan=3, sticky="w")
        ttk.Label(content, textvariable=self.profile_protocol).grid(row=1, column=0, columnspan=3, sticky="w")
        ttk.Label(content, textvariable=self.status, wraplength=435, width=57).grid(
            row=2, column=0, columnspan=3, sticky="w", pady=(8, 19))
        self.add_button = ttk.Button(content, text="Добавить", command=self.add_profile)
        self.connect_button = ttk.Button(content, text="Подключить", command=self.toggle)
        self.browser_button = ttk.Button(content, text="Открыть браузер", command=self.browser)
        for column, button in enumerate((self.add_button, self.connect_button,
                                         self.browser_button)):
            button.grid(row=3, column=column, padx=(0, 8), sticky="w")
        self.browser_button.state(["disabled"])
        self.connect_button.state(["disabled"])
        self.load_profile()
        root.after(100, self.update)

    def load_profile(self):
        try:
            self.profile = parse_profile(PROFILE_FILE.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return
        except (OSError, ValueError):
            self.status.set("Не удалось прочитать профиль. Добавьте ссылку заново.")
            return
        self.show_profile()

    def show_profile(self):
        self.name.set(self.profile.label)
        self.profile_protocol.set(self.profile.protocol)
        self.connect_button.state(["!disabled"])
        self.add_button.configure(text="Заменить ссылку")

    def add_profile(self):
        link = simpledialog.askstring("Подключение", "Вставьте VLESS-ссылку",
                                      parent=self.root, show="•")
        if link is None:
            return
        try:
            profile = parse_profile(link)
            save_profile(profile.uri)
        except (OSError, ValueError) as error:
            details = str(error) if isinstance(error, ValueError) else "Ошибка сохранения."
            messagebox.showerror(APP_NAME, details, parent=self.root)
            return
        self.profile = profile
        self.show_profile()
        self.status.set("Отключено.")

    def toggle(self):
        if self.connection is not None:
            self.stop()
            return
        if self.profile is None:
            return
        self.status.set("Запуск Xray…")
        self.add_button.state(["disabled"])
        self.connect_button.configure(text="Отключить")
        self.connection = Connection(self.profile, self.events)
        self.connection.thread.start()

    def stop(self):
        self.connection.stop.set()
        self.status.set("Остановка…")
        self.browser_button.state(["disabled"])
        self.connect_button.state(["disabled"])

    def browser(self):
        try:
            open_browser()
        except (OSError, RuntimeError) as error:
            messagebox.showerror(APP_NAME, str(error), parent=self.root)

    def update(self):
        while True:
            try:
                kind, message = self.events.get_nowait()
            except queue.Empty:
                break
            if kind == "stopped":
                self.connection = None
                if self.closing:
                    self.root.destroy()
                    return
                self.status.set(message)
                self.add_button.state(["!disabled"])
                self.connect_button.configure(text="Подключить")
                self.connect_button.state(["!disabled"])
                self.browser_button.state(["disabled"])
            elif not self.connection.stop.is_set():
                self.status.set(message)
                if kind == "ready":
                    self.browser_button.state(["!disabled"])
        self.root.after(100, self.update)

    def close(self):
        if self.connection is None:
            self.root.destroy()
        else:
            self.closing = True
            self.stop()


if __name__ == "__main__":
    window = tk.Tk()
    Client(window)
    window.mainloop()
