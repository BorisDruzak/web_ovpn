"""Per-user Windows listener. No credentials in the event stream or in the task."""

import json
import logging
import os
from logging.handlers import RotatingFileHandler
from pathlib import Path
import queue
import subprocess
import threading
import time

SSH_CLIENT = (
    Path(os.environ.get("SystemRoot", "C:/Windows")) / "System32/OpenSSH/ssh.exe"
)
SSH = [
    str(SSH_CLIENT),
    "-T",
    "-oBatchMode=yes",
    "-oConnectTimeout=6",
    "-oServerAliveInterval=8",
    "-oServerAliveCountMax=2",
    "-oStrictHostKeyChecking=yes",
    "ui-vpn-deploy",
    "sudo -n /usr/bin/python3 -IB /usr/local/lib/network-alerts/alerts/stream.py",
]
LABEL = {
    "critical": "АВАРИЯ",
    "warning": "ВНИМАНИЕ",
    "ok": "ВОССТАНОВЛЕНО",
    "test": "ПРОВЕРКА",
}


def render(event):
    when = time.strftime("%d.%m %H:%M:%S", time.localtime(event["time"]))
    return "\n".join(
        filter(
            None,
            [
                f"{when}   {LABEL[event['level']]}   {event['kind']}",
                " · ".join(filter(None, [event["device"], event["port"]])),
                event["context"],
                event["detail"],
            ],
        )
    )


def unread(data, cursor):
    rows = data.get("events", [])
    if not cursor:
        return data.get("active", [])
    for i, item in enumerate(rows):
        if item["id"] == cursor:
            return rows[i + 1 :]
    return rows


def receive(inbox):
    while True:
        try:
            with subprocess.Popen(
                SSH,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW,
            ) as child:
                try:
                    for line in child.stdout:
                        inbox.put(json.loads(line))
                finally:
                    child.terminate()
        except (OSError, ValueError) as exc:
            logging.warning("SSH %s", type(exc).__name__)
        time.sleep(5)


def window(root):
    import tkinter as tk
    from tkinter.scrolledtext import ScrolledText

    root.title("Сетевые оповещения")
    root.attributes("-topmost", True)
    root.geometry("640x315")
    root.protocol("WM_DELETE_WINDOW", root.withdraw)
    tk.Button(root, text="Скрыть", command=root.withdraw, padx=16).pack(
        side="bottom", pady=6
    )
    body = ScrolledText(root, wrap="word", font=("Segoe UI", 11), padx=14, pady=10)
    body.pack(expand=True, fill="both")
    for mode, color in (
        ("critical", "#a21820"),
        ("ok", "#136545"),
        ("warning", "#89440b"),
        ("test", "#155687"),
    ):
        body.tag_configure(mode, foreground=color)

    def display(event):
        text = render(event)
        body.configure(state="normal")
        body.insert("1.0", text + "\n\n", event["level"])
        body.delete("800.0", "end")
        body.configure(state="disabled")
        body.see("1.0")
        root.deiconify()
        root.lift()
        root.bell()
        logging.info("%s", text.replace("\n", " | "))

    return display


class Listener:
    def __init__(self, file, display, inbox):
        self.file = file
        self.display = display
        self.inbox = inbox
        self.cursor = self.file.read_text() if self.file.exists() else ""
        self.last = time.time()
        self.stale = False
        self.logged = 0

    def deliver(self, data):
        for event in unread(data, self.cursor):
            self.display(event)
        self.cursor = data["events"][-1]["id"] if data["events"] else "-"
        self.file.write_text(self.cursor)

    def update(self):
        now = time.time()
        while not self.inbox.empty():
            data = self.inbox.get()
            self.last = data["heartbeat"]
            if "events" in data:
                self.deliver(data)
            if now - self.logged > 60:
                logging.info("heartbeat %s", self.last)
                self.logged = now
        down = abs(now - self.last) > 60
        if down != self.stale:
            self.display(
                {
                    "level": "critical" if down else "ok",
                    "time": now,
                    "device": "Network Observer",
                    "kind": "Связь с мониторингом",
                    "port": "",
                    "context": "",
                    "detail": "Нет свежих данных с сервера"
                    if down
                    else "Данные снова поступают",
                }
            )
            self.stale = down


def main():
    import tkinter as tk

    base = Path(__file__).resolve().parent
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(message)s",
        handlers=[
            RotatingFileHandler(
                base / "events.log", maxBytes=2_000_000, backupCount=3, encoding="utf-8"
            )
        ],
    )
    root = tk.Tk()
    root.withdraw()
    display = window(root)
    inbox = queue.SimpleQueue()
    threading.Thread(target=receive, args=(inbox,), daemon=True).start()
    listener = Listener(base / "cursor.txt", display, inbox)

    def tick():
        listener.update()
        root.after(1000, tick)

    tick()
    root.mainloop()


if __name__ == "__main__":
    main()
