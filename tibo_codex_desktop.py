# -*- coding: utf-8 -*-
"""Tibo Codex Watch - Windows desktop app for X reset alerts to Feishu."""
from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import logging
import os
import queue
import re
import sys
import threading
import time
from ctypes import wintypes
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tkinter import messagebox, ttk
import tkinter as tk
from zoneinfo import ZoneInfo

import requests

APP_NAME = "Tibo Codex Watch"
X_USER = "thsottiaux"
API = "https://api.x.com/2"
TZ = ZoneInfo("Asia/Shanghai")
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_NAME = "TiboCodexWatch"
DATA_DIR = Path(os.environ.get("APPDATA", str(Path.home() / ".config"))) / "TiboCodexWatch"
DATA_DIR.mkdir(parents=True, exist_ok=True)
CONFIG = DATA_DIR / "config.json"
STATE = DATA_DIR / "state.json"
LOG = DATA_DIR / "tibo_codex_watch.log"
logging.basicConfig(filename=LOG, level=logging.INFO, encoding="utf-8",
                    format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(APP_NAME)


class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def protect(text: str) -> str:
    if not text:
        return ""
    raw = text.encode("utf-8")
    if os.name != "nt":
        return "plain:" + base64.b64encode(raw).decode("ascii")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    buf = ctypes.create_string_buffer(raw)
    src = DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    dst = DATA_BLOB()
    crypt32.CryptProtectData.argtypes = [ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR,
        ctypes.POINTER(DATA_BLOB), wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD,
        ctypes.POINTER(DATA_BLOB)]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    if not crypt32.CryptProtectData(ctypes.byref(src), APP_NAME, None, None, None, 1, ctypes.byref(dst)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return "dpapi:" + base64.b64encode(ctypes.string_at(dst.pbData, dst.cbData)).decode("ascii")
    finally:
        kernel32.LocalFree(ctypes.cast(dst.pbData, ctypes.c_void_p))


def unprotect(value: str) -> str:
    if not value:
        return ""
    if value.startswith("plain:"):
        return base64.b64decode(value[6:]).decode("utf-8")
    if not value.startswith("dpapi:"):
        return value
    if os.name != "nt":
        raise RuntimeError("该凭证是在 Windows 上加密的，只能在原 Windows 用户下解密。")
    raw = base64.b64decode(value[6:])
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    buf = ctypes.create_string_buffer(raw)
    src = DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    dst = DATA_BLOB()
    crypt32.CryptUnprotectData.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(DATA_BLOB), wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD,
        ctypes.POINTER(DATA_BLOB)]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    if not crypt32.CryptUnprotectData(ctypes.byref(src), None, None, None, None, 1, ctypes.byref(dst)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(dst.pbData, dst.cbData).decode("utf-8")
    finally:
        kernel32.LocalFree(ctypes.cast(dst.pbData, ctypes.c_void_p))


DEFAULTS = {"x_token": "", "webhook": "", "secret": "", "morning": "09:00",
            "evening": "18:00", "autostart": False, "last_runs": {}}


def load_config():
    cfg = dict(DEFAULTS)
    if CONFIG.exists():
        saved = json.loads(CONFIG.read_text(encoding="utf-8"))
        cfg.update(saved)
        cfg["x_token"] = unprotect(saved.get("x_token_enc", ""))
        cfg["webhook"] = unprotect(saved.get("webhook_enc", ""))
        cfg["secret"] = unprotect(saved.get("secret_enc", ""))
    return cfg


def save_config(cfg):
    data = {"x_token_enc": protect(cfg.get("x_token", "")),
            "webhook_enc": protect(cfg.get("webhook", "")),
            "secret_enc": protect(cfg.get("secret", "")),
            "morning": cfg.get("morning", "09:00"), "evening": cfg.get("evening", "18:00"),
            "autostart": bool(cfg.get("autostart")), "last_runs": cfg.get("last_runs", {})}
    tmp = CONFIG.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(CONFIG)


def set_autostart(enabled: bool):
    if os.name != "nt":
        if enabled:
            raise RuntimeError("开机自启动仅支持 Windows。")
        return
    import winreg
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
        if enabled:
            command = f'"{sys.executable}" --minimized' if getattr(sys, "frozen", False) else f'"{sys.executable}" "{Path(__file__).resolve()}" --minimized'
            winreg.SetValueEx(key, RUN_NAME, 0, winreg.REG_SZ, command)
        else:
            try:
                winreg.DeleteValue(key, RUN_NAME)
            except FileNotFoundError:
                pass


def api_get(path, token, params=None):
    r = requests.get(API + path, headers={"Authorization": "Bearer " + token},
                     params=params or {}, timeout=30)
    if r.status_code == 429:
        raise RuntimeError("X API 达到速率限制，请稍后再试。")
    if not r.ok:
        raise RuntimeError(f"X API HTTP {r.status_code}: {r.text[:500]}")
    return r.json()


def classify(text: str):
    t = text.lower()
    banked = "banked" in t
    has_reset = bool(re.search(r"\b(reset|resets|resetting)\b", t))
    context = any(x in t for x in ("codex", "usage limit", "quota", "banked", "reset day", "resetter"))
    if re.search(r"\breset(?:ting)?\b.{0,40}\b(password|router|device|machine|factory|database|settings)\b", t):
        return None
    if not banked and not (has_reset and context):
        return None
    if re.search(r"\breset\s+(?:is|has been|was)\s+(?:done|completed|complete)\b|\b(?:usage limits?|quotas?)\s+(?:have|has) been reset\b|\bwe(?:'ve| have) reset\b|\breset done\b", t):
        return "已确认完成"
    if re.search(r"\btomorrow\b|\bwill reset\b|\bglobal reset\b|\breset day\b|\bshould land\b|\bby (?:eod|midnight)\b", t):
        return "计划/时间公告"
    if banked:
        return "Banked 重置信号（待确认完成）"
    return "相关信号（待确认）"


def send_feishu(cfg, message):
    webhook = cfg.get("webhook", "").strip()
    if not webhook:
        raise RuntimeError("请先填写飞书机器人 Webhook。")
    payload = {"msg_type": "text", "content": {"text": message}}
    secret = cfg.get("secret", "").strip()
    if secret:
        ts = str(int(time.time()))
        sign = hmac.new((ts + "\n" + secret).encode("utf-8"), b"", hashlib.sha256).digest()
        payload.update(timestamp=ts, sign=base64.b64encode(sign).decode("utf-8"))
    r = requests.post(webhook, json=payload, timeout=20)
    if not r.ok:
        raise RuntimeError(f"飞书 HTTP {r.status_code}: {r.text[:400]}")
    try:
        result = r.json()
    except ValueError:
        result = {}
    code = result.get("code", result.get("StatusCode", 0)) if isinstance(result, dict) else 0
    if code not in (0, None):
        raise RuntimeError("飞书机器人拒绝消息：" + str(result))


def check_x(cfg):
    token = cfg.get("x_token", "").strip()
    if not token:
        raise RuntimeError("请先配置 X API Bearer Token。")
    state = {}
    if STATE.exists():
        try:
            state = json.loads(STATE.read_text(encoding="utf-8"))
        except Exception:
            logger.exception("读取状态文件失败，将进行初始扫描。")
    user_id = state.get("user_id")
    if not user_id:
        data = api_get("/users/by/username/" + X_USER, token).get("data") or {}
        user_id = data.get("id")
        if not user_id:
            raise RuntimeError("无法从 X API 获取 @" + X_USER + " 的用户 ID。")
    params = {"max_results": 100, "exclude": "retweets",
              "tweet.fields": "created_at,conversation_id,referenced_tweets"}
    since_id = state.get("last_seen_id")
    if since_id:
        params["since_id"] = str(since_id)
    else:
        start = datetime.now(timezone.utc) - timedelta(days=7)
        params["start_time"] = start.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    posts, newest = [], str(since_id) if since_id else None
    for _ in range(10):
        data = api_get(f"/users/{user_id}/tweets", token, params)
        posts.extend(data.get("data") or [])
        meta = data.get("meta") or {}
        if meta.get("newest_id") and (newest is None or int(meta["newest_id"]) > int(newest)):
            newest = str(meta["newest_id"])
        nxt = meta.get("next_token")
        if not nxt:
            break
        params["pagination_token"] = nxt
    posts.sort(key=lambda p: p.get("created_at", ""))
    alerts = [(p, classify(p.get("text", ""))) for p in posts]
    alerts = [(p, s) for p, s in alerts if s]
    for post, status in alerts:
        created = post.get("created_at", "")
        if created:
            created = datetime.fromisoformat(created.replace("Z", "+00:00")).astimezone(TZ).strftime("%Y-%m-%d %H:%M:%S")
        message = (f"🔔 Tibo / Codex 重置动态\n状态：{status}\n账号：@{X_USER}\n"
                   f"时间：{created}\n\n原文：\n{post.get('text', '').strip()}\n\n"
                   f"原帖：https://x.com/{X_USER}/status/{post['id']}")
        send_feishu(cfg, message)
    # Advance the cursor only after every alert has been delivered successfully.
    if newest:
        state["last_seen_id"] = newest
    state["user_id"] = str(user_id)
    state["last_checked_at"] = datetime.now(timezone.utc).isoformat()
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(STATE)
    return f"检查完成：获取 {len(posts)} 条新博文，发现 {len(alerts)} 条重置信号。"


class App:
    def __init__(self, root):
        self.root = root
        root.title(APP_NAME)
        root.geometry("760x620")
        root.minsize(680, 560)
        self.cfg = load_config()
        self.events = queue.Queue()
        self.worker = None
        self.job_lock = threading.Lock()
        self.token = tk.StringVar(value=self.cfg["x_token"])
        self.webhook = tk.StringVar(value=self.cfg["webhook"])
        self.secret = tk.StringVar(value=self.cfg["secret"])
        self.morning = tk.StringVar(value=self.cfg["morning"])
        self.evening = tk.StringVar(value=self.cfg["evening"])
        self.autostart = tk.BooleanVar(value=self.cfg["autostart"])
        self.show_token = tk.BooleanVar(value=False)
        self.status = tk.StringVar(value="就绪")
        self.build_ui()
        root.protocol("WM_DELETE_WINDOW", self.minimize)
        root.after(250, self.poll_events)
        root.after(5000, self.scheduler)
        if "--minimized" in sys.argv:
            root.after(300, root.iconify)
        self.log("程序已启动。关闭窗口会最小化，后台继续运行。")

    def build_ui(self):
        outer = ttk.Frame(self.root, padding=16)
        outer.pack(fill="both", expand=True)
        ttk.Label(outer, text="Tibo Codex Watch", font=("Microsoft YaHei UI", 17, "bold")).pack(anchor="w")
        ttk.Label(outer, text="监控 @thsottiaux 的 Codex 重置动态，并将新信号推送到飞书群。").pack(anchor="w", pady=(2, 12))
        box = ttk.LabelFrame(outer, text="连接配置", padding=12)
        box.pack(fill="x", pady=(0, 10))
        box.columnconfigure(1, weight=1)
        ttk.Label(box, text="X API Bearer Token").grid(row=0, column=0, sticky="w", padx=(0, 8), pady=5)
        self.token_entry = ttk.Entry(box, textvariable=self.token, show="•")
        self.token_entry.grid(row=0, column=1, sticky="ew", pady=5)
        ttk.Checkbutton(box, text="显示", variable=self.show_token, command=lambda: self.token_entry.configure(show="" if self.show_token.get() else "•")).grid(row=0, column=2, padx=6)
        ttk.Label(box, text="飞书 Webhook").grid(row=1, column=0, sticky="w", padx=(0, 8), pady=5)
        ttk.Entry(box, textvariable=self.webhook).grid(row=1, column=1, columnspan=2, sticky="ew", pady=5)
        ttk.Label(box, text="飞书签名密钥（未启用签名可留空）").grid(row=2, column=0, sticky="w", padx=(0, 8), pady=5)
        ttk.Entry(box, textvariable=self.secret, show="•").grid(row=2, column=1, columnspan=2, sticky="ew", pady=5)

        sched = ttk.LabelFrame(outer, text="监控计划", padding=12)
        sched.pack(fill="x", pady=(0, 10))
        ttk.Label(sched, text="上午检查").grid(row=0, column=0, sticky="w")
        ttk.Entry(sched, textvariable=self.morning, width=10).grid(row=0, column=1, sticky="w", padx=(8, 25))
        ttk.Label(sched, text="下午检查").grid(row=0, column=2, sticky="w")
        ttk.Entry(sched, textvariable=self.evening, width=10).grid(row=0, column=3, sticky="w", padx=(8, 0))
        ttk.Label(sched, text="时区：北京时间 Asia/Shanghai").grid(row=1, column=0, columnspan=4, sticky="w", pady=(6, 0))
        ttk.Checkbutton(sched, text="随 Windows 用户登录自动启动", variable=self.autostart).grid(row=2, column=0, columnspan=4, sticky="w", pady=(8, 0))

        actions = ttk.Frame(outer)
        actions.pack(fill="x", pady=(0, 10))
        ttk.Button(actions, text="保存设置", command=self.save).pack(side="left")
        ttk.Button(actions, text="测试飞书", command=self.test_feishu).pack(side="left", padx=7)
        ttk.Button(actions, text="立即检查", command=self.check_now).pack(side="left")
        ttk.Button(actions, text="退出程序", command=self.exit).pack(side="right")
        status = ttk.Frame(outer)
        status.pack(fill="x", pady=(0, 6))
        ttk.Label(status, text="运行状态：").pack(side="left")
        ttk.Label(status, textvariable=self.status).pack(side="left")
        logbox = ttk.LabelFrame(outer, text="运行日志", padding=8)
        logbox.pack(fill="both", expand=True)
        self.log_text = tk.Text(logbox, height=12, wrap="word", bg="#101923", fg="#d8e2ee", font=("Consolas", 9))
        scroll = ttk.Scrollbar(logbox, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.log_text.configure(state="disabled")
        ttk.Label(outer, text=f"配置和日志目录：{DATA_DIR}").pack(anchor="w", pady=(7, 0))

    def log(self, text):
        stamp = datetime.now().strftime("%H:%M:%S")
        self.log_text.configure(state="normal")
        self.log_text.insert("end", f"[{stamp}] {text}\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")
        logger.info(text)

    def collect(self):
        m, e = self.morning.get().strip(), self.evening.get().strip()
        for value in (m, e):
            if not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", value):
                raise ValueError("时间格式必须为 HH:MM，例如 09:00。")
        hook = self.webhook.get().strip()
        if hook and not hook.startswith("https://open.feishu.cn/open-apis/bot/v2/hook/"):
            raise ValueError("飞书 Webhook 地址格式不正确。")
        return {"x_token": self.token.get().strip(), "webhook": hook,
                "secret": self.secret.get().strip(), "morning": m, "evening": e,
                "autostart": self.autostart.get(), "last_runs": self.cfg.get("last_runs", {})}

    def save(self, quiet=False):
        try:
            cfg = self.collect()
            set_autostart(cfg["autostart"])
            save_config(cfg)
            self.cfg = cfg
            if not quiet:
                self.log("设置已保存，敏感信息使用 Windows DPAPI 加密。")
                self.status.set("设置已保存")
                messagebox.showinfo(APP_NAME, "设置保存成功。")
            return True
        except Exception as exc:
            if not quiet:
                messagebox.showerror(APP_NAME, str(exc))
            self.events.put(("error", "保存设置失败：" + str(exc)))
            return False

    def start_job(self, label, fn, require_x=True):
        if self.worker and self.worker.is_alive():
            self.log("已有任务正在执行，本次操作已跳过。")
            return
        if not self.save(quiet=True):
            return
        if require_x and not self.cfg["x_token"]:
            messagebox.showwarning(APP_NAME, "请先填写 X API Bearer Token。")
            return
        self.worker = threading.Thread(target=self.job, args=(label, fn), daemon=True)
        self.worker.start()

    def job(self, label, fn):
        if not self.job_lock.acquire(blocking=False):
            return
        try:
            self.events.put(("status", "正在执行：" + label))
            result = fn()
            self.events.put(("log", label + "：" + str(result)))
            self.events.put(("status", "运行中 · 等待下一次检查"))
        except Exception as exc:
            logger.exception("%s failed", label)
            self.events.put(("error", label + "失败：" + str(exc)))
        finally:
            self.job_lock.release()

    def poll_events(self):
        try:
            while True:
                kind, msg = self.events.get_nowait()
                self.log(msg)
                if kind == "status":
                    self.status.set(msg)
                elif kind == "error":
                    self.status.set("执行失败，请查看日志")
        except queue.Empty:
            pass
        if self.root.winfo_exists():
            self.root.after(250, self.poll_events)

    def test_feishu(self):
        self.start_job("飞书测试", lambda: (send_feishu(self.cfg, "✅ Tibo / Codex 监控程序连接测试成功。\n发现新的 Codex 重置信号时，将推送原帖链接和状态。") or "测试消息已发送"), require_x=False)

    def check_now(self):
        self.start_job("立即检查", lambda: check_x(self.cfg))

    def scheduler(self):
        try:
            cfg = self.collect()
            now = datetime.now(TZ)
            slot = now.strftime("%H:%M")
            if slot in (cfg["morning"], cfg["evening"]):
                marker = now.strftime("%Y-%m-%d ") + slot
                if self.cfg.get("last_runs", {}).get(slot) != marker:
                    self.cfg.setdefault("last_runs", {})[slot] = marker
                    cfg["last_runs"] = self.cfg["last_runs"]
                    save_config(cfg)
                    self.cfg = cfg
                    self.start_job("定时检查 " + slot, lambda: check_x(self.cfg))
        except Exception as exc:
            self.events.put(("error", "定时调度异常：" + str(exc)))
        if self.root.winfo_exists():
            self.root.after(5000, self.scheduler)

    def minimize(self):
        self.root.iconify()
        self.status.set("已最小化 · 后台监控仍在运行")

    def exit(self):
        if messagebox.askyesno(APP_NAME, "确定退出吗？退出后定时检查将停止。"):
            self.root.destroy()


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
