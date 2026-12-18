# -*- coding: utf-8 -*-
"""Tibo Codex Watch: hourly public RSS monitor for @thsottiaux with Feishu alerts."""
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
from email.utils import parsedate_to_datetime
from html import unescape
from html.parser import HTMLParser
from pathlib import Path
from tkinter import messagebox, ttk
import tkinter as tk
from urllib.parse import urlsplit, urlunsplit
from xml.etree import ElementTree as ET
from zoneinfo import ZoneInfo

import requests

APP_NAME = "Tibo Codex Watch"
X_USER = "thsottiaux"
DEFAULT_RSS = "https://rsshub.app/twitter/user/thsottiaux"
PUBLIC_RSSHUB_HOSTS = [
    "rsshub.app",
    "rsshub.rssforever.com",
    "hub.slarker.me",
    "rsshub.pseudoyu.com",
    "rsshub.rss.tips",
    "rsshub.ktachibana.party",
    "rsshub.woodland.cafe",
    "rss.owo.nz",
]
LAST_RSS_SOURCE = ""
TZ = ZoneInfo("Asia/Shanghai")
CHECK_INTERVAL_MINUTES = 60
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
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(DATA_BLOB),
        wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)
    ]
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
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(DATA_BLOB),
        wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    if not crypt32.CryptUnprotectData(ctypes.byref(src), None, None, None, None, 1, ctypes.byref(dst)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(dst.pbData, dst.cbData).decode("utf-8")
    finally:
        kernel32.LocalFree(ctypes.cast(dst.pbData, ctypes.c_void_p))


DEFAULTS = {
    "rss_url": DEFAULT_RSS,
    "webhook": "",
    "secret": "",
    "autostart": False,
}


def load_config():
    cfg = dict(DEFAULTS)
    if CONFIG.exists():
        saved = json.loads(CONFIG.read_text(encoding="utf-8"))
        cfg["rss_url"] = saved.get("rss_url", DEFAULT_RSS)
        # Preserve Feishu settings saved by earlier X-API and RSS builds.
        cfg["webhook"] = unprotect(saved.get("webhook_enc", saved.get("webhook", "")))
        cfg["secret"] = unprotect(saved.get("secret_enc", saved.get("secret", "")))
        cfg["autostart"] = bool(saved.get("autostart", False))
    return cfg


def save_config(cfg):
    data = {
        "rss_url": cfg.get("rss_url", DEFAULT_RSS),
        "webhook_enc": protect(cfg.get("webhook", "")),
        "secret_enc": protect(cfg.get("secret", "")),
        "autostart": bool(cfg.get("autostart")),
    }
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
            if getattr(sys, "frozen", False):
                command = f'"{sys.executable}" --minimized'
            else:
                command = f'"{sys.executable}" "{Path(__file__).resolve()}" --minimized'
            winreg.SetValueEx(key, RUN_NAME, 0, winreg.REG_SZ, command)
        else:
            try:
                winreg.DeleteValue(key, RUN_NAME)
            except FileNotFoundError:
                pass


class HTMLText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.skip_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag.lower() in ("script", "style"):
            self.skip_depth += 1

    def handle_endtag(self, tag):
        if tag.lower() in ("script", "style") and self.skip_depth:
            self.skip_depth -= 1

    def handle_data(self, data):
        if not self.skip_depth:
            self.parts.append(data)

    def text(self):
        return " ".join(" ".join(self.parts).split())


def clean_html(value: str) -> str:
    parser = HTMLText()
    parser.feed(unescape(value or ""))
    return parser.text()


def local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].split(":")[-1].lower()


def child_value(entry, names):
    for child in list(entry):
        if local_name(child.tag) in names:
            if child.text:
                return child.text.strip()
            href = child.attrib.get("href")
            if href:
                return href.strip()
    return ""


def parse_feed(xml_text: str):
    root = ET.fromstring(xml_text)
    entries = [node for node in root.iter() if local_name(node.tag) in ("item", "entry")]
    items = []
    for entry in entries:
        title = clean_html(child_value(entry, {"title"}))
        description = child_value(entry, {"description", "encoded", "summary", "content"})
        description = clean_html(description)
        text = description or title
        if title and description and title.lower() not in description.lower():
            text = title + "\n" + description

        link = child_value(entry, {"link"})
        guid = child_value(entry, {"guid", "id"})
        identity = link + " " + guid
        match = re.search(r"/status/(\d+)", identity)
        post_id = match.group(1) if match else (guid or link)
        if not post_id:
            post_id = hashlib.sha256((title + "|" + description).encode("utf-8")).hexdigest()

        published = child_value(entry, {"pubdate", "published", "updated", "date"})
        published_iso = ""
        if published:
            try:
                dt = parsedate_to_datetime(published)
            except (TypeError, ValueError):
                try:
                    dt = datetime.fromisoformat(published.replace("Z", "+00:00"))
                except ValueError:
                    dt = None
            if dt:
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                published_iso = dt.astimezone(timezone.utc).isoformat()

        if text.strip():
            items.append({
                "id": str(post_id),
                "text": text.strip(),
                "url": link or (f"https://x.com/{X_USER}/status/{post_id}" if match else f"https://x.com/{X_USER}"),
                "published": published_iso,
            })

    # Stable oldest-to-newest processing, while retaining feed order for undated entries.
    dated = [item for item in items if item["published"]]
    undated = [item for item in items if not item["published"]]
    dated.sort(key=lambda item: item["published"])
    return dated + undated


def rss_candidate_urls(feed_url):
    """Use the configured RSSHub endpoint first, then documented public instances."""
    parts = urlsplit(feed_url)
    candidates = [feed_url]
    if parts.scheme != "https" or not parts.path.startswith("/twitter/user/"):
        return candidates
    current_host = (parts.hostname or "").lower()
    if current_host not in PUBLIC_RSSHUB_HOSTS:
        return candidates
    for host in PUBLIC_RSSHUB_HOSTS:
        if host == current_host:
            continue
        candidates.append(urlunsplit((parts.scheme, host, parts.path, parts.query, "")))
    return candidates


def fetch_rss(cfg):
    global LAST_RSS_SOURCE
    feed_url = cfg.get("rss_url", DEFAULT_RSS).strip()
    if not feed_url.startswith("https://"):
        raise RuntimeError("RSS 订阅地址必须以 https:// 开头。")

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) TiboCodexWatch/2.2",
        "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.8",
    }
    failures = []
    for candidate in rss_candidate_urls(feed_url):
        host = urlsplit(candidate).hostname or candidate
        try:
            response = requests.get(candidate, headers=headers, timeout=18)
            if not response.ok:
                failures.append(f"{host}: HTTP {response.status_code}")
                logger.warning("RSS instance %s returned HTTP %s", host, response.status_code)
                continue
            try:
                items = parse_feed(response.text)
            except ET.ParseError:
                failures.append(f"{host}: 返回内容不是有效 RSS/XML")
                logger.warning("RSS instance %s returned non-XML content", host)
                continue
            if not items:
                failures.append(f"{host}: RSS 中没有可解析博文")
                logger.warning("RSS instance %s returned an empty feed", host)
                continue

            LAST_RSS_SOURCE = candidate
            if candidate != feed_url:
                logger.warning("Primary RSS instance failed; using fallback %s", host)
            return items

        except requests.RequestException as exc:
            failures.append(f"{host}: {type(exc).__name__}")
            logger.warning("RSS instance %s request failed: %s", host, exc)

    summary = "；".join(failures)
    raise RuntimeError(
        "所有公共 RSSHub 实例均未能获取 Tibo 时间线。"
        "这可能是 RSSHub 的 X 路由暂时不可用或被 X 限制。"
        f"各实例结果：{summary}"
    )


def classify(text: str):
    t = text.lower()
    banked = "banked" in t
    has_reset = bool(re.search(r"\b(reset|resets|resetting)\b", t))
    context = any(word in t for word in (
        "codex", "usage limit", "usage limits", "quota", "banked", "reset day"
    ))
    if re.search(r"\breset(?:ting)?\b.{0,40}\b(password|router|device|machine|factory|database|settings)\b", t):
        return None
    if not banked and not (has_reset and context):
        return None
    if re.search(
        r"\breset\s+(?:is|has been|was)\s+(?:done|completed|complete)\b|"
        r"\b(?:usage limits?|quotas?)\s+(?:have|has) been reset\b|"
        r"\bwe(?:'ve| have) reset\b|\breset done\b",
        t,
    ):
        return "已确认完成"
    if re.search(
        r"\btomorrow\b|\bwill reset\b|\bglobal reset\b|\breset day\b|"
        r"\bshould land\b|\bby (?:eod|midnight)\b|\breset in\b|\breset at\b",
        t,
    ):
        return "计划/时间公告"
    if banked:
        return "Banked 重置信号（待确认完成）"
    return "相关信号（待确认）"


def send_feishu(cfg, message: str):
    webhook = cfg.get("webhook", "").strip()
    if not webhook:
        raise RuntimeError("请先填写飞书机器人 Webhook。")
    payload = {"msg_type": "text", "content": {"text": message}}
    secret = cfg.get("secret", "").strip()
    if secret:
        timestamp = str(int(time.time()))
        signature = hmac.new(
            (timestamp + "\n" + secret).encode("utf-8"), b"", hashlib.sha256
        ).digest()
        payload.update(timestamp=timestamp, sign=base64.b64encode(signature).decode("utf-8"))
    response = requests.post(webhook, json=payload, timeout=20)
    if not response.ok:
        raise RuntimeError(f"飞书 HTTP {response.status_code}: {response.text[:400]}")
    try:
        result = response.json()
    except ValueError:
        result = {}
    code = result.get("code", result.get("StatusCode", 0)) if isinstance(result, dict) else 0
    if code not in (0, None):
        raise RuntimeError("飞书机器人拒绝消息：" + str(result))


def check_rss(cfg):
    items = fetch_rss(cfg)
    state = {}
    if STATE.exists():
        try:
            state = json.loads(STATE.read_text(encoding="utf-8"))
        except Exception:
            logger.exception("读取状态文件失败，将重新建立 RSS 基线。")

    current_ids = [item["id"] for item in items]
    seen = set(state.get("rss_seen_ids", []))

    # First run: establish a baseline to avoid sending old posts as fresh alerts.
    if not state.get("rss_initialized"):
        state["rss_initialized"] = True
        state["rss_seen_ids"] = current_ids[-500:]
        state["last_checked_at"] = datetime.now(timezone.utc).isoformat()
        tmp = STATE.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(STATE)
        return (
            f"RSS 首次连接成功，获取 {len(items)} 条可见博文，已建立基线；"
            "从下一次检查开始识别新动态。"
        )

    new_items = [item for item in items if item["id"] not in seen]
    alerts = [(item, classify(item.get("text", ""))) for item in new_items]
    alerts = [(item, status) for item, status in alerts if status]

    # Do not advance the seen-ID cursor until every matching Feishu alert is delivered.
    for item, status in alerts:
        created = item.get("published", "")
        if created:
            try:
                created = datetime.fromisoformat(created).astimezone(TZ).strftime("%Y-%m-%d %H:%M:%S")
            except ValueError:
                pass
        post_url = item.get("url") or f"https://x.com/{X_USER}"
        message = (
            f"🔔 Tibo / Codex 重置动态\n状态：{status}\n账号：@{X_USER}\n"
            f"时间：{created or 'RSS 未提供时间'}\n\n原文：\n{item.get('text', '').strip()}\n\n"
            f"原帖：{post_url}"
        )
        send_feishu(cfg, message)

    merged = list(dict.fromkeys(state.get("rss_seen_ids", []) + current_ids))
    state["rss_seen_ids"] = merged[-500:]
    state["rss_initialized"] = True
    state["last_checked_at"] = datetime.now(timezone.utc).isoformat()
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(STATE)
    return (
        f"RSS 检查完成：当前获取 {len(items)} 条可见博文，"
        f"发现 {len(new_items)} 条新博文、{len(alerts)} 条重置信号。"
    )


class App:
    def __init__(self, root):
        self.root = root
        root.title(APP_NAME)
        root.geometry("790x630")
        root.minsize(700, 570)
        self.cfg = load_config()
        self.events = queue.Queue()
        self.worker = None
        self.job_lock = threading.Lock()
        self.rss_url = tk.StringVar(value=self.cfg["rss_url"])
        self.webhook = tk.StringVar(value=self.cfg["webhook"])
        self.secret = tk.StringVar(value=self.cfg["secret"])
        self.autostart = tk.BooleanVar(value=self.cfg["autostart"])
        self.status = tk.StringVar(value="就绪")
        self.next_check_at = datetime.now(timezone.utc) + timedelta(minutes=CHECK_INTERVAL_MINUTES)
        self.build_ui()
        root.protocol("WM_DELETE_WINDOW", self.minimize)
        root.after(250, self.poll_events)
        root.after(3000, self.startup_check)
        root.after(5000, self.scheduler)
        if "--minimized" in sys.argv:
            root.after(300, root.iconify)
        self.log("程序已启动。使用免费公共 RSS，不调用 X Developer API。")
        self.log("启动后立即检查一次，之后每 60 分钟自动检查。")

    def build_ui(self):
        outer = ttk.Frame(self.root, padding=16)
        outer.pack(fill="both", expand=True)
        ttk.Label(outer, text="Tibo Codex Watch", font=("Microsoft YaHei UI", 17, "bold")).pack(anchor="w")
        ttk.Label(
            outer,
            text="免费公共 RSS 监控 @thsottiaux；不需要 X 登录、Bearer Token 或 API Credits。",
        ).pack(anchor="w", pady=(2, 12))

        box = ttk.LabelFrame(outer, text="连接配置", padding=12)
        box.pack(fill="x", pady=(0, 10))
        box.columnconfigure(1, weight=1)
        ttk.Label(box, text="RSS 订阅地址").grid(row=0, column=0, sticky="w", padx=(0, 8), pady=5)
        ttk.Entry(box, textvariable=self.rss_url).grid(row=0, column=1, columnspan=2, sticky="ew", pady=5)
        ttk.Label(box, text="飞书 Webhook").grid(row=1, column=0, sticky="w", padx=(0, 8), pady=5)
        ttk.Entry(box, textvariable=self.webhook).grid(row=1, column=1, columnspan=2, sticky="ew", pady=5)
        ttk.Label(box, text="飞书签名密钥（未启用签名可留空）").grid(row=2, column=0, sticky="w", padx=(0, 8), pady=5)
        ttk.Entry(box, textvariable=self.secret, show="•").grid(row=2, column=1, columnspan=2, sticky="ew", pady=5)

        sched = ttk.LabelFrame(outer, text="监控计划", padding=12)
        sched.pack(fill="x", pady=(0, 10))
        ttk.Label(sched, text="自动检查间隔：每 60 分钟一次").grid(row=0, column=0, columnspan=3, sticky="w")
        ttk.Label(sched, text="时区：北京时间 Asia/Shanghai").grid(row=1, column=0, columnspan=3, sticky="w", pady=(6, 0))
        ttk.Checkbutton(
            sched, text="随 Windows 用户登录自动启动", variable=self.autostart
        ).grid(row=2, column=0, columnspan=3, sticky="w", pady=(8, 0))

        actions = ttk.Frame(outer)
        actions.pack(fill="x", pady=(0, 10))
        ttk.Button(actions, text="保存设置", command=self.save).pack(side="left")
        ttk.Button(actions, text="测试 RSS", command=self.test_rss).pack(side="left", padx=7)
        ttk.Button(actions, text="测试飞书", command=self.test_feishu).pack(side="left")
        ttk.Button(actions, text="立即检查", command=self.check_now).pack(side="left", padx=7)
        ttk.Button(actions, text="退出程序", command=self.exit).pack(side="right")

        status = ttk.Frame(outer)
        status.pack(fill="x", pady=(0, 6))
        ttk.Label(status, text="运行状态：").pack(side="left")
        ttk.Label(status, textvariable=self.status).pack(side="left")
        logbox = ttk.LabelFrame(outer, text="运行日志", padding=8)
        logbox.pack(fill="both", expand=True)
        self.log_text = tk.Text(
            logbox, height=12, wrap="word", bg="#101923", fg="#d8e2ee", font=("Consolas", 9)
        )
        scroll = ttk.Scrollbar(logbox, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.log_text.configure(state="disabled")
        ttk.Label(outer, text=f"配置和日志目录：{DATA_DIR}").pack(anchor="w", pady=(7, 0))

    def log(self, text):
        stamp = datetime.now(TZ).strftime("%Y-%m-%d %H:%M:%S")
        self.log_text.configure(state="normal")
        self.log_text.insert("end", f"[{stamp}] {text}\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")
        logger.info(text)

    def collect(self):
        feed_url = self.rss_url.get().strip()
        if not feed_url.startswith("https://"):
            raise ValueError("RSS 订阅地址必须以 https:// 开头。")
        webhook = self.webhook.get().strip()
        if webhook and not webhook.startswith("https://open.feishu.cn/open-apis/bot/v2/hook/"):
            raise ValueError("飞书 Webhook 地址格式不正确。")
        return {
            "rss_url": feed_url,
            "webhook": webhook,
            "secret": self.secret.get().strip(),
            "autostart": self.autostart.get(),
        }

    def save(self, quiet=False):
        try:
            cfg = self.collect()
            set_autostart(cfg["autostart"])
            save_config(cfg)
            self.cfg = cfg
            if not quiet:
                self.log("设置已保存；飞书凭证使用 Windows DPAPI 加密。")
                self.status.set("设置已保存")
                messagebox.showinfo(APP_NAME, "设置保存成功。")
            return True
        except Exception as exc:
            if not quiet:
                messagebox.showerror(APP_NAME, str(exc))
            self.events.put(("error", "保存设置失败：" + str(exc)))
            return False

    def start_job(self, label, fn, require_feed=True):
        if self.worker and self.worker.is_alive():
            self.log("已有任务正在执行，本次操作已跳过。")
            return
        if not self.save(quiet=True):
            return
        if require_feed and not self.cfg["rss_url"]:
            messagebox.showwarning(APP_NAME, "请先填写 RSS 订阅地址。")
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
            self.events.put(("status", "运行中 · 每 60 分钟自动检查"))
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

    def startup_check(self):
        self.start_job("启动检查", lambda: check_rss(self.cfg), require_feed=True)

    def test_rss(self):
        self.start_job(
            "RSS 连接测试",
            lambda: f"连接成功，当前可读取 {len(fetch_rss(self.cfg))} 条可见博文。",
            require_feed=True,
        )

    def test_feishu(self):
        self.start_job(
            "飞书测试",
            lambda: (
                send_feishu(
                    self.cfg,
                    "✅ Tibo / Codex 监控程序连接测试成功。\n"
                    "当前使用免费公共 RSS，每 60 分钟检查一次，不调用 X Developer API。",
                )
                or "测试消息已发送。"
            ),
            require_feed=False,
        )

    def check_now(self):
        self.start_job("手动检查", lambda: check_rss(self.cfg), require_feed=True)

    def scheduler(self):
        try:
            now = datetime.now(timezone.utc)
            if now >= self.next_check_at:
                self.next_check_at = now + timedelta(minutes=CHECK_INTERVAL_MINUTES)
                self.start_job("每小时定时检查", lambda: check_rss(self.cfg), require_feed=True)
        except Exception as exc:
            self.events.put(("error", "定时调度异常：" + str(exc)))
        if self.root.winfo_exists():
            self.root.after(5000, self.scheduler)

    def minimize(self):
        self.root.iconify()
        self.status.set("已最小化 · 后台每 60 分钟检查")

    def exit(self):
        if messagebox.askyesno(APP_NAME, "确定退出吗？退出后定时检查将停止。"):
            self.root.destroy()


def main():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
