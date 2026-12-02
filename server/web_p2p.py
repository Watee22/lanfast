#!/usr/bin/env python3
"""
LanFast 公网网页快传服务（WebRTC P2P 直连 + 服务器中转跨网传输，纯 Python 3.8+ 标准库，零第三方依赖）

工作原理：
  1. 任意两台设备（iPhone / 安卓 / Meta Quest / Mac / Windows）无需安装任何 App，
     打开浏览器访问同一个网址即可各自获得一个 6 位数字验证码（或扫码直连）；
  2. 同局域网或可打洞网络下：默认优先走 WebRTC DataChannel（DTLS 端到端加密），
     文件点对点直传、0 服务器流量、内网满速；
  3. 脱离局域网（4G/5G、跨网、对称型 NAT、防火墙拦截 UDP）时：
     支持自动降级或手动一键切换「服务器中转模式」，通过本服务器流式分片上传 + 支持 Range 断点续传的
     HTTP 流式下载，跨公网稳定互传文字与大文件（临时缓存自动过期清理，不长期留存）。

启动示例：
  python3 web_p2p.py --host 0.0.0.0 --port 53534
  python3 web_p2p.py --host 0.0.0.0 --port 53534 --max-file-mb 2048 --relay-ttl 1800
  python3 web_p2p.py --host 0.0.0.0 --port 443 --cert fullchain.pem --key privkey.pem
  （或前面挂 Caddy / Nginx 反代自动签发 HTTPS 证书，iPhone Safari 完美兼容）
"""
import argparse
import atexit
import hmac
import json
import logging
import mimetypes
import os
import queue
import secrets
import shutil
import ssl
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlparse

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("lanfast-webp2p")

MAX_PIN_FAILS = 5
PIN_LOCK_SECONDS = 30
CLIENT_TIMEOUT = 65
RELAY_CHUNK_SIZE = 4 * 1024 * 1024       # 单次分片上传 4 MB（友好穿透 Nginx / Cloudflare 限制）
RELAY_IO_CHUNK = 256 * 1024              # 服务器流式读写块 256 KB
UPLOAD_IDLE_TIMEOUT = 180                # 未完成上传闲置超时清理（秒）

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no,viewport-fit=cover">
<meta name="apple-mobile-web-app-capable" content="yes">
<title>LanFast 公网快传（P2P + 中转）</title>
<style>
  :root {
    --blue: #2563eb; --blue-dark: #1d4ed8; --bg: #f3f4f6; --card: #ffffff;
    --text: #111827; --muted: #6b7280; --border: #e5e7eb; --green: #065f46;
  }
  * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
  html, body { margin: 0; padding: 0; height: 100%; background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", "Microsoft YaHei", sans-serif; }
  .hidden { display: none !important; }

  .app { height: 100%; max-width: 960px; margin: 0 auto; display: flex; flex-direction: column; background: var(--bg); }

  /* 首页：本机验证码 + 好友列表 */
  #homeView { flex: 1; display: flex; flex-direction: column; overflow: hidden; }
  .pin-card { margin: 12px 12px 8px; padding: 14px 16px; background: #eff6ff; border: 1px solid #bfdbfe;
    border-radius: 16px; }
  .pin-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
  .pin-lbl { font-size: 12px; color: #1e3a8a; font-weight: 600; }
  .pin-val { font-size: 28px; font-weight: 800; letter-spacing: 4px; color: var(--blue); cursor: pointer;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; margin-top: 2px; }
  .pin-ops { display: flex; gap: 6px; }
  .btn-lite { border: 1px solid #93c5fd; background: #fff; color: var(--blue); border-radius: 9px;
    padding: 7px 11px; font-size: 12px; font-weight: 600; cursor: pointer; }
  .lan-bar { margin-top: 10px; padding: 7px 10px; background: #fff; border-radius: 10px; border: 1px solid #dbeafe;
    font-size: 12px; color: #475569; display: flex; justify-content: space-between; align-items: center; gap: 8px; }

  .add-bar { margin: 0 12px 6px; display: flex; gap: 8px; }
  .mode-row { margin: 0 14px 10px; display: flex; align-items: center; gap: 6px; font-size: 12px; color: #475569; cursor: pointer; user-select: none; }
  .mode-row input { width: 15px; height: 15px; accent-color: var(--blue); }
  .topbar-sub.relay { color: #1d4ed8; }
  .btn-mode { border-color: #93c5fd; background: #eff6ff; color: var(--blue); }
  .add-input { flex: 1; padding: 11px 14px; border: 1.5px solid #cbd5e1; border-radius: 12px; background: #fff;
    font-size: 18px; font-weight: 700; letter-spacing: 4px; text-align: center; outline: none;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .add-input:focus { border-color: var(--blue); }
  .add-btn { border: none; background: var(--blue); color: #fff; border-radius: 12px; padding: 0 18px;
    font-size: 15px; font-weight: 600; cursor: pointer; flex-shrink: 0; }
  .add-btn:disabled { opacity: .6; }

  .sec-title { padding: 2px 14px 6px; font-size: 13px; font-weight: 700; color: #374151; }
  #friendList { flex: 1; overflow-y: auto; padding: 0 12px 12px; display: flex; flex-direction: column; gap: 8px; }
  .friend-item { background: #fff; border-radius: 14px; padding: 12px 14px; display: flex; align-items: center;
    justify-content: space-between; gap: 10px; box-shadow: 0 1px 2px rgba(0,0,0,.04); cursor: pointer; }
  .friend-name { font-size: 15px; font-weight: 700; color: var(--text); }
  .friend-preview { font-size: 12px; color: var(--muted); margin-top: 3px; white-space: nowrap;
    overflow: hidden; text-overflow: ellipsis; max-width: 65vw; }
  .badge { background: #ef4444; color: #fff; font-size: 11px; font-weight: 700; padding: 2px 8px;
    border-radius: 999px; }
  .empty { text-align: center; color: var(--muted); font-size: 13px; line-height: 1.7; padding: 40px 24px; }
  .footer { padding: 8px 14px calc(8px + env(safe-area-inset-bottom)); font-size: 11px; color: var(--muted);
    display: flex; justify-content: space-between; align-items: center; }

  /* 独立对话窗口 */
  #chatView { flex: 1; display: flex; flex-direction: column; overflow: hidden; }
  .topbar { display: flex; align-items: center; gap: 8px; padding: 9px 10px; background: #fff;
    border-bottom: 1px solid var(--border); flex-shrink: 0; }
  .topbar-mid { flex: 1; min-width: 0; }
  .topbar-title { font-size: 15px; font-weight: 700; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .topbar-sub { font-size: 11px; color: var(--green); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .btn-sm { border: 1px solid var(--border); background: #f9fafb; color: var(--text); border-radius: 8px;
    padding: 6px 10px; font-size: 12px; font-weight: 600; cursor: pointer; flex-shrink: 0; }

  #msgs { flex: 1; overflow-y: auto; padding: 12px; display: flex; flex-direction: column; gap: 10px;
    -webkit-overflow-scrolling: touch; }
  .row { display: flex; flex-direction: column; max-width: 84%; }
  .row.in { align-self: flex-start; align-items: flex-start; }
  .row.out { align-self: flex-end; align-items: flex-end; }
  .meta { font-size: 11px; color: var(--muted); margin: 0 4px 3px; }
  .bubble { background: #fff; border-radius: 14px; padding: 10px 13px; font-size: 15px; line-height: 1.45;
    word-break: break-word; white-space: pre-wrap; box-shadow: 0 1px 2px rgba(0,0,0,.05); }
  .row.out .bubble { background: #dbeafe; }
  .row.err .bubble { background: #fee2e2; color: #b91c1c; }
  .ops { display: flex; gap: 14px; margin-top: 6px; font-size: 12px; }
  .op-copy { color: var(--blue); cursor: pointer; }
  .op-del { color: #ef4444; cursor: pointer; }
  .file-card { display: flex; flex-direction: column; gap: 6px; min-width: 190px; }
  .file-name { font-weight: 600; word-break: break-all; }
  .file-meta { font-size: 12px; color: var(--muted); }
  .file-preview { max-width: 240px; max-height: 220px; border-radius: 8px; object-fit: cover; }
  .dl-btn { display: inline-block; text-align: center; text-decoration: none; background: var(--blue);
    color: #fff; padding: 7px 12px; border-radius: 8px; font-size: 13px; font-weight: 600; }

  .prog-wrap { height: 4px; background: #e5e7eb; flex-shrink: 0; }
  .prog-bar { height: 100%; width: 0%; background: var(--blue); transition: width .1s linear; }
  .status { font-size: 12px; color: var(--muted); padding: 4px 12px; white-space: nowrap;
    overflow: hidden; text-overflow: ellipsis; flex-shrink: 0; }

  .composer { display: flex; align-items: flex-end; gap: 8px; padding: 8px 10px calc(8px + env(safe-area-inset-bottom));
    background: #fff; border-top: 1px solid var(--border); flex-shrink: 0; }
  .icon-btn { border: 1px solid var(--border); background: #f9fafb; color: var(--text); border-radius: 10px;
    padding: 9px 12px; font-size: 14px; font-weight: 600; cursor: pointer; flex-shrink: 0; }
  #textInput { flex: 1; resize: none; border: 1px solid var(--border); border-radius: 10px; padding: 9px 11px;
    font-size: 15px; line-height: 1.35; max-height: 120px; outline: none; font-family: inherit; }
  #textInput:focus { border-color: var(--blue); }
  .send-btn { border: none; background: var(--blue); color: #fff; border-radius: 10px;
    padding: 9px 15px; font-size: 14px; font-weight: 600; cursor: pointer; flex-shrink: 0; }
  .drag-over { outline: 3px dashed var(--blue); outline-offset: -6px; background: #eff6ff !important; }
  .toast { position: fixed; top: 18px; left: 50%; transform: translateX(-50%); background: rgba(17,24,39,.9);
    color: #fff; padding: 8px 16px; border-radius: 999px; font-size: 13px; z-index: 999; pointer-events: none; max-width: 90vw; text-align: center; }
  .warn-banner { margin: 8px 12px 0; padding: 8px 12px; border-radius: 10px; background: #fffbeb;
    border: 1px solid #fde68a; color: #92400e; font-size: 12px; line-height: 1.5; }
  .modal-bg { position: fixed; inset: 0; background: rgba(15,23,42,.55); display: flex;
    align-items: center; justify-content: center; padding: 20px; z-index: 900; }
  .modal-card { background: #fff; border-radius: 18px; padding: 22px 20px; width: 100%; max-width: 340px;
    text-align: center; box-shadow: 0 20px 50px rgba(0,0,0,.22); }
  .modal-card canvas { width: 220px; height: 220px; image-rendering: pixelated; border-radius: 8px;
    border: 1px solid var(--border); margin: 12px 0; }
</style>
</head>
<body>
<div class="app">

  <!-- 首页：本机 6 位码 + 多好友对话列表 -->
  <div id="homeView">
    <div id="httpsWarn" class="warn-banner hidden">
      当前为非 HTTPS 页面：iPhone Safari 可能限制 WebRTC 内网直连，但仍可使用「服务器中转」跨网互传文件；建议配置 HTTPS 域名以获得最佳体验。
    </div>
    <div class="pin-card">
      <div class="pin-row">
        <div>
          <div class="pin-lbl">本机 6 位验证码（同网 P2P 直连 · 跨网自动中转）</div>
          <div id="myPin" class="pin-val">--- ---</div>
        </div>
        <div class="pin-ops">
          <button id="qrBtn" class="btn-lite">扫码连接</button>
          <button id="copyPinBtn" class="btn-lite">复制</button>
          <button id="refreshPinBtn" class="btn-lite">刷新</button>
        </div>
      </div>
      <div class="lan-bar">
        <span id="sigStatus">正在连接服务…</span>
        <span id="lanCount">同内网：-</span>
      </div>
    </div>

    <div class="add-bar">
      <input id="peerPinInput" class="add-input" type="tel" inputmode="numeric" maxlength="6" placeholder="输入对方6位码">
      <button id="connectBtn" class="add-btn">连接好友</button>
    </div>
    <label id="relayOptWrap" class="mode-row">
      <input id="preferRelayChk" type="checkbox">
      <span>脱离局域网：直接走服务器中转（跨网免等待 P2P 握手）</span>
    </label>

    <div class="sec-title">已连接的好友（每个好友独立对话窗口）</div>
    <div id="friendList"></div>

    <div class="footer">
      <span id="myNameLabel">本机：-</span>
      <button id="renameBtn" class="btn-sm">改名</button>
    </div>
  </div>

  <!-- 单好友独立对话窗口 -->
  <div id="chatView" class="hidden">
    <div class="topbar">
      <button id="backBtn" class="btn-sm">← 好友</button>
      <div class="topbar-mid">
        <div id="chatTitle" class="topbar-title">-</div>
        <div id="chatSub" class="topbar-sub">正在建立连接…</div>
      </div>
      <button id="modeBtn" class="btn-sm btn-mode">切中转</button>
      <button id="clearBtn" class="btn-sm">清空</button>
      <button id="discBtn" class="btn-sm">断开</button>
    </div>
    <div id="msgs"></div>
    <div id="progWrap" class="prog-wrap hidden"><div id="progBar" class="prog-bar"></div></div>
    <div id="statusText" class="status">就绪</div>
    <div class="composer">
      <button id="fileBtn" class="icon-btn">文件</button>
      <input id="fileInput" type="file" multiple class="hidden">
      <textarea id="textInput" rows="1" placeholder="输入要发送的文字…"></textarea>
      <button id="sendBtn" class="send-btn">发送</button>
    </div>
  </div>

</div>

<div id="qrModal" class="modal-bg hidden">
  <div class="modal-card">
    <div style="font-size:16px;font-weight:700">扫码 WebRTC P2P 直连</div>
    <div style="font-size:12px;color:#6b7280;margin-top:4px">另一台 iPhone / 安卓相机扫一扫即可自动建立内网 P2P 加密直连</div>
    <canvas id="qrCanvas" width="240" height="240"></canvas>
    <div id="qrHint" style="font-size:12px;color:#0f766e;word-break:break-all;margin-bottom:12px"></div>
    <button id="qrCloseBtn" class="add-btn" style="width:100%;padding:10px">关闭</button>
  </div>
</div>

<script>
const $ = id => document.getElementById(id);
const SLAB_SIZE = 4 * 1024 * 1024;   // 每次从磁盘预读 4 MB，大幅减少异步磁盘 I/O
const HIGH_WATER = 6 * 1024 * 1024;  // 发送缓冲高水位 6 MB，保持 SCTP 窗口满载
const LOW_WATER = 3 * 1024 * 1024;   // 低水位 3 MB 提前续发，消除锯齿停顿
const DEFAULT_CHUNK = 64 * 1024;     // 兜底分片 64 KB
const MAX_CHUNK = 256 * 1024;        // 单消息上限 256 KB（跨浏览器 SCTP 安全上限）
const RTC_CFG = {
  iceServers: [
    { urls: "stun:stun.cloudflare.com:3478" },
    { urls: "stun:stun.l.google.com:19302" },
    { urls: "stun:stun.miwifi.com:3478" }
  ]
};

let me = { id: "", secret: "", pin: "", name: "", relayEnabled: true, maxFileMb: 1024, relayChunkSize: 4 * 1024 * 1024, relayTtl: 1800 };
let es = null;
let peers = new Map(); // connId -> { connId, peerId, name, pc, dc, mode, p2pReady, ready, offline, msgs:[], unread:0, recv:null, route:"", fallbackTimer:null }
let activeConnId = null;
const HAS_WEBRTC = typeof RTCPeerConnection !== "undefined";

function guessName() {
  const ua = navigator.userAgent || "";
  if (/iPhone/i.test(ua)) return "iPhone";
  if (/iPad/i.test(ua) || (/Macintosh/i.test(ua) && navigator.maxTouchPoints > 1)) return "iPad";
  if (/Macintosh/i.test(ua)) return "Mac";
  if (/Android/i.test(ua)) return "Android";
  if (/Windows/i.test(ua)) return "Windows";
  return "网页设备";
}
function fmtPin(p) { return p && p.length === 6 ? p.slice(0,3) + " " + p.slice(3) : "--- ---"; }
function human(n) {
  const u = ["B","KB","MB","GB","TB"]; let i = 0, v = Number(n) || 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return i === 0 ? `${v.toFixed(0)} B` : `${v.toFixed(1)} ${u[i]}`;
}
function nowStr() {
  const d = new Date();
  return [d.getHours(), d.getMinutes(), d.getSeconds()].map(x => String(x).padStart(2,"0")).join(":");
}
function toast(s) {
  const t = document.createElement("div"); t.className = "toast"; t.textContent = s;
  document.body.appendChild(t); setTimeout(() => t.remove(), 2200);
}
async function copyText(s) {
  try {
    if (window.AndroidApp && window.AndroidApp.copyText) {
      window.AndroidApp.copyText(String(s));
      toast("已复制");
      return;
    }
    if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(s);
    else {
      const ta = document.createElement("textarea"); ta.value = s;
      ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta); ta.focus(); ta.select();
      document.execCommand("copy"); ta.remove();
    }
    toast("已复制");
  } catch (e) { toast("请长按手动复制"); }
}

function bytesToB64(u8) {
  let bin = "";
  for (let i = 0; i < u8.length; i += 8192) {
    bin += String.fromCharCode.apply(null, u8.subarray(i, i + 8192));
  }
  return btoa(bin);
}

async function saveBlobInAndroid(blob, fileName) {
  const CH = 192 * 1024; // 192 KiB -> ~256 KiB Base64，安全避开 Android Binder 单次限制
  const id = window.AndroidApp.beginSave(fileName || "file");
  if (!id) { toast("无法创建保存文件"); return; }
  try {
    let off = 0;
    while (off < blob.size) {
      const buf = new Uint8Array(await blob.slice(off, off + CH).arrayBuffer());
      if (!window.AndroidApp.appendSave(id, bytesToB64(buf))) throw new Error("写入失败");
      off += buf.length;
    }
    const saved = window.AndroidApp.finishSave(id);
    toast(saved ? ("已保存：" + saved) : "保存失败");
  } catch (e) {
    window.AndroidApp.abortSave(id);
    toast("保存失败：" + e.message);
  }
}

async function saveUrlInAndroid(url, fileName, totalSize) {
  const CH = 192 * 1024;
  let id = "";
  try {
    setStatus("正在下载 " + fileName + "…", 0);
    const r = await fetch(url);
    if (!r.ok) throw new Error("HTTP " + r.status);
    if (!r.body || !r.body.getReader) {
      await saveBlobInAndroid(await r.blob(), fileName);
      setStatus("就绪", -1);
      return;
    }
    id = window.AndroidApp.beginSave(fileName || "file");
    if (!id) throw new Error("无法创建本地文件");
    const reader = r.body.getReader();
    const total = Number(r.headers.get("Content-Length") || totalSize || 0);
    const acc = new Uint8Array(CH);
    let accLen = 0, got = 0, lastUi = 0;
    const t0 = Date.now();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      let pos = 0;
      while (pos < value.byteLength) {
        const take = Math.min(CH - accLen, value.byteLength - pos);
        acc.set(value.subarray(pos, pos + take), accLen);
        accLen += take;
        pos += take;
        if (accLen === CH) {
          if (!window.AndroidApp.appendSave(id, bytesToB64(acc))) throw new Error("写入失败");
          accLen = 0;
        }
      }
      got += value.byteLength;
      const now = Date.now();
      if (now - lastUi > 120) {
        lastUi = now;
        const pct = total > 0 ? Math.round(got * 100 / total) : 50;
        const spd = got / Math.max((now - t0) / 1000, 0.05);
        setStatus(`下载 ${fileName}  ${human(got)}${total ? "/" + human(total) : ""}  ${human(spd)}/s`, pct);
      }
    }
    if (accLen > 0) {
      if (!window.AndroidApp.appendSave(id, bytesToB64(acc.subarray(0, accLen)))) throw new Error("写入失败");
    }
    const saved = window.AndroidApp.finishSave(id);
    id = "";
    toast(saved ? ("已保存：" + saved) : "保存失败");
    setStatus(saved ? ("已保存：" + saved) : "保存失败", saved ? 100 : -1);
    setTimeout(() => setStatus("就绪", -1), 1500);
  } catch (e) {
    if (id) window.AndroidApp.abortSave(id);
    setStatus("下载失败：" + e.message, -1);
    toast("下载失败：" + e.message);
  }
}

async function compatDownload(url, fileName) {
  try {
    setStatus("正在兼容模式下载 " + fileName + "…", 0);
    const r = await fetch(url);
    if (!r.ok) throw new Error("HTTP " + r.status);
    const total = Number(r.headers.get("Content-Length") || 0);
    let blob;
    if (r.body && r.body.getReader) {
      const reader = r.body.getReader();
      const chunks = [];
      let got = 0, lastUi = 0;
      const t0 = Date.now();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
        got += value.byteLength;
        const now = Date.now();
        if (now - lastUi > 120) {
          lastUi = now;
          const pct = total > 0 ? Math.round(got * 100 / total) : 50;
          const spd = got / Math.max((now - t0) / 1000, 0.05);
          setStatus(`兼容下载 ${fileName}  ${human(got)}${total ? "/" + human(total) : ""}  ${human(spd)}/s`, pct);
        }
      }
      blob = new Blob(chunks, { type: r.headers.get("Content-Type") || "application/octet-stream" });
    } else {
      blob = await r.blob();
    }
    const burl = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = burl;
    a.download = fileName || "file";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(burl), 60000);
    setStatus("已触发保存：" + fileName, 100);
    setTimeout(() => setStatus("就绪", -1), 1500);
  } catch (e) {
    setStatus("兼容下载失败：" + e.message, -1);
    toast("兼容下载失败：" + e.message);
  }
}

function setStatus(s, pct = -1) {
  $("statusText").textContent = s;
  if (pct < 0) $("progWrap").classList.add("hidden");
  else { $("progWrap").classList.remove("hidden"); $("progBar").style.width = Math.min(100, Math.max(0, pct)) + "%"; }
}

// ---------------------------------------------------------------- 信令通道
async function api(path, body) {
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(Object.assign({ id: me.id, secret: me.secret }, body || {}))
  });
  return r.json();
}

async function boot() {
  if (!window.isSecureContext && location.hostname !== "localhost" && location.hostname !== "127.0.0.1") {
    $("httpsWarn").classList.remove("hidden");
  }
  me.name = localStorage.getItem("lf_p2p_name") || guessName();
  $("myNameLabel").textContent = "本机：" + me.name;
  const reg = await api("/api/register", { name: me.name });
  me.id = reg.id; me.secret = reg.secret; me.pin = reg.pin;
  me.relayEnabled = reg.relayEnabled !== false;
  me.maxFileMb = Number(reg.maxFileMb || 0);
  me.relayChunkSize = Number(reg.relayChunkSize || 4 * 1024 * 1024);
  me.relayTtl = Number(reg.relayTtl || 1800);
  if (!me.relayEnabled) {
    $("relayOptWrap").classList.add("hidden");
    $("modeBtn").classList.add("hidden");
    if (!HAS_WEBRTC) {
      $("sigStatus").textContent = "当前浏览器不支持 WebRTC，且服务端未开启中转";
      return;
    }
  } else if (!HAS_WEBRTC) {
    $("preferRelayChk").checked = true;
    $("preferRelayChk").disabled = true;
  } else if (localStorage.getItem("lf_prefer_relay") === "1") {
    $("preferRelayChk").checked = true;
  }
  $("myPin").textContent = fmtPin(me.pin);
  $("lanCount").textContent = "同内网在线：" + reg.lanOnline + " 台";
  renderFriends();
  openEventStream();
  // 支持扫码一键触发连接：#pair=123456（可选 &mode=relay）
  const hash = location.hash || "";
  const pm = hash.match(/pair=(\d{6})/);
  if (pm) {
    if (/mode=relay/i.test(hash) && me.relayEnabled) $("preferRelayChk").checked = true;
    try { history.replaceState(null, "", location.pathname + location.search); } catch (e) {}
    $("peerPinInput").value = pm[1];
    setTimeout(() => $("connectBtn").click(), 250);
  }
}

// ---- 零依赖标准 QR Code 编码器（ISO/IEC 18004, Byte 模式, EC Level M, V1~10）
const _QR_SPEC = [null,[10,1,16,0,0],[16,1,28,0,0],[26,1,44,0,0],[18,2,32,0,0],[24,2,43,0,0],[16,4,27,0,0],[18,4,31,0,0],[22,2,38,2,39],[22,3,36,2,37],[26,4,43,1,44]];
const _QR_AL = [null,[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50]];
const _QEXP = new Uint8Array(512), _QLOG = new Uint8Array(256);
{ let v = 1; for (let i = 0; i < 255; i++) { _QEXP[i] = v; _QLOG[v] = i; v <<= 1; if (v & 0x100) v ^= 0x11d; } for (let i = 255; i < 512; i++) _QEXP[i] = _QEXP[i - 255]; }
const _qmul = (a, b) => (a && b) ? _QEXP[_QLOG[a] + _QLOG[b]] : 0;
function _qrs(data, deg) {
  let g = [1];
  for (let i = 0; i < deg; i++) {
    const n = new Array(g.length + 1).fill(0), rt = _QEXP[i];
    for (let j = 0; j < g.length; j++) { n[j] ^= g[j]; n[j + 1] ^= _qmul(g[j], rt); }
    g = n;
  }
  const r = new Array(deg).fill(0);
  for (const b of data) {
    const f = b ^ r.shift(); r.push(0);
    if (f) for (let i = 0; i < deg; i++) r[i] ^= _qmul(g[i + 1], f);
  }
  return r;
}
function encodeQrJs(text) {
  const pay = new TextEncoder().encode(text);
  let ver = 0;
  for (let v = 1; v <= 10; v++) {
    const s = _QR_SPEC[v];
    if (pay.length + (v <= 9 ? 2 : 3) <= s[1]*s[2] + s[3]*s[4]) { ver = v; break; }
  }
  if (!ver) throw new Error("URL 过长");
  const [ecLen, g1, d1, g2, d2] = _QR_SPEC[ver], cap = g1*d1 + g2*d2;
  const bits = [];
  const push = (val, len) => { for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1); };
  push(4, 4); push(pay.length, ver <= 9 ? 8 : 16);
  for (const b of pay) push(b, 8);
  push(0, Math.min(4, cap*8 - bits.length));
  while (bits.length & 7) bits.push(0);
  const db = [];
  for (let i = 0; i < bits.length; i += 8) { let v = 0; for (let j = 0; j < 8; j++) v = (v << 1) | bits[i + j]; db.push(v); }
  for (let p = 0; db.length < cap; p ^= 1) db.push(p ? 0x11 : 0xec);
  const blks = [], ecs = []; let off = 0;
  for (const [cnt, dl] of [[g1, d1], [g2, d2]]) for (let i = 0; i < cnt; i++) {
    const b = db.slice(off, off + dl); off += dl; blks.push(b); ecs.push(_qrs(b, ecLen));
  }
  const cw = [], maxD = Math.max(d1, d2);
  for (let i = 0; i < maxD; i++) for (const b of blks) if (i < b.length) cw.push(b[i]);
  for (let i = 0; i < ecLen; i++) for (const e of ecs) cw.push(e[i]);
  const sz = ver*4 + 17;
  const grid = Array.from({length: sz}, () => new Uint8Array(sz));
  const fn = Array.from({length: sz}, () => new Uint8Array(sz));
  const setF = (r, c, v) => { if (r >= 0 && r < sz && c >= 0 && c < sz) { grid[r][c] = v ? 1 : 0; fn[r][c] = 1; } };
  const finder = (r0, c0) => { for (let dr = -1; dr <= 7; dr++) for (let dc = -1; dc <= 7; dc++) {
    const d = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 && (dr===0||dr===6||dc===0||dc===6||(dr>=2&&dr<=4&&dc>=2&&dc<=4));
    setF(r0 + dr, c0 + dc, d);
  }};
  finder(0, 0); finder(0, sz - 7); finder(sz - 7, 0);
  for (let i = 8; i < sz - 8; i++) { setF(6, i, (i & 1) === 0); setF(i, 6, (i & 1) === 0); }
  for (const r0 of _QR_AL[ver]) for (const c0 of _QR_AL[ver]) {
    if ((r0===6&&c0===6)||(r0===6&&c0===sz-7)||(r0===sz-7&&c0===6)) continue;
    for (let dr = -2; dr <= 2; dr++) for (let dc = -2; dc <= 2; dc++) setF(r0+dr, c0+dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
  }
  setF(sz - 8, 8, 1);
  for (let i = 0; i < 9; i++) if (i !== 6) { setF(8, i, 0); setF(i, 8, 0); }
  for (let i = 0; i < 8; i++) { setF(8, sz - 1 - i, 0); setF(sz - 1 - i, 8, 0); }
  if (ver >= 7) {
    let rem = ver; for (let i = 0; i < 12; i++) rem = (rem << 1) ^ (((rem >> 11) & 1) * 0x1f25);
    const vb = (ver << 12) | rem;
    for (let i = 0; i < 18; i++) { const b = (vb >> i) & 1, a = sz - 11 + (i % 3), c = (i / 3) | 0; setF(a, c, b); setF(c, a, b); }
  }
  let bp = 0, up = true, col = sz - 1;
  while (col > 0) {
    if (col === 6) col--;
    for (let st = 0; st < sz; st++) {
      const r = up ? sz - 1 - st : st;
      for (let dc = 0; dc >= -1; dc--) {
        const cc = col + dc;
        if (!fn[r][cc]) { grid[r][cc] = bp < cw.length*8 ? ((cw[bp >> 3] >> (7 - (bp & 7))) & 1) : 0; bp++; }
      }
    }
    col -= 2; up = !up;
  }
  const mfn = [(r,c)=>(r+c)%2===0,(r,c)=>r%2===0,(r,c)=>c%3===0,(r,c)=>(r+c)%3===0,(r,c)=>(((r>>1)+((c/3)|0))&1)===0,(r,c)=>((r*c)%2+(r*c)%3)===0,(r,c)=>(((r*c)%2+(r*c)%3)%2)===0,(r,c)=>(((r+c)%2+(r*c)%3)%2)===0];
  let best = null, bestSc = 1e9;
  for (let m = 0; m < 8; m++) {
    const g = grid.map((row, r) => row.map((v, c) => (!fn[r][c] && mfn[m](r, c)) ? (v ^ 1) : v));
    let rem = m; for (let i = 0; i < 10; i++) rem = (rem << 1) ^ (((rem >> 9) & 1) * 0x537);
    const fb = ((m << 10) | rem) ^ 0x5412;
    for (let i = 0; i < 6; i++) g[8][i] = (fb >> (14 - i)) & 1;
    g[8][7] = (fb >> 8) & 1; g[8][8] = (fb >> 7) & 1; g[7][8] = (fb >> 6) & 1;
    for (let i = 0; i < 6; i++) g[5 - i][8] = (fb >> (5 - i)) & 1;
    for (let i = 0; i < 8; i++) g[8][sz - 1 - i] = (fb >> i) & 1;
    for (let i = 0; i < 7; i++) g[sz - 1 - i][8] = (fb >> (14 - i)) & 1;
    let sc = 0, dark = 0;
    for (let r = 0; r < sz; r++) { let run = 1; dark += g[r][0]; for (let c = 1; c < sz; c++) { dark += g[r][c]; if (g[r][c]===g[r][c-1]) { run++; if (run===5) sc+=3; else if (run>5) sc++; } else run=1; } }
    for (let c = 0; c < sz; c++) { let run = 1; for (let r = 1; r < sz; r++) { if (g[r][c]===g[r-1][c]) { run++; if (run===5) sc+=3; else if (run>5) sc++; } else run=1; } }
    for (let r = 0; r < sz - 1; r++) for (let c = 0; c < sz - 1; c++) if (g[r][c]===g[r][c+1]&&g[r][c]===g[r+1][c]&&g[r][c]===g[r+1][c+1]) sc += 3;
    sc += Math.abs(((dark * 20) / (sz * sz) | 0) - 10) * 10;
    if (sc < bestSc) { bestSc = sc; best = g; }
  }
  return best;
}
function drawQrCanvas(canvas, text) {
  const m = encodeQrJs(text), n = m.length, q = 4, tot = n + q * 2;
  const cell = Math.max(4, Math.floor(240 / tot)), sz = tot * cell;
  canvas.width = sz; canvas.height = sz;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#fff"; ctx.fillRect(0, 0, sz, sz);
  ctx.fillStyle = "#000";
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (m[r][c]) ctx.fillRect((c + q) * cell, (r + q) * cell, cell, cell);
}

function relayDownloadUrl(fileId, fileName) {
  const baseName = (fileName || "file").split(/[\\/]/).pop() || "file";
  return `/api/relay/download/${encodeURIComponent(fileId)}/${encodeURIComponent(baseName)}?id=${encodeURIComponent(me.id)}&secret=${encodeURIComponent(me.secret)}`;
}

function openEventStream() {
  if (es) es.close();
  es = new EventSource(`/api/events?id=${encodeURIComponent(me.id)}&secret=${encodeURIComponent(me.secret)}`);
  es.onopen = () => {
    $("sigStatus").textContent = me.relayEnabled
      ? "● 服务就绪（同网 P2P 直连 · 跨网支持服务器中转）"
      : "● 信令就绪（仅牵线，文件直传不耗流量）";
  };
  es.onerror = () => { $("sigStatus").textContent = "○ 连接波动，重连中…"; };
  es.onmessage = async ev => {
    let m; try { m = JSON.parse(ev.data); } catch (e) { return; }
    if (m.type === "lan_count") {
      $("lanCount").textContent = "同内网在线：" + m.count + " 台";
    } else if (m.type === "incoming_pair") {
      const preferRelay = !!m.preferRelay;
      toast(`${m.fromName} 已与你配对（${preferRelay ? "服务器中转" : "P2P 直连"}）`);
      const p = createPeer(m.connId, m.fromId, m.fromName, false, preferRelay);
      if (preferRelay && !activeConnId) openChat(p.connId);
    } else if (m.type === "signal") {
      await handleSignal(m);
    } else if (m.type === "relay_mode") {
      const p = peers.get(m.connId);
      if (!p || p.offline) return;
      if (m.mode === "relay") {
        switchMode(p, "relay", false, `${p.name} 已切换为服务器中转模式`);
      } else if (m.mode === "p2p" && HAS_WEBRTC) {
        switchMode(p, "p2p", false, `${p.name} 请求切换为 P2P 直连`);
      }
    } else if (m.type === "relay_text") {
      const p = peers.get(m.connId);
      if (!p) return;
      if (p.mode !== "relay") switchMode(p, "relay", false);
      pushMsg(p, { id: Math.random().toString(36).slice(2), dir: "in", kind: "text", text: m.text, via: "中转", time: nowStr() });
      if (activeConnId === p.connId) setStatus("收到来自 " + p.name + " 的中转文字");
    } else if (m.type === "relay_file") {
      const p = peers.get(m.connId);
      if (!p) return;
      if (p.mode !== "relay") switchMode(p, "relay", false);
      const url = relayDownloadUrl(m.fileId, m.fileName);
      pushMsg(p, {
        id: Math.random().toString(36).slice(2), dir: "in", kind: "file",
        fileName: m.fileName, size: m.size, url, isImg: !!m.isImage,
        relayFileId: m.fileId, via: "中转", time: nowStr()
      });
      if (activeConnId === p.connId) setStatus(`收到中转文件：${m.fileName}（${human(m.size)}）`);
    } else if (m.type === "peer_offline") {
      const p = peers.get(m.connId);
      if (!p) return;
      p.offline = true;
      p.ready = false;
      p.p2pReady = false;
      if (p.fallbackTimer) { clearTimeout(p.fallbackTimer); p.fallbackTimer = null; }
      try { if (p.pc) p.pc.close(); } catch (e) {}
      p.route = "✕ 对方已离线或断开连接";
      if (activeConnId === p.connId) syncChatHeader(p);
      renderFriends();
    }
  };
}

// ---------------------------------------------------------------- WebRTC P2P + 跨网服务器中转
function syncChatHeader(p) {
  if (!p || activeConnId !== p.connId) return;
  const sub = $("chatSub");
  sub.textContent = p.route;
  sub.classList.toggle("relay", p.mode === "relay" && !p.offline);
  const mb = $("modeBtn");
  if (!me.relayEnabled || p.offline) {
    mb.classList.add("hidden");
  } else {
    mb.classList.remove("hidden");
    mb.textContent = p.mode === "relay" ? "切直连" : "切中转";
  }
}

function startWebRtc(p, initiator) {
  if (!HAS_WEBRTC || p.offline) return;
  try { if (p.pc) p.pc.close(); } catch (e) {}
  p.p2pReady = false;
  p.dc = null;
  const pc = new RTCPeerConnection(RTC_CFG);
  p.pc = pc;

  pc.onicecandidate = e => {
    if (e.candidate) {
      api("/api/signal", { to: p.peerId, connId: p.connId, data: { kind: "ice", candidate: e.candidate } }).catch(() => {});
    }
  };
  pc.onconnectionstatechange = () => {
    if (p.pc !== pc) return;
    const st = pc.connectionState;
    if (st === "connected") {
      inspectRoute(p);
    } else if (st === "failed") {
      p.p2pReady = false;
      if (me.relayEnabled && !p.offline) {
        if (p.mode !== "relay") switchMode(p, "relay", true, "P2P 无法直连，已自动切换服务器中转");
      } else {
        p.ready = false;
        p.route = "✕ P2P 连接失败，请重试";
        syncChatHeader(p);
        renderFriends();
      }
    } else if (st === "disconnected" || st === "closed") {
      p.p2pReady = false;
      if (p.mode === "p2p" && !p.offline) {
        if (me.relayEnabled) {
          switchMode(p, "relay", true, "P2P 通道中断，已切换服务器中转");
        } else {
          p.ready = false;
          p.route = "✕ P2P 连接已断开";
          syncChatHeader(p);
          renderFriends();
        }
      }
    }
  };

  if (initiator) {
    const dc = pc.createDataChannel("lanfast", { ordered: true });
    bindDataChannel(p, dc);
    pc.createOffer().then(o => pc.setLocalDescription(o)).then(() => {
      return api("/api/signal", { to: p.peerId, connId: p.connId, data: { kind: "offer", sdp: pc.localDescription } });
    }).catch(() => {
      if (me.relayEnabled && !p.offline && p.mode !== "relay") {
        switchMode(p, "relay", true, "P2P 握手失败，已切换服务器中转");
      }
    });
  } else {
    pc.ondatachannel = e => bindDataChannel(p, e.channel);
  }
}

function switchMode(p, targetMode, notifyPeer, customToast) {
  if (!p || p.offline) return;
  if (p.fallbackTimer) { clearTimeout(p.fallbackTimer); p.fallbackTimer = null; }
  if (targetMode === "relay") {
    if (!me.relayEnabled) { toast("服务端未开启中转模式"); return; }
    p.mode = "relay";
    p.ready = true;
    const lim = me.maxFileMb > 0 ? `单文件 ≤ ${me.maxFileMb}MB` : "不限大小";
    p.route = `☁️ 服务器中转模式（跨网传输 · ${lim} · 自动清理）`;
    if (notifyPeer) api("/api/relay/mode", { to: p.peerId, connId: p.connId, mode: "relay" }).catch(() => {});
    if (customToast) toast(customToast);
    syncChatHeader(p);
    renderFriends();
    if (!activeConnId) openChat(p.connId);
  } else if (targetMode === "p2p") {
    if (!HAS_WEBRTC) { toast("当前浏览器不支持 WebRTC，仅支持服务器中转"); return; }
    p.mode = "p2p";
    if (notifyPeer) api("/api/relay/mode", { to: p.peerId, connId: p.connId, mode: "p2p" }).catch(() => {});
    if (p.p2pReady && p.dc && p.dc.readyState === "open") {
      p.ready = true;
      p.route = "🔒 WebRTC P2P 端到端加密直连（0 服务器流量）";
      inspectRoute(p);
      if (customToast) toast(customToast);
    } else {
      p.ready = false;
      p.route = "正在尝试建立 WebRTC P2P 直连…";
      if (notifyPeer) startWebRtc(p, true);
      else if (!p.pc) startWebRtc(p, false);
      if (customToast) toast(customToast);
      if (me.relayEnabled) {
        p.fallbackTimer = setTimeout(() => {
          if (!p.offline && p.mode === "p2p" && !p.p2pReady) {
            switchMode(p, "relay", true, "P2P 未直连（可能不在同一内网），已自动切换服务器中转");
          }
        }, 6000);
      }
    }
    syncChatHeader(p);
    renderFriends();
  }
}

function createPeer(connId, peerId, name, initiator, preferRelay = false) {
  const startRelay = (preferRelay || !HAS_WEBRTC) && me.relayEnabled;
  const p = {
    connId, peerId, name, pc: null, dc: null,
    mode: startRelay ? "relay" : "p2p",
    p2pReady: false, ready: startRelay, offline: false,
    msgs: [], unread: 0, recv: null, fallbackTimer: null,
    route: startRelay
      ? `☁️ 服务器中转模式（跨网传输${me.maxFileMb > 0 ? " · 单文件 ≤ " + me.maxFileMb + "MB" : ""} · 自动清理）`
      : "正在建立 P2P 直连…"
  };
  peers.set(connId, p);

  if (!startRelay) {
    startWebRtc(p, initiator);
    if (me.relayEnabled && initiator) {
      p.fallbackTimer = setTimeout(() => {
        if (!p.offline && p.mode === "p2p" && !p.p2pReady) {
          switchMode(p, "relay", true, "P2P 未直连（可能不在同一内网），已自动切换服务器中转");
        }
      }, 6000);
    }
  }
  renderFriends();
  return p;
}

const SAS_EMOJIS = ["🐶","🐱","🦊","🐻","🐼","🐨","🐯","🦁","🐮","🐷","🐸","🐵","🐔","🐧","🐦","🦆","🦉","🦇","🐺","🐴","🦄","🐝","🦋","🐌","🐞","🐢","🐍","🐙","🐠","🐳","🐬","🦈","🌵","🌲","🌸","🌻","🍀","🍁","🍎","🍊","🍋","🍉","🍇","🍓","🍒","🍑","🍍","🥑","🍕","🍔","🍟","🍩","🍪","🎂","⚽","🏀","🎸","🎹","🚀","✈️","🚗","⛵","⭐","🔥"];

function extractDtlsFp(sdp) {
  const m = (sdp || "").match(/a=fingerprint:\S+\s+([0-9A-Fa-f:]+)/);
  return m ? m[1].toUpperCase() : "";
}
function dtlsSasEmoji(pc) {
  const f1 = extractDtlsFp(pc.localDescription && pc.localDescription.sdp);
  const f2 = extractDtlsFp(pc.remoteDescription && pc.remoteDescription.sdp);
  if (!f1 || !f2) return "";
  const pair = [f1, f2].sort().join("|");
  // 双哈希生成 4 个确定性 Emoji（无需 crypto.subtle，两端独立从 DTLS 证书指纹导出）
  let h1 = 0x811c9dc5, h2 = 0x243f6a88;
  for (let i = 0; i < pair.length; i++) {
    const c = pair.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b) >>> 0;
  }
  const bytes = [h1 & 63, (h1 >>> 8) & 63, h2 & 63, (h2 >>> 8) & 63];
  return bytes.map(i => SAS_EMOJIS[i]).join("");
}

async function inspectRoute(p) {
  try {
    const stats = await p.pc.getStats();
    let pair = null;
    stats.forEach(s => {
      if (s.type === "transport" && s.selectedCandidatePairId) {
        const cand = stats.get(s.selectedCandidatePairId);
        if (cand) pair = cand;
      }
    });
    if (!pair) {
      stats.forEach(s => {
        if (s.type === "candidate-pair" && s.state === "succeeded" && (s.nominated || s.selected)) {
          pair = s;
        }
      });
    }
    if (!pair) {
      stats.forEach(s => {
        if (s.type === "candidate-pair" && s.state === "succeeded") pair = s;
      });
    }
    const lc = pair && stats.get(pair.localCandidateId);
    const rc = pair && stats.get(pair.remoteCandidateId);
    const localType = (lc && lc.candidateType) || "";
    const remoteType = (rc && rc.candidateType) || "";
    const sas = dtlsSasEmoji(p.pc);
    const sasTag = sas ? `安全码 ${sas} · ` : "";
    let routeLabel = "WebRTC P2P 直连";
    if (localType === "host" && (!remoteType || remoteType === "host")) {
      routeLabel = "内网直连 (host)";
    } else if (localType === "relay" || remoteType === "relay") {
      routeLabel = "中继转发 (relay)";
    } else if (localType === "srflx" || remoteType === "srflx") {
      routeLabel = `公网回环/穿透 (${localType || "?"}↔${remoteType || "?"})`;
    } else if (localType === "prflx" || remoteType === "prflx") {
      routeLabel = `对等直连 (${localType || "?"}↔${remoteType || "?"})`;
    } else if (localType) {
      routeLabel = `P2P 直连 (${localType})`;
    }
    if (p.mode === "p2p" && !p.offline) {
      p.route = `🔒 ${sasTag}${routeLabel}`;
      syncChatHeader(p);
    }
  } catch (e) {}
}

function getChunkSize(pc) {
  const maxMsg = pc && pc.sctp && Number(pc.sctp.maxMessageSize);
  if (maxMsg && Number.isFinite(maxMsg) && maxMsg >= 16 * 1024) {
    return Math.min(MAX_CHUNK, Math.floor(maxMsg));
  }
  return DEFAULT_CHUNK;
}

function bindDataChannel(p, dc) {
  p.dc = dc;
  dc.binaryType = "arraybuffer";
  dc.bufferedAmountLowThreshold = LOW_WATER;
  dc.onopen = () => {
    p.p2pReady = true;
    if (p.fallbackTimer) { clearTimeout(p.fallbackTimer); p.fallbackTimer = null; }
    if (p.mode === "p2p") {
      p.ready = true;
      p.route = "🔒 WebRTC P2P 端到端加密直连（0 服务器流量）";
      inspectRoute(p);
      setTimeout(() => { if (p.p2pReady && p.mode === "p2p") inspectRoute(p); }, 1200);
      toast("🔒 已与 " + p.name + " 建立 P2P 直连！");
      renderFriends();
      if (!activeConnId) openChat(p.connId);
      else syncChatHeader(p);
    } else {
      toast("🔒 P2P 直连已打通，可点顶栏「切直连」切换零流量模式");
    }
  };
  dc.onclose = () => {
    p.p2pReady = false;
    if (p.mode === "p2p" && !p.offline) {
      if (me.relayEnabled) {
        switchMode(p, "relay", true, "P2P 已断开，已自动切换服务器中转");
      } else {
        p.ready = false;
        p.route = "✕ 对方已断开连接";
        syncChatHeader(p);
        renderFriends();
      }
    }
  };
  dc.onmessage = e => onDataMessage(p, e.data);
}

async function handleSignal(m) {
  const p = peers.get(m.connId);
  if (!p || p.offline) return;
  const d = m.data;
  try {
    if (d.kind === "offer") {
      if (!p.pc || p.pc.signalingState === "closed") startWebRtc(p, false);
      await p.pc.setRemoteDescription(new RTCSessionDescription(d.sdp));
      const ans = await p.pc.createAnswer();
      await p.pc.setLocalDescription(ans);
      await api("/api/signal", { to: p.peerId, connId: p.connId, data: { kind: "answer", sdp: p.pc.localDescription } });
    } else if (d.kind === "answer") {
      if (p.pc) await p.pc.setRemoteDescription(new RTCSessionDescription(d.sdp));
    } else if (d.kind === "ice" && d.candidate) {
      if (p.pc) await p.pc.addIceCandidate(new RTCIceCandidate(d.candidate));
    }
  } catch (e) {}
}

// ---------------------------------------------------------------- 收到 P2P 消息/文件
function onDataMessage(p, data) {
  if (typeof data === "string") {
    let m; try { m = JSON.parse(data); } catch (e) { return; }
    if (m.type === "text") {
      pushMsg(p, { id: Math.random().toString(36).slice(2), dir: "in", kind: "text", text: m.text, via: "P2P", time: nowStr() });
      if (activeConnId === p.connId) setStatus("收到来自 " + p.name + " 的加密文字");
    } else if (m.type === "file_meta") {
      p.recv = { name: m.name, size: m.size, mime: m.mime || "application/octet-stream", chunks: [], got: 0, t0: Date.now(), lastUi: 0 };
      if (activeConnId === p.connId) setStatus(`正在接收 ${m.name}…`, 0);
    } else if (m.type === "file_end" && p.recv) {
      const r = p.recv; p.recv = null;
      const blob = new Blob(r.chunks, { type: r.mime });
      const url = URL.createObjectURL(blob);
      const isImg = /^image\//i.test(r.mime) || /\.(png|jpe?g|gif|webp|bmp)$/i.test(r.name);
      pushMsg(p, { id: Math.random().toString(36).slice(2), dir: "in", kind: "file", fileName: r.name, size: r.size, url, blob, isImg, via: "P2P", time: nowStr() });
      if (activeConnId === p.connId) {
        const secs = Math.max((Date.now() - r.t0) / 1000, 0.05);
        setStatus(`已接收 ${r.name}（${human(r.size)}，均速 ${human(r.size / secs)}/s）`, 100);
        setTimeout(() => setStatus("就绪", -1), 1500);
      }
    }
  } else if (data instanceof ArrayBuffer && p.recv) {
    const r = p.recv;
    r.chunks.push(data);
    r.got += data.byteLength;
    if (activeConnId === p.connId) {
      const now = Date.now();
      if (now - r.lastUi > 120 || r.got >= r.size) {
        r.lastUi = now;
        const pct = r.size > 0 ? Math.round(r.got * 100 / r.size) : 100;
        const spd = r.got / Math.max((now - r.t0) / 1000, 0.05);
        setStatus(`接收 ${r.name}  ${human(r.got)}/${human(r.size)}  ${human(spd)}/s`, pct);
      }
    }
  }
}

// ---------------------------------------------------------------- 发送文字 / P2P 或 中转发送大文件
async function sendText() {
  const p = peers.get(activeConnId);
  if (!p || p.offline) { toast("对方已离线，请重新输入验证码连接"); return; }
  const el = $("textInput");
  const text = el.value;
  if (!text.trim()) return;
  // 若 P2P 尚未就绪但服务端支持中转，直接自动切换中转立即发出
  if (p.mode === "p2p" && (!p.p2pReady || !p.dc || p.dc.readyState !== "open")) {
    if (me.relayEnabled) switchMode(p, "relay", true, "P2P 尚未就绪，已切换服务器中转发送");
    else { toast("连接尚未就绪或已断开"); return; }
  }
  el.value = ""; el.style.height = "auto";
  if (p.mode === "relay") {
    try {
      const r = await api("/api/relay/text", { to: p.peerId, connId: p.connId, text });
      if (!r.ok) {
        pushMsg(p, { id: Math.random().toString(36).slice(2), dir: "err", kind: "text", text: "发送失败：" + (r.error || "未知错误"), time: nowStr() });
        return;
      }
      pushMsg(p, { id: Math.random().toString(36).slice(2), dir: "out", kind: "text", text, via: "中转", time: nowStr() });
      setStatus("已通过服务器中转发送");
    } catch (e) {
      pushMsg(p, { id: Math.random().toString(36).slice(2), dir: "err", kind: "text", text: "发送失败：" + e.message, time: nowStr() });
    }
  } else {
    p.dc.send(JSON.stringify({ type: "text", text }));
    pushMsg(p, { id: Math.random().toString(36).slice(2), dir: "out", kind: "text", text, via: "P2P", time: nowStr() });
    setStatus("已通过 P2P 直连发送");
  }
}

function uploadRelayChunk(uploadId, offset, blobSlice, onProg) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const q = `id=${encodeURIComponent(me.id)}&secret=${encodeURIComponent(me.secret)}&uploadId=${encodeURIComponent(uploadId)}&offset=${offset}`;
    xhr.open("POST", "/api/relay/upload/chunk?" + q);
    xhr.upload.onprogress = e => { if (e.lengthComputable && onProg) onProg(e.loaded); };
    xhr.onload = () => {
      try {
        const d = JSON.parse(xhr.responseText);
        if (xhr.status === 200 && d.ok) resolve(d);
        else reject(new Error(d.error || ("HTTP " + xhr.status)));
      } catch (e) { reject(new Error("服务器响应异常（HTTP " + xhr.status + "）")); }
    };
    xhr.onerror = () => reject(new Error("网络中断"));
    xhr.send(blobSlice);
  });
}

async function sendFilesRelay(p, arr) {
  for (let i = 0; i < arr.length; i++) {
    const f = arr[i];
    const t0 = Date.now();
    let uploadId = "";
    try {
      if (me.maxFileMb > 0 && f.size > me.maxFileMb * 1024 * 1024) {
        throw new Error(`单文件超过服务器中转上限（最大 ${me.maxFileMb} MB）`);
      }
      setStatus(`中转准备 [${i+1}/${arr.length}] ${f.name}…`, 0);
      const init = await api("/api/relay/upload/init", {
        to: p.peerId, connId: p.connId,
        name: f.name || "file", size: f.size, mime: f.type || "application/octet-stream"
      });
      if (!init.ok) throw new Error(init.error || "初始化中转失败");
      uploadId = init.uploadId;
      const chunkSz = Number(init.chunkSize || me.relayChunkSize || 4 * 1024 * 1024);
      let offset = 0, lastUi = 0;
      while (offset < f.size) {
        const end = Math.min(f.size, offset + chunkSz);
        const slice = f.slice(offset, end);
        const baseOff = offset;
        await uploadRelayChunk(uploadId, baseOff, slice, loaded => {
          const now = Date.now();
          if (now - lastUi > 120) {
            lastUi = now;
            const sent = Math.min(f.size, baseOff + loaded);
            const pct = Math.round(sent * 100 / Math.max(f.size, 1));
            const spd = sent / Math.max((now - t0) / 1000, 0.05);
            setStatus(`中转上传 [${i+1}/${arr.length}] ${f.name}  ${human(sent)}/${human(f.size)}  ${human(spd)}/s`, pct);
          }
        });
        offset = end;
        const now = Date.now();
        const pct = Math.round(offset * 100 / Math.max(f.size, 1));
        const spd = offset / Math.max((now - t0) / 1000, 0.05);
        setStatus(`中转上传 [${i+1}/${arr.length}] ${f.name}  ${human(offset)}/${human(f.size)}  ${human(spd)}/s`, pct);
      }
      const fin = await api("/api/relay/upload/finish", { uploadId });
      if (!fin.ok) throw new Error(fin.error || "完成中转失败");
      uploadId = "";
      pushMsg(p, {
        id: Math.random().toString(36).slice(2), dir: "out", kind: "file",
        fileName: f.name, size: f.size, relayFileId: fin.fileId, via: "中转", time: nowStr()
      });
      const secs = Math.max((Date.now() - t0) / 1000, 0.05);
      setStatus(`已通过中转发送 ${f.name}，平均 ${human(f.size / secs)}/s`, 100);
    } catch (e) {
      if (uploadId) api("/api/relay/upload/abort", { uploadId }).catch(() => {});
      pushMsg(p, { id: Math.random().toString(36).slice(2), dir: "err", kind: "text", text: `中转发送 ${f.name} 失败：${e.message}`, time: nowStr() });
      setStatus("发送失败：" + e.message, -1);
      break;
    }
  }
  setTimeout(() => setStatus("就绪", -1), 1500);
}

function waitBufferLow(dc) {
  return new Promise((resolve, reject) => {
    if (dc.readyState !== "open") { reject(new Error("P2P 通道中断")); return; }
    if (dc.bufferedAmount <= HIGH_WATER) { resolve(); return; }
    let timer = null;
    const cleanup = () => {
      dc.removeEventListener("bufferedamountlow", onLow);
      dc.removeEventListener("close", onClose);
      dc.removeEventListener("error", onClose);
      if (timer) clearInterval(timer);
    };
    const onLow = () => { cleanup(); resolve(); };
    const onClose = () => { cleanup(); reject(new Error("P2P 通道中断")); };
    dc.addEventListener("bufferedamountlow", onLow);
    dc.addEventListener("close", onClose);
    dc.addEventListener("error", onClose);
    timer = setInterval(() => {
      if (dc.readyState !== "open") onClose();
      else if (dc.bufferedAmount <= LOW_WATER) onLow();
    }, 100);
  });
}

async function sendFiles(files) {
  const p = peers.get(activeConnId);
  if (!p || p.offline) { toast("对方已离线，请重新输入验证码连接"); return; }
  const arr = Array.from(files || []);
  if (!arr.length) return;
  if (p.mode === "p2p" && (!p.p2pReady || !p.dc || p.dc.readyState !== "open")) {
    if (me.relayEnabled) switchMode(p, "relay", true, "P2P 尚未就绪，已切换服务器中转发送");
    else { toast("连接尚未就绪或已断开"); return; }
  }
  if (p.mode === "relay") {
    await sendFilesRelay(p, arr);
    return;
  }
  const chunkSize = getChunkSize(p.pc);
  for (let i = 0; i < arr.length; i++) {
    const f = arr[i];
    const t0 = Date.now();
    try {
      p.dc.send(JSON.stringify({ type: "file_meta", name: f.name, size: f.size, mime: f.type || "application/octet-stream" }));
      let offset = 0, lastUi = 0;
      while (offset < f.size) {
        const slabEnd = Math.min(f.size, offset + SLAB_SIZE);
        const slab = await f.slice(offset, slabEnd).arrayBuffer();
        let pos = 0;
        while (pos < slab.byteLength) {
          if (p.dc.bufferedAmount > HIGH_WATER) {
            await waitBufferLow(p.dc);
          }
          if (p.dc.readyState !== "open") throw new Error("P2P 通道中断");
          const len = Math.min(chunkSize, slab.byteLength - pos);
          p.dc.send(new Uint8Array(slab, pos, len));
          pos += len;
          offset += len;
          const now = Date.now();
          if (now - lastUi > 120 || offset >= f.size) {
            lastUi = now;
            const pct = Math.round(offset * 100 / Math.max(f.size, 1));
            const spd = offset / Math.max((now - t0) / 1000, 0.05);
            setStatus(`发送 [${i+1}/${arr.length}] ${f.name}  ${human(offset)}/${human(f.size)}  ${human(spd)}/s`, pct);
          }
        }
      }
      if (p.dc.bufferedAmount > HIGH_WATER) await waitBufferLow(p.dc);
      p.dc.send(JSON.stringify({ type: "file_end" }));
      pushMsg(p, { id: Math.random().toString(36).slice(2), dir: "out", kind: "file", fileName: f.name, size: f.size, via: "P2P", time: nowStr() });
      const secs = Math.max((Date.now() - t0) / 1000, 0.05);
      setStatus(`已发送 ${f.name}，平均 ${human(f.size / secs)}/s`, 100);
    } catch (e) {
      pushMsg(p, { id: Math.random().toString(36).slice(2), dir: "err", kind: "text", text: `发送 ${f.name} 失败：${e.message}`, time: nowStr() });
      setStatus("发送失败：" + e.message, -1);
      break;
    }
  }
  setTimeout(() => setStatus("就绪", -1), 1500);
}

// ---------------------------------------------------------------- UI 渲染与删除消息
function pushMsg(p, rec) {
  p.msgs.push(rec);
  if (activeConnId === p.connId) {
    appendMsgDom(p, rec);
  } else if (rec.dir === "in") {
    p.unread++;
  }
  renderFriends();
}

function renderFriends() {
  const box = $("friendList");
  box.innerHTML = "";
  const list = Array.from(peers.values());
  if (!list.length) {
    box.innerHTML = `<div class="empty">还没有连接的好友<br><br>让另一台设备（iPhone / 安卓 / Quest / 电脑）也打开这个网页，<br>输入对方 6 位验证码即可连接（同网走 P2P 满速直连，跨网可自动走服务器中转）！</div>`;
    return;
  }
  for (const p of list) {
    const item = document.createElement("div");
    item.className = "friend-item";
    item.onclick = () => openChat(p.connId);
    const left = document.createElement("div");
    const nm = document.createElement("div");
    nm.className = "friend-name";
    const dot = p.offline ? "⚪ " : (p.mode === "relay" ? "🔵 " : (p.ready ? "🟢 " : "🟡 "));
    nm.textContent = dot + p.name;
    const prev = document.createElement("div");
    prev.className = "friend-preview";
    const last = p.msgs[p.msgs.length - 1];
    prev.textContent = last
      ? ((last.dir === "in" ? "对方：" : "我：") + (last.kind === "file" ? "📄 " + last.fileName : last.text))
      : (p.offline ? "对方已离线" : (p.mode === "relay" ? "☁️ 服务器中转已就绪，点击互传文件" : (p.ready ? "🔒 P2P 直连已就绪，点击进入对话" : "正在建立连接…")));
    left.appendChild(nm); left.appendChild(prev);
    item.appendChild(left);
    if (p.unread > 0) {
      const b = document.createElement("div"); b.className = "badge"; b.textContent = p.unread;
      item.appendChild(b);
    }
    box.appendChild(item);
  }
}

function openChat(connId) {
  const p = peers.get(connId);
  if (!p) return;
  activeConnId = connId;
  p.unread = 0;
  $("homeView").classList.add("hidden");
  $("chatView").classList.remove("hidden");
  $("chatTitle").textContent = p.name;
  syncChatHeader(p);
  $("msgs").innerHTML = "";
  for (const rec of p.msgs) appendMsgDom(p, rec);
  renderFriends();
}

function closeChat() {
  activeConnId = null;
  $("chatView").classList.add("hidden");
  $("homeView").classList.remove("hidden");
  renderFriends();
}

function deleteMsg(p, rec, rowEl) {
  if (rec.blob && rec.url) URL.revokeObjectURL(rec.url);
  if (rec.relayFileId) api("/api/relay/delete", { fileId: rec.relayFileId }).catch(() => {});
  rec.blob = null;
  const idx = p.msgs.indexOf(rec);
  if (idx >= 0) p.msgs.splice(idx, 1);
  rowEl.remove();
  renderFriends();
}

function appendMsgDom(p, rec) {
  const box = $("msgs");
  const row = document.createElement("div");
  row.className = "row " + rec.dir;
  const meta = document.createElement("div");
  meta.className = "meta";
  const viaTag = rec.via ? (" · " + rec.via) : "";
  meta.textContent = (rec.dir === "in" ? "← " + p.name : (rec.dir === "out" ? "→ 我" : "✕ 错误")) + " · " + rec.time + viaTag;
  row.appendChild(meta);

  const bub = document.createElement("div");
  bub.className = "bubble";
  if (rec.kind === "file") {
    const fc = document.createElement("div"); fc.className = "file-card";
    const fn = document.createElement("div"); fn.className = "file-name"; fn.textContent = "📄 " + rec.fileName;
    const fm = document.createElement("div"); fm.className = "file-meta"; fm.textContent = human(rec.size) + (rec.via === "中转" ? " · 服务器中转" : "");
    fc.appendChild(fn); fc.appendChild(fm);
    if (rec.url && rec.isImg) {
      const img = document.createElement("img"); img.className = "file-preview";
      img.src = rec.relayFileId ? (rec.url + "&inline=1") : rec.url;
      img.loading = "lazy";
      fc.appendChild(img);
    }
    if (rec.url) {
      const a = document.createElement("a"); a.className = "dl-btn"; a.href = rec.url; a.download = rec.fileName;
      a.textContent = "保存文件";
      if (window.AndroidApp && window.AndroidApp.beginSave) {
        if (rec.blob) {
          a.onclick = ev => { ev.preventDefault(); saveBlobInAndroid(rec.blob, rec.fileName); };
        } else if (rec.relayFileId) {
          a.onclick = ev => { ev.preventDefault(); saveUrlInAndroid(rec.url, rec.fileName, rec.size); };
        }
      }
      fc.appendChild(a);
    }
    const ops = document.createElement("div"); ops.className = "ops";
    if (rec.url && rec.relayFileId && !(window.AndroidApp && window.AndroidApp.beginSave)) {
      const alt = document.createElement("span"); alt.className = "op-copy"; alt.textContent = "兼容下载";
      alt.onclick = () => compatDownload(rec.url, rec.fileName);
      ops.appendChild(alt);
    }
    const del = document.createElement("span"); del.className = "op-del"; del.textContent = "删除";
    del.onclick = () => deleteMsg(p, rec, row);
    ops.appendChild(del); fc.appendChild(ops);
    bub.appendChild(fc);
  } else {
    const sp = document.createElement("div"); sp.textContent = rec.text;
    bub.appendChild(sp);
    const ops = document.createElement("div"); ops.className = "ops";
    if (rec.dir !== "err") {
      const cp = document.createElement("span"); cp.className = "op-copy"; cp.textContent = "复制";
      cp.onclick = () => copyText(rec.text);
      ops.appendChild(cp);
    }
    const del = document.createElement("span"); del.className = "op-del"; del.textContent = "删除";
    del.onclick = () => deleteMsg(p, rec, row);
    ops.appendChild(del);
    bub.appendChild(ops);
  }
  row.appendChild(bub);
  box.appendChild(row);
  box.scrollTop = box.scrollHeight;
}

// ---------------------------------------------------------------- 事件绑定
$("preferRelayChk").onchange = e => {
  localStorage.setItem("lf_prefer_relay", e.target.checked ? "1" : "0");
};
$("qrBtn").onclick = () => {
  const modeSuffix = ($("preferRelayChk").checked && me.relayEnabled) ? "&mode=relay" : "";
  const url = location.origin + location.pathname + "#pair=" + me.pin + modeSuffix;
  drawQrCanvas($("qrCanvas"), url);
  $("qrHint").textContent = location.origin + location.pathname + (modeSuffix ? "  （扫码自动中转连接）" : "  （已内嵌本机 6 位码）");
  $("qrModal").classList.remove("hidden");
};
$("qrCloseBtn").onclick = () => $("qrModal").classList.add("hidden");
$("qrModal").onclick = e => { if (e.target === $("qrModal")) $("qrModal").classList.add("hidden"); };
$("myPin").onclick = $("copyPinBtn").onclick = () => copyText(me.pin);
$("refreshPinBtn").onclick = async () => {
  const r = await api("/api/refresh_pin");
  if (r.ok) { me.pin = r.pin; $("myPin").textContent = fmtPin(me.pin); toast("验证码已刷新为 " + me.pin); }
};
$("renameBtn").onclick = async () => {
  const n = prompt("修改本机显示名称：", me.name);
  if (n && n.trim()) {
    me.name = n.trim().slice(0, 32);
    localStorage.setItem("lf_p2p_name", me.name);
    $("myNameLabel").textContent = "本机：" + me.name;
    await api("/api/rename", { name: me.name });
  }
};
$("connectBtn").onclick = async () => {
  const pin = $("peerPinInput").value.replace(/\D/g, "");
  if (pin.length !== 6) { toast("请输入完整的 6 位数字验证码"); return; }
  const preferRelay = !!($("preferRelayChk").checked && me.relayEnabled);
  $("connectBtn").disabled = true; $("connectBtn").textContent = "连接中…";
  try {
    const r = await api("/api/pair", { pin, preferRelay });
    if (!r.ok) {
      toast(r.error || "连接失败");
    } else {
      $("peerPinInput").value = "";
      const p = createPeer(r.connId, r.peerId, r.peerName, true, !!r.preferRelay);
      openChat(p.connId);
      if (r.preferRelay) toast("☁️ 已进入服务器中转模式，可直接互传文件");
    }
  } catch (e) { toast("请求失败：" + e.message); }
  finally { $("connectBtn").disabled = false; $("connectBtn").textContent = "连接好友"; }
};
$("peerPinInput").addEventListener("keydown", e => { if (e.key === "Enter") $("connectBtn").click(); });
$("backBtn").onclick = closeChat;
$("modeBtn").onclick = () => {
  const p = peers.get(activeConnId);
  if (!p || p.offline) return;
  if (p.mode === "relay") switchMode(p, "p2p", true, "正在尝试切换回 P2P 直连…");
  else switchMode(p, "relay", true, "已切换为服务器中转模式");
};
$("clearBtn").onclick = () => {
  const p = peers.get(activeConnId);
  if (!p) return;
  for (const r of p.msgs) {
    if (r.blob && r.url) URL.revokeObjectURL(r.url);
    if (r.relayFileId) api("/api/relay/delete", { fileId: r.relayFileId }).catch(() => {});
  }
  p.msgs = [];
  $("msgs").innerHTML = "";
  renderFriends();
  toast("已清空当前对话");
};
$("discBtn").onclick = () => {
  const p = peers.get(activeConnId);
  if (!p) return;
  if (p.fallbackTimer) { clearTimeout(p.fallbackTimer); p.fallbackTimer = null; }
  for (const r of p.msgs) if (r.blob && r.url) URL.revokeObjectURL(r.url);
  try { if (p.pc) p.pc.close(); } catch (e) {}
  api("/api/relay/close", { connId: p.connId }).catch(() => {});
  peers.delete(p.connId);
  closeChat();
};
$("sendBtn").onclick = sendText;
$("textInput").addEventListener("keydown", e => {
  if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); sendText(); }
});
$("textInput").addEventListener("input", e => {
  e.target.style.height = "auto";
  e.target.style.height = Math.min(120, e.target.scrollHeight) + "px";
});
$("fileBtn").onclick = () => $("fileInput").click();
$("fileInput").onchange = e => { sendFiles(e.target.files); e.target.value = ""; };

document.addEventListener("dragover", e => {
  if (!activeConnId) return;
  e.preventDefault(); $("chatView").classList.add("drag-over");
});
document.addEventListener("dragleave", e => {
  if (e.target === document.documentElement || e.target === document.body) $("chatView").classList.remove("drag-over");
});
document.addEventListener("drop", e => {
  $("chatView").classList.remove("drag-over");
  if (!activeConnId) return;
  e.preventDefault();
  if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) sendFiles(e.dataTransfer.files);
});

boot();
</script>
</body>
</html>
"""


def _ascii_fallback_name(fname: str) -> str:
    """生成纯 ASCII 兜底文件名（保留扩展名），兼容 Android / Meta Quest 下载器。"""
    base = os.path.basename(fname or "file")
    stem, ext = os.path.splitext(base)
    safe_stem = "".join(
        ch if ("0" <= ch <= "9" or "A" <= ch <= "Z" or "a" <= ch <= "z" or ch in "._-") else "_"
        for ch in stem
    ).strip("_")
    safe_ext = "".join(
        ch if ("0" <= ch <= "9" or "A" <= ch <= "Z" or "a" <= ch <= "z" or ch == ".") else ""
        for ch in ext
    )
    if not safe_stem:
        safe_stem = "download"
    return (safe_stem[:80] + safe_ext[:16]) or "download"


def _parse_range_header(range_hdr: str, total_size: int):
    """解析单段 HTTP Range 头：返回 None（无 Range）、'invalid'（416）或 (start, end) 闭区间。"""
    if not range_hdr:
        return None
    hdr = range_hdr.strip()
    if not hdr.lower().startswith("bytes="):
        return None
    spec = hdr[6:].split(",", 1)[0].strip()
    if "-" not in spec or total_size <= 0:
        return "invalid"
    s_part, e_part = spec.split("-", 1)
    s_part, e_part = s_part.strip(), e_part.strip()
    try:
        if not s_part:
            suffix = int(e_part)
            if suffix <= 0:
                return "invalid"
            start = max(0, total_size - suffix)
            end = total_size - 1
        else:
            start = int(s_part)
            end = int(e_part) if e_part else (total_size - 1)
            if start < 0 or start >= total_size or end < start:
                return "invalid"
            end = min(end, total_size - 1)
        return (start, end)
    except ValueError:
        return "invalid"


class Peer:
    def __init__(self, cid, secret, pin, name, ip):
        self.id = cid
        self.secret = secret
        self.pin = pin
        self.name = name
        self.ip = ip
        self.queue = queue.Queue()
        self.last_seen = time.time()


class UploadSession:
    def __init__(self, upload_id, conn_id, from_id, to_id, name, size, mime, path, fp):
        self.upload_id = upload_id
        self.conn_id = conn_id
        self.from_id = from_id
        self.to_id = to_id
        self.name = name
        self.size = size
        self.mime = mime
        self.path = path
        self.fp = fp
        self.received = 0
        self.last_active = time.time()
        self.io_lock = threading.Lock()


class RelayFile:
    def __init__(self, file_id, conn_id, from_id, to_id, name, size, mime, path, expires_at):
        self.file_id = file_id
        self.conn_id = conn_id
        self.from_id = from_id
        self.to_id = to_id
        self.name = name
        self.size = size
        self.mime = mime
        self.path = path
        self.expires_at = expires_at


class SignalingHub:
    def __init__(
        self,
        relay_enabled=True,
        max_file_bytes=1024 * 1024 * 1024,
        max_storage_bytes=4 * 1024 * 1024 * 1024,
        relay_ttl=1800,
        chunk_size=RELAY_CHUNK_SIZE,
    ):
        self.lock = threading.Lock()
        self.peers = {}       # id -> Peer
        self.pairs = {}       # conn_id -> (id_a, id_b)
        self.uploads = {}     # upload_id -> UploadSession
        self.files = {}       # file_id -> RelayFile
        self.fail_state = {}  # ip -> (fails, lock_until)
        self.relay_enabled = bool(relay_enabled)
        self.max_file_bytes = max(0, int(max_file_bytes))
        self.max_storage_bytes = max(0, int(max_storage_bytes))
        self.relay_ttl = max(60, int(relay_ttl))
        self.chunk_size = max(256 * 1024, int(chunk_size))
        self.relay_dir = tempfile.mkdtemp(prefix="lanfast-relay-")
        atexit.register(self.cleanup_storage)

    def cleanup_storage(self):
        with self.lock:
            for u in list(self.uploads.values()):
                try:
                    u.fp.close()
                except OSError:
                    pass
            self.uploads.clear()
            self.files.clear()
        if self.relay_dir and os.path.isdir(self.relay_dir):
            shutil.rmtree(self.relay_dir, ignore_errors=True)

    @staticmethod
    def _safe_unlink(path):
        try:
            if path and os.path.exists(path):
                os.remove(path)
        except OSError:
            pass

    def _storage_used_locked(self):
        total = sum(f.size for f in self.files.values())
        total += sum(u.size for u in self.uploads.values())
        return total

    def _gen_pin(self):
        used = {p.pin for p in self.peers.values()}
        for _ in range(32):
            pin = f"{secrets.randbelow(1_000_000):06d}"
            if pin not in used:
                return pin
        return f"{secrets.randbelow(1_000_000):06d}"

    def _broadcast_lan_count(self, ip):
        same = [p for p in self.peers.values() if p.ip == ip]
        cnt = len(same)
        for p in same:
            p.queue.put({"type": "lan_count", "count": cnt})

    def register(self, name, ip):
        with self.lock:
            cid = secrets.token_hex(8)
            secret = secrets.token_hex(16)
            pin = self._gen_pin()
            p = Peer(cid, secret, pin, (name or "网页设备")[:32], ip)
            self.peers[cid] = p
            lan_cnt = sum(1 for x in self.peers.values() if x.ip == ip)
            self._broadcast_lan_count(ip)
        log.info("JOIN   %s (%s)  online=%d", p.name, ip, len(self.peers))
        return p, lan_cnt

    def auth(self, cid, secret):
        with self.lock:
            p = self.peers.get(cid)
            if p and hmac.compare_digest(p.secret, str(secret or "")):
                p.last_seen = time.time()
                return p
            return None

    def remove(self, cid):
        unlink_paths = []
        with self.lock:
            p = self.peers.pop(cid, None)
            if p:
                self._broadcast_lan_count(p.ip)
                log.info("LEAVE  %s (%s)  online=%d", p.name, p.ip, len(self.peers))
            # 通知所有已配对好友并清理会话
            for conn_id, pair in list(self.pairs.items()):
                if cid in pair:
                    other_id = pair[1] if pair[0] == cid else pair[0]
                    other = self.peers.get(other_id)
                    if other:
                        other.queue.put({"type": "peer_offline", "connId": conn_id, "fromId": cid})
                    del self.pairs[conn_id]
            # 清理该用户未完成的上传
            for uid, u in list(self.uploads.items()):
                if u.from_id == cid or u.to_id == cid:
                    try:
                        u.fp.close()
                    except OSError:
                        pass
                    unlink_paths.append(u.path)
                    del self.uploads[uid]
            # 若接收方已离线，立即释放对应中转缓存文件（发送方离线但接收方仍在线时保留至 TTL 供下载）
            for fid, rf in list(self.files.items()):
                if rf.to_id == cid or (rf.to_id not in self.peers):
                    unlink_paths.append(rf.path)
                    del self.files[fid]
        for path in unlink_paths:
            self._safe_unlink(path)

    def refresh_pin(self, p):
        with self.lock:
            p.pin = self._gen_pin()
            return p.pin

    def pair_by_pin(self, initiator: Peer, pin: str, prefer_relay: bool = False):
        now = time.time()
        pin = (pin or "").strip()
        use_relay = bool(prefer_relay and self.relay_enabled)
        with self.lock:
            fails, lock_until = self.fail_state.get(initiator.ip, (0, 0.0))
            if now < lock_until:
                wait = int(lock_until - now) + 1
                return False, {"ok": False, "error": f"验证码尝试次数过多，请 {wait} 秒后再试"}
            target = None
            for cand in self.peers.values():
                if cand.id != initiator.id and hmac.compare_digest(cand.pin, pin):
                    target = cand
                    break
            if target is None:
                fails += 1
                if fails >= MAX_PIN_FAILS:
                    self.fail_state[initiator.ip] = (0, now + PIN_LOCK_SECONDS)
                    return False, {"ok": False, "error": f"验证码错误次数过多，请 {PIN_LOCK_SECONDS} 秒后再试"}
                self.fail_state[initiator.ip] = (fails, 0.0)
                return False, {"ok": False, "error": "未找到该 6 位验证码对应的在线网页设备"}
            self.fail_state.pop(initiator.ip, None)
            conn_id = secrets.token_hex(8)
            self.pairs[conn_id] = (initiator.id, target.id)
            target.queue.put({
                "type": "incoming_pair", "connId": conn_id,
                "fromId": initiator.id, "fromName": initiator.name,
                "preferRelay": use_relay,
            })
            return True, {
                "ok": True, "connId": conn_id, "peerId": target.id, "peerName": target.name,
                "preferRelay": use_relay,
            }

    def _verify_pair_locked(self, conn_id: str, sender_id: str, to_id: str):
        pair = self.pairs.get(conn_id)
        if not pair or sender_id not in pair or to_id not in pair or sender_id == to_id:
            return None
        return self.peers.get(to_id)

    def forward_signal(self, sender: Peer, to_id: str, conn_id: str, data: dict):
        with self.lock:
            target = self._verify_pair_locked(conn_id, sender.id, to_id)
        if not target:
            return False
        target.queue.put({"type": "signal", "fromId": sender.id, "connId": conn_id, "data": data})
        return True

    def notify_relay_mode(self, sender: Peer, to_id: str, conn_id: str, mode: str):
        if mode not in ("p2p", "relay"):
            return False, "无效的传输模式"
        if mode == "relay" and not self.relay_enabled:
            return False, "服务端未开启中转模式"
        with self.lock:
            target = self._verify_pair_locked(conn_id, sender.id, to_id)
        if not target:
            return False, "对方已离线或连接已断开"
        target.queue.put({"type": "relay_mode", "fromId": sender.id, "connId": conn_id, "mode": mode})
        return True, ""

    def close_pair(self, sender: Peer, conn_id: str):
        unlink_paths = []
        with self.lock:
            pair = self.pairs.get(conn_id)
            if pair and sender.id in pair:
                other_id = pair[1] if pair[0] == sender.id else pair[0]
                other = self.peers.get(other_id)
                if other:
                    other.queue.put({"type": "peer_offline", "connId": conn_id, "fromId": sender.id})
                del self.pairs[conn_id]
                for uid, u in list(self.uploads.items()):
                    if u.conn_id == conn_id:
                        try:
                            u.fp.close()
                        except OSError:
                            pass
                        unlink_paths.append(u.path)
                        del self.uploads[uid]
                for fid, rf in list(self.files.items()):
                    if rf.conn_id == conn_id:
                        unlink_paths.append(rf.path)
                        del self.files[fid]
        for path in unlink_paths:
            self._safe_unlink(path)

    def relay_text(self, sender: Peer, to_id: str, conn_id: str, text: str):
        if not self.relay_enabled:
            return False, "服务端未开启中转模式"
        if len(text) > 2_000_000:
            return False, "文字内容过长"
        with self.lock:
            target = self._verify_pair_locked(conn_id, sender.id, to_id)
        if not target:
            return False, "对方已离线或连接已断开"
        target.queue.put({"type": "relay_text", "fromId": sender.id, "connId": conn_id, "text": text})
        return True, ""

    def relay_upload_init(self, sender: Peer, to_id: str, conn_id: str, name: str, size: int, mime: str):
        if not self.relay_enabled:
            return False, {"ok": False, "error": "服务端未开启中转模式"}
        if size < 0:
            return False, {"ok": False, "error": "无效的文件大小"}
        if self.max_file_bytes > 0 and size > self.max_file_bytes:
            mb = self.max_file_bytes // (1024 * 1024)
            return False, {"ok": False, "error": f"单文件超过服务器中转上限（最大 {mb} MB）"}
        base_name = os.path.basename((name or "file").replace("\\", "/"))[:200] or "file"
        safe_mime = (mime or "application/octet-stream")[:128]
        with self.lock:
            target = self._verify_pair_locked(conn_id, sender.id, to_id)
            if not target:
                return False, {"ok": False, "error": "对方已离线或连接已断开"}
            if self.max_storage_bytes > 0 and (self._storage_used_locked() + size) > self.max_storage_bytes:
                return False, {"ok": False, "error": "服务器临时中转缓存已满，请稍后再试"}
            upload_id = secrets.token_hex(12)
            path = os.path.join(self.relay_dir, f"up_{upload_id}.part")
            fp = open(path, "wb")
            sess = UploadSession(upload_id, conn_id, sender.id, to_id, base_name, size, safe_mime, path, fp)
            self.uploads[upload_id] = sess
        return True, {"ok": True, "uploadId": upload_id, "chunkSize": self.chunk_size}

    def get_upload(self, sender: Peer, upload_id: str):
        with self.lock:
            u = self.uploads.get(upload_id)
            if u and u.from_id == sender.id:
                return u
            return None

    def relay_upload_finish(self, sender: Peer, upload_id: str):
        with self.lock:
            u = self.uploads.get(upload_id)
            if not u or u.from_id != sender.id:
                return False, {"ok": False, "error": "上传会话不存在或已过期"}
            if u.received != u.size:
                return False, {"ok": False, "error": f"文件大小不一致（已收 {u.received} / 期望 {u.size}）"}
            del self.uploads[upload_id]
        with u.io_lock:
            try:
                u.fp.flush()
                u.fp.close()
            except OSError:
                self._safe_unlink(u.path)
                return False, {"ok": False, "error": "服务器保存临时文件失败"}
        file_id = secrets.token_hex(12)
        final_path = os.path.join(self.relay_dir, f"rf_{file_id}.bin")
        try:
            os.replace(u.path, final_path)
        except OSError:
            self._safe_unlink(u.path)
            return False, {"ok": False, "error": "服务器整理临时文件失败"}
        ext = os.path.splitext(u.name)[1].lower()
        is_img = u.mime.lower().startswith("image/") or ext in (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp")
        rf = RelayFile(
            file_id, u.conn_id, u.from_id, u.to_id,
            u.name, u.size, u.mime, final_path, time.time() + self.relay_ttl,
        )
        with self.lock:
            target = self._verify_pair_locked(u.conn_id, u.from_id, u.to_id)
            if not target:
                self._safe_unlink(final_path)
                return False, {"ok": False, "error": "对方已离线，取消中转"}
            self.files[file_id] = rf
            target.queue.put({
                "type": "relay_file", "connId": u.conn_id, "fromId": u.from_id,
                "fileId": file_id, "fileName": u.name, "size": u.size,
                "mime": u.mime, "isImage": is_img, "ttl": self.relay_ttl,
            })
        log.info("RELAY  %s -> %s  %s (%d B)", sender.name, target.name, u.name, u.size)
        return True, {"ok": True, "fileId": file_id}

    def relay_upload_abort(self, sender: Peer, upload_id: str):
        with self.lock:
            u = self.uploads.get(upload_id)
            if not u or u.from_id != sender.id:
                return
            del self.uploads[upload_id]
        with u.io_lock:
            try:
                u.fp.close()
            except OSError:
                pass
        self._safe_unlink(u.path)

    def get_relay_file(self, requester: Peer, file_id: str):
        now = time.time()
        with self.lock:
            rf = self.files.get(file_id)
            if not rf:
                return None
            if requester.id not in (rf.from_id, rf.to_id):
                return None
            if now > rf.expires_at or not os.path.isfile(rf.path):
                self.files.pop(file_id, None)
                self._safe_unlink(rf.path)
                return None
            return rf

    def delete_relay_file(self, requester: Peer, file_id: str):
        path = None
        with self.lock:
            rf = self.files.get(file_id)
            if rf and requester.id in (rf.from_id, rf.to_id):
                path = rf.path
                del self.files[file_id]
        if path:
            self._safe_unlink(path)

    def reap_loop(self):
        while True:
            time.sleep(20)
            now = time.time()
            unlink_paths = []
            with self.lock:
                dead = [cid for cid, p in self.peers.items() if now - p.last_seen > CLIENT_TIMEOUT]
                ips = set()
                for cid in dead:
                    ips.add(self.peers[cid].ip)
                    del self.peers[cid]
                for ip in ips:
                    self._broadcast_lan_count(ip)
                for conn_id, pair in list(self.pairs.items()):
                    if pair[0] not in self.peers or pair[1] not in self.peers:
                        for alive_id in pair:
                            other = self.peers.get(alive_id)
                            if other:
                                other.queue.put({"type": "peer_offline", "connId": conn_id})
                        del self.pairs[conn_id]
                for uid, u in list(self.uploads.items()):
                    if (now - u.last_active > UPLOAD_IDLE_TIMEOUT) or (u.from_id not in self.peers):
                        try:
                            u.fp.close()
                        except OSError:
                            pass
                        unlink_paths.append(u.path)
                        del self.uploads[uid]
                for fid, rf in list(self.files.items()):
                    if now > rf.expires_at or (rf.to_id not in self.peers):
                        unlink_paths.append(rf.path)
                        del self.files[fid]
            for path in unlink_paths:
                self._safe_unlink(path)


def make_handler(hub: SignalingHub):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _client_ip(self):
            xff = self.headers.get("X-Forwarded-For", "")
            if xff:
                return xff.split(",")[0].strip()
            return self.headers.get("X-Real-IP", "") or self.client_address[0]

        def _send_json(self, obj, code=200):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self):
            cl = int(self.headers.get("Content-Length", "0"))
            if cl <= 0 or cl > 3 * 1024 * 1024:
                return {}
            return json.loads(self.rfile.read(cl).decode("utf-8"))

        def _serve_relay_download(self, parsed_path, qs, head_only=False):
            cid = (qs.get("id") or [""])[0]
            sec = (qs.get("secret") or [""])[0]
            p = hub.auth(cid, sec)
            if not p:
                self.send_error(403, "Forbidden")
                return
            raw_tail = parsed_path[len("/api/relay/download/"):]
            fid = unquote(raw_tail.split("/", 1)[0])
            rf = hub.get_relay_file(p, fid)
            if not rf:
                self.send_error(404, "File not found or expired")
                return
            try:
                size = os.path.getsize(rf.path)
            except OSError:
                self.send_error(404, "File not found")
                return
            fname = os.path.basename(rf.name)
            ascii_name = _ascii_fallback_name(fname)
            inline = (qs.get("inline") or ["0"])[0] == "1"
            mime = rf.mime or mimetypes.guess_type(fname)[0] or "application/octet-stream"
            disp = "inline" if inline else "attachment"
            rng = _parse_range_header(self.headers.get("Range", ""), size)
            if rng == "invalid":
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.close_connection = True
                self.end_headers()
                return
            if rng is not None:
                start, end = rng
                length = end - start + 1
                self.send_response(206)
                self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
            else:
                start, length = 0, size
                self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(length))
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", f'"{rf.file_id}"')
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Disposition",
                f'{disp}; filename="{ascii_name}"; filename*=UTF-8\'\'{quote(fname)}',
            )
            self.send_header("Connection", "close")
            self.close_connection = True
            self.end_headers()
            if head_only or length <= 0:
                return
            try:
                with open(rf.path, "rb") as f:
                    if start > 0:
                        f.seek(start)
                    rem = length
                    while rem > 0:
                        chunk = f.read(min(RELAY_IO_CHUNK, rem))
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        rem -= len(chunk)
                        p.last_seen = time.time()
                self.wfile.flush()
            except OSError:
                pass

        def do_HEAD(self):
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path.startswith("/api/relay/download/"):
                self._serve_relay_download(parsed.path, qs, head_only=True)
                return
            if parsed.path in ("/", "/index.html"):
                body = HTML_PAGE.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return
            self.send_error(404)

        def do_GET(self):
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path in ("/", "/index.html"):
                body = HTML_PAGE.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return

            if parsed.path == "/api/events":
                cid = (qs.get("id") or [""])[0]
                sec = (qs.get("secret") or [""])[0]
                p = hub.auth(cid, sec)
                if not p:
                    self._send_json({"ok": False, "error": "unauthorized"}, 401)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.send_header("X-Accel-Buffering", "no")
                self.end_headers()
                try:
                    self.wfile.write(b": ok\n\n")
                    self.wfile.flush()
                    while True:
                        p.last_seen = time.time()
                        try:
                            item = p.queue.get(timeout=20)
                            data = json.dumps(item, ensure_ascii=False).encode("utf-8")
                            self.wfile.write(b"data: " + data + b"\n\n")
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": ping\n\n")
                            self.wfile.flush()
                except OSError:
                    pass
                finally:
                    hub.remove(cid)
                return

            if parsed.path.startswith("/api/relay/download/"):
                self._serve_relay_download(parsed.path, qs, head_only=False)
                return

            self.send_error(404)

        def do_POST(self):
            parsed = urlparse(self.path)
            path = parsed.path

            # 流式分片上传接口（原始二进制请求体，避免 JSON/Base64 膨胀）
            if path == "/api/relay/upload/chunk":
                qs = parse_qs(parsed.query)
                cid = self.headers.get("X-Peer-Id", "") or (qs.get("id") or [""])[0]
                sec = self.headers.get("X-Peer-Secret", "") or (qs.get("secret") or [""])[0]
                upload_id = self.headers.get("X-Upload-Id", "") or (qs.get("uploadId") or [""])[0]
                p = hub.auth(cid, sec)
                if not p:
                    self._send_json({"ok": False, "error": "会话已过期，请刷新页面"}, 401)
                    return
                u = hub.get_upload(p, upload_id)
                if not u:
                    self._send_json({"ok": False, "error": "上传会话不存在或已取消"}, 404)
                    return
                try:
                    cl = int(self.headers.get("Content-Length", "-1"))
                    offset = int(self.headers.get("X-Offset", "") or (qs.get("offset") or ["-1"])[0])
                except ValueError:
                    self._send_json({"ok": False, "error": "参数格式错误"}, 400)
                    return
                if cl < 0 or cl > hub.chunk_size + 1024:
                    self._send_json({"ok": False, "error": "分片大小超出限制"}, 400)
                    return
                with u.io_lock:
                    if offset != u.received or u.received + cl > u.size:
                        self._send_json({"ok": False, "error": "分片偏移校验失败"}, 409)
                        return
                    rem = cl
                    try:
                        while rem > 0:
                            buf = self.rfile.read(min(RELAY_IO_CHUNK, rem))
                            if not buf:
                                raise ConnectionError("上传连接中断")
                            u.fp.write(buf)
                            rem -= len(buf)
                            u.received += len(buf)
                            now = time.time()
                            u.last_active = now
                            p.last_seen = now
                    except (OSError, ConnectionError) as e:
                        self._send_json({"ok": False, "error": str(e)}, 500)
                        return
                    got = u.received
                self._send_json({"ok": True, "received": got})
                return

            try:
                body = self._read_json()
            except ValueError:
                self._send_json({"ok": False, "error": "bad json"}, 400)
                return

            if path == "/api/register":
                p, lan_cnt = hub.register(str(body.get("name", "")), self._client_ip())
                self._send_json({
                    "ok": True, "id": p.id, "secret": p.secret, "pin": p.pin, "lanOnline": lan_cnt,
                    "relayEnabled": hub.relay_enabled,
                    "maxFileMb": (hub.max_file_bytes // (1024 * 1024)) if hub.max_file_bytes > 0 else 0,
                    "relayChunkSize": hub.chunk_size,
                    "relayTtl": hub.relay_ttl,
                })
                return

            p = hub.auth(body.get("id", ""), body.get("secret", ""))
            if not p:
                self._send_json({"ok": False, "error": "会话已过期，请刷新页面"}, 401)
                return

            if path == "/api/refresh_pin":
                self._send_json({"ok": True, "pin": hub.refresh_pin(p)})
            elif path == "/api/rename":
                p.name = str(body.get("name", p.name))[:32]
                self._send_json({"ok": True})
            elif path == "/api/pair":
                ok, res = hub.pair_by_pin(p, str(body.get("pin", "")), bool(body.get("preferRelay", False)))
                self._send_json(res, 200 if ok else 404)
            elif path == "/api/signal":
                ok = hub.forward_signal(p, str(body.get("to", "")), str(body.get("connId", "")), body.get("data") or {})
                self._send_json({"ok": ok})
            elif path == "/api/relay/mode":
                ok, err = hub.notify_relay_mode(p, str(body.get("to", "")), str(body.get("connId", "")), str(body.get("mode", "")))
                self._send_json({"ok": ok, "error": err} if not ok else {"ok": True}, 200 if ok else 400)
            elif path == "/api/relay/close":
                hub.close_pair(p, str(body.get("connId", "")))
                self._send_json({"ok": True})
            elif path == "/api/relay/text":
                ok, err = hub.relay_text(p, str(body.get("to", "")), str(body.get("connId", "")), str(body.get("text", "")))
                self._send_json({"ok": ok, "error": err} if not ok else {"ok": True}, 200 if ok else 400)
            elif path == "/api/relay/upload/init":
                try:
                    sz = int(body.get("size", -1))
                except (TypeError, ValueError):
                    sz = -1
                ok, res = hub.relay_upload_init(
                    p, str(body.get("to", "")), str(body.get("connId", "")),
                    str(body.get("name", "file")), sz, str(body.get("mime", "application/octet-stream")),
                )
                self._send_json(res, 200 if ok else 400)
            elif path == "/api/relay/upload/finish":
                ok, res = hub.relay_upload_finish(p, str(body.get("uploadId", "")))
                self._send_json(res, 200 if ok else 400)
            elif path == "/api/relay/upload/abort":
                hub.relay_upload_abort(p, str(body.get("uploadId", "")))
                self._send_json({"ok": True})
            elif path == "/api/relay/delete":
                hub.delete_relay_file(p, str(body.get("fileId", "")))
                self._send_json({"ok": True})
            else:
                self.send_error(404)

    return Handler


def main():
    ap = argparse.ArgumentParser(description="LanFast 公网快传服务（WebRTC P2P 直连 + 跨网服务器中转）")
    ap.add_argument("--host", default="0.0.0.0", help="监听地址（默认 0.0.0.0）")
    ap.add_argument("--port", type=int, default=53534, help="监听端口（默认 53534）")
    ap.add_argument("--cert", default="", help="可选 HTTPS 证书文件路径（PEM）")
    ap.add_argument("--key", default="", help="可选 HTTPS 私钥文件路径（PEM）")
    ap.add_argument("--no-relay", action="store_true", help="禁用跨网服务器中转，仅做 WebRTC 信令")
    ap.add_argument("--max-file-mb", type=int, default=1024, help="中转单文件大小上限 MB（默认 1024，0 表示不限）")
    ap.add_argument("--max-storage-mb", type=int, default=4096, help="中转临时缓存总上限 MB（默认 4096，0 表示不限）")
    ap.add_argument("--relay-ttl", type=int, default=1800, help="中转文件临时保留时间（秒，默认 1800）")
    args = ap.parse_args()

    hub = SignalingHub(
        relay_enabled=not args.no_relay,
        max_file_bytes=max(0, args.max_file_mb) * 1024 * 1024,
        max_storage_bytes=max(0, args.max_storage_mb) * 1024 * 1024,
        relay_ttl=args.relay_ttl,
    )
    threading.Thread(target=hub.reap_loop, daemon=True).start()
    srv = ThreadingHTTPServer((args.host, args.port), make_handler(hub))
    srv.daemon_threads = True
    scheme = "http"
    if args.cert and args.key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.cert, args.key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        scheme = "https"
    relay_info = (
        f"已开启（单文件上限 {args.max_file_mb}MB，总缓存 {args.max_storage_mb}MB，TTL {args.relay_ttl}s）"
        if hub.relay_enabled else "已禁用（纯 WebRTC 信令）"
    )
    log.info("LanFast 公网快传服务已启动：%s://%s:%d  |  跨网中转：%s", scheme, args.host, args.port, relay_info)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        log.info("服务已停止")
    finally:
        hub.cleanup_storage()


if __name__ == "__main__":
    main()
