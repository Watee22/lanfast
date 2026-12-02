# LanFast v5 — 抗中间人端到端加密快传（Windows + Android + WebRTC P2P）

支持 **多台 Windows 电脑、Android 手机与苹果/任意浏览器** 通过 **逐对 6 位验证码加好友** 建立独立对话窗口，全程采用 **RFC 9382 SPAKE2-P256 + SAS 4-Emoji 核对码 + AES-256-GCM 端到端加密** 互传文字、剪贴板、文件与文件夹。

## 核心特点

- **抗主动中间人攻击（SPAKE2-P256 + SAS 安全码 + AES-256-GCM）**：
  - 加好友握手采用 **RFC 9382 SPAKE2-P256**（口令认证密钥交换），**6 位验证码与会话令牌全程不明文上网，且彻底杜绝主动中间人离线穷举 6 位码**；
  - 对话顶栏自动展示 **4 位 Emoji 安全核对码（SAS）**（如 `🐻🐢🍪🍑`），两端核对一致即可数学保证零中间人；
  - 所有文字、文件名、令牌和文件数据均按 **AES-256-GCM** 分块加密传输；公网中转服只按加盐哈希 `pin_tag` 路由且支持原生 TLS。
- **公网网页快传版（WebRTC P2P 直连 + 跨网服务器中转，零客户端安装）**：
  - 部署单文件 [server/web_p2p.py](server/web_p2p.py)（纯 Python 标准库，零依赖），**任意两台设备（iPhone / 安卓 / Meta Quest / Mac / Windows）打开同一个网页、输入对方 6 位验证码即可互联**；
  - 同局域网优先走 **WebRTC DataChannel（DTLS 端到端加密，0 服务器大文件流量）**；
  - 脱离局域网（4G/5G、异地跨网、对称型 NAT）时支持**自动降级或一键切换「服务器中转模式」**，走 4 MB 分片流式上传与支持 `Range` 断点续传的流式下载，临时缓存到期或断线自动清理。
- **双模式零依赖二维码（一扫即连）**：
  - Windows 端与 Android 端均内置零依赖 ISO/IEC 18004 二维码生成器，提供两张独立二维码：**「局域网/热点直连码」**（通过 URL `#pin=` 本地读取自动完成 SPAKE2 零明文登录，不经网络发送 PIN）与 **「P2P 信令服务码」**（提前保存你的 `web_p2p.py` 地址永久记忆，随时一键展示）；
  - `server/web_p2p.py` 网页内同样自带 **「扫码直连」** 二维码（`#pair=`），两台 iPhone / 安卓相机互扫即刻触发 WebRTC 内网 P2P 直连。
- **Windows & Android 双端内置网页端（无公网服务器也能直连苹果）**：
  - Windows 端与 Android 端启动后均自动开启端口 `53533`，**iPhone / iPad / Mac 同一 WiFi 下（甚至连上安卓手机热点，完全离线！）** Safari 访问 `http://<电脑或安卓IP>:53533` 输 6 位码即可通过纯 JS SPAKE2 零明文验证并实时双向互传。
- **逐对 6 位验证码加好友 + 微信式多独立对话窗口 + 随时删消息**：
  - Windows 端与 Android 端每次启动各自生成 6 位随机验证码；
  - 每个已验证好友拥有独立对话窗口与未读消息红点，互不串台；三端均支持**单条删除**（含可选删除本地文件）与**一键清空当前对话**。
- **局域网直连优先（兼容 Clash TUN）+ 可选公网中转**：
  - Windows 端自动跳过 Clash TUN 虚拟网段（`198.18.0.0/15`）并在局域网直连时显式绑定物理网卡；
  - 附带 [windows/flclash_lanfast_override.js](windows/flclash_lanfast_override.js) 一键在 FlClash 中排除 LanFast 与局域网段；
  - 可选部署 [server/relay_server.py](server/relay_server.py) 实现跨公网 5G / 异地互传。

---

## 快速使用

### 1. Windows 电脑端（带完整可视化桌面界面）

- **启动界面**：直接双击 [windows/run.bat](windows/run.bat)，或在终端运行：
  ```powershell
  python windows\main.py
  ```
- **依赖**：Python 3.8+，安装依赖：
  ```powershell
  pip install -r windows\requirements.txt
  ```
- **放行局域网防火墙**：右键以管理员身份运行一次 [windows/allow_firewall.bat](windows/allow_firewall.bat)（仅放行同一局域网子网的 UDP `53530` / TCP `53531`，即使开启 Clash TUN 使网络被识别为公用网络也能正常互通）。

### 2. Android 手机端

- 直接从本仓库的 **Releases** 页面下载已签名的 `LanFast.apk`（仅约 81 KB）传到手机安装并打开。
- 手机不需开代理，连在和电脑同一个 WiFi 下，点击 **「＋ 输入对方 6 位验证码添加好友」**，输入电脑顶部显示的 6 位数字即可自动建立加密连接。
- 重新编译 APK：
  ```powershell
  powershell -ExecutionPolicy Bypass -File android\build.ps1
  ```

### 3. 苹果设备（iPhone / iPad / Mac）免安装网页端（连电脑或连安卓均可）

1. 确保苹果设备与 Windows 电脑或安卓手机连在同一个 WiFi（**出门在外也可以安卓开个人热点，iPhone 连热点**）；
2. 打开 Safari（或任意浏览器）访问电脑端或安卓首页顶部显示的网页地址：`http://<对方局域网IP>:53533`；
3. 输入对方顶部的 **6 位数字验证码** 即可通过纯 JS SPAKE2 零明文校验进入互传界面（发文字、选相册多张照片或大文件流式上传，实时接收对方推来的文字和文件下载卡片）。

### 4. FlClash（带 TUN 虚拟网卡）排除配置

如果你在电脑上常开 FlClash（特别是 **Global 全局模式 + TUN**）：
1. 打开 FlClash → 左侧 **「脚本」** → 新建脚本（命名为 `LanFast`）；
2. 将 [windows/flclash_lanfast_override.js](windows/flclash_lanfast_override.js) 的全部内容粘贴进去保存；
3. 在 **「配置」** 中点击当前配置右侧菜单 → **「覆写」→「脚本」** → 勾选 `LanFast`。

*(同时 LanFast 程序自身已自动过滤 `198.18.x.x` 并绑定物理网卡，同一路由器子网内开着 FlClash 也能直接高速局域网直连。)*

### 5. 可选：跨互联网中转部署（零明文 PIN 路由 + 可选 TLS）

```bash
# 基础启动
python3 server/relay_server.py --host 0.0.0.0 --port 53532 --key 你的自定义密钥
# 开启原生 TLS（客户端服务器地址填 tls://你的域名:53532）
python3 server/relay_server.py --host 0.0.0.0 --port 53532 --key 你的自定义密钥 --cert fullchain.pem --keyfile privkey.pem
```
两端填入服务器地址与密钥即可跨网按 6 位码加好友；中转服务器既看不到明文 6 位码，也无法解密隧道内的 SPAKE2 + AES-256-GCM 密文。

### 6. 公网网页快传版部署（WebRTC P2P 直连 + 跨网服务器中转）

在你的公网服务器上运行（仅需 Python 3.8+，零依赖）：

```bash
# 默认同时开启 WebRTC P2P + 跨网服务器中转（单文件上限 1024 MB，总缓存 4096 MB，30 分钟自动清理）
nohup python3 server/web_p2p.py --host 0.0.0.0 --port 53534 > web_p2p.log 2>&1 &

# 自定义中转配额（--max-file-mb 0 表示不限制单文件大小；--no-relay 可仅保留纯 P2P 信令）
python3 server/web_p2p.py --host 0.0.0.0 --port 53534 --max-file-mb 2048 --max-storage-mb 8192 --relay-ttl 1800
```

> **iPhone Safari 强烈建议开启 HTTPS**（否则 iOS Safari 可能限制 WebRTC 内网候选采集；中转模式仍可正常使用）。如果你有域名，用 **Caddy** 写 3 行 `Caddyfile` 即可自动免费签发 HTTPS 证书：
> ```caddy
> your-domain.com {
>     reverse_proxy 127.0.0.1:53534
> }
> ```
> 若使用 **Nginx** 反代，建议设置 `client_max_body_size 16m;`（单次分片为 4 MB）和 `proxy_buffering off;`。
> 或已有证书时直接传参启动：
> ```bash
> python3 server/web_p2p.py --host 0.0.0.0 --port 443 --cert fullchain.pem --key privkey.pem
> ```

部署后，任意两台 iPhone / 安卓 / Meta Quest / Mac / Windows 打开 `https://your-domain.com`，互相输入 **6 位验证码**（或扫码）即可建立独立对话窗口：
- **同局域网**：默认走 **WebRTC P2P 直连**（0 服务器流量、内网满速）；
- **脱离局域网（跨网/5G/异地）**：连接前勾选 **「脱离局域网：直接走服务器中转」**，或在对话顶栏点击 **「切中转」**（P2P 6 秒未通也会自动降级中转），即可直接通过服务器流式互传文字与大文件。
