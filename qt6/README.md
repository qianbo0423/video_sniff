# 网络嗅探器 Qt6 版

> **开发状态**　Video Sniff 目前功能尚不完善，正在持续更新中。

基于原 MFC 抓包程序重写的 Qt 6 Widgets 界面，核心抓包/解析与界面解耦。

界面截图见上级 [README](../README.zh-CN.md#从抓包到播放)。

## 环境

- Qt 6.8.2（MinGW 64-bit）：`C:\Qt\6.8.2\mingw_64`
- MinGW 13.1：`C:\Qt\Tools\mingw1310_64`
- 从 [Npcap 官网](https://npcap.com/#download) 下载 SDK，将 Include 目录放在仓库根目录，使 Include/pcap.h 可用。另需确保 Npcap（WinPcap API 兼容模式）已安装，系统 `wpcap.dll` 可用
- Windows 抓取方式可在界面切换：Npcap（默认）、pktmon（Windows 自带 Packet Monitor 实时流 SDK，需管理员；`127.0.0.1` 回环请用 Npcap 回环适配器或 WinDivert）、WinDivert（需把 `WinDivert.dll` / `WinDivert64.sys` 放到 exe 同目录，可从 `wddivert-sdk/WinDivert-2.2.2-A/x64/` 复制）
- 可选播放器：安装 64 位 VLC（3.x，含 `libvlc.dll`）时 RTP 媒体流在程序内嵌窗口播放；未安装 VLC 时自动调用外部 VLC / ffplay / mpv
- `app.manifest` 声明了管理员权限，启动时 Windows 会自动弹出 UAC 提权确认

## 编译

```powershell
$env:Path = 'C:\Qt\6.8.2\mingw_64\bin;C:\Qt\Tools\mingw1310_64\bin;' + $env:Path
New-Item -ItemType Directory -Force qt6/build | Out-Null
Set-Location qt6/build
qmake ..\sniff_qt6.pro -spec win32-g++
mingw32-make -j8
```

生成：`H:\sniff\qt6\bin\sniff_qt6.exe`。首次部署或 Qt 更新后执行精简部署（只保留程序实际使用的 DLL 与插件，约 28 MB）：

```powershell
windeployqt --release --no-translations --no-quick-import --no-system-d3d-compiler --no-system-dxc-compiler --no-opengl-sw --no-network --no-svg --skip-plugin-types tls,networkinformation,generic,styles,iconengines --exclude-plugins qgif,qjpeg,qsvg H:\sniff\qt6\bin\sniff_qt6.exe
```

### Linux（Ubuntu / Debian）

依赖：Qt 6 Base（Widgets）、libpcap 开发包、C++ 编译器。

```bash
sudo apt update
sudo apt install -y build-essential qt6-base-dev libqt6opengl6-dev qt6-l10n-tools qt6-image-formats-plugins libqt6sql6-sqlite libpcap-dev

cd /path/to/video_sniff/qt6
mkdir -p build-linux
cd build-linux
/usr/lib/qt6/bin/qmake ../sniff_qt6.pro
make -j$(nproc)
```

Windows 专用的 `../Include`、`app.rc` 只在 `win32` 条件下使用；Linux 下 `sniff_qt6.pro` 自动改为链接系统 `-lpcap`，图标使用 `mcf6.png`。

运行抓包需要 root 权限或 `CAP_NET_RAW`/`CAP_NET_ADMIN` 能力：

```bash
sudo setcap cap_net_raw,cap_net_admin+eip bin/sniff_qt6
./bin/sniff_qt6
```

如果界面中文显示为方块，请安装中文字体，例如 `sudo apt install -y fonts-noto-cjk`。抓包文件写入 `bin/SavedData/`，运行用户需要对该目录有写权限。

## 打包发行版

```powershell
powershell -ExecutionPolicy Bypass -File package.ps1 -Version 1.1.0
```

生成 `../dist/sniff_qt6-1.1.0-win64.zip`（精简部署）。Linux 下使用 `./package-linux.sh 1.1.0` 生成 `../dist/sniff_qt6-1.1.0-linux-x86_64.tar.gz`。

## 目录

- `src/main.cpp`：程序入口、Fusion 风格与字体设置
- `src/mainwindow.{h,cpp}`：主窗口、设备选择、抓包控制、打开/保存、样式
- `src/packetcore.{h,cpp}`：独立的数据包解析核心（以太网/VLAN/ARP/IPv4/IPv6/TCP/UDP/ICMP）与应用层协议分派
- `src/protocols.h`、`src/protocols_util.cpp`：应用层解析公共工具（HTTP/RTSP/SIP 文本头、SDP）
- `src/rtpproto.cpp`：RTP / RTCP 解析（SR/RR/SDES/BYE/APP/RTPFB/PSFB/XR，NACK/PLI/FIR/REMB 等反馈）
- `src/signaling.cpp`：RTSP / SIP / HTTP 解析与 SDP 媒体/编解码信息提取、TCP 分段续传
- `src/onvif.cpp`：ONVIF SOAP/XML 与 WS-Discovery（Port 3702）解析
- `src/dlna.cpp`：DLNA / UPnP / SSDP（UDP 1900）、设备描述 XML、SOAP 控制与 DIDL-Lite 解析
- `src/tlsproto.cpp`：HTTPS / TLS 记录与握手解析（版本、SNI、ALPN、密码套件、Alert、Application Data 与续传）
- `src/snmp.cpp`：SNMP v1 / v2c / v3 严格 BER 解析（团体名、USM、PDU、变量绑定、MIB OID 名称）
- `src/packetmodel.{h,cpp}`：`QAbstractTableModel` 数据包表格模型（卡片过滤、会话过滤）
- `src/mediastream.{h,cpp}`：RTP 媒体流聚合、编码识别（PS / H.264 / H.265 / AAC）与导出
- `src/mediaplayer.{h,cpp}`：RTP 媒体流播放（优先动态加载本机 VLC `libvlc.dll` 内嵌播放，支持暂停/进度/音量；未安装 VLC 时回退到外部 VLC / ffplay / mpv）
- `src/followstream.{h,cpp}`：TCP/UDP 会话追踪（TCP 序列号重组与冲突回退、TLS 握手摘要、文本 / 十六进制渲染）
- `src/followdialog.{h,cpp}`：追踪流对话框（方向筛选、显示模式、复制与保存）
- `src/captureworker.{h,cpp}`：抓包线程，支持 Npcap / pktmon / WinDivert 三种后端（均实时写标准 `.pcap`）
- `src/pktmonsdk.h`：Windows Packet Monitor 实时流 API（`PktMonApi.dll`）的最小 ABI 声明与动态加载封装
- `bin/`：可执行文件与 windeployqt 运行库
- `bin/SavedData/`：抓包输出目录

## 功能

- 网卡枚举与刷新
- 抓取方式可切换：
  - **Npcap**：`pcap_next_ex` 实时抓包并写标准 `.pcap`，使用 BPF 过滤
  - **pktmon**：通过 `PktMonApi.dll`（Windows 自带）实时流 SDK 抓包（需管理员），边抓边写入 `.pcap`、实时 BPF 过滤并刷新列表；`nics` 抓所有网卡（自动解封装 WiFi 802.11 数据帧为以太网），`all` 抓所有组件并对跨组件重复包去重；不包含 `127.0.0.1` 本机回环
  - **WinDivert**：动态加载 `WinDivert.dll` 做 NETWORK 层嗅探（补伪以太网头写 `.pcap`，支持 `127.0.0.1` 回环），使用 WinDivert 过滤语法（如 `tcp.DstPort == 554`、`udp`、`loopback`）
- 各抓取方式的设备/范围选择与过滤框提示会随切换自动更新，并记住上次选择
- 启动时通过 `app.manifest` 请求管理员权限，Windows 弹出 UAC 提权确认
- 支持以太网及回环网卡（Npcap Loopback Adapter / `DLT_NULL` / `DLT_LOOP`）链路层封装，可抓取 `127.0.0.1` 本机回环流量
- BPF 过滤规则（如 `tcp port 443`、`udp`、`host 192.168.1.1`），在过滤框按 Enter 直接开始
- 抓包文件统一保存为 `.pcap`，兼容打开 `.pcap`/`.pcapng`/`.cap`，支持停止后另存
- 数据包列表：十六进制风格的深色主题，按协议着色
- 协议详情树 + 十六进制/ASCII 视图
- 实时统计卡片（8 列网格）：TCP/UDP/HTTP/HTTPS/RTP/RTCP/RTSP/SIP/ONVIF/DLNA/SNMP/ICMP/ICMPv6/ARP/IPv4/IPv6/其他/总计；点击卡片可按该协议/类型对表格做显示过滤（TCP/UDP 包含承载的 HTTP/HTTPS/RTP/RTCP/RTSP/SIP/ONVIF/DLNA/SNMP 等），再次点击当前卡片或点击“总计”取消，状态栏显示 `可见 / 总计`；过滤只影响显示，不影响抓包与 `.pcap` 写入
- 数据包列表右键菜单：“追踪流（整个会话）…”（TCP/UDP 双向会话重组，HTTP/HTTPS/RTSP/DLNA/SIP/ONVIF/SNMP/RTP 等识别，TLS 握手摘要与文本/十六进制视图）、“查看此会话全部数据包”（同一会话双向 TCP/UDP 五元组或 ICMP/ARP 等主机对）、“取消会话过滤”、“恢复显示全部”；会话过滤可与卡片协议过滤叠加
- **媒体流识别、播放与导出**：点击工具栏“媒体流”，按 SSRC + 流向聚合 RTP 流，自动识别编码，选中流后点击“播放选中流”（或双击该行）即可直接播放，也可导出：
  - PS over RTP（GB28181 常见）→ `.ps`
  - H.264（RFC 6184：单 NAL / STAP-A / FU-A）→ Annex-B `.h264`
  - H.265（RFC 7798：单 NAL / AP / FU）→ Annex-B `.h265`
  - AAC（RFC 3640 AU-headers / ADTS / LOAS）→ `.aac`（ADTS 封装）
  - 播放：临时导出到系统临时目录 `sniff_qt6_play/` 后播放；检测到本机 VLC（`libvlc.dll`）时使用内置播放器（画面嵌入程序窗口，支持暂停/继续、停止、进度拖动、音量调节），否则自动调用外部 VLC / ffplay / mpv；外部播放器结束后临时文件保留 12 小时以便重播，内嵌播放关闭后自动删除
  - 识别顺序：优先参考 RTSP/SIP/HTTP 中的 SDP `a=rtpmap`，无 SDP 时根据 RTP 负载启发式打分；界面展示识别依据（`SDP` / `RTP负载` / `SDP+负载`）
- 安防视频常用协议解析：
  - **RTP**：UDP 动态端口启发式识别 + 按流记忆（`ParseState`）；解析 V/P/X/CC/M/PT、序列号、时间戳、SSRC、CSRC、扩展头、填充、负载类型；也支持 RTSP TCP 交错（`$`）封装的 RTP
  - **RTCP**：识别复合 RTCP 链；解析 SR/RR 报告块（丢包率、累计丢包、抖动、LSR/DLSR）、SDES（CNAME 等）、BYE、APP、RTPFB（NACK/REMB）、PSFB（PLI/SLI/RPSI/FIR）、XR
  - **RTSP**：TCP 554/8554 及文本行识别（OPTIONS/DESCRIBE/SETUP/PLAY/… 与 `RTSP/1.0` 应答），展示 CSeq/Session/Transport/RTP-Info 等，并解析 SDP
  - **SIP**：UDP/TCP 5060/5061 及 `SIP/2.0` 文本识别，展示请求/应答行、Via/From/To/Call-ID/CSeq/Contact/鉴权头等，并解析 SDP（端口 15060 等媒体协商）
  - **ONVIF**：识别 HTTP/SOAP XML（`onvif.org`、`/onvif/`、`SOAPAction`）与 UDP 3702 WS-Discovery（Probe/ProbeMatches/Resolve/Hello/Bye），提取 SOAP 操作、MessageID、Address/XAddrs/Types/Scopes/Fault 并展示格式化 XML
  - **DLNA / UPnP**：识别 UDP 1900 SSDP（M-SEARCH/NOTIFY/200 OK）、设备描述 XML（deviceType/friendlyName/manufacturer/modelName/serviceType/controlURL）、SOAP 控制动作（AVTransport/RenderingControl 等）与 DIDL-Lite 媒体条目（dc:title、res、protocolInfo），展示格式化 XML
  - **HTTPS / TLS**：识别 443/8443/9443 端口 TLS 记录及任意端口 TLS 握手；解析 TLS 版本、SNI、ALPN、Client/ServerHello、协商密码套件、Alert 与加密 Application Data；区分 HTTPS 与普通 TLS，支持 TCP 分段 TLS 记录续传（应用数据保持密文，可切十六进制查看原始字节）
  - **SNMP**：严格 BER 校验识别 UDP/TCP SNMPv1 / v2c / v3；解析团体名、request-id、error-status/index、PDU 类型（Get/GetNext/GetBulk/Set/Response/Trap/Inform/Report）、v1 Trap 字段与 USM 信息；解码变量绑定值（INTEGER/OCTET STRING/OID/IpAddress/Counter32/Gauge32/TimeTicks/Counter64 等）并标注常见 MIB OID 名称
  - HTTP 不再仅限 80 端口，可解析任意端口的 `HTTP/1.x` 文本
  - TCP 流会记住已识别的 RTSP/SIP/ONVIF/DLNA/HTTPS(TLS)/SNMP 连接，后续分段以“续传”展示（不改变原始报文与 `.pcap` 写入）
- 抓包线程与 UI 解耦，批量刷新；关闭窗口时安全停止并落盘
