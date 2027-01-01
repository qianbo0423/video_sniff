# Video Sniff

[English](README.md) | **简体中文**

> **开发状态**　Video Sniff 目前功能尚不完善，正在持续更新中。

**用一句中文或英文指令抓取摄像头的视频包，双击识别出的媒体流就能直接回放。**

## 2027-01-01 更新（未发布）

- **修复 Windows 下 H.265 播放失败的问题**：DX11 播放器根据 Media Foundation 解码器的输出标志分配视频采样，支持由解码器提供输出采样，修正可能导致 `0x80070057`（参数无效）的调用方式。输出格式变化后重新查询采样要求，失败信息增加输出标志及采样分配方式，便于定位问题。
- **验证状态**：Windows 构建通过；实际抓包播放复测待完成。

## 1.1.0 更新

[下载 Windows x64 便携包](https://github.com/qianbo0423/video_sniff/releases/tag/v1.1.0)。完整解压后启动 `sniff_qt6.exe`，也可以直接打开 PCAP 或 PCAPNG 文件离线分析。

- **RCA → RTP** 按流显示抖动、估算帧率、疑似丢包、乱序和重复包。双击最近 100 个包中的任意一条即可定位。时钟或帧边界未知时，部分指标无法计算。抓包遗漏也会产生序号缺口。
- **RCA → TCP** 聚合重复 SYN、重复 ACK 和疑似重传。展开事件可查看报文和关联证据。
- **3D 网络全景** 支持导入 JSON 资产清单，查看品牌、IP 和实际通信。虚线仅表示逻辑分组。
- **流量归档** 支持分段保存和检索 PCAP。**安全中心** 根据已抓取的流量进行被动分析。
- **AI 助手** 可在状态栏隐藏或恢复，程序会记住显示状态和语言。离线命令无需 Ollama。
- **多窗口与英文界面** 安全中心和流量取证可与抓包窗口并排使用。补充了协议详情、收发方向、本机进程、AI 助手、RCA 和安全中心的英文翻译。

## 核心功能

- **自然语言抓包**。输入 `抓摄像头 192.168.1.4 的视频` 即可指定摄像头，无需手写 BPF 规则。指令在本地解析。
- **双击直接播放，无需先导出**。程序自动识别 RTP 媒体流，双击即可播放 H.264 或 H.265 视频。需要保存时，可选中一条或多条流，导出为 PS、H.264、H.265 或 AAC 文件。
- **离线分析**。打开已有的 PCAP 或 PCAPNG 文件，查看协议详情、追踪会话并回放视频。
- **安全中心**。查看当前抓包的通信 IP、收发流量和最近 60 秒的趋势。实时和离线分析均使用全部已抓到的包，不受列表筛选影响。
- **AI 助手接入**。通过 [MCP Server](mcp/README.md) 让 AI 助手分析抓包文件或发起实时抓包。

支持 Windows 和 Linux。

在工具栏的语言下拉框中选择 **简体中文** 或 **English**，界面立即切换。下次启动时会保留你的选择。

## 多窗口工作

「安全中心」和「流量取证」可以与抓包主窗口并排显示或移到其他屏幕。再次点击入口会唤起已有窗口。「返回抓包」只切换焦点，关闭主窗口会退出整个应用。各窗口分别记住大小和位置。

主窗口切换抓包文件或开始新抓包后，安全中心会更新当前分析。双击事件可在主窗口定位，安全中心继续显示。普通抓包期间可查询取证记录，回看文件前需先停止普通抓包。

## 全流量取证

1. 在主界面选择 **Npcap** 和已获授权的网卡，打开 **流量取证**。仅查询历史数据时无需选择网卡。录制期间切换主窗口网卡会在下次录制时生效。
2. 设置分片、配额和保留期限，点击 **开始录制**。取证单独读取该网卡可见的所有报文，不继承主界面的 BPF、自然语言或排除规则。关闭取证窗口会停止录制并封存最后一片。普通抓包不会自动归档。
3. 按本地时间、IP、端口和传输协议查询已封存的分片。结果按每片内的双向五元组汇总。时间条件按首次和末次时间与查询窗口重叠匹配，计数涵盖该行的整个片内会话。跨片的会话会分行显示。
4. 选中任意行可锁定整片，避免被自动清理。停止录制后可以校验 SHA-256、导出整个 PCAP 到库外或双击回看。TCP、UDP 会自动按所选会话筛选，点击「显示全部」可查看整片。**导出整片也包含其他会话**。

默认每片 32 MiB、300 秒或 25,000 包，任一达到就封存。默认配额 4 GiB、保留 7 天。开新片前预留整片空间，先清理过期和最旧的未锁定分片。锁定分片占满配额时停止录制。配额只计算受管理的 PCAP 文件，SQLite、未恢复的残片和导出副本另占空间。停止录制期间不会定时清理。

库位于当前用户本地应用数据目录下的 `Forensics`，具体路径显示在窗口底部。下次打开时会尝试恢复结构完整的中断分片，重新计算摘要并锁定，来源标为 `Recovered`。不完整文件保留原样。操作记录可查看最近 300 条。锁定仅阻止程序轮转，摘要和日志都在本机，不能证明文件在首次计算摘要前的完整性。原始报文可能含敏感信息，请限制存储和导出目录的访问权限。

## 查看安全事件

安全中心按来源 IP 汇总成功解析的明文 HTTP 消息，以及同一来源在一个自然秒内达到 100 个 ICMP 或 ICMPv6 包的情况。高频事件每秒最多记一次。这些提示需要结合实际业务核对，不能据此判定发生了攻击。

双击事件可按该 IP 筛选双向通信并定位到最近的触发包。双击资产可定位到该 IP 最近的包。点击「显示全部」清除显示筛选。只想退出时，点击「返回抓包」保留原筛选。分析在本地进行，不发送探测请求。


## 从抓包到播放

**Windows 用户**使用 Npcap 实时抓包前，请先[下载并安装 Npcap](https://npcap.com/#download)。选择 **Npcap Installer**，安装时勾选 **WinPcap API-compatible Mode**。运行程序无需下载 SDK。

1. **抓取视频**。选择网卡，输入 `抓摄像头 192.168.1.4 的视频`（替换为实际 IP），按 Enter 开始抓包，再打开摄像头预览。已有抓包文件可直接打开，跳到下一步。
2. **找到视频流**。点击工具栏的 **媒体流**，在列表中找到目标摄像头的 H.264 或 H.265 视频流。

   ![媒体流列表中选中的 RTP 视频流](pic/media.png)

3. **直接播放**。双击该行，或选中后点击 **播放选中流**。

   ![在播放器中回放选中的 RTP 视频流](pic/play.png)

如果列表里没有视频流，请检查是否抓到了 RTP 媒体包。只抓 TCP 554 端口可能遗漏通过 UDP 传输的视频。

## 用自然语言抓包

选择网卡，在过滤框中输入中文或英文指令，按 **Enter** 开始抓包。请把示例地址换成设备的实际 IP。

| 想查看的流量 | 中文指令 | 英文指令 |
| --- | --- | --- |
| 指定摄像头的视频 | `抓摄像头 192.168.1.4 的视频` | `Capture video from camera 192.168.1.4` |
| RTSP 会话 | `抓 RTSP` | `capture RTSP` |
| RTSP 信令 | `只看 RTSP 信令` | `show RTSP signaling` |
| 指定端口 | `抓端口 8080` | `capture traffic on port 8080` |
| 排除广播和组播 | `排除广播和组播` | `exclude broadcast and multicast` |

英文请用简短指令，以 `capture`、`collect`、`show`、`display`、`filter`、`exclude` 或 `ignore` 开头。部分条件仅筛选列表，抓包文件仍保留候选流量。

英文意图识别使用 [v3 双语权重](models/sniffnl_v3.bin)，中文沿用 [v2 权重](models/sniffnl_v2.bin)。两者均在构建时嵌入，无需联网或 API 密钥。RTSP 会话等结构化指令复用协议规则。参见[推理代码](qt6/src/nlengine/inference.cpp)和[过滤条件生成器](qt6/src/nlengine/compiler.cpp)。

过滤框也接受标准 BPF，例如 `host 192.168.1.4`。Windows 下使用自然语言指令请选择 Npcap 或 pktmon，WinDivert 仅接受其原生过滤语法。

> 详细构建与环境说明见 [`qt6/README.md`](qt6/README.md)。

## 功能特性

### 抓包后直接播放视频

- 支持从本次抓包或已有 PCAP 文件中识别并播放 RTP 视频流，无需手动导出。
- Windows 使用 Media Foundation 和 DirectX 11 播放 H.264 / H.265。Linux 需安装 VLC、ffplay 或 mpv。

### 抓包与基础分析

- 自动枚举本机网卡，支持刷新设备列表
- 支持以太网与回环网卡（Npcap Loopback Adapter / `DLT_NULL` / `DLT_LOOP`）链路层解析，可直接抓取 `127.0.0.1` 本机 RTSP/RTP 等流量
- 支持 BPF 抓包过滤（如 `tcp port 443`、`udp`、`host 192.168.1.1`），过滤框按 Enter 直接开始抓包
- 数据包列表采用深色主题，按协议着色，支持十六进制风格展示
- 右侧协议详情树 + 十六进制 / ASCII 原始报文视图
- 抓包线程与 UI 线程分离，批量刷新表格，高流量下保持界面响应
- 关闭窗口时安全停止抓包并落盘

### 抓包文件

- 新抓包文件默认保存为 **`.pcap`**（标准 libpcap 格式），Wireshark、tcpdump、tshark 等可直接打开
- 支持打开 `.pcap`、`.pcapng`、`.cap` 抓包文件
- 支持停止抓包后另存为指定路径

### 统计卡片与显示过滤

- 底部统计卡片（8 列网格，3 行）：
  `TCP / UDP / HTTP / HTTPS / RTP / RTCP / RTSP / SIP / ONVIF / DLNA / SNMP / ICMP / ICMPv6 / ARP / IPv4 / IPv6 / 其他 / 总计`
- 点击任意协议卡片，表格立即只显示对应类别；再次点击或点击“总计”取消过滤
- TCP / UDP 卡片按传输层语义过滤，包含其承载的 HTTP、HTTPS/TLS、RTSP、SIP、RTP、RTCP、ONVIF、DLNA、SNMP 等上层协议
- 状态栏实时显示 `可见 / 总计`
- 过滤只作用于显示层，不影响抓包过程、统计计数及 `.pcap` 文件内容

### 会话过滤

- 在数据包列表右键点击任意数据包：
  - **查看此会话全部数据包**：TCP/UDP 按双向五元组匹配；ICMP、ARP 等按协议与主机对匹配
  - **取消会话过滤**
  - **恢复显示全部**
- 会话过滤可与统计卡片协议过滤叠加，状态栏同时显示两者条件

### 追踪流（Follow Stream）

- 在数据包列表右键单击任意 TCP / UDP 数据包，选择 **追踪流（整个会话）…**，像 Wireshark 的 Follow TCP/UDP Stream 一样查看整个双向会话负载
- TCP 按序列号重组：去重重传 / 重叠字节、按序列号排序并提示缺口；遇到序列号冲突（合成抓包或同五元组重建连接）时自动回退到捕获顺序，避免丢失后续消息
- UDP 按捕获顺序合并双向数据报；自动关联 SSDP M-SEARCH（发往组播）与其单播响应，DLNA / ONVIF WS-Discovery 也能看到完整问答
- 协议自动提示：HTTP / HTTPS (TLS) / TLS / RTSP / DLNA / SIP / ONVIF / SNMP / RTP / RTCP 等
- 文本模式优先按 UTF-8 解码并保留中文与 CR/LF/TAB，二进制负载按 ASCII 可打印字符展示；支持切换十六进制视图
- HTTPS / TLS 不解密应用数据：自动提取 TLS 版本、SNI、ALPN、协商 cipher suite 等握手摘要，并按 TLS record 展示握手 / 密文 Application Data / Alert 等；切换到“十六进制”可查看原始 TLS 字节
- 支持按方向筛选（全部 / A→B 发起方→响应方 / B→A 响应方→发起方）、复制、保存为文本文件；超出显示上限时提示截断（文本 16 MB / 十六进制 4 MB）

### 支持的协议

| 层级 | 协议 | 说明 |
|---|---|---|
| 链路 / 网络 | 以太网、VLAN、ARP、IPv4、IPv6 | 基础帧结构与地址信息 |
| 传输 | TCP、UDP、ICMP、ICMPv6 | 端口、标志、序列号、校验和等 |
| 文本信令 | HTTP | 任意端口 `HTTP/1.x` 文本识别与头部展示 |
| 加密信令 | HTTPS / TLS | 443/8443/9443 及任意端口 TLS 握手识别；解析 TLS 版本、SNI、ALPN、密码套件，区分握手 / Alert / 加密 Application Data，支持 TCP 分段 TLS 记录续传；应用数据保持密文，可切到十六进制查看原始字节 |
| 视频监控 | RTSP | 554/8554 及文本识别；展示 OPTIONS/DESCRIBE/SETUP/PLAY 与应答、CSeq/Session/Transport/RTP-Info，解析 SDP |
| 视频监控 | SIP | UDP/TCP 5060/5061 及 `SIP/2.0` 识别；展示请求/应答行、Via/From/To/Call-ID/CSeq/Contact/鉴权头，解析 SDP |
| 视频监控 | ONVIF | HTTP/SOAP XML（`onvif.org`）与 UDP 3702 WS-Discovery（Probe/ProbeMatches/Resolve/Hello/Bye），展示格式化 XML |
| 多媒体互联 | DLNA / UPnP | UDP 1900 SSDP（M-SEARCH/NOTIFY/200 OK）、设备描述 XML（deviceType/friendlyName/manufacturer/modelName/serviceType/controlURL）、SOAP 动作（AVTransport/RenderingControl 等）、DIDL-Lite（dc:title/res/protocolInfo），展示格式化 XML |
| 网络管理 | SNMP | UDP/TCP 严格 BER 识别 SNMPv1 / v2c / v3；解析团体名、PDU 类型（Get/GetNext/GetBulk/Set/Response/Trap/Inform/Report）、request-id、error-status/error-index、Trap enterprise/agent-addr/generic/specific/timestamp；解码变量绑定（INTEGER/OCTET STRING/OID/IpAddress/Counter32/Gauge32/TimeTicks/Counter64/NoSuch*/EndOfMibView 等）并标注常见 MIB OID 名称（sysDescr、sysName、sysUpTime、ifDescr、ifOperStatus、ifInOctets 等） |
| 媒体传输 | RTP | UDP 动态端口启发式识别 + 流记忆；解析版本、填充、扩展、CSRC、标记、负载类型、序列号、时间戳、SSRC；支持 RTSP TCP 交错（`$`）封装 |
| 媒体控制 | RTCP | 复合 RTCP 链；SR/RR 报告块（丢包率、累计丢包、抖动、LSR/DLSR）、SDES、BYE、APP、RTPFB（NACK/REMB）、PSFB（PLI/SLI/RPSI/FIR）、XR |

TCP 流会记忆已识别的 RTSP / SIP / ONVIF / DLNA / HTTPS(TLS) / SNMP 连接，后续分段以“续传”展示，避免一条消息被拆成难以理解的碎片。

### RTP 媒体流识别、播放与导出

抓包后或打开已有抓包文件后，点击 **媒体流**，双击已识别的流，或选中一行点击 **播放选中流**。一次播放一条，无需手动导出。

- Windows 下 H.264 / H.265 使用 Media Foundation 解码和 DirectX 11 渲染。
- Linux 下请先安装 VLC、ffplay 或 mpv。若画面不完整，可重新抓取包含关键帧的片段。

点击工具栏 **“媒体流”** 按钮，程序会按 `传输协议 + 五元组 + SSRC` 聚合 RTP 流，自动识别编码并支持多选导出：

| 编码 | 识别内容 | 导出格式 |
|---|---|---|
| PS over RTP | MPEG-2 PS 起始码（`00 00 01 BA/BB/BC/BD/BE/BF`），GB28181 常见 | `.ps` 原始 PS 流 |
| H.264 | RFC 6184：单 NAL / STAP-A / FU-A | Annex-B `.h264` |
| H.265 | RFC 7798：单 NAL / AP / FU | Annex-B `.h265` |
| AAC | RFC 3640 AU-headers / ADTS / LOAS | `.aac`（RFC 3640 转 ADTS 封装） |

识别策略：

1. 优先读取 RTSP / SIP / HTTP 中 SDP 的 `a=rtpmap` 信息（依据显示为 `SDP` 或 `SDP+负载`）
2. 没有 SDP 时，根据 RTP 负载特征进行启发式打分（依据显示为 `RTP负载`）
3. 每条流在媒体流对话框中展示：传输协议、源/目的地址、SSRC、PT、识别编码、识别依据、包数、负载字节

导出说明：

- H.264 / H.265 导出为 Annex-B 裸流，可被 VLC、ffplay 等播放器直接播放
- 丢包、乱序可能导致帧不完整，导出文件仍可播放但可能出现花屏
- PS over RTP 目前导出完整 `.ps` 流，尚未在导出时进一步拆分为独立视频/音频裸流
- SRTP 加密流及私有封装无法还原
- 旁路抓包需要抓包点能够看到目标流量（交换机镜像口、网关、网络 TAP 或终端本机）

### MCP Server（大模型工具调用）

- 提供 `mcp/server.py`（stdio MCP server），把核心解析能力包装成 6 个 MCP 工具：网卡列表、解析 pcap、协议统计、会话列表、追踪流、实时抓包
- 底层是复用同一解析引擎的命令行工具 `sniffcli.exe`（`qt6/sniffcli.pro`），各子命令输出 JSON，也可独立使用
- 例如，可以让助手“按字节数列出这个 pcap 中的会话，追踪流量最大的 TCP 会话”。构建与配置见 [`mcp/README.md`](mcp/README.md)

### wdcli（WinDivert 扩展工具，可选）

- 独立的 [`wdcli`](wdcli/README.md)：基于 WinDivert 驱动的抓包 / 弱网模拟工具，与 GUI、sniffcli 完全解耦，通过 pcapng 文件互通
- 特色能力：无需回环适配器直接抓 `127.0.0.1`、按进程（PID/进程名）标注数据包、对匹配流量做丢包 / 延迟 / 重复模拟
- 适合目标机器没装 Npcap Loopback Adapter、或需要测试设备拉流健壮性的场景

## 目录结构

```text
.
├── Include/                # Windows Npcap SDK 头文件
├── models/                 # 内置自然语言过滤模型
├── qt6/                    # Qt 6 版源码与工程
│   ├── src/
│   │   ├── main.cpp
│   │   ├── mainwindow.{h,cpp}
│   │   ├── packetcore.{h,cpp}
│   │   ├── packetmodel.{h,cpp}
│   │   ├── captureworker.{h,cpp}
│   │   ├── protocols.h
│   │   ├── protocols_util.cpp
│   │   ├── rtpproto.cpp
│   │   ├── signaling.cpp
│   │   ├── onvif.cpp
│   │   ├── dlna.cpp
│   │   ├── tlsproto.cpp         # HTTPS / TLS 记录与握手解析
│   │   ├── snmp.cpp             # SNMP v1 / v2c / v3 BER 解析
│   │   ├── mediastream.{h,cpp}
│   │   ├── followstream.{h,cpp}   # 会话流重组、TLS 摘要与文本/十六进制渲染
│   │   └── followdialog.{h,cpp}   # 追踪流对话框
│   ├── bin/                # 可执行文件与运行库
│   ├── sniff_qt6.pro
│   └── README.md
├── 1.ico / 2.ico / 3.ico   # 早期图标资源
└── README.md
```

## 构建

### Windows

环境：

- Qt 6.8.2（MinGW 64-bit）：`C:\Qt\6.8.2\mingw_64`
- MinGW 13.1：`C:\Qt\Tools\mingw1310_64`
- 从 [Npcap 官网](https://npcap.com/#download) 下载 SDK，将 Include 目录放在仓库根目录，使 Include/pcap.h 可用。另需确保 Npcap（WinPcap API 兼容模式）已安装，系统 `wpcap.dll` 可用

```powershell
$env:Path = 'C:\Qt\6.8.2\mingw_64\bin;C:\Qt\Tools\mingw1310_64\bin;' + $env:Path
New-Item -ItemType Directory -Force qt6/build | Out-Null
Set-Location qt6/build
qmake ..\sniff_qt6.pro -spec win32-g++
mingw32-make -j8
```

生成：`qt6/bin/sniff_qt6.exe`。首次部署或 Qt 更新后执行精简部署（只保留程序实际使用的 DLL 与插件，约 28 MB）：

```powershell
windeployqt --release --no-translations --no-quick-import --no-system-d3d-compiler --no-system-dxc-compiler --no-opengl-sw --no-svg --skip-plugin-types tls,networkinformation,generic,styles,iconengines --exclude-plugins qgif,qjpeg,qsvg qt6\bin\sniff_qt6.exe
```

精简部署后保留的运行时文件：

- `Qt6Core.dll`、`Qt6Gui.dll`、`Qt6Widgets.dll`、`Qt6Network.dll`、`Qt6Sql.dll`、`sqldrivers/qsqlite.dll`
- `libgcc_s_seh-1.dll`、`libstdc++-6.dll`、`libwinpthread-1.dll`
- `platforms/qwindows.dll`、`imageformats/qico.dll`

说明：程序需要 `Qt6Network.dll` 和 `D3DCompiler_47.dll`。上述命令假定目标系统已提供后者，可省略 `dxcompiler.dll`（约 21 MB）、`Qt6Svg.dll` 及无关插件。若需要单文件/静态构建，需要使用 Qt 源码以 `-static` 自行编译 Qt 静态库，当前官方 MinGW 安装包仅提供动态库；且 Npcap 的 `wpcap.dll` 仍需在运行环境安装。

### Linux（Ubuntu / Debian）

```bash
sudo apt update
sudo apt install -y build-essential qt6-base-dev qt6-l10n-tools qt6-image-formats-plugins libqt6sql6-sqlite libpcap-dev

cd qt6
mkdir -p build-linux
cd build-linux
/usr/lib/qt6/bin/qmake ../sniff_qt6.pro
make -j$(nproc)
```

抓包需要 root 权限或 `CAP_NET_RAW` / `CAP_NET_ADMIN` 能力：

```bash
sudo setcap cap_net_raw,cap_net_admin+eip bin/sniff_qt6
./bin/sniff_qt6
```

如果界面中文显示为方块，请安装中文字体：`sudo apt install -y fonts-noto-cjk`。抓包文件写入 `bin/SavedData/`，运行用户需要对该目录具备写权限。

## 打包发行版

当前版本：`1.1.0`

Windows（先完成构建）：

```powershell
powershell -ExecutionPolicy Bypass -File qt6\package.ps1 -Version 1.1.0
```

生成 `dist/sniff_qt6-1.1.0-win64.zip`：精简动态部署。

Linux（先完成构建）：

```bash
chmod +x qt6/package-linux.sh
./qt6/package-linux.sh 1.1.0
```

生成 `dist/sniff_qt6-1.1.0-linux-x86_64.tar.gz`：使用系统 Qt 6 与 libpcap，压缩包体积很小。

说明：

- 打包脚本会自动复制可执行文件、精简后的依赖库/插件、README 与 `USAGE.txt` 使用说明
- 版本号需要同步修改：`qt6/sniff_qt6.pro`（`VERSION`）、`qt6/src/main.cpp`、`qt6/app.rc`，以及打包时传入的 `-Version` / 版本参数
- `dist/` 已加入 `.gitignore`，打包产物不进入 Git；发布时上传到 GitHub Releases 并关联版本 tag（如 `v1.1.0`）

## 典型使用场景

1. **ONVIF 设备接入排查**：过滤 `udp port 3702` 或点击 ONVIF 卡片，观察 WS-Discovery Probe/ProbeMatches 中的 XAddrs、Scopes、Types
2. **RTSP 取流失败分析**：查看 DESCRIBE/SETUP/PLAY 状态码、鉴权信息与 SDP 中的编码和媒体端口
3. **SIP / GB28181 联调**：通过 SIP 卡片定位 INVITE/REGISTER 与应答，查看 SDP 协商出的 IP、端口和编码
4. **DLNA / 投屏问题排查**：观察 SSDP 发现、设备描述中的设备名称/型号/控制地址，以及 AVTransport 控制动作与 DIDL-Lite 媒体地址
5. **HTTP / HTTPS / RTSP / DLNA 会话排障**：在数据包列表右键选择“追踪流（整个会话）…”，一次查看请求与响应完整内容；HTTPS 可先看 SNI / ALPN / 握手摘要，再切到十六进制查看原始 TLS 记录
6. **视频卡顿/花屏分析**：右键 RTP/RTCP 包查看整个会话，结合 RTCP SR/RR 丢包率、抖动、NACK/PLI/FIR 反馈，判断问题在发送端、网络还是接收端
7. **媒体流留存**：在“媒体流”中双击预览，再按需导出 PS / H.264 / H.265 / AAC 文件，用于离线播放与进一步分析

## 当前限制与后续规划

- 链路层解析以以太网封装为主
- 显示过滤目前支持协议卡片与会话过滤，尚不支持任意表达式组合
- RTP 导出暂未合成 MP4；后续可引入复用能力或 ffmpeg 支持
- 尚未支持 SRTP 解密与 Miracast / Wi-Fi Display 专用字段解析
- 后续规划：流量模拟器/回放器、更多视频监控与投屏协议、会话统计与导出、实时媒体流导出

## 开源地址

- Gitee：<https://gitee.com/guanzhi0319/video_sniff>

- GitHub：[qianbo0423/video_sniff](https://github.com/qianbo0423/video_sniff)
- 问题反馈：[GitHub Issues](https://github.com/qianbo0423/video_sniff/issues)

本项目采用 [MIT 许可证](LICENSE)。请仅在获授权的网络中使用，提交问题前请移除报文中的敏感信息。
