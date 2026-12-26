# Video Sniff

**English** | [简体中文](README.zh-CN.md)

**Capture IP camera traffic with a plain English or Chinese command, then double-click a detected stream to play the video.**

## Key features

- **Natural language capture.** Type `Capture video from camera 192.168.1.4` without writing a BPF filter. Commands are processed locally.
- **Double-click to play, no export required.** Video Sniff automatically detects RTP streams. Double-click a stream to play H.264 or H.265 video. To save a copy, select one or more streams and export them as PS, H.264, H.265 or AAC files.
- **Offline analysis.** Open PCAP or PCAPNG files to inspect protocol details, follow sessions and replay video.
- **AI integration.** Connect an AI assistant through the [MCP server](mcp/README.md) to analyze saved captures or start a live capture.

Available on Windows and Linux.

Choose **English** or **简体中文** from the list next to **Stop** (停止). The interface switches immediately and remembers your choice on the next launch.

## From capture to playback

**Windows users** who choose Npcap for live capture should [download and install Npcap](https://npcap.com/#download) first. Choose the **Npcap Installer** and enable **WinPcap API-compatible Mode** during setup. You do not need the SDK to run the app.

1. **Capture the video.** Select an interface, enter `Capture video from camera 192.168.1.4` with your camera’s IP address, and press Enter. Then open the camera preview in your camera client. If you already have a capture file, open it and skip to step 2.
2. **Find the stream.** Open **Media Streams** on the toolbar and locate the camera’s H.264 or H.265 stream.

   ![RTP video stream selected in the Media Streams list](pic/media.png)

3. **Play it.** Double-click the row or click **Play Selected Stream**.

   ![Playback of the selected RTP video stream](pic/play.png)

Windows uses Media Foundation and DirectX 11 for H.264 and H.265 playback. On Linux, install VLC, ffplay, or mpv.

## Capture filters

Select an interface, enter a command in the filter box, and press **Enter**. Replace the example address with your camera’s IP.

| Goal | English command |
| --- | --- |
| Focus on video from one camera | `Capture video from camera 192.168.1.4` |
| Capture an RTSP session | `capture RTSP` |
| Inspect RTSP signaling | `show RTSP signaling` |
| Filter by port | `capture traffic on port 8080` |
| Exclude broadcast and multicast | `exclude broadcast and multicast` |

Start with `capture`, `collect`, `show`, `display`, `filter`, `exclude`, or `ignore`. The parser supports short commands, not arbitrary English sentences. Some filters narrow the displayed list while the capture file retains additional packets. Use a BPF expression such as `host 192.168.1.4` to restrict capture at the interface.

### Offline models

The [inference engine](qt6/src/nlengine/inference.cpp) uses [v3](models/sniffnl_v3.bin) for English intent recognition and retains [v2](models/sniffnl_v2.bin) for Chinese. The [compiler](qt6/src/nlengine/compiler.cpp) also handles structured commands such as RTSP session scopes using protocol rules. Both models are embedded at build time. No API key or MCP service is required.

On Windows, use Npcap or pktmon for natural language. WinDivert requires its own filter syntax.

## Connect an AI assistant

The [Python MCP server](mcp/server.py) communicates over stdio and calls `sniffcli` for packet analysis. For example, ask your assistant to open a local PCAP, rank conversations by byte count, and follow the busiest TCP stream.

| Task | MCP tools |
| --- | --- |
| List interfaces and capture live traffic | `list_interfaces`, `capture_live` |
| Inspect packets and protocol statistics | `parse_pcap`, `pcap_stats` |
| List conversations and inspect payloads | `list_conversations`, `follow_stream` |

Build [sniffcli](qt6/sniffcli.pro), install the dependencies with `python -m pip install -r mcp/requirements.txt` from the repository root, then configure your MCP client to launch Python with the absolute path to `mcp/server.py`. Set `SNIFF_CLI` if the executable is outside the default Windows location (`qt6/bin/sniffcli.exe`). See the [client configuration example](mcp/README.md). Live capture requires interface permissions.

The desktop interface is primarily in Chinese. Control names in this guide are translated into English.

## Troubleshoot RTP playback

1. Open a capture file or select the network interface that carries the camera traffic. For a live capture, a BPF filter such as `host 192.168.1.10` limits traffic to one camera. Substitute its actual address.
2. Start playback on the camera client. Inspect the RTSP requests and responses to see which transport and ports the client negotiated. Filtering only on TCP port 554 can leave out media carried over UDP.
3. Right-click a packet and choose **Follow Stream** to read the conversation in both directions. Select individual packets to inspect decoded fields alongside the raw bytes.
4. Open **Media Streams** to find RTP streams grouped by network flow and SSRC. Compare RTP sequence gaps with loss and jitter reported in RTCP before drawing conclusions about playback issues.
5. If video starts with corrupted frames, try capturing a longer segment that includes a keyframe.

## Protocols and export formats

The analyzer supports ONVIF discovery, RTSP, SIP, GB28181 signaling, RTP and RTCP. Protocol filters and session views help separate simultaneous camera connections. New captures use standard PCAP files that you can also open in Wireshark.

| RTP payload | Export | Format |
| --- | --- | --- |
| MPEG-2 Program Stream | `.ps` | Original program stream, common in GB28181 |
| H.264 | `.h264` | Annex B |
| H.265 | `.h265` | Annex B |
| AAC | `.aac` | RFC 3640 audio is wrapped in ADTS |

Exports do not combine audio and video into MP4. SRTP decryption is unsupported.

## Build from source

Clone the repository and run the commands for your platform from its root.

```sh
git clone https://github.com/qianbo0423/video_sniff.git
cd video_sniff
```

### Windows

Install Qt 6 with its matching 64-bit MinGW toolchain. Install [Npcap](https://npcap.com/#download) in WinPcap API-compatible mode for live capture. Download the Npcap SDK separately and copy its **Include** directory to the repository root so that `Include/pcap.h` exists.

In PowerShell, adjust the Qt and MinGW paths to match your installation.

```powershell
$env:Path = 'C:\Qt\6.8.2\mingw_64\bin;C:\Qt\Tools\mingw1310_64\bin;' + $env:Path
New-Item -ItemType Directory -Force qt6/build | Out-Null
Set-Location qt6/build
qmake ..\sniff_qt6.pro -spec win32-g++
mingw32-make -j4
..\bin\sniff_qt6.exe
```

### Ubuntu and Debian

```bash
sudo apt update
sudo apt install build-essential qt6-base-dev qt6-l10n-tools qt6-image-formats-plugins libpcap-dev
mkdir -p qt6/build-linux
cd qt6/build-linux
/usr/lib/qt6/bin/qmake ../sniff_qt6.pro
make -j"$(nproc)"
../bin/sniff_qt6
```

Live capture requires permission to access the network interface. You can open saved captures without live capture privileges. If Chinese labels appear as squares, install `fonts-noto-cjk`.

## Related tools

- [sniffcli](qt6/sniffcli.pro) builds the command-line analyzer.
- [MCP server](mcp/README.md) connects MCP clients to the analyzer.
- [wdcli](wdcli/README.md) provides optional Windows capture and network impairment simulation using WinDivert.
- [wdguard](wdguard/README.md) is a standalone Windows traffic policy tool.
- [Build and packaging notes](qt6/README.md) provide more detail in Chinese.

## Feedback and license

Please include your operating system, Qt version, and reproduction steps in [GitHub Issues](https://github.com/qianbo0423/video_sniff/issues). Remove credentials, device identifiers, and private media before sharing captures or screenshots. Only capture traffic you are authorized to inspect.

Video Sniff is available under the [MIT License](LICENSE).
