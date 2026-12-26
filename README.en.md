# Video Sniff — Packet analysis for IP cameras

[简体中文](README.md) | **English**

Video Sniff is a Qt 6 desktop application for Windows and Linux. Use it to inspect camera discovery, trace stream setup, and investigate video freezes or missing audio. You can capture live traffic or open an existing capture for offline analysis.

The desktop interface is primarily in Chinese. This guide includes the Chinese labels for key controls.

## Investigate a stream

1. Open a capture file or select the network interface that carries the camera traffic. For a live capture, a BPF filter such as `host 192.168.1.10` limits traffic to one camera. Substitute its actual address.
2. Start playback on the camera client. Inspect the RTSP requests and responses to see which transport and ports the client negotiated. Filtering only on TCP port 554 can leave out media carried over UDP.
3. Right-click a packet and choose **追踪流** (Follow Stream) to read the conversation in both directions. Select individual packets to inspect decoded fields alongside the raw bytes.
4. Open **媒体流** (Media Streams) to find RTP streams grouped by network flow and SSRC. Compare RTP sequence gaps with loss and jitter reported in RTCP before drawing conclusions about playback issues.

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
sudo apt install build-essential qt6-base-dev qt6-image-formats-plugins libpcap-dev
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
