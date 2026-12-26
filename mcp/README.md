# sniff MCP Server

把本工具的抓包与协议分析能力通过 [MCP（Model Context Protocol）](https://modelcontextprotocol.io)暴露给大模型调用。架构：

```
大模型 (MCP client) ──stdio──▶ mcp/server.py (Python) ──子进程──▶ qt6/bin/sniffcli.exe (C++ JSON CLI)
```

## 提供的工具

| 工具 | 说明 |
|---|---|
| `list_interfaces` | 列出本机可抓包网卡 |
| `parse_pcap` | 解析 `.pcap/.pcapng/.cap` 文件，返回数据包摘要，支持 BPF 与协议过滤、分页 |
| `pcap_stats` | 协议统计（TCP/UDP/HTTP/HTTPS/RTP/RTSP/SIP/ONVIF/DLNA/SNMP/ICMP/ARP…） |
| `list_conversations` | 会话列表（双向五元组，按字节数排序） |
| `follow_stream` | 追踪流：按包序号查看整个 TCP/UDP 会话的双向负载（TCP 序列号重组） |
| `capture_live` | 实时抓包若干秒，返回统计与首批数据包，可落盘 `.pcap`（需管理员权限） |

## 构建与安装

1. **构建 CLI**（Qt 6.8.2 + MinGW，Windows 下还需 Npcap，与 GUI 相同的环境）：

   ```bash
   cd qt6/build
   qmake ../sniffcli.pro -o Makefile.sniffcli -spec win32-g++
   mingw32-make -f Makefile.sniffcli
   # 产物：qt6/bin/sniffcli.exe
   ```

2. **安装 Python 依赖**：`pip install -r mcp/requirements.txt`（Python ≥ 3.10）

3. **验证**：`python mcp/smoke_test.py`（会用一个本地 pcap 调用若干工具）

## MCP 客户端配置

stdio 模式配置示例（ZCode / Claude Desktop 等，路径按实际情况修改）：

```json
{
  "mcpServers": {
    "sniff": {
      "command": "python",
      "args": ["H:/sniff/mcp/server.py"]
    }
  }
}
```

CLI 路径默认取仓库内 `qt6/bin/sniffcli.exe`，可用环境变量 `SNIFF_CLI` 覆盖：

```json
{
  "mcpServers": {
    "sniff": {
      "command": "python",
      "args": ["H:/sniff/mcp/server.py"],
      "env": { "SNIFF_CLI": "D:/deploy/sniffcli.exe" }
    }
  }
}
```

## sniffcli 子命令（可直接命令行使用）

```
sniffcli ifaces
sniffcli capture --iface <N|name> [--seconds N] [--filter <BPF>] [--out file.pcap] [--max-packets N]
sniffcli parse <file> [--filter <BPF>] [--protocol <PROT>] [--limit N] [--offset N]
sniffcli stats <file> [--filter <BPF>]
sniffcli conversations <file> [--filter <BPF>] [--limit N]
sniffcli follow <file> <packetIndex> [--max-bytes N]
```

所有子命令输出单个 JSON 文档；失败时输出 `{"error": "..."}` 并以非 0 退出。
