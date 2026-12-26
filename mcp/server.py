"""sniff MCP server - exposes the sniff_qt6 packet analysis engine to LLMs.

A thin stdio MCP wrapper around the `sniffcli` console executable (built from
qt6/sniffcli.pro). Run with `python server.py`; configure the executable path
via the SNIFF_CLI environment variable (default: ../qt6/bin/sniffcli.exe).
"""

import json
import os
import subprocess
from pathlib import Path
from typing import Annotated, Any

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("sniff")

_REPO = Path(__file__).resolve().parent.parent
_CLI = Path(os.environ.get("SNIFF_CLI", _REPO / "qt6" / "bin" / "sniffcli.exe"))

MAX_OUTPUT_CHARS = 600_000  # hard cap on text handed back to the model


def _run(args: list[str]) -> Any:
    """Run sniffcli and return the parsed JSON document (dict with 'error' on failure)."""
    if not _CLI.exists():
        return {"error": f"sniffcli not found at {_CLI}; build it first (see mcp/README.md)"}
    try:
        proc = subprocess.run(
            [str(_CLI), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
        )
    except subprocess.TimeoutExpired:
        return {"error": "sniffcli timed out"}
    out = proc.stdout.strip()
    if not out:
        return {"error": f"sniffcli produced no output (exit {proc.returncode}): {proc.stderr[:500]}"}
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return {"error": f"invalid JSON from sniffcli: {out[:500]}"}
    if isinstance(data, dict) and "error" in data:
        return data
    text = json.dumps(data, ensure_ascii=False)
    if len(text) > MAX_OUTPUT_CHARS:
        return {"error": f"result too large ({len(text)} chars); narrow the query "
                         f"(use --limit/--offset/--filter/--max-bytes)"}
    return data


@mcp.tool()
def list_interfaces() -> dict:
    """List capture interfaces available on this machine.

    Returns objects with `index`, `name` (use for capture_live), `description`,
    `loopback`, and local IP `addresses`. Enumerates via Npcap/libpcap.
    """
    return _run(["ifaces"])


@mcp.tool()
def parse_pcap(
    path: Annotated[str, "Path to a .pcap/.pcapng/.cap file"],
    bpf_filter: Annotated[str, "Optional BPF filter, e.g. 'tcp port 443', 'host 192.168.1.1'"] = "",
    protocol: Annotated[str, "Optional protocol filter: TCP/UDP/HTTP/HTTPS/RTP/RTCP/RTSP/SIP/ONVIF/DLNA/SNMP/ICMP/ICMPv6/ARP/IPv4/IPv6/OTHER"] = "",
    limit: Annotated[int, "Max packets to return (default 100)"] = 100,
    offset: Annotated[int, "Skip this many matching packets (for paging)"] = 0,
) -> dict:
    """Parse a capture file and return packet summaries.

    Each packet includes index (use it for follow_stream), timestamp, protocol,
    src/dst IP and ports, length and info line. `packets_total` reflects the
    file after applying bpf_filter; packet indexes are relative to that result.
    """
    args = ["parse", path]
    if bpf_filter:
        args += ["--filter", bpf_filter]
    if protocol:
        args += ["--protocol", protocol]
    args += ["--limit", str(limit), "--offset", str(offset)]
    return _run(args)


@mcp.tool()
def pcap_stats(
    path: Annotated[str, "Path to a .pcap/.pcapng/.cap file"],
    bpf_filter: Annotated[str, "Optional BPF filter applied before counting"] = "",
) -> dict:
    """Protocol statistics for a capture file: counts per protocol (TCP, UDP,
    HTTP, HTTPS, RTP, RTSP, SIP, ONVIF, DLNA, SNMP, ICMP, ARP, IPv4/IPv6, ...)."""
    args = ["stats", path]
    if bpf_filter:
        args += ["--filter", bpf_filter]
    return _run(args)


@mcp.tool()
def list_conversations(
    path: Annotated[str, "Path to a .pcap/.pcapng/.cap file"],
    bpf_filter: Annotated[str, "Optional BPF filter applied before aggregating"] = "",
    limit: Annotated[int, "Max conversations to return (default 100)"] = 100,
) -> dict:
    """List network conversations (bidirectional 5-tuples) in a capture file,
    sorted by bytes: flow string, transport, application protocol, packet and
    byte counts, first/last timestamps (epoch ms)."""
    args = ["conversations", path]
    if bpf_filter:
        args += ["--filter", bpf_filter]
    args += ["--limit", str(limit)]
    return _run(args)


@mcp.tool()
def follow_stream(
    path: Annotated[str, "Path to a .pcap/.pcapng/.cap file"],
    packet_index: Annotated[int, "1-based packet index (from parse_pcap) whose stream to follow"],
    max_bytes: Annotated[int, "Max characters per rendered block (default 262144)"] = 262144,
) -> dict:
    """Follow the TCP/UDP stream containing the given packet, like Wireshark's
    Follow Stream. TCP payloads are reassembled in sequence order; each block
    has `from_client` and `text`. Plain text view; HTTP/RTSP/SIP/DLNA payloads
    are human-readable, TLS streams render as a record outline."""
    return _run(["follow", path, str(packet_index), "--max-bytes", str(max_bytes)])


@mcp.tool()
def capture_live(
    iface: Annotated[str, "Interface name or 1-based index from list_interfaces"],
    seconds: Annotated[int, "Capture duration in seconds (default 5, max 300)"] = 5,
    bpf_filter: Annotated[str, "Optional BPF filter, e.g. 'tcp port 443'"] = "",
    save_path: Annotated[str, "Optional .pcap path to save the raw capture to"] = "",
    max_packets: Annotated[int, "Stop after this many packets (0 = no limit)"] = 0,
) -> dict:
    """Capture live packets on an interface for a number of seconds and return
    parsed statistics plus the first packets. Typically requires administrator
    privileges (Npcap). Use save_path to keep a .pcap for later parse_pcap calls."""
    args = ["capture", "--iface", iface, "--seconds", str(min(seconds, 300))]
    if bpf_filter:
        args += ["--filter", bpf_filter]
    if save_path:
        args += ["--out", save_path]
    if max_packets > 0:
        args += ["--max-packets", str(max_packets)]
    return _run(args)


if __name__ == "__main__":
    mcp.run()  # stdio transport
