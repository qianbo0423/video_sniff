"""One-off smoke test: launches server.py over stdio, lists tools, calls a few."""
import asyncio
import os

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SERVER = os.path.join(os.path.dirname(__file__), "server.py")
PCAP = os.environ.get("SNIFF_TEST_PCAP", r"H:\sniff\qt6\bin\SavedData\20261224 184306.pcap")


async def main():
    params = StdioServerParameters(command="python", args=[SERVER])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            print("TOOLS:", [t.name for t in tools.tools])
            for name, args in [
                ("pcap_stats", {"path": PCAP}),
                ("list_conversations", {"path": PCAP, "limit": 3}),
                ("parse_pcap", {"path": PCAP, "bpf_filter": "tcp port 443", "limit": 2}),
            ]:
                res = await session.call_tool(name, args)
                print(f"--- {name} ---")
                print(res.content[0].text[:600])

asyncio.run(main())
