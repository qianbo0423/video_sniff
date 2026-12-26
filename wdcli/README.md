# wdcli - WinDivert 抓包 / 弱网模拟工具

基于 [WinDivert](https://reqrypt.org/windivert.html) 的独立控制台工具，与 GUI（sniff_qt6）和 `sniffcli` 完全解耦——不修改、不依赖它们的代码，只通过标准 pcapng 文件互通。

## 能力

| 能力 | 说明 |
|---|---|
| 抓 loopback | 直接拦截 `127.0.0.1` 流量，**无需 Npcap Loopback Adapter**（适合目标机器没装回环适配器的场景） |
| 按进程标注 | 并开 FLOW 层句柄跟踪五元组 → 进程映射，每个包的 `pid=/proc=/dir=` 写入 pcapng 包注释（Wireshark 中可见） |
| 写 pcapng | 自动补伪以太头，`LINKTYPE_ETHERNET`，sniff_qt6 / sniffcli / Wireshark 直接打开 |
| 弱网模拟 | 按 WinDivert filter 对匹配流量做丢弃 / 延迟 / 重复，测试设备拉流健壮性 |

## 构建与部署

1. WinDivert 2.2.2 SDK 已放在 `wddivert-sdk/`（git 忽略；官方二进制包，含预签名驱动）
2. 构建：

   ```bash
   cd wdcli/build
   qmake ../wdcli.pro && mingw32-make
   ```

   产物 `wdcli/bin/`，`QMAKE_POST_LINK` 会自动把官方签名的 `WinDivert.dll` / `WinDivert64.sys` 复制过去。分发时这三个文件放一起即可。

3. **运行需管理员权限**（加载内核驱动）。

## 用法

```bash
# 抓包 10 秒写 pcapng（含进程标注）
wdcli capture --out cap.pcapng --seconds 10
wdcli capture --out cap.pcapng --filter "tcp.DstPort == 554" --max-packets 500

# 只抓本机回环流量
wdcli capture --out lo.pcapng --filter "loopback"

# 弱网模拟：对发往 554 端口的流量 10% 丢包 + 200ms 延迟
wdcli impair --filter "tcp.DstPort == 554" --drop-prob 0.1 --delay-ms 200 --seconds 30
```

`--filter` 使用 WinDivert 过滤语言（不是 BPF），如 `ip.DstAddr == 192.168.1.50`、`udp`、`loopback`、`tcp.DstPort == 554`。

抓好的 pcapng 可直接用现有工具分析：

```bash
sniffcli parse cap.pcapng --protocol RTSP
sniffcli follow cap.pcapng 12
# 或用 GUI 打开
```

## 注意

- WinDivert 为 GPLv2 许可（本项目开源，可随项目分发）；闭源商用需向作者购买商业许可
- 驱动可能被杀毒软件 / 反作弊误报，属已知情况
- `impair` 的延迟实现是阻塞式（匹配流量在延迟窗口内排队），精度为秒级/百毫秒级足够排障用途
- 无管理员权限时的快速自检：`wdcli selftest --out t.pcapng` 生成两个合成包，验证 pcapng 写出链路
