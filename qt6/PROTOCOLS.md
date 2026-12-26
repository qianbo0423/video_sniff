# 协议关系与筛选

在 Npcap、libpcap 或启用 Npcap 的 pktmon 中，选好网卡，在过滤框输入中文并按回车。

| 输入 | 结果 |
|---|---|
| 抓 RTSP | 保存控制报文，包括其中的 SDP，以及 SETUP 协商的 RTP 和 RTCP |
| 只看 SDP | 在列表中筛选带 SDP 消息体的 SIP 或 RTSP 报文 |
| 抓 RTSP 的 SDP | 仅保存含 SDP 的 RTSP 报文 |
| 只看 SIP 的 SDP | 仅在列表显示 SIP 中的 SDP |
| 只看 RTCP SR | 显示含发送者报告的 RTCP 包，包括复合包 |
| 抓 RTCP RR | 仅保存含接收者报告的 RTCP 包 |

“只看”保留通过采集条件的候选包，统计和文件可能多于可见行。“抓”在统计和写文件前检查匹配。SDP 是消息体，属于原来的网络帧，不另计一个包。点击该行即可在右侧展开信令、SDP 和媒体轨道。完整会话需从 SETUP 前开始采集，跨段、加密或中途加入的信令可能无法解析。

## 配置

protocols.json 通过 protocols.qrc 嵌入桌面程序、命令行和测试程序。改动后重新构建，无需重新训练模型。children 描述嵌套内容，related 描述可关联的独立报文，transport 描述承载协议。关联列表只定义候选类型，具体的端口和交错通道由 RTSP 会话管理器校验。

## 国标会话与 RTP 编码

- 输入“抓 GB28181”或“抓国标”，保存识别出的 SIP 信令和协商匹配的 UDP RTP、RTCP。可追加“信令”“SDP”“RTP”“RTCP”或“PS”限定范围。国标识别依据包括 SDP 的十位 y 字段、MANSCDP、MANSRTSP 和 GB28181 User-Agent。没有这些标记的普通 SIP 不会直接归入国标。响应首次出现标记时，无法补回前面的未标记请求。
- 输入“只看 H.264”“抓 RTP 的 H265”“只看 AAC”“抓 PS”。编码来自 RTSP SETUP 对应轨道或 SIP 双方 SDP 的 rtpmap。PS 包头也可作为单包依据。仅筛编码时不会解复用 PS 内部的音视频。悬停协议列可查看已识别的业务和编码。
- 先启动抓包，再建立会话。SIP 媒体匹配需要完整 INVITE 和成功响应，按 Call-ID、SDP 地址、端口及国标 SSRC 判断，暂不覆盖 NAT 改写、SIP 分叉、GB28181 的 TCP 媒体、分段信令或加密内容。文件仅保存原始帧，若只抓编码未保存协商报文，重新打开时可能无法还原编码。需要保留协商上下文时使用“只看”。

## 设备控制与投屏

直接输入“抓 ONVIF”“只看 ONVIF 的 SOAP”“抓 SOAP”“只看 WS-Discovery”“抓 DLNA”“抓 DLNA 的 SOAP”“抓 UPnP”“抓 Miracast”“只看 Miracast 信令”“抓 Miracast 的 RTP”。“抓投屏”合并 DLNA 与 Miracast 候选流量。

- SOAP 1.1 和 1.2 按 XML Envelope 命名空间识别。ONVIF、DLNA 承载的 SOAP 同时计入业务和 SOAP 卡片，总数只计一次。通用 WS-Discovery 不等于 ONVIF。
- DLNA 匹配媒体相关 UPnP 服务、DLNA HTTP 标记和通用 SSDP 发现候选。仅有路由器管理特征的请求应使用“抓 UPnP”。裸 HTTP 媒体数据缺少可识别标记时可能遗漏。
- Miracast 依据可见的 WFD RTSP 信令及其 SETUP 协商关联 RTP、RTCP。请先开始抓包再启动投屏，并选能看到投屏流量的网卡。普通 RTSP 或仅端口 7236 不作为投屏依据。无法还原加密、缺失、跨段的信令或 Wi-Fi Direct 管理帧。
- 协议名及上述短句由 C++ 规则解析，不依赖大模型。仅针对本机能看到的明文数据包。过滤框输入原生 BPF 时沿用原行为。
