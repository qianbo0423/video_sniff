#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-1.1.0}"

ROOT="$(cd "$(dirname "$0")" && pwd)"
REPO="$(dirname "$ROOT")"
DIST="$REPO/dist"
STAGE_NAME="sniff_qt6-${VERSION}-linux-x86_64"
STAGE="$DIST/$STAGE_NAME"
ARCHIVE="$DIST/${STAGE_NAME}.tar.gz"
EXE="$ROOT/bin/sniff_qt6"

if [ ! -x "$EXE" ]; then
    echo "未找到可执行文件：$EXE，请先完成构建。" >&2
    exit 1
fi

rm -rf "$STAGE"
mkdir -p "$STAGE"
cp "$EXE" "$STAGE/sniff_qt6"
cp "$REPO/README.md" "$STAGE/README.md"
cp "$ROOT/README.md" "$STAGE/README-qt6.md"

cat > "$STAGE/USAGE.txt" <<EOF
Video Sniff Qt6 v${VERSION} (Linux x86_64)

运行依赖：
- Qt 6 Base（Widgets、SQL），例如 Ubuntu/Debian: sudo apt install qt6-base-dev libqt6opengl6-dev qt6-l10n-tools libqt6sql6-sqlite
- libpcap，例如 Ubuntu/Debian: sudo apt install libpcap-dev

使用方式：
1. 解压本压缩包到任意目录。
2. 赋予抓包权限（二选一）：
   sudo setcap cap_net_raw,cap_net_admin+eip sniff_qt6
   或直接使用 root/sudo 运行：
   sudo ./sniff_qt6
3. 选择网卡 -> 可选填写 BPF 过滤条件 -> 点击“开始抓包”。
4. 抓包文件默认保存为 .pcap（SavedData 目录），可被 Wireshark / tcpdump 直接打开。
5. 工具栏“媒体流”可自动识别 RTP 中的 PS / H.264 / H.265 / AAC 并导出。

说明：
- Linux 发行包不内置 Qt 库，使用系统安装的 Qt 6 与 libpcap；可执行文件本身很小。
- 如果界面中文显示为方块，请安装中文字体：sudo apt install -y fonts-noto-cjk
- 详细功能说明见 README.md 与 README-qt6.md。
EOF

tar -C "$DIST" -czf "$ARCHIVE" "$STAGE_NAME"

echo "已生成目录: $STAGE"
echo "已生成压缩包: $ARCHIVE ($(du -m "$ARCHIVE" | cut -f1) MB)"
