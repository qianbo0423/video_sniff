param(
    [string]$Version = "1.0.0",
    [string]$QtBin = "C:\Qt\6.8.2\mingw_64\bin"
)

$ErrorActionPreference = "Stop"

$root = $PSScriptRoot
$repo = Split-Path -Parent $root
$dist = Join-Path $repo "dist"
$stageName = "sniff_qt6-$Version-win64"
$stage = Join-Path $dist $stageName
$zip = Join-Path $dist "$stageName.zip"
$exe = Join-Path $root "bin\sniff_qt6.exe"
$windeployqt = Join-Path $QtBin "windeployqt.exe"

if (-not (Test-Path $exe)) {
    throw "未找到可执行文件：$exe，请先完成构建。"
}
if (-not (Test-Path $windeployqt)) {
    throw "未找到 windeployqt：$windeployqt，请通过 -QtBin 指定 Qt 的 bin 目录。"
}

if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage | Out-Null

Copy-Item -Path $exe -Destination $stage
# Optional: bundle WinDivert runtime (signed driver) next to the exe.
$wdRuntime = Join-Path $repo "wddivert-sdk\WinDivert-2.2.2-A\x64"
foreach ($f in @("WinDivert.dll", "WinDivert64.sys")) {
    $src = Join-Path $wdRuntime $f
    if (Test-Path $src) {
        Copy-Item -Path $src -Destination $stage
    }
}
$env:Path = "$QtBin;$env:Path"
& $windeployqt --release --no-translations --no-quick-import `
    --no-system-d3d-compiler --no-system-dxc-compiler --no-opengl-sw `
    --no-network --no-svg `
    --skip-plugin-types tls,networkinformation,generic,styles,iconengines `
    --exclude-plugins qgif,qjpeg,qsvg `
    --dir $stage $exe
if ($LASTEXITCODE -ne 0) {
    throw "windeployqt 执行失败（退出码 $LASTEXITCODE）。"
}

Copy-Item -Path (Join-Path $repo "README.md") -Destination (Join-Path $stage "README.md")
Copy-Item -Path (Join-Path $root "README.md") -Destination (Join-Path $stage "README-qt6.md")

$usage = @"
Video Sniff Qt6 v$Version (Windows x64 免安装版)

运行环境：
- Windows 10/11 x64
- 已安装 Npcap（建议勾选 WinPcap API 兼容模式）；抓包依赖系统 Npcap 提供的 wpcap.dll

使用方式：
1. 解压本压缩包到任意目录。
2. 双击 sniff_qt6.exe 运行，Windows 会自动弹出 UAC 请求管理员权限（请点击“是”）。
3. 选择抓取方式：Npcap（默认）/ pktmon / WinDivert；选择网卡或抓取范围，可选填写过滤条件，点击“开始抓包”。
4. 抓包文件统一保存为 .pcap（保存于 SavedData 目录），可被 Wireshark / tcpdump 直接打开。
5. 工具栏“媒体流”可自动识别 RTP 中的 PS / H.264 / H.265 / AAC 并导出。

说明：
- WinDivert 模式需要 exe 同目录存在 WinDivert.dll 与 WinDivert64.sys（发行包已包含）。
- pktmon 模式使用 Windows 自带 Packet Monitor 实时流 SDK（PktMonApi.dll），边抓边实时刷新；本机 127.0.0.1 回环流量请使用 Npcap 回环适配器或 WinDivert。
- 详细功能说明见 README.md 与 README-qt6.md。
"@
[System.IO.File]::WriteAllText((Join-Path $stage "USAGE.txt"), $usage, [System.Text.UTF8Encoding]::new($false))

if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip -CompressionLevel Optimal

$total = (Get-ChildItem $stage -Recurse -File | Measure-Object Length -Sum).Sum
$zipSize = (Get-Item $zip).Length
Write-Host ("已生成目录: {0} ({1:N2} MB)" -f $stage, ($total / 1MB))
Write-Host ("已生成压缩包: {0} ({1:N2} MB)" -f $zip, ($zipSize / 1MB))
