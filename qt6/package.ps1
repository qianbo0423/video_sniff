param(
    [string]$Version = "1.1.0",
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
$wdSdk = Join-Path $repo "wddivert-sdk\WinDivert-2.2.2-A"
foreach ($f in @("WinDivert.dll", "WinDivert64.sys")) {
    Copy-Item -LiteralPath (Join-Path $wdSdk "x64\$f") -Destination $stage
}
$licenses = New-Item -ItemType Directory -Path (Join-Path $stage "licenses")
Copy-Item -LiteralPath (Join-Path $wdSdk "LICENSE") -Destination (Join-Path $licenses.FullName "WinDivert.txt")
Copy-Item -LiteralPath (Join-Path $repo "LICENSE") -Destination $stage
Copy-Item -LiteralPath (Join-Path $repo "README.zh-CN.md") -Destination $stage
$mingw = Split-Path -Parent (Split-Path -Parent (Get-Command g++.exe).Source)
foreach ($component in @("gcc", "mingw-w64", "winpthreads")) {
    Copy-Item -LiteralPath (Join-Path $mingw "licenses\$component") -Destination $licenses.FullName -Recurse
}
@"
Qt 6.8.2 (Core, GUI, Network, SQL, OpenGL, OpenGLWidgets, Widgets and plugins) - LGPLv3
https://download.qt.io/archive/qt/6.8/6.8.2/submodules/
See gcc/COPYING3.LIB and gcc/COPYING3 for LGPLv3 and GPLv3.
WinDivert 2.2.2-A - LGPLv3
https://github.com/basil00/WinDivert/releases/tag/v2.2.2
MinGW-w64 runtime and GCC runtime - see the enclosed licenses and runtime exception.
"@ | Set-Content -LiteralPath (Join-Path $licenses.FullName "ThirdParty.txt") -Encoding ascii
$pics = New-Item -ItemType Directory -Path (Join-Path $stage "pic")
foreach ($pic in @("media.png", "play.png")) {
    Copy-Item -LiteralPath (Join-Path $repo "pic\$pic") -Destination $pics.FullName
}
$env:Path = "$QtBin;$env:Path"
& $windeployqt --release --no-translations --no-quick-import `
    --no-system-d3d-compiler --no-system-dxc-compiler --no-opengl-sw `
    --no-svg `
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
- 使用 Npcap 模式请从 https://npcap.com/#download 安装 Npcap，勾选 WinPcap API 兼容模式。无需 SDK。

使用方式：
1. 解压本压缩包到任意目录。
2. 双击 sniff_qt6.exe 运行，Windows 会自动弹出 UAC 请求管理员权限（请点击“是”）。
3. 选择抓取方式：Npcap（默认）/ pktmon / WinDivert；选择网卡或抓取范围，可选填写过滤条件，点击“开始抓包”。
4. 抓包文件统一保存为 .pcap（保存于 SavedData 目录），可被 Wireshark / tcpdump 直接打开。
5. 工具栏“媒体流”可自动识别 RTP 中的 PS / H.264 / H.265 / AAC，可直接播放视频或导出媒体流。

说明：
- WinDivert 模式需要 exe 同目录存在 WinDivert.dll 与 WinDivert64.sys（发行包已包含）。
- pktmon 模式使用 Windows 自带 Packet Monitor 实时流 SDK（PktMonApi.dll），边抓边实时刷新；本机 127.0.0.1 回环流量请使用 Npcap 回环适配器或 WinDivert。
- 详细功能说明见 README.zh-CN.md 与 README-qt6.md。
"@
[System.IO.File]::WriteAllText((Join-Path $stage "USAGE.txt"), $usage, [System.Text.UTF8Encoding]::new($false))

foreach ($file in @("Qt6Core.dll", "Qt6Gui.dll", "Qt6Network.dll", "Qt6Widgets.dll",
                    "Qt6OpenGL.dll", "Qt6OpenGLWidgets.dll", "Qt6Sql.dll", "sqldrivers\qsqlite.dll",
                    "platforms\qwindows.dll", "imageformats\qico.dll", "libstdc++-6.dll",
                    "libgcc_s_seh-1.dll", "libwinpthread-1.dll")) {
    if (-not (Test-Path -LiteralPath (Join-Path $stage $file) -PathType Leaf)) {
        throw "Missing runtime file: $file"
    }
}

if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip -CompressionLevel Optimal

$total = (Get-ChildItem $stage -Recurse -File | Measure-Object Length -Sum).Sum
$zipSize = (Get-Item $zip).Length
Write-Host ("已生成目录: {0} ({1:N2} MB)" -f $stage, ($total / 1MB))
Write-Host ("已生成压缩包: {0} ({1:N2} MB)" -f $zip, ($zipSize / 1MB))

$hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  $stageName.zip" | Set-Content -LiteralPath (Join-Path $dist "SHA256SUMS.txt") -Encoding ascii
