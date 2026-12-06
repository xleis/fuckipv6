param(
    [string]$DesktopSid
)

$ErrorActionPreference = "Stop"
$binary = Join-Path $PSScriptRoot "fuckipv6.exe"
if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) {
    $sourceBuild = Join-Path $PSScriptRoot "target\release\fuckipv6.exe"
    if (Test-Path -LiteralPath $sourceBuild -PathType Leaf) {
        $binary = $sourceBuild
    } else {
        throw "找不到 fuckipv6.exe；请先构建源码，或从发布包根目录运行安装脚本。"
    }
}

if (-not $DesktopSid) {
    $DesktopSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
}
if ($DesktopSid -notmatch '^S-1-(5-21|12-1)-(\d+-){3}\d+$') {
    throw "无效的 Windows 桌面用户 SID：$DesktopSid"
}

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Write-Host "将通过 UAC 安装系统网络服务，桌面权限绑定到 $DesktopSid。"
    $scriptPath = '"' + $PSCommandPath + '"'
    $arguments = "-NoProfile -ExecutionPolicy Bypass -File $scriptPath -DesktopSid `"$DesktopSid`""
    $process = Start-Process -FilePath "powershell.exe" -Verb RunAs -ArgumentList $arguments -Wait -PassThru
    exit $process.ExitCode
}

Write-Host "正在为桌面用户 $DesktopSid 安装 fuckipv6 系统服务..." -ForegroundColor Cyan
& $binary service install --desktop-sid $DesktopSid
if ($LASTEXITCODE -ne 0) {
    throw "Windows 服务安装失败 ($LASTEXITCODE)"
}
Write-Host "服务已安装。请关闭任何管理员终端，并从普通桌面会话启动 fuckipv6.exe；该唯一程序会自动显示桌面客户端。" -ForegroundColor Green
