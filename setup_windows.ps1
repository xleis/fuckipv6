# Build the node service and the unprivileged desktop shell.
# Building does not require elevation. Service installation is a separate UAC step.
param(
    [switch]$SkipDesktop
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
Push-Location $root
try {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "未找到 cargo。请先安装 Rust 工具链。"
    }

    Write-Host "构建 fuckipv6 节点服务..." -ForegroundColor Cyan
    cargo build --release
    if ($LASTEXITCODE -ne 0) { throw "节点构建失败 ($LASTEXITCODE)" }

    if (-not $SkipDesktop) {
        Write-Host "构建 fuckipv6 桌面端..." -ForegroundColor Cyan
        cargo build --manifest-path src-tauri/Cargo.toml --release
        if ($LASTEXITCODE -ne 0) { throw "桌面端构建失败 ($LASTEXITCODE)" }
    }

    Write-Host "构建完成。节点: target\release\fuckipv6.exe" -ForegroundColor Green
    if (-not $SkipDesktop) {
        Write-Host "桌面端: src-tauri\target\release\fuckipv6-desktop.exe" -ForegroundColor Green
    }
    Write-Host "普通用户运行桌面端；仅 service install/upgrade/uninstall 需要 UAC 管理员权限。"
} finally {
    Pop-Location
}
