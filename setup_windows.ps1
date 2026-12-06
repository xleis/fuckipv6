# Build the single fuckipv6 executable, including its environment-selected UI.
# Building does not require elevation. Service installation is a separate UAC step.

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
Push-Location $root
try {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "未找到 cargo。请先安装 Rust 工具链。"
    }

    Write-Host "构建 fuckipv6（唯一节点与客户端入口）..." -ForegroundColor Cyan
    cargo build --release
    if ($LASTEXITCODE -ne 0) { throw "fuckipv6 构建失败 ($LASTEXITCODE)" }

    Write-Host "构建完成: target\release\fuckipv6.exe" -ForegroundColor Green
    Write-Host "普通用户直接运行 fuckipv6.exe；桌面环境显示 Tauri 界面，无桌面环境提供 WebUI。"
    Write-Host "仅 service install/upgrade/uninstall 需要 UAC 管理员权限。"
} finally {
    Pop-Location
}
