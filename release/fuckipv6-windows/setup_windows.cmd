@echo off
setlocal
cd /d "%~dp0"

where cargo >nul 2>nul
if errorlevel 1 (
    echo 未找到 cargo。请先安装 Rust 工具链。
    exit /b 1
)

echo 构建 fuckipv6（唯一节点与客户端入口）...
cargo build --release
if errorlevel 1 (
    echo fuckipv6 构建失败 (%errorlevel%)
    exit /b %errorlevel%
)

echo 构建完成: target\release\fuckipv6.exe
echo 普通用户直接运行 fuckipv6.exe；桌面环境显示 Tauri 界面，无桌面环境提供 WebUI。
echo 仅 service install/upgrade/uninstall 需要 UAC 管理员权限。
exit /b 0
