@echo off
setlocal EnableExtensions

set "BINARY=%~dp0fuckipv6.exe"
if not exist "%BINARY%" (
    if exist "%~dp0target\release\fuckipv6.exe" set "BINARY=%~dp0target\release\fuckipv6.exe"
)
if not exist "%BINARY%" (
    echo 找不到 fuckipv6.exe；请先构建源码，或从发布包根目录运行安装脚本。
    exit /b 1
)

set "DESKTOPSID=%~1"
if "%DESKTOPSID%"=="" (
    for /f "tokens=2 delims=," %%S in ('whoami /user /fo csv /nh') do set "DESKTOPSID=%%~S"
)
if "%DESKTOPSID%"=="" (
    echo 无法获取当前桌面用户 SID。
    exit /b 1
)

echo %DESKTOPSID%| findstr /r /c:"^S-1-5-21-[0-9]*-[0-9]*-[0-9]*-[0-9]*$" >nul
if errorlevel 1 (
    echo %DESKTOPSID%| findstr /r /c:"^S-1-12-1-[0-9]*-[0-9]*-[0-9]*-[0-9]*$" >nul
    if errorlevel 1 (
        echo 无效的 Windows 桌面用户 SID：%DESKTOPSID%
        exit /b 1
    )
)

net session >nul 2>&1
if errorlevel 1 (
    echo 将通过 UAC 安装系统网络服务，桌面权限绑定到 %DESKTOPSID%。
    set "ELEVATE=%TEMP%\fuckipv6-elevate-%RANDOM%.vbs"
    > "%ELEVATE%" echo Set sh = CreateObject("Shell.Application")
    >> "%ELEVATE%" echo sh.ShellExecute "%~f0", "%DESKTOPSID%", "%~dp0", "runas", 1
    wscript //nologo "%ELEVATE%"
    set "RC=%errorlevel%"
    del "%ELEVATE%" >nul 2>nul
    exit /b %RC%
)

echo 正在为桌面用户 %DESKTOPSID% 安装 fuckipv6 系统服务...
"%BINARY%" service install --desktop-sid %DESKTOPSID%
if errorlevel 1 (
    echo Windows 服务安装失败 (%errorlevel%)
    exit /b %errorlevel%
)

echo 服务已安装。请关闭任何管理员终端，并从普通桌面会话启动 fuckipv6.exe；该唯一程序会自动显示桌面客户端。
exit /b 0
