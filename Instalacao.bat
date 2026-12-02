@echo off
TITLE Setup DTI - Inicializando...

:: 1. Se nao estiver como Administrador, abre de novo pedindo elevacao (UAC)
net session >nul 2>&1
if %errorlevel% NEQ 0 (
    echo.
    echo [!] Solicitando permissao de Administrador...
    PowerShell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /B
)

cd /D "%~dp0"

:: 2. Executa o script PowerShell
echo.
echo === INICIANDO SCRIPT MESTRE ===
echo.
PowerShell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Setup_Master_DTI.ps1"

:: Se o script terminar com erro, pausa para dar tempo de ler
if %errorlevel% NEQ 0 (
    echo.
    echo [!] O script encerrou com erros ou foi cancelado.
    pause
)
