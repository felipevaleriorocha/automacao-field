# Setup Master DTI - configuracao pos-formatacao
# Fase 1: perguntas, selecao de programas e reboot.
# Fase 2 (depois do reboot, via RunOnce): instala o que foi escolhido.

# ---------------------------------------------------------------
# Configuracoes - troque antes de usar
# ---------------------------------------------------------------
$UsuarioAdmin = "admin.local"
$ServidorVPN  = "vpn.suaempresa.com"

# ---------------------------------------------------------------
# Caminhos
# ---------------------------------------------------------------
$ScriptPathAtual = $PSCommandPath
$ScriptDir = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($ScriptDir)) {
    $ScriptPathAtual = $MyInvocation.MyCommand.Definition
    $ScriptDir = Split-Path -Parent $ScriptPathAtual
}

$ProgramsDir = Resolve-Path "$ScriptDir\..\Programas DTI" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Path
if (!$ProgramsDir) { $ProgramsDir = "$ScriptDir\Programas DTI" }

$TempDir       = "C:\Setup_Temp"
$ArquivoEstado = "$TempDir\setup_state.json"
$LogDir        = "C:\Logs_Setup"
$ErrorLogDir   = "$LogDir\Erros_Individuais"

$WinlogonPath   = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
$RunOncePath    = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
$RunOnceNome    = "SetupDTI_Resume"
$ComandoRunOnce = "PowerShell.exe -WindowStyle Maximized -ExecutionPolicy Bypass -File `"$ScriptPathAtual`""

# Quantas vezes a fase 2 pode recomecar (por reboot de algum instalador) antes de desistir
$MaxRetomadas = 5

foreach ($dir in $TempDir, $LogDir, $ErrorLogDir) {
    if (!(Test-Path $dir)) { New-Item -Path $dir -ItemType Directory | Out-Null }
}

$global:TemInternet = $false
$script:ItemAtual = $null

# ---------------------------------------------------------------
# Funcoes auxiliares
# ---------------------------------------------------------------
function Registrar-Log {
    # Erros tambem vao para um arquivo proprio do programa que esta sendo instalado
    param ( [string]$Mensagem, [string]$Tipo = "INFO", [string]$NomeArquivoErro = $script:ItemAtual )
    $TextoLog = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$Tipo] $Mensagem"
    $TextoLog | Out-File -FilePath "$LogDir\Setup_Geral.log" -Append -Encoding Default -ErrorAction SilentlyContinue

    $cor = switch ($Tipo) { "ERRO" { "Red" } "AVISO" { "Yellow" } default { "Green" } }
    Write-Host $TextoLog -ForegroundColor $cor

    if ($Tipo -eq "ERRO" -and $NomeArquivoErro) {
        $arquivo = $NomeArquivoErro -replace '[\\/:*?"<>|]', '_'
        $TextoLog | Out-File -FilePath "$ErrorLogDir\$arquivo.txt" -Append -Encoding Default -ErrorAction SilentlyContinue
    }
}

function Testar-Internet {
    # Testa HTTP em vez de ping (ICMP costuma ser bloqueado na rede corporativa).
    # Depois do reboot a rede pode demorar a subir, por isso as tentativas.
    param ([int]$Tentativas = 1)
    for ($i = 1; $i -le $Tentativas; $i++) {
        try {
            $r = Invoke-WebRequest -Uri "http://www.msftconnecttest.com/connecttest.txt" -UseBasicParsing -TimeoutSec 5 -ErrorAction Stop
            if ($r.Content -match "Microsoft Connect Test") { return $true }
        } catch {}
        if ($i -lt $Tentativas) { Start-Sleep -Seconds 5 }
    }
    return $false
}

function Resolver-Caminho {
    param ([string]$Caminho)
    if ([string]::IsNullOrWhiteSpace($Caminho)) { return $null }
    $resolvido = Resolve-Path -LiteralPath $Caminho -ErrorAction SilentlyContinue
    if ($resolvido) { return $resolvido.Path }
    return $null
}

function Converter-SenhaTexto {
    param ([securestring]$Senha)
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Senha)
    try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

function Salvar-Estado {
    param ($Estado)
    $Estado | ConvertTo-Json -Depth 5 | Set-Content -Path $ArquivoEstado -Encoding UTF8
}

function Configurar-WsusBypass {
    # Maquina no dominio com WSUS nao consegue baixar o .NET 3.5; libera o Windows Update so durante o DISM
    param ([bool]$Ativar)
    $RegPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
    if (!(Test-Path $RegPath)) { return }

    if ($Ativar) {
        $script:OldUseWUServer = (Get-ItemProperty -Path $RegPath -Name "UseWUServer" -ErrorAction SilentlyContinue).UseWUServer
        if ($null -eq $script:OldUseWUServer) { return }
        Set-ItemProperty -Path $RegPath -Name "UseWUServer" -Value 0 -ErrorAction SilentlyContinue
        Restart-Service wuauserv -Force -ErrorAction SilentlyContinue
    } elseif ($null -ne $script:OldUseWUServer) {
        Set-ItemProperty -Path $RegPath -Name "UseWUServer" -Value $script:OldUseWUServer -ErrorAction SilentlyContinue
        Restart-Service wuauserv -Force -ErrorAction SilentlyContinue
        $script:OldUseWUServer = $null
    }
}

function Iniciar-Instalador {
    # Roda um instalador local (.msi, .bat ou .exe). Devolve $true se terminou bem.
    param ([string]$Caminho, [string]$Argumentos, [string]$Nome)

    Unblock-File -Path $Caminho -ErrorAction SilentlyContinue

    if ($Nome -like "*Lightshot*") {
        # O instalador do Lightshot trava no final: espera 15s e encerra
        Registrar-Log "Iniciando Lightshot (encerra em 15s)..."
        $proc = if ($Argumentos) { Start-Process $Caminho -ArgumentList $Argumentos -PassThru } else { Start-Process $Caminho -PassThru }
        $proc | Wait-Process -Timeout 15 -ErrorAction SilentlyContinue
        if (-not $proc.HasExited) {
            Registrar-Log "Forcando fechamento do instalador do Lightshot..."
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        }
        return $true
    }

    if ($Caminho -match "\.msi$") {
        # /norestart: sem isso o msiexec reinicia sozinho quando o pacote pede (codigo 3010)
        $argsMsi = "/i `"$Caminho`""
        if ($Argumentos) { $argsMsi += " $Argumentos" }
        if ($argsMsi -notmatch "/norestart") { $argsMsi += " /norestart" }
        $proc = Start-Process "msiexec.exe" -ArgumentList $argsMsi -Wait -PassThru
    } elseif ($Caminho -match "\.bat$") {
        $proc = Start-Process "cmd.exe" -ArgumentList "/c `"$Caminho`"" -WorkingDirectory (Split-Path -Parent $Caminho) -Wait -PassThru
    } elseif ($Argumentos) {
        $proc = Start-Process $Caminho -ArgumentList $Argumentos -Wait -PassThru
    } else {
        $proc = Start-Process $Caminho -Wait -PassThru
    }

    if ($proc.ExitCode -in 0, 3010) { return $true }
    Registrar-Log "$Nome terminou com codigo $($proc.ExitCode)." "ERRO"
    return $false
}

function Testar-DotNet35 {
    $estado = (Get-WindowsOptionalFeature -Online -FeatureName NetFx3 -ErrorAction SilentlyContinue).State
    return ("$estado" -in "Enabled", "EnablePending")
}

function Instalar-DotNet35 {
    param ([string]$InstaladorOffline)

    if (Testar-DotNet35) { Registrar-Log "[PULADO] .NET 3.5 ja habilitado."; return $true }

    Stop-Process -Name "dism", "tiworker", "wusa" -Force -ErrorAction SilentlyContinue

    if ($global:TemInternet) {
        Configurar-WsusBypass -Ativar $true
        try {
            $proc = Start-Process "dism.exe" -ArgumentList "/Online /Enable-Feature /FeatureName:NetFx3 /All /NoRestart" -Wait -PassThru
        } finally {
            Configurar-WsusBypass -Ativar $false
        }
        if ($proc.ExitCode -in 0, 3010) { Registrar-Log " [SUCESSO] .NET 3.5 (online)."; return $true }
        Registrar-Log "DISM falhou (codigo $($proc.ExitCode)). Tentando instalador offline..." "AVISO"
    }

    $origem = Resolver-Caminho $InstaladorOffline
    if (!$origem) { Registrar-Log "Instalador offline do .NET 3.5 nao encontrado: $InstaladorOffline" "ERRO"; return $false }

    $tempInstaller = "$TempDir\NetFxInstaller.exe"
    Copy-Item -Path $origem -Destination $tempInstaller -Force
    Unblock-File -Path $tempInstaller -ErrorAction SilentlyContinue

    # O instalador offline nao tem modo silencioso: aperta ENTER a cada 30s ate ele fechar (limite de 20 min)
    Registrar-Log "Rodando instalador offline do .NET 3.5 (confirmando as telas automaticamente)..."
    $wshell = New-Object -ComObject WScript.Shell
    $proc = Start-Process -FilePath $tempInstaller -PassThru
    $limite = (Get-Date).AddMinutes(20)
    while (-not $proc.HasExited -and (Get-Date) -lt $limite) {
        $proc | Wait-Process -Timeout 30 -ErrorAction SilentlyContinue
        if ($proc.HasExited) { break }
        $null = $wshell.AppActivate($proc.Id)
        Start-Sleep -Milliseconds 500
        $wshell.SendKeys("{ENTER}")
    }
    if (-not $proc.HasExited) {
        Registrar-Log "Instalador do .NET nao fechou em 20 minutos, encerrando." "AVISO"
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item $tempInstaller -ErrorAction SilentlyContinue

    if (Testar-DotNet35) { Registrar-Log " [SUCESSO] .NET 3.5 (offline)."; return $true }
    Registrar-Log ".NET 3.5 continua desabilitado depois do instalador offline." "ERRO"
    return $false
}

function Instalar-Office {
    param ([string]$Arquivo)

    $pathImg = "$ProgramsDir\Microsoft Office\$Arquivo"
    if (!(Test-Path $pathImg)) { Registrar-Log "Imagem do Office nao encontrada: $pathImg" "ERRO"; return $false }

    Registrar-Log "Montando Office ($Arquivo)..."
    $jobFechar = $null
    try {
        $null = Mount-DiskImage -ImagePath $pathImg
        Start-Sleep -Seconds 5
        $volume = Get-DiskImage -ImagePath $pathImg | Get-Volume
        if (-not $volume.DriveLetter) { Registrar-Log "Nao foi possivel montar a imagem do Office." "ERRO"; return $false }

        $setupPath = "$($volume.DriveLetter):\Office\Setup64.exe"
        if (!(Test-Path $setupPath)) { Registrar-Log "Setup64.exe nao encontrado em $setupPath" "ERRO"; return $false }

        # Quando termina, o Setup fica parado na tela "Tudo pronto" esperando alguem fechar
        $jobFechar = Start-Job -ScriptBlock {
            for ($i = 0; $i -lt 180; $i++) {
                Start-Sleep -Seconds 5
                $procs = Get-Process | Where-Object { $_.ProcessName -like "*Setup*" -or $_.ProcessName -like "*ClickToRun*" }
                foreach ($p in $procs) {
                    if ($p.MainWindowTitle -match "Tudo pronto|You're all set|conclu") {
                        $p | Stop-Process -Force -ErrorAction SilentlyContinue
                        return
                    }
                }
            }
        }

        Registrar-Log "Executando Setup do Office..."
        Start-Process "cmd.exe" -ArgumentList "/c `"$setupPath`"" -Wait
        Registrar-Log "Office finalizado."
        return $true
    } finally {
        if ($jobFechar) {
            Stop-Job $jobFechar -ErrorAction SilentlyContinue
            Remove-Job $jobFechar -Force -ErrorAction SilentlyContinue
        }
        Dismount-DiskImage -ImagePath $pathImg -ErrorAction SilentlyContinue | Out-Null
    }
}

function Executar-Instalacao {
    param ($Item)

    $Nome = $Item.Nome
    if (!$Item -or $Item.Tipo -in "ALL", "NENHUM") { return $true }

    if ($Item.Verifica -and (Test-Path $Item.Verifica)) {
        Registrar-Log "[PULADO] $Nome ja instalado."
        return $true
    }

    Registrar-Log "-> Processando: $Nome..."
    $script:ItemAtual = $Nome
    $sucesso = $false
    $usarBackup = $false
    $caminhoUsado = $null

    if ($Nome -like "*Lightshot*") { Stop-Process -Name "Lightshot", "5.4.0.35" -Force -ErrorAction SilentlyContinue }

    try {
        switch ($Item.Tipo) {
            "WIN_FEATURE" {
                $sucesso = Instalar-DotNet35 -InstaladorOffline $Item.ID
            }

            "OFFICE" {
                $sucesso = Instalar-Office -Arquivo $Item.ID
            }

            "LOCAL_INTERATIVO" {
                $caminho = Resolver-Caminho $Item.ID
                if (!$caminho) { Registrar-Log "Instalador nao encontrado: $($Item.ID)" "ERRO"; break }
                $pasta = Split-Path -Parent $caminho

                if ($Nome -like "*Endpoint Encryption*") {
                    $caminhoTxt = Join-Path $pasta "Endpoint Encryption.txt"
                    if (Test-Path $caminhoTxt) {
                        Registrar-Log "Abrindo arquivo de instrucoes..."
                        Start-Process "notepad.exe" -ArgumentList "`"$caminhoTxt`""
                    } else {
                        Registrar-Log "Arquivo 'Endpoint Encryption.txt' nao encontrado." "AVISO"
                    }
                }

                Write-Host " [AGUARDANDO] Instale o $Nome manualmente." -ForegroundColor Yellow
                Write-Host " [AVISO] O script so continua quando o instalador for FECHADO." -ForegroundColor Yellow
                Start-Process -FilePath $caminho -WorkingDirectory $pasta -Wait
                $sucesso = $true
                Registrar-Log "$Nome finalizado."
            }

            "WINGET" {
                if (-not $global:TemInternet) { Registrar-Log "Sem internet, usando instalador offline..." "AVISO"; $usarBackup = $true; break }
                if (-not (Get-Command "winget" -ErrorAction SilentlyContinue)) { Registrar-Log "Winget nao encontrado, usando instalador offline..." "AVISO"; $usarBackup = $true; break }

                $argsWinget = "install --id $($Item.ID) -e --silent --accept-package-agreements --accept-source-agreements --source winget"
                $p = Start-Process -FilePath "winget" -ArgumentList $argsWinget -NoNewWindow -Wait -PassThru
                if ($p.ExitCode -eq 0) { $sucesso = $true; Registrar-Log "$Nome instalado via winget." }
                elseif ($p.ExitCode -eq -1978335189) { $sucesso = $true; Registrar-Log "$Nome ja esta atualizado." }
                else { Registrar-Log "Winget falhou para $Nome (codigo $($p.ExitCode)), usando instalador offline..." "AVISO"; $usarBackup = $true }
            }

            "LOCAL" {
                $caminho = Resolver-Caminho $Item.ID
                if (!$caminho) { Registrar-Log "Instalador nao encontrado: $($Item.ID)" "ERRO"; break }
                $caminhoUsado = $caminho
                $sucesso = Iniciar-Instalador -Caminho $caminho -Argumentos $Item.Args -Nome $Nome
                if ($sucesso) { Registrar-Log "$Nome finalizado." }
            }

            default {
                Registrar-Log "Tipo desconhecido '$($Item.Tipo)' em $Nome." "ERRO"
            }
        }

        if ($usarBackup) {
            $caminho = Resolver-Caminho $Item.ID_Backup
            if (!$Item.ID_Backup) {
                Registrar-Log "Sem instalador offline configurado para $Nome." "ERRO"
            } elseif (!$caminho) {
                Registrar-Log "Instalador offline nao encontrado: $($Item.ID_Backup)" "ERRO"
            } else {
                Registrar-Log " -> Usando instalador offline..."
                $caminhoUsado = $caminho
                $sucesso = Iniciar-Instalador -Caminho $caminho -Argumentos $Item.Args_Backup -Nome $Nome
                if ($sucesso) { Registrar-Log " [SUCESSO] $Nome via instalador offline." }
            }
        }

        if ($sucesso) {
            if ($Nome -like "*TeamViewer*" -and $caminhoUsado) {
                $arquivoReg = Join-Path (Split-Path -Parent $caminhoUsado) "TeamViewer_Settings.reg"
                if (Test-Path $arquivoReg) {
                    Registrar-Log "Importando configuracoes do TeamViewer..."
                    Start-Process "reg.exe" -ArgumentList "import `"$arquivoReg`"" -Wait -NoNewWindow
                    Restart-Service "TeamViewer" -ErrorAction SilentlyContinue
                }
            }
            if ($Nome -like "*VPN CheckPoint*") {
                Start-Sleep -Seconds 10
                $tracPath = "C:\Program Files (x86)\CheckPoint\Endpoint Security\Endpoint Connect\trac.exe"
                if (Test-Path $tracPath) {
                    Registrar-Log "Cadastrando site da VPN ($ServidorVPN)..."
                    Start-Process $tracPath -ArgumentList "create -s $ServidorVPN" -NoNewWindow -Wait
                }
            }
        }
    } catch {
        Registrar-Log "Falha critica em [$Nome]: $_" "ERRO"
        $sucesso = $false
    } finally {
        $script:ItemAtual = $null
    }
    return $sucesso
}

function Executar-SeNecessario {
    # Pula o que ja foi processado antes de um reboot inesperado e marca o item ao terminar
    param ($Estado, $Item)
    if (!$Item) { return }
    if (@($Estado.Processados) -contains $Item.Nome) {
        Registrar-Log "[PULADO] $($Item.Nome) ja foi processado antes do ultimo reboot."
        return
    }
    $null = Executar-Instalacao -Item $Item
    $Estado.Processados = @(@($Estado.Processados) | Where-Object { $_ }) + $Item.Nome
    Salvar-Estado $Estado
}

function Limpar-AutoLogon {
    Set-ItemProperty $WinlogonPath "AutoAdminLogon" "0"
    Remove-ItemProperty $WinlogonPath -Name "DefaultPassword" -ErrorAction SilentlyContinue
    Remove-ItemProperty $WinlogonPath -Name "AutoLogonCount" -ErrorAction SilentlyContinue
    Remove-ItemProperty $RunOncePath -Name $RunOnceNome -ErrorAction SilentlyContinue
    Remove-Item $ArquivoEstado -ErrorAction SilentlyContinue
}

# ===============================================================
# FASE 2 - depois do reboot
# ===============================================================
if (Test-Path $ArquivoEstado) {
    Write-Host "`n==========================================================="
    Write-Host "   SISTEMA REINICIADO. RETOMANDO INSTALACAO AUTOMATICA..."
    Write-Host "===========================================================" -ForegroundColor Green

    # O Windows apaga a entrada do RunOnce assim que ela roda. Registra de novo para o
    # caso de algum instalador reiniciar a maquina no meio; e removida no final.
    Set-ItemProperty $RunOncePath -Name $RunOnceNome -Value $ComandoRunOnce

    Write-Host "Verificando conexao..." -ForegroundColor DarkGray
    $global:TemInternet = Testar-Internet -Tentativas 6
    if ($global:TemInternet) { Write-Host " [OK] Conectado." -ForegroundColor Green }
    else { Write-Host " [!] SEM INTERNET. Usando apenas instaladores offline." -ForegroundColor Yellow }

    try {
        $Estado = Get-Content $ArquivoEstado -Raw | ConvertFrom-Json
        foreach ($campo in "Processados", "Retomadas") {
            if (-not $Estado.PSObject.Properties[$campo]) { $Estado | Add-Member -NotePropertyName $campo -NotePropertyValue $null }
        }
        $Estado.Retomadas = [int]$Estado.Retomadas + 1
        Salvar-Estado $Estado

        if ($Estado.Retomadas -gt $MaxRetomadas) {
            throw "A fase 2 ja recomecou $MaxRetomadas vezes (algum instalador esta reiniciando a maquina). Abortando para nao entrar em loop."
        }

        Registrar-Log "=== RETOMANDO INSTALACOES (execucao $($Estado.Retomadas), HOSTNAME: $env:COMPUTERNAME) ==="

        foreach ($app in $Estado.Basicos) {
            Executar-SeNecessario -Estado $Estado -Item $app
        }

        if ($Estado.Office) {
            Executar-SeNecessario -Estado $Estado -Item ([PSCustomObject]@{ Nome = "Microsoft Office"; Tipo = "OFFICE"; ID = $Estado.Office })
        }

        if ($Estado.Seguranca) {
            Write-Host "`n=== SEGURANCA ===" -ForegroundColor Cyan
            foreach ($item in $Estado.Seguranca) {
                if ($item.Nome -like "*Endpoint Encryption*") {
                    $preReq = [PSCustomObject]@{
                        Nome = "Pre-Req .NET 3.5"; Tipo = "WIN_FEATURE"
                        ID   = "$ProgramsDir\12 - Endpoint Encryption\1 - NET_Framework_3.5_off_ W_10_11.exe"
                    }
                    Executar-SeNecessario -Estado $Estado -Item $preReq
                }
                Executar-SeNecessario -Estado $Estado -Item $item
            }
        }

        Registrar-Log "INSTALACAO CONCLUIDA."
    } catch {
        Registrar-Log "ERRO FATAL AO RETOMAR SCRIPT: $_" "ERRO"
    } finally {
        Write-Host "Limpando arquivos temporarios e AutoLogon..." -ForegroundColor Yellow
        Limpar-AutoLogon
    }

    Write-Host "Configuracao finalizada. Confira os logs em $LogDir." -ForegroundColor Green
    Write-Host "Pressione qualquer tecla para sair..."
    $null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
    exit 0
}

# ===============================================================
# FASE 1 - configuracao e selecao
# ===============================================================
Write-Host "=== CONFIGURACAO DE SISTEMA (FASE 1/2) ===" -ForegroundColor Cyan

$resp = Read-Host "Renomear maquina? (S/N)"
if ($resp -match '^\s*s') {
    while ($true) {
        $novoNome = Read-Host "Digite o PATRIMONIO (ex: ABCDEF123456) ou deixe vazio para pular"
        if ([string]::IsNullOrWhiteSpace($novoNome)) { Write-Host " Renomeacao pulada." -ForegroundColor Yellow; break }
        $novoNome = $novoNome.Trim()
        if ($novoNome -notmatch '^[A-Za-z]{6}[0-9]{6}$') { Write-Host " [!] Use 6 letras e 6 numeros." -ForegroundColor Red; continue }
        try {
            Rename-Computer -NewName $novoNome -Force -ErrorAction Stop
            Write-Host " [OK] Nome agendado: $novoNome (aplica depois do reboot)" -ForegroundColor Green
            break
        } catch { Write-Host "Erro ao renomear: $_" -ForegroundColor Red }
    }
}

Write-Host "`n-----------------------------------------------------------"
$respAdmin = Read-Host "Configurar usuario ADMIN ($UsuarioAdmin) e AutoLogon? (S/N)"
if ($respAdmin -match '^\s*s') {
    while ($true) {
        $senhaSecure = Read-Host "Senha do $UsuarioAdmin" -AsSecureString
        $confirmacao = Read-Host "Confirme a senha" -AsSecureString
        $senhaTexto = Converter-SenhaTexto $senhaSecure
        if ($senhaTexto.Length -gt 0 -and $senhaTexto -ceq (Converter-SenhaTexto $confirmacao)) { break }
        Write-Host " [!] As senhas nao conferem ou estao vazias. Tente de novo." -ForegroundColor Red
    }

    Write-Host "Configurando Admin e Registro..." -ForegroundColor Cyan
    try {
        $adminLocal = Get-LocalUser | Where-Object { $_.SID -like "*-500" }
        if (-not $adminLocal) { throw "Conta de administrador built-in nao encontrada." }
        if ($adminLocal.Name -ne $UsuarioAdmin) {
            Rename-LocalUser -InputObject $adminLocal -NewName $UsuarioAdmin -ErrorAction Stop
        }
        Set-LocalUser -Name $UsuarioAdmin -Password $senhaSecure -PasswordNeverExpires $true
        Enable-LocalUser -Name $UsuarioAdmin

        Set-ItemProperty $WinlogonPath "AutoAdminLogon" "1"
        Set-ItemProperty $WinlogonPath "DefaultUserName" $UsuarioAdmin
        Set-ItemProperty $WinlogonPath "DefaultPassword" $senhaTexto
        # Garantia caso o script nao chegue ao fim: depois de 3 logons automaticos
        # o proprio Windows desliga o AutoLogon e apaga a senha do registro
        Set-ItemProperty $WinlogonPath "AutoLogonCount" 3 -Type DWord

        Set-ItemProperty $WinlogonPath "EnableFirstLogonAnimation" "0"
        $OOBEPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE"
        if (!(Test-Path $OOBEPath)) { New-Item -Path $OOBEPath -Force | Out-Null }
        Set-ItemProperty $OOBEPath "DisablePrivacyExperience" "1"
    } catch {
        Write-Host "Erro ao configurar usuario: $_" -ForegroundColor Red
    } finally {
        Remove-Variable senhaTexto -ErrorAction SilentlyContinue
    }
}

Write-Host "`n==========================================================="
Write-Host " SELECIONE OS PROGRAMAS PARA INSTALAR APOS O REINICIO"
Write-Host "===========================================================" -ForegroundColor Cyan
Start-Sleep 1

$CatalogoBasico = @(
    [PSCustomObject]@{ Nome = ">> SELECIONAR TODOS (Dessa Lista)"; Tipo = "ALL"; ID = ""; Verifica = ""; ID_Backup = ""; Args_Backup = "" },
    [PSCustomObject]@{ Nome = ">> NENHUM (Pular Selecao)"; Tipo = "NENHUM"; ID = ""; Verifica = ""; ID_Backup = ""; Args_Backup = "" },
    [PSCustomObject]@{ Nome = "7-Zip";             Tipo = "WINGET"; ID = "7zip.7zip";             Verifica = "C:\Program Files\7-Zip\7zFM.exe"; ID_Backup = "$ProgramsDir\01 - 7zip\7z2409-x64.exe"; Args_Backup = "/S" },
    [PSCustomObject]@{ Nome = "Google Chrome";     Tipo = "WINGET"; ID = "Google.Chrome";         Verifica = "C:\Program Files\Google\Chrome\Application\chrome.exe"; ID_Backup = "$ProgramsDir\02 - Navegadores\01 - Google\ChromeSetup.exe"; Args_Backup = "/silent /install" },
    [PSCustomObject]@{ Nome = "Mozilla Firefox";   Tipo = "WINGET"; ID = "Mozilla.Firefox";       Verifica = "C:\Program Files\Mozilla Firefox\firefox.exe"; ID_Backup = "$ProgramsDir\02 - Navegadores\02 - Mozila Firefox\Firefox Installer.exe"; Args_Backup = "/S" },
    [PSCustomObject]@{ Nome = "Lightshot";         Tipo = "WINGET"; ID = "Skillbrains.Lightshot"; Verifica = "C:\Program Files (x86)\Skillbrains\lightshot\Lightshot.exe"; ID_Backup = "$ProgramsDir\05 - Programa Print\setup-lightshot.exe"; Args_Backup = "/VERYSILENT /NORESTART /SUPPRESSMSGBOXES" },
    [PSCustomObject]@{ Nome = "Zoom Meetings";     Tipo = "WINGET"; ID = "Zoom.Zoom";             Verifica = "C:\Program Files\Zoom\bin\Zoom.exe"; ID_Backup = "$ProgramsDir\00 - Zoom\ZoomInstallerFull.msi"; Args_Backup = "/qn" },
    [PSCustomObject]@{ Nome = "Adobe Reader DC";   Tipo = "LOCAL";  ID = "$ProgramsDir\03 - PDF\AcroRdrDC2500120432_pt_BR.exe"; Args = "/sAll /rs /msi EULA_ACCEPT=YES"; Verifica = "C:\Program Files\Adobe\Acrobat DC\Reader\AcroRd32.exe"; ID_Backup = $null; Args_Backup = $null },
    [PSCustomObject]@{ Nome = "PDF Creator";       Tipo = "LOCAL";  ID = "$ProgramsDir\04 - PDF Creator\PDFCreator-5_3_1-Setup.exe"; Args = '/VERYSILENT /NORESTART /COMPONENTS="program"'; Verifica = "C:\Program Files\PDFCreator\PDFCreator.exe"; ID_Backup = $null; Args_Backup = $null },
    [PSCustomObject]@{ Nome = "TeamViewer Host";   Tipo = "LOCAL";  ID = "$ProgramsDir\08 - Team Viewer\Host\TeamViewer_Host.msi"; Args = "/qn"; Verifica = "C:\Program Files\TeamViewer\TeamViewer.exe"; ID_Backup = $null; Args_Backup = $null },
    [PSCustomObject]@{ Nome = "VPN CheckPoint";    Tipo = "LOCAL";  ID = "$ProgramsDir\06 - VPN\E88.50_CheckPointVPN.msi"; Args = "/qn"; Verifica = "C:\Program Files (x86)\CheckPoint\Endpoint Security\Endpoint Connect\trac.exe"; ID_Backup = $null; Args_Backup = $null }
)
$ListaBasicaSel = $CatalogoBasico | Out-GridView -Title "1/3 - SOFTWARES BÁSICOS" -PassThru
if ($ListaBasicaSel.Tipo -contains "ALL") { $ListaBasicaSel = $CatalogoBasico | Where-Object { $_.Tipo -notin "ALL", "NENHUM" } }
elseif ($ListaBasicaSel.Tipo -contains "NENHUM") { $ListaBasicaSel = $null }

$CatalogoOffice = @(
    [PSCustomObject]@{ Nome = ">> NENHUM (Pular Office)"; Arquivo = $null }
    [PSCustomObject]@{ Nome = "Office 2016 (H&B)";        Arquivo = "HomeBusinessRetail_2016.img" }
    [PSCustomObject]@{ Nome = "Office 2019 (H&B)";        Arquivo = "HomeBusiness2019Retail.img" }
    [PSCustomObject]@{ Nome = "Office 2021 (H&B)";        Arquivo = "HomeBusiness2021Retail.img" }
    [PSCustomObject]@{ Nome = "Office 2024 (H&B)";        Arquivo = "HomeBusiness2024Retail.img" }
    [PSCustomObject]@{ Nome = "Office 365 (Business)";    Arquivo = "O365BusinessRetail.img" }
)
$SelecaoOffice = $CatalogoOffice | Out-GridView -Title "2/3 - OFFICE (Apenas Um)" -OutputMode Single
$ArquivoImagemOffice = if ($SelecaoOffice) { $SelecaoOffice.Arquivo } else { $null }

# Verifica: caminho que indica que o programa ja esta instalado (vazio = sempre instala)
$CatalogoSeguranca = @(
    [PSCustomObject]@{ Nome = ">> SELECIONAR TODOS (Dessa Lista)"; Tipo = "ALL"; ID = ""; Verifica = ""; ID_Backup = ""; Args_Backup = "" },
    [PSCustomObject]@{ Nome = ">> NENHUM (Pular Selecao)"; Tipo = "NENHUM"; ID = ""; Verifica = ""; ID_Backup = ""; Args_Backup = "" },
    [PSCustomObject]@{ Nome = "Dell Updates";        Tipo = "WINGET"; ID = "Dell.CommandUpdate.Universal"; Verifica = "C:\Program Files\Dell\CommandUpdate\dcu-cli.exe"; ID_Backup = "$ProgramsDir\07 - Driver DELL\Dell-Command-Update-Windows-Universal-Application_9M35M_WIN_5.4.0_A00.EXE"; Args_Backup = "/s" },
    [PSCustomObject]@{ Nome = "Force 1";             Tipo = "LOCAL";  ID = "$ProgramsDir\09 - Force 1\INSTALADOR.bat"; Args = $null; Verifica = ""; ID_Backup = $null; Args_Backup = $null },
    [PSCustomObject]@{ Nome = "Trend Micro Agent";   Tipo = "LOCAL";  ID = "$ProgramsDir\11 - Trend\agent_cloud_x64.msi"; Args = "/qn"; Verifica = ""; ID_Backup = $null; Args_Backup = $null },
    [PSCustomObject]@{ Nome = "PatchManager";        Tipo = "LOCAL_INTERATIVO"; ID = "$ProgramsDir\10 - PathManager\GAB13020i_Agent.exe"; Args = $null; Verifica = ""; ID_Backup = $null; Args_Backup = $null },
    [PSCustomObject]@{ Nome = "Endpoint Encryption"; Tipo = "LOCAL_INTERATIVO"; ID = "$ProgramsDir\12 - Endpoint Encryption\2 - TMFDEInstall_MB.exe"; Args = $null; Verifica = ""; ID_Backup = $null; Args_Backup = $null }
)
$ListaSegurancaSel = $CatalogoSeguranca | Out-GridView -Title "3/3 - SEGURANÇA E DRIVERS" -PassThru
if ($ListaSegurancaSel.Tipo -contains "ALL") { $ListaSegurancaSel = $CatalogoSeguranca | Where-Object { $_.Tipo -notin "ALL", "NENHUM" } }
elseif ($ListaSegurancaSel.Tipo -contains "NENHUM") { $ListaSegurancaSel = $null }

Write-Host "`nSalvando configuracoes e preparando reinicializacao..." -ForegroundColor Yellow

$EstadoParaSalvar = [PSCustomObject]@{
    Basicos     = $ListaBasicaSel
    Office      = $ArquivoImagemOffice
    Seguranca   = $ListaSegurancaSel
    Processados = @()
    Retomadas   = 0
}
Salvar-Estado $EstadoParaSalvar

Set-ItemProperty $RunOncePath -Name $RunOnceNome -Value $ComandoRunOnce

Write-Host "Tudo pronto! O computador sera reiniciado em 5 segundos." -ForegroundColor Green
Write-Host "Depois do reinicio, faca login (automatico ou com senha) e a instalacao continua sozinha." -ForegroundColor Green
Write-Host "Mantenha o pendrive conectado." -ForegroundColor Yellow

Start-Sleep 5
Restart-Computer -Force
