# AUTOMACAO-FIELD

[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?logo=powershell&logoColor=white)](#requisitos) [![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6)](#requisitos) [![Licença: MIT](https://img.shields.io/badge/Licen%C3%A7a-MIT-yellow.svg)](LICENSE)

[English](README.md) | **Português (Brasil)**

> **Pós-formatação de estações Windows sem ficar de babá da máquina.**

O automacao-field é um conjunto de scripts (PowerShell + Batch) que uso no suporte de campo para deixar uma máquina Windows pronta depois de formatar. Ele renomeia a máquina pelo patrimônio, configura o administrador local, instala os programas escolhidos e **continua sozinho depois do reboot**, sem ninguém precisar ficar na frente da tela.

Antes, era tudo manual: renomear, mexer no admin, instalar uns quinze programas um por um, esperar o Office. Agora o técnico roda um `.bat`, responde duas perguntas, marca o que precisa e vai atender o próximo chamado.

> **Regra central:** toda instalação tem um plano B. Se o winget falhar ou não houver internet, o script usa o instalador offline do pendrive.

## Fluxo de execução

```text
Fase 1 (antes do reboot)
  1. Renomear     Pede o patrimônio (6 letras + 6 números) e agenda o novo nome.
  2. Admin local  Pede a senha, renomeia a conta built-in para admin.local e liga o AutoLogon.
  3. Seleção      Três janelas Out-GridView: programas básicos, Office e segurança/drivers.
  4. Estado       Salva as escolhas em C:\Setup_Temp\setup_state.json, registra o RunOnce e reinicia.

Fase 2 (depois do reboot)
  5. Retomada     Logon automático, o RunOnce chama o script de novo e ele lê o estado.
  6. Instalação   Básicos -> Office -> segurança, marcando cada item como processado.
  7. Limpeza      Desliga o AutoLogon, apaga a senha do registro, o RunOnce e o arquivo de estado.
```

```mermaid
flowchart LR
    A[Instalacao.bat<br/>pede elevação] --> B[Fase 1<br/>nome, admin, seleção]
    B --> C[Salva estado<br/>+ RunOnce]
    C --> D((Reboot))
    D --> E[Fase 2<br/>lê o estado]
    E --> F{Próximo item}
    F -->|já processado| F
    F --> G[winget]
    G -->|falhou / sem internet| H[instalador offline]
    G --> I[marca como processado]
    H --> I
    I --> F
    I -->|reboot inesperado| D
    F -->|fim| J[Limpeza<br/>AutoLogon, senha, estado]
```

## Como cada programa é instalado

| Tipo | Comportamento |
|---|---|
| `WINGET` | Tenta `winget install`. Se não houver internet, se o winget não existir ou se der erro, cai para o instalador em `ID_Backup`. |
| `LOCAL` | Roda direto o instalador da pasta `Programas DTI` (`.msi`, `.exe` ou `.bat`). MSI sempre recebe `/norestart`. |
| `LOCAL_INTERATIVO` | Abre o instalador e espera o técnico concluir e fechar a janela. |
| `WIN_FEATURE` | Habilita o .NET 3.5 pelo DISM; se falhar, usa o instalador offline. |
| `OFFICE` | Monta o `.img` escolhido e roda o `Setup64.exe`. |

Casos com tratamento próprio:

| Programa | O que o script faz |
|---|---|
| **Lightshot** | O instalador trava no final, então é encerrado depois de 15 segundos. |
| **Office** | Fecha sozinho a janela "Tudo pronto" que o Setup deixa aberta. |
| **.NET 3.5** | Libera o WSUS só durante o DISM (máquina no domínio não consegue baixar de outro jeito). O instalador offline não tem modo silencioso, então o script confirma as telas com ENTER. |
| **Endpoint Encryption** | Instala o .NET 3.5 antes, abre o `.txt` com o passo a passo e espera a instalação manual. |
| **TeamViewer** | Importa o `TeamViewer_Settings.reg` se ele estiver na pasta do instalador. |
| **VPN Check Point** | Cadastra o site definido em `$ServidorVPN` via `trac.exe`. |

Programas que já estão instalados (pelo caminho em `Verifica`) são pulados.

## Requisitos

- Windows 10 ou 11.
- PowerShell 5.1 (já vem no Windows).
- Conta com permissão de administrador (o `.bat` pede elevação sozinho).
- Opcional: internet e winget. Sem eles, tudo vem da pasta `Programas DTI`.

## Uso

1. Copie o `Instalacao.bat` e o `Setup_Master_DTI.ps1` para uma pasta `Scripts` no pendrive (ou num compartilhamento), com a pasta `Programas DTI` ao lado (veja a [estrutura](#estrutura-de-pastas)).
2. Ajuste as [configurações](#configuração) no topo do `Setup_Master_DTI.ps1`.
3. Rode o `Instalacao.bat` na máquina formatada.
4. Responda as perguntas, marque os programas e deixe a máquina reiniciar.

**Mantenha o pendrive conectado depois do reboot:** a fase 2 roda a partir dele.

## Configuração

As variáveis ficam no topo do `Setup_Master_DTI.ps1`:

| Variável | Padrão | Descrição |
|---|---|---|
| `$UsuarioAdmin` | `admin.local` | Nome que a conta de administrador built-in (SID `-500`) recebe. |
| `$ServidorVPN` | `vpn.suaempresa.com` | Site cadastrado no cliente da VPN Check Point. **Troque pelo da empresa.** |
| `$MaxRetomadas` | `5` | Quantas vezes a fase 2 pode recomeçar por reboot antes de desistir. |
| `$TempDir` | `C:\Setup_Temp` | Onde fica o arquivo de estado entre os reboots. |
| `$LogDir` | `C:\Logs_Setup` | Pasta dos logs. |

A senha do administrador **não fica no script**: ela é pedida na hora, com confirmação.

Os programas ficam em três listas no mesmo arquivo: `$CatalogoBasico`, `$CatalogoOffice` e `$CatalogoSeguranca`. Para adicionar um programa, basta incluir uma linha:

```powershell
[PSCustomObject]@{ Nome = "7-Zip"; Tipo = "WINGET"; ID = "7zip.7zip"; Verifica = "C:\Program Files\7-Zip\7zFM.exe"; ID_Backup = "$ProgramsDir\01 - 7zip\7z2409-x64.exe"; Args_Backup = "/S" }
```

| Campo | Uso |
|---|---|
| `Nome` | Texto exibido na seleção e nos logs. |
| `Tipo` | `WINGET`, `LOCAL` ou `LOCAL_INTERATIVO`. |
| `ID` | ID do pacote no winget ou caminho do instalador local. |
| `Args` | Argumentos do instalador local (modo silencioso). |
| `Verifica` | Caminho que indica que o programa já está instalado. Vazio = sempre instala. |
| `ID_Backup` / `Args_Backup` | Instalador offline e seus argumentos, usados quando o winget não dá certo. |

## Estrutura de pastas

O script procura os instaladores em `..\Programas DTI`, a partir da pasta onde ele está:

```text
.
├── Scripts/
│   ├── Instalacao.bat          Ponto de entrada: pede elevação e chama o .ps1
│   └── Setup_Master_DTI.ps1    Toda a lógica das duas fases
└── Programas DTI/              Instaladores offline
    ├── 00 - Zoom/
    ├── 01 - 7zip/
    ├── 02 - Navegadores/
    ├── ...
    └── Microsoft Office/
        ├── HomeBusiness2021Retail.img
        └── ...
```

Os nomes de pasta e arquivo precisam bater com os caminhos dos catálogos.

## Logs

| Arquivo | Conteúdo |
|---|---|
| `C:\Logs_Setup\Setup_Geral.log` | Tudo o que aconteceu, com data e hora. |
| `C:\Logs_Setup\Erros_Individuais\<programa>.txt` | Um arquivo por programa que deu erro, para achar a falha rápido. |

## Segurança

- **Senha do AutoLogon:** enquanto a fase 2 não termina, a senha fica em texto puro em `Winlogon\DefaultPassword`, que é como o AutoLogon do Windows funciona. Ela é apagada no final, mesmo se der erro.
- **Limite de AutoLogon:** o AutoLogon é configurado para valer só 3 logons. Se o script morrer no meio, o próprio Windows desliga e apaga a senha.
- **Hash do winget:** a verificação de hash fica ligada. Um pacote que falhe nisso cai para o instalador offline, em vez de ser instalado sem conferência.
- **WSUS:** a política só é desligada durante o DISM do .NET 3.5 e volta ao valor original logo em seguida.

## Decisões de projeto

- **Duas fases com reboot no meio.** Renomear a máquina só vale depois de reiniciar, e alguns instaladores dependem disso. Separar em duas fases deixa a parte interativa toda no começo; depois a máquina segue sozinha.
- **Estado em JSON, progresso item a item.** Cada programa é marcado como processado assim que termina. Se um instalador reiniciar a máquina, a fase 2 recomeça de onde parou, sem instalar tudo de novo.
- **O RunOnce é registrado de novo na fase 2.** O Windows apaga a entrada assim que ela roda; sem isso, um reboot inesperado deixaria a máquina parada com o AutoLogon ligado.
- **Online primeiro, offline sempre disponível.** O winget traz a versão mais recente, mas rede de cliente é imprevisível. O pendrive garante que a instalação termina.
- **Teste de internet por HTTP, não por ping.** ICMP costuma ser bloqueado em rede corporativa. O teste tenta algumas vezes porque logo depois do reboot o Wi-Fi ainda pode não ter conectado.
- **Seleção com Out-GridView.** Já vem no Windows, dá para marcar vários itens e não precisa de nenhuma dependência.

## Limitações conhecidas

- A fase 2 roda a partir do pendrive ou do compartilhamento. Se a letra da unidade mudar ou a rede não estiver montada no logon, ela não retoma.
- O cadastro da VPN (`trac create`) pode pedir para aceitar o fingerprint do servidor no console.
- O instalador offline do .NET 3.5 é automatizado com ENTER a cada 30 segundos, o que depende da ordem das telas.

## Licença

Este projeto está sob a licença MIT. Veja [LICENSE](LICENSE) para mais detalhes.
