# automacao-field

Script que eu uso no suporte de campo para deixar uma máquina Windows pronta depois de formatar. Antes era tudo na mão: renomear, mexer no admin local, instalar uns quinze programas um por um, esperar o Office... Agora é rodar um `.bat`, responder duas perguntas, marcar o que precisa e deixar a máquina trabalhando sozinha.

Testado no Windows 10 e no Windows 11.

## Como funciona

O processo roda em duas etapas, com um reboot no meio.

**Antes do reboot**

1. Pergunta se quer renomear a máquina (o nome precisa ter 6 letras + 6 números, que é o padrão de patrimônio que usamos).
2. Pergunta se quer configurar o administrador local. Se sim, pede a senha (duas vezes), renomeia a conta built-in para `admin.local`, ativa a conta e liga o AutoLogon.
3. Abre três janelas de seleção (`Out-GridView`): programas básicos, versão do Office e programas de segurança/drivers.
4. Salva o que foi escolhido em `C:\Setup_Temp\setup_state.json`, registra o script no `RunOnce` e reinicia.

**Depois do reboot**

A máquina entra sozinha com o admin, o script volta a rodar e instala tudo que foi marcado. No fim, desliga o AutoLogon, apaga a senha do registro e remove o arquivo de estado.

Se algum instalador reiniciar a máquina no meio do caminho, o script volta de onde parou e pula o que já tinha sido feito. Se isso acontecer mais de 5 vezes, ele desiste para não ficar em loop.

## Instalação dos programas

Para cada programa o script tenta primeiro pelo **winget**. Se não tiver internet, se o winget não existir ou se a instalação falhar, ele usa o instalador que estiver na pasta `Programas DTI`. Programas que estão marcados como `LOCAL` vão direto para o instalador da pasta.

Alguns casos têm tratamento próprio, porque não funcionam do jeito normal:

- **Lightshot**: o instalador trava no final, então ele é encerrado depois de 15 segundos.
- **Office**: monta o `.img` escolhido, roda o `Setup64.exe` e fecha a janela de "Tudo pronto" quando aparece.
- **.NET 3.5**: tenta pelo DISM liberando o WSUS temporariamente (senão a máquina no domínio não consegue baixar); se não der, usa o instalador offline.
- **Endpoint Encryption**: precisa ser instalado à mão. O script abre um `.txt` com o passo a passo e espera o instalador ser fechado.
- **TeamViewer**: depois de instalar, importa o `TeamViewer_Settings.reg` se ele estiver na mesma pasta do instalador.
- **VPN Check Point**: depois de instalar, cadastra o site configurado em `$ServidorVPN`.

Programas que já estão instalados (pelo caminho do executável) são pulados.

## Estrutura de pastas

O script procura os instaladores em `..\Programas DTI` a partir da pasta onde ele está. Num pendrive ou compartilhamento fica assim:

```text
.
├── Scripts/
│   ├── Instalacao.bat
│   └── Setup_Master_DTI.ps1
└── Programas DTI/
    ├── 00 - Zoom/
    ├── 01 - 7zip/
    ├── 02 - Navegadores/
    ├── ...
    └── Microsoft Office/
        ├── HomeBusiness2021Retail.img
        └── ...
```

Os nomes de pasta e de arquivo precisam bater com os caminhos do catálogo dentro do `.ps1` (`$CatalogoBasico`, `$CatalogoOffice` e `$CatalogoSeguranca`). Para adicionar ou trocar um programa é só editar essas listas.

## Uso

1. Copie a pasta para o pendrive (ou deixe num compartilhamento).
2. Confira as duas variáveis no topo do `.ps1`: `$UsuarioAdmin` e `$ServidorVPN` (o padrão é `vpn.suaempresa.com`, troque pelo da empresa). A senha do admin não fica no script, ela é pedida na hora.
3. Rode o `Instalacao.bat`. Ele pede elevação sozinho e chama o PowerShell com `-ExecutionPolicy Bypass`.
4. Responda as perguntas, marque os programas e espere.

**O pendrive precisa continuar conectado depois do reboot**, porque o script retoma a partir dele.

## Logs

- `C:\Logs_Setup\Setup_Geral.log`: tudo o que aconteceu.
- `C:\Logs_Setup\Erros_Individuais\`: um arquivo por programa que deu erro.

## Cuidados

- Enquanto a etapa 2 não termina, a senha do admin fica em texto puro no registro (`Winlogon\DefaultPassword`), que é como o AutoLogon do Windows funciona. Ela é apagada no final. Como garantia, o AutoLogon também é configurado para valer só 3 vezes: depois disso o próprio Windows desliga e apaga a senha.
- O winget roda com a verificação de hash ligada. Se algum pacote falhar por causa disso, o script usa o instalador offline.
