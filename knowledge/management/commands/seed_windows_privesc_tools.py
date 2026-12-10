"""Adiciona ferramentas e comandos de Windows PrivEsc à categoria WINDOWS PRIVILEGE ESCALATION sem duplicar comandos."""

from django.core.management.base import BaseCommand
from django.utils.text import slugify
from knowledge.models import CommandSnippet, PhaseCategory, Tool


WIN_PRIVESC_TOOLS = [
    (
        "WinPEAS",
        "Windows Local Enumeration",
        "Executável de enumeração local para Windows que destaca serviços, permissões, tokens e configurações.",
        "Levantar configurações locais e possíveis vetores de escalonamento em hosts Windows autorizados.",
        "Após obter acesso em um host Windows no escopo.",
        ".\\winpeas.exe [opcoes]",
        "quiet, servicesinfo, userinfo.",
        ".\\winpeas.exe quiet",
        "Utilize apenas em ambientes autorizados e revise cada achado antes de testar.",
        "https://github.com/peass-ng/PEASS-ng/tree/master/winPEAS",
        "windows-privesc, winpeas, windows, enumeration",
        [
            ("Executar WinPEAS padrão", "basic", ".\\winpeas.exe", "Executa a enumeração local padrão do WinPEAS."),
            ("Executar WinPEAS em modo quiet", "basic", ".\\winpeas.exe quiet", "Reduz ruído visual focando nos destaques."),
            ("Executar módulo servicesinfo do WinPEAS", "intermediate", ".\\winpeas.exe servicesinfo", "Foca na enumeração de serviços e configurações relacionadas."),
            ("Executar módulo userinfo do WinPEAS", "basic", ".\\winpeas.exe userinfo", "Foca em informações de usuário, grupos e contexto local."),
        ],
    ),
    (
        "PowerUp",
        "PowerShell Windows PrivEsc Checks",
        "Script PowerShell com verificações de configurações locais e serviços em sistemas Windows.",
        "Identificar serviços, caminhos sem aspas e permissões de arquivos de serviço em hosts Windows.",
        "Em sessões PowerShell em hosts Windows autorizados.",
        "Import-Module .\\PowerUp.ps1",
        "Import-Module .\\PowerUp.ps1, Invoke-AllChecks, Get-ModifiableServiceFile, Get-UnquotedService.",
        "Import-Module .\\PowerUp.ps1 && Invoke-AllChecks",
        "Verifique políticas de execução PowerShell e use apenas em escopo autorizado.",
        "https://github.com/PowerShellMafia/PowerSploit/tree/master/Privesc",
        "windows-privesc, powerup, powershell, services, windows",
        [
            ("Importar módulo PowerUp.ps1", "basic", "Import-Module .\\PowerUp.ps1", "Carrega os comandos do PowerUp na sessão PowerShell."),
            ("Executar todas as checagens do PowerUp", "intermediate", "Invoke-AllChecks", "Roda o conjunto de verificações padrão do PowerUp."),
            ("Listar arquivos de serviço modificáveis (Get-ModifiableServiceFile)", "intermediate", "Get-ModifiableServiceFile", "Identifica executáveis/arquivos de serviço com permissões permissivas."),
            ("Listar serviços com caminho sem aspas (Get-UnquotedService)", "basic", "Get-UnquotedService", "Busca serviços cujo caminho executável não está entre aspas e contém espaços."),
        ],
    ),
    (
        "Seatbelt",
        "Windows Host & Posture Audit",
        "Ferramenta C#/.NET para coleta de informações de sistema, usuário e configurações em Windows.",
        "Inspecionar grupos de configuração (all, System, User) em hosts Windows autorizados.",
        "Durante enumeração local em hosts Windows no escopo.",
        ".\\Seatbelt.exe <grupo>",
        "-group=all, System, User.",
        ".\\Seatbelt.exe -group=all",
        "A saída pode ser extensa; selecione o grupo apropriado ao objetivo da análise.",
        "https://github.com/GhostPack/Seatbelt",
        "windows-privesc, seatbelt, windows, audit",
        [
            ("Executar Seatbelt com todos os grupos (-group=all)", "intermediate", ".\\Seatbelt.exe -group=all", "Executa todos os grupos de verificação disponíveis no Seatbelt."),
            ("Executar grupo System no Seatbelt", "basic", ".\\Seatbelt.exe System", "Coleta informações relacionadas ao sistema operacional e configurações do host."),
            ("Executar grupo User no Seatbelt", "basic", ".\\Seatbelt.exe User", "Coleta informações relacionadas ao usuário atual e ambiente."),
        ],
    ),
    (
        "AccessChk (Sysinternals)",
        "Windows ACL & Permission Checker",
        "Utilitário Sysinternals para inspecionar permissões efetivas de usuários/grupos sobre serviços, arquivos e objetos.",
        "Verificar permissões de escrita/alteração de serviços para usuários ou grupos específicos.",
        "Ao auditar permissões de serviços e objetos no Windows.",
        "accesschk.exe [opcoes]",
        "-uwcqv: serviços graváveis/alteráveis; -qv: consulta detalhada; -c: nome do serviço.",
        "accesschk.exe -uwcqv \"Authenticated Users\" *",
        "Utilize apenas em ambientes autorizados e com binários legítimos do escopo.",
        "https://learn.microsoft.com/en-us/sysinternals/downloads/accesschk",
        "windows-privesc, accesschk, sysinternals, permissions, services",
        [
            ("Verificar serviços modificáveis por Authenticated Users", "intermediate", "accesschk.exe -uwcqv \"Authenticated Users\" *", "Verifica quais serviços podem ser modificados por Authenticated Users."),
            ("Verificar serviços modificáveis por Everyone", "intermediate", "accesschk.exe -uwcqv \"Everyone\" *", "Verifica quais serviços podem ser modificados por Everyone."),
            ("Consultar permissões e detalhes de um serviço específico", "basic", "accesschk.exe -qv \"NT AUTHORITY\\SYSTEM\" -c serviço", "Exibe detalhes e permissões para o serviço informado."),
        ],
    ),
    (
        "Windows Exploit Suggester",
        "Windows Patch & Exploit Lookup",
        "Compara informações de sistema/hotfixes (systeminfo) com base de referência para sugerir potenciais falhas.",
        "Coletar systeminfo e cruzar com base de referência para análise de patches/vulnerabilidades.",
        "Após levantar informações do sistema e patches em host Windows autorizado.",
        "systeminfo > systeminfo.txt / windows-exploit-suggester.py ...",
        "systeminfo > systeminfo.txt, --database database.xlsx, --systeminfo systeminfo.txt.",
        "systeminfo > systeminfo.txt",
        "Valide sempre a versão exata, KB aplicado e compatibilidade antes de concluir qualquer risco.",
        "https://github.com/AonCyberLabs/Windows-Exploit-Suggester",
        "windows-privesc, wes, systeminfo, patches, windows",
        [
            ("Exportar saída de systeminfo para arquivo", "basic", "systeminfo > systeminfo.txt", "Salva as informações do sistema em systeminfo.txt para análise."),
            ("Executar Windows Exploit Suggester com base e systeminfo", "intermediate", "windows-exploit-suggester.py --database database.xlsx --systeminfo systeminfo.txt", "Cruza os dados de systeminfo.txt com a planilha de referência database.xlsx."),
        ],
    ),
    (
        "PrivescCheck",
        "PowerShell Local Privilege Audit",
        "Script PowerShell para auditoria abrangente de configurações locais e possíveis vetores de escalonamento no Windows.",
        "Executar auditoria padrão ou estendida de configurações no host Windows.",
        "Em sessões PowerShell durante enumeração local em Windows autorizado.",
        ".\\PrivescCheck.ps1 / Invoke-PrivescCheck [-Extended]",
        "Invoke-PrivescCheck, Invoke-PrivescCheck -Extended.",
        ".\\PrivescCheck.ps1 && Invoke-PrivescCheck",
        "Utilize apenas em ambientes autorizados e revise os resultados com critério técnico.",
        "https://github.com/itm4n/PrivescCheck",
        "windows-privesc, privesccheck, powershell, windows",
        [
            ("Carregar script PrivescCheck.ps1", "basic", ".\\PrivescCheck.ps1", "Carrega as funções do PrivescCheck na sessão PowerShell."),
            ("Executar auditoria padrão com Invoke-PrivescCheck", "intermediate", "Invoke-PrivescCheck", "Executa verificações padrão de segurança local no Windows."),
            ("Executar auditoria estendida com Invoke-PrivescCheck -Extended", "intermediate", "Invoke-PrivescCheck -Extended", "Executa verificações adicionais e mais abrangentes."),
        ],
    ),
    (
        "SharpUp",
        "C# Windows PrivEsc Audit",
        "Ferramenta em C# que executa verificações de configurações locais e serviços no Windows.",
        "Coletar e auditar potenciais pontos de atenção locais no Windows.",
        "Durante enumeração local em hosts Windows autorizados.",
        ".\\SharpUp.exe [audit]",
        "Execução direta ou com subcomando audit.",
        ".\\SharpUp.exe audit",
        "Use apenas em ambientes autorizados.",
        "https://github.com/GhostPack/SharpUp",
        "windows-privesc, sharpup, windows, audit",
        [
            ("Executar SharpUp padrão", "basic", ".\\SharpUp.exe", "Executa as verificações padrão do SharpUp."),
            ("Executar SharpUp em modo audit", "intermediate", ".\\SharpUp.exe audit", "Roda a rotina de auditoria do SharpUp."),
        ],
    ),
    (
        "PowerShell — informações do sistema",
        "Windows Host, OS & Hotfix Info",
        "Comandos de linha de comando e PowerShell para inspecionar identidade, sistema, hotfixes e instância Win32_OperatingSystem.",
        "Coletar informações completas do sistema operacional e atualizações instaladas no Windows.",
        "No início da enumeração local em hosts Windows.",
        "whoami /all; systeminfo; Get-ComputerInfo; Get-HotFix; Get-CimInstance Win32_OperatingSystem",
        "whoami /all, systeminfo, Get-ComputerInfo, Get-HotFix, Get-CimInstance Win32_OperatingSystem.",
        "Get-ComputerInfo && Get-HotFix",
        "Combina comandos CMD e PowerShell para obter visão detalhada do SO.",
        "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-hotfix",
        "windows-privesc, system-info, powershell, hotfix, win32",
        [
            ("Exibir informações completas do token e usuário (whoami /all)", "basic", "whoami /all", "Mostra usuário, SID, grupos e privilégios da sessão."),
            ("Exibir informações do sistema (systeminfo)", "basic", "systeminfo", "Lista dados gerais do SO, arquitetura e hotfixes."),
            ("Consultar informações do host via Get-ComputerInfo", "basic", "Get-ComputerInfo", "Retorna propriedades detalhadas do sistema no PowerShell."),
            ("Listar atualizações/hotfixes instaladas (Get-HotFix)", "basic", "Get-HotFix", "Exibe hotfixes/KBs aplicados no Windows."),
            ("Consultar Win32_OperatingSystem via Get-CimInstance", "basic", "Get-CimInstance Win32_OperatingSystem", "Exibe versão, build e detalhes do SO via CIM."),
        ],
    ),
    (
        "Usuários e grupos",
        "Windows Local Users, Groups & Token Groups",
        "Comandos para listar usuários locais, grupos locais, grupos do token atual e contas/grupos locais via PowerShell.",
        "Mapear contas locais e pertencimento a grupos no host Windows.",
        "Durante enumeração local de usuários e permissões no Windows.",
        "net user / net localgroup / whoami /groups / Get-LocalUser / Get-LocalGroup",
        "net user, net localgroup, whoami /groups, Get-LocalUser, Get-LocalGroup.",
        "net user && net localgroup administrators && whoami /groups",
        "Verifique especialmente membros de grupos administrativos ou com privilégios elevados.",
        "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.localaccounts/get-localuser",
        "windows-privesc, users, groups, local-accounts, windows",
        [
            ("Listar usuários locais (net user)", "basic", "net user", "Exibe as contas de usuário locais do host."),
            ("Listar grupos locais (net localgroup)", "basic", "net localgroup", "Exibe os grupos locais configurados no host."),
            ("Exibir grupos do token atual (whoami /groups)", "basic", "whoami /groups", "Lista os grupos e SIDs associados à sessão atual."),
            ("Listar usuários locais via PowerShell (Get-LocalUser)", "basic", "Get-LocalUser", "Retorna contas locais e status via PowerShell."),
            ("Listar grupos locais via PowerShell (Get-LocalGroup)", "basic", "Get-LocalGroup", "Retorna grupos locais via PowerShell."),
        ],
    ),
    (
        "Serviços",
        "Windows Services Enumeration",
        "Comandos para consultar serviços, configuração de binário/conta de execução e estado via sc, Get-Service e CIM.",
        "Mapear serviços do Windows, executáveis associados e estados de execução.",
        "Durante análise de serviços e possíveis vetores de escalonamento no Windows.",
        "sc query / sc qc <nome_servico> / Get-Service / Get-CimInstance Win32_Service",
        "sc query, sc qc nome_servico, Get-Service, Get-CimInstance Win32_Service.",
        "Get-CimInstance Win32_Service | Select Name, StartMode, PathName",
        "Inspecione caminhos de executáveis, modo de inicialização e conta de execução dos serviços.",
        "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-service",
        "windows-privesc, services, sc, win32-service, windows",
        [
            ("Listar serviços com sc query", "basic", "sc query", "Exibe serviços ativos e seus estados."),
            ("Consultar configuração de serviço específico (sc qc)", "basic", "sc qc nome_servico", "Mostra caminho do binário, tipo de inicialização e conta do serviço."),
            ("Listar serviços via PowerShell (Get-Service)", "basic", "Get-Service", "Exibe serviços e status no PowerShell."),
            ("Consultar Win32_Service via Get-CimInstance", "intermediate", "Get-CimInstance Win32_Service", "Retorna propriedades completas de serviços incluindo PathName e StartMode."),
        ],
    ),
    (
        "Permissões de serviços",
        "Windows Service & File ACL Inspection",
        "Ferramentas e comandos para verificar permissões de serviços e ACLs de arquivos/diretórios relacionados no Windows.",
        "Auditar permissões de acesso sobre serviços e arquivos de serviço no Windows.",
        "Ao avaliar se contas não privilegiadas podem alterar serviços ou binários.",
        "accesschk.exe -uwcqv <usuario> * / icacls / Get-Acl",
        "accesschk.exe -uwcqv usuario *, icacls, Get-Acl.",
        "icacls \"C:\\caminho\\arquivo\" && Get-Acl \"C:\\caminho\\arquivo\"",
        "Combine verificação de permissão do serviço com a ACL do arquivo executável em disco.",
        "https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/icacls",
        "windows-privesc, service-permissions, icacls, get-acl, accesschk",
        [
            ("Verificar serviços acessíveis por usuário com accesschk", "intermediate", "accesschk.exe -uwcqv usuario *", "Verifica serviços que o usuário informado pode modificar."),
            ("Inspecionar ACL de arquivo com icacls", "basic", "icacls \"C:\\caminho\\arquivo\"", "Exibe permissões NTFS configuradas no caminho especificado."),
            ("Inspecionar ACL via PowerShell (Get-Acl)", "basic", "Get-Acl \"C:\\caminho\\arquivo\"", "Retorna descritor de segurança e regras de acesso do caminho."),
        ],
    ),
    (
        "Tarefas agendadas",
        "Windows Scheduled Tasks Inspection",
        "Comandos para listar tarefas agendadas, detalhes verbosos e informações de execução via schtasks e PowerShell.",
        "Identificar tarefas agendadas e suas configurações/ações no host Windows.",
        "Durante enumeração local de automações e tarefas recorrentes no Windows.",
        "schtasks /query /fo LIST /v / Get-ScheduledTask / Get-ScheduledTaskInfo",
        "schtasks /query /fo LIST /v, Get-ScheduledTask, Get-ScheduledTaskInfo -TaskName \"Nome\".",
        "Get-ScheduledTask | Where-Object {$_.State -ne 'Disabled'}",
        "Revise a ação executada e as permissões nos scripts ou executáveis referenciados.",
        "https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/get-scheduledtask",
        "windows-privesc, scheduled-tasks, schtasks, powershell, windows",
        [
            ("Listar tarefas agendadas em formato lista detalhada", "intermediate", "schtasks /query /fo LIST /v", "Exibe detalhes completos das tarefas agendadas configuradas no host."),
            ("Listar tarefas agendadas via PowerShell (Get-ScheduledTask)", "basic", "Get-ScheduledTask", "Retorna tarefas agendadas e ações associadas no PowerShell."),
            ("Consultar informações de execução de uma tarefa (Get-ScheduledTaskInfo)", "basic", "Get-ScheduledTaskInfo -TaskName \"Nome\"", "Exibe último resultado e horário de execução da tarefa informada."),
        ],
    ),
    (
        "Políticas e privilégios",
        "Windows Privileges, Security Policy & GPO",
        "Inspeção de privilégios do token atual, exportação de política de segurança e relatórios de GPO no Windows.",
        "Verificar privilégios habilitados no token, configurações de segurança e políticas de grupo.",
        "Durante avaliação de privilégios de token e políticas locais/de domínio no Windows.",
        "whoami /priv / secedit /export /cfg security.cfg / gpresult /r / gpresult /h gpresult.html",
        "whoami /priv, secedit /export /cfg security.cfg, gpresult /r, gpresult /h gpresult.html.",
        "whoami /priv && gpresult /r",
        "Observe privilégios como SeImpersonatePrivilege ou SeAssignPrimaryTokenPrivilege e seu estado atual.",
        "https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/gpresult",
        "windows-privesc, privileges, gpo, secedit, gpresult, windows",
        [
            ("Listar privilégios do token atual (whoami /priv)", "basic", "whoami /priv", "Exibe os privilégios do token e se estão Enabled ou Disabled."),
            ("Exportar configuração de segurança local (secedit)", "intermediate", "secedit /export /cfg security.cfg", "Exporta a política de segurança local para security.cfg."),
            ("Exibir resumo de políticas de grupo (gpresult /r)", "basic", "gpresult /r", "Mostra resumo de políticas de grupo aplicadas ao usuário e computador."),
            ("Gerar relatório HTML de políticas de grupo (gpresult /h)", "basic", "gpresult /h gpresult.html", "Salva relatório completo de GPO em gpresult.html."),
        ],
    ),
    (
        "Registro do Windows",
        "Windows Registry Inspection",
        "Consultas ao Registro do Windows para chaves de software e entradas de inicialização automática (Run).",
        "Inspecionar configurações em HKLM/HKCU e entradas de auto-execução no Registro.",
        "Durante enumeração local de configurações e inicialização no Windows.",
        "reg query <CHAVE>",
        "reg query HKLM\\SOFTWARE, reg query HKCU\\SOFTWARE, reg query \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\".",
        "reg query \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\"",
        "Verifique permissões de escrita nas chaves e nos executáveis referenciados.",
        "https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/reg-query",
        "windows-privesc, registry, reg-query, run-keys, windows",
        [
            ("Consultar chave HKLM\\SOFTWARE", "basic", "reg query HKLM\\SOFTWARE", "Lista subchaves e valores sob HKLM\\SOFTWARE."),
            ("Consultar chave HKCU\\SOFTWARE", "basic", "reg query HKCU\\SOFTWARE", "Lista subchaves e valores sob HKCU\\SOFTWARE."),
            ("Consultar chaves Run de inicialização automática", "basic", "reg query \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\"", "Exibe programas configurados para iniciar automaticamente no HKLM."),
        ],
    ),
    (
        "Arquivos e permissões",
        "Windows Files, ACLs & Environment Variables",
        "Inspeção de permissões NTFS, listagem oculta em C:\\, descritores de segurança e variáveis de ambiente no Windows.",
        "Verificar permissões de diretórios/arquivos e variáveis de ambiente no host Windows.",
        "Ao investigar diretórios, arquivos sensíveis ou variáveis de ambiente em Windows.",
        "icacls C:\\caminho / Get-ChildItem C:\\ -Force / Get-Acl C:\\caminho / Get-ChildItem Env:",
        "icacls, Get-ChildItem -Force, Get-Acl, Get-ChildItem Env:.",
        "Get-ChildItem Env: && icacls C:\\caminho",
        "Respeite o escopo e avalie cuidadosamente caminhos e permissões identificadas.",
        "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-childitem",
        "windows-privesc, files, acl, env, powershell, windows",
        [
            ("Verificar permissões NTFS com icacls", "basic", "icacls C:\\caminho", "Exibe permissões configuradas no caminho especificado."),
            ("Listar itens incluindo ocultos em C:\\ (Get-ChildItem -Force)", "basic", "Get-ChildItem C:\\ -Force", "Lista arquivos e diretórios em C:\\ incluindo ocultos e de sistema."),
            ("Consultar ACL via PowerShell (Get-Acl)", "basic", "Get-Acl C:\\caminho", "Exibe o objeto ACL do caminho informado."),
            ("Listar variáveis de ambiente no PowerShell (Get-ChildItem Env:)", "basic", "Get-ChildItem Env:", "Exibe todas as variáveis de ambiente da sessão PowerShell."),
        ],
    ),
    (
        "Credenciais armazenadas",
        "Stored Credentials & Registry Password Search",
        "Verificação de credenciais salvas no Credential Manager, Vault e buscas por termos de senha no Registro.",
        "Identificar credenciais armazenadas ou referências de senha configuradas em ambientes autorizados.",
        "Durante auditoria de segurança local em hosts Windows autorizados.",
        "cmdkey /list / vaultcmd /list / reg query HKLM /f password /t REG_SZ /s",
        "cmdkey /list, vaultcmd /list, reg query HKLM /f password /t REG_SZ /s.",
        "cmdkey /list && vaultcmd /list",
        "Buscas amplas no Registro podem retornar muitos resultados; use apenas em escopo autorizado.",
        "https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmdkey",
        "windows-privesc, credentials, cmdkey, vaultcmd, registry",
        [
            ("Listar credenciais salvas com cmdkey /list", "basic", "cmdkey /list", "Exibe credenciais armazenadas no Windows Credential Manager."),
            ("Listar itens do Windows Vault com vaultcmd /list", "basic", "vaultcmd /list", "Consulta credenciais/itens listados no Windows Vault."),
            ("Buscar ocorrência de 'password' em valores REG_SZ no HKLM", "intermediate", "reg query HKLM /f password /t REG_SZ /s", "Pesquisa valores de string contendo 'password' sob HKLM."),
        ],
    ),
    (
        "UAC",
        "Windows UAC Configuration & Group Check",
        "Verificação de grupos do usuário e parâmetros do User Account Control (UAC) no Registro do Windows.",
        "Consultar associação a grupos e configurações de UAC no host Windows.",
        "Ao avaliar contexto administrativo e configurações de UAC no Windows.",
        "whoami /groups / reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
        "whoami /groups, reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System.",
        "whoami /groups && reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
        "Entender EnableLUA e ConsentPromptBehaviorAdmin ajuda a interpretar o comportamento do UAC.",
        "https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/",
        "windows-privesc, uac, policies, registry, windows",
        [
            ("Listar grupos do usuário atual (whoami /groups)", "basic", "whoami /groups", "Exibe os grupos e atributos de grupo da sessão atual."),
            ("Consultar chaves de política do sistema / UAC", "basic", "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "Exibe configurações de política do sistema incluindo parâmetros de UAC."),
        ],
    ),
    (
        "DLL Hijacking",
        "DLL Search Order & Loaded Modules Inspection",
        "Inspeção de caminho de executável (where.exe), DLLs carregadas (listdlls.exe) e monitoramento de acesso a arquivos/DLLs (procmon.exe).",
        "Analisar resolução de binários e carregamento de DLLs em programas de laboratório autorizado.",
        "Ao investigar possível carregamento de DLLs ou comportamento de módulos em aplicações Windows.",
        "where.exe <programa.exe> / listdlls.exe <programa.exe> / procmon.exe",
        "where.exe programa.exe, listdlls.exe programa.exe, procmon.exe.",
        "where.exe programa.exe && listdlls.exe programa.exe",
        "Utilize apenas em ambientes de laboratório autorizados.",
        "https://learn.microsoft.com/en-us/sysinternals/downloads/listdlls",
        "windows-privesc, dll-hijacking, listdlls, procmon, windows",
        [
            ("Localizar caminho do executável com where.exe", "basic", "where.exe programa.exe", "Mostra o caminho onde o Windows resolve programa.exe."),
            ("Listar DLLs carregadas por processo com listdlls.exe", "intermediate", "listdlls.exe programa.exe", "Exibe módulos/DLLs carregados pelo processo especificado."),
            ("Monitorar atividade do sistema com Process Monitor (procmon.exe)", "intermediate", "procmon.exe", "Abre o Process Monitor para observar chamadas de registro, sistema de arquivos e processos."),
        ],
    ),
    (
        "AlwaysInstallElevated",
        "MSI AlwaysInstallElevated Policy Check",
        "Consulta às chaves de registro AlwaysInstallElevated em HKLM e HKCU.",
        "Verificar se a política AlwaysInstallElevated está configurada no HKLM e no HKCU.",
        "Durante enumeração local de configurações de instalação MSI no Windows.",
        "reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated",
        "Verificação em HKLM e HKCU sob SOFTWARE\\Policies\\Microsoft\\Windows\\Installer.",
        "reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated",
        "A política exige configuração correspondente em ambos os ramos (HKLM e HKCU) para ter efeito completo.",
        "https://learn.microsoft.com/en-us/windows/win32/msi/alwaysinstallelevated",
        "windows-privesc, alwaysinstallelevated, msi, registry, windows",
        [
            ("Verificar AlwaysInstallElevated em HKLM", "basic", "reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated", "Consulta o valor de AlwaysInstallElevated na política de máquina (HKLM)."),
            ("Verificar AlwaysInstallElevated em HKCU", "basic", "reg query HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated", "Consulta o valor de AlwaysInstallElevated na política de usuário (HKCU)."),
        ],
    ),
    (
        "Análise de patches e vulnerabilidades",
        "Windows Patch Level & Exploit Research",
        "Consulta de informações do SO, hotfixes instalados, QFE via WMIC e pesquisa de referências no SearchSploit.",
        "Levantar nível de patch do Windows e pesquisar referências conhecidas em laboratório.",
        "Durante avaliação de vulnerabilidades e atualizações aplicadas no sistema Windows.",
        "systeminfo / Get-HotFix / wmic qfe list brief / searchsploit Windows <versão>",
        "systeminfo, Get-HotFix, wmic qfe list brief, searchsploit Windows <versão>.",
        "Get-HotFix && searchsploit Windows",
        "Confirme sempre versão exata, build e KBs instalados antes de avaliar qualquer referência.",
        "https://www.exploit-db.com/searchsploit",
        "windows-privesc, patches, hotfix, qfe, searchsploit",
        [
            ("Exibir informações gerais do sistema (systeminfo)", "basic", "systeminfo", "Mostra versão do SO, build e hotfixes listados."),
            ("Listar hotfixes com Get-HotFix", "basic", "Get-HotFix", "Exibe atualizações instaladas no Windows via PowerShell."),
            ("Listar QFE resumido com wmic", "basic", "wmic qfe list brief", "Exibe hotfixes/QFEs instalados em formato resumido."),
            ("Pesquisar referências Windows no SearchSploit", "intermediate", "searchsploit Windows <versão>", "Busca entradas na base local do SearchSploit para a versão do Windows."),
        ],
    ),
]


class Command(BaseCommand):
    help = "Adiciona ferramentas e comandos de Windows PrivEsc à categoria WINDOWS PRIVILEGE ESCALATION sem duplicar comandos."

    def _get_win_privesc_phase(self) -> PhaseCategory:
        phase = (
            PhaseCategory.objects.filter(slug="windows-privilege-escalation").first()
            or PhaseCategory.objects.filter(name__iexact="WINDOWS PRIVILEGE ESCALATION").first()
        )
        if phase:
            return phase
        return PhaseCategory.objects.create(
            name="WINDOWS PRIVILEGE ESCALATION",
            slug="windows-privilege-escalation",
            summary="Enumeração local, serviços vulneráveis, tokens e privilégios, vetores locais e Active Directory.",
            order=6,
        )

    def _unique_tool_slug(self, name: str) -> str:
        existing = Tool.objects.filter(name__iexact=name).first()
        if existing:
            return existing.slug
        base = slugify(name) or "tool"
        candidate = base
        idx = 2
        while Tool.objects.filter(slug=candidate).exists():
            candidate = f"{base}-{idx}"
            idx += 1
        return candidate

    @staticmethod
    def _norm_cmd(cmd: str) -> str:
        return " ".join((cmd or "").strip().lower().split())

    def handle(self, *args, **options):
        phase = self._get_win_privesc_phase()
        added_cmds = 0
        skipped_cmds = 0

        for (
            tool_name,
            category_label,
            description,
            purpose,
            when_to_use,
            basic_syntax,
            parameters_notes,
            usage_examples,
            notes,
            official_references,
            tags,
            commands_list,
        ) in WIN_PRIVESC_TOOLS:
            existing_tool = Tool.objects.filter(name__iexact=tool_name).first()
            if existing_tool:
                tool = existing_tool
                if not tool.phase:
                    tool.phase = phase
                    tool.save(update_fields=["phase"])
            else:
                slug = self._unique_tool_slug(tool_name)
                tool = Tool.objects.create(
                    name=tool_name,
                    slug=slug,
                    phase=phase,
                    category_label=category_label,
                    description=description,
                    purpose=purpose,
                    when_to_use=when_to_use,
                    basic_syntax=basic_syntax,
                    parameters_notes=parameters_notes,
                    usage_examples=usage_examples,
                    notes=notes,
                    official_references=official_references,
                    tags=tags,
                )

            existing_templates = {
                self._norm_cmd(c.command_template)
                for c in CommandSnippet.objects.filter(tool=tool)
            }

            for title, level, cmd_template, explanation in commands_list:
                norm = self._norm_cmd(cmd_template)
                if norm in existing_templates:
                    skipped_cmds += 1
                    continue
                CommandSnippet.objects.create(
                    tool=tool,
                    phase=phase,
                    title=title,
                    level=level,
                    command_template=cmd_template,
                    explanation=explanation,
                    tags=tags,
                )
                existing_templates.add(norm)
                added_cmds += 1

        self.stdout.write(
            self.style.SUCCESS(
                f"WINDOWS PRIVILEGE ESCALATION atualizado: {added_cmds} comandos novos adicionados, "
                f"{skipped_cmds} comandos já existentes mantidos sem duplicar."
            )
        )
