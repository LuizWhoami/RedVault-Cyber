"""Adiciona ferramentas e comandos de enumeração à categoria ENUMERATION sem duplicar comandos."""

from django.core.management.base import BaseCommand
from django.utils.text import slugify
from knowledge.models import CommandSnippet, PhaseCategory, Tool


ENUM_TOOLS = [
    (
        "Nmap",
        "Port & Service Enumeration",
        "Varredura de portas, protocolos, scripts NSE, detecção de versão/SO e exportação de resultados.",
        "Enumerar portas TCP/UDP, serviços, scripts padrão/vuln e gerar saída estruturada.",
        "Após descoberta de hosts ativos, durante enumeração de portas e serviços.",
        "nmap [opcoes] <IP>",
        "-sC: scripts padrão; -sV: versão de serviço; -p-: todas as portas TCP; -sU: UDP scan; -p: portas específicas; --script vuln: scripts vuln; -Pn: sem ping; -O: SO; -oA: todos os formatos.",
        "nmap -sV -sC -p 22,80,445 {IP}",
        "Varreduras UDP (-sU) e todas as portas (-p-) costumam levar mais tempo.",
        "https://nmap.org/docs.html",
        "enumeration, nmap, ports, services, nse",
        [
            ("Scripts padrão do Nmap (-sC)", "basic", "nmap -sC {IP}", "Executa scripts NSE padrão contra as portas abertas do alvo."),
            ("Detecção de versão de serviços (-sV)", "basic", "nmap -sV {IP}", "Identifica serviços e versões em execução nas portas abertas."),
            ("Varredura de todas as portas TCP (-p-)", "intermediate", "nmap -p- {IP}", "Verifica todas as 65535 portas TCP no alvo."),
            ("Varredura de portas UDP (-sU)", "intermediate", "nmap -sU {IP}", "Sonda portas UDP no alvo."),
            ("Versão, scripts padrão e portas específicas", "intermediate", "nmap -sV -sC -p {PORT} {IP}", "Combina detecção de versão e scripts padrão nas portas informadas."),
            ("Scripts NSE da categoria vuln", "advanced", "nmap --script vuln {IP}", "Executa verificações de vulnerabilidades conhecidas via scripts NSE."),
            ("Scan sem host discovery (-Pn)", "basic", "nmap -Pn {IP}", "Trata o host como online mesmo sem resposta a ping/ARP."),
        ],
    ),
    (
        "Netcat",
        "Port Check, Banner & Listener",
        "Utilitário de rede para checagem de portas, banners TCP e escuta de conexões.",
        "Testar portas abertas, inspecionar banners e abrir listener em laboratório.",
        "Em verificações rápidas de conectividade/banner ou preparação de escuta autorizada.",
        "nc [opcoes] <IP> [PORTA]",
        "-n: sem DNS; -v: verboso; -z: apenas checagem de porta; -l: modo escuta; -p: porta.",
        "nc -nv {IP} {PORT}",
        "Em algumas distribuições, flags de listener variam entre netcat-traditional e ncat/nc-openbsd.",
        "https://nc110.sourceforge.io/",
        "enumeration, netcat, ports, banner, listener",
        [
            ("Conectar a IP e porta em modo verboso sem DNS", "basic", "nc -nv {IP} {PORT}", "Abre conexão TCP direta sem resolução DNS."),
            ("Verificar portas 1-1000 com Netcat", "intermediate", "nc -zv {IP} 1-1000", "Sonda portas TCP no intervalo de 1 a 1000."),
            ("Iniciar listener em modo verboso e numérico", "intermediate", "nc -lvnp {PORT}", "Coloca o Netcat em escuta na porta especificada."),
        ],
    ),
    (
        "Enum4linux-ng",
        "SMB, RPC & LDAP Enumeration",
        "Enumeração estruturada de alvos Windows/Samba via SMB, RPC e LDAP.",
        "Coletar usuários, compartilhamentos, grupos e informações de sistemas SMB/RPC/LDAP.",
        "Quando portas SMB/RPC/LDAP estiverem disponíveis em alvos Windows ou Samba.",
        "enum4linux-ng [opcoes] <IP>",
        "-A: enumeração completa; -U: usuários; -S: shares.",
        "enum4linux-ng -A {IP}",
        "Com credenciais válidas (-u/-p), mais informações costumam ser retornadas.",
        "https://github.com/cddmp/enum4linux-ng",
        "enumeration, smb, rpc, ldap, enum4linux-ng",
        [
            ("Enumeração padrão com enum4linux-ng", "basic", "enum4linux-ng {IP}", "Executa enumeração inicial no host alvo."),
            ("Enumeração abrangente (-A)", "intermediate", "enum4linux-ng -A {IP}", "Coleta informações amplas via SMB/RPC/LDAP."),
            ("Enumerar usuários (-U)", "basic", "enum4linux-ng -U {IP}", "Busca contas de usuário disponíveis no serviço."),
            ("Enumerar compartilhamentos (-S)", "basic", "enum4linux-ng -S {IP}", "Lista compartilhamentos SMB identificados."),
        ],
    ),
    (
        "SMBClient",
        "SMB Enumeration",
        "Cliente de linha de comando para listar e acessar compartilhamentos SMB/CIFS.",
        "Listar shares remotos e acessar compartilhamentos com sessão nula ou credenciais.",
        "Em serviços SMB (portas 139/445) durante enumeração de arquivos e permissões.",
        "smbclient [opcoes] //IP[/SHARE]",
        "-L: lista compartilhamentos; -N: sem senha; -U: usuário.",
        "smbclient -L //{IP} -N",
        "Teste acesso anônimo (-N) e também com credenciais válidas quando disponíveis.",
        "https://www.samba.org/samba/docs/",
        "enumeration, smb, shares, smbclient",
        [
            ("Listar compartilhamentos SMB sem senha", "basic", "smbclient -L //{IP} -N", "Consulta os shares expostos no host sem senha."),
            ("Acessar compartilhamento SMB sem senha", "basic", "smbclient //{IP}/SHARE -N", "Abre sessão interativa no share informado sem senha."),
            ("Acessar compartilhamento SMB com usuário", "intermediate", "smbclient -U usuario //{IP}/SHARE", "Autentica no compartilhamento com o usuário especificado."),
        ],
    ),
    (
        "SMBMap",
        "SMB Share & Permission Enumeration",
        "Enumera compartilhamentos SMB e permissões de leitura/escrita em hosts ou ranges.",
        "Verificar permissões (READ/WRITE/NO ACCESS) em shares e percorrer diretórios.",
        "Durante enumeração SMB para identificar compartilhamentos acessíveis ou graváveis.",
        "smbmap -H <IP> [opcoes]",
        "-H: host alvo; -u/-p: usuário e senha; -R: enumeração recursiva.",
        "smbmap -H {IP}",
        "Apenas em hosts e credenciais autorizadas no escopo.",
        "https://github.com/ShawnDEvans/smbmap",
        "enumeration, smb, smbmap, permissions, shares",
        [
            ("Enumerar shares SMB com SMBMap", "basic", "smbmap -H {IP}", "Lista compartilhamentos e permissões no host."),
            ("Enumerar shares SMB com usuário e senha", "intermediate", "smbmap -H {IP} -u usuario -p senha", "Testa acesso e permissões usando credenciais fornecidas."),
            ("Enumeração recursiva de shares (-R)", "intermediate", "smbmap -H {IP} -R", "Percorre diretórios/arquivos acessíveis nos compartilhamentos."),
        ],
    ),
    (
        "Rpcclient",
        "MS-RPC Enumeration",
        "Interage com funções RPC do Windows/Samba para enumerar usuários, grupos e informações do domínio.",
        "Consultar dados de domínio, usuários e grupos via RPC.",
        "Quando portas RPC/SMB estiverem abertas e permitirem conexão nula ou autenticada.",
        "rpcclient -U <usuario> <IP>",
        "-U: usuário; -N: sem senha; comandos internos: enumdomusers, enumdomgroups, querydominfo.",
        "rpcclient -U \"\" -N {IP}",
        "Comandos como enumdomusers, enumdomgroups e querydominfo são executados dentro da sessão rpcclient.",
        "https://www.samba.org/samba/docs/man/man1/rpcclient.1.html",
        "enumeration, rpcclient, rpc, smb, ad",
        [
            ("Conectar ao rpcclient com sessão nula", "basic", "rpcclient -U \"\" -N {IP}", "Inicia sessão RPC sem credenciais no alvo."),
            ("Conectar ao rpcclient com usuário", "intermediate", "rpcclient -U usuario {IP}", "Inicia sessão RPC informando o usuário."),
            ("Enumerar usuários de domínio via rpcclient (enumdomusers)", "intermediate", "rpcclient -U \"\" -N {IP} -c \"enumdomusers\"", "Executa enumdomusers para listar contas de domínio."),
            ("Enumerar grupos de domínio via rpcclient (enumdomgroups)", "intermediate", "rpcclient -U \"\" -N {IP} -c \"enumdomgroups\"", "Executa enumdomgroups para listar grupos de domínio."),
            ("Consultar informações do domínio via rpcclient (querydominfo)", "intermediate", "rpcclient -U \"\" -N {IP} -c \"querydominfo\"", "Executa querydominfo para exibir dados do domínio."),
        ],
    ),
    (
        "CrackMapExec / NetExec",
        "Network & AD Service Enumeration",
        "Ferramenta de avaliação de serviços de rede e Active Directory (SMB, LDAP, WinRM, etc.).",
        "Enumerar shares, usuários, grupos e políticas de senha em alvos de rede/AD.",
        "Na enumeração de serviços SMB/AD em escopo autorizado.",
        "nxc smb <IP> [opcoes]",
        "smb: protocolo alvo; --shares: compartilhamentos; --users: usuários; --groups: grupos; --pass-pol: política de senha.",
        "nxc smb {IP} --shares",
        "Use apenas com autorização explícita e respeite políticas de autenticação do ambiente.",
        "https://www.netexec.wiki/",
        "enumeration, netexec, crackmapexec, smb, active-directory",
        [
            ("Sondar serviço SMB com NetExec", "basic", "nxc smb {IP}", "Identifica informações básicas do serviço SMB no alvo."),
            ("Listar compartilhamentos SMB com NetExec (--shares)", "basic", "nxc smb {IP} --shares", "Enumera compartilhamentos e acessos via SMB."),
            ("Listar usuários via NetExec (--users)", "intermediate", "nxc smb {IP} --users", "Consulta contas de usuário disponíveis."),
            ("Listar grupos via NetExec (--groups)", "intermediate", "nxc smb {IP} --groups", "Consulta grupos disponíveis no domínio/host."),
            ("Consultar política de senha via NetExec (--pass-pol)", "intermediate", "nxc smb {IP} --pass-pol", "Exibe a política de senhas configurada no alvo."),
        ],
    ),
    (
        "LDAPSearch",
        "LDAP Directory Enumeration",
        "Consulta diretórios LDAP para inspecionar base DN, contexto e objetos como usuários.",
        "Enumerar informações e objetos em serviços LDAP/Active Directory.",
        "Quando portas LDAP (389/636) estiverem acessíveis no escopo.",
        "ldapsearch -x -H ldap://<IP> [opcoes]",
        "-x: autenticação simples; -H: URI LDAP; -s base: escopo base; -b: base DN; filtro LDAP.",
        "ldapsearch -x -H ldap://{IP} -s base",
        "Ajuste o base DN e filtros conforme a estrutura do diretório.",
        "https://www.openldap.org/software/man.cgi?query=ldapsearch",
        "enumeration, ldap, ldapsearch, active-directory",
        [
            ("Consultar base LDAP (-s base)", "basic", "ldapsearch -x -H ldap://{IP} -s base", "Inspeciona o contexto raiz/base do servidor LDAP."),
            ("Consultar entradas sob base DN", "intermediate", "ldapsearch -x -H ldap://{IP} -b \"DC=example,DC=com\"", "Lista entradas sob a base DN informada."),
            ("Filtrar objetos de usuário no LDAP", "intermediate", "ldapsearch -x -H ldap://{IP} -b \"DC=example,DC=com\" \"(objectClass=user)\"", "Filtra objetos do tipo user no diretório LDAP."),
        ],
    ),
    (
        "Kerbrute",
        "Kerberos User & Password Enumeration",
        "Enumera nomes de usuário válidos via Kerberos e realiza password spraying controlado em escopo autorizado.",
        "Identificar contas válidas de domínio e testar senhas de forma controlada em laboratório.",
        "Em ambientes Active Directory com Kerberos acessível e autorização expressa.",
        "kerbrute <subcomando> --dc <IP> -d <dominio> ...",
        "userenum: enumera usuários; passwordspray: testa senha contra lista; --dc: IP do DC; -d: domínio.",
        "kerbrute userenum --dc {IP} -d {DOMAIN} users.txt",
        "Evite bloqueio de contas: conheça o limite de lockout antes de qualquer teste de senha.",
        "https://github.com/ropnop/kerbrute",
        "enumeration, kerbrute, kerberos, active-directory",
        [
            ("Enumerar usuários via Kerberos com Kerbrute", "intermediate", "kerbrute userenum --dc {IP} -d {DOMAIN} {WORDLIST}", "Verifica quais usuários da lista existem no domínio via Kerberos."),
            ("Password spray controlado com Kerbrute", "advanced", "kerbrute passwordspray --dc {IP} -d {DOMAIN} {WORDLIST} senha", "Testa a senha informada contra a lista de usuários (use com cautela)."),
        ],
    ),
    (
        "Impacket",
        "Active Directory & Kerberos Enumeration",
        "Utilitários Python para interação com protocolos Windows/AD, Kerberos e enumeração de SIDs/SPNs.",
        "Consultar AS-REP roastable users, SPNs e mapeamento de SIDs em ambientes AD autorizados.",
        "Durante enumeração de Active Directory quando credenciais ou alvos são testados em laboratório.",
        "<script.py> dominio.local/... -dc-ip <IP>",
        "GetNPUsers.py: AS-REP; GetUserSPNs.py: SPNs; lookupsid.py: enumeração de SIDs.",
        "GetNPUsers.py {DOMAIN}/ -dc-ip {IP} -usersfile users.txt",
        "Execute apenas em ambientes autorizados e com sintaxe compatível com sua versão do Impacket.",
        "https://github.com/fortra/impacket",
        "enumeration, impacket, active-directory, kerberos, sid",
        [
            ("Verificar contas sem pré-autenticação Kerberos (GetNPUsers.py)", "intermediate", "GetNPUsers.py {DOMAIN}/ -dc-ip {IP} -usersfile {WORDLIST}", "Consulta usuários com pré-autenticação Kerberos desabilitada."),
            ("Listar SPNs de domínio (GetUserSPNs.py)", "intermediate", "GetUserSPNs.py {DOMAIN}/usuario:senha -dc-ip {IP}", "Enumera Service Principal Names registrados para contas de serviço."),
            ("Enumerar SIDs via lookupsid.py", "intermediate", "lookupsid.py {DOMAIN}/usuario:senha@{IP}", "Resolve SIDs de usuários e grupos no alvo."),
        ],
    ),
    (
        "SNMPWalk",
        "SNMP Enumeration",
        "Consulta árvores MIB de agentes SNMP via SNMPv2c/v3.",
        "Coletar informações de sistema, rede e processos expostas via SNMP.",
        "Quando a porta UDP 161 (SNMP) estiver aberta no alvo.",
        "snmpwalk -v2c -c <community> <IP> [OID]",
        "-v2c: versão SNMP; -c: community string; OID opcional (ex.: 1.3.6.1.2.1.1 para system).",
        "snmpwalk -v2c -c public {IP}",
        "Apenas em escopo autorizado; comunidades padrão podem não estar habilitadas ou ser restritas.",
        "https://net-snmp.sourceforge.io/",
        "enumeration, snmp, snmpwalk, udp",
        [
            ("Walk SNMPv2c com community public", "basic", "snmpwalk -v2c -c public {IP}", "Percorre a árvore SNMP acessível com a community public."),
            ("Walk SNMPv2c na árvore system (1.3.6.1.2.1.1)", "basic", "snmpwalk -v2c -c public {IP} 1.3.6.1.2.1.1", "Consulta informações básicas do sistema via OID system."),
        ],
    ),
    (
        "SNMPCheck",
        "SNMP Enumeration",
        "Enumera informações estruturadas de hosts via SNMP (usuários, shares, interfaces, software).",
        "Consolidar leitura de informações do sistema via SNMP de forma legível.",
        "Durante enumeração SNMP quando o serviço responde às consultas.",
        "snmp-check [-c <community>] <IP>",
        "-c: community string (padrão costuma ser public).",
        "snmp-check {IP}",
        "Use apenas em alvos autorizados.",
        "https://www.nothink.org/codes/snmpcheck/",
        "enumeration, snmp, snmp-check",
        [
            ("Executar snmp-check no alvo", "basic", "snmp-check {IP}", "Coleta informações gerais via SNMP no IP alvo."),
            ("Executar snmp-check informando community", "basic", "snmp-check -c public {IP}", "Executa snmp-check utilizando a community informada."),
        ],
    ),
    (
        "FTP",
        "FTP Service Enumeration",
        "Verificação de conectividade, banners e scripts NSE para o serviço FTP (porta 21).",
        "Testar acesso FTP, banner e configurações como login anônimo ou SYST.",
        "Quando a porta 21 (FTP) estiver aberta no alvo.",
        "ftp <IP> / nc -nv <IP> 21 / nmap -p21 --script ... <IP>",
        "ftp-anon: verifica login anônimo; ftp-syst: consulta tipo de sistema.",
        "nmap -p21 --script ftp-anon {IP}",
        "Evite tentativas de força bruta não autorizadas e respeite o escopo.",
        "https://nmap.org/nsedoc/scripts/ftp-anon.html",
        "enumeration, ftp, port-21, nse",
        [
            ("Conectar ao serviço FTP via cliente ftp", "basic", "ftp {IP}", "Abre sessão FTP interativa com o host alvo."),
            ("Checar banner FTP na porta 21 com Netcat", "basic", "nc -nv {IP} 21", "Conecta à porta 21 para observar o banner inicial do serviço."),
            ("Verificar login anônimo FTP com Nmap (ftp-anon)", "basic", "nmap -p21 --script ftp-anon {IP}", "Testa se o servidor FTP permite acesso anônimo."),
            ("Consultar informação de sistema FTP com Nmap (ftp-syst)", "basic", "nmap -p21 --script ftp-syst {IP}", "Consulta resposta SYST do servidor FTP."),
        ],
    ),
    (
        "SSH",
        "SSH Service Enumeration",
        "Inspeção de acesso, algoritmos criptográficos e host keys do serviço SSH (porta 22).",
        "Verificar conectividade SSH, algoritmos suportados e chaves do host.",
        "Quando a porta 22 (SSH) estiver aberta no alvo.",
        "ssh [opcoes] <usuario>@<IP>",
        "-v: verboso; scripts Nmap ssh2-enum-algos e ssh-hostkey.",
        "nmap -p22 --script ssh2-enum-algos {IP}",
        "Use apenas em hosts autorizados e com credenciais legítimas ou de laboratório.",
        "https://nmap.org/nsedoc/scripts/ssh2-enum-algos.html",
        "enumeration, ssh, port-22, crypto",
        [
            ("Conectar via SSH com usuário e IP", "basic", "ssh usuario@{IP}", "Inicia conexão SSH com o usuário informado."),
            ("Conectar via SSH em modo verboso (-v)", "basic", "ssh -v usuario@{IP}", "Exibe detalhes de negociação e autenticação SSH."),
            ("Enumerar algoritmos SSH suportados com Nmap", "intermediate", "nmap -p22 --script ssh2-enum-algos {IP}", "Lista algoritmos KEX, criptografia e MAC anunciados pelo SSH."),
            ("Coletar host key SSH com Nmap", "basic", "nmap -p22 --script ssh-hostkey {IP}", "Exibe a chave pública de host configurada no serviço SSH."),
        ],
    ),
    (
        "HTTP / Web",
        "HTTP & Web Service Enumeration",
        "Inspeção inicial de cabeçalhos HTTP, respostas, tecnologias e verificação web em URLs/IPs.",
        "Verificar cabeçalhos, status, tecnologias e potenciais pontos de atenção em serviços web.",
        "Ao identificar serviços HTTP/HTTPS abertos durante a enumeração.",
        "curl -I http://<IP> / httpx -u http://<IP> ...",
        "-I: apenas cabeçalhos (HEAD); -i: cabeçalhos + corpo; whatweb/nikto/httpx para inspeção web.",
        "curl -i http://{IP}",
        "Valide sempre manualmente qualquer achado de scanners web.",
        "https://curl.se/docs/manpage.html",
        "enumeration, http, web, curl, nikto",
        [
            ("Obter apenas cabeçalhos HTTP (-I)", "basic", "curl -I http://{IP}", "Solicita cabeçalhos HTTP de resposta para o IP."),
            ("Obter cabeçalhos e corpo HTTP (-i)", "basic", "curl -i http://{IP}", "Exibe cabeçalhos HTTP seguidos do corpo da resposta."),
            ("Identificar tecnologias web com WhatWeb", "basic", "whatweb http://{IP}", "Detecta tecnologias presentes no serviço HTTP."),
            ("Varredura de checagens web com Nikto", "intermediate", "nikto -h http://{IP}", "Executa verificações de configuração e arquivos comuns no alvo HTTP."),
            ("Sondar HTTP com status, título e tecnologias (HTTPX)", "basic", "httpx -u http://{IP} -status-code -title -tech-detect", "Exibe código HTTP, título e stack detectada no alvo."),
        ],
    ),
    (
        "Gobuster",
        "Directory, File & VHost Enumeration",
        "Enumeração de diretórios/arquivos (dir) e virtual hosts (vhost) com Gobuster.",
        "Descobrir rotas, arquivos e virtual hosts em aplicações web.",
        "Na enumeração web após identificar o servidor HTTP/HTTPS.",
        "gobuster <modo> -u <URL> -w <wordlist> [opcoes]",
        "dir: diretórios/arquivos; vhost: virtual hosts; -x: extensões.",
        "gobuster dir -u http://{IP} -w {WORDLIST}",
        "Ajuste wordlist e threads conforme o alvo e o escopo.",
        "https://github.com/OJ/gobuster",
        "enumeration, gobuster, web, directories, vhost",
        [
            ("Enumerar diretórios com Gobuster dir", "basic", "gobuster dir -u http://{IP} -w {WORDLIST}", "Testa caminhos da wordlist contra o servidor web."),
            ("Enumerar diretórios e extensões com Gobuster dir", "basic", "gobuster dir -u http://{IP} -w {WORDLIST} -x php,txt,html", "Procura caminhos e arquivos com extensões php, txt e html."),
            ("Enumerar virtual hosts com Gobuster vhost", "intermediate", "gobuster vhost -u http://{IP} -w {WORDLIST}", "Testa nomes de virtual host contra o alvo."),
        ],
    ),
    (
        "Feroxbuster",
        "Directory & File Enumeration",
        "Descoberta recursiva de diretórios e arquivos em aplicações web.",
        "Mapear rotas e arquivos web com recursão e extensões.",
        "Durante enumeração web em alvos autorizados.",
        "feroxbuster -u <URL> [opcoes]",
        "-u: URL alvo; -w: wordlist; -x: extensões.",
        "feroxbuster -u http://{IP}",
        "Controle profundidade e taxa para evitar sobrecarga no servidor.",
        "https://github.com/epi052/feroxbuster",
        "enumeration, feroxbuster, web, fuzzing, directories",
        [
            ("Enumerar caminhos web com Feroxbuster", "basic", "feroxbuster -u http://{IP}", "Executa enumeração web padrão na URL informada."),
            ("Enumerar caminhos com wordlist específica (-w)", "basic", "feroxbuster -u http://{IP} -w {WORDLIST}", "Utiliza a wordlist informada para buscar caminhos."),
            ("Buscar extensões específicas com Feroxbuster (-x)", "intermediate", "feroxbuster -u http://{IP} -x php,txt,html", "Testa variações com as extensões php, txt e html."),
        ],
    ),
    (
        "FFUF",
        "Web & VHost Fuzzing",
        "Fuzzing rápido de caminhos web e virtual hosts com filtragem de respostas.",
        "Enumerar rotas, arquivos e virtual hosts filtrando respostas irrelevantes.",
        "Na enumeração web quando se deseja filtrar status codes ou testar virtual hosts.",
        "ffuf -u <URL> -w <wordlist> [opcoes]",
        "FUZZ: palavra-chave de substituição; -H: cabeçalho (ex.: Host); -fc: filtra status codes.",
        "ffuf -u http://{IP}/FUZZ -w {WORDLIST}",
        "Use -fc ou -fs para remover respostas padrão de página não encontrada.",
        "https://github.com/ffuf/ffuf",
        "enumeration, ffuf, fuzzing, web, vhost",
        [
            ("Fuzzing de caminhos web com FFUF", "basic", "ffuf -u http://{IP}/FUZZ -w {WORDLIST}", "Substitui FUZZ na URL pelas entradas da wordlist."),
            ("Fuzzing de virtual hosts com FFUF (-H Host)", "intermediate", "ffuf -u http://{IP} -H \"Host: FUZZ.{DOMAIN}\" -w {WORDLIST}", "Testa virtual hosts variando o subdomínio no cabeçalho Host."),
            ("Fuzzing filtrando status 404 (-fc 404)", "basic", "ffuf -u http://{IP}/FUZZ -w {WORDLIST} -fc 404", "Oculta respostas com código HTTP 404."),
        ],
    ),
    (
        "Nikto",
        "Web Server Vulnerability & Misconfig Check",
        "Scanner de servidor web para checagens de configuração e arquivos conhecidos.",
        "Identificar possíveis misconfigurations, arquivos expostos e verificações padrão.",
        "Após detectar um serviço HTTP/HTTPS durante a enumeração.",
        "nikto -h <URL> [opcoes]",
        "-h: alvo HTTP/HTTPS; -C: categorias de verificação (ex.: all).",
        "nikto -h http://{IP}",
        "Analise os resultados com critério, pois podem incluir falsos positivos ou itens informativos.",
        "https://cirt.net/Nikto2",
        "enumeration, nikto, web, vulnerability-scanning",
        [
            ("Varredura web padrão com Nikto", "basic", "nikto -h http://{IP}", "Executa verificações padrão contra o serviço web."),
            ("Varredura Nikto com -C all", "intermediate", "nikto -h http://{IP} -C all", "Executa categorias adicionais de checagem configuradas no Nikto."),
        ],
    ),
    (
        "WhatWeb",
        "Web Fingerprinting",
        "Identifica tecnologias, servidores e frameworks em aplicações web.",
        "Reconhecer a stack e tecnologias expostas pela aplicação web.",
        "Durante enumeração web para entender tecnologias antes de testes específicos.",
        "whatweb [opcoes] <URL>",
        "-v: saída detalhada; -a: nível de agressividade.",
        "whatweb http://{IP}",
        "Mantenha o nível de agressividade adequado ao escopo e estabilidade do alvo.",
        "https://github.com/urbanadventurer/WhatWeb",
        "enumeration, whatweb, web, fingerprinting",
        [
            ("Fingerprinting detalhado com WhatWeb (-v)", "basic", "whatweb -v http://{IP}", "Exibe informações detalhadas das tecnologias detectadas."),
            ("Fingerprinting com agressividade nível 3 (-a 3)", "intermediate", "whatweb -a 3 http://{IP}", "Executa verificações adicionais conforme o nível 3."),
        ],
    ),
    (
        "Wfuzz",
        "Web Fuzzing",
        "Fuzzer web para testar entradas em URLs com filtragem de códigos de resposta.",
        "Enumerar caminhos ou parâmetros em aplicações web e filtrar respostas indesejadas.",
        "Em enumeração web quando se deseja filtrar códigos HTTP (--hc).",
        "wfuzz -c -w <wordlist> <URL/FUZZ>",
        "-c: saída colorida; -w: wordlist; --hc: oculta códigos HTTP específicos.",
        "wfuzz -c -w {WORDLIST} http://{IP}/FUZZ",
        "Combine --hc ou --hh para limpar ruído de respostas repetitivas.",
        "https://github.com/xmendez/wfuzz",
        "enumeration, wfuzz, fuzzing, web",
        [
            ("Fuzzing web com Wfuzz (-c)", "basic", "wfuzz -c -w {WORDLIST} http://{IP}/FUZZ", "Testa a wordlist no placeholder FUZZ exibindo saída colorida."),
            ("Fuzzing web ocultando status 404 (--hc 404)", "basic", "wfuzz -c -w {WORDLIST} --hc 404 http://{IP}/FUZZ", "Oculta respostas com código HTTP 404 durante o fuzzing."),
        ],
    ),
    (
        "Enumeração de bancos de dados",
        "Database Service Enumeration",
        "Verificação de serviços de banco de dados (MySQL, PostgreSQL, MS SQL, MongoDB) e conexão cliente.",
        "Identificar informações de serviços de banco de dados e testar conexão autorizada.",
        "Quando portas de bancos de dados (3306, 5432, 1433, 27017) estiverem abertas.",
        "nmap -p<PORTA> --script <script-db> <IP> / cliente",
        "mysql-info, pgsql-info, ms-sql-info, mongodb-info; clientes mysql e psql.",
        "nmap -p3306 --script mysql-info {IP}",
        "Apenas em ambientes autorizados e com credenciais legítimas ou de laboratório.",
        "https://nmap.org/nsedoc/",
        "enumeration, databases, mysql, postgresql, mssql, mongodb",
        [
            ("Enumerar informações MySQL com Nmap (mysql-info)", "basic", "nmap -p3306 --script mysql-info {IP}", "Consulta informações do serviço MySQL na porta 3306."),
            ("Enumerar informações PostgreSQL com Nmap (pgsql-info)", "basic", "nmap -p5432 --script pgsql-info {IP}", "Consulta informações do serviço PostgreSQL na porta 5432."),
            ("Enumerar informações MS SQL com Nmap (ms-sql-info)", "basic", "nmap -p1433 --script ms-sql-info {IP}", "Consulta informações do serviço MS SQL na porta 1433."),
            ("Enumerar informações MongoDB com Nmap (mongodb-info)", "basic", "nmap -p27017 --script mongodb-info {IP}", "Consulta informações do serviço MongoDB na porta 27017."),
            ("Conectar ao cliente MySQL remoto", "intermediate", "mysql -h {IP} -u usuario -p", "Abre o cliente mysql apontando para o host remoto."),
            ("Conectar ao cliente PostgreSQL remoto", "intermediate", "psql -h {IP} -U usuario", "Abre o psql conectando ao host remoto com o usuário informado."),
        ],
    ),
    (
        "Enumeração de serviços",
        "Service & OS Fingerprinting",
        "Varredura de versões em todas as portas, scripts padrão, detecção de SO e salvamento de saída.",
        "Consolidar mapeamento de versões, sistema operacional e arquivos de saída da enumeração.",
        "Durante enumeração de serviços para registrar versões e saída completa.",
        "nmap [opcoes] <IP>",
        "-sV -p-: versão em todas as portas TCP; -sC -sV: scripts + versão; -O: detecção de SO; -oA: salva todos os formatos.",
        "nmap -sV -p- {IP}",
        "Manter os arquivos gerados por -oA facilita consultas posteriores e documentação.",
        "https://nmap.org/docs.html",
        "enumeration, services, nmap, os-detection, output",
        [
            ("Detectar versões em todas as portas TCP (-sV -p-)", "intermediate", "nmap -sV -p- {IP}", "Verifica todas as portas TCP e identifica versões de serviços."),
            ("Scripts padrão e detecção de versão (-sC -sV)", "basic", "nmap -sC -sV {IP}", "Executa scripts NSE padrão e detecta versões de serviços."),
            ("Detecção de sistema operacional (-O)", "intermediate", "nmap -O {IP}", "Estima o sistema operacional do host alvo."),
            ("Salvar enumeração em todos os formatos (-oA enumeracao)", "basic", "nmap -oA enumeracao {IP}", "Grava arquivos enumeracao.nmap, enumeracao.gnmap e enumeracao.xml."),
        ],
    ),
]


class Command(BaseCommand):
    help = "Adiciona ferramentas e comandos da seção 02 — Enumeração à categoria ENUMERATION sem duplicar comandos."

    def _get_enum_phase(self) -> PhaseCategory:
        phase = (
            PhaseCategory.objects.filter(slug="enumeration").first()
            or PhaseCategory.objects.filter(name__iexact="ENUMERATION").first()
        )
        if phase:
            return phase
        return PhaseCategory.objects.create(
            name="ENUMERATION",
            slug="enumeration",
            summary="Port scanning, enumeração de diretórios/arquivos, vulnerability scanning e serviços.",
            order=2,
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
        phase = self._get_enum_phase()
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
        ) in ENUM_TOOLS:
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
                f"ENUMERATION atualizado: {added_cmds} comandos novos adicionados, "
                f"{skipped_cmds} comandos já existentes mantidos sem duplicar."
            )
        )
