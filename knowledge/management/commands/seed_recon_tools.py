"""Adiciona 25 ferramentas e comandos de reconhecimento à categoria RECONNAISSANCE."""

from django.core.management.base import BaseCommand
from django.utils.text import slugify
from knowledge.models import CommandSnippet, PhaseCategory, Tool


RECON_TOOLS = [
    (
        "Nmap",
        "Reconnaissance & Port/Service Discovery",
        "Scanner de rede para descoberta de hosts ativos, portas, serviços, versões, sistema operacional e exportação de resultados.",
        "Mapear hosts alcançáveis, portas abertas e serviços em alvos autorizados.",
        "Durante descoberta de ativos e sondagem de rede após definir o escopo.",
        "nmap [opcoes] <alvo>",
        "-sn: host discovery sem port scan; -sS: SYN scan; -sV: detecção de versão; -O: detecção de SO; -A: agressivo (OS, versão, scripts, traceroute); -p-: todas as portas; --top-ports: top N portas; -oN/-oA: saída normal ou em todos os formatos.",
        "nmap -sV -p- -oA recon_nmap 10.10.10.10",
        "Some scan types (-sS, -O) require elevated privileges or capabilities in Linux.",
        "https://nmap.org/docs.html",
        "reconnaissance, nmap, ports, services, discovery",
        [
            ("Host discovery (ping scan)", "basic", "nmap -sn {IP}", "Identifica hosts ativos sem realizar varredura de portas."),
            ("TCP SYN scan", "intermediate", "nmap -sS {IP}", "Envia pacotes SYN para identificar estados de portas TCP."),
            ("Detecção de versão de serviços", "basic", "nmap -sV {IP}", "Consulta portas abertas para identificar serviços e versões."),
            ("Detecção de sistema operacional", "intermediate", "nmap -O {IP}", "Analisa respostas TCP/IP para estimar o sistema operacional."),
            ("Scan agressivo (SO, versão, scripts, traceroute)", "advanced", "nmap -A {IP}", "Combina detecção de SO, versão de serviço, scripts padrão e traceroute."),
            ("Varredura de todas as 65535 portas TCP", "intermediate", "nmap -p- {IP}", "Testa todas as portas TCP de 1 a 65535."),
            ("Varredura das top portas mais comuns", "basic", "nmap --top-ports 100 {IP}", "Verifica as 100 portas mais frequentes."),
            ("Salvar saída em formato normal (.nmap)", "basic", "nmap -oN scan.nmap {IP}", "Grava o relatório legível em arquivo."),
            ("Salvar saída em todos os formatos (-oA)", "basic", "nmap -oA scan_base {IP}", "Gera arquivos .nmap, .gnmap e .xml com o mesmo prefixo."),
        ],
    ),
    (
        "Whois",
        "Domain & Registration Recon",
        "Consulta dados públicos de registro de domínio, blocos IP, datas e nameservers.",
        "Coletar informações de registro e infraestrutura associadas a um domínio ou IP.",
        "No início do reconhecimento de domínio.",
        "whois <dominio>",
        "Recebe o nome de domínio ou endereço IP alvo.",
        "whois example.com",
        "Alguns campos podem estar redigidos por políticas de privacidade; combine com RDAP e CT logs.",
        "https://www.iana.org/whois",
        "reconnaissance, whois, domain, registration",
        [
            ("Consulta WHOIS de domínio", "basic", "whois {DOMAIN}", "Retorna dados de registro, nameservers e datas do domínio."),
        ],
    ),
    (
        "Dig",
        "DNS Enumeration",
        "Utilitário de consulta DNS para inspeção de registros A, MX, NS, TXT, ANY, formato curto e servidores específicos.",
        "Consultar registros DNS e verificar respostas de nameservers.",
        "Durante reconhecimento e enumeração DNS de um domínio.",
        "dig <alvo> [tipo]",
        "A: IPv4; MX: servidores de correio; NS: nameservers; TXT: registros textuais; ANY: consulta ampla; +short: saída compacta; @servidor: DNS específico.",
        "dig {DOMAIN} A && dig +short {DOMAIN}",
        "Servidores podem limitar ou responder parcialmente a consultas do tipo ANY.",
        "https://bind9.readthedocs.io/",
        "reconnaissance, dns, dig, records",
        [
            ("Consulta DNS padrão do domínio", "basic", "dig {DOMAIN}", "Consulta o domínio usando a configuração padrão do resolver."),
            ("Consultar registros A do domínio", "basic", "dig A {DOMAIN}", "Retorna endereços IPv4 (registro A) associados ao domínio."),
            ("Consultar registros MX do domínio", "basic", "dig MX {DOMAIN}", "Lista servidores de e-mail e prioridades do domínio."),
            ("Consultar registros NS do domínio", "basic", "dig NS {DOMAIN}", "Lista os servidores DNS autoritativos do domínio."),
            ("Consultar registros TXT do domínio", "basic", "dig TXT {DOMAIN}", "Exibe registros TXT (ex.: SPF, DKIM, verificações)."),
            ("Consultar registros ANY do domínio", "intermediate", "dig ANY {DOMAIN}", "Solicita registros disponíveis do domínio ao servidor consultado."),
            ("Saída resumida com +short", "basic", "dig +short {DOMAIN}", "Retorna apenas os valores diretos da resposta DNS."),
            ("Consultar usando nameserver específico (@8.8.8.8)", "basic", "dig @8.8.8.8 {DOMAIN}", "Envia a consulta DNS diretamente para o resolver 8.8.8.8."),
        ],
    ),
    (
        "Nslookup",
        "DNS Enumeration",
        "Ferramenta interativa e de linha de comando para consultas DNS básicas e tipos de registro específicos.",
        "Resolver nomes e consultar registros DNS como MX e NS.",
        "Durante reconhecimento DNS rápido no terminal.",
        "nslookup [-type=TIPO] <dominio>",
        "-type=MX: registros de e-mail; -type=NS: nameservers.",
        "nslookup {DOMAIN}",
        "Em automações ou scripts, dig costuma oferecer saída mais previsível.",
        "https://bind9.readthedocs.io/",
        "reconnaissance, dns, nslookup",
        [
            ("Consulta DNS básica com nslookup", "basic", "nslookup {DOMAIN}", "Resolve o domínio utilizando o servidor DNS configurado."),
            ("Consultar registros MX com nslookup", "basic", "nslookup -type=MX {DOMAIN}", "Lista os registros MX configurados para o domínio."),
            ("Consultar registros NS com nslookup", "basic", "nslookup -type=NS {DOMAIN}", "Lista os servidores NS do domínio."),
        ],
    ),
    (
        "Host",
        "DNS Enumeration",
        "Utilitário simples de consulta DNS para resolução de nomes e registros A, MX e NS.",
        "Realizar consultas DNS diretas e legíveis por tipo de registro.",
        "Em verificações rápidas de resolução DNS.",
        "host [-t TIPO] <dominio>",
        "-t: tipo de registro (A, MX, NS, etc.).",
        "host {DOMAIN}",
        "Útil para checagens rápidas em linha de comando ou scripts shell.",
        "https://bind9.readthedocs.io/",
        "reconnaissance, dns, host",
        [
            ("Resolução DNS simples com host", "basic", "host {DOMAIN}", "Consulta endereços e registros básicos do domínio."),
            ("Consultar registro tipo A com host", "basic", "host -t A {DOMAIN}", "Retorna registros A do domínio."),
            ("Consultar registro tipo MX com host", "basic", "host -t MX {DOMAIN}", "Retorna registros MX do domínio."),
            ("Consultar registro tipo NS com host", "basic", "host -t NS {DOMAIN}", "Retorna registros NS do domínio."),
        ],
    ),
    (
        "TheHarvester",
        "OSINT & Subdomains",
        "Coleta e-mails, subdomínios, hosts e informações públicas a partir de fontes OSINT.",
        "Levantar ativos públicos e subdomínios ligados ao domínio alvo.",
        "Durante reconhecimento OSINT passivo/público inicial.",
        "theHarvester -d <dominio> -b <fonte>",
        "-d: domínio alvo; -b: fonte/módulo de busca (ex.: all, google, bing).",
        "theHarvester -d {DOMAIN} -b all",
        "A disponibilidade de cada fonte varia conforme a versão e configurações locais.",
        "https://github.com/laramies/theHarvester",
        "reconnaissance, osint, theharvester, subdomains",
        [
            ("Coleta OSINT em todas as fontes disponíveis", "intermediate", "theHarvester -d {DOMAIN} -b all", "Executa a coleta para o domínio usando as fontes habilitadas."),
            ("Coleta OSINT utilizando fonte google", "basic", "theHarvester -d {DOMAIN} -b google", "Busca referências públicas do domínio via módulo google."),
            ("Coleta OSINT utilizando fonte bing", "basic", "theHarvester -d {DOMAIN} -b bing", "Busca referências públicas do domínio via módulo bing."),
        ],
    ),
    (
        "Amass",
        "OSINT & DNS Enumeration",
        "Mapeamento de superfície externa, enumeração passiva/ativa de subdomínios e inteligência de ativos.",
        "Descobrir subdomínios e mapear relações de domínio e infraestrutura.",
        "Na enumeração de subdomínios e reconhecimento de ativos externos.",
        "amass <subcomando> [opcoes] -d <dominio>",
        "enum -passive: coleta passiva; enum -active: inclui resolução/sondagem ativa; intel: inteligência de ativos/ASN; -d: domínio.",
        "amass enum -passive -d {DOMAIN}",
        "Verifique a sintaxe e subcomandos da versão instalada do Amass.",
        "https://github.com/owasp-amass/amass",
        "reconnaissance, osint, dns, amass, subdomains",
        [
            ("Enumeração passiva de subdomínios", "basic", "amass enum -passive -d {DOMAIN}", "Enumera subdomínios sem sondagem ativa direta."),
            ("Enumeração ativa de subdomínios", "intermediate", "amass enum -active -d {DOMAIN}", "Combina coleta com resolução DNS e sondagem ativa."),
            ("Inteligência de ativos e domínios relacionados", "intermediate", "amass intel -d {DOMAIN}", "Levanta inteligência de infraestrutura associada ao domínio."),
        ],
    ),
    (
        "Subfinder",
        "OSINT & Subdomains",
        "Ferramenta rápida para descoberta passiva de subdomínios com saída limpa e exportável.",
        "Gerar listas de subdomínios de um domínio alvo.",
        "Antes de resolver ou sondar serviços web em subdomínios.",
        "subfinder -d <dominio> [opcoes]",
        "-d: domínio alvo; -silent: exibe apenas os subdomínios; -o: salva resultado em arquivo.",
        "subfinder -d {DOMAIN} -silent",
        "Combine com httpx para filtrar hosts que respondem em HTTP/HTTPS.",
        "https://github.com/projectdiscovery/subfinder",
        "reconnaissance, subfinder, subdomains, dns",
        [
            ("Listar subdomínios do domínio", "basic", "subfinder -d {DOMAIN}", "Busca e exibe subdomínios encontrados."),
            ("Saída silenciosa apenas com subdomínios", "basic", "subfinder -d {DOMAIN} -silent", "Imprime apenas os nomes de subdomínio sem banner."),
            ("Salvar subdomínios em arquivo", "basic", "subfinder -d {DOMAIN} -o subdomains.txt", "Grava os subdomínios descobertos em subdomains.txt."),
        ],
    ),
    (
        "WhatWeb",
        "Web Reconnaissance",
        "Identifica tecnologias web, servidores, frameworks, CMS e cabeçalhos de aplicações HTTP/HTTPS.",
        "Fazer fingerprinting de tecnologias em aplicações web.",
        "Ao encontrar um serviço HTTP/HTTPS durante o reconhecimento.",
        "whatweb [opcoes] <URL>",
        "-v: saída detalhada; -a: nível de agressividade (1 a 4).",
        "whatweb http://{DOMAIN}",
        "Níveis maiores de agressividade (-a) enviam mais requisições ao alvo.",
        "https://github.com/urbanadventurer/WhatWeb",
        "reconnaissance, web, whatweb, fingerprinting",
        [
            ("Identificar tecnologias em URL alvo", "basic", "whatweb {URL}", "Detecta tecnologias visíveis na resposta HTTP."),
            ("Saída detalhada (-v) de tecnologias", "basic", "whatweb -v {URL}", "Exibe detalhes adicionais de plugins e cabeçalhos."),
            ("Fingerprinting com nível de agressividade 3 (-a 3)", "intermediate", "whatweb -a 3 {URL}", "Executa verificações adicionais conforme o nível 3."),
        ],
    ),
    (
        "HTTPX",
        "Web Reconnaissance",
        "Sonda hosts/URLs HTTP/HTTPS para verificar status, títulos, tecnologias e filtrar alvos ativos.",
        "Identificar aplicações web ativas e coletar informações HTTP.",
        "Após enumerar subdomínios ou hosts, para descobrir serviços web respondendo.",
        "httpx [opcoes]",
        "-l: arquivo com lista de alvos; -u: URL única; -status-code: código HTTP; -title: título da página; -tech-detect: tecnologias; -o: arquivo de saída.",
        "httpx -l subdomains.txt -status-code -title -tech-detect",
        "Use apenas contra hosts incluídos no escopo autorizado.",
        "https://github.com/projectdiscovery/httpx",
        "reconnaissance, web, httpx, http",
        [
            ("Sondar lista de subdomínios em HTTP/HTTPS", "basic", "httpx -l subdomains.txt", "Verifica quais alvos da lista respondem via HTTP/HTTPS."),
            ("Sondar uma URL específica", "basic", "httpx -u {URL}", "Testa a resposta HTTP/HTTPS da URL informada."),
            ("Exibir status code, título e tecnologias", "intermediate", "httpx -status-code -title -tech-detect", "Enriquece a saída HTTP com código de status, title e detecção de stack."),
            ("Salvar alvos ativos em alive.txt", "basic", "httpx -l subdomains.txt -o alive.txt", "Grava os hosts ativos em alive.txt."),
        ],
    ),
    (
        "RustScan",
        "Port Scanning & Discovery",
        "Scanner de portas rápido que pode encaminhar portas abertas para o Nmap.",
        "Descobrir portas abertas rapidamente e alimentar enumeração de serviços.",
        "Quando se deseja varredura rápida de portas antes de inspeção detalhada.",
        "rustscan -a <IP> [opcoes]",
        "-a: endereço IP alvo; --: passa argumentos ao Nmap; -p: lista de portas.",
        "rustscan -a {IP} -- -sV",
        "Ajuste concorrência/batch se notar perda de pacotes ou throttling na rede.",
        "https://github.com/RustScan/RustScan",
        "reconnaissance, ports, rustscan, scanning",
        [
            ("Scan rápido de portas em um IP", "basic", "rustscan -a {IP}", "Identifica portas abertas no IP alvo."),
            ("Scan rápido encaminhando -sV para o Nmap", "intermediate", "rustscan -a {IP} -- -sV", "Localiza portas abertas e executa detecção de versão com Nmap."),
            ("Scan em portas específicas (-p)", "basic", "rustscan -a {IP} -p 80,443,22", "Verifica apenas as portas informadas."),
        ],
    ),
    (
        "Masscan",
        "Port Scanning & Discovery",
        "Scanner de portas assíncrono de alta taxa para ranges de IP e portas.",
        "Realizar varreduras de portas em larga escala ou taxas controladas.",
        "Em reconhecimento de rede quando se controla a taxa (--rate) em escopo autorizado.",
        "masscan <IP> -p<portas> [--rate <N>]",
        "-p: porta ou intervalo de portas; --rate: pacotes por segundo.",
        "masscan {IP} -p80,443 --rate 100",
        "Taxas elevadas podem impactar redes ou acionar controles de segurança; use taxas baixas/moderadas em testes.",
        "https://github.com/robertdavidgraham/masscan",
        "reconnaissance, ports, masscan, scanning",
        [
            ("Verificar portas 80 e 443 com Masscan", "basic", "masscan {IP} -p80,443", "Testa as portas 80 e 443 no alvo."),
            ("Varredura de portas 1-1000 com taxa controlada", "intermediate", "masscan {IP} -p1-1000 --rate 100", "Varre o intervalo 1-1000 limitando a taxa a 100 pacotes/s."),
        ],
    ),
    (
        "Netcat",
        "Banner Grabbing & Port Check",
        "Utilitário de rede para testar conectividade TCP/UDP, portas e banners de serviços.",
        "Verificar se uma porta está acessível e inspecionar banners simples.",
        "Em checagens pontuais de porta ou banner grabbing rápido.",
        "nc -nv <IP> <PORTA>",
        "-n: sem resolução DNS; -v: verboso; -z: modo zero-I/O apenas para checar portas abertas.",
        "nc -nv {IP} {PORT}",
        "Nem todo serviço envia banner imediatamente após a conexão TCP.",
        "https://nc110.sourceforge.io/",
        "reconnaissance, netcat, ports, banner",
        [
            ("Conectar a IP e porta em modo verboso sem DNS", "basic", "nc -nv {IP} {PORT}", "Testa conexão TCP direta com o IP e porta indicados."),
            ("Checar intervalo de portas 1-1000 com Netcat", "intermediate", "nc -zv {IP} 1-1000", "Sonda quais portas TCP no intervalo 1-1000 aceitam conexão."),
        ],
    ),
    (
        "Ping",
        "Host Discovery & Reachability",
        "Ferramenta ICMP/rede para testar alcançabilidade e latência de hosts.",
        "Verificar se um host responde a requisições de alcance na rede.",
        "No teste inicial de conectividade e alcance de host.",
        "ping [opcoes] <IP>",
        "-c: quantidade de pacotes; -i: intervalo em segundos entre envios.",
        "ping -c 4 {IP}",
        "ICMP pode estar bloqueado por firewall mesmo quando o host está ativo.",
        "https://man7.org/linux/man-pages/man8/ping.8.html",
        "reconnaissance, ping, reachability, icmp",
        [
            ("Enviar 4 pacotes de teste de alcance (-c 4)", "basic", "ping -c 4 {IP}", "Envia 4 pacotes e exibe latência e perda."),
            ("Ajustar intervalo entre pacotes para 0.5s (-i 0.5)", "basic", "ping -i 0.5 {IP}", "Envia pacotes a cada 0.5 segundo."),
        ],
    ),
    (
        "Traceroute",
        "Network Path Recon",
        "Mapeia a rota de saltos de rede até o destino.",
        "Inspecionar o caminho de rede e possíveis pontos de bloqueio ou latência.",
        "Ao diagnosticar roteamento e alcance até um domínio ou host.",
        "traceroute [opcoes] <dominio>",
        "-I: usa sondagem ICMP ECHO em vez do padrão.",
        "traceroute {DOMAIN}",
        "Roteadores intermediários podem ocultar saltos (ICMP/UDP bloqueado ou TTL expirado não retornado).",
        "https://man7.org/linux/man-pages/man8/traceroute.8.html",
        "reconnaissance, traceroute, routing, network",
        [
            ("Rastrear rota de rede até o domínio", "basic", "traceroute {DOMAIN}", "Lista os saltos intermediários até o destino."),
            ("Rastrear rota usando ICMP ECHO (-I)", "intermediate", "traceroute -I {DOMAIN}", "Executa traceroute utilizando pacotes ICMP."),
        ],
    ),
    (
        "Naabu",
        "Port Scanning & Discovery",
        "Scanner de portas em Go focado em velocidade e integração com pipelines de reconhecimento.",
        "Descobrir portas abertas em hosts ou listas de alvos.",
        "Para levantamento rápido de portas em hosts ou arquivos de alvos.",
        "naabu -host <dominio> [opcoes]",
        "-host: alvo único; -list: arquivo com hosts; -p: portas específicas.",
        "naabu -host {DOMAIN}",
        "Requer privilégios adequados ou configuração conforme o modo de scan utilizado.",
        "https://github.com/projectdiscovery/naabu",
        "reconnaissance, naabu, ports, scanning",
        [
            ("Escanear portas em um host/domínio", "basic", "naabu -host {DOMAIN}", "Identifica portas abertas no alvo informado."),
            ("Escanear portas a partir de lista em arquivo", "intermediate", "naabu -list hosts.txt", "Lê hosts de hosts.txt e busca portas abertas."),
            ("Escanear portas 80 e 443 com Naabu", "basic", "naabu -host {DOMAIN} -p 80,443", "Verifica portas 80 e 443 no alvo."),
        ],
    ),
    (
        "Fierce",
        "DNS Enumeration",
        "Ferramenta de enumeração DNS para localizar subdomínios, blocos IP e tentativa de zone transfer.",
        "Enumerar subdomínios e informações DNS de um domínio.",
        "Durante enumeração DNS de domínio no escopo.",
        "fierce --domain <dominio>",
        "--domain: domínio alvo.",
        "fierce --domain {DOMAIN}",
        "Use apenas contra domínios autorizados.",
        "https://github.com/mschwager/fierce",
        "reconnaissance, dns, fierce, subdomains",
        [
            ("Enumerar DNS e subdomínios com Fierce", "basic", "fierce --domain {DOMAIN}", "Executa enumeração DNS para o domínio informado."),
        ],
    ),
    (
        "DNSrecon",
        "DNS Enumeration",
        "Ferramenta para enumeração DNS, registros, zone transfer e verificações estruturadas.",
        "Consultar registros DNS e testar configurações de zona do domínio.",
        "Em enumeração DNS aprofundada após consultas básicas.",
        "dnsrecon -d <dominio> [-t TIPO]",
        "-d: domínio alvo; -t: tipo de enumeração (ex.: std).",
        "dnsrecon -d {DOMAIN} -t std",
        "Limite testes de brute force/enumeração ao escopo autorizado.",
        "https://github.com/darkoperator/dnsrecon",
        "reconnaissance, dns, dnsrecon",
        [
            ("Executar DNSrecon padrão no domínio", "basic", "dnsrecon -d {DOMAIN}", "Realiza enumeração DNS inicial para o domínio."),
            ("Executar enumeração padrão explícita (-t std)", "basic", "dnsrecon -d {DOMAIN} -t std", "Consulta registros NS, SOA, A, AAAA, MX e TXT."),
        ],
    ),
    (
        "DNSenum",
        "DNS Enumeration",
        "Script de enumeração DNS para coletar registros, nameservers e endereços relacionados.",
        "Consolidar enumeração de registros DNS de um domínio.",
        "Durante enumeração DNS em ambientes autorizados.",
        "dnsenum <dominio>",
        "Recebe o domínio alvo como argumento.",
        "dnsenum {DOMAIN}",
        "Ajuste opções de wordlist/threads conforme a necessidade e o escopo.",
        "https://github.com/fwaey whispered/dnsenum",
        "reconnaissance, dns, dnsenum",
        [
            ("Executar enumeração DNS com dnsenum", "basic", "dnsenum {DOMAIN}", "Coleta registros e informações DNS do domínio."),
        ],
    ),
    (
        "ExifTool",
        "Metadata & OSINT Recon",
        "Lê e limpa metadados em arquivos (PDF, imagens, documentos) que podem expor informações internas.",
        "Inspecionar metadados de arquivos públicos ou remover metadados antes de compartilhar.",
        "Ao analisar documentos/arquivos baixados durante OSINT ou ao limpar metadados.",
        "exiftool [opcoes] <arquivo>",
        "-all: seleciona todas as tags de metadados (ex.: para remoção com -all=).",
        "exiftool documento.pdf",
        "Para remover metadados, use o operador de atribuição (-all=) em cópia de trabalho e confira o resultado.",
        "https://exiftool.org/",
        "reconnaissance, metadata, exiftool, osint",
        [
            ("Ler metadados de arquivo PDF", "basic", "exiftool arquivo.pdf", "Exibe autor, datas, software gerador e demais metadados do PDF."),
            ("Inspecionar/remover metadados com -all em imagem", "intermediate", "exiftool -all= arquivo.jpg", "Remove metadados existentes da imagem (faça backup antes)."),
        ],
    ),
    (
        "Shodan",
        "Infrastructure & Exposure Recon",
        "Motor de busca de dispositivos e serviços expostos na internet, banners e portas.",
        "Identificar serviços, banners e ativos associados a hostname ou IP.",
        "Durante reconhecimento de infraestrutura externa.",
        "shodan host <IP> / shodan search hostname:<dominio>",
        "hostname:<dominio>: filtra por hostname; shodan host <IP>: detalhes do IP.",
        "shodan host {IP}",
        "Exige conta/chave de API para uso via CLI e valida sempre diretamente no alvo.",
        "https://cli.shodan.io/",
        "reconnaissance, shodan, infrastructure, exposure",
        [
            ("Buscar hosts por hostname no Shodan", "basic", "shodan search hostname:{DOMAIN}", "Pesquisa registros indexados associados ao hostname."),
            ("Consultar detalhes de um IP no Shodan", "basic", "shodan host {IP}", "Exibe portas, serviços e informações registradas para o IP."),
        ],
    ),
    (
        "Censys",
        "Infrastructure & Certificates Recon",
        "Plataforma de inteligência de hosts, serviços e certificados expostos na internet.",
        "Pesquisar ativos, certificados e serviços relacionados a um domínio.",
        "Em reconhecimento de superfície externa e certificados.",
        "censys search \"<consulta>\"",
        "Recebe a expressão de busca para hosts/certificados.",
        "censys search \"{DOMAIN}\"",
        "Requer CLI/credenciais Censys configuradas para consultas via linha de comando.",
        "https://search.censys.io/",
        "reconnaissance, censys, infrastructure, certificates",
        [
            ("Pesquisar domínio no Censys", "basic", "censys search \"{DOMAIN}\"", "Busca registros associados ao domínio no Censys."),
        ],
    ),
    (
        "crt.sh",
        "Certificate Transparency Recon",
        "Base pública de logs de Certificate Transparency para identificar certificados e subdomínios emitidos.",
        "Consultar certificados e subdomínios por domínio sem contato direto com o alvo.",
        "Durante reconhecimento passivo de subdomínios e certificados TLS.",
        "Consulta de certificados e subdomínios por domínio (https://crt.sh/?q=%.dominio.com)",
        "Filtro por domínio ou subdomínio (%25.<dominio>) na interface ou API JSON.",
        "https://crt.sh/?q=%25.{DOMAIN}",
        "Certificados emitidos podem incluir subdomínios antigos ou internos; valide escopo.",
        "https://crt.sh/",
        "reconnaissance, crtsh, certificates, subdomains, ct-logs",
        [
            ("Consulta de certificados e subdomínios por domínio", "basic", "curl -s \"https://crt.sh/?q=%25.{DOMAIN}&output=json\"", "Consulta logs de Certificate Transparency para listar certificados e subdomínios do domínio."),
        ],
    ),
    (
        "Google Dorks",
        "Search Engine OSINT",
        "Operadores de busca avançada para localizar páginas, arquivos, diretórios ou URLs indexadas de um domínio.",
        "Refinar buscas em mecanismos de pesquisa por domínio, tipo de arquivo, URL ou título.",
        "Durante reconhecimento passivo em mecanismos de busca.",
        "site:<dominio> [operadores]",
        "site: restringe ao domínio; filetype: filtra extensão; inurl: busca no caminho/URL; intitle: busca no título.",
        "site:{DOMAIN} filetype:pdf",
        "Apenas em ambientes/escopos autorizados; resultados dependem da indexação do buscador.",
        "https://exploit-db.com/google-hacking-database",
        "reconnaissance, dorks, osint, search",
        [
            ("Restringir busca ao domínio alvo", "basic", "site:{DOMAIN}", "Limita os resultados de busca ao domínio especificado."),
            ("Buscar arquivos PDF no domínio (filetype:pdf)", "basic", "site:{DOMAIN} filetype:pdf", "Localiza documentos PDF indexados no domínio."),
            ("Buscar caminhos administrativos na URL (inurl:admin)", "intermediate", "site:{DOMAIN} inurl:admin", "Procura URLs contendo admin no domínio."),
            ("Buscar diretórios abertos indexados (intitle:index.of)", "intermediate", "site:{DOMAIN} intitle:index.of", "Busca páginas com título Index of associadas ao domínio."),
        ],
    ),
    (
        "Gobuster DNS",
        "DNS Brute Force & Subdomains",
        "Modo dns do Gobuster para descobrir subdomínios de um domínio usando wordlist.",
        "Enumerar subdomínios por força bruta de DNS em escopo autorizado.",
        "Na enumeração ativa de subdomínios quando há wordlist disponível.",
        "gobuster dns -d <dominio> -w <wordlist>",
        "-d: domínio alvo; -w: caminho da wordlist de subdomínios.",
        "gobuster dns -d {DOMAIN} -w wordlist.txt",
        "Use apenas com autorização e ajuste threads/timeout conforme o resolver.",
        "https://github.com/OJ/gobuster",
        "reconnaissance, gobuster, dns, subdomains, brute-force",
        [
            ("Enumerar subdomínios com Gobuster DNS", "basic", "gobuster dns -d {DOMAIN} -w {WORDLIST}", "Testa entradas da wordlist como subdomínios do domínio."),
        ],
    ),
]


class Command(BaseCommand):
    help = "Adiciona as 25 ferramentas de reconhecimento e seus comandos à categoria RECONNAISSANCE."

    def _get_recon_phase(self) -> PhaseCategory:
        phase = (
            PhaseCategory.objects.filter(name__iexact="RECONNAISSANCE").first()
            or PhaseCategory.objects.filter(slug="reconnaissance").first()
        )
        if phase:
            return phase
        return PhaseCategory.objects.create(
            name="RECONNAISSANCE",
            slug="reconnaissance",
            summary="Reconhecimento de rede, OSINT, DNS, WHOIS, infraestrutura e superfície web.",
            order=1,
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

    def handle(self, *args, **options):
        phase = self._get_recon_phase()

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
        ) in RECON_TOOLS:
            existing_tool = Tool.objects.filter(name__iexact=tool_name).first()
            slug = existing_tool.slug if existing_tool else self._unique_tool_slug(tool_name)
            tool, _ = Tool.objects.update_or_create(
                slug=slug,
                defaults={
                    "name": tool_name,
                    "phase": phase,
                    "category_label": category_label,
                    "description": description,
                    "purpose": purpose,
                    "when_to_use": when_to_use,
                    "basic_syntax": basic_syntax,
                    "parameters_notes": parameters_notes,
                    "usage_examples": usage_examples,
                    "notes": notes,
                    "official_references": official_references,
                    "tags": tags,
                },
            )

            for title, level, cmd_template, explanation in commands_list:
                CommandSnippet.objects.update_or_create(
                    tool=tool,
                    title=title,
                    defaults={
                        "phase": phase,
                        "level": level,
                        "command_template": cmd_template,
                        "explanation": explanation,
                        "tags": tags,
                    },
                )

        self.stdout.write(
            self.style.SUCCESS(
                f"Categoria {phase.name} atualizada. Total de ferramentas: {Tool.objects.count()} | "
                f"Total de comandos: {CommandSnippet.objects.count()}"
            )
        )
