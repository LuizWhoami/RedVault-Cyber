"""Expande a Knowledge Base do RedVault com ferramentas, comandos e técnicas por fase."""

from django.core.management.base import BaseCommand
from django.utils.text import slugify
from knowledge.models import CommandSnippet, PhaseCategory, Technique, Tool


def resolve_phase_map() -> dict[str, PhaseCategory]:
    """Mapeia nomes/aliases de fase para os PhaseCategory reais no banco."""
    phases = list(PhaseCategory.objects.order_by("order", "id"))
    by_slug = {p.slug: p for p in phases}
    by_name_upper = {p.name.strip().upper(): p for p in phases}
    default_phase = phases[0] if phases else None

    aliases = {
        "RECONNAISSANCE": ["RECONNAISSANCE", "RECONHECIMENTO"],
        "ENUMERATION": ["ENUMERATION", "ENUMERACAO", "ENUMERAÇÃO"],
        "EXPLOITATION": ["EXPLOITATION", "EXPLORACAO", "EXPLORAÇÃO"],
        "POST-EXPLOITATION": ["POST-EXPLOITATION", "POS-EXPLORACAO", "PÓS-EXPLORAÇÃO"],
        "PRIVILEGE ESCALATION": ["PRIVILEGE ESCALATION", "ESCALONAMENTO DE PRIVILÉGIOS", "ESCALONAMENTO DE PRIVILEGIOS"],
        "ACTIVE DIRECTORY": ["ACTIVE DIRECTORY", "AD"],
        "WEB PENTEST": ["WEB PENTEST", "WEB APPLICATION PENTESTING", "WEB"],
        "API PENTEST": ["API PENTEST", "API SECURITY TESTING", "API"],
    }

    resolved: dict[str, PhaseCategory] = {}
    for canonical, candidates in aliases.items():
        found = None
        for cand in candidates:
            if cand.upper() in by_name_upper:
                found = by_name_upper[cand.upper()]
                break
            if slugify(cand) in by_slug:
                found = by_slug[slugify(cand)]
                break
        if found:
            resolved[canonical] = found
        elif default_phase:
            resolved[canonical] = default_phase
    return resolved


TOOLS_SPEC = [
    # --- RECONNAISSANCE ---
    (
        "RECONNAISSANCE",
        "SpiderFoot",
        "OSINT",
        "Ferramenta OSINT automatizada para consultar dezenas de fontes públicas sobre IPs, domínios, e-mails, ASNs e vazamentos.",
        "Correlacionar dados públicos de um alvo autorizado de forma estruturada.",
        "Durante reconhecimento OSINT para ampliar o mapa de exposição externa.",
        "spiderfoot -s <alvo> -m <modulos>",
        "-s: alvo (domínio, IP, e-mail); -m: módulos específicos; -o: formato de saída.",
        "spiderfoot -s example.com -m sfp_crt,sfp_dnsresolve",
        "Evite módulos intrusivos sem autorização expressa; priorize módulos passivos/OSINT.",
        "https://www.spiderfoot.net/",
        "reconnaissance, osint, correlation, exposure",
        [
            ("Coleta OSINT via módulos de certificados e DNS", "basic", "spiderfoot -s {DOMAIN} -m sfp_crt,sfp_dnsresolve", "Executa módulos passivos de transparência de certificados e resolução DNS."),
        ],
    ),
    (
        "RECONNAISSANCE",
        "Recon-ng",
        "OSINT",
        "Framework modular em Python para reconhecimento web e coleta de informações públicas com workspaces.",
        "Organizar coleta OSINT por workspace de alvo e executar módulos específicos.",
        "Quando se deseja manter histórico de coleta separado por alvo/projeto.",
        "recon-ng",
        "workspaces create <nome>; modules load <modulo>; options set SOURCE <alvo>; run.",
        "recon-ng -w alvo_lab",
        "Configure chaves de API apenas quando necessário para módulos específicos.",
        "https://github.com/lanmaster53/recon-ng",
        "reconnaissance, osint, framework",
        [
            ("Iniciar Recon-ng em workspace nomeado", "basic", "recon-ng -w {DOMAIN}", "Abre o Recon-ng apontando para um workspace dedicado."),
        ],
    ),
    (
        "RECONNAISSANCE",
        "Assetfinder",
        "OSINT & DNS",
        "Utilitário rápido em Go para encontrar subdomínios e domínios relacionados a partir de fontes públicas.",
        "Gerar lista rápida de subdomínios para pipelines de reconhecimento.",
        "No início do mapeamento de subdomínios antes da resolução e sondagem HTTP.",
        "assetfinder --subs-only <dominio>",
        "--subs-only: filtra apenas subdomínios do domínio informado.",
        "assetfinder --subs-only example.com",
        "Valide os hosts retornados com resolução DNS ou httpx.",
        "https://github.com/tomnomnom/assetfinder",
        "reconnaissance, osint, subdomains, dns",
        [
            ("Listar subdomínios de um domínio", "basic", "assetfinder --subs-only {DOMAIN}", "Retorna subdomínios encontrados nas fontes da ferramenta."),
        ],
    ),
    (
        "RECONNAISSANCE",
        "dnsenum / dnsrecon",
        "DNS Enumeration",
        "Ferramentas dedicadas à enumeração DNS: registros A/AAAA/MX/NS/TXT/SOA, zone transfer e brute force autorizado.",
        "Aprofundar enumeração de registros DNS e subdomínios em escopo autorizado.",
        "Após identificar nameservers e registros básicos com dig/host.",
        "dnsrecon -d <dominio> -t std",
        "-d: domínio alvo; -t: tipo de enumeração (std, axfr, brt); -D: wordlist para brute force.",
        "dnsrecon -d example.com -t std",
        "Execute brute force de DNS apenas em ambientes autorizados e com taxa controlada.",
        "https://github.com/darkoperator/dnsrecon",
        "reconnaissance, dns, enumeration, records",
        [
            ("Enumeração DNS padrão com dnsrecon", "basic", "dnsrecon -d {DOMAIN} -t std", "Consulta registros NS, MX, A, AAAA, TXT e SOA do domínio."),
            ("Testar zone transfer (AXFR) com dnsrecon", "intermediate", "dnsrecon -d {DOMAIN} -t axfr", "Verifica se os nameservers permitem transferência de zona."),
        ],
    ),
    (
        "RECONNAISSANCE",
        "crt.sh / RDAP",
        "WHOIS & Domain Info",
        "Consulta Certificate Transparency logs (crt.sh) e dados de registro RDAP/WHOIS para descobrir domínios, SANs e titulares.",
        "Identificar subdomínios emitidos em certificados TLS e informações de registro.",
        "Durante reconhecimento de domínio e mapeamento de certificados públicos.",
        "curl -s \"https://crt.sh/?q=%25.<dominio>&output=json\"",
        "Parâmetro q com wildcard %25.<dominio> busca certificados emitidos para subdomínios.",
        "curl -s \"https://crt.sh/?q=%25.example.com&output=json\" | head -c 500",
        "Nem todo subdomínio em CT log está ativo ou no escopo atual; confirme sempre.",
        "https://crt.sh/",
        "reconnaissance, whois, rdap, certificates, ct-logs",
        [
            ("Consultar subdomínios em logs de Certificate Transparency", "basic", "curl -s \"https://crt.sh/?q=%25.{DOMAIN}&output=json\"", "Consulta registros públicos de certificados emitidos para o domínio."),
        ],
    ),
    (
        "RECONNAISSANCE",
        "Shodan / Censys",
        "Infrastructure Reconnaissance",
        "Motores de busca de dispositivos e serviços conectados à internet com banners, portas e metadados.",
        "Identificar serviços expostos, banners e exposição de ativos em escopo autorizado.",
        "Em reconhecimento de infraestrutura externa e análise de superfície exposta.",
        "shodan host <IP> / consultas de filtro na plataforma",
        "Filtros por IP, hostname, org, port ou produto conforme o plano/CLI.",
        "shodan host 93.184.216.34",
        "Dados indexados podem estar defasados; confirme diretamente no alvo autorizado.",
        "https://www.shodan.io/",
        "reconnaissance, infrastructure, shodan, censys, banners",
        [
            ("Consultar informações indexadas de um IP no Shodan CLI", "basic", "shodan host {IP}", "Exibe portas, serviços e banners registrados para o IP."),
        ],
    ),
    (
        "RECONNAISSANCE",
        "WhatWeb / Katana / waybackurls",
        "Web Reconnaissance",
        "Ferramentas para fingerprinting de tecnologias web (WhatWeb), crawling (Katana) e coleta de URLs históricas (waybackurls).",
        "Mapear tecnologias, endpoints, parâmetros e rotas históricas da aplicação web.",
        "Após identificar hosts HTTP/HTTPS ativos na fase de reconhecimento web.",
        "whatweb <URL> / katana -u <URL>",
        "-u: URL alvo; -a: nível de agressividade no WhatWeb; -d: profundidade no Katana.",
        "whatweb http://10.10.11.42",
        "Prefira modo passivo/leve quando houver WAF ou rate limit ativo.",
        "https://github.com/projectdiscovery/katana",
        "reconnaissance, web, whatweb, katana, waybackurls",
        [
            ("Identificar tecnologias web com WhatWeb", "basic", "whatweb {URL}", "Detecta servidores web, frameworks, headers e tecnologias."),
            ("Crawl de endpoints com Katana", "intermediate", "katana -u {URL} -d 2 -silent", "Rastreia links e endpoints a partir da URL informada."),
        ],
    ),

    # --- ENUMERATION ---
    (
        "ENUMERATION",
        "Rustscan / Masscan",
        "Port Scanning",
        "Scanners de alta velocidade para descoberta rápida de portas abertas antes de aprofundar versões com Nmap.",
        "Acelerar varredura de portas TCP em ranges amplos ou hosts com muitas portas.",
        "No início da enumeração de portas quando se busca rapidez para alimentar o Nmap.",
        "rustscan -a <IP> -- -sV -sC",
        "-a: alvo; --: passa flags seguintes diretamente ao Nmap.",
        "rustscan -a 10.10.11.42 -- -sV",
        "Varreduras muito rápidas podem gerar perda de pacotes ou alertas em firewalls/IDS.",
        "https://github.com/RustScan/RustScan",
        "enumeration, ports, rustscan, masscan, nmap",
        [
            ("Descoberta rápida de portas e encaminhamento para Nmap", "intermediate", "rustscan -a {IP} -- -sV", "Localiza portas abertas rapidamente e roda detecção de versão."),
        ],
    ),
    (
        "ENUMERATION",
        "Feroxbuster / Dirsearch",
        "Directory & File Enumeration",
        "Ferramentas de enumeração recursiva de diretórios e arquivos web com filtragem por status, tamanho e palavras.",
        "Descobrir rotas, diretórios recursivos e arquivos sensíveis em aplicações web.",
        "Durante enumeração web para mapear diretórios e arquivos expostos.",
        "feroxbuster -u <URL> -w <wordlist>",
        "-u: URL alvo; -w: wordlist; -x: extensões; -d: profundidade recursiva; --filter-status: oculta códigos.",
        "feroxbuster -u http://10.10.11.42 -w /usr/share/wordlists/dirb/common.txt --filter-status 404",
        "Controle a recursão (-d) e threads para não sobrecarregar o servidor alvo.",
        "https://github.com/epi052/feroxbuster",
        "enumeration, web, directories, feroxbuster, dirsearch",
        [
            ("Enumeração web filtrando status 404 com Feroxbuster", "basic", "feroxbuster -u {URL} -w {WORDLIST} --filter-status 404", "Enumera caminhos web removendo respostas 404."),
        ],
    ),
    (
        "ENUMERATION",
        "Nikto / Nmap NSE",
        "Vulnerability Scanning",
        "Verificações de servidores web (Nikto) e scripts NSE do Nmap para identificar misconfigurations, arquivos expostos e CVEs.",
        "Levantar possíveis falhas de configuração e vulnerabilidades conhecidas em serviços.",
        "Após enumerar portas e serviços abertos na fase de enumeração.",
        "nikto -h <URL>",
        "-h: host ou URL alvo; -Tuning: categorias de teste no Nikto.",
        "nikto -h http://10.10.11.42",
        "Valide sempre manualmente qualquer achado para evitar falsos positivos.",
        "https://cirt.net/Nikto2",
        "enumeration, vulnerability-scanning, nikto, nse",
        [
            ("Varredura de misconfigurations web com Nikto", "basic", "nikto -h {URL}", "Verifica cabeçalhos, arquivos comuns e possíveis falhas conhecidas no servidor web."),
        ],
    ),
    (
        "ENUMERATION",
        "snmpwalk / ldapsearch / redis-cli / mysql / psql",
        "Service Enumeration (SNMP/LDAP/DB/Redis)",
        "Clientes de linha de comando para enumerar SNMP, diretórios LDAP e bancos/caches (MySQL, PostgreSQL, Redis).",
        "Coletar informações e testar acesso autenticado/anônimo em serviços de rede e dados.",
        "Quando portas 161 (SNMP), 389/636 (LDAP), 3306 (MySQL), 5432 (PostgreSQL) ou 6379 (Redis) estiverem abertas.",
        "snmpwalk -v2c -c public <IP> / redis-cli -h <IP> ping",
        "-v2c/-c: versão e community SNMP; -h/-b: host e base DN LDAP; -h: host Redis/MySQL/PSQL.",
        "snmpwalk -v2c -c public 10.10.11.42 1.3.6.1.2.1.1",
        "Enumere apenas serviços no escopo autorizado e respeite limites de acesso.",
        "https://net-snmp.sourceforge.io/",
        "enumeration, services, snmp, ldap, redis, mysql, postgresql",
        [
            ("Enumerar informações do sistema via SNMPv2c", "intermediate", "snmpwalk -v2c -c public {IP} 1.3.6.1.2.1.1", "Consulta a árvore system via community SNMP public."),
            ("Testar resposta do serviço Redis", "basic", "redis-cli -h {IP} ping", "Verifica conectividade e resposta do servidor Redis."),
        ],
    ),

    # --- EXPLOITATION ---
    (
        "EXPLOITATION",
        "Dalfox / XSStrike",
        "Web Exploitation (XSS)",
        "Ferramentas especializadas na análise e validação de parâmetros potencialmente vulneráveis a Cross-Site Scripting (XSS) em laboratório.",
        "Testar reflexão e execução de payloads XSS de forma controlada.",
        "Após identificar entrada refletida ou armazenada em aplicação web autorizada.",
        "dalfox url \"<URL_COM_PARAM>\"",
        "url: URL com parâmetro a testar; pipe de URLs aceito via stdin.",
        "dalfox url \"http://10.10.11.42/search?q=test\"",
        "Confirme sempre o contexto (HTML, atributo, JS) e aplique encoding/CSP como mitigação.",
        "https://github.com/hahwul/dalfox",
        "exploitation, web, xss, dalfox",
        [
            ("Testar parâmetro web com Dalfox em laboratório", "intermediate", "dalfox url \"{URL}\"", "Analisa reflexão e possíveis contextos de XSS no parâmetro informado."),
        ],
    ),
    (
        "EXPLOITATION",
        "Searchsploit / Impacket / NetExec",
        "Service & Active Directory Exploitation",
        "Base local de exploits (Searchsploit), utilitários de protocolos Windows/AD (Impacket) e ferramenta de avaliação de rede/AD (NetExec).",
        "Pesquisar exploits/CVEs compatíveis e interagir com serviços SMB/WinRM/LDAP em laboratório.",
        "Na exploração de serviços vulneráveis e validação de caminhos em ambientes Windows/AD.",
        "searchsploit <termo_ou_cve>",
        "-m: copia exploit para o diretório atual; -w: exibe URL do Exploit-DB.",
        "searchsploit apache 2.4",
        "Verifique versão exata, arquitetura e compatibilidade antes de executar qualquer exploit em laboratório.",
        "https://www.exploit-db.com/searchsploit",
        "exploitation, services, searchsploit, impacket, netexec",
        [
            ("Pesquisar exploits locais por termo ou versão", "basic", "searchsploit {DOMAIN}", "Busca módulos e referências correspondentes na base local do Exploit-DB."),
        ],
    ),
    (
        "EXPLOITATION",
        "John the Ripper / Hashcat",
        "Authentication & Hash Auditing",
        "Ferramentas para auditoria de força de senhas e recuperação de hashes obtidos em laboratórios autorizados.",
        "Avaliar robustez de hashes/senhas em ambientes autorizados.",
        "Quando hashes são coletados em laboratório ou auditoria autorizada.",
        "hashcat -m <modo> <hash.txt> <wordlist>",
        "-m: código do algoritmo de hash; -a 0: ataque por dicionário.",
        "hashcat -m 0 hashes.txt /usr/share/wordlists/rockyou.txt",
        "Identifique corretamente o tipo de hash antes de iniciar o teste.",
        "https://hashcat.net/hashcat/",
        "exploitation, authentication, hashes, hashcat, john",
        [
            ("Auditoria de hash com Hashcat em modo dicionário", "intermediate", "hashcat -m 0 {WORDLIST} {WORDLIST}", "Exemplo de sintaxe de auditoria de hashes com wordlist."),
        ],
    ),

    # --- POST-EXPLOITATION ---
    (
        "POST-EXPLOITATION",
        "pspy / ss / lsof",
        "Linux Post-Exploitation",
        "Utilitários para monitorar processos em execução sem root (pspy), conexões/portas (ss) e arquivos abertos (lsof).",
        "Observar processos transitórios, sockets abertos e descritores de arquivo no Linux.",
        "Após obter acesso local em um host Linux autorizado.",
        "ss -tulpn",
        "-t: TCP; -u: UDP; -l: sockets em escuta; -p: processo; -n: numérico.",
        "ss -tulpn",
        "Alguns detalhes de processos de outros usuários podem exigir privilégios adicionais.",
        "https://github.com/DominicBreuker/pspy",
        "post-exploitation, linux, processes, network, ss, pspy",
        [
            ("Listar portas e sockets em escuta no Linux", "basic", "ss -tulpn", "Exibe conexões e portas abertas TCP/UDP com processos associados."),
        ],
    ),
    (
        "POST-EXPLOITATION",
        "PowerView / Seatbelt",
        "Windows & AD Post-Exploitation",
        "Ferramentas para inspeção de configurações do host Windows e enumeração de objetos, grupos e relações no Active Directory.",
        "Coletar informações de sistema, políticas, usuários e grupos em ambientes Windows/AD.",
        "Em sessões autenticadas em hosts Windows ou domínios Active Directory autorizados.",
        "Seatbelt.exe -group=system",
        "-group: seleciona grupos de verificações (system, user, misc).",
        "Seatbelt.exe -group=system",
        "Execute apenas em ambientes autorizados e analise as saídas com critério.",
        "https://github.com/GhostPack/Seatbelt",
        "post-exploitation, windows, active-directory, seatbelt, powerview",
        [
            ("Listar usuários locais e sessões no Windows", "basic", "net user && qwinsta", "Exibe contas locais cadastradas e sessões ativas no host Windows."),
        ],
    ),

    # --- WEB PENTEST ---
    (
        "WEB PENTEST",
        "Arjun / ParamSpider",
        "Web Parameter & Endpoint Discovery",
        "Ferramentas para descoberta de parâmetros GET/POST ocultos e URLs/parâmetros associados a alvos web.",
        "Identificar parâmetros aceitos por endpoints para testes de lógica, IDOR, SQLi, XSS ou SSRF.",
        "Durante reconhecimento e mapeamento de superfície de entrada em aplicações web.",
        "arjun -u <URL>",
        "-u: URL alvo; -m: método HTTP (GET, POST, JSON).",
        "arjun -u http://10.10.11.42/item",
        "Use com moderação para evitar bloqueio por WAF ou rate limiting.",
        "https://github.com/s0md3v/Arjun",
        "web-pentest, parameters, arjun, paramspider, owasp",
        [
            ("Descobrir parâmetros HTTP em um endpoint web", "intermediate", "arjun -u {URL}", "Testa nomes comuns de parâmetros para identificar entradas aceitas pela rota."),
        ],
    ),

    # --- API PENTEST ---
    (
        "API PENTEST",
        "Kiterunner",
        "API Endpoint Discovery",
        "Ferramenta voltada à descoberta de rotas e endpoints de APIs REST usando wordlists/schemas específicos.",
        "Mapear rotas de API (v1, users, auth, graphql, etc.) além de diretórios web comuns.",
        "No início do teste de segurança em APIs para inventariar endpoints e métodos.",
        "kr scan <URL> -w <routes-wordlist>",
        "scan: modo de varredura de rotas; -w: lista de rotas de API.",
        "kr scan http://10.10.11.42 -w routes-large.kite",
        "Confirme autorização e limite de requisições antes de varrer endpoints de API.",
        "https://github.com/assetnote/kiterunner",
        "api-pentest, endpoints, rest, kiterunner, owasp-api",
        [
            ("Mapear rotas de API com Kiterunner", "intermediate", "kr scan {URL} -w routes.kite", "Testa caminhos comuns de API contra a URL base informada."),
        ],
    ),
]

TECHNIQUES_SPEC = [
    ("RECONNAISSANCE", "OSINT, DNS, WHOIS/RDAP e Reconhecimento de Infraestrutura/Web", "Combina fontes públicas, registros DNS (A/AAAA/MX/NS/TXT/CNAME/SOA/AXFR), WHOIS/RDAP, CT logs e sondagem HTTP/histórico de URLs.", "Confirme sempre o escopo autorizado e diferencie dados passivos de interações diretas.", "reconnaissance, osint, dns, web"),
    ("ENUMERATION", "Port Scanning, Diretórios/Arquivos, Vulnerability Scanning e Serviços", "Combina varredura de portas, enumeração de diretórios/arquivos/vhosts, checagem de vulnerabilidades e enumeração de serviços (HTTP, SMB, SSH, FTP, SNMP, LDAP, DBs, Redis).", "Registre versões exatas, status HTTP e banners para orientar a análise.", "enumeration, ports, services, web"),
    ("EXPLOITATION", "Exploração Web, Exploração de Serviços e Testes de Autenticação", "Valida vulnerabilidades web (SQLi, XSS, LFI/RFI, SSRF, SSTI, Command Injection, Upload, Path Traversal, IDOR, Auth/Access Control, Deserialization, Smuggling, CRLF, Race Conditions) e autenticação com cautela.", "Trabalhe apenas em ambientes autorizados, com limites de tentativa e evidências claras.", "exploitation, web, auth, services"),
    ("POST-EXPLOITATION", "Inventário Pós-Acesso em Linux e Windows", "Enumera usuário, sistema, rede, processos, serviços, tarefas agendadas, permissões e arquivos relevantes em Linux e Windows.", "Evite alterações destrutivas e documente cada evidência coletada.", "post-exploitation, linux, windows"),
    ("WEB PENTEST", "Metodologia Web (OWASP WSTG / ASVS / Top 10:2025 / PortSwigger)", "Avalia superfície HTTP, headers/cookies/CORS/CSP, autenticação/autorização e falhas web com identificação, validação, evidência e mitigação.", "Relacione cada vulnerabilidade à causa raiz e à correção recomendada.", "web-pentest, owasp, wstg, portswigger"),
    ("API PENTEST", "Segurança de APIs REST e GraphQL (OWASP API Top 10:2023)", "Testa descoberta de endpoints, autenticação (JWT, OAuth 2.0, API Keys, Bearer), API1–API10 e recursos GraphQL (introspection, queries, mutations, batching, authorization).", "Verifique controles de autorização por objeto, propriedade e função em cada rota.", "api-pentest, rest, graphql, owasp-api"),
]


class Command(BaseCommand):
    help = "Expande a Knowledge Base do RedVault com ferramentas, comandos e técnicas adicionais."

    def _unique_tool_slug(self, name: str) -> str:
        existing = Tool.objects.filter(name=name).first()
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
        phase_map = resolve_phase_map()

        for (
            phase_key,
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
        ) in TOOLS_SPEC:
            phase = phase_map.get(phase_key)
            slug = self._unique_tool_slug(tool_name)
            tool, _ = Tool.objects.update_or_create(
                name=tool_name,
                defaults={
                    "slug": slug,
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

        for phase_key, title, summary, details, tags in TECHNIQUES_SPEC:
            phase = phase_map.get(phase_key)
            if not phase:
                continue
            Technique.objects.update_or_create(
                title=title,
                defaults={
                    "phase": phase,
                    "slug": slugify(title)[:50],
                    "summary": summary,
                    "details": details,
                    "tags": tags,
                },
            )

        self.stdout.write(
            self.style.SUCCESS(
                f"Knowledge Base atualizada: {PhaseCategory.objects.count()} fases, "
                f"{Tool.objects.count()} ferramentas, {CommandSnippet.objects.count()} comandos e "
                f"{Technique.objects.count()} técnicas."
            )
        )
