"""Popula fases, tecnicas, ferramentas e comandos iniciais da Knowledge Base."""

from django.core.management.base import BaseCommand
from django.utils.text import slugify
from knowledge.models import CommandSnippet, PhaseCategory, Technique, Tool


PHASES_DATA = [
    ("Reconhecimento", "OSINT, WHOIS, DNS, Subdomain Enumeration, Google Dorks, Certificate Transparency e identificacao de tecnologias."),
    ("Enumeracao", "Mapeamento de portas, servicos, versoes, diretorios web e protocolos (Nmap, Rustscan, Masscan, Nuclei, Gobuster, Feroxbuster, Dirsearch, Nikto, SMB, FTP, SSH, HTTP, DNS)."),
    ("Exploracao", "Validacao e exploracao de falhas (SQL Injection, XSS, LFI/RFI, SSTI, File Upload, IDOR, SSRF, Command Injection, Authentication Bypass, servicos, exploits publicos e Metasploit)."),
    ("Pos-exploracao", "Coleta de contexto no host comprometido: usuarios, informacoes do sistema, analise de arquivos, credenciais, movimentacao lateral e coleta de evidencias."),
    ("Privilege Escalation Linux", "Escalacao de privilegios em Linux: SUID/SGID, Sudo, Capabilities, Cron Jobs, PATH Hijacking, Kernel, LinPEAS e GTFOBins."),
    ("Privilege Escalation Windows", "Escalacao de privilegios em Windows: WinPEAS, servicos, permissoes, tarefas agendadas, tokens, credenciais e misconfigurations."),
    ("Web Pentest", "Avaliacao de aplicacoes web: OWASP WSTG, OWASP ASVS, OWASP Top 10, Burp Suite, HTTP, cookies, sessoes, autenticacao e APIs REST."),
    ("API Pentest", "Seguranca de APIs: BOLA/IDOR, Broken Authentication, Excessive Data Exposure, Mass Assignment, Rate Limiting, JWT, OAuth e GraphQL."),
]

TECHNIQUES_DATA = [
    ("Reconhecimento", "OSINT & Google Dorks", "Coleta passiva de informacoes publicas, metadados e operadores avancados de busca.", "site:{DOMAIN} ext:pdf | intitle:\"index of\" intext:backup", "recon, osint, dorks"),
    ("Reconhecimento", "DNS & Subdomain Enumeration", "Mapeamento de registros A, AAAA, MX, NS, TXT, CNAME e subdominios via CT logs e dicionarios.", "Consulte logs de Certificate Transparency e resolva subdominios contra {DOMAIN}.", "recon, dns, subdomains"),
    ("Enumeracao", "Enumeracao SMB, FTP, SSH, HTTP e DNS", "Identificacao de banners, compartilhamentos abertos, transferencia de zona e rotas web.", "Combine varredura de portas com enumeracao especifica por protocolo em {IP}.", "enum, smb, http, dns"),
    ("Exploracao", "Web Injection & Access Control (SQLi, XSS, LFI, SSRF, IDOR)", "Testes de entrada nao confiavel, inclusao de arquivos, requisicoes no servidor e falhas de objeto.", "Valide parametros em {URL} e observe comportamento de resposta e tempo.", "exploit, web, sqli, lfi, ssrf, idor"),
    ("Pos-exploracao", "Coleta de Sistema, Credenciais e Movimentacao Lateral", "Inspecao de usuarios, processos, configuracoes, chaves/hashes e pivots na rede interna.", "Documente cada artefato encontrado sem alterar arquivos criticos sem necessidade.", "post-exploit, creds, lateral"),
    ("Privilege Escalation Linux", "SUID/SGID, Sudo, Capabilities, Cron & GTFOBins", "Busca por vetores locais de escalacao de privilegio e binarios confiaveis com abuso conhecido.", "Verifique sudo -l, binarios SUID, capabilities e tarefas agendadas.", "privesc, linux, sudo, suid"),
    ("Privilege Escalation Windows", "Servicos, Tokens, Credenciais & WinPEAS", "Analise de permissoes de servicos, tokens de acesso, Unattend/credenciais e misconfigurations.", "Colete informacoes do sistema e avalie permissoes de servicos e agendamentos.", "privesc, windows, services"),
    ("Web Pentest", "OWASP WSTG, ASVS, Sessoes e APIs REST", "Verificacao sistematica de controle de sessao, cookies, autenticacao e endpoints REST.", "Intercepte e analise requisicoes e respostas HTTP no proxy.", "web, owasp, rest, sessions"),
    ("API Pentest", "BOLA/IDOR, JWT, OAuth, Mass Assignment e GraphQL", "Testes de autorizacao por objeto, validacao de tokens, campos extras e introspeccao de schema.", "Teste manipulacao de identificadores, escopos e campos em payloads JSON/GraphQL.", "api, bola, jwt, oauth, graphql"),
]

TOOLS_DATA = [
    {
        "phase": "Enumeracao",
        "name": "Nmap",
        "category_label": "Scanner de Rede e Portas",
        "description": "Ferramenta padrao para descoberta de hosts, varredura de portas, deteccao de servicos/versoes e scripts NSE.",
        "purpose": "Mapear superficie de rede exposta em {IP} ou {DOMAIN} e identificar servicos ativos.",
        "when_to_use": "Logo no inicio da enumeracao de rede e servicos para definir alvos e portas abertas.",
        "basic_syntax": "nmap [opcoes] {IP}",
        "parameters_notes": "-sC: scripts padrao seguros | -sV: deteccao de versao | -p-: todas as 65535 portas | -T4: temporizacao rapida.",
        "usage_examples": "Use varredura rapida em -p- e depois aprofunde versoes/scripts nas portas encontradas.",
        "notes": "Varreduras agressivas podem gerar volume alto de trafego em ambientes monitorados.",
        "official_references": "https://nmap.org/book/man.html",
        "tags": "nmap, ports, enum, nse",
        "commands": [
            ("basic", "Descoberta rapida de versoes e scripts padrao", "nmap -sC -sV -T4 {IP}", "Executa scripts padrao e detecta versao dos servicos em {IP}."),
            ("advanced", "Varredura completa de todas as portas TCP", "nmap -p- --min-rate 1000 -T4 {IP}", "Verifica todas as 65535 portas TCP em {IP} com taxa minima configurada."),
        ],
    },
    {
        "phase": "Enumeracao",
        "name": "Feroxbuster",
        "category_label": "Enumeracao Web / Diretorios",
        "description": "Ferramenta rapida de descoberta recursiva de diretorios e arquivos web escrita em Rust.",
        "purpose": "Encontrar rotas, arquivos ocultos, backups e endpoints em {URL}.",
        "when_to_use": "Durante a enumeracao HTTP/HTTPS apos identificar um servidor web ativo.",
        "basic_syntax": "feroxbuster -u {URL} -w {WORDLIST}",
        "parameters_notes": "-u: URL alvo | -w: wordlist | -x: extensoes (php,html,txt,bak) | --depth: profundidade recursiva.",
        "usage_examples": "Teste diretorios iniciais e filtre codigos de resposta irrelevantes.",
        "notes": "Ajuste threads conforme a estabilidade do alvo e rate limiting.",
        "official_references": "https://epi052.github.io/feroxbuster/",
        "tags": "web, fuzzing, dirbuster, enum",
        "commands": [
            ("basic", "Fuzzing de diretorios e arquivos com extensoes comuns", "feroxbuster -u {URL} -w {WORDLIST} -x php,html,txt,json", "Busca caminhos e arquivos com extensoes em {URL} usando {WORDLIST}."),
        ],
    },
    {
        "phase": "Web Pentest",
        "name": "Nuclei",
        "category_label": "Scanner Baseado em Templates",
        "description": "Motor rapido de verificacao baseada em templates YAML para exposicoes, misconfigurations e CVEs conhecidas.",
        "purpose": "Identificar padroes conhecidos, paineis expostos e vulnerabilidades catalogadas em {URL}.",
        "when_to_use": "Apos mapeamento inicial de URLs e servicos HTTP para checagens estruturadas.",
        "basic_syntax": "nuclei -u {URL} -t [templates]",
        "parameters_notes": "-u: URL alvo | -t: caminho ou tag de templates | -severity: filtrar severidade.",
        "usage_examples": "Execute templates de severidade medium, high e critical contra {URL}.",
        "notes": "Confirme manualmente qualquer achado antes de registrar como vulnerabilidade validada.",
        "official_references": "https://docs.projectdiscovery.io/tools/nuclei/",
        "tags": "nuclei, web, templates, cve",
        "commands": [
            ("basic", "Execucao de templates por severidade no alvo", "nuclei -u {URL} -severity medium,high,critical", "Roda templates de severidade media a critica contra {URL}."),
        ],
    },
    {
        "phase": "Privilege Escalation Linux",
        "name": "LinPEAS",
        "category_label": "Enumeracao Local Linux",
        "description": "Script de enumeracao local para destacar possiveis caminhos de escalacao de privilegio em sistemas Linux.",
        "purpose": "Coletar informacoes de ambiente, permissoes, SUID, sudo, cron e servicos locais.",
        "when_to_use": "Apos obter shell inicial em um host Linux durante a fase de Privilege Escalation.",
        "basic_syntax": "./linpeas.sh",
        "parameters_notes": "Pode ser executado direto ou redirecionado para arquivo de log para analise calma.",
        "usage_examples": "Salve a saida em arquivo para revisar achados sem perder linhas no terminal.",
        "notes": "Itens destacados pelo script sao indicios que exigem validacao manual.",
        "official_references": "https://github.com/peass-ng/PEASS-ng/tree/master/linPEAS",
        "tags": "linux, privesc, enum, peass",
        "commands": [
            ("basic", "Executar LinPEAS salvando saida para analise", "./linpeas.sh | tee /tmp/linpeas_out.txt", "Executa o LinPEAS e grava o resultado em /tmp/linpeas_out.txt."),
        ],
    },
]


class Command(BaseCommand):
    help = "Popula dados iniciais da Knowledge Base (fases, tecnicas, ferramentas e comandos)."

    def handle(self, *args, **options):
        phase_map = {}
        for idx, (name, summary) in enumerate(PHASES_DATA, start=1):
            phase, _ = PhaseCategory.objects.update_or_create(
                slug=slugify(name),
                defaults={
                    "name": name,
                    "order": idx,
                    "summary": summary,
                },
            )
            phase_map[name] = phase

        for phase_name, title, summary, details, tags in TECHNIQUES_DATA:
            phase = phase_map[phase_name]
            existing = Technique.objects.filter(phase=phase, title=title, is_custom=False).first()
            if existing:
                existing.summary = summary
                existing.details = details
                existing.tags = tags
                existing.save()
            else:
                Technique.objects.create(
                    phase=phase,
                    title=title,
                    summary=summary,
                    details=details,
                    tags=tags,
                    is_custom=False,
                )

        for item in TOOLS_DATA:
            phase = phase_map.get(item["phase"])
            tool, _ = Tool.objects.update_or_create(
                slug=slugify(item["name"]),
                defaults={
                    "phase": phase,
                    "name": item["name"],
                    "category_label": item["category_label"],
                    "description": item["description"],
                    "purpose": item["purpose"],
                    "when_to_use": item["when_to_use"],
                    "basic_syntax": item["basic_syntax"],
                    "parameters_notes": item["parameters_notes"],
                    "usage_examples": item["usage_examples"],
                    "notes": item["notes"],
                    "official_references": item["official_references"],
                    "tags": item["tags"],
                    "is_custom": False,
                },
            )
            for level, cmd_title, cmd_template, explanation in item["commands"]:
                snippet = CommandSnippet.objects.filter(
                    tool=tool,
                    title=cmd_title,
                    is_custom=False,
                ).first()
                if snippet:
                    snippet.level = level
                    snippet.command_template = cmd_template
                    snippet.explanation = explanation
                    snippet.phase = phase
                    snippet.save()
                else:
                    CommandSnippet.objects.create(
                        tool=tool,
                        phase=phase,
                        title=cmd_title,
                        level=level,
                        command_template=cmd_template,
                        explanation=explanation,
                        is_custom=False,
                    )

        self.stdout.write(self.style.SUCCESS("Knowledge Base inicial populada com sucesso."))
