"""Adiciona as categorias LINUX PRIVILEGE ESCALATION e WINDOWS PRIVILEGE ESCALATION com suas ferramentas e comandos."""

from django.core.management.base import BaseCommand
from django.utils.text import slugify
from knowledge.models import CommandSnippet, PhaseCategory, Technique, Tool

PRIVESC_PHASES = [
    (
        "LINUX PRIVILEGE ESCALATION",
        "SUID/SGID, sudoers, Linux capabilities, cron jobs, PATH hijacking, kernel e vetores locais em Linux.",
        5,
    ),
    (
        "WINDOWS PRIVILEGE ESCALATION",
        "Enumeração local, serviços vulneráveis, tokens e privilégios, vetores locais e Active Directory.",
        6,
    ),
]

PRIVESC_TOOLS = [
    # --- LINUX PRIVILEGE ESCALATION ---
    (
        "LINUX PRIVILEGE ESCALATION",
        "GTFOBins & SUID/Sudo Audit",
        "Linux Privilege Escalation",
        "Referência curada de binários Unix/Linux exploráveis quando configurados com SUID, SGID, sudo ou capabilities.",
        "Identificar e validar abusos legítimos de binários mal configurados para escalonamento local no Linux.",
        "Após encontrar executáveis SUID/SGID, entradas em sudo -l ou capabilities atribuídas.",
        "find / -perm -4000 -type f 2>/dev/null",
        "-perm -4000: busca bit SUID; -perm -2000: busca bit SGID; sudo -l: lista comandos permitidos via sudo.",
        "find / -perm -4000 -type f 2>/dev/null && sudo -l",
        "Confirme permissões reais, ambiente restrito (rbash/env_reset) e versão antes de validar em laboratório.",
        "https://gtfobins.github.io/",
        "linux-privesc, suid, sgid, sudo, gtfobins",
        [
            (
                "Localizar arquivos SUID e SGID no sistema",
                "basic",
                "find / -perm -4000 -o -perm -2000 -type f 2>/dev/null",
                "Varre o sistema de arquivos buscando binários com bits SUID (4000) ou SGID (2000).",
            ),
            (
                "Inspecionar regras sudo e variáveis preservadas",
                "basic",
                "sudo -l && sudo -V | head -n 5",
                "Lista binários permitidos via sudo (incluindo NOPASSWD e wildcards) e a versão do sudo.",
            ),
            (
                "Verificar binários com Linux Capabilities",
                "intermediate",
                "getcap -r / 2>/dev/null",
                "Identifica capabilities como cap_setuid, cap_dac_override ou cap_sys_admin atribuídas a arquivos.",
            ),
        ],
    ),
    (
        "LINUX PRIVILEGE ESCALATION",
        "Cron, PATH & Kernel Audit (Linux)",
        "Linux Privilege Escalation",
        "Conjunto de verificações para tarefas agendadas (cron/systemd timers), hijacking de PATH/LD_PRELOAD e versão do kernel.",
        "Mapear vetores locais baseados em agendamento, variáveis de ambiente, montagens e vulnerabilidades de kernel.",
        "Quando SUID e sudo não revelam vetor imediato ou para auditoria completa do host Linux.",
        "cat /etc/crontab && uname -r",
        "uname -r: versão do kernel; systemctl list-timers: timers ativos; find / -writable: arquivos graváveis.",
        "cat /etc/crontab && ls -la /etc/cron.d/ && uname -r",
        "Exploits de kernel podem causar kernel panic; prefira vetores de configuração antes de testar kernel exploits.",
        "https://www.kernel.org/doc/html/latest/",
        "linux-privesc, cron, path-hijacking, kernel, systemd",
        [
            (
                "Enumerar cron jobs, timers e variável PATH",
                "basic",
                "crontab -l 2>/dev/null; cat /etc/crontab; ls -la /etc/cron.d/; echo \"$PATH\"",
                "Exibe tarefas agendadas do usuário/sistema e a ordem de diretórios no PATH.",
            ),
            (
                "Verificar kernel, montagens NFS e arquivos graváveis",
                "intermediate",
                "uname -a && mount && find / -writable -type f 2>/dev/null | grep -vE '^/(proc|sys|dev|run)/'",
                "Identifica kernel para pesquisa no Searchsploit, opções de mount (como no_root_squash) e arquivos graváveis.",
            ),
        ],
    ),

    # --- WINDOWS PRIVILEGE ESCALATION ---
    (
        "WINDOWS PRIVILEGE ESCALATION",
        "Tokens, Privileges & Potato Suite (Windows)",
        "Windows Privilege Escalation",
        "Análise de privilégios do token Windows (SeImpersonatePrivilege, SeBackupPrivilege, SeDebugPrivilege) e técnicas de impersonation.",
        "Identificar e explorar privilégios de token e falhas de serviço em hosts Windows autorizados.",
        "Quando whoami /priv exibe SeImpersonatePrivilege, SeAssignPrimaryTokenPrivilege ou privilégios administrativos.",
        "whoami /all",
        "/all: mostra SIDs, grupos locais/domínio e estado (Enabled/Disabled) de cada privilégio no token.",
        "whoami /all && systeminfo",
        "A técnica compatível (PrintSpoofer, GodPotato, JuicyPotato) depende da build do Windows e dos serviços ativos.",
        "https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants",
        "windows-privesc, tokens, seimpersonate, godpotato, printspoofer",
        [
            (
                "Auditar token atual, grupos e privilégios no Windows",
                "basic",
                "whoami /all",
                "Verifica privilégios habilitados no token atual e associação a grupos locais ou de domínio.",
            ),
            (
                "Enumerar serviços, caminhos sem aspas e tarefas agendadas",
                "intermediate",
                "sc query state= all && wmic service get name,displayname,pathname,startmode | findstr /i \"auto\" && schtasks /query /fo LIST /v",
                "Identifica serviços em execução, Unquoted Service Paths e tarefas agendadas com privilégios elevados.",
            ),
            (
                "Verificar AlwaysInstallElevated e atualizações instaladas",
                "advanced",
                "reg query HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated 2>nul & reg query HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated 2>nul & wmic qfe list brief",
                "Checa se pacotes MSI instalam com privilégios SYSTEM e lista hotfixes aplicados.",
            ),
        ],
    ),
    (
        "WINDOWS PRIVILEGE ESCALATION",
        "Active Directory & Lateral Movement Toolkit",
        "Windows Privilege Escalation & AD",
        "Metodologia e comandos para enumeração de Active Directory, Kerberoasting, AS-REP Roasting, ACLs e movimento lateral.",
        "Mapear caminhos de escalonamento e movimentação lateral em ambientes Active Directory autorizados.",
        "Após obter acesso ou credenciais de domínio em avaliações de Active Directory.",
        "net user /domain && net group \"Domain Admins\" /domain",
        "/domain: consulta o controlador de domínio; SharpHound/BloodHound mapeia grafos de ACL e sessões.",
        "net user /domain && net group \"Domain Admins\" /domain",
        "Respeite políticas de bloqueio de conta ao testar spraying e valide pré-requisitos de delegação/Kerberos.",
        "https://bloodhound.readthedocs.io/",
        "windows-privesc, active-directory, bloodhound, kerberoasting, impacket",
        [
            (
                "Mapear usuários, grupos e políticas de senha do domínio AD",
                "basic",
                "net user /domain && net group \"Domain Admins\" /domain && net accounts /domain",
                "Coleta contas do domínio, administradores e política de bloqueio/expiração de senhas.",
            ),
            (
                "Coletar dados do domínio para BloodHound com SharpHound",
                "intermediate",
                "SharpHound.exe -c All --zipfilename ad_recon.zip",
                "Coleta sessões, grupos, ACLs, GPOs e relações de confiança para análise de caminhos de ataque.",
            ),
        ],
    ),
]

PRIVESC_TECHNIQUES = [
    (
        "LINUX PRIVILEGE ESCALATION",
        "Metodologia Completa de Escalonamento Local em Linux",
        "Cobre SUID/SGID (find + GTFOBins), regras sudo (NOPASSWD/wildcards), Linux capabilities (getcap), cron jobs, PATH hijacking, kernel exploits e vetores como Docker/LXD/NFS/LD_PRELOAD.",
        "Sempre valide permissões de escrita, variáveis preservadas no sudoers e estabilidade antes de executar qualquer técnica.",
        "linux-privesc, suid, sudo, capabilities, cron, path, kernel",
    ),
    (
        "WINDOWS PRIVILEGE ESCALATION",
        "Metodologia de Escalonamento Local e Active Directory em Windows",
        "Cobre enumeração inicial (whoami /all, systeminfo, qfe), serviços vulneráveis (Unquoted Paths, permissões fracas, DLL hijacking), tokens (SeImpersonate/SeDebug), registro/GPO e ataques AD (Kerberoasting, AS-REP, ACLs, PtH/PtT).",
        "Verifique build do Windows, estado dos privilégios no token e política de bloqueio do domínio antes de testar.",
        "windows-privesc, tokens, services, active-directory, kerberoasting",
    ),
]


class Command(BaseCommand):
    help = "Adiciona LINUX PRIVILEGE ESCALATION e WINDOWS PRIVILEGE ESCALATION com ferramentas, comandos e técnicas."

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
        phase_map: dict[str, PhaseCategory] = {}
        for phase_name, summary, order_val in PRIVESC_PHASES:
            phase, _ = PhaseCategory.objects.update_or_create(
                slug=slugify(phase_name),
                defaults={
                    "name": phase_name,
                    "summary": summary,
                    "order": order_val,
                },
            )
            phase_map[phase_name] = phase

        # Garante que WEB PENTEST e API PENTEST fiquem ordenados logo após as fases de PrivEsc
        for idx, name in enumerate(["WEB PENTEST", "API PENTEST"], start=7):
            PhaseCategory.objects.filter(name=name).update(order=idx)

        for (
            phase_name,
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
        ) in PRIVESC_TOOLS:
            phase = phase_map[phase_name]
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

        for phase_name, title, summary, details, tags in PRIVESC_TECHNIQUES:
            phase = phase_map[phase_name]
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
                f"Concluído! Fases atuais: {[p.name for p in PhaseCategory.objects.order_by('order', 'id')]} | "
                f"Ferramentas: {Tool.objects.count()} | Comandos: {CommandSnippet.objects.count()} | "
                f"Técnicas: {Technique.objects.count()}"
            )
        )
