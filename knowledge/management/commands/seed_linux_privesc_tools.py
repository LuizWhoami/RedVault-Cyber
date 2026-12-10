"""Adiciona ferramentas e comandos de Linux PrivEsc à categoria LINUX PRIVILEGE ESCALATION sem duplicar comandos."""

from django.core.management.base import BaseCommand
from django.utils.text import slugify
from knowledge.models import CommandSnippet, PhaseCategory, Tool


LINUX_PRIVESC_TOOLS = [
    (
        "LinPEAS",
        "Linux Local Enumeration Script",
        "Script de enumeração local para Linux que destaca configurações, permissões e possíveis vetores de escalonamento.",
        "Levantar configurações locais e potenciais caminhos de escalonamento de privilégio em Linux.",
        "Após obter acesso inicial em um host Linux autorizado.",
        "./linpeas.sh [opcoes]",
        "-a: execução abrangente; -s: modo silencioso/resumido.",
        "./linpeas.sh -a | tee /tmp/linpeas.out",
        "Valide manualmente cada achado antes de testar qualquer vetor local.",
        "https://github.com/peass-ng/PEASS-ng/tree/master/linPEAS",
        "linux-privesc, linpeas, linux, enumeration",
        [
            ("Executar LinPEAS padrão", "basic", "./linpeas.sh", "Roda o script LinPEAS com configuração padrão no host Linux."),
            ("Executar LinPEAS em modo abrangente (-a)", "intermediate", "./linpeas.sh -a", "Executa verificações mais amplas no sistema."),
            ("Executar LinPEAS em modo silencioso (-s)", "basic", "./linpeas.sh -s", "Reduz ruído visual focando nos destaques."),
        ],
    ),
    (
        "Linux Smart Enumeration (LSE)",
        "Linux Local Enumeration Script",
        "Script de enumeração local para Linux com níveis configuráveis de profundidade (-l0, -l1, -l2).",
        "Enumerar o host Linux ajustando o nível de detalhe conforme a necessidade.",
        "Durante enumeração local em sistemas Linux autorizados.",
        "./lse.sh -l<NIVEL>",
        "-l0: nível 0; -l1: nível 1; -l2: nível 2.",
        "./lse.sh -l1",
        "Inicie por níveis mais leves (-l0/-l1) antes de executar níveis mais verbosos.",
        "https://github.com/diego-treitos/linux-smart-enumeration",
        "linux-privesc, lse, linux, enumeration",
        [
            ("Executar LSE nível 0 (-l0)", "basic", "./lse.sh -l0", "Executa enumeração no nível 0."),
            ("Executar LSE nível 1 (-l1)", "basic", "./lse.sh -l1", "Executa enumeração no nível 1."),
            ("Executar LSE nível 2 (-l2)", "intermediate", "./lse.sh -l2", "Executa enumeração no nível 2."),
        ],
    ),
    (
        "LinEnum",
        "Linux Enumeration Script",
        "Script shell para coleta de informações locais em sistemas Linux.",
        "Inventariar configurações, usuários, processos, rede e serviços no Linux.",
        "Em sessões locais no Linux durante enumeração de escalonamento.",
        "./LinEnum.sh [opcoes]",
        "-t: modo thorough/detalhado.",
        "./LinEnum.sh -t",
        "Revise os resultados e confirme permissões reais no sistema de arquivos.",
        "https://github.com/rebootuser/LinEnum",
        "linux-privesc, linenum, linux, enumeration",
        [
            ("Executar LinEnum padrão", "basic", "./LinEnum.sh", "Executa a enumeração padrão do LinEnum."),
            ("Executar LinEnum em modo detalhado (-t)", "intermediate", "./LinEnum.sh -t", "Executa verificações adicionais com maior detalhe."),
        ],
    ),
    (
        "Linux Exploit Suggester",
        "Kernel Exploit Candidate Suggester",
        "Ferramenta que sugere potenciais exploits de kernel com base na versão/distribuição identificada.",
        "Identificar candidatos de exploits de kernel correspondentes ao ambiente Linux.",
        "Após coletar versão do kernel/SO em hosts Linux autorizados.",
        "./linux-exploit-suggester.sh [opcoes]",
        "--check: verifica atualizações/checagens suportadas pelo script.",
        "./linux-exploit-suggester.sh",
        "Exploits de kernel podem causar instabilidade ou kernel panic; valide cautelosamente em laboratório.",
        "https://github.com/mzet-/linux-exploit-suggester",
        "linux-privesc, kernel, exploit-suggester, linux",
        [
            ("Executar Linux Exploit Suggester", "intermediate", "./linux-exploit-suggester.sh", "Analisa kernel/sistema e sugere potenciais exploits locais."),
            ("Verificar com opção --check", "basic", "./linux-exploit-suggester.sh --check", "Executa verificação suportada pelo script."),
        ],
    ),
    (
        "GTFOBins",
        "SUID / Sudo / Capabilities Reference",
        "Base de referência curada de binários Unix/Linux que podem ser abusados em configurações inseguras de SUID, sudo ou capabilities.",
        "Identificar binários acessíveis e checar permissões/arquivos graváveis relacionados.",
        "Ao mapear sudo -l, SUID/SGID, capabilities e diretórios/arquivos graváveis.",
        "sudo -l / find / -perm -4000 ... / getcap -r / ...",
        "sudo -l, find / -perm -4000 -type f 2>/dev/null, getcap -r / 2>/dev/null, find / -writable -type d, find / -type f -writable.",
        "sudo -l && find / -perm -4000 -type f 2>/dev/null",
        "Confirme sempre permissões reais e contexto antes de usar qualquer referência do GTFOBins.",
        "https://gtfobins.github.io/",
        "linux-privesc, gtfobins, suid, sudo, capabilities",
        [
            ("Listar diretórios graváveis no sistema", "basic", "find / -writable -type d 2>/dev/null", "Localiza diretórios com permissão de escrita ocultando erros."),
            ("Listar arquivos graváveis no sistema", "basic", "find / -type f -writable 2>/dev/null", "Localiza arquivos com permissão de escrita ocultando erros."),
        ],
    ),
    (
        "pspy",
        "Unprivileged Linux Process Monitor",
        "Monitora processos Linux sem necessidade de privilégios de root, útil para observar tarefas agendadas ou comandos em execução.",
        "Observar execuções de processos e scripts periódicos/cron sem privilégios elevados.",
        "Quando há suspeita de cron jobs, scripts ou serviços executando comandos em segundo plano.",
        "./pspy64 [opcoes]",
        "-pf: imprime processos e arquivos; -i: intervalo de polling em milissegundos.",
        "./pspy64 -pf -i 1000",
        "Use apenas em hosts autorizados e encerre o processo quando concluir a observação.",
        "https://github.com/DominicBreuker/pspy",
        "linux-privesc, pspy, processes, cron, linux",
        [
            ("Executar pspy64 padrão", "intermediate", "./pspy64", "Monitora criação de processos no Linux sem privilégios de root."),
            ("Executar pspy64 com -pf e intervalo de 1000ms", "intermediate", "./pspy64 -pf -i 1000", "Exibe processos e arquivos com intervalo de varredura de 1 segundo."),
        ],
    ),
    (
        "SUID / SGID",
        "SUID & SGID Binaries Enumeration",
        "Busca binários com bits SUID (4000) ou SGID (2000) configurados no sistema de arquivos Linux.",
        "Identificar executáveis SUID e SGID presentes no host Linux.",
        "Durante enumeração local de escalonamento de privilégios no Linux.",
        "find / -perm -<MODE> -type f 2>/dev/null",
        "-perm -4000: bit SUID; -perm -2000: bit SGID; 2>/dev/null: oculta erros de permissão.",
        "find / -perm -4000 -type f 2>/dev/null",
        "Avalie cada binário encontrado quanto à necessidade legítima e configurações associadas.",
        "https://man7.org/linux/man-pages/man7/inode.7.html",
        "linux-privesc, suid, sgid, permissions, linux",
        [
            ("Buscar binários com bit SUID (-perm -4000)", "basic", "find / -perm -4000 -type f 2>/dev/null", "Lista arquivos com bit SUID habilitado."),
            ("Buscar binários com bit SGID (-perm -2000)", "basic", "find / -perm -2000 -type f 2>/dev/null", "Lista arquivos com bit SGID habilitado."),
        ],
    ),
    (
        "Cron Jobs",
        "Scheduled Tasks & Timers Enumeration",
        "Inspeção de crontab do sistema, /etc/cron.d, systemd timers e referências em /etc/cron*.",
        "Mapear tarefas agendadas, scripts referenciados e timers no host Linux.",
        "Na análise de tarefas recorrentes e possíveis permissões de escrita em scripts agendados.",
        "cat /etc/crontab / ls -la /etc/cron.d/ / systemctl list-timers --all",
        "/etc/crontab, /etc/cron.d/, systemctl list-timers --all, grep em /etc/cron*.",
        "cat /etc/crontab && ls -la /etc/cron.d/",
        "Verifique permissões de leitura e escrita nos scripts chamados pelas tarefas agendadas.",
        "https://man7.org/linux/man-pages/man5/crontab.5.html",
        "linux-privesc, cron, systemd, timers, linux",
        [
            ("Exibir /etc/crontab", "basic", "cat /etc/crontab", "Mostra as tarefas agendadas configuradas em /etc/crontab."),
            ("Listar arquivos em /etc/cron.d/", "basic", "ls -la /etc/cron.d/", "Lista arquivos de agendamento presentes em /etc/cron.d."),
            ("Listar todos os timers do systemd", "basic", "systemctl list-timers --all", "Exibe timers ativos e inativos no systemd."),
            ("Buscar ocorrências recursivas em /etc/cron*", "intermediate", "grep -R \"\" /etc/cron* 2>/dev/null", "Exibe conteúdos de arquivos sob /etc/cron* ignorando erros."),
        ],
    ),
    (
        "Capabilities",
        "Linux File & Process Capabilities",
        "Consulta Linux capabilities configuradas em arquivos (getcap) e processos (getpcaps).",
        "Identificar binários e processos com capabilities Linux atribuídas.",
        "Durante enumeração local de privilégios granulares no Linux.",
        "getcap -r / 2>/dev/null / getpcaps <PID>",
        "getcap -r /: varre capacidades em arquivos; getpcaps PID: exibe capacidades do processo.",
        "getcap -r / 2>/dev/null",
        "Capabilities como cap_setuid ou cap_dac_override merecem atenção especial na análise de segurança.",
        "https://man7.org/linux/man-pages/man7/capabilities.7.html",
        "linux-privesc, capabilities, getcap, getpcaps, linux",
        [
            ("Listar capabilities em arquivos do sistema (getcap)", "intermediate", "getcap -r / 2>/dev/null", "Busca arquivos com Linux capabilities configuradas."),
            ("Listar capabilities de um processo por PID (getpcaps)", "intermediate", "getpcaps PID", "Exibe as capabilities associadas ao PID informado."),
        ],
    ),
    (
        "Sudo",
        "Sudo Rules & Version Inspection",
        "Inspeção de regras sudo permitidas ao usuário atual, versão do sudo e verificação não interativa.",
        "Verificar permissões de execução via sudo e versão instalada.",
        "Após obter acesso no Linux para checar regras sudoers aplicáveis.",
        "sudo [opcoes]",
        "-l: lista comandos permitidos; -V: versão do sudo; -n: modo não interativo.",
        "sudo -l",
        "Observe flags como NOPASSWD, argumentos permitidos e variáveis de ambiente preservadas.",
        "https://www.sudo.ws/docs/man/sudo.man/",
        "linux-privesc, sudo, sudoers, linux",
        [
            ("Listar comandos permitidos via sudo (-l)", "basic", "sudo -l", "Exibe as regras sudo disponíveis para o usuário atual."),
            ("Exibir versão e informações do sudo (-V)", "basic", "sudo -V", "Mostra a versão do sudo e detalhes de compilação/política."),
            ("Verificar sudo em modo não interativo (-n -l)", "basic", "sudo -n -l", "Lista regras sudo sem solicitar senha interativamente."),
        ],
    ),
    (
        "Processos e serviços",
        "Linux Running Processes & Services",
        "Inspeção de processos em execução, serviços systemd e sockets em escuta no Linux.",
        "Observar serviços ativos, processos e portas em escuta no host.",
        "Durante análise local de serviços e processos em execução.",
        "ps aux / ps -ef / systemctl list-units --type=service / ss -tulpn",
        "ps aux, ps -ef, systemctl list-units --type=service, ss -tulpn.",
        "ps aux && ss -tulpn",
        "Ajuda a identificar serviços internos ou ouvindo apenas em loopback (127.0.0.1).",
        "https://man7.org/linux/man-pages/man8/ss.8.html",
        "linux-privesc, processes, services, systemd, sockets",
        [
            ("Listar processos com ps aux", "basic", "ps aux", "Exibe processos em execução com usuário, CPU, memória e comando."),
            ("Listar processos com ps -ef", "basic", "ps -ef", "Exibe árvore/lista completa de processos com PID e PPID."),
            ("Listar unidades de serviço no systemd", "basic", "systemctl list-units --type=service", "Mostra serviços gerenciados pelo systemd."),
            ("Listar sockets em escuta com ss -tulpn", "basic", "ss -tulpn", "Exibe portas TCP/UDP em escuta e processos associados."),
        ],
    ),
    (
        "Informações do sistema",
        "Linux Host, Kernel & Environment Info",
        "Comandos para consultar identidade, kernel, distribuição, hostname e variáveis de ambiente no Linux.",
        "Levantar dados básicos do sistema operacional e ambiente de execução.",
        "No início da enumeração local no host Linux.",
        "id; whoami; uname -a; cat /etc/os-release; hostnamectl; env",
        "id, whoami, uname -a, cat /etc/os-release, hostnamectl, env.",
        "id && uname -a && cat /etc/os-release",
        "Combina comandos nativos para obter visão rápida do sistema.",
        "https://man7.org/linux/man-pages/man1/uname.1.html",
        "linux-privesc, system-info, kernel, os-release, env",
        [
            ("Exibir ID e grupos do usuário (id)", "basic", "id", "Mostra UID, GID e grupos do usuário atual."),
            ("Exibir usuário atual (whoami)", "basic", "whoami", "Mostra o nome do usuário efetivo."),
            ("Exibir informações do kernel (uname -a)", "basic", "uname -a", "Mostra kernel, arquitetura e nome do host."),
            ("Exibir informações da distribuição (/etc/os-release)", "basic", "cat /etc/os-release", "Mostra detalhes da distribuição Linux."),
            ("Exibir status do host com hostnamectl", "basic", "hostnamectl", "Exibe hostname, SO e kernel via systemd."),
            ("Exibir variáveis de ambiente (env)", "basic", "env", "Lista variáveis de ambiente definidas na sessão."),
        ],
    ),
    (
        "Usuários e grupos",
        "Linux Accounts & Groups Enumeration",
        "Consulta de contas locais, grupos, pertencimento de usuário e bases via getent no Linux.",
        "Identificar usuários e grupos locais ou de diretório no sistema Linux.",
        "Durante enumeração de contas e permissões no host Linux.",
        "cat /etc/passwd / cat /etc/group / id <usuario> / getent ...",
        "/etc/passwd, /etc/group, id usuario, getent passwd, getent group.",
        "getent passwd && getent group",
        "Verifique contas com shell interativo e grupos administrativos ou especiais.",
        "https://man7.org/linux/man-pages/man1/getent.1.html",
        "linux-privesc, users, groups, passwd, getent",
        [
            ("Ler /etc/passwd", "basic", "cat /etc/passwd", "Exibe as contas de usuário cadastradas em /etc/passwd."),
            ("Ler /etc/group", "basic", "cat /etc/group", "Exibe os grupos e membros cadastrados em /etc/group."),
            ("Consultar ID e grupos de um usuário específico", "basic", "id usuario", "Mostra UID, GID e grupos do usuário informado."),
            ("Listar usuários via getent passwd", "basic", "getent passwd", "Consulta entradas de usuários via getent."),
            ("Listar grupos via getent group", "basic", "getent group", "Consulta entradas de grupos via getent."),
        ],
    ),
    (
        "Permissões e arquivos",
        "Linux File Permissions & Path Resolution",
        "Inspeção detalhada de permissões, cadeia de diretórios (namei), metadados (stat) e arquivos world-writable.",
        "Verificar permissões de arquivos e caminhos no sistema de arquivos Linux.",
        "Ao investigar arquivos de configuração, scripts ou permissões permissivas.",
        "ls -la / namei -l /caminho/arquivo / stat <arquivo> / find / -type f -perm -o+w 2>/dev/null",
        "ls -la, namei -l, stat, find / -type f -perm -o+w 2>/dev/null.",
        "namei -l /caminho/arquivo",
        "namei -l ajuda a identificar permissões ao longo de cada componente do caminho.",
        "https://man7.org/linux/man-pages/man1/namei.1.html",
        "linux-privesc, permissions, files, namei, stat",
        [
            ("Listar detalhes e permissões com ls -la", "basic", "ls -la", "Exibe permissões, dono, grupo, tamanho e arquivos ocultos."),
            ("Inspecionar permissões ao longo do caminho (namei -l)", "intermediate", "namei -l /caminho/arquivo", "Mostra permissões de cada diretório e componente até o arquivo."),
            ("Exibir metadados detalhados de arquivo (stat)", "basic", "stat arquivo", "Mostra permissões numéricas/simbólicas, dono e timestamps do arquivo."),
            ("Buscar arquivos graváveis por outros (-perm -o+w)", "intermediate", "find / -type f -perm -o+w 2>/dev/null", "Localiza arquivos com permissão de escrita para outros usuários."),
        ],
    ),
    (
        "Histórico e credenciais",
        "Shell History & Config/Backup File Search",
        "Consulta de histórico de comandos e busca por arquivos de configuração ou backup em /home.",
        "Verificar histórico recente e localizar arquivos .conf ou .bak em diretórios de usuário.",
        "Durante enumeração local em ambientes autorizados.",
        "history / cat ~/.bash_history / find /home ...",
        "history, ~/.bash_history, find /home -name \"*.conf\" -o -name \"*.bak\" 2>/dev/null.",
        "find /home -name \"*.conf\" -o -name \"*.bak\" 2>/dev/null",
        "Respeite o escopo e trate qualquer credencial ou segredo encontrado com responsabilidade.",
        "https://www.gnu.org/software/bash/manual/bash.html#Bash-History-Builtins",
        "linux-privesc, history, credentials, configs, backups",
        [
            ("Exibir histórico da sessão (history)", "basic", "history", "Mostra o histórico de comandos da sessão atual."),
            ("Ler ~/.bash_history", "basic", "cat ~/.bash_history", "Exibe o arquivo de histórico bash do usuário atual."),
            ("Buscar arquivos .conf e .bak em /home", "intermediate", "find /home -name \"*.conf\" -o -name \"*.bak\" 2>/dev/null", "Procura arquivos .conf ou .bak sob /home ignorando erros."),
        ],
    ),
    (
        "Containers e virtualização",
        "Docker, LXC & Group Membership Check",
        "Verificação de containers Docker/LXC e pertencimento a grupos do usuário no host Linux.",
        "Identificar presença de Docker/LXC e grupos associados ao usuário atual.",
        "Quando o host Linux participa de ambiente com containers ou grupos específicos.",
        "docker ps / docker images / docker inspect <CONTAINER> / lxc list / id / groups",
        "docker ps, docker images, docker inspect, lxc list, id, groups.",
        "id && groups && docker ps",
        "Acesso a sockets/grupos de containers em laboratório exige atenção ao escopo e segurança do host.",
        "https://docs.docker.com/engine/reference/commandline/cli/",
        "linux-privesc, containers, docker, lxc, groups",
        [
            ("Listar containers Docker em execução", "basic", "docker ps", "Exibe containers ativos no daemon Docker."),
            ("Listar imagens Docker locais", "basic", "docker images", "Lista imagens Docker disponíveis localmente."),
            ("Inspecionar container Docker (docker inspect)", "intermediate", "docker inspect CONTAINER", "Exibe detalhes de configuração e montagens do container."),
            ("Listar instâncias LXC (lxc list)", "intermediate", "lxc list", "Lista containers/instâncias gerenciadas pelo LXC."),
            ("Exibir ID do usuário atual (id)", "basic", "id", "Mostra UID, GID e grupos do usuário atual."),
            ("Exibir grupos do usuário atual (groups)", "basic", "groups", "Lista os grupos aos quais o usuário pertence."),
        ],
    ),
    (
        "NFS",
        "NFS Exports & Mount Inspection",
        "Inspeção de compartilhamentos NFS anunciados ou configurados e montagem em ambiente autorizado.",
        "Verificar exports NFS e opções de montagem no host ou servidor de laboratório.",
        "Ao identificar ou investigar compartilhamentos NFS na rede ou host.",
        "showmount -e localhost / cat /etc/exports / mount -t nfs <IP>:/share /mnt",
        "showmount -e localhost, /etc/exports, mount -t nfs.",
        "showmount -e localhost && cat /etc/exports",
        "Opções como no_root_squash merecem atenção na revisão de segurança e configuração.",
        "https://man7.org/linux/man-pages/man5/exports.5.html",
        "linux-privesc, nfs, exports, mount, linux",
        [
            ("Listar compartilhamentos NFS exportados (showmount -e)", "basic", "showmount -e localhost", "Consulta os exports NFS disponíveis no host informado."),
            ("Ler /etc/exports", "basic", "cat /etc/exports", "Exibe as regras de compartilhamento NFS configuradas no servidor."),
            ("Montar compartilhamento NFS em /mnt", "intermediate", "mount -t nfs {IP}:/share /mnt", "Monta o compartilhamento NFS remoto no diretório /mnt."),
        ],
    ),
    (
        "Kernel e exploits",
        "Kernel Version & Exploit Research",
        "Consulta da versão do kernel, pesquisa na base local do SearchSploit e sugestão de exploits de kernel.",
        "Identificar a versão do kernel e pesquisar referências conhecidas em laboratório.",
        "Durante avaliação de possíveis vulnerabilidades de kernel em ambiente autorizado.",
        "uname -r / searchsploit linux kernel <versão> / ./linux-exploit-suggester.sh",
        "uname -r, searchsploit linux kernel <versão>, ./linux-exploit-suggester.sh.",
        "uname -r && searchsploit linux kernel",
        "Prefira sempre testar em ambiente de laboratório e validar estabilidade antes de qualquer execução.",
        "https://www.exploit-db.com/searchsploit",
        "linux-privesc, kernel, searchsploit, linux",
        [
            ("Exibir versão do kernel (uname -r)", "basic", "uname -r", "Mostra a versão exata do kernel Linux em execução."),
            ("Pesquisar exploits de kernel no SearchSploit", "intermediate", "searchsploit linux kernel <versão>", "Busca referências na base local do SearchSploit para a versão do kernel."),
            ("Executar Linux Exploit Suggester", "intermediate", "./linux-exploit-suggester.sh", "Sugere candidatos de exploits de kernel com base no sistema."),
        ],
    ),
    (
        "SSH",
        "SSH Keys, Config & Verbose Connection",
        "Inspeção de chaves/arquivos em ~/.ssh, configuração SSH do usuário e conexão em modo verboso.",
        "Verificar arquivos SSH locais e diagnosticar conexões SSH em modo verboso.",
        "Ao auditar configurações SSH ou testar conexões autorizadas.",
        "ls -la ~/.ssh/ / cat ~/.ssh/config / ssh -v <usuario>@<IP>",
        "~/.ssh/, ~/.ssh/config, ssh -v.",
        "ls -la ~/.ssh/ && cat ~/.ssh/config",
        "Verifique permissões adequadas para chaves privadas e arquivos em ~/.ssh.",
        "https://man.openbsd.org/ssh",
        "linux-privesc, ssh, keys, config, linux",
        [
            ("Listar arquivos no diretório ~/.ssh/", "basic", "ls -la ~/.ssh/", "Exibe chaves, known_hosts, authorized_keys e permissões em ~/.ssh."),
            ("Ler configuração SSH do usuário (~/.ssh/config)", "basic", "cat ~/.ssh/config", "Mostra configurações de hosts e chaves em ~/.ssh/config."),
            ("Conectar via SSH em modo verboso (-v)", "basic", "ssh -v usuario@{IP}", "Exibe detalhes da conexão e autenticação SSH."),
        ],
    ),
    (
        "Análise de permissões",
        "ACL & SUID/Writable Path Auditing",
        "Inspeção de ACLs (getfacl), binários SUID pertencentes a root e diretórios graváveis.",
        "Auditar ACLs específicas e caminhos graváveis/SUID no sistema Linux.",
        "Durante análise de permissões e superfícies locais no Linux.",
        "getfacl <arquivo> / find / -type f -user root -perm -4000 ... / find / -type d -writable ...",
        "getfacl, -user root -perm -4000, -type d -writable.",
        "getfacl arquivo && find / -type d -writable 2>/dev/null",
        "Combina análise de ACLs com busca direcionada por SUID de root e diretórios graváveis.",
        "https://man7.org/linux/man-pages/man1/getfacl.1.html",
        "linux-privesc, acl, getfacl, permissions, suid",
        [
            ("Inspecionar ACLs de arquivo com getfacl", "intermediate", "getfacl arquivo", "Exibe permissões padrão e ACLs estendidas do arquivo."),
            ("Buscar arquivos SUID pertencentes ao root", "basic", "find / -type f -user root -perm -4000 2>/dev/null", "Localiza executáveis com bit SUID cujo dono é root."),
            ("Buscar diretórios graváveis no sistema", "basic", "find / -type d -writable 2>/dev/null", "Lista diretórios com permissão de escrita ocultando erros."),
        ],
    ),
]


class Command(BaseCommand):
    help = "Adiciona ferramentas e comandos de Linux PrivEsc à categoria LINUX PRIVILEGE ESCALATION sem duplicar comandos."

    def _get_linux_privesc_phase(self) -> PhaseCategory:
        phase = (
            PhaseCategory.objects.filter(slug="linux-privilege-escalation").first()
            or PhaseCategory.objects.filter(name__iexact="LINUX PRIVILEGE ESCALATION").first()
        )
        if phase:
            return phase
        return PhaseCategory.objects.create(
            name="LINUX PRIVILEGE ESCALATION",
            slug="linux-privilege-escalation",
            summary="SUID/SGID, sudoers, Linux capabilities, cron jobs, PATH hijacking, kernel e vetores locais em Linux.",
            order=5,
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
        phase = self._get_linux_privesc_phase()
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
        ) in LINUX_PRIVESC_TOOLS:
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
                f"LINUX PRIVILEGE ESCALATION atualizado: {added_cmds} comandos novos adicionados, "
                f"{skipped_cmds} comandos já existentes mantidos sem duplicar."
            )
        )
