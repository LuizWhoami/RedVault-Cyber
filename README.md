# RedVault-Cyber

Plataforma web desenvolvida em Django para organizar referências técnicas, ferramentas, comandos e metodologias de segurança ofensiva e pentest, com foco em consulta rápida durante estudos, laboratórios práticos e CTFs.

> **Aviso de Uso Responsável:** Todo o conteúdo, ferramentas e comandos catalogados neste projeto destinam-se exclusivamente a fins educacionais, pesquisa de segurança, treinamentos e testes em ambientes ou alvos explicitamente autorizados.

---
  
## Principais Recursos 

* **Knowledge Base Estruturada por Fases:** Organização de ferramentas, *command snippets* e metodologias cobrindo:
  * Pós-Exploração (`seed_post_exploitation_tools`)
  * Escalonamento de Privilégios em Linux (`seed_linux_privesc_tools`)
  * Escalonamento de Privilégios em Windows (`seed_windows_privesc_tools`)
  * Web Pentest (`seed_web_pentest_tools`)
  * API Pentest (`seed_api_pentest_tools`)
* **Gestão de Workspace, Evidências e CTFs:** Aplicações dedicadas para organização de sessões, evidências e atividades de laboratório.
* **Autenticação e Controle de Sessão:** Configuração de sessões, cookies seguros, cabeçalhos de proteção e armazenamento privado fora da raiz pública.

---

## Stack Tecnológica

* **Backend:** Python 3.12 + Django 6.1.4 + `python-dotenv`
* **Banco de Dados:** PostgreSQL (`psycopg[binary]`) em produção ou SQLite em desenvolvimento local
* **Servidor de Aplicação / Proxy:** Gunicorn (via Unix socket ou TCP), Nginx e Certbot (HTTPS/TLS)

---

## Configuração Local (Desenvolvimento)

1. **Clone o repositório e acesse o diretório:**
   ```bash
   git clone [https://github.com/SEU_USUARIO/RedVault-Cyber.git](https://github.com/SEU_USUARIO/RedVault-Cyber.git)
   cd RedVault-Cyber
