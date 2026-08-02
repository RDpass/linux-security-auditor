# Relatorio de Auditoria de Seguranca

Gerado em **2026-08-02 14:28:54 UTC** para o host **899683674b1c**.

## Sumario executivo

| Metrica | Valor |
| --- | --- |
| Indice de conformidade | 50.5% |
| Nivel de risco | ELEVADO |
| Controles avaliados | 22 |
| Aprovados | 8 |
| Reprovados | 8 |
| Alertas | 6 |
| Nao aplicaveis | 0 |

## Ambiente auditado

| Atributo | Valor |
| --- | --- |
| Hostname | 899683674b1c |
| Distribuicao | Ubuntu 24.04.4 LTS |
| Kernel | 6.1.102 |
| Arquitetura | x86_64 |
| Python | 3.12.3 |
| Data Utc | 2026-08-02 14:28:54 UTC |

## Achados

| ID | Controle | Severidade | Status |
| --- | --- | --- | --- |
| ACC-001 | Apenas a conta root deve possuir UID 0 | CRITICAL | PASS |
| ACC-004 | Nenhuma conta deve possuir senha vazia | CRITICAL | FAIL |
| SSH-003 | PermitEmptyPasswords configurado de forma segura | CRITICAL | FAIL |
| ACC-003 | Permissoes restritivas em /etc/shadow | HIGH | PASS |
| FS-001 | Permissoes corretas em arquivos de configuracao criticos | HIGH | PASS |
| FS-004 | Nenhum arquivo em /etc com escrita para todos | HIGH | PASS |
| NET-002 | Nenhum servico sensivel exposto publicamente | HIGH | FAIL |
| NET-003 | Firewall de host ativo com regras aplicadas | HIGH | FAIL |
| SSH-001 | PermitRootLogin configurado de forma segura | HIGH | FAIL |
| SSH-006 | Protocol configurado de forma segura | HIGH | WARN |
| SVC-002 | Servicos legados e inseguros desabilitados | HIGH | PASS |
| SVC-003 | Nenhuma atualizacao de seguranca pendente | HIGH | PASS |
| ACC-002 | Contas de sistema nao devem ter shell interativo | MEDIUM | PASS |
| ACC-005 | Expiracao maxima de senha menor ou igual a 365 dias | MEDIUM | WARN |
| LOG-001 | Subsistema de auditoria (auditd) ativo | MEDIUM | WARN |
| LOG-002 | Servico de registro centralizado ativo | MEDIUM | PASS |
| NET-004 | Parametros de kernel de rede endurecidos | MEDIUM | WARN |
| SSH-002 | PasswordAuthentication configurado de forma segura | MEDIUM | FAIL |
| SSH-005 | MaxAuthTries configurado de forma segura | MEDIUM | WARN |
| SSH-008 | Permissoes restritivas em sshd_config | MEDIUM | FAIL |
| SSH-004 | X11Forwarding configurado de forma segura | LOW | FAIL |
| SSH-007 | SSH escuta em porta nao padrao | LOW | WARN |
| FS-002 | Inventario de binarios SUID/SGID | INFO | PASS |
| NET-001 | Inventario de portas em escuta | INFO | PASS |
| SSH-000 | Servico OpenSSH presente e auditavel | INFO | PASS |
| SVC-001 | Inventario de servicos em execucao | INFO | PASS |

## Plano de remediacao

### ACC-004 - Nenhuma conta deve possuir senha vazia

- **Severidade:** CRITICAL
- **Status:** FAIL
- **Analise:** Contas sem senha: root, user
- **Remediacao:** Bloqueie a conta com passwd -l <usuario> ou defina uma senha forte.
- **Referencia:** CIS Benchmark 6.2.1

### SSH-003 - PermitEmptyPasswords configurado de forma segura

- **Severidade:** CRITICAL
- **Status:** FAIL
- **Analise:** PermitEmptyPasswords = yes. Esperado no.
- **Remediacao:** Defina 'PermitEmptyPasswords no' em /etc/ssh/sshd_config e reinicie o sshd.
- **Referencia:** CIS Benchmark 5.1.15

### NET-002 - Nenhum servico sensivel exposto publicamente

- **Severidade:** HIGH
- **Status:** FAIL
- **Analise:** Servicos sensiveis expostos: 5900 - VNC
- **Remediacao:** Aplique regras de firewall ou vincule o servico apenas a interface interna.
- **Referencia:** NIST SP 800-123 secao 4

### NET-003 - Firewall de host ativo com regras aplicadas

- **Severidade:** HIGH
- **Status:** FAIL
- **Analise:** Nenhum firewall de host com regras ativas foi detectado.
- **Remediacao:** Ative um firewall com politica padrao restritiva: ufw default deny incoming && ufw enable.
- **Referencia:** CIS Benchmark 4.1

### SSH-001 - PermitRootLogin configurado de forma segura

- **Severidade:** HIGH
- **Status:** FAIL
- **Analise:** PermitRootLogin = yes. Esperado no.
- **Remediacao:** Defina 'PermitRootLogin no' em /etc/ssh/sshd_config e reinicie o sshd.
- **Referencia:** CIS Benchmark 5.1.7

### SSH-006 - Protocol configurado de forma segura

- **Severidade:** HIGH
- **Status:** WARN
- **Analise:** Diretiva Protocol nao definida explicitamente (valor padrao do sistema em uso).
- **Remediacao:** Defina 'Protocol 2' em /etc/ssh/sshd_config e reinicie o sshd.
- **Referencia:** NIST SP 800-123

### ACC-005 - Expiracao maxima de senha menor ou igual a 365 dias

- **Severidade:** MEDIUM
- **Status:** WARN
- **Analise:** PASS_MAX_DAYS configurado em 99999 dias.
- **Remediacao:** Ajuste PASS_MAX_DAYS em /etc/login.defs para no maximo 365.
- **Referencia:** CIS Benchmark 5.5.1.1

### LOG-001 - Subsistema de auditoria (auditd) ativo

- **Severidade:** MEDIUM
- **Status:** WARN
- **Analise:** auditd inativo (binario ausente).
- **Remediacao:** Instale e habilite com apt-get install auditd && systemctl enable --now auditd.
- **Referencia:** CIS Benchmark 4.1.1

### NET-004 - Parametros de kernel de rede endurecidos

- **Severidade:** MEDIUM
- **Status:** WARN
- **Analise:** Parametros divergentes: net.ipv4.conf.all.accept_redirects=1 (esperado 0); net.ipv4.conf.all.rp_filter=2 (esperado 1)
- **Remediacao:** Ajuste os valores em /etc/sysctl.d/99-hardening.conf e aplique com sysctl --system.
- **Referencia:** CIS Benchmark 3.3

### SSH-002 - PasswordAuthentication configurado de forma segura

- **Severidade:** MEDIUM
- **Status:** FAIL
- **Analise:** PasswordAuthentication = yes. Esperado no.
- **Remediacao:** Defina 'PasswordAuthentication no' em /etc/ssh/sshd_config e reinicie o sshd.
- **Referencia:** CIS Benchmark 5.1.16

### SSH-005 - MaxAuthTries configurado de forma segura

- **Severidade:** MEDIUM
- **Status:** WARN
- **Analise:** Diretiva MaxAuthTries nao definida explicitamente (valor padrao do sistema em uso).
- **Remediacao:** Defina 'MaxAuthTries 4' em /etc/ssh/sshd_config e reinicie o sshd.
- **Referencia:** CIS Benchmark 5.1.9

### SSH-008 - Permissoes restritivas em sshd_config

- **Severidade:** MEDIUM
- **Status:** FAIL
- **Analise:** Permissao atual: 644. Esperado 600.
- **Remediacao:** Execute chmod 600 /etc/ssh/sshd_config && chown root:root /etc/ssh/sshd_config.
- **Referencia:** CIS Benchmark 5.1.1

### SSH-004 - X11Forwarding configurado de forma segura

- **Severidade:** LOW
- **Status:** FAIL
- **Analise:** X11Forwarding = yes. Esperado no.
- **Remediacao:** Defina 'X11Forwarding no' em /etc/ssh/sshd_config e reinicie o sshd.
- **Referencia:** CIS Benchmark 5.1.6

### SSH-007 - SSH escuta em porta nao padrao

- **Severidade:** LOW
- **Status:** WARN
- **Analise:** Porta configurada: 22. A porta 22 e alvo constante de varreduras automatizadas.
- **Remediacao:** Considere alterar a diretiva Port para um valor alto nao padronizado.
- **Referencia:** Defesa em profundidade (nao obrigatorio pelo CIS)

