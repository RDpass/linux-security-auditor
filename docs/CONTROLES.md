# Catálogo de Controles

Este documento descreve cada um dos 28 controles implementados pelo Linux Security Auditor, com a justificativa técnica da verificação, o critério de aprovação adotado e a referência ao framework de origem. O objetivo é permitir que um auditor compreenda exatamente o que a ferramenta avalia, sem necessidade de ler o código-fonte.

## Convenções

Cada controle possui um identificador no formato `PREFIXO-NNN`, em que o prefixo indica o módulo responsável. Os estados possíveis de um controle são descritos a seguir.

| Estado | Significado |
| --- | --- |
| `PASS` | A configuração observada atende ao critério do controle |
| `FAIL` | A configuração observada viola o critério de forma inequívoca |
| `WARN` | A configuração é ambígua, depende de valor padrão implícito, ou representa uma recomendação de defesa em profundidade não obrigatória |
| `SKIP` | O controle não pôde ser avaliado no ambiente, por ausência de privilégios ou de componente |

As severidades seguem o peso aplicado ao índice de conformidade: `CRITICAL` equivale a 10 pontos, `HIGH` a 6, `MEDIUM` a 3, `LOW` a 1, e `INFO` não pontua.

## Módulo `accounts` — Contas e Autenticação

### ACC-001 — Apenas a conta root deve possuir UID 0

**Severidade:** CRITICAL · **Referência:** CIS Benchmark 6.2.9

O identificador de usuário zero confere privilégios administrativos irrestritos no kernel Linux, independentemente do nome da conta. A existência de uma segunda conta com UID 0 cria um caminho de acesso privilegiado que escapa às políticas normalmente aplicadas ao root, incluindo restrições de `sudo`, registro de auditoria e bloqueio de login remoto. O controle percorre o terceiro campo de cada registro em `/etc/passwd` e reprova quando encontra qualquer conta com UID 0 cujo nome não seja `root`.

### ACC-002 — Contas de sistema não devem ter shell interativo

**Severidade:** MEDIUM · **Referência:** CIS Benchmark 5.4.2

Contas de serviço com UID inferior a 1000 existem para executar daemons, não para permitir sessões humanas. Quando tais contas possuem um shell interativo, um atacante que consiga comprometer o serviço correspondente obtém um ambiente de execução completo para movimentação lateral. O controle identifica contas de sistema cujo sétimo campo em `/etc/passwd` aponta para `/bin/bash`, `/bin/sh`, `/bin/zsh`, `/bin/ksh` ou `/bin/dash`, e emite alerta para cada ocorrência.

### ACC-003 — Permissões restritivas em /etc/shadow

**Severidade:** HIGH · **Referência:** CIS Benchmark 6.1.3

O arquivo `/etc/shadow` armazena os hashes de senha de todas as contas locais. Permissão de leitura para usuários comuns habilita ataques de força bruta offline contra esses hashes, sem qualquer registro no sistema alvo. O controle exige permissão octal igual ou mais restritiva que `640`, com propriedade `root:shadow`.

### ACC-004 — Nenhuma conta deve possuir senha vazia

**Severidade:** CRITICAL · **Referência:** CIS Benchmark 6.2.1

Um campo de senha vazio em `/etc/shadow` permite autenticação sem qualquer credencial em determinadas configurações de PAM. O controle inspeciona o segundo campo de cada registro e reprova quando encontra a cadeia vazia. Convém observar que os valores `*` e `!` indicam conta bloqueada e são considerados corretos. Este controle exige privilégios administrativos e retorna `SKIP` quando executado como usuário comum.

### ACC-005 — Expiração máxima de senha menor ou igual a 365 dias

**Severidade:** MEDIUM · **Referência:** CIS Benchmark 5.5.1.1

A rotação periódica de credenciais limita a janela de exploração de uma senha comprometida. O controle lê o parâmetro `PASS_MAX_DAYS` em `/etc/login.defs` e emite alerta quando o valor excede 365 dias ou quando o parâmetro não está definido, situação em que o padrão do sistema, tipicamente 99999, prevalece.

### ACC-006 — Tamanho mínimo de senha de pelo menos 12 caracteres

**Severidade:** MEDIUM · **Referência:** NIST SP 800-63B

O comprimento da senha é o fator que mais contribui para a resistência a ataques de força bruta. O controle verifica o parâmetro `PASS_MIN_LEN` em `/etc/login.defs` e alerta quando o valor é inferior a 12 caracteres. Em sistemas que utilizam `pam_pwquality`, a diretiva `minlen` no módulo PAM tem precedência sobre este parâmetro, e a validação completa deve considerar ambas as configurações.

## Módulo `ssh` — Acesso Remoto

### SSH-000 — Serviço OpenSSH presente e auditável

**Severidade:** INFO · **Referência:** CIS Benchmark 5.1

Controle informativo que registra a presença de `/etc/ssh/sshd_config` e a quantidade de diretivas encontradas no arquivo lido. O parser não expande `Include` nem interpreta blocos `Match`, portanto essa contagem não é a configuração efetiva de toda conexão. Quando o arquivo não existe, os demais controles do módulo são omitidos, pois o host presumivelmente não expõe acesso SSH.

### SSH-001 — PermitRootLogin configurado de forma segura

**Severidade:** HIGH · **Referência:** CIS Benchmark 5.1.7

O login direto como root via SSH elimina a rastreabilidade individual das ações administrativas e concentra em uma única credencial conhecida o alvo de ataques de força bruta. A prática recomendada é autenticar com uma conta nominal e escalar privilégios com `sudo`, o que preserva a trilha de auditoria. O controle exige o valor `no`.

### SSH-002 — PasswordAuthentication configurado de forma segura

**Severidade:** MEDIUM · **Referência:** CIS Benchmark 5.1.16

A autenticação por chave pública é resistente a ataques de força bruta e a vazamentos de senha por reutilização. Manter a autenticação por senha habilitada preserva um vetor que pode ser explorado remotamente sem interação do usuário legítimo. O controle exige o valor `no`, o que pressupõe que chaves públicas já estejam distribuídas antes da alteração.

### SSH-003 — PermitEmptyPasswords configurado de forma segura

**Severidade:** CRITICAL · **Referência:** CIS Benchmark 5.1.15

Esta diretiva, quando habilitada, permite autenticação de contas cujo campo de senha esteja vazio. A combinação com um achado em ACC-004 configura acesso remoto irrestrito. O controle exige o valor `no`.

### SSH-004 — X11Forwarding configurado de forma segura

**Severidade:** LOW · **Referência:** CIS Benchmark 5.1.6

O encaminhamento X11 expõe o servidor de janelas do cliente ao host remoto, permitindo, em cenários específicos, a captura de eventos de teclado. Em servidores sem interface gráfica a funcionalidade é desnecessária. O controle exige o valor `no`.

### SSH-005 — MaxAuthTries configurado de forma segura

**Severidade:** MEDIUM · **Referência:** CIS Benchmark 5.1.9

Limitar o número de tentativas de autenticação por conexão reduz a eficiência de ataques de força bruta e amplifica o registro de tentativas falhas nos logs. O controle exige valor igual ou inferior a 4.

### SSH-006 — Protocol configurado de forma segura

**Severidade:** HIGH · **Referência:** NIST SP 800-123

A versão 1 do protocolo SSH possui vulnerabilidades criptográficas estruturais e foi removida das versões modernas do OpenSSH. O controle verifica a presença explícita de `Protocol 2` e emite alerta quando a diretiva está ausente, situação em que o comportamento depende da versão instalada.

### SSH-007 — SSH escuta em porta não padrão

**Severidade:** LOW · **Referência:** Defesa em profundidade

A alteração da porta padrão não constitui controle de segurança em sentido estrito, pois não impede um atacante determinado, mas reduz de forma mensurável o volume de tentativas automatizadas registradas nos logs, o que melhora a relação sinal-ruído do monitoramento. O controle emite alerta informativo quando a porta 22 está em uso.

### SSH-008 — Permissões restritivas em sshd_config

**Severidade:** MEDIUM · **Referência:** CIS Benchmark 5.1.1

Permissão de escrita no arquivo de configuração do servidor SSH por usuários não privilegiados permitiria a alteração de diretivas de autenticação. O controle exige permissão octal igual ou mais restritiva que `600`.

## Módulo `network` — Rede e Firewall

### NET-001 — Inventário de portas em escuta

**Severidade:** INFO · **Referência:** CIS Benchmark 3.1

Controle informativo que enumera todos os sockets TCP e UDP em estado de escuta, distinguindo os vinculados a `127.0.0.1` daqueles vinculados a todas as interfaces. A superfície de ataque de rede de um host é definida por este conjunto, e sua revisão periódica é o ponto de partida de qualquer avaliação de exposição.

### NET-002 — Nenhum serviço sensível exposto publicamente

**Severidade:** HIGH · **Referência:** NIST SP 800-123, seção 4

O controle compara as portas vinculadas a todas as interfaces contra uma lista de serviços historicamente associados a incidentes, que inclui FTP, Telnet, SMB, RDP, VNC e bancos de dados como MySQL, PostgreSQL, MongoDB, Redis e Elasticsearch. Bancos de dados e serviços de acesso remoto expostos à internet sem controle de origem constituem uma das causas mais frequentes de comprometimento de servidores.

### NET-003 — Firewall de host ativo com regras aplicadas

**Severidade:** HIGH · **Referência:** CIS Benchmark 4.1

O firewall de host implementa a segmentação de última instância, independente de controles de perímetro. O controle verifica sucessivamente `ufw`, `nftables` e `iptables`, e reprova quando nenhum deles apresenta regras ativas. A ausência de firewall local significa que qualquer serviço acidentalmente vinculado a todas as interfaces torna-se imediatamente alcançável.

### NET-004 — Parâmetros de kernel de rede endurecidos

**Severidade:** MEDIUM · **Referência:** CIS Benchmark 3.3

O controle inspeciona cinco parâmetros em `/proc/sys/net`: `ip_forward` deve estar desabilitado em hosts que não atuam como roteador; `accept_redirects` e `accept_source_route` desabilitados previnem manipulação de rotas por atacantes na mesma rede; `rp_filter` habilitado descarta pacotes com origem forjada; e `tcp_syncookies` habilitado mitiga ataques de exaustão de recursos por inundação SYN.

## Módulo `filesystem` — Sistema de Arquivos

### FS-001 — Permissões corretas em arquivos de configuração críticos

**Severidade:** HIGH · **Referência:** CIS Benchmark 6.1

O controle valida as permissões de `/etc/passwd`, `/etc/group`, `/etc/gshadow` e `/etc/crontab` contra a linha de base do CIS. Permissão de escrita indevida em qualquer um desses arquivos possibilita escalonamento de privilégios: alterar `/etc/passwd` permite criar contas, e alterar `/etc/crontab` permite executar comandos como root.

### FS-002 — Inventário de binários SUID/SGID

**Severidade:** INFO · **Referência:** CIS Benchmark 6.1.13

Binários com bit SUID executam com os privilégios do proprietário, e não do invocador. São necessários para operações legítimas como `passwd` e `sudo`, mas cada um representa uma superfície potencial de escalonamento de privilégios caso contenha vulnerabilidade. O controle enumera todos os binários com SUID ou SGID em diretórios de sistema para revisão manual, sem emitir juízo automático, pois a legitimidade depende do contexto de cada host.

### FS-003 — Partição /tmp montada com noexec e nosuid

**Severidade:** MEDIUM · **Referência:** CIS Benchmark 1.1.2

O diretório `/tmp` é gravável por qualquer usuário e é destino frequente de artefatos depositados durante um comprometimento. As opções de montagem `noexec` e `nosuid` impedem a execução direta de binários e a honra de bits SUID nessa partição, elevando o custo da fase de execução de um ataque. O controle inspeciona as opções efetivas de montagem via `findmnt`.

### FS-004 — Nenhum arquivo em /etc com escrita para todos

**Severidade:** HIGH · **Referência:** CIS Benchmark 6.1.10

Arquivos com o bit de escrita para outros em `/etc` permitem que qualquer usuário local altere configurações do sistema. O controle percorre a árvore de `/etc` procurando arquivos com permissão `o+w` e reprova quando encontra qualquer ocorrência.

## Módulo `services` — Serviços, Atualizações e Registro

### SVC-001 — Inventário de serviços em execução

**Severidade:** INFO · **Referência:** CIS Benchmark 2.1

Controle informativo que enumera as unidades de serviço `systemd` em estado ativo. O princípio de minimização da superfície de ataque recomenda que apenas serviços com finalidade documentada permaneçam habilitados. Em ambientes conteinerizados sem `systemd`, o controle retorna `SKIP`.

### SVC-002 — Serviços legados e inseguros desabilitados

**Severidade:** HIGH · **Referência:** CIS Benchmark 2.2

O controle verifica se estão habilitados serviços cujo protocolo transmite credenciais em texto claro ou que historicamente concentram vulnerabilidades, especificamente `telnet`, `rsh`, `rlogin`, `vsftpd`, `tftp`, `xinetd`, `avahi-daemon`, `cups` e `rpcbind`. Em servidores, a recomendação é a remoção do pacote, e não apenas a desativação da unidade.

### SVC-003 — Nenhuma atualização de segurança pendente

**Severidade:** HIGH · **Referência:** CIS Benchmark 1.9

O controle executa uma simulação de atualização via `apt-get -s upgrade`, sem aplicar qualquer alteração, e distingue pacotes provenientes de repositórios de segurança dos demais. A presença de atualizações de segurança pendentes reprova o controle, enquanto atualizações ordinárias geram alerta. A exploração de vulnerabilidades conhecidas e já corrigidas permanece um dos vetores iniciais mais comuns em incidentes.

### LOG-001 — Subsistema de auditoria (auditd) ativo

**Severidade:** MEDIUM · **Referência:** CIS Benchmark 4.1.1

O `auditd` registra chamadas de sistema e acessos a arquivos com granularidade suficiente para reconstruir a sequência de ações de um incidente. Sem ele, a resposta a incidentes depende de logs de aplicação, tipicamente insuficientes para determinar o escopo de um comprometimento.

### LOG-002 — Serviço de registro centralizado ativo

**Severidade:** MEDIUM · **Referência:** CIS Benchmark 4.2

O controle verifica o estado do `systemd-journald`. Registros locais devem adicionalmente ser encaminhados a um coletor remoto, pois um atacante com privilégios administrativos pode adulterar logs armazenados apenas no host comprometido.

## Cobertura por framework

A tabela abaixo sumariza a distribuição dos controles implementados por framework de origem.

| Framework | Controles derivados |
| --- | --- |
| CIS Benchmark for Ubuntu Linux | 24 |
| NIST SP 800-123 | 2 |
| NIST SP 800-63B | 1 |
| Recomendações de defesa em profundidade | 1 |

## Referências

1. Center for Internet Security. *CIS Benchmarks*. https://www.cisecurity.org/cis-benchmarks
2. National Institute of Standards and Technology. *SP 800-123: Guide to General Server Security*. https://csrc.nist.gov/pubs/sp/800/123/final
3. National Institute of Standards and Technology. *SP 800-63B: Digital Identity Guidelines*. https://pages.nist.gov/800-63-3/sp800-63b.html
4. OpenSSH Project. *sshd_config(5)*. https://man.openbsd.org/sshd_config
