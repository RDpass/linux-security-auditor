# Guia de Remediação e Hardening

Este documento apresenta os procedimentos de correção para cada categoria de achado produzida pelo Linux Security Auditor. A ferramenta é deliberadamente somente leitura, de modo que toda alteração descrita aqui deve ser aplicada de forma consciente pelo administrador, após avaliação do impacto no ambiente específico.

## Advertência operacional

Alterações de configuração de segurança podem interromper o acesso ao servidor. Duas precauções são obrigatórias antes de iniciar qualquer procedimento deste guia.

A primeira é manter uma sessão administrativa aberta e independente durante toda a intervenção. Alterações em SSH que se revelem incorretas somente poderão ser revertidas por meio de uma conexão já estabelecida, pois novas conexões falharão. A segunda é preservar cópia dos arquivos originais, o que permite reversão imediata.

```bash
sudo cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak.$(date +%F)
sudo cp /etc/login.defs /etc/login.defs.bak.$(date +%F)
```

Recomenda-se ainda executar a auditoria antes e depois da intervenção, preservando ambos os relatórios como evidência da melhoria de postura.

```bash
sudo python3 src/auditor.py -f json -o antes.json
# aplicar remediações
sudo python3 src/auditor.py -f json -o depois.json
```

## Contas e autenticação

### Removendo contas com UID 0 indevido (ACC-001)

A existência de uma segunda conta com UID 0 é sempre um desvio, e frequentemente um indicador de comprometimento. A investigação deve preceder a correção: convém verificar quando a conta foi criada e por qual processo, consultando `/var/log/auth.log` e o histórico de comandos.

```bash
# Identificar as contas afetadas
awk -F: '($3 == 0) {print $1}' /etc/passwd

# Atribuir um UID não privilegiado à conta indevida
sudo usermod -u 2001 <usuario>

# Ou remover a conta, caso não seja legítima
sudo userdel -r <usuario>
```

### Desabilitando shell interativo em contas de serviço (ACC-002)

Contas de serviço devem apontar para um shell que recuse sessões. É prudente confirmar previamente que o daemon correspondente não depende de um shell funcional, o que ocorre em alguns casos legados.

```bash
sudo usermod -s /usr/sbin/nologin <usuario>
```

### Corrigindo permissões de /etc/shadow (ACC-003)

```bash
sudo chown root:shadow /etc/shadow
sudo chmod 640 /etc/shadow
```

### Tratando contas com senha vazia (ACC-004)

Duas abordagens são válidas conforme a finalidade da conta. Contas que não devem permitir login interativo devem ser bloqueadas; contas legítimas devem receber uma senha forte.

```bash
# Bloquear a conta
sudo passwd -l <usuario>

# Ou definir nova senha
sudo passwd <usuario>
```

### Estabelecendo política de senhas (ACC-005 e ACC-006)

Os parâmetros em `/etc/login.defs` aplicam-se a contas criadas após a alteração. Contas existentes exigem ajuste individual via `chage`.

```bash
sudo sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   365/' /etc/login.defs
sudo sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   1/'   /etc/login.defs
sudo sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE   14/'  /etc/login.defs

# Aplicar a política às contas já existentes
sudo chage --maxdays 365 --mindays 1 --warndays 14 <usuario>
```

Para exigência efetiva de complexidade e comprimento mínimo, o módulo `pam_pwquality` oferece controle mais granular que `PASS_MIN_LEN`.

```bash
sudo apt-get install -y libpam-pwquality
```

O arquivo `/etc/security/pwquality.conf` deve então conter uma linha de base como a apresentada abaixo.

```
minlen = 14
dcredit = -1
ucredit = -1
lcredit = -1
ocredit = -1
retry = 3
```

## Acesso remoto via SSH

### Linha de base recomendada

O bloco abaixo consolida as diretivas verificadas pelos controles SSH-001 a SSH-008 e pode ser aplicado como arquivo suplementar, prática preferível à edição direta do arquivo principal por facilitar auditoria e reversão.

```bash
sudo tee /etc/ssh/sshd_config.d/99-hardening.conf > /dev/null <<'EOF'
# Autenticação
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
MaxAuthTries 4
LoginGraceTime 30

# Redução de superfície
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
PermitUserEnvironment no

# Sessão
ClientAliveInterval 300
ClientAliveCountMax 2

# Criptografia moderna
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
EOF
```

### Procedimento seguro de aplicação

A desativação da autenticação por senha exige que uma chave pública esteja previamente instalada e validada. A sequência abaixo estabelece essa condição antes de qualquer alteração restritiva.

```bash
# 1. Na máquina cliente, gerar par de chaves Ed25519
ssh-keygen -t ed25519 -C "administrador@organizacao"

# 2. Copiar a chave pública para o servidor
ssh-copy-id -i ~/.ssh/id_ed25519.pub usuario@servidor

# 3. Confirmar que a autenticação por chave funciona
ssh -o PasswordAuthentication=no usuario@servidor

# 4. Somente então validar a sintaxe e recarregar o serviço
sudo sshd -t && sudo systemctl reload sshd
```

O comando `sshd -t` valida a sintaxe sem aplicar a configuração e deve ser executado sempre antes da recarga. Recarregar o serviço com configuração inválida deixa o servidor inacessível.

### Corrigindo permissões e porta (SSH-007 e SSH-008)

```bash
sudo chown root:root /etc/ssh/sshd_config
sudo chmod 600 /etc/ssh/sshd_config
```

A alteração da porta exige atualização correspondente das regras de firewall antes da recarga do serviço, sob pena de perda de acesso.

```bash
sudo sed -i 's/^#\?Port .*/Port 2222/' /etc/ssh/sshd_config
sudo ufw allow 2222/tcp
sudo sshd -t && sudo systemctl reload sshd
```

## Rede e firewall

### Estabelecendo firewall com política restritiva (NET-003)

A ordem das instruções é relevante: a regra de permissão para SSH deve ser criada antes da ativação do firewall, caso contrário a sessão corrente será interrompida.

```bash
sudo apt-get install -y ufw
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp comment 'SSH administrativo'
sudo ufw --force enable
sudo ufw status verbose
```

Restringir a origem das conexões administrativas eleva substancialmente a proteção do serviço SSH.

```bash
sudo ufw delete allow 22/tcp
sudo ufw allow from 203.0.113.0/24 to any port 22 proto tcp comment 'SSH rede corporativa'
```

### Reduzindo exposição de serviços (NET-002)

Serviços de banco de dados e de acesso remoto raramente necessitam aceitar conexões de qualquer origem. A correção preferencial é vincular o serviço à interface de loopback, complementada por regra de firewall.

| Serviço | Arquivo de configuração | Diretiva |
| --- | --- | --- |
| MySQL/MariaDB | `/etc/mysql/mysql.conf.d/mysqld.cnf` | `bind-address = 127.0.0.1` |
| PostgreSQL | `/etc/postgresql/*/main/postgresql.conf` | `listen_addresses = 'localhost'` |
| Redis | `/etc/redis/redis.conf` | `bind 127.0.0.1` |
| MongoDB | `/etc/mongod.conf` | `net.bindIp: 127.0.0.1` |

Quando o acesso remoto é genuinamente necessário, a recomendação é encapsular o tráfego em túnel SSH ou VPN, em vez de expor a porta diretamente.

```bash
# Túnel SSH para acesso local a um banco remoto
ssh -L 3306:127.0.0.1:3306 usuario@servidor
```

### Endurecendo parâmetros de kernel (NET-004)

```bash
sudo tee /etc/sysctl.d/99-hardening.conf > /dev/null <<'EOF'
# Encaminhamento e roteamento
net.ipv4.ip_forward = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0

# Antifalsificação de origem
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

# Resiliência TCP
net.ipv4.tcp_syncookies = 1

# Registro de pacotes anômalos
net.ipv4.conf.all.log_martians = 1

# Proteção de memória
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
EOF

sudo sysctl --system
```

## Sistema de arquivos

### Corrigindo permissões de arquivos críticos (FS-001)

```bash
sudo chmod 644 /etc/passwd /etc/group
sudo chmod 640 /etc/shadow /etc/gshadow
sudo chmod 600 /etc/crontab
sudo chown root:root /etc/passwd /etc/group /etc/crontab
```

### Revisando binários SUID e SGID (FS-002)

A revisão deve comparar o inventário atual com uma linha de base conhecida. Binários que não pertencem a nenhum pacote instalado merecem investigação prioritária, pois podem indicar persistência de um atacante.

```bash
# Inventariar
sudo find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -exec ls -la {} \;

# Verificar a qual pacote cada binário pertence
dpkg -S /caminho/do/binario

# Remover o bit SUID de binário não justificado
sudo chmod u-s /caminho/do/binario
```

### Endurecendo opções de montagem (FS-003)

Quando `/tmp` não é uma partição independente, a abordagem recomendada é utilizar a unidade `tmp.mount` do systemd.

```bash
sudo cp /usr/share/systemd/tmp.mount /etc/systemd/system/tmp.mount
sudo sed -i 's/^Options=.*/Options=mode=1777,strictatime,nosuid,nodev,noexec/' /etc/systemd/system/tmp.mount
sudo systemctl daemon-reload
sudo systemctl enable --now tmp.mount
```

### Removendo escrita global em /etc (FS-004)

```bash
sudo find /etc -xdev -type f -perm -0002 -exec chmod o-w {} \;
```

## Serviços, atualizações e registro

### Removendo serviços legados (SVC-002)

A remoção do pacote é preferível à desativação da unidade, pois elimina definitivamente o binário do sistema.

```bash
sudo apt-get purge -y telnetd rsh-server vsftpd tftpd xinetd
sudo systemctl mask avahi-daemon.service cups.service rpcbind.service
```

### Estabelecendo gestão de atualizações (SVC-003)

A aplicação automática de atualizações de segurança reduz a janela de exposição a vulnerabilidades conhecidas, que permanece um dos vetores iniciais mais explorados.

```bash
sudo apt-get update && sudo apt-get upgrade -y
sudo apt-get install -y unattended-upgrades
sudo dpkg-reconfigure --priority=low unattended-upgrades
```

A configuração em `/etc/apt/apt.conf.d/50unattended-upgrades` deve restringir-se inicialmente ao repositório de segurança, evitando atualizações que alterem comportamento de aplicações.

```
Unattended-Upgrade::Allowed-Origins {
    "${distro_id}:${distro_codename}-security";
};
Unattended-Upgrade::Automatic-Reboot "false";
```

### Habilitando trilha de auditoria (LOG-001)

```bash
sudo apt-get install -y auditd audispd-plugins
sudo systemctl enable --now auditd
```

Um conjunto mínimo de regras deve monitorar alterações em arquivos de autenticação e o uso de binários privilegiados.

```bash
sudo tee /etc/audit/rules.d/hardening.rules > /dev/null <<'EOF'
# Alterações em contas e autenticação
-w /etc/passwd -p wa -k identidade
-w /etc/shadow -p wa -k identidade
-w /etc/group  -p wa -k identidade
-w /etc/sudoers -p wa -k escalonamento
-w /etc/sudoers.d/ -p wa -k escalonamento

# Configuração do SSH
-w /etc/ssh/sshd_config -p wa -k acesso_remoto

# Tentativas de acesso negadas
-a always,exit -F arch=b64 -S open,openat -F exit=-EACCES -k acesso_negado
EOF

sudo augenrules --load
sudo systemctl restart auditd
```

Consultas à trilha de auditoria utilizam as chaves definidas acima.

```bash
sudo ausearch -k identidade --start today
sudo aureport --auth --summary
```

### Garantindo retenção de registros (LOG-002)

Registros voláteis são perdidos na reinicialização, o que compromete a investigação de incidentes. A persistência deve ser explicitamente habilitada.

```bash
sudo mkdir -p /var/log/journal
sudo tee -a /etc/systemd/journald.conf > /dev/null <<'EOF'
Storage=persistent
SystemMaxUse=1G
MaxRetentionSec=90day
EOF
sudo systemctl restart systemd-journald
```

O encaminhamento para um coletor remoto é a medida que efetivamente protege os registros contra adulteração por um atacante com privilégios no host.

## Validação posterior

Concluída a intervenção, a reexecução da auditoria deve demonstrar elevação do índice de conformidade. A comparação estruturada entre os dois relatórios evidencia quais controles foram efetivamente corrigidos.

```bash
sudo python3 src/auditor.py -f json -o depois.json
python3 - <<'EOF'
import json
antes = {f["control_id"]: f["status"] for f in json.load(open("antes.json"))["achados"]}
depois = {f["control_id"]: f["status"] for f in json.load(open("depois.json"))["achados"]}
for cid in sorted(antes):
    if antes[cid] != depois.get(cid):
        print(f"{cid}: {antes[cid]} -> {depois.get(cid)}")
EOF
```

## Referências

1. Center for Internet Security. *CIS Benchmarks*. https://www.cisecurity.org/cis-benchmarks
2. National Institute of Standards and Technology. *SP 800-123: Guide to General Server Security*. https://csrc.nist.gov/pubs/sp/800/123/final
3. Ubuntu Documentation. *Security Hardening*. https://ubuntu.com/security/certifications/docs
4. OpenSSH Project. *sshd_config(5)*. https://man.openbsd.org/sshd_config
