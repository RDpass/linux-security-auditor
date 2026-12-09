#!/usr/bin/env python3
"""
Linux Security Auditor
======================

Ferramenta de auditoria de configuracao de seguranca para sistemas Linux
baseada em controles do CIS Benchmark e em recomendacoes de hardening da ANSSI
e do NIST SP 800-123.

O script executa apenas operacoes de LEITURA. Nenhuma configuracao do sistema
auditado e alterada pela auditoria. A execucao ainda depende de autorizacao,
contexto e revisao humana do ambiente avaliado.

Autor: Rodrigo Lima
Licenca: MIT
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Callable

# ---------------------------------------------------------------------------
# Modelo de dados
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

STATUS_PASS = "PASS"
STATUS_FAIL = "FAIL"
STATUS_WARN = "WARN"
STATUS_SKIP = "SKIP"


@dataclass
class Finding:
    """Representa o resultado de um controle de auditoria."""

    control_id: str
    title: str
    status: str
    severity: str
    category: str
    detail: str = ""
    evidence: str = ""
    remediation: str = ""
    reference: str = ""

    @property
    def score_weight(self) -> int:
        return {"CRITICAL": 10, "HIGH": 6, "MEDIUM": 3, "LOW": 1, "INFO": 0}[self.severity]


@dataclass
class AuditContext:
    """Estado compartilhado entre os modulos de auditoria."""

    findings: list[Finding] = field(default_factory=list)
    is_root: bool = field(default_factory=lambda: os.geteuid() == 0)
    verbose: bool = False

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)
        if self.verbose:
            print(f"  [{finding.status:4}] {finding.control_id} - {finding.title}")


# ---------------------------------------------------------------------------
# Utilitarios de execucao
# ---------------------------------------------------------------------------


def run(command: list[str], timeout: int = 20) -> tuple[int, str, str]:
    """Executa um comando externo e devolve (returncode, stdout, stderr)."""
    if shutil.which(command[0]) is None:
        return 127, "", f"comando nao encontrado: {command[0]}"
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", "tempo limite excedido"
    except Exception as exc:  # pragma: no cover - defensivo
        return 1, "", str(exc)


def read_text(path: str) -> str | None:
    """Le um arquivo de texto retornando None em caso de erro de acesso."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except (OSError, PermissionError):
        return None


def octal_mode(path: str) -> str | None:
    try:
        return oct(os.stat(path).st_mode & 0o777)[2:].zfill(3)
    except OSError:
        return None


def truncate(text: str, limit: int = 600) -> str:
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[:limit] + "\n[...saida truncada...]"


# ---------------------------------------------------------------------------
# Modulo 1 - Identificacao do sistema
# ---------------------------------------------------------------------------


def collect_system_info() -> dict[str, str]:
    """Coleta metadados do host auditado."""
    os_release = read_text("/etc/os-release") or ""
    pretty = re.search(r'^PRETTY_NAME="?([^"\n]+)"?', os_release, re.MULTILINE)
    return {
        "hostname": socket.gethostname(),
        "distribuicao": pretty.group(1) if pretty else platform.platform(),
        "kernel": platform.release(),
        "arquitetura": platform.machine(),
        "python": platform.python_version(),
        "data_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
    }


# ---------------------------------------------------------------------------
# Modulo 2 - Contas e autenticacao
# ---------------------------------------------------------------------------


def audit_accounts(ctx: AuditContext) -> None:
    """Controles relacionados a contas de usuario e politica de senhas."""

    passwd = read_text("/etc/passwd") or ""

    # 2.1 Contas com UID 0 alem do root
    uid_zero = []
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) > 2 and parts[2] == "0":
            uid_zero.append(parts[0])
    extras = [u for u in uid_zero if u != "root"]
    ctx.add(
        Finding(
            control_id="ACC-001",
            title="Apenas a conta root deve possuir UID 0",
            status=STATUS_FAIL if extras else STATUS_PASS,
            severity="CRITICAL",
            category="Contas e Autenticacao",
            detail=(
                f"Contas com UID 0 encontradas: {', '.join(extras)}"
                if extras
                else "Somente a conta root possui UID 0."
            ),
            evidence=", ".join(uid_zero),
            remediation="Remova o privilegio ou altere o UID das contas indevidas com usermod -u.",
            reference="CIS Benchmark 6.2.9",
        )
    )

    # 2.2 Contas de servico com shell interativo
    interactive_shells = ("/bin/bash", "/bin/sh", "/bin/zsh", "/bin/ksh", "/bin/dash")
    risky = []
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) < 7:
            continue
        user, uid, shell = parts[0], parts[2], parts[6]
        if uid.isdigit() and int(uid) < 1000 and user != "root" and shell in interactive_shells:
            risky.append(f"{user} ({shell})")
    ctx.add(
        Finding(
            control_id="ACC-002",
            title="Contas de sistema nao devem ter shell interativo",
            status=STATUS_WARN if risky else STATUS_PASS,
            severity="MEDIUM",
            category="Contas e Autenticacao",
            detail=(
                f"Contas de sistema com shell interativo: {', '.join(risky)}"
                if risky
                else "Nenhuma conta de sistema com shell interativo."
            ),
            evidence=", ".join(risky),
            remediation="Defina o shell como /usr/sbin/nologin com usermod -s /usr/sbin/nologin <usuario>.",
            reference="CIS Benchmark 5.4.2",
        )
    )

    # 2.3 Permissao do /etc/shadow
    mode = octal_mode("/etc/shadow")
    if mode is None:
        ctx.add(
            Finding(
                control_id="ACC-003",
                title="Permissoes restritivas em /etc/shadow",
                status=STATUS_SKIP,
                severity="HIGH",
                category="Contas e Autenticacao",
                detail="Arquivo /etc/shadow inacessivel neste ambiente.",
                remediation="Execute a auditoria com privilegios administrativos.",
                reference="CIS Benchmark 6.1.3",
            )
        )
    else:
        compliant = int(mode, 8) <= 0o640
        ctx.add(
            Finding(
                control_id="ACC-003",
                title="Permissoes restritivas em /etc/shadow",
                status=STATUS_PASS if compliant else STATUS_FAIL,
                severity="HIGH",
                category="Contas e Autenticacao",
                detail=f"Permissao atual: {mode}. Esperado 640 ou mais restritivo.",
                evidence=f"mode={mode}",
                remediation="Execute chmod 640 /etc/shadow && chown root:shadow /etc/shadow.",
                reference="CIS Benchmark 6.1.3",
            )
        )

    # 2.4 Senhas vazias
    shadow = read_text("/etc/shadow")
    if shadow is None:
        ctx.add(
            Finding(
                control_id="ACC-004",
                title="Nenhuma conta deve possuir senha vazia",
                status=STATUS_SKIP,
                severity="CRITICAL",
                category="Contas e Autenticacao",
                detail="Nao foi possivel ler /etc/shadow sem privilegios administrativos.",
                remediation="Execute a auditoria como root para validar este controle.",
                reference="CIS Benchmark 6.2.1",
            )
        )
    else:
        empty = [ln.split(":")[0] for ln in shadow.splitlines() if len(ln.split(":")) > 1 and ln.split(":")[1] == ""]
        ctx.add(
            Finding(
                control_id="ACC-004",
                title="Nenhuma conta deve possuir senha vazia",
                status=STATUS_FAIL if empty else STATUS_PASS,
                severity="CRITICAL",
                category="Contas e Autenticacao",
                detail=(
                    f"Contas sem senha: {', '.join(empty)}"
                    if empty
                    else "Nenhuma conta com senha vazia."
                ),
                evidence=", ".join(empty),
                remediation="Bloqueie a conta com passwd -l <usuario> ou defina uma senha forte.",
                reference="CIS Benchmark 6.2.1",
            )
        )

    # 2.5 Politica de expiracao de senha
    logindefs = read_text("/etc/login.defs") or ""
    max_days = re.search(r"^\s*PASS_MAX_DAYS\s+(\d+)", logindefs, re.MULTILINE)
    min_len = re.search(r"^\s*PASS_MIN_LEN\s+(\d+)", logindefs, re.MULTILINE)
    if max_days:
        days = int(max_days.group(1))
        ctx.add(
            Finding(
                control_id="ACC-005",
                title="Expiracao maxima de senha menor ou igual a 365 dias",
                status=STATUS_PASS if days <= 365 else STATUS_WARN,
                severity="MEDIUM",
                category="Contas e Autenticacao",
                detail=f"PASS_MAX_DAYS configurado em {days} dias.",
                evidence=f"PASS_MAX_DAYS={days}",
                remediation="Ajuste PASS_MAX_DAYS em /etc/login.defs para no maximo 365.",
                reference="CIS Benchmark 5.5.1.1",
            )
        )
    else:
        ctx.add(
            Finding(
                control_id="ACC-005",
                title="Expiracao maxima de senha menor ou igual a 365 dias",
                status=STATUS_WARN,
                severity="MEDIUM",
                category="Contas e Autenticacao",
                detail="Parametro PASS_MAX_DAYS nao definido em /etc/login.defs.",
                remediation="Defina PASS_MAX_DAYS 365 em /etc/login.defs.",
                reference="CIS Benchmark 5.5.1.1",
            )
        )

    if min_len:
        length = int(min_len.group(1))
        ctx.add(
            Finding(
                control_id="ACC-006",
                title="Tamanho minimo de senha de pelo menos 12 caracteres",
                status=STATUS_PASS if length >= 12 else STATUS_WARN,
                severity="MEDIUM",
                category="Contas e Autenticacao",
                detail=f"PASS_MIN_LEN configurado em {length} caracteres.",
                evidence=f"PASS_MIN_LEN={length}",
                remediation="Defina PASS_MIN_LEN 12 ou utilize pam_pwquality com minlen=12.",
                reference="NIST SP 800-63B",
            )
        )


# ---------------------------------------------------------------------------
# Modulo 3 - Configuracao do SSH
# ---------------------------------------------------------------------------

SSH_EXPECTED: list[tuple[str, str, str, str, str]] = [
    # (control_id, diretiva, valor esperado, severidade, referencia)
    ("SSH-001", "PermitRootLogin", "no", "HIGH", "CIS Benchmark 5.1.7"),
    ("SSH-002", "PasswordAuthentication", "no", "MEDIUM", "CIS Benchmark 5.1.16"),
    ("SSH-003", "PermitEmptyPasswords", "no", "CRITICAL", "CIS Benchmark 5.1.15"),
    ("SSH-004", "X11Forwarding", "no", "LOW", "CIS Benchmark 5.1.6"),
    ("SSH-005", "MaxAuthTries", "4", "MEDIUM", "CIS Benchmark 5.1.9"),
    ("SSH-006", "Protocol", "2", "HIGH", "NIST SP 800-123"),
]


def parse_sshd_config(raw: str) -> dict[str, str]:
    """Converte o arquivo lido em diretivas, sem resolver Include ou Match."""
    directives: dict[str, str] = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            directives.setdefault(parts[0].lower(), parts[1].strip())
    return directives


def audit_ssh(ctx: AuditContext) -> None:
    """Controles de hardening do servico OpenSSH."""

    path = "/etc/ssh/sshd_config"
    raw = read_text(path)
    if raw is None:
        ctx.add(
            Finding(
                control_id="SSH-000",
                title="Servico OpenSSH presente e auditavel",
                status=STATUS_SKIP,
                severity="INFO",
                category="Acesso Remoto (SSH)",
                detail="sshd_config nao encontrado. O host provavelmente nao expoe SSH.",
                remediation="Nenhuma acao necessaria se o servico SSH nao for utilizado.",
                reference="CIS Benchmark 5.1",
            )
        )
        return

    directives = parse_sshd_config(raw)
    ctx.add(
        Finding(
            control_id="SSH-000",
            title="Servico OpenSSH presente e auditavel",
            status=STATUS_PASS,
            severity="INFO",
            category="Acesso Remoto (SSH)",
            detail=f"{len(directives)} diretivas efetivas encontradas em {path}.",
            evidence=truncate(", ".join(sorted(directives)), 400),
            reference="CIS Benchmark 5.1",
        )
    )

    for control_id, directive, expected, severity, reference in SSH_EXPECTED:
        current = directives.get(directive.lower())
        if current is None:
            status = STATUS_WARN
            detail = f"Diretiva {directive} nao definida explicitamente (valor padrao do sistema em uso)."
        elif directive == "MaxAuthTries":
            status = STATUS_PASS if current.isdigit() and int(current) <= int(expected) else STATUS_FAIL
            detail = f"{directive} = {current}. Esperado no maximo {expected}."
        else:
            status = STATUS_PASS if current.lower() == expected.lower() else STATUS_FAIL
            detail = f"{directive} = {current}. Esperado {expected}."
        ctx.add(
            Finding(
                control_id=control_id,
                title=f"{directive} configurado de forma segura",
                status=status,
                severity=severity,
                category="Acesso Remoto (SSH)",
                detail=detail,
                evidence=f"{directive}={current}" if current else f"{directive}=<nao definido>",
                remediation=f"Defina '{directive} {expected}' em /etc/ssh/sshd_config e reinicie o sshd.",
                reference=reference,
            )
        )

    # Porta nao padrao (defesa em profundidade, reduz ruido de varredura automatizada)
    port = directives.get("port", "22")
    ctx.add(
        Finding(
            control_id="SSH-007",
            title="SSH escuta em porta nao padrao",
            status=STATUS_PASS if port != "22" else STATUS_WARN,
            severity="LOW",
            category="Acesso Remoto (SSH)",
            detail=f"Porta configurada: {port}. A porta 22 e alvo constante de varreduras automatizadas.",
            evidence=f"Port={port}",
            remediation="Considere alterar a diretiva Port para um valor alto nao padronizado.",
            reference="Defesa em profundidade (nao obrigatorio pelo CIS)",
        )
    )

    # Permissao do proprio sshd_config
    mode = octal_mode(path)
    if mode:
        ctx.add(
            Finding(
                control_id="SSH-008",
                title="Permissoes restritivas em sshd_config",
                status=STATUS_PASS if int(mode, 8) <= 0o600 else STATUS_FAIL,
                severity="MEDIUM",
                category="Acesso Remoto (SSH)",
                detail=f"Permissao atual: {mode}. Esperado 600.",
                evidence=f"mode={mode}",
                remediation="Execute chmod 600 /etc/ssh/sshd_config && chown root:root /etc/ssh/sshd_config.",
                reference="CIS Benchmark 5.1.1",
            )
        )


# ---------------------------------------------------------------------------
# Modulo 4 - Rede e firewall
# ---------------------------------------------------------------------------

SENSITIVE_PORTS = {
    "21": "FTP (trafego em texto claro)",
    "23": "Telnet (trafego em texto claro)",
    "25": "SMTP exposto",
    "111": "rpcbind",
    "135": "MSRPC",
    "139": "NetBIOS",
    "445": "SMB",
    "1433": "Microsoft SQL Server",
    "3306": "MySQL/MariaDB",
    "3389": "RDP",
    "5432": "PostgreSQL",
    "5900": "VNC",
    "6379": "Redis",
    "9200": "Elasticsearch",
    "27017": "MongoDB",
}


def parse_listening_sockets(ss_output: str) -> list[dict[str, str]]:
    """Extrai sockets em escuta da saida de `ss -tulnp`."""
    sockets = []
    for line in ss_output.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 5:
            continue
        proto, local = cols[0], cols[4]
        if ":" not in local:
            continue
        address, _, port = local.rpartition(":")
        sockets.append(
            {
                "proto": proto,
                "address": address,
                "port": port,
                "process": cols[6] if len(cols) > 6 else "",
            }
        )
    return sockets


def audit_network(ctx: AuditContext) -> None:
    """Controles de exposicao de rede e filtragem de pacotes."""

    code, out, _ = run(["ss", "-tulnp"])
    if code != 0:
        code, out, _ = run(["netstat", "-tulnp"])

    if code != 0:
        ctx.add(
            Finding(
                control_id="NET-001",
                title="Inventario de portas em escuta",
                status=STATUS_SKIP,
                severity="MEDIUM",
                category="Rede e Firewall",
                detail="Nao foi possivel enumerar sockets (ss e netstat indisponiveis).",
                remediation="Instale o pacote iproute2 para habilitar este controle.",
                reference="CIS Benchmark 3.1",
            )
        )
    else:
        sockets = parse_listening_sockets(out)
        exposed = [s for s in sockets if s["address"] in ("0.0.0.0", "*", "[::]", "::")]
        ctx.add(
            Finding(
                control_id="NET-001",
                title="Inventario de portas em escuta",
                status=STATUS_PASS,
                severity="INFO",
                category="Rede e Firewall",
                detail=f"{len(sockets)} sockets em escuta, dos quais {len(exposed)} aceitam conexoes de qualquer origem.",
                evidence=truncate(out),
                remediation="Restrinja servicos a 127.0.0.1 quando o acesso externo nao for necessario.",
                reference="CIS Benchmark 3.1",
            )
        )

        risky = [f"{s['port']} - {SENSITIVE_PORTS[s['port']]}" for s in exposed if s["port"] in SENSITIVE_PORTS]
        risky = sorted(set(risky))
        ctx.add(
            Finding(
                control_id="NET-002",
                title="Nenhum servico sensivel exposto publicamente",
                status=STATUS_FAIL if risky else STATUS_PASS,
                severity="HIGH",
                category="Rede e Firewall",
                detail=(
                    "Servicos sensiveis expostos: " + "; ".join(risky)
                    if risky
                    else "Nenhuma porta sensivel conhecida exposta em todas as interfaces."
                ),
                evidence="; ".join(risky),
                remediation="Aplique regras de firewall ou vincule o servico apenas a interface interna.",
                reference="NIST SP 800-123 secao 4",
            )
        )

    # Firewall ativo
    ufw_code, ufw_out, _ = run(["ufw", "status"])
    nft_code, nft_out, _ = run(["nft", "list", "ruleset"])
    ipt_code, ipt_out, _ = run(["iptables", "-S"])

    firewall_active = False
    engine = "nenhum"
    evidence = ""
    if ufw_code == 0 and "Status: active" in ufw_out:
        firewall_active, engine, evidence = True, "ufw", ufw_out
    elif nft_code == 0 and nft_out.strip():
        firewall_active, engine, evidence = True, "nftables", nft_out
    elif ipt_code == 0 and any(
        ln.startswith("-A") for ln in ipt_out.splitlines()
    ):
        firewall_active, engine, evidence = True, "iptables", ipt_out

    ctx.add(
        Finding(
            control_id="NET-003",
            title="Firewall de host ativo com regras aplicadas",
            status=STATUS_PASS if firewall_active else STATUS_FAIL,
            severity="HIGH",
            category="Rede e Firewall",
            detail=(
                f"Firewall ativo utilizando {engine}."
                if firewall_active
                else "Nenhum firewall de host com regras ativas foi detectado."
            ),
            evidence=truncate(evidence),
            remediation="Ative um firewall com politica padrao restritiva: ufw default deny incoming && ufw enable.",
            reference="CIS Benchmark 4.1",
        )
    )

    # Parametros de kernel relacionados a rede
    sysctl_expected = {
        "net.ipv4.ip_forward": "0",
        "net.ipv4.conf.all.accept_redirects": "0",
        "net.ipv4.conf.all.accept_source_route": "0",
        "net.ipv4.conf.all.rp_filter": "1",
        "net.ipv4.tcp_syncookies": "1",
    }
    misconfigured = []
    checked = 0
    for key, expected in sysctl_expected.items():
        value = read_text("/proc/sys/" + key.replace(".", "/"))
        if value is None:
            continue
        checked += 1
        if value.strip() != expected:
            misconfigured.append(f"{key}={value.strip()} (esperado {expected})")

    ctx.add(
        Finding(
            control_id="NET-004",
            title="Parametros de kernel de rede endurecidos",
            status=(
                STATUS_SKIP
                if checked == 0
                else (STATUS_WARN if misconfigured else STATUS_PASS)
            ),
            severity="MEDIUM",
            category="Rede e Firewall",
            detail=(
                "Parametros divergentes: " + "; ".join(misconfigured)
                if misconfigured
                else f"{checked} parametros de rede conferem com a linha de base."
            ),
            evidence="; ".join(misconfigured),
            remediation="Ajuste os valores em /etc/sysctl.d/99-hardening.conf e aplique com sysctl --system.",
            reference="CIS Benchmark 3.3",
        )
    )


# ---------------------------------------------------------------------------
# Modulo 5 - Sistema de arquivos e integridade
# ---------------------------------------------------------------------------


def audit_filesystem(ctx: AuditContext) -> None:
    """Controles de permissoes de arquivos e diretorios sensiveis."""

    critical_files = {
        "/etc/passwd": 0o644,
        "/etc/group": 0o644,
        "/etc/gshadow": 0o640,
        "/etc/crontab": 0o600,
    }
    problems = []
    verified = 0
    for path, expected in critical_files.items():
        mode = octal_mode(path)
        if mode is None:
            continue
        verified += 1
        if int(mode, 8) > expected:
            problems.append(f"{path} com permissao {mode} (esperado {oct(expected)[2:]})")

    ctx.add(
        Finding(
            control_id="FS-001",
            title="Permissoes corretas em arquivos de configuracao criticos",
            status=STATUS_SKIP if verified == 0 else (STATUS_FAIL if problems else STATUS_PASS),
            severity="HIGH",
            category="Sistema de Arquivos",
            detail=(
                "; ".join(problems)
                if problems
                else f"{verified} arquivos criticos com permissoes adequadas."
            ),
            evidence="; ".join(problems),
            remediation="Corrija com chmod conforme a linha de base do CIS Benchmark.",
            reference="CIS Benchmark 6.1",
        )
    )

    # Arquivos SUID/SGID sob diretorios de sistema
    code, out, _ = run(
        ["find", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "-xdev", "-perm", "/6000", "-type", "f"],
        timeout=60,
    )
    if code == 0:
        binaries = [b for b in out.splitlines() if b]
        ctx.add(
            Finding(
                control_id="FS-002",
                title="Inventario de binarios SUID/SGID",
                status=STATUS_PASS,
                severity="INFO",
                category="Sistema de Arquivos",
                detail=f"{len(binaries)} binarios com bit SUID ou SGID encontrados. Todos devem ser justificados.",
                evidence=truncate("\n".join(binaries)),
                remediation="Revise a lista e remova bits desnecessarios com chmod u-s / g-s.",
                reference="CIS Benchmark 6.1.13",
            )
        )

    # Arquivos com escrita para todos sem sticky bit em /tmp
    code, out, _ = run(["findmnt", "-n", "-o", "TARGET,OPTIONS", "/tmp"])
    if code == 0 and out:
        options = out.split()[-1] if out.split() else ""
        hardened = "noexec" in options and "nosuid" in options
        ctx.add(
            Finding(
                control_id="FS-003",
                title="Particao /tmp montada com noexec e nosuid",
                status=STATUS_PASS if hardened else STATUS_WARN,
                severity="MEDIUM",
                category="Sistema de Arquivos",
                detail=f"Opcoes de montagem atuais: {options}.",
                evidence=out,
                remediation="Adicione noexec,nosuid,nodev as opcoes de montagem de /tmp em /etc/fstab.",
                reference="CIS Benchmark 1.1.2",
            )
        )

    # World-writable em diretorios sensiveis
    code, out, _ = run(
        ["find", "/etc", "-xdev", "-type", "f", "-perm", "-0002"],
        timeout=60,
    )
    if code == 0:
        writable = [w for w in out.splitlines() if w]
        ctx.add(
            Finding(
                control_id="FS-004",
                title="Nenhum arquivo em /etc com escrita para todos",
                status=STATUS_FAIL if writable else STATUS_PASS,
                severity="HIGH",
                category="Sistema de Arquivos",
                detail=(
                    f"{len(writable)} arquivos graváveis por qualquer usuario em /etc."
                    if writable
                    else "Nenhum arquivo world-writable em /etc."
                ),
                evidence=truncate("\n".join(writable)),
                remediation="Remova a permissao de escrita global com chmod o-w <arquivo>.",
                reference="CIS Benchmark 6.1.10",
            )
        )


# ---------------------------------------------------------------------------
# Modulo 6 - Servicos, atualizacoes e auditoria
# ---------------------------------------------------------------------------

UNNECESSARY_SERVICES = [
    "telnet.socket",
    "rsh.socket",
    "rlogin.socket",
    "vsftpd.service",
    "tftp.socket",
    "xinetd.service",
    "avahi-daemon.service",
    "cups.service",
    "rpcbind.service",
]


def audit_services(ctx: AuditContext) -> None:
    """Controles de servicos ativos, atualizacoes e trilha de auditoria."""

    code, out, _ = run(["systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend"])
    if code == 0:
        services = [ln.split()[0] for ln in out.splitlines() if ln.strip()]
        ctx.add(
            Finding(
                control_id="SVC-001",
                title="Inventario de servicos em execucao",
                status=STATUS_PASS,
                severity="INFO",
                category="Servicos e Atualizacoes",
                detail=f"{len(services)} servicos em execucao. Reduzir a superficie de ataque removendo os nao essenciais.",
                evidence=truncate(", ".join(services)),
                remediation="Desabilite servicos nao utilizados com systemctl disable --now <servico>.",
                reference="CIS Benchmark 2.1",
            )
        )

        enabled_risky = []
        for service in UNNECESSARY_SERVICES:
            rc, status_out, _ = run(["systemctl", "is-enabled", service])
            if rc == 0 and status_out.strip() == "enabled":
                enabled_risky.append(service)
        ctx.add(
            Finding(
                control_id="SVC-002",
                title="Servicos legados e inseguros desabilitados",
                status=STATUS_FAIL if enabled_risky else STATUS_PASS,
                severity="HIGH",
                category="Servicos e Atualizacoes",
                detail=(
                    "Servicos legados habilitados: " + ", ".join(enabled_risky)
                    if enabled_risky
                    else "Nenhum servico legado inseguro habilitado."
                ),
                evidence=", ".join(enabled_risky),
                remediation="Remova o pacote correspondente ou execute systemctl mask <servico>.",
                reference="CIS Benchmark 2.2",
            )
        )
    else:
        ctx.add(
            Finding(
                control_id="SVC-001",
                title="Inventario de servicos em execucao",
                status=STATUS_SKIP,
                severity="INFO",
                category="Servicos e Atualizacoes",
                detail="systemd nao disponivel neste ambiente (possivel container).",
                reference="CIS Benchmark 2.1",
            )
        )

    # Atualizacoes pendentes
    code, out, _ = run(["apt-get", "-s", "upgrade"], timeout=90)
    if code == 0:
        upgrades = [ln for ln in out.splitlines() if ln.startswith("Inst ")]
        security = [ln for ln in upgrades if "security" in ln.lower()]
        ctx.add(
            Finding(
                control_id="SVC-003",
                title="Nenhuma atualizacao de seguranca pendente",
                status=STATUS_PASS if not upgrades else (STATUS_FAIL if security else STATUS_WARN),
                severity="HIGH",
                category="Servicos e Atualizacoes",
                detail=(
                    f"{len(upgrades)} pacotes pendentes, {len(security)} deles em repositorios de seguranca."
                    if upgrades
                    else "Sistema com todos os pacotes atualizados."
                ),
                evidence=truncate("\n".join(upgrades)),
                remediation="Aplique as atualizacoes com apt-get update && apt-get upgrade.",
                reference="CIS Benchmark 1.9",
            )
        )

    # Trilha de auditoria
    rc_auditd, _, _ = run(["systemctl", "is-active", "auditd"])
    auditd_installed = shutil.which("auditctl") is not None
    ctx.add(
        Finding(
            control_id="LOG-001",
            title="Subsistema de auditoria (auditd) ativo",
            status=STATUS_PASS if rc_auditd == 0 else STATUS_WARN,
            severity="MEDIUM",
            category="Registro e Monitoramento",
            detail=(
                "auditd ativo e coletando eventos."
                if rc_auditd == 0
                else f"auditd inativo (binario {'presente' if auditd_installed else 'ausente'})."
            ),
            remediation="Instale e habilite com apt-get install auditd && systemctl enable --now auditd.",
            reference="CIS Benchmark 4.1.1",
        )
    )

    rc_journal, journal_out, _ = run(["systemctl", "is-active", "systemd-journald"])
    ctx.add(
        Finding(
            control_id="LOG-002",
            title="Servico de registro centralizado ativo",
            status=STATUS_PASS if rc_journal == 0 else STATUS_WARN,
            severity="MEDIUM",
            category="Registro e Monitoramento",
            detail=f"Estado do systemd-journald: {journal_out or 'indisponivel'}.",
            remediation="Garanta que journald ou rsyslog esteja ativo e com retencao persistente.",
            reference="CIS Benchmark 4.2",
        )
    )


# ---------------------------------------------------------------------------
# Registro de modulos
# ---------------------------------------------------------------------------

MODULES: dict[str, Callable[[AuditContext], None]] = {
    "accounts": audit_accounts,
    "ssh": audit_ssh,
    "network": audit_network,
    "filesystem": audit_filesystem,
    "services": audit_services,
}


# ---------------------------------------------------------------------------
# Pontuacao e relatorios
# ---------------------------------------------------------------------------


def compute_score(findings: list[Finding]) -> dict[str, float | int]:
    """Calcula um indice de conformidade ponderado pela severidade."""
    evaluated = [f for f in findings if f.status in (STATUS_PASS, STATUS_FAIL, STATUS_WARN) and f.severity != "INFO"]
    total_weight = sum(f.score_weight for f in evaluated)
    lost = sum(
        f.score_weight if f.status == STATUS_FAIL else f.score_weight * 0.5
        for f in evaluated
        if f.status in (STATUS_FAIL, STATUS_WARN)
    )
    score = 100.0 if total_weight == 0 else round((total_weight - lost) / total_weight * 100, 1)
    return {
        "indice_conformidade": score,
        "controles_avaliados": len(evaluated),
        "aprovados": sum(1 for f in evaluated if f.status == STATUS_PASS),
        "reprovados": sum(1 for f in evaluated if f.status == STATUS_FAIL),
        "alertas": sum(1 for f in evaluated if f.status == STATUS_WARN),
        "ignorados": sum(1 for f in findings if f.status == STATUS_SKIP),
    }


def risk_label(score: float) -> str:
    if score >= 90:
        return "BAIXO"
    if score >= 75:
        return "MODERADO"
    if score >= 50:
        return "ELEVADO"
    return "CRITICO"


def render_text_report(system: dict[str, str], findings: list[Finding], summary: dict) -> str:
    lines: list[str] = []
    sep = "=" * 78
    lines.append(sep)
    lines.append("RELATORIO DE AUDITORIA DE SEGURANCA - LINUX SECURITY AUDITOR")
    lines.append(sep)
    lines.append("")
    lines.append("1. IDENTIFICACAO DO AMBIENTE")
    lines.append("-" * 78)
    for key, value in system.items():
        lines.append(f"  {key.replace('_', ' ').title():<16}: {value}")
    lines.append("")
    lines.append("2. SUMARIO EXECUTIVO")
    lines.append("-" * 78)
    lines.append(f"  Indice de conformidade : {summary['indice_conformidade']}%")
    lines.append(f"  Nivel de risco         : {risk_label(summary['indice_conformidade'])}")
    lines.append(f"  Controles avaliados    : {summary['controles_avaliados']}")
    lines.append(f"  Aprovados              : {summary['aprovados']}")
    lines.append(f"  Reprovados             : {summary['reprovados']}")
    lines.append(f"  Alertas                : {summary['alertas']}")
    lines.append(f"  Nao aplicaveis         : {summary['ignorados']}")
    lines.append("")

    lines.append("3. ACHADOS PRIORITARIOS")
    lines.append("-" * 78)
    priority = sorted(
        [f for f in findings if f.status in (STATUS_FAIL, STATUS_WARN)],
        key=lambda f: (SEVERITY_ORDER[f.severity], f.control_id),
    )
    if not priority:
        lines.append("  Nenhuma nao conformidade identificada.")
    for finding in priority:
        lines.append(f"  [{finding.severity}] {finding.control_id} - {finding.title}")
        lines.append(f"      Situacao   : {finding.status}")
        lines.append(f"      Analise    : {finding.detail}")
        if finding.remediation:
            lines.append(f"      Remediacao : {finding.remediation}")
        if finding.reference:
            lines.append(f"      Referencia : {finding.reference}")
        lines.append("")

    lines.append("4. DETALHAMENTO COMPLETO POR CATEGORIA")
    lines.append("-" * 78)
    categories: dict[str, list[Finding]] = {}
    for finding in findings:
        categories.setdefault(finding.category, []).append(finding)
    for category, items in categories.items():
        lines.append("")
        lines.append(f"  >> {category}")
        for finding in items:
            lines.append(f"     [{finding.status:4}] {finding.control_id} {finding.title}")
            lines.append(f"            {finding.detail}")
            if finding.evidence:
                for ev_line in finding.evidence.splitlines()[:12]:
                    lines.append(f"            | {ev_line}")
    lines.append("")
    lines.append(sep)
    lines.append("Fim do relatorio. Ferramenta somente leitura: nenhuma alteracao foi aplicada.")
    lines.append(sep)
    return "\n".join(lines)


def render_markdown_report(system: dict[str, str], findings: list[Finding], summary: dict) -> str:
    lines = ["# Relatorio de Auditoria de Seguranca", ""]
    lines.append(f"Gerado em **{system['data_utc']}** para o host **{system['hostname']}**.")
    lines.append("")
    lines.append("## Sumario executivo")
    lines.append("")
    lines.append("| Metrica | Valor |")
    lines.append("| --- | --- |")
    lines.append(f"| Indice de conformidade | {summary['indice_conformidade']}% |")
    lines.append(f"| Nivel de risco | {risk_label(summary['indice_conformidade'])} |")
    lines.append(f"| Controles avaliados | {summary['controles_avaliados']} |")
    lines.append(f"| Aprovados | {summary['aprovados']} |")
    lines.append(f"| Reprovados | {summary['reprovados']} |")
    lines.append(f"| Alertas | {summary['alertas']} |")
    lines.append(f"| Nao aplicaveis | {summary['ignorados']} |")
    lines.append("")
    lines.append("## Ambiente auditado")
    lines.append("")
    lines.append("| Atributo | Valor |")
    lines.append("| --- | --- |")
    for key, value in system.items():
        lines.append(f"| {key.replace('_', ' ').title()} | {value} |")
    lines.append("")
    lines.append("## Achados")
    lines.append("")
    lines.append("| ID | Controle | Severidade | Status |")
    lines.append("| --- | --- | --- | --- |")
    for finding in sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.control_id)):
        lines.append(f"| {finding.control_id} | {finding.title} | {finding.severity} | {finding.status} |")
    lines.append("")
    lines.append("## Plano de remediacao")
    lines.append("")
    for finding in sorted(
        [f for f in findings if f.status in (STATUS_FAIL, STATUS_WARN)],
        key=lambda f: (SEVERITY_ORDER[f.severity], f.control_id),
    ):
        lines.append(f"### {finding.control_id} - {finding.title}")
        lines.append("")
        lines.append(f"- **Severidade:** {finding.severity}")
        lines.append(f"- **Status:** {finding.status}")
        lines.append(f"- **Analise:** {finding.detail}")
        if finding.remediation:
            lines.append(f"- **Remediacao:** {finding.remediation}")
        if finding.reference:
            lines.append(f"- **Referencia:** {finding.reference}")
        lines.append("")
    return "\n".join(lines)


def render_json_report(system: dict[str, str], findings: list[Finding], summary: dict) -> str:
    payload = {
        "ferramenta": "linux-security-auditor",
        "versao": "1.0.0",
        "sistema": system,
        "sumario": summary,
        "nivel_risco": risk_label(summary["indice_conformidade"]),
        "achados": [asdict(f) for f in findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auditor.py",
        description="Auditoria de configuracao de seguranca para sistemas Linux (somente leitura).",
        epilog="Exemplo: sudo python3 src/auditor.py --format markdown --output relatorio.md",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=["text", "markdown", "json"],
        default="text",
        help="formato do relatorio gerado (padrao: text)",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="caminho do arquivo de saida; quando omitido o relatorio vai para a saida padrao",
    )
    parser.add_argument(
        "-m",
        "--modules",
        default="all",
        help="lista de modulos separada por virgula: " + ", ".join(MODULES) + " ou all",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="exibe o progresso de cada controle durante a execucao",
    )
    parser.add_argument(
        "--fail-on",
        choices=["never", "warn", "fail"],
        default="never",
        help="define o codigo de saida 1 quando houver achados do nivel escolhido (util em pipelines CI)",
    )
    return parser


def select_modules(spec: str) -> list[str]:
    if spec.strip().lower() == "all":
        return list(MODULES)
    chosen = [m.strip().lower() for m in spec.split(",") if m.strip()]
    invalid = [m for m in chosen if m not in MODULES]
    if invalid:
        raise SystemExit(f"Modulo invalido: {', '.join(invalid)}. Disponiveis: {', '.join(MODULES)}")
    return chosen


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    modules = select_modules(args.modules)

    ctx = AuditContext(verbose=args.verbose)

    if args.verbose:
        print("Linux Security Auditor 1.0.0")
        print(f"Privilegios administrativos: {'sim' if ctx.is_root else 'nao (alguns controles serao ignorados)'}")
        print("")

    if not ctx.is_root:
        print(
            "AVISO: execucao sem privilegios administrativos. Controles que dependem de "
            "arquivos protegidos serao marcados como SKIP. Recomenda-se usar sudo.",
            file=sys.stderr,
        )

    system = collect_system_info()

    for name in modules:
        if args.verbose:
            print(f"[modulo] {name}")
        MODULES[name](ctx)

    summary = compute_score(ctx.findings)

    renderers = {
        "text": render_text_report,
        "markdown": render_markdown_report,
        "json": render_json_report,
    }
    report = renderers[args.format](system, ctx.findings, summary)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(report + "\n")
        print(f"Relatorio gravado em {args.output}")
        print(
            f"Indice de conformidade: {summary['indice_conformidade']}% "
            f"(risco {risk_label(summary['indice_conformidade'])})"
        )
    else:
        print(report)

    has_fail = summary["reprovados"] > 0
    has_warn = summary["alertas"] > 0
    if args.fail_on == "fail" and has_fail:
        return 1
    if args.fail_on == "warn" and (has_fail or has_warn):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
