#!/usr/bin/env python3
"""
Testes unitarios do Linux Security Auditor.

Execucao:
    python3 -m unittest discover -s tests -v
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import auditor  # noqa: E402


class TestParsingSshdConfig(unittest.TestCase):
    """Valida a interpretacao do arquivo sshd_config."""

    def test_ignora_comentarios_e_linhas_vazias(self):
        raw = """
        # PermitRootLogin yes
        PermitRootLogin no

        PasswordAuthentication no
        """
        parsed = auditor.parse_sshd_config(raw)
        self.assertEqual(parsed["permitrootlogin"], "no")
        self.assertEqual(parsed["passwordauthentication"], "no")
        self.assertEqual(len(parsed), 2)

    def test_primeira_ocorrencia_prevalece(self):
        # O OpenSSH considera a primeira definicao encontrada.
        raw = "MaxAuthTries 3\nMaxAuthTries 10\n"
        parsed = auditor.parse_sshd_config(raw)
        self.assertEqual(parsed["maxauthtries"], "3")

    def test_diretiva_sem_valor_e_descartada(self):
        parsed = auditor.parse_sshd_config("Subsystem\n")
        self.assertNotIn("subsystem", parsed)


class TestParsingSockets(unittest.TestCase):
    """Valida a extracao de portas em escuta a partir da saida do ss."""

    SS_OUTPUT = (
        "Netid State  Recv-Q Send-Q Local-Address:Port Peer-Address:Port Process\n"
        "tcp   LISTEN 0      128    0.0.0.0:22        0.0.0.0:*         users:((\"sshd\"))\n"
        "tcp   LISTEN 0      128    127.0.0.1:3306    0.0.0.0:*         users:((\"mysqld\"))\n"
        "tcp   LISTEN 0      128    [::]:80           [::]:*            users:((\"nginx\"))\n"
    )

    def test_quantidade_de_sockets(self):
        sockets = auditor.parse_listening_sockets(self.SS_OUTPUT)
        self.assertEqual(len(sockets), 3)

    def test_separacao_endereco_e_porta(self):
        sockets = auditor.parse_listening_sockets(self.SS_OUTPUT)
        self.assertEqual(sockets[0]["address"], "0.0.0.0")
        self.assertEqual(sockets[0]["port"], "22")
        self.assertEqual(sockets[1]["address"], "127.0.0.1")
        self.assertEqual(sockets[1]["port"], "3306")

    def test_suporta_ipv6(self):
        sockets = auditor.parse_listening_sockets(self.SS_OUTPUT)
        self.assertEqual(sockets[2]["address"], "[::]")
        self.assertEqual(sockets[2]["port"], "80")

    def test_linha_malformada_e_ignorada(self):
        sockets = auditor.parse_listening_sockets("cabecalho\ntcp LISTEN\n")
        self.assertEqual(sockets, [])


class TestPontuacaoDeConformidade(unittest.TestCase):
    """Valida o calculo do indice de conformidade ponderado."""

    @staticmethod
    def make(status, severity):
        return auditor.Finding(
            control_id="TST-001",
            title="controle de teste",
            status=status,
            severity=severity,
            category="Teste",
        )

    def test_todos_aprovados_resulta_em_cem(self):
        findings = [self.make(auditor.STATUS_PASS, "HIGH") for _ in range(4)]
        self.assertEqual(auditor.compute_score(findings)["indice_conformidade"], 100.0)

    def test_todos_reprovados_resulta_em_zero(self):
        findings = [self.make(auditor.STATUS_FAIL, "HIGH") for _ in range(4)]
        self.assertEqual(auditor.compute_score(findings)["indice_conformidade"], 0.0)

    def test_alerta_penaliza_metade_do_peso(self):
        findings = [self.make(auditor.STATUS_WARN, "HIGH")]
        self.assertEqual(auditor.compute_score(findings)["indice_conformidade"], 50.0)

    def test_severidade_info_nao_entra_no_calculo(self):
        findings = [
            self.make(auditor.STATUS_PASS, "HIGH"),
            self.make(auditor.STATUS_FAIL, "INFO"),
        ]
        summary = auditor.compute_score(findings)
        self.assertEqual(summary["indice_conformidade"], 100.0)
        self.assertEqual(summary["controles_avaliados"], 1)

    def test_severidade_critica_pesa_mais_que_baixa(self):
        crit = auditor.compute_score(
            [self.make(auditor.STATUS_FAIL, "CRITICAL"), self.make(auditor.STATUS_PASS, "LOW")]
        )
        low = auditor.compute_score(
            [self.make(auditor.STATUS_PASS, "CRITICAL"), self.make(auditor.STATUS_FAIL, "LOW")]
        )
        self.assertLess(crit["indice_conformidade"], low["indice_conformidade"])

    def test_skip_e_contabilizado_separadamente(self):
        findings = [self.make(auditor.STATUS_SKIP, "HIGH")]
        summary = auditor.compute_score(findings)
        self.assertEqual(summary["ignorados"], 1)
        self.assertEqual(summary["controles_avaliados"], 0)


class TestClassificacaoDeRisco(unittest.TestCase):
    """Valida a traducao do indice numerico em nivel de risco."""

    def test_faixas_de_risco(self):
        self.assertEqual(auditor.risk_label(95), "BAIXO")
        self.assertEqual(auditor.risk_label(90), "BAIXO")
        self.assertEqual(auditor.risk_label(80), "MODERADO")
        self.assertEqual(auditor.risk_label(60), "ELEVADO")
        self.assertEqual(auditor.risk_label(10), "CRITICO")


class TestRenderizacaoDeRelatorios(unittest.TestCase):
    """Garante que os tres formatos de saida sao gerados corretamente."""

    def setUp(self):
        self.system = {"hostname": "host-teste", "data_utc": "2026-01-01 00:00:00 UTC"}
        self.findings = [
            auditor.Finding(
                control_id="SSH-001",
                title="PermitRootLogin seguro",
                status=auditor.STATUS_FAIL,
                severity="HIGH",
                category="Acesso Remoto (SSH)",
                detail="PermitRootLogin = yes",
                remediation="Defina PermitRootLogin no",
                reference="CIS 5.1.7",
            )
        ]
        self.summary = auditor.compute_score(self.findings)

    def test_relatorio_texto_contem_secoes(self):
        report = auditor.render_text_report(self.system, self.findings, self.summary)
        self.assertIn("SUMARIO EXECUTIVO", report)
        self.assertIn("SSH-001", report)
        self.assertIn("host-teste", report)

    def test_relatorio_markdown_contem_tabela(self):
        report = auditor.render_markdown_report(self.system, self.findings, self.summary)
        self.assertIn("| Metrica | Valor |", report)
        self.assertIn("SSH-001", report)

    def test_relatorio_json_e_valido(self):
        import json

        payload = json.loads(auditor.render_json_report(self.system, self.findings, self.summary))
        self.assertEqual(payload["ferramenta"], "linux-security-auditor")
        self.assertEqual(len(payload["achados"]), 1)
        self.assertEqual(payload["achados"][0]["control_id"], "SSH-001")


class TestSelecaoDeModulos(unittest.TestCase):
    """Valida o parser de selecao de modulos da linha de comando."""

    def test_all_retorna_todos_os_modulos(self):
        self.assertEqual(set(auditor.select_modules("all")), set(auditor.MODULES))

    def test_selecao_parcial(self):
        self.assertEqual(auditor.select_modules("ssh,network"), ["ssh", "network"])

    def test_modulo_invalido_gera_erro(self):
        with self.assertRaises(SystemExit):
            auditor.select_modules("modulo-inexistente")


class TestUtilitarios(unittest.TestCase):
    """Valida funcoes auxiliares."""

    def test_truncate_preserva_texto_curto(self):
        self.assertEqual(auditor.truncate("abc", 10), "abc")

    def test_truncate_corta_texto_longo(self):
        result = auditor.truncate("a" * 100, 10)
        self.assertTrue(result.startswith("a" * 10))
        self.assertIn("truncada", result)

    def test_run_com_comando_inexistente(self):
        code, _, err = auditor.run(["comando-que-nao-existe-xyz"])
        self.assertEqual(code, 127)
        self.assertIn("nao encontrado", err)

    def test_read_text_em_arquivo_inexistente(self):
        self.assertIsNone(auditor.read_text("/caminho/inexistente/xyz"))


class TestExecucaoIntegrada(unittest.TestCase):
    """Teste de integracao: executa a auditoria completa no host de teste."""

    def test_auditoria_gera_achados(self):
        ctx = auditor.AuditContext()
        for module in auditor.MODULES.values():
            module(ctx)
        self.assertGreater(len(ctx.findings), 10)
        for finding in ctx.findings:
            self.assertIn(
                finding.status,
                (auditor.STATUS_PASS, auditor.STATUS_FAIL, auditor.STATUS_WARN, auditor.STATUS_SKIP),
            )
            self.assertIn(finding.severity, auditor.SEVERITY_ORDER)


if __name__ == "__main__":
    unittest.main(verbosity=2)
