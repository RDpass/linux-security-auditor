# Linux Security Auditor

Ferramenta de auditoria de configuração de segurança para sistemas Linux, escrita em Python puro e sem dependências externas. O projeto avalia **31 controles técnicos** derivados do CIS Benchmark for Ubuntu Linux, do NIST SP 800-123 e das recomendações de hardening da ANSSI, produzindo um relatório com índice de conformidade ponderado por severidade e plano de remediação acionável.

A ferramenta opera exclusivamente em **modo de leitura**. Nenhuma configuração do host auditado é modificada em qualquer momento da execução, o que permite seu uso seguro em ambientes de produção e em avaliações de terceiros.

## Motivação

Avaliações de postura de segurança em servidores Linux frequentemente dependem de verificações manuais repetitivas e propensas a omissões. Suítes comerciais resolvem o problema, mas introduzem custo e opacidade sobre o que efetivamente é verificado. Este projeto adota a abordagem oposta: cada controle é implementado em código legível, referenciado a um item específico de um framework reconhecido, e acompanhado da remediação correspondente. O objetivo é que a ferramenta seja simultaneamente útil na prática e didática na leitura.

## Controles implementados

Os controles estão organizados em cinco módulos independentes, que podem ser executados isoladamente ou em conjunto.

| Módulo | Identificadores | Escopo da avaliação |
| --- | --- | --- |
| `accounts` | ACC-001 a ACC-006 | Contas com UID 0 duplicado, shells interativos em contas de serviço, permissões de `/etc/shadow`, senhas vazias, política de expiração e comprimento mínimo de senha |
| `ssh` | SSH-000 a SSH-008 | Diretivas de hardening do OpenSSH, incluindo `PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`, `MaxAuthTries`, `X11Forwarding`, porta de escuta e permissões do próprio `sshd_config` |
| `network` | NET-001 a NET-004 | Inventário de sockets em escuta, exposição pública de serviços sensíveis, presença de firewall de host com regras ativas e parâmetros de kernel de rede |
| `filesystem` | FS-001 a FS-004 | Permissões de arquivos de configuração críticos, inventário de binários SUID/SGID, opções de montagem de `/tmp` e arquivos com escrita para todos em `/etc` |
| `services` | SVC-001 a SVC-003, LOG-001, LOG-002 | Inventário de serviços em execução, serviços legados inseguros habilitados, atualizações de segurança pendentes e estado do subsistema de auditoria e de registro |

Cada achado recebe uma severidade entre `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` e `INFO`, e um estado entre `PASS`, `FAIL`, `WARN` e `SKIP`. O estado `SKIP` indica que o controle não pôde ser avaliado no ambiente, tipicamente por ausência de privilégios administrativos ou por o componente auditado não estar presente no host.

## Índice de conformidade

O índice de conformidade é uma média ponderada pela criticidade dos controles, e não uma simples proporção de aprovações. Os pesos atribuídos são 10 para `CRITICAL`, 6 para `HIGH`, 3 para `MEDIUM` e 1 para `LOW`. Achados em estado `FAIL` descontam o peso integral, achados em `WARN` descontam metade do peso, e controles informativos ou ignorados não entram no cálculo.

Esta escolha de modelagem é deliberada: uma falha em `PermitEmptyPasswords` não deve ter o mesmo impacto no resultado final que uma recomendação de alterar a porta padrão do SSH. O índice resultante é traduzido em quatro faixas de risco.

| Índice de conformidade | Nível de risco |
| --- | --- |
| 90% ou superior | BAIXO |
| Entre 75% e 89,9% | MODERADO |
| Entre 50% e 74,9% | ELEVADO |
| Inferior a 50% | CRÍTICO |

## Requisitos

O projeto foi desenhado para funcionar em instalações mínimas, sem instalação de pacotes adicionais.

| Requisito | Detalhe |
| --- | --- |
| Python | Versão 3.9 ou superior, presente por padrão em distribuições modernas |
| Dependências | Nenhuma. Apenas a biblioteca padrão do Python é utilizada |
| Privilégios | Recomenda-se `sudo`. A execução sem privilégios funciona, mas marca como `SKIP` os controles que dependem de arquivos protegidos |
| Sistemas testados | Ubuntu 22.04 e 24.04, Debian 12. Controles baseados em `systemd` e `apt` são ignorados automaticamente onde não se aplicam |

## Instalação

```bash
git clone https://github.com/<seu-usuario>/linux-security-auditor.git
cd linux-security-auditor
chmod +x src/auditor.py
```

## Uso

A execução mais simples imprime o relatório completo em formato de texto na saída padrão.

```bash
sudo python3 src/auditor.py
```

O parâmetro `--format` seleciona entre os três formatos de saída disponíveis, e `--output` grava o resultado em arquivo.

```bash
# Relatório em Markdown, adequado para anexar a um ticket ou documento
sudo python3 src/auditor.py --format markdown --output relatorio.md

# Saída em JSON, adequada para ingestão por SIEM ou processamento posterior
sudo python3 src/auditor.py --format json --output relatorio.json
```

O parâmetro `--modules` restringe a auditoria a um subconjunto de módulos, útil para verificações direcionadas.

```bash
# Auditar apenas SSH e rede
sudo python3 src/auditor.py --modules ssh,network --verbose
```

O parâmetro `--fail-on` altera o código de saída do processo, permitindo o uso da ferramenta como etapa de validação em pipelines de integração contínua.

```bash
# Retorna código 1 se houver qualquer achado FAIL
sudo python3 src/auditor.py --fail-on fail
```

### Referência completa de parâmetros

| Parâmetro | Valores | Padrão | Descrição |
| --- | --- | --- | --- |
| `-f`, `--format` | `text`, `markdown`, `json` | `text` | Formato do relatório gerado |
| `-o`, `--output` | Caminho de arquivo | Saída padrão | Destino do relatório |
| `-m`, `--modules` | `accounts`, `ssh`, `network`, `filesystem`, `services`, `all` | `all` | Módulos a executar, separados por vírgula |
| `-v`, `--verbose` | Sinalizador | Desativado | Exibe o progresso de cada controle durante a execução |
| `--fail-on` | `never`, `warn`, `fail` | `never` | Define código de saída 1 conforme o nível de achado encontrado |

## Exemplo de resultado

O trecho abaixo reproduz o sumário executivo de uma execução real em um contêiner Ubuntu 24.04 sem hardening aplicado. Os relatórios completos nos três formatos estão disponíveis no diretório [`examples/`](examples/).

```
2. SUMARIO EXECUTIVO
------------------------------------------------------------------------------
  Indice de conformidade : 50.5%
  Nivel de risco         : ELEVADO
  Controles avaliados    : 22
  Aprovados              : 8
  Reprovados             : 8
  Alertas                : 6
  Nao aplicaveis         : 0

3. ACHADOS PRIORITARIOS
------------------------------------------------------------------------------
  [CRITICAL] ACC-004 - Nenhuma conta deve possuir senha vazia
      Situacao   : FAIL
      Analise    : Contas sem senha: root, user
      Remediacao : Bloqueie a conta com passwd -l <usuario> ou defina uma senha forte.
      Referencia : CIS Benchmark 6.2.1

  [CRITICAL] SSH-003 - PermitEmptyPasswords configurado de forma segura
      Situacao   : FAIL
      Analise    : PermitEmptyPasswords = yes. Esperado no.
      Remediacao : Defina 'PermitEmptyPasswords no' em /etc/ssh/sshd_config.
      Referencia : CIS Benchmark 5.1.15
```

## Testes

A suíte de testes cobre a lógica de interpretação de arquivos de configuração, o cálculo do índice de conformidade, a classificação de risco, a renderização dos três formatos de relatório e a execução integrada de todos os módulos.

```bash
python3 -m unittest discover -s tests -v
```

O resultado esperado é a execução de 25 testes sem falhas.

## Arquitetura do projeto

```
linux-security-auditor/
├── src/
│   └── auditor.py          Implementação completa da ferramenta
├── tests/
│   └── test_auditor.py     Suíte de 25 testes unitários e de integração
├── examples/
│   ├── relatorio-exemplo.txt
│   ├── relatorio-exemplo.md
│   └── relatorio-exemplo.json
├── docs/
│   ├── CONTROLES.md        Catálogo detalhado dos 31 controles
│   └── HARDENING.md        Guia de remediação passo a passo
├── .github/workflows/
│   └── ci.yml              Integração contínua com GitHub Actions
├── README.md
├── LICENSE
└── .gitignore
```

O código adota uma estrutura de registro de módulos, em que cada função de auditoria recebe um `AuditContext` compartilhado e nele deposita objetos `Finding`. Essa separação permite acrescentar novos controles sem alterar a lógica de pontuação ou de renderização, e é o ponto de extensão natural do projeto.

### Adicionando um novo controle

Para acrescentar uma verificação, basta instanciar um `Finding` dentro da função do módulo apropriado.

```python
ctx.add(
    Finding(
        control_id="NET-005",
        title="IPv6 desabilitado quando não utilizado",
        status=STATUS_PASS if disabled else STATUS_WARN,
        severity="LOW",
        category="Rede e Firewall",
        detail="Descrição do que foi observado no sistema.",
        remediation="Comando ou procedimento para corrigir o desvio.",
        reference="CIS Benchmark 3.1.1",
    )
)
```

## Limitações conhecidas

A ferramenta avalia configuração declarada, não comportamento em tempo de execução. Uma diretiva correta em `sshd_config` não garante que o serviço em memória a esteja aplicando, caso não tenha havido recarga após a última alteração. Da mesma forma, a verificação de atualizações pendentes depende do `apt` e não cobre distribuições baseadas em RPM. Controles que exigem leitura de arquivos protegidos retornam `SKIP` quando a execução ocorre sem privilégios administrativos, e o índice de conformidade nesses casos reflete apenas o subconjunto efetivamente avaliado.

Finalmente, a ausência de achados não constitui atestado de segurança. A auditoria de configuração é uma camada de um programa mais amplo, que deve incluir gestão de vulnerabilidades, monitoramento de eventos e testes de intrusão.

## Referências

Os controles implementados derivam das seguintes fontes públicas:

1. Center for Internet Security. *CIS Benchmarks for Ubuntu Linux*. Disponível em https://www.cisecurity.org/cis-benchmarks
2. National Institute of Standards and Technology. *SP 800-123: Guide to General Server Security*. Disponível em https://csrc.nist.gov/pubs/sp/800/123/final
3. National Institute of Standards and Technology. *SP 800-63B: Digital Identity Guidelines, Authentication and Lifecycle Management*. Disponível em https://pages.nist.gov/800-63-3/sp800-63b.html
4. OpenSSH Project. *sshd_config(5) manual page*. Disponível em https://man.openbsd.org/sshd_config

## Licença

Distribuído sob a licença MIT. Consulte o arquivo [LICENSE](LICENSE) para o texto integral.
