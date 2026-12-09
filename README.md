# Linux Security Auditor

Ferramenta local, somente leitura, para revisar uma seleção didática de configurações de segurança Linux. O programa coleta dados do host, registra achados com evidência e gera relatórios em texto, Markdown ou JSON. Ele não aplica remediações, não mantém monitoramento contínuo e não substitui uma avaliação completa de segurança.

O projeto é adequado para estudar triagem defensiva, leitura de código Python, interpretação de configurações e comunicação de risco. Os 28 controles implementados estão distribuídos em cinco módulos. A contagem foi conferida no código e no catálogo em [`docs/CONTROLES.md`](docs/CONTROLES.md).

## Escopo e estado do projeto

A ferramenta lê arquivos, metadados do sistema e saídas de utilitários locais. Algumas verificações dependem de comandos que podem não existir em um host mínimo. Nesse caso, certos controles são marcados como `SKIP`, não são emitidos ou registram a ausência do mecanismo consultado. A execução não instala pacotes, não altera serviços, não modifica firewall e não escreve no host auditado, salvo o arquivo de relatório indicado em `--output`.

O projeto é um laboratório técnico. Não é uma certificação CIS, uma declaração de conformidade NIST, um SIEM ou uma prova de que um host está seguro. Use-o somente em sistemas autorizados e trate cada resultado dentro do contexto do ambiente.

## Controles implementados

Os módulos e suas contagens são:

- `accounts`: 6 controles (`ACC-001` a `ACC-006`) sobre UID 0, shells de contas de serviço, `/etc/shadow` e política local de senhas.
- `ssh`: 9 controles (`SSH-000` a `SSH-008`) sobre presença do OpenSSH, diretivas de autenticação, tentativas, porta e permissões do arquivo.
- `network`: 4 controles (`NET-001` a `NET-004`) sobre sockets em escuta, portas sensíveis, firewall local e parâmetros de kernel.
- `filesystem`: 4 controles (`FS-001` a `FS-004`) sobre permissões de arquivos, SUID/SGID, opções de `/tmp` e escrita global em `/etc`.
- `services`: 5 controles (`SVC-001` a `SVC-003` e `LOG-001` a `LOG-002`) sobre serviços, atualizações, `auditd` e `systemd-journald`.

Cada achado tem um estado e uma severidade. `PASS` atende ao critério; `FAIL` viola o critério; `WARN` indica uma condição que depende de valor padrão, contexto ou recomendação de defesa em profundidade; `SKIP` significa que o controle não pôde ser avaliado. `INFO` registra inventário ou contexto e não pontua.

## Índice de conformidade e rótulo de risco

O índice é uma pontuação ponderada dos achados emitidos na execução. Só entram no denominador achados `PASS`, `FAIL` ou `WARN` com severidade diferente de `INFO`. Os pesos são `CRITICAL=10`, `HIGH=6`, `MEDIUM=3` e `LOW=1`. Um `FAIL` perde o peso completo; um `WARN` perde metade; um `PASS` não perde pontos. O índice é arredondado a uma casa decimal.

A implementação traduz o índice para estes rótulos exatos:

- `BAIXO`: índice maior ou igual a 90.
- `MODERADO`: índice de 75 a 89,9.
- `ELEVADO`: índice de 50 a 74,9.
- `CRITICO`: índice inferior a 50.

Esse rótulo resume a pontuação dos controles avaliados. Não é uma probabilidade de incidente, uma classificação universal de risco ou uma garantia de conformidade. Quando nenhum achado pontuável é emitido, a implementação retorna 100,0 por convenção; leia esse caso junto com a contagem de `SKIP` e com os controles ausentes no relatório.

## Requisitos reais

- Python 3.10 ou superior. O código usa a sintaxe de união de tipos introduzida no Python 3.10.
- Nenhum pacote Python externo. A implementação importa somente a biblioteca padrão.
- Um sistema Linux autorizado para a auditoria. O sandbox usado nesta revisão foi Ubuntu 24.04.5 LTS, Python 3.12.3 e arquitetura `aarch64`.
- Privilégios administrativos são recomendados para ler arquivos protegidos. Sem eles, o programa avisa no `stderr` e pode retornar `SKIP` em verificações como `/etc/shadow`.

A biblioteca padrão não elimina os utilitários que o host fornece. Os módulos consultam, quando disponíveis, `ss` ou `netstat`, `ufw`, `nft`, `iptables`, `find`, `findmnt`, `systemctl`, `apt-get`, `auditctl` e `sshd`. A ferramenta não instala esses comandos. A ausência de `ss` e `netstat` faz `NET-001` virar `SKIP`; a ausência de todos os mecanismos reconhecidos pelo `NET-003` aparece como ausência de firewall ativo. Alguns controles de filesystem e serviços não emitem achado quando o comando específico não retorna sucesso. Consulte a aula e o catálogo para o efeito de cada comando.

## Instalação e primeiro teste

O clone público usado por este projeto é:

```bash
git clone https://github.com/RDpass/linux-security-auditor.git
cd linux-security-auditor
python3 --version
```

Não há etapa `pip install`. A suíte usa o módulo `unittest` da biblioteca padrão.

```bash
python3 -m unittest discover -s tests -v
```

Saída verificada nesta revisão:

```text
Ran 25 tests in ...s

OK
```

O tempo varia conforme o host. Os 25 testes cobrem parsing de SSH e sockets, pontuação, rótulo de risco, renderização dos três formatos, seleção de módulos, utilitários e uma execução integrada.

## Execuções da CLI

Execute os comandos a partir da raiz do clone:

```bash
cd /home/ubuntu/portfolio-work/linux-security-auditor
```

Relatório textual na saída padrão:

```bash
python3 src/auditor.py
```

Relatório JSON em um arquivo local:

```bash
python3 src/auditor.py --format json --output relatorio-demo.json
```

O diretório indicado em `--output` precisa existir. O processo grava o relatório antes de aplicar a regra de `--fail-on` e imprime o caminho e o índice. O nome `relatorio-demo.json` é ignorado pelo `.gitignore` deste clone.

Relatório Markdown de SSH e rede:

```bash
python3 src/auditor.py --modules ssh,network --format markdown --output relatorio-demo.md
```

A lista aceita `accounts`, `ssh`, `network`, `filesystem`, `services` ou `all`, separados por vírgula. O valor padrão é `all`.

Para mostrar o progresso de cada controle:

```bash
python3 src/auditor.py --modules ssh,network --format text --verbose
```

### Código de saída de `--fail-on`

`--fail-on never` sempre deixa a execução normal retornar código 0. `--fail-on fail` retorna 1 quando existe ao menos um `FAIL`. `--fail-on warn` retorna 1 quando existe `FAIL` ou `WARN`. A opção não altera o relatório; ela serve para uma etapa externa de validação.

Exemplo:

```bash
python3 src/auditor.py --modules ssh,network --format json --output relatorio-demo.json --fail-on fail
printf 'codigo=%s\n' "$?"
```

No ambiente não-root usado nesta revisão, o comando retornou `codigo=1` porque havia achados `FAIL`. Com `--fail-on never`, a mesma execução retornou 0. O resultado pode mudar em outro host.

Depois de estudar os arquivos gerados, remova apenas os artefatos locais da demonstração:

```bash
rm -f relatorio-demo.json relatorio-demo.md
```

## Arquitetura do código

`src/auditor.py` mantém um `AuditContext` compartilhado. Cada módulo adiciona objetos `Finding` ao contexto. O fluxo principal coleta metadados, executa os módulos selecionados, calcula a pontuação, renderiza o formato pedido e então decide o código de saída.

As funções de coleta são deliberadamente pequenas. `read_text` lê arquivos sem lançar erro de acesso para o fluxo principal. `octal_mode` consulta permissões com `os.stat`. `run` localiza um comando, aplica timeout e retorna código, saída e erro. `truncate` limita evidências extensas antes de colocá-las no relatório.

O parser de `sshd_config` preserva a primeira ocorrência de uma diretiva no arquivo lido. Ele ignora comentários e linhas vazias. Ele não expande `Include`, não interpreta blocos `Match` e não calcula a configuração efetiva para uma origem, usuário ou conexão. Para essa validação, uma extensão deve chamar o `sshd -T` apropriado em um ambiente controlado e comparar o contexto da conexão.

## Relatórios versionados

Os arquivos em [`examples/`](examples/) são exemplos versionados dos três formatos. Eles não representam uma execução desta revisão nem devem ser usados como benchmark do host atual. O relatório JSON é a forma mais adequada para processamento posterior; o Markdown é adequado para leitura humana; o texto é útil para terminal e anexos simples.

## Limitações conhecidas

- A auditoria é pontual e somente leitura. Não existe agente residente, coleta de eventos, correlação temporal, bloqueio ou restauração automática.
- A presença de uma diretiva em `sshd_config` não prova que o daemon em memória a aplica. `Include`, `Match`, precedência entre arquivos e contexto de conexão ficam fora do parser atual.
- A checagem de atualizações usa `apt-get -s upgrade`, portanto cobre o fluxo APT e não distribuições RPM. A opção `-s` simula a atualização e não instala pacotes.
- `systemctl` pode não funcionar em containers ou WSL sem systemd. O código trata alguns desses casos com `SKIP`, `WARN` ou ausência do achado.
- A lista de portas sensíveis é fixa e não conhece todos os serviços ou protocolos. Uma porta fora da lista não é automaticamente segura.
- O inventário SUID/SGID é informativo. A legitimidade de cada binário depende do pacote, da função do host e da linha de base autorizada.
- O índice de conformidade considera somente achados emitidos. Componentes ausentes, permissões insuficientes e comandos não disponíveis podem reduzir a cobertura observada.
- O resultado não é atestado, certificação CIS/NIST, teste de intrusão, análise de malware ou implantação de SIEM/Wazuh.

## Adicionando um controle com teste

Um controle novo deve criar um `Finding` no módulo correto, usar estados já definidos e ter um teste determinístico. O teste deve substituir leituras ou comandos externos por dados sintéticos quando a finalidade for validar parsing ou decisão.

```python
ctx.add(
    Finding(
        control_id="NET-005",
        title="Exemplo de controle local",
        status=STATUS_PASS if observado else STATUS_WARN,
        severity="LOW",
        category="Rede e Firewall",
        detail="Descrição do que foi observado.",
        evidence="Evidência curta e reproduzível.",
        remediation="Procedimento para revisão autorizada.",
        reference="Referência pública correspondente",
    )
)
```

O novo controle também deve ser incluído em `docs/CONTROLES.md`, em um teste da suíte e na documentação da aula. Não use o índice para esconder controles não avaliados e não transforme uma recomendação opcional em requisito sem fonte e contexto.

## Referências técnicas

- Center for Internet Security, [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks).
- National Institute of Standards and Technology, [SP 800-123: Guide to General Server Security](https://csrc.nist.gov/pubs/sp/800/123/final).
- National Institute of Standards and Technology, [SP 800-63B: Digital Identity Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html).
- OpenSSH Project, [manual `sshd_config(5)`](https://man.openbsd.org/sshd_config).
- Ubuntu, [Security hardening](https://ubuntu.com/security/certifications/docs).

## Licença

O projeto preserva a licença MIT e os créditos históricos em [`LICENSE`](LICENSE).
