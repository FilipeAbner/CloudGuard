# CloudGuard: auditor de segurança na AWS

O CloudGuard analisa a configuração de uma conta AWS, aponta falhas de segurança, classifica cada uma por severidade e recomenda a correção. Escrito em Python com Boto3, é **read only** (somente leitura): não cria, altera nem remove recursos.

O projeto inclui um **laboratório local** que simula uma conta AWS com o [Moto](https://docs.getmoto.org/). Dá para experimentar tudo na própria máquina ou em uma VM, sem conta na AWS e sem custo.

## Por que essas verificações

Boa parte dos incidentes em nuvem começa em configurações incorretas, não em falhas do provedor. O CloudGuard verifica quatro pontos que facilitam etapas diferentes de um ataque:

| Objetivo do atacante | O que o CloudGuard verifica | Defesa |
|---|---|---|
| Alcançar um serviço de login e testar senhas por força bruta | SSH (22) ou RDP (3389) abertos para a internet | Restringir a origem no Security Group |
| Entrar com uma senha descoberta ou vazada | Conta root sem MFA | Exigir o segundo fator |
| Acessar dados sem precisar de senha | Bucket S3 público | Ativar o Block Public Access |
| Agir sem ser percebido | CloudTrail ausente ou desligado | Manter uma trilha multirregião ativa |

O CloudTrail registra chamadas à API e logins no console da AWS. Tentativas de senha no SSH de uma instância aparecem nos logs do próprio sistema operacional.

## Validação

O CloudGuard foi executado em uma instância da AWS com Ubuntu 24.04 e Python 3.12, auditando a conta simulada do laboratório nos dois cenários:

| Teste | Resultado |
|---|---|
| Cenário vulnerável | 6 problemas encontrados: 2 críticos, 3 altos e 1 médio |
| Cenário seguro | 4 verificações aprovadas, nenhum problema |
| Laboratório desligado | Erro informado, código de saída 2 |
| Testes automatizados | 23 de 23 aprovados |

A ferramenta encontrou todas as falhas inseridas no cenário vulnerável e não gerou falso positivo para a porta 443, pública de propósito nos dois cenários. Um teste automatizado confirma que as chamadas feitas à AWS correspondem exatamente às ações da política IAM de leitura.

## Verificações

| Serviço | Problema | Severidade |
|---|---|---|
| Security Groups | Todas as portas e protocolos abertos para `0.0.0.0/0` ou `::/0` | Crítica |
| Security Groups | SSH ou RDP abertos para `0.0.0.0/0` ou `::/0` | Alta |
| Amazon S3 | Bucket público por política ou ACL | Crítica |
| Amazon S3 | Block Public Access incompleto | Média |
| IAM | Conta root sem MFA | Crítica |
| CloudTrail | Nenhuma trilha ativa, ou trilha sem todos os eventos de gerenciamento | Alta |
| CloudTrail | Trilha ativa em uma única região | Média |


## Como executar no laboratório

Requisitos: Linux com Python 3.10 ou superior e o módulo `venv` (no Kali, Debian e Ubuntu: `sudo apt install python3-venv`). A instalação ocupa cerca de 320 MB.

```bash
git clone https://github.com/FilipeAbner/CloudGuard.git
cd CloudGuard
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

**Terminal 1**: inicie a conta simulada.

```bash
python -m lab.servidor --cenario vulneravel
```

**Terminal 2**: na pasta do projeto, execute a auditoria.

```bash
source .venv/bin/activate
python cloudguard.py scan --endpoint-url http://127.0.0.1:5000
```

Para ver o resultado depois das correções, encerre o servidor com `Ctrl+C`, inicie com `--cenario seguro` e repita a auditoria.

### Em duas máquinas de uma rede isolada

Por exemplo, com duas VMs em rede host-only. As duas precisam do projeto e das dependências instalados, como descrito acima. Na máquina do laboratório, informe o IP dela:

```bash
python -m lab.servidor --cenario vulneravel --host 192.168.56.101
```

Na outra máquina:

```bash
python cloudguard.py scan --endpoint-url http://192.168.56.101:5000
```

O simulador não tem autenticação. Use-o apenas em `127.0.0.1` ou em uma rede isolada.

## Exemplo de resultado

Trecho da saída no cenário vulnerável:

```text
CloudGuard Security Report
============================================================
Ambiente: laboratorio-simulado   Conta: ********9012
Regiões:  us-east-1

Problemas: 6 (críticos: 2, altos: 3, médios: 1)
Aprovados: 0   Não verificados: 0
------------------------------------------------------------
[RISCO CRÍTICO] Amazon S3
  Recurso: lab-bucket-publico | Região: global
  Bucket exposto publicamente por: política do bucket.
  Recomendação: Ativar as quatro opções do Block Public Access e remover a permissão pública.
```

Saída no cenário seguro:

```text
Problemas: 0 (críticos: 0, altos: 0, médios: 0)
Aprovados: 4   Não verificados: 0
------------------------------------------------------------
[APROVADO] Security Groups
  Recurso: 3 grupo(s) | Região: us-east-1
  Nenhuma porta administrativa aberta para toda a internet.

[APROVADO] Amazon S3
  Recurso: lab-bucket-privado | Região: global
  Bloqueio de acesso público completo.

[APROVADO] IAM - MFA da conta root
  Recurso: root | Região: global
  Autenticação multifator habilitada.

[APROVADO] CloudTrail
  Recurso: trilha-lab | Região: us-east-1
  Registro de atividades habilitado em todas as regiões.
```

| Cenário | Problemas | Aprovados | Código de saída |
|---|---|---|---|
| `vulneravel` | 6 | 0 | 1 |
| `seguro` | 0 | 4 | 0 |

Os relatórios completos irão ser direcionados para `reports/` para cada execução em formato JSON. Um exemplo de relatório completo pode ser encontrado em [docs/exemplo-relatorio.json](docs/exemplo-relatorio.json).

## Opções

| Opção | Função |
|---|---|
| `--endpoint-url URL` | Audita o laboratório, sempre com credenciais fictícias |
| `--region REGIAO` | Define a região auditada |
| `--all-regions` | Audita os Security Groups de todas as regiões habilitadas |
| `--profile PERFIL` | Usa um perfil da AWS CLI (conta real) |
| `--output ARQUIVO` | Define o caminho do relatório JSON |

Códigos de saída: `0` sem problemas, `1` com problemas, `2` erro ou auditoria incompleta.

## Uso em uma conta AWS real

Para auditar uma conta sua, ou que você tenha autorização para auditar:

1. Crie uma identidade com a política [iam/cloudguard-readonly-policy.json](iam/cloudguard-readonly-policy.json), que segue o princípio do menor privilégio.
2. Configure um perfil na AWS CLI, sem gravar credenciais no projeto.
3. Execute `python cloudguard.py scan --profile meu-perfil --all-regions`.

## Testes

```bash
python -m pytest
```

Os testes executam a ferramenta contra os dois cenários e cobrem casos de borda, como intervalos de portas, IPv6 e acesso negado.

## Estrutura

```text
cloudguard.py      linha de comando
auditor/           conexão, verificações e relatórios
lab/servidor.py    conta AWS simulada, com os dois cenários
iam/               política de leitura com menor privilégio
tests/             testes automatizados
docs/              exemplo de relatório
```

## Escopo e limitações

- Uma regra pública é apontada mesmo que o Security Group não esteja em uso.
- Apenas `0.0.0.0/0` e `::/0` contam como origem pública; faixas muito amplas, como `0.0.0.0/1`, não são detectadas.
- SSH ou RDP em portas fora do padrão não são identificados.
- A exposição do S3 é avaliada por bucket; access points e ACLs de objetos individuais não são analisados.
- Em contas de uma AWS Organization com as credenciais root removidas, o alerta de MFA pode ser um falso positivo.
- No laboratório, o MFA da root é definido pelo próprio servidor, porque o Moto não simula essa ativação.
