"""Estrutura de dados compartilhada pelas verificações e pelos relatórios."""

from dataclasses import dataclass

# Status possíveis de um resultado.
PASS = "APROVADO"
FAIL = "PROBLEMA"
ERROR = "NAO_VERIFICADO"  # a consulta falhou: nunca deve ser lido como aprovado

# Severidades, da mais grave para a menos grave.
CRITICAL = "CRITICA"
HIGH = "ALTA"
MEDIUM = "MEDIA"
INFO = "INFO"
SEVERITY_ORDER = (CRITICAL, HIGH, MEDIUM, INFO)


@dataclass(frozen=True)
class Finding:
    check: str
    resource: str
    region: str
    status: str
    severity: str
    description: str
    recommendation: str = ""
