"""Relatórios: dicionário/JSON e texto para o terminal."""

import json
from dataclasses import asdict
from datetime import datetime, timezone

from .models import CRITICAL, ERROR, FAIL, HIGH, MEDIUM, PASS, SEVERITY_ORDER

COLORS = {CRITICAL: "1;31", HIGH: "31", MEDIUM: "33", PASS: "32", ERROR: "35"}
LABELS = {
    CRITICAL: "RISCO CRÍTICO",
    HIGH: "ALTO RISCO",
    MEDIUM: "ATENÇÃO",
    PASS: "APROVADO",
    ERROR: "NÃO VERIFICADO",
}


def build_report(findings, account_id, regions, simulated):
    failures = [f for f in findings if f.status == FAIL]
    return {
        "ferramenta": "CloudGuard",
        "gerado_em": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "ambiente": "laboratorio-simulado" if simulated else "aws",
        # Mascarado para o relatório poder ser compartilhado com menos exposição.
        "conta": f"********{account_id[-4:]}",
        "regioes": list(regions),
        "resumo": {
            "problemas": len(failures),
            "por_severidade": {
                severity: sum(f.severity == severity for f in failures)
                for severity in (CRITICAL, HIGH, MEDIUM)
            },
            "aprovados": sum(f.status == PASS for f in findings),
            "nao_verificados": sum(f.status == ERROR for f in findings),
        },
        "resultados": [asdict(f) for f in findings],
    }


def write_json(report, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _sort_key(item):
    status_order = (FAIL, ERROR, PASS).index(item["status"])
    return status_order, SEVERITY_ORDER.index(item["severity"])


def render_text(report, color=False):
    def paint(text, key):
        return f"\033[{COLORS[key]}m{text}\033[0m" if color else text

    summary = report["resumo"]
    by_severity = summary["por_severidade"]
    regions = report["regioes"]
    lines = [
        "CloudGuard Security Report",
        "=" * 60,
        f"Ambiente: {report['ambiente']}   Conta: {report['conta']}",
        f"Regiões:  {', '.join(regions) if len(regions) <= 3 else f'{len(regions)} regiões'}",
        "",
        f"Problemas: {summary['problemas']} "
        f"(críticos: {by_severity[CRITICAL]}, altos: {by_severity[HIGH]}, "
        f"médios: {by_severity[MEDIUM]})",
        f"Aprovados: {summary['aprovados']}   Não verificados: {summary['nao_verificados']}",
        "-" * 60,
    ]
    for item in sorted(report["resultados"], key=_sort_key):
        key = item["severity"] if item["status"] == FAIL else item["status"]
        lines.append(f"{paint(f'[{LABELS[key]}]', key)} {item['check']}")
        lines.append(f"  Recurso: {item['resource']} | Região: {item['region']}")
        lines.append(f"  {item['description']}")
        if item["recommendation"]:
            lines.append(f"  Recomendação: {item['recommendation']}")
        lines.append("")
    return "\n".join(lines).rstrip()
