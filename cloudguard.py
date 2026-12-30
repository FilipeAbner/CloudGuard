#!/usr/bin/env python3
"""CloudGuard: auditor somente leitura de configurações de segurança na AWS."""

import argparse
import os
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

from botocore.exceptions import BotoCoreError, ClientError

from auditor.aws import AwsContext
from auditor.checks import run_all
from auditor.report import build_report, render_text, write_json

EXIT_OK, EXIT_PROBLEMS, EXIT_ERROR = 0, 1, 2


def http_url(value):
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise argparse.ArgumentTypeError("use o formato http://host:porta")
    return value


def parse_args(argv):
    parser = argparse.ArgumentParser(prog="cloudguard.py", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser(
        "scan",
        help="executa as verificações de segurança",
        epilog="Código de saída: 0 sem problemas, 1 com problemas, 2 erro ou auditoria incompleta.",
    )
    scan.add_argument("--profile", help="perfil da AWS CLI (somente AWS real)")
    regions = scan.add_mutually_exclusive_group()
    regions.add_argument("--region", help="região auditada (padrão: a do perfil ou us-east-1)")
    regions.add_argument(
        "--all-regions", action="store_true",
        help="audita os Security Groups de todas as regiões habilitadas",
    )
    scan.add_argument(
        "--endpoint-url", type=http_url,
        help="endereço do laboratório local, ex.: http://127.0.0.1:5000",
    )
    scan.add_argument("--output", type=Path, help="caminho do relatório JSON")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        aws = AwsContext(args.profile, args.region, args.endpoint_url)
        regions = aws.enabled_regions() if args.all_regions else [aws.region]
    except (BotoCoreError, ClientError) as error:
        print(f"Erro ao conectar: {error}", file=sys.stderr)
        return EXIT_ERROR

    report = build_report(
        run_all(aws, regions), aws.account_id, regions, simulated=bool(args.endpoint_url)
    )
    use_color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    print(render_text(report, color=use_color))

    output = args.output or Path("reports") / f"cloudguard-{datetime.now():%Y%m%d-%H%M%S}.json"
    try:
        write_json(report, output)
    except OSError as error:
        print(f"Erro ao gravar o relatório: {error}", file=sys.stderr)
        return EXIT_ERROR
    print(f"\nRelatório JSON: {output}")

    if report["resumo"]["nao_verificados"]:
        return EXIT_ERROR
    return EXIT_PROBLEMS if report["resumo"]["problemas"] else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
