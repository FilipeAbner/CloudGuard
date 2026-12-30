"""Testes de ponta a ponta: a CLI contra o laboratório local."""

import json
from pathlib import Path

import botocore.client
import pytest

import cloudguard
from auditor import checks
from lab.servidor import iniciar

POLICY = Path(__file__).parent.parent / "iam" / "cloudguard-readonly-policy.json"

# Operações cujo nome difere da ação IAM correspondente.
IAM_ACTIONS = {
    ("s3", "ListBuckets"): "s3:ListAllMyBuckets",
    ("s3", "GetPublicAccessBlock"): "s3:GetBucketPublicAccessBlock",
    ("s3control", "GetPublicAccessBlock"): "s3:GetAccountPublicAccessBlock",
}


@pytest.fixture
def lab():
    servers = []

    def start(cenario):
        server, url = iniciar(cenario)
        servers.append(server)
        return url

    yield start
    for server in servers:
        server.stop()


def scan(url, tmp_path, *extra):
    output = tmp_path / "relatorio.json"
    code = cloudguard.main(["scan", "--endpoint-url", url, "--output", str(output), *extra])
    return code, json.loads(output.read_text(encoding="utf-8"))


def test_cenario_vulneravel(lab, tmp_path, capsys):
    code, report = scan(lab("vulneravel"), tmp_path)

    assert code == cloudguard.EXIT_PROBLEMS
    assert report["ambiente"] == "laboratorio-simulado"
    assert report["resumo"] == {
        "problemas": 6,
        "por_severidade": {"CRITICA": 2, "ALTA": 3, "MEDIA": 1},
        "aprovados": 0,
        "nao_verificados": 0,
    }
    assert "web-publico" not in json.dumps(report)
    assert "123456789012" not in json.dumps(report)
    assert "SSH (22/tcp)" in capsys.readouterr().out


def test_cenario_seguro(lab, tmp_path):
    code, report = scan(lab("seguro"), tmp_path)

    assert code == cloudguard.EXIT_OK
    assert report["resumo"]["problemas"] == 0
    assert {item["check"] for item in report["resultados"]} == {
        checks.SG, checks.S3, checks.IAM, checks.TRAIL
    }


def test_usa_somente_acoes_da_politica_iam(lab, tmp_path, monkeypatch):
    """A ferramenta não pode chamar nada fora da política de leitura publicada."""
    called = set()
    original = botocore.client.BaseClient._make_api_call

    def spy(self, operation, params):
        called.add((self.meta.service_model.service_name, operation))
        return original(self, operation, params)

    for cenario in ("vulneravel", "seguro"):  # cada um percorre caminhos diferentes
        url = lab(cenario)
        with monkeypatch.context() as patch:  # ignora as chamadas que montam o cenário
            patch.setattr(botocore.client.BaseClient, "_make_api_call", spy)
            scan(url, tmp_path, "--all-regions")

    called.discard(("sts", "GetCallerIdentity"))  # não exige permissão
    used = {IAM_ACTIONS.get(call, ":".join(call)) for call in called}
    allowed = set(json.loads(POLICY.read_text())["Statement"][0]["Action"])
    assert used == allowed


def test_endpoint_indisponivel(capsys):
    assert cloudguard.main(["scan", "--endpoint-url", "http://127.0.0.1:1"]) == cloudguard.EXIT_ERROR
    assert "Erro ao conectar" in capsys.readouterr().err
