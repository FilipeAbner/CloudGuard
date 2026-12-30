"""Laboratório local: simula uma conta AWS com o Moto, sem custo e sem AWS real.

Uso: python -m lab.servidor --cenario vulneravel
"""

import argparse
import json
import socket
import sys
import threading
import urllib.request

import boto3
from botocore.config import Config
from moto.core import DEFAULT_ACCOUNT_ID
from moto.iam.models import iam_backends
from moto.server import ThreadedMotoServer

REGION = "us-east-1"
FULL_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def _client(service, url):
    return boto3.client(
        service, endpoint_url=url, region_name=REGION,
        aws_access_key_id="testing", aws_secret_access_key="testing",
        config=Config(s3={"addressing_style": "path"}),
    )


def _set_root_mfa(enabled):
    # A API da AWS não ativa o MFA da root e o Moto o mantém fixo em 0; por isso o
    # laboratório ajusta o estado interno do simulador.
    iam_backends[DEFAULT_ACCOUNT_ID]["aws"].account_summary._account_mfa_enabled = int(enabled)


def _security_group(ec2, name, port, cidr):
    group_id = ec2.create_security_group(GroupName=name, Description="Lab CloudGuard")["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=group_id, IpProtocol="tcp", FromPort=port, ToPort=port, CidrIp=cidr
    )


def _trail(url, bucket):
    cloudtrail = _client("cloudtrail", url)
    cloudtrail.create_trail(Name="trilha-lab", S3BucketName=bucket, IsMultiRegionTrail=True)
    return cloudtrail


def cenario_vulneravel(url):
    """SSH e RDP abertos, bucket público, root sem MFA e trilha desligada."""
    ec2, s3 = _client("ec2", url), _client("s3", url)
    _security_group(ec2, "ssh-aberto", 22, "0.0.0.0/0")
    _security_group(ec2, "rdp-aberto", 3389, "0.0.0.0/0")
    _security_group(ec2, "web-publico", 443, "0.0.0.0/0")  # legítimo: não deve ser apontado

    s3.create_bucket(Bucket="lab-bucket-publico")
    s3.put_bucket_policy(Bucket="lab-bucket-publico", Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::lab-bucket-publico/*",
        }],
    }))
    s3.create_bucket(Bucket="lab-bucket-incompleto")
    s3.put_public_access_block(
        Bucket="lab-bucket-incompleto",
        PublicAccessBlockConfiguration={**FULL_BLOCK, "RestrictPublicBuckets": False},
    )
    _set_root_mfa(False)
    _trail(url, "lab-bucket-incompleto")  # criada, mas sem start_logging


def cenario_seguro(url):
    """A mesma infraestrutura com as recomendações aplicadas."""
    ec2, s3 = _client("ec2", url), _client("s3", url)
    _security_group(ec2, "ssh-restrito", 22, "203.0.113.10/32")
    _security_group(ec2, "web-publico", 443, "0.0.0.0/0")
    s3.create_bucket(Bucket="lab-bucket-privado")
    s3.put_public_access_block(
        Bucket="lab-bucket-privado", PublicAccessBlockConfiguration=FULL_BLOCK
    )
    _set_root_mfa(True)
    _trail(url, "lab-bucket-privado").start_logging(Name="trilha-lab")


CENARIOS = {"vulneravel": cenario_vulneravel, "seguro": cenario_seguro}


def iniciar(cenario, host="127.0.0.1", porta=0):
    """Sobe o simulador com o cenário pedido. Retorna (servidor, url)."""
    with socket.socket() as probe:  # falha já, com erro claro, se a porta estiver em uso
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind((host, porta))
    server = ThreadedMotoServer(ip_address=host, port=porta, verbose=False)
    server.start()
    _, porta = server.get_host_and_port()
    url = f"http://{'127.0.0.1' if host == '0.0.0.0' else host}:{porta}"
    # O estado do Moto é global no processo: começar sempre de uma conta vazia.
    urllib.request.urlopen(f"{url}/moto-api/reset", data=b"", timeout=5).close()
    CENARIOS[cenario](url)
    return server, url


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cenario", choices=CENARIOS, default="vulneravel")
    parser.add_argument("--host", default="127.0.0.1", help="IP host-only, no caso de duas VMs")
    parser.add_argument("--porta", type=int, default=5000)
    args = parser.parse_args()
    try:
        server, url = iniciar(args.cenario, args.host, args.porta)
    except OSError as error:
        sys.exit(f"Não foi possível abrir {args.host}:{args.porta}: {error}")

    print(f"Laboratório '{args.cenario}' pronto em {url} (Ctrl+C encerra)")
    print(f"Em outro terminal: python cloudguard.py scan --endpoint-url {url}")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        server.stop()


if __name__ == "__main__":
    main()
