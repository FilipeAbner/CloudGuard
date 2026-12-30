"""Criação da sessão e dos clientes boto3 (AWS real ou laboratório)."""

import boto3
from botocore.config import Config

DEFAULT_REGION = "us-east-1"


class AwsContext:
    """Fornece clientes boto3 e a identidade da conta auditada.

    Quando ``endpoint_url`` é informado, a ferramenta fala com o laboratório e usa
    credenciais fictícias, para nunca enviar credenciais reais a um simulador.
    """

    def __init__(self, profile=None, region=None, endpoint_url=None):
        self.endpoint_url = endpoint_url
        if endpoint_url:
            self.session = boto3.Session(
                aws_access_key_id="testing",
                aws_secret_access_key="testing",
                region_name=region or DEFAULT_REGION,
            )
        else:
            self.session = boto3.Session(profile_name=profile, region_name=region)
        self.region = self.session.region_name or DEFAULT_REGION
        self.account_id = self.client("sts").get_caller_identity()["Account"]

    def client(self, service, region=None):
        options = {"connect_timeout": 5, "retries": {"mode": "standard"}}
        if self.endpoint_url:
            options["s3"] = {"addressing_style": "path"}
        client = self.session.client(
            service,
            region_name=region or self.region,
            endpoint_url=self.endpoint_url,
            config=Config(**options),
        )
        if self.endpoint_url and service == "s3control":
            # O boto3 prefixa o host com o ID da conta (123456789012.127.0.0.1),
            # o que não resolve em um endpoint local.
            client.meta.events.register("before-sign.s3-control", self._strip_account)
        return client

    def _strip_account(self, request, **_):
        request.url = request.url.replace(f"://{self.account_id}.", "://", 1)

    def enabled_regions(self):
        regions = self.client("ec2").describe_regions()["Regions"]
        return sorted(region["RegionName"] for region in regions)
