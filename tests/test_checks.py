"""Casos de borda das verificações, com clientes falsos."""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from auditor import checks
from auditor.models import CRITICAL, ERROR, FAIL, HIGH, MEDIUM, PASS

FULL_BLOCK = dict.fromkeys(checks.PAB_FLAGS, True)
NO_BLOCK = dict.fromkeys(checks.PAB_FLAGS, False)
ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"


def denied(*_, **__):
    raise ClientError({"Error": {"Code": "AccessDenied", "Message": "x"}}, "Operacao")


def fake_aws(**clients):
    return SimpleNamespace(
        region="us-east-1",
        account_id="123456789012",
        client=lambda service, region=None: clients[service],
    )


# --- Security Groups ---

def scan_rule(**rule):
    ec2 = MagicMock()
    ec2.get_paginator.return_value.paginate.return_value = [
        {"SecurityGroups": [{"GroupId": "sg-1", "GroupName": "g", "IpPermissions": [rule]}]}
    ]
    return checks.check_security_groups(fake_aws(ec2=ec2), ["us-east-1"])


def test_sg_intervalo_de_portas_expoe_ssh_e_rdp():
    findings = scan_rule(IpProtocol="tcp", FromPort=0, ToPort=65535,
                         IpRanges=[{"CidrIp": "0.0.0.0/0"}])
    assert [f.severity for f in findings] == [HIGH, HIGH]


def test_sg_ipv6_publico():
    [finding] = scan_rule(IpProtocol="tcp", FromPort=22, ToPort=22,
                          Ipv6Ranges=[{"CidrIpv6": "::/0"}])
    assert finding.status == FAIL
    assert "::/0" in finding.description


def test_sg_todos_os_protocolos_e_critico():
    [finding] = scan_rule(IpProtocol="-1", IpRanges=[{"CidrIp": "0.0.0.0/0"}])
    assert finding.severity == CRITICAL


@pytest.mark.parametrize("rule", [
    {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
    {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
    {"IpProtocol": "udp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
    {"IpProtocol": "icmp", "FromPort": -1, "ToPort": -1, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
])
def test_sg_regras_aceitaveis(rule):
    assert [f.status for f in scan_rule(**rule)] == [PASS]


# --- S3 ---

def scan_bucket(account=NO_BLOCK, bucket=NO_BLOCK, public_policy=False, acl_uri=None):
    s3, control = MagicMock(), MagicMock()
    s3.get_paginator.return_value.paginate.return_value = [{"Buckets": [{"Name": "b"}]}]
    control.get_public_access_block.return_value = {"PublicAccessBlockConfiguration": account}
    s3.get_public_access_block.return_value = {"PublicAccessBlockConfiguration": bucket}
    s3.get_bucket_policy_status.return_value = {"PolicyStatus": {"IsPublic": public_policy}}
    s3.get_bucket_acl.return_value = {"Grants": [{"Grantee": {"URI": acl_uri}}]}
    return s3, checks.check_s3(fake_aws(s3=s3, s3control=control), [])


def test_s3_bloqueio_da_conta_protege_o_bucket():
    _, [finding] = scan_bucket(account=FULL_BLOCK, public_policy=True, acl_uri=ALL_USERS)
    assert finding.status == PASS


def test_s3_acl_publica_e_critica():
    _, [finding] = scan_bucket(acl_uri=ALL_USERS)
    assert finding.severity == CRITICAL
    assert "ACL" in finding.description


def test_s3_acl_publica_ignorada_vira_atencao():
    _, [finding] = scan_bucket(bucket={**NO_BLOCK, "IgnorePublicAcls": True}, acl_uri=ALL_USERS)
    assert finding.severity == MEDIUM


def test_s3_acesso_negado_nao_vira_aprovado():
    s3, _ = scan_bucket()
    s3.get_public_access_block.side_effect = denied
    control = MagicMock()
    control.get_public_access_block.return_value = {"PublicAccessBlockConfiguration": NO_BLOCK}
    [finding] = checks.check_s3(fake_aws(s3=s3, s3control=control), [])
    assert finding.status == ERROR


# --- CloudTrail ---

def scan_trail(multi_region=True, selectors=None):
    client = MagicMock()
    client.describe_trails.return_value = {
        "trailList": [{"Name": "t", "TrailARN": "arn", "IsMultiRegionTrail": multi_region}]
    }
    client.get_trail_status.return_value = {"IsLogging": True}
    client.get_event_selectors.return_value = selectors or {}
    [finding] = checks.check_cloudtrail(fake_aws(cloudtrail=client), [])
    return finding


def test_trilha_de_uma_regiao_vira_atencao():
    assert scan_trail(multi_region=False).severity == MEDIUM


def test_trilha_avancada_com_eventos_de_gerenciamento_aprovada():
    field = {"Field": "eventCategory", "Equals": ["Management"]}
    selectors = {"AdvancedEventSelectors": [{"FieldSelectors": [field]}]}
    assert scan_trail(selectors=selectors).status == PASS


@pytest.mark.parametrize("selectors", [
    {"EventSelectors": [{"IncludeManagementEvents": False, "ReadWriteType": "All"}]},
    {"EventSelectors": [{"IncludeManagementEvents": True, "ReadWriteType": "WriteOnly"}]},
    {"AdvancedEventSelectors": [
        {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]}]}]},
])
def test_trilha_sem_todos_os_eventos_de_gerenciamento(selectors):
    assert scan_trail(selectors=selectors).severity == HIGH


# --- Falta de permissão ---

@pytest.mark.parametrize("check, service, operation", [
    (checks.check_root_mfa, "iam", "get_account_summary"),
    (checks.check_cloudtrail, "cloudtrail", "describe_trails"),
    (checks.check_security_groups, "ec2", "get_paginator"),
])
def test_acesso_negado_e_nao_verificado(check, service, operation):
    client = MagicMock(**{f"{operation}.side_effect": denied})
    [finding] = check(fake_aws(**{service: client}), ["us-east-1"])
    assert finding.status == ERROR
