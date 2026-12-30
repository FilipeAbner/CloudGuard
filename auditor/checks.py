"""As quatro verificações de segurança. Todas usam apenas chamadas de leitura."""

from botocore.exceptions import BotoCoreError, ClientError

from .models import CRITICAL, ERROR, FAIL, HIGH, INFO, MEDIUM, PASS, Finding

AWS_ERRORS = (BotoCoreError, ClientError)

SG = "Security Groups"
S3 = "Amazon S3"
IAM = "IAM - MFA da conta root"
TRAIL = "CloudTrail"

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}
PUBLIC_ACL_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}
PAB_FLAGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def _error_code(error):
    if isinstance(error, ClientError):
        return error.response.get("Error", {}).get("Code", "ClientError")
    return type(error).__name__


def _not_verified(check, resource, region, error):
    return Finding(
        check, resource, region, ERROR, INFO,
        f"Não foi possível concluir a verificação ({_error_code(error)}).",
        "Conferir as permissões de leitura e a conectividade, e executar de novo.",
    )


# --- Security Groups ---------------------------------------------------------

def _public_sources(permission):
    cidrs = [item["CidrIp"] for item in permission.get("IpRanges", [])]
    cidrs += [item["CidrIpv6"] for item in permission.get("Ipv6Ranges", [])]
    return sorted(PUBLIC_CIDRS.intersection(cidrs))


def _exposed_services(permission):
    """Serviços administrativos cobertos pela regra (intervalos incluídos)."""
    protocol = permission["IpProtocol"]
    if protocol not in ("tcp", "udp"):
        return []
    return [
        f"{name} ({port}/{protocol})"
        for port, name in ADMIN_PORTS.items()
        if permission["FromPort"] <= port <= permission["ToPort"]
        and (protocol == "tcp" or name == "RDP")  # RDP também usa UDP; SSH não
    ]


def check_security_groups(aws, regions):
    findings = []
    for region in regions:
        try:
            pages = aws.client("ec2", region).get_paginator("describe_security_groups").paginate()
            groups = [group for page in pages for group in page["SecurityGroups"]]
        except AWS_ERRORS as error:
            findings.append(_not_verified(SG, "todos", region, error))
            continue

        problems = []
        for group in groups:
            resource = f"{group['GroupId']} ({group['GroupName']})"
            for permission in group.get("IpPermissions", []):
                sources = _public_sources(permission)
                if not sources:
                    continue
                origin = ", ".join(sources)
                if permission["IpProtocol"] == "-1":
                    problems.append(Finding(
                        SG, resource, region, FAIL, CRITICAL,
                        f"Todas as portas e protocolos acessíveis publicamente ({origin}).",
                        "Remover a regra e liberar somente as portas e os IPs necessários.",
                    ))
                for service in _exposed_services(permission):
                    problems.append(Finding(
                        SG, resource, region, FAIL, HIGH,
                        f"Porta {service} acessível publicamente ({origin}).",
                        "Restringir os IPs autorizados ou usar o AWS Systems Manager "
                        "Session Manager, sem porta administrativa aberta.",
                    ))
        findings += problems or [Finding(
            SG, f"{len(groups)} grupo(s)", region, PASS, INFO,
            "Nenhuma porta administrativa aberta para toda a internet.",
        )]
    return findings


# --- Amazon S3 ---------------------------------------------------------------

def _public_access_block(call, **kwargs):
    """Lê o bloqueio de acesso público; ausência de configuração = tudo desligado."""
    try:
        config = call(**kwargs)["PublicAccessBlockConfiguration"]
    except ClientError as error:
        if _error_code(error) != "NoSuchPublicAccessBlockConfiguration":
            raise
        config = {}
    return {flag: config.get(flag, False) for flag in PAB_FLAGS}


def _policy_is_public(s3, bucket):
    try:
        return s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]["IsPublic"]
    except ClientError as error:
        if _error_code(error) == "NoSuchBucketPolicy":
            return False
        raise


def _acl_is_public(s3, bucket):
    grants = s3.get_bucket_acl(Bucket=bucket)["Grants"]
    return any(grant["Grantee"].get("URI") in PUBLIC_ACL_GROUPS for grant in grants)


def _check_bucket(s3, bucket, account_block):
    bucket_block = _public_access_block(s3.get_public_access_block, Bucket=bucket)
    # A AWS aplica a combinação mais restritiva entre conta e bucket.
    block = {flag: account_block[flag] or bucket_block[flag] for flag in PAB_FLAGS}
    missing = [flag for flag in PAB_FLAGS if not block[flag]]
    if not missing:
        return Finding(S3, bucket, "global", PASS, INFO, "Bloqueio de acesso público completo.")

    exposures = []
    if not block["RestrictPublicBuckets"] and _policy_is_public(s3, bucket):
        exposures.append("política do bucket")
    if not block["IgnorePublicAcls"] and _acl_is_public(s3, bucket):
        exposures.append("ACL")
    if exposures:
        return Finding(
            S3, bucket, "global", FAIL, CRITICAL,
            f"Bucket exposto publicamente por: {' e '.join(exposures)}.",
            "Ativar as quatro opções do Block Public Access e remover a permissão pública.",
        )
    return Finding(
        S3, bucket, "global", FAIL, MEDIUM,
        f"Bloqueio de acesso público incompleto (desligado: {', '.join(missing)}).",
        "Ativar as quatro opções do Block Public Access no bucket ou na conta.",
    )


def check_s3(aws, regions):
    s3 = aws.client("s3")
    try:
        account_block = _public_access_block(
            aws.client("s3control").get_public_access_block, AccountId=aws.account_id
        )
        pages = s3.get_paginator("list_buckets").paginate()
        buckets = [bucket["Name"] for page in pages for bucket in page.get("Buckets", [])]
    except AWS_ERRORS as error:
        return [_not_verified(S3, "todos", "global", error)]

    findings = []
    for bucket in buckets:
        try:
            findings.append(_check_bucket(s3, bucket, account_block))
        except AWS_ERRORS as error:
            findings.append(_not_verified(S3, bucket, "global", error))
    return findings or [Finding(S3, "nenhum", "global", PASS, INFO, "A conta não possui buckets.")]


# --- IAM ---------------------------------------------------------------------

def check_root_mfa(aws, regions):
    try:
        summary = aws.client("iam").get_account_summary()["SummaryMap"]
    except AWS_ERRORS as error:
        return [_not_verified(IAM, "root", "global", error)]
    if summary.get("AccountMFAEnabled") == 1:
        return [Finding(IAM, "root", "global", PASS, INFO, "Autenticação multifator habilitada.")]
    return [Finding(
        IAM, "root", "global", FAIL, CRITICAL,
        "Conta root sem autenticação multifator (MFA).",
        "Ativar MFA na conta root, de preferência com chave de segurança física, "
        "e não usar a root no dia a dia.",
    )]


# --- CloudTrail --------------------------------------------------------------

def _logs_all_management_events(selectors):
    basic = selectors.get("EventSelectors") or []
    advanced = selectors.get("AdvancedEventSelectors") or []
    if not basic and not advanced:
        return True  # padrão da AWS: eventos de gerenciamento, leitura e escrita
    if any(
        item.get("IncludeManagementEvents") and item.get("ReadWriteType") == "All"
        for item in basic
    ):
        return True
    for item in advanced:
        fields = {field["Field"]: field for field in item["FieldSelectors"]}
        if (
            "Management" in fields.get("eventCategory", {}).get("Equals", [])
            and "readOnly" not in fields
        ):
            return True
    return False


def check_cloudtrail(aws, regions):
    region = aws.region
    try:
        client = aws.client("cloudtrail")
        trails = client.describe_trails(includeShadowTrails=True)["trailList"]
        active = [
            trail for trail in trails
            if client.get_trail_status(Name=trail["TrailARN"])["IsLogging"]
        ]
        complete = [
            trail for trail in active
            if _logs_all_management_events(
                client.get_event_selectors(TrailName=trail["TrailARN"])
            )
        ]
    except AWS_ERRORS as error:
        return [_not_verified(TRAIL, "trilhas", region, error)]

    if not active:
        detail = "Nenhuma trilha existe" if not trails else "Há trilha criada, mas nenhuma ativa"
        return [Finding(
            TRAIL, "trilhas", region, FAIL, HIGH,
            f"{detail}: a atividade da conta não está sendo registrada em trilha.",
            "Criar ou reativar uma trilha multirregião e manter o registro ativo.",
        )]
    names = ", ".join(trail["Name"] for trail in active)
    if not complete:
        return [Finding(
            TRAIL, names, region, FAIL, HIGH,
            "As trilhas ativas não registram todos os eventos de gerenciamento.",
            "Registrar eventos de gerenciamento de leitura e de escrita.",
        )]
    multi_region = [trail["Name"] for trail in complete if trail.get("IsMultiRegionTrail")]
    if not multi_region:
        return [Finding(
            TRAIL, names, region, FAIL, MEDIUM,
            "O registro está ativo, mas não cobre todas as regiões.",
            "Converter a trilha em multirregião.",
        )]
    return [Finding(
        TRAIL, ", ".join(multi_region), region, PASS, INFO,
        "Registro de atividades habilitado em todas as regiões.",
    )]


ALL_CHECKS = (check_security_groups, check_s3, check_root_mfa, check_cloudtrail)


def run_all(aws, regions):
    return [finding for check in ALL_CHECKS for finding in check(aws, regions)]
