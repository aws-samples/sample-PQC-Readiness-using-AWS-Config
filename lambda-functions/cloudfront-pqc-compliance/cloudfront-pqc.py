import json
import logging
import time

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Created once per container, reused across invocations
cloudfront = boto3.client('cloudfront')
config = boto3.client('config')

# shortcut: PQ-ready list only holds policies verified by openssl (X25519MLKEM768 negotiated); extend when AWS documents more.
CF_PQC_POLICIES = ['TLSv1.3_2025', 'TLSv1.2_2021']
# Viewer policies that still accept TLS 1.0 / 1.1
CF_LEGACY_TLS_POLICIES = ['SSLv3', 'TLSv1', 'TLSv1_2016', 'TLSv1.1_2016']
RECOMMENDED_POLICY = 'TLSv1.3_2025'


def lambda_handler(event, context):
    """Periodic Config rule: evaluates CloudFront viewer TLS policy for PQC or LEGACY_TLS."""
    params = json.loads(event.get('ruleParameters') or '{}')
    check_type = params.get('checkType', 'PQC')
    alias_suffix = params.get('aliasSuffix', '')  # empty = all distributions

    evaluations = []
    for page in cloudfront.get_paginator('list_distributions').paginate():
        for dist in page.get('DistributionList', {}).get('Items', []):
            aliases = dist.get('Aliases', {}).get('Items', [])
            if alias_suffix and not any(a.endswith(alias_suffix) for a in aliases):
                continue
            evaluations.append(evaluate(dist, aliases, check_type))

    # PutEvaluations accepts at most 100 per call
    for i in range(0, len(evaluations), 100):
        resp = config.put_evaluations(Evaluations=evaluations[i:i + 100], ResultToken=event['resultToken'])
        if resp.get('FailedEvaluations'):
            raise RuntimeError(f"PutEvaluations rejected: {resp['FailedEvaluations']}")
    logger.info(f"Evaluated {len(evaluations)} distributions ({check_type})")


def evaluate(dist, aliases, check_type):
    name = aliases[0] if aliases else dist['DomainName']
    cert = dist.get('ViewerCertificate', {})
    policy = cert.get('MinimumProtocolVersion', 'TLSv1')
    default_cert = cert.get('CloudFrontDefaultCertificate', False)
    note = ' (default *.cloudfront.net cert: policy fixed, add custom cert)' if default_cert else ''

    if check_type == 'PQC':
        if policy in CF_PQC_POLICIES:
            return build(dist['Id'], 'COMPLIANT', f"{name} is PQ-ready: {policy}")
        return build(dist['Id'], 'NON_COMPLIANT', f"{name} is not PQ-ready: {policy}{note}. Recommended: {RECOMMENDED_POLICY}")
    if check_type == 'LEGACY_TLS':
        if policy in CF_LEGACY_TLS_POLICIES:
            return build(dist['Id'], 'NON_COMPLIANT', f"{name} allows TLS 1.0 or 1.1: {policy}{note}. HIGH PRIORITY: use {RECOMMENDED_POLICY}")
        return build(dist['Id'], 'COMPLIANT', f"{name} does not allow TLS 1.0 or 1.1: {policy}")
    return build(dist['Id'], 'NOT_APPLICABLE', f"Unknown check type: {check_type}")


def build(resource_id, compliance_type, annotation):
    # Config annotation limit is 256 chars
    return {
        'ComplianceResourceType': 'AWS::CloudFront::Distribution',
        'ComplianceResourceId': resource_id,
        'ComplianceType': compliance_type,
        'Annotation': annotation[:250],
        'OrderingTimestamp': time.time(),
    }
