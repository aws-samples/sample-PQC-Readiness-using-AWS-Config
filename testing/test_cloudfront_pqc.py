"""Run: python3 testing/test_cloudfront_pqc.py (needs boto3 installed; makes no AWS calls)."""
import importlib.util
import os
from unittest import mock

os.environ.setdefault('AWS_DEFAULT_REGION', 'us-east-1')
spec = importlib.util.spec_from_file_location(
    'cf', os.path.join(os.path.dirname(__file__), '..', 'lambda-functions', 'cloudfront-pqc-compliance', 'cloudfront-pqc.py'))
cf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cf)


def dist(policy, default_cert=False):
    return {'Id': 'E1', 'DomainName': 'x.cloudfront.net',
            'ViewerCertificate': {'MinimumProtocolVersion': policy, 'CloudFrontDefaultCertificate': default_cert}}


def ct(policy, check, default_cert=False):
    return cf.evaluate(dist(policy, default_cert), [], check)['ComplianceType']


assert ct('TLSv1.3_2025', 'PQC') == 'COMPLIANT'
assert ct('TLSv1.2_2021', 'PQC') == 'COMPLIANT'
assert ct('TLSv1.2_2018', 'PQC') == 'NON_COMPLIANT'
assert ct('TLSv1', 'PQC', True) == 'NON_COMPLIANT'
assert ct('TLSv1', 'LEGACY_TLS') == 'NON_COMPLIANT'
assert ct('TLSv1_2016', 'LEGACY_TLS') == 'NON_COMPLIANT'
assert ct('TLSv1.2_2021', 'LEGACY_TLS') == 'COMPLIANT'
assert ct('TLSv1.2_2021', 'BOGUS') == 'NOT_APPLICABLE'
assert cf.evaluate({'Id': 'E1', 'DomainName': 'd'}, [], 'PQC')['ComplianceType'] == 'NON_COMPLIANT'  # missing policy fails closed

# alias filter, batching over 100, and rejected evaluations
items = [dict(dist('TLSv1.3_2025'), Id=f'E{i}', Aliases={'Items': [f'a{i}.keep.com']}) for i in range(150)]
items.append(dict(dist('TLSv1'), Id='SKIP', Aliases={'Items': ['b.other.com']}))
event = {'ruleParameters': '{"checkType":"PQC","aliasSuffix":".keep.com"}', 'resultToken': 't'}
with mock.patch.object(cf, 'cloudfront') as cfc, mock.patch.object(cf, 'config') as cfg:
    cfc.get_paginator.return_value.paginate.return_value = [{'DistributionList': {'Items': items}}]
    cfg.put_evaluations.return_value = {}
    cf.lambda_handler(event, None)
    sizes = [len(c.kwargs['Evaluations']) for c in cfg.put_evaluations.call_args_list]
    assert sizes == [100, 50], sizes
    cfg.put_evaluations.return_value = {'FailedEvaluations': [{'x': 1}]}
    try:
        cf.lambda_handler(event, None)
        raise SystemExit('expected RuntimeError')
    except RuntimeError:
        pass
print('ok')
