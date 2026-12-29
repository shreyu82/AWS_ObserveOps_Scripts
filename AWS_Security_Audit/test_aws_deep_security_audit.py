import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import aws_deep_security_audit as a  # noqa: E402

NOW = datetime.now(timezone.utc)


def ctx(**kw):
    args = SimpleNamespace(profile=None, trusted_cidrs=kw.pop('trusted', []), ignore_principal=kw.pop('ignore', []),
                           full=True, max_events_per_name=100, max_events=1000, denied_threshold=5, key_ip_threshold=3,
                           secrets_threshold=3, failed_login_threshold=3, egress_gb=1, scan_ports=10,
                           s3_get_threshold=10, s3_delete_threshold=10, gd_min_severity=1, include_archived=False,
                           query_timeout=5, log_groups=[], auto_log_groups=False, skip_logs=True)
    return a.Ctx(args, '111111111111', NOW - timedelta(hours=24), NOW)


def ev(name, rp=None, ident=None, **kw):
    e = {'eventName': name, 'eventSource': kw.pop('source', 'iam.amazonaws.com'), 'requestParameters': rp or {},
         'userIdentity': ident or {'type': 'IAMUser', 'userName': 'bob', 'arn': 'arn:aws:iam::111111111111:user/bob',
                                   'accessKeyId': 'AKIAEXAMPLE'},
         'sourceIPAddress': kw.pop('ip', '8.8.8.8'), 'eventTime': NOW.isoformat(), 'eventID': kw.pop('eid', 'e1')}
    e.update(kw)
    return e


def rules(e, c=None):
    return {(r, s) for r, s, _ in a.classify(e, c or ctx())}


def test_classify_high_risk_events():
    assert ('ROOT_USAGE', None) in rules(ev('CreateAccessKey', ident={'type': 'Root', 'arn': 'arn:aws:iam::1:root'}))
    assert ('ROOT_LOGIN_NO_MFA', None) in rules(ev('ConsoleLogin', ident={'type': 'Root'}, responseElements={'ConsoleLogin': 'Success'},
                                                   additionalEventData={'MFAUsed': 'No'}))
    assert ('LOGGING_TAMPER', None) in rules(ev('StopLogging', {'name': 'main'}))
    assert ('LOGGING_TAMPER', 'LOW') in rules(ev('DeleteLogGroup', {'logGroupName': '/aws/lambda/x'}))
    assert not rules(ev('UpdateDetector', {'detectorId': 'd', 'findingPublishingFrequency': 'SIX_HOURS'}))
    assert ('ADMIN_GRANT', None) in rules(ev('AttachUserPolicy', {'userName': 'x', 'policyArn': 'arn:aws:iam::aws:policy/AdministratorAccess'}))
    assert ('TRUST_CHANGE', 'CRITICAL') in rules(ev('UpdateAssumeRolePolicy', {'roleName': 'r', 'policyDocument':
        json.dumps({'Statement': [{'Principal': {'AWS': '*'}}]})}))
    assert ('TRUST_CHANGE', 'HIGH') in rules(ev('CreateRole', {'assumeRolePolicyDocument': '{"Principal":{"AWS":"arn:aws:iam::999999999999:root"}}'}))
    assert ('NEW_CREDENTIAL', 'HIGH') in rules(ev('CreateAccessKey', {'userName': 'alice'}))
    assert ('PUBLIC_EXPOSURE', 'CRITICAL') in rules(ev('PutBucketPolicy', {'bucketName': 'b', 'bucketPolicy':
        {'Statement': [{'Principal': '*', 'Action': 's3:GetObject'}]}}))
    assert ('PUBLIC_EXPOSURE', 'CRITICAL') in rules(ev('ModifySnapshotAttribute', {'snapshotId': 's', 'createVolumePermission':
        {'add': {'items': [{'group': 'all'}]}}}))
    assert ('OPEN_INGRESS', 'HIGH') in rules(ev('AuthorizeSecurityGroupIngress', {'groupId': 'sg-1', 'ipPermissions': {'items': [
        {'ipProtocol': 'tcp', 'fromPort': 22, 'toPort': 22, 'ipRanges': {'items': [{'cidrIp': '0.0.0.0/0'}]}}]}}))
    assert not rules(ev('AuthorizeSecurityGroupIngress', {'ipPermissions': {'items': [
        {'ipProtocol': 'tcp', 'fromPort': 443, 'toPort': 443, 'ipRanges': {'items': [{'cidrIp': '0.0.0.0/0'}]}}]}}))
    assert ('CRYPTO_MINING', None) in rules(ev('RunInstances', {'instanceType': 'p4d.24xlarge', 'maxCount': 8}))
    assert ('DESTRUCTIVE', 'CRITICAL') in rules(ev('DeleteDBInstance', {'dBInstanceIdentifier': 'db', 'skipFinalSnapshot': True}))
    assert ('OFFENSIVE_TOOL', None) in rules(ev('ListUsers', userAgent='aws-cli/2 kali-linux'))
    assert ('GD_SUPPRESSION', None) in rules(ev('CreateFilter', {'detectorId': 'd'}, source='guardduty.amazonaws.com'))


def test_analyze_failed_and_service_events_are_downgraded_and_ignored():
    c = ctx(ignore=['terraform'])
    found, _ = a.analyze_events([ev('StopLogging', {'name': 't'}, errorCode='AccessDenied'),
                                 ev('AttachRolePolicy', {'roleName': 'r'}, ident={'type': 'AssumedRole', 'arn': 'arn:aws:sts::1:assumed-role/terraform/x'})],
                                'us-east-1', c)
    assert len(found) == 1 and found[0]['severity'] == 'HIGH' and found[0]['detail'].startswith('ATTEMPT FAILED')


def test_analyze_behavioural_aggregates():
    login = lambda r, i: ev('ConsoleLogin', ip='5.5.5.5', eid=f'l{i}', source='signin.amazonaws.com',
                            responseElements={'ConsoleLogin': r}, additionalEventData={'MFAUsed': 'Yes'})
    events = [login('Failure', i) for i in range(4)] + [login('Success', 9)]
    events += [ev(f'List{i}', ip='9.9.9.9', errorCode='AccessDenied', eid=f'd{i}') for i in range(12)]
    events += [ev('GetUser', ip=f'1.2.3.{i}') for i in range(4)]
    events += [ev('GetSecretValue', {'secretId': f's{i}'}, source='secretsmanager.amazonaws.com') for i in range(3)]
    found, stats = a.analyze_events(events, 'us-east-1', ctx(trusted=['10.0.0.0/8']))
    got = {f['rule']: f for f in found}
    assert stats['scanned'] == len(events)
    assert {'BRUTE_FORCE', 'LOGIN_AFTER_FAILURES', 'PERMISSION_PROBING', 'KEY_MANY_IPS', 'SECRETS_HARVEST', 'UNTRUSTED_IP'} <= set(got)
    assert got['PERMISSION_PROBING']['severity'] == 'HIGH'
    assert 'lookup-events' in got['KEY_MANY_IPS']['pivot']
    assert any(g['title'] == a.RULES['LOGIN_AFTER_FAILURES'][2] for g in a.inspect_next(found))


def test_guardduty_enrichment_and_suppression():
    from botocore.stub import Stubber, ANY
    import boto3
    gd = boto3.client('guardduty', region_name='us-east-1', aws_access_key_id='x', aws_secret_access_key='y')
    st = Stubber(gd)
    st.add_response('list_detectors', {'DetectorIds': ['d1']})
    st.add_response('get_detector', {'Status': 'ENABLED', 'ServiceRole': 'r', 'Features': [{'Name': 'S3_DATA_EVENTS', 'Status': 'DISABLED'}]})
    st.add_response('list_filters', {'FilterNames': ['hide']})
    st.add_response('get_filter', {'Name': 'hide', 'Action': 'ARCHIVE', 'FindingCriteria': {'Criterion': {'type': {'Eq': ['x']}}}})
    st.add_response('list_ip_sets', {'IpSetIds': []})
    st.add_response('list_findings', {'FindingIds': ['f1']}, {'DetectorId': 'd1', 'FindingCriteria': ANY})
    st.add_response('get_findings', {'Findings': [{
        'AccountId': '1', 'Arn': 'a', 'CreatedAt': 'c', 'Id': 'f1', 'Region': 'us-east-1', 'SchemaVersion': '2',
        'Type': 'CryptoCurrency:EC2/BitcoinTool.B!DNS', 'UpdatedAt': NOW.isoformat(), 'Severity': 8.0, 'Title': 'Miner',
        'Resource': {'ResourceType': 'Instance', 'InstanceDetails': {'InstanceId': 'i-123'}},
        'Service': {'Count': 7, 'Action': {'NetworkConnectionAction': {'RemoteIpDetails': {
            'IpAddressV4': '6.6.6.6', 'Country': {'CountryName': 'X'}}}}}}]})
    st.activate()
    session = SimpleNamespace(client=lambda *a_, **k: gd)
    out = a.audit_guardduty(session, 'us-east-1', ctx())
    f = out['findings'][0]
    assert out['status'] == 'OK' and f['severity'] == 'HIGH' and f['principal'] == 'i-123' and f['count'] == 7
    assert f['source_ip'].startswith('6.6.6.6 (X') and 'get-findings' in f['pivot']
    assert {p['rule'] for p in out['posture']} == {'GD_FEATURE_OFF', 'GD_SUPPRESSION'}


def test_end_to_end_report(tmp_path, monkeypatch):
    moto = pytest.importorskip('moto')
    monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'testing')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'testing')
    monkeypatch.setenv('AWS_DEFAULT_REGION', 'us-east-1')
    monkeypatch.setattr(a, 'lookup', lambda *a_, **k: iter([ev('StopLogging', {'name': 'main'})]))
    monkeypatch.setattr(a.time, 'sleep', lambda s: None)
    out = tmp_path / 'r.html'
    with moto.mock_aws():
        code = a.main(['--regions', 'us-east-1', '--hours', '6', '--output', str(out)])
    html, data = out.read_text(), json.loads(out.with_suffix('.json').read_text())
    assert code == 1 and data['status'] == 'REVIEW_REQUIRED'
    assert 'Inspect next' in html and 'StopLogging' in html and '<script>alert' not in html
    assert any(p['rule'] == 'GD_DISABLED' for p in data['posture'])
