#!/usr/bin/env python3
"""Read-only DEEP AWS security audit: GuardDuty + CloudTrail + CloudWatch Logs (+ IAM / logging posture).

Hunts for suspicious activity (defense evasion, privilege escalation, persistence, credential abuse,
public exposure, crypto-mining, brute force, port scans, C2, exfiltration) and writes an HTML report
with a prioritised "Inspect next" list and ready-to-run pivot commands, plus a JSON evidence file.

Examples:
  python aws_deep_security_audit.py --regions us-east-1 us-west-2
  python aws_deep_security_audit.py --profile prod --regions us-east-1 --hours 72 --full --sweep-all-regions
  python aws_deep_security_audit.py --regions us-east-1 --start 2026-12-28T08:00 --end 2026-12-28T14:00 \\
      --log-groups "/aws/lambda/api-*" /ecs/api-staging --trusted-cidrs 203.0.113.0/24 \\
      --ignore-principal "role/terraform-ci"

Permissions (read-only): AWS managed ReadOnlyAccess, or SecurityAudit + logs:StartQuery,
logs:GetQueryResults, logs:StopQuery. Nothing in the account is modified (the IAM credential
report is generated, which is harmless).
"""
import argparse
import csv
import io
import ipaddress
import json
import re
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatch
from html import escape
from pathlib import Path
from urllib.parse import unquote

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

BOTO_CFG = Config(retries={'max_attempts': 10, 'mode': 'adaptive'}, connect_timeout=10, read_timeout=70)
SEVS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
SEV_ORDER = {s: i for i, s in enumerate(SEVS)}
SEV_WEIGHT = {'CRITICAL': 25, 'HIGH': 10, 'MEDIUM': 4, 'LOW': 1, 'INFO': 0}

# rule -> (default severity, tactic, title, what to do)
RULES = {
    'ROOT_USAGE': ('CRITICAL', 'Privilege', 'Root account used',
                   'Confirm with the account owner; root is break-glass only. Rotate root password, verify MFA, remove root access keys.'),
    'ROOT_LOGIN_NO_MFA': ('CRITICAL', 'Initial access', 'Root console login without MFA',
                          'Enable MFA on root now and review every action taken in that session.'),
    'LOGGING_TAMPER': ('CRITICAL', 'Defense evasion', 'Security logging / monitoring changed or disabled',
                       'Verify a change ticket; re-enable logging and review everything else this principal did.'),
    'GD_SUPPRESSION': ('HIGH', 'Defense evasion', 'GuardDuty suppression rule / trusted IP list',
                       'Attackers add auto-archive filters or trusted IPs to hide findings. Review each filter/IP set.'),
    'ADMIN_GRANT': ('CRITICAL', 'Privilege escalation', 'Administrator / wildcard permissions granted',
                    'Confirm approval; detach if unexpected and investigate the grantee\'s activity.'),
    'POLICY_CHANGE': ('HIGH', 'Privilege escalation', 'IAM permission change',
                      'Diff against IaC; inline policies and new policy versions are common escalation paths.'),
    'TRUST_CHANGE': ('HIGH', 'Persistence', 'Role trust / identity provider changed',
                     'Look for external account IDs or "*" principals in the trust policy.'),
    'NEW_CREDENTIAL': ('HIGH', 'Persistence', 'New IAM user / access key / password / SSH key',
                       'Verify the requester; new long-term keys are a classic persistence technique.'),
    'MFA_TAMPER': ('HIGH', 'Defense evasion', 'MFA device deactivated or deleted',
                   'Confirm with the user, re-enrol MFA and review subsequent logins.'),
    'PUBLIC_EXPOSURE': ('HIGH', 'Exfiltration', 'Resource made public / shared externally',
                        'Check bucket policy/ACL, snapshot/AMI sharing and Block Public Access; revert if unintended.'),
    'OPEN_INGRESS': ('HIGH', 'Initial access', 'Security group opened to the internet',
                     'Restrict the CIDR; 0.0.0.0/0 on admin/database ports is a frequent entry point.'),
    'DESTRUCTIVE': ('HIGH', 'Impact', 'Destructive / ransomware-style change',
                    'Confirm intent; check backups, versioning and KMS key state.'),
    'CRYPTO_MINING': ('HIGH', 'Impact', 'Possible crypto-mining / resource hijacking',
                      'Check instance type, AMI, user-data and launcher; terminate and rotate creds if unauthorised.'),
    'UNUSED_REGION': ('HIGH', 'Defense evasion', 'Activity in a region you do not normally use',
                      'Attackers hide resources in unused regions. Review, and consider an SCP region-deny.'),
    'BRUTE_FORCE': ('HIGH', 'Credential access', 'Repeated failed console logins',
                    'Check source IPs; reset the password and enforce MFA.'),
    'LOGIN_AFTER_FAILURES': ('HIGH', 'Initial access', 'Successful login after failures from same IP',
                             'Possible successful password guessing; confirm with the user and rotate credentials.'),
    'LOGIN_NO_MFA': ('MEDIUM', 'Initial access', 'Console login without MFA',
                     'Enforce MFA (aws:MultiFactorAuthPresent condition) for console users.'),
    'LOGIN_FAILED': ('LOW', 'Credential access', 'Failed console login',
                     'Isolated failures are usually typos; correlate with the source IP.'),
    'UNTRUSTED_IP': ('MEDIUM', 'Initial access', 'Sensitive action from IP outside trusted ranges',
                     'Confirm the IP is VPN/office/CI; otherwise treat the credentials as compromised.'),
    'OFFENSIVE_TOOL': ('HIGH', 'Discovery', 'Offensive tooling user agent (Kali/Pacu/...)',
                       'Indicates hands-on-keyboard attacker or pentest. Confirm a pentest was scheduled.'),
    'PERMISSION_PROBING': ('MEDIUM', 'Discovery', 'Many AccessDenied errors (permission probing)',
                           'Stolen keys are often used to enumerate permissions. Check principal and source IPs.'),
    'KEY_MANY_IPS': ('MEDIUM', 'Credential access', 'Long-term access key used from many IPs',
                     'Possible leaked key. Check the IPs; rotate the key if any are unknown.'),
    'SECRETS_HARVEST': ('MEDIUM', 'Credential access', 'Secrets / passwords read in bulk',
                        'Confirm the principal is an application that needs these secrets.'),
    'FEDERATION_TOKEN': ('MEDIUM', 'Persistence', 'GetFederationToken by IAM user',
                         'Federation tokens survive access-key deletion; confirm usage.'),
    'CODE_CHANGE': ('LOW', 'Execution', 'Lambda / SSM / user-data change',
                    'Usually deployments; review if not from your CI pipeline.'),
    'GUARDDUTY': (None, 'Threat detection', 'GuardDuty finding',
                  'Follow the GuardDuty remediation guidance for this finding type.'),
    'GD_DISABLED': ('HIGH', 'Posture', 'GuardDuty not enabled', 'Enable GuardDuty in every region, including unused ones.'),
    'GD_FEATURE_OFF': ('LOW', 'Posture', 'GuardDuty protection plan disabled', 'Enable the protection plans you need.'),
    'TRAIL_GAP': ('HIGH', 'Posture', 'CloudTrail coverage gap',
                  'Keep a logging multi-region trail with log validation and CloudWatch Logs delivery.'),
    'NO_FLOW_LOGS': ('MEDIUM', 'Posture', 'VPC without flow logs', 'Enable VPC Flow Logs to detect scanning, C2 and exfiltration.'),
    'CIS_ALARM_GAP': ('LOW', 'Posture', 'Missing CIS CloudTrail metric filters', 'Create the CIS metric filters + alarms.'),
    'IAM_POSTURE': ('MEDIUM', 'Posture', 'IAM credential hygiene', 'Enable MFA; rotate or remove old/unused access keys.'),
    'FLOW_SENSITIVE_PORT': ('HIGH', 'Initial access', 'Internet traffic ACCEPTED on admin/database port',
                            'Close the port; check the target host for compromise.'),
    'FLOW_C2_PORT': ('HIGH', 'Command and control', 'Outbound connections to mining / C2-style port',
                     'Inspect the source instance for miners/backdoors (xmrig, unknown processes, cron).'),
    'FLOW_EGRESS': ('MEDIUM', 'Exfiltration', 'Large outbound transfer to a public IP',
                    'Confirm the destination (backup, CDN, partner?); otherwise possible exfiltration.'),
    'FLOW_SCAN_INTERNAL': ('HIGH', 'Lateral movement', 'Internal host scanning many ports',
                           'An internal IP probing many ports suggests a compromised host: isolate and investigate.'),
    'FLOW_SCAN_EXTERNAL': ('LOW', 'Reconnaissance', 'Internet port scanning (rejected)',
                           'Usually background noise; matters if the same IP also has ACCEPTED traffic.'),
    'S3_MASS_ACCESS': ('HIGH', 'Exfiltration', 'Mass S3 object download / deletion',
                       'Mass GetObject = possible exfiltration; mass Delete = possible ransomware.'),
    'APP_ATTACK_PATTERN': ('MEDIUM', 'Initial access', 'Attack payload in application logs',
                           'Check WAF / input validation and whether the requests succeeded (HTTP 2xx).'),
}

LOGGING_TAMPER = {
    'StopLogging', 'DeleteTrail', 'UpdateTrail', 'PutEventSelectors', 'DeleteDetector', 'UpdateDetector',
    'DisassociateFromMasterAccount', 'DisassociateFromAdministratorAccount', 'DeleteMembers',
    'StopMonitoringMembers', 'DeleteFlowLogs', 'DeleteLogGroup', 'DeleteLogStream', 'DeleteSubscriptionFilter',
    'DeleteMetricFilter', 'DeleteAlarms', 'DisableAlarmActions', 'DeleteConfigRule', 'StopConfigurationRecorder',
    'DeleteConfigurationRecorder', 'DeleteDeliveryChannel', 'DisableSecurityHub', 'BatchDisableStandards',
    'LeaveOrganization', 'DeleteWebACL', 'DisassociateWebACL', 'DeleteAnalyzer',
}
TAMPER_SEV = {'UpdateTrail': 'HIGH', 'PutEventSelectors': 'HIGH', 'DeleteAlarms': 'MEDIUM', 'DisableAlarmActions': 'MEDIUM',
              'DeleteMetricFilter': 'HIGH', 'DeleteSubscriptionFilter': 'MEDIUM', 'DeleteWebACL': 'HIGH',
              'DisassociateWebACL': 'HIGH', 'DeleteConfigRule': 'MEDIUM', 'DeleteMembers': 'HIGH'}
GD_SUPPRESSION = {'CreateFilter', 'UpdateFilter', 'CreateIPSet', 'UpdateIPSet', 'DeleteThreatIntelSet', 'UpdateThreatIntelSet'}
POLICY_CHANGE = {'AttachUserPolicy', 'AttachRolePolicy', 'AttachGroupPolicy', 'PutUserPolicy', 'PutRolePolicy',
                 'PutGroupPolicy', 'CreatePolicyVersion', 'SetDefaultPolicyVersion', 'AddUserToGroup',
                 'DeleteRolePermissionsBoundary', 'DeleteUserPermissionsBoundary'}
TRUST_CHANGE = {'UpdateAssumeRolePolicy', 'CreateRole', 'CreateOpenIDConnectProvider', 'CreateSAMLProvider',
                'UpdateSAMLProvider', 'AddClientIDToOpenIDConnectProvider', 'UpdateOpenIDConnectProviderThumbprint'}
NEW_CREDENTIAL = {'CreateUser', 'CreateAccessKey', 'CreateLoginProfile', 'UpdateLoginProfile',
                  'CreateServiceSpecificCredential', 'UploadSSHPublicKey', 'UploadSigningCertificate',
                  'CreateKeyPair', 'ImportKeyPair'}
NEWCRED_SEV = {'CreateKeyPair': 'MEDIUM', 'ImportKeyPair': 'MEDIUM', 'CreateServiceSpecificCredential': 'MEDIUM'}
MFA_TAMPER = {'DeactivateMFADevice', 'DeleteVirtualMFADevice'}
DESTRUCT = {'ScheduleKeyDeletion': 'HIGH', 'DisableKey': 'HIGH', 'DeleteBucket': 'MEDIUM', 'DeleteDBInstance': 'HIGH',
            'DeleteDBCluster': 'HIGH', 'DeleteBackupVault': 'HIGH', 'DeleteRecoveryPoint': 'HIGH',
            'DeleteBackupPlan': 'MEDIUM', 'DeleteDBSnapshot': 'MEDIUM', 'DeleteDBClusterSnapshot': 'MEDIUM',
            'DeleteFileSystem': 'HIGH'}
EXPOSURE = {'PutBucketPolicy', 'PutBucketAcl', 'DeleteBucketPublicAccessBlock', 'DeleteAccountPublicAccessBlock',
            'PutBucketPublicAccessBlock', 'PutAccountPublicAccessBlock', 'ModifySnapshotAttribute',
            'ModifyImageAttribute', 'ModifyDBSnapshotAttribute', 'ModifyDBClusterSnapshotAttribute',
            'PutBucketReplication', 'AddPermission20150331v2', 'PutKeyPolicy', 'DisableEbsEncryptionByDefault'}
COMPUTE = {'RunInstances', 'RequestSpotInstances', 'CreateFleet', 'RequestSpotFleet'}
OTHER = {'ConsoleLogin', 'AuthorizeSecurityGroupIngress', 'ModifySecurityGroupRules', 'PutBucketVersioning',
         'TerminateInstances', 'DeleteSnapshot', 'CreateFunction20150331', 'UpdateFunctionCode20150331v2',
         'UpdateFunctionConfiguration20150331v2', 'SendCommand', 'ModifyInstanceAttribute', 'GetFederationToken',
         'GetPasswordData', 'GetSecretValue'}
FOCUS_EVENTS = sorted(LOGGING_TAMPER | GD_SUPPRESSION | POLICY_CHANGE | TRUST_CHANGE | NEW_CREDENTIAL | MFA_TAMPER
                      | set(DESTRUCT) | EXPOSURE | COMPUTE | OTHER)
SWEEP_EVENTS = ['RunInstances', 'RequestSpotInstances', 'CreateFleet', 'RequestSpotFleet', 'ImportKeyPair',
                'CreateKeyPair', 'AuthorizeSecurityGroupIngress', 'CreateFunction20150331', 'CreateStack']

SENSITIVE_PORTS = {22: 'SSH', 23: 'Telnet', 445: 'SMB', 1433: 'MSSQL', 1521: 'Oracle', 2375: 'Docker API',
                   2379: 'etcd', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5601: 'Kibana', 5900: 'VNC',
                   6379: 'Redis', 9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'MongoDB'}
C2_PORTS = [1337, 3333, 4444, 5555, 6666, 6667, 7777, 8333, 9999, 14433, 14444, 45560, 45700]
HEAVY_RE = re.compile(r'^(p[2-6]|g[3-6]|gr6|inf[12]|trn[12]|dl[12]|x[12]|u-|vt1|f[12]|hpc)|'
                      r'\.(metal|(1[6-9]|[2-9]\d|\d{3})xlarge)$', re.I)
OFFENSIVE_UA = re.compile(r'kali|parrot|pentoo|blackarch|pacu|cloudfox|cloudgoat|nmap|sqlmap|metasploit|nuclei|'
                          r'trufflehog|stratus-red-team|cloudsploit-attack', re.I)
ADMIN_RE = re.compile(r'policy/(AdministratorAccess|IAMFullAccess)\b|"Action"\s*:\s*(\[\s*)?"(\*|iam:\*)"', re.I)
PUBLIC_PRINCIPAL_RE = re.compile(r'"Principal"\s*:\s*("\*"|\{\s*"AWS"\s*:\s*(\[\s*)?"\*")')
LAMBDA_SUFFIX = re.compile(r'\d{8}(v\d+)?$')
DENIED_RE = re.compile(r'AccessDenied|Unauthorized|Forbidden', re.I)
APP_PATTERNS = {
    'SQL injection': (r"union\s+(all\s+)?select|'\s*or\s+'?1'?\s*=\s*'?1|information_schema|sleep\(\d+\)", 'MEDIUM'),
    'Path traversal / LFI': (r'\.\./\.\./|/etc/passwd|/proc/self/environ', 'MEDIUM'),
    'XSS': (r'<script|javascript:|onerror\s*=', 'LOW'),
    'Log4Shell / JNDI': (r'\$\{jndi:', 'HIGH'),
    'Cloud metadata SSRF': (r'169\.254\.169\.254|metadata\.google\.internal', 'HIGH'),
    'Command injection / reverse shell': (r'/bin/(ba)?sh\s+-i|bash\s+-i|nc\s+-e|cmd\.exe|powershell\s+-e|wget\s+http|curl\s+http', 'HIGH'),
    'Crypto miner': (r'xmrig|stratum\+tcp|cryptonight|minerd', 'HIGH'),
    'Encoded payload': (r'base64\s+-d|eval\(base64', 'MEDIUM'),
}
CIS_FILTERS = {
    'Unauthorized API calls': r'UnauthorizedOperation|AccessDenied',
    'Console sign-in without MFA': r'MFAUsed',
    'Root account usage': r'Root',
    'IAM policy changes': r'PutUserPolicy|AttachRolePolicy|DeleteGroupPolicy',
    'CloudTrail config changes': r'StopLogging|DeleteTrail',
    'Console auth failures': r'Failed authentication|ConsoleLogin',
    'KMS key disable/deletion': r'DisableKey|ScheduleKeyDeletion',
    'S3 bucket policy changes': r'PutBucketPolicy',
    'AWS Config changes': r'StopConfigurationRecorder',
    'Security group changes': r'AuthorizeSecurityGroupIngress',
    'NACL changes': r'CreateNetworkAcl',
    'Network gateway changes': r'CreateCustomerGateway|AttachInternetGateway',
    'Route table changes': r'CreateRoute',
    'VPC changes': r'CreateVpc',
}


# ------------------------------------------------------------------ helpers
class Ctx:
    """Run-wide settings shared by all checks."""

    def __init__(self, args, account, start, end):
        self.account, self.start, self.end = account, start, end
        self.profile = args.profile
        self.trusted = [ipaddress.ip_network(c, strict=False) for c in args.trusted_cidrs]
        self.ignore = re.compile('|'.join(args.ignore_principal), re.I) if args.ignore_principal else None
        self.full = args.full
        self.per_name_cap = args.max_events_per_name
        self.max_events = args.max_events
        self.denied_threshold = args.denied_threshold
        self.key_ip_threshold = args.key_ip_threshold
        self.secrets_threshold = args.secrets_threshold
        self.failed_login_threshold = args.failed_login_threshold
        self.egress_bytes = int(args.egress_gb * 1e9)
        self.scan_ports = args.scan_ports
        self.s3_get_threshold, self.s3_delete_threshold = args.s3_get_threshold, args.s3_delete_threshold
        self.gd_min_severity = args.gd_min_severity
        self.include_archived = args.include_archived
        self.query_timeout = args.query_timeout
        self.log_groups = args.log_groups
        self.auto_log_groups = args.auto_log_groups
        self.skip_logs = args.skip_logs


def utc(v):
    if isinstance(v, datetime):
        return v.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M:%SZ')
    return str(v or '')


def to_dt(v):
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    try:
        d = datetime.fromisoformat(str(v).replace('Z', '+00:00'))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def iso(v):
    return utc(v).replace(' ', 'T')


def lower(sev):
    return SEVS[min(SEV_ORDER[sev] + 1, len(SEVS) - 1)]


def public_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def in_trusted(ip, nets):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(addr in n for n in nets)


def client(session, service, region):
    return session.client(service, region_name=region, config=BOTO_CFG)


def explain(exc):
    if isinstance(exc, ClientError):
        err = exc.response.get('Error', {})
        code, msg = err.get('Code', ''), err.get('Message', '')
        hint = ''
        if 'AccessDenied' in code or 'Unauthorized' in code:
            hint = ' (needs ReadOnlyAccess or SecurityAudit)'
        elif code in ('ExpiredToken', 'ExpiredTokenException', 'UnrecognizedClientException', 'InvalidClientTokenId'):
            hint = ' (credentials invalid/expired: run "aws sso login" or refresh keys)'
        return f'{code}: {msg}{hint}'
    return f'{type(exc).__name__}: {exc}'


def flat(obj):
    """All keys and string values of a nested dict, URL-decoded, for regex matching of policy documents."""
    parts = []

    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                parts.append(str(k))
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
        elif o is not None:
            parts.append(unquote(str(o)))
    walk(obj)
    return '\n'.join(parts)


def target_of(rp):
    keys = ('userName', 'roleName', 'groupName', 'policyArn', 'policyName', 'name', 'trailName', 'detectorId',
            'logGroupName', 'bucketName', 'keyId', 'snapshotId', 'imageId', 'dBSnapshotIdentifier',
            'dBInstanceIdentifier', 'groupId', 'functionName', 'instanceId', 'keyName', 'filterName',
            'backupVaultName', 'fileSystemId', 'webACLId', 'configRuleName')
    found = [f'{k}={rp[k]}' for k in keys if isinstance(rp, dict) and rp.get(k)]
    return ' '.join(found[:2])


def principal_of(ident):
    if ident.get('type') == 'Root':
        return 'ROOT ' + (ident.get('arn') or '')
    return (ident.get('arn') or ident.get('userName') or ident.get('principalId')
            or ident.get('invokedBy') or 'unknown')


def finding(rule, *, region, source, detail, severity=None, principal='', ip='', event='', when=None,
            event_id='', count=1, pivot='', ref='', extra=None):
    sev, tactic, title, rec = RULES[rule]
    w = to_dt(when)
    return {'rule': rule, 'severity': severity or sev or 'MEDIUM', 'tactic': tactic, 'title': title,
            'recommendation': rec, 'region': region, 'source': source, 'principal': principal or '',
            'source_ip': ip or '', 'event': event or '', 'detail': detail, 'first_seen': w, 'last_seen': w,
            'count': count, 'event_ids': [event_id] if event_id else [], 'pivot': pivot, 'ref': ref,
            'extra': extra or {}}


def aggregate(items):
    out = {}
    for f in items:
        k = (f['rule'], f['region'], f['principal'], f['event'], f['source_ip'], f['detail'], f['source'])
        a = out.get(k)
        if a is None:
            out[k] = dict(f, event_ids=list(f['event_ids']))
            continue
        a['count'] += f['count']
        if SEV_ORDER[f['severity']] < SEV_ORDER[a['severity']]:
            a['severity'] = f['severity']
        if f['first_seen'] and (not a['first_seen'] or f['first_seen'] < a['first_seen']):
            a['first_seen'] = f['first_seen']
        if f['last_seen'] and (not a['last_seen'] or f['last_seen'] > a['last_seen']):
            a['last_seen'] = f['last_seen']
        a['event_ids'] += f['event_ids'][:max(0, 5 - len(a['event_ids']))]
    return list(out.values())


def ct_pivot(region, ident, event_id, ctx):
    prof = f' --profile {ctx.profile}' if ctx.profile else ''
    window = f' --start-time {iso(ctx.start)} --end-time {iso(ctx.end)}'
    if ident.get('accessKeyId'):
        attr = f'AttributeKey=AccessKeyId,AttributeValue={ident["accessKeyId"]}'
    elif ident.get('userName'):
        attr = f'AttributeKey=Username,AttributeValue={ident["userName"]}'
    elif event_id:
        attr, window = f'AttributeKey=EventId,AttributeValue={event_id}', ''
    else:
        return ''
    return f'aws cloudtrail lookup-events --region {region}{prof}{window} --lookup-attributes {attr} --max-results 50'


def open_ingress(rp):
    """(protocol, from, to) tuples for every rule in the request that is open to 0.0.0.0/0 or ::/0."""
    hits = []

    def walk(o, ports):
        if isinstance(o, dict):
            p = (o.get('ipProtocol', o.get('IpProtocol', ports[0])), o.get('fromPort', o.get('FromPort', ports[1])),
                 o.get('toPort', o.get('ToPort', ports[2])))
            cidr = o.get('cidrIp') or o.get('CidrIpv4') or o.get('cidrIpv6') or o.get('CidrIpv6')
            if cidr in ('0.0.0.0/0', '::/0'):
                hits.append(p)
            for v in o.values():
                walk(v, p)
        elif isinstance(o, list):
            for v in o:
                walk(v, ports)
    walk(rp, (None, None, None))
    return list(dict.fromkeys(hits))


def port_risk(proto, lo, hi):
    if str(proto) in ('-1', 'all') or (lo in (None, -1, '-1') and hi in (None, -1, '-1')):
        return 'HIGH', 'ALL ports'
    try:
        lo, hi = int(lo), int(hi if hi not in (None, '') else lo)
    except (TypeError, ValueError):
        return 'MEDIUM', f'ports {lo}-{hi}'
    hit = [f'{p}/{n}' for p, n in SENSITIVE_PORTS.items() if lo <= p <= hi]
    if hit:
        return 'HIGH', ', '.join(hit[:5]) + ('' if lo == hi else f' (range {lo}-{hi})')
    if {lo, hi} <= {80, 443}:
        return None, ''
    return 'MEDIUM', f'port {lo}' if lo == hi else f'ports {lo}-{hi}'


def launch_count(rpj):
    nums = [int(n) for n in re.findall(r'"(?:maxCount|instanceCount|TotalTargetCapacity|targetCapacity)": "?(\d+)', rpj)]
    return max(nums) if nums else 1


# ------------------------------------------------------------------ CloudTrail rules
def classify(ev, ctx):
    """Return [(rule, severity or None, detail)] for one CloudTrail event."""
    name = ev.get('eventName') or ''
    src = ev.get('eventSource') or ''
    ident = ev.get('userIdentity') or {}
    rp = ev.get('requestParameters') if isinstance(ev.get('requestParameters'), dict) else {}
    resp = ev.get('responseElements') if isinstance(ev.get('responseElements'), dict) else {}
    extra = ev.get('additionalEventData') if isinstance(ev.get('additionalEventData'), dict) else {}
    rpj = json.dumps(rp, default=str)
    text = flat(rp) + '\n' + rpj  # policies arrive either as JSON strings or as dicts
    base = LAMBDA_SUFFIX.sub('', name)
    tgt = target_of(rp)
    out = []

    def add(rule, detail, sev=None):
        out.append((rule, sev, detail.strip()))

    login = resp.get('ConsoleLogin') if name == 'ConsoleLogin' else None
    if ident.get('type') == 'Root' and not ident.get('invokedBy'):
        if login == 'Success' and extra.get('MFAUsed') == 'No':
            add('ROOT_LOGIN_NO_MFA', 'Root signed in to the console without MFA')
        elif login == 'Failure':
            add('LOGIN_FAILED', 'Root console login FAILED', 'HIGH')
        else:
            add('ROOT_USAGE', f'Root called {name} {tgt}')
    elif name == 'ConsoleLogin':
        if login == 'Failure':
            add('LOGIN_FAILED', f"Console login failed {ev.get('errorMessage') or ''}")
        elif login == 'Success' and ident.get('type') == 'IAMUser' and extra.get('MFAUsed') == 'No':
            add('LOGIN_NO_MFA', 'IAM user console login without MFA')

    if base in LOGGING_TAMPER:
        if base == 'UpdateDetector' and not re.search(r'"enable": false|"DISABLED"', rpj):
            pass
        elif base in ('DeleteLogGroup', 'DeleteLogStream') and not re.search(
                r'cloudtrail|flow|vpc|security|guardduty|audit|waf', text, re.I):
            add('LOGGING_TAMPER', f'{name} {tgt}', 'LOW')
        else:
            add('LOGGING_TAMPER', f'{name} {tgt}', TAMPER_SEV.get(base))
    if src.startswith('guardduty') and name in GD_SUPPRESSION:
        add('GD_SUPPRESSION', f'{name} {tgt}')
    if name in POLICY_CHANGE:
        if ADMIN_RE.search(text):
            add('ADMIN_GRANT', f'{name} {tgt}: administrator / wildcard permissions')
        elif name == 'AddUserToGroup':
            add('POLICY_CHANGE', f'{name} {tgt}', 'HIGH' if re.search('admin', text, re.I) else 'MEDIUM')
        else:
            add('POLICY_CHANGE', f'{name} {tgt}')
    if name in TRUST_CHANGE:
        ext = sorted(set(re.findall(r'(?<!\d)(\d{12})(?!\d)', text)) - {ctx.account})
        if re.search(r'"(AWS|Principal)"\s*:\s*(\[\s*)?"\*"', text):
            add('TRUST_CHANGE', f'{name} {tgt}: trust allows ANY principal (*)', 'CRITICAL')
        elif ext:
            add('TRUST_CHANGE', f'{name} {tgt}: trusts external account(s) {", ".join(ext[:5])}', 'HIGH')
        elif name != 'CreateRole':
            add('TRUST_CHANGE', f'{name} {tgt}', 'MEDIUM')
    if name in NEW_CREDENTIAL:
        target, caller = rp.get('userName') or '', ident.get('userName') or ''
        sev, detail = NEWCRED_SEV.get(name), f'{name} {tgt}'
        if target and caller and target != caller and name in ('CreateAccessKey', 'CreateLoginProfile', 'UpdateLoginProfile'):
            sev, detail = 'HIGH', detail + f' (by {caller} for ANOTHER user)'
        add('NEW_CREDENTIAL', detail, sev)
    if name in MFA_TAMPER:
        add('MFA_TAMPER', f'{name} {tgt}')

    bucket = rp.get('bucketName', '')
    if name == 'PutBucketPolicy':
        if PUBLIC_PRINCIPAL_RE.search(text) and not re.search(r'\bCondition\b', text):
            add('PUBLIC_EXPOSURE', f'Bucket {bucket} policy grants Principal "*" (public)', 'CRITICAL')
        else:
            ext = sorted(set(re.findall(r'(?<!\d)(\d{12})(?!\d)', text)) - {ctx.account})
            add('PUBLIC_EXPOSURE', f'Bucket {bucket} policy changed' + (f'; grants account(s) {", ".join(ext[:5])}' if ext else ''),
                'MEDIUM' if ext else 'LOW')
    elif name == 'PutBucketAcl' and re.search('AllUsers|AuthenticatedUsers', text):
        add('PUBLIC_EXPOSURE', f'Bucket {bucket} ACL grants AllUsers/AuthenticatedUsers')
    elif name in ('DeleteBucketPublicAccessBlock', 'DeleteAccountPublicAccessBlock'):
        add('PUBLIC_EXPOSURE', f'{name} {bucket}: S3 Block Public Access removed')
    elif name in ('PutBucketPublicAccessBlock', 'PutAccountPublicAccessBlock') and re.search(
            r'"(BlockPublicAcls|IgnorePublicAcls|BlockPublicPolicy|RestrictPublicBuckets)": false', rpj):
        add('PUBLIC_EXPOSURE', f'{name} {bucket}: Block Public Access weakened', 'MEDIUM')
    elif name == 'ModifySnapshotAttribute' and 'createVolumePermission' in rpj and '"add"' in rpj:
        if '"group": "all"' in rpj:
            add('PUBLIC_EXPOSURE', f'EBS snapshot {rp.get("snapshotId")} made PUBLIC', 'CRITICAL')
        else:
            add('PUBLIC_EXPOSURE', f'EBS snapshot {rp.get("snapshotId")} shared with: '
                + ', '.join(sorted(set(re.findall(r'\d{12}', rpj)))[:5]), 'MEDIUM')
    elif name == 'ModifyImageAttribute' and 'launchPermission' in rpj and '"group": "all"' in rpj:
        add('PUBLIC_EXPOSURE', f'AMI {rp.get("imageId")} made PUBLIC')
    elif name in ('ModifyDBSnapshotAttribute', 'ModifyDBClusterSnapshotAttribute') and rp.get('valuesToAdd'):
        vals = rp['valuesToAdd']
        add('PUBLIC_EXPOSURE', f'RDS snapshot {tgt} shared with {vals}', 'CRITICAL' if 'all' in vals else 'MEDIUM')
    elif name == 'PutBucketReplication':
        add('PUBLIC_EXPOSURE', f'Replication configured on {bucket} (check destination account)', 'MEDIUM')
    elif base == 'AddPermission' and src.startswith('lambda') and re.search(r'"principal": "\*"', rpj):
        add('PUBLIC_EXPOSURE', f'Lambda {rp.get("functionName")} invokable by ANY principal')
    elif name == 'PutKeyPolicy':
        add('PUBLIC_EXPOSURE', f'KMS key policy changed {tgt}', 'MEDIUM')
    elif name == 'DisableEbsEncryptionByDefault':
        add('PUBLIC_EXPOSURE', 'EBS encryption-by-default disabled', 'MEDIUM')

    if name in ('AuthorizeSecurityGroupIngress', 'ModifySecurityGroupRules'):
        for proto, lo, hi in open_ingress(rp):
            sev, label = port_risk(proto, lo, hi)
            if sev:
                add('OPEN_INGRESS', f'{rp.get("groupId") or tgt or "security group"} open to internet on {label}', sev)

    if name in DESTRUCT:
        sev = DESTRUCT[name]
        if name == 'DeleteDBInstance' and rp.get('skipFinalSnapshot') is True:
            sev, tgt = 'CRITICAL', tgt + ' WITHOUT final snapshot'
        add('DESTRUCTIVE', f'{name} {tgt}', sev)
    if name == 'PutBucketVersioning' and 'Suspended' in text:
        add('DESTRUCTIVE', f'Versioning SUSPENDED on bucket {bucket}')

    if name in COMPUTE and not ev.get('errorCode'):
        heavy = sorted({t for t in re.findall(r'"(?:instanceType|InstanceType)": "([^"]+)"', rpj) if HEAVY_RE.search(t)})
        if heavy:
            add('CRYPTO_MINING', f'{name}: up to {launch_count(rpj)} x {", ".join(heavy)}')

    if base in ('CreateFunction', 'UpdateFunctionCode'):
        add('CODE_CHANGE', f'{base} {rp.get("functionName", "")}')
    elif base == 'UpdateFunctionConfiguration' and 'role' in rp:
        add('CODE_CHANGE', f'Lambda {rp.get("functionName")} execution role changed', 'MEDIUM')
    elif name == 'SendCommand':
        add('CODE_CHANGE', f'SSM Run Command {rp.get("documentName", "")} on {str(rp.get("instanceIds") or rp.get("targets") or "")[:120]}', 'MEDIUM')
    elif name == 'ModifyInstanceAttribute' and 'userData' in rpj:
        add('CODE_CHANGE', f'User data modified on {rp.get("instanceId")} (runs at next boot)', 'HIGH')
    if name == 'GetFederationToken':
        add('FEDERATION_TOKEN', f'GetFederationToken name={rp.get("name", "")}')
    if name == 'GetPasswordData' and not ev.get('errorCode'):
        add('SECRETS_HARVEST', f'Windows administrator password retrieved for {rp.get("instanceId")}')
    if OFFENSIVE_UA.search(ev.get('userAgent') or ''):
        add('OFFENSIVE_TOOL', f'{name} with user agent: {(ev.get("userAgent") or "")[:140]}')
    return out


def analyze_events(events, region, ctx):
    """Apply per-event rules plus behavioural aggregates. Returns (findings, stats)."""
    found, stats = [], Counter()
    logins = []
    denied = defaultdict(lambda: {'n': 0, 'apis': set(), 'ips': Counter(), 'ident': {}})
    key_ips, key_owner = defaultdict(set), {}
    secrets = defaultdict(set)
    bulk = defaultdict(Counter)
    launched = Counter()
    for ev in events:
        stats['scanned'] += 1
        name = ev.get('eventName') or ''
        ident = ev.get('userIdentity') or {}
        who = principal_of(ident)
        ip = ev.get('sourceIPAddress') or ''
        when = to_dt(ev.get('eventTime'))
        eid = ev.get('eventID') or ''
        err = ev.get('errorCode') or ''
        service = (ident.get('type') == 'AWSService' or str(ident.get('invokedBy', '')).endswith('amazonaws.com')
                   or ip.endswith('amazonaws.com'))
        ignored = bool(ctx.ignore and ctx.ignore.search(who))
        if err and DENIED_RE.search(err) and not service and not ignored:
            d = denied[who]
            d['n'] += 1
            d['apis'].add(name)
            d['ips'][ip] += 1
            d['ident'] = ident
        akid = ident.get('accessKeyId') or ''
        if akid.startswith('AKIA') and public_ip(ip) and not ignored:
            key_ips[akid].add(ip)
            key_owner[akid] = who
        if not err and not ignored:
            if name == 'GetSecretValue':
                secrets[who].add(str((ev.get('requestParameters') or {}).get('secretId')))
            elif name in ('TerminateInstances', 'DeleteSnapshot'):
                bulk[who][name] += 1
            elif name in COMPUTE:
                launched[who] += launch_count(json.dumps(ev.get('requestParameters') or {}, default=str))
        if name == 'ConsoleLogin':
            logins.append((when, who, ip, (ev.get('responseElements') or {}).get('ConsoleLogin'), eid, ident))
        pivot = ct_pivot(region, ident, eid, ctx)
        rules = classify(ev, ctx)
        for rule, sev, detail in rules:
            if ignored and not rule.startswith('ROOT'):
                stats['ignored'] += 1
                continue
            sev = sev or RULES[rule][0]
            if service and not rule.startswith('ROOT'):
                sev, detail = lower(sev), detail + f' (invoked by {ident.get("invokedBy") or "AWS service"})'
            if err and rule not in ('LOGIN_FAILED', 'ROOT_LOGIN_NO_MFA'):
                sev, detail = lower(sev), f'ATTEMPT FAILED ({err}): {detail}'
            found.append(finding(rule, region=region, source='CloudTrail', detail=detail, severity=sev, principal=who,
                                 ip=ip, event=name, when=when, event_id=eid, pivot=pivot))
        sensitive = [r for r in rules if r[0] not in ('LOGIN_FAILED', 'CODE_CHANGE')]
        if name == 'ConsoleLogin' and (ev.get('responseElements') or {}).get('ConsoleLogin') == 'Success':
            sensitive.append(('ConsoleLogin', None, ''))
        if ctx.trusted and sensitive and not service and not ignored and public_ip(ip) and not in_trusted(ip, ctx.trusted):
            found.append(finding('UNTRUSTED_IP', region=region, source='CloudTrail', detail=f'{name} from {ip}',
                                 principal=who, ip=ip, event=name, when=when, event_id=eid, pivot=pivot))

    # behavioural aggregates
    fails_ip, fails_user = Counter(), Counter()
    for when, who, ip, result, eid, ident in sorted(logins, key=lambda x: x[0] or datetime.min.replace(tzinfo=timezone.utc)):
        if result == 'Failure':
            fails_ip[ip] += 1
            fails_user[who] += 1
        elif result == 'Success' and fails_ip[ip] >= 3:
            found.append(finding('LOGIN_AFTER_FAILURES', region=region, source='CloudTrail', principal=who, ip=ip,
                                 event='ConsoleLogin', when=when, event_id=eid, pivot=ct_pivot(region, ident, eid, ctx),
                                 detail=f'Login succeeded after {fails_ip[ip]} failures from {ip}'))
    for ip, n in fails_ip.items():
        if n >= ctx.failed_login_threshold:
            found.append(finding('BRUTE_FORCE', region=region, source='CloudTrail', ip=ip, event='ConsoleLogin',
                                 detail=f'{n} failed console logins from {ip}', count=n))
    for who, n in fails_user.items():
        if n >= ctx.failed_login_threshold:
            found.append(finding('BRUTE_FORCE', region=region, source='CloudTrail', principal=who, event='ConsoleLogin',
                                 detail=f'{n} failed console logins for {who}', count=n))
    for who, d in denied.items():
        if d['n'] >= ctx.denied_threshold:
            ips = ', '.join(f'{i} ({c})' for i, c in d['ips'].most_common(3))
            found.append(finding('PERMISSION_PROBING', region=region, source='CloudTrail', principal=who,
                                 severity='HIGH' if len(d['apis']) >= 10 else 'MEDIUM', count=d['n'],
                                 pivot=ct_pivot(region, d['ident'], '', ctx),
                                 detail=f'{d["n"]} denied calls across {len(d["apis"])} APIs; IPs: {ips}'))
    for key, ips in key_ips.items():
        if len(ips) >= ctx.key_ip_threshold:
            found.append(finding('KEY_MANY_IPS', region=region, source='CloudTrail', principal=key_owner[key],
                                 detail=f'{key} used from {len(ips)} public IPs: {", ".join(sorted(ips)[:8])}',
                                 pivot=ct_pivot(region, {'accessKeyId': key}, '', ctx)))
    for who, ids in secrets.items():
        if len(ids) >= ctx.secrets_threshold:
            found.append(finding('SECRETS_HARVEST', region=region, source='CloudTrail', principal=who,
                                 detail=f'{len(ids)} distinct secrets read', event='GetSecretValue'))
    for who, c in bulk.items():
        for name, n in c.items():
            if n >= 10:
                found.append(finding('DESTRUCTIVE', region=region, source='CloudTrail', principal=who, event=name,
                                     severity='MEDIUM', count=n, detail=f'{n} x {name} calls (bulk deletion)'))
    for who, n in launched.items():
        if n >= 10:
            found.append(finding('CRYPTO_MINING', region=region, source='CloudTrail', principal=who, event='RunInstances',
                                 severity='MEDIUM', detail=f'{n} instances requested in the window'))
    found = aggregate(found)
    stats['flagged'] = len(found)
    return found, stats


def parse_event(item):
    try:
        ev = json.loads(item.get('CloudTrailEvent') or '{}')
    except (ValueError, TypeError):
        ev = {}
    ev.setdefault('eventName', item.get('EventName'))
    ev.setdefault('eventSource', item.get('EventSource'))
    ev.setdefault('eventID', item.get('EventId'))
    ev['eventTime'] = item.get('EventTime') or ev.get('eventTime')
    return ev


def lookup(ct, start, end, attr=None, cap=None, state=None):
    params = {'StartTime': start, 'EndTime': end, 'PaginationConfig': {'PageSize': 50}}
    if cap:
        params['PaginationConfig']['MaxItems'] = cap
    if attr:
        params['LookupAttributes'] = [{'AttributeKey': attr[0], 'AttributeValue': attr[1]}]
    n = 0
    for page in ct.get_paginator('lookup_events').paginate(**params):
        for item in page.get('Events', []):
            n += 1
            yield parse_event(item)
    if cap and n >= cap and state is not None:
        state.append(f'{attr[1] if attr else "all events"} capped at {cap}')


def fetch_events(ct, start, end, ctx, truncated):
    if ctx.full:
        yield from lookup(ct, start, end, cap=ctx.max_events, state=truncated)
    else:
        for name in FOCUS_EVENTS:
            yield from lookup(ct, start, end, ('EventName', name), cap=ctx.per_name_cap, state=truncated)


# ------------------------------------------------------------------ GuardDuty
def gd_label(score):
    score = float(score or 0)
    return 'CRITICAL' if score >= 9 else 'HIGH' if score >= 7 else 'MEDIUM' if score >= 4 else 'LOW'


def gd_finding(f, region, detector, ctx):
    svc = f.get('Service') or {}
    act = svc.get('Action') or {}
    res = f.get('Resource') or {}
    remote = None
    for k in ('NetworkConnectionAction', 'AwsApiCallAction', 'DnsRequestAction', 'KubernetesApiCallAction',
              'RdsLoginAttemptAction'):
        remote = (act.get(k) or {}).get('RemoteIpDetails')
        if remote:
            break
    probes = (act.get('PortProbeAction') or {}).get('PortProbeDetails') or []
    if not remote and probes:
        remote = probes[0].get('RemoteIpDetails')
    remote = remote or {}
    ip = remote.get('IpAddressV4') or remote.get('IpAddressV6') or ''
    country = (remote.get('Country') or {}).get('CountryName') or ''
    org = (remote.get('Organization') or {}).get('AsnOrg') or ''
    akd, inst = res.get('AccessKeyDetails') or {}, res.get('InstanceDetails') or {}
    s3 = (res.get('S3BucketDetails') or [{}])[0]
    target = (inst.get('InstanceId') or akd.get('UserName') or akd.get('AccessKeyId') or s3.get('Name')
              or (res.get('EksClusterDetails') or {}).get('Name') or res.get('ResourceType') or '')
    when = svc.get('EventLastSeen') or f.get('UpdatedAt')
    prof = f' --profile {ctx.profile}' if ctx.profile else ''
    return finding('GUARDDUTY', region=region, source='GuardDuty', severity=gd_label(f.get('Severity')),
                   detail=f.get('Title') or '', principal=target, ip=ip + (f' ({country}{", " + org if org else ""})' if ip else ''),
                   event=f.get('Type') or '', when=when, count=svc.get('Count') or 1, ref=f.get('Id', ''),
                   pivot=f'aws guardduty get-findings --region {region}{prof} --detector-id {detector} --finding-ids {f.get("Id")}',
                   extra={'score': f.get('Severity'), 'resource_type': res.get('ResourceType'),
                          'archived': svc.get('Archived'), 'first_seen': svc.get('EventFirstSeen'),
                          'action': act.get('ActionType')})


def audit_guardduty(session, region, ctx):
    out = {'status': 'ERROR', 'detectors': [], 'findings': [], 'posture': [], 'errors': []}
    try:
        gd = client(session, 'guardduty', region)
        dets = [d for p in gd.get_paginator('list_detectors').paginate() for d in p.get('DetectorIds', [])]
        out['detectors'] = dets
        if not dets:
            out['status'] = 'NOT_ENABLED'
            out['posture'].append(finding('GD_DISABLED', region=region, source='GuardDuty',
                                          detail=f'No GuardDuty detector in {region}',
                                          pivot=f'aws guardduty create-detector --enable --region {region}'))
            return out
        enabled = True
        for det in dets:
            d = gd.get_detector(DetectorId=det)
            if d.get('Status') != 'ENABLED':
                enabled = False
                out['posture'].append(finding('GD_DISABLED', region=region, source='GuardDuty',
                                              detail=f'Detector {det} status {d.get("Status")}'))
            off = sorted(x['Name'] for x in d.get('Features') or [] if x.get('Status') == 'DISABLED')
            if off:
                out['posture'].append(finding('GD_FEATURE_OFF', region=region, source='GuardDuty',
                                              detail='Disabled: ' + ', '.join(off)))
            try:
                for p in gd.get_paginator('list_filters').paginate(DetectorId=det):
                    for fname in p.get('FilterNames', []):
                        flt = gd.get_filter(DetectorId=det, FilterName=fname)
                        if flt.get('Action') == 'ARCHIVE':
                            crit = ', '.join(sorted((flt.get('FindingCriteria') or {}).get('Criterion') or {}))
                            out['posture'].append(finding('GD_SUPPRESSION', region=region, source='GuardDuty',
                                                          severity='MEDIUM', detail=f'Auto-archive filter "{fname}" on: {crit}'))
                ipsets = [i for p in gd.get_paginator('list_ip_sets').paginate(DetectorId=det) for i in p.get('IpSetIds', [])]
                if ipsets:
                    out['posture'].append(finding('GD_SUPPRESSION', region=region, source='GuardDuty', severity='LOW',
                                                  detail=f'{len(ipsets)} trusted IP list(s): no findings for those IPs'))
            except (BotoCoreError, ClientError) as exc:
                out['errors'].append('GuardDuty filters: ' + explain(exc))
            crit = {'updatedAt': {'GreaterThanOrEqual': int(ctx.start.timestamp() * 1000)},
                    'severity': {'GreaterThanOrEqual': ctx.gd_min_severity}}
            if not ctx.include_archived:
                crit['service.archived'] = {'Equals': ['false']}
            ids = [i for p in gd.get_paginator('list_findings').paginate(DetectorId=det, FindingCriteria={'Criterion': crit})
                   for i in p.get('FindingIds', [])]
            for i in range(0, len(ids), 50):
                for f in gd.get_findings(DetectorId=det, FindingIds=ids[i:i + 50]).get('Findings', []):
                    out['findings'].append(gd_finding(f, region, det, ctx))
        out['status'] = 'OK' if enabled else 'DISABLED'
    except (BotoCoreError, ClientError) as exc:
        out['errors'].append('GuardDuty: ' + explain(exc))
    return out


# ------------------------------------------------------------------ CloudWatch Logs
def run_insights(logs, groups, query, ctx):
    rows = []
    for i in range(0, len(groups), 50):
        qid = logs.start_query(logGroupNames=groups[i:i + 50], startTime=int(ctx.start.timestamp()),
                               endTime=int(ctx.end.timestamp()), queryString=query, limit=1000)['queryId']
        deadline = time.time() + ctx.query_timeout
        while True:
            r = logs.get_query_results(queryId=qid)
            if r.get('status') in ('Complete', 'Failed', 'Cancelled', 'Timeout', 'Unknown'):
                break
            if time.time() > deadline:
                try:
                    logs.stop_query(queryId=qid)
                except ClientError:
                    pass
                raise TimeoutError(f'query exceeded {ctx.query_timeout}s')
            time.sleep(2)
        if r.get('status') != 'Complete':
            raise RuntimeError(f'query {r.get("status")}')
        rows += [{c['field']: c['value'] for c in row if not c['field'].startswith('@ptr')} for row in r.get('results', [])]
    return rows


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def _private(field):
    return ' or '.join(f'isIpv4InSubnet({field}, "{c}")' for c in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10'))


def _query(out, logs, title, groups, query, ctx):
    entry = {'name': title, 'groups': groups, 'query': query, 'status': 'OK', 'rows': []}
    out['queries'].append(entry)
    try:
        entry['rows'] = run_insights(logs, groups, query, ctx)
    except (BotoCoreError, ClientError, TimeoutError, RuntimeError) as exc:
        entry['status'] = explain(exc)
        out['errors'].append(f'Insights "{title}": {explain(exc)}')
    return entry['rows']


def hunt_flow_logs(out, logs, region, groups, ctx):
    sens = '[' + ', '.join(str(p) for p in SENSITIVE_PORTS) + ']'
    c2 = '[' + ', '.join(str(p) for p in C2_PORTS) + ']'
    piv = lambda ip: f'Logs Insights on {", ".join(groups[:3])}: filter srcAddr="{ip}" or dstAddr="{ip}" | stats sum(bytes) by srcAddr, dstAddr, dstPort, action'
    rows = _query(out, logs, 'Flow: internet -> admin/DB ports ACCEPTED', groups,
                  f'filter action="ACCEPT" and dstPort in {sens} and not ({_private("srcAddr")}) '
                  '| stats count(*) as flows, sum(bytes) as bytes by srcAddr, dstAddr, dstPort | sort flows desc | limit 25', ctx)
    for r in rows:
        port = int(_num(r.get('dstPort')))
        out['findings'].append(finding('FLOW_SENSITIVE_PORT', region=region, source='VPC Flow Logs', ip=r.get('srcAddr'),
                                       principal=r.get('dstAddr'), count=int(_num(r.get('flows'))), pivot=piv(r.get('srcAddr')),
                                       detail=f'{r.get("srcAddr")} -> {r.get("dstAddr")}:{port} ({SENSITIVE_PORTS.get(port, "")}) '
                                              f'{int(_num(r.get("flows")))} flows'))
    rows = _query(out, logs, 'Flow: outbound to mining/C2 ports', groups,
                  f'filter action="ACCEPT" and dstPort in {c2} and srcPort > 1023 and ({_private("srcAddr")}) '
                  f'and not ({_private("dstAddr")}) | stats count(*) as flows, sum(bytes) as bytes by srcAddr, dstAddr, dstPort '
                  '| sort flows desc | limit 25', ctx)
    for r in rows:
        out['findings'].append(finding('FLOW_C2_PORT', region=region, source='VPC Flow Logs', principal=r.get('srcAddr'),
                                       ip=r.get('dstAddr'), count=int(_num(r.get('flows'))), pivot=piv(r.get('srcAddr')),
                                       detail=f'{r.get("srcAddr")} -> {r.get("dstAddr")}:{r.get("dstPort")} '
                                              f'{int(_num(r.get("flows")))} flows, {_num(r.get("bytes")) / 1e6:.1f} MB'))
    rows = _query(out, logs, 'Flow: top egress to public IPs', groups,
                  f'filter action="ACCEPT" and srcPort > 1023 and ({_private("srcAddr")}) and not ({_private("dstAddr")}) '
                  '| stats sum(bytes) as bytes by srcAddr, dstAddr | sort bytes desc | limit 15', ctx)
    for r in rows:
        b = _num(r.get('bytes'))
        if b >= ctx.egress_bytes:
            out['findings'].append(finding('FLOW_EGRESS', region=region, source='VPC Flow Logs', principal=r.get('srcAddr'),
                                           ip=r.get('dstAddr'), pivot=piv(r.get('srcAddr')),
                                           detail=f'{r.get("srcAddr")} sent {b / 1e9:.2f} GB to {r.get("dstAddr")}'))
    rows = _query(out, logs, 'Flow: internal hosts scanning ports', groups,
                  f'filter action="REJECT" and ({_private("srcAddr")}) | stats count_distinct(dstPort) as ports, '
                  'count(*) as flows by srcAddr | sort ports desc | limit 20', ctx)
    for r in rows:
        if _num(r.get('ports')) >= ctx.scan_ports:
            out['findings'].append(finding('FLOW_SCAN_INTERNAL', region=region, source='VPC Flow Logs', principal=r.get('srcAddr'),
                                           ip=r.get('srcAddr'), pivot=piv(r.get('srcAddr')),
                                           detail=f'{r.get("srcAddr")} rejected on {int(_num(r.get("ports")))} distinct ports'))
    rows = _query(out, logs, 'Flow: internet scanners (rejected)', groups,
                  f'filter action="REJECT" and not ({_private("srcAddr")}) | stats count_distinct(dstPort) as ports, '
                  'count(*) as flows by srcAddr | sort ports desc | limit 10', ctx)
    top = [r for r in rows if _num(r.get('ports')) >= ctx.scan_ports]
    if top:
        out['findings'].append(finding('FLOW_SCAN_EXTERNAL', region=region, source='VPC Flow Logs', count=len(top),
                                       detail='Top scanners: ' + ', '.join(f'{r.get("srcAddr")} ({int(_num(r.get("ports")))} ports)' for r in top[:5])))


def hunt_app_logs(out, logs, region, groups, ctx):
    combined = '|'.join(f'({p})' for p, _ in APP_PATTERNS.values())
    rows = _query(out, logs, 'App logs: attack payloads', groups,
                  'fields @timestamp, @log, @message | filter @message like /(?i)' + combined.replace('/', r'\/')
                  + '/ | sort @timestamp desc | limit 500', ctx)
    hits = {}
    for r in rows:
        msg = r.get('@message', '')
        for label, (pat, sev) in APP_PATTERNS.items():
            if re.search(pat, msg, re.I):
                key = (r.get('@log', ''), label)
                h = hits.setdefault(key, {'n': 0, 'sev': sev, 'sample': msg[:300], 'first': r.get('@timestamp'),
                                          'last': r.get('@timestamp')})
                h['n'] += 1
                h['first'] = min(h['first'] or '', r.get('@timestamp') or '') or h['first']
    for (log, label), h in hits.items():
        group = log.split(':', 1)[-1]
        f = finding('APP_ATTACK_PATTERN', region=region, source='CloudWatch Logs', severity=h['sev'], principal=group,
                    count=h['n'], event=label, detail=f'{label}: {h["n"]} line(s). Sample: {h["sample"]}',
                    pivot=f'Logs Insights on {group}: fields @timestamp, @message | filter @message like /(?i){APP_PATTERNS[label][0].replace("/", chr(92) + "/")}/')
        f['first_seen'], f['last_seen'] = to_dt(h['first']), to_dt(h['last'])
        out['findings'].append(f)


def resolve_groups(logs, patterns, auto):
    names = set()
    pats = list(patterns)
    if auto:
        pats += ['/aws/lambda/*', 'API-Gateway-Execution-Logs*', '/aws/apigateway/*', '/ecs/*', '/aws/ecs/*',
                 '/aws/elasticbeanstalk/*', 'aws-waf-logs-*']
    for pat in pats:
        prefix = pat.split('*', 1)[0]
        kw = {'logGroupNamePrefix': prefix} if prefix else {}
        for page in logs.get_paginator('describe_log_groups').paginate(**kw):
            for g in page.get('logGroups', []):
                if fnmatch(g['logGroupName'], pat if '*' in pat else pat) and g.get('storedBytes', 1) > 0:
                    names.add(g['logGroupName'])
            if len(names) >= 200:
                break
    return sorted(names)[:200]


def audit_logs(session, region, ctx):
    out = {'flow_groups': [], 'app_groups': [], 'queries': [], 'findings': [], 'posture': [], 'errors': []}
    try:
        ec2 = client(session, 'ec2', region)
        fls = [f for p in ec2.get_paginator('describe_flow_logs').paginate() for f in p.get('FlowLogs', [])]
        covered = {f.get('ResourceId') for f in fls}
        out['flow_groups'] = sorted({f['LogGroupName'] for f in fls if f.get('LogGroupName')
                                     and f.get('LogDestinationType', 'cloud-watch-logs') == 'cloud-watch-logs'})
        out['flow_other'] = sorted({f.get('LogDestination', '') for f in fls if f.get('LogDestinationType') in ('s3', 'kinesis-data-firehose')})
        vpcs = [v['VpcId'] for p in ec2.get_paginator('describe_vpcs').paginate() for v in p.get('Vpcs', [])]
        missing = [v for v in vpcs if v not in covered]
        if missing:
            out['posture'].append(finding('NO_FLOW_LOGS', region=region, source='EC2',
                                          detail=f'{len(missing)}/{len(vpcs)} VPC(s) without VPC-level flow logs: {", ".join(missing[:10])}'))
    except (BotoCoreError, ClientError) as exc:
        out['errors'].append('Flow logs: ' + explain(exc))
    try:
        logs = client(session, 'logs', region)
        if out['flow_groups']:
            hunt_flow_logs(out, logs, region, out['flow_groups'], ctx)
        if ctx.log_groups or ctx.auto_log_groups:
            out['app_groups'] = resolve_groups(logs, ctx.log_groups, ctx.auto_log_groups)
            if out['app_groups']:
                hunt_app_logs(out, logs, region, out['app_groups'], ctx)
    except (BotoCoreError, ClientError) as exc:
        out['errors'].append('CloudWatch Logs: ' + explain(exc))
    return out


def audit_trail_logs(session, region, group, ctx):
    """Deep hunts on the CloudTrail log group in CloudWatch Logs (covers ALL regions of a multi-region trail)."""
    out = {'group': group, 'region': region, 'queries': [], 'findings': [], 'posture': [], 'errors': []}
    try:
        logs = client(session, 'logs', region)
        piv = lambda field, v: f'Logs Insights on {group}: filter {field}="{v}" | stats count(*) by eventName, sourceIPAddress, errorCode'
        rows = _query(out, logs, 'CloudTrail: AccessDenied by principal', [group],
                      'filter errorCode like /AccessDenied|Unauthorized|Forbidden/ and sourceIPAddress not like /amazonaws.com/ '
                      '| stats count(*) as denied, count_distinct(eventName) as apis by userIdentity.arn, sourceIPAddress '
                      '| sort denied desc | limit 25', ctx)
        for r in rows:
            who = r.get('userIdentity.arn') or 'unknown'
            if _num(r.get('denied')) >= ctx.denied_threshold and not (ctx.ignore and ctx.ignore.search(who)):
                out['findings'].append(finding('PERMISSION_PROBING', region='all (CWL)', source='CloudTrail Logs', principal=who,
                                               ip=r.get('sourceIPAddress'), count=int(_num(r.get('denied'))),
                                               severity='HIGH' if _num(r.get('apis')) >= 10 else 'MEDIUM',
                                               pivot=piv('userIdentity.arn', who),
                                               detail=f'{int(_num(r.get("denied")))} denied calls across {int(_num(r.get("apis")))} APIs'))
        rows = _query(out, logs, 'CloudTrail: long-term keys used from many IPs', [group],
                      'filter userIdentity.accessKeyId like /^AKIA/ and sourceIPAddress not like /amazonaws.com/ '
                      '| stats count_distinct(sourceIPAddress) as ips, count(*) as calls by userIdentity.accessKeyId, userIdentity.arn '
                      '| sort ips desc | limit 25', ctx)
        for r in rows:
            if _num(r.get('ips')) >= ctx.key_ip_threshold:
                key = r.get('userIdentity.accessKeyId')
                out['findings'].append(finding('KEY_MANY_IPS', region='all (CWL)', source='CloudTrail Logs',
                                               principal=r.get('userIdentity.arn'), pivot=piv('userIdentity.accessKeyId', key),
                                               detail=f'{key} used from {int(_num(r.get("ips")))} IPs ({int(_num(r.get("calls")))} calls)'))
        rows = _query(out, logs, 'CloudTrail: S3 mass object access (data events)', [group],
                      'filter eventSource="s3.amazonaws.com" and eventName in ["GetObject","DeleteObject","DeleteObjects"] '
                      '| stats count(*) as n by userIdentity.arn, eventName, requestParameters.bucketName | sort n desc | limit 25', ctx)
        for r in rows:
            n, name = _num(r.get('n')), r.get('eventName')
            limit = ctx.s3_get_threshold if name == 'GetObject' else ctx.s3_delete_threshold
            if n >= limit:
                out['findings'].append(finding('S3_MASS_ACCESS', region='all (CWL)', source='CloudTrail Logs',
                                               principal=r.get('userIdentity.arn'), event=name, count=int(n),
                                               pivot=piv('userIdentity.arn', r.get('userIdentity.arn')),
                                               detail=f'{int(n)} x {name} on bucket {r.get("requestParameters.bucketName")}'))
        rows = _query(out, logs, 'CloudTrail: offensive tool user agents', [group],
                      'filter userAgent like /(?i)kali|parrot|pentoo|pacu|cloudfox|nmap|sqlmap|nuclei|trufflehog|stratus/ '
                      '| stats count(*) as n by userIdentity.arn, sourceIPAddress, userAgent | limit 25', ctx)
        for r in rows:
            out['findings'].append(finding('OFFENSIVE_TOOL', region='all (CWL)', source='CloudTrail Logs',
                                           principal=r.get('userIdentity.arn'), ip=r.get('sourceIPAddress'),
                                           count=int(_num(r.get('n'))), pivot=piv('sourceIPAddress', r.get('sourceIPAddress')),
                                           detail=f'User agent: {(r.get("userAgent") or "")[:140]}'))
        patterns = ' '.join(f.get('filterPattern', '') for p in logs.get_paginator('describe_metric_filters').paginate(logGroupName=group)
                            for f in p.get('metricFilters', []))
        missing = [n for n, rx in CIS_FILTERS.items() if not re.search(rx, patterns)]
        if missing:
            out['posture'].append(finding('CIS_ALARM_GAP', region=region, source='CloudWatch Logs',
                                          detail=f'{group} missing {len(missing)}/{len(CIS_FILTERS)}: {", ".join(missing)}'))
    except (BotoCoreError, ClientError) as exc:
        out['errors'].append(f'CloudTrail log group {group}: {explain(exc)}')
    return out


# ------------------------------------------------------------------ posture: trails + IAM
def audit_trails(session, region, ctx):
    out = {'trails': [], 'cwl_groups': [], 'posture': [], 'errors': []}
    try:
        ct = client(session, 'cloudtrail', region)
        trails = {t['TrailARN']: t for t in ct.describe_trails(includeShadowTrails=True).get('trailList', [])}
        good = False
        for arn, t in trails.items():
            home = t.get('HomeRegion') or region
            row = {'name': t.get('Name'), 'home': home, 'multi_region': bool(t.get('IsMultiRegionTrail')),
                   'org': bool(t.get('IsOrganizationTrail')), 'validation': bool(t.get('LogFileValidationEnabled')),
                   'kms': bool(t.get('KmsKeyId')), 'cwl': t.get('CloudWatchLogsLogGroupArn') or '', 'logging': None,
                   'mgmt_events': None, 'data_events': None, 'delivery_error': '', 'error': ''}
            try:
                hc = client(session, 'cloudtrail', home)
                st = hc.get_trail_status(Name=arn)
                row['logging'] = bool(st.get('IsLogging'))
                row['delivery_error'] = st.get('LatestDeliveryError') or st.get('LatestCloudWatchLogsDeliveryError') or ''
                sel = hc.get_event_selectors(TrailName=arn)
                es, adv = sel.get('EventSelectors') or [], sel.get('AdvancedEventSelectors') or []
                cat = lambda value: any(any(f.get('Field') == 'eventCategory' and value in (f.get('Equals') or [])
                                            for f in a.get('FieldSelectors', [])) for a in adv)
                row['mgmt_events'] = any(e.get('IncludeManagementEvents', True) and e.get('ReadWriteType') in ('All', 'WriteOnly')
                                         for e in es) or cat('Management')
                row['data_events'] = any(e.get('DataResources') for e in es) or cat('Data')
            except (BotoCoreError, ClientError) as exc:
                row['error'] = explain(exc)
            if row['logging'] is False:
                out['posture'].append(finding('TRAIL_GAP', region=home, source='CloudTrail', severity='CRITICAL',
                                              detail=f'Trail {row["name"]} is NOT logging'))
            if row['delivery_error']:
                out['posture'].append(finding('TRAIL_GAP', region=home, source='CloudTrail', severity='MEDIUM',
                                              detail=f'Trail {row["name"]} delivery error: {row["delivery_error"]}'))
            if not row['validation']:
                out['posture'].append(finding('TRAIL_GAP', region=home, source='CloudTrail', severity='LOW',
                                              detail=f'Trail {row["name"]}: log file validation disabled'))
            if row['logging'] is not False and row['multi_region'] and row['mgmt_events'] is not False:
                good = True
            if row['cwl']:
                parts = row['cwl'].split(':')
                if len(parts) >= 7:
                    out['cwl_groups'].append((parts[3], parts[6]))
            out['trails'].append(row)
        if not trails:
            out['posture'].append(finding('TRAIL_GAP', region=region, source='CloudTrail', severity='CRITICAL',
                                          detail='No CloudTrail trail: only 90-day Event history exists, no long-term evidence'))
        elif not good:
            out['posture'].append(finding('TRAIL_GAP', region=region, source='CloudTrail',
                                          detail='No logging multi-region trail recording management events'))
        if trails and not out['cwl_groups']:
            out['posture'].append(finding('TRAIL_GAP', region=region, source='CloudTrail', severity='MEDIUM',
                                          detail='CloudTrail is not sent to CloudWatch Logs: no real-time alarms, deep log hunts skipped'))
        out['cwl_groups'] = sorted(set(out['cwl_groups']))
    except (BotoCoreError, ClientError) as exc:
        out['errors'].append('CloudTrail trails: ' + explain(exc))
    return out


def audit_iam(session, ctx):
    out = {'posture': [], 'findings': [], 'errors': [], 'users': 0}
    try:
        iam = client(session, 'iam', 'us-east-1')
        summ = iam.get_account_summary()['SummaryMap']
        if not summ.get('AccountMFAEnabled'):
            out['posture'].append(finding('IAM_POSTURE', region='global', source='IAM', severity='CRITICAL', principal='root',
                                          detail='Root account has NO MFA'))
        if summ.get('AccountAccessKeysPresent'):
            out['posture'].append(finding('IAM_POSTURE', region='global', source='IAM', severity='CRITICAL', principal='root',
                                          detail='Root account has access keys'))
        for _ in range(20):
            if iam.generate_credential_report().get('State') == 'COMPLETE':
                break
            time.sleep(2)
        content = iam.get_credential_report()['Content']
        rows = list(csv.DictReader(io.StringIO(content.decode() if isinstance(content, bytes) else content)))
        now = datetime.now(timezone.utc)
        for r in rows:
            user = r.get('user', '')
            used = [to_dt(r.get(k)) for k in ('password_last_used', 'access_key_1_last_used_date', 'access_key_2_last_used_date')]
            if user == '<root_account>':
                if any(u and u >= ctx.start for u in used):
                    out['findings'].append(finding('ROOT_USAGE', region='global', source='IAM credential report',
                                                   principal='root', detail='Root credentials used inside the audit window',
                                                   when=max(u for u in used if u)))
                continue
            out['users'] += 1
            issues = []
            created = to_dt(r.get('user_creation_time'))
            if created and created >= ctx.start:
                out['findings'].append(finding('NEW_CREDENTIAL', region='global', source='IAM credential report',
                                               principal=r.get('arn'), when=created, detail=f'User {user} created in window'))
            if r.get('password_enabled') == 'true' and r.get('mfa_active') == 'false':
                issues.append('console password without MFA')
            for n in ('1', '2'):
                if r.get(f'access_key_{n}_active') != 'true':
                    continue
                rotated = to_dt(r.get(f'access_key_{n}_last_rotated'))
                last = to_dt(r.get(f'access_key_{n}_last_used_date'))
                if rotated and rotated >= ctx.start:
                    out['findings'].append(finding('NEW_CREDENTIAL', region='global', source='IAM credential report', severity='MEDIUM',
                                                   principal=r.get('arn'), when=rotated, detail=f'Access key {n} of {user} created in window'))
                if rotated and (now - rotated).days > 90:
                    issues.append(f'key {n} is {(now - rotated).days} days old')
                if not last and rotated and (now - rotated).days > 30:
                    issues.append(f'key {n} active but never used')
                elif last and (now - last).days > 90:
                    issues.append(f'key {n} unused for {(now - last).days} days')
            if issues:
                out['posture'].append(finding('IAM_POSTURE', region='global', source='IAM', principal=r.get('arn'),
                                              severity='HIGH' if 'console password without MFA' in issues else 'MEDIUM',
                                              detail=f'{user}: ' + '; '.join(issues)))
    except (BotoCoreError, ClientError) as exc:
        out['errors'].append('IAM: ' + explain(exc))
    return out


# ------------------------------------------------------------------ regions
def audit_region(session, region, ctx):
    res = {'region': region, 'cloudtrail': {'status': 'ERROR', 'events_scanned': 0, 'flagged': 0, 'truncated': []},
           'guardduty': {'status': 'ERROR', 'detectors': [], 'findings': 0}, 'logs': {}, 'findings': [],
           'posture': [], 'errors': [], 'warnings': []}
    print(f'[{region}] CloudTrail ({"full" if ctx.full else "focused"}) ...', flush=True)
    try:
        ct = client(session, 'cloudtrail', region)
        truncated = []
        found, stats = analyze_events(fetch_events(ct, ctx.start, ctx.end, ctx, truncated), region, ctx)
        res['cloudtrail'] = {'status': 'OK', 'events_scanned': stats['scanned'], 'flagged': len(found),
                             'ignored': stats['ignored'], 'truncated': truncated}
        res['findings'] += found
    except (BotoCoreError, ClientError) as exc:
        res['errors'].append('CloudTrail: ' + explain(exc))
    print(f'[{region}] GuardDuty ...', flush=True)
    gd = audit_guardduty(session, region, ctx)
    res['guardduty'] = {'status': gd['status'], 'detectors': gd['detectors'], 'findings': len(gd['findings'])}
    res['findings'] += gd['findings']
    res['posture'] += gd['posture']
    res['errors'] += gd['errors']
    if not ctx.skip_logs:
        print(f'[{region}] VPC flow logs / CloudWatch Logs ...', flush=True)
        lg = audit_logs(session, region, ctx)
        res['logs'] = {'flow_groups': lg['flow_groups'], 'app_groups': lg['app_groups'], 'queries': lg['queries']}
        res['findings'] += lg['findings']
        res['posture'] += lg['posture']
        res['warnings'] += lg['errors']
    print(f'[{region}] done.', flush=True)
    return res


def sweep_region(session, region, ctx):
    out = {'region': region, 'findings': [], 'posture': [], 'errors': [], 'gd_status': ''}
    try:
        ct = client(session, 'cloudtrail', region)
        for name in SWEEP_EVENTS:
            for ev in lookup(ct, ctx.start, ctx.end, ('EventName', name), cap=50):
                ident = ev.get('userIdentity') or {}
                who = principal_of(ident)
                if ident.get('invokedBy') or ident.get('type') == 'AWSService' or (ctx.ignore and ctx.ignore.search(who)):
                    continue
                out['findings'].append(finding('UNUSED_REGION', region=region, source='CloudTrail', principal=who,
                                               ip=ev.get('sourceIPAddress'), event=name, when=ev.get('eventTime'),
                                               event_id=ev.get('eventID', ''), detail=f'{name} in {region}',
                                               pivot=ct_pivot(region, ident, ev.get('eventID'), ctx)))
        out['findings'] = aggregate(out['findings'])
    except (BotoCoreError, ClientError) as exc:
        out['errors'].append(f'{region} CloudTrail: {explain(exc)}')
    gd = audit_guardduty(session, region, ctx)
    out['gd_status'] = gd['status']
    out['findings'] += gd['findings']
    out['posture'] += [p for p in gd['posture'] if p['rule'] == 'GD_DISABLED']
    out['errors'] += gd['errors']
    return out


# ------------------------------------------------------------------ report
def inspect_next(findings, limit=25):
    groups = {}
    for f in findings:
        if SEV_ORDER[f['severity']] > SEV_ORDER['MEDIUM'] or (f['tactic'] == 'Posture' and SEV_ORDER[f['severity']] > 1):
            continue
        key = (f['rule'], f['principal'] or f['source_ip'] or f['detail'][:60])
        g = groups.setdefault(key, {'severity': f['severity'], 'title': f['title'], 'who': key[1], 'count': 0,
                                    'regions': set(), 'examples': [], 'recommendation': f['recommendation'],
                                    'pivot': f['pivot'], 'tactic': f['tactic']})
        g['count'] += f['count']
        g['regions'].add(f['region'])
        if SEV_ORDER[f['severity']] < SEV_ORDER[g['severity']]:
            g['severity'] = f['severity']
        if len(g['examples']) < 3 and f['detail'] not in g['examples']:
            g['examples'].append(f['detail'])
        g['pivot'] = g['pivot'] or f['pivot']
    ranked = sorted(groups.values(), key=lambda g: (SEV_ORDER[g['severity']], -g['count']))
    for g in ranked:
        g['regions'] = sorted(g['regions'])
    return ranked[:limit]


def render_html(report):
    h = lambda v: escape(str(v if v is not None else ''))
    colors = {'CRITICAL': '#7a0b0b', 'HIGH': '#b42318', 'MEDIUM': '#a35a00', 'LOW': '#4a5568', 'INFO': '#718096'}
    badge = lambda s: f'<span class="sev" style="background:{colors.get(s, "#444")}">{h(s)}</span>'
    status_color = {'NO_FLAGGED_ACTIVITY': '#18794e', 'REVIEW_REQUIRED': '#b42318', 'INCOMPLETE': '#a35a00'}.get(report['status'], '#444')

    def table(headers, rows, tid=''):
        body = ''.join(rows) if rows else f'<tr><td colspan="{len(headers)}">None recorded in this audit window</td></tr>'
        return (f'<div class="scroll"><table {f"id={tid}" if tid else ""}><thead><tr>' + ''.join(f'<th>{h(x)}</th>' for x in headers)
                + f'</tr></thead><tbody>{body}</tbody></table></div>')

    def frow(f):
        cells = [badge(f['severity']), h(f['title']), h(f['tactic']), h(f['region']), h(f['source']), h(f['principal']),
                 h(f['source_ip']), h(f['event']), h(f['detail']), h(f['count']),
                 h(utc(f['first_seen'])) + ('<br>' + h(utc(f['last_seen'])) if f['last_seen'] != f['first_seen'] else ''),
                 f'<code>{h(f["pivot"])}</code>' if f['pivot'] else '']
        return f'<tr data-sev="{h(f["severity"])}">' + ''.join(f'<td>{c}</td>' for c in cells) + '</tr>'

    nxt = ''.join(
        f'<li><div>{badge(g["severity"])} <b>{h(g["title"])}</b> &middot; {h(g["who"])} &middot; {h(g["count"])} event(s) '
        f'&middot; {h(", ".join(g["regions"]))}</div><ul>' + ''.join(f'<li>{h(e)}</li>' for e in g['examples'])
        + f'</ul><div class="rec">&#10148; {h(g["recommendation"])}</div>'
        + (f'<code>{h(g["pivot"])}</code>' if g['pivot'] else '') + '</li>' for g in report['inspect_next'])
    cov = [f'<tr><td>{h(r["region"])}</td><td>{h(r["cloudtrail"]["status"])}</td><td>{h(r["cloudtrail"]["events_scanned"])}</td>'
           f'<td>{h(r["cloudtrail"]["flagged"])}</td><td>{h(r["guardduty"]["status"])}</td><td>{h(r["guardduty"]["findings"])}</td>'
           f'<td>{h(len((r.get("logs") or {}).get("flow_groups", [])))} flow / {h(len((r.get("logs") or {}).get("app_groups", [])))} app</td>'
           f'<td>{h("; ".join(r["errors"] + r["warnings"] + [f"truncated: {t}" for t in r["cloudtrail"].get("truncated", [])]) or "None")}</td></tr>'
           for r in report['regions']]
    sweep = [f'<tr><td>{h(s["region"])}</td><td>{h(s["gd_status"])}</td><td>{h(len(s["findings"]))}</td><td>{h("; ".join(s["errors"]) or "None")}</td></tr>'
             for s in report['sweep']]
    trails = [f'<tr><td>{h(t["name"])}</td><td>{h(t["home"])}</td><td>{h(t["logging"])}</td><td>{h(t["multi_region"])}</td>'
              f'<td>{h(t["mgmt_events"])}</td><td>{h(t["data_events"])}</td><td>{h(t["validation"])}</td><td>{h(t["cwl"])}</td>'
              f'<td>{h(t["error"] or t["delivery_error"])}</td></tr>' for t in report['trails']]
    activity = [f for f in report['findings'] if f['rule'] != 'GUARDDUTY']
    gd = [f'<tr data-sev="{h(f["severity"])}"><td>{badge(f["severity"])} {h(f["extra"].get("score"))}</td><td>{h(f["region"])}</td>'
          f'<td>{h(utc(f["last_seen"]))}</td><td>{h(f["event"])}</td><td>{h(f["detail"])}</td><td>{h(f["principal"])}</td>'
          f'<td>{h(f["source_ip"])}</td><td>{h(f["count"])}</td><td><code>{h(f["pivot"])}</code></td></tr>'
          for f in report['findings'] if f['rule'] == 'GUARDDUTY']
    queries = ''.join(
        f'<details><summary>{h(q["name"])} &middot; {h(q.get("where", ""))} &middot; {h(len(q["rows"]))} row(s) &middot; {h(q["status"])}</summary>'
        f'<code>{h(q["query"])}</code>'
        + (table(list(q['rows'][0].keys()), ['<tr>' + ''.join(f'<td>{h(v)}</td>' for v in r.values()) + '</tr>' for r in q['rows'][:50]])
           if q['rows'] else '') + '</details>' for q in report['queries'])
    counts = Counter(f['severity'] for f in report['findings'] + report['posture'] if f['tactic'] != 'Posture') 
    sev_line = ' '.join(f'{badge(s)} {counts.get(s, 0)}' for s in SEVS[:4])
    statement = {
        'NO_FLAGGED_ACTIVITY': 'No suspicious CloudTrail activity, GuardDuty findings or log-hunt hits at MEDIUM or above in the reviewed window. '
                               'This does not prove the account is free of compromise.',
        'REVIEW_REQUIRED': 'Suspicious activity requires analyst review. Start with the "Inspect next" list below.',
        'INCOMPLETE': 'Audit incomplete: one or more core checks failed or GuardDuty is not enabled in a selected region.',
    }[report['status']]
    if report['status'] == 'REVIEW_REQUIRED' and not report['complete']:
        statement += ' Note: some core checks also failed (see coverage).'
    hdr = ['Severity', 'Finding', 'Tactic', 'Region', 'Source', 'Principal / resource', 'Source IP', 'Event', 'Detail', 'Count', 'First / last seen', 'Pivot']
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AWS Deep Security Audit - {h(report['account'])}</title><style>
body{{font-family:Segoe UI,Arial,sans-serif;background:#f5f7fb;color:#182334;margin:0;padding:28px}}main{{max-width:1400px;margin:auto}}
.card{{background:#fff;padding:20px;border-radius:12px;margin:18px 0;box-shadow:0 2px 8px #172b4d14}}h2{{margin-top:0}}
.badge{{display:inline-block;padding:8px 12px;border-radius:8px;color:#fff;background:{status_color};font-weight:700}}
.sev{{display:inline-block;padding:2px 8px;border-radius:6px;color:#fff;font-size:11px;font-weight:700}}
.muted{{color:#566579}}.scroll{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;font-size:12.5px}}
th,td{{border-bottom:1px solid #e2e8f0;padding:8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}}th{{background:#eef2f8}}
code{{background:#f1f5f9;padding:2px 5px;border-radius:4px;font-size:11.5px;display:inline-block;margin-top:4px;word-break:break-all}}
.statement{{border-left:4px solid {status_color};padding:12px;background:#f6f8fc}}ol.next>li{{margin-bottom:14px}}
.rec{{color:#1e3a8a;margin-top:4px}}details{{margin:8px 0}}summary{{cursor:pointer;font-weight:600}}
.filters input{{padding:6px;width:280px}}.filters label{{margin-left:10px}}
@media print{{body{{background:#fff;padding:0}}.card{{box-shadow:none;border:1px solid #ddd}}.filters{{display:none}}}}
</style></head><body><main>
<h1>AWS Deep Security Audit</h1><p class="muted">Read-only GuardDuty, CloudTrail, CloudWatch Logs, VPC Flow Logs and IAM review</p>
<section class="card"><span class="badge">{h(report['status'])}</span> &nbsp; Risk score <b>{h(report['risk_score'])}/100</b>
<p><b>Account:</b> {h(report['account'])} &nbsp; <b>Caller:</b> {h(report['caller'])} &nbsp; <b>Mode:</b> {h(report['mode'])}</p>
<p><b>Window (UTC):</b> {h(report['start_utc'])} &rarr; {h(report['end_utc'])} &nbsp; <b>Regions:</b> {h(', '.join(r['region'] for r in report['regions']))}</p>
<p>{sev_line} &nbsp; <b>GuardDuty findings:</b> {h(len(gd))}</p><div class="statement">{h(statement)}</div></section>
<section class="card"><h2>&#128269; Inspect next (prioritised)</h2>{'<ol class="next">' + nxt + '</ol>' if nxt else '<p>Nothing at MEDIUM or above.</p>'}</section>
<section class="card"><h2>Suspicious activity</h2><div class="filters"><input id="q" placeholder="Filter (principal, IP, event...)">
{''.join(f'<label><input type="checkbox" class="sf" value="{s}" checked> {s}</label>' for s in SEVS[:4])}</div>
{table(hdr, [frow(f) for f in sorted(activity, key=lambda f: (SEV_ORDER[f['severity']], -f['count']))], 'acts')}</section>
<section class="card"><h2>GuardDuty findings</h2>{table(['Severity', 'Region', 'Last seen', 'Type', 'Title', 'Resource', 'Remote IP', 'Count', 'Pivot'], gd)}</section>
<section class="card"><h2>Security posture gaps</h2>{table(hdr, [frow(f) for f in sorted(report['posture'], key=lambda f: SEV_ORDER[f['severity']])])}</section>
<section class="card"><h2>Coverage</h2>{table(['Region', 'CloudTrail', 'Events scanned', 'Flagged', 'GuardDuty', 'GD findings', 'Log groups hunted', 'Errors / warnings'], cov)}
<h3>CloudTrail trails</h3>{table(['Trail', 'Home', 'Logging', 'Multi-region', 'Mgmt events', 'Data events', 'Validation', 'CloudWatch Logs', 'Error'], trails)}
{('<h3>Unused-region sweep</h3>' + table(['Region', 'GuardDuty', 'Findings', 'Errors'], sweep)) if report['sweep'] else ''}</section>
<section class="card"><h2>CloudWatch Logs Insights hunts</h2>{queries or '<p>No log groups were hunted (no flow-log / CloudTrail / app log groups).</p>'}</section>
<section class="card"><h2>Scope and limitations</h2><ul>{''.join(f'<li>{h(x)}</li>' for x in report['limitations'])}</ul>
<p>Findings are indicators for analyst review, not confirmed malicious activity. Verify approved changes before escalating.</p></section>
</main><script>
const q=document.getElementById('q'),boxes=[...document.querySelectorAll('.sf')];
function f(){{const t=q.value.toLowerCase(),on=boxes.filter(b=>b.checked).map(b=>b.value);
document.querySelectorAll('#acts tbody tr[data-sev]').forEach(r=>r.style.display=(on.includes(r.dataset.sev)&&r.textContent.toLowerCase().includes(t))?'':'none')}}
q.oninput=f;boxes.forEach(b=>b.onchange=f);</script></body></html>'''


def parse_time(value, parser, label):
    d = to_dt(value)
    if not d:
        parser.error(f'{label} must be ISO format, e.g. 2026-12-28T08:00 (UTC)')
    return d


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--profile', help='AWS named profile (otherwise default credential chain)')
    p.add_argument('--regions', nargs='+', required=True, help='e.g. us-east-1 us-west-2 (include us-east-1 for IAM/global events)')
    p.add_argument('--hours', type=int, default=24, help='look-back window (default 24, max 2160)')
    p.add_argument('--start', help='window start, ISO UTC (overrides --hours)')
    p.add_argument('--end', help='window end, ISO UTC (default now)')
    p.add_argument('--full', action='store_true', help='scan ALL CloudTrail events (enables AccessDenied / key-IP / '
                                                       'user-agent analytics; slower)')
    p.add_argument('--sweep-all-regions', action='store_true', help='quick check of every other enabled region for '
                                                                    'launches/key pairs and GuardDuty status')
    p.add_argument('--log-groups', nargs='*', default=[], help='app log groups to hunt for attack payloads (wildcards ok)')
    p.add_argument('--auto-log-groups', action='store_true', help='also hunt Lambda/API Gateway/ECS/Beanstalk/WAF log groups')
    p.add_argument('--skip-logs', action='store_true', help='skip VPC Flow Log and app log hunts')
    p.add_argument('--skip-iam', action='store_true', help='skip IAM credential-report checks')
    p.add_argument('--trusted-cidrs', nargs='*', default=[], help='office/VPN/CI ranges; sensitive actions from elsewhere are flagged')
    p.add_argument('--ignore-principal', action='append', default=[], help='regex of known automation principals to suppress')
    p.add_argument('--gd-min-severity', type=int, default=1, help='minimum GuardDuty severity (1-8, default 1)')
    p.add_argument('--include-archived', action='store_true', help='include archived GuardDuty findings')
    p.add_argument('--denied-threshold', type=int, default=20)
    p.add_argument('--key-ip-threshold', type=int, default=5)
    p.add_argument('--secrets-threshold', type=int, default=10)
    p.add_argument('--failed-login-threshold', type=int, default=5)
    p.add_argument('--egress-gb', type=float, default=5.0)
    p.add_argument('--scan-ports', type=int, default=20)
    p.add_argument('--s3-get-threshold', type=int, default=2000)
    p.add_argument('--s3-delete-threshold', type=int, default=200)
    p.add_argument('--max-events', type=int, default=100000, help='cap per region in --full mode')
    p.add_argument('--max-events-per-name', type=int, default=2000, help='cap per API name in focused mode')
    p.add_argument('--query-timeout', type=int, default=180, help='seconds per Logs Insights query')
    p.add_argument('--output', default='aws_deep_security_audit.html')
    args = p.parse_args(argv)
    if Path(args.output).suffix.lower() not in ('.html', '.htm'):
        p.error('--output must be an .html file')
    now = datetime.now(timezone.utc)
    end = parse_time(args.end, p, '--end') if args.end else now
    if args.start:
        start = parse_time(args.start, p, '--start')
    else:
        if not 1 <= args.hours <= 2160:
            p.error('--hours must be between 1 and 2160 (90 days)')
        start = end - timedelta(hours=args.hours)
    if start >= end:
        p.error('--start must be before --end')
    if start < now - timedelta(days=90):
        p.error('CloudTrail Event history only covers the last 90 days')
    try:
        [ipaddress.ip_network(c, strict=False) for c in args.trusted_cidrs]
        [re.compile(r) for r in args.ignore_principal]
    except ValueError as exc:
        p.error(str(exc))
    try:
        session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
        ident = session.client('sts', config=BOTO_CFG).get_caller_identity()
    except Exception as exc:  # noqa: BLE001 - any credential problem is fatal here
        print('Unable to identify AWS account:', explain(exc), file=sys.stderr)
        return 2
    ctx = Ctx(args, ident['Account'], start, end)
    regions = list(dict.fromkeys(args.regions))
    if 'us-east-1' not in regions:
        print('WARNING: IAM, STS-global and most console sign-in events are recorded in us-east-1; add it to --regions.', flush=True)
    print(f'Account {ctx.account} as {ident["Arn"]} | {utc(start)} -> {utc(end)} | regions: {", ".join(regions)}', flush=True)

    with ThreadPoolExecutor(max_workers=8) as pool:
        trail_f = pool.submit(audit_trails, session, regions[0], ctx)
        iam_f = None if args.skip_iam else pool.submit(audit_iam, session, ctx)
        region_fs = [pool.submit(audit_region, session, r, ctx) for r in regions]
        sweep_fs = []
        if args.sweep_all_regions:
            try:
                enabled = [r['RegionName'] for r in client(session, 'ec2', regions[0]).describe_regions()['Regions']]
            except (BotoCoreError, ClientError) as exc:
                enabled = []
                print('Region sweep skipped:', explain(exc), file=sys.stderr)
            sweep_fs = [pool.submit(sweep_region, session, r, ctx) for r in enabled if r not in regions]
        trails = trail_f.result()
        trail_log_fs = [] if args.skip_logs else [pool.submit(audit_trail_logs, session, rg, g, ctx) for rg, g in trails['cwl_groups']]
        region_results = [f.result() for f in region_fs]
        iam = iam_f.result() if iam_f else {'posture': [], 'findings': [], 'errors': []}
        sweeps = [f.result() for f in sweep_fs]
        trail_logs = [f.result() for f in trail_log_fs]

    findings, posture, queries, errors = [], list(trails['posture']), [], list(trails['errors'])
    for r in region_results:
        findings += r['findings']
        posture += r['posture']
        for q in (r.get('logs') or {}).get('queries', []):
            queries.append(dict(q, where=r['region']))
    for s in sweeps:
        findings += s['findings']
        posture += s['posture']
    for t in trail_logs:
        findings += t['findings']
        posture += t['posture']
        queries += [dict(q, where=f'{t["region"]} {t["group"]}') for q in t['queries']]
    findings += iam['findings']
    posture += iam['posture']
    errors += iam['errors'] + [e for t in trail_logs for e in t['errors']] + [e for s in sweeps for e in s['errors']]

    complete = all(r['cloudtrail']['status'] == 'OK' and r['guardduty']['status'] == 'OK' for r in region_results)
    actionable = [f for f in findings + posture if SEV_ORDER[f['severity']] <= SEV_ORDER['MEDIUM'] and f['tactic'] != 'Posture']
    status = 'REVIEW_REQUIRED' if actionable else ('NO_FLAGGED_ACTIVITY' if complete else 'INCOMPLETE')
    seen = {(f['rule'], f['principal'] or f['source_ip']) for f in findings + posture if f['tactic'] != 'Posture'}
    risk = 0
    for rule, who in seen:
        risk += max((SEV_WEIGHT[f['severity']] for f in findings if f['rule'] == rule and (f['principal'] or f['source_ip']) == who), default=0)
    limitations = ([] if args.full else [
        f'FOCUSED mode: CloudTrail Event history was searched for {len(FOCUS_EVENTS)} high-risk API names. '
        'Root/AccessDenied/user-agent analytics on all other APIs need --full (or a CloudTrail -> CloudWatch Logs trail, which is hunted automatically).'
    ]) + [
        'CloudTrail Event history covers management events only (90 days); S3/Lambda data events are only hunted via CloudWatch Logs if your trail records them.',
        'IAM, STS-global and most console sign-in events are recorded in us-east-1.',
        'VPC Flow Log hunts assume the default flow-log format; custom formats may return no rows.',
        'CloudWatch Logs Insights queries are billed per GB scanned.',
        'Rule-based detections need analyst validation; absence of findings does not prove absence of compromise.',
        'Only the supplied account and regions were reviewed' + (' (plus a light sweep of other regions).' if args.sweep_all_regions else '.'),
    ] + [f'Error: {e}' for e in errors]
    report = {'account': ctx.account, 'caller': ident['Arn'], 'mode': 'FULL' if args.full else 'FOCUSED',
              'start_utc': utc(start), 'end_utc': utc(end), 'status': status, 'complete': complete,
              'risk_score': min(100, risk), 'regions': region_results, 'sweep': sweeps, 'trails': trails['trails'],
              'findings': findings, 'posture': posture, 'queries': queries, 'limitations': limitations,
              'inspect_next': inspect_next(findings + posture)}
    Path(args.output).write_text(render_html(report), encoding='utf-8')
    json_path = Path(args.output).with_suffix('.json')
    json_path.write_text(json.dumps(report, default=lambda o: utc(o) if isinstance(o, datetime) else str(o), indent=2), encoding='utf-8')

    for r in region_results:
        print(f"{r['region']}: CloudTrail={r['cloudtrail']['status']} ({r['cloudtrail']['events_scanned']} scanned, "
              f"{r['cloudtrail']['flagged']} flagged) GuardDuty={r['guardduty']['status']} ({r['guardduty']['findings']} findings)")
        for e in r['errors'] + r['warnings']:
            print('  !', e)
    for e in errors:
        print('  !', e)
    print(f"\nStatus: {status} | risk {report['risk_score']}/100 | HTML: {args.output} | JSON: {json_path}")
    if report['inspect_next']:
        print('\nInspect next:')
        for i, g in enumerate(report['inspect_next'][:10], 1):
            print(f"  {i:>2}. [{g['severity']}] {g['title']} - {g['who']} ({g['count']}x, {', '.join(g['regions'])})")
            print(f"      {g['examples'][0][:160]}")
    elif status == 'NO_FLAGGED_ACTIVITY':
        print('Suggested update: AWS (GuardDuty, CloudTrail, CloudWatch Logs, selected regions): no suspicious activity '
              'at MEDIUM or above in the reviewed window within the checks performed.')
    return 0 if status == 'NO_FLAGGED_ACTIVITY' else 1


if __name__ == '__main__':
    sys.exit(main())
