"""Read-only completeness and provenance checks for the reviewed scan snapshot."""
from pathlib import Path
from collections import Counter
import json, hashlib

a = Path(__file__).resolve().parent
data = json.loads((a / 'triage-items.json').read_text(encoding='utf-8'))
rows = data['findings']
load = lambda p: json.loads((a / p).read_text(encoding='utf-8-sig'))
s, g, t = load('before/semgrep.json'), load('before/gitleaks.json'), load('before/trivy-sca.json')
expected = {('Semgrep', str(i)) for i in range(len(s['results']))}
expected |= {('Gitleaks', str(i)) for i in range(len(g))}
expected |= {('Trivy', f'Results/{ri}/Vulnerabilities/{vi}') for ri, r in enumerate(t['Results']) for vi, _ in enumerate(r.get('Vulnerabilities', []))}
actual = [(r['tool'], str(r['source_index'])) for r in rows]
assert len(actual) == len(set(actual)) == 98
assert set(actual) == expected
for r in rows:
    assert all(r.get(k) for k in ['reason', 'evidence', 'next_action', 'verdict', 'applicability'])
    if r['tool'] == 'Semgrep':
        f = s['results'][r['source_index']]
        assert r['rule'] == f['check_id'] and r['location'] == f"{f['path']}:{f['start']['line']}"
    elif r['tool'] == 'Gitleaks':
        f = g[r['source_index']]
        assert r['rule'] == f['RuleID'] and r['location'] == f"{f['File']}:{f['StartLine']}"
    else:
        _, ri, _, vi = r['source_index'].split('/')
        f = t['Results'][int(ri)]['Vulnerabilities'][int(vi)]
        assert r['rule'] == f['VulnerabilityID'] and r['location'] == f"{f['PkgName']}@{f['InstalledVersion']}"
    assert not any(k in r for k in ['Secret', 'Match'])
def sast_key(x):
    # Semgrep prepends the location of the rule YAML to otherwise identical IDs.
    rule = x['check_id']
    for prefix in ['out.', 'rgr22.audit.before.']:
        if rule.startswith(prefix): rule = rule[len(prefix):]
    return rule, x['path']
assert Counter(map(sast_key, s['results'])) == Counter(map(sast_key, load('after/semgrep.json')['results']))
def sca_keys(report):
    return Counter((v['PkgName'], v['InstalledVersion'], v['VulnerabilityID']) for result in report['Results'] for v in result.get('Vulnerabilities', []))
assert sca_keys(t) == sca_keys(load('after/trivy-sca.json'))
# Commit and tree reports have different metadata; compare source-relative rule occurrences.
def secret_keys(report):
    return Counter((r['RuleID'], r['File'].removeprefix('/snapshot/'), r['StartLine']) for r in report)
assert secret_keys(g) == secret_keys(load('after/gitleaks.json'))
v = load('triage-validation.json')
for name, digest in v['raw_report_sha256'].items():
    assert hashlib.sha256((a / name).read_bytes()).hexdigest() == digest
classes = set((a/'triage-evidence/class-presence.txt').read_text(encoding='utf-8').splitlines())
for name in ['javax/sql/rowset/BaseRowSet.class', 'com/sun/tools/javac/processing/JavacProcessingEnvironment$NameProcessIterator.class', 'sun/reflect/annotation/AnnotationInvocationHandler.class', 'com/sun/jndi/ldap/LdapBindingEnumeration.class', 'com/sun/jndi/ldap/LdapSearchEnumeration.class', 'com/sun/jndi/toolkit/dir/ContextEnumerator.class', 'javax/swing/UIDefaults$ProxyLazyValue.class']:
    assert name in classes, name
print('PASS: 98/98 source bindings; no omissions or duplicate bindings; unchanged scan hashes; before/after rule occurrences match; required class-presence assertions match.')
