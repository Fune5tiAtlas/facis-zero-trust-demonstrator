"""Every field the rendered chart sets must be on the live object with the same value (read-only)."""
import json, subprocess, sys, yaml
rendered, kubeconfig = sys.argv[1], sys.argv[2]
def missing(want, have, path):
    if isinstance(want, dict):
        if not isinstance(have, dict): return [path]
        return [m for k, v in want.items() for m in missing(v, have.get(k), path + '.' + str(k))]
    if isinstance(want, list):
        if not isinstance(have, list) or len(have) != len(want): return [path]
        return [m for i, v in enumerate(want) for m in missing(v, have[i], path + '[' + str(i) + ']')]
    return [] if str(want) == str(have) else [path]
bad = 0
for doc in yaml.safe_load_all(open(rendered)):
    if not doc: continue
    kind, name = doc['kind'], doc['metadata']['name']
    live = json.loads(subprocess.run(['kubectl', '--kubeconfig', kubeconfig, '--request-timeout=20s', '-n', 'ztd-orce',
        'get', kind, name, '-o', 'json', '--show-managed-fields'], capture_output=True, text=True, check=True).stdout)
    diff = missing({'spec': doc['spec'], 'labels': doc['metadata'].get('labels', {})},
                   {'spec': live['spec'], 'labels': live['metadata'].get('labels', {})}, '')
    managers = sorted({m['manager'] + '/' + m['operation'] for m in live['metadata'].get('managedFields', [])})
    print(f"{kind}/{name}: {'every rendered field is on the live object' if not diff else 'DIFFERS at ' + ', '.join(diff)}; field managers: {', '.join(managers)}")
    bad += bool(diff)
sys.exit(1 if bad else 0)
