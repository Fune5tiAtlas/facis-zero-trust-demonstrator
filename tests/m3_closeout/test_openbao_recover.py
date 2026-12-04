import hashlib
import importlib.util
import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

PATH = Path(__file__).resolve().parents[2] / 'scripts/m3-closeout/openbao_recover.py'
spec = importlib.util.spec_from_file_location('openbao_recover', PATH)
recover = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recover)


class Record:
    def __init__(self):
        self.steps = []

    def event(self, step, **fields):
        self.steps.append(step)


class API:
    def __init__(self, fail_policy=False, active=False):
        self.calls = []
        self.fail_policy = fail_policy
        self.active = active

    def call(self, method, path, data=None, token=None, accepted=(200, 204)):
        self.calls.append((method, path))
        if self.fail_policy and method == 'DELETE' and path.startswith('sys/policies/'):
            raise RuntimeError('injected policy removal failure')
        if path == 'sys/generate-root/attempt':
            return 200, {'started': self.active}
        if path == 'secret/data/ztd-fixture/canary':
            return 200, {'data': {'preserved': True}}
        return (403 if accepted == (403,) else 200), {}


class RecoveryTests(unittest.TestCase):
    def test_kubectl_raw_delete_preserves_uid_precondition(self):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_DELETE(self):
                if self.headers.get('Transfer-Encoding') == 'chunked':
                    body = bytearray()
                    while True:
                        size = int(self.rfile.readline().split(b';')[0], 16)
                        if not size:
                            self.rfile.readline()
                            break
                        body.extend(self.rfile.read(size))
                        self.rfile.read(2)
                else:
                    body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
                requests.append((self.path, json.loads(body)))
                payload = b'{"kind":"Status","apiVersion":"v1","status":"Success","code":200}'
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        server = HTTPServer(('127.0.0.1', 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                config = Path(directory) / 'client.json'
                config.write_text(json.dumps({'apiVersion':'v1','kind':'Config',
                    'clusters':[{'name':'test','cluster':{'server':'http://127.0.0.1:'+str(server.server_port)}}],
                    'contexts':[{'name':'test','context':{'cluster':'test','user':'test'}}],
                    'users':[{'name':'test','user':{}}], 'current-context':'test'}))
                options = {'apiVersion':'v1','kind':'DeleteOptions','preconditions':{'uid':'owned-pod-uid'}}
                result = subprocess.run([os.environ['M3_KUBECTL'], '--kubeconfig', str(config),
                    'delete','--raw','/api/v1/namespaces/test/pods/test','-f','-'],
                    input=json.dumps(options),capture_output=True,text=True)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(requests, [('/api/v1/namespaces/test/pods/test', options)])
        finally:
            server.shutdown()
            server.server_close()
            worker.join()

    def test_foreign_generation_attempt_is_not_cancelled(self):
        with tempfile.TemporaryDirectory() as directory:
            api = API(active=True)
            provision = recover.Provision(api, 'test-share', Path(directory), Record())
            with self.assertRaisesRegex(RuntimeError, 'another root generation'):
                provision.generate()
            provision.cleanup()
            self.assertEqual(api.calls, [('GET', 'sys/generate-root/attempt')])

    def test_success_revokes_root_and_preserves_orphan_tokens(self):
        with tempfile.TemporaryDirectory() as directory:
            api, record = API(), Record()
            provision = recover.Provision(api, 'test-share', Path(directory), record)
            provision.root = 'test-only'
            provision.accessors = {'temporary-root': 'root-reference', 'connector': 'connector-reference'}
            provision.success = True
            provision.cleanup()
            self.assertIsNone(provision.root)
            self.assertEqual(api.calls, [('POST', 'auth/token/revoke-self'), ('GET', 'auth/token/lookup-self')])
            self.assertIn('temporary-administrator-revoked-and-refused', record.steps)

    def test_policy_cleanup_failure_still_revokes_root_and_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            api, record = API(fail_policy=True), Record()
            provision = recover.Provision(api, 'test-share', Path(directory), record)
            provision.root = 'test-only'
            provision.accessors = {'connector': 'connector-reference'}
            provision.policies = ['ztd-m3-connector']
            with self.assertRaisesRegex(RuntimeError, 'cleanup incomplete'):
                provision.cleanup()
            self.assertIn(('POST', 'auth/token/revoke-accessor'), api.calls)
            self.assertIn(('POST', 'auth/token/revoke-self'), api.calls)
            self.assertIn('cleanup-failed', record.steps)

    def test_timed_out_apply_is_reconciled_before_exit(self):
        with tempfile.TemporaryDirectory() as directory:
            obj = recover.Cluster.__new__(recover.Cluster)
            obj.args = SimpleNamespace(plan=Path(directory))
            obj.record = Record()
            obj.base = ['kubectl']
            obj.modified = obj.restart_attempted = False
            obj.provision = None
            obj.api = API()
            obj.verify_token = 'test-only'
            obj.preflight = lambda: None
            obj.disconnect = lambda: None
            obj.share = 'test-share'
            obj.fixture_hash = hashlib.sha256(json.dumps({'preserved': True}, sort_keys=True).encode()).hexdigest()
            obj.plan = {'field': 'config', 'temporarySHA256': hashlib.sha256(b'temporary').hexdigest(),
                        'beforeSHA256': hashlib.sha256(b'original').hexdigest()}
            current = ['temporary']
            obj.get = lambda *_: {'data': {'config': current[0]}}
            restored = []

            def command(argv, data=None):
                if str(argv[-1]).endswith('enable.patch.json'):
                    raise RuntimeError('injected transport timeout after write')
                if str(argv[-1]).endswith('restore.patch.json'):
                    current[0] = 'original'
                    restored.append(True)
                    return ''
                raise AssertionError('unexpected command')

            with patch.object(recover, 'run', command):
                with self.assertRaisesRegex(RuntimeError, 'transport timeout'):
                    obj.execute()
            self.assertTrue(restored)
            self.assertFalse(obj.modified)
            self.assertIn('original-configuration-health-and-endpoint-restored', obj.record.steps)


class KubeAPI:
    """sys/auth without kubernetes/; role reads answer what was written; optional role-write failure."""
    def __init__(self, fail_role=False, foreign=False):
        self.calls, self.roles, self.fail_role, self.foreign = [], {}, fail_role, foreign

    def call(self, method, path, data=None, token=None, accepted=(200, 204)):
        self.calls.append((method, path))
        if path.startswith('sys/policies/acl/'):
            role = path.rsplit('ztd-m3-', 1)[1]
            return 200, {'data': {'policy': (recover.REPO / ('deployment/m3/openbao-' + role + '.hcl')).read_text()}}
        if path == 'sys/auth':
            return 200, {'data': {'token/': {'type': 'token'}, **({'kubernetes/': {'type': 'jwt'}} if self.foreign else {})}}
        if path == 'auth/kubernetes/config':
            return 200, {'data': dict(recover.KUBE_CONFIG)}
        if path == 'auth/kubernetes/role?list=true':
            return 200, {'data': {'keys': list(self.roles)}}
        if path.startswith('auth/kubernetes/role/'):
            name = path.rsplit('/', 1)[1]
            if method == 'POST':
                if self.fail_role and self.roles:
                    raise RuntimeError('injected role failure')
                self.roles[name] = data
            return 200, {'data': self.roles.get(name, {})}
        return 200, {}


class KubernetesAuthTests(unittest.TestCase):
    def provision(self, api, directory):
        p = recover.Provision(api, 'test-share', Path(directory), Record(), kube_auth=True)
        p.root = 'test-only'
        return p

    def test_two_roles_bound_to_namespace_account_audience_and_reviewed_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            api = KubeAPI()
            p = self.provision(api, directory)
            p.configure_kubernetes_auth()
            self.assertTrue(p.auth_enabled)
            self.assertIn(('POST', 'sys/auth/kubernetes'), api.calls)
            self.assertEqual(api.roles['ztd-m3-connector'], {
                'bound_service_account_names': ['ztd-connector'], 'bound_service_account_namespaces': ['ztd-m3-b'],
                'audience': 'openbao', 'token_policies': ['ztd-m3-connector'], 'token_ttl': 3600, 'token_max_ttl': 3600})
            self.assertEqual(api.roles['ztd-m3-token-store']['bound_service_account_names'], ['ztd-token-store'])
            self.assertFalse(any(path.startswith('auth/token/create') for _, path in api.calls))

    def test_failure_removes_written_roles_and_the_new_method_then_revokes_admin(self):
        with tempfile.TemporaryDirectory() as directory:
            api = KubeAPI(fail_role=True)
            p = self.provision(api, directory)
            with self.assertRaisesRegex(RuntimeError, 'injected role failure'):
                p.configure_kubernetes_auth()
            p.cleanup()
            self.assertIn(('DELETE', 'auth/kubernetes/role/ztd-m3-connector'), api.calls)
            self.assertIn(('DELETE', 'sys/auth/kubernetes'), api.calls)
            self.assertIn(('POST', 'auth/token/revoke-self'), api.calls)
            self.assertIsNone(p.root)

    def test_foreign_method_at_the_path_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            api = KubeAPI(foreign=True)
            p = self.provision(api, directory)
            with self.assertRaisesRegex(RuntimeError, 'another type'):
                p.configure_kubernetes_auth()
            self.assertFalse(api.roles)


if __name__ == '__main__':
    unittest.main()
