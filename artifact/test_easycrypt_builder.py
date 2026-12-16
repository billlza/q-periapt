"""Exercise the local Docker bootstrap contract without a daemon or network."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent
ERROR = ('ERROR: Error response from daemon: error from registry: failed to resolve reference '
         '"docker.io/moby/buildkit:buildx-stable-1": failed to authorize: failed to fetch '
         'oauth token: unexpected status from POST request to https://auth.docker.io/token: '
         '429 Too Many Requests')


class BuildkitBootstrapTests(unittest.TestCase):
    def invoke(self, diagnostic, failures, code, attempts, delays):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            for name, body in {
                'docker': """case "$*" in
                'buildx version') exit 0 ;;
                'buildx create --name qp-easycrypt --driver docker-container') echo create >> steps ;;
                'buildx inspect --bootstrap --builder qp-easycrypt')
                    echo inspect >> steps
                    if [ "$(grep -c inspect steps)" -le "$FAILURES" ]; then
                        cat failure >&2
                        exit 31
                    fi
                    echo ready ;;
                *) exit 74 ;;
                esac
                """,
                'sleep': 'echo "$1" >> steps',
            }.items():
                p = path / name
                p.write_text("#!/bin/sh\n" + body + "\n")
                p.chmod(0o755)
            (path / "failure").write_text(diagnostic + "\n")
            env = dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"], FAILURES=str(failures))
            result = subprocess.run(["bash", str(ROOT / "easycrypt-builder.sh")], env=env,
                                    cwd=path, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, code, result.stderr)
            calls = (path / "steps").read_text().splitlines()
            self.assertEqual([x for x in calls if x in ("create", "inspect")],
                             ["create"] + ["inspect"] * attempts)
            self.assertEqual([int(x) for x in calls if x.isdigit()], delays)
            if not code:
                self.assertIn("ready", result.stdout)

    def test_boot_once(self):
        self.invoke("", 0, 0, 1, [])

    def test_reuse_builder_for_observed_throttle(self):
        self.invoke("#1 " + ERROR + "\n" + ERROR, 1, 0, 2, [20])
        self.invoke(ERROR, 2, 0, 3, [20, 60])

    def test_preserve_failure_at_bound(self):
        self.invoke(ERROR, 3, 31, 3, [20, 60])

    def test_unrelated_errors_do_not_retry(self):
        for value in (ERROR.replace("429", "403"), ERROR.replace("moby/", "other/"),
                      ERROR.replace("auth.docker.io", "registry.invalid"),
                      ERROR + "\n#3 ERROR: denied", "ERROR: 429 Too Many Requests", ""):
            with self.subTest(value=value):
                self.invoke(value, 1, 31, 1, [])
