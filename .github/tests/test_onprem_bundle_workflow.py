"""Self-tests for .github/workflows/onprem-bundle.yml (the on-demand on-prem bundle build, docs/onprem/INSTALL.md).
What they pin: it runs only on workflow_dispatch (never on a PR or push); no permission beyond reading the repository;
every action pinned by commit; no input expression inside a shell script (inputs reach run: through env:); it calls
scripts/onprem/build-bundle.sh with --api-url and --out; the artifact expires and a missing file fails; no secret.
Run: python3 -m unittest discover -s .github/tests -v
"""
import re
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
WF_PATH = ROOT / ".github" / "workflows" / "onprem-bundle.yml"
WF = WF_PATH.read_text(encoding="utf-8")
CODE = "\n".join(line for line in WF.splitlines() if not line.lstrip().startswith("#"))
def top_level(name: str) -> str:
    """The block of top-level key `name` (its line and the indented lines below it)."""
    m = re.search(rf"^{name}:.*\n(?:(?:[ \t].*)?\n)*", CODE + "\n", re.M)
    assert m, name
    return m.group(0)
def run_blocks() -> list[str]:
    """The shell script of every `run:` step (block scalars and one-line runs)."""
    lines = CODE.splitlines()
    blocks = []
    for i, line in enumerate(lines):
        m = re.match(r"^(\s*)(?:- )?run:\s*(.*)$", line)
        if not m:
            continue
        indent, rest = len(m.group(1)), m.group(2)
        if rest and rest[0] not in "|>":
            blocks.append(rest)
            continue
        body = []
        for nxt in lines[i + 1:]:
            if nxt.strip() and len(nxt) - len(nxt.lstrip()) <= indent:
                break
            body.append(nxt)
        blocks.append("\n".join(body))
    return blocks
class Trigger(unittest.TestCase):
    def test_the_only_trigger_is_workflow_dispatch(self):
        on = top_level("on")
        self.assertEqual(re.findall(r"^  ([a-z_]+):", on, re.M), ["workflow_dispatch"])
        for event in ("pull_request", "pull_request_target", "push", "schedule", "workflow_call", "workflow_run"):
            with self.subTest(event):
                self.assertNotRegex(CODE, rf"(?m)^\s*{event}:")
    def test_inputs(self):
        on = top_level("on")
        self.assertEqual(re.findall(r"^      ([a-z_]+):", on, re.M), ["ref", "api_url"])
        self.assertRegex(on, r"\n      ref:\n(?:        .*\n)*?        default: dev\n")
        self.assertRegex(on, r"\n      api_url:\n(?:        .*\n)*?        required: true\n")
class Permissions(unittest.TestCase):
    def test_top_level_permissions_are_empty(self):
        self.assertRegex(CODE, r"(?m)^permissions: \{\}$")
    def test_the_job_may_only_read_contents(self):
        blocks = re.findall(r"(?m)^    permissions:\n((?:      .*\n)+)", CODE)
        self.assertEqual(blocks, ["      contents: read\n"])
        self.assertEqual(len(re.findall(r"(?m)^\s*permissions:", CODE)), 2)  # top level + the one job
        self.assertNotIn("write", "".join(blocks))
    def test_no_secret_is_used(self):
        self.assertNotIn("secrets.", CODE)
        self.assertNotIn("secrets:", CODE)
    def test_checkout_does_not_keep_the_token(self):
        self.assertRegex(CODE, r"uses: actions/checkout@[0-9a-f]{40}[^\n]*\n        with:\n(?:          .*\n)*?"
                               r"          persist-credentials: false\n")
class Pinning(unittest.TestCase):
    def test_every_action_is_pinned_by_commit(self):
        uses = re.findall(r"(?m)^\s*(?:- )?uses:\s*(\S+)", CODE)
        self.assertTrue(uses)
        for ref in uses:
            with self.subTest(ref):
                self.assertRegex(ref, r"^[\w.-]+/[\w.-]+(?:/[\w./-]+)?@[0-9a-f]{40}$")
class Scripts(unittest.TestCase):
    def test_no_expression_inside_a_run_script(self):
        blocks = run_blocks()
        self.assertGreaterEqual(len(blocks), 5)
        for script in blocks:
            with self.subTest(script.strip().splitlines()[0] if script.strip() else "<empty>"):
                self.assertNotIn("${{ inputs.", script)
                self.assertNotIn("${{ github.event.inputs.", script)
                self.assertNotIn("${{", script)  # stricter: every value reaches the shell through env:
    def test_api_url_is_validated_before_the_build(self):
        scripts = run_blocks()
        check = next(i for i, s in enumerate(scripts) if "=~ ^https://[a-z0-9.-]+(:[0-9]{1,5})?$" in s)
        build = next(i for i, s in enumerate(scripts) if "build-bundle.sh" in s)
        self.assertLess(check, build)
        self.assertRegex(CODE, r"(?m)^      API_URL: \$\{\{ inputs\.api_url \}\}$")
    def test_build_bundle_gets_api_url_and_out(self):
        call = [s for s in run_blocks() if "scripts/onprem/build-bundle.sh" in s]
        self.assertEqual(len(call), 1)
        self.assertRegex(call[0], r'scripts/onprem/build-bundle\.sh --api-url "\$\{API_URL\}" --out "\$\{OUT\}"')
    def test_the_containerd_image_store_is_enabled_and_checked(self):
        script = next(s for s in run_blocks() if "containerd-snapshotter" in s)
        self.assertIn("sudo systemctl restart docker", script)
        self.assertIn("io.containerd.snapshotter.v1", script)
class Job(unittest.TestCase):
    def test_runner_timeout_and_concurrency(self):
        self.assertRegex(CODE, r"(?m)^    runs-on: ubuntu-24\.04$")
        self.assertRegex(CODE, r"(?m)^    timeout-minutes: 240$")
        concurrency = top_level("concurrency")
        self.assertIn("inputs.ref", concurrency)
        self.assertIn("inputs.api_url", concurrency)
        self.assertIn("cancel-in-progress: false", concurrency)
    def test_the_artifact_expires_and_a_missing_file_fails(self):
        m = re.search(r"uses: actions/upload-artifact@[0-9a-f]{40}[^\n]*\n        with:\n((?:          .*\n)+)", CODE)
        self.assertIsNotNone(m)
        upload = m.group(1)
        self.assertRegex(upload, r"(?m)^          retention-days: [1-9]\d*$")
        self.assertRegex(upload, r"(?m)^          if-no-files-found: error$")
        self.assertRegex(upload, r"(?m)^          compression-level: 0$")
        for suffix in (".tar\n", ".tar.sha256\n", "/MANIFEST.json\n"):
            with self.subTest(suffix.strip()):
                self.assertIn(suffix, upload)
if __name__ == "__main__":
    unittest.main()
