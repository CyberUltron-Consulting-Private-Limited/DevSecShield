"""Every job of every workflow runs on GitHub-hosted runners (owner decision, 2026-12-03; deploy/staging/README.md,
"Runners"): ubuntu-latest, or ubuntu-24.04-arm for the native arm64 image builds. No workflow names the retired
self-hosted runners (dss-vm), a self-hosted label, or a step that runs only on a self-hosted runner.

Run: python3 -m unittest discover -s .github/tests -v
"""

import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / "workflows"
# GitHub-hosted labels a job may run on.
HOSTED = {"ubuntu-latest", "ubuntu-24.04-arm"}
# runs-on values that resolve to one of HOSTED: the reusable suites' input (empty -> ubuntu-latest; checked below),
# and publish-ghcr's architecture matrix (its `runner:` values are checked below).
EXPRESSIONS = {
    "${{ inputs.runs-on || 'ubuntu-latest' }}",
    "${{ matrix.platform.runner }}",
}
# Labels that only a self-hosted runner has (GitHub's documented self-hosted labels, and the retired dss-vm).
SELF_HOSTED = re.compile(r"\b(dss-vm|self-hosted)\b")


def workflow_texts() -> dict[str, str]:
    return {wf.name: wf.read_text(encoding="utf-8") for wf in sorted(WORKFLOWS.glob("*.yml"))}


def runs_on() -> list[tuple[str, int, str]]:
    """(file, line, value) of every job's runs-on (input definitions, which end the line, are left out)."""
    out = []
    for name, text in workflow_texts().items():
        for n, line in enumerate(text.splitlines(), 1):
            m = re.match(r"^    runs-on: (.+)$", line)
            if m:
                out.append((name, n, m.group(1)))
    return out


class Runners(unittest.TestCase):
    def test_every_job_runs_on_a_github_hosted_runner(self):
        found = runs_on()
        self.assertGreater(len(found), 30)
        for name, n, value in found:
            self.assertIn(value, HOSTED | EXPRESSIONS, f"{name}:{n} runs-on: {value}")

    def test_no_job_lists_runs_on_labels(self):
        # A list or group (`runs-on: [self-hosted, linux]`, `runs-on:\n  group: ...`) is how a self-hosted runner is
        # usually chosen; none is used.
        for name, text in workflow_texts().items():
            self.assertNotRegex(text, r"\n    runs-on:\s*(\[|\n)", name)

    def test_no_workflow_names_dss_vm_or_a_self_hosted_label(self):
        # Not in runs-on, a matrix, an expression or a builder name (dss-vm-builder). Comments may say "self-hosted"
        # in prose, but never in an expression or a label list.
        for name, text in workflow_texts().items():
            with self.subTest(name):
                self.assertNotIn("dss-vm", text)
                self.assertNotIn("runner.environment == 'self-hosted'", text)
                for n, line in enumerate(text.splitlines(), 1):
                    code = line.split("#", 1)[0]
                    self.assertIsNone(SELF_HOSTED.search(code), f"{name}:{n}: {line.strip()}")

    def test_the_architecture_matrix_names_github_runners_only(self):
        text = (WORKFLOWS / "publish-ghcr.yml").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"runner: (\S+)\}", text), ["ubuntu-latest", "ubuntu-24.04-arm"])
        for name, text in workflow_texts().items():
            for value in re.findall(r"\brunner: ([^\s}]+)", text):
                self.assertIn(value, HOSTED, f"{name}: matrix runner {value}")

    def test_the_reusable_runs_on_inputs_default_to_empty(self):
        # An empty input falls back to ubuntu-latest; any other default (even a quoted "") is a label no runner
        # has, and the job waits in the queue for ever.
        for name in ("reusable-python-tests.yml", "reusable-frontend.yml"):
            text = (WORKFLOWS / name).read_text(encoding="utf-8")
            block = re.search(r"\n      runs-on:\n((?:        .*\n)+)", text)
            self.assertIsNotNone(block, name)
            self.assertIn('        default: ""\n', block.group(1), name)

    def test_no_caller_passes_a_runner_to_the_reusable_suites(self):
        # `with: runs-on:` would bypass the default above.
        for name, text in workflow_texts().items():
            self.assertNotRegex(text, r"\n {6,}runs-on: \S", name)

    def test_actionlint_knows_no_self_hosted_label(self):
        # With no custom label, actionlint rejects `runs-on: dss-vm` (or any other unknown label) in CI.
        config = (WORKFLOWS.parent / "actionlint.yaml").read_text(encoding="utf-8")
        self.assertIn("self-hosted-runner:\n  labels: []\n", config)
        self.assertNotIn("dss-vm", config)

    def test_deploy_staging_builds_within_the_hosted_runner(self):
        # GitHub's runner has no persistent BuildKit cache, 4 CPUs and about 15 GB free, so the build frees disk,
        # sets up buildx on the runner's Docker and builds one image at a time (as runs up to 43871384514 did).
        text = (WORKFLOWS / "deploy-staging.yml").read_text(encoding="utf-8")
        runs = [line.strip() for line in text.splitlines() if line.startswith("    runs-on:")]
        self.assertEqual(runs, ["runs-on: ubuntu-latest"] * 2)
        build = text.split("\n  build:\n", 1)[1].split("\n  deploy:\n", 1)[0]
        self.assertIn("- name: Free disk space\n", build)
        self.assertIn("uses: docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069 # v4.4.1", build)
        self.assertIn("driver: docker", build)
        self.assertIn('DSS_BUILD_JOBS: "1"', build)
        self.assertLess(build.index("- name: Free disk space"), build.index("- name: Build images"))
        self.assertLess(build.index("setup-buildx-action"), build.index("- name: Build images"))

    def test_image_jobs_set_up_their_own_builder(self):
        # No shared long-lived builder: every job that builds sets up buildx itself, before it builds.
        publish = (WORKFLOWS / "publish-ghcr.yml").read_text(encoding="utf-8")
        build = publish.split("\n  build:\n", 1)[1].split("\n  merge:\n", 1)[0]
        self.assertNotIn("builder:", build)
        self.assertLess(build.index("setup-buildx-action@"), build.index("build-push-action@"))
        self.assertIn("if: matrix.image.free-disk-space\n", build)
        chola = (WORKFLOWS / "chola-prod-images.yml").read_text(encoding="utf-8")
        self.assertIn("BUILDER: ${{ steps.buildx.outputs.name }}\n", chola)
        self.assertLess(chola.index("- name: Free disk space"), chola.index("- name: Set up Docker Buildx"))
        self.assertNotIn("runner.environment", chola)

    def test_nightly_waves_install_their_system_packages(self):
        text = (WORKFLOWS / "cbom-waves-nightly.yml").read_text(encoding="utf-8")
        self.assertIn("sudo apt-get install -y -q --no-install-recommends softhsm2 poppler-utils", text)
        self.assertNotIn("runner.environment", text)

    def test_ct_live_stays_on_one_fresh_address_per_job(self):
        # Cert Spotter counts queries per source address and the quota job spends it, so every job needs its own.
        text = (WORKFLOWS / "cbom-ct-live.yml").read_text(encoding="utf-8")
        runs = [line.strip() for line in text.splitlines() if line.startswith("    runs-on:")]
        self.assertEqual(runs, ["runs-on: ubuntu-latest"] * 4)


if __name__ == "__main__":
    unittest.main()
