"""Every job runs on the self-hosted runners (label dss-vm) except a fork's pull request, which gets GitHub's
ubuntu-latest, the arm64 image builds, and the Certificate Transparency live proof (deploy/staging/README.md,
"Self-hosted runners").

Temporary (dss-vm offline, 2026-11-30): PR CI / reusable PR workflows may also use a bare `ubuntu-latest`
or `${{ inputs.runs-on || 'ubuntu-latest' }}` so same-repo PRs are not stuck behind offline self-hosted runners.
Run: python3 -m unittest discover -s .github/tests -v
"""

import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / "workflows"
FORK_AWARE = ("github.event.pull_request && github.event.pull_request.head.repo.full_name != github.repository"
              " && 'ubuntu-latest' || 'dss-vm'")
ALLOWED = {
    "dss-vm",
    "ubuntu-latest",  # temporary: PR CI while dss-vm is offline
    "${{ " + FORK_AWARE + " }}",
    "${{ inputs.runs-on || (" + FORK_AWARE + ") }}",
    "${{ inputs.runs-on || 'ubuntu-latest' }}",  # temporary: reusable PR suites
    "${{ matrix.platform.runner }}",
}


def runs_on() -> list[tuple[str, int, str]]:
    """(file, line, value) of every job's runs-on (input definitions, which end the line, are left out)."""
    out = []
    for wf in sorted(WORKFLOWS.glob("*.yml")):
        for n, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
            m = re.match(r"^    runs-on: (.+)$", line)
            if m:
                out.append((wf.name, n, m.group(1)))
    return out


class Runners(unittest.TestCase):
    def test_every_job_runs_on_dss_vm_or_the_fork_expression(self):
        found = runs_on()
        self.assertGreater(len(found), 20)
        for name, n, value in found:
            if name == "cbom-ct-live.yml":
                self.assertEqual(value, "ubuntu-latest", f"{name}:{n} runs-on: {value}")
                continue
            self.assertIn(value, ALLOWED, f"{name}:{n} runs-on: {value}")

    def test_deploy_staging_runs_on_github_hosted_while_dss_vm_is_offline(self):
        # Temporary (dss-vm offline, 2026-12-01): a promotion to staging must not wait for a runner that never comes.
        # GitHub's runner has no persistent BuildKit cache, 4 CPUs and about 15 GB free, so the build frees disk,
        # sets up buildx on the runner's Docker and builds one image at a time (as runs up to 43871384514 did).
        # Revert this test with the workflow change when dss-vm is back.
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

    def test_ct_live_stays_off_the_shared_runner_address(self):
        # Cert Spotter counts queries per source address. dss-vm is one address for every job, and the quota job
        # spends it, so a same-repo pull request on dss-vm cannot compare collector rows with the provider.
        text = (WORKFLOWS / "cbom-ct-live.yml").read_text(encoding="utf-8")
        runs = [line.strip() for line in text.splitlines() if line.startswith("    runs-on:")]
        self.assertEqual(runs, ["runs-on: ubuntu-latest"] * 4)

    def test_only_the_arm64_builds_name_a_github_runner(self):
        text = (WORKFLOWS / "publish-ghcr.yml").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"runner: (\S+)\}", text), ["dss-vm", "ubuntu-24.04-arm"])

    def test_the_reusable_runs_on_inputs_default_to_empty(self):
        # An empty input falls back to the expression above; any other default (even a quoted "") is a label no
        # runner has, and the job waits in the queue for ever.
        for name in ("reusable-python-tests.yml", "reusable-frontend.yml"):
            text = (WORKFLOWS / name).read_text(encoding="utf-8")
            block = re.search(r"\n      runs-on:\n((?:        .*\n)+)", text)
            self.assertIsNotNone(block, name)
            self.assertIn('        default: ""\n', block.group(1), name)

    def test_the_label_is_declared_for_actionlint(self):
        config = (WORKFLOWS.parent / "actionlint.yaml").read_text(encoding="utf-8")
        self.assertRegex(config, r"self-hosted-runner:\n(?:  .*\n)*    - dss-vm\n")


if __name__ == "__main__":
    unittest.main()
