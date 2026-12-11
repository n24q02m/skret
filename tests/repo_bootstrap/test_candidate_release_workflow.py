from __future__ import annotations

import re
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
CD_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "cd.yml"
BSR_REPO = "n24q02m/better-semantic-release"


class CandidateReleaseWorkflowTests(unittest.TestCase):
    def workflow(self) -> str:
        return CD_WORKFLOW.read_text(encoding="utf-8")

    def test_release_lane_is_dispatch_only_and_has_lanes(self) -> None:
        workflow = self.workflow()
        trigger_block = workflow.split("permissions:", 1)[0]
        self.assertIn("workflow_dispatch:", trigger_block)
        # Release is manual dispatch only: no push trigger may cut a release.
        self.assertNotRegex(trigger_block, r"(?m)^  push:")
        self.assertNotIn("pull_request:", trigger_block)
        self.assertIn("RELEASE_TYPE: ${{ inputs.release_type }}", trigger_block)
        release_type = trigger_block.split("release_type:", 1)[1].split("\nenv:", 1)[0]
        self.assertIn("type: choice", release_type)
        self.assertIn("required: true", release_type)
        self.assertRegex(release_type, r"options:\n\s+- beta\n\s+- stable")
        self.assertNotIn("default:", release_type)
        # Release lane only runs on dispatch; schedule and
        # branch_protection_rule triggers are not allowed (CI policy D5-D8).
        self.assertNotIn("schedule:", trigger_block)
        self.assertNotIn("branch_protection_rule:", trigger_block)
        self.assertIn("if: github.event_name == 'workflow_dispatch'", workflow)
        self.assertNotIn("event_name == 'push'", workflow)
        self.assertIn(
            "name: ${{ inputs.release_type == 'beta' && 'beta-publish' "
            "|| 'stable-publish' }}",
            workflow,
        )
        self.assertIn("group: skret-release-prepare", workflow)
        self.assertIn("cancel-in-progress: false", workflow)
        self.assertIn("\n  prepare:", workflow)
        self.assertIn("\n  publish:", workflow)
        self.assertIn("\n  installer-smoke:", workflow)

    def test_workflow_dir_holds_only_ci_and_cd(self) -> None:
        names = sorted(path.name for path in CD_WORKFLOW.parent.glob("*.y*ml"))
        self.assertEqual(names, ["cd.yml", "ci.yml"])

    def test_update_taps_is_isolated_from_the_release_lane(self) -> None:
        workflow = self.workflow()
        self.assertRegex(
            workflow, r"options:\n\s+- beta\n\s+- stable\n\s+- update-taps"
        )
        taps = workflow.split("\n  taps:\n", 1)[1]
        self.assertIn(
            "inputs.release_type == 'update-taps'", taps.split("steps:", 1)[0]
        )
        for lane in ("triage", "render", "analysis"):
            head = workflow.split(f"\n  {lane}:\n", 1)[1].split("steps:", 1)[0]
            self.assertIn("inputs.release_type != 'update-taps'", head)

    def test_prepare_is_credential_free_and_builds_without_publication(self) -> None:
        prepare, publish = self.workflow().split("\n  publish:", 1)
        self.assertIn("contents: read", prepare)
        self.assertNotIn("contents: write", prepare)
        self.assertNotIn("environment:", prepare)
        for flag in ("commit: true", "tag: true", "push: false", "vcs_release: false"):
            self.assertIn(flag, prepare)
        self.assertNotIn("no_operation_mode: true", prepare)
        self.assertIn(
            "args: release --clean --skip=publish -f .goreleaser.prepare.yaml",
            prepare,
        )
        for marker in (
            "secrets.",
            "gh release",
            "docker push",
            "wrangler containers push",
            "command: deploy",
        ):
            self.assertNotIn(marker, prepare)
        self.assertIn("contents: write", publish)

    def test_release_uses_exact_signed_g1_actions(self) -> None:
        workflow = self.workflow()
        # Renovate bumps the digest, so check the pin shape instead of one SHA:
        # a full commit SHA with a release tag comment, identical at every call
        # site of the version action and the publish action.
        pin_tail = r"@([0-9a-f]{40}) # (v\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)"
        version_pins = re.findall(rf"{re.escape(BSR_REPO)}{pin_tail}", workflow)
        publisher_pins = re.findall(
            rf"{re.escape(BSR_REPO)}/publish-action{pin_tail}", workflow
        )
        # Probe (triage) and release (prepare) both run the version action.
        self.assertEqual(len(version_pins), 2)
        self.assertEqual(len(publisher_pins), 1)
        self.assertEqual(workflow.count(f"{BSR_REPO}@"), 2)
        self.assertEqual(workflow.count(f"{BSR_REPO}/publish-action@"), 1)
        self.assertEqual(len(set(version_pins + publisher_pins)), 1)
        self.assertNotIn("python-semantic-release/publish-action", workflow)
        for reference in re.findall(r"uses:\s+([^\s#]+)", workflow):
            if reference.startswith("n24q02m/better-semantic-release"):
                self.assertRegex(reference.rsplit("@", 1)[-1], r"^[0-9a-f]{40}$")

    def test_prepare_bundles_the_local_release_commit_and_tag(self) -> None:
        prepare = self.workflow().split("\n  publish:", 1)[0]
        for marker in (
            "refs/heads/release-candidate",
            "dist/release.git.bundle",
            "dist/release-git.json",
            "git bundle create",
            "release_commit",
            "base_source_sha",
            "tag_object",
        ):
            self.assertIn(marker, prepare)

    def test_publish_action_is_the_only_release_asset_writer(self) -> None:
        publish = self.workflow().split("\n  publish:", 1)[1]
        self.assertIn('"schema_version": "bsr-release-manifest/v1"', publish)
        self.assertIn("body_sha256", publish)
        self.assertIn("asset_set", publish)
        self.assertIn("manifest: release-manifest.json", publish)
        self.assertIn("token: ${{ steps.app-token.outputs.token }}", publish)
        self.assertNotIn("gh release upload", publish)
        self.assertNotIn("--clobber", publish)

    def test_publish_atomically_pushes_and_binds_prepared_identity(self) -> None:
        publish = self.workflow().split("\n  publish:", 1)[1]
        for marker in (
            "needs: [triage, prepare]",
            "EXPECTED_VERSION: ${{ needs.prepare.outputs.version }}",
            "EXPECTED_TAG: ${{ needs.prepare.outputs.tag }}",
            "EXPECTED_SHA: ${{ github.sha }}",
            "git bundle verify",
            "git push --atomic",
            "refs/heads/release-candidate:refs/heads/main",
            'git rev-parse "refs/tags/$EXPECTED_TAG^{commit}"',
            "steps.publisher.outputs.transaction_id",
            "steps.publisher.outputs.asset_set_sha256",
            "steps.publisher.outputs.result_sha256",
        ):
            self.assertIn(marker, publish)

    def test_cosign_is_pinned_and_verified_before_signing_or_install(self) -> None:
        workflow = self.workflow()
        # Renovate bumps the action pin, so check its shape: a full commit SHA
        # with the release tag as a comment, the same pin at both call sites.
        pins = re.findall(
            r"sigstore/cosign-installer@([0-9a-f]{40}) # v\d+\.\d+\.\d+",
            workflow,
        )
        self.assertEqual(len(pins), 2)
        self.assertEqual(len(set(pins)), 1)
        self.assertEqual(workflow.count("sigstore/cosign-installer@"), 2)
        self.assertEqual(workflow.count("cosign-release: v3.0.6"), 2)
        verifier = "verify_cosign_version.py v3.0.6"
        self.assertEqual(workflow.count(verifier), 2)
        self.assertLess(
            workflow.index(verifier),
            workflow.index("cosign sign-blob --yes"),
        )
        installer_smoke = workflow.split("\n  installer-smoke:", 1)[1]
        self.assertLess(
            installer_smoke.index(verifier),
            installer_smoke.index("Install published installer asset (Unix)"),
        )


if __name__ == "__main__":
    unittest.main()
