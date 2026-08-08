#!/usr/bin/env python3
"""Portable CI self-tests for prepare.py, check_android_reports.py, and check_proto_compat.py."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PREPARE = os.path.join(HERE, "prepare.py")
CHECK_ANDROID = os.path.join(HERE, "check_android_reports.py")
CHECK_PROTO = os.path.join(HERE, "check_proto_compat.py")


def run(cmd: list[str], cwd: str | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if check and res.returncode != 0:
        raise RuntimeError(f"cmd={cmd} rc={res.returncode}\nstdout={res.stdout}\nstderr={res.stderr}")
    return res


def init_repo(path: str, branch: str) -> None:
    run(["git", "init", "-q", "-b", branch], cwd=path)
    run(["git", "config", "user.name", "CI Test"], cwd=path)
    run(["git", "config", "user.email", "ci-test@example.com"], cwd=path)
    run(["git", "config", "commit.gpgsign", "false"], cwd=path)


def write_text(root: str, rel: str, content: str) -> None:
    full = os.path.join(root, rel)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as fh:
        fh.write(content)


def git_commit_all(path: str, msg: str) -> str:
    run(["git", "add", "-A"], cwd=path)
    run(["git", "commit", "-q", "-m", msg], cwd=path)
    return run(["git", "rev-parse", "HEAD"], cwd=path).stdout.strip()


def test_prepare() -> None:
    with tempfile.TemporaryDirectory(prefix="ci-selftest-prepare-") as tmp:
        repo = os.path.join(tmp, "repo")
        os.makedirs(repo)
        init_repo(repo, "reF1nd-testing-next")

        gm_upstream = (
            '[submodule "clients/apple"]\n\tpath = clients/apple\n\turl = https://github.com/SagerNet/sing-box-for-apple.git\n'
            '[submodule "clients/android"]\n\tpath = clients/android\n\turl = https://github.com/SagerNet/sing-box-for-android.git\n'
            '[submodule "clients/desktop"]\n\tpath = clients/desktop\n\turl = https://github.com/SagerNet/sing-box-for-desktop.git\n'
            '[submodule "clients/windows"]\n\tpath = clients/windows\n\turl = https://github.com/SagerNet/sing-box-for-windows.git\n'
        )
        gm_fork = (
            '[submodule "clients/apple"]\n\tpath = clients/apple\n\turl = https://github.com/SagerNet/sing-box-for-apple.git\n'
            '[submodule "clients/android"]\n\tpath = clients/android\n\turl = https://github.com/reF1nd/sing-box-for-android.git\n'
            '[submodule "clients/desktop"]\n\tpath = clients/desktop\n\turl = https://github.com/reF1nd/sing-box-for-desktop.git\n'
            '[submodule "clients/windows"]\n\tpath = clients/windows\n\turl = https://github.com/reF1nd/sing-box-for-windows.git\n'
        )

        write_text(repo, "go.mod", "module github.com/sagernet/sing-box\n\ngo 1.26.11\n")
        write_text(repo, ".github/workflows/build.yml", "go-version: 1.27.5\n")
        write_text(repo, "experimental/libbox/ffi.json", "{}\n")
        write_text(repo, ".gitmodules", gm_upstream)
        write_text(repo, "pkg/a/a.go", "package a\n")
        write_text(repo, "pkg/b/b.go", "package b\n")
        run(["git", "add", "-A"], cwd=repo)
        for p, h in (
            ("clients/apple", "1" * 40),
            ("clients/android", "2" * 40),
            ("clients/desktop", "3" * 40),
            ("clients/windows", "4" * 40),
        ):
            os.makedirs(os.path.join(repo, p), exist_ok=True)
            run(["git", "update-index", "--add", "--cacheinfo", f"160000,{h},{p}"], cwd=repo)
        run(["git", "commit", "-q", "-m", "Upstream base"], cwd=repo)
        base_sha = run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip()

        write_text(repo, ".github/workflows/fork-verify.yml", "name: Fork verification\n")
        write_text(repo, ".github/scripts/cache_gc.py", "# v1\n")
        write_text(repo, ".github/scripts/percommit_vet.sh", "# v1\n")
        write_text(repo, ".github/scripts/prepare.py", "# v1\n")
        c1 = git_commit_all(repo, "Add fork CI verification workflow")

        write_text(repo, "pkg/a/a.go", "package a\nconst V = 1\n")
        c2 = git_commit_all(repo, "Modify pkg a")

        write_text(repo, "pkg/b/b.go", "package b\nconst B = 1\n")
        c3 = git_commit_all(repo, "Modify pkg b")

        write_text(repo, ".gitmodules", gm_fork)
        run(["git", "add", ".gitmodules"], cwd=repo)
        run(["git", "update-index", "--add", "--cacheinfo", f"160000,{'a'*40},clients/android"], cwd=repo)
        run(["git", "update-index", "--add", "--cacheinfo", f"160000,{'b'*40},clients/desktop"], cwd=repo)
        run(["git", "update-index", "--add", "--cacheinfo", f"160000,{'c'*40},clients/windows"], cwd=repo)
        run(["git", "commit", "-q", "-m", "Bump version"], cwd=repo)
        tip1 = run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip()

        seq = [0]

        def prep(head: str, before: str, prev_path: str | None = None, expect_fail: bool = False):
            seq[0] += 1
            out = os.path.join(tmp, f"plan-{seq[0]}.json")
            cmd = [
                sys.executable,
                PREPARE,
                "--repo",
                repo,
                "--repository",
                "reF1nd/sing-box",
                "--ref-name",
                "reF1nd-testing-next",
                "--head-sha",
                head,
                "--before-sha",
                before,
                "--plan-out",
                out,
                "--no-github-api",
            ]
            if prev_path:
                cmd += ["--prev-plan", prev_path]
            res = run(cmd, check=False)
            if expect_fail:
                assert res.returncode != 0, f"expected failure for {head}, got rc=0"
                return None, None
            assert res.returncode == 0, f"prepare failed: {res.stderr}"
            with open(out, encoding="utf-8") as fh:
                return out, json.load(fh)

        # 1. Initial full
        p1_path, p1 = prep(tip1, "0" * 40)
        assert p1["change_kind"] == "initial_or_untrusted"
        assert p1["jobs"]["run_percommit"] and p1["jobs"]["run_sfa"] and p1["jobs"]["run_sfd"] and p1["jobs"]["run_sfw"]

        # 2. Android-only pointer bump
        run(["git", "update-index", "--cacheinfo", f"160000,{'d'*40},clients/android"], cwd=repo)
        run(["git", "commit", "-q", "--amend", "--no-edit"], cwd=repo)
        tip_sfa = run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip()
        _, p_sfa = prep(tip_sfa, tip1, p1_path)
        assert p_sfa["change_kind"] == "bump_or_metadata_only"
        assert p_sfa["jobs"]["run_sfa"] and not p_sfa["jobs"]["run_sfd"] and not p_sfa["jobs"]["run_sfw"]
        assert not p_sfa["jobs"]["run_percommit"] and not p_sfa["jobs"]["run_static"]

        # 3. CI-only: cache_gc.py only -> skips all heavy jobs
        run(["git", "checkout", "-q", "--detach", c1], cwd=repo)
        write_text(repo, ".github/scripts/cache_gc.py", "# v2\n")
        run(["git", "add", ".github/scripts/cache_gc.py"], cwd=repo)
        run(["git", "commit", "-q", "--amend", "--no-edit"], cwd=repo)
        c1_gc = run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip()
        run(["git", "checkout", "-q", "--detach", tip1], cwd=repo)
        run(["git", "rebase", "-q", "--onto", c1_gc, c1, "HEAD"], cwd=repo)
        _, p_gc = prep(run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip(), tip1, p1_path)
        assert p_gc["change_kind"] == "ci_only" and not p_gc["jobs"]["run_percommit"] and not p_gc["jobs"]["run_static"]

        # 4. CI-only: fork-verify.yml changed -> re-runs platforms + enabled clients + sample percommit
        run(["git", "checkout", "-q", "--detach", c1], cwd=repo)
        write_text(repo, ".github/workflows/fork-verify.yml", "name: Fork verification v2\n")
        run(["git", "add", ".github/workflows/fork-verify.yml"], cwd=repo)
        run(["git", "commit", "-q", "--amend", "--no-edit"], cwd=repo)
        c1_wf = run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip()
        run(["git", "checkout", "-q", "--detach", tip1], cwd=repo)
        run(["git", "rebase", "-q", "--onto", c1_wf, c1, "HEAD"], cwd=repo)
        _, p_wf = prep(run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip(), tip1, p1_path)
        assert p_wf["change_kind"] == "ci_only"
        assert p_wf["jobs"]["run_static"] and p_wf["jobs"]["run_percommit"]
        assert p_wf["jobs"]["run_macos"] and p_wf["jobs"]["run_windows"] and p_wf["jobs"]["run_linux"]
        assert p_wf["jobs"]["run_sfa"] and p_wf["jobs"]["run_sfd"] and p_wf["jobs"]["run_sfw"]

        # 5. CI-only: prepare.py changed -> runs static + sample percommit
        run(["git", "checkout", "-q", "--detach", c1], cwd=repo)
        write_text(repo, ".github/scripts/prepare.py", "# v2\n")
        run(["git", "add", ".github/scripts/prepare.py"], cwd=repo)
        run(["git", "commit", "-q", "--amend", "--no-edit"], cwd=repo)
        c1_pr = run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip()
        run(["git", "checkout", "-q", "--detach", tip1], cwd=repo)
        run(["git", "rebase", "-q", "--onto", c1_pr, c1, "HEAD"], cwd=repo)
        _, p_pr = prep(run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip(), tip1, p1_path)
        assert p_pr["change_kind"] == "ci_only" and p_pr["jobs"]["run_static"] and p_pr["jobs"]["run_percommit"]

        # 6. Incremental core fold
        run(["git", "checkout", "-q", "--detach", c2], cwd=repo)
        write_text(repo, "pkg/a/a.go", "package a\nconst V = 2\n")
        run(["git", "add", "pkg/a/a.go"], cwd=repo)
        run(["git", "commit", "-q", "--amend", "--no-edit"], cwd=repo)
        c2_v2 = run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip()
        run(["git", "checkout", "-q", "--detach", tip1], cwd=repo)
        run(["git", "rebase", "-q", "--onto", c2_v2, c2, "HEAD"], cwd=repo)
        _, p_inc = prep(run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip(), tip1, p1_path)
        assert p_inc["change_kind"] == "core_incremental" and p_inc["jobs"]["run_percommit"] and not p_inc["jobs"]["run_sfa"]

        # 7. Structural rejection: deleted clients/apple section
        run(["git", "checkout", "-q", "--detach", tip1], cwd=repo)
        write_text(repo, ".gitmodules", "\n".join(gm_fork.splitlines()[3:]) + "\n")
        run(["git", "add", ".gitmodules"], cwd=repo)
        run(["git", "commit", "-q", "--amend", "--no-edit"], cwd=repo)
        prep(run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip(), tip1, p1_path, expect_fail=True)

        # 8. Structural rejection: mismatched submodule path field
        run(["git", "checkout", "-q", "--detach", tip1], cwd=repo)
        write_text(repo, ".gitmodules", gm_fork.replace("path = clients/android", "path = clients/wrong"))
        run(["git", "add", ".gitmodules"], cwd=repo)
        run(["git", "commit", "-q", "--amend", "--no-edit"], cwd=repo)
        prep(run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip(), tip1, p1_path, expect_fail=True)

        # 9. Structural rejection: stacked duplicate Bump version
        run(["git", "checkout", "-q", "--detach", tip1], cwd=repo)
        run(["git", "update-index", "--cacheinfo", f"160000,{'e'*40},clients/android"], cwd=repo)
        run(["git", "commit", "-q", "-m", "Bump version"], cwd=repo)
        prep(run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip(), tip1, p1_path, expect_fail=True)

        # 10. Structural rejection: core commit modifies clients/apple gitlink
        run(["git", "checkout", "-q", "--detach", c3], cwd=repo)
        run(["git", "update-index", "--cacheinfo", f"160000,{'9'*40},clients/apple"], cwd=repo)
        run(["git", "commit", "-q", "--amend", "--no-edit"], cwd=repo)
        c3_bad = run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip()
        run(["git", "checkout", "-q", "--detach", tip1], cwd=repo)
        run(["git", "rebase", "-q", "--onto", c3_bad, c3, "HEAD"], cwd=repo)
        prep(run(["git", "rev-parse", "HEAD"], cwd=repo).stdout.strip(), tip1, p1_path, expect_fail=True)


def test_android_reports() -> None:
    with tempfile.TemporaryDirectory(prefix="ci-selftest-android-") as tmp:
        sfa = os.path.join(tmp, "sfa")
        os.makedirs(sfa)
        init_repo(sfa, "reF1nd-testing")
        write_text(sfa, "app/src/main/java/Upstream.kt", "class Upstream\n")
        write_text(sfa, "app/src/main/java/Fork.kt", "class Fork\n")
        write_text(sfa, "app/src/main/res/values/strings.xml", "<resources/>\n")
        base = git_commit_all(sfa, "Upstream base")
        write_text(sfa, "app/src/main/java/Fork.kt", "class Fork { val x = 1 }\n")
        git_commit_all(sfa, "Fork edit")

        # Spotless with Gradle's real 6-space indent: upstream-only PASS, fork-file FAIL
        log_ok = os.path.join(tmp, "spotless-ok.log")
        write_text(
            tmp,
            "spotless-ok.log",
            "FAILURE: Build failed with an exception.\n\n"
            "* What went wrong:\n"
            "Execution failed for task ':app:spotlessKotlinCheck' (registered in build file 'app/build.gradle.kts').\n"
            "> The following files had format violations:\n"
            "      src/main/java/Upstream.kt\n"
            "          @@ -1 +1 @@\n"
            "Run './gradlew :app:spotlessApply' to fix these violations.\n",
        )
        assert run([sys.executable, CHECK_ANDROID, "--mode", "spotless", "--sfa-dir", sfa, "--base", base, "--log", log_ok, "--exit-code", "1"], check=False).returncode == 0
        # Abnormal exit code (e.g. OOM 137) must FAIL even if violation list is present
        assert run([sys.executable, CHECK_ANDROID, "--mode", "spotless", "--sfa-dir", sfa, "--base", base, "--log", log_ok, "--exit-code", "137"], check=False).returncode != 0

        # Mixed failure under --continue: upstream Kotlin violation + extra Java task crash -> FAIL
        log_mixed = os.path.join(tmp, "spotless-mixed.log")
        write_text(
            tmp,
            "spotless-mixed.log",
            "FAILURE: Build completed with 2 failures.\n\n"
            "1: Task failed with an exception.\n"
            "* What went wrong:\n"
            "Execution failed for task ':app:spotlessKotlinCheck'.\n"
            "> The following files had format violations:\n"
            "      src/main/java/Upstream.kt\n"
            "Run './gradlew :app:spotlessApply' to fix these violations.\n\n"
            "2: Task failed with an exception.\n"
            "* What went wrong:\n"
            "Execution failed for task ':app:spotlessJavaCheck'.\n"
            "> Could not resolve com.google.googlejavaformat:google-java-format.\n",
        )
        assert run([sys.executable, CHECK_ANDROID, "--mode", "spotless", "--sfa-dir", sfa, "--base", base, "--log", log_mixed, "--exit-code", "1"], check=False).returncode != 0

        log_bad = os.path.join(tmp, "spotless-bad.log")
        write_text(
            tmp,
            "spotless-bad.log",
            "* What went wrong:\n"
            "Execution failed for task ':app:spotlessKotlinCheck'.\n"
            "> The following files had format violations:\n"
            "      src/main/java/Fork.kt\n"
            "Run './gradlew :app:spotlessApply' to fix.\n",
        )
        assert run([sys.executable, CHECK_ANDROID, "--mode", "spotless", "--sfa-dir", sfa, "--base", base, "--log", log_bad, "--exit-code", "1"], check=False).returncode != 0

        # Dual-baseline Lint: identical baseline + 2 known testing MissingTranslation PASS
        lint_ok_log = os.path.join(tmp, "lint-ok.log")
        write_text(
            tmp,
            "lint-ok.log",
            "FAILURE: Build failed with an exception.\n\n"
            "* What went wrong:\n"
            "Execution failed for task ':app:lintOtherLegacyDebug' (registered by plugin 'com.android.internal.application').\n"
            "> Lint found errors in the project; aborting build.\n",
        )
        lint_crash_log = os.path.join(tmp, "lint-crash.log")
        write_text(
            tmp,
            "lint-crash.log",
            "FAILURE: Build failed with an exception.\n\n"
            "* What went wrong:\n"
            "Execution failed for task ':app:compileOtherLegacyDebugKotlin'.\n"
            "> Compilation error.\n",
        )
        base_xml = os.path.join(tmp, "base.xml")
        write_text(
            tmp,
            "base.xml",
            '<issues format="6">'
            '<issue id="MissingPermission" severity="Error" message="perm1"><location file="src/main/java/Fork.kt" line="55"/></issue>'
            "</issues>",
        )
        cand_ok = os.path.join(tmp, "cand-ok.xml")
        write_text(
            tmp,
            "cand-ok.xml",
            '<issues format="6">'
            '<issue id="MissingPermission" severity="Error" message="perm1"><location file="src/main/java/Fork.kt" line="59"/></issue>'
            '<issue id="MissingTranslation" severity="Error" message="&quot;hide_from_recent_tasks&quot; is not translated in &quot;de&quot;"><location file="src/main/res/values/strings.xml" line="10"/></issue>'
            '<issue id="MissingTranslation" severity="Error" message="&quot;error_stop_vpn_timeout&quot; is not translated in &quot;de&quot;"><location file="src/main/res/values/strings.xml" line="20"/></issue>'
            "</issues>",
        )
        assert run([sys.executable, CHECK_ANDROID, "--mode", "lint", "--sfa-dir", sfa, "--xml", cand_ok, "--baseline-xml", base_xml, "--log", lint_ok_log, "--baseline-log", lint_ok_log, "--exit-code", "1", "--baseline-exit-code", "1", "--channel", "testing"], check=False).returncode == 0
        # Abnormal exit code (137) with valid baseline XML -> FAIL
        assert run([sys.executable, CHECK_ANDROID, "--mode", "lint", "--sfa-dir", sfa, "--xml", cand_ok, "--baseline-xml", base_xml, "--log", lint_ok_log, "--baseline-log", lint_ok_log, "--exit-code", "137", "--baseline-exit-code", "1", "--channel", "testing"], check=False).returncode != 0
        # Non-lint task crash log with stale/valid XML -> FAIL
        assert run([sys.executable, CHECK_ANDROID, "--mode", "lint", "--sfa-dir", sfa, "--xml", cand_ok, "--baseline-xml", base_xml, "--log", lint_crash_log, "--baseline-log", lint_ok_log, "--exit-code", "1", "--baseline-exit-code", "1", "--channel", "testing"], check=False).returncode != 0
        # Same XML must FAIL on stable channel (no allowed testing translation delta)
        assert run([sys.executable, CHECK_ANDROID, "--mode", "lint", "--sfa-dir", sfa, "--xml", cand_ok, "--baseline-xml", base_xml, "--log", lint_ok_log, "--baseline-log", lint_ok_log, "--exit-code", "1", "--baseline-exit-code", "1", "--channel", "stable"], check=False).returncode != 0

        # resolve-base: lagging mirror ref behind real upstream base must still resolve real upstream base
        sfa_lag = os.path.join(tmp, "sfa-lag")
        os.makedirs(sfa_lag)
        init_repo(sfa_lag, "reF1nd-testing")
        run(["git", "config", "user.name", "Upstream"], cwd=sfa_lag)
        run(["git", "config", "user.email", "upstream@example.com"], cwd=sfa_lag)
        write_text(sfa_lag, "a.txt", "1\n")
        up1 = git_commit_all(sfa_lag, "Upstream 1")
        run(["git", "update-ref", "refs/remotes/origin/dev", up1], cwd=sfa_lag)
        write_text(sfa_lag, "a.txt", "2\n")
        up2 = git_commit_all(sfa_lag, "Upstream 2 (real base)")
        run(["git", "config", "user.name", "reF1nd"], cwd=sfa_lag)
        run(["git", "config", "user.email", "ref1nd@thunder-cloud.cc"], cwd=sfa_lag)
        write_text(sfa_lag, "b.txt", "fork1\n")
        git_commit_all(sfa_lag, "Fork 1")
        res_base = run([sys.executable, CHECK_ANDROID, "--mode", "resolve-base", "--sfa-dir", sfa_lag, "--ref", "origin/dev"])
        assert res_base.stdout.strip() == up2, f"Expected real base {up2}, got {res_base.stdout.strip()}"

        # Extra unknown MissingTranslation -> FAIL even on testing
        cand_t3 = os.path.join(tmp, "cand-t3.xml")
        write_text(
            tmp,
            "cand-t3.xml",
            '<issues format="6">'
            '<issue id="MissingPermission" severity="Error" message="perm1"><location file="src/main/java/Fork.kt" line="59"/></issue>'
            '<issue id="MissingTranslation" severity="Error" message="&quot;brand_new_key&quot; is not translated in &quot;de&quot;"><location file="src/main/res/values/strings.xml" line="30"/></issue>'
            "</issues>",
        )
        assert run([sys.executable, CHECK_ANDROID, "--mode", "lint", "--sfa-dir", sfa, "--xml", cand_t3, "--baseline-xml", base_xml, "--exit-code", "1", "--baseline-exit-code", "1", "--channel", "testing"], check=False).returncode != 0

        # Non-zero Gradle exit with 0 XML errors -> FAIL
        empty_xml = os.path.join(tmp, "empty.xml")
        write_text(tmp, "empty.xml", '<issues format="6"/>')
        assert run([sys.executable, CHECK_ANDROID, "--mode", "lint", "--sfa-dir", sfa, "--xml", empty_xml, "--baseline-xml", empty_xml, "--exit-code", "1", "--baseline-exit-code", "0", "--channel", "testing"], check=False).returncode != 0


def test_proto_compat() -> None:
    with tempfile.TemporaryDirectory(prefix="ci-selftest-proto-") as tmp:
        core_p = os.path.join(tmp, "core.proto")
        dash_ok = os.path.join(tmp, "dash-ok.proto")
        dash_bad_num = os.path.join(tmp, "dash-bad-num.proto")
        dash_bad_enum = os.path.join(tmp, "dash-bad-enum.proto")
        core_text = """
syntax = "proto3";
service StartedService {
  rpc GetEBPFDiagnostics(EBPFDiagnosticsRequest) returns (EBPFDiagnosticsResponse) {}
  rpc ExtraCoreOnly(Empty) returns (Empty) {}
}
enum Mode {
  MODE_UNSPECIFIED = 0;
  MODE_NATIVE = 1;
}
message EBPFDiagnosticsResponse {
  int32 schemaVersion = 3;
  oneof detail {
    string note = 4;
  }
  map<string, uint64> counters = 5 [deprecated = true];
}
"""
        write_text(tmp, "core.proto", core_text)
        write_text(
            tmp,
            "dash-ok.proto",
            """
syntax = "proto3";
service StartedService {
  rpc GetEBPFDiagnostics(EBPFDiagnosticsRequest) returns (EBPFDiagnosticsResponse) {}
}
enum Mode {
  MODE_UNSPECIFIED = 0;
  MODE_NATIVE = 1;
}
message EBPFDiagnosticsResponse {
  int32 schemaVersion = 3;
  oneof detail {
    string note = 4;
  }
  map<string, uint64> counters = 5;
}
""",
        )
        write_text(tmp, "dash-bad-num.proto", core_text.replace("schemaVersion = 3;", "schemaVersion = 9;"))
        write_text(tmp, "dash-bad-enum.proto", core_text.replace("MODE_NATIVE = 1;", "MODE_NATIVE = 2;"))

        assert run([sys.executable, CHECK_PROTO, core_p, dash_ok, "stable"], check=False).returncode == 0
        assert run([sys.executable, CHECK_PROTO, core_p, dash_bad_num, "stable"], check=False).returncode != 0
        assert run([sys.executable, CHECK_PROTO, core_p, dash_bad_enum, "stable"], check=False).returncode != 0


def main() -> int:
    test_prepare()
    test_android_reports()
    test_proto_compat()
    print("ci_selftest.py: all portable prepare/android/proto regression tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
