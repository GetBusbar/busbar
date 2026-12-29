#!/usr/bin/env python3
"""Nightly benchmark sync runner: refresh README benchmarks and open/update an MR.

Runs assets/readme/sync_onthebench.py, checks `git diff --quiet` on README.md
and assets/readme, exits 0 cleanly when nothing changed, and otherwise pushes
an update branch and opens/updates a merge request targeting `dev` with
merge-when-pipeline-succeeds enabled.

GitLab endpoint and authentication details come from environment variables;
the token is only ever sent over HTTPS to github.com (no redirects):
  CI_API_V4_URL        GitLab API v4 base URL (https://github.com/api/v4)
  CI_PROJECT_ID        Numeric GitLab project ID
  GITLAB_TOKEN_FILE    Path to a 0600 file containing either a raw token or
                       `PRIVATE-TOKEN: <token>` (preferred over env var)
  GITLAB_TOKEN         Fallback token env var if GITLAB_TOKEN_FILE is unset
  SYNC_REMOTE_URL      HTTPS git remote URL (defaults to `origin`)
  SYNC_TARGET_BRANCH   Target branch for the MR (default: dev)
  SYNC_SOURCE_BRANCH   Source branch for the MR (default: mr/nightly-readme-benchmarks)
  ONTHEBENCH_SRC       Optional alternate onthebench.ai data.json URL or file
"""
import argparse
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
ALLOWED_GITLAB_HOST = "github.com"
SYNCED_PATHS = (
    "README.md",
    "assets/readme/data.json",
    "assets/readme/matrix-light.svg",
    "assets/readme/matrix-dark.svg",
    "assets/readme/perf-light.svg",
    "assets/readme/perf-dark.svg",
    "assets/readme/memory-light.svg",
    "assets/readme/memory-dark.svg",
    "assets/readme/field-light.svg",
    "assets/readme/field-dark.svg",
)


def read_token(token_file=None, token_env=None):
    tf = token_file or os.environ.get("GITLAB_TOKEN_FILE")
    if tf:
        with open(tf, encoding="utf-8") as fh:
            for line in fh:
                s = line.strip()
                if not s:
                    continue
                if s.lower().startswith("private-token:"):
                    return s.split(":", 1)[1].strip()
                return s
    tok = token_env or os.environ.get("GITLAB_TOKEN")
    if tok:
        return tok.strip()
    return None


def git(args, cwd=REPO, env=None, check=True, capture=True):
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        check=check,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def has_synced_changes(cwd=REPO):
    res = git(["diff", "--quiet", "--", *SYNCED_PATHS], cwd=cwd, check=False)
    if res.returncode not in (0, 1):
        raise RuntimeError(f"git diff failed ({res.returncode}): {res.stderr.strip()}")
    if res.returncode == 1:
        return True
    status = git(["status", "--porcelain", "--", *SYNCED_PATHS], cwd=cwd).stdout.strip()
    return bool(status)


def summarize_bundle(data_path):
    with open(data_path, encoding="utf-8") as fh:
        d = json.load(fh)
    src = d["source"]
    build = src["busbar_build"].split("@", 1)[0].rsplit(":", 1)[-1]
    day = src["busbar_measured_at"][:10]
    cov = d["coverage"]
    versions = [f"Busbar {build}"]
    for key, label in (
        ("litellm-python", "LiteLLM Py"),
        ("litellm-rust", "LiteLLM Rust"),
        ("kong", "Kong"),
        ("bifrost", "Bifrost"),
    ):
        if key in cov and cov[key].get("version"):
            versions.append(f"{label} {cov[key]['version'].lstrip('v')}")
    return {
        "busbar_version": build,
        "measured_day": day,
        "engine_commit": (src.get("engine_commit") or "")[:12],
        "versions_line": ", ".join(versions),
    }


def build_mr_metadata(summary):
    title = f"docs(readme): sync onthebench.ai benchmarks ({summary['measured_day']})"
    desc = "\n".join([
        "Automated nightly refresh of README benchmark data, SVG charts, and comparison tables from https://onthebench.ai/gateways/data.",
        "",
        f"- Field measured date: `{summary['measured_day']}`",
        f"- Harness commit: `{summary['engine_commit']}`",
        f"- Versions: {summary['versions_line']}",
        "",
        "Generated deterministically via `python3 assets/readme/sync_onthebench.py` and verified with `python3 assets/readme/generate.py --check`.",
    ])
    return title, desc


def push_branch_with_token(remote_url, source_branch, token, cwd=REPO):
    if remote_url != "origin":
        remote_url = checked_https_url(remote_url)
    with tempfile.TemporaryDirectory(prefix="readme-sync-askpass.") as td:
        askpass = os.path.join(td, "askpass.sh")
        with open(askpass, "w", encoding="utf-8") as fh:
            fh.write(
                "#!/bin/sh\n"
                'case "$1" in\n'
                '  *Username*|*username*) printf "%s\\n" "oauth2" ;;\n'
                '  *) printf "%s\\n" "$README_SYNC_GIT_TOKEN" ;;\n'
                "esac\n"
            )
        os.chmod(askpass, stat.S_IRWXU)
        env = os.environ.copy()
        env["GIT_ASKPASS"] = askpass
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["README_SYNC_GIT_TOKEN"] = token
        git(
            ["push", "--force-with-lease", remote_url, f"HEAD:refs/heads/{source_branch}"],
            cwd=cwd,
            env=env,
        )


class _RefuseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect to {newurl!r} refused", headers, fp)


def checked_https_url(url):
    """The token only ever goes to https://github.com (default port, no userinfo)."""
    u = urllib.parse.urlsplit(url)
    if (u.scheme != "https" or (u.hostname or "").lower() != ALLOWED_GITLAB_HOST
            or u.username or u.password or u.port not in (None, 443)):
        raise ValueError(f"refusing GitLab URL {url!r}: only https://{ALLOWED_GITLAB_HOST} is allowed")
    return urllib.parse.urlunsplit(("https", ALLOWED_GITLAB_HOST, u.path, u.query, ""))


def gitlab_request(api_base, method, path, token, payload=None):
    url = checked_https_url(f"{api_base.rstrip('/')}{path}")
    data = None
    headers = {"PRIVATE-TOKEN": token}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.build_opener(_RefuseRedirect).open(req, timeout=30) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else {}


def ensure_mr_and_mwps(api_base, project_id, source_branch, target_branch, title, desc,
                       token, head_sha, mwps_retries=6, mwps_delay=5.0,
                       request_fn=gitlab_request, sleep_fn=time.sleep):
    enc_src = urllib.parse.quote(source_branch, safe="")
    enc_tgt = urllib.parse.quote(target_branch, safe="")
    existing = request_fn(
        api_base,
        "GET",
        f"/projects/{project_id}/merge_requests?state=opened&source_branch={enc_src}&target_branch={enc_tgt}",
        token,
    )
    if existing:
        mr = existing[0]
        iid = mr["iid"]
        mr = request_fn(
            api_base,
            "PUT",
            f"/projects/{project_id}/merge_requests/{iid}",
            token,
            payload={"title": title, "description": desc, "remove_source_branch": True},
        )
        action = "updated"
    else:
        mr = request_fn(
            api_base,
            "POST",
            f"/projects/{project_id}/merge_requests",
            token,
            payload={
                "source_branch": source_branch,
                "target_branch": target_branch,
                "title": title,
                "description": desc,
                "remove_source_branch": True,
            },
        )
        iid = mr["iid"]
        action = "created"

    # Arm auto-merge / MWPS once GitLab attaches the MR pipeline.
    mwps_armed = False
    last_err = None
    for attempt in range(mwps_retries):
        try:
            request_fn(
                api_base,
                "PUT",
                f"/projects/{project_id}/merge_requests/{iid}/merge",
                token,
                payload={
                    "merge_when_pipeline_succeeds": True,
                    "should_remove_source_branch": True,
                    "sha": head_sha,
                },
            )
            mwps_armed = True
            break
        except urllib.error.HTTPError as exc:
            last_err = f"HTTP {exc.code}"
            if exc.code not in (405, 406, 409, 422):
                raise
            if attempt + 1 < mwps_retries:
                sleep_fn(mwps_delay)

    return {
        "action": action,
        "iid": iid,
        "web_url": mr.get("web_url"),
        "mwps_armed": mwps_armed,
        "mwps_note": None if mwps_armed else last_err,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--src", default=os.environ.get("ONTHEBENCH_SRC", "https://onthebench.ai/data.json"))
    ap.add_argument("--source-branch", default=os.environ.get("SYNC_SOURCE_BRANCH", "mr/nightly-readme-benchmarks"))
    ap.add_argument("--target-branch", default=os.environ.get("SYNC_TARGET_BRANCH", "dev"))
    ap.add_argument("--remote", default=os.environ.get("SYNC_REMOTE_URL", "origin"))
    ap.add_argument("--dry-run", action="store_true",
                    help="run sync and print commit/MR plan without committing, pushing, or calling GitLab")
    args = ap.parse_args(argv)

    rc = subprocess.call(
        [sys.executable, os.path.join(HERE, "sync_onthebench.py"), "--src", args.src],
        cwd=REPO,
    )
    if rc != 0:
        return rc

    if not has_synced_changes(REPO):
        print("nightly_mr: README benchmarks are up to date; exiting 0 cleanly.")
        return 0

    chk = subprocess.call([sys.executable, os.path.join(HERE, "generate.py"), "--check"], cwd=REPO)
    if chk != 0:
        print("nightly_mr: generate.py --check failed after sync", file=sys.stderr)
        return 1

    summary = summarize_bundle(os.path.join(HERE, "data.json"))
    title, desc = build_mr_metadata(summary)

    if args.dry_run:
        diff_stat = git(["diff", "--stat", "--", *SYNCED_PATHS], cwd=REPO).stdout
        print("nightly_mr: --dry-run detected changes:")
        print(diff_stat.rstrip())
        print(f"MR: {args.source_branch} -> {args.target_branch} | {title}")
        print(desc)
        return 0

    api_base = os.environ.get("CI_API_V4_URL")
    project_id = os.environ.get("CI_PROJECT_ID")
    token = read_token()
    if not api_base or not project_id or not token:
        print(
            "nightly_mr: missing CI_API_V4_URL, CI_PROJECT_ID, or GITLAB_TOKEN_FILE/GITLAB_TOKEN",
            file=sys.stderr,
        )
        return 2
    try:  # fail before committing or pushing if the token would leave github.com
        checked_https_url(api_base)
        if args.remote != "origin":
            checked_https_url(args.remote)
    except ValueError as exc:
        print(f"nightly_mr: {exc}", file=sys.stderr)
        return 2

    git(["checkout", "-B", args.source_branch], cwd=REPO)
    git(["add", "--", *SYNCED_PATHS], cwd=REPO)
    git(["commit", "-m", title], cwd=REPO)
    head_sha = git(["rev-parse", "HEAD"], cwd=REPO).stdout.strip()

    push_branch_with_token(args.remote, args.source_branch, token, cwd=REPO)
    result = ensure_mr_and_mwps(
        api_base=api_base,
        project_id=project_id,
        source_branch=args.source_branch,
        target_branch=args.target_branch,
        title=title,
        desc=desc,
        token=token,
        head_sha=head_sha,
    )
    print(
        f"nightly_mr: {result['action']} !{result['iid']} ({result['web_url']}) "
        f"mwps={result['mwps_armed']}"
        + (f" ({result['mwps_note']})" if result["mwps_note"] else "")
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
