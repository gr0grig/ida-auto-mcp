"""Build the public runtime from committed files. No push without --publish."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from ida_multi_mcp._release import digest_files, version_key
from ida_multi_mcp.updater import REPO, package_files, validate

URL = f"https://github.com/{REPO}.git"
REF = "refs/heads/updates"


def git(*args, data=None):
    return subprocess.check_output(["git", "-c", "core.autocrlf=false", *args], input=data, cwd=ROOT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publish", action="store_true", help="Fast-forward the GitHub updates branch")
    parser.add_argument("--replace-test-build", action="store_true",
                        help="Allow a new development build of 0.99 only")
    args = parser.parse_args()
    commit = git("rev-parse", "HEAD").decode().strip()
    version = tomllib.loads(git("show", f"{commit}:pyproject.toml").decode())["project"]["version"]
    archive = git("archive", "--format=zip", commit, "src/ida_multi_mcp")
    files = package_files(archive, "src/ida_multi_mcp/")
    info = dict(format=1, version=version, sha256=digest_files(files))
    validate(files, info)
    print(f"Validated {len(files)} runtime files at {commit}")
    print(json.dumps(info))
    if not args.publish:
        return

    parents = []
    if git("ls-remote", "--heads", URL, REF).strip():
        git("fetch", "--no-tags", URL, REF)
        parent = git("rev-parse", "FETCH_HEAD").decode().strip()
        existing = git("ls-tree", "--name-only", parent).splitlines()
        index = "release.json" if b"release.json" in existing else "latest.json"
        prior = json.loads(git("show", parent + ":" + index))
        if index == "release.json" and all(prior.get(k) == v for k, v in info.items()):
            print("This build is already published.")
            return
        development = args.replace_test_build and prior["version"] == version == "0.99"
        if not development and version_key(prior["version"]) >= version_key(version):
            raise SystemExit("Bump the version before replacing a published runtime.")
        parents = ["-p", parent]

    # Reuse only the package subtree. No uncommitted content, project history,
    # local paths, private profiles or development fixtures enter the distribution.
    def tree(lines):
        return git("mktree", data=lines.encode()).decode().strip()

    package = git("rev-parse", f"{commit}:src/ida_multi_mcp").decode().strip()
    src = tree(f"040000 tree {package}\tida_multi_mcp\n")
    metadata = git("rev-parse", f"{commit}:pyproject.toml").decode().strip()
    readme = (
        f"# ida-auto-mcp {version}\n\n"
        "This branch contains the installable runtime for the built-in updater.\n\n"
        "Run `python -m pip install .` from this checkout, then `python -m ida_multi_mcp --install`. "
        "Restart the MCP client and open IDA. For later releases, use **Edit → Plugins → "
        "ida-auto-mcp: Check for updates...** or the MCP tool `plugin_update`.\n"
    )
    guide = git("hash-object", "-w", "--stdin", data=readme.encode()).decode().strip()
    entries = (f"100644 blob {guide}\tREADME.md\n100644 blob {metadata}\tpyproject.toml\n"
               f"040000 tree {src}\tsrc\n")
    # Publish both commits in one fast-forward. The manifest names its
    # immutable parent so stale CDN metadata still resolves to its own bytes.
    snapshot = git("commit-tree", tree(entries), *parents, "-m", f"Build ida-auto-mcp {version}").decode().strip()
    info["revision"] = snapshot
    blob = git("hash-object", "-w", "--stdin", data=(json.dumps(info) + "\n").encode()).decode().strip()
    distribution = tree(entries + f"100644 blob {blob}\trelease.json\n")
    revision = git("commit-tree", distribution, "-p", snapshot, "-m", f"Publish ida-auto-mcp {version}").decode().strip()
    git("push", URL, f"{revision}:{REF}")
    print(f"Published {revision} on {REF}")


if __name__ == "__main__":
    main()
