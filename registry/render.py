"""Renders the gateway-projects bundle directory from the registry's records with the
policy repository's scripts/gen-projects.py, at the commit of the active policy bundle.

One validation library: the schema, the rules across files and the output format
stay with the policy (this repository's policy/, POLICY_SUBDIR), reviewed with the
Rego. The
registry writes its records as the project, agent and exception files that script
reads, runs it, and takes policies/gateway-projects. The records themselves live
only in the registry; Git keeps the schema and the script, not a copy of them.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

import yaml


def renderer_from_env(env) -> "Renderer":
    """The policy repository (POLICY_REPO), the directory in it the policy is in
    (POLICY_SUBDIR: "policy" in this repository; none for a repository that is only the
    policy), and a cache of its checkouts."""
    return Renderer(env["POLICY_REPO"], Path(env.get("WORKDIR", "/tmp/registry")) / "checkouts",
                    subdir=env.get("POLICY_SUBDIR") or None)


class KagentWiring:
    """The deployment repo's kagent values, for gen-projects.py's check that a kagent agent
    is wired to its own key (KAGENT_VALUES, KAGENT_RESOURCES). The wiring is deployed from
    there, so it lands first and an agent is accepted after. Fetched from its branch,
    at most every `ttl` seconds."""

    FILES = {"KAGENT_VALUES": "minikube/values/kagent-values.yaml",
             "KAGENT_RESOURCES": "minikube/values/kagent-resources.yaml"}

    def __init__(self, repo: str, ref: str, cache: Path, ttl: int = 300):
        # absolute: gen-projects.py runs in another directory (a copy of the policy repo)
        self.repo, self.ref, self.cache, self.ttl = repo, ref, cache.resolve(), ttl
        self.fetched = 0.0
        # the API answers in threads: one refresh of the shared checkout at a time
        self.lock = threading.Lock()

    def env(self) -> dict[str, str]:
        with self.lock:
            return self._env()

    def _env(self) -> dict[str, str]:
        work = self.cache / "kagent-wiring"
        if time.time() - self.fetched > self.ttl or not (work / ".git").exists():
            if not (work / ".git").exists():
                work.mkdir(parents=True, exist_ok=True)
                subprocess.run(["git", "init", "-q", str(work)], check=True)
                subprocess.run(["git", "-C", str(work), "config", "core.sparseCheckout", "true"], check=True)
                (work / ".git" / "info" / "sparse-checkout").write_text("\n".join(self.FILES.values()) + "\n")
            subprocess.run(["git", "-C", str(work), "fetch", "-q", "--depth", "1", self.repo, self.ref],
                           check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "checkout", "-q", "-f", "FETCH_HEAD"], check=True,
                           capture_output=True)
            self.fetched = time.time()
        return {k: str(work / v) for k, v in self.FILES.items()}


def kagent_wiring_from_env(env) -> "KagentWiring | None":
    """KAGENT_WIRING_REPO (the deployment repo) and KAGENT_WIRING_REF (main); unset: no check."""
    if not env.get("KAGENT_WIRING_REPO"):
        return None
    return KagentWiring(env["KAGENT_WIRING_REPO"], env.get("KAGENT_WIRING_REF", "main"),
                        Path(env.get("WORKDIR", "/tmp/registry")))


def write_catalog(work: Path, records: dict) -> None:
    """The catalog records, as the files gen-catalog.py reads: catalog/models.yaml (the
    settings' servingNamespaces and tasks, the models, the Google APIs) and catalog/tools.yaml
    (the settings' MCP targets and the MCP servers listed in agentregistry, the tools)."""
    settings = (records.get("catalog") or {}).get("settings") or {}
    (work / "catalog").mkdir(exist_ok=True)
    (work / "catalog" / "models.yaml").write_text(yaml.safe_dump({
        "servingNamespaces": settings.get("servingNamespaces") or [],
        "models": records.get("model") or {},
        "tasks": settings.get("tasks") or {},
        "googleApis": records.get("google_api") or {}}, sort_keys=False))
    (work / "catalog" / "tools.yaml").write_text(yaml.safe_dump({
        "targets": settings.get("targets") or [],
        "mcpServers": settings.get("mcpServers") or {},
        "tools": records.get("tool") or {}}, sort_keys=False))


class RenderError(Exception):
    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


class Renderer:
    def __init__(self, repo: str, cache: Path, subdir: str | None = None):
        self.repo, self.cache, self.subdir = repo, cache, subdir
        cache.mkdir(parents=True, exist_ok=True)

    def checkout(self, revision: str) -> Path:
        """The policy at a commit: the checkout's subdir, where one is set. Everything that
        renders, tests or builds the policy sees only that directory (render.prepared copies
        it alone), so nothing outside it can change a bundle."""
        path = self.cache / revision
        if not (path / ".git").exists():
            tmp = Path(tempfile.mkdtemp(dir=self.cache))
            subprocess.run(["git", "init", "-q", str(tmp)], check=True)
            fetch = subprocess.run(["git", "-C", str(tmp), "fetch", "-q", "--depth", "1", self.repo, revision],
                                   capture_output=True, text=True)
            if fetch.returncode != 0:
                shutil.rmtree(tmp, ignore_errors=True)
                raise subprocess.CalledProcessError(fetch.returncode, fetch.args, fetch.stdout, fetch.stderr)
            subprocess.run(["git", "-C", str(tmp), "checkout", "-q", "FETCH_HEAD"], check=True)
            try:
                tmp.rename(path)
            except OSError:
                # another thread (the API answers in threads) checked the commit out first
                shutil.rmtree(tmp, ignore_errors=True)
                if not (path / ".git").exists():
                    raise
        return path / self.subdir if self.subdir else path

    @contextmanager
    def prepared(self, records: dict[str, dict[str, dict]], revision: str):
        """A copy of the repo at revision with the records written as the files gen-projects.py
        reads (projects/<id>.yaml, agents/<id>.yaml, projects/_exceptions.yaml)."""
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "repo"
            shutil.copytree(self.checkout(revision), work, ignore=shutil.ignore_patterns(".git"))
            for folder in ("projects", "agents"):
                (work / folder).mkdir(exist_ok=True)
                for f in (work / folder).glob("*.yaml"):
                    f.unlink()
            for pid, spec in records["project"].items():
                (work / "projects" / f"{pid}.yaml").write_text(yaml.safe_dump(spec, sort_keys=False))
            for aid, spec in records["agent"].items():
                (work / "agents" / f"{aid}.yaml").write_text(yaml.safe_dump(spec, sort_keys=False))
            if records["exception"]:
                (work / "projects" / "_exceptions.yaml").write_text(
                    yaml.safe_dump({"exceptions": records["exception"]}, sort_keys=False))
            write_catalog(work, records)
            (work / "settings").mkdir(exist_ok=True)
            for sid, spec in (records.get("setting") or {}).items():
                (work / "settings" / f"{sid}.yaml").write_text(yaml.safe_dump(spec, sort_keys=False))
            yield work

    @staticmethod
    def _gen(work: Path, *args: str, env: dict[str, str] | None = None) -> str:
        env = {**os.environ, **(env or {})}
        # The settings and the catalog first (validated, rendered to data.registry.settings,
        # data.registry.catalog and the gateway's values), then the projects, which are
        # checked against them.
        for script in ("gen-settings.py", "gen-catalog.py"):
            if (work / "scripts" / script).exists():
                run = subprocess.run([sys.executable, f"scripts/{script}"], cwd=work,
                                     capture_output=True, text=True, env=env)
                if run.returncode != 0:
                    errors = [l.strip() for l in (run.stderr or run.stdout).splitlines() if l.strip()]
                    raise RenderError(errors or [f"{script} failed"])
        run = subprocess.run([sys.executable, "scripts/gen-projects.py", *args], cwd=work,
                             capture_output=True, text=True, env=env)
        if run.returncode != 0:
            errors = [l.strip() for l in (run.stderr or run.stdout).splitlines() if l.strip()]
            raise RenderError(errors or ["gen-projects.py failed"])
        return run.stdout

    def render(self, records: dict[str, dict[str, dict]], revision: str, out: Path,
               also: dict[str, Path] | None = None, env: dict[str, str] | None = None) -> Path:
        """records: {"project": {id: spec}, "agent": {...}, "exception": {project: entry}}.
        Writes the bundle directory to out; raises RenderError with the script's findings.
        also: {path in the repo: destination}, other generated files to keep.
        env: for gen-projects.py (KAGENT_VALUES, KAGENT_RESOURCES: KagentWiring)."""
        with self.prepared(records, revision) as work:
            self._gen(work, env=env)
            if out.exists():
                shutil.rmtree(out)
            shutil.copytree(work / "policies" / "gateway-projects", out)
            for src, dst in (also or {}).items():
                if (work / src).exists():
                    shutil.copyfile(work / src, dst)
        return out

    def lines(self, records: dict[str, dict[str, dict]], revision: str, flag: str) -> str:
        """gen-projects.py with a flag (--keys) over the records."""
        with self.prepared(records, revision) as work:
            return self._gen(work, flag)
