"""Real PHP tooling for the migration scan, run in a sandbox: Rector, PHPStan and `php -l`.

The built-in breakage scan (scanner.py) is fast, explainable and always available. When a sandbox is
set up (MIGRATION_TOOLS), these tools add what a rule list cannot:
- Rector (dry run): the upgrade changes it would make for the target PHP version, as diffs;
- PHPStan (with phpVersion set to the target): type and call errors the new version would raise;
- php -l: files that do not even parse.

The site's code is untrusted input, so the tools never run next to the app:
- DockerSandbox (production): `docker run` with no network, a read-only root, the code mounted
  read-only, all capabilities dropped, no-new-privileges, an unprivileged user, and memory, CPU, PID and
  time limits. Commands are argument lists, never a shell string. Every container has its own name, so
  that a run that is stopped can be removed.
- LocalSandbox (development only, refused when APP_ENV=production): runs locally installed binaries in
  a temporary folder with a clean environment, CPU and file-size limits and a timeout. It has no
  network isolation, which is why it is refused in production.

The image (docker/php-tools/Dockerfile) holds PHP, Composer, Rector and PHPStan. Build it yourself;
nothing is pulled at run time.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
import tempfile
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Protocol

from ..config import ConfigError, Settings
from .scanner import is_code, name_some

log = logging.getLogger(__name__)

MAX_FILES = 5000
MAX_BYTES = 50 * 1024 * 1024
MAX_OUTPUT = 5 * 1024 * 1024  # of stdout and of stderr
LINT_FILES_PER_RUN = 200
MAX_LINT_FILES = 2000  # per plan: the owner waits for it
REMOVE_TIMEOUT = 15  # seconds


@dataclass
class RunResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False
    stopped: bool = False  # it wrote more than MAX_OUTPUT


class Sandbox(Protocol):
    name: str

    def available(self, tool: str) -> bool: ...

    async def run(self, tool: str, args: list[str], files: dict[str, str]) -> RunResult: ...


def safe_relpath(path: str) -> str:
    """A code path from the host or an upload, as a safe relative path inside the work folder."""
    p = PurePosixPath(path.replace("\\", "/"))
    if p.is_absolute() or ".." in p.parts or not p.parts or "\0" in path or any(part.startswith("-") for part in p.parts):
        raise ValueError(f"unsafe path {path!r}")
    return str(p)


def too_much_code(files: dict[str, str]) -> bool:
    return len(files) > MAX_FILES or sum(len(t) for t in files.values()) > MAX_BYTES


def write_tree(root: Path, files: dict[str, str]) -> None:
    if too_much_code(files):
        raise ValueError("too much code for one sandbox run")
    for rel, text in files.items():
        target = root / safe_relpath(rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")


async def _read(stream: asyncio.StreamReader, proc: asyncio.subprocess.Process) -> tuple[bytes, bool]:
    """The output up to MAX_OUTPUT, and whether there was more. More stops the process."""
    chunks, size = [], 0
    while chunk := await stream.read(65536):
        if size + len(chunk) > MAX_OUTPUT:
            _kill(proc)
            return b"".join(chunks) + chunk[:MAX_OUTPUT - size], True
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks), False


def _kill(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass


async def _finish(proc: asyncio.subprocess.Process) -> None:
    """Stop the process and drop what is still in its pipes; an unread pipe would keep wait() from returning."""
    async def drop(stream: asyncio.StreamReader) -> None:
        while await stream.read(65536):
            pass

    _kill(proc)
    try:
        await asyncio.wait_for(asyncio.gather(drop(proc.stdout), drop(proc.stderr), proc.wait()), 5)
    except TimeoutError:  # a child of the tool still holds the pipes
        log.warning("A sandboxed tool was stopped, but something it started may still run")


async def _exec(cmd: list[str], *, cwd: str, timeout: int, env: dict[str, str] | None = None,
                preexec=None) -> RunResult:
    proc = await asyncio.create_subprocess_exec(*cmd, cwd=cwd, env=env, stdout=asyncio.subprocess.PIPE,
                                                stderr=asyncio.subprocess.PIPE, preexec_fn=preexec)
    try:
        async with asyncio.timeout(timeout):
            (out, more_out), (err, more_err) = await asyncio.gather(
                _read(proc.stdout, proc), _read(proc.stderr, proc))
            if not (more_out or more_err):
                await proc.wait()
    except TimeoutError:
        return RunResult(-1, "", "timed out", timed_out=True)
    finally:
        if proc.returncode is None:  # timed out, too much output, or this task was cancelled
            await _finish(proc)
    stdout, stderr = out.decode("utf-8", "replace"), err.decode("utf-8", "replace")
    if more_out or more_err:
        return RunResult(-1, stdout, stderr + "\nstopped: more than 5 MB of output", stopped=True)
    return RunResult(proc.returncode or 0, stdout, stderr)


TOOL_COMMANDS = {
    "rector": ["/tools/vendor/bin/rector"],
    "phpstan": ["/tools/vendor/bin/phpstan"],
    "php": ["php"],
}


class DockerSandbox:
    name = "docker"

    def __init__(self, settings: Settings, docker: str = "docker"):
        self.image, self.timeout, self.docker = settings.sandbox_image, settings.sandbox_timeout, docker

    def available(self, tool: str) -> bool:
        return shutil.which(self.docker) is not None

    def command(self, workdir: str, tool: str, args: list[str], name: str | None = None) -> list[str]:
        return [self.docker, "run", "--rm", "--name", name or self.new_name(), "--network", "none", "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--user", "65534:65534", "--pids-limit", "256",
                "--memory", "1g", "--cpus", "1", "--tmpfs", "/tmp:rw,noexec,nosuid,size=128m",
                "--env", "HOME=/tmp", "-v", f"{workdir}:/app:ro", "-w", "/app", self.image,
                *TOOL_COMMANDS[tool], *args]

    async def run(self, tool: str, args: list[str], files: dict[str, str]) -> RunResult:
        name, finished = self.new_name(), False
        with tempfile.TemporaryDirectory(prefix="pw-sbx-") as tmp:
            # The temporary folder is private to this user. The container's user has to read the code, so that
            # is in a folder of its own inside it.
            code = Path(tmp) / "code"
            code.mkdir(mode=0o755)
            await asyncio.to_thread(write_tree, code, files)
            try:
                r = await _exec(self.command(str(code), tool, args, name), cwd=tmp, timeout=self.timeout)
                finished = not (r.timed_out or r.stopped)
                return r
            finally:
                if not finished:
                    await self._remove(name)

    @staticmethod
    def new_name() -> str:
        return f"pw-sbx-{uuid.uuid4().hex}"

    async def _remove(self, name: str) -> None:
        """Stopping the docker command does not stop its container, so remove it: this one, by its exact name."""
        try:
            proc = await asyncio.create_subprocess_exec(
                self.docker, "rm", "--force", name, stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        except OSError as exc:
            log.error("Could not remove the sandbox container %s: %s", name, type(exc).__name__)
            return
        try:
            code = await asyncio.wait_for(proc.wait(), REMOVE_TIMEOUT)
        except TimeoutError:
            code = None
        finally:
            _kill(proc)
        if code != 0:
            log.error("Could not remove the sandbox container %s; check it with: docker ps", name)


class LocalSandbox:
    """Development only: locally installed tools, no network isolation."""

    name = "local"

    def __init__(self, settings: Settings):
        if settings.is_production:
            raise ConfigError("MIGRATION_TOOLS=local is for development only. Use docker in production.")
        self.timeout = settings.sandbox_timeout
        self.bins = {"rector": shutil.which("rector"), "phpstan": shutil.which("phpstan"), "php": shutil.which("php")}

    def available(self, tool: str) -> bool:
        return self.bins.get(tool) is not None

    @staticmethod
    def _limits() -> None:  # runs in the child before exec
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
        resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024 * 1024, 64 * 1024 * 1024))

    async def run(self, tool: str, args: list[str], files: dict[str, str]) -> RunResult:
        if not self.available(tool):
            return RunResult(127, "", f"{tool} is not installed")
        with tempfile.TemporaryDirectory(prefix="pw-sbx-") as tmp:
            # The tools' own config files name /app (the container path); here the code is in tmp.
            await asyncio.to_thread(write_tree, Path(tmp), {
                p: t.replace("/app", tmp) if p.startswith(".patchwarden-") else t for p, t in files.items()})
            args = [a.replace("/app", tmp) for a in args]
            env = {"PATH": "/usr/bin:/bin:/opt/homebrew/bin", "HOME": tmp, "LANG": "C.UTF-8"}
            r = await _exec([self.bins[tool], *args], cwd=tmp, timeout=self.timeout, env=env, preexec=self._limits)
            for real in (str(Path(tmp).resolve()), tmp):  # report paths as the container would: /app/...
                r.stdout, r.stderr = r.stdout.replace(real, "/app"), r.stderr.replace(real, "/app")
            return r


def make_sandbox(settings: Settings) -> Sandbox | None:
    if settings.migration_tools == "docker":
        return DockerSandbox(settings)
    if settings.migration_tools == "local":
        return LocalSandbox(settings)
    return None


# --- the tools ---------------------------------------------------------------------------

def _php_id(version: str) -> tuple[int, int]:
    m = re.match(r"^(\d+)\.(\d+)", version or "")
    if not m:
        raise ValueError("bad version")
    return int(m.group(1)), int(m.group(2))


def _extensions(files: dict[str, str]) -> list[str]:
    """As written in the file names (PHP and php). Rector and PHPStan only look at .php files if not told."""
    return sorted({p.rsplit(".", 1)[1] for p in files if is_code(p)} | {"php"})


def rector_config(to_version: str, extensions: Sequence[str] = ("php",)) -> str:
    major, minor = _php_id(to_version)
    return ("<?php\nuse Rector\\Config\\RectorConfig;\n"
            "return RectorConfig::configure()\n"
            "    ->withPaths([__DIR__])\n"
            "    ->withSkip([__DIR__ . '/vendor', __DIR__ . '/wp-admin', __DIR__ . '/wp-includes'])\n"
            f"    ->withFileExtensions([{', '.join(repr(e) for e in extensions)}])\n"
            f"    ->withPhpSets(php{major}{minor}: true);\n")


def phpstan_config(to_version: str, extensions: Sequence[str] = ("php",)) -> str:
    major, minor = _php_id(to_version)
    return ("parameters:\n"
            "    level: 0\n"
            f"    phpVersion: {major * 10000 + minor * 100}\n"
            "    paths:\n        - /app\n"
            "    fileExtensions:\n" + "".join(f"        - {e}\n" for e in extensions) +
            "    excludePaths:\n        - /app/vendor\n        - /app/wp-admin\n        - /app/wp-includes\n"
            "    tmpDir: /tmp/phpstan\n")


def parse_rector(stdout: str, root: str = "/app") -> dict:
    data = json.loads(stdout[stdout.find("{"):])
    changes = [{"file": _rel(d.get("file", ""), root), "rectors": [r.rsplit("\\", 1)[-1] for r in d.get("applied_rectors", [])],
                "diff": d.get("diff", "")[:20000]} for d in data.get("file_diffs", [])]
    return {"changed_files": data.get("totals", {}).get("changed_files", len(changes)), "changes": changes,
            "errors": [e.get("message", str(e)) if isinstance(e, dict) else str(e) for e in data.get("errors", [])][:200]}


def parse_phpstan(stdout: str, root: str = "/app") -> dict:
    data = json.loads(stdout[stdout.find("{"):])
    errors = []
    for path, info in (data.get("files") or {}).items():
        for m in info.get("messages", []):
            errors.append({"file": _rel(path, root), "line": m.get("line"), "message": m.get("message", ""),
                           "identifier": m.get("identifier")})
    errors.sort(key=lambda e: (e["file"], e["line"] or 0))
    return {"file_errors": data.get("totals", {}).get("file_errors", len(errors)), "errors": errors[:1000],
            "general": [str(e) for e in data.get("errors", [])][:50]}


def parse_lint(output: str, root: str = "/app") -> list[dict]:
    # The file is the last "in /app/..." of the line: names can have spaces, and a message can name another file.
    lint = re.compile(r"^(?:PHP )?(?:Parse|Fatal) error:\s*(?P<msg>.+) in (?P<file>" + re.escape(root.rstrip("/"))
                      + r"/.+?) on line (?P<line>\d+)\s*$", re.MULTILINE)
    seen, out = set(), []
    for m in lint.finditer(output):  # php prints each error on stdout and on stderr: keep one
        e = (_rel(m.group("file"), root), int(m.group("line")), m.group("msg").strip())
        if e not in seen:
            seen.add(e)
            out.append({"file": e[0], "line": e[1], "message": e[2]})
    return out


def _rel(path: str, root: str) -> str:
    for prefix in (root.rstrip("/") + "/", "/app/"):
        if path.startswith(prefix):
            return path[len(prefix):]
    return path.lstrip("./")


_THIRD_PARTY = re.compile(r"(?:^|/)(?:vendor|wp-admin|wp-includes)/")


async def tool_scan(sandbox: Sandbox, files: dict[str, str], to_version: str) -> dict:
    """Run every available tool. A tool that is missing or fails is reported, never fatal, and so are the files a
    tool did not get ("partial", with `not_checked`)."""
    code: dict[str, str] = {}
    refused: list[str] = []  # names the sandbox does not take
    for path, text in files.items():
        if is_code(path):
            try:
                safe_relpath(path)
                code[path] = text
            except ValueError:
                refused.append(path)
    total = len(code) + len(refused)
    out: dict = {"sandbox": sandbox.name, "target_version": to_version, "tools": {}}

    async def run(tool: str, args: list[str], run_files: dict[str, str]) -> RunResult:
        try:
            return await sandbox.run(tool, args, run_files)
        except (ValueError, OSError) as exc:  # the files could not be written, or the program did not start
            log.warning("The sandbox could not run %s: %s", tool, type(exc).__name__)
            return RunResult(-1, "", exc.strerror or type(exc).__name__ if isinstance(exc, OSError) else str(exc))

    def failed(r: RunResult, what: str) -> dict:
        return {"status": "timed_out" if r.timed_out else "failed", "message": f"{what} did not finish",
                "detail": (r.stderr or r.stdout)[-500:]}

    def report(result: dict, what: str, missing: list[str]) -> dict:
        if missing:
            if result["status"] == "ok":
                result = {**result, "status": "partial",
                          "message": f"{what} checked {total - len(missing)} of {total} files"}
            result["not_checked"] = {"count": len(missing), "files": sorted(missing)[:200]}
        return result

    if sandbox.available("php"):
        lint_errors: list[dict] = []
        ordered = sorted(code, key=lambda p: (_THIRD_PARTY.search(p) is not None, p))  # the site's own code first
        paths, missing, problem = ordered[:MAX_LINT_FILES], refused + ordered[MAX_LINT_FILES:], None
        for i in range(0, len(paths), LINT_FILES_PER_RUN):  # php -l takes many files at once (PHP 8.3+)
            chunk = paths[i:i + LINT_FILES_PER_RUN]
            r = await run("php", ["-l", *[f"/app/{safe_relpath(p)}" for p in chunk]], {p: code[p] for p in chunk})
            errors = parse_lint(r.stdout + "\n" + r.stderr)
            lint_errors += errors
            if r.exit_code not in (0, 255) or (r.exit_code and not errors):  # 255: there are syntax errors
                missing, problem = missing + chunk, r
        result = {"status": "ok", "errors": lint_errors}
        if problem and len(missing) == total:
            result = {**failed(problem, "php -l"), "errors": lint_errors}
        out["tools"]["lint"] = report(result, "php -l", missing)
    else:
        out["tools"]["lint"] = {"status": "unavailable"}

    async def analyse(tool: str, what: str, args: list[str], config_name: str, config: str, parse) -> dict:
        run_files = {**code, config_name: config}
        if too_much_code(run_files):
            message = (f"{what} did not run: this site has {total} PHP files, and it takes at most 5,000 files and "
                       "50 MB of code")
            return report({"status": "failed", "message": message}, what, [*code, *refused])
        r = await run(tool, args, run_files)
        try:
            return report({"status": "ok", **parse(r.stdout)}, what, refused)
        except (ValueError, KeyError, AttributeError):
            return failed(r, what)

    if sandbox.available("rector"):
        out["tools"]["rector"] = await analyse(
            "rector", "Rector", ["process", "--dry-run", "--output-format=json", "--no-progress-bar",
                                 "--config", "/app/.patchwarden-rector.php"],
            ".patchwarden-rector.php", rector_config(to_version, _extensions(code)), parse_rector)
    else:
        out["tools"]["rector"] = {"status": "unavailable"}

    if sandbox.available("phpstan"):
        out["tools"]["phpstan"] = await analyse(
            "phpstan", "PHPStan", ["analyse", "--error-format=json", "--no-progress", "--no-interaction",
                                   "-c", "/app/.patchwarden-phpstan.neon"],
            ".patchwarden-phpstan.neon", phpstan_config(to_version, _extensions(code)), parse_phpstan)
    else:
        out["tools"]["phpstan"] = {"status": "unavailable"}
    return out


def plan_additions(tools: dict) -> list[dict]:
    """Extra plan steps from the tools, in the same shape as the rule-based fixes."""
    t = tools.get("tools", {})
    steps = []
    if t.get("lint", {}).get("errors"):
        e = t["lint"]["errors"]
        steps.append({"rule": "tool:php-lint", "severity": "error", "title": "Files that do not parse",
                      "fix": "Fix the syntax errors first; nothing else can be checked in these files.",
                      "automatic": False, "count": len(e), "where": [f"{x['file']}:{x['line']}" for x in e],
                      "who": "A developer fixes this on staging"})
    if t.get("phpstan", {}).get("errors"):
        e = t["phpstan"]["errors"]
        steps.append({"rule": "tool:phpstan", "severity": "error",
                      "title": f"Errors PHPStan finds for PHP {tools.get('target_version')}",
                      "fix": "Fix each reported call or type error.", "automatic": False, "count": len(e),
                      "where": [f"{x['file']}:{x['line']}" for x in e][:200], "who": "A developer fixes this on staging"})
    if t.get("rector", {}).get("changes"):
        c = t["rector"]["changes"]
        steps.append({"rule": "tool:rector", "severity": "warning", "title": "Upgrade changes Rector proposes",
                      "fix": "Review Rector's diffs; apply them on staging.", "automatic": False, "count": len(c),
                      "where": [x["file"] for x in c][:200], "who": "A developer reviews and applies this on staging"})
    return steps


def plan_notes(tools: dict) -> list[str]:
    """What the owner has to know about files the tools did not get."""
    missing = [x for x in tools.get("tools", {}).values() if x.get("not_checked")]
    if not missing:
        return []
    names = {f for x in missing for f in x["not_checked"]["files"]}
    count = max(x["not_checked"]["count"] for x in missing)
    return [f"Not checked by the extra PHP tools: {name_some(names, count)}. {'. '.join(x['message'] for x in missing)}."]


def available_tools(sandbox: Sandbox | None) -> dict[str, bool]:
    return {t: bool(sandbox and sandbox.available(t)) for t in ("php", "rector", "phpstan")}

