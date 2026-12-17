"""Run execution and scheduling for manifest pages (plan §3.4, §4.2).

``RunScheduler`` decides *which* runs execute and in *what order*; it is plain
Python so it can be tested without Textual. Pages call it from a thread worker.

Invariants
* Each run executes at most once per page visit; every slot bound to it reads
  the cached result (one ``firewall status`` feeds strip, toggles and table).
* Only ``risk = "read"`` commands execute. Mutations are previewed until the
  confirm/askpass path lands (Phase 3); asking the scheduler to execute one
  raises ``PermissionError``.
* ``refreshes`` re-runs exactly the named runs after an action.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from sudolens.schemas import validate_output
from sudolens.tui_manifest import REPO, CommandSpec, PageSpec, RunSpec, command_envelope


@dataclass
class RunResult:
    run_id: str
    command: CommandSpec
    data: Any = None
    errors: List[Dict[str, Any]] = field(default_factory=list)
    source: str = "live"          # live | replay
    failure: Optional[str] = None
    argv: List[str] = field(default_factory=list)
    returncode: Optional[int] = None
    elapsed: float = 0.0


Executor = Callable[[str, CommandSpec, Dict[str, Any]], RunResult]
StreamOutput = Callable[[str, str], None]
STREAM_TAIL_LINES = 500


def build_argv(command: CommandSpec, args: Dict[str, Any]) -> List[str]:
    """CLI tokens after ``sudolens`` for a command and its argument values."""
    tokens = list(command.argv)
    for spec in command.args:
        value = args.get(spec.name)
        if value in (None, "", False):
            continue
        # a multi-value argument typed into one field is split like a shell would
        values = shlex.split(value) if spec.multi and isinstance(value, str) else value if isinstance(value, list) else [value]
        if not spec.option:
            tokens += [str(v) for v in values]
        elif spec.kind == "flag":
            tokens.append(spec.option)
        elif spec.repeat:
            for value in values:
                # Keep a program argument like --help or --dry-run inside its own option.
                if str(value).startswith("-"):
                    tokens.append(f"{spec.option}={value}")
                else:
                    tokens.extend([spec.option, str(value)])
        else:
            tokens += [spec.option, *(str(v) for v in values)]                 # --opt a b
    return tokens


def preview_command(command: CommandSpec, args: Dict[str, Any]) -> str:
    """The exact CLI line an action would run (shown instead of running it)."""
    return shlex.join(["sudolens", *build_argv(command, args)])


def _first_json(text: str) -> Any:
    decoder = json.JSONDecoder()
    for index, char in enumerate(text):
        if char in "[{":
            try:
                return decoder.raw_decode(text[index:])[0]
            except json.JSONDecodeError:
                continue
    return None


def run_replay(run_id: str, command: CommandSpec, args: Optional[Dict[str, Any]] = None) -> RunResult:
    """Result from the committed, sanitized fixture (no process runs)."""
    envelope, status = command_envelope(command)
    argv = build_argv(command, args or {})
    if envelope is None:
        return RunResult(run_id, command, source="replay", failure=f"no replayable fixture ({status})", argv=argv)
    dumped = envelope.model_dump(mode="json")
    return RunResult(run_id, command, dumped["data"], dumped.get("errors", []), source="replay", argv=argv, returncode=0)


_RUNNING: "set[subprocess.Popen]" = set()
_RUNNING_LOCK = threading.Lock()
_RUNNING_BY_ID: Dict[str, subprocess.Popen] = {}


def terminate_all() -> int:
    """Stop every CLI process pages started (the app is closing). Returns how many."""
    with _RUNNING_LOCK:
        procs = list(_RUNNING)
    for proc in procs:
        _terminate_child(proc)
    deadline = time.monotonic() + 2
    for proc in procs:
        try:
            proc.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            proc.kill()
    return len(procs)


def run_live(
    run_id: str,
    command: CommandSpec,
    args: Optional[Dict[str, Any]] = None,
    *,
    timeout: int = 300,
    on_line: Optional[Callable[[str], None]] = None,
) -> RunResult:
    """Run the CLI once and validate its output against the command's contract.

    The child is tracked so ``terminate_all`` can stop it when the app quits;
    otherwise a slow scan keeps the process alive after the TUI has closed."""
    tokens = build_argv(command, args or {})
    argv = [sys.executable, "-u", str(REPO / "sudolens" / "main.py"), "--json", *tokens]
    env = os.environ.copy()
    if command.needs_root and os.name == "posix" and sys.platform == "darwin":
        # sudolens stays unprivileged; it asks for administrator rights per operation via sudolens/privilege.py (see docs/tech-spec.md, privilege broker)
        env["SUDO_ASKPASS"] = str(REPO / "sudolens" / "tui_askpass.sh")
    started = time.monotonic()
    streaming = command.envelope_kind == "stream"
    child = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT if streaming else subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        text=True,
        cwd=REPO,
        env=env,
        start_new_session=os.name == "posix",
    )
    with _RUNNING_LOCK:
        _RUNNING.add(child)
        _RUNNING_BY_ID[run_id] = child
    try:
        if streaming:
            output_lines: List[str] = []
            assert child.stdout is not None
            for raw_line in child.stdout:
                line = raw_line.rstrip("\r\n")
                output_lines.append(line)
                if len(output_lines) > STREAM_TAIL_LINES:
                    del output_lines[:-STREAM_TAIL_LINES]
                if on_line is not None:
                    if command.encoding == "jsonl":
                        try:
                            sample = validate_output(line, command.emits, **command.normalize_kwargs()).data[0]
                            on_line(sample.display_text())
                        except (ValueError, IndexError):
                            on_line("Invalid health sample")
                    else:
                        on_line(line)
            child.wait()
            stdout = "\n".join(output_lines)
            stderr = ""
        else:
            try:
                stdout, stderr = child.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                _terminate_child(child)
                child.communicate()
                return RunResult(run_id, command, failure=f"timed out after {timeout}s", argv=tokens, elapsed=time.monotonic() - started)
    finally:
        with _RUNNING_LOCK:
            _RUNNING.discard(child)
            if _RUNNING_BY_ID.get(run_id) is child:
                _RUNNING_BY_ID.pop(run_id, None)
    proc = subprocess.CompletedProcess(argv, child.returncode, stdout, stderr)
    if child.returncode < 0 and not streaming:
        return RunResult(run_id, command, failure="stopped", argv=tokens, returncode=child.returncode,
                         elapsed=time.monotonic() - started)
    elapsed = time.monotonic() - started
    raw = proc.stdout if streaming else _first_json(proc.stdout)
    if raw is None and command.encoding in {"text", "lines", "exit"}:
        raw = proc.stdout
    try:
        validation_code = 0 if streaming and child.returncode < 0 else proc.returncode
        envelope = validate_output(raw, command.emits, **command.normalize_kwargs(validation_code))
    except Exception as exc:  # contract violation: show it, never guess
        reason = (proc.stderr.strip().splitlines() or [""])[-1] if proc.returncode not in command.success else ""
        detail = reason or str(exc).splitlines()[0]
        return RunResult(run_id, command, failure=f"output broke its contract: {detail}", argv=tokens,
                         returncode=proc.returncode, elapsed=elapsed)
    dumped = envelope.model_dump(mode="json")
    return RunResult(run_id, command, dumped["data"], dumped.get("errors", []), argv=tokens,
                     returncode=proc.returncode, elapsed=elapsed)


def _terminate_child(child: subprocess.Popen) -> None:
    try:
        if os.name == "posix":
            import signal

            os.killpg(child.pid, signal.SIGTERM)
        elif child.poll() is None:
            child.terminate()
    except OSError:
        try:
            child.terminate()
        except Exception:
            pass

    def force_kill_if_needed() -> None:
        time.sleep(2)
        try:
            if os.name == "posix":
                import signal

                os.killpg(child.pid, signal.SIGKILL)
            elif child.poll() is None:
                child.kill()
        except OSError:
            pass

    threading.Thread(target=force_kill_if_needed, daemon=True).start()


def stop_run(run_id: str) -> bool:
    """Stop one active page run, including subprocesses it started."""
    with _RUNNING_LOCK:
        child = _RUNNING_BY_ID.get(run_id)
    if child is None:
        return False
    _terminate_child(child)
    return True


def execute(run_id: str, command: CommandSpec, *, replay: bool, timeout: int = 300) -> RunResult:
    """Back-compatible single-run entry point used by the preview harness."""
    return run_replay(run_id, command) if replay else run_live(run_id, command, timeout=timeout)


def executor_for(replay_mode: bool) -> Executor:
    return run_replay if replay_mode else run_live


class RunScheduler:
    """Plans and executes a page's runs; caches results for the page visit."""

    def __init__(
        self,
        page: PageSpec,
        commands: Dict[str, CommandSpec],
        executor: Executor,
        stream_output: Optional[StreamOutput] = None,
    ) -> None:
        self.page, self.commands, self.executor = page, commands, executor
        self.stream_output = stream_output
        self.runs: Dict[str, RunSpec] = {run.id: run for run in page.runs}
        self.results: Dict[str, RunResult] = {}
        self.executions: List[str] = []   # every run id actually executed, in order
        self.last_args: Dict[str, Dict[str, Any]] = {}   # args a run last executed with (forms, selections)

    # -- planning ------------------------------------------------------

    def command(self, run_id: str) -> CommandSpec:
        return self.commands[self.runs[run_id].command]

    def waves(self, run_ids: List[str]) -> List[List[str]]:
        """Group runs into waves: same ``wave`` (or ``order``) runs together,
        and a run never shares or precedes a wave with a run it depends on."""
        wanted = [self.runs[r] for r in run_ids]
        level: Dict[str, int] = {}
        keys = sorted({(r.wave if r.wave is not None else r.order) for r in wanted})
        for run in sorted(wanted, key=lambda r: (r.wave if r.wave is not None else r.order)):
            base = keys.index(run.wave if run.wave is not None else run.order)
            deps = [level[d] + 1 for d in run.depends_on if d in level]
            level[run.id] = max([base, *deps])
        grouped: Dict[int, List[str]] = {}
        for run in wanted:
            grouped.setdefault(level[run.id], []).append(run.id)
        return [grouped[k] for k in sorted(grouped)]

    def outbound(self, run_id: str) -> bool:
        """A read that must never run automatically or repeat on refresh."""
        command = self.command(run_id)
        return bool(command.read_confirmation_reason)

    def triggered(self, trigger: str) -> List[str]:
        """Read runs with this trigger, e.g. ``on_open`` or ``on_view:audit``."""
        return [r.id for r in self.page.runs if r.trigger == trigger and self.command(r.id).risk == "read"]

    def manual_runs(self) -> List[str]:
        """Read runs the user can start from the page header: manual ones, and
        long-running ones (which a revisit does not repeat on its own)."""
        return [r.id for r in self.page.runs if self.command(r.id).risk == "read"
                and (r.trigger == "manual" or self.command(r.id).long_running)]

    def refreshed_by(self, run_id: str) -> List[str]:
        """Runs whose completion will refresh ``run_id`` (e.g. a scan refreshes its cached read)."""
        return [r.id for r in self.page.runs if run_id in self.refresh_targets(r.id)]

    def refresh_targets(self, run_id: str) -> List[str]:
        """Runs to re-execute after ``run_id`` completes: its ``refreshes`` and ``after:`` followers."""
        followers = [r.id for r in self.page.runs if r.trigger == f"after:{run_id}"]
        return list(dict.fromkeys(self.runs[run_id].refreshes + followers))

    # -- execution -----------------------------------------------------

    def execute(
        self,
        run_ids: List[str],
        *,
        force: bool = False,
        on_start: Optional[Callable[[str], None]] = None,
        on_result: Optional[Callable[[RunResult], None]] = None,
        args: Optional[Dict[str, Dict[str, Any]]] = None,
    ) -> Dict[str, RunResult]:
        """Execute runs wave by wave (parallel within a wave). Cached runs are
        skipped unless ``force``. Returns the results produced by this call."""
        for run_id in run_ids:
            if self.command(run_id).risk != "read":
                raise PermissionError(f"{run_id}: {self.command(run_id).id} changes the system; preview it instead")
        produced: Dict[str, RunResult] = {}
        for wave in self.waves(run_ids):
            todo = [r for r in wave if force or r not in self.results]
            if not todo:
                continue
            for run_id in todo:
                if on_start:
                    on_start(run_id)

            def one(run_id: str) -> RunResult:
                run = self.runs[run_id]
                given = (args or {}).get(run_id)
                if given is not None:
                    self.last_args[run_id] = given
                values = {**run.args, **self.last_args.get(run_id, {})}
                unfilled = [k for k, v in values.items() if isinstance(v, str) and v.startswith("{") and v.endswith("}")]
                if unfilled:  # e.g. an on_select run before any row was selected
                    return RunResult(run_id, self.command(run_id), failure=f"needs {', '.join(unfilled)}")
                command = self.command(run_id)
                if self.executor is run_live and command.envelope_kind == "stream":
                    on_line = None
                    if self.stream_output is not None:
                        on_line = lambda line: self.stream_output(run_id, line)
                    return run_live(run_id, command, values, on_line=on_line)
                return self.executor(run_id, command, values)

            with ThreadPoolExecutor(max_workers=max(1, len(todo))) as pool:
                for result in pool.map(one, todo):
                    self.results[result.run_id] = result
                    self.executions.append(result.run_id)
                    produced[result.run_id] = result
                    if on_result:
                        on_result(result)
        return produced

    def open(self, **kw: Any) -> Dict[str, RunResult]:
        return self.execute(self.triggered("on_open"), **kw)

    def refresh(self, **kw: Any) -> Dict[str, RunResult]:
        """Re-run everything currently shown (on_open plus runs already executed)."""
        shown = list(dict.fromkeys(self.triggered("on_open") + [r for r in self.results if self.command(r).risk == "read"]))
        return self.execute(shown, force=True, **kw)
