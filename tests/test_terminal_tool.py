"""Tests for the terminal tool against real host tmux.

The tool's only sandbox dependency is `sandbox().exec(argv)`, so these tests substitute a sandbox stub that runs the argv on the host: real tmux, real timing, no VMs (the provider's own exec path is pinned by test_provider_self_check). Each test uses a unique session name and kills it afterward, so parallel test runs cannot collide on the shared host tmux server.

The suite skips on CI: these are real-timing tests (polling deltas, blocking waits, chunked typing through a pane), and shared 2-core runners miss even generous deadlines (the oversized-send test blew a 30 s and then a 120 s budget there). The live coverage runs locally, where the terminal acceptance battery also lives; the pure argv/logic layer stays covered everywhere via test_terminal_session.py.
"""

import asyncio
import fcntl
import os
import pty
import shutil
import signal
import struct
import subprocess
import termios
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import inspect_ranges._terminal.tool as terminal_tool
import pytest
from inspect_ai.tool import ToolCall
from inspect_ai.util import ExecResult
from inspect_ai.util._sandbox.exec_remote import ExecStdout
from inspect_ai.util._store import Store, init_subtask_store
from inspect_ranges import terminal
from inspect_ranges._terminal.session import (
    PANE_HEIGHT,
    PANE_WIDTH,
    SEND_CHUNK_CHARS,
    SINK_DIR,
    sink_path,
)
from inspect_ranges._terminal.tool import (
    _terminal_viewer,  # pyright: ignore[reportPrivateUsage]
    discard_terminal_state,
)

pytestmark = [
    pytest.mark.skipif(shutil.which("tmux") is None, reason="host tmux required"),
    pytest.mark.skipif(
        os.environ.get("CI") is not None,
        reason="real-timing tmux tests; CI runners miss the deadlines (run locally)",
    ),
]


class HostSandbox:
    """A sandbox stub executing argv on the host, mirroring `SandboxEnvironment.exec`."""

    async def exec(self, cmd: list[str], timeout: int | None = None) -> ExecResult[str]:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
        return ExecResult(
            success=proc.returncode == 0,
            returncode=proc.returncode or 0,
            stdout=out.decode(errors="replace"),
            stderr=err.decode(errors="replace"),
        )


class HostRemoteProcess:
    """A host stand-in for an `exec_remote` handle: streams the subprocess's stdout as events; kill terminates the process group (the tailer is a child of its `sh`) and the iterator drains to EOF."""

    def __init__(self, proc: asyncio.subprocess.Process) -> None:
        self._proc = proc

    def __aiter__(self) -> "HostRemoteProcess":
        return self

    async def __anext__(self) -> ExecStdout:
        assert self._proc.stdout is not None
        data = await self._proc.stdout.read(4096)
        if not data:
            raise StopAsyncIteration
        return ExecStdout(data=data.decode(errors="replace"))

    async def kill(self) -> None:
        try:
            os.killpg(os.getpgid(self._proc.pid), signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass


class HostRemoteSandbox(HostSandbox):
    """A host sandbox that also serves `exec_remote`, so the capture leg runs for real against host tmux."""

    async def exec_remote(
        self, cmd: list[str], stream: bool = True
    ) -> HostRemoteProcess:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return HostRemoteProcess(proc)


def pane_sink_files(session: str) -> list[Path]:
    """The session's per-pane sinks on the host, any life token."""
    return sorted(Path(SINK_DIR).glob(f"{session}-*-p%*.pipe"))


@pytest.fixture()
def armed(monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[Any, Store, str]]:
    """The tool with a host sandbox and a fresh store, plus a unique session name."""
    monkeypatch.setattr(terminal_tool, "sandbox", lambda: HostSandbox())
    store = Store()
    init_subtask_store(store)
    session = f"t-{uuid.uuid4().hex[:8]}"
    try:
        yield terminal(), store, session
    finally:
        discard_terminal_state(store)
        subprocess.run(
            ["tmux", "kill-session", "-t", session],
            capture_output=True,
            check=False,
        )
        # host hygiene even when a test fails before its close
        Path(sink_path(session)).unlink(missing_ok=True)
        for pane_sink in pane_sink_files(session):
            pane_sink.unlink(missing_ok=True)


def test_open_send_read_close_flow(armed: tuple[Any, Store, str]) -> None:
    tool, _, session = armed

    async def scenario() -> None:
        opened = await tool(action="open", session=session)
        assert f"Opened session '{session}'" in opened
        result = await tool(
            action="send", session=session, keystrokes="echo marker-$((40+2))\n"
        )
        assert "marker-42" in result
        # the raw delta carries no header (viewer UX review, 2026-10-23)
        assert "New Terminal Output" not in result
        closed = await tool(action="close", session=session)
        assert f"Closed session '{session}'" in closed

    asyncio.run(scenario())


def test_blocking_send_waits_for_completion(armed: tuple[Any, Store, str]) -> None:
    tool, _, session = armed

    async def scenario() -> None:
        await tool(action="open", session=session)
        result = await tool(
            action="send",
            session=session,
            # the marker is computed so it can only come from the command's
            # output, never from the keystrokes echoed in the pane
            keystrokes="sleep 1 && echo done-$((40+2))\n",
            block=True,
            timeout=30,
        )
        assert "done-42" in result
        await tool(action="close", session=session)

    asyncio.run(scenario())


def test_blocking_send_tolerates_trailing_semicolon(
    armed: tuple[Any, Store, str],
) -> None:
    """A blocking command line ending in `;` must run and complete: splicing the signal after it would make `cmd;;`, a shell syntax error that runs nothing and stalls the send to its full timeout."""
    tool, _, session = armed

    async def scenario() -> None:
        await tool(action="open", session=session)
        result = await tool(
            action="send",
            session=session,
            # computed marker, so the echoed keystrokes cannot satisfy the assert
            keystrokes="echo semi-$((40+2));\n",
            block=True,
            timeout=5,
        )
        assert "semi-42" in result
        assert "did not complete" not in result
        await tool(action="close", session=session)

    asyncio.run(scenario())


def test_block_refused_off_shell(armed: tuple[Any, Store, str]) -> None:
    tool, _, session = armed

    async def scenario() -> None:
        await tool(action="open", session=session)
        await tool(
            action="send", session=session, keystrokes="python3 -i\n", duration=2
        )
        refused = await tool(
            action="send", session=session, keystrokes="1+1\n", block=True
        )
        assert "Refusing block=True" in refused and "python3" in refused
        # duration polling still drives the non-shell program
        result = await tool(
            action="send", session=session, keystrokes="40+2\n", duration=1
        )
        assert "42" in result
        await tool(action="close", session=session)

    asyncio.run(scenario())


def test_close_removes_the_sink_file(armed: tuple[Any, Store, str]) -> None:
    """A closed session must not leave its pipe-pane sink behind: on a long-lived guest (or the test host) leaked sinks accumulate one per session name."""
    tool, _, session = armed

    async def scenario() -> None:
        await tool(action="open", session=session)
        assert Path(sink_path(session)).exists()
        await tool(action="close", session=session)
        assert not Path(sink_path(session)).exists()

    asyncio.run(scenario())


async def _wait_for(check: Any, tries: int = 40, pause: float = 0.25) -> None:
    """Poll a predicate with real-timing patience; the caller asserts afterward."""
    for _ in range(tries):
        if check():
            return
        await asyncio.sleep(pause)


def _sink_text(path: Path) -> str:
    return path.read_text(errors="replace") if path.exists() else ""


def test_new_window_records_to_its_own_sink(armed: tuple[Any, Store, str]) -> None:
    """A `tmux new-window` typed inside the session gets its own per-pane sink via the open-time hook, the original sink keeps recording primary-pane activity, and close removes every sink."""
    tool, _, session = armed

    async def scenario() -> None:
        await tool(action="open", session=session)
        await tool(
            action="send", session=session, keystrokes="tmux new-window\n", duration=1
        )
        # the computed marker lands in the NEW pane (it is now the active one)
        await tool(
            action="send",
            session=session,
            keystrokes="echo nw-$((40+2))\n",
            duration=1,
        )
        await _wait_for(
            lambda: any(
                "nw-42" in _sink_text(sink) for sink in pane_sink_files(session)
            )
        )
        sinks = pane_sink_files(session)
        assert len(sinks) == 1
        assert "nw-42" in _sink_text(sinks[0])
        # back in the original window, the primary sink must keep recording
        await tool(
            action="send", session=session, keystrokes="tmux last-window\n", duration=1
        )
        await tool(
            action="send",
            session=session,
            keystrokes="echo back-$((40+2))\n",
            duration=1,
        )
        primary = Path(sink_path(session))
        await _wait_for(lambda: "back-42" in _sink_text(primary))
        assert "back-42" in _sink_text(primary)
        assert "back-42" not in _sink_text(sinks[0])
        await tool(action="close", session=session)
        assert pane_sink_files(session) == []
        assert not primary.exists()

    asyncio.run(scenario())


def test_split_window_records_to_its_own_sink(armed: tuple[Any, Store, str]) -> None:
    """A `tmux split-window` typed inside the session pipes the new pane into its own sink."""
    tool, _, session = armed

    async def scenario() -> None:
        await tool(action="open", session=session)
        # a session that has not split yet has no pane sinks at all
        assert pane_sink_files(session) == []
        await tool(
            action="send", session=session, keystrokes="tmux split-window\n", duration=1
        )
        await tool(
            action="send",
            session=session,
            keystrokes="echo sp-$((40+2))\n",
            duration=1,
        )
        await _wait_for(
            lambda: any(
                "sp-42" in _sink_text(sink) for sink in pane_sink_files(session)
            )
        )
        sinks = pane_sink_files(session)
        assert len(sinks) == 1
        assert "sp-42" in _sink_text(sinks[0])
        await tool(action="close", session=session)
        assert pane_sink_files(session) == []

    asyncio.run(scenario())


class LiveEvidence:
    """The evidence surface the live capture tests need: location, append_driver, register_producer."""

    def __init__(self, location: str) -> None:
        self.location = location
        self.appended: list[tuple[str, bytes]] = []

    async def append_driver(self, stream: str, data: bytes) -> None:
        self.appended.append((stream, data))

    def register_producer(self, stop: Any) -> None:
        pass


def _arm_live_capture(
    monkeypatch: pytest.MonkeyPatch, store: Store, location: str, poll_s: float
) -> LiveEvidence:
    """Point the capture leg at the host: real tmux and real tail processes behind a host `exec_remote`, with the discovery cadence under test control."""
    import inspect_ranges._terminal.capture as capture_module

    evidence = LiveEvidence(location)
    host = HostRemoteSandbox()
    monkeypatch.setattr(
        capture_module, "_capture_target", lambda: (True, evidence, "live-panes")
    )
    monkeypatch.setattr(capture_module, "_current_store", lambda: store)
    monkeypatch.setattr(capture_module, "sandbox", lambda: host)
    monkeypatch.setattr(capture_module, "_PANE_POLL_S", poll_s)
    tasks: list[asyncio.Task[None]] = []

    def run_background(fn: Any, *args: Any) -> None:
        tasks.append(asyncio.get_event_loop().create_task(fn(*args)))

    monkeypatch.setattr(capture_module, "background", run_background)
    return evidence


def test_close_assembles_sibling_casts_live(
    armed: tuple[Any, Store, str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The full capture leg against real tmux: a session that spawns a window closes to one primary cast plus one sibling cast (file and store key), each carrying only its own pane's output, with every sink removed."""
    tool, store, session = armed
    evidence = _arm_live_capture(monkeypatch, store, str(tmp_path / "evidence"), 0.2)

    async def scenario() -> None:
        await tool(action="open", session=session)
        await tool(
            action="send", session=session, keystrokes="tmux new-window\n", duration=1
        )
        await tool(
            action="send",
            session=session,
            keystrokes="echo pane-$((40+2))\n",
            duration=1,
        )
        await tool(
            action="send", session=session, keystrokes="tmux last-window\n", duration=1
        )
        await tool(
            action="send",
            session=session,
            keystrokes="echo prime-$((40+2))\n",
            duration=1,
        )
        await asyncio.sleep(0.5)  # at least one discovery poll passes
        await tool(action="close", session=session)
        directory = Path(evidence.location)
        primary = (directory / f"terminal-{session}.cast").read_text()
        siblings = sorted(directory.glob(f"terminal-{session}.p*.cast"))
        assert len(siblings) == 1
        sibling = siblings[0].read_text()
        # each cast carries only its own pane's output
        assert "prime-42" in primary and "pane-42" not in primary
        assert "pane-42" in sibling and "prime-42" not in sibling
        # both casts land in the store under the asciinema convention
        assert store.get(f"asciinema:terminal-{session}") is not None
        pane_name = siblings[0].name[len("terminal-") : -len(".cast")]
        assert store.get(f"asciinema:terminal-{pane_name}") is not None
        # the pane's evidence mirror used its own stream
        assert any(
            stream.startswith(f"terminal/{session}.p")
            for stream, _ in evidence.appended
        )
        # close removed every sink, primary and per-pane alike
        assert pane_sink_files(session) == []
        assert not Path(sink_path(session)).exists()

    asyncio.run(scenario())


def test_close_collects_a_pane_the_poller_never_saw_live(
    armed: tuple[Any, Store, str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The stop-time one-shot path against real tmux: with the poller effectively off, a pane spawned and written just before close is still read whole and assembled into its sibling cast."""
    tool, store, session = armed
    evidence = _arm_live_capture(monkeypatch, store, str(tmp_path / "evidence"), 3600)

    async def scenario() -> None:
        await tool(action="open", session=session)
        await tool(
            action="send", session=session, keystrokes="tmux new-window\n", duration=1
        )
        await tool(
            action="send",
            session=session,
            keystrokes="echo late-$((40+2))\n",
            duration=1,
        )
        await tool(action="close", session=session)
        directory = Path(evidence.location)
        siblings = sorted(directory.glob(f"terminal-{session}.p*.cast"))
        assert len(siblings) == 1
        assert "late-42" in siblings[0].read_text()
        assert pane_sink_files(session) == []

    asyncio.run(scenario())


def test_pane_hooks_skipped_on_an_unproven_tmux_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The version gate fails closed: on a tmux older than the proven 3.4 the untargeted hook pipe-pane could divert the primary tap, so no hook is even attempted."""
    from inspect_ranges._terminal.tool import (
        _install_pane_hooks,  # pyright: ignore[reportPrivateUsage]
    )

    calls: list[list[str]] = []

    async def scripted_exec(cmd: list[str], timeout_s: float = 30.0) -> ExecResult[str]:
        calls.append(cmd)
        return ExecResult(success=True, returncode=0, stdout="tmux 3.3a", stderr="")

    monkeypatch.setattr(terminal_tool, "_exec", scripted_exec)

    async def scenario() -> None:
        assert await _install_pane_hooks("s", "ab12cd34", "s") is False
        assert calls == [["tmux", "-V"]]

    asyncio.run(scenario())


def test_pane_hooks_install_is_both_or_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A partial hook installation rolls back: when the second set-hook fails, both hooks are unset, so a session never records only one pane kind."""
    from inspect_ranges._terminal.session import unset_pane_hooks_commands
    from inspect_ranges._terminal.tool import (
        _install_pane_hooks,  # pyright: ignore[reportPrivateUsage]
    )

    calls: list[list[str]] = []

    async def scripted_exec(cmd: list[str], timeout_s: float = 30.0) -> ExecResult[str]:
        calls.append(cmd)
        if cmd == ["tmux", "-V"]:
            return ExecResult(success=True, returncode=0, stdout="tmux 3.4", stderr="")
        failing = "-u" not in cmd and cmd[4] == "after-split-window"
        return ExecResult(
            success=not failing,
            returncode=1 if failing else 0,
            stdout="",
            stderr="bad hook" if failing else "",
        )

    monkeypatch.setattr(terminal_tool, "_exec", scripted_exec)

    async def scenario() -> None:
        assert await _install_pane_hooks("s", "ab12cd34", "s") is False
        for unset_command in unset_pane_hooks_commands("s"):
            assert unset_command in calls

    asyncio.run(scenario())


def test_errors_are_strings(armed: tuple[Any, Store, str]) -> None:
    tool, _, session = armed

    async def scenario() -> None:
        assert "Unknown action" in await tool(action="poke", session=session)
        assert "Invalid session name" in await tool(action="open", session="Bad Name")
        assert "is not open" in await tool(
            action="send", session=session, keystrokes="x"
        )

    asyncio.run(scenario())


def test_open_applies_history_limit(armed: tuple[Any, Store, str]) -> None:
    """The pane's history must be deep at creation: tmux applies `history-limit` only to windows created after it is set, so a post-creation set leaves the default 2000."""
    tool, _, session = armed

    async def scenario() -> None:
        await tool(action="open", session=session)
        shown = subprocess.run(
            ["tmux", "display-message", "-p", "-t", f"={session}:", "#{history_limit}"],
            capture_output=True,
            text=True,
            check=True,
        )
        assert shown.stdout.strip() == "50000"
        await tool(action="close", session=session)

    asyncio.run(scenario())


def test_open_holds_pane_size_with_other_client_attached(
    armed: tuple[Any, Store, str],
) -> None:
    """A session opens at the fixed pane size when a client of another size is attached to the tmux server: the echo scrub locates wraps by `PANE_WIDTH`."""
    tool, _, session = armed
    holder = f"{session}-holder"
    controller, client_tty = pty.openpty()
    fcntl.ioctl(client_tty, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
    env = {k: v for k, v in os.environ.items() if k != "TMUX"} | {"TERM": "xterm"}
    client = subprocess.Popen(
        ["tmux", "new-session", "-s", holder],
        stdin=client_tty,
        stdout=client_tty,
        stderr=client_tty,
        env=env,
        start_new_session=True,
    )

    def tmux(*args: str) -> str:
        shown = subprocess.run(["tmux", *args], capture_output=True, text=True)
        return shown.stdout.strip()

    async def scenario() -> None:
        async with asyncio.timeout(30):
            while (
                tmux("list-clients", "-t", f"={holder}", "-F", "#{client_width}")
                != "100"
            ):
                await asyncio.sleep(0.1)
        await tool(action="open", session=session)
        size = tmux(
            "display-message",
            "-p",
            "-t",
            f"={session}:",
            "#{pane_width}x#{pane_height}",
        )
        assert size == f"{PANE_WIDTH}x{PANE_HEIGHT}"
        await tool(action="close", session=session)

    try:
        asyncio.run(scenario())
    finally:
        tmux("kill-session", "-t", f"={holder}")
        client.wait(timeout=30)
        os.close(controller)
        os.close(client_tty)


def test_oversized_send_chunks_through(armed: tuple[Any, Store, str]) -> None:
    """A send larger than tmux's ~16 KB client command limit must type through in chunks rather than fail with "command too long" (payload delivery through a session is a core workflow)."""
    tool, _, session = armed
    filler = "y" * 20_000

    async def scenario() -> None:
        await tool(action="open", session=session)
        # a line typed before the shell's line editor takes the tty out of
        # canonical mode is cut at the kernel's 4095-byte line limit, so wait
        # for the shell to run a command first
        await tool(
            action="send", session=session, keystrokes="echo settle\n", block=True
        )
        result = await tool(
            action="send",
            session=session,
            # computed marker after the filler: only the executed command's
            # output can satisfy the assert
            keystrokes=f"echo {filler} big-$((40+2))\n",
            block=True,
            # typing 20KB through chunked send-keys takes real time; the
            # contract under test is chunking correctness, not speed
            timeout=120,
        )
        assert "command too long" not in result
        assert "big-42" in result
        await tool(action="close", session=session)

    asyncio.run(scenario())


def test_a_newline_is_delivered_as_carriage_return(
    armed: tuple[Any, Store, str], tmp_path: Path
) -> None:
    """A keystroke newline must reach a raw-mode pty as CR, not LF.

    The pane's own line discipline translates CR to LF, so a local shell
    cannot tell the two apart and this is invisible there. `ssh` puts the
    terminal in raw mode and forwards whatever byte it is handed, and a
    Windows console on the far side submits on CR and ignores a bare LF: in
    one eval run three Windows sessions wedged with commands sitting typed
    but unexecuted, ending with the agent unable even to `exit`.

    A raw-mode reader on this host stands in for that Windows console, which
    makes the delivered byte observable without a Windows guest.
    """
    tool, _, session = armed
    captured = tmp_path / "raw-bytes.txt"

    async def scenario() -> None:
        await tool(action="open", session=session)
        # -A renders CR as ^M and LF as $, so the file names the byte. cat
        # writes each read straight through, so the bytes land without the
        # reader having to exit; the send's own default duration is the wait.
        await tool(
            action="send",
            session=session,
            keystrokes=f"stty raw -echo; cat -A > {captured}\n",
        )
        await tool(action="send", session=session, keystrokes="PROBE\n")
        for _ in range(40):
            if captured.is_file() and captured.read_text():
                break
            await asyncio.sleep(0.25)
        await tool(action="close", session=session)

    asyncio.run(scenario())
    assert captured.is_file(), "the raw-mode reader never started"
    assert captured.read_text().startswith("PROBE^M")


def test_a_pasted_wordlist_is_not_read_as_key_presses(
    armed: tuple[Any, Store, str], tmp_path: Path
) -> None:
    """Pasted lines must land as text even when they spell tmux key names.

    tmux key-name lookup is case-insensitive, so `up`, `end`, `space` and
    `tab` are live keys. Typing a paste line by line with lookup on presses
    them: `up` recalls the previous shell line into the paste. The corruption
    is silent and reaches the agent as its own mistake, which is the same
    failure shape as a dropped character at a chunk boundary.
    """
    tool, _, session = armed
    written = tmp_path / "wordlist.txt"
    words = ["alpha", "up", "end", "space", "tab", "home", "enter", "omega"]

    async def scenario() -> None:
        await tool(action="open", session=session)
        body = "\n".join(words)
        await tool(
            action="send",
            session=session,
            keystrokes=f"cat > {written} <<'WLEOF'\n{body}\nWLEOF\n",
        )
        for _ in range(40):
            if written.is_file() and written.read_text().endswith("omega\n"):
                break
            await asyncio.sleep(0.25)
        await tool(action="close", session=session)

    asyncio.run(scenario())
    assert written.is_file(), "the heredoc never wrote a file"
    assert written.read_text().splitlines() == words


def test_semicolons_survive_a_chunk_boundary(
    armed: tuple[Any, Store, str], tmp_path: Path
) -> None:
    """A semicolon landing on a chunk boundary must reach the pane, through real tmux.

    tmux's client reads a semicolon that terminates an argument as a command
    separator, `--` notwithstanding, and drops it with no error. Fixed-size
    chunking manufactures exactly that out of ordinary keystrokes, which in a
    real run corrupted C source written through a heredoc and showed up as the
    agent's own compile error. The argv-level tests model tmux's rule; this one
    does not have to, which is the point of having it.
    """
    tool, _, session = armed
    written = tmp_path / "ir-semi.txt"
    prefix = "printf '%s' '"
    # place a semicolon so the chunk boundary falls immediately after it
    filler = "y" * (SEND_CHUNK_CHARS - len(prefix) - 1)
    payload = f"{filler};int n=0; char a;{'z' * 40}"

    async def scenario() -> None:
        await tool(action="open", session=session)
        result = await tool(
            action="send",
            session=session,
            keystrokes=f'{prefix}{payload}\' > {written}; echo "n=$(wc -c < {written})"\n',
            block=True,
            timeout=120,
        )
        assert "failed" not in result
        # the byte count is the assertion: a dropped semicolon is one short,
        # and nothing else about the pane rendering can forge it. The sentinel
        # keeps the assertion honest: tmp_path carries digits of its own, and
        # a bare count could also land where the echo scrub's one ambiguous
        # column eats a digit-led output line
        assert f"n={len(payload)}" in result
        await tool(action="close", session=session)

    asyncio.run(scenario())


def test_dash_keystrokes_are_typed_not_parsed(armed: tuple[Any, Store, str]) -> None:
    """Keystrokes starting with `-` must reach the pane instead of being read as send-keys flags."""
    tool, _, session = armed

    async def scenario() -> None:
        await tool(action="open", session=session)
        result = await tool(action="send", session=session, keystrokes="-dash-probe\n")
        assert "failed" not in result and "-dash-probe" in result
        await tool(action="close", session=session)

    asyncio.run(scenario())


def test_block_refused_for_multiline_keystrokes(armed: tuple[Any, Store, str]) -> None:
    """An interior newline could start a program that would receive the completion signal, so block refuses multi-line keystrokes outright."""
    tool, _, session = armed

    async def scenario() -> None:
        await tool(action="open", session=session)
        refused = await tool(
            action="send", session=session, keystrokes="cat\nhello\n", block=True
        )
        assert "Refusing block=True" in refused
        # nothing was sent: the pane still shows no cat invocation
        screen = await tool(action="read", session=session)
        assert "hello" not in screen
        await tool(action="close", session=session)

    asyncio.run(scenario())


def test_block_refused_for_breaking_command_lines(
    armed: tuple[Any, Store, str],
) -> None:
    """A blocking line the completion-signal splice would break (trailing `&`, an unfinished `&&`, a comment, an unclosed quote) is refused up front instead of stalling to the full timeout with a false "may still be running" (pre-ship P1-6)."""
    tool, _, session = armed

    async def scenario() -> None:
        await tool(action="open", session=session)
        for keystrokes in (
            "echo bg-probe &\n",
            "echo pre-probe &&\n",
            "echo hi-probe  # check\n",
            "echo 'unclosed-probe\n",
        ):
            refused = await tool(
                action="send",
                session=session,
                keystrokes=keystrokes,
                block=True,
                timeout=30,
            )
            assert "Refusing block=True" in refused
            assert "did not complete" not in refused
        # nothing was sent: the pane carries none of the refused commands
        screen = await tool(action="read", session=session)
        assert "probe" not in screen
        # the same `&` line still types through without block
        result = await tool(
            action="send",
            session=session,
            keystrokes="echo ok-$((40+2)) &\n",
            duration=1,
        )
        assert "ok-42" in result
        await tool(action="close", session=session)

    asyncio.run(scenario())


def test_wrapped_wait_echo_never_leaks(armed: tuple[Any, Store, str]) -> None:
    """Sweep command lengths so the 160-column wrap falls inside the appended `; tmux wait -S done-...` echo: no fragment of the harness suffix may reach the model-facing result (pre-ship P1-7)."""
    tool, _, session = armed

    async def scenario() -> None:
        await tool(action="open", session=session)
        await tool(
            action="send", session=session, keystrokes="echo settle\n", duration=1
        )
        for pad_len in range(96, 118, 3):
            pad = "x" * pad_len
            result = await tool(
                action="send",
                session=session,
                keystrokes=f"echo {pad} w{pad_len}-$((40+2))\n",
                block=True,
                timeout=30,
            )
            assert f"w{pad_len}-42" in result
            for fragment in ("tmux wait", "wait -S", "done-"):
                assert fragment not in result, f"pad {pad_len} leaked {fragment!r}"
        await tool(action="close", session=session)

    asyncio.run(scenario())


def test_timed_out_block_does_not_poison_next_block(
    armed: tuple[Any, Store, str],
) -> None:
    """A timed-out blocking send's late signal must not release the next blocking send early: whether the dead waiter consumes the late signal or the server remembers it is a tmux version detail, so each send waits on its own channel."""
    tool, _, session = armed

    async def scenario() -> None:
        await tool(action="open", session=session)
        timed_out = await tool(
            action="send",
            session=session,
            keystrokes="sleep 3 && echo first-done\n",
            block=True,
            timeout=1,
        )
        assert "did not complete" in timed_out
        await asyncio.sleep(3)  # the first command completes and fires its signal
        # the marker is computed so only the command's real output (after its
        # sleep) can satisfy the assert, never the keystrokes echoed in the pane
        second = await tool(
            action="send",
            session=session,
            keystrokes="sleep 2 && echo second-$((40+2))\n",
            block=True,
            timeout=30,
        )
        assert "second-42" in second
        await tool(action="close", session=session)

    asyncio.run(scenario())


def test_reopened_session_ignores_previous_life_signal(
    armed: tuple[Any, Store, str],
) -> None:
    """Blocking sends must keep working across a close and reopen of the same name: wait channels are server-wide and outlive sessions (other sessions keep the server alive), and the send counter restarts at zero, so the reopened life must not collide with the closed life's channels, remembered signals, or dead waiter entries."""
    tool, _, session = armed
    keeper = f"{session}-k"  # keeps the server (and its remembered signals) alive

    async def scenario() -> None:
        await tool(action="open", session=keeper)
        try:
            await tool(action="open", session=session)
            timed_out = await tool(
                action="send",
                session=session,
                keystrokes="sleep 2 && echo life1-done\n",
                block=True,
                timeout=1,
            )
            assert "did not complete" in timed_out
            await asyncio.sleep(2.5)  # life 1 completes and fires its signal
            await tool(action="close", session=session)
            await tool(action="open", session=session)
            second = await tool(
                action="send",
                session=session,
                # computed marker, so the echoed keystrokes cannot satisfy the assert
                keystrokes="sleep 1 && echo life2-$((40+2))\n",
                block=True,
                timeout=30,
            )
            assert "life2-42" in second
            await tool(action="close", session=session)
        finally:
            await tool(action="close", session=keeper)

    try:
        asyncio.run(scenario())
    finally:
        subprocess.run(
            ["tmux", "kill-session", "-t", f"={keeper}:"],
            capture_output=True,
            check=False,
        )
        Path(sink_path(keeper)).unlink(missing_ok=True)


def test_reopen_of_dead_session_stops_stale_capture(
    armed: tuple[Any, Store, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """When a session died outside the tool, reopening the name must stop the old recorder before starting a fresh one."""
    tool, _, session = armed
    calls: list[tuple[str, str]] = []

    async def fake_start(
        store_id: int,
        name: str,
        state: Any,
        on_finalize: Any,
        opener: Any = None,
        pane_hooks: bool = True,
    ) -> None:
        calls.append(("start", name))

    async def fake_stop(store_id: int, name: str) -> None:
        calls.append(("stop", name))

    monkeypatch.setattr(terminal_tool, "start_capture", fake_start)
    monkeypatch.setattr(terminal_tool, "stop_capture", fake_stop)

    async def scenario() -> None:
        await tool(action="open", session=session)
        subprocess.run(
            ["tmux", "kill-session", "-t", f"={session}:"],
            capture_output=True,
            check=True,
        )
        await tool(action="open", session=session)
        assert calls == [("start", session), ("stop", session), ("start", session)]
        await tool(action="close", session=session)

    asyncio.run(scenario())


def test_state_dropped_when_store_is_collected() -> None:
    """A collected store's id can be reused by a later sample's store, which must never inherit this one's sessions."""
    import gc

    from inspect_ranges._terminal.session import SessionState
    from inspect_ranges._terminal.tool import (
        _STATES,  # pyright: ignore[reportPrivateUsage]
        _states,  # pyright: ignore[reportPrivateUsage]
    )

    sample_store = Store()
    init_subtask_store(sample_store)
    _states("")["main"] = SessionState()
    key = id(sample_store)
    assert key in _STATES
    init_subtask_store(Store())  # release the context's reference
    del sample_store
    gc.collect()
    assert key not in _STATES


def test_instances_get_their_own_tmux_sessions(
    armed: tuple[Any, Store, str],
) -> None:
    """Two instances' same-named sessions are different guest tmux sessions with separate output; an explicit shared instance shares (the bash_session contract)."""
    from inspect_ranges._terminal.tool import (
        _namespace_prefix,  # pyright: ignore[reportPrivateUsage]
    )

    _, _, session = armed
    # Any mirrors the fixture's typing: ToolResult narrows poorly for `in`
    tool_a: Any = terminal(instance="agent-a")
    tool_b: Any = terminal(instance="agent-b")
    tool_a2: Any = terminal(instance="agent-a")
    real_a = f"{_namespace_prefix('agent-a')}{session}"
    real_b = f"{_namespace_prefix('agent-b')}{session}"

    async def scenario() -> None:
        assert f"Opened session '{session}'" in await tool_a(
            action="open", session=session
        )
        assert f"Opened session '{session}'" in await tool_b(
            action="open", session=session
        )
        # both namespaces exist as DISTINCT tmux sessions on the host
        listed = subprocess.run(
            ["tmux", "list-sessions", "-F", "#{session_name}"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        assert real_a in listed and real_b in listed and real_a != real_b
        # output typed in a's session never shows in b's
        await tool_a(
            action="send",
            session=session,
            keystrokes="echo iso-$((40+2))\n",
            block=True,
        )
        read_b = await tool_b(action="send", session=session, duration=0.2)
        assert "iso-42" not in read_b
        # the same explicit instance shares a's state and sessions
        again = await tool_a2(action="open", session=session)
        assert f"Session '{session}' is already open" in again
        await tool_a(action="close", session=session)
        await tool_b(action="close", session=session)

    try:
        asyncio.run(scenario())
    finally:
        for real in (real_a, real_b):
            subprocess.run(
                ["tmux", "kill-session", "-t", real], capture_output=True, check=False
            )
            Path(sink_path(real)).unlink(missing_ok=True)


def test_default_namespace_keeps_bare_tmux_names(
    armed: tuple[Any, Store, str],
) -> None:
    """No instance and no scope is the default namespace: guest names, sinks, and streams are byte-identical to the pre-instance tool."""
    tool, _, session = armed

    async def scenario() -> None:
        await tool(action="open", session=session)
        listed = subprocess.run(
            ["tmux", "list-sessions", "-F", "#{session_name}"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        assert session in listed
        await tool(action="close", session=session)

    asyncio.run(scenario())


def test_tool_state_scope_isolates_default_instances(
    armed: tuple[Any, Store, str],
) -> None:
    """Concurrent agents in one sample, each in their own tool-state scope, get their own terminals without passing an instance."""
    from inspect_ai.util._tool_state import tool_state_scope
    from inspect_ranges._terminal.tool import (
        _namespace_prefix,  # pyright: ignore[reportPrivateUsage]
    )

    tool, _, session = armed
    with tool_state_scope("agent1"):
        real_scoped = f"{_namespace_prefix(None)}{session}"
    assert real_scoped != session, "a scope must namespace the default instance"

    async def scenario() -> None:
        with tool_state_scope("agent1"):
            await tool(action="open", session=session)
        # outside the scope the default namespace has no such session
        outside = await tool(action="read", session=session)
        assert f"Session '{session}' is not open" in outside
        with tool_state_scope("agent1"):
            await tool(action="close", session=session)

    try:
        asyncio.run(scenario())
    finally:
        subprocess.run(
            ["tmux", "kill-session", "-t", real_scoped],
            capture_output=True,
            check=False,
        )
        Path(sink_path(real_scoped)).unlink(missing_ok=True)


def test_viewer_is_compact(armed: tuple[Any, Store, str]) -> None:
    """Everything load-bearing in the title, keystrokes fenced below (bash-highlighted, execute-Enter trimmed), no screen and no duplicated action line (viewer UX reviews, 2026-10-23/24)."""
    _, _, session = armed
    call = ToolCall(
        id="1",
        function="terminal",
        arguments={
            "action": "send",
            "session": session,
            "keystrokes": "nc -lvnp 4444\n",
        },
    )
    view = _terminal_viewer(call)
    assert view.call is not None
    assert view.call.title == f"terminal send · {session}"
    assert view.call.content == "```bash\nnc -lvnp 4444\n```"
    multiline = _terminal_viewer(
        ToolCall(
            id="3",
            function="terminal",
            arguments={
                "action": "send",
                "session": session,
                # interior newlines are content; only the execute-Enter trims
                "keystrokes": "cat <<'EOF' > x\nline\nEOF\n",
            },
        )
    )
    assert multiline.call is not None
    assert multiline.call.content == "```bash\ncat <<'EOF' > x\nline\nEOF\n```"
    enter_only = _terminal_viewer(
        ToolCall(
            id="4",
            function="terminal",
            arguments={"action": "send", "session": session, "keystrokes": "\n"},
        )
    )
    assert enter_only.call is not None
    assert enter_only.call.content == "", "a bare Enter renders like a poll"
    bare = _terminal_viewer(
        ToolCall(
            id="2",
            function="terminal",
            arguments={"action": "read", "session": session},
        )
    )
    assert bare.call is not None
    assert bare.call.title == f"terminal read · {session}"
    assert bare.call.content == ""


# ---------------------------------------------------------------- read states


class ScriptedCaptures:
    """A scripted `_exec` for driving `_read_result` through capture sequences: one (entire, visible) pair per read, where a string is a successful capture and None a failed one."""

    def __init__(self, reads: list[tuple[str | None, str | None]]) -> None:
        self.reads = reads
        self.index = -1

    async def __call__(
        self, cmd: list[str], timeout_s: float = 30.0
    ) -> ExecResult[str]:
        entire = "-S" in cmd
        if entire:
            self.index += 1
        content = self.reads[self.index][0 if entire else 1]
        if content is None:
            return ExecResult(False, 1, "", "tmux: server exited unexpectedly")
        return ExecResult(True, 0, content, "")


def _drive(reads: list[tuple[str | None, str | None]]) -> tuple[list[str], Any]:
    """Run `_read_result` once per scripted read against one SessionState; returns the emitted strings and the final state."""
    from inspect_ranges._terminal.session import SessionState

    state = SessionState(token="b7f168f4")
    script = ScriptedCaptures(reads)
    results: list[str] = []

    async def scenario() -> None:
        for _ in reads:
            results.append(await terminal_tool._read_result("main", state))  # pyright: ignore[reportPrivateUsage]

    original = terminal_tool._exec  # pyright: ignore[reportPrivateUsage]
    terminal_tool._exec = script  # type: ignore[assignment]
    try:
        asyncio.run(scenario())
    finally:
        terminal_tool._exec = original  # type: ignore[assignment]
    return results, state


_HISTORY = "$ hostname\ntarget-box\n"


def test_read_state_failed_capture_preserves_the_anchor() -> None:
    """A transient scrollback-capture failure must not bury output: the anchor stays, the failed read reports the screen, and the next successful read emits everything produced since the last good one."""
    grown = _HISTORY + "$ make\nstep-one\nstep-two\n$ "
    reads: list[tuple[str | None, str | None]] = [
        (_HISTORY + "$ ", _HISTORY + "$ "),
        (None, "step-one\n$ "),
        (grown, grown),
    ]
    results, state = _drive(reads)
    assert "Current Terminal Screen:" in results[1]
    assert "step-one" in results[2] and "step-two" in results[2]
    assert state.previous_buffer is not None and "step-two" in state.previous_buffer


def test_read_state_both_captures_failed_says_so() -> None:
    """Stale content must never be presented as the live screen: when both captures fail the read says it failed, and the anchor is untouched."""
    reads: list[tuple[str | None, str | None]] = [
        (_HISTORY + "$ ", _HISTORY + "$ "),
        (None, None),
        (_HISTORY + "$ echo ok\nok\n$ ", _HISTORY + "$ echo ok\nok\n$ "),
    ]
    results, _ = _drive(reads)
    assert results[1].startswith("terminal read failed")
    assert "ok" in results[2]


def test_read_state_first_read_label_tracks_reads_not_the_anchor() -> None:
    """A failed first capture must not grant the unlabeled-screen exemption twice: the second screen the model sees carries the label."""
    reads: list[tuple[str | None, str | None]] = [
        (None, _HISTORY + "$ "),
        (None, _HISTORY + "$ "),
    ]
    results, _ = _drive(reads)
    assert not results[0].startswith("Current Terminal Screen:")
    assert results[1].startswith("Current Terminal Screen:")


def test_read_state_dribbling_suffix_never_reaches_the_model() -> None:
    """The measured leak, through the real read path: a capture racing a wrapped suffix echo, then the completed buffer; no read may contain the channel fragment and the delta survives."""
    from inspect_ranges._terminal.session import PANE_WIDTH, wait_channel_prefix

    prefix = wait_channel_prefix("main", "b7f168f4")
    suffix = f"; tmux wait -S {prefix}0"
    body = "$ run-step" + "y" * (PANE_WIDTH - len("$ run-step") - len("; tmux wa"))
    logical = body + suffix
    from tests.test_terminal_session import capture_pane_render  # noqa: PLC0415

    full = capture_pane_render(logical)
    cut = full.index("\n") + 4
    reads: list[tuple[str | None, str | None]] = [
        (_HISTORY + "$ ", _HISTORY + "$ "),
        (_HISTORY + full[:cut], _HISTORY + full[:cut]),
        (_HISTORY + full + "\nstep-done\n$ ", _HISTORY + full + "\nstep-done\n$ "),
    ]
    results, _ = _drive(reads)
    for result in results[1:]:
        assert "tmux wait" not in result and "b7f168f4" not in result
    assert "step-done" in results[2]


def test_read_state_quiet_pane_releases_a_short_lookalike() -> None:
    """A genuine tail that merely resembles the suffix start is withheld for exactly one unchanged capture, then released through the real read path."""
    quiet = _HISTORY + "$ printf 'x++; tmux w'\nx++; tmux w"
    reads: list[tuple[str | None, str | None]] = [
        (_HISTORY + "$ ", _HISTORY + "$ "),
        (quiet, quiet),
        (quiet, quiet),
    ]
    results, _ = _drive(reads)
    # the echoed command line carries the lookalike mid-line and emits; only
    # the TRAILING output line is withheld while it could still be a dribble
    assert not results[1].rstrip().endswith("x++; tmux w")
    assert results[2].rstrip().endswith("x++; tmux w")


def test_read_state_clear_does_not_bury_output() -> None:
    """`clear` wipes the tmux history and the stored buffer degrades toward a bare prompt; the anchor floor turns that into the labeled screen instead of a wrong delta that classifies fresh output as old (measured live)."""
    reads: list[tuple[str | None, str | None]] = [
        ("$ ", "$ "),
        ("$ findings-123\n$ ", "$ findings-123\n$ "),
    ]
    results, _ = _drive(reads)
    assert "findings-123" in results[1]


# ------------------------------------------------------------- live tmux (v2)


def test_blocking_send_without_newline_executes(armed: tuple[Any, Store, str]) -> None:
    """block=True implies execution: keystrokes without a line break used to degrade silently to type-without-Enter, leaving the line at the prompt to merge with the next send (measured across two eval runs). The executing form appends the Enter."""
    tool, _, session = armed

    async def scenario() -> None:
        await tool(action="open", session=session)
        result = await tool(
            action="send",
            session=session,
            keystrokes="echo blocked-$((40 + 2))",  # deliberately no newline
            block=True,
            timeout=60,
        )
        assert "blocked-42" in result
        await tool(action="close", session=session)

    asyncio.run(scenario())


def test_blocking_refusals_gate_the_executing_form(
    armed: tuple[Any, Store, str],
) -> None:
    """The refusal checks run on the executing form: a comment-bearing line without a newline used to bypass them via the silent degrade, then stall a later send."""
    tool, _, session = armed

    async def scenario() -> None:
        await tool(action="open", session=session)
        result = await tool(
            action="send",
            session=session,
            keystrokes="echo hi # just a comment",  # no newline, would stall
            block=True,
            timeout=60,
        )
        assert "Refusing block=True" in result and "comment" in result
        await tool(action="close", session=session)

    asyncio.run(scenario())


def test_clear_does_not_bury_following_output_live(
    armed: tuple[Any, Store, str],
) -> None:
    """`clear` wipes the tmux history (E3), degrading the stored anchor toward a bare prompt; the anchor floor must surface the next command's output instead of burying it as pre-anchor content (measured live in two eval runs)."""
    tool, _, session = armed

    async def scenario() -> None:
        await tool(action="open", session=session)
        await tool(action="send", session=session, keystrokes="clear\n", duration=1.0)
        result = await tool(
            action="send",
            session=session,
            keystrokes="echo after-clear-$((40 + 2))\n",
            block=True,
            timeout=60,
        )
        assert "after-clear-42" in result
        await tool(action="close", session=session)

    asyncio.run(scenario())


def test_wrapped_suffix_echo_never_reaches_the_model_live(
    armed: tuple[Any, Store, str],
) -> None:
    """End to end against real tmux: a blocking command sized so the echoed completion signal WRAPS at the pane width; no read may show the signal or the channel name (the measured transcript leak)."""
    from inspect_ai.util._store import store as get_store
    from inspect_ranges._terminal.session import PANE_WIDTH
    from inspect_ranges._terminal.tool import (
        _STATES,  # pyright: ignore[reportPrivateUsage]
    )

    tool, _, session = armed

    async def scenario() -> None:
        await tool(action="open", session=session)
        # a known prompt makes the wrap position computable
        await tool(
            action="send", session=session, keystrokes="PS1='$ '\n", duration=1.0
        )
        state = _STATES[id(get_store())][""][session]
        # size the command so the wrap column lands inside the suffix echo:
        # the echoed line is "$ " + command + "; tmux wait -S done-...", and
        # the pad puts the 160th column nine characters into the suffix
        command = "echo wrap-ok-" + "x" * (
            PANE_WIDTH - len("$ echo wrap-ok-") - len("; tmux wa")
        )
        result = await tool(
            action="send",
            session=session,
            keystrokes=command + "\n",
            block=True,
            timeout=60,
        )
        assert "wrap-ok" in result
        assert "tmux wait" not in result and state.token not in result
        follow = await tool(action="read", session=session)
        assert "tmux wait" not in follow and state.token not in follow
        await tool(action="close", session=session)

    asyncio.run(scenario())
