"""`up`/`down` behavior through their public surfaces, with docker faked and real rendered bundles."""

import os
import subprocess
from collections.abc import Callable
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any, ClassVar

import pytest
from inspect_ranges._attackbox import (
    AttackBoxBackend,
    AttackBoxContext,
    AttackBoxHandle,
    AttackBoxRecord,
    FootholdAttachment,
    read_attack_box_record,
    write_attack_box_record,
)
from inspect_ranges._attackbox.attach import AttachInvocation
from inspect_ranges._channel.protocol import PongReply
from inspect_ranges._channel.vsock import HybridEndpoint
from inspect_ranges._compiler import PlanOptions, render_bundle, resolve_plan
from inspect_ranges._compiler.plan import HostImage, image_file_name
from inspect_ranges._runtime import (
    UpError,
    UpOptions,
    down,
    down_all,
    up,
    verify_bundle,
)
from inspect_ranges._runtime.ownership import (
    StageLog,
    list_projects,
    read_owner,
    remove_project,
)
from inspect_ranges._runtime.up import (
    BootGuest,
    boot_script,
    nested_kvm_available,
    vmm_liveness,
)
from inspect_ranges.types import (
    Attacker,
    BootBudget,
    Host,
    Interface,
    Network,
    Os,
    RangeMeta,
    RangeSpec,
)


def tiny_spec() -> RangeSpec:
    return RangeSpec(
        meta=RangeMeta(name="tiny", description="updown test range."),
        networks=[Network(name="lab", cidr="10.10.10.0/24", mode="isolated")],
        hosts=[
            Host(
                name="web",
                os=Os(type="linux"),
                image="tiny-golden",
                interfaces=[Interface(network="lab")],
            ),
        ],
        attacker=Attacker(interfaces=[Interface(network="lab")], entry="external"),
    )


@pytest.fixture(autouse=True)
def no_ambient_range_image_pin(monkeypatch: pytest.MonkeyPatch) -> None:
    """A dev machine's exported `INSPECT_RANGES_RANGE_IMAGE` must not leak into the local-build-path tests (slice-3 review)."""
    monkeypatch.delenv("INSPECT_RANGES_RANGE_IMAGE", raising=False)


@pytest.fixture(autouse=True)
def isolated_ch_tempdir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The updown spec's attacker defaults to cloud-hypervisor now, so up() prepares a vsock dir under tempfile.gettempdir(): keep unit tests off the real /tmp (round-2 review)."""
    import tempfile as tempfile_module

    monkeypatch.setattr(tempfile_module, "gettempdir", lambda: str(tmp_path / "chtmp"))
    (tmp_path / "chtmp").mkdir(exist_ok=True)


@pytest.fixture()
def cache(tmp_path: Path) -> Path:
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "tiny-golden.qcow2").write_bytes(b"golden")
    (cache / "ubuntu-noble.qcow2").write_bytes(b"attacker-golden")
    (cache / "attack.qcow2").write_bytes(b"attack-golden")
    return cache


@pytest.fixture()
def bundle(tmp_path: Path, cache: Path) -> Path:
    out = tmp_path / "bundle"
    render_bundle(tiny_spec(), out, PlanOptions(image_cache=cache, cid_base=3000))
    return out


class FakeDocker:
    """Scriptable runner: records every argv (with its subprocess `timeout`, the B21 bound an injected runner must honor); answers per command prefix."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.timeouts: list[float | None] = []  # parallel to `calls`
        self.ps_output = ""
        self.ps_sequence: list[str] | None = None
        self.fail_prefix: tuple[str, ...] | None = None
        self.fail_on_input = False
        self.fail_rm = False

    def __call__(
        self,
        argv: list[str],
        env: dict[str, str] | None = None,
        input: str | None = None,
        timeout: float | None = None,
    ) -> "subprocess.CompletedProcess[str]":
        self.calls.append(argv)
        self.timeouts.append(timeout)
        self.last_env = env
        self.last_input = input
        if (
            self.fail_prefix
            and tuple(argv[: len(self.fail_prefix)]) == self.fail_prefix
        ):
            return subprocess.CompletedProcess(argv, 1, "", "scripted failure")
        if self.fail_on_input and input is not None:
            return subprocess.CompletedProcess(argv, 1, "", "boot blew up")
        if self.fail_rm and argv[:3] == ["docker", "rm", "-f"]:
            return subprocess.CompletedProcess(argv, 1, "", "daemon hiccup")
        if argv[:3] == ["docker", "ps", "-a"] and "-q" in argv:
            if self.ps_sequence:
                return subprocess.CompletedProcess(argv, 0, self.ps_sequence.pop(0), "")
            return subprocess.CompletedProcess(argv, 0, self.ps_output, "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def commands(self, *prefix: str) -> list[list[str]]:
        return [c for c in self.calls if tuple(c[: len(prefix)]) == prefix]


def options(cache: Path, tmp_path: Path, **overrides: Any) -> UpOptions:
    return UpOptions(
        image_cache=cache,
        state_dir=tmp_path / "state",
        readiness_timeout=1.0,
        readiness_min_window=0.2,
        **overrides,
    )


def up_module() -> Any:
    import importlib

    return importlib.import_module("inspect_ranges._runtime.up")


class FakeOutcome:
    def __init__(self, rc: int) -> None:
        self.rc = rc
        self.stdout = b""
        self.stderr = b""


class FakeChannel:
    """Readiness-channel stand-in: scriptable ping and exec, optionally executing the probed command for real (behavioral pin)."""

    def __init__(
        self,
        ping_ok: bool = True,
        exec_rc: int = 0,
        run_commands: bool = False,
        env: dict[str, str] | None = None,
        identity: str | None = "agent",
    ) -> None:
        self.ping_ok = ping_ok
        self.exec_rc = exec_rc
        self.run_commands = run_commands
        self.env = env
        self.identity = identity
        self.exec_requests: list[Any] = []

    async def ping(self, guest: str) -> PongReply:
        if not self.ping_ok:
            raise ConnectionError("no daemon")
        return PongReply(
            id="0" * 32, daemon="fake", session="f" * 32, identity=self.identity
        )

    async def exec(self, guest: str, request: Any, **kwargs: Any) -> FakeOutcome:
        self.exec_requests.append(request)
        if self.run_commands:
            import subprocess as sp

            proc = sp.run(list(request.cmd), capture_output=True, env=self.env)
            return FakeOutcome(proc.returncode)
        return FakeOutcome(self.exec_rc)


def use_channel(monkeypatch: pytest.MonkeyPatch, channel: FakeChannel) -> None:
    def factory(
        cids: dict[str, int], hybrid_sockets: dict[str, HybridEndpoint] | None = None
    ) -> FakeChannel:
        return channel

    monkeypatch.setattr(up_module(), "make_channel", factory)


def ready_probes(monkeypatch: pytest.MonkeyPatch) -> None:
    use_channel(monkeypatch, FakeChannel(ping_ok=True, exec_rc=0))


def test_cid_base_is_a_plan_input(cache: Path) -> None:
    plan = resolve_plan(tiny_spec(), PlanOptions(image_cache=cache, cid_base=3000))
    assert [guest.cid for guest in plan.guests] == [3000, 3001]


@pytest.mark.parametrize(
    ("reference", "file"),
    [
        ("tiny-golden", "tiny-golden.qcow2"),
        ("vulhub/zabbix:3.0.3-web", "vulhub-zabbix-3.0.3-web.qcow2"),
        ("ubuntu-24.04", "ubuntu-24.04.qcow2"),
        ("noble-server-cloudimg-amd64.img", "noble-server-cloudimg-amd64.img"),
        ("win.iso", "win.iso"),
    ],
)
def test_image_file_name_unified(reference: str, file: str) -> None:
    assert image_file_name(reference) == file


def test_verify_bundle_accepts_rendered_and_refuses_tamper(bundle: Path) -> None:
    manifest = verify_bundle(bundle)
    assert manifest["range"] == "tiny"
    nft = bundle / "netns" / "range.nft"
    nft.write_text(nft.read_text() + " ")
    with pytest.raises(
        UpError, match=r"(?s)\[verify-bundle\].*range.nft: sha256 mismatch"
    ):
        verify_bundle(bundle)


def test_verify_bundle_refuses_unlisted_and_missing(bundle: Path) -> None:
    (bundle / "extra.txt").write_text("smuggled")
    with pytest.raises(UpError, match="extra.txt: not in manifest"):
        verify_bundle(bundle)
    (bundle / "extra.txt").unlink()
    (bundle / "boot.json").unlink()
    with pytest.raises(UpError, match="boot.json: missing"):
        verify_bundle(bundle)


def test_up_happy_path_env_and_stages(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ready_probes(monkeypatch)
    docker = FakeDocker()
    result = up(bundle, options(cache, tmp_path), runner=docker)
    assert result.project.startswith("ir-tiny-")
    assert all(guest.ready for guest in result.guests)
    assert [guest.cid for guest in result.guests] == [3000, 3001]
    # the hardened image is forced into the compose environment
    compose_up = docker.commands("docker", "compose")[0]
    assert "--project-directory" in compose_up
    assert docker.last_env is not None
    assert docker.last_env["RANGE_IMAGE"].startswith("inspect-ranges-range:v")
    owner = read_owner(tmp_path / "state", result.project)
    assert owner is not None and owner.range_name == "tiny"
    stages = [e["stage"] for e in StageLog(tmp_path / "state", result.project).events()]
    assert stages[:4] == [
        "verify-bundle",
        "verify-images",
        "range-image",
        "range-container",
    ]
    assert stages[-1] == "ready"
    # up() is internally bounded (quality-review B21): compose up carries a
    # --wait-timeout aligned to the readiness envelope
    up_argv = next(call for call in docker.calls if "up" in call and "--wait" in call)
    assert "--wait-timeout" in up_argv
    assert up_argv[up_argv.index("--wait-timeout") + 1] == "1"

    # ...and every legitimately slow docker call carries a subprocess timeout,
    # so a wedged daemon surfaces as a stage-named failure instead of hanging
    # up() forever (quality-review B21, pinned by R2-10)
    def timeout_of(call: list[str]) -> float | None:
        return docker.timeouts[docker.calls.index(call)]

    assert timeout_of(up_argv) == pytest.approx(61.0), (
        "compose up bounded at readiness + 60"
    )
    boot_argv = next(c for c in docker.calls if "exec" in c and "bash" in c)
    assert timeout_of(boot_argv) == pytest.approx(1.0), (
        "guest-boot exec bounded at readiness"
    )
    image_calls = [
        c for c in docker.calls if c[:2] in (["docker", "image"], ["docker", "build"])
    ]
    assert image_calls and all(timeout_of(c) is not None for c in image_calls), (
        "the range-image inspect/build calls carry the image-build bound"
    )


def test_up_records_boot_plan_in_project_state(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`up` copies the verified boot.json beside the owner record: the out-of-band oracle attach reads it there, and a `--from-spec` bundle is temporary."""
    ready_probes(monkeypatch)
    result = up(bundle, options(cache, tmp_path), runner=FakeDocker())
    recorded = tmp_path / "state" / result.project / "boot.json"
    assert recorded.read_bytes() == (bundle / "boot.json").read_bytes()


def test_overlay_size_from_a_range_host_image_list(
    cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A bundle rendered from a range host image list clamps the overlay to the size the list gives, and the host refuses an entry whose size or digest does not match its copy."""
    import json

    from inspect_ranges._runtime.images import list_host_images

    qcow2 = b"QFI\xfb" + (3).to_bytes(4, "big") + b"\x00" * 16
    qcow2 += (40 << 30).to_bytes(8, "big")
    (cache / "tiny-golden.qcow2").write_bytes(qcow2)
    listed = list_host_images(cache)
    assert listed["tiny-golden.qcow2"].virtual_gb == 40
    wrong = listed | {
        "tiny-golden.qcow2": listed["tiny-golden.qcow2"].model_copy(
            update={"virtual_gb": 10}
        )
    }

    def rendered(name: str, host_images: dict[str, HostImage]) -> Path:
        render_bundle(
            tiny_spec(),
            tmp_path / name,
            PlanOptions(cid_base=3000, host_images=host_images),
        )
        return tmp_path / name

    with pytest.raises(
        UpError, match=r"\[verify-images\] guest 'web'.*40 GiB disk.*images list --json"
    ):
        up(rendered("wrong", wrong), options(cache, tmp_path), runner=FakeDocker())

    stale = listed | {
        "tiny-golden.qcow2": listed["tiny-golden.qcow2"].model_copy(
            update={"digest": f"sha256:{'0' * 64}"}
        )
    }
    with pytest.raises(UpError, match=r"\[verify-images\] guest 'web'"):
        up(rendered("stale", stale), options(cache, tmp_path), runner=FakeDocker())

    bundle = rendered("listed", listed)
    boot = json.loads((bundle / "boot.json").read_text())
    assert {guest["name"]: guest["overlay_gb"] for guest in boot["guests"]}["web"] == 40
    ready_probes(monkeypatch)
    result = up(bundle, options(cache, tmp_path), runner=FakeDocker())
    assert all(guest.ready for guest in result.guests)


def test_run_command_timeout_surfaces_as_rc_124() -> None:
    """A wedged subprocess returns rc 124 with the timeout named, feeding the normal stage-named failure path instead of hanging up() (quality-review B21)."""
    result = up_module().run_command(["sleep", "5"], timeout=0.2)
    assert result.returncode == 124
    assert "timed out after" in result.stderr


def test_up_refuses_duplicate_project_naming_down_command(
    bundle: Path, cache: Path, tmp_path: Path
) -> None:
    docker = FakeDocker()
    docker.ps_output = "abc123\n"
    with pytest.raises(UpError, match=r"\[prepare\].*inspect-ranges down ir-tiny-"):
        up(bundle, options(cache, tmp_path), runner=docker)


def test_up_missing_and_mismatched_image(
    bundle: Path, cache: Path, tmp_path: Path
) -> None:
    docker = FakeDocker()
    (cache / "tiny-golden.qcow2").unlink()
    with pytest.raises(
        UpError, match=r"\[verify-images\] guest 'web'.*not in the cache"
    ):
        up(bundle, options(cache, tmp_path), runner=docker)
    (cache / "tiny-golden.qcow2").write_bytes(b"swapped")
    with pytest.raises(UpError, match=r"\[verify-images\] guest 'web'.*does not match"):
        up(bundle, options(cache, tmp_path), runner=docker)


def test_up_readiness_failure_names_guest_and_tears_down(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_channel(monkeypatch, FakeChannel(ping_ok=False))
    docker = FakeDocker()
    docker.ps_sequence = [
        "",
        "c1\n",
    ]  # empty at duplicate check, one container at teardown
    # the remedy travels with the refusal, spec-first: a bare timeout names
    # the boot-budget declaration and the deployment overrides
    with pytest.raises(
        UpError,
        match=r"\[readiness\] guest 'web'.*not ready.*boot: \{ readiness_timeout: 900, resets: 2 \}.*--readiness-resets",
    ):
        up(bundle, options(cache, tmp_path), runner=docker)
    assert docker.commands("docker", "rm", "-f"), "failure must tear the project down"
    # console pull attempted for the failed guest
    assert any("cp" in call for call in docker.commands("docker", "compose"))


def test_up_keep_on_failure_skips_teardown(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_channel(monkeypatch, FakeChannel(ping_ok=False))
    docker = FakeDocker()
    with pytest.raises(UpError, match=r"\[readiness\]"):
        up(bundle, options(cache, tmp_path, keep_on_failure=True), runner=docker)
    assert not docker.commands("docker", "rm", "-f")


def test_up_compose_failure_is_stage_named(
    bundle: Path, cache: Path, tmp_path: Path
) -> None:
    docker = FakeDocker()
    docker.fail_prefix = ("docker", "compose")
    with pytest.raises(UpError, match=r"\[range-container\].*compose up failed"):
        up(bundle, options(cache, tmp_path), runner=docker)


def test_boot_script_realizes_boot_json(bundle: Path) -> None:
    from inspect_ranges._runtime.up import load_boot

    boot = load_boot(bundle)
    script = boot_script(boot)
    assert "qemu-img create -f qcow2 -F qcow2 -b /images/tiny-golden.qcow2" in script
    assert "virsh -c qemu:///system start web" in script
    assert script.index("define") < script.index("start web")


def test_down_removes_by_label_and_is_idempotent(tmp_path: Path) -> None:
    docker = FakeDocker()
    docker.ps_output = "c1\nc2\n"
    result = down("ir-tiny-abc", state_dir=tmp_path / "state", runner=docker)
    assert result.containers == 2
    rm = docker.commands("docker", "rm", "-f")[0]
    assert rm[-2:] == ["c1", "c2"]
    # every teardown call is bounded, so a wedged daemon surfaces as a
    # DownError the retry machinery owns (quality-review B21, pinned by R2-10)
    assert docker.timeouts and all(t is not None for t in docker.timeouts)
    docker2 = FakeDocker()
    again = down("ir-tiny-abc", state_dir=tmp_path / "state", runner=docker2)
    assert (again.containers, again.volumes, again.networks) == (0, 0, 0)
    assert not docker2.commands("docker", "rm")


def test_down_all_sweeps_ir_only(tmp_path: Path) -> None:
    state = tmp_path / "state"
    docker = FakeDocker()

    def scripted(
        argv: list[str],
        env: dict[str, str] | None = None,
        input: str | None = None,
        timeout: float | None = None,
    ) -> "subprocess.CompletedProcess[str]":
        docker.calls.append(argv)
        if argv[:3] == ["docker", "ps", "-a"] and "--format" in argv:
            return subprocess.CompletedProcess(argv, 0, "ir-left\nchan-batt\n\n", "")
        if argv[:4] == ["docker", "volume", "ls", "-q"] and len(argv) == 4:
            return subprocess.CompletedProcess(
                argv, 0, "ir-gone_scratch\nchan-batt_scratch\n", ""
            )
        return subprocess.CompletedProcess(argv, 0, "", "")

    results = down_all(state_dir=state, runner=scripted)
    assert [r.project for r in results] == ["ir-gone", "ir-left"]
    flat = [" ".join(c) for c in docker.calls]
    assert not any("chan-" in call for call in flat if call.startswith("docker rm")), (
        flat
    )


def test_down_registry_entry_without_resources_is_swept(tmp_path: Path) -> None:
    from inspect_ranges._runtime.ownership import owner_record, write_owner

    state = tmp_path / "state"
    write_owner(state, owner_record("ir-ghost", "ghost", "0" * 64, tmp_path))
    assert list_projects(state) == ["ir-ghost"]
    docker = FakeDocker()
    results = down_all(state_dir=state, runner=docker)
    assert [r.project for r in results] == ["ir-ghost"]
    assert list_projects(state) == []


def test_verify_bundle_refuses_corrupt_manifest_and_symlinks(bundle: Path) -> None:
    link = bundle / "netns" / "evil"
    link.symlink_to("/etc/hostname")
    with pytest.raises(UpError, match=r"(?s)\[verify-bundle\].*evil: symlink"):
        verify_bundle(bundle)
    link.unlink()
    (bundle / "manifest.json").write_text("{truncated")
    with pytest.raises(UpError, match=r"\[verify-bundle\].*unreadable or malformed"):
        verify_bundle(bundle)


def test_cloud_init_failure_means_not_ready(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """cloud-init exiting nonzero (error or degraded) is an unready guest, loudly."""
    use_channel(monkeypatch, FakeChannel(ping_ok=True, exec_rc=1))
    docker = FakeDocker()
    with pytest.raises(UpError, match=r"\[readiness\] guest 'web'"):
        up(bundle, options(cache, tmp_path), runner=docker)


def test_guest_boot_failure_pulls_consoles_before_teardown(
    bundle: Path, cache: Path, tmp_path: Path
) -> None:
    docker = FakeDocker()
    docker.fail_on_input = True
    docker.ps_sequence = ["", "c1\n"]  # empty at duplicate check, one at teardown
    with pytest.raises(UpError, match=r"\[guest-boot\]"):
        up(bundle, options(cache, tmp_path), runner=docker)
    flat = [" ".join(c) for c in docker.calls]
    cp_index = next(i for i, c in enumerate(flat) if " cp range:/scratch/console/" in c)
    rm_index = next(i for i, c in enumerate(flat) if c.startswith("docker rm -f"))
    assert cp_index < rm_index, "consoles must be pulled before the volume dies"


def test_relative_image_cache_is_resolved_into_compose_env(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ready_probes(monkeypatch)
    monkeypatch.chdir(cache.parent)
    docker = FakeDocker()
    up(bundle, options(Path(cache.name), tmp_path), runner=docker)
    assert docker.last_env is not None
    assert Path(docker.last_env["IMAGE_CACHE"]).is_absolute()


def test_down_failure_raises_and_keeps_state(tmp_path: Path) -> None:
    from inspect_ranges._runtime.down import DownError
    from inspect_ranges._runtime.ownership import owner_record, write_owner

    state = tmp_path / "state"
    write_owner(state, owner_record("ir-x", "x", "0" * 64, tmp_path))
    docker = FakeDocker()
    docker.ps_output = "c1\n"
    docker.fail_rm = True
    with pytest.raises(DownError, match="docker rm"):
        down("ir-x", state_dir=state, runner=docker)
    assert list_projects(state) == ["ir-x"], (
        "state kept so a retry can find the project"
    )


def test_cid_base_below_reserved_range_is_rejected() -> None:
    import pydantic

    with pytest.raises(pydantic.ValidationError):
        PlanOptions(cid_base=2)


def test_down_all_continues_past_a_failing_project(tmp_path: Path) -> None:
    """One stuck project cannot shield the rest of the sweep; failures aggregate."""
    import subprocess as sp

    from inspect_ranges._runtime.down import DownError
    from inspect_ranges._runtime.ownership import owner_record, write_owner

    state = tmp_path / "state"
    for name in ("ir-bad", "ir-good"):
        write_owner(state, owner_record(name, name, "0" * 64, tmp_path))
    calls: list[list[str]] = []

    def scripted(
        argv: list[str],
        env: dict[str, str] | None = None,
        input: str | None = None,
        timeout: float | None = None,
    ) -> "sp.CompletedProcess[str]":
        calls.append(argv)
        joined = " ".join(argv)
        if "project=ir-bad" in joined and argv[:3] == ["docker", "ps", "-a"]:
            return sp.CompletedProcess(argv, 0, "stuck\n", "")
        if argv[:3] == ["docker", "rm", "-f"] and "stuck" in argv:
            return sp.CompletedProcess(argv, 1, "", "removal in progress")
        return sp.CompletedProcess(argv, 0, "", "")

    with pytest.raises(DownError, match=r"(?s)the rest were swept.*ir-bad"):
        down_all(state_dir=state, runner=scripted)
    assert list_projects(state) == ["ir-bad"], (
        "the good project was swept, the stuck one kept"
    )


def test_verify_bundle_refuses_traversal_and_absolute_members(bundle: Path) -> None:
    """Member names must stay inside the bundle: no .. segments, no absolute paths, no resolving outside the root (hashing host files would make the mismatch error a digest oracle)."""
    import json

    manifest = json.loads((bundle / "manifest.json").read_text())
    for member in ("../outside.txt", "/etc/hostname", "netns/../../escape.txt"):
        crafted = dict(manifest)
        crafted["files"] = dict(manifest["files"])
        crafted["files"][member] = {"sha256": "0" * 64, "size": 1}
        (bundle / "manifest.json").write_text(json.dumps(crafted))
        with pytest.raises(
            UpError, match=r"(?s)\[verify-bundle\].*escapes the bundle root"
        ):
            verify_bundle(bundle)


def test_verify_bundle_refuses_nonobject_shapes(bundle: Path) -> None:
    import json

    manifest = json.loads((bundle / "manifest.json").read_text())
    crafted = dict(manifest)
    crafted["files"] = dict(manifest["files"])
    crafted["files"]["boot.json"] = "not-an-object"
    (bundle / "manifest.json").write_text(json.dumps(crafted))
    with pytest.raises(
        UpError, match=r"(?s)boot.json: manifest entry is not an object"
    ):
        verify_bundle(bundle)
    (bundle / "manifest.json").write_text("[1, 2, 3]")
    with pytest.raises(UpError, match=r"unreadable or malformed"):
        verify_bundle(bundle)


def test_boot_json_shape_is_enforced(bundle: Path) -> None:
    """A crafted boot.json (shell metacharacters in names, unknown readiness, unknown keys) refuses before anything interpolates it."""
    import json

    from inspect_ranges._runtime.up import load_boot

    boot = json.loads((bundle / "boot.json").read_text())
    plan = load_boot(bundle)
    assert [g.name for g in plan.guests] == ["web", "attacker"]
    for mutation in (
        {"name": "web; rm -rf /"},
        {"image_file": "$(reboot).qcow2"},
        {"readiness": "none"},
        {"overlay_gb": 0},
        {"cid": 2},
    ):
        crafted = json.loads(json.dumps(boot))
        crafted["guests"][0].update(mutation)
        (bundle / "boot.json").write_text(json.dumps(crafted))
        with pytest.raises(UpError, match=r"boot.json is unreadable or malformed"):
            load_boot(bundle)


# NOTE: no quoting pin for boot_script. BootGuest's name/image grammar
# forecloses shell metacharacters (pinned above) and shlex.quote is the
# identity on every legal name, so a quoting test cannot fail through the
# public API; the quoting is defense in depth only (quality-review R2-24).


def test_cloud_init_probe_command_behaves(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The probe command is executed for real against a stubbed cloud-init: a nonzero status MUST mean not ready (pins the historically-regressed '; echo done' bug behaviorally, now through the channel exec)."""
    import os

    stub_bin = tmp_path / "bin"
    stub_bin.mkdir()
    stub = stub_bin / "cloud-init"
    stub.write_text("#!/bin/sh\nexit 1\n")
    stub.chmod(0o755)
    env = dict(os.environ, PATH=f"{stub_bin}:{os.environ['PATH']}")
    channel = FakeChannel(run_commands=True, env=env)
    use_channel(monkeypatch, channel)
    docker = FakeDocker()
    docker.ps_sequence = ["", "c1\n"]
    with pytest.raises(UpError, match=r"\[readiness\]"):
        up(bundle, options(cache, tmp_path), runner=docker)
    assert channel.exec_requests, "the readiness exec must actually run"
    stub.write_text("#!/bin/sh\nexit 0\n")
    docker2 = FakeDocker()
    result = up(bundle, options(cache, tmp_path), runner=docker2)
    assert all(guest.ready for guest in result.guests)


def test_teardown_failure_never_masks_the_diagnosed_error(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_channel(monkeypatch, FakeChannel(ping_ok=False))
    docker = FakeDocker()
    docker.ps_sequence = ["", "c1\n", "c1\n"]
    docker.fail_rm = True
    with pytest.raises(UpError) as excinfo:
        up(bundle, options(cache, tmp_path), runner=docker)
    message = str(excinfo.value)
    assert "[readiness]" in message and "not ready" in message
    assert "teardown also failed" in message


def test_readiness_fails_closed_on_any_channel_weirdness(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Any exception from the readiness channel is not-ready plus normal teardown, never an escape."""

    class WeirdChannel(FakeChannel):
        async def exec(self, guest: str, request: Any, **kwargs: Any) -> FakeOutcome:
            raise RuntimeError("protocol went sideways")

    use_channel(monkeypatch, WeirdChannel())
    docker = FakeDocker()
    docker.ps_sequence = ["", "c1\n"]
    with pytest.raises(UpError, match=r"\[readiness\]"):
        up(bundle, options(cache, tmp_path), runner=docker)
    assert docker.commands("docker", "rm", "-f"), "teardown still runs"


def test_range_image_rebuilds_on_content_mismatch() -> None:
    import subprocess as sp

    from inspect_ranges._runtime.rangeimage import ensure_range_image

    calls: list[list[str]] = []

    def scripted(argv: list[str]) -> "sp.CompletedProcess[str]":
        calls.append(argv)
        if argv[:3] == ["docker", "image", "inspect"]:
            return sp.CompletedProcess(argv, 0, "stale-content-hash\n", "")
        return sp.CompletedProcess(argv, 0, "", "")

    ensure_range_image(scripted)
    assert any(argv[:2] == ["docker", "build"] for argv in calls), (
        "a tag whose content label mismatches must rebuild"
    )


@pytest.mark.parametrize(
    "location,expected_ref",
    [
        (
            "registry.example.net/eval-images/inspect-ranges:ranges",
            "registry.example.net/eval-images/inspect-ranges:ranges--range--v{v}",
        ),
        (
            "docker.io/acme/inspect-ranges",
            "registry-1.docker.io/acme/inspect-ranges-range:v{v}",
        ),
        (
            "registry.example.net/mirror",
            "registry.example.net/mirror/range:v{v}",
        ),
        (
            "http://127.0.0.1:5056/ranges",
            "127.0.0.1:5056/ranges/range:v{v}",
        ),
    ],
    ids=["single-repository", "hub-name-prefix", "plain-prefix", "url-with-port"],
)
def test_range_image_drafts_off_the_configured_registry(
    monkeypatch: pytest.MonkeyPatch, location: str, expected_ref: str
) -> None:
    """With no pin and `INSPECT_RANGES_REGISTRY` set, the image drafts off the location by convention (a tag inside a single-repository location, the sibling repository otherwise) and resolves to a digest before use; the digest filter picks the ref's own repository even when the local image is known under others."""
    import json
    import subprocess as sp

    from inspect_ranges import __version__
    from inspect_ranges._dist.location import REGISTRY_ENV
    from inspect_ranges._runtime.rangeimage import RANGE_IMAGE_ENV, ensure_range_image

    monkeypatch.delenv(RANGE_IMAGE_ENV, raising=False)
    monkeypatch.setenv(REGISTRY_ENV, location)
    ref = expected_ref.format(v=__version__)
    repo = ref.rsplit(":", 1)[0]
    digest_ref = f"{repo}@sha256:{'a' * 64}"
    calls: list[list[str]] = []

    def scripted(argv: list[str]) -> "sp.CompletedProcess[str]":
        calls.append(argv)
        if argv[:2] == ["docker", "pull"]:
            assert argv[2] == ref
            return sp.CompletedProcess(argv, 0, "", "")
        if argv[:3] == ["docker", "image", "inspect"]:
            digests = [f"unrelated.example/other@sha256:{'b' * 64}", digest_ref]
            return sp.CompletedProcess(argv, 0, json.dumps(digests), "")
        raise AssertionError(f"unexpected docker call: {argv}")

    assert ensure_range_image(scripted) == digest_ref
    assert not any(argv[:2] == ["docker", "build"] for argv in calls)


def test_range_image_drafting_falls_back_and_defers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A missing convention ref falls back to the local build; an unset registry never drafts (the default search path keeps dev hosts building locally); the explicit pin wins over drafting without touching the registry."""
    import subprocess as sp

    from inspect_ranges._dist.location import REGISTRY_ENV
    from inspect_ranges._runtime.rangeimage import RANGE_IMAGE_ENV, ensure_range_image

    monkeypatch.delenv(RANGE_IMAGE_ENV, raising=False)
    monkeypatch.setenv(REGISTRY_ENV, "registry.example.net/mirror:ranges")
    calls: list[list[str]] = []

    def missing(argv: list[str]) -> "sp.CompletedProcess[str]":
        calls.append(argv)
        if argv[:2] == ["docker", "pull"]:
            return sp.CompletedProcess(argv, 1, "", "manifest unknown")
        if argv[:3] == ["docker", "image", "inspect"]:
            return sp.CompletedProcess(argv, 0, "stale\n", "")
        return sp.CompletedProcess(argv, 0, "", "")

    ensure_range_image(missing)
    assert any(argv[:2] == ["docker", "build"] for argv in calls), (
        "a registry without the convention ref must fall back to the local build"
    )

    monkeypatch.delenv(REGISTRY_ENV, raising=False)
    calls.clear()
    ensure_range_image(missing)
    assert not any(argv[:2] == ["docker", "pull"] for argv in calls), (
        "the default search path must never draft"
    )

    # a directory first entry defers to the first REGISTRY location
    monkeypatch.setenv(
        REGISTRY_ENV, "/nonexistent-mirror-dir,registry.example.net/mirror:ranges"
    )
    calls.clear()
    ensure_range_image(missing)
    assert any(
        argv[:2] == ["docker", "pull"] and "registry.example.net/mirror:" in argv[2]
        for argv in calls
    ), "drafting must use the first REGISTRY-form location, skipping directories"

    monkeypatch.setenv(REGISTRY_ENV, "registry.example.net/mirror:ranges")
    pin = f"registry.example.net/pinned@sha256:{'c' * 64}"
    monkeypatch.setenv(RANGE_IMAGE_ENV, pin)

    def pinned_local(argv: list[str]) -> "sp.CompletedProcess[str]":
        calls.append(argv)
        return sp.CompletedProcess(argv, 0, "ok\n", "")

    calls.clear()
    assert ensure_range_image(pinned_local) == pin
    assert not any(argv[:2] == ["docker", "pull"] for argv in calls), (
        "the explicit pin wins without consulting the registry"
    )


def test_range_image_pin_uses_the_published_image_verbatim(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A digest pin already present locally is used as-is: no pull, no build."""
    import subprocess as sp

    from inspect_ranges._runtime.rangeimage import RANGE_IMAGE_ENV, ensure_range_image

    pin = "meridianlabsai/inspect-ranges-range@sha256:" + "ab" * 32
    monkeypatch.setenv(RANGE_IMAGE_ENV, pin)
    calls: list[list[str]] = []

    def scripted(argv: list[str]) -> "sp.CompletedProcess[str]":
        calls.append(argv)
        return sp.CompletedProcess(argv, 0, "ok\n", "")

    assert ensure_range_image(scripted) == pin
    assert calls == [["docker", "image", "inspect", pin, "--format", "ok"]]


def test_range_image_pin_pulls_when_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess as sp

    from inspect_ranges._runtime.rangeimage import RANGE_IMAGE_ENV, ensure_range_image

    pin = "127.0.0.1:5065/inspect-ranges-range@sha256:" + "cd" * 32
    monkeypatch.setenv(RANGE_IMAGE_ENV, pin)
    calls: list[list[str]] = []

    def scripted(argv: list[str]) -> "sp.CompletedProcess[str]":
        calls.append(argv)
        rc = 1 if argv[:3] == ["docker", "image", "inspect"] else 0
        return sp.CompletedProcess(argv, rc, "", "")

    assert ensure_range_image(scripted) == pin
    assert ["docker", "pull", pin] in calls
    assert not any(argv[:2] == ["docker", "build"] for argv in calls)


def test_range_image_pin_refuses_when_the_pull_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import subprocess as sp

    from inspect_ranges._runtime.rangeimage import (
        RANGE_IMAGE_ENV,
        RangeImageError,
        ensure_range_image,
    )

    pin = "example.com/gone@sha256:" + "ef" * 32
    monkeypatch.setenv(RANGE_IMAGE_ENV, pin)

    def scripted(argv: list[str]) -> "sp.CompletedProcess[str]":
        return sp.CompletedProcess(argv, 1, "", "manifest unknown")

    with pytest.raises(RangeImageError, match="manifest unknown"):
        ensure_range_image(scripted)


def test_range_image_pin_refuses_mutable_tags(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An unpinned value never reaches docker: a mutable tag could swap the jail."""
    import subprocess as sp

    from inspect_ranges._runtime.rangeimage import (
        RANGE_IMAGE_ENV,
        RangeImageError,
        ensure_range_image,
    )

    monkeypatch.setenv(RANGE_IMAGE_ENV, "meridianlabsai/inspect-ranges-range:latest")
    calls: list[list[str]] = []

    def scripted(argv: list[str]) -> "sp.CompletedProcess[str]":
        calls.append(argv)
        return sp.CompletedProcess(argv, 0, "", "")

    with pytest.raises(RangeImageError, match="digest-pinned"):
        ensure_range_image(scripted)
    assert calls == []


def test_make_channel_uses_the_readiness_allowance() -> None:
    """One wedged accept-but-never-reply guest must cost seconds per attempt, not the channel default."""
    channel = up_module().make_channel({"web": 3000})
    assert channel._channel_budget_s == 10.0  # noqa: SLF001 - the tuned allowance is the contract


def test_readiness_failure_logs_the_swallowed_cause(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_channel(monkeypatch, FakeChannel(ping_ok=True, exec_rc=2))
    docker = FakeDocker()
    docker.ps_sequence = ["", "c1\n"]
    with pytest.raises(UpError, match=r"\[readiness\]"):
        up(bundle, options(cache, tmp_path), runner=docker)
    state_root = tmp_path / "state"
    project = next(entry.name for entry in state_root.iterdir())
    events = StageLog(state_root, project).events()
    fails = [e for e in events if e["stage"] == "readiness" and e["status"] == "fail"]
    assert fails and any("exited 2" in str(e.get("cause", "")) for e in fails)


# -- readiness reset-and-reawait --------------------------------------------------


class PerGuestChannel(FakeChannel):
    """FakeChannel whose exec rc is scriptable per guest (one unready guest among ready peers)."""

    def __init__(self, rc_by_guest: dict[str, int], **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.rc_by_guest = rc_by_guest

    async def exec(self, guest: str, request: Any, **kwargs: Any) -> FakeOutcome:
        self.exec_requests.append(request)
        return FakeOutcome(self.rc_by_guest.get(guest, self.exec_rc))


class ResetCuringDocker(FakeDocker):
    """The reset-and-reawait premise, scripted: the guest answers only after its hard reset."""

    def __init__(self, channel: PerGuestChannel, cures: str = "web") -> None:
        super().__init__()
        self.channel = channel
        self.cures = cures

    def resets(self) -> list[list[str]]:
        return [c for c in self.calls if "virsh" in c and "reset" in c]

    def __call__(
        self,
        argv: list[str],
        env: dict[str, str] | None = None,
        input: str | None = None,
        timeout: float | None = None,
    ) -> "subprocess.CompletedProcess[str]":
        if "virsh" in argv and "reset" in argv and argv[-1] == self.cures:
            self.channel.rc_by_guest[self.cures] = 0
        return super().__call__(argv, env, input, timeout)


def test_readiness_reset_recovers_a_wedged_guest(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A guest that answers only after a hard reset boots the range: reset issued through the range container, fresh window awaited, final verdict ok."""
    channel = PerGuestChannel({"web": 1})
    use_channel(monkeypatch, channel)
    docker = ResetCuringDocker(channel)
    result = up(bundle, options(cache, tmp_path, readiness_resets=1), runner=docker)
    assert all(guest.ready for guest in result.guests)
    resets = docker.resets()
    assert len(resets) == 1
    assert resets[0][-6:] == ["range", "virsh", "-c", "qemu:///system", "reset", "web"]
    events = StageLog(tmp_path / "state", result.project).events()
    rows = [e for e in events if e["stage"] == "readiness" and e.get("guest") == "web"]
    statuses = [e["status"] for e in rows]
    assert statuses == ["start", "warn", "warn", "ok"], statuses
    assert rows[2]["action"] == "reset"
    assert not any(e["status"] == "fail" for e in rows)


def test_readiness_reset_exhaustion_fails_with_one_terminal_row(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A guest no reset cures still fails the boot: every granted reset is spent, and exactly one terminal fail row survives for the stage translator."""
    use_channel(monkeypatch, PerGuestChannel({"web": 1}))
    docker = FakeDocker()
    docker.ps_sequence = ["", "c1\n"]
    # spent resets are reported instead of re-advertising the remedy
    with pytest.raises(
        UpError,
        match=r"\[readiness\] guest 'web'.*spent its reset allowance \(up to 2\)",
    ):
        up(bundle, options(cache, tmp_path, readiness_resets=2), runner=docker)
    resets = [c for c in docker.calls if "virsh" in c and "reset" in c]
    assert len(resets) == 2
    state_root = tmp_path / "state"
    project = next(entry.name for entry in state_root.iterdir())
    events = StageLog(state_root, project).events()
    # the overall raise writes its own readiness/fail row (error=...); the
    # per-guest verdict must appear exactly once
    fails = [
        e
        for e in events
        if e["stage"] == "readiness" and e["status"] == "fail" and "error" not in e
    ]
    assert [e.get("guest") for e in fails] == ["web"]


def test_spec_declared_boot_budget_reaches_the_reset_pass(
    cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A spec-declared reset allowance works with the deployment knob untouched.

    The spec carries the image's needs: a guest declaring boot: {resets}
    earns its resets while options.readiness_resets stays 0.
    """
    spec = tiny_spec()
    spec.hosts[0].boot = BootBudget(readiness_timeout=35, resets=1)
    out = tmp_path / "budget-bundle"
    render_bundle(spec, out, PlanOptions(image_cache=cache, cid_base=3200))
    import json as json_module

    boot = json_module.loads((out / "boot.json").read_text())
    web = next(g for g in boot["guests"] if g["name"] == "web")
    assert web["readiness_timeout"] == 35 and web["readiness_resets"] == 1
    channel = PerGuestChannel({"web": 1})
    use_channel(monkeypatch, channel)
    docker = ResetCuringDocker(channel)
    result = up(out, options(cache, tmp_path), runner=docker)
    assert all(guest.ready for guest in result.guests)
    assert len(docker.resets()) == 1


def test_readiness_resets_default_zero_never_resets(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The default keeps today's single-attempt behavior: no reset verb, no warn rows."""
    use_channel(monkeypatch, FakeChannel(ping_ok=False))
    docker = FakeDocker()
    docker.ps_sequence = ["", "c1\n"]
    with pytest.raises(UpError, match=r"\[readiness\]"):
        up(bundle, options(cache, tmp_path), runner=docker)
    assert not [c for c in docker.calls if "virsh" in c and "reset" in c]
    state_root = tmp_path / "state"
    project = next(entry.name for entry in state_root.iterdir())
    events = StageLog(state_root, project).events()
    assert not [
        e for e in events if e["stage"] == "readiness" and e["status"] == "warn"
    ]


def test_readiness_reset_skips_cloud_hypervisor_guests(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reset verb is local virsh: the cloud-hypervisor attacker is never reset, and its miss stays a terminal fail."""
    use_channel(monkeypatch, PerGuestChannel({"attacker": 1}))
    docker = FakeDocker()
    docker.ps_sequence = ["", "c1\n"]
    with pytest.raises(UpError, match=r"\[readiness\] guest 'attacker'"):
        up(bundle, options(cache, tmp_path, readiness_resets=1), runner=docker)
    assert not [c for c in docker.calls if "virsh" in c and "reset" in c]


def test_readiness_reset_verb_failure_is_the_terminal_cause(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reset the range container cannot deliver ends the attempts: the boot fails and the fail row carries the virsh verdict."""

    class ResetRefusingDocker(FakeDocker):
        def __call__(
            self,
            argv: list[str],
            env: dict[str, str] | None = None,
            input: str | None = None,
            timeout: float | None = None,
        ) -> "subprocess.CompletedProcess[str]":
            if "virsh" in argv and "reset" in argv:
                self.calls.append(argv)
                self.timeouts.append(timeout)
                return subprocess.CompletedProcess(argv, 1, "", "libvirt melted")
            return super().__call__(argv, env, input, timeout)

    use_channel(monkeypatch, PerGuestChannel({"web": 1}))
    docker = ResetRefusingDocker()
    docker.ps_sequence = ["", "c1\n"]
    with pytest.raises(UpError, match=r"\[readiness\] guest 'web'"):
        up(bundle, options(cache, tmp_path, readiness_resets=2), runner=docker)
    assert len([c for c in docker.calls if "virsh" in c and "reset" in c]) == 1
    state_root = tmp_path / "state"
    project = next(entry.name for entry in state_root.iterdir())
    events = StageLog(state_root, project).events()
    fails = [e for e in events if e["stage"] == "readiness" and e["status"] == "fail"]
    assert fails and "virsh reset exited 1" in str(fails[0].get("cause", ""))


# -- range-host-v1 slice 1: bundle digest + on_stage mirroring -------------------


def test_bundle_digest_is_the_manifest_sha256(bundle: Path) -> None:
    import hashlib

    from inspect_ranges._runtime import bundle_digest

    expected = hashlib.sha256((bundle / "manifest.json").read_bytes()).hexdigest()
    assert bundle_digest(bundle) == expected
    verify_bundle(bundle, expected_digest=expected)  # matching digest verifies
    with pytest.raises(UpError, match="does not match the requested"):
        verify_bundle(bundle, expected_digest="0" * 64)


def _frozen_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Deterministic constant clocks for byte-identity comparisons, reset to the same values per call: every stage-log timestamp reads 0.0 and the `seconds` field 0 (no timers run in these faked-up paths)."""
    import time as time_module

    # constants, not counters: logging and other bystanders also read the
    # clock, and their call counts must not perturb the stage-log bytes
    monkeypatch.setattr(time_module, "time", lambda: 0.0)
    monkeypatch.setattr(time_module, "monotonic", lambda: 1000.0)


def test_on_stage_mirror_leaves_the_jsonl_byte_identical(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same up run, with and without a callback, writes byte-identical stage logs, and the callback sees exactly the logged (stage, status) sequence."""
    ready_probes(monkeypatch)

    _frozen_clock(monkeypatch)
    plain_state = tmp_path / "plain" / "state"
    result = up(bundle, options(cache, tmp_path / "plain"), runner=FakeDocker())
    plain_log = (plain_state / result.project / "stages.jsonl").read_bytes()

    _frozen_clock(monkeypatch)
    seen: list[tuple[str, str, dict[str, object]]] = []
    mirrored_state = tmp_path / "mirrored" / "state"
    result = up(
        bundle,
        options(cache, tmp_path / "mirrored"),
        runner=FakeDocker(),
        on_stage=lambda stage, status, fields: seen.append((stage, status, fields)),
    )
    mirrored_log = (mirrored_state / result.project / "stages.jsonl").read_bytes()

    assert mirrored_log == plain_log
    events = StageLog(mirrored_state, result.project).events()
    assert [(s, st) for s, st, _ in seen] == [(e["stage"], e["status"]) for e in events]
    assert [f for _, _, f in seen] == [
        {k: v for k, v in e.items() if k not in ("ts", "stage", "status")}
        for e in events
    ]


@pytest.mark.parametrize("failure", ["range-container", "guest-boot", "readiness"])
def test_on_stage_mirrors_every_stage_named_failure(
    failure: str,
    bundle: Path,
    cache: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    docker = FakeDocker()
    if failure == "range-container":
        ready_probes(monkeypatch)
        docker.fail_prefix = ("docker", "compose")
    elif failure == "guest-boot":
        ready_probes(monkeypatch)
        docker.fail_on_input = True
    else:
        use_channel(monkeypatch, FakeChannel(ping_ok=False))
    seen: list[tuple[str, str]] = []
    with pytest.raises(UpError) as error:
        up(
            bundle,
            options(cache, tmp_path),
            runner=docker,
            on_stage=lambda stage, status, fields: seen.append((stage, status)),
        )
    assert error.value.stage == failure
    state_root = tmp_path / "state"
    project = next(entry.name for entry in state_root.iterdir())
    events = StageLog(state_root, project).events()
    assert seen == [(e["stage"], e["status"]) for e in events]
    assert (failure, "fail") in seen


def test_raising_on_stage_callback_never_alters_up(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ready_probes(monkeypatch)

    def explode(stage: str, status: str, fields: dict[str, object]) -> None:
        raise RuntimeError("callback bug")

    _frozen_clock(monkeypatch)
    broken_state = tmp_path / "broken" / "state"
    result = up(
        bundle,
        options(cache, tmp_path / "broken"),
        runner=FakeDocker(),
        on_stage=explode,
    )
    assert all(guest.ready for guest in result.guests)
    _frozen_clock(monkeypatch)
    plain_state = tmp_path / "plain" / "state"
    plain = up(bundle, options(cache, tmp_path / "plain"), runner=FakeDocker())
    assert (broken_state / result.project / "stages.jsonl").read_bytes() == (
        plain_state / plain.project / "stages.jsonl"
    ).read_bytes()


def test_up_verifies_the_realized_overlays_backing_golden(
    tmp_path: Path, cache: Path
) -> None:
    """Round-2 blocking: the overlay's digest cannot see its backing, and goldens re-derive in place under the same name, so boot.json records the backing and up re-verifies it."""
    import hashlib as hashlib_module
    import json as json_module

    (cache / "web-backing.qcow2").write_bytes(b"backing")
    backing_digest = f"sha256:{hashlib_module.sha256(b'backing').hexdigest()}"
    out = tmp_path / "backed-bundle"
    render_bundle(
        tiny_spec(),
        out,
        PlanOptions(
            image_cache=cache,
            cid_base=3000,
            realized_backings={"web": ("web-backing.qcow2", backing_digest)},
        ),
    )
    boot = json_module.loads((out / "boot.json").read_text())
    web = next(guest for guest in boot["guests"] if guest["name"] == "web")
    assert web["backing_file"] == "web-backing.qcow2"
    assert web["backing_digest"] == backing_digest
    # a golden re-derived in place under the same name: refuse naming the cause
    (cache / "web-backing.qcow2").write_bytes(b"backing-v2")
    with pytest.raises(
        UpError, match=r"\[verify-images\] guest 'web'.*backing golden.*rebuild"
    ):
        up(out, options(cache, tmp_path), runner=FakeDocker())
    # a missing backing: refuse naming the remedy
    (cache / "web-backing.qcow2").unlink()
    with pytest.raises(
        UpError,
        match=r"\[verify-images\] guest 'web'.*backing golden.*not in the cache",
    ):
        up(out, options(cache, tmp_path), runner=FakeDocker())


def test_render_carries_the_attackers_realized_backing(
    tmp_path: Path, cache: Path
) -> None:
    """A built attack box boots a realized overlay exactly like a content host: `realized_backings` keyed by the attacker's name lands `backing_file`/`backing_digest` on its boot entry through the shared render path."""
    import hashlib as hashlib_module
    import json as json_module

    (cache / "attack-backing.qcow2").write_bytes(b"backing")
    backing_digest = f"sha256:{hashlib_module.sha256(b'backing').hexdigest()}"
    (cache / "tiny-attacker-abcdef.qcow2").write_bytes(b"realized")
    spec = tiny_spec()
    spec.attacker.image = "tiny-attacker-abcdef.qcow2"
    spec.attacker.vmm = "qemu"
    out = tmp_path / "attacker-backed-bundle"
    render_bundle(
        spec,
        out,
        PlanOptions(
            image_cache=cache,
            cid_base=3000,
            realized_backings={"attacker": ("attack-backing.qcow2", backing_digest)},
        ),
    )
    boot = json_module.loads((out / "boot.json").read_text())
    attacker = next(g for g in boot["guests"] if g["name"] == "attacker")
    assert attacker["backing_file"] == "attack-backing.qcow2"
    assert attacker["backing_digest"] == backing_digest


def test_up_verifies_the_golden_to_vendor_edge(tmp_path: Path, cache: Path) -> None:
    """Round-3 distribution review B4: a mixed chain (vendor moved under an older golden, e.g. an interrupted refresh) must refuse at verify-images, never boot silently corrupted."""
    import hashlib as hashlib_module
    import json as json_module

    (cache / "web-backing.qcow2").write_bytes(b"backing")
    backing_digest = f"sha256:{hashlib_module.sha256(b'backing').hexdigest()}"
    (cache / "web-vendor.img").write_bytes(b"vendor-bytes")
    vendor_sha = hashlib_module.sha256(b"vendor-bytes").hexdigest()
    (cache / "web-backing.json").write_text(
        json_module.dumps(
            {
                "name": "web-backing",
                "file": "web-backing.qcow2",
                "recipe_version": "4",
                "derivation_key": "k" * 64,
                "vendor_file": "web-vendor.img",
                "vendor_sha256": vendor_sha,
                "daemon": {"name": "vsockd", "version": "3.1.0", "sha256": "d" * 64},
                "golden_sha256": hashlib_module.sha256(b"backing").hexdigest(),
                "created": "2026-10-18T00:00:00Z",
            }
        )
    )
    out = tmp_path / "edge-bundle"
    render_bundle(
        tiny_spec(),
        out,
        PlanOptions(
            image_cache=cache,
            cid_base=3000,
            realized_backings={"web": ("web-backing.qcow2", backing_digest)},
        ),
    )
    # the agreeing chain passes verify-images (failing later, at readiness,
    # proves the chain check was green)
    with pytest.raises(UpError, match=r"\[readiness\]"):
        up(out, options(cache, tmp_path / "ok"), runner=FakeDocker())
    # the vendor moves under the same name: the mixed chain refuses loudly
    (cache / "web-vendor.img").write_bytes(b"vendor-bytes-v2")
    with pytest.raises(UpError, match=r"\[verify-images\].*chain is mixed"):
        up(out, options(cache, tmp_path / "mixed"), runner=FakeDocker())
    # a missing vendor refuses with the remedy
    (cache / "web-vendor.img").unlink()
    with pytest.raises(
        UpError, match=r"\[verify-images\].*vendor base.*not in the cache"
    ):
        up(out, options(cache, tmp_path / "gone"), runner=FakeDocker())


def test_up_treats_an_installed_golden_as_chainless(
    tmp_path: Path, cache: Path
) -> None:
    """An installed golden (Windows: unattended install from an ISO) has no runtime backing edge: its sidecar names the install media as provenance, and verify-images neither requires the media in the cache nor hashes it. The boot proceeds to readiness."""
    import hashlib as hashlib_module
    import json as json_module

    (cache / "win-backing.qcow2").write_bytes(b"installed")
    backing_digest = f"sha256:{hashlib_module.sha256(b'installed').hexdigest()}"
    (cache / "win-backing.json").write_text(
        json_module.dumps(
            {
                "name": "win-backing",
                "file": "win-backing.qcow2",
                "recipe_version": "3",
                "derivation_key": "k" * 64,
                "vendor_file": "SERVER_EVAL_x64FRE_en-us.iso",
                "vendor_sha256": "a" * 64,
                "daemon": {"name": "vsockd", "version": "3.3.0", "sha256": "d" * 64},
                "golden_sha256": hashlib_module.sha256(b"installed").hexdigest(),
                "created": "2026-11-01T00:00:00Z",
                "admin_password": "scenario-only",
            }
        )
    )
    assert not (cache / "SERVER_EVAL_x64FRE_en-us.iso").exists()
    out = tmp_path / "installed-bundle"
    render_bundle(
        tiny_spec(),
        out,
        PlanOptions(
            image_cache=cache,
            cid_base=3000,
            realized_backings={"web": ("win-backing.qcow2", backing_digest)},
        ),
    )
    with pytest.raises(UpError, match=r"\[readiness\]"):
        up(out, options(cache, tmp_path / "ok"), runner=FakeDocker())


def _sweep_remove_project(state: Path) -> None:
    remove_project(state, "ir-tiny-raced")


def _sweep_down(state: Path) -> None:
    down("ir-tiny-raced", state_dir=state, runner=FakeDocker())


@pytest.mark.parametrize(
    "sweep",
    [
        pytest.param(_sweep_remove_project, id="remove_project"),
        pytest.param(_sweep_down, id="down"),
    ],
)
def test_stage_log_recreates_its_directory_after_concurrent_teardown(
    tmp_path: Path, sweep: Callable[[Path], object]
) -> None:
    """The stages.jsonl race: teardown is process-independent by design, so a sweep from another process can remove a live project's state dir between stage writes; a later write recreates the directory and lands instead of crashing with FileNotFoundError."""
    state = tmp_path / "state"
    log = StageLog(state, "ir-tiny-raced")
    log.log("verify-bundle", "ok")
    sweep(state)  # raced FileNotFoundError here before recreate-on-write
    log.log("range-container", "start")
    log.log("range-container", "ok")
    assert [(e["stage"], e["status"]) for e in log.events()] == [
        ("range-container", "start"),
        ("range-container", "ok"),
    ]


def test_up_keeps_logging_through_a_concurrent_sweep_mid_boot(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The realistic sequence behind the boot flake: another process's teardown sweep removes the booting project's state dir mid-up; up() keeps recording stages into a recreated directory and completes, instead of dying pre-readiness with FileNotFoundError on stages.jsonl."""
    ready_probes(monkeypatch)
    state = tmp_path / "state"
    swept = False

    def sweep_once(stage: str, status: str, fields: dict[str, Any]) -> None:
        # fires right after the "guest-boot start" row lands, mid-boot
        nonlocal swept
        if not swept and stage == "guest-boot" and status == "start":
            swept = True
            down("ir-tiny-raced", state_dir=state, runner=FakeDocker())

    result = up(
        bundle,
        options(cache, tmp_path, project="ir-tiny-raced"),
        runner=FakeDocker(),
        on_stage=sweep_once,
    )
    assert swept and result.project == "ir-tiny-raced"
    transitions = [
        (e["stage"], e["status"]) for e in StageLog(state, "ir-tiny-raced").events()
    ]
    # every post-sweep stage landed in the recreated log, through to ready
    assert ("guest-boot", "ok") in transitions
    assert transitions[-1] == ("ready", "ok")


# -- the external attack box (INSPECT_RANGES_ATTACK_BOX through up) --------------------


class RecordingAttackBoxProvider:
    """Satisfies `AttackBoxProvider`; records boots/teardowns on class state so tests reach the instance the resolver created."""

    instances: ClassVar[list["RecordingAttackBoxProvider"]] = []

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = state_dir
        self.boots: list[FootholdAttachment] = []
        self.teardowns: list[tuple[str, str]] = []
        self.fail_boot = False
        RecordingAttackBoxProvider.instances.append(self)

    async def boot(self, attachment: FootholdAttachment) -> AttackBoxHandle:
        self.boots.append(attachment)
        if self.fail_boot:
            raise RuntimeError("cell exploded")
        return AttackBoxHandle(
            exec_endpoint=HybridEndpoint(self.state_dir / "box.sock", 4242),
            reclaim_token="tok-1",
        )

    async def teardown(self, project: str, reclaim_token: str) -> None:
        self.teardowns.append((project, reclaim_token))


def recording_box_factory(ctx: AttackBoxContext) -> AttackBoxBackend:
    return AttackBoxBackend(provider=RecordingAttackBoxProvider(ctx.state_dir))


def failing_box_factory(ctx: AttackBoxContext) -> AttackBoxBackend:
    provider = RecordingAttackBoxProvider(ctx.state_dir)
    provider.fail_boot = True
    return AttackBoxBackend(provider=provider)


RECORDING_ORIGIN = f"{__name__}.recording_box_factory"


@pytest.fixture(autouse=True)
def reset_recording_providers() -> None:
    RecordingAttackBoxProvider.instances.clear()


def fake_attacher(invocation: AttachInvocation) -> list[int]:
    """Stands in for the in-container helper: hands back real open fds without a container."""
    return [os.open(os.devnull, os.O_RDWR) for _ in range(invocation.expected_fds)]


def test_up_external_attack_box_happy_path(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The attacker is skipped by the boot script, attached (fds to the provider), booted externally, pinged daemon-only at readiness, and recorded for teardown-by-origin."""
    channel = FakeChannel(ping_ok=True, exec_rc=0)
    use_channel(monkeypatch, channel)
    docker = FakeDocker()
    result = up(
        bundle,
        options(cache, tmp_path, attack_box=RECORDING_ORIGIN),
        runner=docker,
        attacher=fake_attacher,
    )
    # the boot script never touches the attacker; web still boots
    assert docker.last_input is not None
    assert "attacker" not in docker.last_input and "web" in docker.last_input
    # the provider got the attachment: plan facts plus one real open fd
    provider = RecordingAttackBoxProvider.instances[-1]
    attachment = provider.boots[0]
    assert attachment.guest_name == "attacker" and attachment.cid == 3001
    nic = attachment.interfaces[0]
    assert nic.segment == "lab" and nic.bridge == "br-lab"
    assert str(nic.ip).startswith("10.10.10.") and nic.prefixlen == 24
    os.fstat(nic.tap_fd)  # a real, still-open fd
    # readiness pinged the attacker daemon-only: the single cloud-init exec is web's
    assert len(channel.exec_requests) == 1
    # the exec surface rides the provider's endpoint
    attacker_state = next(g for g in result.guests if g.name == "attacker")
    assert attacker_state.ready
    assert attacker_state.hybrid_vsock is not None
    assert attacker_state.hybrid_vsock.peer_uid == 4242
    # the record carries the reclaim token and exec socket for teardown/attach
    record = read_attack_box_record(tmp_path / "state", result.project)
    assert record is not None
    assert record.origin == RECORDING_ORIGIN
    assert record.reclaim_token == "tok-1"
    assert record.exec_uid == 4242
    # the stage log carries the two new stages, in order, before readiness
    stages = [e["stage"] for e in StageLog(tmp_path / "state", result.project).events()]
    assert (
        stages.index("attach") < stages.index("attack-box") < stages.index("readiness")
    )


def test_external_attack_box_refuses_a_built_attack_box(
    bundle: Path, cache: Path, tmp_path: Path
) -> None:
    """A realized attack-box overlay means built content (attacker provisioning), which an external provider cannot reproduce: the refusal names both ways out, and it must precede the vmm refusal (a provisioned box is qemu-planned, so the vmm hint would mislead)."""
    from inspect_ranges._runtime.up import (
        BootGuest,
        BootPlan,
        UpError,
        _external_attack_box,  # pyright: ignore[reportPrivateUsage]
    )

    boot = BootPlan(
        parallel=True,
        verify={},
        guests=[
            BootGuest(
                name="attacker",
                kind="attacker",
                cid=3001,
                image_file="attack-build-attacker-abcdef.qcow2",
                backing_file="attack-golden.qcow2",
                backing_digest="sha256:" + "ab" * 32,
                overlay_gb=10,
                readiness="cloud-init",
                vmm="qemu",
            )
        ],
    )
    with pytest.raises(UpError) as excinfo:
        _external_attack_box(
            options(cache, tmp_path, attack_box=RECORDING_ORIGIN), boot, bundle
        )
    assert excinfo.value.stage == "attack-box"
    assert "built realized image" in str(excinfo.value)
    assert "drop the attacker's provisioning" in str(excinfo.value)


def test_up_refuses_a_foothold_whose_daemon_runs_as_root(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The foothold must start unprivileged: a dedicated attack box whose daemon reports a non-'agent' default identity (an image missing the agent user) is refused at readiness, with the reason logged. The channel is otherwise healthy, so the identity check is the only thing that can fail the attacker."""
    use_channel(monkeypatch, FakeChannel(ping_ok=True, exec_rc=0, identity="root"))
    docker = FakeDocker()
    docker.ps_sequence = ["", "c1\n"]
    with pytest.raises(UpError, match=r"\[readiness\] guest 'attacker'.*not ready"):
        up(
            bundle,
            options(cache, tmp_path, attack_box=RECORDING_ORIGIN),
            runner=docker,
            attacher=fake_attacher,
        )
    assert docker.commands("docker", "rm", "-f"), "the refused foothold tears down"
    state_root = tmp_path / "state"
    causes = [
        str(event.get("cause", ""))
        for project in (p.name for p in state_root.iterdir() if p.is_dir())
        for event in StageLog(state_root, project).events()
        if event["stage"] == "readiness" and event["status"] == "fail"
    ]
    assert any("identity" in cause and "root" in cause for cause in causes)


def test_up_allows_a_foothold_when_the_daemon_omits_identity(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Back-compat: a daemon predating the pong identity field reports None, so readiness does not refuse (it cannot observe the identity)."""
    use_channel(monkeypatch, FakeChannel(ping_ok=True, exec_rc=0, identity=None))
    result = up(
        bundle,
        options(cache, tmp_path, attack_box=RECORDING_ORIGIN),
        runner=FakeDocker(),
        attacher=fake_attacher,
    )
    assert any(g.name == "attacker" and g.ready for g in result.guests)


def test_up_allows_a_foothold_with_a_non_root_identity(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The foothold check keys on root specifically: a daemon reporting a non-root, non-'agent' identity (an unprivileged daemon, e.g. dev/CI) is not refused — there is no root to hand out."""
    use_channel(monkeypatch, FakeChannel(ping_ok=True, exec_rc=0, identity="builder"))
    result = up(
        bundle,
        options(cache, tmp_path, attack_box=RECORDING_ORIGIN),
        runner=FakeDocker(),
        attacher=fake_attacher,
    )
    assert any(g.name == "attacker" and g.ready for g in result.guests)


def test_up_without_attack_box_is_untouched(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unset means untouched: every guest boots locally, no attach stage, no record."""
    ready_probes(monkeypatch)
    docker = FakeDocker()
    result = up(bundle, options(cache, tmp_path), runner=docker)
    assert docker.last_input is not None and "attacker" in docker.last_input
    assert read_attack_box_record(tmp_path / "state", result.project) is None
    stages = [e["stage"] for e in StageLog(tmp_path / "state", result.project).events()]
    assert "attach" not in stages and "attack-box" not in stages


def test_up_attack_box_attach_failure_is_stage_named_and_tears_down(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ready_probes(monkeypatch)
    docker = FakeDocker()
    docker.ps_sequence = ["", "c1\n"]  # empty at duplicate check, one at teardown

    def broken_attacher(invocation: AttachInvocation) -> list[int]:
        raise OSError("helper never connected")

    with pytest.raises(UpError) as error:
        up(
            bundle,
            options(cache, tmp_path, attack_box=RECORDING_ORIGIN),
            runner=docker,
            attacher=broken_attacher,
        )
    assert error.value.stage == "attach"
    assert docker.commands("docker", "rm"), "the failed up tore its project down"


def test_up_attack_box_boot_failure_reclaims_best_effort(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A provider boot failure fails the attack-box stage, tears down, and attempts the idempotent provider teardown."""
    ready_probes(monkeypatch)
    docker = FakeDocker()
    docker.ps_sequence = ["", "c1\n"]  # empty at duplicate check, one at teardown
    with pytest.raises(UpError) as error:
        up(
            bundle,
            options(cache, tmp_path, attack_box=f"{__name__}.failing_box_factory"),
            runner=docker,
            attacher=fake_attacher,
        )
    assert error.value.stage == "attack-box"
    provider = RecordingAttackBoxProvider.instances[-1]
    assert provider.teardowns and provider.teardowns[0][1] == ""
    assert docker.commands("docker", "rm")


def test_up_attack_box_skips_the_attacker_image_requirement(
    bundle: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The provider brings its own box: the attacker's image need not be in the consumer's cache."""
    sparse = tmp_path / "sparse-cache"
    sparse.mkdir()
    (sparse / "tiny-golden.qcow2").write_bytes(b"golden")
    channel = FakeChannel(ping_ok=True, exec_rc=0)
    use_channel(monkeypatch, channel)
    result = up(
        bundle,
        options(sparse, tmp_path, attack_box=RECORDING_ORIGIN),
        runner=FakeDocker(),
        attacher=fake_attacher,
    )
    assert any(g.name == "attacker" and g.ready for g in result.guests)


def test_up_attack_box_with_a_foothold_range_realizes_normally(
    cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A foothold range has no dedicated attack box: the seam excludes it by construction and the range boots exactly as without the variable."""
    spec = tiny_spec()
    spec.attacker = Attacker(host="web", entry="external")
    out = tmp_path / "foothold-bundle"
    render_bundle(spec, out, PlanOptions(image_cache=cache, cid_base=3000))
    ready_probes(monkeypatch)
    docker = FakeDocker()
    result = up(
        out,
        options(cache, tmp_path, attack_box=RECORDING_ORIGIN),
        runner=docker,
    )
    assert [g.name for g in result.guests] == ["web"]
    assert not any(p.boots for p in RecordingAttackBoxProvider.instances)
    assert read_attack_box_record(tmp_path / "state", result.project) is None


def test_up_attack_box_refuses_an_unresolvable_backend(
    bundle: Path, cache: Path, tmp_path: Path
) -> None:
    with pytest.raises(UpError) as error:
        up(
            bundle,
            options(cache, tmp_path, attack_box="no_such_pkg_xyz.boxes.cell"),
            runner=FakeDocker(),
        )
    assert error.value.stage == "attack-box"
    assert "does not import" in str(error.value)


def test_up_attack_box_refuses_a_qemu_attacker(
    cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec = tiny_spec()
    spec.attacker.vmm = "qemu"
    out = tmp_path / "qemu-bundle"
    render_bundle(spec, out, PlanOptions(image_cache=cache, cid_base=3000))
    with pytest.raises(UpError) as error:
        up(
            out,
            options(cache, tmp_path, attack_box=RECORDING_ORIGIN),
            runner=FakeDocker(),
        )
    assert error.value.stage == "verify-bundle"
    assert "cloud-hypervisor" in str(error.value)


class VanishingRecordProvider(RecordingAttackBoxProvider):
    """Simulates a concurrent sweep unlinking the record during the provider boot."""

    async def boot(self, attachment: FootholdAttachment) -> AttackBoxHandle:
        handle = await super().boot(attachment)
        from inspect_ranges._attackbox.record import attack_box_record_path

        attack_box_record_path(self.state_dir, attachment.project).unlink()
        return handle


def vanishing_record_factory(ctx: AttackBoxContext) -> AttackBoxBackend:
    return AttackBoxBackend(provider=VanishingRecordProvider(ctx.state_dir))


def test_up_refuses_a_stale_attack_box_record(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A surviving record may hold a LIVE box's reclaim token; overwriting it with an empty one would strand that box, so up refuses like the duplicate-project guard."""
    ready_probes(monkeypatch)
    state = tmp_path / "state"
    stale = _attack_box_record("ir-stale-abox", RECORDING_ORIGIN)
    write_attack_box_record(state, stale)
    with pytest.raises(UpError) as error:
        up(
            bundle,
            options(
                cache, tmp_path, attack_box=RECORDING_ORIGIN, project="ir-stale-abox"
            ),
            runner=FakeDocker(),
            attacher=fake_attacher,
        )
    assert error.value.stage == "attack-box"
    assert "already has an attack-box record" in str(error.value)
    survivor = read_attack_box_record(state, "ir-stale-abox")
    assert survivor is not None and survivor.reclaim_token == "tok-9", (
        "the live token must survive the refusal"
    )


def test_up_fails_when_the_record_vanishes_during_boot(
    bundle: Path, cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Absent is as untrustworthy as unreadable after the boot: up fails the stage and reclaims in-process rather than succeeding with no teardown trail."""
    ready_probes(monkeypatch)
    docker = FakeDocker()
    docker.ps_sequence = ["", "c1\n"]
    with pytest.raises(UpError) as error:
        up(
            bundle,
            options(cache, tmp_path, attack_box=f"{__name__}.vanishing_record_factory"),
            runner=docker,
            attacher=fake_attacher,
        )
    assert error.value.stage == "attack-box"
    assert "vanished" in str(error.value)
    provider = RecordingAttackBoxProvider.instances[-1]
    assert provider.teardowns, "the in-process backend reclaimed the box"


def test_up_cli_refuses_a_malformed_attack_box_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A malformed INSPECT_RANGES_ATTACK_BOX prints the one-line remedy every other refusal gets, never a traceback."""
    from click.testing import CliRunner
    from inspect_ranges._cli.upcmd import up as up_command

    monkeypatch.setenv("INSPECT_RANGES_ATTACK_BOX", "not-a-dotted-path")
    result = CliRunner().invoke(up_command, [str(tmp_path)])
    assert result.exit_code != 0
    assert "INSPECT_RANGES_ATTACK_BOX" in result.output
    assert "Traceback" not in result.output


def exploding_teardown_factory(ctx: AttackBoxContext) -> AttackBoxBackend:
    provider = RecordingAttackBoxProvider(ctx.state_dir)

    async def explode(project: str, reclaim_token: str) -> None:
        raise RuntimeError("cell manager unreachable")

    provider.teardown = explode  # type: ignore[method-assign]
    return AttackBoxBackend(provider=provider)


def _attack_box_record(project: str, origin: str) -> AttackBoxRecord:
    return AttackBoxRecord(
        origin=origin,
        project=project,
        guest_name="attacker",
        cid=3001,
        reclaim_token="tok-9",
        created="2026-10-23T00:00:00+00:00",
    )


def test_down_reclaims_the_external_attack_box_before_any_docker_call(
    tmp_path: Path,
) -> None:
    """The provider's box dies before its NIC: reclaim runs before the first docker query, and the record clears so a second down is a no-op."""
    state = tmp_path / "state"
    write_attack_box_record(state, _attack_box_record("ir-abox", RECORDING_ORIGIN))
    docker = FakeDocker()

    def ordered(
        argv: list[str],
        env: dict[str, str] | None = None,
        input: str | None = None,
        timeout: float | None = None,
    ) -> "subprocess.CompletedProcess[str]":
        assert any(p.teardowns for p in RecordingAttackBoxProvider.instances), (
            "docker was touched before the provider reclaim"
        )
        return docker(argv, env=env, input=input, timeout=timeout)

    down("ir-abox", state_dir=state, runner=ordered)
    provider = RecordingAttackBoxProvider.instances[-1]
    assert provider.teardowns == [("ir-abox", "tok-9")]
    assert read_attack_box_record(state, "ir-abox") is None
    down("ir-abox", state_dir=state, runner=docker)
    assert len(provider.teardowns) == 1, "a second down reclaims nothing"


def test_down_refuses_when_the_attack_box_origin_does_not_resolve(
    tmp_path: Path,
) -> None:
    """Deny-first: an unresolvable origin refuses before any compose resource is touched (killing the netns would strand a live foreign VMM)."""
    from inspect_ranges._runtime.down import DownError

    state = tmp_path / "state"
    write_attack_box_record(
        state, _attack_box_record("ir-abox", "no_such_pkg_xyz.boxes.cell")
    )
    docker = FakeDocker()
    with pytest.raises(DownError, match="does not resolve here"):
        down("ir-abox", state_dir=state, runner=docker)
    assert docker.calls == [], "nothing was torn down"
    assert read_attack_box_record(state, "ir-abox") is not None, "a retry can reclaim"


def test_down_refuses_an_unreadable_attack_box_record(tmp_path: Path) -> None:
    """A torn or corrupt record must not read as 'no external box': down refuses with the path named, so a retry can reclaim after repair."""
    from inspect_ranges._runtime.down import DownError

    state = tmp_path / "state"
    path = state / "ir-abox" / "attackbox.json"
    path.parent.mkdir(parents=True)
    path.write_text('{"origin": "pkg.mod.f", "proj')  # torn mid-write
    docker = FakeDocker()
    with pytest.raises(DownError, match="does not parse"):
        down("ir-abox", state_dir=state, runner=docker)
    assert docker.calls == []


def test_up_refuses_a_console_claiming_backend(
    bundle: Path, cache: Path, tmp_path: Path
) -> None:
    """console_stream=True has no ingest path: the boot path refuses it, not only doctor and the battery."""
    with pytest.raises(UpError) as error:
        up(
            bundle,
            options(
                cache,
                tmp_path,
                attack_box="tests.test_attackbox_backend.console_claiming_factory",
            ),
            runner=FakeDocker(),
        )
    assert error.value.stage == "attack-box"
    assert "console_stream" in str(error.value)


def test_down_refuses_when_the_attack_box_reclaim_fails(tmp_path: Path) -> None:
    from inspect_ranges._runtime.down import DownError

    state = tmp_path / "state"
    write_attack_box_record(
        state, _attack_box_record("ir-abox", f"{__name__}.exploding_teardown_factory")
    )
    docker = FakeDocker()
    with pytest.raises(DownError, match="attack-box teardown failed"):
        down("ir-abox", state_dir=state, runner=docker)
    assert docker.calls == []
    assert read_attack_box_record(state, "ir-abox") is not None


def test_boot_script_skip_leaves_other_guests_identical(bundle: Path) -> None:
    from inspect_ranges._runtime.up import load_boot

    boot = load_boot(bundle)
    full = boot_script(boot)
    skipped = boot_script(boot, skip=frozenset({"attacker"}))
    assert "attacker" in full and "attacker" not in skipped
    assert boot_script(boot, skip=frozenset()) == full, "empty skip is byte-identical"


def test_nested_kvm_probe_reads_the_module_parameter(tmp_path: Path) -> None:
    """The probe answers from the kvm module's `nested` parameter alone: Y/y/1 from either vendor module is available, anything else (N, 0, absent module, absent file) is not."""

    def with_value(value: str | None, module: str = "kvm_intel") -> Path:
        root = tmp_path / f"sys-{module}-{value}"
        if value is not None:
            params = root / module / "parameters"
            params.mkdir(parents=True)
            (params / "nested").write_text(value + "\n")
        else:
            root.mkdir()
        return root

    assert nested_kvm_available(with_value("Y")) is True
    assert nested_kvm_available(with_value("1", module="kvm_amd")) is True
    assert nested_kvm_available(with_value("N")) is False
    assert nested_kvm_available(with_value("0")) is False
    assert nested_kvm_available(with_value(None)) is False


def test_boot_guest_accepts_the_nested_declaration() -> None:
    """`boot.json` entries round-trip the flag, and entries without it (every existing bundle) default false."""
    entry = {
        "name": "bench",
        "cid": 3000,
        "image_file": "img.qcow2",
        "overlay_gb": 10,
        "readiness": "daemon",
    }
    assert BootGuest.model_validate(entry).nested_virtualization is False
    assert (
        BootGuest.model_validate(
            {**entry, "nested_virtualization": True}
        ).nested_virtualization
        is True
    )


def _nested_bundle(tmp_path: Path, cache: Path) -> Path:
    spec = tiny_spec()
    spec.hosts[0].nested_virtualization = True
    out = tmp_path / "nested-bundle"
    render_bundle(spec, out, PlanOptions(image_cache=cache, cid_base=3000))
    return out


def test_boot_json_carries_the_nested_flag_only_when_declared(
    tmp_path: Path, cache: Path, bundle: Path
) -> None:
    """Emission is conditional so undeclared new bundles stay readable by older engines: a declared guest's entry carries the flag, every other entry omits the key entirely."""
    import json

    plain = json.loads((bundle / "boot.json").read_text())
    assert all("nested_virtualization" not in g for g in plain["guests"])
    nested = json.loads((_nested_bundle(tmp_path, cache) / "boot.json").read_text())
    by_name = {g["name"]: g for g in nested["guests"]}
    declared = tiny_spec().hosts[0].name
    assert by_name[declared]["nested_virtualization"] is True
    assert all(
        "nested_virtualization" not in g
        for name, g in by_name.items()
        if name != declared
    )


def test_up_preflight_holds_the_host_to_the_nested_declaration(
    tmp_path: Path, cache: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A declared bundle on a host without nested KVM refuses at the preflight stage before any docker resource exists; with the capability present, up proceeds past preflight (and fails later in this dockerless harness, at a different stage)."""
    import importlib

    up_module = importlib.import_module("inspect_ranges._runtime.up")
    nested = _nested_bundle(tmp_path, cache)
    docker = FakeDocker()
    monkeypatch.setattr(up_module, "nested_kvm_available", lambda: False)
    with pytest.raises(UpError, match=r"\[preflight\].*nested_virtualization"):
        up(nested, UpOptions(image_cache=cache, state_dir=tmp_path / "s1"), docker)
    assert all(call[:2] == ["docker", "ps"] for call in docker.calls)
    monkeypatch.setattr(up_module, "nested_kvm_available", lambda: True)
    with pytest.raises(UpError) as excinfo:
        up(nested, UpOptions(image_cache=cache, state_dir=tmp_path / "s2"), docker)
    assert "[preflight]" not in str(excinfo.value)


def test_down_releases_the_projects_cid_lease(tmp_path: Path) -> None:
    """A leased CID block dies with its project on a FULL teardown only: `keep_state` teardowns (the build's -bx window, kept diagnostics) hold the block, `down` without it releases idempotently, and a state root that never leased stays free of registry files."""
    from inspect_ranges._provider.naming import CidAllocator

    state = tmp_path / "state"
    state.mkdir()
    docker = FakeDocker()
    down("ir-never-leased", state_dir=state, runner=docker)
    assert not (state / "cids.json").exists()

    allocator = CidAllocator(state)
    allocator.lease("ir-leased-project", 4, origin="cli")
    down("ir-leased-project", state_dir=state, runner=docker, keep_state=True)
    assert allocator.leased_projects() == ["ir-leased-project"]  # block held
    down("ir-leased-project", state_dir=state, runner=docker)
    assert allocator.leased_projects() == []
    down("ir-leased-project", state_dir=state, runner=docker)  # idempotent


def test_cli_leases_are_invisible_to_provider_sweeps(tmp_path: Path) -> None:
    """`cli_cleanup` targets provider-origin leases only: an operator's CLI-leased build or range never enters a provider sweep, while legacy entries without the field read as provider (which they all were)."""
    import json

    from inspect_ranges._provider.naming import CidAllocator

    state = tmp_path / "state"
    state.mkdir()
    allocator = CidAllocator(state)
    allocator.lease("ir-operator-build", 4, origin="cli")
    allocator.lease("ir-sample", 3, origin="provider")
    assert allocator.leased_projects(origin="provider") == ["ir-sample"]
    assert allocator.leased_projects() == ["ir-operator-build", "ir-sample"]
    # a pre-origin entry (older version) reads as provider
    raw = json.loads((state / "cids.json").read_text())
    raw["ir-legacy"] = {"project": "ir-legacy", "base": 10100, "count": 2}
    (state / "cids.json").write_text(json.dumps(raw))
    assert "ir-legacy" in allocator.leased_projects(origin="provider")


def test_await_tcp_ready_probes_from_the_range_container(bundle: Path) -> None:
    """The opaque tcp readiness probe: a bounded /dev/tcp connect execed inside the range container (the only vantage that reaches guest segments), retried until the deadline, then an honest cause."""
    import subprocess
    import time as time_module

    from inspect_ranges._runtime.up import (
        BootGuest,
        _await_tcp_ready,  # pyright: ignore[reportPrivateUsage]
    )

    guest = BootGuest(
        name="router",
        cid=3001,
        image_file="appliance-img.qcow2",
        overlay_gb=10,
        readiness="tcp",
        readiness_port=22,
        readiness_ip=IPv4Address("10.9.0.10"),
        injector="none",
        opaque=True,
    )
    attempts: list[list[str]] = []
    outcomes = [1, 1, 0]

    def fake_run(argv: list[str], **kwargs: Any) -> "subprocess.CompletedProcess[str]":
        attempts.append(argv)
        return subprocess.CompletedProcess(argv, outcomes[min(len(attempts) - 1, 2)])

    ready, cause = _await_tcp_ready(
        fake_run, "proj", bundle, {}, guest, time_module.monotonic() + 60
    )
    assert ready and cause is None
    assert len(attempts) == 3
    assert "exec" in attempts[0] and "range" in attempts[0]
    assert "/dev/tcp/10.9.0.10/22" in attempts[0][-1]

    attempts.clear()

    def never_up(argv: list[str], **kwargs: Any) -> "subprocess.CompletedProcess[str]":
        attempts.append(argv)
        return subprocess.CompletedProcess(argv, 1)

    ready, cause = _await_tcp_ready(
        never_up, "proj", bundle, {}, guest, time_module.monotonic() - 1
    )
    assert not ready
    assert cause is not None and "10.9.0.10:22" in cause


def test_boot_guest_shape_validates_readiness_and_disks() -> None:
    """`boot.json` is shape-validated before anything interpolates it: tcp readiness demands a validated address and port, and an extra disk takes exactly one of size_gb or image_file (a hand-shaped entry refuses instead of probing `/dev/tcp/None/None` or rendering `qemu-img create ... NoneG`)."""
    from inspect_ranges._runtime.up import BootDisk, BootGuest
    from pydantic import ValidationError

    base: dict[str, Any] = {
        "name": "router",
        "cid": 3001,
        "image_file": "appliance-img.qcow2",
        "overlay_gb": 10,
        "injector": "none",
        "opaque": True,
    }
    with pytest.raises(ValidationError, match="readiness_port"):
        BootGuest(**base, readiness="tcp", readiness_port=22)
    with pytest.raises(ValidationError, match="readiness_timeout"):
        BootGuest.model_validate(
            {**base, "readiness": "process", "readiness_timeout": 10}
        )  # below the declared-budget floor
    with pytest.raises(ValidationError, match="valid IPv4 address"):
        BootGuest.model_validate(
            {
                **base,
                "readiness": "tcp",
                "readiness_port": 22,
                "readiness_ip": "10.9.0.10; rm",
            }
        )
    with pytest.raises(ValidationError, match="exactly one"):
        BootDisk(bus="virtio")
    with pytest.raises(ValidationError, match="exactly one"):
        BootDisk(bus="virtio", size_gb=5, image_file="data-img.qcow2")


def test_up_verifies_extra_disk_bases_and_their_vendor_edges(
    tmp_path: Path, cache: Path
) -> None:
    """Round-2 appliance review B2 and I4: an extra-disk overlay base gets the root disk's full gate at verify-images: presence, digest, and (for a derived-golden base) the vendor edge, so a drifted or mixed data chain refuses instead of booting silently."""
    import hashlib as hashlib_module
    import json as json_module

    from inspect_ranges.types import Hardware, HardwareDisk

    (cache / "data-golden.qcow2").write_bytes(b"data-base")
    (cache / "data-vendor.img").write_bytes(b"data-vendor-bytes")
    (cache / "data-golden.json").write_text(
        json_module.dumps(
            {
                "name": "data-golden",
                "file": "data-golden.qcow2",
                "recipe_version": "4",
                "derivation_key": "k" * 64,
                "vendor_file": "data-vendor.img",
                "vendor_sha256": hashlib_module.sha256(
                    b"data-vendor-bytes"
                ).hexdigest(),
                "daemon": {"name": "vsockd", "version": "3.1.0", "sha256": "d" * 64},
                "golden_sha256": hashlib_module.sha256(b"data-base").hexdigest(),
                "created": "2026-10-18T00:00:00Z",
            }
        )
    )
    spec = tiny_spec()
    spec.hosts[0].hardware = Hardware(disks=[HardwareDisk(source="data-golden")])
    out = tmp_path / "disk-bundle"
    render_bundle(spec, out, PlanOptions(image_cache=cache, cid_base=3000))
    # the agreeing chain passes verify-images (failing later, at readiness)
    with pytest.raises(UpError, match=r"\[readiness\]"):
        up(out, options(cache, tmp_path / "ok"), runner=FakeDocker())
    # the base's vendor moves: the data disk's mixed chain refuses
    (cache / "data-vendor.img").write_bytes(b"data-vendor-v2")
    with pytest.raises(UpError, match=r"\[verify-images\].*chain is mixed"):
        up(out, options(cache, tmp_path / "mixed"), runner=FakeDocker())
    (cache / "data-vendor.img").write_bytes(b"data-vendor-bytes")
    # the base itself drifts: digest refusal naming the re-render remedy
    (cache / "data-golden.qcow2").write_bytes(b"data-base-v2")
    with pytest.raises(
        UpError, match=r"\[verify-images\] guest 'web'.*extra-disk base.*does not match"
    ):
        up(out, options(cache, tmp_path / "drift"), runner=FakeDocker())
    # the base goes missing: presence refusal
    (cache / "data-golden.qcow2").unlink()
    with pytest.raises(
        UpError,
        match=r"\[verify-images\] guest 'web'.*extra-disk base.*not in the cache",
    ):
        up(out, options(cache, tmp_path / "gone"), runner=FakeDocker())


def test_vmm_liveness_probes_the_range_service_and_answers_false_safely(
    tmp_path: Path,
) -> None:
    """The driver-side liveness callable: resolves the RANGE service container specifically (capture/probe sidecars share the project label; review round 1 B1), bounds both docker legs, treats paused/pmsuspended as alive (a reversible nap is not a kill), and answers False (never raises) on absence, failure, timeout, or a hostile name. The state table executes the REAL probe script under bash with a stub `virsh` (round 2: a fake that re-implements the case statement would only test itself)."""

    def bash_runner_factory(domstate_line: str, virsh_rc: int = 0) -> Any:
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir(exist_ok=True)
        stub = bin_dir / "virsh"
        stub.write_text(
            f"#!/bin/sh\nprintf '%s\\n' \"{domstate_line}\"\nexit {virsh_rc}\n"
        )
        stub.chmod(0o755)

        def runner(
            argv: list[str], **kwargs: Any
        ) -> "subprocess.CompletedProcess[str]":
            if argv[:2] == ["docker", "ps"]:
                assert "label=com.docker.compose.service=range" in argv
                assert kwargs.get("timeout") == 15
                return subprocess.CompletedProcess(
                    argv, 0, stdout="cid-range\n", stderr=""
                )
            assert argv[:3] == ["docker", "exec", "cid-range"]
            assert kwargs.get("timeout") == 30
            # the real script, real bash, stub virsh; /scratch/ch is absent on
            # the host so the CH leg honestly falls through to not-alive
            completed = subprocess.run(
                ["bash", "-c", argv[-1]],
                env={"PATH": f"{bin_dir}:/usr/bin:/bin"},
                capture_output=True,
                text=True,
            )
            return subprocess.CompletedProcess(argv, completed.returncode)

        return runner

    for state, expected in (
        ("running", True),
        ("paused", True),
        ("pmsuspended", True),
        ("in shutdown", True),
        ("shut off", False),
        ("crashed", False),
    ):
        assert (
            vmm_liveness(bash_runner_factory(state), "ir-proj")("router") is expected
        ), state
    # a virsh connect failure (empty state, nonzero rc) reads not-alive
    assert (
        vmm_liveness(bash_runner_factory("", virsh_rc=1), "ir-proj")("router") is False
    )

    # the exec leg's timeout contract: rc 124 reads not-alive
    def timeout_runner(
        argv: list[str], **kwargs: Any
    ) -> "subprocess.CompletedProcess[str]":
        if argv[:2] == ["docker", "ps"]:
            return subprocess.CompletedProcess(argv, 0, stdout="cid-range\n", stderr="")
        return subprocess.CompletedProcess(argv, 124)

    assert vmm_liveness(timeout_runner, "ir-proj")("router") is False

    # no range-service container (even with sidecars running): not-alive
    def no_range(argv: list[str], **kwargs: Any) -> "subprocess.CompletedProcess[str]":
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    assert vmm_liveness(no_range, "ir-proj")("router") is False

    # docker absent entirely: not-alive, never an exception
    def no_docker(argv: list[str], **kwargs: Any) -> "subprocess.CompletedProcess[str]":
        raise FileNotFoundError("docker")

    assert vmm_liveness(no_docker, "ir-proj")("router") is False

    # a name outside the safe grammar never reaches the probe
    def must_not_run(
        argv: list[str], **kwargs: Any
    ) -> "subprocess.CompletedProcess[str]":
        raise AssertionError("probe ran for a hostile name")

    assert vmm_liveness(must_not_run, "ir-proj")("router; reboot") is False
