"""Domain records, grouped by the command group (namespace) that owns them.

Field sets come from the captured fixtures (P0.1/P0.2) and, for commands whose
output was empty or not capturable, from the producing source code. Only fields
a component may rely on are declared; everything else passes through as extra.
"""
from __future__ import annotations

from typing import Any, ClassVar, Dict, List, Literal, Optional, Tuple, Union

from pydantic import Field

from sudolens.schema import SEVERITY_BRIDGE

from .base import Finding, Record

# --------------------------------------------------------------------------- net


class NetEndpoint(Record):
    process: str
    pid: int
    user: str = ""
    local: str
    identity: str = ""  # start time plus command line: what `network kill process` is approved against


class Socket(NetEndpoint):
    """`net list`: a listening socket."""

    state: str
    protocol: str


class Connection(NetEndpoint):
    """`net established`: an active connection."""

    remote: str


class ProcessInfo(Record):
    """`network show process`."""

    pid: int
    process: str
    identity: str = ""
    open_files: List[Any] = Field(default_factory=list)


class ArpEntry(Record):
    """`network list devices`."""

    ip: str
    mac: str = ""
    interface: str = ""
    status: str = ""


class LanDevice(Record):
    """`network run scan` / `network run camera-sweep`: a host found on the local network."""

    ip: str
    mac: str = ""
    vendor: str = ""
    status: str = ""
    open_ports: List[int] = Field(default_factory=list)
    services: List[str] = Field(default_factory=list)
    http_status: str = ""
    onvif: bool = False
    randomized_mac: bool = False
    verdict: str = ""


class DnsObservation(Record):
    """`network show dns`: one DNS question seen on the wire."""

    domain: str
    query_type: str
    time: str = ""
    client: str = ""
    server: str = ""


class HttpObservation(Record):
    """`network show http`: one HTTP request or TLS handshake seen on the wire."""

    source: str
    destination: str
    host: str = ""


class CaptureEvent(Record):
    """`network capture traffic`: one packet read back from the capture file."""

    summary: str
    time: str = ""
    protocol: str = ""
    source: str = ""
    destination: str = ""
    length: Optional[int] = None


class HostRule(Record):
    """`network list hosts`: one entry of the hosts file."""

    address: str
    hostnames: List[str] = Field(default_factory=list)
    line: int = 0
    managed: bool = False
    comment: str = ""


class ListeningServiceRisk(Finding):
    """`status` → listening_services: a socket rated by exposure."""

    SEVERITY_FIELD: ClassVar[str] = "risk"
    SEVERITY_MAP: ClassVar[Dict[str, str]] = {"high": "high", "review": "medium", "low": "low"}
    TITLE_FIELDS: ClassVar[Tuple[str, ...]] = ("process",)
    ID_FIELDS: ClassVar[Tuple[str, ...]] = ("port",)

    process: str
    pid: int
    port: str
    type: str


# ----------------------------------------------------------------------- startup


class StartupItem(Record):
    """Shared by `system list autoruns/agents/daemons/running/disabled/managed/login-items`."""

    name: str
    label: str
    path: str = ""
    type: str = ""
    status: str = ""
    pid: Optional[int] = None


class StartupRisk(Finding):
    """`system audit autoruns/summary/comprehensive-audit`."""

    SEVERITY_FIELD: ClassVar[str] = "risk"
    SEVERITY_MAP: ClassVar[Dict[str, str]] = {"high": "high", "medium": "medium", "review": "medium", "low": "low"}
    TITLE_FIELDS: ClassVar[Tuple[str, ...]] = ("item",)
    ID_FIELDS: ClassVar[Tuple[str, ...]] = ("item",)

    item: str
    reasons: List[str] = Field(default_factory=list)
    path: str = ""


class CronEntry(Record):
    """`system list cron` (empty on the capture host; shape from source)."""

    entry: str


class LaunchPlist(Record):
    label: str
    path: str
    type: str
    run_at_load: Optional[bool] = None
    keep_alive: Optional[Union[bool, Dict[str, Any]]] = None


class StartupInventory(Record):
    """`system show inventory`: sections of startup-related collections."""

    launch_plists: List[LaunchPlist]
    login_items: List[Dict[str, Any]]
    cron: List[Dict[str, Any]]
    periodic: List[Dict[str, Any]]
    shell_profiles: List[Dict[str, Any]]
    privileged_helpers: List[Dict[str, Any]]
    system_extensions: List[Dict[str, Any]]
    kernel_extensions: List[Dict[str, Any]]
    background_items: List[Dict[str, Any]]


# ----------------------------------------------------------------------- privacy


class PrivacySetting(Record):
    """`list`: a toggleable privacy setting."""

    name: str
    category: str
    description: str = ""
    state: Literal["enabled", "disabled", "unknown"]
    requires_root: bool = False


class LaunchService(Record):
    """`services list`."""

    name: str
    pid: str = ""
    status: str = ""


class Preset(Record):
    """`preset list` (name-keyed; adapter puts the key in `key`)."""

    key: str
    name: str
    description: str = ""
    settings: Dict[str, Any] = Field(default_factory=dict)


class PrivacyStatus(Record):
    """`status`: composite of other domains' state."""

    firewall: Dict[str, Any]
    filevault: Dict[str, Any]
    gatekeeper: Dict[str, Any]
    listening_services: List[ListeningServiceRisk] = Field(default_factory=list)


# ---------------------------------------------------------------------- firewall


class AppRule(Record):
    name: str
    path: str = ""
    status: Literal["ALLOW", "BLOCK"]


class FirewallState(Record):
    """`firewall status`."""

    available: bool = True
    enabled: Optional[bool]
    stealth_mode: Optional[bool] = None
    block_all: Optional[bool] = None
    allows_signed: Optional[bool] = None
    allows_signed_app: Optional[bool] = None
    apps: List[AppRule] = Field(default_factory=list)


# ----------------------------------------------------------- sharing / security


class SharePoint(Record):
    name: str
    path: str
    shared: str = ""
    guest_access: str = ""
    protocols: Dict[str, Dict[str, str]] = Field(default_factory=dict)


class SharingState(Record):
    """`sharing status/list`."""

    sharing_enabled: bool
    services: Dict[str, bool] = Field(default_factory=dict)
    share_points: List[SharePoint] = Field(default_factory=list)


class SecurityState(Record):
    """`security status`: nested setting groups (display, energy, firewall)."""

    display: Dict[str, Any] = Field(default_factory=dict)
    energy: Dict[str, Any] = Field(default_factory=dict)


# --------------------------------------------------------------------------- tcc


class Permission(Record):
    """`permissions list/show`: one TCC database row (sudolens/tcc.py TCCEntry)."""

    service: str
    service_name: str = ""
    client: str
    client_name: str = ""
    auth_status: str = ""
    allowed: bool
    source: str = ""
    last_modified: Optional[str] = None


class TccFinding(Finding):
    """`permissions audit`: an allowed high-risk TCC grant."""

    SEVERITY_FIELD: ClassVar[str] = "risk"
    SEVERITY_MAP: ClassVar[Dict[str, str]] = {"high": "high", "medium": "medium"}
    ID_FIELDS: ClassVar[Tuple[str, ...]] = ("service+client",)
    TITLE_FIELDS: ClassVar[Tuple[str, ...]] = ("reason", "service_name")

    service: str
    client: str


# ------------------------------------------------------------- scan/audit/shell


class HealthCheck(Finding):
    """`scan quick/deep/suspicious`."""

    category: str = ""
    fixable: bool = False


class Signature(Record):
    """`scan signature`."""

    path: str
    valid: bool
    signed: bool
    authority: str = ""


class AppAssessment(Record):
    """`scan verify`: Gatekeeper (spctl) assessment."""

    path: str
    verified: bool
    assessment: str = ""


class RuleFinding(Finding):
    """`audit` (rules engine)."""

    rule_id: str
    category: str = ""
    remediation: str = ""


class ShellFinding(RuleFinding):
    """`shell audit`: same rule shape. The audit's own words (ERROR/WARNING/NOTICE/INFO/SECURITY)
    and the canonical words the CLI emits in JSON (info/low/medium/high/critical) are both accepted;
    the shared bridge keeps this map from drifting from what the CLI writes."""

    SEVERITY_MAP: ClassVar[Dict[str, str]] = dict(SEVERITY_BRIDGE)


class ShellHotspot(Record):
    key: str
    seconds: float
    calls: int


class ShellTimingFinding(Finding):
    SEVERITY_MAP: ClassVar[Dict[str, str]] = ShellFinding.SEVERITY_MAP
    summary: str
    recommended_state: str


class ShellTiming(Record):
    wall_seconds: float
    cpu_seconds: float
    blocked_seconds: float
    exit_code: int
    timed_out: bool
    events: int
    by_command: List[ShellHotspot]
    by_location: List[ShellHotspot]
    findings: List[ShellTimingFinding]
    error: Optional[str] = None


class ITerm2Setting(Record):
    """`terminal status`: one setting, your preference (``state``) vs. iTerm2 (``actual``)."""

    name: str
    label: str
    description: str = ""
    choices: List[str] = Field(default_factory=list)
    default: str
    state: str
    actual: str
    in_sync: Optional[bool] = None
    severity: str = "n/a"
    remedy: Literal["none", "automatic", "manual"] = "none"
    guidance: str = ""


class ProcessMemory(Record):
    id: str
    pid: int
    parent_pid: int
    label: str
    kind: Literal["app", "helper", "daemon", "unknown"]
    rss_bytes: int
    rss_mb: float
    memory_pct: float
    cpu_pct: float


class ApplicationMemory(Record):
    label: str
    processes: int
    rss_mb: float


class LaunchJob(Record):
    label: str
    domain: Literal["user", "system"]
    pid: Optional[int]
    last_exit_status: Optional[int]
    start_interval: Optional[int]
    pidfile: Optional[str]
    pidfile_mtime: Optional[float]
    verdict: Literal["RUNNING", "ONESHOT-OK", "DEAD-PIDFILE", "CRASH-LOOPING", "NOT-RUNNING", "UNKNOWN"]
    source: str
    error: Optional[str]


class DiskVolume(Record):
    mount: str
    filesystem: Optional[str]
    free_bytes: Optional[int]
    total_bytes: Optional[int]
    free_gb: Optional[float]
    total_gb: Optional[float]
    purgeable_bytes: Optional[int]
    available: bool


class DirectoryCandidate(Record):
    path: str
    bytes: int
    depth: int
    status: str


class HealthSample(Record):
    timestamp: str
    swap_mb: Optional[float]
    available_pct: Optional[float]
    source: Literal["history", "live"]
    free_pct: Optional[float] = None
    pressure: Optional[str] = None
    errors: List[Dict[str, str]] = Field(default_factory=list)

    def display_text(self) -> str:
        swap = self.swap_mb if self.swap_mb is not None else "—"
        pct = self.available_pct if self.available_pct is not None else "—"
        text = f"{self.timestamp} · {self.pressure or self.source} · swap {swap} MiB · available {pct}%"
        return " · ".join([text, *(e["message"] for e in self.errors)])


class ResourceSnapshot(Record):
    pressure: Literal["normal", "warning", "high", "unknown"]
    available_pct: Optional[float]
    physical_bytes: Optional[int]
    swap_used_mb: Optional[float] = None
    swap_total_mb: Optional[float] = None
    page_size: Optional[int] = None
    compressed_pages: Optional[int] = None
    compressed_bytes: Optional[int] = None
    available_bytes: Optional[int] = None
    cores: Optional[int]
    load: Optional[Tuple[float, float, float]]
    cpu_speed_limit_pct: Optional[int]


class HealthObservation(Record):
    timestamp: str
    status: Literal["healthy", "warning", "critical", "unavailable"]
    sources: Dict[str, str]
    findings: List[Finding]


class MemoryReport(HealthObservation, ResourceSnapshot):
    top_processes: List[ProcessMemory] = Field(default_factory=list)
    top_cpu: List[ProcessMemory] = Field(default_factory=list)
    applications: List[ApplicationMemory] = Field(default_factory=list)
    history: List[HealthSample]


class DiskReport(HealthObservation):
    volume: DiskVolume
    candidates: List[DirectoryCandidate]


class SystemHealthSummary(HealthObservation):
    memory: ResourceSnapshot
    disk: DiskVolume
    job_totals: Dict[str, int]



# ------------------------------------------------------------------ fswatch etc.


class FileEvent(Record):
    """`forensics fswatch recent`: a file event.

    Without ``--trace`` the rows come from modification times (``call`` is
    ``modified`` and ``process`` is empty). With ``--trace`` they come from
    ``fs_usage`` and name the calling process.
    """

    timestamp: str
    call: str = ""
    process: str = ""
    path: str = ""


class FilePath(Record):
    """`forensics fswatch new`: a path (scalar list wrapped by the adapter)."""

    path: str


class FileChange(Finding):
    """A changed file: `fswatch audit` findings and `fswatch diff` rows.

    ``audit`` rows carry ``directory``, ``age_days`` and a ``warning``. ``diff``
    rows are one changed line each: ``change`` is ``added`` or ``removed``,
    ``line`` the line number in the changed file, ``text`` the line itself.
    """

    TITLE_FIELDS: ClassVar[Tuple[str, ...]] = ("path",)
    ID_FIELDS: ClassVar[Tuple[str, ...]] = ("path+line", "path")
    SEVERITY_MAP: ClassVar[Dict[str, str]] = {
        "info": "info", "low": "low", "medium": "medium", "high": "high", "critical": "critical",
    }

    path: str
    severity: str = "info"
    directory: str = ""
    warning: str = ""
    age_days: Optional[float] = None
    change: str = ""
    line: Optional[int] = None
    text: str = ""


# ------------------------------------------------------------------- forensics


class AppleDoubleFile(Record):
    """`forensics scan`: an AppleDouble (``._*``) sidecar and the data file it describes."""

    path: str
    valid: bool = False
    size: Optional[int] = None
    mtime: Optional[str] = None
    xattr_names: List[str] = Field(default_factory=list)
    parsed_xattrs: Dict[str, Any] = Field(default_factory=dict)
    data_file_exists: bool = False
    data_file_size: Optional[int] = None
    data_file_mtime: Optional[str] = None


class FileInspection(Record):
    """`forensics inspect`: one file, its AppleDouble sidecar (if any), native
    extended attributes and embedded media metadata."""

    path: str
    exists: bool = True
    kind: Literal["appledouble", "file", "missing"] = "file"
    size: Optional[int] = None
    valid: Optional[bool] = None
    xattr_names: List[str] = Field(default_factory=list)
    parsed_xattrs: Dict[str, Any] = Field(default_factory=dict)
    native_xattrs: List[str] = Field(default_factory=list)
    paired_data_file: Optional[str] = None
    appledouble_sidecar: Optional[Dict[str, Any]] = None
    exiftool_available: bool = False
    exif_metadata: Dict[str, Any] = Field(default_factory=dict)


class SpotlightStore(Record):
    """`forensics spotlight`: Spotlight and FSEvents configuration on a volume."""

    volume_path: str
    spotlight_configured: bool = False
    creation_version: Optional[str] = None
    creation_date: Optional[str] = None
    modification_version: Optional[str] = None
    modification_date: Optional[str] = None
    volume_uuid: Optional[str] = None
    store_uuids: List[str] = Field(default_factory=list)
    fsevents_uuid: Optional[str] = None
    spotlight_error: Optional[str] = None


class HostCorrelation(Record):
    """`forensics correlate`: how strongly a volume's evidence matches this Mac."""

    volume: str
    score: str
    matches: List[str] = Field(default_factory=list)
    evidence: Dict[str, Any] = Field(default_factory=dict)


class CleanupCandidate(Record):
    """One artifact `forensics clean` would act on (the dry-run preview row).

    ``kind`` is the artifact type. ``action`` is what an apply would do:
    ``trash`` moves it to the Trash, ``delete`` removes it permanently,
    ``strip-xattr`` removes the listed extended attributes (not recoverable
    from the Trash).
    """

    path: str
    kind: Literal["appledouble", "ds-store", "spotlight", "xattr", "quarantine"]
    reason: str = ""
    size_bytes: int = 0
    age_days: Optional[float] = None
    action: Literal["trash", "delete", "strip-xattr"] = "trash"
    xattr_names: List[str] = Field(default_factory=list)
    reversible: bool = True


class CleanupOutcome(Record):
    """What happened to one candidate when `forensics clean --apply` ran."""

    path: str
    kind: str
    status: Literal["trashed", "deleted", "stripped", "skipped", "failed"]
    destination: Optional[str] = None
    message: str = ""
    ledger_written: bool = True


class CleanupResult(Record):
    """`forensics clean`: the plan (always) and the outcomes (when applied)."""

    target: str
    dry_run: bool = True
    types: List[str] = Field(default_factory=list)
    older_than_days: Optional[int] = None
    disposal: Literal["trash", "permanent"] = "trash"
    count: int = 0
    total_bytes: int = 0
    candidates: List[CleanupCandidate] = Field(default_factory=list)
    outcomes: List[CleanupOutcome] = Field(default_factory=list)
    failed: int = 0
    refused: Optional[str] = None
    message: str = ""
    plan: Optional[str] = None
    ledger_errors: int = 0


class TrafficRow(Record):
    """`network list bandwidth` / `network show traffic`: bytes per process (nettop)."""

    process: str
    pid: Optional[int] = None
    bytes_in: int = 0
    bytes_out: int = 0
    total: int = 0


# ---------------------------------------------------------------- snapshot/deps


class Snapshot(Record):
    name: str
    timestamp: str
    path: str = ""
    hostname: str = ""


class SettingChange(Record):
    """`snapshot diff` row."""

    setting: str
    section: str = ""
    snapshot_value: Any = None
    current_value: Any = None
    status: str


class Dependency(Record):
    """`deps status` (name-keyed; adapter puts the key in `name`) and `doctor` dependencies."""

    name: str
    status: str
    required: bool = False
    description: str = ""


class DoctorCheck(Record):
    """One row of `tools check environment` environment_checks / path_checks."""

    name: str
    status: str
    title: str = ""
    detail: str = ""
    domain: str = ""
    fixable: bool = False
    fix_cmd: str = ""


class DoctorReport(Record):
    """`tools check environment --json`: dependencies, environment and PATH checks, latest scan."""

    ok: bool
    sections: List[str] = Field(default_factory=list)
    dependencies: List[Dependency] = Field(default_factory=list)
    missing_required: List[str] = Field(default_factory=list)
    missing_optional: List[str] = Field(default_factory=list)
    environment_checks: List[DoctorCheck] = Field(default_factory=list)
    path_checks: List[DoctorCheck] = Field(default_factory=list)
    scan: Optional[Dict[str, Any]] = None


class ConfigSections(Record):
    """`config list`: section -> key -> value."""


# -------------------------------------------------------- workflows/chains/ai


class WorkflowDef(Record):
    """`tools list workflows`: a built-in plan or a saved, executable workflow."""

    id: str
    title: str
    description: str = ""
    steps: int = 0
    kind: str = ""
    executable: bool = False


class PlannedStep(Record):
    """`tools show workflow/run` step. Built-in steps are plan-only; saved steps carry the sudolens argv."""

    id: str
    title: str = ""
    order: Optional[int] = None
    status: str = ""
    argv: Optional[List[str]] = None
    risk: str = ""
    needs_approval: bool = False
    will_execute: bool = False
    exit_code: Optional[int] = None
    output: str = ""


class ActionOutcome(Record):
    """`tools fix --apply` result row (preview or real)."""

    action_id: str
    finding_id: str = ""
    status: str
    dry_run: bool = True
    message: str = ""


class ApprovalToken(Record):
    """`tools fix --approve ACTION`: a short-lived token bound to one action (control and target)."""

    action_id: str
    control_id: str = ""
    target: str = ""
    token: str
    expires_at_iso: str = ""
    risk: str = ""


class AIEvent(Record):
    """One JSON line of `tools watch ai`."""

    event: str
    iteration: int = 0
    module: str = ""
    ok: bool = True
    text: str = ""
    at: str = ""


class AIResponse(Record):
    """`ai ask` / `explain` / `suggest` / `analyze` / `compare` with --json: the model's answer."""

    response: str


class Provider(Record):
    """`ai providers` (never carries key values; only `key_source`)."""

    id: str
    name: str
    model: str = ""
    configured: bool = False
    key_source: Optional[Literal["config", "env"]] = None
    default: bool = False
    type: str = ""
    available: Optional[bool] = None
    detail: str = ""


class DeviceList(Record):
    """`ai devices`: local inference devices."""

    openvino_available: bool
    devices: List[str] = Field(default_factory=list)


class Facts(Record):
    """`interrogate` facts bundle (composite; sections reached by projection)."""


class RemediationPlan(Record):
    """`tools fix --plan` artifact: conservative actions with a safety level each."""

    actions: List[Dict[str, Any]] = Field(default_factory=list)
    created_at: str = ""
    source: str = ""
    skipped_findings: List[Dict[str, Any]] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


# ------------------------------------------------------------- cross-cutting


class Line(Record):
    """One line of streamed or text output (`Stream[Line]`)."""

    text: str


# ------------------------------------------------------------------- identity
#
# Read-only access review. No record carries key material, password hashes or
# keychain secrets: SSH keys are fingerprints plus type and size, keychains are
# file metadata, and comments and command options are reduced to presence/names.


class LocalUser(Record):
    """`identity users list/show`: one local directory account (dscl)."""

    name: str
    uid: int
    gid: Optional[int] = None
    real_name: str = ""
    home: str = ""
    shell: str = ""
    admin: bool = False
    hidden: bool = False
    system: bool = False
    current: bool = False
    interactive_shell: bool = False
    secure_token: Optional[bool] = None
    groups: List[str] = Field(default_factory=list)


class LocalGroup(Record):
    """`identity groups list/show`: one local group."""

    name: str
    gid: int
    real_name: str = ""
    members: List[str] = Field(default_factory=list)
    member_count: int = 0
    admin_equivalent: bool = False
    system: bool = False


class GroupMembership(Record):
    """`identity groups members`: one member of a group and how it belongs."""

    group: str
    member: str
    kind: Literal["user", "group"] = "user"
    via: Literal["direct", "nested"] = "direct"


class SudoRule(Record):
    """`identity sudo audit`: one sudoers grant (a user specification), without secrets."""

    source: str
    line: int
    subject: str
    subject_kind: Literal["user", "group", "alias", "netgroup", "uid"] = "user"
    hosts: str = "ALL"
    runas: str = ""
    nopasswd: bool = False
    setenv: bool = False
    all_commands: bool = False
    commands: List[str] = Field(default_factory=list)


class PathPermission(Record):
    """`identity permissions show`: ownership, mode and ACL of one sensitive path."""

    path: str
    label: str = ""
    scope: Literal["system", "user", "home"] = "system"
    present: bool = False
    kind: Literal["file", "dir", "symlink", "other", "missing", "unavailable"] = "missing"
    status: Literal["ok", "finding", "missing", "unavailable"] = "missing"
    severity: Optional[Literal["critical", "high", "medium", "low", "info"]] = None
    owner: str = ""
    group: str = ""
    mode: str = ""
    expected_mode: Optional[str] = None
    world_writable: bool = False
    group_writable: bool = False
    acl: List[str] = Field(default_factory=list)
    acl_checked: bool = False
    issues: List[str] = Field(default_factory=list)
    fix: str = ""


class SshKey(Record):
    """`identity ssh keys/authorized`: one SSH key as a fingerprint. Never the key itself."""

    path: str
    kind: Literal["private", "public", "authorized"]
    key_type: str = ""
    bits: Optional[int] = None
    fingerprint: Optional[str] = None
    comment: str = ""  # "[redacted]" when the key has one; the text is never shown
    encrypted: Optional[bool] = None
    mode: str = ""
    line: Optional[int] = None
    options: List[str] = Field(default_factory=list)  # option names only (command, from, ...), never values
    restricted: bool = False


class CredentialMetadata(Record):
    """`identity keychain list`: a keychain file or plaintext credential file, as metadata only."""

    path: str
    kind: Literal["keychain", "credential-file"]
    name: str = ""
    domain: str = ""
    default: bool = False
    in_search_list: bool = False
    exists: bool = False
    size: Optional[int] = None
    modified: Optional[str] = None
    mode: str = ""
    lock_on_sleep: Optional[bool] = None
    lock_timeout_seconds: Optional[int] = None
    info_available: Optional[bool] = None
    holds_token: Optional[bool] = None  # credential files: has a token-looking entry (never shown)


class IdentityFinding(Finding):
    """`identity ... audit`: a canonical finding (FindingV2 shape) from an access review."""

    category: str = ""
    check_id: str = ""
    description: str = ""
    recommendation: str = ""


class KeychainFinding(IdentityFinding):
    """`identity keychain audit`."""


class LoginSession(Record):
    """`identity sessions list`: a login or remote-access session."""

    user: str = ""
    kind: Literal["console", "terminal", "ssh", "screen-sharing", "remote-management"]
    tty: str = ""
    host: str = ""
    started: str = ""
    ended: str = ""
    active: bool = False
    remote: bool = False


class Unverified(Record):
    """Explicit contract debt: an action whose output shape is not yet characterized.

    Accepts any record. The coverage report lists every command that emits it,
    so unknown shapes are visible instead of silently untyped.
    """


RECORDS: Dict[str, type] = {
    name: obj for name, obj in list(globals().items())
    if isinstance(obj, type) and issubclass(obj, Record) and obj.__module__ == __name__
}
