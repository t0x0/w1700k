# SPDX-License-Identifier: MIT
"""Main Textual TUI application for W1700K SDR management."""
from __future__ import annotations

from pathlib import Path
import sys
import time
from typing import Iterable

from rich.text import Text
from textual import events
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Grid, Horizontal, Vertical, VerticalScroll
from textual.timer import Timer
from textual.widgets import (
    Button,
    Checkbox,
    Footer,
    Header,
    Input,
    Label,
    OptionList,
    Select,
    SelectionList,
    Static,
    TabbedContent,
    TabPane,
)
from textual.widgets.selection_list import Selection

from .catalog import BudgetReport, CatalogAdapter, PackageInfo, ROOT, SelectionResult, format_bytes
from .commands import (
    CommandSpec,
    DEFAULT_DEVICE_IP,
    DEFAULT_FLASH_BUNDLE,
    DEFAULT_HOST_IP,
    DEFAULT_OTA_HOST,
    DEFAULT_SCRATCH,
    build_command,
    default_serial_placeholder,
    default_ssh_key_path,
    default_stock_transport,
    discover_serial_ports,
    inspect_flash_ota_gates,
    inspect_ota_safety_gates,
    normalize_serial_port_name,
    ota_command,
    ota_flash_command,
    ota_verify_command,
    serial_command,
    validate_optional_int,
)
from .runner import AsyncCommandRunner, RunnerOverride, RunResult
from .widgets import (
    BudgetBar,
    ClipboardInput,
    ConfirmCommandModal,
    CopyableLog,
    FlagCheckbox,
    HelpModal,
    PackageSelectionList,
    SafetyGateList,
    StatusBanner,
    format_package_header,
    format_package_row,
)

TAB_IDS = {
    'packages': 'tab-packages',
    'build': 'tab-build',
    'ota': 'tab-ota',
    'serial': 'tab-serial',
}

BUILD_TARGET_OPTIONS = (
    ('all — All images & services', 'all'),
    ('sdr rootfs images — Unit + Rootfs', 'sdr rootfs images'),
    ('images — FIT + Rootfs + Loader', 'images'),
    ('rootfs — Rootfs SquashFS only', 'rootfs'),
    ('firmware — MT7996 firmware', 'firmware'),
    ('linux — Kernel & Device Tree', 'linux'),
    ('loader — U-Boot bootloader', 'loader'),
    ('sdr — Kernel module & unit daemons', 'sdr'),
    ('host — Host IQ tools only', 'host'),
    ('check — Full test suite', 'check'),
    ('clean — Clean build outputs', 'clean'),
    ('distclean — Clean all + downloads', 'distclean'),
)

OTA_BUTTON_ACTION_MAP = {
    'btn-ota-flash': 'flash',
    'btn-ota-pack': 'pack',
    'btn-ota-push': 'push',
    'btn-ota-all': 'all',
    'btn-ota-verify': 'verify',
    'btn-ota-confirm': 'confirm',
}


class W1700KTuiApp(App[None]):
    """Interactive Textual TUI for W1700K package selection, builds, OTA deploys & serial flashing."""

    TITLE = 'W1700K SDR Manager'
    SUB_TITLE = 'Packages • Build • OTA Deploy • Serial Flash'

    BINDINGS = [
        ('1', 'switch_tab("tab-packages")', 'Pkg'),
        ('2', 'switch_tab("tab-build")', 'Build'),
        ('3', 'switch_tab("tab-ota")', 'OTA'),
        ('4', 'switch_tab("tab-serial")', 'Serial'),
        ('r', 'refresh_state', 'Sync'),
        ('?', 'show_help', 'Help'),
        ('q', 'quit', 'Quit'),
        Binding('/', 'focus_pkg_filter', 'Filter', show=False),
        Binding('y', 'copy_active_log', 'Copy Log', show=False),
        Binding('escape', 'handle_escape', 'Back', show=False),
        Binding('space', 'select_list_option', 'Select', show=False, priority=True),
    ]

    DEFAULT_CSS = """
    Screen {
        background: $background;
        overflow-y: hidden;
        overflow-x: hidden;
    }
    TabbedContent {
        height: 1fr;
    }
    TabbedContent > ContentSwitcher {
        height: 1fr;
    }
    TabPane {
        height: 1fr;
        padding: 0 1;
        overflow-y: hidden;
        overflow-x: hidden;
    }
    .pkg-toolbar {
        height: 1;
        width: 100%;
        align: left middle;
        margin-bottom: 0;
    }
    .pkg-toolbar Button {
        min-width: 0;
        width: auto;
        margin-left: 1;
    }
    .pkg-filter-row {
        height: 1;
        width: 100%;
        align: left middle;
        margin: 0;
        display: none;
    }
    .pkg-list-header {
        height: 1;
        padding: 0 2;
        color: $text-muted;
        text-style: bold;
        background: $boost;
    }
    #pkg-detail {
        height: 3;
        padding: 0 1;
        background: $boost;
        color: $text;
        margin: 0;
    }
    .pkg-feedback-bar {
        height: 1;
        padding: 0 1;
        color: $text-muted;
        background: $surface;
        margin: 0;
    }
    .tab-controls {
        height: auto;
        max-height: 60%;
        width: 100%;
        overflow-x: hidden;
        margin-bottom: 0;
    }
    #ota-controls {
        max-height: 56%;
    }
    #ota-controls BudgetBar {
        border: none;
        border-left: thick $primary;
        padding: 0 1;
    }
    #ota-controls BudgetBar.budget-ok {
        border: none;
        border-left: thick $success;
    }
    #ota-controls BudgetBar.budget-warn {
        border: none;
        border-left: thick $warning;
    }
    #ota-controls BudgetBar.budget-fail {
        border: none;
        border-left: thick $error;
    }
    #ota-controls SafetyGateList {
        border: none;
        border-left: thick $primary;
        padding: 0 1;
    }
    .pinned-actions {
        height: auto;
        width: 100%;
        margin: 0;
    }
    .tab-output {
        height: 1fr;
        min-height: 5;
        width: 100%;
    }
    .log-header-bar {
        height: 1;
        width: 100%;
        align: left middle;
        margin: 0;
    }
    .log-tool-btn {
        min-width: 0;
        width: auto;
        margin-left: 1;
    }
    .form-grid-2 {
        layout: grid;
        grid-size: 2;
        grid-rows: auto;
        grid-gutter: 0 1;
        height: auto;
        width: 100%;
        margin-bottom: 0;
    }
    .form-grid-3 {
        layout: grid;
        grid-size: 3;
        grid-rows: auto;
        grid-gutter: 0 1;
        height: auto;
        width: 100%;
        margin-bottom: 0;
    }
    Screen.compact .form-grid-3 {
        grid-size: 2;
    }
    Screen.narrow .form-grid-2,
    Screen.narrow .form-grid-3 {
        grid-size: 1;
    }
    .field-pair {
        height: 1;
        width: 1fr;
        align: left middle;
    }
    .field-label {
        width: auto;
        height: 1;
        padding: 0 1 0 0;
        color: $text-muted;
    }
    .field-input {
        width: 1fr;
        height: 1;
    }
    .field-select {
        width: 1fr;
        height: 1;
    }
    Select > SelectOverlay {
        border: solid $accent;
        background: $panel;
        max-height: 10;
    }
    .field-required-missing {
        background: $warning 25%;
        border-left: thick $warning;
        text-style: bold;
    }
    .field-inline-btn {
        min-width: 0;
        width: auto;
        margin-left: 1;
    }
    .flag-grid {
        layout: grid;
        grid-size: 3;
        grid-rows: auto;
        grid-gutter: 0 1;
        height: auto;
        width: 100%;
        margin-top: 0;
        margin-bottom: 0;
    }
    Screen.compact .flag-grid {
        grid-size: 2;
    }
    Screen.narrow .flag-grid {
        grid-size: 1;
    }
    .inline-hint {
        height: auto;
        width: 100%;
        padding: 0 1;
        color: $text-muted;
    }
    .prune-warn {
        height: auto;
        width: 100%;
        padding: 0 1;
        color: $warning;
        background: $warning 15%;
        text-style: bold;
        display: none;
    }
    .cmd-preview {
        height: auto;
        width: 100%;
        border-left: thick $accent;
        background: $boost;
        padding: 0 1;
        margin: 0;
    }
    .feedback-inline {
        height: 1;
        width: 100%;
        padding: 0 1;
        color: $text-muted;
        background: $surface;
        margin: 0;
    }
    .action-bar {
        height: 1;
        width: 100%;
        align: left middle;
        margin: 0;
    }
    .action-bar Button {
        min-width: 0;
        width: auto;
        margin-right: 1;
    }
    """

    def __init__(
        self,
        *,
        root: Path = ROOT,
        catalog: CatalogAdapter | None = None,
        initial_tab: str = 'packages',
        initial_profile: str | None = None,
        initial_packages: Iterable[str] | None = None,
        initial_with_tx: bool = False,
        initial_build_mode: str = 'full',
        initial_ota_method: str = 'flash',
        initial_ota_host: str = DEFAULT_OTA_HOST,
        initial_scratch: Path | None = None,
        initial_ssh_key: Path | None = None,
        initial_uart: str = 'auto',
        runner_override: RunnerOverride | None = None,
        supports_pkg_flags_override: bool | None = None,
        serial_ports_override: list[tuple[str, str, bool]] | None = None,
    ) -> None:
        super().__init__()
        self.root = Path(root)
        self.catalog = catalog if catalog is not None else CatalogAdapter(root=self.root)
        self.initial_tab = TAB_IDS.get(initial_tab, initial_tab if initial_tab.startswith('tab-') else 'tab-packages')
        self.initial_build_mode = initial_build_mode if initial_build_mode in ('full', 'host', 'unit') else 'full'
        self.initial_ota_method = initial_ota_method if initial_ota_method in ('flash', 'sandbox') else 'flash'
        self.initial_ota_host = initial_ota_host or DEFAULT_OTA_HOST
        self.initial_scratch = Path(initial_scratch) if initial_scratch is not None else DEFAULT_SCRATCH
        self.initial_ssh_key = Path(initial_ssh_key) if initial_ssh_key is not None else default_ssh_key_path(self.root)
        self.initial_uart = initial_uart or 'auto'
        self._supports_pkg_flags_override = supports_pkg_flags_override
        self._serial_ports_override = serial_ports_override

        requested_profile = initial_profile or ('full' if initial_with_tx else 'default')
        invalid_profile_warn: str | None = None
        if initial_packages:
            self.active_profile = 'custom'
            seed = list(initial_packages)
        else:
            prof = self.catalog.get_profile(requested_profile)
            if prof is not None:
                self.active_profile = prof.id
                seed = list(prof.packages)
            else:
                self.active_profile = 'custom'
                seed = self.catalog.default_selection()
                if initial_profile:
                    invalid_profile_warn = (
                        f'Unknown profile "{initial_profile}" ignored; using custom selection.'
                    )
        if initial_with_tx and 'tx' not in seed:
            seed.append('tx')

        self.selection_result: SelectionResult = self.catalog.resolve_selection(seed)
        self.selected_ids: set[str] = set(self.selection_result.resolved_ids)
        # Re-match active_profile against resolved package set (e.g. --profile default --with-tx
        # adds 'tx', which no longer equals 'default', so it must become 'custom' or a matching profile).
        if self.active_profile != 'custom':
            prof_res = self.catalog.resolve_selection(profile=self.active_profile)
            if set(prof_res.resolved_ids) != self.selected_ids:
                matched = 'custom'
                for candidate in self.catalog.list_profiles():
                    if set(self.catalog.resolve_selection(profile=candidate.id).resolved_ids) == self.selected_ids:
                        matched = candidate.id
                        break
                self.active_profile = matched
        self.budget_report: BudgetReport = self.catalog.estimate_squashfs_budget(self.selection_result.resolved_ids)
        self._feedback_message: str = (
            invalid_profile_warn
            or (
                f'Catalog: {self.catalog.source} ({len(self.catalog.list_packages())} pkgs) · '
                'Space: toggle · /: filter · ?: help'
            )
        )
        self._build_runner = AsyncCommandRunner(runner_override=runner_override)
        self._ota_runner = AsyncCommandRunner(runner_override=runner_override)
        self._serial_runner = AsyncCommandRunner(runner_override=runner_override)
        self._discovered_ports: list[tuple[str, str, bool]] = []
        self._last_active_tab: str = self.initial_tab
        self._pkg_filter: str = ''
        self._pkg_row_width: int = 120
        self._visible_pkg_ids: list[str] = []
        self._prune_user_overridden: bool = False
        self._ota_preview_action: str = 'flash' if self.initial_ota_method == 'flash' else 'pack'
        self._channel_timers: dict[str, Timer] = {}

    @property
    def supports_pkg_flags(self) -> bool:
        if self._supports_pkg_flags_override is not None:
            return self._supports_pkg_flags_override
        return self.catalog.has_pkg_manager

    def _unselected_optional_rx(self) -> list[str]:
        return [
            p.id
            for p in self.catalog.list_packages()
            if not p.required and not p.is_tx and p.id not in self.selected_ids
        ]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)

        profile_options = [(f'{p.id} — {p.name}', p.id) for p in self.catalog.list_profiles()]
        profile_options.append(('custom — Manual selection', 'custom'))
        initial_profile_val = (
            self.active_profile if any(v == self.active_profile for _, v in profile_options) else 'custom'
        )
        initial_tx = self.catalog.selection_includes_tx(self.selected_ids)
        initial_prune = bool(self._unselected_optional_rx())

        with TabbedContent(initial=self.initial_tab, id='main-tabs'):
            # 1. PACKAGES TAB
            with TabPane('1. Packages', id='tab-packages'):
                with Horizontal(classes='pkg-toolbar'):
                    yield Label('Profile:', classes='field-label')
                    yield Select(
                        profile_options,
                        value=initial_profile_val,
                        allow_blank=False,
                        type_to_search=False,
                        compact=True,
                        id='pkg-profile-select',
                        classes='field-select',
                    )
                    yield Button('Toggle', variant='primary', compact=True, id='btn-pkg-toggle')
                    yield Button('Reset', variant='default', compact=True, id='btn-pkg-reset')
                    yield Button('Next: Build →', variant='success', compact=True, id='btn-pkg-next-build')
                with Horizontal(id='pkg-filter-row', classes='pkg-filter-row'):
                    yield Label('Filter (/):', classes='field-label')
                    yield ClipboardInput(
                        value='',
                        placeholder='Filter by ID, name, or category (Esc clears)…',
                        compact=True,
                        id='pkg-filter',
                        classes='field-input',
                    )
                yield BudgetBar(id='pkg-budget-bar')
                yield Static(format_package_header(self._pkg_row_width), id='pkg-list-header', classes='pkg-list-header')
                yield PackageSelectionList(id='pkg-list')
                yield Static('', id='pkg-detail')
                yield Static(self._feedback_message, id='pkg-feedback', classes='pkg-feedback-bar')

            # 2. BUILD TAB
            with TabPane('2. Build', id='tab-build'):
                with VerticalScroll(id='build-controls', classes='tab-controls'):
                    with Grid(classes='form-grid-2'):
                        with Horizontal(classes='field-pair'):
                            yield Label('Mode:', classes='field-label')
                            yield Select(
                                [
                                    ('Standard Build (build.py)', 'full'),
                                    ('Host Tools & Decoders (build.py)', 'host'),
                                    ('Dev Sandbox Fast Cross-Build (Linux/zig)', 'unit'),
                                ],
                                value=self.initial_build_mode,
                                allow_blank=False,
                                type_to_search=False,
                                compact=True,
                                id='build-mode-select',
                                classes='field-select',
                            )
                        with Horizontal(id='build-target-field', classes='field-pair'):
                            yield Label('Target:', classes='field-label')
                            yield Select(
                                list(BUILD_TARGET_OPTIONS),
                                value='all',
                                allow_blank=False,
                                type_to_search=False,
                                compact=True,
                                id='build-target-select',
                                classes='field-select',
                            )
                    yield Static('', id='build-mode-note', classes='inline-hint')
                    with Grid(id='build-advanced-row', classes='form-grid-2'):
                        with Horizontal(id='build-container-field', classes='field-pair'):
                            yield Label('Runtime:', classes='field-label')
                            yield Select(
                                [
                                    ('Auto (native / container)', 'auto'),
                                    ('Docker / Podman (--docker)', 'docker'),
                                    ('Native Linux (--native)', 'native'),
                                ],
                                value='auto',
                                allow_blank=False,
                                type_to_search=False,
                                compact=True,
                                id='build-container-select',
                                classes='field-select',
                            )
                        with Horizontal(id='build-jobs-field', classes='field-pair'):
                            yield Label('Jobs (--jobs):', classes='field-label')
                            yield ClipboardInput(
                                value='',
                                placeholder='auto',
                                compact=True,
                                id='build-jobs',
                                classes='field-input',
                            )
                    with Grid(id='build-flags', classes='flag-grid'):
                        yield FlagCheckbox('Include TX (--with-tx)', value=initial_tx, id='build-with-tx')
                        yield FlagCheckbox('Clean first (clean)', value=False, id='build-clean')
                        yield FlagCheckbox('Preview only (dry-run)', value=False, id='build-dry-run')
                    yield Static('', id='build-pkg-summary', classes='feedback-inline')
                    yield Static('', id='build-cmd-preview', classes='cmd-preview')
                with Horizontal(id='build-actions', classes='action-bar'):
                    yield Button('Run Build', variant='success', compact=True, id='btn-build-run')
                    yield Button('Cancel', variant='error', compact=True, id='btn-build-cancel', disabled=True)
                    yield Button('Next: OTA Deploy →', variant='primary', compact=True, id='btn-build-next-ota')
                with Vertical(id='build-output', classes='tab-output'):
                    with Horizontal(classes='log-header-bar'):
                        yield StatusBanner('Ready — configure options and press Run Build.', id='build-banner')
                        yield Button('Copy Log', variant='default', compact=True, id='btn-build-copy-log', classes='log-tool-btn')
                        yield Button('Clear', variant='default', compact=True, id='btn-build-clear-log', classes='log-tool-btn')
                    yield CopyableLog(id='build-log')

            # 3. OTA DEPLOY TAB
            with TabPane('3. OTA Deploy', id='tab-ota'):
                with VerticalScroll(id='ota-controls', classes='tab-controls'):
                    with Grid(classes='form-grid-2'):
                        with Horizontal(classes='field-pair'):
                            yield Label('Method:', classes='field-label')
                            yield Select(
                                [
                                    ('Standard SSH OTA (init/flash.py --rootfs --ssh)', 'flash'),
                                    ('Dev Sandbox Repack (sandbox_deploy.py)', 'sandbox'),
                                ],
                                value=self.initial_ota_method,
                                allow_blank=False,
                                type_to_search=False,
                                compact=True,
                                id='ota-method-select',
                                classes='field-select',
                            )
                        with Horizontal(classes='field-pair'):
                            yield Label('Host:', classes='field-label')
                            yield ClipboardInput(
                                value=self.initial_ota_host,
                                compact=True,
                                id='ota-host',
                                classes='field-input',
                            )
                    with Grid(id='ota-flash-row', classes='form-grid-3'):
                        with Horizontal(id='ota-flash-action-field', classes='field-pair'):
                            yield Label('Action:', classes='field-label')
                            yield Select(
                                [
                                    ('Flash Rootfs via SSH (--rootfs --ssh)', 'rootfs'),
                                    ('Flash Bundle via SSH (--bundle)', 'bundle'),
                                    ('Flash Loader + Rootfs (--ssh)', 'joint'),
                                ],
                                value='rootfs',
                                allow_blank=False,
                                type_to_search=False,
                                compact=True,
                                id='ota-flash-action-select',
                                classes='field-select',
                            )
                        with Horizontal(id='ota-unit-field', classes='field-pair'):
                            yield Label('Unit:', classes='field-label')
                            yield ClipboardInput(
                                value='',
                                placeholder='optional (--unit)',
                                compact=True,
                                id='ota-unit',
                                classes='field-input',
                            )
                        with Horizontal(id='ota-auth-key-field', classes='field-pair'):
                            yield Label('Auth Key:', classes='field-label')
                            yield ClipboardInput(
                                value='',
                                placeholder='optional (.pub)',
                                compact=True,
                                id='ota-auth-key',
                                classes='field-input',
                            )
                    with Horizontal(id='ota-flash-bundle-row', classes='field-pair'):
                        yield Label('Bundle:', classes='field-label')
                        yield ClipboardInput(
                            value=DEFAULT_FLASH_BUNDLE,
                            placeholder=DEFAULT_FLASH_BUNDLE,
                            compact=True,
                            id='ota-bundle',
                            classes='field-input',
                        )
                    with Grid(id='ota-sandbox-row', classes='form-grid-2'):
                        with Horizontal(id='ota-key-field', classes='field-pair'):
                            yield Label('SSH Key:', classes='field-label')
                            yield ClipboardInput(
                                value=str(self.initial_ssh_key),
                                compact=True,
                                id='ota-key',
                                classes='field-input',
                            )
                        with Horizontal(id='ota-scratch-field', classes='field-pair'):
                            yield Label('Scratch:', classes='field-label')
                            yield ClipboardInput(
                                value=str(self.initial_scratch),
                                compact=True,
                                id='ota-scratch',
                                classes='field-input',
                            )
                    yield Static('', id='ota-platform-hint', classes='prune-warn')
                    yield Static('', id='ota-preflight-hint', classes='inline-hint')
                    with Grid(id='ota-flags', classes='flag-grid'):
                        yield FlagCheckbox('No rollback (--no-rollback)', value=False, id='ota-no-rollback')
                        yield FlagCheckbox('Prune (--prune-unselected)', value=initial_prune, id='ota-prune')
                        yield FlagCheckbox('Safe stage (--no-reboot)', value=True, id='ota-no-reboot')
                        yield FlagCheckbox('Include TX (--with-tx)', value=initial_tx, id='ota-with-tx')
                        yield FlagCheckbox('Preview only (dry-run)', value=False, id='ota-dry-run')
                    yield Static('', id='ota-prune-warn', classes='prune-warn')
                    yield Static('', id='ota-cmd-preview', classes='cmd-preview')
                    yield SafetyGateList(id='ota-gates')
                    yield BudgetBar(id='ota-budget-bar')
                with Vertical(id='ota-actions', classes='pinned-actions'):
                    with Horizontal(classes='action-bar'):
                        yield Button('Flash OTA via SSH', variant='warning', compact=True, id='btn-ota-flash')
                        yield Button('Pack SquashFS', variant='primary', compact=True, id='btn-ota-pack')
                        yield Button('Push OTA', variant='warning', compact=True, id='btn-ota-push')
                        yield Button('Build+Pack+Push', variant='warning', compact=True, id='btn-ota-all')
                        yield Button('Cancel', variant='error', compact=True, id='btn-ota-cancel', disabled=True)
                    with Horizontal(classes='action-bar'):
                        yield Button('Verify Status', variant='default', compact=True, id='btn-ota-verify')
                        yield Button('Confirm OTA', variant='success', compact=True, id='btn-ota-confirm')
                        yield Button('Refresh Gates', variant='default', compact=True, id='btn-ota-refresh')
                with Vertical(id='ota-output', classes='tab-output'):
                    with Horizontal(classes='log-header-bar'):
                        yield StatusBanner(
                            (
                                'Ready — Standard SSH OTA via uv run init/flash.py --rootfs --ssh.'
                                if self.initial_ota_method == 'flash'
                                else 'Ready — Dev Sandbox Repack via uv run tools/sandbox_deploy.py.'
                            ),
                            id='ota-banner',
                        )
                        yield Button('Copy Log', variant='default', compact=True, id='btn-ota-copy-log', classes='log-tool-btn')
                        yield Button('Clear', variant='default', compact=True, id='btn-ota-clear-log', classes='log-tool-btn')
                    yield CopyableLog(id='ota-log')

            # 4. SERIAL FLASH TAB
            with TabPane('4. Serial Flash', id='tab-serial'):
                with VerticalScroll(id='serial-controls', classes='tab-controls'):
                    with Grid(classes='form-grid-2'):
                        with Horizontal(classes='field-pair'):
                            yield Label('Workflow:', classes='field-label')
                            yield Select(
                                [
                                    ('Flash / Update (flash.py)', 'flash'),
                                    ('First-Time Install (install.py)', 'install'),
                                    ('Provision Rootfs (provision)', 'provision'),
                                ],
                                value='flash',
                                allow_blank=False,
                                type_to_search=False,
                                compact=True,
                                id='serial-tool-select',
                                classes='field-select',
                            )
                        with Horizontal(id='serial-flash-action-field', classes='field-pair'):
                            yield Label('Target:', classes='field-label')
                            yield Select(
                                [
                                    ('System (FIT + Rootfs)', 'system'),
                                    ('Rootfs only (--rootfs)', 'rootfs'),
                                    ('Kernel FIT (--fit)', 'fit'),
                                    ('U-Boot loader (--loader)', 'loader'),
                                    ('RAM recovery (read-only)', 'recovery'),
                                    ('Detect only (probe)', 'detect-only'),
                                    ('Update bundle (SSH)', 'bundle'),
                                    ('Erase durable (--durable)', 'durable'),
                                ],
                                value='system',
                                allow_blank=False,
                                type_to_search=False,
                                compact=True,
                                id='serial-flash-action',
                                classes='field-select',
                            )
                    with Grid(id='serial-port-row', classes='form-grid-2'):
                        with Horizontal(classes='field-pair'):
                            yield Label('UART:', classes='field-label')
                            yield Select(
                                [('auto — Auto USB UART', 'auto')],
                                value='auto',
                                allow_blank=False,
                                type_to_search=False,
                                compact=True,
                                id='serial-port-select',
                                classes='field-select',
                            )
                            yield Button('Scan', variant='default', compact=True, id='btn-serial-refresh', classes='field-inline-btn')
                        with Horizontal(classes='field-pair'):
                            yield Label('Manual:', classes='field-label')
                            yield ClipboardInput(
                                value='' if self.initial_uart == 'auto' else normalize_serial_port_name(self.initial_uart),
                                placeholder=default_serial_placeholder(),
                                compact=True,
                                id='serial-port-manual',
                                classes='field-input',
                            )
                    yield Static('', id='serial-port-hint', classes='inline-hint')
                    with Grid(id='serial-net-row', classes='form-grid-3'):
                        with Horizontal(classes='field-pair'):
                            yield Label('Host IP:', classes='field-label')
                            yield ClipboardInput(value=DEFAULT_HOST_IP, compact=True, id='serial-host-ip', classes='field-input')
                        with Horizontal(classes='field-pair'):
                            yield Label('Device IP:', classes='field-label')
                            yield ClipboardInput(value=DEFAULT_DEVICE_IP, compact=True, id='serial-device-ip', classes='field-input')
                        with Horizontal(classes='field-pair'):
                            yield Label('Xfer:', classes='field-label')
                            yield Select(
                                [
                                    ('tftp (UDP 69/7071)', 'tftp'),
                                    ('serial (Kermit)', 'serial'),
                                ],
                                value=default_stock_transport(),
                                allow_blank=False,
                                type_to_search=False,
                                compact=True,
                                id='serial-transport',
                                classes='field-select',
                            )
                    with Grid(classes='form-grid-2'):
                        with Horizontal(id='serial-unit-field', classes='field-pair'):
                            yield Label('Unit Serial:', classes='field-label')
                            yield ClipboardInput(
                                value='',
                                placeholder='optional (required for provision)',
                                compact=True,
                                id='serial-unit',
                                classes='field-input',
                            )
                        with Horizontal(id='serial-auth-field', classes='field-pair'):
                            yield Label('Auth Key:', classes='field-label')
                            yield ClipboardInput(
                                value='',
                                placeholder='default ~/.ssh/id_ed25519.pub',
                                compact=True,
                                id='serial-auth-key',
                                classes='field-input',
                            )
                    with Horizontal(id='serial-bundle-field', classes='field-pair'):
                        yield Label('Bundle/Image:', classes='field-label')
                        yield ClipboardInput(
                            value='',
                            placeholder='platform/build/images/w1700k-update.tar',
                            compact=True,
                            id='serial-bundle',
                            classes='field-input',
                        )
                    with Grid(id='serial-flags', classes='flag-grid'):
                        yield FlagCheckbox('Flash via SSH (--ssh)', value=False, id='serial-ssh')
                        yield FlagCheckbox('Skip boot (--no-boot)', value=False, id='serial-no-boot')
                        yield FlagCheckbox('No rollback (--no-rollback)', value=False, id='serial-no-rollback')
                        yield FlagCheckbox('Backup only (--backup-only)', value=False, id='serial-backup-only')
                        yield FlagCheckbox('Enable BLE (--enable-ble)', value=False, id='serial-enable-ble')
                        yield FlagCheckbox('Enable GPS (--enable-gps)', value=False, id='serial-enable-gps')
                        yield FlagCheckbox('No login key (--no-login-key)', value=False, id='serial-no-login-key')
                        yield FlagCheckbox('Preview only (dry-run)', value=True, id='serial-dry-run')
                    yield Static('', id='serial-cmd-preview', classes='cmd-preview')
                with Horizontal(id='serial-actions', classes='action-bar'):
                    yield Button('Run Serial Op', variant='warning', compact=True, id='btn-serial-run')
                    yield Button('Cancel', variant='error', compact=True, id='btn-serial-cancel', disabled=True)
                with Vertical(id='serial-output', classes='tab-output'):
                    with Horizontal(classes='log-header-bar'):
                        yield StatusBanner(
                            'Ready — Dry-run ON by default; live runs require confirmation.',
                            id='serial-banner',
                        )
                        yield Button('Copy Log', variant='default', compact=True, id='btn-serial-copy-log', classes='log-tool-btn')
                        yield Button('Clear', variant='default', compact=True, id='btn-serial-clear-log', classes='log-tool-btn')
                    yield CopyableLog(id='serial-log')

        yield Footer(compact=True)

    def on_mount(self) -> None:
        self._apply_responsive_classes(self.size.width)
        self._pkg_row_width = self._compute_pkg_row_width()
        self._populate_package_list()
        self._refresh_serial_ports()
        self._update_build_disclosure()
        self._update_ota_disclosure()
        self._update_serial_disclosure()
        self._sync_all_views()
        self.screen.scroll_y = 0
        self._focus_active_tab_primary(self.initial_tab)

    def on_resize(self, event: events.Resize) -> None:
        if not self.screen_stack:
            return
        self._apply_responsive_classes(event.size.width)
        new_w = self._compute_pkg_row_width(event.size.width)
        if new_w != self._pkg_row_width:
            self._pkg_row_width = new_w
            self._populate_package_list()
        self.screen.scroll_y = 0

    def _apply_responsive_classes(self, width: int) -> None:
        if not self.screen_stack:
            return
        self.screen.set_class(width < 118, 'compact')
        self.screen.set_class(width < 78, 'narrow')

    def _compute_pkg_row_width(self, screen_width: int | None = None) -> int:
        sw = screen_width if screen_width is not None else self.size.width
        try:
            pkg_list = self.query_one('#pkg-list', PackageSelectionList)
            if pkg_list.content_size.width > 0:
                # Reserve 2 cols for vertical scrollbar so rows never clip right
                return max(56, pkg_list.content_size.width - 2)
        except Exception:
            pass
        # TabPane padding(2) + list border(2) + list padding(2) + scrollbar(2) = 8
        return max(56, (sw or 80) - 8)

    # ---- Navigation & global actions --------------------------------------------------------

    def _focus_active_tab_primary(self, tab_id: str) -> None:
        if not self.screen_stack or not self.is_running:
            return
        try:
            tabs = self.query_one('#main-tabs', TabbedContent)
            if tabs.active != tab_id:
                return
            pane = self.query_one(f'#{tab_id}', TabPane)
            if self.focused is not None and pane in self.focused.ancestors_with_self:
                return
            self.screen.scroll_y = 0
            target = None
            if tab_id == 'tab-packages':
                target = self.query_one('#pkg-list', PackageSelectionList)
            elif tab_id == 'tab-build':
                target = self.query_one('#build-mode-select', Select)
            elif tab_id == 'tab-ota':
                method = str(self.query_one('#ota-method-select', Select).value)
                primary_btn = (
                    self.query_one('#btn-ota-flash', Button)
                    if method == 'flash'
                    else self.query_one('#btn-ota-pack', Button)
                )
                target = primary_btn if not primary_btn.disabled else self.query_one('#ota-host', Input)
            elif tab_id == 'tab-serial':
                target = self.query_one('#serial-tool-select', Select)
            if target is not None:
                target.focus()
                target.scroll_visible(animate=False)
        except Exception:
            pass

    def action_switch_tab(self, tab_id: str) -> None:
        tabs = self.query_one('#main-tabs', TabbedContent)
        tabs.active = tab_id
        if self.screen_stack:
            self.screen.scroll_y = 0
        self._focus_active_tab_primary(tab_id)

    def on_tabbed_content_tab_activated(self, event: TabbedContent.TabActivated) -> None:
        if not self.screen_stack or not self.is_running:
            return
        pane_id = event.pane.id if event.pane is not None else None
        if pane_id and event.tabbed_content.active == pane_id:
            prev_tab = self._last_active_tab
            self._last_active_tab = pane_id
            self.screen.scroll_y = 0
            if pane_id == 'tab-serial' and prev_tab != 'tab-serial':
                self._refresh_serial_ports()
                self._refresh_serial_preview()
            self.call_after_refresh(self._focus_active_tab_primary, pane_id)

    def action_refresh_state(self) -> None:
        self._refresh_serial_ports()
        self._sync_all_views()

    def action_show_help(self) -> None:
        if isinstance(self.screen, HelpModal):
            return
        self.push_screen(HelpModal())

    def action_focus_pkg_filter(self) -> None:
        tabs = self.query_one('#main-tabs', TabbedContent)
        if tabs.active != 'tab-packages':
            return
        row = self.query_one('#pkg-filter-row', Horizontal)
        row.display = True
        self.query_one('#pkg-filter', Input).focus()

    def action_handle_escape(self) -> None:
        tabs = self.query_one('#main-tabs', TabbedContent)
        if tabs.active == 'tab-packages':
            row = self.query_one('#pkg-filter-row', Horizontal)
            filt = self.query_one('#pkg-filter', Input)
            if row.display or self._pkg_filter:
                self._pkg_filter = ''
                with filt.prevent(Input.Changed):
                    filt.value = ''
                row.display = False
                self._populate_package_list()
                self.query_one('#pkg-list', PackageSelectionList).focus()
                return

    async def on_unmount(self) -> None:
        for timer in list(self._channel_timers.values()):
            timer.stop()
        self._channel_timers.clear()
        await self._build_runner.cancel()
        await self._ota_runner.cancel()
        await self._serial_runner.cancel()

    # ---- Package selection state ------------------------------------------------------------

    def _filtered_packages(self) -> list[PackageInfo]:
        pkgs = self.catalog.list_packages()
        q = self._pkg_filter.strip().lower()
        if not q:
            return pkgs
        return [
            p for p in pkgs
            if q in p.id.lower()
            or q in p.name.lower()
            or q in p.category.lower()
            or q in p.description.lower()
        ]

    def _populate_package_list(self) -> None:
        pkg_list = self.query_one('#pkg-list', PackageSelectionList)
        all_pkgs = self.catalog.list_packages()
        visible_pkgs = self._filtered_packages()
        full_budget = self.catalog.estimate_squashfs_budget([p.id for p in all_pkgs])
        per_pkg = full_budget.per_package_bytes
        required_ids = {pkg.id for pkg in all_pkgs if pkg.required}
        row_w = self._pkg_row_width

        self.query_one('#pkg-list-header', Static).update(format_package_header(row_w))

        prev_pkg_id = pkg_list.highlighted_package_id
        selections: list[Selection[str]] = []
        for pkg in visible_pkgs:
            selected = pkg.id in self.selected_ids or pkg.required
            size_val = (
                full_budget.base_bytes if pkg.id == 'base'
                else per_pkg.get(pkg.id, pkg.est_squashfs_bytes)
            )
            selections.append(
                Selection(
                    format_package_row(pkg, size_val, width=row_w),
                    pkg.id,
                    initial_state=selected,
                    id=f'pkg-opt-{pkg.id}',
                    disabled=False,
                )
            )
        self._visible_pkg_ids = [pkg.id for pkg in visible_pkgs]
        pkg_list.set_required_ids(required_ids)
        with pkg_list.prevent(SelectionList.SelectedChanged, SelectionList.SelectionToggled):
            pkg_list.clear_options()
            pkg_list.add_options(selections)

        if selections:
            if prev_pkg_id and prev_pkg_id in self._visible_pkg_ids:
                pkg_list.highlighted = self._visible_pkg_ids.index(prev_pkg_id)
            else:
                first_optional = next(
                    (idx for idx, pkg in enumerate(visible_pkgs) if not pkg.required),
                    0,
                )
                pkg_list.highlighted = first_optional
            self._update_package_detail(pkg_list.highlighted_package_id)
        else:
            self.query_one('#pkg-detail', Static).update(
                Text(f'No packages match filter "{self._pkg_filter}". Press Esc to clear.', style='bold yellow')
            )

    def _sync_package_list(self) -> None:
        pkg_list = self.query_one('#pkg-list', PackageSelectionList)
        visible_pkgs = self._filtered_packages()
        if pkg_list.option_count != len(visible_pkgs):
            self._populate_package_list()
            return
        with pkg_list.prevent(SelectionList.SelectedChanged, SelectionList.SelectionToggled):
            for pkg in visible_pkgs:
                if pkg.id in self.selected_ids or pkg.required:
                    pkg_list.select(pkg.id)
                else:
                    pkg_list.deselect(pkg.id)

    def _update_package_detail(self, pkg_id: str | None) -> None:
        detail_widget = self.query_one('#pkg-detail', Static)
        if not pkg_id:
            detail_widget.update('')
            return
        pkg = self.catalog.get_package(pkg_id)
        if pkg is None:
            detail_widget.update('')
            return
        avail_w = max(60, self.size.width - 6)
        head_main = f'{pkg.name} ({pkg.id})'
        meta_parts = [f'Ports: {pkg.ports_display}', f'Depends: {pkg.depends_display}']
        if pkg.recommends:
            meta_parts.append(f'Rec: {", ".join(pkg.recommends)}')
        meta_str = ' · ' + ' · '.join(meta_parts)
        if len(head_main) + len(meta_str) > avail_w:
            meta_str = meta_str[: max(0, avail_w - len(head_main) - 1)] + '…' if len(head_main) < avail_w - 2 else ''
            if len(head_main) > avail_w:
                head_main = head_main[: avail_w - 1] + '…'
        out = Text()
        out.append(head_main, style='bold')
        if meta_str:
            out.append(meta_str, style='dim')
        desc = pkg.description or 'No description provided.'
        out.append('\n' + (desc if len(desc) <= avail_w else desc[: avail_w - 1] + '…'))
        if pkg.required:
            note = 'Locked required core package — cannot be unchecked.'
            note_style = 'bold yellow'
        elif pkg.radio_owner:
            note = 'Single runtime /dev/w1700k-sdr owner — stop conflicting RF services first.'
            note_style = 'cyan'
        elif pkg.opt_in:
            note = 'Opt-in TX service (--with-tx); boot-disabled and loopback-only by default.'
            note_style = 'magenta'
        else:
            note = f'Category: {pkg.category} · Optional service (Space/Enter to toggle).'
            note_style = 'dim'
        out.append('\n')
        out.append(note if len(note) <= avail_w else note[: avail_w - 1] + '…', style=note_style)
        detail_widget.update(out)

    def _update_profile_detail(self) -> None:
        prof = self.catalog.get_profile(self.active_profile)
        if prof is None:
            return
        detail_widget = self.query_one('#pkg-detail', Static)
        out = Text()
        out.append(f'Profile: {prof.name} ({prof.id})', style='bold')
        out.append(f' · {len(prof.packages)} packages\n', style='dim')
        out.append(prof.description or 'Custom package selection.')
        out.append('\nPress Space/Enter to pick a profile preset, or Tab/Down into the package list.', style='dim')
        detail_widget.update(out)

    def _auto_sync_prune_switch(self, notes: list[str]) -> None:
        if self._prune_user_overridden:
            return
        prune_cb = self.query_one('#ota-prune', Checkbox)
        has_unselected = bool(self._unselected_optional_rx())
        if has_unselected and not prune_cb.value:
            with prune_cb.prevent(Checkbox.Changed):
                prune_cb.value = True
            notes.append('Enabled --prune-unselected so excluded packages are omitted from SquashFS.')
        elif not has_unselected and prune_cb.value:
            with prune_cb.prevent(Checkbox.Changed):
                prune_cb.value = False

    def apply_profile(self, profile_id: str) -> None:
        prof = self.catalog.get_profile(profile_id)
        if prof is None:
            return
        self.active_profile = profile_id
        self.selection_result = self.catalog.resolve_selection(profile=profile_id)
        self.selected_ids = set(self.selection_result.resolved_ids)
        prof_select = self.query_one('#pkg-profile-select', Select)
        with prof_select.prevent(Select.Changed):
            prof_select.value = profile_id
        notes = [f'Applied profile "{profile_id}" ({len(self.selected_ids)} packages).']
        if self.selection_result.auto_added:
            notes.append(f'Auto-added dependencies: {", ".join(self.selection_result.auto_added)}.')
        if self.selection_result.warnings:
            notes.extend(self.selection_result.warnings)
        self._auto_sync_prune_switch(notes)
        self._feedback_message = ' '.join(notes)
        self._sync_tx_switches(self.catalog.selection_includes_tx(self.selected_ids))
        self._sync_all_views()

    def toggle_package(self, pkg_id: str) -> None:
        pkg = self.catalog.get_package(pkg_id)
        if pkg is None:
            return
        if pkg.required:
            self._feedback_message = f'Required package cannot be deselected: {pkg.id} ({pkg.name}).'
            self.query_one('#pkg-feedback', Static).update(Text(self._feedback_message))
            self._update_package_detail(pkg_id)
            return

        notes: list[str] = []
        working = set(self.selected_ids)
        if pkg_id in working:
            working.remove(pkg_id)
            # Cascade-remove any optional packages whose dependency was just removed
            removed_deps: list[str] = []
            changed = True
            while changed:
                changed = False
                for other in self.catalog.list_packages():
                    if other.id in working and not other.required:
                        if any(dep not in working for dep in other.depends_on):
                            working.remove(other.id)
                            removed_deps.append(other.id)
                            changed = True
            notes.append(f'Deselected "{pkg_id}".')
            if removed_deps:
                notes.append(f'Also deselected dependent(s): {", ".join(removed_deps)}.')
            self.selection_result = self.catalog.resolve_selection(sorted(working))
        else:
            working.add(pkg_id)
            self.selection_result = self.catalog.resolve_selection(sorted(working))
            notes.append(f'Selected "{pkg_id}".')
            added_now = [p for p in self.selection_result.resolved_ids if p not in working]
            if added_now:
                notes.append(f'Auto-added dependency: {", ".join(added_now)} (required by {pkg_id}).')

        self.selected_ids = set(self.selection_result.resolved_ids)
        if self.selection_result.conflicts:
            notes.append('CONFLICTS: ' + '; '.join(self.selection_result.conflicts))
        if self.selection_result.warnings:
            notes.extend(self.selection_result.warnings)

        # Match profile if selection equals one, else mark custom
        matched_profile = 'custom'
        for prof in self.catalog.list_profiles():
            if set(self.catalog.resolve_selection(profile=prof.id).resolved_ids) == self.selected_ids:
                matched_profile = prof.id
                break
        self.active_profile = matched_profile
        prof_select = self.query_one('#pkg-profile-select', Select)
        with prof_select.prevent(Select.Changed):
            prof_select.value = matched_profile

        self._auto_sync_prune_switch(notes)
        self._feedback_message = ' '.join(notes)
        self._sync_tx_switches(self.catalog.selection_includes_tx(self.selected_ids))
        self._sync_all_views()

    def _sync_tx_switches(self, enabled: bool) -> None:
        build_tx = self.query_one('#build-with-tx', Checkbox)
        ota_tx = self.query_one('#ota-with-tx', Checkbox)
        with build_tx.prevent(Checkbox.Changed):
            build_tx.value = enabled
        with ota_tx.prevent(Checkbox.Changed):
            ota_tx.value = enabled

    # ---- Progressive disclosure -------------------------------------------------------------

    def _update_build_disclosure(self) -> None:
        mode = str(self.query_one('#build-mode-select', Select).value)
        is_unit = mode == 'unit'
        is_full = mode == 'full'

        self.query_one('#build-target-field').display = is_full
        self.query_one('#build-target-select', Select).display = is_full

        self.query_one('#build-advanced-row').display = not is_unit
        self.query_one('#build-container-field').display = not is_unit
        self.query_one('#build-container-select', Select).display = not is_unit
        self.query_one('#build-jobs-field').display = not is_unit
        self.query_one('#build-jobs', Input).display = not is_unit

        self.query_one('#build-clean', Checkbox).display = not is_unit

        unit_note = (
            'Dev sandbox fast AArch64 cross-build via sandbox_deploy.py '
            '(requires Linux/zig — use Standard Build on Windows).'
            if sys.platform == 'win32'
            else 'Dev sandbox fast AArch64 cross-build via sandbox_deploy.py (Linux/zig).'
        )
        notes = {
            'full': 'Standard cross-platform build via build.py (auto Docker/Podman on Windows/macOS, native on Linux).',
            'host': 'Host IQ tools & protocol decoders via build.py host (auto Docker/Podman on non-Linux).',
            'unit': unit_note,
        }
        self.query_one('#build-mode-note', Static).update(Text(notes.get(mode, '')))

    def _update_ota_disclosure(self) -> None:
        method = str(self.query_one('#ota-method-select', Select).value)
        flash_action = str(self.query_one('#ota-flash-action-select', Select).value)
        is_flash = method == 'flash'
        is_sandbox = method == 'sandbox'
        show_bundle = is_flash and flash_action == 'bundle'

        # Flash-only rows & inputs
        self.query_one('#ota-flash-row').display = is_flash
        self.query_one('#ota-flash-action-field').display = is_flash
        self.query_one('#ota-flash-action-select', Select).display = is_flash
        self.query_one('#ota-unit-field').display = is_flash
        self.query_one('#ota-unit', Input).display = is_flash
        self.query_one('#ota-auth-key-field').display = is_flash
        self.query_one('#ota-auth-key', Input).display = is_flash

        self.query_one('#ota-flash-bundle-row').display = show_bundle
        self.query_one('#ota-bundle', Input).display = show_bundle

        # Sandbox-only rows & inputs
        self.query_one('#ota-sandbox-row').display = is_sandbox
        self.query_one('#ota-key-field').display = is_sandbox
        self.query_one('#ota-key', Input).display = is_sandbox
        self.query_one('#ota-scratch-field').display = is_sandbox
        self.query_one('#ota-scratch', Input).display = is_sandbox

        # Mode-specific flags
        self.query_one('#ota-no-rollback', Checkbox).display = is_flash
        self.query_one('#ota-prune', Checkbox).display = is_sandbox
        self.query_one('#ota-no-reboot', Checkbox).display = is_sandbox
        self.query_one('#ota-with-tx', Checkbox).display = is_sandbox
        self.query_one('#ota-dry-run', Checkbox).display = True

        # Mode-specific action buttons
        self.query_one('#btn-ota-flash', Button).display = is_flash
        self.query_one('#btn-ota-pack', Button).display = is_sandbox
        self.query_one('#btn-ota-push', Button).display = is_sandbox
        self.query_one('#btn-ota-all', Button).display = is_sandbox

        # Non-fatal Docker/SquashFS hint on macOS/Windows when switching to Dev Sandbox Repack
        plat_hint = self.query_one('#ota-platform-hint', Static)
        if is_sandbox and sys.platform in ('win32', 'darwin'):
            plat_hint.update(
                Text(
                    'ℹ Dev Sandbox Repack (sandbox_deploy.py build/pack) delegates cross-compilation '
                    'and mksquashfs/unsquashfs to Docker/Podman on macOS & Windows (or use Standard SSH OTA: init/flash.py).',
                    style='bold cyan',
                )
            )
            plat_hint.display = True
        else:
            plat_hint.display = False

    def _update_serial_disclosure(self) -> None:
        tool = str(self.query_one('#serial-tool-select', Select).value)
        flash_action = str(self.query_one('#serial-flash-action', Select).value)
        flash_ssh = self.query_one('#serial-ssh', Checkbox).value

        is_flash = tool == 'flash'
        is_install = tool == 'install'
        is_provision = tool == 'provision'

        self.query_one('#serial-flash-action-field').display = is_flash
        self.query_one('#serial-flash-action', Select).display = is_flash

        show_port_net = not is_provision
        self.query_one('#serial-port-row').display = show_port_net
        self.query_one('#serial-port-select', Select).display = show_port_net
        self.query_one('#btn-serial-refresh', Button).display = show_port_net
        self.query_one('#serial-port-manual', Input).display = show_port_net
        self.query_one('#serial-port-hint', Static).display = show_port_net

        self.query_one('#serial-net-row').display = show_port_net
        self.query_one('#serial-host-ip', Input).display = show_port_net
        self.query_one('#serial-device-ip', Input).display = show_port_net
        self.query_one('#serial-transport', Select).display = show_port_net

        show_bundle = is_flash and flash_action == 'bundle'
        self.query_one('#serial-bundle-field').display = show_bundle
        self.query_one('#serial-bundle', Input).display = show_bundle

        unit_in = self.query_one('#serial-unit', Input)
        if is_provision:
            unit_in.placeholder = 'REQUIRED for provision (e.g. SN0001)'
        elif is_install:
            unit_in.placeholder = 'optional (--expect-serial)'
        else:
            unit_in.placeholder = 'optional (--unit)'

        show_ssh = is_flash and flash_action in ('rootfs', 'loader')
        show_no_boot = is_flash and not flash_ssh and flash_action not in ('bundle', 'detect-only')
        show_no_rb = is_flash and (flash_action == 'bundle' or (flash_ssh and flash_action == 'rootfs'))

        for cb_id, visible in (
            ('#serial-ssh', show_ssh),
            ('#serial-no-boot', show_no_boot),
            ('#serial-no-rollback', show_no_rb),
            ('#serial-backup-only', is_install),
            ('#serial-enable-ble', is_install),
            ('#serial-enable-gps', is_install),
            ('#serial-no-login-key', True),
            ('#serial-dry-run', True),
        ):
            self.query_one(cb_id, Checkbox).display = visible

    # ---- View synchronization ---------------------------------------------------------------

    def _refresh_ota_preflight_hints(self) -> None:
        method = str(self.query_one('#ota-method-select', Select).value)
        warn_widget = self.query_one('#ota-prune-warn', Static)
        hint = Text()

        if method == 'flash':
            flash_action = str(self.query_one('#ota-flash-action-select', Select).value)
            if flash_action == 'bundle':
                raw_bundle = self.query_one('#ota-bundle', Input).value.strip() or DEFAULT_FLASH_BUNDLE
                img_path = Path(raw_bundle).expanduser()
                if not img_path.is_absolute():
                    img_path = self.root / img_path
                img_label = img_path.name
            else:
                img_path = self.root / 'platform/build/images/rootfs.squashfs'
                img_label = 'platform/build/images/rootfs.squashfs'
            if img_path.is_file():
                hint.append(
                    f'✓ {img_label} ready ({format_bytes(img_path.stat().st_size)})',
                    style='green',
                )
            else:
                hint.append(
                    f'⚠ {img_label} not built yet — run Standard Build (Tab 2) first',
                    style='bold yellow',
                )
            auth_raw = self.query_one('#ota-auth-key', Input).value.strip()
            if auth_raw:
                hint.append('  |  ', style='dim')
                if Path(auth_raw).expanduser().is_file():
                    hint.append('✓ Auth key found', style='green')
                else:
                    hint.append('⚠ Auth key missing', style='bold yellow')
            self.query_one('#ota-preflight-hint', Static).update(hint)
            warn_widget.display = False
            return

        key_raw = self.query_one('#ota-key', Input).value.strip()
        scratch_raw = self.query_one('#ota-scratch', Input).value.strip()
        scratch_path = Path(scratch_raw).expanduser() if scratch_raw else self.initial_scratch
        key_ok = bool(key_raw) and Path(key_raw).expanduser().is_file()
        unit_ok = (scratch_path / 'rootfs_new_unit').is_dir()

        if key_ok:
            hint.append('✓ SSH key found', style='green')
        else:
            hint.append('⚠ SSH key missing — check --key path', style='bold yellow')
        hint.append('  |  ', style='dim')
        if unit_ok:
            hint.append('✓ scratch/rootfs_new_unit ready', style='green')
        else:
            hint.append(
                '⚠ rootfs_new_unit missing — run sandbox bootstrap or set --scratch',
                style='bold yellow',
            )
        self.query_one('#ota-preflight-hint', Static).update(hint)

        unselected = self._unselected_optional_rx()
        prune_on = self.query_one('#ota-prune', Checkbox).value
        if unselected and not prune_on:
            sample = ', '.join(unselected[:4]) + ('…' if len(unselected) > 4 else '')
            warn_widget.update(
                Text(
                    f'⚠ Prune OFF: {len(unselected)} unselected package(s) ({sample}) '
                    'may remain in scratch unless --prune-unselected is enabled.',
                    style='bold yellow',
                )
            )
            warn_widget.display = True
        else:
            warn_widget.display = False

    def _sync_all_views(self) -> None:
        self.budget_report = self.catalog.estimate_squashfs_budget(self.selection_result.resolved_ids)
        self._sync_package_list()
        self.query_one('#pkg-budget-bar', BudgetBar).update_budget(self.budget_report)
        self.query_one('#ota-budget-bar', BudgetBar).update_budget(self.budget_report)
        self.query_one('#pkg-feedback', Static).update(Text(self._feedback_message))

        pkg_list = self.query_one('#pkg-list', PackageSelectionList)
        self._update_package_detail(pkg_list.highlighted_package_id)

        # Enforce hard 7,618,560 B NAND UBI cap: disable Flash/Pack/OTA buttons when over cap!
        over_cap = self.budget_report.exceeds_cap or bool(self.selection_result.conflicts)
        ota_busy = self._ota_runner.running
        self.query_one('#btn-ota-flash', Button).disabled = over_cap or ota_busy
        self.query_one('#btn-ota-pack', Button).disabled = over_cap or ota_busy
        self.query_one('#btn-ota-push', Button).disabled = over_cap or ota_busy
        self.query_one('#btn-ota-all', Button).disabled = over_cap or ota_busy

        # Update build package summary
        targets = self.catalog.build_targets_for(self.selection_result.resolved_ids)
        self.query_one('#build-pkg-summary', Static).update(
            Text(
                f'Profile: {self.active_profile} · '
                f'Packages ({len(self.selection_result.resolved_ids)}): {", ".join(self.selection_result.resolved_ids)} · '
                f'Targets: {", ".join(targets) or "none"}'
            )
        )

        # Refresh OTA safety gates & pre-flight prerequisite hints
        ota_method = str(self.query_one('#ota-method-select', Select).value)
        if ota_method == 'flash':
            gates = inspect_flash_ota_gates(
                self.root,
                self.budget_report.projected_bytes,
                action=str(self.query_one('#ota-flash-action-select', Select).value),
                bundle_path=self.query_one('#ota-bundle', Input).value,
                unit=self.query_one('#ota-unit', Input).value,
                authorized_key=self.query_one('#ota-auth-key', Input).value,
                no_rollback=self.query_one('#ota-no-rollback', Checkbox).value,
                hard_limit=self.budget_report.hard_limit,
                rollback_threshold=self.budget_report.rollback_threshold,
            )
            self.query_one('#ota-gates', SafetyGateList).update_gates(
                gates,
                header='Pre-Flash Checks (Standard SSH OTA via init/flash.py):',
            )
        else:
            scratch_raw = self.query_one('#ota-scratch', Input).value.strip()
            scratch_path = Path(scratch_raw).expanduser() if scratch_raw else self.initial_scratch
            gates = inspect_ota_safety_gates(
                scratch_path,
                self.budget_report.projected_bytes,
                hard_limit=self.budget_report.hard_limit,
                rollback_threshold=self.budget_report.rollback_threshold,
            )
            self.query_one('#ota-gates', SafetyGateList).update_gates(
                gates,
                header='Pre-Flash Safety Gates (enforced by sandbox_deploy.py):',
            )
        self._refresh_ota_preflight_hints()

        # Update all three live command previews
        self._refresh_build_preview()
        self._refresh_ota_preview()
        self._refresh_serial_preview()

    # ---- Command specs & previews -----------------------------------------------------------

    def current_build_spec(self) -> CommandSpec:
        mode = str(self.query_one('#build-mode-select', Select).value)
        full_target = str(self.query_one('#build-target-select', Select).value)
        container = str(self.query_one('#build-container-select', Select).value)
        jobs = validate_optional_int(self.query_one('#build-jobs', Input).value, '--jobs', 1, 256)
        with_tx = self.query_one('#build-with-tx', Checkbox).value
        clean_first = self.query_one('#build-clean', Checkbox).value
        scratch_raw = self.query_one('#ota-scratch', Input).value.strip()
        return build_command(
            mode,
            selected_targets=self.catalog.build_targets_for(self.selection_result.resolved_ids),
            selected_packages=self.selection_result.resolved_ids,
            profile=self.active_profile,
            full_targets=(full_target,),
            with_tx=with_tx,
            jobs=jobs,
            container_mode=container,
            clean_first=clean_first,
            supports_pkg_flags=self.supports_pkg_flags,
            scratch=scratch_raw or None,
            root=self.root,
        )

    def _ota_verify_key_path(self) -> str | None:
        method = str(self.query_one('#ota-method-select', Select).value)
        if method == 'flash':
            auth_raw = self.query_one('#ota-auth-key', Input).value.strip()
            return auth_raw or None
        return self.query_one('#ota-key', Input).value

    def current_ota_spec(self, action: str | None = None) -> CommandSpec:
        method = str(self.query_one('#ota-method-select', Select).value)
        host = self.query_one('#ota-host', Input).value
        effective_action = action if action is not None else ('flash' if method == 'flash' else 'pack')

        if effective_action == 'flash':
            flash_action = str(self.query_one('#ota-flash-action-select', Select).value)
            return ota_flash_command(
                flash_action,
                device_ip=host,
                unit=self.query_one('#ota-unit', Input).value,
                authorized_key=self.query_one('#ota-auth-key', Input).value,
                no_rollback=self.query_one('#ota-no-rollback', Checkbox).value,
                bundle_path=self.query_one('#ota-bundle', Input).value,
                root=self.root,
            )

        key = self.query_one('#ota-key', Input).value
        scratch = self.query_one('#ota-scratch', Input).value
        with_tx = self.query_one('#ota-with-tx', Checkbox).value
        no_reboot = self.query_one('#ota-no-reboot', Checkbox).value
        prune = self.query_one('#ota-prune', Checkbox).value
        return ota_command(
            effective_action,
            target_ip=host,
            key_path=key,
            scratch=scratch,
            with_tx=with_tx,
            no_reboot=no_reboot,
            prune_unselected=prune,
            selected_packages=self.selection_result.resolved_ids,
            selected_targets=self.catalog.build_targets_for(self.selection_result.resolved_ids),
            profile=self.active_profile,
            supports_pkg_flags=self.supports_pkg_flags,
            root=self.root,
        )

    def current_serial_spec(self) -> CommandSpec:
        tool = str(self.query_one('#serial-tool-select', Select).value)
        manual_port = self.query_one('#serial-port-manual', Input).value.strip()
        selected_port = str(self.query_one('#serial-port-select', Select).value)
        uart = manual_port or selected_port
        return serial_command(
            tool,
            uart=uart,
            host_ip=self.query_one('#serial-host-ip', Input).value,
            device_ip=self.query_one('#serial-device-ip', Input).value,
            stock_transport=str(self.query_one('#serial-transport', Select).value),
            unit=self.query_one('#serial-unit', Input).value,
            authorized_key=self.query_one('#serial-auth-key', Input).value,
            no_login_key=self.query_one('#serial-no-login-key', Checkbox).value,
            flash_action=str(self.query_one('#serial-flash-action', Select).value),
            flash_ssh=self.query_one('#serial-ssh', Checkbox).value,
            no_boot=self.query_one('#serial-no-boot', Checkbox).value,
            no_rollback=self.query_one('#serial-no-rollback', Checkbox).value,
            bundle_path=self.query_one('#serial-bundle', Input).value,
            expect_serial=self.query_one('#serial-unit', Input).value if tool == 'install' else None,
            backup_only=self.query_one('#serial-backup-only', Checkbox).value,
            enable_ble=self.query_one('#serial-enable-ble', Checkbox).value,
            enable_gps=self.query_one('#serial-enable-gps', Checkbox).value,
            root=self.root,
        )

    def _refresh_build_preview(self) -> None:
        preview = self.query_one('#build-cmd-preview', Static)
        try:
            spec = self.current_build_spec()
            preview.update(Text(f'Command: {spec.display}'))
        except ValueError as exc:
            preview.update(Text.assemble(('Invalid build option: ', 'bold red'), (str(exc), '')))

    def _refresh_ota_preview(self) -> None:
        preview = self.query_one('#ota-cmd-preview', Static)
        bundle_in = self.query_one('#ota-bundle', Input)
        bundle_in.remove_class('field-required-missing')

        method = str(self.query_one('#ota-method-select', Select).value)
        action = self._ota_preview_action
        if action not in ('verify', 'confirm'):
            if method == 'flash' and action != 'flash':
                action = 'flash'
            elif method == 'sandbox' and action == 'flash':
                action = 'pack'

        if action == 'flash':
            flash_action = str(self.query_one('#ota-flash-action-select', Select).value)
            if flash_action == 'bundle' and not bundle_in.value.strip():
                bundle_in.add_class('field-required-missing')
                preview.update(
                    Text('Enter Bundle path above to enable bundle OTA.', style='bold yellow')
                )
                return

        try:
            if action in ('verify', 'confirm'):
                spec = ota_verify_command(
                    target_ip=self.query_one('#ota-host', Input).value,
                    key_path=self._ota_verify_key_path(),
                    confirm=(action == 'confirm'),
                    root=self.root,
                )
            else:
                spec = self.current_ota_spec(action)
            label_map = {
                'flash': 'Flash OTA',
                'pack': 'Pack',
                'push': 'Push',
                'all': 'Build+Pack+Push',
                'verify': 'Verify',
                'confirm': 'Confirm',
            }
            preview.update(Text(f'{label_map.get(action, "OTA")} preview: {spec.display}'))
        except ValueError as exc:
            preview.update(Text.assemble(('Invalid OTA option: ', 'bold red'), (str(exc), '')))

    def _refresh_serial_preview(self) -> None:
        preview = self.query_one('#serial-cmd-preview', Static)
        unit_in = self.query_one('#serial-unit', Input)
        bundle_in = self.query_one('#serial-bundle', Input)
        unit_in.remove_class('field-required-missing')
        bundle_in.remove_class('field-required-missing')

        tool = str(self.query_one('#serial-tool-select', Select).value)
        flash_action = str(self.query_one('#serial-flash-action', Select).value)
        if tool == 'provision' and not unit_in.value.strip():
            unit_in.add_class('field-required-missing')
            preview.update(
                Text('Enter Unit Serial above to enable provision (e.g. SN0001).', style='bold yellow')
            )
            return
        if tool == 'flash' and flash_action == 'bundle' and not bundle_in.value.strip():
            bundle_in.add_class('field-required-missing')
            preview.update(
                Text('Enter Bundle/Image path above to enable bundle flash.', style='bold yellow')
            )
            return

        try:
            spec = self.current_serial_spec()
            preview.update(Text(f'Command: {spec.display}'))
        except ValueError as exc:
            preview.update(Text.assemble(('Invalid serial option: ', 'bold red'), (str(exc), '')))

    def _refresh_serial_ports(self) -> None:
        ports = (
            list(self._serial_ports_override)
            if self._serial_ports_override is not None
            else discover_serial_ports(self.root)
        )
        self._discovered_ports = ports
        options: list[tuple[str, str]] = [('auto — Auto USB UART', 'auto')]
        for dev, desc, is_usb in ports:
            tag = ' [USB]' if is_usb else ''
            clean_desc = (desc or '').strip()
            suffix = f'({dev})'
            if clean_desc.lower().endswith(suffix.lower()):
                clean_desc = clean_desc[: -len(suffix)].rstrip(' -—')
            short_desc = (clean_desc[:27] + '…') if len(clean_desc) > 28 else clean_desc
            label = f'{dev} — {short_desc}{tag}' if short_desc else f'{dev}{tag}'
            options.append((label, dev))
        sel = self.query_one('#serial-port-select', Select)
        current = normalize_serial_port_name(str(sel.value)) if isinstance(sel.value, str) else sel.value
        norm_initial = normalize_serial_port_name(self.initial_uart) if self.initial_uart != 'auto' else 'auto'
        with sel.prevent(Select.Changed):
            sel.set_options(options)
            valid_values = {v for _, v in options}
            if current in valid_values:
                sel.value = current
            elif norm_initial in valid_values:
                sel.value = norm_initial
            else:
                sel.value = 'auto'

        port_hint = self.query_one('#serial-port-hint', Static)
        if not ports:
            port_hint.update(
                Text(
                    '⚠ 0 USB UARTs found — plug in adapter, click Scan, or enter Manual override (115200 8N1).',
                    style='bold yellow',
                )
            )
        else:
            names = [p[0] for p in ports]
            usb_count = sum(1 for p in ports if p[2])
            kind = 'USB UART' if usb_count else 'serial'
            shown = ', '.join(names[:4]) + (f' +{len(names) - 4}' if len(names) > 4 else '')
            multi = ' — pick target port above' if len(ports) > 1 else ''
            port_hint.update(
                Text(
                    f'✓ {len(ports)} {kind} port(s) detected ({shown}{multi} · 115200 8N1).',
                    style='green',
                )
            )

    # ---- Textual Event Handlers -------------------------------------------------------------

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == 'select_list_option':
            focused = self.focused
            if isinstance(focused, OptionList) and not isinstance(focused, SelectionList):
                if getattr(focused, '_search_query', ''):
                    return False
                return True
            return False
        if action == 'copy_active_log':
            if isinstance(self.focused, Input):
                return False
            try:
                active = self.query_one('#main-tabs', TabbedContent).active
            except Exception:
                return False
            return active in ('tab-build', 'tab-ota', 'tab-serial')
        return True

    def action_select_list_option(self) -> None:
        focused = self.focused
        if isinstance(focused, OptionList) and not isinstance(focused, SelectionList):
            focused.action_select()

    def _active_log_channel(self) -> str | None:
        try:
            active = self.query_one('#main-tabs', TabbedContent).active
        except Exception:
            return None
        return {
            'tab-build': 'build',
            'tab-ota': 'ota',
            'tab-serial': 'serial',
        }.get(active)

    def action_copy_active_log(self) -> None:
        channel = self._active_log_channel()
        if channel is None:
            return
        log = self.query_one(f'#{channel}-log', CopyableLog)
        log.copy_contents(prefer_selection=True)

    def on_copyable_log_copied(self, event: CopyableLog.Copied) -> None:
        log_id = event.log.id or ''
        channel = log_id.removesuffix('-log') if log_id.endswith('-log') else ''
        runner_map = {
            'build': self._build_runner,
            'ota': self._ota_runner,
            'serial': self._serial_runner,
        }
        runner = runner_map.get(channel)
        if channel and (runner is None or not runner.running):
            banner = self.query_one(f'#{channel}-banner', StatusBanner)
            banner.set_state('ok' if event.result.ok else 'warn', event.result.detail)
        self.notify(
            event.result.detail,
            severity='information' if event.result.ok else 'warning',
            timeout=3,
        )

    def on_descendant_focus(self, event: events.DescendantFocus) -> None:
        if not self.is_running or not self.screen_stack:
            return
        widget = event.widget
        wid = widget.id or ''
        try:
            if wid in OTA_BUTTON_ACTION_MAP:
                self._ota_preview_action = OTA_BUTTON_ACTION_MAP[wid]
                self._refresh_ota_preview()
            elif wid == 'pkg-profile-select':
                self._update_profile_detail()
            elif wid == 'pkg-list':
                self._update_package_detail(self.query_one('#pkg-list', PackageSelectionList).highlighted_package_id)
        except Exception:
            pass

    def on_selection_list_selection_highlighted(
        self, event: SelectionList.SelectionHighlighted[str]
    ) -> None:
        if event.selection_list.id == 'pkg-list' and event.selection.value is not None:
            self._update_package_detail(str(event.selection.value))

    def on_option_list_option_highlighted(self, event: OptionList.OptionHighlighted) -> None:
        if event.option_list.id == 'pkg-list' and event.option is not None:
            val = getattr(event.option, 'value', None)
            if val is not None:
                self._update_package_detail(str(val))

    def on_selection_list_selection_toggled(self, event: SelectionList.SelectionToggled[str]) -> None:
        if event.selection_list.id == 'pkg-list' and event.selection.value is not None:
            self.toggle_package(str(event.selection.value))

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.value is Select.BLANK:
            return
        sid = event.select.id
        if sid == 'pkg-profile-select':
            val = str(event.value)
            if val != 'custom':
                self.apply_profile(val)
                self._update_profile_detail()
        elif sid == 'build-mode-select':
            self._update_build_disclosure()
            self._refresh_build_preview()
        elif sid in ('build-target-select', 'build-container-select'):
            self._refresh_build_preview()
        elif sid == 'ota-method-select':
            method = str(event.value)
            if self._ota_preview_action not in ('verify', 'confirm'):
                self._ota_preview_action = 'flash' if method == 'flash' else 'pack'
            self._update_ota_disclosure()
            self._sync_all_views()
            if not self._ota_runner.running:
                self.query_one('#ota-banner', StatusBanner).set_state(
                    'idle',
                    (
                        'Ready — Standard SSH OTA via uv run init/flash.py --rootfs --ssh.'
                        if method == 'flash'
                        else 'Ready — Dev Sandbox Repack via uv run tools/sandbox_deploy.py.'
                    ),
                )
        elif sid == 'ota-flash-action-select':
            self._ota_preview_action = 'flash'
            self._update_ota_disclosure()
            self._sync_all_views()
        elif sid in ('serial-tool-select', 'serial-flash-action'):
            self._update_serial_disclosure()
            self._refresh_serial_preview()
        elif sid in ('serial-port-select', 'serial-transport'):
            self._refresh_serial_preview()

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        cb_id = event.checkbox.id or ''
        if cb_id in ('build-with-tx', 'ota-with-tx'):
            want_tx = bool(event.value)
            has_tx = self.catalog.selection_includes_tx(self.selected_ids)
            if want_tx != has_tx:
                self.toggle_package('tx')
            else:
                self._sync_tx_switches(want_tx)
                self._refresh_build_preview()
                self._refresh_ota_preview()
            return
        if cb_id == 'ota-prune':
            self._prune_user_overridden = True
            self._refresh_ota_preflight_hints()
            self._refresh_ota_preview()
            return
        if cb_id == 'ota-no-rollback':
            self._sync_all_views()
            return
        if cb_id.startswith('build-'):
            self._refresh_build_preview()
        elif cb_id.startswith('ota-'):
            self._refresh_ota_preview()
        elif cb_id == 'serial-ssh':
            self._update_serial_disclosure()
            self._refresh_serial_preview()
        elif cb_id.startswith('serial-'):
            self._refresh_serial_preview()

    def on_input_changed(self, event: Input.Changed) -> None:
        in_id = event.input.id or ''
        if in_id == 'pkg-filter':
            self._pkg_filter = event.value
            self._populate_package_list()
            return
        if in_id.startswith('build-'):
            self._refresh_build_preview()
        elif in_id.startswith('ota-'):
            self._refresh_ota_preflight_hints()
            self._refresh_ota_preview()
            if in_id in ('ota-scratch', 'ota-bundle', 'ota-unit', 'ota-auth-key'):
                self._sync_all_views()
        elif in_id.startswith('serial-'):
            self._refresh_serial_preview()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == 'pkg-filter':
            self.query_one('#pkg-list', PackageSelectionList).focus()

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ''

        # Packages tab
        if bid == 'btn-pkg-toggle':
            pkg_list = self.query_one('#pkg-list', PackageSelectionList)
            pkg_id = pkg_list.highlighted_package_id
            if pkg_id is not None:
                self.toggle_package(pkg_id)
            return
        if bid == 'btn-pkg-reset':
            self._prune_user_overridden = False
            self.apply_profile('default')
            return
        if bid == 'btn-pkg-next-build':
            self.action_switch_tab('tab-build')
            return

        # Build tab
        if bid == 'btn-build-run':
            await self._trigger_build()
            return
        if bid == 'btn-build-cancel':
            await self._build_runner.cancel()
            return
        if bid == 'btn-build-next-ota':
            self.action_switch_tab('tab-ota')
            return

        # OTA tab
        if bid in OTA_BUTTON_ACTION_MAP:
            self._ota_preview_action = OTA_BUTTON_ACTION_MAP[bid]
            self._refresh_ota_preview()
        if bid == 'btn-ota-refresh':
            self._sync_all_views()
            return
        if bid == 'btn-ota-flash':
            await self._trigger_ota('flash')
            return
        if bid == 'btn-ota-pack':
            await self._trigger_ota('pack')
            return
        if bid == 'btn-ota-push':
            await self._trigger_ota('push')
            return
        if bid == 'btn-ota-all':
            await self._trigger_ota('all')
            return
        if bid == 'btn-ota-verify':
            await self._trigger_ota_verify(confirm=False)
            return
        if bid == 'btn-ota-confirm':
            await self._trigger_ota_verify(confirm=True)
            return
        if bid == 'btn-ota-cancel':
            await self._ota_runner.cancel()
            return

        # Log Copy / Clear toolbar buttons across Build, OTA, and Serial
        for channel in ('build', 'ota', 'serial'):
            if bid == f'btn-{channel}-copy-log':
                self.query_one(f'#{channel}-log', CopyableLog).copy_contents(prefer_selection=True)
                return
            if bid == f'btn-{channel}-clear-log':
                self.query_one(f'#{channel}-log', CopyableLog).clear()
                self.query_one(f'#{channel}-banner', StatusBanner).set_state('idle', 'Log cleared.')
                return

        # Serial tab
        if bid == 'btn-serial-refresh':
            self._refresh_serial_ports()
            self._refresh_serial_preview()
            if self._discovered_ports:
                names = ', '.join(p[0] for p in self._discovered_ports[:4])
                self.notify(
                    f'Detected {len(self._discovered_ports)} serial port(s): {names}',
                    severity='information',
                    timeout=3,
                )
            else:
                self.notify(
                    'No serial ports detected — plug in USB-UART or enter Manual port.',
                    severity='warning',
                    timeout=3,
                )
            return
        if bid == 'btn-serial-run':
            await self._trigger_serial()
            return
        if bid == 'btn-serial-cancel':
            await self._serial_runner.cancel()
            return

    # ---- Async Execution & Confirmation Flows -----------------------------------------------

    async def _trigger_build(self) -> None:
        banner = self.query_one('#build-banner', StatusBanner)
        try:
            spec = self.current_build_spec()
        except ValueError as exc:
            banner.set_state('fail', f'Invalid build configuration: {exc}')
            return
        dry_run = self.query_one('#build-dry-run', Checkbox).value
        self._launch_worker('build', spec, dry_run=dry_run)

    async def _trigger_ota(self, action: str) -> None:
        banner = self.query_one('#ota-banner', StatusBanner)
        if self.budget_report.exceeds_cap:
            banner.set_state(
                'fail',
                f'BLOCKED: Projected SquashFS ({self.budget_report.projected_bytes:,} B) '
                f'exceeds {self.budget_report.hard_limit:,} B NAND UBI cap.',
            )
            return
        if self.selection_result.conflicts:
            banner.set_state(
                'fail',
                f'BLOCKED: Unresolved package conflicts: {"; ".join(self.selection_result.conflicts)}',
            )
            return
        try:
            spec = self.current_ota_spec(action)
        except ValueError as exc:
            banner.set_state('fail', f'Invalid OTA configuration: {exc}')
            return

        dry_run = self.query_one('#ota-dry-run', Checkbox).value
        if spec.dangerous and not dry_run:
            gate_note = (
                'Standard SSH OTA via init/flash.py: stages rootfs, reboots, verifies storage, and confirms.'
                if action == 'flash'
                else 'All 4 pre-flash safety gates are enforced by tools/sandbox_deploy.py.'
            )
            notes = (
                f'Projected SquashFS: {format_bytes(self.budget_report.projected_bytes)} '
                f'({self.budget_report.projected_bytes:,} / {self.budget_report.hard_limit:,} B)\n'
                f'{gate_note}'
            )
            self.push_screen(
                ConfirmCommandModal(spec, notes=notes),
                callback=lambda confirmed: self._on_modal_confirmed('ota', spec, bool(confirmed), dry_run=False),
            )
            return
        self._launch_worker('ota', spec, dry_run=dry_run)

    async def _trigger_ota_verify(self, *, confirm: bool) -> None:
        banner = self.query_one('#ota-banner', StatusBanner)
        try:
            spec = ota_verify_command(
                target_ip=self.query_one('#ota-host', Input).value,
                key_path=self._ota_verify_key_path(),
                confirm=confirm,
                root=self.root,
            )
        except ValueError as exc:
            banner.set_state('fail', f'Invalid OTA verify configuration: {exc}')
            return

        dry_run = self.query_one('#ota-dry-run', Checkbox).value
        if confirm and not dry_run:
            self.push_screen(
                ConfirmCommandModal(spec, notes='Confirms the currently booted OTA rootfs slot on the unit.'),
                callback=lambda confirmed: self._on_modal_confirmed('ota', spec, bool(confirmed), dry_run=False),
            )
            return
        self._launch_worker('ota', spec, dry_run=dry_run)

    async def _trigger_serial(self) -> None:
        banner = self.query_one('#serial-banner', StatusBanner)
        try:
            spec = self.current_serial_spec()
        except ValueError as exc:
            banner.set_state('fail', f'Invalid serial configuration: {exc}')
            return

        dry_run = self.query_one('#serial-dry-run', Checkbox).value
        if not dry_run:
            notes = 'Review the serial port, IPs, and target flags carefully before writing NAND.'
            self.push_screen(
                ConfirmCommandModal(spec, notes=notes),
                callback=lambda confirmed: self._on_modal_confirmed('serial', spec, bool(confirmed), dry_run=False),
            )
            return
        self._launch_worker('serial', spec, dry_run=True)

    def _on_modal_confirmed(self, channel: str, spec: CommandSpec, confirmed: bool, *, dry_run: bool) -> None:
        if not confirmed:
            banner = self.query_one(f'#{channel}-banner', StatusBanner)
            banner.set_state('warn', f'Cancelled before execution: {spec.label}')
            return
        self._launch_worker(channel, spec, dry_run=dry_run)

    def _launch_worker(self, channel: str, spec: CommandSpec, *, dry_run: bool) -> None:
        self.run_worker(
            self._run_channel_command(channel, spec, dry_run=dry_run),
            name=f'worker-{channel}',
            group=channel,
            exclusive=True,
        )

    def _stop_channel_timer(self, channel: str) -> None:
        timer = self._channel_timers.pop(channel, None)
        if timer is not None:
            timer.stop()

    async def _run_channel_command(self, channel: str, spec: CommandSpec, *, dry_run: bool) -> RunResult:
        runner_map = {
            'build': self._build_runner,
            'ota': self._ota_runner,
            'serial': self._serial_runner,
        }
        runner = runner_map[channel]
        log = self.query_one(f'#{channel}-log', CopyableLog)
        banner = self.query_one(f'#{channel}-banner', StatusBanner)
        cancel_btn = self.query_one(f'#btn-{channel}-cancel', Button)

        log.clear()
        log.write(f'>>> {spec.display}')
        start_t = time.monotonic()
        banner.set_state('running', f'Running: {spec.label} (0s)… — Cancel to stop')
        banner.scroll_visible(animate=False)
        log.scroll_visible(animate=False)
        cancel_btn.disabled = False
        self._set_channel_buttons_busy(channel, True)

        self._stop_channel_timer(channel)

        def _tick_elapsed() -> None:
            elapsed = int(time.monotonic() - start_t)
            banner.set_state('running', f'Running: {spec.label} ({elapsed}s)… — Cancel to stop')

        self._channel_timers[channel] = self.set_interval(1.0, _tick_elapsed)

        try:
            result = await runner.run(spec, log.write, dry_run=dry_run)
        finally:
            self._stop_channel_timer(channel)
            cancel_btn.disabled = True
            self._set_channel_buttons_busy(channel, False)

        elapsed_total = int(time.monotonic() - start_t)
        if result.dry_run:
            banner.set_state('warn', f'DRY-RUN COMPLETE (exit 0): {spec.label}')
        elif result.cancelled:
            banner.set_state('warn', f'CANCELLED after {elapsed_total}s (exit {result.returncode}): {spec.label}')
        elif result.returncode == 0:
            banner.set_state('ok', f'SUCCESS in {elapsed_total}s (exit 0): {spec.label}')
        else:
            extra = f' — {result.error}' if result.error else ''
            banner.set_state('fail', f'FAILED (exit {result.returncode}): {spec.label}{extra}')

        if channel == 'ota':
            self._sync_all_views()
        return result

    def _set_channel_buttons_busy(self, channel: str, busy: bool) -> None:
        if channel == 'build':
            self.query_one('#btn-build-run', Button).disabled = busy
        elif channel == 'ota':
            over_cap = self.budget_report.exceeds_cap or bool(self.selection_result.conflicts)
            self.query_one('#btn-ota-flash', Button).disabled = busy or over_cap
            self.query_one('#btn-ota-pack', Button).disabled = busy or over_cap
            self.query_one('#btn-ota-push', Button).disabled = busy or over_cap
            self.query_one('#btn-ota-all', Button).disabled = busy or over_cap
            self.query_one('#btn-ota-verify', Button).disabled = busy
            self.query_one('#btn-ota-confirm', Button).disabled = busy
        elif channel == 'serial':
            self.query_one('#btn-serial-run', Button).disabled = busy
