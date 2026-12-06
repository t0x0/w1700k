# SPDX-License-Identifier: MIT
"""Main Textual TUI application for W1700K SDR management."""
from __future__ import annotations

from pathlib import Path
from typing import Iterable

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import (
    Button,
    Footer,
    Header,
    Input,
    Label,
    OptionList,
    RichLog,
    Select,
    SelectionList,
    Static,
    Switch,
    TabbedContent,
    TabPane,
)
from textual.widgets.selection_list import Selection

from .catalog import BudgetReport, CatalogAdapter, ROOT, SelectionResult, format_bytes
from .commands import (
    CommandSpec,
    DEFAULT_DEVICE_IP,
    DEFAULT_HOST_IP,
    DEFAULT_OTA_HOST,
    DEFAULT_SCRATCH,
    FULL_BUILD_PRESETS,
    build_command,
    default_ssh_key_path,
    discover_serial_ports,
    inspect_ota_safety_gates,
    ota_command,
    ota_verify_command,
    serial_command,
    validate_optional_int,
)
from .runner import AsyncCommandRunner, RunnerOverride, RunResult
from .widgets import (
    BudgetBar,
    ConfirmCommandModal,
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


class W1700KTuiApp(App[None]):
    """Interactive Textual TUI for W1700K package selection, builds, OTA deploys & serial flashing."""

    TITLE = 'W1700K SDR Manager'
    SUB_TITLE = 'Packages • Build • OTA Deploy • Serial Flash'

    BINDINGS = [
        ('1', 'switch_tab("tab-packages")', 'Packages'),
        ('2', 'switch_tab("tab-build")', 'Build'),
        ('3', 'switch_tab("tab-ota")', 'OTA'),
        ('4', 'switch_tab("tab-serial")', 'Serial'),
        ('r', 'refresh_state', 'Refresh'),
        ('q', 'quit', 'Quit'),
        Binding('space', 'select_list_option', 'Select', show=False, priority=True),
    ]

    DEFAULT_CSS = """
    Screen {
        background: $background;
    }
    TabbedContent {
        height: 1fr;
    }
    TabPane {
        padding: 1 2;
    }
    .section-row {
        height: auto;
        align: left middle;
        margin-bottom: 1;
    }
    .field-label {
        width: auto;
        padding: 1 1 0 0;
        color: $text-muted;
    }
    .field-input {
        width: 24;
        margin-right: 1;
    }
    .field-input-wide {
        width: 36;
        margin-right: 1;
    }
    .field-select {
        width: 34;
        margin-right: 1;
    }
    .switch-pair {
        width: auto;
        height: auto;
        align: left middle;
        margin-right: 2;
    }
    .switch-pair Label {
        padding: 1 1 0 0;
    }
    .cmd-preview {
        height: auto;
        border: solid $accent;
        background: $boost;
        padding: 0 1;
        margin-bottom: 1;
    }
    .feedback-box {
        height: auto;
        border: round $panel;
        background: $surface;
        padding: 0 1;
        margin-bottom: 1;
    }
    .action-bar {
        height: auto;
        margin-bottom: 1;
    }
    .action-bar Button {
        margin-right: 1;
    }
    .pkg-list-header {
        height: 1;
        padding: 0 2;
        color: $text-muted;
        text-style: bold;
        background: $boost;
    }
    RichLog {
        height: 1fr;
        min-height: 8;
        border: solid $primary;
        background: $surface;
    }
    .tab-scroll {
        height: 1fr;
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
        initial_build_mode: str = 'unit',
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
        self.initial_build_mode = initial_build_mode if initial_build_mode in ('unit', 'host', 'full') else 'unit'
        self.initial_ota_host = initial_ota_host or DEFAULT_OTA_HOST
        self.initial_scratch = Path(initial_scratch) if initial_scratch is not None else DEFAULT_SCRATCH
        self.initial_ssh_key = Path(initial_ssh_key) if initial_ssh_key is not None else default_ssh_key_path(self.root)
        self.initial_uart = initial_uart or 'auto'
        self._supports_pkg_flags_override = supports_pkg_flags_override
        self._serial_ports_override = serial_ports_override

        self.active_profile: str = initial_profile or ('full' if initial_with_tx else 'default')
        if initial_packages:
            self.active_profile = 'custom'
            seed = list(initial_packages)
        else:
            prof = self.catalog.get_profile(self.active_profile)
            seed = list(prof.packages) if prof else self.catalog.default_selection()
        if initial_with_tx and 'tx' not in seed:
            seed.append('tx')

        self.selection_result: SelectionResult = self.catalog.resolve_selection(seed)
        self.selected_ids: set[str] = set(self.selection_result.resolved_ids)
        self.budget_report: BudgetReport = self.catalog.estimate_squashfs_budget(self.selection_result.resolved_ids)
        self._feedback_message: str = f'Catalog loaded from {self.catalog.source} ({len(self.catalog.list_packages())} packages).'
        self._build_runner = AsyncCommandRunner(runner_override=runner_override)
        self._ota_runner = AsyncCommandRunner(runner_override=runner_override)
        self._serial_runner = AsyncCommandRunner(runner_override=runner_override)
        self._discovered_ports: list[tuple[str, str, bool]] = []

    @property
    def supports_pkg_flags(self) -> bool:
        if self._supports_pkg_flags_override is not None:
            return self._supports_pkg_flags_override
        return self.catalog.has_pkg_manager

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)

        profile_options = [(f'{p.id} — {p.name}', p.id) for p in self.catalog.list_profiles()]
        profile_options.append(('custom — Manual selection', 'custom'))
        initial_profile_val = (
            self.active_profile if any(v == self.active_profile for _, v in profile_options) else 'custom'
        )
        initial_tx = self.catalog.selection_includes_tx(self.selected_ids)

        with TabbedContent(initial=self.initial_tab, id='main-tabs'):
            # 1. PACKAGES TAB
            with TabPane('1. Packages', id='tab-packages'):
                with Horizontal(classes='section-row'):
                    yield Label('Profile Preset:', classes='field-label')
                    yield Select(
                        profile_options,
                        value=initial_profile_val,
                        allow_blank=False,
                        type_to_search=False,
                        id='pkg-profile-select',
                        classes='field-select',
                    )
                    yield Button('Toggle Selected', variant='primary', id='btn-pkg-toggle')
                    yield Button('Reset Default', variant='default', id='btn-pkg-reset')
                yield BudgetBar(id='pkg-budget-bar')
                yield Static(self._feedback_message, id='pkg-feedback', classes='feedback-box')
                yield Static(format_package_header(), id='pkg-list-header', classes='pkg-list-header')
                yield PackageSelectionList(id='pkg-list')

            # 2. BUILD TAB
            with TabPane('2. Build', id='tab-build'):
                with VerticalScroll(classes='tab-scroll'):
                    with Horizontal(classes='section-row'):
                        yield Label('Build Mode:', classes='field-label')
                        yield Select(
                            [
                                ('Unit Cross-Build (tools/sandbox_deploy.py build)', 'unit'),
                                ('Host Tools & Decoders (build.py host)', 'host'),
                                ('Full Image / Buildroot / Kernel (build.py)', 'full'),
                            ],
                            value=self.initial_build_mode,
                            allow_blank=False,
                            type_to_search=False,
                            id='build-mode-select',
                            classes='field-select',
                        )
                        yield Label('Full Target:', classes='field-label')
                        yield Select(
                            [(f'{k} — {desc}', k) for k, desc in FULL_BUILD_PRESETS],
                            value='all',
                            allow_blank=False,
                            type_to_search=False,
                            id='build-target-select',
                            classes='field-select',
                        )
                    with Horizontal(classes='section-row'):
                        yield Label('Container:', classes='field-label')
                        yield Select(
                            [
                                ('Auto (native Linux / container elsewhere)', 'auto'),
                                ('--docker (force Docker/Podman)', 'docker'),
                                ('--native (force local Linux)', 'native'),
                            ],
                            value='auto',
                            allow_blank=False,
                            type_to_search=False,
                            id='build-container-select',
                            classes='field-select',
                        )
                        yield Label('--jobs:', classes='field-label')
                        yield Input(value='', placeholder='auto', id='build-jobs', classes='field-input')
                    with Horizontal(classes='section-row'):
                        with Horizontal(classes='switch-pair'):
                            yield Label('--with-tx')
                            yield Switch(value=initial_tx, id='build-with-tx')
                        with Horizontal(classes='switch-pair'):
                            yield Label('Clean first')
                            yield Switch(value=False, id='build-clean')
                        with Horizontal(classes='switch-pair'):
                            yield Label('Dry-run')
                            yield Switch(value=False, id='build-dry-run')
                    yield Static('', id='build-pkg-summary', classes='feedback-box')
                    yield Static('', id='build-cmd-preview', classes='cmd-preview')
                    with Horizontal(classes='action-bar'):
                        yield Button('Run Build', variant='success', id='btn-build-run')
                        yield Button('Cancel', variant='error', id='btn-build-cancel', disabled=True)
                    yield StatusBanner('Ready — configure build options and press Run Build.', id='build-banner')
                    yield RichLog(id='build-log', highlight=True, markup=False, wrap=True)

            # 3. OTA DEPLOY TAB
            with TabPane('3. OTA Deploy', id='tab-ota'):
                with VerticalScroll(classes='tab-scroll'):
                    yield BudgetBar(id='ota-budget-bar')
                    yield SafetyGateList(id='ota-gates')
                    with Horizontal(classes='section-row'):
                        yield Label('Target Host:', classes='field-label')
                        yield Input(value=self.initial_ota_host, id='ota-host', classes='field-input')
                        yield Label('SSH Key:', classes='field-label')
                        yield Input(value=str(self.initial_ssh_key), id='ota-key', classes='field-input-wide')
                        yield Label('Scratch:', classes='field-label')
                        yield Input(value=str(self.initial_scratch), id='ota-scratch', classes='field-input-wide')
                    with Horizontal(classes='section-row'):
                        with Horizontal(classes='switch-pair'):
                            yield Label('Prune unselected')
                            yield Switch(value=False, id='ota-prune')
                        with Horizontal(classes='switch-pair'):
                            yield Label('--no-reboot (safe stage)')
                            yield Switch(value=True, id='ota-no-reboot')
                        with Horizontal(classes='switch-pair'):
                            yield Label('--with-tx')
                            yield Switch(value=initial_tx, id='ota-with-tx')
                        with Horizontal(classes='switch-pair'):
                            yield Label('Dry-run')
                            yield Switch(value=False, id='ota-dry-run')
                    yield Static('', id='ota-cmd-preview', classes='cmd-preview')
                    with Horizontal(classes='action-bar'):
                        yield Button('Pack SquashFS', variant='primary', id='btn-ota-pack')
                        yield Button('Push OTA', variant='warning', id='btn-ota-push')
                        yield Button('Build + Pack + Push', variant='warning', id='btn-ota-all')
                        yield Button('Verify OTA Status', variant='default', id='btn-ota-verify')
                        yield Button('Confirm Running OTA', variant='success', id='btn-ota-confirm')
                        yield Button('Refresh Gates', variant='default', id='btn-ota-refresh')
                        yield Button('Cancel', variant='error', id='btn-ota-cancel', disabled=True)
                    yield StatusBanner(
                        'Ready — strictly delegates to `uv run tools/sandbox_deploy.py`.',
                        id='ota-banner',
                    )
                    yield RichLog(id='ota-log', highlight=True, markup=False, wrap=True)

            # 4. SERIAL FLASH TAB
            with TabPane('4. Serial Flash', id='tab-serial'):
                with VerticalScroll(classes='tab-scroll'):
                    with Horizontal(classes='section-row'):
                        yield Label('Workflow:', classes='field-label')
                        yield Select(
                            [
                                ('init/flash.py — Flash / Update / Recovery', 'flash'),
                                ('init/install.py — First-Time Backup & Install', 'install'),
                                ('init/provision — Provision Per-Unit Rootfs', 'provision'),
                            ],
                            value='flash',
                            allow_blank=False,
                            type_to_search=False,
                            id='serial-tool-select',
                            classes='field-select',
                        )
                        yield Label('Flash Target:', classes='field-label')
                        yield Select(
                            [
                                ('--system (Kernel FIT + Rootfs)', 'system'),
                                ('--rootfs (Rootfs only)', 'rootfs'),
                                ('--fit (Kernel FIT only)', 'fit'),
                                ('--loader (U-Boot loader)', 'loader'),
                                ('--recovery (RAM recovery, write-free)', 'recovery'),
                                ('--detect-only (Probe console state)', 'detect-only'),
                                ('--bundle (w1700k-update.tar over SSH)', 'bundle'),
                                ('--durable (Erase durable storage)', 'durable'),
                            ],
                            value='system',
                            allow_blank=False,
                            type_to_search=False,
                            id='serial-flash-action',
                            classes='field-select',
                        )
                    with Horizontal(classes='section-row'):
                        yield Label('Serial Port (115200 8N1):', classes='field-label')
                        yield Select(
                            [('auto — Auto-detect USB UART', 'auto')],
                            value='auto',
                            allow_blank=False,
                            type_to_search=False,
                            id='serial-port-select',
                            classes='field-select',
                        )
                        yield Button('Refresh Ports', variant='default', id='btn-serial-refresh')
                        yield Label('Manual Override:', classes='field-label')
                        yield Input(
                            value='' if self.initial_uart == 'auto' else self.initial_uart,
                            placeholder='/dev/ttyUSB0',
                            id='serial-port-manual',
                            classes='field-input',
                        )
                    with Horizontal(classes='section-row'):
                        yield Label('Host IP:', classes='field-label')
                        yield Input(value=DEFAULT_HOST_IP, id='serial-host-ip', classes='field-input')
                        yield Label('Device IP:', classes='field-label')
                        yield Input(value=DEFAULT_DEVICE_IP, id='serial-device-ip', classes='field-input')
                        yield Label('Transport:', classes='field-label')
                        yield Select(
                            [
                                ('tftp (UDP 69/7071)', 'tftp'),
                                ('serial (Kermit loadb, no root)', 'serial'),
                            ],
                            value='tftp',
                            allow_blank=False,
                            type_to_search=False,
                            id='serial-transport',
                            classes='field-select',
                        )
                    with Horizontal(classes='section-row'):
                        yield Label('Unit Serial:', classes='field-label')
                        yield Input(value='', placeholder='optional (required for provision)', id='serial-unit', classes='field-input')
                        yield Label('Bundle/Image:', classes='field-label')
                        yield Input(value='', placeholder='platform/build/images/w1700k-update.tar', id='serial-bundle', classes='field-input-wide')
                        yield Label('Auth Key:', classes='field-label')
                        yield Input(value='', placeholder='default ~/.ssh/id_ed25519.pub', id='serial-auth-key', classes='field-input-wide')
                    with Horizontal(classes='section-row'):
                        with Horizontal(classes='switch-pair'):
                            yield Label('--ssh')
                            yield Switch(value=False, id='serial-ssh')
                        with Horizontal(classes='switch-pair'):
                            yield Label('--no-boot')
                            yield Switch(value=False, id='serial-no-boot')
                        with Horizontal(classes='switch-pair'):
                            yield Label('--no-rollback')
                            yield Switch(value=False, id='serial-no-rollback')
                        with Horizontal(classes='switch-pair'):
                            yield Label('--backup-only')
                            yield Switch(value=False, id='serial-backup-only')
                        with Horizontal(classes='switch-pair'):
                            yield Label('--enable-ble')
                            yield Switch(value=False, id='serial-enable-ble')
                        with Horizontal(classes='switch-pair'):
                            yield Label('--enable-gps')
                            yield Switch(value=False, id='serial-enable-gps')
                        with Horizontal(classes='switch-pair'):
                            yield Label('--no-login-key')
                            yield Switch(value=False, id='serial-no-login-key')
                        with Horizontal(classes='switch-pair'):
                            yield Label('Dry-run')
                            yield Switch(value=True, id='serial-dry-run')
                    yield Static('', id='serial-cmd-preview', classes='cmd-preview')
                    with Horizontal(classes='action-bar'):
                        yield Button('Run Serial Operation', variant='warning', id='btn-serial-run')
                        yield Button('Cancel', variant='error', id='btn-serial-cancel', disabled=True)
                    yield StatusBanner(
                        'Ready — Dry-run is enabled by default; live runs require confirmation.',
                        id='serial-banner',
                    )
                    yield RichLog(id='serial-log', highlight=True, markup=False, wrap=True)

        yield Footer()

    def on_mount(self) -> None:
        self._populate_package_list()
        self._refresh_serial_ports()
        self._sync_all_views()
        if self.initial_tab == 'tab-packages':
            self.query_one('#pkg-list', PackageSelectionList).focus()

    # ---- Navigation & global actions --------------------------------------------------------

    def action_switch_tab(self, tab_id: str) -> None:
        tabs = self.query_one('#main-tabs', TabbedContent)
        tabs.active = tab_id

    def action_refresh_state(self) -> None:
        self._refresh_serial_ports()
        self._sync_all_views()

    async def on_unmount(self) -> None:
        await self._build_runner.cancel()
        await self._ota_runner.cancel()
        await self._serial_runner.cancel()

    # ---- Package selection state ------------------------------------------------------------

    def _populate_package_list(self) -> None:
        pkg_list = self.query_one('#pkg-list', PackageSelectionList)
        pkgs = self.catalog.list_packages()
        full_budget = self.catalog.estimate_squashfs_budget([p.id for p in pkgs])
        per_pkg = full_budget.per_package_bytes
        required_ids = {pkg.id for pkg in pkgs if pkg.required}
        selections: list[Selection[str]] = []
        for pkg in pkgs:
            selected = pkg.id in self.selected_ids or pkg.required
            size_val = (
                full_budget.base_bytes if pkg.id == 'base'
                else per_pkg.get(pkg.id, pkg.est_squashfs_bytes)
            )
            selections.append(
                Selection(
                    format_package_row(pkg, size_val),
                    pkg.id,
                    initial_state=selected,
                    id=f'pkg-opt-{pkg.id}',
                    disabled=False,
                )
            )
        prev_highlighted = pkg_list.highlighted
        pkg_list.set_required_ids(required_ids)
        with pkg_list.prevent(SelectionList.SelectedChanged, SelectionList.SelectionToggled):
            pkg_list.clear_options()
            pkg_list.add_options(selections)
        if prev_highlighted is not None and 0 <= prev_highlighted < len(selections):
            pkg_list.highlighted = prev_highlighted
        else:
            first_optional = next((idx for idx, pkg in enumerate(pkgs) if not pkg.required), 0 if pkgs else None)
            if first_optional is not None:
                pkg_list.highlighted = first_optional

    def _sync_package_list(self) -> None:
        pkg_list = self.query_one('#pkg-list', PackageSelectionList)
        pkgs = self.catalog.list_packages()
        if pkg_list.option_count != len(pkgs):
            self._populate_package_list()
            return
        with pkg_list.prevent(SelectionList.SelectedChanged, SelectionList.SelectionToggled):
            for pkg in pkgs:
                if pkg.id in self.selected_ids or pkg.required:
                    pkg_list.select(pkg.id)
                else:
                    pkg_list.deselect(pkg.id)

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
        self._feedback_message = ' '.join(notes)
        self._sync_tx_switches(self.catalog.selection_includes_tx(self.selected_ids))
        self._sync_all_views()

    def toggle_package(self, pkg_id: str) -> None:
        pkg = self.catalog.get_package(pkg_id)
        if pkg is None:
            return
        if pkg.required:
            self._feedback_message = f'Required package cannot be deselected: {pkg.id} ({pkg.name}).'
            self.query_one('#pkg-feedback', Static).update(self._feedback_message)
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

        self._feedback_message = ' '.join(notes)
        self._sync_tx_switches(self.catalog.selection_includes_tx(self.selected_ids))
        self._sync_all_views()

    def _sync_tx_switches(self, enabled: bool) -> None:
        build_tx = self.query_one('#build-with-tx', Switch)
        ota_tx = self.query_one('#ota-with-tx', Switch)
        with build_tx.prevent(Switch.Changed):
            build_tx.value = enabled
        with ota_tx.prevent(Switch.Changed):
            ota_tx.value = enabled

    def _sync_all_views(self) -> None:
        self.budget_report = self.catalog.estimate_squashfs_budget(self.selection_result.resolved_ids)
        self._sync_package_list()
        self.query_one('#pkg-budget-bar', BudgetBar).update_budget(self.budget_report)
        self.query_one('#ota-budget-bar', BudgetBar).update_budget(self.budget_report)
        self.query_one('#pkg-feedback', Static).update(self._feedback_message)

        # Enforce hard 7,618,560 B NAND UBI cap: disable Pack/OTA buttons when over cap!
        over_cap = self.budget_report.exceeds_cap or bool(self.selection_result.conflicts)
        ota_busy = self._ota_runner.running
        self.query_one('#btn-ota-pack', Button).disabled = over_cap or ota_busy
        self.query_one('#btn-ota-push', Button).disabled = over_cap or ota_busy
        self.query_one('#btn-ota-all', Button).disabled = over_cap or ota_busy

        # Update build package summary
        targets = self.catalog.build_targets_for(self.selection_result.resolved_ids)
        self.query_one('#build-pkg-summary', Static).update(
            f'Selected profile: {self.active_profile} | '
            f'Packages ({len(self.selection_result.resolved_ids)}): {", ".join(self.selection_result.resolved_ids)} | '
            f'Targets: {", ".join(targets) or "none"}'
        )

        # Refresh OTA safety gates
        scratch_raw = self.query_one('#ota-scratch', Input).value.strip()
        scratch_path = Path(scratch_raw) if scratch_raw else self.initial_scratch
        gates = inspect_ota_safety_gates(
            scratch_path,
            self.budget_report.projected_bytes,
            hard_limit=self.budget_report.hard_limit,
            rollback_threshold=self.budget_report.rollback_threshold,
        )
        self.query_one('#ota-gates', SafetyGateList).update_gates(gates)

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
        with_tx = self.query_one('#build-with-tx', Switch).value
        clean_first = self.query_one('#build-clean', Switch).value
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

    def current_ota_spec(self, action: str = 'pack') -> CommandSpec:
        host = self.query_one('#ota-host', Input).value
        key = self.query_one('#ota-key', Input).value
        scratch = self.query_one('#ota-scratch', Input).value
        with_tx = self.query_one('#ota-with-tx', Switch).value
        no_reboot = self.query_one('#ota-no-reboot', Switch).value
        prune = self.query_one('#ota-prune', Switch).value
        return ota_command(
            action,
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
            no_login_key=self.query_one('#serial-no-login-key', Switch).value,
            flash_action=str(self.query_one('#serial-flash-action', Select).value),
            flash_ssh=self.query_one('#serial-ssh', Switch).value,
            no_boot=self.query_one('#serial-no-boot', Switch).value,
            no_rollback=self.query_one('#serial-no-rollback', Switch).value,
            bundle_path=self.query_one('#serial-bundle', Input).value,
            expect_serial=self.query_one('#serial-unit', Input).value if tool == 'install' else None,
            backup_only=self.query_one('#serial-backup-only', Switch).value,
            enable_ble=self.query_one('#serial-enable-ble', Switch).value,
            enable_gps=self.query_one('#serial-enable-gps', Switch).value,
            root=self.root,
        )

    def _refresh_build_preview(self) -> None:
        preview = self.query_one('#build-cmd-preview', Static)
        try:
            spec = self.current_build_spec()
            preview.update(f'Command preview: {spec.display}')
        except ValueError as exc:
            preview.update(f'[bold red]Invalid build option:[/] {exc}')

    def _refresh_ota_preview(self) -> None:
        preview = self.query_one('#ota-cmd-preview', Static)
        try:
            pack_spec = self.current_ota_spec('pack')
            push_spec = self.current_ota_spec('push')
            preview.update(
                f'Pack preview: {pack_spec.display}\n'
                f'Push preview: {push_spec.display}'
            )
        except ValueError as exc:
            preview.update(f'[bold red]Invalid OTA option:[/] {exc}')

    def _refresh_serial_preview(self) -> None:
        preview = self.query_one('#serial-cmd-preview', Static)
        try:
            spec = self.current_serial_spec()
            preview.update(f'Command preview: {spec.display}')
        except ValueError as exc:
            preview.update(f'[bold red]Invalid serial option:[/] {exc}')

    def _refresh_serial_ports(self) -> None:
        ports = (
            list(self._serial_ports_override)
            if self._serial_ports_override is not None
            else discover_serial_ports(self.root)
        )
        self._discovered_ports = ports
        options: list[tuple[str, str]] = [('auto — Auto-detect USB UART', 'auto')]
        for dev, desc, is_usb in ports:
            tag = ' [USB]' if is_usb else ''
            label = f'{dev} — {desc}{tag}' if desc else f'{dev}{tag}'
            options.append((label, dev))
        sel = self.query_one('#serial-port-select', Select)
        current = sel.value
        with sel.prevent(Select.Changed):
            sel.set_options(options)
            valid_values = {v for _, v in options}
            if current in valid_values:
                sel.value = current
            elif self.initial_uart in valid_values:
                sel.value = self.initial_uart
            else:
                sel.value = 'auto'

    # ---- Textual Event Handlers -------------------------------------------------------------

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action == 'select_list_option':
            focused = self.focused
            if isinstance(focused, OptionList) and not isinstance(focused, SelectionList):
                if getattr(focused, '_search_query', ''):
                    return False
                return True
            return False
        return True

    def action_select_list_option(self) -> None:
        focused = self.focused
        if isinstance(focused, OptionList) and not isinstance(focused, SelectionList):
            focused.action_select()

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
        elif sid in ('build-mode-select', 'build-target-select', 'build-container-select'):
            self._refresh_build_preview()
        elif sid in ('serial-tool-select', 'serial-flash-action', 'serial-port-select', 'serial-transport'):
            self._refresh_serial_preview()

    def on_switch_changed(self, event: Switch.Changed) -> None:
        sw_id = event.switch.id or ''
        if sw_id.startswith('build-'):
            self._refresh_build_preview()
        elif sw_id.startswith('ota-'):
            self._refresh_ota_preview()
        elif sw_id.startswith('serial-'):
            self._refresh_serial_preview()

    def on_input_changed(self, event: Input.Changed) -> None:
        in_id = event.input.id or ''
        if in_id.startswith('build-'):
            self._refresh_build_preview()
        elif in_id.startswith('ota-'):
            self._refresh_ota_preview()
            if in_id == 'ota-scratch':
                self._sync_all_views()
        elif in_id.startswith('serial-'):
            self._refresh_serial_preview()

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
            self.apply_profile('default')
            return

        # Build tab
        if bid == 'btn-build-run':
            await self._trigger_build()
            return
        if bid == 'btn-build-cancel':
            await self._build_runner.cancel()
            return

        # OTA tab
        if bid == 'btn-ota-refresh':
            self._sync_all_views()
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

        # Serial tab
        if bid == 'btn-serial-refresh':
            self._refresh_serial_ports()
            self._refresh_serial_preview()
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
        dry_run = self.query_one('#build-dry-run', Switch).value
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

        dry_run = self.query_one('#ota-dry-run', Switch).value
        if spec.dangerous and not dry_run:
            notes = (
                f'Projected SquashFS: {format_bytes(self.budget_report.projected_bytes)} '
                f'({self.budget_report.projected_bytes:,} / {self.budget_report.hard_limit:,} B)\n'
                'All 4 pre-flash safety gates are enforced by tools/sandbox_deploy.py.'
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
                key_path=self.query_one('#ota-key', Input).value,
                confirm=confirm,
                root=self.root,
            )
        except ValueError as exc:
            banner.set_state('fail', f'Invalid OTA verify configuration: {exc}')
            return

        dry_run = self.query_one('#ota-dry-run', Switch).value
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

        dry_run = self.query_one('#serial-dry-run', Switch).value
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

    async def _run_channel_command(self, channel: str, spec: CommandSpec, *, dry_run: bool) -> RunResult:
        runner_map = {
            'build': self._build_runner,
            'ota': self._ota_runner,
            'serial': self._serial_runner,
        }
        runner = runner_map[channel]
        log = self.query_one(f'#{channel}-log', RichLog)
        banner = self.query_one(f'#{channel}-banner', StatusBanner)
        cancel_btn = self.query_one(f'#btn-{channel}-cancel', Button)

        log.clear()
        log.write(f'>>> {spec.display}')
        banner.set_state('running', f'Running: {spec.label} ...')
        cancel_btn.disabled = False
        self._set_channel_buttons_busy(channel, True)

        try:
            result = await runner.run(spec, log.write, dry_run=dry_run)
        finally:
            cancel_btn.disabled = True
            self._set_channel_buttons_busy(channel, False)

        if result.dry_run:
            banner.set_state('warn', f'DRY-RUN COMPLETE (exit 0): {spec.label}')
        elif result.cancelled:
            banner.set_state('warn', f'CANCELLED (exit {result.returncode}): {spec.label}')
        elif result.returncode == 0:
            banner.set_state('ok', f'SUCCESS (exit 0): {spec.label}')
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
            self.query_one('#btn-ota-pack', Button).disabled = busy or over_cap
            self.query_one('#btn-ota-push', Button).disabled = busy or over_cap
            self.query_one('#btn-ota-all', Button).disabled = busy or over_cap
            self.query_one('#btn-ota-verify', Button).disabled = busy
            self.query_one('#btn-ota-confirm', Button).disabled = busy
        elif channel == 'serial':
            self.query_one('#btn-serial-run', Button).disabled = busy
