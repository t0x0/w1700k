# SPDX-License-Identifier: MIT
"""Reusable Textual widgets for the W1700K TUI."""
from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, ProgressBar, Static

from .catalog import BudgetReport, format_bytes
from .commands import CommandSpec, SafetyGateStatus


class BudgetBar(Vertical):
    """Live SquashFS Size Budget Bar vs 7,618,560 B NAND UBI cap & ~5.5 MiB rollback threshold."""

    DEFAULT_CSS = """
    BudgetBar {
        height: auto;
        border: round $primary;
        padding: 0 1;
        margin: 0 0 1 0;
        background: $surface;
    }
    BudgetBar.budget-ok {
        border: round $success;
    }
    BudgetBar.budget-warn {
        border: round $warning;
    }
    BudgetBar.budget-fail {
        border: round $error;
    }
    BudgetBar .budget-header {
        height: auto;
        text-style: bold;
    }
    BudgetBar .budget-meta {
        height: auto;
        color: $text-muted;
    }
    BudgetBar ProgressBar {
        width: 100%;
        padding: 0;
    }
    """

    def __init__(self, *, id: str | None = None) -> None:
        super().__init__(id=id)
        self._last_report: BudgetReport | None = None

    def compose(self) -> ComposeResult:
        yield Static('SquashFS Budget: calculating...', classes='budget-header')
        yield ProgressBar(total=100, show_eta=False, show_percentage=True)
        yield Static('', classes='budget-meta')

    @property
    def last_report(self) -> BudgetReport | None:
        return self._last_report

    def update_budget(self, report: BudgetReport) -> None:
        self._last_report = report
        self.remove_class('budget-ok', 'budget-warn', 'budget-fail')
        if report.exceeds_cap:
            self.add_class('budget-fail')
            badge = '[bold red]EXCEEDS NAND UBI CAP — PACK/OTA BLOCKED[/]'
        elif report.rollback_warn:
            self.add_class('budget-warn')
            badge = '[bold yellow]ROLLBACK WARN (>5.5 MiB W25N04LV — use --no-rollback)[/]'
        else:
            self.add_class('budget-ok')
            badge = '[bold green]OK — ROLLBACK-SAFE[/]'

        header = self.query_one('.budget-header', Static)
        header.update(
            f'SquashFS Budget: {format_bytes(report.projected_bytes)} '
            f'({report.projected_bytes:,} / {report.hard_limit:,} B, {report.pct_of_cap:.1f}%)  {badge}'
        )

        bar = self.query_one(ProgressBar)
        bar.update(total=100, progress=min(100.0, max(0.0, report.pct_of_cap)))

        meta = self.query_one('.budget-meta', Static)
        rem_label = (
            f'OVER by {format_bytes(-report.remaining_bytes)}'
            if report.remaining_bytes < 0
            else f'UBI headroom {format_bytes(report.remaining_bytes)}'
        )
        rb_label = (
            f'Rollback margin +{format_bytes(report.rollback_margin_bytes)}'
            if report.rollback_margin_bytes >= 0
            else f'Above 5.5 MiB rollback cap by {format_bytes(-report.rollback_margin_bytes)}'
        )
        meta.update(
            f'Base {format_bytes(report.base_bytes)} + Packages {format_bytes(report.packages_bytes)} | '
            f'{rem_label} | {rb_label} (threshold {report.rollback_threshold:,} B)'
        )


class StatusBanner(Static):
    """Color-coded execution status & exit-code banner."""

    DEFAULT_CSS = """
    StatusBanner {
        height: auto;
        padding: 0 1;
        margin: 0 0 1 0;
        border: solid $panel;
        background: $surface;
    }
    StatusBanner.status-idle {
        border: solid $panel;
        color: $text-muted;
    }
    StatusBanner.status-running {
        border: solid $accent;
        color: $accent;
        text-style: bold;
    }
    StatusBanner.status-ok {
        border: solid $success;
        color: $success;
        text-style: bold;
    }
    StatusBanner.status-warn {
        border: solid $warning;
        color: $warning;
        text-style: bold;
    }
    StatusBanner.status-fail {
        border: solid $error;
        color: $error;
        text-style: bold;
    }
    """

    def set_state(self, state: str, message: str) -> None:
        self.remove_class('status-idle', 'status-running', 'status-ok', 'status-warn', 'status-fail')
        css_map = {
            'idle': 'status-idle',
            'running': 'status-running',
            'ok': 'status-ok',
            'warn': 'status-warn',
            'fail': 'status-fail',
        }
        self.add_class(css_map.get(state, 'status-idle'))
        self.update(message)


class SafetyGateList(Static):
    """Displays live status of the 4 pre-flash OTA safety gates."""

    DEFAULT_CSS = """
    SafetyGateList {
        height: auto;
        border: round $primary;
        padding: 0 1;
        margin: 0 0 1 0;
        background: $surface;
    }
    """

    def update_gates(self, gates: list[SafetyGateStatus]) -> None:
        icons = {
            'pass': '[bold green][PASS][/]',
            'warn': '[bold yellow][WARN][/]',
            'fail': '[bold red][FAIL][/]',
            'pending': '[dim][INFO][/]',
        }
        lines = ['[bold]Pre-Flash Safety Gates (enforced by tools/sandbox_deploy.py):[/]']
        for gate in gates:
            icon = icons.get(gate.status, '[dim][INFO][/]')
            lines.append(f'  {icon} {gate.label} — {gate.detail}')
        self.update('\n'.join(lines))


class ConfirmCommandModal(ModalScreen[bool]):
    """Explicit confirmation dialog displaying the exact command before OTA push or serial flash."""

    BINDINGS = [
        ('escape', 'cancel', 'Cancel'),
    ]

    DEFAULT_CSS = """
    ConfirmCommandModal {
        align: center middle;
    }
    #confirm-dialog {
        width: 86;
        max-width: 95%;
        height: auto;
        border: thick $warning;
        background: $surface;
        padding: 1 2;
    }
    #confirm-title {
        text-style: bold;
        color: $warning;
        margin-bottom: 1;
    }
    #confirm-summary {
        margin-bottom: 1;
    }
    #confirm-cmd {
        border: solid $primary;
        background: $boost;
        padding: 1;
        margin-bottom: 1;
    }
    #confirm-notes {
        color: $text-muted;
        margin-bottom: 1;
    }
    #confirm-buttons {
        height: auto;
        align: right middle;
    }
    #confirm-buttons Button {
        margin-left: 1;
    }
    """

    def __init__(self, spec: CommandSpec, *, notes: str = '') -> None:
        super().__init__()
        self.spec = spec
        self.notes = notes

    def compose(self) -> ComposeResult:
        with Vertical(id='confirm-dialog'):
            yield Static(f'Confirm Operation: {self.spec.label}', id='confirm-title')
            yield Static(self.spec.summary, id='confirm-summary')
            yield Static(f'Exact CLI command:\n{self.spec.display}', id='confirm-cmd')
            if self.notes:
                yield Static(self.notes, id='confirm-notes')
            with Horizontal(id='confirm-buttons'):
                yield Button('Cancel', variant='default', id='btn-modal-cancel')
                yield Button('Confirm & Run', variant='warning', id='btn-modal-confirm')

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == 'btn-modal-confirm':
            self.dismiss(True)
        else:
            self.dismiss(False)

    def action_cancel(self) -> None:
        self.dismiss(False)
