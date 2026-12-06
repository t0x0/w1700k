# SPDX-License-Identifier: MIT
"""Reusable Textual widgets for the W1700K TUI."""
from __future__ import annotations

from typing import Iterable

from rich.segment import Segment
from rich.style import Style
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.strip import Strip
from textual.widgets import Button, ProgressBar, SelectionList, Static
from textual.widgets.option_list import OptionDoesNotExist

from .catalog import BudgetReport, PackageInfo, format_bytes
from .commands import CommandSpec, SafetyGateStatus


def _clip_col(text: str, width: int) -> str:
    """Fit text into a fixed column width with single-char ellipsis if needed."""
    if len(text) <= width:
        return text.ljust(width)
    if width <= 1:
        return text[:width]
    return text[: width - 1] + '…'


def format_package_header() -> Text:
    """Return column-aligned header matching PackageSelectionList rows."""
    header = (
        f'{"Sel":<4}'
        f'{"ID":<10} '
        f'{"Name":<41} '
        f'{"Category":<12} '
        f'{"Req":<6} '
        f'{"RF":<2} '
        f'{"Ports":<19} '
        f'{"Depends":<15} '
        f'{"Est. Size":>9}'
    )
    return Text(header)


def format_package_row(pkg: PackageInfo, size_bytes: int) -> Text:
    """Format a package metadata row as plain Rich Text (never parsed as markup)."""
    req_badge = '(req)' if pkg.required else ('OPT-IN' if pkg.opt_in else 'opt')
    radio_badge = 'RF' if pkg.radio_owner else '—'
    size_str = format_bytes(size_bytes) if size_bytes else '0 B'
    row = (
        f'{_clip_col(pkg.id, 10)} '
        f'{_clip_col(pkg.name, 41)} '
        f'{_clip_col(pkg.category, 12)} '
        f'{_clip_col(req_badge, 6)} '
        f'{_clip_col(radio_badge, 2)} '
        f'{_clip_col(pkg.ports_display, 19)} '
        f'{_clip_col(pkg.depends_display, 15)} '
        f'{size_str:>9}'
    )
    return Text(row)


class PackageSelectionList(SelectionList[str]):
    """Native Textual SelectionList with unmistakable [✓] / [ ] checkboxes and required-row lock."""

    CHECKED_GLYPH = '[✓]'
    UNCHECKED_GLYPH = '[ ]'

    BINDINGS = [
        Binding('space', 'select', 'Toggle', show=True),
    ]

    COMPONENT_CLASSES = SelectionList.COMPONENT_CLASSES | {
        'selection-list--button-required',
    }

    DEFAULT_CSS = """
    PackageSelectionList {
        height: 1fr;
        min-height: 10;
        border: solid $primary;
        padding: 0 1;
        background: $surface;
        margin-bottom: 1;
    }
    PackageSelectionList:focus {
        border: solid $accent;
    }
    PackageSelectionList > .option-list--option-disabled {
        color: $text-muted;
    }
    PackageSelectionList > .selection-list--button {
        color: $text;
        background: $panel;
    }
    PackageSelectionList > .selection-list--button-highlighted {
        color: $text;
        background: $panel;
        text-style: bold;
    }
    PackageSelectionList > .selection-list--button-selected {
        color: $text-success;
        background: $panel;
        text-style: bold;
    }
    PackageSelectionList > .selection-list--button-selected-highlighted {
        color: $text-success;
        background: $panel;
        text-style: bold;
    }
    PackageSelectionList > .selection-list--button-required {
        color: $text-warning;
        background: $panel;
        text-style: bold;
    }
    PackageSelectionList:ansi > .selection-list--button {
        color: $text;
        background: $panel;
    }
    PackageSelectionList:ansi > .selection-list--button-highlighted {
        color: $text;
        background: $panel;
        text-style: bold;
    }
    PackageSelectionList:ansi > .selection-list--button-selected,
    PackageSelectionList:ansi > .selection-list--button-selected-highlighted {
        color: $success;
        background: $panel;
        text-style: bold;
    }
    PackageSelectionList:ansi > .selection-list--button-required {
        color: $warning;
        background: $panel;
        text-style: bold;
    }
    """

    def __init__(self, *selections, required_ids: Iterable[str] = (), **kwargs) -> None:
        super().__init__(*selections, **kwargs)
        self.required_ids: set[str] = set(required_ids)

    def set_required_ids(self, ids: Iterable[str]) -> None:
        self.required_ids = set(ids)
        self.refresh()

    def _get_left_gutter_width(self) -> int:
        return len(self.CHECKED_GLYPH) + 1  # '[✓] ' or '[ ] '

    def _toggle(self, value: str) -> bool:
        if value in self.required_ids:
            # Keep required packages locked selected while still notifying the app
            # so Space / Enter / click shows the required-package guard warning.
            self._select(value)
            if value in self._values:
                self._message_toggled(self._values[value])
            return False
        return super()._toggle(value)

    @property
    def highlighted_package_id(self) -> str | None:
        if self.highlighted is None:
            return None
        try:
            opt = self.get_option_at_index(self.highlighted)
        except OptionDoesNotExist:
            return None
        return str(opt.value)

    def render_line(self, y: int) -> Strip:
        line = super(SelectionList, self).render_line(y)
        _, scroll_y = self.scroll_offset
        selection_index = scroll_y + y
        try:
            selection = self.get_option_at_index(selection_index)
        except OptionDoesNotExist:
            return line

        is_selected = selection.value in self._selected
        is_highlighted = self.highlighted == selection_index
        is_required = str(selection.value) in self.required_ids or bool(selection.disabled)

        if is_required:
            component_style = 'selection-list--button-required'
        else:
            component_style = 'selection-list--button'
            if is_selected:
                component_style += '-selected'
            if is_highlighted:
                component_style += '-highlighted'

        underlying_style = (next(iter(line)).style if line else None) or self.rich_style
        meta = {'option': selection_index}
        button_style = self.get_component_rich_style(component_style) + Style(meta=meta)
        spacer_style = underlying_style + Style(meta=meta)
        glyph = self.CHECKED_GLYPH if (is_selected or is_required) else self.UNCHECKED_GLYPH

        row_segments = list(line)
        if is_required and not is_highlighted:
            muted_style = self.get_component_rich_style('option-list--option-disabled')
            row_segments = [
                Segment(
                    seg.text,
                    style=(seg.style + muted_style) if seg.style is not None else muted_style,
                    control=seg.control,
                )
                for seg in row_segments
            ]

        return Strip(
            [
                Segment(glyph, style=button_style),
                Segment(' ', style=spacer_style),
                *row_segments,
            ]
        )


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
    BudgetBar .budget-track-row {
        height: 1;
        width: 100%;
    }
    BudgetBar .budget-bound-start,
    BudgetBar .budget-bound-end {
        width: auto;
        height: 1;
        color: $text-muted;
        text-style: bold;
    }
    BudgetBar ProgressBar {
        width: 1fr;
        height: 1;
        padding: 0;
    }
    BudgetBar ProgressBar Bar {
        width: 1fr;
    }
    BudgetBar ProgressBar Bar > .bar--bar,
    BudgetBar ProgressBar Bar > .bar--complete {
        color: $primary;
        background: $foreground 45%;
    }
    BudgetBar.budget-ok ProgressBar Bar > .bar--bar,
    BudgetBar.budget-ok ProgressBar Bar > .bar--complete {
        color: $success;
        background: $foreground 45%;
    }
    BudgetBar.budget-warn ProgressBar Bar > .bar--bar,
    BudgetBar.budget-warn ProgressBar Bar > .bar--complete {
        color: $warning;
        background: $foreground 45%;
    }
    BudgetBar.budget-fail ProgressBar Bar > .bar--bar,
    BudgetBar.budget-fail ProgressBar Bar > .bar--complete {
        color: $error;
        background: $foreground 45%;
    }
    BudgetBar .budget-meta {
        height: auto;
        color: $text-muted;
    }
    """

    def __init__(self, *, id: str | None = None) -> None:
        super().__init__(id=id)
        self._last_report: BudgetReport | None = None

    def compose(self) -> ComposeResult:
        yield Static('SquashFS Budget: calculating...', classes='budget-header')
        with Horizontal(classes='budget-track-row'):
            yield Static('0% (0 B) ▕', classes='budget-bound-start')
            yield ProgressBar(total=100, show_eta=False, show_percentage=False)
            yield Static('▏ 100% (7.27 MiB cap)', classes='budget-bound-end')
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

        self.query_one('.budget-bound-start', Static).update('0% (0 B) ▕')
        self.query_one('.budget-bound-end', Static).update(
            f'▏ 100% ({format_bytes(report.hard_limit)} cap)'
        )

        bar = self.query_one(ProgressBar)
        bar.update(total=100, progress=min(100.0, max(0.0, report.pct_of_cap)))

        meta = self.query_one('.budget-meta', Static)
        rem_label = (
            f'OVER by {format_bytes(-report.remaining_bytes)}'
            if report.remaining_bytes < 0
            else f'UBI headroom {format_bytes(report.remaining_bytes)}'
        )
        rb_pct = (100.0 * report.rollback_threshold / report.hard_limit) if report.hard_limit > 0 else 0.0
        rb_label = (
            f'Rollback margin +{format_bytes(report.rollback_margin_bytes)}'
            if report.rollback_margin_bytes >= 0
            else f'Above 5.5 MiB rollback cap by {format_bytes(-report.rollback_margin_bytes)}'
        )
        meta.update(
            f'Base {format_bytes(report.base_bytes)} + Packages {format_bytes(report.packages_bytes)} | '
            f'{rem_label} | {rb_label} (threshold {report.rollback_threshold:,} B / {rb_pct:.1f}%)'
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
