# SPDX-License-Identifier: MIT
"""Reusable Textual widgets for the W1700K TUI."""
from __future__ import annotations

from typing import Iterable

from rich.segment import Segment
from rich.style import Style
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.content import Content
from textual.message import Message
from textual.screen import ModalScreen
from textual.strip import Strip
from textual.widgets import Button, Checkbox, Input, ProgressBar, SelectionList, Static, TextArea
from textual.widgets.option_list import OptionDoesNotExist

from .catalog import BudgetReport, PackageInfo, format_bytes
from .clipboard import (
    ClipboardCopyResult,
    copy_to_clipboard,
    read_from_clipboard,
    sanitize_single_line_paste,
)
from .commands import CommandSpec, SafetyGateStatus


def _clip_col(text: str, width: int) -> str:
    """Fit text into a fixed column width with single-char ellipsis if needed."""
    if len(text) <= width:
        return text.ljust(width)
    if width <= 1:
        return text[:width]
    return text[: width - 1] + '…'


def _column_layout(width: int) -> tuple[str, int]:
    """Choose responsive column tier and Name width for a given inner line width."""
    # Reserve 4 cols for checkbox prefix + 2 cols for vertical scrollbar when list overflows.
    text_w = max(54, int(width) - 6)
    if text_w < 84:
        # Compact tier (80x24): ID + Name + Tag + RF + Est. Size (size ALWAYS visible)
        return ('compact', max(14, text_w - 31))
    if text_w < 108:
        # Medium tier (100x30): adds Ports + Depends
        return ('medium', max(18, text_w - 57))
    # Wide tier (120x36+): adds Category + wider Ports/Depends (73 fixed cols)
    return ('wide', min(44, max(24, text_w - 73)))


def format_package_header(width: int = 120) -> Text:
    """Return width-responsive column header matching PackageSelectionList rows."""
    tier, name_w = _column_layout(width)
    if tier == 'compact':
        header = (
            f'{"Sel":<4}'
            f'{"ID":<10} '
            f'{"Name":<{name_w}} '
            f'{"Tag":<6} '
            f'{"RF":<2} '
            f'{"Est. Size":>9}'
        )
    elif tier == 'medium':
        header = (
            f'{"Sel":<4}'
            f'{"ID":<10} '
            f'{"Name":<{name_w}} '
            f'{"Tag":<6} '
            f'{"RF":<2} '
            f'{"Ports":<12} '
            f'{"Depends":<12} '
            f'{"Est. Size":>9}'
        )
    else:
        header = (
            f'{"Sel":<4}'
            f'{"ID":<10} '
            f'{"Name":<{name_w}} '
            f'{"Category":<9} '
            f'{"Tag":<6} '
            f'{"RF":<2} '
            f'{"Ports":<16} '
            f'{"Depends":<14} '
            f'{"Est. Size":>9}'
        )
    return Text(header)


def format_package_row(pkg: PackageInfo, size_bytes: int, width: int = 120) -> Text:
    """Format a width-responsive package row as plain Rich Text (never parsed as markup)."""
    tier, name_w = _column_layout(width)
    if pkg.required:
        tag_text = '(req)'
        tag_style = 'bold yellow'
    elif pkg.opt_in:
        tag_text = 'OPT-IN'
        tag_style = 'bold magenta'
    else:
        tag_text = 'opt'
        tag_style = ''

    radio_badge = 'RF' if pkg.radio_owner else '—'
    radio_style = 'bold cyan' if pkg.radio_owner else ''
    size_str = format_bytes(size_bytes) if size_bytes else '0 B'

    out = Text()
    out.append(f'{_clip_col(pkg.id, 10)} ')
    out.append(f'{_clip_col(pkg.name, name_w)} ')
    if tier == 'wide':
        out.append(f'{_clip_col(pkg.category, 9)} ')
    out.append(_clip_col(tag_text, 6), style=tag_style)
    out.append(' ')
    out.append(_clip_col(radio_badge, 2), style=radio_style)
    out.append(' ')
    if tier == 'medium':
        out.append(f'{_clip_col(pkg.ports_display, 12)} ')
        out.append(f'{_clip_col(pkg.depends_display, 12)} ')
    elif tier == 'wide':
        out.append(f'{_clip_col(pkg.ports_display, 16)} ')
        out.append(f'{_clip_col(pkg.depends_display, 14)} ')
    out.append(f'{size_str:>9}')
    return out


class PackageSelectionList(SelectionList[str]):
    """Native Textual SelectionList with unmistakable [✓] / [ ] checkboxes, Vim nav, and required-row lock."""

    CHECKED_GLYPH = '[✓]'
    UNCHECKED_GLYPH = '[ ]'

    BINDINGS = [
        Binding('space', 'select', 'Toggle', show=True),
        Binding('j', 'cursor_down', 'Down', show=False),
        Binding('k', 'cursor_up', 'Up', show=False),
    ]

    COMPONENT_CLASSES = SelectionList.COMPONENT_CLASSES | {
        'selection-list--button-required',
    }

    DEFAULT_CSS = """
    PackageSelectionList {
        height: 1fr;
        min-height: 4;
        border: solid $primary;
        padding: 0 1;
        background: $surface;
        margin-bottom: 0;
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
                    # Keep explicit badge styles (e.g. bold yellow '(req)') high-contrast
                    style=(muted_style + seg.style) if seg.style is not None else muted_style,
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
    """Live SquashFS Size Budget Bar vs 7,618,560 B NAND UBI cap & rollback threshold."""

    DEFAULT_CSS = """
    BudgetBar {
        height: auto;
        border: round $primary;
        padding: 0 1;
        margin: 0;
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
        height: 1;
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
    BudgetBar:ansi ProgressBar Bar > .bar--bar,
    BudgetBar:ansi ProgressBar Bar > .bar--complete {
        color: $primary;
        background: ansi_bright_black;
    }
    BudgetBar.budget-ok:ansi ProgressBar Bar > .bar--bar,
    BudgetBar.budget-ok:ansi ProgressBar Bar > .bar--complete {
        color: $success;
        background: ansi_bright_black;
    }
    BudgetBar.budget-warn:ansi ProgressBar Bar > .bar--bar,
    BudgetBar.budget-warn:ansi ProgressBar Bar > .bar--complete {
        color: $warning;
        background: ansi_bright_black;
    }
    BudgetBar.budget-fail:ansi ProgressBar Bar > .bar--bar,
    BudgetBar.budget-fail:ansi ProgressBar Bar > .bar--complete {
        color: $error;
        background: ansi_bright_black;
    }
    BudgetBar .budget-scale {
        height: 1;
        color: $text-muted;
    }
    BudgetBar .budget-meta {
        height: 1;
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
        yield Static('', classes='budget-scale')
        yield Static('', classes='budget-meta')

    @property
    def last_report(self) -> BudgetReport | None:
        return self._last_report

    def on_resize(self, _event: events.Resize) -> None:
        if self._last_report is not None:
            self._render_report(self._last_report)

    def update_budget(self, report: BudgetReport) -> None:
        self._last_report = report
        self._render_report(report)

    def _render_report(self, report: BudgetReport) -> None:
        self.remove_class('budget-ok', 'budget-warn', 'budget-fail')
        rb_mib = format_bytes(report.rollback_threshold)
        rb_mb = f'{report.rollback_threshold / 1_000_000:.2f} MB'
        rb_pct = (100.0 * report.rollback_threshold / report.hard_limit) if report.hard_limit > 0 else 0.0

        if report.exceeds_cap:
            self.add_class('budget-fail')
            badge_text, badge_style = 'EXCEEDS UBI CAP — BLOCKED', 'bold red'
        elif report.rollback_warn:
            self.add_class('budget-warn')
            badge_text, badge_style = f'ROLLBACK WARN (>{rb_mib} / {rb_mb})', 'bold yellow'
        else:
            self.add_class('budget-ok')
            badge_text, badge_style = 'OK — ROLLBACK-SAFE', 'bold green'

        avail_w = max(60, self.content_size.width or 74)
        header = self.query_one('.budget-header', Static)
        hdr_text = Text()
        if avail_w < 92:
            hdr_text.append(
                f'Budget: {format_bytes(report.projected_bytes)} / {format_bytes(report.hard_limit)} '
                f'({report.pct_of_cap:.1f}%)  '
            )
        else:
            hdr_text.append(
                f'SquashFS Budget: {format_bytes(report.projected_bytes)} '
                f'({report.projected_bytes:,} / {report.hard_limit:,} B, {report.pct_of_cap:.1f}%)  '
            )
        hdr_text.append(badge_text, style=badge_style)
        header.update(hdr_text)

        start_label = '0% (0 B) ▕'
        end_label = f'▏ 100% ({format_bytes(report.hard_limit)} cap)'
        self.query_one('.budget-bound-start', Static).update(start_label)
        self.query_one('.budget-bound-end', Static).update(end_label)

        bar = self.query_one(ProgressBar)
        bar.update(total=100, progress=min(100.0, max(0.0, report.pct_of_cap)))

        # Visual rollback threshold tick aligned beneath the ProgressBar track
        track_w = max(10, avail_w - len(start_label) - len(end_label))
        tick_col = len(start_label) + max(0, min(track_w - 1, int(round(track_w * rb_pct / 100.0))))
        rb_caption = f'{rb_pct:.1f}% rollback ({rb_mib} / {rb_mb})'
        scale = Text()
        if tick_col + 2 + len(rb_caption) <= avail_w:
            scale.append(' ' * tick_col)
            scale.append('│', style='bold yellow')
            scale.append(f' {rb_caption}')
        else:
            # Place caption to the left of the tick so it never wraps or overflows right
            left_pad = max(0, tick_col - len(rb_caption) - 1)
            scale.append(' ' * left_pad)
            scale.append(f'{rb_caption} ')
            scale.append('│', style='bold yellow')
        self.query_one('.budget-scale', Static).update(scale)

        rem_label = (
            f'OVER {format_bytes(-report.remaining_bytes)}'
            if report.remaining_bytes < 0
            else f'UBI +{format_bytes(report.remaining_bytes)}'
        )
        rb_label = (
            f'Rollback +{format_bytes(report.rollback_margin_bytes)}'
            if report.rollback_margin_bytes >= 0
            else f'Over {rb_mib} rollback by {format_bytes(-report.rollback_margin_bytes)}'
        )
        meta_str = (
            f'Base {format_bytes(report.base_bytes)} + Pkgs {format_bytes(report.packages_bytes)} | '
            f'{rem_label} | {rb_label}'
        )
        self.query_one('.budget-meta', Static).update(Text(_clip_col(meta_str, avail_w).rstrip()))


class FlagCheckbox(Checkbox):
    """Single-row high-contrast checkbox rendering literal [✓] / [ ] across dark, light, and ANSI themes."""

    CHECKED_GLYPH = '[✓]'
    UNCHECKED_GLYPH = '[ ]'

    DEFAULT_CSS = """
    FlagCheckbox {
        width: 1fr;
        height: 1;
        min-height: 1;
        padding: 0;
        margin: 0;
        border: none;
        background: transparent;
        color: $text;
    }
    FlagCheckbox:focus {
        background: $boost;
        text-style: bold;
    }
    FlagCheckbox:focus > .toggle--label {
        color: $accent;
        text-style: bold underline;
    }
    FlagCheckbox > .toggle--button {
        color: $text;
        background: $panel;
    }
    FlagCheckbox.-on > .toggle--button {
        color: $text-success;
        background: $panel;
        text-style: bold;
    }
    FlagCheckbox > .toggle--label {
        color: $text;
    }
    FlagCheckbox:ansi > .toggle--button {
        color: $text;
        background: $panel;
    }
    FlagCheckbox.-on:ansi > .toggle--button {
        color: $success;
        background: $panel;
        text-style: bold;
    }
    """

    def __init__(
        self,
        label: str = '',
        value: bool = False,
        *,
        name: str | None = None,
        id: str | None = None,
        classes: str | None = None,
        disabled: bool = False,
        tooltip: str | None = None,
    ) -> None:
        super().__init__(
            label,
            value=value,
            name=name,
            id=id,
            classes=classes,
            disabled=disabled,
            tooltip=tooltip,
            compact=True,
        )

    @property
    def _button(self) -> Content:
        button_style = self.get_visual_style('toggle--button')
        glyph = self.CHECKED_GLYPH if self.value else self.UNCHECKED_GLYPH
        return Content.assemble((glyph, button_style))


class ClipboardInput(Input):
    """Input widget with cross-platform OS clipboard + OSC 52 copy/paste on Ctrl+C / Ctrl+V."""

    def action_copy(self) -> None:
        selected = self.selected_text
        if selected:
            copy_to_clipboard(self.app, selected, scope='selection')
            return
        super().action_copy()

    def action_paste(self) -> None:
        res = read_from_clipboard(self.app)
        if not res.ok:
            return
        cleaned = sanitize_single_line_paste(res.text)
        if not cleaned:
            return
        start, end = self.selection
        self.replace(cleaned, start, end)


class CopyableLog(TextArea):
    """Read-only selectable command output log with cross-platform copy/paste and bounded buffer."""

    BINDINGS = [
        Binding('ctrl+c,super+c', 'copy', 'Copy', show=False, priority=True),
        Binding('y', 'copy_log', 'Copy Log', show=False),
        Binding('ctrl+a', 'select_all', 'Select All', show=False),
    ]

    DEFAULT_CSS = """
    CopyableLog {
        height: 1fr;
        min-height: 3;
        border: solid $primary;
        background: $surface;
        color: $text;
    }
    CopyableLog:focus {
        border: solid $accent;
    }
    """

    class Copied(Message):
        """Posted after text is copied from a CopyableLog."""

        def __init__(self, log: CopyableLog, result: ClipboardCopyResult, *, scope: str) -> None:
            super().__init__()
            self.log = log
            self.result = result
            self.scope = scope

        @property
        def control(self) -> CopyableLog:
            return self.log

    def __init__(
        self,
        *,
        max_lines: int = 2000,
        placeholder: str = 'Command output streams here — select text + Ctrl+C, or press y / Copy Log.',
        name: str | None = None,
        id: str | None = None,
        classes: str | None = None,
    ) -> None:
        super().__init__(
            '',
            theme='css',
            soft_wrap=True,
            tab_behavior='focus',
            read_only=True,
            show_cursor=True,
            show_line_numbers=False,
            max_checkpoints=0,
            highlight_cursor_line=False,
            placeholder=placeholder,
            name=name,
            id=id,
            classes=classes,
        )
        self._max_lines = max(50, int(max_lines))
        self._lines: list[str] = []

    def get_plain_text(self) -> str:
        """Return the full plain-text contents of the log buffer."""
        return '\n'.join(self._lines)

    def clear(self) -> None:
        """Clear all log lines and reset cursor/selection."""
        self._lines.clear()
        was_ro = self.read_only
        self.read_only = False
        try:
            self.load_text('')
        finally:
            self.read_only = was_ro

    def write(self, content: str | Text) -> None:
        """Append one or more lines to the log buffer with bounded history and auto-follow."""
        raw = content.plain if isinstance(content, Text) else str(content)
        raw = raw.replace('\r\n', '\n').replace('\r', '\n')
        new_lines = raw.split('\n') if raw else ['']

        # Auto-follow if already at/near the bottom and user has no active selection
        near_bottom = (self.max_scroll_y - self.scroll_y) <= 2
        has_selection = bool(self.selected_text)

        had_lines = bool(self._lines)
        self._lines.extend(new_lines)

        was_ro = self.read_only
        self.read_only = False
        try:
            if len(self._lines) > self._max_lines:
                self._lines = self._lines[-self._max_lines :]
                self.load_text('\n'.join(self._lines))
            else:
                chunk = '\n'.join(new_lines)
                prefix = '\n' if had_lines else ''
                self.insert(prefix + chunk, location=self.document.end, maintain_selection_offset=has_selection)
        finally:
            self.read_only = was_ro

        if near_bottom and not has_selection:
            self.scroll_end(animate=False)

    def copy_contents(self, *, prefer_selection: bool = True) -> ClipboardCopyResult:
        """Copy selected text (if any and prefer_selection=True) or full log to clipboard."""
        selected = self.selected_text if prefer_selection else ''
        if selected:
            scope = 'selection'
            payload = selected
        else:
            scope = 'log'
            payload = self.get_plain_text()
        result = copy_to_clipboard(self.app, payload, scope=scope)
        self.post_message(self.Copied(self, result, scope=scope))
        return result

    def action_copy(self) -> None:
        self.copy_contents(prefer_selection=True)

    def action_copy_log(self) -> None:
        self.copy_contents(prefer_selection=False)


class StatusBanner(Static):
    """Color-coded execution status & exit-code banner."""

    DEFAULT_CSS = """
    StatusBanner {
        width: 1fr;
        height: 1;
        padding: 0 1;
        margin: 0;
        border: none;
        border-left: thick $panel;
        background: $surface;
        text-wrap: nowrap;
        text-overflow: ellipsis;
    }
    StatusBanner.status-idle {
        border: none;
        border-left: thick $panel;
        color: $text-muted;
    }
    StatusBanner.status-running {
        border: none;
        border-left: thick $accent;
        color: $accent;
        text-style: bold;
    }
    StatusBanner.status-ok {
        border: none;
        border-left: thick $success;
        color: $success;
        text-style: bold;
    }
    StatusBanner.status-warn {
        border: none;
        border-left: thick $warning;
        color: $warning;
        text-style: bold;
    }
    StatusBanner.status-fail {
        border: none;
        border-left: thick $error;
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
        self.update(Text(message))


class SafetyGateList(Static):
    """Displays live status of the 4 pre-flash OTA safety gates with literal styled badges."""

    DEFAULT_CSS = """
    SafetyGateList {
        height: auto;
        border: round $primary;
        padding: 0 1;
        margin: 0;
        background: $surface;
    }
    """

    _BADGE_MAP: dict[str, tuple[str, str]] = {
        'pass': ('[PASS]', 'bold green'),
        'warn': ('[WARN]', 'bold yellow'),
        'fail': ('[FAIL]', 'bold red'),
        'pending': ('[INFO]', 'bold cyan'),
    }

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._gates: list[SafetyGateStatus] = []

    def on_resize(self, _event: events.Resize) -> None:
        if self._gates:
            self._render_gates()

    def update_gates(self, gates: list[SafetyGateStatus]) -> None:
        self._gates = list(gates)
        self._render_gates()

    def _render_gates(self) -> None:
        avail_w = max(60, self.content_size.width or 74)
        out = Text()
        hdr = _clip_col('Pre-Flash Safety Gates (enforced by sandbox_deploy.py):', avail_w).rstrip()
        out.append(hdr, style='bold')
        for gate in self._gates:
            badge_str, badge_style = self._BADGE_MAP.get(gate.status, ('[INFO]', 'bold cyan'))
            prefix = f' {badge_str} '
            body_avail = max(20, avail_w - len(prefix))
            body = _clip_col(f'{gate.label} — {gate.detail}', body_avail).rstrip()
            out.append('\n ')
            out.append(badge_str, style=badge_style)
            out.append(f' {body}')
        self.update(out)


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
        max-width: 96%;
        max-height: 92%;
        height: auto;
        border: thick $warning;
        background: $surface;
        padding: 0 1;
    }
    #confirm-title {
        text-style: bold;
        color: $warning;
        height: auto;
        margin-bottom: 0;
    }
    #confirm-summary {
        height: auto;
        margin-bottom: 0;
    }
    #confirm-cmd-scroll {
        height: auto;
        max-height: 6;
        border: solid $primary;
        background: $boost;
        padding: 0 1;
        margin: 1 0;
    }
    #confirm-cmd {
        height: auto;
    }
    #confirm-notes {
        color: $text-muted;
        height: auto;
        margin-bottom: 1;
    }
    #confirm-buttons {
        height: auto;
        align: right middle;
    }
    #confirm-buttons Button {
        margin-left: 1;
        min-width: 0;
        width: auto;
    }
    """

    def __init__(self, spec: CommandSpec, *, notes: str = '') -> None:
        super().__init__()
        self.spec = spec
        self.notes = notes

    def compose(self) -> ComposeResult:
        with Vertical(id='confirm-dialog'):
            yield Static(Text(f'Confirm Operation: {self.spec.label}'), id='confirm-title')
            yield Static(Text(self.spec.summary), id='confirm-summary')
            with VerticalScroll(id='confirm-cmd-scroll'):
                yield Static(Text(f'Exact CLI command:\n{self.spec.display}'), id='confirm-cmd')
            if self.notes:
                yield Static(Text(self.notes), id='confirm-notes')
            with Horizontal(id='confirm-buttons'):
                yield Button('Cancel', variant='default', id='btn-modal-cancel', compact=True)
                yield Button('Confirm & Run', variant='warning', id='btn-modal-confirm', compact=True)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == 'btn-modal-confirm':
            self.dismiss(True)
        else:
            self.dismiss(False)

    def action_cancel(self) -> None:
        self.dismiss(False)


class HelpModal(ModalScreen[None]):
    """Concise keyboard shortcuts, workflow, and OTA safety gate reference."""

    BINDINGS = [
        ('escape', 'close', 'Close'),
        ('?', 'close', 'Close'),
        ('q', 'close', 'Close'),
    ]

    DEFAULT_CSS = """
    HelpModal {
        align: center middle;
    }
    #help-dialog {
        width: 78;
        max-width: 96%;
        max-height: 92%;
        height: auto;
        border: thick $accent;
        background: $surface;
        padding: 0 1;
    }
    #help-title {
        text-style: bold;
        color: $accent;
        margin-bottom: 0;
    }
    #help-scroll {
        height: auto;
        max-height: 15;
        margin: 1 0;
    }
    #help-buttons {
        height: auto;
        align: right middle;
    }
    #help-buttons Button {
        min-width: 0;
        width: auto;
    }
    """

    def compose(self) -> ComposeResult:
        body = (
            'Navigation & Shortcuts\n'
            '  1 / 2 / 3 / 4    Switch tabs (Packages, Build, OTA Deploy, Serial Flash)\n'
            '  j / k or ↑ / ↓   Move cursor in the package list\n'
            '  Space / Enter    Toggle package/flag checkbox or select dropdown item\n'
            '  /                Quick-filter packages by ID, name, or category\n'
            '  Esc              Clear filter, close modal, or return focus to list\n'
            '  r                Refresh safety gates, serial ports & budget\n'
            '  ?                Open or close this help window\n'
            '  q                Quit the TUI\n'
            '\n'
            'Log Copy & Cross-Platform Clipboard\n'
            '  Drag / Shift+↑↓  Highlight text inside the Build, OTA, or Serial log\n'
            '  Ctrl+C (in log)  Copy selected log text (or full log if none selected)\n'
            '  y / Copy Log     Copy active tab full log (OSC 52 + OS clipboard)\n'
            '  Ctrl+A (in log)  Select all log output · Clear button clears log\n'
            '  Ctrl+V (inputs)  Paste from OS clipboard (pbpaste/wl-paste/xclip/Win) or session\n'
            '\n'
            'Guided Workflow\n'
            '  1. Packages      Pick a profile or toggle services (required core locked)\n'
            '  2. Build         Cross-compile selected AArch64 unit binaries via zig cc\n'
            '  3. OTA Deploy    Verify all 4 safety gates, Pack SquashFS, then Push OTA\n'
            '  4. Serial Flash  First-time NAND install, recovery, or per-unit provision\n'
            '\n'
            'Pre-Flash OTA Safety Gates (enforced by tools/sandbox_deploy.py)\n'
            '  1. Ownership     -all-root SquashFS, 100% root/root (unsquashfs -ll)\n'
            '  2. Provisioned   authorized_keys & network.conf match backups byte-for-byte\n'
            '  3. Size Cap      <= 7.27 MiB (7,618,560 B) UBI cap; <= 5.25 MiB rollback-safe\n'
            '  4. SHA-256       Remote SHA-256 verified before system-update stage'
        )
        with Vertical(id='help-dialog'):
            yield Static(Text('W1700K TUI — Keyboard & Workflow Help'), id='help-title')
            with VerticalScroll(id='help-scroll'):
                yield Static(Text(body), id='help-body')
            with Horizontal(id='help-buttons'):
                yield Button('Close (Esc)', variant='primary', id='btn-help-close', compact=True)

    def on_button_pressed(self, _event: Button.Pressed) -> None:
        self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)
