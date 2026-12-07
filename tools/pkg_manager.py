#!/usr/bin/env -S uv run --script
# SPDX-License-Identifier: MIT
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Declarative package catalog, dependency resolver, SquashFS budgeter, and rootfs pruner.

Reads `services/manifest.json` and exposes a typed Python API used by `build.py`,
`tools/sandbox_deploy.py`, and `tools/w1700k_tui.py`. Also runnable directly as a CLI:

    uv run tools/pkg_manager.py list [--include-planned] [--json]
    uv run tools/pkg_manager.py profiles [--json]
    uv run tools/pkg_manager.py budget [--profile NAME] [--packages A,B] [--exclude-packages X] [--json]
    uv run tools/pkg_manager.py validate
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import sys
from typing import Any, Iterable
import zlib

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST_PATH = ROOT / 'services' / 'manifest.json'

ROOTFS_HARD_CAP_BYTES = 7_618_560
ROLLBACK_SAFE_BYTES = 5_500_000
DEFAULT_BASE_BYTES = 3_550_000
PACKAGES_STAMP_PATH = 'etc/w1700k/packages.json'

SQUASHFS_BLOCK_SIZE = 131_072
ZSTD_VS_ZLIB_FACTOR = 0.94
OVERLAY_ENTRY_OVERHEAD_BYTES = 2048

# Hardcoded anti-brick protection: apply_rootfs_selection() will NEVER delete any of these
# paths or prefixes even if a malformed or custom manifest attempts to list them under an
# optional package.
PROTECTED_ROOTFS_PATHS: frozenset[str] = frozenset({
    'root/.ssh/authorized_keys',
    'etc/w1700k/network.conf',
    'etc/w1700k/storage.conf',
    'etc/w1700k/hub.conf',
    'etc/inittab',
    'etc/init.d/rcS',
    'etc/default/dropbear',
    'etc/fw_env.config',
    'etc/passwd',
    'etc/shadow',
    'etc/group',
    'etc/fstab',
    'etc/profile',
    'usr/sbin/dropbear',
    'usr/bin/dropbearkey',
    'usr/sbin/system-update',
    'usr/sbin/durable-open',
    'usr/sbin/durable-close',
    'usr/sbin/durable-run',
    'usr/sbin/verify-storage',
    'usr/sbin/w1700k-network',
    'usr/sbin/w1700k-dhcp',
    'usr/sbin/w1700k-netd',
    'usr/sbin/w1700k-keyslot',
    'usr/sbin/w1700k-hub',
    'usr/sbin/w1700k-hubd',
    'usr/sbin/w1700k-led',
    'usr/sbin/w1700k-key',
    'usr/sbin/w1700k-gps',
    'usr/sbin/w1700k-efr32',
    'usr/sbin/w1700k-gps-line',
    'usr/sbin/w1700k-efr32-line',
    'usr/sbin/w1700k-port-link',
    'usr/sbin/mt7996-probe',
    'usr/sbin/mt7996-download',
    'usr/sbin/mt7996-stream',
    'usr/sbin/mt7996-ctl',
    'lib/modules/w1700k_sdr.ko',
})

PROTECTED_ROOTFS_PREFIXES: tuple[str, ...] = (
    'bin/',
    'sbin/',
    'lib/',
    'root/.ssh/',
    'etc/dropbear/',
    'etc/init.d/',
    'usr/share/w1700k/firmware/',
    'dev/',
    'proc/',
    'sys/',
)

PROTECTED_INITTAB_PREFIXES: tuple[str, ...] = (
    '::sysinit:',
    'console::',
    '::ctrlaltdel:',
    '::shutdown:',
)

PROTECTED_INITTAB_EXACT: frozenset[str] = frozenset({
    '::respawn:/usr/sbin/w1700k-keyslot serve',
    '::respawn:/usr/sbin/w1700k-dhcp',
    '::respawn:/usr/sbin/w1700k-dhcp serve mgmt',
    '::respawn:/usr/sbin/w1700k-netd',
    '::respawn:/usr/sbin/w1700k-hub run',
})


class PackageError(ValueError):
    """Base error for W1700K package management operations."""


class ManifestError(PackageError):
    """Raised when services/manifest.json is missing or invalid."""


class PackageResolutionError(PackageError):
    """Raised when package or profile selection cannot be resolved."""


@dataclass(frozen=True)
class PackageSpec:
    id: str
    name: str
    description: str
    category: str
    required: bool
    default_selected: bool
    radio_owner: bool
    ports: tuple[int, ...]
    binaries: tuple[str, ...]
    overlay_files: tuple[str, ...]
    inittab_entries: tuple[str, ...]
    built_artifacts: tuple[str, ...]
    build_target: str | None
    build_script: str | None
    depends_on: tuple[str, ...]
    recommends: tuple[str, ...]
    conflicts_with: tuple[str, ...]
    est_squashfs_bytes: int
    opt_in: bool = False
    status: str = 'implemented'
    roadmap_id: str | None = None

    @property
    def is_implemented(self) -> bool:
        return self.status == 'implemented'

    def to_dict(self) -> dict[str, Any]:
        return {
            'id': self.id,
            'name': self.name,
            'description': self.description,
            'category': self.category,
            'required': self.required,
            'default_selected': self.default_selected,
            'radio_owner': self.radio_owner,
            'opt_in': self.opt_in,
            'status': self.status,
            'roadmap_id': self.roadmap_id,
            'ports': list(self.ports),
            'binaries': list(self.binaries),
            'overlay_files': list(self.overlay_files),
            'inittab_entries': list(self.inittab_entries),
            'built_artifacts': list(self.built_artifacts),
            'build_target': self.build_target,
            'build_script': self.build_script,
            'depends_on': list(self.depends_on),
            'recommends': list(self.recommends),
            'conflicts_with': list(self.conflicts_with),
            'est_squashfs_bytes': self.est_squashfs_bytes,
        }


@dataclass(frozen=True)
class ProfileSpec:
    id: str
    name: str
    description: str
    packages: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            'id': self.id,
            'name': self.name,
            'description': self.description,
            'packages': list(self.packages),
        }


@dataclass(frozen=True)
class PackageManifest:
    schema_version: int
    rootfs_hard_cap_bytes: int
    rollback_safe_bytes: int
    packages: dict[str, PackageSpec]
    profiles: dict[str, ProfileSpec]

    def to_dict(self) -> dict[str, Any]:
        return {
            'schema_version': self.schema_version,
            'rootfs_hard_cap_bytes': self.rootfs_hard_cap_bytes,
            'rollback_safe_bytes': self.rollback_safe_bytes,
            'packages': [pkg.to_dict() for pkg in self.packages.values()],
            'profiles': [prof.to_dict() for prof in self.profiles.values()],
        }


@dataclass(frozen=True)
class SelectionResult:
    resolved: tuple[str, ...]
    requested: tuple[str, ...]
    auto_added: tuple[str, ...]
    excluded: tuple[str, ...]
    conflicts: tuple[str, ...]
    conflict_pairs: tuple[tuple[str, str], ...]
    warnings: tuple[str, ...]
    recommendations: tuple[tuple[str, str], ...]
    radio_owners: tuple[str, ...]
    profile: str | None
    requires_tx: bool

    @property
    def ok(self) -> bool:
        return len(self.conflicts) == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            'resolved': list(self.resolved),
            'requested': list(self.requested),
            'auto_added': list(self.auto_added),
            'excluded': list(self.excluded),
            'conflicts': list(self.conflicts),
            'conflict_pairs': [list(pair) for pair in self.conflict_pairs],
            'warnings': list(self.warnings),
            'recommendations': [list(pair) for pair in self.recommendations],
            'radio_owners': list(self.radio_owners),
            'profile': self.profile,
            'requires_tx': self.requires_tx,
            'ok': self.ok,
        }


@dataclass(frozen=True)
class PackageBudgetItem:
    id: str
    bytes: int
    measured: bool
    raw_bytes: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            'id': self.id,
            'bytes': self.bytes,
            'measured': self.measured,
            'raw_bytes': self.raw_bytes,
        }


@dataclass(frozen=True)
class BudgetReport:
    resolved: tuple[str, ...]
    projected_bytes: int
    base_bytes: int
    packages_bytes: int
    hard_limit_bytes: int
    rollback_safe_bytes: int
    remaining_hard_bytes: int
    remaining_rollback_bytes: int
    utilization_pct: float
    status: str
    items: tuple[PackageBudgetItem, ...]
    measured_count: int

    @property
    def within_cap(self) -> bool:
        return self.projected_bytes <= self.hard_limit_bytes

    @property
    def rollback_safe(self) -> bool:
        return self.projected_bytes <= self.rollback_safe_bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            'resolved': list(self.resolved),
            'projected_bytes': self.projected_bytes,
            'base_bytes': self.base_bytes,
            'packages_bytes': self.packages_bytes,
            'hard_limit_bytes': self.hard_limit_bytes,
            'rollback_safe_bytes': self.rollback_safe_bytes,
            'remaining_hard_bytes': self.remaining_hard_bytes,
            'remaining_rollback_bytes': self.remaining_rollback_bytes,
            'utilization_pct': self.utilization_pct,
            'status': self.status,
            'within_cap': self.within_cap,
            'rollback_safe': self.rollback_safe,
            'measured_count': self.measured_count,
            'items': [item.to_dict() for item in self.items],
        }


@dataclass(frozen=True)
class RootfsApplyResult:
    rootfs_dir: Path
    installed_packages: tuple[str, ...]
    pruned_packages: tuple[str, ...]
    removed_files: tuple[str, ...]
    removed_inittab_lines: tuple[str, ...]
    stamp_path: Path
    warnings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            'rootfs_dir': str(self.rootfs_dir),
            'installed_packages': list(self.installed_packages),
            'pruned_packages': list(self.pruned_packages),
            'removed_files': list(self.removed_files),
            'removed_inittab_lines': list(self.removed_inittab_lines),
            'stamp_path': str(self.stamp_path),
            'warnings': list(self.warnings),
        }


def _normalize_rel_path(rel: str, *, field_name: str, pkg_id: str) -> str:
    if not isinstance(rel, str) or not rel.strip():
        raise ManifestError(f'Package "{pkg_id}": invalid empty path in {field_name}')
    cleaned = rel.strip().replace('\\', '/').lstrip('/')
    parts = [part for part in cleaned.split('/') if part]
    if not parts or any(part in ('.', '..') for part in parts):
        raise ManifestError(f'Package "{pkg_id}": unsafe path "{rel}" in {field_name}')
    return '/'.join(parts)


def _str_tuple(raw: Any, *, field_name: str, pkg_id: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        raise ManifestError(f'Package "{pkg_id}": "{field_name}" must be a list of strings')
    return tuple(raw)


def _int_tuple(raw: Any, *, field_name: str, pkg_id: str) -> tuple[int, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or not all(isinstance(x, int) and not isinstance(x, bool) and 0 < x <= 65535 for x in raw):
        raise ManifestError(f'Package "{pkg_id}": "{field_name}" must be a list of valid port numbers')
    return tuple(raw)


def load_manifest(path: Path | str | None = None) -> PackageManifest:
    """Load and validate `services/manifest.json`."""
    manifest_path = Path(path) if path is not None else DEFAULT_MANIFEST_PATH
    try:
        raw = json.loads(manifest_path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise ManifestError(f'Failed to load manifest {manifest_path}: {exc}') from exc

    if not isinstance(raw, dict):
        raise ManifestError(f'Manifest {manifest_path} must be a JSON object')

    schema_version = raw.get('schema_version')
    if schema_version != 1:
        raise ManifestError(f'Unsupported manifest schema_version: {schema_version!r}')

    hard_cap = raw.get('rootfs_hard_cap_bytes', ROOTFS_HARD_CAP_BYTES)
    rollback_safe = raw.get('rollback_safe_bytes', ROLLBACK_SAFE_BYTES)
    if not isinstance(hard_cap, int) or isinstance(hard_cap, bool) or hard_cap <= 0:
        raise ManifestError(f'Invalid rootfs_hard_cap_bytes: {hard_cap!r}')
    if not isinstance(rollback_safe, int) or isinstance(rollback_safe, bool) or rollback_safe <= 0:
        raise ManifestError(f'Invalid rollback_safe_bytes: {rollback_safe!r}')
    if rollback_safe > hard_cap:
        raise ManifestError(f'rollback_safe_bytes ({rollback_safe}) exceeds rootfs_hard_cap_bytes ({hard_cap})')

    raw_packages = raw.get('packages')
    if not isinstance(raw_packages, list) or not raw_packages:
        raise ManifestError('Manifest "packages" must be a non-empty list')

    packages: dict[str, PackageSpec] = {}
    for entry in raw_packages:
        if not isinstance(entry, dict):
            raise ManifestError('Each entry in "packages" must be an object')
        pkg_id = entry.get('id')
        if not isinstance(pkg_id, str) or not pkg_id.strip():
            raise ManifestError(f'Invalid package id: {pkg_id!r}')
        if pkg_id in packages:
            raise ManifestError(f'Duplicate package id: "{pkg_id}"')

        for bool_field in ('required', 'default_selected', 'radio_owner'):
            if not isinstance(entry.get(bool_field), bool):
                raise ManifestError(f'Package "{pkg_id}": "{bool_field}" must be a boolean')
        opt_in = entry.get('opt_in', False)
        if not isinstance(opt_in, bool):
            raise ManifestError(f'Package "{pkg_id}": "opt_in" must be a boolean')

        status = entry.get('status', 'implemented')
        if status not in ('implemented', 'planned'):
            raise ManifestError(f'Package "{pkg_id}": invalid status "{status}"')

        est_bytes = entry.get('est_squashfs_bytes')
        if not isinstance(est_bytes, int) or isinstance(est_bytes, bool) or est_bytes < 0:
            raise ManifestError(f'Package "{pkg_id}": invalid est_squashfs_bytes {est_bytes!r}')

        binaries = tuple(
            _normalize_rel_path(p, field_name='binaries', pkg_id=pkg_id)
            for p in _str_tuple(entry.get('binaries', []), field_name='binaries', pkg_id=pkg_id)
        )
        overlay_files = tuple(
            _normalize_rel_path(p, field_name='overlay_files', pkg_id=pkg_id)
            for p in _str_tuple(entry.get('overlay_files', []), field_name='overlay_files', pkg_id=pkg_id)
        )
        built_artifacts = tuple(
            _normalize_rel_path(p, field_name='built_artifacts', pkg_id=pkg_id)
            for p in _str_tuple(entry.get('built_artifacts', []), field_name='built_artifacts', pkg_id=pkg_id)
        )
        inittab_entries = _str_tuple(entry.get('inittab_entries', []), field_name='inittab_entries', pkg_id=pkg_id)

        build_target = entry.get('build_target')
        if build_target is not None and (not isinstance(build_target, str) or not build_target.strip()):
            raise ManifestError(f'Package "{pkg_id}": invalid build_target {build_target!r}')
        build_script = entry.get('build_script')
        if build_script is not None:
            build_script = _normalize_rel_path(build_script, field_name='build_script', pkg_id=pkg_id)
        roadmap_id = entry.get('roadmap_id')
        if roadmap_id is not None and not isinstance(roadmap_id, str):
            raise ManifestError(f'Package "{pkg_id}": invalid roadmap_id {roadmap_id!r}')

        name = entry.get('name')
        description = entry.get('description')
        category = entry.get('category')
        for str_field, val in (('name', name), ('description', description), ('category', category)):
            if not isinstance(val, str) or not val.strip():
                raise ManifestError(f'Package "{pkg_id}": "{str_field}" must be a non-empty string')

        packages[pkg_id] = PackageSpec(
            id=pkg_id,
            name=name,
            description=description,
            category=category,
            required=entry['required'],
            default_selected=entry['default_selected'],
            radio_owner=entry['radio_owner'],
            ports=_int_tuple(entry.get('ports', []), field_name='ports', pkg_id=pkg_id),
            binaries=binaries,
            overlay_files=overlay_files,
            inittab_entries=inittab_entries,
            built_artifacts=built_artifacts,
            build_target=build_target,
            build_script=build_script,
            depends_on=_str_tuple(entry.get('depends_on', []), field_name='depends_on', pkg_id=pkg_id),
            recommends=_str_tuple(entry.get('recommends', []), field_name='recommends', pkg_id=pkg_id),
            conflicts_with=_str_tuple(entry.get('conflicts_with', []), field_name='conflicts_with', pkg_id=pkg_id),
            est_squashfs_bytes=est_bytes,
            opt_in=opt_in,
            status=status,
            roadmap_id=roadmap_id,
        )

    # Validate cross-package references
    for pkg in packages.values():
        for rel_field in ('depends_on', 'recommends', 'conflicts_with'):
            for ref in getattr(pkg, rel_field):
                if ref not in packages:
                    raise ManifestError(f'Package "{pkg.id}": unknown package "{ref}" in {rel_field}')
                if ref == pkg.id:
                    raise ManifestError(f'Package "{pkg.id}": self-reference in {rel_field}')

    raw_profiles = raw.get('profiles', [])
    if not isinstance(raw_profiles, list):
        raise ManifestError('Manifest "profiles" must be a list')

    profiles: dict[str, ProfileSpec] = {}
    for entry in raw_profiles:
        if not isinstance(entry, dict):
            raise ManifestError('Each entry in "profiles" must be an object')
        prof_id = entry.get('id')
        name = entry.get('name')
        description = entry.get('description')
        if not isinstance(prof_id, str) or not prof_id.strip():
            raise ManifestError(f'Invalid profile id: {prof_id!r}')
        if prof_id in profiles:
            raise ManifestError(f'Duplicate profile id: "{prof_id}"')
        if not isinstance(name, str) or not name.strip():
            raise ManifestError(f'Profile "{prof_id}": "name" must be a non-empty string')
        if not isinstance(description, str) or not description.strip():
            raise ManifestError(f'Profile "{prof_id}": "description" must be a non-empty string')
        prof_pkgs = _str_tuple(entry.get('packages', []), field_name='packages', pkg_id=f'profile:{prof_id}')
        for ref in prof_pkgs:
            if ref not in packages:
                raise ManifestError(f'Profile "{prof_id}": unknown package "{ref}"')
        profiles[prof_id] = ProfileSpec(
            id=prof_id,
            name=name,
            description=description,
            packages=prof_pkgs,
        )

    return PackageManifest(
        schema_version=schema_version,
        rootfs_hard_cap_bytes=hard_cap,
        rollback_safe_bytes=rollback_safe,
        packages=packages,
        profiles=profiles,
    )


def list_packages(
    manifest: PackageManifest | None = None,
    *,
    include_planned: bool = False,
    category: str | None = None,
) -> list[PackageSpec]:
    """Return packages from the manifest in canonical order."""
    mf = manifest if manifest is not None else load_manifest()
    out: list[PackageSpec] = []
    for pkg in mf.packages.values():
        if not include_planned and not pkg.is_implemented:
            continue
        if category is not None and pkg.category != category:
            continue
        out.append(pkg)
    return out


def list_profiles(manifest: PackageManifest | None = None) -> list[ProfileSpec]:
    """Return built-in package profiles in canonical order."""
    mf = manifest if manifest is not None else load_manifest()
    return list(mf.profiles.values())


def parse_package_list(values: Iterable[str] | None) -> list[str]:
    """Flatten repeated and/or comma-separated CLI package arguments into unique ordered IDs."""
    if not values:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        for item in str(raw).split(','):
            pkg_id = item.strip()
            if pkg_id and pkg_id not in seen:
                seen.add(pkg_id)
                out.append(pkg_id)
    return out


def resolve_selection(
    selected_ids: Iterable[str] | None = None,
    profile: str | None = None,
    exclude_ids: Iterable[str] | None = None,
    *,
    manifest: PackageManifest | None = None,
    with_tx: bool | None = None,
) -> SelectionResult:
    """Resolve package selection, required packages, transitive dependencies, and conflicts."""
    mf = manifest if manifest is not None else load_manifest()
    warnings: list[str] = []

    req_list: list[str] = []
    if profile is not None:
        if profile not in mf.profiles:
            choices = ', '.join(mf.profiles)
            raise PackageResolutionError(f'Unknown profile "{profile}". Available profiles: {choices}')
        req_list.extend(mf.profiles[profile].packages)

    if selected_ids is not None:
        parsed_selected = parse_package_list(selected_ids)
        unknown_sel = [pid for pid in parsed_selected if pid not in mf.packages]
        if unknown_sel:
            raise PackageResolutionError(
                'Unknown package(s): ' + ', '.join(unknown_sel)
                + ' (known: ' + ', '.join(mf.packages) + ')'
            )
        for pid in parsed_selected:
            if pid not in req_list:
                req_list.append(pid)
    elif profile is None:
        req_list.extend(
            pkg.id for pkg in mf.packages.values()
            if pkg.default_selected and pkg.is_implemented
        )

    parsed_exclude = parse_package_list(exclude_ids)
    unknown_exc = [pid for pid in parsed_exclude if pid not in mf.packages]
    if unknown_exc:
        raise PackageResolutionError(
            'Unknown excluded package(s): ' + ', '.join(unknown_exc)
            + ' (known: ' + ', '.join(mf.packages) + ')'
        )
    exclude_set = set(parsed_exclude)

    if with_tx is True and 'tx' in mf.packages and 'tx' not in exclude_set and 'tx' not in req_list:
        req_list.append('tx')
    elif with_tx is False and 'tx' in req_list:
        req_list = [pid for pid in req_list if pid != 'tx']
        warnings.append('Opt-in package "tx" was omitted because receive-only mode (--without-tx) is active.')

    selected_set = {pid for pid in req_list if pid not in exclude_set}
    auto_added_set: set[str] = set()

    # Always enforce required packages
    for pkg in mf.packages.values():
        if pkg.required and pkg.id not in selected_set:
            selected_set.add(pkg.id)
            auto_added_set.add(pkg.id)
            if pkg.id in exclude_set:
                warnings.append(f'Required package "{pkg.id}" cannot be excluded and was retained.')

    # Transitive dependency closure (cycle-safe)
    queue = [pid for pid in mf.packages if pid in selected_set]
    visited: set[str] = set()
    while queue:
        current = queue.pop(0)
        if current in visited:
            continue
        visited.add(current)
        for dep in mf.packages[current].depends_on:
            if dep not in selected_set:
                selected_set.add(dep)
                auto_added_set.add(dep)
                queue.append(dep)
                if dep in exclude_set:
                    warnings.append(
                        f'Package "{dep}" was re-added because selected package "{current}" depends on it.'
                    )

    # Canonical manifest order
    resolved = tuple(pid for pid in mf.packages if pid in selected_set)
    auto_added = tuple(pid for pid in mf.packages if pid in auto_added_set)
    excluded = tuple(pid for pid in parsed_exclude if pid not in selected_set)

    # Conflict detection (symmetric)
    conflict_pairs: list[tuple[str, str]] = []
    conflicts: list[str] = []
    seen_pairs: set[tuple[str, str]] = set()
    for pid in resolved:
        for other in mf.packages[pid].conflicts_with:
            if other in selected_set:
                pair = (pid, other) if pid < other else (other, pid)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    conflict_pairs.append(pair)
                    conflicts.append(f'Package "{pair[0]}" conflicts with "{pair[1]}".')

    # Recommendations not currently selected
    recommendations: list[tuple[str, str]] = []
    for pid in resolved:
        for rec in mf.packages[pid].recommends:
            if rec not in selected_set and rec not in exclude_set:
                recommendations.append((pid, rec))

    # Informational warnings for planned packages
    for pid in resolved:
        pkg = mf.packages[pid]
        if not pkg.is_implemented:
            tag = f' ({pkg.roadmap_id})' if pkg.roadmap_id else ''
            warnings.append(f'Package "{pid}"{tag} is marked planned and is not yet implemented in this tree.')

    radio_owners = tuple(pid for pid in resolved if mf.packages[pid].radio_owner)
    requires_tx = any(mf.packages[pid].opt_in and pid == 'tx' for pid in resolved)

    return SelectionResult(
        resolved=resolved,
        requested=tuple(req_list),
        auto_added=auto_added,
        excluded=excluded,
        conflicts=tuple(conflicts),
        conflict_pairs=tuple(conflict_pairs),
        warnings=tuple(warnings),
        recommendations=tuple(recommendations),
        radio_owners=radio_owners,
        profile=profile,
        requires_tx=requires_tx,
    )


def _measure_compressed_file_bytes(path: Path) -> tuple[int, int]:
    """Return `(estimated_zstd_squashfs_bytes, raw_bytes)` for a binary file."""
    data = path.read_bytes()
    raw_len = len(data)
    if raw_len == 0:
        return 0, 0
    comp_total = 0
    for offset in range(0, raw_len, SQUASHFS_BLOCK_SIZE):
        chunk = data[offset:offset + SQUASHFS_BLOCK_SIZE]
        comp_total += len(zlib.compress(chunk, level=6))
    est_zstd = max(1, int(round(comp_total * ZSTD_VS_ZLIB_FACTOR)))
    return est_zstd, raw_len


def _locate_built_artifact(search_root: Path, artifact_rel: str, *, allow_flat: bool) -> Path | None:
    direct = search_root / artifact_rel
    if direct.is_file():
        return direct
    if allow_flat:
        name = Path(artifact_rel).name
        for candidate in (search_root / name, search_root / 'usr/sbin' / name):
            if candidate.is_file():
                return candidate
    return None


def estimate_squashfs_budget(
    resolved_ids: Iterable[str],
    base_bytes: int | None = None,
    built_dir: Path | str | None = None,
    *,
    manifest: PackageManifest | None = None,
) -> BudgetReport:
    """Project total SquashFS bytes, headroom, and OTA rollback status for `resolved_ids`."""
    mf = manifest if manifest is not None else load_manifest()
    raw_ids = parse_package_list(resolved_ids)
    unknown = [pid for pid in raw_ids if pid not in mf.packages]
    if unknown:
        raise PackageResolutionError('Unknown package(s) in budget estimate: ' + ', '.join(unknown))

    id_set = set(raw_ids)
    ordered_ids = tuple(pid for pid in mf.packages if pid in id_set)

    if base_bytes is not None:
        if not isinstance(base_bytes, int) or isinstance(base_bytes, bool) or base_bytes < 0:
            raise PackageError(f'base_bytes must be a non-negative integer, got {base_bytes!r}')
        effective_base = base_bytes
    elif 'base' in mf.packages:
        effective_base = mf.packages['base'].est_squashfs_bytes
    else:
        effective_base = DEFAULT_BASE_BYTES

    search_root = Path(built_dir) if built_dir is not None else ROOT
    allow_flat = built_dir is not None

    items: list[PackageBudgetItem] = []
    packages_bytes = 0
    measured_count = 0

    for pid in ordered_ids:
        pkg = mf.packages[pid]
        if pid == 'base':
            items.append(PackageBudgetItem(id='base', bytes=effective_base, measured=False, raw_bytes=None))
            continue

        artifact_paths: list[Path] = []
        if pkg.built_artifacts:
            for art in pkg.built_artifacts:
                found = _locate_built_artifact(search_root, art, allow_flat=allow_flat)
                if found is None:
                    artifact_paths = []
                    break
                artifact_paths.append(found)

        if artifact_paths:
            comp_sum = 0
            raw_sum = 0
            for path in artifact_paths:
                c_bytes, r_bytes = _measure_compressed_file_bytes(path)
                comp_sum += c_bytes
                raw_sum += r_bytes
            overlay_pad = len(pkg.overlay_files) * OVERLAY_ENTRY_OVERHEAD_BYTES
            pkg_bytes = comp_sum + overlay_pad
            measured = True
            raw_val: int | None = raw_sum
            measured_count += 1
        else:
            pkg_bytes = pkg.est_squashfs_bytes
            measured = False
            raw_val = None

        packages_bytes += pkg_bytes
        items.append(PackageBudgetItem(id=pid, bytes=pkg_bytes, measured=measured, raw_bytes=raw_val))

    projected_bytes = effective_base + packages_bytes
    hard_limit = mf.rootfs_hard_cap_bytes
    rollback_limit = mf.rollback_safe_bytes
    remaining_hard = hard_limit - projected_bytes
    remaining_rollback = rollback_limit - projected_bytes
    utilization = round((100.0 * projected_bytes) / hard_limit, 2) if hard_limit > 0 else 0.0

    if projected_bytes > hard_limit:
        status = 'exceeds_cap'
    elif projected_bytes > rollback_limit:
        status = 'rollback_warn'
    else:
        status = 'ok'

    return BudgetReport(
        resolved=ordered_ids,
        projected_bytes=projected_bytes,
        base_bytes=effective_base,
        packages_bytes=packages_bytes,
        hard_limit_bytes=hard_limit,
        rollback_safe_bytes=rollback_limit,
        remaining_hard_bytes=remaining_hard,
        remaining_rollback_bytes=remaining_rollback,
        utilization_pct=utilization,
        status=status,
        items=tuple(items),
        measured_count=measured_count,
    )


def _is_protected_path(rel_posix: str, claimed_by_installed: set[str]) -> bool:
    if rel_posix in PROTECTED_ROOTFS_PATHS or rel_posix in claimed_by_installed:
        return True
    return any(rel_posix.startswith(prefix) for prefix in PROTECTED_ROOTFS_PREFIXES)


def _is_protected_inittab_line(line: str, protected_lines: set[str]) -> bool:
    stripped = line.strip()
    if not stripped or stripped.startswith('#'):
        return True
    if stripped in PROTECTED_INITTAB_EXACT or stripped in protected_lines:
        return True
    return any(stripped.startswith(prefix) for prefix in PROTECTED_INITTAB_PREFIXES)


def apply_rootfs_selection(
    rootfs_dir: Path | str,
    resolved_ids: Iterable[str],
    manifest: PackageManifest | None = None,
    prune_unselected: bool = True,
    *,
    profile: str | None = None,
    budget: BudgetReport | None = None,
) -> RootfsApplyResult:
    """Optionally prune unselected OPTIONAL packages from `rootfs_dir` and stamp `/etc/w1700k/packages.json`.

    Hard anti-brick guarantee: required packages, Dropbear SSH, `root/.ssh/authorized_keys`,
    `etc/w1700k/network.conf`, `system-update`, kernel module, firmware, and core OS tools are
    NEVER removed under any circumstances.
    """
    mf = manifest if manifest is not None else load_manifest()
    root_path = Path(rootfs_dir)
    if not root_path.is_dir():
        raise PackageError(f'rootfs_dir does not exist or is not a directory: {root_path}')
    root_resolved = root_path.resolve()

    selection = resolve_selection(resolved_ids, manifest=mf)
    if not selection.ok:
        raise PackageResolutionError(
            'Cannot apply conflicting package selection: ' + '; '.join(selection.conflicts)
        )
    installed_set = set(selection.resolved)
    warnings = list(selection.warnings)

    # Always force required packages into installed_set regardless of input
    for pkg in mf.packages.values():
        if pkg.required:
            installed_set.add(pkg.id)
    installed_ordered = tuple(pid for pid in mf.packages if pid in installed_set)

    # Files & inittab lines claimed by any installed/required package cannot be deleted
    claimed_files: set[str] = set()
    protected_inittab: set[str] = set()
    for pid in installed_ordered:
        pkg = mf.packages[pid]
        claimed_files.update(pkg.binaries)
        claimed_files.update(pkg.overlay_files)
        protected_inittab.update(line.strip() for line in pkg.inittab_entries)

    pruned_packages: list[str] = []
    removed_files: list[str] = []
    removed_inittab_lines: list[str] = []
    inittab_lines_to_drop: set[str] = set()

    if prune_unselected:
        for pkg in mf.packages.values():
            if pkg.required or pkg.id in installed_set:
                continue
            pruned_packages.append(pkg.id)
            for rel in (*pkg.binaries, *pkg.overlay_files):
                norm = _normalize_rel_path(rel, field_name='prune', pkg_id=pkg.id)
                if _is_protected_path(norm, claimed_files):
                    warnings.append(f'Refused to prune protected path "{norm}" (listed on "{pkg.id}").')
                    continue
                target = root_path / norm
                try:
                    # Reject symlinks or path escapes pointing outside rootfs_dir
                    parent_resolved = target.parent.resolve()
                    if parent_resolved != root_resolved and root_resolved not in parent_resolved.parents:
                        warnings.append(f'Refused to prune out-of-tree path "{norm}".')
                        continue
                    resolved_rel = (parent_resolved / target.name).relative_to(root_resolved).as_posix()
                except (OSError, ValueError):
                    continue
                if _is_protected_path(resolved_rel, claimed_files):
                    warnings.append(
                        f'Refused to prune protected path "{resolved_rel}" via "{norm}" (listed on "{pkg.id}").'
                    )
                    continue
                if target.is_symlink() or target.is_file():
                    target.unlink()
                    removed_files.append(norm)
            for entry in pkg.inittab_entries:
                stripped = entry.strip()
                if stripped and not _is_protected_inittab_line(stripped, protected_inittab):
                    inittab_lines_to_drop.add(stripped)

        inittab_path = root_path / 'etc/inittab'
        if inittab_lines_to_drop and inittab_path.is_file():
            inittab_resolved = inittab_path.resolve()
            if inittab_path.is_symlink() or (
                inittab_resolved != root_resolved and root_resolved not in inittab_resolved.parents
            ):
                raise PackageError(f'Refused to modify out-of-tree or symlinked inittab: {inittab_path}')
            orig_lines = inittab_path.read_text(encoding='utf-8').splitlines()
            kept_lines: list[str] = []
            for line in orig_lines:
                stripped = line.strip()
                if stripped in inittab_lines_to_drop and not _is_protected_inittab_line(stripped, protected_inittab):
                    removed_inittab_lines.append(stripped)
                else:
                    kept_lines.append(line)
            if removed_inittab_lines:
                inittab_path.write_text('\n'.join(kept_lines) + '\n', encoding='utf-8', newline='\n')

    effective_budget = budget if budget is not None else estimate_squashfs_budget(
        installed_ordered, built_dir=root_path, manifest=mf
    )
    stamp_payload = {
        'schema': 1,
        'profile': profile,
        'packages': list(installed_ordered),
        'pruned_packages': pruned_packages if prune_unselected else [],
        'with_tx': 'tx' in installed_set,
        'budget': {
            'projected_bytes': effective_budget.projected_bytes,
            'hard_limit_bytes': effective_budget.hard_limit_bytes,
            'rollback_safe_bytes': effective_budget.rollback_safe_bytes,
            'status': effective_budget.status,
        },
    }
    stamp_path = root_path / PACKAGES_STAMP_PATH
    # Verify no ancestor directory component is a symlink escaping root_resolved BEFORE mkdir()
    cur = root_path
    for part in Path(PACKAGES_STAMP_PATH).parent.parts:
        cur = cur / part
        if cur.is_symlink():
            raise PackageError(f'Refused to traverse symlinked directory for packages stamp: {cur}')
        if cur.exists():
            cur_res = cur.resolve()
            if cur_res != root_resolved and root_resolved not in cur_res.parents:
                raise PackageError(f'Refused to write out-of-tree packages stamp directory: {cur}')
    stamp_path.parent.mkdir(parents=True, exist_ok=True)
    stamp_parent_resolved = stamp_path.parent.resolve()
    if (
        stamp_path.is_symlink()
        or (stamp_parent_resolved != root_resolved and root_resolved not in stamp_parent_resolved.parents)
    ):
        raise PackageError(f'Refused to write out-of-tree or symlinked packages stamp: {stamp_path}')
    stamp_path.write_text(json.dumps(stamp_payload, indent=2) + '\n', encoding='utf-8', newline='\n')
    stamp_path.chmod(0o644)

    return RootfsApplyResult(
        rootfs_dir=root_path,
        installed_packages=installed_ordered,
        pruned_packages=tuple(pruned_packages) if prune_unselected else (),
        removed_files=tuple(removed_files),
        removed_inittab_lines=tuple(removed_inittab_lines),
        stamp_path=stamp_path,
        warnings=tuple(warnings),
    )


def selected_build_targets(
    resolved_ids: Iterable[str],
    manifest: PackageManifest | None = None,
    *,
    implemented_only: bool = True,
) -> list[str]:
    """Map resolved package IDs to unique ordered build targets (e.g. for build.py / sandbox_deploy.py)."""
    mf = manifest if manifest is not None else load_manifest()
    targets: list[str] = []
    seen: set[str] = set()
    for pid in parse_package_list(resolved_ids):
        if pid not in mf.packages:
            raise PackageResolutionError(f'Unknown package "{pid}"')
        pkg = mf.packages[pid]
        if implemented_only and not pkg.is_implemented:
            continue
        if pkg.build_target and pkg.build_target not in seen:
            seen.add(pkg.build_target)
            targets.append(pkg.build_target)
    return targets


def format_packages_table(
    manifest: PackageManifest | None = None,
    *,
    include_planned: bool = False,
    category: str | None = None,
) -> str:
    """Format a concise human-readable package and profile table."""
    mf = manifest if manifest is not None else load_manifest()
    pkgs = list_packages(mf, include_planned=include_planned, category=category)
    lines = [
        f'{"ID":<12} {"STATUS":<11} {"REQ":<4} {"RADIO":<5} {"EST (KiB)":>9}  {"DEPENDS":<14} DESCRIPTION',
        '-' * 96,
    ]
    for pkg in pkgs:
        req = 'yes' if pkg.required else ('opt' if pkg.opt_in else 'no')
        radio = 'yes' if pkg.radio_owner else 'no'
        kib = f'{pkg.est_squashfs_bytes / 1024:.0f}'
        deps = ','.join(d for d in pkg.depends_on if d != 'base') or '-'
        lines.append(
            f'{pkg.id:<12} {pkg.status:<11} {req:<4} {radio:<5} {kib:>9}  {deps:<14} {pkg.name}'
        )
    lines.append('')
    lines.append('Profiles:')
    for prof in list_profiles(mf):
        res = resolve_selection(profile=prof.id, manifest=mf)
        rep = estimate_squashfs_budget(res.resolved, manifest=mf)
        lines.append(
            f'  {prof.id:<13} {rep.projected_bytes / 1_048_576:4.2f} MiB [{rep.status:<13}] '
            f'({len(res.resolved):2d} pkgs)  {prof.description}'
        )
    return '\n'.join(lines)


def format_budget_report(report: BudgetReport, selection: SelectionResult | None = None) -> str:
    """Format a concise human-readable SquashFS budget summary."""
    lines = [
        f'SquashFS Budget Status: {report.status.upper()}',
        f'  Projected:      {report.projected_bytes:,} B ({report.projected_bytes / 1_048_576:.2f} MiB, {report.utilization_pct:.1f}% of cap)',
        f'  Hard cap:       {report.hard_limit_bytes:,} B ({report.hard_limit_bytes / 1_048_576:.2f} MiB, remaining {report.remaining_hard_bytes:+,} B)',
        f'  Rollback-safe:  {report.rollback_safe_bytes:,} B ({report.rollback_safe_bytes / 1_048_576:.2f} MiB, remaining {report.remaining_rollback_bytes:+,} B)',
        f'  Packages ({len(report.resolved)}):  {", ".join(report.resolved)}',
    ]
    if selection is not None:
        if selection.auto_added:
            lines.append(f'  Auto-added:     {", ".join(selection.auto_added)}')
        if selection.radio_owners:
            lines.append(f'  Radio owners:   {", ".join(selection.radio_owners)} (single runtime owner)')
        for conflict in selection.conflicts:
            lines.append(f'  CONFLICT:       {conflict}')
        for warning in selection.warnings:
            lines.append(f'  WARNING:        {warning}')
    lines.append('  Breakdown:')
    for item in report.items:
        src = f'measured (raw {item.raw_bytes:,} B)' if item.measured else 'estimate'
        lines.append(f'    {item.id:<12} {item.bytes:>10,} B  [{src}]')
    return '\n'.join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--manifest', type=Path, default=None, help='Path to services/manifest.json')
    sub = parser.add_subparsers(dest='cmd', required=True)

    pl = sub.add_parser('list', help='List packages and profiles')
    pl.add_argument('--include-planned', action='store_true', help='Include planned roadmap packages')
    pl.add_argument('--category', default=None, help='Filter by category')
    pl.add_argument('--json', action='store_true', dest='as_json', help='Emit JSON')

    pp = sub.add_parser('profiles', help='List built-in package profiles')
    pp.add_argument('--json', action='store_true', dest='as_json', help='Emit JSON')

    pb = sub.add_parser('budget', help='Resolve a selection and estimate SquashFS budget')
    pb.add_argument('--profile', default=None, help='Named profile from manifest')
    pb.add_argument('--packages', action='append', default=None, help='Comma-separated or repeated package IDs')
    pb.add_argument('--exclude-packages', action='append', default=None, help='Package IDs to exclude')
    pb.add_argument('--built-dir', type=Path, default=None, help='Directory to scan for built binaries')
    pb.add_argument('--base-bytes', type=int, default=None, help='Override base OS compressed bytes')
    pb.add_argument('--with-tx', action='store_true', default=False, help='Include opt-in TX package')
    pb.add_argument('--json', action='store_true', dest='as_json', help='Emit JSON')

    sub.add_parser('validate', help='Validate services/manifest.json schema and profile budgets')

    args = parser.parse_args(argv)
    try:
        mf = load_manifest(args.manifest)
        if args.cmd == 'list':
            pkgs = list_packages(mf, include_planned=args.include_planned, category=args.category)
            if args.as_json:
                print(json.dumps([p.to_dict() for p in pkgs], indent=2))
            else:
                print(format_packages_table(mf, include_planned=args.include_planned, category=args.category))
            return 0
        if args.cmd == 'profiles':
            profs = list_profiles(mf)
            if args.as_json:
                print(json.dumps([p.to_dict() for p in profs], indent=2))
            else:
                for p in profs:
                    res = resolve_selection(profile=p.id, manifest=mf)
                    rep = estimate_squashfs_budget(res.resolved, manifest=mf)
                    print(f'{p.id:<13} {rep.projected_bytes:>9,} B [{rep.status:<13}]  {p.name}: {p.description}')
            return 0
        if args.cmd == 'budget':
            res = resolve_selection(
                selected_ids=args.packages,
                profile=args.profile,
                exclude_ids=args.exclude_packages,
                manifest=mf,
                with_tx=True if args.with_tx else None,
            )
            rep = estimate_squashfs_budget(
                res.resolved,
                base_bytes=args.base_bytes,
                built_dir=args.built_dir,
                manifest=mf,
            )
            if args.as_json:
                print(json.dumps({'selection': res.to_dict(), 'budget': rep.to_dict()}, indent=2))
            else:
                print(format_budget_report(rep, res))
            return 0 if (res.ok and rep.within_cap) else 2
        if args.cmd == 'validate':
            for prof in list_profiles(mf):
                res = resolve_selection(profile=prof.id, manifest=mf)
                rep = estimate_squashfs_budget(res.resolved, manifest=mf)
                if not res.ok:
                    raise PackageResolutionError(f'Profile "{prof.id}" has conflicts: {res.conflicts}')
                if not rep.within_cap:
                    raise PackageResolutionError(
                        f'Profile "{prof.id}" exceeds cap: {rep.projected_bytes:,} > {rep.hard_limit_bytes:,} B'
                    )
            print(f'manifest OK: {len(mf.packages)} packages, {len(mf.profiles)} profiles (all <= {mf.rootfs_hard_cap_bytes:,} B)')
            return 0
    except PackageError as exc:
        print(f'pkg_manager.py: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
