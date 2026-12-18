#!/usr/bin/env python3
"""Check the signed Droidloom Debian release and update PKGBUILD/.SRCINFO."""

import hashlib
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

KEY_URL = 'https://denialwm.github.io/denial/denial-repo-key.asc'
RELEASE_URL = 'https://github.com/denialwm/droidloom/releases/download/packages'
KEY_FINGERPRINT = 'AE4108FA5E91E26BE0EE331E0F5B3AD16E023091'

RUNTIME = 'droidloom-runtime'
IMAGE = 'droidloom-image'
BASE = 'droidloom-base'
GAPPS = 'droidloom-gapps'
DEB_ORDER = (RUNTIME, IMAGE, BASE, GAPPS)


def fetch(url, attempts=3):
    last_error = None
    for attempt in range(attempts):
        try:
            request = urllib.request.Request(
                url, headers={'User-Agent': 'droidloom-full-bin-updater/1'}
            )
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.read()
        except Exception as error:
            last_error = error
            if attempt + 1 < attempts:
                time.sleep(2 ** attempt)
    raise RuntimeError(f'failed to download {url}: {last_error}')


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def verify_gpg(key_bytes, inrelease_bytes):
    with tempfile.TemporaryDirectory(prefix='droidloom-gpg-') as tmp:
        os.chmod(tmp, 0o700)
        key_path = Path(tmp) / 'key'
        inrelease_path = Path(tmp) / 'InRelease'
        key_path.write_bytes(key_bytes)
        inrelease_path.write_bytes(inrelease_bytes)

        shown = subprocess.run(
            [
                'gpg', '--homedir', tmp, '--batch', '--quiet',
                '--with-colons', '--show-keys', str(key_path),
            ],
            capture_output=True, text=True, check=True,
        )
        fingerprints = [
            line.split(':')[9]
            for line in shown.stdout.splitlines()
            if line.startswith('fpr:')
        ]
        if not fingerprints or fingerprints[0] != KEY_FINGERPRINT:
            raise RuntimeError(
                f'unexpected repository key fingerprint: {fingerprints[:1]}'
            )

        subprocess.run(
            ['gpg', '--homedir', tmp, '--batch', '--quiet', '--import', str(key_path)],
            capture_output=True, text=True, check=True,
        )
        verified = subprocess.run(
            [
                'gpg', '--homedir', tmp, '--batch', '--status-fd=1',
                '--verify', str(inrelease_path),
            ],
            capture_output=True, text=True,
        )
        if verified.returncode != 0 or '[GNUPG:] GOODSIG ' not in verified.stdout:
            raise RuntimeError(
                f'InRelease signature verification failed: {verified.stderr.strip()}'
            )


def parse_inrelease_packages_sha(inrelease_bytes):
    text = inrelease_bytes.decode('utf-8')
    match = re.search(
        r'^[ \t]+([0-9a-fA-F]{64})[ \t]+[0-9]+[ \t]+Packages[ \t]*$',
        text, re.MULTILINE,
    )
    if not match:
        raise RuntimeError('InRelease does not list a Packages checksum')
    return match.group(1).lower()


def parse_packages(packages_bytes):
    text = packages_bytes.decode('utf-8')
    stanzas = []
    for block in re.split(r'\n[ \t]*\n', text.strip()):
        fields = {}
        for line in block.splitlines():
            if not line or line[0] in ' \t':
                continue
            if ':' not in line:
                continue
            key, value = line.split(':', 1)
            fields[key.strip()] = value.strip()
        if fields:
            stanzas.append(fields)
    return stanzas


def split_version(version, field):
    if '-' not in version:
        raise RuntimeError(f'{field} has no revision: {version!r}')
    pkgver, pkgrel = version.rsplit('-', 1)
    if not re.fullmatch(r'[A-Za-z0-9._+]+', pkgver):
        raise RuntimeError(f'{field} has unsupported pkgver: {pkgver!r}')
    if not re.fullmatch(r'[0-9]+(?:\.[0-9]+)?', pkgrel):
        raise RuntimeError(f'{field} has unsupported pkgrel: {pkgrel!r}')
    return pkgver, pkgrel


def component_version(version, field):
    if not re.fullmatch(r'[A-Za-z0-9.+:~_-]+', version):
        raise RuntimeError(f'{field} has unsupported version: {version!r}')
    return version


def revision_number(version, field):
    if '-' not in version:
        raise RuntimeError(f'{field} has no revision: {version!r}')
    revision = version.rsplit('-', 1)[1]
    if not re.fullmatch(r'[0-9]+', revision):
        raise RuntimeError(f'{field} has unsupported revision: {revision!r}')
    return int(revision)


def collect_release(packages_bytes):
    stanzas = parse_packages(packages_bytes)
    selected = {}
    for fields in stanzas:
        name = fields.get('Package')
        if name not in DEB_ORDER:
            continue
        if name in selected:
            raise RuntimeError(f'duplicate package entry in Packages: {name}')
        selected[name] = fields

    for name in DEB_ORDER:
        if name not in selected:
            raise RuntimeError(f'missing package entry in Packages: {name}')

    versions = {}
    filenames = {}
    checksums = {}
    for name in DEB_ORDER:
        fields = selected[name]
        if fields.get('Architecture') != 'amd64':
            raise RuntimeError(f'{name} is not an amd64 package')
        version = component_version(fields.get('Version', ''), name)
        versions[name] = version
        filename = fields.get('Filename', '')
        if not filename or '/' in filename:
            raise RuntimeError(f'{name} has an invalid Filename: {filename!r}')
        filenames[name] = filename
        checksum = fields.get('SHA256', '').lower()
        if not re.fullmatch(r'[0-9a-f]{64}', checksum):
            raise RuntimeError(f'{name} has an invalid SHA256: {checksum!r}')
        checksums[name] = checksum

    expected = {
        RUNTIME: f'{RUNTIME}_{versions[RUNTIME]}_amd64.deb',
        IMAGE: f'{IMAGE}_{versions[IMAGE]}_amd64.deb',
        BASE: f'{BASE}_{versions[BASE]}_amd64.deb',
        GAPPS: f'{GAPPS}_{versions[GAPPS]}_amd64.deb',
    }
    for name, filename in expected.items():
        if filenames[name] != filename:
            raise RuntimeError(
                f'{name} filename changed: expected {filename}, got {filenames[name]}'
            )

    pkgver, _ = split_version(versions[RUNTIME], RUNTIME)
    split_version(versions[IMAGE], IMAGE)
    pkgrel = max(revision_number(versions[name], name) for name in DEB_ORDER)
    return {
        'pkgver': pkgver,
        'pkgrel': pkgrel,
        'runtime_version': versions[RUNTIME],
        'image_version': versions[IMAGE],
        'base_version': versions[BASE],
        'gapps_version': versions[GAPPS],
        'filenames': filenames,
        'checksums': checksums,
    }


def replace_line(text, pattern, replacement, field):
    updated, count = re.subn(pattern, lambda _: replacement, text, count=1, flags=re.MULTILINE)
    if count != 1:
        raise RuntimeError(f'cannot update {field} in PKGBUILD')
    return updated


def update_pkgbuild(text, release, sums):
    for template in (
        '_deb_runtime="droidloom-runtime_${_runtime_version}_amd64.deb"',
        '_deb_image="droidloom-image_${_image_version}_amd64.deb"',
        '_deb_base="droidloom-base_${_base_version}_amd64.deb"',
        '_deb_gapps="droidloom-gapps_${_gapps_version}_amd64.deb"',
    ):
        if template not in text:
            raise RuntimeError(f'unexpected PKGBUILD filename template: missing {template}')

    text = replace_line(text, r'^pkgver=.*$', f"pkgver={release['pkgver']}", 'pkgver')
    text = replace_line(text, r'^pkgrel=.*$', f"pkgrel={release['pkgrel']}", 'pkgrel')
    text = replace_line(
        text, r"^_runtime_version='[^']*'$",
        f"_runtime_version='{release['runtime_version']}'", '_runtime_version',
    )
    text = replace_line(
        text, r"^_image_version='[^']*'$",
        f"_image_version='{release['image_version']}'", '_image_version',
    )
    text = replace_line(
        text, r"^_base_version='[^']*'$",
        f"_base_version='{release['base_version']}'", '_base_version',
    )
    text = replace_line(
        text, r"^_gapps_version='[^']*'$",
        f"_gapps_version='{release['gapps_version']}'", '_gapps_version',
    )
    block = 'sha256sums=(\n' + ''.join(f"  '{value}'\n" for value in sums) + ')'
    text, count = re.subn(
        r'^sha256sums=\(\n(?:[ \t]+\'[0-9a-f]{64}\'\n)+\)$',
        lambda _: block, text, count=1, flags=re.MULTILINE,
    )
    if count != 1:
        raise RuntimeError('cannot update sha256sums in PKGBUILD')
    return text


def update_srcinfo(text, release, sums):
    lines = text.splitlines()
    trailing_newline = text.endswith('\n')

    def replace_single(prefix, replacement):
        matches = [index for index, line in enumerate(lines) if line.startswith(prefix)]
        if len(matches) != 1:
            raise RuntimeError(f'cannot find unique {prefix.strip()} in .SRCINFO')
        lines[matches[0]] = replacement

    replace_single('\tpkgver = ', f"\tpkgver = {release['pkgver']}")
    replace_single('\tpkgrel = ', f"\tpkgrel = {release['pkgrel']}")
    for name in DEB_ORDER:
        filename = release['filenames'][name]
        replace_single(
            f'\tsource = {name}_',
            f'\tsource = {filename}::{RELEASE_URL}/{filename}',
        )
        replace_single(
            f'\tnoextract = {name}_',
            f'\tnoextract = {filename}',
        )

    checksum_lines = [
        index for index, line in enumerate(lines)
        if line.startswith('\tsha256sums = ')
    ]
    if len(checksum_lines) != len(sums):
        raise RuntimeError(
            f'.SRCINFO has {len(checksum_lines)} sha256sums entries, expected {len(sums)}'
        )
    for index, value in zip(checksum_lines, sums):
        lines[index] = f'\tsha256sums = {value}'

    result = '\n'.join(lines)
    return result + ('\n' if trailing_newline else '')


def main():
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
    pkgbuild_path = root / 'PKGBUILD'
    srcinfo_path = root / '.SRCINFO'

    key_bytes = fetch(KEY_URL)
    inrelease_bytes = fetch(f'{RELEASE_URL}/InRelease')
    packages_bytes = fetch(f'{RELEASE_URL}/Packages')

    verify_gpg(key_bytes, inrelease_bytes)
    expected_packages_sha = parse_inrelease_packages_sha(inrelease_bytes)
    actual_packages_sha = sha256(packages_bytes)
    if actual_packages_sha != expected_packages_sha:
        raise RuntimeError('Packages checksum does not match InRelease')

    release = collect_release(packages_bytes)
    sums = [
        sha256(key_bytes),
        sha256(inrelease_bytes),
        sha256(packages_bytes),
        release['checksums'][RUNTIME],
        release['checksums'][IMAGE],
        release['checksums'][BASE],
        release['checksums'][GAPPS],
    ]

    old_pkgbuild = pkgbuild_path.read_text()
    old_srcinfo = srcinfo_path.read_text()
    new_pkgbuild = update_pkgbuild(old_pkgbuild, release, sums)
    new_srcinfo = update_srcinfo(old_srcinfo, release, sums)

    changed = False
    if new_pkgbuild != old_pkgbuild:
        pkgbuild_path.write_text(new_pkgbuild)
        changed = True
    if new_srcinfo != old_srcinfo:
        srcinfo_path.write_text(new_srcinfo)
        changed = True

    version = f"{release['pkgver']}-{release['pkgrel']}"
    state = 'updated' if changed else 'up to date'
    print(f'droidloom-full-bin {version}: {state}')


if __name__ == '__main__':
    main()
