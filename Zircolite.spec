# -*- mode: python ; coding: utf-8 -*-
import hashlib
import importlib
import os
import shutil
import sys
from importlib.util import find_spec
from pathlib import Path

from PyInstaller.utils.hooks import collect_all, collect_submodules

# Analysis bundles the zircolite package that sits beside this spec, so the
# kernel check below has to look at that tree and not at an installed copy.
sys.path.insert(0, SPECPATH)
from zircolite import analysis_cache

# gui/ also holds the viewer's sources and their node_modules; only the build ships.
datas = [('config', 'config'), ('gui/viewer', 'gui/viewer'), ('rules', 'rules'), ('templates', 'templates')]
binaries = []
# py7zr is only imported inside functions. The bytecode scan finds those
# imports today; naming it keeps .7z support from depending on that.
hiddenimports = ['py7zr']
# zircolite/package.py writes the package's Parquet through duckdb; naming it keeps --package from
# depending on the import scan, and its optional dataframe integrations stay out of the bundle.
hiddenimports += ['duckdb']
# Modules imported lazily or inside functions. Naming them keeps frozen builds
# complete without depending on the bytecode import scan.
hiddenimports += ['chardet', 'RestrictedPython', 'lxml.etree', 'rich.syntax', 'pygments', 'yaml', 'jinja2']


def _not_a_test_module(name):
    return '.test' not in name


# pySigma discovers pipelines and backends with pkgutil.iter_modules at run
# time, which the bytecode scan cannot follow. Without them `-p sysmon` finds
# nothing to apply and the rules convert without their EventID conditions.
hiddenimports += collect_submodules('sigma.pipelines', filter=_not_a_test_module)
hiddenimports += collect_submodules('sigma.backends', filter=_not_a_test_module)
libraries = ['evtx', 'ijson']
# zoneinfo reads zone files through importlib.resources, which the scan cannot
# follow, and Windows has no system zone database for --timezone to fall back on.
if sys.platform == 'win32':
    libraries.append('tzdata')
for library in libraries:
    library_data, library_binaries, library_imports = collect_all(library)
    datas += library_data
    binaries += library_binaries
    hiddenimports += library_imports

# streaming.py loads the kernel through importlib, so the scan misses it too.
# A frozen build ships no flatten_kernel.py for the run-time staleness check to
# read, which makes this the last point where a stale kernel can be caught.
kernel_source = Path(SPECPATH, 'zircolite', 'flatten_kernel.py')
kernel = find_spec('zircolite._flatten_native')
kernel_problem = None
if kernel is None:
    kernel_problem = f'zircolite._flatten_native is not built beside {kernel_source}'
elif Path(kernel.origin).resolve().parent != kernel_source.resolve().parent:
    # An editable install's import hook can answer for a package tree other
    # than the one Analysis is about to bundle.
    kernel_problem = f'found {kernel.origin}, which is not beside {kernel_source}'
else:
    try:
        built_from = importlib.import_module('zircolite._flatten_native').SOURCE_SHA256
    except (ImportError, AttributeError) as exc:
        kernel_problem = f'{kernel.origin} cannot be used ({exc})'
    else:
        if built_from != hashlib.sha256(kernel_source.read_bytes()).hexdigest():
            kernel_problem = f'{kernel.origin} was compiled from an older {kernel_source}'
if kernel_problem is None:
    hiddenimports += ['zircolite._flatten_native']
elif os.environ.get('ZIRCOLITE_REQUIRE_NATIVE') == '1':
    raise SystemExit(
        f'ZIRCOLITE_REQUIRE_NATIVE=1: {kernel_problem}. The kernel must be built in '
        'place, beside flatten_kernel.py: run pdm install (or another editable '
        'install of the project) with a C compiler available, then build again.'
    )
else:
    print(f'WARNING: {kernel_problem}; the binary will flatten events in Python.')

# Pre-generate the rule SQL analysis cache for every bundled JSON ruleset and
# record the analyzer source digest so frozen runs match it from any install
# path or extraction timestamp without writing into _internal/.
analysis_stage = Path(SPECPATH, 'build', 'pyinstaller')
analysis_cache_dir = analysis_stage / 'cache'
if analysis_cache_dir.exists():
    shutil.rmtree(analysis_cache_dir)
analysis_cache_dir.mkdir(parents=True, exist_ok=True)
fingerprint_file = analysis_stage / analysis_cache.FINGERPRINT_FILENAME
fingerprint_file.write_text(analysis_cache.source_digest() + '\n', encoding='ascii')
analysis_cache.seed(Path(SPECPATH, 'rules').rglob('rules_*.json'), analysis_cache_dir)
datas += [(str(fingerprint_file), '.'), (str(analysis_cache_dir), 'cache')]


a = Analysis(
    ['zircolite.py'],
    pathex=['.'],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    # setuptools arrives through PyInstaller's `backports` alias: py7zr and
    # urllib3 import backports.zstd on Pythons older than 3.14, and the scan
    # follows that dead branch into setuptools._vendor. Nothing here runs it,
    # and bundling it would ship code no licence notice covers.
    excludes=['tkinter', '_tkinter', 'pytest', 'Cython', 'IPython',
              'setuptools', '_distutils_hack', 'pkg_resources',
              'pandas', 'numpy', 'pyarrow', 'polars'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

# One directory rather than one file: a onefile build unpacks itself on every
# start, which costs seconds on macOS and fails where /tmp is mounted noexec.
# The default _internal/ contents directory is kept on purpose; '.' would put
# zircolite/ beside the Zircolite executable, and those collide on
# case-insensitive filesystems.
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='Zircolite',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='Zircolite',
)
