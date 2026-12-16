# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller 多入口打包配置：同时生成控制台工具与无窗口后台守护，共享同一份 _internal 运行时。"""

EXCLUDED_MODULES = [
    "ssl",
    "_ssl",
    "tkinter",
    "_tkinter",
    "unittest",
    "pydoc",
    "doctest",
    "xml",
    "xmlrpc",
    "email",
    "http",
    "sqlite3",
    "bz2",
    "lzma",
    "decimal",
    "fractions",
    "asyncio",
    "multiprocessing",
    "concurrent",
    "logging",
    "argparse",
]

a_cli = Analysis(
    ["srun_autologin.py"],
    pathex=[],
    binaries=[],
    datas=[],
    hiddenimports=["getpass"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=EXCLUDED_MODULES,
    noarchive=False,
)

pyz_cli = PYZ(a_cli.pure)

exe_cli = EXE(
    pyz_cli,
    a_cli.scripts,
    [],
    exclude_binaries=True,
    name="srun_autologin",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
)

exe_daemon = EXE(
    pyz_cli,
    a_cli.scripts,
    [],
    exclude_binaries=True,
    name="srun_autologinw",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
)

coll = COLLECT(
    exe_cli,
    exe_daemon,
    a_cli.binaries,
    a_cli.datas,
    strip=False,
    upx=False,
    name="shengda-campus-autologin",
)
