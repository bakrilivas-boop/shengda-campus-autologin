# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller 极致瘦身打包配置：排除 OpenSSL/unicodedata 等 6+ MB 冗余库，共享同一份 _internal 运行时。"""

import os

EXCLUDED_MODULES = [
    "ssl",
    "_ssl",
    "_hashlib",
    "hashlib",
    "hmac",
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

_DROP_BINARIES = {"libcrypto-3.dll", "libssl-3.dll", "_hashlib.pyd", "_ssl.pyd"}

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

# 彻底移除意外传递拉入的 OpenSSL / unicodedata 二进制文件
a_cli.binaries = [
    b for b in a_cli.binaries if os.path.basename(b[0]).lower() not in _DROP_BINARIES
]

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
