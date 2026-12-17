#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""郑州升达经贸管理学院深澜 (Srun) 校园网极简高性能自动认证入口。

模块化架构（srun_core）：
1. 零重型标准库与零 OpenSSL 运行时：内置 _md5/_sha1/_sha2，完全不引入 ssl/hashlib/unicodedata/urllib.request。
2. HTTP/1.1 Keep-Alive（12s 主动防死连接过期）+ 原生 WinHTTP CA 校验 HTTPS 双传输栈。
3. 四合一 Win32 内核事件总线 + GetTcpStatistics/NCSI 零发包被动感知 + 稳态自适应间隔 + 离校休眠。
4. 严格会话身份核验、DPAPI v2 网关绑定与防并发互斥锁。
"""

from __future__ import annotations

import os
import sys

if os.name == "nt":
    for _stream in (sys.stdout, sys.stderr):
        if _stream is not None and hasattr(_stream, "reconfigure"):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

from srun_core import *  # noqa: F401,F403

if __name__ == "__main__":
    raise SystemExit(main())
