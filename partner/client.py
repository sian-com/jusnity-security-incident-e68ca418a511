#!/usr/bin/env python3
"""正規の連携先（店舗・アプリ側のシステム）を模した最小のクライアント。

使い方（コンテナの中で実行する）:
  python3 /opt/partner/client.py idle
      何もせず待つ（コンテナの常駐用）
  python3 /opt/partner/client.py raw <METHOD> <PATH> <KEY>
      API を1回呼び、{"status", "body", "retry_after"} を JSON で出す。
      KEY は env（環境変数 LAB_PARTNER_CLIENT_KEY の値）、none（キーなし）、またはキーの文字列。
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get("LAB_API_BASE", "http://api:8000")
HEADER = "X-Lab-Client-Key"


def call(method: str, path: str, key: str | None) -> dict:
    data = b"" if method == "POST" else None
    req = urllib.request.Request(BASE + path, method=method, data=data)
    if key:
        req.add_header(HEADER, key)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return {"status": r.status, "body": r.read().decode("utf-8", "replace"), "retry_after": r.headers.get("Retry-After")}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "body": e.read().decode("utf-8", "replace"), "retry_after": e.headers.get("Retry-After")}
    except Exception as e:  # 接続できないときは -1（成功とも拒否とも数えない）
        return {"status": -1, "body": f"ERR: {type(e).__name__}", "retry_after": None}


def main() -> int:
    if len(sys.argv) >= 2 and sys.argv[1] == "idle":
        while True:
            time.sleep(3600)
    if len(sys.argv) == 5 and sys.argv[1] == "raw":
        method, path, keyspec = sys.argv[2], sys.argv[3], sys.argv[4]
        if keyspec == "env":
            key = os.environ.get("LAB_PARTNER_CLIENT_KEY", "")
        elif keyspec == "none":
            key = None
        else:
            key = keyspec
        print(json.dumps(call(method, path, key), ensure_ascii=False))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
