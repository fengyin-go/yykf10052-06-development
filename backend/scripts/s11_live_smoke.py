#!/usr/bin/env python3
"""S11 真实 HTTP 冒烟：对已启动的后端（默认 127.0.0.1:8000）走完整叙事。

只使用标准库 urllib，不依赖 pytest / httpx。
用法：
    WORKBENCH_DB=/tmp/s11-live.sqlite3 .venv/bin/uvicorn app.main:app --port 8000 &
    .venv/bin/python scripts/s11_live_smoke.py
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

BASE = os.environ.get("S11_BASE_URL", "http://127.0.0.1:8000")
FAILURES: list[str] = []


def call(method: str, path: str, body: dict | None = None, query: dict | None = None):
    url = f"{BASE}{path}"
    if query:
        from urllib.parse import urlencode

        url += "?" + urlencode({k: v for k, v in query.items() if v is not None})
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8") or "{}")


def check(name: str, condition: bool, detail: str = "") -> None:
    print(f"[{'PASS' if condition else 'FAIL'}] {name}" + (f" -- {detail}" if detail and not condition else ""))
    if not condition:
        FAILURES.append(name)


def main() -> int:
    status, health = call("GET", "/api/health")
    check("health", status == 200 and health.get("ok") is True, str(health))

    # 当日依据：L / I1 / C1 @ R1
    for cert, role, extra in [
        ("L", "末端", {"scope": ["L"]}),
        ("I1", "中间", {"scope": ["L"]}),
        ("C1", "根", {"scope": ["L"]}),
    ]:
        payload = {"cert_id": cert, "role": role, "round": 1, **extra}
        st, res = call("POST", "/api/trust/certificates", payload)
        check(f"录入证书 {cert}", st == 200 and res.get("ok"), str(res)[:200])

    st, res = call("POST", "/api/chain/paths", {
        "path_id": "P1", "leaf": "L", "intermediates": ["I1"], "root": "C1",
        "version": "I1", "candidate_order": 1, "round": 1})
    check("录入旧链 L-I1-C1", st == 200 and res.get("ok"), str(res)[:200])

    st, res = call("POST", "/api/trust/certificates",
                   {"cert_id": "I2", "role": "中间", "scope": ["L"], "status": "待确认"})
    check("录入审中 I2", st == 200 and res.get("ok"), str(res)[:200])
    st, res = call("POST", "/api/trust/paths", {
        "path_id": "P2", "leaf": "L", "intermediates": ["I2"], "root": "C1",
        "version": "I2", "candidate_order": 2})
    check("录入 I2 候选路径", st == 200 and res.get("ok"), str(res)[:200])

    st, res = call("GET", "/api/chain/valid-path", query={"leaf": "L"})
    check("有效路径三节点 [L,I1,C1]",
          st == 200 and res.get("nodes") == ["L", "I1", "C1"], str(res)[:300])

    st, res = call("POST", "/api/trust/select", {"leaf": "L", "index": 0})
    check("选定第一条候选 P1", st == 200 and res.get("path", {}).get("path_id") == "P1", str(res)[:200])

    st, sub = call("POST", "/api/ocsp/verify",
                   {"verification_id": "V17", "leaf": "L", "interrupt": True})
    check("V17 中断提交受理", st == 200 and sub.get("ok") and sub["verification"]["state"] == "已中断", str(sub)[:300])
    snap = sub["verification"]["adopted_chain"]
    check("V17 采用链三节点", [n["cert_id"] for n in snap["nodes"]] == ["L", "I1", "C1"])
    check("清单含链版本变化标注",
          any(i["category"] == "chain_version_change" for i in sub["checklist"]))
    check("清单含本来不满足条件标注",
          any(i["category"] == "condition_unmet" for i in sub["checklist"]))

    st, corr = call("POST", "/api/trust/certificates/C1/confirm",
                    {"round": 2, "correction": True,
                     "conditions": {"is_ca": True, "key_cert_sign": True, "valid_to": "2027-12-31"}})
    check("C1 确认更正到 R2", st == 200 and corr["confirmation"]["round_id"] == "R2", str(corr)[:200])

    st, rec = call("POST", "/api/ocsp/verifications/V17/recover")
    adopted = rec.get("adopted_chain", {})
    check("中断恢复回查整条确认链",
          st == 200 and rec.get("ok") and [n["cert_id"] for n in adopted.get("nodes", [])] == ["L", "I1", "C1"]
          and {n["cert_id"]: n["round_id"] for n in adopted.get("nodes", []) if n["role"] == "根"} == {"C1": "R1"},
          str(rec)[:300])

    call("POST", "/api/trust/certificates/I2/confirm", {"round": 2})
    st, mix = call("POST", "/api/trust/paths", {
        "path_id": "P2-MIX", "leaf": "L", "intermediates": ["I2"], "root": "C1",
        "candidate_order": 3, "round": 2, "bind_rounds": {"C1": "R1"}})
    check("登记混合候选 I2@R2+C1@R1", st == 200 and mix.get("ok"), str(mix)[:200])

    st, rmix = call("POST", "/api/ocsp/verifications/V17/review", {"path_id": "P2-MIX"})
    check("混合链复核拦截",
          st == 200 and rmix.get("decision") == "blocked_mixed_chain" and rmix.get("can_issue_chain") is False,
          str(rmix)[:300])

    st, rev = call("POST", "/api/ocsp/verifications/V17/review", {"path_id": "P2"})
    check("I2 新链复核要求重新验证",
          st == 200 and rev.get("decision") == "reverify_required" and rev.get("can_issue_chain") is False
          and [n["cert_id"] for n in rev.get("original_chain", [])] == ["L", "I1", "C1"],
          str(rev)[:300])

    st, cf = call("POST", "/api/trust/paths/P2/confirm")
    check("确认另一条链 P2", st == 200 and cf.get("ok") and cf["path"]["status"] == "已确认", str(cf)[:200])

    st, final = call("GET", "/api/ocsp/verifications/V17")
    v17 = final.get("verification", {})
    check("重查 V17 三节点不变",
          [n["cert_id"] for n in v17.get("adopted_chain", {}).get("nodes", [])] == ["L", "I1", "C1"])
    check("V17 当日依据快照未被改写",
          json.dumps(v17.get("adopted_chain"), sort_keys=True, ensure_ascii=False)
          == json.dumps(snap, sort_keys=True, ensure_ascii=False))

    st, cl = call("GET", "/api/ocsp/checklist", query={"verification_id": "V17"})
    labels = {i["category_label"] for i in cl.get("items", [])}
    check("复核清单三类标注齐全",
          {"链版本变化", "本来就不满足的条件", "确认轮次混用（禁止跨轮拼接）"} <= labels, str(labels))

    print()
    if FAILURES:
        print(f"SMOKE FAILED: {len(FAILURES)} -> {FAILURES}")
        return 1
    print("SMOKE OK: S11 叙事在真实 HTTP 接口上全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
