"""S11 HTTP 接口验收：通过 FastAPI 路由走完整在线验证受理场景。

若环境未安装 httpx（TestClient 依赖），本文件整体跳过；
服务层场景由 test_s11_trust_chain.py 覆盖。
"""
from __future__ import annotations

import json

import pytest

pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402
from app.services.trust_chain import trust_engine  # noqa: E402


@pytest.fixture()
def client():
    trust_engine.reset()
    with TestClient(app) as c:
        yield c
    trust_engine.reset()


def _build(client: TestClient) -> None:
    # 当日确认依据：L / I1 / C1 同在 R1，签发范围覆盖 L
    assert client.post("/api/trust/certificates", json={
        "cert_id": "L", "role": "末端", "round": 1, "scope": ["L"]}).json()["ok"]
    assert client.post("/api/trust/certificates", json={
        "cert_id": "I1", "role": "中间", "round": 1, "scope": ["L"]}).json()["ok"]
    assert client.post("/api/trust/certificates", json={
        "cert_id": "C1", "role": "根", "round": 1, "scope": ["L"]}).json()["ok"]
    r = client.post("/api/chain/paths", json={
        "链编号": "P1", "leaf": "L", "中间证书": ["I1"], "根证书号": "C1",
        "version": "I1", "候选序号": 1, "确认轮次": 1,
    })
    assert r.status_code == 200 and r.json()["ok"]
    # 审中的 I2 与第二条候选（使用中文字段别名）
    assert client.post("/api/trust/certificates", json={
        "证书编号": "I2", "角色": "中间", "签发范围": ["L"], "status": "待确认"}).json()["ok"]
    r = client.post("/api/trust/paths", json={
        "path_id": "P2", "leaf": "L", "intermediates": ["I2"], "root": "C1",
        "version": "I2", "candidate_order": 2,
    })
    assert r.json()["ok"]


def test_health_and_basis(client: TestClient):
    health = client.get("/api/health").json()
    assert health["ok"] is True
    basis = client.get("/api/trust/basis").json()["basis"]
    assert basis["rule_id"].startswith("TRUST-CHAIN-JOINT-ISSUANCE")
    assert len(basis["conditions"]) == 5


def test_valid_path_http_returns_three_nodes(client: TestClient):
    _build(client)
    resp = client.get("/api/chain/valid-path", params={"leaf": "L"})
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["ok"] is True and data["valid"] is True
    assert data["nodes"] == ["L", "I1", "C1"]
    assert data["node_count"] == 3
    # 通用资源路由不应吞掉 /api/chain/paths 静态路径
    listed = client.get("/api/chain/paths", params={"leaf": "L"})
    assert listed.status_code == 200
    assert {p["path_id"] for p in listed.json()["items"]} == {"P1", "P2"}


def test_v17_interrupt_recover_immutable_and_mix_blocked(client: TestClient):
    _build(client)
    # 选定第一条候选
    sel = client.post("/api/trust/select", json={"leaf": "L", "index": 0})
    assert sel.json()["path"]["path_id"] == "P1"

    # V17 提交但未返回（中断）
    submit = client.post("/api/ocsp/verify", json={
        "验证编号": "V17", "证书编号": "L", "interrupt": True})
    assert submit.status_code == 200, submit.text
    body = submit.json()
    assert body["ok"] is True
    v17 = body["verification"]
    assert v17["state"] == "已中断"
    snapshot = json.loads(json.dumps(v17["adopted_chain"]))
    assert [n["cert_id"] for n in snapshot["nodes"]] == ["L", "I1", "C1"]
    cats = {i["category"] for i in body["checklist"]}
    assert "chain_version_change" in cats
    assert "condition_unmet" in cats

    # 期间 C1 确认更正到 R2
    corr = client.post("/api/trust/certificates/C1/confirm", json={
        "round": 2, "correction": True,
        "conditions": {"is_ca": True, "key_cert_sign": True, "valid_to": "2027-12-31"}})
    assert corr.json()["confirmation"]["round_id"] == "R2"

    # 恢复并回查整条采用链
    rec = client.post("/api/ocsp/verifications/V17/recover")
    assert rec.status_code == 200 and rec.json()["ok"]
    adopted = rec.json()["adopted_chain"]
    assert [n["cert_id"] for n in adopted["nodes"]] == ["L", "I1", "C1"]
    assert {n["cert_id"]: n["round_id"] for n in adopted["nodes"] if n["role"] == "根"} == {"C1": "R1"}

    # 混合链：I2@R2 + 旧轮次 C1@R1
    client.post("/api/trust/certificates/I2/confirm", json={"round": 2})
    mix = client.post("/api/trust/paths", json={
        "path_id": "P2-MIX", "leaf": "L", "intermediates": ["I2"], "root": "C1",
        "candidate_order": 3, "round": 2, "bind_rounds": {"C1": "R1"}})
    assert mix.json()["ok"] is True
    eval_mix = client.get("/api/trust/paths/P2-MIX").json()["path"]
    # 直接评估
    ev = client.post("/api/ocsp/verify", json={"verification_id": "V-MIX", "path_id": "P2-MIX"})
    # V-MIX 受理本身会判定无效（规则结果，不是 HTTP 错误）
    assert ev.json()["verification"]["mixed"] is True

    review_mix = client.post("/api/ocsp/verifications/V17/review", json={"path_id": "P2-MIX"})
    rb = review_mix.json()
    assert rb["decision"] == "blocked_mixed_chain"
    assert rb["ok"] is False and rb["can_issue_chain"] is False

    # 相干新链 P2（I2@R2 + C1@R2）复核 -> 需重新验证
    review = client.post("/api/ocsp/verifications/V17/review", json={"path_id": "P2"})
    rj = review.json()
    assert rj["decision"] == "reverify_required"
    assert rj["can_issue_chain"] is False
    assert [n["cert_id"] for n in rj["original_chain"]] == ["L", "I1", "C1"]

    # 确认另一条链
    confirm = client.post("/api/trust/paths/P2/confirm")
    assert confirm.json()["ok"] is True
    assert confirm.json()["path"]["status"] == "已确认"

    # 重查 V17：快照与当日完全一致
    final = client.get("/api/ocsp/verifications/V17").json()["verification"]
    assert json.dumps(final["adopted_chain"], sort_keys=True, ensure_ascii=False) == \
        json.dumps(snapshot, sort_keys=True, ensure_ascii=False)
    assert final["path_id"] == "P1"

    # 复核清单可按验证单与类别查询
    cl = client.get("/api/ocsp/checklist", params={"verification_id": "V17"}).json()
    labels = {i["category_label"] for i in cl["items"]}
    assert "链版本变化" in labels
    assert "本来就不满足的条件" in labels
    assert "确认轮次混用（禁止跨轮拼接）" in labels


def test_unknown_verification_returns_404(client: TestClient):
    resp = client.get("/api/ocsp/verifications/NOPE")
    assert resp.status_code == 404


def test_generic_module_crud_still_works(client: TestClient):
    # 通用资源路由回归：chain 登记与动作
    created = client.post("/api/chain", json={"values": {
        "链编号": "CHAI-TEST", "根证书号": "C-G", "中间证书": "I-G",
        "末端证书": "L-G", "负责人": "tester"}})
    assert created.json()["ok"] is True
    entry_id = created.json()["entry"]["id"]
    action = client.post(f"/api/chain/{entry_id}/actions", json={"action": "链确认"})
    assert action.json()["ok"] is True
    assert action.json()["entry"]["status"] == "已确认"
    listing = client.get("/api/chain", params={"keyword": "CHAI-TEST"})
    assert listing.json()["total"] >= 1
