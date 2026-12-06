"""S11 验收场景：可信链判定规则与双版本证书链。

覆盖任务叙述中的每一条断言：

1. 新增对根 C1 与中间 I1/I2 共同生效的链签发条件（链资格依据）；
2. L 对应 I1+C1 的有效路径查询一次包含三个节点 [L, I1, C1]；
3. 两条版本链都指向 L（旧 I1 / 审中 I2），在线验证选第一条候选；
4. V17 提交后未返回期间 C1 确认被更正（产生新确认轮次，旧轮次快照保留）；
5. 中断恢复后仍能回查 V17 采用的整条确认链；
6. 验链结果同步复核清单，分别标注“链版本变化”与“本来就不满足的条件”；
7. 末端证书必须在根与中间的共同签发范围内；
8. I2 不得与旧确认轮次的 C1 拼成混合链，跨轮拼接一律判定无效并拦截签出；
9. 对已选 L 的提交确认 I2 时，复核结论为“原链继续 / 需重新验证”，不签混合链；
10. 完成 V17 后再确认另一条链，重查 V17 三节点与当日确认依据完全一致（不可变）。
"""
from __future__ import annotations

import json

import pytest

from app.services import SERVICES
from app.services.trust_chain import (
    CATEGORY_CONDITION_UNMET,
    CATEGORY_ROUND_MISMATCH,
    CATEGORY_VERSION_CHANGE,
    trust_engine as engine,
)

P1 = "CHAIN-L-I1-C1"
P2 = "CHAIN-L-I2-C1"
P2_MIX = "CHAIN-L-I2-C1-OLDC1"
VID = "V17"


@pytest.fixture(autouse=True)
def reset_trust_state():
    engine.reset()
    yield
    engine.reset()


def register_day_basis(*, with_pending_i2_path: bool = True) -> None:
    """录入“当日”确认依据：L、I1、C1 同属第一轮 R1，签发范围都覆盖 L。"""
    engine.register_certificate(
        {"cert_id": "L", "role": "末端", "round": 1, "scope": ["L"], "note": "末端证书 L"}
    )
    engine.register_certificate(
        {"cert_id": "I1", "role": "中间", "round": 1, "scope": ["L"],
         "conditions": {"is_ca": True, "key_cert_sign": True,
                         "valid_from": "2026-01-01", "valid_to": "2099-12-31"}}
    )
    engine.register_certificate(
        {"cert_id": "C1", "role": "根", "round": 1, "scope": ["L"],
         "conditions": {"is_ca": True, "key_cert_sign": True,
                         "valid_from": "2026-01-01", "valid_to": "2099-12-31"}}
    )
    # 旧版本链（第一条候选）
    engine.register_path({
        "path_id": P1, "leaf": "L", "intermediates": ["I1"], "root": "C1",
        "version": "I1-old", "candidate_order": 1, "round": 1,
    })
    # 正在审的新版本中间 I2（此时尚未确认）及其候选路径（第二条）
    engine.register_certificate(
        {"cert_id": "I2", "role": "中间", "scope": ["L"], "status": "待确认",
         "conditions": {"is_ca": True, "key_cert_sign": True}}
    )
    if with_pending_i2_path:
        engine.register_path({
            "path_id": P2, "leaf": "L", "intermediates": ["I2"], "root": "C1",
            "version": "I2-review", "candidate_order": 2,
        })


def category_items(checklist: dict, category: str) -> list[dict]:
    return checklist["groups"].get(category, {}).get("items", [])


class TestTrustedChainRule:
    def test_basis_defines_joint_root_intermediate_conditions(self):
        basis = engine.get_basis()
        codes = {c["code"] for c in basis["conditions"]}
        assert {"ca_basic_constraints", "key_cert_sign", "issuance_scope",
                "validity_window", "confirmation_round"} <= codes
        scope_rule = next(c for c in basis["conditions"] if c["code"] == "issuance_scope")
        assert "根证书" in scope_rule["applies_to"] and "中间证书" in scope_rule["applies_to"]

    def test_valid_path_query_returns_exactly_three_nodes(self):
        register_day_basis()
        result = engine.query_valid_path("L")
        assert result["ok"] is True
        assert result["valid"] is True
        assert result["nodes"] == ["L", "I1", "C1"]
        assert result["node_count"] == 3
        # 经证书链模块服务入口同样可用
        chain_svc = SERVICES["chain"]
        via_service = chain_svc.query_valid_path("L")
        assert via_service["nodes"] == ["L", "I1", "C1"]
        assert [n["cert_id"] for n in via_service["node_details"]] == ["L", "I1", "C1"]

    def test_leaf_must_be_inside_both_issuer_scopes(self):
        engine.register_certificate({"cert_id": "L", "role": "末端", "round": 1, "scope": ["L"]})
        engine.register_certificate({"cert_id": "I1", "role": "中间", "round": 1, "scope": ["OTHER"]})
        engine.register_certificate({"cert_id": "C1", "role": "根", "round": 1, "scope": ["L"]})
        engine.register_path({"path_id": "P", "leaf": "L", "intermediates": ["I1"],
                              "root": "C1", "round": 1})
        evaluation = engine.evaluate_path("P")
        assert evaluation["valid"] is False
        scope_findings = [f for f in evaluation["findings"] if f["code"] == "issuance_scope"]
        assert len(scope_findings) == 1
        assert scope_findings[0]["node"] == "I1"
        assert scope_findings[0]["category"] == "scope_violation"

    def test_missing_ca_condition_is_reported_as_preexisting_unmet(self):
        engine.register_certificate({"cert_id": "L", "role": "末端", "round": 1})
        engine.register_certificate({"cert_id": "I1", "role": "中间", "round": 1,
                                     "conditions": {"is_ca": False, "key_cert_sign": True}})
        engine.register_certificate({"cert_id": "C1", "role": "根", "round": 1})
        engine.register_path({"path_id": "P", "leaf": "L", "intermediates": ["I1"],
                              "root": "C1", "round": 1})
        evaluation = engine.evaluate_path("P")
        assert evaluation["valid"] is False
        finding = next(f for f in evaluation["findings"] if f["code"] == "ca_basic_constraints")
        assert finding["category"] == CATEGORY_CONDITION_UNMET
        assert finding["category_label"] == "本来就不满足的条件"


class TestS11ScenarioV17:
    def test_full_narrative(self):
        register_day_basis()

        # —— 在线验证已选第一条候选（旧 I1 链） ——
        selected = engine.select_candidate("L", index=0)
        assert selected["path"]["path_id"] == P1
        candidates = engine.list_paths("L")
        assert [p["path_id"] for p in candidates] == [P1, P2]
        assert candidates[0]["selected"] is True

        # —— V17 提交后未返回（模拟中断），采用链在提交时即固化 ——
        submitted = engine.submit_verification({
            "verification_id": VID, "leaf": "L", "interrupt": True,
        })
        v17 = submitted["verification"]
        assert v17["state"] == "已中断"
        assert v17["response_returned"] is False
        assert v17["path_id"] == P1
        snapshot_day = json.loads(json.dumps(v17["adopted_chain"]))
        assert [n["cert_id"] for n in snapshot_day["nodes"]] == ["L", "I1", "C1"]
        issuer_rounds = {n["cert_id"]: n["round_id"] for n in snapshot_day["nodes"]
                         if n["role"] in ("中间", "根")}
        assert issuer_rounds == {"I1": "R1", "C1": "R1"}

        # 受理同步的复核清单已分别标注：链版本变化（双候选并存）
        # 与本来就不满足的条件（审中 I2 尚未确认）。
        checklist0 = engine.list_checklist(verification_id=VID)
        version_items = category_items(checklist0, CATEGORY_VERSION_CHANGE)
        unmet_items = category_items(checklist0, CATEGORY_CONDITION_UNMET)
        assert any("两份不同版本" in i["message"] and i["path_id"] == P2 for i in version_items)
        assert any(i["code"] == "confirmation_pending" and i["node"] == "I2" for i in unmet_items)
        assert all(i["category_label"] for i in checklist0["items"])

        # —— 提交未返回期间，根 C1 的确认发生更正：产生 R2，R1 依据冻结保留 ——
        correction = engine.confirm_certificate("C1", {
            "round": 2,
            "scope": ["L"],
            "conditions": {"is_ca": True, "key_cert_sign": True, "valid_to": "2027-12-31"},
            "note": "根 C1 确认更正：补正签发条件有效期",
            "correction": True,
        })
        assert correction["confirmation"]["round_id"] == "R2"
        c1 = engine.get_certificate("C1")
        assert [c["round_id"] for c in c1["confirmations"]] == ["R1", "R2"]
        old_basis = c1["confirmations"][0]["basis"]
        new_basis = c1["confirmations"][1]["basis"]
        assert old_basis["conditions"]["valid_to"] == "2099-12-31"
        assert new_basis["conditions"]["valid_to"] == "2027-12-31"
        assert c1["current_round"] == "R2"

        # —— 中断恢复：仍能回查采用的整条确认链，且仍是当日 R1 依据 ——
        recovered = engine.recover_verification(VID)
        assert recovered["ok"] is True
        adopted = recovered["adopted_chain"]
        assert [n["cert_id"] for n in adopted["nodes"]] == ["L", "I1", "C1"]
        assert {n["cert_id"]: n["round_id"] for n in adopted["nodes"] if n["role"] in ("中间", "根")} == {
            "I1": "R1", "C1": "R1"}
        v17_after_recover = engine.get_verification(VID)
        assert v17_after_recover["state"] == "已恢复"
        assert v17_after_recover["recovered_at"] is not None

        # —— 录入 I2 的待确认路径（更正后的当前 C1=R2）：不得混搭旧轮次 C1 ——
        # 以同 path_id 重新录入/解析，默认绑定必须落到更正后的 C1-R2。
        reregister = engine.register_path({
            "path_id": P2, "leaf": "L", "intermediates": ["I2"], "root": "C1",
            "version": "I2-review", "candidate_order": 2,
        })
        p2_now = reregister["path"]
        assert p2_now["bindings"]["C1"]["round_id"] == "R2"
        assert p2_now["bindings"]["I2"]["confirmed"] is False
        p2_eval = engine.evaluate_path(P2)
        assert p2_eval["mixed"] is False
        assert any(f["code"] == "confirmation_pending" and f["node"] == "I2"
                   for f in p2_eval["findings"])

        # 显式把 I2 新链段与旧确认轮次 C1-R1 拼在一起 —— 必须判混合链。
        mixed_reg = engine.register_path({
            "path_id": P2_MIX, "leaf": "L", "intermediates": ["I2"], "root": "C1",
            "version": "I2-mixed", "candidate_order": 3, "round": 2,
            "bind_rounds": {"C1": "R1"},
        })
        assert mixed_reg["path"]["bindings"]["C1"]["round_id"] == "R1"

        # —— 对已选中的 L 提交时确认 I2（R2） ——
        engine.confirm_certificate("I2", {"round": 2, "note": "审中 I2 确认通过"})

        # 混合链判定与确认拦截
        mixed_eval = engine.evaluate_path(P2_MIX)
        assert mixed_eval["valid"] is False
        assert mixed_eval["mixed"] is True
        round_findings = [f for f in mixed_eval["findings"]
                          if f["category"] == CATEGORY_ROUND_MISMATCH]
        assert round_findings and "C1@R1" in round_findings[0]["message"] and "I2@R2" in round_findings[0]["message"]
        confirm_mix = engine.confirm_path(P2_MIX)
        assert confirm_mix["ok"] is False
        assert confirm_mix["path"]["status"] == "待确认"

        # 复核 V17 面对 I2 确认事件：相干的新链 P2（I2@R2+C1@R2）须重新验证；
        # V17 原链可继续留存，系统不得签出混合链。
        review_new = engine.review_chain_change(VID, {"path_id": P2})
        assert review_new["decision"] == "reverify_required"
        assert review_new["reverify_required"] is True
        assert review_new["can_issue_chain"] is False
        assert [n["cert_id"] for n in review_new["original_chain"]] == ["L", "I1", "C1"]
        assert {n["cert_id"]: n["round_id"] for n in review_new["new_chain"]
                if n["role"] in ("中间", "根")} == {"I2": "R2", "C1": "R2"}

        # 对混合候选的复核必须直接拦截
        review_mix = engine.review_chain_change(VID, {"path_id": P2_MIX})
        assert review_mix["decision"] == "blocked_mixed_chain"
        assert review_mix["ok"] is False
        assert review_mix["can_issue_chain"] is False
        assert review_mix["blocked_findings"]

        # —— 完成 V17 后再确认另一条链 P2（相干 R2 链） ——
        confirm_p2 = engine.confirm_path(P2)
        assert confirm_p2["ok"] is True
        assert confirm_p2["path"]["status"] == "已确认"

        # —— 重查 V17：三节点与当日确认依据逐字节一致，后续确认不改写快照 ——
        v17_final = engine.get_verification(VID)
        assert json.dumps(v17_final["adopted_chain"], sort_keys=True, ensure_ascii=False) == \
            json.dumps(snapshot_day, sort_keys=True, ensure_ascii=False)
        assert [n["cert_id"] for n in v17_final["adopted_chain"]["nodes"]] == ["L", "I1", "C1"]
        assert v17_final["adopted_chain"]["captured_at"] == snapshot_day["captured_at"]
        assert v17_final["path_id"] == P1

        # 复核清单最终同时保留三类标注
        checklist = engine.list_checklist(verification_id=VID)
        categories = {item["category"] for item in checklist["items"]}
        assert CATEGORY_VERSION_CHANGE in categories
        assert CATEGORY_CONDITION_UNMET in categories
        assert CATEGORY_ROUND_MISMATCH in categories
        labels = {item["category_label"] for item in checklist["items"]}
        assert "链版本变化" in labels
        assert "本来就不满足的条件" in labels
        assert any(("不同确认轮次" in i["message"] and "拼成一条有效链" in i["message"])
                   for i in checklist["items"])

        # 在线验证模块服务入口同样能恢复/复核/查清单
        ocsp_svc = SERVICES["ocsp"]
        again = ocsp_svc.get_verification(VID)
        assert [n["cert_id"] for n in again["adopted_chain"]["nodes"]] == ["L", "I1", "C1"]
        cl = ocsp_svc.list_checklist(verification_id=VID)
        assert cl["total"] >= 3

    def test_review_same_chain_continues_original(self):
        register_day_basis(with_pending_i2_path=False)
        engine.select_candidate("L", index=0)
        engine.submit_verification({"verification_id": "V18", "leaf": "L"})
        review = engine.review_chain_change("V18")
        assert review["decision"] == "continue_original"
        assert review["ok"] is True
        assert review["can_issue_chain"] is True

    def test_verification_persists_across_engine_instance(self):
        """模拟进程重启：新的引擎单例仍从同一持久化仓库回查 V17 整条链。"""
        register_day_basis(with_pending_i2_path=False)
        engine.submit_verification({"verification_id": VID, "leaf": "L"})
        # 直接构造一个新的服务对象（存储是同一个 SQLite JSON 仓库）
        from app.services.trust_chain import TrustChainService
        reloaded = TrustChainService()
        record = reloaded.get_verification(VID)
        assert [n["cert_id"] for n in record["adopted_chain"]["nodes"]] == ["L", "I1", "C1"]
        recovered = reloaded.recover_verification(VID)
        assert recovered["ok"] is True


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
