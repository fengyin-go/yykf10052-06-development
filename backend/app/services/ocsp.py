"""在线验证领域服务：字段、状态和动作来自业务配置，数据处理骨架由基类复用。

S11 起，在线验证受理使用 ``app.services.trust_chain`` 的可信链判定规则：
核对末端证书与完整有效链、固化采用链快照、同步复核清单、中断恢复与
链版本变化复核都在领域引擎中完成；本类保留通用工作台骨架并暴露入口。
"""
from __future__ import annotations

from typing import Any

from app.services.base import BaseModuleService
from app.services.trust_chain import trust_engine


class OcspService(BaseModuleService):
    MODULE = "ocsp"
    ENTITY = "在线验证"
    OPERATION_TERM = "验证确认"
    ACTION_HOLD = None
    LIST_FIELDS = ["验证编号", "证书编号", "验证时间", "验证结果", "负责人", "附注"]
    REQUIRED_FIELDS = ["验证编号", "证书编号", "验证时间"]
    STATUS_ORDER = ["草稿", "待确认", "已确认", "已撤回"]
    ACTION_RULES = {"验证确认": "已确认", "提交确认": "待确认", "撤回记录": "已撤回"}
    NEGATIVE_ACTIONS = ["撤回记录"]

    # ---- S11 在线验证场景入口（委托可信链引擎） --------------------------

    def submit_verification(self, values: dict[str, Any]) -> dict[str, Any]:
        """受理在线验证：链资格依据核对 + 采用链快照 + 复核清单同步。"""
        return trust_engine.submit_verification(values)

    def get_verification(self, verification_id: str) -> dict[str, Any]:
        return trust_engine.get_verification(verification_id)

    def list_verifications(self, leaf: str | None = None) -> list[dict[str, Any]]:
        return trust_engine.list_verifications(leaf)

    def recover_verification(self, verification_id: str) -> dict[str, Any]:
        """中断恢复后回查采用的整条确认链。"""
        return trust_engine.recover_verification(verification_id)

    def review_chain_change(self, verification_id: str, values: dict[str, Any] | None = None) -> dict[str, Any]:
        """复核链版本变化：原链继续 / 重新验证 / 拦截混合链。"""
        return trust_engine.review_chain_change(verification_id, values)

    def list_checklist(
        self,
        *,
        verification_id: str | None = None,
        leaf: str | None = None,
        category: str | None = None,
    ) -> dict[str, Any]:
        return trust_engine.list_checklist(
            verification_id=verification_id, leaf=leaf, category=category
        )
