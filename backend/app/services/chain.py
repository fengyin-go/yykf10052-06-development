"""证书链领域服务：字段、状态和动作来自业务配置，数据处理骨架由基类复用。

S11 起，证书链的可信判定（根/中间共同生效的签发条件、确认轮次、
跨轮拼接拦截、有效路径查询）委托给 ``app.services.trust_chain`` 领域引擎，
本类保留通用工作台的登记/动作骨架并暴露同名场景方法。
"""
from __future__ import annotations

from typing import Any

from app.services.base import BaseModuleService
from app.services.trust_chain import trust_engine


class ChainService(BaseModuleService):
    MODULE = "chain"
    ENTITY = "证书链"
    OPERATION_TERM = "链确认"
    ACTION_HOLD = None
    LIST_FIELDS = ["链编号", "根证书号", "中间证书", "末端证书", "负责人", "附注"]
    REQUIRED_FIELDS = ["链编号", "根证书号", "中间证书"]
    STATUS_ORDER = ["草稿", "待确认", "已确认", "已撤回"]
    ACTION_RULES = {"链确认": "已确认", "提交确认": "待确认", "撤回记录": "已撤回"}
    NEGATIVE_ACTIONS = ["撤回记录"]

    # ---- S11 可信链场景入口（委托领域引擎） ------------------------------

    def register_trust_certificate(self, values: dict[str, Any]) -> dict[str, Any]:
        return trust_engine.register_certificate(values)

    def confirm_trust_certificate(self, cert_id: str, values: dict[str, Any] | None = None) -> dict[str, Any]:
        return trust_engine.confirm_certificate(cert_id, values)

    def register_trust_path(self, values: dict[str, Any]) -> dict[str, Any]:
        return trust_engine.register_path(values)

    def list_trust_paths(self, leaf: str | None = None) -> list[dict[str, Any]]:
        return trust_engine.list_paths(leaf)

    def query_valid_path(
        self, leaf: str, *, path_id: str | None = None, index: int | None = None
    ) -> dict[str, Any]:
        """查询一次有效路径；L/I1/C1 场景返回三个节点 [L, I1, C1]。"""
        return trust_engine.query_valid_path(leaf, path_id=path_id, index=index)

    def select_candidate(
        self, leaf: str, *, path_id: str | None = None, index: int | None = None
    ) -> dict[str, Any]:
        return trust_engine.select_candidate(leaf, path_id=path_id, index=index)

    def confirm_trust_path(self, path_id: str, values: dict[str, Any] | None = None) -> dict[str, Any]:
        return trust_engine.confirm_path(path_id, values)

    def evaluate_path(self, path: str | dict[str, Any], *, as_of: str | None = None) -> dict[str, Any]:
        return trust_engine.evaluate_path(path, as_of=as_of)

    def trust_basis(self) -> dict[str, Any]:
        return trust_engine.get_basis()
