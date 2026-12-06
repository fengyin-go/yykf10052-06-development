"""可信链判定领域服务（S11）。

新增“对根证书与中间证书共同生效的证书链签发条件”，供在线验证受理使用：

* ``ChainQualificationRule`` 是链资格依据：根、中间两张签发证书必须同时满足
  CA 约束、keyCertSign、有效期，且末端证书必须同时落在根与中间的签发范围内；
* 每张证书的每一次确认都生成不可变的“确认依据快照”，并归入一个确认轮次；
* 一条候选链在任何时刻都只能引用同一确认轮次的节点依据，跨轮拼接
  （例如 I2 配旧轮次 C1）一律判为混合链并阻断；
* 在线验证提交时把“采用的整条确认链”深拷贝为不可变快照（adopted_chain），
  中断恢复与事后重查都回查这份快照，后续确认另一条链不会改写 V 记录；
* 验链结论同步为复核清单条目，按 ``chain_version_change``（链版本变化）与
  ``condition_unmet``（本来就不满足的签发条件）等类别分别标明。

持久化复用统一的 SQLite JSON 仓库（模块键 ``trust_chain``，记录以
``record_type`` 区分），因此进程重启 / 验证中断后仍可回查。
"""
from __future__ import annotations

import copy
import re
from datetime import date, datetime
from typing import Any

from app.store import store

MODULE = "trust_chain"

# ---------------------------------------------------------------------------
# 链资格依据：对根证书与中间证书共同生效的签发条件
# ---------------------------------------------------------------------------

RULE_ID = "TRUST-CHAIN-JOINT-ISSUANCE"
RULE_VERSION = "2026-12-06.v1"
RULE_NAME = "根证书与中间证书共同生效的证书链签发条件"

# category 是机器可读分类，category_label 是复核清单上的中文标注。
CATEGORY_VERSION_CHANGE = "chain_version_change"
CATEGORY_CONDITION_UNMET = "condition_unmet"
CATEGORY_ROUND_MISMATCH = "round_mismatch"
CATEGORY_SCOPE_VIOLATION = "scope_violation"

CATEGORY_LABELS: dict[str, str] = {
    CATEGORY_VERSION_CHANGE: "链版本变化",
    CATEGORY_CONDITION_UNMET: "本来就不满足的条件",
    CATEGORY_ROUND_MISMATCH: "确认轮次混用（禁止跨轮拼接）",
    CATEGORY_SCOPE_VIOLATION: "超出共同签发范围",
}

# 规则条款：applies_to 标明该条件对哪些节点共同生效。
QUALIFICATION_CONDITIONS: list[dict[str, str]] = [
    {
        "code": "ca_basic_constraints",
        "label": "签发证书必须具备 CA 基本约束（basicConstraints CA:TRUE）",
        "applies_to": "根证书、中间证书",
    },
    {
        "code": "key_cert_sign",
        "label": "签发证书密钥用法必须包含 keyCertSign",
        "applies_to": "根证书、中间证书",
    },
    {
        "code": "issuance_scope",
        "label": "末端证书必须同时落在根证书与中间证书声明的签发范围内（共同范围）",
        "applies_to": "根证书、中间证书、末端证书",
    },
    {
        "code": "validity_window",
        "label": "证书在验证时点处于有效期内",
        "applies_to": "末端证书、中间证书、根证书",
    },
    {
        "code": "confirmation_round",
        "label": "链上各节点必须来自同一确认轮次，不得把不同轮次的链段拼成一条链",
        "applies_to": "整条证书链",
    },
]

ROLE_LEAF = "末端"
ROLE_INTERMEDIATE = "中间"
ROLE_ROOT = "根"
ISSUER_ROLES = (ROLE_INTERMEDIATE, ROLE_ROOT)

STATUS_PENDING = "待确认"
STATUS_CONFIRMED = "已确认"
STATUS_WITHDRAWN = "已撤回"

VERIFY_INTERRUPTED = "已中断"
VERIFY_SUBMITTED = "已提交"
VERIFY_COMPLETED = "已完成"
VERIFY_RECOVERED = "已恢复"

_CN_NUM = {"一": 1, "二": 2, "三": 3, "四": 4, "五": 5, "六": 6, "七": 7, "八": 8, "九": 9, "十": 10}


class TrustChainError(Exception):
    """领域操作无法完成（如记录不存在）；规则判定失败不抛异常，返回 valid=False。"""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


# ---------------------------------------------------------------------------
# 入参归一化小工具：同时接受中英文/多种常见字段名
# ---------------------------------------------------------------------------

def pick(payload: dict[str, Any], *keys: str, default: Any = None) -> Any:
    """按候选字段名取第一个非空值。"""
    for key in keys:
        if key in payload and payload[key] is not None and str(payload[key]).strip() != "":
            return payload[key]
    # 再做一次忽略大小写/下划线的宽松匹配
    wanted = {re.sub(r"[\s_\-]", "", k).casefold() for k in keys}
    for key, value in payload.items():
        if value is None or str(value).strip() == "":
            continue
        if re.sub(r"[\s_\-]", "", str(key)).casefold() in wanted:
            return value
    return default


def as_str_list(value: Any) -> list[str]:
    """把 "I1、I2" / ["I1"] / "I1, I2" 之类的值归一成字符串列表。"""
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        for item in value:
            out.extend(as_str_list(item))
        return [x for x in out if x]
    text = str(value).strip()
    if not text:
        return []
    parts = re.split(r"[,，、;；\s]+", text)
    return [p.strip() for p in parts if p.strip()]


def norm_round(value: Any) -> str | None:
    """把 1 / "1" / "R1" / "round-1" / "第一轮" 归一为 "R1"。"""
    if value is None or str(value).strip() == "":
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return f"R{int(value)}"
    text = str(value).strip()
    m = re.search(r"(\d+)", text)
    if m:
        return f"R{int(m.group(1))}"
    for cn, num in _CN_NUM.items():
        if cn in text:
            return f"R{num}"
    return text.upper() if text else None


def now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def today_str() -> str:
    return date.today().isoformat()


def deep_copy(value: Any) -> Any:
    return copy.deepcopy(value)


def _scope_covers(scope: Any, leaf_id: str) -> bool:
    scopes = as_str_list(scope)
    if not scopes:
        return False
    if "*" in scopes or "全部" in scopes or "all" in {s.casefold() for s in scopes}:
        return True
    return leaf_id in scopes


def _condition_basis(cert: dict[str, Any], confirmation: dict[str, Any] | None) -> dict[str, Any]:
    """取某轮确认时冻结的条件依据；旧记录没有快照时回退到证书当前条件。"""
    if confirmation and isinstance(confirmation.get("basis"), dict):
        return confirmation["basis"].get("conditions") or cert.get("conditions") or {}
    return cert.get("conditions") or {}


def _scope_basis(cert: dict[str, Any], confirmation: dict[str, Any] | None) -> list[str]:
    if confirmation and isinstance(confirmation.get("basis"), dict):
        scope = confirmation["basis"].get("scope")
        if scope is not None:
            return as_str_list(scope)
    return as_str_list(cert.get("scope"))


# ---------------------------------------------------------------------------
# 领域服务
# ---------------------------------------------------------------------------

class TrustChainService:
    """可信链判定、候选路径、在线验证快照与复核清单的统一入口。"""

    MODULE = MODULE

    # ---- 基础读写 ---------------------------------------------------------

    def _rows(self) -> list[dict[str, Any]]:
        return store.rows(self.MODULE)

    @staticmethod
    def _next_id(rows: list[dict[str, Any]]) -> int:
        return max((int(row.get("id", 0)) for row in rows), default=0) + 1

    @staticmethod
    def _find(rows: list[dict[str, Any]], record_type: str, **match: Any) -> dict[str, Any] | None:
        for row in rows:
            if row.get("record_type") != record_type:
                continue
            if all(row.get(key) == value for key, value in match.items()):
                return row
        return None

    def get_basis(self) -> dict[str, Any]:
        """返回当前生效的链资格依据（规则）。"""
        return {
            "rule_id": RULE_ID,
            "rule_version": RULE_VERSION,
            "rule_name": RULE_NAME,
            "conditions": deep_copy(QUALIFICATION_CONDITIONS),
            "categories": deep_copy(CATEGORY_LABELS),
        }

    def reset(self) -> None:
        """清空可信链领域记录（验收脚本 / 测试隔离用）。"""
        with store.edit(self.MODULE):
            rows = store.rows(self.MODULE)
            rows.clear()

    # ---- 确认轮次 ---------------------------------------------------------

    def _ensure_round(self, rows: list[dict[str, Any]], round_id: str | None, note: str = "") -> str:
        round_id = norm_round(round_id) or f"R{self._max_round_seq(rows) + 1}"
        if self._find(rows, "round", round_id=round_id) is None:
            seq = int(round_id.rsplit("R", 1)[-1]) if round_id.endswith(tuple("0123456789")) and "R" in round_id else self._max_round_seq(rows) + 1
            rows.append(
                {
                    "id": self._next_id(rows),
                    "record_type": "round",
                    "round_id": round_id,
                    "seq": seq,
                    "label": f"第{seq}轮确认",
                    "created_at": now_iso(),
                    "note": note,
                }
            )
        return round_id

    @staticmethod
    def _max_round_seq(rows: list[dict[str, Any]]) -> int:
        seq = 0
        for row in rows:
            if row.get("record_type") == "round":
                m = re.search(r"(\d+)", str(row.get("round_id", "")))
                if m:
                    seq = max(seq, int(m.group(1)))
        return seq

    def list_rounds(self) -> list[dict[str, Any]]:
        return [r for r in self._rows() if r.get("record_type") == "round"]

    # ---- 证书与确认依据 ---------------------------------------------------

    def register_certificate(self, payload: dict[str, Any]) -> dict[str, Any]:
        """录入一张证书（末端 L / 中间 I1、I2 / 根 C1），可同时建立首轮确认依据。"""
        cert_id = str(pick(payload, "cert_id", "证书编号", "certificate_id", "id", default="") or "").strip()
        if not cert_id:
            raise TrustChainError("缺少证书编号（cert_id / 证书编号）")
        role = str(pick(payload, "role", "角色", "证书角色", default=ROLE_LEAF) or ROLE_LEAF).strip()
        if role not in (ROLE_LEAF, ROLE_INTERMEDIATE, ROLE_ROOT):
            # 容忍 “中间证书”“根证书” 这类写法
            if "根" in role:
                role = ROLE_ROOT
            elif "中间" in role:
                role = ROLE_INTERMEDIATE
            elif "末端" in role or "叶子" in role or "终端" in role:
                role = ROLE_LEAF
            else:
                raise TrustChainError(f"未知证书角色：{role}")

        scope = as_str_list(pick(payload, "scope", "签发范围", "scope_list", default=[]))
        conditions = self._normalize_conditions(pick(payload, "conditions", "签发条件", "qualification", default=None), role)
        note = str(pick(payload, "note", "备注", "附注", default="") or "")
        initial_round = norm_round(pick(payload, "round", "确认轮次", "round_id", default=None))
        confirm_now = bool(pick(payload, "confirm", "confirmed", "已确认", default=initial_round is not None or payload.get("status") == STATUS_CONFIRMED))
        status = str(pick(payload, "status", default=STATUS_PENDING) or STATUS_PENDING).strip()

        with store.edit(self.MODULE):
            rows = store.rows(self.MODULE)
            cert = self._find(rows, "certificate", cert_id=cert_id)
            created = cert is None
            if cert is None:
                cert = {
                    "id": self._next_id(rows),
                    "record_type": "certificate",
                    "cert_id": cert_id,
                    "role": role,
                    "subject": str(pick(payload, "subject", "主体", default=cert_id) or cert_id),
                    "scope": scope or (["*"] if role in ISSUER_ROLES else [cert_id]),
                    "conditions": conditions,
                    "status": status if status in (STATUS_PENDING, STATUS_CONFIRMED, STATUS_WITHDRAWN) else STATUS_PENDING,
                    "current_round": None,
                    "confirmations": [],
                    "note": note,
                    "created_at": now_iso(),
                    "updated_at": now_iso(),
                }
                rows.append(cert)
            else:
                cert["role"] = role or cert.get("role")
                if scope:
                    cert["scope"] = scope
                if conditions:
                    cert["conditions"].update(conditions)
                if note:
                    cert["note"] = note
                cert["updated_at"] = now_iso()

            if confirm_now or initial_round:
                round_id = self._ensure_round(rows, initial_round, note="证书录入即确认")
                self._append_confirmation(cert, round_id, note=note or "录入时确认", status=STATUS_CONFIRMED)
                cert["status"] = STATUS_CONFIRMED
            elif created and status == STATUS_CONFIRMED:
                round_id = self._ensure_round(rows, None)
                self._append_confirmation(cert, round_id, note=note or "录入时确认", status=STATUS_CONFIRMED)
                cert["status"] = STATUS_CONFIRMED

            return {"ok": True, "message": f"证书 {cert_id} 已录入（{cert['role']}）", "certificate": deep_copy(cert), "created": created}

    @staticmethod
    def _normalize_conditions(raw: Any, role: str) -> dict[str, Any]:
        if isinstance(raw, dict):
            cond = dict(raw)
        else:
            cond = {}
        # 容忍中文键
        alias = {
            "ca": "is_ca", "CA约束": "is_ca", "基本约束": "is_ca", "是否CA": "is_ca",
            "密钥用法": "key_cert_sign", "keyCertSign": "key_cert_sign",
            "有效期起": "valid_from", "生效时间": "valid_from", "not_before": "valid_from",
            "有效期止": "valid_to", "失效时间": "valid_to", "not_after": "valid_to",
        }
        for cn, en in alias.items():
            if cn in cond and en not in cond:
                cond[en] = cond[cn]
        cond.setdefault("is_ca", True if role in ISSUER_ROLES else False)
        cond.setdefault("key_cert_sign", True if role in ISSUER_ROLES else False)
        cond.setdefault("valid_from", "2000-01-01")
        cond.setdefault("valid_to", "2099-12-31")
        # 布尔归一
        for flag in ("is_ca", "key_cert_sign"):
            value = cond.get(flag, True)
            if isinstance(value, str):
                cond[flag] = value.strip().lower() in ("true", "1", "yes", "是", "ca", "已启用")
            else:
                cond[flag] = bool(value)
        return cond

    def _append_confirmation(
        self,
        cert: dict[str, Any],
        round_id: str,
        *,
        note: str,
        status: str = STATUS_CONFIRMED,
        scope: list[str] | None = None,
        conditions: dict[str, Any] | None = None,
        correction_of: str | int | None = None,
    ) -> dict[str, Any]:
        """冻结一轮确认依据快照（深拷贝，后续更正不改写历史轮次）。"""
        basis_scope = as_str_list(scope) if scope is not None else as_str_list(cert.get("scope"))
        basis_conditions = self._normalize_conditions(conditions or cert.get("conditions") or {}, cert.get("role", ROLE_LEAF))
        seq = int(round_id.rsplit("R", 1)[-1]) if "R" in round_id else self._max_round_seq(self._rows())
        confirmation = {
            "confirmation_id": f"{cert['cert_id']}-{round_id}",
            "round_id": round_id,
            "round_seq": seq,
            "status": status,
            "confirmed_at": now_iso(),
            "note": note,
            "correction_of": correction_of,
            "basis": {
                "rule_id": RULE_ID,
                "rule_version": RULE_VERSION,
                "scope": deep_copy(basis_scope),
                "conditions": deep_copy(basis_conditions),
            },
        }
        cert.setdefault("confirmations", []).append(confirmation)
        cert["current_round"] = round_id
        cert["status"] = STATUS_CONFIRMED
        # 当前生效属性同步为该轮依据（历史快照保持不动）
        cert["scope"] = deep_copy(basis_scope)
        cert["conditions"] = deep_copy(basis_conditions)
        cert["updated_at"] = now_iso()
        return confirmation

    def confirm_certificate(self, cert_id: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """对证书做一次确认；带更正内容时生成新的确认轮次，旧轮次快照保留。"""
        payload = payload or {}
        with store.edit(self.MODULE):
            rows = store.rows(self.MODULE)
            cert = self._find(rows, "certificate", cert_id=cert_id)
            if cert is None:
                raise TrustChainError(f"证书 {cert_id} 未录入，无法确认", status_code=404)
            explicit_round = norm_round(pick(payload, "round", "确认轮次", "round_id", default=None))
            round_id = self._ensure_round(rows, explicit_round, note=str(pick(payload, "note", "备注", default="") or ""))
            scope = pick(payload, "scope", "签发范围", default=None)
            conditions = pick(payload, "conditions", "签发条件", default=None)
            if isinstance(conditions, dict):
                conditions = self._normalize_conditions(conditions, cert.get("role", ROLE_LEAF))
            correction = bool(pick(payload, "correction", "更正", "is_correction", default=False))
            correction_of = None
            if correction or cert.get("current_round") and round_id != cert.get("current_round"):
                correction_of = cert.get("current_round")
            note = str(pick(payload, "note", "备注", "确认说明", default="") or "")
            if not note:
                note = "确认更正" if correction_of else "证书确认"
            confirmation = self._append_confirmation(
                cert,
                round_id,
                note=note,
                scope=as_str_list(scope) if scope is not None else None,
                conditions=conditions if isinstance(conditions, dict) else None,
                correction_of=correction_of,
            )
            return {
                "ok": True,
                "message": f"证书 {cert_id} 已按 {round_id} 轮确认" + ("（更正，旧轮次依据保留）" if correction_of else ""),
                "certificate": deep_copy(cert),
                "confirmation": deep_copy(confirmation),
            }

    def list_certificates(self, role: str | None = None) -> list[dict[str, Any]]:
        rows = [r for r in self._rows() if r.get("record_type") == "certificate"]
        if role:
            rows = [r for r in rows if r.get("role") == role or (role in str(r.get("role", "")))]
        return [deep_copy(r) for r in rows]

    def get_certificate(self, cert_id: str) -> dict[str, Any]:
        cert = self._find(self._rows(), "certificate", cert_id=cert_id)
        if cert is None:
            raise TrustChainError(f"证书 {cert_id} 不存在", status_code=404)
        return deep_copy(cert)

    # ---- 候选链路径 -------------------------------------------------------

    def register_path(self, payload: dict[str, Any]) -> dict[str, Any]:
        """录入一条指向末端证书的候选链（如 L→I1→C1 或 L→I2→C1）。"""
        leaf = str(pick(payload, "leaf", "末端证书", "末端", "leaf_cert", "证书编号", default="") or "").strip()
        intermediates = as_str_list(pick(payload, "intermediates", "中间证书", "中间", "intermediate", default=[]))
        root = str(pick(payload, "root", "根证书号", "根证书", "根", "root_cert", default="") or "").strip()
        if not leaf:
            raise TrustChainError("缺少末端证书（leaf / 末端证书）")
        if not root:
            raise TrustChainError("缺少根证书（root / 根证书号）")
        path_id = str(
            pick(payload, "path_id", "链编号", "path", "id", default=f"PATH-{leaf}-{'-'.join(intermediates) or 'DIRECT'}-{root}")
            or ""
        ).strip()
        version = str(pick(payload, "version", "链版本", "版本", "intermediate_version", default="-".join(intermediates) or "DIRECT") or "")
        order = int(pick(payload, "candidate_order", "候选序号", "order", "序号", default=0) or 0)
        if order <= 0:
            existing = [r for r in self._rows() if r.get("record_type") == "path" and r.get("leaf") == leaf]
            order = max((int(r.get("candidate_order", 0)) for r in existing), default=0) + 1
        round_id = norm_round(pick(payload, "round", "确认轮次", "round_id", default=None))
        # 显式节点轮次钉选（用于复现“把 I2 和旧轮次 C1 拼在一起”的混合尝试）
        pinned = pick(payload, "bind_rounds", "rounds", "节点轮次", "binding_rounds", default=None)
        pinned_map: dict[str, str] = {}
        if isinstance(pinned, dict):
            pinned_map = {str(k): norm_round(v) or str(v) for k, v in pinned.items()}

        node_ids = [leaf, *intermediates, root]
        with store.edit(self.MODULE):
            rows = store.rows(self.MODULE)
            path = self._find(rows, "path", path_id=path_id)
            created = path is None
            if path is None:
                path = {
                    "id": self._next_id(rows),
                    "record_type": "path",
                    "path_id": path_id,
                    "leaf": leaf,
                    "intermediates": intermediates,
                    "root": root,
                    "node_ids": node_ids,
                    "version": version,
                    "candidate_order": order,
                    "round_id": round_id,
                    "pinned_rounds": pinned_map,
                    "bindings": {},
                    "selected": False,
                    "status": str(pick(payload, "status", default=STATUS_PENDING) or STATUS_PENDING),
                    "note": str(pick(payload, "note", "备注", "附注", default="") or ""),
                    "created_at": now_iso(),
                    "updated_at": now_iso(),
                }
                rows.append(path)
            else:
                path.update(
                    leaf=leaf,
                    intermediates=intermediates,
                    root=root,
                    node_ids=node_ids,
                    version=version or path.get("version"),
                    candidate_order=order or path.get("candidate_order", 1),
                    pinned_rounds=pinned_map or path.get("pinned_rounds", {}),
                    updated_at=now_iso(),
                )
                if round_id:
                    path["round_id"] = round_id
            self._resolve_bindings(rows, path)
            return {
                "ok": True,
                "message": f"候选链 {path_id} 已录入：{' → '.join(node_ids)}",
                "path": deep_copy(path),
                "created": created,
            }

    def _resolve_bindings(self, rows: list[dict[str, Any]], path: dict[str, Any]) -> dict[str, Any]:
        """把路径节点解析到具体证书的某一轮确认依据。

        轮次优先级：节点显式钉选 ``pinned_rounds[cert_id]`` > 路径统一
        ``round_id`` > 证书当前（最新）确认轮次。显式指定的轮次找不到快照时
        如实标记 ``confirmed=False``，绝不静默回退到别的轮次（否则跨轮拼接
        会被掩盖）。
        """
        bindings: dict[str, Any] = {}
        pinned = path.get("pinned_rounds") or {}
        for cert_id in path.get("node_ids", []):
            cert = self._find(rows, "certificate", cert_id=cert_id)
            pin = pinned.get(cert_id)
            role = (cert or {}).get("role") or self._role_of_node(path, cert_id)
            confirmations = (cert or {}).get("confirmations", [])
            # 路径统一轮次只约束签发节点（根/中间）；末端 L 是被核验对象，
            # 其依据取自身最新确认，避免把新轮次强加到末端上造成伪缺失。
            path_round = norm_round(path.get("round_id")) if role in ISSUER_ROLES else None
            requested_round = norm_round(pin) or path_round or (
                cert.get("current_round") if cert else None
            )
            confirmation = None
            if cert is not None and requested_round:
                confirmation = next((c for c in confirmations if c.get("round_id") == requested_round), None)
            if confirmation is None and cert is not None and not pin and not path_round:
                confirmation = confirmations[-1] if confirmations else None
                requested_round = confirmation.get("round_id") if confirmation else cert.get("current_round")
            bindings[cert_id] = {
                "cert_id": cert_id,
                "role": (cert or {}).get("role") if cert else self._role_of_node(path, cert_id),
                "requested_round": requested_round,
                "round_id": confirmation.get("round_id") if confirmation else requested_round,
                "confirmation_id": confirmation.get("confirmation_id") if confirmation else None,
                "confirmed": confirmation is not None,
                "missing_round": bool(requested_round) and confirmation is None,
            }
        path["bindings"] = bindings
        return bindings

    @staticmethod
    def _role_of_node(path: dict[str, Any], cert_id: str) -> str:
        if cert_id == path.get("leaf"):
            return ROLE_LEAF
        if cert_id == path.get("root"):
            return ROLE_ROOT
        return ROLE_INTERMEDIATE

    def list_paths(self, leaf: str | None = None) -> list[dict[str, Any]]:
        rows = [r for r in self._rows() if r.get("record_type") == "path"]
        if leaf:
            rows = [r for r in rows if r.get("leaf") == leaf]
        rows.sort(key=lambda r: (int(r.get("candidate_order", 0)), int(r.get("id", 0))))
        return [deep_copy(r) for r in rows]

    def get_path(self, path_id: str) -> dict[str, Any]:
        path = self._find(self._rows(), "path", path_id=path_id)
        if path is None:
            raise TrustChainError(f"候选链 {path_id} 不存在", status_code=404)
        return deep_copy(path)

    def select_candidate(self, leaf: str, *, path_id: str | None = None, index: int | None = None) -> dict[str, Any]:
        """在线验证选定候选；未指定时按候选序号取第一条（“已选第一条候选”）。"""
        with store.edit(self.MODULE):
            rows = store.rows(self.MODULE)
            candidates = [r for r in rows if r.get("record_type") == "path" and r.get("leaf") == leaf]
            candidates.sort(key=lambda r: (int(r.get("candidate_order", 0)), int(r.get("id", 0))))
            if not candidates:
                raise TrustChainError(f"末端证书 {leaf} 没有可选择的候选链", status_code=404)
            target = None
            if path_id:
                target = next((r for r in candidates if r.get("path_id") == path_id), None)
                if target is None:
                    raise TrustChainError(f"候选链 {path_id} 不属于 {leaf}", status_code=404)
            else:
                idx = 0 if index is None else index
                if idx < 0 or idx >= len(candidates):
                    raise TrustChainError(f"候选序号 {idx} 超出范围（共 {len(candidates)} 条）")
                target = candidates[idx]
            for item in candidates:
                item["selected"] = item is target
                item["updated_at"] = now_iso()
            return {"ok": True, "message": f"在线验证已选定候选 {target['path_id']}（{' → '.join(target['node_ids'])}）",
                    "path": deep_copy(target)}

    def confirm_path(self, path_id: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """确认一条候选链：重新解析轮次绑定并执行资格判定；混合链不得确认通过。"""
        payload = payload or {}
        with store.edit(self.MODULE):
            rows = store.rows(self.MODULE)
            path = self._find(rows, "path", path_id=path_id)
            if path is None:
                raise TrustChainError(f"候选链 {path_id} 不存在", status_code=404)
            if payload.get("round") is not None:
                path["round_id"] = norm_round(payload.get("round"))
            self._resolve_bindings(rows, path)
            evaluation = self._evaluate(rows, path, as_of=payload.get("as_of"))
            if not evaluation["valid"] and evaluation["mixed"]:
                path["status"] = STATUS_PENDING
                path["last_evaluation"] = {"valid": False, "mixed": True, "at": now_iso(),
                                          "blockers": evaluation["blockers"]}
                return {"ok": False, "message": "候选链包含不同确认轮次的链段，禁止确认成链（不能签出混合链）",
                        "path": deep_copy(path), "evaluation": evaluation}
            path["status"] = STATUS_CONFIRMED if evaluation["valid"] else STATUS_PENDING
            path["confirmed_at"] = now_iso() if evaluation["valid"] else path.get("confirmed_at")
            path["last_evaluation"] = {"valid": evaluation["valid"], "mixed": evaluation["mixed"],
                                        "at": now_iso(), "blockers": evaluation["blockers"]}
            return {"ok": evaluation["valid"],
                    "message": "候选链确认通过，符合链资格依据" if evaluation["valid"] else "候选链仍有未满足的签发条件，保持待确认",
                    "path": deep_copy(path), "evaluation": evaluation}

    # ---- 规则判定 ---------------------------------------------------------

    def evaluate_path(self, path: dict[str, Any] | str, *, as_of: str | None = None) -> dict[str, Any]:
        rows = self._rows()
        if isinstance(path, str):
            path = self._find(rows, "path", path_id=path)
            if path is None:
                raise TrustChainError(f"候选链 {path} 不存在", status_code=404)
        # 直接评估时按仓库当前状态重新解析轮次绑定，避免用到注册时的陈旧绑定。
        self._resolve_bindings(rows, path)
        return self._evaluate(rows, path, as_of=as_of)

    def _evaluate(self, rows: list[dict[str, Any]], path: dict[str, Any], *, as_of: str | None = None) -> dict[str, Any]:
        as_of = as_of or today_str()
        findings: list[dict[str, Any]] = []
        resolved_nodes: list[dict[str, Any]] = []
        issuer_rounds: dict[str, str | None] = {}

        for cert_id in path.get("node_ids", []):
            cert = self._find(rows, "certificate", cert_id=cert_id)
            binding = (path.get("bindings") or {}).get(cert_id) or {}
            role = (cert or {}).get("role") or binding.get("role") or self._role_of_node(path, cert_id)
            confirmation = None
            if cert is not None and binding.get("confirmation_id"):
                confirmation = next(
                    (c for c in cert.get("confirmations", [])
                     if c.get("confirmation_id") == binding.get("confirmation_id")),
                    None,
                )
            if confirmation is None and cert is not None and binding.get("round_id"):
                # 兜底：按绑定轮次精确取快照（注册后未重新解析时也能判定）
                confirmation = next(
                    (c for c in cert.get("confirmations", []) if c.get("round_id") == binding.get("round_id")),
                    None,
                )
            round_id = confirmation.get("round_id") if confirmation else binding.get("round_id")
            if role in ISSUER_ROLES:
                issuer_rounds[cert_id] = round_id
            basis_conditions = _condition_basis(cert or {}, confirmation) if cert else {}
            basis_scope = _scope_basis(cert or {}, confirmation) if cert else []
            node_view = {
                "cert_id": cert_id,
                "role": role,
                "exists": cert is not None,
                "status": (cert or {}).get("status"),
                "round_id": round_id,
                "confirmation_id": confirmation.get("confirmation_id") if confirmation else binding.get("confirmation_id"),
                "confirmed_at": confirmation.get("confirmed_at") if confirmation else None,
                "scope": basis_scope,
                "conditions": deep_copy(basis_conditions),
            }
            resolved_nodes.append(node_view)

            def add(code: str, category: str, severity: str, message: str, **extra: Any) -> None:
                findings.append({
                    "code": code,
                    "category": category,
                    "category_label": CATEGORY_LABELS[category],
                    "severity": severity,
                    "node": cert_id,
                    "role": role,
                    "path_id": path.get("path_id"),
                    "message": message,
                    **extra,
                })

            if cert is None:
                add("certificate_missing", CATEGORY_CONDITION_UNMET, "error",
                    f"链上证书 {cert_id} 尚未录入，无法核对签发条件")
                continue

            if binding.get("missing_round"):
                add("confirmation_round_missing", CATEGORY_ROUND_MISMATCH, "error",
                    f"{role} {cert_id} 被绑定到确认轮次 {binding.get('requested_round')}，"
                    f"但该轮确认依据不存在；不得借用其他轮次依据拼接")
            elif confirmation is None and role in ISSUER_ROLES:
                add("confirmation_pending", CATEGORY_CONDITION_UNMET, "error",
                    f"{role} {cert_id} 仍为待确认，缺少生效的确认依据（本来就不满足的签发条件）",
                    condition_code="confirmation_round")
            elif confirmation is None and role == ROLE_LEAF and not cert.get("confirmations"):
                add("confirmation_pending", CATEGORY_CONDITION_UNMET, "warning",
                    f"末端证书 {cert_id} 尚无确认轮次依据")

            cond = basis_conditions
            if role in ISSUER_ROLES:
                if not cond.get("is_ca"):
                    add("ca_basic_constraints", CATEGORY_CONDITION_UNMET, "error",
                        f"{role} {cert_id} 未声明 CA 基本约束（根与中间须共同满足签发条件）",
                        expected="is_ca=True", actual=cond.get("is_ca"))
                if not cond.get("key_cert_sign"):
                    add("key_cert_sign", CATEGORY_CONDITION_UNMET, "error",
                        f"{role} {cert_id} 的密钥用法未包含 keyCertSign",
                        expected="key_cert_sign=True", actual=cond.get("key_cert_sign"))
                if not _scope_covers(basis_scope, path.get("leaf", "")):
                    add("issuance_scope", CATEGORY_SCOPE_VIOLATION, "error",
                        f"末端证书 {path.get('leaf')} 不在{role} {cert_id} 的签发范围 {basis_scope} 内",
                        expected=f"scope 包含 {path.get('leaf')}", actual=basis_scope)

            # 有效期（按验证时点）
            valid_from = str(cond.get("valid_from") or "0000-01-01")
            valid_to = str(cond.get("valid_to") or "9999-12-31")
            if not (valid_from <= as_of <= valid_to):
                add("validity_window", CATEGORY_CONDITION_UNMET, "error",
                    f"{role} {cert_id} 在验证时点 {as_of} 不在有效期 {valid_from} ~ {valid_to} 内")

        # 跨确认轮次拼接判定：共同生效的签发条件作用于根与中间两张签发证书，
        # 因此只比较签发节点（中间/根）的确认轮次；出现两个及以上不同轮次即混合链。
        confirmed_issuer_rounds = {r for r in issuer_rounds.values() if r}
        mixed = len(confirmed_issuer_rounds) > 1
        if mixed:
            detail = {cid: r for cid, r in issuer_rounds.items()}
            finding = {
                "code": "cross_round_chain",
                "category": CATEGORY_ROUND_MISMATCH,
                "category_label": CATEGORY_LABELS[CATEGORY_ROUND_MISMATCH],
                "severity": "error",
                "node": None,
                "role": "根证书与中间证书",
                "path_id": path.get("path_id"),
                "message": "根/中间签发节点分属不同确认轮次 " + "、".join(f"{cid}@{r}" for cid, r in detail.items())
                           + "；不同确认轮次的两段链不能拼成一条有效链",
                "rounds_by_node": detail,
            }
            findings.append(finding)

        blockers = [f["code"] for f in findings if f["severity"] == "error"]
        valid = not blockers
        return {
            "rule_id": RULE_ID,
            "rule_version": RULE_VERSION,
            "rule_name": RULE_NAME,
            "as_of": as_of,
            "path_id": path.get("path_id"),
            "leaf": path.get("leaf"),
            "node_ids": list(path.get("node_ids", [])),
            "nodes": resolved_nodes,
            "findings": findings,
            "valid": valid,
            "mixed": mixed,
            "blockers": blockers,
            "categories": self._group_findings(findings),
        }

    @staticmethod
    def _group_findings(findings: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
        groups: dict[str, list[dict[str, Any]]] = {}
        for finding in findings:
            groups.setdefault(finding["category"], []).append(finding)
        return groups

    def query_valid_path(self, leaf: str, *, path_id: str | None = None, index: int | None = None) -> dict[str, Any]:
        """查询一次有效路径：返回按 末端→中间→根 排序的节点（三条节点即 [L,I1,C1]）。"""
        candidates = self.list_paths(leaf)
        if path_id:
            candidates = [p for p in candidates if p["path_id"] == path_id]
        elif index is not None:
            candidates = candidates[index:index + 1]
        if not candidates:
            raise TrustChainError(f"末端证书 {leaf} 未登记任何候选链", status_code=404)
        evaluations = []
        for path in candidates:
            evaluation = self.evaluate_path(path)
            evaluations.append((path, evaluation))
        valid_pair = next(((p, e) for p, e in evaluations if e["valid"]), None)
        if valid_pair is None:
            path, evaluation = evaluations[0]
            return {
                "ok": False,
                "valid": False,
                "message": f"未查询到 {leaf} 的有效路径",
                "path": path,
                "nodes": [n["cert_id"] for n in evaluation["nodes"]],
                "node_count": len(evaluation["nodes"]),
                "evaluation": evaluation,
            }
        path, evaluation = valid_pair
        nodes = [n["cert_id"] for n in evaluation["nodes"]]
        return {
            "ok": True,
            "valid": True,
            "message": f"查询到有效路径：{' → '.join(nodes)}（共 {len(nodes)} 个节点）",
            "path": path,
            "nodes": nodes,
            "node_count": len(nodes),
            "node_details": evaluation["nodes"],
            "evaluation": evaluation,
            "basis": self.get_basis(),
        }

    # ---- 在线验证 + 不可变采用链快照 + 复核清单 ---------------------------

    def _checklist_records(self, rows: list[dict[str, Any]], verification_id: str) -> list[dict[str, Any]]:
        return [r for r in rows if r.get("record_type") == "checklist_item" and r.get("verification_id") == verification_id]

    def _sync_checklist(
        self,
        rows: list[dict[str, Any]],
        verification_id: str,
        findings: list[dict[str, Any]],
        *,
        source: str = "verification",
        replace: bool = True,
    ) -> list[dict[str, Any]]:
        """把验链结果同步到复核清单。

        replace=True（首次受理）时清掉该验证单的旧条目后重建；
        replace=False（复核追加）时保留已有条目，把新结论追加进去，
        使“链版本变化”与“本来就不满足的条件”等多轮结论在同一份清单中分别留痕。
        """
        old = self._checklist_records(rows, verification_id)
        if replace:
            for item in old:
                rows.remove(item)
            start_index = 0
        else:
            start_index = len(old)
        items: list[dict[str, Any]] = []
        for offset, finding in enumerate(findings):
            item = {
                "id": self._next_id(rows),
                "record_type": "checklist_item",
                "item_id": f"CL-{verification_id}-{start_index + offset + 1:03d}",
                "verification_id": verification_id,
                "source": source,
                "code": finding["code"],
                "category": finding["category"],
                "category_label": finding["category_label"],
                "severity": finding["severity"],
                "node": finding.get("node"),
                "role": finding.get("role"),
                "message": finding["message"],
                "path_id": finding.get("path_id"),
                "created_at": now_iso(),
            }
            rows.append(item)
            items.append(deep_copy(item))
        return items

    def _signature(self, evaluation: dict[str, Any]) -> list[str]:
        return [f"{n['cert_id']}@{n.get('round_id') or '?'}" for n in evaluation["nodes"]]

    def _version_change_findings(
        self,
        leaf: str,
        evaluation: dict[str, Any],
        rows: list[dict[str, Any]],
        *,
        exclude_vid: str | None = None,
    ) -> list[dict[str, Any]]:
        """与该末端证书上一份已采用验证链比较，标注链版本变化。"""
        previous = None
        for row in sorted(
            (r for r in rows if r.get("record_type") == "verification" and r.get("leaf") == leaf),
            key=lambda r: int(r.get("id", 0)),
            reverse=True,
        ):
            if exclude_vid and row.get("verification_id") == exclude_vid:
                continue
            if row.get("adopted_chain"):
                previous = row
                break
        if previous is None:
            return []
        old_nodes = previous["adopted_chain"].get("nodes", [])
        old_sig = [f"{n.get('cert_id')}@{n.get('round_id') or '?'}" for n in old_nodes]
        new_sig = self._signature(evaluation)
        if old_sig == new_sig:
            return []
        old_path = previous["adopted_chain"].get("path_id")
        new_path = evaluation.get("path_id")
        return [{
            "code": "chain_version_changed",
            "category": CATEGORY_VERSION_CHANGE,
            "category_label": CATEGORY_LABELS[CATEGORY_VERSION_CHANGE],
            "severity": "info",
            "node": None,
            "role": "整条证书链",
            "message": f"链版本发生变化：原采用 {old_path}（{' → '.join(old_sig)}），"
                       f"本次候选 {new_path}（{' → '.join(new_sig)}）；版本变化须单独复核，不得与固有条件问题混同",
            "from_signature": old_sig,
            "to_signature": new_sig,
            "from_path": old_path,
            "to_path": new_path,
        }]

    def submit_verification(self, payload: dict[str, Any]) -> dict[str, Any]:
        """在线验证受理：用链资格依据核对末端证书与完整有效链，固化采用链并同步清单。"""
        vid = str(pick(payload, "verification_id", "验证编号", "vid", "id", default="") or "").strip()
        leaf = str(pick(payload, "leaf", "证书编号", "末端证书", "certificate_id", default="") or "").strip()
        path_id = pick(payload, "path_id", "链编号", "候选链", default=None)
        index = pick(payload, "candidate_index", "候选序号", "候选", "index", default=None)
        interrupt = bool(pick(payload, "interrupt", "中断", "simulate_interrupt", default=False))
        as_of = pick(payload, "as_of", "验证时点", default=None)

        with store.edit(self.MODULE):
            rows = store.rows(self.MODULE)

            if not vid:
                seq = max(
                    (int(m.group(1)) for r in rows if r.get("record_type") == "verification"
                     and (m := re.search(r"V(\d+)", str(r.get("verification_id", ""))))),
                    default=0,
                )
                vid = f"V{seq + 1}"
            if not leaf and path_id:
                p = self._find(rows, "path", path_id=str(path_id))
                leaf = p["leaf"] if p else ""
            if not leaf:
                raise TrustChainError("在线验证缺少末端证书编号（leaf / 证书编号）")

            candidates = [r for r in rows if r.get("record_type") == "path" and r.get("leaf") == leaf]
            candidates.sort(key=lambda r: (int(r.get("candidate_order", 0)), int(r.get("id", 0))))
            if not candidates:
                raise TrustChainError(f"末端证书 {leaf} 尚未登记证书链候选，无法受理在线验证", status_code=404)

            path = None
            if path_id:
                path = self._find(rows, "path", path_id=str(path_id))
                if path is None or path.get("leaf") != leaf:
                    raise TrustChainError(f"候选链 {path_id} 不存在或不属于 {leaf}", status_code=404)
            elif index is not None:
                idx = int(index)
                if idx < 0 or idx >= len(candidates):
                    raise TrustChainError(f"候选序号 {idx} 超出范围（共 {len(candidates)} 条）")
                path = candidates[idx]
            else:
                selected = next((r for r in candidates if r.get("selected")), None)
                path = selected or candidates[0]

            self._resolve_bindings(rows, path)
            evaluation = self._evaluate(rows, path, as_of=as_of)
            version_findings = self._version_change_findings(leaf, evaluation, rows, exclude_vid=vid)

            # 同一末端证书的其余候选链也按同一资格依据核对，结论一并同步复核清单；
            # 候选并存导致的“链版本变化”单独标注，不与固有条件问题混为一类。
            sibling_findings: list[dict[str, Any]] = []
            for sibling in candidates:
                if sibling.get("path_id") == path.get("path_id"):
                    continue
                self._resolve_bindings(rows, sibling)
                sib_eval = self._evaluate(rows, sibling, as_of=as_of)
                for finding in sib_eval["findings"]:
                    finding["path_id"] = sibling.get("path_id")
                    sibling_findings.append(finding)
                sibling_findings.append({
                    "code": "candidate_version_change",
                    "category": CATEGORY_VERSION_CHANGE,
                    "category_label": CATEGORY_LABELS[CATEGORY_VERSION_CHANGE],
                    "severity": "info",
                    "node": None,
                    "role": "整条证书链",
                    "path_id": sibling.get("path_id"),
                    "message": f"末端 {leaf} 存在两份不同版本的证书链：在线验证已选第 "
                              f"{path.get('candidate_order')} 条候选 {path.get('path_id')}"
                              f"（版本 {path.get('version')}）；另一候选 {sibling.get('path_id')}"
                              f"（版本 {sibling.get('version')}，状态 {sibling.get('status')}）"
                              f"为待审版本，链版本变化须单独复核",
                    "selected_path": path.get("path_id"),
                    "candidate_path": sibling.get("path_id"),
                })

            all_findings = [*version_findings, *evaluation["findings"], *sibling_findings]
            # 版本变化标记也挂到 evaluation 上，便于调用方一次看到分类结果
            evaluation["version_changes"] = version_findings

            captured_at = now_iso()
            adopted_chain = {
                "rule_id": RULE_ID,
                "rule_version": RULE_VERSION,
                "rule_name": RULE_NAME,
                "captured_at": captured_at,
                "verification_id": vid,
                "leaf": leaf,
                "path_id": path["path_id"],
                "path_version": path.get("version"),
                "round_id": path.get("round_id") or next((n.get("round_id") for n in evaluation["nodes"] if n.get("round_id")), None),
                "nodes": deep_copy(evaluation["nodes"]),
                "node_ids": list(evaluation["node_ids"]),
                "basis": deep_copy(self.get_basis()),
            }

            existing = self._find(rows, "verification", verification_id=vid)
            if existing is not None:
                # 同一验证单重复提交：保留首次固化的采用链快照，只追加提交事件
                record = existing
                record.setdefault("events", []).append({"type": "resubmit", "at": captured_at, "interrupt": interrupt})
                record["last_submit_at"] = captured_at
            else:
                record = {
                    "id": self._next_id(rows),
                    "record_type": "verification",
                    "verification_id": vid,
                    "验证编号": vid,
                    "leaf": leaf,
                    "证书编号": leaf,
                    "path_id": path["path_id"],
                    "candidate_index": int(path.get("candidate_order", 0)),
                    "verification_time": today_str(),
                    "state": VERIFY_INTERRUPTED if interrupt else VERIFY_COMPLETED,
                    "response_returned": not interrupt,
                    "result": "有效" if evaluation["valid"] else "无效",
                    "valid": evaluation["valid"],
                    "mixed": evaluation["mixed"],
                    "submitted_at": captured_at,
                    "completed_at": None if interrupt else captured_at,
                    "recovered_at": None,
                    "evaluation": deep_copy(evaluation),
                    "adopted_chain": adopted_chain,
                    "checklist": [],
                    "reviews": [],
                    "events": [{"type": "submit", "at": captured_at, "interrupt": interrupt}],
                    "note": str(pick(payload, "note", "备注", "附注", default="") or ""),
                    "created_at": captured_at,
                    "updated_at": captured_at,
                }
                rows.append(record)

            items = self._sync_checklist(rows, vid, all_findings)
            self._refresh_record_checklist(record, rows)
            record["updated_at"] = now_iso()

            return {
                "ok": True,
                "message": self._submit_message(vid, evaluation, interrupt),
                "verification": deep_copy(record),
                "evaluation": deep_copy(evaluation),
                "checklist": deep_copy(items),
                "checklist_groups": self._checklist_grouped(items),
                "adopted_chain": deep_copy(adopted_chain),
            }

    @staticmethod
    def _submit_message(vid: str, evaluation: dict[str, Any], interrupt: bool) -> str:
        head = f"在线验证 {vid} 已受理，按链资格依据核对末端证书与完整有效链"
        if interrupt:
            return f"{head}；提交后未返回，验证处于中断待恢复状态，采用链已持久固化"
        if evaluation["mixed"]:
            return f"{head}；发现跨确认轮次混合链，判定无效并已列入复核清单"
        if evaluation["valid"]:
            return f"{head}；完整链有效（{len(evaluation['node_ids'])} 个节点），结果已同步复核清单"
        return f"{head}；存在 {len(evaluation['blockers'])} 项不满足条件，结果已同步复核清单"

    @staticmethod
    def _checklist_grouped(items: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
        grouped: dict[str, list[dict[str, Any]]] = {}
        for item in items:
            grouped.setdefault(item["category"], []).append(item)
        return grouped

    def _refresh_record_checklist(self, record: dict[str, Any], rows: list[dict[str, Any]]) -> None:
        """把复核清单集合中的最新条目回写到验证单内嵌摘要。"""
        items = self._checklist_records(rows, record["verification_id"])
        record["checklist"] = [
            {"item_id": i["item_id"], "code": i["code"], "category": i["category"],
             "category_label": i["category_label"], "severity": i["severity"],
             "node": i["node"], "message": i["message"]}
            for i in items
        ]
        record["checklist_groups"] = {
            label: [c for c in record["checklist"] if c["category_label"] == label]
            for label in CATEGORY_LABELS.values()
        }

    def get_verification(self, vid: str) -> dict[str, Any]:
        record = self._find(self._rows(), "verification", verification_id=str(vid))
        if record is None:
            raise TrustChainError(f"在线验证单 {vid} 不存在", status_code=404)
        return deep_copy(record)

    def list_verifications(self, leaf: str | None = None) -> list[dict[str, Any]]:
        rows = [r for r in self._rows() if r.get("record_type") == "verification"]
        if leaf:
            rows = [r for r in rows if r.get("leaf") == leaf or r.get("证书编号") == leaf]
        rows.sort(key=lambda r: int(r.get("id", 0)))
        return [deep_copy(r) for r in rows]

    def recover_verification(self, vid: str) -> dict[str, Any]:
        """中断恢复：不依赖当时的内存上下文，回查并返回整条已采用确认链。"""
        with store.edit(self.MODULE):
            rows = store.rows(self.MODULE)
            record = self._find(rows, "verification", verification_id=str(vid))
            if record is None:
                raise TrustChainError(f"在线验证单 {vid} 不存在", status_code=404)
            at = now_iso()
            was_interrupted = record.get("state") == VERIFY_INTERRUPTED or not record.get("response_returned", True)
            record["state"] = VERIFY_RECOVERED if was_interrupted else record.get("state") or VERIFY_COMPLETED
            record["response_returned"] = True
            record["recovered_at"] = at
            if not record.get("completed_at"):
                record["completed_at"] = at
            record.setdefault("events", []).append(
                {"type": "recover", "at": at, "adopted_path": record.get("path_id"),
                 "node_ids": record.get("adopted_chain", {}).get("node_ids", [])})
            record["updated_at"] = at
            return {
                "ok": True,
                "message": f"在线验证 {vid} 已恢复，可回查采用的整条确认链："
                           f"{' → '.join(record.get('adopted_chain', {}).get('node_ids', []))}",
                "verification": deep_copy(record),
                "adopted_chain": deep_copy(record.get("adopted_chain")),
                "checklist": deep_copy([r for r in self._checklist_records(rows, vid)]),
            }

    def list_checklist(
        self,
        *,
        verification_id: str | None = None,
        leaf: str | None = None,
        category: str | None = None,
    ) -> dict[str, Any]:
        rows = self._rows()
        items = [r for r in rows if r.get("record_type") == "checklist_item"]
        if verification_id:
            items = [r for r in items if r.get("verification_id") == str(verification_id)]
        if leaf:
            vids = {v.get("verification_id") for v in rows if v.get("record_type") == "verification"
                    and (v.get("leaf") == leaf or v.get("证书编号") == leaf)}
            items = [r for r in items if r.get("verification_id") in vids]
        if category:
            items = [r for r in items if r.get("category") == category]
        items.sort(key=lambda r: (str(r.get("verification_id")), int(r.get("id", 0))))
        grouped = self._checklist_grouped(items)
        return {
            "ok": True,
            "total": len(items),
            "items": deep_copy(items),
            "groups": {
                code: {"label": CATEGORY_LABELS.get(code, code), "items": deep_copy(group)}
                for code, group in grouped.items()
            },
            "category_labels": deep_copy(CATEGORY_LABELS),
        }

    # ---- 链版本变化后的复核决策 -------------------------------------------

    def review_chain_change(self, vid: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """已选 L 的验证单提交期间/之后确认了另一条链（如 I2）时的复核。

        结论只有三种：
        * ``continue_original``      新确认没有改变采用链，原链可继续；
        * ``reverify_required``      链版本/轮次变化且新链自身完整，须对新链重新验证，
                                      V 单继续保留原采用链依据；
        * ``blocked_mixed_chain``    新链混入不同确认轮次链段，禁止签出混合链。
        任何情况下都不会返回/签发跨轮拼接的链。
        """
        payload = payload or {}
        with store.edit(self.MODULE):
            rows = store.rows(self.MODULE)
            record = self._find(rows, "verification", verification_id=str(vid))
            if record is None:
                raise TrustChainError(f"在线验证单 {vid} 不存在", status_code=404)

            target_path_id = pick(payload, "path_id", "候选链", "confirmed_path", "new_path_id", default=None)
            if not target_path_id:
                # 默认取该末端证书下、不同于 V 单采用链、且最近确认的候选
                others = [
                    r for r in rows
                    if r.get("record_type") == "path" and r.get("leaf") == record.get("leaf")
                    and r.get("path_id") != record.get("path_id")
                ]
                others.sort(key=lambda r: (r.get("confirmed_at") or "", int(r.get("id", 0))), reverse=True)
                target = others[0] if others else None
            else:
                target = self._find(rows, "path", path_id=str(target_path_id))
                if target is None:
                    raise TrustChainError(f"待复核候选链 {target_path_id} 不存在", status_code=404)

            original_snapshot = record.get("adopted_chain") or {}
            original_sig = [f"{n.get('cert_id')}@{n.get('round_id') or '?'}" for n in original_snapshot.get("nodes", [])]

            review: dict[str, Any] = {
                "review_id": f"RV-{vid}-{len(record.get('reviews', [])) + 1:03d}",
                "verification_id": vid,
                "at": now_iso(),
                "original_path": record.get("path_id"),
                "original_signature": original_sig,
                "target_path": target.get("path_id") if target else None,
            }

            if target is None:
                review.update(decision="continue_original", ok=True, can_issue_chain=True,
                              message="没有需要复核的新链确认，继续采用原链",
                              original_chain=deep_copy(original_snapshot.get("nodes", [])))
            else:
                self._resolve_bindings(rows, target)
                evaluation = self._evaluate(rows, target, as_of=payload.get("as_of"))
                new_sig = self._signature(evaluation)
                review["new_signature"] = new_sig
                review["evaluation"] = deep_copy(evaluation)

                if evaluation["mixed"] or any(f["category"] == CATEGORY_ROUND_MISMATCH for f in evaluation["findings"]):
                    review.update(
                        decision="blocked_mixed_chain",
                        ok=False,
                        can_issue_chain=False,
                        message="复核拦截：I2 等新链段与旧确认轮次的 C1 拼在一起属于混合链，"
                                "本次不能采用原链继续，也不能签出混合链；须按同一确认轮次补齐整条链后重新验证",
                        blocked_findings=[f for f in evaluation["findings"] if f["category"] == CATEGORY_ROUND_MISMATCH],
                        original_chain=deep_copy(original_snapshot.get("nodes", [])),
                    )
                    new_items = self._sync_checklist(
                        rows, vid,
                        [f for f in evaluation["findings"] if f["category"] == CATEGORY_ROUND_MISMATCH],
                        source="review", replace=False,
                    )
                    self._refresh_record_checklist(record, rows)
                elif not evaluation["valid"]:
                    review.update(
                        decision="reverify_required",
                        ok=False,
                        can_issue_chain=False,
                        message="新链仍有本来就不满足的签发条件，不能据此签链；需补齐条件并对新链重新验证",
                        condition_findings=[f for f in evaluation["findings"] if f["severity"] == "error"],
                        original_chain=deep_copy(original_snapshot.get("nodes", [])),
                        required_chain=deep_copy(evaluation["nodes"]),
                    )
                    self._sync_checklist(rows, vid, evaluation["findings"], source="review", replace=False)
                    self._refresh_record_checklist(record, rows)
                elif new_sig != original_sig:
                    version_finding = {
                        "code": "chain_version_changed_at_review",
                        "category": CATEGORY_VERSION_CHANGE,
                        "category_label": CATEGORY_LABELS[CATEGORY_VERSION_CHANGE],
                        "severity": "warning",
                        "node": None,
                        "role": "整条证书链",
                        "path_id": target.get("path_id"),
                        "message": f"复核标明链版本变化：V 单原采用 {' → '.join(original_sig)}"
                                   f"（{record.get('path_id')}），新确认候选为 {' → '.join(new_sig)}"
                                   f"（{target.get('path_id')}）；本次须重新验证，不得签出混合链",
                        "from_signature": original_sig,
                        "to_signature": new_sig,
                    }
                    review.update(
                        decision="reverify_required",
                        ok=True,
                        can_issue_chain=False,
                        message="复核结论：链版本已变化（"
                                f"{' → '.join(original_sig)} → {' → '.join(new_sig)}），"
                                "已选中的 L 本次不能直接沿用原链签出新版本；V17 原链仍按当日确认依据继续留存，"
                                "新链须发起一次完整重新验证后才可采用",
                        version_change=True,
                        original_chain=deep_copy(original_snapshot.get("nodes", [])),
                        new_chain=deep_copy(evaluation["nodes"]),
                        continue_original_allowed=True,
                        reverify_required=True,
                    )
                    self._sync_checklist(
                        rows, vid, [version_finding, *evaluation["findings"]],
                        source="review", replace=False,
                    )
                    self._refresh_record_checklist(record, rows)
                else:
                    review.update(
                        decision="continue_original",
                        ok=True,
                        can_issue_chain=True,
                        message="新确认与 V 单采用链的节点、轮次、依据完全一致，可采用原链继续",
                        original_chain=deep_copy(original_snapshot.get("nodes", [])),
                    )

            record.setdefault("reviews", []).append(review)
            record["updated_at"] = now_iso()
            return {
                **{k: v for k, v in review.items() if k != "evaluation"},
                "review": review,
                "verification_id": vid,
                "decision": review["decision"],
                "ok": review["ok"],
                "message": review["message"],
                "verification": deep_copy(record),
            }

    # ---- S11 叙事演示装载（供工作台“可信链判定”页一键复现） --------------

    def seed_demo_scenario(self) -> dict[str, Any]:
        """按任务叙述装载 L/I1/I2/C1 与 V17 的中段状态。

        装载到“V17 已中断提交、C1 已更正到 R2、I2 待确认、混合候选已登记”
        的时点；后续恢复/确认/复核动作由接口或页面按钮继续驱动，
        与 tests/test_s11_trust_chain.py 的叙事一致。
        """
        self.reset()
        self.register_certificate({"cert_id": "L", "role": ROLE_LEAF, "round": 1, "scope": ["L"]})
        self.register_certificate({"cert_id": "I1", "role": ROLE_INTERMEDIATE, "round": 1, "scope": ["L"]})
        self.register_certificate({"cert_id": "C1", "role": ROLE_ROOT, "round": 1, "scope": ["L"]})
        self.register_path({
            "path_id": "P1-I1", "leaf": "L", "intermediates": ["I1"], "root": "C1",
            "version": "I1-old", "candidate_order": 1, "round": 1,
        })
        self.register_certificate({"cert_id": "I2", "role": ROLE_INTERMEDIATE, "scope": ["L"],
                                   "status": STATUS_PENDING})
        self.register_path({
            "path_id": "P2-I2", "leaf": "L", "intermediates": ["I2"], "root": "C1",
            "version": "I2-review", "candidate_order": 2,
        })
        self.select_candidate("L", index=0)
        self.submit_verification({"verification_id": "V17", "leaf": "L", "interrupt": True})
        self.confirm_certificate("C1", {
            "round": 2, "correction": True, "scope": ["L"],
            "conditions": {"is_ca": True, "key_cert_sign": True, "valid_to": "2027-12-31"},
            "note": "根 C1 确认更正",
        })
        # 更正后重新录入 I2 待确认路径：默认绑定更正后的 C1-R2（不混搭旧轮次）
        self.register_path({
            "path_id": "P2-I2", "leaf": "L", "intermediates": ["I2"], "root": "C1",
            "version": "I2-review", "candidate_order": 2,
        })
        # 显式混合候选：I2 将在 R2 确认，C1 被钉在旧轮次 R1
        self.register_path({
            "path_id": "P2-MIX", "leaf": "L", "intermediates": ["I2"], "root": "C1",
            "version": "I2-mixed", "candidate_order": 3, "round": 2,
            "bind_rounds": {"C1": "R1"},
        })
        return {
            "ok": True,
            "message": "已装载 S11 演示场景：L 的两条链（旧 I1 / 审中 I2），V17 中断待恢复，C1 已更正至 R2",
            "leaf": "L",
            "verification_id": "V17",
            "paths": [p["path_id"] for p in self.list_paths("L")],
            "next_actions": [
                "POST /api/ocsp/verifications/V17/recover",
                "POST /api/trust/certificates/I2/confirm  {\"round\": 2}",
                "POST /api/ocsp/verifications/V17/review  {\"path_id\": \"P2-I2\"}",
                "POST /api/ocsp/verifications/V17/review  {\"path_id\": \"P2-MIX\"}",
                "POST /api/trust/paths/P2-I2/confirm",
            ],
        }


# 进程内单例：路由与各模块服务共用同一领域引擎。
trust_engine = TrustChainService()