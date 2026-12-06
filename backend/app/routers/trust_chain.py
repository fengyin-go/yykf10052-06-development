"""可信链判定与在线验证受理路由（S11）。

路由在通用资源路由之前注册，提供场景所需的显式动作：

* ``/api/trust/...``           链资格依据、证书确认轮次、候选路径、复核清单；
* ``/api/chain/...``           证书链模块视角的路径录入与有效路径查询（别名）；
* ``/api/ocsp/verify`` 等      在线验证受理、中断恢复、版本变化复核。

路由层只做参数解包与异常转换，业务判定全部在 ``app.services.trust_chain``。
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from app.services.trust_chain import TrustChainError, trust_engine

router = APIRouter(prefix="/api", tags=["可信链判定"])


async def _body(request: Request) -> dict[str, Any]:
    """宽容解析请求体：空体或非 JSON 对象都按空参数处理。"""
    try:
        data = await request.json()
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _call(fn, *args, **kwargs) -> dict[str, Any]:
    try:
        return fn(*args, **kwargs)
    except TrustChainError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# 链资格依据
# ---------------------------------------------------------------------------

@router.get("/trust/basis")
def get_basis() -> dict[str, Any]:
    """返回在线验证受理使用的可信链判定规则（共同签发条件）。"""
    return {"ok": True, "basis": trust_engine.get_basis()}


@router.post("/trust/demo-scenario")
def seed_demo_scenario() -> dict[str, Any]:
    """一键装载 S11 叙事演示数据（L/I1/I2/C1/V17），供工作台演练与验收。"""
    return _call(trust_engine.seed_demo_scenario)


# ---------------------------------------------------------------------------
# 证书与确认轮次
# ---------------------------------------------------------------------------

@router.post("/trust/certificates")
async def register_certificate(request: Request) -> dict[str, Any]:
    payload = await _body(request)
    return _call(trust_engine.register_certificate, payload)


@router.get("/trust/certificates")
def list_certificates(role: str | None = Query(default=None)) -> dict[str, Any]:
    items = trust_engine.list_certificates(role=role)
    return {"ok": True, "items": items, "total": len(items)}


@router.get("/trust/certificates/{cert_id}")
def get_certificate(cert_id: str) -> dict[str, Any]:
    return {"ok": True, "certificate": _call(trust_engine.get_certificate, cert_id)}


@router.post("/trust/certificates/{cert_id}/confirm")
async def confirm_certificate(cert_id: str, request: Request) -> dict[str, Any]:
    payload = await _body(request)
    return _call(trust_engine.confirm_certificate, cert_id, payload)


# chain 模块视角的证书录入/确认别名
@router.post("/chain/certificates")
async def chain_register_certificate(request: Request) -> dict[str, Any]:
    payload = await _body(request)
    return _call(trust_engine.register_certificate, payload)


@router.post("/chain/certificates/{cert_id}/confirm")
async def chain_confirm_certificate(cert_id: str, request: Request) -> dict[str, Any]:
    payload = await _body(request)
    return _call(trust_engine.confirm_certificate, cert_id, payload)


# ---------------------------------------------------------------------------
# 候选证书链路径
# ---------------------------------------------------------------------------

@router.post("/trust/paths")
async def register_path(request: Request) -> dict[str, Any]:
    payload = await _body(request)
    return _call(trust_engine.register_path, payload)


@router.get("/trust/paths")
def list_paths(leaf: str | None = Query(default=None)) -> dict[str, Any]:
    items = trust_engine.list_paths(leaf=leaf)
    return {"ok": True, "items": items, "total": len(items)}


@router.get("/trust/paths/valid")
def query_valid_path(
    leaf: str = Query(...),
    path_id: str | None = Query(default=None),
    index: int | None = Query(default=None),
) -> dict[str, Any]:
    return _call(trust_engine.query_valid_path, leaf, path_id=path_id, index=index)


@router.get("/trust/paths/{path_id}")
def get_path(path_id: str) -> dict[str, Any]:
    return {"ok": True, "path": _call(trust_engine.get_path, path_id)}


@router.post("/trust/paths/{path_id}/confirm")
async def confirm_path(path_id: str, request: Request) -> dict[str, Any]:
    payload = await _body(request)
    return _call(trust_engine.confirm_path, path_id, payload)


@router.post("/trust/select")
async def select_candidate(request: Request) -> dict[str, Any]:
    payload = await _body(request)
    leaf = payload.get("leaf") or payload.get("证书编号") or payload.get("末端证书")
    if not leaf:
        raise HTTPException(status_code=422, detail="缺少 leaf / 末端证书")
    return _call(
        trust_engine.select_candidate,
        str(leaf),
        path_id=payload.get("path_id") or payload.get("链编号"),
        index=payload.get("index") if payload.get("index") is not None else payload.get("candidate_index"),
    )


# chain 模块视角的路径别名（/api/chain/...）
@router.post("/chain/paths")
async def chain_register_path(request: Request) -> dict[str, Any]:
    payload = await _body(request)
    return _call(trust_engine.register_path, payload)


@router.get("/chain/paths")
def chain_list_paths(leaf: str | None = Query(default=None)) -> dict[str, Any]:
    items = trust_engine.list_paths(leaf=leaf)
    return {"ok": True, "items": items, "total": len(items)}


@router.get("/chain/valid-path")
def chain_valid_path(
    leaf: str = Query(...),
    path_id: str | None = Query(default=None),
    index: int | None = Query(default=None),
) -> dict[str, Any]:
    return _call(trust_engine.query_valid_path, leaf, path_id=path_id, index=index)


@router.get("/chain/path")
def chain_path(leaf: str = Query(...), path_id: str | None = Query(default=None)) -> dict[str, Any]:
    return _call(trust_engine.query_valid_path, leaf, path_id=path_id)


@router.post("/chain/select-candidate")
async def chain_select(request: Request) -> dict[str, Any]:
    payload = await _body(request)
    leaf = payload.get("leaf") or payload.get("证书编号") or payload.get("末端证书")
    if not leaf:
        raise HTTPException(status_code=422, detail="缺少 leaf / 末端证书")
    return _call(
        trust_engine.select_candidate,
        str(leaf),
        path_id=payload.get("path_id") or payload.get("链编号"),
        index=payload.get("index") if payload.get("index") is not None else payload.get("candidate_index"),
    )


@router.post("/chain/paths/{path_id}/confirm")
async def chain_confirm_path(path_id: str, request: Request) -> dict[str, Any]:
    payload = await _body(request)
    return _call(trust_engine.confirm_path, path_id, payload)


# ---------------------------------------------------------------------------
# 在线验证受理 / 恢复 / 复核
# ---------------------------------------------------------------------------

@router.post("/ocsp/verify")
async def ocsp_verify(request: Request) -> dict[str, Any]:
    """在线验证受理：链资格依据核对末端证书和完整有效链，结果同步复核清单。"""
    payload = await _body(request)
    return _call(trust_engine.submit_verification, payload)


@router.get("/ocsp/verifications")
def ocsp_list(leaf: str | None = Query(default=None)) -> dict[str, Any]:
    items = trust_engine.list_verifications(leaf=leaf)
    return {"ok": True, "items": items, "total": len(items)}


@router.get("/ocsp/verifications/{vid}")
def ocsp_get(vid: str) -> dict[str, Any]:
    return {"ok": True, "verification": _call(trust_engine.get_verification, vid)}


@router.post("/ocsp/verifications/{vid}/recover")
async def ocsp_recover(vid: str) -> dict[str, Any]:
    """中断恢复：回查采用的整条确认链快照。"""
    return _call(trust_engine.recover_verification, vid)


@router.post("/ocsp/verifications/{vid}/review")
async def ocsp_review(vid: str, request: Request) -> dict[str, Any]:
    """链版本变化复核：原链继续还是重新验证；混合链一律拦截。"""
    payload = await _body(request)
    return _call(trust_engine.review_chain_change, vid, payload)


@router.get("/ocsp/checklist")
def ocsp_checklist(
    verification_id: str | None = Query(default=None),
    leaf: str | None = Query(default=None),
    category: str | None = Query(default=None),
) -> dict[str, Any]:
    return trust_engine.list_checklist(
        verification_id=verification_id, leaf=leaf, category=category
    )
