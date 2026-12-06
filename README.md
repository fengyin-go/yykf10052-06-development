# 签名网关

接收签名请求并按证书类型分配签名通道，核验签名结果、记录操作审计和证书轮换。

界面使用 Vue 3 + Vite + TypeScript，服务使用 FastAPI（Python）。
两边各自独立启动，前端 dev server 已关掉自动打开页面，启动后按终端打印的地址手工打开。

## 目录结构

```text
.
├── frontend/                 Vue 3 + Vite + TypeScript 前端
│   ├── src/views/WorkbenchView.vue|tsx  全部模块共享工作台
│   ├── src/data/modules.ts              18个业务模块配置
│   ├── src/api/              统一请求封装
│   └── vite.config.ts        dev server 配置（open: false）
├── backend/                  FastAPI（Python） 后端
│   ├── app/routers/resource.py  通用查询/导出/登记/动作接口
│   ├── app/services/<key>.py    每个模块独立领域逻辑
│   ├── app/services/base.py     共享服务骨架
│   └── app/store.py          内存数据仓库与示例数据
├── .gitignore
└── docker-compose.yml
```

## 启动

### 后端

```bash
cd backend
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
./run.sh
```

健康检查：`curl http://127.0.0.1:8000/api/health`

### 前端

```bash
cd frontend
npm ci
npm run dev
```

前端默认监听 `http://127.0.0.1:5173/`，dev server 不会自动打开浏览器，
需要自己访问。`/api` 由 vite 代理到后端 `http://127.0.0.1:8000`。

## 业务模块

| 模块 | 目录 | 业务对象 | 主要字段 |
| --- | --- | --- | --- |
| 证书管理 | `certificate` | 证书 | 证书编号、证书类型、颁发机构 |
| 签名通道 | `channel` | 通道 | 通道编号、通道类型、当前负载 |
| 签名请求 | `request` | 签名请求 | 请求编号、请求摘要、请求时间 |
| 签名结果 | `result` | 签名结果 | 结果编号、签名值、签名时间 |
| 轮换策略 | `rotate` | 轮换 | 轮换编号、旧证书号、新证书号 |
| 审计记录 | `audit` | 审计 | 审计编号、操作时间、操作类型 |
| 证书吊销 | `revoke` | 吊销 | 吊销编号、证书编号、吊销原因 |
| 签名策略 | `policy` | 策略 | 策略名称、算法类型、密钥长度 |
| 频率限制 | `throttle` | 频率 | 限制编号、请求上限、时间窗口 |
| 时间戳服务 | `timestamp` | 时间戳 | 时间戳编号、签章时间、时间戳令牌 |
| 批量签名 | `batch_sign` | 批量签名 | 批次编号、待签数量、完成数量 |
| 证书链 | `chain` | 证书链 | 链编号、根证书号、中间证书 |
| 在线验证 | `ocsp` | 在线验证 | 验证编号、证书编号、验证时间 |
| 加密机状态 | `hsm` | 加密机 | 设备编号、运行状态、密钥槽数 |
| 密钥备份 | `backup` | 密钥备份 | 备份编号、备份日期、备份方式 |
| 租户隔离 | `tenant` | 租户 | 租户编号、租户名称、签章额度 |
| 异常告警 | `alert` | 告警 | 告警编号、告警类型、告警时间 |
| 批量签章 | `batch` | 批量签章 | 批次编号、任务数量、完成条数 |
| 链上存证 | `notarize` | 存证 | 存证编号、交易哈希、存证时间 |
| 额度管理 | `limit` | 额度 | 额度编号、日剩余量、月剩余量 |

## S11 可信链判定（在线验证受理）

证书链新增“对根证书与中间证书共同生效的证书链签发条件”，由
`backend/app/services/trust_chain.py` 的 `TrustChainService` 实现，
路由在 `backend/app/routers/trust_chain.py`（先于通用资源路由注册），
前端入口为左侧导航“可信链判定”（`/trust-chain`，`frontend/src/views/TrustChainView.vue`）。

核心规则（`GET /api/trust/basis` 返回完整依据）：

- 根证书与中间证书都必须满足 CA 基本约束、`keyCertSign`、有效期；
- 末端证书必须同时落在根与中间声明的**共同签发范围**内；
- 每张证书的每次确认冻结为不可变依据快照并归入确认轮次（R1/R2…）；
- 一条链的根/中间签发节点分属不同确认轮次即判为**混合链**（`cross_round_chain`），
  验证无效、确认拦截、复核返回 `blocked_mixed_chain`，任何接口都不会签出混合链；
- 在线验证提交时把“采用的整条确认链”深拷贝为 `adopted_chain` 快照；
  中断恢复（`/recover`）与事后重查都回查该快照，后续确认另一条链不改写它；
- 验链结论同步到复核清单（`trust_chain` 记录 + `GET /api/ocsp/checklist`），
  类别分别为 `chain_version_change`（链版本变化）、
  `condition_unmet`（本来就不满足的条件）、`round_mismatch`（确认轮次混用）、
  `scope_violation`（超出共同签发范围）。

叙事场景（L 末端、I1 旧中间、I2 审中中间、C1 根、V17 验证单）的接口：

| 步骤 | 接口 |
| --- | --- |
| 录入证书与确认轮次 | `POST /api/trust/certificates`（`cert_id/role/round/scope/conditions`） |
| 根 C1 确认更正（新轮次，旧快照保留） | `POST /api/trust/certificates/C1/confirm`（`{"round":2,"correction":true}`） |
| 录入候选链 | `POST /api/trust/paths`（或 `POST /api/chain/paths`） |
| 查询一次有效路径（L/I1/C1 三节点） | `GET /api/chain/valid-path?leaf=L` |
| 选定第一条候选 | `POST /api/trust/select`（`{"leaf":"L","index":0}`） |
| 在线验证受理（可 `interrupt:true` 模拟提交未返回） | `POST /api/ocsp/verify`（`{"verification_id":"V17","leaf":"L"}`） |
| 中断恢复回查整条采用链 | `POST /api/ocsp/verifications/V17/recover` |
| 链版本变化复核（原链继续 / 重新验证 / 拦截混合） | `POST /api/ocsp/verifications/V17/review`（`{"path_id":"P2-I2"}`） |
| 确认候选链 | `POST /api/trust/paths/{path_id}/confirm` |
| 复核清单 | `GET /api/ocsp/checklist?verification_id=V17` |
| 一键装载演示数据 | `POST /api/trust/demo-scenario`（页面按钮同名） |

验收与回归：

```bash
cd backend
.venv/bin/python -m pytest tests/ -q          # 含 test_s11_trust_chain.py / test_s11_http_api.py
.venv/bin/python scripts/s11_live_smoke.py    # 先启动 uvicorn，纯标准库 HTTP 叙事冒烟
```

## 约定

- 全部模块共享`frontend/src/views/WorkbenchView.vue|tsx`和一套资源路由。
- 各模块的校验和状态流转位于对应的服务文件中。
- 列表接口统一返回 `{ items, total, page, size }`，动作接口统一返回 `{ ok, message }`。
- 状态流转只允许在 `app/services` 里改，路由层不做业务判断。
