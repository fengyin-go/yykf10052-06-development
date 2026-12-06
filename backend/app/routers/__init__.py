"""业务路由汇总：所有模块共用一套资源路由，由领域服务完成分派。"""
from app.routers import resource
from app.routers.trust_chain import router as trust_router

# 可信链/在线验证的显式场景路由必须先于通用资源路由注册，
# 否则 /api/chain/paths 之类的静态段会被 /api/{module}/{entry_id} 抢先匹配。
ROUTERS = [trust_router, resource.router]
