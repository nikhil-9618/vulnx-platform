"""AI assistant and evaluation endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from app.core.deps import OrgContext, require
from app.core.ratelimit import check_rate_limit
from app.schemas import AiEvalOut, AssistantIn, AssistantOut
from app.services.ai import assistant as assistant_service
from app.services.ai import evaluation as evaluation_service

router = APIRouter(prefix="/ai", tags=["ai"])


@router.post("/assistant", response_model=AssistantOut)
async def assistant(payload: AssistantIn, request: Request, ctx: OrgContext = Depends(require("ai:use"))):
    await check_rate_limit("ai-assistant", ctx.user.id, 60, 3600)
    result = assistant_service.answer(ctx.db, user=ctx.user, org_id=ctx.org_id, payload=payload)
    ctx.db.commit()
    return result


@router.get("/evaluation", response_model=AiEvalOut)
def evaluation(ctx: OrgContext = Depends(require("ai:use"))):
    return evaluation_service.evaluate(ctx.db)
