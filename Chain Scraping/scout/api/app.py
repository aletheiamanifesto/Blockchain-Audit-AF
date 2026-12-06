"""API di lettura per l'executor/consumer esterno (componente docs §3).

  GET  /findings?min_score=&chain=&since=&bucket=&limit=&offset=
  GET  /findings/{finding_id}
  POST /findings/{finding_id}/feedback
  GET  /healthz

Sola lettura sui finding (lo scanner e' l'unico scrittore); il POST feedback e'
l'unico ingresso e scrive solo nella tabella feedback. `chain` e' il chain_id numerico.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from pydantic import BaseModel

from scout.store.models import ScoutEvent, ScoutFinding
from scout.store.repo import Repo, make_engine
from sqlalchemy import func, select


class FeedbackBody(BaseModel):
    decision: Literal["rescued", "ignored", "false_positive", "missed", "duplicate"]
    outcome: str | None = None
    notes: str | None = None


def _get_repo(request: Request) -> Repo:
    repo = getattr(request.app.state, "repo", None)
    if repo is None:
        raise HTTPException(status_code=503, detail="store non inizializzato")
    return repo


def create_app(repo: Repo | None = None) -> FastAPI:
    app = FastAPI(title="scout findings API", version="1")
    if repo is None:
        repo = Repo(make_engine())
        repo.create_all()
    app.state.repo = repo

    @app.get("/findings")
    def list_findings(
        request: Request,
        min_score: float | None = Query(None, ge=0, le=100),
        chain: int | None = Query(None),
        since: datetime | None = Query(None),
        bucket: str | None = Query(None),
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ) -> list[dict[str, Any]]:
        r = _get_repo(request)
        return r.query_findings(
            min_score=min_score, chain_id=chain, since=since,
            bucket=bucket, limit=limit, offset=offset,
        )

    @app.get("/findings/{finding_id}")
    def get_finding(request: Request, finding_id: str) -> dict[str, Any]:
        r = _get_repo(request)
        f = r.get_finding(finding_id)
        if f is None:
            raise HTTPException(status_code=404, detail="finding non trovato")
        return f

    @app.post("/findings/{finding_id}/feedback")
    def post_feedback(request: Request, finding_id: str, body: FeedbackBody) -> dict[str, Any]:
        r = _get_repo(request)
        if r.get_finding(finding_id) is None:
            raise HTTPException(status_code=404, detail="finding non trovato")
        fb_id = r.add_feedback(finding_id, body.decision, body.outcome, body.notes)
        return {"ok": True, "feedback_id": fb_id, "finding_id": finding_id}

    @app.get("/healthz")
    def healthz(request: Request) -> dict[str, Any]:
        r = _get_repo(request)
        with r.session() as s:
            total = s.execute(select(func.count()).select_from(ScoutFinding)).scalar_one()
            queue_depth = s.execute(
                select(func.count()).select_from(ScoutEvent)
                .where(ScoutEvent.published_at.is_(None))
            ).scalar_one()
            backlog = s.execute(
                select(func.count()).select_from(ScoutEvent)
                .where(ScoutEvent.published_at.is_(None), ScoutEvent.attempts > 0)
            ).scalar_one()
            per_chain = s.execute(
                select(ScoutFinding.chain_id, func.count().label("n"))
                .group_by(ScoutFinding.chain_id)
            ).all()
        chains = {str(cid): {"findings": int(n)} for cid, n in per_chain}
        return {
            "status": "ok",
            "findings_total": int(total),
            "queue_depth_unpublished": int(queue_depth),
            "queue_retrying": int(backlog),
            "chains": chains,
        }

    return app
