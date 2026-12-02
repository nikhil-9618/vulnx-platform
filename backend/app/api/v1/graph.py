"""Security intelligence graph built from registered assets and evidence-backed links."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from app.core.constants import OPEN_STATES
from app.core.deps import OrgContext, require
from app.core.errors import bad_request, not_found
from app.models import Asset, AssetComponent, AssetRelationship, Finding, Project
from app.services.audit import record_audit

router = APIRouter(prefix="/graph", tags=["graph"])


class RelationshipIn(BaseModel):
    source_asset_id: str
    target_asset_id: str | None = None
    target_label: str | None = Field(default=None, max_length=300)
    kind: str = Field(pattern="^(uses_api|communicates_with|builds|uses_dependency)$")
    evidence: str = Field(min_length=5, max_length=2000)


@router.get("")
def graph(
    project_id: str | None = Query(default=None),
    include_findings: bool = True,
    ctx: OrgContext = Depends(require("graph:read")),
):
    db, org_id = ctx.db, ctx.org_id
    asset_stmt = select(Asset).where(Asset.organization_id == org_id, Asset.deleted_at.is_(None))
    if project_id:
        asset_stmt = asset_stmt.where(Asset.project_id == project_id)
    assets = db.execute(asset_stmt.order_by(Asset.created_at).limit(200)).scalars().all()
    asset_ids = [a.id for a in assets]
    projects = {p.id: p for p in db.execute(select(Project).where(Project.organization_id == org_id, Project.deleted_at.is_(None))).scalars()}
    severity_rows = db.execute(
        select(Finding.asset_id, Finding.severity, func.count(Finding.id))
        .where(Finding.organization_id == org_id, Finding.status.in_([s.value for s in OPEN_STATES]), Finding.asset_id.in_(asset_ids or ["none"]))
        .group_by(Finding.asset_id, Finding.severity)
    ).all()
    severity_by_asset: dict[str, dict[str, int]] = {}
    for asset_id, severity, count in severity_rows:
        severity_by_asset.setdefault(asset_id, {})[severity] = int(count)

    nodes: list[dict] = []
    edges: list[dict] = []
    for project in projects.values():
        nodes.append({"id": f"project:{project.id}", "label": project.name, "type": "project", "meta": {"key": project.key}})
    for asset in assets:
        nodes.append(
            {
                "id": f"asset:{asset.id}",
                "label": asset.name,
                "type": "asset",
                "meta": {
                    "asset_type": asset.type,
                    "environment": asset.environment,
                    "criticality": asset.criticality,
                    "verified": asset.verification_status,
                    "open_findings": sum(severity_by_asset.get(asset.id, {}).values()),
                    "severity": severity_by_asset.get(asset.id, {}),
                },
            }
        )
        if asset.project_id:
            edges.append({"id": f"e-project-{asset.id}", "source": f"project:{asset.project_id}", "target": f"asset:{asset.id}", "kind": "contains", "evidence": "asset.project_id"})

    components = db.execute(
        select(AssetComponent).where(AssetComponent.asset_id.in_(asset_ids or ["none"])).order_by(AssetComponent.name).limit(300)
    ).scalars().all()
    seen_components: set[tuple[str, str]] = set()
    for component in components:
        key = (component.asset_id, component.name.lower())
        if key in seen_components:
            continue
        seen_components.add(key)
        node_id = f"component:{component.id}"
        nodes.append(
            {
                "id": node_id,
                "label": f"{component.name}{'@' + component.version if component.version else ''}",
                "type": "dependency",
                "meta": {"ecosystem": component.ecosystem, "license": component.license},
            }
        )
        edges.append({"id": f"e-dep-{component.id}", "source": f"asset:{component.asset_id}", "target": node_id, "kind": "uses_dependency", "evidence": "dependency inventory"})

    relationships = db.execute(
        select(AssetRelationship).where(AssetRelationship.organization_id == org_id).limit(500)
    ).scalars().all()
    for rel in relationships:
        target = f"asset:{rel.target_asset_id}" if rel.target_asset_id else f"external:{rel.target_label or 'unknown'}"
        if not rel.target_asset_id and rel.target_label:
            if not any(node["id"] == target for node in nodes):
                nodes.append({"id": target, "label": rel.target_label, "type": "external", "meta": {}})
        edges.append({"id": f"rel-{rel.id}", "source": f"asset:{rel.source_asset_id}", "target": target, "kind": rel.kind, "evidence": rel.evidence.get("note", "declared relationship")})

    if include_findings:
        findings = db.execute(
            select(Finding).where(
                Finding.organization_id == org_id,
                Finding.status.in_([s.value for s in OPEN_STATES]),
                Finding.asset_id.in_(asset_ids or ["none"]),
            ).order_by(Finding.risk_score.desc()).limit(100)
        ).scalars().all()
        for finding in findings:
            node_id = f"finding:{finding.id}"
            nodes.append(
                {
                    "id": node_id,
                    "label": finding.title[:80],
                    "type": "finding",
                    "meta": {"severity": finding.severity, "status": finding.status, "risk_score": finding.risk_score, "cwe": finding.cwe_id},
                }
            )
            edges.append({"id": f"e-finding-{finding.id}", "source": f"asset:{finding.asset_id}", "target": node_id, "kind": "contains_vulnerability", "evidence": "finding record"})

    return {
        "nodes": nodes,
        "edges": edges,
        "truncated": len(assets) >= 200 or len(findings if include_findings else []) >= 100 if include_findings else len(assets) >= 200,
        "legend_basis": "Nodes and edges are built from persisted assets, dependency inventory, declared relationships and findings.",
    }


@router.get("/relationships")
def list_relationships(ctx: OrgContext = Depends(require("graph:read"))):
    rows = ctx.db.execute(
        select(AssetRelationship).where(AssetRelationship.organization_id == ctx.org_id)
        .order_by(AssetRelationship.created_at.desc())
    ).scalars().all()
    return [
        {
            "id": r.id, "source_asset_id": r.source_asset_id, "target_asset_id": r.target_asset_id,
            "target_label": r.target_label, "kind": r.kind, "evidence": r.evidence, "created_at": r.created_at,
        }
        for r in rows
    ]


@router.post("/relationships", status_code=status.HTTP_201_CREATED)
def create_relationship(payload: RelationshipIn, request: Request, ctx: OrgContext = Depends(require("assets:write"))):
    source = ctx.db.get(Asset, payload.source_asset_id)
    if source is None or source.organization_id != ctx.org_id:
        raise not_found("Source asset")
    if payload.target_asset_id:
        target = ctx.db.get(Asset, payload.target_asset_id)
        if target is None or target.organization_id != ctx.org_id:
            raise not_found("Target asset")
        if target.id == source.id:
            raise bad_request("An asset cannot relate to itself")
    elif not payload.target_label:
        raise bad_request("Provide a target asset or an external target label")
    relationship = AssetRelationship(
        organization_id=ctx.org_id,
        source_asset_id=source.id,
        target_asset_id=payload.target_asset_id,
        target_label=payload.target_label,
        kind=payload.kind,
        evidence={"note": payload.evidence.strip(), "created_by": ctx.user.id},
    )
    ctx.db.add(relationship)
    ctx.db.flush()
    record_audit(ctx.db, action="graph.relationship_created", entity_type="asset_relationship",
                 entity_id=relationship.id, organization_id=ctx.org_id, actor=ctx.user, request=request,
                 metadata={"kind": payload.kind})
    ctx.db.commit()
    return {"id": relationship.id}


@router.delete("/relationships/{relationship_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_relationship(relationship_id: str, request: Request, ctx: OrgContext = Depends(require("assets:write"))):
    relationship = ctx.db.get(AssetRelationship, relationship_id)
    if relationship is None or relationship.organization_id != ctx.org_id:
        raise not_found("Relationship")
    ctx.db.delete(relationship)
    record_audit(ctx.db, action="graph.relationship_deleted", entity_type="asset_relationship",
                 entity_id=relationship.id, organization_id=ctx.org_id, actor=ctx.user, request=request)
    ctx.db.commit()
