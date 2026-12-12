from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from provisioning.provisioner import (
    DatabaseProvisioner,
    ProvisioningError,
    database_status,
    provision_database,
)
from udl.auth import require_api_key

router = APIRouter(prefix="/api/engineering/database", tags=["database"])


@router.get("/status", dependencies=[Depends(require_api_key)])
async def get_database_status() -> dict[str, Any]:
    try:
        return database_status().to_dict()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.post("/provision", dependencies=[Depends(require_api_key)])
async def provision_database_endpoint() -> dict[str, Any]:
    try:
        return provision_database().to_dict()
    except ProvisioningError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/ready", dependencies=[Depends(require_api_key)])
async def check_database_readiness() -> dict[str, bool]:
    report = DatabaseProvisioner().status()
    return {"ready": report.ready, "existed": report.existed}
