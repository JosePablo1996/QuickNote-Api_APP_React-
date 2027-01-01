# app/routes/security.py
"""
Router del módulo de seguridad y sesiones para QuickNote.
Adaptado del módulo de seguridad de Flutter Play.
"""

from datetime import datetime, timezone
import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
import httpx
from pydantic import BaseModel

from app.config import settings
from app.routes.auth import get_current_user

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/sessions", tags=["Seguridad y Sesiones"])

# ============================================
# CONFIGURACIÓN DE TIMEOUT
# ============================================
SESSION_TIMEOUT_MINUTES = 30
SESSION_WARNING_MINUTES = 2
SESSION_MAX_LIFETIME_DAYS = 30
SESSION_CHECK_INTERVAL_SECONDS = 60


def _supabase_headers() -> dict[str, str]:
    return {
        "apikey": settings.supabase_service_role_key,
        "Authorization": f"Bearer {settings.supabase_service_role_key}",
        "Content-Type": "application/json",
    }


def _extract_bearer_token(request: Request) -> Optional[str]:
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
        return token or None
    return None


def _parse_iso(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


# ============================================
# MODELOS
# ============================================

class RevokeAllRequest(BaseModel):
    include_current: bool = False
    clear_history: bool = False


class ClearHistoryRequest(BaseModel):
    include_login_history: bool = True
    include_sessions: bool = False


class PasskeyStatusRequest(BaseModel):
    enabled: bool
    credential_id: Optional[str] = None


# ============================================
# ENDPOINTS DE SESIONES
# ============================================

@router.get("/")
async def get_sessions(
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Obtiene todas las sesiones registradas del usuario."""
    user_id = current_user["user_id"]
    current_token = _extract_bearer_token(request)

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(
                f"{settings.supabase_url}/rest/v1/user_sessions",
                headers=_supabase_headers(),
                params={
                    "select": "*",
                    "user_id": f"eq.{user_id}",
                    "order": "last_activity.desc",
                },
            )
            if resp.status_code != 200:
                logger.warning(f"[SECURITY] Error listando sesiones: {resp.text}")
                return []

            rows = resp.json() or []
            return [
                {
                    "id": s["id"],
                    "device_name": s.get("device_name") or "Dispositivo desconocido",
                    "device_type": s.get("device_type") or "Web",
                    "device_brand": s.get("device_brand"),
                    "device_model": s.get("device_model"),
                    "browser": s.get("browser") or "Navegador web",
                    "os": s.get("os") or "Web",
                    "ip_address": s.get("ip_address") or "",
                    "location": s.get("location") or "Ubicación desconocida",
                    "is_current": bool(current_token and s.get("session_token") == current_token),
                    "last_activity": s.get("last_activity") or s.get("created_at"),
                    "created_at": s.get("created_at"),
                }
                for s in rows
            ]
    except Exception as e:
        logger.error(f"[SECURITY] Error en get_sessions: {e}")
        return []


@router.get("/active-sessions")
async def get_active_sessions(
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Obtiene solo las sesiones activas (no revocadas)."""
    user_id = current_user["user_id"]
    current_token = _extract_bearer_token(request)

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(
                f"{settings.supabase_url}/rest/v1/user_sessions",
                headers=_supabase_headers(),
                params={
                    "select": "*",
                    "user_id": f"eq.{user_id}",
                    "is_current": "eq.true",
                    "revoked_at": "is.null",
                    "order": "last_activity.desc",
                },
            )
            if resp.status_code != 200:
                return []

            rows = resp.json() or []
            return [
                {
                    "id": s["id"],
                    "device_name": s.get("device_name") or "Dispositivo desconocido",
                    "device_type": s.get("device_type") or "Web",
                    "device_brand": s.get("device_brand"),
                    "device_model": s.get("device_model"),
                    "browser": s.get("browser") or "Navegador web",
                    "os": s.get("os") or "Web",
                    "ip_address": s.get("ip_address") or "",
                    "location": s.get("location") or "Ubicación desconocida",
                    "is_current": bool(current_token and s.get("session_token") == current_token),
                    "last_activity": s.get("last_activity") or s.get("created_at"),
                    "created_at": s.get("created_at"),
                }
                for s in rows
            ]
    except Exception as e:
        logger.error(f"[SECURITY] Error en get_active_sessions: {e}")
        return []


@router.post("/revoke-session/{session_id}")
async def revoke_specific_session(
    session_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Revoca una sesión específica por ID."""
    user_id = current_user["user_id"]
    now_iso = datetime.now(timezone.utc).isoformat()

    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.patch(
            f"{settings.supabase_url}/rest/v1/user_sessions",
            headers={**_supabase_headers(), "Prefer": "return=representation"},
            params={"id": f"eq.{session_id}", "user_id": f"eq.{user_id}"},
            json={"is_current": False, "revoked_at": now_iso},
        )
        if resp.status_code != 200 or not resp.json():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Sesión no encontrada o no se pudo revocar",
            )

    return {"message": "Sesión revocada correctamente", "session_id": session_id}


@router.post("/revoke-current")
async def revoke_current_session(
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Revoca la sesión asociada al token actual."""
    user_id = current_user["user_id"]
    current_token = _extract_bearer_token(request)

    if not current_token:
        raise HTTPException(status_code=400, detail="No se pudo identificar la sesión actual")

    now_iso = datetime.now(timezone.utc).isoformat()
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.patch(
            f"{settings.supabase_url}/rest/v1/user_sessions",
            headers={**_supabase_headers(), "Prefer": "return=representation"},
            params={"user_id": f"eq.{user_id}", "session_token": f"eq.{current_token}"},
            json={"is_current": False, "revoked_at": now_iso},
        )
        if resp.status_code != 200 or not resp.json():
            raise HTTPException(status_code=404, detail="Sesión actual no encontrada")

    return {"message": "Sesión actual revocada correctamente"}


@router.post("/revoke-all")
async def revoke_all_sessions(
    request: Request,
    include_current: bool = Query(default=False),
    clear_history: bool = Query(default=False),
    payload: Optional[RevokeAllRequest] = None,
    current_user: dict = Depends(get_current_user),
):
    """Revoca todas las sesiones (excepto la actual por defecto)."""
    user_id = current_user["user_id"]
    current_token = _extract_bearer_token(request)

    effective_include_current = include_current or bool(payload and payload.include_current)
    effective_clear_history = clear_history or bool(payload and payload.clear_history)
    now_iso = datetime.now(timezone.utc).isoformat()
    revoked_count = 0

    async with httpx.AsyncClient(timeout=10.0) as client:
        params = {
            "user_id": f"eq.{user_id}",
            "is_current": "eq.true",
        }
        if not effective_include_current and current_token:
            params["session_token"] = f"neq.{current_token}"

        resp = await client.patch(
            f"{settings.supabase_url}/rest/v1/user_sessions",
            headers={**_supabase_headers(), "Prefer": "return=representation"},
            params=params,
            json={"is_current": False, "revoked_at": now_iso},
        )
        if resp.status_code == 200:
            revoked_count = len(resp.json() or [])

        if effective_clear_history:
            await client.delete(
                f"{settings.supabase_url}/rest/v1/login_history",
                headers=_supabase_headers(),
                params={"user_id": f"eq.{user_id}"},
            )
            if effective_include_current:
                await client.delete(
                    f"{settings.supabase_url}/rest/v1/user_sessions",
                    headers=_supabase_headers(),
                    params={"user_id": f"eq.{user_id}"},
                )

    return {
        "message": (
            f"Se cerraron {revoked_count} sesiones"
            if effective_include_current
            else f"Se cerraron {revoked_count} sesiones en otros dispositivos"
        ),
        "revoked_count": revoked_count,
        "include_current": effective_include_current,
    }


@router.post("/revoke-passkey")
async def revoke_passkey(
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Revoca/desactiva las passkeys asociadas al usuario para sincronizar security-stats."""
    user_id = current_user["user_id"]
    now_iso = datetime.now(timezone.utc).isoformat()
    ip_address = request.client.host if request.client else ""
    revoked_count = 0

    async with httpx.AsyncClient(timeout=10.0) as client:
        patch_resp = await client.patch(
            f"{settings.supabase_url}/rest/v1/passkeys",
            headers={**_supabase_headers(), "Prefer": "return=representation"},
            params={"user_id": f"eq.{user_id}"},
            json={"is_active": False, "revoked_at": now_iso},
        )
        if patch_resp.status_code == 200:
            revoked_count = len(patch_resp.json() or [])
        else:
            del_resp = await client.delete(
                f"{settings.supabase_url}/rest/v1/passkeys",
                headers={**_supabase_headers(), "Prefer": "return=representation"},
                params={"user_id": f"eq.{user_id}"},
            )
            if del_resp.status_code == 200:
                revoked_count = len(del_resp.json() or [])

        try:
            await client.post(
                f"{settings.supabase_url}/rest/v1/security_changes",
                headers=_supabase_headers(),
                json={
                    "user_id": user_id,
                    "change_type": "passkey_disable",
                    "ip_address": ip_address,
                    "status": True,
                    "created_at": now_iso,
                },
            )
        except Exception as e:
            logger.warning(f"[SECURITY] No se pudo registrar passkey_disable: {e}")

    return {
        "message": "Passkey revocada correctamente",
        "has_passkey": False,
        "revoked_count": revoked_count,
    }


@router.post("/passkey-status")
async def set_passkey_status(
    payload: PasskeyStatusRequest,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Sincroniza el estado de passkey/biometría solicitado por el cliente."""
    if not payload.enabled:
        return await revoke_passkey(request=request, current_user=current_user)

    user_id = current_user["user_id"]
    now_iso = datetime.now(timezone.utc).isoformat()
    async with httpx.AsyncClient(timeout=10.0) as client:
        patch_resp = await client.patch(
            f"{settings.supabase_url}/rest/v1/passkeys",
            headers={**_supabase_headers(), "Prefer": "return=representation"},
            params={"user_id": f"eq.{user_id}"},
            json={"is_active": True, "revoked_at": None},
        )
        updated = patch_resp.status_code == 200 and bool(patch_resp.json())
        if not updated:
            logger.info(
                f"[SECURITY] passkey-status enabled=true sin fila previa para user_id={user_id}"
            )

    return {
        "message": "Estado de passkey sincronizado",
        "enabled": True,
        "updated_at": now_iso,
    }


@router.delete("/history")
async def clear_session_history(
    include_login_history: bool = Query(default=True),
    include_sessions: bool = Query(default=False),
    payload: Optional[ClearHistoryRequest] = None,
    current_user: dict = Depends(get_current_user),
):
    """Elimina el historial de inicios de sesión sin cerrar la sesión actual."""
    user_id = current_user["user_id"]
    do_login = payload.include_login_history if payload is not None else include_login_history
    do_sessions = payload.include_sessions if payload is not None else include_sessions

    deleted_logins = 0
    deleted_sessions = 0

    async with httpx.AsyncClient(timeout=10.0) as client:
        if do_login:
            resp = await client.delete(
                f"{settings.supabase_url}/rest/v1/login_history",
                headers={**_supabase_headers(), "Prefer": "return=representation"},
                params={"user_id": f"eq.{user_id}"},
            )
            if resp.status_code == 200:
                deleted_logins = len(resp.json() or [])

        if do_sessions:
            resp = await client.delete(
                f"{settings.supabase_url}/rest/v1/user_sessions",
                headers={**_supabase_headers(), "Prefer": "return=representation"},
                params={"user_id": f"eq.{user_id}"},
            )
            if resp.status_code == 200:
                deleted_sessions = len(resp.json() or [])

    return {
        "message": "Historial eliminado correctamente",
        "deleted": {
            "deleted_login_history": deleted_logins,
            "deleted_sessions": deleted_sessions,
        },
    }


# ============================================
# TIMEOUT Y ACTIVIDAD
# ============================================

@router.get("/config")
async def get_session_config(current_user: dict = Depends(get_current_user)):
    """Devuelve la configuración actual de timeout de sesiones."""
    return {
        "timeout_minutes": SESSION_TIMEOUT_MINUTES,
        "warning_minutes": SESSION_WARNING_MINUTES,
        "max_lifetime_days": SESSION_MAX_LIFETIME_DAYS,
        "check_interval_seconds": SESSION_CHECK_INTERVAL_SECONDS,
    }


@router.post("/update-activity")
async def update_activity(
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Actualiza la última actividad de la sesión actual."""
    user_id = current_user["user_id"]
    current_token = _extract_bearer_token(request)
    if not current_token:
        raise HTTPException(status_code=400, detail="Token no encontrado")

    now_iso = datetime.now(timezone.utc).isoformat()
    async with httpx.AsyncClient(timeout=10.0) as client:
        await client.patch(
            f"{settings.supabase_url}/rest/v1/user_sessions",
            headers=_supabase_headers(),
            params={"user_id": f"eq.{user_id}", "session_token": f"eq.{current_token}"},
            json={"last_activity": now_iso},
        )

    return {"message": "Actividad actualizada", "new_last_activity": now_iso}


@router.post("/extend-session")
async def extend_session(
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Extiende la sesión actual reiniciando el contador de inactividad."""
    user_id = current_user["user_id"]
    current_token = _extract_bearer_token(request)
    if not current_token:
        raise HTTPException(status_code=400, detail="Token no encontrado")

    now_iso = datetime.now(timezone.utc).isoformat()
    async with httpx.AsyncClient(timeout=10.0) as client:
        await client.patch(
            f"{settings.supabase_url}/rest/v1/user_sessions",
            headers=_supabase_headers(),
            params={"user_id": f"eq.{user_id}", "session_token": f"eq.{current_token}"},
            json={"last_activity": now_iso},
        )

    return {
        "message": "Sesión extendida correctamente",
        "extended": True,
        "timeout_minutes": SESSION_TIMEOUT_MINUTES,
        "new_last_activity": now_iso,
    }


@router.get("/check-timeout")
async def check_timeout(
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Verifica si la sesión actual expiró por inactividad o fue revocada."""
    user_id = current_user["user_id"]
    current_token = _extract_bearer_token(request)

    if not current_token:
        return {
            "is_expired": True,
            "is_revoked": True,
            "minutes_remaining": 0,
            "seconds_remaining": 0,
            "show_warning": False,
            "last_activity": None,
            "reason": "not_found",
        }

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(
                f"{settings.supabase_url}/rest/v1/user_sessions",
                headers=_supabase_headers(),
                params={
                    "select": "last_activity,is_current,revoked_at,created_at",
                    "user_id": f"eq.{user_id}",
                    "session_token": f"eq.{current_token}",
                    "limit": "1",
                },
            )
            rows = resp.json() if resp.status_code == 200 else []
            if not rows:
                return {
                    "is_expired": False,
                    "is_revoked": False,
                    "minutes_remaining": SESSION_TIMEOUT_MINUTES,
                    "seconds_remaining": SESSION_TIMEOUT_MINUTES * 60,
                    "show_warning": False,
                    "last_activity": None,
                    "reason": None,
                }

            session = rows[0]
            if session.get("revoked_at") or not session.get("is_current", True):
                return {
                    "is_expired": True,
                    "is_revoked": True,
                    "minutes_remaining": 0,
                    "seconds_remaining": 0,
                    "show_warning": False,
                    "last_activity": session.get("last_activity"),
                    "reason": "revoked",
                }

            last_dt = _parse_iso(session.get("last_activity")) or _parse_iso(session.get("created_at"))
            now = datetime.now(timezone.utc)
            if not last_dt:
                last_dt = now

            elapsed_sec = (now - last_dt).total_seconds()
            seconds_remaining = max(0, int(SESSION_TIMEOUT_MINUTES * 60 - elapsed_sec))
            minutes_remaining = seconds_remaining / 60

            if minutes_remaining <= 0:
                return {
                    "is_expired": True,
                    "is_revoked": False,
                    "minutes_remaining": 0,
                    "seconds_remaining": 0,
                    "show_warning": False,
                    "last_activity": session.get("last_activity"),
                    "reason": "timeout",
                }

            return {
                "is_expired": False,
                "is_revoked": False,
                "minutes_remaining": round(minutes_remaining, 1),
                "seconds_remaining": seconds_remaining,
                "show_warning": minutes_remaining <= SESSION_WARNING_MINUTES,
                "last_activity": session.get("last_activity"),
                "reason": None,
            }
    except Exception as e:
        logger.error(f"[SECURITY] Error en check_timeout: {e}")
        return {
            "is_expired": False,
            "is_revoked": False,
            "minutes_remaining": SESSION_TIMEOUT_MINUTES,
            "seconds_remaining": SESSION_TIMEOUT_MINUTES * 60,
            "show_warning": False,
            "last_activity": None,
            "reason": None,
        }


# ============================================
# HISTORIAL Y ESTADÍSTICAS
# ============================================

@router.get("/login-history")
async def get_login_history(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    current_user: dict = Depends(get_current_user),
):
    """Obtiene el historial de inicios de sesión del usuario."""
    user_id = current_user["user_id"]

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(
                f"{settings.supabase_url}/rest/v1/login_history",
                headers=_supabase_headers(),
                params={
                    "select": "*",
                    "user_id": f"eq.{user_id}",
                    "order": "created_at.desc",
                    "limit": str(limit),
                    "offset": str(offset),
                },
            )
            if resp.status_code != 200:
                return []
            return resp.json() or []
    except Exception as e:
        logger.error(f"[SECURITY] Error en get_login_history: {e}")
        return []


@router.get("/security-changes")
async def get_security_changes(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    current_user: dict = Depends(get_current_user),
):
    """Obtiene el historial de cambios de seguridad del usuario."""
    user_id = current_user["user_id"]

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(
                f"{settings.supabase_url}/rest/v1/security_changes",
                headers=_supabase_headers(),
                params={
                    "select": "*",
                    "user_id": f"eq.{user_id}",
                    "order": "created_at.desc",
                    "limit": str(limit),
                    "offset": str(offset),
                },
            )
            if resp.status_code != 200:
                return []
            return resp.json() or []
    except Exception as e:
        logger.error(f"[SECURITY] Error en get_security_changes: {e}")
        return []


@router.get("/security-stats")
async def get_security_stats(current_user: dict = Depends(get_current_user)):
    """Calcula el puntaje y estadísticas de seguridad del usuario."""
    user_id = current_user["user_id"]

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            # 1. Historial de logins
            history_resp = await client.get(
                f"{settings.supabase_url}/rest/v1/login_history",
                headers=_supabase_headers(),
                params={
                    "select": "device_type,os,created_at,device_name,ip_address",
                    "user_id": f"eq.{user_id}",
                    "order": "created_at.desc",
                },
            )
            history = history_resp.json() if history_resp.status_code == 200 else []
            total_logins = len(history)
            unique_devices = len({f"{r.get('device_type')}|{r.get('os')}" for r in history})

            last_login = None
            if history:
                latest = history[0]
                last_login = {
                    "date": latest.get("created_at"),
                    "device": latest.get("device_name") or "Navegador web",
                    "ip": latest.get("ip_address") or "",
                }

            # 2. Estado de 2FA (TOTP)
            tf_resp = await client.get(
                f"{settings.supabase_url}/rest/v1/two_factor_settings",
                headers=_supabase_headers(),
                params={
                    "select": "enabled",
                    "user_id": f"eq.{user_id}",
                    "enabled": "eq.true",
                    "limit": "1",
                },
            )
            has_totp = bool(tf_resp.status_code == 200 and tf_resp.json())

            # 2b. Push 2FA activo (dispositivos confiables o logins push_2fa)
            has_trusted_device = False
            try:
                td_resp = await client.get(
                    f"{settings.supabase_url}/rest/v1/trusted_devices",
                    headers=_supabase_headers(),
                    params={
                        "select": "id",
                        "user_id": f"eq.{user_id}",
                        "is_trusted": "eq.true",
                        "limit": "1",
                    },
                )
                has_trusted_device = bool(td_resp.status_code == 200 and td_resp.json())
            except Exception as e:
                logger.warning(f"[SECURITY] No se pudo consultar trusted_devices: {e}")

            has_push_login = False
            try:
                push_login_resp = await client.get(
                    f"{settings.supabase_url}/rest/v1/login_history",
                    headers=_supabase_headers(),
                    params={
                        "select": "id",
                        "user_id": f"eq.{user_id}",
                        "login_type": "eq.push_2fa",
                        "status": "eq.success",
                        "limit": "1",
                    },
                )
                has_push_login = bool(
                    push_login_resp.status_code == 200 and push_login_resp.json()
                )
            except Exception as e:
                logger.warning(f"[SECURITY] No se pudo consultar logins push_2fa: {e}")

            has_push_2fa = has_trusted_device or has_push_login
            has_2fa = has_totp or has_push_2fa

            # 3. Estado de Passkeys (respetando revocación si existen columnas)
            has_passkey = False
            pk_resp = await client.get(
                f"{settings.supabase_url}/rest/v1/passkeys",
                headers=_supabase_headers(),
                params={
                    "select": "id,is_active,revoked_at",
                    "user_id": f"eq.{user_id}",
                },
            )
            if pk_resp.status_code == 200:
                rows = pk_resp.json() or []
                has_passkey = any(
                    r.get("revoked_at") is None and r.get("is_active", True) is not False
                    for r in rows
                )
            else:
                fallback_pk = await client.get(
                    f"{settings.supabase_url}/rest/v1/passkeys",
                    headers=_supabase_headers(),
                    params={
                        "select": "id",
                        "user_id": f"eq.{user_id}",
                        "limit": "1",
                    },
                )
                has_passkey = bool(fallback_pk.status_code == 200 and fallback_pk.json())

        # Cálculo del score (mismo criterio que Flutter Play)
        score = 40
        if total_logins > 0:
            score += 10
        if unique_devices == 1:
            score += 25
        elif unique_devices == 2:
            score += 15
        elif unique_devices <= 5:
            score += 5
        if has_2fa:
            score += 30
        if has_passkey:
            score += 20
        score = min(score, 100)

        recommendations = []
        if not has_2fa:
            recommendations.append("Activa la autenticación de dos factores (2FA) para mayor seguridad")
        if not has_passkey:
            recommendations.append("Registra una passkey para iniciar sesión sin contraseña")
        if unique_devices > 3:
            recommendations.append("Revisa tus sesiones activas y cierra las que no reconozcas")

        return {
            "total_logins": total_logins,
            "unique_devices": unique_devices,
            "last_login": last_login,
            "security_score": score,
            "has_2fa": has_2fa,
            "has_push_2fa": has_push_2fa,
            "has_passkey": has_passkey,
            "recommendations": recommendations,
        }
    except Exception as e:
        logger.error(f"[SECURITY] Error en get_security_stats: {e}")
        return {
            "total_logins": 0,
            "unique_devices": 0,
            "last_login": None,
            "security_score": 0,
            "has_2fa": False,
            "has_push_2fa": False,
            "has_passkey": False,
            "recommendations": ["No se pudieron cargar las estadísticas de seguridad"],
        }