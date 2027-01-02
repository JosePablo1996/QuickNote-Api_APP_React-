# app/routes/auth.py
from fastapi import APIRouter, BackgroundTasks, HTTPException, Depends, Header, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, Field
import secrets
import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any, Literal, List, Tuple
import jwt
import httpx
from app.config import settings
from app.services.email_service import EmailService
from app.services.two_factor_service import TwoFactorService
from app.services.password_service import password_service
from app.services.security_service import security_service, SecurityEventType
from app.services.supabase_client import supabase_client
from app.services.login_alerts import (
    record_login_and_maybe_alert_sync,
    _infer_os,
    _normalize_browser,
)
from app.services.push_service import send_login_approval_push

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/auth", tags=["auth"])

# Esquema de seguridad Bearer
security = HTTPBearer()

# Almacenamiento temporal de OTPs para login normal
otp_store = {}

# Almacenamiento temporal para reset de contrasena con OTP
reset_otp_store = {}

# Caché en memoria para geolocalización por IP: {ip: (expires_mono, location)}
_ip_geo_cache: Dict[str, Tuple[float, str]] = {}
_IP_GEO_TTL_SECONDS = 3600.0

# Instancias de servicios
two_factor_service = TwoFactorService()
email_service = EmailService()


# ============================================
# MODELOS
# ============================================

class ClientTelemetryModel(BaseModel):
    """
    Telemetría opcional enviada por el cliente móvil/web.
    Compatible con LoginTelemetryPayload.toJson() de Flutter y con clientes previos.
    """
    auth_method: Optional[str] = None        # "password" | "otp" | "2fa" | "passkey" | "biometric" | "push_2fa"
    client_type: Optional[str] = None        # "mobile_app" | "browser"
    platform_type: Optional[str] = None      # alias legacy de client_type
    browser_name: Optional[str] = None
    browser: Optional[str] = None            # alias legacy de browser_name
    device_brand: Optional[str] = None
    device_model: Optional[str] = None
    device_name: Optional[str] = None
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    app_version: Optional[str] = None
    client_timestamp_utc: Optional[str] = None


class BiometricRecordRequest(BaseModel):
    email: Optional[str] = None
    auth_method: Optional[str] = None
    login_type: Optional[str] = None
    telemetry: Optional[ClientTelemetryModel] = None


class RefreshTokenRequest(BaseModel):
    refresh_token: str
    telemetry: Optional[ClientTelemetryModel] = None


class SendOtpRequest(BaseModel):
    email: EmailStr


class VerifyOtpRequest(BaseModel):
    email: EmailStr
    code: str
    telemetry: Optional[ClientTelemetryModel] = None


class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    auth_method: Optional[str] = None
    login_type: Optional[str] = None
    telemetry: Optional[ClientTelemetryModel] = None


class LoginResponse(BaseModel):
    success: bool = True
    requires_2fa: bool = False
    requires_push_approval: bool = False
    approval_id: Optional[str] = None
    trusted_devices: Optional[List[str]] = None
    temp_token: Optional[str] = None
    message: Optional[str] = None
    user_id: Optional[str] = None
    access_token: Optional[str] = None
    refresh_token: Optional[str] = None
    token_type: str = "bearer"
    expires_in: Optional[int] = None
    user: Optional[dict] = None


class RegisterDeviceTokenRequest(BaseModel):
    fcm_token: str
    device_name: Optional[str] = None


class PushApprovalRespondRequest(BaseModel):
    approval_id: str
    action: Literal["approve", "deny"]
    device_token: Optional[str] = None


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=8)


class PasswordChangeResponse(BaseModel):
    success: bool
    message: str
    requires_relogin: bool = True


class PasswordExpiryResponse(BaseModel):
    success: bool
    is_expired: bool
    days_remaining: Optional[int] = None
    requires_change: bool


class PasswordPolicyResponse(BaseModel):
    max_age_days: int
    prevent_reuse_count: int
    min_length: int
    require_uppercase: bool
    require_lowercase: bool
    require_numbers: bool
    require_special_chars: bool


class LogoutAllSessionsResponse(BaseModel):
    success: bool
    message: str


class TwoFactorVerifyEnableRequest(BaseModel):
    code: str
    secret: str


class TwoFactorLoginVerifyRequest(BaseModel):
    code: str
    temp_token: str
    telemetry: Optional[ClientTelemetryModel] = None


class TwoFactorBackupVerifyRequest(BaseModel):
    code: str
    temp_token: str
    telemetry: Optional[ClientTelemetryModel] = None


# ============================================
# MODELOS PARA RESET DE CONTRASENA CON OTP
# ============================================

class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ForgotPasswordVerifyRequest(BaseModel):
    email: EmailStr
    code: str


class ForgotPasswordResetRequest(BaseModel):
    email: EmailStr
    code: str
    new_password: str = Field(..., min_length=8)


class ForgotPasswordResponse(BaseModel):
    success: bool
    message: str
    email_sent: bool = False
    expires_in: Optional[int] = None


class ForgotPasswordVerifyResponse(BaseModel):
    success: bool
    message: str
    temp_token: Optional[str] = None
    expires_in: int = 300


class ForgotPasswordResetResponse(BaseModel):
    success: bool
    message: str
    requires_relogin: bool = True


class EmailAlertsResponse(BaseModel):
    success: bool
    enabled: bool
    message: Optional[str] = None


class EmailAlertsUpdateRequest(BaseModel):
    enabled: bool


# ============================================
# HELPERS DE SESIONES, CAMBIOS Y ALERTAS WEB
# ============================================

def _create_refresh_token(user_id: str, email: str) -> str:
    """Genera un refresh_token JWT válido por 30 días."""
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": str(user_id),
            "userId": str(user_id),
            "email": email,
            "type": "refresh",
            "two_factor_verified": True,
            "iat": now,
            "exp": now + timedelta(days=30),
        },
        settings.jwt_secret,
        algorithm="HS256",
    )


def _extract_client_ip(req: Optional[Request]) -> str:
    if not req:
        return "unknown"
    forwarded = req.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    real_ip = req.headers.get("x-real-ip")
    if real_ip:
        return real_ip.strip()
    return req.client.host if req.client else "unknown"


def _is_private_or_invalid_ip(ip_address: str) -> bool:
    ip = (ip_address or "").strip().lower()
    if not ip or ip in ("unknown", "localhost", "127.0.0.1", "::1"):
        return True
    return ip.startswith((
        "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
        "172.2", "172.30.", "172.31.", "fc", "fd", "fe80:",
    ))


def _is_placeholder_value(val: Optional[str]) -> bool:
    cleaned = (val or "").strip().lower()
    return cleaned in (
        "",
        "unknown",
        "generic",
        "desconocido",
        "web",
        "navegador web",
        "browser",
        "mobile",
    )


def _normalize_auth_method(raw: Optional[str], default_method: str = "password") -> str:
    cleaned = (raw or "").strip().lower()
    if not cleaned:
        return default_method
    if cleaned in ("fingerprint", "face_id", "faceid", "huella", "biometric"):
        return "biometric"
    if cleaned in ("passkey", "webauthn"):
        return "passkey"
    if cleaned in ("otp", "email_otp", "email"):
        return "otp"
    if cleaned in ("2fa", "totp", "two_factor", "backup"):
        return "2fa"
    if cleaned in ("push_2fa", "push"):
        return "push_2fa"
    if cleaned in ("password", "credentials"):
        return "password"
    return cleaned


async def _resolve_ip_location(ip_address: str) -> str:
    """Resuelve ciudad/país aproximado desde la IP con caché corta y fallback seguro."""
    ip = (ip_address or "").strip()
    if _is_private_or_invalid_ip(ip):
        return "Ubicación aproximada"

    now_mono = time.monotonic()
    cached = _ip_geo_cache.get(ip)
    if cached and cached[0] > now_mono:
        return cached[1]

    location = "Ubicación aproximada"
    try:
        async with httpx.AsyncClient(timeout=2.5) as client:
            resp = await client.get(f"https://ipapi.co/{ip}/json/")
            if resp.status_code == 200:
                data = resp.json() or {}
                city = (data.get("city") or "").strip()
                region = (data.get("region") or "").strip()
                country = (data.get("country_name") or "").strip()
                parts = [p for p in (city, region or country) if p]
                if parts:
                    location = ", ".join(parts)
    except Exception as e:
        logger.debug(f"[AUTH] Geo-IP no disponible para {ip}: {e}")

    _ip_geo_cache[ip] = (now_mono + _IP_GEO_TTL_SECONDS, location)
    return location


def _extract_client_meta(req: Optional[Request]) -> dict:
    user_agent = req.headers.get("user-agent", "") if req else ""
    header_platform = (req.headers.get("x-device-platform") or "").strip() if req else ""
    header_os_name = (req.headers.get("x-os-name") or "").strip() if req else ""
    header_os_version = (req.headers.get("x-os-version") or "").strip() if req else ""
    header_brand = (req.headers.get("x-device-brand") or "").strip() if req else ""
    header_model = (req.headers.get("x-device-model") or "").strip() if req else ""
    header_name = (req.headers.get("x-device-name") or "").strip() if req else ""
    header_client_app = (req.headers.get("x-client-app") or "").strip().lower() if req else ""
    header_client_type = (req.headers.get("x-client-type") or "").strip().lower() if req else ""
    header_auth_method = (req.headers.get("x-auth-method") or "").strip().lower() if req else ""
    sec_platform = (req.headers.get("sec-ch-ua-platform") or "").strip('"') if req else ""

    ua_lower = user_agent.lower()
    raw_os_hint = header_os_name or header_platform or sec_platform
    os_name = _infer_os(raw_os_hint or None, user_agent)

    if raw_os_hint.lower().startswith("android"):
        os_name = "Android"
    elif raw_os_hint.lower().startswith("ios"):
        os_name = "iOS"

    is_flutter_app = (
        header_client_app == "quicknote_flutter"
        or header_client_type in ("mobile_app", "mobile", "android", "ios")
        or os_name in ("Android", "iOS")
        or "quicknote-flutter" in ua_lower
        or "dart/" in ua_lower
    )

    if is_flutter_app:
        browser = f"QuickNote App ({os_name})" if os_name not in ("Unknown", "Web") else "QuickNote App"
        device_type = "Mobile"
        client_type = "mobile_app"
    else:
        browser = _normalize_browser(None, user_agent)
        device_type = "Mobile" if os_name in ("Android", "iOS") else "Desktop"
        client_type = "browser"

    ip_address = _extract_client_ip(req)
    device_name = (
        header_name
        if not _is_placeholder_value(header_name)
        else (
            f"{header_brand.upper()} {header_model}".strip()
            if not _is_placeholder_value(header_brand) and not _is_placeholder_value(header_model)
            else (
                f"QuickNote {os_name}"
                if client_type == "mobile_app" and os_name not in ("Unknown", "Web")
                else f"{os_name} ({browser})"
            )
        )
    )

    return {
        "user_agent": user_agent,
        "browser": browser,
        "os_name": os_name,
        "os_version": header_os_version,
        "ip_address": ip_address,
        "device_type": device_type,
        "device_name": device_name,
        "device_brand": header_brand,
        "device_model": header_model,
        "client_type": client_type,
        "auth_method": header_auth_method,
    }


def _resolve_telemetry(
    req: Optional[Request],
    telemetry: Optional[ClientTelemetryModel],
    default_method: str = "password",
    explicit_method: Optional[str] = None,
) -> dict:
    """
    Combina cabeceras de dispositivo (DioClient), telemetría del cliente (marca, modelo,
    SO, versión de SO, tipo mobile_app/browser, navegador, método), IP real y fecha UTC.
    """
    meta = _extract_client_meta(req)
    now = datetime.now(timezone.utc)

    brand = meta.get("device_brand") if not _is_placeholder_value(meta.get("device_brand")) else ""
    model = meta.get("device_model") if not _is_placeholder_value(meta.get("device_model")) else ""
    os_name = meta.get("os_name") or "Unknown"
    os_version = meta.get("os_version") or ""
    client_type = meta.get("client_type") or "browser"
    browser = meta.get("browser") or "Unknown"
    app_version = None
    custom_device_name = meta.get("device_name") if not _is_placeholder_value(meta.get("device_name")) else ""

    raw_method = (
        explicit_method
        or (telemetry.auth_method if telemetry else None)
        or meta.get("auth_method")
        or default_method
    )
    method = _normalize_auth_method(raw_method, default_method)

    if telemetry is not None:
        if not _is_placeholder_value(telemetry.device_brand):
            brand = telemetry.device_brand.strip().lower()
        if not _is_placeholder_value(telemetry.device_model):
            model = telemetry.device_model.strip()
        if not _is_placeholder_value(telemetry.device_name):
            custom_device_name = telemetry.device_name.strip()
        if not _is_placeholder_value(telemetry.os_name):
            os_name = telemetry.os_name.strip()
        if telemetry.os_version and telemetry.os_version.strip():
            os_version = telemetry.os_version.strip()

        raw_client_type = (telemetry.client_type or telemetry.platform_type or "").strip().lower()
        if raw_client_type in ("mobile_app", "mobile", "android", "ios"):
            client_type = "mobile_app"
        elif raw_client_type in ("browser", "web") and os_name not in ("Android", "iOS"):
            client_type = "browser"

        raw_browser = (telemetry.browser_name or telemetry.browser or "").strip()
        if raw_browser and not _is_placeholder_value(raw_browser):
            browser = _normalize_browser(raw_browser, meta["user_agent"])

        if telemetry.app_version:
            app_version = telemetry.app_version

    if os_name in ("Android", "iOS"):
        client_type = "mobile_app"

    device_type = "Mobile" if client_type == "mobile_app" or os_name in ("Android", "iOS") else "Desktop"

    if not brand:
        brand = os_name.lower() if os_name not in ("Unknown", "Web") else "mobile"
    if not model:
        model = f"QuickNote {os_name}" if client_type == "mobile_app" else browser

    if client_type == "mobile_app":
        browser = f"QuickNote App ({os_name})" if os_name not in ("Unknown", "Web") else "QuickNote App"
        brand_upper = brand.upper()
        model_lower = model.lower()
        if custom_device_name and not _is_placeholder_value(custom_device_name):
            device_name = custom_device_name
        elif model_lower.startswith(brand.lower()) or (brand == "xiaomi" and "redmi" in model_lower):
            device_name = model
        else:
            device_name = f"{brand_upper} {model}".strip()
    else:
        device_name = custom_device_name or f"{os_name} ({browser})"

    ip_address = meta["ip_address"]
    user_agent = meta["user_agent"]

    return {
        "user_agent": user_agent,
        "browser": browser,
        "os_name": os_name,
        "os_version": os_version,
        "ip_address": ip_address,
        "client_type": client_type,
        "device_type": device_type,
        "device_name": device_name,
        "device_brand": brand,
        "device_model": model,
        "auth_method": method,
        "app_version": app_version,
        "timestamp_utc": now.isoformat(),
    }


def _dispatch_login_alert(
    background_tasks: BackgroundTasks,
    *,
    user_id: str,
    user_email: str,
    user_name: str,
    resolved: dict,
) -> None:
    """
    Encola la alerta por correo con todos los metadatos extendidos.
    Si login_alerts.py aún no acepta los kwargs nuevos, cae a la firma base.
    """
    base_kwargs: Dict[str, Any] = {
        "user_id": user_id,
        "user_email": user_email,
        "user_name": user_name,
        "auth_method": resolved["auth_method"],
        "ip_address": resolved["ip_address"],
        "user_agent": resolved["user_agent"],
        "browser": resolved["browser"],
        "os_name": resolved["os_name"],
    }
    try:
        background_tasks.add_task(
            record_login_and_maybe_alert_sync,
            **base_kwargs,
            client_type=resolved["client_type"],
            device_brand=resolved["device_brand"],
            device_model=resolved["device_model"],
            os_version=resolved["os_version"],
            timestamp_utc=resolved["timestamp_utc"],
        )
    except TypeError:
        background_tasks.add_task(record_login_and_maybe_alert_sync, **base_kwargs)


def _supabase_admin_headers() -> dict:
    return {
        "apikey": settings.supabase_service_role_key,
        "Authorization": f"Bearer {settings.supabase_service_role_key}",
        "Content-Type": "application/json",
    }


async def _get_trusted_devices(user_id: str) -> List[dict]:
    """Obtiene los dispositivos de confianza con token FCM del usuario."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as http_client:
            resp = await http_client.get(
                f"{settings.supabase_url}/rest/v1/user_devices",
                headers=_supabase_admin_headers(),
                params={
                    "select": "fcm_token,device_name",
                    "user_id": f"eq.{user_id}",
                    "is_trusted": "eq.true",
                },
            )
            if resp.status_code == 200:
                return resp.json() or []
        return []
    except Exception as e:
        logger.warning(f"[AUTH] Error obteniendo dispositivos de confianza: {e}")
        return []


async def _revoke_invalid_fcm_tokens(user_id: str, invalid_tokens: List[str]) -> None:
    """Marca is_trusted=false en user_devices para tokens FCM rechazados por Firebase."""
    cleaned = [t.strip() for t in invalid_tokens if t and t.strip()]
    if not cleaned:
        return

    try:
        async with httpx.AsyncClient(timeout=10.0) as http_client:
            for bad_token in cleaned:
                resp = await http_client.patch(
                    f"{settings.supabase_url}/rest/v1/user_devices",
                    headers=_supabase_admin_headers(),
                    params={
                        "user_id": f"eq.{user_id}",
                        "fcm_token": f"eq.{bad_token}",
                    },
                    json={
                        "is_trusted": False,
                        "updated_at": datetime.now(timezone.utc).isoformat(),
                    },
                )
                if resp.status_code in (200, 204):
                    logger.info(
                        f"[AUTH] Token FCM inválido revocado para usuario {user_id}: {bad_token[:12]}..."
                    )
                else:
                    logger.warning(
                        f"[AUTH] No se pudo revocar token FCM ({resp.status_code}): {resp.text}"
                    )
    except Exception as e:
        logger.warning(f"[AUTH] Error revocando tokens FCM inválidos: {e}")


async def register_user_session(
    *,
    user_id: str,
    email: str,
    session_token: str,
    req: Optional[Request],
    telemetry: Optional[ClientTelemetryModel] = None,
    auth_method: str = "password",
) -> dict:
    """Registra o actualiza la sesión activa en user_sessions sin generar 409."""
    resolved = _resolve_telemetry(req, telemetry, auth_method)
    if not session_token:
        return resolved

    now = datetime.now(timezone.utc)
    fingerprint = (
        f"{resolved['device_brand']}|{resolved['device_model']}|{resolved['client_type']}"
    )
    payload = {
        "user_id": user_id,
        "email": email.strip().lower(),
        "session_token": session_token,
        "ip_address": resolved["ip_address"],
        "user_agent": resolved["user_agent"],
        "device_name": resolved["device_name"],
        "device_type": resolved["device_type"],
        "device_brand": resolved["device_brand"],
        "device_model": resolved["device_model"],
        "device_fingerprint": fingerprint,
        "browser": resolved["browser"],
        "os": resolved["os_name"],
        "auth_method": resolved["auth_method"],
        "is_current": True,
        "last_activity": now.isoformat(),
        "created_at": now.isoformat(),
        "expires_at": (now + timedelta(days=30)).isoformat(),
    }

    try:
        async with httpx.AsyncClient(timeout=10.0) as http_client:
            await http_client.patch(
                f"{settings.supabase_url}/rest/v1/user_sessions",
                headers=_supabase_admin_headers(),
                params={
                    "user_id": f"eq.{user_id}",
                    "device_fingerprint": f"eq.{fingerprint}",
                    "is_current": "eq.true",
                },
                json={"is_current": False},
            )

            resp = await http_client.post(
                f"{settings.supabase_url}/rest/v1/user_sessions",
                params={"on_conflict": "session_token"},
                headers={
                    **_supabase_admin_headers(),
                    "Prefer": "resolution=merge-duplicates,return=minimal",
                },
                json=payload,
            )

            if resp.status_code == 409:
                await http_client.patch(
                    f"{settings.supabase_url}/rest/v1/user_sessions",
                    headers=_supabase_admin_headers(),
                    params={"session_token": f"eq.{session_token}"},
                    json={
                        "is_current": True,
                        "last_activity": now.isoformat(),
                        "ip_address": resolved["ip_address"],
                        "device_name": resolved["device_name"],
                        "device_type": resolved["device_type"],
                        "device_brand": resolved["device_brand"],
                        "device_model": resolved["device_model"],
                        "browser": resolved["browser"],
                        "os": resolved["os_name"],
                        "auth_method": resolved["auth_method"],
                    },
                )
    except Exception as e:
        logger.warning(f"[AUTH] No se pudo registrar la sesión en user_sessions: {e}")

    return resolved


async def log_security_change_record(
    *,
    user_id: str,
    change_type: str,
    req: Optional[Request] = None,
    status: str = "success",
) -> None:
    """Registra un cambio de seguridad en la tabla security_changes."""
    meta = _extract_client_meta(req)
    try:
        async with httpx.AsyncClient(timeout=10.0) as http_client:
            await http_client.post(
                f"{settings.supabase_url}/rest/v1/security_changes",
                headers=_supabase_admin_headers(),
                json={
                    "user_id": user_id,
                    "change_type": change_type,
                    "ip_address": meta["ip_address"],
                    "user_agent": meta["user_agent"],
                    "status": status,
                    "created_at": datetime.now(timezone.utc).isoformat(),
                },
            )
    except Exception as e:
        logger.warning(f"[AUTH] No se pudo registrar security_change ({change_type}): {e}")


# ============================================
# FUNCIONES AUXILIARES
# ============================================

async def get_user_by_id(user_id: str) -> Optional[dict]:
    """Obtiene usuario por ID usando service role"""
    try:
        headers = {
            "apikey": settings.supabase_key,
            "Authorization": f"Bearer {settings.supabase_service_role_key}"
        }
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"{settings.supabase_url}/auth/v1/admin/users/{user_id}",
                headers=headers
            )
            if response.status_code == 200:
                return response.json()
            logger.warning(f"Usuario {user_id} no encontrado en Supabase Auth")
            return None
    except Exception as e:
        logger.error(f"Error obteniendo usuario: {e}")
        return None


async def get_user_profile(user_id: str) -> Optional[dict]:
    """Obtiene el perfil del usuario desde la tabla profiles"""
    try:
        client = supabase_client.with_service_role()
        result = client.table("profiles").select("*").eq("id", user_id).execute()
        if result and len(result) > 0:
            return result[0]
        return None
    except Exception as e:
        logger.error(f"Error obteniendo perfil de usuario: {e}")
        return None


async def get_user_profile_by_email(email: str) -> Optional[dict]:
    """Obtiene el perfil del usuario por email usando service role directo."""
    try:
        normalized_email = email.strip().lower()
        headers = {
            "apikey": settings.supabase_service_role_key,
            "Authorization": f"Bearer {settings.supabase_service_role_key}",
        }
        async with httpx.AsyncClient() as http_client:
            resp = await http_client.get(
                f"{settings.supabase_url}/rest/v1/profiles",
                headers=headers,
                params={"select": "*", "email": f"eq.{normalized_email}"}
            )
            if resp.status_code == 200:
                data = resp.json()
                return data[0] if data else None
        return None
    except Exception as e:
        logger.error(f"Error obteniendo perfil por email ({email}): {e}")
        return None


async def update_user_metadata(user_id: str, metadata: dict) -> bool:
    """Actualiza metadata del usuario en la tabla profiles"""
    return await supabase_client.update_user_metadata(user_id, metadata)


async def is_password_expired(user_id: str) -> tuple[bool, Optional[int]]:
    """Verifica si la contrasena ha expirado"""
    try:
        profile = await get_user_profile(user_id)
        if not profile:
            return False, None
        password_expires_at = profile.get("password_expires_at")
        if not password_expires_at:
            return False, None
        expires_at = datetime.fromisoformat(password_expires_at.replace('Z', '+00:00'))
        now = datetime.now(timezone.utc)
        if expires_at < now:
            return True, 0
        days_remaining = (expires_at - now).days
        return False, days_remaining
    except Exception as e:
        logger.error(f"Error verificando expiracion: {e}")
        return False, None


async def check_user_2fa_enabled(user_id: str) -> bool:
    """Verifica si el usuario tiene 2FA activado"""
    try:
        from app.services.two_factor_service import supabase as tf_supabase
        result = tf_supabase.table('two_factor_settings')\
            .select('enabled')\
            .eq('user_id', user_id)\
            .eq('enabled', True)\
            .execute()
        return bool(result.data and len(result.data) > 0)
    except Exception as e:
        logger.warning(f"Error verificando 2FA para usuario {user_id}: {e}")
        return False


def _get_avatar_url(user_id: str, existing_url: Optional[str] = None) -> str:
    supabase_url = settings.supabase_url
    bucket = "avatars"
    if existing_url and existing_url.startswith(supabase_url) and not existing_url.endswith('/avatar.jpg'):
        if any(ext in existing_url for ext in ['.jpg', '.png', '.webp', '.jpeg']):
            return existing_url
    return f"{supabase_url}/storage/v1/object/public/{bucket}/{user_id}/avatar-1780098249267.jpg"


def _get_banner_url(user_id: str, existing_url: Optional[str] = None) -> str:
    supabase_url = settings.supabase_url
    bucket = "banners"
    banner_name = "1775032503-263cd994-d213-4303-98a7-c103a2314333.webp"
    if existing_url and existing_url.startswith(supabase_url):
        return existing_url
    return f"{supabase_url}/storage/v1/object/public/{bucket}/{user_id}/{banner_name}"


# ============================================
# FUNCION DE AUTENTICACION (get_current_user)
# ============================================

async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    authorization: Optional[str] = Header(None),
    request: Request = None
) -> dict:
    try:
        token = credentials.credentials if credentials else None
        if not token and authorization and authorization.startswith("Bearer "):
            token = authorization[7:]
        if not token:
            raise HTTPException(
                status_code=401,
                detail="Token de autenticacion no proporcionado"
            )

        original_token = token
        try:
            payload = jwt.decode(
                token,
                options={"verify_signature": False, "verify_exp": True}
            )
        except jwt.InvalidTokenError as e:
            logger.error(f"Token invalido: {e}")
            raise HTTPException(status_code=401, detail="Token invalido o expirado")

        user_id = payload.get("sub") or payload.get("userId") or payload.get("user_id")
        user_email = payload.get("email") or payload.get("user_metadata", {}).get("email")
        if not user_id:
            raise HTTPException(
                status_code=401,
                detail="Token no contiene informacion de usuario"
            )

        user_metadata = await supabase_client.get_user_metadata(user_id)
        if user_metadata:
            session_version = user_metadata.get("session_version")
            token_iat = payload.get("iat")
            if session_version and token_iat and float(session_version) > float(token_iat):
                raise HTTPException(
                    status_code=401,
                    detail={
                        "code": "SESSION_EXPIRED",
                        "message": "Tu sesion ha sido cerrada. Por favor, inicia sesion nuevamente.",
                        "requires_relogin": True
                    }
                )

        try:
            is_expired, _ = await is_password_expired(user_id)
            if is_expired:
                raise HTTPException(
                    status_code=403,
                    detail={
                        "code": "PASSWORD_EXPIRED",
                        "message": "Tu contrasena ha expirado. Debes cambiarla para continuar.",
                        "requires_password_change": True
                    }
                )
        except HTTPException:
            raise
        except Exception as e:
            logger.warning(f"Error verificando expiracion de contrasena: {e}")

        return {
            "user_id": user_id,
            "sub": user_id,
            "email": user_email,
            "payload": payload,
            "token": original_token
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error en get_current_user: {e}")
        raise HTTPException(status_code=401, detail="Error al validar autenticacion")


# ============================================
# ENDPOINT DE LOGIN (CON SESIONES, ALERTAS Y PUSH 2FA)
# ============================================

@router.post("/login", response_model=LoginResponse)
async def login(
    credentials: LoginRequest,
    background_tasks: BackgroundTasks,
    req: Request = None,
):
    """Inicia sesion usando Supabase Auth."""
    email = credentials.email.strip().lower()
    login_method = _normalize_auth_method(
        credentials.auth_method or credentials.login_type,
        "password",
    )
    logger.info(f"Intentando login para: {email} (método={login_method})")

    try:
        async with httpx.AsyncClient() as client:
            auth_response = await client.post(
                f"{settings.supabase_url}/auth/v1/token?grant_type=password",
                headers={
                    "apikey": settings.supabase_key,
                    "Content-Type": "application/json"
                },
                json={
                    "email": email,
                    "password": credentials.password
                }
            )

            if auth_response.status_code != 200:
                try:
                    error_data = auth_response.json()
                    error_msg = (
                        error_data.get("msg")
                        or error_data.get("error_description")
                        or error_data.get("error")
                        or "Credenciales incorrectas"
                    )
                except Exception:
                    error_msg = "Credenciales incorrectas"

                error_msg_lower = str(error_msg).lower()
                if "invalid login credentials" in error_msg_lower:
                    raise HTTPException(status_code=401, detail="Email o contraseña incorrectos")
                if "email not confirmed" in error_msg_lower:
                    raise HTTPException(status_code=401, detail="Por favor verifica tu email antes de iniciar sesión")
                raise HTTPException(status_code=401, detail=error_msg)

            auth_data = auth_response.json()
            user = auth_data.get("user", {})
            user_id = user.get("id")
            access_token = auth_data.get("access_token")
            refresh_token = auth_data.get("refresh_token")
            expires_in = auth_data.get("expires_in")

            if not user_id:
                raise HTTPException(status_code=401, detail="No se pudo obtener información del usuario")

            user_metadata = user.get("user_metadata") or {}

            is_expired, _ = await is_password_expired(user_id)
            if is_expired:
                raise HTTPException(
                    status_code=403,
                    detail={
                        "code": "PASSWORD_EXPIRED",
                        "message": "Tu contraseña ha expirado. Debes cambiarla para continuar.",
                        "requires_password_change": True
                    }
                )

            requires_2fa = await check_user_2fa_enabled(user_id)
            user_profile = await get_user_profile(user_id)
            user_role = user_profile.get("role", "user") if user_profile else "user"
            full_name = (
                user_metadata.get("full_name")
                or (user_profile.get("full_name") if user_profile else None)
                or email.split("@")[0]
            )
            avatar_url = _get_avatar_url(user_id, user_profile.get("avatar_url") if user_profile else None)
            banner_url = _get_banner_url(user_id, user_profile.get("banner_url") if user_profile else None)

            if requires_2fa:
                return LoginResponse(
                    success=True,
                    requires_2fa=True,
                    temp_token=user_id,
                    message="Se requiere código de verificación 2FA",
                    user_id=user_id,
                    user={
                        "id": user_id,
                        "email": email,
                        "username": user_metadata.get("username") or (user_profile.get("username") if user_profile else None) or email.split("@")[0],
                        "full_name": full_name,
                        "avatar": avatar_url,
                        "banner": banner_url,
                        "role": user_role,
                    }
                )

            trusted_devices = await _get_trusted_devices(user_id)
            tokens = [d["fcm_token"] for d in trusted_devices if d.get("fcm_token")]
            if tokens:
                resolved = _resolve_telemetry(req, credentials.telemetry, "push_2fa")
                resolved_location = await _resolve_ip_location(resolved["ip_address"])
                approval_payload = {
                    "user_id": user_id,
                    "status": "pending",
                    "device_brand": resolved["device_brand"],
                    "device_model": resolved["device_model"],
                    "os_name": resolved["os_name"],
                    "ip_address": resolved["ip_address"],
                    "location": resolved_location,
                    "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat(),
                }
                async with httpx.AsyncClient(timeout=10.0) as http_client:
                    approval_resp = await http_client.post(
                        f"{settings.supabase_url}/rest/v1/login_approvals",
                        headers={**_supabase_admin_headers(), "Prefer": "return=representation"},
                        json=approval_payload,
                    )
                if approval_resp.status_code in (200, 201) and approval_resp.json():
                    approval_row = approval_resp.json()[0]
                    approval_id = str(approval_row["id"])
                    created_at_iso = str(
                        approval_row.get("created_at") or datetime.now(timezone.utc).isoformat()
                    )
                    push_result = send_login_approval_push(
                        tokens,
                        approval_id=approval_id,
                        user_email=email,
                        device_name=resolved["device_name"],
                        location=resolved_location,
                        ip_address=resolved["ip_address"],
                        created_at=created_at_iso,
                    )
                    invalid_tokens = list(push_result.get("invalid_tokens") or [])
                    if invalid_tokens:
                        await _revoke_invalid_fcm_tokens(user_id, invalid_tokens)

                    invalid_set = set(invalid_tokens)
                    active_devices = [
                        d for d in trusted_devices
                        if d.get("fcm_token") and d.get("fcm_token") not in invalid_set
                    ]
                    sent_count = int(push_result.get("sent") or 0)

                    if sent_count > 0 or active_devices:
                        return LoginResponse(
                            success=True,
                            requires_push_approval=True,
                            approval_id=approval_id,
                            trusted_devices=[
                                d.get("device_name") or "Dispositivo"
                                for d in active_devices
                            ],
                            message="Se envió una notificación a tu dispositivo de confianza",
                            user_id=user_id,
                            expires_in=120,
                            user={
                                "id": user_id,
                                "email": email,
                                "username": user_metadata.get("username") or (user_profile.get("username") if user_profile else None) or email.split("@")[0],
                                "full_name": full_name,
                                "avatar": avatar_url,
                                "banner": banner_url,
                                "role": user_role,
                            },
                        )

            user_data = {
                "id": user_id,
                "email": email,
                "username": user_metadata.get("username") or (user_profile.get("username") if user_profile else None) or email.split("@")[0],
                "full_name": full_name,
                "avatar": avatar_url,
                "banner": banner_url,
                "email_verified": user.get("email_confirmed_at") is not None,
                "role": user_role,
            }

            resolved = await register_user_session(
                user_id=user_id,
                email=email,
                session_token=access_token,
                req=req,
                telemetry=credentials.telemetry,
                auth_method=login_method,
            )
            _dispatch_login_alert(
                background_tasks,
                user_id=user_id,
                user_email=email,
                user_name=full_name,
                resolved=resolved,
            )

            return LoginResponse(
                success=True,
                requires_2fa=False,
                access_token=access_token,
                refresh_token=refresh_token,
                expires_in=expires_in,
                user=user_data
            )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error inesperado en login: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Error al iniciar sesión: {str(e)}")


# ============================================
# ENDPOINTS PUSH 2FA / LOGIN APPROVAL (FCM)
# ============================================

@router.post("/devices/register-token")
async def register_device_token(
    payload: RegisterDeviceTokenRequest,
    current_user: dict = Depends(get_current_user),
):
    """Registra o actualiza el token FCM del dispositivo de confianza."""
    user_id = current_user["user_id"]
    data = {
        "user_id": user_id,
        "fcm_token": payload.fcm_token.strip(),
        "device_name": (payload.device_name or "Dispositivo móvil").strip(),
        "is_trusted": True,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        async with httpx.AsyncClient(timeout=10.0) as http_client:
            resp = await http_client.post(
                f"{settings.supabase_url}/rest/v1/user_devices?on_conflict=fcm_token",
                headers={
                    **_supabase_admin_headers(),
                    "Prefer": "resolution=merge-duplicates",
                },
                json=data,
            )
        if resp.status_code not in (200, 201, 204):
            logger.error(f"[AUTH] Error registrando FCM token ({resp.status_code}): {resp.text}")
            raise HTTPException(status_code=500, detail="No se pudo registrar el dispositivo")
        return {"success": True, "status": "ok", "message": "Dispositivo registrado para alertas push"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[AUTH] Excepción registrando FCM token: {e}")
        raise HTTPException(status_code=500, detail="Error registrando el dispositivo")


@router.get("/push-approval/status/{approval_id}")
async def get_push_approval_status(
    approval_id: str,
    background_tasks: BackgroundTasks,
    req: Request = None,
):
    """Consulta el estado de aprobación (polling desde el dispositivo que espera)."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as http_client:
            resp = await http_client.get(
                f"{settings.supabase_url}/rest/v1/login_approvals",
                headers=_supabase_admin_headers(),
                params={"select": "*", "id": f"eq.{approval_id}"},
            )
        if resp.status_code != 200 or not resp.json():
            raise HTTPException(status_code=404, detail="Solicitud no encontrada")

        approval = resp.json()[0]
        status = approval.get("status", "pending")
        expires_at_raw = approval.get("expires_at")
        if expires_at_raw:
            expires_at = datetime.fromisoformat(expires_at_raw.replace("Z", "+00:00"))
            if status == "pending" and datetime.now(timezone.utc) > expires_at:
                async with httpx.AsyncClient(timeout=10.0) as http_client:
                    await http_client.patch(
                        f"{settings.supabase_url}/rest/v1/login_approvals",
                        headers=_supabase_admin_headers(),
                        params={"id": f"eq.{approval_id}"},
                        json={"status": "expired"},
                    )
                return {"success": False, "status": "expired", "approval_id": approval_id}

        if status == "approved":
            user_id = approval["user_id"]
            user_profile = await get_user_profile(user_id)
            if not user_profile:
                raise HTTPException(status_code=404, detail="Usuario no encontrado")

            user_email = user_profile.get("email", "")
            user_username = user_profile.get("username", "")
            user_full_name = user_profile.get("full_name", "") or user_username or user_email.split("@")[0]
            avatar_url = _get_avatar_url(user_id, user_profile.get("avatar_url"))
            banner_url = _get_banner_url(user_id, user_profile.get("banner_url"))
            user_role = user_profile.get("role", "user")

            now = datetime.now(timezone.utc)
            jwt_token = jwt.encode(
                {
                    "sub": str(user_id),
                    "userId": str(user_id),
                    "email": user_email,
                    "aud": "authenticated",
                    "role": "authenticated",
                    "two_factor_verified": True,
                    "verification_method": "push_2fa",
                    "user_metadata": {
                        "full_name": user_full_name,
                        "username": user_username,
                        "avatar": avatar_url,
                        "banner": banner_url,
                        "role": user_role,
                    },
                    "iat": now,
                    "exp": now + timedelta(days=7),
                },
                settings.jwt_secret,
                algorithm="HS256",
            )
            refresh_token = _create_refresh_token(user_id, user_email)

            resolved = await register_user_session(
                user_id=user_id,
                email=user_email,
                session_token=jwt_token,
                req=req,
                auth_method="push_2fa",
            )
            _dispatch_login_alert(
                background_tasks,
                user_id=user_id,
                user_email=user_email,
                user_name=user_full_name,
                resolved=resolved,
            )

            return {
                "success": True,
                "status": "approved",
                "approval_id": approval_id,
                "token": jwt_token,
                "access_token": jwt_token,
                "refresh_token": refresh_token,
                "token_type": "bearer",
                "expires_in": 604800,
                "user": {
                    "id": user_id,
                    "email": user_email,
                    "username": user_username or user_email.split("@")[0],
                    "full_name": user_full_name,
                    "avatar": avatar_url,
                    "banner": banner_url,
                    "email_verified": True,
                    "role": user_role,
                },
            }

        return {
            "success": status == "pending",
            "status": status,
            "approval_id": approval_id,
            "ip_address": approval.get("ip_address") or "Desconocida",
            "location": approval.get("location") or "Ubicación aproximada",
            "created_at": approval.get("created_at"),
            "expires_at": approval.get("expires_at"),
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[AUTH] Error consultando push-approval {approval_id}: {e}")
        raise HTTPException(status_code=500, detail="Error al consultar el estado de aprobación")


@router.post("/push-approval/respond")
async def respond_push_approval(
    payload: PushApprovalRespondRequest,
    authorization: Optional[str] = Header(None),
    req: Request = None,
):
    """Responde a una solicitud Push 2FA desde el teléfono de confianza."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as http_client:
            resp = await http_client.get(
                f"{settings.supabase_url}/rest/v1/login_approvals",
                headers=_supabase_admin_headers(),
                params={
                    "select": "*",
                    "id": f"eq.{payload.approval_id}",
                },
            )
        if resp.status_code != 200 or not resp.json():
            raise HTTPException(status_code=404, detail="Solicitud no encontrada")

        approval = resp.json()[0]
        approval_user_id = approval["user_id"]

        authorized = False

        if authorization and authorization.startswith("Bearer "):
            token = authorization[7:].strip()
            if token:
                try:
                    decoded = jwt.decode(
                        token,
                        options={"verify_signature": False, "verify_exp": True},
                    )
                    token_user_id = (
                        decoded.get("sub")
                        or decoded.get("userId")
                        or decoded.get("user_id")
                    )
                    if str(token_user_id) == str(approval_user_id):
                        authorized = True
                except jwt.InvalidTokenError:
                    logger.warning("[AUTH] Bearer token inválido en push-approval/respond; probando device_token")

        if not authorized and payload.device_token:
            fcm_token = payload.device_token.strip()
            if fcm_token:
                async with httpx.AsyncClient(timeout=10.0) as http_client:
                    dev_resp = await http_client.get(
                        f"{settings.supabase_url}/rest/v1/user_devices",
                        headers=_supabase_admin_headers(),
                        params={
                            "select": "id,user_id,is_trusted",
                            "fcm_token": f"eq.{fcm_token}",
                            "user_id": f"eq.{approval_user_id}",
                            "is_trusted": "eq.true",
                            "limit": "1",
                        },
                    )
                if dev_resp.status_code == 200 and dev_resp.json():
                    authorized = True

        if not authorized:
            raise HTTPException(
                status_code=401,
                detail="No autorizado para responder esta solicitud. Inicia sesión o usa un dispositivo de confianza.",
            )

        current_status = approval.get("status")
        new_status = "approved" if payload.action == "approve" else "denied"

        if current_status == "approved" and new_status == "approved":
            return {
                "success": True,
                "status": "approved",
                "approval_id": payload.approval_id,
                "idempotent": True,
            }

        if current_status != "pending":
            raise HTTPException(
                status_code=400,
                detail=f"La solicitud ya fue {current_status}",
            )

        async with httpx.AsyncClient(timeout=10.0) as http_client:
            patch_resp = await http_client.patch(
                f"{settings.supabase_url}/rest/v1/login_approvals",
                headers=_supabase_admin_headers(),
                params={"id": f"eq.{payload.approval_id}"},
                json={
                    "status": new_status,
                    "responded_at": datetime.now(timezone.utc).isoformat(),
                },
            )

        if patch_resp.status_code not in (200, 204):
            raise HTTPException(
                status_code=500,
                detail="No se pudo actualizar el estado de la solicitud",
            )

        if new_status == "denied":
            await log_security_change_record(
                user_id=approval_user_id,
                change_type="push_login_denied",
                req=req,
                status="blocked",
            )

        return {"success": True, "status": new_status, "approval_id": payload.approval_id}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"[AUTH] Error respondiendo push-approval: {e}")
        raise HTTPException(status_code=500, detail="Error al procesar la respuesta")


# ============================================
# ENDPOINT: REGISTRO DE LOGIN BIOMÉTRICO
# ============================================

@router.post("/biometric/record")
async def record_biometric_login(
    payload: BiometricRecordRequest,
    background_tasks: BackgroundTasks,
    current_user: dict = Depends(get_current_user),
    req: Request = None,
):
    """
    Registra un acceso biométrico (huella / Face ID) sin golpear /auth/login
    con contraseña vacía. Requiere un token JWT válido.
    """
    user_id = current_user["user_id"]
    user_profile = await get_user_profile(user_id)
    user_email = (
        (payload.email or "").strip().lower()
        or (user_profile.get("email") if user_profile else None)
        or current_user.get("email")
        or ""
    )
    user_name = (
        (user_profile.get("full_name") if user_profile else None)
        or (user_profile.get("username") if user_profile else None)
        or user_email.split("@")[0]
        or "Usuario"
    )
    bio_method = _normalize_auth_method(
        payload.auth_method or payload.login_type,
        "biometric",
    )

    resolved = await register_user_session(
        user_id=user_id,
        email=user_email,
        session_token=current_user.get("token", ""),
        req=req,
        telemetry=payload.telemetry,
        auth_method=bio_method,
    )
    _dispatch_login_alert(
        background_tasks,
        user_id=user_id,
        user_email=user_email,
        user_name=user_name,
        resolved=resolved,
    )

    return {
        "success": True,
        "message": "Acceso biométrico registrado correctamente",
        "auth_method": resolved["auth_method"],
    }


# ============================================
# ENDPOINTS DE RECUPERACION DE CONTRASENA
# ============================================

@router.post("/forgot-password/send-otp", response_model=ForgotPasswordResponse)
async def forgot_password_send_otp(request: ForgotPasswordRequest, req: Request = None):
    email = request.email.strip().lower()
    user = await get_user_profile_by_email(email)
    if not user:
        return ForgotPasswordResponse(
            success=True,
            message="Si el email existe en nuestro sistema, recibiras un codigo de verificacion.",
            email_sent=False
        )
    code = ''.join([str(secrets.randbelow(10)) for _ in range(6)])
    user_name = user.get("full_name") or user.get("username") or "Usuario"
    reset_otp_store[email] = {
        "code": code,
        "expires_at": datetime.now(timezone.utc) + timedelta(minutes=10),
        "attempts": 0,
        "user_id": user.get("id"),
        "user_name": user_name
    }
    email_sent = await email_service.send_password_reset_otp(email, code)
    return ForgotPasswordResponse(
        success=True,
        message="Si el email existe en nuestro sistema, recibiras un codigo de verificacion.",
        email_sent=email_sent,
        expires_in=600
    )


@router.post("/forgot-password/verify-otp", response_model=ForgotPasswordVerifyResponse)
async def forgot_password_verify_otp(request: ForgotPasswordVerifyRequest, req: Request = None):
    email = request.email.strip().lower()
    if email not in reset_otp_store:
        raise HTTPException(status_code=400, detail="No se ha solicitado un codigo para este email")
    otp_data = reset_otp_store[email]
    if datetime.now(timezone.utc) > otp_data["expires_at"]:
        del reset_otp_store[email]
        raise HTTPException(status_code=400, detail="El codigo ha expirado. Solicita uno nuevo")
    if otp_data["attempts"] >= 3:
        del reset_otp_store[email]
        raise HTTPException(status_code=400, detail="Demasiados intentos. Solicita un nuevo codigo")
    if request.code != otp_data["code"]:
        otp_data["attempts"] += 1
        raise HTTPException(status_code=400, detail="Codigo invalido")

    temp_token = secrets.token_urlsafe(32)
    reset_otp_store[email]["verified"] = True
    reset_otp_store[email]["temp_token"] = temp_token
    return ForgotPasswordVerifyResponse(
        success=True,
        message="Codigo verificado correctamente",
        temp_token=temp_token,
        expires_in=300
    )


@router.post("/forgot-password/reset", response_model=ForgotPasswordResetResponse)
async def forgot_password_reset(request: ForgotPasswordResetRequest, req: Request = None):
    email = request.email.strip().lower()
    if email not in reset_otp_store:
        raise HTTPException(status_code=400, detail="Solicitud invalida. Reinicia el proceso")
    otp_data = reset_otp_store[email]
    if not otp_data.get("verified") or request.code != otp_data.get("code"):
        raise HTTPException(status_code=400, detail="Debes verificar el codigo primero")

    policy = await supabase_client.get_password_policy()
    is_valid, errors = password_service.validate_strength(request.new_password, policy)
    if not is_valid:
        raise HTTPException(
            status_code=400,
            detail={"errors": errors, "message": "La contrasena no cumple los requisitos"}
        )

    user_id = otp_data.get("user_id")
    if not user_id:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")

    headers = {
        "apikey": settings.supabase_key,
        "Authorization": f"Bearer {settings.supabase_service_role_key}",
        "Content-Type": "application/json"
    }
    async with httpx.AsyncClient() as http_client:
        response = await http_client.put(
            f"{settings.supabase_url}/auth/v1/admin/users/{user_id}",
            headers=headers,
            json={"password": request.new_password}
        )
        if response.status_code != 200:
            raise HTTPException(
                status_code=500,
                detail="Error al actualizar la contrasena en el servidor de autenticación"
            )

    max_age_days = policy.get("max_age_days", 90)
    expires_at = (datetime.now(timezone.utc) + timedelta(days=max_age_days)).isoformat()
    new_session_version = datetime.now(timezone.utc).timestamp()

    await update_user_metadata(user_id, {
        "password_changed_at": datetime.now(timezone.utc).isoformat(),
        "password_expires_at": expires_at,
        "password_reset_via_otp": True,
        "session_version": new_session_version,
        "updated_at": datetime.now(timezone.utc).isoformat()
    })

    new_password_hash = password_service.hash_for_history(request.new_password)
    await supabase_client.record_password_history(user_id, new_password_hash)
    await supabase_client.cleanup_old_password_history(user_id, 20)
    await supabase_client.invalidate_all_sessions(user_id)

    await security_service.log_security_event(
        user_id=user_id,
        event_type="PASSWORD_RESET_VIA_OTP",
        ip_address=_extract_client_ip(req),
        details={"session_version": new_session_version}
    )
    await log_security_change_record(user_id=user_id, change_type="password_reset", req=req)
    await email_service.send_password_change_confirmation(
        email,
        otp_data.get("user_name", "Usuario"),
        _extract_client_ip(req),
    )
    del reset_otp_store[email]

    return ForgotPasswordResetResponse(
        success=True,
        message="Contraseña actualizada correctamente. Debes iniciar sesión con tu nueva contraseña.",
        requires_relogin=True
    )


# ============================================
# ENDPOINT: VERIFICAR EXPIRACION DE CONTRASENA
# ============================================

@router.get("/check-password-expiry", response_model=PasswordExpiryResponse)
async def check_password_expiry(current_user: dict = Depends(get_current_user)):
    is_expired, days_remaining = await is_password_expired(current_user["user_id"])
    return PasswordExpiryResponse(
        success=True,
        is_expired=is_expired,
        days_remaining=days_remaining,
        requires_change=is_expired or (days_remaining is not None and days_remaining <= 7)
    )


# ============================================
# ENDPOINT: CERRAR TODAS LAS SESIONES
# ============================================

@router.post("/logout-all-sessions", response_model=LogoutAllSessionsResponse)
async def logout_all_sessions(
    current_user: dict = Depends(get_current_user),
    req: Request = None
):
    user_id = current_user["user_id"]
    new_session_version = datetime.now(timezone.utc).timestamp()
    await update_user_metadata(user_id, {"session_version": new_session_version})
    count = await supabase_client.invalidate_all_sessions(user_id)
    await security_service.log_security_event(
        user_id=user_id,
        event_type=SecurityEventType.LOGOUT_ALL_SESSIONS,
        ip_address=_extract_client_ip(req),
        details={"session_version": new_session_version}
    )
    return LogoutAllSessionsResponse(
        success=True,
        message=f"Se han cerrado {count} sesiones activas"
    )


# ============================================
# ENDPOINT: OBTENER POLITICA DE CONTRASENAS
# ============================================

@router.get("/password-policy", response_model=PasswordPolicyResponse)
async def get_password_policy_endpoint():
    try:
        policy = await supabase_client.get_password_policy()
        return PasswordPolicyResponse(**policy)
    except Exception as e:
        logger.error(f"Error obteniendo politica: {e}")
        return PasswordPolicyResponse(
            max_age_days=90,
            prevent_reuse_count=5,
            min_length=8,
            require_uppercase=True,
            require_lowercase=True,
            require_numbers=True,
            require_special_chars=True
        )


# ============================================
# ENDPOINTS: ALERTAS POR CORREO (GET / PUT)
# ============================================

@router.get("/email-alerts", response_model=EmailAlertsResponse)
async def get_email_alerts(current_user: dict = Depends(get_current_user)):
    user_id = current_user["user_id"]
    try:
        profile = await get_user_profile(user_id)
        if not profile:
            return EmailAlertsResponse(success=True, enabled=True, message=None)
        if "email_alerts" in profile and profile["email_alerts"] is not None:
            return EmailAlertsResponse(success=True, enabled=bool(profile["email_alerts"]), message=None)
        return EmailAlertsResponse(success=True, enabled=True, message=None)
    except Exception as e:
        logger.warning(f"[AUTH] get_email_alerts fallback: {e}")
        return EmailAlertsResponse(success=True, enabled=True, message=None)


@router.put("/email-alerts", response_model=EmailAlertsResponse)
async def update_email_alerts(
    payload: EmailAlertsUpdateRequest,
    current_user: dict = Depends(get_current_user),
):
    user_id = current_user["user_id"]
    try:
        profile = await get_user_profile(user_id)
        if not profile:
            return EmailAlertsResponse(
                success=True,
                enabled=payload.enabled,
                message="Perfil no encontrado; el valor se aplicará cuando exista.",
            )

        async with httpx.AsyncClient(timeout=10.0) as http_client:
            resp = await http_client.patch(
                f"{settings.supabase_url}/rest/v1/profiles",
                headers=_supabase_admin_headers(),
                params={"id": f"eq.{user_id}"},
                json={"email_alerts": payload.enabled},
            )

        if resp.status_code in (200, 204):
            return EmailAlertsResponse(success=True, enabled=payload.enabled, message=None)

        return EmailAlertsResponse(
            success=True,
            enabled=payload.enabled,
            message="Preferencia guardada localmente; la columna email_alerts se habilitará próximamente.",
        )
    except Exception as e:
        logger.warning(f"[AUTH] update_email_alerts fallback: {e}")
        return EmailAlertsResponse(
            success=True,
            enabled=payload.enabled,
            message="Preferencia guardada localmente.",
        )


# ============================================
# ENDPOINTS OTP PARA LOGIN NORMAL
# ============================================

@router.post("/send-otp")
async def send_otp(request: SendOtpRequest, req: Request = None):
    email = request.email.strip().lower()
    code = ''.join([str(secrets.randbelow(10)) for _ in range(6)])
    otp_store[email] = {
        "code": code,
        "expires_at": datetime.now(timezone.utc) + timedelta(minutes=10),
        "attempts": 0
    }
    user = await get_user_profile_by_email(email)
    user_name = (
        (user.get("full_name") if user else None)
        or (user.get("username") if user else None)
        or email.split("@")[0]
    )
    await email_service.send_otp_email(email, code, user_name=user_name)
    return {"message": "Codigo enviado exitosamente", "expires_in": 600, "success": True}


@router.post("/verify-otp")
async def verify_otp(
    request: VerifyOtpRequest,
    background_tasks: BackgroundTasks,
    req: Request = None,
):
    email = request.email.strip().lower()
    if email not in otp_store:
        raise HTTPException(status_code=400, detail="No se ha solicitado un codigo para este email")

    otp_data = otp_store[email]
    if datetime.now(timezone.utc) > otp_data["expires_at"]:
        del otp_store[email]
        raise HTTPException(status_code=400, detail="El codigo ha expirado")
    if otp_data["attempts"] >= 3:
        del otp_store[email]
        raise HTTPException(status_code=400, detail="Demasiados intentos. Solicita un nuevo codigo")
    if request.code != otp_data["code"]:
        otp_data["attempts"] += 1
        raise HTTPException(status_code=400, detail="Codigo invalido")

    del otp_store[email]
    user = await get_user_profile_by_email(email)
    if not user:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")

    user_id = user["id"]
    user_role = user.get("role", "user")
    full_name = user.get("full_name") or user.get("username") or user.get("email", "").split("@")[0]
    avatar_url = _get_avatar_url(user_id, user.get("avatar_url"))
    banner_url = _get_banner_url(user_id, user.get("banner_url"))

    now = datetime.now(timezone.utc)
    token = jwt.encode({
        "sub": str(user["id"]),
        "userId": str(user["id"]),
        "email": user["email"],
        "aud": "authenticated",
        "role": "authenticated",
        "user_metadata": {
            "full_name": user.get("full_name", ""),
            "username": user.get("username", ""),
            "avatar": avatar_url,
            "banner": banner_url,
            "role": user_role,
        },
        "iat": now,
        "exp": now + timedelta(days=7)
    }, settings.jwt_secret, algorithm="HS256")
    refresh_token = _create_refresh_token(str(user["id"]), user["email"])

    resolved = await register_user_session(
        user_id=user_id,
        email=user["email"],
        session_token=token,
        req=req,
        telemetry=request.telemetry,
        auth_method="otp",
    )
    _dispatch_login_alert(
        background_tasks,
        user_id=user_id,
        user_email=user["email"],
        user_name=full_name,
        resolved=resolved,
    )

    return {
        "access_token": token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "user": {
            "id": user["id"],
            "email": user["email"],
            "name": full_name,
            "username": user.get("username", user.get("email", "").split("@")[0]),
            "full_name": user.get("full_name", ""),
            "avatar": avatar_url,
            "banner": banner_url,
            "role": user_role,
        }
    }


# ============================================
# ENDPOINTS 2FA
# ============================================

@router.post("/2fa/enable")
async def enable_2fa(current_user: dict = Depends(get_current_user)):
    user_id = current_user["user_id"]
    user_email = current_user.get("email", "")
    if not user_email:
        profile = await get_user_profile(user_id)
        user_email = profile.get("email", "") if profile else ""
    if not user_email:
        raise HTTPException(status_code=400, detail="No se pudo determinar el email del usuario")
    if await check_user_2fa_enabled(user_id):
        raise HTTPException(status_code=400, detail="2FA ya esta activado")
    secret, qr_code, manual_key = two_factor_service.generate_secret(user_email)
    return {
        "secret": secret,
        "qr_code": qr_code,
        "manual_key": manual_key,
        "message": "Escanea el codigo QR con Google Authenticator"
    }


@router.post("/2fa/verify-enable")
async def verify_enable_2fa(
    request: TwoFactorVerifyEnableRequest,
    req: Request = None,
    current_user: dict = Depends(get_current_user)
):
    user_id = current_user["user_id"]
    if not request.code or len(request.code) != 6:
        raise HTTPException(status_code=400, detail="El codigo debe tener 6 digitos")
    if not two_factor_service.verify_code(request.secret, request.code):
        raise HTTPException(status_code=400, detail="Codigo invalido o expirado")
    backup_codes = two_factor_service.generate_backup_codes(8)
    if not two_factor_service.enable_2fa(user_id, request.secret, backup_codes):
        raise HTTPException(status_code=500, detail="Error al guardar la configuracion 2FA")
    await log_security_change_record(user_id=user_id, change_type="2fa_enable", req=req)
    return {"success": True, "message": "2FA activado correctamente", "backup_codes": backup_codes}


@router.get("/2fa/status")
async def get_2fa_status(current_user: dict = Depends(get_current_user)):
    try:
        return two_factor_service.get_2fa_status(current_user["user_id"])
    except Exception:
        return {"enabled": False, "method": None, "created_at": None}


@router.post("/2fa/disable")
async def disable_2fa(req: Request = None, current_user: dict = Depends(get_current_user)):
    user_id = current_user["user_id"]
    if not two_factor_service.disable_2fa(user_id):
        raise HTTPException(status_code=500, detail="Error al desactivar 2FA")
    await log_security_change_record(user_id=user_id, change_type="2fa_disable", req=req)
    return {"success": True, "message": "2FA desactivado correctamente"}


@router.post("/2fa/verify-login")
async def verify_2fa_login(
    request: TwoFactorLoginVerifyRequest,
    background_tasks: BackgroundTasks,
    req: Request = None,
):
    if not request.code or len(request.code) != 6:
        raise HTTPException(status_code=400, detail="El codigo debe tener 6 digitos")
    user_id = request.temp_token
    is_valid = False
    verification_method = "unknown"

    secret = two_factor_service.get_user_2fa_secret(user_id)
    if secret:
        is_valid = two_factor_service.verify_code(secret, request.code)
        verification_method = "totp"
    if not is_valid:
        is_valid = two_factor_service.verify_backup_code(user_id, request.code)
        verification_method = "backup"
    if not is_valid:
        raise HTTPException(status_code=401, detail="Codigo 2FA invalido o expirado")

    user_profile = await get_user_profile(user_id)
    if not user_profile:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")

    user_email = user_profile.get("email", "")
    user_username = user_profile.get("username", "")
    user_full_name = user_profile.get("full_name", "") or user_username or user_email.split("@")[0]
    avatar_url = _get_avatar_url(user_id, user_profile.get("avatar_url"))
    banner_url = _get_banner_url(user_id, user_profile.get("banner_url"))
    user_role = user_profile.get("role", "user")

    now = datetime.now(timezone.utc)
    jwt_token = jwt.encode({
        "sub": str(user_id),
        "userId": str(user_id),
        "email": user_email,
        "aud": "authenticated",
        "role": "authenticated",
        "two_factor_verified": True,
        "verification_method": verification_method,
        "user_metadata": {
            "full_name": user_full_name,
            "username": user_username,
            "avatar": avatar_url,
            "banner": banner_url,
            "role": user_role,
        },
        "iat": now,
        "exp": now + timedelta(days=7)
    }, settings.jwt_secret, algorithm="HS256")
    refresh_token = _create_refresh_token(user_id, user_email)

    resolved = await register_user_session(
        user_id=user_id,
        email=user_email,
        session_token=jwt_token,
        req=req,
        telemetry=request.telemetry,
        auth_method="2fa",
    )
    _dispatch_login_alert(
        background_tasks,
        user_id=user_id,
        user_email=user_email,
        user_name=user_full_name,
        resolved=resolved,
    )

    return {
        "success": True,
        "message": "Código 2FA verificado correctamente. ¡Bienvenido!",
        "token": jwt_token,
        "access_token": jwt_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": 604800,
        "verification_method": verification_method,
        "user": {
            "id": user_id,
            "email": user_email,
            "username": user_username or user_email.split("@")[0],
            "full_name": user_full_name,
            "avatar": avatar_url,
            "banner": banner_url,
            "email_verified": True,
            "two_factor_verified": True,
            "role": user_role,
        }
    }


@router.post("/2fa/verify-backup")
async def verify_2fa_backup(
    request: TwoFactorBackupVerifyRequest,
    background_tasks: BackgroundTasks,
    req: Request = None,
):
    if not request.code or not request.temp_token:
        raise HTTPException(status_code=400, detail="Código y token temporal son requeridos")
    user_id = request.temp_token
    if not two_factor_service.verify_backup_code(user_id, request.code):
        raise HTTPException(status_code=401, detail="Código de respaldo inválido o ya utilizado")

    user_profile = await get_user_profile(user_id)
    if not user_profile:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")

    user_email = user_profile.get("email", "")
    user_full_name = user_profile.get("full_name", "") or user_profile.get("username", "") or user_email.split("@")[0]
    banner_url = _get_banner_url(user_id, user_profile.get("banner_url"))
    user_role = user_profile.get("role", "user")

    now = datetime.now(timezone.utc)
    final_token = jwt.encode({
        "sub": str(user_id),
        "userId": str(user_id),
        "email": user_email,
        "aud": "authenticated",
        "role": "authenticated",
        "two_factor_verified": True,
        "verification_method": "backup",
        "user_metadata": {
            "banner": banner_url,
            "role": user_role,
        },
        "iat": now,
        "exp": now + timedelta(days=7)
    }, settings.jwt_secret, algorithm="HS256")
    refresh_token = _create_refresh_token(user_id, user_email)

    resolved = await register_user_session(
        user_id=user_id,
        email=user_email,
        session_token=final_token,
        req=req,
        telemetry=request.telemetry,
        auth_method="2fa",
    )
    _dispatch_login_alert(
        background_tasks,
        user_id=user_id,
        user_email=user_email,
        user_name=user_full_name,
        resolved=resolved,
    )

    return {
        "success": True,
        "message": "Código de respaldo verificado correctamente",
        "token": final_token,
        "access_token": final_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": 604800,
        "user": {
            "id": user_id,
            "email": user_email,
            "username": user_profile.get("username", ""),
            "full_name": user_full_name,
            "banner": banner_url,
            "role": user_role,
        }
    }


# ============================================
# ENDPOINT: RENOVAR ACCESS TOKEN (SIN 2FA)
# ============================================

@router.post("/refresh")
async def refresh_access_token(
    payload: RefreshTokenRequest,
    req: Request = None,
):
    """Renueva el access_token usando un refresh_token válido sin pedir 2FA."""
    try:
        decoded = jwt.decode(
            payload.refresh_token,
            settings.jwt_secret,
            algorithms=["HS256"],
        )
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Refresh token inválido o expirado")

    if decoded.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Tipo de token inválido")

    user_id = decoded.get("sub") or decoded.get("userId")
    if not user_id:
        raise HTTPException(status_code=401, detail="Refresh token sin usuario")

    user_metadata = await supabase_client.get_user_metadata(user_id)
    if user_metadata:
        session_version = user_metadata.get("session_version")
        token_iat = decoded.get("iat")
        if session_version and token_iat and float(session_version) > float(token_iat):
            raise HTTPException(
                status_code=401,
                detail={
                    "code": "SESSION_EXPIRED",
                    "message": "Tu sesión ha sido cerrada. Inicia sesión nuevamente.",
                    "requires_relogin": True,
                },
            )

    user_profile = await get_user_profile(user_id)
    if not user_profile:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")

    user_email = user_profile.get("email", decoded.get("email", ""))
    user_username = user_profile.get("username", "")
    user_full_name = (
        user_profile.get("full_name", "")
        or user_username
        or user_email.split("@")[0]
    )
    avatar_url = _get_avatar_url(user_id, user_profile.get("avatar_url"))
    banner_url = _get_banner_url(user_id, user_profile.get("banner_url"))
    user_role = user_profile.get("role", "user")

    now = datetime.now(timezone.utc)
    new_access_token = jwt.encode(
        {
            "sub": str(user_id),
            "userId": str(user_id),
            "email": user_email,
            "aud": "authenticated",
            "role": "authenticated",
            "two_factor_verified": True,
            "verification_method": "refresh",
            "user_metadata": {
                "full_name": user_full_name,
                "username": user_username,
                "avatar": avatar_url,
                "banner": banner_url,
                "role": user_role,
            },
            "iat": now,
            "exp": now + timedelta(days=7),
        },
        settings.jwt_secret,
        algorithm="HS256",
    )
    new_refresh_token = _create_refresh_token(user_id, user_email)

    await register_user_session(
        user_id=user_id,
        email=user_email,
        session_token=new_access_token,
        req=req,
        telemetry=payload.telemetry,
        auth_method="refresh",
    )

    return {
        "success": True,
        "token": new_access_token,
        "access_token": new_access_token,
        "refresh_token": new_refresh_token,
        "token_type": "bearer",
        "expires_in": 604800,
        "user": {
            "id": user_id,
            "email": user_email,
            "username": user_username or user_email.split("@")[0],
            "full_name": user_full_name,
            "avatar": avatar_url,
            "banner": banner_url,
            "role": user_role,
        },
    }