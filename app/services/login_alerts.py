# app/services/login_alerts.py
"""
Servicio de alertas por correo para inicios de sesión (Password, Biometría, 2FA y OTP).
Incluye telemetría de dispositivo (marca, modelo, S.O., origen móvil/web), IP real,
fecha UTC y logo de marca en el correo HTML.
"""

from datetime import datetime, timezone
import hashlib
from html import escape
import logging
import os
import re
from typing import Any, Optional

import httpx
from app.config import settings

logger = logging.getLogger(__name__)

_BRAND_EMAIL_STYLES: dict[str, tuple[str, str]] = {
    "windows": ("#0078D4", "#FFFFFF"),
    "microsoft": ("#0078D4", "#FFFFFF"),
    "apple": ("#111827", "#FFFFFF"),
    "macos": ("#111827", "#FFFFFF"),
    "ios": ("#111827", "#FFFFFF"),
    "linux": ("#334155", "#FFFFFF"),
    "android": ("#16A34A", "#FFFFFF"),
    "web": ("#475569", "#FFFFFF"),
}

_BRAND_LOGO_FILES: dict[str, str] = {
    "google": "google.png",
    "infinix": "infinix.png",
    "lg": "lg.png",
    "motorola": "motorola.png",
    "nokia": "nokia.png",
    "poco": "poco.png",
    "samsung": "samsung.png",
    "xiaomi": "xiaomi.png",
}

_KNOWN_BROWSERS = {
    "firefox": "Firefox",
    "brave": "Brave",
    "chrome": "Chrome",
    "edge": "Edge",
    "edg": "Edge",
    "opera": "Opera",
    "opr": "Opera",
    "safari": "Safari",
}


def _clean_optional(value: Optional[str]) -> str:
    cleaned = (value or "").strip()
    if not cleaned or cleaned.lower() in (
        "unknown",
        "null",
        "none",
        "other",
        "desconocido",
        "desconocida",
        "no especificada",
        "no especificado",
    ):
        return ""
    return cleaned


def _supabase_headers() -> dict[str, str]:
    return {
        "apikey": settings.supabase_service_role_key,
        "Authorization": f"Bearer {settings.supabase_service_role_key}",
        "Content-Type": "application/json",
    }


def _normalize_browser(browser: Optional[str], user_agent: str) -> str:
    clean = _clean_optional(browser)
    if clean.lower() in _KNOWN_BROWSERS:
        return _KNOWN_BROWSERS[clean.lower()]

    ua = (user_agent or "").lower()
    if "brave" in ua:
        return "Brave"
    if "edg" in ua or "edge" in ua:
        return "Edge"
    if "opr" in ua or "opera" in ua:
        return "Opera"
    if "firefox" in ua:
        return "Firefox"
    if "chrome" in ua and "safari" in ua:
        return "Chrome"
    if "safari" in ua and "chrome" not in ua:
        return "Safari"
    return clean or "Navegador web"


def _infer_os(os_name: Optional[str], user_agent: str) -> str:
    clean = _clean_optional(os_name)
    if clean:
        return re.sub(r"\bAndroid\s+Android\b", "Android", clean, flags=re.IGNORECASE).strip()

    ua = (user_agent or "").lower()
    if "android" in ua:
        return "Android"
    if "iphone" in ua or "ipad" in ua or "ios" in ua:
        return "iOS"
    if "windows" in ua or "win64" in ua or "win32" in ua:
        return "Windows"
    if "mac" in ua or "darwin" in ua:
        return "macOS"
    if "linux" in ua or "x11" in ua:
        return "Linux"
    return "Web"


def _normalize_brand_key(raw_brand: Optional[str]) -> str:
    value = _clean_optional(raw_brand).lower()
    if not value:
        return ""
    if "xiaomi" in value or "redmi" in value:
        return "xiaomi"
    if "poco" in value:
        return "poco"
    if "samsung" in value:
        return "samsung"
    if "motorola" in value or "moto" in value:
        return "motorola"
    if "infinix" in value:
        return "infinix"
    if "nokia" in value:
        return "nokia"
    if value == "lg" or value.startswith("lg "):
        return "lg"
    if "google" in value or "pixel" in value:
        return "google"
    return value


def _resolve_brand_logo_url(brand: Optional[str]) -> Optional[str]:
    key = _normalize_brand_key(brand)
    filename = _BRAND_LOGO_FILES.get(key)
    if not filename:
        return None

    base_url = (
        os.getenv("BRAND_LOGOS_BASE_URL", "").strip()
        or f"{settings.supabase_url.rstrip('/')}/storage/v1/object/public/brands"
    ).rstrip("/")
    return f"{base_url}/{filename}"


def _build_device_hash(
    brand: str,
    model: str,
    os_name: str,
    browser: str,
    client_type: str,
    user_agent: str,
) -> str:
    basis = "|".join([
        brand.lower(),
        model.lower(),
        os_name.lower(),
        browser.lower(),
        client_type.lower(),
        (user_agent or "").strip().lower(),
    ])
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()


def _format_auth_method(auth_method: str) -> str:
    labels = {
        "password": "Contraseña",
        "biometric": "Huella / Biometría",
        "otp": "Código OTP (Correo)",
        "2fa": "Autenticación en dos pasos (2FA)",
        "passkey": "Passkey",
    }
    return labels.get((auth_method or "").strip().lower(), auth_method or "Desconocido")


def _format_utc_timestamp(timestamp_utc: Optional[str], fallback_dt: datetime) -> str:
    if timestamp_utc:
        try:
            parsed = datetime.fromisoformat(timestamp_utc.replace("Z", "+00:00"))
            return parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        except Exception:
            pass
    return fallback_dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _build_pill_html(label: str) -> str:
    key = label.strip().lower()
    if key.startswith("android"):
        key = "android"
    elif key in ("macos", "mac os x", "ios"):
        key = "apple"
    bg, fg = _BRAND_EMAIL_STYLES.get(key, ("#E5E7EB", "#111827"))
    return (
        f'<span style="display:inline-block;background:{bg};color:{fg};'
        f'padding:2px 9px;border-radius:999px;font-size:12px;font-weight:700;">'
        f"{escape(label)}</span>"
    )


def _send_alert_email_sendgrid_sync(
    *,
    to_email: str,
    user_name: str,
    auth_method: str,
    client_type: str,
    device_brand: str,
    device_model: str,
    os_name: str,
    os_version: str,
    browser: str,
    ip_address: str,
    occurred_at: str,
    is_new_device: bool,
    logo_url: Optional[str],
) -> bool:
    api_key = (getattr(settings, "sendgrid_api_key", None) or os.getenv("SENDGRID_API_KEY", "")).strip()
    from_email = (
        getattr(settings, "sendgrid_from_email", None)
        or os.getenv("SENDGRID_FROM_EMAIL", "")
        or os.getenv("FROM_EMAIL", "")
    ).strip()
    from_name = (os.getenv("SENDGRID_FROM_NAME") or "QuickNote Seguridad").strip()

    if not api_key or not from_email:
        logger.warning("[LOGIN_ALERTS] SENDGRID_API_KEY o SENDGRID_FROM_EMAIL no configurados")
        return False

    method_label = _format_auth_method(auth_method)
    origin_label = (
        "Aplicación móvil"
        if client_type == "mobile_app"
        else f"Navegador web ({browser})"
    )
    os_display = f"{os_name} {os_version}".strip() if os_version else os_name
    os_display = re.sub(r"\bAndroid\s+Android\b", "Android", os_display, flags=re.IGNORECASE).strip()
    os_display = re.sub(r"\biOS\s+iOS\b", "iOS", os_display, flags=re.IGNORECASE).strip()

    brand_model_display = (
        f"{device_brand.upper()} · {device_model}"
        if device_brand and device_model
        else (device_brand.upper() or device_model or "No especificado")
    )
    status_text = (
        "Nuevo dispositivo / navegador detectado"
        if is_new_device
        else "Alerta activada para cada inicio de sesión"
    )

    logo_cell_html = (
        f'<td align="right" valign="middle" style="padding-left:12px;width:1%;white-space:nowrap;">'
        f'<div style="background:#FFFFFF;border-radius:8px;padding:4px 8px;display:inline-block;">'
        f'<img src="{escape(logo_url)}" alt="{escape(device_brand.upper())}" height="28" '
        f'style="display:block;height:28px;width:auto;max-width:96px;border:0;outline:none;text-decoration:none;" />'
        f'</div>'
        f'</td>'
        if logo_url
        else ""
    )

    html_body = f"""
    <div style="font-family: Arial, sans-serif; line-height: 1.6; color: #111827; max-width: 560px; margin: 0 auto;">
      <div style="background: linear-gradient(135deg, #2563EB, #7C3AED); padding: 18px 20px; border-radius: 12px 12px 0 0;">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="width:100%;border-collapse:collapse;">
          <tr>
            <td align="left" valign="middle">
              <h2 style="margin: 0; color: #FFFFFF; font-size: 20px; line-height: 1.25;">Alerta de seguridad — QuickNote</h2>
            </td>
            {logo_cell_html}
          </tr>
        </table>
      </div>
      <div style="border: 1px solid #E5E7EB; border-top: none; border-radius: 0 0 12px 12px; padding: 20px;">
        <p style="margin-top: 0; color: #374151;">
          Hola <strong>{escape(user_name)}</strong> ({escape(to_email)}), se registró un inicio de sesión en tu cuenta.
        </p>
        <div style="background: #F9FAFB; border: 1px solid #E5E7EB; border-radius: 10px; padding: 14px; margin: 16px 0;">
          <p style="margin: 0 0 10px;"><strong>Motivo:</strong> {status_text}</p>
          <table style="width: 100%; border-collapse: collapse; font-size: 14px; color: #1F2937;">
            <tr><td style="padding: 6px 0; color: #6B7280; width: 42%;">Método</td><td style="padding: 6px 0;"><strong>{escape(method_label)}</strong></td></tr>
            <tr><td style="padding: 6px 0; color: #6B7280;">Origen</td><td style="padding: 6px 0;">{escape(origin_label)}</td></tr>
            <tr><td style="padding: 6px 0; color: #6B7280;">Marca / Modelo</td><td style="padding: 6px 0;">{escape(brand_model_display)}</td></tr>
            <tr><td style="padding: 6px 0; color: #6B7280;">Sistema Operativo</td><td style="padding: 6px 0;">{_build_pill_html(os_display)}</td></tr>
            <tr><td style="padding: 6px 0; color: #6B7280;">Dirección IP</td><td style="padding: 6px 0;">{escape(ip_address)}</td></tr>
            <tr><td style="padding: 6px 0; color: #6B7280;">Fecha (UTC)</td><td style="padding: 6px 0;">{escape(occurred_at)}</td></tr>
          </table>
        </div>
        <p style="font-size: 13px; color: #4B5563; margin-bottom: 0;">
          Si fuiste tú, puedes ignorar este mensaje. Si no reconoces este acceso, cambia tu contraseña
          y cierra tus sesiones activas desde la sección <strong>Seguridad</strong> en QuickNote.
        </p>
      </div>
    </div>
    """

    payload = {
        "personalizations": [{"to": [{"email": to_email}]}],
        "from": {"email": from_email, "name": from_name},
        "subject": f"Alerta de seguridad: nuevo inicio de sesión ({method_label})",
        "content": [{"type": "text/html", "value": html_body}],
    }

    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(
                "https://api.sendgrid.com/v3/mail/send",
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                },
                json=payload,
            )
            if 200 <= resp.status_code < 300:
                logger.info(f"[LOGIN_ALERTS] Alerta enviada vía SendGrid a {to_email} ({auth_method})")
                return True
            logger.warning(f"[LOGIN_ALERTS] SendGrid {resp.status_code}: {resp.text}")
            return False
    except Exception as e:
        logger.warning(f"[LOGIN_ALERTS] Error enviando correo: {e}")
        return False


def record_login_and_maybe_alert_sync(
    *,
    user_id: str,
    user_email: str,
    user_name: str,
    auth_method: str = "password",
    ip_address: str = "unknown",
    user_agent: str = "",
    browser: Optional[str] = None,
    os_name: Optional[str] = None,
    client_type: Optional[str] = None,
    device_brand: Optional[str] = None,
    device_model: Optional[str] = None,
    os_version: Optional[str] = None,
    timestamp_utc: Optional[str] = None,
) -> dict[str, Any]:
    """
    Registra el inicio de sesión en `login_history` y envía alerta por correo
    para accesos con `password`, `biometric`, `otp` o `2fa`.
    """
    normalized_method = (auth_method or "password").strip().lower()
    resolved_os = _infer_os(os_name, user_agent)
    resolved_os_version = _clean_optional(os_version)
    resolved_browser = _normalize_browser(browser, user_agent)
    resolved_client_type = (
        (client_type or "").strip().lower()
        if (client_type or "").strip().lower() in ("mobile_app", "browser")
        else ("mobile_app" if resolved_os in ("Android", "iOS") else "browser")
    )
    resolved_brand = _normalize_brand_key(device_brand) or resolved_os.lower()
    resolved_model = _clean_optional(device_model) or (
        resolved_browser if resolved_client_type == "browser" else "Dispositivo móvil"
    )
    logo_url = _resolve_brand_logo_url(resolved_brand)
    device_hash = _build_device_hash(
        resolved_brand,
        resolved_model,
        resolved_os,
        resolved_browser,
        resolved_client_type,
        user_agent,
    )
    now = datetime.now(timezone.utc)
    occurred_at = _format_utc_timestamp(timestamp_utc, now)
    headers = _supabase_headers()

    email_alerts_enabled = True
    alert_on_every_login = os.getenv("LOGIN_ALERTS_EVERY_LOGIN", "true").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    is_new_device = True
    alert_sent = False

    try:
        with httpx.Client(timeout=10.0) as client:
            # 1. Leer preferencias del usuario en user_settings
            settings_resp = client.get(
                f"{settings.supabase_url}/rest/v1/user_settings",
                headers=headers,
                params={
                    "select": "email_alerts_enabled,alert_on_every_login",
                    "user_id": f"eq.{user_id}",
                    "limit": "1",
                },
            )
            if settings_resp.status_code == 200 and settings_resp.json():
                row = settings_resp.json()[0]
                email_alerts_enabled = bool(row.get("email_alerts_enabled", True))
                if row.get("alert_on_every_login") is not None:
                    alert_on_every_login = bool(row.get("alert_on_every_login"))

            # 2. Comprobar si este dispositivo/navegador ya existía en login_history
            seen_resp = client.get(
                f"{settings.supabase_url}/rest/v1/login_history",
                headers=headers,
                params={
                    "select": "id",
                    "user_id": f"eq.{user_id}",
                    "device_hash": f"eq.{device_hash}",
                    "limit": "1",
                },
            )
            if seen_resp.status_code == 200:
                is_new_device = not bool(seen_resp.json())

            # 3. Enviar correo para password, biometric, otp o 2fa
            should_alert = (
                normalized_method in ("password", "biometric", "otp", "2fa")
                and email_alerts_enabled
                and (is_new_device or alert_on_every_login)
                and bool(user_email)
            )
            if should_alert:
                alert_sent = _send_alert_email_sendgrid_sync(
                    to_email=user_email,
                    user_name=user_name or user_email.split("@")[0],
                    auth_method=normalized_method,
                    client_type=resolved_client_type,
                    device_brand=resolved_brand,
                    device_model=resolved_model,
                    os_name=resolved_os,
                    os_version=resolved_os_version,
                    browser=resolved_browser,
                    ip_address=ip_address,
                    occurred_at=occurred_at,
                    is_new_device=is_new_device,
                    logo_url=logo_url,
                )

            # 4. Guardar registro en login_history
            device_name = (
                f"{resolved_brand.upper()} {resolved_model}".strip()
                if resolved_client_type == "mobile_app"
                else f"{resolved_os} ({resolved_browser})"
            )
            history_row = {
                "user_id": user_id,
                "email": user_email.strip().lower(),
                "login_type": normalized_method,
                "ip_address": ip_address,
                "user_agent": user_agent,
                "device_name": device_name,
                "device_type": "Mobile" if resolved_client_type == "mobile_app" or resolved_os in ("Android", "iOS") else "Desktop",
                "device_brand": resolved_brand,
                "device_model": resolved_model,
                "device_fingerprint": f"{resolved_brand}|{resolved_model}|{resolved_client_type}",
                "device_hash": device_hash,
                "browser": resolved_browser,
                "os": resolved_os,
                "status": "success",
                "is_new_device": is_new_device,
                "alert_sent": alert_sent,
                "created_at": now.isoformat(),
            }
            client.post(
                f"{settings.supabase_url}/rest/v1/login_history",
                headers=headers,
                json=history_row,
            )
    except Exception as e:
        logger.error(f"[LOGIN_ALERTS] Error registrando login/alerta: {e}")

    return {
        "is_new_device": is_new_device,
        "alert_sent": alert_sent,
    }