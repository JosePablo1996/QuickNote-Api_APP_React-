# app/services/login_alerts.py
"""
Servicio de alertas por correo para inicios de sesión (Password, Biometría, 2FA, Push 2FA y OTP).
Incluye telemetría de dispositivo (marca y modelo separados, S.O., origen móvil/web),
IP real, fecha UTC, badge/logo de marca con color y diseño panorámico alineado a QuickNote.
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

# Colores de fondo y texto para el badge/logo de marca en la cabecera
_BRAND_BADGE_STYLES: dict[str, tuple[str, str]] = {
    "poco": ("#FFD400", "#111827"),
    "xiaomi": ("#FF6900", "#FFFFFF"),
    "redmi": ("#FF6900", "#FFFFFF"),
    "samsung": ("#1428A0", "#FFFFFF"),
    "motorola": ("#0066CC", "#FFFFFF"),
    "infinix": ("#00C853", "#FFFFFF"),
    "nokia": ("#124191", "#FFFFFF"),
    "lg": ("#A50034", "#FFFFFF"),
    "google": ("#FFFFFF", "#1F2937"),
    "apple": ("#111827", "#FFFFFF"),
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

_WEB_PLACEHOLDERS = {
    "web",
    "navegador web",
    "browser",
    "generic",
    "mobile",
    "web (navegador web)",
    "quicknote app (web)",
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
        lower = clean.lower()
        if lower.startswith("android"):
            return "Android"
        if lower.startswith("ios"):
            return "iOS"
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
    if not value or value in _WEB_PLACEHOLDERS:
        return ""
    if "poco" in value:
        return "poco"
    if "redmi" in value:
        return "xiaomi"
    if "xiaomi" in value:
        return "xiaomi"
    if "samsung" in value or "galaxy" in value:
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
    if "apple" in value or "iphone" in value or "ipad" in value:
        return "apple"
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
    ua_basis = "" if client_type == "mobile_app" else (user_agent or "").strip().lower()
    basis = "|".join([
        brand.lower(),
        model.lower(),
        os_name.lower(),
        browser.lower(),
        client_type.lower(),
        ua_basis,
    ])
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()


def _format_auth_method(auth_method: str) -> str:
    labels = {
        "password": "Contraseña",
        "biometric": "Huella / Biometría",
        "otp": "Código OTP (Correo)",
        "2fa": "Autenticación en dos pasos (2FA)",
        "passkey": "Passkey",
        "push_2fa": "Aprobación Push 2FA",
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
        f'padding:3px 10px;border-radius:999px;font-size:12px;font-weight:700;">'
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
        f"Aplicación móvil ({os_name})"
        if client_type == "mobile_app"
        else f"Navegador web ({browser})"
    )
    os_display = f"{os_name} {os_version}".strip() if os_version else os_name
    os_display = re.sub(r"\bAndroid\s+Android\b", "Android", os_display, flags=re.IGNORECASE).strip()
    os_display = re.sub(r"\biOS\s+iOS\b", "iOS", os_display, flags=re.IGNORECASE).strip()

    brand_display = device_brand.upper() if device_brand else "No especificada"
    model_display = device_model if device_model else "No especificado"
    status_text = (
        "Nuevo dispositivo / navegador detectado"
        if is_new_device
        else "Alerta activada para cada inicio de sesión"
    )

    brand_bg, brand_fg = _BRAND_BADGE_STYLES.get(
        _normalize_brand_key(device_brand),
        ("#FFFFFF", "#111827"),
    )

    logo_cell_html = (
        f'<td align="right" valign="middle" style="padding-left:16px;width:1%;white-space:nowrap;">'
        f'<div style="background:{brand_bg};color:{brand_fg};border-radius:10px;padding:7px 14px;'
        f'display:inline-block;box-shadow:0 4px 12px rgba(0,0,0,0.18);">'
        f'<img src="{escape(logo_url)}" alt="{escape(brand_display)}" height="24" '
        f'style="display:block;height:24px;width:auto;max-width:110px;border:0;outline:none;'
        f'text-decoration:none;color:{brand_fg};font-weight:800;font-size:13px;letter-spacing:0.6px;" />'
        f'</div>'
        f'</td>'
        if logo_url
        else (
            f'<td align="right" valign="middle" style="padding-left:16px;width:1%;white-space:nowrap;">'
            f'<span style="background:{brand_bg};color:{brand_fg};border-radius:10px;padding:7px 14px;'
            f'display:inline-block;font-weight:800;font-size:13px;letter-spacing:0.6px;">'
            f'{escape(brand_display)}</span>'
            f'</td>'
        )
    )

    html_body = f"""
    <div style="background: linear-gradient(135deg, #3B82F6 0%, #8B5CF6 52%, #EC4899 100%); padding: 28px 16px; font-family: 'Segoe UI', Arial, sans-serif;">
      <div style="max-width: 780px; width: 100%; margin: 0 auto; background: rgba(255,255,255,0.18); border: 1px solid rgba(255,255,255,0.35); border-radius: 22px; overflow: hidden; box-shadow: 0 20px 45px rgba(15,23,42,0.28);">
        <div style="padding: 22px 30px; background: linear-gradient(135deg, rgba(37,99,235,0.9), rgba(124,58,237,0.9));">
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="width:100%;border-collapse:collapse;">
            <tr>
              <td align="left" valign="middle">
                <div style="display:inline-block;font-size:26px;font-weight:800;line-height:1.1;letter-spacing:-0.4px;">
                  <span style="color:#FDE047;">Quick</span><span style="color:#FFFFFF;">Note</span>
                </div>
                <div style="height:3px;width:72px;background:linear-gradient(90deg,#34D399,#38BDF8);border-radius:999px;margin:6px 0 8px;"></div>
                <div style="color:rgba(255,255,255,0.92);font-size:13.5px;font-weight:600;">
                  Alerta de seguridad — Inicio de sesión
                </div>
              </td>
              {logo_cell_html}
            </tr>
          </table>
        </div>

        <div style="background: #FFFFFF; padding: 24px 30px 22px; color: #111827;">
          <p style="margin: 0 0 16px; color: #374151; font-size: 14px; line-height: 1.55;">
            Hola <strong>{escape(user_name)}</strong>
            (<a href="mailto:{escape(to_email)}" style="color:#2563EB;text-decoration:none;">{escape(to_email)}</a>),
            se registró un inicio de sesión en tu cuenta.
          </p>

          <div style="background: #F8FAFC; border: 1px solid #E2E8F0; border-radius: 14px; padding: 16px 20px; margin: 12px 0 18px;">
            <div style="margin: 0 0 14px; padding-bottom: 10px; border-bottom: 1px solid #E2E8F0; font-size: 13px; color: #0F172A;">
              <strong>Motivo:</strong> {escape(status_text)}
            </div>
            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="width:100%;border-collapse:collapse;">
              <tr>
                <td width="50%" valign="top" style="padding: 6px 12px 10px 0;">
                  <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.5px;color:#64748B;margin-bottom:3px;">Método</div>
                  <div style="font-size:14px;font-weight:700;color:#0F172A;">{escape(method_label)}</div>
                </td>
                <td width="50%" valign="top" style="padding: 6px 0 10px 12px;border-left:1px solid #E2E8F0;">
                  <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.5px;color:#64748B;margin-bottom:3px;">Origen</div>
                  <div style="font-size:14px;font-weight:600;color:#1F2937;">{escape(origin_label)}</div>
                </td>
              </tr>
              <tr>
                <td width="50%" valign="top" style="padding: 10px 12px 10px 0;border-top:1px solid #E2E8F0;">
                  <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.5px;color:#64748B;margin-bottom:4px;">Marca</div>
                  <div>
                    <span style="display:inline-block;background:{brand_bg};color:{brand_fg};padding:2px 10px;border-radius:6px;font-size:12px;font-weight:800;letter-spacing:0.5px;">
                      {escape(brand_display)}
                    </span>
                  </div>
                </td>
                <td width="50%" valign="top" style="padding: 10px 0 10px 12px;border-top:1px solid #E2E8F0;border-left:1px solid #E2E8F0;">
                  <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.5px;color:#64748B;margin-bottom:3px;">Modelo</div>
                  <div style="font-size:14px;font-weight:700;color:#0F172A;">{escape(model_display)}</div>
                </td>
              </tr>
              <tr>
                <td width="50%" valign="top" style="padding: 10px 12px 10px 0;border-top:1px solid #E2E8F0;">
                  <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.5px;color:#64748B;margin-bottom:4px;">Sistema Operativo</div>
                  <div>{_build_pill_html(os_display)}</div>
                </td>
                <td width="50%" valign="top" style="padding: 10px 0 10px 12px;border-top:1px solid #E2E8F0;border-left:1px solid #E2E8F0;">
                  <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.5px;color:#64748B;margin-bottom:3px;">Dirección IP</div>
                  <div style="font-size:14px;font-weight:600;color:#1F2937;">{escape(ip_address)}</div>
                </td>
              </tr>
              <tr>
                <td colspan="2" valign="top" style="padding: 10px 0 4px;border-top:1px solid #E2E8F0;">
                  <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.5px;color:#64748B;margin-bottom:3px;">Fecha (UTC)</div>
                  <div style="font-size:13.5px;font-weight:600;color:#1F2937;">{escape(occurred_at)}</div>
                </td>
              </tr>
            </table>
          </div>

          <p style="font-size: 13px; color: #475569; margin: 0 0 16px; line-height: 1.55;">
            Si fuiste tú, puedes ignorar este mensaje. Si no reconoces este acceso, cambia tu contraseña
            y cierra tus sesiones activas desde la sección <strong>Seguridad</strong> en QuickNote.
          </p>

          <div style="text-align: center; padding-top: 12px; border-top: 1px solid #E2E8F0; font-size: 11px; color: #94A3B8;">
            QuickNote · Desarrollado con ❤️ por José Pablo Miranda Quintanilla
          </div>
        </div>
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
    para accesos con `password`, `biometric`, `otp`, `2fa` o `push_2fa`.
    """
    normalized_method = (auth_method or "password").strip().lower()
    raw_client_type = (client_type or "").strip().lower()
    resolved_os = _infer_os(os_name, user_agent)
    resolved_os_version = _clean_optional(os_version)

    if raw_client_type in ("mobile_app", "mobile", "android", "ios"):
        resolved_client_type = "mobile_app"
    elif raw_client_type in ("browser", "web"):
        resolved_client_type = "browser"
    elif resolved_os in ("Android", "iOS"):
        resolved_client_type = "mobile_app"
    else:
        resolved_client_type = "browser"

    # Si el SO es móvil, nunca dejar el origen como browser/Web.
    if resolved_os in ("Android", "iOS"):
        resolved_client_type = "mobile_app"

    resolved_browser = _normalize_browser(browser, user_agent)
    if resolved_client_type == "mobile_app":
        if resolved_browser.lower() in _WEB_PLACEHOLDERS or "web" in resolved_browser.lower():
            resolved_browser = (
                f"QuickNote App ({resolved_os})"
                if resolved_os not in ("Unknown", "Web")
                else "QuickNote App"
            )

    resolved_brand = _normalize_brand_key(device_brand)
    if not resolved_brand:
        resolved_brand = (
            resolved_os.lower()
            if resolved_os not in ("Unknown", "Web")
            else ("android" if resolved_client_type == "mobile_app" else "web")
        )

    raw_model = _clean_optional(device_model)
    if resolved_client_type == "mobile_app" and (
        raw_model.lower() in _WEB_PLACEHOLDERS or "quicknote app" in raw_model.lower()
    ):
        raw_model = ""

    resolved_model = raw_model or (
        resolved_browser if resolved_client_type == "browser" else f"QuickNote {resolved_os}"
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

            should_alert = (
                normalized_method in ("password", "biometric", "otp", "2fa", "push_2fa")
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

            if resolved_client_type == "mobile_app":
                brand_upper = resolved_brand.upper()
                model_lower = resolved_model.lower()
                if model_lower.startswith(resolved_brand.lower()) or (
                    resolved_brand == "xiaomi" and "redmi" in model_lower
                ):
                    device_name = resolved_model
                else:
                    device_name = f"{brand_upper} {resolved_model}".strip()
            else:
                device_name = f"{resolved_os} ({resolved_browser})"

            history_row = {
                "user_id": user_id,
                "email": user_email.strip().lower(),
                "login_type": normalized_method,
                "ip_address": ip_address,
                "user_agent": user_agent,
                "device_name": device_name,
                "device_type": (
                    "Mobile"
                    if resolved_client_type == "mobile_app" or resolved_os in ("Android", "iOS")
                    else "Desktop"
                ),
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