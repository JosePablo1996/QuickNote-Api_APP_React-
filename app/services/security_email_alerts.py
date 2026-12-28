# backend/app/services/security_email_alerts.py
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from fastapi import Request

BRAND_FILES = {
    "google": "google.png",
    "infinix": "infinix.png",
    "lg": "lg.png",
    "motorola": "motorola.png",
    "nokia": "nokia.png",
    "poco": "poco.png",
    "samsung": "samsung.png",
    "xiaomi": "xiaomi.png",
}

AUTH_METHOD_LABELS = {
    "password": "Contraseña",
    "biometric": "Huella / Biometría",
    "2fa": "2FA (TOTP)",
    "otp": "Código OTP",
}

def extract_client_ip(request: Request) -> str:
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        return real_ip.strip()
    return request.client.host if request.client else "IP no disponible"

def resolve_brand_logo_url(brand: Optional[str], base_assets_url: str) -> Optional[str]:
    if not brand:
        return None
    key = brand.strip().lower()
    filename = BRAND_FILES.get(key)
    if not filename:
        return None
    return f"{base_assets_url.rstrip('/')}/brands/{filename}"

def build_login_alert_email(
    *,
    user_email: str,
    auth_method: str,
    client_type: str,
    browser_name: Optional[str],
    device_brand: str,
    device_model: str,
    os_name: str,
    os_version: str,
    ip_address: str,
    logo_url: Optional[str],
) -> tuple[str, str]:
    utc_now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    method_label = AUTH_METHOD_LABELS.get(auth_method, auth_method)
    origin_label = (
        f"Navegador ({browser_name or 'Web'})"
        if client_type == "browser"
        else "Aplicación móvil"
    )

    logo_html = (
        f'<img src="{logo_url}" alt="{device_brand}" '
        f'style="height:36px;border-radius:8px;object-fit:contain;" />'
        if logo_url
        else ""
    )

    subject = f"Alerta de seguridad QuickNote: nuevo inicio de sesión ({method_label})"
    html = f"""
    <div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;padding:24px;border:1px solid #e5e7eb;border-radius:12px;">
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:16px;">
        <h2 style="margin:0;color:#111827;">Nuevo inicio de sesión</h2>
        {logo_html}
      </div>
      <p style="color:#374151;">Se detectó un acceso a la cuenta <strong>{user_email}</strong>.</p>
      <table style="width:100%;border-collapse:collapse;font-size:14px;color:#1f2937;">
        <tr><td style="padding:8px 0;color:#6b7280;">Método</td><td style="padding:8px 0;"><strong>{method_label}</strong></td></tr>
        <tr><td style="padding:8px 0;color:#6b7280;">Origen</td><td style="padding:8px 0;">{origin_label}</td></tr>
        <tr><td style="padding:8px 0;color:#6b7280;">Marca / Modelo</td><td style="padding:8px 0;">{device_brand.upper()} · {device_model}</td></tr>
        <tr><td style="padding:8px 0;color:#6b7280;">Sistema operativo</td><td style="padding:8px 0;">{os_name} {os_version}</td></tr>
        <tr><td style="padding:8px 0;color:#6b7280;">Dirección IP</td><td style="padding:8px 0;">{ip_address}</td></tr>
        <tr><td style="padding:8px 0;color:#6b7280;">Fecha (UTC)</td><td style="padding:8px 0;">{utc_now}</td></tr>
      </table>
      <p style="margin-top:20px;font-size:12px;color:#6b7280;">
        Si no reconoces este acceso, cambia tu contraseña y cierra las sesiones activas de inmediato.
      </p>
    </div>
    """
    return subject, html