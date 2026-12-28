# app/services/email_service.py
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from html import escape
import logging
import re
import smtplib
from typing import Dict, Optional

import httpx

from app.config import settings

logger = logging.getLogger(__name__)


class EmailService:
    """
    Servicio de envio de emails.
    MEJORADO: Mejores practicas anti-SPAM, contenido mas atractivo.
    """

    def __init__(self):
        self.sendgrid_api_key = (settings.sendgrid_api_key or "").strip()
        self.sendgrid_from_email = (settings.sendgrid_from_email or "").strip()
        self.sendgrid_from_name = (settings.sendgrid_from_name or "QuickNote").strip()

        self.smtp_host = (settings.smtp_host or "").strip()
        self.smtp_port = settings.smtp_port
        self.smtp_user = (settings.smtp_user or "").strip()
        self.smtp_password = (settings.smtp_password or "").strip()
        self.smtp_from = (settings.smtp_from or "").strip()
        self.smtp_from_name = (settings.smtp_from_name or "QuickNote").strip()

        self.use_sendgrid = bool(self.sendgrid_api_key)
        self.use_smtp = bool(self.smtp_user and self.smtp_password)

        logger.info("=" * 50)
        logger.info("EmailService inicializado")
        logger.info(f"   SendGrid: {'SI' if self.use_sendgrid else 'NO'}")
        logger.info(f"   SMTP: {'SI' if self.use_smtp else 'NO'}")
        logger.info(f"   From Email: {self.sendgrid_from_email if self.use_sendgrid else self.smtp_from}")
        logger.info("=" * 50)

    async def send_email(
        self,
        to_email: str,
        subject: str,
        html_content: str,
        text_content: Optional[str] = None,
    ) -> bool:
        """Envia un email usando SendGrid o SMTP (fallback)."""
        if text_content is None:
            text_content = self._html_to_text(html_content)

        if self.use_sendgrid:
            success = await self._send_via_sendgrid(
                to_email, subject, html_content, text_content
            )
            if success:
                logger.info(f"Email enviado a {to_email} via SendGrid")
                return True
            logger.warning("Fallo envio via SendGrid, intentando SMTP...")

        if self.use_smtp:
            success = await self._send_via_smtp(
                to_email, subject, html_content, text_content
            )
            if success:
                logger.info(f"Email enviado a {to_email} via SMTP")
                return True
            logger.warning("Fallo envio via SMTP")

        logger.warning(f"No se pudo enviar email a {to_email}. Mostrando en logs:")
        logger.info(f"[DEV] To: {to_email}")
        logger.info(f"[DEV] Subject: {subject}")
        logger.info(f"[DEV] Content: {text_content[:200]}...")

        return False

    async def _send_via_sendgrid(
        self,
        to_email: str,
        subject: str,
        html_content: str,
        text_content: str,
    ) -> bool:
        """Envia email usando SendGrid API."""
        try:
            api_key = (self.sendgrid_api_key or "").strip()
            from_email = (self.sendgrid_from_email or "").strip()
            from_name = (self.sendgrid_from_name or "QuickNote").strip()

            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.post(
                    "https://api.sendgrid.com/v3/mail/send",
                    headers={
                        "Authorization": f"Bearer {api_key}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "personalizations": [{"to": [{"email": to_email.strip()}]}],
                        "from": {"email": from_email, "name": from_name},
                        "subject": subject,
                        "content": [
                            {"type": "text/plain", "value": text_content},
                            {"type": "text/html", "value": html_content},
                        ],
                        "reply_to": {
                            "email": from_email,
                            "name": "Soporte QuickNote",
                        },
                    },
                )
                if response.status_code == 202:
                    return True
                else:
                    logger.error(
                        f"SendGrid error: {response.status_code} - {response.text}"
                    )
                    return False
        except Exception as e:
            logger.error(f"Error en SendGrid: {e}")
            return False

    async def _send_via_smtp(
        self,
        to_email: str,
        subject: str,
        html_content: str,
        text_content: str,
    ) -> bool:
        """Envia email usando SMTP."""
        try:
            msg = MIMEMultipart("alternative")
            msg["From"] = f"{self.smtp_from_name} <{self.smtp_from}>"
            msg["To"] = to_email.strip()
            msg["Subject"] = subject
            msg["Reply-To"] = self.smtp_from

            msg.attach(MIMEText(text_content, "plain", "utf-8"))
            msg.attach(MIMEText(html_content, "html", "utf-8"))

            if self.smtp_port == 465:
                server = smtplib.SMTP_SSL(self.smtp_host, self.smtp_port, timeout=30)
            else:
                server = smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=30)
                server.starttls()

            server.login(self.smtp_user, self.smtp_password)
            server.send_message(msg)
            server.quit()

            return True
        except Exception as e:
            logger.error(f"Error en SMTP: {e}")
            return False

    def _html_to_text(self, html: str) -> str:
        """Convierte HTML a texto plano simple."""
        text = re.sub(r"<style[^>]*>.*?</style>", "", html, flags=re.DOTALL)
        text = re.sub(r"<[^>]+>", " ", text)
        text = re.sub(r"\s+", " ", text)
        return text.strip()

    # ============================================
    # EMAILS DE AUTENTICACION (PANORAMICO QUICKNOTE)
    # ============================================

    async def send_otp_email(
        self,
        email: str,
        code: str,
        user_name: Optional[str] = None,
    ) -> bool:
        """Envia codigo OTP para autenticacion de login con diseno panoramico QuickNote."""
        clean_email = email.strip()
        display_name = (user_name or "").strip() or clean_email.split("@")[0]
        subject = f"Tu codigo de verificacion QuickNote: {code}"

        html_content = f"""
<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>C&oacute;digo de verificaci&oacute;n QuickNote</title>
</head>
<body style="margin:0;padding:0;background:#F1F5F9;">
  <div style="background: linear-gradient(135deg, #3B82F6 0%, #8B5CF6 52%, #EC4899 100%); padding: 28px 16px; font-family: 'Segoe UI', Arial, sans-serif;">
    <div style="max-width: 780px; width: 100%; margin: 0 auto; background: rgba(255,255,255,0.18); border: 1px solid rgba(255,255,255,0.35); border-radius: 22px; overflow: hidden; box-shadow: 0 20px 45px rgba(15,23,42,0.28);">
      <!-- Encabezado panoramico estilo QuickNote -->
      <div style="padding: 22px 30px; background: linear-gradient(135deg, rgba(37,99,235,0.9), rgba(124,58,237,0.9));">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="width:100%;border-collapse:collapse;">
          <tr>
            <td align="left" valign="middle">
              <div style="display:inline-block;font-size:26px;font-weight:800;line-height:1.1;letter-spacing:-0.4px;">
                <span style="color:#FDE047;">Quick</span><span style="color:#FFFFFF;">Note</span>
              </div>
              <div style="height:3px;width:72px;background:linear-gradient(90deg,#34D399,#38BDF8);border-radius:999px;margin:6px 0 8px;"></div>
              <div style="color:rgba(255,255,255,0.92);font-size:13.5px;font-weight:600;">
                C&oacute;digo de verificaci&oacute;n &mdash; Inicio de sesi&oacute;n OTP
              </div>
            </td>
            <td align="right" valign="middle" style="padding-left:16px;width:1%;white-space:nowrap;">
              <span style="background:linear-gradient(90deg,#34D399,#38BDF8);color:#0F172A;border-radius:10px;padding:7px 14px;display:inline-block;font-weight:800;font-size:12px;letter-spacing:0.6px;box-shadow:0 4px 12px rgba(0,0,0,0.18);">
                OTP
              </span>
            </td>
          </tr>
        </table>
      </div>

      <!-- Cuerpo principal apaisado -->
      <div style="background: #FFFFFF; padding: 26px 30px 22px; color: #111827;">
        <p style="margin: 0 0 18px; color: #374151; font-size: 14.5px; line-height: 1.55;">
          Hola <strong>{escape(display_name)}</strong>
          (<a href="mailto:{escape(clean_email)}" style="color:#2563EB;text-decoration:none;">{escape(clean_email)}</a>),
          usa el siguiente c&oacute;digo para completar tu inicio de sesi&oacute;n en QuickNote.
        </p>

        <div style="background: #F8FAFC; border: 1px solid #E2E8F0; border-radius: 16px; padding: 22px 24px; margin: 12px 0 18px;">
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="width:100%;border-collapse:collapse;">
            <tr>
              <td align="center" valign="middle" style="padding: 8px 0;">
                <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.8px;color:#64748B;margin-bottom:10px;">
                  Tu c&oacute;digo de un solo uso
                </div>
                <div style="display:inline-block;background:#FFFFFF;border:2px dashed #6366F1;border-radius:14px;padding:16px 32px;font-size:40px;font-weight:800;color:#4F46E5;letter-spacing:12px;font-family:monospace;">
                  {escape(code)}
                </div>
                <div style="font-size:13px;color:#64748B;margin-top:12px;">
                  Este c&oacute;digo expira en <strong>10 minutos</strong>.
                </div>
              </td>
            </tr>
          </table>
        </div>

        <div style="background: #FFFBEB; border: 1px solid #FDE68A; border-radius: 12px; padding: 12px 16px; font-size: 13px; color: #92400E; margin-bottom: 18px;">
          Si no solicitaste este c&oacute;digo, ignora este mensaje. Tu cuenta permanece segura.
        </div>

        <div style="text-align: center; padding-top: 12px; border-top: 1px solid #E2E8F0; font-size: 11px; color: #94A3B8;">
          QuickNote &middot; Desarrollado con &#10084;&#65039; por Jos&eacute; Pablo Miranda Quintanilla
        </div>
      </div>
    </div>
  </div>
</body>
</html>
"""

        text_content = f"""
QuickNote - Codigo de verificacion: {code}

Hola {display_name} ({clean_email}),

Usa el siguiente codigo para completar tu inicio de sesion:

{code}

Este codigo expira en 10 minutos.

Si no solicitaste este codigo, ignora este mensaje. Tu cuenta permanece segura.

---
QuickNote - Tu espacio de notas seguro
"""

        return await self.send_email(clean_email, subject, html_content, text_content)

    async def send_password_reset_otp(self, email: str, code: str) -> bool:
        """Envia codigo OTP para recuperacion de contrasena."""
        subject = "Recuperacion de contrasena - QuickNote"

        username = email.split("@")[0]

        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Recuperacion de contrasena - QuickNote</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background: #f4f4f4; padding: 20px; margin: 0; }}
        .container {{ max-width: 560px; margin: 0 auto; background: white; border-radius: 24px; overflow: hidden; box-shadow: 0 20px 35px -10px rgba(0,0,0,0.1); }}
        .header {{ background: linear-gradient(135deg, #F59E0B 0%, #DC2626 100%); padding: 32px 24px; text-align: center; }}
        .header h1 {{ color: white; margin: 0; font-size: 28px; font-weight: 700; }}
        .header p {{ color: rgba(255,255,255,0.85); margin: 8px 0 0; font-size: 14px; }}
        .content {{ padding: 32px 28px; text-align: center; }}
        .greeting {{ font-size: 18px; color: #333; margin-bottom: 16px; }}
        .code-box {{ background: #f8f9fa; border: 2px dashed #F59E0B; border-radius: 16px; padding: 24px; margin: 24px 0; }}
        .code {{ font-size: 48px; font-weight: bold; color: #F59E0B; letter-spacing: 12px; font-family: monospace; }}
        .expiry {{ font-size: 13px; color: #888; margin-top: 16px; }}
        .warning {{ background: #fff8e1; border-radius: 12px; padding: 14px; margin-top: 24px; font-size: 13px; color: #856404; }}
        .footer {{ background: #f8f9fa; padding: 20px; text-align: center; color: #999; font-size: 12px; border-top: 1px solid #eee; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>QuickNote</h1>
            <p>Recuperacion de contrasena</p>
        </div>
        <div class="content">
            <div class="greeting">
                Hola <strong>{username}</strong>,
            </div>
            <p>Hemos recibido una solicitud para restablecer tu contrasena.</p>
            <div class="code-box">
                <span class="code">{code}</span>
            </div>
            <div class="expiry">
                Este codigo expira en <strong>10 minutos</strong>
            </div>
            <div class="warning">
                Si no solicitaste este cambio, ignora este mensaje.
                Tu contrasena permanecera segura.
            </div>
        </div>
        <div class="footer">
            <p>QuickNote - Tu espacio de notas seguro</p>
            <p>Este es un correo automatico, por favor no responder.</p>
        </div>
    </div>
</body>
</html>
"""

        text_content = f"""
QuickNote - Recuperacion de contrasena

Hola {username},

Hemos recibido una solicitud para restablecer tu contrasena.

Tu codigo de verificacion es: {code}

Este codigo expira en 10 minutos.

Si no solicitaste este cambio, ignora este mensaje.

---
QuickNote - Tu espacio de notas seguro
"""

        return await self.send_email(email, subject, html_content, text_content)

    # ============================================
    # EMAILS DE SEGURIDAD (MEJORADOS)
    # ============================================

    async def send_password_change_confirmation(
        self, email: str, name: str, ip_address: str = None
    ) -> bool:
        """Envia confirmacion de cambio de contrasena."""
        subject = "Tu contrasena ha sido actualizada - QuickNote"

        current_time = datetime.now().strftime("%d/%m/%Y %H:%M:%S")

        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Contrasena actualizada - QuickNote</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background: #f4f4f4; padding: 20px; margin: 0; }}
        .container {{ max-width: 560px; margin: 0 auto; background: white; border-radius: 24px; overflow: hidden; box-shadow: 0 20px 35px -10px rgba(0,0,0,0.1); }}
        .header {{ background: linear-gradient(135deg, #10B981 0%, #059669 100%); padding: 32px 24px; text-align: center; }}
        .header h1 {{ color: white; margin: 0; font-size: 28px; font-weight: 700; }}
        .header p {{ color: rgba(255,255,255,0.85); margin: 8px 0 0; font-size: 14px; }}
        .content {{ padding: 32px 28px; }}
        .greeting {{ font-size: 18px; color: #333; margin-bottom: 16px; }}
        .info-box {{ background: #f0fdf4; border-left: 4px solid #10B981; padding: 16px; margin: 20px 0; border-radius: 12px; }}
        .info-item {{ margin-bottom: 8px; font-size: 14px; }}
        .warning-box {{ background: #fef2f2; border-left: 4px solid #EF4444; padding: 16px; margin: 20px 0; border-radius: 12px; }}
        .footer {{ background: #f8f9fa; padding: 20px; text-align: center; color: #999; font-size: 12px; border-top: 1px solid #eee; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>QuickNote</h1>
            <p>Confirmacion de cambio de contrasena</p>
        </div>
        <div class="content">
            <div class="greeting">
                Hola <strong>{name}</strong>!
            </div>
            <p>Tu contrasena ha sido <strong>actualizada exitosamente</strong>.</p>

            <div class="info-box">
                <strong>Detalles del cambio:</strong><br>
                <div class="info-item">Fecha: {current_time}</div>
                <div class="info-item">IP: {ip_address or 'No registrada'}</div>
            </div>

            <div class="warning-box">
                <strong>No realizaste este cambio?</strong><br>
                Si no fuiste tu quien cambio la contrasena, contacta inmediatamente a nuestro soporte.
            </div>

            <p>Por seguridad, todas tus sesiones activas han sido cerradas.</p>
        </div>
        <div class="footer">
            <p>QuickNote - Tu espacio de notas seguro</p>
            <p>Necesitas ayuda? Contacta a soporte@quicknote.com</p>
        </div>
    </div>
</body>
</html>
"""

        text_content = f"""
QuickNote - Confirmacion de cambio de contrasena

Hola {name},

Tu contrasena ha sido actualizada exitosamente.

Detalles del cambio:
- Fecha: {current_time}
- IP: {ip_address or 'No registrada'}

No realizaste este cambio?
Si no fuiste tu, contacta inmediatamente a nuestro soporte.

Por seguridad, todas tus sesiones activas han sido cerradas.

---
QuickNote - Tu espacio de notas seguro
"""

        return await self.send_email(email, subject, html_content, text_content)

    async def send_password_expiry_warning(
        self, email: str, name: str, days_remaining: int
    ) -> bool:
        """Envia advertencia de expiracion de contrasena."""
        subject = f"Tu contrasena expirara en {days_remaining} dias - QuickNote"

        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Advertencia de expiracion - QuickNote</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background: #f4f4f4; padding: 20px; margin: 0; }}
        .container {{ max-width: 560px; margin: 0 auto; background: white; border-radius: 24px; overflow: hidden; box-shadow: 0 20px 35px -10px rgba(0,0,0,0.1); }}
        .header {{ background: linear-gradient(135deg, #F59E0B 0%, #DC2626 100%); padding: 32px 24px; text-align: center; }}
        .header h1 {{ color: white; margin: 0; font-size: 28px; font-weight: 700; }}
        .header p {{ color: rgba(255,255,255,0.85); margin: 8px 0 0; font-size: 14px; }}
        .content {{ padding: 32px 28px; text-align: center; }}
        .greeting {{ font-size: 18px; color: #333; margin-bottom: 16px; }}
        .days {{ font-size: 52px; font-weight: bold; color: #DC2626; text-align: center; margin: 20px 0; }}
        .button {{ display: inline-block; background: #3B82F6; color: white; padding: 12px 28px; border-radius: 30px; text-decoration: none; font-weight: 600; margin: 16px 0; }}
        .footer {{ background: #f8f9fa; padding: 20px; text-align: center; color: #999; font-size: 12px; border-top: 1px solid #eee; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>QuickNote</h1>
            <p>Advertencia de expiracion</p>
        </div>
        <div class="content">
            <div class="greeting">
                Hola <strong>{name}</strong>,
            </div>
            <p>Tu contrasena expirara en:</p>

            <div class="days">
                {days_remaining} dia{'' if days_remaining == 1 else 's'}
            </div>

            <p>Te recomendamos cambiar tu contrasena lo antes posible para mantener la seguridad de tu cuenta.</p>
        </div>
        <div class="footer">
            <p>QuickNote - Tu espacio de notas seguro</p>
        </div>
    </div>
</body>
</html>
"""

        text_content = f"""
QuickNote - Advertencia de expiracion de contrasena

Hola {name},

Tu contrasena expirara en {days_remaining} dia{'' if days_remaining == 1 else 's'}.

Te recomendamos cambiar tu contrasena lo antes posible para mantener la seguridad de tu cuenta.

Para cambiar tu contrasena, ve a Configuracion > Seguridad en la aplicacion.

---
QuickNote - Tu espacio de notas seguro
"""

        return await self.send_email(email, subject, html_content, text_content)

    async def send_security_alert(
        self, email: str, name: str, alert_type: str, details: Dict
    ) -> bool:
        """Envia alerta de seguridad."""
        alert_titles = {
            "new_device": "Nuevo dispositivo detectado",
            "multiple_failures": "Multiples intentos fallidos de inicio de sesion",
            "password_changed": "Cambio de contrasena detectado",
            "suspicious_activity": "Actividad sospechosa detectada",
        }

        title = alert_titles.get(alert_type, "Alerta de seguridad")
        subject = "Alerta de seguridad - QuickNote"

        details_text = ""
        for key, value in details.items():
            details_text += f"<div class='info-item'>&bull; {key}: {value}</div>"

        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Alerta de seguridad - QuickNote</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background: #f4f4f4; padding: 20px; margin: 0; }}
        .container {{ max-width: 560px; margin: 0 auto; background: white; border-radius: 24px; overflow: hidden; box-shadow: 0 20px 35px -10px rgba(0,0,0,0.1); }}
        .header {{ background: linear-gradient(135deg, #EF4444 0%, #DC2626 100%); padding: 32px 24px; text-align: center; }}
        .header h1 {{ color: white; margin: 0; font-size: 28px; font-weight: 700; }}
        .header p {{ color: rgba(255,255,255,0.85); margin: 8px 0 0; font-size: 14px; }}
        .content {{ padding: 32px 28px; }}
        .greeting {{ font-size: 18px; color: #333; margin-bottom: 16px; }}
        .alert-box {{ background: #fef2f2; border-left: 4px solid #EF4444; padding: 16px; margin: 20px 0; border-radius: 12px; }}
        .info-item {{ margin-bottom: 8px; font-size: 14px; }}
        .warning-box {{ background: #fff8e1; padding: 16px; margin: 20px 0; border-radius: 12px; }}
        .footer {{ background: #f8f9fa; padding: 20px; text-align: center; color: #999; font-size: 12px; border-top: 1px solid #eee; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>QuickNote</h1>
            <p>Alerta de seguridad</p>
        </div>
        <div class="content">
            <div class="greeting">
                Hola <strong>{name}</strong>,
            </div>
            <p>Hemos detectado la siguiente actividad en tu cuenta:</p>

            <div class="alert-box">
                <strong>{title}</strong><br>
                {details_text}
                <div class="info-item">Fecha: {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}</div>
            </div>

            <div class="warning-box">
                <strong>No reconoces esta actividad?</strong><br>
                Si no fuiste tu, te recomendamos cambiar tu contrasena inmediatamente.
            </div>
        </div>
        <div class="footer">
            <p>QuickNote - Tu espacio de notas seguro</p>
            <p>Necesitas ayuda? Contacta a soporte@quicknote.com</p>
        </div>
    </div>
</body>
</html>
"""

        text_content = f"""
QuickNote - Alerta de seguridad

Hola {name},

Hemos detectado la siguiente actividad en tu cuenta:

{title}

Detalles:
{self._format_details_text(details)}
Fecha: {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}

No reconoces esta actividad?
Si no fuiste tu, te recomendamos cambiar tu contrasena inmediatamente.

---
QuickNote - Tu espacio de notas seguro
"""

        return await self.send_email(email, subject, html_content, text_content)

    def _format_details_text(self, details: Dict) -> str:
        """Formatea detalles para texto plano."""
        lines = []
        for key, value in details.items():
            lines.append(f"- {key}: {value}")
        return "\n".join(lines)


# Funcion de conveniencia para mantener compatibilidad
async def send_otp_email(
    email: str, code: str, user_name: Optional[str] = None
) -> bool:
    """Funcion legacy para enviar OTP (mantiene compatibilidad)."""
    service = EmailService()
    return await service.send_otp_email(email, code, user_name=user_name)


# Instancia global
email_service = EmailService()