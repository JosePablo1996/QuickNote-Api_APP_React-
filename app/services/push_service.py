# app/services/push_service.py
from datetime import datetime, timezone
import json
import logging
import os
from typing import Callable, Dict, List, Optional

import firebase_admin
from firebase_admin import credentials, messaging

logger = logging.getLogger(__name__)

_firebase_initialized = False


def init_firebase() -> bool:
    """Inicializa Firebase Admin SDK una sola vez."""
    global _firebase_initialized
    if _firebase_initialized or firebase_admin._apps:
        _firebase_initialized = True
        return True

    try:
        creds_json = os.getenv("FIREBASE_CREDENTIALS_JSON", "").strip()
        creds_path = os.getenv("FIREBASE_CREDENTIALS_PATH", "").strip()

        if creds_json:
            cred_dict = json.loads(creds_json)
            cred = credentials.Certificate(cred_dict)
            firebase_admin.initialize_app(cred)
            _firebase_initialized = True
            logger.info("Firebase Admin inicializado desde FIREBASE_CREDENTIALS_JSON")
            return True

        if creds_path and os.path.exists(creds_path):
            cred = credentials.Certificate(creds_path)
            firebase_admin.initialize_app(cred)
            _firebase_initialized = True
            logger.info(f"Firebase Admin inicializado desde archivo: {creds_path}")
            return True

        logger.warning(
            "Firebase no inicializado: falta FIREBASE_CREDENTIALS_JSON o FIREBASE_CREDENTIALS_PATH"
        )
        return False
    except Exception as e:
        logger.error(f"Error inicializando Firebase Admin: {e}")
        return False


def _is_unregistered_token_error(exc: Exception) -> bool:
    """Detecta si FCM reportó que el token ya no está registrado o es inválido."""
    if isinstance(exc, messaging.UnregisteredError):
        return True

    msg = str(exc).lower()
    markers = (
        "notregistered",
        "not registered",
        "unregistered",
        "registration-token-not-registered",
        "requested entity was not found",
    )
    return any(m in msg for m in markers)


def _normalize_timestamp(created_at: Optional[str]) -> str:
    """Garantiza un timestamp ISO-8601 en UTC como string para el payload FCM."""
    cleaned = (created_at or "").strip()
    if cleaned:
        return cleaned
    return datetime.now(timezone.utc).isoformat()


def send_login_approval_push(
    tokens: List[str],
    *,
    approval_id: str,
    user_email: str,
    device_name: str,
    location: str = "Ubicación aproximada",
    ip_address: str = "Desconocida",
    created_at: Optional[str] = None,
    on_invalid_token: Optional[Callable[[str], None]] = None,
) -> Dict[str, object]:
    """
    Envía una notificación push de aprobación de inicio de sesión (estilo Google Prompt)
    a todos los dispositivos de confianza del usuario.
    """
    if not tokens:
        return {"sent": 0, "failed": 0, "invalid_tokens": []}

    if not init_firebase():
        return {"sent": 0, "failed": len(tokens), "invalid_tokens": []}

    sent = 0
    failed = 0
    invalid_tokens: List[str] = []

    safe_location = (location or "Ubicación aproximada").strip()
    safe_ip = (ip_address or "Desconocida").strip()
    safe_created_at = _normalize_timestamp(created_at)

    for token in tokens:
        try:
            message = messaging.Message(
                token=token,
                notification=messaging.Notification(
                    title="Confirma si estás intentando acceder a tu cuenta",
                    body=f"{user_email} • Desde {device_name} ({safe_location})",
                ),
                data={
                    "type": "login_approval",
                    "approval_id": str(approval_id),
                    "user_email": str(user_email),
                    "device_name": str(device_name),
                    "location": safe_location,
                    "ip_address": safe_ip,
                    "created_at": safe_created_at,
                },
                android=messaging.AndroidConfig(
                    priority="high",
                    notification=messaging.AndroidNotification(
                        channel_id="security_alerts",
                        priority="max",
                        visibility="public",
                        icon="ic_launcher",
                        color="#2563EB",
                        default_sound=True,
                        default_vibrate_timings=True,
                    ),
                ),
            )
            messaging.send(message)
            sent += 1
        except Exception as e:
            failed += 1
            if _is_unregistered_token_error(e):
                invalid_tokens.append(token)
                logger.warning(
                    f"Token FCM inválido/dado de baja ({token[:12]}...): {e}"
                )
                if on_invalid_token is not None:
                    try:
                        on_invalid_token(token)
                    except Exception as cb_err:
                        logger.error(
                            f"Error ejecutando callback de limpieza de token: {cb_err}"
                        )
            else:
                logger.warning(f"Error enviando push FCM a token {token[:12]}...: {e}")

    return {"sent": sent, "failed": failed, "invalid_tokens": invalid_tokens}


def send_new_login_alert_push(
    tokens: List[str],
    *,
    user_email: str,
    device_name: str,
    location: str = "Ubicación aproximada",
    ip_address: str = "Desconocida",
    created_at: Optional[str] = None,
    on_invalid_token: Optional[Callable[[str], None]] = None,
) -> Dict[str, object]:
    """
    Envía una alerta informativa de nuevo acceso (estilo Google) cuando
    un dispositivo ya completó el inicio de sesión.
    """
    if not tokens:
        return {"sent": 0, "failed": 0, "invalid_tokens": []}

    if not init_firebase():
        return {"sent": 0, "failed": len(tokens), "invalid_tokens": []}

    sent = 0
    failed = 0
    invalid_tokens: List[str] = []

    safe_location = (location or "Ubicación aproximada").strip()
    safe_ip = (ip_address or "Desconocida").strip()
    safe_created_at = _normalize_timestamp(created_at)

    for token in tokens:
        try:
            message = messaging.Message(
                token=token,
                notification=messaging.Notification(
                    title=f"Nuevo acceso en {device_name}",
                    body=f"Se inició sesión en tu cuenta ({user_email}) • {safe_location}",
                ),
                data={
                    "type": "new_login_alert",
                    "user_email": str(user_email),
                    "device_name": str(device_name),
                    "location": safe_location,
                    "ip_address": safe_ip,
                    "created_at": safe_created_at,
                },
                android=messaging.AndroidConfig(
                    priority="high",
                    notification=messaging.AndroidNotification(
                        channel_id="security_alerts",
                        priority="high",
                        visibility="public",
                        icon="ic_launcher",
                        color="#2563EB",
                        default_sound=True,
                        default_vibrate_timings=True,
                    ),
                ),
            )
            messaging.send(message)
            sent += 1
        except Exception as e:
            failed += 1
            if _is_unregistered_token_error(e):
                invalid_tokens.append(token)
                logger.warning(
                    f"Token FCM inválido/dado de baja en alerta ({token[:12]}...): {e}"
                )
                if on_invalid_token is not None:
                    try:
                        on_invalid_token(token)
                    except Exception as cb_err:
                        logger.error(
                            f"Error ejecutando callback de limpieza de token: {cb_err}"
                        )
            else:
                logger.warning(
                    f"Error enviando alerta push FCM a token {token[:12]}...: {e}"
                )

    return {"sent": sent, "failed": failed, "invalid_tokens": invalid_tokens}