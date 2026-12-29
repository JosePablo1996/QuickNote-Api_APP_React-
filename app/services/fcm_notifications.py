# app/services/fcm_notifications.py
from __future__ import annotations

import logging
import random
from typing import Any, Dict, Iterable, List, Optional

from firebase_admin import messaging

logger = logging.getLogger("fcm_notifications")

DAILY_GREETINGS = [
    ("¡Buenos días, {name}!", "Listo para organizar tus ideas y pendientes del día."),
    ("Hola {name}", "No olvides planificar tu próximo día antes de cerrar."),
    ("Arrancamos, {name}", "Revisa tus notas fijadas y mantén el enfoque."),
]

APP_TIPS = [
    ("Consejo QuickNote", "Usa etiquetas para agrupar notas de proyectos o campo."),
    ("Respaldo al día", "Revisa tu último backup para mantener tus notas seguras."),
]


def build_engagement_payload(
    category: str,
    user_name: str = "usuario",
    title: Optional[str] = None,
    body: Optional[str] = None,
    note_id: Optional[str] = None,
) -> Dict[str, str]:
    """Construye un payload `data`-only compatible con el filtro de fondo de QuickNote."""
    parts = (user_name or "usuario").strip().split()
    clean_name = parts[0] if parts else "usuario"

    if category == "greeting":
        tpl_title, tpl_body = random.choice(DAILY_GREETINGS)
        msg_type = "custom_alert"
    elif category == "tip":
        tpl_title, tpl_body = random.choice(APP_TIPS)
        msg_type = "custom_alert"
    elif category == "reminder":
        tpl_title = "Recordatorio de nota"
        tpl_body = "Tienes una nota pendiente por revisar."
        msg_type = "reminder"
    elif category == "sync_done":
        tpl_title = "Copia de seguridad lista"
        tpl_body = "Tus notas se sincronizaron correctamente."
        msg_type = "sync_done"
    else:
        tpl_title = "Aviso de QuickNote"
        tpl_body = "Hay una novedad en tu cuenta."
        msg_type = "custom_alert"

    payload: Dict[str, str] = {
        "type": msg_type,
        "title": (title or tpl_title).format(name=clean_name),
        "body": (body or tpl_body).format(name=clean_name),
    }
    if note_id:
        payload["note_id"] = str(note_id)
    return payload


def send_app_notification_to_devices(
    tokens: Iterable[str],
    data_payload: Dict[str, str],
    *,
    priority: str = "normal",
    ttl_seconds: int = 3600,
) -> Dict[str, Any]:
    """Envía notificaciones multicast `data`-only y reporta tokens inválidos."""
    token_list = list(dict.fromkeys(t.strip() for t in tokens if t and t.strip()))
    if not token_list:
        return {"sent": 0, "failed": 0, "invalid_tokens": []}

    message = messaging.MulticastMessage(
        tokens=token_list,
        data={str(k): str(v) for k, v in data_payload.items()},
        android=messaging.AndroidConfig(
            priority=priority,
            ttl=ttl_seconds,
        ),
    )
    response = messaging.send_each_for_multicast(message)

    invalid_tokens: List[str] = []
    for idx, send_resp in enumerate(response.responses):
        if not send_resp.success and send_resp.exception is not None:
            code = getattr(send_resp.exception, "code", "")
            if code in ("UNREGISTERED", "INVALID_ARGUMENT"):
                invalid_tokens.append(token_list[idx])

    return {
        "sent": response.success_count,
        "failed": response.failure_count,
        "invalid_tokens": invalid_tokens,
    }