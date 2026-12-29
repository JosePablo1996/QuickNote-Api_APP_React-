# app/jobs/daily_engagement_push.py
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

import firebase_admin
from firebase_admin import credentials
import httpx

from app.services.fcm_notifications import (
    build_engagement_payload,
    send_app_notification_to_devices,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
)
logger = logging.getLogger("daily_engagement_push")


def _ensure_firebase_initialized() -> None:
    """Inicializa Firebase Admin si el job corre fuera del proceso de FastAPI."""
    if firebase_admin._apps:
        return

    raw_json = os.getenv("FIREBASE_CREDENTIALS_JSON", "").strip()
    cred_path = os.getenv("FIREBASE_CREDENTIALS_PATH", "").strip()

    if raw_json:
        cred = credentials.Certificate(json.loads(raw_json))
        firebase_admin.initialize_app(cred)
        logger.info("Firebase Admin inicializado desde FIREBASE_CREDENTIALS_JSON.")
        return

    if cred_path:
        cred = credentials.Certificate(cred_path)
        firebase_admin.initialize_app(cred)
        logger.info("Firebase Admin inicializado desde FIREBASE_CREDENTIALS_PATH.")
        return

    firebase_admin.initialize_app()
    logger.info("Firebase Admin inicializado con credenciales por defecto.")


def _supabase_headers() -> Dict[str, str]:
    service_key = os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip()
    if not service_key:
        raise RuntimeError("Falta SUPABASE_SERVICE_ROLE_KEY en el entorno.")
    return {
        "apikey": service_key,
        "Authorization": f"Bearer {service_key}",
        "Content-Type": "application/json",
    }


def _supabase_url() -> str:
    url = os.getenv("SUPABASE_URL", "").strip().rstrip("/")
    if not url:
        raise RuntimeError("Falta SUPABASE_URL en el entorno.")
    return url


async def _raise_with_detail(resp: httpx.Response, context: str) -> None:
    if resp.status_code >= 400:
        logger.error("Supabase %s error %s: %s", context, resp.status_code, resp.text)
    resp.raise_for_status()


async def fetch_eligible_users(cutoff: datetime) -> List[Dict[str, Any]]:
    """
    Parte de `user_devices` (tokens no nulos), excluye usuarios en cooldown
    en `engagement_push_state` y busca nombre opcional en `profiles`.
    """
    base_url = _supabase_url()
    headers = _supabase_headers()
    cutoff_iso = cutoff.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    async with httpx.AsyncClient(timeout=20.0) as client:
        # 1) Dispositivos con token FCM registrado
        devices_resp = await client.get(
            f"{base_url}/rest/v1/user_devices",
            headers=headers,
            params={
                "select": "user_id,fcm_token",
                "fcm_token": "not.is.null",
            },
        )
        await _raise_with_detail(devices_resp, "GET user_devices")
        devices = devices_resp.json()

        if not devices:
            return []

        tokens_by_user: Dict[str, List[str]] = {}
        for row in devices:
            uid = str(row.get("user_id", "")).strip()
            token = str(row.get("fcm_token", "")).strip()
            if uid and token:
                tokens_by_user.setdefault(uid, [])
                if token not in tokens_by_user[uid]:
                    tokens_by_user[uid].append(token)

        user_ids = list(tokens_by_user.keys())
        if not user_ids:
            return []

        in_filter = ",".join(user_ids)

        # 2) Usuarios que ya recibieron push dentro de la ventana de cooldown
        blocked_users: set[str] = set()
        state_resp = await client.get(
            f"{base_url}/rest/v1/engagement_push_state",
            headers=headers,
            params={
                "select": "user_id,last_engagement_push_at",
                "user_id": f"in.({in_filter})",
                "last_engagement_push_at": f"gte.{cutoff_iso}",
            },
        )
        if state_resp.status_code < 400:
            for row in state_resp.json():
                uid = str(row.get("user_id", "")).strip()
                if uid:
                    blocked_users.add(uid)
        else:
            logger.warning(
                "engagement_push_state no disponible (%s); sin cooldown.",
                state_resp.status_code,
            )

        # 3) Nombre opcional desde `profiles`
        names_by_user: Dict[str, str] = {}
        profiles_resp = await client.get(
            f"{base_url}/rest/v1/profiles",
            headers=headers,
            params={
                "select": "*",
                "id": f"in.({in_filter})",
            },
        )
        if profiles_resp.status_code < 400:
            for row in profiles_resp.json():
                uid = str(row.get("id", "")).strip()
                name = (
                    row.get("full_name")
                    or row.get("name")
                    or row.get("username")
                    or row.get("email")
                )
                if uid and name:
                    names_by_user[uid] = str(name)

        eligible: List[Dict[str, Any]] = []
        for uid, tokens in tokens_by_user.items():
            if uid in blocked_users:
                continue
            eligible.append(
                {
                    "id": uid,
                    "full_name": names_by_user.get(uid) or "usuario",
                    "fcm_tokens": tokens,
                }
            )

        return eligible


async def deactivate_invalid_tokens(tokens: List[str]) -> None:
    """Limpia tokens inválidos reportados por FCM en `user_devices`."""
    unique_tokens = list(dict.fromkeys(t.strip() for t in tokens if t and t.strip()))
    if not unique_tokens:
        return

    base_url = _supabase_url()
    headers = _supabase_headers()
    encoded_list = ",".join(f'"{t}"' for t in unique_tokens)

    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.patch(
            f"{base_url}/rest/v1/user_devices",
            headers=headers,
            params={"fcm_token": f"in.({encoded_list})"},
            json={"fcm_token": None},
        )
        await _raise_with_detail(resp, "PATCH user_devices")


async def mark_engagement_sent(user_ids: List[str], sent_at: datetime) -> None:
    """Registra o actualiza `last_engagement_push_at` en `engagement_push_state`."""
    unique_ids = list(dict.fromkeys(u.strip() for u in user_ids if u and u.strip()))
    if not unique_ids:
        return

    base_url = _supabase_url()
    headers = {
        **_supabase_headers(),
        "Prefer": "resolution=merge-duplicates",
    }
    sent_iso = sent_at.astimezone(timezone.utc).isoformat()
    rows = [
        {"user_id": uid, "last_engagement_push_at": sent_iso}
        for uid in unique_ids
    ]

    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.post(
            f"{base_url}/rest/v1/engagement_push_state",
            headers=headers,
            params={"on_conflict": "user_id"},
            json=rows,
        )
        await _raise_with_detail(resp, "UPSERT engagement_push_state")


async def run_daily_engagement_job(
    category: str = "greeting",
    *,
    dry_run: bool = False,
    cooldown_hours: int = 20,
) -> None:
    _ensure_firebase_initialized()

    now_utc = datetime.now(timezone.utc)
    cooldown_cutoff = now_utc - timedelta(hours=cooldown_hours)

    users_batch = await fetch_eligible_users(cutoff=cooldown_cutoff)
    if not users_batch:
        logger.info("No hay usuarios elegibles para engagement push.")
        return

    sent_users: List[str] = []
    invalid_tokens_all: List[str] = []

    for user in users_batch:
        user_id = str(user["id"])
        display_name = user.get("full_name") or "usuario"
        tokens: List[str] = user.get("fcm_tokens") or []
        if not tokens:
            continue

        payload = build_engagement_payload(
            category=category,
            user_name=display_name,
        )

        if dry_run:
            logger.info(
                "[DRY-RUN] user_id=%s tokens=%d payload=%s",
                user_id,
                len(tokens),
                payload,
            )
            continue

        result = send_app_notification_to_devices(
            tokens=tokens,
            data_payload=payload,
        )

        invalid_tokens = result.get("invalid_tokens") or []
        if invalid_tokens:
            invalid_tokens_all.extend(invalid_tokens)

        if (result.get("sent") or 0) > 0:
            sent_users.append(user_id)

    if dry_run:
        return

    if invalid_tokens_all:
        await deactivate_invalid_tokens(invalid_tokens_all)
        logger.info("Tokens inválidos limpiados: %d", len(invalid_tokens_all))

    if sent_users:
        await mark_engagement_sent(user_ids=sent_users, sent_at=now_utc)
        logger.info("Usuarios notificados: %d", len(sent_users))


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Job diario de notificaciones FCM.")
    parser.add_argument(
        "--category",
        default="greeting",
        choices=["greeting", "tip", "reminder", "sync_done"],
        help="Categoría del mensaje a enviar.",
    )
    parser.add_argument(
        "--cooldown-hours",
        type=int,
        default=20,
        help="Horas mínimas entre envíos por usuario.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Muestra los payloads sin enviar FCM ni modificar Supabase.",
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    asyncio.run(
        run_daily_engagement_job(
            category=args.category,
            dry_run=args.dry_run,
            cooldown_hours=args.cooldown_hours,
        )
    )