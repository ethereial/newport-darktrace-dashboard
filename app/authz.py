"""Decide whether a Microsoft sign-in is in the IT security group.

The groups claim is enough when Entra puts group ids in the token.
If the claim is missing, or the person is in too many groups for the token
to list them, Microsoft Graph answers the same question.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

logger = logging.getLogger("app.auth")

GRAPH_MEMBER_URL = "https://graph.microsoft.com/v1.0/me/checkMemberGroups"


def groups_from_token(token: dict) -> list[str] | None:
    userinfo = token.get("userinfo")
    if not isinstance(userinfo, dict) or "groups" not in userinfo:
        return None
    groups = userinfo.get("groups")
    if isinstance(groups, str):
        return [groups]
    if isinstance(groups, list):
        return [str(item) for item in groups]
    return None


def decide_membership(
    groups: list[str] | None,
    graph_is_member: bool | None,
    allowed_group_id: str,
) -> str:
    """Return allow, deny, or config_error."""
    allowed = allowed_group_id.strip().lower()
    normalized = [group.strip().lower() for group in groups] if groups is not None else None
    if normalized is not None and allowed in normalized:
        return "allow"
    if graph_is_member is True:
        return "allow"
    if graph_is_member is False:
        return "deny"
    if normalized is not None:
        return "deny"
    return "config_error"


def graph_is_member(access_token: str, group_id: str) -> bool | None:
    """True, False, or None when Graph could not answer."""
    if not access_token or not group_id:
        return None
    try:
        response = httpx.post(
            GRAPH_MEMBER_URL,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
            },
            json={"groupIds": [group_id]},
            timeout=15.0,
        )
    except httpx.HTTPError:
        logger.info("Microsoft Graph group check could not connect")
        return None
    if response.status_code != 200:
        logger.info("Microsoft Graph group check returned HTTP %s", response.status_code)
        return None
    try:
        body: Any = response.json()
    except ValueError:
        return None
    values = body.get("value") if isinstance(body, dict) else None
    if not isinstance(values, list):
        return None
    allowed = group_id.strip().lower()
    return any(str(item).strip().lower() == allowed for item in values)


def display_name(token: dict) -> tuple[str, str]:
    userinfo = token.get("userinfo") if isinstance(token.get("userinfo"), dict) else {}
    name = str(userinfo.get("name") or userinfo.get("preferred_username") or "Signed-in user")
    email = str(userinfo.get("email") or userinfo.get("preferred_username") or "")
    return name, email
