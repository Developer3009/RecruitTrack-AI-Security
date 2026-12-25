import os
from urllib.parse import quote, urlencode

import httpx


def google_login_authorize_url(state: str, redirect_uri: str) -> str:
    client_id = os.getenv("GOOGLE_CLIENT_ID", "")
    if not client_id or not os.getenv("GOOGLE_CLIENT_SECRET", ""):
        raise RuntimeError("Google sign-in credentials are not configured")
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "prompt": "select_account",
    }
    return "https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params)


def exchange_google_login_code(code: str, redirect_uri: str) -> dict:
    token_response = httpx.post(
        "https://oauth2.googleapis.com/token",
        data={
            "code": code,
            "client_id": os.getenv("GOOGLE_CLIENT_ID", ""),
            "client_secret": os.getenv("GOOGLE_CLIENT_SECRET", ""),
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        },
        timeout=15,
    )
    token_response.raise_for_status()
    access_token = token_response.json().get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise RuntimeError("Google did not return an access token")

    profile_response = httpx.get(
        "https://openidconnect.googleapis.com/v1/userinfo",
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=15,
    )
    profile_response.raise_for_status()
    profile = profile_response.json()
    if not profile.get("sub") or profile.get("email_verified") is not True:
        raise RuntimeError("Google account email is not verified")
    return {
        "subject": profile["sub"],
        "email": profile.get("email", ""),
        "name": profile.get("name", ""),
        "email_verified": profile.get("email_verified"),
    }


def gmail_authorize_url(state: str, redirect_uri: str) -> str:
    client_id = os.getenv("GOOGLE_CLIENT_ID", "")
    if not client_id:
        raise RuntimeError("GOOGLE_CLIENT_ID is not configured")
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid email https://www.googleapis.com/auth/gmail.readonly",
        "access_type": "offline",
        "prompt": "consent",
        "state": state,
    }
    return "https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params)


def microsoft_authorize_url(state: str, redirect_uri: str) -> str:
    client_id = os.getenv("MICROSOFT_CLIENT_ID", "")
    tenant = os.getenv("MICROSOFT_TENANT", "common")
    if not client_id:
        raise RuntimeError("MICROSOFT_CLIENT_ID is not configured")
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid profile email offline_access Mail.Read",
        "response_mode": "query",
        "state": state,
    }
    return f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize?" + urlencode(params)


def exchange_gmail_code(code: str, redirect_uri: str) -> dict:
    response = httpx.post(
        "https://oauth2.googleapis.com/token",
        data={
            "code": code,
            "client_id": os.getenv("GOOGLE_CLIENT_ID", ""),
            "client_secret": os.getenv("GOOGLE_CLIENT_SECRET", ""),
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        },
        timeout=15,
    )
    response.raise_for_status()
    return response.json()


def gmail_user_profile(access_token: str) -> dict:
    response = httpx.get(
        "https://openidconnect.googleapis.com/v1/userinfo",
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=15,
    )
    response.raise_for_status()
    return response.json()


def refresh_gmail_access_token(refresh_token: str) -> dict:
    response = httpx.post(
        "https://oauth2.googleapis.com/token",
        data={
            "client_id": os.getenv("GOOGLE_CLIENT_ID", ""),
            "client_secret": os.getenv("GOOGLE_CLIENT_SECRET", ""),
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        },
        timeout=15,
    )
    response.raise_for_status()
    return response.json()


def revoke_google_token(token: str) -> None:
    response = httpx.post(
        "https://oauth2.googleapis.com/revoke",
        data={"token": token},
        timeout=15,
    )
    response.raise_for_status()


def gmail_list_messages(access_token: str, query: str, page_token: str | None = None) -> dict:
    params = {"q": query, "maxResults": 500}
    if page_token:
        params["pageToken"] = page_token
    response = httpx.get(
        "https://gmail.googleapis.com/gmail/v1/users/me/messages",
        params=params,
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=20,
    )
    response.raise_for_status()
    return response.json()


def gmail_get_message(access_token: str, message_id: str) -> dict:
    response = httpx.get(
        "https://gmail.googleapis.com/gmail/v1/users/me/messages/"
        + quote(message_id, safe=""),
        params={"format": "full"},
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=20,
    )
    response.raise_for_status()
    return response.json()


def gmail_get_attachment(access_token: str, message_id: str, attachment_id: str) -> dict:
    response = httpx.get(
        "https://gmail.googleapis.com/gmail/v1/users/me/messages/"
        + quote(message_id, safe="")
        + "/attachments/"
        + quote(attachment_id, safe=""),
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=20,
    )
    response.raise_for_status()
    return response.json()


def exchange_microsoft_code(code: str, redirect_uri: str) -> dict:
    tenant = os.getenv("MICROSOFT_TENANT", "common")
    response = httpx.post(
        f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        data={
            "code": code,
            "client_id": os.getenv("MICROSOFT_CLIENT_ID", ""),
            "client_secret": os.getenv("MICROSOFT_CLIENT_SECRET", ""),
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        },
        timeout=15,
    )
    response.raise_for_status()
    return response.json()
