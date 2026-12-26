__all__ = [
    "build_oauth_login_url",
    "complete_oauth_signup_for_session",
    "get_oauth_login_path",
    "get_pending_oauth_signup",
    "handle_oauth_callback",
    "list_my_oauth_links",
    "list_oauth_providers",
    "unlink_my_oauth",
]

# import modules
import re
import secrets
from datetime import datetime
from typing import Any
from urllib.parse import quote

from fastapi import Request
from sqlalchemy import and_, delete, select, update

from strelka import get_api_base_prefix
from strelka.authentications import (
    AuthUserResponse,
    OAuthLinkResponse,
    OAuthProviderInfo,
    OAuthSignupCompleteRequest,
    OAuthSignupTokenService,
    OAuthStateService,
    OAuthUserInfo,
    build_oauth_provider,
    complete_oauth_signup,
    generate_pkce_pair,
    get_enabled_oauth_providers,
    get_oauth_settings,
    has_usable_password,
    hash_password,
    is_oauth_enabled,
    make_unusable_oauth_password,
    resolve_oauth_redirect_uri,
    should_require_two_factor,
)
from strelka.exceptions import (
    BadRequestError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    UnauthorizedError,
)
from strelka.loggers import Logger
from strelka.views import sanitize_next_url
from models.users import Users, UserSocialAccounts
from . import get_storage_db
from .auth import auth_service, two_factor_challenge_service
from .rbac import get_role_default_permissions

AUTH_LOGGER = Logger.loggers.get("auth")

_NICKNAME_CLEAN_RE = re.compile(r"\s+")


def get_oauth_login_path(provider_name: str, *, next_url: str = "/") -> str:
    prefix = get_api_base_prefix().rstrip("/")
    safe_next = sanitize_next_url(next_url, default="/")
    base = f"{prefix}/auth/oauth/{str(provider_name).strip().lower()}/login"
    if safe_next and safe_next != "/":
        return f"{base}?next={quote(safe_next, safe='/')}"
    return base


def list_oauth_providers() -> list[OAuthProviderInfo]:
    if not is_oauth_enabled():
        return []
    login_prefix = f"{get_api_base_prefix().rstrip('/')}/auth/oauth"
    return [provider.to_provider_info(login_url_prefix=login_prefix) for provider in get_enabled_oauth_providers()]


def _clean_nickname(raw: str | None) -> str:
    cleaned = _NICKNAME_CLEAN_RE.sub(" ", str(raw or "")).strip()
    return cleaned[:32].strip()


async def _find_user_by_nickname(storage_db, nickname: str) -> Users | None:
    rows = await storage_db.select(select(Users).where(Users.nickname == nickname))
    return rows[0] if rows else None


async def _generate_unique_nickname(
    storage_db,
    preferred_name: str | None,
    email: str | None,
) -> str:
    candidates = []
    if preferred_name:
        candidates.append(_clean_nickname(preferred_name))
    if email and "@" in email:
        candidates.append(_clean_nickname(email.split("@", 1)[0]))
    base = next((c for c in candidates if c), "user")[:24].strip() or "user"

    if await _find_user_by_nickname(storage_db, base) is None:
        return base

    for _ in range(10):
        suffix = secrets.token_hex(3)
        candidate = f"{base[:25]}_{suffix}"
        if await _find_user_by_nickname(storage_db, candidate) is None:
            return candidate
    return f"user_{secrets.token_hex(6)}"


async def _assert_user_can_signin(user: Users | None) -> Users:
    if user is None or getattr(user, "is_deleted", False):
        raise UnauthorizedError(
            "User account not found or withdrawn.",
            code="USER_NOT_FOUND",
        )
    if not getattr(user, "is_active", True):
        raise ForbiddenError(
            "Account is inactive or locked.",
            code="ACCOUNT_INACTIVE",
        )
    return user


async def _record_signin_success(storage_db, user: Users) -> None:
    values: dict[str, Any] = {}
    if hasattr(user, "failed_access"):
        values["failed_access"] = 0
    if hasattr(user, "last_access_dt"):
        values["last_access_dt"] = datetime.now()
    if values:
        await storage_db.update(
            update(Users).where(Users.id == user.id).values(**values)
        )


async def _finish_user_signin(
    storage_db,
    user: Users,
    *,
    next_url: str,
) -> dict[str, Any]:
    await _assert_user_can_signin(user)
    await _record_signin_success(storage_db, user)
    if should_require_two_factor(user):
        challenge = await two_factor_challenge_service.issue(
            str(user.id),
            mode="session",
            email=getattr(user, "email", None),
        )
        return {
            "status": "two_factor",
            "challenge": challenge,
            "next_url": next_url,
        }
    auth_user, session_id = await auth_service.complete_session_signin(user)
    return {
        "status": "authenticated",
        "user": auth_user,
        "session_id": session_id,
        "next_url": next_url,
    }


async def build_oauth_login_url(
    provider_name: str,
    *,
    request: Request,
    next_url: str = "/",
    link_user_id: str | None = None,
) -> str:
    provider = build_oauth_provider(provider_name)
    safe_next = sanitize_next_url(next_url, default="/")

    code_verifier: str | None = None
    code_challenge: str | None = None
    if provider.use_pkce:
        code_verifier, code_challenge = generate_pkce_pair()

    state_service = OAuthStateService()
    state = await state_service.create_state(
        provider.name,
        next_url=safe_next,
        code_verifier=code_verifier,
        link_user_id=link_user_id,
    )
    redirect_uri = resolve_oauth_redirect_uri(
        provider.name,
        request=request,
        config=provider.config,
    )
    return provider.build_authorization_url(
        redirect_uri=redirect_uri,
        state=state,
        code_challenge=code_challenge,
    )


async def handle_oauth_callback(
    provider_name: str,
    *,
    code: str,
    state: str,
    request: Request,
    error: str | None = None,
) -> dict[str, Any]:
    if error and str(error).strip():
        raise BadRequestError(
            "OAuth sign-in was cancelled or denied by the provider.",
            code="OAUTH_SIGNUP_CANCELLED",
        )

    provider = build_oauth_provider(provider_name)
    state_service = OAuthStateService()
    state_data = await state_service.consume_state(state, expected_provider=provider.name)

    next_url = sanitize_next_url(state_data.get("next_url"), default="/")
    code_verifier = state_data.get("code_verifier")
    link_user_id = state_data.get("link_user_id")

    if not code or not str(code).strip():
        raise BadRequestError("Missing OAuth authorization code.", code="OAUTH_STATE_INVALID")

    redirect_uri = resolve_oauth_redirect_uri(
        provider.name,
        request=request,
        config=provider.config,
    )
    token_data = await provider.exchange_code(
        code=str(code).strip(),
        redirect_uri=redirect_uri,
        code_verifier=code_verifier,
        state=state,
    )
    user_info = await provider.fetch_user_info(token_data)

    signup_service = OAuthSignupTokenService()
    signup_service.validate_policy(user_info)

    oauth_cfg = get_oauth_settings()
    storage_db = get_storage_db()

    # 1. Check if this external identity is already linked.
    link_rows = await storage_db.select(
        select(UserSocialAccounts).where(
            and_(
                UserSocialAccounts.provider == user_info.provider,
                UserSocialAccounts.provider_user_id == user_info.provider_user_id,
            )
        )
    )
    existing_link = link_rows[0] if link_rows else None

    if existing_link is not None:
        if link_user_id and str(existing_link.user_id) != str(link_user_id):
            raise ConflictError(
                "This social account is already linked to another user.",
                code="OAUTH_ACCOUNT_ALREADY_LINKED",
            )
        if link_user_id and str(existing_link.user_id) == str(link_user_id):
            return {"status": "linked", "provider": user_info.provider, "next_url": next_url}

        user_rows = await storage_db.select(select(Users).where(Users.id == existing_link.user_id))
        linked_user = user_rows[0] if user_rows else None
        return await _finish_user_signin(storage_db, linked_user, next_url=next_url)

    # 2. Authenticated account-linking flow.
    if link_user_id:
        async with storage_db.transaction():
            await storage_db.insert(
                model_instance=UserSocialAccounts(
                    user_id=str(link_user_id),
                    provider=user_info.provider,
                    provider_user_id=user_info.provider_user_id,
                    email=user_info.email,
                    email_verified=bool(user_info.email_verified),
                )
            )
        return {"status": "linked", "provider": user_info.provider, "next_url": next_url}

    # 3. Check if an account with the same email already exists.
    existing_user: Users | None = None
    if user_info.email:
        rows = await storage_db.select(select(Users).where(Users.email == user_info.email.strip().lower()))
        existing_user = rows[0] if rows else None

    if existing_user is not None:
        can_auto_link = (
            bool(oauth_cfg.get("auto_link_verified_email", False))
            and bool(user_info.email_verified)
            and not getattr(existing_user, "is_deleted", False)
            and bool(getattr(existing_user, "is_active", True))
        )
        if can_auto_link:
            async with storage_db.transaction():
                await storage_db.insert(
                    model_instance=UserSocialAccounts(
                        user_id=str(existing_user.id),
                        provider=user_info.provider,
                        provider_user_id=user_info.provider_user_id,
                        email=user_info.email,
                        email_verified=bool(user_info.email_verified),
                    )
                )
            return await _finish_user_signin(storage_db, existing_user, next_url=next_url)

        raise ConflictError(
            "An account with this email already exists. Please sign in with your email and password.",
            code="EMAIL_ALREADY_REGISTERED",
        )

    # 4. Brand-new social sign-up.
    if bool(oauth_cfg.get("require_password_on_signup", True)):
        signup_token = await signup_service.issue_token(user_info, next_url=next_url)
        return {
            "status": "signup_required",
            "signup_token": signup_token,
            "next_url": next_url,
            "provider": user_info.provider,
        }

    # Passwordless sign-up when explicitly opted in via require_password_on_signup=False.
    async with storage_db.transaction():
        nickname = await _generate_unique_nickname(storage_db, user_info.name, user_info.email)
        new_user = Users(
            email=(user_info.email or "").strip().lower(),
            password=make_unusable_oauth_password(),
            nickname=nickname,
            role="user",
            permissions=await get_role_default_permissions("user"),
        )
        if hasattr(new_user, "activate"):
            new_user.activate()
        await storage_db.insert(model_instance=new_user)
        await storage_db.insert(
            model_instance=UserSocialAccounts(
                user_id=str(new_user.id),
                provider=user_info.provider,
                provider_user_id=user_info.provider_user_id,
                email=user_info.email,
                email_verified=bool(user_info.email_verified),
            )
        )
    return await _finish_user_signin(storage_db, new_user, next_url=next_url)


async def get_pending_oauth_signup(signup_token: str) -> tuple[OAuthUserInfo, str]:
    signup_service = OAuthSignupTokenService()
    return await signup_service.peek(signup_token)


async def complete_oauth_signup_for_session(
    payload: OAuthSignupCompleteRequest,
) -> tuple[AuthUserResponse, str, str]:
    storage_db = get_storage_db()
    requested_nickname = _clean_nickname(payload.nickname) if payload.nickname else ""

    async def _pre_validate(_user_info: OAuthUserInfo) -> None:
        if requested_nickname:
            existing_nick = await _find_user_by_nickname(storage_db, requested_nickname)
            if existing_nick is not None:
                raise ConflictError(
                    "Nickname is already in use.",
                    code="DUPLICATE_NICKNAME",
                )

    async def _create_account(user_info: OAuthUserInfo, next_url: str) -> tuple[Users, str]:
        normalized_email = (user_info.email or "").strip().lower()
        async with storage_db.transaction():
            existing_links = await storage_db.select(
                select(UserSocialAccounts).where(
                    and_(
                        UserSocialAccounts.provider == user_info.provider,
                        UserSocialAccounts.provider_user_id == user_info.provider_user_id,
                    )
                )
            )
            if existing_links:
                raise ConflictError(
                    "This social account is already linked to a user.",
                    code="OAUTH_ACCOUNT_ALREADY_LINKED",
                )

            if normalized_email:
                existing_emails = await storage_db.select(
                    select(Users).where(Users.email == normalized_email)
                )
                if existing_emails:
                    raise ConflictError(
                        "An account with this email already exists.",
                        code="EMAIL_ALREADY_REGISTERED",
                    )

            if requested_nickname:
                if await _find_user_by_nickname(storage_db, requested_nickname) is not None:
                    raise ConflictError(
                        "Nickname is already in use.",
                        code="DUPLICATE_NICKNAME",
                    )
                nickname = requested_nickname
            else:
                nickname = await _generate_unique_nickname(
                    storage_db,
                    user_info.name,
                    normalized_email or None,
                )

            new_user = Users(
                email=normalized_email,
                password=hash_password(payload.password),
                nickname=nickname,
                role="user",
                permissions=await get_role_default_permissions("user"),
            )
            if hasattr(new_user, "activate"):
                new_user.activate()

            await storage_db.insert(model_instance=new_user)
            await storage_db.insert(
                model_instance=UserSocialAccounts(
                    user_id=str(new_user.id),
                    provider=user_info.provider,
                    provider_user_id=user_info.provider_user_id,
                    email=normalized_email or None,
                    email_verified=bool(user_info.email_verified),
                )
            )
        return new_user, sanitize_next_url(next_url, default="/")

    new_user, safe_next = await complete_oauth_signup(
        payload.signup_token,
        create_account=_create_account,
        pre_validate=_pre_validate,
    )
    auth_user, session_id = await auth_service.complete_session_signin(new_user)
    if AUTH_LOGGER:
        AUTH_LOGGER.info(f"OAuth signup completed for user '{new_user.id}' ({new_user.email})")
    return auth_user, session_id, safe_next


async def list_my_oauth_links(user_id: str) -> list[OAuthLinkResponse]:
    storage_db = get_storage_db()
    rows = await storage_db.select(
        select(UserSocialAccounts)
        .where(UserSocialAccounts.user_id == str(user_id))
        .order_by(UserSocialAccounts.created_at.asc())
    )
    return [
        OAuthLinkResponse(
            id=str(row.id),
            provider=row.provider,
            email=row.email,
            email_verified=bool(row.email_verified),
            connected_at=row.created_at.isoformat() if getattr(row, "created_at", None) else None,
        )
        for row in rows
    ]


async def unlink_my_oauth(user_id: str, provider_name: str) -> bool:
    normalized = str(provider_name or "").strip().lower()
    storage_db = get_storage_db()

    user_rows = await storage_db.select(select(Users).where(Users.id == str(user_id)))
    user = user_rows[0] if user_rows else None
    if user is None or getattr(user, "is_deleted", False):
        raise NotFoundError("User account not found.", code="USER_NOT_FOUND")

    links = await storage_db.select(
        select(UserSocialAccounts).where(UserSocialAccounts.user_id == str(user_id))
    )
    target = next((row for row in links if row.provider == normalized), None)
    if target is None:
        raise NotFoundError("Social account link not found.", code="OAUTH_PROVIDER_NOT_FOUND")

    if not has_usable_password(getattr(user, "password", None)) and len(links) <= 1:
        raise BadRequestError(
            "Please set a local password before unlinking your last social login method.",
            code="PASSWORD_REQUIRED",
        )

    await storage_db.delete(
        delete(UserSocialAccounts).where(
            and_(
                UserSocialAccounts.user_id == str(user_id),
                UserSocialAccounts.provider == normalized,
            )
        )
    )
    return True
