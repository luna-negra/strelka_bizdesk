# import modules
from urllib.parse import quote
from fastapi import Depends, Request, status
from fastapi.responses import RedirectResponse
from strelka.authentications import (
    AuthUserResponse,
    get_current_user,
    get_oauth_settings,
    require_authenticated,
)
from strelka.exceptions import ServiceError
from strelka.middlewares.authentication import StrelkaAuthUsers
from strelka.views import sanitize_next_url
from schemas.auth import (
    ActionStatusResponse,
    OAuthLinkResponse,
    OAuthProviderInfo,
    OAuthSignupCompleteRequest,
    SessionSigninResponse,
    SigninRequestWithEmail,
    TokenResponse,
    TwoFactorChallengeResponse,
    TwoFactorResetConfirmRequest,
    TwoFactorResetRequest,
    TwoFactorVerifyRequest,
)
from services.auth import (
    auth_service,
    confirm_two_factor_reset,
    request_two_factor_reset,
    signin_for_session,
    signin_with_token,
    signout_all_devices,
    signout_credentials,
    verify_two_factor_for_session,
    verify_two_factor_for_token,
)
from services.oauth import (
    build_oauth_login_url,
    complete_oauth_signup_for_session,
    handle_oauth_callback,
    list_my_oauth_links,
    list_oauth_providers,
    unlink_my_oauth,
)
from . import APIRouter

router = APIRouter(tags=["auth"])


@router.post("/signin", response_model=TokenResponse | TwoFactorChallengeResponse)
async def signin(payload: SigninRequestWithEmail):
    return await signin_with_token(payload.email, payload.password)


@router.post("/2fa/verify", response_model=TokenResponse)
async def verify_2fa_token(payload: TwoFactorVerifyRequest):
    return await verify_two_factor_for_token(payload)


@router.post("/session/signin", response_model=SessionSigninResponse | TwoFactorChallengeResponse)
async def session_signin(request: Request, payload: SigninRequestWithEmail):
    if "session" not in request.scope:
        raise RuntimeError("SessionMiddleware must be installed before calling session_signin.")

    result = await signin_for_session(payload.email, payload.password)
    if isinstance(result, TwoFactorChallengeResponse):
        return result

    user_info, session_id = result
    request.session[auth_service.session_id_key] = session_id
    return SessionSigninResponse(authenticated=True, user=user_info)


@router.post("/session/2fa/verify", response_model=SessionSigninResponse)
async def verify_2fa_session(request: Request, payload: TwoFactorVerifyRequest):
    if "session" not in request.scope:
        raise RuntimeError("SessionMiddleware must be installed before calling verify_2fa_session.")

    user_info, session_id = await verify_two_factor_for_session(payload)
    request.session[auth_service.session_id_key] = session_id
    return SessionSigninResponse(authenticated=True, user=user_info)


@router.post("/2fa/reset/request", response_model=ActionStatusResponse)
async def request_2fa_reset(request: Request, payload: TwoFactorResetRequest):
    return await request_two_factor_reset(payload, base_url=str(request.base_url))


@router.post("/2fa/reset/confirm", response_model=ActionStatusResponse)
async def confirm_2fa_reset(payload: TwoFactorResetConfirmRequest):
    return await confirm_two_factor_reset(payload)


@router.post("/signout")
async def signout(
    request: Request,
    _user: StrelkaAuthUsers | None = Depends(get_current_user),
):
    token = auth_service._extract_bearer_token(request)
    session_id = request.session.pop(auth_service.session_id_key, None) if "session" in request.scope else None
    revoked = await signout_credentials(token=token, session_id=session_id)
    return {"signed_out": True, "revoked": revoked}


@router.post("/signout-all")
async def signout_all(
    request: Request,
    user: StrelkaAuthUsers = Depends(require_authenticated),
):
    if "session" in request.scope:
        request.session.pop(auth_service.session_id_key, None)

    revoked_count = await signout_all_devices(user.id)
    return {"signed_out_all": True, "revoked_count": revoked_count}


@router.get("/me", response_model=AuthUserResponse)
async def me(user: StrelkaAuthUsers = Depends(require_authenticated)):
    return AuthUserResponse(
        id=user.id,
        accessor=user.accessor,
        role=user.role,
        permissions=user.permissions,
    )


def _oauth_error_redirect(code: str) -> RedirectResponse:
    return RedirectResponse(
        url=f"/signin?oauth_error={quote(str(code or 'OAUTH_STATE_INVALID'), safe='')}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


async def _dispatch_oauth_callback(
    request: Request,
    provider: str,
    *,
    code: str,
    state: str,
    error: str | None = None,
) -> RedirectResponse:
    if "session" not in request.scope:
        raise RuntimeError("SessionMiddleware must be installed before handling OAuth callbacks.")

    try:
        result = await handle_oauth_callback(
            provider,
            code=code,
            state=state,
            request=request,
            error=error,
        )
    except ServiceError as exc:
        return _oauth_error_redirect(getattr(exc, "code", None) or "OAUTH_STATE_INVALID")

    outcome = result["status"]
    safe_next = sanitize_next_url(result.get("next_url"), default="/")
    if outcome == "authenticated":
        request.session[auth_service.session_id_key] = result["session_id"]
        return RedirectResponse(url=safe_next, status_code=status.HTTP_303_SEE_OTHER)
    if outcome == "linked":
        return RedirectResponse(url=safe_next, status_code=status.HTTP_303_SEE_OTHER)
    if outcome == "two_factor":
        challenge = result["challenge"]
        target = f"/signin?oauth_2fa={quote(challenge.challenge_token, safe='')}&next={quote(safe_next, safe='/')}"
        return RedirectResponse(url=target, status_code=status.HTTP_303_SEE_OTHER)

    oauth_cfg = get_oauth_settings()
    complete_path = str(oauth_cfg.get("signup_complete_path") or "/oauth/complete")
    token = quote(str(result["signup_token"]), safe="")
    target = f"{complete_path}?token={token}&next={quote(safe_next, safe='/')}"
    return RedirectResponse(url=target, status_code=status.HTTP_303_SEE_OTHER)


@router.get("/oauth/providers", response_model=list[OAuthProviderInfo])
async def oauth_providers():
    return list_oauth_providers()


@router.get("/oauth/{provider}/login")
async def oauth_login(request: Request, provider: str, next: str = "/"):
    try:
        auth_url = await build_oauth_login_url(provider, request=request, next_url=next)
    except ServiceError as exc:
        return _oauth_error_redirect(getattr(exc, "code", None) or "OAUTH_DISABLED")
    return RedirectResponse(url=auth_url, status_code=status.HTTP_302_FOUND)


@router.get("/oauth/{provider}/callback", include_in_schema=False)
async def oauth_callback_get(
    request: Request,
    provider: str,
    code: str = "",
    state: str = "",
    error: str | None = None,
):
    return await _dispatch_oauth_callback(
        request,
        provider,
        code=code,
        state=state,
        error=error,
    )


@router.post("/oauth/{provider}/callback", include_in_schema=False)
async def oauth_callback_post(request: Request, provider: str):
    form = await request.form()
    return await _dispatch_oauth_callback(
        request,
        provider,
        code=str(form.get("code") or ""),
        state=str(form.get("state") or ""),
        error=str(form.get("error")) if form.get("error") is not None else None,
    )


@router.post("/oauth/complete", response_model=SessionSigninResponse)
async def oauth_complete(request: Request, payload: OAuthSignupCompleteRequest):
    if "session" not in request.scope:
        raise RuntimeError("SessionMiddleware must be installed before calling oauth_complete.")

    user_info, session_id, _ = await complete_oauth_signup_for_session(payload)
    request.session[auth_service.session_id_key] = session_id
    return SessionSigninResponse(authenticated=True, user=user_info)


@router.get("/oauth/links", response_model=list[OAuthLinkResponse])
async def oauth_links(user: StrelkaAuthUsers = Depends(require_authenticated)):
    return await list_my_oauth_links(user.id)


@router.delete("/oauth/links/{provider}")
async def oauth_unlink(provider: str, user: StrelkaAuthUsers = Depends(require_authenticated)):
    unlinked = await unlink_my_oauth(user.id, provider)
    return {"unlinked": unlinked, "provider": provider.strip().lower()}
