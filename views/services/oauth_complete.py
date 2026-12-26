# import modules
from fastapi import Request
from pydantic import ValidationError
from strelka.authentications import OAuthSignupCompleteRequest
from strelka.exceptions import ServiceError, ServiceUnavailableError
from strelka.loggers import Logger
from strelka.views import extract_error_message
from services.oauth import complete_oauth_signup_for_session, get_pending_oauth_signup
from . import (
    complete_nicegui_signin,
    loading_scope,
    notify_error,
    notify_success,
    sanitize_next_url,
    service_layout,
    service_page,
    t,
    ui,
)

AUTH_LOGGER = Logger.loggers.get("auth")


@service_page("/oauth/complete", guest_only=True)
async def oauth_complete_page(request: Request, token: str = "", next: str = "/"):
    safe_next = sanitize_next_url(next, default="/")
    cleaned_token = token.strip()

    user_info = None
    expired = False
    if not cleaned_token:
        expired = True
    else:
        try:
            user_info, token_next = await get_pending_oauth_signup(cleaned_token)
            safe_next = sanitize_next_url(token_next, default=safe_next)
        except ServiceError:
            expired = True
        except Exception as exc:
            if AUTH_LOGGER:
                AUTH_LOGGER.error(f"unexpected error peeking OAuth signup token: {exc}")
            expired = True

    with service_layout(title=t("common.brand", request=request), request=request, show_footer=False) as layout:
        layout.container.classes("items-center justify-center min-h-[75vh]")

        with ui.card().classes("w-full max-w-md p-8 shadow-sm border border-slate-200 bg-white"):
            if expired or user_info is None:
                ui.label(t("oauth.expired_title", request=request)).classes("text-2xl font-bold text-slate-900 mb-2")
                ui.label(t("oauth.expired_message", request=request)).classes("text-sm text-slate-500 mb-6")
                ui.button(
                    t("oauth.reauth_btn", request=request),
                    on_click=lambda: ui.navigate.to("/signin"),
                ).props("color=primary no-caps").classes("w-full py-2")
                return

            default_nickname = (
                (user_info.name or "").strip()
                or ((user_info.email or "").split("@", 1)[0].strip() if user_info.email else "")
            )[:32]

            ui.label(t("oauth.complete_title", request=request)).classes("text-2xl font-bold text-slate-900 mb-1")
            ui.label(t("oauth.complete_subtitle", request=request)).classes("text-sm text-slate-500 mb-5")

            ui.input(
                t("fields.email", request=request),
                value=user_info.email or "",
            ).props("type=email outlined readonly").classes("w-full mb-3")

            nickname_input = ui.input(
                t("fields.nickname", request=request),
                value=default_nickname,
            ).props("outlined").classes("w-full mb-3")

            password_input = ui.input(
                t("fields.password", request=request),
                password=True,
                password_toggle_button=True,
                on_change=lambda _e: _sync_pw_match(),
            ).props("outlined").classes("w-full mb-3")

            password_confirm_input = ui.input(
                t("auth.password_confirm", request=request),
                password=True,
                password_toggle_button=True,
                on_change=lambda _e: _sync_pw_match(),
            ).props("outlined").classes("w-full mb-1")

            match_label = ui.label("").classes("text-xs mb-3")
            match_label.visible = False

            def _sync_pw_match(_e=None) -> None:
                pw_val = password_input.value or ""
                confirm_val = password_confirm_input.value or ""
                if not confirm_val:
                    match_label.visible = False
                    return
                match_label.visible = True
                if pw_val == confirm_val:
                    match_label.text = t("auth.password_match_ok", request=request)
                    match_label.classes(replace="text-xs text-emerald-600 mb-3")
                else:
                    match_label.text = t("auth.password_mismatch_live", request=request)
                    match_label.classes(replace="text-xs text-red-600 mb-3")

            error_label = ui.label("").classes("text-sm text-red-600 mb-3")
            error_label.visible = False

            conflict_row = ui.row().classes("w-full justify-end mb-3")
            conflict_row.visible = False
            with conflict_row:
                ui.button(
                    t("oauth.conflict_go_signin", request=request),
                    on_click=lambda: ui.navigate.to("/signin"),
                ).props("flat dense no-caps color=primary").classes("text-xs font-medium")

            async def handle_complete():
                error_label.visible = False
                conflict_row.visible = False
                pw_val = password_input.value or ""
                pw_confirm_val = password_confirm_input.value or ""
                if pw_val != pw_confirm_val:
                    error_label.text = t("auth.password_mismatch", request=request)
                    error_label.visible = True
                    return

                try:
                    payload = OAuthSignupCompleteRequest(
                        signup_token=cleaned_token,
                        password=pw_val,
                        nickname=(nickname_input.value or "").strip() or None,
                    )
                    with loading_scope(submit_btn):
                        _, session_id, resolved_next = await complete_oauth_signup_for_session(payload)
                    notify_success(t("auth.signup_auto_signin_success", request=request))
                    await complete_nicegui_signin(session_id, next_url=resolved_next or safe_next)
                except (ValidationError, ServiceError) as exc:
                    msg = extract_error_message(
                        exc,
                        fallback=t("auth.signup_fallback_error", request=request),
                        request=request,
                    )
                    error_label.text = msg
                    error_label.visible = True
                    err_code = getattr(exc, "code", None) if isinstance(exc, ServiceError) else None
                    if err_code in {
                        "EMAIL_ALREADY_REGISTERED",
                        "OAUTH_ACCOUNT_ALREADY_LINKED",
                        "OAUTH_SIGNUP_EXPIRED",
                    }:
                        conflict_row.visible = True
                    if isinstance(exc, ServiceUnavailableError):
                        notify_error(msg, request=request)
                except Exception as exc:
                    if AUTH_LOGGER:
                        AUTH_LOGGER.error(f"unexpected error during OAuth signup completion: {exc}")
                    msg = extract_error_message(
                        exc,
                        fallback=t("common.error_generic", request=request),
                        request=request,
                    )
                    error_label.text = msg
                    error_label.visible = True
                    notify_error(msg, request=request)

            for inp in (nickname_input, password_input, password_confirm_input):
                inp.on("keydown.enter", handle_complete)

            submit_btn = ui.button(
                t("oauth.complete_submit", request=request),
                on_click=handle_complete,
            ).props("color=primary no-caps").classes("w-full py-2 mb-3")

            with ui.row().classes("w-full justify-center text-xs text-slate-500"):
                ui.link(t("auth.back_to_signin", request=request), "/signin").classes(
                    "text-slate-500 hover:text-slate-800 no-underline"
                )
