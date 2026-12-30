__all__ = [
    "SERVICE_MENU_ITEMS",
    "KpiCardItem",
    "admin_layout",
    "build_table_columns",
    "complete_nicegui_signin",
    "confirm_dialog",
    "field_label",
    "get_request_user",
    "get_service_menu_items",
    "loading_scope",
    "nicegui_signout",
    "notify_error",
    "notify_info",
    "notify_success",
    "notify_warning",
    "render_card_skeleton",
    "render_kpi_cards",
    "render_kpi_skeleton",
    "render_loading_spinner",
    "render_oauth_buttons",
    "render_table_skeleton",
    "sanitize_next_url",
    "scroll_to_hash",
    "service_dashboard_layout",
    "service_layout",
    "service_page",
    "set_loading",
    "sidebar_layout",
    "static_url",
    "t",
    "ui",
    "validate_menus",
]

# import modules
import base64
import inspect
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from functools import wraps
from fastapi import Request
from fastapi.responses import RedirectResponse
from typing import Any
from services.account_security import get_account_setup_redirect_url
from services.oauth import get_oauth_login_path
from strelka.views import (
    collect_menu_paths,
    get_registered_service_menus,
    register_service_menu,
    resolve_menu_tree,
    strelka_page,
    validate_menu_tree,
)
from .. import (
    KpiCardItem,
    admin_layout,
    build_table_columns,
    complete_nicegui_signin,
    confirm_dialog,
    field_label,
    get_request_user,
    loading_scope,
    nicegui_signout,
    notify_error,
    notify_info,
    notify_success,
    notify_warning,
    render_card_skeleton,
    render_kpi_cards,
    render_kpi_skeleton,
    render_loading_spinner,
    render_table_skeleton,
    sanitize_next_url,
    scroll_to_hash,
    service_layout as _core_service_layout,
    set_loading,
    sidebar_layout,
    static_url,
    t,
    ui,
)
from .menus import SERVICE_MENU_ITEMS


def validate_menus() -> list[str]:
    """Validate that internal routes configured in SERVICE_MENU_ITEMS exist as registered pages."""
    return validate_menu_tree("service", SERVICE_MENU_ITEMS)


def get_service_menu_items(user: Any = None, *, request: Request | None = None) -> list[dict[str, Any]]:
    """
    Resolve hierarchical SERVICE_MENU_ITEMS from views/services/menus.py and append any extra
    @service_page auto-registered items not already defined in SERVICE_MENU_ITEMS.
    """
    primary = resolve_menu_tree(SERVICE_MENU_ITEMS, user=user, request=request)
    known_in_tree = collect_menu_paths(SERVICE_MENU_ITEMS)

    registered = get_registered_service_menus(user=user, request=request)
    extra_registered = [
        item for item in registered if str(item.get("path") or "").strip() not in known_in_tree
    ]
    return [*primary, *extra_registered]


@contextmanager
def service_layout(
    *,
    show_auth_actions: bool | None = None,
    show_signin_action: bool | None = None,
    show_signup_action: bool | None = False,
    show_admin_link: bool | None = None,
    admin_path: str = "/admins",
    admin_label: str | None = None,
    **kwargs,
) -> Iterator[Any]:
    """Project-level wrapper around core service_layout that hides signup actions by default."""
    with _core_service_layout(
        show_auth_actions=show_auth_actions,
        show_signin_action=show_signin_action,
        show_signup_action=show_signup_action,
        show_admin_link=show_admin_link,
        admin_path=admin_path,
        admin_label=admin_label,
        **kwargs,
    ) as handle:
        yield handle


@contextmanager
def service_dashboard_layout(
    *,
    title: str | None = None,
    brand_title: str | None = None,
    request: Request | None = None,
    user: Any = None,
    menu_items: Sequence[dict[str, Any]] | None = None,
    show_footer: bool = False,
    footer_text: str | None = None,
    footer_class: str = "bg-white text-slate-500 border-t border-slate-200 px-6 py-3",
    show_powered_by: bool = True,
    footer_links: Sequence[dict[str, Any]] | None = None,
    footer_slot: Callable[[], Any] | None = None,
    header_right_slot: Callable[[], Any] | None = None,
    sidebar_top_slot: Callable[[], Any] | None = None,
    sidebar_bottom_slot: Callable[[], Any] | None = None,
    show_admin_link: bool | None = None,
    admin_path: str = "/admins",
    admin_label: str | None = None,
    **kwargs,
) -> Iterator[Any]:
    resolved_user = user if user is not None else get_request_user(request)
    resolved_menu = (
        list(menu_items)
        if menu_items is not None
        else get_service_menu_items(user=resolved_user, request=request)
    )
    with sidebar_layout(
        title=title or t("dashboard.service_title", request=request),
        brand_title=brand_title or t("common.brand", request=request),
        menu_items=resolved_menu,
        back_path="/",
        back_label=t("nav.home", request=request),
        request=request,
        user=resolved_user,
        show_footer=show_footer,
        footer_text=footer_text,
        footer_class=footer_class,
        show_powered_by=show_powered_by,
        footer_links=footer_links,
        footer_slot=footer_slot,
        header_right_slot=header_right_slot,
        sidebar_top_slot=sidebar_top_slot,
        sidebar_bottom_slot=sidebar_bottom_slot,
        show_admin_link=show_admin_link,
        admin_path=admin_path,
        admin_label=admin_label,
        **kwargs,
    ) as handle:
        yield handle


_TWO_FACTOR_EXEMPT_PATHS = frozenset({"/profile", "/disable-2fa", "/signin", "/signup", "/oauth/complete"})


def _extract_request(args: tuple[Any, ...], kwargs: dict[str, Any]) -> Request | None:
    req = kwargs.get("request")
    if isinstance(req, Request):
        return req
    for arg in args:
        if isinstance(arg, Request):
            return arg
    return None


def service_page(
    path: str,
    *,
    auth_required: bool = False,
    roles: str | Sequence[str] | None = None,
    permissions: str | Sequence[str] | None = None,
    guest_only: bool = False,
    signin_path: str = "/signin",
    home_path: str = "/",
    forbidden_redirect_seconds: int | None = None,
    menu_label: str | None = None,
    menu_label_key: str | None = None,
    menu_icon: str = "circle",
    menu_order: int = 100,
    show_in_menu: bool = True,
    **kwargs,
):
    """
    Decorator for service NiceGUI pages under views/services/ and views/.
    - Supports declarative route guards: auth_required, roles, permissions, guest_only.
    - Enforces email verification and mandatory 2FA enrollment (when enabled in settings.AUTH) on authenticated service pages (except /profile and /disable-2fa).
    """
    normalized = path.strip("/")
    resolved_path = f"/{normalized}" if normalized else "/"

    if show_in_menu and (menu_label or menu_label_key):
        register_service_menu(
            resolved_path,
            label=menu_label,
            label_key=menu_label_key,
            icon=menu_icon,
            order=menu_order,
            roles=roles,
            permissions=permissions,
        )

    page_decorator = strelka_page(
        path=resolved_path,
        auth_required=auth_required,
        roles=roles,
        permissions=permissions,
        guest_only=guest_only,
        signin_path=signin_path,
        home_path=home_path,
        forbidden_redirect_seconds=forbidden_redirect_seconds,
        **kwargs,
    )

    if not auth_required or resolved_path in _TWO_FACTOR_EXEMPT_PATHS:
        return page_decorator

    def _register(func):
        @wraps(func)
        async def _guarded(*args, **fn_kwargs):
            req = _extract_request(args, fn_kwargs)
            resolved_user = get_request_user(req) if req is not None else None
            if resolved_user is not None:
                setup_redirect = await get_account_setup_redirect_url(resolved_user.id)
                if setup_redirect:
                    return RedirectResponse(url=setup_redirect, status_code=303)
            result = func(*args, **fn_kwargs)
            if inspect.isawaitable(result):
                return await result
            return result

        return page_decorator(_guarded)

    return _register


_OAUTH_SVG_ICONS: dict[str, str] = {
    "google": (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
        '<path fill="#EA4335" d="M12 10.2v3.9h5.5c-.2 1.3-.9 2.4-2 3.1l3.2 2.5c1.9-1.7 3-4.3 3-7.3 0-.7-.1-1.4-.2-2.2H12z"/>'
        '<path fill="#4285F4" d="M12 22c2.7 0 5-.9 6.7-2.4l-3.2-2.5c-.9.6-2.1 1-3.5 1-2.7 0-4.9-1.8-5.7-4.2H3v2.6C4.7 19.9 8.1 22 12 22z"/>'
        '<path fill="#FBBC05" d="M6.3 13.9c-.2-.6-.3-1.2-.3-1.9s.1-1.3.3-1.9V7.5H3C2.4 8.9 2 10.4 2 12s.4 3.1 1 4.5l3.3-2.6z"/>'
        '<path fill="#34A853" d="M12 5.9c1.5 0 2.8.5 3.9 1.5l2.9-2.9C17 2.9 14.7 2 12 2 8.1 2 4.7 4.1 3 7.5l3.3 2.6c.8-2.4 3-4.2 5.7-4.2z"/>'
        "</svg>"
    ),
    "naver": (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
        '<path fill="#03C75A" d="M16.273 12.845 7.376 0H0v24h7.727V11.155L16.624 24H24V0h-7.727v12.845z"/>'
        "</svg>"
    ),
    "kakao": (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
        '<path fill="#191919" d="M12 3C6.477 3 2 6.463 2 10.735c0 2.742 1.819 5.151 4.557 6.519l-1.157 4.287'
        'a.5.5 0 0 0 .764.54l5.025-3.329c.267.02.537.03.811.03 5.523 0 10-3.463 10-7.735S17.523 3 12 3z"/>'
        "</svg>"
    ),
    "github": (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
        '<path fill="#181717" d="M12 .5C5.648.5.5 5.648.5 12c0 5.084 3.292 9.395 7.86 10.916.575.106.785-.25.785-.556'
        ' 0-.274-.01-1.001-.015-1.965-3.197.694-3.872-1.54-3.872-1.54-.522-1.328-1.276-1.681-1.276-1.681-1.044-.713.08-.699.08-.699'
        ' 1.154.082 1.761 1.185 1.761 1.185 1.026 1.758 2.692 1.25 3.347.956.104-.743.402-1.25.73-1.538-2.553-.29-5.236-1.276-5.236-5.68'
        ' 0-1.255.448-2.28 1.184-3.084-.119-.291-.513-1.46.112-3.044 0 0 .966-.309 3.164 1.178A11.01 11.01 0 0 1 12 6.844'
        'c.978.004 1.963.132 2.882.388 2.196-1.487 3.16-1.178 3.16-1.178.627 1.584.233 2.753.114 3.044.738.804 1.182 1.829 1.182 3.084'
        ' 0 4.415-2.687 5.387-5.247 5.672.413.356.78 1.057.78 2.13 0 1.538-.014 2.779-.014 3.157 0 .308.207.667.79.554'
        'C20.213 21.391 23.5 17.082 23.5 12 23.5 5.648 18.352.5 12 .5z"/>'
        "</svg>"
    ),
    "microsoft": (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
        '<rect x="2" y="2" width="9.5" height="9.5" fill="#F25022"/>'
        '<rect x="12.5" y="2" width="9.5" height="9.5" fill="#7FBA00"/>'
        '<rect x="2" y="12.5" width="9.5" height="9.5" fill="#00A4EF"/>'
        '<rect x="12.5" y="12.5" width="9.5" height="9.5" fill="#FFB900"/>'
        "</svg>"
    ),
    "apple": (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
        '<path fill="#111827" d="M16.365 1.43c0 1.14-.46 2.2-1.2 2.97-.77.81-2.04 1.43-3.17 1.34-.13-1.1.4-2.25 1.13-3'
        '.78-.8 2.1-1.4 3.24-1.31zm3.43 16.21c-.55 1.26-.82 1.82-1.53 2.93-.99 1.54-2.38 3.46-4.1 3.48-1.53.02-1.93-.99-4.01-.98'
        '-2.08.01-2.52 1-4.05.98-1.72-.02-3.04-1.75-4.03-3.29-2.76-4.29-3.05-9.33-1.35-12.01 1.21-1.9 3.12-3.01 4.91-3.01'
        ' 1.82 0 2.97 1 4.48 1 1.47 0 2.36-1 4.47-1 1.6 0 3.3.87 4.51 2.38-3.96 2.17-3.32 7.83.7 9.52z"/>'
        "</svg>"
    ),
    "oidc": (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#374151" stroke-width="2" '
        'stroke-linecap="round" stroke-linejoin="round">'
        '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>'
        '<path d="M7 11V7a5 5 0 0 1 10 0v4"/>'
        "</svg>"
    ),
}

_DEFAULT_OAUTH_BUTTON_STYLE = (
    "background-color:#F3F4F6 !important;color:#111827 !important;border:1px solid #D1D5DB;"
)

_OAUTH_BUTTON_STYLES: dict[str, str] = {
    "google": _DEFAULT_OAUTH_BUTTON_STYLE,
    "naver": _DEFAULT_OAUTH_BUTTON_STYLE,
    "kakao": _DEFAULT_OAUTH_BUTTON_STYLE,
    "github": _DEFAULT_OAUTH_BUTTON_STYLE,
    "microsoft": _DEFAULT_OAUTH_BUTTON_STYLE,
    "apple": _DEFAULT_OAUTH_BUTTON_STYLE,
    "oidc": _DEFAULT_OAUTH_BUTTON_STYLE,
}


def _svg_data_uri(svg: str) -> str:
    encoded = base64.b64encode(svg.encode("utf-8")).decode("ascii")
    return f"data:image/svg+xml;base64,{encoded}"


def _resolve_oauth_visuals(provider: Any) -> tuple[str, str]:
    key = str(getattr(provider, "name", "") or "").strip().lower()
    adapter_key = ""
    cfg = getattr(provider, "config", None)
    if isinstance(cfg, dict):
        adapter_key = str(cfg.get("adapter") or "").strip().lower()

    lookup = key if key in _OAUTH_SVG_ICONS else (adapter_key if adapter_key in _OAUTH_SVG_ICONS else "oidc")
    return _svg_data_uri(_OAUTH_SVG_ICONS[lookup]), _OAUTH_BUTTON_STYLES[lookup]


def render_oauth_buttons(
    oauth_providers: Sequence[Any],
    *,
    next_url: str = "/",
    request: Request | None = None,
    margin_bottom_class: str = "mb-4",
) -> None:
    """Render an 'or' divider and OAuth provider buttons with offline-safe inline SVG logos."""
    if not oauth_providers:
        return

    with ui.row().classes(f"w-full items-center gap-3 {margin_bottom_class}"):
        ui.separator().classes("flex-1")
        ui.label(t("oauth.divider_or", request=request)).classes("text-xs text-slate-400")
        ui.separator().classes("flex-1")

    with ui.column().classes(f"w-full gap-2 {margin_bottom_class}"):
        for provider in oauth_providers:
            login_url = get_oauth_login_path(provider.name, next_url=next_url)
            icon_uri, btn_style = _resolve_oauth_visuals(provider)
            label_text = t("oauth.continue_with", request=request, provider=provider.display_name)
            with ui.button(
                on_click=lambda target=login_url: ui.navigate.to(target),
            ).props("unelevated no-caps color=grey-2 text-color=dark").classes(
                "w-full py-2 font-medium strelka-oauth-btn"
            ).style(btn_style):
                with ui.row().classes("items-center justify-center gap-2.5 no-wrap w-full"):
                    ui.element("img").props(
                        f'src="{icon_uri}" alt="" width="18" height="18"'
                    ).classes("shrink-0 block").style("width:18px;height:18px;")
                    ui.label(label_text).classes("text-sm leading-none text-slate-900")

