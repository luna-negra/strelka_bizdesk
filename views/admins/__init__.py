__all__ = [
    "ADMIN_MENU_ITEMS",
    "KpiCardItem",
    "admin_layout",
    "admin_page",
    "build_table_columns",
    "confirm_dialog",
    "field_label",
    "get_admin_menu_items",
    "get_request_user",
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
    "render_table_skeleton",
    "scroll_to_hash",
    "set_loading",
    "static_url",
    "t",
    "ui",
    "validate_menus",
]

# import modules
import inspect
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from functools import wraps
from fastapi import Request
from fastapi.responses import RedirectResponse
from typing import Any
from services.account_security import get_account_setup_redirect_url
from strelka.views import (
    admin_layout as _core_admin_layout,
    collect_menu_paths,
    get_registered_admin_menus,
    register_admin_menu,
    resolve_menu_tree,
    strelka_page,
    validate_menu_tree,
)
from .. import (
    KpiCardItem,
    build_table_columns,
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
    scroll_to_hash,
    set_loading,
    static_url,
    t,
    ui,
)
from .menus import ADMIN_MENU_ITEMS


def validate_menus() -> list[str]:
    """Validate that internal routes configured in ADMIN_MENU_ITEMS exist as registered pages."""
    return validate_menu_tree("admin", ADMIN_MENU_ITEMS)


def get_admin_menu_items(user: Any = None, *, request: Request | None = None) -> list[dict[str, Any]]:
    """
    Resolve hierarchical ADMIN_MENU_ITEMS from views/admins/menus.py and append any extra
    @admin_page auto-registered items not already defined in ADMIN_MENU_ITEMS.
    """
    primary = resolve_menu_tree(ADMIN_MENU_ITEMS, user=user, request=request)
    known_in_tree = collect_menu_paths(ADMIN_MENU_ITEMS)

    registered = get_registered_admin_menus(user=user, request=request)
    extra_registered = [
        item for item in registered if str(item.get("path") or "").strip() not in known_in_tree
    ]
    return [*primary, *extra_registered]


@contextmanager
def admin_layout(
    *,
    title: str | None = None,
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
    **kwargs,
) -> Iterator[Any]:
    resolved_user = user if user is not None else get_request_user(request)
    resolved_menu = (
        list(menu_items)
        if menu_items is not None
        else get_admin_menu_items(user=resolved_user, request=request)
    )
    with _core_admin_layout(
        title=title,
        request=request,
        user=resolved_user,
        menu_items=resolved_menu,
        show_footer=show_footer,
        footer_text=footer_text,
        footer_class=footer_class,
        show_powered_by=show_powered_by,
        footer_links=footer_links,
        footer_slot=footer_slot,
        header_right_slot=header_right_slot,
        **kwargs,
    ) as handle:
        yield handle


def _extract_request(args: tuple[Any, ...], kwargs: dict[str, Any]) -> Request | None:
    req = kwargs.get("request")
    if isinstance(req, Request):
        return req
    for arg in args:
        if isinstance(arg, Request):
            return arg
    return None


def admin_page(
    path: str,
    *,
    roles: str | Sequence[str] | None = ("admin",),
    permissions: str | Sequence[str] | None = None,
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
    Decorator for admin pages under views/admins/.
    - Automatically prefixes '/admins' and enforces admin authentication/role checks.
    - Enforces email verification and mandatory 2FA enrollment (when enabled in settings.AUTH) by redirecting to /profile.
    """
    normalized = path.strip("/")
    prefixed_path = f"/admins/{normalized}" if normalized else "/admins"

    if show_in_menu and (menu_label or menu_label_key):
        register_admin_menu(
            prefixed_path,
            label=menu_label,
            label_key=menu_label_key,
            icon=menu_icon,
            order=menu_order,
            roles=roles,
            permissions=permissions,
        )

    page_decorator = strelka_page(
        path=prefixed_path,
        auth_required=True,
        roles=roles,
        permissions=permissions,
        guest_only=False,
        signin_path=signin_path,
        home_path=home_path,
        forbidden_redirect_seconds=forbidden_redirect_seconds,
        **kwargs,
    )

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
