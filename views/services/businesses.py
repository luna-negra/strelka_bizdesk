# import modules
import json
import re
from urllib.parse import urlencode
from fastapi import Request
from strelka.exceptions import ServiceError
from services.businesses import (
    get_business_detail,
    list_businesses,
)
from . import (
    get_request_user,
    loading_scope,
    notify_error,
    render_card_skeleton,
    service_dashboard_layout,
    service_page,
    t,
    ui,
)

_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")


def _safe_hex(color: str | None) -> str:
    candidate = str(color or "").strip().upper()
    return candidate if _HEX_COLOR_RE.match(candidate) else "#2563EB"


def _sync_query_params(business_id: str | None, service_line_id: str | None) -> None:
    params: dict[str, str] = {}
    if business_id:
        params["business_id"] = business_id
    if service_line_id:
        params["service_line_id"] = service_line_id
    qs = urlencode(params)
    target = f"/businesses?{qs}" if qs else "/businesses"
    ui.run_javascript(f"window.history.replaceState(null, '', {json.dumps(target)});")


@service_page("/businesses", auth_required=True)
async def service_businesses_page(
    request: Request,
    business_id: str = "",
    service_line_id: str = "",
):
    user = get_request_user(request)
    if user is None:
        return

    state = {
        "business_id": (business_id or "").strip(),
        "service_line_id": (service_line_id or "").strip(),
        "businesses": [],
        "detail": None,
    }

    entity_labels = {
        "individual": t("businesses.entity_individual", request=request),
        "corporate": t("businesses.entity_corporate", request=request),
    }
    tax_labels = {
        "simplified": t("businesses.tax_simplified", request=request),
        "general": t("businesses.tax_general", request=request),
        "exempt": t("businesses.tax_exempt", request=request),
    }
    status_labels = {
        "active": t("businesses.status_active", request=request),
        "paused": t("businesses.status_paused", request=request),
        "closed": t("businesses.status_closed", request=request),
    }
    account_type_labels = {
        "bank": t("businesses.pay_type_bank", request=request),
        "card": t("businesses.pay_type_card", request=request),
        "cash": t("businesses.pay_type_cash", request=request),
    }

    switcher_widgets: dict = {"biz_select": None, "sl_select": None}

    def _render_sidebar_switcher() -> None:
        with ui.column().classes("w-full gap-2 px-1 pt-2 pb-1"):
            switcher_widgets["biz_select"] = ui.select(
                options={},
                value=None,
                label=t("businesses.select_business", request=request),
            ).props("dark outlined dense").classes("w-full")
            switcher_widgets["sl_select"] = ui.select(
                options={"": t("businesses.service_line_all", request=request)},
                value="",
                label=t("businesses.select_service_line", request=request),
            ).props("dark outlined dense").classes("w-full")

    with service_dashboard_layout(
        title=t("businesses.service_title", request=request),
        request=request,
        sidebar_top_slot=_render_sidebar_switcher,
    ):
        biz_select = switcher_widgets["biz_select"]
        sl_select = switcher_widgets["sl_select"]

        # Context Header (Current Business / Service Line)
        with ui.card().classes("w-full p-4 bg-white border border-slate-200 shadow-sm"):
            with ui.row().classes("w-full items-center justify-between gap-4 flex-wrap"):
                context_header = ui.row().classes("items-center gap-3 flex-wrap")
                with context_header:
                    context_dot = ui.element("span").classes("w-3 h-3 rounded-full inline-block shrink-0")
                    context_dot.style("background-color: #2563EB;")
                    with ui.column().classes("gap-0"):
                        context_title = ui.label(t("businesses.service_heading", request=request)).classes(
                            "text-xl font-bold text-slate-900"
                        )
                        context_subtitle = ui.label("").classes("text-xs text-slate-500")

                refresh_btn = ui.button(icon="refresh").props("flat round dense color=grey-7")

        banner_container = ui.row().classes("w-full")
        banner_container.visible = False

        content_container = ui.column().classes("w-full gap-4")
        with content_container:
            render_card_skeleton(lines=4)
            render_card_skeleton(lines=3)

        def _update_context_header() -> None:
            detail = state["detail"]
            if detail is None:
                context_title.text = t("businesses.service_heading", request=request)
                context_subtitle.text = t("businesses.empty_businesses", request=request)
                context_dot.style("background-color: #94A3B8;")
                return

            biz = detail.business
            selected_sl = next(
                (sl for sl in detail.service_lines if sl.id == state["service_line_id"]),
                None,
            )
            if selected_sl is not None:
                context_title.text = f"{biz.name} / {selected_sl.name}"
                context_dot.style(f"background-color: {_safe_hex(selected_sl.color)};")
            else:
                context_title.text = biz.name
                context_dot.style("background-color: #2563EB;")

            parts = [
                status_labels.get(biz.status, biz.status),
                tax_labels.get(biz.tax_type, biz.tax_type),
            ]
            if biz.biz_reg_no:
                parts.insert(0, biz.biz_reg_no)
            context_subtitle.text = " · ".join(parts)

        def _render_detail() -> None:
            banner_container.clear()
            content_container.clear()
            detail = state["detail"]
            _update_context_header()

            if detail is None:
                banner_container.visible = False
                with content_container:
                    with ui.card().classes("w-full p-8 bg-white border border-slate-200 items-center text-center"):
                        ui.icon("business", size="lg").classes("text-slate-300 mb-2")
                        ui.label(t("businesses.empty_businesses", request=request)).classes(
                            "text-sm text-slate-500"
                        )
                return

            biz = detail.business
            lock = detail.lock_status
            if lock.is_closed:
                banner_container.visible = True
                with banner_container:
                    with ui.card().classes("w-full p-3 border border-amber-300 bg-amber-50 shadow-none"):
                        with ui.row().classes("items-center gap-2 no-wrap"):
                            ui.icon("lock", color="warning").classes("text-xl shrink-0")
                            with ui.column().classes("gap-0"):
                                ui.label(t("businesses.closed_readonly_title", request=request)).classes(
                                    "text-sm font-bold text-amber-900"
                                )
                                ui.label(
                                    t(
                                        "businesses.closed_readonly_service_desc",
                                        request=request,
                                        closed_at=biz.closed_at.isoformat() if biz.closed_at else "-",
                                    )
                                ).classes("text-xs text-amber-800")
            else:
                banner_container.visible = False

            selected_sl_id = state["service_line_id"]
            with content_container:
                # 1. Basic Info Card
                with ui.card().classes("w-full p-5 bg-white border border-slate-200 shadow-sm"):
                    with ui.row().classes("w-full items-center justify-between gap-2 mb-3"):
                        ui.label(t("businesses.tab_basic", request=request)).classes(
                            "text-base font-semibold text-slate-900"
                        )
                        badge_cls = (
                            "bg-amber-50 text-amber-800 border-amber-200"
                            if biz.is_closed
                            else "bg-emerald-50 text-emerald-700 border-emerald-200"
                        )
                        ui.label(status_labels.get(biz.status, biz.status)).classes(
                            f"text-xs font-semibold px-2.5 py-0.5 rounded border {badge_cls}"
                        )

                    info_items = [
                        (t("businesses.field_biz_reg_no", request=request), biz.biz_reg_no or "-"),
                        (t("businesses.field_entity_type", request=request), entity_labels.get(biz.entity_type, biz.entity_type)),
                        (t("businesses.field_representative", request=request), biz.representative_name or "-"),
                        (t("businesses.field_tax_type", request=request), tax_labels.get(biz.tax_type, biz.tax_type)),
                        (t("businesses.field_opened_at", request=request), biz.opened_at.isoformat() if biz.opened_at else "-"),
                        (t("businesses.field_closed_at", request=request), biz.closed_at.isoformat() if biz.closed_at else "-"),
                    ]
                    with ui.grid(columns=2).classes("w-full gap-x-6 gap-y-2 md:grid-cols-3"):
                        for label_text, val in info_items:
                            with ui.column().classes("gap-0"):
                                ui.label(label_text).classes("text-xs text-slate-500")
                                ui.label(val).classes("text-sm font-medium text-slate-900")
                    if biz.address:
                        with ui.column().classes("gap-0 mt-3"):
                            ui.label(t("businesses.field_address", request=request)).classes("text-xs text-slate-500")
                            ui.label(biz.address).classes("text-sm text-slate-800")

                # 2. Service Lines + Industries
                with ui.grid(columns=1).classes("w-full gap-4 lg:grid-cols-2"):
                    with ui.card().classes("w-full p-5 bg-white border border-slate-200 shadow-sm"):
                        ui.label(t("businesses.tab_service_lines", request=request)).classes(
                            "text-base font-semibold text-slate-900 mb-3"
                        )
                        if not detail.service_lines:
                            ui.label(t("businesses.empty_service_lines", request=request)).classes(
                                "text-sm text-slate-400"
                            )
                        else:
                            with ui.column().classes("w-full gap-2"):
                                for sl in detail.service_lines:
                                    is_selected = sl.id == selected_sl_id
                                    row_cls = (
                                        "border-blue-400 bg-blue-50/50"
                                        if is_selected
                                        else "border-slate-200 bg-white"
                                    )
                                    with ui.row().classes(
                                        f"w-full items-center justify-between gap-2 p-2.5 rounded border {row_cls}"
                                    ):
                                        with ui.row().classes("items-center gap-2 min-w-0"):
                                            dot = ui.element("span").classes(
                                                "w-3 h-3 rounded-full shrink-0 inline-block"
                                            )
                                            dot.style(f"background-color: {_safe_hex(sl.color)};")
                                            with ui.column().classes("gap-0 min-w-0"):
                                                ui.label(sl.name).classes("text-sm font-medium text-slate-900")
                                                ui.label(f"{sl.code} · {sl.color}").classes(
                                                    "text-xs text-slate-500 font-mono"
                                                )
                                        active_label = (
                                            t("businesses.active_yes", request=request)
                                            if sl.is_active
                                            else t("businesses.active_no", request=request)
                                        )
                                        active_cls = (
                                            "bg-emerald-50 text-emerald-700"
                                            if sl.is_active
                                            else "bg-slate-100 text-slate-500"
                                        )
                                        ui.label(active_label).classes(
                                            f"text-xs px-2 py-0.5 rounded {active_cls}"
                                        )

                    with ui.card().classes("w-full p-5 bg-white border border-slate-200 shadow-sm"):
                        ui.label(t("businesses.tab_industries", request=request)).classes(
                            "text-base font-semibold text-slate-900 mb-3"
                        )
                        if not detail.industries:
                            ui.label(t("businesses.empty_industries", request=request)).classes(
                                "text-sm text-slate-400"
                            )
                        else:
                            with ui.column().classes("w-full gap-2"):
                                for ind in detail.industries:
                                    with ui.row().classes(
                                        "w-full items-center justify-between gap-2 p-2.5 rounded border border-slate-200"
                                    ):
                                        with ui.column().classes("gap-0"):
                                            ui.label(f"{ind.business_type} / {ind.business_item}").classes(
                                                "text-sm font-medium text-slate-900"
                                            )
                                            ui.label(
                                                f"{t('businesses.field_industry_code', request=request)}: {ind.industry_code}"
                                            ).classes("text-xs text-slate-500 font-mono")
                                        if ind.is_primary:
                                            ui.label(t("businesses.primary_badge", request=request)).classes(
                                                "text-xs font-semibold px-2 py-0.5 rounded bg-blue-50 text-blue-700"
                                            )

                # 3. Tax Histories + Payment Accounts (Masked Only)
                with ui.grid(columns=1).classes("w-full gap-4 lg:grid-cols-2"):
                    with ui.card().classes("w-full p-5 bg-white border border-slate-200 shadow-sm"):
                        ui.label(t("businesses.tab_tax_histories", request=request)).classes(
                            "text-base font-semibold text-slate-900 mb-3"
                        )
                        if not detail.tax_histories:
                            ui.label(t("businesses.empty_tax_histories", request=request)).classes(
                                "text-sm text-slate-400"
                            )
                        else:
                            with ui.column().classes("w-full gap-2"):
                                for th in detail.tax_histories:
                                    period_end = (
                                        th.effective_to.isoformat()
                                        if th.effective_to
                                        else t("businesses.period_current", request=request)
                                    )
                                    with ui.row().classes(
                                        "w-full items-center justify-between gap-2 p-2.5 rounded border border-slate-200"
                                    ):
                                        with ui.column().classes("gap-0"):
                                            ui.label(tax_labels.get(th.tax_type, th.tax_type)).classes(
                                                "text-sm font-medium text-slate-900"
                                            )
                                            ui.label(f"{th.effective_from.isoformat()} ~ {period_end}").classes(
                                                "text-xs text-slate-500 font-mono"
                                            )
                                        if th.note:
                                            ui.label(th.note).classes("text-xs text-slate-500 max-w-[180px] truncate")

                    with ui.card().classes("w-full p-5 bg-white border border-slate-200 shadow-sm"):
                        ui.label(t("businesses.tab_payment_accounts", request=request)).classes(
                            "text-base font-semibold text-slate-900 mb-3"
                        )
                        if not detail.payment_accounts:
                            ui.label(t("businesses.empty_payment_accounts", request=request)).classes(
                                "text-sm text-slate-400"
                            )
                        else:
                            with ui.column().classes("w-full gap-2"):
                                for acc in detail.payment_accounts:
                                    with ui.row().classes(
                                        "w-full items-center justify-between gap-2 p-2.5 rounded border border-slate-200"
                                    ):
                                        with ui.column().classes("gap-0"):
                                            title_text = acc.alias
                                            if acc.institution:
                                                title_text = f"{acc.alias} ({acc.institution})"
                                            ui.label(title_text).classes("text-sm font-medium text-slate-900")
                                            ui.label(acc.masked_number or "-").classes(
                                                "text-xs text-slate-500 font-mono"
                                            )
                                        ui.label(
                                            account_type_labels.get(acc.account_type, acc.account_type)
                                        ).classes(
                                            "text-xs px-2 py-0.5 rounded bg-slate-100 text-slate-700"
                                        )

        async def load_detail(target_biz_id: str | None) -> None:
            if not target_biz_id:
                state["detail"] = None
                _render_detail()
                return
            try:
                with loading_scope(refresh_btn):
                    detail = await get_business_detail(target_biz_id)
            except ServiceError as exc:
                notify_error(exc, request=request)
                return

            state["detail"] = detail
            state["business_id"] = detail.business.id

            sl_options: dict[str, str] = {"": t("businesses.service_line_all", request=request)}
            valid_sl_ids = set()
            for sl in detail.service_lines:
                sl_options[sl.id] = sl.name
                valid_sl_ids.add(sl.id)
            if state["service_line_id"] not in valid_sl_ids:
                state["service_line_id"] = ""

            sl_select.options = sl_options
            sl_select.value = state["service_line_id"]
            sl_select.update()

            _sync_query_params(state["business_id"], state["service_line_id"])
            _render_detail()

        async def load_all() -> None:
            try:
                with loading_scope(refresh_btn):
                    businesses = await list_businesses(include_closed=True)
            except ServiceError as exc:
                notify_error(exc, request=request)
                return

            state["businesses"] = businesses
            options: dict[str, str] = {}
            for biz in businesses:
                suffix = f" ({status_labels.get('closed', 'Closed')})" if biz.is_closed else ""
                options[biz.id] = f"{biz.name}{suffix}"
            biz_select.options = options

            if not businesses:
                state["business_id"] = ""
                state["service_line_id"] = ""
                biz_select.value = None
                biz_select.update()
                sl_select.options = {"": t("businesses.service_line_all", request=request)}
                sl_select.value = ""
                sl_select.update()
                _render_detail()
                return

            if state["business_id"] not in options:
                state["business_id"] = businesses[0].id
            biz_select.value = state["business_id"]
            biz_select.update()
            await load_detail(state["business_id"])

        async def handle_biz_change(e) -> None:
            new_id = str(e.value or "").strip()
            if not new_id or new_id == state["business_id"]:
                return
            state["business_id"] = new_id
            state["service_line_id"] = ""
            await load_detail(new_id)

        def handle_sl_change(e) -> None:
            new_sl = str(e.value or "").strip()
            if new_sl == state["service_line_id"]:
                return
            state["service_line_id"] = new_sl
            _sync_query_params(state["business_id"], state["service_line_id"])
            _render_detail()

        biz_select.on_value_change(handle_biz_change)
        sl_select.on_value_change(handle_sl_change)
        refresh_btn.on_click(load_all)

        ui.timer(0.01, load_all, once=True)
