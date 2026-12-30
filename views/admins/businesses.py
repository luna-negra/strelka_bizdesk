# import modules
from datetime import date
import json
import re
from urllib.parse import urlencode
from fastapi import Request
from pydantic import ValidationError
from strelka.authentications import is_two_factor_enabled
from strelka.exceptions import ServiceError, ServiceUnavailableError
from strelka.views import extract_error_message
from schemas.businesses import (
    BusinessCreateRequest,
    BusinessStatus,
    BusinessUnlockRequest,
    BusinessUpdateRequest,
    EntityType,
    IndustryCreateRequest,
    IndustryUpdateRequest,
    PaymentAccountCreateRequest,
    PaymentAccountRevealRequest,
    PaymentAccountType,
    PaymentAccountUpdateRequest,
    ServiceLineCreateRequest,
    ServiceLineUpdateRequest,
    TaxHistoryCreateRequest,
    TaxHistoryUpdateRequest,
    TaxType,
)
from services.businesses import (
    create_business,
    create_industry,
    create_payment_account,
    create_service_line,
    create_tax_history,
    delete_business,
    delete_industry,
    delete_payment_account,
    delete_service_line,
    delete_tax_history,
    get_business_detail,
    list_businesses,
    relock_closed_business,
    reveal_bank_account_number,
    unlock_closed_business,
    update_business,
    update_industry,
    update_payment_account,
    update_service_line,
    update_tax_history,
)
from services.users import get_my_profile
from . import (
    admin_layout,
    admin_page,
    confirm_dialog,
    get_request_user,
    loading_scope,
    notify_error,
    notify_success,
    render_card_skeleton,
    t,
    ui,
)

_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")


def _safe_hex(color: str | None) -> str:
    candidate = str(color or "").strip().upper()
    return candidate if _HEX_COLOR_RE.match(candidate) else "#2563EB"


def _parse_optional_date(raw: str | None) -> date | None:
    text = (raw or "").strip()
    if not text:
        return None
    return date.fromisoformat(text)


def _sync_admin_query_params(business_id: str | None) -> None:
    params: dict[str, str] = {}
    if business_id:
        params["business_id"] = business_id
    qs = urlencode(params)
    target = f"/admins/businesses?{qs}" if qs else "/admins/businesses"
    ui.run_javascript(f"window.history.replaceState(null, '', {json.dumps(target)});")


@admin_page("/businesses", permissions=("admin.businesses.view",))
async def admin_businesses_page(
    request: Request,
    business_id: str = "",
):
    current_admin = get_request_user(request)
    admin_id = current_admin.id if current_admin is not None else ""

    state: dict = {
        "business_id": (business_id or "").strip(),
        "businesses": [],
        "detail": None,
        "is_primary_admin": False,
        "active_tab": "basic",
    }

    entity_options = {
        EntityType.INDIVIDUAL.value: t("businesses.entity_individual", request=request),
        EntityType.CORPORATE.value: t("businesses.entity_corporate", request=request),
    }
    tax_options = {
        TaxType.SIMPLIFIED.value: t("businesses.tax_simplified", request=request),
        TaxType.GENERAL.value: t("businesses.tax_general", request=request),
        TaxType.EXEMPT.value: t("businesses.tax_exempt", request=request),
    }
    status_options = {
        BusinessStatus.ACTIVE.value: t("businesses.status_active", request=request),
        BusinessStatus.PAUSED.value: t("businesses.status_paused", request=request),
        BusinessStatus.CLOSED.value: t("businesses.status_closed", request=request),
    }
    pay_type_options = {
        PaymentAccountType.BANK.value: t("businesses.pay_type_bank", request=request),
        PaymentAccountType.CARD.value: t("businesses.pay_type_card", request=request),
        PaymentAccountType.CASH.value: t("businesses.pay_type_cash", request=request),
    }

    with admin_layout(title=t("businesses.admin_title", request=request), request=request):
        # Context Header + Business Switcher + New Business button
        with ui.card().classes("w-full p-4 bg-white border border-slate-200 shadow-sm"):
            with ui.row().classes("w-full items-center justify-between gap-4 flex-wrap"):
                with ui.row().classes("items-center gap-3 min-w-0"):
                    context_dot = ui.element("span").classes("w-3 h-3 rounded-full inline-block shrink-0")
                    context_dot.style("background-color: #2563EB;")
                    with ui.column().classes("gap-0 min-w-0"):
                        context_title = ui.label(t("businesses.admin_heading", request=request)).classes(
                            "text-xl font-bold text-slate-900"
                        )
                        context_subtitle = ui.label("").classes("text-xs text-slate-500")

                with ui.row().classes("items-center gap-2 flex-wrap"):
                    biz_select = ui.select(
                        options={},
                        value=None,
                        label=t("businesses.select_business", request=request),
                    ).props("outlined dense").classes("w-56")
                    new_biz_btn = ui.button(
                        t("businesses.new_business_btn", request=request),
                        icon="add",
                    ).props("color=primary no-caps")
                    refresh_btn = ui.button(icon="refresh").props("flat round dense color=grey-7")

        lock_banner = ui.row().classes("w-full")
        lock_banner.visible = False

        body_container = ui.column().classes("w-full gap-4")
        with body_container:
            render_card_skeleton(lines=5)

        def _update_header() -> None:
            detail = state["detail"]
            if detail is None:
                context_title.text = t("businesses.admin_heading", request=request)
                context_subtitle.text = t("businesses.empty_businesses", request=request)
                context_dot.style("background-color: #94A3B8;")
                return
            biz = detail.business
            context_title.text = biz.name
            context_dot.style("background-color: #2563EB;")
            parts = [
                status_options.get(biz.status, biz.status),
                tax_options.get(biz.tax_type, biz.tax_type),
            ]
            if biz.biz_reg_no:
                parts.insert(0, biz.biz_reg_no)
            context_subtitle.text = " · ".join(parts)

        # --- Dialogs ---

        def open_create_business_dialog() -> None:
            with ui.dialog() as dialog, ui.card().classes("w-full max-w-lg p-6"):
                ui.label(t("businesses.new_business_title", request=request)).classes(
                    "text-lg font-bold text-slate-900 mb-3"
                )
                with ui.column().classes("w-full gap-3"):
                    name_in = ui.input(t("businesses.field_name", request=request)).props("outlined dense").classes("w-full")
                    reg_in = ui.input(
                        t("businesses.field_biz_reg_no", request=request),
                        placeholder="123-45-67890",
                    ).props("outlined dense maxlength=12").classes("w-full")
                    ui.label(t("businesses.biz_reg_no_hint", request=request)).classes(
                        "text-xs text-slate-500 -mt-2"
                    )
                    with ui.grid(columns=2).classes("w-full gap-3"):
                        entity_in = ui.select(
                            options=entity_options,
                            value=EntityType.INDIVIDUAL.value,
                            label=t("businesses.field_entity_type", request=request),
                        ).props("outlined dense").classes("w-full")
                        tax_in = ui.select(
                            options=tax_options,
                            value=TaxType.SIMPLIFIED.value,
                            label=t("businesses.field_tax_type", request=request),
                        ).props("outlined dense").classes("w-full")
                    rep_in = ui.input(t("businesses.field_representative", request=request)).props("outlined dense").classes("w-full")
                    with ui.grid(columns=2).classes("w-full gap-3"):
                        opened_in = ui.input(
                            t("businesses.field_opened_at", request=request),
                            placeholder="YYYY-MM-DD",
                        ).props("outlined dense type=date").classes("w-full")
                        status_in = ui.select(
                            options=status_options,
                            value=BusinessStatus.ACTIVE.value,
                            label=t("businesses.field_status", request=request),
                        ).props("outlined dense").classes("w-full")
                    addr_in = ui.input(t("businesses.field_address", request=request)).props("outlined dense").classes("w-full")
                    note_in = ui.textarea(t("businesses.field_note", request=request)).props("outlined dense rows=2").classes("w-full")
                    err_label = ui.label("").classes("text-xs text-red-600")
                    err_label.visible = False

                async def _submit() -> None:
                    err_label.visible = False
                    try:
                        payload = BusinessCreateRequest(
                            name=(name_in.value or "").strip(),
                            biz_reg_no=(reg_in.value or "").strip() or None,
                            entity_type=EntityType(str(entity_in.value)),
                            representative_name=(rep_in.value or "").strip() or None,
                            tax_type=TaxType(str(tax_in.value)),
                            opened_at=_parse_optional_date(opened_in.value),
                            status=BusinessStatus(str(status_in.value)),
                            address=(addr_in.value or "").strip() or None,
                            note=(note_in.value or "").strip() or None,
                        )
                        with loading_scope(save_btn):
                            created = await create_business(payload)
                    except (ValueError, ValidationError, ServiceError) as exc:
                        err_label.text = extract_error_message(exc, request=request)
                        err_label.visible = True
                        if isinstance(exc, ServiceUnavailableError):
                            notify_error(err_label.text, request=request)
                        return
                    notify_success(t("businesses.saved_msg", request=request))
                    dialog.close()
                    state["business_id"] = created.id
                    await load_all()

                with ui.row().classes("w-full justify-end gap-2 mt-4"):
                    ui.button(t("common.cancel", request=request), on_click=dialog.close).props("flat color=grey-7 no-caps")
                    save_btn = ui.button(t("common.save", request=request), on_click=_submit).props("color=primary no-caps")
            dialog.open()

        def open_unlock_dialog(biz_id: str, biz_name: str) -> None:
            two_factor_on = is_two_factor_enabled()
            with ui.dialog() as dialog, ui.card().classes("w-full max-w-md p-6"):
                ui.label(t("businesses.unlock_dialog_title", request=request)).classes(
                    "text-lg font-bold text-amber-900 mb-1"
                )
                ui.label(t("businesses.unlock_dialog_desc", request=request, name=biz_name)).classes(
                    "text-xs text-slate-600 mb-3"
                )
                with ui.column().classes("w-full gap-3"):
                    pw_in = ui.input(
                        t("profile.current_pw", request=request),
                        password=True,
                        password_toggle_button=True,
                    ).props("outlined dense").classes("w-full")
                    totp_in = None
                    if two_factor_on:
                        totp_in = ui.input(
                            t("auth.two_factor_code_label", request=request),
                            placeholder="123456",
                        ).props("outlined dense maxlength=12 inputmode=numeric").classes("w-full")
                    duration_in = ui.number(
                        t("businesses.unlock_duration_label", request=request),
                        value=30,
                        min=5,
                        max=60,
                        step=5,
                    ).props("outlined dense").classes("w-full")
                    reason_in = ui.input(
                        t("businesses.unlock_reason_label", request=request),
                        placeholder=t("businesses.unlock_reason_placeholder", request=request),
                    ).props("outlined dense").classes("w-full")
                    err_label = ui.label("").classes("text-xs text-red-600")
                    err_label.visible = False

                async def _submit() -> None:
                    err_label.visible = False
                    try:
                        payload = BusinessUnlockRequest(
                            current_password=pw_in.value or "",
                            totp_code=(totp_in.value or "").strip() or None if totp_in else None,
                            reason=(reason_in.value or "").strip(),
                            duration_minutes=int(duration_in.value or 30),
                        )
                        with loading_scope(submit_btn):
                            await unlock_closed_business(biz_id, payload, admin_id=admin_id)
                    except (ValueError, ValidationError, ServiceError) as exc:
                        err_label.text = extract_error_message(exc, request=request)
                        err_label.visible = True
                        if isinstance(exc, ServiceUnavailableError):
                            notify_error(err_label.text, request=request)
                        return
                    notify_success(t("businesses.unlock_done_msg", request=request))
                    dialog.close()
                    await load_all()

                with ui.row().classes("w-full justify-end gap-2 mt-4"):
                    ui.button(t("common.cancel", request=request), on_click=dialog.close).props("flat color=grey-7 no-caps")
                    submit_btn = ui.button(
                        t("businesses.unlock_confirm_btn", request=request),
                        on_click=_submit,
                    ).props("color=warning no-caps")
            dialog.open()

        def open_tax_dialog(biz_id: str, existing=None) -> None:
            is_edit = existing is not None
            with ui.dialog() as dialog, ui.card().classes("w-full max-w-md p-6"):
                ui.label(
                    t("businesses.tax_edit_title" if is_edit else "businesses.tax_add_title", request=request)
                ).classes("text-lg font-bold text-slate-900 mb-1")
                if not is_edit:
                    ui.label(t("businesses.tax_autoclose_hint", request=request)).classes(
                        "text-xs text-slate-500 mb-3"
                    )
                with ui.column().classes("w-full gap-3"):
                    tax_in = ui.select(
                        options=tax_options,
                        value=existing.tax_type if is_edit else TaxType.GENERAL.value,
                        label=t("businesses.field_tax_type", request=request),
                    ).props("outlined dense").classes("w-full")
                    from_in = ui.input(
                        t("businesses.field_effective_from", request=request),
                        value=existing.effective_from.isoformat() if is_edit else date.today().isoformat(),
                    ).props("outlined dense type=date").classes("w-full")
                    to_in = ui.input(
                        t("businesses.field_effective_to", request=request),
                        value=existing.effective_to.isoformat() if (is_edit and existing.effective_to) else "",
                    ).props("outlined dense type=date clearable").classes("w-full")
                    note_in = ui.input(
                        t("businesses.field_note", request=request),
                        value=existing.note or "" if is_edit else "",
                    ).props("outlined dense").classes("w-full")
                    err_label = ui.label("").classes("text-xs text-red-600")
                    err_label.visible = False

                async def _submit() -> None:
                    err_label.visible = False
                    try:
                        eff_from = _parse_optional_date(from_in.value)
                        if eff_from is None:
                            raise ValueError(t("businesses.field_effective_from", request=request))
                        eff_to = _parse_optional_date(to_in.value)
                        with loading_scope(save_btn):
                            if is_edit:
                                await update_tax_history(
                                    biz_id,
                                    existing.id,
                                    TaxHistoryUpdateRequest(
                                        tax_type=TaxType(str(tax_in.value)),
                                        effective_from=eff_from,
                                        effective_to=eff_to,
                                        note=(note_in.value or "").strip() or None,
                                    ),
                                )
                            else:
                                await create_tax_history(
                                    biz_id,
                                    TaxHistoryCreateRequest(
                                        tax_type=TaxType(str(tax_in.value)),
                                        effective_from=eff_from,
                                        effective_to=eff_to,
                                        note=(note_in.value or "").strip() or None,
                                    ),
                                )
                    except (ValueError, ValidationError, ServiceError) as exc:
                        err_label.text = extract_error_message(exc, request=request)
                        err_label.visible = True
                        if isinstance(exc, ServiceUnavailableError):
                            notify_error(err_label.text, request=request)
                        return
                    notify_success(t("businesses.saved_msg", request=request))
                    dialog.close()
                    await load_all()

                with ui.row().classes("w-full justify-end gap-2 mt-4"):
                    ui.button(t("common.cancel", request=request), on_click=dialog.close).props("flat color=grey-7 no-caps")
                    save_btn = ui.button(t("common.save", request=request), on_click=_submit).props("color=primary no-caps")
            dialog.open()

        def open_industry_dialog(biz_id: str, existing=None) -> None:
            is_edit = existing is not None
            with ui.dialog() as dialog, ui.card().classes("w-full max-w-md p-6"):
                ui.label(
                    t("businesses.industry_edit_title" if is_edit else "businesses.industry_add_title", request=request)
                ).classes("text-lg font-bold text-slate-900 mb-1")
                ui.label(t("businesses.industry_manual_hint", request=request)).classes(
                    "text-xs text-slate-500 mb-3"
                )
                with ui.column().classes("w-full gap-3"):
                    code_in = ui.input(
                        t("businesses.field_industry_code", request=request),
                        value=existing.industry_code if is_edit else "",
                        placeholder="e.g. 56111",
                    ).props("outlined dense").classes("w-full")
                    type_in = ui.input(
                        t("businesses.field_business_type", request=request),
                        value=existing.business_type if is_edit else "",
                    ).props("outlined dense").classes("w-full")
                    item_in = ui.input(
                        t("businesses.field_business_item", request=request),
                        value=existing.business_item if is_edit else "",
                    ).props("outlined dense").classes("w-full")
                    primary_in = ui.switch(
                        t("businesses.field_is_primary", request=request),
                        value=bool(existing.is_primary) if is_edit else False,
                    )
                    note_in = ui.input(
                        t("businesses.field_note", request=request),
                        value=existing.note or "" if is_edit else "",
                    ).props("outlined dense").classes("w-full")
                    err_label = ui.label("").classes("text-xs text-red-600")
                    err_label.visible = False

                async def _submit() -> None:
                    err_label.visible = False
                    try:
                        with loading_scope(save_btn):
                            if is_edit:
                                await update_industry(
                                    biz_id,
                                    existing.id,
                                    IndustryUpdateRequest(
                                        industry_code=(code_in.value or "").strip(),
                                        business_type=(type_in.value or "").strip(),
                                        business_item=(item_in.value or "").strip(),
                                        is_primary=bool(primary_in.value),
                                        note=(note_in.value or "").strip() or None,
                                    ),
                                )
                            else:
                                await create_industry(
                                    biz_id,
                                    IndustryCreateRequest(
                                        industry_code=(code_in.value or "").strip(),
                                        business_type=(type_in.value or "").strip(),
                                        business_item=(item_in.value or "").strip(),
                                        is_primary=bool(primary_in.value),
                                        note=(note_in.value or "").strip() or None,
                                    ),
                                )
                    except (ValidationError, ServiceError) as exc:
                        err_label.text = extract_error_message(exc, request=request)
                        err_label.visible = True
                        if isinstance(exc, ServiceUnavailableError):
                            notify_error(err_label.text, request=request)
                        return
                    notify_success(t("businesses.saved_msg", request=request))
                    dialog.close()
                    await load_all()

                with ui.row().classes("w-full justify-end gap-2 mt-4"):
                    ui.button(t("common.cancel", request=request), on_click=dialog.close).props("flat color=grey-7 no-caps")
                    save_btn = ui.button(t("common.save", request=request), on_click=_submit).props("color=primary no-caps")
            dialog.open()

        def open_service_line_dialog(biz_id: str, existing=None) -> None:
            is_edit = existing is not None
            with ui.dialog() as dialog, ui.card().classes("w-full max-w-md p-6"):
                ui.label(
                    t("businesses.sl_edit_title" if is_edit else "businesses.sl_add_title", request=request)
                ).classes("text-lg font-bold text-slate-900 mb-3")
                with ui.column().classes("w-full gap-3"):
                    name_in = ui.input(
                        t("businesses.field_sl_name", request=request),
                        value=existing.name if is_edit else "",
                    ).props("outlined dense").classes("w-full")
                    code_in = ui.input(
                        t("businesses.field_sl_code", request=request),
                        value=existing.code if is_edit else "",
                        placeholder="e.g. online-shop",
                    ).props("outlined dense").classes("w-full")
                    color_in = ui.color_input(
                        label=t("businesses.field_sl_color", request=request),
                        value=_safe_hex(existing.color if is_edit else "#2563EB"),
                    ).props("outlined dense").classes("w-full")
                    sort_in = ui.number(
                        t("businesses.field_sort_order", request=request),
                        value=existing.sort_order if is_edit else 10,
                        min=0,
                        max=9999,
                        step=10,
                    ).props("outlined dense").classes("w-full")
                    ui.label(t("businesses.sort_order_hint", request=request)).classes("text-xs text-slate-500 -mt-2")
                    desc_in = ui.input(
                        t("businesses.field_description", request=request),
                        value=existing.description or "" if is_edit else "",
                    ).props("outlined dense").classes("w-full")
                    active_in = ui.switch(
                        t("businesses.field_is_active", request=request),
                        value=bool(existing.is_active) if is_edit else True,
                    )
                    err_label = ui.label("").classes("text-xs text-red-600")
                    err_label.visible = False

                async def _submit() -> None:
                    err_label.visible = False
                    try:
                        with loading_scope(save_btn):
                            if is_edit:
                                await update_service_line(
                                    biz_id,
                                    existing.id,
                                    ServiceLineUpdateRequest(
                                        name=(name_in.value or "").strip(),
                                        code=(code_in.value or "").strip().lower(),
                                        color=str(color_in.value or "#2563EB").strip().upper(),
                                        description=(desc_in.value or "").strip() or None,
                                        sort_order=int(sort_in.value or 0),
                                        is_active=bool(active_in.value),
                                    ),
                                )
                            else:
                                await create_service_line(
                                    biz_id,
                                    ServiceLineCreateRequest(
                                        name=(name_in.value or "").strip(),
                                        code=(code_in.value or "").strip().lower(),
                                        color=str(color_in.value or "#2563EB").strip().upper(),
                                        description=(desc_in.value or "").strip() or None,
                                        sort_order=int(sort_in.value or 0),
                                        is_active=bool(active_in.value),
                                    ),
                                )
                    except (ValueError, ValidationError, ServiceError) as exc:
                        err_label.text = extract_error_message(exc, request=request)
                        err_label.visible = True
                        if isinstance(exc, ServiceUnavailableError):
                            notify_error(err_label.text, request=request)
                        return
                    notify_success(t("businesses.saved_msg", request=request))
                    dialog.close()
                    await load_all()

                with ui.row().classes("w-full justify-end gap-2 mt-4"):
                    ui.button(t("common.cancel", request=request), on_click=dialog.close).props("flat color=grey-7 no-caps")
                    save_btn = ui.button(t("common.save", request=request), on_click=_submit).props("color=primary no-caps")
            dialog.open()

        def open_payment_account_dialog(biz_id: str, existing=None) -> None:
            is_edit = existing is not None
            initial_type = existing.account_type if is_edit else PaymentAccountType.BANK.value
            with ui.dialog() as dialog, ui.card().classes("w-full max-w-md p-6"):
                ui.label(
                    t("businesses.pay_edit_title" if is_edit else "businesses.pay_add_title", request=request)
                ).classes("text-lg font-bold text-slate-900 mb-2")

                with ui.column().classes("w-full gap-3"):
                    type_in = ui.select(
                        options=pay_type_options,
                        value=initial_type,
                        label=t("businesses.field_pay_type", request=request),
                    ).props("outlined dense" + (" readonly" if is_edit else "")).classes("w-full")
                    alias_in = ui.input(
                        t("businesses.field_pay_alias", request=request),
                        value=existing.alias if is_edit else "",
                    ).props("outlined dense").classes("w-full")
                    inst_in = ui.input(
                        t("businesses.field_institution", request=request),
                        value=existing.institution or "" if is_edit else "",
                    ).props("outlined dense").classes("w-full")

                    bank_box = ui.column().classes("w-full gap-3")
                    with bank_box:
                        holder_in = ui.input(
                            t("businesses.field_account_holder", request=request),
                            value=existing.account_holder or "" if is_edit else "",
                        ).props("outlined dense").classes("w-full")
                        bank_num_in = ui.input(
                            t("businesses.field_bank_number", request=request),
                            placeholder=t("businesses.bank_number_placeholder", request=request),
                            password=True,
                            password_toggle_button=True,
                        ).props("outlined dense").classes("w-full")
                        ui.label(t("businesses.bank_encrypt_hint", request=request)).classes(
                            "text-xs text-slate-500 -mt-2"
                        )

                    card_box = ui.column().classes("w-full gap-3")
                    with card_box:
                        brand_in = ui.input(
                            t("businesses.field_card_brand", request=request),
                            value=existing.card_brand or "" if is_edit else "",
                            placeholder="Visa / Mastercard / 국내전용",
                        ).props("outlined dense").classes("w-full")
                        billing_in = ui.number(
                            t("businesses.field_billing_day", request=request),
                            value=existing.billing_day if (is_edit and existing.billing_day) else None,
                            min=1,
                            max=31,
                        ).props("outlined dense clearable").classes("w-full")
                        card_mask_in = ui.input(
                            t("businesses.field_card_last4", request=request),
                            value=existing.masked_number or "" if is_edit else "",
                            placeholder="****-****-****-1234",
                        ).props("outlined dense").classes("w-full")
                        with ui.card().classes("w-full p-2.5 bg-amber-50 border border-amber-200 shadow-none"):
                            ui.label(t("businesses.card_mask_only_warning", request=request)).classes(
                                "text-xs text-amber-900"
                            )

                    preset_in = ui.input(
                        t("businesses.field_import_preset", request=request),
                        value=existing.import_preset or "" if is_edit else "",
                    ).props("outlined dense").classes("w-full")
                    with ui.row().classes("w-full gap-4"):
                        default_in = ui.switch(
                            t("businesses.field_is_default", request=request),
                            value=bool(existing.is_default) if is_edit else False,
                        )
                        active_in = ui.switch(
                            t("businesses.field_is_active", request=request),
                            value=bool(existing.is_active) if is_edit else True,
                        )
                    note_in = ui.input(
                        t("businesses.field_note", request=request),
                        value=existing.note or "" if is_edit else "",
                    ).props("outlined dense").classes("w-full")
                    err_label = ui.label("").classes("text-xs text-red-600")
                    err_label.visible = False

                def _sync_type_boxes() -> None:
                    cur = str(type_in.value or "")
                    bank_box.visible = cur == PaymentAccountType.BANK.value
                    card_box.visible = cur == PaymentAccountType.CARD.value

                type_in.on_value_change(lambda _e: _sync_type_boxes())
                _sync_type_boxes()

                async def _submit() -> None:
                    err_label.visible = False
                    acc_type = PaymentAccountType(str(type_in.value))
                    raw_bank_num = (bank_num_in.value or "").strip() or None
                    raw_card_mask = (card_mask_in.value or "").strip() or None
                    billing_val = int(billing_in.value) if billing_in.value is not None else None
                    try:
                        with loading_scope(save_btn):
                            if is_edit:
                                update_kwargs: dict = {
                                    "alias": (alias_in.value or "").strip(),
                                    "institution": (inst_in.value or "").strip() or None,
                                    "account_holder": (holder_in.value or "").strip() or None
                                    if acc_type == PaymentAccountType.BANK
                                    else None,
                                    "card_brand": (brand_in.value or "").strip() or None
                                    if acc_type == PaymentAccountType.CARD
                                    else None,
                                    "billing_day": billing_val if acc_type == PaymentAccountType.CARD else None,
                                    "import_preset": (preset_in.value or "").strip() or None,
                                    "is_default": bool(default_in.value),
                                    "is_active": bool(active_in.value),
                                    "note": (note_in.value or "").strip() or None,
                                }
                                if acc_type == PaymentAccountType.BANK and raw_bank_num:
                                    update_kwargs["account_number"] = raw_bank_num
                                elif acc_type == PaymentAccountType.CARD and raw_card_mask != (existing.masked_number or None):
                                    update_kwargs["masked_number"] = raw_card_mask
                                await update_payment_account(
                                    biz_id,
                                    existing.id,
                                    PaymentAccountUpdateRequest(**update_kwargs),
                                )
                            else:
                                await create_payment_account(
                                    biz_id,
                                    PaymentAccountCreateRequest(
                                        account_type=acc_type,
                                        alias=(alias_in.value or "").strip(),
                                        institution=(inst_in.value or "").strip() or None,
                                        account_holder=(holder_in.value or "").strip() or None
                                        if acc_type == PaymentAccountType.BANK
                                        else None,
                                        card_brand=(brand_in.value or "").strip() or None
                                        if acc_type == PaymentAccountType.CARD
                                        else None,
                                        billing_day=billing_val if acc_type == PaymentAccountType.CARD else None,
                                        account_number=raw_bank_num if acc_type == PaymentAccountType.BANK else None,
                                        masked_number=raw_card_mask if acc_type == PaymentAccountType.CARD else None,
                                        import_preset=(preset_in.value or "").strip() or None,
                                        is_default=bool(default_in.value),
                                        is_active=bool(active_in.value),
                                        note=(note_in.value or "").strip() or None,
                                    ),
                                )
                    except (ValueError, ValidationError, ServiceError) as exc:
                        err_label.text = extract_error_message(exc, request=request)
                        err_label.visible = True
                        if isinstance(exc, ServiceUnavailableError):
                            notify_error(err_label.text, request=request)
                        return
                    notify_success(t("businesses.saved_msg", request=request))
                    dialog.close()
                    await load_all()

                with ui.row().classes("w-full justify-end gap-2 mt-4"):
                    ui.button(t("common.cancel", request=request), on_click=dialog.close).props("flat color=grey-7 no-caps")
                    save_btn = ui.button(t("common.save", request=request), on_click=_submit).props("color=primary no-caps")
            dialog.open()

        def open_reveal_dialog(biz_id: str, acc) -> None:
            two_factor_on = is_two_factor_enabled()
            reveal_state = {"timer": None, "remaining": 0}
            with ui.dialog() as dialog, ui.card().classes("w-full max-w-md p-6"):
                ui.label(t("businesses.reveal_dialog_title", request=request)).classes(
                    "text-lg font-bold text-slate-900 mb-1"
                )
                ui.label(t("businesses.reveal_dialog_desc", request=request, alias=acc.alias)).classes(
                    "text-xs text-slate-600 mb-3"
                )
                dialog_body = ui.column().classes("w-full gap-3")

                def _cleanup() -> None:
                    timer_obj = reveal_state.get("timer")
                    if timer_obj is not None:
                        timer_obj.cancel()
                        reveal_state["timer"] = None

                dialog.on("hide", _cleanup)

                with dialog_body:
                    pw_in = ui.input(
                        t("profile.current_pw", request=request),
                        password=True,
                        password_toggle_button=True,
                    ).props("outlined dense").classes("w-full")
                    totp_in = None
                    if two_factor_on:
                        totp_in = ui.input(
                            t("auth.two_factor_code_label", request=request),
                            placeholder="123456",
                        ).props("outlined dense maxlength=12 inputmode=numeric").classes("w-full")
                    err_label = ui.label("").classes("text-xs text-red-600")
                    err_label.visible = False

                    async def _submit_reveal() -> None:
                        err_label.visible = False
                        try:
                            payload = PaymentAccountRevealRequest(
                                current_password=pw_in.value or "",
                                totp_code=(totp_in.value or "").strip() or None if totp_in else None,
                            )
                            with loading_scope(reveal_btn):
                                res = await reveal_bank_account_number(
                                    biz_id,
                                    acc.id,
                                    payload,
                                    admin_id=admin_id,
                                )
                        except (ValidationError, ServiceError) as exc:
                            err_label.text = extract_error_message(exc, request=request)
                            err_label.visible = True
                            if isinstance(exc, ServiceUnavailableError):
                                notify_error(err_label.text, request=request)
                            return

                        reveal_state["remaining"] = int(res.expires_in_seconds or 30)
                        dialog_body.clear()
                        with dialog_body:
                            num_out = ui.input(
                                t("businesses.revealed_number_label", request=request),
                                value=res.account_number,
                            ).props("outlined dense readonly").classes("w-full font-mono text-base")
                            countdown_label = ui.label(
                                t(
                                    "businesses.reveal_countdown",
                                    request=request,
                                    seconds=reveal_state["remaining"],
                                )
                            ).classes("text-xs font-semibold text-amber-800")

                            def _tick() -> None:
                                reveal_state["remaining"] -= 1
                                if reveal_state["remaining"] <= 0:
                                    num_out.value = ""
                                    _cleanup()
                                    dialog.close()
                                    return
                                countdown_label.text = t(
                                    "businesses.reveal_countdown",
                                    request=request,
                                    seconds=reveal_state["remaining"],
                                )

                            reveal_state["timer"] = ui.timer(1.0, _tick)
                            with ui.row().classes("w-full justify-end mt-2"):
                                ui.button(t("common.close", request=request), on_click=dialog.close).props(
                                    "color=primary no-caps"
                                )

                    with ui.row().classes("w-full justify-end gap-2 mt-2"):
                        ui.button(t("common.cancel", request=request), on_click=dialog.close).props(
                            "flat color=grey-7 no-caps"
                        )
                        reveal_btn = ui.button(
                            t("businesses.reveal_confirm_btn", request=request),
                            on_click=_submit_reveal,
                        ).props("color=primary no-caps")
            dialog.open()

        # --- Main Render ---

        def _render_detail() -> None:
            lock_banner.clear()
            body_container.clear()
            detail = state["detail"]
            _update_header()

            if detail is None:
                lock_banner.visible = False
                with body_container:
                    with ui.card().classes("w-full p-8 bg-white border border-slate-200 items-center text-center gap-3"):
                        ui.icon("storefront", size="lg").classes("text-slate-300")
                        ui.label(t("businesses.empty_businesses", request=request)).classes("text-sm text-slate-500")
                        ui.button(
                            t("businesses.new_business_btn", request=request),
                            icon="add",
                            on_click=open_create_business_dialog,
                        ).props("color=primary no-caps")
                return

            biz = detail.business
            lock = detail.lock_status
            read_only = bool(lock.is_read_only)
            is_primary = bool(state["is_primary_admin"])

            # Closed / Temporary-Unlock Banner
            if lock.is_closed:
                lock_banner.visible = True
                with lock_banner:
                    if lock.is_unlocked:
                        expires_text = (
                            lock.unlock_expires_at.strftime("%Y-%m-%d %H:%M")
                            if lock.unlock_expires_at
                            else "-"
                        )
                        with ui.card().classes("w-full p-3 border-2 border-orange-400 bg-orange-50 shadow-none"):
                            with ui.row().classes("w-full items-center justify-between gap-3 flex-wrap"):
                                with ui.row().classes("items-center gap-2 no-wrap"):
                                    ui.icon("lock_open", color="warning").classes("text-xl shrink-0")
                                    with ui.column().classes("gap-0"):
                                        ui.label(
                                            t("businesses.unlocked_banner_title", request=request, expires=expires_text)
                                        ).classes("text-sm font-bold text-orange-900")
                                        ui.label(
                                            t(
                                                "businesses.unlocked_banner_desc",
                                                request=request,
                                                by=lock.unlocked_by or "-",
                                                reason=lock.unlock_reason or "-",
                                            )
                                        ).classes("text-xs text-orange-800")
                                if is_primary:
                                    async def _handle_relock() -> None:
                                        try:
                                            await relock_closed_business(biz.id, admin_id=admin_id)
                                        except ServiceError as exc:
                                            notify_error(exc, request=request)
                                            return
                                        notify_success(t("businesses.relock_done_msg", request=request))
                                        await load_all()

                                    ui.button(
                                        t("businesses.relock_btn", request=request),
                                        icon="lock",
                                        on_click=_handle_relock,
                                    ).props("color=negative outline dense no-caps")
                    else:
                        with ui.card().classes("w-full p-3 border-2 border-amber-400 bg-amber-50 shadow-none"):
                            with ui.row().classes("w-full items-center justify-between gap-3 flex-wrap"):
                                with ui.row().classes("items-center gap-2 no-wrap"):
                                    ui.icon("lock", color="warning").classes("text-xl shrink-0")
                                    with ui.column().classes("gap-0"):
                                        ui.label(t("businesses.closed_readonly_title", request=request)).classes(
                                            "text-sm font-bold text-amber-900"
                                        )
                                        ui.label(
                                            t(
                                                "businesses.closed_readonly_admin_desc",
                                                request=request,
                                                closed_at=biz.closed_at.isoformat() if biz.closed_at else "-",
                                            )
                                        ).classes("text-xs text-amber-800")
                                if is_primary:
                                    ui.button(
                                        t("businesses.unlock_btn", request=request),
                                        icon="lock_open",
                                        on_click=lambda: open_unlock_dialog(biz.id, biz.name),
                                    ).props("color=warning dense no-caps")
            else:
                lock_banner.visible = False

            with body_container:
                with ui.card().classes("w-full p-4 bg-white border border-slate-200 shadow-sm"):
                    tabs = ui.tabs(value=state["active_tab"]).classes("w-full text-slate-700").props("align=left no-caps dense")
                    with tabs:
                        ui.tab("basic", label=t("businesses.tab_basic", request=request), icon="business")
                        ui.tab("tax", label=t("businesses.tab_tax_histories", request=request), icon="receipt_long")
                        ui.tab("industries", label=t("businesses.tab_industries", request=request), icon="category")
                        ui.tab("service_lines", label=t("businesses.tab_service_lines", request=request), icon="palette")
                        ui.tab("payments", label=t("businesses.tab_payment_accounts", request=request), icon="account_balance")

                    def _track_tab(e) -> None:
                        if e.value:
                            state["active_tab"] = str(e.value)

                    tabs.on_value_change(_track_tab)

                    with ui.tab_panels(tabs, value=state["active_tab"]).classes("w-full pt-3"):
                        # 1. Basic Info Tab
                        with ui.tab_panel("basic").classes("p-0"):
                            with ui.grid(columns=1).classes("w-full gap-3 md:grid-cols-2"):
                                b_name = ui.input(t("businesses.field_name", request=request), value=biz.name).props(
                                    "outlined dense"
                                ).classes("w-full")
                                b_reg = ui.input(
                                    t("businesses.field_biz_reg_no", request=request),
                                    value=biz.biz_reg_no or "",
                                ).props("outlined dense").classes("w-full")
                                b_entity = ui.select(
                                    options=entity_options,
                                    value=biz.entity_type,
                                    label=t("businesses.field_entity_type", request=request),
                                ).props("outlined dense").classes("w-full")
                                b_rep = ui.input(
                                    t("businesses.field_representative", request=request),
                                    value=biz.representative_name or "",
                                ).props("outlined dense").classes("w-full")
                                b_tax = ui.select(
                                    options=tax_options,
                                    value=biz.tax_type,
                                    label=t("businesses.field_tax_type", request=request),
                                ).props("outlined dense").classes("w-full")
                                b_status = ui.select(
                                    options=status_options,
                                    value=biz.status,
                                    label=t("businesses.field_status", request=request),
                                ).props("outlined dense").classes("w-full")
                                b_opened = ui.input(
                                    t("businesses.field_opened_at", request=request),
                                    value=biz.opened_at.isoformat() if biz.opened_at else "",
                                ).props("outlined dense type=date").classes("w-full")
                                b_closed = ui.input(
                                    t("businesses.field_closed_at", request=request),
                                    value=biz.closed_at.isoformat() if biz.closed_at else "",
                                ).props("outlined dense type=date clearable").classes("w-full")
                            b_addr = ui.input(
                                t("businesses.field_address", request=request),
                                value=biz.address or "",
                            ).props("outlined dense").classes("w-full mt-3")
                            b_note = ui.textarea(
                                t("businesses.field_note", request=request),
                                value=biz.note or "",
                            ).props("outlined dense rows=2").classes("w-full mt-3")

                            for widget in (b_name, b_reg, b_entity, b_rep, b_tax, b_status, b_opened, b_closed, b_addr, b_note):
                                widget.enabled = not read_only

                            async def _save_basic() -> None:
                                try:
                                    payload = BusinessUpdateRequest(
                                        name=(b_name.value or "").strip(),
                                        biz_reg_no=(b_reg.value or "").strip() or None,
                                        entity_type=EntityType(str(b_entity.value)),
                                        representative_name=(b_rep.value or "").strip() or None,
                                        tax_type=TaxType(str(b_tax.value)),
                                        status=BusinessStatus(str(b_status.value)),
                                        opened_at=_parse_optional_date(b_opened.value),
                                        closed_at=_parse_optional_date(b_closed.value),
                                        address=(b_addr.value or "").strip() or None,
                                        note=(b_note.value or "").strip() or None,
                                    )
                                    with loading_scope(save_basic_btn):
                                        await update_business(biz.id, payload)
                                except (ValueError, ValidationError, ServiceError) as exc:
                                    notify_error(exc, request=request)
                                    return
                                notify_success(t("businesses.saved_msg", request=request))
                                await load_all()

                            async def _delete_biz() -> None:
                                confirmed = await confirm_dialog(
                                    t("businesses.delete_business_title", request=request),
                                    t("businesses.delete_business_msg", request=request, name=biz.name),
                                    confirm_label=t("common.delete", request=request),
                                    cancel_label=t("common.cancel", request=request),
                                    confirm_color="negative",
                                )
                                if not confirmed:
                                    return
                                try:
                                    await delete_business(biz.id)
                                except ServiceError as exc:
                                    notify_error(exc, request=request)
                                    return
                                notify_success(t("businesses.deleted_msg", request=request))
                                state["business_id"] = ""
                                state["service_line_id"] = ""
                                await load_all()

                            with ui.row().classes("w-full justify-between items-center mt-4 gap-2"):
                                del_biz_btn = ui.button(
                                    t("common.delete", request=request),
                                    icon="delete",
                                    on_click=_delete_biz,
                                ).props("outline color=negative no-caps")
                                save_basic_btn = ui.button(
                                    t("common.save", request=request),
                                    icon="save",
                                    on_click=_save_basic,
                                ).props("color=primary no-caps")
                                del_biz_btn.enabled = not read_only
                                save_basic_btn.enabled = not read_only

                        # 2. Tax Histories Tab
                        with ui.tab_panel("tax").classes("p-0"):
                            with ui.row().classes("w-full items-center justify-between mb-3"):
                                ui.label(t("businesses.tax_autoclose_hint", request=request)).classes(
                                    "text-xs text-slate-500"
                                )
                                add_tax_btn = ui.button(
                                    t("businesses.add_btn", request=request),
                                    icon="add",
                                    on_click=lambda: open_tax_dialog(biz.id),
                                ).props("color=primary dense no-caps")
                                add_tax_btn.enabled = not read_only

                            if not detail.tax_histories:
                                ui.label(t("businesses.empty_tax_histories", request=request)).classes(
                                    "text-sm text-slate-400 py-4"
                                )
                            else:
                                with ui.column().classes("w-full gap-2"):
                                    for th in detail.tax_histories:
                                        end_txt = (
                                            th.effective_to.isoformat()
                                            if th.effective_to
                                            else t("businesses.period_current", request=request)
                                        )
                                        with ui.row().classes(
                                            "w-full items-center justify-between gap-2 p-3 rounded border border-slate-200"
                                        ):
                                            with ui.column().classes("gap-0"):
                                                ui.label(tax_options.get(th.tax_type, th.tax_type)).classes(
                                                    "text-sm font-semibold text-slate-900"
                                                )
                                                ui.label(f"{th.effective_from.isoformat()} ~ {end_txt}").classes(
                                                    "text-xs text-slate-500 font-mono"
                                                )
                                                if th.note:
                                                    ui.label(th.note).classes("text-xs text-slate-500")
                                            with ui.row().classes("gap-1"):
                                                e_btn = ui.button(
                                                    icon="edit",
                                                    on_click=lambda row=th: open_tax_dialog(biz.id, row),
                                                ).props("flat round dense color=primary")
                                                d_btn = ui.button(
                                                    icon="delete",
                                                    on_click=lambda row=th: _confirm_delete_tax(biz.id, row.id),
                                                ).props("flat round dense color=negative")
                                                e_btn.enabled = not read_only
                                                d_btn.enabled = not read_only

                        # 3. Official Industries Tab
                        with ui.tab_panel("industries").classes("p-0"):
                            with ui.row().classes("w-full items-center justify-between mb-3"):
                                ui.label(t("businesses.industry_manual_hint", request=request)).classes(
                                    "text-xs text-slate-500"
                                )
                                add_ind_btn = ui.button(
                                    t("businesses.add_btn", request=request),
                                    icon="add",
                                    on_click=lambda: open_industry_dialog(biz.id),
                                ).props("color=primary dense no-caps")
                                add_ind_btn.enabled = not read_only

                            if not detail.industries:
                                ui.label(t("businesses.empty_industries", request=request)).classes(
                                    "text-sm text-slate-400 py-4"
                                )
                            else:
                                with ui.column().classes("w-full gap-2"):
                                    for ind in detail.industries:
                                        with ui.row().classes(
                                            "w-full items-center justify-between gap-2 p-3 rounded border border-slate-200"
                                        ):
                                            with ui.row().classes("items-center gap-2"):
                                                with ui.column().classes("gap-0"):
                                                    ui.label(f"{ind.business_type} / {ind.business_item}").classes(
                                                        "text-sm font-semibold text-slate-900"
                                                    )
                                                    ui.label(
                                                        f"{t('businesses.field_industry_code', request=request)}: {ind.industry_code}"
                                                    ).classes("text-xs text-slate-500 font-mono")
                                                if ind.is_primary:
                                                    ui.label(t("businesses.primary_badge", request=request)).classes(
                                                        "text-xs font-semibold px-2 py-0.5 rounded bg-blue-50 text-blue-700"
                                                    )
                                            with ui.row().classes("gap-1"):
                                                e_btn = ui.button(
                                                    icon="edit",
                                                    on_click=lambda row=ind: open_industry_dialog(biz.id, row),
                                                ).props("flat round dense color=primary")
                                                d_btn = ui.button(
                                                    icon="delete",
                                                    on_click=lambda row=ind: _confirm_delete_industry(biz.id, row.id),
                                                ).props("flat round dense color=negative")
                                                e_btn.enabled = not read_only
                                                d_btn.enabled = not read_only

                        # 4. Service Lines Tab
                        with ui.tab_panel("service_lines").classes("p-0"):
                            with ui.row().classes("w-full items-center justify-between mb-3"):
                                ui.label(t("businesses.sl_scope_hint", request=request)).classes(
                                    "text-xs text-slate-500"
                                )
                                add_sl_btn = ui.button(
                                    t("businesses.add_btn", request=request),
                                    icon="add",
                                    on_click=lambda: open_service_line_dialog(biz.id),
                                ).props("color=primary dense no-caps")
                                add_sl_btn.enabled = not read_only

                            if not detail.service_lines:
                                ui.label(t("businesses.empty_service_lines", request=request)).classes(
                                    "text-sm text-slate-400 py-4"
                                )
                            else:
                                with ui.column().classes("w-full gap-2"):
                                    for sl in detail.service_lines:
                                        with ui.row().classes(
                                            "w-full items-center justify-between gap-2 p-3 rounded border border-slate-200"
                                        ):
                                            with ui.row().classes("items-center gap-3"):
                                                swatch = ui.element("span").classes(
                                                    "w-5 h-5 rounded-full border border-slate-200 shrink-0 inline-block"
                                                )
                                                swatch.style(f"background-color: {_safe_hex(sl.color)};")
                                                with ui.column().classes("gap-0"):
                                                    ui.label(sl.name).classes("text-sm font-semibold text-slate-900")
                                                    ui.label(
                                                        f"{sl.code} · {sl.color} · #{sl.sort_order}"
                                                    ).classes("text-xs text-slate-500 font-mono")
                                                if not sl.is_active:
                                                    ui.label(t("businesses.active_no", request=request)).classes(
                                                        "text-xs px-2 py-0.5 rounded bg-slate-100 text-slate-500"
                                                    )
                                            with ui.row().classes("gap-1"):
                                                e_btn = ui.button(
                                                    icon="edit",
                                                    on_click=lambda row=sl: open_service_line_dialog(biz.id, row),
                                                ).props("flat round dense color=primary")
                                                d_btn = ui.button(
                                                    icon="delete",
                                                    on_click=lambda row=sl: _confirm_delete_service_line(biz.id, row.id),
                                                ).props("flat round dense color=negative")
                                                e_btn.enabled = not read_only
                                                d_btn.enabled = not read_only

                        # 5. Payment Accounts Tab
                        with ui.tab_panel("payments").classes("p-0"):
                            with ui.row().classes("w-full items-center justify-between mb-3 gap-2 flex-wrap"):
                                ui.label(t("businesses.pay_policy_hint", request=request)).classes(
                                    "text-xs text-slate-500"
                                )
                                add_pay_btn = ui.button(
                                    t("businesses.add_btn", request=request),
                                    icon="add",
                                    on_click=lambda: open_payment_account_dialog(biz.id),
                                ).props("color=primary dense no-caps")
                                add_pay_btn.enabled = not read_only

                            if not detail.payment_accounts:
                                ui.label(t("businesses.empty_payment_accounts", request=request)).classes(
                                    "text-sm text-slate-400 py-4"
                                )
                            else:
                                with ui.column().classes("w-full gap-2"):
                                    for acc in detail.payment_accounts:
                                        with ui.row().classes(
                                            "w-full items-center justify-between gap-2 p-3 rounded border border-slate-200 flex-wrap"
                                        ):
                                            with ui.column().classes("gap-0"):
                                                with ui.row().classes("items-center gap-2"):
                                                    ui.label(acc.alias).classes("text-sm font-semibold text-slate-900")
                                                    ui.label(
                                                        pay_type_options.get(acc.account_type, acc.account_type)
                                                    ).classes("text-xs px-2 py-0.5 rounded bg-slate-100 text-slate-700")
                                                    if acc.is_default:
                                                        ui.label(t("businesses.default_badge", request=request)).classes(
                                                            "text-xs px-2 py-0.5 rounded bg-blue-50 text-blue-700"
                                                        )
                                                meta_parts = [acc.institution or "-", acc.masked_number or "-"]
                                                if acc.account_type == PaymentAccountType.BANK.value and acc.account_holder:
                                                    meta_parts.append(acc.account_holder)
                                                if acc.account_type == PaymentAccountType.CARD.value and acc.billing_day:
                                                    meta_parts.append(
                                                        t("businesses.billing_day_fmt", request=request, day=acc.billing_day)
                                                    )
                                                ui.label(" · ".join(meta_parts)).classes(
                                                    "text-xs text-slate-500 font-mono"
                                                )
                                            with ui.row().classes("items-center gap-1"):
                                                if (
                                                    is_primary
                                                    and acc.account_type == PaymentAccountType.BANK.value
                                                    and acc.has_encrypted_number
                                                ):
                                                    ui.button(
                                                        t("businesses.reveal_btn", request=request),
                                                        icon="visibility",
                                                        on_click=lambda row=acc: open_reveal_dialog(biz.id, row),
                                                    ).props("outline dense no-caps color=amber-9")
                                                e_btn = ui.button(
                                                    icon="edit",
                                                    on_click=lambda row=acc: open_payment_account_dialog(biz.id, row),
                                                ).props("flat round dense color=primary")
                                                d_btn = ui.button(
                                                    icon="delete",
                                                    on_click=lambda row=acc: _confirm_delete_payment(biz.id, row.id),
                                                ).props("flat round dense color=negative")
                                                e_btn.enabled = not read_only
                                                d_btn.enabled = not read_only

        # --- Delete Confirm Helpers ---

        async def _confirm_delete_tax(biz_id: str, history_id: str) -> None:
            if not await confirm_dialog(
                t("businesses.delete_item_title", request=request),
                t("businesses.delete_item_msg", request=request),
                confirm_label=t("common.delete", request=request),
                cancel_label=t("common.cancel", request=request),
                confirm_color="negative",
            ):
                return
            try:
                await delete_tax_history(biz_id, history_id)
            except ServiceError as exc:
                notify_error(exc, request=request)
                return
            notify_success(t("businesses.deleted_msg", request=request))
            await load_all()

        async def _confirm_delete_industry(biz_id: str, ind_id: str) -> None:
            if not await confirm_dialog(
                t("businesses.delete_item_title", request=request),
                t("businesses.delete_item_msg", request=request),
                confirm_label=t("common.delete", request=request),
                cancel_label=t("common.cancel", request=request),
                confirm_color="negative",
            ):
                return
            try:
                await delete_industry(biz_id, ind_id)
            except ServiceError as exc:
                notify_error(exc, request=request)
                return
            notify_success(t("businesses.deleted_msg", request=request))
            await load_all()

        async def _confirm_delete_service_line(biz_id: str, sl_id: str) -> None:
            if not await confirm_dialog(
                t("businesses.delete_item_title", request=request),
                t("businesses.delete_item_msg", request=request),
                confirm_label=t("common.delete", request=request),
                cancel_label=t("common.cancel", request=request),
                confirm_color="negative",
            ):
                return
            try:
                await delete_service_line(biz_id, sl_id)
            except ServiceError as exc:
                notify_error(exc, request=request)
                return
            notify_success(t("businesses.deleted_msg", request=request))
            await load_all()

        async def _confirm_delete_payment(biz_id: str, acc_id: str) -> None:
            if not await confirm_dialog(
                t("businesses.delete_item_title", request=request),
                t("businesses.delete_item_msg", request=request),
                confirm_label=t("common.delete", request=request),
                cancel_label=t("common.cancel", request=request),
                confirm_color="negative",
            ):
                return
            try:
                await delete_payment_account(biz_id, acc_id)
            except ServiceError as exc:
                notify_error(exc, request=request)
                return
            notify_success(t("businesses.deleted_msg", request=request))
            await load_all()

        # --- Data Loaders ---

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

            _sync_admin_query_params(state["business_id"])
            _render_detail()

        async def load_all() -> None:
            try:
                with loading_scope(refresh_btn):
                    if admin_id:
                        profile = await get_my_profile(admin_id)
                        state["is_primary_admin"] = bool(profile.is_primary_admin)
                    businesses = await list_businesses(include_closed=True)
            except ServiceError as exc:
                notify_error(exc, request=request)
                return

            state["businesses"] = businesses
            options: dict[str, str] = {}
            for biz in businesses:
                suffix = f" ({status_options.get('closed', 'Closed')})" if biz.is_closed else ""
                options[biz.id] = f"{biz.name}{suffix}"
            biz_select.options = options

            if not businesses:
                state["business_id"] = ""
                biz_select.value = None
                biz_select.update()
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
            await load_detail(new_id)

        biz_select.on_value_change(handle_biz_change)
        new_biz_btn.on_click(open_create_business_dialog)
        refresh_btn.on_click(load_all)

        ui.timer(0.01, load_all, once=True)
