# import modules
from fastapi import Request
from pydantic import ValidationError
from strelka.authentications import is_two_factor_enabled
from strelka.exceptions import ServiceError, ServiceUnavailableError
from strelka.views import extract_error_message
from schemas.admin_users import (
    AdminAccountApprovalRequest,
    AdminUpdatePermissionsRequest,
    AdminUpdateStatusRequest,
    AdminUserBulkAction,
    AdminUserBulkActionRequest,
    AdminUserResponse,
)
from services.admin_users import (
    bulk_action_users,
    delete_user,
    disable_user_two_factor,
    get_account_policy,
    get_user_detail,
    get_user_kpis,
    list_users,
    recover_user,
    review_backup_account,
    revoke_user_tokens,
    update_user_permissions,
    update_user_status,
)
from services.rbac import (
    list_permissions,
    list_roles,
)
from . import (
    KpiCardItem,
    admin_layout,
    admin_page,
    build_table_columns,
    confirm_dialog,
    get_request_user,
    loading_scope,
    notify_error,
    notify_success,
    render_kpi_cards,
    render_kpi_skeleton,
    t,
    ui,
)


@admin_page("/users")
async def admin_users_page(request: Request, status: str = "all"):
    current_admin = get_request_user(request)
    admin_id = current_admin.id if current_admin is not None else ""
    initial_status = status if status in ("all", "active", "inactive", "deleted") else "all"

    state = {
        "search": "",
        "role": "",
        "status_filter": initial_status,
        "offset": 0,
        "limit": 20,
        "total": 0,
        "selected_id": None,
        "initial_loaded": False,
    }

    with admin_layout(title=t("admin_users.title", request=request), request=request) as layout:
        ui.label(t("admin_users.heading", request=request)).classes("text-2xl font-bold text-slate-900")

        # Clickable User KPI Summary Row
        kpi_row = ui.row().classes("w-full gap-4 flex-wrap")
        render_kpi_skeleton(3, show_subtitle=False, container=kpi_row)

        # Internal 2-account policy banner (1 primary + 1 backup)
        policy_banner = ui.row().classes("w-full")
        policy_banner.visible = False

        # Search & Filter bar
        with ui.card().classes("w-full p-4 bg-white border border-slate-200 shadow-sm"):
            with ui.row().classes("w-full items-center gap-3 flex-wrap"):
                search_input = ui.input(t("admin_users.search_label", request=request)).props(
                    "outlined dense clearable"
                ).classes("flex-1 min-w-[220px]")
                role_select = ui.select(
                    options={"": t("admin_users.role_all", request=request)},
                    value="",
                    label=t("admin_users.role_filter", request=request),
                ).props("outlined dense").classes("w-44")
                status_select = ui.select(
                    options={
                        "all": t("admin_users.status_all", request=request),
                        "active": t("admin_users.status_active", request=request),
                        "inactive": t("admin_users.status_inactive", request=request),
                        "deleted": t("admin_users.status_deleted", request=request),
                    },
                    value=initial_status,
                    label=t("admin_users.status_filter", request=request),
                ).props("outlined dense").classes("w-40")

                search_btn = ui.button(t("common.search", request=request), icon="search").props(
                    "color=primary no-caps"
                )

        two_factor_app_enabled = is_two_factor_enabled()
        table_include = [
            "email",
            "nickname",
            "role",
            "is_primary_admin",
            "approval_status",
            "permissions",
            "is_active",
            "is_deleted",
            *(["two_factor_enabled"] if two_factor_app_enabled else []),
            "failed_access",
            "created_at",
        ]
        # Auto-generate table columns from schema metadata + i18n language pack
        columns = build_table_columns(
            AdminUserResponse,
            include=table_include,
            align_map={
                "is_primary_admin": "center",
                "approval_status": "center",
                "is_active": "center",
                "is_deleted": "center",
                "two_factor_enabled": "center",
                "failed_access": "center",
            },
            field_overrides={
                "is_primary_admin": "account_type_text",
                "approval_status": "approval_status_text",
                "permissions": "permissions_text",
                "two_factor_enabled": "two_factor_text",
                "failed_access": "failed_access_text",
                "created_at": "created_at_text",
            },
            request=request,
        )

        active_opt_label = t("admin_users.active_opt", request=request)
        inactive_opt_label = t("admin_users.inactive_opt", request=request)
        normal_opt_label = t("admin_users.normal_opt", request=request)
        deleted_opt_label = t("admin_users.deleted_opt", request=request)
        two_factor_on_label = t("admin_users.two_factor_on", request=request)
        two_factor_off_label = t("admin_users.two_factor_off", request=request)
        primary_admin_label = t("admin_users.primary_admin_badge", request=request)
        backup_account_label = t("admin_users.backup_account_badge", request=request)
        approval_labels = {
            "approved": t("admin_users.approval_approved", request=request),
            "pending": t("admin_users.approval_pending", request=request),
            "rejected": t("admin_users.approval_rejected", request=request),
            "blocked": t("admin_users.approval_blocked", request=request),
        }

        with ui.card().classes("w-full p-4 bg-white border border-slate-200 shadow-sm").props(
            "id=admin-users-list"
        ):
            with ui.row().classes("w-full items-center justify-between gap-3 flex-wrap mb-2"):
                total_label = ui.label("").classes("text-xs text-slate-500")
                with ui.row().classes("items-center gap-2 flex-wrap"):
                    selected_label = ui.label(
                        t("admin_users.selected_count", request=request, count=0)
                    ).classes("text-xs font-medium text-slate-600")
                    bulk_activate_btn = ui.button(
                        t("admin_users.bulk_activate", request=request),
                        icon="check_circle",
                    ).props("outline dense no-caps color=positive")
                    bulk_deactivate_btn = ui.button(
                        t("admin_users.bulk_deactivate", request=request),
                        icon="pause_circle",
                    ).props("outline dense no-caps color=warning")
                    bulk_delete_btn = ui.button(
                        t("admin_users.bulk_delete", request=request),
                        icon="delete",
                    ).props("outline dense no-caps color=negative")
                    bulk_recover_btn = ui.button(
                        t("admin_users.bulk_recover", request=request),
                        icon="restore_from_trash",
                    ).props("outline dense no-caps color=primary")

            bulk_buttons = (
                bulk_activate_btn,
                bulk_deactivate_btn,
                bulk_delete_btn,
                bulk_recover_btn,
            )
            for btn in bulk_buttons:
                btn.enabled = False

            table = ui.table(
                columns=columns,
                rows=[],
                row_key="id",
                selection="multiple",
            ).classes("w-full cursor-pointer")

            # Inline dropdown controls inside table cells for is_active & is_deleted
            table.add_slot(
                "body-cell-is_active",
                f"""
                <q-td :props="props" @click.stop>
                    <q-select
                        dense
                        borderless
                        emit-value
                        map-options
                        :disable="props.row.is_deleted || props.row.approval_status !== 'approved' || props.row.is_primary_admin"
                        :options="[{{label: '{active_opt_label}', value: true}}, {{label: '{inactive_opt_label}', value: false}}]"
                        :model-value="props.row.is_active"
                        @update:model-value="(val) => $parent.$emit('change_active', {{id: props.row.id, value: val}})"
                        class="min-w-[88px] text-xs"
                    />
                </q-td>
                """,
            )
            table.add_slot(
                "body-cell-is_deleted",
                f"""
                <q-td :props="props" @click.stop>
                    <q-select
                        dense
                        borderless
                        emit-value
                        map-options
                        :disable="props.row.is_primary_admin"
                        :options="[{{label: '{normal_opt_label}', value: false}}, {{label: '{deleted_opt_label}', value: true}}]"
                        :model-value="props.row.is_deleted"
                        @update:model-value="(val) => $parent.$emit('change_deleted', {{id: props.row.id, value: val}})"
                        class="min-w-[88px] text-xs"
                    />
                </q-td>
                """,
            )

            with ui.row().classes("w-full justify-between items-center mt-3"):
                page_label = ui.label("").classes("text-xs text-slate-500")
                with ui.row().classes("gap-2"):
                    prev_btn = ui.button(t("admin_users.prev", request=request), icon="chevron_left").props(
                        "flat dense no-caps"
                    )
                    next_btn = ui.button(t("admin_users.next", request=request), icon="chevron_right").props(
                        "flat dense no-caps"
                    )

        def _get_selected_ids() -> list[str]:
            return [
                str(row["id"])
                for row in (getattr(table, "selected", None) or [])
                if isinstance(row, dict) and row.get("id")
            ]

        def _sync_selection_bar(_e=None) -> None:
            selected_count = len(_get_selected_ids())
            selected_label.text = t("admin_users.selected_count", request=request, count=selected_count)
            has_selection = selected_count > 0
            for btn in bulk_buttons:
                btn.enabled = has_selection

        def _clear_table_selection() -> None:
            if isinstance(getattr(table, "selected", None), list):
                table.selected.clear()
            else:
                table.selected = []
            table.update()
            _sync_selection_bar()

        async def _apply_kpi_filter(selected_card: KpiCardItem) -> None:
            patch = dict(selected_card.filter_patch or {})
            target_status = str(patch.get("status_filter") or "all")
            status_select.value = target_status
            state["status_filter"] = target_status
            _clear_table_selection()
            await load_users(reset_offset=True)

        async def load_users(reset_offset: bool = False) -> None:
            if reset_offset:
                state["offset"] = 0
                _clear_table_selection()
            state["search"] = (search_input.value or "").strip()
            state["role"] = str(role_select.value or "").strip()
            state["status_filter"] = status_select.value or "all"

            is_active = None
            is_deleted = None
            if state["status_filter"] == "active":
                is_active = True
                is_deleted = False
            elif state["status_filter"] == "inactive":
                is_active = False
                is_deleted = False
            elif state["status_filter"] == "deleted":
                is_deleted = True

            try:
                with loading_scope(table, search_btn):
                    res = await list_users(
                        search=state["search"] or None,
                        role=state["role"] or None,
                        is_active=is_active,
                        is_deleted=is_deleted,
                        limit=state["limit"],
                        offset=state["offset"],
                    )
                    kpi_res = await get_user_kpis()
                    roles_res = await list_roles()
                    policy_res = await get_account_policy()
            except ServiceError as exc:
                if not state["initial_loaded"]:
                    kpi_row.clear()
                notify_error(exc, request=request)
                return

            state["initial_loaded"] = True

            policy_banner.clear()
            policy_banner.visible = True
            banner_cls = (
                "border-red-400 bg-red-50 text-red-800"
                if policy_res.limit_exceeded or policy_res.blocked_count > 0
                else (
                    "border-amber-400 bg-amber-50 text-amber-900"
                    if policy_res.pending_count > 0
                    else "border-slate-200 bg-slate-50 text-slate-700"
                )
            )
            with policy_banner:
                with ui.card().classes(f"w-full p-3 border shadow-none {banner_cls}"):
                    with ui.row().classes("w-full items-center justify-between gap-2 flex-wrap"):
                        ui.label(
                            t(
                                "admin_users.policy_summary",
                                request=request,
                                count=policy_res.non_deleted_count,
                                max_accounts=policy_res.max_accounts,
                                approved=policy_res.approved_count,
                                pending=policy_res.pending_count,
                                blocked=policy_res.blocked_count,
                            )
                        ).classes("text-xs font-medium")
                        if policy_res.pending_count > 0:
                            ui.label(t("admin_users.policy_pending_hint", request=request)).classes(
                                "text-xs font-semibold"
                            )

            new_role_options = {"": t("admin_users.role_all", request=request)}
            for role_item in roles_res.items:
                new_role_options[role_item.name] = role_item.name
            if state["role"] and state["role"] not in new_role_options:
                new_role_options[state["role"]] = state["role"]
            role_select.options = new_role_options
            role_select.update()

            render_kpi_cards(
                [
                    KpiCardItem(
                        key="total",
                        label_key="admin_users.kpi_total",
                        label="전체 회원 수",
                        value=f"{kpi_res.total:,}",
                        color="text-slate-900",
                        filter_patch={"status_filter": "all"},
                        active=(state["status_filter"] == "all"),
                    ),
                    KpiCardItem(
                        key="inactive",
                        label_key="admin_users.kpi_inactive",
                        label="비활성/잠금 회원",
                        value=f"{kpi_res.inactive:,}",
                        color="text-amber-600",
                        filter_patch={"status_filter": "inactive"},
                        active=(state["status_filter"] == "inactive"),
                    ),
                    KpiCardItem(
                        key="deleted",
                        label_key="admin_users.kpi_deleted",
                        label="탈퇴/삭제 회원",
                        value=f"{kpi_res.deleted:,}",
                        color="text-rose-600",
                        filter_patch={"status_filter": "deleted"},
                        active=(state["status_filter"] == "deleted"),
                    ),
                ],
                on_select=_apply_kpi_filter,
                request=request,
                container=kpi_row,
            )

            state["total"] = res.total
            formatted_rows = [
                {
                    "id": item.id,
                    "email": str(item.email),
                    "nickname": item.nickname,
                    "role": item.role,
                    "is_primary_admin": bool(item.is_primary_admin),
                    "account_type_text": primary_admin_label if item.is_primary_admin else backup_account_label,
                    "approval_status": item.approval_status,
                    "approval_status_text": approval_labels.get(item.approval_status, item.approval_status),
                    "permissions_text": ", ".join(item.permissions) if item.permissions else "-",
                    "is_active": bool(item.is_active),
                    "is_deleted": bool(item.is_deleted),
                    "two_factor_text": two_factor_on_label if item.two_factor_enabled else two_factor_off_label,
                    "failed_access_text": f"{item.failed_access}/{item.max_fail}",
                    "created_at_text": item.created_at.strftime("%Y-%m-%d %H:%M"),
                }
                for item in res.items
            ]

            table.rows = formatted_rows
            table.update()
            _sync_selection_bar()
            total_label.text = t("admin_users.total_summary", request=request, total=res.total)
            current_page = (state["offset"] // state["limit"]) + 1
            total_pages = max(1, (res.total + state["limit"] - 1) // state["limit"])
            page_label.text = t(
                "admin_users.page_summary",
                request=request,
                current=current_page,
                total_pages=total_pages,
            )
            prev_btn.enabled = state["offset"] > 0
            next_btn.enabled = (state["offset"] + state["limit"]) < res.total

        async def open_user_detail_dialog(user_id: str | None) -> None:
            if not user_id:
                return

            try:
                target = await get_user_detail(user_id)
                acting_profile = await get_user_detail(admin_id) if admin_id else None
                roles_res = await list_roles()
                perms_res = await list_permissions()
            except ServiceError as exc:
                notify_error(exc, request=request)
                return

            role_options: dict[str, str] = {
                role_item.name: (
                    f"{role_item.name} — {role_item.description}"
                    if role_item.description
                    else role_item.name
                )
                for role_item in roles_res.items
            }
            if target.role and target.role not in role_options:
                role_options[target.role] = target.role

            role_defaults_map: dict[str, list[str]] = {
                role_item.name: list(role_item.default_permissions)
                for role_item in roles_res.items
            }

            perm_options: dict[str, str] = {
                perm_item.code: (
                    f"{perm_item.code} — {perm_item.description}"
                    if perm_item.description
                    else perm_item.code
                )
                for perm_item in perms_res.items
            }
            for legacy_code in target.permissions:
                if legacy_code and legacy_code not in perm_options:
                    perm_options[legacy_code] = legacy_code

            state["selected_id"] = target.id
            with ui.dialog() as dialog, ui.card().classes("w-full max-w-xl p-6"):
                with ui.row().classes("w-full items-center justify-between mb-3"):
                    ui.label(t("admin_users.detail_title", request=request)).classes(
                        "text-lg font-bold text-slate-900"
                    )
                    ui.button(icon="close", on_click=dialog.close).props("flat round dense color=grey-7")

                with ui.column().classes("w-full gap-1 text-sm text-slate-700 mb-3"):
                    ui.label(f"{target.nickname} ({target.email})").classes("text-base font-semibold text-slate-900")
                    ui.label(
                        f"ID: {target.id} | {t('fields.failed_access', request=request)}: {target.failed_access}/{target.max_fail}"
                    ).classes("text-xs text-slate-500")
                    ui.label(
                        f"{t('fields.is_active', request=request)}: "
                        f"{active_opt_label if target.is_active else inactive_opt_label} / "
                        f"{t('fields.is_deleted', request=request)}: "
                        f"{deleted_opt_label if target.is_deleted else normal_opt_label} / "
                        f"{t('fields.two_factor_enabled', request=request)}: "
                        f"{two_factor_on_label if target.two_factor_enabled else two_factor_off_label}"
                    ).classes("text-xs text-slate-500")
                    ui.label(
                        f"{t('admin_users.account_type_label', request=request)}: "
                        f"{primary_admin_label if target.is_primary_admin else backup_account_label} / "
                        f"{t('admin_users.approval_status_label', request=request)}: "
                        f"{approval_labels.get(target.approval_status, target.approval_status)}"
                    ).classes("text-xs text-slate-500")
                    if target.approval_note:
                        ui.label(
                            f"{t('admin_users.approval_note_label', request=request)}: {target.approval_note}"
                        ).classes("text-xs text-slate-500")

                is_acting_primary = bool(acting_profile and acting_profile.is_primary_admin)
                if (
                    is_acting_primary
                    and not target.is_primary_admin
                    and not target.is_deleted
                    and target.approval_status in ("pending", "rejected")
                ):
                    with ui.card().classes("w-full p-4 mb-3 border border-amber-300 bg-amber-50 shadow-none"):
                        ui.label(t("admin_users.approval_section_title", request=request)).classes(
                            "text-sm font-bold text-amber-900 mb-1"
                        )
                        ui.label(t("admin_users.approval_section_desc", request=request)).classes(
                            "text-xs text-amber-800 mb-3"
                        )
                        approval_pw = ui.input(
                            t("profile.current_pw", request=request),
                            password=True,
                            password_toggle_button=True,
                        ).props("outlined dense bg-color=white").classes("w-full mb-2")
                        approval_totp = ui.input(
                            t("auth.two_factor_code_label", request=request),
                            placeholder="123456",
                        ).props("outlined dense bg-color=white maxlength=12 inputmode=numeric").classes("w-full mb-2")
                        approval_note_input = ui.input(
                            t("admin_users.approval_note_label", request=request),
                        ).props("outlined dense bg-color=white").classes("w-full mb-2")
                        approval_err = ui.label("").classes("text-xs text-red-600 mb-2")
                        approval_err.visible = False

                        async def _submit_approval(approve: bool) -> None:
                            approval_err.visible = False
                            try:
                                payload = AdminAccountApprovalRequest(
                                    approve=approve,
                                    current_password=approval_pw.value or "",
                                    totp_code=(approval_totp.value or "").strip() or None,
                                    note=(approval_note_input.value or "").strip() or None,
                                )
                                await review_backup_account(target.id, payload, admin_id=admin_id)
                            except (ValidationError, ServiceError) as exc:
                                msg = extract_error_message(exc, request=request)
                                approval_err.text = msg
                                approval_err.visible = True
                                if isinstance(exc, ServiceUnavailableError):
                                    notify_error(msg, request=request)
                                return

                            notify_success(
                                t("admin_users.approval_done_approve", request=request)
                                if approve
                                else t("admin_users.approval_done_reject", request=request)
                            )
                            dialog.close()
                            await load_users()

                        with ui.row().classes("w-full justify-end gap-2"):
                            ui.button(
                                t("admin_users.approval_reject_btn", request=request),
                                on_click=lambda: _submit_approval(False),
                            ).props("outline color=negative no-caps dense")
                            ui.button(
                                t("admin_users.approval_approve_btn", request=request),
                                on_click=lambda: _submit_approval(True),
                            ).props("color=positive no-caps dense")

                ui.separator().classes("mb-4")

                prev_role_state = {"value": target.role}
                with ui.column().classes("w-full gap-3"):
                    edit_role = ui.select(
                        options=role_options,
                        value=target.role,
                        label=t("admin_users.role_input", request=request),
                    ).props("outlined dense").classes("w-full")
                    edit_perms = ui.select(
                        options=perm_options,
                        value=list(target.permissions),
                        multiple=True,
                        label=t("admin_users.perms_input", request=request),
                    ).props("outlined dense use-chips").classes("w-full")
                    ui.label(t("admin_users.role_autofill_hint", request=request)).classes(
                        "text-xs text-slate-500"
                    )

                def handle_role_change(e) -> None:
                    new_role = str(e.value or "").strip()
                    if not new_role or new_role == prev_role_state["value"]:
                        return
                    prev_role_state["value"] = new_role
                    edit_perms.value = list(role_defaults_map.get(new_role, []))
                    edit_perms.update()

                edit_role.on_value_change(handle_role_change)

                async def handle_save_perms():
                    try:
                        raw_perms = (
                            edit_perms.value
                            if isinstance(edit_perms.value, (list, tuple, set))
                            else []
                        )
                        perms_list = list(
                            dict.fromkeys(str(p).strip() for p in raw_perms if str(p).strip())
                        )
                        payload = AdminUpdatePermissionsRequest(
                            role=(str(edit_role.value or "")).strip() or None,
                            permissions=perms_list,
                        )
                        await update_user_permissions(target.id, payload, admin_id=admin_id)
                    except (ValidationError, ServiceError) as exc:
                        notify_error(exc, request=request)
                        return

                    notify_success(t("admin_users.perms_saved", request=request))
                    dialog.close()
                    await load_users()

                async def handle_force_signout():
                    confirmed = await confirm_dialog(
                        t("admin_users.force_signout", request=request),
                        t("admin_users.force_signout_msg", request=request, email=target.email),
                        confirm_label=t("admin_users.force_signout", request=request),
                        confirm_color="warning",
                    )
                    if not confirmed:
                        return
                    try:
                        res = await revoke_user_tokens(target.id, admin_id=admin_id)
                    except ServiceError as exc:
                        notify_error(exc, request=request)
                        return
                    notify_success(
                        t("admin_users.force_signout_done", request=request, count=res.revoked_count)
                    )

                async def handle_force_disable_2fa():
                    confirmed = await confirm_dialog(
                        t("admin_users.force_disable_2fa", request=request),
                        t("admin_users.force_disable_2fa_msg", request=request, email=target.email),
                        confirm_label=t("admin_users.force_disable_2fa", request=request),
                        confirm_color="negative",
                    )
                    if not confirmed:
                        return
                    try:
                        await disable_user_two_factor(target.id, admin_id=admin_id)
                    except ServiceError as exc:
                        notify_error(exc, request=request)
                        return
                    notify_success(t("admin_users.force_disable_2fa_done", request=request))
                    dialog.close()
                    await load_users()

                with ui.row().classes("w-full justify-between items-center mt-5 gap-2 flex-wrap"):
                    with ui.row().classes("gap-2 flex-wrap"):
                        ui.button(t("admin_users.force_signout", request=request), on_click=handle_force_signout).props(
                            "outline color=orange no-caps"
                        )
                        if target.two_factor_enabled and (not target.is_primary_admin or is_acting_primary):
                            ui.button(
                                t("admin_users.force_disable_2fa", request=request),
                                on_click=handle_force_disable_2fa,
                            ).props("outline color=negative no-caps")
                    with ui.row().classes("gap-2"):
                        ui.button(t("common.close", request=request), on_click=dialog.close).props(
                            "flat color=grey-7 no-caps"
                        )
                        ui.button(t("admin_users.save_perms", request=request), on_click=handle_save_perms).props(
                            "color=primary no-caps"
                        )

            dialog.open()

        async def handle_inline_active_change(e):
            if not isinstance(e.args, dict) or not e.args.get("id"):
                return
            target_id = str(e.args["id"])
            new_active = bool(e.args.get("value"))
            try:
                payload = AdminUpdateStatusRequest(
                    is_active=new_active,
                    reset_failed_access=True,
                )
                await update_user_status(target_id, payload, admin_id=admin_id)
                notify_success(
                    t("admin_users.status_activated", request=request)
                    if new_active
                    else t("admin_users.status_deactivated", request=request)
                )
            except (ValidationError, ServiceError) as exc:
                notify_error(exc, request=request)

            await load_users()

        async def handle_inline_deleted_change(e):
            if not isinstance(e.args, dict) or not e.args.get("id"):
                return
            target_id = str(e.args["id"])
            new_deleted = bool(e.args.get("value"))
            try:
                if new_deleted:
                    await delete_user(target_id, admin_id=admin_id)
                    notify_success(t("admin_users.deleted_msg", request=request))
                else:
                    await recover_user(target_id, admin_id=admin_id)
                    notify_success(t("admin_users.recovered_msg", request=request))
            except ServiceError as exc:
                notify_error(exc, request=request)

            await load_users()

        async def handle_bulk_action(action: AdminUserBulkAction) -> None:
            selected_ids = _get_selected_ids()
            if not selected_ids:
                return

            action_meta = {
                AdminUserBulkAction.ACTIVATE: (
                    "admin_users.bulk_confirm_activate",
                    "admin_users.bulk_activate",
                    "positive",
                ),
                AdminUserBulkAction.DEACTIVATE: (
                    "admin_users.bulk_confirm_deactivate",
                    "admin_users.bulk_deactivate",
                    "warning",
                ),
                AdminUserBulkAction.DELETE: (
                    "admin_users.bulk_confirm_delete",
                    "admin_users.bulk_delete",
                    "negative",
                ),
                AdminUserBulkAction.RECOVER: (
                    "admin_users.bulk_confirm_recover",
                    "admin_users.bulk_recover",
                    "primary",
                ),
            }
            msg_key, btn_key, color = action_meta[action]
            confirmed = await confirm_dialog(
                t("admin_users.bulk_confirm_title", request=request),
                t(msg_key, request=request, count=len(selected_ids)),
                confirm_label=t(btn_key, request=request),
                cancel_label=t("common.cancel", request=request),
                confirm_color=color,
            )
            if not confirmed:
                return

            try:
                res = await bulk_action_users(
                    AdminUserBulkActionRequest(action=action, user_ids=selected_ids),
                    admin_id=admin_id,
                )
            except (ValidationError, ServiceError) as exc:
                notify_error(exc, request=request)
                return

            if res.skipped_count > 0:
                notify_success(
                    t(
                        "admin_users.bulk_done_with_skip",
                        request=request,
                        updated=res.updated_count,
                        skipped=res.skipped_count,
                    )
                )
            else:
                notify_success(
                    t("admin_users.bulk_done", request=request, updated=res.updated_count)
                )

            _clear_table_selection()
            await load_users()

        async def handle_row_click(e):
            if isinstance(e.args, list) and len(e.args) > 1 and isinstance(e.args[1], dict):
                row_id = e.args[1].get("id")
                if row_id:
                    await open_user_detail_dialog(str(row_id))

        async def handle_search(_e=None):
            await load_users(reset_offset=True)

        async def handle_prev():
            state["offset"] = max(0, state["offset"] - state["limit"])
            _clear_table_selection()
            await load_users()

        async def handle_next():
            if (state["offset"] + state["limit"]) < state["total"]:
                state["offset"] += state["limit"]
                _clear_table_selection()
                await load_users()

        table.on("change_active", handle_inline_active_change)
        table.on("change_deleted", handle_inline_deleted_change)
        table.on("selection", _sync_selection_bar)
        table.on("rowClick", handle_row_click)
        bulk_activate_btn.on_click(lambda: handle_bulk_action(AdminUserBulkAction.ACTIVATE))
        bulk_deactivate_btn.on_click(lambda: handle_bulk_action(AdminUserBulkAction.DEACTIVATE))
        bulk_delete_btn.on_click(lambda: handle_bulk_action(AdminUserBulkAction.DELETE))
        bulk_recover_btn.on_click(lambda: handle_bulk_action(AdminUserBulkAction.RECOVER))
        async def handle_role_filter_change(e):
            if str(e.value or "").strip() != state["role"]:
                await load_users(reset_offset=True)

        search_btn.on_click(handle_search)
        search_input.on("keydown.enter", handle_search)
        role_select.on_value_change(handle_role_filter_change)
        prev_btn.on_click(handle_prev)
        next_btn.on_click(handle_next)

        ui.timer(0.01, load_users, once=True)
