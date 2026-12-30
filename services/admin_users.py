__all__ = [
    "bulk_action_users",
    "delete_user",
    "disable_user_two_factor",
    "get_account_policy",
    "get_target_user",
    "get_user_detail",
    "get_user_kpis",
    "list_users",
    "recover_user",
    "review_backup_account",
    "revoke_user_tokens",
    "to_admin_user_response",
    "update_user_permissions",
    "update_user_status",
]

# import modules
from sqlalchemy import func, or_, select, update
from strelka.exceptions import (
    BadRequestError,
    ForbiddenError,
    NotFoundError,
)
from strelka.loggers import Logger
from models.users import Users
from schemas.admin_users import (
    AdminAccountApprovalRequest,
    AdminAccountPolicyResponse,
    AdminRevokeTokensResponse,
    AdminUpdatePermissionsRequest,
    AdminUpdateStatusRequest,
    AdminUserBulkAction,
    AdminUserBulkActionRequest,
    AdminUserBulkActionResponse,
    AdminUserBulkSkippedItem,
    AdminUserKpisResponse,
    AdminUserListResponse,
    AdminUserResponse,
)
from . import get_storage_db
from .account_security import (
    APPROVAL_APPROVED,
    APPROVAL_PENDING,
    MAX_ALLOWED_ACCOUNTS,
    approve_or_reject_backup_account,
    enforce_primary_admin_or_raise,
    get_account_policy_summary,
    is_primary_admin_user,
    reconcile_admin_accounts,
)
from .auth import auth_service, two_factor_reset_service
from .rbac import role_exists, validate_permission_codes

AUTH_LOGGER = Logger.loggers.get("auth")


def to_admin_user_response(user: Users) -> AdminUserResponse:
    raw_permissions = getattr(user, "permissions", None)
    permissions = [str(p) for p in raw_permissions] if isinstance(raw_permissions, (list, tuple, set)) else []
    return AdminUserResponse(
        id=str(user.id),
        email=user.email,
        nickname=user.nickname,
        role=str(getattr(user, "role", None) or "user"),
        permissions=permissions,
        is_active=bool(getattr(user, "is_active", True)),
        two_factor_enabled=bool(getattr(user, "two_factor_enabled", False)),
        two_factor_enabled_at=getattr(user, "two_factor_enabled_at", None),
        last_access_dt=getattr(user, "last_access_dt", None),
        created_at=user.created_at,
        failed_access=int(getattr(user, "failed_access", 0)),
        max_fail=int(getattr(user, "max_fail", 5)),
        is_deleted=bool(getattr(user, "is_deleted", False)),
        is_primary_admin=bool(getattr(user, "is_primary_admin", False)),
        approval_status=str(getattr(user, "approval_status", APPROVAL_PENDING) or APPROVAL_PENDING),
        approved_by=getattr(user, "approved_by", None),
        approved_at=getattr(user, "approved_at", None),
        approval_note=getattr(user, "approval_note", None),
    )


async def get_target_user(storage_db, user_id: str) -> Users:
    rows = await storage_db.select(select(Users).where(Users.id == user_id))
    user = rows[0] if rows else None
    if user is None:
        raise NotFoundError(
            "User not found.",
            code="USER_NOT_FOUND",
        )
    return user


async def list_users(
    *,
    search: str | None = None,
    role: str | None = None,
    is_active: bool | None = None,
    is_deleted: bool | None = None,
    limit: int = 20,
    offset: int = 0,
) -> AdminUserListResponse:
    await reconcile_admin_accounts(notify=True)
    storage_db = get_storage_db()
    filters = []

    if search and search.strip():
        pattern = f"%{search.strip()}%"
        filters.append(
            or_(
                Users.email.ilike(pattern),
                Users.nickname.ilike(pattern),
            )
        )
    if role is not None and role.strip():
        filters.append(Users.role == role.strip())
    if is_active is not None:
        filters.append(Users.is_active == is_active)
    if is_deleted is not None:
        filters.append(Users.is_deleted == is_deleted)

    count_stmt = select(func.count(Users.id))
    query_stmt = select(Users)
    if filters:
        count_stmt = count_stmt.where(*filters)
        query_stmt = query_stmt.where(*filters)

    query_stmt = query_stmt.order_by(Users.created_at.desc()).limit(limit).offset(offset)

    total_rows = await storage_db.select(count_stmt)
    total = int(total_rows[0]) if total_rows else 0
    users = await storage_db.select(query_stmt)

    return AdminUserListResponse(
        items=[to_admin_user_response(user) for user in users],
        total=total,
        limit=limit,
        offset=offset,
    )


async def get_user_kpis() -> AdminUserKpisResponse:
    storage_db = get_storage_db()
    total_rows = await storage_db.select(select(func.count(Users.id)))
    inactive_rows = await storage_db.select(
        select(func.count(Users.id)).where(
            Users.is_active.is_(False),
            Users.is_deleted.is_(False),
        )
    )
    deleted_rows = await storage_db.select(
        select(func.count(Users.id)).where(Users.is_deleted.is_(True))
    )
    return AdminUserKpisResponse(
        total=int(total_rows[0]) if total_rows else 0,
        inactive=int(inactive_rows[0]) if inactive_rows else 0,
        deleted=int(deleted_rows[0]) if deleted_rows else 0,
    )


async def get_user_detail(user_id: str) -> AdminUserResponse:
    storage_db = get_storage_db()
    user = await get_target_user(storage_db, user_id)
    return to_admin_user_response(user)


async def update_user_permissions(
    user_id: str,
    payload: AdminUpdatePermissionsRequest,
    *,
    admin_id: str,
) -> AdminUserResponse:
    storage_db = get_storage_db()
    user = await get_target_user(storage_db, user_id)

    updates: dict = {}
    if payload.role is not None:
        normalized_role = payload.role.strip()
        if str(user.id) == admin_id and normalized_role != "admin":
            raise BadRequestError(
                "Cannot remove admin role from your own active account.",
                code="SELF_DEMOTION_FORBIDDEN",
            )
        if is_primary_admin_user(user) and normalized_role != "admin":
            raise ForbiddenError(
                "Cannot remove admin role from the primary administrator account.",
                code="PRIMARY_ADMIN_PROTECTED",
            )
        if not await role_exists(normalized_role):
            raise BadRequestError(
                f"Role '{normalized_role}' does not exist.",
                code="ROLE_NOT_FOUND",
            )
        updates["role"] = normalized_role

    if payload.permissions is not None:
        updates["permissions"] = await validate_permission_codes(payload.permissions)

    if not updates:
        raise BadRequestError(
            "Provide at least one of 'role' or 'permissions' to update.",
            code="NO_FIELDS_TO_UPDATE",
        )

    await storage_db.update(
        update(Users)
        .where(Users.id == user.id)
        .values(**updates)
    )
    for key, value in updates.items():
        setattr(user, key, value)

    await auth_service.revoke_all_for_user(str(user.id))

    if AUTH_LOGGER:
        AUTH_LOGGER.info(f"admin '{admin_id}' updated role/permissions for user '{user.id}'")

    return to_admin_user_response(user)


async def update_user_status(
    user_id: str,
    payload: AdminUpdateStatusRequest,
    *,
    admin_id: str,
) -> AdminUserResponse:
    storage_db = get_storage_db()
    user = await get_target_user(storage_db, user_id)

    if str(user.id) == admin_id and not payload.is_active:
        raise BadRequestError(
            "Cannot deactivate your own active admin account.",
            code="SELF_DEACTIVATION_FORBIDDEN",
        )

    if is_primary_admin_user(user) and not payload.is_active:
        raise ForbiddenError(
            "The primary administrator account cannot be deactivated.",
            code="PRIMARY_ADMIN_PROTECTED",
        )

    if payload.is_active and getattr(user, "is_deleted", False):
        raise BadRequestError(
            "Cannot activate a deleted user. Use /recover instead.",
            code="USER_DELETED",
        )

    if payload.is_active:
        approval_status = str(getattr(user, "approval_status", APPROVAL_PENDING) or APPROVAL_PENDING)
        if approval_status != APPROVAL_APPROVED:
            raise ForbiddenError(
                "Unapproved backup accounts must be reviewed via the approval dialog with password and 2FA verification.",
                code="APPROVAL_REQUIRED",
            )
        policy = await get_account_policy_summary()
        if int(policy["approved_count"]) > MAX_ALLOWED_ACCOUNTS:
            raise ForbiddenError(
                f"Maximum account limit ({MAX_ALLOWED_ACCOUNTS}) exceeded.",
                code="ACCOUNT_LIMIT_EXCEEDED",
            )

    update_values: dict = {}
    if payload.is_active:
        if hasattr(user, "activate"):
            prev_failed = getattr(user, "failed_access", 0)
            user.activate()
            if not payload.reset_failed_access and hasattr(user, "failed_access"):
                user.failed_access = prev_failed
        else:
            user.is_active = True
        update_values["is_active"] = bool(getattr(user, "is_active", True))
        if hasattr(user, "failed_access"):
            update_values["failed_access"] = user.failed_access
    else:
        if hasattr(user, "deactivate"):
            user.deactivate()
        else:
            user.is_active = False
        update_values["is_active"] = bool(getattr(user, "is_active", False))

    await storage_db.update(
        update(Users)
        .where(Users.id == user.id)
        .values(**update_values)
    )

    if not payload.is_active:
        await auth_service.revoke_all_for_user(str(user.id))

    if AUTH_LOGGER:
        AUTH_LOGGER.info(
            f"admin '{admin_id}' set is_active={update_values['is_active']} for user '{user.id}'"
        )

    return to_admin_user_response(user)


async def delete_user(
    user_id: str,
    *,
    admin_id: str,
) -> AdminUserResponse:
    storage_db = get_storage_db()
    user = await get_target_user(storage_db, user_id)

    if str(user.id) == admin_id:
        raise BadRequestError(
            "Cannot delete your own active admin account.",
            code="SELF_DELETION_FORBIDDEN",
        )

    if is_primary_admin_user(user):
        raise ForbiddenError(
            "The primary administrator account cannot be deleted.",
            code="PRIMARY_ADMIN_PROTECTED",
        )

    if getattr(user, "is_deleted", False):
        raise BadRequestError(
            "User account is already deleted.",
            code="USER_ALREADY_DELETED",
        )

    update_values: dict = {}
    if hasattr(user, "delete_row"):
        user.delete_row()
        update_values["is_deleted"] = user.is_deleted
    else:
        user.is_deleted = True
        update_values["is_deleted"] = True

    if hasattr(user, "deactivate"):
        user.deactivate()
        update_values["is_active"] = user.is_active
    else:
        user.is_active = False
        update_values["is_active"] = False

    await storage_db.update(
        update(Users)
        .where(Users.id == user.id)
        .values(**update_values)
    )

    await auth_service.revoke_all_for_user(str(user.id))

    if AUTH_LOGGER:
        AUTH_LOGGER.info(f"admin '{admin_id}' soft-deleted user '{user.id}'")

    return to_admin_user_response(user)


async def recover_user(
    user_id: str,
    *,
    admin_id: str,
) -> AdminUserResponse:
    storage_db = get_storage_db()
    user = await get_target_user(storage_db, user_id)

    if not getattr(user, "is_deleted", False):
        raise BadRequestError(
            "User account is not deleted.",
            code="USER_NOT_DELETED",
        )

    policy = await get_account_policy_summary()
    if int(policy["non_deleted_count"]) >= MAX_ALLOWED_ACCOUNTS:
        raise ForbiddenError(
            f"Maximum account limit ({MAX_ALLOWED_ACCOUNTS}) reached. Delete an extra account before recovering.",
            code="ACCOUNT_LIMIT_EXCEEDED",
        )

    update_values: dict = {}
    if hasattr(user, "recover_row"):
        user.recover_row()
        update_values["is_deleted"] = user.is_deleted
    else:
        user.is_deleted = False
        update_values["is_deleted"] = False

    if hasattr(user, "deactivate"):
        user.deactivate()
        update_values["is_active"] = user.is_active
    else:
        user.is_active = False
        update_values["is_active"] = False

    await storage_db.update(
        update(Users)
        .where(Users.id == user.id)
        .values(**update_values)
    )

    if AUTH_LOGGER:
        AUTH_LOGGER.info(
            f"admin '{admin_id}' recovered soft-deleted user '{user.id}' (kept is_active=False)"
        )

    return to_admin_user_response(user)


async def revoke_user_tokens(
    user_id: str,
    *,
    admin_id: str,
) -> AdminRevokeTokensResponse:
    storage_db = get_storage_db()
    user = await get_target_user(storage_db, user_id)

    revoked_count = await auth_service.revoke_all_for_user(str(user.id))

    if AUTH_LOGGER:
        AUTH_LOGGER.info(
            f"admin '{admin_id}' revoked {revoked_count} active token(s)/session(s) for user '{user.id}'"
        )

    return AdminRevokeTokensResponse(
        user_id=str(user.id),
        revoked_count=revoked_count,
    )


async def disable_user_two_factor(
    user_id: str,
    *,
    admin_id: str,
) -> AdminUserResponse:
    storage_db = get_storage_db()
    user = await get_target_user(storage_db, user_id)

    if is_primary_admin_user(user) and str(user.id) != str(admin_id):
        acting_rows = await storage_db.select(select(Users).where(Users.id == str(admin_id).strip()))
        enforce_primary_admin_or_raise(acting_rows[0] if acting_rows else None)

    if not getattr(user, "two_factor_enabled", False):
        raise BadRequestError(
            "Two-factor authentication is not enabled for this user.",
            code="TWO_FACTOR_NOT_ENABLED",
        )

    if hasattr(user, "disable_two_factor"):
        user.disable_two_factor()
    else:
        user.two_factor_enabled = False
        user.two_factor_secret = None
        user.two_factor_enabled_at = None

    await storage_db.update(
        update(Users)
        .where(Users.id == user.id)
        .values(
            two_factor_enabled=False,
            two_factor_secret=None,
            two_factor_enabled_at=None,
        )
    )

    await auth_service.revoke_all_for_user(str(user.id))

    try:
        await two_factor_reset_service.send_disabled_notice(
            email=user.email,
            recipient_name=getattr(user, "nickname", None),
            reason="admin",
        )
    except Exception as exc:
        if AUTH_LOGGER:
            AUTH_LOGGER.warning(f"failed to send admin 2FA disabled notice to '{user.email}': {exc}")

    if AUTH_LOGGER:
        AUTH_LOGGER.info(f"admin '{admin_id}' force-disabled 2FA for user '{user.id}'")

    return to_admin_user_response(user)


async def bulk_action_users(
    payload: AdminUserBulkActionRequest,
    *,
    admin_id: str,
) -> AdminUserBulkActionResponse:
    user_ids = list(dict.fromkeys(str(uid).strip() for uid in payload.user_ids if str(uid).strip()))
    if not user_ids:
        raise BadRequestError(
            "Select at least one user.",
            code="NO_USERS_SELECTED",
        )

    storage_db = get_storage_db()
    action = payload.action
    updated_ids: list[str] = []
    skipped_items: list[AdminUserBulkSkippedItem] = []

    async with storage_db.transaction():
        rows = await storage_db.select(select(Users).where(Users.id.in_(user_ids)))
        users_by_id = {str(u.id): u for u in rows}
        non_deleted_rows = await storage_db.select(select(Users.id).where(Users.is_deleted.is_(False)))
        running_non_deleted_count = len(non_deleted_rows)

        for uid in user_ids:
            user = users_by_id.get(uid)
            if user is None:
                skipped_items.append(AdminUserBulkSkippedItem(user_id=uid, reason="USER_NOT_FOUND"))
                continue

            is_deleted = bool(getattr(user, "is_deleted", False))
            approval_status = str(getattr(user, "approval_status", APPROVAL_PENDING) or APPROVAL_PENDING)
            if action == AdminUserBulkAction.ACTIVATE:
                if is_deleted:
                    skipped_items.append(AdminUserBulkSkippedItem(user_id=uid, reason="USER_DELETED"))
                    continue
                if approval_status != APPROVAL_APPROVED:
                    skipped_items.append(AdminUserBulkSkippedItem(user_id=uid, reason="APPROVAL_REQUIRED"))
                    continue
                updated_ids.append(uid)
            elif action == AdminUserBulkAction.DEACTIVATE:
                if uid == admin_id:
                    skipped_items.append(
                        AdminUserBulkSkippedItem(user_id=uid, reason="SELF_DEACTIVATION_FORBIDDEN")
                    )
                    continue
                if is_primary_admin_user(user):
                    skipped_items.append(
                        AdminUserBulkSkippedItem(user_id=uid, reason="PRIMARY_ADMIN_PROTECTED")
                    )
                    continue
                updated_ids.append(uid)
            elif action == AdminUserBulkAction.DELETE:
                if uid == admin_id:
                    skipped_items.append(
                        AdminUserBulkSkippedItem(user_id=uid, reason="SELF_DELETION_FORBIDDEN")
                    )
                    continue
                if is_primary_admin_user(user):
                    skipped_items.append(
                        AdminUserBulkSkippedItem(user_id=uid, reason="PRIMARY_ADMIN_PROTECTED")
                    )
                    continue
                if is_deleted:
                    skipped_items.append(
                        AdminUserBulkSkippedItem(user_id=uid, reason="USER_ALREADY_DELETED")
                    )
                    continue
                updated_ids.append(uid)
            elif action == AdminUserBulkAction.RECOVER:
                if not is_deleted:
                    skipped_items.append(AdminUserBulkSkippedItem(user_id=uid, reason="USER_NOT_DELETED"))
                    continue
                if running_non_deleted_count >= MAX_ALLOWED_ACCOUNTS:
                    skipped_items.append(
                        AdminUserBulkSkippedItem(user_id=uid, reason="ACCOUNT_LIMIT_EXCEEDED")
                    )
                    continue
                running_non_deleted_count += 1
                updated_ids.append(uid)

        if updated_ids:
            if action == AdminUserBulkAction.ACTIVATE:
                values: dict = {"is_active": True}
                if hasattr(Users, "failed_access"):
                    values["failed_access"] = 0
            elif action == AdminUserBulkAction.DEACTIVATE:
                values = {"is_active": False}
            elif action == AdminUserBulkAction.DELETE:
                values = {"is_deleted": True, "is_active": False}
            else:  # AdminUserBulkAction.RECOVER
                values = {"is_deleted": False, "is_active": False}

            await storage_db.update(
                update(Users)
                .where(Users.id.in_(updated_ids))
                .values(**values)
            )

    if updated_ids and action in (AdminUserBulkAction.DEACTIVATE, AdminUserBulkAction.DELETE):
        for uid in updated_ids:
            await auth_service.revoke_all_for_user(uid)

    if AUTH_LOGGER:
        AUTH_LOGGER.info(
            f"admin '{admin_id}' executed bulk_action='{action.value}' "
            f"(updated={len(updated_ids)}, skipped={len(skipped_items)})"
        )

    return AdminUserBulkActionResponse(
        action=action,
        requested_count=len(user_ids),
        updated_count=len(updated_ids),
        skipped_count=len(skipped_items),
        updated_ids=updated_ids,
        skipped_items=skipped_items,
    )


async def get_account_policy() -> AdminAccountPolicyResponse:
    await reconcile_admin_accounts(notify=True)
    summary = await get_account_policy_summary()
    return AdminAccountPolicyResponse(**summary)


async def review_backup_account(
    user_id: str,
    payload: AdminAccountApprovalRequest,
    *,
    admin_id: str,
) -> AdminUserResponse:
    user = await approve_or_reject_backup_account(
        user_id,
        admin_id=admin_id,
        approve=payload.approve,
        current_password=payload.current_password,
        totp_code=payload.totp_code,
        note=payload.note,
    )
    return to_admin_user_response(user)

