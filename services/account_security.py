__all__ = [
    "APPROVAL_APPROVED",
    "APPROVAL_BLOCKED",
    "APPROVAL_PENDING",
    "APPROVAL_REJECTED",
    "MAX_ALLOWED_ACCOUNTS",
    "approve_or_reject_backup_account",
    "assert_user_allowed_to_signin",
    "enforce_primary_admin_or_raise",
    "get_account_policy_summary",
    "get_account_setup_redirect_url",
    "is_email_verification_setup_required",
    "is_primary_admin_user",
    "is_two_factor_setup_required",
    "reconcile_admin_accounts",
    "require_two_factor_enrolled",
    "user_requires_account_setup",
    "user_requires_email_verification",
    "user_requires_two_factor_setup",
]

# import modules
from datetime import datetime
from fastapi import Depends
from sqlalchemy import select, update
from strelka.authentications import (
    TwoFactorChallengeService,
    is_email_verification_required,
    is_two_factor_enabled,
    require_authenticated,
    verify_password,
)
from strelka.exceptions import (
    BadRequestError,
    ForbiddenError,
    NotFoundError,
    UnauthorizedError,
)
from strelka.loggers import Logger
from strelka.middlewares.authentication import StrelkaAuthUsers
from strelka.notifications import send_notification
from models.users import Users
from . import get_storage_db

AUTH_LOGGER = Logger.loggers.get("auth")

MAX_ALLOWED_ACCOUNTS = 2
APPROVAL_PENDING = "pending"
APPROVAL_APPROVED = "approved"
APPROVAL_REJECTED = "rejected"
APPROVAL_BLOCKED = "blocked"

_two_factor_challenge_service = TwoFactorChallengeService()


def is_primary_admin_user(user: Users | None) -> bool:
    return bool(
        user is not None
        and not getattr(user, "is_deleted", False)
        and getattr(user, "is_primary_admin", False)
        and getattr(user, "approval_status", APPROVAL_PENDING) == APPROVAL_APPROVED
    )


def is_two_factor_setup_required(user: Users | None) -> bool:
    if user is None or not is_two_factor_enabled():
        return False
    return not bool(getattr(user, "two_factor_enabled", False))


def is_email_verification_setup_required(user: Users | None) -> bool:
    if user is None or not is_email_verification_required():
        return False
    return getattr(user, "email_verified_at", None) is None


async def user_requires_two_factor_setup(user_id: str) -> bool:
    if not is_two_factor_enabled():
        return False
    storage_db = get_storage_db()
    rows = await storage_db.select(select(Users).where(Users.id == str(user_id).strip()))
    user = rows[0] if rows else None
    if user is None or getattr(user, "is_deleted", False):
        return False
    return is_two_factor_setup_required(user)


async def user_requires_email_verification(user_id: str) -> bool:
    if not is_email_verification_required():
        return False
    storage_db = get_storage_db()
    rows = await storage_db.select(select(Users).where(Users.id == str(user_id).strip()))
    user = rows[0] if rows else None
    if user is None or getattr(user, "is_deleted", False):
        return False
    return is_email_verification_setup_required(user)


async def get_account_setup_redirect_url(user_id: str) -> str | None:
    need_email = is_email_verification_required()
    need_2fa = is_two_factor_enabled()
    if not need_email and not need_2fa:
        return None
    storage_db = get_storage_db()
    rows = await storage_db.select(select(Users).where(Users.id == str(user_id).strip()))
    user = rows[0] if rows else None
    if user is None or getattr(user, "is_deleted", False):
        return None

    params: list[str] = []
    if need_email and is_email_verification_setup_required(user):
        params.append("require_email_verify=1")
    if need_2fa and is_two_factor_setup_required(user):
        params.append("require_2fa=1")
    if not params:
        return None
    return f"/profile?{'&'.join(params)}"


async def user_requires_account_setup(user_id: str) -> bool:
    return (await get_account_setup_redirect_url(user_id)) is not None


async def _notify_security_event(
    message: str,
    *,
    title: str,
    fields: dict[str, str] | None = None,
) -> None:
    try:
        await send_notification(
            message,
            channel="srv_ops",
            title=title,
            fields=fields,
            raise_on_error=False,
        )
    except Exception as exc:
        if AUTH_LOGGER:
            AUTH_LOGGER.warning(f"failed to send Slack security alert ({title}): {exc}")


async def _revoke_user_credentials(user_id: str) -> None:
    from .auth import auth_service

    try:
        await auth_service.revoke_all_for_user(str(user_id))
    except Exception as exc:
        if AUTH_LOGGER:
            AUTH_LOGGER.warning(f"failed to revoke sessions for user '{user_id}': {exc}")


async def _verify_admin_password_with_lockout(storage_db, admin_user: Users, plain_password: str) -> None:
    if verify_password(plain_password, admin_user.password):
        return

    if hasattr(admin_user, "add_failed_access"):
        admin_user.add_failed_access()
        state_values: dict = {}
        for field in ("failed_access", "is_active"):
            if hasattr(admin_user, field):
                state_values[field] = getattr(admin_user, field)
        if state_values:
            await storage_db.update(
                update(Users)
                .where(Users.id == admin_user.id)
                .values(**state_values)
            )

        if not getattr(admin_user, "is_active", True):
            await _revoke_user_credentials(str(admin_user.id))
            if AUTH_LOGGER:
                AUTH_LOGGER.warning(
                    f"primary admin account '{admin_user.id}' locked after repeated wrong password during backup approval"
                )
            await _notify_security_event(
                "백업 계정 승인 중 메인 관리자 비밀번호 연속 오입력으로 계정이 잠겼습니다.",
                title="Admin Account Locked",
                fields={"Email": admin_user.email, "User ID": str(admin_user.id)},
            )
            raise ForbiddenError(
                "Account locked due to too many failed password attempts.",
                code="ACCOUNT_LOCKED",
            )

    raise BadRequestError(
        "Current password is incorrect.",
        code="INVALID_PASSWORD",
    )


def enforce_primary_admin_or_raise(user: Users | None) -> Users:
    if user is None or getattr(user, "is_deleted", False):
        raise UnauthorizedError(
            "User account not found or withdrawn.",
            code="USER_NOT_FOUND",
        )
    if not getattr(user, "is_active", False):
        raise ForbiddenError(
            "Account is inactive or locked.",
            code="ACCOUNT_INACTIVE",
        )
    if str(getattr(user, "role", "") or "") != "admin":
        raise ForbiddenError(
            "Only the primary administrator can perform this action.",
            code="PRIMARY_ADMIN_REQUIRED",
        )
    if not is_primary_admin_user(user):
        raise ForbiddenError(
            "Only the primary administrator can perform this action.",
            code="PRIMARY_ADMIN_REQUIRED",
        )
    return user


def assert_user_allowed_to_signin(user: Users | None) -> None:
    if user is None or getattr(user, "is_deleted", False):
        return

    approval_status = str(getattr(user, "approval_status", APPROVAL_PENDING) or APPROVAL_PENDING)
    if approval_status == APPROVAL_APPROVED:
        return

    if approval_status == APPROVAL_REJECTED:
        raise ForbiddenError(
            "This backup account request was rejected by the primary administrator.",
            code="ACCOUNT_APPROVAL_REJECTED",
        )
    if approval_status == APPROVAL_BLOCKED:
        raise ForbiddenError(
            "Account limit exceeded (maximum 2 accounts: 1 primary + 1 backup). This account is blocked.",
            code="ACCOUNT_LIMIT_EXCEEDED",
        )
    raise ForbiddenError(
        "This backup account is waiting for approval from the primary administrator.",
        code="ACCOUNT_PENDING_APPROVAL",
    )


async def reconcile_admin_accounts(*, notify: bool = True) -> dict[str, int]:
    """
    Idempotently enforce the 2-account internal policy (1 primary + 1 backup):
    - First admin account (when no approved account exists yet) is auto-approved as primary.
    - Second account starts as pending/inactive until approved by the primary admin.
    - Third and later non-deleted accounts are blocked/inactive immediately with an urgent alert.
    """
    storage_db = get_storage_db()
    rows = await storage_db.select(
        select(Users)
        .where(Users.is_deleted.is_(False))
        .order_by(Users.created_at.asc(), Users.id.asc())
    )

    stats = {
        "total": len(rows),
        "auto_approved_primary": 0,
        "held_pending": 0,
        "blocked_over_limit": 0,
    }
    if not rows:
        return stats

    primary_user: Users | None = next(
        (
            u for u in rows
            if getattr(u, "is_primary_admin", False)
            and str(getattr(u, "approval_status", "")) == APPROVAL_APPROVED
        ),
        None,
    )

    if primary_user is None:
        approved_admins = [
            u for u in rows
            if str(getattr(u, "approval_status", "")) == APPROVAL_APPROVED
            and str(getattr(u, "role", "") or "") == "admin"
        ]
        if approved_admins:
            primary_user = approved_admins[0]
            await storage_db.update(
                update(Users)
                .where(Users.id == primary_user.id)
                .values(is_primary_admin=True)
            )
            primary_user.is_primary_admin = True
        else:
            first_admin = next(
                (u for u in rows if str(getattr(u, "role", "") or "") == "admin"),
                None,
            )
            if first_admin is not None:
                now = datetime.utcnow()
                updates = {
                    "is_primary_admin": True,
                    "approval_status": APPROVAL_APPROVED,
                    "is_active": True,
                    "approved_at": getattr(first_admin, "approved_at", None) or now,
                    "approval_note": getattr(first_admin, "approval_note", None)
                    or "Initial primary admin account (auto-approved)",
                }
                await storage_db.update(
                    update(Users)
                    .where(Users.id == first_admin.id)
                    .values(**updates)
                )
                for key, value in updates.items():
                    setattr(first_admin, key, value)
                primary_user = first_admin
                stats["auto_approved_primary"] += 1
                if AUTH_LOGGER:
                    AUTH_LOGGER.info(
                        f"auto-approved initial primary admin account '{first_admin.id}' ({first_admin.email})"
                    )

    now_approved_ids: set[str] = set()
    if primary_user is not None:
        now_approved_ids.add(str(primary_user.id))

    backup_slot_taken = False
    for user in rows:
        uid = str(user.id)
        if primary_user is not None and uid == str(primary_user.id):
            continue

        was_active = bool(getattr(user, "is_active", False))
        was_primary = bool(getattr(user, "is_primary_admin", False))
        current_status = str(getattr(user, "approval_status", APPROVAL_PENDING) or APPROVAL_PENDING)

        if current_status == APPROVAL_APPROVED:
            if not backup_slot_taken and len(now_approved_ids) < MAX_ALLOWED_ACCOUNTS:
                now_approved_ids.add(uid)
                backup_slot_taken = True
                if was_primary:
                    await storage_db.update(
                        update(Users).where(Users.id == user.id).values(is_primary_admin=False)
                    )
                    user.is_primary_admin = False
                continue

            # Over the 2-account limit despite being marked approved
            await storage_db.update(
                update(Users)
                .where(Users.id == user.id)
                .values(
                    is_primary_admin=False,
                    approval_status=APPROVAL_BLOCKED,
                    is_active=False,
                    approval_note="Blocked automatically: exceeds maximum 2 accounts.",
                )
            )
            user.is_primary_admin = False
            user.approval_status = APPROVAL_BLOCKED
            user.is_active = False
            await _revoke_user_credentials(uid)
            stats["blocked_over_limit"] += 1
            if AUTH_LOGGER:
                AUTH_LOGGER.warning(
                    f"blocked over-limit account '{uid}' ({user.email}) — max {MAX_ALLOWED_ACCOUNTS} accounts allowed"
                )
            if notify:
                await _notify_security_event(
                    f"허용된 최대 계정 수({MAX_ALLOWED_ACCOUNTS}개)를 초과한 계정이 감지되어 자동 차단되었습니다.",
                    title="Security Alert: Over-Limit Account Blocked",
                    fields={"Email": user.email, "User ID": uid, "Role": str(getattr(user, "role", ""))},
                )
            continue

        if current_status == APPROVAL_PENDING:
            if not backup_slot_taken and len(now_approved_ids) < MAX_ALLOWED_ACCOUNTS:
                backup_slot_taken = True
                needs_update = was_active or was_primary
                if needs_update:
                    await storage_db.update(
                        update(Users)
                        .where(Users.id == user.id)
                        .values(
                            is_primary_admin=False,
                            approval_status=APPROVAL_PENDING,
                            is_active=False,
                        )
                    )
                    user.is_primary_admin = False
                    user.is_active = False
                    await _revoke_user_credentials(uid)
                    stats["held_pending"] += 1
                    if AUTH_LOGGER:
                        AUTH_LOGGER.warning(
                            f"backup account candidate '{uid}' ({user.email}) held as pending until primary admin approval"
                        )
                    if notify:
                        await _notify_security_event(
                            "신규 백업 계정 생성이 감지되어 메인 관리자 승인 대기(비활성) 상태로 전환되었습니다.",
                            title="Security Alert: Backup Account Pending Approval",
                            fields={"Email": user.email, "User ID": uid, "Role": str(getattr(user, "role", ""))},
                        )
                continue

            # Third or later account attempting to register as pending
            await storage_db.update(
                update(Users)
                .where(Users.id == user.id)
                .values(
                    is_primary_admin=False,
                    approval_status=APPROVAL_BLOCKED,
                    is_active=False,
                    approval_note="Blocked automatically: exceeds maximum 2 accounts.",
                )
            )
            user.is_primary_admin = False
            user.approval_status = APPROVAL_BLOCKED
            user.is_active = False
            await _revoke_user_credentials(uid)
            stats["blocked_over_limit"] += 1
            if AUTH_LOGGER:
                AUTH_LOGGER.warning(
                    f"blocked 3rd+ account '{uid}' ({user.email}) — max {MAX_ALLOWED_ACCOUNTS} accounts allowed"
                )
            if notify:
                await _notify_security_event(
                    f"허용된 최대 계정 수({MAX_ALLOWED_ACCOUNTS}개)를 초과한 추가 계정이 감지되어 즉시 차단되었습니다.",
                    title="Security Alert: Unauthorized Extra Account Blocked",
                    fields={"Email": user.email, "User ID": uid, "Role": str(getattr(user, "role", ""))},
                )
            continue

        # Rejected / blocked accounts must always stay inactive and non-primary
        if was_active or was_primary:
            await storage_db.update(
                update(Users)
                .where(Users.id == user.id)
                .values(is_primary_admin=False, is_active=False)
            )
            user.is_primary_admin = False
            user.is_active = False
            await _revoke_user_credentials(uid)
            if notify:
                await _notify_security_event(
                    f"차단/거절 상태({current_status}) 계정의 활성화가 감지되어 다시 비활성화되었습니다.",
                    title="Security Alert: Blocked Account Re-deactivated",
                    fields={"Email": user.email, "User ID": uid},
                )

    return stats


async def get_account_policy_summary() -> dict[str, int | bool]:
    storage_db = get_storage_db()
    rows = await storage_db.select(select(Users).where(Users.is_deleted.is_(False)))
    approved = sum(1 for u in rows if getattr(u, "approval_status", "") == APPROVAL_APPROVED)
    pending = sum(1 for u in rows if getattr(u, "approval_status", "") == APPROVAL_PENDING)
    blocked = sum(1 for u in rows if getattr(u, "approval_status", "") == APPROVAL_BLOCKED)
    rejected = sum(1 for u in rows if getattr(u, "approval_status", "") == APPROVAL_REJECTED)
    return {
        "max_accounts": MAX_ALLOWED_ACCOUNTS,
        "non_deleted_count": len(rows),
        "approved_count": approved,
        "pending_count": pending,
        "blocked_count": blocked,
        "rejected_count": rejected,
        "limit_exceeded": len(rows) > MAX_ALLOWED_ACCOUNTS,
    }


async def approve_or_reject_backup_account(
    target_user_id: str,
    *,
    admin_id: str,
    approve: bool,
    current_password: str,
    totp_code: str | None = None,
    note: str | None = None,
) -> Users:
    storage_db = get_storage_db()
    admin_rows = await storage_db.select(select(Users).where(Users.id == str(admin_id).strip()))
    acting_admin = enforce_primary_admin_or_raise(admin_rows[0] if admin_rows else None)

    target_rows = await storage_db.select(select(Users).where(Users.id == str(target_user_id).strip()))
    target_user = target_rows[0] if target_rows else None
    if target_user is None:
        raise NotFoundError("User not found.", code="USER_NOT_FOUND")
    if getattr(target_user, "is_deleted", False):
        raise BadRequestError("Cannot review a deleted user account.", code="USER_DELETED")
    if str(target_user.id) == str(acting_admin.id) or getattr(target_user, "is_primary_admin", False):
        raise BadRequestError(
            "Primary administrator account cannot be reviewed via backup approval.",
            code="PRIMARY_ADMIN_PROTECTED",
        )

    await _verify_admin_password_with_lockout(storage_db, acting_admin, current_password)

    if is_two_factor_enabled():
        if not bool(getattr(acting_admin, "two_factor_enabled", False)):
            raise ForbiddenError(
                "Two-factor authentication must be enabled before approving or rejecting a backup account.",
                code="TWO_FACTOR_SETUP_REQUIRED",
            )
        if not (totp_code or "").strip():
            raise BadRequestError(
                "Enter your 6-digit authenticator code to continue.",
                code="TWO_FACTOR_CODE_REQUIRED",
            )
        await _two_factor_challenge_service.verify_user_totp(acting_admin, (totp_code or "").strip())

    cleaned_note = (note or "").strip()[:255] or None
    now = datetime.utcnow()

    if approve:
        if str(getattr(target_user, "approval_status", "")) == APPROVAL_BLOCKED:
            raise ForbiddenError(
                "Blocked over-limit accounts cannot be approved. Delete excess accounts first.",
                code="ACCOUNT_LIMIT_EXCEEDED",
            )
        active_rows = await storage_db.select(select(Users).where(Users.is_deleted.is_(False)))
        other_approved = [
            u for u in active_rows
            if str(u.id) != str(target_user.id)
            and str(getattr(u, "approval_status", "")) == APPROVAL_APPROVED
        ]
        if len(other_approved) >= MAX_ALLOWED_ACCOUNTS:
            raise ForbiddenError(
                f"Maximum account limit ({MAX_ALLOWED_ACCOUNTS}) has already been reached.",
                code="ACCOUNT_LIMIT_EXCEEDED",
            )

        updates = {
            "approval_status": APPROVAL_APPROVED,
            "is_primary_admin": False,
            "is_active": True,
            "failed_access": 0,
            "approved_by": str(acting_admin.id),
            "approved_at": now,
            "approval_note": cleaned_note,
        }
        action_label = "승인"
        alert_title = "Backup Account Approved"
    else:
        updates = {
            "approval_status": APPROVAL_REJECTED,
            "is_primary_admin": False,
            "is_active": False,
            "approved_by": str(acting_admin.id),
            "approved_at": now,
            "approval_note": cleaned_note,
        }
        action_label = "거절"
        alert_title = "Backup Account Rejected"

    await storage_db.update(
        update(Users)
        .where(Users.id == target_user.id)
        .values(**updates)
    )
    for key, value in updates.items():
        setattr(target_user, key, value)

    if not approve:
        await _revoke_user_credentials(str(target_user.id))

    if AUTH_LOGGER:
        AUTH_LOGGER.info(
            f"primary admin '{acting_admin.id}' set backup account '{target_user.id}' approval_status='{updates['approval_status']}'"
        )

    await _notify_security_event(
        f"메인 관리자가 백업 계정({target_user.email})을 {action_label}했습니다.",
        title=alert_title,
        fields={
            "Target": target_user.email,
            "Approved By": acting_admin.email,
            "Status": updates["approval_status"],
            "Note": cleaned_note or "-",
        },
    )
    return target_user


async def require_two_factor_enrolled(
    current_user: StrelkaAuthUsers = Depends(require_authenticated),
) -> StrelkaAuthUsers:
    if not is_two_factor_enabled() and not is_email_verification_required():
        return current_user

    storage_db = get_storage_db()
    rows = await storage_db.select(select(Users).where(Users.id == current_user.id))
    user = rows[0] if rows else None

    if user is None or getattr(user, "is_deleted", False):
        raise UnauthorizedError("User account not found or withdrawn.", code="USER_NOT_FOUND")
    if not getattr(user, "is_active", False):
        raise ForbiddenError("Account is inactive or locked.", code="ACCOUNT_INACTIVE")

    assert_user_allowed_to_signin(user)

    if is_email_verification_setup_required(user):
        raise ForbiddenError(
            "Email verification is required before accessing this resource.",
            code="EMAIL_VERIFICATION_REQUIRED",
        )
    if is_two_factor_setup_required(user):
        raise ForbiddenError(
            "Two-factor authentication setup is required before accessing this resource.",
            code="TWO_FACTOR_SETUP_REQUIRED",
        )
    return current_user
