__all__ = [
    "account_recovery_service",
    "change_password",
    "confirm_account_recovery",
    "confirm_my_email_verification",
    "confirm_password_reset",
    "confirm_two_factor",
    "disable_two_factor",
    "get_authenticated_db_user",
    "get_my_profile",
    "password_reset_service",
    "request_account_recovery",
    "request_password_reset",
    "resend_verification_email",
    "send_my_email_verification_code",
    "setup_two_factor",
    "signup_user",
    "to_user_profile",
    "two_factor_setup_service",
    "update_my_profile",
    "verification_service",
    "verify_user_email",
    "withdraw_account",
]

# import modules
import hashlib
import hmac
import json
import secrets
import time
from datetime import datetime
from sqlalchemy import or_, select, update
from strelka import settings as strelka_settings
from strelka.authentications import (
    AccountRecoveryConfirmRequest,
    AccountRecoveryRequest,
    AccountRecoveryService,
    ActionStatusResponse,
    ChangePasswordRequest,
    EmailVerificationRequest,
    EmailVerificationService,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    PasswordResetService,
    ResendVerificationRequest,
    SignupResponse,
    TwoFactorConfirmRequest,
    TwoFactorDisableRequest,
    TwoFactorSetupRequest,
    TwoFactorSetupResponse,
    TwoFactorSetupService,
    VerificationActionResponse,
    hash_password,
    is_email_verification_required,
    is_two_factor_enabled,
    verify_password,
)
from strelka.databases import get_db_conn
from strelka.exceptions import (
    BadRequestError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ServiceError,
    ServiceUnavailableError,
    TooManyRequestsError,
    UnauthorizedError,
)
from strelka.loggers import Logger
from strelka.mails import render_verification_email, send_mail
from models.users import Users
from schemas.users import (
    EmailVerificationCodeConfirmRequest,
    UserProfileResponse,
    UserProfileUpdateRequest,
    UserWithdrawRequest,
    UsersSchema,
)
from . import get_storage_db
from .account_security import (
    APPROVAL_APPROVED,
    APPROVAL_PENDING,
    MAX_ALLOWED_ACCOUNTS,
    get_account_policy_summary,
    is_primary_admin_user,
)
from .auth import auth_service, two_factor_challenge_service, two_factor_reset_service
from .rbac import get_role_default_permissions

AUTH_LOGGER = Logger.loggers.get("auth")

verification_service = EmailVerificationService()
password_reset_service = PasswordResetService()
account_recovery_service = AccountRecoveryService()
two_factor_setup_service = TwoFactorSetupService()


def to_user_profile(user: Users) -> UserProfileResponse:
    raw_permissions = getattr(user, "permissions", None)
    permissions = [str(p) for p in raw_permissions] if isinstance(raw_permissions, (list, tuple, set)) else []
    return UserProfileResponse(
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
        is_primary_admin=bool(getattr(user, "is_primary_admin", False)),
        approval_status=str(getattr(user, "approval_status", APPROVAL_PENDING) or APPROVAL_PENDING),
        approved_by=getattr(user, "approved_by", None),
        approved_at=getattr(user, "approved_at", None),
        approval_note=getattr(user, "approval_note", None),
        email_verified_at=getattr(user, "email_verified_at", None),
    )


async def get_authenticated_db_user(storage_db, user_id: str) -> Users:
    rows = await storage_db.select(select(Users).where(Users.id == user_id))
    user = rows[0] if rows else None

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


async def signup_user(_payload: UsersSchema) -> SignupResponse:
    raise ForbiddenError(
        "Public signup is disabled. Internal accounts must be provisioned by an administrator.",
        code="SIGNUP_DISABLED",
    )


async def verify_user_email(_payload: EmailVerificationRequest) -> VerificationActionResponse:
    raise ForbiddenError(
        "Public email verification is disabled. Backup accounts require primary administrator approval.",
        code="EMAIL_VERIFICATION_DISABLED",
    )


async def resend_verification_email(_payload: ResendVerificationRequest) -> VerificationActionResponse:
    raise ForbiddenError(
        "Public email verification is disabled. Backup accounts require primary administrator approval.",
        code="EMAIL_VERIFICATION_DISABLED",
    )


async def get_my_profile(user_id: str) -> UserProfileResponse:
    storage_db = get_storage_db()
    user = await get_authenticated_db_user(storage_db, user_id)
    return to_user_profile(user)


async def update_my_profile(user_id: str, payload: UserProfileUpdateRequest) -> UserProfileResponse:
    storage_db = get_storage_db()
    user = await get_authenticated_db_user(storage_db, user_id)

    raw_updates = payload.model_dump(exclude_unset=True)
    updates: dict = {}

    if "nickname" in raw_updates and raw_updates["nickname"] is not None:
        normalized_nickname = raw_updates["nickname"].strip()
        if normalized_nickname != user.nickname:
            dup_rows = await storage_db.select(
                select(Users.id).where(
                    Users.nickname == normalized_nickname,
                    Users.id != user.id,
                )
            )
            if dup_rows:
                raise ConflictError(
                    "Nickname is already in use.",
                    code="NICKNAME_CONFLICT",
                )
        updates["nickname"] = normalized_nickname

    if updates:
        await storage_db.update(
            update(Users)
            .where(Users.id == user.id)
            .values(**updates)
        )
        for key, value in updates.items():
            setattr(user, key, value)

    return to_user_profile(user)


async def _handle_wrong_password(storage_db, user: Users, error_detail: str) -> None:
    if hasattr(user, "add_failed_access"):
        user.add_failed_access()
        state_values: dict = {}
        for field in ("failed_access", "is_active"):
            if hasattr(user, field):
                state_values[field] = getattr(user, field)
        if state_values:
            await storage_db.update(
                update(Users)
                .where(Users.id == user.id)
                .values(**state_values)
            )

        if not getattr(user, "is_active", True):
            await auth_service.revoke_all_for_user(str(user.id))
            if AUTH_LOGGER:
                AUTH_LOGGER.warning(
                    f"account locked and tokens/sessions revoked after repeated wrong password for user '{user.id}'"
                )
            raise ForbiddenError(
                "Account locked due to too many failed password attempts.",
                code="ACCOUNT_LOCKED",
            )

    raise BadRequestError(
        error_detail,
        code="INVALID_PASSWORD",
    )


async def change_password(user_id: str, payload: ChangePasswordRequest) -> ActionStatusResponse:
    storage_db = get_storage_db()
    user = await get_authenticated_db_user(storage_db, user_id)

    if not verify_password(payload.current_password, user.password):
        await _handle_wrong_password(
            storage_db=storage_db,
            user=user,
            error_detail="Current password is incorrect.",
        )

    if verify_password(payload.new_password, user.password):
        raise BadRequestError(
            "New password must be different from the current password.",
            code="SAME_PASSWORD",
        )

    update_values: dict = {"password": hash_password(payload.new_password)}
    if hasattr(user, "reset_failed_access"):
        user.reset_failed_access()
        if hasattr(user, "failed_access"):
            update_values["failed_access"] = user.failed_access

    await storage_db.update(
        update(Users)
        .where(Users.id == user.id)
        .values(**update_values)
    )

    await auth_service.revoke_all_for_user(str(user.id))

    if AUTH_LOGGER:
        AUTH_LOGGER.info(f"password changed and all tokens/sessions revoked for user '{user.id}'")

    return ActionStatusResponse(
        success=True,
        message="Password changed successfully. Please sign in again.",
    )


async def request_password_reset(
    payload: PasswordResetRequest,
    *,
    base_url: str | None = None,
) -> ActionStatusResponse:
    storage_db = get_storage_db()
    normalized_email = payload.email.strip().lower()

    rows = await storage_db.select(select(Users).where(Users.email == normalized_email))
    user = rows[0] if rows else None

    if user is None or getattr(user, "is_deleted", False):
        raise NotFoundError(
            "User account not found.",
            code="USER_NOT_FOUND",
        )

    is_active = bool(getattr(user, "is_active", False))
    is_locked = getattr(user, "failed_access", 0) >= getattr(user, "max_fail", 5)
    if not is_active and not is_locked:
        raise ForbiddenError(
            "Account is inactive and cannot reset password.",
            code="ACCOUNT_INACTIVE",
        )

    try:
        await password_reset_service.issue_and_send(
            user_id=str(user.id),
            email=user.email,
            base_url=base_url,
            recipient_name=getattr(user, "nickname", None),
            raise_on_cooldown=True,
        )
    except ServiceError:
        raise
    except Exception as e:
        if AUTH_LOGGER:
            AUTH_LOGGER.error(f"failed to send password reset email to '{user.email}': {e}")
        raise ServiceUnavailableError(
            "Failed to send password reset email. Please try again shortly.",
            code="MAIL_SEND_FAILED",
        ) from e

    return ActionStatusResponse(
        success=True,
        message="Password reset link has been sent to your email.",
    )


async def confirm_password_reset(payload: PasswordResetConfirmRequest) -> ActionStatusResponse:
    storage_db = get_storage_db()
    token_data = await password_reset_service.verify_and_consume(payload.token)

    rows = await storage_db.select(select(Users).where(Users.id == token_data["user_id"]))
    user = rows[0] if rows else None

    if user is None or getattr(user, "is_deleted", False):
        raise NotFoundError(
            "User account not found.",
            code="USER_NOT_FOUND",
        )

    is_active = bool(getattr(user, "is_active", False))
    is_locked = getattr(user, "failed_access", 0) >= getattr(user, "max_fail", 5)
    if not is_active and not is_locked:
        raise ForbiddenError(
            "Account is inactive and cannot reset password.",
            code="ACCOUNT_INACTIVE",
        )

    update_values: dict = {"password": hash_password(payload.new_password)}
    if hasattr(user, "reset_failed_access"):
        user.reset_failed_access()
        if hasattr(user, "is_active"):
            update_values["is_active"] = user.is_active
        if hasattr(user, "failed_access"):
            update_values["failed_access"] = user.failed_access

    await storage_db.update(
        update(Users)
        .where(Users.id == user.id)
        .values(**update_values)
    )

    await auth_service.revoke_all_for_user(str(user.id))

    if AUTH_LOGGER:
        AUTH_LOGGER.info(f"password reset completed and all tokens/sessions revoked for user '{user.id}'")

    return ActionStatusResponse(
        success=True,
        message="Password has been reset successfully. Please sign in with your new password.",
    )


async def withdraw_account(user_id: str, payload: UserWithdrawRequest) -> ActionStatusResponse:
    storage_db = get_storage_db()
    user = await get_authenticated_db_user(storage_db, user_id)

    if is_primary_admin_user(user):
        raise BadRequestError(
            "The primary administrator account cannot be withdrawn.",
            code="PRIMARY_ADMIN_PROTECTED",
        )

    if not verify_password(payload.password, user.password):
        await _handle_wrong_password(
            storage_db=storage_db,
            user=user,
            error_detail="Password is incorrect.",
        )

    update_values: dict = {}
    if hasattr(user, "delete_row"):
        user.delete_row()
        update_values["is_deleted"] = user.is_deleted
    else:
        update_values["is_deleted"] = True

    if hasattr(user, "deactivate"):
        user.deactivate()
        update_values["is_active"] = user.is_active
    else:
        update_values["is_active"] = False

    await storage_db.update(
        update(Users)
        .where(Users.id == user.id)
        .values(**update_values)
    )

    await auth_service.revoke_all_for_user(str(user.id))

    if AUTH_LOGGER:
        AUTH_LOGGER.info(f"account soft-deleted and all tokens/sessions revoked for user '{user.id}'")

    return ActionStatusResponse(
        success=True,
        message="Account has been withdrawn.",
    )


async def request_account_recovery(
    payload: AccountRecoveryRequest,
    *,
    base_url: str | None = None,
) -> ActionStatusResponse:
    import settings

    storage_db = get_storage_db()
    normalized_email = payload.email.strip().lower()
    auth_cfg = getattr(settings, "AUTH", None) or {}
    reveal_status = bool(auth_cfg.get("reveal_account_status_on_recovery", True))

    rows = await storage_db.select(select(Users).where(Users.email == normalized_email))
    user = rows[0] if rows else None

    if user is None:
        if reveal_status:
            raise NotFoundError(
                "No account found with that email address.",
                code="USER_NOT_FOUND",
            )
        return ActionStatusResponse(
            success=True,
            message="If the withdrawn account exists, an account recovery link and token have been sent to your email.",
        )

    if not getattr(user, "is_deleted", False):
        if reveal_status:
            if getattr(user, "is_active", False):
                raise BadRequestError(
                    "This account is not withdrawn. If you forgot your password, please use password reset.",
                    code="USER_NOT_DELETED_ACTIVE",
                )
            raise BadRequestError(
                "This account is inactive or suspended rather than withdrawn. Please contact an administrator.",
                code="USER_NOT_DELETED_INACTIVE",
            )
        return ActionStatusResponse(
            success=True,
            message="If the withdrawn account exists, an account recovery link and token have been sent to your email.",
        )

    try:
        await account_recovery_service.issue_and_send(
            user_id=str(user.id),
            email=user.email,
            base_url=base_url,
            recipient_name=getattr(user, "nickname", None),
            raise_on_cooldown=reveal_status,
        )
    except ServiceUnavailableError:
        raise
    except ServiceError:
        if reveal_status:
            raise
    except Exception as e:
        if AUTH_LOGGER:
            AUTH_LOGGER.error(f"failed to send account recovery email to '{user.email}': {e}")
        raise ServiceUnavailableError(
            "Failed to send account recovery email. Please try again shortly.",
            code="MAIL_SEND_FAILED",
        ) from e

    return ActionStatusResponse(
        success=True,
        message="Account recovery link has been sent to your email."
        if reveal_status
        else "If the withdrawn account exists, an account recovery link and token have been sent to your email.",
    )


async def confirm_account_recovery(payload: AccountRecoveryConfirmRequest) -> ActionStatusResponse:
    storage_db = get_storage_db()
    token_data = await account_recovery_service.verify_and_consume(payload.token)

    rows = await storage_db.select(select(Users).where(Users.id == token_data["user_id"]))
    user = rows[0] if rows else None

    if user is None or user.email.strip().lower() != token_data["email"]:
        raise NotFoundError(
            "User account not found.",
            code="USER_NOT_FOUND",
        )

    if not getattr(user, "is_deleted", False):
        raise BadRequestError(
            "Account is not deleted.",
            code="USER_NOT_DELETED",
        )

    policy = await get_account_policy_summary()
    if int(policy["non_deleted_count"]) >= MAX_ALLOWED_ACCOUNTS:
        raise ForbiddenError(
            f"Maximum account limit ({MAX_ALLOWED_ACCOUNTS}) reached. Delete an extra account before recovering.",
            code="ACCOUNT_LIMIT_EXCEEDED",
        )

    update_values: dict = {"password": hash_password(payload.new_password)}
    if hasattr(user, "recover_row"):
        user.recover_row()
        update_values["is_deleted"] = user.is_deleted
    else:
        user.is_deleted = False
        update_values["is_deleted"] = False

    requires_reapproval = (
        not bool(getattr(user, "is_primary_admin", False))
        and str(getattr(user, "approval_status", APPROVAL_PENDING) or APPROVAL_PENDING) != APPROVAL_APPROVED
    )
    if requires_reapproval:
        update_values["approval_status"] = APPROVAL_PENDING
        update_values["is_active"] = False
        user.approval_status = APPROVAL_PENDING
        user.is_active = False
        if hasattr(user, "failed_access"):
            user.failed_access = 0
            update_values["failed_access"] = 0
    elif hasattr(user, "activate"):
        user.activate()
        update_values["is_active"] = user.is_active
        if hasattr(user, "failed_access"):
            update_values["failed_access"] = user.failed_access
    else:
        user.is_active = True
        update_values["is_active"] = True
        if hasattr(user, "failed_access"):
            user.failed_access = 0
            update_values["failed_access"] = 0

    await storage_db.update(
        update(Users)
        .where(Users.id == user.id)
        .values(**update_values)
    )

    await auth_service.revoke_all_for_user(str(user.id))

    if AUTH_LOGGER:
        AUTH_LOGGER.info(
            f"account recovered with new password (reapproval_required={requires_reapproval}) for user '{user.id}'"
        )

    return ActionStatusResponse(
        success=True,
        message=(
            "Account has been recovered and is waiting for primary administrator approval."
            if requires_reapproval
            else "Account has been recovered with a new password. Please sign in."
        ),
    )


async def setup_two_factor(user_id: str, payload: TwoFactorSetupRequest) -> TwoFactorSetupResponse:
    if not is_two_factor_enabled():
        raise BadRequestError(
            "Two-factor authentication is disabled for this application.",
            code="TWO_FACTOR_DISABLED",
        )

    storage_db = get_storage_db()
    user = await get_authenticated_db_user(storage_db, user_id)

    if not verify_password(payload.password, user.password):
        await _handle_wrong_password(
            storage_db=storage_db,
            user=user,
            error_detail="Password is incorrect.",
        )

    if getattr(user, "two_factor_enabled", False):
        raise BadRequestError(
            "Two-factor authentication is already enabled for this account.",
            code="TWO_FACTOR_ALREADY_ENABLED",
        )

    setup_data = await two_factor_setup_service.begin_setup(
        user_id=str(user.id),
        account_name=user.email,
    )
    return TwoFactorSetupResponse(**setup_data)


async def confirm_two_factor(user_id: str, payload: TwoFactorConfirmRequest) -> UserProfileResponse:
    if not is_two_factor_enabled():
        raise BadRequestError(
            "Two-factor authentication is disabled for this application.",
            code="TWO_FACTOR_DISABLED",
        )

    storage_db = get_storage_db()
    user = await get_authenticated_db_user(storage_db, user_id)

    if getattr(user, "two_factor_enabled", False):
        raise BadRequestError(
            "Two-factor authentication is already enabled for this account.",
            code="TWO_FACTOR_ALREADY_ENABLED",
        )

    encrypted_secret = await two_factor_setup_service.confirm_setup(str(user.id), payload.code)

    if hasattr(user, "enable_two_factor"):
        user.enable_two_factor(encrypted_secret)
    else:
        user.two_factor_enabled = True
        user.two_factor_secret = encrypted_secret

    await storage_db.update(
        update(Users)
        .where(Users.id == user.id)
        .values(
            two_factor_enabled=bool(getattr(user, "two_factor_enabled", True)),
            two_factor_secret=getattr(user, "two_factor_secret", encrypted_secret),
            two_factor_enabled_at=getattr(user, "two_factor_enabled_at", None),
        )
    )

    if AUTH_LOGGER:
        AUTH_LOGGER.info(f"2FA enabled for user '{user.id}'")

    return to_user_profile(user)


async def disable_two_factor(user_id: str, payload: TwoFactorDisableRequest) -> ActionStatusResponse:
    storage_db = get_storage_db()
    user = await get_authenticated_db_user(storage_db, user_id)

    if not verify_password(payload.password, user.password):
        await _handle_wrong_password(
            storage_db=storage_db,
            user=user,
            error_detail="Password is incorrect.",
        )

    await two_factor_challenge_service.verify_user_totp(user, payload.code)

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
            reason="self_service",
        )
    except Exception as exc:
        if AUTH_LOGGER:
            AUTH_LOGGER.warning(f"failed to send 2FA disabled notice to '{user.email}': {exc}")

    if AUTH_LOGGER:
        AUTH_LOGGER.info(f"2FA disabled and tokens/sessions revoked for user '{user.id}'")

    return ActionStatusResponse(
        success=True,
        message="Two-factor authentication has been disabled. Please sign in again.",
    )


def _get_email_verify_settings() -> dict[str, int | str]:
    auth_cfg = getattr(strelka_settings, "AUTH", None)
    cfg = auth_cfg if isinstance(auth_cfg, dict) else {}
    app_key = str(getattr(strelka_settings, "APP_KEY", "strelka") or "strelka").strip().lower()
    raw_prefix = str(cfg.get("verification_prefix") or f"{app_key}:auth:email_verify:")
    prefix = raw_prefix if raw_prefix.endswith(":") else f"{raw_prefix}:"
    return {
        "cache_alias": str(cfg.get("cache_alias") or "cache"),
        "prefix": f"{prefix}profile:",
        "ttl": max(60, int(cfg.get("verification_ttl") or 600)),
        "code_length": max(4, min(12, int(cfg.get("verification_code_length") or 6))),
        "max_attempts": max(1, int(cfg.get("verification_max_attempts") or 5)),
        "cooldown": max(10, int(cfg.get("verification_resend_cooldown") or 60)),
    }


def _hash_email_verify_code(user_id: str, code: str) -> str:
    return hashlib.sha256(f"{user_id}:{code.strip()}".encode("utf-8")).hexdigest()


def _get_cache_db_or_raise(cache_alias: str):
    cache_db = get_db_conn(alias=cache_alias)
    if cache_db is None:
        raise ServiceUnavailableError(
            f"Cache connection '{cache_alias}' is not configured.",
            code="CACHE_NOT_CONFIGURED",
        )
    return cache_db


async def send_my_email_verification_code(user_id: str) -> ActionStatusResponse:
    if not is_email_verification_required():
        raise BadRequestError(
            "Email verification is disabled for this application.",
            code="EMAIL_VERIFICATION_DISABLED",
        )

    storage_db = get_storage_db()
    user = await get_authenticated_db_user(storage_db, user_id)

    if getattr(user, "email_verified_at", None) is not None:
        raise BadRequestError(
            "Your email address is already verified.",
            code="EMAIL_ALREADY_VERIFIED",
        )

    vcfg = _get_email_verify_settings()
    cache_db = _get_cache_db_or_raise(str(vcfg["cache_alias"]))
    code_key = f"{vcfg['prefix']}{user.id}:code"
    cooldown_key = f"{vcfg['prefix']}{user.id}:cooldown"

    if await cache_db.select(cooldown_key):
        raise TooManyRequestsError(
            "Please wait before requesting another verification code.",
            code="VERIFICATION_RESEND_COOLDOWN",
        )

    code_length = int(vcfg["code_length"])
    ttl = int(vcfg["ttl"])
    cooldown = int(vcfg["cooldown"])
    code = "".join(str(secrets.randbelow(10)) for _ in range(code_length))
    record = json.dumps(
        {
            "code_hash": _hash_email_verify_code(str(user.id), code),
            "attempts": 0,
            "expires_at": int(time.time()) + ttl,
        }
    )

    await cache_db.insert(code_key, record, ex=ttl)
    await cache_db.insert(cooldown_key, "1", ex=cooldown)

    app_name = str(getattr(strelka_settings, "APP_NAME", "Biz Desk") or "Biz Desk")
    subject = f"[{app_name}] 이메일 수신 인증"
    body, html_body = render_verification_email(
        code=code,
        ttl_seconds=ttl,
        service_name=app_name,
        recipient_name=str(getattr(user, "nickname", None) or user.email),
    )

    try:
        await send_mail(to=user.email, subject=subject, body=body, html=html_body)
    except ServiceError:
        await cache_db.delete(code_key)
        await cache_db.delete(cooldown_key)
        raise
    except Exception as exc:
        await cache_db.delete(code_key)
        await cache_db.delete(cooldown_key)
        if AUTH_LOGGER:
            AUTH_LOGGER.error(f"failed to send profile email verification code to '{user.email}': {exc}")
        raise ServiceUnavailableError(
            "Failed to send verification email. Please try again shortly.",
            code="MAIL_SEND_FAILED",
        ) from exc

    if AUTH_LOGGER:
        AUTH_LOGGER.info(f"profile email verification code issued for user '{user.id}'")

    return ActionStatusResponse(
        success=True,
        message="Verification code has been sent to your email address.",
    )


async def confirm_my_email_verification(
    user_id: str,
    payload: EmailVerificationCodeConfirmRequest,
) -> UserProfileResponse:
    if not is_email_verification_required():
        raise BadRequestError(
            "Email verification is disabled for this application.",
            code="EMAIL_VERIFICATION_DISABLED",
        )

    storage_db = get_storage_db()
    user = await get_authenticated_db_user(storage_db, user_id)

    if getattr(user, "email_verified_at", None) is not None:
        return to_user_profile(user)

    vcfg = _get_email_verify_settings()
    cache_db = _get_cache_db_or_raise(str(vcfg["cache_alias"]))
    code_key = f"{vcfg['prefix']}{user.id}:code"
    cooldown_key = f"{vcfg['prefix']}{user.id}:cooldown"

    raw = await cache_db.select(code_key)
    if not raw:
        raise BadRequestError(
            "Verification code has expired or was not requested.",
            code="VERIFICATION_CODE_EXPIRED",
        )

    try:
        record = json.loads(raw) if isinstance(raw, (str, bytes, bytearray)) else dict(raw)
    except Exception:
        await cache_db.delete(code_key)
        raise BadRequestError(
            "Verification code has expired or is invalid. Please request a new code.",
            code="VERIFICATION_CODE_EXPIRED",
        )

    attempts = int(record.get("attempts") or 0)
    max_attempts = int(vcfg["max_attempts"])
    if attempts >= max_attempts:
        await cache_db.delete(code_key)
        raise TooManyRequestsError(
            "Too many invalid verification attempts. Please request a new code.",
            code="VERIFICATION_MAX_ATTEMPTS",
        )

    expected_hash = str(record.get("code_hash") or "")
    provided_hash = _hash_email_verify_code(str(user.id), payload.code)
    if not expected_hash or not hmac.compare_digest(expected_hash, provided_hash):
        attempts += 1
        if attempts >= max_attempts:
            await cache_db.delete(code_key)
            raise TooManyRequestsError(
                "Too many invalid verification attempts. Please request a new code.",
                code="VERIFICATION_MAX_ATTEMPTS",
            )
        remaining_ttl = max(1, int(record.get("expires_at") or int(time.time()) + 60) - int(time.time()))
        record["attempts"] = attempts
        await cache_db.insert(code_key, json.dumps(record), ex=remaining_ttl)
        raise BadRequestError(
            "Verification code is incorrect.",
            code="INVALID_VERIFICATION_CODE",
        )

    now = datetime.utcnow()
    await storage_db.update(
        update(Users)
        .where(Users.id == user.id)
        .values(email_verified_at=now)
    )
    user.email_verified_at = now
    await cache_db.delete(code_key)
    await cache_db.delete(cooldown_key)

    if AUTH_LOGGER:
        AUTH_LOGGER.info(f"profile email verified for user '{user.id}'")

    return to_user_profile(user)
