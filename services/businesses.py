__all__ = [
    "assert_business_writable",
    "create_business",
    "create_industry",
    "create_payment_account",
    "create_service_line",
    "create_tax_history",
    "delete_business",
    "delete_industry",
    "delete_payment_account",
    "delete_service_line",
    "delete_tax_history",
    "get_business_detail",
    "get_business_lock_status",
    "get_business_or_404",
    "is_business_closed",
    "list_businesses",
    "list_industries",
    "list_payment_accounts",
    "list_service_lines",
    "list_tax_histories",
    "relock_closed_business",
    "reveal_bank_account_number",
    "unlock_closed_business",
    "update_business",
    "update_industry",
    "update_payment_account",
    "update_service_line",
    "update_tax_history",
]

# import modules
import json
import time
from datetime import date, datetime, timedelta
from sqlalchemy import select, update
from strelka import settings as strelka_settings
from strelka.authentications import (
    TwoFactorChallengeService,
    is_two_factor_enabled,
)
from strelka.databases import get_db_conn
from strelka.exceptions import (
    BadRequestError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ServiceUnavailableError,
)
from strelka.loggers import Logger
from models.businesses import (
    BusinessIndustries,
    BusinessPaymentAccounts,
    BusinessTaxHistories,
    Businesses,
    ServiceLines,
)
from models.users import Users
from schemas.businesses import (
    BusinessCreateRequest,
    BusinessDetailResponse,
    BusinessLockStatusResponse,
    BusinessResponse,
    BusinessStatus,
    BusinessUnlockRequest,
    BusinessUpdateRequest,
    IndustryCreateRequest,
    IndustryResponse,
    IndustryUpdateRequest,
    PaymentAccountCreateRequest,
    PaymentAccountRevealRequest,
    PaymentAccountRevealResponse,
    PaymentAccountResponse,
    PaymentAccountType,
    PaymentAccountUpdateRequest,
    ServiceLineCreateRequest,
    ServiceLineResponse,
    ServiceLineUpdateRequest,
    TaxHistoryCreateRequest,
    TaxHistoryResponse,
    TaxHistoryUpdateRequest,
)
from . import get_storage_db
from .account_security import (
    _notify_security_event,
    _verify_admin_password_with_lockout,
    enforce_primary_admin_or_raise,
)
from .crypto import (
    decrypt_sensitive_text,
    encrypt_sensitive_text,
    mask_bank_account_number,
    mask_card_number,
)

BUSINESS_LOGGER = Logger.loggers.get("business")
_two_factor_challenge_service = TwoFactorChallengeService()


def _unlock_cache_key(business_id: str) -> str:
    app_key = str(getattr(strelka_settings, "APP_KEY", "bizdesk") or "bizdesk").strip().lower()
    return f"{app_key}:biz:unlock:{business_id}"


def _get_cache_db_optional():
    auth_cfg = getattr(strelka_settings, "AUTH", None)
    cache_alias = str(auth_cfg.get("cache_alias") or "cache") if isinstance(auth_cfg, dict) else "cache"
    return get_db_conn(alias=cache_alias)


def _get_cache_db_required():
    cache_db = _get_cache_db_optional()
    if cache_db is None:
        raise ServiceUnavailableError(
            "Cache connection is not configured for temporary unlock.",
            code="CACHE_NOT_CONFIGURED",
        )
    return cache_db


def is_business_closed(biz: Businesses) -> bool:
    if str(getattr(biz, "status", "") or "") == BusinessStatus.CLOSED.value:
        return True
    closed_at = getattr(biz, "closed_at", None)
    if closed_at is not None and closed_at <= date.today():
        return True
    return False


async def _read_unlock_payload(business_id: str) -> dict | None:
    cache_db = _get_cache_db_optional()
    if cache_db is None:
        return None
    try:
        raw = await cache_db.select(_unlock_cache_key(business_id))
    except Exception:
        return None
    if not raw:
        return None
    try:
        data = json.loads(raw) if isinstance(raw, (str, bytes, bytearray)) else dict(raw)
        expires_ts = int(data.get("expires_ts") or 0)
        if expires_ts and expires_ts <= int(time.time()):
            return None
        return data
    except Exception:
        return None


async def _verify_primary_admin_reauth(
    admin_id: str,
    current_password: str,
    totp_code: str | None,
) -> Users:
    storage_db = get_storage_db()
    rows = await storage_db.select(select(Users).where(Users.id == str(admin_id).strip()))
    acting_admin = enforce_primary_admin_or_raise(rows[0] if rows else None)

    await _verify_admin_password_with_lockout(storage_db, acting_admin, current_password)

    if is_two_factor_enabled():
        if not bool(getattr(acting_admin, "two_factor_enabled", False)):
            raise ForbiddenError(
                "Two-factor authentication must be enabled before performing this action.",
                code="TWO_FACTOR_SETUP_REQUIRED",
            )
        if not (totp_code or "").strip():
            raise BadRequestError(
                "Enter your 6-digit authenticator code to continue.",
                code="TWO_FACTOR_CODE_REQUIRED",
            )
        await _two_factor_challenge_service.verify_user_totp(acting_admin, (totp_code or "").strip())

    return acting_admin


async def get_business_or_404(business_id: str) -> Businesses:
    storage_db = get_storage_db()
    rows = await storage_db.select(
        select(Businesses).where(
            Businesses.id == str(business_id).strip(),
            Businesses.is_deleted.is_(False),
        )
    )
    if not rows:
        raise NotFoundError("Business not found.", code="BUSINESS_NOT_FOUND")
    return rows[0]


async def get_business_lock_status(business_id: str, *, biz: Businesses | None = None) -> BusinessLockStatusResponse:
    target = biz if biz is not None else await get_business_or_404(business_id)
    closed = is_business_closed(target)
    unlock_data = await _read_unlock_payload(str(target.id)) if closed else None
    is_unlocked = unlock_data is not None
    expires_at = None
    if unlock_data and unlock_data.get("expires_at"):
        try:
            expires_at = datetime.fromisoformat(str(unlock_data["expires_at"]))
        except Exception:
            expires_at = None

    return BusinessLockStatusResponse(
        business_id=str(target.id),
        is_closed=closed,
        is_unlocked=is_unlocked,
        is_read_only=closed and not is_unlocked,
        unlock_expires_at=expires_at,
        unlock_reason=str(unlock_data.get("reason") or "") or None if unlock_data else None,
        unlocked_by=str(unlock_data.get("unlocked_by_email") or unlock_data.get("unlocked_by") or "") or None
        if unlock_data
        else None,
    )


async def assert_business_writable(business_id: str) -> Businesses:
    biz = await get_business_or_404(business_id)
    if is_business_closed(biz):
        unlock_data = await _read_unlock_payload(str(biz.id))
        if unlock_data is None:
            raise ForbiddenError(
                "This business is closed and locked as read-only. Request a temporary unlock to modify records.",
                code="BUSINESS_CLOSED_READONLY",
            )
    return biz


def _to_business_response(biz: Businesses, *, is_read_only: bool | None = None) -> BusinessResponse:
    closed = is_business_closed(biz)
    return BusinessResponse(
        id=str(biz.id),
        name=biz.name,
        biz_reg_no=biz.biz_reg_no,
        entity_type=str(biz.entity_type),
        representative_name=biz.representative_name,
        tax_type=str(biz.tax_type),
        opened_at=biz.opened_at,
        closed_at=biz.closed_at,
        status=str(biz.status),
        address=biz.address,
        note=biz.note,
        is_closed=closed,
        is_read_only=closed if is_read_only is None else is_read_only,
        created_at=biz.created_at,
        updated_at=biz.updated_at,
    )


def _to_payment_account_response(acc: BusinessPaymentAccounts) -> PaymentAccountResponse:
    return PaymentAccountResponse(
        id=str(acc.id),
        business_id=str(acc.business_id),
        account_type=str(acc.account_type),
        alias=acc.alias,
        institution=acc.institution,
        account_holder=acc.account_holder,
        card_brand=acc.card_brand,
        billing_day=acc.billing_day,
        masked_number=acc.masked_number,
        has_encrypted_number=bool(acc.encrypted_number),
        import_preset=acc.import_preset,
        is_default=bool(acc.is_default),
        is_active=bool(acc.is_active),
        note=acc.note,
        created_at=acc.created_at,
    )


async def _sync_current_tax_type(storage_db, business_id: str) -> None:
    rows = await storage_db.select(
        select(BusinessTaxHistories)
        .where(
            BusinessTaxHistories.business_id == business_id,
            BusinessTaxHistories.is_deleted.is_(False),
        )
        .order_by(BusinessTaxHistories.effective_from.desc(), BusinessTaxHistories.id.desc())
    )
    if not rows:
        return
    today = date.today()
    active_row = next(
        (
            r for r in rows
            if r.effective_from <= today and (r.effective_to is None or r.effective_to >= today)
        ),
        rows[0],
    )
    await storage_db.update(
        update(Businesses)
        .where(Businesses.id == business_id)
        .values(tax_type=active_row.tax_type)
    )


async def list_businesses(*, include_closed: bool = True) -> list[BusinessResponse]:
    storage_db = get_storage_db()
    rows = await storage_db.select(
        select(Businesses)
        .where(Businesses.is_deleted.is_(False))
        .order_by(Businesses.created_at.asc(), Businesses.id.asc())
    )
    result: list[BusinessResponse] = []
    for biz in rows:
        lock_status = await get_business_lock_status(str(biz.id), biz=biz)
        if not include_closed and lock_status.is_closed:
            continue
        result.append(_to_business_response(biz, is_read_only=lock_status.is_read_only))
    return result


async def get_business_detail(business_id: str) -> BusinessDetailResponse:
    biz = await get_business_or_404(business_id)
    lock_status = await get_business_lock_status(str(biz.id), biz=biz)
    tax_histories = await list_tax_histories(str(biz.id))
    industries = await list_industries(str(biz.id))
    service_lines = await list_service_lines(str(biz.id))
    payment_accounts = await list_payment_accounts(str(biz.id))
    return BusinessDetailResponse(
        business=_to_business_response(biz, is_read_only=lock_status.is_read_only),
        lock_status=lock_status,
        tax_histories=tax_histories,
        industries=industries,
        service_lines=service_lines,
        payment_accounts=payment_accounts,
    )


async def create_business(payload: BusinessCreateRequest) -> BusinessResponse:
    storage_db = get_storage_db()
    biz_reg_no = (payload.biz_reg_no or "").strip() or None
    if biz_reg_no:
        dup = await storage_db.select(
            select(Businesses.id).where(
                Businesses.biz_reg_no == biz_reg_no,
                Businesses.is_deleted.is_(False),
            )
        )
        if dup:
            raise ConflictError(
                "A business with this registration number already exists.",
                code="DUPLICATE_BIZ_REG_NO",
            )

    biz = Businesses(
        name=payload.name.strip(),
        biz_reg_no=biz_reg_no,
        entity_type=payload.entity_type.value,
        representative_name=(payload.representative_name or "").strip() or None,
        tax_type=payload.tax_type.value,
        opened_at=payload.opened_at,
        closed_at=payload.closed_at,
        status=payload.status.value,
        address=(payload.address or "").strip() or None,
        note=(payload.note or "").strip() or None,
    )
    async with storage_db.transaction():
        await storage_db.insert(biz)
        initial_history = BusinessTaxHistories(
            business_id=str(biz.id),
            tax_type=payload.tax_type.value,
            effective_from=payload.opened_at or date.today(),
            effective_to=None,
            note="Initial tax type on business registration",
        )
        await storage_db.insert(initial_history)

    if BUSINESS_LOGGER:
        BUSINESS_LOGGER.info(f"business created '{biz.id}' ({biz.name})")
    lock_status = await get_business_lock_status(str(biz.id), biz=biz)
    return _to_business_response(biz, is_read_only=lock_status.is_read_only)


async def update_business(business_id: str, payload: BusinessUpdateRequest) -> BusinessResponse:
    biz = await assert_business_writable(business_id)
    storage_db = get_storage_db()
    raw = payload.model_dump(exclude_unset=True)
    if not raw:
        lock_status = await get_business_lock_status(str(biz.id), biz=biz)
        return _to_business_response(biz, is_read_only=lock_status.is_read_only)

    new_opened = raw.get("opened_at", biz.opened_at)
    new_closed = raw.get("closed_at", biz.closed_at)
    if new_opened and new_closed and new_closed < new_opened:
        raise BadRequestError("closed_at must be on or after opened_at.", code="INVALID_DATE_RANGE")

    updates: dict = {}
    if "name" in raw and raw["name"] is not None:
        updates["name"] = raw["name"].strip()
    if "biz_reg_no" in raw:
        reg = (raw["biz_reg_no"] or "").strip() or None
        if reg and reg != biz.biz_reg_no:
            dup = await storage_db.select(
                select(Businesses.id).where(
                    Businesses.biz_reg_no == reg,
                    Businesses.id != biz.id,
                    Businesses.is_deleted.is_(False),
                )
            )
            if dup:
                raise ConflictError(
                    "A business with this registration number already exists.",
                    code="DUPLICATE_BIZ_REG_NO",
                )
        updates["biz_reg_no"] = reg
    if "entity_type" in raw and raw["entity_type"] is not None:
        updates["entity_type"] = raw["entity_type"].value
    if "representative_name" in raw:
        updates["representative_name"] = (raw["representative_name"] or "").strip() or None
    if "tax_type" in raw and raw["tax_type"] is not None:
        updates["tax_type"] = raw["tax_type"].value
    if "opened_at" in raw:
        updates["opened_at"] = raw["opened_at"]
    if "closed_at" in raw:
        updates["closed_at"] = raw["closed_at"]
    if "status" in raw and raw["status"] is not None:
        updates["status"] = raw["status"].value
    if "address" in raw:
        updates["address"] = (raw["address"] or "").strip() or None
    if "note" in raw:
        updates["note"] = (raw["note"] or "").strip() or None

    if updates:
        await storage_db.update(
            update(Businesses).where(Businesses.id == biz.id).values(**updates)
        )
        for k, v in updates.items():
            setattr(biz, k, v)

    if BUSINESS_LOGGER:
        BUSINESS_LOGGER.info(f"business updated '{biz.id}' fields={list(updates.keys())}")
    lock_status = await get_business_lock_status(str(biz.id), biz=biz)
    return _to_business_response(biz, is_read_only=lock_status.is_read_only)


async def delete_business(business_id: str) -> None:
    biz = await assert_business_writable(business_id)
    storage_db = get_storage_db()
    await storage_db.update(
        update(Businesses).where(Businesses.id == biz.id).values(is_deleted=True)
    )
    if BUSINESS_LOGGER:
        BUSINESS_LOGGER.info(f"business soft-deleted '{biz.id}' ({biz.name})")


async def unlock_closed_business(
    business_id: str,
    payload: BusinessUnlockRequest,
    *,
    admin_id: str,
) -> BusinessLockStatusResponse:
    acting_admin = await _verify_primary_admin_reauth(
        admin_id,
        payload.current_password,
        payload.totp_code,
    )
    biz = await get_business_or_404(business_id)
    if not is_business_closed(biz):
        raise BadRequestError(
            "This business is not closed and does not need unlocking.",
            code="BUSINESS_NOT_CLOSED",
        )

    cache_db = _get_cache_db_required()
    ttl = int(payload.duration_minutes) * 60
    expires_at = datetime.utcnow() + timedelta(seconds=ttl)
    reason = payload.reason.strip()
    record = {
        "business_id": str(biz.id),
        "unlocked_by": str(acting_admin.id),
        "unlocked_by_email": str(acting_admin.email),
        "reason": reason,
        "expires_at": expires_at.isoformat(),
        "expires_ts": int(time.time()) + ttl,
    }
    await cache_db.insert(_unlock_cache_key(str(biz.id)), json.dumps(record), ex=ttl)

    if BUSINESS_LOGGER:
        BUSINESS_LOGGER.warning(
            f"closed business '{biz.id}' temporarily unlocked for {payload.duration_minutes}m by '{acting_admin.id}'"
        )
    await _notify_security_event(
        f"폐업 사업자({biz.name})의 쓰기 잠금이 메인 관리자에 의해 {payload.duration_minutes}분간 일시 해제되었습니다.",
        title="Closed Business Temporarily Unlocked",
        fields={
            "Business": biz.name,
            "Business ID": str(biz.id),
            "Admin": str(acting_admin.email),
            "Duration": f"{payload.duration_minutes}m",
            "Reason": reason,
        },
    )
    return await get_business_lock_status(str(biz.id), biz=biz)


async def relock_closed_business(business_id: str, *, admin_id: str) -> BusinessLockStatusResponse:
    storage_db = get_storage_db()
    rows = await storage_db.select(select(Users).where(Users.id == str(admin_id).strip()))
    acting_admin = enforce_primary_admin_or_raise(rows[0] if rows else None)
    biz = await get_business_or_404(business_id)

    cache_db = _get_cache_db_optional()
    if cache_db is not None:
        await cache_db.delete(_unlock_cache_key(str(biz.id)))

    if BUSINESS_LOGGER:
        BUSINESS_LOGGER.info(f"closed business '{biz.id}' relocked by '{acting_admin.id}'")
    await _notify_security_event(
        f"폐업 사업자({biz.name})의 쓰기 잠금이 다시 활성화되었습니다.",
        title="Closed Business Relocked",
        fields={
            "Business": biz.name,
            "Business ID": str(biz.id),
            "Admin": str(acting_admin.email),
        },
    )
    return await get_business_lock_status(str(biz.id), biz=biz)


# --- Tax Histories ---

async def list_tax_histories(business_id: str) -> list[TaxHistoryResponse]:
    await get_business_or_404(business_id)
    storage_db = get_storage_db()
    rows = await storage_db.select(
        select(BusinessTaxHistories)
        .where(
            BusinessTaxHistories.business_id == str(business_id).strip(),
            BusinessTaxHistories.is_deleted.is_(False),
        )
        .order_by(BusinessTaxHistories.effective_from.desc(), BusinessTaxHistories.id.desc())
    )
    return [TaxHistoryResponse.model_validate(r) for r in rows]


async def create_tax_history(business_id: str, payload: TaxHistoryCreateRequest) -> TaxHistoryResponse:
    biz = await assert_business_writable(business_id)
    storage_db = get_storage_db()
    new_row = BusinessTaxHistories(
        business_id=str(biz.id),
        tax_type=payload.tax_type.value,
        effective_from=payload.effective_from,
        effective_to=payload.effective_to,
        note=(payload.note or "").strip() or None,
    )
    async with storage_db.transaction():
        # Automatically close previous open-ended history row the day before new effective_from
        prev_rows = await storage_db.select(
            select(BusinessTaxHistories).where(
                BusinessTaxHistories.business_id == str(biz.id),
                BusinessTaxHistories.is_deleted.is_(False),
                BusinessTaxHistories.effective_to.is_(None),
                BusinessTaxHistories.effective_from < payload.effective_from,
            )
        )
        prev_end = payload.effective_from - timedelta(days=1)
        for prev in prev_rows:
            await storage_db.update(
                update(BusinessTaxHistories)
                .where(BusinessTaxHistories.id == prev.id)
                .values(effective_to=prev_end)
            )
        await storage_db.insert(new_row)
        await _sync_current_tax_type(storage_db, str(biz.id))

    return TaxHistoryResponse.model_validate(new_row)


async def update_tax_history(
    business_id: str,
    history_id: str,
    payload: TaxHistoryUpdateRequest,
) -> TaxHistoryResponse:
    biz = await assert_business_writable(business_id)
    storage_db = get_storage_db()
    rows = await storage_db.select(
        select(BusinessTaxHistories).where(
            BusinessTaxHistories.id == str(history_id).strip(),
            BusinessTaxHistories.business_id == str(biz.id),
            BusinessTaxHistories.is_deleted.is_(False),
        )
    )
    if not rows:
        raise NotFoundError("Tax history entry not found.", code="TAX_HISTORY_NOT_FOUND")
    row = rows[0]

    raw = payload.model_dump(exclude_unset=True)
    new_from = raw.get("effective_from", row.effective_from)
    new_to = raw.get("effective_to", row.effective_to)
    if new_to and new_from and new_to < new_from:
        raise BadRequestError("effective_to must be on or after effective_from.", code="INVALID_DATE_RANGE")

    updates: dict = {}
    if "tax_type" in raw and raw["tax_type"] is not None:
        updates["tax_type"] = raw["tax_type"].value
    if "effective_from" in raw and raw["effective_from"] is not None:
        updates["effective_from"] = raw["effective_from"]
    if "effective_to" in raw:
        updates["effective_to"] = raw["effective_to"]
    if "note" in raw:
        updates["note"] = (raw["note"] or "").strip() or None

    if updates:
        async with storage_db.transaction():
            await storage_db.update(
                update(BusinessTaxHistories).where(BusinessTaxHistories.id == row.id).values(**updates)
            )
            for k, v in updates.items():
                setattr(row, k, v)
            await _sync_current_tax_type(storage_db, str(biz.id))

    return TaxHistoryResponse.model_validate(row)


async def delete_tax_history(business_id: str, history_id: str) -> None:
    biz = await assert_business_writable(business_id)
    storage_db = get_storage_db()
    rows = await storage_db.select(
        select(BusinessTaxHistories).where(
            BusinessTaxHistories.id == str(history_id).strip(),
            BusinessTaxHistories.business_id == str(biz.id),
            BusinessTaxHistories.is_deleted.is_(False),
        )
    )
    if not rows:
        raise NotFoundError("Tax history entry not found.", code="TAX_HISTORY_NOT_FOUND")
    async with storage_db.transaction():
        await storage_db.update(
            update(BusinessTaxHistories)
            .where(BusinessTaxHistories.id == rows[0].id)
            .values(is_deleted=True)
        )
        await _sync_current_tax_type(storage_db, str(biz.id))


# --- Official Industries (KSIC / NTS code) ---

async def list_industries(business_id: str) -> list[IndustryResponse]:
    await get_business_or_404(business_id)
    storage_db = get_storage_db()
    rows = await storage_db.select(
        select(BusinessIndustries)
        .where(
            BusinessIndustries.business_id == str(business_id).strip(),
            BusinessIndustries.is_deleted.is_(False),
        )
        .order_by(BusinessIndustries.is_primary.desc(), BusinessIndustries.industry_code.asc())
    )
    return [IndustryResponse.model_validate(r) for r in rows]


async def create_industry(business_id: str, payload: IndustryCreateRequest) -> IndustryResponse:
    biz = await assert_business_writable(business_id)
    storage_db = get_storage_db()
    code = payload.industry_code.strip()
    dup = await storage_db.select(
        select(BusinessIndustries.id).where(
            BusinessIndustries.business_id == str(biz.id),
            BusinessIndustries.industry_code == code,
            BusinessIndustries.is_deleted.is_(False),
        )
    )
    if dup:
        raise ConflictError(
            "This industry code is already registered for the business.",
            code="DUPLICATE_INDUSTRY_CODE",
        )

    row = BusinessIndustries(
        business_id=str(biz.id),
        industry_code=code,
        business_type=payload.business_type.strip(),
        business_item=payload.business_item.strip(),
        is_primary=bool(payload.is_primary),
        note=(payload.note or "").strip() or None,
    )
    async with storage_db.transaction():
        if row.is_primary:
            await storage_db.update(
                update(BusinessIndustries)
                .where(
                    BusinessIndustries.business_id == str(biz.id),
                    BusinessIndustries.is_deleted.is_(False),
                )
                .values(is_primary=False)
            )
        await storage_db.insert(row)
    return IndustryResponse.model_validate(row)


async def update_industry(
    business_id: str,
    industry_id: str,
    payload: IndustryUpdateRequest,
) -> IndustryResponse:
    biz = await assert_business_writable(business_id)
    storage_db = get_storage_db()
    rows = await storage_db.select(
        select(BusinessIndustries).where(
            BusinessIndustries.id == str(industry_id).strip(),
            BusinessIndustries.business_id == str(biz.id),
            BusinessIndustries.is_deleted.is_(False),
        )
    )
    if not rows:
        raise NotFoundError("Industry entry not found.", code="INDUSTRY_NOT_FOUND")
    row = rows[0]

    raw = payload.model_dump(exclude_unset=True)
    updates: dict = {}
    if "industry_code" in raw and raw["industry_code"] is not None:
        code = raw["industry_code"].strip()
        if code != row.industry_code:
            dup = await storage_db.select(
                select(BusinessIndustries.id).where(
                    BusinessIndustries.business_id == str(biz.id),
                    BusinessIndustries.industry_code == code,
                    BusinessIndustries.id != row.id,
                    BusinessIndustries.is_deleted.is_(False),
                )
            )
            if dup:
                raise ConflictError(
                    "This industry code is already registered for the business.",
                    code="DUPLICATE_INDUSTRY_CODE",
                )
        updates["industry_code"] = code
    if "business_type" in raw and raw["business_type"] is not None:
        updates["business_type"] = raw["business_type"].strip()
    if "business_item" in raw and raw["business_item"] is not None:
        updates["business_item"] = raw["business_item"].strip()
    if "is_primary" in raw and raw["is_primary"] is not None:
        updates["is_primary"] = bool(raw["is_primary"])
    if "note" in raw:
        updates["note"] = (raw["note"] or "").strip() or None

    if updates:
        async with storage_db.transaction():
            if updates.get("is_primary"):
                await storage_db.update(
                    update(BusinessIndustries)
                    .where(
                        BusinessIndustries.business_id == str(biz.id),
                        BusinessIndustries.id != row.id,
                        BusinessIndustries.is_deleted.is_(False),
                    )
                    .values(is_primary=False)
                )
            await storage_db.update(
                update(BusinessIndustries).where(BusinessIndustries.id == row.id).values(**updates)
            )
            for k, v in updates.items():
                setattr(row, k, v)
    return IndustryResponse.model_validate(row)


async def delete_industry(business_id: str, industry_id: str) -> None:
    biz = await assert_business_writable(business_id)
    storage_db = get_storage_db()
    rows = await storage_db.select(
        select(BusinessIndustries).where(
            BusinessIndustries.id == str(industry_id).strip(),
            BusinessIndustries.business_id == str(biz.id),
            BusinessIndustries.is_deleted.is_(False),
        )
    )
    if not rows:
        raise NotFoundError("Industry entry not found.", code="INDUSTRY_NOT_FOUND")
    await storage_db.update(
        update(BusinessIndustries).where(BusinessIndustries.id == rows[0].id).values(is_deleted=True)
    )


# --- Operational Service Lines ---

async def list_service_lines(
    business_id: str,
    *,
    active_only: bool = False,
) -> list[ServiceLineResponse]:
    await get_business_or_404(business_id)
    storage_db = get_storage_db()
    stmt = select(ServiceLines).where(
        ServiceLines.business_id == str(business_id).strip(),
        ServiceLines.is_deleted.is_(False),
    )
    if active_only:
        stmt = stmt.where(ServiceLines.is_active.is_(True))
    stmt = stmt.order_by(ServiceLines.sort_order.asc(), ServiceLines.name.asc())
    rows = await storage_db.select(stmt)
    return [ServiceLineResponse.model_validate(r) for r in rows]


async def create_service_line(business_id: str, payload: ServiceLineCreateRequest) -> ServiceLineResponse:
    biz = await assert_business_writable(business_id)
    storage_db = get_storage_db()
    dup = await storage_db.select(
        select(ServiceLines.id).where(
            ServiceLines.business_id == str(biz.id),
            ServiceLines.code == payload.code,
            ServiceLines.is_deleted.is_(False),
        )
    )
    if dup:
        raise ConflictError(
            "A service line with this code already exists in this business.",
            code="DUPLICATE_SERVICE_LINE_CODE",
        )

    row = ServiceLines(
        business_id=str(biz.id),
        name=payload.name.strip(),
        code=payload.code,
        color=payload.color,
        description=(payload.description or "").strip() or None,
        sort_order=payload.sort_order,
        is_active=bool(payload.is_active),
    )
    await storage_db.insert(row)
    return ServiceLineResponse.model_validate(row)


async def update_service_line(
    business_id: str,
    service_line_id: str,
    payload: ServiceLineUpdateRequest,
) -> ServiceLineResponse:
    biz = await assert_business_writable(business_id)
    storage_db = get_storage_db()
    rows = await storage_db.select(
        select(ServiceLines).where(
            ServiceLines.id == str(service_line_id).strip(),
            ServiceLines.business_id == str(biz.id),
            ServiceLines.is_deleted.is_(False),
        )
    )
    if not rows:
        raise NotFoundError("Service line not found.", code="SERVICE_LINE_NOT_FOUND")
    row = rows[0]

    raw = payload.model_dump(exclude_unset=True)
    updates: dict = {}
    if "name" in raw and raw["name"] is not None:
        updates["name"] = raw["name"].strip()
    if "code" in raw and raw["code"] is not None:
        if raw["code"] != row.code:
            dup = await storage_db.select(
                select(ServiceLines.id).where(
                    ServiceLines.business_id == str(biz.id),
                    ServiceLines.code == raw["code"],
                    ServiceLines.id != row.id,
                    ServiceLines.is_deleted.is_(False),
                )
            )
            if dup:
                raise ConflictError(
                    "A service line with this code already exists in this business.",
                    code="DUPLICATE_SERVICE_LINE_CODE",
                )
        updates["code"] = raw["code"]
    if "color" in raw and raw["color"] is not None:
        updates["color"] = raw["color"]
    if "description" in raw:
        updates["description"] = (raw["description"] or "").strip() or None
    if "sort_order" in raw and raw["sort_order"] is not None:
        updates["sort_order"] = int(raw["sort_order"])
    if "is_active" in raw and raw["is_active"] is not None:
        updates["is_active"] = bool(raw["is_active"])

    if updates:
        await storage_db.update(
            update(ServiceLines).where(ServiceLines.id == row.id).values(**updates)
        )
        for k, v in updates.items():
            setattr(row, k, v)
    return ServiceLineResponse.model_validate(row)


async def delete_service_line(business_id: str, service_line_id: str) -> None:
    biz = await assert_business_writable(business_id)
    storage_db = get_storage_db()
    rows = await storage_db.select(
        select(ServiceLines).where(
            ServiceLines.id == str(service_line_id).strip(),
            ServiceLines.business_id == str(biz.id),
            ServiceLines.is_deleted.is_(False),
        )
    )
    if not rows:
        raise NotFoundError("Service line not found.", code="SERVICE_LINE_NOT_FOUND")
    await storage_db.update(
        update(ServiceLines).where(ServiceLines.id == rows[0].id).values(is_deleted=True)
    )


# --- Payment Accounts (bank encrypted, card masked only) ---

async def list_payment_accounts(business_id: str) -> list[PaymentAccountResponse]:
    await get_business_or_404(business_id)
    storage_db = get_storage_db()
    rows = await storage_db.select(
        select(BusinessPaymentAccounts)
        .where(
            BusinessPaymentAccounts.business_id == str(business_id).strip(),
            BusinessPaymentAccounts.is_deleted.is_(False),
        )
        .order_by(BusinessPaymentAccounts.is_default.desc(), BusinessPaymentAccounts.created_at.asc())
    )
    return [_to_payment_account_response(r) for r in rows]


def _resolve_payment_number_fields(
    account_type: str,
    account_number: str | None,
    masked_number: str | None,
) -> tuple[str | None, str | None]:
    raw_num = (account_number or "").strip()
    raw_masked = (masked_number or "").strip()

    if account_type == PaymentAccountType.BANK.value:
        if raw_num:
            return mask_bank_account_number(raw_num), encrypt_sensitive_text(raw_num)
        return raw_masked or None, None

    if account_type == PaymentAccountType.CARD.value:
        # Strict policy: NEVER store encrypted or full card numbers.
        source = raw_num or raw_masked
        return (mask_card_number(source) if source else None), None

    return None, None


async def create_payment_account(
    business_id: str,
    payload: PaymentAccountCreateRequest,
) -> PaymentAccountResponse:
    biz = await assert_business_writable(business_id)
    storage_db = get_storage_db()

    masked_val, encrypted_val = _resolve_payment_number_fields(
        payload.account_type.value,
        payload.account_number,
        payload.masked_number,
    )
    row = BusinessPaymentAccounts(
        business_id=str(biz.id),
        account_type=payload.account_type.value,
        alias=payload.alias.strip(),
        institution=(payload.institution or "").strip() or None,
        account_holder=(payload.account_holder or "").strip() or None
        if payload.account_type == PaymentAccountType.BANK
        else None,
        card_brand=(payload.card_brand or "").strip() or None
        if payload.account_type == PaymentAccountType.CARD
        else None,
        billing_day=payload.billing_day if payload.account_type == PaymentAccountType.CARD else None,
        masked_number=masked_val,
        encrypted_number=encrypted_val,
        import_preset=(payload.import_preset or "").strip() or None,
        is_default=bool(payload.is_default),
        is_active=bool(payload.is_active),
        note=(payload.note or "").strip() or None,
    )
    async with storage_db.transaction():
        if row.is_default:
            await storage_db.update(
                update(BusinessPaymentAccounts)
                .where(
                    BusinessPaymentAccounts.business_id == str(biz.id),
                    BusinessPaymentAccounts.is_deleted.is_(False),
                )
                .values(is_default=False)
            )
        await storage_db.insert(row)
    return _to_payment_account_response(row)


async def update_payment_account(
    business_id: str,
    account_id: str,
    payload: PaymentAccountUpdateRequest,
) -> PaymentAccountResponse:
    biz = await assert_business_writable(business_id)
    storage_db = get_storage_db()
    rows = await storage_db.select(
        select(BusinessPaymentAccounts).where(
            BusinessPaymentAccounts.id == str(account_id).strip(),
            BusinessPaymentAccounts.business_id == str(biz.id),
            BusinessPaymentAccounts.is_deleted.is_(False),
        )
    )
    if not rows:
        raise NotFoundError("Payment account not found.", code="PAYMENT_ACCOUNT_NOT_FOUND")
    row = rows[0]

    raw = payload.model_dump(exclude_unset=True)
    updates: dict = {}
    if "alias" in raw and raw["alias"] is not None:
        updates["alias"] = raw["alias"].strip()
    if "institution" in raw:
        updates["institution"] = (raw["institution"] or "").strip() or None
    if "account_holder" in raw and row.account_type == PaymentAccountType.BANK.value:
        updates["account_holder"] = (raw["account_holder"] or "").strip() or None
    if "card_brand" in raw and row.account_type == PaymentAccountType.CARD.value:
        updates["card_brand"] = (raw["card_brand"] or "").strip() or None
    if "billing_day" in raw and row.account_type == PaymentAccountType.CARD.value:
        updates["billing_day"] = raw["billing_day"]
    if "import_preset" in raw:
        updates["import_preset"] = (raw["import_preset"] or "").strip() or None
    if "is_default" in raw and raw["is_default"] is not None:
        updates["is_default"] = bool(raw["is_default"])
    if "is_active" in raw and raw["is_active"] is not None:
        updates["is_active"] = bool(raw["is_active"])
    if "note" in raw:
        updates["note"] = (raw["note"] or "").strip() or None

    if "account_number" in raw or "masked_number" in raw:
        masked_val, encrypted_val = _resolve_payment_number_fields(
            row.account_type,
            raw.get("account_number"),
            raw.get("masked_number"),
        )
        updates["masked_number"] = masked_val
        if row.account_type == PaymentAccountType.BANK.value:
            if raw.get("account_number"):
                updates["encrypted_number"] = encrypted_val
        else:
            updates["encrypted_number"] = None

    if updates:
        async with storage_db.transaction():
            if updates.get("is_default"):
                await storage_db.update(
                    update(BusinessPaymentAccounts)
                    .where(
                        BusinessPaymentAccounts.business_id == str(biz.id),
                        BusinessPaymentAccounts.id != row.id,
                        BusinessPaymentAccounts.is_deleted.is_(False),
                    )
                    .values(is_default=False)
                )
            await storage_db.update(
                update(BusinessPaymentAccounts)
                .where(BusinessPaymentAccounts.id == row.id)
                .values(**updates)
            )
            for k, v in updates.items():
                setattr(row, k, v)
    return _to_payment_account_response(row)


async def delete_payment_account(business_id: str, account_id: str) -> None:
    biz = await assert_business_writable(business_id)
    storage_db = get_storage_db()
    rows = await storage_db.select(
        select(BusinessPaymentAccounts).where(
            BusinessPaymentAccounts.id == str(account_id).strip(),
            BusinessPaymentAccounts.business_id == str(biz.id),
            BusinessPaymentAccounts.is_deleted.is_(False),
        )
    )
    if not rows:
        raise NotFoundError("Payment account not found.", code="PAYMENT_ACCOUNT_NOT_FOUND")
    await storage_db.update(
        update(BusinessPaymentAccounts)
        .where(BusinessPaymentAccounts.id == rows[0].id)
        .values(is_deleted=True, encrypted_number=None)
    )


async def reveal_bank_account_number(
    business_id: str,
    account_id: str,
    payload: PaymentAccountRevealRequest,
    *,
    admin_id: str,
) -> PaymentAccountRevealResponse:
    acting_admin = await _verify_primary_admin_reauth(
        admin_id,
        payload.current_password,
        payload.totp_code,
    )
    biz = await get_business_or_404(business_id)
    storage_db = get_storage_db()
    rows = await storage_db.select(
        select(BusinessPaymentAccounts).where(
            BusinessPaymentAccounts.id == str(account_id).strip(),
            BusinessPaymentAccounts.business_id == str(biz.id),
            BusinessPaymentAccounts.is_deleted.is_(False),
        )
    )
    if not rows:
        raise NotFoundError("Payment account not found.", code="PAYMENT_ACCOUNT_NOT_FOUND")
    acc = rows[0]

    if acc.account_type != PaymentAccountType.BANK.value or not acc.encrypted_number:
        raise BadRequestError(
            "Only encrypted bank accounts support full number reveal.",
            code="REVEAL_NOT_AVAILABLE",
        )

    plaintext = decrypt_sensitive_text(acc.encrypted_number)

    if BUSINESS_LOGGER:
        BUSINESS_LOGGER.warning(
            f"bank account '{acc.id}' ({acc.alias}) revealed by primary admin '{acting_admin.id}'"
        )
    await _notify_security_event(
        f"메인 관리자가 사업자({biz.name})의 계좌번호({acc.alias}) 원문을 열람했습니다.",
        title="Bank Account Number Revealed",
        fields={
            "Business": biz.name,
            "Account Alias": acc.alias,
            "Admin": str(acting_admin.email),
        },
    )
    return PaymentAccountRevealResponse(
        id=str(acc.id),
        alias=acc.alias,
        account_number=plaintext,
        expires_in_seconds=30,
    )
