# import modules
from datetime import date, datetime
from enum import Enum
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
import re

_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
_SERVICE_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,39}$")
_BIZ_REG_NO_FORMAT_RE = re.compile(r"^\d{3}-\d{2}-\d{5}$")


def _normalize_biz_reg_no(value: str | None) -> str | None:
    if value is None:
        return None
    raw = value.strip()
    if not raw:
        return None
    digits = re.sub(r"[^0-9]", "", raw)
    # Allow only digits and hyphens; normalize 10 raw digits to 000-00-00000.
    if not re.fullmatch(r"[0-9-]+", raw):
        raise ValueError("사업자등록번호는 숫자 10자리(예: 123-45-67890) 형식으로 입력해 주세요.")
    if len(digits) == 10 and (raw == digits or _BIZ_REG_NO_FORMAT_RE.match(raw)):
        return f"{digits[:3]}-{digits[3:5]}-{digits[5:]}"
    raise ValueError("사업자등록번호는 000-00-00000 형식(숫자 10자리)으로 입력해 주세요.")


class EntityType(str, Enum):
    INDIVIDUAL = "individual"
    CORPORATE = "corporate"


class TaxType(str, Enum):
    SIMPLIFIED = "simplified"
    GENERAL = "general"
    EXEMPT = "exempt"


class BusinessStatus(str, Enum):
    ACTIVE = "active"
    PAUSED = "paused"
    CLOSED = "closed"


class PaymentAccountType(str, Enum):
    BANK = "bank"
    CARD = "card"
    CASH = "cash"


class BusinessCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    biz_reg_no: str | None = Field(default=None, max_length=20)
    entity_type: EntityType = EntityType.INDIVIDUAL
    representative_name: str | None = Field(default=None, max_length=80)
    tax_type: TaxType = TaxType.SIMPLIFIED
    opened_at: date | None = None
    closed_at: date | None = None
    status: BusinessStatus = BusinessStatus.ACTIVE
    address: str | None = Field(default=None, max_length=255)
    note: str | None = None

    @field_validator("biz_reg_no")
    @classmethod
    def _validate_biz_reg_no(cls, value: str | None) -> str | None:
        return _normalize_biz_reg_no(value)

    @model_validator(mode="after")
    def _validate_dates(self):
        if self.opened_at and self.closed_at and self.closed_at < self.opened_at:
            raise ValueError("closed_at must be on or after opened_at.")
        return self


class BusinessUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    biz_reg_no: str | None = Field(default=None, max_length=20)
    entity_type: EntityType | None = None
    representative_name: str | None = Field(default=None, max_length=80)
    tax_type: TaxType | None = None
    opened_at: date | None = None
    closed_at: date | None = None
    status: BusinessStatus | None = None
    address: str | None = Field(default=None, max_length=255)
    note: str | None = None

    @field_validator("biz_reg_no")
    @classmethod
    def _validate_biz_reg_no(cls, value: str | None) -> str | None:
        return _normalize_biz_reg_no(value)


class BusinessLockStatusResponse(BaseModel):
    business_id: str
    is_closed: bool = False
    is_unlocked: bool = False
    is_read_only: bool = False
    unlock_expires_at: datetime | None = None
    unlock_reason: str | None = None
    unlocked_by: str | None = None


class BusinessUnlockRequest(BaseModel):
    current_password: str = Field(min_length=1)
    totp_code: str | None = Field(default=None, max_length=12)
    reason: str = Field(min_length=2, max_length=255)
    duration_minutes: int = Field(default=30, ge=5, le=60)


class BusinessResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    biz_reg_no: str | None = None
    entity_type: str
    representative_name: str | None = None
    tax_type: str
    opened_at: date | None = None
    closed_at: date | None = None
    status: str
    address: str | None = None
    note: str | None = None
    is_closed: bool = False
    is_read_only: bool = False
    created_at: datetime | None = None
    updated_at: datetime | None = None


class TaxHistoryCreateRequest(BaseModel):
    tax_type: TaxType
    effective_from: date
    effective_to: date | None = None
    note: str | None = Field(default=None, max_length=255)

    @model_validator(mode="after")
    def _validate_period(self):
        if self.effective_to and self.effective_to < self.effective_from:
            raise ValueError("effective_to must be on or after effective_from.")
        return self


class TaxHistoryUpdateRequest(BaseModel):
    tax_type: TaxType | None = None
    effective_from: date | None = None
    effective_to: date | None = None
    note: str | None = Field(default=None, max_length=255)


class TaxHistoryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    business_id: str
    tax_type: str
    effective_from: date
    effective_to: date | None = None
    note: str | None = None
    created_at: datetime | None = None


class IndustryCreateRequest(BaseModel):
    industry_code: str = Field(min_length=2, max_length=16)
    business_type: str = Field(min_length=1, max_length=100)
    business_item: str = Field(min_length=1, max_length=120)
    is_primary: bool = False
    note: str | None = Field(default=None, max_length=255)


class IndustryUpdateRequest(BaseModel):
    industry_code: str | None = Field(default=None, min_length=2, max_length=16)
    business_type: str | None = Field(default=None, min_length=1, max_length=100)
    business_item: str | None = Field(default=None, min_length=1, max_length=120)
    is_primary: bool | None = None
    note: str | None = Field(default=None, max_length=255)


class IndustryResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    business_id: str
    industry_code: str
    business_type: str
    business_item: str
    is_primary: bool = False
    note: str | None = None
    created_at: datetime | None = None


class ServiceLineCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    code: str = Field(min_length=2, max_length=40)
    color: str = Field(default="#2563EB", max_length=7)
    description: str | None = Field(default=None, max_length=255)
    sort_order: int = Field(default=10, ge=0, le=9999)
    is_active: bool = True

    @field_validator("code")
    @classmethod
    def _validate_code(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not _SERVICE_CODE_RE.match(normalized):
            raise ValueError("code must be 2-40 chars using lowercase letters, digits, '_' or '-'.")
        return normalized

    @field_validator("color")
    @classmethod
    def _validate_color(cls, value: str) -> str:
        normalized = value.strip().upper()
        if not _HEX_COLOR_RE.match(normalized):
            raise ValueError("color must be a valid hex color like #2563EB.")
        return normalized


class ServiceLineUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    code: str | None = Field(default=None, min_length=2, max_length=40)
    color: str | None = Field(default=None, max_length=7)
    description: str | None = Field(default=None, max_length=255)
    sort_order: int | None = Field(default=None, ge=0, le=9999)
    is_active: bool | None = None

    @field_validator("code")
    @classmethod
    def _validate_code(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().lower()
        if not _SERVICE_CODE_RE.match(normalized):
            raise ValueError("code must be 2-40 chars using lowercase letters, digits, '_' or '-'.")
        return normalized

    @field_validator("color")
    @classmethod
    def _validate_color(cls, value: str | None) -> str | None:
        if value is None:
            return None
        normalized = value.strip().upper()
        if not _HEX_COLOR_RE.match(normalized):
            raise ValueError("color must be a valid hex color like #2563EB.")
        return normalized


class ServiceLineResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    business_id: str
    name: str
    code: str
    color: str
    description: str | None = None
    sort_order: int = 10
    is_active: bool = True
    created_at: datetime | None = None


class PaymentAccountCreateRequest(BaseModel):
    account_type: PaymentAccountType
    alias: str = Field(min_length=1, max_length=80)
    institution: str | None = Field(default=None, max_length=60)
    account_holder: str | None = Field(default=None, max_length=80)
    card_brand: str | None = Field(default=None, max_length=40)
    billing_day: int | None = Field(default=None, ge=1, le=31)
    # Full number is accepted ONLY for bank accounts (encrypted at rest).
    # For cards, only the last 4 digits are extracted into masked_number and full value is discarded.
    account_number: str | None = Field(default=None, max_length=64)
    masked_number: str | None = Field(default=None, max_length=40)
    import_preset: str | None = Field(default=None, max_length=40)
    is_default: bool = False
    is_active: bool = True
    note: str | None = Field(default=None, max_length=255)


class PaymentAccountUpdateRequest(BaseModel):
    alias: str | None = Field(default=None, min_length=1, max_length=80)
    institution: str | None = Field(default=None, max_length=60)
    account_holder: str | None = Field(default=None, max_length=80)
    card_brand: str | None = Field(default=None, max_length=40)
    billing_day: int | None = Field(default=None, ge=1, le=31)
    account_number: str | None = Field(default=None, max_length=64)
    masked_number: str | None = Field(default=None, max_length=40)
    import_preset: str | None = Field(default=None, max_length=40)
    is_default: bool | None = None
    is_active: bool | None = None
    note: str | None = Field(default=None, max_length=255)


class PaymentAccountResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    business_id: str
    account_type: str
    alias: str
    institution: str | None = None
    account_holder: str | None = None
    card_brand: str | None = None
    billing_day: int | None = None
    masked_number: str | None = None
    has_encrypted_number: bool = False
    import_preset: str | None = None
    is_default: bool = False
    is_active: bool = True
    note: str | None = None
    created_at: datetime | None = None


class PaymentAccountRevealRequest(BaseModel):
    current_password: str = Field(min_length=1)
    totp_code: str | None = Field(default=None, max_length=12)


class PaymentAccountRevealResponse(BaseModel):
    id: str
    alias: str
    account_number: str
    expires_in_seconds: int = 30


class BusinessDetailResponse(BaseModel):
    business: BusinessResponse
    lock_status: BusinessLockStatusResponse
    tax_histories: list[TaxHistoryResponse] = Field(default_factory=list)
    industries: list[IndustryResponse] = Field(default_factory=list)
    service_lines: list[ServiceLineResponse] = Field(default_factory=list)
    payment_accounts: list[PaymentAccountResponse] = Field(default_factory=list)
