# import modules
from datetime import date
from sqlalchemy import (
    Boolean,
    Date,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    false as sa_false,
    true as sa_true,
)
from strelka.databases.models.rdbms.commons import (
    CreatedAtMixin,
    IdxULIDMixin,
    IsDeletedMixin,
    UpdatedAtMixin,
)
from . import Mapped, SQLAlchemyBase, mapped_column


class Businesses(
    IdxULIDMixin,
    CreatedAtMixin,
    UpdatedAtMixin,
    IsDeletedMixin,
    SQLAlchemyBase,
):
    __tablename__ = "businesses"
    __db_alias__ = ["storage"]
    __init_rows__ = []

    name: Mapped[str] = mapped_column(String(120), index=True, nullable=False)
    biz_reg_no: Mapped[str | None] = mapped_column(String(20), index=True, nullable=True)
    entity_type: Mapped[str] = mapped_column(
        String(24),
        default="individual",
        server_default="individual",
        nullable=False,
    )
    representative_name: Mapped[str | None] = mapped_column(String(80), nullable=True)
    tax_type: Mapped[str] = mapped_column(
        String(24),
        default="simplified",
        server_default="simplified",
        nullable=False,
    )
    opened_at: Mapped[date | None] = mapped_column(Date, nullable=True)
    closed_at: Mapped[date | None] = mapped_column(Date, index=True, nullable=True)
    status: Mapped[str] = mapped_column(
        String(24),
        default="active",
        server_default="active",
        index=True,
        nullable=False,
    )
    address: Mapped[str | None] = mapped_column(String(255), nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)


class BusinessTaxHistories(
    IdxULIDMixin,
    CreatedAtMixin,
    UpdatedAtMixin,
    IsDeletedMixin,
    SQLAlchemyBase,
):
    __tablename__ = "business_tax_histories"
    __db_alias__ = ["storage"]
    __init_rows__ = []
    __table_args__ = (
        Index("ix_biz_tax_hist_biz_from", "business_id", "effective_from"),
    )

    business_id: Mapped[str] = mapped_column(
        String(26),
        ForeignKey("businesses.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    tax_type: Mapped[str] = mapped_column(String(24), nullable=False)
    effective_from: Mapped[date] = mapped_column(Date, nullable=False)
    effective_to: Mapped[date | None] = mapped_column(Date, nullable=True)
    note: Mapped[str | None] = mapped_column(String(255), nullable=True)


class BusinessIndustries(
    IdxULIDMixin,
    CreatedAtMixin,
    UpdatedAtMixin,
    IsDeletedMixin,
    SQLAlchemyBase,
):
    __tablename__ = "business_industries"
    __db_alias__ = ["storage"]
    __init_rows__ = []
    __table_args__ = (
        Index("ix_biz_industries_biz_code", "business_id", "industry_code"),
    )

    business_id: Mapped[str] = mapped_column(
        String(26),
        ForeignKey("businesses.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    industry_code: Mapped[str] = mapped_column(String(16), nullable=False)
    business_type: Mapped[str] = mapped_column(String(100), nullable=False)
    business_item: Mapped[str] = mapped_column(String(120), nullable=False)
    is_primary: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default=sa_false(),
        nullable=False,
    )
    note: Mapped[str | None] = mapped_column(String(255), nullable=True)


class ServiceLines(
    IdxULIDMixin,
    CreatedAtMixin,
    UpdatedAtMixin,
    IsDeletedMixin,
    SQLAlchemyBase,
):
    __tablename__ = "service_lines"
    __db_alias__ = ["storage"]
    __init_rows__ = []
    __table_args__ = (
        Index("ix_service_lines_biz_code", "business_id", "code"),
    )

    business_id: Mapped[str] = mapped_column(
        String(26),
        ForeignKey("businesses.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    code: Mapped[str] = mapped_column(String(40), nullable=False)
    color: Mapped[str] = mapped_column(
        String(7),
        default="#2563EB",
        server_default="#2563EB",
        nullable=False,
    )
    description: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sort_order: Mapped[int] = mapped_column(
        Integer,
        default=10,
        server_default="10",
        nullable=False,
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        server_default=sa_true(),
        nullable=False,
    )


class BusinessPaymentAccounts(
    IdxULIDMixin,
    CreatedAtMixin,
    UpdatedAtMixin,
    IsDeletedMixin,
    SQLAlchemyBase,
):
    __tablename__ = "business_payment_accounts"
    __db_alias__ = ["storage"]
    __init_rows__ = []

    business_id: Mapped[str] = mapped_column(
        String(26),
        ForeignKey("businesses.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    account_type: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    alias: Mapped[str] = mapped_column(String(80), nullable=False)
    institution: Mapped[str | None] = mapped_column(String(60), nullable=True)
    account_holder: Mapped[str | None] = mapped_column(String(80), nullable=True)
    card_brand: Mapped[str | None] = mapped_column(String(40), nullable=True)
    billing_day: Mapped[int | None] = mapped_column(Integer, nullable=True)
    masked_number: Mapped[str | None] = mapped_column(String(40), nullable=True)
    # Populated ONLY for bank accounts (AES-256-GCM). Cards store masked_number only.
    encrypted_number: Mapped[str | None] = mapped_column(Text, nullable=True)
    import_preset: Mapped[str | None] = mapped_column(String(40), nullable=True)
    is_default: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default=sa_false(),
        nullable=False,
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        server_default=sa_true(),
        nullable=False,
    )
    note: Mapped[str | None] = mapped_column(String(255), nullable=True)
