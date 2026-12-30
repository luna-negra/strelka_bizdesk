# import modules
from datetime import datetime
from sqlalchemy import (
    Boolean,
    DateTime,
    String,
    UniqueConstraint,
    false as sa_false,
)
from strelka.databases.models.rdbms.commons import (CreatedAtMixin,
                                                     IdxULIDMixin,
                                                     IsDeletedMixin)
from strelka.databases.models.rdbms.users import (EmailMixin,
                                                   FailedAccessMixin,
                                                   LastAccessAtMixin,
                                                   NicknameMixin,
                                                   PasswordMixin,
                                                   PermissionMixin,
                                                   RoleMixin,
                                                   SocialAccountMixin,
                                                   TwoFactorMixin)
from . import (Annotated,
               Field,
               Indexed,
               Mapped,
               MongoBase,
               PydanticObjectId,
               SQLAlchemyBase,
               ULID,
               UUID,
               date,
               mapped_column)


class Users(IdxULIDMixin,
            EmailMixin,
            PasswordMixin,
            NicknameMixin,
            RoleMixin,
            PermissionMixin,
            FailedAccessMixin,
            LastAccessAtMixin,
            TwoFactorMixin,
            CreatedAtMixin,
            IsDeletedMixin,
            SQLAlchemyBase):
    __tablename__ = "users"
    __db_alias__ = ["storage"]
    __init_rows__ = []

    is_primary_admin: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        server_default=sa_false(),
        nullable=False,
    )
    approval_status: Mapped[str] = mapped_column(
        String(24),
        default="pending",
        server_default="pending",
        index=True,
        nullable=False,
    )
    approved_by: Mapped[str | None] = mapped_column(
        String(26),
        nullable=True,
    )
    approved_at: Mapped[datetime | None] = mapped_column(
        DateTime,
        nullable=True,
    )
    approval_note: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )
    email_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime,
        nullable=True,
    )


class UserSocialAccounts(IdxULIDMixin,
                         SocialAccountMixin,
                         CreatedAtMixin,
                         SQLAlchemyBase):
    __tablename__ = "user_social_accounts"
    __db_alias__ = ["storage"]
    __init_rows__ = []
    __table_args__ = (
        UniqueConstraint("provider", "provider_user_id", name="uq_social_provider_uid"),
    )
