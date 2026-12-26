# import modules
from sqlalchemy import UniqueConstraint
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
               Indexed,
               Field,
               MongoBase,
               PydanticObjectId,
               SQLAlchemyBase,
               ULID,
               UUID,
               date)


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
