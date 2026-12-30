# import modules
from datetime import datetime
from pydantic import BaseModel, EmailStr, Field
from strelka.authentications import SignupRequestWithEmail


class UsersSchema(SignupRequestWithEmail):
    nickname: str = Field(min_length=1, max_length=32)


class UserProfileResponse(BaseModel):
    id: str
    email: EmailStr
    nickname: str
    role: str = "user"
    permissions: list[str] = Field(default_factory=list)
    is_active: bool = True
    two_factor_enabled: bool = False
    two_factor_enabled_at: datetime | None = None
    last_access_dt: datetime | None = None
    created_at: datetime
    is_primary_admin: bool = False
    approval_status: str = "pending"
    approved_by: str | None = None
    approved_at: datetime | None = None
    approval_note: str | None = None
    email_verified_at: datetime | None = None


class EmailVerificationCodeConfirmRequest(BaseModel):
    code: str = Field(min_length=4, max_length=12)


class UserProfileUpdateRequest(BaseModel):
    nickname: str | None = Field(default=None, min_length=1, max_length=32)


class UserWithdrawRequest(BaseModel):
    password: str = Field(min_length=1)
