# import modules
from fastapi import Depends, Request, status
from strelka.authentications import (
    AccountRecoveryConfirmRequest,
    AccountRecoveryRequest,
    ActionStatusResponse,
    ChangePasswordRequest,
    EmailVerificationRequest,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    ResendVerificationRequest,
    SignupResponse,
    TwoFactorConfirmRequest,
    TwoFactorDisableRequest,
    TwoFactorSetupRequest,
    TwoFactorSetupResponse,
    VerificationActionResponse,
    require_authenticated,
)
from strelka.exceptions import ForbiddenError
from strelka.middlewares.authentication import StrelkaAuthUsers
from schemas.users import (
    EmailVerificationCodeConfirmRequest,
    UserProfileResponse,
    UserProfileUpdateRequest,
    UserWithdrawRequest,
    UsersSchema,
)
from services.auth import auth_service
from services.users import (
    change_password as change_password_service,
    confirm_account_recovery as confirm_account_recovery_service,
    confirm_my_email_verification as confirm_my_email_verification_service,
    confirm_password_reset as confirm_password_reset_service,
    confirm_two_factor as confirm_two_factor_service,
    disable_two_factor as disable_two_factor_service,
    get_my_profile as get_my_profile_service,
    request_account_recovery as request_account_recovery_service,
    request_password_reset as request_password_reset_service,
    send_my_email_verification_code as send_my_email_verification_code_service,
    setup_two_factor as setup_two_factor_service,
    update_my_profile as update_my_profile_service,
    withdraw_account as withdraw_account_service,
)
from . import APIRouter

router = APIRouter(tags=["users"])


def _clear_session_cookie(request: Request) -> None:
    if "session" in request.scope:
        request.session.pop(auth_service.session_id_key, None)


@router.post("/signup", response_model=SignupResponse, status_code=status.HTTP_201_CREATED, include_in_schema=False)
async def signup(_payload: UsersSchema):
    raise ForbiddenError(
        "Public signup is disabled. Internal accounts must be provisioned by an administrator.",
        code="SIGNUP_DISABLED",
    )


@router.post("/verify-email", response_model=VerificationActionResponse, include_in_schema=False)
async def verify_email(_payload: EmailVerificationRequest):
    raise ForbiddenError(
        "Public email verification is disabled. Backup accounts require primary administrator approval.",
        code="EMAIL_VERIFICATION_DISABLED",
    )


@router.post("/resend-verification", response_model=VerificationActionResponse, include_in_schema=False)
async def resend_verification(_payload: ResendVerificationRequest):
    raise ForbiddenError(
        "Public email verification is disabled. Backup accounts require primary administrator approval.",
        code="EMAIL_VERIFICATION_DISABLED",
    )


@router.get("/me", response_model=UserProfileResponse)
async def get_my_profile(current_user: StrelkaAuthUsers = Depends(require_authenticated)):
    return await get_my_profile_service(current_user.id)


@router.patch("/me", response_model=UserProfileResponse)
async def update_my_profile(
    payload: UserProfileUpdateRequest,
    current_user: StrelkaAuthUsers = Depends(require_authenticated),
):
    return await update_my_profile_service(current_user.id, payload)


@router.post("/change-password", response_model=ActionStatusResponse)
async def change_password(
    request: Request,
    payload: ChangePasswordRequest,
    current_user: StrelkaAuthUsers = Depends(require_authenticated),
):
    try:
        response = await change_password_service(current_user.id, payload)
    except ForbiddenError as exc:
        if exc.code == "ACCOUNT_LOCKED":
            _clear_session_cookie(request)
        raise

    _clear_session_cookie(request)
    return response


@router.post("/password-reset/request", response_model=ActionStatusResponse)
async def request_password_reset(request: Request, payload: PasswordResetRequest):
    return await request_password_reset_service(payload, base_url=str(request.base_url))


@router.post("/password-reset/confirm", response_model=ActionStatusResponse)
async def confirm_password_reset(payload: PasswordResetConfirmRequest):
    return await confirm_password_reset_service(payload)


@router.post("/withdraw", response_model=ActionStatusResponse)
async def withdraw_account(
    request: Request,
    payload: UserWithdrawRequest,
    current_user: StrelkaAuthUsers = Depends(require_authenticated),
):
    try:
        response = await withdraw_account_service(current_user.id, payload)
    except ForbiddenError as exc:
        if exc.code == "ACCOUNT_LOCKED":
            _clear_session_cookie(request)
        raise

    _clear_session_cookie(request)
    return response


@router.post("/recover/request", response_model=ActionStatusResponse)
async def request_account_recovery(request: Request, payload: AccountRecoveryRequest):
    return await request_account_recovery_service(payload, base_url=str(request.base_url))


@router.post("/recover/confirm", response_model=ActionStatusResponse)
async def confirm_account_recovery(payload: AccountRecoveryConfirmRequest):
    return await confirm_account_recovery_service(payload)


@router.post("/2fa/setup", response_model=TwoFactorSetupResponse)
async def setup_two_factor(
    request: Request,
    payload: TwoFactorSetupRequest,
    current_user: StrelkaAuthUsers = Depends(require_authenticated),
):
    try:
        return await setup_two_factor_service(current_user.id, payload)
    except ForbiddenError as exc:
        if exc.code == "ACCOUNT_LOCKED":
            _clear_session_cookie(request)
        raise


@router.post("/2fa/confirm", response_model=UserProfileResponse)
async def confirm_two_factor(
    payload: TwoFactorConfirmRequest,
    current_user: StrelkaAuthUsers = Depends(require_authenticated),
):
    return await confirm_two_factor_service(current_user.id, payload)


@router.post("/2fa/disable", response_model=ActionStatusResponse)
async def disable_two_factor(
    request: Request,
    payload: TwoFactorDisableRequest,
    current_user: StrelkaAuthUsers = Depends(require_authenticated),
):
    try:
        response = await disable_two_factor_service(current_user.id, payload)
    except ForbiddenError as exc:
        if exc.code == "ACCOUNT_LOCKED":
            _clear_session_cookie(request)
        raise

    _clear_session_cookie(request)
    return response


@router.post("/email-verification/send", response_model=ActionStatusResponse)
async def send_email_verification_code(
    current_user: StrelkaAuthUsers = Depends(require_authenticated),
):
    return await send_my_email_verification_code_service(current_user.id)


@router.post("/email-verification/confirm", response_model=UserProfileResponse)
async def confirm_email_verification_code(
    payload: EmailVerificationCodeConfirmRequest,
    current_user: StrelkaAuthUsers = Depends(require_authenticated),
):
    return await confirm_my_email_verification_service(current_user.id, payload)
