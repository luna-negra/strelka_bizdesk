# import modules
from fastapi import Depends, Query
from strelka.authentications import require_admin
from strelka.middlewares.authentication import StrelkaAuthUsers
from schemas.admin_users import (
    AdminAccountApprovalRequest,
    AdminAccountPolicyResponse,
    AdminRevokeTokensResponse,
    AdminUpdatePermissionsRequest,
    AdminUpdateStatusRequest,
    AdminUserBulkActionRequest,
    AdminUserBulkActionResponse,
    AdminUserKpisResponse,
    AdminUserListResponse,
    AdminUserResponse,
)
from services.admin_users import (
    bulk_action_users as bulk_action_users_service,
    delete_user as delete_user_service,
    disable_user_two_factor as disable_user_two_factor_service,
    get_account_policy as get_account_policy_service,
    get_user_detail as get_user_detail_service,
    get_user_kpis as get_user_kpis_service,
    list_users as list_users_service,
    recover_user as recover_user_service,
    review_backup_account as review_backup_account_service,
    revoke_user_tokens as revoke_user_tokens_service,
    update_user_permissions as update_user_permissions_service,
    update_user_status as update_user_status_service,
)
from . import APIRouter

router = APIRouter(tags=["admin-users"])


@router.get("", response_model=AdminUserListResponse, summary="회원 목록 조회")
async def list_users(
    search: str | None = Query(default=None, description="Filter by email or nickname"),
    role: str | None = Query(default=None),
    is_active: bool | None = Query(default=None),
    is_deleted: bool | None = Query(default=None),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
):
    return await list_users_service(
        search=search,
        role=role,
        is_active=is_active,
        is_deleted=is_deleted,
        limit=limit,
        offset=offset,
    )


@router.get("/kpis", response_model=AdminUserKpisResponse, summary="회원 현황 KPI 조회")
async def get_user_kpis():
    return await get_user_kpis_service()


@router.get("/policy", response_model=AdminAccountPolicyResponse, summary="계정 제한 정책 현황 조회")
async def get_account_policy():
    return await get_account_policy_service()


@router.post(
    "/bulk-action",
    response_model=AdminUserBulkActionResponse,
    summary="선택 회원 일괄 작업 (활성화 / 비활성화 / 삭제 / 복구)",
    description="다중 선택된 회원에 대해 일괄 활성화(activate), 비활성화(deactivate), 삭제(delete), 복구(recover)를 수행합니다. 자기 자신 제외 및 상태 조건 미충족 건은 자동 건너뛰고 결과를 반환합니다.",
)
async def bulk_action_users(
    payload: AdminUserBulkActionRequest,
    current_admin: StrelkaAuthUsers = Depends(require_admin),
):
    return await bulk_action_users_service(payload, admin_id=current_admin.id)


@router.get("/{user_id}", response_model=AdminUserResponse, summary="회원 상세 조회")
async def get_user(user_id: str):
    return await get_user_detail_service(user_id)


@router.patch(
    "/{user_id}/permissions",
    response_model=AdminUserResponse,
    summary="역할/권한 변경 (기존 토큰 일괄 폐기)",
)
async def update_user_permissions(
    user_id: str,
    payload: AdminUpdatePermissionsRequest,
    current_admin: StrelkaAuthUsers = Depends(require_admin),
):
    return await update_user_permissions_service(user_id, payload, admin_id=current_admin.id)


@router.patch(
    "/{user_id}/status",
    response_model=AdminUserResponse,
    summary="계정 활성/잠금해제 및 일시 정지 (is_active 제어)",
    description="is_deleted가 아닌 계정의 is_active 상태(잠금 해제 또는 정지)를 변경합니다. 탈퇴/삭제 계정은 /recover를 사용하세요.",
)
async def update_user_status(
    user_id: str,
    payload: AdminUpdateStatusRequest,
    current_admin: StrelkaAuthUsers = Depends(require_admin),
):
    return await update_user_status_service(user_id, payload, admin_id=current_admin.id)


@router.delete(
    "/{user_id}",
    response_model=AdminUserResponse,
    summary="관리자 회원 삭제 (Soft Delete: is_deleted=True)",
    description="회원을 Soft Delete 처리(is_deleted=True, is_active=False)하고 발급된 모든 토큰/세션을 폐기합니다.",
)
async def delete_user(
    user_id: str,
    current_admin: StrelkaAuthUsers = Depends(require_admin),
):
    return await delete_user_service(user_id, admin_id=current_admin.id)


@router.post(
    "/{user_id}/recover",
    response_model=AdminUserResponse,
    summary="삭제/탈퇴 회원 복구 (Soft Delete 해제: is_deleted=False, 비활성 유지)",
    description="is_deleted=True인 계정의 삭제 상태만 해제(is_deleted=False)하며 최대 2계정 제한을 검사합니다. 복구 후에도 is_active=False가 유지되며 미승인 계정은 메인 관리자 승인 절차를 거쳐야 합니다.",
)
async def recover_user(
    user_id: str,
    current_admin: StrelkaAuthUsers = Depends(require_admin),
):
    return await recover_user_service(user_id, admin_id=current_admin.id)


@router.post(
    "/{user_id}/revoke-tokens",
    response_model=AdminRevokeTokensResponse,
    summary="특정 회원 전 기기 강제 로그아웃 (토큰/세션 일괄 폐기)",
)
async def revoke_user_tokens(
    user_id: str,
    current_admin: StrelkaAuthUsers = Depends(require_admin),
):
    return await revoke_user_tokens_service(user_id, admin_id=current_admin.id)


@router.post(
    "/{user_id}/disable-2fa",
    response_model=AdminUserResponse,
    summary="관리자 2단계 인증(2FA) 강제 해제",
    description="2FA 분실 등 사유로 로그인이 불가한 사용자의 2단계 인증을 강제 해제(시크릿 초기화)하고 모든 활성 토큰/세션을 폐기합니다. 다음 로그인 시 2FA 재등록이 강제됩니다.",
)
async def disable_user_two_factor(
    user_id: str,
    current_admin: StrelkaAuthUsers = Depends(require_admin),
):
    return await disable_user_two_factor_service(user_id, admin_id=current_admin.id)


@router.post(
    "/{user_id}/approval",
    response_model=AdminUserResponse,
    summary="백업 계정 승인/거절 (메인 관리자 비밀번호 + 2FA 재인증 필수)",
    description="메인 관리자가 본인 비밀번호와 TOTP 6자리 코드를 재인증한 뒤 백업 계정을 승인 또는 거절합니다. 최대 2계정(메인 1 + 백업 1) 제한을 초과할 수 없습니다.",
)
async def review_backup_account(
    user_id: str,
    payload: AdminAccountApprovalRequest,
    current_admin: StrelkaAuthUsers = Depends(require_admin),
):
    return await review_backup_account_service(user_id, payload, admin_id=current_admin.id)

