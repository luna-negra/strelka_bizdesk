# import modules
from fastapi import Depends, Query, status
from strelka.authentications import require_admin, require_permission
from strelka.middlewares.authentication import StrelkaAuthUsers
from schemas.businesses import (
    BusinessCreateRequest,
    BusinessDetailResponse,
    BusinessLockStatusResponse,
    BusinessResponse,
    BusinessUnlockRequest,
    BusinessUpdateRequest,
    IndustryCreateRequest,
    IndustryResponse,
    IndustryUpdateRequest,
    PaymentAccountCreateRequest,
    PaymentAccountRevealRequest,
    PaymentAccountRevealResponse,
    PaymentAccountResponse,
    PaymentAccountUpdateRequest,
    ServiceLineCreateRequest,
    ServiceLineResponse,
    ServiceLineUpdateRequest,
    TaxHistoryCreateRequest,
    TaxHistoryResponse,
    TaxHistoryUpdateRequest,
)
from services.businesses import (
    create_business as create_business_service,
    create_industry as create_industry_service,
    create_payment_account as create_payment_account_service,
    create_service_line as create_service_line_service,
    create_tax_history as create_tax_history_service,
    delete_business as delete_business_service,
    delete_industry as delete_industry_service,
    delete_payment_account as delete_payment_account_service,
    delete_service_line as delete_service_line_service,
    delete_tax_history as delete_tax_history_service,
    get_business_detail as get_business_detail_service,
    get_business_lock_status as get_business_lock_status_service,
    list_businesses as list_businesses_service,
    relock_closed_business as relock_closed_business_service,
    reveal_bank_account_number as reveal_bank_account_number_service,
    unlock_closed_business as unlock_closed_business_service,
    update_business as update_business_service,
    update_industry as update_industry_service,
    update_payment_account as update_payment_account_service,
    update_service_line as update_service_line_service,
    update_tax_history as update_tax_history_service,
)
from . import APIRouter

router = APIRouter(tags=["admin-businesses"])


@router.get(
    "",
    response_model=list[BusinessResponse],
    dependencies=[Depends(require_permission("admin.businesses.view"))],
    summary="사업자 목록 조회",
)
async def list_businesses(include_closed: bool = Query(default=True)):
    return await list_businesses_service(include_closed=include_closed)


@router.post(
    "",
    response_model=BusinessResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="사업자 등록",
)
async def create_business(payload: BusinessCreateRequest):
    return await create_business_service(payload)


@router.get(
    "/{business_id}",
    response_model=BusinessDetailResponse,
    dependencies=[Depends(require_permission("admin.businesses.view"))],
    summary="사업자 상세 조회",
)
async def get_business_detail(business_id: str):
    return await get_business_detail_service(business_id)


@router.patch(
    "/{business_id}",
    response_model=BusinessResponse,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="사업자 정보 수정",
)
async def update_business(business_id: str, payload: BusinessUpdateRequest):
    return await update_business_service(business_id, payload)


@router.delete(
    "/{business_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="사업자 삭제 (소프트 삭제)",
)
async def delete_business(business_id: str):
    await delete_business_service(business_id)


@router.get(
    "/{business_id}/lock-status",
    response_model=BusinessLockStatusResponse,
    dependencies=[Depends(require_permission("admin.businesses.view"))],
    summary="폐업 읽기 전용 잠금 상태 조회",
)
async def get_lock_status(business_id: str):
    return await get_business_lock_status_service(business_id)


@router.post(
    "/{business_id}/unlock",
    response_model=BusinessLockStatusResponse,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="폐업 사업자 쓰기 잠금 일시 해제 (메인 관리자 재인증)",
)
async def unlock_business(
    business_id: str,
    payload: BusinessUnlockRequest,
    current_admin: StrelkaAuthUsers = Depends(require_admin),
):
    return await unlock_closed_business_service(business_id, payload, admin_id=current_admin.id)


@router.post(
    "/{business_id}/relock",
    response_model=BusinessLockStatusResponse,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="폐업 사업자 쓰기 잠금 즉시 재적용",
)
async def relock_business(
    business_id: str,
    current_admin: StrelkaAuthUsers = Depends(require_admin),
):
    return await relock_closed_business_service(business_id, admin_id=current_admin.id)


# --- Tax Histories ---

@router.post(
    "/{business_id}/tax-histories",
    response_model=TaxHistoryResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="과세유형 이력 추가",
)
async def create_tax_history(business_id: str, payload: TaxHistoryCreateRequest):
    return await create_tax_history_service(business_id, payload)


@router.patch(
    "/{business_id}/tax-histories/{history_id}",
    response_model=TaxHistoryResponse,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="과세유형 이력 수정",
)
async def update_tax_history(
    business_id: str,
    history_id: str,
    payload: TaxHistoryUpdateRequest,
):
    return await update_tax_history_service(business_id, history_id, payload)


@router.delete(
    "/{business_id}/tax-histories/{history_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="과세유형 이력 삭제",
)
async def delete_tax_history(business_id: str, history_id: str):
    await delete_tax_history_service(business_id, history_id)


# --- Official Industries ---

@router.post(
    "/{business_id}/industries",
    response_model=IndustryResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="공식 업태/종목/업종코드 등록",
)
async def create_industry(business_id: str, payload: IndustryCreateRequest):
    return await create_industry_service(business_id, payload)


@router.patch(
    "/{business_id}/industries/{industry_id}",
    response_model=IndustryResponse,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="공식 업태/종목/업종코드 수정",
)
async def update_industry(
    business_id: str,
    industry_id: str,
    payload: IndustryUpdateRequest,
):
    return await update_industry_service(business_id, industry_id, payload)


@router.delete(
    "/{business_id}/industries/{industry_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="공식 업태/종목/업종코드 삭제",
)
async def delete_industry(business_id: str, industry_id: str):
    await delete_industry_service(business_id, industry_id)


# --- Service Lines ---

@router.post(
    "/{business_id}/service-lines",
    response_model=ServiceLineResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="서비스 라인(업종) 등록",
)
async def create_service_line(business_id: str, payload: ServiceLineCreateRequest):
    return await create_service_line_service(business_id, payload)


@router.patch(
    "/{business_id}/service-lines/{service_line_id}",
    response_model=ServiceLineResponse,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="서비스 라인(업종) 수정",
)
async def update_service_line(
    business_id: str,
    service_line_id: str,
    payload: ServiceLineUpdateRequest,
):
    return await update_service_line_service(business_id, service_line_id, payload)


@router.delete(
    "/{business_id}/service-lines/{service_line_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="서비스 라인(업종) 삭제",
)
async def delete_service_line(business_id: str, service_line_id: str):
    await delete_service_line_service(business_id, service_line_id)


# --- Payment Accounts ---

@router.post(
    "/{business_id}/payment-accounts",
    response_model=PaymentAccountResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="결제 수단 등록 (계좌 암호화 / 카드 마스킹 전용)",
)
async def create_payment_account(business_id: str, payload: PaymentAccountCreateRequest):
    return await create_payment_account_service(business_id, payload)


@router.patch(
    "/{business_id}/payment-accounts/{account_id}",
    response_model=PaymentAccountResponse,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="결제 수단 수정",
)
async def update_payment_account(
    business_id: str,
    account_id: str,
    payload: PaymentAccountUpdateRequest,
):
    return await update_payment_account_service(business_id, account_id, payload)


@router.delete(
    "/{business_id}/payment-accounts/{account_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="결제 수단 삭제",
)
async def delete_payment_account(business_id: str, account_id: str):
    await delete_payment_account_service(business_id, account_id)


@router.post(
    "/{business_id}/payment-accounts/{account_id}/reveal",
    response_model=PaymentAccountRevealResponse,
    dependencies=[Depends(require_permission("admin.businesses.manage"))],
    summary="암호화된 계좌번호 일시 열람 (메인 관리자 재인증)",
)
async def reveal_bank_account(
    business_id: str,
    account_id: str,
    payload: PaymentAccountRevealRequest,
    current_admin: StrelkaAuthUsers = Depends(require_admin),
):
    return await reveal_bank_account_number_service(
        business_id,
        account_id,
        payload,
        admin_id=current_admin.id,
    )
