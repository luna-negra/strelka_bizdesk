# import modules
from fastapi import Depends, Query
from schemas.businesses import (
    BusinessDetailResponse,
    BusinessResponse,
    IndustryResponse,
    PaymentAccountResponse,
    ServiceLineResponse,
    TaxHistoryResponse,
)
from services.account_security import require_two_factor_enrolled
from services.businesses import (
    get_business_detail as get_business_detail_service,
    list_businesses as list_businesses_service,
    list_industries as list_industries_service,
    list_payment_accounts as list_payment_accounts_service,
    list_service_lines as list_service_lines_service,
    list_tax_histories as list_tax_histories_service,
)
from . import APIRouter

router = APIRouter(
    tags=["businesses"],
    dependencies=[Depends(require_two_factor_enrolled)],
)


@router.get("", response_model=list[BusinessResponse], summary="사업자 목록 조회")
async def list_businesses(include_closed: bool = Query(default=True)):
    return await list_businesses_service(include_closed=include_closed)


@router.get("/{business_id}", response_model=BusinessDetailResponse, summary="사업자 상세 및 하위 정보 조회")
async def get_business_detail(business_id: str):
    return await get_business_detail_service(business_id)


@router.get("/{business_id}/tax-histories", response_model=list[TaxHistoryResponse], summary="과세유형 이력 조회")
async def list_tax_histories(business_id: str):
    return await list_tax_histories_service(business_id)


@router.get("/{business_id}/industries", response_model=list[IndustryResponse], summary="공식 업태/종목/업종코드 조회")
async def list_industries(business_id: str):
    return await list_industries_service(business_id)


@router.get("/{business_id}/service-lines", response_model=list[ServiceLineResponse], summary="서비스 라인(업종) 조회")
async def list_service_lines(
    business_id: str,
    active_only: bool = Query(default=False),
):
    return await list_service_lines_service(business_id, active_only=active_only)


@router.get("/{business_id}/payment-accounts", response_model=list[PaymentAccountResponse], summary="결제 수단 목록 조회 (마스킹)")
async def list_payment_accounts(business_id: str):
    return await list_payment_accounts_service(business_id)
