# import modules
from fastapi import Request
from .services import service_page
from .services.dashboard import render_service_dashboard


@service_page("/", auth_required=True)
async def index_page(request: Request):
    await render_service_dashboard(request)
