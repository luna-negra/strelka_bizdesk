# import modules
from fastapi import Request
from fastapi.responses import RedirectResponse
from . import service_page


@service_page("/oauth/complete")
async def oauth_complete_page(_request: Request):
    return RedirectResponse(url="/signin", status_code=303)

