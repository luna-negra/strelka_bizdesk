# import modules
from fastapi import Request
from fastapi.responses import RedirectResponse
from . import service_page


@service_page("/signup")
async def signup_page(_request: Request):
    return RedirectResponse(url="/signin", status_code=303)

