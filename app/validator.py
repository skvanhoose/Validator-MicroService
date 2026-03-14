from fastapi import FastAPI, Request, HTTPException, Response, status
from jose import jwt
from fastapi.middleware.cors import CORSMiddleware
from datetime import datetime, timezone
from pydantic import BaseModel
import requests
import httpx
from app.core.config import JWT_SECRET, JWT_ALG


app = FastAPI()

origins = ['http://localhost:3000']

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class TokenRequest(BaseModel):
    token: str
    reason: str | None = None


# Check health of logout microservice endpoint
def health_check():
    logout_url = "http://localhost:5001/health"
    result = requests.get(logout_url).json()
    return result


# Get randomly generated JTI from random num generator microservice
async def jti_refresh():
    async with httpx.AsyncClient() as client:
        response = await client.post("http://localhost:10000/num-gen", json={ "type": "jti" })
        return response.json()


# POST - Pull the token from the active browser cookie
@app.post("/get-token")
def get_token(request: Request):
    token = request.cookies.get('access_token')
    return {"token": token}


async def is_jti_revoked(jti: str):
    check_revoke_url = f"http://localhost:5001/validate/{jti}"
    async with httpx.AsyncClient() as client:
        response = await client.get(check_revoke_url)
        return response.json()


# Send token to logout microservice for token revocation
async def revoke_jwt(body: TokenRequest):
    revoke_url = "http://localhost:5001/revoke"
    async with httpx.AsyncClient() as client:
        result = await client.post(revoke_url, json={"token": body.token, "reason": body.reason})
        return result


# Clean up old revocations on demand through the logout microservice
async def cleanup_blocklist():
    async with httpx.AsyncClient() as client:
        cleanup_url = "http://localhost:5001/cleanup"
        result = await client.delete(cleanup_url)
        return result


@app.put("/logout-procedures")
async def logout_procedures(request: Request):
    my_token = request.cookies.get('access_token')
    result = await revoke_jwt((TokenRequest(token=my_token, reason="logout")))
    if result.status_code in (200, 201):
        await cleanup_blocklist()
    else:
        raise HTTPException(status_code=500, detail="Server-side error")


# POST - Decide handling logic based on whether a token is expired or 
# already revoked
@app.post("/validate-token")
async def validator(body: TokenRequest, response: Response):
    my_token = body.token
    payload = jwt.decode(my_token, JWT_SECRET, algorithms=[JWT_ALG], options={'verify_exp': False})
    exp_time = datetime.fromtimestamp(payload['exp'], timezone.utc)
    now_time = datetime.now(timezone.utc)

    if not health_check():
        raise HTTPException(status_code=500, detail="Server-side error")

    # token is not expired
    if exp_time > now_time:
        my_jti = payload['jti']
        # check if token is already revoked by calling logout to check
        result = await is_jti_revoked(my_jti)
        if result['is_revoked']:
            raise HTTPException(status_code=401, detail="Unauthorized: Token revoked")

        response.status_code = status.HTTP_200_OK
        return True
    else:
        # if token is expired, revoke old jti and generate new jti
        result = await revoke_jwt(TokenRequest(token=my_token, reason="timeout"))
        response.status_code = status.HTTP_201_CREATED
        # call the random number generator for a new jti
        payload_response = await jti_refresh()

        # capture info for re-signin handled by Node backend server
        my_email = payload['email']
        my_jti = payload_response
        refresh = True

        payload = {"email": my_email, "jti": my_jti, "refresh": refresh}

        return payload
