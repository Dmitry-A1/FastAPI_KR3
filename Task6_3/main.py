import secrets
from typing import Optional

from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.openapi.utils import get_openapi
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from passlib.context import CryptContext
from pydantic import BaseModel
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    mode: str = "PROD"
    docs_user: str = "admin"
    docs_password: str = "admin"

    model_config = SettingsConfigDict(env_file=".env", env_ignore_empty=True)

settings = Settings()

if settings.mode not in ["DEV", "PROD"]:
    raise ValueError("Invalid MODE. Must be 'DEV' or 'PROD'.")

class UserBase(BaseModel):
    username: str

class User(UserBase):
    password: str

class UserInDB(UserBase):
    hashed_password: str

fake_users_db = {}
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBasic()

app = FastAPI(
    docs_url=None,
    redoc_url=None,
    openapi_url=None
)

def auth_user(credentials: HTTPBasicCredentials = Depends(security)):
    user_dict = fake_users_db.get(credentials.username)
    if not user_dict:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Basic"},
        )
    user = UserInDB(**user_dict)
    if not (secrets.compare_digest(credentials.username, user.username) and
            pwd_context.verify(credentials.password, user.hashed_password)):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Basic"},
        )
    return user

def verify_docs_auth(credentials: HTTPBasicCredentials = Depends(security)):
    correct_username = secrets.compare_digest(credentials.username, settings.docs_user)
    correct_password = secrets.compare_digest(credentials.password, settings.docs_password)
    if not (correct_username and correct_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials for documentation",
            headers={"WWW-Authenticate": "Basic"},
        )

if settings.mode == "DEV":
    @app.get("/docs", include_in_schema=False)
    async def get_documentation(auth: None = Depends(verify_docs_auth)):
        return get_swagger_ui_html(openapi_url="/openapi.json", title="API Docs")

    @app.get("/openapi.json", include_in_schema=False)
    async def get_open_api_endpoint(auth: None = Depends(verify_docs_auth)):
        return get_openapi(title="FastAPI", version="1.0.0", routes=app.routes)

@app.post("/register")
def register(user: User):
    hashed_password = pwd_context.hash(user.password)
    user_in_db = UserInDB(username=user.username, hashed_password=hashed_password)
    fake_users_db[user.username] = user_in_db.model_dump()
    return {"message": "User registered successfully"}

@app.get("/login")
def login(user: UserInDB = Depends(auth_user)):
    return {"message": f"Welcome, {user.username}!"}