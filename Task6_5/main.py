from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from datetime import datetime, timedelta
from passlib.context import CryptContext
from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
import jwt
import secrets

SECRET_KEY = "SUPER_SECRET_KEY"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

app = FastAPI()
security = HTTPBearer()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
fake_db = {}

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_middleware(SlowAPIMiddleware)

@app.exception_handler(RateLimitExceeded)
def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    raise HTTPException(status_code=429, detail="Too many requests")

class AuthSchema(BaseModel):
    username: str
    password: str

def get_password_hash(password: str):
    return pwd_context.hash(password)

def verify_password(password: str, hashed: str):
    return pwd_context.verify(password, hashed)

def create_access_token(data: dict):
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    data.update({"exp": expire})
    return jwt.encode(data, SECRET_KEY, algorithm=ALGORITHM)

def find_user(username: str):
    for stored_username, user_data in fake_db.items():
        if secrets.compare_digest(stored_username, username):
            return stored_username, user_data
    return None, None

def verify_token(token: str):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    return verify_token(credentials.credentials)

@app.post("/register", status_code=201)
@limiter.limit("1/minute")
def register(request: Request, data: AuthSchema):
    username, _ = find_user(data.username)
    if username:
        raise HTTPException(status_code=409, detail="User already exists")
    fake_db[data.username] = {"password": get_password_hash(data.password)}
    return {"message": "New user created"}

@app.post("/login")
@limiter.limit("5/minute")
def login(request: Request, data: AuthSchema):
    username, user = find_user(data.username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if not verify_password(data.password, user["password"]):
        raise HTTPException(status_code=401, detail="Authorization failed")
    token = create_access_token({"sub": username})
    return {"access_token": token, "token_type": "bearer"}

@app.get("/protected_resource")
def protected_resource(user=Depends(get_current_user)):
    return {"message": "Access granted"}