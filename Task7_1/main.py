from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from datetime import datetime, timedelta
from passlib.context import CryptContext
from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.middleware import SlowAPIMiddleware
from slowapi.errors import RateLimitExceeded
import jwt
import secrets

SECRET_KEY = "SUPER_SECRET_KEY"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

app = FastAPI()
security = HTTPBearer()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
fake_db = {}
resources = {}

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_middleware(SlowAPIMiddleware)

@app.exception_handler(RateLimitExceeded)
def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    raise HTTPException(status_code=429, detail="Too many requests")

ROLES_PERMISSIONS = {
    "admin": {"create", "read", "update", "delete"},
    "user": {"read", "update"},
    "guest": {"read"}
}

class RegisterSchema(BaseModel):
    username: str
    password: str
    role: str

class LoginSchema(BaseModel):
    username: str
    password: str

class ResourceSchema(BaseModel):
    content: str

def hash_password(password: str):
    return pwd_context.hash(password)

def verify_password(password: str, hashed: str):
    return pwd_context.verify(password, hashed)

def find_user(username: str):
    for stored_username, user_data in fake_db.items():
        if secrets.compare_digest(stored_username, username):
            return stored_username, user_data
    return None, None

def create_token(data: dict):
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    data.update({"exp": expire})
    return jwt.encode(data, SECRET_KEY, algorithm=ALGORITHM)

def verify_token(token: str):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except:
        raise HTTPException(status_code=401, detail="Invalid token")

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    payload = verify_token(credentials.credentials)
    username, user = find_user(payload["sub"])
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return {"username": username, "role": user["role"]}

def require_permission(permission: str):
    def checker(user=Depends(get_current_user)):
        role = user["role"]
        if permission not in ROLES_PERMISSIONS.get(role, set()):
            raise HTTPException(status_code=403, detail="Forbidden")
        return user
    return checker

@app.post("/register")
@limiter.limit("1/minute")
def register(request: Request, data: RegisterSchema):
    if data.role not in ROLES_PERMISSIONS:
        raise HTTPException(status_code=400, detail="Invalid role")
    username, _ = find_user(data.username)
    if username:
        raise HTTPException(status_code=409, detail="User already exists")
    fake_db[data.username] = {
        "password": hash_password(data.password),
        "role": data.role
    }
    return {"message": "New user created"}

@app.post("/login")
@limiter.limit("5/minute")
def login(request: Request, data: LoginSchema):
    username, user = find_user(data.username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if not verify_password(data.password, user["password"]):
        raise HTTPException(status_code=401, detail="Authorization failed")
    token = create_token({"sub": username})
    return {"access_token": token, "token_type": "bearer"}

@app.get("/protected_resource")
def protected_resource(user=Depends(require_permission("read"))):
    return {"message": f"Hello {user['username']} with role {user['role']}"}

@app.post("/admin/resource")
def create_resource(data: ResourceSchema, user=Depends(require_permission("create"))):
    resource_id = len(resources) + 1
    resources[resource_id] = data.content
    return {"id": resource_id, "content": data.content}

@app.get("/resource/{resource_id}")
def read_resource(resource_id: int, user=Depends(require_permission("read"))):
    if resource_id not in resources:
        raise HTTPException(status_code=404, detail="Not found")
    return {"id": resource_id, "content": resources[resource_id]}

@app.put("/resource/{resource_id}")
def update_resource(resource_id: int, data: ResourceSchema, user=Depends(require_permission("update"))):
    if resource_id not in resources:
        raise HTTPException(status_code=404, detail="Not found")
    resources[resource_id] = data.content
    return {"id": resource_id, "content": data.content}

@app.delete("/admin/resource/{resource_id}")
def delete_resource(resource_id: int, user=Depends(require_permission("delete"))):
    if resource_id not in resources:
        raise HTTPException(status_code=404, detail="Not found")
    del resources[resource_id]
    return {"message": "Deleted"}