from contextlib import asynccontextmanager
from typing import Annotated
from fastapi import FastAPI, Depends, Cookie, Response, Form, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm, SecurityScopes
from sqlmodel import Field, DateTime, Column, Session, SQLModel, create_engine, select
from datetime import datetime, timezone, timedelta, UTC
from jwt.exceptions import InvalidTokenError
from pydantic import ValidationError
import bcrypt
import jwt

SECRET_KEY = 'ffc5f986201d0716ad8d83d36b094b8d502d35b182da7bbbc804d504f9f7f614'
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="/login",
    scopes={"me": "Read information about the current user.", "items": "Read items."},
)

class Token(SQLModel):
    access_token: str
    token_type: str

class TokenData(SQLModel):
    username: str | None = None

class User(SQLModel, table=True):
    id: int | None = Field(default=None,primary_key=True)
    username: str
    password: str

class Task(SQLModel, table=True):
    id: int | None = Field(default=None,primary_key=True)
    title: str
    description: str
    status: str
    priority: int
    
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc),
        sa_column=Column(DateTime(timezone=True)))
    
    updated_at: datetime | None = Field(default=None, 
        sa_column=Column(DateTime(timezone=True)))

    owner_id: int | None = Field(default=None, foreign_key='user.id')

engine = create_engine("mysql://task:task@db/task", echo=True)

jwt_key = '8QEWgTjyiO8KN1L9.YkzRl6wM0;&gHTBO`cdyz!0a!Q>Gl6!hxI$7f@vzVM'

def verify_password(plain_password, hashed_password):
    return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))

def get_password_hash(password):
    password_bytes = password.encode('utf-8')
    hashed_bytes = bcrypt.hashpw(password_bytes, bcrypt.gensalt())
    return hashed_bytes.decode('utf-8')
    

def authenticate_user(username: str, password: str):
    with Session(engine) as session:
        user = session.exec(select(User).where(User.username == username)).first()
    
    if user is None:
        bcrypt.hashpw(password.encode(), bcrypt.gensalt())
        return False
    
    if not verify_password(password, user.password):
        return False
    
    return user

def create_access_token(data: dict, expires_delta: timedelta | None = None):
    clear_data = data.copy()
    
    if expires_delta:
        expire = datetime.now(UTC) + expires_delta
    
    else:
        expire = datetime.now(UTC) + timedelta(minutes=15)
    
    clear_data.update({"exp": expire})
    encoded_data_jwt = jwt.encode(clear_data, SECRET_KEY, algorithm=ALGORITHM)
    
    return encoded_data_jwt

async def get_current_user(security_scopes: SecurityScopes, token: Annotated[str, Depends(oauth2_scheme)]):
    if security_scopes.scopes:
        authenticate_value = f'Bearer scope="{security_scopes.scope_str}"'
    else:
        authenticate_value = "Bearer"
    
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": authenticate_value},
    )
    
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if username is None:
            raise credentials_exception
        scope: str = payload.get("scope", "")
        token_scopes = scope.split() if scope else []
        token_data = TokenData(scopes=token_scopes, username=username)
    
    except (InvalidTokenError, ValidationError):
        raise credentials_exception
    
    with Session(engine) as session:
            user = session.exec(select(User).where(User.username == username)).first()
    
    if user is None:
        raise credentials_exception
    for scope in security_scopes.scopes:
        if scope not in token_data.scopes:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Not enough permissions",
                headers={"WWW-Authenticate": authenticate_value},
            )
    return user



@asynccontextmanager
async def lifespan(app: FastAPI):
    SQLModel.metadata.create_all(engine)
    yield

app = FastAPI(lifespan=lifespan)

@app.get('/')
async def read_root(current_user: Annotated[User, Depends(get_current_user)]) -> User:
    return current_user
    
@app.post('/login')
async def log_user(form_data: Annotated[OAuth2PasswordRequestForm, Depends()],
) -> Token:
        user = authenticate_user(form_data.username, form_data.password)
        
        if not user:
            raise HTTPException(status_code=400, detail="Incorrect username or password")

        scope_str = form_data.scopes

        if isinstance(scope_str, list):
            scope_str = " ".join(scope_str)

        access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
        access_token = create_access_token(
            data={"sub": user.username, "scope": form_data.scopes or ''},
            expires_delta=access_token_expires,
            )
        return Token(access_token=access_token, token_type="bearer")
        
        
@app.post('/register', status_code=status.HTTP_201_CREATED)
async def reg_user(username: Annotated[str, Form()], password: Annotated[str, Form()]):
    statement = select(User).where(User.username == username)
    
    with Session(engine) as session:
        existing_user = session.exec(statement).first()
        
        if existing_user:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Пользователь с таким именем уже зарегистрирован"
            )
       
        new_user = User(username=username, password=get_password_hash(password))
        
        session.add(new_user)
        session.commit()
        session.refresh(new_user)
    
    return 'User registered!'

@app.get('/task')
async def get_task(token: Annotated[str | None, Cookie()] = None):
    try:
        user_data = jwt.decode(token,jwt_key, algorithms=['HS256'])
    
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
             detail='User is not authorized'
        )

    except jwt.exceptions.DecodeError:
        raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                     detail='User is not authorized'
        )

    user_id = user_data['user_id']

    with Session(engine) as session:
        tasks = session.scalars(select(Task).where(Task.owner_id == user_id)).all()

    return tasks

@app.post('/task')
async def create_task(title: Annotated[str, Form()], description: Annotated[str, Form()], token: Annotated[str | None, Cookie()] = None):
    try:
        user_data = jwt.decode(token,jwt_key, algorithms=['HS256'])
    
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
             detail='User is not authorized'
        )

    except jwt.exceptions.DecodeError:
        raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                     detail='User is not authorized'
        )


    user_id = user_data['user_id']

    with Session(engine) as session:
        session.add(Task(title=title, description=description, owner_id=user_id))
        session.commit()

    return 'Task created!'

@app.put('/task')
async def change_task(task_id: Annotated[int, Form()], name: Annotated[str, Form()], description: Annotated[str, Form()], token: Annotated[str | None, Cookie()] = None):
    try:
        user_data = jwt.decode(token,jwt_key, algorithms=['HS256'])
        
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail='User is not authorized'
        )
    
    except jwt.exceptions.DecodeError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail='User is not authorized'
        )

    user_id = user_data['user_id']

    with Session(engine) as session:
        result = session.exec(select(Task).where(Task.owner_id == user_id).where(Task.id == task_id))
        task = result.one()

        if name is not None:
            task.name = name
        
        if description is not None:
            task.description = description

        task.updated_at = datetime.now

        session.add(task)
        session.commit()

    return "Task's data changed"

@app.delete('/task')
async def delete_task(task_id: Annotated[int, Form()], token: Annotated[str | None, Cookie()] = None):
    try:
        user_data = jwt.decode(token,jwt_key, algorithms=['HS256'])
        
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail='User is not authorized'
        )
    
    except jwt.exceptions.DecodeError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail='User is not authorized'
        )

    user_id = user_data['user_id']

    with Session(engine) as session:
        result = session.exec(select(Task).where(Task.owner_id == user_id).where(Task.id == task_id))
        task = result.one()
       
        session.delete(task)
        session.commit()

    return "Task deleted"


if __name__ == '__main__':
    SQLModel.metadata.create_all(engine)