from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.database import Base, SessionLocal, engine, migrate_email_schema
from app.routes.api import router
from app.routes.email import router as email_router, seed_trusted_domains


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    migrate_email_schema()
    with SessionLocal() as db:
        seed_trusted_domains(db)
    yield


app = FastAPI(title="SHIELD Digital Forensic Investigation System", version="1.0.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["*"],
)
app.include_router(router)
app.include_router(email_router)

