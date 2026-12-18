from contextlib import asynccontextmanager
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.database import Base, SessionLocal, engine, migrate_email_schema, migrate_identity_schema
from app.routes.api import router
from app.routes.email import router as email_router, seed_trusted_domains
from app.routes.auth import router as auth_router
from app.routes.endpoint import router as endpoint_router, seed_endpoint_reference_data
from app.routes.integrations import router as integrations_router
from app.services.evidence_integrity import backfill_event_integrity


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    migrate_email_schema()
    migrate_identity_schema()
    with SessionLocal() as db:
        seed_trusted_domains(db)
        seed_endpoint_reference_data(db)
        backfill_event_integrity(db)
    yield


app = FastAPI(title="SHIELD Enterprise Identity and Forensics", version="2.0.0", lifespan=lifespan)
cors_origins = [item.strip() for item in os.getenv(
    "SHIELD_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173",
).split(",") if item.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["*"],
)
app.include_router(router)
app.include_router(email_router)
app.include_router(auth_router)
app.include_router(endpoint_router)
app.include_router(integrations_router)

