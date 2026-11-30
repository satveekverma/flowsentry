from contextlib import asynccontextmanager
from fastapi import FastAPI
from backend.app.api.routes import router
from backend.app.db.database import Base, engine
import backend.app.db.models  # noqa: F401


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="FlowSentry API",
    description="Hybrid anomaly + supervised network flow threat detection with SHAP explanations",
    version="0.1.0",
    lifespan=lifespan,
)

app.include_router(router, prefix="/api/v1")