from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class NoteCreate(BaseModel):
    note: str = Field(min_length=1, max_length=5000)


class StatusUpdate(BaseModel):
    status: Literal["OPEN", "UNDER INVESTIGATION", "RESOLVED", "FALSE POSITIVE"]


class NoteOut(BaseModel):
    id: int
    note: str
    note_type: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)

