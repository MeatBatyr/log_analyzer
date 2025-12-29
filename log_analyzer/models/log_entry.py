from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field, AliasChoices

class LogEntry(BaseModel):
    timestamp: datetime = Field(validation_alias=AliasChoices('@t', 'timestamp'))
    message: str = Field(min_length=1, validation_alias=AliasChoices('@m', '@mt', 'message'))
    level: Optional[str] = Field(default='INFO', validation_alias=AliasChoices('@l', 'level'))
    context: Optional[str] = Field(default='', validation_alias=AliasChoices('SourceContext', 'source'))