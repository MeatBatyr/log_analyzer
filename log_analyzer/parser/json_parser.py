from pydantic import ValidationError

from log_analyzer.models.log_entry import LogEntry

def parse_json(line: str):
    try:
        return LogEntry.model_validate_json(line)
    except ValidationError as e:
        return None