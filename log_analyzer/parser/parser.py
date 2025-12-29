from log_analyzer.parser import json_parser, regex_parser

def parse(line: str):
    if line.startswith('{'):
        return json_parser.parse_json(line)
    else:
        return regex_parser.parse(line)