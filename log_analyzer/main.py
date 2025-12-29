from pathlib import Path

from log_analyzer.analyzer import TotalCountsStat, MostFrequentErrorStat
from parser import parse
from log_analyzer import read_logs

print("Enter path to log file or directory:")
inputPath = input()
path = Path(inputPath)
print("Output results to file (keep empty for stdout or put file name):")
outputFile = input()
errors_stat = MostFrequentErrorStat(5, None)
count_stat = TotalCountsStat(errors_stat)
try:
    for line in read_logs(path):
        logEntry = parse(line)
        count_stat.calc(logEntry)

    if outputFile:
        with open(outputFile, "w") as f:
            f.write("\n".join(errors_stat.get_statistic()))
    else:
        for m in count_stat.get_statistic():
            print(f"{m[0]} - {m[1]}")
except ValueError:
    print("Invalid path")
    exit(1)
