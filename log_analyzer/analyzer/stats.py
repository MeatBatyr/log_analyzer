import abc
import heapq
from typing import Optional, Iterator, Tuple

from log_analyzer.models.log_entry import LogEntry

class BaseStat(abc.ABC):
    def __init__(self, next: Optional["BaseStat"] = None):
        self.next = next

    @abc.abstractmethod
    def calc(self, log_entry: LogEntry) -> None: pass

    @abc.abstractmethod
    def get_statistic(self) -> Iterator[Tuple[str, str]]: pass

class TotalCountsStat(BaseStat):
    def __init__(self, next: Optional["BaseStat"] = None):
        super().__init__(next)
        self.count = 0
        self.error_count = 0
        self.warning_count = 0
        self.start_time = None
        self.end_time = None

    def calc(self, log_entry: LogEntry):
        self.count += 1
        if log_entry.level == "Error":
            self.error_count += 1
        elif log_entry.level == "Warning":
            self.warning_count += 1

        if self.start_time is None:
            self.start_time = log_entry.timestamp

        self.end_time = log_entry.timestamp

        if self.next is not None:
            self.next.calc(log_entry)

    def get_statistic(self):
        yield "Start time", str(self.start_time)
        yield "End time", str(self.end_time)
        yield "Total count", str(self.count)
        yield "Errors count", str(self.error_count)
        yield "Warnings count", str(self.warning_count)

        if self.next is not None:
            yield from self.next.get_statistic()

class MostFrequentErrorStat(BaseStat):
    def __init__(self, messages_count: int, next: Optional["BaseStat"] = None):
        super().__init__(next)
        self.messages_count = messages_count
        self.ht_counts = {}

    def calc(self, log_entry: LogEntry):
        if log_entry.level not in ("Error", "Warning"):
            return

        self.ht_counts[log_entry.message] = self.ht_counts.get(log_entry.message, 0) + 1

        if self.next is not None:
            self.next.calc(log_entry)

    def get_statistic(self):
        messages = heapq.nlargest(
            self.messages_count,
            self.ht_counts.items(),
            key=lambda x: x[1])
        for message, count in messages:
            yield message, str(count)

        if self.next is not None:
            yield from self.next.get_statistic()