import itertools
from abc import ABC, abstractmethod

Pair = tuple[str, str]


class Schedule(ABC):
    """Splits all host pairs into rounds; pairs within a round run concurrently."""

    name: str

    @abstractmethod
    def rounds(self, hosts: list[str]) -> list[list[Pair]]: ...


class NaiveSchedule(Schedule):
    name = "naive"

    def rounds(self, hosts: list[str]) -> list[list[Pair]]:
        return [list(itertools.combinations(hosts, 2))]


class PairwiseXorSchedule(Schedule):
    """Round r pairs host i with host i XOR r: neighbours under one edge first, then pod, then core."""

    name = "pairwise-xor"

    def rounds(self, hosts: list[str]) -> list[list[Pair]]:
        count = len(hosts)
        if count & (count - 1):
            raise ValueError("pairwise exchange needs a power-of-two number of hosts")
        return [
            [(hosts[i], hosts[i ^ r]) for i in range(count) if i < i ^ r]
            for r in range(1, count)
        ]


SCHEDULES: dict[str, Schedule] = {schedule.name: schedule for schedule in (NaiveSchedule(), PairwiseXorSchedule())}
