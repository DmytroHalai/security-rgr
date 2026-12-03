import itertools
from collections import Counter

import pytest

from tls_sim.alltoall.exchange import AllToAllExchange, personal_message
from tls_sim.alltoall.schedules import SCHEDULES, NaiveSchedule, PairwiseXorSchedule
from tls_sim.network.fabric import SecureFatTree

HOSTS = [f"h{i}" for i in range(16)]


@pytest.mark.parametrize("schedule", SCHEDULES.values(), ids=SCHEDULES.keys())
def test_schedule_covers_every_pair_once(schedule):
    scheduled = Counter(frozenset(pair) for round_ in schedule.rounds(HOSTS) for pair in round_)
    assert scheduled == Counter(map(frozenset, itertools.combinations(HOSTS, 2)))


def test_naive_schedule_is_a_single_round():
    assert len(NaiveSchedule().rounds(HOSTS)) == 1


def test_xor_round_uses_every_host_exactly_once():
    rounds = PairwiseXorSchedule().rounds(HOSTS)
    assert len(rounds) == len(HOSTS) - 1
    for round_ in rounds:
        assert sorted(host for pair in round_ for host in pair) == sorted(HOSTS)


def test_xor_schedule_requires_power_of_two():
    with pytest.raises(ValueError):
        PairwiseXorSchedule().rounds(HOSTS[:6])


def test_personal_message_has_requested_size_and_header():
    message = personal_message("h1", "h2", 64)
    assert len(message) == 64 and message.startswith(b"h1->h2:")


@pytest.mark.parametrize("schedule", SCHEDULES.values(), ids=SCHEDULES.keys())
def test_every_host_receives_its_personal_message(schedule):
    report = AllToAllExchange(SecureFatTree(4), schedule, message_size=64).run()

    assert report.messages == report.delivered == 16 * 15
    assert report.correct
    assert report.duration > 0 and report.traffic.frames > 0


def test_xor_schedule_keeps_queues_shorter_than_naive():
    naive, xor = (AllToAllExchange(SecureFatTree(4), schedule, message_size=64).run() for schedule in SCHEDULES.values())
    assert xor.traffic.max_queue < naive.traffic.max_queue
