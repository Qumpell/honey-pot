"""Each rule replays the attack it is for, and the cases that must stay quiet."""
import json
import logging
from types import SimpleNamespace

import pytest

from app import config, detection
from app.command_classifier import split_chain
from app.session import Peer
from app.utils import UNKNOWN
from tests.helpers import connect_ssh, logged_commands

IP = "192.0.2.1"
OTHER_IP = "192.0.2.2"
BRUTE = detection.BRUTE_FORCE_RATE
SPRAY = detection.PASSWORD_SPRAYING
SWEEP = detection.USERNAME_SWEEP
DISTRIBUTED = detection.DISTRIBUTED_ATTEMPTS
SEQUENCE = detection.REPEATED_COMMAND_SEQUENCE
THREE_COMMANDS = ["cd /tmp", "uname -a", "cat /proc/cpuinfo"]


@pytest.fixture
def clock(monkeypatch):
    """Replace the clock that the detector reads; tests move clock.now by hand."""
    fake = SimpleNamespace(now=1_000.0)
    fake.monotonic = lambda: fake.now
    monkeypatch.setattr(detection, "time", fake)
    return fake


def detector(**settings):
    defaults = dict(brute_attempts=5, brute_window=60, spray_users=5, sweep_users=4, distributed_ips=5,
                    window=600, sequence_commands=3, sequence_ips=2, sequence_window=3600, max_tracked_ips=1000)
    return detection.Detector(**{**defaults, **settings})


def rules(found):
    return [match["rule"] for match in found]


def ip(number):
    return f"198.51.{number // 256}.{number % 256}"


def session(detect, address, lines):
    """The rules matched by each line of one connection."""
    sequence = detection.CommandSequence()
    return [rules(detect.command(address, sequence, line)) for line in lines]


# Brute force

def test_the_fifth_password_within_a_minute_is_brute_force(clock):
    detect = detector()

    matched = []
    for i in range(6):
        matched.append(BRUTE in rules(detect.password_attempt(IP, "root", f"guess{i}")))
        clock.now += 15

    # The sixth arrives 75 seconds after the first, but 60 after the second.
    assert matched == [False, False, False, False, True, True]


def test_passwords_spread_over_more_than_the_window_are_not_brute_force(clock):
    detect = detector()

    for i in range(20):
        assert BRUTE not in rules(detect.password_attempt(IP, "root", f"guess{i}"))
        clock.now += 16


# Password spraying

def test_one_password_on_five_usernames_is_spraying(clock):
    detect = detector()

    matched = [SPRAY in rules(detect.password_attempt(IP, f"user{i}", "Summer2026")) for i in range(5)]

    assert matched == [False, False, False, False, True]
    assert SPRAY not in rules(detect.password_attempt(IP, "user9", "another"))
    assert SPRAY not in rules(detect.password_attempt(OTHER_IP, "user9", "Summer2026"))


def test_one_password_on_one_username_is_not_spraying(clock):
    detect = detector()

    for _ in range(20):
        assert SPRAY not in rules(detect.password_attempt(IP, "root", "Summer2026"))


def test_usernames_further_apart_than_the_window_do_not_add_up(clock):
    detect = detector()

    for i in range(20):
        found = rules(detect.password_attempt(IP, f"user{i}", "Summer2026"))
        assert SPRAY not in found and SWEEP not in found
        clock.now += 301


# Username sweep

def test_the_fourth_username_is_a_sweep(clock):
    detect = detector()

    matched = [SWEEP in rules(detect.password_attempt(IP, name, name))
               for name in ("root", "root", "admin", "admin", "pi", "oracle")]

    assert matched == [False, False, False, False, False, True]


def test_public_keys_count_only_towards_the_sweep(clock):
    detect = detector(brute_attempts=1, distributed_ips=1, spray_users=1)

    found = [rules(detect.key_attempt(IP, name)) for name in ("root", "admin", "pi", "oracle")]

    assert found == [[], [], [], [SWEEP]]


def test_trying_every_password_for_one_user_after_another_keeps_both_rules(clock):
    """20 passwords for each of 10 users, one attempt every 2 seconds."""
    detect = detector()
    first: dict[str, int] = {}

    attempt = 0
    for user in range(10):
        for password in range(20):
            attempt += 1
            clock.now += 2
            for rule in rules(detect.password_attempt(IP, f"user{user}", f"password{password}")):
                first.setdefault(rule, attempt)

    assert (first[SWEEP], first[SPRAY]) == (61, 81)


# Distributed attempts

def test_one_username_from_five_addresses_is_distributed(clock):
    detect = detector()

    matched = [DISTRIBUTED in rules(detect.password_attempt(ip(i), "root", f"guess{i}")) for i in range(5)]

    assert matched == [False, False, False, False, True]
    assert DISTRIBUTED not in rules(detect.password_attempt(ip(9), "admin", "guess"))


def test_one_address_does_not_make_an_attack_distributed(clock):
    detect = detector()

    for i in range(4):
        detect.password_attempt(ip(i), "root", "guess")
    for _ in range(10):
        assert DISTRIBUTED not in rules(detect.password_attempt(ip(0), "root", "guess"))


def test_addresses_further_apart_than_the_window_do_not_add_up(clock):
    detect = detector()

    for i in range(20):
        assert DISTRIBUTED not in rules(detect.password_attempt(ip(i), "root", "guess"))
        clock.now += 151


# Repeated command sequences

def test_the_same_three_commands_from_a_second_address_are_a_repeat(clock):
    detect = detector()

    assert session(detect, IP, THREE_COMMANDS) == [[], [], []]
    assert session(detect, OTHER_IP, THREE_COMMANDS) == [[], [], [SEQUENCE]]


def test_two_commands_or_one_address_are_not_a_repeat(clock):
    detect = detector()

    session(detect, IP, THREE_COMMANDS[:2])
    assert session(detect, OTHER_IP, THREE_COMMANDS[:2]) == [[], []]
    session(detect, ip(1), THREE_COMMANDS)
    assert session(detect, ip(1), THREE_COMMANDS) == [[], [], []]


@pytest.mark.parametrize("first, second", [
    (THREE_COMMANDS, ["cd /tmp; uname -a; cat /proc/cpuinfo"]),
    (["cd /tmp && uname -a || cat /proc/cpuinfo"], THREE_COMMANDS),
], ids=["typed then chained", "chained then typed"])
def test_a_chain_on_one_line_matches_the_commands_typed_one_by_one(clock, first, second):
    detect = detector()

    session(detect, IP, first)

    assert session(detect, OTHER_IP, second)[-1] == [SEQUENCE]


@pytest.mark.parametrize("other", [
    ["uname -a", "cd /tmp", "cat /proc/cpuinfo"],
    ["cd /tmp", "uname -a", "cat /proc/cpuinfo > x"],
    ["cd /var", "uname -a", "cat /proc/cpuinfo"],
], ids=["order", "redirect", "argument"])
def test_different_sessions_do_not_match(clock, other):
    detect = detector()

    session(detect, IP, THREE_COMMANDS)

    assert session(detect, OTHER_IP, other) == [[], [], []]


def test_ending_the_session_is_not_one_of_its_commands(clock):
    detect = detector()

    session(detect, IP, ["id", "pwd", "exit"])

    assert session(detect, OTHER_IP, ["id", "pwd", "logout"]) == [[], [], []]


def test_only_the_opening_of_a_session_is_compared(clock):
    detect = detector()
    lines = [f"echo {i}" for i in range(12)]

    session(detect, IP, lines)

    assert session(detect, OTHER_IP, lines) == [[]] * 2 + [[SEQUENCE]] * 8 + [[]] * 2
    assert len(detect._sequences) == 8


def test_a_threshold_above_the_usual_opening_length_still_works(clock):
    detect = detector(sequence_commands=12)
    lines = [f"echo {i}" for i in range(12)]

    session(detect, IP, lines)

    assert session(detect, OTHER_IP, lines)[-1] == [SEQUENCE]


def test_one_address_cannot_push_out_the_sequences_of_others(clock):
    detect = detector()
    session(detect, IP, THREE_COMMANDS)

    for i in range(500):
        session(detect, ip(7), [f"echo {i}", "id", "pwd"])

    assert len(detect._sequences) == 1 + detection.SEQUENCES_PER_IP
    assert session(detect, OTHER_IP, THREE_COMMANDS)[-1] == [SEQUENCE]


def test_a_sequence_is_forgotten_after_its_window(clock):
    detect = detector()
    session(detect, IP, THREE_COMMANDS)

    clock.now += 3601

    assert session(detect, OTHER_IP, THREE_COMMANDS) == [[], [], []]


@pytest.mark.parametrize("line, commands", [
    ("a; b;c", ["a", "b", "c"]),
    ("a && b || c & d", ["a", "b", "c", "d"]),
    ("cat /etc/passwd | grep root", ["cat /etc/passwd | grep root"]),
    ("echo 'a;b' >x", ["echo 'a;b' > x"]),
    ("wget http://host/a 2>&1", ["wget http://host/a 2 >& 1"]),
    ("id # who; am i", ["id"]),
    (" ;; ", []),
])
def test_a_line_is_split_into_the_commands_of_its_chain(line, commands):
    assert split_chain(line) == commands


# Settings other than the defaults

@pytest.mark.parametrize("threshold", [8, 30])
def test_a_raised_threshold_is_still_reached(clock, threshold):
    """Above the number of values that is otherwise kept, too."""
    detect = detector(brute_attempts=threshold, spray_users=threshold, sweep_users=threshold,
                      distributed_ips=threshold)

    first: dict[str, int] = {}
    for i in range(1, threshold + 1):
        for rule in rules(detect.password_attempt(IP, f"user{i}", "same")):
            first.setdefault(rule, i)
        for rule in rules(detect.password_attempt(ip(i), "root", "guess")):
            first.setdefault(rule, i)

    assert first == dict.fromkeys([BRUTE, SPRAY, SWEEP, DISTRIBUTED], threshold)


@pytest.mark.parametrize("name", [
    "HP_DETECT_BRUTE_ATTEMPTS", "HP_DETECT_BRUTE_WINDOW", "HP_DETECT_SPRAY_USERS", "HP_DETECT_SWEEP_USERS",
    "HP_DETECT_DISTRIBUTED_IPS", "HP_DETECT_WINDOW", "HP_DETECT_SEQUENCE_COMMANDS", "HP_DETECT_SEQUENCE_IPS",
    "HP_DETECT_SEQUENCE_WINDOW",
])
def test_each_setting_is_read_and_must_be_positive(monkeypatch, name):
    import runpy

    monkeypatch.setenv(name, "17")
    assert runpy.run_path(config.__file__)[name.removeprefix("HP_")] == 17

    monkeypatch.setenv(name, "0")
    with pytest.raises(ValueError, match=name):
        runpy.run_path(config.__file__)


def test_the_detector_takes_its_settings_from_the_configuration(monkeypatch):
    monkeypatch.setattr(config, "DETECT_SWEEP_USERS", 2)
    detect = detection.Detector.from_config()

    detect.password_attempt(IP, "root", "a")

    assert SWEEP in rules(detect.password_attempt(IP, "admin", "b"))


@pytest.mark.parametrize("brute_max, warned", [(4, True), (5, False)])
def test_a_brute_force_threshold_that_logins_end_before_is_warned_about(monkeypatch, caplog, brute_max, warned):
    monkeypatch.setattr(config, "BRUTE_MAX", brute_max)

    with caplog.at_level(logging.WARNING):
        detection.Detector.from_config()

    assert ("HP_DETECT_BRUTE_ATTEMPTS" in caplog.text) is warned


# Memory

def test_usernames_are_counted_per_ip(clock):
    detect = detector()

    for username in ("root", "root", "admin", ""):
        detect.password_attempt(IP, username, "guess")

    assert detect.user_count(IP) == 2
    assert detect.user_count(OTHER_IP) == 0


def test_stored_usernames_are_capped_per_ip(clock):
    detect = detector()

    for i in range(1000):
        detect.password_attempt(IP, f"user{i}", "guess")

    assert detect.user_count(IP) == 20


def test_usernames_older_than_the_window_are_forgotten_for_that_ip_only(clock):
    detect = detector()
    detect.password_attempt(IP, "root", "guess")
    clock.now += 400
    detect.password_attempt(OTHER_IP, "admin", "guess")

    clock.now += 201

    assert (detect.user_count(IP), detect.user_count(OTHER_IP)) == (0, 1)


@pytest.mark.parametrize("others, caught", [(99, True), (100, False)])
def test_spraying_is_followed_over_a_hundred_passwords(clock, others, caught):
    """The documented limit: with more other passwords between two uses of one, it is missed."""
    detect = detector()

    found = []
    for user in range(5):
        found = rules(detect.password_attempt(IP, f"user{user}", "Summer2026"))
        for i in range(others):
            detect.password_attempt(IP, f"user{user}", f"other{i}")

    assert (SPRAY in found) is caught


def test_every_table_stays_bounded_during_a_flood(clock):
    detect = detector(max_tracked_ips=3)

    for i in range(1000):
        detect.password_attempt(ip(i), f"user{i}", f"password{i}")
        session(detect, ip(i), [f"echo {i}", "id", "pwd"])

    assert len(detect._activity) == 3
    assert len(detect._targets) == 3
    assert len(detect._sequences) == 3
    assert len(detect._sprays) == 3 * detection.PASSWORDS_PER_TRACKED_IP
    assert len(detect._sprays._owned) == len(detect._sprays)


def test_state_is_dropped_once_its_window_has_passed(clock):
    detect = detector()
    for i in range(10):
        detect.password_attempt(ip(i), f"user{i}", "guess")

    clock.now += 601
    detect.password_attempt(IP, "root", "guess")

    assert (len(detect._activity), len(detect._targets), len(detect._sprays)) == (1, 1, 1)


# What is stored

def peer(number, port=4000):
    return Peer(ip(number), port, 2222)


async def stored(database):
    rows = reversed(await database.query_recent_logs(1000))
    return [(row["event_type"], row["classification"], json.loads(row["details"])) for row in rows]


def stored_rules(details):
    return rules(details.get("detections", []))


async def test_attempts_from_many_addresses_count_over_both_protocols(ssh_service, telnet_service, database):
    for i in range(5):
        service = ssh_service if i % 2 else telnet_service
        await service.open(peer(i)).password_attempt("root", f"guess{i}")

    rows = await stored(database)
    assert [stored_rules(details) for event, _, details in rows if event == "auth_attempt"] == [
        [], [], [], [], [DISTRIBUTED]]
    assert rows[-1][2]["detections"] == [{"rule": DISTRIBUTED, "ips": 5}]


async def test_a_grant_row_carries_no_detections(ssh_service, database, monkeypatch):
    monkeypatch.setattr("app.auth_manager.BRUTE_MIN", 5)
    monkeypatch.setattr("app.auth_manager.BRUTE_MAX", 5)
    client = ssh_service.open(peer(1))

    for i in range(5):
        await client.password_attempt("root", f"guess{i}")

    attempt, grant = (await stored(database))[-2:]
    assert (attempt[0], stored_rules(attempt[2])) == ("auth_attempt", [BRUTE])
    assert (grant[0], stored_rules(grant[2])) == ("auth_granted", [])


async def test_a_sweep_is_the_classification_unless_the_login_is_an_exploit(ssh_service, database):
    client = ssh_service.open(peer(1))

    for name in ("root", "admin", "pi", "oracle", "' or 1=1 --"):
        await client.password_attempt(name, "guess")

    rows = [row for row in await stored(database) if row[0] == "auth_attempt"]
    assert [classification for _, classification, _ in rows[3:]] == ["username_sweep", "exploit_attempt"]
    # The classification shows one thing. The detections keep the sweep in both.
    assert all(SWEEP in stored_rules(details) for _, _, details in rows[3:])


async def test_public_key_usernames_are_swept_too(ssh_service, database):
    client = ssh_service.open(peer(1))

    for name in ("root", "admin", "pi", "oracle"):
        await client.public_key_attempt(name, "SHA256:fingerprint")

    attempts = [row for row in await stored(database) if row[0] == "auth_attempt_pubkey"]
    _, classification, details = attempts[-1]
    assert (classification, stored_rules(details)) == ("username_sweep", [SWEEP])


async def test_an_unknown_address_is_not_tracked(ssh_service, database):
    client = ssh_service.open(Peer(UNKNOWN, 0, 2222))

    for i in range(10):
        await client.password_attempt(f"user{i}", "guess")

    rows = await stored(database)
    assert len(rows) > 10
    assert not any(stored_rules(details) for _, _, details in rows)


async def test_an_exec_command_repeats_what_was_typed_elsewhere(
        start_server, telnet_service, database):
    port = await start_server()
    typed = telnet_service.open(peer(1))
    await typed.password_attempt("root", "toor")
    shell = typed.open_shell("root")
    assert shell
    for line in ("cd /tmp", "uname -a", "whoami"):
        await typed.run_command(shell, line)

    async with connect_ssh(port) as conn:
        await conn.run("cd /tmp; uname -a; whoami")
    await logged_commands(database)

    event, _, details = (await stored(database))[-1]
    assert event == "command"
    # Beside what the classifier stores, not instead of it.
    assert set(details) == {"severity", "tags", "detections"}
    assert details["detections"] == [{"rule": SEQUENCE, "ips": 2, "commands": 3}]
