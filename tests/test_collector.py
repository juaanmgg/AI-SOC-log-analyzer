"""Collection of suspicious lines and extraction of the source IP."""

from unittest.mock import MagicMock

import pytest

from hawksift import cli
from hawksift.services.candidates import CandidateSelector
from hawksift.services.collector import collect_suspicious_logs, extract_source_ip
from hawksift.services.heuristic import HeuristicFallbackAnalyzer

AUTH_LOG = [
    "Dec  2 10:12:32 web01 sshd[1234]: Failed password for root from 203.0.113.45 port 54321 ssh2",
    "Dec  2 10:15:02 web01 sshd[1240]: Invalid user test from 198.51.100.22 port 49111",
    "Dec  2 10:16:00 web01 sshd[1250]: pam_unix(sshd:auth): authentication failure; "
    "logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.77  user=root",
    "Dec  2 10:17:00 web01 sshd[1260]: Accepted publickey for deploy from 203.0.113.1 port 5000 ssh2",
]

APACHE_COMBINED = [
    '203.0.113.7 - - [02/Dec/2026:10:00:00 +0000] "GET /wp-login.php HTTP/1.1" 404 196 "-" '
    '"Mozilla/5.0 (X11; Linux x86_64)"',
    '198.51.100.30 - - [02/Dec/2026:10:00:01 +0000] "GET /admin HTTP/1.1" 403 199 "-" "curl/8.4.0"',
    '203.0.113.8 - - [02/Dec/2026:10:00:02 +0000] "GET / HTTP/1.1" 200 5120 "-" "Mozilla/5.0"',
    '2001:db8::7 - - [02/Dec/2026:10:00:03 +0000] "GET /.env HTTP/1.1" 404 196 "-" "zgrab/0.x"',
]

SSH_IPV6 = [
    "Dec  2 10:20:00 web01 sshd[1300]: Failed password for root from 2001:db8:abcd::42 "
    "port 50022 ssh2",
    "Dec  2 10:20:05 web01 sshd[1301]: Invalid user oracle from 2001:DB8:ABCD:0:0:0:0:42 "
    "port 50023",
]


def test_collects_auth_log_lines_by_source_ip() -> None:
    result = collect_suspicious_logs(AUTH_LOG)

    # The PAM line ("authentication failure") does not match the keywords: sshd already
    # logs "Failed password" for the same attempt and it is not counted twice.
    assert result == {
        "203.0.113.45": [AUTH_LOG[0]],
        "198.51.100.22": [AUTH_LOG[1]],
    }


def test_collects_apache_403_and_404_including_ipv6_clients() -> None:
    result = collect_suspicious_logs(APACHE_COMBINED)

    assert result == {
        "203.0.113.7": [APACHE_COMBINED[0]],
        "198.51.100.30": [APACHE_COMBINED[1]],
        "2001:db8::7": [APACHE_COMBINED[3]],
    }


def test_collects_ssh_from_ipv6_with_normalized_key() -> None:
    assert collect_suspicious_logs(SSH_IPV6) == {"2001:db8:abcd::42": SSH_IPV6}


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        # PAM key=value format
        (AUTH_LOG[2], "192.0.2.77"),
        # ::ffff: prefix of a mapped IPv4
        ("sshd: Failed password for root from ::ffff:203.0.113.99 port 1 ssh2", "203.0.113.99"),
        # Brackets, with and without a port
        ("Failed password for root from [2001:db8::9] port 22", "2001:db8::9"),
        ("Failed login from [2001:db8::9]:2222", "2001:db8::9"),
        # Trailing punctuation
        ("Unauthorized access from 198.51.100.4.", "198.51.100.4"),
        ("ERROR: denied from 2001:db8::1, retrying", "2001:db8::1"),
        # nginx error log: the IP comes after "client:" with a trailing comma
        (
            '2026/12/02 10:00:00 [error] 12#12: *1 open() "/x" failed (2: No such file), '
            'client: 203.0.113.11, server: _, request: "GET /x HTTP/1.1"',
            "203.0.113.11",
        ),
        # Apache 2.4 error log: [client IP:port]
        ("[core:error] [pid 1] [client 203.0.113.12:51234] AH00126: Invalid URI", "203.0.113.12"),
        # A user name controlled by the attacker does not impersonate the real IP
        (
            "sshd: Failed password for invalid user x from 10.0.0.1 from 203.0.113.5 port 22 ssh2",
            "203.0.113.5",
        ),
        (
            "sshd: Connection closed by invalid user 10.0.0.1 203.0.113.66 port 4444 [preauth]",
            "203.0.113.66",
        ),
        # In an access log the first field wins even if the User-Agent contains "from IP"
        (
            '203.0.113.70 - - [02/Dec/2026:10:00:00 +0000] "GET /x HTTP/1.1" 404 1 "-" '
            '"bot from 10.0.0.1"',
            "203.0.113.70",
        ),
        ("Failed password for root from 999.1.1.1 port 22", None),
        ("Failed password for root", None),
        ("", None),
    ],
)
def test_extract_source_ip(line: str, expected: str | None) -> None:
    assert extract_source_ip(line) == expected


def test_keyword_match_is_case_insensitive_and_word_bounded() -> None:
    lines = [
        "FAILED password for root from 203.0.113.20 port 1",
        "GET /image-4040.png from 203.0.113.21 port 2",  # 4040 is not 404
        "status=200 from 203.0.113.22 port 3",
    ]

    assert list(collect_suspicious_logs(lines)) == ["203.0.113.20"]


def test_200_response_with_404_byte_body_is_not_collected() -> None:
    ok_404_bytes = (
        '203.0.113.80 - - [02/Dec/2026:10:00:00 +0000] "GET /robots.txt HTTP/1.1" 200 404 '
        '"-" "Mozilla/5.0"'
    )
    ok_403_bytes = (
        '203.0.113.81 - - [02/Dec/2026:10:00:01 +0000] "GET /a HTTP/1.1" 200 403 "-" "curl/8.4.0"'
    )

    assert collect_suspicious_logs([ok_404_bytes, ok_403_bytes]) == {}


@pytest.mark.parametrize(
    "line",
    [
        '203.0.113.82 - - [02/Dec/2026:10:00:00 +0000] "GET /x HTTP/1.1" 404 0 "-" "-"',
        '203.0.113.82 - - [02/Dec/2026:10:00:00 +0000] "GET /x HTTP/2.0" 403 - "-" "-"',
        "proxy: upstream returned 404 Not Found for client 203.0.113.82",
        "proxy: 403 FORBIDDEN for client 203.0.113.82",
    ],
)
def test_403_404_status_and_text_are_collected(line: str) -> None:
    assert collect_suspicious_logs([line]) == {"203.0.113.82": [line]}


def test_heuristic_web_signature_fires_on_combined_access_logs() -> None:
    grouped = collect_suspicious_logs(APACHE_COMBINED)

    report = HeuristicFallbackAnalyzer().analyze(grouped)

    assert {str(threat.ip): threat.tipo for threat in report.amenazas} == {
        "203.0.113.7": "Web Scanner / Probing",
        "198.51.100.30": "Web Scanner / Probing",
        "2001:db8::7": "Web Scanner / Probing",
    }


def test_cli_cycle_uses_collector_for_ipv6_ssh() -> None:
    database = MagicMock()
    database.ip_bloqueada_activa.return_value = False
    selector = CandidateSelector(database, threshold=2, cooldown_seconds=60)
    analyzer = MagicMock()

    cli.run_analysis_cycle(SSH_IPV6, selector, analyzer)

    analyzer.process.assert_called_once_with({"2001:db8:abcd::42": SSH_IPV6})
