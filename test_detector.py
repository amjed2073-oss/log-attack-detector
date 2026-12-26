from detector import detect


def log(status, minute, ip="10.0.0.5"):
    return f"2026-01-01T10:{minute:02d}:00 {status} sara {ip}"


def test_brute_force_detected():
    assert detect([log("FAIL", i) for i in range(5)]) == [("BRUTE_FORCE", "10.0.0.5", "sara")]


def test_below_limit():
    assert detect([log("FAIL", i) for i in range(4)]) == []


def test_slow_attempts_ignored():
    assert detect([log("FAIL", i * 10) for i in range(5)]) == []


def test_success_after_failures():
    lines = [log("FAIL", i) for i in range(5)] + [log("OK", 5)]
    assert detect(lines)[-1][0] == "POSSIBLE_BREACH"


def test_bad_lines_skipped():
    assert detect(["", "garbage", "x FAIL sara 1.1.1.1"]) == []
