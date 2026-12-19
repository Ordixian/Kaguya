"""Unit tests for the detection engine and rules.

These construct Events directly (no host access needed) so they run anywhere
and prove each rule fires on the right input and stays quiet otherwise.

Run with:  python -m pytest -q   (or)  python tests/test_detection.py
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cybersentinel import config as config_mod
from cybersentinel.events import Event, Severity
from cybersentinel.detection import DetectionEngine
from cybersentinel.detection.rules import RuleContext, rule_ssh_bruteforce


def _engine():
    cfg = config_mod.load(None)
    # no cooldown so each test sees its alert
    return DetectionEngine(cfg, host="test", cooldown_sec=0)


def _ssh_fail(ip, user="root"):
    return Event(source="authlog", category="ssh.failed",
                 title="fail", severity=Severity.LOW,
                 data={"ip": ip, "user": user})


def test_ssh_bruteforce_fires_above_threshold():
    eng = _engine()
    batch = [_ssh_fail("10.0.0.9", f"u{i}") for i in range(6)]
    alerts = eng.evaluate(batch)
    rules = {a.rule for a in alerts}
    assert "ssh_bruteforce" in rules
    bf = next(a for a in alerts if a.rule == "ssh_bruteforce")
    assert bf.severity == Severity.HIGH
    assert bf.data["attempts"] >= 5


def test_ssh_bruteforce_quiet_below_threshold():
    eng = _engine()
    alerts = eng.evaluate([_ssh_fail("10.0.0.9") for _ in range(3)])
    assert not any(a.rule == "ssh_bruteforce" for a in alerts)


def test_suspicious_exec_path_fires():
    eng = _engine()
    ev = Event(source="process", category="process.new", title="p",
               data={"pid": 42, "name": "x", "exe": "/tmp/x",
                     "cmdline": "/tmp/x --evil", "user": "nobody"})
    alerts = eng.evaluate([ev])
    assert any(a.rule == "suspicious_exec_path" and a.severity == Severity.HIGH
               for a in alerts)


def test_new_listen_port_non_loopback_is_medium():
    eng = _engine()
    ev = Event(source="network", category="listen.new", title="l",
               data={"ip": "0.0.0.0", "port": 4444, "proto": "tcp",
                     "loopback": False})
    alerts = eng.evaluate([ev])
    a = next(a for a in alerts if a.rule == "new_listen_port")
    assert a.severity == Severity.MEDIUM


def test_connection_fanout_fires():
    eng = _engine()
    batch = [Event(source="network", category="conn.new", title="c",
                   data={"process": "scanner", "raddr": f"10.0.0.{i}:80",
                         "pid": 7}) for i in range(20)]
    alerts = eng.evaluate(batch)
    assert any(a.rule == "connection_fanout" for a in alerts)


def test_known_bad_port_fires():
    eng = _engine()
    ev = Event(source="network", category="conn.new", title="c",
               data={"process": "nc", "raddr": "1.2.3.4:4444"})
    alerts = eng.evaluate([ev])
    assert any(a.rule == "known_bad_port" for a in alerts)


def test_file_integrity_delete_is_high():
    eng = _engine()
    ev = Event(source="fim", category="file.deleted",
               title="Watched file deleted: /etc/passwd",
               data={"path": "/etc/passwd"})
    alerts = eng.evaluate([ev])
    a = next(a for a in alerts if a.rule == "file_integrity")
    assert a.severity == Severity.HIGH


def _fim(category, path):
    return Event(source="fim", category=category, title=f"{category}: {path}",
                 data={"path": path})


def test_cron_change_fires_for_cron_files():
    eng = _engine()
    for path in ("/etc/crontab", "/etc/cron.d/backup",
                 "/var/spool/cron/crontabs/alice", "/var/spool/cron/alice"):
        alerts = eng.evaluate([_fim("file.modified", path)])
        a = next(a for a in alerts if a.rule == "cron_change")
        assert a.severity == Severity.HIGH
        assert a.data["path"] == path
        # the generic file_integrity alert is not raised a second time
        assert not any(x.rule == "file_integrity" for x in alerts)


def test_cron_change_new_file_is_high_and_delete_is_medium():
    eng = _engine()
    new = eng.evaluate([_fim("file.new", "/etc/cron.d/evil")])
    assert next(a for a in new if a.rule == "cron_change").severity == Severity.HIGH
    gone = eng.evaluate([_fim("file.deleted", "/etc/cron.d/old")])
    assert next(a for a in gone if a.rule == "cron_change").severity == Severity.MEDIUM


def test_cron_change_ignores_other_files():
    eng = _engine()
    alerts = eng.evaluate([_fim("file.modified", "/etc/passwd"),
                           _fim("file.modified", "/etc/crontab.bak"),
                           _fim("file.modified", "/etc/cron.daily/logrotate")])
    assert not any(a.rule == "cron_change" for a in alerts)
    # non-cron files still go through file_integrity
    assert any(a.rule == "file_integrity" for a in alerts)


def test_cron_change_can_be_disabled():
    import copy
    cfg = config_mod.Config(copy.deepcopy(config_mod.load(None)._d))
    cfg._d["detection"]["cron_change"]["enabled"] = False
    eng = DetectionEngine(cfg, host="test", cooldown_sec=0)
    alerts = eng.evaluate([_fim("file.modified", "/etc/crontab")])
    assert not any(a.rule == "cron_change" for a in alerts)
    assert any(a.rule == "file_integrity" for a in alerts)


def test_cron_change_has_explanation():
    from cybersentinel import explain
    eng = _engine()
    a = eng.evaluate([_fim("file.modified", "/etc/cron.d/backup")])[0]
    assert a.rule == "cron_change"
    d = explain._cron_change({"title": a.title, "rule": a.rule}, a.data)
    assert "/etc/cron.d/backup" in d["what"] and d["fix"]

def test_cooldown_suppresses_duplicates():
    cfg = config_mod.load(None)
    eng = DetectionEngine(cfg, host="test", cooldown_sec=120)
    batch = [_ssh_fail("10.0.0.9", f"u{i}") for i in range(6)]
    first = eng.evaluate(batch)
    second = eng.evaluate(batch)       # same signature within cooldown
    assert any(a.rule == "ssh_bruteforce" for a in first)
    assert not any(a.rule == "ssh_bruteforce" for a in second)


def test_rule_context_window():
    cfg = config_mod.load(None)
    old = _ssh_fail("1.1.1.1"); old.ts = time.time() - 10_000
    new = _ssh_fail("1.1.1.1")
    ctx = RuleContext(cfg, [old, new], "test")
    assert len(ctx.within("ssh.failed", 300)) == 1


def _run_all():
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for fn in fns:
        fn()
        passed += 1
        print(f"  ok  {fn.__name__}")
    print(f"\n{passed}/{len(fns)} tests passed")


if __name__ == "__main__":
    _run_all()
