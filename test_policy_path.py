"""Where the policy is read from (ESCROW_POLICY_PATH), and what makes a policy file refuse
to load.  A proxy that starts with rules its operator did not choose is the failure here, so
every mistake must stop it; none may fall back to the shipped file."""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from proxy import config, settings
from proxy.config import PolicyError, classify_tool_call, load_policy

ROOT = Path(__file__).parent
SHIPPED = config.POLICY_PATH

# Different from the shipped file in ways a test can see: "fetch" is a read verb here, and
# "frobnicate" is on always_allow.
OWN = """
rules:
  auto_approve_verbs: [get, fetch]
  mutations:
    - words: [delete]
      risk_level: CRITICAL
      category: DATABASE
      override_read: true
always_allow: [frobnicate]
argument_rules:
  - name: no-prod
    action: hold
    risk_level: HIGH
    when:
      environment: {in: [prod]}
"""


@pytest.fixture(autouse=True)
def back_to_shipped(monkeypatch):
    yield
    monkeypatch.delenv("ESCROW_POLICY_PATH", raising=False)
    config.POLICY_PATH = SHIPPED
    load_policy()


def _own(tmp_path, monkeypatch, text=OWN, name="own-policy.yaml"):
    path = tmp_path / name
    path.write_text(textwrap.dedent(text))
    monkeypatch.setenv("ESCROW_POLICY_PATH", str(path))
    return path


def test_shipped_file_is_used_when_the_setting_is_absent_or_blank(monkeypatch):
    for value in (None, "", "   "):
        if value is None:
            monkeypatch.delenv("ESCROW_POLICY_PATH", raising=False)
        else:
            monkeypatch.setenv("ESCROW_POLICY_PATH", value)
        load_policy()
        assert config.policy_path() == SHIPPED
        assert config.policy_source()["path"] == str(SHIPPED.resolve())
        assert classify_tool_call("frobnicate")["action"] == "HOLD"


def test_own_policy_file_replaces_the_shipped_one(tmp_path, monkeypatch):
    path = _own(tmp_path, monkeypatch)
    load_policy()
    assert config.policy_source()["path"] == str(path.resolve())
    assert len(config.policy_source()["sha256"]) == 64
    assert classify_tool_call("frobnicate")["action"] == "AUTO_APPROVE"
    assert classify_tool_call("fetch_page")["action"] == "AUTO_APPROVE"
    assert classify_tool_call("get_user", {"environment": "prod"})["rule"] == "no-prod"
    # It replaces, it does not add: shipped rules that the file leaves out are gone.
    assert classify_tool_call("git_status")["action"] == "HOLD"
    assert classify_tool_call("get_file", {"path": ".env"})["action"] == "AUTO_APPROVE"


def test_own_policy_path_may_start_with_the_home_directory(tmp_path, monkeypatch):
    _own(tmp_path, monkeypatch)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("ESCROW_POLICY_PATH", "~/own-policy.yaml")
    load_policy()
    assert classify_tool_call("frobnicate")["action"] == "AUTO_APPROVE"


BROKEN = [
    ("rules: [unclosed", "not valid YAML"),
    ("", "empty"),
    ("# only a comment\n", "empty"),
    ("- just\n- a list\n", "not a mapping"),
    ("always_hlod: [deploy]\n", "unknown section"),
    ("rules: {}\nargument_rule: []\n", "unknown section"),
    ("always_hold: deploy\n", "always_hold must be a list"),
    ("always_allow: {web_search: true}\n", "always_allow must be a list"),
    ("rules: [get]\n", "rules must be a mapping"),
    ("rules: {mutations: {words: [delete]}}\n", "mutations must be a list"),
    ("default_action: allow\n", "default_action must be 'hold'"),
    ("rules: {}\nargument_rules:\n  - {action: hold, when: {q: {regx: x}}}\n", "unknown operator"),
    # The second block would silently replace the first.
    ("always_hold: [deploy]\nalways_allow: [a]\nalways_hold: [other]\n", "appears twice"),
    (
        "argument_rules:\n  - {name: a, action: hold, when: {q: {regex: x}}}\n"
        "argument_rules:\n  - {name: b, action: hold, when: {r: {regex: x}}}\n",
        "appears twice",
    ),
    ("argument_rules:\n  - {name: a, action: hold, when: {q: {regex: x}, q: {regex: y}}}\n", "appears twice"),
]


@pytest.mark.parametrize(("text", "message"), BROKEN)
def test_broken_policy_file_refuses_to_load(tmp_path, monkeypatch, text, message):
    path = _own(tmp_path, monkeypatch, text)
    with pytest.raises(PolicyError, match=message) as err:
        load_policy()
    assert str(path) in str(err.value)  # the message says which file


def test_missing_unreadable_or_wrong_kind_of_file_refuses_to_load(tmp_path, monkeypatch):
    monkeypatch.setenv("ESCROW_POLICY_PATH", str(tmp_path / "nowhere.yaml"))
    with pytest.raises(PolicyError, match="cannot be read"):
        load_policy()
    monkeypatch.setenv("ESCROW_POLICY_PATH", str(tmp_path))  # a directory
    with pytest.raises(PolicyError, match="cannot be read"):
        load_policy()
    binary = tmp_path / "binary.yaml"
    binary.write_bytes(b"\xff\xfe\x00rules")
    monkeypatch.setenv("ESCROW_POLICY_PATH", str(binary))
    with pytest.raises(PolicyError, match="not UTF-8"):
        load_policy()


def test_a_failed_load_never_falls_back_to_the_shipped_file(tmp_path, monkeypatch):
    """With the operator's file loaded, breaking it must not bring the shipped rules back."""
    path = _own(tmp_path, monkeypatch)
    load_policy()
    path.write_text("always_hlod: [x]\n")
    with pytest.raises(PolicyError):
        load_policy()
    # Still the operator's earlier rules, not the shipped ones (which allow git_status).
    assert config.policy_source()["path"] == str(path.resolve())
    assert classify_tool_call("git_status")["action"] == "HOLD"
    assert classify_tool_call("frobnicate")["action"] == "AUTO_APPROVE"
    path.unlink()
    with pytest.raises(PolicyError):
        load_policy()
    assert classify_tool_call("git_status")["action"] == "HOLD"


def test_startup_check_refuses_a_missing_or_broken_policy_file(tmp_path, monkeypatch):
    monkeypatch.setenv("ESCROW_POLICY_PATH", str(tmp_path / "nowhere.yaml"))
    with pytest.raises(settings.ConfigError, match="Refusing to start: policy file .*nowhere.yaml"):
        settings.validate_startup()
    _own(tmp_path, monkeypatch, "always_hlod: [deploy]\n")
    with pytest.raises(settings.ConfigError, match="Refusing to start: .*unknown section"):
        settings.validate_startup()
    _own(tmp_path, monkeypatch)
    settings.validate_startup()  # a good file passes (dev mode in tests)


def _start(policy_path: str) -> subprocess.CompletedProcess:
    """Import the app in a fresh process, as uvicorn does, with production settings."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ESCROW_", "MCP_"))}
    env.update(
        ESCROW_MODE="production",
        ESCROW_KEYS="bot:agent:k-agent|ops:admin:k-admin",
        MCP_UPSTREAM_URL="http://127.0.0.1:9/mcp",
        ESCROW_POLICY_PATH=policy_path,
    )
    code = "import proxy.main; from proxy import config; print('LOADED', config.policy_source()['path'])"
    return subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)


def test_a_new_process_does_not_come_up_with_a_missing_or_broken_policy_file(tmp_path):
    missing = _start(str(tmp_path / "nowhere.yaml"))
    assert missing.returncode != 0
    assert "LOADED" not in missing.stdout
    assert "nowhere.yaml" in missing.stderr and "cannot be read" in missing.stderr

    broken = tmp_path / "broken.yaml"
    broken.write_text("rules: {}\nargument_rules:\n  - {action: allow, when: {q: {regex: x}}}\n")
    result = _start(str(broken))
    assert result.returncode != 0
    assert "LOADED" not in result.stdout
    assert "must name its tools" in result.stderr

    good = tmp_path / "good.yaml"
    good.write_text(textwrap.dedent(OWN))
    result = _start(str(good))
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"LOADED {good.resolve()}"


# --- New rule options are checked at load time too --------------------------------


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        ("{action: hold, when: {q: {read_as: xml, regex: x}}}", "read_as must be one of"),
        ("{action: hold, when: {q: {read_as: sql}}}", "read_as needs a regex"),
        ("{action: hold, when: {q: {read_as: sql, equals: x}}}", "read_as needs a regex"),
        ("{action: allow, tools: [t], when: {'~path': {regex: x}}}", "only allowed in hold rules"),
        ("{action: hold, when: {'~path': {equals: x}}}", "only the regex operator"),
        ("{action: hold, when: {'~': {regex: x}}}", "needs a regex for the argument name"),
        ("{action: hold, when: {'~(path': {regex: x}}}", "invalid regex"),
        ("{action: hold, when: {1: {regex: x}}}", "must be text"),
        ("{action: allow, tools: [t], unless_always_allow: true, when: {q: {regex: x}}}", "only applies to hold rules"),
        ("{action: hold, unless_always_allow: sometimes, when: {q: {regex: x}}}", "needs true or false"),
    ],
)
def test_mistakes_in_the_new_rule_options_refuse_to_load(tmp_path, monkeypatch, rule, message):
    _own(tmp_path, monkeypatch, f"argument_rules:\n  - {rule}\n")
    with pytest.raises(PolicyError, match=message):
        load_policy()


STRICT = """
rules: {auto_approve_verbs: [get]}
always_allow: [fetch_page]
always_hold: [fetch_all]
argument_rules:
  - name: select-only
    action: allow
    tools: [run_sql]
    when:
      query:
        read_as: sql
        regex: "^\\\\s*select\\\\b[^;]{0,5000};?\\\\s*$"
        not_regex: "\\\\b(insert|update|delete|drop|alter|create|into|pragma|attach)\\\\b"
  - name: docs-only
    action: allow
    tools: [load_doc]
    when:
      path: {read_as: path, regex: "^docs/[a-z0-9_./-]+$", not_regex: "\\\\.\\\\."}
  - name: outbound
    action: hold
    risk_level: MEDIUM
    category: COMMUNICATION
    unless_always_allow: true
    when:
      "~(^|_)url$": {regex: "^https?:"}
  - name: no-prod
    action: hold
    risk_level: HIGH
    when:
      "~(^|_)url$": {regex: "prod"}
"""


def test_allow_rule_reading_sql_ignores_strings_but_not_odd_quoting(tmp_path, monkeypatch):
    _own(tmp_path, monkeypatch, STRICT)
    load_policy()

    def action(query):
        return classify_tool_call("run_sql", {"query": query})["action"]

    assert action("SELECT * FROM t WHERE note = 'a;b'") == "AUTO_APPROVE"
    assert action("SELECT * FROM t WHERE note = 'please delete; drop'") == "AUTO_APPROVE"
    assert action("SELECT * FROM t; DROP TABLE t") == "HOLD"
    assert action("SELECT * FROM t WHERE note = 'x' ; delete from t") == "HOLD"
    # Quoting that databases read differently: nothing is blanked, so the keyword counts.
    assert action("SELECT 'a\\'; DROP TABLE t; --'") == "HOLD"
    assert action("SELECT $$ ' $$; DROP TABLE t; --'") == "HOLD"
    assert action("SELECT 'drop' FROM `t`") == "HOLD"
    assert action(["SELECT 1"]) == "HOLD"


def test_allow_rule_reading_a_path_needs_every_spelling_to_pass(tmp_path, monkeypatch):
    _own(tmp_path, monkeypatch, STRICT)
    load_policy()

    def action(path):
        return classify_tool_call("load_doc", {"path": path})["action"]

    assert action("docs/guide/setup.md") == "AUTO_APPROVE"
    assert action("docs/../.env") == "HOLD"
    assert action("docs/%2e%2e/.env") == "HOLD"
    assert action("docs/%252e%252e/.env") == "HOLD"
    assert action("docs\\..\\.env") == "HOLD"
    assert action("docs/a/．．/x") == "HOLD"
    assert action("%64ocs/setup.md") == "HOLD"  # the text as sent has to match as well


def test_unless_always_allow_skips_only_that_rule_and_only_listed_tools(tmp_path, monkeypatch):
    _own(tmp_path, monkeypatch, STRICT)
    load_policy()
    url = {"url": "https://example.com/page"}
    assert classify_tool_call("get_page", url)["rule"] == "outbound"
    assert classify_tool_call("fetch_page", url)["action"] == "AUTO_APPROVE"
    # A similar name is not on the list.
    assert classify_tool_call("fetch_page_v2", url)["action"] == "HOLD"
    # An ordinary hold rule still beats always_allow.
    assert classify_tool_call("fetch_page", {"url": "https://prod.example.com"})["rule"] == "no-prod"
    # always_hold is not always_allow.
    assert classify_tool_call("fetch_all", url)["action"] == "HOLD"
