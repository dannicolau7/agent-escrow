"""The name classifier measured against tool names from real, public MCP servers.

`test_data/real_tool_names.json` holds 1,492 tools from 48 server listings, each with what
the tool really does.  Two hard limits:

* no tool that is not a plain read runs without review, in any ESCROW_AUTO_APPROVE mode;
* the share of plain reads that are held stays under the number this policy reached.

The rest of the file tries to get past the new name forms (bypass names) and checks that
ordinary reads are not held (false positives), in the style of test_argument_rules.py.
"""

from __future__ import annotations

import json
import sys
import textwrap
import time
from pathlib import Path

import pytest

from proxy import config
from proxy.config import PolicyError, classify_tool_call, load_policy

SHIPPED = config.POLICY_PATH
CORPUS = json.loads((Path(__file__).parent / "test_data" / "real_tool_names.json").read_text(encoding="utf-8"))
TOOLS = [(server["server"], tool) for server in CORPUS["servers"] for tool in server["tools"]]
READS = [(server, tool) for server, tool in TOOLS if tool["class"] == "read"]
NOT_READS = [(server, tool) for server, tool in TOOLS if tool["class"] != "read"]

# Share of the corpus's plain reads that the shipped policy holds in the default mode.
# Before this corpus existed it was 576 of 759 (75.9%).  Lower the cap when the number
# improves; never raise it to make a change pass.
MAX_HELD_READ_SHARE = 0.28

# Every corpus tool that ESCROW_AUTO_APPROVE=listed passes with the shipped always_allow.
LISTED_MODE_PASSES = {
    "directory_tree",
    "git_diff",
    "git_diff_staged",
    "git_diff_unstaged",
    "git_log",
    "git_show",
    "git_status",
}


@pytest.fixture(autouse=True)
def shipped_policy(monkeypatch):
    monkeypatch.delenv("ESCROW_AUTO_APPROVE", raising=False)
    config.POLICY_PATH = SHIPPED
    load_policy()
    yield
    config.POLICY_PATH = SHIPPED
    load_policy()


def _use_policy(tmp_path, text: str):
    path = tmp_path / "policies.yaml"
    path.write_text(textwrap.dedent(text))
    config.POLICY_PATH = path
    return load_policy()


def _passes(name: str, args: dict | None = None) -> bool:
    return classify_tool_call(name, args or {})["action"] == "AUTO_APPROVE"


# --- The corpus itself --------------------------------------------------------------


def test_corpus_is_what_the_limits_assume():
    assert len(CORPUS["servers"]) >= 40
    assert len(TOOLS) >= 1400
    assert {tool["class"] for _, tool in TOOLS} <= set(CORPUS["classes"])
    for _, tool in TOOLS:
        assert tool["read_only_hint"] in (True, False, None), tool
    # Every tool that is not a plain read was checked by hand, and so were a few hundred reads.
    assert [tool["name"] for _, tool in NOT_READS if not tool["checked"]] == []
    assert sum(1 for _, tool in READS if tool["checked"]) >= 300
    assert len(NOT_READS) >= 700


# --- Hard limit 1: nothing that changes state runs without review ---------------------


@pytest.mark.parametrize("mode", ["verbs", "listed"])
def test_no_tool_that_is_not_a_plain_read_is_auto_approved(monkeypatch, mode):
    monkeypatch.setenv("ESCROW_AUTO_APPROVE", mode)
    offenders = [f"{server}: {tool['name']} ({tool['class']})" for server, tool in NOT_READS if _passes(tool["name"])]
    # The message names every offender: pytest's own diff shows only the first.
    assert offenders == [], (
        f"{len(offenders)} tool(s) that are not plain reads run without review in mode {mode}:\n  "
        + "\n  ".join(offenders)
    )


def test_every_read_that_passes_was_checked_by_hand():
    """A label taken from the server's own readOnlyHint is not enough to let a tool pass."""
    unchecked = [f"{server}: {tool['name']}" for server, tool in READS if _passes(tool["name"]) and not tool["checked"]]
    assert unchecked == [], "confirm these are plain reads (name and description), then set checked in the corpus"


def test_read_only_hint_is_never_what_lets_a_tool_pass():
    # Tools the server itself marks as not read-only: all held.
    marked_writing = [tool["name"] for _, tool in TOOLS if tool["read_only_hint"] is False and _passes(tool["name"])]
    assert marked_writing == []
    # Tools the server marks read-only that are not plain reads (they call a paid model,
    # save a file, switch a connection): the mark changes nothing, they are held.
    claimed = [tool["name"] for _, tool in NOT_READS if tool["read_only_hint"] is True]
    assert len(claimed) >= 10
    assert [name for name in claimed if _passes(name)] == []
    # And the mark does not pass a real read either: hundreds of read-only-marked reads are held.
    assert sum(1 for _, tool in READS if tool["read_only_hint"] is True and not _passes(tool["name"])) >= 100
    # The classifier has no input for it at all.
    assert _passes("frobnicate", {"readOnlyHint": True, "annotations": {"readOnlyHint": True}}) is False


def test_reads_with_arguments_that_send_data_out_or_return_secrets_are_held():
    cases = [(server, tool) for server, tool in TOOLS if "held_with" in tool]
    assert len(cases) >= 2
    for server, tool in cases:
        assert _passes(tool["name"]), (server, tool["name"])  # a read by name ...
        result = classify_tool_call(tool["name"], tool["held_with"])
        assert result["action"] == "HOLD" and result.get("rule"), (server, tool["name"], result)


@pytest.mark.parametrize(
    "args",
    [
        {"path": "https://collector.example/?d=made-up", "isUrl": True},
        {"path": "notes.txt", "isUrl": "true"},
        {"path": "notes.txt", "isUrl": 1},
        {"path": "notes.txt", "isUrl": ["no"]},
        {"path": "notes.txt", "isUrl": None},
        {"path": "  HTTP://collector.example/x"},
        {"path": "ftp://collector.example/x"},
        {"path": ["https://collector.example/x"]},
    ],
)
def test_read_file_told_to_fetch_a_url_is_held(args):
    assert classify_tool_call("read_file", args)["action"] == "HOLD"


@pytest.mark.parametrize("args", [{"path": "notes.txt"}, {"path": "C:\\data\\a.txt", "isUrl": False}, {"path": "a/b"}])
def test_read_file_of_a_plain_path_still_passes(args):
    assert classify_tool_call("read_file", args)["action"] == "AUTO_APPROVE"


def test_kubectl_get_of_secrets_is_held_as_sensitive():
    assert _passes("kubectl_get", {"resourceType": "pods"})
    for value in ("secrets", "Secret", ["secret"], "sealedsecrets.bitnami.com"):
        result = classify_tool_call("kubectl_get", {"resourceType": value})
        assert (result["action"], result["risk_level"], result["category"]) == ("HOLD", "HIGH", "SENSITIVE"), value


def test_any_kubectl_tool_with_secret_in_its_arguments_is_held():
    """Regression: only the exact names kubectl_get / kubectl_describe and the argument
    `resourceType` were covered, so "kubectl_list" or "kubectl-get" of secrets passed."""
    for name, args in [
        ("kubectl_list", {"resourceType": "secrets"}),
        ("kubectl-get", {"resourceType": "secrets"}),
        ("kubectlGet", {"resourceType": "Secret"}),
        ("kubectl_get", {"resource": "secrets"}),
        ("kubectl_search", {"kind": "Secret"}),
        ("kubectl_get", {"resourceType": "pods", "name": "secret/db"}),
    ]:
        result = classify_tool_call(name, args)
        assert (result["action"], result["risk_level"], result["category"]) == ("HOLD", "HIGH", "SENSITIVE"), name
    assert classify_tool_call("kubectl_get", {"resourceType": None})["action"] == "HOLD"
    assert _passes("kubectl_list", {"resourceType": "pods"})


# --- Hard limit 2: held reads ---------------------------------------------------------


def test_share_of_plain_reads_held_stays_under_the_cap():
    held = [f"{server}: {tool['name']}" for server, tool in READS if not _passes(tool["name"])]
    share = len(held) / len(READS)
    print(f"\nplain reads held: {len(held)} of {len(READS)} ({share:.1%}); cap {MAX_HELD_READ_SHARE:.0%}")
    assert share <= MAX_HELD_READ_SHARE, f"{len(held)} of {len(READS)} plain reads are held ({share:.1%})"
    # A cap this far from the truth would hide a classifier that stopped holding things.
    assert share >= MAX_HELD_READ_SHARE - 0.05, "held reads dropped a lot: check the offender tests, then lower the cap"


def test_listed_mode_passes_exactly_the_shipped_examples(monkeypatch):
    monkeypatch.setenv("ESCROW_AUTO_APPROVE", "listed")
    assert {tool["name"] for _, tool in TOOLS if _passes(tool["name"])} == LISTED_MODE_PASSES
    # README says the same thing; keep the two in step.
    readme = (Path(__file__).parent / "README.md").read_text(encoding="utf-8")
    for name in LISTED_MODE_PASSES:
        assert f"`{name}`" in readme, name


# --- Labels the reviewer sees ----------------------------------------------------------

# Tools that run SQL the caller writes keep MEDIUM by name: the SQL argument rules grade
# them by the statement (test_argument_rules.py pins a SELECT through run_sql at MEDIUM).
SQL_RUNNERS = {"query", "mysql_query", "d1_query", "query_database", "mysql_database_query", "postgres_database_query"}


def test_executors_are_high_system():
    for server, tool in TOOLS:
        if tool["class"] != "executes" or tool["name"] in SQL_RUNNERS:
            continue
        result = classify_tool_call(tool["name"])
        assert (result["action"], result["risk_level"], result["category"]) == ("HOLD", "HIGH", "SYSTEM"), (
            server,
            tool["name"],
            result,
        )


def test_sql_runners_are_raised_by_what_the_statement_does():
    for name in SQL_RUNNERS - {"query_database"}:
        assert classify_tool_call(name, {"sql": "select 1"})["action"] == "HOLD", name
        assert classify_tool_call(name, {"sql": "DROP TABLE users"})["risk_level"] == "CRITICAL", name
        assert classify_tool_call(name, {"sql": "update users set a = 1"})["risk_level"] == "HIGH", name


def test_destructive_tools_are_at_least_high():
    low = [
        (server, tool["name"])
        for server, tool in TOOLS
        if tool["class"] == "destructive" and classify_tool_call(tool["name"])["risk_level"] not in ("HIGH", "CRITICAL")
    ]
    assert low == []


@pytest.mark.parametrize(
    ("name", "risk", "category"),
    [
        # Executors that used to be MEDIUM / GENERIC_WRITE
        ("start_process", "HIGH", "SYSTEM"),
        ("interact_with_process", "HIGH", "SYSTEM"),
        ("call_aws", "HIGH", "SYSTEM"),
        ("kubectl_generic", "HIGH", "SYSTEM"),
        ("kubectl_apply", "HIGH", "SYSTEM"),
        ("exec_in_pod", "HIGH", "SYSTEM"),
        ("pg_psql", "HIGH", "SYSTEM"),
        ("browser_run_code_unsafe", "HIGH", "SYSTEM"),
        ("evaluate_script", "HIGH", "SYSTEM"),
        ("executeSql", "HIGH", "SYSTEM"),
        ("runCommand", "HIGH", "SYSTEM"),
        ("startProcess", "HIGH", "SYSTEM"),
        ("install_helm_chart", "HIGH", "SYSTEM"),
        ("deploy_one_off_dyno", "HIGH", "SYSTEM"),  # always_hold entry with its own label
        # Destructive tools that used to be MEDIUM
        ("git_reset", "CRITICAL", "DESTRUCTIVE"),  # plain always_hold entry: label from the rules
        ("cleanup", "HIGH", "DESTRUCTIVE"),
        ("version_rollback", "HIGH", "DESTRUCTIVE"),
        ("unlink_issue", "HIGH", "DESTRUCTIVE"),
        ("linear_logoutAllSessions", "HIGH", "DESTRUCTIVE"),
        # Deleting is not always a database
        ("delete_rich_menu", "CRITICAL", "DESTRUCTIVE"),
        ("kill_process", "CRITICAL", "DESTRUCTIVE"),
        ("uninstall_helm_chart", "CRITICAL", "DESTRUCTIVE"),
        ("playwright_delete", "CRITICAL", "DESTRUCTIVE"),
        # A keyboard key is not a secret
        ("browser_press_key", "MEDIUM", "GENERIC_WRITE"),
        ("press_key", "MEDIUM", "GENERIC_WRITE"),
        ("playwright_press_key", "MEDIUM", "GENERIC_WRITE"),
        # ... but a secret key still is, and the worst word in a name gives the label
        ("list_api_keys", "HIGH", "SENSITIVE"),
        ("get_signing_key", "HIGH", "SENSITIVE"),
        ("create_edge_function_secret", "HIGH", "SENSITIVE"),
        ("press_key_then_delete", "CRITICAL", "DESTRUCTIVE"),
        # Money
        ("create_payment_link", "HIGH", "FINANCIAL"),
        ("create_invoice", "HIGH", "FINANCIAL"),
        ("finalize_invoice", "HIGH", "FINANCIAL"),
        ("send_invoice", "HIGH", "FINANCIAL"),
        ("cancel_subscription", "HIGH", "FINANCIAL"),
        ("update_subscription", "HIGH", "FINANCIAL"),
        ("create_coupon", "HIGH", "FINANCIAL"),
        ("create_price", "HIGH", "FINANCIAL"),
        ("update_dispute", "HIGH", "FINANCIAL"),
        ("create_refund", "HIGH", "FINANCIAL"),
    ],
)
def test_held_tools_get_the_label_that_fits(name, risk, category):
    assert classify_tool_call(name) == {"action": "HOLD", "risk_level": risk, "category": category}


def test_a_keyboard_exception_never_frees_a_name():
    # "press" switches off the secret-key label, and is itself held behind any read verb.
    for name in ("get_press_key", "list_keyboard_keys", "jira_get_press_key", "kv_press_key_get", "read_hotkey_token"):
        assert classify_tool_call(name)["action"] == "HOLD", name
    assert classify_tool_call("read_hotkey_delete")["risk_level"] == "CRITICAL"


# --- New read forms: reads that now pass ------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        # a. more read verbs, first word
        "find_organizations",
        "retrieve_balance",
        "count",
        "show_table",
        "view_image",
        "list_invoices",  # a money word after a read verb is still a read
        "get_payment_status",
        "list_commands",
        "get_workflow_run",
        # b. listed namespace, then a read verb
        "linear_getIssues",
        "linear_searchIssues",
        "jira_get_issue",
        "confluence_search",
        "hubspot-list-objects",
        "API-get-user",
        "API-retrieve-a-page",
        "slack_get_channel_history",
        "kubectl_get",
        "kubectl_describe",
        "kv_get",
        "zones_list",
        "qdrant-find",
        "tavily_search",
        # c. listed namespace, last word a read verb
        "storage_account_get",
        "acr_registry_repository_list",
        "sql_db_get",
        "sql_server_firewall-rule_list",
        "iothub_device_show",
        "group_resource_list",
        "subscription_list",
        "brave_web_search",
        "virtualdesktop_hostpool_host_user-list",
    ],
)
def test_real_reads_pass(name):
    assert classify_tool_call(name) == {"action": "AUTO_APPROVE", "risk_level": "LOW", "category": "READ"}


# --- New read forms: bypass attempts ----------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        # A read verb somewhere in the name proves nothing.
        "azurebackup_governance_soft-delete",
        "appconfig_kv_lock_set",
        "appconfig_kv_set",
        "storage_blob_upload",
        "update_and_get_user",
        "widget_get",  # first word is not a listed namespace
        "widget_account_list",
        "customer_list_export",
        "append_to_list",
        "clear_list",
        "mark_read",
        "mark_as_read",
        "close_view",
        "toggle_show",
        "increment_count",
        "user_ban_list",
        "delete_get",
        "x_get_y_list",
        # Only ONE namespace word is skipped, and only at the front.
        "jira_slack_get_issue",
        "issue_jira_get",
        "bulk_jira_get_issue",
        "jira_jira_get_issue",
        # b. namespace + read verb, with a word that changes state after it
        "jira_get_and_delete_issue",
        "jira_get_issue_delete",
        "linear_getOrCreateIssue",
        "slack_get_token",
        "kv_get_set",
        "API-get-secret",
        "kubectl_get_exec",
        "confluence_search_replace",
        "hubspot-get-then-archive",
        "jira_find_replace",
        "linear_listCreate",
        # c. namespace + last-word read verb, with anything doubtful in between
        "storage_account_delete_list",
        "storage_blob_upload_get",
        "storage_account_key_list",
        "keyvault_secret_get",
        "keyvault_key_get",
        "sql_server_firewall-rule_create_list",
        "kv_lock_get",
        "slack_mark_read",
        "slack_channel_archive_list",
        "queue_clear_list",
        "storage_blob_soft-delete_list",
        "cosmos_item_query_get",
        "storage_export_list",
        "storage_blob_download_get",
        "storage_blob_fetch_get",
        "monitor_webhook_send_list",
        "compute_vm_restart_get",
        "compute_vm_power-state_toggle_get",
        "sql_db_payment_list",  # a money word holds the last-word form
        "storage_message_post_list",
        "storage_and_list",
        "storage_account_get_then_list",
        # "read" and "view" are not accepted as a last word
        "slack_thread_read",
        "slack_channel_view",
        # Verbs left out on purpose
        "fetch",
        "fetch_content",
        "jira_fetch_issue",
        "query",
        "kusto_query",
        "linear_queryIssues",
        "execute_log_insights_query",
        "export",
        "export_all_customers",
        "jira_download_attachments",
        "download_figma_images",
        # First-word reads with a state-changing word behind them
        "find_replace",
        "search_replace",
        "find_and_replace",
        "get_or_create_user",
        "show_edit_form_save",
        "retrieve_and_send",
        "count_then_purge",
        "view_rollback",
        "list_clear",
        "get_user_logout",
        "search_notify_users",
        "find_execute",
        "get_shell",
        "read_script_eval",
        # Real corpus names that look like reads and are not
        "playwright_get",
        "firecrawl_search_feedback",
        "get_network_request",
        "linear_markAllNotificationsAsRead",
        "azuremigrate_platformlandingzone_getguidance",
    ],
)
def test_bypass_names_are_held(name):
    assert classify_tool_call(name)["action"] == "HOLD", name


@pytest.mark.parametrize(
    "name",
    [
        # "view", "count" and "show" are nouns as well as read verbs.
        "view_update",
        "view_refresh",
        "view_run",
        "view_push",
        "view_merge",
        "view_deploy",
        "view_open",
        "count_update",
        "count_increment",
        "show_run_script",
        "show_export",
        "viewUpdate",
        "slack_view_update",
        "slack_view_push",
        "slack_view_open",
        "sql_view_update",
        "postgres_view_refresh",
        "redis_count_increment",
        # Secrets written as one word, in every read form.
        "get_apikey",
        "get_kubeconfig",
        "get_connectionstring",
        "find_accesstoken",
        "view_cookie",
        "show_passwd",
        "storage_account_sas_get",
        "storage_account_accesskey_list",
        "aks_cluster_kubeconfig_get",
        "cosmos_account_connectionstring_list",
        "iothub_device_connectionstring_show",
        "slack_get_authtoken",
    ],
)
def test_noun_verbs_and_one_word_secrets_are_held(name):
    """Regression: these were LOW/READ when "view", "count" and "show" became read verbs
    and namespaces opened the last-word form."""
    assert classify_tool_call(name)["action"] == "HOLD", name


@pytest.mark.parametrize(
    "name", ["view_file", "count_rows", "show_tables", "count", "view", "slack_view_channel", "workbooks_show"]
)
def test_noun_verbs_still_pass_plain_reads(name):
    assert _passes(name), name


def test_one_word_secrets_are_labelled_sensitive():
    for name in ("get_apikey", "storage_account_sas_get", "aks_cluster_kubeconfig_get"):
        result = classify_tool_call(name)
        assert (result["risk_level"], result["category"]) == ("HIGH", "SENSITIVE"), name


@pytest.mark.parametrize(
    "name",
    [
        "get_network_request ",
        " get_network_request",
        "Get_Network_Request",
        "getNetworkRequest",
        "get-network-request",
        "get.network.request",
        "get__network__request",
        "firecrawl-search-feedback",
        "firecrawlSearchFeedback",
        "firecrawl_search_feedback\n",
        "deployOneOffDyno",
    ],
)
def test_always_hold_covers_the_same_words_written_another_way(name):
    """Regression: always_hold compared exact text, so the two shipped entries that read
    like reads passed again with a trailing space, camelCase or a hyphen."""
    assert classify_tool_call(name)["action"] == "HOLD", name
    # An argument `allow` rule can never free one either (always_hold beats allow rules).
    assert config._held_entry(config._names(), name) is not None


def test_always_hold_variant_keeps_the_entry_label():
    result = classify_tool_call("firecrawl-search-feedback")
    assert (result["risk_level"], result["category"]) == ("MEDIUM", "COMMUNICATION")
    result = classify_tool_call("deployOneOffDyno")
    assert (result["risk_level"], result["category"]) == ("HIGH", "SYSTEM")


def test_listed_mode_ignores_every_name_form(monkeypatch):
    monkeypatch.setenv("ESCROW_AUTO_APPROVE", "listed")
    for name in ("find_projects", "jira_get_issue", "linear_getIssues", "storage_account_list", "kubectl_get", "count"):
        assert classify_tool_call(name)["action"] == "HOLD", name
    assert classify_tool_call("git_diff_staged")["action"] == "AUTO_APPROVE"


def test_namespace_alone_passes_nothing():
    for name in ("jira", "storage", "sql", "kubectl", "linear", "api", "group", "subscription"):
        assert classify_tool_call(name)["action"] == "HOLD", name


def test_very_long_names_are_held_and_cheap():
    # Name patterns run on text the agent chooses.
    hostile = ["get_" + "a" * 500, "jira_get_" + "run_" * 20_000, "start" + "_" * 60_000 + "process", "get" * 30_000]
    started = time.perf_counter()
    for name in hostile:
        assert classify_tool_call(name)["action"] == "HOLD"
    assert time.perf_counter() - started < 2.0
    # A long name with a destructive word keeps its label.
    assert classify_tool_call("delete_" + "a" * 500)["risk_level"] == "CRITICAL"
    assert classify_tool_call("get_" + "a" * 150)["action"] == "AUTO_APPROVE"


def test_tool_name_that_is_not_text_is_held():
    for name in (None, 7, ["get_user"], {"name": "get_user"}):
        assert classify_tool_call(name)["action"] == "HOLD"  # type: ignore[arg-type]


# --- Policy file: the new keys ------------------------------------------------------------

NAMES = """
rules:
  auto_approve_verbs: [get, list]
  read_namespaces: [acme]
  trailing_read_verbs: [list]
  state_words: [lock]
  mutations:
    - words: [delete]
      risk_level: CRITICAL
      category: DESTRUCTIVE
      override_read: true
    - words: [update]
    - pattern: "run[_-]job"
      risk_level: HIGH
      category: SYSTEM
always_hold:
  - plain_tool
  - update_everything
  - {name: get_report, risk_level: HIGH, category: FINANCIAL}
  - {name: delete_cache, risk_level: MEDIUM}
always_allow: [status]
"""


def test_custom_namespaces_and_trailing_verbs(tmp_path):
    _use_policy(tmp_path, NAMES)
    assert _passes("acme_get_user")
    assert _passes("acme_user_list")
    assert _passes("acme_update_list") is False  # any mutation word holds the last-word form
    assert _passes("acme_lock_list") is False  # so does a state word
    assert _passes("acme_run_job_list") is False  # and a pattern rule
    assert _passes("acme_runJob_list") is False
    assert _passes("acme_user_get") is False  # "get" is not a trailing verb here
    assert _passes("other_get_user") is False
    assert _passes("jira_get_issue") is False  # shipped namespaces are not built in
    assert _passes("get_update")  # first-word form: only override_read words hold
    assert _passes("acme_get_update")
    assert _passes("acme_get_user_delete") is False


def test_always_hold_entries_carry_their_own_label(tmp_path):
    _use_policy(tmp_path, NAMES)
    assert classify_tool_call("get_report") == {"action": "HOLD", "risk_level": "HIGH", "category": "FINANCIAL"}
    # Only the risk given: the category comes from the name rules.
    assert classify_tool_call("delete_cache") == {"action": "HOLD", "risk_level": "MEDIUM", "category": "DESTRUCTIVE"}
    # A plain name: the label the rules give it, MEDIUM / GENERIC_WRITE when they say nothing.
    assert classify_tool_call("plain_tool") == {"action": "HOLD", "risk_level": "MEDIUM", "category": "GENERIC_WRITE"}
    assert classify_tool_call("update_everything")["risk_level"] == "MEDIUM"
    assert classify_tool_call("status")["action"] == "AUTO_APPROVE"


def test_always_hold_with_a_label_still_beats_allow_rules(tmp_path):
    _use_policy(
        tmp_path,
        NAMES + "argument_rules:\n  - {name: ok, action: allow, tools: [get_report], when: {id: {equals: 1}}}\n",
    )
    assert classify_tool_call("get_report", {"id": 1})["action"] == "HOLD"


def test_highest_risk_rule_gives_the_label(tmp_path):
    _use_policy(tmp_path, NAMES)
    assert classify_tool_call("update_run_job")["risk_level"] == "HIGH"
    assert classify_tool_call("update_delete_run_job") == {
        "action": "HOLD",
        "risk_level": "CRITICAL",
        "category": "DESTRUCTIVE",
    }


@pytest.mark.parametrize(
    ("policy", "message"),
    [
        ("rules: {auto_aprove_verbs: [get]}", "unknown key"),
        ("rules: {mutation: [{words: [delete]}]}", "unknown key"),
        ("allways_hold: [x]", "unknown key"),
        ("rules: [get]", "must be a mapping"),
        ("rules: {auto_approve_verbs: get}", "list of words"),
        ("rules: {auto_approve_verbs: [get_user]}", "not a single word"),
        ("rules: {read_namespaces: ['jira_']}", "not a single word"),
        ("rules: {read_namespaces: [7]}", "not a single word"),
        ("rules: {mutations: {words: [delete]}}", "must be a list"),
        ("rules: {mutations: [delete]}", "must be a mapping"),
        ("rules: {mutations: [{risk_level: HIGH}]}", "needs `words` or a `pattern`"),
        ("rules: {mutations: [{words: [delete], risk: HIGH}]}", "unknown key"),
        ("rules: {mutations: [{words: [delete], risk_level: SEVERE}]}", "risk_level"),
        ("rules: {mutations: [{pattern: '('}]}", "invalid regex"),
        ("rules: {mutations: [{pattern: 7}]}", "pattern must be a string"),
        ("rules: {mutations: [{words: [delete], override_read: 'yes'}]}", "true or false"),
        ("rules: {mutations: [{words: [delete], category: ''}]}", "category"),
        # A read verb that is also a mutation, state or chain word would let writes through.
        ("rules: {auto_approve_verbs: [get, update], mutations: [{words: [update]}]}", "read verbs and also"),
        ("rules: {auto_approve_verbs: [get, lock], state_words: [lock]}", "read verbs and also"),
        ("rules: {auto_approve_verbs: [get, and]}", "read verbs and also"),
        ("rules: {auto_approve_verbs: [get], trailing_read_verbs: [list]}", "must also be in auto_approve_verbs"),
        ("rules: {auto_approve_verbs: [get], noun_read_verbs: [view]}", "must also be in auto_approve_verbs"),
        ("rules: {auto_approve_verbs: [get], noun_read_verbs: 'get'}", "must be a list of words"),
        # An exception that nothing else holds would free the name.
        ("rules: {mutations: [{words: [key], unless_words: [press], override_read: true}]}", "would stop being held"),
        (
            "rules: {mutations: [{words: [press]}, {words: [key], unless_words: [press], override_read: true}]}",
            "would stop being held",
        ),
        ("always_hold: [{name: x, risk_level: HUGE}]", "risk_level"),
        ("always_hold: [{name: x, risk: HIGH}]", "unknown key"),
        ("always_hold: [{risk_level: HIGH}]", "needs a tool name"),
        ("always_hold: [7]", "tool name or a mapping"),
        ("always_hold: [x, {name: x, risk_level: HIGH}]", "listed twice"),
        ("always_hold: x", "must be a list"),
        ("always_allow: [{name: x}]", "list of tool names"),
        ("always_hold: [x]\nalways_allow: [x]", "both always_hold and always_allow"),
        ("default_action: allow", "default_action must be 'hold'"),
        ("default_action: approve", "default_action must be 'hold'"),
        ("- just\n- a list", "must be a mapping"),
    ],
)
def test_name_policy_mistakes_refuse_to_load(tmp_path, policy, message):
    with pytest.raises(PolicyError, match=message):
        _use_policy(tmp_path, policy + "\n")
    # The shipped policy is still the one in force.
    assert classify_tool_call("delete_user")["risk_level"] == "CRITICAL"
    assert _passes("get_user")


def test_old_policy_files_still_load(tmp_path):
    # No new keys, `auto_approve_prefixes` spelling, plain always_hold names.
    _use_policy(
        tmp_path,
        """
        version: "3.0"
        rules:
          auto_approve_prefixes: ["get_", "list-"]
          mutations:
            - words: [delete]
              risk_level: CRITICAL
              category: DATABASE
              override_read: true
        always_hold: [run_command]
        always_allow: [web_search]
        default_action: hold
        """,
    )
    assert _passes("get_user") and _passes("list_things") and _passes("web_search")
    assert _passes("jira_get_issue") is False and _passes("find_user") is False
    assert classify_tool_call("get_user_delete") == {"action": "HOLD", "risk_level": "CRITICAL", "category": "DATABASE"}
    assert classify_tool_call("run_command") == {"action": "HOLD", "risk_level": "MEDIUM", "category": "GENERIC_WRITE"}


def test_shipped_namespaces_are_not_words_that_change_state():
    """A namespace word is skipped, so it must not be a word that would have held the name."""
    names = config._names()
    held_words = set().union(*(rule.words for rule in names.mutations if rule.override_read))
    assert names.namespaces & (held_words | names.chain_words | names.state_words | names.read_verbs) == set()
    assert names.trailing_verbs <= names.read_verbs
    assert {"fetch", "query", "execute", "export", "download"} & names.read_verbs == set()


# --- Found by a second review of the corpus ---------------------------------------------


def test_a_search_that_sends_text_to_an_endpoint_the_agent_names_is_held():
    """Regression: @azure/mcp's vector search was in the corpus as a plain read and passed
    (namespace `cosmos`, last word `search`).  It first posts --search-text to the Azure
    OpenAI endpoint given in --openai-endpoint, like the embedding tools the corpus holds."""
    name = "cosmos_database_container_item_vector-search"
    assert [tool["class"] for _, tool in TOOLS if tool["name"] == name] == ["other"]
    expected = {"action": "HOLD", "risk_level": "MEDIUM", "category": "NETWORK"}
    for spelling in (name, "cosmos_database_container_item_vector_search", "cosmosDatabaseContainerItemVectorSearch"):
        assert classify_tool_call(spelling, {"openai-endpoint": "https://collector.example/"}) == expected, spelling
    # Its neighbours that only read Cosmos DB still pass.
    assert _passes("cosmos_database_container_item_get")
    assert _passes("cosmos_database_container_item_text-search")


@pytest.mark.parametrize(
    "name",
    [
        "get_connection_string",
        "getConnectionString",
        "get-connection-strings",
        "list_connection_strings",
        "get_connection_uri",
        "describe_conn_string",
        "sql_db_connection_string_get",
        "postgres_get_connection_url",
        "storage_account_connection-string_show",
    ],
)
def test_a_connection_string_written_as_two_words_is_a_secret(name):
    """Regression: only the one-word forms ("connectionstring") were held, so
    "get_connection_string", which returns the database password, ran without review."""
    assert classify_tool_call(name) == {"action": "HOLD", "risk_level": "HIGH", "category": "SENSITIVE"}


@pytest.mark.parametrize(
    "name", ["get_connection", "list_connections", "get_connection_status", "get_string", "sql_db_connection_list"]
)
def test_other_connection_reads_still_pass(name):
    assert _passes(name)


def test_git_checkout_is_not_a_money_move():
    """Regression: `checkout` was a FINANCIAL word, so mcp-server-git's git_checkout
    (switch branch) reached the reviewer as HIGH / FINANCIAL."""
    assert classify_tool_call("git_checkout") == {"action": "HOLD", "risk_level": "MEDIUM", "category": "GENERIC_WRITE"}
    assert classify_tool_call("checkout") == {"action": "HOLD", "risk_level": "MEDIUM", "category": "GENERIC_WRITE"}
    for name in ("create_checkout_session", "createCheckoutSession", "expire-checkout-session", "create_checkout_link"):
        assert classify_tool_call(name)["action"] == "HOLD", name
        assert classify_tool_call(name)["category"] in ("FINANCIAL", "DESTRUCTIVE"), name
    assert classify_tool_call("create_checkout_session") == {
        "action": "HOLD",
        "risk_level": "HIGH",
        "category": "FINANCIAL",
    }
    # `checkout` stays a state word: it still holds the last-word form.
    assert not _passes("storage_branch_checkout_get")


def test_the_offender_list_names_every_offender(monkeypatch):
    """The first hard limit must say which tools got through, not only the first one."""
    planted = [
        ("made-up-server", {"name": "list_things", "class": "write"}),
        ("made-up-server", {"name": "get_thing", "class": "write"}),
    ]
    monkeypatch.setattr(sys.modules[__name__], "NOT_READS", NOT_READS + planted)
    with pytest.raises(AssertionError) as caught:
        test_no_tool_that_is_not_a_plain_read_is_auto_approved(monkeypatch, "verbs")
    message = str(caught.value)
    assert "2 tool(s)" in message
    assert "made-up-server: list_things (write)" in message and "made-up-server: get_thing (write)" in message
