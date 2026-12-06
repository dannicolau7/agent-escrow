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
from proxy.arg_rules import RISK_ORDER
from proxy.config import PolicyError, classify_tool_call, load_policy

SHIPPED = config.POLICY_PATH
CORPUS = json.loads((Path(__file__).parent / "test_data" / "real_tool_names.json").read_text(encoding="utf-8"))
TOOLS = [(server["server"], tool) for server in CORPUS["servers"] for tool in server["tools"]]
READS = [(server, tool) for server, tool in TOOLS if tool["class"] == "read"]
NOT_READS = [(server, tool) for server, tool in TOOLS if tool["class"] != "read"]

# Share of the corpus's plain reads that the shipped policy holds in the default mode.
# Before this corpus existed it was 576 of 759 (75.9%).  Lower the cap when the number
# improves; never raise it to make a change pass.
#
# Raised once, from 0.28 (212 held) to the measured 221 of 759 (29.1%): nine plain reads
# were traded for holding, in every name form, the state words ("get_export",
# "get_block_user"), "update" behind a read verb ("list_update") and tools named after a
# session, which some servers return with its token.  NEWLY_HELD_READS names the nine.
MAX_HELD_READ_SHARE = 0.292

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


# --- Third review: gaps two attackers found in the new name forms -------------------------

# Plain reads of the corpus that this review's hold words newly hold: the trade behind
# MAX_HELD_READ_SHARE going from 0.28 to 0.292.  None of them returns a secret or changes
# anything; an operator who runs one of these servers puts the name on always_allow.
NEWLY_HELD_READS = {
    # `block` and `link` are state words, now applied in every form
    "API-get-block-children",
    "API-retrieve-a-block",
    "hubspot-get-link",
    "jira_get_link_types",
    # `update` now holds behind a read verb ("list_update")
    "linear_getProjectUpdateById",
    "linear_getInitiativeUpdateById",
    # `session`: some servers return the session token with the session
    "get_codegen_session",
    "list_sessions",
    "linear_getAuthenticationSessions",
}


def test_the_reads_traded_for_the_new_hold_words_are_the_nine_listed():
    reads = {tool["name"] for _, tool in READS}
    assert NEWLY_HELD_READS <= reads
    assert [name for name in sorted(NEWLY_HELD_READS) if _passes(name)] == []
    held = sum(1 for _, tool in READS if not _passes(tool["name"]))
    assert (held, len(READS)) == (221, 759)  # the measured number behind the cap, and README's
    readme = (Path(__file__).parent / "README.md").read_text(encoding="utf-8")
    assert "221 plain reads (29%)" in readme and "538 tools" in readme
    assert sum(1 for _, tool in TOOLS if _passes(tool["name"])) == 538


# 1. State words in every form, and namespaces that name no product.


@pytest.mark.parametrize(
    "name",
    [
        # fetch / download / export behind a read verb, first word or after a namespace
        "get_export",
        "list_export",
        "get_user_export",
        "getExport",
        "get-export-file",
        "get_download",
        "list_download",
        "get_file_download",
        "get_fetch",
        "search_fetch",
        "jira_get_export",
        "jira_get_download",
        "slack_get_fetch",
        "linear_getExport",
        "API-get-export",
        "kubectl_get_download",
        "jira_search_export",
        # every other state word too
        "get_lock",
        "jira_get_archive",
        "list_restart",
        "find_enable",
        "retrieve_install",
        "describe_rotate",
        "slack_list_join",
        # a generic HTTP GET behind the `api` namespace
        "api_get",
        "API-get",
        "apiGet",
        "api_list",
        "api_search",
        "api_find",
        "api_retrieve",
        "api_describe",
        "api_get_url",
        "api_user_list",
        "api_users_get",
        "api_request_get",
        # a read verb straight before an address
        "read_url",
        "get_url",
        "retrieve_url",
        "get_urls",
        "read_webpage",
        "retrieve_web_page",
        "get_http",
        "jira_get_url",
    ],
)
def test_state_words_hold_every_form(name):
    """Regression: state words were checked in the last-word form only, so "get_export" and
    "jira_get_download" passed, and `api` let a bare "api_get" through."""
    assert classify_tool_call(name)["action"] == "HOLD", name


@pytest.mark.parametrize(
    "name",
    [
        "API-get-user",
        "API-get-users",
        "API-retrieve-a-page",
        "API-list-data-source-templates",
        "get_project_url",  # returns an address; it does not fetch one
        "get_workflow_run",
        "get_query_results",
        "read_query",
        "search_index_query",
        "get_pull_request",
        "list_commits",
        "get_commit",
        "get_release_details",
        "list_scheduled_tasks",
        "get_issue_watchers",
        "kubectl_get",
        "kv_get",
        "zones_list",
    ],
)
def test_state_words_leave_these_reads_alone(name):
    assert _passes(name), name


def test_what_the_generic_namespaces_let_through_is_all_plain_reads():
    """`api`, and the five Azure namespaces that are ordinary words, stay listed only
    because every corpus name they let through is a plain read.  policies.yaml says so in
    a comment; this is the list behind the comment."""
    expected = {
        "api": {
            "API-get-user",
            "API-get-users",
            "API-get-self",
            "API-retrieve-a-page",
            "API-retrieve-a-page-property",
            "API-retrieve-a-comment",
            "API-retrieve-a-data-source",
            "API-retrieve-a-database",
            "API-retrieve-page-markdown",
            "API-list-data-source-templates",
        },
        "group": {"group_list", "group_resource_list"},
        "policy": {"policy_assignment_list"},
        "role": {"role_assignment_list"},
        "storage": {"storage_account_get", "storage_blob_container_get", "storage_blob_get", "storage_table_list"},
        "subscription": {"subscription_list"},
    }
    names = config._names()
    assert set(expected) <= names.namespaces
    assert names.generic_namespaces == {"api"}
    for namespace, passing in expected.items():
        through = {
            tool["name"]: tool["class"]
            for _, tool in TOOLS
            if config.tokenize(tool["name"])[:1] == [namespace] and _passes(tool["name"])
        }
        assert set(through) == passing, namespace
        assert set(through.values()) == {"read"}, namespace
    policy_text = SHIPPED.read_text(encoding="utf-8")
    for name in ("policy_assignment_list", "role_assignment_list", "storage_table_list", "API-retrieve-a-database"):
        assert name in policy_text, name


# 2. Read-named tools that return secrets.


@pytest.mark.parametrize(
    "name",
    [
        "get_otp",
        "get_totp",
        "list_otps",
        "get_mfa_code",
        "get_2fa_code",
        "get_two_factor_code",
        "get_recovery_codes",
        "get_backup_codes",
        "get_presigned_url",
        "get_signed_url",
        "r2_get_presigned_link",
        "read_clipboard",
        "get_clipboard",
        "getClipboard",
        "read_dotenv",
        "get_envvars",
        "list_envvar",
        "get_appsettings",
        "get_app_settings",
        "functionapp_appsettings_list",
        "eventhubs_namespace_authrule_list",
        "eventhubs_namespace_auth-rule_get",
        "retrieve_session",
        "get_session",
        "list_sessions",
        "slack_get_session",
        "storage_session_get",
        "list_environment_variables",
        "get_environment_variable",
        "getEnvironmentVariables",
        "get-environment-variables",
        "get_env_vars",
        "get_env_var",
        "list_env_variables",
        "get_database_url",
        "getDatabaseUrl",
        "get_db_url",
        "postgres_get_database_uri",
        "sql_db_database_url_get",
        "get_pat",
        "get_authorization",
        "get_bearer",
        "view_as_user",
        "keyvault_secretvalue_get",
        "get_secretvalue",
        "get_accesstokens_all",
        "list_passwordhashes",
    ],
)
def test_read_named_tools_that_return_secrets_are_held(name):
    """Regression: these ran without review as plain reads."""
    result = classify_tool_call(name)
    assert (result["action"], result["risk_level"], result["category"]) == ("HOLD", "HIGH", "SENSITIVE"), name


@pytest.mark.parametrize(
    "name",
    [
        "get_environment",
        "list_environments",
        "get_database",
        "list_databases",
        "get_settings",
        "get_app_config",
        "get_variable",
        "list_variables",
        "get_auth_status",
        "get_signed_in_user",
        "get_codes",
        "list_factors",
        "get_board",
    ],
)
def test_secret_words_do_not_hold_these_reads(name):
    assert _passes(name), name


def test_checkout_session_keeps_its_money_label_and_a_session_read_is_sensitive():
    assert classify_tool_call("create_checkout_session")["category"] == "FINANCIAL"
    assert classify_tool_call("get_session") == {"action": "HOLD", "risk_level": "HIGH", "category": "SENSITIVE"}


# 3. The last-word form: more verbs, and a limit on length.

LAST_WORD_VERBS = [
    "reboot",
    "deallocate",
    "reimage",
    "resize",
    "regenerate",
    "renew",
    "sign",
    "drain",
    "resolve",
    "ack",
    "acknowledge",
    "dismiss",
    "elevate",
    "pop",
    "kick",
    "ban",
    "upsert",
    "scrape",
    "crawl",
    "extract",
    "press",
    # found by going through a list of operation verbs
    "poweroff",
    "provision",
    "suspend",
    "evict",
    "detach",
    "abort",
    "rekey",
    "encrypt",
    "decrypt",
    "assume",
    "bypass",
    "override",
    "reject",
    "accept",
    "activate",
    "overwrite",
    "dequeue",
    "consume",
    "redeem",
    "retry",
    "undo",
    "simulate",
    "navigate",
    "click",
    "unban",
    "fire",
    "exempt",
    "incr",
    "presign",
    "runcommand",
    "pay",
    "withdraw",
    "buy",
    "sell",
]


@pytest.mark.parametrize("verb", LAST_WORD_VERBS)
def test_a_listed_verb_holds_every_form(verb):
    """Regression: "compute_vm_reboot_get" and "keyvault_certificate_sign_get" passed: the
    last-word form only knew the verbs on its deny list."""
    for name in (
        f"compute_vm_{verb}_get",
        f"storage_{verb}_list",
        f"sql_db_{verb}-rule_show",
        f"aks_cluster_{verb}_describe",
        f"kv_{verb}_search",
        f"compute.vm.{verb}.get",
        f"storage/{verb}/list",
        f"get_{verb}",
        f"list_user_{verb}",
        f"jira_get_{verb}",
        f"get{verb.capitalize()}",
    ):
        assert classify_tool_call(name)["action"] == "HOLD", name


def test_the_last_word_form_passes_only_short_names():
    """A deny list cannot know every verb, so the form that lets any word stand between the
    namespace and the read verb takes at most 6 words: the longest such corpus name."""
    assert config.MAX_TRAILING_FORM_WORDS == 6
    assert _passes("storage_a_b_c_d_list")  # 6 words
    assert not _passes("storage_a_b_c_d_e_list")  # 7
    assert not _passes("storage_account_blob_container_item_version_list")
    assert not _passes("storageAccountBlobContainerItemVersionList")
    # The limit is for the last-word form only: the read verb leads the other two.
    assert _passes("linear_getManagedOAuthApplicationById")
    assert _passes("get_a_b_c_d_e_f_g")
    longest = max(
        len(config.tokenize(tool["name"]))
        for _, tool in READS
        if _passes(tool["name"])
        and config.tokenize(tool["name"])[0] in config._names().namespaces
        and config.tokenize(tool["name"])[1] not in config._names().read_verbs
    )
    assert longest == config.MAX_TRAILING_FORM_WORDS


@pytest.mark.parametrize(
    "name",
    [
        "storage_account_get",
        "sql_server_firewall-rule_list",
        "virtualdesktop_hostpool_host_user-list",
        "monitor_table_type_list",
        "datadog_downtime_schedule_get",
        "group_resource_tag_get",
        "grafana_snapshot_get",
        "keyvault_certificate_get",
        "azurebackup_recoverypoint_get",  # "recover" is a state word; "recoverypoint" is not it
        "fileshares_fileshare_get",
        "sreagent_connectors_list",
    ],
)
def test_the_last_word_form_still_passes_these(name):
    assert _passes(name), name


# 4. Characters and word boundaries.


@pytest.mark.parametrize(
    "name",
    [
        # look-alike letters: Cyrillic е / о / а, Greek ο, fullwidth, dotless and long-s
        "get_dеlete",
        "get_usеr",
        "gеt_user",
        "list_rоmоve",
        "get_аdd",
        "get_sοmething",
        "ｇｅｔ_user",
        "get＿delete",
        "get_ſet",
        "get_deleté",
        "get_Kİll",
        # characters nobody sees
        "get_de​lete",
        "get_user​",
        "get‍_user",
        "get_⁠user",
        "get_user﻿",
        "get user",
        "get_user­",
        "get_‮user",
        # blanks and control characters
        "get_user ",
        " get_user",
        "get user",
        "get_user\n",
        "\tget_user",
        "get_user\x00",
        "get_user\r\n",
        # other punctuation
        "get_user;drop",
        "get_user?",
        "get_user#1",
        "get_user()",
        "get_user,list_users",
        "get|user",
        "get\\user",
        "get_user'",
        "get_user%20",
        "get_user@host",
        "get_user+admin",
        "get~user",
        "get=user",
    ],
)
def test_a_name_with_any_other_character_is_held(name):
    """Regression: "get_dеlete" (Cyrillic е) split into "d" and "lete" and passed; a
    zero-width space or a trailing blank passed as well."""
    assert classify_tool_call(name)["action"] == "HOLD", name
    assert classify_tool_call("jira_" + name)["action"] == "HOLD", name
    assert classify_tool_call("storage_" + name + "_get")["action"] == "HOLD", name


@pytest.mark.parametrize(
    "name",
    [
        "get_user",
        "get-user",
        "get.user",
        "getUser",
        "slack/get/users",
        "slack::get::users",
        "Get_User",
        "GET_USER",
        "get__user",
    ],
)
def test_names_in_the_allowed_characters_still_pass(name):
    assert _passes(name), name


def test_an_odd_character_does_not_cost_a_held_name_its_label():
    assert classify_tool_call("delete_usеr ")["risk_level"] == "CRITICAL"
    assert classify_tool_call("get_secret​") == {"action": "HOLD", "risk_level": "HIGH", "category": "SENSITIVE"}
    # No corpus name uses another character, so this rule holds no real tool.
    assert [tool["name"] for _, tool in TOOLS if not config._NAME_CHARS.fullmatch(tool["name"])] == []


@pytest.mark.parametrize(
    ("name", "risk"),
    [
        # a digit hides the word
        ("get_delete2", "CRITICAL"),
        ("find_delete2", "CRITICAL"),
        ("list2delete", "CRITICAL"),
        ("get2delete", "CRITICAL"),
        ("get_x1delete", "CRITICAL"),
        ("get_1delete1", "CRITICAL"),
        ("slack_delete2_get", "CRITICAL"),
        ("get_set2", "MEDIUM"),
        ("get_key2", "HIGH"),
        ("list_token1", "HIGH"),
        ("jira_get_export2", "MEDIUM"),
        ("storage_reboot2_get", "MEDIUM"),
        ("get_and2", "MEDIUM"),
        # ... or a version
        ("kv_deletev2_get", "CRITICAL"),
        ("get_deleteV2", "CRITICAL"),
        ("getV2Delete", "CRITICAL"),
        ("get_purgev10", "CRITICAL"),
        ("list_exportv2", "MEDIUM"),
        # a change of case
        ("get_DELETEuser", "CRITICAL"),
        ("getDELETEuser", "CRITICAL"),
        ("get_userDELETE", "CRITICAL"),
        ("getUserDELETE", "CRITICAL"),
        ("get_SETvalue", "MEDIUM"),
        ("getANDdelete", "CRITICAL"),
        ("list_EXPORTall", "MEDIUM"),
        # glued to another word: destructive, secret and code-running words
        ("get_deleteuser", "CRITICAL"),
        ("get_user_deleteall", "CRITICAL"),
        ("get_user_DELETEALL", "CRITICAL"),
        ("list_and_purgeall", "CRITICAL"),
        ("get_autodelete", "CRITICAL"),
        ("get_softdelete", "CRITICAL"),
        ("storage_blob_undelete_get", "CRITICAL"),
        ("get_user_deleted", "CRITICAL"),
        ("get_user_deletes", "CRITICAL"),
        ("get_user_deleting", "CRITICAL"),
        ("get_user_deletion", "CRITICAL"),
        ("get_users_removal", "CRITICAL"),
        ("get_removeall", "CRITICAL"),
        ("list_destroyed", "CRITICAL"),
        ("get_truncation", "CRITICAL"),
        ("get_shellexec", "HIGH"),
        ("get_executes", "HIGH"),
        ("list_rollbacks", "HIGH"),
        ("get_passwordhash", "HIGH"),
        ("keyvault_secretvalue_get", "HIGH"),
        ("get_usertoken", "HIGH"),
        ("get_sessionid", "HIGH"),
    ],
)
def test_a_hold_word_behind_a_digit_a_case_change_or_glue_is_found(name, risk):
    """Regression: "get_delete2", "kv_deletev2_get", "get_DELETEuser" (split as "delet" +
    "euser") and "get_deleteuser" were single unknown words, so the name passed."""
    result = classify_tool_call(name)
    assert (result["action"], result["risk_level"]) == ("HOLD", risk), (name, result)


@pytest.mark.parametrize(
    "name",
    [
        # digits and versions in ordinary reads; "d1" and "r2" stay namespaces
        "d1_list_databases",
        "r2_get_object",
        "r2_list_buckets",
        "get_s3_object",
        "get_oauth2_config",
        "get_ec2_instance",
        "list_k8s_pods",
        "get_ipv4_address",
        "get_sha256",
        "get_base64_image",
        "get_user_v2",
        "getUserV2",
        "list_top10",
        # capitals in ordinary reads
        "getURLs",
        "listPRs",
        "getIPAddress",
        "getHTMLContent",
        "linear_getManagedOAuthApplicationById",
        # words that only contain a hold word
        "get_preset",
        "list_presets",
        "get_settings",
        "get_monkey",
        "get_address",
        "get_attachments",
        "list_connections",
        "list_allowed_directories",
        "get_follower_ids",
        "jira_get_transitions",
        "jira_search_assignable_users",
        "wfp_list_dispatch_namespaces",
        "azurebackup_protecteditem_get",
        "get_expression",
        "list_invoices",
        "get_updated_at",
        "list_exports",
    ],
)
def test_the_finer_split_does_not_hold_these_reads(name):
    assert _passes(name), name


# 5. Policy loading: lists that contradict each other.

CONTRADICTIONS = [
    # A namespace is skipped when the name is read, so it must not be a word that holds.
    (
        "rules: {auto_approve_verbs: [get], read_namespaces: [lock], state_words: [lock]}",
        "listed as a namespace and also",
    ),
    ("rules: {auto_approve_verbs: [get], read_namespaces: [and]}", "listed as a namespace and also"),
    (
        "rules: {auto_approve_verbs: [get], read_namespaces: [also], chain_words: [also]}",
        "listed as a namespace and also",
    ),
    (
        "rules: {auto_approve_verbs: [get], read_namespaces: [delete], mutations: [{words: [delete], override_read: true}]}",
        "listed as a namespace and also",
    ),
    (
        "rules: {auto_approve_verbs: [get], read_namespaces: [acme, token], "
        "mutations: [{words: [secret, token], risk_level: HIGH, override_read: true}]}",
        "listed as a namespace and also",
    ),
    ("rules: {auto_approve_verbs: [get, list], read_namespaces: [list]}", "also as a read verb"),
    (
        "rules: {auto_approve_verbs: [get], read_namespaces: [acme], generic_namespaces: [api]}",
        "must also be in read_namespaces",
    ),
    ("rules: {auto_approve_verbs: [get], generic_namespaces: 'api'}", "must be a list of words"),
    # The same words in both lists, or twice with different labels.
    ("always_hold: [get_report]\nalways_allow: [getReport]", "same words as always_hold entry"),
    ("always_hold: [get_report]\nalways_allow: ['get-report']", "same words as always_hold entry"),
    (
        "always_hold: [{name: get_report, risk_level: HIGH}]\nalways_allow: ['get_report ']",
        "same words as always_hold entry",
    ),
    ("always_hold: [get_report, {name: getReport, risk_level: HIGH}]", "same words with different labels"),
    (
        "always_hold: [{name: get_report, category: FINANCIAL}, {name: get-report, category: SYSTEM}]",
        "same words with different labels",
    ),
]


@pytest.mark.parametrize(("policy", "message"), CONTRADICTIONS)
def test_lists_that_contradict_refuse_to_load(tmp_path, policy, message):
    with pytest.raises(PolicyError, match=message):
        _use_policy(tmp_path, policy + "\n")
    # The shipped policy is still the one in force.
    assert classify_tool_call("delete_user")["risk_level"] == "CRITICAL"
    assert _passes("get_user")


def test_lists_that_only_repeat_each_other_still_load(tmp_path):
    # A namespace may be a word of a rule that does not override reads ("subscription",
    # "kubectl" in the shipped file), and the same name may be spelled twice with one label.
    _use_policy(
        tmp_path,
        """
        rules:
          auto_approve_verbs: [get, list]
          read_namespaces: [acme, billing]
          generic_namespaces: [acme]
          trailing_read_verbs: [list]
          mutations:
            - words: [billing]
              risk_level: HIGH
              category: FINANCIAL
        always_hold: [run_command, runCommand, {name: get_report, risk_level: HIGH}, {name: getReport, risk_level: HIGH}]
        always_allow: [status]
        """,
    )
    assert _passes("billing_get_invoice") and _passes("billing_invoice_list")
    assert not _passes("billing_billing_list")  # the word after the namespace still counts
    assert _passes("acme_get_user")
    assert not _passes("acme_get") and not _passes("acme_user_list")  # generic: needs verb + noun
    assert classify_tool_call("get-report") == {"action": "HOLD", "risk_level": "HIGH", "category": "GENERIC_WRITE"}


def test_state_words_of_a_custom_policy_hold_every_form(tmp_path):
    _use_policy(tmp_path, NAMES)
    for name in ("get_lock", "list_user_lock", "acme_get_lock", "acme_lock_list", "getLock", "get_lock2"):
        assert not _passes(name), name
    assert _passes("get_locks") and _passes("acme_get_user")


# 6. The same shape with the verbs main already had.


@pytest.mark.parametrize(
    "name",
    [
        "list_update",
        "list_move",
        "search_run",
        "get_update",
        "get_user_update",
        "getUpdate",
        "get-update-item",
        "get.update",
        "get/update",
        "get__update",
        "get_update2",
        "get_UPDATE",
        "getUPDATE",
        "list_push",
        "get_user_push",
        "search_move",
        "list_user_move",
        "get_merge",
        "list_user_merge",
        "get_merge_request_merge",
        "get_merge2",
        "get_run2",
        "list_run_v2",
        "read_url2",
        "list_deploy",
        "get_user_deploy",
        "list_restore",
        "search_import",
        "get_run",
        "list_run",
        "getRun",
        "list_run_job",
        "find_run_script",
        "get_archive",
        "list_start",
        "get_user_stop",
        "search_install",
        "get_pay",
        "list_buy",
        "get_sell_order",
        "get_and",
        "get_and_update",
        "get_or_update",
        "list_then_move",
        "get_user_and_run",
        "jira_list_update",
        "slack_search_run",
        "linear_getUpdate",
    ],
)
def test_a_mutation_verb_behind_an_old_read_verb_is_held(name):
    """Regression: on main too, only `override_read` words held a name that starts with
    get / list / search / read / describe, so "list_update" and "search_run" passed."""
    assert classify_tool_call(name)["action"] == "HOLD", name


def test_money_verbs_behind_a_read_verb_are_financial():
    for name in ("get_pay", "list_withdraw", "slack_get_buy", "storage_sell_list"):
        assert classify_tool_call(name) == {"action": "HOLD", "risk_level": "HIGH", "category": "FINANCIAL"}, name


@pytest.mark.parametrize(
    "name",
    [
        "get_workflow_run",
        "list_workflow_runs",
        "get_merge_request",
        "list_merge_requests",
        "getMergeRequest",
        "get-merge-request",
        "get_commit",
        "list_commits",
        "get_post",
        "read_email",
        "list_invoices",
        "get_payment_status",
        "linear_getProjectUpdates",
        "list_deployments",
        "list_imports",
    ],
)
def test_nouns_that_look_like_those_verbs_still_pass(name):
    assert _passes(name), name


# 7. What an argument points at is for the argument rules.


def test_reads_that_take_an_address_carry_a_note():
    """A name cannot show where "get_sentry_resource" goes when it is given a URL.  The
    argument rules hold a URL with a scheme; the corpus marks these tools so the next
    reader does not take "passes by name" for "safe with any argument"."""
    takes_address = {
        "get_sentry_resource",
        "get_issue_details",
        "get_issue_tag_values",
        "get_replay_details",
        "search_issue_events",
        "get_profile_details",
        "foundryextensions_knowledge_index_list",
    }
    noted = {tool["name"]: tool for server, tool in TOOLS if "address" in tool.get("note", "")}
    assert takes_address <= set(noted)
    for name in takes_address:
        assert noted[name]["class"] == "read" and "argument rules" in noted[name]["note"], name
        assert _passes(name), name  # a read by name: the argument decides
    sentry_profile = [
        tool for server, tool in TOOLS if server == "@sentry/mcp-server" and tool["name"] == "get_profile"
    ]
    assert len(sentry_profile) == 1 and "argument rules" in sentry_profile[0]["note"]


# --- Fourth review: fresh names against the seven gaps of the third ------------------------


@pytest.mark.parametrize(
    "name",
    [
        # behind `api`, the words after the read verb must name what is read
        "api_get_request",
        "api_get_endpoint",
        "api_get_path",
        "api_get_resource",
        "api_get_any",
        "api_get_raw",
        "api_get_proxy",
        "api_get_json",
        "api_get_data",
        "api_get_response",
        "api_get_v2",
        "api_get_1",
        "api_get_x",
        "api_find_all",
        "api_read_endpoint",
        "API-get-a-resource",
        "apiGetRequest",
        # an address the read is taken from, or whose content is asked for
        "get_from_url",
        "get_by_url",
        "get_content_from_url",
        "read_from_url",
        "read_from_http",
        "get_page_by_url",
        "list_from_uri",
        "get_screenshot_of_url",
        "get_metadata_of_url",
        "get_external_url_content",
        "getContentFromUrl",
        "jira_get_page_via_link",
    ],
)
def test_a_generic_get_and_a_read_from_an_address_are_held(name):
    assert not _passes(name), name


@pytest.mark.parametrize(
    "name",
    [
        "API-get-user",
        "api_get_page_content",
        "api_get_data_source",
        "api_list_requests_by_user",
        "get_project_url",
        "get_issue_url",
        "get_number_of_hosts",
        "get_customer_by_address",
        "list_pods_by_host",
        "get_endpoint",
        "list_webhooks",
        "get_content",
    ],
)
def test_the_generic_noun_and_address_rules_leave_these_reads_alone(name):
    assert _passes(name), name


def test_a_generic_namespace_of_a_custom_policy_needs_a_named_thing(tmp_path):
    _use_policy(
        tmp_path,
        """
        rules:
          auto_approve_verbs: [get, list]
          read_namespaces: [acme, rest]
          generic_namespaces: [rest]
        """,
    )
    assert _passes("acme_get_request") and _passes("rest_get_invoice_lines")
    for name in ("rest_get", "rest_get_request", "rest_list_items", "rest_get_v3", "rest_get_a", "rest_get_2_data"):
        assert not _passes(name), name


@pytest.mark.parametrize(
    "name",
    [
        "read_pem",
        "get_pfx",
        "get_p12",
        "get_privkey",
        "get_keychain_item",
        "read_keyring",
        "get_hmac",
        "get_connstr",
        "get_conn_str",
        "get_jdbc_url",
        "get_mongo_uri",
        "get_redis_url",
        "get_postgres_dsn",
        "get_temporary_url",
        "get_webhook_url",
        "get_auth_header",
        "get_auth_code",
        "get_authcode",
        "get_auth_state",
        "get_basic_auth",
        "get_verification_code",
        "get_recovery_phrase",
        "read_id_rsa",
        "get_local_storage",
        "get_localstorage",
        "get_storage_state",
        "get_envs",
        "get_saved_logins",
        "get_autofill",
        "get_sudoers",
        "get_npmrc",
        "get_pypirc",
        "get_dockercfg",
        "get_pw",
        "get_pswd",
        "get_cvv",
        "jira_get_webhook_url",
        "keyvault_cert_pem_get",
    ],
)
def test_more_read_named_tools_that_return_secrets_are_held(name):
    result = classify_tool_call(name, {})
    assert (result["action"], result["category"]) == ("HOLD", "SENSITIVE"), (name, result)
    assert RISK_ORDER[result["risk_level"]] >= RISK_ORDER["HIGH"], (name, result)


@pytest.mark.parametrize(
    "name",
    [
        "get_webhook",
        "get_auth_status",
        "get_code",
        "get_storage_account",
        "get_local_time",
        "get_redis_info",
        "get_database",
    ],
)
def test_the_new_secret_patterns_leave_these_reads_alone(name):
    assert _passes(name), name


FOURTH_REVIEW_VERBS = """
    taint untaint annotate touch suppress unsuppress reissue retag expel oust harden generalize
    sysprep heal powercycle enforce warmup kickoff rehydrate optimize tune acquire mv cp inc dec
    incrby decrby setex getset getdel lpush rpush lpop rpop zadd sadd hset unshift splice
    gql sparql jsonrpc soap grpc browse interact
""".split()


@pytest.mark.parametrize("verb", FOURTH_REVIEW_VERBS)
def test_a_verb_of_the_fourth_review_holds_every_form(verb):
    for name in (
        f"get_{verb}",
        f"list_user_{verb}",
        f"jira_get_{verb}",
        f"storage_account_{verb}_get",
        f"kv_{verb}_list",
    ):
        assert not _passes(name), name


@pytest.mark.parametrize(
    "name",
    [
        "mysql_server_killall_list",
        "storage_queue_dequeueall_list",
        "redis_cache_evictall_get",
        "functionapp_slot_swapall_get",
        "acr_image_untagall_list",
        "role_assignment_grantall_list",
        "get_killall",
        "list_dropall",
        "get_sendall",
        "getUpdateAll",
        "get_updateall",
    ],
)
def test_a_hold_word_with_all_stuck_to_it_is_found(name):
    assert not _passes(name), name


@pytest.mark.parametrize("name", ["get_firewall", "list_installs", "get_overall_status", "get_all", "list_small_items"])
def test_words_that_only_end_in_all_still_pass(name):
    assert _passes(name), name
