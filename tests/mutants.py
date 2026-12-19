"""Mutation run: remove one control at a time and check that the tests naming it fail.

Run from the repository root:  PYTHONPATH=src python tests/mutants.py

For each mutant the script replaces one exact snippet (it must occur exactly once), runs
each named test on its own, and restores the file. A mutant counts as caught only when
pytest exits with code 1 (tests failed). Exit code 2 or more means the mutant broke
collection or imports, which proves nothing, so it is reported as broken. The run fails
if any mutant survives or breaks, if the tree is not clean afterwards, or if a test whose
name starts with test_a_ to test_f_, or any test in the export, NetworkPolicy, -NP, order,
IAM user, source, GitHub, unknown-attr, trust, OIDC, Entra ID, Falco, hardening, time-bounds, estate, exit-code, egress, schema-version, ARN-field-mark, journal-size, packaging, machine-output, stays-open, docs, dead-trust, unread-group, MCP, forward, API, console, path-open, policy-variable, Google Cloud, grant-lines, unread-policy, future-change, self-owned, estate-file, member-forms or id-text files (but the
packaging test that builds the wheel), has no mutant, or any test in the ask file after the three named in ASK_BEFORE_2C. In the NetworkPolicy,
-NP, order, IAM user, source, GitHub, unknown-attr, trust, OIDC, Entra ID, Falco, hardening, time-bounds, estate, exit-code, egress, schema-version, ARN-field-mark, journal-size,
packaging, machine-output, stays-open, docs, dead-trust, unread-group, MCP, forward, API, console, path-open, policy-variable, Google Cloud, grant-lines, unread-policy, future-change, self-owned, estate-file, member-forms and id-text files every parametrized case must also have a mutant of its own.

The reviewer's week 17 mutants live in tests/mutants_week17.py, which is frozen with the
reviewer; this file runs them after its own.
"""

import ast
import hashlib
import os
import subprocess
import sys
from pathlib import Path

from mutants_week17 import MUTANTS as REVIEWER_MUTANTS

ROOT = Path(__file__).resolve().parents[1]
V2 = "src/codeguardian/v2/"
CHAIN = "tests/test_v2_chain.py"
CORE = "tests/test_v2_core.py"
ASK = "tests/test_v2_ask.py"
EXP = "tests/test_v2_export.py"
EXPORT = "src/codeguardian/export/__init__.py"
NET = "tests/test_v2_netpol.py"
NP = V2 + "netpol.py"
K8S = V2 + "collectors/k8s.py"
SHADOW = "tests/test_v2_shadow.py"
RULES = V2 + "rules.py"
CLI = V2 + "cli.py"
ORDER = "tests/test_v2_order.py"
PL = V2 + "pipeline.py"
HIST = V2 + "history.py"
USERS = "tests/test_v2_users.py"
SOURCES = "tests/test_v2_sources.py"
ASKS = V2 + "ask.py"
ASK_NEVER_RAN = "test_ask_on_a_collector_that_never_ran_notes_it_and_exits_2"
ASK_NOT_CURRENT = "test_ask_notes_a_failed_stale_or_conflicting_source_it_rests_on_and_exits_2"
ASK_FORGE = "test_ask_note_and_findings_on_a_failed_source_cannot_forge_a_line"
ASK_REFUSED = "test_ask_refused_query_exits_2_with_nothing_on_stdout_even_from_a_failed_source"
ASK_NO_MATCH = "test_ask_query_that_cannot_match_exits_2"
REPEAT_NOTED = "test_repeat_of_a_source_that_is_not_current_notes_it_and_exits_2"
REPEAT_FIRST = "test_noted_repeat_exits_2_before_a_refusal_in_the_same_ingest"
REPEAT_EVERY = "test_repeat_names_every_source_and_every_reason_that_is_not_current"
REPEAT_FAILED = "test_noted_repeat_is_named_when_another_collector_fails_in_the_same_ingest"
INGEST_CODES = "test_ingest_help_names_every_code_ingest_exits_with"
APPLIED_FAILED = "test_snapshot_applied_after_a_newer_failed_export_notes_it_and_exits_2"
APPLIED_STALE = "test_snapshot_applied_past_its_refresh_period_notes_it_and_exits_2"
APPLIED_AWS = "test_aws_snapshot_two_days_older_than_now_is_applied_with_the_stale_note"
APPLIED_ONLY = "test_one_ingest_notes_only_the_applied_source_that_is_not_current"
APPLIED_FIRST = "test_noted_applied_snapshot_exits_2_before_a_refusal_in_the_same_ingest"
APPLIED_CONFLICT = "test_conflict_at_or_after_an_applied_snapshot_is_noted_on_it"
APPLIED_FORGE = "test_applied_snapshot_note_on_a_failed_source_cannot_forge_a_line"
APPLIED_FAILS = "test_noted_applied_snapshot_is_named_when_another_collector_fails_in_the_same_ingest"
APPLIED_EVERY = "test_applied_snapshots_of_every_source_are_noted_in_the_order_findings_lists_them"
APPLIED_MIXED = "test_one_snapshot_applied_and_one_sent_again_in_one_ingest_are_each_noted_in_their_own_words"
RESTS_ON = "test_an_answer_rests_on_the_find_type_each_edge_and_each_step_end"
TYPE_SRC = "test_type_sources_name_the_collector_of_every_entity_and_edge_in_the_models"
ASK_IRSA = "test_ask_filter_on_irsa_status_rests_on_the_aws_collector_too"
ASK_EVERY_SOURCE = "test_ask_names_every_source_it_rests_on_that_is_not_current"
ASK_EVERY_REASON = "test_ask_names_every_reason_a_source_is_not_current"
ASK_FAILED = "test_ask_failed_model_call_is_no_answer_and_exits_2"
EVERY_STEP = "test_every_step_of_a_walk_adds_the_sources_of_its_far_end"
EVERY_FILTER = "test_every_filter_of_a_query_adds_the_sources_of_its_attr"
AWS = V2 + "collectors/aws.py"
GH = "tests/test_v2_github.py"
GHC = V2 + "collectors/github.py"
GH_CLASSIC = "test_classic_protection_requires_a_check_only_when_enforced_and_named"
GH_NOT_NONE = "test_a_check_setting_the_collector_does_not_read_is_not_evaluated_not_none"
GH_WP_VALUE = "test_workflow_permission_value_the_collector_does_not_read_is_not_evaluated"
GH_SHOWS = "test_part_that_could_not_be_read_opens_post_gh_005_and_shows"
GH_KEEP = "test_part_that_could_not_be_read_keeps_what_the_model_last_read"
GH_KEEP_CHECK = "test_check_setting_that_could_not_be_read_keeps_the_last_answer"
GH_REFUSED = "test_partial_or_mixed_export_is_refused_and_the_model_stands"
GH_HOSTILE = "test_text_in_a_description_or_ruleset_name_cannot_change_a_finding_or_forge_a_line"
GH_NEVER_RAN = "test_github_that_never_ran_shows_and_a_walk_elsewhere_does_not_rest_on_it"
GH_PAIRS = "test_edges_of_the_github_model_join_their_declared_pairs_and_each_pair_occurs"
GH_ROUNDTRIP = "test_export_then_ingest_gives_the_fixture_and_keeps_no_key_text"
GH_MANIFEST = "test_github_manifest_without_an_owner_or_a_readable_not_evaluated_map_is_refused"
# Slice 10c (tests/test_v2_estate_file.py): its names, here since the mutants of earlier slices
# whose anchors it moved name them too.
EF_FORM = "test_a_manifest_whose_estate_name_is_empty_or_not_text_is_refused_before_anything_is_applied"
EF_MISMATCH = "test_an_export_whose_file_is_of_another_estate_than_its_manifest_is_refused_with_exit_4"
EF_NAMES = ("empty", "half-character", "not-text", "missing")
ES_NAMED = "    return manifest.named(m, kind)\n"
# Slice 10d (tests/test_v2_gcp_member_forms.py): its file and the test that mutants of slice 10b
# name too, here since those mutants come before the slice's own.
MF = "tests/test_v2_gcp_member_forms.py"
MF_MARK = "test_a_member_of_a_form_still_not_read_marks_its_resource_and_ask_names_it_and_exits_2"
GH_USER = "test_user_account_lists_private_repositories_only_with_its_own_token"
GH_LIST = "test_failed_account_or_repository_list_stops_the_export_and_writes_nothing"
GH_ONE_REPO = "test_failed_call_on_one_repository_is_not_evaluated_and_the_export_goes_on"
GH_NO_WRITE = "test_export_runs_no_write_call_under_any_input"
GH_RUN = "test_run_refuses_a_gh_call_that_is_not_a_listed_get"
GH_DISABLED = 'test_classic_protection_that_is_not_enabled_requires_no_check'
GH_ENABLED_NONE = 'test_enabled_classic_protection_without_status_checks_requires_none'
GH_ONE_SOURCE = 'test_a_check_that_one_source_requires_holds_when_the_other_could_not_be_read'
GH_OWN_KIND = 'test_part_that_could_not_be_read_keeps_only_its_own_kind_of_child'
GH_PUBLIC_GONE = 'test_public_repository_a_listing_leaves_out_is_gone'
GH_PRIVACY = 'test_repository_whose_privacy_is_not_known_is_kept_when_a_listing_leaves_it_out'
GH_KEPT = 'test_private_repository_any_listing_leaves_out_is_kept_unconfirmed_and_goes_stale'
GH_SOURCE_LINE = 'test_github_source_line_names_what_the_export_does_not_read'
GH_ARCHIVED = 'test_archived_flag_that_is_not_true_or_false_is_unknown'
GH_PAGES = 'test_export_reads_every_page_of_a_list'
GH_MANIFEST_TEXT = 'test_not_evaluated_lines_of_a_github_manifest_cannot_forge_a_line'
# Slice 3b: each repository's OIDC subject settings and environments; values kept from an earlier read.
GH_READ = "test_subject_form_and_environments_are_read_from_the_export"
GH_CASE = "test_subject_prefix_in_another_letter_case_is_kept_as_given"
GH_FORM = "test_subject_prefix_that_does_not_fit_its_form_leaves_the_form_not_known"
GH_DEFAULT = "test_default_template_flag_that_is_not_true_or_false_is_not_known"
GH_ENV = "test_environment_value_of_another_form_is_not_evaluated"
GH_OIDC_KEPT = "test_failed_oidc_subject_keeps_the_last_values_and_is_not_evaluated"
GH_ENV_KEPT = "test_failed_environments_keep_the_last_environments_marked"
GH_UNREAD = "test_unread_parts_name_every_part_that_answered_an_error"
GH_NO_LIST = "test_environment_without_a_list_of_unread_parts_is_not_known_for_a_kept_attr"
GH_HOSTILE_3B = "test_hostile_environment_name_or_subject_prefix_cannot_forge_a_line"
GH_ENV_FIELDS = "test_export_keeps_a_field_an_environment_answer_leaves_out_out"
GH_ENV_SHORT = "test_environment_answer_one_page_short_is_that_part_not_evaluated"
# The review of slice 3b.
GH_LONG = "test_long_github_text_in_a_note_is_cut_whole_and_keeps_its_closing_quote"
GH_PRIVATE_ENV = "test_environments_of_a_private_repository_a_listing_leaves_out_are_kept"
GH_RULE_TYPES = "test_protection_rule_types_are_sorted_and_named_once"
GH_ENV_EMPTY = "test_environment_with_an_empty_name_is_that_part_not_evaluated"
FORM_CASES = ("another-owner", "another-repository", "form-flag-missing", "form-flag-not-a-flag",
              "id-not-a-number", "id-prefix-for-the-name-form", "more-after-the-prefix", "name-form-without-prefix",
              "name-prefix-for-the-id-form", "prefix-missing", "prefix-not-a-string", "more-after-the-name-prefix",
              "repository-id-not-a-number", "another-owner-in-the-id-form")
# Slice 3c: ask names a GitHub list it could not read.
GH_CHILD_PARTS = "test_child_parts_name_the_part_that_lists_each_github_child_type"
GH_ENV_UNREAD = "test_ask_for_environments_notes_a_repository_whose_environments_could_not_be_read_and_exits_2"
GH_ENV_KEPT_ASK = "test_ask_lists_environments_kept_from_an_earlier_read_and_notes_their_repository"
GH_WRITE_UNREAD = "test_ask_for_a_write_key_where_a_key_list_could_not_be_read_answers_no_rows_noted_and_exits_2"
GH_KEYS_UNREAD = "test_ask_for_deploy_keys_on_the_fixture_notes_docs_site_and_exits_2"
GH_NO_NOTE = "test_ask_that_reaches_no_list_that_could_not_be_read_gives_no_note_and_exits_0"
GH_EVERY_UNREAD = "test_ask_names_every_unread_list_of_every_type_its_walk_can_reach_in_order"
GH_NO_PARTS_LIST = "test_ask_notes_a_repository_written_with_no_list_of_unread_parts"
GH_DELETED = "test_ask_does_not_name_a_deleted_repository"
GH_HOSTILE_3C = "test_hostile_repository_name_in_an_unread_list_note_cannot_forge_a_line"
GH_NO_NAME = "test_unread_list_note_names_a_repository_with_no_name_by_its_entity_id"
GH_HELP_3C = "test_ask_help_names_an_unread_github_list_under_exit_2"
GH_LONG_NAME = "test_long_repository_name_cannot_push_the_unread_note_out_of_its_line"
GH_WALK_AT = "test_ask_walk_reaches_a_list_only_from_where_its_last_step_ended"
GH_PARTS_NOT_LIST = "test_ask_notes_a_repository_whose_list_of_unread_parts_is_not_a_list"
GH_NO_WALK_NO_LIST = "test_ask_with_no_walk_from_a_type_no_list_holds_names_no_list_whatever_could_not_be_read"
GH_NAME_NOT_TEXT = "test_unread_list_note_names_a_repository_whose_name_is_not_text_by_its_entity_id"
NO_NOTE_CASES = ("secrets", "repository-attrs", "walk-to-workflows")
UNREAD_NOTE_3C = ("        held += [f\"the {PARTS[u['part']]} of {_repository_name(store, u['repository'])} could not be read in"
                  " the\"\n                 \" last snapshot, so the answer may leave some out\" for u in result[\"unread_lists\"]]\n")
UNK_KEPT = "test_workflow_permissions_kept_from_an_earlier_read_are_listed_marked_for_write"
UNK_KEPT_EVERY = "test_every_attr_kept_from_an_earlier_read_is_listed_not_evaluated"
# Each entry of PART_ATTRS, as its line in schema.py, and the cases that need it.
PART_ENTRIES = (
    ('    ("repository", "ruleset_checks"): ("branch_rules",),\n', ["repository.ruleset_checks.branch_rules"]),
    ('    ("repository", "protection_checks"): ("branch",),\n', ["repository.protection_checks.branch"]),
    ('    ("repository", "default_branch_checks"): ("branch_rules", "branch"),\n',
     ["repository.default_branch_checks.branch_rules", "repository.default_branch_checks.branch"]),
    ('    ("repository", "default_workflow_permissions"): ("workflow_permissions",),\n',
     ["repository.default_workflow_permissions.workflow_permissions"]),
    ('    ("repository", "actions_can_approve_pull_requests"): ("workflow_permissions",),\n',
     ["repository.actions_can_approve_pull_requests.workflow_permissions"]),
    ('    ("repository", "oidc_subject_prefix"): ("oidc_subject",),\n', ["repository.oidc_subject_prefix.oidc_subject"]),
    ('    ("repository", "oidc_immutable_subject"): ("oidc_subject",),\n',
     ["repository.oidc_immutable_subject.oidc_subject"]),
    ('    ("repository", "oidc_default_template"): ("oidc_subject",),\n', ["repository.oidc_default_template.oidc_subject"]),
    ('    ("environment", "protected_branches_only"): ("environments",),\n',
     ["environment.protected_branches_only.environments"]),
    ('    ("environment", "custom_branch_policies"): ("environments",),\n',
     ["environment.custom_branch_policies.environments"]),
    ('    ("environment", "protection_rule_types"): ("environments",),\n', ["environment.protection_rule_types.environments"]),
)
KEPT_REPO_CASES = [c for _, cases in PART_ENTRIES for c in cases if c.startswith("repository.")]
KEPT_ENV_CASES = [c for _, cases in PART_ENTRIES for c in cases if c.startswith("environment.")]
EXPORT_3B = "src/codeguardian/export/__init__.py"
UNK = "tests/test_v2_unknown.py"
SCHEMA = V2 + "schema.py"
REN = V2 + "render.py"
UNK_BUCKET = "test_bucket_whose_tags_could_not_be_read_is_listed_not_evaluated_and_exits_2"
UNK_BUCKET_OPS = ("empty", "eq", "ne")
UNK_CHECKS = "test_repositories_whose_checks_could_not_be_read_are_listed_for_checks_eq_none"
UNK_WP = "test_workflow_permissions_that_could_not_be_read_are_listed_for_write"
UNK_EVERY_ATTR = "test_a_row_and_the_note_name_every_filtered_attr_that_is_not_known"
UNK_ROLE = "test_role_with_a_policy_not_read_or_not_evaluated_is_listed_for_admin_wildcard"
# Slice 6o: the lines of a Deny statement, a permissions boundary and an S3 Resource past the colon
# cannot add an action, so admin_wildcard reads only the other lines (admin_not_evaluated). Named here,
# before the older blocks whose mutants name its tests.
GL = "tests/test_v2_grant_lines.py"
GL_RESOLVE = "test_resolve_keeps_the_lines_of_a_deny_a_boundary_and_a_resource_past_the_colon_apart"
GL_WORDS = "test_a_line_that_may_hide_a_grant_is_known_by_where_it_comes_from_not_by_its_words"
GL_ROLE = "test_post_iam_001_resolves_when_the_grant_goes_beside_a_line_that_cannot_add_an_action"
GL_ASK = "test_ask_answers_a_role_with_only_such_a_line_as_known"
GL_USER = "test_post_iam_004_resolves_when_the_grant_goes_beside_a_line_that_cannot_add_an_action"
GL_GROUPS = "test_a_group_list_kept_from_an_earlier_read_still_makes_a_users_grant_not_known"
GL_RECORD = "test_a_change_record_that_cannot_be_ordered_still_makes_a_roles_grant_not_known"
GL_OLD = "test_an_entity_written_before_the_slice_reads_every_line_of_not_evaluated"
GL_PATH = "test_a_path_resolves_when_its_grant_goes_beside_a_line_that_cannot_add_an_action"
GL_UPGRADE = "test_a_model_written_before_the_slice_takes_the_lines_at_its_next_snapshot"
GL_USERS = "test_a_user_list_kept_from_an_earlier_read_still_makes_a_users_grant_not_known"
GL_APART = "    apart = {BOUNDARY} if has_boundary else set()\n"
GL_DENY_LINE = '        apart.add("Deny statements not subtracted: " + ", ".join(deny_refs))\n'
GL_HIDING = "    if hiding is not None:\n        hiding.update(markers)\n    markers |= apart\n"
GL_ADMIN = '"admin_not_evaluated": sorted(hiding | held)}'
GL_READS = '            attrs = {**attrs, "not_evaluated": attrs[ADMIN_LINES]}\n'
GL_LIST = "        if isinstance(attrs.get(ADMIN_LINES), list):\n"


def GLT(name):
    return f"{GL}::{name}"


UNK_DROP = "test_a_known_condition_that_fails_drops_an_entity_whose_other_attr_is_not_known"
UNK_WALK = "test_a_walk_from_a_bucket_not_evaluated_marks_every_row_it_reaches"
UNK_LIMIT = "test_rows_not_evaluated_count_toward_the_limit"
UNK_HOSTILE = "test_hostile_bucket_name_in_a_row_not_evaluated_cannot_forge_a_line"
UNK_HELP = "test_ask_help_names_a_row_not_evaluated_under_exit_2"
UNK_TABLE = "test_the_table_names_typed_attrs_and_each_entry_has_a_case"
UNK_CASE = "test_every_attr_a_collector_could_not_read_is_listed_not_evaluated"
UNK_COND_ADMIN = "test_role_whose_grant_of_everything_has_a_condition_is_listed_for_admin_wildcard"
UNK_KNOWN_NONE = "test_an_attr_whose_none_has_a_meaning_of_its_own_is_known"
# Slice 4: GitHub OIDC.
OD = "tests/test_v2_oidc.py"
ODM = V2 + "oidc.py"
OD_DEFAULT = "test_trust_pinned_to_the_default_branch_opens_only_while_no_status_check_is_required_on_it"
OD_PR = "test_trust_that_admits_pull_requests_opens_even_while_the_default_branch_requires_a_check"
OD_WILD = "test_wildcard_that_admits_any_branch_or_other_repositories_is_recorded_on_the_edge"
OD_EQ = "test_string_equals_reads_a_wildcard_as_itself"
OD_NOT_READ = "test_branch_tag_or_environment_whose_protection_is_not_read_keeps_the_path_open"
OD_ENV = "test_trust_pinned_to_an_environment_is_closed_only_by_its_protection"
OD_FORM = "test_condition_form_that_is_not_handled_is_not_evaluated_never_a_deny"
OD_NARROW = "test_a_deny_or_a_condition_not_evaluated_makes_an_open_gate_not_evaluated_and_the_path_stays"
OD_PROVIDER = "test_only_an_allow_of_assume_role_with_web_identity_to_the_github_provider_is_read"
OD_UNREAD = "test_a_trust_policy_that_cannot_be_read_gives_no_github_trust_and_opens_post_iam_007"
OD_SUBSET = "test_the_github_reader_leaves_a_trust_unread_only_where_the_irsa_reader_does"
OD_IRSA_ONLY = "test_a_trust_the_irsa_reader_cannot_read_is_read_by_the_github_reader_and_opens_post_iam_007"
OD_KEEP = "test_a_trust_that_cannot_be_read_keeps_the_edges_of_its_last_readable_trust_marked"
OD_NO_LIST = "test_a_repository_with_no_list_of_unread_parts_counts_as_not_read"
OD_ENV_KEPT = "test_environments_kept_from_an_earlier_read_do_not_close_the_gate"
OD_CHECKS_KEPT = "test_default_branch_checks_kept_from_an_earlier_read_do_not_close_the_gate"
OD_ID_FORM = "test_subject_in_the_id_form_admits_a_repository_whose_form_is_immutable_with_that_prefix"
OD_NAME_FORM = "test_subject_in_the_name_form_admits_nothing_of_a_repository_in_the_immutable_form"
OD_FORM_UNREAD = "test_subject_form_not_read_lets_either_form_admit_and_the_edge_says_so"
OD_FORM_KEPT = "test_subject_form_kept_from_an_earlier_read_lets_either_form_admit"
OD_CLOSED_FORM = "test_a_closed_gate_stays_closed_when_the_subject_form_was_not_read"
OD_IDS = "test_subject_in_the_id_form_whose_ids_differ_is_named_by_post_deploy_001"
OD_FEDERATED = "test_a_federated_principal_that_is_not_text_does_not_stop_the_collector"
OD_CASE = "test_repository_named_in_another_letter_case_is_not_evaluated"
OD_GROUPS = "test_two_conditions_on_sub_must_each_admit_the_repository"
OD_OUTSIDE = "test_role_that_trusts_repositories_the_model_does_not_hold_opens_post_deploy_001"
OD_ASK = "test_github_that_never_ran_is_named_by_ask_on_the_trust_and_on_deploys_to"
OD_002 = "test_unknown_sensitivity_opens_path_deploy_002_not_001"
OD_ORDER = "test_edges_follow_both_sources_in_either_order_and_go_when_the_trust_stops_admitting"
OD_PAIR = "test_edges_of_the_oidc_model_join_their_declared_pair_and_rest_on_both_collectors"
OD_LOADER = "test_loader_refuses_a_gate_test_that_could_read_not_evaluated_as_closed"
OD_HOSTILE = "test_hostile_text_in_a_subject_or_a_repository_name_cannot_forge_a_line_or_change_a_finding"
OD_MORE = "test_subject_that_goes_on_past_the_default_forms_of_a_repository_is_not_evaluated"
OD_MORE_CASES = ("branch-then-claims", "tag-then-claims", "wildcard-after-branch", "wildcard-after-repository")
OD_EVERY = "test_a_deny_for_every_principal_makes_an_open_gate_not_evaluated"
OD_OUTSIDE_UNK = "test_every_attr_a_collector_could_not_read_is_listed_not_evaluated[iam_role.github_trust_outside]"
OD_LONG = "test_a_long_name_cannot_push_the_reason_out_of_a_path_note"
OD_CHILD = "test_a_workflow_of_a_repository_does_not_decide_the_gate_of_an_environment_of_its_name"
OD_WILD_ATTR = "test_loader_takes_a_test_of_the_wildcards_of_a_deploys_to_edge"
# Lines of oidc.py that hold a quote of each kind, as mutant anchors.
OD_WILD_LINE = '                        wild.update(f"{g[' + "'wildcard'" + ']} of {full} ({subject.text})" for g in got if g["wildcard"])\n'
OD_ANY_OWNER = ('            out.add(f"repositories of any owner (trust statement {st[' + "'statement'" + ']} reads no condition'
                ' on the"\n                    " sub claim)")\n            continue')


def OT(name, case=None):
    return f"{OD}::{name}" + (f"[{case}]" if case else "")


# Each entry of UNKNOWN_ATTRS, as its line in schema.py, and the case that needs it.
UNK_ENTRIES = (
    ('("s3_bucket", "sensitive"): None,', "s3_bucket.sensitive"),
    ('("iam_policy", "document"): None,', "iam_policy.document"),
    ('("iam_role", "admin_wildcard"): UNREAD_POLICIES,', "iam_role.admin_wildcard"),
    ('("iam_user", "admin_wildcard"): UNREAD_POLICIES,', "iam_user.admin_wildcard"),
    ('("iam_role", "trust_subjects"): None,', "iam_role.trust_subjects"),
    ('("iam_role", "github_trust"): None,', "iam_role.github_trust"),
    ('("iam_role", "github_trust_outside"): None,', "iam_role.github_trust_outside"),
    ('("service_account", "irsa_status"): NOT_EVALUATED,', "service_account.irsa_status"),
    ('("network_policy", "egress_rules"): None,', "network_policy.egress_rules"),
    ('("repository", "private"): None,', "repository.private"),
    ('("repository", "archived"): None,', "repository.archived"),
    ('("repository", "default_branch"): None,', "repository.default_branch"),
    ('("repository", "ruleset_checks"): None,', "repository.ruleset_checks"),
    ('("repository", "protection_checks"): None,', "repository.protection_checks"),
    ('("repository", "default_branch_checks"): NOT_EVALUATED,', "repository.default_branch_checks"),
    ('("repository", "default_workflow_permissions"): None,', "repository.default_workflow_permissions"),
    ('("repository", "actions_can_approve_pull_requests"): None,', "repository.actions_can_approve_pull_requests"),
    ('("workflow", "state"): None,', "workflow.state"),
    ('("ruleset", "source_type"): None,', "ruleset.source_type"),
    ('("ruleset", "target"): None,', "ruleset.target"),
    ('("ruleset", "enforcement"): None,', "ruleset.enforcement"),
    ('("repository", "oidc_subject_prefix"): None,', "repository.oidc_subject_prefix"),
    ('("repository", "oidc_immutable_subject"): None,', "repository.oidc_immutable_subject"),
    ('("repository", "oidc_default_template"): None,', "repository.oidc_default_template"),
    ('("environment", "protected_branches_only"): None,', "environment.protected_branches_only"),
    ('("environment", "custom_branch_policies"): None,', "environment.custom_branch_policies"),
    ('("environment", "protection_rule_types"): None,', "environment.protection_rule_types"),
    ('("entra_tenant", "security_defaults"): None,', "entra_tenant.security_defaults"),
    ('("entra_tenant", "mfa_tenant_wide"): NOT_EVALUATED,', "entra_tenant.mfa_tenant_wide"),
    ('("entra_user", "account_enabled"): None,', "entra_user.account_enabled"),
    ('("entra_user", "user_type"): None,', "entra_user.user_type"),
    ('("entra_group", "security_enabled"): None,', "entra_group.security_enabled"),
    ('("entra_group", "assignable_to_role"): None,', "entra_group.assignable_to_role"),
    ('("entra_application", "app_id"): None,', "entra_application.app_id"),
    ('("entra_application", "long_lived_secrets"): None,', "entra_application.long_lived_secrets"),
    ('("service_principal", "app_id"): None,', "service_principal.app_id"),
    ('("service_principal", "service_principal_type"): None,', "service_principal.service_principal_type"),
    ('("service_principal", "account_enabled"): None,', "service_principal.account_enabled"),
    ('("entra_user", "privileged_roles"): None,', "entra_user.privileged_roles"),
    ('("entra_group", "privileged_roles"): None,', "entra_group.privileged_roles"),
    ('("entra_application", "privileged_roles"): None,', "entra_application.privileged_roles"),
    ('("service_principal", "privileged_roles"): None,', "service_principal.privileged_roles"),
    # Slice 6b: the marks.
    ('("entra_application", "secrets_unread"): None,', "entra_application.secrets_unread"),
    ('("entra_user", "roles_unread"): None,', "entra_user.roles_unread"),
    ('("entra_group", "roles_unread"): None,', "entra_group.roles_unread"),
    ('("entra_application", "roles_unread"): None,', "entra_application.roles_unread"),
    ('("service_principal", "roles_unread"): None,', "service_principal.roles_unread"),
    ('("entra_group", "members_unread"): None,', "entra_group.members_unread"),
    ('("repository", "unread_parts"): None,', "repository.unread_parts"),
    # Slice 6.
    ('("entra_application", "federated_credentials"): None,', "entra_application.federated_credentials"),
    ('("entra_application", "github_trust"): None,', "entra_application.github_trust"),
    ('("entra_application", "github_trust_outside"): None,', "entra_application.github_trust_outside"),
    # Slice 6e.
    ('("entra_application", "github_trust_dead"): None,', "entra_application.github_trust_dead"),
    # Slice 6k.
    ('("iam_role", "github_trust_dead"): None,', "iam_role.github_trust_dead"),
    # Review of slice 6o.
    ('("iam_role", "admin_not_evaluated"): None,', "iam_role.admin_not_evaluated"),
    ('("iam_user", "admin_not_evaluated"): None,', "iam_user.admin_not_evaluated"),
)


def T(name, file=CHAIN):
    return f"{file}::{name}"


# The loop over the sources an ingest job applied or sent again (slice 2h).
LOOP_2H = '        for name in [n for n in SNAPSHOT_ORDER if n in changes["unchanged"] or n in changes["applied"]]:'
# Slice 2h: every test of an applied snapshot whose source is not current.
APPLIED_TESTS = [T(t, SOURCES) for t in (APPLIED_FAILED, APPLIED_STALE, APPLIED_AWS, APPLIED_ONLY, APPLIED_FIRST,
                                         APPLIED_CONFLICT, APPLIED_FORGE, APPLIED_FAILS)]

# Slice 2i: a role's trust policy that cannot be read.
TR = "tests/test_v2_trust.py"
POL = V2 + "policy.py"
TR_UNREAD = "test_trust_policy_that_cannot_be_read_keeps_the_path_open_noted_and_opens_post_iam_007"
TR_READ = "test_readable_trust_policy_opens_the_path_with_no_note_and_no_post_iam_007"
TR_OTHER = "test_readable_trust_policy_that_does_not_name_the_service_account_writes_no_edge"
TR_UNNAMED = "test_role_whose_trust_cannot_be_read_and_that_no_annotation_names_opens_post_iam_007_only"
TR_ASK = "test_ask_for_trust_verified_lists_the_service_account_marked_and_exits_2"
TR_HOSTILE = "test_hostile_role_name_in_the_note_cannot_forge_a_line"
TR_TURN = "test_trust_that_turns_unreadable_and_back_moves_the_note_and_post_iam_007"
TR_FORMS = "test_readable_trust_policy_in_another_form_gives_trust_verified"
TR_EMPTY = "test_trust_policy_with_an_empty_statement_list_is_read_and_names_no_one"
TR_OP_HOSTILE = "test_hostile_operator_name_in_trust_error_cannot_forge_a_line"
TR_PERM = "test_permission_statement_that_cannot_be_read_marks_the_role_and_ingest_exits_0"
TR_EVERY = "test_every_finding_on_a_role_whose_trust_cannot_be_read_notes_it"
TR_PERM_READ = "test_well_formed_permission_policy_gives_no_marker"
TR_USER = "test_permission_statement_that_cannot_be_read_marks_the_user_and_opens_post_iam_006"
TR_RECORD = "test_change_record_with_a_statement_that_cannot_be_read_marks_the_role_and_watch_exits_0"
TR_ADMIN = "test_ask_for_admin_wildcard_false_lists_the_role_with_an_unread_statement_marked"
TR_POL_HOSTILE = "test_hostile_policy_name_in_a_statement_marker_cannot_forge_a_line"
TR_OPERATORS = ("sub-for-any-value-string-like", "sub-string-equals-ignore-case", "sub-also-under-another-operator")
TR_WILDCARDS = ("wildcard-principal", "wildcard-aws-principal", "wildcard-aws-principal-list")
TR_FIELDS = ("action-number", "action-list-number", "action-missing", "resource-number", "resource-list-number",
             "action-and-resource")
TR_NO_LIST = ("statement-null", "statement-missing", "statement-string")
TR_EDGE_NOTE = ('            pairs += [(r, {"via": "irsa", "not_evaluated": [f"trust policy of {r[' + "'attrs'" + '][' + "'arn'"
                + ']} could not be read"]})\n')


def TT(name, case=None):
    return f"{TR}::{name}" + (f"[{case}]" if case else "")


DENY_TEST = "test_default_deny_removes_the_path_and_removing_it_brings_back_the_same_finding"
DENY_FORMS = ("empty-ingress-list", "empty-selector", "label-selector", "no-policy-types")
UNHANDLED_TEST = "test_construct_that_is_not_handled_keeps_the_path_open_with_a_note"
UNHANDLED = ("bad-cidr", "end-port", "host-network", "named-port", "unknown-operator", "unknown-peer",
             "unknown-policy-type", "ambiguous-named-port", "bad-end-port", "bad-except", "bad-ingress", "bad-rule",
             "bad-selector", "except-not-a-list", "ipblock-with-selector", "no-service-ports", "service-port-unknown",
             "unknown-protocol", "unknown-service-protocol")
EXPR_TEST = "test_match_expressions_select_pods_as_the_reference_says"
IPBLOCK_TEST = "test_ipblock_of_every_address_opens_the_path_and_excepting_the_source_range_closes_it"
PORT_TEST = "test_allow_on_another_port_or_protocol_does_not_open_the_path"
LAYOUT_TEST = "test_course_layout_client_reaches_the_shop_and_outsider_and_internet_do_not"
PEER_TEST = "test_pod_selector_alone_means_the_policy_namespace_and_both_selectors_must_match"
NP_TEST = "test_policy_that_closes_the_path_gives_an_np_finding_instead"
NP_RULES = ("PATH-AI-001", "PATH-AI-002")
SWAP_TEST = "test_removing_and_restoring_the_policy_swaps_the_two_findings"
NOT_EVAL_TEST = "test_policy_that_is_not_evaluated_keeps_the_open_path_and_gives_no_np_finding"
TWIN_TEST = "test_loader_gives_each_gated_path_rule_one_twin_after_it"
FORM_TEST = "test_loader_refuses_a_networkpolicy_test_that_could_read_not_evaluated_as_closed"
FORMS = ("eq-allowed", "in-allowed", "ne-not-evaluated", "nonempty")
CLI_NP_TEST = "test_findings_list_the_np_finding_and_the_swap_from_the_command_line"
COURSE_NP = "test_course_layout_gives_an_np_finding_for_the_shop_pod_and_no_open_path"
COURSE_SWAP = "test_removing_both_shop_policies_swaps_the_findings_and_restoring_them_swaps_back"
ONLY_DENY = "test_removing_only_the_default_deny_leaves_the_np_finding_and_no_open_path"
COURSE_NOT_EVAL = "test_course_layout_policy_not_evaluated_keeps_the_open_path_and_gives_no_np_finding"
COURSE_CLI = "test_findings_list_the_course_layout_np_finding_and_the_swap_from_the_command_line"
EXPOSED_GATE = ('# the pods it closes.\n'
                'edge_where = [{ attr = "ingress_from_outside", op = "ne", value = "denied" }]\n')
NOT_CURRENT = "test_reach_from_a_failed_stale_or_conflicting_k8s_source_notes_it_and_exits_2"
NOT_CURRENT_CASES = ("conflict", "failed", "stale")
FORGE = "test_reach_note_on_a_failed_source_cannot_forge_a_line"
OTHER_CONFLICT = "test_reach_is_not_marked_by_a_conflict_of_another_source"
NOTES_TEST = "test_loader_refuses_path_rule_notes_that_are_not_a_list_of_strings"
TWIN_FRAMEWORKS = "test_twin_has_no_frameworks_even_when_its_rule_has_some"
TWIN_NOTES = "test_twin_carries_its_rule_notes_before_its_own_two"
ONLY_NE = "test_only_a_ne_denied_gate_makes_a_twin"
EVERY_ORDER = "test_every_order_of_two_snapshots_and_four_change_records_ends_the_same"
OLDER = "test_snapshot_older_than_the_last_applied_is_refused_and_changes_nothing"
PER_SOURCE = "test_refusal_is_per_collector"
SAME_TIME = "test_same_time_other_content_is_refused_and_marked_and_same_content_is_a_no_op"
REPLAY = "test_replaying_everything_changes_nothing"
NORMALISED = "test_snapshot_time_is_normalised_so_string_order_is_time_order"
INGEST = "test_ingest_says_a_snapshot_was_refused_and_exits_3"
PENDING = "test_change_record_for_a_role_not_yet_in_the_model_applies_when_a_snapshot_brings_it"
HELD = "test_detection_whose_target_is_not_in_the_model_is_held_and_decided_later"
NEVER_RAN = "test_detection_that_walks_a_collector_that_never_ran_is_held_not_passed"
DATA_TIME = "test_detection_findings_keep_their_records_in_data_time"
FEW_ORDERS = "test_a_few_orders_give_the_same_model_and_history"
AT_SNAPSHOT = "test_record_at_the_time_of_a_snapshot_counts_after_it"
REOPENED = "test_a_path_that_closes_and_opens_again_is_reopened_in_the_history"
REBUILDS = "test_history_replay_rebuilds_the_live_model_with_its_cluster_and_outside_range"
NOT_BEFORE = "test_finding_found_after_an_older_snapshot_is_not_dated_before_its_data"
LATE_DELETE = "test_path_open_from_10_00_to_10_20_shows_in_the_history_when_the_delete_arrives_first"
HIST_OUT = "test_findings_history_names_each_change_and_escapes_text"
BROKEN_OLDER = "test_broken_snapshot_older_than_the_last_good_one_changes_nothing"
AT_EITHER = "test_record_at_a_snapshots_time_counts_after_it_whichever_arrives_first"
NEWER_FAILURE = "test_newer_failed_export_still_stands_when_an_older_snapshot_arrives_after_it"
REFUSED_AGAIN = "test_a_refused_snapshot_sent_again_is_refused_again"
REPEAT = "test_snapshot_applied_before_a_newer_one_is_refused_as_older_when_sent_again"
OLDER_CONFLICT = "test_other_content_at_an_older_snapshots_time_is_still_a_conflict"
OLDER_AFTER_CONFLICT = "test_snapshot_applied_before_is_refused_as_older_even_after_a_conflict_at_its_time"
REPEAT_AFTER_FAILURE = "test_last_good_snapshot_sent_again_after_a_newer_failure_is_still_a_repeat"
CLUSTER_KEPT = "test_refused_or_failed_k8s_snapshot_leaves_the_cluster_name_the_model_uses"
CLUSTER_ESCAPED = "test_cluster_name_in_an_export_manifest_is_escaped_in_the_mismatch_error"


MUTANTS = [
    # A: each step of the path is a control.
    ("internal load balancer treated as internet-facing", V2 + "collectors/k8s.py",
     '        if str(ann.get(key, "")).lower() in internal:\n            return False',
     '        if False:\n            return False',
     [T("test_a_each_edge_on_the_path_is_needed[reachable_from]")]),
    ("Service selector ignored", V2 + "collectors/k8s.py",
     "    return bool(selector) and all(labels.get(k) == v for k, v in selector.items())",
     "    return bool(selector)",
     [T("test_a_each_edge_on_the_path_is_needed[exposes]")]),
    ("path hop require (agent on the pod) ignored", V2 + "paths.py",
     "        if not found:\n            return False, set()",
     "        if not found:\n            continue",
     [T("test_a_each_edge_on_the_path_is_needed[contains]")]),
    ("IRSA edge made without the annotation", V2 + "pipeline.py",
     '            linked = [r for r in trusting if r["attrs"]["arn"] == arn]',
     '            linked = trusting',
     [T("test_a_each_edge_on_the_path_is_needed[assumes]")]),
    ("IRSA edge made without the role trust policy", V2 + "pipeline.py",
     '            trusting = [r for r in roles\n                        if trusts_service_account(r["attrs"].get("trust_subjects") or [], a["namespace"], a["name"])]',
     '            trusting = roles',
     [T("test_a_irsa_needs_the_role_trust_to_name_the_service_account"), TT(TR_OTHER, "other-service-account")]),
    ("sensitive-bucket predicate removed from the path rule", V2 + "rules/paths.toml",
     'edge_allows = ["s3:GetObject"]\nwhere = [{ attr = "sensitive", op = "eq", value = true }]\n',
     'edge_allows = ["s3:GetObject"]\n',
     [T("test_a_each_edge_on_the_path_is_needed[has_permission]"), T("test_a_bucket_must_be_sensitive"),
      T("test_a_path_rule_crosses_domains_and_yields_one_finding")]),
    ("agent left out of the path finding's entities", V2 + "paths.py",
     "        extra |= found", "        pass",
     [T("test_a_path_rule_crosses_domains_and_yields_one_finding")]),
    ("edge_allows not checked", V2 + "paths.py",
     "    return all(any(action_matches(p, a) for p in patterns) for a in allows)", "    return True",
     [T("test_a_role_must_be_able_to_read_not_only_write_or_list")]),
    ("cycle guard removed", V2 + "paths.py",
     "            if other in nodes or not _edge_ok(hop, e) or joined(store, hop, node, other):",
     "            if not _edge_ok(hop, e) or joined(store, hop, node, other):",
     [T("test_path_walk_never_reenters_a_node", CORE)]),
    ("hop limit removed", V2 + "rules.py",
     "        _need(len(rule[\"hops\"]) <= MAX_HOPS, rule, f\"{len(rule['hops'])} hops; the limit is {MAX_HOPS}\")\n", "",
     [T("test_rule_validation_refuses_what_it_does_not_understand[rule4-limit]", CORE)]),
    ("unknown edge type accepted by the rule loader", V2 + "rules.py",
     "    _need(_is(s.get(\"edge\"), EDGE_TYPES), rule, f\"unknown edge type {s.get('edge')!r}\")\n", "",
     [T("test_rule_validation_refuses_what_it_does_not_understand[rule3-unknown edge type]", CORE)]),
    # B: the model follows events.
    ("PutRolePolicy not applied to the model", V2 + "collectors/aws.py",
     '        inline[key[len("inline:"):]] = entry["doc"]',
     '        pass',
     [T("test_b_event_opens_the_path_and_its_reversal_resolves_the_same_finding"),
      T("test_b_unreadable_policy_document_is_marked_unknown")]),
    ("path finding no longer produced is not resolved", V2 + "pipeline.py",
     '            if not unread:\n                self._resolve(old, at, changes)',
     '            if False:\n                self._resolve(old, at, changes)',
     [T("test_b_event_opens_the_path_and_its_reversal_resolves_the_same_finding"),
      T("test_b_attach_of_a_policy_the_model_holds_opens_and_detach_resolves")]),
    ("unknown policy document silently skipped", V2 + "policy.py",
     "        if doc is None:\n            unknown.append(ref)\n            continue",
     "        if doc is None:\n            continue",
     [T("test_b_attach_of_an_unknown_policy_is_marked_not_silent"),
      T("test_b_unreadable_policy_document_is_marked_unknown")]),
    ("failed CloudTrail call changes the model", V2 + "collectors/events.py",
     'if service == "iam" and name in MODEL_CHANGES and outcome == "success":',
     'if service == "iam" and name in MODEL_CHANGES:',
     [T("test_b_failed_call_does_not_change_the_model")]),
    ("event older than the snapshot applied", V2 + "pipeline.py",
     '        if ev["time"] < role["last_seen"]:', '        if False:',
     [T("test_b_event_older_than_the_snapshot_is_not_applied")]),
    ("delete and detach leave no tombstone for ordering", V2 + "pipeline.py",
     '        if last and ev["time"] < last["time"]:',
     '        if last and last["op"] in ("put", "attach") and ev["time"] < last["time"]:',
     [T("test_b_delete_then_late_put_ends_with_no_path_finding"), T("test_b_every_order_of_the_iam_changes_ends_the_same")]),
    ("changes ordered per role, not per policy", V2 + "pipeline.py",
     '        last = changes.get(key)',
     '        last = max(changes.values(), key=lambda e: e["time"], default=None)',
     [T("test_b_late_put_of_another_policy_still_applies")]),
    ("role-level time guard (the old bug)", V2 + "pipeline.py",
     '        if ev["time"] < role["last_seen"]:', '        if ev["time"] < role["observed_at"]:',
     [T("test_b_late_put_of_another_policy_still_applies"), T("test_b_every_order_of_the_iam_changes_ends_the_same")]),
    ("snapshot drops changes newer than itself", V2 + "collectors/aws.py",
     "            attrs = apply_policy_change(attrs, key, e)", "            pass",
     [T("test_b_snapshot_keeps_newer_event_changes_and_supersedes_older_ones")]),
    ("two changes at the same time applied in arrival order", V2 + "pipeline.py",
     "            return \"not_evaluated\", self._mark(role, a, ev, f\"two different changes to {key} at {ev['time']};\"\n"
     "                                                            \" order unknown, not evaluated\")",
     "            pass",
     [T("test_b_two_changes_at_the_same_time_are_marked_not_dropped")]),
    # C: detection needs the graph.
    ("declared data sources not checked", V2 + "detect.py",
     '        elif reached & bound[w["excludes"]]:\n            return None',
     '        elif False:\n            return None',
     [T("test_c_same_event_raises_nothing_when_the_graph_declares_the_bucket"),
      T("test_e_chain_results_survive_a_noisy_replay")]),
    ("actor need not run an agent", V2 + "detect.py",
     "            if not reached:\n                return None", "            pass",
     [T("test_c_control_role_entitled_to_the_bucket_raises_nothing")]),
    ("event actor not joined to the model", V2 + "pipeline.py",
     '        ev["actor"] = self._resolve_ref(hints["actor"])', '        ev["actor"] = None',
     [T("test_c_agent_role_reading_an_undeclared_bucket_alerts")]),
    ("event outcome not checked", V2 + "detect.py",
     '    if "outcome" in m and ev["outcome"] != m["outcome"]:', "    if False:",
     [T("test_c_denied_read_raises_nothing_but_is_kept")]),
    ("unresolved actor not counted as not evaluated", V2 + "detect.py",
     "    if uses_actor and actor is None:\n        return UNEVALUABLE",
     "    if False:\n        return UNEVALUABLE",
     [T("test_c_unresolved_actor_is_kept_and_counted_not_dropped")]),
    # D: correlation.
    ("findings never join an incident", V2 + "correlate.py",
     '    hits = [i for i in store.incidents("open") if _near(i, at) and key & all_entities(store, i)]',
     '    hits = []',
     [T("test_d_runtime_alert_and_cloud_events_join_one_incident")]),
    ("shared entity not required to join", V2 + "correlate.py",
     '    hits = [i for i in store.incidents("open") if _near(i, at) and key & all_entities(store, i)]',
     '    hits = [i for i in store.incidents("open") if _near(i, at)]',
     [T("test_d_unrelated_pod_alert_stays_in_its_own_incident")]),
    ("time window not checked", V2 + "correlate.py",
     "    return (seconds_between(inc[\"last_seen\"], at) <= WINDOW_SECONDS\n            and seconds_between(at, inc[\"first_seen\"]) <= WINDOW_SECONDS)",
     "    return True",
     [T("test_d_alert_outside_the_time_window_does_not_join")]),
    ("internet node used as a join key", V2 + "correlate.py",
     'HUB_TYPES = {"internet"}', "HUB_TYPES = set()",
     [T("test_internet_node_does_not_join_incidents", CORE)]),
    # E: real time.
    ("every model change re-runs every rule on every entity", V2 + "pipeline.py",
     '    def evaluate_delta(self, delta, at):\n        changes = {"opened": [], "resolved": []}\n        if not delta:\n            return changes\n',
     '    def evaluate_delta(self, delta, at):\n        return self.evaluate_all(at)\n',
     [T("test_e_event_reruns_only_the_rules_its_change_can_affect")]),
    ("path rule re-runs on every model change", V2 + "pipeline.py",
     '            if ents & delta.entity_types or edges & delta.edge_types:\n                self._path(rule, at, changes)',
     '            self._path(rule, at, changes)',
     [T("test_e_path_rule_reruns_only_when_a_type_it_follows_changes")]),
    ("posture rules re-run on entities the change did not touch", V2 + "pipeline.py",
     '            for eid, etype in delta.entities.items():\n                if etype == rule["entity"]:\n                    self._posture(rule, eid, at, changes)',
     '            if rule["entity"] in delta.entity_types:\n                for ent in self.store.entities(rule["entity"]):\n                    self._posture(rule, ent["id"], at, changes)',
     [T("test_e_event_reruns_only_the_rules_its_change_can_affect")]),
    ("duplicate events processed again", V2 + "pipeline.py",
     '        if self.store.has_event(ev["event_id"]):', '        if False:',
     [T("test_e_replaying_the_same_events_changes_nothing"),
      T("test_b_replay_after_out_of_order_changes_changes_nothing")]),
    ("a bad line stops watch", V2 + "cli.py",
     '                bad += 1\n                print(f"skipped a line that is not JSON: {exc}", file=sys.stderr)\n                continue',
     '                raise',
     [T("test_e_watch_processes_records_as_they_arrive_on_stdin")]),
    ("generator not seeded", V2 + "gen.py",
     "    rng = random.Random(seed)", "    rng = random.Random()",
     [T("test_e_generator_is_deterministic")]),
    # F: the model explains; response is a dry-run catalog.
    ("model's status applied to the store", V2 + "explain.py",
     '            texts[fid] = (_text(entry["explanation"], MAX_TEXT), _text(entry["next_step"], MAX_TEXT))',
     '            texts[fid] = (_text(entry["explanation"], MAX_TEXT), _text(entry["next_step"], MAX_TEXT))\n'
     '            if entry.get("status"):\n                store.put_finding({**stored[fid], "status": entry["status"]})',
     [T("test_f_model_answer_is_joined_by_id_and_cannot_change_anything"),
      T("test_f_planted_text_changes_no_finding_incident_or_plan")]),
    ("unknown finding ID not dropped", V2 + "explain.py",
     "            if fid not in stored or fid in texts:", "            if fid in texts:",
     [T("test_f_model_answer_is_joined_by_id_and_cannot_change_anything")]),
    ("action outside the catalog accepted", V2 + "respond.py",
     "    if spec is None:\n        raise ActionError(f\"action {action_id!r} is not in the catalog\")",
     "    if spec is None:\n        return {\"action_id\": action_id, \"params\": dict(params)}",
     [T("test_f_unknown_action_is_refused"), T("test_f_model_answer_is_joined_by_id_and_cannot_change_anything")]),
    ("model action may name a role outside the incident", V2 + "respond.py",
     '        if role is None:\n            raise ActionError(f"{a[\'action_id\']} names a role outside this incident")',
     '        if role is None:\n            return a',
     [T("test_f_model_answer_is_joined_by_id_and_cannot_change_anything")]),
    ("parameter patterns not checked", V2 + "respond.py",
     "        if not isinstance(params[name], str) or not pattern.fullmatch(params[name]):",
     "        if not isinstance(params[name], str):",
     [T("test_f_hostile_parameters_are_refused[params0]"), T("test_f_hostile_parameters_are_refused[params1]")]),
    ("extra parameters accepted", V2 + "respond.py",
     "    if not isinstance(params, dict) or set(params) != set(spec[\"params\"]):",
     "    if not isinstance(params, dict) or not set(spec[\"params\"]) <= set(params):",
     [T("test_f_hostile_parameters_are_refused[params2]")]),
    ("plan skips parameter checks", V2 + "respond.py",
     "            step = check_action(action_id, params)",
     "            step = {\"action_id\": action_id, \"params\": dict(params)}",
     [T("test_f_hostile_name_from_the_environment_never_reaches_a_plan")]),
    ("quarantine manifest selects by environment text", V2 + "respond.py",
     '        f"      {QUARANTINE_LABEL}: \\"true\\"\\n"', '        f"      app: {pod}\\n"',
     [T("test_f_plan_is_a_catalog_dry_run_with_exact_text")]),
    ("renderer does not escape", V2 + "render.py",
     "from ..render import safe as markdown_safe\n", "def markdown_safe(text, limit=1500):\n    return str(text)[:limit]\n",
     [T("test_f_rendered_output_escapes_planted_and_model_text"),
      T("test_policy_names_and_selector_text_cannot_change_a_finding_or_forge_a_line", NET)]),
    ("a code path that runs a command", V2 + "respond.py",
     "import re\nimport shlex\n", "import re\nimport shlex\nimport subprocess\n",
     [T("test_f_no_code_path_executes_anything")]),
    ("logic reads the wall clock", V2 + "pipeline.py",
     '        ev["ingested_at"] = self.clock.now()',
     '        from datetime import datetime\n        ev["ingested_at"] = datetime.now().isoformat()',
     [T("test_f_logic_reads_time_only_from_the_data_or_the_injected_clock")]),
    ("model's action_id used before its type is checked", V2 + "respond.py",
     "    spec = CATALOG.get(action_id) if isinstance(action_id, str) else None",
     "    spec = CATALOG.get(action_id)",
     [T("test_f_model_values_of_the_wrong_type_are_dropped_not_fatal")]),
    # Collectors fail loudly; stale is not safe.
    ("collector failure recorded as success", V2 + "pipeline.py",
     "                    self.store.record_source(name, False, at, str(exc))\n                    errors.append(str(exc))",
     "                    self.store.record_source(name, True, at)",
     [T("test_bad_k8s_input_fails_loudly_and_marks_facts_stale[{}]", CORE)]),
    ("failed source does not make facts stale", V2 + "store.py",
     '        if health is None or health["status"] != "ok":\n            return True',
     '        if health is None:\n            return True',
     [T("test_bad_k8s_input_fails_loudly_and_marks_facts_stale[not json]", CORE)]),
    ("k8s shape check removed, so a wrong file sweeps the model", V2 + "collectors/k8s.py",
     '    need(isinstance(data, dict) and isinstance(data.get("items"), list), "k8s",\n         "expected `kubectl get ... -o json` output with items")\n',
     '    data = data if isinstance(data, dict) and isinstance(data.get("items"), list) else {"items": []}\n',
     [T("test_bad_k8s_input_fails_loudly_and_marks_facts_stale[{}]", CORE)]),
    ("untagged buckets accepted", V2 + "collectors/aws.py",
     '        need(ok, "aws s3 tags", f"no tagging output for bucket {name!r}; tags were not collected")\n',
     '        tags.setdefault(name, {"TagSet": []})\n',
     [T("test_missing_bucket_tags_refuse_the_snapshot", CORE)]),
    # ask (stretch): the model's query is checked before it runs.
    ("ask accepts unknown query keys", V2 + "ask.py",
     "    if extra:\n        raise QueryError(f\"unknown query keys {sorted(extra)}\")", "    pass",
     [T("test_ask_refuses_malformed_and_out_of_schema_queries[query2]", ASK)]),
    ("ask skips the condition check", V2 + "ask.py",
     "        for c in where:\n            R._cond(c, {\"id\": \"query\"}, q[\"find\"])", "        pass",
     [T("test_ask_refuses_malformed_and_out_of_schema_queries[query4]", ASK),
      T("test_ask_refuses_malformed_and_out_of_schema_queries[query5]", ASK)]),
    ("ask uses the entity type before its type is checked", V2 + "ask.py",
     '    if not isinstance(q.get("find"), str) or q["find"] not in ENTITY_TYPES:',
     '    if q.get("find") not in ENTITY_TYPES:',
     [T("test_ask_refuses_malformed_and_out_of_schema_queries[query9]", ASK)]),
    # iam-users: users and groups, and a source line that names what the model does not read.
    ("user section left out of the collector", AWS,
     'SECTIONS = (("GroupDetailList", _groups), ("UserDetailList", _users))', 'SECTIONS = (("GroupDetailList", _groups),)',
     [T("test_user_with_administrator_access_opens_a_finding_and_a_scoped_user_does_not", USERS), T("test_source_line_names_what_the_model_does_not_read[access-keys]", USERS)]),
    ("group section left out of the collector", AWS,
     'SECTIONS = (("GroupDetailList", _groups), ("UserDetailList", _users))', 'SECTIONS = (("UserDetailList", _users),)',
     [T("test_group_policies_reach_their_members_and_no_one_else", USERS), T("test_user_in_a_group_the_model_does_not_hold_has_permissions_not_fully_known", USERS)]),
    ("group inline policies not given to members", AWS,
     '        pols += [(f"group:{name}:inline:{n}", d) for n, d in sorted((g["attrs"].get("inline_policies") or {}).items())]',
     "        pass", [T("test_group_policies_reach_their_members_and_no_one_else", USERS)]),
    ("group managed policies not given to members", AWS,
     '            pols.append((f"group:{name}:{arn}", p["attrs"].get("document") if p else None))', "            pass",
     [T("test_group_policies_reach_their_members_and_no_one_else", USERS)]),
    ("group the model does not hold reads as no policy", AWS,
     '            pols.append((f"group:{name}", None))', "            pass", [T("test_user_in_a_group_the_model_does_not_hold_has_permissions_not_fully_known", USERS)]),
    ("user permissions boundary not read", AWS,
     '                 "permissions_boundary": (u.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")}',
     '                 "permissions_boundary": None}', [T("test_user_with_a_permissions_boundary_is_marked_not_evaluated", USERS)]),
    ("user with no inline policy list refused", AWS,
     "                 and isinstance(e.get(pol_key, []), list) and isinstance(e.get(\"AttachedManagedPolicies\", []), list)",
     "                 and isinstance(e.get(pol_key), list) and isinstance(e.get(\"AttachedManagedPolicies\", []), list)",
     [T("test_user_entry_without_policy_lists_is_read_as_aws_sends_it", USERS)]),
    ("user policy list not checked", AWS,
     "                 and isinstance(e.get(pol_key, []), list) and isinstance(e.get(\"AttachedManagedPolicies\", []), list)",
     "                 and isinstance(e.get(\"AttachedManagedPolicies\", []), list)", [T("test_user_entry_without_policy_lists_is_read_as_aws_sends_it", USERS)]),
    ("missing user list not named", AWS,
     '    out = [f"{LABELS[k]} (not in the export)" for k in ("UserDetailList", "GroupDetailList") if k not in iam]',
     "    out = []", [T("test_source_line_names_what_the_model_does_not_read[no-user-list]", USERS)]),
    ("other unread lists not named", AWS,
     '    out += [f"{len(v)} {LABELS.get(k, k)}" for k, v in sorted(iam.items())\n            if k not in read and isinstance(v, list) and v]',
     "    out += []", [T("test_source_line_names_what_the_model_does_not_read[other-list]", USERS)]),
    ("access keys not named as unread", AWS,
     "    if users:\n        out.append(", "    if False:\n        out.append(", [T("test_source_line_names_what_the_model_does_not_read[access-keys]", USERS)]),
    ("source line drops the unread list", V2 + "render.py",
     "        if unread:\n            parts.append(", "        if False:\n            parts.append(",
     [T("test_source_line_names_what_the_model_does_not_read[access-keys]", USERS), T("test_source_line_names_what_the_model_does_not_read[no-user-list]", USERS), T("test_source_line_names_what_the_model_does_not_read[other-list]", USERS)]),
    ("source line names unread parts when there are none", V2 + "render.py",
     "        if unread:\n            parts.append(", "        if True:\n            parts.append(",
     [T("test_source_line_names_what_the_model_does_not_read[nothing-unread]", USERS)]),
    ("user written under another source, so a later snapshot never sweeps it", AWS,
     '        if store.upsert_entity(uid, "iam_user", attrs, {"tags": _tags(u.get("Tags"))}, SOURCE, at):',
     '        if store.upsert_entity(uid, "iam_user", attrs, {"tags": _tags(u.get("Tags"))}, "aws.users", at):',
     [T("test_user_gone_from_the_next_snapshot_is_deleted_and_its_finding_resolves", USERS)]),
    ("user admin rule checks roles", V2 + "rules/posture.toml",
     'entity = "iam_user"\nwhere = [{ attr = "admin_wildcard"', 'entity = "iam_role"\nwhere = [{ attr = "admin_wildcard"',
     [T("test_user_with_administrator_access_opens_a_finding_and_a_scoped_user_does_not", USERS)]),
    ("user unknown-document rule checks roles", V2 + "rules/posture.toml",
     'entity = "iam_user"\nwhere = [{ attr = "unknown_policy_documents"',
     'entity = "iam_role"\nwhere = [{ attr = "unknown_policy_documents"', [T("test_user_in_a_group_the_model_does_not_hold_has_permissions_not_fully_known", USERS)]),
    ("user not-evaluated rule checks roles", V2 + "rules/posture.toml",
     'entity = "iam_user"\nwhere = [{ attr = "not_evaluated"', 'entity = "iam_role"\nwhere = [{ attr = "not_evaluated"',
     [T("test_user_with_a_permissions_boundary_is_marked_not_evaluated", USERS)]),
    ("has_permission from a user missing from the edge meanings", V2 + "schema.py",
     '(("iam_role", "s3_bucket"), ("iam_user", "s3_bucket"))', '(("iam_role", "s3_bucket"),)', [T("test_user_with_administrator_access_opens_a_finding_and_a_scoped_user_does_not", USERS)]),
    ("finding's primary entity printed unescaped", V2 + "render.py",
     "f\"  id {f['finding_id']}; primary {safe(f['primary_entity'], 300)}\"",
     "f\"  id {f['finding_id']}; primary {f['primary_entity']}\"", [T("test_user_arn_from_the_export_cannot_forge_a_finding_line", USERS)]),
    ("model file left readable by others", V2 + "store.py",
     "                os.fchmod(fd, 0o600)", "                pass", [T("test_model_database_file_is_readable_by_its_owner_only", USERS),
                                                              T("test_store_refuses_a_link_and_opens_a_file_or_a_new_path_owner_only", "tests/test_v2_exit_codes.py")]),
    ("cannot-match warning names one of the types the walk is at", V2 + "ask.py",
     '            here = " or ".join(sorted(at))', "            here = sorted(at)[0]",
     [T("test_cannot_match_warning_names_every_type_the_walk_is_at", USERS)]),
    ("model file not created owner-only first", V2 + "store.py",
     "                fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | (os.O_CREAT if create else 0), 0o600)",
     "                fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW, 0o600)", [T("test_model_database_file_is_readable_by_its_owner_only", USERS),
                                                                              T("test_store_refuses_a_link_and_opens_a_file_or_a_new_path_owner_only", "tests/test_v2_exit_codes.py")]),
    # iam-users review of 2026-11-24: faults found by input, and controls that had no test.
    ("user finding drops what the resolver did not evaluate", V2 + "posture.py",
     '    notes += ent["attrs"].get("not_evaluated", []) if ent["type"] in NOTED else []',
     '    notes += ent["attrs"].get("not_evaluated", []) if ent["type"] == "iam_role" else []',
     [T("test_user_finding_names_what_the_resolver_could_not_read", USERS)]),
    ("user finding drops the documents the model does not hold", V2 + "posture.py",
     '    unknown = ent["attrs"].get("unknown_policy_documents") if ent["type"] in PRINCIPALS else None',
     '    unknown = ent["attrs"].get("unknown_policy_documents") if ent["type"] == "iam_role" else None',
     [T("test_user_finding_names_what_the_resolver_could_not_read", USERS)]),
    ("a group's managed policy the model does not hold read as empty", AWS,
     '            pols.append((f"group:{name}:{arn}", p["attrs"].get("document") if p else None))',
     '            pols.append((f"group:{name}:{arn}", p["attrs"].get("document") if p else {}))',
     [T("test_user_finding_names_what_the_resolver_could_not_read", USERS)]),
    ("a user resolved again only when its own entry changed", AWS,
     '            delta.entity(uid, "iam_user")\n        seen.add(uid)\n        principals.append(uid)',
     '            delta.entity(uid, "iam_user")\n            principals.append(uid)\n        seen.add(uid)',
     [T("test_member_is_flagged_when_only_its_group_changes_in_a_later_snapshot", USERS)]),
    ("users resolved before the sweep", AWS,
     '    store.set_setting(f"unread:{SOURCE}", json.dumps(unread(data["iam"], read)))\n',
     '    store.set_setting(f"unread:{SOURCE}", json.dumps(unread(data["iam"], read)))\n'
     "    for uid in users:\n        delta.merge(recompute_role(store, uid, at, SOURCE))\n    users = []\n",
     [T("test_next_snapshot_drops_a_bucket_and_a_group_and_moves_a_group", USERS)]),
    ("group gone from the export never swept", AWS,
     '            delta.entity(gid, "iam_group")\n        seen.add(gid)',
     '            delta.entity(gid, "iam_group")\n        seen.add(gid)\n'
     "        store.db.execute(\"UPDATE entities SET source='kept' WHERE id=?\", (gid,))",
     [T("test_next_snapshot_drops_a_bucket_and_a_group_and_moves_a_group", USERS)]),
    ("group names not checked as strings", AWS,
     "                 and all(isinstance(g, str) for g in e.get(\"GroupList\", [])),", "             ,",
     [T("test_malformed_entry_refuses_the_snapshot_and_the_model_stands", USERS)]),
    ("user or group ARN not checked as a string", AWS,
     '            need(isinstance(e, dict) and isinstance(e.get(name_key), str) and isinstance(e.get("Arn"), str)',
     '            need(isinstance(e, dict) and isinstance(e.get(name_key), str)',
     [T("test_malformed_entry_refuses_the_snapshot_and_the_model_stands", USERS)]),
    ("entry listed twice read as one", AWS,
     '    need(arn not in arns, "aws iam", f"{key} lists {arn!r} twice")', "    pass",
     [T("test_malformed_entry_refuses_the_snapshot_and_the_model_stands", USERS)]),
    ("inline policy entry not checked as an object with a name", AWS,
     "    need(all(isinstance(n, str) for n in names), \"aws iam\",", "    need(True, \"aws iam\",",
     [T("test_malformed_entry_refuses_the_snapshot_and_the_model_stands", USERS)]),
    ("two inline policies of one name read as one", AWS,
     '    need(len(set(names)) == len(names), "aws iam",', '    need(True, "aws iam",',
     [T("test_malformed_entry_refuses_the_snapshot_and_the_model_stands", USERS)]),
    ("attached policy entry not checked", AWS,
     '    need(all(isinstance(p, dict) and isinstance(p.get("PolicyArn"), str) for p in e.get("AttachedManagedPolicies") or []),',
     "    need(True,", [T("test_malformed_entry_refuses_the_snapshot_and_the_model_stands", USERS)]),
    ("boundary not checked as an object", AWS,
     '    need(isinstance(e.get("PermissionsBoundary") or {}, dict), "aws iam",', '    need(True, "aws iam",',
     [T("test_malformed_entry_refuses_the_snapshot_and_the_model_stands", USERS)]),
    ("managed policy listed twice read as one", AWS,
     "        need(p[\"Arn\"] not in policies, \"aws iam\", f\"Policies lists {p['Arn']!r} twice\")", "        pass",
     [T("test_malformed_entry_refuses_the_snapshot_and_the_model_stands", USERS)]),
    ("role entries not checked", AWS,
     '        _check_entry("RoleDetailList", r, "RolePolicyList", roles)', "        pass",
     [T("test_malformed_entry_refuses_the_snapshot_and_the_model_stands", USERS)]),
    ("user and group entries not checked", AWS,
     "            _check_entry(key, e, pol_key, arns)", "            pass",
     [T("test_malformed_entry_refuses_the_snapshot_and_the_model_stands", USERS)]),
    ("one page of a longer listing read as the whole account", AWS,
     '    need(not any(iam.get(k) for k in ("IsTruncated", "Marker", "NextToken")), "aws iam",',
     '    need(True, "aws iam",', [T("test_one_page_of_a_longer_listing_is_refused_and_nothing_is_swept", USERS)]),
    ("only IsTruncated marks one page", AWS,
     '    need(not any(iam.get(k) for k in ("IsTruncated", "Marker", "NextToken")), "aws iam",',
     '    need(not any(iam.get(k) for k in ("IsTruncated",)), "aws iam",',
     [T("test_one_page_of_a_longer_listing_is_refused_and_nothing_is_swept", USERS)]),
    ("user admin rule below its role twin's severity", V2 + "rules/posture.toml",
     'id = "POST-IAM-004"\nversion = 1\nkind = "posture"\nseverity = "high"',
     'id = "POST-IAM-004"\nversion = 1\nkind = "posture"\nseverity = "medium"',
     [T("test_user_rules_have_the_severity_and_test_of_their_role_twins", USERS)]),
    ("user unknown-document rule below its role twin's severity", V2 + "rules/posture.toml",
     'id = "POST-IAM-005"\nversion = 1\nkind = "posture"\nseverity = "medium"',
     'id = "POST-IAM-005"\nversion = 1\nkind = "posture"\nseverity = "low"',
     [T("test_user_rules_have_the_severity_and_test_of_their_role_twins", USERS)]),
    ("user not-evaluated rule below its role twin's severity", V2 + "rules/posture.toml",
     'id = "POST-IAM-006"\nversion = 1\nkind = "posture"\nseverity = "medium"',
     'id = "POST-IAM-006"\nversion = 1\nkind = "posture"\nseverity = "low"',
     [T("test_user_rules_have_the_severity_and_test_of_their_role_twins", USERS)]),
    ("unread note only on a source line that reads ok", V2 + "render.py",
     '        unread = json.loads(store.setting(f"unread:{name}") or "[]") if s is not None else []',
     '        unread = json.loads(store.setting(f"unread:{name}") or "[]") if s is not None and s["status"] == "ok"'
     " else []", [T("test_source_line_keeps_the_unread_note_when_the_source_failed_or_is_stale", USERS)]),
    ("language names an end type twice", V2 + "ask.py",
     '    return " or ".join(dict.fromkeys(types))', '    return " or ".join(types)',
     [T("test_user_with_administrator_access_opens_a_finding_and_a_scoped_user_does_not", USERS)]),
    ("cannot-match warning names only the first pair of types", V2 + "render.py",
     "for a, b in joins) if joins", "for a, b in joins[:1]) if joins",
     [T("test_cannot_match_warning_names_every_pair_of_types_the_edge_joins", USERS)]),
    ("empty unread lists named", AWS,
     "            if k not in read and isinstance(v, list) and v]", "            if k not in read and isinstance(v, list)]",
     [T("test_source_line_names_what_the_model_does_not_read[empty-other-list]", USERS)]),
    # ask-edges: an empty answer from a step no edge can take does not read as "none".
    ("empty answer never checked for a step that cannot match", V2 + "ask.py",
     '    if not rows and q["related"]:', "    if False:",
     [T("test_ask_says_when_a_query_cannot_match_so_an_empty_answer_does_not_read_as_none", ASK), T("test_ask_note_from_the_model_cannot_forge_a_row_or_hide_the_warning", ASK)]),
    ("cannot-match check ignores the entity types", V2 + "ask.py",
     '            if a["type"] in at and (to is None or b["type"] == to):', "            if True:",
     [T("test_ask_says_when_a_query_cannot_match_so_an_empty_answer_does_not_read_as_none", ASK)]),
    ("cannot-match check walks every edge out", V2 + "ask.py",
     '        near, far = ("src", "dst") if s["dir"] == "out" else ("dst", "src")',
     '        near, far = ("src", "dst")',
     [T("test_ask_empty_answer_from_a_filter_has_no_warning[typed]", ASK), T("test_ask_empty_answer_from_a_filter_has_no_warning[any-type]", ASK)]),
    ("walk after a step with no type requires a type", V2 + "ask.py",
     "        at = reached\n", "        at = {to}\n",
     [T("test_ask_empty_answer_from_a_filter_has_no_warning[after-any-type]", ASK)]),
    ("edge to an entity not in the model counted", V2 + "ask.py",
     "            if a is None or b is None:\n                continue\n", "",
     [T("test_ask_edge_to_an_entity_the_model_does_not_hold_is_not_counted", ASK)]),
    ("step with no type treated as a type", V2 + "ask.py",
     '(to is None or b["type"] == to)', 'b["type"] == to',
     [T("test_ask_empty_answer_from_a_filter_has_no_warning[any-type]", ASK)]),
    ("cannot-match check stays on the find type", V2 + "ask.py",
     "        at = reached\n", "        pass\n",
     [T("test_ask_names_the_step_that_cannot_match_in_a_longer_walk", ASK)]),
    ("cannot-match warning not printed", V2 + "render.py",
     '    if gap:\n        joins = gap["joins"]', '    if False:\n        joins = gap["joins"]',
     [T("test_ask_says_when_a_query_cannot_match_so_an_empty_answer_does_not_read_as_none", ASK), T("test_ask_note_from_the_model_cannot_forge_a_row_or_hide_the_warning", ASK)]),
    ("edge with no collector reported as joining types", V2 + "render.py",
     "            else \"no collector writes this edge yet\"", "            else \"nothing\"",
     [T("test_ask_says_when_a_query_cannot_match_so_an_empty_answer_does_not_read_as_none", ASK)]),
    ("language sends edge names without meanings", V2 + "ask.py",
     '        edges[t] = {"means": means, "from": _either(p[0] for p in pairs), "to": _either(p[1] for p in pairs)} \\\n'
     "            if pairs else {\"means\": means}",
     "        edges[t] = {}",
     [T("test_ask_language_gives_each_edge_its_meaning_and_the_types_the_collectors_join", ASK)]),
    ("edge meaning names other ends than the collector writes", V2 + "schema.py",
     '" IAM permission and not a read seen in logs", (("tool", "s3_bucket"),)),',
     '" IAM permission and not a read seen in logs", (("iam_role", "s3_bucket"),)),',
     [T("test_ask_language_gives_each_edge_its_meaning_and_the_types_the_collectors_join", ASK)]),
    ("model note printed unescaped", V2 + "render.py",
     "f\"Note: {safe(result.get('note', ''), 500)}\"", "f\"Note: {result.get('note', '')}\"",
     [T("test_ask_note_from_the_model_cannot_forge_a_row_or_hide_the_warning", ASK)]),
    # ask-edges review: each fault and each control with no test that the review found.
    ("characters that are not printable reach the terminal", V2 + "render.py",
     '    return markdown_safe("".join(c for c in str(text) if c.isprintable() or c.isspace()), limit)',
     "    return markdown_safe(str(text), limit)",
     [T("test_ask_note_from_the_model_cannot_forge_a_row_or_hide_the_warning", ASK)]),
    ("no rows printed with the cannot-match warning", V2 + "render.py",
     'or ([] if result.get("cannot_match") else ["- no rows"])', 'or ["- no rows"]',
     [T("test_ask_says_when_a_query_cannot_match_so_an_empty_answer_does_not_read_as_none", ASK),
      T("test_ask_after_a_step_with_no_type_checks_the_types_that_step_reaches", ASK),
      T("test_ask_warns_when_the_filter_matches_nothing_and_a_step_cannot_match", ASK)]),
    ("after a step with no type the walk may be at any type", V2 + "ask.py",
     "        at = reached\n", "        at = reached if to else set(ENTITY_TYPES)\n",
     [T("test_ask_after_a_step_with_no_type_checks_the_types_that_step_reaches", ASK)]),
    ("warning names the find type after a step with no type", V2 + "ask.py",
     '            here = " or ".join(sorted(at))\n', '            here = q["find"]\n',
     [T("test_ask_after_a_step_with_no_type_checks_the_types_that_step_reaches", ASK)]),
    ("warning names an in step against the edge direction", V2 + "ask.py",
     '            src, dst = (here, to) if s["dir"] == "out" else (to, here)\n', "            src, dst = (here, to)\n",
     [T("test_ask_warning_names_an_in_step_in_the_edge_direction", ASK)]),
    ("warning drops the any-type fallback for the start of an edge", V2 + "ask.py",
     '"from": src or "any type"', '"from": src',
     [T("test_ask_warning_names_an_in_step_in_the_edge_direction", ASK)]),
    ("cannot-match check skipped when the filter matched nothing", V2 + "ask.py",
     '    if not rows and q["related"]:\n', '    if not rows and q["related"] and matches:\n',
     [T("test_ask_warns_when_the_filter_matches_nothing_and_a_step_cannot_match", ASK)]),
    ("edge whose start entity is not in the model counted", V2 + "ask.py",
     "            if a is None or b is None:\n", "            if b is None:\n",
     [T("test_ask_counts_only_live_edges_whose_two_ends_are_live", ASK)]),
    ("deleted edges counted by the cannot-match check", V2 + "ask.py",
     "        for e in store.edges(etype=etype):\n", "        for e in store.edges(etype=etype, include_deleted=True):\n",
     [T("test_ask_counts_only_live_edges_whose_two_ends_are_live", ASK)]),
    ("skipped NotAction statement leaves no marker", V2 + "policy.py",
     '                markers.add(f"{where}: NotAction/NotResource not evaluated")', "                pass",
     [T("test_skipped_statement_is_a_visible_finding_not_a_silent_deny", CORE)]),
    ("source that never ran shown as ok", V2 + "render.py",
     '    if s is None:\n        return f"source {name}: NEVER RUN.',
     '    if s is None:\n        return f"source {name}: ok", True\n        return f"source {name}: NEVER RUN.',
     [T("test_first_run_failure_reports_failed_not_empty", CORE), T(ASK_NEVER_RAN, SOURCES)]),
    ("source past its refresh period shown as ok", V2 + "render.py",
     '    elif seconds_between(s["last_success"], now) > period:',
     '    elif False:',
     [T("test_source_past_its_refresh_period_is_shown_stale", CORE), T(f"{NOT_CURRENT}[stale]", SHADOW),
      T(f"{ASK_NOT_CURRENT}[stale]", SOURCES),
      T(f"{REPEAT_NOTED}[stale]", SOURCES)]),
    # Export: read-only, and missing knowledge is not safe.
    ("export runs commands that are not on the read-only list", EXPORT,
     "    if not allowed(argv):", "    if False:",
     [T(f"test_run_refuses_any_command_that_is_not_a_listed_read[argv{n}]", EXP) for n in range(5)]),
    ("failure on a bucket's tags recorded as no tags", EXPORT,
     '        return {"Error": {"Code": exc.error_code or "Failed", "Message": exc.stderr.strip()[:300]}}',
     '        return {"TagSet": []}',
     [T("test_access_denied_on_one_bucket_is_not_evaluated_not_untagged", EXP),
      T("test_other_failures_on_a_bucket_are_not_evaluated[answer0-SlowDown]", EXP),
      T("test_other_failures_on_a_bucket_are_not_evaluated[answer2-Failed]", EXP),
      T("test_other_failures_on_a_bucket_are_not_evaluated[answer3-Timeout]", EXP)]),
    ("bucket tags that are not JSON recorded as no tags", EXPORT,
     '        return {"Error": {"Code": "BadOutput", "Message": str(exc)[:300]}}', '        return {"TagSet": []}',
     [T("test_other_failures_on_a_bucket_are_not_evaluated[answer1-BadOutput]", EXP)]),
    ("IAM failure does not stop the export", EXPORT,
     '    iam = run_json(["aws", "iam", "get-account-authorization-details", "--output", "json"], "IAM")',
     '    try:\n        iam = run_json(["aws", "iam", "get-account-authorization-details", "--output", "json"], "IAM")\n'
     '    except ExportError:\n        iam = {"RoleDetailList": []}',
     [T("test_iam_failure_fails_the_export_and_leaves_no_file[iam-denied]", EXP),
      T("test_iam_failure_fails_the_export_and_leaves_no_file[iam-truncated]", EXP)]),
    ("output that is not JSON read as empty", EXPORT,
     '        raise ExportError(f"{what}: the output is not complete JSON ({exc})") from exc',
     '        return {"RoleDetailList": [], "Buckets": [], "items": [], "TagSet": []}',
     [T("test_iam_failure_fails_the_export_and_leaves_no_file[iam-truncated]", EXP),
      T("test_failed_export_leaves_an_earlier_export_whole", EXP)]),
    ("a command's exit status ignored", EXPORT,
     "    if proc.returncode != 0:", "    if False:",
     [T("test_kubectl_failure_fails_the_export_and_leaves_no_file", EXP)]),
    ("git work tree not checked", EXPORT, "    root = _git_root(out)", "    root = None",
     [T("test_export_refuses_a_path_git_would_commit", EXP)]),
    ("export files readable by others", EXPORT, "            os.chmod(tmp, 0o600)", "            os.chmod(tmp, 0o644)",
     [T("test_files_are_private", EXP)]),
    ("pod env values kept", EXPORT, '                    env["value"] = "<removed by export>"', "                    pass",
     [T("test_k8s_export_keeps_no_env_values_or_last_applied_config", EXP)]),
    ("a write command added to the read-only list", EXPORT,
     '    ("git", "check-ignore"),\n)', '    ("git", "check-ignore"),\n    ("aws", "iam", "put-role-policy"),\n)',
     [T("test_the_read_only_list_holds_only_reads", EXP)]),
    ("kubectl context not pinned", EXPORT,
     '["kubectl", "get", K8S_KINDS, "-A", "-o", "json", "--context", context]',
     '["kubectl", "get", K8S_KINDS, "-A", "-o", "json"]',
     [T("test_every_command_the_export_ran_is_a_read", EXP)]),
    ("a second place that starts a process", EXPORT,
     "    for p in [path, *path.parents]:",
     "    subprocess.run([\"true\"])\n    for p in [path, *path.parents]:",
     [T("test_only_run_starts_a_process_and_never_through_a_shell", EXP)]),
    ("cluster name override ignored", EXPORT,
     '"cluster": cluster_name or context}', '"cluster": context}',
     [T("test_cluster_name_comes_from_the_manifest", EXP)]),
    ("default export directory not ignored by git", ".gitignore", "exports/\n", "",
     [T("test_default_output_directory_is_ignored_here", EXP)]),
    ("bucket names not checked before they reach the CLI", EXPORT,
     'BUCKET_NAME = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")', 'BUCKET_NAME = re.compile(r".*", re.S)',
     [T("test_bucket_names_that_are_not_valid_never_reach_the_cli", EXP)]),
    ("terminal output not escaped", V2 + "render.py",
     "        if c.isprintable():", "        if True:",
     [T("test_names_and_cli_errors_cannot_break_or_forge_a_terminal_line", EXP)]),
    ("default output directory not under exports/", "src/codeguardian/export/__main__.py",
     'default=f"exports/{kind}"', 'default="exports"',
     [T("test_default_output_is_a_plain_directory_under_exports", EXP)]),
    ("help text names the wrong default", "src/codeguardian/export/__main__.py",
     'help=f"output directory (default: exports/{kind})"', 'help="output directory (default: exports/%(prog)s)"',
     [T("test_default_output_is_a_plain_directory_under_exports", EXP)]),
    ("manifest hashes not checked at ingest", V2 + "collectors/manifest.py",
     "        if sha256(data) != files[name]:", "        if False:",
     [T("test_ingest_refuses_an_export_whose_file_changed", EXP)]),
    ("tags that could not be read ingested as untagged", V2 + "collectors/aws.py",
     '        entry = data["tags"][name]\n',
     '        entry = data["tags"][name] if "TagSet" in data["tags"][name] else {"TagSet": []}\n',
     [T("test_access_denied_on_one_bucket_is_not_evaluated_not_untagged", EXP)]),
    ("path rule for unknown sensitivity matches every bucket", V2 + "rules/paths.toml",
     'edge_allows = ["s3:GetObject"]\nwhere = [{ attr = "tags_error", op = "nonempty" }]\n',
     'edge_allows = ["s3:GetObject"]\n', [T("test_access_denied_on_one_bucket_is_not_evaluated_not_untagged", EXP)]),
    ("ingest ignores the manifest's time", V2 + "cli.py",
     '            jobs.append({"aws": (paths["iam"], paths["buckets"], paths["tags"]), "at": m["exported_at"]})',
     '            jobs.append({"aws": (paths["iam"], paths["buckets"], paths["tags"]), "at": None})',
     [T("test_export_then_ingest_gives_the_same_findings_and_incident_as_the_fixtures", EXP)]),
    ("the cluster name of an applied k8s snapshot not kept", PL,
     '                self.store.set_setting("cluster", content["cluster"])\n', "",
     [T("test_export_then_ingest_gives_the_same_findings_and_incident_as_the_fixtures", EXP), T(CLUSTER_KEPT, ORDER)]),
    ("records for a role not in the model not shown", V2 + "render.py",
     '    "model_change_role_not_in_model": "IAM change records for a role the model does not hold (not applied)",\n', "",
     [T("test_change_record_for_an_unknown_role_shows_in_findings", EXP)]),
    ("the same change twice at one time marked as a conflict", V2 + "pipeline.py",
     '        if last and ev["time"] == last["time"] and (last["op"], last["doc"]) != (entry["op"], entry["doc"]):',
     '        if last and ev["time"] == last["time"]:',
     [T("test_same_change_twice_at_the_same_time_counts_once_without_a_marker", EXP)]),
    ("resolver hides Condition", V2 + "policy.py",
     '                    if conditional:\n                        g["not_evaluated"].add(f"Condition in {where} not evaluated")',
     '                    pass',
     [T("test_resolver_marks_condition_deny_notaction_and_boundary", CORE)]),
    # NetworkPolicy (slice netpol): each check, and each "not evaluated" that must not read as a deny.
    ("a pod no policy selects is treated as isolated", NP,
     "    answer = _or(_not(_or(*isolated)), *allows)", "    answer = _or(*allows)",
     [T("test_chain_without_a_policy_keeps_its_one_path_finding", NET)]),
    ("exposes edge ignores NetworkPolicy", K8S,
     "                answer, names, notes = netpol.service_ingress(netpols, pattrs, ports, source)",
     "                answer, names, notes = True, [], set()",
     [T(f"{DENY_TEST}[{form}]", NET) for form in DENY_FORMS]),
    ("path rule ignores the edge condition", V2 + "paths.py",
     '    if not all(R.check(c, edge["attrs"]) for c in hop.get("edge_where", [])):\n        return False\n', "",
     [T(f"{DENY_TEST}[empty-selector]", NET)]),
    ("PATH-AI-001 drops its NetworkPolicy condition", V2 + "rules/paths.toml",
     '# keeps the path open.\nedge_where = [{ attr = "ingress_from_outside", op = "ne", value = "denied" }]\n',
     "# keeps the path open.\n",
     [T(f"{DENY_TEST}[empty-selector]", NET),
      T("test_allow_for_a_namespace_label_does_not_open_the_path_from_the_internet", NET),
      T(f"{NP_TEST}[PATH-AI-001]", SHADOW)]),
    ("not evaluated closes the path as a deny would", V2 + "rules/paths.toml",
     '# keeps the path open.\nedge_where = [{ attr = "ingress_from_outside", op = "ne", value = "denied" }]',
     '# keeps the path open.\nedge_where = [{ attr = "ingress_from_outside", op = "eq", value = "allowed" }]',
     [T(f"{UNHANDLED_TEST}[{case}]", NET) for case in UNHANDLED]),
    ("an empty podSelector selects nothing", NP,
     "    if not match and not exprs:\n        return True", "    if not match and not exprs:\n        return False",
     [T(f"{DENY_TEST}[empty-selector]", NET)]),
    ("matchLabels never match", NP, "            results.append(labels.get(key) == value)",
     "            results.append(False)", [T(f"{DENY_TEST}[label-selector]", NET)]),
    ("matchLabels always match", NP, "            results.append(labels.get(key) == value)",
     "            results.append(True)", [T("test_policy_that_selects_another_pod_changes_nothing", NET)]),
    ("a policy with no policyTypes does not cover ingress", NP,
     '        if direction == "Ingress":\n            return True',
     '        if direction == "Ingress":\n            return False',
     [T(f"{DENY_TEST}[no-policy-types]", NET)]),
    ("an empty ingress list allows everything", NP,
     '            matched = _or(*[_rule(r, p["namespace"], source, target, protocol, pod, what, notes) for r in rules])',
     '            matched = _or(*[_rule(r, p["namespace"], source, target, protocol, pod, what, notes) for r in rules])'
     " if rules else True",
     [T(f"{DENY_TEST}[empty-ingress-list]", NET)]),
    ("pod and namespace selectors match outside traffic", NP,
     "        return False  # these select pods; an outside address is not a pod",
     "        return True  # these select pods; an outside address is not a pod",
     [T("test_allow_for_a_namespace_label_does_not_open_the_path_from_the_internet", NET), T(ONLY_DENY, SHADOW)]),
    ("ipBlock except ignored", NP, "        inside = [e for e in excepts if e.overlaps(part)]", "        inside = []",
     [T(IPBLOCK_TEST, NET)]),
    ("ipBlock matches a source range it does not hold", NP,
     "        if s.version != net.version or not s.overlaps(net):\n            continue",
     "        if s.version != net.version:\n            continue", [T(IPBLOCK_TEST, NET)]),
    ("excepts checked one at a time, not together", NP,
     "        if list(ipaddress.collapse_addresses(inside)) != [part]:", "        if True:", [T(IPBLOCK_TEST, NET)]),
    ("outside range not passed to the collector", V2 + "pipeline.py",
     "snapshot_content(name, data, self.cluster, self.outside)",
     "snapshot_content(name, data, self.cluster, netpol.OUTSIDE)", [T(IPBLOCK_TEST, NET)]),
    ("rule ports not checked", NP,
     "    port_ok = _or(*[_port(p, target, protocol, pod, what, notes) for p in ports]) if ports else True",
     "    port_ok = True", [T(PORT_TEST, NET), T(LAYOUT_TEST, NET)]),
    ("rule protocol not checked", NP,
     '    if (entry.get("protocol") or "TCP") != protocol:\n        return False', "    if False:\n        return False",
     [T(PORT_TEST, NET), T(LAYOUT_TEST, NET)]),
    ("policy namespace not checked", NP,
     '    isolated, allows = [], []\n    for p in policies:\n        if p.get("namespace") != pod["namespace"]:',
     "    isolated, allows = [], []\n    for p in policies:\n        if False:",
     [T("test_policy_in_another_namespace_with_a_matching_selector_changes_nothing", NET)]),
    ("policyTypes ignored", NP, "    return direction in types", "    return True",
     [T("test_egress_only_policy_does_not_isolate_the_pod_for_ingress", NET)]),
    ("In read as NotIn", NP, '        return found if op == "In" else not found', "        return not found",
     [T(f"{EXPR_TEST}[in-selects]", NET), T(f"{EXPR_TEST}[in-other]", NET), T(COURSE_NOT_EVAL, SHADOW)]),
    ("NotIn read as In", NP, '        return found if op == "In" else not found', "        return found",
     [T(f"{EXPR_TEST}[notin-selects]", NET), T(f"{EXPR_TEST}[notin-other]", NET)]),
    ("NotIn requires the key to be present", NP, '        return found if op == "In" else not found',
     '        return found if op == "In" else (key in labels and not found)',
     [T(f"{EXPR_TEST}[notin-absent-key]", NET)]),
    ("Exists and DoesNotExist swapped", NP, '        return (key in labels) == (op == "Exists")',
     '        return (key in labels) != (op == "Exists")',
     [T(f"{EXPR_TEST}[exists]", NET), T(f"{EXPR_TEST}[doesnotexist]", NET)]),
    ("endPort range read as a deny", NP,
     'depends on the network plugin; not evaluated")\n        return None',
     'depends on the network plugin; not evaluated")\n        return False', [T(f"{UNHANDLED_TEST}[end-port]", NET)]),
    ("named port that cannot be resolved read as a deny", NP,
     'not found once on the pod; not evaluated")\n            return None',
     'not found once on the pod; not evaluated")\n            return False', [T(f"{UNHANDLED_TEST}[named-port]", NET)]),
    ("unknown operator read as no match", NP,
     'with {len(values)} values not evaluated")\n    return None',
     'with {len(values)} values not evaluated")\n    return False',
     [T(f"{UNHANDLED_TEST}[unknown-operator]", NET), T(COURSE_NOT_EVAL, SHADOW)]),
    ("unknown policyTypes read as not applying", NP,
     'notes.add(f"{what}: policyTypes {_clip(types)} not evaluated")\n        return None',
     'notes.add(f"{what}: policyTypes {_clip(types)} not evaluated")\n        return False',
     [T(f"{UNHANDLED_TEST}[unknown-policy-type]", NET)]),
    ("invalid ipBlock read as no match", NP,
     'is not a valid CIDR; not evaluated")\n        return None',
     'is not a valid CIDR; not evaluated")\n        return False', [T(f"{UNHANDLED_TEST}[bad-cidr]", NET)]),
    ("unknown from entry read as no match", NP,
     '    if not peer or set(peer) - PEER_KEYS:\n        notes.add(f"{what}: from entry {_clip(peer)} not evaluated")\n'
     "        return None",
     '    if not peer or set(peer) - PEER_KEYS:\n        notes.add(f"{what}: from entry {_clip(peer)} not evaluated")\n'
     "        return False", [T(f"{UNHANDLED_TEST}[unknown-peer]", NET)]),
    ("host-network pod read as denied", NP, '    if answer is False and pod.get("host_network"):', "    if False:",
     [T(f"{UNHANDLED_TEST}[host-network]", NET)]),
    ("namespace entities not written", K8S,
     '        if item["kind"] == NAMESPACE:\n            md = item["metadata"]', '        if False:\n            md = item["metadata"]',
     [T(LAYOUT_TEST, NET), T("test_k8s_export_lists_namespaces_and_ingest_keeps_their_labels", EXP)]),
    ("namespaceSelector ignored", NP,
     '        ns_ok = selects(peer["namespaceSelector"], source["namespace_labels"], f"{what} namespaceSelector", notes)',
     "        ns_ok = True", [T(LAYOUT_TEST, NET)]),
    ("named Service targetPort not resolved", NP,
     "            number = named_port(pod, target, protocol)\n            if number is None:\n"
     '                notes.add(f"Service targetPort',
     "            number = None\n            if number is None:\n"
     '                notes.add(f"Service targetPort', [T(LAYOUT_TEST, NET)]),
    ("a podSelector alone matches pods in every namespace", NP, '        ns_ok = source["namespace"] == policy_ns',
     "        ns_ok = True", [T(PEER_TEST, NET)]),
    ("namespaceSelector and podSelector in one entry ORed", NP, "    return _and(ns_ok, pod_ok)",
     "    return _or(ns_ok, pod_ok)", [T(PEER_TEST, NET)]),
    ("labels that are not known read as no match", NP,
     '        notes.add(f"{what}: labels not known; selector not evaluated")\n        return None',
     '        notes.add(f"{what}: labels not known; selector not evaluated")\n        return False',
     [T("test_namespace_labels_that_are_not_in_the_snapshot_read_as_not_evaluated", NET)]),
    ("egress policy on the source pod ignored", NP,
     '    egress_ok = True if _egress_selects(policies, src["attrs"], notes) is False else None',
     "    egress_ok = True", [T("test_egress_policy_on_the_source_pod_is_not_evaluated", NET)]),
    ("labels that are not a map accepted", K8S,
     "                need(isinstance(md.get(key) or {}, dict), \"k8s\", f\"{item['kind']} {md['name']!r} has bad {key}\")\n",
     "                pass\n", [T("test_labels_that_are_not_a_map_fail_the_snapshot_loudly", NET)]),
    ("--outside-source ignored", V2 + "cli.py", "        pipe.outside = tuple(a.outside_source)", "        pass",
     [T("test_ingest_takes_the_outside_range_from_the_command_line", NET)]),
    ("--outside-source not checked", V2 + "cli.py",
     '                raise SystemExit(f"--outside-source {term(cidr)} is not an address range") from None',
     "                pass", [T("test_ingest_takes_the_outside_range_from_the_command_line", NET)]),
    ("edge attrs not checked by the rule loader", V2 + "rules.py",
     "        _need(_is(c[\"attr\"], EDGE_ATTRS.get(edge, ())), rule, f\"edge type {edge} has no attr {c['attr']!r}\")",
     "        pass", [T("test_rule_loader_refuses_an_edge_attr_it_does_not_know", NET)]),
    ("reach prints notes without escaping", V2 + "cli.py", '        print(f"  note: {term(n)}")',
     '        print(f"  note: {n}")', [T("test_reach_prints_each_answer_and_escapes_policy_text", NET)]),
    ("reach swaps source and destination", V2 + "cli.py",
     "    answer, notes = pod_to_pod(store, ids[0], ids[1], a.port, a.protocol)",
     "    answer, notes = pod_to_pod(store, ids[1], ids[0], a.port, a.protocol)",
     [T("test_reach_prints_each_answer_and_escapes_policy_text", NET)]),
    ("export does not list namespaces", EXPORT,
     'K8S_KINDS = "pods,services,serviceaccounts,networkpolicies,namespaces"',
     'K8S_KINDS = "pods,services,serviceaccounts,networkpolicies"',
     [T("test_k8s_export_lists_namespaces_and_ingest_keeps_their_labels", EXP)]),
    # Found in review: guards that every test passed without, and faults the fixtures did not hold.
    ("ipBlock against a pod read as a deny", NP,
     'notes.add(f"{what}: ipBlock against a pod\'s address not evaluated")\n        return None',
     'notes.add(f"{what}: ipBlock against a pod\'s address not evaluated")\n        return False',
     [T("test_ipblock_against_a_pod_is_not_evaluated", NET)]),
    ("except outside its cidr read as a deny", NP,
     'notes.add(f"{what}: ipBlock except outside its cidr; not evaluated")\n        return None',
     'notes.add(f"{what}: ipBlock except outside its cidr; not evaluated")\n        return False',
     [T(f"{UNHANDLED_TEST}[bad-except]", NET)]),
    ("except that is not a list read as excepts", NP,
     '    if not isinstance(excepts, list):\n        notes.add(f"{what}: ipBlock except {_clip(excepts)} is not a list;'
     ' not evaluated")\n        return None\n', "", [T(f"{UNHANDLED_TEST}[except-not-a-list]", NET)]),
    ("source range inside a wider except not excepted", NP,
     "        if any(part.subnet_of(e) for e in inside):\n            continue\n", "", [T(IPBLOCK_TEST, NET)]),
    ("unknown target port read as a deny", NP, "    if target is None:\n        return None",
     "    if target is None:\n        return False", [T(f"{UNHANDLED_TEST}[service-port-unknown]", NET)]),
    ("target equal to port read as a deny when endPort is set", NP,
     "    if end is None or target == port:\n        return target == port",
     "    if end is None:\n        return target == port", [T(PORT_TEST, NET)]),
    ("target above an endPort range read as a match", NP, "    return False\n\n\ndef _rule(",
     "    return True\n\n\ndef _rule(", [T(PORT_TEST, NET)]),
    ("bad endPort read as a deny", NP,
     'notes.add(f"{what}: endPort {_clip(end)} not evaluated")\n        return None',
     'notes.add(f"{what}: endPort {_clip(end)} not evaluated")\n        return False',
     [T(f"{UNHANDLED_TEST}[bad-end-port]", NET)]),
    ("unknown rule protocol read as a deny", NP,
     'notes.add(f"{what}: protocol {_clip(entry.get(\'protocol\'))} not evaluated")\n        return None',
     'notes.add(f"{what}: protocol {_clip(entry.get(\'protocol\'))} not evaluated")\n        return False',
     [T(f"{UNHANDLED_TEST}[unknown-protocol]", NET)]),
    ("ipBlock together with a selector read as no match", NP,
     'with a selector is not valid; not evaluated")\n            return None',
     'with a selector is not valid; not evaluated")\n            return False',
     [T(f"{UNHANDLED_TEST}[ipblock-with-selector]", NET)]),
    ("malformed selector read as no match", NP,
     '        notes.add(f"{what}: selector {_clip(selector)} not evaluated")\n        return None\n    match =',
     '        notes.add(f"{what}: selector {_clip(selector)} not evaluated")\n        return False\n    match =',
     [T(f"{UNHANDLED_TEST}[bad-selector]", NET)]),
    ("ingress that is not a list read as no allow", NP,
     'notes.add(f"{what}: ingress {_clip(rules)} not evaluated")\n            matched = None',
     'notes.add(f"{what}: ingress {_clip(rules)} not evaluated")\n            matched = False',
     [T(f"{UNHANDLED_TEST}[bad-ingress]", NET)]),
    ("malformed rule read as no match", NP,
     '    if not isinstance(rule, dict) or set(rule) - RULE_KEYS:\n        notes.add(f"{what}: rule {_clip(rule)} not'
     ' evaluated")\n        return None',
     '    if not isinstance(rule, dict) or set(rule) - RULE_KEYS:\n        notes.add(f"{what}: rule {_clip(rule)} not'
     ' evaluated")\n        return False', [T(f"{UNHANDLED_TEST}[bad-rule]", NET)]),
    ("Service with no ports read as denied", NP,
     '        return None, [], {"the Service lists no ports; ingress not evaluated"}',
     '        return False, [], {"the Service lists no ports; ingress not evaluated"}',
     [T(f"{UNHANDLED_TEST}[no-service-ports]", NET)]),
    ("unknown Service protocol read as denied", NP,
     'notes.add(f"Service port protocol {_clip(protocol)} not evaluated")\n            answers.append(None)',
     'notes.add(f"Service port protocol {_clip(protocol)} not evaluated")\n            answers.append(False)',
     [T(f"{UNHANDLED_TEST}[unknown-service-protocol]", NET)]),
    ("every Service port must be allowed", NP, "    return _or(*answers), sorted(applying), notes",
     "    return _and(*answers), sorted(applying), notes", [T("test_one_allowed_service_port_opens_the_path", NET)]),
    ("omitted targetPort not read as the port", NP,
     '        if target is None:\n            target = sp.get("port")', '        if False:\n            target = sp.get("port")',
     [T(f"{UNHANDLED_TEST}[service-port-unknown]", NET), T("test_one_allowed_service_port_opens_the_path", NET)]),
    ("Service port with no port number gives no note", NP,
     '        elif target is None:\n            notes.add(f"Service port {_clip(sp)} has no port number; port not known")',
     "        elif target is None:\n            pass", [T(f"{UNHANDLED_TEST}[service-port-unknown]", NET)]),
    ("ambiguous named port takes any match", NP, "    return hits.pop() if len(hits) == 1 else None",
     "    return hits.pop() if hits else None", [T(f"{UNHANDLED_TEST}[ambiguous-named-port]", NET)]),
    ("host-network source pod read as denied", NP, '    if answer is False and source.get("host_network"):',
     "    if False:", [T("test_host_network_source_pod_is_not_evaluated", NET)]),
    ("source pod's host network not passed on", NP,
     '"namespace_labels": namespace_labels, "host_network": pod.get("host_network") is True}',
     '"namespace_labels": namespace_labels, "host_network": False}',
     [T("test_host_network_source_pod_is_not_evaluated", NET)]),
    ("policy rules missing from the model read as none", NP, '        if "ingress" not in p:', "        if False:",
     [T("test_policy_whose_rules_the_model_does_not_hold_is_not_evaluated", NET)]),
    ("egress rules of unknown shape read as none", NP,
     'policyTypes not evaluated")\n            return None', 'policyTypes not evaluated")\n            return False',
     [T("test_egress_policy_counts_only_when_it_may_select_the_source_pod", NET)]),
    ("collector records egress of unknown shape as none", K8S, "(0 if egress is None else None)}", "0}",
     [T("test_egress_policy_counts_only_when_it_may_select_the_source_pod", NET)]),
    ("egress policy in another namespace counts", NP,
     '    hits = []\n    for p in policies:\n        if p.get("namespace") != pod["namespace"]:',
     "    hits = []\n    for p in policies:\n        if False:",
     [T("test_egress_policy_counts_only_when_it_may_select_the_source_pod", NET)]),
    ("pods in different clusters compared", NP,
     '    if dst_id.split(":", 2)[2].rsplit("/", 2)[0] != cluster:', "    if False:",
     [T("test_pods_in_different_clusters_are_not_compared", NET)]),
    ("reach accepts a pod reference of any shape", V2 + "cli.py",
     '        if ref.count("/") != 1 or not all(ref.split("/")):', "        if False:",
     [T("test_reach_refuses_a_pod_or_port_it_cannot_name", NET)]),
    ("reach accepts any port number", V2 + "cli.py", "    if not 1 <= value <= 65535:", "    if False:",
     [T("test_reach_refuses_a_pod_or_port_it_cannot_name", NET)]),
    ("reach drops the network plugin caveat", V2 + "cli.py",
     '    print("  this assumes the cluster\'s network plugin enforces NetworkPolicy; the model cannot see that")\n', "",
     [T("test_reach_prints_each_answer_and_escapes_policy_text", NET)]),
    ("edge_where that is not a list accepted", V2 + "rules.py",
     '            _need(isinstance(h.get("edge_where", []), list), rule, "edge_where must be a list")\n', "",
     [T("test_rule_loader_refuses_an_edge_attr_it_does_not_know", NET)]),
    ("reach usage errors exit 2, which reads as not evaluated", CLI, "    p.error = _no_answer(p)\n", "",
     [T("test_reach_usage_errors_exit_3_not_2", SHADOW), T("test_reach_refuses_a_pod_or_port_it_cannot_name", NET)]),
    ("an option reach does not know exits 2", "src/codeguardian/cli.py", "        v2_cli.refuse_extra(a, extra)\n", "",
     [T("test_reach_usage_errors_exit_3_not_2", SHADOW)]),
    # Paths that only a NetworkPolicy closes (slice netpol-shadow).
    ("no -NP twin derived", RULES, "            for r in (rule, shadow(rule)):", "            for r in (rule, None):",
     [T(f"{NP_TEST}[{r}]", SHADOW) for r in NP_RULES] + [T(SWAP_TEST, SHADOW), T(NOT_EVAL_TEST, SHADOW),
                                                         T(TWIN_TEST, SHADOW), T(CLI_NP_TEST, SHADOW),
                                                         T(COURSE_NP, SHADOW), T(COURSE_SWAP, SHADOW),
                                                         T(ONLY_DENY, SHADOW), T(COURSE_CLI, SHADOW)]),
    ("PATH-AI-002 drops its NetworkPolicy condition", V2 + "rules/paths.toml",
     '# As in PATH-AI-001: only a NetworkPolicy deny closes this hop.\n'
     'edge_where = [{ attr = "ingress_from_outside", op = "ne", value = "denied" }]\n',
     "# As in PATH-AI-001: only a NetworkPolicy deny closes this hop.\n", [T(f"{NP_TEST}[PATH-AI-002]", SHADOW)]),
    ("PATH-EXPOSED-001 drops its NetworkPolicy condition", V2 + "rules/paths.toml", EXPOSED_GATE,
     "# the pods it closes.\n",
     [T(COURSE_NP, SHADOW), T(COURSE_SWAP, SHADOW), T(ONLY_DENY, SHADOW), T(COURSE_NOT_EVAL, SHADOW),
      T(COURSE_CLI, SHADOW), T(TWIN_TEST, SHADOW)]),
    ("PATH-EXPOSED-001 needs an agent on the pod", V2 + "rules/paths.toml", EXPOSED_GATE,
     EXPOSED_GATE + 'require = [{ edge = "contains", dir = "out", to = "agent" }]\n',
     [T(COURSE_NP, SHADOW), T(COURSE_CLI, SHADOW)]),
    ("a policy with ingress rules does not isolate the pod", NP, "        isolated.append(applies)",
     "        isolated.append(_and(applies, not rules))", [T(ONLY_DENY, SHADOW)]),
    ("a rule with no from admits no source", NP,
     "    from_ok = _or(*[_peer(p, policy_ns, source, what, notes) for p in peers]) if peers else True",
     "    from_ok = _or(*[_peer(p, policy_ns, source, what, notes) for p in peers]) if peers else False",
     [T(ONLY_DENY, SHADOW)]),
    ("twin keeps its rule's severity", RULES, '"severity": SHADOW_SEVERITY,', '"severity": rule["severity"],',
     [T(f"{NP_TEST}[{r}]", SHADOW) for r in NP_RULES] + [T(TWIN_TEST, SHADOW)]),
    ("twin title not marked", RULES, "\"title\": f\"{rule['title']}, held back only by NetworkPolicy\",",
     '"title": rule["title"],', [T(f"{NP_TEST}[{r}]", SHADOW) for r in NP_RULES] + [T(COURSE_NP, SHADOW),
                                                                                   T(COURSE_CLI, SHADOW)]),
    ("twin keeps the gate, so it repeats its rule", RULES,
     '    hop["edge_where"] = [HELD_BACK if c == GATE else c for c in hop["edge_where"]]',
     '    hop["edge_where"] = list(hop["edge_where"])',
     [T(f"{NP_TEST}[{r}]", SHADOW) for r in NP_RULES] + [T(SWAP_TEST, SHADOW), T(TWIN_TEST, SHADOW),
                                                         T(COURSE_NP, SHADOW), T(COURSE_SWAP, SHADOW)]),
    ("twin drops the gate, so it also fires on an open path", RULES,
     '    hop["edge_where"] = [HELD_BACK if c == GATE else c for c in hop["edge_where"]]',
     '    hop["edge_where"] = [c for c in hop["edge_where"] if c != GATE]',
     [T(f"{NP_TEST}[{r}]", SHADOW) for r in NP_RULES] + [T(SWAP_TEST, SHADOW), T(COURSE_NP, SHADOW),
                                                         T(COURSE_SWAP, SHADOW), T(COURSE_CLI, SHADOW)]),
    ("not evaluated read as held back by policy", RULES,
     'HELD_BACK = {"attr": "ingress_from_outside", "op": "eq", "value": "denied"}',
     'HELD_BACK = {"attr": "ingress_from_outside", "op": "ne", "value": "allowed"}',
     [T(NOT_EVAL_TEST, SHADOW), T(COURSE_NOT_EVAL, SHADOW)]),
    ("twin walks only up to the gated hop", RULES, '    hops = copy.deepcopy(rule["hops"])',
     '    hops = copy.deepcopy(rule["hops"][:gated[0] + 1])',
     [T("test_np_finding_needs_every_other_hop_of_its_path", SHADOW), T(TWIN_TEST, SHADOW)]),
    ("rule notes not put on its findings", V2 + "paths.py", '        notes = set(rule.get("notes", []))',
     "        notes = set()", [T(f"{NP_TEST}[{r}]", SHADOW) for r in NP_RULES] + [T(CLI_NP_TEST, SHADOW),
                                                                            T(COURSE_NP, SHADOW)]),
    ("any test of ingress_from_outside accepted", RULES, "                    _need(c in (GATE, HELD_BACK), rule,",
     "                    _need(True, rule,", [T(f"{FORM_TEST}[{f}]", SHADOW) for f in FORMS]),
    ("only the op of an ingress_from_outside test checked", RULES,
     "                    _need(c in (GATE, HELD_BACK), rule,", '                    _need(c["op"] in ("ne", "eq"), rule,',
     [T(f"{FORM_TEST}[{f}]", SHADOW) for f in ("eq-allowed", "ne-not-evaluated")]),
    ("rule with two gates given a twin", RULES, "    _need(len(gated) == 1, rule,", "    _need(True, rule,",
     [T("test_loader_refuses_a_twin_for_a_rule_with_two_gates", SHADOW)]),
    ("twin may take the ID of a hand-written rule", RULES,
     '                if r["id"] in seen:\n                    raise', "                if False:\n                    raise",
     [T("test_loader_refuses_a_hand_written_rule_with_a_twin_id", SHADOW)]),
    # reach: one exit code per answer, and none that a failure could share.
    ("reach exits 0 for every answer", CLI, "    code = REACH_EXIT.get(answer, NO_ANSWER)", "    code = 0",
     [T("test_reach_exits_0_for_allowed", SHADOW), T("test_reach_exits_1_for_denied", SHADOW),
      T("test_reach_exits_2_for_not_evaluated", SHADOW)]),
    ("allowed exits as denied", CLI, '{"allowed": 0,', '{"allowed": 1,', [T("test_reach_exits_0_for_allowed", SHADOW)]),
    ("denied exits as allowed", CLI, '"denied": 1,', '"denied": 0,',
     [T("test_reach_exits_1_for_denied", SHADOW), T("test_reach_exits_0_for_allowed", SHADOW)]),
    ("not evaluated exits as allowed", CLI, '"not evaluated": 2}', '"not evaluated": 0}',
     [T("test_reach_exits_2_for_not_evaluated", SHADOW)]),
    ("pod not in the model asked anyway", CLI, "            if store.entity(pid) is None:", "            if False:",
     [T("test_reach_exits_3_for_a_pod_not_in_the_model", SHADOW)]),
    ("reach lets an error escape, which exits 1 (denied)", CLI,
     '    except Exception as exc:  # any failure is "no answer", never an answer',
     "    except ZeroDivisionError as exc:", [T("test_reach_exits_3_when_the_model_cannot_be_read", SHADOW)]),
    # reach from Kubernetes facts that may not hold now (review of 2026-11-24, fix 1).
    ("reach ignores a failed, stale or conflicting k8s source", CLI, "        held = not_current(store, K8S, clock.now())",
     "        held = []", [T(f"{NOT_CURRENT}[{c}]", SHADOW) for c in NOT_CURRENT_CASES] + [T(FORGE, SHADOW),
                                                                                     T(OTHER_CONFLICT, SHADOW)]),
    ("reach notes the source but keeps the answer's exit code", CLI,
     '    return REACH_EXIT["not evaluated"] if held and code != NO_ANSWER else code', "    return code",
     [T(f"{NOT_CURRENT}[{c}]", SHADOW) for c in NOT_CURRENT_CASES] + [T(FORGE, SHADOW), T(OTHER_CONFLICT, SHADOW)]),
    ("a failed source reads as current", V2 + "render.py", '    elif s["status"] != "ok":', "    elif False:",
     [T(f"{NOT_CURRENT}[failed]", SHADOW), T(FORGE, SHADOW), T(f"{ASK_NOT_CURRENT}[failed]", SOURCES),
      T(f"{REPEAT_NOTED}[failed]", SOURCES), T(REPEAT_FIRST, SOURCES)]),
    ("a conflict at the time of the model's snapshot not noted", V2 + "render.py",
     '        if r["source"] == source and r["at"] >= last:', "        if False:",
     [T(f"{NOT_CURRENT}[conflict]", SHADOW), T(OTHER_CONFLICT, SHADOW), T(f"{ASK_NOT_CURRENT}[conflict]", SOURCES),
      T(f"{REPEAT_NOTED}[conflict]", SOURCES)]),
    ("a conflict older than the model's snapshot still noted", V2 + "render.py",
     '        if r["source"] == source and r["at"] >= last:', '        if r["source"] == source:',
     [T(f"{NOT_CURRENT}[conflict]", SHADOW)]),
    ("a conflict of another source noted for k8s", V2 + "render.py",
     '        if r["source"] == source and r["at"] >= last:', '        if r["at"] >= last:',
     [T(OTHER_CONFLICT, SHADOW)]),
    # The -NP loader on rules written in the test (review of 2026-11-23, R1 to R6; fixes 3 to 6).
    ("path rule notes not checked (R1)", RULES,
     '        _need(isinstance(rule.get("notes", []), list) and all(isinstance(n, str) for n in rule.get("notes", [])),\n'
     '              rule, "notes must be a list of strings")\n', "", [T(NOTES_TEST, SHADOW)]),
    ("path rule notes not checked as a list", RULES, '_need(isinstance(rule.get("notes", []), list) and all(',
     "_need(all(", [T(NOTES_TEST, SHADOW)]),
    ("path rule notes not checked as strings", RULES, 'all(isinstance(n, str) for n in rule.get("notes", []))',
     "True", [T(NOTES_TEST, SHADOW)]),
    ("twin keeps its rule's frameworks (R3)", RULES, '"frameworks": [], "start": rule["start"],',
     '"frameworks": rule["frameworks"], "start": rule["start"],', [T(TWIN_FRAMEWORKS, SHADOW)]),
    ("twin drops its rule's own notes (R4)", RULES, '"notes": [*rule.get("notes", []), *SHADOW_NOTES],',
     '"notes": [*SHADOW_NOTES],', [T(TWIN_NOTES, SHADOW), T(NOTES_TEST, SHADOW)]),
    ("twin puts its rule's notes after its own", RULES, '"notes": [*rule.get("notes", []), *SHADOW_NOTES],',
     '"notes": [*SHADOW_NOTES, *rule.get("notes", [])],', [T(TWIN_NOTES, SHADOW)]),
    ("an eq denied gate also gives a twin (R6)", RULES,
     '    gated = [n for n, h in enumerate(rule["hops"]) if GATE in h.get("edge_where", [])]',
     '    gated = [n for n, h in enumerate(rule["hops"]) if GATE in h.get("edge_where", [])'
     ' or HELD_BACK in h.get("edge_where", [])]', [T(ONLY_NE, SHADOW)]),
    # Controls with no test before the review of 2026-11-24 (its own mutations O1 to O16).
    ("twin starts at the internet whatever its rule's start (O1)", RULES, '"start": rule["start"],',
     '"start": "internet",', [T("test_twin_starts_where_its_rule_starts", SHADOW)]),
    ("unknown option text printed raw (O6)", CLI, "unrecognized arguments: {term(' '.join(extra))}",
     "unrecognized arguments: {' '.join(extra)}", [T("test_reach_usage_errors_exit_3_not_2", SHADOW)]),
    ("reach usage printed on stdout, the answer channel (O7)", CLI, "        parser.print_usage(sys.stderr)",
     "        parser.print_usage(sys.stdout)", [T("test_reach_usage_errors_exit_3_not_2", SHADOW)]),
    ("a failed source's error printed unescaped (O8)", V2 + "render.py", "{safe(s['error'] or '')}",
     "{s['error'] or ''}", [T(FORGE, SHADOW), T(ASK_FORGE, SOURCES), T(APPLIED_FORGE, SOURCES)]),
    ("reach prints pod names unescaped (O9)", CLI, 'print(f"{answer}: {term(a.src)} -> {term(a.dst)}',
     'print(f"{answer}: {a.src} -> {a.dst}', [T("test_reach_escapes_the_pod_names_it_prints", SHADOW)]),
    ("a snapshot exactly one refresh period old read as stale (O12)", V2 + "render.py",
     '    elif seconds_between(s["last_success"], now) > period:',
     '    elif seconds_between(s["last_success"], now) >= period:',
     [T("test_reach_counts_a_snapshot_exactly_one_refresh_period_old_as_current", SHADOW)]),
    ("a networkpolicy test checked only on a hop into a pod (O13)", RULES,
     '                if c["attr"] == GATE["attr"]:', '                if c["attr"] == GATE["attr"] and h["to"] == "pod":',
     [T(f"{FORM_TEST}[{f}]", SHADOW) for f in FORMS]),
    ("no source note when the old answer is not evaluated (O16)", CLI,
     '    if held:\n        print("note: the answer below', '    if held and answer != "not evaluated":\n'
     '        print("note: the answer below', [T("test_reach_notes_a_failed_source_when_the_old_answer_is_not_evaluated_too",
                                                SHADOW)]),
    ("characters that are not printable reach the terminal", V2 + "render.py",
     '    return markdown_safe("".join(c for c in str(text) if c.isprintable() or c.isspace()), limit)',
     "    return markdown_safe(str(text), limit)",
     [T("test_findings_remove_characters_that_are_not_printable", SHADOW), T(FORGE, SHADOW)]),
    # Order (slice snapshot-order): each guard that keeps arrival order out of the model.
    ("snapshot older than the last applied one accepted", PL, "        elif last is not None and at < last:",
     "        elif False:", [T(OLDER, ORDER), T(PER_SOURCE, ORDER), T(EVERY_ORDER, ORDER), T(REPEAT, ORDER)]),
    ("repeated snapshot not recognised", PL,
     '        if at == last and any(e["digest"] in same and e["status"] == "applied" for e in same_time):\n'
     '            self.store.bump("snapshot_unchanged")\n',
     "        if False:\n", [T(REPLAY, ORDER), T(SAME_TIME, ORDER), T(INGEST, ORDER), T(REPEAT, ORDER)]),
    ("other content at the same time applied", PL, "        if others or (last is not None and at == last):",
     "        if False:", [T(SAME_TIME, ORDER), T(REPLAY, ORDER)]),
    # Review of slice 2: controls that had no test, and the faults it fixed.
    ("other content at the last applied time applied when the journal lacks it", PL,
     "        if others or (last is not None and at == last):", "        if others:", [T(SAME_TIME, ORDER)]),
    ("a refused snapshot sent again reads as already in the model", PL,
     '        if at == last and any(e["digest"] in same and e["status"] == "applied" for e in same_time):',
     '        if at == last and any(e["digest"] in same for e in same_time):', [T(REFUSED_AGAIN, ORDER)]),
    ("a refused snapshot sent again conflicts with itself", PL,
     '        others = [e for e in same_time if e["digest"] not in same]', "        others = same_time",
     [T(REFUSED_AGAIN, ORDER)]),
    ("a record at a snapshot's time dropped when the snapshot arrives after it", V2 + "collectors/aws.py",
     '                   if e["time"] >= at} if old else {}', '                   if e["time"] > at} if old else {}',
     [T(AT_EITHER, ORDER)]),
    ("a mark at a snapshot's time dropped when the snapshot arrives after it", V2 + "collectors/aws.py",
     '                                   if m["time"] >= at] if old else []',
     '                                   if m["time"] > at] if old else []', [T(AT_EITHER, ORDER)]),
    ("an older good snapshot clears a newer failure", V2 + "store.py",
     '        if ok and old and old["status"] == "failed" and old["last_attempt"] >= at:', "        if False:",
     [T(NEWER_FAILURE, ORDER)]),
    ("a good snapshot at the time of a failure clears it", V2 + "store.py",
     'old["last_attempt"] >= at:', 'old["last_attempt"] > at:', [T(NEWER_FAILURE, ORDER)]),
    ("a broken export at the time of the last good one ignored", PL,
     "                if last is not None and at < last:", "                if last is not None and at <= last:",
     [T(NEWER_FAILURE, ORDER)]),
    ("a held detection decided later joins no incident", PL,
     '                correlate.add_detection(self.store, f, ev["time"])', "                pass", [T(HELD, ORDER)]),
    ("held records alone do not show as not evaluated", V2 + "render.py",
     '    if held or counts.get("events_actor_null") or any(changes.values()):',
     '    if counts.get("events_actor_null") or any(changes.values()):', [T(NEVER_RAN, ORDER)]),
    ("a collector that ran and then failed counts as never run", V2 + "detect.py",
     '(store.source(n) or {}).get("last_success") is None)', '(store.source(n) or {}).get("status") != "ok")',
     [T(NEVER_RAN, ORDER)]),
    ("refusals not shown when another collector fails in the same ingest", V2 + "cli.py",
     '            changes = getattr(exc, "changes", None) or {',
     '            changes = None or {', [T(INGEST, ORDER)]),
    ("snapshot time not normalised", PL, "        at = ts(at) if at else self.clock.now()",
     "        at = at or self.clock.now()", [T(NORMALISED, ORDER)]),
    ("change records wait for no snapshot", PL, "        if aws_collector.SOURCE in admitted:\n            self._apply_pending()\n",
     "", [T(PENDING, ORDER)]),
    ("a waiting record that applied still counts as waiting", PL,
     '                self.store.set_model_change_status(c["event_id"], status)\n', "", [T(PENDING, ORDER)]),
    ("detection that cannot be evaluated not held", PL, '                self.store.hold(ev["event_id"], rule["id"], hints)\n',
     "", [T(HELD, ORDER), T(NEVER_RAN, ORDER)]),
    ("held detections never decided", PL, "        self._decide_held(changes)\n", "", [T(HELD, ORDER), T(NEVER_RAN, ORDER)]),
    ("decided record keeps its unresolved references", PL,
     '            self.store.set_event_refs(ev["event_id"], actor, targets)\n', "", [T(HELD, ORDER)]),
    ("decided record stays held", PL, '            self.store.unhold(h["event_id"], h["rule_id"])\n', "", [T(HELD, ORDER)]),
    ("unresolved target read as no match", V2 + "detect.py",
     '    if binds_targets and any(t is None for t in ev["targets"]):', "    if False:", [T(HELD, ORDER)]),
    ("collector that never ran read as no edge", V2 + "detect.py", "    if sources_never_run(store, rule):",
     "    if False:", [T(NEVER_RAN, ORDER)]),
    ("collector that only ever failed counts as run", V2 + "detect.py",
     '    return sorted(n for n in needed if (store.source(n) or {}).get("last_success") is None)',
     "    return sorted(n for n in needed if store.source(n) is None)", [T(NEVER_RAN, ORDER)]),
    ("contains edge needs no AI inventory", V2 + "schema.py", '    ("contains", "pod", "agent"): ("ai.inventory",),',
     '    ("contains", "pod", "agent"): (),', [T(NEVER_RAN, ORDER)]),
    ("service account edges need no k8s snapshot", V2 + "schema.py",
     '    "runs_as": ("k8s.state",),\n    "exposes": ("k8s.state",),\n    "reachable_from": ("k8s.state",),\n'
     '    "assumes": ("aws.state", "k8s.state"),',
     '    "runs_as": (),\n    "exposes": ("k8s.state",),\n    "reachable_from": ("k8s.state",),\n'
     '    "assumes": ("aws.state",),', [T(NEVER_RAN, ORDER)]),
    ("detection records kept in arrival order", PL, "                    events.sort(key=key)\n",
     "                    pass\n", [T(DATA_TIME, ORDER)]),
    ("detection records sorted only by when the first one arrived", PL,
     "                if min(map(key, added)) < key(old[\"events\"][-1]):", "                if False:",
     [T(DATA_TIME, ORDER)]),
    ("detection first seen is the first record to arrive", PL, "            first = min(first, at)\n", "",
     [T(DATA_TIME, ORDER)]),
    ("role dated to the snapshot when newer changes apply on top", V2 + "collectors/aws.py",
     '        observed = max([at] + [e["time"] for e in pending.values()])', "        observed = at",
     [T(FEW_ORDERS, ORDER)]),
    ("edges rebuilt from newer records credited to the snapshot", V2 + "collectors/aws.py",
     '"aws.cloudtrail" if pending else SOURCE', "SOURCE", [T(FEW_ORDERS, ORDER)]),
    ("IRSA edges dated by whichever snapshot came last", PL, "        self.link(self._link_time(at))",
     "        self.link(at)", [T(FEW_ORDERS, ORDER)]),
    ("findings dated by the input, not by the model", PL, "        return max(times)", "        return at",
     [T(NOT_BEFORE, ORDER)]),
    ("failed collector no longer re-evaluates", PL,
     "        changes = self.apply_snapshot(contents, at, reevaluate=marked, earlier=earlier)",
     "        changes = self.apply_snapshot(contents, at, earlier=earlier)", [T("test_bad_k8s_input_fails_loudly_and_marks_facts_stale[{}]", CORE)]),
    ("broken snapshot older than the last good one marks the collector failed", PL,
     "                if last is not None and at < last:", "                if False:", [T(BROKEN_OLDER, ORDER)]),
    ("ingest says facts went stale when none did", V2 + "cli.py",
     "        if stale:\n            print(", "        if True:\n            print(", [T(BROKEN_OLDER, ORDER)]),
    ("replay ignores the k8s snapshot's cluster", PL,
     'k8s_collector.apply(self.store, content["data"], content["cluster"], at, tuple(content["outside"]))',
     'k8s_collector.apply(self.store, content["data"], self.cluster, at, tuple(content["outside"]))',
     [T(REBUILDS, ORDER)]),
    ("replay ignores the outside range", PL,
     'k8s_collector.apply(self.store, content["data"], content["cluster"], at, tuple(content["outside"]))',
     'k8s_collector.apply(self.store, content["data"], content["cluster"], at, self.outside)',
     [T(REBUILDS, ORDER)]),
    ("reopened recorded as opened", PL, '"reopened" if old else "opened"', '"opened"', [T(REOPENED, ORDER)]),
    ("history leaves out snapshots refused as older", HIST,
     '    for s in store.snapshots_to_replay(("applied", "older")):', '    for s in store.snapshots_to_replay(("applied",)):',
     [T(FEW_ORDERS, ORDER), "tests/test_v2_journal_size.py::test_a_snapshot_sent_after_prune_is_ordered_as_before"]),
    ("history replays a snapshot that conflicts", HIST,
     '    for s in store.snapshots_to_replay(("applied", "older")):',
     '    for s in store.snapshots_to_replay(("applied", "older", "conflict")):', [T(SAME_TIME, ORDER)]),
    ("history replays a record before a snapshot of the same time", HIST, "    out = [(at, 0, ", "    out = [(at, 2, ",
     [T(AT_SNAPSHOT, ORDER)]),
    ("history leaves out change records", HIST,
     '    out += [(c["time"], 1, c["event_id"], c["change"]) for c in store.model_changes()]\n', "",
     [T(LATE_DELETE, ORDER)]),
    ("history records nothing", HIST, "    pipe.recorder = []\n", "", [T(LATE_DELETE, ORDER)]),
    ("history leaves out detections", HIST, '    for f in store.findings(kind="detection"):',
     "    for f in []:", [T(DATA_TIME, ORDER)]),
    ("refused snapshots not shown", V2 + "render.py",
     '    if refused:\n        out += ["", "Snapshots refused:"] + refused\n', "", [T(OLDER, ORDER), T(SAME_TIME, ORDER)]),
    ("held records not shown", V2 + "render.py", "        for rule_id, n in sorted(held.items()):",
     "        for rule_id, n in []:", [T(HELD, ORDER)]),
    ("records waiting for a role counted as ever, not now", V2 + "render.py",
     '    changes["model_change_role_not_in_model"] = len(store.model_changes(status="pending"))\n', "",
     [T(PENDING, ORDER)]),
    ("history path not escaped", V2 + "render.py",
     "            out.append(f\"  path: {' -> '.join(safe(p, 300) for p in f['path'])}\")",
     "            out.append(f\"  path: {' -> '.join(p for p in f['path'])}\")", [T(HIST_OUT, ORDER)]),
    ("findings --history ignored", V2 + "cli.py", "        if a.history:", "        if False:", [T(HIST_OUT, ORDER)]),
    ("ingest exits 0 after a refusal", V2 + "cli.py", "    return 2 if noted else 3 if refused else 0",
     "    return 2 if noted else 0", [T(INGEST, ORDER), T(REPEAT_FIRST, SOURCES)]),
    # Slice snapshot-repeat: only the last snapshot applied is a repeat.
    ("a snapshot applied before a newer one reads as a repeat when sent again", PL,
     "        if at == last and any(", "        if any(", [T(REPEAT, ORDER), T(NORMALISED, ORDER)]),
    ("refusing a snapshot applied before rewrites its journal entry as refused", V2 + "store.py",
     "INSERT OR IGNORE INTO snapshots", "INSERT OR REPLACE INTO snapshots", [T(REPEAT, ORDER)]),
    ("other content at an older snapshot's time refused as older, not as a conflict", PL,
     "        if others or (last is not None and at == last):",
     "        if (others and at >= (last or at)) or (last is not None and at == last):", [T(OLDER_CONFLICT, ORDER)]),
    # Review of slice snapshot-repeat: the faults it fixed, and a control that had no test.
    ("a snapshot applied before a newer one refused as a conflict when another was refused at its time", PL,
     "            others = []\n", "            pass\n", [T(OLDER_AFTER_CONFLICT, ORDER)]),
    ("a repeat measured against the last attempt, not the last good run", PL,
     "        if at == last and any(", '        if at == (health or {}).get("last_attempt") and any(',
     [T(REPEAT_AFTER_FAILURE, ORDER)]),
    ("a refused or failed k8s snapshot sets the cluster name", V2 + "cli.py",
     "    opened = resolved = 0\n", '    store.set_setting("cluster", pipe.cluster)\n    opened = resolved = 0\n',
     [T(CLUSTER_KEPT, ORDER)]),
    ("an export's cluster name not used for its pods", V2 + "cli.py",
     '            pipe.cluster = m["cluster"]\n', "            pass\n", [T(CLUSTER_KEPT, ORDER)]),
    ("cluster name in an export manifest printed raw in the mismatch error", V2 + "cli.py",
     "f\" {term(m['cluster'])}\")", "f\" {m['cluster']}\")", [T(CLUSTER_ESCAPED, ORDER)]),
    ("--cluster value printed raw in the mismatch error", V2 + "cli.py",
     'f"--cluster {term(a.cluster)} does not', 'f"--cluster {a.cluster} does not', [T(CLUSTER_ESCAPED, ORDER)]),
    ("unknown option of a command ignored", "src/codeguardian/cli.py",
     '        ap.error(f"unrecognized arguments: {\' \'.join(extra)}")', "        pass",
     [T("test_unknown_option_of_a_command_is_refused_with_exit_2", CORE)]),
    # ask names a source its answer rests on that is not current (slice 2e).
    ("ask rests on no collector of the find type", ASKS, '    names = set(TYPE_SOURCES[q["find"]])',
     "    names = set()", [T(ASK_NEVER_RAN, SOURCES), T(RESTS_ON, SOURCES)]),
    ("ask ignores the collectors of a walked edge", ASKS, '        names.update(edge_sources(s["edge"], pairs))',
     "        pass", [T(RESTS_ON, SOURCES)]),
    ("ask ignores a step's own to type", ASKS, '        far = [s["to"]] if s.get("to") else',
     "        far = [] if s.get(\"to\") else", [T(RESTS_ON, SOURCES)] + [T(f"{ASK_NOT_CURRENT}[{c}]", SOURCES) for c in NOT_CURRENT_CASES]),
    ("ask takes the edge's end types in place of a step's to", ASKS, '        far = [s["to"]] if s.get("to") else',
     "        far = [p[1] if s[\"dir\"] == \"out\" else p[0] for p in pairs] if False else", [T(RESTS_ON, SOURCES)]),
    ("ask ignores the far end of a step with no to", ASKS,
     "[p[1 - near] for p in pairs]", "[]", [T(RESTS_ON, SOURCES)]),
    ("ask reads the far end of a step at the near end", ASKS,
     "[p[1 - near] for p in pairs]", "[p[near] for p in pairs]", [T(RESTS_ON, SOURCES)]),
    ("ask lists sources in name order, not the order findings uses", ASKS,
     "    return sorted(names, key=lambda n: (order.get(n, len(order)), n))", "    return sorted(names)",
     [T(RESTS_ON, SOURCES)]),
    ("TYPE_SOURCES puts pods in the AI inventory", V2 + "schema.py", '    "pod": ("k8s.state",),',
     '    "pod": ("ai.inventory",),', [T(TYPE_SRC, SOURCES)]),
    ("TYPE_SOURCES leaves out a type", V2 + "schema.py", '    "iam_group": ("aws.state",),\n', "",
     [T(TYPE_SRC, SOURCES)]),
    ("ask ignores sources that are not current", CLI,
     '        held = [line for name in sources(result["query"]) for line in not_current(store, name, clock.now())]',
     "        held = []", [T(ASK_NEVER_RAN, SOURCES)] + [T(f"{ASK_NOT_CURRENT}[{c}]", SOURCES) for c in NOT_CURRENT_CASES] + [T(ASK_FORGE, SOURCES), T(ASK_REFUSED, SOURCES)]),
    ("ask checks every collector, not those the answer rests on", CLI,
     'for name in sources(result["query"]) for line', 'for name in ("aws.state", "k8s.state", "ai.inventory") for line',
     [T(f"{ASK_NOT_CURRENT}[{c}]", SOURCES) for c in NOT_CURRENT_CASES]),
    ("ask notes a source but exits 0", CLI, '        return 2 if held or result["cannot_match"] or result["not_evaluated"] else 0',
     '        return 2 if result["cannot_match"] or result["not_evaluated"] else 0',
     [T(ASK_NEVER_RAN, SOURCES)] + [T(f"{ASK_NOT_CURRENT}[{c}]", SOURCES) for c in NOT_CURRENT_CASES] + [T(ASK_FORGE, SOURCES), T(ASK_REFUSED, SOURCES)]),
    ("ask exits 2 with no note", CLI, '        for line in held:\n            print(f"note: {term(line)}")\n        if held:',
     "        for line in held:\n            pass\n        if held:",
     [T(ASK_NEVER_RAN, SOURCES)] + [T(f"{ASK_NOT_CURRENT}[{c}]", SOURCES) for c in NOT_CURRENT_CASES] + [T(ASK_FORGE, SOURCES)]),
    ("ask notes a source without saying the answer is not evaluated", CLI,
     '            print("note: the answer below rests on facts that may not hold now, so it counts as not evaluated")',
     "            pass", [T(ASK_NEVER_RAN, SOURCES)] + [T(f"{ASK_NOT_CURRENT}[{c}]", SOURCES) for c in NOT_CURRENT_CASES] + [T(ASK_FORGE, SOURCES)]),
    ("a query that cannot match exits 0", CLI, '        return 2 if held or result["cannot_match"] or result["not_evaluated"] else 0',
     '        return 2 if held or result["not_evaluated"] else 0', [T(ASK_NO_MATCH, SOURCES)]),
    ("an answer from current sources exits 2", CLI, '        return 2 if held or result["cannot_match"] or result["not_evaluated"] else 0',
     "        return 2", [T(ASK_NO_MATCH, SOURCES), T(ASK_NEVER_RAN, SOURCES)]
     + [T(f"{ASK_NOT_CURRENT}[{c}]", SOURCES) for c in NOT_CURRENT_CASES]),
    ("a refused query exits 0", CLI, '            print(f"query refused: {term(exc)}", file=sys.stderr)\n            return 2',
     '            print(f"query refused: {term(exc)}", file=sys.stderr)\n            return 0', [T(ASK_REFUSED, SOURCES)]),
    # Found by the review of slice 2e on 2026-11-25.
    ("a filter on irsa_status rests on the k8s collector only", ASKS,
     '        names.update(ATTR_SOURCES.get((q["find"], c["attr"]), ()))', "        pass", [T(ASK_IRSA, SOURCES)]),
    ("ATTR_SOURCES leaves out irsa_status", V2 + "schema.py", '    ("service_account", "irsa_status"): ("aws.state",),\n',
     "", [T(ASK_IRSA, SOURCES)]),
    ("every filter rests on the AWS collector", ASKS, 'ATTR_SOURCES.get((q["find"], c["attr"]), ())',
     'ATTR_SOURCES.get((q["find"], c["attr"]), ("aws.state",))', [T(ASK_IRSA, SOURCES)]),
    ("only the first step of a walk adds its sources", ASKS,
     "            names.update(TYPE_SOURCES[t])\n    order", "            names.update(TYPE_SOURCES[t])\n        break\n    order",
     [T(EVERY_STEP, SOURCES)]),
    ("ask checks only the first source its answer rests on", CLI, 'for name in sources(result["query"]) for line',
     'for name in sources(result["query"])[:1] for line', [T(ASK_EVERY_SOURCE, SOURCES)]),
    ("ask prints only the first note", CLI, '        for line in held:\n            print(f"note: {term(line)}")',
     '        for line in held[:1]:\n            print(f"note: {term(line)}")',
     [T(ASK_EVERY_SOURCE, SOURCES), T(ASK_EVERY_REASON, SOURCES)]),
    ("one reason per source", V2 + "render.py", "            held.append(refused_line(r))\n    return held",
     "            held.append(refused_line(r))\n    return held[:1]", [T(ASK_EVERY_REASON, SOURCES)]),
    ("a conflict measured from the last attempt, not the last good run", V2 + "render.py",
     '    last = (s or {}).get("last_success") or ""', '    last = (s or {}).get("last_attempt") or ""',
     [T(ASK_EVERY_REASON, SOURCES)]),
    ("a failed model call escapes as an error", CLI,
     "        except Exception as exc:  # a failed model call, or an answer that cannot be read, is no answer\n"
     '            print(f"no answer: {term(type(exc).__name__)}: {term(exc)}", file=sys.stderr)\n            return 2\n',
     "", [T(ASK_FAILED, SOURCES)]),
    ("a failed model call exits 0", CLI,
     '            print(f"no answer: {term(type(exc).__name__)}: {term(exc)}", file=sys.stderr)\n            return 2',
     '            print(f"no answer: {term(type(exc).__name__)}: {term(exc)}", file=sys.stderr)\n            return 0',
     [T(ASK_FAILED, SOURCES)]),
    ("a failed model call's error not escaped", CLI,
     'is no answer\n            print(f"no answer: {term(type(exc).__name__)}: {term(exc)}"',
     'is no answer\n            print(f"no answer: {type(exc).__name__}: {exc}"', [T(ASK_FAILED, SOURCES)]),
    ("ask with no saved answer exits 1", CLI,
     '                print("codeguardian ask: error: --provider recorded needs --answer", file=sys.stderr)\n'
     "                return 2",
     '                print("codeguardian ask: error: --provider recorded needs --answer", file=sys.stderr)\n'
     "                return 1", [T(ASK_FAILED, SOURCES)]),
    # Found by the local re-check at the merge of slices 2b and 2e on 2026-11-25.
    ("only the first filter adds the sources of its attr", ASKS,
     'for c in q["where"]:\n        names.update(ATTR', 'for c in q["where"][:1]:\n        names.update(ATTR',
     [T(EVERY_FILTER, SOURCES)]),
    # A snapshot sent again names a source that is not current (slice 2f).
    ("a repeat ignores a source that is not current", CLI, "            held = not_current(store, name, clock.now())",
     "            held = []", [T(f"{REPEAT_NOTED}[{c}]", SOURCES) for c in NOT_CURRENT_CASES] + [T(REPEAT_FIRST, SOURCES)]),
    ("a repeat's note not printed", CLI, '                print(f"note: {term(line)}")', "                pass",
     [T(f"{REPEAT_NOTED}[{c}]", SOURCES) for c in NOT_CURRENT_CASES] + [T(REPEAT_FIRST, SOURCES)]),
    ("a repeat's note does not say the snapshot sent again shows nothing", CLI,
     'print(f"note: sending this snapshot again does not show that the facts of {name} still hold" if repeat\n',
     'print("" if repeat\n',
     [T(f"{REPEAT_NOTED}[{c}]", SOURCES) for c in NOT_CURRENT_CASES] + [T(REPEAT_FIRST, SOURCES)]),
    ("a noted repeat exits 0", CLI, "    return 2 if noted else 3 if refused else 0", "    return 3 if refused else 0",
     [T(f"{REPEAT_NOTED}[{c}]", SOURCES) for c in NOT_CURRENT_CASES] + [T(REPEAT_FIRST, SOURCES)]),
    ("a refusal's exit 3 comes before a noted repeat's 2", CLI, "    return 2 if noted else 3 if refused else 0",
     "    return 3 if refused else 2 if noted else 0", [T(REPEAT_FIRST, SOURCES), T(APPLIED_FIRST, SOURCES)]),
    # The review of slice 2f: every source and every reason, a failure in the same ingest, exit 1.
    ("a repeat notes only the first reason its source is not current", CLI,
     '            for line in held:\n                print(f"note: {term(line)}")\n',
     '            for line in held[:1]:\n                print(f"note: {term(line)}")\n', [T(REPEAT_EVERY, SOURCES)]),
    ("only the first source sent again is checked", CLI, "            held = not_current(store, name, clock.now())",
     "            held = [] if noted else not_current(store, name, clock.now())", [T(REPEAT_EVERY, SOURCES)]),
    ("a repeat's last note names k8s.state whatever was sent", CLI, "the facts of {name} still hold",
     "the facts of k8s.state still hold", [T(REPEAT_EVERY, SOURCES)]),
    ("a repeat of the AI inventory is not checked", CLI, "            held = not_current(store, name, clock.now())",
     '            held = not_current(store, name, clock.now()) if name != "ai.inventory" else []',
     [T(REPEAT_EVERY, SOURCES)]),
    ("a repeat's last note dropped when another collector failed", CLI, "            if held:\n                print(",
     "            if held and not errors:\n                print(", [T(REPEAT_FAILED, SOURCES), T(APPLIED_FAILS, SOURCES)]),
    ("ingest's help does not name exit 1", CLI,
     'in the model, 1 the options were refused"\n                " and the model is unchanged, 2 a',
     'in the model,"\n                " 2 a', [T(INGEST_CODES, SOURCES)]),
    # Found by the local re-check at the merge of slice 2f on 2026-11-25.
    ("ingest's help gives 2 only to a failed collector or a noted repeat", CLI,
     ' (a note says why), or the command line was not understood, 3 a"', ' (a note says why), 3 a"',
     [T(INGEST_CODES, SOURCES)]),
    # GitHub as the first SaaS source (slice 3).
    ("ruleset rules' required checks ignored", GHC,
     '        if r["type"] != "required_status_checks":\n            continue',
     '        if True:\n            continue',
     [T("test_default_branch_without_a_required_check_opens_post_gh_001", GH), T(f"{GH_KEEP_CHECK}[branch_rules]", GH)]),
    ("classic protection's checks ignored", GHC, '    return sorted(set(contexts) | {c["context"] for c in checks})',
     "    return []", [T("test_default_branch_without_a_required_check_opens_post_gh_001", GH),
                       T(f"{GH_CLASSIC}[non-admins]", GH), T(f"{GH_KEEP_CHECK}[branch]", GH)]),
    ("a check from one source is not enough", GHC, '    if ruleset or protection:\n        return "required"',
     '    if ruleset and protection:\n        return "required"',
     [T("test_default_branch_without_a_required_check_opens_post_gh_001", GH)]),
    ("POST-GH-001 fires on a setting that is not evaluated", V2 + "rules/posture.toml",
     'where = [{ attr = "default_branch_checks", op = "eq", value = "none" }]',
     'where = [{ attr = "default_branch_checks", op = "ne", value = "required" }]',
     [T(f"{GH_NOT_NONE}[{c}]", GH) for c in ("unknown-level", "rule-without-parameters", "protection-missing")]
     + [T("test_repository_without_a_default_branch_is_not_evaluated", GH)]),
    ("enforcement off read as enforced", GHC, '    if level == "off":\n        return []',
     '    if level == "nope":\n        return []', [T(f"{GH_CLASSIC}[enforcement-off]", GH)]),
    ("an enforced level with no checks reads as required", GHC,
     '    return sorted(set(contexts) | {c["context"] for c in checks})',
     '    return sorted(set(contexts) | {c["context"] for c in checks}) or ["(any)"]', [T(f"{GH_CLASSIC}[no-checks]", GH)]),
    ("non_admins read as not enforced", GHC, 'ENFORCED = ("non_admins", "everyone")', 'ENFORCED = ("everyone",)',
     [T(f"{GH_CLASSIC}[non-admins]", GH)]),
    ("an unknown enforcement level read as off", GHC, "    if level not in ENFORCED:\n        notes.append(",
     "    if level not in ENFORCED:\n        return []\n        notes.append(", [T(f"{GH_NOT_NONE}[unknown-level]", GH)]),
    ("a check rule of unknown form read as no check", GHC,
     '            notes.append("a required_status_checks rule of the default branch has a form the collector does not'
     ' read")\n            return None',
     '            notes.append("a required_status_checks rule of the default branch has a form the collector does not'
     ' read")\n            continue', [T(f"{GH_NOT_NONE}[rule-without-parameters]", GH)]),
    ("missing branch protection read as none", GHC,
     '        notes.append("classic branch protection of the default branch: not in the answer")\n        return None',
     '        notes.append("classic branch protection of the default branch: not in the answer")\n        return []',
     [T(f"{GH_NOT_NONE}[protection-missing]", GH)]),
    ("a check setting not read counts as none", GHC, '    if ruleset is None or protection is None:\n        return "not evaluated"',
     '    if False:\n        return "not evaluated"',
     [T(f"{GH_NOT_NONE}[{c}]", GH) for c in ("unknown-level", "rule-without-parameters", "protection-missing")]
     + [T("test_repository_without_a_default_branch_is_not_evaluated", GH), T(f"{GH_KEEP_CHECK}[branch]", GH)]),
    ("a repository without a default branch reads as none", GHC,
     '        attrs["ruleset_checks"] = attrs["protection_checks"] = None',
     '        attrs["ruleset_checks"] = attrs["protection_checks"] = []',
     [T("test_repository_without_a_default_branch_is_not_evaluated", GH)]),
    ("read_only taken as false", GHC, '"read_only": k["read_only"],', '"read_only": False,',
     [T("test_deploy_key_with_write_access_opens_post_gh_002_and_a_read_only_key_does_not", GH)]),
    ("POST-GH-002 tests a read-only key", V2 + "rules/posture.toml",
     'where = [{ attr = "read_only", op = "eq", value = false }]', 'where = [{ attr = "read_only", op = "eq", value = true }]',
     [T("test_deploy_key_with_write_access_opens_post_gh_002_and_a_read_only_key_does_not", GH)]),
    ("the approve flag ignored", GHC, "    return perms, approve\n", "    return perms, False\n",
     [T("test_actions_that_may_approve_pull_requests_open_post_gh_003", GH)]),
    ("POST-GH-003 fires when the flag is not known", V2 + "rules/posture.toml",
     'where = [{ attr = "actions_can_approve_pull_requests", op = "eq", value = true }]',
     'where = [{ attr = "actions_can_approve_pull_requests", op = "ne", value = false }]',
     [T(f"{GH_WP_VALUE}[{c}]", GH) for c in ("unknown-value", "missing")]),
    ("write by default ignored", GHC, '    if perms not in ("read", "write"):', '    if perms not in ("read",):',
     [T("test_workflow_permissions_that_default_to_write_open_post_gh_004", GH)]),
    ("POST-GH-004 fires when the value is not known", V2 + "rules/posture.toml",
     'where = [{ attr = "default_workflow_permissions", op = "eq", value = "write" }]',
     'where = [{ attr = "default_workflow_permissions", op = "ne", value = "read" }]',
     [T(f"{GH_WP_VALUE}[{c}]", GH) for c in ("unknown-value", "missing")]),
    ("an unknown permission value kept", GHC, "        perms = None\n    if not isinstance(approve, bool):",
     "        pass\n    if not isinstance(approve, bool):", [T(f"{GH_WP_VALUE}[unknown-value]", GH)]),
    ("a missing approve flag reads as false", GHC, "        approve = None\n    return perms, approve",
     "        approve = False\n    return perms, approve", [T(f"{GH_WP_VALUE}[missing]", GH)]),
] + [
    (f"a failed {part} is not noted", GHC, "        if _error(entry[part]):\n            _note(notes, part,",
     f"        if _error(entry[part]) and part != {part!r}:\n            _note(notes, part,", [T(f"{GH_SHOWS}[{part}]", GH)])
    for part in ("branch", "branch_rules", "deploy_keys", "rulesets", "secrets", "workflow_permissions", "workflows",
                 "oidc_subject", "environments")
] + [
    ("a repository finding drops what was not read", V2 + "posture.py", 'NOTED = PRINCIPALS + ("repository",)',
     "NOTED = PRINCIPALS", [T(f"{GH_SHOWS}[{p}]", GH) for p in ("rulesets", "secrets")]),
    ("a failed deploy key list deletes the keys", GHC, '"deploy_keys": ("holds", "deploy_key", False),', "",
     [T(f"{GH_KEEP}[deploy_keys]", GH)]),
    ("a failed ruleset list deletes the rulesets", GHC, '"rulesets": ("protects", "ruleset", True), ', "",
     [T(f"{GH_KEEP}[rulesets]", GH)]),
    ("a failed secret list deletes the secrets", GHC, '"secrets": ("holds", "actions_secret", False), ', "",
     [T(f"{GH_KEEP}[secrets]", GH)]),
    ("a failed workflow list deletes the workflows", GHC, '"workflows": ("contains", "workflow", False)}', "}",
     [T(f"{GH_KEEP}[workflows]", GH)]),
    ("failed workflow permissions forget the last answer", GHC,
     '        perms, approve = old.get("default_workflow_permissions"), old.get("actions_can_approve_pull_requests")',
     "        perms, approve = None, None", [T(f"{GH_KEEP}[workflow_permissions]", GH)]),
    ("every part is kept as if it was not read", GHC, "            if _error(entry[part]):\n                keep(rid, part)",
     "            if True:\n                keep(rid, part)",
     [T(f"{GH_KEEP}[{p}]", GH) for p in ("deploy_keys", "rulesets", "secrets", "workflows")]),
    ("the last answer about another branch kept", GHC, '        last = old if old.get("default_branch") == branch else {}',
     "        last = old", [T(f"{GH_KEEP_CHECK}[{p}]", GH) for p in ("branch_rules", "branch")]),
    ("failed ruleset rules forget the last answer", GHC, 'last.get("ruleset_checks") if _error(entry["branch_rules"])',
     'None if _error(entry["branch_rules"])', [T(f"{GH_KEEP_CHECK}[branch_rules]", GH)]),
    ("failed branch protection forgets the last answer", GHC, 'last.get("protection_checks") if _error(entry["branch"])',
     'None if _error(entry["branch"])', [T(f"{GH_KEEP_CHECK}[branch]", GH)]),
    # Decided by the user on 2026-11-30: every listing can leave out private repositories.
    ("a listing deletes the private repositories it leaves out", GHC, '    for e in store.edges(aid, "contains"):\n',
     "    for e in []:\n", [T(f"{GH_KEPT}[owner]", GH), T(f"{GH_KEPT}[public]", GH)]),
    ("the owner's own listing taken as the whole list", GHC, '    for e in store.edges(aid, "contains"):\n',
     '    for e in (store.edges(aid, "contains") if data["listing"] != "owner" else []):\n',
     [T(f"{GH_KEPT}[owner]", GH)]),
    ("a kept repository confirmed as if listed", GHC, '            seen_e.add(r["id"])\n            for part in CHILDREN:',
     '            seen_e.add(r["id"])\n            store.upsert_entity(r["id"], r["type"], r["attrs"], {}, SOURCE, at)\n'
     '            for part in CHILDREN:', [T(f"{GH_KEPT}[owner]", GH), T(f"{GH_KEPT}[public]", GH)]),
    ("the source line leaves out the listing", GHC,
     '    return [LISTINGS[data["listing"]].format(login=data["account"]["login"])] + list(NEVER_READ)',
     "    return list(NEVER_READ)", [T(f"{GH_SOURCE_LINE}[{k}]", GH) for k in ("organization", "owner", "public")]),
    ("the source line leaves out the bypass lists", GHC,
     'NEVER_READ = ("bypass lists of rulesets and branch protection (not in this export)",\n              ',
     "NEVER_READ = (", [T(f"{GH_SOURCE_LINE}[organization]", GH)]),
    ("the owner's listing named as the whole list", GHC,
     '    "owner": "private repositories of {login} that the token cannot see (the account\'s own token lists only"\n'
     '             " those its scopes or its selected repositories reach)",',
     '    "owner": "",', [T(f"{GH_SOURCE_LINE}[owner]", GH)]),
    ("a user's public listing given the organisation's note", GHC,
     '    "public": "private repositories of {login} (the token is not the account\'s own, so only public ones are listed)",',
     '    "public": "private repositories of {login} that the token cannot see (an organisation lists them only"\n'
     '              " to its members)",', [T(f"{GH_SOURCE_LINE}[public]", GH)]),
    # Found by the local re-check at the merge of slice 3 on 2026-11-30.
    ("a total_count that is not an int read as the count", GHC,
     'need(isinstance(value, dict) and _int(value.get("total_count")) and isinstance(value.get(key), list)',
     'need(isinstance(value, dict) and isinstance(value.get(key), list)', [T(GH_REFUSED, GH)]),
    ("an empty login or name read", GHC, 'return isinstance(value, str) and value != ""',
     "return isinstance(value, str)", [T(GH_REFUSED, GH)]),
    ("an archived flag of another type kept", GHC,
     '"archived": repo.get("archived") if isinstance(repo.get("archived"), bool) else None}',
     '"archived": repo.get("archived")}', [T(GH_ARCHIVED, GH)]),
    ("one page of a secret list read as all of it", GHC, '            need(len(value[key]) == value["total_count"], "github",',
     '            need(True, "github",', [T(GH_REFUSED, GH)]),
    ("a repository listed twice read twice", GHC,
     '    need(full.lower() not in names, "github", f"the repository list holds {full!r} twice")', "    pass",
     [T(GH_REFUSED, GH)]),
    ("a repository of another owner read", GHC,
     '    need(full.split("/")[0].lower() == login.lower(), "github", f"{full!r} is not a repository of {login!r}")',
     "    pass", [T(GH_REFUSED, GH)]),
    ("a part that was not collected read as empty", GHC,
     "    need(not missing, \"github\", f\"{full!r}: {', '.join(missing)} not collected\")", "    pass", [T(GH_REFUSED, GH)]),
    ("a listing not checked against the account type", GHC,
     '    need((data["listing"] == "organization") == (acct["type"] == "Organization"), "github",',
     '    need(True, "github",', [T(GH_REFUSED, GH)]),
    ("read_only of any type read", GHC,
     '\n                                                 and isinstance(k.get("read_only"), bool) for k in value),',
     " for k in value),", [T(GH_REFUSED, GH)]),
    ("a ruleset listed twice read twice", GHC, '            _unique(value, "id", what)\n        elif part == "branch_rules":',
     '            pass\n        elif part == "branch_rules":', [T(GH_REFUSED, GH)]),
    ("a finding note printed raw", V2 + "render.py", '        lines.append(f"  note: {safe(n, NOTE_LIMIT)}")',
     '        lines.append(f"  note: {n}")', [T(GH_HOSTILE, GH), T(OD_HOSTILE, OD), TT(TR_HOSTILE), TT(TR_OP_HOSTILE),
                                          TT(TR_POL_HOSTILE)]),
    ("an ask row printed raw", V2 + "render.py", "    out += [f\"- {safe(r['id'], 300)}\"", "    out += [f\"- {r['id']}\"",
     [T(GH_HOSTILE, GH)]),
    ("a description not kept as data", GHC, '{"repository": {"description": str(repo.get("description") or "")}}',
     "{}", [T(GH_HOSTILE, GH)]),
    ("ingest drops --github", CLI, '"ai": a.ai, "github": a.github, ', '"ai": a.ai, "github": None, ', [T(GH_HOSTILE, GH)]),
    ("a walk from a pod to its agent rests on GitHub too", V2 + "schema.py",
     '    ("contains", "pod", "agent"): ("ai.inventory",),', '    ("contains", "pod", "agent"): ("ai.inventory", "github.state"),',
     [T(GH_NEVER_RAN, GH)]),
    ("ask counts every pair of an edge", ASKS,
     '        pairs = [p for p in EDGE_MEANINGS[s["edge"]][1] or () if p[near] in at]',
     '        pairs = list(EDGE_MEANINGS[s["edge"]][1] or ())', [T(GH_NEVER_RAN, GH), T(RESTS_ON, SOURCES)]),
    ("detection rests on every pair of an edge", V2 + "detect.py",
     '        pairs = [p for p in EDGE_MEANINGS[step["edge"]][1] or () if p[far] == step["to"]] or None',
     "        pairs = None", [T(GH_NEVER_RAN, GH)]),
    ("pair sources ignored", V2 + "schema.py",
     "        for name in PAIR_SOURCES.get((etype, src, dst), EDGE_SOURCES.get(etype, ())):",
     "        for name in EDGE_SOURCES.get(etype, ()):", [T(GH_NEVER_RAN, GH)]),
    ("a repository rests on no collector", V2 + "schema.py", '    "repository": ("github.state",),', '    "repository": (),',
     [T(GH_NEVER_RAN, GH), T(TYPE_SRC, SOURCES)]),
    ("findings leave out the GitHub source", V2 + "render.py",
     'COLLECTORS = ("aws.state", "k8s.state", "ai.inventory", "github.state", "entra.state")',
     'COLLECTORS = ("aws.state", "k8s.state", "ai.inventory", "entra.state")', [T(GH_NEVER_RAN, GH)]),
    ("holds joins only secrets", V2 + "schema.py", '(("repository", "actions_secret"), ("repository", "deploy_key"))',
     '(("repository", "actions_secret"),)', [T(GH_PAIRS, GH)]),
    ("contains from an account written by the AI inventory", V2 + "schema.py",
     '    ("contains", "github_account", "repository"): ("github.state",),',
     '    ("contains", "github_account", "repository"): ("ai.inventory",),', [T(GH_PAIRS, GH), T(GH_NEVER_RAN, GH)]),
    ("the history leaves out older snapshots", HIST, '    for s in store.snapshots_to_replay(("applied", "older")):',
     '    for s in store.snapshots_to_replay(("applied",)):', [T("test_history_replays_github_snapshots_in_data_time", GH)]),
    ("the export keeps the deploy key text", EXPORT,
     '    return {k: v for k, v in key.items() if k != "key"} if isinstance(key, dict) else key', "    return key",
     [T(GH_ROUNDTRIP, GH)]),
    ("an HTTP error code read as Failed", EXPORT,
     '        code = f"HTTP {m.group(1)}" if m else (exc.error_code or "Failed")',
     '        code = exc.error_code or "Failed"', [T(GH_ROUNDTRIP, GH), T(GH_ONE_REPO, GH)]),
    ("ingest drops the export's not-evaluated lines", CLI,
     '                    print(f"repository {term(repo)}: {term(part)} not read ({term(code)}); shown as not evaluated")',
     "                    pass", [T(GH_ROUNDTRIP, GH)]),
    ("--github and --github-export both accepted", CLI,
     '    if a.github_export and a.github:\n        raise SystemExit(', '    if False:\n        raise SystemExit(',
     [T(GH_ROUNDTRIP, GH)]),
    ("a GitHub manifest without an owner read", V2 + "collectors/manifest.py",
     '    if named(m, kind) is None and not (kind == "aws" and m.get(key) is None):\n',
     '    if kind != "github" and named(m, kind) is None and not (kind == "aws" and m.get(key) is None):\n',
     [T(GH_MANIFEST, GH)] + [f"tests/test_v2_estate_file.py::{EF_FORM}[github-{w}]" for w in EF_NAMES]),
    ("a GitHub manifest's not_evaluated map not checked", V2 + "collectors/manifest.py",
     '        if not (isinstance(ne, dict) and all(isinstance(v, dict)',
     '        if False and (isinstance(ne, dict) and all(isinstance(v, dict)', [T(GH_MANIFEST, GH)]),
    ("another user's token lists as the owner's", EXPORT, '        own = isinstance(me, str) and me.lower() == login.lower()',
     "        own = True", [T(GH_USER, GH)]),
    ("the owner's own token lists public repositories only", EXPORT,
     '        own = isinstance(me, str) and me.lower() == login.lower()', "        own = False", [T(GH_USER, GH)]),
    ("a failed account read goes on", EXPORT, '    acct = _object(f"users/{owner}", "account")',
     '    acct = {"login": owner, "type": "Organization"}', [T(f"{GH_LIST}[account-404]", GH)]),
    ("a failed repository list reads as no repositories", EXPORT, '    repos = _pages(base, "repository list")\n',
     '    repos = _part(lambda: _pages(base, "repository list"))\n    repos = repos if isinstance(repos, list) else []\n',
     [T(f"{GH_LIST}[list-403]", GH), T(f"{GH_LIST}[list-truncated]", GH)]),
    ("a repository of another owner exported", EXPORT,
     '        if not isinstance(full, str) or full.count("/") != 1 or not all(full.split("/")) \\\n'
     '                or full.split("/")[0].lower() != login.lower():',
     "        if not isinstance(full, str):", [T(f"{GH_LIST}[list-other-owner]", GH)]),
    ("a failed call on one repository stops the export", EXPORT,
     "        return fn()\n    except CommandFailed as exc:\n        m = HTTP_ERROR.search(exc.stderr)",
     "        return fn()\n    except KeyError as exc:\n        m = HTTP_ERROR.search(exc.stderr)", [T(GH_ONE_REPO, GH)]),
    ("a short list passes as whole", EXPORT, "    if len(items) != total:\n        raise ExportError(",
     "    if False:\n        raise ExportError(", [T(GH_ONE_REPO, GH)]),
    ("an answer that is not an object kept", EXPORT,
     '    if not isinstance(data, dict):\n        raise ExportError(f"{what}: the answer is not an object")',
     '    if False:\n        raise ExportError(f"{what}: the answer is not an object")', [T(GH_ONE_REPO, GH)]),
    ("a repository name not checked before a call", EXPORT,
     "    if not (LOGIN.fullmatch(owner) and REPO_NAME.fullmatch(name)):", "    if False:", [T(GH_NO_WRITE, GH)]),
    ("the branch not encoded", EXPORT, '        b = quote(branch, safe="")', "        b = branch", [T(GH_NO_WRITE, GH)]),
    ("a branch with a control character passed on", EXPORT,
     ' and branch not in (".", "..") and branch.isprintable()', ' and branch not in (".", "..")', [T(GH_NO_WRITE, GH)]),
    ("an owner that is not a login passed on", EXPORT, "    if not isinstance(owner, str) or not LOGIN.fullmatch(owner):",
     "    if not isinstance(owner, str):", [T(GH_NO_WRITE, GH)]),
    ("a gh call with options allowed", EXPORT,
     "        return len(argv) == 3 and any(p.fullmatch(argv[2]) for p in GH_READS)",
     "        return any(p.fullmatch(argv[2]) for p in GH_READS)", [T(GH_RUN, GH)]),
    ("any gh api path allowed", EXPORT, "        return len(argv) == 3 and any(p.fullmatch(argv[2]) for p in GH_READS)",
     "        return len(argv) == 3", [T(GH_RUN, GH)]),
    ("a repository segment may be ..", EXPORT, '_REPO = r"(?!\\.\\.?/)[A-Za-z0-9._-]{1,100}"',
     '_REPO = r"[A-Za-z0-9._-]{1,100}"', [T(GH_RUN, GH)]),
    ("a branch segment may be ..", EXPORT, '_BRANCH = r"(?!\\.\\.?(?:\\?|$))[A-Za-z0-9._~%-]{1,800}"',
     '_BRANCH = r"[A-Za-z0-9._~%-]{1,800}"', [T(GH_RUN, GH)]),
    ('disabled classic protection read for its checks', GHC, '    if prot.get("enabled") is False:\n        return []\n',
     '', [T(GH_DISABLED, GH)]),
    ('enabled protection without status checks not evaluated', GHC, '    if rsc is None:\n        return []\n',
     '    if rsc is None:\n        return None\n', [T(GH_ENABLED_NONE, GH)]),
    ('a check one source requires lost when the other is not read', GHC, '    if ruleset or protection:\n        return "required"\n    if ruleset is None or protection is None:\n        return "not evaluated"\n',
     '    if ruleset is None or protection is None:\n        return "not evaluated"\n    if ruleset or protection:\n        return "required"\n', [T(GH_ONE_SOURCE, GH)]),
    ('a part not read keeps every child on its edge type', GHC, 'if other is not None and other["type"] == child and other["source"] == SOURCE:',
     'if other is not None and other["source"] == SOURCE:', [T(GH_OWN_KIND, GH)]),
    ('a listing keeps a public repository it leaves out', GHC, ' and r["id"] not in listed and r["attrs"].get("private") is not False:',
     ' and r["id"] not in listed:', [T(GH_PUBLIC_GONE, GH)]),
    ('a repository of unknown privacy deleted when a listing leaves it out', GHC, ' and r["attrs"].get("private") is not False:',
     ' and r["attrs"].get("private") is True:', [T(GH_PRIVACY, GH)]),
    ('unknown privacy read as public', GHC, '"private": repo.get("private") if isinstance(repo.get("private"), bool) else None,',
     '"private": bool(repo.get("private")),', [T(GH_PRIVACY, GH)]),
    ('a repository listed twice in another case read twice', GHC, '    need(full.lower() not in names, "github", f"the repository list holds {full!r} twice")\n    names.add(full.lower())',
     '    need(full not in names, "github", f"the repository list holds {full!r} twice")\n    names.add(full)', [T(GH_REFUSED, GH)]),
    ('a secret or workflow listed twice read twice', GHC,
     '            _unique(value[key], field, what, fold=part == "environments")\n',
     '', [T(GH_REFUSED, GH)]),
    ('a deploy key listed twice read twice', GHC, '                 "github", f"{what} must be a list of keys with an id, a title and read_only")\n            _unique(value, "id", what)\n',
     '                 "github", f"{what} must be a list of keys with an id, a title and read_only")\n', [T(GH_REFUSED, GH)]),
    ('a default branch of any type read', GHC, '    need(repo.get("default_branch") is None or isinstance(repo["default_branch"], str), "github",',
     '    need(True, "github",', [T(GH_REFUSED, GH)]),
    ('the export reads only the first page of a list', EXPORT, '        if len(batch) < PER_PAGE or (total is not None and len(items) >= total):',
     '        if True:', [T(GH_PAGES, GH)]),
    ('a branch segment may hold a slash', EXPORT, '_BRANCH = r"(?!\\.\\.?(?:\\?|$))[A-Za-z0-9._~%-]{1,800}"',
     '_BRANCH = r"(?!\\.\\.?(?:\\?|$))[A-Za-z0-9._~%/-]{1,800}"', [T(GH_RUN, GH)]),
    ('a repository segment may hold a placeholder', EXPORT, '_REPO = r"(?!\\.\\.?/)[A-Za-z0-9._-]{1,100}"',
     '_REPO = r"(?!\\.\\.?/)[A-Za-z0-9._:{}-]{1,100}"', [T(GH_RUN, GH)]),
    ('an account answer for another login read', EXPORT, ' or not isinstance(login, str) or login.lower() != owner.lower():',
     ' or not isinstance(login, str):', [T(f"{GH_LIST}[account-other-login]", GH)]),
    ('an account answer of any type read', EXPORT, '    if acct.get("type") not in ("User", "Organization") or not isinstance(login, str)',
     '    if not isinstance(login, str)', [T(f"{GH_LIST}[account-other-type]", GH)]),
    ("ingest prints a manifest's not-evaluated text raw", CLI, 'print(f"repository {term(repo)}: {term(part)} not read ({term(code)}); shown as not evaluated")',
     'print(f"repository {term(repo)}: {part} not read ({code}); shown as not evaluated")', [T(GH_MANIFEST_TEXT, GH)]),
    ("a detection step in reads its pairs at the near end", V2 + "detect.py", '        far = 1 if step["dir"] == "out" else 0\n', '        far = 1\n',
     [T('test_a_detection_step_rests_on_the_collector_of_the_pair_it_walks_either_way', GH)]),
    ("a list longer than its total_count passed on", EXPORT, '    if len(items) != total:\n        raise ExportError(f"{what}: listed {len(items)} of {total}")\n',
     '    if len(items) < total:\n        raise ExportError(f"{what}: listed {len(items)} of {total}")\n', [T('test_list_longer_than_its_total_count_is_that_part_not_evaluated', GH)]),
    # Slice 2g: a filter on an attr whose value the model does not know.
    ("a filter on an attr not known drops the entity", ASKS,
     '    held = {c["attr"] for c in q["where"] if undecided(q["find"], c, attrs)}',
     '    held = set()', [*(T(f"{UNK_BUCKET}[{op}]", UNK) for op in UNK_BUCKET_OPS), T(UNK_CHECKS, UNK), T(UNK_WP, UNK),
                     T(UNK_WALK, UNK), T(UNK_LIMIT, UNK)]),
    ("an entity whose filtered attr is not known matched plainly", ASKS,
     '    if all(c["attr"] in held or R.check(c, attrs) for c in q["where"]):\n        return [a for t, a in UNKNOWN_ATTRS'
     ' if t == q["find"] and a in held]\n',
     '    if all(c["attr"] in held or R.check(c, attrs) for c in q["where"]):\n        return []\n',
     [*(T(f"{UNK_BUCKET}[{op}]", UNK) for op in UNK_BUCKET_OPS), T(UNK_HOSTILE, UNK)]),
    ("a known condition that fails ignored when another attr is not known", ASKS,
     '    if all(c["attr"] in held or R.check(c, attrs) for c in q["where"]):',
     '    if held or all(R.check(c, attrs) for c in q["where"]):',
     [T(UNK_DROP, UNK), "tests/test_v2_entra.py::test_a_filter_on_another_attr_that_fails_drops_a_row_whose_roles_may_be_short"]),
    ("a row marks only the first attr not known", ASKS, ' and a in held]\n    return None\n',
     ' and a in held][:1]\n    return None\n', [T(UNK_EVERY_ATTR, UNK)]),
    ("the note names only the first attr not known", ASKS,
     '            "attrs": [a for t, a in UNKNOWN_ATTRS if t == q["find"] and a in names]}',
     '            "attrs": [a for t, a in UNKNOWN_ATTRS if t == q["find"] and a in names][:1]}', [T(UNK_EVERY_ATTR, UNK)]),
    ("the note names an attr once for each type that has it", ASKS,
     '            "attrs": [a for t, a in UNKNOWN_ATTRS if t == q["find"] and a in names]}',
     '            "attrs": [a for t, a in UNKNOWN_ATTRS if a in names]}',
     [T(f"{UNK_ROLE}[{why}]", UNK) for why in ("not-evaluated-statement", "unknown-document")]),
    ("the note counts rows, not entities", ASKS, '    return {"entities": len({r["from"] for r in marked}),',
     '    return {"entities": len(marked),', [T(UNK_WALK, UNK)]),
    ("rows not evaluated do not count toward the limit", ASKS, '            if len(rows) >= q["limit"]:\n',
     '            if len([r for r in rows if not r["not_evaluated"]]) >= q["limit"]:\n', [T(UNK_LIMIT, UNK)]),
    ("a row not evaluated printed without its mark", REN,
     "            + (f\" (not evaluated: {', '.join(r['not_evaluated'])})\" if r.get(\"not_evaluated\") else \"\")\n", "",
     [T(f"{UNK_BUCKET}[eq]", UNK), T(UNK_CHECKS, UNK), T(UNK_HOSTILE, UNK)]),
    ("no note after rows not evaluated", REN, '    if unknown:\n        n = unknown["entities"]',
     '    if False:\n        n = unknown["entities"]', [T(f"{UNK_BUCKET}[ne]", UNK), T(UNK_WP, UNK)]),
    ("the note says entities for one", REN, "{'entity' if n == 1 else 'entities'}", "entities",
     [T(f"{UNK_BUCKET}[empty]", UNK)]),
    ("a row id in an answer printed raw", REN, "    out += [f\"- {safe(r['id'], 300)}\" + (",
     "    out += [f\"- {r['id']}\" + (", [T(UNK_HOSTILE, UNK)]),
    ("ask exits 0 with rows not evaluated", CLI, ' or result["cannot_match"] or result["not_evaluated"] else 0',
     ' or result["cannot_match"] else 0', [*(T(f"{UNK_BUCKET}[{op}]", UNK) for op in UNK_BUCKET_OPS), T(UNK_CHECKS, UNK)]),
    ("ask help leaves out a row not evaluated", CLI,
     # Slice 3c moved this line of the help, and the review of slice 8d added words after it: the anchor
     # moved with them.
     ' for an attr"\n                                     " the query filters on), or the options were refused',
     '"\n                                     "), or the options were refused', [T(UNK_HELP, UNK)]),
    ('"not evaluated" read as a known value', SCHEMA, '    return value is None if when is None else value == when',
     # Since slice 3b, UNK_CHECKS's repositories are marked by their unread parts as well, so
     # only the case whose parts were all read shows the value "not evaluated" on its own.
     '    return value is None', [T(f"{UNK_CASE}[repository.default_branch_checks]", UNK)]),
    ("a value that is falsy read as not known", SCHEMA, '    return value is None if when is None else value == when',
     '    return not value if when is None else value == when', [T(f"{UNK_BUCKET}[eq]", UNK)]),
    ("an admin grant that was read marked when a document was not", SCHEMA,
     '        return value is not True and any(attrs.get(k) for k in UNREAD_POLICIES)',
     '        return any(attrs.get(k) for k in UNREAD_POLICIES)', [T(f"{UNK_ROLE}[unknown-document]", UNK)]),
    ("a policy document not read leaves admin_wildcard known", SCHEMA,
     'UNREAD_POLICIES = ("unknown_policy_documents", "not_evaluated")', 'UNREAD_POLICIES = ("not_evaluated",)',
     [T(f"{UNK_ROLE}[unknown-document]", UNK), T(f"{UNK_CASE}[iam_user.admin_wildcard]", UNK)]),
    ("a part of a policy not evaluated leaves admin_wildcard known", SCHEMA,
     'UNREAD_POLICIES = ("unknown_policy_documents", "not_evaluated")', 'UNREAD_POLICIES = ("unknown_policy_documents",)',
     # Slice 6o: a permissions boundary no longer makes admin_wildcard not known; a NotAction line does.
     [T(f"{UNK_ROLE}[not-evaluated-statement]", UNK), GLT(GL_ROLE), GLT(GL_ASK)]),
    ("the table names an attr its type does not have", SCHEMA,
     '    ("entra_application", "github_trust_outside"): None,\n}',
     '    ("entra_application", "github_trust_outside"): None,\n    ("ruleset", "labels"): None,\n}',
     [T(UNK_TABLE, UNK)]),
    *((f"{case} not in the table", SCHEMA, f"    {line}\n", "", [T(f"{UNK_CASE}[{case}]", UNK)])
      for line, case in UNK_ENTRIES),
    # Review of 2g: a Condition on a grant of every action on every resource is not evaluated.
    ("a Condition on a grant of everything leaves no marker", V2 + "policy.py",
     '                    markers.add(f"{where}: Condition on a grant of every action on every resource not evaluated")\n',
     "                    pass\n", [T(UNK_COND_ADMIN, UNK)]),
    ("a grant of everything without a Condition marked not evaluated", V2 + "policy.py",
     '                if conditional:\n                    markers.add(f"{where}: Condition on a grant',
     '                if True:\n                    markers.add(f"{where}: Condition on a grant', [T(UNK_COND_ADMIN, UNK)]),
    ("an attr not in the table read as not known", SCHEMA,
     "    if (etype, attr) not in UNKNOWN_ATTRS:\n        return False\n",
     "    if (etype, attr) not in UNKNOWN_ATTRS:\n        return True\n", [T(UNK_KNOWN_NONE, UNK)]),
    # Slice 2h: an applied snapshot of a source that is not current is noted.
    ("an applied snapshot not checked", CLI,
     '        for name in [n for n in SNAPSHOT_ORDER if n in changes["unchanged"] or n in changes["applied"]]:',
     '        for name in [n for n in SNAPSHOT_ORDER if n in changes["unchanged"]]:',
     [*APPLIED_TESTS, T(GH_MANIFEST, GH)]),
    ("the pipeline reports no source as applied", PL, '        admitted = changes["applied"]\n',
     '        admitted = []\n', [T(APPLIED_FAILED, SOURCES), T(APPLIED_STALE, SOURCES), T(APPLIED_FAILS, SOURCES)]),
    ("only the first source applied in one snapshot is checked", CLI, ' or n in changes["applied"]]:',
     ' or n in changes["applied"][:1]]:', [T(APPLIED_AWS, SOURCES)]),
    ("an applied snapshot's last note left empty", CLI,
     '                      else f"note: {name} was applied, but its facts may not hold now")',
     '                      else "")', [T(APPLIED_FAILED, SOURCES), T(APPLIED_STALE, SOURCES), T(APPLIED_CONFLICT, SOURCES)]),
    ("an applied snapshot's last note names k8s.state whatever was applied", CLI,
     'else f"note: {name} was applied, but', 'else f"note: k8s.state was applied, but',
     [T(APPLIED_AWS, SOURCES), T(APPLIED_ONLY, SOURCES), T(GH_MANIFEST, GH)]),
    ("a noted applied snapshot exits 0", CLI, "                noted.append(name)\n",
     "                noted.append(name) if repeat else None\n",
     [t for t in APPLIED_TESTS if APPLIED_FAILS not in t] + [T(GH_MANIFEST, GH)]),
    ("an applied snapshot checked for staleness only", CLI, "            held = not_current(store, name, clock.now())",
     '            held = [x for x in not_current(store, name, clock.now()) if repeat or "STALE" in x]',
     [T(APPLIED_FAILED, SOURCES), T(APPLIED_FIRST, SOURCES), T(APPLIED_CONFLICT, SOURCES), T(APPLIED_FORGE, SOURCES),
      T(APPLIED_FAILS, SOURCES)]),
    ("an applied snapshot checked for a failure only", CLI, "            held = not_current(store, name, clock.now())",
     '            held = [x for x in not_current(store, name, clock.now()) if repeat or "FAILED" in x]',
     [T(APPLIED_STALE, SOURCES), T(APPLIED_AWS, SOURCES), T(APPLIED_ONLY, SOURCES), T(APPLIED_CONFLICT, SOURCES)]),
    ("an applied snapshot judged at its own time, not now", CLI, "            held = not_current(store, name, clock.now())",
     '            held = not_current(store, name, clock.now() if repeat else (job["at"] or clock.now()))',
     [T(APPLIED_STALE, SOURCES), T(APPLIED_AWS, SOURCES), T(APPLIED_ONLY, SOURCES)]),
    ("ingest's help leaves out an applied snapshot", CLI, "2 a collector failed, a snapshot applied or sent again is of a",
     "2 a collector failed, a snapshot sent again is of a", [T(INGEST_CODES, SOURCES)]),
    # The review of slice 2h: every source, and a repeat and an applied snapshot in one job.
    ("an applied AI inventory is not checked", CLI, LOOP_2H,
     '        for name in [n for n in SNAPSHOT_ORDER if n in changes["unchanged"]'
     ' or n in changes["applied"] and n != "ai.inventory"]:', [T(APPLIED_EVERY, SOURCES)]),
    ("repeats are noted before applied snapshots, not in the order findings lists the sources", CLI, LOOP_2H,
     '        for name in [*changes["unchanged"], *changes["applied"]]:', [T(APPLIED_MIXED, SOURCES)]),
    ("a repeat in a job gives every source of that job the repeat's words", CLI,
     '            repeat = name in changes["unchanged"]\n', '            repeat = bool(changes["unchanged"])\n',
     [T(APPLIED_MIXED, SOURCES)]),
    ("an applied snapshot notes only the first reason its source is not current", CLI,
     "            held = not_current(store, name, clock.now())\n",
     "            held = not_current(store, name, clock.now())[:None if repeat else 1]\n", [T(APPLIED_CONFLICT, SOURCES)]),
    # Slice 4: GitHub OIDC trust, the deploys_to edge and its gate, and the deploy rules.
    ("a default branch with no required check read as closed", ODM,
     '    if checks == "required":\n        return CLOSED', '    if checks in ("required", "none"):\n        return CLOSED',
     [OT(OD_DEFAULT)]),
    ("a required check read as not known", ODM,
     '    if checks == "required":\n        return CLOSED', '    if checks == "required!":\n        return CLOSED',
     [OT(OD_DEFAULT), OT(OD_FORM, "operator")]),
    ("a default branch whose checks were not read read as closed", ODM,
     '    return NOT_EVALUATED, "whether a status check is required on it was not read"',
     '    return CLOSED, "whether a status check is required on it was not read"', [OT(OD_NOT_READ, "checks-not-read")]),
    ("the aud condition noted as not evaluated", ODM, "                if k in auds:\n",
     "                if k in auds and False:\n", [OT(OD_DEFAULT)]),
    ("an edge's reasons left out of the path finding", V2 + "paths.py",
     '            notes.update(e["attrs"].get("reasons", []))\n', "", [OT(OD_DEFAULT), OT(OD_PR)]),
    ("pull requests not read", ODM, '    if subject.accepts(subject.read(states, "pull_request")):', "    if False:",
     [OT(OD_PR)]),
    ("the gate is the widest trigger's, not the narrowest", ODM,
     '    gate = min((h["gate"] for h in found), key=GATE_ORDER.index)',
     '    gate = max((h["gate"] for h in found), key=GATE_ORDER.index)', [OT(OD_PR)]),
    ("any branch read as branches other than the default", ODM, "    if subject.universal(heads):", "    if False:",
     [OT(OD_WILD, "any-branch")]),
    ("a wildcard in the owner read as one in the name", ODM,
     '    if len(head) <= len("repo:") or "/" not in head[len("repo:"):]:\n        return [f"repositories of other owners',
     '    if False:\n        return [f"repositories of other owners', [OT(OD_WILD, "any-owner")]),
    ("every workflow read trigger by trigger", ODM, "    if subject.universal(states):", "    if False:",
     [OT(OD_WILD, "every-workflow")]),
    ("a wildcard in the repository name not recorded", ODM,
     '        return [f"other repositories of {owner} ({subject.text})"]', "        return []",
     [OT(OD_WILD, "any-branch")]),
    ("the wildcard of a trigger not recorded", ODM, OD_WILD_LINE, "",
     [OT(OD_WILD, "any-branch"), OT(OD_WILD, "every-workflow")]),
    ("a name that needs a colon read as a name", ODM, '        rests = {r for r in rests if r and ":" not in r}',
     "        rests = {r for r in rests if r}", [OT(OD_WILD, "any-branch")]),
    ("the deploy path ignores the bucket's sensitivity", V2 + "rules/paths.toml",
     'matters as much as one that reads.\nwhere = [{ attr = "sensitive", op = "eq", value = true }]\n',
     "matters as much as one that reads.\n", [OT(OD_WILD, "any-branch"), OT(OD_002)]),
    ("PATH-DEPLOY-002 reads a known sensitivity as unknown", V2 + "rules/paths.toml",
     '# Unknown sensitivity must not read as "not sensitive".\nwhere = [{ attr = "tags_error", op = "nonempty" }]',
     '# Unknown sensitivity must not read as "not sensitive".\nwhere = [{ attr = "tags_error", op = "empty" }]',
     [OT(OD_002)]),
    ("StringEquals reads wildcards", ODM,
     '        self.literal = op == "StringEquals" or not any(c in value for c in WILDCARDS)',
     "        self.literal = not any(c in value for c in WILDCARDS)", [OT(OD_EQ)]),
    ("a literal * read as every continuation", ODM,
     '        return not self.literal and any(i < len(self.value) and set(self.value[i:]) == {"*"} for i in states)',
     '        return any(i < len(self.value) and set(self.value[i:]) == {"*"} for i in states)', [OT(OD_EQ)]),
    ("a name git refuses read as a branch", ODM,
     "return None if rests is None else {r for r in rests if r.isprintable() and not set(r) & NOT_IN_REFS}",
     "return rests", [OT(OD_EQ)]),
    ("a branch name with a control character read as a branch", ODM,
     "{r for r in rests if r.isprintable() and not set(r) & NOT_IN_REFS}", "{r for r in rests if not set(r) & NOT_IN_REFS}",
     [OT(OD_EQ)]),
    ("another branch named in full not read", ODM,
     "            for name in sorted(n for n in names or () if n != branch):\n", "            for name in []:\n",
     [OT(OD_NOT_READ, "other-branch")]),
    ("branches a wildcard names not read", ODM,
     '            if names is None:\n                add("branch", None, NOT_EVALUATED, f"{by} admits branches of',
     '            if False:\n                add("branch", None, NOT_EVALUATED, f"{by} admits branches of',
     [OT(OD_NOT_READ, "branch-pattern")]),
    ("a tag named in full not read", ODM, '    for name in sorted(names or set()):\n        add("tag", name,',
     '    for name in []:\n        add("tag", name,', [OT(OD_NOT_READ, "tag")]),
    ("environments a wildcard names read as protected", ODM, '        add("environment", None, NOT_EVALUATED,',
     '        add("environment", None, CLOSED,', [OT(OD_NOT_READ, "environment-pattern")]),
    ("a branch of a repository whose default branch is not known read as closed", ODM,
     '            add("branch", None, NOT_EVALUATED, f"{by} admits a branch of {full}, whose default branch is not known")',
     '            add("branch", None, CLOSED, f"{by} admits a branch of {full}, whose default branch is not known")',
     [OT(OD_NOT_READ, "default-branch-not-known")]),
    ("a trigger not evaluated leaves no note", ODM,
     '                    "caveat": gate == NOT_EVALUATED if caveat is None else caveat})',
     '                    "caveat": False if caveat is None else caveat})', [OT(OD_NOT_READ, "other-branch")]),
    ("the source line leaves out what an OIDC trust rests on", GHC,
     '"the protection of branches other than the default branch, and who', '"the protection of other branches, and who',
     [OT(OD_NOT_READ, "other-branch"), OT(OD_NOT_READ, "tag")]),
    ("StringNotLike read as StringLike", ODM, 'HANDLED = ("StringEquals", "StringLike")',
     'HANDLED = ("StringEquals", "StringLike", "StringNotLike")', [OT(OD_FORM, "operator")]),
    ("a set operator read as handled", ODM, 'HANDLED = ("StringEquals", "StringLike")',
     'HANDLED = ("StringEquals", "StringLike", "ForAnyValue:StringLike")', [OT(OD_FORM, "set-operator")]),
    ("another condition key skipped without a note", ODM, "                if k in auds:\n",
     "                if k in auds or k not in subs:\n", [OT(OD_FORM, "other-key")]),
    ("a subject in another template form admits nothing", ODM, "                    if not got and custom_form(subject):",
     "                    if False:", [OT(OD_FORM, "custom-template")]),
    ("a form after the repository admits nothing", ODM,
     "    if not out and _more_claims(subject, states):", "    if False:",
     [OT(OD_FORM, "form-after-repository")] + [OT(OD_MORE, c) for c in OD_MORE_CASES]),
    ("a subject that goes on past a branch or a tag admits nothing", ODM,
     '        if ref is None or ":" in rest[len(ref):]:', "        if ref is None:",
     [OT(OD_MORE, c) for c in OD_MORE_CASES[:3]]),
    ("a wildcard across the colon after the repository read as naming it", ODM,
     '        if subject.value[i - 1:i] != ":":\n            continue\n', "", [OT(OD_MORE, c) for c in OD_MORE_CASES]),
    ("a branch git refuses with nothing after it read as another form", ODM,
     '        if ref is None or ":" in rest[len(ref):]:', "        if True:",
     [OT(OD_MORE, c) for c in OD_MORE_CASES] + [OT(OD_EQ)]),
    ("a Deny for every principal not read", ODM, '            if effect != "Allow" and _every_principal(st):',
     "            if False:", [OT(OD_EVERY)]),
    ("a Deny for Principal * not read", ODM, '    if "NotPrincipal" in st or principal == "*":',
     '    if "NotPrincipal" in st:', [OT(OD_EVERY)]),
    ("a NotPrincipal Deny not read", ODM, '    if "NotPrincipal" in st or principal == "*":',
     '    if principal == "*":', [OT(OD_EVERY)]),
    ("a list of principals that holds * not read", ODM, 'v == "*" or (isinstance(v, list) and "*" in v)',
     'v == "*"', [OT(OD_EVERY)]),
    ("a Deny for one principal read as one for every principal", ODM,
     "    return isinstance(principal, dict) and any(", "    return True or any(", [OT(OD_EVERY)]),
    ("a Deny for every principal makes a trust with no GitHub statement a GitHub trust", ODM,
     '    return sorted(out + anyone, key=lambda s: s["statement"]) if out else []',
     '    return sorted(out + anyone, key=lambda s: s["statement"])', [OT(OD_EVERY)]),
    # Slice 4 review: controls the build's tests did not hold.
    ("a condition key matched only in its own letter case", ODM, "                k = str(key).lower()\n",
     "                k = str(key)\n", [OT(OD_PROVIDER)]),
    ("StringEquals reads ? as a wildcard", ODM, 'elif (not literal and p == "?") or p == c', 'elif p == "?" or p == c',
     [OT(OD_EQ)]),
    ("a literal * may match nothing", ODM, "    while todo and not literal:\n", "    while todo:\n", [OT(OD_EQ)]),
    ("an empty branch name read as a name", ODM, '        rests = {r for r in rests if r and ":" not in r}',
     '        rests = {r for r in rests if ":" not in r}', [OT(OD_EQ)]),
    ("REPO: in capitals read as another template form", ODM, 'subject.value.lower().startswith("repo:")',
     'subject.value.startswith("repo:")', [OT(OD_CASE)]),
    ("an environment name read as a git ref", ODM, "    names = subject.names(envs)\n",
     "    names = subject.refs(envs)\n", [OT(OD_ENV, "absent-with-a-space")]),
    ("a statement with no condition on sub leaves its edges' wildcards empty", ODM,
     "            wild.add(f\"repositories of any owner (trust statement {st['statement']})\")\n", "",
     [OT(OD_OUTSIDE)]),
    ("an account the model holds matched only in its own letter case", ODM,
     "                elif login.lower() not in accounts:", "                elif login not in accounts:",
     [OT(OD_OUTSIDE)]),
    ("a role with no GitHub trust reads as not known with no GitHub state", PL,
     "if accounts or not trust else None", "if accounts else None", [OT(OD_OUTSIDE)]),
    ("an Effect that is neither Allow nor Deny read as Allow", ODM,
     '        if effect != "Allow":\n            out.append(', '        if effect == "Deny":\n            out.append(',
     [OT(OD_NARROW)]),
    ("the last wildcard taken for the first", ODM, "    return min(hits) if hits else None",
     "    return max(hits) if hits else None", [OT(OD_WILD, "question-mark")]),
    ("a condition not evaluated leaves an open gate open", ODM, '            if narrowed and h["gate"] == OPEN:',
     "            if False:", [OT(OD_NARROW)]),
    ("a Deny statement does not narrow other statements", ODM,
     '    denied = [n for s in trust if s["effect"] != "Allow" for n in s["not_evaluated"]]', "    denied = []",
     [OT(OD_NARROW)]),
    ("a Deny statement dropped", ODM, '        if effect != "Allow":\n            out.append(',
     '        if effect != "Allow":\n            continue\n            out.append(', [OT(OD_NARROW)]),
    ("a Deny statement read as trusting any repository", ODM,
     '    for st in trust:\n        if st["effect"] != "Allow":\n            continue\n        if st["groups"] is None:\n'
     "            out.add(",
     '    for st in trust:\n        if st["groups"] is None:\n            out.add(', [OT(OD_NARROW)]),
    ("a provider whose name starts with GitHub's read as GitHub", ODM,
     '    return path if path == ISSUER or path.startswith(ISSUER + "/") else None',
     "    return path if path.startswith(ISSUER) else None", [OT(OD_PROVIDER)]),
    ("any OIDC provider read as GitHub", ODM,
     '    return path if path == ISSUER or path.startswith(ISSUER + "/") else None', "    return path",
     [OT(OD_PROVIDER)]),
    ("an enterprise issuer not read as GitHub", ODM,
     '    return path if path == ISSUER or path.startswith(ISSUER + "/") else None',
     "    return path if path == ISSUER else None", [OT(OD_PROVIDER)]),
    ("any action read as AssumeRoleWithWebIdentity", ODM,
     "    return _strings(action) and any(action_matches(a, WEB_IDENTITY) for a in _list(action))",
     "    return _strings(action)", [OT(OD_PROVIDER)]),
    ("NotAction read as no action", ODM, '        if "NotAction" in st and "Action" not in st:\n            notes.append',
     "        if False:\n            notes.append", [OT(OD_PROVIDER), OT(OD_IRSA_ONLY, "not-action")]),
    ("a name in another letter case not matched", ODM,
     '        states = after_repository(subject, repo["attrs"], fold=True)\n', "        states = frozenset()\n",
     [OT(OD_CASE)]),
    ("a name in another letter case read as open", ODM,
     "        gate = NOT_EVALUATED if (folded or unknown_form) and gate == OPEN else gate\n",
     "        gate = NOT_EVALUATED if unknown_form and gate == OPEN else gate\n", [OT(OD_CASE), OT(OD_ID_FORM)]),
    ("a condition on sub that admits nothing ignored", ODM,
     "                if not group:\n                    hits = None\n                    break",
     "                if not group:\n                    continue", [OT(OD_GROUPS)]),
    ("two conditions on sub read one at a time without a note", ODM, '            if len(st["groups"]) > 1:',
     "            if False:", [OT(OD_GROUPS)]),
    ("a repository the model does not hold not named", ODM, "                if colon:\n                    out.add(",
     "                if False:\n                    out.add(", [OT(OD_OUTSIDE)]),
    ("an account the model does not hold not named", ODM,
     "                elif login.lower() not in accounts:", "                elif False:", [OT(OD_OUTSIDE)]),
    ("every repository of an account the model holds named", ODM,
     "                elif login.lower() not in accounts:", "                elif True:", [OT(OD_OUTSIDE)]),
    ("other owners read as an account", ODM,
     '                if len(head) <= len("repo:") or not slash:\n                    out.add(f"repositories of other owners',
     '                if False:\n                    out.add(f"repositories of other owners', [OT(OD_OUTSIDE)]),
    ("a statement with no condition on sub not named", ODM, OD_ANY_OWNER, "            continue", [OT(OD_OUTSIDE)]),
    ("a subject in another template form read as an owner", ODM,
     '                if custom_form(subject):\n                    out.add(f"subjects in a form',
     '                if False:\n                    out.add(f"subjects in a form', [OT(OD_OUTSIDE)]),
    ("a name the model holds not matched whole", ODM,
     "                if _held(head, repos):\n                    continue\n", "", [OT(OD_HOSTILE), OT(OD_OUTSIDE)]),
    ("what a trust admits outside the model read as known with no GitHub state", PL,
     '            outside = oidc.outside(trust, [r["attrs"] for r in repos], accounts) if accounts or not trust else None',
     '            outside = oidc.outside(trust, [r["attrs"] for r in repos], accounts)',
     [OT(OD_OUTSIDE), f"{UNK}::{OD_OUTSIDE_UNK}"]),
    ("a posture finding does not name the items of the attr it tests", V2 + "posture.py",
     '            notes += [prefix + str(item) for item in ent["attrs"].get(c["attr"]) or []]', "            pass",
     [OT(OD_OUTSIDE)]),
    ("a filter on what a trust admits outside the model does not rest on GitHub", SCHEMA,
     '    ("iam_role", "github_trust_outside"): ("github.state",),\n', "", [OT(OD_ASK)]),
    ("deploys_to rests on the AWS collector only", SCHEMA, '    "deploys_to": ("aws.state", "github.state"),',
     '    "deploys_to": ("aws.state",),', [OT(OD_ASK), OT(OD_PAIR)]),
    ("deploys_to declared the other way round", SCHEMA,
     '                   (("repository", "iam_role"), ("repository", "entra_application"))),',
     '                   (("iam_role", "repository"), ("repository", "entra_application"))),',
     [OT(OD_PAIR), T("test_ask_language_gives_each_edge_its_meaning_and_the_types_the_collectors_join", ASK)]),
    ("deploys_to linked only after an AWS snapshot", PL,
     "        self.link_deploys(self._link_time(at, DEPLOY_SOURCES))",
     "        if aws_collector.SOURCE in admitted:\n            self.link_deploys(self._link_time(at, DEPLOY_SOURCES))",
     [OT(OD_ORDER)]),
    ("deploys_to dated by the AWS and k8s snapshots", PL, "        self.link_deploys(self._link_time(at, DEPLOY_SOURCES))",
     "        self.link_deploys(self._link_time(at))", [OT(OD_ORDER)]),
    ("a deploys_to edge the trust no longer admits kept", PL,
     '            if e["source"] == "link" and e["id"] not in keep and self.store.delete_edge(e["id"], at):\n'
     '                delta.edge("deploys_to")',
     '            if False:\n                delta.edge("deploys_to")', [OT(OD_ORDER)]),
    ("the loader takes any test of the deploy gate", RULES, '                if c["attr"] == DEPLOY_GATE["attr"]:',
     "                if False:", [OT(OD_LOADER)]),
    ("the loader takes eq on the deploy gate", RULES, "                    _need(c == DEPLOY_GATE, rule,",
     '                    _need(c == DEPLOY_GATE or c["op"] == "eq", rule,', [OT(OD_LOADER)]),
    # Slice 4 rework: the subject form of each repository.
    ("a subject form kept from an earlier read read as known", ODM,
     '    return (not not_known("repository", "oidc_immutable_subject", attrs)\n'
     '            and isinstance(attrs.get("oidc_subject_prefix"), str))',
     '    return isinstance(attrs.get("oidc_subject_prefix"), str)', [OT(OD_FORM_KEPT)]),
    ("a known subject form ignored", ODM, "    if form_known(attrs):\n        return subject.read(",
     "    if False:\n        return subject.read(", [OT(OD_ID_FORM), OT(OD_NAME_FORM)]),
    ("a known subject form read as the name form", ODM,
     '        return subject.read(subject.start(), attrs["oidc_subject_prefix"] + ":", fold)',
     "        return subject.read(subject.start(), f\"repo:{attrs['name']}:\", fold)",
     [OT(OD_ID_FORM), OT(OD_NAME_FORM), OT(OD_HOSTILE)]),
    ("a form not read not read in the ID form", ODM,
     '    return frozenset(subject.read(subject.start(), f"repo:{full}:", fold)) | frozenset(subject.read(ids, ":", fold))',
     '    return frozenset(subject.read(subject.start(), f"repo:{full}:", fold))',
     [OT(OD_FORM_UNREAD, c) for c in ("not-read", "prefix-of-the-other-form")]),
    ("a form not read not read in the name form", ODM,
     '    return frozenset(subject.read(subject.start(), f"repo:{full}:", fold)) | frozenset(subject.read(ids, ":", fold))',
     '    return frozenset(subject.read(ids, ":", fold))',
     [OT(OD_FORM_UNREAD, c) for c in ("not-read", "prefix-of-the-other-form")] + [OT(OD_FORM_KEPT)]),
    ("an ID that is not known read as one digit", ODM, "            todo = nxt - out\n", "            todo = set()\n",
     [OT(OD_FORM_UNREAD, "not-read")]),
    ("a subject matched in a form not read read as open", ODM,
     "        gate = NOT_EVALUATED if (folded or unknown_form) and gate == OPEN else gate\n",
     "        gate = NOT_EVALUATED if folded and gate == OPEN else gate\n",
     [OT(OD_FORM_UNREAD, "not-read"), OT(OD_FORM_KEPT), OT(OD_CLOSED_FORM)]),
    ("a closed gate made not evaluated by a form not read", ODM,
     "        gate = NOT_EVALUATED if (folded or unknown_form) and gate == OPEN else gate\n",
     "        gate = NOT_EVALUATED if (folded or unknown_form) and gate != NOT_EVALUATED else gate\n",
     [OT(OD_CLOSED_FORM)]),
    ("an edge does not say the subject form was not read", ODM,
     "    if not form_known(repo[\"attrs\"]):\n        marks.add(", "    if False:\n        marks.add(",
     [OT(OD_FORM_UNREAD, "not-read"), OT(OD_CLOSED_FORM)]),
    ("a repository with no list of unread parts read as read", ODM,
     "    return not isinstance(unread, list) or part in unread",
     "    return isinstance(unread, list) and part in unread", [OT(OD_NO_LIST)]),
    # Slice 4 rework: kept checks of the default branch.
    ("default branch checks kept from an earlier read read as current", ODM,
     '    if any(_unread(attrs, p) for p in PART_ATTRS[("repository", "default_branch_checks")]):',
     "    if False:", [OT(OD_CHECKS_KEPT), OT(OD_NO_LIST), OT(OD_NOT_READ, "checks-not-read-in-the-last-snapshot")]),
    ("only the protection part counted for kept checks", ODM,
     '    if any(_unread(attrs, p) for p in PART_ATTRS[("repository", "default_branch_checks")]):',
     '    if any(_unread(attrs, p) for p in ("branch",)):', [OT(OD_CHECKS_KEPT)]),
    ("only the rules part counted for kept checks", ODM,
     '    if any(_unread(attrs, p) for p in PART_ATTRS[("repository", "default_branch_checks")]):',
     '    if any(_unread(attrs, p) for p in ("branch_rules",)):', [OT(OD_CHECKS_KEPT)]),
    # Slice 4 rework: the environment gate.
    ("environments not read read as current", ODM, '    if _unread(repo["attrs"], CHILD_PARTS["environment"]):',
     "    if False:", [OT(OD_ENV, "not-read"), OT(OD_ENV_KEPT), OT(OD_NO_LIST)]),
    ("a missing environment read as closed", ODM,
     '        return OPEN, ("the repository has no environment of that name,',
     '        return CLOSED, ("the repository has no environment of that name,',
     [OT(OD_ENV, "absent"), OT(OD_ENV, "absent-with-a-space")]),
    ("required reviewers not read", ODM, '    if rules is not None and "required_reviewers" in rules:',
     "    if False:", [OT(OD_ENV, "required-reviewers"), OT(OD_ENV, "other-letter-case")]),
    ("protected branches only not read", ODM, "    if protected is True:\n        return CLOSED",
     "    if False:\n        return CLOSED", [OT(OD_ENV, "protected-branches-only")]),
    ("custom branch policies read as open", ODM,
     '        return NOT_EVALUATED, ("only the branches its custom deployment branch policies',
     '        return OPEN, ("only the branches its custom deployment branch policies', [OT(OD_ENV, "custom-policies")]),
    ("custom branch policies read past", ODM,
     "    if custom is True:\n        return NOT_EVALUATED", "    if False:\n        return NOT_EVALUATED",
     [OT(OD_ENV, "custom-policies")]),
    ("an environment whose rules were not read read as open", ODM,
     "    if rules is None or protected is None or custom is None:", "    if False:",
     [OT(OD_ENV, "rules-not-read")]),
    ("an environment with no protection read as closed", ODM,
     '    return OPEN, "it requires no reviewer and lets every branch deploy"',
     '    return CLOSED, "it requires no reviewer and lets every branch deploy"', [OT(OD_ENV, "no-protection")]),
    ("environment names matched in their own letter case", ODM,
     'if str(e["attrs"].get("name")).lower() == name.lower()', 'if str(e["attrs"].get("name")) == name',
     [OT(OD_ENV, "other-letter-case")]),
    ("a closed gate's reason not written", ODM,
     '            "closed_by": sorted({h["text"] for h in found if h["gate"] == CLOSED}),', '            "closed_by": [],',
     [OT(OD_ENV, "required-reviewers"), OT(OD_ENV, "protected-branches-only")]),
    # Slice 4 rework: a subject in the ID form whose IDs differ from the model's.
    ("IDs that differ not named", ODM,
     '                    if form_known(a) and a["oidc_immutable_subject"] is True:\n                        out.add(',
     '                    if False:\n                        out.add(', [OT(OD_IDS, "repository"), OT(OD_IDS, "owner")]),
    ("IDs kept from an earlier read compared", ODM,
     '                    if form_known(a) and a["oidc_immutable_subject"] is True:\n                        out.add(',
     '                    if a["oidc_immutable_subject"] is True:\n                        out.add(',
     [OT(OD_IDS, c) for c in ("repository", "owner")]),
    ("the name form held for a repository in the immutable form only by its IDs", ODM,
     '    return any(h.startswith(f"repo:{a[\'name\'].lower()}:")\n               or (',
     "    return any(False\n               or (", [OT(OD_NAME_FORM)]),
    ("a held repository's prefix not read", ODM,
     '               or (form_known(a) and h.startswith(a["oidc_subject_prefix"].lower() + ":")) for a in repos)',
     "               for a in repos)", [OT(c, x) for c, x in ((OD_IDS, "repository"), (OD_IDS, "owner"))]),
    ("a held repository's prefix matched in its own letter case", ODM,
     'h.startswith(a["oidc_subject_prefix"].lower() + ":")', 'h.startswith(a["oidc_subject_prefix"] + ":")',
     [OT(OD_IDS, "repository")]),
    ("an owner ID that differs not named", ODM,
     "                elif at and login.lower() in owner_ids and oid not in owner_ids[login.lower()]:",
     "                elif False:", [OT(OD_IDS, "owner-wildcard")]),
    ("owner IDs taken from a form not read", ODM,
     '        m = ID_SEGMENT.fullmatch(a["oidc_subject_prefix"] + ":") if form_known(a) else None',
     '        m = ID_SEGMENT.fullmatch(str(a["oidc_subject_prefix"]) + ":")', [OT(OD_IDS, "owner-wildcard")]),
    ("an owner with an ID read as an account the model does not hold", ODM,
     '                login, at, oid = owner.partition("@")', '                login, at, oid = owner, "", ""',
     [OT(OD_IDS, c) for c in ("repository", "owner", "owner-wildcard")]),
    # Slice 4 rework: a trust policy that cannot be read (slice 2i's rule).
    ("a trust document that cannot be read read as no GitHub trust", ODM,
     '    if not isinstance(doc, dict) or not isinstance(doc.get("Statement"), (dict, list)):\n        return None',
     '    if not isinstance(doc, dict) or not isinstance(doc.get("Statement"), (dict, list)):\n        return []',
     [OT(OD_UNREAD, "not-json"), OT(OD_UNREAD, "no-statement")]),
    ("a missing Statement read as an empty one", ODM, 'not isinstance(doc.get("Statement"), (dict, list))',
     'not isinstance(doc.get("Statement", []), (dict, list))', [OT(OD_UNREAD, "no-statement")]),
    ("a statement that is not an object read past", ODM,
     "    if not all(isinstance(st, dict) for st in sts):\n        return None",
     "    sts = [st for st in sts if isinstance(st, dict)]", [OT(OD_UNREAD, "statement-not-an-object")]),
    ("an Action that is not a string read past", ODM,
     '        if effect != "Deny" and not (_strings(st.get("Action")) or ("NotAction" in st and "Action" not in st)):\n'
     "            return None", '        if False:\n            return None',
     [OT(OD_UNREAD, "action-not-a-string"), OT(OD_UNREAD, "no-action")]),
    ("an Action of a Deny for the GitHub provider checked", ODM,
     '        if effect != "Deny" and not (_strings(st.get("Action"))', '        if not (_strings(st.get("Action"))',
     [OT(OD_SUBSET)]),
    ("an Effect not understood read as a Deny", ODM,
     '        if effect not in ("Allow", "Deny") and _may_allow(st):\n            return None',
     '        if False:\n            return None', [OT(OD_UNREAD, "effect-not-understood")]),
    ("an Effect not understood on another action read as not readable", ODM,
     '        if effect not in ("Allow", "Deny") and _may_allow(st):', '        if effect not in ("Allow", "Deny"):',
     [OT(OD_SUBSET), OT(OD_NARROW)]),
    ("a Condition that is not an object read as none", ODM,
     "        if not isinstance(condition, dict):\n            return None",
     "        if not isinstance(condition, dict):\n            condition = {}", [OT(OD_UNREAD, "condition-not-an-object")]),
    ("an operator block that is not an object read past", ODM,
     "            if not isinstance(block, dict):\n                return None",
     "            if not isinstance(block, dict):\n                continue", [OT(OD_UNREAD, "operator-not-an-object")]),
    ("a sub value that is not a string read past", ODM,
     '                elif str(key).endswith(":sub") and not _strings(value):', "                elif False:",
     [OT(OD_UNREAD, "sub-not-a-string")]),
    ("a Federated principal that is not a list iterated", ODM,
     "        named = federated if isinstance(federated, list) else [federated]", "        named = _list(federated)",
     [OT(OD_FEDERATED)]),
    ("a sub condition under another operator read as not readable", ODM,
     '                elif str(key).endswith(":sub") and not _strings(value):',
     '                elif str(key).endswith(":sub") and (not _strings(value) or op not in HANDLED):',
     [OT(OD_IRSA_ONLY, "other-operator")]),
    ("a statement with no condition on sub read as admitting nothing", ODM,
     '        out.append({"statement": n, "effect": "Allow", "groups": groups or None,',
     '        out.append({"statement": n, "effect": "Allow", "groups": groups,', [OT(OD_IRSA_ONLY, "no-sub")]),
    ("a sub key in another letter case with a value not a string read as not readable", ODM,
     '                elif str(key).endswith(":sub") and not _strings(value):',
     "                elif k in subs and not _strings(value):", [OT(OD_SUBSET)]),
    ("a wildcard principal read past", ODM,
     '            if _wildcard(principal) and effect != "Deny" and (not _strings(st.get("Action")) or _may_allow(st)):',
     "            if False:", [OT(OD_UNREAD, "wildcard-principal")]),
    ("a wildcard principal for any action read as not readable", ODM,
     '            if _wildcard(principal) and effect != "Deny" and (not _strings(st.get("Action")) or _may_allow(st)):',
     '            if _wildcard(principal) and effect != "Deny":', [OT(OD_SUBSET)]),
    ("a Deny for every principal read as not readable", ODM,
     '            if _wildcard(principal) and effect != "Deny" and (', '            if _wildcard(principal) and (',
     [OT(OD_SUBSET)]),
    ("a trust that cannot be read read as no GitHub trust by the linker", PL,
     '            trust = role["attrs"].get("github_trust")\n',
     '            trust = role["attrs"].get("github_trust") or []\n',
     [OT(OD_KEEP), OT(OD_UNREAD, "not-json")]),
    ("kept edges not marked", PL, '                    attrs = oidc.unread(e["attrs"], role["attrs"].get("arn"))',
     '                    attrs = e["attrs"]', [OT(OD_KEEP)]),
    ("kept edges dropped", PL, "                    keep.add(xid)\n                    if changed:",
     "                    if changed:", [OT(OD_KEEP)]),
    ("an edge kept to a repository the model no longer holds", PL,
     '                    if self.store.entity(e["src"]) is None:\n                        continue\n', "", [OT(OD_KEEP)]),
    ("what an unreadable trust admits outside the model read as nothing", PL,
     '                if self.store.set_attrs(role["id"], {**role["attrs"], "github_trust_outside": None,\n',
     '                if self.store.set_attrs(role["id"], {**role["attrs"], "github_trust_outside": [],\n',
     [OT(OD_KEEP), OT(OD_UNREAD, "not-json")]),
    ("a kept edge's gate left as it was", ODM, '    return {**attrs, "gate": NOT_EVALUATED, "reasons": [], "closed_by": [],',
     '    return {**attrs, "reasons": [], "closed_by": [],', [OT(OD_KEEP)]),
    ("a kept edge keeps its reasons", ODM, '    return {**attrs, "gate": NOT_EVALUATED, "reasons": [], "closed_by": [],',
     '    return {**attrs, "gate": NOT_EVALUATED,', [OT(OD_KEEP)]),
    ("a kept edge's triggers left as they were", ODM,
     '            "triggers": [{**t, "gate": NOT_EVALUATED} for t in attrs.get("triggers") or []],',
     '            "triggers": attrs.get("triggers") or [],', [OT(OD_KEEP)]),
]
# Slice 2i: a trust policy that cannot be read keeps the path open, noted.
MUTANTS += [
    ("a trust document that is not an object read as trusting no one", POL,
     '        return None, "the document could not be read as a JSON object"', "        return [], None",
     [TT(TR_UNREAD, "undecodable")]),
    ("a trust policy with no Statement read as trusting no one", POL, '    st_list = trust_doc.get("Statement")\n',
     '    st_list = trust_doc.get("Statement", [])\n', [TT(TR_UNREAD, "no-statement")]),
    ("a Statement that is not an object or a list read as trusting no one", POL,
     '        return None, "it has no Statement that is an object or a list"', "        return [], None",
     [TT(TR_UNREAD, "statement-not-a-list"), TT(TR_UNREAD, "no-statement")]),
    ("a trust statement that is not an object skipped", POL, '            return None, f"statement {n} is not an object"',
     "            continue", [TT(TR_UNREAD, "statement-not-object")]),
    ("an Action of another shape read as no action", POL,
     '            return None, f"statement {n} has no Action that is a string or a list of strings"', "            continue",
     [TT(TR_UNREAD, "action-not-strings"), TT(TR_UNREAD, "not-action")]),
    ("a list that holds a value that is not a string read as strings", POL,
     "    return isinstance(value, str) or (isinstance(value, list) and all(isinstance(v, str) for v in value))",
     "    return isinstance(value, str) or isinstance(value, list)", [TT(TR_UNREAD, "action-not-strings")]),
    ("a Condition that is not an object read as no condition", POL,
     '            return None, f"statement {n}: Condition is not an object"', "            condition = {}",
     [TT(TR_UNREAD, "condition-not-object")]),
    ("an operator block that is not an object skipped", POL,
     '                return None, f"statement {n}: {op} is not an object"', "                continue",
     [TT(TR_UNREAD, "operator-not-object")]),
    ("a :sub value of another shape skipped", POL,
     '                    return None, f"statement {n}: a :sub value is not a string or a list of strings"',
     "                    continue", [TT(TR_UNREAD, "sub-not-strings"), TT(TR_UNREAD, "sub-null")]),
    ("a missing Action or a null :sub value read as nothing", POL,
     "    return isinstance(value, str) or (isinstance(value, list) and all(isinstance(v, str) for v in value))",
     "    return value is None or isinstance(value, str) or (isinstance(value, list)"
     " and all(isinstance(v, str) for v in value))", [TT(TR_UNREAD, "not-action"), TT(TR_UNREAD, "sub-null")]),
    ("a readable trust policy read as not read", POL, "    return sorted(set(subjects)), None",
     '    return None, "not read"', [TT(TR_READ), TT(TR_OTHER, "other-service-account"),
                                    TT(TR_OTHER, "no-service-account")]),
    ("the collector keeps no trust_error", AWS, '            "trust_subjects": subjects, "trust_error": trust_error,',
     '            "trust_subjects": subjects, "trust_error": None,',
     [TT(TR_UNREAD, "undecodable"), TT(TR_UNREAD, "statement-not-object"), TT(TR_UNNAMED), TT(TR_TURN)]),
    ("an unread trust policy written as an empty list", AWS,
     '            "trust_subjects": subjects, "trust_error": trust_error,',
     '            "trust_subjects": subjects or [], "trust_error": trust_error,',
     [TT(TR_UNREAD, "undecodable"), TT(TR_ASK, "unread"), TT(TR_TURN)]),
    ("trust subjects of None walked as a list", PL,
     'trusts_service_account(r["attrs"].get("trust_subjects") or [], a["namespace"], a["name"])]',
     'trusts_service_account(r["attrs"].get("trust_subjects"), a["namespace"], a["name"])]',
     [TT(TR_UNREAD, "undecodable")]),
    ("an unread trust gives the status of a trust that does not name the service account", PL,
     "            elif unread:\n                status = NOT_EVALUATED\n", "",
     [TT(TR_UNREAD, "undecodable"), TT(TR_ASK, "unread"), TT(TR_TURN)]),
    ("an unread trust writes no edge", PL, "                      for r in unread]", "                      for r in unread if False]",
     [TT(TR_UNREAD, "undecodable"), TT(TR_UNREAD, "statement-not-object"), TT(TR_TURN)]),
    ("the edge of an unread trust carries no note", PL, TR_EDGE_NOTE, '            pairs += [(r, {"via": "irsa"})\n',
     [TT(TR_UNREAD, "undecodable"), TT(TR_HOSTILE)]),
    ("a readable trust that does not name the service account read as unread", PL,
     'r["attrs"].get("trust_subjects") is None]',
     'not trusts_service_account(r["attrs"].get("trust_subjects") or [], a["namespace"], a["name"])]',
     [TT(TR_OTHER, "other-service-account"), TT(TR_OTHER, "no-service-account")]),
    ("a readable trust that names no one read as unread", PL, 'r["attrs"].get("trust_subjects") is None]',
     'not r["attrs"].get("trust_subjects")]', [TT(TR_OTHER, "no-service-account")]),
    ("an unread role paired with a service account that names another role", PL,
     '            unread = [r for r in roles if r["attrs"]["arn"] == arn and ',
     '            unread = [r for r in roles if ', [TT(TR_UNNAMED)]),
    ("the edge keeps its note after the trust is read again", PL,
     '                xid, changed = self.store.upsert_edge("assumes", sa["id"], role["id"], attrs, "link", at)',
     '                xid, changed = self.store.upsert_edge("assumes", sa["id"], role["id"], {**next((e["attrs"]'
     ' for e in self.store.edges(sa["id"], "assumes", "out") if e["dst"] == role["id"]), {}), **attrs}, "link", at)',
     [TT(TR_TURN)]),
    ("a role finding does not say why its trust policy could not be read", V2 + "posture.py",
     '    if ent["type"] == "iam_role" and ent["attrs"].get("trust_error"):\n'
     "        notes.append(f\"trust policy could not be read: {ent['attrs']['trust_error']}\")\n", "",
     [TT(TR_UNREAD, "undecodable")]),
    ("every role finding says its trust policy could not be read", V2 + "posture.py",
     '    if ent["type"] == "iam_role" and ent["attrs"].get("trust_error"):', '    if ent["type"] == "iam_role":',
     [TT(TR_READ)]),
    ("POST-IAM-007 below medium", V2 + "rules/posture.toml",
     'id = "POST-IAM-007"\nversion = 1\nkind = "posture"\nseverity = "medium"',
     'id = "POST-IAM-007"\nversion = 1\nkind = "posture"\nseverity = "low"', [TT(TR_UNREAD, "undecodable")]),
    ("POST-IAM-007 on roles whose trust policy was read", V2 + "rules/posture.toml",
     'where = [{ attr = "trust_error", op = "nonempty" }]', 'where = [{ attr = "trust_error", op = "empty" }]',
     [TT(TR_UNREAD, "undecodable"), TT(TR_READ)]),
    ("irsa_status not evaluated read as known", SCHEMA, '    ("service_account", "irsa_status"): NOT_EVALUATED,\n',
     '    ("service_account", "irsa_status"): None,\n', [TT(TR_ASK, "readable"), TT(TR_ASK, "unread")]),
]
# The review of slice 2i: the user's two choices of 2026-12-02, and the controls its own
# mutations found with no test.
MUTANTS += [
    # A trust policy that can be read but is not handled.
    ("a :sub condition under another operator read as naming no one", POL,
     '                if op not in SUB_OPERATORS:\n'
     '                    return None, f"statement {n}: a :sub condition under {op} is not evaluated"\n', "",
     [TT(TR_UNREAD, c) for c in TR_OPERATORS]),
    ("a :sub condition the reader handles hides one under another operator", POL,
     "                if op not in SUB_OPERATORS:", "                if op not in SUB_OPERATORS and not subjects:",
     [TT(TR_UNREAD, "sub-also-under-another-operator")]),
    ("StringLike not handled", POL, 'SUB_OPERATORS = ("StringEquals", "StringLike")', 'SUB_OPERATORS = ("StringEquals",)',
     [TT(TR_FORMS, "string-like")]),
    ("a statement with no :sub condition read as naming no one", POL,
     '        if not on_sub:\n            return None, f"statement {n}: no condition on :sub"\n', "",
     [TT(TR_UNREAD, "no-sub-condition"), TT(TR_UNREAD, "no-condition")]),
    ("an Effect the trust reader does not know skipped", POL,
     "            return None, f\"statement {n}: Effect {st.get('Effect')!r} not understood\"", "            continue",
     [TT(TR_UNREAD, "effect-not-understood")]),
    ("the trust reader marks an unknown Effect on any principal", POL,
     '        principal = st.get("Principal")\n        wildcard = _wildcard(principal)\n',
     '        if st.get("Effect") not in ("Allow", "Deny"):\n            return None, "effect"\n'
     '        principal = st.get("Principal")\n        wildcard = _wildcard(principal)\n',
     [TT(TR_FORMS, "effect-unknown-other-principal")]),
    ("a Deny in a trust policy read as an unknown Effect", POL,
     '        if st.get("Effect") == "Deny":\n            continue\n        if not _strings(st.get("Action")):',
     '        if not _strings(st.get("Action")):', [TT(TR_FORMS, "deny-other-operator")]),
    ("a wildcard principal read as a Federated one", POL,
     '            return None, f"statement {n}: a wildcard principal may admit a web identity; not evaluated"',
     "            pass", [TT(TR_UNREAD, c) for c in TR_WILDCARDS]),
    ("a wildcard principal marked on a statement that allows no web identity", POL,
     '        if not wildcard and (not isinstance(principal, dict) or "Federated" not in principal):\n            continue\n',
     '        if wildcard:\n            return None, "wildcard"\n'
     '        if not isinstance(principal, dict) or "Federated" not in principal:\n            continue\n',
     [TT(TR_FORMS, "wildcard-assume-role")]),
    ("a statement for any principal read as a web identity statement", POL,
     '        if not wildcard and (not isinstance(principal, dict) or "Federated" not in principal):\n            continue\n',
     "", [TT(TR_FORMS, "account-principal-sts-star")]),
    ('a Principal of "*" not read as a wildcard', POL, '    return principal == "*" or aws == "*" or ',
     '    return aws == "*" or ', [TT(TR_UNREAD, "wildcard-principal")]),
    ('an AWS principal of "*" not read as a wildcard', POL, '    return principal == "*" or aws == "*" or ',
     '    return principal == "*" or ', [TT(TR_UNREAD, "wildcard-aws-principal")]),
    ('"*" in a list of AWS principals not read as a wildcard', POL,
     ' or (isinstance(aws, list) and "*" in aws)\n', "\n", [TT(TR_UNREAD, "wildcard-aws-principal-list")]),
    ("a statement that allows no web identity read for a :sub condition", POL,
     '        if not any(action_matches(a, "sts:AssumeRoleWithWebIdentity") for a in _list(st.get("Action"))):\n'
     "            continue\n",
     '        if not any(action_matches(a, "sts:AssumeRoleWithWebIdentity") for a in _list(st.get("Action"))):\n'
     "            pass\n", [TT(TR_FORMS, "saml-statement")]),
    # Controls the review's own mutations found with no test.
    ("a null operator block read as empty", POL,
     "            if not isinstance(block, dict):\n"
     '                return None, f"statement {n}: {op} is not an object"\n'
     "            for key, value in block.items():",
     "            if block is not None and not isinstance(block, dict):\n"
     '                return None, f"statement {n}: {op} is not an object"\n'
     "            for key, value in (block or {}).items():", [TT(TR_UNREAD, "operator-null")]),
    ("only the handled operators' blocks checked for shape", POL,
     "            if not isinstance(block, dict):\n                return",
     "            if not isinstance(block, dict) and op not in SUB_OPERATORS:\n                continue\n"
     "            if not isinstance(block, dict):\n                return",
     [TT(TR_UNREAD, "other-operator-not-object")]),
    ("a null trust statement skipped", POL,
     '        if not isinstance(st, dict):\n            return None, f"statement {n} is not an object"',
     '        if st is None:\n            continue\n'
     '        if not isinstance(st, dict):\n            return None, f"statement {n} is not an object"',
     [TT(TR_UNREAD, "statement-null")]),
    ("a single-object trust Statement read as trusting no one", POL,
     "    subjects = []\n    for n, st in enumerate([st_list] if isinstance(st_list, dict) else st_list):",
     "    subjects = []\n    for n, st in enumerate(st_list if isinstance(st_list, list) else []):",
     [TT(TR_FORMS, "statement-object")]),
    ("a wildcard trust Action read as another action", POL,
     '        if not any(action_matches(a, "sts:AssumeRoleWithWebIdentity") for a in _list(st.get("Action"))):',
     '        if "sts:AssumeRoleWithWebIdentity" not in _list(st.get("Action")):', [TT(TR_FORMS, "action-wildcard")]),
    ("only the first value of a :sub list read", POL, '                subjects += [f"{op}:{v}" for v in _list(value)]',
     '                subjects += [f"{op}:{v}" for v in _list(value)[:1]]', [TT(TR_FORMS, "sub-list")]),
    ("an empty trust Statement list read as not read", POL,
     "    subjects = []\n    for n, st in", '    subjects = []\n    if not st_list:\n        return None, "empty"\n'
     "    for n, st in", [TT(TR_EMPTY)]),
    ("the trust policy not decoded", AWS, 'policy.read_irsa_trust(decode_document(r.get("AssumeRolePolicyDocument")))',
     'policy.read_irsa_trust(r.get("AssumeRolePolicyDocument"))', [TT(TR_FORMS, "url-encoded"), TT(TR_FORMS, "json-text")]),
    ("only POST-IAM-007 notes the unread trust", V2 + "posture.py",
     '    if ent["type"] == "iam_role" and ent["attrs"].get("trust_error"):',
     '    if ent["type"] == "iam_role" and ent["attrs"].get("trust_error") and rule["id"] == "POST-IAM-007":',
     [TT(TR_EVERY)]),
    # A permission policy statement that cannot be read.
    ("a permission statement that is not an object skipped", POL,
     '                markers.add(f"statement {n} of {ref}: not an object, not evaluated")\n', "",
     [TT(TR_PERM, "statement-not-object"), TT(TR_USER, "user-inline"), TT(TR_RECORD), TT(TR_ADMIN, "unread"),
      TT(TR_POL_HOSTILE), TT(TR_EVERY)]),
    ("a Statement that is not an object or a list skipped", POL,
     '            markers.add(f"Statement of {ref}: not an object or a list, not evaluated")\n', "",
     [*(TT(TR_PERM, c) for c in TR_NO_LIST), TT(TR_USER, "group-inline")]),
    ("a missing permission Statement read as granting nothing", POL, '        st_list = doc.get("Statement")\n',
     '        st_list = doc.get("Statement", [])\n', [TT(TR_PERM, "statement-missing")]),
    ("a single-object permission Statement marked", POL, "        if not isinstance(st_list, (dict, list)):\n            markers",
     "        if not isinstance(st_list, list):\n            markers", [TT(TR_PERM_READ, "statement-object")]),
    ("an empty permission Statement list marked", POL, "        if not isinstance(st_list, (dict, list)):\n            markers",
     "        if not st_list or not isinstance(st_list, (dict, list)):\n            markers",
     [TT(TR_PERM_READ, "statement-empty-list")]),
    ("an Action or Resource of another shape not marked", POL,
     '            markers.update(f"statement {n} of {ref}: {k} is not a string or a list of strings, not evaluated"'
     " for k in bad)\n", "", [*(TT(TR_PERM, c) for c in TR_FIELDS), TT(TR_USER, "managed")]),
    ("only the first field of another shape marked", POL, 'not evaluated" for k in bad)',
     'not evaluated" for k in bad[:1])', [TT(TR_PERM, "action-and-resource")]),
    ("a missing Action or Resource read as none", POL,
     '            bad = [k for k in ("Action", "Resource") if not _strings(st.get(k))]',
     '            bad = [k for k in ("Action", "Resource") if k in st and not _strings(st.get(k))]',
     [TT(TR_PERM, "action-missing")]),
    ("a list that holds a value that is not a string read as a list of strings", POL,
     '            bad = [k for k in ("Action", "Resource") if not _strings(st.get(k))]',
     '            bad = [k for k in ("Action", "Resource") if not isinstance(st.get(k), (str, list))]',
     [TT(TR_PERM, "action-list-number"), TT(TR_PERM, "resource-list-number")]),
    ("a list of strings read as another shape", POL,
     '            bad = [k for k in ("Action", "Resource") if not _strings(st.get(k))]',
     '            bad = [k for k in ("Action", "Resource") if not isinstance(st.get(k), str)]',
     [TT(TR_PERM_READ, "fixture"), TT(TR_ADMIN, "readable")]),
    ("a marked statement read on", POL, "            if bad:\n                continue\n", "",
     [TT(TR_PERM, "action-number"), TT(TR_PERM, "resource-number")]),
    # Slice 3b: each repository's OIDC subject settings and environments; values kept from an
    # earlier read are not known.
    ("a kept value read as current", SCHEMA,
     "        if not isinstance(unread, list) or any(part in unread for part in PART_ATTRS[(etype, attr)]):\n"
     "            return True", "        if False:\n            return True",
     [T(UNK_KEPT, UNK), *(T(f"{UNK_KEPT_EVERY}[{c}]", UNK) for c in KEPT_REPO_CASES + KEPT_ENV_CASES),
      T(GH_OIDC_KEPT, GH), T(GH_ENV_KEPT, GH), T(GH_NO_LIST, GH)]),
    ("a model with no list of unread parts read as current", SCHEMA,
     "        if not isinstance(unread, list) or any(", "        if isinstance(unread, list) and any(", [T(GH_NO_LIST, GH)]),
    ("only the first part of an attr read", SCHEMA, "any(part in unread for part in PART_ATTRS[(etype, attr)])",
     "any(part in unread for part in PART_ATTRS[(etype, attr)][:1])",
     [T(f"{UNK_KEPT_EVERY}[repository.default_branch_checks.branch]", UNK)]),
    ("the default branch's checks marked only for the ruleset rules", SCHEMA,
     '    ("repository", "default_branch_checks"): ("branch_rules", "branch"),',
     '    ("repository", "default_branch_checks"): ("branch_rules",),',
     [T(f"{UNK_KEPT_EVERY}[repository.default_branch_checks.branch]", UNK)]),
    ("the default branch's checks marked only for classic protection", SCHEMA,
     '    ("repository", "default_branch_checks"): ("branch_rules", "branch"),',
     '    ("repository", "default_branch_checks"): ("branch",),',
     [T(f"{UNK_KEPT_EVERY}[repository.default_branch_checks.branch_rules]", UNK)]),
    *((f"{line.strip()[:60]} left out of PART_ATTRS", SCHEMA, line, "",
       [T(f"{UNK_KEPT_EVERY}[{c}]", UNK) for c in cases]) for line, cases in PART_ENTRIES),
    ("unread parts never named", GHC, '    attrs["unread_parts"] = sorted(p for p in PARTS if _error(entry[p]))',
     '    attrs["unread_parts"] = []',
     [T(GH_READ, GH), T(GH_OIDC_KEPT, GH), T(f"{GH_UNREAD}[new-parts]", GH), T(f"{GH_UNREAD}[old-parts]", GH),
      T(UNK_KEPT, UNK), *(T(f"{UNK_KEPT_EVERY}[{c}]", UNK) for c in KEPT_REPO_CASES), T(GH_ENV_SHORT, GH)]),
    ("only the first unread part named", GHC, "sorted(p for p in PARTS if _error(entry[p]))",
     "sorted(p for p in PARTS if _error(entry[p]))[:1]", [T(f"{GH_UNREAD}[new-parts]", GH), T(f"{GH_UNREAD}[old-parts]", GH)]),
    ("a failed OIDC subject answer forgets the last values", GHC,
     '        oidc = (old.get("oidc_subject_prefix"), old.get("oidc_immutable_subject"), old.get("oidc_default_template"))',
     "        oidc = (None, None, None)",
     [T(GH_OIDC_KEPT, GH), *(T(f"{UNK_KEPT_EVERY}[repository.{a}.oidc_subject]", UNK)
                             for a in ("oidc_subject_prefix", "oidc_immutable_subject", "oidc_default_template"))]),
    ("a failed environment list deletes the environments", GHC,
     '"environments": ("contains", "environment", False),\n            "workflows"', '"workflows"',
     [T(GH_ENV_KEPT, GH), *(T(f"{UNK_KEPT_EVERY}[{c}]", UNK) for c in KEPT_ENV_CASES)]),
    ("kept environments not marked", GHC, "        if envs is None:\n            mark_kept(rid)\n", "",
     [T(GH_ENV_KEPT, GH), *(T(f"{UNK_KEPT_EVERY}[{c}]", UNK) for c in KEPT_ENV_CASES)]),
    ("every child of a repository marked as an environment", GHC,
     '            if env is not None and env["type"] == "environment":', "            if env is not None:",
     [T(GH_ENV_KEPT, GH)]),
    ("an environment read leaves no list of unread parts", GHC,
     '{**env, "repository": full, "unread_parts": []}', '{**env, "repository": full}', [T(GH_READ, GH), T(GH_ENV_KEPT, GH)]),
    ("environments read are not written", GHC, "        for env in envs or ():", "        for env in ():",
     [T(GH_READ, GH), T(f"{GH_ENV}[policy-missing]", GH), T(GH_ENV_FIELDS, GH), T(GH_PAIRS, GH)]),
    ("an environment is not joined to its repository", GHC,
     '            ent(vid, "environment", {**env, "repository": full, "unread_parts": []})\n            edge("contains", rid, vid)',
     '            ent(vid, "environment", {**env, "repository": full, "unread_parts": []})', [T(GH_READ, GH), T(GH_PAIRS, GH)]),
    # The subject form.
    ("the ID-form prefix not checked", GHC,
     '        known = m is not None and f"{m.group(1)}/{m.group(3)}".lower() == full.lower()', "        known = True",
     [T(f"{GH_FORM}[{c}]", GH) for c in ("another-repository", "id-not-a-number", "more-after-the-prefix",
                                         "name-prefix-for-the-id-form", "prefix-missing", "prefix-not-a-string",
                                         "repository-id-not-a-number", "another-owner-in-the-id-form")]),
    ("the name-form prefix not checked", GHC,
     '        known = immutable is False and isinstance(prefix, str) and prefix.lower() == f"repo:{full}".lower()',
     "        known = immutable is False",
     [T(f"{GH_FORM}[{c}]", GH) for c in ("another-owner", "id-prefix-for-the-name-form", "name-form-without-prefix",
                                         "more-after-the-name-prefix")]),
    ("a form flag that is not a flag read as the ID form", GHC, "    if immutable is True:\n        m = ID_FORM",
     "    if immutable is not False:\n        m = ID_FORM", [T(f"{GH_FORM}[{c}]", GH) for c in ("form-flag-missing", "form-flag-not-a-flag")]),
    ("the ID form's repository not compared", GHC, 'f"{m.group(1)}/{m.group(3)}".lower() == full.lower()',
     'm.group(1).lower() == full.split("/")[0].lower()', [T(f"{GH_FORM}[another-repository]", GH)]),
    ("an ID-form prefix compared in its letter case", GHC, 'f"{m.group(1)}/{m.group(3)}".lower() == full.lower()',
     'f"{m.group(1)}/{m.group(3)}" == full', [T(GH_CASE, GH)]),
    ("a name-form prefix compared in its letter case", GHC, 'prefix.lower() == f"repo:{full}".lower()',
     'prefix == f"repo:{full}"', [T(GH_CASE, GH)]),
    ("an ID that is not a number read", GHC, 'ID_FORM = re.compile(r"repo:([^@/]+)@([0-9]+)/([^@/]+)@([0-9]+)")',
     'ID_FORM = re.compile(r"repo:([^@/]+)@([^@/]+)/([^@/]+)@([0-9]+)")', [T(f"{GH_FORM}[id-not-a-number]", GH)]),
    ("a prefix matched only at its start", GHC, "        m = ID_FORM.fullmatch(prefix)", "        m = ID_FORM.match(prefix)",
     [T(f"{GH_FORM}[more-after-the-prefix]", GH)]),
    ("a form not known keeps the prefix and the flag", GHC,
     "        return None, None, default\n    return prefix, immutable, default",
     "        return prefix, immutable, default\n    return prefix, immutable, default",
     [T(f"{GH_FORM}[{c}]", GH) for c in FORM_CASES]),
    ("a form not known is not noted", GHC,
     '        notes.append(f"OIDC subject settings: use_immutable_subject {_shown(immutable, 20)} and sub_claim_prefix"\n'
     '                     f" {_shown(prefix, 160)} do not give a subject form the collector reads, so the form is not known")\n',
     "", [T(f"{GH_FORM}[prefix-missing]", GH), T(f"{GH_FORM}[another-owner]", GH), T(GH_HOSTILE_3B, GH)]),
    ("a default-template flag that is not a flag kept", GHC, "        default = None\n    immutable, prefix",
     "        pass\n    immutable, prefix", [T(f"{GH_DEFAULT}[not-a-flag]", GH)]),
    ("a missing default-template flag read as true", GHC, '    default = answer.get("use_default")',
     '    default = answer.get("use_default", True)', [T(f"{GH_DEFAULT}[missing]", GH)]),
    ("a default-template flag of another form not noted", GHC,
     '        notes.append(f"OIDC subject settings: use_default {_shown(default, 20)} is not a value the collector reads")\n',
     "", [T(f"{GH_DEFAULT}[not-a-flag]", GH), T(f"{GH_DEFAULT}[missing]", GH)]),
    # An environment's values.
    ("a null branch policy read as not known", GHC, "    if policy is None:  # the reference: null lets every branch deploy\n"
     "        protected = custom = False", "    if policy is None:  # the reference: null lets every branch deploy\n"
     "        protected = custom = None", [T(GH_READ, GH), T(f"{GH_ENV}[rules-missing]", GH)]),
    ("a branch policy whose two flags agree read", GHC,
     '            and policy["protected_branches"] != policy["custom_branch_policies"]:', "            and True:",
     [T(f"{GH_ENV}[policy-both-true]", GH), T(f"{GH_ENV}[policy-both-false]", GH)]),
    ("a branch policy of numbers read", GHC, "all(isinstance(policy.get(k), bool) for k in BRANCH_POLICY)",
     "all(policy.get(k) in (True, False) for k in BRANCH_POLICY)", [T(f"{GH_ENV}[policy-numbers]", GH)]),
    ("a missing branch policy read as null", GHC, '    policy = env.get("deployment_branch_policy", KeyError)',
     '    policy = env.get("deployment_branch_policy")', [T(f"{GH_ENV}[policy-missing]", GH), T(GH_ENV_FIELDS, GH)]),
    ("a branch policy of another form read as every branch", GHC, "        protected = custom = None\n    rules",
     "        protected = custom = False\n    rules", [T(f"{GH_ENV}[policy-text]", GH), T(f"{GH_ENV}[policy-missing]", GH)]),
    ("a branch policy of another form called missing", GHC, '("not in the answer" if policy is KeyError',
     '("not in the answer" if True', [T(f"{GH_ENV}[policy-text]", GH)]),
    ("protection rules of another form read as none", GHC, "        types = None\n    return",
     "        types = []\n    return", [T(f"{GH_ENV}[{c}]", GH) for c in ("rules-missing", "rule-without-type", "rules-not-a-list")]),
    ("a protection rule without a type read", GHC,
     "    if isinstance(rules, list) and all(isinstance(r, dict) and _str(r.get(\"type\")) for r in rules):\n"
     "        types = sorted({r[\"type\"] for r in rules})",
     "    if isinstance(rules, list):\n        types = sorted({str(r.get(\"type\")) for r in rules if isinstance(r, dict)})",
     [T(f"{GH_ENV}[rule-without-type]", GH)]),
    ("protection rules that are not a list read", GHC, "    if isinstance(rules, list) and all(",
     "    if all(", [T(f"{GH_ENV}[rules-not-a-list]", GH)]),
    ("protection rules of another form called missing", GHC, '("not in the answer" if rules is None',
     '("not in the answer" if True', [T(f"{GH_ENV}[rule-without-type]", GH)]),
    # The checks of the collector on the file.
    ("an OIDC subject answer that is not an object read", GHC,
     '        elif part in ("branch", "workflow_permissions", "oidc_subject"):\n            need(isinstance(value, dict),',
     '        elif part in ("branch", "workflow_permissions", "oidc_subject"):\n'
     '            need(isinstance(value, dict) or part == "oidc_subject",', [T(GH_REFUSED, GH)]),
    ("one page of a longer environment list read", GHC,
     '            need(len(value[key]) == value["total_count"], "github",',
     '            need(len(value[key]) == value["total_count"] or part == "environments", "github",', [T(GH_REFUSED, GH)]),
    ("an environment named twice read", GHC, '            _unique(value[key], field, what, fold=part == "environments")',
     '            _unique(value[key], field, what, fold=part == "environments") if part != "environments" else None',
     [T(GH_REFUSED, GH)]),
    # Text from GitHub in a note.
    ("an environment name put raw in a note", GHC, "    what = f\"environment {_shown(env['name'])}\"",
     "    what = f\"environment {env['name']}\"", [T(GH_HOSTILE_3B, GH)]),
    ("a subject prefix put raw in a note", GHC, 'f" {_shown(prefix, 160)} do not give', 'f" {prefix} do not give',
     [T(GH_HOSTILE_3B, GH)]),
    ("a value cut after it is quoted", GHC,
     "    value = value[:limit]\n    while len(json.dumps(value)) > limit + 20:\n        value = value[:-1]\n"
     "    return json.dumps(value)", "    return json.dumps(value)[:limit]", [T(GH_HOSTILE_3B, GH), T(GH_LONG, GH)]),
    # The export.
    ("the OIDC subject path not on the read list", EXPORT_3B, '    rf"repos/{_LOGIN}/{_REPO}/actions/oidc/customization/sub",\n',
     "", [T(GH_RUN, GH), T(GH_ROUNDTRIP, GH)]),
    ("the environments path not on the read list", EXPORT_3B, '    rf"repos/{_LOGIN}/{_REPO}/environments\\?{_PAGE}",\n', "",
     [T(GH_RUN, GH), T(GH_ROUNDTRIP, GH)]),
    ("the environments path takes any query", EXPORT_3B, '    rf"repos/{_LOGIN}/{_REPO}/environments\\?{_PAGE}",',
     '    rf"repos/{_LOGIN}/{_REPO}/environments\\?{_PAGE}.*",', [T(GH_RUN, GH)]),
    ("the OIDC subject path takes a query", EXPORT_3B, '    rf"repos/{_LOGIN}/{_REPO}/actions/oidc/customization/sub",',
     '    rf"repos/{_LOGIN}/{_REPO}/actions/oidc/customization/sub(\\?.*)?",', [T(GH_RUN, GH)]),
    ("the manifest leaves out the environments", EXPORT_3B, '            "oidc_subject", "environments")\n',
     '            "oidc_subject")\n', [T(GH_ENV_SHORT, GH), T(GH_ONE_REPO, GH)]),
    ("the whole OIDC subject answer kept", EXPORT_3B, "    return {k: answer[k] for k in OIDC_KEYS if k in answer}",
     "    return answer", [T(GH_ROUNDTRIP, GH)]),
    ("an OIDC subject answer that is not an object kept", EXPORT_3B,
     '    entry["oidc_subject"] = _part(lambda: _oidc_subject(_object(base + "actions/oidc/customization/sub",\n'
     '                                                                f"{what} OIDC subject settings")))',
     '    entry["oidc_subject"] = _part(lambda: _gh(base + "actions/oidc/customization/sub", what))',
     [T(GH_ONE_REPO, GH)]),
    ("the whole environment kept", EXPORT_3B, "    out = {k: env[k] for k in ENVIRONMENT_KEYS if k in env}",
     "    out = dict(env)", [T(GH_ROUNDTRIP, GH)]),
    ("a field an environment answer leaves out written as null", EXPORT_3B,
     "    out = {k: env[k] for k in ENVIRONMENT_KEYS if k in env}", "    out = {k: env.get(k) for k in ENVIRONMENT_KEYS}",
     [T(GH_ENV_FIELDS, GH)]),
    ("a protection rule's reviewers kept", EXPORT_3B,
     '[{"type": r.get("type")} if isinstance(r, dict) else r for r in out["protection_rules"]]',
     'list(out["protection_rules"])', [T(GH_ROUNDTRIP, GH)]),
    ("an environment without a name exported", EXPORT_3B,
     '    if not isinstance(env, dict) or not isinstance(env.get("name"), str) or not env["name"]:\n        raise',
     "    if False:\n        raise", [T(GH_ONE_REPO, GH)]),
    ("one page of environments exported", EXPORT_3B,
     '"environments": [_environment(e, f"{what} environments") for e in data["environments"]]}',
     '"environments": [_environment(e, f"{what} environments") for e in data["environments"][:100]]}', [T(GH_PAGES, GH)]),
    # The review of slice 3b: each control it found untested, and its two fixes.
    ("environment names compared in their letter case", GHC, 'fold=part == "environments")', "fold=False)",
     [T(GH_REFUSED, GH)]),
    ("a long text cut after it is quoted, as the build did", GHC,
     "    if not isinstance(value, str):\n        value = json.dumps(value)\n        if len(value) <= limit + 20:\n"
     "            return value\n    value = value[:limit]\n    while len(json.dumps(value)) > limit + 20:\n"
     "        value = value[:-1]\n    return json.dumps(value)",
     "    return json.dumps(value[:limit] if isinstance(value, str) else value)[:limit + 20]", [T(GH_LONG, GH)]),
    ("a text cut only before it is quoted", GHC, "    while len(json.dumps(value)) > limit + 20:\n        value = value[:-1]\n",
     "", [T(GH_LONG, GH)]),
    ("a long value of another type shown whole", GHC, "        if len(value) <= limit + 20:\n            return value\n",
     "        return value\n", [T(GH_LONG, GH)]),
    ("a short value of another type quoted", GHC, "        if len(value) <= limit + 20:\n            return value\n",
     "        pass\n", [T(GH_LONG, GH), T(GH_HOSTILE_3B, GH)]),
    ("the environments of a private repository left out deleted", GHC,
     '            for part in CHILDREN:\n                keep(r["id"], part)',
     '            for part in CHILDREN:\n                if part != "environments":\n                    keep(r["id"], part)',
     [T(GH_PRIVATE_ENV, GH)]),
    ("protection rule types neither sorted nor named once", GHC, '        types = sorted({r["type"] for r in rules})',
     '        types = [r["type"] for r in rules]', [T(GH_RULE_TYPES, GH)]),
    ("a name-form prefix matched only at its start", GHC, 'prefix.lower() == f"repo:{full}".lower()',
     'prefix.lower().startswith(f"repo:{full}".lower())', [T(f"{GH_FORM}[more-after-the-name-prefix]", GH)]),
    ("a repository ID that is not a number read", GHC,
     'ID_FORM = re.compile(r"repo:([^@/]+)@([0-9]+)/([^@/]+)@([0-9]+)")',
     'ID_FORM = re.compile(r"repo:([^@/]+)@([0-9]+)/([^@/]+)@([0-9a-z]+)")',
     [T(f"{GH_FORM}[repository-id-not-a-number]", GH)]),
    ("the ID form's owner not compared", GHC, 'f"{m.group(1)}/{m.group(3)}".lower() == full.lower()',
     'm.group(3).lower() == full.split("/")[1].lower()', [T(f"{GH_FORM}[another-owner-in-the-id-form]", GH)]),
    ("a branch policy with one of its two fields read", GHC,
     'BRANCH_POLICY = ("protected_branches", "custom_branch_policies")', 'BRANCH_POLICY = ("protected_branches",)',
     [T(f"{GH_ENV}[policy-one-field]", GH)]),
    ("an environment with an empty name exported", EXPORT_3B,
     '    if not isinstance(env, dict) or not isinstance(env.get("name"), str) or not env["name"]:',
     '    if not isinstance(env, dict) or not isinstance(env.get("name"), str):', [T(GH_ENV_EMPTY, GH)]),
    ("the source line leaves out the OIDC subject template", GHC,
     '              "the organisation\'s OIDC subject template, which a repository whose use_default is false may use"\n'
     '              " (not in this export)",\n', "", [T(f"{GH_SOURCE_LINE}[organization]", GH)]),
    ("the source line leaves out the custom branch policies", GHC,
     '              "the branch name patterns of custom deployment branch policies and the reviewers of environments"\n'
     '              " (not in this export)",\n', '', [T(f"{GH_SOURCE_LINE}[organization]", GH)]),
]
# Slice 3c: ask names a GitHub list it could not read, for each child type its query can reach.
MUTANTS += [
    ("the find type reaches no list", ASKS, '    types = {q["find"]}\n', "    types = set()\n",
     [T(f"{GH_ENV_UNREAD}[environments]", GH), T(f"{GH_KEYS_UNREAD}[keys]", GH), T(GH_ENV_KEPT_ASK, GH),
      T(GH_WRITE_UNREAD, GH), T(GH_NO_PARTS_LIST, GH), T(GH_DELETED, GH), T(GH_HOSTILE_3C, GH), T(GH_NO_NAME, GH)]),
    ("a query with no walk reaches each type its find type's edges join", ASKS, '    types = {q["find"]}\n',
     '    types = {q["find"]} | {p[1] for _, pairs in EDGE_MEANINGS.values() for p in pairs or () if p[0] == q["find"]}\n',
     [T(f"{GH_NO_NOTE}[repository-attrs]", GH)]),
    ("only the types the last step ends at reach a list", ASKS, "        types.update(far)\n", "        types = set(far)\n",
     [T(f"{GH_KEYS_UNREAD}[keys-to-their-repository]", GH)]),
    ("the types a step ends at reach no list", ASKS, "        types.update(far)\n", "        pass\n",
     [T(f"{GH_ENV_UNREAD}[walk]", GH), T(GH_EVERY_UNREAD, GH)]),
    ("a step's to type ignored for the lists", ASKS, '        far = [s["to"]] if s.get("to") else',
     "        far = [p[1 - near] for p in pairs] if s.get(\"to\") else", [T(f"{GH_NO_NOTE}[walk-to-workflows]", GH)]),
    ("every list named whatever types the query reaches", ASKS,
     "    parts = sorted({CHILD_PARTS[t] for t in types if t in CHILD_PARTS})", "    parts = sorted(set(CHILD_PARTS.values()))",
     [T(f"{GH_NO_NOTE}[{c}]", GH) for c in NO_NOTE_CASES] + [T(GH_EVERY_UNREAD, GH)]),
    ("the lists of a repository named in reverse order", ASKS,
     "    parts = sorted({CHILD_PARTS[t] for t in types if t in CHILD_PARTS})",
     "    parts = sorted({CHILD_PARTS[t] for t in types if t in CHILD_PARTS}, reverse=True)", [T(GH_EVERY_UNREAD, GH)]),
    ("a repository with no list of unread parts not named", ASKS, "if not isinstance(unread, list) or p in unread]",
     "if isinstance(unread, list) and p in unread]", [T(GH_NO_PARTS_LIST, GH)]),
    ("every list of every repository named, read or not", ASKS, " if not isinstance(unread, list) or p in unread]", "]",
     [T(f"{GH_ENV_UNREAD}[environments]", GH), T(f"{GH_ENV_UNREAD}[walk]", GH), T(GH_NO_PARTS_LIST, GH),
      T(GH_EVERY_UNREAD, GH)]),
    ("only the first repository named", ASKS, '    for repo in store.entities("repository"):\n',
     '    for repo in store.entities("repository")[:1]:\n', [T(f"{GH_ENV_UNREAD}[environments]", GH), T(GH_EVERY_UNREAD, GH)]),
    ("only the first list of a repository named", ASKS, "for p in parts if not", "for p in parts[:1] if not",
     [T(GH_EVERY_UNREAD, GH)]),
    ("a deleted repository named", ASKS, 'store.entities("repository")',
     "[store.entity(r[0], True) for r in store.db.execute(\"SELECT id FROM entities WHERE type='repository' ORDER BY id\")]",
     [T(GH_DELETED, GH)]),
    ("the result holds no unread list", ASKS, '            "unread_lists": unread_lists(store, q),',
     '            "unread_lists": [],', [T(f"{GH_ENV_UNREAD}[environments]", GH), T(f"{GH_ENV_UNREAD}[walk]", GH),
                                       T(GH_ENV_KEPT_ASK, GH), T(GH_WRITE_UNREAD, GH), T(f"{GH_KEYS_UNREAD}[keys]", GH),
                                       T(f"{GH_KEYS_UNREAD}[keys-to-their-repository]", GH)]),
    ("CHILD_PARTS leaves out rulesets", SCHEMA, '    "ruleset": "rulesets",\n', "", [T(GH_CHILD_PARTS, GH)]),
    ("CHILD_PARTS leaves out deploy keys", SCHEMA, '    "deploy_key": "deploy_keys",\n', "",
     [T(GH_CHILD_PARTS, GH), T(f"{GH_KEYS_UNREAD}[keys]", GH), T(GH_WRITE_UNREAD, GH)]),
    ("CHILD_PARTS leaves out Actions secrets", SCHEMA, '    "actions_secret": "secrets",\n', "", [T(GH_CHILD_PARTS, GH)]),
    ("Actions secrets listed by the deploy keys", SCHEMA, '    "actions_secret": "secrets",\n',
     '    "actions_secret": "deploy_keys",\n', [T(GH_CHILD_PARTS, GH), T(f"{GH_NO_NOTE}[secrets]", GH)]),
    ("CHILD_PARTS leaves out workflows", SCHEMA, '    "workflow": "workflows",\n', "",
     [T(GH_CHILD_PARTS, GH), T(GH_EVERY_UNREAD, GH)]),
    ("CHILD_PARTS leaves out environments", SCHEMA, '    "environment": "environments",\n}', "}",
     [T(GH_CHILD_PARTS, GH), T(f"{GH_ENV_UNREAD}[environments]", GH), T(GH_ENV_KEPT_ASK, GH)]),
    ("CHILD_PARTS names the repository as a child", SCHEMA, '    "environment": "environments",\n}',
     '    "environment": "environments",\n    "repository": "environments",\n}', [T(GH_CHILD_PARTS, GH)]),
    ("an unread list not noted", CLI, UNREAD_NOTE_3C, "",
     [T(f"{GH_ENV_UNREAD}[environments]", GH), T(f"{GH_ENV_UNREAD}[walk]", GH), T(GH_ENV_KEPT_ASK, GH),
      T(GH_WRITE_UNREAD, GH), T(f"{GH_KEYS_UNREAD}[keys]", GH)]),
    ("an unread list noted but the answer not counted as not evaluated", CLI,
     UNREAD_NOTE_3C + "        for line in held:\n",
     UNREAD_NOTE_3C.replace("        held += [", "        unread = [") + "        for line in held + unread:\n",
     [T(GH_WRITE_UNREAD, GH), T(f"{GH_ENV_UNREAD}[environments]", GH)]),
    ("an unread list's note names the repository's entity ID", CLI,
     "{_repository_name(store, u['repository'])}", "{u['repository']}",
     [T(f"{GH_ENV_UNREAD}[environments]", GH), T(GH_HOSTILE_3C, GH)]),
    ("an unread list's note names the part by its key", CLI, "{PARTS[u['part']]}", "{u['part']}",
     [T(GH_WRITE_UNREAD, GH), T(f"{GH_KEYS_UNREAD}[keys]", GH)]),
    ("ask's notes printed unescaped", CLI, '        for line in held:\n            print(f"note: {term(line)}")\n        if held:',
     '        for line in held:\n            print(f"note: {line}")\n        if held:', [T(GH_HOSTILE_3C, GH)]),
    ("a repository with no name named None", CLI, "name if isinstance(name, str) else rid)", "name)",
     [T(GH_NO_NAME, GH)]),
    ("ask's help leaves out an unread list", CLI,
     ' not current or a GitHub list"\n                                     " the last snapshot could not read, a note',
     ' not current, a note', [T(GH_HELP_3C, GH)]),
]
# The 3c review: a repository name in a note that is long or not text, where a walk is after a step,
# unread_parts of another shape, and a query with no walk from a type that no list holds.
MUTANTS += [
    ("a long repository name not cut in an unread list's note", CLI,
     "    return (name if isinstance(name, str) else rid)[:NOTE_NAME_LIMIT]",
     "    return name if isinstance(name, str) else rid", [T(f"{GH_LONG_NAME}[spaces]", GH), T(f"{GH_LONG_NAME}[escapes]", GH)]),
    ("a repository name cut short of the limit", CLI, "NOTE_NAME_LIMIT = 300\n", "NOTE_NAME_LIMIT = 299\n",
     [T(f"{GH_LONG_NAME}[spaces]", GH)]),
    ("the walk is still at every type it was at before a step", ASKS, "        at = set(far)\n",
     "        at = at | set(far)\n", [T(GH_WALK_AT, GH)]),
    ("unread_parts of another shape read as a list", ASKS, "if not isinstance(unread, list) or p in unread]",
     "if unread is None or p in unread]", [T(f"{GH_PARTS_NOT_LIST}[text]", GH), T(f"{GH_PARTS_NOT_LIST}[object]", GH)]),
    ("a type that no part lists counted as listed by the rulesets", ASKS,
     "    parts = sorted({CHILD_PARTS[t] for t in types if t in CHILD_PARTS})",
     '    parts = sorted({CHILD_PARTS.get(t, "rulesets") for t in types})',
     [T(f"{GH_NO_WALK_NO_LIST}[repository]", GH), T(f"{GH_NO_WALK_NO_LIST}[github_account]", GH)]),
    ("a repository name that is not text shown as given", CLI, "name if isinstance(name, str) else rid)",
     "name if name is not None else rid)", [T(f"{GH_NAME_NOT_TEXT}[number]", GH), T(f"{GH_NAME_NOT_TEXT}[list]", GH)]),
    ("ask's notes cut shorter than a note on a long name", CLI,
     '        for line in held:\n            print(f"note: {term(line)}")\n',
     '        for line in held:\n            print(f"note: {term(line, 200)}")\n', [T(f"{GH_LONG_NAME}[spaces]", GH)]),
]
# The slice 4 review of the rework: a gate's note cut before its reason, and controls with no test.
MUTANTS += [
    ("a finding note cut at 400 characters", V2 + "render.py", "NOTE_LIMIT = 1500\n", "NOTE_LIMIT = 400\n",
     [OT(OD_LONG, c) for c in ("absent-environment", "checks-not-read", "other-letter-case")]),
    ("a repository name not cut in a gate's text", ODM, '    full = repo["attrs"]["name"][:NAME_LIMIT]\n',
     '    full = repo["attrs"]["name"]\n', [OT(OD_LONG, "name-of-2000-characters")]),
    ("a default branch name not cut in a gate's text", ODM, "    shown = None if branch is None else branch[:200]\n",
     "    shown = branch\n", [OT(OD_LONG, "default-branch-of-2000-characters")]),
    ("a role's ARN not cut in a kept edge's note", ODM, "{str(arn)[:ARN_LIMIT]}", "{arn}",
     [OT(OD_LONG, "arn-of-2000-characters")]),
    ("a trust subject not cut in a gate's text", ODM, '        self.text = f"{op}:{value[:200]}"',
     '        self.text = f"{op}:{value}"', [OT(OD_LONG, "default-branch-of-2000-characters")]),
    ("an environment name not cut in a gate's text", ODM, "admits the environment {name[:200]} of {full}",
     "admits the environment {name} of {full}", [OT(OD_LONG, "environment-of-2000-characters")]),
    ("a branch name not cut in a gate's text", ODM, "admits the branch {name[:200]} of {full}",
     "admits the branch {name} of {full}", [OT(OD_LONG, "branch-of-2000-characters")]),
    ("a tag name not cut in a gate's text", ODM, "admits the tag {name[:200]} of {full}", "admits the tag {name} of {full}",
     [OT(OD_LONG, "tag-of-2000-characters")]),
    ("an Effect not cut in the note of a statement for the GitHub provider", ODM,
     "a {str(effect)[:20]} statement for the GitHub provider", "a {str(effect)} statement for the GitHub provider",
     [OT(OD_LONG, "effect-of-2000-characters")]),
    ("an Effect not cut in the note of a statement for every principal", ODM,
     "a {str(effect)[:20]} statement for every principal", "a {str(effect)} statement for every principal",
     [OT(OD_LONG, "effect-for-every-principal-of-2000-characters")]),
    ("children of any type read as environments", PL, 'if v is not None and v["type"] == "environment"]',
     "if v is not None]", [OT(OD_CHILD)]),
    ("an empty list of sub values read as a subject that admits nothing", ODM,
     "if k in subs and op in HANDLED and _strings(value) and _list(value):",
     "if k in subs and op in HANDLED and _strings(value):", [OT(OD_FORM, "empty-list")]),
    ("a deploys_to edge's wildcards not an attr a rule may test", SCHEMA, '    "deploys_to": ("gate", "wildcards"),',
     '    "deploys_to": ("gate",),', [OT(OD_WILD_ATTR)]),
    ("an Action list must hold only the web identity action", ODM,
     "return _strings(action) and any(action_matches(a, WEB_IDENTITY) for a in _list(action))",
     "return _strings(action) and all(action_matches(a, WEB_IDENTITY) for a in _list(action))", [OT(OD_PROVIDER)]),
    ("the sub key of an issuer matched in the letter case of its ARN", ODM,
     'groups, subs = [], {f"{p.lower()}:sub" for p in providers}', 'groups, subs = [], {f"{p}:sub" for p in providers}',
     [OT(OD_PROVIDER)]),
    ("a held name with other IDs matched in its own letter case", ODM,
     'same = [a for a in repos if m and a["name"].lower() == f"{m.group(1)}/{m.group(3)}".lower()]',
     'same = [a for a in repos if m and a["name"] == f"{m.group(1)}/{m.group(3)}"]',
     [OT(OD_IDS, "repository-in-another-letter-case")]),
    ("REPO: in capitals with a wildcard read as another template form", ODM,
     '    return not subject.read(subject.start(), "repo:", fold=True)', '    return not subject.read(subject.start(), "repo:")',
     [OT(OD_CASE)]),
]
# Slice 5: Microsoft Entra ID. Every test in the Entra file, and each of its cases, has a mutant.
ENT = "tests/test_v2_entra.py"
ENC = V2 + "collectors/entra.py"
ENT_POSTURE = V2 + "rules/posture.toml"
ENT_PATHS = V2 + "rules/paths.toml"
E_FIXTURE = "test_fixture_opens_each_entra_rule_on_its_case_and_not_on_its_control"
E_OFF_LIST = "test_service_principal_with_a_role_not_on_the_list_does_not_open_post_entra_001"
E_GROUP = "test_role_through_a_group_counts_only_for_members_the_list_names"
E_SCOPE = "test_role_at_a_narrower_scope_is_kept_noted_and_does_not_count"
E_GUEST = "test_enabled_guest_with_a_privileged_role_opens_post_entra_002"
E_MFA = "test_mfa_not_required_tenant_wide_opens_post_entra_003"
E_MFA_UNREAD = "test_an_answer_that_could_not_be_read_makes_mfa_not_evaluated_never_required"
E_SECRET = "test_client_secret_more_than_365_days_after_the_snapshot_opens_post_entra_004"
E_SECRET_END = "test_client_secret_whose_end_cannot_be_read_is_not_evaluated_and_shows"
E_SECRET_FORM = "test_client_secrets_of_a_form_not_read_are_not_evaluated"
E_OWNER = "test_owner_without_a_privileged_role_opens_path_entra_001"
E_NO_SP_ROLE = "test_owner_of_an_application_whose_service_principal_holds_no_role_has_no_path"
E_MEMBERS_KEPT = "test_member_list_that_could_not_be_read_keeps_the_last_members_and_shows"
E_MEMBERS_FIRST = "test_member_list_that_could_not_be_read_on_a_first_read_names_the_group"
E_OWNERS_KEPT = "test_owner_list_that_could_not_be_read_keeps_the_last_owners_and_shows"
E_MEMBER_PLACE = "test_member_the_model_cannot_place_is_noted_and_a_device_is_not"
E_OWNER_PLACE = "test_owner_the_model_cannot_place_is_noted"
E_ASSIGN = "test_assignment_the_model_cannot_place_is_noted_on_the_tenant"
E_DEPTH = "test_group_membership_is_walked_five_levels_and_a_deeper_chain_is_noted"
E_LOOP = "test_groups_that_are_members_of_each_other_end_the_walk"
E_MALFORMED = "test_malformed_snapshot_is_refused_and_the_model_stands"
E_REPEAT = "test_same_snapshot_twice_changes_nothing_and_an_older_one_is_refused"
E_GONE = "test_user_gone_from_the_list_is_deleted_and_its_findings_resolve"
E_HOSTILE = "test_hostile_display_name_cannot_change_a_finding_or_forge_a_line"
E_PAIRS = "test_edges_of_the_entra_model_join_their_declared_pairs_and_each_pair_occurs"
E_SOURCE = "test_entra_source_line_names_what_the_export_does_not_read"
E_ROUNDTRIP = "test_export_then_ingest_gives_the_fixture_and_keeps_no_credential_value"
E_FOLLOWS = "test_export_follows_a_next_link_that_adds_only_a_skiptoken"
E_NEXT = "test_next_link_to_another_host_or_path_is_not_followed"
E_TOP = "test_failed_top_level_list_stops_the_export_and_writes_nothing"
E_ONE = "test_failed_call_about_one_object_or_policy_is_not_evaluated_and_the_export_goes_on"
E_IDS = "test_export_runs_no_call_that_is_not_a_listed_get_under_any_input"
E_RUN = "test_run_refuses_an_az_call_that_is_not_a_listed_get"
E_MANIFEST = "test_entra_manifest_without_a_tenant_or_a_readable_map_is_refused_and_its_lines_are_escaped"
E_FORMS = "test_export_keeps_no_credential_of_another_form_and_no_member_without_a_guid"
E_TWO_ORGS = "test_organization_answer_with_two_tenants_stops_the_export"
E_STALE = "test_entra_facts_go_stale_after_a_day_without_a_snapshot"
E_LOADER = "test_loader_takes_a_list_of_types_only_when_each_is_known_and_has_the_attr"
# Added by the review of 2026-12-05.
E_GRANT = "test_a_grant_that_admits_a_way_past_mfa_does_not_count_as_requiring_it"
E_EXCLUDE = "test_a_policy_that_leaves_out_applications_says_so_and_a_form_not_read_is_not_evaluated"
E_CAPS = "test_template_ids_and_principal_ids_in_capitals_are_the_same_objects"
E_TWO_CASES = "test_one_id_in_two_letter_cases_is_refused"
E_APP_ID_CAPS = "test_an_app_id_in_capitals_joins_its_service_principal"
E_APP_ID_UNREAD = "test_objects_whose_app_id_could_not_be_read_are_not_joined"
E_SECRETS = "test_client_secrets_that_could_not_be_read_are_not_known_never_none"
E_CODE = "test_an_error_code_of_another_form_is_quoted_and_cut_and_each_note_keeps_its_words"
E_ERROR_TEXT = "test_an_error_answer_keeps_only_a_code_of_the_listed_form_and_a_short_message"
UNK_EVERY = "test_every_attr_a_collector_could_not_read_is_listed_not_evaluated"
# Slice 5d (the service principals among a group's members; a group made without isAssignableToRole).
E_V1 = "test_a_v1_file_names_each_group_that_holds_a_role_and_a_v2_file_does_not"
E_CAST = "test_service_principal_members_are_read_by_their_own_call_and_typed"
E_EITHER = "test_either_member_call_that_fails_keeps_the_last_members_and_marks_the_group"
E_BOTH = "test_an_id_in_both_member_answers_is_written_once"
E_CAST_NEXT = "test_next_link_of_the_service_principal_call_to_another_call_is_not_followed"
E_CAST_PAGE = "test_next_page_of_the_service_principal_call_is_followed_as_the_same_call"
E_CAST_HOSTILE = "test_hostile_text_in_the_service_principal_answer_is_not_kept_and_forges_no_line"
E_ASSIGNABLE = "test_a_group_made_without_is_assignable_to_role_reads_as_not_role_assignable"
E_ANSWERS = ("403", "404", "timeout", "not-json", "wrong-shape")
E_TOP_CALLS = ("organization", "users", "groups", "applications", "service_principals", "role_definitions",
               "role_assignments")
E_ITEMS = ("members", "application-owners", "service-principal-owners", "security-defaults", "conditional-access")
E_NEXT_CASES = ("a-fragment", "a-port", "another-parameter", "dot-dot", "empty-token", "no-token", "not-text",
                "other-host", "other-path", "other-version", "plain-http", "skip-not-a-number", "two-tokens")
E_UNREAD = ("security-defaults-not-read", "conditional-access-not-read", "security-defaults-value-not-read",
            "policy-not-an-object", "policy-state-not-read", "policy-users-not-read", "policy-grant-not-read")


def ET(name, case=None):
    return f"{ENT}::{name}" + (f"[{case}]" if case else "")


MUTANTS += [
    # Roles: which count, and where.
    ("a role at a narrower scope counts as tenant-wide", ENC,
     "        if scope != TENANT_SCOPE:\n            scoped[peid]",
     "        if scope != TENANT_SCOPE and False:\n            scoped[peid]", [ET(E_FIXTURE), ET(E_SCOPE)]),
    ("a role not on the list counts as privileged", ENC, "        elif privileged:\n", "        else:\n",
     [ET(E_FIXTURE), ET(E_OFF_LIST), ET(E_GUEST, "no-privileged-role")]),
    ("a role privileged by its own ID only, not its template ID", ENC,
     "    return PRIVILEGED.get(key.lower()) or PRIVILEGED.get(d[\"id\"].lower())",
     "    return PRIVILEGED.get(d[\"id\"].lower())", [ET(E_OFF_LIST)]),
    ("a group's roles not passed to its members", ENC, "                held |= direct.get(g, set())\n",
     "                pass\n", [ET(E_FIXTURE), ET(E_GROUP), ET(E_LOOP), ET(E_DEPTH, "five-levels"), ET(E_MEMBERS_KEPT)]),
    ("a walk of four levels", ENC, "MAX_DEPTH = 5\n", "MAX_DEPTH = 4\n",
     [ET(E_DEPTH, "five-levels"), ET("test_a_users_empty_list_past_five_levels_is_not_known")]),
    ("a walk of six levels", ENC, "MAX_DEPTH = 5\n", "MAX_DEPTH = 6\n", [ET(E_DEPTH, "six-levels")]),
    ("a deeper chain not noted", ENC, "        if any(g not in passed for x in frontier for g in parents.get(x, ())):",
     "        if False:", [ET(E_DEPTH, "six-levels")]),
    ("a loop of groups read as a deeper chain", ENC,
     "        if any(g not in passed for x in frontier for g in parents.get(x, ())):",
     "        if any(True for x in frontier for g in parents.get(x, ())):", [ET(E_LOOP)]),
    ("an application holds the roles of every service principal", ENC,
     "for sid, _ in sps if app and attrs[sid][\"app_id\"] == app", "for sid, _ in sps if app",
     [ET(E_NO_SP_ROLE), ET(E_APP_ID_UNREAD, "service-principal")]),
    ("an application holds none of the roles of its service principal", ENC,
     "        attrs[aid][\"privileged_roles\"] = sorted({r for sid",
     "        attrs[aid][\"privileged_roles\"] = [] or sorted(set() and {r for sid",
     [ET(E_FIXTURE), *(ET(E_OWNER, c) for c in ("as-recorded", "owner-is-a-service-principal"))]),
    ("an owner's edge walked the wrong way", ENT_PATHS, 'dir = "out"\nto = ["entra_application", "service_principal"]',
     'dir = "in"\nto = ["entra_application", "service_principal"]', [ET(E_OWNER, "as-recorded"), ET(E_OWNER, "no-owner")]),
    ("a represents edge for any appId", ENC,
     "            if app and attrs[aid][\"app_id\"] == app:\n                edge(\"represents\"",
     "            if app:\n                edge(\"represents\"", [ET(E_NO_SP_ROLE)]),
    ("an assignment of a role definition the snapshot does not list counts silently", ENC,
     "        if did not in defs:\n            tenant_notes.append(",
     "        if did not in defs:\n            continue\n            tenant_notes.append(", [ET(E_ASSIGN, "unknown-role")]),
    ("an assignment to a principal the snapshot does not hold not noted", ENC,
     "            tenant_notes.append(f\"the role {role} is assigned to",
     "            continue\n            tenant_notes.append(f\"the role {role} is assigned to",
     [ET(E_ASSIGN, "unknown-principal"), ET(E_ASSIGN, "an-application")]),
    ("an assignment to an application read as one to a principal", ENC,
     "        if pid not in kinds or kinds[pid] == \"entra_application\":", "        if pid not in kinds:",
     [ET(E_ASSIGN, "an-application")]),
    # Members and owners.
    ("a member the snapshot does not hold, or holds as another type, gets an edge", ENC,
     "            if etype is None or kinds.get(mid) != etype:", "            if etype is None:",
     [ET(E_MEMBER_PLACE, "unknown-user"), ET(E_MEMBER_PLACE, "listed-as-another-type")]),
    ("a member of a type not read is skipped with no note", ENC, "            if mtype in SKIPPED_MEMBERS:\n",
     "            if mtype in SKIPPED_MEMBERS or mtype not in MEMBER_TYPES:\n",
     [ET(E_MEMBER_PLACE, "other-type"), ET(E_MEMBER_PLACE, "no-type")]),
    ("a device member noted", ENC, "            if mtype in SKIPPED_MEMBERS:\n                continue\n", "",
     [ET(E_MEMBER_PLACE, c) for c in ("unknown-user", "listed-as-another-type", "other-type", "no-type")]),
    ("an owner the snapshot does not hold gets an edge", ENC,
     "            if etype is None or kinds.get(oid) != etype:", "            if etype is None:",
     [ET(E_OWNER_PLACE, "unknown-user")]),
    ("a group read as an owner", ENC,
     'OWNER_TYPES = {"#microsoft.graph.user": "entra_user", "#microsoft.graph.servicePrincipal": "service_principal"}',
     'OWNER_TYPES = {"#microsoft.graph.user": "entra_user", "#microsoft.graph.servicePrincipal": "service_principal",'
     ' "#microsoft.graph.group": "entra_group"}', [ET(E_OWNER_PLACE, "group")]),
    ("a member list that could not be read read as a list", ENC, '        if _error(e["members"]):\n',
     "        if False:\n", [ET(E_MEMBERS_KEPT), ET(E_MEMBERS_FIRST), ET(E_ROUNDTRIP)]),
    ("the members last read dropped when the list could not be read", ENC, '            keep(gid, "member_of")\n',
     "", [ET(E_MEMBERS_KEPT)]),
    ("a membership kept from an earlier read gives no role", ENC,
     '                    parents.setdefault(x["src"], set()).add(gid)\n', "                    pass\n",
     [ET(E_MEMBERS_KEPT)]),
    ("a membership kept from an earlier read not noted", ENC, "                if g in kept:\n                    notes",
     "                if False:\n                    notes", [ET(E_MEMBERS_KEPT)]),
    ("the owners last read dropped when the list could not be read", ENC, '            keep(target, "owns")\n', "",
     [ET(E_OWNERS_KEPT)]),
    ("a privileged group whose members could not be read not named", ENC, "        if held and gid in kept:\n",
     "        if False:\n", [ET(E_MEMBERS_KEPT), ET(E_MEMBERS_FIRST)]),
    ("a privileged group whose member list may leave out service principals not named", ENC,
     '        elif held and data["format"] == FORMAT_V1:\n', "        elif False:\n",
     [ET(E_V1), ET(E_HOSTILE), ET(E_CAST)]),
    # Users and Conditional Access.
    ("a userType that is not read taken as given", ENC, "        if utype not in USER_TYPES:\n", "        if False:\n",
     [ET(E_GUEST, "type-not-read")]),
    ("a flag that is not true or false kept as given", ENC,
     '    notes.append(f"{label} {_shown(value, 20)} is not a value the collector reads")\n    return None\n',
     '    notes.append(f"{label} {_shown(value, 20)} is not a value the collector reads")\n    return value\n',
     [ET(E_MFA_UNREAD, "security-defaults-value-not-read")]),
    ("a guest's enabled flag not read counts as disabled", ENT_POSTURE,
     '{ attr = "account_enabled", op = "ne", value = false }', '{ attr = "account_enabled", op = "eq", value = true }',
     [ET(E_GUEST, "enabled-not-read")]),
    ("a user type not read counts as a member", ENT_POSTURE, '{ attr = "user_type", op = "ne", value = "Member" }',
     '{ attr = "user_type", op = "eq", value = "Guest" }', [ET(E_GUEST, "type-not-read")]),
    ("POST-ENTRA-002 does not test the enabled flag", ENT_POSTURE,
     'where = [{ attr = "account_enabled", op = "ne", value = false }, ', "where = [", [ET(E_GUEST, "disabled")]),
    ("POST-ENTRA-002 does not test the user type", ENT_POSTURE, '{ attr = "user_type", op = "ne", value = "Member" },\n',
     "\n", [ET(E_FIXTURE), ET(E_GUEST, "member"), ET(E_GUEST, "as-recorded")]),
    ("POST-ENTRA-002 does not test the roles", ENT_POSTURE,
     '{ attr = "user_type", op = "ne", value = "Member" },\n         { attr = "privileged_roles", op = "nonempty" }]',
     '{ attr = "user_type", op = "ne", value = "Member" }]', [ET(E_FIXTURE), ET(E_GUEST, "no-privileged-role")]),
    ("a report-only policy counts", ENC, '    if state != "enabled":\n',
     '    if state not in ("enabled", "enabledForReportingButNotEnforced"):\n',
     [ET(E_FIXTURE), ET(E_MFA, "as-recorded")]),
    ("a disabled policy counts", ENC, '    if state != "enabled":\n        return None\n', "",
     [ET(E_MFA, "policy-disabled")]),
    ("security defaults on do not count", ENC, '    if defaults is True or "required" in (answers or []):',
     '    if "required" in (answers or []):',
     [ET(E_MFA, "security-defaults-on"), ET(E_MFA_UNREAD, "conditional-access-not-read-but-security-defaults-on")]),
    ("a policy that requires it does not decide", ENC, '    if defaults is True or "required" in (answers or []):',
     "    if defaults is True:",
     [ET(E_MFA, c) for c in ("policy-enabled", "mfa-and-another-control", "excludes-users", "excludes-guests")]
     + [ET(E_MFA_UNREAD, "security-defaults-not-read-but-a-policy-requires-it")]),
    ("an answer that could not be read reads as not required", ENC,
     '    if defaults is None or answers is None or "unread" in answers:\n', "    if False:\n",
     [ET(E_MFA_UNREAD, c) for c in E_UNREAD] + [ET(E_MFA, "authentication-strength")]),
    ("an answer that could not be read reads as required", ENC, '        return defaults, "not evaluated"',
     '        return defaults, "required"', [ET(E_MFA_UNREAD, c) for c in E_UNREAD]),
    ("a policy for one application counts", ENC, '    if "All" not in inc_users or "All" not in inc_apps:',
     '    if "All" not in inc_users:', [ET(E_MFA, "policy-for-one-application")]),
    ("a policy for some users counts", ENC, '    if "All" not in inc_users or "All" not in inc_apps:',
     '    if "All" not in inc_apps:', [ET(E_FIXTURE), ET(E_MFA, "as-recorded")]),
    ("a policy with no grant controls is not read", ENC, "    if grant is None:\n        return None\n", "",
     [ET(E_MFA, "no-grant-controls")]),
    ("mfa or another control counts", ENC,
     '    if operator == "OR" and (set(controls) - {"mfa"} or grant.get("termsOfUse")):',
     '    if operator == "OR" and grant.get("termsOfUse"):', [ET(E_MFA, "mfa-or-another-control")]),
    ("mfa and another control does not count", ENC,
     '    if operator == "OR" and (set(controls) - {"mfa"} or grant.get("termsOfUse")):',
     '    if set(controls) - {"mfa"} or grant.get("termsOfUse"):',
     [ET(E_MFA, "mfa-and-another-control"), ET(E_GRANT, "mfa-and-terms-of-use")]),
    ("a policy that applies only under further conditions counts", ENC,
     '    if narrowing:\n        if verdict == "required":', '    if False:\n        if verdict == "required":',
     [ET(E_MFA, "only-for-risky-sign-ins"), ET(E_MFA, "only-for-some-client-apps")]),
    ("client app types not read", ENC, '    if cond.get("clientAppTypes") not in WIDE_CLIENT_APPS:\n', "    if False:\n",
     [ET(E_MFA, "only-for-some-client-apps")]),
    ("an authentication strength read as no MFA", ENC,
     'if grant.get("authenticationStrength") not in (None, {}) else []', "if False else []",
     [ET(E_MFA, "authentication-strength"), ET(E_GRANT, "mfa-or-an-authentication-strength")]),
    ("excluded users not noted", ENC, "    if excluded:\n", "    if False:\n",
     [ET(E_MFA, "excludes-users"), ET(E_MFA, "excludes-guests")]),
    ("excluded guests not noted", ENC, '    if users.get("excludeGuestsOrExternalUsers") not in (None, {}):\n',
     "    if False:\n", [ET(E_MFA, "excludes-guests")]),
    ("a policy that is not an object read as none", ENC,
     '        tenant_notes.append("Conditional Access: a policy that is not an object could not be read")\n'
     '        return "unread"',
     '        tenant_notes.append("Conditional Access: a policy that is not an object could not be read")\n'
     "        return None", [ET(E_MFA_UNREAD, "policy-not-an-object")]),
    ("a state that could not be read read as none", ENC,
     '        tenant_notes.append(f"{label}: its state {_shown(state, 40)} could not be read")\n        return "unread"',
     '        tenant_notes.append(f"{label}: its state {_shown(state, 40)} could not be read")\n        return None',
     [ET(E_MFA_UNREAD, "policy-state-not-read")]),
    ("users that could not be read read as none", ENC,
     'its users or applications have a form the collector does not read")\n        return "unread"',
     'its users or applications have a form the collector does not read")\n        return None',
     [ET(E_MFA_UNREAD, "policy-users-not-read")]),
    ("grant controls that could not be read read as none", ENC,
     'its grant controls have a form the collector does not read")\n        return "unread"',
     'its grant controls have a form the collector does not read")\n        return None',
     [ET(E_MFA_UNREAD, "policy-grant-not-read")]),
    ("security defaults that could not be read read as an answer", ENC, "    if _error(sd):\n", "    if False:\n",
     [ET(E_MFA_UNREAD, "security-defaults-not-read")]),
    ("Conditional Access that could not be read read as a list", ENC, "    if _error(ca):\n", "    if False:\n",
     [ET(E_MFA_UNREAD, "conditional-access-not-read")]),
    # Client secrets.
    ("a secret of exactly 365 days counts", ENC, "        if seconds_between(at, end) > LONG_LIVED_SECONDS:",
     "        if seconds_between(at, end) >= LONG_LIVED_SECONDS:", [ET(E_SECRET, "365-days")]),
    ("a secret counts only past 366 days", ENC, "LONG_LIVED_SECONDS = 365 * 24 * 3600",
     "LONG_LIVED_SECONDS = 366 * 24 * 3600", [ET(E_SECRET, "365-days-and-a-second")]),
    ("a secret judged at the clock's time, not the snapshot's", ENC,
     '_long_lived(a, at, n)', '_long_lived(a, "2027-11-14T10:00:00Z", n)',
     [ET(E_SECRET, c) for c in ("2028", "365-days-and-a-second", "365-days", "180-days")]),
    ("a secret whose end could not be read not noted", ENC,
     "            notes.append(f\"client secret {key}: its end date {_shown(c.get('endDateTime'), 40)} could not be"
     " read\")\n", "", [ET(E_SECRET_END, c) for c in ("text", "null", "missing")]),
    ("secrets of another form not noted", ENC,
     '        notes.append("client secrets: not in the answer, or of a form the collector does not read")\n', "",
     [ET(E_SECRET_FORM)]),
    ("POST-ENTRA-004 opens on an application without long-lived secrets", ENT_POSTURE,
     'where = [{ attr = "long_lived_secrets", op = "nonempty" }]', 'where = [{ attr = "long_lived_secrets", op = "empty" }]',
     [ET(E_FIXTURE), ET(E_SECRET, "2028"), ET(E_SECRET, "180-days")]),
    # The path rule and the walk.
    ("the owner's own roles not tested", ENT_PATHS, 'start_where = [{ attr = "privileged_roles", op = "empty" }]\n', "",
     [ET(E_FIXTURE), ET(E_OWNER, "owner-privileged"), ET(E_OWNER, "privileged-service-principal-owner")]),
    ("a path rule's start filter ignored", V2 + "paths.py",
     '            if all(R.check(c, start["attrs"]) for c in rule.get("start_where", [])):', "            if True:",
     [ET(E_FIXTURE), ET(E_OWNER, "owner-privileged")]),
    ("only a user may own", ENT_PATHS, 'start = ["entra_user", "service_principal"]', 'start = "entra_user"',
     [ET(E_OWNER, "owner-is-a-service-principal")]),
    ("only an application may be owned", ENT_PATHS, 'to = ["entra_application", "service_principal"]',
     'to = "entra_application"', [ET(E_FIXTURE), ET(E_OWNER, "as-recorded")]),
    ("a hop's list of types compared as one type", V2 + "paths.py", '    if ent["type"] not in R.types(hop["to"]):',
     '    if ent["type"] != hop["to"]:', [ET(E_FIXTURE)]),
    ("a path rule's start list taken as one type", V2 + "paths.py", '    for etype in R.types(rule["start"]):',
     '    for etype in [rule["start"]]:', [ET(E_FIXTURE)]),
    ("an Entra principal's notes left off a path finding", V2 + "paths.py",
     'NODE_NOTES = ("iam_role", "entra_user", "entra_group", "entra_application", "service_principal")',
     'NODE_NOTES = ("iam_role",)', [ET(E_OWNERS_KEPT)]),
    ("an Entra finding drops what was not read", V2 + "posture.py",
     'NOTED += ("entra_tenant", "entra_user", "entra_group", "entra_application", "service_principal")\n', "",
     [ET(E_V1), ET(E_GUEST, "enabled-not-read")]),
    ("a list of types with an unknown type", RULES,
     " and all(_is(v, ENTITY_TYPES) for v in value) and len(set(value)) == len(value))",
     " and len(set(map(str, value))) == len(value))", [ET(E_LOADER, "an-unknown-type-in-a-list")]),
    ("an empty list of types", RULES, "(isinstance(value, list) and bool(value)", "(isinstance(value, list)",
     [ET(E_LOADER, "an-empty-list")]),
    ("a type twice in a list", RULES, " and len(set(value)) == len(value))", ")", [ET(E_LOADER, "a-type-twice")]),
    ("a hop's condition checked on its first type only", RULES,
     '                for t in types(h["to"]):\n                    _cond(c, rule, t)',
     '                _cond(c, rule, types(h["to"])[0])', [ET(E_LOADER, "an-attr-one-type-lacks")]),
    ("a start condition checked on its first type only", RULES,
     '            for t in types(rule["start"]):\n                _cond(c, rule, t)',
     '            _cond(c, rule, types(rule["start"])[0])', [ET(E_LOADER, "a-start-attr-one-type-lacks")]),
    ("a start filter that is not a list", RULES,
     '        _need(isinstance(rule.get("start_where", []), list), rule, "start_where must be a list")\n', "",
     [ET(E_LOADER, "start-where-not-a-list")]),
    ("a rule touches the first type of a hop only", RULES, '            ents.update(types(h["to"]))',
     '            ents.add(types(h["to"])[0])', [ET(E_LOADER, c) for c in sorted(
         ("an-unknown-type-in-a-list", "an-empty-list", "a-type-twice", "an-attr-one-type-lacks",
          "a-start-attr-one-type-lacks", "start-where-not-a-list"))]),
    ("a rule touches the first type of its start only", RULES, '        ents.update(types(rule["start"]))',
     '        ents.add(types(rule["start"])[0])', [ET(E_LOADER, "an-empty-list")]),
    ("a twin loses its rule's start filter", RULES,
     '        **({"start_where": rule["start_where"]} if "start_where" in rule else {}),\n', "",
     [ET(E_LOADER, "a-type-twice")]),
    # The model's tables.
    ("a pair of owns not declared", SCHEMA, '              ("service_principal", "entra_application"), ("service_principal", "service_principal"))),',
     '              ("service_principal", "entra_application"))),', [ET(E_PAIRS)]),
    ("an Entra type with no source", SCHEMA, '    "directory_role": ("entra.state",),\n', "",
     [T("test_type_sources_name_the_collector_of_every_entity_and_edge_in_the_models", SOURCES)]),
    ("Entra facts never go stale", SCHEMA, '    "entra.state": 24 * 3600,\n', '    "entra.state": None,\n', [ET(E_STALE)]),
    ("the Entra collector not in the source lines", V2 + "render.py",
     'COLLECTORS = ("aws.state", "k8s.state", "ai.inventory", "github.state", "entra.state")',
     'COLLECTORS = ("aws.state", "k8s.state", "ai.inventory", "github.state")', [ET(E_SOURCE)]),
    ("the source line leaves out service principals a member list may leave out", ENC,
     "    return list(NEVER_READ) + (list(NEVER_READ_V1) if data[\"format\"] == FORMAT_V1 else [])",
     "    return list(NEVER_READ)", [ET(E_SOURCE)]),
    ("the privileged role of a principal not named in its finding", SCHEMA,
     '    ("service_principal", "privileged_roles"): "holds the privileged role ",\n', "", [ET(E_FIXTURE)]),
    ("the privileged role of a user not named in its finding", SCHEMA,
     '    ("entra_user", "privileged_roles"): "holds the privileged role ",\n', "", [ET(E_FIXTURE)]),
    ("a long-lived secret not named in its finding", SCHEMA, '    ("entra_application", "long_lived_secrets"): "it has a ",\n',
     "", [ET(E_FIXTURE)]),
    # The collector's checks.
    ("a file of another format read", ENC,
     '    need(isinstance(data, dict) and data.get("format") in FORMATS, "entra", f"format must be',
     '    need(isinstance(data, dict), "entra", f"format must be',
     [ET(E_MALFORMED, c) for c in ("not-the-format", "a-later-format", "both-formats-in-a-list")]),
    ("an organization without an id read", ENC,
     '    need(isinstance(org, dict) and _guid(org.get("id")), "entra", "the organization needs an id of GUID form")',
     '    need(isinstance(org, dict), "entra", "the organization needs an id of GUID form")',
     [ET(E_MALFORMED, "organization-without-an-id")]),
    ("a list not collected read", ENC, '    need(not missing, "entra", f"{\', \'.join(missing)} not collected")',
     '    need(True, "entra", f"{\', \'.join(missing)} not collected")', [ET(E_MALFORMED, "a-list-not-collected")]),
    ("a list that is not a list read", ENC, '        need(isinstance(data[key], list), "entra", f"{key} must be a list")',
     '        need(True, "entra", f"{key} must be a list")', [ET(E_MALFORMED, "a-list-not-a-list")]),
    ("an id that is not a GUID read", ENC,
     '        need(isinstance(obj, dict) and _guid(obj.get("id")), "entra", f"{what}: an entry lacks an id of GUID form")',
     '        need(isinstance(obj, dict) and isinstance(obj.get("id"), str), "entra", f"{what}: an entry lacks an id of'
     ' GUID form")', [ET(E_MALFORMED, "an-id-not-a-guid")]),
    ("one id listed twice read", ENC,
     "        need(obj[\"id\"].lower() not in seen, \"entra\", f\"{what}: the id {obj['id']} is listed twice\")",
     "        need(True, \"entra\", f\"{what}: the id {obj['id']} is listed twice\")",
     [ET(E_MALFORMED, "one-id-twice"), ET(E_MALFORMED, "one-id-in-two-lists")]),
    ("an entry without its member list read", ENC,
     "            need(isinstance(e, dict) and inner in e and list_key in e, \"entra\",",
     "            need(isinstance(e, dict) and inner in e, \"entra\",", [ET(E_MALFORMED, "a-group-without-its-members")]),
    ("members and owners not checked", ENC, "            if not _error(e[list_key]):\n                _refs(",
     "            if False:\n                _refs(", [ET(E_MALFORMED, "a-member-without-a-guid"),
                                                   ET(E_MALFORMED, "owners-not-a-list")]),
    ("two applications with one appId read", ENC,
     '    need(len(app_ids) == len(set(app_ids)), "entra", "applications: two applications have one appId")',
     '    need(True, "entra", "applications: two applications have one appId")',
     [ET(E_MALFORMED, "two-applications-with-one-app-id")]),
    ("a role definition listed twice read", ENC,
     "        need(d[\"id\"].lower() not in roles, \"entra\", f\"role_definitions: the id {d['id']} is listed twice\")",
     "        need(True, \"entra\", f\"role_definitions: the id {d['id']} is listed twice\")",
     [ET(E_MALFORMED, "a-role-definition-twice")]),
    ("an assignment without a principal read", ENC, '        need(isinstance(a, dict) and _guid(a.get("principalId")) and ',
     "        need(isinstance(a, dict) and ", [ET(E_MALFORMED, "an-assignment-without-a-principal")]),
    ("an assignment with an empty scope read", ENC,
     '             and isinstance(a.get("directoryScopeId"), str) and a["directoryScopeId"], "entra",',
     '             and isinstance(a.get("directoryScopeId"), str), "entra",',
     [ET(E_MALFORMED, "an-assignment-with-an-empty-scope")]),
    ("security defaults of another form read", ENC,
     '    need(_error(data["security_defaults"]) or isinstance(data["security_defaults"], dict), "entra",',
     '    need(True, "entra",', [ET(E_MALFORMED, "security-defaults-a-list")]),
    ("Conditional Access of another form read", ENC,
     '    need(_error(data["conditional_access"]) or isinstance(data["conditional_access"], list), "entra",',
     '    need(True, "entra",', [ET(E_MALFORMED, "conditional-access-an-object")]),
    ("an object that holds an Error beside another key taken as an answer that could not be read", ENC,
     '    return isinstance(part, dict) and set(part) == {"Error"} and isinstance(part["Error"], dict) \\\n',
     '    return isinstance(part, dict) and "Error" in part and isinstance(part["Error"], dict) \\\n',
     [ET(E_MALFORMED, "conditional-access-an-error-with-another-key"),
      ET(E_MALFORMED, "members-an-error-with-another-key"),
      ET(E_MALFORMED, "application-owners-an-error-with-another-key"),
      ET(E_MALFORMED, "service-principal-owners-an-error-with-another-key")]),
    ("security defaults that hold an Error beside another key read", ENC,
     '    need(_error(data["security_defaults"]) or "Error" not in data["security_defaults"], "entra",',
     '    need(True, "entra",', [ET(E_MALFORMED, "security-defaults-an-error-with-another-key"),
                                ET(E_MALFORMED, "security-defaults-an-error-not-an-object")]),
    # Hostile text in notes: each name is quoted and cut.
    ("a member's type not quoted in its note", ENC, '({_shown(mtype, 60)}) {why}', "({mtype}) {why}", [ET(E_HOSTILE)]),
    ("an entity's name not quoted in a note", ENC, 'names[eid] = f"{_shown(_name(obj))} ({oid})"',
     'names[eid] = f"{_name(obj)} ({oid})"', [ET(E_HOSTILE)]),
    ("a scope not quoted in its note", ENC, "assigned at the scope {_shown(scope)}", "assigned at the scope {scope}",
     [ET(E_HOSTILE)]),
    # The command line and the manifest.
    ("an Entra manifest without a tenant read", V2 + "collectors/manifest.py",
     '    if named(m, kind) is None and not (kind == "aws" and m.get(key) is None):\n',
     '    if kind != "entra" and named(m, kind) is None and not (kind == "aws" and m.get(key) is None):\n',
     [ET(E_MANIFEST)] + [f"tests/test_v2_estate_file.py::{EF_FORM}[entra-{w}]" for w in EF_NAMES]),
    ("an Entra manifest whose map is not read", V2 + "collectors/manifest.py",
     "        if not (isinstance(ne, dict) and all(isinstance(v, str) for v in ne.values())):\n"
     '            raise CollectorError(f"{what}: manifest not_evaluated is not a map of item to code")',
     "        if False:\n"
     '            raise CollectorError(f"{what}: manifest not_evaluated is not a map of item to code")', [ET(E_MANIFEST)]),
    ("an Entra manifest's item printed raw", CLI, 'print(f"{term(item)} not read ({term(code)}); shown as not evaluated")',
     'print(f"{item} not read ({code}); shown as not evaluated")', [ET(E_MANIFEST)]),
    ("an Entra manifest's lines not printed", CLI,
     '                print(f"{term(item)} not read ({term(code)}); shown as not evaluated")\n', "", [ET(E_ROUNDTRIP)]),
    ("an Entra file and directory taken together", CLI,
     '    if a.entra_export and a.entra:\n', "    if False:\n", [ET(E_MANIFEST)]),
    ("the export's not-evaluated lines not printed", "src/codeguardian/export/__main__.py",
     '                print(f"{term(item)} not read: {term(code)}; it will show as not evaluated", file=sys.stderr)\n',
     "                pass\n", [ET(E_ROUNDTRIP)]),
    # The export.
    ("an az call with another method allowed", EXPORT, 'argv[2:5] == ["--method", "get", "--url"]',
     'argv[2] == "--method" and argv[4] == "--url"', [ET(E_RUN)]),
    ("an az call with more arguments allowed", EXPORT, 'argv[6:] == ["--output", "json"]', 'argv[6:7] == ["--output"]',
     [ET(E_RUN)]),
    ("a URL matched by its start only", EXPORT, "and any(p.fullmatch(argv[5]) for p in AZ_READS))",
     "and any(p.match(argv[5]) for p in AZ_READS))", [ET(E_RUN)]),
    ("a skiptoken of any text allowed", EXPORT, "\\$skiptoken=[A-Za-z0-9%._~-]{{1,4096}}", "\\$skiptoken=.{{1,4096}}",
     [ET(E_RUN)]),
    ("a next link followed as given", EXPORT, "    call = urlsplit(GRAPH + path)\n    nxt = ",
     "    return link\n    call = urlsplit(GRAPH + path)\n    nxt = ", [ET(E_NEXT, c) for c in E_NEXT_CASES] + [ET(E_FOLLOWS)]),
    ("a next link to another scheme followed", EXPORT, "    if (nxt.scheme, nxt.netloc, nxt.path, nxt.fragment) != (call.scheme,",
     "    if (call.scheme, nxt.netloc, nxt.path, nxt.fragment) != (call.scheme,", [ET(E_NEXT, "plain-http")]),
    ("a next link to another host followed", EXPORT, "    if (nxt.scheme, nxt.netloc, nxt.path, nxt.fragment) != (call.scheme,",
     "    if (nxt.scheme, call.netloc, nxt.path, nxt.fragment) != (call.scheme,",
     [ET(E_NEXT, "other-host"), ET(E_NEXT, "a-port"), ET(E_CAST_NEXT, "other-host")]),
    ("a next link to another path followed", EXPORT, "    if (nxt.scheme, nxt.netloc, nxt.path, nxt.fragment) != (call.scheme,",
     "    if (nxt.scheme, nxt.netloc, call.path, nxt.fragment) != (call.scheme,",
     [ET(E_NEXT, c) for c in ("other-version", "other-path", "dot-dot")]
     + [ET(E_CAST_NEXT, c) for c in ("another-cast", "the-member-list")]),
    ("a next link with a fragment followed", EXPORT, "    if (nxt.scheme, nxt.netloc, nxt.path, nxt.fragment) != (call.scheme,",
     '    if (nxt.scheme, nxt.netloc, nxt.path, "") != (call.scheme,', [ET(E_NEXT, "a-fragment")]),
    ("a next link with two tokens followed", EXPORT, "    if len(added) != 1 or", "    if len(added) > 1 and False or",
     [ET(E_NEXT, "two-tokens"), ET(E_NEXT, "no-token")]),
    ("a next link that changes the query followed", EXPORT,
     " or [kv for kv in params if kv not in added] != parse_qsl(call.query, keep_blank_values=True)", "",
     [ET(E_NEXT, "another-parameter")]),
    ("a next link with an empty token followed", EXPORT, "            or not added[0][1] or (", "            or (",
     [ET(E_NEXT, "empty-token")]),
    ("a skip that is not a number followed", EXPORT,
     ' or (added[0][0] == "$skip" and not re.fullmatch(r"[0-9]{1,9}", added[0][1])):', ":",
     [ET(E_NEXT, "skip-not-a-number")]),
    ("a refused next link recorded as bad output", EXPORT, '        return _error("NextLinkRefused", str(exc)[:300])',
     '        return _error("BadOutput", str(exc)[:300])', [ET(E_NEXT, "other-host")]),
    ("a list longer than the page limit cut short", EXPORT,
     '    raise ExportError(f"{what}: more than {ENTRA_MAX_PAGES} pages")', "    return items", [ET(E_FOLLOWS)]),
    ("an answer without a value list read as empty", EXPORT,
     '            raise ExportError(f"{what}: the answer has no value list")', "            return items",
     [ET(E_TOP, f"no-value-{c}") for c in E_TOP_CALLS if c != "organization"]
     + [ET(E_ONE, f"wrong-shape-{c}") for c in ("members", "application-owners", "service-principal-owners",
                                                 "conditional-access")]),
    ("a failed list read as empty", EXPORT,
     '    return run_json(["az", "rest", "--method", "get", "--url", url, "--output", "json"], what, AZ_TIMEOUT)',
     '    try:\n        return run_json(["az", "rest", "--method", "get", "--url", url, "--output", "json"], what,'
     ' AZ_TIMEOUT)\n    except ExportError:\n        return {"value": [], "isEnabled": False}',
     [ET(E_TOP, f"{a}-{c}") for a in ("error", "not-json") for c in E_TOP_CALLS if c != "organization"]
     + [ET(E_ONE, f"{a}-{c}") for a in ("403", "404", "timeout", "not-json") for c in E_ITEMS]),
    ("an organization answer that could not be read replaced by a tenant", EXPORT,
     '    orgs = _objects("organization", ("id", "displayName"))\n',
     '    try:\n        orgs = _objects("organization", ("id", "displayName"))\n    except ExportError:\n'
     '        orgs = [{"id": "00000000-0000-0000-0000-0000000000a1"}]\n',
     [ET(E_TOP, f"{a}-organization") for a in ("error", "not-json", "no-value", "not-an-object")]),
    ("an organization answer with no tenant read", EXPORT, "    if len(orgs) != 1:\n", "    if len(orgs) > 1:\n",
     [ET(E_TWO_ORGS)]),
    ("two tenants read as one", EXPORT, "    if len(orgs) != 1:\n", "    if not orgs:\n", [ET(E_TWO_ORGS)]),
    ("an older Entra snapshot applied", PL, "        elif last is not None and at < last:", "        elif False:",
     [ET(E_REPEAT)]),
    ("an Entra object the list leaves out kept", ENC, "    gone_e, gone_x = store.sweep(SOURCE, seen_e, seen_x, at)\n",
     "    gone_e, gone_x = [], []\n", [ET(E_GONE)]),
    ("an id that is not a GUID passed on", EXPORT,
     '        if not (isinstance(i, dict) and isinstance(i.get("id"), str) and GUID.fullmatch(i["id"])):',
     '        if not (isinstance(i, dict) and isinstance(i.get("id"), str)):',
     [ET(E_IDS, c) for c in ("users", "groups", "applications", "service_principals", "role_definitions")]),
    ("a list entry that is not an object read", EXPORT,
     '        if not (isinstance(i, dict) and isinstance(i.get("id"), str) and GUID.fullmatch(i["id"])):',
     '        if not (isinstance(i.get("id"), str) and GUID.fullmatch(i["id"])):',
     [ET(E_TOP, f"not-an-object-{c}") for c in E_TOP_CALLS if c != "role_assignments"]),
    ("an assignment that is not an object read", EXPORT,
     '    if not all(isinstance(a, dict) for a in assignments):\n        raise ExportError("role_assignments: an entry'
     ' is not an object")\n', "", [ET(E_TOP, "not-an-object-role_assignments")]),
    ("a member or owner without a GUID passed on", EXPORT,
     '    if not all(isinstance(i, dict) and isinstance(i.get("id"), str) and GUID.fullmatch(i["id"]) for i in items):',
     '    if not all(isinstance(i, dict) for i in items):', [ET(E_FORMS)]),
    ("an answer kept whole", EXPORT, "    return {k: obj[k] for k in keys if k in obj}", "    return dict(obj)",
     [ET(E_ROUNDTRIP)]),
    ("a credential kept whole", EXPORT, "    return [_keep(c, CREDENTIAL_KEYS) for c in creds]", "    return creds",
     [ET(E_ROUNDTRIP)]),
    ("credentials of another form kept", EXPORT,
     "    if not (isinstance(creds, list) and all(isinstance(c, dict) for c in creds)):\n        return None",
     "    if False:\n        return None", [ET(E_FORMS)]),
    ("a policy kept whole", EXPORT, "    return [_keep(p, POLICY_KEYS) if isinstance(p, dict) else p for p in items]",
     "    return items", [ET(E_ROUNDTRIP)]),
    ("security defaults of another form read", EXPORT,
     '    if not isinstance(data, dict):\n        raise ExportError("security defaults: the answer is not an object")\n',
     "", [ET(E_ONE, "wrong-shape-security-defaults")]),
    ("Graph's error code not read", EXPORT, "        m = GRAPH_ERROR.search(exc.stderr)", "        m = None",
     [ET(E_ROUNDTRIP)] + [ET(E_ONE, f"{a}-{c}") for a in ("403", "404") for c in E_ITEMS]),
    ("output that is not JSON stops the export", EXPORT, '        return _error("BadOutput", str(exc)[:300])\n\n\ndef _refs',
     "        raise\n\n\ndef _refs", [ET(E_ONE, f"not-json-{c}") for c in E_ITEMS]),
    ("an unread member or owner list not in the manifest", EXPORT,
     '            if isinstance(answer, dict):\n                not_evaluated[what]',
     "            if False:\n                not_evaluated[what]",
     [ET(E_ROUNDTRIP)] + [ET(E_ONE, f"403-{c}") for c in ("members", "application-owners", "service-principal-owners")]),
    ("unread security defaults or policies not in the manifest", EXPORT,
     '        if isinstance(data[key], dict) and set(data[key]) == {"Error"}:\n', "        if False:\n",
     [ET(E_ONE, f"{a}-{c}") for a in ("timeout", "wrong-shape") for c in ("security-defaults", "conditional-access")]),
]

# The review of slice 5 (2026-12-05): a grant read whole, the applications a policy leaves out,
# IDs compared without case, appIds not read, client secrets not read, and error codes in notes.

MUTANTS += [
    ("terms of use beside mfa under OR counts", ENC,
     '    if operator == "OR" and (set(controls) - {"mfa"} or grant.get("termsOfUse")):',
     '    if operator == "OR" and set(controls) - {"mfa"}:', [ET(E_GRANT, "mfa-or-terms-of-use")]),
    ("a custom control read as nothing", ENC,
     '              + (["a custom control"] if grant.get("customAuthenticationFactors") else []))',
     "              + [])", [ET(E_GRANT, "mfa-or-a-custom-control"), ET(E_GRANT, "a-custom-control-alone")]),
    ("mfa under AND not decisive beside a control not read", ENC,
     '    if "mfa" in controls and (operator == "AND" or not unread):', '    if "mfa" in controls and not unread:',
     [ET(E_GRANT, "mfa-and-a-custom-control")]),
    ("mfa or a control not read reads as required", ENC,
     '    if "mfa" in controls and (operator == "AND" or not unread):', '    if "mfa" in controls:',
     [ET(E_GRANT, "mfa-or-a-custom-control"), ET(E_GRANT, "mfa-or-an-authentication-strength")]),
    ("mfa alone under OR not counted", ENC,
     '    if "mfa" in controls and (operator == "AND" or not unread):', '    if "mfa" in controls and operator == "AND":',
     [ET(E_GRANT, "as-recorded-enabled"), ET(E_MFA, "policy-enabled")]),
    ("terms of use or custom controls of a form not read taken as given", ENC,
     "\n            and all(grant.get(k) is None or _strings(grant[k]) for k in OTHER_GRANTS)):", "):",
     [ET(E_GRANT, "terms-of-use-not-a-list"), ET(E_GRANT, "custom-controls-not-a-list")]),
    ("excluded applications not noted", ENC, '    if apps.get("excludeApplications"):\n', "    if False:\n",
     [ET(E_EXCLUDE, "excludes-applications")]),
    ("an exclusion filter not noted", ENC, '    if isinstance(app_filter, dict) and app_filter.get("mode") == "exclude":',
     "    if False:", [ET(E_EXCLUDE, "excludes-by-a-filter")]),
    ("an inclusion filter noted as an exclusion", ENC,
     '    if isinstance(app_filter, dict) and app_filter.get("mode") == "exclude":', "    if isinstance(app_filter, dict):",
     [ET(E_EXCLUDE, "includes-by-a-filter")]),
    ("exclusion lists of a form not read taken as given", ENC,
     "    if not (all(v is None or _strings(v) for v in lists) and", "    if not (True and",
     [ET(E_EXCLUDE, "excluded-applications-not-a-list"), ET(E_EXCLUDE, "excluded-users-not-a-list")]),
    ("a filter of a form not read taken as given", ENC,
     'isinstance(app_filter, dict) and app_filter.get("mode") in ("include", "exclude")))):',
     "isinstance(app_filter, dict)))):", [ET(E_EXCLUDE, "a-filter-of-a-form-not-read")]),
    ("excluded groups and roles not noted", ENC,
     '    excluded = [f"{len(users[k])} {k[7:].lower()}" for k in EXCLUSIONS if users.get(k)]',
     '    excluded = [f"{len(users[k])} {k[7:].lower()}" for k in EXCLUSIONS[:1] if users.get(k)]',
     [ET(E_EXCLUDE, "excludes-groups-and-roles")]),
    ("an empty condition object counts as narrowing", ENC, "                       and v not in (None, [], {}))",
     "                       and v not in (None, []))", [ET(E_EXCLUDE, "an-empty-condition-object")]),
    ("an empty list of client app types counts as narrowing", ENC, 'WIDE_CLIENT_APPS = (None, [], ["all"])',
     'WIDE_CLIENT_APPS = (None, ["all"])', [ET(E_EXCLUDE, "empty-client-app-types")]),
    ("a template ID in capitals not privileged", ENC,
     '    return PRIVILEGED.get(key.lower()) or PRIVILEGED.get(d["id"].lower())',
     '    return PRIVILEGED.get(key) or PRIVILEGED.get(d["id"])', [ET(E_CAPS)]),
    ("a principal ID in capitals not matched", ENC,
     '        pid, did, scope = a["principalId"].lower(), a["roleDefinitionId"].lower(), a["directoryScopeId"]',
     '        pid, did, scope = a["principalId"], a["roleDefinitionId"].lower(), a["directoryScopeId"]', [ET(E_CAPS)]),
    ("a role definition ID in capitals not matched", ENC,
     '        pid, did, scope = a["principalId"].lower(), a["roleDefinitionId"].lower(), a["directoryScopeId"]',
     '        pid, did, scope = a["principalId"].lower(), a["roleDefinitionId"], a["directoryScopeId"]', [ET(E_CAPS)]),
    ("one id in two letter cases read", ENC, '        need(obj["id"].lower() not in seen, "entra",',
     '        need(obj["id"] not in seen, "entra",', [ET(E_TWO_CASES, "an-id-in-two-cases")]),
    ("one appId in two letter cases read", ENC, '    app_ids = [e["application"].get("appId").lower() for e in',
     '    app_ids = [e["application"].get("appId") for e in', [ET(E_TWO_CASES, "an-app-id-in-two-cases")]),
    ("an appId compared in its letter case", ENC, '            return obj["appId"].lower()',
     '            return obj["appId"]', [ET(E_APP_ID_CAPS)]),
    ("an appId that is not a GUID read as given", ENC, '        if _guid(obj.get("appId")):\n',
     '        if isinstance(obj.get("appId"), str):\n', [ET(E_APP_ID_UNREAD, "application")]),
    ("an application whose appId is not read holds the roles of a service principal whose appId is not read", ENC,
     'for sid, _ in sps if app and attrs[sid]["app_id"] == app', 'for sid, _ in sps if attrs[sid]["app_id"] == app',
     [ET(E_APP_ID_UNREAD, "both")]),
    ("two objects whose appId is not read joined by represents", ENC,
     '            if app and attrs[aid]["app_id"] == app:', '            if attrs[aid]["app_id"] == app:',
     [ET(E_APP_ID_UNREAD, "both")]),
    ("client secrets not read give an empty list", ENC,
     '        notes.append("client secrets: not in the answer, or of a form the collector does not read")\n'
     "        return None",
     '        notes.append("client secrets: not in the answer, or of a form the collector does not read")\n'
     "        return []", [ET(E_SECRETS, "secrets-not-read"), f"{UNK}::{UNK_EVERY}[entra_application.long_lived_secrets]"]),
    ("a secret whose end could not be read gives an empty list", ENC,
     "    secrets = sorted(out) if out or not unread else None", "    secrets = sorted(out)",
     [ET(E_SECRETS, "an-end-not-read"), ET(E_SECRETS, "an-end-not-read-beside-a-short-one")]),
    ("a long-lived secret beside one not read not named", ENC,
     "    secrets = sorted(out) if out or not unread else None", "    secrets = None if unread else sorted(out)",
     [ET(E_SECRETS, "an-end-not-read-beside-a-long-lived-one")]),
    ("secrets that were all read and none long-lived read as not known", ENC,
     "    secrets = sorted(out) if out or not unread else None", "    secrets = sorted(out) if out else None",
     [ET(E_SECRETS, "as-recorded")]),
    ("an error code of another form put in a note as it is", ENC,
     "    return code if CODE.fullmatch(code) else _shown(code, 80)", "    return code",
     [ET(E_CODE, "hostile"), ET(E_CODE, "long")]),
    ("an error code of the export's form quoted", ENC,
     "    return code if CODE.fullmatch(code) else _shown(code, 80)", "    return _shown(code, 80)",
     [ET(E_MFA_UNREAD, "security-defaults-not-read"), ET(E_MFA_UNREAD, "conditional-access-not-read")]),
    ("the code of security defaults not read put in a note as it is", ENC,
     'not read ({_code(sd)})")', "not read ({sd['Error']['Code']})\")", [ET(E_CODE, "long")]),
    ("the code of Conditional Access not read put in a note as it is", ENC,
     'not read ({_code(ca)})")', "not read ({ca['Error']['Code']})\")", [ET(E_CODE, "long")]),
    ("the code of a member list not read put in a note as it is", ENC,
     "not read ({_code(e['members'])})", "not read ({e['members']['Error']['Code']})", [ET(E_CODE, "long")]),
    ("Graph's error code of any text kept", EXPORT, "GRAPH_ERROR = re.compile(r'\"code\"\\s*:\\s*\"([A-Za-z0-9_.]{1,80})\"')",
     "GRAPH_ERROR = re.compile(r'\"code\"\\s*:\\s*\"([^\"]*)\"')", [ET(E_ERROR_TEXT)]),
    ("an error message of an item kept whole", EXPORT,
     '        return _error(m.group(1) if m else (exc.error_code or "Failed"), exc.stderr.strip()[:300])',
     '        return _error(m.group(1) if m else (exc.error_code or "Failed"), exc.stderr.strip())', [ET(E_ERROR_TEXT)]),
    ("the code of an owner list not read put in a note as it is", ENC,
     "not read ({_code(e['owners'])})", "not read ({e['owners']['Error']['Code']})", [ET(E_CODE, "long")]),
]
# Slice 7: a Falco feed read from a cluster.
FA = "tests/test_v2_falco.py"
EVENTS = V2 + "collectors/events.py"
DETECT = V2 + "detect.py"
EXPORT_MAIN = "src/codeguardian/export/__main__.py"
DETECTIONS = V2 + "rules/detections.toml"
FA_RUNS = "test_falco_export_runs_one_logs_call_of_the_listed_form"
FA_OPTION = "test_falco_export_refuses_an_option_value_that_does_not_fit"
FA_RUN = "test_run_refuses_a_logs_call_that_is_not_the_listed_form"
FA_SHIPPED = "test_falco_export_writes_the_shipped_fixture_from_the_recorded_logs"
FA_LINES = "test_lines_that_are_not_alerts_are_counted_and_not_passed_on"
FA_FAILED = "test_failed_logs_call_stops_the_export_and_leaves_an_earlier_one_whole"
FA_EMPTY = "test_export_with_no_log_line_says_it_shows_nothing"
FA_SECOND = "test_a_second_export_adds_only_new_alerts_and_lists_both_runs"
FA_EARLIER = "test_an_earlier_export_that_is_not_whole_or_of_another_cluster_is_refused"
FA_FOLLOW = "test_watch_follow_reads_alerts_as_the_export_appends_them"
FA_NO_POD = "test_alert_that_names_no_pod_opens_det_rt_003_and_holds_the_pod_rules"
FA_POD = "test_the_same_alert_with_its_pod_joins_the_pod_and_fires_its_rule_not_det_rt_003"
FA_PRIORITY = "test_det_rt_003_opens_for_warning_or_higher_and_a_priority_not_read"
FA_ANY = "test_a_wildcard_detection_sees_every_action_of_its_source_only"
FA_NOTES = "test_notes_of_a_detection_keep_each_records_note"
FA_HOSTILE = "test_hostile_output_or_cmdline_cannot_forge_an_alert_or_a_line"
FA_CHAIN = "test_recorded_feed_joins_the_chain_pod_and_its_incident"
FA_LINK = "test_the_alert_file_is_added_to_in_place_never_through_a_link"
FA_RANGE = "test_the_time_range_ends_after_the_logs_were_read"
FA_NAMESPACES = ("namespace-option", "namespace-capitals", "namespace-with-an-option")
FA_SELECTORS = ("selector-not-equal", "selector-option", "selector-with-an-option", "selector-of-eleven")
FA_NOT_SET = ("pod-null", "namespace-null", "pod-missing", "fields-missing", "fields-a-list")
FA_HIGH = ("emergency", "alert", "critical", "error", "warning")
FA_LOW = ("notice", "informational", "info", "debug")
FA_UNKNOWN = ("unknown-name", "a-number", "empty")
FA_LOGS_LINE = ('    return (len(argv) == 11 and list(argv[:3]) == ["kubectl", "logs", "--namespace"]\n'
                '            and NAMESPACE.fullmatch(argv[3]) is not None and argv[4] == "--selector"\n'
                '            and SELECTOR.fullmatch(argv[5]) is not None and argv[6] == "--since-time"\n'
                '            and SINCE.fullmatch(argv[7]) is not None and tuple(argv[8:]) == LOGS_FLAGS)\n')
FA_POD_LINE = ('    elif isinstance(ns, str) and isinstance(pod, str) and K8S_NAMESPACE.fullmatch(ns) and'
               ' K8S_POD.fullmatch(pod):\n')
FA_LOOKUP = ('        for rule in [*self.detections.get((ev["source"], ev["action"]), []),\n'
             '                     *self.detections.get((ev["source"], R.ANY_ACTION), [])]:\n')
FA_PRIORITIES = ('FALCO_PRIORITIES = {"emergency": True, "alert": True, "critical": True, "error": True, "warning": True,\n'
                 '                    "notice": False, "informational": False, "info": False, "debug": False}\n')


def FT(name, case=None):
    return f"{FA}::{name}" + (f"[{case}]" if case else "")


def _priorities(level, value):
    return FA_PRIORITIES.replace(f'"{level}": {not value}', f'"{level}": {value}')


MUTANTS += [
    # The one kubectl logs call, whole.
    ("kubectl logs with any arguments on the read-only list", EXPORT, "        return _logs_allowed(argv)\n",
     "        return True\n", [FT(FA_RUN, c) for c in ("follow", "no-tail", "one-pod", "cut-short")]),
    ("kubectl logs not on the read-only list at all", EXPORT,
     '    if tuple(argv[:2]) == ("kubectl", "logs"):\n        return _logs_allowed(argv)\n', "", [FT(FA_RUNS)]),
    ("a logs call cut short read past its end", EXPORT, "    return (len(argv) == 11 and list(argv[:3])",
     "    return (list(argv[:3])", [FT(FA_RUN, "cut-short")]),
    ("any first option in the place of --namespace", EXPORT,
     'list(argv[:3]) == ["kubectl", "logs", "--namespace"]', 'list(argv[:2]) == ["kubectl", "logs"]',
     [FT(FA_RUN, "context-for-namespace")]),
    ("a namespace of any form in the logs call", EXPORT, "            and NAMESPACE.fullmatch(argv[3]) is not None and",
     "            and", [FT(FA_RUN, "namespace-list")]),
    ("any option in the place of --selector", EXPORT, ' and argv[4] == "--selector"\n', "\n",
     [FT(FA_RUN, "context-for-selector")]),
    ("a selector of any form in the logs call", EXPORT, "            and SELECTOR.fullmatch(argv[5]) is not None and",
     "            and", [FT(FA_RUN, "selector-with-an-option")]),
    ("any option in the place of --since-time", EXPORT, ' and argv[6] == "--since-time"\n', "\n",
     [FT(FA_RUN, "since-for-since-time")]),
    ("a start time of any form in the logs call", EXPORT, "            and SINCE.fullmatch(argv[7]) is not None and",
     "            and", [FT(FA_RUN, "time-not-as-written")]),
    ("any last three flags in the logs call", EXPORT, " and tuple(argv[8:]) == LOGS_FLAGS)\n", " and len(argv[8:]) == 3)\n",
     [FT(FA_RUN, "all-containers"), FT(FA_RUN, "tail-10")]),
    ("a namespace may hold capitals", EXPORT, '_NAMESPACE = r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?"',
     '_NAMESPACE = r"[A-Za-z0-9](?:[-A-Za-z0-9]{0,61}[A-Za-z0-9])?"', [FT(FA_OPTION, "namespace-capitals")]),
    ("a selector of eleven requirements", EXPORT, "(?:,{_REQUIREMENT}){{0,9}}", "(?:,{_REQUIREMENT}){{0,10}}",
     [FT(FA_OPTION, "selector-of-eleven")]),
    # The export's own checks, before any call.
    ("the export does not check the namespace", EXPORT,
     '    if not NAMESPACE.fullmatch(namespace):\n        raise ExportError("the namespace is not a Kubernetes'
     ' namespace name (a DNS label)")\n', "", [FT(FA_OPTION, c) for c in FA_NAMESPACES]),
    ("the export does not check the selector", EXPORT,
     '    if not SELECTOR.fullmatch(selector):\n        raise ExportError("the selector is not one to ten key=value'
     ' label requirements")\n', "", [FT(FA_OPTION, c) for c in FA_SELECTORS]),
    ("--since passed on as typed", EXPORT, "        start = ts(since)\n", "        start = since\n",
     [FT(FA_OPTION, "since-text"), FT(FA_OPTION, "since-without-a-zone")]),
    ("--since after the export time taken", EXPORT,
     '    if start > first:\n        raise ExportError(f"--since {start} is after the export time {first}")\n', "",
     [FT(FA_OPTION, "since-after-now")]),
    ("a cluster name with a newline taken", EXPORT, "    if not 0 < len(cluster) <= 253 or not cluster.isprintable():",
     "    if not 0 < len(cluster) <= 253:", [FT(FA_OPTION, "cluster-with-a-newline")]),
    ("an empty cluster name taken", EXPORT, "    if not 0 < len(cluster) <= 253 or", "    if not len(cluster) <= 253 or",
     [FT(FA_OPTION, "cluster-empty")]),
    ("the time range ends before the logs were read", EXPORT,
     "    until = clock.now()  # after the call, so the range holds every line it can have read\n",
     "    until = first\n", [FT(FA_RANGE)]),
    # Lines that are not alerts.
    ("a carriage return ends a log line", EXPORT, '    lines = stdout.split(b"\\n")\n',
     "    lines = stdout.splitlines()\n", [FT(FA_HOSTILE)]),
    ("U+2028 and U+0085 end a log line", EXPORT, '    lines = stdout.split(b"\\n")\n',
     '    lines = [x.encode() for x in stdout.decode("utf-8", "replace").splitlines()]\n', [FT(FA_HOSTILE)]),
    ("the empty piece after the last newline counted as a line", EXPORT,
     '    if lines[-1] == b"":\n        lines.pop()\n', "", [FT(FA_SHIPPED), FT(FA_EMPTY)]),
    ("JSON nested too deep stops the export", EXPORT, "    except (ValueError, RecursionError):\n        return None\n",
     "    except ValueError:\n        return None\n", [FT(FA_LINES)]),
    ("a JSON value that is not an object read as an alert", EXPORT, "    if not isinstance(obj, dict) or not all(",
     "    if not all(", [FT(FA_LINES)]),
    ("rule, output and priority need not be text", EXPORT,
     " or not all(isinstance(obj.get(k), str) for k in TEXT_KEYS) or not obj[", " or not obj[", [FT(FA_LINES)]),
    ("output need not be text", EXPORT, 'TEXT_KEYS = ("rule", "output", "priority")', 'TEXT_KEYS = ("rule", "priority")',
     [FT(FA_LINES)]),
    ("priority need not be text", EXPORT, 'TEXT_KEYS = ("rule", "output", "priority")', 'TEXT_KEYS = ("rule", "output")',
     [FT(FA_LINES)]),
    ("an empty rule name read as an alert", EXPORT, ' for k in TEXT_KEYS) or not obj["rule"]:', " for k in TEXT_KEYS):",
     [FT(FA_LINES)]),
    ("a time that cannot be read passed on", EXPORT,
     '    try:\n        ts(obj.get("time"))\n    except ValueError:\n        return None\n', "", [FT(FA_LINES)]),
    ("an object the parser takes as another source passed on", EXPORT,
     '    return obj if detect(obj) == "k8s.runtime" else None\n', "    return obj\n", [FT(FA_LINES)]),
    ("lines that are not alerts not counted", EXPORT, "            not_alerts += 1\n", "", [FT(FA_LINES), FT(FA_SHIPPED)]),
    ("the alert written as it came, not sorted", EXPORT, 'json.dumps(alert, sort_keys=True, separators=(",", ":"))',
     'json.dumps(alert, separators=(",", ":"))', [FT(FA_SHIPPED)]),
    ("an alert written with characters outside ASCII", EXPORT, 'json.dumps(alert, sort_keys=True, separators=(",", ":"))',
     'json.dumps(alert, sort_keys=True, separators=(",", ":"), ensure_ascii=False)', [FT(FA_HOSTILE)]),
    ("the export prints no count of lines that are not alerts", EXPORT_MAIN,
     "            print(f\"{r['not_alerts']} of {r['log_lines']} log lines were not Falco alerts and were not passed on\")\n",
     "", [FT(FA_LINES)]),
    ("no word when kubectl printed nothing", EXPORT_MAIN, '            if not r["log_lines"]:\n',
     "            if False:\n", [FT(FA_EMPTY)]),
    # A second export adds to the first.
    ("an alert already in the file added again", EXPORT,
     "        if text in seen:\n            repeats += 1\n            continue\n", "", [FT(FA_SECOND)]),
    ("the alerts of the earlier export not looked at", EXPORT,
     '    return m, {line + b"\\n" for line in data.split(b"\\n")}\n', "    return m, set()\n", [FT(FA_SECOND)]),
    ("the earlier runs dropped from the manifest", EXPORT, '    runs = [*(before["runs"] if before else []),\n',
     "    runs = [\n", [FT(FA_SECOND)]),
    ("the file written over, not added to", EXPORT, "os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW",
     "os.O_WRONLY | os.O_TRUNC | os.O_CREAT | os.O_NOFOLLOW", [FT(FA_SECOND), FT(FA_FOLLOW)]),
    ("a short write taken as whole", EXPORT, "        while view:\n            view = view[os.write(fd, view):]\n",
     "        os.write(fd, view)\n", [FT(FA_SHIPPED)]),
    ("the alert file readable by others", EXPORT, "os.O_NOFOLLOW, 0o600)", "os.O_NOFOLLOW, 0o644)", [FT(FA_SHIPPED)]),
    ("the manifest hashes only the new lines", EXPORT,
     '                "files": {FALCO_FILE: sha256(data_path.read_bytes())}}', '                "files": {FALCO_FILE:'
     ' sha256(b"".join(new))}}', [FT(FA_SECOND)]),
    ("the manifest counts only the last run", EXPORT, '                "alerts": sum(r["alerts"] for r in runs),',
     '                "alerts": len(new),', [FT(FA_SECOND)]),
    ("the file created before the call", EXPORT,
     "    before, seen = _falco_before(data_path, manifest_path, cluster)\n",
     '    before, seen = _falco_before(data_path, manifest_path, cluster)\n    _append(data_path, b"")\n', [FT(FA_FAILED)]),
    # An earlier export that is not whole, or of another cluster.
    ("a file that does not match its manifest added to", EXPORT,
     "    if m.get(\"files\") != {FALCO_FILE: sha256(data)}:\n", "    if False:\n", [FT(FA_EARLIER, "file-changed")]),
    ("an earlier export with one of its two files read as none", EXPORT,
     "    if not data_path.exists() and not manifest_path.exists():\n",
     "    if not data_path.exists() or not manifest_path.exists():\n",
     [FT(FA_EARLIER, "manifest-missing"), FT(FA_EARLIER, "file-missing")]),
    ("a file that cannot be read stops the export with a traceback", EXPORT,
     "    except (OSError, ValueError) as exc:\n        raise ExportError(f\"{what} has no readable",
     "    except ValueError as exc:\n        raise ExportError(f\"{what} has no readable",
     [FT(FA_EARLIER, "manifest-missing"), FT(FA_EARLIER, "file-missing")]),
    ("alerts of another cluster added to", EXPORT, '    if m.get("cluster") != cluster:\n', "    if False:\n",
     [FT(FA_EARLIER, "other-cluster")]),
    ("a manifest of another kind added to", EXPORT, ' or m.get("kind") != "falco" \\\n', " \\\n",
     [FT(FA_EARLIER, "not-a-falco-manifest")]),
    ("a manifest of another format added to", EXPORT, ' or m.get("format") != FORMAT or', " or",
     [FT(FA_EARLIER, "other-format")]),
    ("a manifest that is not an object read", EXPORT, "    if not isinstance(m, dict) or m.get(", "    if m.get(",
     [FT(FA_EARLIER, "manifest-a-list")]),
    ("a manifest with no list of runs read", EXPORT, '            or not isinstance(m.get("runs"), list) \\\n', "",
     [FT(FA_EARLIER, "runs-missing")]),
    ("runs whose counts are not numbers read", EXPORT,
     '            or not all(isinstance(r, dict) and isinstance(r.get("alerts"), int) and isinstance(r.get("not_alerts"),'
     ' int)\n                       for r in m["runs"]):\n', "            :\n", [FT(FA_EARLIER, "runs-not-counts")]),
    ("alerts added through a link", EXPORT, "    if data_path.is_symlink():\n", "    if False:\n", [FT(FA_LINK)]),
    ("the append follows a link", EXPORT, "os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW",
     "os.O_WRONLY | os.O_APPEND | os.O_CREAT", [FT(FA_LINK)]),
    # watch --follow.
    ("watch passes on a line before its newline", CLI, '                if part.endswith(newline):\n',
     "                if True:\n", [FT(FA_FOLLOW)]),
    ("a last line with no newline dropped at the end of the input", CLI,
     "                last, part = part, newline[:0]\n                if last:\n                    yield _decoded(last)\n",
     "                part = newline[:0]\n", [FT(FA_FOLLOW)]),
    ("a last line kept when watch ends", CLI, '                last, part = part, newline[:0]\n', "                last = part\n",
     [FT(FA_FOLLOW)]),
    ("no word on an unfinished last line", CLI,
     '        if part:\n            print("note: the last line had no newline yet, so it was not read", file=sys.stderr)\n',
     "", [FT(FA_FOLLOW)]),
    # An alert that names no pod, and DET-RT-003.
    ("a detection that matches every action never run", PL, FA_LOOKUP,
     '        for rule in self.detections.get((ev["source"], ev["action"]), []):\n',
     [FT(FA_NO_POD, "pod-null"), FT(FA_PRIORITY, "warning"), FT(FA_CHAIN)]),
    ("a detection that matches every action matches none", DETECT,
     '(m["actions"] != [R.ANY_ACTION] and ev["action"] not in m["actions"])', 'ev["action"] not in m["actions"]',
     [FT(FA_ANY), FT(FA_NO_POD, "pod-null")]),
    ("* beside other actions taken", RULES,
     '        _need(ANY_ACTION not in m["actions"] or m["actions"] == [ANY_ACTION], rule,',
     "        _need(True, rule,", [FT(FA_ANY)]),
    ("a record's notes not on its detection", DETECT, '"notes": list(ev["attrs"].get("notes") or []),',
     '"notes": [],', [FT(FA_NO_POD, c) for c in ("pod-null", "fields-a-list", "pod-not-a-name")]
     + [FT(FA_PRIORITY, "unknown-name")]),
    ("a later record drops an earlier record's note", PL,
     '                f = {**f, "notes": list(old["notes"]) + [n for n in f["notes"] if n not in old["notes"]]}\n',
     "                f = dict(f)\n", [FT(FA_NOTES)]),
    ("one note twice on a detection", PL, ' + [n for n in f["notes"] if n not in old["notes"]]}', ' + f["notes"]}',
     [FT(FA_NOTES)]),
    ("DET-RT-003 opens for an alert that names its pod", DETECTIONS,
     '  { attr = "pod_named", op = "eq", value = false },\n', "", [FT(FA_POD, "token-read"), FT(FA_CHAIN)]),
    ("DET-RT-003 opens for every priority", DETECTIONS, '  { attr = "warning_or_higher", op = "eq", value = true },\n',
     "", [FT(FA_PRIORITY, c) for c in FA_LOW]),
    ("every alert read as naming no pod", EVENTS, '"pod_named": actor is not None,', '"pod_named": False,',
     [FT(FA_POD, "token-read")]),
    ("a pod name with a hyphen read as not a Kubernetes name", EVENTS,
     'K8S_POD = re.compile(r"(?=.{1,253}$)[a-z0-9]([-a-z0-9]*[a-z0-9])?',
     'K8S_POD = re.compile(r"(?=.{1,253}$)[a-z0-9]([a-z0-9]*[a-z0-9])?', [FT(FA_POD, "token-read"), FT(FA_POD, "shell")]),
    ("<NA> read as a name", EVENTS, 'FALCO_NOT_SET = (None, "", "<NA>")', 'FALCO_NOT_SET = (None, "")',
     [FT(FA_NO_POD, "pod-na"), FT(FA_NO_POD, "namespace-na")]),
    ("an empty name read as a name", EVENTS, 'FALCO_NOT_SET = (None, "", "<NA>")', 'FALCO_NOT_SET = (None, "<NA>")',
     [FT(FA_NO_POD, "pod-empty")]),
    ("a null name read as a name", EVENTS, 'FALCO_NOT_SET = (None, "", "<NA>")', 'FALCO_NOT_SET = ("", "<NA>")',
     [FT(FA_NO_POD, c) for c in FA_NOT_SET]),
    ("an alert needs both names missing to name no pod", EVENTS,
     "    if ns in FALCO_NOT_SET or pod in FALCO_NOT_SET:\n", "    if ns in FALCO_NOT_SET and pod in FALCO_NOT_SET:\n",
     [FT(FA_NO_POD, "pod-null"), FT(FA_NO_POD, "namespace-null")]),
    ("output fields left out read as not an object", EVENTS, "    if fields is None:\n        fields = {}\n    elif",
     "    if", [FT(FA_NO_POD, "fields-missing")]),
    ("output fields that are not an object read as fields", EVENTS,
     "    elif not isinstance(fields, dict):\n        fields, notes = {}, [NO_FIELDS]\n", "",
     [FT(FA_NO_POD, "fields-a-list")]),
    ("a pod name of any form", EVENTS, " and K8S_POD.fullmatch(pod):\n", ":\n", [FT(FA_NO_POD, "pod-not-a-name")]),
    ("a namespace of any form", EVENTS, " and K8S_NAMESPACE.fullmatch(ns) and", " and",
     [FT(FA_NO_POD, "namespace-not-a-name")]),
    ("a pod name that is not text matched", EVENTS, FA_POD_LINE,
     "    elif K8S_NAMESPACE.fullmatch(ns) and K8S_POD.fullmatch(pod):\n", [FT(FA_NO_POD, "pod-a-number")]),
    ("a pod name that is not a Kubernetes name noted as none", EVENTS, "        notes.append(BAD_POD)\n",
     "        notes.append(NO_POD)\n", [FT(FA_NO_POD, c) for c in ("pod-not-a-name", "namespace-not-a-name", "pod-a-number")]),
    ("a priority in capitals not read", EVENTS, "FALCO_PRIORITIES.get(priority.lower())", "FALCO_PRIORITIES.get(priority)",
     [FT(FA_PRIORITY, "warning-in-capitals")]),
    ("a priority that is not text read as text", EVENTS,
     " if isinstance(priority, str) else None\n", "\n", [FT(FA_PRIORITY, "a-number")]),
    ("a priority that cannot be read taken as low", EVENTS, '"warning_or_higher": severe is not False}',
     '"warning_or_higher": severe is True}', [FT(FA_PRIORITY, c) for c in FA_UNKNOWN]),
    ("a priority that cannot be read not noted", EVENTS, "    if severe is None:\n        notes.append(BAD_PRIORITY)\n",
     "", [FT(FA_PRIORITY, c) for c in FA_UNKNOWN]),
    ("an alert with nothing to note given an empty list of notes", EVENTS,
     '    if notes:\n        attrs["notes"] = notes\n', '    attrs["notes"] = notes\n',
     [FT(FA_POD, "token-read"), FT(FA_POD, "shell")]),
    ("the logs read as text", EXPORT, "capture_output=True, text=not binary,", "capture_output=True, text=True,",
     [FT(FA_SHIPPED)]),
    ("kubectl's error text left as bytes", EXPORT,
     '    stderr = proc.stderr.decode("utf-8", "replace") if binary else proc.stderr\n',
     "    stderr = proc.stderr\n", [FT(FA_FAILED)]),
    ("the export prints no count of new alerts", EXPORT_MAIN,
     "            print(f\"exported {r['alerts']} new Falco alerts of cluster", "            (f\"exported {r['alerts']} new"
     " Falco alerts of cluster", [FT(FA_SHIPPED)]),
    *[(f"{level} read as below Warning", EVENTS, FA_PRIORITIES, _priorities(level, False), [FT(FA_PRIORITY, level)])
      for level in FA_HIGH],
    *[(f"{level} read as Warning or higher", EVENTS, FA_PRIORITIES, _priorities(level, True), [FT(FA_PRIORITY, level)])
      for level in FA_LOW],
]
# Slice 7, the review: times, text and lines the recorded logs do not hold, and controls with no test.
FA_NO_UTC = "test_a_time_with_no_utc_time_is_not_an_alert_and_stops_neither_the_export_nor_watch"
FA_EARLY = "test_a_time_before_the_year_1000_keeps_four_digits_so_string_order_stays_time_order"
FA_NOT_TEXT = "test_text_that_is_not_unicode_is_replaced_and_costs_neither_the_alert_nor_the_feed"
FA_UNREADABLE = "test_watch_reads_past_a_line_it_cannot_read_and_a_character_written_in_two"
FA_TWICE = "test_an_alert_logged_twice_in_one_call_is_added_once"
MUTANTS += [
    ("a time with no UTC time stops the reader", SCHEMA,
     "    try:\n        return dt.astimezone(timezone.utc)\n    except OverflowError as exc:",
     "    return dt.astimezone(timezone.utc)\n    try:\n        pass\n    except OverflowError as exc:", [FT(FA_NO_UTC)]),
    ("a year before 1000 written with fewer than four digits", SCHEMA,
     '    return f"{dt.year:04d}{dt.strftime(TS_FORMAT[2:])}"\n', "    return dt.strftime(TS_FORMAT)\n", [FT(FA_EARLY)]),
    ("a lone surrogate kept in a record", EVENTS, "    raw = _text_only(raw)\n", "", [FT(FA_NOT_TEXT)]),
    ("JSON nested too deep stops watch", CLI,
     '            except RecursionError:\n                bad += 1\n                print("skipped a line of JSON nested too deep'
     ' to read", file=sys.stderr)\n                continue\n', "", [FT(FA_UNREADABLE)]),
    ("a file read as text, a piece at a time", CLI,
     '    stream = sys.stdin if path == "-" else open(path, "rb")\n    newline = b"\\n" if stream is not sys.stdin else "\\n"\n',
     '    stream = sys.stdin if path == "-" else open(path, encoding="utf-8", errors="surrogateescape")\n'
     '    newline = "\\n"\n', [FT(FA_UNREADABLE)]),
    ("a byte that is not UTF-8 stops watch", CLI, 'line.decode("utf-8", "surrogateescape")', 'line.decode("utf-8")',
     [FT(FA_UNREADABLE)]),
    ("the same alert twice in one call added twice", EXPORT, "        seen.add(text)\n", "", [FT(FA_TWICE)]),
    ("the no-log-line word when no alert was new", EXPORT_MAIN, 'if not r["log_lines"]:', 'if not r["alerts"]:',
     [FT(FA_TWICE)]),
    ("a run whose not_alerts is not a number read", EXPORT,
     'isinstance(r.get("alerts"), int) and isinstance(r.get("not_alerts"), int)', 'isinstance(r.get("alerts"), int)',
     [FT(FA_EARLIER, "not-alerts-not-a-count")]),
    ("a selector key prefix of any form", EXPORT,
     '_REQUIREMENT = rf"(?:{_NAMESPACE}(?:\\.{_NAMESPACE})*/)?{_LABEL}=', '_REQUIREMENT = rf"(?:[^=,]*/)?{_LABEL}=',
     [FT(FA_OPTION, "selector-prefix-an-option")]),
    ("a label name that starts with a hyphen", EXPORT, '_LABEL = r"[A-Za-z0-9](?:', '_LABEL = r"[-A-Za-z0-9](?:',
     [FT(FA_OPTION, "selector-key-an-option")]),
    ("a namespace option that starts with a hyphen", EXPORT, '_NAMESPACE = r"[a-z0-9](?:', '_NAMESPACE = r"[-a-z0-9](?:',
     [FT(FA_OPTION, "namespace-short-option")]),
    ("a cluster name of any length", EXPORT, "if not 0 < len(cluster) <= 253 or", "if not 0 < len(cluster) or",
     [FT(FA_OPTION, "cluster-too-long")]),
    ("a start time with any fraction of a second", EXPORT, '\\.[0-9]{6}Z")', '\\.[0-9]{1,9}Z")',
     [FT(FA_RUN, "time-in-nanoseconds")]),
    ("a start time with text after it in the logs call", EXPORT, "            and SINCE.fullmatch(argv[7]) is not None and",
     "            and SINCE.match(argv[7]) is not None and", [FT(FA_RUN, "time-with-an-option")]),
    ("a pod name of any length", EVENTS, 'K8S_POD = re.compile(r"(?=.{1,253}$)', 'K8S_POD = re.compile(r"',
     [FT(FA_NO_POD, "pod-too-long")]),
    ("a namespace of any length in an alert", EVENTS, 'K8S_NAMESPACE = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?")',
     'K8S_NAMESPACE = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?")', [FT(FA_NO_POD, "namespace-too-long")]),
    ("a namespace in an alert that starts with a hyphen", EVENTS, 'K8S_NAMESPACE = re.compile(r"[a-z0-9]',
     'K8S_NAMESPACE = re.compile(r"[-a-z0-9]', [FT(FA_NO_POD, "namespace-with-a-leading-hyphen")]),
]
# Slice 3d: a repository the last listing left out reads as unread in every part.
GH_LEFT_ASK = "test_ask_on_a_repository_the_listing_left_out_notes_its_lists_marks_its_kept_values_and_exits_2"
GH_LEFT_ASK_CASES = ("environments", "secrets", "workflow-permissions", "environment-attrs")
GH_LEFT_MARK = "test_repository_the_listing_left_out_is_unread_in_every_part_and_not_confirmed"
GH_READ_AGAIN = "test_repository_listed_and_read_again_keeps_only_the_marks_of_that_read"
GH_PUBLIC_NO_NOTE = "test_public_repository_the_listing_left_out_is_deleted_and_gives_no_note"
GH_HOSTILE_3D = "test_hostile_name_of_a_repository_the_listing_left_out_cannot_forge_a_line"
OD_LEFT_OUT = "test_repository_the_listing_left_out_keeps_no_gate_closed"
LEFT_OUT_MARK = '            store.set_attrs(r["id"], {**r["attrs"], "unread_parts": sorted(PARTS)})\n'


def GT(name, case=None):
    return f"{GH}::{name}" + (f"[{case}]" if case else "")


MUTANTS += [
    ("a repository the listing left out not marked", GHC, LEFT_OUT_MARK, "",
     [GT(GH_LEFT_ASK, c) for c in GH_LEFT_ASK_CASES] + [GT(GH_LEFT_MARK), GT(GH_PUBLIC_NO_NOTE), GT(GH_HOSTILE_3D),
                                                         OT(OD_LEFT_OUT)]),
    ("a repository the listing left out marked only for its child lists", GHC, '"unread_parts": sorted(PARTS)})',
     '"unread_parts": sorted(CHILDREN)})', [GT(GH_LEFT_ASK, "workflow-permissions"), GT(GH_LEFT_MARK), OT(OD_LEFT_OUT)]),
    ("a repository the listing left out marked only for its environments", GHC, '"unread_parts": sorted(PARTS)})',
     '"unread_parts": ["environments"]})', [GT(GH_LEFT_ASK, "secrets"), OT(OD_LEFT_OUT)]),
    ("the parts of a repository the listing left out in the order of PARTS", GHC, '"unread_parts": sorted(PARTS)})',
     '"unread_parts": list(PARTS)})', [GT(GH_LEFT_MARK)]),
    ("the mark confirms a repository the listing left out", GHC, LEFT_OUT_MARK,
     '            store.upsert_entity(r["id"], "repository", {**r["attrs"], "unread_parts": sorted(PARTS)}, r["labels"],'
     ' SOURCE, at)\n', [GT(GH_LEFT_MARK)]),
    ("the mark drops the other attrs of a repository the listing left out", GHC,
     '{**r["attrs"], "unread_parts": sorted(PARTS)}', '{"unread_parts": sorted(PARTS)}', [GT(GH_LEFT_MARK)]),
    ("the kept environments of a repository the listing left out not marked", GHC, '            mark_kept(r["id"])\n', "",
     [GT(GH_LEFT_ASK, "environment-attrs"), GT(GH_LEFT_MARK), GT(GH_PRIVATE_ENV)]),
    ("the mark of a listing that left a repository out kept after a read", GHC,
     '    attrs["unread_parts"] = sorted(p for p in PARTS if _error(entry[p]))\n',
     '    attrs["unread_parts"] = sorted(set(old.get("unread_parts") or []) | {p for p in PARTS if _error(entry[p])})\n',
     [GT(GH_READ_AGAIN)]),
    ("an environment read again keeps the mark it was kept with", GHC,
     '            ent(vid, "environment", {**env, "repository": full, "unread_parts": []})',
     '            ent(vid, "environment", {**env, "repository": full,'
     ' "unread_parts": ((store.entity(vid) or {}).get("attrs") or {}).get("unread_parts", [])})', [GT(GH_READ_AGAIN)]),
    ("a listing keeps and marks a public repository it leaves out", GHC,
     ' and r["id"] not in listed and r["attrs"].get("private") is not False:', ' and r["id"] not in listed:',
     [GT(GH_PUBLIC_NO_NOTE)]),
    ("ask's note on a repository the listing left out printed unescaped", CLI,
     '        for line in held:\n            print(f"note: {term(line)}")\n        if held:',
     '        for line in held:\n            print(f"note: {line}")\n        if held:', [GT(GH_HOSTILE_3D)]),
]
# The review of slice 3d: controls with no test, and a long name that cut a note's words.
GH_LEFT_BEFORE = "test_repository_the_listing_left_out_is_marked_whatever_its_last_read_held_and_whichever_listing"
MUTANTS += [
    ("a repository the listing left out marked only when its entry said it is private", GHC, LEFT_OUT_MARK,
     '            if r["attrs"].get("private") is True:\n    ' + LEFT_OUT_MARK, [GT(GH_LEFT_BEFORE, "privacy-not-said")]),
    ("the mark of an earlier read kept on a repository the listing left out", GHC, '"unread_parts": sorted(PARTS)})',
     '"unread_parts": r["attrs"].get("unread_parts") or sorted(PARTS)})', [GT(GH_LEFT_BEFORE, "read-in-part-before")]),
    ("the kept environments of a repository the listing left out marked only when no part was unread", GHC,
     '            mark_kept(r["id"])\n', '            if not r["attrs"].get("unread_parts"):\n                mark_kept(r["id"])\n',
     [GT(GH_LEFT_BEFORE, "read-in-part-before")]),
    ("the mark clears the notes of the last read of a repository the listing left out", GHC,
     '{**r["attrs"], "unread_parts": sorted(PARTS)}', '{**r["attrs"], "not_evaluated": [], "unread_parts": sorted(PARTS)}',
     [GT(GH_LEFT_BEFORE, "read-in-part-before")]),
    ("a repository a user's listing left out not marked", GHC, LEFT_OUT_MARK,
     '            if data["listing"] == "organization":\n    ' + LEFT_OUT_MARK,
     [GT(GH_LEFT_BEFORE, c) for c in ("owner-listing", "public-listing")]),
    ("the note on a subject form not read holds the whole repository name", ODM, "forms of {cut_name}, with any IDs",
     "forms of {full}, with any IDs", [OT(OD_LONG, "form-not-read-name-of-2000-characters")]),
    ("the note on a trust with no condition on sub holds the whole repository name", ODM, "{cut_name} included",
     "{full} included", [OT(OD_LONG, "no-sub-condition-name-of-2000-characters")]),
]
# Slice 5's rework (2026-12-06): what ask cannot read as whole about privileged roles, and a
# multi-factor answer kept through an answer that could not be read.
R_GROUP_NOTE = "test_ask_names_a_role_holding_group_whose_members_could_not_be_read_and_exits_2"
R_KEPT_ASK = "test_ask_marks_privileged_roles_that_rest_on_a_kept_membership"
R_DEPTH = "test_roles_past_five_levels_are_not_known_only_when_none_was_found"
R_MARKS = "test_each_principal_names_why_its_roles_may_not_be_whole_and_a_later_read_replaces_it"
R_BOTH = "test_a_kept_membership_and_a_chain_past_five_levels_are_both_named_in_order"
R_MFA = "test_mfa_not_required_is_kept_through_an_answer_that_could_not_be_read_and_marked"
R_MFA_WHAT = "test_only_an_answer_that_could_not_be_read_keeps_not_required"
R_MFA_BEFORE = "test_an_answer_that_could_not_be_read_keeps_nothing_unless_the_model_holds_not_required"
R_HOSTILE = "test_hostile_or_long_group_name_cannot_forge_a_line_or_cut_the_words_of_the_ask_note"
S_HOSTILE = "test_hostile_or_long_group_name_cannot_forge_a_line_or_cut_the_words_of_the_note_on_roles_not_known"
R_TWO = "test_each_role_holding_group_whose_members_could_not_be_read_is_named_with_its_roles"
R_REACH = "test_a_query_that_can_reach_a_type_a_member_list_holds_names_the_group"
R_BEFORE = "test_entities_written_before_the_rework_are_not_read_whole_but_a_tenant_is_read"
R_HELP = "test_ask_help_names_an_entra_group_whose_members_could_not_be_read_under_exit_2"
R_TABLES = "test_the_marks_ask_reads_match_what_the_collector_writes"
R_KEPT_CASES = ("service-principals", "users")
R_REACHED = ("users", "groups", "service-principals", "a-walk-to-groups", "a-walk-with-no-to",
             "applications-to-their-service-principals", "applications", "a-walk-through-groups")
# An application's own type reaches a member list since the review of 2026-12-06, so a walk from
# applications to their service principals no longer tests the walk.
R_WALKS = ("a-walk-to-groups", "a-walk-with-no-to", "a-walk-through-groups")
R_NOT_REACHED = ("the-tenant", "roles")
R_ROLE_CASES = tuple(f"{t}.privileged_roles" for t in ("entra_user", "entra_group", "entra_application",
                                                         "service_principal"))
R_NAMES = ("hostile", "escapes", "long")
R_ROLES_LINE = ('ROLES_ATTRS = {(t, "privileged_roles") for t in ("entra_user", "entra_group", "entra_application",'
                ' "service_principal")}')
R_MEMBER_TYPES = 'MEMBER_TYPES = ("entra_user", "entra_group", "service_principal")'
R_GROUP_LINES = ('        held += [f"the members of the group {_group_name(u)} could not be read in the last snapshot, and"\n'
                 '                 + (" whether it holds a privileged role is not known, so the answer may leave out who'
                 ' holds a role"\n                    " through it" if u["roles"] is None else\n'
                 '                    f" it holds {\', \'.join(u[\'roles\'])}, so the answer may leave out who holds them'
                 ' through it")\n                 for u in result["unread_members"]]\n')
R_KEPT_TEST = "                                             if app and attrs[sid][\"app_id\"] == app for w in"
R_KEPT_IF = '    kept_mfa = bool(errors) and before is not None and before["attrs"].get("mfa_tenant_wide") == "not required"'


def _roles_attrs_without(t):
    return R_ROLES_LINE.replace(f'"{t}", ', "").replace(f', "{t}"', "")


def _member_types_without(t):
    return R_MEMBER_TYPES.replace(f'"{t}", ', "").replace(f', "{t}"', "")


MUTANTS += [
    # The collector: roles_unread and members_unread.
    ("a kept membership not named in roles_unread", ENC, "                    why.add(KEPT_MEMBERSHIP)\n", "",
     [ET(R_MARKS), ET(R_BOTH)] + [ET(R_KEPT_ASK, c) for c in R_KEPT_CASES] + [T(f"{UNK_EVERY}[{c}]", UNK)
                                                                             for c in R_ROLE_CASES]),
    ("a chain past five levels not named in roles_unread", ENC, "            why.add(DEEPER)\n", "",
     [ET(R_DEPTH, "six-levels-none-found"), ET(R_DEPTH, "six-levels-a-role-within-five"), ET(R_BOTH),
      "tests/test_v2_entra.py::test_the_recorded_deep_export_holds_zed_past_five_levels"]),
    ("every principal marked as past five levels", ENC, '        attrs[eid]["roles_unread"] = sorted(why)',
     '        attrs[eid]["roles_unread"] = sorted(why | {DEEPER})', [ET(R_DEPTH, "five-levels"), ET(R_MARKS)]),
    ("a principal's marks in reverse order", ENC, '        attrs[eid]["roles_unread"] = sorted(why)',
     '        attrs[eid]["roles_unread"] = sorted(why, reverse=True)', [ET(R_BOTH)]),
    ("an application names none of its service principals' marks", ENC,
     '        attrs[aid]["roles_unread"] = sorted({w for sid, _ in sps\n',
     '        attrs[aid]["roles_unread"] = sorted(set() and {w for sid, _ in sps\n',
     [ET(R_MARKS), T(f"{UNK_EVERY}[entra_application.privileged_roles]", UNK)]),
    ("an application takes the marks of every service principal", ENC, R_KEPT_TEST,
     "                                             if app for w in", [ET(R_MARKS)]),
    ("an application whose appId is not read takes the marks of a service principal whose appId is not read", ENC,
     R_KEPT_TEST, "                                             if attrs[sid][\"app_id\"] == app for w in", [ET(R_MARKS)]),
    ("no group's members marked unread", ENC, '        attrs[gid]["members_unread"] = gid in kept',
     '        attrs[gid]["members_unread"] = False',
     [ET(R_GROUP_NOTE), ET(R_MARKS), ET(R_TWO)] + [ET(R_HOSTILE, c) for c in R_NAMES]
     + [ET(R_REACH, c) for c in R_REACHED]),
    ("every group's members marked unread", ENC, '        attrs[gid]["members_unread"] = gid in kept',
     '        attrs[gid]["members_unread"] = True', [ET(R_GROUP_NOTE), ET(R_MARKS), ET(R_TWO)]),
    # The collector: a multi-factor answer kept.
    ("security defaults not read not named as a cause", ENC, '        errors.append("security defaults")\n', "",
     [ET(R_MFA_WHAT, "security-defaults-not-read"), ET(R_MFA_WHAT, "both-not-read")]),
    ("Conditional Access not read not named as a cause", ENC, '        errors.append("Conditional Access policies")\n',
     "", [ET(R_MFA_WHAT, "conditional-access-not-read"), ET(R_MFA)]),
    ("the causes of a kept answer joined with a comma", ENC, "{' and '.join(errors)}", "{', '.join(errors)}",
     [ET(R_MFA_WHAT, "both-not-read")]),
    ("security defaults of a form not read count as an answer that could not be read", ENC,
     "(defaults is not None or _error(sd)) and ", "",
     [ET(R_MFA_WHAT, "security-defaults-of-a-form-not-read-and-conditional-access-not-read")]),
    ("a policy of a form not read counts as an answer that could not be read", ENC,
     ' and "unread" not in (answers or [])', "",
     [ET(R_MFA_WHAT, "security-defaults-not-read-and-a-policy-of-a-form-not-read")]),
    ("the answers that could not be read named whatever else was not read", ENC, "errors if only_errors else []",
     "errors", [ET(R_MFA_WHAT, "security-defaults-of-a-form-not-read-and-conditional-access-not-read"),
                ET(R_MFA_WHAT, "security-defaults-not-read-and-a-policy-of-a-form-not-read")]),
    ("a first read keeps not required", ENC,
     'before is not None and before["attrs"].get("mfa_tenant_wide") == "not required"',
     '(before is None or before["attrs"].get("mfa_tenant_wide") == "not required")',
     [ET(R_MFA_BEFORE, "first-read")]),
    ("required is kept", ENC, 'before["attrs"].get("mfa_tenant_wide") == "not required"',
     'before["attrs"].get("mfa_tenant_wide") in ("not required", "required")', [ET(R_MFA_BEFORE, "required-before")]),
    ("not evaluated is kept", ENC, 'before["attrs"].get("mfa_tenant_wide") == "not required"',
     'before["attrs"].get("mfa_tenant_wide") != "required"', [ET(R_MFA_BEFORE, "not-evaluated-before")]),
    ("a deleted tenant's answer is kept", ENC, "    before = store.entity(tenant)\n",
     "    before = store.entity(tenant, include_deleted=True)\n", [ET(R_MFA_BEFORE, "another-tenant-between")]),
    # With no answer an error, nothing is kept, whatever else was not read.
    ("an answer read whole is marked kept", ENC, R_KEPT_IF, R_KEPT_IF.replace("bool(errors) and ", ""),
     [ET(R_MFA), ET(R_MFA_WHAT, "a-policy-of-a-form-not-read")]),
    ("the kept answer not set", ENC, '        mfa = "not required"\n', "",
     [ET(R_MFA), ET(R_MFA_WHAT, "security-defaults-not-read")]),
    ("the kept answer not noted", ENC, '        tenant_notes.append(f"multi-factor sign-in: ',
     '        str(f"multi-factor sign-in: ', [ET(R_MFA), ET(R_MFA_WHAT, "conditional-access-not-read")]),
    ("the kept mark never set", ENC, '"mfa_kept": kept_mfa,', '"mfa_kept": False,', [ET(R_MFA)]),
    # not_known.
    ("a kept value read as known", SCHEMA,
     "    if (etype, attr) in KEPT_ATTRS and attrs.get(KEPT_ATTRS[(etype, attr)]) is True:\n        return True\n", "",
     [ET(R_MFA)]),
    ("a tenant written before the rework read as kept", SCHEMA, "attrs.get(KEPT_ATTRS[(etype, attr)]) is True",
     "attrs.get(KEPT_ATTRS[(etype, attr)]) is not False", [ET(R_BEFORE)]),
    ("a principal written before the rework read as whole", SCHEMA, '        why = attrs.get("roles_unread")\n',
     '        why = attrs.get("roles_unread") or []\n', [ET(R_BEFORE)]),
    ("a role list that rests on a kept membership read as known", SCHEMA, " or KEPT_MEMBERSHIP in why", "",
     [ET(R_KEPT_ASK, c) for c in R_KEPT_CASES] + [T(f"{UNK_EVERY}[{c}]", UNK) for c in R_ROLE_CASES]
     + [ET("test_a_list_with_the_unjoined_mark_that_rests_on_a_kept_membership_is_not_known_to_nonempty")]),
    ("an empty list past five levels read as known", SCHEMA, " or (short and not attrs.get(attr))", "",
     [ET(R_DEPTH, "six-levels-none-found")]),
    ("a list past five levels not known whatever it holds", SCHEMA, "(short and not attrs.get(attr))",
     "(short)", [ET(R_DEPTH, "six-levels-a-role-within-five")]),
    ("ROLES_ATTRS leaves out users", SCHEMA, R_ROLES_LINE, _roles_attrs_without("entra_user"),
     [ET(R_KEPT_ASK, "users"), ET(R_TABLES), T(f"{UNK_EVERY}[entra_user.privileged_roles]", UNK)]),
    ("ROLES_ATTRS leaves out groups", SCHEMA, R_ROLES_LINE, _roles_attrs_without("entra_group"),
     [ET(R_TABLES), T(f"{UNK_EVERY}[entra_group.privileged_roles]", UNK)]),
    ("ROLES_ATTRS leaves out applications", SCHEMA, R_ROLES_LINE, _roles_attrs_without("entra_application"),
     [ET(R_TABLES), T(f"{UNK_EVERY}[entra_application.privileged_roles]", UNK)]),
    ("ROLES_ATTRS leaves out service principals", SCHEMA, R_ROLES_LINE, _roles_attrs_without("service_principal"),
     [ET(R_KEPT_ASK, "service-principals"), ET(R_TABLES), T(f"{UNK_EVERY}[service_principal.privileged_roles]", UNK)]),
    ("the mark past five levels in other words", SCHEMA, 'DEEPER = "deeper than 5 levels"',
     'DEEPER = "deeper than five levels"', [ET(R_TABLES), ET(R_DEPTH, "six-levels-none-found")]),
    ("the kept membership mark in other words", SCHEMA, 'KEPT_MEMBERSHIP = "kept membership"',
     'KEPT_MEMBERSHIP = "kept"', [ET(R_MARKS)]),
    ("the tenant's kept mark not a typed attr", SCHEMA, '"mfa_tenant_wide",\n                                           "mfa_kept", ',
     '"mfa_tenant_wide",\n                                           ', [ET(R_TABLES)]),
    ("a service principal's marks not a typed attr", SCHEMA, '"account_enabled",\n'
     '                                                "privileged_roles", "roles_unread", "not_evaluated")),',
     '"account_enabled",\n                                                "privileged_roles", "not_evaluated")),',
     [ET(R_TABLES)]),
    # ask.
    ("the result holds no unread member list", ASKS, '"unread_members": unread_members(store, q)}',
     '"unread_members": []}', [ET(R_GROUP_NOTE), ET(R_TWO)] + [ET(R_REACH, c) for c in R_REACHED]),
    ("every query names the groups whose members could not be read", ASKS,
     "    if reach.isdisjoint(ROLE_HOLDERS):\n        return []\n", "", [ET(R_REACH, c) for c in R_NOT_REACHED]),
    ("the find type reaches no member list", ASKS, '    reach = {q["find"]}.union(', "    reach = set().union(",
     [ET(R_GROUP_NOTE)] + [ET(R_REACH, c) for c in ("users", "groups", "service-principals", "applications")]),
    ("the types a walk ends at reach no member list", ASKS, ".union(*(far for _, _, far in _steps(q)))", ".union()",
     [ET(R_REACH, c) for c in R_WALKS]),
    ("a member list holds no user", ASKS, R_MEMBER_TYPES, _member_types_without("entra_user"),
     [ET(R_REACH, "users"), ET(R_TABLES)]),
    ("a member list holds no group", ASKS, R_MEMBER_TYPES, _member_types_without("entra_group"),
     [ET(R_REACH, "groups"), ET(R_TABLES)]),
    ("a member list holds no service principal", ASKS, R_MEMBER_TYPES, _member_types_without("service_principal"),
     [ET(R_REACH, "service-principals"), ET(R_TABLES), ET(R_GROUP_NOTE)]),
    ("a group written before the rework not named", ASKS, 'members_unread") is False',
     'members_unread") is not True', [ET(R_BEFORE)]),
    ("a group that holds no privileged role named", ASKS, "        if roles is None or roles:\n",
     "        if True:\n",
     [ET(R_TWO), "tests/test_v2_entra.py::test_ask_names_a_group_whose_members_could_not_be_read_and_whose_own_roles_are_not_known"
                 "[read-whole-and-empty]"]),
    ("only the first group named", ASKS, '    for g in store.entities("entra_group"):\n',
     '    for g in store.entities("entra_group")[:1]:\n', [ET(R_TWO)]),
    ("the groups named in reverse order", ASKS, '    for g in store.entities("entra_group"):\n',
     '    for g in reversed(store.entities("entra_group")):\n', [ET(R_TWO)]),
    # The command line.
    ("a group whose members could not be read not noted", CLI, R_GROUP_LINES, "",
     [ET(R_GROUP_NOTE), ET(R_TWO)] + [ET(R_HOSTILE, c) for c in R_NAMES]),
    ("a group noted but the answer not counted as not evaluated", CLI,
     R_GROUP_LINES + UNREAD_NOTE_3C + "        for line in held:\n",
     R_GROUP_LINES.replace("        held += [", "        members = [") + UNREAD_NOTE_3C
     + "        for line in members + held:\n", [ET(R_GROUP_NOTE)]),
    ("a group noted by its entity ID", CLI, "{_group_name(u)}", "{u['group']}",
     [ET(R_GROUP_NOTE)] + [ET(R_HOSTILE, c) for c in R_NAMES] + [ET(S_HOSTILE, c) for c in R_NAMES]),
    ("a group's name in the note not quoted or cut", CLI, "    return f\"{_shown(u['name'])} (",
     "    return f\"{u['name']} (", [ET(R_HOSTILE, c) for c in R_NAMES] + [ET(S_HOSTILE, c) for c in R_NAMES]),
    ("a group's name cut to more than the note can hold", CLI, "{_shown(u['name'])}", "{_shown(u['name'], 400)}",
     [ET(R_HOSTILE, "escapes"), ET(R_HOSTILE, "long"), ET(S_HOSTILE, "escapes"), ET(S_HOSTILE, "long")]),
    ("a group's note names one of its roles", CLI, "{', '.join(u['roles'])}", "{u['roles'][0]}", [ET(R_TWO)]),
    ("ask's help leaves out a group whose members could not be read", CLI,
     '" the last snapshot could not read, a note names an Entra ID group whose members"\n'
     '                                     " the last snapshot could not read, or a row',
     '" the last snapshot could not read, or a row', [ET(R_HELP)]),
]

# The review of 2026-12-06 of slice 5's rework. Its two faults: an application whose roles a
# member list that could not be read may leave short, and one that may hold the roles of a service
# principal it cannot be joined to. Its controls that had no test: a walk through groups, a
# membership kept further up a chain, an application that takes its service principal's mark past
# five levels, a member list read with a member the collector does not read, a readable answer that
# requires multi-factor sign-in beside one that could not be read, security defaults beside a kept
# answer, both marks on a list that names a role, and a group whose members could not be read that
# holds no role.
V_APPS_NOTE = "test_ask_names_a_role_holding_group_whose_members_could_not_be_read_to_a_query_for_applications"
V_LOOSE = "test_an_application_that_may_hold_the_roles_of_a_service_principal_it_cannot_be_joined_to_is_not_known"
V_UP = "test_a_membership_kept_further_up_the_chain_marks_the_principal"
V_READ = "test_a_member_list_read_with_a_member_the_collector_does_not_read_is_not_unread"
V_NOT_JOINED = "test_objects_whose_app_id_could_not_be_read_are_not_joined"
V_REQUIRED = "test_a_readable_answer_that_requires_mfa_decides_though_another_could_not_be_read"
V_APP_DEEPER = "test_an_application_takes_its_service_principals_mark_past_five_levels"
V_SD = "test_a_kept_answer_keeps_no_security_defaults_value"
V_BOTH_KNOWN = "test_a_kept_membership_makes_a_list_past_five_levels_not_known_though_it_names_a_role"
V_NO_ROLE_UNREAD = "test_a_group_whose_members_could_not_be_read_is_marked_whether_or_not_it_holds_a_role"
L_OWN = "its-own-app-id-not-read"
L_SP_ROLE = "a-service-principal-that-holds-a-role-and-whose-app-id-is-not-read"
L_SP_MARK = "a-service-principal-whose-roles-may-not-be-whole-and-whose-app-id-is-not-read"
L_SP_NONE = "a-service-principal-that-holds-no-role-and-whose-app-id-is-not-read"
L_OWN_NONE = "its-own-app-id-not-read-and-no-service-principal-it-may-be-holds-a-role"
L_ALL = "every-app-id-read"
V_LOOSE_IF = '        loose = [sid for sid, _ in sps if attrs[sid]["app_id"] is None\n'
V_LOOSE_ANY = 'any(attrs[s]["privileged_roles"] or attrs[s]["roles_unread"]'

MUTANTS += [
    ("an application reaches no member list", ASKS, 'ROLE_HOLDERS = MEMBER_TYPES + ("entra_application",)',
     "ROLE_HOLDERS = MEMBER_TYPES", [ET(R_REACH, "applications"), ET(V_APPS_NOTE)]),
    ("an application that may hold a loose service principal's roles read as holding none", ENC,
     '                attrs[aid]["privileged_roles"] = None\n', "                pass\n",
     [ET(V_NOT_JOINED, c) for c in ("application", "service-principal", "both")]
     + [ET(V_LOOSE, c) for c in (L_OWN, L_SP_ROLE, L_SP_MARK)]),
    ("an application whose own appId is not read takes no loose service principal but one whose appId is not read",
     ENC, '\n                 or (own is None and attrs[sid]["app_id"] not in app_ids)]', "]",
     [ET(V_LOOSE, L_OWN), ET(V_NOT_JOINED, "application")]),
    ("only an application whose own appId is not read takes a loose service principal", ENC,
     V_LOOSE_IF + "                 or (own is None", "        loose = [sid for sid, _ in sps if (own is None",
     [ET(V_LOOSE, L_SP_ROLE), ET(V_LOOSE, L_SP_MARK), ET(V_NOT_JOINED, "service-principal")]),
    ("a loose service principal whose roles may not be whole read as holding none", ENC, V_LOOSE_ANY,
     'any(attrs[s]["privileged_roles"]', [ET(V_LOOSE, L_SP_MARK)]
     + [ET("test_a_filter_that_turns_on_the_roles_of_an_unjoined_service_principal_marks_the_application_and_exits_2",
           "eq-one-role-and-a-service-principal-with-a-mark")]),
    ("a loose service principal counts whatever it holds", ENC, V_LOOSE_ANY, 'any(True or attrs[s]["roles_unread"]',
     [ET(V_LOOSE, L_SP_NONE), ET(V_LOOSE, L_OWN_NONE)]
     + [ET("test_a_filter_that_what_was_read_decides_lists_an_application_with_an_unjoined_service_principal_unmarked",
           "app-id-null-on-a-service-principal-with-no-role-and-no-mark"),
        ET("test_an_application_whose_own_app_id_could_not_be_read_takes_the_unjoined_mark_only_beside_none",
           "no-service-principal-it-may-be-holds-a-role"),
        ET("test_an_unjoined_service_principal_whose_list_rests_on_a_kept_membership_marks_the_applications")]),
    ("an application that holds a role made not known too", ENC, '            if not attrs[aid]["privileged_roles"]:\n',
     "            if True:\n", [ET(V_LOOSE, L_SP_ROLE)]),
    ("every service principal loose", ENC, V_LOOSE_IF,
     '        loose = [sid for sid, _ in sps if True or attrs[sid]["app_id"] is None\n',
     [ET(V_LOOSE, L_ALL), ET(V_LOOSE, L_SP_NONE)]
     + [ET("test_a_filter_that_what_was_read_decides_lists_an_application_with_an_unjoined_service_principal_unmarked",
           "app-id-read"), ET("test_every_unjoined_service_principal_counts_not_only_the_first_in_the_list")]),
    ("a service principal another application joins loose for an application whose appId is not read", ENC,
     'attrs[sid]["app_id"] not in app_ids)]', "True)]", [ET(V_LOOSE, L_OWN_NONE)]),
    ("a membership kept further up a chain not marked", ENC, "                    why.add(KEPT_MEMBERSHIP)\n",
     "                    why.add(KEPT_MEMBERSHIP) if g in parents.get(eid, ()) else None\n", [ET(V_UP)]),
    ("only the last step of a walk reaches a member list", ASKS,
     '    reach = {q["find"]}.union(*(far for _, _, far in _steps(q)))\n',
     '    reach = {q["find"]}.union(*([far for _, _, far in _steps(q)][-1:]))\n', [ET(R_REACH, "a-walk-through-groups")]),
    ("a readable answer that requires it passes on the answers not read", ENC,
     '        return defaults, "required", []\n', '        return defaults, "required", errors\n',
     [ET(V_REQUIRED, c) for c in ("security-defaults-not-read-and-a-policy-requires-it",
                                  "conditional-access-not-read-and-security-defaults-on")]),
    ("an application takes only its service principals' kept-membership mark", ENC,
     'for w in attrs[sid]["roles_unread"]})', 'for w in attrs[sid]["roles_unread"] if w == KEPT_MEMBERSHIP})',
     [ET(V_APP_DEEPER, "six-levels")]),
    ("an application takes its service principals' marks past five levels whatever they hold", ENC,
     'for w in attrs[sid]["roles_unread"]})', 'for w in attrs[sid]["roles_unread"] + [DEEPER]})',
     [ET(V_APP_DEEPER, "five-levels")]),
    ("security defaults kept with the kept answer", ENC, '        mfa = "not required"\n',
     '        mfa = "not required"\n        defaults = before["attrs"].get("security_defaults")\n',
     [ET(V_SD, "security-defaults-not-read")]),
    ("security defaults read as not known whenever the answer is kept", ENC, '        mfa = "not required"\n',
     '        mfa = "not required"\n        defaults = None\n', [ET(V_SD, "conditional-access-not-read")]),
    ("a list that rests on a kept membership and goes past five levels read as known when it names a role", SCHEMA,
     " or KEPT_MEMBERSHIP in why or ", " or why == [KEPT_MEMBERSHIP] or ",
     [ET(V_BOTH_KNOWN), ET("test_a_list_with_the_unjoined_mark_that_rests_on_a_kept_membership_is_not_known_to_nonempty")]),
    ("members_unread only for a group that holds a role", ENC, '        attrs[gid]["members_unread"] = gid in kept\n',
     '        attrs[gid]["members_unread"] = gid in kept and bool(attrs[gid]["privileged_roles"])\n',
     [ET(V_NO_ROLE_UNREAD)]),
    ("a member list read with a member noted marked unread", ENC,
     '        attrs[gid]["members_unread"] = gid in kept\n',
     '        attrs[gid]["members_unread"] = gid in kept or bool(notes[gid])\n', [ET(V_READ)]),
]

# Slice 5b: a list that may be short is known only to a filter that what was read decides.
S_UNDECIDED = "test_a_filter_that_turns_on_roles_past_five_levels_marks_the_row_and_exits_2"
S_DECIDED = "test_a_filter_that_what_was_read_decides_lists_a_list_that_may_be_short_unmarked"
S_WHOLE = "test_a_list_read_whole_is_known_to_every_filter"
S_SECRETS = "test_long_lived_secrets_that_may_be_short_are_known_only_to_a_filter_that_what_was_read_decides"
S_SECRETS_UNREAD = "test_each_application_says_whether_the_end_date_of_a_client_secret_could_not_be_read"
S_NEST = "test_ask_names_a_group_whose_members_could_not_be_read_and_whose_own_roles_are_not_known"
S_KEPT_GROUP = "test_a_group_whose_roles_rest_on_a_kept_membership_is_named_as_not_known"
S_TABLES = "test_the_lists_that_may_be_short_are_lists_ask_can_mark"
S_ONE_ROLE = ("eq-one-role", "ne-one-role")
S_MIXED = ("nonempty-and-eq-one-role", "eq-one-role-and-nonempty", "empty-and-eq-one-role")
S_ROLE_CASES = S_ONE_ROLE + ("in", "prefix", "eq-another-empty-value") + S_MIXED
S_SHORT_SECRETS = ("eq-its-list", "ne-its-list", "written-before-5b")
S_UNDECIDED_LINE = ("    return not_known(etype, attr, attrs) or (may_be_short(etype, attr, attrs) and not"
                    " decides_short(cond))")
S_ROLES_SHORT = "        return isinstance(marks, list) and any(mark in marks for mark in SHORT_MARKS)\n"
S_HOLDERS = "test_a_list_that_may_be_short_is_read_alike_for_every_type_that_holds_roles"
S_HOLDER_CONTROLS = ("service-principal-within-five-levels", "group-within-five-levels", "application-within-five-levels")
S_OPS = '    if cond["op"] in ("empty", "nonempty"):\n'
S_EQ_NE = '    return cond["op"] in ("eq", "ne") and isinstance(value, list) and not value\n'
S_GROUP_ROLES = ('        roles = None if not_known("entra_group", "privileged_roles", g["attrs"]) else'
                 ' g["attrs"]["privileged_roles"]\n')
# Slice 5c (an application's roles that an unjoined service principal may add); some mutants of
# slice 5b reach its tests too.
C_FIXTURE = "test_the_recorded_unjoined_export_is_the_full_export_with_the_app_id_of_ci_runner_null"
C_UNDECIDED = "test_a_filter_that_turns_on_the_roles_of_an_unjoined_service_principal_marks_the_application_and_exits_2"
C_DECIDED = "test_a_filter_that_what_was_read_decides_lists_an_application_with_an_unjoined_service_principal_unmarked"
C_OWN = "test_an_application_whose_own_app_id_could_not_be_read_takes_the_unjoined_mark_only_beside_none"
C_KEPT = "test_a_list_with_the_unjoined_mark_that_rests_on_a_kept_membership_is_not_known_to_nonempty"
C_FINDINGS = "test_findings_are_the_same_with_and_without_the_unjoined_mark"
C_EMPTY = "test_an_empty_list_with_the_unjoined_mark_is_not_known"
C_ROLE_CASES = ("eq-one-role", "ne-one-role", "in", "prefix", "eq-one-role-and-a-service-principal-with-a-mark")
C_OWN_ROLE = "a-service-principal-it-may-be-holds-a-role"
C_CONTROLS = ("app-id-read", "app-id-null-on-a-service-principal-with-no-role-and-no-mark")

MUTANTS += [
    ("a list that may be short read as whole", SCHEMA, S_UNDECIDED_LINE, "    return not_known(etype, attr, attrs)",
     [ET(S_UNDECIDED, c) for c in S_ROLE_CASES] + [ET(S_SECRETS, c) for c in S_SHORT_SECRETS]
     + [ET(C_UNDECIDED, c) for c in C_ROLE_CASES]),
    ("a list of roles past five levels never short", SCHEMA, S_ROLES_SHORT, "        return False\n",
     [ET(S_UNDECIDED, c) for c in S_ROLE_CASES]),
    ("a list of roles read whole may be short", SCHEMA, S_ROLES_SHORT, "        return isinstance(marks, list)\n",
     [ET(S_WHOLE, c) for c in ("eq-one-role", "in", "prefix")] + [ET(S_HOLDERS, c) for c in S_HOLDER_CONTROLS]
     + [ET(C_DECIDED, c) for c in C_CONTROLS]),
    # The review of slice 5b: each type that holds roles, not only a user.
    ("a service principal's list of roles past five levels never short", SCHEMA, S_ROLES_SHORT,
     '        return isinstance(marks, list) and any(mark in marks for mark in SHORT_MARKS) and etype != "service_principal"\n',
     [ET(S_HOLDERS, "service-principal")]),
    ("a group's list of roles past five levels never short", SCHEMA, S_ROLES_SHORT,
     '        return isinstance(marks, list) and any(mark in marks for mark in SHORT_MARKS) and etype != "entra_group"\n',
     [ET(S_HOLDERS, "group")]),
    ("an application's list of roles past five levels never short", SCHEMA, S_ROLES_SHORT,
     '        return isinstance(marks, list) and any(mark in marks for mark in SHORT_MARKS) and etype != "entra_application"\n',
     [ET(S_HOLDERS, "application")] + [ET(C_UNDECIDED, c) for c in C_ROLE_CASES]),
    ("a list of secrets never short", SCHEMA, '    return attrs.get("secrets_unread") is not False\n',
     "    return False\n", [ET(S_SECRETS, c) for c in S_SHORT_SECRETS]),
    ("a list of secrets written before slice 5b read as whole", SCHEMA,
     '    return attrs.get("secrets_unread") is not False\n', '    return attrs.get("secrets_unread") is True\n',
     [ET(S_SECRETS, "written-before-5b")]),
    ("an empty list may be short", SCHEMA, "    if (etype, attr) not in SHORT_ATTRS or not attrs.get(attr):\n",
     "    if (etype, attr) not in SHORT_ATTRS:\n", [ET(S_SECRETS, "written-before-5b-empty")]),
    ("long-lived secrets left out of the lists that may be short", SCHEMA,
     'SHORT_ATTRS = ROLES_ATTRS | {("entra_application", "long_lived_secrets")}', "SHORT_ATTRS = ROLES_ATTRS",
     [ET(S_SECRETS, c) for c in S_SHORT_SECRETS] + [ET(S_TABLES)]),
    ("eq or ne against any value decides a list that may be short", SCHEMA, S_EQ_NE,
     '    return cond["op"] in ("eq", "ne")\n',
     [ET(S_UNDECIDED, c) for c in S_ONE_ROLE + ("eq-another-empty-value",) + S_MIXED]
     + [ET(S_SECRETS, c) for c in ("eq-its-list", "ne-its-list")] + [ET(C_UNDECIDED, c) for c in S_ONE_ROLE]),
    ("any empty value decides a list that may be short", SCHEMA, S_EQ_NE,
     '    return cond["op"] in ("eq", "ne") and not value\n', [ET(S_UNDECIDED, "eq-another-empty-value")]),
    ("in decides a list that may be short", SCHEMA, S_OPS, '    if cond["op"] in ("empty", "nonempty", "in"):\n',
     [ET(S_UNDECIDED, "in"), ET(C_UNDECIDED, "in")]),
    ("prefix decides a list that may be short", SCHEMA, S_OPS,
     '    if cond["op"] in ("empty", "nonempty", "prefix"):\n', [ET(S_UNDECIDED, "prefix"), ET(C_UNDECIDED, "prefix")]),
    ("nonempty does not decide a list that may be short", SCHEMA, S_OPS, '    if cond["op"] in ("empty",):\n',
     [ET(S_DECIDED, "nonempty"), ET(S_DECIDED, "nonempty-and-ne-empty-list"), ET(S_SECRETS, "nonempty"),
      ET(C_DECIDED, "nonempty"), ET(C_KEPT)]),
    ("empty does not decide a list that may be short", SCHEMA, S_OPS, '    if cond["op"] in ("nonempty",):\n',
     [ET(S_DECIDED, "empty")]),
    ("ne [] does not decide a list that may be short", SCHEMA, S_EQ_NE,
     '    return cond["op"] == "eq" and isinstance(value, list) and not value\n',
     [ET(S_DECIDED, "ne-empty-list"), ET(S_DECIDED, "nonempty-and-ne-empty-list"), ET(C_DECIDED, "ne-empty-list")]),
    ("eq [] does not decide a list that may be short", SCHEMA, S_EQ_NE,
     '    return cond["op"] == "ne" and isinstance(value, list) and not value\n',
     [ET(S_DECIDED, "eq-empty-list"), ET(C_DECIDED, "eq-empty-list")]),
    ("prefix [] decides a list that may be short", SCHEMA, S_EQ_NE,
     '    return cond["op"] in ("eq", "ne", "prefix") and isinstance(value, list) and not value\n',
     [ET(S_UNDECIDED, "prefix-empty-list")]),
    ("only the first condition on an attr can mark it", ASKS,
     '    held = {c["attr"] for c in q["where"] if undecided(q["find"], c, attrs)}',
     '    held = {c["attr"] for c in q["where"][:1] if undecided(q["find"], c, attrs)}',
     [ET(S_UNDECIDED, "nonempty-and-eq-one-role"), ET(S_UNDECIDED, "empty-and-eq-one-role")]),
    ("only the last condition on an attr can mark it", ASKS,
     '    held = {c["attr"] for c in q["where"] if undecided(q["find"], c, attrs)}',
     '    held = {c["attr"] for c in q["where"][-1:] if undecided(q["find"], c, attrs)}',
     [ET(S_UNDECIDED, "eq-one-role-and-nonempty")]),
    ("a decided condition that fails drops a row another condition on the attr marks", ASKS,
     '    if all(c["attr"] in held or R.check(c, attrs) for c in q["where"]):',
     '    if all((c["attr"] in held and undecided(q["find"], c, attrs)) or R.check(c, attrs) for c in q["where"]):',
     [ET(S_UNDECIDED, "empty-and-eq-one-role")]),
    # The collector: secrets_unread.
    ("every application says an end date could not be read", ENC, "    return secrets, unread\n",
     "    return secrets, True\n", [ET(S_SECRETS_UNREAD, c) for c in ("as-recorded", "no-secrets")]
     + [ET(S_SECRETS, "every-end-date-read")]),
    ("no application says an end date could not be read", ENC, "    return secrets, unread\n",
     "    return secrets, False\n", [ET(S_SECRETS_UNREAD, c) for c in ("an-end-not-read-beside-a-long-lived-one",
                                                                     "an-end-not-read-alone")]),
    ("long-lived secrets listed in the order of the export", ENC,
     "    secrets = sorted(out) if out or not unread else None\n", "    secrets = out if out or not unread else None\n",
     [ET("test_long_lived_secrets_are_listed_in_one_order_whatever_the_order_of_the_export")]),
    ("secrets that could not be read say every end date was read", ENC, "        return None, True\n",
     "        return None, False\n", [ET(S_SECRETS_UNREAD, "secrets-not-read")]),
    ("secrets_unread not a typed attr", SCHEMA, '"long_lived_secrets", "secrets_unread",', '"long_lived_secrets",',
     [ET(S_TABLES)]),
    # ask's note on a group whose members could not be read.
    ("a group whose own roles are not known not named", ASKS, "        if roles is None or roles:\n",
     "        if roles:\n", [ET(S_NEST, "own-roles-not-known"), ET(S_KEPT_GROUP)] + [ET(S_HOSTILE, c) for c in R_NAMES]),
    ("a group's own roles read as known", ASKS, S_GROUP_ROLES, '        roles = g["attrs"]["privileged_roles"]\n',
     [ET(S_NEST, "own-roles-not-known"), ET(S_KEPT_GROUP), ET(R_BEFORE)]),
    ("a group's roles kept from an earlier read named as held", ASKS, S_GROUP_ROLES,
     '        roles = None if not g["attrs"]["privileged_roles"] and not_known("entra_group", "privileged_roles",'
     ' g["attrs"]) else g["attrs"]["privileged_roles"]\n', [ET(S_KEPT_GROUP), ET(R_BEFORE)]),
    ("a group whose list may be short named as not known", ASKS, S_GROUP_ROLES,
     '        roles = None if undecided("entra_group", {"attr": "privileged_roles", "op": "eq", "value": None},'
     ' g["attrs"]) else g["attrs"]["privileged_roles"]\n', [ET(S_NEST, "own-roles-may-be-short")]),
    ("a group whose members were read named", ASKS, 'members_unread") is False', 'members_unread") is None',
     [ET(S_NEST, "members-read")]),
    ("the note on a group whose roles are not known names its roles", CLI, ' through it" if u["roles"] is None else',
     ' through it" if False else', [ET(S_NEST, "own-roles-not-known"), ET(S_KEPT_GROUP)]),
]

# Slice 5c: an application's roles that an unjoined service principal may add read as a list that
# may be short.
C_MARK_LINE = '            attrs[aid]["roles_unread"] = sorted({*attrs[aid]["roles_unread"], UNJOINED})\n'
C_IF = '        if any(attrs[s]["privileged_roles"] or attrs[s]["roles_unread"] for s in loose):\n' + C_MARK_LINE
C_SHORT = "        short = isinstance(why, list) and any(mark in why for mark in SHORT_MARKS)\n"
C_PATH_HOP = ('to = ["entra_application", "service_principal"]\n'
              'unless_edge = [{ edge = "represents", dir = "out" }]\n'
              'where = [{ attr = "privileged_roles", op = "nonempty" }]\n')

MUTANTS += [
    ("the unjoined mark never written", ENC, C_MARK_LINE, "            pass\n",
     [ET(C_UNDECIDED, c) for c in C_ROLE_CASES] + [ET(C_FIXTURE), ET(C_KEPT), ET(C_FINDINGS), ET(C_OWN, C_OWN_ROLE),
                                                    ET(R_MARKS)]),
    ("the unjoined mark replaces the marks of the application's service principals", ENC,
     '{*attrs[aid]["roles_unread"], UNJOINED}', "{UNJOINED}", [ET(C_KEPT), ET(R_MARKS)]),
    ("the unjoined mark on every application that holds a role", ENC, C_IF,
     '        if attrs[aid]["privileged_roles"] or any(attrs[s]["privileged_roles"] or attrs[s]["roles_unread"]'
     ' for s in loose):\n' + C_MARK_LINE,
     [ET(C_DECIDED, c) for c in C_CONTROLS] + [ET(C_OWN, "no-service-principal-it-may-be-holds-a-role")]
     + [ET("test_the_unjoined_mark_is_added_beside_the_mark_an_application_takes_past_five_levels")]),
    ("a list of roles with the unjoined mark never short", SCHEMA, S_ROLES_SHORT,
     "        return isinstance(marks, list) and DEEPER in marks\n", [ET(C_UNDECIDED, c) for c in C_ROLE_CASES]),
    ("an empty list with the unjoined mark read as known", SCHEMA, C_SHORT,
     "        short = isinstance(why, list) and DEEPER in why\n", [ET(C_EMPTY)]),
    ("the unjoined mark not one that may leave a list short", SCHEMA, "SHORT_MARKS = (DEEPER, UNJOINED, NOT_LISTED, UNREAD_GROUP)",
     "SHORT_MARKS = (DEEPER, NOT_LISTED, UNREAD_GROUP)", [ET(C_UNDECIDED, c) for c in C_ROLE_CASES] + [ET(C_EMPTY)]),
    ("the unjoined mark in other words", SCHEMA, 'UNJOINED = "unjoined service principal"', 'UNJOINED = "unjoined"',
     [ET(C_FIXTURE)]),
    ("a path rule reads the unjoined mark", V2 + "rules/paths.toml", C_PATH_HOP,
     C_PATH_HOP[:-2] + ', { attr = "roles_unread", op = "empty" }]\n', [ET(C_FINDINGS)]),
]

# The review of slice 5c: every unjoined service principal counts, wherever it is in the list; one
# whose only mark is a kept membership counts as one whose walk stopped past five levels does; and the
# mark is added beside the one an application takes past five levels, not in its place. A user's empty
# list past five levels is not known, as the other types' are (the line slice 5c changed).
C_USER_EMPTY = "test_a_users_empty_list_past_five_levels_is_not_known"
C_BESIDE = "test_the_unjoined_mark_is_added_beside_the_mark_an_application_takes_past_five_levels"
C_ORDER = "test_every_unjoined_service_principal_counts_not_only_the_first_in_the_list"
C_KEPT_LOOSE = "test_an_unjoined_service_principal_whose_list_rests_on_a_kept_membership_marks_the_applications"
C_ANY = 'if any(attrs[s]["privileged_roles"] or attrs[s]["roles_unread"] for s in loose):'

MUTANTS += [
    ("only the first unjoined service principal counts", ENC, C_ANY, C_ANY.replace("in loose)", "in loose[:1])"),
     [ET(C_ORDER)]),
    ("an unjoined service principal whose list rests only on a kept membership counts as holding none", ENC, C_ANY,
     'if any(attrs[s]["privileged_roles"] or DEEPER in attrs[s]["roles_unread"] for s in loose):', [ET(C_KEPT_LOOSE)]),
    ("the unjoined mark replaces the past-five-levels mark", ENC, '{*attrs[aid]["roles_unread"], UNJOINED}',
     '{*attrs[aid]["roles_unread"], UNJOINED} - {DEEPER}', [ET(C_BESIDE)]),
    ("a user's empty list past five levels read as known", SCHEMA, C_SHORT, C_SHORT[:-1] + ' and etype != "entra_user"\n',
     [ET(C_USER_EMPTY)]),
]

# Slice 5d: the service principals among a group's members, both file formats, and a group
# made without isAssignableToRole.
S5D_CAST = '    for m in _refs(ENTRA_ITEMS[3].format(group_id), f"{what} (service principals)"):\n'
S5D_ITEMS = '    *(_paged(re.escape(i).replace(re.escape("{}"), _GUID)) for i in ENTRA_ITEMS),\n'
S5D_ASSIGNABLE = '        assignable = False if g.get("isAssignableToRole") is None else \\\n'
MUTANTS += [
    ("the service principals among a group's members not read", EXPORT, S5D_CAST, "    for m in []:\n",
     [ET(E_CAST), ET(E_ROUNDTRIP), ET(E_BOTH), ET(E_CAST_PAGE), ET(E_CAST_HOSTILE)]),
    ("a call for the service principals among the members that failed read as no such member", EXPORT, S5D_CAST,
     "    try:\n"
     '        cast = _refs(ENTRA_ITEMS[3].format(group_id), f"{what} (service principals)")\n'
     "    except ExportError:\n"
     "        cast = []\n"
     "    for m in cast:\n",
     [ET(E_ONE, f"{a}-service-principal-members") for a in E_ANSWERS] + [ET(E_EITHER, "service-principal-call")]
     + [ET(E_CAST_NEXT, c) for c in ("another-cast", "other-host", "the-member-list")] + [ET(E_FORMS)]),
    ("a member list that failed read as no member when the second call answers", EXPORT,
     "    members = _refs(ENTRA_ITEMS[0].format(group_id), what)\n",
     "    try:\n"
     "        members = _refs(ENTRA_ITEMS[0].format(group_id), what)\n"
     "    except ExportError:\n"
     "        members = []\n",
     [ET(E_EITHER, "member-list")] + [ET(E_ONE, f"{a}-members") for a in E_ANSWERS]),
    ("a member of the second answer keeps the type that answer gives", EXPORT,
     '            members.append({"id": m["id"], "@odata.type": SERVICE_PRINCIPAL_TYPE})',
     '            members.append({"id": m["id"], "@odata.type": m.get("@odata.type", SERVICE_PRINCIPAL_TYPE)})',
     [ET(E_CAST_HOSTILE)]),
    ("a member of the second answer written with no type", EXPORT,
     '            members.append({"id": m["id"], "@odata.type": SERVICE_PRINCIPAL_TYPE})',
     '            members.append({"id": m["id"]})', [ET(E_CAST), ET(E_ROUNDTRIP)]),
    ("an ID in both member answers written twice", EXPORT, "        if m[\"id\"].lower() not in seen:\n", "        if True:\n",
     [ET(E_BOTH)]),
    ("an ID of the member list in capitals not matched in the second answer", EXPORT,
     '    seen = {m["id"].lower() for m in members}\n', '    seen = {m["id"] for m in members}\n', [ET(E_BOTH)]),
    ("an ID of the second answer in capitals not matched", EXPORT, "        if m[\"id\"].lower() not in seen:\n",
     "        if m[\"id\"] not in seen:\n", [ET(E_BOTH)]),
    ("an ID twice in the second answer, in two letter cases, written twice", EXPORT,
     '            seen.add(m["id"].lower())\n', '            seen.add(m["id"])\n', [ET(E_BOTH)]),
    ("the next page of the call for service principal members not on the list", EXPORT, S5D_ITEMS,
     '    *(_paged(re.escape(i).replace(re.escape("{}"), _GUID)) for i in ENTRA_ITEMS[:3]),\n'
     '    re.escape(ENTRA_ITEMS[3]).replace(re.escape("{}"), _GUID),\n', [ET(E_CAST_PAGE), ET(E_RUN)]),
    ("any cast after a member list allowed", EXPORT, S5D_ITEMS,
     '    *(_paged(re.escape(i).replace(re.escape("{}"), _GUID).replace("servicePrincipal", "[A-Za-z]+"))\n'
     "      for i in ENTRA_ITEMS),\n", [ET(E_RUN)]),
    ("a cast in any letter case allowed", EXPORT, "AZ_READS = tuple(re.compile(re.escape(GRAPH) + p) for p in (",
     "AZ_READS = tuple(re.compile(re.escape(GRAPH) + p, re.IGNORECASE) for p in (", [ET(E_RUN)]),
    ("the export says its file is a v1 file", EXPORT, 'ENTRA_FORMAT = "codeguardian.entra-export/v3"',
     'ENTRA_FORMAT = "codeguardian.entra-export/v1"', [ET(E_CAST), ET(E_ROUNDTRIP)]),
    # The collector.
    ("a file of a later format read", ENC, 'data.get("format") in FORMATS, "entra"',
     'str(data.get("format")).startswith("codeguardian.entra-export/v"), "entra"',
     [ET(E_MALFORMED, "a-later-format"), ET(E_MALFORMED, "not-the-format")]),
    ("a list that holds a format read as that format", ENC, 'data.get("format") in FORMATS, "entra"',
     'any(f in data.get("format", "") for f in FORMATS), "entra"', [ET(E_MALFORMED, "both-formats-in-a-list")]),
    ("a v1 file not read", ENC, "FORMATS = (FORMAT_V1, FORMAT_V2, FORMAT)\n", "FORMATS = (FORMAT_V2, FORMAT)\n",
     [ET(E_V1), ET(E_CAST), ET(E_SOURCE)]),
    ("a v2 file names each group that holds a role, as a v1 file does", ENC,
     '        elif held and data["format"] == FORMAT_V1:\n', "        elif held:\n",
     [ET(E_FIXTURE), ET(E_V1), ET(E_CAST)]),
    ("the source line of a v2 file says that member lists may leave out service principals", ENC,
     "    return list(NEVER_READ) + (list(NEVER_READ_V1) if data[\"format\"] == FORMAT_V1 else [])",
     "    return list(NEVER_READ) + list(NEVER_READ_V1)", [ET(E_SOURCE)]),
    ("a group made without isAssignableToRole read as not known", ENC, S5D_ASSIGNABLE, "        assignable = \\\n",
     [ET(E_ASSIGNABLE, "null"), ET(E_ASSIGNABLE, "absent")]),
    ("any isAssignableToRole that is not a boolean read as not role-assignable", ENC, S5D_ASSIGNABLE,
     '        assignable = False if not isinstance(g.get("isAssignableToRole"), bool) else \\\n',
     [ET(E_ASSIGNABLE, "text")]),
    ("a role-assignable group read as not role-assignable", ENC, S5D_ASSIGNABLE,
     '        assignable = False if g.get("isAssignableToRole") is not None else \\\n',
     [ET(E_ASSIGNABLE, "true")]),
]

# The review of slice 5d: two controls that had no test.
E_BOTH_TYPE = "test_an_id_in_both_member_answers_keeps_the_type_the_member_list_gives"
S5D_SEEN = '        if m["id"].lower() not in seen:\n'
MUTANTS += [
    ("an empty text or 0 in isAssignableToRole read as not role-assignable", ENC, S5D_ASSIGNABLE,
     '        assignable = False if not g.get("isAssignableToRole") else \\\n',
     [ET(E_ASSIGNABLE, "empty-text"), ET(E_ASSIGNABLE, "zero")]),
    ("an ID the member list gives another type written again as a service principal", EXPORT,
     '    seen = {m["id"].lower() for m in members}\n',
     '    seen = {m["id"].lower() for m in members if m.get("@odata.type") == SERVICE_PRINCIPAL_TYPE}\n',
     [ET(E_BOTH_TYPE)]),
    ("an ID in both member answers takes the type of the second", EXPORT, S5D_SEEN,
     '        if m["id"].lower() in seen:\n'
     "            for x in members:\n"
     '                if x["id"].lower() == m["id"].lower():\n'
     '                    x["@odata.type"] = SERVICE_PRINCIPAL_TYPE\n' + S5D_SEEN, [ET(E_BOTH_TYPE)]),
]

# Slice 6b: a filter on a mark that an entity lacks. The seven marks are in UNK_ENTRIES above.
S6B_MISSING = "test_a_filter_on_a_mark_that_an_entity_lacks_marks_the_row_and_exits_2"
MUTANTS += [
    ("a secrets_unread that an application lacks read as known", SCHEMA,
     '    ("entra_application", "secrets_unread"): None,\n', "", [ET(S6B_MISSING, "secrets-unread")]),
    ("a roles_unread that a service principal lacks read as known", SCHEMA,
     '    ("service_principal", "roles_unread"): None,\n', "", [ET(S6B_MISSING, "roles-unread")]),
    ("a members_unread that a group lacks read as known", SCHEMA,
     '    ("entra_group", "members_unread"): None,\n', "", [ET(S6B_MISSING, "members-unread")]),
    ("a tenant with no mfa_kept read as not known", SCHEMA,
     '    ("entra_application", "github_trust_outside"): None,\n}',
     '    ("entra_application", "github_trust_outside"): None,\n    ("entra_tenant", "mfa_kept"): None,\n}',
     [ET("test_a_filter_on_mfa_kept_on_a_tenant_without_it_is_not_marked")]),
    ("a row marked for a mark the query does not filter on", ASKS,
     '    held = {c["attr"] for c in q["where"] if undecided(q["find"], c, attrs)}',
     '    held = {c["attr"] for c in q["where"] if undecided(q["find"], c, attrs)} | {\n'
     '        a for t, a in UNKNOWN_ATTRS if t == q["find"] and a.endswith("_unread") and not_known(t, a, attrs)}',
     [ET("test_a_query_that_does_not_filter_on_a_mark_reads_an_entity_without_it_as_before")]),
]

# Review of slice 6b: four controls with no test. A missing mark under eq, which None never
# equals; a mark written True or naming why, which is known; a repository whose missing mark no
# filter names.
S6B_HELD = '    held = {c["attr"] for c in q["where"] if undecided(q["find"], c, attrs)}'
S6B_NK = "    when, value = UNKNOWN_ATTRS[(etype, attr)], attrs.get(attr)\n"
S6B_WRITTEN = "test_a_mark_the_collector_wrote_reads_as_written_whatever_it_holds"
MUTANTS += [
    *((f"a {mark} that {kind} lacks read as known under eq", ASKS, S6B_HELD,
       S6B_HELD[:-1] + f' and not (c["attr"] == "{mark}" and c["op"] == "eq")}}', [ET(S6B_MISSING, case)])
      for mark, kind, case in (("secrets_unread", "an application", "secrets-unread-eq"),
                               ("roles_unread", "a service principal", "roles-unread-eq"),
                               ("members_unread", "a group", "members-unread-eq"))),
    ("a secrets_unread written True read as not known", SCHEMA,
     'KEPT_ATTRS = {("entra_tenant", "mfa_tenant_wide"): "mfa_kept"}',
     'KEPT_ATTRS = {("entra_tenant", "mfa_tenant_wide"): "mfa_kept", ("entra_application", "secrets_unread"): "secrets_unread"}',
     [ET(S6B_WRITTEN, "secrets-unread-true")]),
    ("a roles_unread written with a mark in it read as not known", SCHEMA, S6B_NK,
     '    if attr == "roles_unread" and attrs.get(attr):\n        return True\n' + S6B_NK,
     [ET(S6B_WRITTEN, "roles-unread-named")]),
    ("a row of a repository marked for a missing unread_parts the query does not filter on", ASKS, S6B_HELD,
     S6B_HELD + ' | {\n        a for t, a in UNKNOWN_ATTRS if t == q["find"] and a == "unread_parts" and not_known(t, a, attrs)}',
     [GT("test_a_query_that_does_not_filter_on_unread_parts_reads_a_repository_without_it_as_before")]),
]

# Slice 6c: a role assignment whose definition the snapshot does not list.
L_ASKS = "test_an_assignment_of_a_role_definition_not_listed_marks_the_row_and_exits_2"
L_ASK_CASES = ("service-principals-empty", "service-principals-nonempty", "applications-one-role")
L_BESIDE = "test_a_list_that_names_a_role_beside_an_assignment_not_listed_is_known_to_nonempty_and_not_to_eq"
L_CARRIED = "test_the_not_listed_mark_is_carried_to_members_and_to_an_application"
L_INSIDE = "test_a_group_with_an_assignment_not_listed_marks_a_member_of_a_group_inside_it"
L_NO_MARK = "test_an_assignment_not_listed_that_adds_no_mark"
L_FINDINGS = "test_findings_are_the_same_with_and_without_the_not_listed_mark"
L_UNLISTED = "            if scope == TENANT_SCOPE and pid in kinds:\n                unlisted.add(entity_id(kinds[pid], pid))\n"
L_OWN = "        why = {NOT_LISTED} if eid in unlisted else set()\n"
L_GROUP = "                if g in unlisted:\n                    why.add(NOT_LISTED)\n"
L_NOTE = ('            tenant_notes.append(f"a role assignment of principal {pid} names the role definition {did}, which the"\n'
          '                                " snapshot does not list; who holds that role is not known")\n'
          "            # Tenant-wide")
MUTANTS += [
    ("an assignment of a role definition not listed gives the principal no mark", ENC, L_UNLISTED, "",
     [*(ET(L_ASKS, c) for c in L_ASK_CASES), ET(L_BESIDE), ET(L_CARRIED), ET(L_INSIDE), ET(L_FINDINGS),
      *(ET(L_NO_MARK, c) for c in ("another-scope", "a-principal-not-in-the-snapshot", "an-application"))]),
    ("an assignment not listed at another scope marks the principal", ENC, L_UNLISTED,
     "            if pid in kinds:\n                unlisted.add(entity_id(kinds[pid], pid))\n",
     [ET(L_NO_MARK, "another-scope"), ET(L_FINDINGS)]),
    ("an assignment not listed of a principal not in the snapshot looked up", ENC, L_UNLISTED,
     "            if scope == TENANT_SCOPE:\n                unlisted.add(entity_id(kinds[pid], pid))\n",
     [ET(L_NO_MARK, "a-principal-not-in-the-snapshot")]),
    ("a principal's own assignment not listed not named in roles_unread", ENC, L_OWN, "        why = set()\n",
     [*(ET(L_ASKS, c) for c in L_ASK_CASES), ET(L_BESIDE)]),
    ("the not-listed mark of a group not carried to its members", ENC, L_GROUP,
     "                if g in unlisted:\n                    pass\n", [ET(L_CARRIED), ET(L_INSIDE)]),
    ("the not-listed mark carried from the first group only", ENC, L_GROUP,
     "                if g in unlisted and g in parents.get(eid, ()):\n                    why.add(NOT_LISTED)\n",
     [ET(L_INSIDE)]),
    ("the not-listed mark given to every principal", ENC, L_OWN, "        why = {NOT_LISTED} if unlisted else set()\n",
     [ET(L_CARRIED), ET(L_NO_MARK, "another-scope")]),
    ("the not-listed mark not one that may leave a list short", SCHEMA, "SHORT_MARKS = (DEEPER, UNJOINED, NOT_LISTED, UNREAD_GROUP)",
     "SHORT_MARKS = (DEEPER, UNJOINED, UNREAD_GROUP)", [*(ET(L_ASKS, c) for c in L_ASK_CASES[:2]), ET(L_BESIDE)]),
    ("the not-listed mark in other words", SCHEMA, 'NOT_LISTED = "role definition not listed"',
     'NOT_LISTED = "role definition not in the snapshot"', [ET(R_TABLES)]),
    ("an assignment not listed leaves a second note, in other words, on the principal", ENC, L_UNLISTED,
     L_UNLISTED + '                notes[entity_id(kinds[pid], pid)].append("it holds a role the snapshot does not list")\n',
     [ET(L_FINDINGS), ET("test_a_path_from_an_owner_with_a_role_definition_not_listed_notes_that_it_may_hold_a_role")]),
    ("the tenant does not name an assignment not listed", ENC, L_NOTE, "            # Tenant-wide",
     [ET(L_CARRIED), ET(L_FINDINGS), ET(L_NO_MARK, "an-application")]),
]

# Review of slice 6c: two controls with no test. The ID of an assignment not listed read as it
# is written; a group whose members could not be read, with such an assignment.
L_CASE = "test_an_assignment_not_listed_marks_its_principal_whatever_the_case_of_its_id"
L_KEPT = "test_a_group_whose_members_could_not_be_read_keeps_its_not_listed_mark_and_carries_it"
MUTANTS += [
    ("an assignment not listed looked up by its principalId as written", ENC, L_UNLISTED,
     L_UNLISTED.replace("entity_id(kinds[pid], pid)", 'entity_id(kinds[pid], a["principalId"])'), [ET(L_CASE)]),
    ("the not-listed mark of a group whose members could not be read not carried", ENC, L_GROUP,
     L_GROUP.replace("if g in unlisted:", "if g in unlisted and g not in kept:"), [ET(L_KEPT)]),
    ("a group whose members could not be read not marked for its own assignment not listed", ENC, L_OWN,
     L_OWN.replace("if eid in unlisted", "if eid in unlisted and eid not in kept"), [ET(L_KEPT)]),
]

# Slice 6: the trust from a GitHub Actions workflow to an Entra ID application. The two
# not-known attrs are in UNK_ENTRIES above.
FED = V2 + "federation.py"
F_FIXTURE = "test_fixture_credentials_open_path_entra_002_on_each_case_and_not_on_its_control"
F_NO_ROLE = "test_the_same_trust_to_an_application_that_holds_no_privileged_role_opens_no_path"
F_SUBJECT = "test_a_federated_credential_subject_is_read_as_a_trust_subject_of_slice_4"
F_SUBJECTS = ("a-tag", "another-branch", "another-letter-case", "default-branch-with-a-check",
              "default-branch-with-no-check", "environment-that-does-not-exist", "environment-with-no-rule",
              "environment-with-reviewers", "pull-request", "pull-request-with-a-hyphen")
F_WILD = "test_a_subject_with_a_wildcard_is_read_as_text_and_admits_nothing"
F_SLASH = "test_the_issuer_with_a_slash_at_its_end_is_read_as_githubs"
F_ISSUER = "test_a_credential_of_another_issuer_is_kept_and_noted_and_makes_no_edge"
F_ISSUERS = ("a-github-enterprise-server", "a-github-tenant-on-ghe-com", "a-kubernetes-cluster", "gitlab",
             "githubs-in-another-case", "githubs-with-a-path-and-a-slash", "githubs-with-two-path-parts",
             "githubs-without-its-scheme", "two-slashes")
F_ENTERPRISE = "test_githubs_issuer_for_an_enterprise_keeps_the_edge_and_an_open_gate_becomes_not_evaluated"
F_AUD = "test_another_audience_keeps_the_edge_and_an_open_gate_becomes_not_evaluated"
F_AUDS = ("another", "another-case", "none", "two")
F_AUD_CLOSED = "test_another_audience_does_not_open_a_closed_gate"
F_BLIND = "test_a_credential_with_no_subject_is_not_refused_and_every_repository_gets_an_edge_not_evaluated"
F_BLINDS = ("null", "no-key")
F_BESIDE = "test_a_credential_with_no_subject_beside_one_that_was_read"
F_FORM = "test_a_subject_in_another_form_marks_every_repository_as_slice_4_does"
F_OUTSIDE = "test_a_repository_the_github_model_does_not_hold_makes_no_edge_and_is_named"
F_OUTSIDES = ("a-repository-not-in-the-model", "a-repository-of-another-owner")
F_NEVER = "test_what_a_trust_admits_outside_the_model_is_not_known_while_github_never_ran"
F_RESTS = "test_an_edge_to_an_application_rests_on_the_entra_and_github_collectors"
F_KEEP = "test_credentials_that_could_not_be_read_keep_the_edges_they_last_gave_not_evaluated"
F_GONE = "test_an_edge_kept_from_credentials_not_read_goes_when_its_repository_does"
F_NEVER_READ = "test_credentials_that_could_not_be_read_and_were_never_read_give_no_edge"
F_OLD = "test_a_file_written_before_slice_6_holds_no_credentials_and_keeps_the_edges_not_evaluated"
F_ORDER = "test_edges_to_applications_follow_both_sources_in_either_order"
F_HOSTILE = "test_hostile_text_in_a_federated_credential_forges_no_line"
F_CALL = "test_federated_credentials_are_read_by_their_own_call_and_cut_to_four_fields"
F_FAILS = "test_a_federated_credentials_call_that_fails_is_that_applications_error_and_the_export_goes_on"
F_FAIL_CASES = ("403", "an-entry-not-an-object", "next-link-to-another-application", "next-link-to-the-owners",
                "no-value-list", "not-json")
F_PAGE = "test_next_page_of_the_federated_credentials_call_is_followed_as_the_same_call"
F_RUN = "test_run_refuses_a_federated_credentials_call_that_is_not_the_listed_form"
F_STATEMENT = ('        trust.append({"statement": c["name"], "effect": "Allow", "groups": [["StringEquals", [c["subject"]]]],\n'
               '                      "not_evaluated": narrowed})\n')
F_NO_SUBJECT = ('            trust.append({"statement": c["name"], "effect": "Allow", "groups": [], "not_evaluated": [blind, *narrowed],\n'
                '                          "outside": f"any repository ({label} has no subject)"})\n')
F_ISSUER_TEST = '        if c["issuer"] not in ISSUERS and not slug:\n'
F_AUDIENCE_TEST = '        if c["audiences"] != [AUDIENCE]:\n'
F_BLIND_GATE = '    return {**attrs, "gate": oidc.OPEN if attrs["gate"] == oidc.OPEN else NOT_EVALUATED,\n'
F_UNREAD_EDGE = '    return {**attrs, "gate": NOT_EVALUATED, "reasons": [], "closed_by": [],\n'
F_ENTRY = ('                need(isinstance(c, dict) and isinstance(c.get("name"), str) and isinstance(c.get("issuer"), str)\n'
           '                     and _strings(c.get("audiences")) and (c.get("subject") is None or isinstance(c["subject"], str)),\n')
F_NOT_READ = ('                     " last linked, not evaluated")\n'
              '            return {"federated_credentials": None, "github_trust": None}\n')
F_UNREAD_LINK = ('                admits = [(e["src"], federation.unread(e["attrs"], app["attrs"].get("name")))\n'
                 '                          for e in self.store.edges(app["id"], "deploys_to", "in") if self.store.entity(e["src"])]\n')
F_HOP = ('to = "entra_application"\nedge_where = [{ attr = "gate", op = "ne", value = "closed" }]\n'
         'where = [{ attr = "privileged_roles", op = "nonempty" }]\n')
F_PART = '        e["federated_credentials"] = _entra_part(lambda: _federated(e["application"]["id"], what))\n'


def _entry(old, new):
    """The check of one federated credential in a file, with one part of it changed."""
    assert F_ENTRY.count(old) == 1
    return F_ENTRY.replace(old, new)


MUTANTS += [
    # federation.py: which credentials are GitHub's, and what each admits.
    ("a credential of GitHub's issuer makes no trust statement", FED, F_STATEMENT, "",
     [*(ET(F_SUBJECT, c) for c in F_SUBJECTS), ET(F_FIXTURE), ET(F_FORM), ET(F_SLASH), ET(F_ORDER)]),
    ("a credential's subject read as a pattern", FED, '"groups": [["StringEquals", [c["subject"]]]],',
     '"groups": [["StringLike", [c["subject"]]]],', [ET(F_WILD), ET(F_SUBJECT, "pull-request")]),
    ("a credential of another issuer read as GitHub's", FED, F_ISSUER_TEST, "        if False:\n",
     [ET(F_ISSUER, c) for c in F_ISSUERS]),
    ("an issuer compared without regard to letter case", FED, F_ISSUER_TEST,
     '        if c["issuer"].lower() not in ISSUERS and not slug:\n', [ET(F_ISSUER, "githubs-in-another-case")]),
    ("an issuer that starts with GitHub's read as GitHub's", FED, F_ISSUER_TEST,
     '        if not c["issuer"].startswith(ISSUER):\n',
     [ET(F_ISSUER, "githubs-with-two-path-parts"), ET(F_ISSUER, "githubs-with-a-path-and-a-slash"),
      ET(F_ISSUER, "two-slashes")]),
    ("GitHub's issuer with any path read as an enterprise's", FED,
     'ENTERPRISE = re.compile(re.escape(ISSUER) + r"/([A-Za-z0-9][A-Za-z0-9-]{0,99})")',
     'ENTERPRISE = re.compile(re.escape(ISSUER) + r"/(.+)")',
     [ET(F_ISSUER, "githubs-with-two-path-parts"), ET(F_ISSUER, "githubs-with-a-path-and-a-slash")]),
    ("GitHub's issuer for an enterprise read as another issuer", FED,
     '        slug = ENTERPRISE.fullmatch(c["issuer"])\n', "        slug = None\n", [ET(F_ENTERPRISE)]),
    ("GitHub's issuer for an enterprise read as the default issuer", FED,
     "        narrowed = []\n        if slug:\n", "        narrowed = []\n        if False:\n", [ET(F_ENTERPRISE)]),
    ("an issuer that ends in GitHub's host read as GitHub's", FED, F_ISSUER_TEST,
     '        if not c["issuer"].rstrip("/").endswith(oidc.ISSUER):\n',
     [ET(F_ISSUER, "githubs-without-its-scheme"), ET(F_ISSUER, "two-slashes")]),
    ("the issuer with a slash at its end not read as GitHub's", FED, 'ISSUERS = (ISSUER, ISSUER + "/")',
     "ISSUERS = (ISSUER,)", [ET(F_SLASH)]),
    ("a credential of another issuer not noted", FED,
     '            notes.append(f"{label}: its issuer {_quoted(c[\'issuer\'])} is not the issuer of GitHub.com, so who it"\n'
     '                         " admits was not evaluated")\n', "", [ET(F_ISSUER, c) for c in F_ISSUERS]),
    ("another audience read as the audience", FED, F_AUDIENCE_TEST, "        if False:\n",
     [*(ET(F_AUD, c) for c in F_AUDS), ET(F_AUD_CLOSED)]),
    ("an audience compared without regard to letter case", FED, F_AUDIENCE_TEST,
     '        if [a.lower() for a in c["audiences"]] != [AUDIENCE.lower()]:\n', [ET(F_AUD, "another-case")]),
    ("the audience among others read as the audience alone", FED, F_AUDIENCE_TEST,
     '        if AUDIENCE not in c["audiences"]:\n', [ET(F_AUD, "two")]),
    ("no audience read as the audience", FED, F_AUDIENCE_TEST,
     '        if c["audiences"] and c["audiences"] != [AUDIENCE]:\n', [ET(F_AUD, "none")]),
    ("a credential with another audience admits nothing", FED, '        if c.get("subject") is None:\n',
     '        if narrowed:\n            notes += narrowed\n            continue\n        if c.get("subject") is None:\n',
     [ET(F_AUD, "another"), ET(F_AUD_CLOSED)]),
    ("another audience not carried to the edge", FED, '                      "not_evaluated": narrowed})\n',
     '                      "not_evaluated": []})\n', [*(ET(F_AUD, c) for c in F_AUDS), ET(F_AUD_CLOSED)]),
    ("another audience not noted on the application", FED, "        notes += narrowed\n    return trust, notes",
     "    return trust, notes", [ET(F_AUD, "another")]),
    ("a credential with no subject makes no trust statement", FED, F_NO_SUBJECT, "",
     [*(ET(F_BLIND, c) for c in F_BLINDS), ET(F_BESIDE)]),
    ("a credential with no subject gives an edge only to a repository another subject names", FED,
     "    if not blind:\n        return attrs\n", "    if not blind or attrs is None:\n        return attrs\n",
     [*(ET(F_BLIND, c) for c in F_BLINDS), ET(F_BESIDE)]),
    ("a credential with no subject leaves a closed gate closed", FED, F_BLIND_GATE,
     '    return {**attrs, "gate": attrs["gate"],\n', [ET(F_BESIDE)]),
    ("a credential with no subject makes an open gate not evaluated", FED, F_BLIND_GATE,
     '    return {**attrs, "gate": NOT_EVALUATED,\n', [ET(F_BESIDE)]),
    ("the edge does not say that a credential has no subject", FED,
     '            "not_evaluated": sorted({*attrs["not_evaluated"], *blind})}',
     '            "not_evaluated": attrs["not_evaluated"]}', [*(ET(F_BLIND, c) for c in F_BLINDS), ET(F_BESIDE)]),
    ("a credential with no subject adds no trigger to the edge", FED,
     '            "triggers": attrs["triggers"] + [t for t in (OTHER,) if t not in attrs["triggers"]],\n',
     '            "triggers": attrs["triggers"],\n', [*(ET(F_BLIND, c) for c in F_BLINDS), ET(F_BESIDE)]),
    ("what a credential with no subject admits outside the model not named", FED,
     ', *(st["outside"] for st in trust if st["groups"] == [])})', "})", [ET(F_BLIND, c) for c in F_BLINDS]),
    ("the application does not note a credential with no subject", FED, "            notes += [blind, *narrowed]\n",
     "            notes += narrowed\n", [ET(F_BLIND, c) for c in F_BLINDS]),
    ("what a trust admits outside the model taken from credentials with no subject only", FED,
     "    return sorted({*oidc.outside(trust, repos, accounts), *(", "    return sorted({*(",
     [ET(F_FORM), *(ET(F_OUTSIDE, c) for c in F_OUTSIDES)]),
    ("an edge kept from credentials not read keeps its gate", FED, F_UNREAD_EDGE,
     '    return {**attrs, "reasons": [], "closed_by": [],\n', [ET(F_KEEP), ET(F_OLD, "v1"), ET(F_OLD, "v2")]),
    ("an edge kept from credentials not read keeps a closed gate", FED, F_UNREAD_EDGE,
     '    return {**attrs, "gate": attrs["gate"] if attrs["gate"] == oidc.CLOSED else NOT_EVALUATED, "reasons": [],'
     ' "closed_by": [],\n', [ET(F_OLD, "v1"), ET(F_OLD, "v2")]),
    ("an edge kept from credentials not read keeps its reasons", FED, F_UNREAD_EDGE,
     '    return {**attrs, "gate": NOT_EVALUATED, "closed_by": [],\n', [ET(F_KEEP)]),
    ("an edge kept from credentials not read keeps the gate of each trigger", FED,
     '            "triggers": [{**t, "gate": NOT_EVALUATED} for t in attrs.get("triggers") or []],\n', "", [ET(F_KEEP)]),
    ("an edge kept from credentials not read does not say so", FED,
     '            "not_evaluated": sorted({*(attrs.get("not_evaluated") or []), note})}',
     '            "not_evaluated": attrs.get("not_evaluated") or []}', [ET(F_KEEP)]),
    ("a credential's name not cut in a note", FED, "NAME_LIMIT, VALUE_LIMIT = 120, 200", "NAME_LIMIT, VALUE_LIMIT = 12000, 200",
     [ET(F_HOSTILE)]),
    ("a credential's issuer not cut in a note", FED, "NAME_LIMIT, VALUE_LIMIT = 120, 200", "NAME_LIMIT, VALUE_LIMIT = 120, 20000",
     [ET(F_HOSTILE)]),
    # The collector: the file's format, what a credential must be, and what it keeps.
    ("a v2 file not read", ENC, "FORMATS = (FORMAT_V1, FORMAT_V2, FORMAT)\n", "FORMATS = (FORMAT_V1, FORMAT)\n",
     [ET(E_V1), ET(F_OLD, "v2")]),
    ("a file written before slice 6 read as holding no credentials", ENC,
     '        creds = e["federated_credentials"] if data["format"] == FORMAT else None\n',
     '        creds = e["federated_credentials"] if data["format"] == FORMAT else []\n', [ET(F_OLD, "v1"), ET(F_OLD, "v2")]),
    ("the source line of a v3 file says that federated credentials were not read", ENC,
     '        + (list(NEVER_READ_BEFORE_V3) if data["format"] != FORMAT else [])', "        + list(NEVER_READ_BEFORE_V3)",
     [ET(E_SOURCE)]),
    ("the source line of an older file does not say that federated credentials were not read", ENC,
     ' \\\n        + (list(NEVER_READ_BEFORE_V3) if data["format"] != FORMAT else [])', "", [ET(E_SOURCE)]),
    ("the source line does not say that the federated credentials of managed identities are not read", ENC,
     '    "federated identity credentials of managed identities (Azure Resource Manager, not Microsoft Graph)",\n', "",
     [ET(E_SOURCE)]),
    ("a v3 file with no federated credentials for an application read", ENC,
     '            need("federated_credentials" in e, "entra", f"{what} are not in the file")\n'
     '            creds = e["federated_credentials"]\n', '            creds = e.get("federated_credentials", [])\n',
     [ET(E_MALFORMED, "federated-credentials-missing")]),
    ("federated credentials that are neither a list nor an error read", ENC,
     '            need(_error(creds) or isinstance(creds, list), "entra", f"{what} must be a list or an error")\n'
     "            for c in () if _error(creds) else creds:\n",
     "            for c in creds if isinstance(creds, list) else ():\n",
     [ET(E_MALFORMED, "federated-credentials-an-object"), ET(E_MALFORMED, "federated-credentials-an-error-and-more")]),
    ("a federated credential that is not an object read", ENC, F_ENTRY, _entry("isinstance(c, dict) and ", ""),
     [ET(E_MALFORMED, "a-federated-credential-not-an-object")]),
    ("a federated credential whose name is not text read", ENC, F_ENTRY, _entry('isinstance(c.get("name"), str) and ', ""),
     [ET(E_MALFORMED, "a-federated-credential-name-not-text")]),
    ("a federated credential with no issuer read", ENC, F_ENTRY, _entry(' and isinstance(c.get("issuer"), str)', ""),
     [ET(E_MALFORMED, "a-federated-credential-with-no-issuer")]),
    ("a federated credential whose audiences are a text read", ENC, F_ENTRY,
     _entry('_strings(c.get("audiences"))', 'isinstance(c.get("audiences"), (list, str))'),
     [ET(E_MALFORMED, "a-federated-credential-audiences-a-text")]),
    ("a federated credential with an audience that is not text read", ENC, F_ENTRY,
     _entry('_strings(c.get("audiences"))', 'isinstance(c.get("audiences"), list)'),
     [ET(E_MALFORMED, "a-federated-credential-audience-not-text")]),
    ("a federated credential whose subject is not text read", ENC, F_ENTRY,
     _entry(' and (c.get("subject") is None or isinstance(c["subject"], str))', ""),
     [ET(E_MALFORMED, "a-federated-credential-subject-a-list")]),
    ("a federated credential with no subject refused", ENC, F_ENTRY,
     _entry('(c.get("subject") is None or isinstance(c["subject"], str))', 'isinstance(c.get("subject"), str)'),
     [*(ET(F_BLIND, c) for c in F_BLINDS), ET(F_BESIDE)]),
    ("a federated credential with no subject key refused", ENC, F_ENTRY,
     _entry('(c.get("subject") is None or', '("subject" in c and c["subject"] is None or'), [ET(F_BLIND, "no-key")]),
    ("federated credentials that could not be read read as none", ENC, F_NOT_READ,
     '                     " last linked, not evaluated")\n'
     '            return {"federated_credentials": [], "github_trust": []}\n',
     [ET(F_KEEP), ET(F_NEVER_READ), *(ET(F_FAILS, c) for c in F_FAIL_CASES)]),
    ("federated credentials that could not be read not noted on the application", ENC,
     '            n.append(f"its federated credentials: not read ({_code(creds)}); the model keeps the deploys_to edges it"\n'
     + F_NOT_READ, '            return {"federated_credentials": None, "github_trust": None}\n',
     [ET(F_KEEP), ET(F_NEVER_READ), ET(F_FAILS, "403")]),
    ("what the collector does not evaluate of a credential not noted on the application", ENC,
     "        n.extend(unevaluated)\n", "", [ET(F_ISSUER, "gitlab"), ET(F_AUD, "another"), ET(F_BLIND, "null")]),
    ("a federated credential kept as the file gave it", ENC,
     '[{k: c.get(k) for k in ("name", "issuer", "subject", "audiences")}\n'
     "                                          for c in creds]", "[dict(c) for c in creds]", [ET(F_BLIND, "no-key")]),
    ("federated credentials not kept on the application", ENC,
     '[{k: c.get(k) for k in ("name", "issuer", "subject", "audiences")}\n'
     "                                          for c in creds]", "[]", [ET(F_ISSUER, "gitlab"), ET(F_BLIND, "null")]),
    # The pipeline: the edges and what the trust admits outside the model.
    ("an edge to an application not kept from the sweep", PL,
     '"link", entra_at)\n                keep.add(xid)\n                if changed:',
     '"link", entra_at)\n                if changed:', [ET(F_FIXTURE), ET(F_KEEP), ET(F_ORDER)]),
    ("an edge to an application dated without the Entra ID snapshot", PL,
     "        entra_at = self._link_time(at, (entra_collector.SOURCE,))", "        entra_at = at", [ET(F_ORDER)]),
    ("credentials that are not read drop the edges they last gave", PL, F_UNREAD_LINK, "                admits = []\n",
     [ET(F_KEEP), ET(F_GONE), ET(F_OLD, "v1"), ET(F_OLD, "v2")]),
    ("an edge kept to an application from a repository the model no longer holds", PL,
     ' if self.store.entity(e["src"])]\n', "]\n", [ET(F_GONE)]),
    ("what credentials that are not read admit outside the model read as nothing", PL,
     "                outside = None\n            else:", "                outside = []\n            else:",
     [ET(F_KEEP), ET(F_OLD, "v1"), ET(F_OLD, "v2")]),
    ("what an application's trust admits outside the model read with no GitHub state", PL,
     " if accounts or trust == [] else None", "", [ET(F_NEVER)]),
    ("an application with no GitHub credential reads as not known with no GitHub state", PL,
     " if accounts or trust == [] else None", " if accounts else None", [ET(F_NEVER)]),
    ("what an application's trust admits outside the model not written", PL,
     '{**app["attrs"], "github_trust_outside": outside}', '{**app["attrs"], "github_trust_outside": []}',
     [*(ET(F_OUTSIDE, c) for c in F_OUTSIDES), ET(F_BLIND, "null"), ET(F_NEVER)]),
    ("an environment's protection not read for an edge to an application", PL,
     'federation.edge(trust, r, environments[r["id"]])', "federation.edge(trust, r)",
     [ET(F_SUBJECT, "environment-with-reviewers")]),
    # The schema and the rules.
    ("deploys_to to an application not declared", SCHEMA,
     '(("repository", "iam_role"), ("repository", "entra_application"))),', '(("repository", "iam_role"),)),',
     [ET(F_FIXTURE)]),
    ("an edge to an application rests on the AWS collector", SCHEMA,
     '    ("deploys_to", "repository", "entra_application"): ("entra.state", "github.state"),\n', "", [ET(F_RESTS)]),
    ("an edge to an application does not rest on the Entra ID collector", SCHEMA,
     '    ("deploys_to", "repository", "entra_application"): ("entra.state", "github.state"),',
     '    ("deploys_to", "repository", "entra_application"): ("github.state",),', [ET(F_RESTS)]),
    ("a walk to one type rests on the collectors of every type its edge reaches", ASKS,
     '        end = 1 if s["dir"] == "out" else 0\n        pairs = [p for p in pairs if p[end] in far]\n', "",
     [ET(F_RESTS)]),
    ("an edge to a role rests on the Entra ID collector", SCHEMA, '    "deploys_to": ("aws.state", "github.state"),',
     '    "deploys_to": ("aws.state", "github.state", "entra.state"),', [ET(F_RESTS)]),
    ("a filter on what an application's trust admits outside the model does not rest on GitHub", SCHEMA,
     '    ("entra_application", "github_trust_outside"): ("github.state",),\n', "", [ET(F_NEVER)]),
    ("a finding does not say what an application's trust admits outside the model", SCHEMA,
     '    ("entra_application", "github_trust_outside"): "its federated credentials admit GitHub Actions of ",\n', "",
     [*(ET(F_OUTSIDE, c) for c in F_OUTSIDES), ET(F_BLIND, "null")]),
    ("PATH-ENTRA-002 opens on a closed gate", V2 + "rules/paths.toml", F_HOP,
     'to = "entra_application"\nwhere = [{ attr = "privileged_roles", op = "nonempty" }]\n',
     [ET(F_FIXTURE), ET(F_SUBJECT, "default-branch-with-a-check"), ET(F_SUBJECT, "environment-with-reviewers"),
      ET(F_AUD_CLOSED)]),
    ("PATH-ENTRA-002 opens on an application that holds no privileged role", V2 + "rules/paths.toml", F_HOP,
     'to = "entra_application"\nedge_where = [{ attr = "gate", op = "ne", value = "closed" }]\n', [ET(F_NO_ROLE)]),
    ("PATH-ENTRA-002 below critical", V2 + "rules/paths.toml",
     'id = "PATH-ENTRA-002"\nversion = 1\nkind = "path"\nseverity = "critical"',
     'id = "PATH-ENTRA-002"\nversion = 1\nkind = "path"\nseverity = "high"', [ET(F_FIXTURE)]),
    ("POST-ENTRA-006 fires on an application whose trust admits nothing outside the model", V2 + "rules/posture.toml",
     'entity = "entra_application"\nwhere = [{ attr = "github_trust_outside", op = "nonempty" }]',
     'entity = "entra_application"\nwhere = [{ attr = "github_trust_outside", op = "empty" }]',
     [ET(F_FIXTURE), *(ET(F_OUTSIDE, c) for c in F_OUTSIDES)]),
    ("POST-ENTRA-006 below medium", V2 + "rules/posture.toml",
     'id = "POST-ENTRA-006"\nversion = 1\nkind = "posture"\nseverity = "medium"',
     'id = "POST-ENTRA-006"\nversion = 1\nkind = "posture"\nseverity = "low"', [ET(F_OUTSIDE, c) for c in F_OUTSIDES]),
    # The export: its call, what it keeps, and what a failure becomes.
    ("the export says its file is a v2 file", EXPORT, 'ENTRA_FORMAT = "codeguardian.entra-export/v3"',
     'ENTRA_FORMAT = "codeguardian.entra-export/v2"', [ET(F_CALL), ET(E_ROUNDTRIP)]),
    ("the export keeps the description of a federated credential", EXPORT,
     'FEDERATED_KEYS = ("name", "issuer", "subject", "audiences")',
     'FEDERATED_KEYS = ("name", "issuer", "subject", "audiences", "description")', [ET(F_CALL)]),
    ("the export keeps the claims expression of a federated credential", EXPORT,
     'FEDERATED_KEYS = ("name", "issuer", "subject", "audiences")',
     'FEDERATED_KEYS = ("name", "issuer", "subject", "audiences", "claimsMatchingExpression")', [ET(F_CALL)]),
    ("a federated credentials call that fails stops the export", EXPORT, F_PART,
     '        e["federated_credentials"] = _federated(e["application"]["id"], what)\n',
     [ET(F_FAILS, c) for c in F_FAIL_CASES]),
    ("a federated credentials call that fails is not in the manifest", EXPORT,
     '        if isinstance(e["federated_credentials"], dict):\n'
     '            not_evaluated[what] = e["federated_credentials"]["Error"]["Code"]\n', "",
     [ET(F_FAILS, c) for c in F_FAIL_CASES]),
    ("an entry of the federated credentials answer that is not an object passed on", EXPORT,
     '    if not all(isinstance(i, dict) for i in items):\n'
     '        raise ExportError(f"{what}: an entry is not an object")\n    return [_keep(i, FEDERATED_KEYS) for i in items]',
     "    return [_keep(i, FEDERATED_KEYS) for i in items if isinstance(i, dict)]",
     [ET(F_FAILS, "an-entry-not-an-object")]),
    ("only the first page of an application's federated credentials read", EXPORT,
     "    items = _graph_list(ENTRA_ITEMS[4].format(app_id), what)\n",
     "    data = _az(GRAPH + ENTRA_ITEMS[4].format(app_id), what)\n"
     '    items = data["value"] if isinstance(data, dict) and isinstance(data.get("value"), list) else []\n',
     [ET(F_PAGE), ET(F_FAILS, "no-value-list"), ET(F_FAILS, "next-link-to-another-application"),
      ET(F_FAILS, "next-link-to-the-owners")]),
    ("any path under applications allowed", EXPORT, "    re.escape(SECURITY_DEFAULTS),\n",
     '    re.escape(SECURITY_DEFAULTS),\n    r"applications/[^?]+",\n', [ET(F_RUN), ET(E_RUN)]),
    ("the federated credentials call allowed for any object", EXPORT, "    re.escape(SECURITY_DEFAULTS),\n",
     '    re.escape(SECURITY_DEFAULTS),\n    r"[A-Za-z]+/" + _GUID + "/federatedIdentityCredentials",\n', [ET(F_RUN)]),
    ("the federated credentials call allowed with a query", EXPORT, "    re.escape(SECURITY_DEFAULTS),\n",
     '    re.escape(SECURITY_DEFAULTS),\n    r"applications/" + _GUID + r"/federatedIdentityCredentials\\?\\$[a-z]+=.*",\n',
     [ET(F_RUN)]),
]

# Review of slice 6: an application's github_trust, read from credentials that could not be read,
# is not known (the two entries of the table are in UNK_ENTRIES above); a star in an environment's
# name is text.
F_TRUST_ASK = "test_a_filter_on_github_trust_marks_an_application_whose_credentials_were_not_read"
MUTANTS += [
    ("an application's github_trust not known only when it reads 'not evaluated'", SCHEMA,
     '    ("entra_application", "github_trust"): None,\n',
     '    ("entra_application", "github_trust"): NOT_EVALUATED,\n', [ET(F_TRUST_ASK)]),
    ("an environment named with a star in a credential read as a git ref", ODM, "    names = subject.names(envs)\n",
     "    names = subject.refs(envs)\n", [ET(F_SUBJECT, "environment-named-with-a-star")]),
]

# Slice 6d: an application whose roles are not known names why in roles_unread. The mutant of slice
# 5c that put the mark on an application that holds no role is this slice's code, so it is gone;
# the first mutant below is its reverse.
D_CASE = "test_an_application_whose_roles_are_not_known_names_why_and_a_filter_on_the_mark_reads_it"
D_ROLE_HELD = "test_an_application_that_holds_a_role_beside_an_unjoined_service_principal_reads_as_slice_5c_left_it"
D_FINDINGS = "test_findings_are_the_same_with_and_without_the_mark_on_an_application_whose_roles_are_not_known"
D_BEFORE = "test_a_model_written_before_the_slice_is_the_next_snapshots_to_correct"
D_NONE = '            if not attrs[aid]["privileged_roles"]:\n'
D_NONE_LINE = '                attrs[aid]["privileged_roles"] = None\n'
MUTANTS += [
    ("the unjoined mark only on an application that holds a role", ENC, C_MARK_LINE + D_NONE,
     '            if attrs[aid]["privileged_roles"]:\n    ' + C_MARK_LINE + "            else:\n",
     [ET(D_CASE), ET(D_FINDINGS), ET(D_BEFORE), ET(C_OWN, C_OWN_ROLE), ET(R_MARKS)]),
    ("the unjoined mark on every application", ENC, C_IF,
     C_MARK_LINE[4:] + C_IF.replace(C_MARK_LINE, "            pass\n"), [ET(D_CASE), ET(D_ROLE_HELD), ET(D_BEFORE)]),
    ("an application that holds a role beside an unjoined service principal made not known", ENC, D_NONE,
     "            if True:\n", [ET(D_ROLE_HELD)]),
    ("a path rule reads the mark on an application as a role", V2 + "rules/paths.toml", C_PATH_HOP,
     C_PATH_HOP.replace('"privileged_roles"', '"roles_unread"'), [ET(D_FINDINGS)]),
    ("the mark on an application whose roles are not known leaves a note", ENC, D_NONE + D_NONE_LINE,
     D_NONE + D_NONE_LINE + '                notes[aid].append("its privileged roles are not known")\n',
     [ET(D_FINDINGS)]),
    ("a roles_unread that an application lacks read as known", SCHEMA,
     '    ("entra_application", "roles_unread"): None,\n', "", [ET(D_BEFORE)]),
]

# Review of slice 6d: the mark beside None on an application that holds no role and has marks of
# its own or a service principal of its own, and the mark when the unjoined service principal has
# a mark but no role. Each of these left every older test green.
D_BESIDE = "test_the_unjoined_mark_goes_beside_the_marks_of_an_application_that_holds_no_role"
D_DEEP, D_OWN_SP = "its-own-service-principal-past-five-levels", "its-own-service-principal-with-no-mark"
D_SP_MARK = "test_an_unjoined_service_principal_with_a_mark_and_no_role_names_it_on_an_application_that_holds_none"
MUTANTS += [
    ("beside None, the unjoined mark only when an unjoined service principal holds a role", ENC, C_MARK_LINE,
     '            if attrs[aid]["privileged_roles"] or any(attrs[s]["privileged_roles"] for s in loose):\n    '
     + C_MARK_LINE, [ET(D_SP_MARK)]),
    ("beside None, no unjoined mark when the application's own service principals gave one", ENC, C_MARK_LINE,
     '            if attrs[aid]["privileged_roles"] or not attrs[aid]["roles_unread"]:\n    ' + C_MARK_LINE,
     [ET(D_BESIDE, D_DEEP)]),
    ("beside None, the unjoined mark replaces the marks of the application's own service principals", ENC,
     C_MARK_LINE, C_MARK_LINE.replace("\n", ' if attrs[aid]["privileged_roles"] else [UNJOINED]\n'),
     [ET(D_BESIDE, D_DEEP)]),
    ("beside the unjoined mark and a mark of its own, an application written as holding none", ENC, D_NONE,
     '            if not attrs[aid]["privileged_roles"] and attrs[aid]["roles_unread"] == [UNJOINED]:\n',
     [ET(D_BESIDE, D_DEEP)]),
    ("beside None, the unjoined mark only on an application that no service principal joins", ENC, C_MARK_LINE,
     '            if attrs[aid]["privileged_roles"] or own is None'
     ' or not any(attrs[s]["app_id"] == own for s, _ in sps):\n    ' + C_MARK_LINE,
     [ET(D_BESIDE, D_DEEP), ET(D_BESIDE, D_OWN_SP)]),
]

# Slice 6f: a principal with the mark NOT_LISTED says why in its not_evaluated, so a path finding
# that starts at it carries the line. Since this slice the 6c mutant that left a note on the
# principal leaves a second one, in other words, and the 6c mutant that drops a group's mark
# keeps its line.
N_PATH = "test_a_path_from_an_owner_with_a_role_definition_not_listed_notes_that_it_may_hold_a_role"
N_GROUP = "test_a_member_of_a_group_with_a_role_definition_not_listed_names_the_group"
N_GROUP_CASES = ("a-member", "a-member-of-a-group-inside-it", "a-member-of-two-groups")
N_NO_LINE = "test_an_assignment_not_listed_that_adds_no_mark_adds_no_line"
N_APP = "test_an_application_whose_service_principal_has_the_not_listed_mark_gets_no_line"
N_HOSTILE = "test_a_hostile_group_name_in_the_not_listed_line_is_quoted_cut_and_keeps_the_words"
N_WORDS = "it holds a role whose definition the snapshot does not list"
N_OWN = f'        if eid in unlisted:\n            notes[eid].append("{N_WORDS}")\n'
N_LINE = '                    notes[eid].append(f"its membership of the group {names[g]}, which holds such a role")\n'
N_APP_MARKS = ('                                             if app and attrs[sid]["app_id"] == app for w in'
               ' attrs[sid]["roles_unread"]})\n')
N_LISTED = "        elif privileged:\n            direct.setdefault(peid, set()).add(role)\n"
MUTANTS += [
    ("a principal's own assignment not listed gives it no line", ENC, N_OWN, "",
     [ET(N_PATH), ET(L_FINDINGS), ET(N_APP), *(ET(N_NO_LINE, c) for c in ("another-scope", "an-application",
                                                                           "a-principal-not-in-the-snapshot"))]),
    ("a member of a group with an assignment not listed gets no line", ENC, N_LINE, "",
     [*(ET(N_GROUP, c) for c in N_GROUP_CASES), ET(N_HOSTILE, "hostile"), ET(N_HOSTILE, "long")]),
    ("the line of a member only for a group it is a member of itself", ENC, N_LINE,
     "                    if g in parents.get(eid, ()):\n    " + N_LINE, [ET(N_GROUP, "a-member-of-a-group-inside-it")]),
    ("the line of a member for the first such group only", ENC, N_LINE,
     '                    if not any("which holds such a role" in n for n in notes[eid]):\n    ' + N_LINE,
     [ET(N_GROUP, "a-member-of-two-groups")]),
    ("the line of a member names the group as the export wrote it, not quoted or cut", ENC, N_LINE,
     N_LINE.replace("{names[g]}", "{attrs[g]['name']} ({g.rsplit(':', 1)[1]})"),
     [ET(N_HOSTILE, "hostile"), ET(N_HOSTILE, "long")]),
    ("the line written for an assignment not listed at any scope, on any entity the snapshot holds", ENC,
     L_UNLISTED, f'            if pid in kinds:\n                notes[entity_id(kinds[pid], pid)].append("{N_WORDS}")\n'
     + L_UNLISTED, [ET(N_NO_LINE, "another-scope"), ET(N_NO_LINE, "an-application")]),
    ("the line written on the tenant for a principal the snapshot does not hold", ENC, L_UNLISTED,
     f'            tenant_notes.append(f"{{pid}}: {N_WORDS}")\n' + L_UNLISTED,
     [ET(N_NO_LINE, "a-principal-not-in-the-snapshot")]),
    ("an application takes the line from its service principals", ENC, N_APP_MARKS,
     N_APP_MARKS + f'        notes[aid] += ["{N_WORDS}" for sid, _ in sps'
     ' if app and attrs[sid]["app_id"] == app and NOT_LISTED in attrs[sid]["roles_unread"]]\n', [ET(N_APP)]),
    ("the line on a principal that holds a listed role that is not privileged", ENC, N_LISTED,
     N_LISTED + f'        else:\n            notes[peid].append("{N_WORDS}")\n', [ET(N_PATH), ET(N_APP)]),
]
# Slice 6f: the 6c review's case of a group whose members could not be read, for the lines.
N_KEPT = "test_a_group_whose_members_could_not_be_read_gives_its_line_and_the_line_for_its_assignment"
MUTANTS += [
    ("no line for a membership kept from an earlier read of a group with an assignment not listed", ENC, N_LINE,
     "                    if g not in kept:\n    " + N_LINE, [ET(N_KEPT)]),
    ("no line of its own on a group whose members could not be read", ENC, N_OWN,
     N_OWN.replace("if eid in unlisted:", "if eid in unlisted and eid not in kept:"), [ET(N_KEPT)]),
]
# Review of slice 6f: three controls that no test held. Each of these left every test green.
N_DEEP = "        if any(g not in passed for x in frontier for g in parents.get(x, ())):\n"
N_KEPT_INSIDE = "test_a_group_whose_members_could_not_be_read_names_the_group_it_is_in_that_holds_such_a_role"
MUTANTS += [
    ("the line of a member dropped when it has an assignment not listed of its own", ENC, N_LINE,
     "                    if eid not in unlisted:\n    " + N_LINE, [ET(N_GROUP, "its-own-and-a-group")]),
    ("the line of a member written for a group past MAX_DEPTH levels, which the walk does not pass", ENC, N_DEEP,
     "        for g in {g for x in frontier for g in parents.get(x, ()) if g not in passed and g in unlisted}:\n"
     '            notes[eid].append(f"its membership of the group {names[g]}, which holds such a role")\n' + N_DEEP,
     [ET(N_GROUP, "a-group-past-five-levels")]),
    ("no line on a group whose members could not be read, for a group it is a member of", ENC, N_LINE,
     "                    if eid not in kept:\n    " + N_LINE, [ET(N_KEPT_INSIDE)]),
]
# Review of slice 6f: an older control (slice 5) that the group line rests on when the walk reaches one
# group at two levels. It left every test green.
N_ONCE = '        attrs[eid]["not_evaluated"] = sorted(set(notes[eid] + scoped[eid]))\n'
MUTANTS += [
    ("an entity's not_evaluated keeps a line twice", ENC, N_ONCE, N_ONCE.replace("sorted(set(notes[eid] + scoped[eid]))",
                                                                              "sorted(notes[eid] + scoped[eid])"),
     [ET(N_GROUP, "a-member-twice")]),
]

# Slice 6g: a deploy path to an application whose privileged roles are not known opens PATH-ENTRA-003,
# whose notes give the marks in its roles_unread (PATH_NOTE_ATTRS).
PATHS = V2 + "paths.py"
G_CASE = "test_a_deploy_path_to_an_application_whose_roles_are_not_known_opens_path_entra_003"
G_ROLE_HELD = "test_an_application_that_holds_a_role_opens_path_entra_002_and_never_path_entra_003"
G_NOT_LISTED = "test_an_application_with_an_empty_list_and_the_not_listed_mark_opens_path_entra_003"
G_MARKS = "test_path_entra_003_names_every_mark_of_the_application"
G_GATE = "test_path_entra_003_reads_the_deploy_gate_as_path_entra_002_does"
G_SAME = "test_findings_other_than_path_entra_003_are_the_same_with_and_without_the_slice"
G_GATE_LINE = 'edge_where = [{ attr = "gate", op = "ne", value = "closed" }]\n'
G_WHERE = 'where = [{ attr = "privileged_roles", op = "empty" }, { attr = "roles_unread", op = "nonempty" }]\n'
G_HOP = 'to = "entra_application"\n' + G_GATE_LINE + G_WHERE
G_NOTE = '                    notes.update(prefix + str(item) for item in ent["attrs"].get(c["attr"]) or [])\n'
MUTANTS += [
    ("PATH-ENTRA-003 opens on a closed gate", V2 + "rules/paths.toml", G_HOP, 'to = "entra_application"\n' + G_WHERE,
     [ET(G_GATE)]),
    ("PATH-ENTRA-003 reads a gate that is not evaluated as closed (the loader refuses the rule)", V2 + "rules/paths.toml",
     G_HOP, 'to = "entra_application"\nedge_where = [{ attr = "gate", op = "ne", value = "closed" },'
     ' { attr = "gate", op = "ne", value = "not evaluated" }]\n' + G_WHERE, [ET(G_GATE)]),
    ("PATH-ENTRA-003 opens on an application that holds a privileged role", V2 + "rules/paths.toml", G_HOP,
     'to = "entra_application"\n' + G_GATE_LINE + 'where = [{ attr = "roles_unread", op = "nonempty" }]\n',
     [ET(G_CASE), ET(G_ROLE_HELD), ET(G_SAME)]),
    ("PATH-ENTRA-003 opens on an application whose list was read whole", V2 + "rules/paths.toml", G_HOP,
     'to = "entra_application"\n' + G_GATE_LINE + 'where = [{ attr = "privileged_roles", op = "empty" }]\n',
     [ET(G_CASE), ET(G_NOT_LISTED)]),
    ("PATH-ENTRA-003 as critical as PATH-ENTRA-002", V2 + "rules/paths.toml",
     'id = "PATH-ENTRA-003"\nversion = 1\nkind = "path"\nseverity = "high"',
     'id = "PATH-ENTRA-003"\nversion = 1\nkind = "path"\nseverity = "critical"', [ET(G_CASE)]),
    ("op empty reads only null, not an empty list", RULES, '    if op == "empty":\n        return not value\n',
     '    if op == "empty":\n        return value is None\n', [ET(G_NOT_LISTED)]),
    ("a path finding does not name the marks in an application's roles_unread", SCHEMA,
     '    ("entra_application", "roles_unread"): "the application\'s privileged roles are not known; roles_unread names ",\n',
     "", [ET(G_CASE), ET(G_NOT_LISTED), ET(G_MARKS), ET(G_GATE)]),
    ("the marks read from the entity a hop leaves, not the one it enters", PATHS,
     "        for hop, n in zip(hops, nodes[1:]):\n", "        for hop, n in zip(hops, nodes):\n", [ET(G_CASE)]),
    ("only the first mark named", PATHS, G_NOTE,
     G_NOTE.replace('in ent["attrs"].get(c["attr"]) or [])', 'in (ent["attrs"].get(c["attr"]) or [])[:1])'),
     [ET(G_MARKS)]),
    ("the marks named on every path finding that enters an application", PATHS,
     '            for c in hop.get("where", []):\n', '            for c in [*hop.get("where", []), {"attr": "roles_unread"}]:\n',
     [ET(G_ROLE_HELD), ET(G_SAME)]),
    ("a hop's list attrs named as a posture finding names them", PATHS,
     "from .schema import PATH_NOTE_ATTRS, START_NOTE_ATTRS, finding_id, not_known, undecided\n",
     "from .schema import NOTE_ATTRS as PATH_NOTE_ATTRS, START_NOTE_ATTRS, finding_id, not_known, undecided\n",
     [ET(G_SAME)]),
]

# Review of slice 6g: each other mark alone, a repository with a part not read, and the note table read on
# every hop by the type the hop enters.
G_EACH = "test_path_entra_003_opens_on_each_other_mark_alone_and_names_it"
G_PARTLY = "test_path_entra_003_opens_from_a_repository_whose_settings_were_partly_not_read"
G_ANY_HOP = "test_a_hop_names_the_marks_of_the_entity_it_enters_at_any_hop_and_only_for_its_type"
G_START = 'start = "repository"\n\n[[rule.hops]]\nedge = "deploys_to"\ndir = "out"\n' + G_HOP
MUTANTS += [
    ("PATH-ENTRA-003 skips an application whose only mark is a kept membership", V2 + "rules/paths.toml", G_WHERE,
     G_WHERE[:-2] + ', { attr = "roles_unread", op = "ne", value = ["kept membership"] }]\n',
     [ET(G_EACH, "kept-membership")]),
    ("PATH-ENTRA-003 skips an application whose only mark is a walk past five levels", V2 + "rules/paths.toml", G_WHERE,
     G_WHERE[:-2] + ', { attr = "roles_unread", op = "ne", value = ["deeper than 5 levels"] }]\n',
     [ET(G_EACH, "deeper-than-5-levels")]),
    ("the mark of a kept membership not named", PATHS, G_NOTE,
     G_NOTE.replace('or [])', 'or [] if item != "kept membership")'), [ET(G_EACH, "kept-membership")]),
    ("PATH-ENTRA-003 skips a repository with a part the last snapshot could not read", V2 + "rules/paths.toml",
     G_START, G_START.replace('start = "repository"\n', 'start = "repository"\nstart_where = [{ attr = "unread_parts",'
                                                        ' op = "empty" }]\n'), [ET(G_PARTLY)]),
    ("the note table read without the type of the entity the hop enters", PATHS,
     'PATH_NOTE_ATTRS.get((ent["type"], c["attr"]))', 'PATH_NOTE_ATTRS.get(("entra_application", c["attr"]))',
     [ET(G_ANY_HOP)]),
    ("only the last hop of a rule read for notes", PATHS, "        for hop, n in zip(hops, nodes[1:]):\n",
     "        for hop, n in zip(hops[-1:], nodes[-1:]):\n", [ET(G_ANY_HOP)]),
]


# --- slice 6e: a federated credential that no token of its repository can match --------------------

DC_DEAD = "test_a_credential_in_a_form_its_repositorys_tokens_do_not_carry_opens_post_entra_007_and_makes_no_edge"
DC_NAME_FOR_ID, DC_ID_FOR_NAME, DC_OTHER_IDS, DC_CASE = (
    "the-name-form-for-a-repository-that-uses-the-id-form", "the-id-form-for-a-repository-that-uses-the-name-form",
    "the-id-form-with-ids-that-are-not-the-repositorys", "the-name-form-in-another-letter-case-for-the-id-form")
DC_ID_CASE = "the-id-form-in-another-letter-case-for-the-name-form"
DC_DEADS = (DC_NAME_FOR_ID, DC_ID_FOR_NAME, DC_OTHER_IDS, DC_CASE, DC_ID_CASE)
DC_FIXTURE = "test_the_fixtures_hold_no_dead_credential"
DC_NOT = "test_a_credential_that_is_not_in_another_form_of_a_held_repository_lists_nothing"
DC_NOTS = ("a-branch-name-that-git-refuses", "a-name-that-only-starts-with-the-repositorys",
          "a-repository-the-model-does-not-hold", "a-subject-that-is-not-in-the-default-form", "an-enterprises-issuer",
          "another-issuer", "no-subject", "the-repositorys-own-form-in-another-letter-case",
          "the-id-form-of-another-owner-with-the-same-name")
DC_UNREAD = "test_a_repository_whose_subject_form_was_not_read_makes_the_check_not_known_and_ask_marks_the_row"
DC_NEVER = "test_which_credentials_are_dead_is_not_known_while_github_never_ran_or_the_credentials_were_not_read"
DC_RESOLVE = "test_the_finding_resolves_when_the_credential_changes_and_when_the_repositorys_form_does"
DC_OLD = "test_a_model_written_before_slice_6e_reads_as_not_known_until_the_next_snapshot"
DC_GOES = "test_an_open_finding_stays_open_with_a_note_when_its_answer_goes_not_known_and_another_finding_names_the_cause"
DC_HOSTILE = "test_hostile_text_in_a_dead_credential_forges_no_line"
DC_README = "test_the_readme_export_holds_one_dead_credential_and_its_commands_answer_as_the_readme_says"
# Since slice 6k the check is oidc.dead, which federation.dead calls (ODM).
DC_ISSUER_TEST = 'c["issuer"] in ISSUERS and isinstance(c.get("subject"), str)]'
DC_READS = "            if after_repository(subject, a) or after_repository(subject, a, fold=True):\n"
DC_RULE = 'id = "POST-ENTRA-007"\nversion = 1\nkind = "posture"\nseverity = "low"'
DC_ID_MATCH = '    m = ID_SEGMENT.match("repo:" + subject[5:]) if subject[:5].lower() == "repo:" else None\n'
# The review of slice 6e.
DC_CAPS = "test_a_subject_in_the_id_form_with_repo_in_capitals_names_its_repository_as_the_name_form_does"
DC_ESCAPE = "test_a_dead_credential_keeps_the_words_after_names_that_escape_long"
DC_NOTE_ESCAPE = "test_a_federated_credential_note_keeps_its_reason_after_values_that_escape_long"
DC_NOTE_CASES = ("another-issuer", "other-audiences")
DC_SLASH = "test_a_dead_credential_of_githubs_issuer_with_a_slash_at_its_end_is_listed"
DC_TWO = "test_an_application_with_two_dead_credentials_lists_both_and_its_finding_names_both"

MUTANTS += [
    # federation.py: which credentials are listed.
    ("no dead credential is listed", ODM, "    return sorted(out)\n\n\ndef dead_trust(", "    return []\n\n\ndef dead_trust(",
     [*(ET(DC_DEAD, c) for c in DC_DEADS), *(ET(DC_NOT, c) for c in DC_NOTS), ET(DC_UNREAD), ET(DC_NEVER), ET(DC_RESOLVE),
      ET(DC_OLD), ET(DC_HOSTILE), ET(DC_README), ET(DC_GOES)]),
    ("a credential is listed for a repository it does not name", ODM,
     "            if found is None:\n                continue\n",
     '            if found is None:\n                found = (subject.value, "name")\n',
     [ET(DC_NOT, "a-repository-the-model-does-not-hold"), ET(DC_NOT, "a-name-that-only-starts-with-the-repositorys"),
      ET(DC_NOT, "the-id-form-of-another-owner-with-the-same-name"), ET(DC_FIXTURE)]),
    ("a name that only starts with a repository's is read as its name", ODM,
     'subject.lower().startswith(head.lower() + ":")', "subject.lower().startswith(head.lower())",
     [ET(DC_NOT, "a-name-that-only-starts-with-the-repositorys")]),
    ("a credential with no subject is checked", FED, DC_ISSUER_TEST, 'c["issuer"] in ISSUERS]',
     [ET(DC_NOT, "no-subject")]),
    ("a credential of another issuer is checked", FED, DC_ISSUER_TEST, 'isinstance(c.get("subject"), str)]',
     [ET(DC_NOT, "another-issuer"), ET(DC_NOT, "an-enterprises-issuer")]),
    ("a credential of an enterprise's issuer is checked", FED, DC_ISSUER_TEST,
     '(c["issuer"] in ISSUERS or ENTERPRISE.fullmatch(c["issuer"])) and isinstance(c.get("subject"), str)]',
     [ET(DC_NOT, "an-enterprises-issuer")]),
    ("a subject that is not in the default form is checked", ODM,
     "    if custom_form(subject):\n        return False\n    owner, slash, rest = named_head(", "    owner, slash, rest = named_head(",
     [ET(DC_NOT, "a-subject-that-is-not-in-the-default-form")]),
    ("a subject in the repository's form in another letter case is listed", ODM, DC_READS,
     "            if after_repository(subject, a):\n", [ET(DC_NOT, "the-repositorys-own-form-in-another-letter-case")]),
    ("a subject that admits nothing for another reason is listed", ODM, DC_READS,
     '            if admitted(subject, {"attrs": a}):\n', [ET(DC_NOT, "a-branch-name-that-git-refuses")]),
    ("a subject in the ID form names no repository", ODM, DC_ID_MATCH + "    if m:\n", DC_ID_MATCH + "    if m and False:\n",
     [ET(DC_DEAD, DC_ID_FOR_NAME), ET(DC_DEAD, DC_OTHER_IDS), ET(DC_DEAD, DC_ID_CASE), ET(DC_CAPS)]),
    ("a subject in the ID form is said to be in the name form", ODM, 'return (subject[:m.end() - 1], "ID") if',
     'return (subject[:m.end() - 1], "name") if',
     [ET(DC_DEAD, DC_ID_FOR_NAME), ET(DC_DEAD, DC_OTHER_IDS), ET(DC_DEAD, DC_ID_CASE), ET(DC_CAPS)]),
    ("a repository's name is matched in its own letter case only", ODM,
     'return (subject[:len(head)], "name") if subject.lower().startswith(head.lower() + ":") else None',
     'return (subject[:len(head)], "name") if subject.startswith(head + ":") else None', [ET(DC_DEAD, DC_CASE)]),
    ("the form a repository uses is named as the other one", ODM,
     'uses = "ID" if a["oidc_immutable_subject"] is True else "name"',
     'uses = "name" if a["oidc_immutable_subject"] is True else "ID"', [ET(DC_DEAD, c) for c in DC_DEADS]),
    ("the name of a dead credential is not cut", FED,
     "entries = [(f\"federated credential {_quoted(c['name'], NAME_LIMIT)}\"",
     "entries = [(f\"federated credential {c['name']!r}\"", [ET(DC_HOSTILE)]),
    # federation.py: when the list is not known.
    ("credentials that were not read list no dead one", FED,
     "    if credentials is None:\n        return None\n    read = [", "    if credentials is None:\n        return []\n    read = [",
     [ET(DC_NEVER), ET(DC_GOES)]),
    ("dead credentials read with no GitHub state", ODM, "        if not accounts:\n            return None\n", "",
     [ET(DC_NEVER), ET(DC_README), T(f"{UNK_CASE}[entra_application.github_trust_dead]", UNK)]),
    ("an application with no credential that could be dead reads as not known with no GitHub state", ODM,
     "    out = set()\n    for label, subject in entries:\n",
     "    out = set()\n    if not accounts:\n        return None\n    for label, subject in entries:\n",
     [ET(DC_NEVER)]),
    ("a repository whose subject form was not read reads as one that admits the credential", ODM,
     "            if not form_known(a):\n                return None\n", "", [ET(DC_UNREAD), ET(DC_GOES)]),
    ("a dead credential beside one whose repository's form was not read is listed", ODM,
     "            if not form_known(a):\n                return None\n",
     "            if not form_known(a):\n                continue\n", [ET(DC_UNREAD)]),
    # The pipeline, the schema and the rule.
    ("which credentials are dead is not written", PL, '            linked["github_trust_dead"] = dead\n', "",
     [ET(DC_OLD), ET(DC_FIXTURE)]),
    ("which credentials are dead is written as none", PL, '            linked["github_trust_dead"] = dead\n',
     '            linked["github_trust_dead"] = []\n', [ET(DC_RESOLVE), ET(DC_NEVER), ET(DC_UNREAD)]),
    ("a filter on dead credentials does not rest on GitHub", SCHEMA,
     '    ("entra_application", "github_trust_dead"): ("github.state",),\n', "", [ET(DC_NEVER)]),
    ("a finding does not say which credential is dead", SCHEMA, '    ("entra_application", "github_trust_dead"): "its ",\n',
     "", [ET(DC_DEAD, c) for c in DC_DEADS]),
    ("POST-ENTRA-007 fires on an application with no dead credential", V2 + "rules/posture.toml",
     'entity = "entra_application"\nwhere = [{ attr = "github_trust_dead", op = "nonempty" }]',
     'entity = "entra_application"\nwhere = [{ attr = "github_trust_dead", op = "empty" }]',
     [ET(DC_FIXTURE), ET(DC_RESOLVE), ET(DC_README), *(ET(DC_DEAD, c) for c in DC_DEADS)]),
    ("POST-ENTRA-007 above low", V2 + "rules/posture.toml", DC_RULE,
     'id = "POST-ENTRA-007"\nversion = 1\nkind = "posture"\nseverity = "medium"', [ET(DC_DEAD, c) for c in DC_DEADS]),
    # The review of slice 6e.
    ("the leading repo: of the ID form read in lower case only", ODM, DC_ID_MATCH,
     "    m = ID_SEGMENT.match(subject)\n", [ET(DC_CAPS)]),
    ("the owner and the name of the ID form read in their own letter case only", ODM,
     'f"{m.group(1)}/{m.group(3)}".lower() == name.lower()', 'f"{m.group(1)}/{m.group(3)}" == name',
     [ET(DC_DEAD, DC_ID_CASE)]),
    ("the ID form read by the repository's name alone, not its owner", ODM,
     'f"{m.group(1)}/{m.group(3)}".lower() == name.lower()', 'm.group(3).lower() == name.lower().partition("/")[2]',
     [ET(DC_NOT, "the-id-form-of-another-owner-with-the-same-name")]),
    ("the issuer with a slash at its end not read by the check", FED, DC_ISSUER_TEST,
     'c["issuer"] == ISSUER and isinstance(c.get("subject"), str)]', [ET(DC_SLASH)]),
    ("only the first dead credential of an application listed", ODM, '            out.add(f"{label} names',
     '            if out:\n                continue\n            out.add(f"{label} names', [ET(DC_TWO)]),
    ("a quoted value cut before repr only", ODM, "    return repr(cut(value, limit))[:limit + 2]\n",
     "    return repr(cut(value, limit))\n", [ET(DC_ESCAPE), *(ET(DC_NOTE_ESCAPE, c) for c in DC_NOTE_CASES)]),
    ("a dead credential's name cut before repr only", FED,
     "entries = [(f\"federated credential {_quoted(c['name'], NAME_LIMIT)}\"",
     "entries = [(f\"federated credential {_text(c['name'], NAME_LIMIT)!r}\"", [ET(DC_ESCAPE)]),
    ("a dead credential's name cut at 200 characters, not Entra ID's 120", FED,
     "entries = [(f\"federated credential {_quoted(c['name'], NAME_LIMIT)}\"",
     "entries = [(f\"federated credential {_quoted(c['name'])}\"", [ET(DC_ESCAPE)]),
    ("a dead credential's subject cut before repr only", ODM, "as {quoted(found[0])}, in the",
     "as {cut(found[0])!r}, in the", [ET(DC_ESCAPE)]),
    ("the subject form a dead credential's repository uses cut before repr only", ODM,
     "carry {quoted(a['oidc_subject_prefix'])}, in the", "carry {cut(a['oidc_subject_prefix'])!r}, in the", [ET(DC_ESCAPE)]),
    ("a federated credential's name cut before repr only, in a note", FED,
     "        label = f\"federated credential {_quoted(c['name'], NAME_LIMIT)}\"\n",
     "        label = f\"federated credential {_text(c['name'], NAME_LIMIT)!r}\"\n",
     [ET(DC_NOTE_ESCAPE, c) for c in DC_NOTE_CASES]),
    ("a federated credential's issuer cut before repr only, in a note", FED, "its issuer {_quoted(c['issuer'])} is not",
     "its issuer {_text(c['issuer'])!r} is not", [ET(DC_NOTE_ESCAPE, "another-issuer")]),
    ("a federated credential's audiences cut before repr only, in a note", FED,
     "its audiences {_quoted(', '.join(c['audiences']))} are not", "its audiences {_text(', '.join(c['audiences']))!r} are not",
     [ET(DC_NOTE_ESCAPE, "other-audiences")]),
]


# --- slice 8a: hostile and broken input ----------------------------------------------------------
# A wildcard pattern matched in bounded steps, a Resource with a wildcard before the bucket name,
# a feed record or a file that cannot be read, and an IAM export without a user or a group list.
HD = "tests/test_v2_hardening.py"
COLLECTORS = V2 + "collectors/__init__.py"
MANIFESTS = V2 + "collectors/manifest.py"
H_TABLE = "test_wildcard_matcher_decides_every_listed_case_as_the_regex_it_replaced_did"
H_RANDOM = "test_wildcard_matcher_agrees_with_the_reference_regex_on_random_short_inputs"
H_BOUND = "test_hostile_pattern_of_many_wildcards_is_scanned_in_bounded_steps"
H_SCOPE = "test_resource_with_a_wildcard_before_the_bucket_name_reaches_the_bucket_at_the_scope_its_key_gives"
H_TYPE = "test_record_with_a_field_of_the_wrong_type_is_skipped_and_the_next_record_is_read"
H_NUMBER = "test_line_with_a_number_too_long_to_read_is_skipped_and_the_next_record_is_read"
H_DOC = "test_change_record_whose_policy_document_cannot_be_read_leaves_it_unknown_and_the_next_record_is_read"
H_FILE = "test_data_file_that_cannot_be_read_fails_its_source_and_ingest_exits_2"
H_MANIFEST = "test_manifest_that_cannot_be_read_fails_its_source_and_ingest_exits_2"
H_USERS = "test_iam_export_without_a_user_list_keeps_the_users_and_their_findings_open"
H_GROUPS = "test_iam_export_without_a_group_list_keeps_the_groups_and_what_their_members_hold"
H_SCAN = "    n = len(pattern)\n    at = [True] + [False] * n\n"
# A matcher that tries each length of each "*" in turn, as the regex did. It stops counting at
# 100000 steps, so the run of this mutant ends: the test must fail on the count, not hang.
H_BACKTRACK = ('    count = [0]\n\n    def back(i, j):\n        count[0] += 1\n        if count[0] > 100000:\n'
               '            return False\n        if i == len(pattern):\n            return j == len(text)\n'
               '        if pattern[i] == "*":\n'
               '            return back(i + 1, j) or (j < len(text) and back(i, j + 1))\n'
               '        return j < len(text) and pattern[i] in ("?", text[j]) and back(i + 1, j + 1)\n\n'
               '    if "*" in pattern:\n        return back(0, 0), count[0]\n')
H_KEPT = "store.entities(SECTION_TYPES[key], SOURCE)"
H_KEEP = ("        else:\n"
          "            # A list the export does not hold was not read, which is not an empty list: its\n"
          "            # entities stay as the model holds them. They are not confirmed, so they go\n"
          "            # stale, but they are not deleted, and the source line names the list.\n"
          f"            seen_entities.update(e[\"id\"] for e in {H_KEPT})\n")
H_NUMBER_CLAUSE = ('    except ValueError as exc:\n        # A number of more digits than Python reads.\n'
                   '        raise CollectorError(f"{what}: {path} holds JSON that cannot be read: {str(exc)[:200]}")'
                   ' from exc\n')
H_DEEP_CLAUSE = ('    except RecursionError as exc:\n'
                 '        raise CollectorError(f"{what}: {path} holds JSON nested too deep to read") from exc\n')


def HT(name, case=None):
    return f"{HD}::{name}" + (f"[{case}]" if case else "")


MUTANTS += [
    # The matcher.
    ("the matcher tries each length of each wildcard in turn", POL, H_SCAN, H_BACKTRACK + H_SCAN, [HT(H_BOUND)]),
    ("a * takes a line break", POL, '                    nxt[i] = nxt[i] or c != "\\n"\n',
     "                    nxt[i] = True\n", [HT(H_TABLE), HT(H_RANDOM)]),
    ("a ? takes a line break", POL, '(p == "?" and c != "\\n")', '(p == "?")', [HT(H_TABLE), HT(H_RANDOM)]),
    ("letter case ignored where it was not asked for", POL, "                        ignore_case and (p.lower()",
     "                        (p.lower()", [HT(H_TABLE), HT(H_RANDOM)]),
    ("a * must take a character", POL, '        at[i + 1] = at[i] and pattern[i] == "*"  # a "*" can match nothing\n',
     "        at[i + 1] = False\n", [HT(H_TABLE), HT(H_RANDOM)]),
    ("a * takes one character at most", POL, '                    nxt[i] = nxt[i] or c != "\\n"\n',
     '                    nxt[i + 1] = nxt[i + 1] or c != "\\n"\n', [HT(H_TABLE), HT(H_RANDOM), HT(H_BOUND)]),
    ("actions matched with letter case", POL, "    return _glob(pattern, action, True)",
     "    return _glob(pattern, action, False)", [HT(H_TABLE)]),
    # Since slice 8k the name is held against the Resource in _bucket_scope's own lines.
    ("a bucket matched without letter case", POL, "    whole = _glob(resource, name, False)\n",
     "    whole = _glob(resource, name, True)\n", [HT(H_TABLE)]),
    ("a service-account subject matched without letter case", POL, "_glob(value, sub, False)",
     "_glob(value, sub, True)", [HT(H_TABLE)]),
    # The Resource of a statement.
    # Since slice 8k a Resource is read by its fields, not split at its first "/": these two are
    # the same faults in the lines that replaced the ones they were written for.
    ("a Resource with a wildcard in a field before the name matched whole, key and all", POL,
     "    if len(fields) == 6:\n", "    if False:\n", [HT(H_SCOPE)]),
    ("only the last field of a Resource matched, so one of another service reaches the bucket", POL,
     "            return ()\n        resource, name = fields[5], bucket\n",
     "            pass\n        resource, name = fields[5], bucket\n", [HT(H_SCOPE)]),
    # A feed record that cannot be read.
    ("a record with a field of the wrong type stops watch", EVENTS,
     "    except (AttributeError, KeyError, TypeError, ValueError) as exc:",
     "    except (KeyError, TypeError, ValueError) as exc:", [HT(H_TYPE)]),
    ("a line with a number too long to read stops watch", CLI,
     "            except ValueError as exc:  # not JSON, or a number of more digits than Python reads\n",
     "            except json.JSONDecodeError as exc:\n", [HT(H_NUMBER)]),
    ("a policy document with a number too long to read stops watch", AWS,
     "        except (ValueError, RecursionError):\n", "        except (json.JSONDecodeError, RecursionError):\n",
     [HT(H_DOC)]),
    ("a policy document nested too deep stops watch", AWS, "        except (ValueError, RecursionError):\n",
     "        except ValueError:\n", [HT(H_DOC)]),
    # A file that cannot be read.
    ("a data file that is not UTF-8 is no failed read", COLLECTORS, "    except (OSError, UnicodeDecodeError) as exc:",
     "    except OSError as exc:", [HT(H_FILE, "not-utf-8")]),
    ("a data file with a number too long to read is no failed read", COLLECTORS, H_NUMBER_CLAUSE, "",
     [HT(H_FILE, "number-too-long")]),
    ("a data file nested too deep is no failed read", COLLECTORS, H_DEEP_CLAUSE, "", [HT(H_FILE, "nested-too-deep")]),
    ("a manifest that is not UTF-8, or with a number too long to read, is no failed read", MANIFESTS,
     "    except (OSError, ValueError, RecursionError) as exc:",
     "    except (OSError, json.JSONDecodeError, RecursionError) as exc:",
     [HT(H_MANIFEST, "not-utf-8"), HT(H_MANIFEST, "number-too-long")]),
    ("a manifest nested too deep is no failed read", MANIFESTS, "    except (OSError, ValueError, RecursionError) as exc:",
     "    except (OSError, ValueError) as exc:", [HT(H_MANIFEST, "nested-too-deep")]),
    # An IAM export without a user or a group list.
    ("a list the IAM export does not hold read as an empty one", AWS, H_KEEP, "", [HT(H_USERS), HT(H_GROUPS)]),
    ("only the users kept when a list is not in the export", AWS, H_KEPT, 'store.entities("iam_user", SOURCE)',
     [HT(H_GROUPS)]),
    ("only the groups kept when a list is not in the export", AWS, H_KEPT, 'store.entities("iam_group", SOURCE)',
     [HT(H_USERS)]),
    ("an empty list read as one the export does not hold", AWS, '        if key in data["iam"]:\n            section(store',
     '        if data["iam"].get(key):\n            section(store', [HT(H_USERS), HT(H_GROUPS)]),
    ("every entity of the source kept when a list is not in the export", AWS, H_KEPT, "store.entities(None, SOURCE)",
     [HT(H_USERS)]),
]


# The review of slice 8a: a field of the wrong type in an export file fails its source.
H_WRONG = "test_export_file_with_a_field_of_the_wrong_type_fails_its_source_and_ingest_exits_2"


def HW(*cases):
    return [HT(H_WRONG, c) for c in cases]


MUTANTS += [
    ("a policy version that is not an object stops ingest", AWS,
     '        need(all(isinstance(v, dict) for v in p["PolicyVersionList"]), "aws iam",\n'
     "             f\"{p['Arn']!r}: an entry of PolicyVersionList is not an object\")\n", "", HW("aws-policy-version")),
    ("tags that are not a list stop ingest", AWS,
     '    need(isinstance(e.get("Tags") or [], list), "aws iam", f"{arn!r}: Tags is not a list")\n', "",
     HW("aws-tags")),
    ("a pod's containers that are not a list stop ingest", K8S,
     '        need(isinstance(containers, list), "k8s", f"{what} has containers that are not a list")\n', "",
     HW("k8s-containers")),
    ("a container that is not an object stops ingest", K8S,
     '        need(all(isinstance(c, dict) for c in containers), "k8s", f"{what} has a container that is not an object")\n',
     "", HW("k8s-container")),
    ("a securityContext that is not an object stops ingest", K8S,
     '            need(isinstance(c.get("securityContext") or {}, dict), "k8s", f"{what} has a bad securityContext")\n',
     "", HW("k8s-security-context")),
    ("container ports that are not a list stop ingest", K8S,
     '            need(isinstance(c.get("ports") or [], list), "k8s", f"{what} has container ports that are not a list")\n',
     "", HW("k8s-ports")),
    ("a Service status that is not an object stops ingest", K8S,
     '        need(isinstance(status, dict), "k8s", f"{what} has a bad status")\n', "", HW("k8s-status")),
    ("a load balancer status that is not an object stops ingest", K8S,
     '        need(isinstance(status.get("loadBalancer") or {}, dict), "k8s", f"{what} has a bad status.loadBalancer")\n',
     "", HW("k8s-load-balancer")),
    ("a selector that is not an object stops ingest", K8S,
     '        need(isinstance(spec.get("selector") or {}, dict), "k8s", f"{what} has a bad selector")\n', "",
     HW("k8s-selector")),
    ("source ranges that are not a list stop ingest", K8S,
     '        need(isinstance(spec.get("loadBalancerSourceRanges") or [], list), "k8s",\n'
     '             f"{what} has loadBalancerSourceRanges that are not a list")\n', "", HW("k8s-source-ranges")),
    ("a listing that is not text stops ingest", GHC, 'need(isinstance(data.get("listing"), str) and data["listing"] in LISTINGS',
     'need(data.get("listing") in LISTINGS', HW("github-listing")),
    ("letter case found by the lower case of each letter only", POL,
     "(p.lower() == c.lower() or p.upper() == c.upper())", "(p.lower() == c.lower())", [HT(H_TABLE)]),
    ("letter case found by the upper case of each letter only", POL,
     "(p.lower() == c.lower() or p.upper() == c.upper())", "(p.upper() == c.upper())", [HT(H_TABLE)]),
    ("the scan's steps not counted", POL, "            steps += 1\n", "", [HT(H_BOUND)]),
    ("a StringLike subject matched as a prefix of the service account's", POL, "_glob(value, sub, False)",
     '_glob(value + "*", sub, False)', [HT(H_TABLE)]),
    ("a member or owner type that is not text stops ingest", ENC,
     '    need(all(i.get("@odata.type") is None or isinstance(i["@odata.type"], str) for i in items), "entra",\n'
     '         f"{what}: an entry has an @odata.type that is not text")\n', "", HW("entra-member-type", "entra-owner-type")),
]

# The owner's choice on the review of slice 8a: a user that rests on a list the export does not
# hold says so, and a user that was kept is read again.
H_GROUP_LINE = "test_user_read_against_a_group_list_the_export_lacks_says_so_until_the_list_is_read_again"
H_USER_LINE = "test_user_kept_without_a_user_list_is_read_again_and_says_so_until_the_list_is_read_again"
H_ITS_GROUPS = '(store.find_by_name("iam_group", n) for n in user["attrs"].get("groups") or [])'

MUTANTS += [
    ("a user that was kept does not say that the user list was not read", AWS,
     '    if "UserDetailList" not in read:\n        lines.append(', "    if False:\n        lines.append(",
     [HT(H_USER_LINE)]),
    ("a user says it was kept when the user list was read", AWS,
     '    if "UserDetailList" not in read:\n        lines.append(', "    if True:\n        lines.append(",
     [HT(H_USER_LINE), HT(H_GROUP_LINE)]),
    ("a member of a group that was kept does not say that the group list was not read", AWS,
     "        if held:\n", "        if False:\n", [HT(H_GROUP_LINE)]),
    ("a user says its groups were kept when the group list was read", AWS,
     '    if "GroupDetailList" not in read:\n        held = ', "    if True:\n        held = ",
     [HT(H_GROUP_LINE)]),
    ("a user in no group says that its groups were kept", AWS, H_ITS_GROUPS, 'store.entities("iam_group", SOURCE)',
     [HT(H_GROUP_LINE)]),
    ("the line of a group that was kept gives the time the user was read", AWS, 'min(g["last_seen"] for g in held)',
     'user["last_seen"]', [HT(H_GROUP_LINE)]),
    ("a user that was kept is not read again", AWS,
     '        users = [u["id"] for u in store.entities("iam_user", SOURCE)]\n', "        users = []\n",
     [HT(H_USER_LINE)]),
    ("the line stays after the list is read again", AWS, "set(markers) | set(kept) | {",
     'set(markers) | set(kept) | set(a.get("not_evaluated") or []) | {', [HT(H_GROUP_LINE), HT(H_USER_LINE)]),
    ("the lines of a list that was not read are dropped", AWS, "set(markers) | set(kept) | {", "set(markers) | {",
     [HT(H_GROUP_LINE), HT(H_USER_LINE)]),
]

# The second review of slice 8a: both lists left out of one export, a list read more than once
# before it is left out, and a user in a group the model never read beside a group it kept.
H_BOTH = "test_user_with_both_lists_left_out_says_each_with_its_last_read_and_each_line_goes_with_its_list"
H_NEVER = "test_user_in_a_kept_group_and_in_a_group_never_read_says_both"
H_HELD = ' for n in user["attrs"].get("groups") or []) if g]'

MUTANTS += [
    ("a user kept from both lists says only that the user list was not read", AWS,
     '        lines.append(USERS_KEPT.format(ts(user["last_seen"])))\n    if "GroupDetailList" not in read:',
     '        lines.append(USERS_KEPT.format(ts(user["last_seen"])))\n    elif "GroupDetailList" not in read:',
     [HT(H_BOTH)]),
    ("only the first line of a kept user reaches not_evaluated", AWS, "set(markers) | set(kept) | {",
     "set(markers) | set(list(kept)[:1]) | {", [HT(H_BOTH)]),
    ("the line of a kept user gives the time the user was first read", AWS,
     'USERS_KEPT.format(ts(user["last_seen"]))', 'USERS_KEPT.format(ts(user["first_seen"]))', [HT(H_BOTH)]),
    ("the line of a kept group gives the time the groups were first read", AWS,
     'min(g["last_seen"] for g in held)', 'min(g["first_seen"] for g in held)', [HT(H_BOTH)]),
    ("a group the model never read counts as a kept group", AWS, H_HELD,
     ' for n in user["attrs"].get("groups") or [])]', [HT(H_NEVER)]),
    ("a user in a kept group says so only when every group of the user is kept", AWS, "        if held:\n",
     '        if held and len(held) == len(user["attrs"].get("groups") or []):\n', [HT(H_NEVER)]),
    ("only the first group of a user is looked for among the kept groups", AWS, H_HELD,
     ' for n in (user["attrs"].get("groups") or [])[:1]) if g]', [HT(H_NEVER)]),
]


# --- slice 8l: what a trust admits outside the model reads the leading repo: of the ID form in any letter case ---

RC_AWS = "test_subject_in_the_id_form_with_repo_in_another_letter_case_names_a_held_repository_not_one_outside"
RC_ENTRA = "test_a_subject_in_the_id_form_with_repo_in_another_letter_case_names_a_held_repository_not_one_outside"
RC_LATER = "test_an_id_form_segment_later_in_a_subject_does_not_stand_for_the_repository_it_names"
RC_CASES = ("capitals", "mixed-case")
RC_ALL = [*(OT(RC_AWS, c) for c in RC_CASES), *(ET(RC_ENTRA, c) for c in RC_CASES)]
RC_MATCH = "                m = ID_SEGMENT.match(head[:5].lower() + head[5:])\n"

MUTANTS += [
    ("the leading repo: of the ID form compared in its own letter case, in what a trust admits outside the model", ODM,
     RC_MATCH, "                m = ID_SEGMENT.match(head)\n", RC_ALL),
    ("only REPO: in capitals read as repo:, in what a trust admits outside the model", ODM, RC_MATCH,
     '                m = ID_SEGMENT.match(head[:5].replace("REPO:", "repo:") + head[5:])\n',
     [OT(RC_AWS, "mixed-case"), ET(RC_ENTRA, "mixed-case")]),
    # The controls of the two tests.
    ("the lower-case repo: of the ID form not read, in what a trust admits outside the model", ODM, RC_MATCH,
     '                m = ID_SEGMENT.match("repo:" + head[5:]) if head[:5] != "repo:" else None\n', RC_ALL),
    ("a subject in the ID form for a repository the model does not hold not listed", ODM, "                if colon:\n",
     '                if colon and "@" not in owner:\n', RC_ALL),
    # The review of slice 8l.
    ("an ID form segment later in a subject read as its repository segment, in what a trust admits outside the model",
     ODM, RC_MATCH, "                m = ID_SEGMENT.search(head[:5].lower() + head[5:])\n",
     [OT(RC_LATER, c) for c in RC_CASES]),
]

# Slice 6h: a path finding names the entity before each line it takes from one (named() in paths.py).
H_EACH = "test_a_line_a_path_finding_takes_from_an_entity_names_that_entity"
H_TWO = "test_a_path_that_takes_lines_from_two_entities_names_each"
H_SAME = "test_findings_other_than_the_named_lines_are_the_same_with_and_without_the_slice"
H_OPEN = "test_a_finding_open_before_the_slice_keeps_its_id_and_takes_the_names_at_the_next_snapshot"
H_HOSTILE = "test_a_hostile_name_before_a_path_line_forges_no_line_and_is_cut"
H_IAM = "test_a_line_a_path_finding_takes_from_an_iam_role_names_the_role_and_its_arn"
H_LINE = '                notes.update(named(ent) + line for line in ent["attrs"].get("not_evaluated", []))\n'
H_NAMED = "    return f\"{_shown(ent['attrs'].get('name'))} ({_shown(native, ID_LIMIT)[1:-1]}): \"\n"
H_NATIVE = '    native = ent["id"].split(":", 2)[2]\n'
H_ENDS = [ET(H_EACH, "end-deeper"), ET(H_EACH, "end-not-listed")]
MUTANTS += [
    ("a path finding's line from an entity does not name the entity", PATHS, H_LINE,
     H_LINE.replace("named(ent) + line", "line"),
     [*H_ENDS, ET(H_EACH, "start-not-listed"), ET(H_TWO), ET(H_OPEN), OT(H_IAM, "plain")]),
    ("only lines from an entity other than the path's start named (option b)", PATHS, H_LINE,
     H_LINE.replace("named(ent) + line", '(named(ent) if n != nodes[0] else "") + line'),
     [ET(H_EACH, "start-not-listed"), ET(H_TWO)]),
    ("every line of a path named after the path's start", PATHS, H_LINE,
     H_LINE.replace("named(ent)", "named(store.entity(nodes[0]))"), [*H_ENDS, ET(H_TWO)]),
    ("the lines of an entity a hop requires not named", PATHS, H_LINE,
     H_LINE.replace("named(ent) + line", '(named(ent) if n in nodes else "") + line'), [ET(H_TWO)]),
    ("the whole entity ID before a line, not the native ID the tenant names", PATHS, H_NATIVE,
     '    native = ent["id"]\n', [ET(H_EACH, "end-deeper"), OT(H_IAM, "plain")]),
    ("the ID before a line neither escaped nor cut", PATHS, H_NAMED,
     H_NAMED.replace("{_shown(native, ID_LIMIT)[1:-1]}", "{native}"), [OT(H_IAM, "hostile-arn")]),
    ("the ID before a line cut shorter than a role's ARN can be", PATHS, "ID_LIMIT = 700\n", "ID_LIMIT = 300\n",
     [OT(H_IAM, "longest-arn"), OT(H_IAM, "hostile-arn")]),
    ("the name before a line neither quoted nor escaped", PATHS, H_NAMED,
     H_NAMED.replace("{_shown(ent['attrs'].get('name'))}", "{str(ent['attrs'].get('name'))[:100]}"),
     [ET(H_HOSTILE, "hostile"), ET(H_EACH, "end-deeper")]),
    ("a name that is not text written as empty text, not null as on the tenant", PATHS, H_NAMED,
     H_NAMED.replace("{_shown(ent['attrs'].get('name'))}", "{_shown(ent['attrs'].get('name') or '')}"),
     [ET(H_EACH, "end-no-name")]),
    ("the name before a line not cut", PATHS, H_NAMED,
     H_NAMED.replace("{_shown(ent['attrs'].get('name'))}", "{_shown(ent['attrs'].get('name'), 10 ** 6)}"),
     [ET(H_HOSTILE, "long")]),
    ("the lines slice 6g takes from a hop's list attr named too", PATHS, G_NOTE,
     G_NOTE.replace("notes.update(prefix + str(item)", "notes.update(named(ent) + prefix + str(item)"), [ET(H_SAME)]),
    ("an edge's lines named after its source", PATHS, '            notes.update(e["attrs"].get("not_evaluated", []))\n',
     '            notes.update(named(store.entity(e["src"])) + n for n in e["attrs"].get("not_evaluated", []))\n',
     [OT(H_IAM, c) for c in ("plain", "longest-arn", "hostile-arn")]),
    ("a posture finding names its entity before each line", V2 + "posture.py",
     '    notes += ent["attrs"].get("not_evaluated", []) if ent["type"] in NOTED else []\n',
     '    notes += [__import__("codeguardian.v2.paths", fromlist=["named"]).named(ent) + n'
     ' for n in ent["attrs"].get("not_evaluated", [])] if ent["type"] in NOTED else []\n',
     [ET(H_SAME), OT(H_IAM, "plain")]),
    ("a path finding's ID takes its notes, so a new text is a new finding", PATHS,
     '"finding_id": finding_id(rule["id"], primary, nodes),',
     '"finding_id": finding_id(rule["id"], primary, nodes + sorted(notes)),', [ET(H_OPEN)]),
    # The review of slice 6h: IAM accepts " and \ in a role's path, and JSON writes each as two characters.
    ("the ID before a line cut by its characters only, so an ARN that JSON writes longer is not cut", PATHS, H_NAMED,
     H_NAMED.replace("{_shown(native, ID_LIMIT)[1:-1]}", "{__import__('json').dumps(native[:ID_LIMIT])[1:-1]}"),
     [OT(H_IAM, "escaped-path"), OT(H_IAM, "hostile-arn")]),
    ("the lines of an entity whose facts are stale not named", PATHS, H_LINE,
     H_LINE.replace("named(ent) + line", '("" if store.is_stale(ent, now) else named(ent)) + line'),
     [ET("test_a_stale_entity_on_a_path_still_names_itself_before_its_lines", c)
      for c in ("a-day-later", "a-failed-snapshot")]),
]


# Slice 8b: no time in the data may be later than the clock by more than a margin.
TB = "tests/test_v2_time_bounds.py"
STORE_PY = V2 + "store.py"
TB_MARGIN = "test_margin_is_ten_minutes_and_a_time_at_the_margin_is_not_later_than_now"
TB_REFUSED = "test_snapshot_dated_later_than_now_is_refused_with_both_times_and_the_next_honest_one_applies"
TB_KINDS = "test_every_collector_refuses_a_snapshot_dated_later_than_now_and_takes_one_at_the_margin"
TB_KIND_CASES = ("ai", "aws", "entra", "github", "k8s")
TB_NO_ENTRY = "test_refused_snapshot_dated_later_than_now_leaves_no_journal_entry_and_is_a_new_snapshot_later"
TB_BROKEN = "test_broken_export_dated_later_than_now_does_not_mark_the_source_failed"
TB_RECORD = "test_record_dated_later_than_now_is_skipped_and_counted_and_the_records_around_it_are_processed"
TB_NO_CHANGE = ("test_record_with_no_model_change_dated_later_than_now_is_processed_and_a_falco_alert_opens_its"
                "_detection")
TB_TEXT = "test_refusal_messages_are_built_from_parsed_times_not_from_the_text_given"
TB_SAYS = "test_model_holding_a_snapshot_dated_later_than_now_says_so_and_counts_as_not_current"
TB_EARLY = "test_model_dated_later_than_the_clock_is_not_rewritten_and_reads_normally_once_the_clock_is_right"


def BT(name, case=None):
    return f"{TB}::{name}" + (f"[{case}]" if case else "")


TB_EVERY_KIND = [BT(TB_KINDS, c) for c in TB_KIND_CASES]
TB_LATER = "    return seconds_between(now, value) > FUTURE_MARGIN_SECONDS"
TB_ADMIT = '        if not journaled and later_than_now(at, now):\n            self.store.bump("snapshot_future")'
TB_COUNT = '            self.store.bump("snapshot_future")\n'
TB_ERRORS = ('        errors += [f"{name}: {reason}" for name, verdict, reason in changes["refused"]'
             ' if verdict == "future"]\n')
TB_SKIP = '        if change is not None and later_than_now(ev["time"], self.clock.now()):\n'
TB_LAST = '        last = health["last_success"] if health else None\n'
MUTANTS += [
    ("a time at the margin counts as later than now", SCHEMA, TB_LATER, TB_LATER.replace(" > ", " >= "),
     [BT(TB_MARGIN)] + TB_EVERY_KIND),
    ("the margin is an hour", SCHEMA, "FUTURE_MARGIN_SECONDS = 600", "FUTURE_MARGIN_SECONDS = 3600",
     [BT(TB_MARGIN)] + TB_EVERY_KIND),
    ("no time is later than now", SCHEMA, TB_LATER, "    return False",
     [BT(TB_MARGIN), BT(TB_REFUSED), BT(TB_NO_ENTRY), BT(TB_BROKEN), BT(TB_RECORD), BT(TB_NO_CHANGE), BT(TB_TEXT),
      BT(TB_SAYS), BT(TB_EARLY)] + TB_EVERY_KIND),
    ("a snapshot dated later than now is admitted", PL, TB_ADMIT, TB_ADMIT.replace("if not journaled and later_than_now(at, now):", "if False:"),
     [BT(TB_REFUSED), BT(TB_NO_ENTRY), BT(TB_TEXT)] + TB_EVERY_KIND),
    ("a refused snapshot dated later than now is written to the journal", PL, TB_COUNT,
     '            self.store.add_snapshot(source, at, d, "future", now, json.dumps(content, sort_keys=True))\n' + TB_COUNT,
     [BT(TB_REFUSED), BT(TB_NO_ENTRY)] + TB_EVERY_KIND),
    ("a snapshot dated later than now is not counted", PL, TB_COUNT, "", [BT(TB_REFUSED), BT(TB_NO_ENTRY)] + TB_EVERY_KIND),
    ("a snapshot dated later than now is not an error of the run", PL, TB_ERRORS, "",
     [BT(TB_REFUSED)] + TB_EVERY_KIND),
    ("a snapshot dated later than now is also listed as a refusal", PL,
     '        changes["refused"] = [r for r in changes["refused"] if r[1] != "future"]\n', "",
     [BT(TB_REFUSED)] + TB_EVERY_KIND),
    ("the refusal of a snapshot dated later than now does not name now", PL,
     'is dated {at}, {FUTURE_MARGIN_TEXT} ({self.clock.now()})"', 'is dated {at}, {FUTURE_MARGIN_TEXT}"',
     [BT(TB_REFUSED), BT(TB_TEXT)] + TB_EVERY_KIND),
    ("a snapshot's time is kept as the text given", PL, "        at = ts(at) if at else self.clock.now()",
     "        at = at if at else self.clock.now()", [BT(TB_TEXT)]),
    ("a broken export dated later than now marks the source failed", PL,
     "                if later_than_now(at, self.clock.now()):\n                    # Its time is not one to keep",
     "                if False:\n                    # Its time is not one to keep", [BT(TB_BROKEN)]),
    ("a broken export dated later than now is also recorded", PL,
     '; nothing changed)")\n                    continue\n', '; nothing changed)")\n', [BT(TB_BROKEN)]),
    ("a broken export dated later than now is not counted", PL,
     '                    self.store.bump("snapshot_future_failed")\n', "", [BT(TB_BROKEN)]),
    ("a record that carries a model change and is dated later than now is processed", PL, TB_SKIP, "        if False:\n",
     [BT(TB_RECORD), BT(TB_NO_CHANGE), BT(TB_TEXT)]),
    ("a record that carries no model change is skipped when dated later than now", PL, TB_SKIP,
     TB_SKIP.replace("change is not None and ", ""), [BT(TB_NO_CHANGE)]),
    ("a record dated later than now is not counted as unparseable", PL,
     '            self.store.bump("unparseable")\n            self.store.bump("record_future")\n',
     '            self.store.bump("record_future")\n', [BT(TB_RECORD)]),
    ("a record dated later than now has no counter of its own", PL, '            self.store.bump("record_future")\n', "",
     [BT(TB_RECORD), BT(TB_NO_CHANGE)]),
    ("the message on a record dated later than now holds the record's text", PL, "record: dated {ev['time']},",
     "record: dated {raw.get('eventTime')},", [BT(TB_TEXT)]),
    ("the message on a record dated later than now does not name now", PL,
     "f\" {FUTURE_MARGIN_TEXT} ({self.clock.now()})\"}", "f\" {FUTURE_MARGIN_TEXT}\"}", [BT(TB_RECORD), BT(TB_TEXT)]),
    ("a source whose last snapshot is dated later than now reads ok", REN,
     '    elif later_than_now(s["last_success"], now):\n', "    elif False:\n", [BT(TB_SAYS), BT(TB_EARLY)]),
    ("a source whose last snapshot is dated later than now counts as current", REN,
     '" rebuilt by ingesting into a new database file."), False', '" rebuilt by ingesting into a new database file."), True',
     [BT(TB_SAYS)]),
    ("the line on a source dated later than now promises that the next snapshot replaces it", REN,
     "in which case the model is", "and the next snapshot replaces it; if not, the model is", [BT(TB_SAYS), BT(TB_EARLY)]),
    ("facts of a source whose last snapshot is dated later than now are not stale", STORE_PY,
     '        if later_than_now(health["last_success"], now):\n            return True',
     "        if False:\n            return True", [BT(TB_SAYS), BT(TB_EARLY)]),
    ("an honest snapshot is admitted over a last one dated later than now", PL, TB_LAST,
     '        last = health["last_success"] if health and not later_than_now(health["last_success"], now) else None\n',
     [BT(TB_EARLY)]),
    ("a broken export of an honest time marks a source failed whose last snapshot is dated later than now", PL,
     "                if last is not None and at < last:",
     "                if last is not None and at < last and not later_than_now(last, self.clock.now()):", [BT(TB_EARLY)]),
]

# The review of 2026-12-11: the history replays the journal whatever the clock reads; a long name in
# a broken export cannot push the reason out of the line; a now near the end of the time range.
TB_HISTORY = "test_history_of_a_model_dated_later_than_the_clock_replays_every_snapshot_it_holds"
TB_LONG = "test_a_long_name_in_a_broken_export_cannot_push_the_reason_out_of_the_line"
TB_END = "test_a_clock_near_the_end_of_the_time_range_is_no_error"
TB_KEPT = "test_a_kept_fact_of_a_source_whose_last_snapshot_is_dated_later_than_now_is_stale"
TB_HELP = "test_ingest_help_names_the_refusal_of_a_snapshot_dated_later_than_now"
TB_FAILED = "test_a_failed_source_whose_last_snapshot_is_dated_later_than_now_reads_as_failed"
TB_HELD = "test_a_held_change_record_dated_later_than_now_sent_again_is_skipped_as_such_not_as_a_duplicate"
TB_COUNTED = "test_a_skipped_record_dated_later_than_now_stays_counted_when_it_ends_the_feed"
TB_CUT_FUTURE = '{str(exc)[:ERROR_LIMIT]} ({self._future(name, at)}; nothing changed)'
TB_CUT_OLDER = '{str(exc)[:ERROR_LIMIT]} (older than the last applied snapshot of {name};'
MUTANTS += [
    ("the history replays the journal through the clock's gate", HIST,
     "            pipe.apply_snapshot(payload, at, journaled=True)", "            pipe.apply_snapshot(payload, at)",
     [BT(TB_HISTORY)]),
    ("the clock's gate refuses a journaled snapshot", PL, "        if not journaled and later_than_now(at, now):",
     "        if later_than_now(at, now):", [BT(TB_HISTORY)]),
    ("a broken export dated later than now shows the collector's words uncut", PL, TB_CUT_FUTURE,
     TB_CUT_FUTURE.replace("str(exc)[:ERROR_LIMIT]", "exc"), [BT(TB_LONG, "future")]),
    ("a broken export older than the last snapshot shows the collector's words uncut", PL, TB_CUT_OLDER,
     TB_CUT_OLDER.replace("str(exc)[:ERROR_LIMIT]", "exc"), [BT(TB_LONG, "older")]),
    ("the collector's words are cut at the line's own limit", PL, "ERROR_LIMIT = 300", "ERROR_LIMIT = 1000",
     [BT(TB_LONG, "future"), BT(TB_LONG, "older")]),
    ("a broken export dated later than now does not show the collector's words", PL, TB_CUT_FUTURE,
     TB_CUT_FUTURE.replace("{str(exc)[:ERROR_LIMIT]} ", ""), [BT(TB_LONG, "future")]),
    ("a broken export older than the last snapshot does not show the collector's words", PL, TB_CUT_OLDER,
     TB_CUT_OLDER.replace("{str(exc)[:ERROR_LIMIT]} ", ""), [BT(TB_LONG, "older")]),
    ("the margin is added to now, which overflows near the end of the time range", SCHEMA, TB_LATER,
     "    return value > shift(now, FUTURE_MARGIN_SECONDS)", [BT(TB_END)]),
    ("a fact's own time is compared with the clock, not its source's last snapshot", STORE_PY,
     '        if later_than_now(health["last_success"], now):\n            return True',
     '        if later_than_now(fact["last_seen"], now):\n            return True', [BT(TB_KEPT)]),
    ("ingest --help does not name the refusal of a snapshot dated later than now", CLI,
     '" and 4 before 3; a snapshot dated later than now is refused with exit status 2 and changes"\n'
     '                " nothing")', '" and 4 before 3")', [BT(TB_HELP)]),
    ("a failed source whose last snapshot is dated later than now reads NOT CURRENT", REN,
     '    elif s["status"] != "ok":\n        return (f"source {name}: FAILED',
     '    elif s["status"] != "ok" and not later_than_now(s["last_success"] or "", now):\n'
     '        return (f"source {name}: FAILED', [BT(TB_FAILED)]),
    ("a held change record dated later than now sent again is a duplicate", PL, TB_SKIP,
     '        if change is not None and later_than_now(ev["time"], self.clock.now())'
     ' and not self.store.has_event(ev["event_id"]):\n', [BT(TB_HELD)]),
    ("a skipped record dated later than now is not committed", PL,
     '            self.store.bump("record_future")\n            self.store.commit()\n',
     '            self.store.bump("record_future")\n', [BT(TB_COUNTED)]),
]

# Slice 8c: one database holds one estate (tests/test_v2_estate.py).
EST = "tests/test_v2_estate.py"
SCHEMA = V2 + "schema.py"


def ES(name, *cases):
    return [f"{EST}::{name}[{c}]" for c in cases] or [f"{EST}::{name}"]


ES_REFUSED = "test_newer_snapshot_of_another_estate_is_refused_with_exit_4_and_changes_nothing"
ES_UNREAD = "test_snapshot_of_another_estate_is_refused_before_its_files_are_read"
ES_CASE = "test_owner_or_tenant_in_another_letter_case_is_the_same_estate"
ES_UNNAMED = "test_snapshot_that_names_no_estate_is_applied_with_a_line_that_it_was_not_checked"
ES_NEXT = "test_model_that_holds_no_estate_takes_it_from_the_next_applied_snapshot_only"
ES_HOSTILE = "test_hostile_estate_name_in_a_refused_manifest_forges_no_line_and_is_cut"
ES_HELD = "test_hostile_estate_name_the_model_holds_is_escaped_and_cut_wherever_it_is_shown"
ES_TWO = "test_ingest_of_two_kinds_applies_the_one_of_the_estate_held_and_refuses_the_other"
ES_KINDS = ("aws", "k8s", "github", "entra")
ES_HOSTILE_CASES = ("k8s-cluster", "github-owner", "aws-account-id", "entra-tenant-id")
# Since slice 10c a GitHub or Entra ID file names its estate, and so does an AWS file of anything of
# the account's own: the cases that name none are these (the others are in test_v2_estate_file.py).
ES_UNNAMED_CASES = ("aws-account-id-null", "aws-manifest-without-the-key", "aws-files-one-by-one", "k8s-file")
ES_NOT_CHECKED = "        if identity is None or held is None:\n            return None\n"
ES_SKIP = "        loaders = [(name, load) for name, load in loaders if name not in {e[0] for e in estate}]\n"
ES_SET = "            if held is None and named is not None:\n"
ES_GIVEN = "        identities = identities or {}\n"
ES_SHOWN = "        if estate is not None:\n"
ES_MORE = '        refused += changes["refused"]\n'
MUTANTS += [
    ("a snapshot of another estate is not refused", PL, ES_NOT_CHECKED, "        if True:\n            return None\n",
     ES(ES_REFUSED, *ES_KINDS) + ES(ES_UNREAD) + ES(ES_CASE, "k8s-cluster-is-not", "aws-account-is-compared-whole")
     + ES(ES_NEXT) + ES(ES_HOSTILE, *ES_HOSTILE_CASES) + ES(ES_HELD) + ES(ES_TWO)),
    ("the files of another estate's snapshot are read, and applied, though it is listed as refused", PL, ES_SKIP,
     "        loaders = list(loaders)\n", ES(ES_REFUSED, *ES_KINDS) + ES(ES_UNREAD)),
    # Since slice 10c the file of every kind but k8s names its estate too, so a manifest's name that
    # is not passed on still refuses a file of another estate: these lists hold the cases that only
    # the manifest's name decides (a file not read, a name other than the file's).
    ("ingest does not pass on the cluster a k8s manifest names", CLI, ES_NAMED,
     ES_NAMED.replace("return manifest", 'return None if kind == "k8s" else manifest'),
     ES(ES_REFUSED, "k8s") + ES(ES_CASE, "k8s-cluster-is-not") + ES(ES_HOSTILE, "k8s-cluster")),
    ("ingest does not pass on the owner a GitHub manifest names", CLI, ES_NAMED,
     ES_NAMED.replace("return manifest", 'return None if kind == "github" else manifest'),
     ES(ES_UNREAD) + ES(ES_HOSTILE, "github-owner") + [f"tests/test_v2_estate_file.py::{EF_MISMATCH}[github]"]),
    ("ingest does not pass on the tenant an Entra ID manifest names", CLI, ES_NAMED,
     ES_NAMED.replace("return manifest", 'return None if kind == "entra" else manifest'),
     ES(ES_HOSTILE, "entra-tenant-id") + [f"tests/test_v2_estate_file.py::{EF_MISMATCH}[entra]"]),
    ("ingest does not pass on the account an AWS manifest names", CLI, ES_NAMED,
     ES_NAMED.replace("return manifest", 'return None if kind == "aws" else manifest'),
     ES(ES_CASE, "aws-account-is-compared-whole") + ES(ES_HOSTILE, "aws-account-id")
     + [f"tests/test_v2_estate_file.py::{EF_MISMATCH}[aws]"]),
    ("a GitHub owner is compared with regard to letter case", SCHEMA,
     'ESTATE_ANY_CASE = ("github.state", "entra.state")', 'ESTATE_ANY_CASE = ("entra.state",)',
     ES(ES_CASE, "github-owner")),
    ("an Entra ID tenant is compared with regard to letter case", SCHEMA,
     'ESTATE_ANY_CASE = ("github.state", "entra.state")', 'ESTATE_ANY_CASE = ("github.state",)',
     ES(ES_CASE, "entra-tenant")),
    ("the estate the model holds is compared as it is spelled, the snapshot's in small letters", PL,
     "same = identity.lower() == held.lower() if", "same = identity.lower() == held if",
     ES(ES_CASE, "github-owner-held-in-capitals", "entra-tenant-held-in-capitals")),
    ("the snapshot's estate is compared as it is spelled, the model's in small letters", PL,
     "same = identity.lower() == held.lower() if", "same = identity == held.lower() if",
     ES(ES_CASE, "github-owner", "entra-tenant")),
    ("the estate is added after the full stop of a source line that ends in one", V2 + "render.py",
     'lines[-1] = lines[-1].rstrip(".") + "; " + "; ".join(parts)', 'lines[-1] = lines[-1] + "; " + "; ".join(parts)',
     ES(ES_UNREAD)),
    ("an older snapshot of another estate is read and journalled as older", PL, ES_SKIP,
     ES_SKIP.replace("for e in estate}]", "for e in estate}\n                   or at < ((self.store.source(name)"
                                          " or {}).get(\"last_success\") or \"\")]"),
     ES(ES_REFUSED, *ES_KINDS)),
    ("every kind of estate is compared without regard to letter case", PL,
     "if source in ESTATE_ANY_CASE else identity == held", "if True else identity == held",
     ES(ES_CASE, "k8s-cluster-is-not")),
    ("an estate whose name starts with the one held counts as the same", PL,
     "if source in ESTATE_ANY_CASE else identity == held",
     "if source in ESTATE_ANY_CASE else identity.startswith(held)", ES(ES_CASE, "aws-account-is-compared-whole")),
    ("a snapshot that names no estate is refused by a model that holds one", PL, ES_NOT_CHECKED,
     "        if held is None:\n            return None\n", ES(ES_UNNAMED, *ES_UNNAMED_CASES)),
    ("no line for an applied snapshot that names no estate", PL,
     "            elif held is not None and named is None:\n", "            elif False:\n",
     ES(ES_UNNAMED, *ES_UNNAMED_CASES) + ES(ES_HELD)),
    ("ingest does not print the line of a snapshot that was not checked", CLI,
     '            print(f"note: {name}: {line}")\n', "            pass\n", ES(ES_UNNAMED, *ES_UNNAMED_CASES)),
    ("a manifest's estate name is taken whatever its form", MANIFESTS,
     "    return value if estate_name(value) else None\n", "    return value\n",
     [f"tests/test_v2_estate_file.py::{EF_FORM}[{k}-{w}]" for k in ("aws", "k8s", "github", "entra", "gcp")
      for w in ("empty", "not-text")]),
    ("the model never takes an estate", PL, ES_SET, "            if False:\n",
     ES(ES_REFUSED, *ES_KINDS) + ES(ES_NEXT)),
    ("a later snapshot replaces the estate the model holds with its own spelling", PL, ES_SET,
     "            if named is not None:\n", ES(ES_CASE, "github-owner", "entra-tenant")),
    ("the estate is set when a snapshot is given, before it is applied, refused or failed", PL, ES_GIVEN,
     ES_GIVEN + "        for n, i in identities.items():\n"
                '            if i is not None and self.store.setting(f"identity:{n}") is None:\n'
                '                self.store.set_setting(f"identity:{n}", i)\n', ES(ES_NEXT)),
    ("the refused snapshot's estate is not escaped or cut in the refusal", PL,
     'f"is of {kind} {term(identity, ESTATE_LIMIT)}, but', 'f"is of {kind} {identity}, but',
     ES(ES_HOSTILE, *ES_HOSTILE_CASES)),
    ("the estate the model holds is not escaped or cut in the refusal", PL,
     'f" {term(held, ESTATE_LIMIT)}; one database', 'f" {held}; one database', ES(ES_HELD)),
    ("the estate the model holds is not escaped or cut in the line of a snapshot not checked", PL,
     'this database holds, {term(held, ESTATE_LIMIT)}"', 'this database holds, {held}"', ES(ES_HELD)),
    ("the estate the model holds is not escaped or cut in its source line", V2 + "render.py",
     '{safe(estate, ESTATE_LIMIT)}")', '{estate}")', ES(ES_HELD)),
    ("an estate's name is shown up to 5000 characters", SCHEMA, "ESTATE_LIMIT = 100\n", "ESTATE_LIMIT = 5000\n",
     ES(ES_HOSTILE, *ES_HOSTILE_CASES) + ES(ES_HELD)),
    ("the source line never names the estate the model holds", V2 + "render.py", ES_SHOWN, "        if False:\n",
     ES(ES_NEXT) + ES(ES_HELD)),
    ("the source line of a model that holds no estate names one", V2 + "render.py", ES_SHOWN, "        if True:\n",
     ES(ES_NEXT)),
    ("one refusal for the estate stops the other collectors of the same pipeline call", PL, ES_SKIP,
     "        loaders = [] if estate else loaders\n", ES(ES_TWO)),
    ("ingest stops at the first export that is refused", CLI, ES_MORE,
     ES_MORE + '        if changes["refused"]:\n            break\n', ES(ES_TWO)),
]

# The review of slice 8c: an export of another estate whose files do not match its manifest, the
# exit status of a refusal for the estate, a refusal line with names that are not printable, and
# a held name that ends in full stops.
ES_BROKEN = "test_export_of_another_estate_whose_files_do_not_match_its_manifest_is_refused_for_its_estate"
ES_BROKEN_CASES = ("file-missing", "file-changed", "time-not-valid")
ES_EXIT = "test_refusal_for_the_estate_exits_4_before_an_older_snapshot_and_2_before_it"
ES_PRINTABLE = "test_refusal_names_both_estates_and_its_advice_when_no_character_of_either_name_is_printable"
ES_DOTS = "test_held_estate_whose_name_ends_in_full_stops_keeps_them_on_its_source_line"
ES_INGEST_HELP = "test_ingest_help_names_every_code_ingest_exits_with"
ES_BROKEN_REFUSED = '            if reason is not None:\n                refused.append((source, "estate", reason))\n'
ES_HEADER = '        raise CollectorError(f"{what}: {MANIFEST[kind]} is not a {FORMAT} {kind} manifest")\n'
ES_PARTS = ('        parts = []\n        estate = store.setting(f"identity:{name}")\n        if estate is not None:\n'
            '            parts.append(f"holds {ESTATE[name]} {safe(estate, ESTATE_LIMIT)}")\n'
            '        unread = json.loads(store.setting(f"unread:{name}") or "[]") if s is not None else []\n'
            '        if unread:\n            parts.append(f"not evaluated: {_list(unread)}")\n        if parts:\n'
            '            lines[-1] = lines[-1].rstrip(".") + "; " + "; ".join(parts) + "."\n')
ES_PARTS_BEFORE = ('        estate = store.setting(f"identity:{name}")\n        if estate is not None:\n'
                   '            lines[-1] = lines[-1].rstrip(".") + f"; holds {ESTATE[name]} {safe(estate, ESTATE_LIMIT)}."\n'
                   '        unread = json.loads(store.setting(f"unread:{name}") or "[]") if s is not None else []\n'
                   '        if unread:\n'
                   '            lines[-1] = lines[-1].rstrip(".") + f"; not evaluated: {_list(unread)}."\n')
ES_HELP_4 = '" snapshot was refused, 4 a snapshot was refused because it is of another estate (AWS account,"'
ES_HELP_ORDER = '" holds, or its file is of another estate than its manifest names; 2 comes before 4,"'
MUTANTS += [
    ("an export whose manifest names another estate, and whose files do not match it, fails the source held",
     MANIFESTS, "        exc.manifest = m\n", "        pass\n", ES(ES_BROKEN, *ES_BROKEN_CASES)),
    ("ingest marks a source failed though the manifest of its broken export names another estate", CLI,
     ES_BROKEN_REFUSED, ES_BROKEN_REFUSED.replace("if reason is not None:", "if False:"),
     ES(ES_BROKEN, *ES_BROKEN_CASES)),
    ("a broken export is refused for its estate whatever estate it names", CLI, ES_BROKEN_REFUSED,
     ES_BROKEN_REFUSED.replace("if reason is not None:",
                               'if reason is not None or getattr(exc, "manifest", None) is not None:'),
     ES(ES_BROKEN, *ES_BROKEN_CASES)),
    ("a manifest that is not one of its kind names the estate its export is held to", MANIFESTS, ES_HEADER,
     ES_HEADER.replace("        raise CollectorError(", "        exc = CollectorError(")
     + "        exc.manifest = m if isinstance(m, dict) else {}\n        raise exc\n",
     ES(ES_BROKEN, *ES_BROKEN_CASES)),
    ("a refusal for the estate exits 3", CLI, "        return ESTATE_EXIT\n", "        return 3\n",
     ES(ES_REFUSED, *ES_KINDS) + ES(ES_EXIT)),
    ("a refusal of an older snapshot in the same run comes before one for the estate", CLI,
     '    if not noted and any(verdict == "estate" for _, verdict, _ in refused):',
     '    if not noted and refused and all(verdict == "estate" for _, verdict, _ in refused):', ES(ES_EXIT)),
    ("a refusal for the estate comes before a source that is not current", CLI,
     '    if not noted and any(verdict == "estate"', '    if any(verdict == "estate"', ES(ES_EXIT)),
    ("ingest cuts a refusal's reason at 500 characters", CLI, "{term(reason, REFUSAL_LIMIT)}", "{term(reason)}",
     ES(ES_PRINTABLE)),
    ("ingest prints a refusal's reason up to 500 characters", CLI, "REFUSAL_LIMIT = 2000\n", "REFUSAL_LIMIT = 500\n",
     ES(ES_PRINTABLE)),
    ("the estate and the unread list each go on the line after its last full stop is taken off", V2 + "render.py",
     ES_PARTS, ES_PARTS_BEFORE, ES(ES_DOTS)),
    ("ingest's help gives no exit status 4", CLI, ES_HELP_4, ES_HELP_4.replace(", 4 a snapshot", ", a snapshot"),
     [T(ES_INGEST_HELP, SOURCES)]),
    ("ingest's help does not say which of 2, 4 and 3 comes first", CLI, ES_HELP_ORDER,
     ES_HELP_ORDER.replace(" 2 comes before 4,", ""), [T(ES_INGEST_HELP, SOURCES)]),
]

MUTANTS += [
    ("a cluster or an account compared with the spaces at its ends taken off", PL,
     "else identity == held", "else identity.strip() == held.strip()",
     ES(ES_CASE, "k8s-cluster-with-a-space-is-not")),
    ("an owner or a tenant compared with the spaces at its ends taken off", PL,
     "same = identity.lower() == held.lower() if", "same = identity.lower().strip() == held.lower().strip() if",
     ES(ES_CASE, "github-owner-with-a-space-is-not")),
    ("an owner or a tenant that begins with the one held is the same", PL,
     "same = identity.lower() == held.lower() if", "same = identity.lower().startswith(held.lower()) if",
     ES(ES_CASE, "github-owner-that-begins-with-the-one-held-is-not")),
    ("no estate is held, and no snapshot noted as not checked, when another collector of the call fails", PL,
     'changes["unchecked"] = self._hold_estates(changes["applied"],',
     'changes["unchecked"] = [] if errors else self._hold_estates(changes["applied"],',
     ES("test_snapshot_not_checked_is_noted_when_another_collector_of_the_same_run_fails")),
]

# Slice 8d: what a scheduler reads from the exit status and the files of each verb.
XC = "tests/test_v2_exit_codes.py"
STORE = V2 + "store.py"
X_VERBS = ("ingest", "watch", "findings", "incidents", "plan", "explain", "ask", "reach", "bench", "prune")
X_READ = ("findings", "incidents", "plan", "explain", "ask", "reach")
X_OPTIONS = ("aws_export", "k8s_export", "github_export", "entra_export", "aws_iam", "aws_buckets", "aws_tags",
             "k8s", "ai", "github", "entra")
X_STRICT = ("never-run", "failed", "stale", "conflict", "later-than-now")
X_SIX = "test_the_verbs_that_only_read_are_the_six_that_write_nothing"
X_MISSING = "test_a_read_verb_refuses_a_db_that_does_not_exist_and_creates_none"
X_EMPTY = "test_a_read_verb_reads_an_empty_file_as_a_model_with_nothing_in_it"
X_MEMORY = "test_a_read_verb_refuses_a_model_in_memory_and_a_write_verb_takes_it_as_before"
X_ESCAPED = "test_a_refused_db_path_cannot_forge_a_line_or_send_a_control_code"
X_CREATES = "test_a_write_verb_still_creates_the_db_owner_only"
X_STORE = "test_store_refuses_a_link_and_opens_a_file_or_a_new_path_owner_only"
X_LINK = "test_every_verb_refuses_a_link_at_db_and_leaves_its_target"
X_STRICT_2 = "test_findings_strict_exits_2_when_a_source_is_not_current"
X_STRICT_0 = "test_findings_strict_exits_0_when_every_source_is_current"
X_EXPLAIN = "test_explain_failed_model_call_is_no_explanation_and_exits_2"
X_NO_SOURCE = "test_ingest_with_no_source_is_refused_and_creates_no_db"
X_ONE_SOURCE = "test_ingest_with_any_one_source_option_is_not_refused_as_having_none"
X_HELP = "test_every_v2_verb_help_states_its_exit_status"
X_READ_LINE = 'READ_ONLY = ("findings", "incidents", "plan", "explain", "ask", "reach")\n'
X_OPTIONS_LINES = ('SOURCE_OPTIONS = ("aws_export", "k8s_export", "github_export", "entra_export", "aws_iam", "aws_buckets",'
                   ' "aws_tags",\n                  "k8s", "ai", "github", "entra")\n')
X_STRICT_LINE = ("        return 2 if a.strict and any(render.not_current(store, name, now) for name in render.COLLECTORS)"
                 " else 0\n")
X_ASK_REFUSAL = '            print(f"codeguardian ask: error: {exc}", file=sys.stderr)\n            return 2\n'
# verb -> the words its epilog starts with, as cli.py holds them
X_EPILOGS = {
    "ingest": 'p.epilog = ("exit status: 0 every snapshot', "watch": '"exit status: 0 the input was read',
    "findings": '"exit status: 0 the findings were printed', "incidents": '"exit status: 0 the incidents were printed',
    "plan": '"exit status: 0 the plan was printed', "explain": '"exit status: 0 an explanation was printed',
    "ask": 'epilog="exit status: 0 an answer from', "reach": 'epilog="exit status: 0 allowed',
    "bench": '"exit status: 0 the replay ran', "prune": '("exit status: 0 the journal was pruned',
}


def XT(name, case=None):
    return f"{XC}::{name}" + (f"[{case}]" if case else "")


def _tuple_without(lines, name, value):
    """The source of a tuple of strings with one value left out."""
    head, body = lines.split(" = (", 1)
    assert name == head
    values = [v for v in body.replace("\n", " ").rstrip(") ").replace('"', "").replace(",", " ").split() if v != value]
    return f"{name} = (" + ", ".join(f'"{v}"' for v in values) + ")\n"


MUTANTS += [
    (f"{verb} creates the database it was asked to read", CLI, X_READ_LINE,
     _tuple_without(X_READ_LINE, "READ_ONLY", verb),
     [XT(X_SIX), XT(X_MISSING, verb)] + ([XT(X_EMPTY, verb)] if verb in ("findings", "incidents") else []))
    for verb in X_READ
] + [
    ("every verb may create the database", CLI, "        return Store(path, create=cmd not in READ_ONLY)",
     "        return Store(path, create=True)",
     [XT(X_MISSING, v) for v in X_READ] + [XT(X_EMPTY, "findings"), XT(X_EMPTY, "incidents"), XT(X_ESCAPED)]),
    ("a reader's missing file is not refused by the store", STORE,
     "            except FileNotFoundError:\n                if create:\n",
     "            except FileNotFoundError:\n                if True:\n",
     [XT(X_STORE)] + [XT(X_MISSING, v) for v in X_READ]),
    ("a writer's missing directory is refused as a reader's missing file", STORE,
     "            except FileNotFoundError:\n                if create:\n",
     "            except FileNotFoundError:\n                if False:\n", [XT(X_STORE)]),
    ("a read verb reads a model in memory", CLI, '        if cmd in READ_ONLY and path == ":memory:":',
     "        if False:", [XT(X_MEMORY)]),
    ("a refused --db path printed raw", CLI, '        raise StoreError(f"--db {exc}: {term(path)}") from None',
     '        raise StoreError(f"--db {exc}: {path}") from None', [XT(X_ESCAPED)]),
    ("ask exits 1 on a refused --db path", CLI, X_ASK_REFUSAL, X_ASK_REFUSAL.replace("return 2", "return 1"),
     [XT(X_MISSING, "ask"), XT(X_LINK, "ask"), XT(X_ESCAPED)]),
    ("ask's refused --db path leaves as the other verbs' does", CLI,
     '        if a.cmd == "ask":  # for ask, 1 is not a status: its refusals exit 2',
     "        if False:", [XT(X_MISSING, "ask"), XT(X_LINK, "ask"), XT(X_ESCAPED)]),
    ("a refused --db path escapes as an error", CLI,
     "            return 2\n        raise SystemExit(str(exc)) from None\n", "            return 2\n        raise\n",
     [XT(X_MISSING, v) for v in ("findings", "incidents", "plan", "explain")]
     + [XT(X_LINK, v) for v in ("ingest", "watch", "findings", "incidents", "plan", "explain")]
     + [XT(X_EMPTY, "findings"), XT(X_EMPTY, "incidents"), XT(X_MEMORY), XT(X_ESCAPED)]),
    ("bench's refused --db path escapes as an error", CLI,
     "included\n        raise SystemExit(str(exc)) from None\n", "included\n        raise\n", [XT(X_LINK, "bench")]),
    ("ingest does not create the database", CLI, X_READ_LINE,
     X_READ_LINE.replace('("findings"', '("ingest", "findings"'), [XT(X_CREATES, "ingest"), XT(X_MEMORY)]),
    ("watch does not create the database", CLI, X_READ_LINE,
     X_READ_LINE.replace('("findings"', '("watch", "findings"'), [XT(X_CREATES, "watch")]),
    ("bench does not create the database", CLI, '        store = _open("bench", db)', '        store = _open("reach", db)',
     [XT(X_CREATES, "bench")]),
    ("the store follows a link", STORE, "os.O_RDWR | os.O_NOFOLLOW | (os.O_CREAT", "os.O_RDWR | (os.O_CREAT",
     [XT(X_STORE)] + [XT(X_LINK, v) for v in X_VERBS] + [XT(X_ESCAPED)]),
    ("a link leaves the store as the system's error", STORE,
     "                if exc.errno != errno.ELOOP:\n                    raise\n", "                raise\n",
     [XT(X_STORE)] + [XT(X_LINK, v) for v in X_VERBS]),
    ("every failure to open is refused as a link", STORE, "                if exc.errno != errno.ELOOP:",
     "                if False:", [XT(X_STORE)]),
    ("--strict ignored", CLI, X_STRICT_LINE, X_STRICT_LINE.replace("return 2 if", "return 0 if"),
     [XT(X_STRICT_2, c) for c in X_STRICT] + [XT(X_STRICT_0)]),
    ("findings exits 2 without --strict", CLI, X_STRICT_LINE, X_STRICT_LINE.replace("a.strict and any(", "any("),
     [XT(X_STRICT_2, c) for c in X_STRICT]),
    ("--strict exits 2 whatever the sources say", CLI, X_STRICT_LINE,
     "        return 2 if a.strict else 0\n", [XT(X_STRICT_0)]),
    ("--strict reads the source's last run only, not a conflict", CLI, X_STRICT_LINE,
     X_STRICT_LINE.replace("any(render.not_current(store, name, now)",
                           "any(not render.source_status(name, store.source(name), now)[1]"),
     [XT(X_STRICT_2, "conflict")]),
    ("--strict reads the first collector only", CLI, X_STRICT_LINE,
     X_STRICT_LINE.replace("render.COLLECTORS)", "render.COLLECTORS[:1])"), [XT(X_STRICT_2, c) for c in X_STRICT]),
    ("explain's failed model call escapes as an error", CLI,
     "            except Exception as exc:  # as for ask: a failed model call, or an answer that cannot be read\n",
     "            except ZeroDivisionError as exc:  # as for ask: a failed model call, or an answer that cannot be read\n",
     [XT(X_EXPLAIN)]),
    ("explain's failed model call exits 0", CLI,
     "                return 2\n            sys.stdout.write(render.explanation(result))",
     "                return 0\n            sys.stdout.write(render.explanation(result))", [XT(X_EXPLAIN)]),
    ("explain's failed model call's error not escaped", CLI,
     "{render.term(type(exc).__name__)}: {render.term(exc)}", "{type(exc).__name__}: {exc}", [XT(X_EXPLAIN)]),
    ("ingest with no source runs", CLI,
     '    if a.cmd == "ingest" and not any(getattr(a, option) for option in SOURCE_OPTIONS):', "    if False:",
     [XT(X_NO_SOURCE)] + [XT(X_ONE_SOURCE, o) for o in X_OPTIONS]),
] + [
    (f"ingest with --{option.replace('_', '-')} alone refused as having no source", CLI, X_OPTIONS_LINES,
     _tuple_without(X_OPTIONS_LINES, "SOURCE_OPTIONS", option),
     [XT(X_ONE_SOURCE, option), XT(X_NO_SOURCE)] + ([XT(X_CREATES, "ingest")] if option == "ai" else []))
    for option in X_OPTIONS
] + [
    (f"{verb} --help does not state its exit status", CLI, words, words.replace("exit status: 0", "exits: 0"),
     [XT(X_HELP, verb)])
    for verb, words in X_EPILOGS.items()
] + [
    ("findings --help does not say what --strict exits with", CLI, "2 with --strict a source is not",
     "2 a source is not", [XT(X_HELP, "findings")]),
    ("explain --help does not name the status of a failed model call", CLI, '2 no explanation (the model"',
     '2 nothing (the model"', [XT(X_HELP, "explain")]),
]

# The review of slice 8d: a --db path that the store cannot open as a model is refused in one line, and
# ask's help names the refusals it exits 2 with.
X_NOT_OPENED = "test_a_db_path_that_cannot_be_opened_as_a_model_is_refused_in_one_line"
X_NOT_OPENED_CASES = ("directory", "no-such-directory", "not-a-database")
X_ASK_HELP = "test_ask_help_names_each_refusal_it_exits_2_with"
X_NOT_OPENED_EXCEPT = "    except (OSError, sqlite3.DatabaseError) as exc:\n"
X_NOT_OPENED_LINE = '        raise StoreError(f"--db cannot be opened as a model ({term(why)}): {term(path)}") from None\n'
MUTANTS += [
    ("a --db path the store cannot open leaves as a traceback", CLI, X_NOT_OPENED_EXCEPT,
     "    except ZeroDivisionError as exc:\n", [XT(X_NOT_OPENED, c) for c in X_NOT_OPENED_CASES]),
    ("a file at --db that is not SQLite leaves as SQLite's error", CLI, X_NOT_OPENED_EXCEPT,
     "    except OSError as exc:\n", [XT(X_NOT_OPENED, "not-a-database")]),
    ("a directory at --db, or a directory that is not there, leaves as the system's error", CLI,
     X_NOT_OPENED_EXCEPT, "    except sqlite3.DatabaseError as exc:\n",
     [XT(X_NOT_OPENED, "directory"), XT(X_NOT_OPENED, "no-such-directory")]),
    ("a --db path the store cannot open is printed raw", CLI, X_NOT_OPENED_LINE,
     X_NOT_OPENED_LINE.replace("{term(path)}", "{path}"), [XT(X_NOT_OPENED, c) for c in X_NOT_OPENED_CASES]),
    ("the reason a --db path cannot be opened is the system's whole message, the path in it unescaped", CLI,
     "        why = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)\n",
     "        why = str(exc)\n", [XT(X_NOT_OPENED, "directory"), XT(X_NOT_OPENED, "no-such-directory")]),
    ("ask's help does not name the refusals it exits 2 with", CLI,
     '" the query filters on), or the options were refused (the --db path, or"', '" the query filters on)"',
     [XT(X_ASK_HELP)]),
]

# The review of slice 8d: --strict reads each collector, and the reason of slice 8b that its help did not name.
X_EACH = "test_findings_strict_reads_every_collector"
X_COLLECTORS = ("aws.state", "k8s.state", "ai.inventory", "github.state", "entra.state")
X_LATER = '" rebuilt by ingesting into a new database file."), False'
MUTANTS += [
    (f"--strict leaves {name} out", CLI, X_STRICT_LINE,
     X_STRICT_LINE.replace("for name in render.COLLECTORS)", f"for name in render.COLLECTORS if name != {name!r})"),
     [XT(X_EACH, name)])
    for name in X_COLLECTORS
] + [
    ("--strict reads a source whose last snapshot is dated later than now as current", REN, X_LATER,
     X_LATER.replace("), False", "), True"), [XT(X_STRICT_2, "later-than-now")]),
    ("findings --help does not name a source dated later than now", CLI,
     '" now, or its last snapshot is dated later than now), or the command line was"',
     '" now), or the command line was"', [XT(X_HELP, "findings")]),
]

# The review of slice 8d: watch refuses an input it cannot read in one line, and its help says so.
X_WATCH_INPUT = "test_watch_refuses_an_input_it_cannot_read_in_one_line"
X_WATCH_CASES = ("directory", "missing")
X_WATCH_LINE = '        print(f"--input cannot be read ({term(exc.strerror or exc)}): {term(a.input)}", file=sys.stderr)\n'
MUTANTS += [
    ("watch's input that cannot be read leaves as a traceback", CLI,
     "    except OSError as exc:  # the input could not be opened or read: one line, not a traceback\n",
     "    except ZeroDivisionError as exc:  # the input could not be opened or read: one line, not a traceback\n",
     [XT(X_WATCH_INPUT, c) for c in X_WATCH_CASES]),
    ("watch's input that cannot be read exits 0", CLI,
     '        print(f"records read {seen}, duplicates {dup}, skipped {bad}", file=sys.stderr)\n        return 1\n',
     '        print(f"records read {seen}, duplicates {dup}, skipped {bad}", file=sys.stderr)\n        return 0\n',
     [XT(X_WATCH_INPUT, c) for c in X_WATCH_CASES]),
    ("watch's input that cannot be read is named raw", CLI, X_WATCH_LINE, X_WATCH_LINE.replace("{term(a.input)}", "{a.input}"),
     [XT(X_WATCH_INPUT, c) for c in X_WATCH_CASES]),
    ("watch's input that cannot be read gives the system's whole message", CLI, X_WATCH_LINE,
     X_WATCH_LINE.replace("{term(exc.strerror or exc)}", "{term(exc)}"), [XT(X_WATCH_INPUT, c) for c in X_WATCH_CASES]),
    ("an empty source option counts as a source", CLI, "not any(getattr(a, option) for option in SOURCE_OPTIONS)",
     "not any(getattr(a, option) is not None for option in SOURCE_OPTIONS)",
     [XT("test_ingest_with_only_empty_source_options_is_refused_as_having_none")]),
    ("watch --help names 1 for the --db path only", CLI,
     '" that was skipped is named on stderr), 1 the --db path was refused or the --input file could not"\n'
     '                " be read, 2 the command line was not understood")',
     '" that was skipped is named on stderr), 1 the --db path was refused, 2 the command line was not"\n'
     '                " understood")', [XT(X_WATCH_INPUT, "missing")]),
]

# Slice 8e: what explain sends, to whom, and what it says first.
EG = "tests/test_v2_egress.py"
EXPL = V2 + "explain.py"
EG_REFUSED = "test_explain_without_a_provider_is_refused_and_sends_nothing"
EG_WIRE = "test_explain_hands_the_provider_exactly_the_input_and_says_so_first"
EG_OTHER = "test_the_notice_is_of_the_input_handed_over_not_of_another"
EG_RECORDED = "test_recorded_hands_nothing_to_a_provider_and_prints_no_notice"
EG_OLLAMA = "test_ollama_prints_the_notice_unless_its_host_is_this_machine"
EG_HOSTILE = "test_a_hostile_value_cannot_close_the_data_block_or_put_a_tag_in_it"
EG_READS_BACK = "test_the_data_block_reads_back_to_the_data_and_the_catalog_is_as_it_was"
EG_ANNOTATION = "test_the_last_applied_annotation_is_not_stored_and_not_sent"
EG_KEPT = "test_every_other_label_and_annotation_is_kept_and_the_model_is_the_same_without_it"
EG_HERE = ("not-set", "localhost", "ipv4-loopback", "ipv6-loopback")
EG_AWAY = ("private-address", "another-host", "localhost-in-a-longer-name", "localhost-as-the-user", "no-scheme",
           "link-local-address", "a-name-that-ends-in-localhost", "ipv6-another-host", "user-and-password",
           "control-characters")
EG_PLANTS = ("name", "label-key", "label-value", "event-attr", "finding-note")
EG_OBJECTS = ("pod", "namespace", "service-account", "service", "network-policy")
EG_BEFORE = "    if before:\n        before(user)\n    raw, meta = provider.complete_json(SYSTEM, user, SCHEMA)\n"
EG_ESCAPE = '"timeline": events}, indent=1, sort_keys=True).replace("<", "\\\\u003c")'
EG_KEEP = '            "annotations": {k: v for k, v in (md.get("annotations") or {}).items() if k != LAST_APPLIED}}\n'
# The review of 2026-12-12: a proxy on the way to a local Ollama; whom the notice names; a model that
# holds the last-applied annotation from before; the two other kinds whose labels the collector keeps.
EG_ROUTE = "test_ollama_on_this_machine_through_a_proxy_counts_as_leaving_and_the_notice_names_the_proxy"
EG_THROUGH = ("http-proxy", "lower-case-proxy-with-a-password", "another-host-through-a-proxy")
EG_DIRECT = ("no-proxy-for-localhost", "a-proxy-for-https-only")
EG_HELD = "test_a_model_that_holds_the_last_applied_annotation_does_not_send_it"
EG_NONE = '            to += f", through the proxy {_where(proxy)}"\n'
EG_FULL = '{"labels": dict(md.get("labels") or {}), "annotations": dict(md.get("annotations") or {})})'
EG_SVC = '"selector": selector, "internet_facing": facing, "ports": ports}, _labels(md))'
EG_NP = 'ent(entity_id("network_policy", native), "network_policy", attrs, _labels(md))'


def XT(name, case=None):
    return f"{EG}::{name}" + (f"[{case}]" if case else "")


MUTANTS += [
    # The provider is named by the person, never picked.
    ("explain with no provider goes on to one", CLI, '    if a.cmd == "explain" and a.provider is None:\n',
     "    if False:\n", [XT(EG_REFUSED)]),
    ("explain takes anthropic when no provider is given", CLI,
     '    p.add_argument("--provider", choices=["anthropic", "ollama", "recorded"],\n                   help="required.',
     '    p.add_argument("--provider", choices=["anthropic", "ollama", "recorded"], default="anthropic",\n'
     '                   help="required.', [XT(EG_REFUSED)]),
    ("the model is opened before explain refuses a missing provider", CLI,
     '        print(NO_PROVIDER, file=sys.stderr)\n        return 2\n',
     '        print(NO_PROVIDER, file=sys.stderr)\n        _setup(a)\n        return 2\n', [XT(EG_REFUSED)]),
    ("the refusal does not say that recorded sends nothing", CLI,
     "recorded (replays a saved answer;\"\n               \" nothing leaves this machine), ollama",
     "recorded (replays a saved answer),\"\n               \" ollama", [XT(EG_REFUSED)]),
    ("ask no longer takes anthropic when no provider is given", CLI,
     '    p.add_argument("--provider", default="anthropic", choices=["anthropic", "ollama", "recorded"])\n',
     '    p.add_argument("--provider", default="ollama", choices=["anthropic", "ollama", "recorded"])\n',
     [XT(EG_REFUSED)]),
    # The notice: before the call, and of the input handed over.
    ("the notice printed after the provider has the input", EXPL, EG_BEFORE,
     "    raw, meta = provider.complete_json(SYSTEM, user, SCHEMA)\n    if before:\n        before(user)\n",
     [XT(EG_WIRE), XT(EG_OTHER), XT(EG_OLLAMA, "another-host")]),
    ("the notice counts an input built a second time, not the one handed over", EXPL, "        before(user)\n",
     "        before(build_input(store, incident))\n", [XT(EG_OTHER)]),
    ("the provider gets an input built a second time, not the one the notice counted", EXPL,
     "    raw, meta = provider.complete_json(SYSTEM, user, SCHEMA)\n",
     "    raw, meta = provider.complete_json(SYSTEM, build_input(store, incident), SCHEMA)\n", [XT(EG_OTHER)]),
    ("the notice counts the entities as the findings", EXPL, '    return {"findings": len(data["findings"]),',
     '    return {"findings": len(data["entities"]),', [XT(EG_WIRE), XT(EG_OTHER)]),
    ("the notice counts the findings as the entities", EXPL, '"entities": len(data["entities"]),',
     '"entities": len(data["findings"]),', [XT(EG_WIRE), XT(EG_OTHER)]),
    ("the notice counts the entities as the timeline events", EXPL, '"timeline": len(data["timeline"]),',
     '"timeline": len(data["entities"]),', [XT(EG_OTHER)]),
    ("the notice gives the size of the data block, not of the input", EXPL, '"bytes": len(user.encode("utf-8"))}',
     '"bytes": len(user.split(DATA_OPEN, 1)[1].split(DATA_CLOSE, 1)[0].encode("utf-8"))}',
     [XT(EG_WIRE), XT(EG_OTHER)]),
    ("the notice counts the store, not the input", CLI, "        n = sent(user)\n",
     '        n = {"findings": 8, "entities": 7, "timeline": 7, "bytes": len(user.encode("utf-8"))}\n',
     [XT(EG_OTHER)]),
    ("the notice does not name the provider", CLI, "to the provider {term(to)}:", "to the provider:",
     [XT(EG_WIRE), XT(EG_OLLAMA, "private-address")]),
    ("the notice goes to stdout", CLI, "bytes in all\", file=sys.stderr, flush=True)", "bytes in all\", flush=True)",
     [XT(EG_WIRE)]),
    ("no notice for a provider that is neither recorded nor ollama", CLI,
     "        return _loopback(host) and _proxy(host) is None\n    return False\n",
     "        return _loopback(host) and _proxy(host) is None\n    return True\n", [XT(EG_WIRE), XT(EG_OTHER)]),
    ("the provider is handed more than the input that was built and counted", EXPL,
     "    raw, meta = provider.complete_json(SYSTEM, user, SCHEMA)\n",
     '    raw, meta = provider.complete_json(SYSTEM, user + "\\n", SCHEMA)\n', [XT(EG_WIRE)]),
    # recorded sends nothing.
    ("a recorded answer counts as leaving the machine", CLI, '    if name == "recorded":\n        return True\n',
     '    if name == "recorded":\n        return False\n', [XT(EG_RECORDED)]),
    ("recorded goes to the real providers", CLI,
     '            if a.provider == "recorded":\n                return RecordedProvider(a.answer)\n', "",
     [XT(EG_RECORDED)]),
    # Ollama: here only when its host is a loopback address.
    ("every Ollama host counts as this machine", CLI,
     "        return _loopback(host) and _proxy(host) is None\n", "        return True\n",
     [XT(EG_OLLAMA, c) for c in EG_AWAY] + [XT(EG_ROUTE, c) for c in EG_THROUGH]),
    ("no Ollama host counts as this machine", CLI,
     "        return _loopback(host) and _proxy(host) is None\n", "        return False\n",
     [XT(EG_OLLAMA, c) for c in EG_HERE] + [XT(EG_ROUTE, c) for c in EG_DIRECT]),
    ("a private address counts as this machine", CLI, "ipaddress.ip_address(host).is_loopback",
     "ipaddress.ip_address(host).is_private", [XT(EG_OLLAMA, "private-address")]),
    ("an Ollama host with localhost anywhere in it counts as this machine", CLI,
     '        return host == "localhost" or ipaddress', '        return "localhost" in url or ipaddress',
     [XT(EG_OLLAMA, "localhost-in-a-longer-name"), XT(EG_OLLAMA, "localhost-as-the-user")]),
    ("an Ollama host that starts with localhost counts as this machine", CLI,
     '        return host == "localhost" or ipaddress', '        return host.startswith("localhost") or ipaddress',
     [XT(EG_OLLAMA, "localhost-in-a-longer-name")]),
    ("the name localhost does not count as this machine", CLI,
     '        return host == "localhost" or ipaddress', "        return ipaddress",
     [XT(EG_OLLAMA, "not-set"), XT(EG_OLLAMA, "localhost")]),
    ("an Ollama host that cannot be read counts as this machine", CLI,
     "    except (TypeError, ValueError):\n        return False\n", "    except (TypeError, ValueError):\n        return True\n",
     [XT(EG_OLLAMA, "another-host"), XT(EG_OLLAMA, "no-scheme")]),
    # No value can close the data block.
    ("a < in the data is sent as it is", EXPL, EG_ESCAPE, '"timeline": events}, indent=1, sort_keys=True)',
     [XT(EG_HOSTILE, c) for c in EG_PLANTS]),
    ("a < in the data is sent as an HTML entity, which is another value", EXPL, EG_ESCAPE,
     EG_ESCAPE.replace("\\\\u003c", "&lt;"), [XT(EG_HOSTILE, c) for c in EG_PLANTS] + [XT(EG_READS_BACK)]),
    ("only the first < in the data is written another way", EXPL, EG_ESCAPE,
     EG_ESCAPE.replace('"\\\\u003c")', '"\\\\u003c", 1)'), [XT(EG_HOSTILE, c) for c in EG_PLANTS]),
    ("the catalog is written on one line", EXPL, "json.dumps(catalog, indent=1)", "json.dumps(catalog)",
     [XT(EG_READS_BACK), XT(EG_HOSTILE, "name")]),
    ("the catalog's tags are written another way too", EXPL,
     '        + "\\n</action_catalog>\\n\\nReturn JSON',
     '        + "\\n\\\\u003c/action_catalog>\\n\\nReturn JSON', [XT(EG_READS_BACK)]),
    # The copy of the whole object is not stored.
    ("the last-applied annotation is kept", K8S, EG_KEEP,
     '            "annotations": dict(md.get("annotations") or {})}\n',
     # Since slice 8g the journal scrubs the annotation before the collector reads a new file, so
     # the collector's own drop is seen only where it is given a file unscrubbed.
     ["tests/test_v2_journal_size.py::test_a_file_journaled_before_the_scrub_puts_no_dropped_value_in_the_model"]),
    ("every annotation is dropped", K8S, EG_KEEP, '            "annotations": {}}\n',
     [XT(EG_ANNOTATION, c) for c in EG_OBJECTS] + [XT(EG_KEPT)]),
    ("every annotation of kubectl is dropped", K8S, EG_KEEP,
     EG_KEEP.replace("if k != LAST_APPLIED", 'if not k.startswith("kubectl.")'), [XT(EG_ANNOTATION, c) for c in EG_OBJECTS]),
]

MUTANTS += [
    # A proxy on the way: urllib sends a request for a loopback host to it unless no_proxy exempts the host.
    ("a proxy on the way to a loopback Ollama is not counted", CLI,
     "        return _loopback(host) and _proxy(host) is None\n", "        return _loopback(host)\n",
     [XT(EG_ROUTE, "http-proxy"), XT(EG_ROUTE, "lower-case-proxy-with-a-password")]),
    ("no_proxy is not read", CLI, "    if not proxy or (request.host and urllib.request.proxy_bypass(request.host)):\n",
     "    if not proxy:\n", [XT(EG_ROUTE, "no-proxy-for-localhost")]),
    ("a proxy for another scheme counts", CLI, "    proxy = urllib.request.getproxies().get(request.type)\n",
     "    proxy = next(iter(urllib.request.getproxies().values()), None)\n", [XT(EG_ROUTE, "a-proxy-for-https-only")]),
    # Whom the notice names.
    ("the notice does not name the proxy", CLI, EG_NONE, "            pass\n",
     [XT(EG_ROUTE, "http-proxy"), XT(EG_ROUTE, "another-host-through-a-proxy")]),
    ("the notice names the proxy with its user name and password", CLI, EG_NONE,
     EG_NONE.replace("{_where(proxy)}", "{proxy}"), [XT(EG_ROUTE, "lower-case-proxy-with-a-password")]),
    ("the notice does not name the Ollama host", CLI, '        to = f"ollama at {_where(host)}"\n',
     '        to = "ollama"\n', [XT(EG_OLLAMA, "another-host"), XT(EG_ROUTE, "another-host-through-a-proxy")]),
    ("the notice names the Ollama host with its user name and password", CLI, '        to = f"ollama at {_where(host)}"\n',
     '        to = f"ollama at {host}"\n', [XT(EG_OLLAMA, "user-and-password")]),
    ("the notice leaves out the port", CLI, '    return host if port is None else f"{host}:{port}"\n',
     "    return host\n", [XT(EG_OLLAMA, "private-address"), XT(EG_ROUTE, "http-proxy")]),
    ("an IPv6 host is not put in brackets", CLI, '    host = f"[{host}]" if ":" in host else host\n', "",
     [XT(EG_OLLAMA, "ipv6-another-host")]),
    ("a host with no scheme cannot be read", CLI, 'urlsplit(url if "//" in url else "//" + url)', "urlsplit(url)",
     [XT(EG_OLLAMA, "no-scheme"), XT(EG_ROUTE, "another-host-through-a-proxy")]),
    ("whom the notice names is not escaped", CLI, "to the provider {term(to)}:", "to the provider {to}:",
     [XT(EG_OLLAMA, "control-characters")]),
    ("a notice that cannot be written does not stop the call", EXPL, "    if before:\n        before(user)\n",
     "    if before:\n        try:\n            before(user)\n        except Exception:\n            pass\n",
     [XT("test_a_notice_that_cannot_be_written_stops_the_call")]),
    # Here is a loopback host and nothing else.
    ("a link-local address counts as this machine", CLI, "ipaddress.ip_address(host).is_loopback",
     "(ipaddress.ip_address(host).is_loopback or ipaddress.ip_address(host).is_link_local)",
     [XT(EG_OLLAMA, "link-local-address")]),
    ("a name that ends in localhost counts as this machine", CLI, '        return host == "localhost" or ipaddress',
     '        return str(host).endswith("localhost") or ipaddress', [XT(EG_OLLAMA, "a-name-that-ends-in-localhost")]),
    # A model that holds the copy from before the collector dropped it.
    ("a model that holds the last-applied annotation sends it", EXPL, '"labels": _labels(e["labels"])})',
     '"labels": e["labels"]})', [XT(EG_HELD)]),
    ("every annotation of an entity that holds the copy is left out", EXPL,
     '    return {**labels, "annotations": {k: v for k, v in ann.items() if k != LAST_APPLIED}}\n',
     '    return {**labels, "annotations": {}}\n', [XT(EG_HELD)]),
    ("the labels of an entity that holds the copy are left out", EXPL,
     '    return {**labels, "annotations": {k: v for k, v in ann.items() if k != LAST_APPLIED}}\n',
     '    return {"annotations": {k: v for k, v in ann.items() if k != LAST_APPLIED}}\n', [XT(EG_HELD)]),
    # The two other kinds whose labels the collector keeps.
    ("a Service keeps the last-applied annotation", K8S, EG_SVC, EG_SVC.replace("_labels(md))", EG_FULL),
     # Since slice 8g the journal scrubs the annotation before the collector reads a new file.
     ["tests/test_v2_journal_size.py::test_a_row_journaled_before_the_scrub_puts_no_last_applied_annotation_of_a"
      "_service_or_policy_in_the_model[service]"]),
    ("a NetworkPolicy keeps the last-applied annotation", K8S, EG_NP, EG_NP.replace("_labels(md))", EG_FULL),
     # Since slice 8g the journal scrubs the annotation before the collector reads a new file.
     ["tests/test_v2_journal_size.py::test_a_row_journaled_before_the_scrub_puts_no_last_applied_annotation_of_a"
      "_service_or_policy_in_the_model[network-policy]"]),
]

# Slice 8f: the store records the version of its layout, and each journal row the tool's version.
SV = "tests/test_v2_schema_version.py"
SV_WATCH = "test_watch_brings_a_model_of_3170fd5_up_to_date_and_changes_no_row"
SV_ROW = "test_a_new_journal_row_names_the_tool_version_and_a_migrated_one_says_not_known"
SV_WRITERS = "test_every_verb_that_writes_brings_an_older_model_up_to_date"
SV_READERS = "test_a_verb_that_only_reads_refuses_an_older_model_and_leaves_its_bytes"
SV_EARLY = "test_a_model_from_before_the_journal_is_refused_by_a_reader_and_given_its_tables_by_a_writer"
SV_NEWER = "test_every_verb_refuses_a_model_of_a_newer_version_and_leaves_its_bytes"
SV_FAILS = "test_a_migration_that_fails_midway_leaves_the_file_as_it_was"
SV_TWICE = "test_bringing_a_model_up_to_date_twice_changes_nothing_the_second_time"
SV_NEW = "test_a_new_database_is_at_this_version_and_its_journal_has_the_column"
SV_OTHER = "test_a_file_that_is_no_model_is_treated_as_before_and_never_as_an_older_one"
SV_LACKS = "test_a_file_at_this_version_that_lacks_a_table_of_the_model_is_given_the_layout"
SV_DUMP = "test_a_dump_of_a_model_of_this_version_is_brought_up_to_date_and_keeps_what_its_rows_say"
SV_RACE = "test_a_writer_that_waited_while_another_brought_the_model_up_to_date_opens_it"
SV_PACKAGE = "test_the_tool_version_a_journal_row_names_is_the_package_version"
SV_LACKS_CASES = ("no-model", "model-without-a-table")
SV_DUMP_CASES = ("this-version", "migrated")
SV_WRITE = ("ingest", "watch", "bench", "prune")
SV_READ = ("findings", "incidents", "plan", "explain", "ask", "reach")
SV_CASES = ("new-file", "empty-file", "empty-file-read", "in-memory")
SV_SCRIPT = '        return (JOURNAL_TO_1 if journal else "") + SCHEMA + f"PRAGMA user_version={SCHEMA_VERSION};\\n"\n'
SV_BEGIN = '            self.db.execute("BEGIN IMMEDIATE")\n'
SV_RUN = '                self.db.execute(statement)\n'
SV_AGAIN = ("        if self._steps(write) is None:\n            return\n        try:\n" + SV_BEGIN
            + "            steps = self._steps(write)  # another writer may have changed the file since the first read\n")
SV_CURRENT = "        if version == SCHEMA_VERSION and tables >= MODEL_TABLES:\n"
SV_KIND = '        older = version < SCHEMA_VERSION and "entities" in tables\n'
SV_JOURNAL = '        journal = older and "snapshots" in tables and "tool_version" not in {\n'
SV_HAS = (' and "tool_version" not in {\n'
          '            r[1] for r in self.db.execute("PRAGMA table_info(snapshots)")}\n')
SV_OLDER = '        if older and not write:\n'
SV_INSERT = ('        self.db.execute("INSERT OR IGNORE INTO snapshots VALUES (?,?,?,?,?,?,?)",\n'
             "                        (source, at, digest, status, received_at, content, TOOL_VERSION))")


def VT(name, case=None):
    return f"{SV}::{name}" + (f"[{case}]" if case else "")


MUTANTS += [
    # A new database is at this version.
    ("the version is not set when the layout is written", STORE, SV_SCRIPT,
     SV_SCRIPT.replace(' + f"PRAGMA user_version={SCHEMA_VERSION};\\n"', ""),
     [VT(SV_NEW, c) for c in SV_CASES] + [VT(SV_WATCH), VT(SV_WRITERS, "watch"), VT(SV_TWICE)]),
    ("the journal of a new database has no column for the tool's version", STORE,
     'content TEXT NOT NULL, """ + WRITTEN_BY + """,\n', "content TEXT NOT NULL,\n",
     [VT(SV_NEW, c) for c in SV_CASES]),
    # A newer model is refused, with both numbers, before anything is written.
    ("a model of a newer version is opened as this one", STORE, "        if version > SCHEMA_VERSION:\n",
     "        if False:\n", [VT(SV_NEWER, v) for v in sorted(SV_WRITE + SV_READ)]),
    ("only a model two versions newer is refused", STORE, "        if version > SCHEMA_VERSION:\n",
     "        if version > SCHEMA_VERSION + 1:\n", [VT(SV_NEWER, "findings"), VT(SV_NEWER, "ingest")]),
    ("a newer model is refused only for a reader", STORE, "        if version > SCHEMA_VERSION:\n",
     "        if version > SCHEMA_VERSION and not write:\n", [VT(SV_NEWER, v) for v in SV_WRITE]),
    ("the refusal of a newer model does not give its version", STORE,
     "(its schema version is {version}, and\"\n                             f\" this tool reads version {SCHEMA_VERSION}), so it is not read",
     "(this tool reads version {SCHEMA_VERSION}), so it is not read", [VT(SV_NEWER, "findings")]),
    ("the journal mode is set before the version is read", STORE,
     "        self.db.row_factory = sqlite3.Row\n        try:\n",
     '        self.db.row_factory = sqlite3.Row\n        self.db.execute("PRAGMA journal_mode=DELETE")\n        try:\n',
     [VT(SV_NEWER, "findings"), VT(SV_READERS, "findings")]),
    # An older model: a writer brings it up to date, a reader does not.
    ("an older model is stamped with this version and not changed", STORE, SV_SCRIPT,
     SV_SCRIPT.replace('(JOURNAL_TO_1 if journal else "") + ', ""),
     [VT(SV_WATCH), VT(SV_ROW)] + [VT(SV_WRITERS, v) for v in SV_WRITE]),
    ("a writer opens an older model as it is", STORE, SV_CURRENT,
     SV_CURRENT.replace(":\n", ' or write and version == 0 and "entities" in tables:\n'),
     [VT(SV_WATCH), VT(SV_ROW)] + [VT(SV_WRITERS, v) for v in SV_WRITE]),
    ("a reader brings an older model up to date", STORE, SV_OLDER, "        if False:\n",
     [VT(SV_READERS, v) for v in SV_READ] + [VT(SV_EARLY), VT(SV_OTHER)]),
    ("a reader opens an older model as it is", STORE, SV_OLDER,
     "        if older and not write:\n            return\n        if False:\n",
     [VT(SV_READERS, v) for v in SV_READ]),
    ("a writer is refused an older model too", STORE, SV_OLDER, "        if older:\n",
     [VT(SV_WATCH), VT(SV_WRITERS, "bench"), VT(SV_FAILS)]),
    ("an older model is known by its journal, which the first ones did not have", STORE,
     SV_KIND, SV_KIND.replace('"entities"', '"snapshots"'), [VT(SV_EARLY), VT(SV_OTHER)]),
    ("a file of something else is refused for a reader as an older model", STORE,
     SV_KIND, SV_KIND.replace('"entities" in tables', "bool(tables)"), [VT(SV_OTHER)]),
    ("the journal's column is added to a table of a file that is no model", STORE, SV_JOURNAL,
     SV_JOURNAL.replace("older and ", ""), [VT(SV_OTHER)]),
    ("the journal's column is added to a model that has no journal", STORE, SV_JOURNAL,
     SV_JOURNAL.replace('"snapshots" in tables and ', ""), [VT(SV_EARLY)]),
    ("the journal's column is added to every file", STORE, SV_SCRIPT,
     SV_SCRIPT.replace("JOURNAL_TO_1 if journal else \"\"", "JOURNAL_TO_1"),
     [VT(SV_EARLY), VT(SV_OTHER)] + [VT(SV_NEW, c) for c in SV_CASES]),
    ("a model at this version is brought up to date again", STORE, SV_CURRENT,
     "        if False:\n", [VT(SV_TWICE)]),
    # Review of 8f: a file at this version that lacks a table of the model is given the layout.
    ("a file at this version is taken for a whole model", STORE, SV_CURRENT,
     "        if version == SCHEMA_VERSION:\n", [VT(SV_LACKS, c) for c in SV_LACKS_CASES]),
    ("the model's index counts as one of its tables", STORE,
     'MODEL_TABLES = frozenset(re.findall(r"CREATE TABLE IF NOT EXISTS (\\w+)", SCHEMA))',
     'MODEL_TABLES = frozenset(re.findall(r"CREATE (?:TABLE|INDEX) IF NOT EXISTS (\\w+)", SCHEMA))',
     [VT(SV_TWICE), VT(SV_LACKS, "model-without-a-table")]),
    ("a model at this version that lacks a table is refused to a reader as an older one", STORE,
     SV_KIND, SV_KIND.replace("version < SCHEMA_VERSION and ", ""), [VT(SV_LACKS, "model-without-a-table")]),
    # Review of 8f: a journal that has the column (a dump does not keep user_version) keeps it.
    ("the column is added to a journal that has it", STORE, SV_HAS, "\n",
     [VT(SV_DUMP, c) for c in SV_DUMP_CASES]),
    # Review of 8f: what the transaction does is read again under the write lock.
    ("what the migration does is not read again under the lock", STORE, SV_AGAIN,
     "        steps = self._steps(write)\n        if steps is None:\n            return\n        try:\n" + SV_BEGIN,
     [VT(SV_RACE)]),
    ("the migration does not take the write lock first", STORE, SV_BEGIN, SV_BEGIN.replace(" IMMEDIATE", ""),
     [VT(SV_RACE)]),
    ("a store does not wait while another writer holds the lock", STORE, "        self.db = sqlite3.connect(path)\n",
     "        self.db = sqlite3.connect(path, timeout=0)\n", [VT(SV_RACE)]),
    # All of it or none, and no traceback.
    ("the migration is not one transaction", STORE, SV_BEGIN, "", [VT(SV_FAILS)]),
    ("the migration commits after its first step", STORE, SV_RUN,
     SV_RUN + "                if statement.startswith(\"ALTER\"):\n                    self.db.commit()\n",
     [VT(SV_FAILS)]),
    ("a refused file is left open, with what was done to it not yet undone", STORE,
     "        except StoreError:\n            self.db.close()\n            raise\n",
     "        except StoreError:\n            raise\n", [VT(SV_FAILS)]),
    ("a migration that fails is SQLite's error, not a refusal", STORE,
     "        except sqlite3.Error as exc:  # the caller", "        except sqlite3.IntegrityError as exc:  # the caller",
     [VT(SV_FAILS)]),
    # What a journal row says of the tool that wrote it.
    ("a migrated journal row is given this tool's version", STORE,
     "WRITTEN_BY = f\"tool_version TEXT NOT NULL DEFAULT '{TOOL_VERSION_NOT_KNOWN}'\"",
     "WRITTEN_BY = f\"tool_version TEXT NOT NULL DEFAULT '{TOOL_VERSION}'\"",
     [VT(SV_WATCH), VT(SV_ROW), VT(SV_EARLY)] + [VT(SV_WRITERS, v) for v in SV_WRITE]),
    ("a new journal row does not name the tool's version", STORE, SV_INSERT,
     '        self.db.execute("INSERT OR IGNORE INTO snapshots (source, at, digest, status, received_at, content)"\n'
     '                        " VALUES (?,?,?,?,?,?)", (source, at, digest, status, received_at, content))',
     [VT(SV_ROW)] + [VT(SV_WRITERS, v) for v in SV_WRITE] + [VT(SV_NEW, c) for c in SV_CASES]),
    ("a new journal row says its version is not known", STORE, "received_at, content, TOOL_VERSION))",
     "received_at, content, TOOL_VERSION_NOT_KNOWN))", [VT(SV_ROW)]),
    ("the tool's version is the words for not known", SCHEMA, 'TOOL_VERSION = "0.1.0"\n',
     'TOOL_VERSION = "not known"\n', [VT(SV_ROW)]),
    # Since slice 8i the package's version is read from TOOL_VERSION, so a new value of the constant
    # is the package's too: the version that can differ is one pyproject.toml writes itself.
    ("the tool's version is not the package's", "pyproject.toml", 'dynamic = ["version"]\n', 'version = "0.1.1"\n',
     [VT(SV_PACKAGE)]),
]

# Slice 8k: a wildcard in a Resource takes in the "/", so the Resource is held against the bucket's
# ARN and against the ARN of each of its objects.
W_TABLE = "test_resource_pattern_reaches_a_bucket_and_its_objects_as_iam_reads_its_wildcards"
W_FAULT = "test_wildcard_in_or_after_a_bucket_name_reaches_the_objects_it_takes_in"
W_ORACLE = "test_scopes_of_random_short_resources_are_those_found_by_trying_every_key"
W_FIXTURES = "test_every_scope_the_fixtures_produce_is_what_it_was_before_slice_8k"
W_WHOLE = "    whole = _glob(resource, name, False)\n"
W_SOME = "    some = any(i < n for i in places)\n"
W_HELD = "    held = [i for i in places if wild <= i <= star]\n"
W_EVERY = '    every = bool(held) and all(n - k in places for k in range(1, resource.count("?", max(held))))\n'
W_PLACES = '    _scan(resource, name + "/", False, places)\n'
W_FIELDS = '        if not all(_glob(field, part, False) for field, part in zip(fields, S3_PREFIX.split(":")[:5])):\n'
W_LAST = "        resource, name = fields[5], bucket\n"

MUTANTS += [
    # The three answers: the bucket, every object, some object.
    ("the bucket's own ARN is not held against the Resource", POL, W_WHOLE, "    whole = False\n",
     [HT(W_TABLE), HT(W_FAULT), HT(W_ORACLE), HT(W_FIXTURES), HT(H_SCOPE)]),
    ("every object read as some", POL, W_EVERY, "    every = False\n",
     [HT(W_TABLE), HT(W_FAULT), HT(W_ORACLE), HT(W_FIXTURES)]),
    ("some objects read as none", POL, W_SOME, "    some = False\n",
     [HT(W_TABLE), HT(W_FAULT), HT(W_ORACLE), HT(W_FIXTURES)]),
    ("the bucket and every object given as two scopes", POL,
     '    if whole and every:\n        return ("bucket-and-objects",)\n    return', "    return",
     [HT(W_TABLE), HT(W_FAULT), HT(W_ORACLE), HT(H_SCOPE)]),
    ('the shortcut for "*" gone, so it reaches a bucket only if the name has no line break', POL,
     '    if resource == "*":\n        return ("bucket-and-objects",)\n', "", [HT(W_TABLE)]),
    # The wildcards and the "/".
    ('a * does not take a "/"', POL, '                    nxt[i] = nxt[i] or c != "\\n"\n',
     '                    nxt[i] = nxt[i] or c not in "\\n/"\n', [HT(W_TABLE), HT(W_FAULT), HT(W_ORACLE)]),
    ('a ? does not take a "/"', POL, '(p == "?" and c != "\\n")', '(p == "?" and c not in "\\n/")',
     [HT(W_TABLE), HT(W_ORACLE)]),
    # Some object: what is left of the pattern after the bucket and the "/".
    ("a key of no character counted as an object", POL, W_SOME, "    some = bool(places)\n", [HT(W_TABLE), HT(W_ORACLE)]),
    ("every place of the pattern taken as open after the bucket", POL,
     "        places.update(i for i in range(n + 1) if at[i])\n", "        places.update(range(n + 1))\n",
     [HT(W_TABLE), HT(W_FAULT), HT(W_ORACLE), HT(W_FIXTURES)]),
    ("the key matched without letter case", POL, W_PLACES, W_PLACES.replace("False", "True"), [HT(W_TABLE), HT(H_TABLE)]),
    # Every object.
    ("every object, from a place where part of a key is still named", POL, W_HELD,
     "    held = [i for i in places if i <= star]\n", [HT(W_TABLE), HT(W_FAULT), HT(W_ORACLE), HT(W_FIXTURES)]),
    ("every object, from a place with no * left", POL, W_HELD, "    held = [i for i in places if wild <= i]\n",
     [HT(W_TABLE), HT(W_ORACLE)]),
    ("a key shorter than the ? left taken as matched", POL, W_EVERY, "    every = bool(held)\n", [HT(W_TABLE)]),
    ("a key shorter than the ? left never matched by ? alone", POL, W_EVERY, W_EVERY.replace("n - k in places", "False"),
     [HT(W_TABLE), HT(W_ORACLE)]),
    ("the ? left counted from the first place that holds, not the last", POL, W_EVERY,
     W_EVERY.replace("max(held)", "min(held)"), [HT(W_TABLE)]),
    # The fields before the name.
    ("a Resource of another service reaches the bucket", POL, W_FIELDS, W_FIELDS.replace("zip(fields,", "zip(fields[:2],"),
     [HT(W_TABLE), HT(W_ORACLE), HT(H_SCOPE)]),
    ("a field before the name matched without letter case", POL, W_FIELDS,
     W_FIELDS.replace("_glob(field, part, False)", "_glob(field, part, True)"), [HT(W_TABLE)]),
    ('a ":" in a key counted as the end of a field', POL, '    fields = resource.split(":", 5)\n',
     '    fields = resource.split(":")\n', [HT(W_TABLE)]),
    ("a Resource of fewer fields reaches nothing", POL, W_LAST, W_LAST + "    else:\n        return ()\n",
     [HT(W_TABLE), HT(W_ORACLE), HT(H_SCOPE), HT(H_BOUND)]),
    # What resolve keeps.
    ("only the first scope of a Resource kept", POL, '                    g["scopes"].update(scope)\n',
     '                    g["scopes"].add(scope[0])\n', [HT(W_FAULT)]),
    ("a bucket the Resource does not reach given a grant of no scope", POL,
     "                    if not scope:\n", "                    if scope is None:\n", [HT(W_FAULT), HT(W_FIXTURES)]),
    # The cost.
    ("each place found by a scan of its own from the start of the pattern", POL, W_PLACES,
     '    places.update(i for i in range(n + 1) if _scan(resource[:i], name + "/", False)[0])\n', [HT(H_BOUND)]),
]

# The review of slice 8k: the first field of a Resource of six fields is held to "arn" as the
# other four are; no test held it.
MUTANTS += [
    ('a Resource whose first field is not "arn" reaches the bucket', POL, W_FIELDS,
     W_FIELDS.replace('zip(fields, S3_PREFIX.split(":")[:5])', 'zip(fields[1:], S3_PREFIX.split(":")[1:5])'),
     [HT(W_TABLE)]),
]

# Slice 8m: a "*" that ends a field before an S3 name may reach past the colon; the role or user
# that holds such a Resource is marked, naming the policy and the Resource.
AM = "tests/test_v2_arn_field_mark.py"
M_TABLE = "test_resource_is_marked_exactly_when_a_star_ending_a_field_reaches_objects_the_fields_do_not"
M_ORACLE = "test_marking_agrees_with_a_wide_and_a_field_reading_of_random_resources"
M_ALLOW = "test_allow_statement_on_s3_with_a_marked_resource_gives_one_line_and_reads_the_grant_as_before"
M_ORDER = "test_one_line_for_each_marked_resource_of_each_policy_in_a_fixed_order"
M_HOSTILE = "test_hostile_resource_and_policy_name_are_quoted_and_cut_so_the_words_after_them_are_shown"
M_BOUND = "test_many_marked_resources_give_a_bounded_number_of_lines_in_bounded_steps"
M_ESTATE = "test_marked_resource_marks_each_role_and_user_that_holds_it_and_opens_the_finding_on_it"
M_KEPT = "test_kept_policy_keeps_its_line_and_a_policy_changed_to_another_form_drops_it"
M_FIX = "test_no_resource_written_in_the_fixtures_is_marked_so_no_output_of_them_changes"
M_FEW = "    if len(parts) < 6:\n        return False\n"
M_STAR = '        star = part.find("*", len(part.rstrip("*?")))\n'
M_HEAD = "        if star >= 0 and _glob(part[:star + 1], want, False):\n"
M_BEFORE = "        if not _glob(part, want, False):\n            return False\n"
M_NONE = "    else:\n        return False\n    name = parts[5]\n"
M_LEAD = '    lead = name[:len(name) - len(name.lstrip("*?"))]\n'
M_EVERY = '    return not ("*" in lead and all(_glob(part, want, False) for part, want in zip(parts, head)))\n'
M_PAST = "            past.setdefault(ref, set()).update(r for r in resources if _past_colon(read[r][0]))\n"
M_LINES = "        apart.update(PAST_COLON.format(_quoted(r), _quoted(ref)) for r in found[:PAST_COLON_LINES])\n"
M_MORE = "            apart.add(PAST_COLON_MORE.format(len(found) - PAST_COLON_LINES, _quoted(ref)))\n"
M_QUOTE = "    return repr(value[:VALUE_LIMIT])[:VALUE_LIMIT + 2]\n"


def MT(name, case=None):
    return f"{AM}::{name}" + (f"[{case}]" if case else "")


MUTANTS += [
    # Which Resources are marked.
    ("no Resource is marked", POL, M_FEW, "    if True:\n        return False\n",
     [MT(M_TABLE), MT(M_ORACLE), MT(M_ALLOW), MT(M_ORDER), MT(M_HOSTILE), MT(M_BOUND), MT(M_ESTATE), MT(M_KEPT),
      MT(M_FIX)]),
    ('a Resource of fewer than five ":" with a "*" is marked, though it is read whole', POL, M_FEW,
     '    if len(parts) < 6:\n        return "*" in resource\n', [MT(M_TABLE), MT(M_FIX)]),
    ("a Resource with no wildcard ending a field before the name is marked", POL, M_NONE, "    name = parts[5]\n",
     [MT(M_TABLE), MT(M_ORACLE), MT(M_ALLOW), MT(M_FIX)]),
    ('a "*" anywhere in a field read as expanding past the colon', POL, M_STAR, '        star = part.find("*")\n',
     [MT(M_TABLE), MT(M_ORACLE)]),
    ('a "?" that ends a field read as expanding past the colon', POL, M_STAR,
     '        star = max(part.find("*", len(part.rstrip("*?"))), part.rfind("?"))\n', [MT(M_TABLE)]),
    ('a field that ends in "*?" read as not ending in a "*"', POL, M_STAR,
     '        star = part.find("*", len(part.rstrip("*")))\n', [MT(M_TABLE), MT(M_ORACLE)]),
    ('the part of the field before the "*" not held to the start of the ARN', POL, M_HEAD,
     "        if star >= 0:\n", [MT(M_TABLE), MT(M_ORACLE)]),
    ('the field that ends in "*" held to its field whole', POL, M_HEAD,
     "        if star >= 0 and _glob(part, want, False):\n", [MT(M_TABLE), MT(M_ORACLE)]),
    ('the fields before the "*" not held to the ARN', POL, M_BEFORE, "", [MT(M_TABLE), MT(M_ORACLE)]),
    ("a name part that reaches every object it could reach past the colon marked all the same", POL, M_EVERY,
     "    return True\n", [MT(M_TABLE), MT(M_ORACLE), MT(M_ALLOW)]),
    ('a name part that starts with "*" left unmarked when a field fails one by one', POL, M_EVERY,
     '    return not "*" in lead\n', [MT(M_TABLE), MT(M_ORACLE)]),
    ('a name part with a "*" anywhere left unmarked', POL, M_LEAD, "    lead = name\n",
     [MT(M_TABLE), MT(M_ORACLE), MT(M_ALLOW), MT(M_ESTATE), MT(M_KEPT)]),
    ('a name part that starts with "?" left unmarked', POL, M_EVERY, M_EVERY.replace('"*" in lead', "lead"),
     [MT(M_TABLE), MT(M_ORACLE)]),
    # Which statements give a line.
    ("a Resource marked only when it reaches a bucket field by field", POL, M_PAST,
     M_PAST.replace("_past_colon(read[r][0]))", "_past_colon(read[r][0]) and any(_bucket_scope(read[r][0], b) for b in buckets))"),
     [MT(M_ALLOW), MT(M_BOUND)]),
    ("a Deny statement's Resource marked", POL, "                deny_refs.append(where)\n",
     "                deny_refs.append(where)\n"
     '                past.setdefault(ref, set()).update(r for r in _list(st.get("Resource")) if _past_colon(r))\n',
     [MT(M_ALLOW)]),
    ("a NotResource statement's Resources marked", POL,
     '                markers.add(f"{where}: NotAction/NotResource not evaluated")\n',
     '                markers.add(f"{where}: NotAction/NotResource not evaluated")\n'
     '                past.setdefault(ref, set()).update(r for r in _list(st.get("NotResource")) if _past_colon(r))\n',
     [MT(M_ALLOW)]),
    ("a statement of no S3 action marked", POL, "            s3_actions = [a for a in actions if _could_be_s3(a)]\n",
     "            past.setdefault(ref, set()).update(r for r in resources if _past_colon(r))\n"
     "            s3_actions = [a for a in actions if _could_be_s3(a)]\n", [MT(M_ALLOW)]),
    ("every line names the first policy", POL, M_PAST, M_PAST.replace("past.setdefault(ref,", "past.setdefault(\"inline:p\","),
     [MT(M_ORDER), MT(M_ESTATE)]),
    # The line.
    ("the Resource written as it is", POL, M_LINES, M_LINES.replace("_quoted(r)", "r"), [MT(M_ALLOW), MT(M_HOSTILE)]),
    ("the policy written as it is", POL, M_LINES, M_LINES.replace("_quoted(ref)", "ref"),
     [MT(M_ALLOW), MT(M_HOSTILE), MT(M_ESTATE)]),
    ("a value not cut", POL, M_QUOTE, "    return repr(value)\n", [MT(M_HOSTILE)]),
    ("a value cut only before its escapes are written", POL, M_QUOTE, "    return repr(value[:VALUE_LIMIT])\n",
     [MT(M_HOSTILE)]),
    ("the line says other buckets, not any bucket", POL, ' it may reach in any bucket by a', ' it may reach in other buckets by a',
     [MT(M_ALLOW)]),
    # The bound.
    ("no limit to the lines of a policy", POL, M_LINES, M_LINES.replace("found[:PAST_COLON_LINES]", "found"), [MT(M_BOUND)]),
    ("the Resources past the limit not counted", POL, "        if len(found) > PAST_COLON_LINES:\n",
     "        if False:\n", [MT(M_BOUND)]),
    ("a count line at the limit itself", POL, "        if len(found) > PAST_COLON_LINES:\n",
     "        if len(found) >= PAST_COLON_LINES:\n", [MT(M_BOUND)]),
    ("the count of every Resource, not of the rest", POL, M_MORE, M_MORE.replace("len(found) - PAST_COLON_LINES", "len(found)"),
     [MT(M_BOUND)]),
    ("the last Resources given lines, not the first", POL, "        found = sorted(found)\n",
     "        found = sorted(found, reverse=True)\n", [MT(M_BOUND)]),
    ("each Resource scanned whole, against itself", POL, M_HEAD,
     M_HEAD.replace("_glob(part[:star + 1], want, False)", "_glob(part[:star + 1], want, False) and _glob(resource, resource, False)"),
     [MT(M_BOUND)]),
    # Through the collector.
    ("a group's attached policies not read for its members", AWS,
     '        for arn in g["attrs"].get("attached_policies") or []:\n', "        for arn in []:\n", [MT(M_ESTATE)]),
    ("a role's or user's marks kept from its last read", AWS,
     '    markers = sorted(set(markers) | set(kept) | {m["text"] for m in a.get("change_markers") or []})\n',
     '    markers = sorted(set(markers) | set(kept) | set(a.get("not_evaluated") or [])'
     ' | {m["text"] for m in a.get("change_markers") or []})\n', [MT(M_KEPT), MT(M_ESTATE)]),
    ("a role's attached policies not read", AWS, '    for arn in a.get("attached_policies", []):\n',
     "    for arn in []:\n", [MT(M_ESTATE)]),
    ("a group's inline policies not read for its members", AWS,
     '        pols += [(f"group:{name}:inline:{n}", d) for n, d in sorted((g["attrs"].get("inline_policies") or {}).items())]\n',
     "        pass\n", [MT(M_ESTATE)]),
    # Slice 6o turned this round: the mark cannot add an action, so admin_wildcard is known beside it.
    ("a marked principal's admin_wildcard read as not known, as before slice 6o", SCHEMA, GL_READS, "            pass\n",
     [MT(M_ESTATE)]),
    ("a kept user not read again", AWS, '        users = [u["id"] for u in store.entities("iam_user", SOURCE)]\n',
     "        users = []\n", [MT(M_KEPT)]),
]

# The review of slice 8m: the letter case of the fields, a policy of several statements, and the cut
# at 200 characters had no test.
MUTANTS += [
    ('a field before the "*" held to the ARN in any letter case', POL, M_BEFORE, M_BEFORE.replace("False)", "True)"),
     [MT(M_TABLE)]),
    ('the start of the field that ends in "*" held to the ARN in any letter case', POL, M_HEAD,
     M_HEAD.replace("want, False)", "want, True)"), [MT(M_TABLE)]),
    ("the fields of a name part that reaches every key held to the ARN in any letter case", POL, M_EVERY,
     M_EVERY.replace("want, False)", "want, True)"), [MT(M_TABLE)]),
    ("a statement's Resources put in place of those an earlier statement of the policy marked", POL, M_PAST,
     "            past[ref] = {r for r in resources if _past_colon(read[r][0])}\n", [MT(M_ORDER)]),
    ("values cut at 100 characters", POL, "VALUE_LIMIT = 200\n", "VALUE_LIMIT = 100\n", [MT(M_HOSTILE)]),
    ("a value cut only after repr writes it", POL, M_QUOTE, "    return repr(value)[:VALUE_LIMIT + 2]\n", [MT(M_HOSTILE)]),
]
# Slice 8g: what the journal keeps, what reads it, and how prune bounds it.
JS = "tests/test_v2_journal_size.py"
PRUNE = V2 + "prune.py"
SYNTH = V2 + "synth.py"
HIST_PY = V2 + "history.py"
RENDER_PY = V2 + "render.py"
J_READ = "test_a_read_verb_reads_no_journal_content_nor_the_column_after_it"
J_STMT = "test_findings_runs_the_same_statements_however_long_the_journal"
J_PRUNE = "test_prune_removes_the_content_before_a_time_but_the_last_of_each_source"
J_HIST = "test_history_after_prune_is_the_whole_history_from_the_start_on"
J_LATE = "test_a_snapshot_sent_after_prune_is_ordered_as_before"
J_START = "test_a_pruned_history_shows_the_status_at_its_start_not_the_changes_before"
J_REFUSE = "test_prune_refuses_what_ingest_refuses_and_changes_nothing"
J_RAW = "test_a_raw_kubectl_file_leaves_no_value_the_collector_drops_in_the_database_file"
J_EXPORT = "test_the_journal_keeps_what_the_export_keeps_and_the_model_is_the_same"
J_EARLIER = "test_a_file_journaled_before_the_scrub_is_known_when_sent_again"
J_EARLIER_OLDER = "test_a_file_journaled_before_the_scrub_and_sent_after_a_newer_one_adds_no_row"
J_RECORDS = "test_history_after_prune_replays_the_change_records_kept_whole"
J_STREAM = "test_the_history_reads_each_snapshot_when_it_applies_it"
J_SCRUB = "test_prune_scrubs_the_rows_written_before_and_the_file_no_longer_holds_the_value"
J_ZERO = "test_a_value_pruned_is_overwritten_where_it_lay_and_gone_once_vacuum_runs"
J_SYNTH = "test_the_synthetic_estate_is_the_same_for_a_seed_and_changes_a_little_each_day"
J_BOUND = "test_prune_bounds_the_file_and_findings_reads_the_same"
J_READERS = ("ask", "findings", "reach")
J_COLS = '        cols = "source, at, digest, status, received_at" + (", tool_version" if written_by else "")\n'
J_REMOVE = ('    remove = [r for r in rows if before is not None and r["at"] < before and r["size"] and id(r) not in kept]\n')
J_OPEN = "        store = Store(a.db, create=False, write=not a.dry_run, missing=PRUNE_MISSING)\n"
J_SCRUB_ENV = '                            if isinstance(e, dict) and "value" in e and e["value"] != REMOVED:\n'


def JT(name, case=None):
    return f"{JS}::{name}" + (f"[{case}]" if case else "")


MUTANTS += [
    # The read verbs read neither the content nor the column after it.
    ("the journal is read whole on every read", STORE, J_COLS, '        cols = "*"\n', [JT(J_READ, v) for v in J_READERS]),
    ("the journal's tool_version is read on every read", STORE,
     "    def snapshots(self, statuses=None, written_by=False):\n",
     "    def snapshots(self, statuses=None, written_by=True):\n", [JT(J_READ, v) for v in J_READERS]),
    ("findings rebuilds the history every time", CLI, "        if a.history:\n", "        if True:\n",
     [JT(J_READ, "findings"), JT(J_STMT)]),
    # prune: what it removes and keeps.
    ("prune removes nothing", PRUNE, J_REMOVE, "    remove = []\n", [JT(J_PRUNE), JT(J_BOUND)]),
    ("prune keeps no snapshot to start the history from", PRUNE, "    kept = {id(r) for r in base.values()}\n",
     "    kept = set()\n", [JT(J_PRUNE), JT(J_HIST), JT(J_RECORDS)]),
    ("prune starts the history from the first snapshot before the time", PRUNE,
     '                base[r["source"]] = r\n', '                base.setdefault(r["source"], r)\n', [JT(J_PRUNE)]),
    ("a snapshot refused as older is not one the history starts from", PRUNE,
     'REPLAYED = ("applied", "older")', 'REPLAYED = ("applied",)', [JT(J_PRUNE)]),
    ("prune does not record where the history starts", PRUNE,
     '        if p["new_start"] is not None and p["new_start"] != p["start"]:\n', "        if False:\n",
     [JT(J_PRUNE), JT(J_HIST)]),
    ("an earlier prune's start moved back by a prune at an earlier time", PRUNE,
     '"new_start": max(s for s in (start, before) if s is not None) if (start or before) else None}',
     '"new_start": before}', [JT(J_PRUNE)]),
    ("the file is not made smaller", PRUNE, '    if db.execute("PRAGMA freelist_count").fetchone()[0]:\n',
     "    if False:\n", [JT(J_PRUNE), JT(J_BOUND), JT(J_ZERO)]),
    ("what prune removes is left in the file's free pages", PRUNE, '    db.execute("PRAGMA secure_delete=ON")\n',
     '    db.execute("PRAGMA secure_delete=OFF")\n', [JT(J_ZERO)]),
    # The history after prune.
    ("a pruned row is replayed", STORE, "    return [dict(r) for r in self.db.execute(q, [*statuses, PRUNED])]",
     '    return [dict(r) for r in self.db.execute(q, [*statuses, "none"])]', [JT(J_HIST), JT(J_LATE), JT(J_STREAM)]),
    ("the history reads every snapshot before it replays any", HIST_PY,
     '        groups.setdefault(s["at"], {})[s["source"]] = s["digest"]\n',
     '        groups.setdefault(s["at"], {})[s["source"]] = s["digest"]\n'
     '        store.snapshot_content(s["source"], s["at"], s["digest"])\n', [JT(J_STREAM)]),
    ("the history shows the changes before its start", HIST_PY, "        if start is not None and at < start:\n",
     "        if False:\n", [JT(J_HIST), JT(J_START), JT(J_RECORDS)]),
    ("a finding resolved before the start shows as open at it", HIST_PY, '        if change != "resolved":\n',
     "        if True:\n", [JT(J_START)]),
    ("findings --history does not say the journal was pruned", RENDER_PY,
     "        start = store.setting(JOURNAL_START)\n        if start is not None:\n",
     "        start = None\n        if start is not None:\n", [JT(J_HIST)]),
    ("an older snapshot before the start reads as used for the history", RENDER_PY,
     '    if s["status"] == "older" and start is not None and s["at"] < start:\n', "    if False:\n", [JT(J_LATE)]),
    # prune is a verb that writes, under the rules of ingest.
    ("a dry run prunes", CLI, "        if a.dry_run:\n            for line", "        if False:\n            for line",
     [JT(J_PRUNE), JT(J_SCRUB)]),
    ("a dry run brings an older model up to date", CLI, J_OPEN, J_OPEN.replace("write=not a.dry_run", "write=True"),
     [JT(J_REFUSE, "dry-run-older")]),
    ("prune creates the database", CLI, J_OPEN, J_OPEN.replace("create=False", "create=True"),
     [JT(J_REFUSE, "missing")]),
    ("prune takes a model in memory", CLI, '        if a.db == ":memory:":\n            raise StoreError(PRUNE_MISSING)\n',
     "        if False:\n            raise StoreError(PRUNE_MISSING)\n", [JT(J_REFUSE, "in-memory")]),
    ("prune takes a time later than now", CLI, "        if later_than_now(before, now):\n", "        if False:\n",
     [JT(J_REFUSE, "later-than-now")]),
    ("a --before that is not a time escapes as an error", CLI,
     "        except (TypeError, ValueError):\n            raise SystemExit(f\"--before",
     "        except TypeError:\n            raise SystemExit(f\"--before", [JT(J_REFUSE, "not-a-time")]),
    ("a model another command holds escapes as an error", CLI,
     "        except sqlite3.OperationalError as exc:  # another command holds the write lock\n",
     "        except KeyError as exc:  # another command holds the write lock\n", [JT(J_REFUSE, "locked")]),
    # The journal keeps no value the collector drops.
    ("the last-applied annotation is journaled", K8S, "        if isinstance(ann, dict) and LAST_APPLIED in ann:\n",
     "        if False:\n", [JT(J_RAW, "annotation"), JT(J_EXPORT)]),
    ("a container's env value is journaled", K8S, J_SCRUB_ENV, "                            if False:\n",
     [JT(J_RAW, "env"), JT(J_EXPORT)]),
    ("the export's own mark counted as a value taken out", K8S, J_SCRUB_ENV,
     J_SCRUB_ENV.replace(' and e["value"] != REMOVED', ""), [JT(J_EXPORT)]),
    ("the scrub drops every annotation", K8S,
     '            item["metadata"] = {**md, "annotations": {k: v for k, v in ann.items() if k != LAST_APPLIED}}\n',
     '            item["metadata"] = {**md, "annotations": {}}\n', [JT(J_EXPORT)]),
    ("an init container's env value is journaled", K8S,
     'CONTAINER_GROUPS = ("containers", "initContainers", "ephemeralContainers")',
     'CONTAINER_GROUPS = ("containers",)', [JT(J_EXPORT)]),
    ("the journal holds the input unscrubbed", PL,
     '        return {"data": k8s_collector.scrub(data)[0] if scrub else data, "cluster": cluster',
     '        return {"data": data, "cluster": cluster', [JT(J_RAW, "annotation"), JT(J_RAW, "env"), JT(J_EXPORT)]),
    # A file journaled before the scrub is still known by its digest.
    ("the digest a file had before the scrub is not looked for", PL,
     "        earlier = {name: earlier_digests(name, data, self.cluster, self.outside) for name, data in loaded.items()}\n",
     "        earlier = {}\n", [JT(J_EARLIER), JT(J_SCRUB), JT(J_EARLIER_OLDER)]),
    ("a row is matched by the scrubbed digest only", PL, "        same = {d, *earlier}\n", "        same = {d}\n",
     [JT(J_EARLIER)]),
    ("a file known by its earlier digest is journaled again under the scrubbed one", PL,
     '        d = next((e["digest"] for e in same_time if e["digest"] in same), d)\n', "", [JT(J_EARLIER_OLDER)]),
    ("no earlier digest is given for a file the scrub changed", PL,
     "    if source != k8s_collector.SOURCE or not k8s_collector.scrub(data)[1]:\n", "    if True:\n", [JT(J_EARLIER)]),
    # prune scrubs the rows written before.
    ("prune scrubs no row", PRUNE, "            if removed:\n                scrub.append((r, removed))\n",
     "            if False:\n                scrub.append((r, removed))\n", [JT(J_SCRUB)]),
    ("prune does not say a scrubbed row keeps the digest of the file as sent", PRUNE,
     '        out.append("each keeps its digest,', '        out.count("each keeps its digest,', [JT(J_SCRUB)]),
    ("prune counts a row to scrub and leaves it", PRUNE,
     '            store.set_snapshot_content(r["source"], r["at"], r["digest"], _scrubbed(store, r)[0])\n',
     "            pass\n", [JT(J_SCRUB)]),
    # The synthetic estate.
    ("the estate is of another size", SYNTH, 'SIZES = {"roles": 2000, "repositories": 500, "pods": 5000,',
     'SIZES = {"roles": 2000, "repositories": 500, "pods": 500,', [JT(J_SYNTH)]),
    ("every pod is replaced every day", SYNTH, "        generation = _epoch(i, day, 50)\n", "        generation = day\n",
     [JT(J_SYNTH)]),
    ("no user changes", SYNTH, '"accountEnabled": _epoch(u, day, 200) % 2 == 0', '"accountEnabled": True', [JT(J_SYNTH)]),
    ("the seed is not used", SYNTH, '    rng = random.Random(f"{rng_seed}:role:{i}:{version}")\n',
     '    rng = random.Random(f"role:{i}:{version}")\n', [JT(J_SYNTH)]),
]

# The merges before the review of slice 8g: prune refuses a --db path it cannot open in one line,
# as the review of slice 8d made every other verb do (its test names every verb).
J_NOT_OPENED_EXCEPT = "    except (OSError, sqlite3.DatabaseError) as err:"
J_NOT_OPENED_LINE = '        raise SystemExit(f"--db cannot be opened as a model ({term(why)}): {term(a.db)}") from None\n'
# XT names the egress file by now (slice 8e), so the nodes of the exit-code file are written out.
J_NOT_OPENED = [f"{XC}::{X_NOT_OPENED}[{c}]" for c in ("directory", "not-a-database")]
MUTANTS += [
    ("prune leaves a --db path it cannot open as a traceback", CLI, J_NOT_OPENED_EXCEPT,
     "    except ZeroDivisionError as err:", J_NOT_OPENED),
    ("prune prints a --db path it cannot open raw", CLI, J_NOT_OPENED_LINE,
     J_NOT_OPENED_LINE.replace("{term(a.db)}", "{a.db}"), J_NOT_OPENED),
    ("prune's reason for a --db path it cannot open is the system's whole message", CLI,
     "        why = err.strerror if isinstance(err, OSError) and err.strerror else str(err)\n", "        why = str(err)\n",
     J_NOT_OPENED[:1]),
]

# The review of slice 8g: an object of a kind the collector does not read (a Secret, a ConfigMap, a
# workload's pod template) was journaled whole, so a raw file put its values in the database file.
J_KINDS = "test_an_object_of_a_kind_the_collector_does_not_read_is_not_journaled"
J_SHAPES = "test_the_scrub_keeps_a_part_of_another_shape_as_it_is"
J_CONFLICT_BASE = "test_prune_starts_the_history_from_an_applied_snapshot_never_from_a_conflict"
J_KIND_SKIP = '        if item.get("kind") not in READ_KINDS:\n            removed += 1\n            continue\n'
MUTANTS += [
    ("an object of a kind the collector does not read is journaled", K8S, J_KIND_SKIP, "", [JT(J_KINDS)]),
    ("an object left out of the journal is not counted, so prune leaves it in a row written before", K8S,
     "            removed += 1\n            continue\n", "            continue\n", [JT(J_KINDS)]),
    ("a namespace is left out of the journal", K8S, "READ_KINDS = KINDS + (NAMESPACE,)", "READ_KINDS = KINDS",
     [JT(J_KINDS)]),
    # Two controls of the slice that no test held.
    ("a change at the start of a pruned history is shown as open at it, without its cause", HIST_PY,
     "        if start is not None and at < start:\n", "        if start is not None and at <= start:\n",
     [JT(J_START)]),
    ("a snapshot refused as a conflict can be the one the history starts from", PRUNE,
     '            if r["at"] < before and r["status"] in REPLAYED:\n', '            if r["at"] < before:\n',
     [JT(J_CONFLICT_BASE)]),
    ("an ephemeral container's env value is journaled", K8S,
     'CONTAINER_GROUPS = ("containers", "initContainers", "ephemeralContainers")',
     'CONTAINER_GROUPS = ("containers", "initContainers")', [JT(J_EXPORT)]),
    ("an object's spec that is not an object stops the scrub", K8S,
     '        spec = item.get("spec")\n        if isinstance(spec, dict):\n',
     '        spec = item.get("spec")\n        if spec is not None:\n', [JT(J_SHAPES)]),
    ("the scrub makes a list of a container's env that is a string", K8S,
     '                    if isinstance(c, dict) and isinstance(c.get("env"), list):\n',
     '                    if isinstance(c, dict) and c.get("env"):\n', [JT(J_SHAPES)]),
    # prune's --now that is not a time ended in a traceback, where its --before is refused in one line.
    ("prune's --now that is not a time ends in a traceback", CLI,
     "    except (TypeError, ValueError):  # as --before: one line, and nothing changed\n",
     "    except ZeroDivisionError:\n", [JT(J_REFUSE, "now-not-a-time")]),
    ("prune's --now that is not a time is printed raw", CLI,
     '        raise SystemExit(f"--now {term(a.now)} is not an RFC 3339 time; nothing was changed") from None\n',
     '        raise SystemExit(f"--now {a.now} is not an RFC 3339 time; nothing was changed") from None\n',
     [JT(J_REFUSE, "now-not-a-time")]),
]

# Slice 8i: the package installs and runs on its own. The test that builds and installs the wheel
# needs the build backend, which the mutation run does not have, so it is skipped here and has no
# mutant; the CI package job runs it. Mutants of the package data, the extra, the export command,
# the version, the install hint and bench's check each make it fail when it runs with the backend.
PK = "tests/test_v2_packaging.py"
PK_BUILD = "test_the_built_wheel_installs_outside_the_repo_without_anthropic_and_finds_the_known_finding"
PK_SOURCE = "test_the_package_version_is_read_from_tool_version_and_nowhere_else"
PK_FLAG = "test_version_flag_prints_the_tool_version_and_a_verb_is_still_required"
PK_DATA = "test_every_data_file_in_the_package_is_package_data_and_the_rules_are_read_from_the_package"
PK_EXTRA = "test_anthropic_is_an_optional_extra_pinned_as_the_lock_pins_it"
PK_IMPORTS = "test_every_module_imports_and_ingest_and_findings_run_without_anthropic"
PK_HINT = "test_ask_and_explain_with_anthropic_missing_say_how_to_install_it"
PK_BENCH = "test_bench_without_its_fixture_says_where_to_point_it_and_writes_nothing"
PK_CI = "test_ci_package_job_is_pinned_least_privilege_hash_locked_and_runs_the_install_test"
PYPROJECT = "pyproject.toml"
CI_YML = ".github/workflows/ci.yml"
PK_GLOB = '"codeguardian.v2" = ["rules/*.toml"]\n'
PK_NAME_CHECK = '                if exc.name != "anthropic":\n                    raise\n'


def PT(name):
    return f"{PK}::{name}"


MUTANTS += [
    # One version.
    ("the package version written in pyproject.toml", PYPROJECT, 'dynamic = ["version"]\n', 'version = "0.2.0"\n',
     [PT(PK_SOURCE)]),
    ("the package version read from another constant", PYPROJECT, 'version = {attr = "codeguardian.v2.schema.TOOL_VERSION"}',
     'version = {attr = "codeguardian.v2.schema.TOOL_VERSION_NOT_KNOWN"}', [PT(PK_SOURCE)]),
    ("codeguardian.__version__ a second literal that differs", "src/codeguardian/__init__.py",
     "from .v2.schema import TOOL_VERSION as __version__  # noqa: F401\n", '__version__ = "0.2.0"\n',
     [PT(PK_SOURCE), PT(PK_FLAG)]),
    ("no --version flag", "src/codeguardian/cli.py",
     '    ap.add_argument("--version", action="version", version=f"codeguardian {__version__}")\n', "",
     [PT(PK_FLAG)]),
    # The rule files are package data.
    ("only one rule file declared as package data", PYPROJECT, PK_GLOB, '"codeguardian.v2" = ["rules/posture.toml"]\n',
     [PT(PK_DATA)]),
    ("no package data", PYPROJECT, "[tool.setuptools.package-data]\n" + PK_GLOB, "", [PT(PK_DATA)]),
    ("the rules read from the source tree, not the package", RULES,
     'RULES_DIR = Path(__file__).parent / "rules"\n', 'RULES_DIR = Path(__file__).parents[3] / "src/codeguardian/v2/rules"\n',
     [PT(PK_DATA)]),
    # anthropic is an extra.
    ("anthropic a dependency of every install", PYPROJECT, "dependencies = []\n", 'dependencies = ["anthropic==2.3.0"]\n',
     [PT(PK_EXTRA)]),
    ("the extra pinned otherwise than the lock", PYPROJECT, 'anthropic = ["anthropic==2.3.0"]\n',
     'anthropic = ["anthropic>=2"]\n', [PT(PK_EXTRA)]),
    ("anthropic imported when the providers module is", "src/codeguardian/providers.py", "import urllib.request\n",
     "import urllib.request\n\nimport anthropic  # noqa: F401\n", [PT(PK_IMPORTS)]),
    ("anthropic imported when explain is", V2 + "explain.py", "from . import respond\n",
     "import anthropic  # noqa: F401\n\nfrom . import respond\n", [PT(PK_IMPORTS)]),
    ("a missing anthropic shown as the bare import error", CLI, "                raise NotInstalled(NO_ANTHROPIC) from None\n",
     "                raise\n", [PT(PK_HINT)]),
    ("any missing module called a missing anthropic", CLI, PK_NAME_CHECK, "", [PT(PK_HINT)]),
    # bench and its fixture.
    ("bench runs on without its fixture", CLI, "    if missing:\n        from .render import term\n",
     "    if False:\n        from .render import term\n", [PT(PK_BENCH)]),
    ("bench does not check the Kubernetes file", CLI, '"aws/s3-tags.json", "k8s/state.json",', '"aws/s3-tags.json",',
     [PT(PK_BENCH)]),
    ("bench's default fixture one directory too high", CLI,
     'FIXTURES = Path(__file__).resolve().parents[3] / "fixtures" / "chain"\n',
     'FIXTURES = Path(__file__).resolve().parents[4] / "fixtures" / "chain"\n', [PT(PK_BENCH)]),
    # The CI job.
    ("the build backend downloaded without its hash", CI_YML,
     "pip download --quiet --require-hashes --no-deps", "pip download --quiet --no-deps", [PT(PK_CI)]),
    ("the package job may write to the repository", CI_YML,
     "    timeout-minutes: 15\n    permissions:\n      contents: read\n",
     "    timeout-minutes: 15\n    permissions:\n      contents: write\n", [PT(PK_CI)]),
    ("the package job's checkout by tag", CI_YML,
     "      contents: read\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n",
     "      contents: read\n    steps:\n      - uses: actions/checkout@v7 # v7.0.1\n", [PT(PK_CI)]),
    ("the package job does not name the wheelhouse", CI_YML, "          CODEGUARDIAN_WHEELHOUSE: ${{ runner.temp }}",
     "          WHEELHOUSE: ${{ runner.temp }}", [PT(PK_CI)]),
    ("the build backend locked without a hash", "requirements-build.lock",
     "setuptools==80.9.0 \\\n    --hash=sha256:", "setuptools==80.9.0 \\\n    --hash=md5:", [PT(PK_CI)]),
    ("a setuptools floor that cannot read the licence field", PYPROJECT, 'requires = ["setuptools>=77"]',
     'requires = ["setuptools>=75"]', [PT(PK_CI)]),
    ("the package accepts a Python older than CI runs", PYPROJECT, 'requires-python = ">=3.12"\n',
     'requires-python = ">=3.11"\n', [PT(PK_CI)]),
    ("the package job builds on a newer Python than the floor", CI_YML,
     '      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0\n        with:\n'
     '          python-version: "3.12"\n      - run: pip install --quiet --require-hashes -r requirements-dev.lock\n'
     '      - name: Download',
     '      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0\n        with:\n'
     '          python-version: "3.13"\n      - run: pip install --quiet --require-hashes -r requirements-dev.lock\n'
     '      - name: Download', [PT(PK_CI)]),
]

# The review of slice 8i: four controls of the slice that no test held.
MUTANTS += [
    ("bench prints the --fixtures path raw", CLI, "no chain fixture at {term(fx)} (missing", "no chain fixture at {fx} (missing",
     [PT(PK_BENCH)]),
    ("bench takes a directory in a fixture file's place as the file", CLI,
     "    missing = [name for name in BENCH_FILES if not (fx / name).is_file()]\n",
     "    missing = [name for name in BENCH_FILES if not (fx / name).exists()]\n", [PT(PK_BENCH)]),
    ("bench makes its temporary directory before it checks the fixture", CLI,
     "    fx = Path(a.fixtures) if a.fixtures else FIXTURES\n",
     '    db = a.db or str(Path(tempfile.mkdtemp(prefix="codeguardian-bench-")) / "bench.db")\n'
     "    fx = Path(a.fixtures) if a.fixtures else FIXTURES\n", [PT(PK_BENCH)]),
    ("--version prints a literal of today's version", "src/codeguardian/cli.py",
     'version=f"codeguardian {__version__}")', 'version="codeguardian 0.1.0")', [PT(PK_FLAG)]),
]

# Slice 8h: findings and ingest print JSON for programs, ingest --stale-after sets a source's
# refresh period, and an export that could not read some parts exits 5.
MO = "tests/test_v2_machine_output.py"
MACH = V2 + "machine.py"
RENDER = V2 + "render.py"
EXPORT_MAIN = "src/codeguardian/export/__main__.py"
MO_PARITY = "test_the_text_of_findings_can_be_rebuilt_from_the_json_alone"
MO_SHOWS = "test_each_fixture_model_shows_the_marks_it_is_built_for"
MO_EVERY = "test_every_note_of_a_gap_in_the_fixtures_is_under_a_mark_of_a_gap"
MO_MARK = "test_a_note_goes_under_the_mark_its_words_give"
MO_HOSTILE = "test_hostile_text_stays_inside_one_ascii_document_and_whole"
MO_STATES = "test_a_source_that_is_not_current_is_never_current_in_the_json"
MO_CURRENT = "test_the_json_of_a_model_with_every_source_current_says_so_and_exits_0_strict"
MO_VERSION = "test_the_document_is_versioned_sorted_and_the_same_each_time"
MO_TEXT = "test_default_format_is_the_text_as_before"
MO_OPENED = "test_ingest_lists_the_findings_it_opened_and_a_second_ingest_lists_none"
MO_RESOLVED = "test_ingest_lists_the_findings_it_resolved_and_marks_one_reopened"
MO_FAILED = "test_a_failed_source_lists_no_finding_and_its_json_says_failed"
MO_SOURCES = "test_ingest_json_names_each_source_applied_unchanged_refused_or_failed"
MO_REFUSED = "test_ingest_json_refused_options_print_no_document"
MO_PERIOD = "test_stale_after_sets_the_period_findings_reads_on_both_sides_of_it"
MO_MINUTES = "test_a_period_that_is_not_whole_hours_is_shown_in_minutes"
MO_MARKS_PERIOD = "test_stale_marks_on_findings_use_the_period_the_model_keeps"
MO_CLOUDTRAIL = "test_cloudtrail_facts_follow_the_aws_period_and_a_bad_kept_value_reads_as_stale"
MO_BAD = "test_stale_after_refuses_a_source_or_duration_it_does_not_know_with_exit_2"
MO_TWICE = "test_stale_after_naming_one_source_twice_is_refused_with_exit_2"
MO_KEEPS_NONE = "test_a_refused_command_keeps_no_period_and_no_option_sets_none"
MO_EXPORT = "test_export_with_a_part_not_read_exits_5_and_its_manifest_names_it"
MO_EXPORT_HELP = "test_export_help_names_the_status_of_parts_not_read_for_the_kinds_that_have_them"
MO_GH_EXPORT = "test_github_export_read_whole_exits_0_and_with_one_part_not_read_exits_5"
MO_HELP = "test_findings_and_ingest_help_name_the_json_format"
MO_ASK_PERIOD = "test_ask_reach_and_strict_read_the_period_the_model_keeps"
MO_DUMPS = "test_dumps_escapes_markup_and_every_character_outside_ascii_and_reads_back_the_same"
MO_MODELS = ("full", "degraded", "stale", "kept", "hostile")
MO_FLAGS = ("plain", "open", "resolved", "history")
MO_WORDS = ('    NOT_EVALUATED_WORDS = ("not evaluated", "not known", "not read", "could not be read", "not in the data",\n'
            '                       "not in the model", "does not hold", "not listed", "deeper than")\n')[4:]
MO_RANGE = "    if not STALE_AFTER_MIN_SECONDS <= seconds <= STALE_AFTER_MAX_SECONDS:\n"
MO_DURATION = 'DURATION = re.compile(r"([0-9]{1,7})([smhd])")\n'
MO_UNITS = 'UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}\n'
MO_KEPT_FIRST = ('    if any(w in words for w in KEPT_WORDS):\n        return "kept"\n'
                 '    if any(w in words for w in NOT_EVALUATED_WORDS):\n        return "not_evaluated"\n')
MO_SET = '        store.set_setting(f"refresh:{name}", str(seconds))\n'
MO_EPILOG = '        p.epilog = EXIT_STATUS + (NOT_ALL_READ_TEXT if kind in ("aws", "github", "entra") else "")\n'


def MT(name, case=None):
    return f"{MO}::{name}" + (f"[{case}]" if case else "")


def MO_P(models=MO_MODELS, flags=MO_FLAGS):
    return [MT(MO_PARITY, f"{m}-{f}") for m in models for f in flags]


def _without(word):
    return MO_WORDS.replace(f'"{word}", ', "").replace(f', "{word}"', "")


MUTANTS += [
    # findings --format json: each value the text is made from is in the document.
    ("a source's last good run left out of the JSON", MACH, '"last_success": s and s["last_success"]',
     '"last_success": None', MO_P()),
    ("a failed source's error left out of the JSON", MACH, '"error": s and s["error"]', '"error": None',
     MO_P(("degraded", "hostile")) + [MT(MO_HOSTILE)]),
    ("the lists a source could not read left out of the JSON", MACH,
     '"not_evaluated": json.loads(store.setting(f"unread:{name}") or "[]") if s is not None else [],',
     '"not_evaluated": [],', MO_P(("full", "kept", "hostile"))),
    ("the estate a source holds left out of the JSON", MACH, '"estate": store.setting(f"identity:{name}")',
     '"estate": None', MO_P(("full", "hostile")) + [MT(MO_SHOWS, "full"), MT(MO_SHOWS, "hostile"), MT(MO_HOSTILE)]),
    ("a finding's notes left out of the JSON", MACH, '{**{k: f[k] for k in FINDING_FIELDS}, "marks"',
     '{**{k: f[k] for k in FINDING_FIELDS}, "notes": [], "marks"',
     # The stale model has no resolved finding, so its --status resolved case has no note to lose.
     MO_P(("full", "kept")) + MO_P(("stale",), ("plain", "open", "history"))
     + [MT(MO_SHOWS, m) for m in ("full", "stale", "kept", "hostile")]),
    ("the status filter ignored in the JSON", MACH, "                     for f in store.findings(status=status)],\n",
     # Only full and kept hold a resolved finding, so only they tell open from all.
     "                     for f in store.findings()],\n",
     MO_P(("full", "kept"), ("open", "resolved")) + MO_P(("stale",), ("resolved",))),
    ("records held undecided left out of the JSON", MACH,
     '"held": [{"rule_id": r, "records": n} for r, n in sorted(held.items())],', '"held": [],',
     MO_P(("degraded",)) + [MT(MO_SHOWS, "degraded")]),
    ("IAM change records that wait for their role left out of the JSON", MACH,
     '    changes["model_change_role_not_in_model"] = len(store.model_changes(status="pending"))\n',
     '    changes["model_change_role_not_in_model"] = 0\n', MO_P(("degraded",)) + [MT(MO_SHOWS, "degraded")]),
    ("events with no actor left out of the JSON", MACH, '"events_actor_null": int(counts.get("events_actor_null", 0)),',
     '"events_actor_null": 0,', MO_P(("full", "kept"))),
    ("refused snapshots left out of the JSON", MACH, 'for s in store.snapshots(statuses=("older", "conflict"))]',
     'for s in store.snapshots(statuses=())]', MO_P(("stale",)) + [MT(MO_SHOWS, "stale")]),
    ("a snapshot refused as older left out of the JSON", MACH, 'for s in store.snapshots(statuses=("older", "conflict"))]',
     'for s in store.snapshots(statuses=("conflict",))]', MO_P(("stale",))),
    ("the history left out of the JSON", MACH, "    if history is not None:\n        doc[\"history\"]",
     "    if False:\n        doc[\"history\"]", MO_P(flags=("history",))),
    ("the action of a record in the history left out of the JSON", MACH,
     '"action": ev["action"] if ev else None}', '"action": None}', MO_P(("full", "kept"), ("history",))),
    ("the generation time is not the time findings read the model at", MACH,
     '"schema": FINDINGS_SCHEMA, "tool_version": TOOL_VERSION, "generated_at": now,',
     '"schema": FINDINGS_SCHEMA, "tool_version": TOOL_VERSION, "generated_at": None,', [MT(MO_VERSION)]),
    ("a field of the Finding contract left out of the JSON", MACH, '"path", "events", "first_seen"',
     '"path", "first_seen"', [MT(MO_VERSION), MT(MO_PARITY, "full-plain")]),
    ("the document's keys not sorted", MACH, "    text = json.dumps(doc, sort_keys=True, ensure_ascii=True, indent=2)\n",
     "    text = json.dumps(doc, ensure_ascii=True, indent=2)\n", [MT(MO_VERSION)]),
    ("characters outside ASCII written as they are", MACH,
     "    text = json.dumps(doc, sort_keys=True, ensure_ascii=True, indent=2)\n",
     "    text = json.dumps(doc, sort_keys=True, ensure_ascii=False, indent=2)\n",
     [MT(MO_HOSTILE), MT(MO_DUMPS)]),
    ("a < written as it is", MACH, r'text.replace("<", "\\u003c")', "text", [MT(MO_HOSTILE), MT(MO_DUMPS)]),
    ("a > written as it is", MACH, r'.replace(">", "\\u003e")', "", [MT(MO_HOSTILE), MT(MO_DUMPS)]),
    ("a & written as it is", MACH, r'.replace("&", "\\u0026")', "", [MT(MO_DUMPS)]),
    ("the schema's name is another version", SCHEMA, 'FINDINGS_SCHEMA = "codeguardian.findings/1"\n',
     'FINDINGS_SCHEMA = "codeguardian.findings/2"\n', [MT(MO_VERSION)]),
    ("findings prints JSON without --format json", CLI, '        if a.format == "json":\n            from .machine import dumps',
     '        if a.format != "xml":\n            from .machine import dumps', [MT(MO_TEXT)]),
    ("findings --help does not name the schema", CLI, 'help="json: one codeguardian.findings/1 document on stdout,',
     'help="json: one document on stdout,', [MT(MO_HELP)]),
    # The state of each source, and whether all are current.
    ("a source that never ran called current", RENDER, '    if s is None:\n        return "never_run"\n',
     '    if s is None:\n        return "current"\n', [MT(MO_STATES, "never-run")]),
    ("a failed source called current", RENDER, '    if s["status"] != "ok":\n        return "failed"\n',
     '    if False:\n        return "failed"\n', [MT(MO_STATES, "failed")]),
    ("a source dated later than now called current", RENDER,
     '    if later_than_now(s["last_success"], now):\n        return "later_than_now"\n',
     '    if False:\n        return "later_than_now"\n', [MT(MO_STATES, "later-than-now")]),
    ("a source past its period called current", RENDER,
     '    return "stale" if seconds_between(s["last_success"], now) > period else "current"\n',
     '    return "current"\n', [MT(MO_STATES, "stale"), MT(MO_SHOWS, "stale"), MT(MO_PERIOD)]),
    ("a source with a conflict called current", MACH, '    if state == "current" and held:\n',
     "    if False:\n", [MT(MO_STATES, "conflict")]),
    ("every source called current", MACH, '"sources_current": all(s["current"] for s in sources),',
     '"sources_current": True,', [MT(MO_STATES, c) for c in ("never-run", "failed", "stale", "conflict",
                                                              "later-than-now")] + [MT(MO_CURRENT)]),
    # The marks of a finding's notes.
    ("every mark of every finding empty", MACH, '"marks": marks(f["notes"])', '"marks": marks([])',
     [MT(MO_SHOWS, m) for m in ("full", "stale", "kept", "hostile")] + [MT(MO_EVERY), MT(MO_HOSTILE)]),
    ("a stale note not marked stale", MACH, '    if note.startswith(STALE_PREFIX):\n',
     "    if False:\n", [MT(MO_MARK, "stale"), MT(MO_SHOWS, "stale"), MT(MO_EVERY)]),
    ("a note that names stale anywhere marked stale", MACH, '    if note.startswith(STALE_PREFIX):\n',
     "    if STALE_PREFIX in note:\n", [MT(MO_MARK, "stale-later")]),
    ("a value kept from an earlier read not marked kept", MACH,
     'KEPT_WORDS = ("kept from an earlier read", "the model keeps")\n', 'KEPT_WORDS = ("the model keeps",)\n',
     [MT(MO_MARK, "kept-upper"), MT(MO_EVERY)]),
    ("a list the model keeps not marked kept", MACH,
     'KEPT_WORDS = ("kept from an earlier read", "the model keeps")\n', 'KEPT_WORDS = ("kept from an earlier read",)\n',
     [MT(MO_MARK, "keeps"), MT(MO_SHOWS, "hostile"), MT(MO_EVERY)]),
    ("the words of a note read in their letter case", MACH, "    words = note.lower()\n", "    words = note\n",
     [MT(MO_MARK, "kept-upper")]),
    ("not evaluated read before kept", MACH, MO_KEPT_FIRST,
     MO_KEPT_FIRST.split('"kept"\n')[1] + MO_KEPT_FIRST.split('"kept"\n')[0] + '"kept"\n',
     [MT(MO_MARK, "keeps"), MT(MO_SHOWS, "hostile"), MT(MO_EVERY)]),
] + [
    (f'a note that says "{word}" not marked not evaluated', MACH, MO_WORDS, _without(word), [MT(MO_MARK, case)])
    for word, case in (("not evaluated", "not-evaluated"), ("not known", "not-known"), ("not read", "not-read"),
                       ("could not be read", "could-not-be-read"), ("not in the data", "not-in-the-data"),
                       ("not in the model", "not-in-the-model"), ("does not hold", "does-not-hold"),
                       ("not listed", "not-listed"), ("deeper than", "deeper"))
] + [
    ("a note no word places marked not evaluated", MACH, '    return "other"\n', '    return "not_evaluated"\n',
     [MT(MO_MARK, "fact"), MT(MO_MARK, "stale-later"), MT(MO_EVERY)]),
    # ingest lists the findings it opened and resolved.
    ("ingest lists no finding in text", MACH, "        for line in recorder.lines() + _period_lines(set_periods):\n",
     "        for line in _period_lines(set_periods):\n", [MT(MO_OPENED), MT(MO_RESOLVED)]),
    ("ingest lists no finding it resolved", MACH, '                + [f"resolved: {fid}" for fid in resolved])\n',
     "                )\n", [MT(MO_RESOLVED)]),
    ("a reopened finding not named so", MACH, '            reopened += [fid for fid in c.get("opened", []) if fid in j["known"]]\n',
     "            reopened += []\n", [MT(MO_RESOLVED)]),
    ("the findings the model held before a job not read", MACH,
     '            known = {f["finding_id"] for f in store.findings()}\n', "            known = set()\n", [MT(MO_RESOLVED)]),
    ("a failed source called applied in ingest's JSON", MACH,
     '                    out[name] = {"result": "failed", "reason": j["error"]}\n',
     '                    out[name] = {"result": "applied", "reason": None}\n', [MT(MO_FAILED)]),
    ("a snapshot already in the model called applied in ingest's JSON", MACH,
     '                    out[name] = {"result": "unchanged", "reason": None}\n',
     '                    out[name] = {"result": "applied", "reason": None}\n', [MT(MO_SOURCES)]),
    ("why a snapshot was refused left out of ingest's JSON", MACH, '"verdict": refused[name][0]}', '"verdict": None}',
     [MT(MO_SOURCES)]),
    ("an export whose manifest could not be read left out of ingest's JSON", MACH,
     "            if getattr(a, option) and not any(", "            if False and not any(", [MT(MO_SOURCES)]),
    ("ingest's text lines left out of its JSON", MACH, '"lines": out.getvalue().splitlines()', '"lines": []',
     [MT(MO_SOURCES)]),
    ("ingest's JSON says every source is current", MACH, '"current": not held, "not_current": held,',
     '"current": True, "not_current": [],', [MT(MO_FAILED)]),
    ("ingest's JSON gives exit status 0", MACH, '"generated_at": now, "exit_status": code,',
     '"generated_at": now, "exit_status": 0,', [MT(MO_FAILED)]),
    ("ingest --format json keeps stderr to itself", MACH,
     "    sys.stderr.write(err.getvalue())\n    opened, resolved, reopened = recorder.ids()\n",
     "    opened, resolved, reopened = recorder.ids()\n", [MT(MO_FAILED), MT(MO_SOURCES)]),
    ("refused options print a document", MACH,
     "        sys.stderr.write(out.getvalue() + err.getvalue())\n        raise\n", "        code = 1\n", [MT(MO_REFUSED)]),
    # --stale-after: the period the model keeps, on both sides of it.
    ("--stale-after not kept in the model", MACH, MO_SET, "        pass\n",
     [MT(MO_PERIOD), MT(MO_TWICE), MT(MO_KEEPS_NONE), MT(MO_MARKS_PERIOD), MT(MO_BAD, "60m"), MT(MO_BAD, "30d")]),
    ("--stale-after kept even when the command is refused", MACH, MO_SET, MO_SET + "        store.commit()\n",
     [MT(MO_KEEPS_NONE)]),
    ("the period the model keeps not read", STORE, '        kept = self.setting(f"refresh:{collector}")\n',
     "        kept = None\n",
     [MT(MO_PERIOD), MT(MO_MINUTES), MT(MO_MARKS_PERIOD), MT(MO_CLOUDTRAIL), MT(MO_ASK_PERIOD)]),
    ("a fact's staleness read with the default period", STORE, "        period = self.refresh_period(collector)\n",
     "        period = REFRESH_SECONDS.get(collector)\n", [MT(MO_MARKS_PERIOD), MT(MO_CLOUDTRAIL)]),
    ("a CloudTrail fact read with a period of its own", STORE, "        period = self.refresh_period(collector)\n",
     "        period = self.refresh_period(source)\n", [MT(MO_CLOUDTRAIL)]),
    ("a kept period that is no number read as the default", STORE,
     "        period = int(kept) if kept.isascii() and kept.isdigit() else 0\n",
     "        period = int(kept) if kept.isascii() and kept.isdigit() else REFRESH_SECONDS.get(collector)\n",
     [MT(MO_CLOUDTRAIL)]),
    ("a kept period in other digits read as a number", STORE,
     "        period = int(kept) if kept.isascii() and kept.isdigit() else 0\n",
     "        period = int(kept) if kept.isdigit() else 0\n", [MT(MO_CLOUDTRAIL)]),
    ("not_current reads the default period", RENDER,
     "    line, current = source_status(source, s, now, store.refresh_period(source),\n",
     "    line, current = source_status(source, s, now, None,\n", [MT(MO_PERIOD), MT(MO_ASK_PERIOD)]),
    ("the sources' lines read the default period", RENDER,
     '        lines.append("- " + source_status(name, s, now, store.refresh_period(name),\n',
     '        lines.append("- " + source_status(name, s, now, None,\n', [MT(MO_PERIOD), MT(MO_MINUTES)]),
    ("source_status ignores the period it is given", RENDER,
     "    period = REFRESH_SECONDS[name] if period is None else period\n", "    period = REFRESH_SECONDS[name]\n",
     [MT(MO_PERIOD), MT(MO_MINUTES)]),
    ("a period that is not whole hours shown in seconds", RENDER, '    for unit, size in (("h", 3600), ("min", 60)):\n',
     '    for unit, size in (("h", 3600),):\n', [MT(MO_MINUTES)]),
    ("ingest's JSON does not name the periods it set", MACH, '"refresh_set": set_periods,', '"refresh_set": {},',
     [MT(MO_MINUTES)]),
    ("ingest does not say it set a period", MACH, "        for line in recorder.lines() + _period_lines(set_periods):\n",
     "        for line in recorder.lines():\n", [MT(MO_PERIOD)]),
    # --stale-after: what it refuses, with exit 2.
    ("a period shorter than an hour taken", MACH, MO_RANGE,
     MO_RANGE.replace("STALE_AFTER_MIN_SECONDS <=", "0 <="), [MT(MO_BAD, "59m")]),
    ("a period of one hour refused", MACH, MO_RANGE, MO_RANGE.replace("MIN_SECONDS <=", "MIN_SECONDS <"),
     [MT(MO_BAD, "60m")]),
    ("a period longer than 30 days taken", MACH, MO_RANGE, MO_RANGE.replace(" <= STALE_AFTER_MAX_SECONDS", ""),
     [MT(MO_BAD, "31d"), MT(MO_BAD, "721h")]),
    ("a period of 30 days refused", MACH, MO_RANGE, MO_RANGE.replace("<= STALE_AFTER_MAX", "< STALE_AFTER_MAX"),
     [MT(MO_BAD, "30d")]),
    ("aws.cloudtrail taken as a source", MACH, "    if name not in render.COLLECTORS:\n",
     '    if name not in render.COLLECTORS + ("aws.cloudtrail",):\n', [MT(MO_BAD, "cloudtrail")]),
    ("the start of a source's name taken for it", MACH, "    if name not in render.COLLECTORS:\n",
     "    if not any(c.startswith(name) for c in render.COLLECTORS):\n", [MT(MO_BAD, "prefix")]),
    ("a refused source name printed unescaped", MACH, 'f"{render.term(name, 100)} is not a source;',
     'f"{name} is not a source;', [MT(MO_BAD, "hostile-name")]),
    ("an empty duration read", MACH, "    if m is None:\n", "    if m is None and value:\n",
     [MT(MO_BAD, "no-equals"), MT(MO_BAD, "empty")]),
    ("a duration with a point read", MACH, MO_DURATION, MO_DURATION.replace("[0-9]", "[0-9.]"), [MT(MO_BAD, "fraction")]),
    # With the unit's length too, so 2w is read as 14 days, not a crash on a unit with no length.
    ("weeks taken as a unit", MACH, MO_DURATION + MO_UNITS,
     MO_DURATION.replace("[smhd]", "[smhdw]") + MO_UNITS.replace("}", ', "w": 604800}'), [MT(MO_BAD, "weeks")]),
    ("a unit in capitals taken", MACH, "    m = DURATION.fullmatch(value)\n", "    m = DURATION.fullmatch(value.lower())\n",
     [MT(MO_BAD, "upper")]),
    ("digits of other scripts taken", MACH, MO_DURATION, MO_DURATION.replace("[0-9]", "\\d"), [MT(MO_BAD, "arabic-digit")]),
    ("a negative duration read", MACH, MO_DURATION, MO_DURATION.replace("([0-9]", "(-?[0-9]"), [MT(MO_BAD, "negative")]),
    ("a duration of eight digits read", MACH, MO_DURATION, MO_DURATION.replace("{1,7}", "{1,8}"),
     [MT(MO_BAD, "eight-digits")]),
    ("a source named twice takes the last period", MACH, "        if name in out:\n            return None",
     "        if False:\n            return None", [MT(MO_TWICE)]),
    ("ingest goes on when a source is named twice", CLI, "        if wrong:  # before the model is opened",
     "        if False:  # before the model is opened", [MT(MO_TWICE)]),
    # The export: a part not read exits 5.
    ("an export with a part not read exits 0", EXPORT_MAIN, '    return NOT_ALL_READ if m.get("not_evaluated") else 0\n',
     "    return 0\n", [MT(MO_EXPORT)]),
    ("an export with a part not read exits 3, which ingest gives a refusal", EXPORT_MAIN, "NOT_ALL_READ = 5\n",
     "NOT_ALL_READ = 3\n", [MT(MO_EXPORT)]),
    ("a GitHub repository read whole listed as not read, so its export exits 5", EXPORT,
     '        if bad:\n            not_evaluated[e["repository"]["full_name"]] = bad\n',
     '        not_evaluated[e["repository"]["full_name"]] = bad\n', [MT(MO_GH_EXPORT)]),
    ("the help of k8s and falco names a status they never give", EXPORT_MAIN, MO_EPILOG,
     MO_EPILOG.replace('if kind in ("aws", "github", "entra")', "if True"),
     [MT(MO_EXPORT_HELP, "k8s"), MT(MO_EXPORT_HELP, "falco")]),
    ("a refused ingest leaves its uncommitted period, and a lock, behind", CLI,
     "            store.db.rollback()\n            raise\n", "            raise\n",
     [MT("test_a_refused_command_keeps_no_period_and_no_option_sets_none")]),
    ("the help of aws, github and entra does not name exit 5", EXPORT_MAIN, MO_EPILOG,
     MO_EPILOG.replace('if kind in ("aws", "github", "entra")', "if False"),
     [MT(MO_EXPORT_HELP, k) for k in ("aws", "github", "entra")]),
]

# The review of slice 8h: what the merges of the earlier reviews changed under the slice, and a
# kept period outside the bounds of --stale-after.
MO_NO_VERB = "test_the_status_of_an_export_with_parts_not_read_is_one_no_verb_of_version_2_gives"
MO_ESTATE = "test_ingest_json_names_a_broken_export_of_another_estate_refused_not_failed"
MO_BOUNDS = "test_a_kept_period_outside_the_bounds_of_the_option_reads_as_stale_never_as_current"
MO_FULL_STOP = "test_the_text_of_a_source_whose_estate_ends_in_a_full_stop_can_be_rebuilt_from_the_json"
MO_INTERRUPT = "test_an_interrupted_ingest_in_json_writes_what_it_printed_to_stderr_and_no_document"
MO_BOUND = "        return period if STALE_AFTER_MIN_SECONDS <= period <= STALE_AFTER_MAX_SECONDS else 0\n"
MUTANTS += [
    ("an export with a part not read exits 4, which ingest gives a snapshot of another estate", EXPORT_MAIN,
     "NOT_ALL_READ = 5\n", "NOT_ALL_READ = 4\n", [MT(MO_NO_VERB)]),
    ("ingest's JSON calls a broken export of another estate failed", MACH,
     "                result, verdict, reason = self.manifests.get(name) or (\n",
     "                result, verdict, reason = None or (\n", [MT(MO_ESTATE)]),
    ("ingest does not pass on a refusal for the estate made before any job", CLI,
     '                    outcomes[source] = ("refused", "estate", reason)\n', "                    pass\n",
     [MT(MO_ESTATE)]),
    ("ingest does not pass on why an export whose manifest could not be read failed", CLI,
     '                outcomes[source] = ("failed", None, str(exc))\n', '                outcomes[source] = ("failed", None, None)\n',
     [MT(MO_ESTATE)]),
    ("a kept period longer than 30 days read as given", STORE, MO_BOUND,
     MO_BOUND.replace(" <= STALE_AFTER_MAX_SECONDS", ""), [MT(MO_BOUNDS)]),
    ("a kept period shorter than an hour read as given", STORE, MO_BOUND,
     MO_BOUND.replace("STALE_AFTER_MIN_SECONDS <= ", ""), [MT(MO_BOUNDS)]),
    ("a kept period of 30 days read as 0", STORE, MO_BOUND, MO_BOUND.replace("<= STALE_AFTER_MAX", "< STALE_AFTER_MAX"),
     [MT(MO_BOUNDS)]),
    ("a kept period of one hour read as 0", STORE, MO_BOUND, MO_BOUND.replace("MIN_SECONDS <=", "MIN_SECONDS <"),
     [MT(MO_BOUNDS)]),
    ("the full stop that ends an estate's name left out of the JSON", MACH,
     '"estate": store.setting(f"identity:{name}")', '"estate": (store.setting(f"identity:{name}") or "").rstrip(".") or None',
     [MT(MO_FULL_STOP)]),
    ("an interrupted ingest in JSON drops what it printed", MACH, "    except BaseException:\n", "    except Exception:\n",
     [MT(MO_INTERRUPT)]),
    ("a refused duration printed unescaped", MACH, 'f"{render.term(value, 100)} is not a duration;',
     'f"{value} is not a duration;', [MT(MO_BAD, "hostile-duration")]),
]

# Slice 8j: the operator guide, the README's first commands, the links of the documents, the
# license, the changelog and the security policy, each read against the code it describes.
DOCS = "tests/test_v2_docs.py"
GUIDE = "docs/operator-guide.md"
EXPORT_PKG = "src/codeguardian/export/__init__.py"
DOC_STATUSES = "test_the_guide_gives_each_command_exactly_the_exit_statuses_its_help_names"
DOC_CALLS = "test_the_guide_lists_every_call_each_export_may_make_and_only_those"
DOC_RULES = "test_the_guide_lists_every_rule_with_its_kind_severity_and_title"
DOC_SOURCES = "test_the_guide_gives_each_source_its_estate_and_default_refresh_period"
DOC_SCHEDULE = "test_the_guides_schedule_script_ingests_what_it_may_and_exits_as_the_guide_says"
DOC_README = "test_the_readmes_first_commands_print_what_the_readme_says"
DOC_LINKS = "test_every_relative_link_of_the_documents_names_a_file_and_heading_that_exist"
DOC_PACKAGE = "test_the_license_changelog_and_security_policy_agree_with_the_package"
DOC_GH_ROW = "| `gh api repos/{owner}/{repo}/environments?per_page=100&page={n}` | environments |\n"
DOC_GH_LAST = '    rf"repos/{_LOGIN}/{_REPO}/environments\\?{_PAGE}",\n))'
DOC_RT_ROW = "| `DET-RT-003` | detection | medium | A runtime alert of priority Warning or higher names no pod |\n"
DOC_GH_RULE = 'id = "POST-GH-002"\nversion = 1\nkind = "posture"\nseverity = "high"\n'
DOC_CHECK = 'late = [s for s in doc["sources"] if s["name"] in sys.argv[2:] and not s["current"]]'
DOC_ESTATE = '    4) echo "ingest: an export is of another estate than $DB holds" >&2; exit 4 ;;\n'


def DT(name, case=None):
    return f"{DOCS}::{name}" + (f"[{case}]" if case else "")


MUTANTS += [
    # The exit statuses: the guide's table against the help of every verb and export kind.
    ("the guide gives ingest's status 4 to 3", GUIDE, "| `codeguardian ingest` | 4 | a snapshot was refused because",
     "| `codeguardian ingest` | 3 | a snapshot was refused because", [DT(DOC_STATUSES)]),
    ("the guide gives the AWS export 4 where it exits 5", GUIDE, "| `codeguardian-export aws` | 5 |",
     "| `codeguardian-export aws` | 4 |", [DT(DOC_STATUSES)]),
    ("reach's help no longer names 3, which the guide gives", CLI, ", 3 no answer (a pod or", "; no answer (a pod or",
     [DT(DOC_STATUSES)]),
    ("the Falco export's help names 5, which the guide does not give it", EXPORT_MAIN,
     '(NOT_ALL_READ_TEXT if kind in ("aws", "github", "entra") else "")',
     '(NOT_ALL_READ_TEXT if kind in ("aws", "github", "entra", "falco") else "")', [DT(DOC_STATUSES)]),
    # The calls each export may make: the guide's tables against the read-only lists.
    ("the guide leaves out a GitHub call", GUIDE, DOC_GH_ROW, "", [DT(DOC_CALLS)]),
    ("the export may make a GitHub call the guide does not list", EXPORT_PKG, DOC_GH_LAST,
     DOC_GH_LAST.replace("\n))", '\n    rf"repos/{_LOGIN}/{_REPO}/collaborators\\?{_PAGE}",\n))'), [DT(DOC_CALLS)]),
    ("the export may run an AWS command the guide does not list", EXPORT_PKG,
     '    ("aws", "s3api", "get-bucket-tagging"),\n',
     '    ("aws", "s3api", "get-bucket-tagging"),\n    ("aws", "s3api", "get-bucket-policy"),\n', [DT(DOC_CALLS)]),
    ("the guide lists a Graph call the export refuses", GUIDE, "| `organization?$select=id,displayName` |",
     "| `organization?$select=id,displayName,tenantType` |", [DT(DOC_CALLS)]),
    ("the export may make a Graph call the guide does not list", EXPORT_PKG,
     '"applications/{}/federatedIdentityCredentials")', '"applications/{}/federatedIdentityCredentials", "users/{}/memberOf")',
     [DT(DOC_CALLS)]),
    ("the guide leaves out the Falco log call", GUIDE, "| `kubectl logs --namespace", "| `kubectl-logs --namespace",
     [DT(DOC_CALLS)]),
    # The rules and the sources.
    ("the guide gives a rule another severity", GUIDE, "| `POST-K8S-001` | posture | high |",
     "| `POST-K8S-001` | posture | medium |", [DT(DOC_RULES)]),
    ("the guide leaves out a rule", GUIDE, DOC_RT_ROW, "", [DT(DOC_RULES)]),
    ("a rule's severity changes and the guide does not", V2 + "rules/posture.toml", DOC_GH_RULE,
     DOC_GH_RULE.replace('"high"', '"medium"'), [DT(DOC_RULES)]),
    ("the README counts the path rules wrong", "README.md", "29 posture, 12 path and 6 detection rules",
     "29 posture, 11 path and 6 detection rules", [DT(DOC_RULES)]),
    ("the changelog counts the rules wrong", "CHANGELOG.md", "- 47 rules: 29 posture", "- 46 rules: 29 posture",
     [DT(DOC_RULES)]),
    ("the Kubernetes source's period changes and the guide does not", SCHEMA, '    "k8s.state": 3600,\n',
     '    "k8s.state": 7200,\n', [DT(DOC_SOURCES)]),
    ("the guide gives the Kubernetes source another period", GUIDE, "| `k8s.state` | Kubernetes cluster | 1 h |",
     "| `k8s.state` | Kubernetes cluster | 2 h |", [DT(DOC_SOURCES)]),
    # The schedule script, one mutant for each case.
    ("the schedule's check counts a source the site does not export", GUIDE, DOC_CHECK,
     'late = [s for s in doc["sources"] if not s["current"]]', [DT(DOC_SCHEDULE, "all-read")]),
    ("the schedule does not ingest an AWS export with a part not read", GUIDE,
     '  0|5) set -- "$@" --aws-export "$OUT/aws" ;;', '  0) set -- "$@" --aws-export "$OUT/aws" ;;',
     [DT(DOC_SCHEDULE, "aws-part-not-read")]),
    ("the schedule passes over a failed Kubernetes export", GUIDE, '  *) fail=1; echo "k8s: the export failed',
     '  *) echo "k8s: the export failed', [DT(DOC_SCHEDULE, "k8s-fails-later")]),
    ("the schedule does not stop with 4 for another estate", GUIDE, DOC_ESTATE, "",
     [DT(DOC_SCHEDULE, "another-cluster")]),
    # The README's first commands, the links, and the package's license and version.
    ("the README's findings command without --strict", "README.md", '--strict; echo "exit $?"', '; echo "exit $?"',
     [DT(DOC_README)]),
    ("the README names a rule that is not open", "README.md", "`POST-K8S-001` on a privileged pod",
     "`POST-K8S-002` on a privileged pod", [DT(DOC_README)]),
    ("a README link to a heading the guide does not have", "README.md", "(docs/operator-guide.md#least-privilege)",
     "(docs/operator-guide.md#least-privileges)", [DT(DOC_LINKS)]),
    ("a link to a file that is not there", "SECURITY.md", "[operator guide](docs/operator-guide.md)",
     "[operator guide](docs/operator.md)", [DT(DOC_LINKS)]),
    ("the changelog's version is not the package's", "CHANGELOG.md", "## 0.1.0 (not tagged)", "## 0.2.0 (not tagged)",
     [DT(DOC_PACKAGE)]),
    ("the security policy takes no report for the package's version", "SECURITY.md", "| `0.1.0` | yes |",
     "| `0.1.0` | no |", [DT(DOC_PACKAGE)]),
    ("the license names another holder", "LICENSE", "Copyright (c) 2026 Joseph Eniola", "Copyright (c) 2026 the authors",
     [DT(DOC_PACKAGE)]),
]

# The review of slice 8j: the guide's backup command, the verbs a --now that is not a time stops
# with a traceback, the meaning of each status, the time bounds, three cases of the schedule
# script, and the README's count and status.
DOC_MEANINGS = "test_the_guide_gives_each_status_the_meaning_its_help_gives"
DOC_BOUNDS = "test_the_guides_time_bounds_are_the_codes"
DOC_BACKUP = "test_the_guides_backup_command_copies_the_model_and_creates_none"
DOC_NOW = "test_the_guide_names_each_verb_that_a_now_not_a_time_stops_with_a_traceback"
DOC_BACKUP_NEW = ("python3 -c \"import pathlib, sqlite3, sys; src = sqlite3.connect(pathlib.Path(sys.argv[1]).absolute()"
                  ".as_uri() + '?mode=rw', uri=True); src.backup(sqlite3.connect(sys.argv[2]))\" model.db backup.db")
DOC_BACKUP_OLD = ("python3 -c \"import sqlite3, sys; sqlite3.connect(sys.argv[1]).backup(sqlite3.connect(sys.argv[2]))\""
                  " model.db backup.db")
DOC_REACH = "| `codeguardian reach` | 1 | denied |\n| `codeguardian reach` | 2 | not evaluated |\n"
DOC_INGEST_3 = "| `codeguardian ingest` | 3 | a snapshot was refused, such as one older than the last one applied |\n"
DOC_INGEST_4 = ("| `codeguardian ingest` | 4 | a snapshot was refused because it is of another estate than the one this"
                " database holds, or its file is of another estate than its manifest names |\n")

MUTANTS += [
    ("the guide's backup command creates the model it is to copy", GUIDE, DOC_BACKUP_NEW, DOC_BACKUP_OLD,
     [DT(DOC_BACKUP)]),
    ("the known limits leave plan and explain out of the verbs a bad --now stops", GUIDE,
     "`incidents`,\n  `plan`, `explain` and `ask` with a Python traceback", "`incidents` and\n  `ask` with a Python traceback",
     [DT(DOC_NOW)]),
    ("the guide swaps the meanings of reach's 1 and 2", GUIDE, DOC_REACH,
     "| `codeguardian reach` | 1 | not evaluated |\n| `codeguardian reach` | 2 | denied |\n", [DT(DOC_MEANINGS)]),
    ("the guide gives ingest's 4 the meaning of its 3", GUIDE, DOC_INGEST_4,
     DOC_INGEST_3.replace("| 3 |", "| 4 |"), [DT(DOC_MEANINGS)]),
    ("reach's help gives 1 and 2 the other meaning", CLI, '"exit status: 0 allowed, 1 denied, 2 not evaluated, 3 no',
     '"exit status: 0 allowed, 1 not evaluated, 2 denied, 3 no', [DT(DOC_MEANINGS)]),
    ("the guide gives the margin for a later time as 60 minutes", GUIDE, "  10 minutes later than the clock is refused",
     "  60 minutes later than the clock is refused", [DT(DOC_BOUNDS)]),
    ("the margin for a later time changes and the guide does not", SCHEMA, "FUTURE_MARGIN_SECONDS = 600\n",
     "FUTURE_MARGIN_SECONDS = 1200\n", [DT(DOC_BOUNDS)]),
    ("the schedule script without its umask", GUIDE, "umask 077\nfail=0\n", "fail=0\n",
     [DT(DOC_SCHEDULE, "all-read")]),
    ("the schedule's check never finds a source that is not current", GUIDE, DOC_CHECK, "late = []",
     [DT(DOC_SCHEDULE, "a-source-goes-stale")]),
    ("an ingest that the schedule ran and that failed does not fail the run", GUIDE,
     '    *) fail=1; echo "ingest: see $OUT/ingest.json" >&2 ;;', '    *) echo "ingest: see $OUT/ingest.json" >&2 ;;',
     [DT(DOC_SCHEDULE, "ingest-refuses-an-older-export")]),
    ("the README gives the first command another count", "README.md", "The first command opens 4 findings",
     "The first command opens 3 findings", [DT(DOC_README)]),
]

# Slice 6i: an owner of an application or service principal whose privileged roles are not known
# opens PATH-ENTRA-004, beside PATH-ENTRA-001, and its notes give the marks in roles_unread
# (PATH_NOTE_ATTRS, with an entry for each type the hop can enter).
I_CASE = "test_an_owner_of_an_application_whose_roles_are_not_known_opens_path_entra_004"
I_NOT_LISTED = "test_an_owner_of_an_application_with_an_empty_list_and_the_not_listed_mark_opens_path_entra_004"
I_SP = "test_an_owner_of_a_service_principal_whose_roles_are_not_known_opens_path_entra_004"
I_SP_CASES = ("role-definition-not-listed", "deeper-than-5-levels", "kept-membership")
I_ROLE_HELD = ("test_an_owned_application_or_service_principal_that_holds_a_role_opens_path_entra_001_and_never_"
               "path_entra_004")
I_OWNER_HELD = "test_an_owner_that_holds_a_privileged_role_opens_neither_rule"
I_OWNER_SP = "test_an_owner_that_is_a_service_principal_opens_path_entra_004"
I_OWNER_UNKNOWN = "test_path_entra_004_reads_an_owner_whose_roles_are_not_known_as_path_entra_001_does"
I_SAME = "test_findings_other_than_path_entra_004_are_the_same_with_and_without_the_slice"
I_RULE = 'id = "PATH-ENTRA-004"\nversion = 2\nkind = "path"\nseverity = "high"\n'
I_START = 'start = [\n  "entra_user",\n  "service_principal",\n]\n'
I_START_WHERE = 'start_where = [\n  { attr = "privileged_roles", op = "empty" },\n]\n'
I_TO = 'to = [\n  "entra_application",\n  "service_principal",\n]\n'
I_WHERE = 'where = [\n  { attr = "privileged_roles", op = "empty" },\n  { attr = "roles_unread", op = "nonempty" },\n]\n'
I_SP_NOTE = ('    ("service_principal", "roles_unread"): "the service principal\'s privileged roles are not known;'
             ' roles_unread names ",\n')
I_ROW = ("| `PATH-ENTRA-004` | path | high | A principal that holds no privileged Entra ID role owns an application or"
         " service principal whose privileged roles are not known |\n")


def I_SKIPS(mark):
    """PATH-ENTRA-004's hop with one more condition: roles_unread is not [mark]."""
    return I_WHERE[:-2] + f'  {{ attr = "roles_unread", op = "ne", value = ["{mark}"] }},\n]\n'


MUTANTS += [
    ("PATH-ENTRA-004 as critical as PATH-ENTRA-001", ENT_PATHS, I_RULE, I_RULE.replace('"high"', '"critical"'),
     [ET(I_CASE)]),
    ("PATH-ENTRA-004 opens on what holds a privileged role", ENT_PATHS, I_WHERE,
     'where = [\n  { attr = "roles_unread", op = "nonempty" },\n]\n', [ET(I_ROLE_HELD), ET(I_SAME)]),
    ("PATH-ENTRA-004 opens on a list read whole", ENT_PATHS, I_WHERE,
     'where = [\n  { attr = "privileged_roles", op = "empty" },\n]\n',
     [ET(I_CASE), ET(I_NOT_LISTED), ET(I_SP, "role-definition-not-listed"), ET(D_FINDINGS)]),
    ("PATH-ENTRA-004 tests no owner's roles", ENT_PATHS, I_START_WHERE, "", [ET(I_OWNER_HELD), ET(I_OWNER_SP)]),
    ("PATH-ENTRA-004 skips an owner whose own roles are not known, which PATH-ENTRA-001 does not", ENT_PATHS,
     I_START_WHERE, I_START_WHERE[:-2] + '  { attr = "roles_unread", op = "empty" },\n]\n', [ET(I_OWNER_UNKNOWN)]),
    ("only a user owns in PATH-ENTRA-004", ENT_PATHS, I_START, 'start = "entra_user"\n', [ET(I_OWNER_SP)]),
    ("PATH-ENTRA-004 enters no service principal", ENT_PATHS, I_TO, 'to = "entra_application"\n',
     [ET(I_SP, c) for c in I_SP_CASES]),
    ("PATH-ENTRA-004 enters no application", ENT_PATHS, I_TO, 'to = "service_principal"\n',
     [ET(I_CASE), ET(I_NOT_LISTED), ET(I_OWNER_SP), ET(I_OWNER_UNKNOWN)]),
    ("PATH-ENTRA-004 skips what has only the mark of a role definition not listed", ENT_PATHS, I_WHERE,
     I_SKIPS("role definition not listed"), [ET(I_SP, "role-definition-not-listed"), ET(I_NOT_LISTED)]),
    ("PATH-ENTRA-004 skips what has only the mark of groups past five levels", ENT_PATHS, I_WHERE,
     I_SKIPS("deeper than 5 levels"), [ET(I_SP, "deeper-than-5-levels")]),
    ("PATH-ENTRA-004 skips what has only the mark of a kept membership", ENT_PATHS, I_WHERE,
     I_SKIPS("kept membership"), [ET(I_SP, "kept-membership")]),
    ("PATH-ENTRA-004 skips an application whose only mark is an unjoined service principal", ENT_PATHS, I_WHERE,
     I_SKIPS("unjoined service principal"), [ET(I_CASE), ET(I_OWNER_SP), ET(I_OWNER_UNKNOWN)]),
    ("a path finding does not name the marks in a service principal's roles_unread", SCHEMA, I_SP_NOTE, "",
     [ET(I_SP, c) for c in I_SP_CASES] + [ET(G_ANY_HOP)]),
    ("a service principal's marks named in the application's words", SCHEMA, I_SP_NOTE,
     I_SP_NOTE.replace("the service principal's", "the application's"), [ET(I_SP, c) for c in I_SP_CASES]),
    ("the service principal's words keyed on privileged_roles, which PATH-ENTRA-001's hop tests", SCHEMA, I_SP_NOTE,
     I_SP_NOTE.replace('"roles_unread"):', '"privileged_roles"):'), [ET(I_SAME), ET(I_SP, "role-definition-not-listed")]),
    ("the guide leaves out PATH-ENTRA-004", GUIDE, I_ROW, "", [DT(DOC_RULES)]),
    # The review of slice 6i: a count with a digit before it held the right count as a substring.
    ("the README counts 141 rules", "README.md", "- 47 rules in TOML", "- 147 rules in TOML", [DT(DOC_RULES)]),
    ("the changelog counts 141 rules", "CHANGELOG.md", "- 47 rules: 29 posture", "- 147 rules: 29 posture",
     [DT(DOC_RULES)]),
    ("the README counts 123 posture rules", "README.md", "29 posture, 12 path and 6 detection rules",
     "129 posture, 12 path and 6 detection rules", [DT(DOC_RULES)]),
]

# Slice 6j: a posture finding whose rule cannot be evaluated, because an attr its "where" tests is
# not known on the entity (ask.unknown), stays open with one note of fixed words and attr names;
# its last_seen stays, ingest counts it neither opened nor resolved, and nothing opens on it.
SO = "tests/test_v2_stays_open.py"
POSTURE = V2 + "posture.py"
SO_007 = "test_post_entra_007_stays_open_with_a_note_while_whether_the_credential_is_dead_is_not_known"
SO_007_CASES = ("the-repositorys-subject-form-not-read", "the-credentials-not-read")
SO_006 = "test_post_entra_006_stays_open_with_a_note_while_the_credentials_are_not_read"
SO_IAM = "test_post_iam_001_stays_open_with_a_note_while_a_policy_document_is_not_in_the_model"
SO_DEPLOY = "test_post_deploy_001_stays_open_with_a_note_while_the_trust_policy_is_not_read"
SO_GH = "test_post_gh_001_stays_open_with_a_note_while_the_default_branchs_checks_are_not_evaluated"
SO_KEPT_VALUE = "test_a_value_the_github_collector_keeps_from_its_last_read_keeps_the_finding_open_as_it_matches"
SO_TABLE = "test_the_table_holds_every_posture_rule_on_an_attr_in_unknown_attrs"
SO_EACH = "test_each_posture_rule_on_an_attr_not_known_keeps_its_open_finding_with_a_note"
SO_DECIDES = "test_a_known_attr_that_fails_decides_the_rule_beside_one_not_known"
SO_GONE = "test_an_entity_that_is_gone_resolves_a_kept_finding"
SO_NEVER = "test_a_finding_never_open_does_not_open_while_its_attr_is_not_known"
SO_SECOND = "test_a_second_snapshot_with_the_attr_still_not_known_adds_no_second_note"
SO_BEFORE = "test_a_model_written_before_the_slice_keeps_a_finding_resolved_this_way_until_the_rule_matches"
SO_COUNTS = "test_ingest_counts_a_kept_finding_as_neither_opened_nor_resolved"
SO_SHOWN = "test_findings_history_and_json_show_the_note_as_any_note"
SO_WORDS = "test_the_note_is_fixed_words_and_attr_names_whatever_the_names_hold"
SO_DIARY = "test_the_diary_commands_keep_post_entra_007_open_while_the_subject_form_is_not_read"
# rule -> the line of UNKNOWN_ATTRS that makes the attr its case tests not known
SO_RULES = {
    "POST-IAM-001": '    ("iam_role", "admin_wildcard"): UNREAD_POLICIES,\n',
    "POST-IAM-004": '    ("iam_user", "admin_wildcard"): UNREAD_POLICIES,\n',
    "POST-DEPLOY-001": '    ("iam_role", "github_trust_outside"): None,\n',
    "POST-DEPLOY-002": '    ("iam_role", "github_trust_dead"): None,\n',
    "POST-GH-001": '    ("repository", "default_branch_checks"): NOT_EVALUATED,\n',
    "POST-GH-003": '    ("repository", "actions_can_approve_pull_requests"): None,\n',
    "POST-GH-004": '    ("repository", "default_workflow_permissions"): None,\n',
    "POST-ENTRA-001": '    ("service_principal", "privileged_roles"): None,\n',
    "POST-ENTRA-002": '    ("entra_user", "privileged_roles"): None,\n',
    "POST-ENTRA-003": '    ("entra_tenant", "mfa_tenant_wide"): NOT_EVALUATED,\n',
    "POST-ENTRA-004": '    ("entra_application", "long_lived_secrets"): None,\n',
    "POST-ENTRA-006": '    ("entra_application", "github_trust_outside"): None,\n',
    "POST-ENTRA-007": '    ("entra_application", "github_trust_dead"): None,\n',
}
SO_UNREAD = '    return unknown({"find": rule["entity"], "where": rule["where"]}, ent["attrs"]) or []\n'
SO_KEEP = '        kept = posture.kept(old, unread)\n        if kept["notes"] != old["notes"]:\n            self.store.put_finding(kept)\n'
SO_NOT_OPEN = '        if not old or old["status"] != "open":\n            return\n'
SO_RESOLVE = '        if not unread:\n            self._resolve(old, at, changes)\n            return\n'
SO_MATCH = '        if f:\n            self._open(f, at, changes)\n            return\n'
SO_STRIP = '        notes = [n for n in f["notes"] if not posture.KEPT_NOTE.match(n) and not paths.KEPT_NOTE.match(n)]\n'
SO_OLD_NOTES = '    notes = {n for n in finding["notes"] if not KEPT_NOTE.match(n)}\n'
SO_REGEX = ('KEPT_NOTE = re.compile(r"not evaluated: [a-z0-9_]+(?:, [a-z0-9_]+)* not known in the model" + re.escape(KEPT_OPEN)'
            ' + r"\\Z")')
# The older tests that showed the finding resolved, and show it kept now.
SO_OLDER = [ET(DC_GOES), *(ET(R_MFA_WHAT, c) for c in ("a-policy-of-a-form-not-read",
                                                      "security-defaults-of-a-form-not-read-and-conditional-access-not-read",
                                                      "security-defaults-not-read-and-a-policy-of-a-form-not-read")),
            HT(H_GROUPS), HT(H_GROUP_LINE), HT(H_BOTH)]


def SOT(name, case=None):
    return f"{SO}::{name}" + (f"[{case}]" if case else "")


MUTANTS += [
    ("a posture finding resolves while its attr is not known, as before slice 6j", POSTURE, SO_UNREAD, "    return []\n",
     [*(SOT(SO_007, c) for c in SO_007_CASES), SOT(SO_006), SOT(SO_IAM), SOT(SO_DEPLOY), SOT(SO_GH),
      *(SOT(SO_EACH, r) for r in SO_RULES), SOT(SO_DECIDES), SOT(SO_SECOND), SOT(SO_SHOWN), SOT(SO_WORDS), SOT(SO_DIARY),
      *SO_OLDER]),
    ("a known condition that fails does not decide a rule beside one not known", ASKS,
     '    if all(c["attr"] in held or R.check(c, attrs) for c in q["where"]):',
     '    if held or all(c["attr"] in held or R.check(c, attrs) for c in q["where"]):',
     [SOT(SO_DECIDES), SOT(SO_EACH, "POST-ENTRA-002")]),
    ("an entity that is gone is read as the model last held it", PL,
     '        ent = self.store.entity(eid)\n        f = posture.evaluate(',
     '        ent = self.store.entity(eid, include_deleted=True)\n        f = posture.evaluate(', [SOT(SO_GONE)]),
    ("a finding that is not open is kept open while its attr is not known", PL, SO_NOT_OPEN,
     '        if not old:\n            return\n        old = {**old, "status": "open"}\n', [SOT(SO_NEVER), SOT(SO_BEFORE)]),
    ("a kept finding is never written", PL, SO_KEEP, "", [SOT(SO_007, c) for c in SO_007_CASES] + [SOT(SO_SHOWN)]),
    ("a kept finding's last_seen moves", PL, SO_KEEP,
     SO_KEEP.replace("posture.kept(old, unread)", '{**posture.kept(old, unread), "last_seen": at}'),
     [*(SOT(SO_007, c) for c in SO_007_CASES), SOT(SO_006), SOT(SO_IAM), SOT(SO_DEPLOY), SOT(SO_GH)]),
    ("a kept finding counts as opened", PL, SO_KEEP, SO_KEEP + '            changes["opened"].append(kept["finding_id"])\n',
     [SOT(SO_COUNTS), SOT(SO_EACH, "POST-GH-001")]),
    ("a kept finding counts as resolved", PL, SO_KEEP, SO_KEEP + '            changes["resolved"].append(kept["finding_id"])\n',
     [SOT(SO_COUNTS), SOT(SO_007, "the-credentials-not-read")]),
    ("a finding whose rule is evaluated and does not match stays open", PL, SO_RESOLVE, "        if not unread:\n            return\n",
     [*(SOT(SO_007, c) for c in SO_007_CASES), SOT(SO_006), SOT(SO_IAM), SOT(SO_DEPLOY), SOT(SO_GH), SOT(SO_DECIDES),
      SOT(SO_EACH, "POST-IAM-004")]),
    ("a rule that matches a kept value reads as not evaluated", PL, SO_MATCH,
     SO_MATCH.replace("        if f:\n", "        if f and not posture.unread(rule, ent):\n"), [SOT(SO_KEPT_VALUE)]),
    ("a resolved finding keeps the note that says it is kept open", PL, SO_STRIP, '        notes = f["notes"]\n',
     [SOT(SO_EACH, "POST-ENTRA-007")]),
    ("a kept finding loses the notes of its last match", POSTURE, SO_OLD_NOTES, "    notes = set()\n",
     [*(SOT(SO_007, c) for c in SO_007_CASES), SOT(SO_006), SOT(SO_DEPLOY)]),
    ("a second note is added when what is not known changes", POSTURE, SO_OLD_NOTES,
     '    notes = set(finding["notes"])\n', [SOT(SO_SECOND)]),
    ("the note joins the attrs with and", POSTURE, "{', '.join(attrs)}", "{' and '.join(attrs)}", [SOT(SO_SECOND)]),
    ("the note's pattern takes any text for an attr", POSTURE, SO_REGEX, SO_REGEX.replace("[a-z0-9_]+(?:, [a-z0-9_]+)*", ".+"),
     [SOT(SO_WORDS)]),
    ("the note's pattern takes text after the note", POSTURE, SO_REGEX, SO_REGEX.replace(' + r"\\Z"', ""),
     [SOT(SO_WORDS)]),
    ("a posture rule on an attr that can be not known has no row in the table", V2 + "rules/posture.toml",
     'where = [{ attr = "tags_error", op = "nonempty" }]', 'where = [{ attr = "sensitive", op = "ne", value = false }]',
     [SOT(SO_TABLE)]),
    ("the subject form not read reads as a form that admits the credential, so the finding resolves", ODM,
     "            if not form_known(a):\n                return None\n", "",
     [SOT(SO_007, "the-repositorys-subject-form-not-read")]),
    ("credentials not read list no dead one, so the finding resolves", FED,
     "    if credentials is None:\n        return None\n    read = [", "    if credentials is None:\n        return []\n    read = [",
     [SOT(SO_007, "the-credentials-not-read")]),
    *((f"{r}'s attr read as known when it is not, so its finding resolves", SCHEMA, line, "", [SOT(SO_EACH, r)])
      for r, line in SO_RULES.items()),
]

# The review of slice 6j: a kept finding keeps the lines of its last match that say "not evaluated",
# in the order posture.evaluate sorts notes; the note names the attrs in the order ask names them;
# and the resolver writes a line for a Deny statement, a permissions boundary and an S3 Resource past
# the colon. Slice 6o moved the test of the lines to its own file (GL_ROLE): they no longer keep
# POST-IAM-001 open, and a line that may hide a grant does, beside its last match's line.
SO_ORDER = "test_the_note_names_the_attrs_in_the_order_ask_names_them"
SO_KEPT_RETURN = '    return {**finding, "notes": sorted(notes | {kept_note(attrs)})}'

MUTANTS += [
    ("a kept finding drops each note of its last match that says not evaluated", POSTURE, SO_OLD_NOTES,
     '    notes = {n for n in finding["notes"] if "not evaluated" not in n}\n', [GLT(GL_ROLE)]),
    ("a kept finding's note goes after the notes of its last match", POSTURE, SO_KEPT_RETURN,
     '    return {**finding, "notes": sorted(notes) + [kept_note(attrs)]}', [GLT(GL_ROLE)]),
    ("the note names the attrs in the order of the alphabet", POSTURE, "{', '.join(attrs)} not known",
     "{', '.join(sorted(attrs))} not known", [SOT(SO_ORDER)]),
    ("a Deny statement leaves no line on the role", POL,
     GL_DENY_LINE, "        pass\n", [GLT(GL_ROLE), GLT(GL_RESOLVE)]),
    ("a permissions boundary leaves no line on the role", POL, GL_APART, "    apart = set()\n",
     [GLT(GL_ROLE), GLT(GL_RESOLVE)]),
    ("an S3 Resource past the colon leaves no line on the role", POL, M_LINES, "        pass\n",
     [GLT(GL_ROLE), GLT(GL_RESOLVE)]),
]

# Slice 6k: an IAM role's trust that no token of its repository can match. The check is slice 6e's,
# moved to oidc.py (the DC_ mutants above now mutate it there); dead_trust hands it the values of a
# role's GitHub trust; the link step writes the list on the role, and POST-DEPLOY-002 reads it.
DK = "tests/test_v2_dead_trust.py"
DK_FORMS = "test_a_value_in_a_form_its_repositorys_tokens_do_not_carry_opens_post_deploy_002_and_makes_no_edge"
DK_FORM_CASES = ("the-id-form-for-a-repository-that-uses-the-name-form", "the-id-form-in-another-letter-case-for-the-name-form",
                 "the-id-form-with-ids-that-are-not-the-repositorys", "the-name-form-for-a-repository-that-uses-the-id-form",
                 "the-name-form-in-another-letter-case-for-the-id-form")
DK_FIXTURE = "test_the_fixture_holds_no_dead_value"
DK_OWN_CASE = "test_a_value_in_the_repositorys_own_form_in_another_letter_case_is_not_listed"
DK_WILD = "test_a_stringlike_value_with_a_wildcard_after_the_repository_segment_is_listed"
DK_WILD_CASES = ("a-question-mark-in-the-branch", "any-branch", "any-workflow", "other-ids-and-any-workflow")
DK_IN_SEG = "test_a_wildcard_in_the_repository_segment_opens_none_with_github_or_without"
DK_SEVERAL = "test_a_statement_lists_each_dead_value_also_beside_a_value_that_admits"
DK_NOT_THIS = "test_a_deny_no_condition_on_sub_and_an_operator_not_read_are_not_this_checks"
DK_NOT_CASES = ("a-deny-statement", "a-for-any-value-operator", "a-statement-with-no-condition-on-sub",
                "an-operator-slice-4-does-not-read")
DK_OUTSIDE = "test_a_value_for_a_repository_the_model_does_not_hold_opens_post_deploy_001_and_not_this_finding"
DK_OUT_CASES = ("a-name-that-only-starts-with-the-repositorys", "a-repository-the-model-does-not-hold",
                "the-id-form-of-another-owner-with-the-same-name")
DK_TRUST_UNREAD = "test_a_trust_policy_not_read_gives_not_known_and_ask_marks_the_row_and_exits_2"
DK_NO_GITHUB = "test_with_no_github_snapshot_a_value_that_could_be_dead_is_not_known_and_ask_exits_2"
DK_FORM_UNREAD = "test_a_repository_whose_subject_form_was_not_read_makes_the_list_not_known"
DK_OLD = "test_a_model_written_before_slice_6k_reads_as_not_known_until_the_next_snapshot"
DK_RESOLVE = "test_the_finding_resolves_when_the_trust_changes_and_when_the_repositorys_form_does"
DK_KEPT = "test_an_open_finding_stays_open_with_a_note_while_its_answer_is_not_known"
DK_HOSTILE = "test_hostile_text_in_a_statement_id_or_a_value_forges_no_line"
DK_ONE = "test_the_check_is_slice_6es_and_the_entra_side_calls_it"
DK_DIARY = "test_the_diary_export_holds_one_dead_value_and_its_commands_answer_as_the_diary_says"
# The review of slice 6k.
DK_GROUPS = "test_each_condition_on_sub_of_a_statement_is_checked"
DK_NOTED = "test_a_dead_value_beside_a_condition_that_is_not_evaluated_is_listed"
DK_PLACE = "test_a_statement_is_named_by_its_place_in_the_trust_policy"
DK_CUT = "test_a_value_and_a_sid_are_cut_at_200_characters_then_quoted"
DK_STAR = "test_a_stringequals_value_reads_a_star_as_a_character_so_it_may_be_dead"
DK_RETURN = '    return dead(entries, repos, accounts, "take the role")\n'
DK_SKIP = '        if st["groups"] is None:\n            continue\n'
DK_SID = "        sid = f\" ({quoted(st['sid'])})\" if \"sid\" in st else \"\"\n"
DK_ENTRY = ("            entries += [(f\"trust statement {st['statement']}{sid} holds the {op} value {quoted(v)}, which\",\n"
            "                         Subject(op, v)) for v in values]\n")
DK_WRITE = '"github_trust_outside": outside,\n                                                 "github_trust_dead": dead}):\n'
DK_WRITE_UNREAD = '"github_trust_outside": None,\n                                                     "github_trust_dead": dead}):\n'
DK_RULE = 'id = "POST-DEPLOY-002"\nversion = 1\nkind = "posture"\nseverity = "low"'
DK_WHERE = 'entity = "iam_role"\nwhere = [{ attr = "github_trust_dead", op = "nonempty" }]'
DK_KEEP_SID = '        sid = {"sid": st["Sid"]} if isinstance(st.get("Sid"), str) else {}\n'
DK_ROW = ("| `POST-DEPLOY-002` | posture | low | An IAM role's trust holds a GitHub subject that no token of the repository it"
          " names can match, so it admits no workflow today and a change of that repository's subject form would open it |\n")


def DKT(name, case=None):
    return f"{DK}::{name}" + (f"[{case}]" if case else "")


# Every test of the file that a role with no dead value listed fails, and slice 4's two that read it.
DK_LISTED = [*(DKT(DK_FORMS, c) for c in DK_FORM_CASES), *(DKT(DK_WILD, c) for c in DK_WILD_CASES), DKT(DK_SEVERAL),
             *(DKT(DK_NOT_THIS, c) for c in DK_NOT_CASES), *(DKT(DK_OUTSIDE, c) for c in DK_OUT_CASES), DKT(DK_OWN_CASE),
             DKT(DK_NO_GITHUB), DKT(DK_FORM_UNREAD), DKT(DK_OLD), DKT(DK_RESOLVE), DKT(DK_KEPT), DKT(DK_HOSTILE),
             DKT(DK_DIARY), OT(OD_ID_FORM), OT(OD_NAME_FORM), DKT(DK_GROUPS), DKT(DK_NOTED), DKT(DK_PLACE),
             DKT(DK_CUT)]

MUTANTS += [
    # oidc.py: what the role side hands the check.
    ("a role's trust is not checked", ODM, DK_RETURN, "    return []\n", DK_LISTED + [DKT(DK_ONE)]),
    ("a dead value's words say sign in", ODM, DK_RETURN, DK_RETURN.replace("take the role", "sign in"),
     [*(DKT(DK_FORMS, c) for c in DK_FORM_CASES), DKT(DK_HOSTILE), DKT(DK_ONE)]),
    ("a trust policy not read lists no dead value", ODM, "    if trust is None:\n        return None\n    entries = []\n",
     "    if trust is None:\n        return []\n    entries = []\n", [DKT(DK_TRUST_UNREAD), DKT(DK_KEPT)]),
    ("a statement with no condition on sub is checked", ODM, DK_SKIP, "",
     [DKT(DK_NOT_THIS, c) for c in DK_NOT_CASES if c != "a-deny-statement"]),
    ("only the first value of a condition is checked", ODM, DK_ENTRY, DK_ENTRY.replace("for v in values]", "for v in values[:1]]"),
     [DKT(DK_SEVERAL), *(DKT(DK_OUTSIDE, c) for c in DK_OUT_CASES if c != "the-id-form-of-another-owner-with-the-same-name")]),
    ("only the first statement is checked", ODM, '    for st in trust:\n        if st["groups"] is None:\n            continue\n        # read_trust',
     '    for st in trust[:1]:\n        if st["groups"] is None:\n            continue\n        # read_trust', [DKT(DK_SEVERAL)]),
    ("a StringLike value read as StringEquals", ODM, DK_ENTRY, DK_ENTRY.replace("Subject(op, v)", 'Subject("StringEquals", v)'),
     [DKT(DK_IN_SEG, "a-question-mark-in-the-name")]),
    ("the Sid is not named", ODM, DK_SID, '        sid = ""\n',
     [DKT(DK_SEVERAL), DKT(DK_NO_GITHUB), DKT(DK_HOSTILE), DKT(DK_DIARY)]),
    ("the Sid is not cut", ODM, DK_SID, DK_SID.replace("{quoted(st['sid'])}", "{st['sid']!r}"), [DKT(DK_HOSTILE)]),
    ("the value is not cut", ODM, DK_ENTRY, DK_ENTRY.replace("{quoted(v)}", "{v!r}"), [DKT(DK_HOSTILE)]),
    ("a statement's Sid is not kept", ODM, DK_KEEP_SID, "        sid = {}\n",
     [DKT(DK_SEVERAL), DKT(DK_NO_GITHUB), DKT(DK_HOSTILE), DKT(DK_DIARY)]),
    ("a Sid that is not text is kept", ODM, DK_KEEP_SID, '        sid = {"sid": st["Sid"]} if "Sid" in st else {}\n',
     [DKT(DK_SEVERAL)]),
    # oidc.py: which values may be dead, before the model is read.
    ("a value with a wildcard in its repository segment is read past the wildcard", ODM,
     "    owner, slash, rest = named_head(subject)[len(", "    owner, slash, rest = subject.value[len(",
     [DKT(DK_IN_SEG, c) for c in ("a-question-mark-in-the-name", "a-wildcard-in-the-ids", "a-wildcard-in-the-owner")]),
    ("a value with no colon after the name may be dead", ODM, "    return bool(owner and slash and name and colon)\n",
     "    return bool(owner and slash and name)\n",
     [DKT(DK_IN_SEG, c) for c in ("a-name-a-wildcard-ends", "a-wildcard-before-the-colon")]),
    ("a value with no name may be dead", ODM, "    return bool(owner and slash and name and colon)\n",
     "    return bool(owner and slash)\n", [DKT(DK_IN_SEG, "the-owners-repositories")]),
    ("the text before the first wildcard is read as the whole value", ODM,
     "    return subject.value if k is None else subject.value[:k]\n", "    return subject.value\n",
     [DKT(DK_IN_SEG, c) for c in ("a-question-mark-in-the-name", "a-wildcard-in-the-ids", "a-wildcard-in-the-owner")]),
    # The pipeline, the schema, the rule and the guide.
    ("which values are dead is not written", PL, DK_WRITE, '"github_trust_outside": outside}):\n',
     [DKT(DK_FIXTURE), DKT(DK_OLD)]),
    ("which values are dead is written as none", PL, DK_WRITE, DK_WRITE.replace(": dead}", ": []}"),
     [*(DKT(DK_FORMS, c) for c in DK_FORM_CASES), DKT(DK_RESOLVE), DKT(DK_NO_GITHUB), DKT(DK_FORM_UNREAD)]),
    ("a role whose trust policy was not read keeps no word of its dead values", PL, DK_WRITE_UNREAD,
     '"github_trust_outside": None}):\n', [DKT(DK_TRUST_UNREAD), DKT(DK_KEPT)]),
    ("a filter on dead values does not rest on GitHub", SCHEMA, '    ("iam_role", "github_trust_dead"): ("github.state",),\n',
     "", [DKT(DK_NO_GITHUB)]),
    ("a role's dead values read as known when they are not", SCHEMA, '    ("iam_role", "github_trust_dead"): None,\n', "",
     [DKT(DK_TRUST_UNREAD), DKT(DK_NO_GITHUB), DKT(DK_FORM_UNREAD), DKT(DK_OLD), DKT(DK_KEPT)]),
    ("a finding does not say which value is dead", SCHEMA, '    ("iam_role", "github_trust_dead"): "its ",\n', "",
     [*(DKT(DK_FORMS, c) for c in DK_FORM_CASES), DKT(DK_SEVERAL), DKT(DK_KEPT)]),
    ("the role's list is not an attr a rule may name", SCHEMA, '"github_trust_outside", "github_trust_dead")),',
     '"github_trust_outside")),', [DKT(DK_FIXTURE)]),
    ("POST-DEPLOY-002 fires on a role with no dead value", V2 + "rules/posture.toml", DK_WHERE,
     DK_WHERE.replace('"nonempty"', '"empty"'), [DKT(DK_FIXTURE), *(DKT(DK_FORMS, c) for c in DK_FORM_CASES)]),
    ("POST-DEPLOY-002 above low", V2 + "rules/posture.toml", DK_RULE, DK_RULE.replace('"low"', '"medium"'),
     [DKT(DK_FORMS, c) for c in DK_FORM_CASES]),
    ("the Entra side hands its subjects as StringLike", FED, 'oidc.Subject("StringEquals", c["subject"]))\n',
     'oidc.Subject("StringLike", c["subject"]))\n', [DKT(DK_ONE)]),
    ("the guide leaves out POST-DEPLOY-002", GUIDE, DK_ROW, "", [DT(DOC_RULES)]),
]

# Slice 6e's mutants of the check, which is in oidc.py now, fail the role's tests too.
DK_SHARED = {
    "no dead credential is listed": DK_LISTED,
    "a credential is listed for a repository it does not name": [DKT(DK_OUTSIDE, c) for c in DK_OUT_CASES] + [DKT(DK_FIXTURE)],
    "a name that only starts with a repository's is read as its name": [
        DKT(DK_OUTSIDE, "a-name-that-only-starts-with-the-repositorys")],
    "the ID form read by the repository's name alone, not its owner": [
        DKT(DK_OUTSIDE, "the-id-form-of-another-owner-with-the-same-name")],
    "a subject in the repository's form in another letter case is listed": [DKT(DK_OWN_CASE)],
    "dead credentials read with no GitHub state": [DKT(DK_NO_GITHUB)],
    "an application with no credential that could be dead reads as not known with no GitHub state": [
        DKT(DK_IN_SEG, c) for c in ("a-name-a-wildcard-ends", "a-question-mark-in-the-name", "a-wildcard-before-the-colon",
                                    "a-wildcard-in-the-ids", "a-wildcard-in-the-owner", "the-owners-repositories")],
    "a repository whose subject form was not read reads as one that admits the credential": [
        DKT(DK_FORM_UNREAD), DKT(DK_KEPT)],
    "a dead credential beside one whose repository's form was not read is listed": [DKT(DK_FORM_UNREAD)],
    "the form a repository uses is named as the other one": [DKT(DK_FORMS, c) for c in DK_FORM_CASES],
    "a subject in the ID form names no repository": [
        *(DKT(DK_FORMS, c) for c in DK_FORM_CASES if c.startswith("the-id-form")), DKT(DK_WILD, "other-ids-and-any-workflow")],
    "only the first dead credential of an application listed": [DKT(DK_SEVERAL)],
    "a quoted value cut before repr only": [DKT(DK_HOSTILE)],
}
assert all(sum(m[0] == n for m in MUTANTS) == 1 for n in DK_SHARED)
MUTANTS[:] = [(n, f, o, w, t + DK_SHARED.get(n, [])) for n, f, o, w, t in MUTANTS]

# The review of slice 6k: five controls that no test held.
DK_LOOP = "        for op, values in st[\"groups\"]:\n            entries += [(f\"trust statement {st['statement']}{sid}"
DK_STATEMENTS = "    for st in trust:\n        if st[\"groups\"] is None:\n            continue\n        # read_trust keeps a Sid only when it is text.\n"
DK_HEAD = "    k = None if subject.literal else _first_wildcard(subject.value)\n    return subject.value if k is None"
MUTANTS += [
    ("only the first condition on sub of a statement is checked", ODM, DK_LOOP,
     DK_LOOP.replace('in st["groups"]:', 'in st["groups"][:1]:'), [DKT(DK_GROUPS)]),
    ("a statement with a condition that is not evaluated is not checked", ODM, DK_STATEMENTS,
     DK_STATEMENTS.replace('if st["groups"] is None:', 'if st["groups"] is None or st["not_evaluated"]:'), [DKT(DK_NOTED)]),
    ("a statement is numbered among the GitHub statements, not in the policy", ODM, DK_STATEMENTS,
     DK_STATEMENTS.replace("for st in trust:", "for i, st in enumerate(trust):") + '        st = {**st, "statement": i}\n',
     [DKT(DK_PLACE)]),
    ("a role's value is cut at 100 characters", ODM, DK_ENTRY, DK_ENTRY.replace("{quoted(v)}", "{quoted(v, 100)}"),
     [DKT(DK_CUT)]),
    ("a statement's Sid is cut at 100 characters", ODM, DK_SID, DK_SID.replace("{quoted(st['sid'])}", "{quoted(st['sid'], 100)}"),
     [DKT(DK_CUT)]),
    ("a StringEquals value's * is read as a wildcard", ODM, DK_HEAD,
     DK_HEAD.replace("k = None if subject.literal else _first_wildcard", "k = _first_wildcard"), [DKT(DK_STAR)]),
]

# Slice 6l: while a role-holding group's members are not known and the model holds none of them,
# every other principal names the mark, and each application through its service principals.
UG = "tests/test_v2_unread_group.py"
UG_FIXTURE = "test_the_fixture_is_the_slice_5_export_with_two_changes"
UG_EVERY = "test_every_principal_but_the_group_names_the_mark_while_its_members_are_not_known"
UG_KEPT = "test_a_member_kept_from_an_earlier_read_marks_no_one_else"
UG_CRIT = "test_only_a_group_that_holds_a_role_or_whose_own_list_may_not_be_whole_marks"
UG_SELF = "test_the_group_itself_is_not_marked_and_two_such_groups_mark_each_other"
UG_APPS = "test_an_application_takes_the_mark_from_its_service_principals_only"
UG_003 = "test_path_entra_003_opens_on_each_deploy_path_to_an_application_that_holds_no_role"
UG_004 = "test_path_entra_004_opens_from_an_owner_to_what_it_owns_that_holds_no_role"
UG_ASK = "test_ask_marks_each_empty_list_and_a_list_that_names_a_role_is_known_to_nonempty"
UG_TENANT = "test_the_tenant_names_the_group_and_post_entra_005_carries_the_line"
UG_HOSTILE = "test_a_hostile_group_name_cannot_forge_a_line_or_cut_the_words_of_the_tenant_line"
UG_GOES = "test_the_mark_goes_when_a_later_snapshot_reads_the_members_and_an_older_one_changes_nothing"
UG_KEPT_OPEN = "test_an_open_posture_finding_stays_open_while_the_mark_leaves_its_answer_not_known"
UG_MARKING = ("holds-a-privileged-role", "own-list-past-five-levels", "holds-a-role-whose-definition-is-not-listed",
              "holds-a-role-through-a-group")
UG_WRITE = '            attrs[eid]["roles_unread"] = sorted({*attrs[eid]["roles_unread"], UNREAD_GROUP})\n'
UG_WHO = '        if kinds[eid.split(":", 2)[2]] != "entra_application" and any(g != eid for g in unread_groups):\n'
UG_WHICH = ('    unread_groups = [gid for gid, _ in groups if gid in kept and gid not in with_member\n'
            '                     and (attrs[gid]["privileged_roles"] or attrs[gid]["roles_unread"])]\n')
UG_WITH = '    with_member = {g for eid in attrs for g in parents.get(eid, ())}\n'
UG_LINE = '        tenant_notes.append(f"group {names[gid]}: its members could not be read and the model holds none from an"\n'
UG_SHORT = "SHORT_MARKS = (DEEPER, UNJOINED, NOT_LISTED, UNREAD_GROUP)\n"
UG_FX = "fixtures/entra/export-unread-group.json"


def UGT(name, case=None):
    return f"{UG}::{name}" + (f"[{case}]" if case else "")


MUTANTS += [
    ("no principal names the unread-group mark", ENC, UG_WRITE, "            pass\n",
     [UGT(UG_EVERY), UGT(UG_KEPT, "the-only-member-kept-is-gone"), UGT(UG_KEPT, "a-first-read-before"),
      UGT(UG_KEPT, "an-earlier-read-of-no-member"),
      *(UGT(UG_CRIT, c) for c in UG_MARKING), UGT(UG_SELF), UGT(UG_APPS), UGT(UG_003), UGT(UG_004), UGT(UG_ASK),
      UGT(UG_GOES), UGT(UG_KEPT_OPEN), ET(R_GROUP_NOTE), ET(V_APPS_NOTE), ET(S_NEST, "own-roles-not-known"),
      ET(S_KEPT_GROUP)]),
    ("a member kept from an earlier read does not stop the mark", ENC, UG_WHICH,
     UG_WHICH.replace(" and gid not in with_member", ""), [UGT(UG_KEPT, "a-member-kept"), UGT(UG_TENANT), UGT(UG_GOES)]),
    ("a kept member the snapshot no longer holds stops the mark", ENC, UG_WITH,
     "    with_member = {g for gs in parents.values() for g in gs}\n", [UGT(UG_KEPT, "the-only-member-kept-is-gone")]),
    ("a group's own marks do not make it a role-holding group", ENC, UG_WHICH,
     UG_WHICH.replace('(attrs[gid]["privileged_roles"] or attrs[gid]["roles_unread"])', 'attrs[gid]["privileged_roles"]'),
     [UGT(UG_CRIT, "own-list-past-five-levels"), UGT(UG_CRIT, "holds-a-role-whose-definition-is-not-listed")]),
    ("a group's privileged roles do not make it a role-holding group", ENC, UG_WHICH,
     UG_WHICH.replace('(attrs[gid]["privileged_roles"] or attrs[gid]["roles_unread"])', 'attrs[gid]["roles_unread"]'),
     [UGT(UG_EVERY), UGT(UG_CRIT, "holds-a-privileged-role"), UGT(UG_SELF), UGT(UG_003)]),
    ("a group that holds no role and has no mark marks everyone", ENC, UG_WHICH,
     UG_WHICH.replace('(attrs[gid]["privileged_roles"] or attrs[gid]["roles_unread"])', 'True'),
     [UGT(UG_CRIT, "holds-no-role"), UGT(UG_CRIT, "holds-a-role-at-another-scope")]),
    ("a group whose members were read marks everyone", ENC, UG_WHICH, UG_WHICH.replace("if gid in kept and ", "if "),
     [UGT(UG_CRIT, "holds-a-role-and-its-members-were-read")]),
    ("the group marks itself", ENC, UG_WHO, UG_WHO.replace("any(g != eid for g in unread_groups)", "unread_groups"),
     [UGT(UG_EVERY), UGT(UG_SELF)]),
    ("an application is marked whatever its service principals", ENC, UG_WHO,
     UG_WHO.replace('kinds[eid.split(":", 2)[2]] != "entra_application" and ', ""), [UGT(UG_APPS)]),
    ("the unread-group mark is not one that may leave a list short", SCHEMA, UG_SHORT,
     "SHORT_MARKS = (DEEPER, UNJOINED, NOT_LISTED)\n",
     [UGT(UG_ASK), UGT(UG_KEPT_OPEN), ET(R_GROUP_NOTE), ET(S_NEST, "own-roles-not-known")]),
    ("the tenant does not name the group", ENC, UG_LINE, "        (f\"group {names[gid]}: its members could not be read and the model holds none from an\"\n",
     [UGT(UG_TENANT), UGT(UG_HOSTILE), *(UGT(UG_CRIT, c) for c in UG_MARKING)]),
    ("the tenant names the group by its raw name", ENC, UG_LINE, UG_LINE.replace("{names[gid]}", "{attrs[gid]['name']}"),
     [UGT(UG_TENANT), UGT(UG_HOSTILE)]),
    ("the fixture's members answer another error", UG_FX, '"Code": "Authorization_RequestDenied"',
     '"Code": "Request_ResourceNotFound"', [UGT(UG_FIXTURE)]),
]

# The review of slice 6l: a second such group counts by what was read before any mark is
# written, the tenant names each group, a service principal that joins no application passes
# the mark to every application by slice 5c's rule, a kept membership is a mark of the group's
# own, the mark is added to the marks a principal had, and a role held through a group counts.
UG_SECOND = "test_a_second_group_whose_members_could_not_be_read_counts_by_what_was_read_and_each_is_named"
UG_LOOSE = "test_a_service_principal_that_joins_no_application_takes_the_mark_to_every_application"
UG_KEPT_OWN = "test_a_kept_membership_counts_as_a_mark_of_the_group_and_a_principal_keeps_every_mark_it_had"
UG_EACH = "    for gid in unread_groups:\n"

MUTANTS += [
    ("a group that holds no role counts once another such group counts", ENC, UG_WHICH,
     UG_WHICH.replace('(attrs[gid]["privileged_roles"] or attrs[gid]["roles_unread"])',
                      '(attrs[gid]["privileged_roles"] or attrs[gid]["roles_unread"] or any(k != gid and k in kept'
                      ' and k not in with_member and (attrs[k]["privileged_roles"] or attrs[k]["roles_unread"])'
                      ' for k, _ in groups))'), [UGT(UG_SECOND, "holds-none")]),
    ("the tenant names only the first such group", ENC, UG_EACH, "    for gid in unread_groups[:1]:\n",
     [UGT(UG_SECOND, "holds-a-role")]),
    ("a service principal that joins no application does not pass on the unread-group mark", ENC, C_ANY,
     C_ANY.replace('attrs[s]["roles_unread"]', 'set(attrs[s]["roles_unread"]) - {UNREAD_GROUP}'), [UGT(UG_LOOSE)]),
    ("a service principal that joins no application leaves every application not known whatever it holds", ENC,
     C_ANY, "if loose:", [UGT(UG_LOOSE)]),
    ("the unread-group mark takes the place of a principal's other marks", ENC, UG_WRITE,
     '            attrs[eid]["roles_unread"] = [UNREAD_GROUP]\n', [UGT(UG_KEPT_OWN, "own-list-rests-on-a-kept-membership")]),
    ("a principal with a kept membership does not take the unread-group mark", ENC, UG_WHO,
     UG_WHO.replace("any(g != eid", 'KEPT_MEMBERSHIP not in attrs[eid]["roles_unread"] and any(g != eid'),
     [UGT(UG_KEPT_OWN, "own-list-rests-on-a-kept-membership")]),
    ("a group whose only mark is a kept membership does not count", ENC, UG_WHICH,
     UG_WHICH.replace('attrs[gid]["roles_unread"])', 'set(attrs[gid]["roles_unread"]) - {KEPT_MEMBERSHIP})'),
     [UGT(UG_KEPT_OWN, "own-list-rests-on-a-kept-membership")]),
    ("no member kept from an earlier read stops the mark", ENC, UG_WITH, "    with_member = set()\n",
     [UGT(UG_KEPT_OWN, "a-member-kept")]),
    ("only a role assigned to the group itself makes it a role-holding group", ENC, UG_WHICH,
     UG_WHICH.replace('(attrs[gid]["privileged_roles"] or', '(direct.get(gid) or'),
     [UGT(UG_CRIT, "holds-a-role-through-a-group")]),
]

# Slice 9a: an MCP server over stdio answers from the model read-only, as the command line does.
MC = "tests/test_v2_mcp.py"
MCS = V2 + "mcp.py"
MC_LIST = "test_list_findings_is_findings_strict_on_every_model"
MC_LIST_ARGS = "test_list_findings_takes_the_status_and_the_history_as_findings_does"
MC_GET = "test_get_finding_is_the_entry_findings_gives_by_id_or_a_unique_prefix"
MC_SOURCES = "test_source_status_is_the_sources_findings_gives"
MC_REACH = "test_reach_is_the_commands_answer"
MC_ASK = "test_ask_is_the_commands_answer_to_the_same_query"
MC_STALE = "test_a_stale_and_a_never_run_source_make_every_result_not_an_answer"
MC_HOSTILE = "test_a_hostile_name_cannot_forge_a_line_or_a_field_or_read_as_an_instruction"
MC_MALFORMED = "test_a_malformed_request_is_an_error_and_the_next_is_answered"
MC_OVERSIZED = "test_an_oversized_request_is_refused_whole_and_one_at_the_limit_is_read"
MC_UNKNOWN = "test_a_tool_that_does_not_exist_or_arguments_it_does_not_take_are_refused"
MC_NO_WRITE = "test_no_tool_writes_to_the_model_file"
MC_REFUSED = "test_a_db_path_that_is_not_a_model_is_refused_and_nothing_is_created"
MC_INIT = "test_initialize_negotiates_a_version_and_comes_before_every_tool"
MC_MODULE = "test_the_server_runs_as_a_module_and_writes_only_messages"
MC_GUIDE = "test_the_guide_gives_the_servers_exit_statuses_and_tools"
MC_FIFO = "test_a_fifo_is_refused_at_once_not_waited_on"
MC_SWAP = "test_a_file_swapped_for_another_while_it_is_opened_is_refused"
MC_ONE_READ = "test_each_call_reads_one_state_of_the_model_and_rechecks_its_version"
MC_FAILS = "test_a_tool_that_fails_is_no_answer_and_the_next_request_is_answered"
MC_NAN = "test_a_result_that_json_cannot_write_is_an_internal_error"
MC_CLOSED = "test_a_client_that_closes_its_end_ends_the_server_with_status_0"
MC_CLOSED_PROCESS = "test_a_client_that_closes_its_read_end_ends_the_process_with_status_0_and_nothing_on_stderr"
MC_FAR = "test_a_line_far_over_the_limit_or_cut_off_by_the_end_of_the_input_is_skipped_whole"
MC_BLANK = "test_a_blank_line_is_not_a_request"
MC_FLUSH = "test_each_reply_is_flushed_before_the_next_request_is_read"
MC_TOOL_LIST = "test_the_tool_list_gives_each_argument_a_schema_and_ask_the_query_language"
MC_CLUSTER = "test_the_servers_cluster_is_the_one_reach_names_pods_in"
MC_INTERRUPT = "test_an_interrupt_ends_the_server_with_status_0_after_the_replies_it_wrote"
MC_REACH_CASES = ("allowed", "denied", "pod-not-in-model", "not-a-pod-reference")
MC_ASK_CASES = ("current", "refused", "cannot-match", "never-ran", "fails-as-it-runs")
MC_FLAGS = "os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK"
MC_STRICT = "        return 2 if any(render.not_current(self.store, n, now) for n in render.COLLECTORS) else 0\n"
MC_IS_ERROR = '"isError": code not in TOOLS[name]["answers"]}'
MC_VERSION = '"protocolVersion": asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]'
MC_PARSE = "        except (ValueError, RecursionError):"
MC_ESCAPE = '    text = text.replace("<", "\\\\u003c").replace(">", "\\\\u003e").replace("&", "\\\\u0026")\n'


def MCT(name, case=None):
    return f"{MC}::{name}" + (f"[{case}]" if case else "")


MUTANTS += [
    # The console (slice 9d) opens the model with this function: its test is named beside the server's.
    ("the server opens the model read-write", MCS, ' + "?mode=ro", uri=True)', ' + "", uri=True)',
     [MCT(MC_NO_WRITE), "tests/test_v2_console.py::test_the_model_is_opened_read_only_and_a_write_through_that_connection_fails"]),
    ("a call may write: query_only is not set", MCS, '        db.execute("PRAGMA query_only=1")\n', "",
     [MCT(MC_NO_WRITE), "tests/test_v2_console.py::test_the_model_is_opened_read_only_and_a_write_through_that_connection_fails"]),
    ("the server's reach and ask open --db as a command does", CLI,
     '    store = a.model if getattr(a, "model", None) is not None else _open(a.cmd, a.db)\n',
     "    store = _open(a.cmd, a.db)\n", [MCT(MC_NO_WRITE)]),
    ("the server follows a link", MCS, MC_FLAGS, "os.O_RDONLY | os.O_NONBLOCK", [MCT(MC_REFUSED, "link")]),
    ("a FIFO is waited on", MCS, MC_FLAGS, "os.O_RDONLY | os.O_NOFOLLOW", [MCT(MC_FIFO)]),
    ("a directory or a FIFO is opened as a model", MCS, "    if not stat.S_ISREG(first.st_mode):\n", "    if False:\n",
     [MCT(MC_REFUSED, "directory"), MCT(MC_FIFO)]),
    ("another error opening the path is called a link", MCS, "        if exc.errno != errno.ELOOP:\n",
     "        if False:\n", [MCT(MC_REFUSED, "under-a-file")]),
    ("a missing file is named as another error", MCS, "        raise StoreError(READER_MISSING) from None\n",
     "        raise StoreError('cannot be opened as a model') from None\n", [MCT(MC_REFUSED, "missing")]),
    ("a file swapped while it is opened is read", MCS,
     "        if (now.st_dev, now.st_ino) != (first.st_dev, first.st_ino):\n", "        if False:\n", [MCT(MC_SWAP)]),
    ("a file with no model is served", MCS, "    if steps is not None:\n", "    if False:\n", [MCT(MC_REFUSED, "empty")]),
    ("an older model is read as one a writer may bring up to date", MCS, "store._steps(False)", "store._steps(True)",
     [MCT(MC_REFUSED, "older")]),
    ("the schema version is not read", MCS, "        steps = store._steps(False)\n", "        steps = None\n",
     [MCT(MC_REFUSED, "newer"), MCT(MC_ONE_READ)]),
    ("a file that is not SQLite ends in a traceback", MCS,
     '    except sqlite3.DatabaseError as exc:\n        raise StoreError(f"cannot be opened as a model ({term(exc)})")'
     ' from None\n', "    except KeyError:\n        raise\n", [MCT(MC_REFUSED, "not-sqlite")]),
    ("a request of any size is read", MCS, "                if len(body) > MAX_REQUEST:\n", "                if False:\n",
     [MCT(MC_OVERSIZED)]),
    ("a request at the limit is refused", MCS, "if len(body) > MAX_REQUEST:", "if len(body) >= MAX_REQUEST:",
     [MCT(MC_OVERSIZED)]),
    ("the rest of an oversized line is read as a request", MCS, "                    while not whole:  # skip",
     "                    while False:  # skip", [MCT(MC_OVERSIZED)]),
    ("a line that is not JSON stops the server", MCS, MC_PARSE, "        except RecursionError:",
     [MCT(MC_MALFORMED, "not-json"), MCT(MC_MALFORMED, "not-utf8")]),
    ("JSON nested too deep stops the server", MCS, MC_PARSE, "        except ValueError:", [MCT(MC_MALFORMED, "too-deep")]),
    ("an empty batch gets no reply", MCS, "            if not msg:\n", "            if False:\n",
     [MCT(MC_MALFORMED, "empty-batch")]),
    ("a batch is not answered", MCS, "            return replies or None\n", "            return None\n", [MCT(MC_INIT)]),
    ("a message that is not an object stops the server", MCS, "        if not isinstance(msg, dict):\n",
     "        if False:\n", [MCT(MC_MALFORMED, "not-an-object")]),
    ("an id of true is taken for an integer", MCS, "(isinstance(mid, bool) or not isinstance(mid, (str, int)))",
     "(not isinstance(mid, (str, int)))", [MCT(MC_MALFORMED, "id-not-a-string-or-integer")]),
    ("jsonrpc is not checked", MCS, '        if msg.get("jsonrpc") != "2.0":\n', "        if False:\n",
     [MCT(MC_MALFORMED, "no-jsonrpc")]),
    ("a method that is not a string is not refused as a request", MCS, "        if not isinstance(method, str):\n",
     "        if False:\n", [MCT(MC_MALFORMED, "method-not-a-string")]),
    ("params that are not an object are taken", MCS, "        if not isinstance(params, dict):\n", "        if False:\n",
     [MCT(MC_MALFORMED, "params-not-an-object")]),
    ("an unknown method is called an invalid request", MCS, "return _error(mid, METHOD_NOT_FOUND, f\"method not found",
     "return _error(mid, INVALID_REQUEST, f\"method not found", [MCT(MC_MALFORMED, "no-such-method")]),
    ("a notification is answered", MCS, "        if not has_id:\n            return None  # a notification",
     "        if False:\n            return None  # a notification", [MCT(MC_INIT)]),
    ("a response from the client is answered", MCS,
     '        if method is None and has_id and ("result" in msg or "error" in msg):\n', "        if False:\n", [MCT(MC_INIT)]),
    ("a tool is listed before initialize", MCS, "        if not self.ready:\n", "        if False:\n", [MCT(MC_INIT)]),
    ("initialize is taken twice", MCS, "            if self.ready:\n", "            if False:\n", [MCT(MC_INIT)]),
    ("a version the server does not speak is echoed", MCS, MC_VERSION, '"protocolVersion": asked', [MCT(MC_INIT)]),
    ("the newest version is given whatever the client asks", MCS, MC_VERSION,
     '"protocolVersion": PROTOCOL_VERSIONS[0]', [MCT(MC_INIT)]),
    ("initialize without a version is taken", MCS, "            if not isinstance(asked, str):\n",
     "            if False:\n", [MCT(MC_INIT)]),
    ("a tool that does not exist is run", MCS, "            if not isinstance(name, str) or name not in TOOLS:\n",
     "            if not isinstance(name, str):\n", [MCT(MC_UNKNOWN)]),
    ("arguments that are not an object are read", MCS, "    if not isinstance(args, dict):\n", "    if False:\n",
     [MCT(MC_UNKNOWN)]),
    ("an argument the tool does not take is not refused", MCS, '        if key not in schema["properties"]:\n',
     "        if False:\n", [MCT(MC_UNKNOWN)]),
    ("a required argument may be left out", MCS, "        if key not in args:\n", "        if False:\n",
     [MCT(MC_UNKNOWN)]),
    ("an argument of the wrong type is taken", MCS, "        if not fits:\n", "        if False:\n", [MCT(MC_UNKNOWN)]),
    ("true is taken for a port", MCS, '"integer": isinstance(value, int) and not isinstance(value, bool),',
     '"integer": isinstance(value, int),', [MCT(MC_UNKNOWN)]),
    ("a value outside the list is taken", MCS, '        if "enum" in spec and value not in spec["enum"]:\n',
     "        if False:\n", [MCT(MC_UNKNOWN)]),
    ("a port outside 1 to 65535 is taken", MCS,
     '        if "minimum" in spec and not spec["minimum"] <= value <= spec["maximum"]:\n', "        if False:\n",
     [MCT(MC_UNKNOWN)]),
    ("a finding ID of any form is taken", MCS,
     '        if "pattern" in spec and not re.fullmatch(spec["pattern"], value):\n', "        if False:\n",
     [MCT(MC_UNKNOWN)]),
    ("a pod name of any length is taken", MCS, '        if "maxLength" in spec and len(value) > spec["maxLength"]:\n',
     "        if False:\n", [MCT(MC_UNKNOWN)]),
    ("a call with no arguments is refused", MCS, "    args = {} if args is None else args\n", "", [MCT(MC_UNKNOWN)]),
    ("isError is never set", MCS, MC_IS_ERROR, '"isError": False}',
     [MCT(MC_LIST, "degraded"), MCT(MC_STALE), MCT(MC_SOURCES), *(MCT(MC_REACH, c) for c in MC_REACH_CASES[2:]),
      *(MCT(MC_ASK, c) for c in MC_ASK_CASES[1:])]),
    ("isError is set for every status but 0", MCS, MC_IS_ERROR, '"isError": code != 0}', [MCT(MC_REACH, "denied")]),
    ("reach's denied is not an answer", MCS, '"answers": (0, 1)},', '"answers": (0,)},', [MCT(MC_REACH, "denied")]),
    ("the server's tools give 0 whatever the sources", MCS, MC_STRICT, "        return 0\n",
     [*(MCT(MC_LIST, m) for m in ("degraded", "stale", "hostile")), MCT(MC_SOURCES), MCT(MC_STALE)]),
    ("the server's tools give 2 whatever the sources", MCS, MC_STRICT, "        return 2\n",
     [MCT(MC_LIST, "full"), MCT(MC_LIST, "kept"), MCT(MC_SOURCES), MCT(MC_GET)]),
    ("the server's tools read the first source only", MCS, "for n in render.COLLECTORS) else 0",
     "for n in render.COLLECTORS[:1]) else 0", [MCT(MC_LIST, "stale")]),
    ("list_findings leaves out the status", MCS, '        status = args.get("status")\n', "        status = None\n",
     [MCT(MC_LIST_ARGS)]),
    ("list_findings leaves out the history", MCS,
     '        hist = history(self.store, self.rules, now) if args.get("history") else None\n', "        hist = None\n",
     [MCT(MC_LIST_ARGS)]),
    ("get_finding takes the first of many", MCS, "        if len(hits) != 1:\n", "        if not hits:\n",
     [MCT(MC_GET)]),
    ("get_finding needs the whole ID", MCS, 'if f["finding_id"].startswith(ref)]', 'if f["finding_id"] == ref]',
     [MCT(MC_GET)]),
    ("get_finding's no match is an answer", MCS, "            return 1, data\n", "            return 0, data\n",
     [MCT(MC_GET)]),
    ("source_status says its sources are current whatever they are", MCS,
     '"sources_current": all(s["current"] for s in sources)}', '"sources_current": True}', [MCT(MC_SOURCES)]),
    ("reach asks over UDP by default", MCS, 'protocol=args.get("protocol", "TCP")', 'protocol=args.get("protocol", "UDP")',
     [MCT(MC_REACH, "allowed"), MCT(MC_REACH, "denied")]),
    ("reach and ask give no lines", MCS, '            doc["lines"] = lines\n', "            pass\n",
     [*(MCT(MC_REACH, c) for c in MC_REACH_CASES), *(MCT(MC_ASK, c) for c in MC_ASK_CASES)]),
    ("reach says its source is current whatever it is", MCS,
     '"sources_current": not render.not_current(self.store, rests[0], now)}', '"sources_current": True}',
     [MCT(MC_STALE)]),
    ("the server's ask calls a model", CLI, '            if a.provider == "query":', "            if False:",
     [MCT(MC_ASK, "current")]),
    ("the server's ask runs another query than the client's", MCS, '        return {"query": self.query, "note": ""}',
     '        return {"query": None, "note": ""}', [MCT(MC_ASK, c) for c in ("current", "cannot-match", "never-ran")]),
    ("the server's ask says no one wrote the query", MCS, '{"served_by": "the MCP client"}', '{"served_by": None}',
     [MCT(MC_ASK, "current")]),
    ("a refused query ends the call with no answer", MCS, "        except Exception:  # refused, or failed as it ran",
     "        except KeyError:  # refused, or failed as it ran", [MCT(MC_ASK, "refused")]),
    ("a query that fails as it runs loses the command's status", MCS,
     "        except Exception:  # refused, or failed as it ran", "        except ValueError:  # refused, or failed as it ran",
     [MCT(MC_ASK, "fails-as-it-runs")]),
    ("ask says its sources are current whatever they are", MCS,
     '"sources_current": not any(render.not_current(self.store, n, now) for n in rests)}', '"sources_current": True}',
     [MCT(MC_ASK, "never-ran"), MCT(MC_STALE)]),
    ("the text is not marked as data", MCS, '"text": "\\n".join([DATA_LINE, *lines, *errors])',
     '"text": "\\n".join([*lines, *errors])', [MCT(MC_LIST, "full"), MCT(MC_HOSTILE)]),
    ("a message holds characters outside ASCII", MCS, "sort_keys=True, ensure_ascii=True, allow_nan=False",
     "sort_keys=True, ensure_ascii=False, allow_nan=False", [MCT(MC_HOSTILE)]),
    ("a message holds <, > and &", MCS, MC_ESCAPE, "", [MCT(MC_HOSTILE)]),
    ("a value JSON cannot write is written", MCS, "allow_nan=False", "allow_nan=True", [MCT(MC_NAN)]),
    ("a batch's reply that JSON cannot write stops the server", MCS,
     '    text = "[" + ",".join(_json(m) for m in msg) + "]" if isinstance(msg, list) else _json(msg)\n',
     "    text = _json(msg)\n", [MCT(MC_NAN)]),
    ("a client that closes its end ends the server with a traceback", MCS,
     "        except (KeyboardInterrupt, BrokenPipeError):", "        except KeyboardInterrupt:", [MCT(MC_CLOSED)]),
    ("a tool that fails stops the server", MCS, "        except (Exception, SystemExit) as exc:  # no answer",
     "        except SystemExit as exc:  # no answer", [MCT(MC_FAILS)]),
    ("a failed tool's error is not escaped", MCS, 'err.write(f"no answer: {term(type(exc).__name__)}: {term(exc)}\\n")',
     'err.write(f"no answer: {term(type(exc).__name__)}: {exc}\\n")', [MCT(MC_FAILS)]),
    ("a call is not one read of the model", MCS, '            db.execute("BEGIN")\n', "", [MCT(MC_ONE_READ)]),
    ("the read is left open after a call", MCS, "            db.rollback()\n", "            pass\n", [MCT(MC_ONE_READ)]),
    ("the version is not checked again at each call", MCS, "                check(self.store)\n", "",
     [MCT(MC_ONE_READ)]),
    ("a model refused at a call is named as a failure", MCS, "            if isinstance(exc, StoreError):\n",
     "            if False:\n", [MCT(MC_ONE_READ)]),
    ("a client that closes its read end makes the process exit 120", MCS, "            os.dup2(devnull, stream.fileno())\n",
     "            pass\n", [MCT(MC_CLOSED_PROCESS)]),
    ("the server does not let go of its output when it ends", MCS, "        let_go(sys.stdout)\n", "",
     [MCT(MC_CLOSED_PROCESS)]),
    ("an oversized last line with no newline is skipped for ever", MCS,
     "                        if not part:\n                            break\n", "", [MCT(MC_FAR)]),
    ("only one more chunk of an oversized line is skipped", MCS, '                        whole = part.endswith(b"\\n")\n',
     "                        whole = True\n", [MCT(MC_FAR)]),
    ("a blank line is answered as a request", MCS, "                if not body.strip():\n                    continue\n", "",
     [MCT(MC_BLANK)]),
    ("a reply waits in the buffer until the input ends", MCS,
     "                    writer.write(encode(reply))\n                    writer.flush()\n",
     "                    writer.write(encode(reply))\n", [MCT(MC_FLUSH)]),
    ("tools/list gives ask's query no schema", MCS,
     '        if name == "ask":\n            schema["properties"] = {"query": _query_schema()}\n', "", [MCT(MC_TOOL_LIST)]),
    ("tools/list changes the table the arguments are checked against", MCS, '        schema = dict(t["inputSchema"])\n',
     '        schema = t["inputSchema"]\n', [MCT(MC_TOOL_LIST)]),
    ("the server's --cluster is not given to the command", MCS, "now=self.now, cluster=self.cluster, model=self.store",
     "now=self.now, cluster=None, model=self.store", [MCT(MC_CLUSTER)]),
    ("a message with a result and no id is ignored, not refused", MCS, "if method is None and has_id and (",
     "if method is None and (", [MCT(MC_MALFORMED, "result-without-an-id")]),
    ("a finding ID with a newline at its end is taken", MCS, 'not re.fullmatch(spec["pattern"], value)',
     'not re.match(spec["pattern"], value)', [MCT(MC_UNKNOWN)]),
    ("a tool's annotations say it may destroy", MCS, '"destructiveHint": False', '"destructiveHint": True',
     [MCT(MC_TOOL_LIST)]),
    ("initialize gives no instructions", MCS, '                "instructions": INSTRUCTIONS}}\n', "                }}\n",
     [MCT(MC_TOOL_LIST)]),
    ("an interrupt ends the server with a traceback", MCS, "        except (KeyboardInterrupt, BrokenPipeError):",
     "        except BrokenPipeError:", [MCT(MC_INTERRUPT)]),
    ("a --now that is not a time starts the server", MCS, "            FixedClock(a.now)\n", "            pass\n",
     [MCT(MC_MODULE)]),
    ("the server's help gives another status", MCS, '" nothing was read, 2 the command line',
     '" nothing was read, 3 the command line', [MCT(MC_GUIDE)]),
    ("the guide leaves out a tool", "docs/operator-guide.md", "| `source_status` |", "| `sources` |", [MCT(MC_GUIDE)]),
]

# Slice 9c: forward appends each change of a finding or a source to an NDJSON file a SIEM tails,
# and can push the same lines to an HTTP collector.
FW = "tests/test_v2_forward.py"
FWS = V2 + "forward.py"
FW_LINES = "test_opened_changed_and_resolved_each_give_one_line_and_a_second_run_with_no_change_gives_none"
FW_SOURCE = "test_a_source_that_fails_goes_stale_or_never_ran_gives_its_line"
FW_HOSTILE = "test_a_hostile_name_cannot_break_a_line_or_forge_a_field"
FW_CRASH = "test_a_crash_between_two_lines_leaves_whole_lines_and_the_next_run_writes_the_rest"
FW_PART = "test_a_line_written_in_part_is_taken_back_and_the_next_run_writes_it"
FW_MODE = "test_the_file_is_mode_0600_and_only_appended"
FW_REFUSED = "test_a_file_that_is_not_one_forward_writes_is_refused_and_left_as_it_is"
FW_PUSH = "test_the_push_sends_exactly_the_lines_of_the_file"
FW_FAILS = "test_a_refused_push_a_timeout_and_a_redirect_exit_3_and_change_nothing_in_the_model"
FW_TLS = "test_tls_is_checked_no_redirect_is_followed_and_the_token_goes_to_this_machine_or_over_https"
FW_TOKEN = "test_the_token_comes_from_the_environment_and_is_never_shown"
FW_RECORD = "test_the_push_record_follows_the_file_and_a_record_that_cannot_be_read_is_refused"
FW_GUIDE = "test_the_guide_names_each_field_of_a_line"
FW_EMPTY = "test_an_empty_push_url_is_refused_and_not_read_as_no_push"
FW_MODEL = "test_what_the_model_could_not_evaluate_gives_a_line_when_it_changes"
FW_REFUSED_SNAPSHOT = "test_a_refused_snapshot_gives_a_model_line"
FW_SLOW = "test_a_collector_that_answers_a_byte_at_a_time_is_cut_off_at_the_timeout_and_the_file_is_let_go"
FW_SECONDS = "test_the_push_timeout_is_a_whole_number_of_seconds_from_1_to_300"
FW_UNRECORDED = "test_a_push_whose_place_cannot_be_recorded_exits_3_and_the_next_run_sends_again"
FW_BATCH = "test_a_push_that_fails_after_some_batches_records_the_end_of_the_last_batch_taken"
FW_PROXY = "test_the_notice_names_the_proxy_the_push_goes_through"
FW_FIRST = "test_a_finding_resolved_before_the_first_run_gets_a_resolved_line"
FW_BROKEN = "test_an_error_inside_the_push_is_a_failed_push_and_never_one_taken"


def FWT(name, case=None):
    return f"{FW}::{name}" + (f"[{case}]" if case else "")


MUTANTS += [
    ("forward reads nothing of what the file holds", FWS, "            last[(kind, line[KEYS[kind]])] = line\n",
     "            pass\n", [FWT(FW_LINES), FWT(FW_CRASH)]),
    ("a finding that changed gives no line", FWS,
     "_differs(previous, f, FINDING_COMPARED)\n        if changed == []:",
     "_differs(previous, f, FINDING_COMPARED)\n        if previous is not None:", [FWT(FW_LINES)]),
    ("last_seen alone is a change", FWS, 'if f != "last_seen")', 'if f != "last_seen_")', [FWT(FW_LINES)]),
    ("opened and resolved are swapped", FWS, 'change = "opened" if f["status"] == "open" else "resolved"',
     'change = "resolved" if f["status"] == "open" else "opened"', [FWT(FW_LINES)]),
    ("a finding that resolved reads as changed", FWS,
     'if previous is not None and previous.get("status") == f["status"]:', "if previous is not None:",
     [FWT(FW_LINES)]),
    ("a source whose state changed gives no line", FWS,
     "_differs(previous, s, SOURCE_COMPARED)\n        if changed == []:",
     "_differs(previous, s, SOURCE_COMPARED)\n        if previous is not None:", [FWT(FW_SOURCE)]),
    ("a source's state is not compared", FWS, 'SOURCE_COMPARED = ("state", "error", "not_evaluated")',
     'SOURCE_COMPARED = ("error", "not_evaluated")', [FWT(FW_SOURCE)]),
    ("a finding's line says every source is current", FWS, '"sources_current": not not_current,',
     '"sources_current": True,', [FWT(FW_SOURCE)]),
    ("a line is written in UTF-8", FWS,
     'ensure_ascii=True, separators=(",", ":"), allow_nan=False)\n    return (text.replace("<", "\\\\u003c").replace(">", "\\\\u003e").replace("&", "\\\\u0026") + "\\n").encode("ascii")',
     'ensure_ascii=False, separators=(",", ":"), allow_nan=False)\n    return (text.replace("<", "\\\\u003c").replace(">", "\\\\u003e").replace("&", "\\\\u0026") + "\\n").encode("utf-8", "surrogatepass")',
     [FWT(FW_HOSTILE)]),
    ("markup is written raw", FWS,
     '    return (text.replace("<", "\\\\u003c").replace(">", "\\\\u003e").replace("&", "\\\\u0026") + "\\n").encode("ascii")',
     '    return (text + "\\n").encode("ascii")', [FWT(FW_HOSTILE)]),
    ("a line is written in two calls", FWS, "        written = os.write(fd, data)\n",
     "        written = os.write(fd, data[:1]) + os.write(fd, data[1:])\n", [FWT(FW_CRASH)]),
    ("a line written in part is kept", FWS, "    if written != len(data):\n        os.ftruncate(fd, size)\n",
     "    if written != len(data):\n", [FWT(FW_PART)]),
    ("a file whose last line has no newline is appended to", FWS, '            if not raw.endswith(b"\\n"):',
     "            if False:", [FWT(FW_REFUSED)]),
    ("a line forward does not write is taken", FWS, 'line.get("schema") != FORWARD_SCHEMA', "False",
     [FWT(FW_REFUSED)]),
    ("a link at --out is followed", FWS, "os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK", "os.O_CREAT | os.O_NONBLOCK",
     [FWT(FW_REFUSED)]),
    ("a FIFO at --out is written", FWS, "        if not stat.S_ISREG(os.fstat(fd).st_mode):\n            raise Refused(\"is not a file\")",
     "        if False:\n            raise Refused(\"is not a file\")", [FWT(FW_REFUSED)]),
    ("a file another forward holds is written", FWS, "            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n",
     "            pass\n", [FWT(FW_REFUSED)]),
    ("the model is opened to write", FWS, "        store = open_model(a.db)\n",
     '        store = __import__("codeguardian.v2.store", fromlist=["Store"]).Store(a.db)\n', [FWT(FW_REFUSED)]),
    ("an older file keeps its mode", FWS, "        os.fchmod(fd, 0o600)\n", "        pass\n", [FWT(FW_MODE)]),
    ("a refused file is made 0600", FWS, "            last = read_out(fd)\n",
     "            narrow(fd)\n            last = read_out(fd)\n", [FWT(FW_REFUSED)]),
    ("the push sends the whole file each time", FWS, "            start = read_pushed(rec, fd) if a.push is not None else None",
     "            start = 0 if a.push is not None else None", [FWT(FW_PUSH), FWT(FW_RECORD)]),
    ("where the collector's copy ends is not recorded", FWS, "            write_pushed(a.out, fd, upto)\n",
     "            pass\n", [FWT(FW_PUSH), FWT(FW_RECORD)]),
    ("a status the collector refused with is taken", FWS,
     '        return f"the collector answered {exc.code} {term(exc.reason, 200)}"', "        return None",
     [FWT(FW_FAILS, "refused")]),
    ("a redirect is followed", FWS, "build_opener(_NoRedirect(), urllib.request.HTTPSHandler(",
     "build_opener(urllib.request.HTTPSHandler(", [FWT(FW_FAILS, "redirect"), FWT(FW_TLS)]),
    ("the push waits for ever", FWS, "    worker.join(timeout)\n", "    worker.join()\n", [FWT(FW_SLOW)]),
    ("a push that did not end in time reads as taken", FWS,
     '    if worker.is_alive() or not answer:\n        return f"the collector did not answer within {timeout} s"',
     "    if worker.is_alive() or not answer:\n        return None", [FWT(FW_FAILS, "timeout"), FWT(FW_SLOW)]),
    ("TLS is not checked", FWS, "    context = ssl.create_default_context()\n",
     "    context = ssl._create_unverified_context()\n", [FWT(FW_TLS)]),
    ("the token goes over http to any host", FWS, 'if parts.scheme == "http" and not _loopback(url):',
     'if parts.scheme == "http" and False:', [FWT(FW_TLS)]),
    ("a user name or password in the URL is taken", FWS,
     "    if parts.username is not None or parts.password is not None:", "    if False:", [FWT(FW_TLS)]),
    ("the push goes without a token", FWS, "    if not value:\n", "    if False:\n", [FWT(FW_TOKEN)]),
    ("a token with a space or a newline is taken", FWS,
     '    if not (value.isascii() and value.isprintable()) or " " in value:', "    if False:", [FWT(FW_TOKEN)]),
    ("the notice names the URL whole", FWS, "    to = _where(url)\n", "    to = url\n", [FWT(FW_PUSH)]),
    ("nothing is said before the push", FWS, "    notice(a.push, n, end - start)\n", "", [FWT(FW_PUSH)]),
    ("one POST carries every line", FWS, "            if batch and sum(map(len, batch)) + len(line) > BATCH_BYTES:",
     "            if False:", [FWT(FW_PUSH)]),
    ("a push record of another file is taken", FWS,
     '    if (rec["device"], rec["inode"]) != (st.st_dev, st.st_ino):\n        return 0\n',
     '    if False:\n        return 0\n', [FWT(FW_RECORD)]),
    ("a push record inside a line or past the end is taken", FWS,
     '    if offset > st.st_size or (offset and os.pread(fd, 1, offset - 1) != b"\\n"):', "    if False:",
     [FWT(FW_RECORD)]),
    ("a push record that cannot be read sends the whole file", FWS,
     "    if not ok:\n        raise Refused(", "    if not ok:\n        return None\n        raise Refused(",
     [FWT(FW_RECORD)]),
    ("http through a proxy is taken", FWS, '    if parts.scheme == "http" and _proxy(url):',
     "    if False:", [FWT(FW_TLS)]),
    ("a push record is read after the file is made", FWS,
     "            rec = load_pushed(a.out) if a.push is not None else None\n            fd = open_out(a.out)\n",
     "            fd = open_out(a.out)\n            rec = load_pushed(a.out) if a.push is not None else None\n", [FWT(FW_RECORD)]),
    ("a --now that is not a time reaches forward", FWS, '    p.add_argument("--now", type=_time, help=',
     '    p.add_argument("--now", help=', [f"{DOCS}::{DOC_NOW}"]),
    ("forward's help gives another status for a failed push", FWS, "2 the command line was not understood, 3 the push",
     "2 the command line was not understood, 4 the push", [f"{DOCS}::{DOC_STATUSES}"]),
    ("the guide puts a field on the other line", "docs/operator-guide.md", "| `estate_kind` | source |",
     "| `estate_kind` | finding |", [FWT(FW_GUIDE)]),
    # The review of 2026-12-13: faults.
    ("an empty --push reads as no push", FWS, "        value = (check_url(a.push) and token()) if a.push is not None else None",
     "        value = (check_url(a.push) and token()) if a.push else None", [FWT(FW_EMPTY)]),
    ("a line whose type is a list stops forward", FWS, "            if (not isinstance(kind, str) or kind not in KEYS",
     "            if (kind not in KEYS", [FWT(FW_REFUSED)]),
    ("a line nested too deep stops forward", FWS, "            except (ValueError, RecursionError):\n                line = None",
     "            except ValueError:\n                line = None", [FWT(FW_REFUSED)]),
    ("a push record nested too deep stops forward", FWS, "    except (ValueError, TypeError, KeyError, RecursionError):",
     "    except (ValueError, TypeError, KeyError):", [FWT(FW_RECORD)]),
    ("what the model could not evaluate gives no line", FWS, "    if changed != []:\n        out.append({**model,",
     "    if False:\n        out.append({**model,", [FWT(FW_MODEL), FWT(FW_REFUSED_SNAPSHOT)]),
    ("the model's line is written on every run", FWS, "        changed = _differs(previous, model, MODEL_COMPARED)",
     "        changed = list(MODEL_COMPARED)", [FWT(FW_MODEL), FWT(FW_REFUSED_SNAPSHOT)]),
    ("a model with nothing held gives a line", FWS, "        changed = None if not _empty(model) else []",
     "        changed = None", [FWT(FW_MODEL)]),
    ("a refused snapshot is not compared", FWS,
     'MODEL_COMPARED = ("events_actor_null", "held", "model_changes", "snapshots_refused")',
     'MODEL_COMPARED = ("events_actor_null", "held", "model_changes")', [FWT(FW_REFUSED_SNAPSHOT)]),
    ("a refused snapshot reads as nothing not evaluated", FWS,
     '            and not model["snapshots_refused"])', "            )", [FWT(FW_REFUSED_SNAPSHOT)]),
    ("a host that cannot be looked up is taken", FWS, '        host.encode("idna")\n    except UnicodeError:',
     "        pass\n    except UnicodeError:", [FWT(FW_TLS)]),
    ("an error inside the push reads as taken", FWS,
     '            answer.append(f"the collector could not be reached ({term(type(exc).__name__)})")',
     "            answer.append(None)", [FWT(FW_BROKEN)]),
    # The review of 2026-12-13: controls with no test.
    ("--push-timeout has no upper bound", FWS, "    if value is None or not TIMEOUT_MIN <= value <= TIMEOUT_MAX:",
     "    if value is None or not TIMEOUT_MIN <= value:", [FWT(FW_SECONDS)]),
    ("a URL with a space is taken", FWS, "any(not c.isprintable() or c.isspace() for c in url)",
     "any(not c.isprintable() for c in url)", [FWT(FW_TLS)]),
    ("a line with the schema and no key is read", FWS,
     "                    or not isinstance(line.get(KEYS[kind]), str)):", "                    ):", [FWT(FW_REFUSED)]),
    ("a push whose place cannot be recorded exits 0", FWS,
     '            print(f"push failed: the collector took {sent} lines, but where its copy ends could not be recorded"',
     '            return 0\n            print(f"push failed: the collector took {sent} lines, but where its copy ends could'
     ' not be recorded"', [FWT(FW_UNRECORDED)]),
    ("each batch records the end of the file", FWS, '                yield b"".join(batch), at\n                batch = []',
     '                yield b"".join(batch), end\n                batch = []', [FWT(FW_BATCH)]),
    ("a finding's line names only the sources that never ran", FWS,
     'not_current = [s["name"] for s in doc["sources"] if not s["current"]]',
     'not_current = [s["name"] for s in doc["sources"] if s["state"] == "never_run"]', [FWT(FW_SOURCE)]),
    ("a negative offset in the push record is taken", FWS, 'all(type(rec[k]) is int and rec[k] >= 0',
     "all(type(rec[k]) is int", [FWT(FW_RECORD)]),
    ("the notice leaves out the proxy", FWS, '    if proxy:\n        to += f", through the proxy {_where(proxy)}"',
     '    if False:\n        to += f", through the proxy {_where(proxy)}"', [FWT(FW_PROXY)]),
    ("a finding resolved before the first line reads as opened", FWS,
     '            change = "opened" if f["status"] == "open" else "resolved"',
     '            change = "opened" if f["status"] == "open" or previous is None else "resolved"', [FWT(FW_FIRST)]),
]

# Slice 9b: a read-only HTTP API on 127.0.0.1 gives the JSON of findings --format json, with a
# Host check, a token, and no answer that a browser can run as a page.
AP = "tests/test_v2_api.py"
APS = V2 + "api.py"
AP_FINDINGS = "test_findings_is_the_document_findings_format_json_prints"
AP_PATHS = "test_paths_is_the_findings_document_with_the_path_findings_only"
AP_SOURCES = "test_sources_is_each_sources_entry_of_the_findings_document"
AP_STALE = "test_a_stale_failed_or_never_run_source_is_not_current_in_every_document"
AP_HOST = "test_the_host_header_must_name_this_server_and_is_checked_before_the_token"
AP_TOKEN = "test_every_request_needs_the_token_in_the_authorization_header"
AP_ENV = "test_the_token_comes_from_the_environment_and_a_missing_or_weak_one_is_refused"
AP_PAGE = "test_every_response_is_json_that_a_browser_cannot_run_or_render_as_a_page"
AP_HOSTILE = "test_a_hostile_name_cannot_break_the_document_forge_a_field_or_a_log_line"
AP_GET = "test_only_get_is_served_and_no_request_changes_the_model_file"
AP_REFUSED = "test_a_path_or_a_query_the_api_does_not_serve_is_refused"
AP_UNREAD = "test_a_request_the_server_cannot_read_is_refused_in_json_and_the_next_is_answered"
AP_IDLE = "test_a_client_that_sends_nothing_holds_one_connection_for_the_idle_time_not_the_server"
AP_DB = "test_a_db_path_that_is_not_a_model_is_refused_at_start_and_nothing_is_created"
AP_AGAIN = "test_each_request_reads_the_model_again_so_a_new_snapshot_or_a_missing_file_shows"
AP_ADDRESS = "test_it_listens_on_127_0_0_1_only_and_takes_no_option_for_another_address"
AP_COMMAND = "test_serve_runs_as_a_command_answers_and_stops_with_status_0"
AP_GUIDE = "test_the_guide_gives_the_apis_paths_parameters_and_controls"
# The review of slice 9b (2026-12-14).
AP_LOG = "test_a_log_that_cannot_be_written_stops_no_answer_and_the_server_still_stops_with_status_0"
AP_LOG_TOKEN = "test_the_log_never_holds_the_token_not_even_from_a_path_that_holds_it"
AP_OPEN = "test_a_model_that_fails_to_open_in_another_way_still_gets_a_json_answer"
AP_ONE_STATE = "test_each_answer_is_read_from_one_state_of_the_model"
AP_VERSION = "test_a_model_brought_to_another_version_after_it_was_opened_is_not_read"
AP_DIGEST = "test_the_token_is_compared_in_a_time_that_does_not_say_how_much_of_it_was_right"
AP_STOP = "test_the_server_stops_at_once_while_a_client_holds_a_connection"
AP_ERROR = "test_an_error_in_a_connection_is_one_escaped_line_never_a_traceback"
CO_HOST_TEST = "tests/test_v2_console.py::test_a_request_whose_host_is_not_this_server_gets_421_before_anything_else"
CO_ADDRESS_TEST = "tests/test_v2_console.py::test_it_listens_on_127_0_0_1_only_and_no_option_gives_another_address"
AP_HOST_CHECK = "    return len(hosts) == 1 and hosts[0].lower() in own\n"
AP_COMPARE = 'return scheme.lower() == "bearer" and hmac.compare_digest(given, self.token)'
AP_FORM = "    if not TOKEN_MIN <= len(token) <= TOKEN_MAX or not TOKEN_FORM.fullmatch(token):\n"
AP_ORDER_OLD = '''        if not names_this_server(headers, self.hosts):
            return 403, error(403, "the Host header must name this server, as 127.0.0.1:PORT or localhost:PORT"), {}
        given = headers.get_all("Authorization") or []
        if len(given) != 1 or not self.authorized(given[0]):
            return 401, error(401, f"send the token that {TOKEN_VARIABLE} gives the server, as Authorization:"
                                   " Bearer TOKEN"), {"WWW-Authenticate": 'Bearer realm="codeguardian"'}
'''
AP_ORDER_NEW = '''        given = headers.get_all("Authorization") or []
        if len(given) != 1 or not self.authorized(given[0]):
            return 401, error(401, f"send the token that {TOKEN_VARIABLE} gives the server, as Authorization:"
                                   " Bearer TOKEN"), {"WWW-Authenticate": 'Bearer realm="codeguardian"'}
        if not names_this_server(headers, self.hosts):
            return 403, error(403, "the Host header must name this server, as 127.0.0.1:PORT or localhost:PORT"), {}
'''


def APT(name):
    return f"{AP}::{name}"


MUTANTS += [
    # The three paths.
    ("the status is not passed to the document", APS,
     '        doc = machine.findings_document(store, now, params.get("status"), hist)',
     "        doc = machine.findings_document(store, now, None, hist)", [APT(AP_FINDINGS), APT(AP_PATHS)]),
    ("the history is not passed to the document", APS,
     '        hist = history(store, self.rules, now) if params.get("history") == "true" else None',
     "        hist = None", [APT(AP_FINDINGS), APT(AP_PATHS)]),
    ("history=false reads as history", APS, 'if params.get("history") == "true" else None',
     'if params.get("history") else None', [APT(AP_FINDINGS)]),
    ("the API's time is the system clock", APS, "        self.clock = FixedClock(now) if now else SystemClock()",
     "        self.clock = SystemClock()", [APT(AP_FINDINGS), APT(AP_SOURCES), APT(AP_COMMAND)]),
    ("paths gives every finding", APS,
     '            doc["findings"] = [f for f in doc["findings"] if f["finding_id"] in paths]',
     '            doc["findings"] = doc["findings"]', [APT(AP_PATHS)]),
    ("paths keeps the history of every finding", APS,
     '                doc["history"] = [e for e in doc["history"] if e["finding"]["finding_id"] in paths]',
     '                doc["history"] = doc["history"]', [APT(AP_PATHS)]),
    ("paths does not say it is filtered", APS, '            doc["filter"]["kind"] = "path"\n', "            pass\n",
     [APT(AP_PATHS)]),
    ("the sources read as current", APS, '                    "sources_current": all(s["current"] for s in sources)}',
     '                    "sources_current": True}', [APT(AP_SOURCES), APT(AP_STALE)]),
    ("the sources leave out one that never ran", APS,
     "            sources = [machine.source_entry(store, n, now) for n in render.COLLECTORS]",
     "            sources = [machine.source_entry(store, n, now) for n in render.COLLECTORS if store.source(n)]",
     [APT(AP_SOURCES), APT(AP_STALE)]),
    # The Host check.
    # The check is one function since slice 9d, which the console calls too: its test is named beside the API's.
    ("the Host is not checked", APS, AP_HOST_CHECK, "    return True\n", [APT(AP_HOST), APT(AP_PAGE), CO_HOST_TEST]),
    ("of two Host headers the first is read", APS, AP_HOST_CHECK,
     "    return bool(hosts) and hosts[0].lower() in own\n", [APT(AP_HOST), CO_HOST_TEST]),
    ("a request with no Host is taken", APS, '    hosts = headers.get_all("Host") or []',
     '    hosts = headers.get_all("Host") or sorted(own)[:1]', [APT(AP_HOST), CO_HOST_TEST]),
    ("any host with this port is taken", APS, AP_HOST_CHECK,
     '    return len(hosts) == 1 and hosts[0].rpartition(":")[2] in {h.rpartition(":")[2] for h in own}\n',
     [APT(AP_HOST), CO_HOST_TEST]),
    ("the Host is read in one letter case", APS, AP_HOST_CHECK,
     "    return len(hosts) == 1 and hosts[0] in own\n", [APT(AP_HOST), CO_HOST_TEST]),
    ("the token is checked before the Host", APS, AP_ORDER_OLD, AP_ORDER_NEW, [APT(AP_HOST)]),
    # The token.
    ("any token is taken", APS, AP_COMPARE, 'return scheme.lower() == "bearer"', [APT(AP_TOKEN), APT(AP_PAGE)]),
    ("a prefix of the token is taken", APS, AP_COMPARE, 'return scheme.lower() == "bearer" and self.token.startswith(given)',
     [APT(AP_TOKEN)]),
    ("the scheme is not read", APS, AP_COMPARE, "return hmac.compare_digest(given, self.token)", [APT(AP_TOKEN)]),
    ("the scheme is read in one letter case", APS, AP_COMPARE,
     'return scheme == "Bearer" and hmac.compare_digest(given, self.token)', [APT(AP_TOKEN)]),
    ("of two Authorization headers the first is read", APS,
     "        if len(given) != 1 or not self.authorized(given[0]):",
     "        if not given or not self.authorized(given[0]):", [APT(AP_TOKEN)]),
    ("a token in the URL is read", APS, '        given = headers.get_all("Authorization") or []',
     '        given = headers.get_all("Authorization") or ["Bearer " + target.partition("token=")[2]]', [APT(AP_TOKEN)]),
    ("a 401 does not name the scheme", APS, """{"WWW-Authenticate": 'Bearer realm="codeguardian"'}""", "{}",
     [APT(AP_TOKEN)]),
    ("a missing token is taken", APS, "    why = token_problem(token)", "    why = None", [APT(AP_ENV)]),
    ("a short token is taken", APS, AP_FORM, "    if not len(token) <= TOKEN_MAX or not TOKEN_FORM.fullmatch(token):\n",
     [APT(AP_ENV)]),
    ("a long token is taken", APS, AP_FORM, "    if not TOKEN_MIN <= len(token) or not TOKEN_FORM.fullmatch(token):\n",
     [APT(AP_ENV)]),
    ("a token of any characters is taken", APS, AP_FORM, "    if not TOKEN_MIN <= len(token) <= TOKEN_MAX:\n",
     [APT(AP_ENV)]),
    ("a token with = inside is taken", APS, 'TOKEN_FORM = re.compile(r"[A-Za-z0-9._~+/-]+=*")',
     'TOKEN_FORM = re.compile(r"[A-Za-z0-9._~+/=-]+=*")', [APT(AP_ENV)]),
    ("the refusal names the token", APS, '                " with = only at its end")',
     '                f" with = only at its end, not {token}")', [APT(AP_ENV)]),
    # No page, no script.
    ("an answer may be sniffed as a page", APS, '("X-Content-Type-Options", "nosniff"),', "", [APT(AP_PAGE)]),
    ("an answer lets a script run", APS, """"default-src 'none'; frame-ancestors 'none'; sandbox\"""",
     """"default-src 'self'\"""", [APT(AP_PAGE)]),
    ("an answer is a page", APS, '("Content-Type", "application/json")', '("Content-Type", "text/html")',
     [APT(AP_PAGE)]),
    ("http.server's refusals are its page of HTML", APS, "    def send_error(self, code, message=None, explain=None):",
     "    def _send_error(self, code, message=None, explain=None):", [APT(AP_PAGE), APT(AP_UNREAD)]),
    ("the body is not escaped", APS, '        body = machine.dumps(doc).encode("ascii")',
     '        body = machine.json.dumps(doc, ensure_ascii=False).encode()', [APT(AP_PAGE), APT(AP_FINDINGS)]),
    ("a request with no version gets no answer", APS,
     '        if self.request_version == "HTTP/0.9":  # a request with no version, which carries no header\n'
     "            self.answer(505, error(505, REFUSED[505]))\n            return\n", "", [APT(AP_PAGE)]),
    ("a refusal of a request whose version was not read has no status line", APS,
     '        if self.request_version == "HTTP/0.9":\n            self.request_version = "HTTP/1.0"\n', "",
     [APT(AP_PAGE)]),
    ("HEAD gets a body", APS, '        if self.command != "HEAD":', "        if True:", [APT(AP_PAGE)]),
    # The review of slice 9b moved this line into say(); the mutant follows it.
    ("the log is not escaped", APS, '        say(f"codeguardian serve: {term(text, 300)}")',
     '        say(f"codeguardian serve: {text}")', [APT(AP_HOSTILE)]),
    # Read-only, and what is refused.
    ("a method other than GET is served", APS, '        if method != "GET":', '        if method == "CONNECT":',
     [APT(AP_GET), APT(AP_PAGE)]),
    ("a 405 does not name the method", APS, '{"Allow": "GET"}', "{}", [APT(AP_GET)]),
    ("the API opens the model read-write", APS, "            store = open_model(self.db)",
     '            store = __import__("codeguardian.v2.store", fromlist=["Store"]).Store(self.db, create=False)',
     [APT(AP_GET)]),
    ("a path outside the prefix is served", APS,
     "        name = path[len(PREFIX):] if path.startswith(PREFIX) else None",
     '        name = path.rpartition("/")[2]', [APT(AP_REFUSED)]),
    ("a parameter the path does not take is passed over", APS, " or any(k not in allowed for k, _ in pairs):", ":",
     [APT(AP_REFUSED)]),
    ("a parameter given twice is read once", APS, " or len({k for k, _ in pairs}) != len(pairs)", "",
     [APT(AP_REFUSED)]),
    ("a value a parameter may not have is passed on", APS, "        if any(v not in allowed[k] for k, v in pairs):",
     "        if False:", [APT(AP_REFUSED)]),
    ("a query is read loosely", APS, "strict_parsing=True", "strict_parsing=False", [APT(AP_REFUSED)]),
    ("the sources take a parameter", APS, '        if not allowed:\n            return None, f"{PREFIX}{name} takes no',
     '        if False:\n            return None, f"{PREFIX}{name} takes no', [APT(AP_REFUSED)]),
    ("one connection reads more than one request", APS, '    protocol_version = "HTTP/1.0"',
     '    protocol_version = "HTTP/1.1"', [APT(AP_UNREAD)]),
    ("one connection is served at a time", APS, "class Server(http.server.ThreadingHTTPServer):",
     "class Server(http.server.HTTPServer):", [APT(AP_IDLE)]),
    ("a client that sends nothing is held for ever", APS, "        self.timeout = self.server.idle",
     "        self.timeout = None", [APT(AP_IDLE)]),
    ("the system holds 5 connections for the server", APS, "    request_queue_size = 128", "    request_queue_size = 5",
     [APT(AP_IDLE)]),
    ("the --db path is not checked at start", APS, "        open_model(a.db).close()", "        pass", [APT(AP_DB)]),
    ("a model that cannot be opened gives no answer", APS,
     "            store = open_model(self.db)\n        except StoreError as exc:",
     "            store = open_model(self.db)\n        except ImportError as exc:", [APT(AP_AGAIN)]),
    ("a read that fails gives no answer", APS, "        except Exception as exc:  # no answer, never a part of one",
     "        except ImportError as exc:", [APT(AP_AGAIN)]),
    # The command.
    ("the server listens on every address", APS, 'ADDRESS = "127.0.0.1"', 'ADDRESS = "0.0.0.0"',
     [APT(AP_ADDRESS), CO_ADDRESS_TEST]),
    ("a port below 1024 is taken", APS, "not (value == 0 or PORT_MIN <= value <= PORT_MAX)",
     "not (value == 0 or 1 <= value <= PORT_MAX)", [APT(AP_ADDRESS)]),
    ("a second listener may share the port", APS, "    allow_reuse_port = False", "    allow_reuse_port = True",
     [APT(AP_ADDRESS)]),
    ("the log holds the query", APS, '        path = (getattr(self, "path", "") or "").partition("?")[0]',
     '        path = getattr(self, "path", "") or ""', [APT(AP_COMMAND)]),
    ("a TERM signal ends the server with no status", APS, "    before = signal.signal(signal.SIGTERM, _stop)",
     "    before = signal.getsignal(signal.SIGTERM)", [APT(AP_COMMAND)]),
    ("the guide names a value the code does not take", APS,
     'FINDINGS_PARAMS = {"status": ("open", "resolved"), "history": ("true", "false")}',
     'FINDINGS_PARAMS = {"status": ("open", "resolved"), "history": ("true",)}', [APT(AP_GUIDE)]),
    ("the guide names another default port", APS, "DEFAULT_PORT = 8765", "DEFAULT_PORT = 8766", [APT(AP_GUIDE)]),
    # The review of slice 9b (2026-12-14): three faults, each with its test.
    ("a log that cannot be written stops the answer", APS,
     "    except BrokenPipeError:\n        let_go(stream)\n    except (OSError, ValueError):",
     "    except ImportError:\n        let_go(stream)\n    except ImportError:", [APT(AP_LOG)]),
    ("a log whose reader has gone is not pointed at os.devnull", APS, "    except BrokenPipeError:\n        let_go(stream)\n",
     "    except BrokenPipeError:\n        pass\n", [APT(AP_LOG)]),
    ("a process with no stderr stops every answer", APS, "    if stream is None:\n        return\n", "",
     [APT(AP_LOG)]),
    ("the log holds a token that a path holds", APS,
     '        text = (format % args).replace(self.server.app.token.decode("ascii"), TOKEN_IN_LOG)',
     "        text = format % args", [APT(AP_LOG_TOKEN)]),
    ("the guide names another word for the token in the log", APS, 'TOKEN_IN_LOG = "[token]"',
     'TOKEN_IN_LOG = "[secret]"', [APT(AP_GUIDE), APT(AP_LOG_TOKEN)]),
    ("a model that fails to open in another way gets no answer", APS,
     "        except Exception as exc:  # a file gone between two calls", "        except ImportError as exc:  # gone",
     [APT(AP_OPEN)]),
    # The review of slice 9b: controls the build had and no test held.
    ("an answer is not read from one state of the model", APS, '            store.db.execute("BEGIN")\n', "",
     [APT(AP_ONE_STATE)]),
    ("the version is not checked again in the read", APS, "            check(store)\n            return 200",
     "            return 200", [APT(AP_VERSION)]),
    ("an answer sends a Referer", APS, ' ("Referrer-Policy", "no-referrer"),', "", [APT(AP_PAGE)]),
    ("a page of another origin may load an answer", APS, '("Cross-Origin-Resource-Policy", "same-origin")',
     '("X-Placeholder", "x")', [APT(AP_PAGE)]),
    ("the Server header names Python", APS, '    def version_string(self):\n        return "codeguardian"\n', "",
     [APT(AP_PAGE)]),
    ("http.server's refusal repeats the request's text", APS,
     'error(int(code), REFUSED.get(int(code), "the request could not be read"))',
     'error(int(code), message or REFUSED.get(int(code), "the request could not be read"))', [APT(AP_PAGE)]),
    ("the token is compared with ==", APS, "hmac.compare_digest(given, self.token)", "given == self.token",
     [APT(AP_DIGEST)]),
    ("a held connection holds the stop", APS, "    daemon_threads = True\n", "    daemon_threads = False\n",
     [APT(AP_STOP)]),
    ("an error in a connection prints a traceback", APS, '        exc = sys.exc_info()[1]\n        say(f"{self.log_name}:'
     ' a connection ended early ({term(type(exc).__name__)})")\n', "        super().handle_error(request, client_address)\n",
     [APT(AP_ERROR)]),
]

# Slice 9d: the local console, `codeguardian console`. Its listener is the API's, so the mutants
# of the Host check, of the address and of the read-only open above name its tests too.
CO = "tests/test_v2_console.py"
COS = V2 + "ui/server.py"
COA = V2 + "ui/app.py"
COH = V2 + "ui/html.py"
COG = V2 + "ui/guide.py"
COY = V2 + "ui/style.py"
COM = V2 + "ui/__main__.py"
CO_ADDRESS = "test_it_listens_on_127_0_0_1_only_and_no_option_gives_another_address"
CO_HOST = "test_a_request_whose_host_is_not_this_server_gets_421_before_anything_else"
CO_POST = "test_the_one_post_is_the_question_box_and_needs_the_origin_the_token_the_type_and_the_length"
CO_DIGEST = "test_the_token_is_compared_in_a_time_that_does_not_say_how_much_of_it_was_right"
CO_OTHER = "test_every_other_method_and_path_is_refused_in_the_consoles_own_words"
CO_HEADERS = "test_every_answer_carries_the_content_policy_nosniff_no_framing_and_no_store"
CO_READ_ONLY = "test_the_model_is_opened_read_only_and_a_write_through_that_connection_fails"
CO_503 = "test_a_model_that_cannot_be_read_answers_503_and_no_file_is_made"
CO_ONE_STATE = "test_each_page_is_read_from_one_state_of_the_model"
CO_500 = "test_a_page_that_cannot_be_built_answers_500_with_no_data_in_it_and_one_escaped_line"
CO_LOG = "test_a_log_line_is_escaped_holds_no_query_and_a_log_that_cannot_be_written_stops_no_answer"
CO_IDLE = "test_a_client_that_sends_nothing_holds_one_connection_for_the_idle_time_not_the_console"
CO_COMMAND = "test_console_runs_as_a_verb_and_as_a_module_answers_and_stops_with_status_0"
CO_OPTIONS = "test_options_the_console_cannot_serve_with_are_refused_in_one_line_and_nothing_is_served"
CO_NO_PROVIDER = "test_without_a_provider_the_question_box_sends_nothing_anywhere_and_says_so"
CO_PROVIDER = "test_with_a_provider_the_page_says_where_a_question_goes_and_only_the_question_goes"
CO_VERDICT = "test_the_question_box_gives_the_verdict_the_notes_and_the_exit_code_that_ask_gives"
CO_ESCAPE = "test_the_escape_keeps_every_character_of_hostile_text_as_text"
CO_LISTS = "test_hostile_text_is_text_on_the_first_page_the_findings_list_and_the_full_picture"
CO_ONE = "test_hostile_text_is_text_on_a_finding_an_entity_and_an_incident"
CO_ASK = "test_hostile_text_is_text_in_the_question_box_and_in_a_file_name"
CO_CRAWL = "test_text_that_a_collector_read_is_text_and_every_link_of_every_page_is_answered"
CO_NO_SCRIPT = "test_no_page_holds_a_script_an_inline_style_or_anything_from_another_host"
CO_EVERY = "test_every_page_builds_on_every_model_and_says_what_was_not_read_wherever_it_shows_findings"
CO_EMPTY = "test_an_empty_list_on_a_model_not_read_whole_never_reads_as_a_clean_result"
CO_COVERAGE = "test_a_policy_document_the_export_does_not_hold_makes_its_source_covered_in_part"
CO_GUIDE = "test_every_rule_has_plain_words_and_the_guide_names_no_rule_that_is_gone"
CO_ORDER = "test_the_list_is_ordered_by_severity_then_kind_then_new_then_age_and_one_rule_stands_together"
CO_FIRST = "test_the_first_page_lists_open_findings_in_that_order_with_why_and_next_step"
CO_CONTRAST = "test_text_and_the_frames_of_marks_meet_wcag_aa_contrast_in_the_light_and_the_dark_theme"
CO_WORDS = "test_every_state_has_a_word_beside_its_colour"
CO_KEYS = "test_every_page_works_with_the_keyboard_alone"
CO_DOCS = "test_the_guide_gives_the_consoles_command_its_controls_and_no_longer_calls_it_a_preview"
CO_OWN = "        if not api.names_this_server(self.headers, self.server.hosts):\n"
CO_ORIGIN = "        if len(origins) != 1 or origins[0] not in self.server.origins:\n"
CO_TOKEN = 'not hmac.compare_digest(form.get("token", "").encode("utf-8", "replace"), ctx.token.encode("ascii"))'
CO_LENGTH = "        if len(lengths) != 1 or not (lengths[0].isascii() and lengths[0].isdigit()):\n"
CO_TEXT = "    return Safe(html.escape(clean(value, limit), quote=True))"
CO_SAY = '        api.say(f"{LOG}: {term(format % args, 300)}")'
CO_LOOPBACK = "    if _loopback(host) and proxy is None:\n"
CO_KEY = "0 if marking and is_new(f, cut) else 1, f[\"first_seen\"], f[\"finding_id\"]))"
CO_KINDS = 'KIND_ORDER = {"path": 0, "detection": 1, "posture": 2}'
CO_VERBS = '''COVERAGE_VERBS = {"never run": "never ran", "failed": "failed on the last run",
                  "not current": "hold a snapshot or a change record dated later than now",
                  "stale": "hold facts older than the refresh period"}'''
CO_CHIP = '    return el("span", word, cls="chip chip-" + (kind if kind in CHIP_KINDS else "plain"))'
CO_HEAD = 'el("link", rel="stylesheet", href="/static/app.css"))'
CO_PERIOD = "test_a_source_holds_by_the_period_the_model_keeps_and_one_dated_later_than_now_says_so"
CO_UNDECIDED = "test_a_line_under_not_evaluated_stops_a_clean_result_and_each_such_line_is_on_the_full_picture"
CO_PART = "test_a_conflict_or_a_coverage_finding_no_source_owns_is_a_part_not_read_and_a_resolved_one_is_not"
CO_START = "test_the_line_at_the_start_says_where_a_question_goes_with_hostile_text_escaped"
CO_EL = "test_an_attribute_with_no_value_is_left_out_a_list_of_children_is_joined_and_kept_lines_are_cut"
CO_FILTER = "test_a_filter_the_console_does_not_know_is_the_default_and_long_text_is_cut"
CO_UNREAD = "test_the_question_box_names_a_group_and_a_list_the_last_snapshot_could_not_read_as_ask_does"
CO_MARKS = "test_each_page_marks_what_was_not_evaluated_and_a_plan_says_that_nothing_was_run"
CO_LINE = 'f" {term(app.asking(ctx)[0], 300)} Ctrl-C stops it")'
CO_NEVER = "test_what_a_collector_does_not_read_is_not_evaluated_on_the_first_page_as_in_findings"


def COT(name):
    return f"{CO}::{name}"


MUTANTS += [
    # The address and the options.
    ("the console listens on every address", COS, "    server = Server((api.ADDRESS, ctx.port), Handler)",
     '    server = Server(("0.0.0.0", ctx.port), Handler)', [COT(CO_ADDRESS)]),
    ("the console takes any port number", COS, '    p.add_argument("--port", type=api._port, default=DEFAULT_PORT,',
     '    p.add_argument("--port", type=int, default=DEFAULT_PORT,', [COT(CO_ADDRESS)]),
    ("an option gives the console another address", COS, '    p.add_argument("--now", type=api._time,',
     '    p.add_argument("--host")\n    p.add_argument("--now", type=api._time,', [COT(CO_ADDRESS), COT(CO_OPTIONS)]),
    ("the console's port is another", COS, "DEFAULT_PORT = 8787", "DEFAULT_PORT = 8788", [COT(CO_ADDRESS), COT(CO_DOCS)]),
    ("the console takes a provider it has no rule for", COS, 'PROVIDERS = ("anthropic", "ollama")',
     'PROVIDERS = ("anthropic", "ollama", "recorded")', [COT(CO_OPTIONS), COT(CO_DOCS)]),
    # The Host check.
    ("the console's Host is not checked", COS, CO_OWN, "        if False:\n", [COT(CO_HOST), COT(CO_HEADERS)]),
    ("a GET is answered before its Host is checked", COS, "    def do_GET(self):\n        if not self._own():\n            return\n",
     "    def do_GET(self):\n", [COT(CO_HOST)]),
    ("a POST is read before its Host is checked", COS, "    def do_POST(self):\n        if not self._own():\n            return\n",
     "    def do_POST(self):\n", [COT(CO_HOST)]),
    ("another method is refused before its Host is checked", COS, "        if self._own():\n            self._plain(405, REFUSED[501]",
     "        if True:\n            self._plain(405, REFUSED[501]", [COT(CO_HOST)]),
    # The one POST.
    ("a question is taken from any origin", COS, CO_ORIGIN, "        if False:\n", [COT(CO_POST), COT(CO_HEADERS)]),
    ("of two Origin headers the first is read", COS, CO_ORIGIN,
     "        if not origins or origins[0] not in self.server.origins:\n", [COT(CO_POST)]),
    ("an origin is matched by its start", COS, CO_ORIGIN,
     "        if len(origins) != 1 or not origins[0].startswith(tuple(self.server.origins)):\n", [COT(CO_POST)]),
    ("a question needs no token", COS, "        if " + CO_TOKEN + ":\n", "        if False:\n", [COT(CO_POST), COT(CO_HEADERS)]),
    ("the console's token is compared with ==", COS, CO_TOKEN, 'form.get("token", "") != ctx.token', [COT(CO_DIGEST)]),
    ("a token that is not ASCII ends the connection", COS, CO_TOKEN,
     'not hmac.compare_digest(form.get("token", ""), ctx.token)', [COT(CO_POST)]),
    ("a form of any type is read", COS, ' or self.headers.get("Content-Type", "").split(";")[0].strip() != FORM_TYPE:', ":",
     [COT(CO_POST), COT(CO_HEADERS)]),
    ("a form of any length is read", COS, "        if not 0 < length <= MAX_FORM or ", "        if ", [COT(CO_POST)]),
    ("the longest form is a megabyte", COS, "MAX_FORM = 8192", "MAX_FORM = 1 << 20", [COT(CO_DOCS)]),
    ("a length that is not a number is read", COS, CO_LENGTH, "        if len(lengths) != 1 or not lengths[0].strip():\n",
     [COT(CO_POST)]),
    ("of two lengths the first is read", COS, CO_LENGTH,
     "        if not lengths or not (lengths[0].isascii() and lengths[0].isdigit()):\n", [COT(CO_POST)]),
    ("a form with no length is read to its end", COS, CO_LENGTH, "        if len(lengths) > 1:\n", [COT(CO_POST), COT(CO_HEADERS)]),
    ("a body that ends early is read", COS, " if len(body) == length else None", "", [COT(CO_POST)]),
    ("a form of any number of fields is read", COS, "max_num_fields=FORM_FIELDS)", "max_num_fields=None)", [COT(CO_POST)]),
    ("a form of too many fields ends the connection", COS, "        except ValueError:\n            fields = None\n",
     "        except KeyError:\n            fields = None\n", [COT(CO_POST)]),
    ("a POST to any path is the question box", COS, '        if self.path.partition("?")[0] != "/ask":\n', "        if False:\n",
     [COT(CO_POST), COT(CO_HEADERS)]),
    # Every other method and path.
    ("another method is served as a GET", COS, "= do_TRACE = do_CONNECT = _other", "= do_TRACE = do_CONNECT = do_GET",
     [COT(CO_OTHER), COT(CO_HEADERS)]),
    ("a request http.server refuses gets its own page", COS,
     "        self.close_connection = True\n        self._plain(int(code), REFUSED.get(int(code), REFUSED[400]))\n",
     "        super().send_error(code, message, explain)\n", [COT(CO_OTHER)]),
    ("the console's refusal repeats the request's text", COS, "self._plain(int(code), REFUSED.get(int(code), REFUSED[400]))",
     "self._plain(int(code), message or REFUSED.get(int(code), REFUSED[400]))", [COT(CO_OTHER)]),
    ("a request with no version gets no status line", COS,
     '        if self.request_version == "HTTP/0.9":\n            self.request_version = "HTTP/1.0"\n', "", [COT(CO_OTHER)]),
    ("a request with no version is served", COS,
     '        if self.request_version == "HTTP/0.9":\n            self._plain(505, REFUSED[505])\n            return False\n', "",
     [COT(CO_OTHER)]),
    ("an address of too many fields ends the connection", COS, "        except ValueError:\n            return self._plain(400,",
     "        except KeyError:\n            return self._plain(400,", [COT(CO_OTHER)]),
    ("an address may hold any number of fields", COS, "max_num_fields=QUERY_FIELDS)", "max_num_fields=None)", [COT(CO_OTHER)]),
    ("a page is found by the start of its path", COS, "        build = app.ROUTES.get(path, _missing)",
     '        build = app.ROUTES.get(path.rstrip("/") or "/", _missing)', [COT(CO_OTHER)]),
    ("the stylesheet is served at every path under /static/", COS, '        if path == "/static/app.css":',
     '        if path.startswith("/static/"):', [COT(CO_OTHER)]),
    # The headers of every answer.
    ("an answer has no content policy", COS, '("Content-Security-Policy", CSP), ', "", [COT(CO_HEADERS)]),
    ("the content policy lets the console's own scripts run", COS, "CSP = \"default-src 'none'; ", "CSP = \"default-src 'self'; ",
     [COT(CO_HEADERS)]),
    ("the content policy lets another page frame the console", COS, "; frame-ancestors 'none'\"", '"', [COT(CO_HEADERS)]),
    ("the content policy lets a form go to another host", COS, " form-action 'self';", "", [COT(CO_HEADERS)]),
    ("an answer may be read as another type", COS, '("X-Content-Type-Options", "nosniff"), ', "", [COT(CO_HEADERS)]),
    ("an answer may be framed by an old browser", COS, '("X-Frame-Options", "DENY"),', "", [COT(CO_HEADERS)]),
    ("the referrer policy makes the form's origin null", COS, '("Referrer-Policy", "same-origin"), ',
     '("Referrer-Policy", "no-referrer"), ', [COT(CO_HEADERS)]),
    ("an answer may be kept by a cache", COS, '("Cache-Control", "no-store"),', "", [COT(CO_HEADERS)]),
    ("another origin may load an answer", COS, ',\n           ("Cross-Origin-Resource-Policy", "same-origin"))', ")",
     [COT(CO_HEADERS)]),
    ("the console's Server header names Python", COS, '    def version_string(self):\n        return "codeguardian-console"\n', "",
     [COT(CO_HEADERS)]),
    ("a HEAD is sent the page", COS, '        if self.command != "HEAD":\n            self.wfile.write(data)\n',
     "        self.wfile.write(data)\n", [COT(CO_HEADERS)]),
    # The model: read-only, one state, and an answer when it cannot be read.
    ("the console opens the model to write", COS, "            store = open_model(ctx.db)\n",
     '            store = __import__("codeguardian.v2.store", fromlist=["Store"]).Store(ctx.db, create=False)\n',
     [COT(CO_READ_ONLY)]),
    ("a model the console cannot read is refused in other words", COS,
     "            store = open_model(ctx.db)\n        except StoreError as exc:",
     "            store = open_model(ctx.db)\n        except ImportError as exc:", [COT(CO_503)]),
    ("an open that fails another way ends the connection", COS,
     "        except Exception as exc:  # a file gone between two calls, an error of SQLite: still an answer\n",
     "        except ImportError as exc:\n", [COT(CO_503)]),
    ("the 503 holds the error's words", COS, 'f" ({term(type(exc).__name__)}).")', 'f" ({term(exc)}).")', [COT(CO_503)]),
    ("the console does not check the version inside the read", COS, "            check(store)\n", "",
     [COT(CO_503), COT(CO_ONE_STATE)]),
    ("a model changed under the read is a page that cannot be built", COS,
     "        except StoreError as exc:\n            answer = 503,", "        except ImportError as exc:\n            answer = 503,",
     [COT(CO_503)]),
    ("a page is read from more than one state of the model", COS, '            store.db.execute("BEGIN")\n', "",
     [COT(CO_ONE_STATE)]),
    # A page that cannot be built.
    ("a page that cannot be built ends the connection", COS, "        except Exception as exc:  # no page, never a part of one\n",
     "        except ImportError as exc:\n", [COT(CO_500), COT(CO_HEADERS)]),
    ("the 500 holds the error's words", COS, 'f"The console could not build this page ({term(type(exc).__name__)}). The',
     'f"The console could not build this page ({term(exc)}). The', [COT(CO_500)]),
    ("a page that cannot be built prints a traceback", COS, "            self._failed(exc)\n", "            traceback.print_exc()\n",
     [COT(CO_500)]),
    ("the line on a page that cannot be built is not escaped", COS, 'f" {term(exc, 300)}")', 'f" {exc}")', [COT(CO_500)]),
    ("the line on a page that cannot be built holds the query", COS, '        path = (self.path or "").partition("?")[0]\n',
     '        path = self.path or ""\n', [COT(CO_500)]),
    # The log.
    ("the console's log holds the query", COS, '        path = (getattr(self, "path", "") or "").partition("?")[0]\n',
     '        path = getattr(self, "path", "") or ""\n', [COT(CO_LOG)]),
    ("the console's log is not escaped", COS, CO_SAY, '        api.say(f"{LOG}: {format % args}")', [COT(CO_LOG)]),
    ("a log the console cannot write ends the connection", COS, CO_SAY,
     '        __import__("sys").stderr.write(f"{LOG}: {term(format % args, 300)}\\n")', [COT(CO_LOG)]),
    ("a client that sends the console nothing is held for ever", COS, "        self.timeout = self.server.idle\n",
     "        self.timeout = None\n", [COT(CO_IDLE)]),
    # The command.
    ("the console's time is the system clock", COS, "FixedClock(a.now) if a.now else SystemClock(), a.port",
     "SystemClock(), a.port", [COT(CO_COMMAND)]),
    ("a TERM signal ends the console with a failure", COS, "    before = signal.signal(signal.SIGTERM, api._stop)\n",
     "    before = signal.getsignal(signal.SIGTERM)\n", [COT(CO_COMMAND)]),
    ("the verb console is not run", CLI, '    if a.cmd == "console":\n        from .ui.server import run as console\n\n'
     "        return console(a)\n", "", [COT(CO_COMMAND), COT(CO_OPTIONS)]),
    ("the console's --db path is not checked at start", COS, "        open_model(a.db).close()\n", "        pass\n",
     [COT(CO_OPTIONS)]),
    ("the path in the console's refusal is not escaped", COS, '        api.say(f"{LOG}: error: --db {exc}: {term(a.db)}")',
     '        api.say(f"{LOG}: error: --db {exc}: {a.db}")', [COT(CO_OPTIONS)]),
    ("a provider and recorded answers are taken together", COS, "    if a.provider and a.answers:\n", "    if False:\n",
     [COT(CO_OPTIONS)]),
    ("an --answers directory with no answer is served", COS, "    if a.answers and not ctx.recorded:\n", "    if False:\n",
     [COT(CO_OPTIONS)]),
    ("a port the console cannot take ends in a traceback", COS, "        server = make(ctx)\n    except OSError as exc:",
     "        server = make(ctx)\n    except ImportError as exc:", [COT(CO_OPTIONS)]),
    ("the module beside the verb exits 0 whatever happened", COM, "    return run(p.parse_args(argv))",
     "    run(p.parse_args(argv))\n    return 0", [COT(CO_OPTIONS)]),
    # The question box.
    ("a console with no model asks one", COS, '        if not self.provider:\n            raise app.NoModel("This console was started'
     ' without a model, so the question was sent nowhere.")\n', "", [COT(CO_NO_PROVIDER)]),
    ("the form is shown with no model behind it", COA, "    if ctx.provider is None and not ctx.recorded:\n        out = [el(",
     "    if False:\n        out = [el(", [COT(CO_NO_PROVIDER)]),
    ("the page does not say that nothing is sent", COA,
     '        return "No model is set for this console, so the question box sends nothing anywhere.", False',
     '        return "No model is set for this console.", False', [COT(CO_NO_PROVIDER), COT(CO_COMMAND)]),
    ("a question to the Claude API is not said to leave", COA,
     '        return "Each question leaves this machine: it goes to the Claude API, with the query language.", True',
     '        return "Each question leaves this machine: it goes to the Claude API, with the query language.", False',
     [COT(CO_PROVIDER)]),
    ("Ollama behind a proxy reads as this machine", COA, CO_LOOPBACK, "    if _loopback(host):\n", [COT(CO_PROVIDER)]),
    ("Ollama on another host reads as this machine", COA, CO_LOOPBACK, "    if proxy is None:\n", [COT(CO_PROVIDER)]),
    ("the page shows the user name and password in OLLAMA_HOST", COA, '    to = f"Ollama at {_where(host)}"',
     '    to = f"Ollama at {host}"', [COT(CO_PROVIDER)]),
    ("the page leaves out the proxy on the way to Ollama", COA, ' + (f", through the proxy {_where(proxy)}" if proxy else "")', "",
     [COT(CO_PROVIDER)]),
    ("the mark that a question leaves this machine is not shown", COA, 'chip("leaves this machine", "part") if leaves else None',
     "None", [COT(CO_PROVIDER)]),
    ("a missing anthropic package is named as any error", COS,
     '            if exc.name != "anthropic":\n                raise\n            raise NotInstalled(NO_ANTHROPIC) from None\n',
     "            raise\n", [COT(CO_PROVIDER)]),
    ("any missing module reads as the anthropic package", COS, '            if exc.name != "anthropic":\n                raise\n', "",
     [COT(CO_PROVIDER)]),
    ("the question box calls an answer from facts that may not hold an answer", COA,
     '        verdict = "not evaluated" if held or result["not_evaluated"] else (',
     '        verdict = "not evaluated" if result["not_evaluated"] else (', [COT(CO_VERDICT)]),
    ("the question box calls an answer with a row not evaluated an answer", COA,
     '        verdict = "not evaluated" if held or result["not_evaluated"] else (',
     '        verdict = "not evaluated" if held else (', [COT(CO_VERDICT)]),
    ("the question box leaves out the notes on its sources", COA,
     '    held = [line for name in sources(result["query"]) for line in render.not_current(store, name, now)]\n', "    held = []\n",
     [COT(CO_VERDICT)]),
    ("the question box calls a query that cannot match an answer", COA,
     '("not an answer" if result["cannot_match"] else "answer")', '"answer"', [COT(CO_VERDICT)]),
    ("the question box always shows exit code 0", COA, 'el("span", "0" if verdict == "answer" else "2", cls="mono", id="exit-code")',
     'el("span", "0", cls="mono", id="exit-code")', [COT(CO_VERDICT)]),
    ("rows that are no answer are not said to be incomplete", COA, 'section("Rows" if whole else "Rows (incomplete)",',
     'section("Rows",', [COT(CO_VERDICT)]),
    ("an empty answer that is no answer reads as none", COA, '"This does not mean none: read the verdict above.", cls="empty unanswered")',
     '"Read the verdict above.", cls="empty unanswered")', [COT(CO_VERDICT)]),
    # Text from the environment: the escape.
    ("text in a page is not escaped", COH, CO_TEXT, "    return Safe(clean(value, limit))",
     [COT(CO_ESCAPE), COT(CO_LISTS), COT(CO_ONE), COT(CO_ASK), COT(CO_CRAWL)]),
    ("a quote in an attribute is not escaped", COH, CO_TEXT, "    return Safe(html.escape(clean(value, limit), quote=False))",
     [COT(CO_ESCAPE), COT(CO_LISTS), COT(CO_ONE), COT(CO_ASK)]),
    ("a text is cut after its escape", COH, CO_TEXT, "    return Safe(html.escape(clean(value), quote=True)[:limit])",
     [COT(CO_ESCAPE)]),
    ("a control character stays in a page's text", COH, '        elif unicodedata.category(c)[0] != "C":\n            out.append(c)',
     "        else:\n            out.append(c)", [COT(CO_ESCAPE), COT(CO_LISTS), COT(CO_ONE), COT(CO_ASK)]),
    ("a line break in a text is dropped with no space", COH, '        if c.isspace():\n            out.append(" ")\n        elif',
     "        if", [COT(CO_ESCAPE)]),
    ("a long text is not cut", COH, '    return s if len(s) <= limit else s[: limit - 1] + "…"', "    return s", [COT(CO_ESCAPE)]),
    ("text that keeps its lines is not escaped", COH, '    return Safe(html.escape("\\n".join(lines), quote=True))',
     '    return Safe("\\n".join(lines))', [COT(CO_ESCAPE), COT(CO_ASK)]),
    ("a separator between parts is not escaped", COH, "    return Safe(text(sep).join(", "    return Safe(sep.join(", [COT(CO_ESCAPE)]),
    ("a link's query is not encoded", COH, '    return path + ("?" + urlencode(query) if query else "")',
     '    return path + ("?" + "&".join(f"{k}={v}" for k, v in query.items()) if query else "")', [COT(CO_ESCAPE), COT(CO_CRAWL)]),
    # Text from the environment: one place on each page, written as markup.
    ("a name on the first page is markup", COA, 'words = [el("span", type_word(e), cls="muted"), " ", el("b", short_name(store, e))]',
     'words = [el("span", type_word(e), cls="muted"), " ", el("b", Safe(short_name(store, e)))]', [COT(CO_LISTS)]),
    ("an entity's name in a list is markup", COA, 'if breaks else el("span", name, cls="mono")]',
     'if breaks else el("span", Safe(name), cls="mono")]', [COT(CO_LISTS), COT(CO_ONE)]),
    ("what a collector never reads is markup in the full picture", COA, 'el("li", clean(u, 400)) for u in s["never"]',
     'el("li", Safe(u)) for u in s["never"]', [COT(CO_LISTS)]),
    ("a time that is not in the model's form goes in an attribute", COA,
     '    if not TIME.fullmatch(s):  # not a time in the form the model writes: text, in no attribute\n'
     '        return el("span", clean(s, 40), cls="mono")\n', "", [COT(CO_ONE)]),
    ("a note on a finding's page is markup", COA, 'el("li", clean(n, render.NOTE_LIMIT)) for n in f["notes"]',
     'el("li", Safe(n)) for n in f["notes"]', [COT(CO_ONE)]),
    ("a label on an entity's page is markup", COA, 'el("span", clean(v, 600), cls="env")]', 'el("span", Safe(v), cls="env")]',
     [COT(CO_ONE), COT(CO_CRAWL)]),
    ("a user agent on an incident's page is markup", COA, 'el("span", clean(ua, 200), cls="env")', 'el("span", Safe(ua), cls="env")',
     [COT(CO_ONE)]),
    ("the model's note in the question box is markup", COA, 'clean(result.get("note", ""), 500),', 'Safe(result.get("note", "")),',
     [COT(CO_ASK)]),
    ("the question is markup in its box", COA, 'el("textarea", question, name="question"', 'el("textarea", Safe(question), name="question"',
     [COT(CO_ASK)]),
    ("the name of the model file is markup", COA, 'el("span", clean(ctx.db_name, 80), cls="mono", title=str(ctx.db))',
     'el("span", Safe(ctx.db_name), cls="mono", title=str(ctx.db))', [COT(CO_ASK)]),
    ("the name of a recorded answer is markup", COA, 'el("option", words, value=v,', 'el("option", Safe(words), value=v,',
     [COT(CO_ASK)]),
    # No script, and nothing from another host.
    ("a page loads a script", COA, CO_HEAD, CO_HEAD[:-1] + ', el("script", src="/static/app.js"))', [COT(CO_NO_SCRIPT)]),
    ("a page loads its stylesheet from another host", COA, CO_HEAD, 'el("link", rel="stylesheet", href="https://192.0.2.1/app.css"))',
     [COT(CO_NO_SCRIPT)]),
    ("the stylesheet fetches from another host", COY, "CSS = r'''/* CodeGuardian console.",
     "CSS = r'''@import url(\"https://192.0.2.1/x.css\");\n/* CodeGuardian console.", [COT(CO_NO_SCRIPT)]),
    # Every page says what was not read.
    ("the first page does not say what was not read", COA, "checked(cov, feeds(store)), tally, show_coverage=True, cov=cov)",
     "checked(cov, feeds(store)), tally, show_coverage=False, cov=cov)", [COT(CO_EVERY)]),
    ("the full picture does not say what was not read", COA, "None if lines else undecided, show_coverage=True, cov=cov)",
     "None if lines else undecided, show_coverage=False, cov=cov)", [COT(CO_EVERY)]),
    ("the findings list does not say what was not read", COA,
     'empty="No finding matches this filter.", why=why),\n                show_coverage=True, cov=cov)',
     'empty="No finding matches this filter.", why=why),\n                show_coverage=False, cov=cov)', [COT(CO_EVERY)]),
    ("a finding's page does not say what was not read", COA, "show_coverage=True, scope=scope)", "show_coverage=False, scope=scope)",
     [COT(CO_EVERY)]),
    ("an entity's page does not say what was not read", COA, 'crumbs=(("Overview", "/"),), show_coverage=True, cov=cov, scope=scope)',
     'crumbs=(("Overview", "/"),), show_coverage=False, cov=cov, scope=scope)', [COT(CO_EVERY)]),
    ("the incidents list does not say what was not read", COA,
     "why=not_none(cov) if feeds(store) else NO_RECORD),\n                show_coverage=True, cov=cov)",
     "why=not_none(cov) if feeds(store) else NO_RECORD),\n                show_coverage=False, cov=cov)", [COT(CO_EVERY)]),
    ("an incident's page does not say what was not read", COA, 'crumbs=(("Incidents", "/incidents"),), show_coverage=True,',
     'crumbs=(("Incidents", "/incidents"),), show_coverage=False,', [COT(CO_EVERY)]),
    ("the question box does not say what was not read", COA, 'return page(ctx, store, "Ask", "/ask", *out, show_coverage=True)',
     'return page(ctx, store, "Ask", "/ask", *out, show_coverage=False)', [COT(CO_EVERY)]),
    ("a source that never ran reads as ok on a page", COA, "        if current:\n", "        if current or s is None:\n",
     [COT(CO_EVERY), COT(CO_EMPTY)]),
    ("a failed source is not named on a page", COA, CO_VERBS, CO_VERBS.replace(' "failed": "failed on the last run",', ""),
     [COT(CO_EVERY), COT(CO_EMPTY)]),
    ("a stale source is not named on a page", COA, CO_VERBS,
     CO_VERBS.replace(',\n                  "stale": "hold facts older than the refresh period"', ""), [COT(CO_EVERY)]),
    ("a source that never ran is not named on a page", COA, CO_VERBS, CO_VERBS.replace('"never run": "never ran", ', ""),
     [COT(CO_EVERY), COT(CO_EMPTY)]),
    ("the lamp is not dashed when a source did not answer", COA,
     '    level = "gaps" if any(r["state"] != "ok" for r in rows) else ("whole" if whole else "part")',
     '    level = "whole" if whole else "part"', [COT(CO_EVERY)]),
    ("a source read in part reads as read in full", COA, '    return row["state"] == "ok" and bool(row["gaps"] or row["conflicts"])',
     "    return False", [COT(CO_EVERY), COT(CO_COVERAGE), COT(CO_EMPTY)]),
    # An empty list.
    ("an empty findings list on a model not read whole reads as none", COA, 'empty="No finding matches this filter.", why=why),',
     'empty="No finding matches this filter.", why=None),', [COT(CO_EMPTY)]),
    ("no open path on a model not read whole reads as none", COA, 'empty="No path rule has an open finding.", why=not_none(cov)),',
     'empty="No path rule has an open finding.", why=None),', [COT(CO_EMPTY)]),
    ("an entity no finding names on a model not read whole reads as clean", COA,
     'empty="No finding names this entity.", why=not_none(cov))),', 'empty="No finding names this entity.", why=None)),',
     [COT(CO_EMPTY)]),
    ("no incident on a model not read whole reads as none", COA, "why=not_none(cov) if feeds(store) else NO_RECORD),",
     "why=None),", [COT(CO_EMPTY)]),
    ("no incident in a model with no record reads as none", COA, "why=not_none(cov) if feeds(store) else NO_RECORD),",
     "why=not_none(cov)),", [COT(CO_EMPTY)]),
    ("no detection in a model with no record reads as none", COA,
     '    why = not_none(cov) or (NO_RECORD if kind == "detection" and not feeds(store) else None)\n',
     "    why = not_none(cov)\n", [COT(CO_EMPTY)]),
    ("an empty list with no answer looks like an empty list", COA,
     'return el("p", empty or "None.", " ", why, cls="empty unanswered") if why', 'return el("p", empty or "None.", " ", why, cls="empty") if why',
     [COT(CO_EMPTY)]),
    ("nothing open reads as a clean result though a source was not read", COA, "    elif clean_read:\n", "    elif True:\n",
     [COT(CO_EMPTY)]),
    ("the first page does not say that no record was read", COA, "    no_record = None if records else el(",
     "    no_record = None if True else el(", [COT(CO_EMPTY)]),
    ("the full picture does not say that no record was read", COA, "    no_record = None if feed_rows else el(",
     "    no_record = None if True else el(", [COT(CO_EMPTY)]),
    ("a source read in part is not named beside an empty list", COA, "    if part:\n        bits.append(", "    if False:\n        bits.append(",
     [COT(CO_EMPTY)]),
    # The rules that say a part was not read.
    ("a policy document not read leaves its source read in full", COA, 'COVERAGE_RULES = frozenset({"POST-IAM-002", ',
     "COVERAGE_RULES = frozenset({", [COT(CO_COVERAGE)]),
    ("tags not read leave their source read in full", COA, '"POST-S3-001", "POST-GH-005", "POST-ENTRA-005"})',
     '"POST-GH-005", "POST-ENTRA-005"})', [COT(CO_COVERAGE)]),
    ("a rule of what was read counts as a part not read", COA, 'NOT_COVERAGE_RULES = frozenset({"POST-DEPLOY-001", ',
     "NOT_COVERAGE_RULES = frozenset({", [COT(CO_COVERAGE)]),
    # The first page's order and the guide.
    ("severity does not order the first page", COA, "key=lambda f: (sev_rank(f), KIND_ORDER.get(", "key=lambda f: (0, KIND_ORDER.get(",
     [COT(CO_ORDER)]),
    ("a weak setting comes before a path", COA, CO_KINDS, 'KIND_ORDER = {"path": 2, "detection": 1, "posture": 0}', [COT(CO_ORDER)]),
    ("activity that was seen comes after a weak setting", COA, CO_KINDS, 'KIND_ORDER = {"path": 0, "detection": 2, "posture": 1}',
     [COT(CO_ORDER)]),
    ("what is new does not come first", COA, CO_KEY, '1, f["first_seen"], f["finding_id"]))', [COT(CO_ORDER)]),
    ("a finding is put first as new when nothing can be marked", COA, CO_KEY,
     '0 if is_new(f, cut) else 1, f["first_seen"], f["finding_id"]))', [COT(CO_ORDER)]),
    ("age does not order the first page", COA, CO_KEY, '0 if marking and is_new(f, cut) else 1, f["finding_id"]))', [COT(CO_ORDER)]),
    ("the findings of one rule stand apart", COA, '        groups.setdefault(f["rule_id"], []).append(f)',
     '        groups.setdefault(f["finding_id"], []).append(f)', [COT(CO_ORDER), COT(CO_FIRST)]),
    ("the first page shows fifty rules", COA, "FIRST = 5\n", "FIRST = 50\n", [COT(CO_FIRST)]),
    ("the first page leaves out why and the next step", COA, 'known["fix"], cls="do")] if known else [',
     'known["fix"], cls="do")] if False else [', [COT(CO_FIRST)]),
    ("only the first place of a rule is linked", COA, '    where = [el("li", place(store, x)) for x in fs[:3]]',
     '    where = [el("li", place(store, x)) for x in fs[:1]]', [COT(CO_FIRST)]),
    ("the other places of a rule are not counted", COA, "    if more > 0:\n", "    if False:\n", [COT(CO_FIRST)]),
    ("the rules the first page does not show are not counted", COA, "    if rest > 0:\n", "    if False:\n", [COT(CO_FIRST)]),
    ("a rule has no plain words", COG, '    "DET-RT-003": (', '    "DET-RT-300": (', [COT(CO_GUIDE)]),
    ("the guide names a rule that is gone", COG, "GUIDE = {\n", 'GUIDE = {\n    "POST-OLD-001": ("A rule that is gone", "why", "fix"),\n',
     [COT(CO_GUIDE)]),
    ("the guide gives words for a rule it does not know", COG, '    return dict(zip(("headline", "why", "fix"), entry)) if entry else None',
     '    return dict(zip(("headline", "why", "fix"), entry or ("-", "-", "-")))', [COT(CO_GUIDE)]),
    ("a next step tells the reader to take a check away", COG,
     '"Add a ruleset or branch protection that requires at least one status check on the default branch."',
     '"Remove the check on the default branch."', [COT(CO_GUIDE)]),
    # Reading: the colours, the words and the keyboard.
    ("muted text is too pale in the light theme", COY, "  --ink-2: oklch(0.42 0.02 250);", "  --ink-2: oklch(0.66 0.02 250);",
     [COT(CO_CONTRAST)]),
    ("the critical mark's text is too pale in the dark theme", COY, "--crit-ink: oklch(0.13 0 0);", "--crit-ink: oklch(0.45 0 0);",
     [COT(CO_CONTRAST)]),
    ("the frame of a plain mark is too pale", COY, "  --line-strong: oklch(0.62 0.012 245);", "  --line-strong: oklch(0.80 0.012 245);",
     [COT(CO_CONTRAST)]),
    ("the dark theme's button keeps the light theme's text", COY, "{ button { color: var(--bg); } }",
     "{ button { color: var(--brand-ink); } }", [COT(CO_CONTRAST)]),
    ("a text is set in a colour that is not measured", COY, "\n.muted { color: var(--ink-2); }", "\n.muted { color: var(--line-strong); }",
     [COT(CO_CONTRAST)]),
    ("a colour is written outside the variables", COY, ".lamp-part { background: transparent; border: 2px solid var(--ne-ink); }",
     ".lamp-part { background: transparent; border: 2px solid oklch(0.9 0.02 295); }", [COT(CO_CONTRAST)]),
    ("a mark has a colour and no word", COA, CO_CHIP, CO_CHIP.replace('el("span", word,', 'el("span", "",'), [COT(CO_WORDS)]),
    ("a state the console does not know takes a class of its own", COA, CO_CHIP,
     '    return el("span", word, cls="chip chip-" + kind)', [COT(CO_WORDS)]),
    ("the lamp says nothing to a screen reader", COA, '    return el("span", vh(words + " "), cls="lamp " + cls, title=words)',
     '    return el("span", cls="lamp " + cls, title=words)', [COT(CO_WORDS)]),
    ("a mark for no answer has a solid frame", COY, ".chip-src-failed, .chip-verdict-none { border-style: dashed; }",
     ".chip-src-failed, .chip-verdict-none { border-style: solid; }", [COT(CO_WORDS)]),
    ("a table's region cannot take the focus", COA, 'cls="scroll", tabindex="0", role="region", aria_label=label)',
     'cls="scroll", role="region", aria_label=label)', [COT(CO_KEYS)]),
    ("the link that skips to the page is gone", COA, 'el("a", "Skip to the page", href="#main", cls="skip"),', "", [COT(CO_KEYS)]),
    ("the page the skip link goes to has no name", COA, '*body, id="main")', "*body)", [COT(CO_KEYS)]),
    ("a filter's control has no label", COA, '    return el("label", el("span", label),\n              el("select",',
     '    return el("div", el("span", label),\n              el("select",', [COT(CO_KEYS)]),
    ("the focus ring is taken away", COY, ":focus-visible { outline: 3px solid var(--link); outline-offset: 2px; border-radius: 3px; }",
     ":focus-visible { outline: none; }", [COT(CO_KEYS)]),
    # Source health as `findings` reads it: the period the model keeps, and a snapshot dated later than now.
    ("the console reads a source by the default period, not the one the model keeps", COA,
     "        current = render.source_status(name, s, now, seconds, change)[1]\n",
     "        current = render.source_status(name, s, now, None, change)[1]\n",
     [COT(CO_PERIOD)]),
    ("the console names the default period, not the one the model keeps", COA, "        period = render.period_text(seconds)\n",
     "        period = render.period_text(render.REFRESH_SECONDS[name])\n", [COT(CO_PERIOD)]),
    ("a source dated later than now reads as stale", COA, '        elif later_than_now(s["last_success"], now):\n',
     "        elif False:\n", [COT(CO_PERIOD)]),
    ("a source dated later than now is not named on a page", COA, CO_VERBS,
     CO_VERBS.replace('\n                  "not current": "hold a snapshot or a change record dated later than now",', ""),
     [COT(CO_PERIOD)]),
    ("the lamp's words leave out a source dated later than now", COA,
     '"A source never ran, failed, is stale or is dated later than now.")}', '"A source never ran, failed or is stale.")}',
     [COT(CO_PERIOD)]),
    ("the mark of a source dated later than now has no rule in the stylesheet", COY,
     ".chip-src-stale, .chip-src-not-current, .chip-gate-not-evaluated {", ".chip-src-stale, .chip-gate-not-evaluated {",
     [COT(CO_WORDS)]),
    # The lines under "Not evaluated".
    ("a line under Not evaluated does not stop a clean result", COA,
     '    clean_read = cov["whole"] and not cov["undecided"] and not unread\n', '    clean_read = cov["whole"] and not unread\n',
     [COT(CO_UNDECIDED)]),
    ("the lines under Not evaluated are left off the full picture", COA, '    lines = cov["undecided"]\n', "    lines = []\n",
     [COT(CO_UNDECIDED)]),
    ("a refused snapshot is no line under Not evaluated", COA, 'for s in store.snapshots(statuses=("older", "conflict"))]',
     "for s in []]", [COT(CO_UNDECIDED)]),
    ("the records the model could not decide are no line under Not evaluated", COA,
     '    return not_evaluated_lines(store) + [f"snapshot refused: {render.refused_line(s)}"',
     '    return [f"snapshot refused: {render.refused_line(s)}"', [COT(CO_UNDECIDED)]),
    ("the top of a page leaves out the lines under Not evaluated", COA,
     '    if cov["whole"] and not cov["undecided"] and placed:\n        return None\n',
     '    if cov["whole"] and placed:\n        return None\n', [COT(CO_UNDECIDED)]),
    # What a collector does not read: `findings` ends the source's line with "not evaluated:" and the list.
    ("a source whose collector leaves a list unread is said to be read in full", COA, '        elif s["never"]:\n',
     "        elif False:\n", [COT(CO_NEVER)]),
    ("a list a collector does not read does not stop a clean result", COA,
     '    clean_read = cov["whole"] and not cov["undecided"] and not unread\n', '    clean_read = cov["whole"] and not cov["undecided"]\n',
     [COT(CO_NEVER)]),
    ("what a collector does not read is left off every page", COA,
     '        never = json.loads(store.setting(f"unread:{name}") or "[]") if s is not None else []\n', "        never = []\n",
     [COT(CO_NEVER)]),
    ("the full picture does not mark what a collector does not read as not evaluated", COA,
     'detail.append(el("details", el("summary", chip("not evaluated", "noteval"), " ",', 'detail.append(el("details", el("summary",',
     [COT(CO_NEVER)]),
    ("the first page points to a line above it that is not there", COA,
     '"read, as the line above and the list under What was checked say." if coverage_line(cov) else',
     '"read, as the line above and the list under What was checked say." if True else', [COT(CO_NEVER)]),
    # What makes a source, or the model, covered in part.
    ("a conflict alone leaves its source read in full", COA,
     '    return row["state"] == "ok" and bool(row["gaps"] or row["conflicts"])',
     '    return row["state"] == "ok" and bool(row["gaps"])', [COT(CO_PART)]),
    ("a conflict older than the last good snapshot counts against its source", COA,
     '                     if r["source"] == name and r["at"] >= ((s or {}).get("last_success") or "")]',
     '                     if r["source"] == name]', [COT(CO_PART)]),
    ("a coverage finding no source owns is put under AWS", COA,
     'gaps.setdefault(SOURCE_OF_DOMAIN.get(parts(f["primary_entity"])[0]), []).append(f)',
     'gaps.setdefault(SOURCE_OF_DOMAIN.get(parts(f["primary_entity"])[0], "aws.state"), []).append(f)', [COT(CO_PART)]),
    ("a coverage finding no source owns leaves the model read whole", COA,
     '    whole = all(r["state"] == "ok" and not in_part(r) for r in rows) and not unplaced\n',
     '    whole = all(r["state"] == "ok" and not in_part(r) for r in rows)\n', [COT(CO_PART)]),
    ("a resolved finding of a coverage rule counts as a part not read", COA,
     '    for f in store.findings(status="open"):\n        if f["rule_id"] in coverage_rules():',
     '    for f in store.findings():\n        if f["rule_id"] in coverage_rules():', [COT(CO_PART)]),
    # The line the console prints when it starts.
    ("the line at the console's start is not escaped", COS, CO_LINE, 'f" {app.asking(ctx)[0]} Ctrl-C stops it")', [COT(CO_START)]),
    ("the console starts under a provider without saying where a question goes", COS, CO_LINE,
     "f\" {'' if a.provider else term(app.asking(ctx)[0], 300)} Ctrl-C stops it\")", [COT(CO_START)]),
    # The escape's own limits.
    ("an attribute that is None is written", COH, "        if value is None or value is False:\n            continue\n",
     "        if value is False:\n            continue\n", [COT(CO_EL)]),
    ("a list among the children is written as Python writes it", COH,
     "    if isinstance(k, (list, tuple)):\n        return join(k)\n", "", [COT(CO_EL)]),
    ("text that keeps its lines has no limit", COH, '    for line in str(value)[:limit].split("\\n"):',
     '    for line in str(value).split("\\n"):', [COT(CO_EL)]),
    ("a line of kept text is not cut", COH, "clean(body, 2000))", "clean(body))", [COT(CO_EL)]),
    ("an indent of kept text is as wide as its data makes it", COH, '" " * min(len(line) - len(body), 40)',
     '" " * (len(line) - len(body))', [COT(CO_EL)]),
    ("an empty value is kept in a link's query", COH, '    query = {k: v for k, v in query.items() if v not in (None, "")}',
     "    query = {k: v for k, v in query.items() if v is not None}", [COT(CO_EL)]),
    # Filters and limits.
    ("a status the console does not know is taken as a filter", COA,
     '    status = q.get("status") if q.get("status") in STATUSES else "open"\n', '    status = q.get("status") or "open"\n',
     [COT(CO_FILTER)]),
    ("a rule no finding has is taken as a filter", COA, '    rule = q.get("rule") if q.get("rule") in rules else None\n',
     '    rule = q.get("rule")\n', [COT(CO_FILTER)]),
    ("the words of a search are not cut", COA, '    words = q.get("q", "").strip()[:200]\n', '    words = q.get("q", "").strip()\n',
     [COT(CO_FILTER)]),
    ("a question is not cut before it goes", COA, 'form.get("question", "").strip()[:1000]', 'form.get("question", "").strip()',
     [COT(CO_FILTER)]),
    ("an empty question is sent to the model", COA,
     '    if not question:\n        return ask_page(ctx, store, {}, error="Write a question first.", chosen=chosen)\n', "",
     [COT(CO_FILTER)]),
    ("a long name is not cut", COA, "    name = clean(display_name(store, eid), NAME_LIMIT)\n",
     "    name = clean(display_name(store, eid))\n", [COT(CO_FILTER)]),
    # The question box: what the last snapshot could not read.
    ("the question box leaves out the groups whose members were not read", COA, 'for u in result["unread_members"]]',
     'for u in result["unread_members"][:0]]', [COT(CO_UNREAD)]),
    ("the question box leaves out the GitHub lists that were not read", COA, 'for u in result["unread_lists"]]',
     'for u in result["unread_lists"][:0]]', [COT(CO_UNREAD)]),
    ("rows that are no answer stand in no box", COA,
     '            if not whole:\n                listing = el("div", listing, cls="incomplete")\n', "", [COT(CO_UNREAD)]),
    # The marks for what was not evaluated, and the plan.
    ("the first page does not say an incident is open", COA, 'cls="alarm") if open_incidents else None',
     'cls="alarm") if False else None', [COT(CO_MARKS)]),
    ("a coverage rule on the first page has no not-evaluated mark", COA,
     '    if f["rule_id"] in coverage_rules():\n        marks += [" ", chip("not evaluated", "noteval")]',
     '    if False:\n        marks += [" ", chip("not evaluated", "noteval")]', [COT(CO_MARKS)]),
    ("a coverage finding's page has no not-evaluated mark", COA,
     'if f["status"] == "open" and f["rule_id"] in coverage_rules() else None', "if False else None", [COT(CO_MARKS)]),
    ("an attr that is not known has no mark on the entity's page", COA,
     'unknown = (e["type"], k) in UNKNOWN_ATTRS and not_known(e["type"], k, e["attrs"])', "unknown = False", [COT(CO_MARKS)]),
    ("an edge's not-evaluated notes are left off the path", COA, '    for n in attrs.get("not_evaluated") or []:', "    for n in []:",
     [COT(CO_MARKS)]),
    ("a record whose actor was not resolved has no mark on a finding's page", COA,
     'ent(store, ev["actor"]) if ev["actor"] else chip("actor not resolved", "noteval"),\n                ev["outcome"], el("span", ev["source"]',
     'ent(store, ev["actor"]) if ev["actor"] else "",\n                ev["outcome"], el("span", ev["source"]', [COT(CO_MARKS)]),
    ("a source no collector's health covers reads as placed", COA, "        elif s not in DERIVED_SOURCES:\n            unplaced = True",
     "        elif s not in DERIVED_SOURCES:\n            unplaced = False", [COT(CO_MARKS)]),
    ("a page of facts that cannot be placed gets no filled block", COA,
     '    if cov["level"] == "gaps" or not placed:', '    if cov["level"] == "gaps":', [COT(CO_MARKS)]),
    ("a page of facts that cannot be placed says nothing while every source is current", COA,
     '    if cov["whole"] and not cov["undecided"] and placed:\n        return None\n',
     '    if cov["whole"] and not cov["undecided"]:\n        return None\n', [COT(CO_MARKS)]),
    ("a page of facts that cannot be placed does not say why", COA,
     'odd = None if placed else "A fact on this page comes from a source whose health the model does not keep. "', "odd = None",
     [COT(CO_MARKS)]),
    ("an attr that is absent and not known is left off the entity's page", COA,
     '        if etype == e["type"] and attr not in e["attrs"] and not_known(etype, attr, e["attrs"]):', "        if False:",
     [COT(CO_MARKS)]),
    ("a response action that was refused is left off the plan", COA, '            el("ul", *refused, cls="notes") if refused else None]',
     "            None]", [COT(CO_MARKS)]),
    ("a step's caution is left off the plan", COA,
     'el("p", el("span", "Read first: ", cls="verb"), r["note"], cls="caution") if r["note"] else None,', "None,", [COT(CO_MARKS)]),
    ("the plan does not say that nothing was executed", COA,
     ' Nothing has been executed. These are commands for a person to read and run."', ' Steps."', [COT(CO_MARKS)]),
    # The guide's next steps.
    ("a next step lets the export in without saying it is a read", COG,
     "\"Let the snapshot read the bucket's tags, as POST-S3-001 says, and narrow",
     "\"Let the snapshot into the bucket, as POST-S3-001 says, and narrow", [COT(CO_GUIDE)]),
]

# Slice 6m: an open path finding that the walk no longer gives stays open, with a note that names
# the entity, while each hop of its stored path that fails, fails only on a value not known or on an
# edge out of a role or user whose grants are not known; a hop that fails on what was read decides.
PO = "tests/test_v2_path_open.py"
PO_TAGS = "test_path_ai_001_stays_open_with_a_note_while_the_buckets_tags_are_not_read"
PO_GRANT = "test_path_ai_001_stays_open_with_a_note_while_the_roles_grants_are_not_known"
PO_GRANT_CASES = ("a-policy-document-not-in-the-model", "a-statement-not-evaluated")
PO_REMOVED = "test_a_grant_removed_in_an_export_read_whole_resolves_the_path"
PO_BREAK = "test_a_hop_that_fails_on_what_was_read_resolves_the_path_beside_a_grant_not_known"
PO_GONE = "test_an_entity_of_the_path_that_is_gone_resolves_it_whatever_is_not_known"
PO_REPLACED = "test_the_note_names_each_entity_whose_value_is_not_known_and_is_replaced_when_that_changes"
PO_NEVER = "test_a_finding_never_open_does_not_open_while_its_path_is_not_known"
PO_BEFORE = "test_a_model_written_before_the_slice_keeps_a_path_resolved_this_way_until_the_walk_gives_it"
PO_CANNOT = "test_a_stored_path_the_rule_cannot_walk_resolves"
PO_TABLE = "test_the_table_holds_every_path_rule_that_a_read_that_failed_can_close"
PO_EACH = "test_each_path_rule_keeps_its_open_finding_with_a_note_while_the_cause_is_a_read_that_failed"
PO_HOLDER = "test_the_role_or_user_named_is_the_one_the_gone_edge_went_out_of"
PO_ENTRA = "test_path_entra_001_stays_open_while_the_applications_roles_are_not_known_and_path_entra_004_opens"
PO_WORDS = "test_the_note_names_the_entity_escaped_and_no_name_forges_a_line_or_a_note"
PO_CLI = "test_ingest_findings_and_history_show_a_kept_path_finding_as_neither_opened_nor_resolved"
PO_DIARY = "test_the_diary_commands_keep_path_ai_001_open_while_the_buckets_tags_are_not_read"
# PO_DENY, a Deny statement that kept the path open, moved to slice 6o's file, turned round (GL_PATH).
PO_BOUND = "test_the_notes_pattern_reads_no_more_than_named_writes_so_a_long_line_from_an_export_is_read_quickly"
PO_TYPE = "test_an_edge_of_another_type_between_the_two_entities_of_a_hop_does_not_hold_it"
PO_WHERE_ROWS = ("PATH-AI-001-where", "PATH-AI-001-NP-where", "PATH-DEPLOY-001-where", "PATH-ENTRA-001-where",
                 "PATH-ENTRA-002-where", "PATH-ENTRA-003-where", "PATH-ENTRA-004-where")
PO_START_ROWS = ("PATH-ENTRA-001-start", "PATH-ENTRA-004-start")
PO_GRANT_ROWS = ("PATH-AI-001-grant", "PATH-AI-001-NP-grant", "PATH-AI-002-grant", "PATH-AI-002-NP-grant",
                 "PATH-DEPLOY-001-grant", "PATH-DEPLOY-002-grant")
PO_LOOP = ('            if old["finding_id"] in produced:\n                continue\n'
           '            unread = paths.unread(self.store, rule, old["path"])\n')
PO_KEEP = ('            kept = paths.kept(old, unread)\n            if kept["notes"] != old["notes"]:\n'
           '                self.store.put_finding(kept)\n')
PO_WHERES = '[rule.get("start_where", [])] + [h.get("where", []) for h in hops]'
PO_HOLDER_LINE = '        holder = src if hop["dir"] == "out" else dst\n'
PO_OTHER_END = '(e["dst"] if hop["dir"] == "out" else e["src"]) == dst["id"] and _edge_ok(hop, e)'
PO_OLD_NOTES = '    notes = {n for n in finding["notes"] if not KEPT_NOTE.match(n)}\n'
PO_RETURN = '    return {**finding, "notes": sorted(notes | {named(ent) + posture.kept_note(attrs) for ent, attrs in unread})}'
PO_REGEX = """KEPT_NOTE = re.compile(r'.{1,%d} \\((?:[^"\\\\]|\\\\.){0,%d}\\): ' % (NAME_SHOWN, ID_SHOWN) + posture.KEPT_NOTE.pattern)"""
PO_BOUNDS = "NAME_SHOWN, ID_SHOWN = 100 + 20, ID_LIMIT + 20 - 2\n"


def POT(name, case=None):
    return f"{PO}::{name}" + (f"[{case}]" if case else "")


MUTANTS += [
    ("an open path finding resolves while the cause of its going is a read that failed, as before slice 6m", PL,
     PO_LOOP + '            if not unread:\n',
     PO_LOOP + '            if True:\n',
     [POT(PO_TAGS), *(POT(PO_GRANT, c) for c in PO_GRANT_CASES), POT(PO_REPLACED), POT(PO_ENTRA), POT(PO_WORDS),
      POT(PO_CLI), POT(PO_HOLDER), POT(PO_DIARY), POT(PO_GONE), GLT(GL_PATH), *(POT(PO_EACH, r) for r in PO_WHERE_ROWS + PO_START_ROWS + PO_GRANT_ROWS)]),
    ("a path the walk gives again is read as one it no longer gives", PL,
     '            if old["finding_id"] in produced:\n                continue\n', "", [POT(PO_TAGS)]),
    ("a path whose stored hops fail on what was read is never resolved", PL,
     '            if not unread:\n                self._resolve(old, at, changes)\n                continue\n',
     '            if not unread:\n                continue\n', [POT(PO_REMOVED), POT(PO_BREAK, "the-agent-is-gone")]),
    ("a kept path finding is never written", PL, PO_KEEP, "", [POT(PO_TAGS), POT(PO_ENTRA)]),
    ("a kept path finding's last_seen moves", PL, PO_KEEP,
     PO_KEEP.replace("paths.kept(old, unread)", '{**paths.kept(old, unread), "last_seen": at}'),
     [POT(PO_TAGS), *(POT(PO_GRANT, c) for c in PO_GRANT_CASES), POT(PO_ENTRA), POT(PO_DIARY)]),
    ("a kept path finding counts as opened", PL, PO_KEEP, PO_KEEP + '                changes["opened"].append(kept["finding_id"])\n',
     [POT(PO_TAGS), POT(PO_CLI)]),
    ("a kept path finding counts as resolved", PL, PO_KEEP,
     PO_KEEP + '                changes["resolved"].append(kept["finding_id"])\n', [POT(PO_TAGS), POT(PO_ENTRA)]),
    ("a resolved finding that is not open is kept open while its path is not known", PL,
     '        for old in self.store.findings(status="open", rule_id=rule["id"]):\n            if old["finding_id"] in produced:',
     '        for old in self.store.findings(rule_id=rule["id"]):\n            if old["finding_id"] in produced:',
     [POT(PO_NEVER), POT(PO_BEFORE)]),
    ("a resolved path finding keeps the note that says it is kept open", PL,
     ' and not paths.KEPT_NOTE.match(n)]', "]", [POT(PO_EACH, "PATH-AI-001-where"), POT(PO_BREAK, "the-agent-is-gone")]),
    ("a stored path longer than the rule's walk is read as far as the walk goes", PATHS,
     '    if len(ents) != len(hops) + 1 or None in ents:\n', '    if None in ents:\n', [POT(PO_CANNOT)]),
    ("an entity of the stored path that is gone is not looked for", PATHS,
     '    if len(ents) != len(hops) + 1 or None in ents:\n', '    if len(ents) != len(hops) + 1:\n',
     [POT(PO_BREAK, "the-bucket-is-gone")]),
    ("the start's test is not read", PATHS, PO_WHERES, '[[]] + [h.get("where", []) for h in hops]',
     [*(POT(PO_EACH, r) for r in PO_START_ROWS)]),
    ("a test that holds is read as one that fails", PATHS,
     '        if all(R.check(c, ent["attrs"]) for c in where):\n            continue\n', "",
     [POT(PO_TAGS), POT(PO_EACH, "PATH-AI-001-grant")]),
    ("a test that fails is never read as not known", PATHS,
     '        attrs = unknown({"find": ent["type"], "where": where}, ent["attrs"])\n', "        attrs = []\n",
     [POT(PO_TAGS), POT(PO_ENTRA), *(POT(PO_EACH, r) for r in PO_WHERE_ROWS + PO_START_ROWS)]),
    ("a test that fails on what was read does not decide the path", PATHS,
     '        if not attrs:\n            return []\n        out.append((ent, attrs))\n',
     '        if not attrs:\n            continue\n        out.append((ent, attrs))\n',
     [POT(PO_BREAK, "the-bucket-is-not-sensitive")]),
    ("an entity whose test is not known is not named", PATHS, '        out.append((ent, attrs))\n', '        pass\n',
     [POT(PO_TAGS), *(POT(PO_EACH, r) for r in PO_WHERE_ROWS)]),
    ("a step a hop requires is not looked for", PATHS,
     '        if any(not R.step(store, {dst["id"]}, s) for s in hop.get("require", [])):\n            return []\n', "",
     [POT(PO_BREAK, "the-agent-is-gone")]),
    ("an edge that fails the hop's tests holds", PATHS, PO_OTHER_END, PO_OTHER_END.replace(" and _edge_ok(hop, e)", ""),
     [POT(PO_BREAK, "a-networkpolicy-denies-the-pod")]),
    ("an edge of the hop's type to another entity holds", PATHS, PO_OTHER_END, "_edge_ok(hop, e)",
     [POT(PO_BREAK, "the-pod-runs-as-another-service-account")]),
    ("an edge walked in is read from its far end", PATHS, PO_OTHER_END,
     PO_OTHER_END.replace('(e["dst"] if hop["dir"] == "out" else e["src"])', 'e["dst"]'), [POT(PO_TAGS)]),
    ("the edge's own end is read on a hop walked in", PATHS, PO_HOLDER_LINE, "        holder = src\n", [POT(PO_HOLDER)]),
    ("the hop's far end is read for the grants on a hop walked out", PATHS, PO_HOLDER_LINE, "        holder = dst\n",
     [POT(PO_HOLDER), *(POT(PO_GRANT, c) for c in PO_GRANT_CASES)]),
    ("an edge that goes from what was read keeps the path", PATHS,
     '        if not not_known(holder["type"], "admin_wildcard", holder["attrs"]):\n            return []\n', "",
     [POT(PO_REMOVED), POT(PO_BREAK, "the-service-no-longer-exposes-the-pod"), POT(PO_HOLDER)]),
    ("a role whose grants are not known is not named", PATHS, '        out.append((holder, ["admin_wildcard"]))\n',
     "        pass\n", [*(POT(PO_GRANT, c) for c in PO_GRANT_CASES), GLT(GL_PATH), *(POT(PO_EACH, r) for r in PO_GRANT_ROWS)]),
    ("a kept path finding loses the notes of its last walk", PATHS, PO_OLD_NOTES, "    notes = set()\n",
     [POT(PO_TAGS), POT(PO_REPLACED)]),
    ("a second note is added when what is not known changes on a path", PATHS, PO_OLD_NOTES,
     '    notes = set(finding["notes"])\n', [POT(PO_REPLACED)]),
    ("the note does not name the entity", PATHS, PO_RETURN, PO_RETURN.replace("named(ent) + ", ""),
     [POT(PO_TAGS), POT(PO_WORDS)]),
    ("a kept path finding's note goes after the notes of its last walk", PATHS, PO_RETURN,
     '    return {**finding, "notes": sorted(notes) + sorted({named(ent) + posture.kept_note(attrs) for ent, attrs in unread})}',
     [POT(PO_TAGS)]),
    ("the note's pattern takes a quote in the ID", PATHS, PO_REGEX, PO_REGEX.replace("""(?:[^"\\\\]|\\\\.){0,%d}""", ".{0,%d}"),
     [POT(PO_WORDS)]),
    ("the note's pattern takes a note with no name before it", PATHS, PO_REGEX,
     """KEPT_NOTE = re.compile(r'(?:.{1,%d} \\((?:[^"\\\\]|\\\\.){0,%d}\\): )?' % (NAME_SHOWN, ID_SHOWN) + posture.KEPT_NOTE.pattern)""",
     [POT(PO_WORDS)]),
    # The review of slice 6m: the pattern reads no more than named writes, so a long line of a note,
    # which can be the export's text, is read in bounded time; and a hop holds only on its own edge type.
    ("the note's pattern reads a name of any length", PATHS, PO_BOUNDS, PO_BOUNDS.replace("100 + 20", "10 ** 6"),
     [POT(PO_BOUND)]),
    ("the note's pattern reads an ID of any length", PATHS, PO_BOUNDS, PO_BOUNDS.replace("ID_LIMIT + 20 - 2", "10 ** 6"),
     [POT(PO_BOUND)]),
    ("the note's pattern reads one character of name less than named writes", PATHS, PO_BOUNDS,
     PO_BOUNDS.replace("100 + 20", "100 + 19"), [POT(PO_BOUND)]),
    ("the note's pattern reads one character of ID less than named writes", PATHS, PO_BOUNDS,
     PO_BOUNDS.replace("ID_LIMIT + 20 - 2", "ID_LIMIT + 20 - 3"), [POT(PO_BOUND)]),
    ("an edge of another type between the two entities of a hop holds it", PATHS,
     'for e in store.edges(src["id"], hop["edge"], hop["dir"])):', 'for e in store.edges(src["id"], None, hop["dir"])):',
     [POT(PO_TYPE)]),
    ("a path rule that a read that failed can close has no row in the table", V2 + "rules/paths.toml",
     'edge_allows = ["s3:GetObject"]\nwhere = [{ attr = "tags_error", op = "nonempty" }]',
     'edge_allows = ["s3:GetObject"]\nwhere = [{ attr = "tags_error", op = "nonempty" }, { attr = "sensitive", op = "ne", value = false }]',
     [POT(PO_TABLE)]),
]

# Slice 6n: a policy variable in a Resource of a policy of Version 2012-10-17 reads as "*" after the
# fifth colon, and the edge names it; "${*}", "${?}" and "${$}" read as their characters.
PV = "tests/test_v2_policy_variables.py"
V_READ = "test_each_resource_reads_as_iam_replaces_its_variables"
V_PROBE = "test_a_variable_in_a_bucket_name_opens_path_ai_001_with_a_note_that_names_it"
V_RECORD = "test_a_change_record_with_a_variable_reads_as_a_snapshot_does_and_a_later_version_drops_it"
V_ESTATE = "test_each_role_and_user_that_holds_a_variable_reads_it_and_the_written_out_form_reads_no_note"
V_VERSION = "test_a_variable_is_plain_text_in_a_policy_of_the_older_version_or_of_no_version"
V_SPECIAL = "test_the_three_special_variables_read_as_the_characters_they_stand_for"
V_FIFTH = "test_a_variable_before_the_fifth_colon_or_in_a_resource_of_fewer_fields_is_plain_text"
V_EDGE = "test_the_edge_names_only_the_variables_of_its_own_resources_and_statements"
V_BOUND = "test_many_variables_give_a_bounded_number_of_lines_and_are_read_in_bounded_time"
V_HOSTILE = "test_hostile_variable_and_policy_name_are_quoted_and_cut_so_the_words_after_them_are_shown"
V_PAST = "test_the_mark_past_the_colon_reads_the_name_part_as_its_variables_read"
V_FIX = "test_no_resource_written_in_the_fixtures_holds_a_variable_so_no_output_of_them_changes"
V_NULL = "test_a_version_given_as_null_reads_variables_as_a_version_iam_does_not_know_does"
V_ON = '        variables = doc.get("Version", NO_VERSION) not in PLAIN_VERSIONS\n'
V_PLAIN = 'PLAIN_VERSIONS = (NO_VERSION, "2008-10-17")\n'
V_SPECIALS = 'SPECIAL = {"*": STAR, "?": QUESTION, "$": "$"}\n'
V_BUCKET = '        bucket = bucket.replace("*", STAR).replace("?", QUESTION)\n'
V_LINES = "    lines = {VARIABLE.format(_quoted(v), _quoted(ref), n) for v in variables[:VARIABLE_LINES]}\n"
V_MORE = "        lines.add(VARIABLE_MORE.format(len(variables) - VARIABLE_LINES, _quoted(ref), n))\n"
V_SCOPE = "                    scope = _bucket_scope(read[res][0], bucket)\n"
V_ADD = '                if used:\n                    grants[bucket]["not_evaluated"].update(_variable_lines(used, ref, n))\n'


def PVT(name, case=None):
    return f"{PV}::{name}" + (f"[{case}]" if case else "")


MUTANTS += [
    # Which policies read their variables.
    ("a policy of the older version reads its variables", POL, V_ON, "        variables = True\n",
     [PVT(V_VERSION), PVT(V_PROBE), PVT(V_RECORD), PVT(V_PAST)]),
    ("no policy reads its variables", POL, V_ON, "        variables = False\n",
     [PVT(V_PROBE), PVT(V_RECORD), PVT(V_ESTATE), PVT(V_VERSION), PVT(V_SPECIAL), PVT(V_FIFTH), PVT(V_EDGE),
      PVT(V_BOUND), PVT(V_HOSTILE), PVT(V_PAST)]),
    ("a policy of no Version reads its variables", POL, V_PLAIN, 'PLAIN_VERSIONS = ("2008-10-17",)\n',
     [PVT(V_VERSION), PVT(V_PROBE)]),
    ("a policy of Version 2008-10-17 reads its variables", POL, V_PLAIN, "PLAIN_VERSIONS = (NO_VERSION,)\n",
     [PVT(V_VERSION), PVT(V_PROBE), PVT(V_RECORD), PVT(V_PAST)]),
    ("a Version IAM does not know reads its variables as plain text", POL, V_ON,
     '        variables = doc.get("Version") == "2012-10-17"\n', [PVT(V_VERSION)]),
    # Where a variable is replaced.
    ("a Resource of fewer fields reads its variables", POL, "    if len(pieces) < 6:\n        return resource, ()\n", "",
     [PVT(V_FIFTH), PVT(V_READ)]),
    ("the five fields before the name read their variables", POL, "    head, name = pieces[:-1], pieces[-1]\n",
     "    head, name = [], resource\n", [PVT(V_FIFTH), PVT(V_READ)]),
    ("a variable reads as plain text", POL, '            out.append("*")\n', "            out.append(name[start:end + 1])\n",
     [PVT(V_READ), PVT(V_PROBE), PVT(V_RECORD), PVT(V_ESTATE), PVT(V_VERSION), PVT(V_FIFTH), PVT(V_FIX)]),
    ("a variable is not named", POL, "            found.setdefault(name[start:end + 1])\n", "            pass\n",
     [PVT(V_READ), PVT(V_PROBE), PVT(V_EDGE), PVT(V_BOUND), PVT(V_HOSTILE), PVT(V_FIX)]),
    ('a "${" with no "}" after it reads as a variable to the end of the name', POL,
     '        end = name.find("}", start + 2) if start >= 0 else -1\n',
     '        end = (name.find("}", start + 2) if "}" in name[start:] else len(name)) if start >= 0 else -1\n',
     [PVT(V_READ)]),
    ('a default value in quotes ends at the first "}"', POL, "        if body.count(\"'\") % 2:\n", "        if False:\n",
     [PVT(V_READ)]),
    ("a quote that never closes makes the rest of the name the variable", POL,
     "            if close >= 0:\n                end, body = close, name[start + 2:close]\n",
     "            end, body = (close, name[start + 2:close]) if close >= 0 else (len(name) - 1, name[start + 2:])\n",
     [PVT(V_READ)]),
    ("the wildcards of the text after the last variable read as characters", POL, "    out.append(name[at:])\n",
     "    out.append(name[at:].replace(\"*\", STAR))\n", [PVT(V_FIX), PVT(V_READ)]),
    # The special variables.
    ("the special variables read as variables", POL, "        if body in SPECIAL:\n", "        if False:\n",
     [PVT(V_READ), PVT(V_SPECIAL)]),
    ('"${*}" reads as the wildcard', POL, V_SPECIALS, 'SPECIAL = {"*": "*", "?": QUESTION, "$": "$"}\n',
     [PVT(V_READ), PVT(V_SPECIAL), PVT(V_PAST)]),
    ('"${?}" reads as the wildcard', POL, V_SPECIALS, 'SPECIAL = {"*": STAR, "?": "?", "$": "$"}\n',
     [PVT(V_READ), PVT(V_SPECIAL)]),
    ('"${$}" reads as a variable', POL, V_SPECIALS, 'SPECIAL = {"*": STAR, "?": QUESTION}\n',
     [PVT(V_READ), PVT(V_SPECIAL)]),
    ('a "*" in a bucket\'s name is not the character "${*}" stands for', POL, V_BUCKET,
     '        bucket = bucket.replace("?", QUESTION)\n', [PVT(V_SPECIAL)]),
    ('a "?" in a bucket\'s name is not the character "${?}" stands for', POL, V_BUCKET,
     '        bucket = bucket.replace("*", STAR)\n', [PVT(V_SPECIAL)]),
    # What the resolver reads the read form for.
    ("a bucket is matched on the Resource as written", POL, V_SCOPE, "                    scope = _bucket_scope(res, bucket)\n",
     [PVT(V_PROBE), PVT(V_RECORD), PVT(V_ESTATE), PVT(V_VERSION), PVT(V_SPECIAL), PVT(V_FIFTH), PVT(V_HOSTILE)]),
    ("the colon mark reads the Resource as written", POL, M_PAST, M_PAST.replace("_past_colon(read[r][0])", "_past_colon(r)"),
     [PVT(V_PAST)]),
    ("the edge lists the Resource as it is read", POL, '                    g["resources"].add(res)\n',
     '                    g["resources"].add(read[res][0])\n', [PVT(V_PROBE), PVT(V_EDGE)]),
    # The lines on the edge.
    ("the edge takes no line for a variable", POL, V_ADD, "",
     [PVT(V_PROBE), PVT(V_RECORD), PVT(V_ESTATE), PVT(V_EDGE), PVT(V_BOUND), PVT(V_HOSTILE)]),
    ("the variables of every Resource of a statement are named on each edge", POL, V_SCOPE,
     "                    used.update(read[res][1])\n" + V_SCOPE, [PVT(V_EDGE)]),
    ("the variables of one bucket are named on the next", POL, "            for bucket in buckets:\n                used = set()\n",
     "            used = set()\n            for bucket in buckets:\n", [PVT(V_EDGE)]),
    ("every line names the first statement", POL, V_ADD, V_ADD.replace("_variable_lines(used, ref, n)", "_variable_lines(used, ref, 0)"),
     [PVT(V_EDGE)]),
    ("every variable gets a line", POL, V_LINES, V_LINES.replace("variables[:VARIABLE_LINES]", "variables"), [PVT(V_BOUND)]),
    ("the variables past the limit are not counted", POL, "    if len(variables) > VARIABLE_LINES:\n", "    if False:\n",
     [PVT(V_BOUND)]),
    ("a count line at the limit itself", POL, "    if len(variables) > VARIABLE_LINES:\n",
     "    if len(variables) >= VARIABLE_LINES:\n", [PVT(V_BOUND)]),
    ("the count of every variable, not of the rest", POL, V_MORE, V_MORE.replace("len(variables) - VARIABLE_LINES", "len(variables)"),
     [PVT(V_BOUND)]),
    ("the last variables named, not the first", POL, "    variables = sorted(variables)\n",
     "    variables = sorted(variables, reverse=True)\n", [PVT(V_BOUND)]),
    ("the variable written as it is", POL, V_LINES, V_LINES.replace("VARIABLE.format(_quoted(v),", "VARIABLE.format(v,"),
     [PVT(V_HOSTILE), PVT(V_PROBE)]),
    ("the policy written as it is", POL, V_LINES, V_LINES.replace("_quoted(ref), n) for v", "ref, n) for v"),
     [PVT(V_HOSTILE), PVT(V_PROBE)]),
]

# Review of slice 6n: a Version given as null read as no Version, so a variable read as plain text.
MUTANTS += [
    ("a Version of null reads as no Version", POL, V_PLAIN, 'PLAIN_VERSIONS = (NO_VERSION, None, "2008-10-17")\n',
     [PVT(V_NULL)]),
    ("a Version of null is not told from no Version", POL, V_ON, '        variables = doc.get("Version") not in PLAIN_VERSIONS + (None,)\n',
     [PVT(V_NULL)]),
    # Three controls of the reader that no test held.
    ("the wildcards of the text before a variable read as characters", POL, "        out.append(name[at:start])\n",
     '        out.append(name[at:start].replace("*", STAR).replace("?", QUESTION))\n', [PVT(V_READ)]),
    ("a Resource of four colons reads its variables", POL, "    if len(pieces) < 6:\n", "    if len(pieces) < 5:\n",
     [PVT(V_READ), PVT(V_FIFTH)]),
    ("a default value whose quotes close in the variable runs on to a later quote", POL,
     "        if body.count(\"'\") % 2:\n", "        if \"'\" in body:\n", [PVT(V_READ)]),
]

# Slice 10a: Google Cloud as a source. The export's seven gcloud reads, the collector, six posture
# rules, and gcp.state in every list of sources.
GC = "tests/test_v2_gcp.py"
GCC = V2 + "collectors/gcp.py"
POSTURE_TOML = V2 + "rules/posture.toml"
GC_FIX = "test_fixture_opens_each_gcp_rule_on_its_case_and_not_on_its_control"
GC_PRIV = "test_each_role_of_the_privileged_list_counts_and_only_on_the_projects_own_policy"
GC_CASE = "test_a_service_account_named_in_another_letter_case_is_the_projects_own"
GC_OUT = "test_a_principal_outside_the_project_with_a_privileged_role_opens_post_gcp_005"
GC_PUB = "test_a_role_bound_to_everyone_opens_post_gcp_002_or_003_and_names_each"
GC_KEY = "test_a_user_managed_key_opens_post_gcp_004_and_a_key_of_a_type_not_read_is_never_no_key"
GC_COND = "test_a_binding_with_a_condition_keeps_its_grant_and_is_named_as_not_evaluated"
GC_MEMBER = "test_a_member_of_a_form_not_read_is_named_with_its_role_and_opens_post_gcp_006"
GC_BUCKET = "test_a_bucket_whose_policy_could_not_be_read_opens_post_gcp_006_and_never_reads_as_clean"
GC_ACCOUNT = "test_keys_or_a_policy_of_a_service_account_that_could_not_be_read_are_not_evaluated"
GC_CODE = "test_an_error_code_of_another_form_is_quoted_and_cut_and_the_note_keeps_its_words"
GC_LABEL = "test_a_buckets_sensitivity_comes_from_its_label_and_labels_not_read_leave_it_not_known"
GC_FLAG = "test_a_disabled_flag_is_read_and_a_value_of_another_form_is_not_known"
GC_BAD = "test_malformed_snapshot_is_refused_and_the_model_stands"
GC_SAME = "test_same_snapshot_twice_changes_nothing_an_older_one_is_refused_and_what_is_gone_is_deleted"
GC_STALE = "test_gcp_facts_go_stale_after_a_day_without_a_snapshot"
GC_HOSTILE = "test_hostile_text_in_any_field_cannot_change_a_finding_or_forge_a_line"
GC_LONG = "test_long_text_is_cut_whole_and_every_note_keeps_the_words_after_it"
GC_PAIRS = "test_edges_of_the_gcp_model_join_their_declared_pairs_and_each_pair_occurs"
GC_LINE = "test_gcp_source_line_names_what_the_export_does_not_read"
GC_WORDS = "test_every_gcp_rule_has_plain_words_and_the_console_places_it"
GC_GUIDE = "test_the_guide_names_each_privileged_role_with_the_reason_the_code_gives"
GC_INGEST = "test_ingest_reads_a_gcp_export_or_one_file_and_every_reader_of_sources_names_gcp_state"
GC_ESTATE = "test_a_second_projects_snapshot_is_refused_and_the_model_stands"
GC_MANIFEST = "test_gcp_manifest_without_a_project_or_a_readable_map_is_refused_and_its_lines_are_escaped"
GC_ROUND = "test_export_then_ingest_gives_the_fixture_and_keeps_no_key_material"
GC_TOP = "test_a_failed_top_level_call_stops_the_export_and_writes_nothing"
GC_ITEM = "test_a_failed_call_about_one_service_account_or_bucket_is_not_evaluated_and_the_export_goes_on"
GC_NAMES = "test_export_runs_no_command_off_the_list_whatever_an_email_or_a_bucket_name_holds"
GC_RUN = "test_run_refuses_a_gcloud_call_that_is_not_a_listed_read"
GC_HELP = "test_export_help_names_the_project_option_and_the_statuses"
GC_MARKS = "test_every_line_the_collector_writes_has_a_mark_in_the_json_and_none_is_left_as_other"
# The cases the slice added to older parametrized tests.
GC_STRICT = f"{XC}::test_findings_strict_reads_every_collector[gcp.state]"
GC_ONE = f"{XC}::test_ingest_with_any_one_source_option_is_not_refused_as_having_none"
GC_UNKNOWN = f"{UNK}::test_every_attr_a_collector_could_not_read_is_listed_not_evaluated"
GC_KEPT = f"{SO}::test_each_posture_rule_on_an_attr_not_known_keeps_its_open_finding_with_a_note"
GC_ALLOWED = ("        return any(len(argv) == len(call) and all(part.fullmatch(arg) for part, arg in zip(call, argv))\n")
GC_PROJECT = '_GCP_PROJECT = r"[a-z][a-z0-9-]{4,28}[a-z0-9]"\n'
GC_EMAIL = '_GCP_EMAIL = r"[a-z0-9][a-z0-9-]{0,62}@[a-z0-9][a-z0-9.-]{0,200}\\.gserviceaccount\\.com"\n'
GC_BUCKET_FORM = '_GCP_BUCKET = r"[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]"\n'
GC_PART = ("        return _error(code, exc.stderr.strip()[:300])\n    except ExportError as exc:\n"
           '        return _error("BadOutput", str(exc)[:300])\n\n\ndef export_gcp(')
GC_CODE_LINE = ('        code = status.group(1) if status else f"HTTP {http.group(1)}" if http else (exc.error_code or'
                ' "Failed")\n')
GC_BINDING = ('        need(isinstance(b, dict) and isinstance(b.get("role"), str) and b["role"]\n'
              '             and isinstance(b.get("members", []), list) and all(isinstance(m, str) for m in'
              ' b.get("members", [])),\n')
GC_ENTRY = ('        need(isinstance(account, dict) and isinstance(account.get("email"), str) and account["email"]\n'
            '             and "keys" in e and "policy" in e, "gcp", "service_accounts: an entry lacks its email, its keys'
            ' or its policy")\n')
GC_KEYS_SHAPE = ('        need(_error(e["keys"]) or (isinstance(e["keys"], list) and all(isinstance(k, dict) for k in'
                 ' e["keys"])), "gcp",\n')
GC_BUCKET_ENTRY = ('        need(isinstance(bucket, dict) and isinstance(bucket.get("name"), str) and bucket["name"] and'
                   ' "policy" in e,\n')
GC_PROJECT_SHAPE = ('    need(isinstance(project, dict) and isinstance(project.get("projectId"), str)\n'
                    '         and PROJECT.fullmatch(project["projectId"]) is not None, "gcp", "the project needs a'
                    " projectId of Google's form\")\n")
GC_IS_ERROR = ('    return isinstance(part, dict) and set(part) == {"Error"} and isinstance(part["Error"], dict) \\\n'
               '        and isinstance(part["Error"].get("Code"), str)\n\n\ndef _code(part):\n    """The code of an answer'
               " that could not be read, for a note: as the export writes it, or\n")
GC_JOIN = '            if kind == "serviceAccount" and rest.lower() in accounts:\n                return accounts[rest.lower()]\n'
GC_UNREAD_NOTE = ('                    notes[rid].append(f"its policy binds the role {_role(role)} to a member of a form the'
                  ' collector"\n                                      f" does not read, {_shown(member, MEMBER_LIMIT)}: who'
                  ' holds the role through it is not"\n')
GC_KEYS_END = "    return sorted(out) if out or not unread else None\n"
GC_LABELS = ("    if not (isinstance(labels, dict) and all(isinstance(v, str) for v in labels.values())):\n")
GC_SENSITIVE = '    return labels.get(SENSITIVITY_LABEL, "").strip().lower() in SENSITIVE_VALUES, labels\n'
GC_COND_LINE = ('    named = f"titled {_shown(title, 60)}" if isinstance(title, str) else "of a form the collector does not'
                ' read"\n')
GC_CONDITIONED_IF = '                if "condition" in b or hidden:\n'
GC_HOLDER_THERE = ("            if src not in listed and not (src.startswith(PRINCIPAL_ID) and"
                   " holder(src[len(PRINCIPAL_ID):]) == src):\n")
GC_VERSION_1 = "test_a_binding_that_a_version_1_policy_writes_with_withcond_keeps_its_grant_and_is_named"
GC_NOBODY = "test_a_binding_with_no_members_binds_its_role_to_nobody"
GC_GONE = "test_a_grant_kept_on_a_policy_not_read_goes_with_a_holder_that_is_gone"
GC_KEPT_COND = "test_a_grant_kept_on_a_policy_not_read_still_names_its_condition_on_both_ends"
GC_WITHCOND = '            if not (role and hidden):\n                role, hidden = b["role"], ""\n'
GC_MEMBERS_SHAPE = ('             and isinstance(b.get("members", []), list) and all(isinstance(m, str) for m in'
                    ' b.get("members", [])),\n')
GC_ADDRESS = """_EMAIL = r"[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,253}"\n"""
GC_NOTED = 'NOTED += ("gcp_project", "gcp_service_account", "gcp_bucket")\n'
GC_CONDITIONED = 'CONDITIONED = ("gcp_project", "gcp_service_account", "gcp_bucket", "gcp_principal")\n'
GC_UNKNOWN_ATTRS = {a: f'    ("{t}", "{a}"): None,\n' for t, a in (
    ("gcp_service_account", "disabled"), ("gcp_service_account", "user_managed_keys"), ("gcp_bucket", "sensitive"),
    ("gcp_bucket", "public_roles"))}
GC_OPTIONS = 'SOURCE_OPTIONS += ("gcp_export", "gcp")\n'
GC_OUTSIDE = '{ attr = "kind", op = "in", value = ["serviceAccount", "domain"] }'
GC_SHAPES = ("the-projects-policy-an-error", "bindings-not-a-list", "a-binding-not-an-object", "a-binding-without-a-role",
             "a-binding-with-an-empty-role", "a-role-not-text", "members-null", "a-member-not-text")


def GCT(name, case=None):
    return f"{GC}::{name}" + (f"[{case}]" if case else "")


def GC_CASES(*cases):
    return [GCT(GC_BAD, c) for c in cases]


MUTANTS += [
    # The allow-list: a gcloud call is one of seven forms, whole.
    ("a gcloud call with more arguments than its form is run", EXPORT, GC_ALLOWED,
     "        return any(all(part.fullmatch(arg) for part, arg in zip(call, argv))\n", [GCT(GC_RUN)]),
    ("a gcloud argument that only starts as its form does is run", EXPORT, GC_ALLOWED,
     GC_ALLOWED.replace("part.fullmatch(arg)", "part.match(arg)"), [GCT(GC_RUN)]),
    ("a gcloud call of any output format is run", EXPORT,
     '    ("gcloud", "projects", "describe", _GCP_PROJECT, "--format=json"),\n',
     '    ("gcloud", "projects", "describe", _GCP_PROJECT, "--format=.*"),\n', [GCT(GC_RUN)]),
    ("a project ID in capitals is sent", EXPORT, GC_PROJECT, '_GCP_PROJECT = r"[a-zA-Z][a-zA-Z0-9-]{4,28}[a-zA-Z0-9]"\n',
     [GCT(GC_RUN), GCT(GC_TOP)]),
    ("a project ID of any length is sent", EXPORT, GC_PROJECT, '_GCP_PROJECT = r"[a-z][a-z0-9-]{3,280}[a-z0-9]"\n',
     [GCT(GC_TOP)]),
    ("a project ID that starts with a digit or a hyphen is sent", EXPORT, GC_PROJECT,
     '_GCP_PROJECT = r"[a-z0-9-][a-z0-9-]{4,28}[a-z0-9]"\n', [GCT(GC_RUN), GCT(GC_TOP)]),
    ("a project ID that ends in a hyphen is sent", EXPORT, GC_PROJECT, '_GCP_PROJECT = r"[a-z][a-z0-9-]{4,28}[a-z0-9-]"\n',
     [GCT(GC_RUN), GCT(GC_TOP)]),
    ("an email of any host is sent", EXPORT, GC_EMAIL,
     '_GCP_EMAIL = r"[a-z0-9][a-z0-9-]{0,62}@[a-z0-9][a-z0-9.-]{0,200}"\n', [GCT(GC_RUN), GCT(GC_NAMES)]),
    ("an email in capitals is sent", EXPORT, GC_EMAIL,
     '_GCP_EMAIL = r"[a-zA-Z0-9][a-zA-Z0-9-]{0,62}@[a-z0-9][a-z0-9.-]{0,200}\\.gserviceaccount\\.com"\n', [GCT(GC_NAMES)]),
    ("an email that starts with a hyphen is sent", EXPORT, GC_EMAIL,
     '_GCP_EMAIL = r"[a-z0-9-]{1,63}@[a-z0-9][a-z0-9.-]{0,200}\\.gserviceaccount\\.com"\n', [GCT(GC_RUN)]),
    ("a bucket name with a wildcard is sent", EXPORT, GC_BUCKET_FORM,
     '_GCP_BUCKET = r"[a-z0-9][a-z0-9._*?-]{1,220}[a-z0-9*]"\n', [GCT(GC_RUN), GCT(GC_NAMES)]),
    ("a bucket name with an object after it is sent", EXPORT, GC_BUCKET_FORM,
     '_GCP_BUCKET = r"[a-z0-9][a-z0-9._/-]{1,220}[a-z0-9.]"\n', [GCT(GC_RUN), GCT(GC_NAMES)]),
    ("a bucket name in capitals is sent", EXPORT, GC_BUCKET_FORM,
     '_GCP_BUCKET = r"[a-zA-Z0-9][a-zA-Z0-9._-]{1,220}[a-zA-Z0-9]"\n', [GCT(GC_RUN), GCT(GC_NAMES)]),
    ("a bucket name of any length is sent", EXPORT, GC_BUCKET_FORM, '_GCP_BUCKET = r"[a-z0-9][a-z0-9._-]{0,2200}[a-z0-9]"\n',
     [GCT(GC_RUN), GCT(GC_NAMES)]),
    ("a bucket name that starts or ends with a dot or a hyphen is sent", EXPORT, GC_BUCKET_FORM,
     '_GCP_BUCKET = r"[a-z0-9._-]{3,222}"\n', [GCT(GC_NAMES)]),
    # export_gcp: what stops it, and what is one item's error.
    ("a project ID of another form is sent", EXPORT,
     '    if not isinstance(project, str) or not GCP_PROJECT.fullmatch(project):\n'
     '        raise ExportError("the project is not a Google Cloud project ID (6 to 30 lowercase letters, digits and"\n'
     '                          " hyphens, starting with a letter)")\n', "", [GCT(GC_TOP)]),
    ("a describe that answers for another project is taken", EXPORT,
     '    if not isinstance(described, dict) or described.get("projectId") != project:\n'
     '        raise ExportError("project: the answer is not the project asked for")\n', "", [GCT(GC_TOP)]),
    ("an answer that is not a policy is taken as one", EXPORT,
     '    if not isinstance(data, dict) or not isinstance(data.get("bindings", []), list) \\\n'
     '            or not all(isinstance(b, dict) for b in data.get("bindings", [])):\n'
     '        raise ExportError(f"{what}: the answer is not a policy with a list of bindings")\n', "",
     [GCT(GC_TOP), GCT(GC_ITEM)]),
    ("a policy whose bindings are not objects is taken", EXPORT,
     '            or not all(isinstance(b, dict) for b in data.get("bindings", [])):\n', "            or False:\n",
     [GCT(GC_TOP)]),
    ("a service account list of another shape is taken", EXPORT,
     '    if not (isinstance(accounts, list)\n            and all(isinstance(a, dict) and isinstance(a.get("email"), str)'
     ' and a["email"] for a in accounts)):\n        raise ExportError("service account list: the answer is not a list of'
     ' service accounts with an email")\n', "", [GCT(GC_TOP)]),
    ("a service account with an empty email is taken", EXPORT,
     'isinstance(a.get("email"), str) and a["email"] for a in accounts', 'isinstance(a.get("email"), str) for a in accounts',
     [GCT(GC_TOP)]),
    ("a bucket list of another shape is taken", EXPORT,
     '    if not (isinstance(buckets, list)\n            and all(isinstance(b, dict) and isinstance(b.get("name"), str)'
     ' and b["name"] for b in buckets)):\n        raise ExportError("bucket list: the answer is not a list of buckets with'
     ' a name")\n', "", [GCT(GC_TOP)]),
    ("a bucket with an empty name is taken", EXPORT,
     'isinstance(b.get("name"), str) and b["name"] for b in buckets', 'isinstance(b.get("name"), str) for b in buckets',
     [GCT(GC_TOP)]),
    ("a failed call about one item stops the export", EXPORT,
     '        answer = _gcp_part(calls) if fits else _error("InvalidName", "the name was not passed to the CLI")\n',
     '        answer = calls() if fits else _error("InvalidName", "the name was not passed to the CLI")\n', [GCT(GC_ITEM)]),
    ("an answer of another shape about one item stops the export", EXPORT, GC_PART,
     "        return _error(code, exc.stderr.strip()[:300])\n\n\ndef export_gcp(", [GCT(GC_ITEM)]),
    ("an email that does not fit the form is passed to the CLI", EXPORT,
     "        fits = GCP_EMAIL.fullmatch(email) is not None\n", "        fits = True\n", [GCT(GC_NAMES)]),
    ("a bucket name that does not fit the form is passed to the CLI", EXPORT,
     '        allow = part(f"policy of bucket {name}", GCP_BUCKET.fullmatch(name) is not None, lambda:',
     '        allow = part(f"policy of bucket {name}", True, lambda:', [GCT(GC_NAMES)]),
    ("an item that could not be read is not in the manifest", EXPORT,
     '            not_evaluated[what] = answer["Error"]["Code"]\n        return answer\n\n    data = {"format": GCP_FORMAT,',
     '            pass\n        return answer\n\n    data = {"format": GCP_FORMAT,', [GCT(GC_ITEM), GCT(GC_NAMES)]),
    ("a timeout has the code Failed", EXPORT, GC_CODE_LINE, GC_CODE_LINE.replace('(exc.error_code or "Failed")', '"Failed"'),
     [GCT(GC_ITEM)]),
    ("an HTTP status is not read from the error", EXPORT, GC_CODE_LINE,
     GC_CODE_LINE.replace('f"HTTP {http.group(1)}" if http else ', ""), [GCT(GC_ITEM)]),
    ("a status of Google's is not read from the error", EXPORT, GC_CODE_LINE,
     GC_CODE_LINE.replace("status.group(1) if status else ", ""), [GCT(GC_ITEM)]),
    ("an error's text is kept whole", EXPORT, GC_PART, GC_PART.replace("exc.stderr.strip()[:300]", "exc.stderr.strip()"),
     [GCT(GC_ITEM)]),
    # What the export keeps.
    ("the export keeps a key's private data", EXPORT,
     'GCP_KEY_KEYS = ("name", "keyType", "validAfterTime", "validBeforeTime", "disabled")\n',
     'GCP_KEY_KEYS = ("name", "keyType", "validAfterTime", "validBeforeTime", "disabled", "privateKeyData")\n', [GCT(GC_ROUND)]),
    ("the export keeps every field of a key", EXPORT, '    return [{"disabled": False, **_keep(k, GCP_KEY_KEYS)} for k in data]\n',
     "    return data\n", [GCT(GC_ROUND)]),
    ("the export keeps a policy's other fields", EXPORT, '    return {"bindings": bindings}\n',
     '    return {**data, "bindings": bindings}\n', [GCT(GC_ROUND)]),
    ("the export keeps a binding's other fields", EXPORT, "        kept = _keep(b, GCP_BINDING_KEYS)\n",
     "        kept = dict(b)\n", [GCT(GC_ROUND)]),
    ("the export keeps a condition's description", EXPORT,
     '            kept["condition"] = _keep(kept["condition"], GCP_CONDITION_KEYS)\n', "            pass\n",
     [GCT(GC_ROUND)]),
    ("the export keeps every field of a service account", EXPORT,
     '{"service_account": _keep(a, GCP_ACCOUNT_KEYS), "keys": keys, "policy": allow}',
     '{"service_account": a, "keys": keys, "policy": allow}', [GCT(GC_ROUND)]),
    ("the export keeps every field of a bucket", EXPORT, '{"bucket": _keep(b, GCP_BUCKET_KEYS), "policy": allow}',
     '{"bucket": b, "policy": allow}', [GCT(GC_ROUND)]),
    ("the export keeps every field of the project", EXPORT, '"project": _keep(described, GCP_PROJECT_KEYS), "policy": policy,',
     '"project": described, "policy": policy,', [GCT(GC_ROUND)]),
    # The command line of the export.
    ("the gcp export's help names no status for parts not read", EXPORT_MAIN,
     "            p.epilog += NOT_ALL_READ_TEXT\n", "            pass\n", [GCT(GC_HELP)]),
    ("the gcp export runs with no project", EXPORT_MAIN,
     '            p.add_argument("--project", required=True, help="the ID of the Google Cloud project to read")\n',
     '            p.add_argument("--project", help="the ID of the Google Cloud project to read")\n', [GCT(GC_HELP)]),
    ("an item's name is printed as it is by the gcp export", EXPORT_MAIN,
     'print(f"{term(what)} not read: {term(code)}; it will show as not evaluated", file=sys.stderr)',
     'print(f"{what} not read: {term(code)}; it will show as not evaluated", file=sys.stderr)', [GCT(GC_NAMES)]),
    # The manifest.
    ("a gcp manifest with no project is read", MANIFESTS,
     '    if named(m, kind) is None and not (kind == "aws" and m.get(key) is None):\n',
     '    if kind != "gcp" and named(m, kind) is None and not (kind == "aws" and m.get(key) is None):\n',
     [GCT(GC_MANIFEST)] + [f"tests/test_v2_estate_file.py::{EF_FORM}[gcp-{w}]" for w in EF_NAMES]),
    ("a gcp manifest whose not_evaluated is a list is read", MANIFESTS,
     "        if not isinstance(unread, dict) or not all(isinstance(code, str) for code in unread.values()):\n",
     "        if isinstance(unread, dict) and not all(isinstance(code, str) for code in unread.values()):\n",
     [GCT(GC_MANIFEST)]),
    ("a gcp manifest whose not_evaluated holds objects is read", MANIFESTS,
     "        if not isinstance(unread, dict) or not all(isinstance(code, str) for code in unread.values()):\n",
     "        if not isinstance(unread, dict):\n", [GCT(GC_MANIFEST)]),
    # ingest and the lists of sources.
    ("--gcp alone is no source", CLI, GC_OPTIONS, 'SOURCE_OPTIONS += ("gcp_export",)\n', [f"{GC_ONE}[gcp]", GCT(GC_INGEST)]),
    ("--gcp-export alone is no source", CLI, GC_OPTIONS, 'SOURCE_OPTIONS += ("gcp",)\n',
     [f"{GC_ONE}[gcp_export]", GCT(GC_INGEST)]),
    ("--gcp and --gcp-export go together", CLI,
     '    if a.gcp_export and a.gcp:\n        raise SystemExit("use --gcp-export or --gcp, not both")\n', "",
     [GCT(GC_INGEST)]),
    ("ingest does not read a gcp export", CLI, ', ("gcp", a.gcp_export, "gcp.state")):\n', "):\n",
     [GCT(GC_INGEST), GCT(GC_ESTATE), GCT(GC_ROUND)]),
    ("ingest does not read a gcp file", CLI, '             "gcp": a.gcp}\n', '             "gcp": None}\n', [GCT(GC_INGEST)]),
    ("a gcp manifest names no estate", CLI, ES_NAMED,
     ES_NAMED.replace("return manifest", 'return None if kind == "gcp" else manifest'),
     [f"tests/test_v2_estate_file.py::{EF_MISMATCH}[gcp]"]),
    ("ingest does not say which project an export is of", CLI,
     '            print(f"Google Cloud export of project {term(m[\'project_id\'])} taken at {m[\'exported_at\']}")\n', "",
     [GCT(GC_INGEST)]),
    ("an item of a gcp manifest is printed as it is", CLI,
     'print(f"{term(what)} not read ({term(code)}); shown as not evaluated")',
     'print(f"{what} not read ({term(code)}); shown as not evaluated")', [GCT(GC_MANIFEST)]),
    ("a code of a gcp manifest is printed as it is", CLI,
     'print(f"{term(what)} not read ({term(code)}); shown as not evaluated")',
     'print(f"{term(what)} not read ({code}); shown as not evaluated")', [GCT(GC_MANIFEST)]),
    ("the JSON of ingest does not name a gcp file's source", MACH, 'JOB_SOURCES["gcp"] = "gcp.state"\n', "",
     [GCT(GC_INGEST)]),
    ("the JSON of ingest does not name a gcp export whose manifest could not be read", MACH,
     'EXPORT_SOURCES["gcp_export"] = "gcp.state"\n', "", [GCT(GC_MANIFEST)]),
    ("gcp.state is not a collector", RENDER, 'COLLECTORS += ("gcp.state",)  # Google Cloud (slice 10a)\n', "",
     [GC_STRICT, GCT(GC_LINE), GCT(GC_INGEST)]),
    ("a gcp snapshot is not applied", PL, "SNAPSHOT_ORDER += (gcp_collector.SOURCE,)\n", "", [GCT(GC_FIX)]),
    ("a gcp file is not loaded", PL,
     "        if gcp is not None:\n            loaders.append((gcp_collector.SOURCE, lambda: gcp_collector.load(gcp)))\n", "",
     [GCT(GC_FIX)]),
    ("a gcp snapshot is applied by another collector", PL,
     '            elif name == gcp_collector.SOURCE:\n                gcp_collector.apply(self.store, content["data"], at)\n',
     "", [GCT(GC_FIX)]),
    # The tables of the schema.
    ("a principal's edge to a resource is not declared", SCHEMA,
     'GCP_HOLDERS, GCP_RESOURCES = ("gcp_service_account", "gcp_principal"), ("gcp_project", "gcp_bucket",'
     ' "gcp_service_account")\n',
     'GCP_HOLDERS, GCP_RESOURCES = ("gcp_service_account",), ("gcp_project", "gcp_bucket", "gcp_service_account")\n',
     [GCT(GC_PAIRS)]),
    ("an edge to a service account is not declared", SCHEMA,
     'GCP_HOLDERS, GCP_RESOURCES = ("gcp_service_account", "gcp_principal"), ("gcp_project", "gcp_bucket",'
     ' "gcp_service_account")\n',
     'GCP_HOLDERS, GCP_RESOURCES = ("gcp_service_account", "gcp_principal"), ("gcp_project", "gcp_bucket")\n',
     [GCT(GC_PAIRS)]),
    ("has_role rests on another collector", SCHEMA, 'EDGE_SOURCES["has_role"] = ("gcp.state",)\n',
     'EDGE_SOURCES["has_role"] = ("aws.state",)\n', [GCT(GC_PAIRS)]),
    ("a gcp principal rests on no collector", SCHEMA,
     'for t in ("gcp_project", "gcp_service_account", "gcp_bucket", "gcp_principal")})\n',
     'for t in ("gcp_project", "gcp_service_account", "gcp_bucket")})\nTYPE_SOURCES["gcp_principal"] = ()\n',
     [GCT(GC_PAIRS)]),
    ("a disabled flag that was not read is known", SCHEMA, GC_UNKNOWN_ATTRS["disabled"], "",
     [f"{GC_UNKNOWN}[gcp_service_account.disabled]", GCT(GC_FLAG), GCT(GC_PAIRS)]),
    ("keys that were not read are known", SCHEMA, GC_UNKNOWN_ATTRS["user_managed_keys"], "",
     [f"{GC_UNKNOWN}[gcp_service_account.user_managed_keys]", f"{GC_KEPT}[POST-GCP-004]", GCT(GC_KEY), GCT(GC_ACCOUNT)]),
    ("labels that were not read are known", SCHEMA, GC_UNKNOWN_ATTRS["sensitive"], "",
     [f"{GC_UNKNOWN}[gcp_bucket.sensitive]", GCT(GC_LABEL)]),
    ("a bucket policy that was not read is known", SCHEMA, GC_UNKNOWN_ATTRS["public_roles"], "",
     [f"{GC_UNKNOWN}[gcp_bucket.public_roles]", f"{GC_KEPT}[POST-GCP-003]", GCT(GC_BUCKET)]),
    ("a service account's finding does not name its roles", SCHEMA,
     '    ("gcp_service_account", "privileged_project_roles"): "holds on the project the privileged role ",\n', "",
     [GCT(GC_FIX), GCT(GC_PRIV)]),
    ("a principal's finding does not name its roles", SCHEMA,
     '    ("gcp_principal", "privileged_project_roles"): "holds on the project the privileged role ",\n', "",
     [GCT(GC_OUT)]),
    ("a key finding does not name its keys", SCHEMA, '    ("gcp_service_account", "user_managed_keys"): "it has a ",\n', "",
     [GCT(GC_FIX)]),
    ("a project's finding does not name the roles it grants everyone", SCHEMA,
     '    ("gcp_project", "public_roles"): "its policy grants ",\n', "", [GCT(GC_FIX), GCT(GC_PUB)]),
    ("a bucket's finding does not name the roles it grants everyone", SCHEMA,
     '    ("gcp_bucket", "public_roles"): "its policy grants ",\n', "", [GCT(GC_FIX)]),
    ("gcp facts never go stale", SCHEMA, 'REFRESH_SECONDS["gcp.state"] = 24 * 3600\n',
     'REFRESH_SECONDS["gcp.state"] = None\n', [GCT(GC_STALE)]),
    ("gcp facts go stale after an hour", SCHEMA, 'REFRESH_SECONDS["gcp.state"] = 24 * 3600\n',
     'REFRESH_SECONDS["gcp.state"] = 3600\n', [GCT(GC_STALE)]),
    ("a project ID is compared in any letter case", SCHEMA, 'ESTATE_ANY_CASE = ("github.state", "entra.state")',
     'ESTATE_ANY_CASE = ("github.state", "entra.state", "gcp.state")', [GCT(GC_ESTATE)]),
    # Findings: what a finding on a Google Cloud entity carries.
    ("a project's finding does not name what could not be read", POSTURE, GC_NOTED,
     'NOTED += ("gcp_service_account", "gcp_bucket")\n', [GCT(GC_MEMBER), GCT(GC_BUCKET)]),
    ("a service account's finding does not name what could not be read", POSTURE, GC_NOTED,
     'NOTED += ("gcp_project", "gcp_bucket")\n', [GCT(GC_MEMBER), GCT(GC_ACCOUNT)]),
    ("a bucket's finding does not name what could not be read", POSTURE, GC_NOTED,
     'NOTED += ("gcp_project", "gcp_service_account")\n', [GCT(GC_MEMBER)]),
    ("a project's finding does not name a binding with a condition", POSTURE, GC_CONDITIONED,
     GC_CONDITIONED.replace('"gcp_project", ', ""), [GCT(GC_COND)]),
    ("a service account's finding does not name a binding with a condition", POSTURE, GC_CONDITIONED,
     GC_CONDITIONED.replace('"gcp_service_account", ', ""), [GCT(GC_COND)]),
    ("a bucket's finding does not name a binding with a condition", POSTURE, GC_CONDITIONED,
     GC_CONDITIONED.replace('"gcp_bucket", ', ""), [GCT(GC_COND)]),
    ("a principal's finding does not name a binding with a condition", POSTURE, GC_CONDITIONED,
     GC_CONDITIONED.replace(', "gcp_principal"', ""), [GCT(GC_COND)]),
    # The rules.
    ("a domain with a privileged role does not open POST-GCP-005", POSTURE_TOML, GC_OUTSIDE,
     '{ attr = "kind", op = "in", value = ["serviceAccount"] }', [GCT(GC_OUT)]),
    ("another project's service account with a privileged role does not open POST-GCP-005", POSTURE_TOML, GC_OUTSIDE,
     '{ attr = "kind", op = "in", value = ["domain"] }', [GCT(GC_FIX), GCT(GC_OUT)]),
    ("a user with a privileged role opens POST-GCP-005", POSTURE_TOML, GC_OUTSIDE,
     '{ attr = "kind", op = "in", value = ["serviceAccount", "domain", "user"] }', [GCT(GC_FIX), GCT(GC_OUT)]),
    ("an outside principal with no privileged role opens POST-GCP-005", POSTURE_TOML,
     GC_OUTSIDE + ', { attr = "privileged_project_roles", op = "nonempty" }]', GC_OUTSIDE + "]", [GCT(GC_FIX), GCT(GC_OUT)]),
    ("POST-GCP-001 is of medium severity", POSTURE_TOML, 'id = "POST-GCP-001"\nversion = 1\nkind = "posture"\nseverity = "high"',
     'id = "POST-GCP-001"\nversion = 1\nkind = "posture"\nseverity = "medium"', [GCT(GC_FIX)]),
    ("POST-GCP-004 is of high severity", POSTURE_TOML, 'id = "POST-GCP-004"\nversion = 1\nkind = "posture"\nseverity = "medium"',
     'id = "POST-GCP-004"\nversion = 1\nkind = "posture"\nseverity = "high"', [GCT(GC_FIX)]),
    ("POST-GCP-006 is of low severity", POSTURE_TOML, 'id = "POST-GCP-006"\nversion = 1\nkind = "posture"\nseverity = "medium"',
     'id = "POST-GCP-006"\nversion = 1\nkind = "posture"\nseverity = "low"', [GCT(GC_FIX)]),
    # The console.
    ("the console places a gcp finding under no source", COA, 'SOURCE_OF_DOMAIN["gcp"] = "gcp.state"\n', "",
     [GCT(GC_WORDS)]),
    ("POST-GCP-006 is not a coverage rule", COA, 'COVERAGE_RULES |= {"POST-GCP-006"}\n', "", [GCT(GC_WORDS)]),
    ("POST-GCP-003 is a coverage rule", COA, 'COVERAGE_RULES |= {"POST-GCP-006"}\n',
     'COVERAGE_RULES |= {"POST-GCP-006", "POST-GCP-003"}\n', [GCT(GC_WORDS)]),
    ("a gcp rule of the shape is not placed", COA,
     'NOT_COVERAGE_RULES |= {"POST-GCP-001", "POST-GCP-002", "POST-GCP-003", "POST-GCP-004"}\n',
     'NOT_COVERAGE_RULES |= {"POST-GCP-001", "POST-GCP-002", "POST-GCP-003"}\n', [GCT(GC_WORDS)]),
    ("a gcp rule has no plain words", COG, '    "POST-GCP-006": (\n', '    "POST-GCP-006-x": (\n', [GCT(GC_WORDS)]),
    # The guide's table of privileged roles.
    ("the guide leaves a privileged role out", GUIDE,
     "| `roles/storage.admin` | full control of buckets and objects, and of each bucket's allow policy |\n", "",
     [GCT(GC_GUIDE)]),
]

# The collector: what a file must hold.
MUTANTS += [
    ("a file of another format is read", GCC, 'isinstance(data, dict) and data.get("format") == FORMAT, "gcp"',
     'isinstance(data, dict), "gcp"', GC_CASES("another-format", "no-format")),
    ("a file that is not an object stops the collector", GCC, 'isinstance(data, dict) and data.get("format") == FORMAT, "gcp"',
     'data.get("format") == FORMAT, "gcp"', GC_CASES("the-file-a-list")),
    ("a project that is not an object stops the collector", GCC, GC_PROJECT_SHAPE,
     GC_PROJECT_SHAPE.replace("isinstance(project, dict) and ", ""), GC_CASES("no-project", "a-project-not-an-object")),
    ("a project ID that is not text stops the collector", GCC, GC_PROJECT_SHAPE,
     GC_PROJECT_SHAPE.replace(' and isinstance(project.get("projectId"), str)', ""), GC_CASES("a-project-id-not-text")),
    ("a project ID of any form is read", GCC, GC_PROJECT_SHAPE,
     GC_PROJECT_SHAPE.replace('\n         and PROJECT.fullmatch(project["projectId"]) is not None', ""),
     GC_CASES("a-project-id-not-of-googles-form", "a-project-id-with-more-after-it")),
    ("a project ID with more after it is read", GCC, GC_PROJECT_SHAPE,
     GC_PROJECT_SHAPE.replace("PROJECT.fullmatch(", "PROJECT.match("), GC_CASES("a-project-id-with-more-after-it")),
    ("a file without one of its parts stops the collector", GCC,
     '    need(not missing, "gcp", f"{\', \'.join(missing)} not collected")\n', "",
     GC_CASES("no-policy", "no-buckets", "no-service-accounts")),
    ("the project's policy is not checked", GCC, '    _policy(data["policy"], "the project\'s policy")\n', "",
     GC_CASES(*GC_SHAPES)),
    ("a policy with no list of bindings is read", GCC,
     '    need(isinstance(policy, dict) and isinstance(policy.get("bindings"), list), "gcp",\n'
     '         f"{what} must be an object with a list of bindings, or an error")\n', "",
     GC_CASES("the-projects-policy-an-error", "bindings-not-a-list", "a-service-accounts-policy-without-bindings",
              "a-buckets-policy-an-error-not-an-object", "a-buckets-policy-an-error-without-a-code")),
    ("a binding that is not an object stops the collector", GCC, GC_BINDING,
     GC_BINDING.replace("isinstance(b, dict) and ", ""), GC_CASES("a-binding-not-an-object")),
    ("a binding with no role is read", GCC, GC_BINDING, GC_BINDING.replace(' and isinstance(b.get("role"), str)', ""),
     GC_CASES("a-binding-without-a-role", "a-role-not-text", "a-service-accounts-policy-with-a-binding-without-a-role")),
    ("a binding with an empty role is read", GCC, GC_BINDING, GC_BINDING.replace(' and b["role"]\n', "\n"),
     GC_CASES("a-binding-with-an-empty-role")),
    ("members that are not a list are read", GCC, GC_BINDING,
     GC_BINDING.replace(' and isinstance(b.get("members", []), list)', " and True"), GC_CASES("members-null")),
    ("a member that is not text is read", GCC, GC_BINDING,
     GC_BINDING.replace(' and all(isinstance(m, str) for m in b.get("members", []))', ""),
     GC_CASES("a-member-not-text", "a-buckets-policy-with-a-member-not-text")),
    ("service accounts that are not a list are read as none", GCC,
     'need(isinstance(data["service_accounts"], list) and isinstance(data["buckets"], list), "gcp",',
     'need(isinstance(data["buckets"], list), "gcp",', GC_CASES("service-accounts-not-a-list")),
    ("buckets that are not a list stop the collector", GCC,
     'need(isinstance(data["service_accounts"], list) and isinstance(data["buckets"], list), "gcp",',
     'need(isinstance(data["service_accounts"], list), "gcp",', GC_CASES("buckets-not-a-list")),
    ("a service account entry that is not an object stops the collector", GCC,
     '        account = e.get("service_account") if isinstance(e, dict) else None\n',
     '        account = e.get("service_account")\n', GC_CASES("a-service-account-not-an-object")),
    ("a service account with no email stops the collector", GCC, GC_ENTRY,
     GC_ENTRY.replace(' and isinstance(account.get("email"), str) and account["email"]', ""),
     GC_CASES("a-service-account-without-an-email")),
    ("a service account with an empty email is read", GCC, GC_ENTRY, GC_ENTRY.replace(' and account["email"]\n', "\n"),
     GC_CASES("a-service-account-with-an-empty-email")),
    ("a service account without its keys stops the collector", GCC, GC_ENTRY, GC_ENTRY.replace('"keys" in e and ', ""),
     GC_CASES("a-service-account-without-its-keys")),
    ("a service account without its policy stops the collector", GCC, GC_ENTRY,
     GC_ENTRY.replace('and "keys" in e and "policy" in e,', 'and "keys" in e,'),
     GC_CASES("a-service-account-without-its-policy")),
    ("one email listed twice is read as one account", GCC,
     '        need(email.lower() not in emails, "gcp", f"service_accounts: {_shown(email)} is listed twice")\n', "",
     GC_CASES("one-email-twice-in-two-letter-cases")),
    ("an email in another letter case is another account", GCC,
     '        need(email.lower() not in emails, "gcp", f"service_accounts: {_shown(email)} is listed twice")\n'
     "        emails.add(email.lower())\n",
     '        need(email not in emails, "gcp", f"service_accounts: {_shown(email)} is listed twice")\n'
     "        emails.add(email)\n", GC_CASES("one-email-twice-in-two-letter-cases")),
    ("keys that are not a list are read", GCC, GC_KEYS_SHAPE,
     GC_KEYS_SHAPE.replace('(isinstance(e["keys"], list) and all(isinstance(k, dict) for k in e["keys"]))',
                           'all(isinstance(k, dict) for k in e["keys"])'), GC_CASES("keys-not-a-list")),
    ("a key that is not an object stops the collector", GCC, GC_KEYS_SHAPE,
     GC_KEYS_SHAPE.replace(' and all(isinstance(k, dict) for k in e["keys"])', ""), GC_CASES("a-key-not-an-object")),
    ("an Error beside another key is an answer not read", GCC, GC_IS_ERROR,
     GC_IS_ERROR.replace('isinstance(part, dict) and set(part) == {"Error"} and', 'isinstance(part, dict) and "Error" in part and'),
     GC_CASES("keys-an-error-with-another-key")),
    ("an Error that is not an object stops the collector", GCC, GC_IS_ERROR,
     GC_IS_ERROR.replace(' and isinstance(part["Error"], dict) \\\n        and isinstance(part["Error"].get("Code"), str)',
                         ""), GC_CASES("a-buckets-policy-an-error-not-an-object")),
    ("an Error with no code stops the collector", GCC, GC_IS_ERROR,
     GC_IS_ERROR.replace(' \\\n        and isinstance(part["Error"].get("Code"), str)', ""),
     GC_CASES("a-buckets-policy-an-error-without-a-code")),
    ("a service account's policy is not checked", GCC,
     '            _policy(e["policy"], f"service_accounts: the policy of {_shown(email)}")\n', "            pass\n",
     GC_CASES("a-service-accounts-policy-without-bindings", "a-service-accounts-policy-with-a-binding-without-a-role")),
    ("a bucket entry that is not an object stops the collector", GCC,
     '        bucket = e.get("bucket") if isinstance(e, dict) else None\n', '        bucket = e.get("bucket")\n',
     GC_CASES("a-bucket-not-an-object")),
    ("a bucket with no name stops the collector", GCC, GC_BUCKET_ENTRY,
     GC_BUCKET_ENTRY.replace(' and isinstance(bucket.get("name"), str) and bucket["name"]', ""),
     GC_CASES("a-bucket-without-a-name")),
    ("a bucket with an empty name is read", GCC, GC_BUCKET_ENTRY, GC_BUCKET_ENTRY.replace(' and bucket["name"] and', " and"),
     GC_CASES("a-bucket-with-an-empty-name")),
    ("a bucket without its policy stops the collector", GCC, GC_BUCKET_ENTRY,
     GC_BUCKET_ENTRY.replace(' and "policy" in e,', ","), GC_CASES("a-bucket-without-its-policy")),
    ("one bucket listed twice is read as one", GCC,
     '        need(bucket["name"] not in names, "gcp", f"buckets: {_shown(bucket[\'name\'])} is listed twice")\n', "",
     GC_CASES("one-bucket-twice")),
    ("a bucket's policy is not checked", GCC,
     '            _policy(e["policy"], f"buckets: the policy of {_shown(bucket[\'name\'])}")\n', "            pass\n",
     GC_CASES("a-buckets-policy-with-a-member-not-text", "a-buckets-policy-an-error-not-an-object",
              "a-buckets-policy-an-error-without-a-code")),
]

# The collector: what it writes.
MUTANTS += [
    ("no member is a service account of the project", GCC, GC_JOIN, "", [GCT(GC_FIX), GCT(GC_CASE)]),
    ("a service account is joined in its own letter case only", GCC, GC_JOIN,
     '            if kind == "serviceAccount" and rest in accounts:\n                return accounts[rest]\n',
     [GCT(GC_CASE)]),
    ("a member of any kind with an account's email is the account", GCC, GC_JOIN,
     GC_JOIN.replace('kind == "serviceAccount" and ', ""), [GCT(GC_CASE)]),
    ("a listed email in capitals has an ID in capitals", GCC,
     '        sid = node(entity_id("gcp_service_account", email.lower()), "gcp_service_account",\n',
     '        sid = node(entity_id("gcp_service_account", email), "gcp_service_account",\n', [GCT(GC_CASE)]),
    ("a principal in another letter case is another principal", GCC, '            native = f"{kind}:{rest.lower()}"\n',
     '            native = f"{kind}:{rest}"\n', [GCT(GC_CASE)]),
    ("a member with more after its form is read", GCC, "        elif MEMBER.fullmatch(member):\n",
     "        elif MEMBER.match(member):\n", [GCT(GC_MEMBER)]),
    ("a member of any kind is read", GCC, 'MEMBER = re.compile(rf"(?:user|group|serviceAccount):{_EMAIL}',
     'MEMBER = re.compile(rf"(?:[a-zA-Z]+):{_EMAIL}', [GCT(GC_MEMBER)]),
    ("allUsers is read in any letter case", GCC,
     "        if member in PUBLIC:\n            kind, native = member, member\n",
     "        if member.lower() in [p.lower() for p in PUBLIC]:\n            kind, native = member, member\n",
     [GCT(GC_PUB)]),
    ("a member of a form not read is dropped", GCC, GC_UNREAD_NOTE + '                                      " evaluated")\n',
     "                    pass\n", [GCT(GC_MEMBER), GCT(GC_PUB)]),
    ("a member of a form not read is written as it is", GCC, GC_UNREAD_NOTE,
     GC_UNREAD_NOTE.replace("{_shown(member, MEMBER_LIMIT)}", "{member}"), [GCT(GC_MEMBER), GCT(GC_HOSTILE), GCT(GC_LONG)]),
    ("the role of a member not read is written as it is", GCC, GC_UNREAD_NOTE,
     GC_UNREAD_NOTE.replace("{_role(role)}", "{role}"), [GCT(GC_LONG)]),
    ("a binding with a condition of null is read as one with none", GCC, GC_CONDITIONED_IF,
     '                if b.get("condition") or hidden:\n', [GCT(GC_COND)]),
    ("a binding with a condition is dropped", GCC,
     '                grant["roles"].add(role)\n' + GC_CONDITIONED_IF,
     '                if "condition" in b:\n                    continue\n                grant["roles"].add(role)\n'
     + GC_CONDITIONED_IF, [GCT(GC_COND)]),
    ("the edge does not keep a condition's text", GCC,
     '                    grant["conditions"][json.dumps(kept, sort_keys=True)] = kept\n', "", [GCT(GC_COND), GCT(GC_HOSTILE)]),
    ("the edge does not name a condition as not evaluated", GCC, '                    grant["not_evaluated"].add(line)\n', "",
     [GCT(GC_COND)]),
    ("the member does not name its binding with a condition", GCC, "                    conditions[src].add(line)\n", "",
     [GCT(GC_COND)]),
    ("the resource does not name its binding with a condition", GCC, "                    conditions[rid].add(line)\n", "",
     [GCT(GC_COND)]),
    ("a condition's title is written as it is", GCC, GC_COND_LINE, GC_COND_LINE.replace("{_shown(title, 60)}", "{title}"),
     [GCT(GC_COND), GCT(GC_HOSTILE), GCT(GC_LONG)]),
    ("a title that is not text is shown as one", GCC, GC_COND_LINE,
     GC_COND_LINE.replace("if isinstance(title, str) else", "if isinstance(cond, dict) and title is not None else"),
     [GCT(GC_COND)]),
    ("a condition's expression is kept whole", GCC, "_text(expression) and expression[:TEXT_LIMIT]}",
     "_text(expression)}", [GCT(GC_HOSTILE)]),
    ("the member of a binding with a condition is written as it is", GCC,
     'to {_shown(member, MEMBER_LIMIT)} on {where} has a condition"', 'to {member} on {where} has a condition"',
     [GCT(GC_COND)]),
    ("a role bound to everyone is not named", GCC,
     '                if member in PUBLIC:\n                    public.add(f"the role {_role(role)} to {member}")\n', "",
     [GCT(GC_FIX), GCT(GC_PUB)]),
    ("a role bound to anyone is named as bound to everyone", GCC,
     '                if member in PUBLIC:\n                    public.add(', "                if True:\n                    public.add(",
     [GCT(GC_FIX), GCT(GC_PUB)]),
    ("a role bound to everyone is written as it is", GCC, 'public.add(f"the role {_role(role)} to {member}")',
     'public.add(f"the role {role} to {member}")', [GCT(GC_HOSTILE), GCT(GC_LONG)]),
    ("a privileged role on a bucket or a service account counts", GCC, "                if rid == pid and role in PRIVILEGED:\n",
     "                if role in PRIVILEGED:\n", [GCT(GC_PRIV)]),
    ("every role on the project counts as privileged", GCC, "                if rid == pid and role in PRIVILEGED:\n",
     "                if rid == pid:\n", [GCT(GC_FIX), GCT(GC_PRIV)]),
    ("Owner is not privileged", GCC, '    "roles/owner": "legacy basic role', '    "roles/owner-x": "legacy basic role',
     [GCT(GC_PRIV), GCT(GC_GUIDE)]),
    ("Admin is not privileged", GCC, '    "roles/admin": "basic role', '    "roles/admin-x": "basic role',
     [GCT(GC_PRIV), GCT(GC_GUIDE)]),
    ("Writer is not privileged", GCC, '    "roles/writer": "basic role', '    "roles/writer-x": "basic role', [GCT(GC_PRIV)]),
    ("Service Account User is not privileged", GCC, '    "roles/iam.serviceAccountUser": "it can',
     '    "roles/iam.serviceAccountUser-x": "it can', [GCT(GC_PRIV)]),
    ("a role's reason differs from the guide's", GCC, '"roles/iam.securityAdmin": "it can get and set any allow policy"',
     '"roles/iam.securityAdmin": "it can get any allow policy"', [GCT(GC_GUIDE)]),
    # A policy that could not be read.
    ("a policy that could not be read is not named", GCC,
     '        notes[rid].append(f"its allow policy: not read ({_code(part)}); the model keeps the grants it last read{more}")\n',
     "", [GCT(GC_BUCKET), GCT(GC_ACCOUNT)]),
    ("the grants on a resource whose policy could not be read are deleted", GCC, "            seen_x.add(x[\"id\"])\n"
     '            for line in x["attrs"]["not_evaluated"]:\n',
     '            for line in x["attrs"]["not_evaluated"]:\n', [GCT(GC_BUCKET), GCT(GC_ACCOUNT)]),
    ("a principal that holds only a kept grant is deleted", GCC, GC_HOLDER_THERE,
     GC_HOLDER_THERE.replace("holder(src[len(PRINCIPAL_ID):]) == src", "True"), [GCT(GC_BUCKET), GCT(GC_ACCOUNT)]),
    ("a service account that holds a kept grant is read as a principal", GCC, GC_HOLDER_THERE,
     '            if holder(src.split(":", 2)[2]) is None:\n', [GCT(GC_BUCKET)]),
    ("a bucket whose policy could not be read grants nothing to everyone", GCC,
     '            attrs[bid]["public_roles"] = None\n', '            attrs[bid]["public_roles"] = []\n', [GCT(GC_BUCKET)]),
    ("an error code is written as it is", GCC, "    return code if CODE.fullmatch(code) else _shown(code, 40)\n",
     "    return code\n", [GCT(GC_CODE)]),
    ("an error code of the export's form is quoted", GCC, "    return code if CODE.fullmatch(code) else _shown(code, 40)\n",
     "    return _shown(code, 40)\n", [GCT(GC_BUCKET), GCT(GC_ACCOUNT), GCT(GC_CODE)]),
    # Keys.
    ("keys that could not be read are no keys", GCC, '            attrs[sid]["user_managed_keys"] = None\n',
     '            attrs[sid]["user_managed_keys"] = []\n', [GCT(GC_ACCOUNT)]),
    ("keys that could not be read are not named", GCC,
     '            notes[sid].append(f"its keys: not read ({_code(e[\'keys\'])}), so whether it has a user-managed key is not"\n'
     '                              " known")\n', "", [GCT(GC_ACCOUNT)]),
    ("a key of a type not read is no key", GCC, GC_KEYS_END, "    return sorted(out)\n", [GCT(GC_KEY)]),
    ("a key of a type not read is not named", GCC,
     '            notes.append(f"its key {key}: the type {_shown(k.get(\'keyType\'), 40)} is not a value the collector reads,"\n'
     '                         " so whether the key is user-managed is not known")\n', "", [GCT(GC_KEY)]),
    ("the line of a key type not read has no word the JSON marks", GCC,
     '                         " so whether the key is user-managed is not known")\n',
     '                         " so it does not count")\n', [GCT(GC_MARKS), GCT(GC_KEY)]),
    ("the line of a disabled flag not read has no word the JSON marks", GCC,
     '                 " disabled is not known")\n', '                 " disabled is open")\n', [GCT(GC_MARKS), GCT(GC_FLAG)]),
    ("a key type that is not read is written as it is", GCC, "the type {_shown(k.get('keyType'), 40)} is not",
     "the type {k.get('keyType')} is not", [GCT(GC_KEY), GCT(GC_LONG)]),
    ("a system-managed key counts", GCC, '        elif k["keyType"] == "USER_MANAGED":\n', "        else:\n", [GCT(GC_FIX)]),
    ("an unspecified key type is read", GCC, 'KEY_TYPES = ("USER_MANAGED", "SYSTEM_MANAGED")\n',
     'KEY_TYPES = ("USER_MANAGED", "SYSTEM_MANAGED", "KEY_TYPE_UNSPECIFIED")\n', [GCT(GC_KEY)]),
    ("the keys are named in the order they came", GCC, GC_KEYS_END, "    return out if out or not unread else None\n",
     [GCT(GC_KEY)]),
    ("a key is named by its whole name", GCC,
     '        key = _shown(name.rsplit("/", 1)[-1] if isinstance(name, str) else name, 60)\n',
     "        key = _shown(name, 60)\n", [GCT(GC_FIX), GCT(GC_KEY)]),
    ("a key name that is not text stops the collector", GCC,
     '        key = _shown(name.rsplit("/", 1)[-1] if isinstance(name, str) else name, 60)\n',
     '        key = _shown(name.rsplit("/", 1)[-1], 60)\n', [GCT(GC_KEY)]),
    ("a key's time that cannot be read stops the collector", GCC,
     "    try:\n        return ts(value)\n    except (TypeError, ValueError):\n        return \"a time that could not be read\"\n",
     "    return ts(value)\n", [GCT(GC_KEY)]),
    # Labels and the disabled flag.
    ("labels of another form stop the collector", GCC, GC_LABELS,
     "    if not all(isinstance(v, str) for v in labels.values()):\n", [GCT(GC_LABEL)]),
    ("a label value that is not text stops the collector", GCC, GC_LABELS, "    if not isinstance(labels, dict):\n",
     [GCT(GC_LABEL)]),
    ("labels not read mean not sensitive", GCC, "        return None, {}\n", "        return False, {}\n", [GCT(GC_LABEL)]),
    ("labels not read are not named", GCC,
     '        notes.append("its labels have a form the collector does not read, so whether it holds sensitive data is not"\n'
     '                     " known")\n', "", [GCT(GC_LABEL)]),
    ("a label value is compared with its spaces", GCC, GC_SENSITIVE, GC_SENSITIVE.replace(".strip()", ""), [GCT(GC_LABEL)]),
    ("a label value is compared in its own letter case", GCC, GC_SENSITIVE, GC_SENSITIVE.replace(".lower()", ""),
     [GCT(GC_LABEL)]),
    ("another label marks a bucket sensitive", GCC, 'SENSITIVITY_LABEL = "data-classification"\n',
     'SENSITIVITY_LABEL = "classification"\n', [GCT(GC_LABEL)]),
    ("a bucket's labels are not kept", GCC, '{"labels": labels[eid]} if eid in labels else {}', "{}", [GCT(GC_LABEL)]),
    ("an account with no disabled flag is not known", GCC, '    value = account.get("disabled", False)\n',
     '    value = account.get("disabled")\n', [GCT(GC_FLAG), GCT(GC_FIX)]),
    ("a disabled flag of 1 is read as true", GCC, "    if isinstance(value, bool):\n        return value\n",
     "    if value in (True, False):\n        return value\n", [GCT(GC_FLAG)]),
    ("a disabled flag of another form is not named", GCC,
     '    notes.append(f"disabled {_shown(value, 20)} is not a value the collector reads, so whether the account is"\n'
     '                 " disabled is not known")\n', "", [GCT(GC_FLAG)]),
    ("a name that is not text is kept", GCC, "def _text(value):\n    return value if isinstance(value, str) else None\n",
     "def _text(value):\n    return value\n", [GCT(GC_FLAG), GCT(GC_COND)]),
    # What the project names, and the model.
    ("the project does not name an item that could not be read", GCC,
     '            notes[pid] += [f"{names[eid]}: {n}" for n in notes[eid]]\n', "            pass\n",
     [GCT(GC_MEMBER), GCT(GC_BUCKET), GCT(GC_ACCOUNT)]),
    ("the project names its own lines twice", GCC,
     '        if etype != "gcp_project":\n            notes[pid] += [f"{names[eid]}: {n}" for n in notes[eid]]\n',
     '        if True:\n            notes[pid] += [f"{names[eid]}: {n}" for n in notes[eid]]\n', [GCT(GC_MEMBER)]),
    ("the project is written before the items it names", GCC, "    for eid in sorted(attrs, key=lambda i: i == pid):\n",
     "    for eid in attrs:\n", [GCT(GC_BUCKET), GCT(GC_ACCOUNT)]),
    ("a line that two bindings give is written twice", GCC, '            attrs[eid]["not_evaluated"] = sorted(set(notes[eid]))\n',
     '            attrs[eid]["not_evaluated"] = sorted(notes[eid])\n', [GCT(GC_MEMBER)]),
    # Since slice 10d every principal carries a list, empty for the kinds read before it.
    ("a principal of a kind read before slice 10d carries a line of what is not known", GCC,
     '            attrs[eid]["not_evaluated"] = [behind[eid]] if eid in behind else []\n',
     '            attrs[eid]["not_evaluated"] = [behind.get(eid, "who stands behind it is not known")]\n',
     [GCT(GC_FIX), f"{MF}::test_a_member_of_a_workload_identity_pool_or_a_deleted_principal_is_a_principal_of_its_own_kind"]),
    ("an entity's name is always quoted in the project's line", GCC,
     "def _named(name):\n    return name if PLAIN.fullmatch(name) else _shown(name)\n",
     "def _named(name):\n    return _shown(name)\n", [GCT(GC_BUCKET), GCT(GC_ACCOUNT), GCT(GC_LONG)]),
    ("an entity's name is written as it is in the project's line", GCC,
     "def _named(name):\n    return name if PLAIN.fullmatch(name) else _shown(name)\n",
     "def _named(name):\n    return name\n", [GCT(GC_LONG)]),
    ("what is gone from a later snapshot stays", GCC, "    store.sweep(SOURCE, seen_e, seen_x, at)\n", "", [GCT(GC_SAME)]),
    ("the source line names nothing the collector does not read", GCC,
     '    store.set_setting(f"unread:{SOURCE}", json.dumps(list(NEVER_READ)))\n', "", [GCT(GC_LINE), GCT(GC_INGEST)]),
    ("the source line does not say that ACLs are not read", GCC,
     '    "bucket and object ACLs (only allow policies are read)",\n', "", [GCT(GC_LINE)]),
]

# Review of slice 10a. Three faults: a grant kept on a policy that could not be read, whose holder
# had left the project, stopped every later snapshot; a binding with a condition that a version 1
# policy writes as ROLE_withcond_HASH read as another role, with no condition; an email or a
# bucket name that UTF-8 cannot write stopped the collector half-way.
MUTANTS += [
    ("a grant kept on a policy not read stays when its service account is gone", GCC, GC_HOLDER_THERE,
     GC_HOLDER_THERE.replace("src not in listed and not (", "src.startswith(PRINCIPAL_ID) and not ("), [GCT(GC_GONE)]),
    ("a principal that is now an account of the project keeps its kept grant", GCC, GC_HOLDER_THERE,
     GC_HOLDER_THERE.replace("holder(src[len(PRINCIPAL_ID):]) == src", "holder(src[len(PRINCIPAL_ID):]) is not None"),
     [GCT(GC_GONE)]),
    ("an account that the project still lists loses its kept grant", GCC, GC_HOLDER_THERE,
     GC_HOLDER_THERE.replace("src not in listed and not (", "not ("), [GCT(GC_GONE), GCT(GC_BUCKET)]),
    ("the holder of a kept grant does not name its condition", GCC, "                conditions[src].add(line)\n"
     "                conditions[rid].add(line)\n\n", "                conditions[rid].add(line)\n\n", [GCT(GC_KEPT_COND)]),
    ("the resource of a kept grant does not name its condition", GCC, "                conditions[src].add(line)\n"
     "                conditions[rid].add(line)\n\n", "                conditions[src].add(line)\n\n", [GCT(GC_KEPT_COND)]),
    ("a role that a version 1 policy writes with withcond is read as it is written", GCC, GC_WITHCOND,
     '            if True:\n                role, hidden = b["role"], ""\n', [GCT(GC_VERSION_1)]),
    ("a version 1 binding with a condition is not named", GCC, GC_CONDITIONED_IF, '                if "condition" in b:\n',
     [GCT(GC_VERSION_1)]),
    ("a role with nothing before the mark is read as no role", GCC, GC_WITHCOND,
     GC_WITHCOND.replace("if not (role and hidden):", "if not hidden:"), [GCT(GC_VERSION_1)]),
    ("the mark of a version 1 policy is read in any letter case", GCC,
     '            role, hidden, _ = b["role"].partition(WITHCOND)\n',
     '            role, hidden, _ = (b["role"][:b["role"].lower().find(WITHCOND)], WITHCOND, "") if WITHCOND in'
     ' b["role"].lower() else (b["role"], "", "")\n', [GCT(GC_VERSION_1)]),
    ("the line of a version 1 binding does not say that its condition was not shown", GCC,
     '    if "condition" not in binding:\n', "    if False:\n", [GCT(GC_VERSION_1)]),
    ("the role a version 1 policy writes is shown as it is", GCC, "{_shown(binding['role'], 80)}", "{binding['role']}",
     [GCT(GC_VERSION_1)]),
    ("an email that UTF-8 cannot write stops the collector", GCC,
     '        need(_written(email), "gcp", f"service_accounts: the email {_shown(email)} is not text that can be written")\n',
     "", GC_CASES("an-email-with-half-a-character")),
    ("a bucket name that UTF-8 cannot write stops the collector", GCC,
     '        need(_written(bucket["name"]), "gcp",\n'
     "             f\"buckets: the name {_shown(bucket['name'])} is not text that can be written\")\n",
     "", GC_CASES("a-bucket-name-with-half-a-character")),
    ("half a character counts as text that can be written", GCC, "    except UnicodeEncodeError:\n        return False\n",
     "    except UnicodeEncodeError:\n        return True\n",
     GC_CASES("an-email-with-half-a-character", "a-bucket-name-with-half-a-character")),
    # Three controls that no test held.
    ("a binding with no members is refused", GCC, GC_MEMBERS_SHAPE,
     GC_MEMBERS_SHAPE.replace('isinstance(b.get("members", []), list)', 'isinstance(b.get("members"), list)'),
     [GCT(GC_NOBODY)]),
    ("a binding with no members stops the collector", GCC, '            for member in b.get("members", []):\n',
     '            for member in b["members"]:\n', [GCT(GC_NOBODY)]),
    ("the conditions of an edge stand in the order they came", GCC,
     '"conditions": [c for _, c in sorted(grant["conditions"].items())],',
     '"conditions": list(grant["conditions"].values()),', [GCT(GC_COND)]),
    ("a member's address of any length before the @ is read", GCC, GC_ADDRESS, GC_ADDRESS.replace("{1,64}", "{1,6400}"),
     [GCT(GC_LONG)]),
    ("a member's address of any length after the @ is read", GCC, GC_ADDRESS, GC_ADDRESS.replace("{1,253}", "{1,25300}"),
     [GCT(GC_LONG)]),
    ("a domain of any length is read", GCC, "domain:[A-Za-z0-9.-]{{1,253}}", "domain:[A-Za-z0-9.-]{{1,25300}}",
     [GCT(GC_LONG)]),
    # Two more, in the export.
    ("an email at a host that only ends as gserviceaccount.com does is sent", EXPORT, GC_EMAIL,
     GC_EMAIL.replace("{0,200}\\.gserviceaccount", "{0,200}.gserviceaccount"), [GCT(GC_NAMES), GCT(GC_RUN)]),
    ("an email at a host with another letter for the last dot is sent", EXPORT, GC_EMAIL,
     GC_EMAIL.replace("gserviceaccount\\.com", "gserviceaccount.com"), [GCT(GC_NAMES), GCT(GC_RUN)]),
    ("a status of Google's is read from an error in any letter case", EXPORT,
     '|RESOURCE_EXHAUSTED|DEADLINE_EXCEEDED|UNAVAILABLE|INTERNAL)\\b")\n',
     '|RESOURCE_EXHAUSTED|DEADLINE_EXCEEDED|UNAVAILABLE|INTERNAL)\\b", re.I)\n', [GCT(GC_ITEM)]),
    ("a role with a space beside it is privileged", GCC, "                if rid == pid and role in PRIVILEGED:\n",
     "                if rid == pid and role.strip() in PRIVILEGED:\n", [GCT(GC_PRIV)]),
    ("the key of the sensitivity label is read in any letter case", GCC, GC_SENSITIVE,
     GC_SENSITIVE.replace("labels.get(", "{k.lower(): v for k, v in labels.items()}.get("), [GCT(GC_LABEL)]),
    ("a key list with an entry that is not an object stops the export", EXPORT,
     "    if not (isinstance(data, list) and all(isinstance(k, dict) for k in data)):\n"
     '        raise ExportError(f"{what}: the answer is not a list of keys")\n',
     '    if not isinstance(data, list):\n        raise ExportError(f"{what}: the answer is not a list of keys")\n',
     [GCT(GC_ITEM)]),
    ("a disabled flag that is not read is shown whole", GCC, "{_shown(value, 20)}", "{_shown(value, 2000)}", [GCT(GC_LONG)]),
    ("a command of the export reads the terminal", EXPORT,
     "check=False, cwd=cwd,\n                              stdin=subprocess.DEVNULL)\n", "check=False, cwd=cwd)\n",
     [GCT("test_a_command_of_the_export_is_given_no_input")]),
    ("a principal is of the cloud domain", SCHEMA, '"gcp_principal": ("gcp", "identity", (',
     '"gcp_principal": ("gcp", "cloud", (', [GCT(GC_PAIRS)]),
    ("a bucket is of the identity domain", SCHEMA, '"gcp_bucket": ("gcp", "cloud", (', '"gcp_bucket": ("gcp", "identity", (',
     [GCT(GC_PAIRS)]),
    ("the role of a version 1 binding ends at the last mark", GCC, 'role, hidden, _ = b["role"].partition(WITHCOND)',
     'role, hidden, _ = b["role"].rpartition(WITHCOND)', [GCT(GC_VERSION_1)]),
    ("the condition of a kept grant is named on the project too", GCC, "                conditions[rid].add(line)\n\n",
     "                conditions[rid].add(line)\n                conditions[pid].add(line)\n\n", [GCT(GC_KEPT_COND)]),
    ("the export drops a condition that is not an object", EXPORT,
     '        if isinstance(kept.get("condition"), dict):\n'
     '            kept["condition"] = _keep(kept["condition"], GCP_CONDITION_KEYS)\n',
     '        if isinstance(kept.get("condition"), dict):\n'
     '            kept["condition"] = _keep(kept["condition"], GCP_CONDITION_KEYS)\n'
     '        else:\n            kept.pop("condition", None)\n', [GCT(GC_ROUND)]),
]

# Slice 6o: which lines admin_wildcard reads.
GL_EVERY = [GLT(GL_RESOLVE), GLT(GL_ROLE), GLT(GL_ASK), GLT(GL_USER), GLT(GL_PATH)]
GL_CONTROLS = [GLT(GL_RESOLVE), GLT(GL_WORDS), GLT(GL_ROLE), GLT(GL_ASK), GLT(GL_USER), GLT(GL_PATH)]

MUTANTS += [
    ("a permissions boundary's line may hide a grant of every action", POL, GL_APART,
     "    apart = set()\n    if has_boundary:\n        markers.add(BOUNDARY)\n", GL_EVERY),
    ("a Deny statement's line may hide a grant of every action", POL, GL_DENY_LINE,
     GL_DENY_LINE.replace("apart.add(", "markers.add("), GL_EVERY),
    ("a line of an S3 Resource past the colon may hide a grant of every action", POL, M_LINES,
     M_LINES.replace("apart.update(", "markers.update("), GL_EVERY),
    ("the line that counts more Resources past the colon may hide a grant of every action", POL, M_MORE,
     M_MORE.replace("apart.add(", "markers.add("), [GLT(GL_RESOLVE)]),
    ("every line may hide a grant of every action", POL, GL_HIDING,
     "    markers |= apart\n    if hiding is not None:\n        hiding.update(markers)\n", GL_EVERY),
    ("no line may hide a grant of every action", POL, "        hiding.update(markers)\n", "        pass\n", GL_CONTROLS),
    ("the lines are told apart by their words", POL, "        hiding.update(markers)\n",
     '        hiding.update(m for m in markers if not m.startswith(("Deny statements not subtracted: ",'
     ' "permissions boundary not evaluated", "S3 Resource ")))\n', [GLT(GL_WORDS)]),
    ("the lines held from an earlier read or a record do not count for admin_wildcard", AWS, GL_ADMIN,
     '"admin_not_evaluated": sorted(hiding)}', [GLT(GL_GROUPS), GLT(GL_RECORD)]),
    ("a change record that cannot be ordered does not count for admin_wildcard", AWS, GL_ADMIN,
     '"admin_not_evaluated": sorted(hiding | set(kept))}', [GLT(GL_RECORD)]),
    ("a list kept from an earlier read does not count for admin_wildcard", AWS, GL_ADMIN,
     '"admin_not_evaluated": sorted(hiding | (held - set(kept)))}', [GLT(GL_GROUPS)]),
    ("admin_wildcard reads every line of not_evaluated, as before slice 6o", SCHEMA, GL_READS, "            pass\n",
     [GLT(GL_ROLE), GLT(GL_ASK), GLT(GL_USER), GLT(GL_PATH), GLT(GL_OLD)]),
    ("an entity written before slice 6o reads as one whose lines grant nothing", SCHEMA, GL_READS,
     GL_READS + '        else:\n            attrs = {**attrs, "not_evaluated": []}\n', [GLT(GL_OLD)]),
    ("a list of lines that is not a list is read as one", SCHEMA, GL_LIST,
     "        if attrs.get(ADMIN_LINES) is not None:\n", [GLT(GL_OLD)]),
    # Review of slice 6o.
    ("a Deny statement written with NotAction may hide a grant of every action", POL,
     '            if st.get("Effect") == "Deny":\n                deny_refs.append(where)\n                continue\n',
     '            if st.get("Effect") == "Deny" and not ("NotAction" in st or "NotResource" in st):\n'
     '                deny_refs.append(where)\n                continue\n'
     '            if st.get("Effect") == "Deny":\n'
     '                markers.add(f"{where}: NotAction/NotResource not evaluated")\n                continue\n',
     [GLT(GL_RESOLVE), GLT(GL_ROLE), GLT(GL_ASK), GLT(GL_PATH)]),
    ("a role or user written before slice 6o is given its lines only when something else changed", AWS,
     "    if any(a.get(k) != v for k, v in derived.items()):",
     '    if any(a.get(k) != v for k, v in derived.items() if k != "admin_not_evaluated"):', [GLT(GL_UPGRADE)]),
    ("a user list kept from an earlier read does not count for admin_wildcard", AWS,
     '    held = set(kept) | {m["text"] for m in a.get("change_markers") or []}',
     '    held = {k for k in kept if k.startswith("IAM groups")} | {m["text"] for m in a.get("change_markers") or []}',
     [GLT(GL_USERS)]),
    ("a role's admin_not_evaluated is not an attr a query can name", SCHEMA,
     '"not_evaluated",\n                                     "admin_not_evaluated",\n                                     "trust_subjects"',
     '"not_evaluated",\n                                     "trust_subjects"', [T(UNK_TABLE, UNK)]),
    ("a user's admin_not_evaluated is not an attr a query can name", SCHEMA,
     '"admin_not_evaluated",\n                                     "permissions_boundary")),',
     '"permissions_boundary")),', [T(UNK_TABLE, UNK)]),
]

# Slice 10b: what ask says of a Google Cloud allow policy that could not be read (the mark
# policy_unread, the list unread_policies and its line), four more privileged roles, and a key's
# disabled flag.
GU = "tests/test_v2_gcp_unread.py"
GU_MARK = "test_a_bucket_and_a_service_account_say_whether_their_own_policy_could_not_be_read"
GU_FIRST = "test_ask_on_a_first_read_that_could_not_read_a_policy_names_it_and_exits_2"
GU_KEPT = "test_ask_on_grants_kept_from_an_earlier_read_names_the_policy_and_a_later_read_takes_the_note_away"
GU_ONLY = "test_ask_names_a_policy_not_read_for_a_walk_over_has_role_or_a_query_that_can_reach_a_principal_only"
GU_ACCOUNT = "test_ask_names_a_service_account_whose_policy_could_not_be_read_and_not_one_whose_keys_could_not"
GU_NARROW = "test_neither_the_filter_nor_the_type_a_walk_ends_at_narrows_the_note_and_its_order_is_fixed"
GU_NO_MARK = "test_a_resource_with_no_mark_is_named_as_not_known_and_never_reads_as_read"
GU_HOSTILE = "test_a_hostile_or_a_long_name_cannot_forge_a_line_or_push_the_notes_words_out"
GU_CONSOLE = "test_the_consoles_question_box_gives_the_note_and_the_exit_code_that_ask_gives"
GU_MCP = "test_the_mcp_servers_ask_gives_the_note_the_status_and_the_list_of_policies_not_read"
GU_API = "test_the_http_api_answers_no_question_and_its_findings_name_each_policy_not_read"
GU_DISABLED = "test_a_disabled_user_managed_key_still_counts_and_each_note_says_live_or_disabled"
GU_FLAG = "test_a_key_with_no_flag_or_a_flag_of_another_form_is_not_known_never_live_or_disabled"
GU_EXPORT = "test_the_export_keeps_each_keys_disabled_flag_and_writes_false_where_gcloud_gave_none"
GU_GUIDE = "test_the_guide_says_what_ask_does_with_a_policy_not_read_and_that_a_disabled_key_counts"
# The tests of the review of 2026-12-15 (their mutants stand after the slice's own, below).
GU_ORDER = "test_the_note_of_a_policy_stands_after_the_sources_and_before_the_groups_and_the_lists_in_ask_and_the_question_box"
GU_PAGE = "test_the_consoles_entity_page_shows_the_mark_and_says_not_known_of_an_entity_without_one"
GU_LIVE = "test_live_says_only_that_a_key_is_not_disabled_whatever_its_times_or_its_account_a_known_limit"
GU_COND = "test_a_filter_on_conditions_reads_a_policy_not_read_as_one_with_no_condition_a_known_limit"
GU_MEMBER = "test_ask_lists_a_pool_or_a_deleted_member_and_names_a_policy_that_binds_a_form_not_read"
GU_SA_MARK = '        attrs[sid]["policy_unread"] = _error(e["policy"])\n'
GU_BUCKET_MARK = '        attrs[bid]["policy_unread"] = _error(e["policy"])\n'
GU_WHEN = '    if BOUND_TYPE not in reach and not any(s["edge"] == POLICY_EDGE for s in q["related"]):\n'
GU_TYPES = 'POLICY_TYPES = ("gcp_bucket", "gcp_service_account")\n# The edge'
GU_IF_MARK = "            if mark is not False:\n"
GU_LINE = '        held += [_policy_line(u) for u in result["unread_policies"]]\n'
GU_NAMED = "    return f\"{POLICY_TYPES[etype]} {_named(eid.split(':', 2)[2])}\"\n"
GU_STATE = "        return DISABLED if flag else LIVE\n"
GU_KEPT_KEYS = '    return [{"disabled": False, **_keep(k, GCP_KEY_KEYS)} for k in data]\n'
GU_NEW_ROLES = {"Workload Identity User": "roles/iam.workloadIdentityUser",
                "Organization Administrator": "roles/resourcemanager.organizationAdmin",
                "Folder Admin": "roles/resourcemanager.folderAdmin",
                "Service Account Admin": "roles/iam.serviceAccountAdmin"}


def GUT(name):
    return f"{GU}::{name}"


GU_ASKED = [GUT(GU_FIRST), GUT(GU_KEPT), GUT(GU_ONLY), GUT(GU_ACCOUNT), GUT(GU_NARROW), GUT(GU_NO_MARK), GUT(GU_HOSTILE)]

MUTANTS += [
    # The mark the collector writes.
    ("a service account whose policy could not be read carries no mark", GCC, GU_SA_MARK,
     '        attrs[sid]["policy_unread"] = False\n', [GUT(GU_MARK), GUT(GU_ACCOUNT)]),
    ("a bucket whose policy could not be read carries no mark", GCC, GU_BUCKET_MARK,
     '        attrs[bid]["policy_unread"] = False\n', [GUT(GU_MARK), GUT(GU_FIRST), GUT(GU_KEPT), GUT(GU_CONSOLE), GUT(GU_MCP)]),
    ("keys that could not be read mark the policy as not read", GCC, GU_SA_MARK,
     '        attrs[sid]["policy_unread"] = _error(e["policy"]) or _error(e["keys"])\n', [GUT(GU_MARK), GUT(GU_ACCOUNT)]),
    ("a bucket whose policy was read carries no False", GCC, GU_BUCKET_MARK,
     '        attrs[bid]["policy_unread"] = _error(e["policy"]) or None\n', [GUT(GU_MARK), GUT(GU_FIRST), GUT(GU_ONLY)]),
    ("a service account whose policy was read carries no False", GCC, GU_SA_MARK,
     '        attrs[sid]["policy_unread"] = _error(e["policy"]) or None\n', [GUT(GU_MARK), GUT(GU_ACCOUNT)]),
    ("a bucket's policy_unread is not an attr a query can name", SCHEMA,
     '("name", "sensitive", "public_roles", "policy_unread", "conditions",', '("name", "sensitive", "public_roles", "conditions",',
     [GUT(GU_MARK), GCT(GC_PAIRS)]),
    ("a service account's policy_unread is not an attr a query can name", SCHEMA,
     '"user_managed_keys", "policy_unread", "conditions", "not_evaluated")),', '"user_managed_keys", "conditions", "not_evaluated")),',
     [GUT(GU_MARK), GCT(GC_PAIRS)]),
    ("a bucket with no policy_unread mark is known to a filter", SCHEMA, '    ("gcp_bucket", "policy_unread"): None,\n', "",
     [f"{GC_UNKNOWN}[gcp_bucket.policy_unread]", T(UNK_TABLE, UNK), GUT(GU_MARK), GUT(GU_NO_MARK), GCT(GC_PAIRS),
      GUT(GU_PAGE)]),
    ("a service account with no policy_unread mark is known to a filter", SCHEMA,
     '    ("gcp_service_account", "policy_unread"): None,\n', "",
     [f"{GC_UNKNOWN}[gcp_service_account.policy_unread]", T(UNK_TABLE, UNK), GUT(GU_MARK), GCT(GC_PAIRS), GUT(GU_PAGE)]),
    # ask: when a policy that could not be read is named, and which.
    ("ask names no policy that could not be read", ASKS, '            "unread_policies": unread_policies(store, q),\n',
     '            "unread_policies": [],\n', GU_ASKED + [GUT(GU_CONSOLE), GUT(GU_MCP)]),
    ("a query that can reach a principal and walks no grant names no policy", ASKS, GU_WHEN,
     '    if not any(s["edge"] == POLICY_EDGE for s in q["related"]):\n', [GUT(GU_ONLY), GUT(GU_HOSTILE),
                                                                          f"{MF}::{MF_MARK}"]),
    ("a walk over has_role that reaches no principal names no policy", ASKS, GU_WHEN, "    if BOUND_TYPE not in reach:\n",
     [GUT(GU_ONLY), f"{MF}::{MF_MARK}"]),
    ("only the find type counts as reaching a principal", ASKS,
     '    reach = {q["find"]} | {t for _, _, far in _steps(q) for t in far}\n', '    reach = {q["find"]}\n',
     [GUT(GU_ONLY), f"{MF}::{MF_MARK}"]),
    ("a query that walks no grant and reaches no principal names a policy", ASKS, GU_WHEN, "    if False:\n",
     [GUT(GU_ONLY), f"{MF}::{MF_MARK}"]),
    ("a service account's policy is not one that ask names", ASKS, GU_TYPES, 'POLICY_TYPES = ("gcp_bucket",)\n# The edge',
     [GUT(GU_ACCOUNT), GUT(GU_NARROW), GUT(GU_MARK)]),
    ("a bucket's policy is not one that ask names", ASKS, GU_TYPES, 'POLICY_TYPES = ("gcp_service_account",)\n# The edge',
     [GUT(GU_FIRST), GUT(GU_KEPT), GUT(GU_MARK)]),
    ("the service accounts are named before the buckets", ASKS, GU_TYPES,
     'POLICY_TYPES = ("gcp_service_account", "gcp_bucket")\n# The edge', [GUT(GU_NARROW), GUT(GU_MARK)]),
    ("a resource with no mark reads as one whose policy was read", ASKS, GU_IF_MARK, "            if mark is True:\n",
     [GUT(GU_NO_MARK)]),
    ("a mark of 0 reads as False", ASKS, GU_IF_MARK, "            if mark != False:\n", [GUT(GU_NO_MARK)]),
    ("a resource with no mark is said to have a policy that could not be read", ASKS,
     '"policy_unread": True if mark is True else None})', '"policy_unread": True})', [GUT(GU_NO_MARK)]),
    ("the type a walk ends at narrows the note", ASKS, GU_IF_MARK, "            if mark is not False and etype in reach:\n",
     [GUT(GU_NARROW), GUT(GU_ONLY)]),
    ("the filter narrows the note", ASKS, GU_IF_MARK,
     '            if mark is not False and (etype != q["find"] or unknown(q, e["attrs"]) is not None):\n', [GUT(GU_NARROW)]),
    # The line, in the command and in the console.
    ("ask prints no line for a policy that could not be read", CLI, GU_LINE, "",
     GU_ASKED + [GUT(GU_CONSOLE), GUT(GU_MCP)]),
    ("a resource with no mark gets the line of a read that failed", CLI, '    if u["policy_unread"] is None:\n', "    if False:\n",
     [GUT(GU_NO_MARK)]),
    ("a resource whose read failed gets the line of one with no mark", CLI, '    if u["policy_unread"] is None:\n',
     "    if True:\n", [GUT(GU_FIRST), GUT(GU_ACCOUNT)]),
    ("the line for a policy not read does not say that a grant may be kept", CLI,
     '            " who holds a role on it, and may list a grant kept from an earlier read")\n',
     '            " who holds a role on it")\n', [GUT(GU_KEPT), GUT(GU_HOSTILE)]),
    ("the question box gives no line for a policy that could not be read", COA,
     '    held += [_policy_line(u) for u in result["unread_policies"]]\n', "",
     [GUT(GU_CONSOLE)]),
    ("a name in the line is written as it came, not quoted and not cut", GCC, GU_NAMED,
     "    return f\"{POLICY_TYPES[etype]} {eid.split(':', 2)[2]}\"\n", [GUT(GU_HOSTILE)]),
    ("a resource is named by its whole entity ID", GCC, GU_NAMED,
     "    return f\"{POLICY_TYPES[etype]} {_named(eid)}\"\n", [GUT(GU_FIRST), GUT(GU_ACCOUNT)]),
    ("a name of 3,000 plain letters is written whole", GCC, 'PLAIN = re.compile(r"[a-z0-9@._-]{1,300}")\n',
     'PLAIN = re.compile(r"[a-z0-9@._-]{1,3000}")\n', [GUT(GU_HOSTILE)]),
    ("a service account is named as a bucket", GCC, '"gcp_service_account": "service account"}',
     '"gcp_service_account": "bucket"}', [GUT(GU_ACCOUNT), GUT(GU_NARROW)]),
    # The HTTP API runs no query; its findings name the policy.
    ("a policy that could not be read is not named in the findings the API gives", GCC,
     '        notes[rid].append(f"its allow policy: not read ({_code(part)}); the model keeps the grants it last read{more}")\n',
     "", [GUT(GU_API)]),
    ("the API takes a path named ask", APS, 'ENDPOINTS = {"findings": FINDINGS_PARAMS, "paths": FINDINGS_PARAMS, "sources": {}}',
     'ENDPOINTS = {"findings": FINDINGS_PARAMS, "paths": FINDINGS_PARAMS, "sources": {}, "ask": {}}', [GUT(GU_API)]),
    # A key's disabled flag.
    ("a disabled user-managed key does not count", GCC, '        elif k["keyType"] == "USER_MANAGED":\n',
     '        elif k["keyType"] == "USER_MANAGED" and k.get("disabled") is not True:\n', [GUT(GU_DISABLED), GCT(GC_FIX)]),
    ("a disabled key reads as live", GCC, GU_STATE, "        return LIVE\n",
     [GUT(GU_DISABLED), GUT(GU_EXPORT), GCT(GC_FIX), GUT(GU_LIVE)]),
    ("a live key reads as disabled", GCC, GU_STATE, "        return DISABLED\n",
     [GUT(GU_DISABLED), GUT(GU_FLAG), GUT(GU_EXPORT), GCT(GC_FIX), GUT(GU_LIVE)]),
    ("a key with no flag reads as live", GCC, '    if "disabled" not in key:\n        return NO_FLAG\n',
     '    if "disabled" not in key:\n        return LIVE\n', [GUT(GU_FLAG), GCT(GC_KEY)]),
    ("a key with no flag reads as disabled", GCC, '    if "disabled" not in key:\n        return NO_FLAG\n',
     '    if "disabled" not in key:\n        return DISABLED\n', [GUT(GU_FLAG), GCT(GC_KEY)]),
    ("a flag of 1 or 0 reads as true or false", GCC, "    if isinstance(flag, bool):\n" + GU_STATE,
     "    if flag in (True, False):\n" + GU_STATE, [GUT(GU_FLAG)]),
    ("a flag of another form is written as it came", GCC, "disabled {_shown(flag, 20)} is not a value the collector reads",
     "disabled {flag} is not a value the collector reads", [GUT(GU_FLAG)]),
    ("a key's line does not say whether it is live or disabled", GCC, " ({_state(k)}), valid from", ", valid from",
     [GUT(GU_DISABLED), GUT(GU_FLAG), GUT(GU_EXPORT), GCT(GC_FIX), GCT(GC_KEY), GCT(GC_HOSTILE)]),
    ("the export drops a key's disabled flag", EXPORT,
     'GCP_KEY_KEYS = ("name", "keyType", "validAfterTime", "validBeforeTime", "disabled")',
     'GCP_KEY_KEYS = ("name", "keyType", "validAfterTime", "validBeforeTime")', [GUT(GU_EXPORT), GCT(GC_ROUND)]),
    ("the export writes no flag where gcloud gave none", EXPORT, GU_KEPT_KEYS,
     "    return [_keep(k, GCP_KEY_KEYS) for k in data]\n", [GUT(GU_EXPORT)]),
    ("the export writes false over the flag gcloud gave", EXPORT, GU_KEPT_KEYS,
     '    return [{**_keep(k, GCP_KEY_KEYS), "disabled": False} for k in data]\n', [GUT(GU_EXPORT), GCT(GC_ROUND)]),
    # The documents.
    ("the guide says that ask exits 0 on a policy not read", GUIDE, "  read, and exits 2. It names every one,",
     "  read, and exits 0. It names every one,", [GUT(GU_GUIDE)]),
    ("the console's words say that a disabled key does not count", COG, "still counts, since it can be enabled again",
     "does not count", [GUT(GU_GUIDE)]),
    ("the guide leaves Service Account Admin out of its table", GUIDE,
     "| `roles/iam.serviceAccountAdmin` | it can set a service account's allow policy, and so let itself act as the account |\n",
     "", [GCT(GC_GUIDE)]),
    ("the changelog does not name the mark", "CHANGELOG.md", "`policy_unread`", "a mark", [GUT(GU_GUIDE)]),
]
# The four roles that joined the privileged list.
MUTANTS += [(f"{title} is not privileged", GCC, f'    "{role}": "it can', f'    "{role}-x": "it can',
             [GCT(GC_PRIV), GCT(GC_GUIDE)]) for title, role in GU_NEW_ROLES.items()]

# The review of slice 10b (2026-12-15). One fault: a policy part that names an error beside its
# bindings was read as a policy that was read. Controls that no test held: where the note of a
# policy stands among the other notes, in ask and in the question box; the words of the MCP tool;
# what the entity page shows of the mark; and what the guide says of "live" and of two gaps that
# are choices the plan has not made.
GU_BOX_LINE = '    held += [_policy_line(u) for u in result["unread_policies"]]\n'


def GU_REST(pad):
    """The lines that follow the note of a policy in ask (cli.py) and in the question box
    (ui/app.py): the notes of the groups (slice 5) and of the lists (slice 3c)."""
    return (f'{pad}held += [f"the members of the group {{_group_name(u)}} could not be read in the last snapshot, and"\n'
            f'{pad}         + (" whether it holds a privileged role is not known, so the answer may leave out who holds a role"\n'
            f'{pad}            " through it" if u["roles"] is None else\n'
            f'{pad}            f" it holds {{\', \'.join(u[\'roles\'])}}, so the answer may leave out who holds them through it")\n'
            f'{pad}         for u in result["unread_members"]]\n'
            f'{pad}held += [f"the {{PARTS[u[\'part\']]}} of {{_repository_name(store, u[\'repository\'])}} could not be read in the"\n'
            f'{pad}         " last snapshot, so the answer may leave some out" for u in result["unread_lists"]]\n')


MUTANTS += [
    ("a policy part that names an error beside its bindings is read as a policy", GCC,
     '    need("Error" not in policy, "gcp", f"{what} names an error beside its bindings")\n', "",
     GC_CASES("the-projects-policy-an-error-with-bindings", "a-service-accounts-policy-an-error-with-bindings",
              "a-buckets-policy-an-error-with-bindings")),
    ("ask prints the note of a policy before the notes of the sources", CLI, GU_LINE,
     '        held[0:0] = [_policy_line(u) for u in result["unread_policies"]]\n', [GUT(GU_ORDER)]),
    ("ask prints the note of a policy after the notes of the groups and the lists", CLI, GU_LINE + GU_REST(" " * 8),
     GU_REST(" " * 8) + GU_LINE, [GUT(GU_ORDER)]),
    ("the question box gives the note of a policy before the notes of the sources", COA, GU_BOX_LINE,
     '    held[0:0] = [_policy_line(u) for u in result["unread_policies"]]\n', [GUT(GU_ORDER)]),
    ("the question box gives the note of a policy after the notes of the groups and the lists", COA,
     GU_BOX_LINE + GU_REST(" " * 4), GU_REST(" " * 4) + GU_BOX_LINE, [GUT(GU_ORDER)]),
    ("the MCP tool's words do not name a policy that could not be read", MCS,
     "a list it reads or an allow policy it rests on could not be read", "a list it reads could not be read", [GUT(GU_MCP)]),
    ("the console's words do not say that a key's state may be not known", COG,
     "or disabled, or that this is not known when the snapshot's file holds no flag for the key.", "or disabled.",
     [GUT(GU_GUIDE)]),
    ("the guide says that a key past its end time is not called live", GUIDE, "is\n  still called live.",
     "is\n  not called live.", [GUT(GU_LIVE)]),
    ("the guide says that ask exits 2 for a filter on conditions of a policy not read", GUIDE,
     "`ask` lists each\n  with exit 0 for a question about entities with no condition.",
     "`ask` lists each\n  with exit 2 for a question about entities with no condition.", [GUT(GU_COND)]),
    ("the guide says that ask exits 0 for a policy that binds a member of a form the collector does not read", GUIDE,
     "  member of a form the collector does not read, and exits 2.", "  member of a form the collector does not read, and exits 0.",
     [GUT(GU_MEMBER)]),
]

# Slice 8n: a model that holds an IAM change record dated later than the clock. While it holds an
# applied one, aws.state reads NOT CURRENT with the record's time, its facts and those of
# aws.cloudtrail count as stale, and the reads that rest on them exit 2. Nothing is rewritten.
FC = "tests/test_v2_future_change.py"
FC_PROBE = "test_a_model_holding_an_applied_change_record_dated_later_than_now_reads_aws_state_not_current"
FC_MARGIN = "test_a_record_one_second_past_the_margin_counts_and_one_at_the_margin_does_not"
FC_STALE = "test_its_facts_and_those_of_aws_cloudtrail_count_as_stale_and_the_facts_of_other_sources_do_not"
FC_NOTE = "test_a_finding_on_its_facts_says_stale_and_the_same_finding_under_the_control_does_not"
FC_READS = "test_the_reads_that_rest_on_its_facts_exit_2_and_the_reads_that_do_not_exit_as_before"
FC_JSON = "test_the_json_names_the_records_time_and_the_state_of_a_time_later_than_now"
FC_REWRITE = "test_nothing_is_rewritten_and_aws_state_reads_as_it_did_once_the_clock_passes_the_record"
FC_PENDING = "test_a_record_held_for_a_role_the_model_lacks_counts_once_a_snapshot_brings_the_role"
FC_UNORDERED = "test_a_record_that_could_not_be_ordered_marks_its_role_and_leaves_the_source_current"
FC_ORDER = "test_a_failed_run_and_a_snapshot_dated_later_than_now_are_named_first_and_the_record_before_stale"
FC_CONSOLE = "test_the_console_names_the_record_and_its_time_and_not_a_snapshot"
FC_DOCS = "test_the_guide_and_the_changelog_say_what_such_a_model_reads_and_how_it_is_mended"
FC_ODD = "test_a_record_time_not_in_the_form_the_code_writes_counts_and_is_shown_escaped"
FC_QUERY = "\"SELECT time FROM model_changes WHERE status='applied' AND typeof(time)='text'\""
FC_BRANCH = "    elif change is not None:\n        # Slice 8n"
FC_STALE_CHECK = "        if self.change_later_than_now(collector, now) is not None:\n            return True"


def FCT(name):
    return f"{FC}::{name}"


FC_LINE = [FCT(FC_PROBE), FCT(FC_MARGIN), FCT(FC_READS), FCT(FC_REWRITE), FCT(FC_PENDING), FCT(FC_UNORDERED),
           FCT(FC_ORDER)]
MUTANTS += [
    # The one place that decides: the store.
    ("no collector holds a change record dated later than now", STORE_PY,
     '        if collector != "aws.state":\n            return None\n', "        if True:\n            return None\n",
     FC_LINE + [FCT(FC_STALE), FCT(FC_NOTE), FCT(FC_JSON), FCT(FC_CONSOLE)]),
    ("a record held for a role the model lacks counts", STORE_PY, FC_QUERY,
     FC_QUERY.replace("status='applied'", "status IN ('applied', 'pending')"), [FCT(FC_PENDING)]),
    ("a record that could not be ordered counts", STORE_PY, FC_QUERY,
     FC_QUERY.replace("status='applied'", "status IN ('applied', 'not_evaluated')"), [FCT(FC_UNORDERED)]),
    ("the oldest applied record is read, not the newest", STORE_PY, '" AND time GLOB ? ORDER BY time DESC LIMIT 1"',
     '" AND time GLOB ? ORDER BY time ASC LIMIT 1"',
     [FCT(FC_PROBE), FCT(FC_READS)]),
    ("a record later than now by less than the margin counts", STORE_PY,
     "            if newest is not None and later_than_now(newest[0], now):\n",
     "            if newest is not None and seconds_between(now, newest[0]) > 0:\n",
     [FCT(FC_PROBE), FCT(FC_MARGIN), FCT(FC_REWRITE)]),
    ("a record time not in the form the code writes does not count", STORE_PY,
     "        if odd is not None:\n            return odd[0]\n", "        if False:\n            return odd[0]\n", [FCT(FC_ODD)]),
    ("a record time of a month that does not exist ends the command", STORE_PY,
     "        except ValueError:  # the form of a time", "        except OverflowError:  # the form of a time", [FCT(FC_ODD)]),
    ("a record time of a month that does not exist reads as current", STORE_PY,
     "        except ValueError:  # the form of a time, with a month or an hour that does not exist\n            return newest[0]\n",
     "        except ValueError:  # the form of a time, with a month or an hour that does not exist\n            return None\n",
     [FCT(FC_ODD)]),
    ("every record time counts as one in the form the code writes", STORE_PY, 'TIME_GLOB = "', 'TIME_GLOB = "*"  # "',
     [FCT(FC_ODD)]),
    ("the facts of aws.state are not stale while the model holds such a record", STORE_PY, FC_STALE_CHECK,
     "        if False:\n            return True", [FCT(FC_STALE), FCT(FC_NOTE)]),
    ("the facts of aws.cloudtrail are not stale while the model holds such a record", STORE_PY, FC_STALE_CHECK,
     FC_STALE_CHECK.replace("(collector, now)", "(fact[\"source\"], now)"), [FCT(FC_STALE)]),
    # The line and the verdict.
    ("a source whose model holds such a record reads as if it held none", REN, FC_BRANCH,
     "    elif False:\n        # Slice 8n", FC_LINE),
    ("a source whose model holds such a record counts as current", REN,
     '" is rebuilt by ingesting into a new database file."), False', '" is rebuilt by ingesting into a new database file."), True',
     [FCT(FC_PROBE), FCT(FC_READS)]),
    ("the record's line does not name its time", REN, "applied to its facts is dated {term(change, 64)},",
     "applied to its facts is dated later,", [FCT(FC_PROBE)]),
    ("the record's time is printed as the file holds it", REN, "applied to its facts is dated {term(change, 64)},",
     "applied to its facts is dated {change},", [FCT(FC_ODD)]),
    ("the record's line says that a snapshot was dated wrongly", REN, "or the record was dated wrongly, in which case the model",
     "or the snapshot was dated wrongly, in which case the model", [FCT(FC_PROBE)]),
    ("not_current reads no change record", REN, "                                  store.change_later_than_now(source, now))\n",
     "                                  None)\n", [FCT(FC_PROBE), FCT(FC_READS)]),
    ("the sources' lines read no change record", REN,
     "                                          store.change_later_than_now(name, now))[0])\n",
     "                                          None)[0])\n", [FCT(FC_PROBE), FCT(FC_REWRITE)]),
    ("the record's line is given in place of a failed run's", REN,
     '    elif s["status"] != "ok":\n        return (f"source {name}: FAILED',
     '    elif s["status"] != "ok" and change is None:\n        return (f"source {name}: FAILED', [FCT(FC_ORDER)]),
    ("the record's line is given in place of a snapshot's dated later than now", REN,
     '    elif later_than_now(s["last_success"], now):\n',
     '    elif later_than_now(s["last_success"], now) and change is None:\n', [FCT(FC_ORDER)]),
    ("a source past its period with such a record reads STALE", REN, FC_BRANCH,
     '    elif change is not None and seconds_between(s["last_success"], now) <= period:\n        # Slice 8n',
     [FCT(FC_ORDER)]),
    # The JSON.
    ("the JSON's state of a failed source with such a record is later_than_now", RENDER,
     '    if s["status"] != "ok":\n        return "failed"\n',
     '    if s["status"] != "ok" and change is None:\n        return "failed"\n', [FCT(FC_ORDER)]),
    ("the JSON calls a source whose model holds such a record current", RENDER,
     '    if change is not None:\n        return "later_than_now"\n', '    if False:\n        return "later_than_now"\n',
     [FCT(FC_JSON)]),
    ("the JSON's state reads no change record", MACH, "    state = render.source_state(s, now, period, change)\n",
     "    state = render.source_state(s, now, period)\n", [FCT(FC_JSON)]),
    ("the JSON leaves out the record's time", MACH, '        "change_later_than_now": change,\n',
     '        "change_later_than_now": None,\n', [FCT(FC_JSON)]),
    # The console.
    ("the console reads no change record", COA, "        change = store.change_later_than_now(name, now)\n",
     "        change = None\n", [FCT(FC_CONSOLE)]),
    ("the console calls a source whose model holds such a record stale", COA,
     '        elif change is not None:\n            state = "not current"', '        elif False:\n            state = "not current"',
     [FCT(FC_CONSOLE)]),
    ("the console shows the record's time as the file holds it", COA, "is dated {clean(change, 64)}, {FUTURE_MARGIN_TEXT}",
     "is dated {change}, {FUTURE_MARGIN_TEXT}", [FCT(FC_ODD)]),
    ("the console's words for such a record name a snapshot", COA, 'or the record was dated wrongly.")',
     'or the snapshot was dated wrongly.")', [FCT(FC_CONSOLE)]),
    ("the console's summary names only a snapshot", COA, '"hold a snapshot or a change record dated later than now"',
     '"hold a snapshot dated later than now"', [FCT(FC_CONSOLE), COT(CO_PERIOD)]),
    # The documents.
    ("findings --help does not name a change record dated later than now", CLI,
     '" was refused as a conflict, the model holds an IAM change record applied to it and dated later than"\n'
     '                " now, or its last snapshot', '" was refused as a conflict, or its last snapshot', [FCT(FC_DOCS)]),
    ("the guide says that the reads exit 0", GUIDE, "`ingest` of an AWS snapshot exit 2.", "`ingest` of an AWS snapshot exit 0.",
     [FCT(FC_DOCS)]),
    ("the guide does not say that nothing is rewritten", GUIDE, " Nothing in the model is rewritten: from 10 minutes before",
     " From 10 minutes before", [FCT(FC_DOCS)]),
    ("the guide says it of every source", GUIDE, "snapshot is dated later than the clock, or, for `aws.state`, the model holds",
     "snapshot is dated later than the clock, or, for every source, the model holds", [FCT(FC_DOCS)]),
    ("the guide says that a record that could not be ordered makes the source not current", GUIDE,
     "or a record that names no policy) does not make `aws.state`", "or a record that names no policy) makes `aws.state`",
     [FCT(FC_DOCS)]),
    ("the guide does not name the field of the record's time", GUIDE, "| `change_later_than_now` | source |",
     "| `change_at` | source |", ["tests/test_v2_forward.py::test_the_guide_names_each_field_of_a_line"]),
    ("the changelog says the source reads STALE", "CHANGELOG.md", "`aws.state` reads `NOT CURRENT` with the record's time",
     "`aws.state` reads `STALE` with the record's time", [FCT(FC_DOCS)]),
]

# The review of slice 8n (2026-12-15): a time of the form ts() writes that is no time counts wherever it
# sorts; a value that is not text counts and reaches every reader as text; a long time is cut; an odd time on a
# record not applied does not count; the console names a snapshot dated later than now before the record; and the
# journal is read once for each state of it, not once for each fact.
FC_NO_TIME = "test_a_time_in_the_form_the_code_writes_that_is_no_time_counts_wherever_it_sorts"
FC_BLOB = "test_a_record_time_that_is_not_text_counts_and_every_reader_gets_text"
FC_CUT = "test_a_long_record_time_is_cut_in_the_line_and_on_the_console"
FC_NOT_APPLIED = "test_an_odd_time_on_a_record_not_applied_does_not_count_and_the_newest_odd_time_is_named"
FC_CONSOLE_ORDER = "test_the_console_names_a_snapshot_dated_later_than_now_before_the_record"
FC_ONCE = "test_the_journal_is_read_once_for_each_state_of_it_however_many_facts_ask"
FC_ODD_QUERY = ("\"SELECT CASE typeof(time) WHEN 'text' THEN time ELSE quote(time) END FROM model_changes\"\n"
                "                              \" WHERE status='applied' AND (typeof(time) != 'text' OR NOT time GLOB ?)\"\n"
                "                              \" ORDER BY time DESC LIMIT 1\"")
FC_NO_TIME_QUERY = "\"SELECT DISTINCT time FROM model_changes WHERE status='applied' AND time GLOB ?\""
FC_KEY = ('        key = (now, getattr(self, "_journal_writes", 0), self.db.execute("PRAGMA data_version").fetchone()[0])\n')
MUTANTS += [
    ("a time of the form that is no time counts only where it sorts last", STORE_PY,
     "                parse_ts(value)\n            except ValueError:\n                return value\n",
     "                parse_ts(value)\n            except ValueError:\n                pass\n", [FCT(FC_NO_TIME)]),
    ("every time of the form past the 28th counts", STORE_PY,
     "                parse_ts(value)\n            except ValueError:\n                return value\n",
     "                return value\n            except ValueError:\n                return value\n", [FCT(FC_NO_TIME)]),
    ("a time of year 0000 is not looked for", STORE_PY, "(substr(time, 1, 4) = '0000' OR substr(time, 6, 2)",
     "(substr(time, 1, 4) = '-' OR substr(time, 6, 2)", [FCT(FC_NO_TIME)]),
    ("a time whose month is out of range is not looked for", STORE_PY, "substr(time, 6, 2) NOT BETWEEN '01' AND '12'",
     "substr(time, 6, 2) NOT BETWEEN '00' AND '13'", [FCT(FC_NO_TIME)]),
    ("a time whose day is past the end of its month is not looked for", STORE_PY,
     "substr(time, 9, 2) NOT BETWEEN '01' AND '28'", "substr(time, 9, 2) NOT BETWEEN '01' AND '31'", [FCT(FC_NO_TIME)]),
    ("a time whose day is 00 is not looked for", STORE_PY,
     "substr(time, 9, 2) NOT BETWEEN '01' AND '28'", "substr(time, 9, 2) NOT BETWEEN '00' AND '28'", [FCT(FC_NO_TIME)]),
    ("a time whose hour is 24 is not looked for", STORE_PY, "substr(time, 12, 2) > '23'", "substr(time, 12, 2) > '24'",
     [FCT(FC_NO_TIME)]),
    ("a time whose minute is 60 is not looked for", STORE_PY, "substr(time, 15, 2) > '59'", "substr(time, 15, 2) > '60'",
     [FCT(FC_NO_TIME)]),
    ("a time whose second is 60 is not looked for", STORE_PY, "substr(time, 18, 2) > '59'", "substr(time, 18, 2) > '60'",
     [FCT(FC_NO_TIME)]),
    ("a time of the form that is no time counts on a record not applied", STORE_PY, FC_NO_TIME_QUERY,
     FC_NO_TIME_QUERY.replace("status='applied' AND ", ""), [FCT(FC_NOT_APPLIED)]),
    ("an odd time counts on a record not applied", STORE_PY, FC_ODD_QUERY,
     FC_ODD_QUERY.replace("WHERE status='applied' AND (", "WHERE ("), [FCT(FC_NOT_APPLIED)]),
    ("the oldest odd time is named", STORE_PY, FC_ODD_QUERY, FC_ODD_QUERY.replace("time DESC", "time ASC"),
     [FCT(FC_NOT_APPLIED)]),
    ("a value that is not text but spells a time is not looked for", STORE_PY, FC_ODD_QUERY,
     FC_ODD_QUERY.replace("(typeof(time) != 'text' OR NOT time GLOB ?)", "(NOT time GLOB ?)"), [FCT(FC_BLOB)]),
    ("a value that is not text reaches the readers as it is", STORE_PY, FC_ODD_QUERY,
     FC_ODD_QUERY.replace("CASE typeof(time) WHEN 'text' THEN time ELSE quote(time) END", "time"), [FCT(FC_BLOB)]),
    ("the newest record may be a value that is not text", STORE_PY, FC_QUERY, FC_QUERY.replace(" AND typeof(time)='text'", ""),
     [FCT(FC_BLOB)]),
    ("the line shows a long time whole", REN, "applied to its facts is dated {term(change, 64)},",
     "applied to its facts is dated {term(change, 500)},", [FCT(FC_CUT)]),
    ("the console shows a long time whole", COA, "is dated {clean(change, 64)}, {FUTURE_MARGIN_TEXT}",
     "is dated {clean(change, 500)}, {FUTURE_MARGIN_TEXT}", [FCT(FC_CUT)]),
    ("the console names the record before a snapshot dated later than now", COA,
     '        elif later_than_now(s["last_success"], now):\n',
     '        elif later_than_now(s["last_success"], now) and change is None:\n', [FCT(FC_CONSOLE_ORDER)]),
    ("the journal is read for each fact", STORE_PY, "        if kept is None or kept[0] != key:\n",
     "        if True:\n", [FCT(FC_ONCE)]),
    ("a read of the journal is kept for another now", STORE_PY, FC_KEY, FC_KEY.replace("key = (now,", "key = (None,"),
     [FCT(FC_ONCE)]),
    ("a read of the journal is kept over this connection's writes", STORE_PY, FC_KEY,
     FC_KEY.replace('getattr(self, "_journal_writes", 0)', "0"), [FCT(FC_ONCE)]),
    ("a read of the journal is kept over another connection's commit", STORE_PY, FC_KEY,
     FC_KEY.replace('self.db.execute("PRAGMA data_version").fetchone()[0]', "0"), [FCT(FC_ONCE)]),
    ("a record added on this connection keeps the last read", STORE_PY,
     '        self._journal_writes = getattr(self, "_journal_writes", 0) + 1  # change_later_than_now reads it again\n',
     "", [FCT(FC_ONCE)]),
    ("a record's status set on this connection keeps the last read", STORE_PY,
     '        self._journal_writes = getattr(self, "_journal_writes", 0) + 1\n        self.db.execute("UPDATE model_changes',
     '        self.db.execute("UPDATE model_changes', [FCT(FC_ONCE)]),
]

# Slice 6p: an application's own service principal that owns it opens no owner path (the owns hop's
# unless_edge, read by the rule loader and the walk), and an owner whose own roles are not known
# opens PATH-ENTRA-001 or PATH-ENTRA-004 with a note that names it and each of its marks.
SOW = "tests/test_v2_self_owned.py"
SW_004 = "test_an_applications_own_service_principal_that_owns_it_opens_no_path_entra_004"
SW_OTHER_APP = "test_an_applications_own_service_principal_still_opens_the_path_to_another_application"
SW_UNJOINED = "test_a_service_principal_whose_appid_could_not_be_read_opens_the_path_as_before"
SW_001 = "test_an_applications_own_service_principal_that_owns_it_opens_no_path_entra_001"
SW_MARKS = "test_an_owner_whose_roles_are_not_known_opens_both_rules_and_the_notes_name_each_mark"
SW_TENANT = "test_the_owners_note_comes_from_the_tenant_on_each_mark_that_gives_it_no_line"
SW_HOSTILE = "test_the_owners_note_names_it_escaped_and_cannot_forge_a_line"
SW_BEFORE = "test_an_open_path_from_an_applications_own_service_principal_resolves_on_the_next_evaluation"
SW_DELTA = "test_a_change_of_only_the_edge_that_keeps_a_hop_runs_the_rule_again"
SW_LOADER = "test_the_rule_loader_reads_unless_edge_and_refuses_any_other_form"
SW_IN = "test_unless_edge_with_dir_in_reads_an_edge_into_the_entity_the_hop_leaves"
SW_WALK = '            if other in nodes or not _edge_ok(hop, e) or joined(store, hop, node, other):\n'
SW_JOINED = ('    return any((e["dst"] if s["dir"] == "out" else e["src"]) == there\n'
             '               for s in hop.get("unless_edge", []) for e in store.edges(here, s["edge"], s["dir"]))\n')
SW_TOML_001 = 'unless_edge = [{ edge = "represents", dir = "out" }]\n'
SW_TOML_004 = 'unless_edge = [\n  { edge = "represents", dir = "out" },\n]\n'
SW_EACH = '            out.update(f"{named(ent)}{words}; {marks} names {item}" for item in items)\n'
SW_USER_WORDS = '    ("entra_user", "privileged_roles"): ("roles_unread", "its privileged roles are not known"),\n'
SW_SP_WORDS = '    ("service_principal", "privileged_roles"): ("roles_unread", "its privileged roles are not known"),\n'


def SWT(name):
    return f"{SOW}::{name}"


MUTANTS += [
    ("the walk enters an entity that an edge of unless_edge joins to the one it leaves", PATHS, SW_WALK,
     '            if other in nodes or not _edge_ok(hop, e):\n',
     [SWT(SW_004), SWT(SW_001), SWT(SW_BEFORE), SWT(SW_DELTA)]),
    ("PATH-ENTRA-004 takes an application's own service principal as an owner", ENT_PATHS, SW_TOML_004, "",
     [SWT(SW_004), SWT(SW_LOADER)]),
    ("PATH-ENTRA-001 takes an application's own service principal as an owner", ENT_PATHS, SW_TOML_001, "",
     [SWT(SW_001), SWT(SW_LOADER)]),
    ("PATH-ENTRA-004 looks for a represents edge into the owner", ENT_PATHS, SW_TOML_004,
     SW_TOML_004.replace('dir = "out"', 'dir = "in"'), [SWT(SW_004)]),
    ("PATH-ENTRA-001 looks for a represents edge into the owner", ENT_PATHS, SW_TOML_001,
     SW_TOML_001.replace('dir = "out"', 'dir = "in"'), [SWT(SW_001)]),
    ("an owner that represents any application is taken for the owned one's own", PATHS, SW_JOINED,
     SW_JOINED.replace('(e["dst"] if s["dir"] == "out" else e["src"]) == there', "True"), [SWT(SW_004), SWT(SW_001)]),
    ("the walk reads the near end of the edge that keeps a hop", PATHS, SW_JOINED,
     SW_JOINED.replace('(e["dst"] if s["dir"] == "out" else e["src"])', '(e["src"] if s["dir"] == "out" else e["dst"])'),
     [SWT(SW_004), SWT(SW_001)]),
    ("an edge in to the entity the hop leaves is read at its near end", PATHS, SW_JOINED,
     SW_JOINED.replace('else e["src"]) == there', 'else e["dst"]) == there'), [SWT(SW_IN)]),
    ("unless_edge reads an edge out of the entity the hop leaves whatever its direction", PATHS, SW_JOINED,
     SW_JOINED.replace('store.edges(here, s["edge"], s["dir"])', 'store.edges(here, s["edge"], "out")'),
     [SWT(SW_IN)]),
    ("a hop with unless_edge is never taken", PATHS, SW_JOINED,
     SW_JOINED.replace("    return any(", '    return bool(hop.get("unless_edge")) or any('),
     [SWT(SW_004), SWT(SW_OTHER_APP), SWT(SW_UNJOINED), SWT(SW_MARKS)]),
    ("a stored path that an edge of unless_edge keeps is read as if the hop held", PATHS,
     '        if joined(store, hop, src["id"], dst["id"]):\n            return []\n', "", [SWT(SW_BEFORE)]),
    ("a change of the edge that keeps a hop runs no rule again", RULES,
     '            edges.update(s["edge"] for s in h.get("unless_edge", []))\n', "", [SWT(SW_DELTA)]),
    ("the rule loader refuses unless_edge on every hop", RULES,
     '"edge_allows", "require", "unless_edge"), rule, "hop")', '"edge_allows", "require"), rule, "hop")',
     [SWT(SW_LOADER)]),
    ("the rule loader reads no form of unless_edge", RULES, '            if "unless_edge" in h:\n',
     "            if False:\n", [SWT(SW_LOADER)]),
    ("the rule loader takes an empty unless_edge", RULES,
     '                _need(isinstance(h["unless_edge"], list) and h["unless_edge"], rule,\n',
     '                _need(isinstance(h["unless_edge"], list), rule,\n', [SWT(SW_LOADER)]),
    ("the rule loader takes a to type in unless_edge", RULES,
     '                    _keys(s, ("edge", "dir"), rule, "unless_edge")\n', "", [SWT(SW_LOADER)]),
    ("the rule loader takes any edge type and direction in unless_edge", RULES,
     '                    _keys(s, ("edge", "dir"), rule, "unless_edge")\n                    _step(s, rule)\n',
     '                    _keys(s, ("edge", "dir"), rule, "unless_edge")\n', [SWT(SW_LOADER)]),
    ("PATH-ENTRA-001 keeps version 1", ENT_PATHS, 'id = "PATH-ENTRA-001"\nversion = 2\n',
     'id = "PATH-ENTRA-001"\nversion = 1\n', [SWT(SW_LOADER)]),
    ("PATH-ENTRA-004 keeps version 1", ENT_PATHS, 'id = "PATH-ENTRA-004"\nversion = 2\n',
     'id = "PATH-ENTRA-004"\nversion = 1\n', [SWT(SW_LOADER), SWT(SW_BEFORE)]),
    ("an owner's start_where says nothing of why its roles are not known", PATHS,
     "        notes.update(start_notes(rule, store.entity(nodes[0])))\n", "",
     [SWT(SW_MARKS), SWT(SW_TENANT), SWT(SW_HOSTILE), SWT(SW_OTHER_APP), SWT(SW_UNJOINED)]),
    ("an owner whose roles were read whole is said not to be known", PATHS,
     '        if marks is None or not undecided(ent["type"], c, ent["attrs"]):\n',
     "        if marks is None:\n", [SWT(SW_MARKS), SWT(SW_TENANT)]),
    ("only the first mark of an owner is named", PATHS, SW_EACH, SW_EACH.replace("for item in items)", "for item in items[:1])"),
     [SWT(SW_MARKS)]),
    ("an owner with no list of marks gets no note", PATHS, "            out.add(named(ent) + words)\n",
     "            pass\n", [SWT(SW_MARKS)]),
    ("an owner's marks that are not a list are read item by item", PATHS,
     "        if isinstance(items, list) and items:\n", "        if items:\n", [SWT(SW_MARKS)]),
    ("the owner's note takes its name as the export gives it", PATHS, SW_EACH,
     SW_EACH.replace('f"{named(ent)}{words}', 'f"{ent[\'attrs\'].get(\'name\')}: {words}'), [SWT(SW_HOSTILE)]),
    ("a user that owns says nothing of why its roles are not known", SCHEMA, SW_USER_WORDS, "",
     [SWT(SW_MARKS), SWT(SW_TENANT), SWT(SW_HOSTILE)]),
    ("a service principal that owns says nothing of why its roles are not known", SCHEMA, SW_SP_WORDS, "",
     [SWT(SW_OTHER_APP), SWT(SW_UNJOINED)]),
    ("a service principal whose appId could not be read represents every application", ENC,
     '            if app and attrs[aid]["app_id"] == app:\n                edge("represents", sid, aid)\n',
     '            if app is None or attrs[aid]["app_id"] == app:\n                edge("represents", sid, aid)\n',
     [SWT(SW_UNJOINED)]),
]

# Review of slice 6p: an export with two service principals of one appId is refused (the owner rules
# read a represents edge as the owned application's own service principal), and unless_edge read on
# each of its edges, on a hop after the first, and with a start_where test that has no words.
SW_TWO_SP = "test_an_export_with_two_service_principals_of_one_appid_is_refused"
SW_EACH_EDGE = "test_unless_edge_reads_each_of_its_edges_and_the_two_entities_of_its_own_hop"
SW_NO_WORDS = "test_a_start_where_test_that_start_note_attrs_does_not_name_gives_no_note"
SW_SP_IDS = ('    sp_app_ids = [e["service_principal"].get("appId").lower() for e in data["service_principals"]\n'
             '                  if _guid(e["service_principal"].get("appId"))]\n')
SW_TWO_NEED = '    need(len(sp_app_ids) == len(set(sp_app_ids)), "entra",\n'

MUTANTS += [
    ("two service principals with one appId read", ENC, SW_TWO_NEED, '    need(True, "entra",\n', [SWT(SW_TWO_SP)]),
    ("a service principal's appId compared in its own letter case", ENC, SW_SP_IDS,
     SW_SP_IDS.replace('.get("appId").lower() for', '.get("appId") for'), [SWT(SW_TWO_SP)]),
    ("two service principals whose appId could not be read are refused", ENC, SW_SP_IDS,
     SW_SP_IDS.replace('if _guid(e["service_principal"].get("appId"))]', 'if e["service_principal"].get("appId")]'),
     [SWT(SW_TWO_SP)]),
    ("the walk reads only the first edge of unless_edge", PATHS, SW_JOINED,
     SW_JOINED.replace('for s in hop.get("unless_edge", [])', 'for s in hop.get("unless_edge", [])[:1]'),
     [SWT(SW_EACH_EDGE)]),
    ("the walk looks for the edge of unless_edge out of the path's first entity", PATHS, SW_WALK,
     SW_WALK.replace("joined(store, hop, node, other)", "joined(store, hop, nodes[0], other)"), [SWT(SW_EACH_EDGE)]),
    ("only the first hop reads unless_edge", PATHS, SW_WALK,
     SW_WALK.replace("or joined(store, hop, node, other)", "or (i == 0 and joined(store, hop, node, other))"),
     [SWT(SW_EACH_EDGE)]),
    ("the rule loader checks only the first edge of unless_edge", RULES, '                for s in h["unless_edge"]:\n',
     '                for s in h["unless_edge"][:1]:\n', [SWT(SW_LOADER)]),
    ("a change of an edge of unless_edge after the first runs no rule again", RULES,
     '            edges.update(s["edge"] for s in h.get("unless_edge", []))\n',
     '            edges.update(s["edge"] for s in h.get("unless_edge", [])[:1])\n', [SWT(SW_EACH_EDGE)]),
    ("a start_where test that START_NOTE_ATTRS does not name is read for a note", PATHS,
     '        if marks is None or not undecided(ent["type"], c, ent["attrs"]):\n',
     '        if not undecided(ent["type"], c, ent["attrs"]):\n', [SWT(SW_NO_WORDS)]),
]

# Slice 10c: a snapshot file that names its estate is checked against the model, with or without a
# manifest (tests/test_v2_estate_file.py; EF_FORM, EF_MISMATCH, EF_NAMES and ES_NAMED are above).
EF = "tests/test_v2_estate_file.py"
EF_RAW = "test_a_file_of_another_estate_than_the_model_holds_is_refused_with_exit_4_and_changes_nothing"
EF_CASE = "test_a_manifest_and_its_file_that_spell_one_estate_in_another_letter_case_are_one"
EF_HALF = "test_a_file_that_names_its_estate_with_no_text_that_can_be_written_fails_its_collector"
EF_BEFORE = "test_a_model_made_before_this_slice_takes_its_own_next_snapshot"
EF_ALONE = "test_a_file_given_alone_pins_the_estate_of_a_model_that_holds_none"
EF_ENTRY = "test_an_aws_file_names_the_account_of_each_role_user_group_and_policy_of_its_own"
EF_TWO_ACCOUNTS = "test_an_aws_file_whose_arns_name_two_accounts_fails_its_collector"
EF_HOSTILE = "test_a_hostile_name_in_a_file_or_its_manifest_forges_no_line_and_is_cut"
EF_TWO = "test_ingest_of_two_files_applies_the_one_of_the_estate_held_and_refuses_the_other"
EF_NULL = "test_an_aws_export_whose_manifest_names_no_account_is_checked_by_its_file"
EF_HELP = "test_ingest_help_says_a_file_of_another_estate_than_its_manifest_exits_4"
EF_KINDS = ("aws", "github", "entra", "gcp")
EF_FORM_KINDS = ("aws", "k8s", "github", "entra", "gcp")
EF_CHECK = '    if named(m, kind) is None and not (kind == "aws" and m.get(key) is None):\n'
EF_REFUSE = ('            if reason is not None:\n                estate.append((name, "estate", reason))\n'
             '                continue\n')
EF_MANIFEST_FILE = "        if manifest is not None and not same_estate(source, named, manifest):\n"
EF_HELD = "                                                  {**named, **{n: i for n, i in identities.items() if i is not None}})\n"
EF_LISTS = 'ACCOUNT_LISTS = ("RoleDetailList", "UserDetailList", "GroupDetailList", "Policies")\n'
EF_OF_FILE = ("ESTATE_OF_FILE = {aws_collector.SOURCE: aws_collector.estate, github_collector.SOURCE: github_collector.estate,\n"
              "                  entra_collector.SOURCE: entra_collector.estate, gcp_collector.SOURCE: gcp_collector.estate}\n")


def EFT(name, *cases):
    return [f"{EF}::{name}[{c}]" for c in cases] or [f"{EF}::{name}"]


def EF_FORMS(*whats, kinds=EF_FORM_KINDS):
    return [f"{EF}::{EF_FORM}[{k}-{w}]" for k in kinds for w in whats if (k, w) != ("aws", "missing")]


MUTANTS += [
    # schema.estate_name: what may be kept or shown as an estate's name.
    ("an empty name is an estate's name", SCHEMA, '    if not isinstance(value, str) or value == "":\n',
     "    if not isinstance(value, str):\n", EF_FORMS("empty")),
    ("half of a surrogate pair is an estate's name", SCHEMA, '        value.encode("utf-8")\n',
     '        value.encode("utf-8", "surrogatepass")\n', EF_FORMS("half-character") + EFT(EF_HALF)),
    ("a value that is not text is an estate's name", SCHEMA, '    if not isinstance(value, str) or value == "":\n',
     '    if value == "":\n', EF_FORMS("not-text")),
    # manifest._checked: each kind's manifest; an AWS one may name none.
    ("a k8s manifest without a cluster read", MANIFESTS, EF_CHECK,
     EF_CHECK.replace("    if named", '    if kind != "k8s" and named'), EF_FORMS(*EF_NAMES, kinds=("k8s",))),
    ("an AWS manifest whose account_id is empty or not text names no account", MANIFESTS, EF_CHECK,
     EF_CHECK.replace(' and m.get(key) is None)', ')'), EF_FORMS(*EF_NAMES, kinds=("aws",))),
    ("an AWS manifest whose account_id is null or missing is refused", MANIFESTS, EF_CHECK,
     "    if named(m, kind) is None:\n", ES(ES_UNNAMED, "aws-account-id-null", "aws-manifest-without-the-key")
     + EFT(EF_NULL, "account-id-null", "manifest-without-the-key")),
    # The collectors: the estate each file names.
    ("an AWS file names no account", AWS, "    return accounts[0] if accounts else None\n", "    return None\n",
     EFT(EF_RAW, "aws") + EFT(EF_MISMATCH, "aws") + EFT(EF_ALONE, "aws") + EFT(EF_ENTRY, *("role", "user", "group", "policy"))
     + EFT(EF_NULL, "account-id-null", "manifest-without-the-key") + EFT(EF_BEFORE, "aws")),
    ("a GitHub file names no owner", GHC, '    return data["account"]["login"]\n', "    return None\n",
     EFT(EF_RAW, "github") + EFT(EF_MISMATCH, "github") + EFT(EF_ALONE, "github") + EFT(EF_HALF) + EFT(EF_HOSTILE)
     + EFT(EF_TWO) + EFT(EF_BEFORE, "github")),
    ("an Entra ID file names no tenant", ENC, '    return data["organization"]["id"]\n', "    return None\n",
     EFT(EF_RAW, "entra") + EFT(EF_MISMATCH, "entra") + EFT(EF_ALONE, "entra") + EFT(EF_BEFORE, "entra")),
    ("a Google Cloud file names no project", GCC, '    return data["project"]["projectId"]\n', "    return None\n",
     EFT(EF_RAW, "gcp") + EFT(EF_MISMATCH, "gcp") + EFT(EF_ALONE, "gcp") + EFT(EF_CASE, "gcp-is-not")
     + EFT(EF_BEFORE, "gcp")),
    ("a Kubernetes file names a cluster", PL, EF_OF_FILE,
     EF_OF_FILE.replace("gcp_collector.estate}", 'gcp_collector.estate, k8s_collector.SOURCE: lambda data: "lab"}'),
     EFT(EF_ALONE, "k8s-pins-nothing")),
    ("an AWS file whose ARNs name two accounts is read", AWS, '    need(len(accounts) <= 1, "aws iam",',
     '    need(True, "aws iam",', EFT(EF_TWO_ACCOUNTS)),
    ("an AWS managed policy's ARN names an account", AWS,
     'ACCOUNT_ARN = re.compile(r"arn:aws[a-z-]*:iam::([0-9]{12}):")', 'ACCOUNT_ARN = re.compile(r"arn:aws[a-z-]*:iam::([0-9a-z]{3,12}):")',
     ES(ES_UNNAMED, "aws-account-id-null", "aws-manifest-without-the-key", "aws-files-one-by-one")
     + EFT(EF_TWO_ACCOUNTS) + EFT(EF_ENTRY, *("role", "user", "group", "policy"))),
] + [
    (f"an AWS file's {key} name no account", AWS, EF_LISTS, EF_LISTS.replace(f'"{key}", ', "").replace(f', "{key}"', ""),
     EFT(EF_ENTRY, case)) for key, case in (("RoleDetailList", "role"), ("UserDetailList", "user"),
                                            ("GroupDetailList", "group"), ("Policies", "policy"))
] + [
    # The pipeline: the file's estate checked against its manifest's and the model's, then held.
    ("a file's estate is not checked against the model's", PL, "        return self._other_estate(source, named)\n",
     "        return None\n", EFT(EF_RAW, *EF_KINDS) + EFT(EF_ENTRY, *("role", "user", "group", "policy"))
     + EFT(EF_BEFORE, *EF_KINDS) + EFT(EF_HOSTILE) + EFT(EF_TWO) + EFT(EF_NULL, "account-id-null",
                                                                       "manifest-without-the-key")),
    ("a file of another estate than its manifest names is read as the manifest's", PL, EF_MANIFEST_FILE,
     "        if False:\n", EFT(EF_MISMATCH, *EF_KINDS) + EFT(EF_CASE, "gcp-is-not") + EFT(EF_HOSTILE)),
    ("a manifest and its file are compared as they are spelled", PL, EF_MANIFEST_FILE,
     "        if manifest is not None and named != manifest:\n", EFT(EF_CASE, "github", "entra")),
    ("a manifest and its file are compared without regard to letter case for every kind", PL, EF_MANIFEST_FILE,
     "        if manifest is not None and named.lower() != manifest.lower():\n", EFT(EF_CASE, "gcp-is-not")),
    ("the file's name is not escaped or cut where its manifest names another", PL,
     'return (f"is of {kind} {term(named, ESTATE_LIMIT)}, but its manifest', 'return (f"is of {kind} {named}, but its manifest',
     EFT(EF_HOSTILE)),
    ("the manifest's name is not escaped or cut where its file names another", PL,
     'f" {term(manifest, ESTATE_LIMIT)}; an export', 'f" {manifest}; an export', EFT(EF_HOSTILE)),
    ("a file refused for its estate is applied too", PL, EF_REFUSE, EF_REFUSE.replace("                continue\n", ""),
     EFT(EF_RAW, *EF_KINDS) + EFT(EF_MISMATCH, *EF_KINDS)),
    ("a file refused for its estate is refused as older", PL, EF_REFUSE,
     EF_REFUSE.replace('(name, "estate", reason)', '(name, "older", reason)'), EFT(EF_RAW, *EF_KINDS)),
    ("a file refused for its estate stops the collectors after it", PL, EF_REFUSE,
     EF_REFUSE.replace("                continue\n", "                break\n"), EFT(EF_TWO)),
    ("the estate a file names is not held", PL, "            if in_file is not None:\n", "            if False:\n",
     EFT(EF_ALONE, *EF_KINDS) + EFT(EF_NULL, "account-id-null", "manifest-without-the-key")),
    ("the model keeps the file's spelling of an estate over its manifest's", PL, EF_HELD,
     EF_HELD.replace("{**named, **{n: i for n, i in identities.items() if i is not None}}", "{**identities, **named}"),
     EFT(EF_CASE, "github", "entra") + ES(ES_CASE, "github-owner-held-in-capitals", "entra-tenant-held-in-capitals")),
    ("a manifest that names no estate hides the one its file names", PL, EF_HELD,
     EF_HELD.replace("{n: i for n, i in identities.items() if i is not None}", "identities"),
     EFT(EF_NULL, "account-id-null")),
    ("a file whose estate is not text that can be written is applied", PL,
     "    if named is not None and not estate_name(named):\n", "    if False:\n", EFT(EF_HALF)),
    ("ingest reads the estate a manifest names whatever its form", CLI, ES_NAMED,
     "    return m.get(manifest.ESTATE_KEY[kind])\n", EF_FORMS("empty", "half-character", "not-text")),
    ("ingest's help does not say that a file of another estate than its manifest exits 4", CLI,
     '" holds, or its file is of another estate than its manifest names; 2 comes before 4,"',
     '" holds; 2 comes before 4,"', EFT(EF_HELP)),
]

# The review of slice 10c: three controls with no test (the partition of an ARN, each entry of a
# list after the first, a file whose name cannot be written failing only its own collector).
EF_PARTITION = "test_an_aws_file_of_another_partition_names_the_account_of_its_arns"
EF_SECOND = "test_an_aws_file_whose_second_role_user_or_group_is_of_another_account_fails_its_collector"
EF_UNWRITABLE = "test_a_file_whose_name_cannot_be_written_fails_its_own_collector_and_the_others_still_run"
EF_PATTERN = 'ACCOUNT_ARN = re.compile(r"arn:aws[a-z-]*:iam::([0-9]{12}):")'
EF_EACH = "for key in ACCOUNT_LISTS for e in iam.get(key) or []\n"
EF_TRY = "                in_file = estate_of_file(name, data)\n            except CollectorError as exc:\n"

MUTANTS += [
    ("an ARN of AWS GovCloud names no account", AWS, EF_PATTERN, EF_PATTERN.replace("aws[a-z-]*", "aws(?:-cn)?"),
     EFT(EF_PARTITION, "aws-us-gov")),
    ("an ARN of AWS China names no account", AWS, EF_PATTERN, EF_PATTERN.replace("aws[a-z-]*", "aws(?:-us-gov)?"),
     EFT(EF_PARTITION, "aws-cn")),
] + [
    (f"only the first entry of {key} names an account", AWS, EF_EACH,
     EF_EACH.replace("iam.get(key) or []", f'(iam.get(key) or [])[:1 if key == "{key}" else None]'), EFT(EF_SECOND, case))
    for key, case in (("RoleDetailList", "role"), ("UserDetailList", "user"), ("GroupDetailList", "group"))
] + [
    ("a file whose name cannot be written stops every collector of the call, and its source is not marked failed", PL,
     EF_TRY, EF_TRY + '                if "that the file names is not text" in str(exc):\n                    raise\n',
     EFT(EF_UNWRITABLE)),
]

# Slice 10d: a Google Cloud policy member of a workload identity pool or a deleted principal is a
# principal of its own kind; a member of a form still not read marks its resource, and `ask`
# names it (tests/test_v2_gcp_member_forms.py; MF and MF_MARK are above).
MF_KIND = "test_a_member_of_a_workload_identity_pool_or_a_deleted_principal_is_a_principal_of_its_own_kind"
MF_PROBES = "test_the_entrys_two_probes_now_list_the_pool_and_the_deleted_member"
MF_CASE = "test_letter_case_reads_as_google_compares_it"
MF_KEPT = "test_a_grant_of_a_principal_of_the_new_kinds_is_kept_while_its_policy_cannot_be_read"
MF_SAME = "test_post_gcp_005_and_006_open_on_the_same_members_as_before"
MF_LEGACY = "test_the_older_form_of_a_gke_service_account_marks_only_the_resource_whose_policy_binds_it"
MF_ONCE = "test_a_policy_not_read_is_named_once_and_its_mark_of_forms_is_not_known"
MF_NO_MARK = "test_a_resource_with_no_mark_of_forms_is_named_as_not_known_and_never_reads_as_whole"
MF_HOSTILE = "test_a_hostile_member_text_cannot_forge_a_line_or_an_id"
MF_CONSOLE = "test_the_console_and_the_mcp_server_give_the_note_and_the_status_that_ask_gives"
MF_DOCS = "test_the_guide_and_the_changelog_say_what_the_slice_does"
MF_POOL = "        elif pool:\n"
MF_GONE = "        elif gone:\n"
MF_POOL_KIND = "            kind, native = pool.group(1) or pool.group(2), member\n"
MF_PARTS = "test_a_pool_member_whose_part_the_reference_does_not_give_for_its_kind_is_not_read"
MF_GONE_NATIVE = ("            native = member if gone.group(2) is None else \\\n"
                  '                f"deleted:{gone.group(1)}:{gone.group(2).lower()}{member[gone.end(2):]}"\n')
MF_POOL_LIMIT = "        pool = WORKLOAD.fullmatch(member) if len(member) <= HELD_LIMIT else None\n"
MF_GONE_LIMIT = "        gone = DELETED.fullmatch(member) if len(member) <= HELD_LIMIT else None\n"
MF_PART = '_VALUE = r"/[A-Za-z0-9._~%:/@+=-]{1,200}"'
MF_UID = r"\?uid=[0-9]{{1,40}}"
MF_WORKFORCE = (' r"|principal://iam\\.googleapis\\.com/locations/global/workforcePools/[a-z0-9.-]{1,63}/subject/"\n')
MF_BEHIND = "            attrs[eid][\"not_evaluated\"] = [behind[eid]] if eid in behind else []\n"
MF_READ_NOTE = ('                    notes[rid].append(f"its policy binds the role {_role(role)} to {_shown(member, MEMBER_LIMIT)},"\n'
                '                                      f" {BEHIND[attrs[src][\'kind\']][0]}: who holds the role through it is not'
                ' evaluated")\n')
MF_MARKED = "                    unread_forms[rid] = True\n"
MF_PROJECT = '    attrs[pid]["forms_unread"] = unread_forms[pid]\n'
MF_BUCKET = '        attrs[bid]["forms_unread"] = unread_forms.get(bid)\n'
MF_ACCOUNT = '        attrs[sid]["forms_unread"] = unread_forms.get(sid)\n'
MF_WHEN = "    if not _asks_grants(q):\n        return []\n    out = []\n    for etype in FORM_TYPES:\n"
MF_SKIP = ('            if mark is False or (etype in POLICY_TYPES and e["attrs"].get("policy_unread") is not False):\n')
MF_LINE = '        held += [_forms_line(u) for u in result["unread_forms"]]\n'
MF_BOX = '    held += [_forms_line(u) for u in result["unread_forms"]]\n'
MF_ASKED = [f"{MF}::{n}" for n in (MF_MARK, MF_LEGACY, MF_NO_MARK, MF_HOSTILE, MF_CONSOLE)]


def MFT(*names):
    return [f"{MF}::{n}" for n in names]


MUTANTS += [
    # The collector: the forms it reads now.
    ("a member of a workload identity pool is not read", GCC, MF_POOL, "        elif False:\n",
     MFT(MF_KIND, MF_PROBES, MF_CASE, MF_KEPT, MF_SAME, MF_CONSOLE)
     + [GUT("test_ask_lists_a_pool_or_a_deleted_member_and_names_a_policy_that_binds_a_form_not_read")]),
    ("a deleted principal is not read", GCC, MF_GONE, "        elif False:\n",
     MFT(MF_KIND, MF_PROBES, MF_CASE, MF_KEPT, MF_SAME)
     + [GUT("test_ask_lists_a_pool_or_a_deleted_member_and_names_a_policy_that_binds_a_form_not_read")]),
    ("every member of a pool is of the kind principal", GCC, MF_POOL_KIND,
     '            kind, native = "principal", member\n', MFT(MF_KIND, MF_HOSTILE)),
    ("a pool's subject read without regard to letter case", GCC, MF_POOL_KIND,
     "            kind, native = pool.group(1) or pool.group(2), member.lower()\n", MFT(MF_CASE)),
    ("a deleted member's email read in the letter case it is written in", GCC, MF_GONE_NATIVE,
     "            native = member\n", MFT(MF_CASE)),
    ("a member of a pool longer than the limit is read", GCC, MF_POOL_LIMIT,
     "        pool = WORKLOAD.fullmatch(member)\n", MFT(MF_HOSTILE)),
    ("a deleted member longer than the limit is read", GCC, MF_GONE_LIMIT,
     "        gone = DELETED.fullmatch(member)\n", MFT(MF_HOSTILE)),
    ("a pool member's value takes any character", GCC, MF_PART, '_VALUE = r"/[^\\x00]{1,200}"', MFT(MF_HOSTILE)),
    ("a pool's set of every identity is not read", GCC, r"(?:\*|(?:group", "(?:(?:group",
     MFT(MF_KIND, MF_PROBES, MF_KEPT, MF_SAME)
     + [GUT("test_ask_lists_a_pool_or_a_deleted_member_and_names_a_policy_that_binds_a_form_not_read")]),
    ("one identity of a pool may be any part", GCC, r'rf"(principal){_POOL}(?:subject|kubernetes\.serviceaccount\.uid){_VALUE}"',
     r'rf"(principal){_POOL}(?:\*|[A-Za-z0-9._]{{1,64}}{_VALUE})"', MFT(MF_PARTS)),
    ("a set of a pool may be any part", GCC, r"(?:group|attribute\.[A-Za-z0-9_]{{1,64}}|namespace|kubernetes\.cluster)",
     r"[A-Za-z0-9._]{{1,64}}", MFT(MF_PARTS)),
    ("one identity of a pool is never a GKE pod by its ID", GCC, r"(?:subject|kubernetes\.serviceaccount\.uid)",
     "(?:subject)", MFT(MF_KIND)),
    ("a deleted member needs no unique ID", GCC, MF_UID, r"(?:\?uid=[0-9]{{1,40}})?",
     [GCT("test_a_member_of_a_form_not_read_is_named_with_its_role_and_opens_post_gcp_006")]),
    ("a deleted identity of a workforce pool is not read", GCC, MF_WORKFORCE,
     ' r"|principal://iam\\.googleapis\\.com/locations/global/workforcePoolz/[a-z0-9.-]{1,63}/subject/"\n',
     MFT(MF_KIND)),
    ("a principal of the new kinds does not say who stands behind it is not known", GCC, MF_BEHIND,
     '            attrs[eid]["not_evaluated"] = []\n', MFT(MF_KIND, MF_KEPT)),
    ("a member of the new kinds is not named on its resource", GCC, MF_READ_NOTE, "                    pass\n",
     MFT(MF_KIND, MF_SAME) + [GUT("test_ask_lists_a_pool_or_a_deleted_member_and_names_a_policy_that_binds_a_form_not_read")]),
    ("a member of the new kinds is named on its resource as it is", GCC, MF_READ_NOTE,
     MF_READ_NOTE.replace("{_shown(member, MEMBER_LIMIT)}", "{member}"), MFT(MF_KIND)),
    ("a member of the new kinds is named on its resource with the words of another kind", GCC, MF_READ_NOTE,
     MF_READ_NOTE.replace("[attrs[src]['kind']][0]", "['principal'][0]"), MFT(MF_KIND)),
    # The mark of a form still not read.
    ("a member of a form not read does not mark its resource", GCC, MF_MARKED, "",
     MFT(MF_MARK, MF_LEGACY, MF_HOSTILE, MF_CONSOLE)
     + [GUT("test_ask_lists_a_pool_or_a_deleted_member_and_names_a_policy_that_binds_a_form_not_read")]),
    ("a member of a form read marks its resource", GCC, "        unread_forms[rid] = False\n",
     "        unread_forms[rid] = True\n", MFT(MF_KIND, MF_PROBES, MF_SAME, MF_MARK, MF_LEGACY, MF_NO_MARK, MF_CONSOLE)),
    ("the project is never marked", GCC, MF_PROJECT, '    attrs[pid]["forms_unread"] = False\n',
     MFT(MF_MARK, MF_HOSTILE, MF_CONSOLE)),
    ("a bucket is never marked", GCC, MF_BUCKET, '        attrs[bid]["forms_unread"] = False\n',
     MFT(MF_MARK, MF_LEGACY, MF_ONCE, MF_KEPT)),
    ("a bucket whose policy could not be read is marked as read whole", GCC, MF_BUCKET,
     '        attrs[bid]["forms_unread"] = unread_forms.get(bid, False)\n', MFT(MF_ONCE, MF_KEPT)
     + [f"{GC_UNKNOWN}[gcp_bucket.forms_unread]"]),
    ("a service account is never marked", GCC, MF_ACCOUNT, '        attrs[sid]["forms_unread"] = False\n',
     MFT(MF_MARK)),
    ("a service account whose policy could not be read is marked as read whole", GCC, MF_ACCOUNT,
     '        attrs[sid]["forms_unread"] = unread_forms.get(sid, False)\n', [f"{GC_UNKNOWN}[gcp_service_account.forms_unread]"]),
    # ask names each resource marked.
    ("ask names no resource whose policy binds a form not read", ASKS,
     '            "unread_forms": unread_forms(store, q),\n', '            "unread_forms": [],\n', MF_ASKED
     + [GUT("test_ask_lists_a_pool_or_a_deleted_member_and_names_a_policy_that_binds_a_form_not_read")]),
    ("ask names a resource marked for every query", ASKS, MF_WHEN, "    out = []\n    for etype in FORM_TYPES:\n",
     MFT(MF_MARK)),
    ("ask names a policy that could not be read twice", ASKS, MF_SKIP, "            if mark is False:\n", MFT(MF_ONCE)),
    ("ask does not name a resource with no mark", ASKS, MF_SKIP,
     MF_SKIP.replace("if mark is False or", "if mark is not True or"), MFT(MF_NO_MARK)),
    ("a resource with no mark is said to bind a form not read", ASKS,
     '                        "forms_unread": True if mark is True else None})\n',
     '                        "forms_unread": True})\n', MFT(MF_NO_MARK)),
    ("ask does not name the project", ASKS, 'FORM_TYPES = ("gcp_project",) + POLICY_TYPES\n',
     "FORM_TYPES = POLICY_TYPES\n", MFT(MF_MARK, MF_NO_MARK, MF_CONSOLE, MF_HOSTILE)),
    ("ask names the project by its entity ID", GCC,
     "    return f\"the project {eid.split(':', 2)[2]}\" if etype == \"gcp_project\" else resource_name(etype, eid)\n",
     "    return f\"the project {eid}\" if etype == \"gcp_project\" else resource_name(etype, eid)\n",
     MFT(MF_MARK, MF_NO_MARK)),
    # The command, the console and the MCP server.
    ("ask gives no note of a policy that binds a form not read", CLI, MF_LINE, "",
     MF_ASKED + [GUT("test_ask_lists_a_pool_or_a_deleted_member_and_names_a_policy_that_binds_a_form_not_read")]),
    ("a resource with no mark gets the line of one that binds a form not read", CLI,
     '    if u["forms_unread"] is None:\n', "    if False:\n", MFT(MF_NO_MARK)),
    ("the console's question box gives no note of a policy that binds a form not read", COA, MF_BOX, "",
     MFT(MF_CONSOLE)),
    # The rule of an outside principal does not count the new kinds.
    ("POST-GCP-005 counts a deleted principal", POSTURE_TOML, GC_OUTSIDE,
     GC_OUTSIDE.replace('"domain"]', '"domain", "deleted"]'), MFT(MF_SAME)),
    ("POST-GCP-005 counts a member of a pool", POSTURE_TOML, GC_OUTSIDE,
     GC_OUTSIDE.replace('"domain"]', '"domain", "principal", "principalSet"]'), MFT(MF_SAME)),
    # The schema.
    ("forms_unread is not an attr a query can name on a project", SCHEMA,
     '"public_roles", "forms_unread",\n', '"public_roles",\n',
     [GCT("test_edges_of_the_gcp_model_join_their_declared_pairs_and_each_pair_occurs"), T(UNK_TABLE, UNK)]),
    ("a principal's not_evaluated is not an attr a query can name", SCHEMA,
     '"privileged_project_roles", "conditions", "not_evaluated")),', '"privileged_project_roles", "conditions")),',
     [GCT("test_edges_of_the_gcp_model_join_their_declared_pairs_and_each_pair_occurs")]),
] + [
    (f"a {t} with no forms_unread mark is known to a filter", SCHEMA, f'    ("{t}", "forms_unread"): None,\n', "",
     [f"{GC_UNKNOWN}[{t}.forms_unread]", T(UNK_TABLE, UNK),
      GCT("test_edges_of_the_gcp_model_join_their_declared_pairs_and_each_pair_occurs")])
    for t in ("gcp_project", "gcp_service_account", "gcp_bucket")
] + [
    # The documents.
    ("the guide does not say that POST-GCP-005 leaves out the new kinds", GUIDE, "`POST-GCP-005` does not count a",
     "`POST-GCP-005` counts a", MFT(MF_DOCS)),
    ("the guide does not say that ask names a policy that binds a form not read", GUIDE,
     "`ask` names each project, bucket and service account whose policy binds a",
     "`ask` names each bucket and service account whose policy binds a", MFT(MF_DOCS)
     + [GUT("test_ask_lists_a_pool_or_a_deleted_member_and_names_a_policy_that_binds_a_form_not_read")]),
    ("the changelog does not name the mark of a form not read", "CHANGELOG.md", "carries the mark `forms_unread`",
     "carries a mark", MFT(MF_DOCS)),
]

# Review of slice 10d: the path and the letters of a member of a workload identity pool and of a
# deleted principal, the name in the note of a form not read, the note's length at the longest
# name written whole, and the order of the two notes of Google Cloud.
MF_OFF = "test_a_member_off_the_references_path_or_with_a_character_it_does_not_give_is_not_read"
MF_NAMES = "test_a_hostile_or_a_long_name_in_the_note_of_a_form_not_read_is_quoted_and_cut"
MF_ORDER = "test_the_note_of_a_form_not_read_stands_before_the_note_of_a_policy_not_read"
MF_PATH = '/locations/global/workloadIdentityPools/[a-z0-9.-]{1,63}/"'
MF_SUBJECT = '                     r"[A-Za-z0-9._~%:/@+=-]{1,200})")'
MF_TWO = ('    held += [_forms_line(u) for u in result["unread_forms"]]\n'
          '    held += [_policy_line(u) for u in result["unread_policies"]]\n')
MF_SWAP = ('    held += [_policy_line(u) for u in result["unread_policies"]]\n'
           '    held += [_forms_line(u) for u in result["unread_forms"]]\n')
MUTANTS += [
    ("a pool member that names its project by ID is read", GCC, r'_POOL = r"://iam\.googleapis\.com/projects/[0-9]{1,20}/',
     r'_POOL = r"://iam\.googleapis\.com/projects/[0-9a-z-]{1,30}/', MFT(MF_OFF)),
    ("a pool member of any location is read", GCC, MF_PATH,
     '/locations/[a-z0-9-]{1,30}/workloadIdentityPools/[a-z0-9.-]{1,63}/"', MFT(MF_OFF)),
    ("a pool member's host is a pattern, not a name", GCC, r'_POOL = r"://iam\.googleapis\.com/',
     '_POOL = r"://iam.googleapis.com/', MFT(MF_OFF)),
    ("a pool's ID takes any character but a slash", GCC, MF_PATH, '/locations/global/workloadIdentityPools/[^/]{1,63}/"',
     MFT(MF_OFF)),
    ("an attribute's name takes any character but a slash", GCC, r"attribute\.[A-Za-z0-9_]{{1,64}}",
     r"attribute\.[^/]{{1,64}}", MFT(MF_OFF)),
    ("a pool member's value takes any character but a newline and ESC", GCC, MF_PART, r'_VALUE = r"/[^\n\x1b]{1,200}"',
     MFT(MF_OFF)),
    ("a deleted workforce identity's subject takes any character but a newline and ESC", GCC, MF_SUBJECT,
     r'                     r"[^\n\x1b]{1,200})")', MFT(MF_OFF)),
    ("a deleted member's unique ID takes letters", GCC, MF_UID, r"\?uid=[0-9A-Za-z]{{1,40}}", MFT(MF_OFF)),
    ("the note of a form not read gives a bucket or a service account as it is, not quoted or cut", GCC,
     "    return f\"the project {eid.split(':', 2)[2]}\" if etype == \"gcp_project\" else resource_name(etype, eid)\n",
     "    return f\"the project {eid.split(':', 2)[2]}\" if etype == \"gcp_project\" else"
     " f\"{POLICY_TYPES[etype]} {eid.split(':', 2)[2]}\"\n", MFT(MF_NAMES)),
    ("the note of a form not read loses its last words at the longest name written whole", CLI,
     '" answer leaves out who holds that role through it; findings names it under POST-GCP-006")',
     '" answer leaves out who holds that role through the member; findings names it under POST-GCP-006")', MFT(MF_NAMES)),
    ("ask gives the note of a policy not read before the note of a form not read", CLI,
     "".join("    " + line for line in MF_TWO.splitlines(True)),
     "".join("    " + line for line in MF_SWAP.splitlines(True)), MFT(MF_ORDER)),
    ("the console gives the note of a policy not read before the note of a form not read", COA, MF_TWO, MF_SWAP,
     MFT(MF_ORDER)),
]

# Slice 8o (tests/test_v2_id_text.py): half a character in a value that a collector writes into an
# ID, or reads the model by, fails the AWS, GitHub, Kubernetes and AI inventory collectors in load.
IT = "tests/test_v2_id_text.py"
AIC = V2 + "collectors/ai.py"
IT_HALF = "test_half_a_character_in_a_value_that_goes_into_an_id_fails_its_collector_and_writes_nothing"
IT_THREE = "test_the_entrys_three_probes_fail_their_collector_and_a_model_that_held_the_fixture_keeps_its_one_snapshot"
IT_RUN = "test_a_file_with_half_a_character_in_an_id_fails_its_own_collector_and_the_others_of_the_run_still_run"
IT_NAMES = "test_half_a_character_in_a_value_that_goes_into_no_id_is_kept_and_the_file_applies"
IT_HOSTILE = "test_a_hostile_or_long_value_that_cannot_be_written_is_quoted_and_cut_on_one_line"
EF_OTHERS = "test_a_file_whose_name_cannot_be_written_fails_its_own_collector_and_the_others_still_run"


def ITC(name, *cases):
    return [f"{IT}::{name}[{c}]" for c in cases] if cases else [f"{IT}::{name}"]


IT_GH_NAME = '    need(written(full.split("/")[1]), "github",'
IT_K8S_NAME = '            need(written(md["name"]), "k8s",'
IT_POD_ACCOUNT = '        need(not isinstance(account, str) or written(account), "k8s",'
MUTANTS += [
    ("an ARN of a role, user or group that cannot be written is read", AWS,
     '    need(written(arn), "aws iam", f"{key}: the Arn {_shown(arn)} is not text that can be written")\n', "",
     ITC(IT_HALF, "a-role-arn", "a-user-arn", "a-group-arn") + ITC(IT_THREE, "aws-a-role-arn") + ITC(IT_RUN)),
    ("a policy ARN that an entry attaches and that cannot be written is read", AWS,
     '        need(written(p["PolicyArn"]), "aws iam",', '        need(True, "aws iam",',
     ITC(IT_HALF, "a-policy-arn-a-role-attaches", "a-policy-arn-a-user-attaches", "a-policy-arn-a-group-attaches")),
    ("a customer managed policy's ARN that cannot be written is read", AWS,
     '        need(written(p["Arn"]), "aws iam", f"Policies: ', '        need(True, "aws iam", f"Policies: ',
     ITC(IT_HALF, "a-policy-arn")),
    ("a group in a user's GroupList that cannot be written is read", AWS, '                need(written(g), "aws iam",',
     '                need(True, "aws iam",', ITC(IT_HALF, "a-group-a-user-is-in")),
    ("a bucket name that cannot be written is read", AWS, '        need(written(b["Name"]), "aws s3",',
     '        need(True, "aws s3",', ITC(IT_HALF, "a-bucket-name")),
    ("half a character anywhere in an IAM entry refuses the file", AWS, '    need(written(arn), "aws iam",',
     '    need(written(json.dumps(e, ensure_ascii=False)), "aws iam",', ITC(IT_NAMES, "aws")),
    ("an ARN that cannot be written is given whole in the error", AWS, 'f"{key}: the Arn {_shown(arn)} is not text',
     'f"{key}: the Arn {arn!r} is not text', ITC(IT_HOSTILE, "aws")),
    ("a repository name that cannot be written is read", GHC, IT_GH_NAME, '    need(True, "github",',
     ITC(IT_HALF, "a-repository-name") + ITC(IT_THREE, "github-a-repository-name") + ITC(IT_RUN)),
    ("the owner of a full name is checked in place of the repository's name", GHC, 'written(full.split("/")[1])',
     'written(full.split("/")[0])', ITC(IT_HALF, "a-repository-name")),
    ("a full name is checked whole, ahead of the check of the login", GHC, 'written(full.split("/")[1])',
     "written(full)", [f"{EF}::{EF_HALF}", f"{EF}::{EF_OTHERS}"]),
    ("a ruleset's source that cannot be written is read", GHC,
     '                need(written(r["source"]) or not written(login), "github",', '                need(True, "github",',
     ITC(IT_HALF, "a-ruleset-source")),
    ("a ruleset's source that holds a login that cannot be written is refused ahead of the check of the login", GHC,
     'need(written(r["source"]) or not written(login), "github",', 'need(written(r["source"]), "github",',
     [f"{EF}::{EF_HALF}", f"{EF}::{EF_OTHERS}"]),
    ("a secret's name, a workflow's path or an environment's name that cannot be written is read", GHC,
     '                need(written(i[field]), "github",', '                need(True, "github",',
     ITC(IT_HALF, "a-secret-name", "a-workflow-path", "an-environment-name")),
    ("half a character anywhere in a repository's entry refuses the file", GHC, IT_GH_NAME,
     '    need(written(json.dumps(entry, ensure_ascii=False)), "github",', ITC(IT_NAMES, "github")),
    ("a repository name that cannot be written is given whole in the error", GHC,
     'f"the repository name in {_shown(full)} is not', 'f"the repository name in {full!r} is not',
     ITC(IT_HOSTILE, "github")),
    ("a Kubernetes object's name that cannot be written is read", K8S, IT_K8S_NAME, '            need(True, "k8s",',
     ITC(IT_HALF, "a-pod-name", "a-namespace-name", "a-service-name", "a-service-account-name", "a-network-policy-name")
     + ITC(IT_THREE, "k8s-a-pod-name") + ITC(IT_RUN)),
    ("a Kubernetes object's namespace that cannot be written is read", K8S,
     '            need(written(md["namespace"]), "k8s",', '            need(True, "k8s",',
     ITC(IT_HALF, "a-pod-namespace", "a-service-namespace")),
    ("the service account a pod names that cannot be written is read", K8S, IT_POD_ACCOUNT,
     '        need(True, "k8s",', ITC(IT_HALF, "the-service-account-a-pod-runs-as")),
    ("a pod that names no service account is refused", K8S, IT_POD_ACCOUNT, '        need(written(account), "k8s",',
     ITC(IT_NAMES, "k8s")),
    ("half a character in a label refuses the file", K8S, IT_K8S_NAME,
     '            need(written(md["name"] + "".join(map(str, (md.get("labels") or {}).values()))), "k8s",',
     ITC(IT_NAMES, "k8s")),
    ("a Kubernetes name that cannot be written is given whole in the error", K8S,
     "f\"{item['kind']}: the name {_shown(md['name'])} is not text", "f\"{item['kind']}: the name {md['name']!r} is not text",
     ITC(IT_HOSTILE, "k8s")),
    ("an agent's name that cannot be written is read", AIC, '        need(written(a["name"]), "ai inventory",',
     '        need(True, "ai inventory",', ITC(IT_HALF, "an-agent-name") + ITC(IT_RUN)),
    ("the pod an agent runs in, named with what cannot be written, is read", AIC,
     '            need(written(run[k]), "ai inventory",', '            need(True, "ai inventory",',
     ITC(IT_HALF, "the-cluster-an-agent-runs-in", "the-namespace-an-agent-runs-in", "the-pod-an-agent-runs-in")),
    ("a model endpoint that cannot be written is read", AIC, '        need(written(a["model"]["endpoint"]), "ai inventory",',
     '        need(True, "ai inventory",', ITC(IT_HALF, "a-model-endpoint")),
    ("a tool's name that cannot be written is read", AIC, '            need(written(t["name"]), "ai inventory",',
     '            need(True, "ai inventory",', ITC(IT_HALF, "a-tool-name")),
    ("a data source's name that cannot be written is read", AIC, '                need(written(r["name"]), "ai inventory",',
     '                need(True, "ai inventory",', ITC(IT_HALF, "a-data-source-name")),
    ("an agent's name that cannot be written is given whole in the error", AIC,
     "f\"the agent name {_shown(a['name'])} is not", "f\"the agent name {a['name']!r} is not", ITC(IT_HOSTILE, "ai")),
    ("a text outside ASCII is not text that can be written", COLLECTORS, '        text.encode("utf-8")\n',
     '        text.encode("ascii")\n', ITC(IT_HALF, "a-role-arn", "a-repository-name", "a-pod-name", "an-agent-name")),
    ("read_json refuses a file with half a character in any value", COLLECTORS, "        return json.loads(text)\n",
     '        return json.loads(json.dumps(json.loads(text), ensure_ascii=False).encode("utf-8"))\n',
     ITC(IT_NAMES, "aws", "entra", "github", "k8s")),
]

# The review of slice 8o: halves other than U+D800, a later entry of each list, the namespace of a
# ServiceAccount and of a NetworkPolicy, the cut of each value on its error line, and the cut of the
# name of the agent, tool, pod or repository that stands before the value.
IT_HALVES = "test_every_half_of_a_character_fails_the_collector_not_only_the_one_the_tests_give"
IT_CUT = "test_each_error_line_cuts_a_long_value_so_that_the_reason_ends_the_line"
IT_CTX = "test_a_long_name_before_the_value_is_cut_so_that_the_value_and_the_reason_stay_on_the_line"
IT_WRITTEN = '    try:\n        text.encode("utf-8")\n    except UnicodeEncodeError:\n        return False\n    return True\n'
MUTANTS += [
    ("only U+D800 is half a character", COLLECTORS, IT_WRITTEN, '    return "\\ud800" not in text\n',
     ITC(IT_HALVES, "a-low-half", "a-high-half-before-a-letter")),
    ("only a high half is half a character", COLLECTORS, IT_WRITTEN,
     "    return not any(0xD800 <= ord(c) <= 0xDBFF for c in text)\n", ITC(IT_HALVES, "a-low-half")),
    ("only the first policy an entry attaches is checked", AWS,
     '    for p in e.get("AttachedManagedPolicies") or []:\n        need(written(p["PolicyArn"])',
     '    for p in (e.get("AttachedManagedPolicies") or [])[:1]:\n        need(written(p["PolicyArn"])',
     ITC(IT_HALF, "a-second-policy-arn-a-role-attaches")),
    ("only the first group of a user is checked", AWS, '            for g in e.get("GroupList", []):\n',
     '            for g in e.get("GroupList", [])[:1]:\n', ITC(IT_HALF, "a-second-group-a-user-is-in")),
    ("only the first ruleset of a repository is checked", GHC,
     '            for r in value:\n                need(written(r["source"])',
     '            for r in value[:1]:\n                need(written(r["source"])', ITC(IT_HALF, "a-second-ruleset-source")),
    ("only the first secret, workflow or environment of a repository is checked", GHC,
     '            for i in value[key]:\n                need(written(i[field])',
     '            for i in value[key][:1]:\n                need(written(i[field])', ITC(IT_HALF, "a-second-secret-name")),
    ("the namespace of a ServiceAccount or a NetworkPolicy is not checked", K8S,
     '            need(written(md["namespace"]), "k8s",',
     '            need(written(md["namespace"]) or item["kind"] in ("ServiceAccount", "NetworkPolicy"), "k8s",',
     ITC(IT_HALF, "a-service-account-namespace", "a-network-policy-namespace")),
    ("the service account a pod names is checked when it is not text", K8S, IT_POD_ACCOUNT,
     '        need(not account or written(account), "k8s",',
     ITC("test_a_pod_whose_service_account_is_not_text_is_read_as_before_with_no_traceback")),
    ("the first tool's name is checked for every tool", AIC, '            need(written(t["name"]), "ai inventory",',
     '            need(written(a["tools"][0]["name"]), "ai inventory",', ITC(IT_HALF, "a-second-tool-name")),
]
# The cut of each value: the same JSON, with no cut.
MUTANTS += [
    (f"the value is not cut on the line: {what}", file, old, old.replace(")}", ", 10**6)}", 1), ITC(IT_CUT, *cases))
    for what, file, old, cases in (
        ("an ARN of a role, user or group", AWS, "the Arn {_shown(arn)} is not",
         ("a-role-arn", "a-user-arn", "a-group-arn")),
        ("a policy ARN an entry attaches", AWS, "the PolicyArn {_shown(p['PolicyArn'])} in",
         ("a-policy-arn-a-role-attaches", "a-policy-arn-a-user-attaches", "a-policy-arn-a-group-attaches",
          "a-second-policy-arn-a-role-attaches")),
        ("a customer managed policy's ARN", AWS, "Policies: the Arn {_shown(p['Arn'])} is not", ("a-policy-arn",)),
        ("a group of a user", AWS, "the group {_shown(g)} in GroupList",
         ("a-group-a-user-is-in", "a-second-group-a-user-is-in")),
        ("a bucket name", AWS, "the bucket name {_shown(b['Name'])} is not", ("a-bucket-name",)),
        ("a repository name", GHC, "the repository name in {_shown(full)} is not", ("a-repository-name",)),
        ("a ruleset's source", GHC, " {_shown(r['source'])} of a ruleset",
         ("a-ruleset-source", "a-second-ruleset-source")),
        ("a secret's name, a workflow's path or an environment's name", GHC, "the {field} {_shown(i[field])} is not",
         ("a-secret-name", "a-second-secret-name", "a-workflow-path", "an-environment-name")),
        ("a Kubernetes object's name", K8S, "the name {_shown(md['name'])} is not",
         ("a-pod-name", "a-namespace-name", "a-service-name", "a-service-account-name", "a-network-policy-name")),
        ("a Kubernetes object's namespace", K8S, " {_shown(md['namespace'])} is not",
         ("a-pod-namespace", "a-service-namespace", "a-service-account-namespace", "a-network-policy-namespace")),
        ("the service account a pod names", K8S, "the serviceAccountName {_shown(account)} is not",
         ("the-service-account-a-pod-runs-as",)),
        ("an agent's name", AIC, "the agent name {_shown(a['name'])} is not", ("an-agent-name",)),
        ("the pod an agent runs in", AIC, "the {k} {_shown(run[k])} in runs_in",
         ("the-cluster-an-agent-runs-in", "the-namespace-an-agent-runs-in", "the-pod-an-agent-runs-in")),
        ("a model endpoint", AIC, "the model endpoint {_shown(a['model']['endpoint'])} is not", ("a-model-endpoint",)),
        ("a tool's name", AIC, "the tool name {_shown(t['name'])} is not", ("a-tool-name", "a-second-tool-name")),
        ("a data source's name", AIC, "the data source name {_shown(r['name'])} is not", ("a-data-source-name",)),
    )
]
# The cut of the name before the value: the same JSON, with no cut.
MUTANTS += [
    (f"the name before the value is not cut: {what}", file, old, old.replace(")}", ", 10**6)}", 1), ITC(IT_CTX, case))
    for what, file, old, case in (
        ("an agent's, before the pod it runs in", AIC, "f\"agent {_shown(a['name'])}: the {k}",
         "an-agent-before-the-pod-it-runs-in"),
        ("an agent's, before its model endpoint", AIC, "f\"agent {_shown(a['name'])}: the model endpoint",
         "an-agent-before-its-model-endpoint"),
        ("an agent's, before a tool", AIC, "f\"agent {_shown(a['name'])}: the tool name", "an-agent-before-a-tool"),
        ("a tool's, before a data source", AIC, "f\"tool {_shown(t['name'])}: the data source name",
         "a-tool-before-a-data-source"),
        ("a pod's, before its namespace", K8S, "f\"{item['kind']} {_shown(md['name'])}: the namespace\"",
         "a-pod-before-its-namespace"),
        ("a pod's, before its service account", K8S, "f\"Pod {_shown(item['metadata']['name'])}: the serviceAccountName",
         "a-pod-before-its-service-account"),
        ("a repository's, before a ruleset", GHC, "f\"{_shown(full)}: {part}: the source\"",
         "a-repository-before-a-ruleset"),
        ("a repository's, before a secret, a workflow or an environment", GHC, "f\"{_shown(full)}: {part}: the {field}",
         "a-repository-before-a-secret"),
    )
]

MUTANTS += REVIEWER_MUTANTS


def pytest(node):
    env = dict(os.environ, PYTHONPATH="src", PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", node],
                          cwd=ROOT, env=env, capture_output=True, text=True).returncode


# ask tests from before slice 2c, which have no mutant; every later ask test must have one.
ASK_BEFORE_2C = {"test_ask_runs_a_valid_query_read_only", "test_ask_query_language_is_checked_without_a_model",
                 "test_ask_limit_stops_the_answer"}


def chain_tests():
    """Tests that must each have a mutant: A to F in the chain file, every export, NetworkPolicy,
    order, IAM user, source, GitHub, unknown-attr, trust, OIDC, Entra ID, Falco, hardening, time-bounds, estate, exit-code, egress, schema-version, ARN-field-mark, journal-size, packaging
    (but the test that builds the wheel), machine-output, stays-open, docs, dead-trust, unread-group, MCP, forward, API, console, path-open, policy-variable, Google Cloud, grant-lines, unread-policy, future-change, self-owned, estate-file, member-forms and id-text test,
    and every ask test since slice 2c."""
    out = []
    for file, keep in ((CHAIN, lambda n: n[:7] in {f"test_{c}_" for c in "abcdef"}), (EXP, lambda n: True),
                       (NET, lambda n: True), (SHADOW, lambda n: True), (ORDER, lambda n: True),
                       (ASK, lambda n: n not in ASK_BEFORE_2C), (USERS, lambda n: True),
                       (SOURCES, lambda n: True), (GH, lambda n: True), (UNK, lambda n: True),
                       (TR, lambda n: True), (OD, lambda n: True), (ENT, lambda n: True),
                       (FA, lambda n: True), (HD, lambda n: True), (TB, lambda n: True), (EST, lambda n: True), (XC, lambda n: True), (EG, lambda n: True),
                       (SV, lambda n: True), (AM, lambda n: True), (JS, lambda n: True), (PK, lambda n: n != PK_BUILD), (MO, lambda n: True),
                       (SO, lambda n: True), (DOCS, lambda n: True), (DK, lambda n: True), (UG, lambda n: True),
                       (MC, lambda n: True), (FW, lambda n: True), (AP, lambda n: True),
                       (CO, lambda n: True), (PO, lambda n: True), (PV, lambda n: True),
                       (GC, lambda n: True), (GL, lambda n: True), (GU, lambda n: True), (FC, lambda n: True),
                       (SOW, lambda n: True), (EF, lambda n: True), (MF, lambda n: True), (IT, lambda n: True)):
        tree = ast.parse((ROOT / file).read_text())
        out += [(file, n.name) for n in tree.body if isinstance(n, ast.FunctionDef)
                and n.name.startswith("test_") and keep(n.name)]
    return sorted(out)


def tree_state():
    out = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True).stdout
    digest = hashlib.sha256()
    for path in sorted((ROOT / "src").rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            digest.update(path.read_bytes())
    return out, digest.hexdigest()


def main():
    covered = {(node.split("::", 1)[0], node.split("::", 1)[1].split("[", 1)[0]) for *_, tests in MUTANTS
               for node in tests}
    missing = [f"{f}::{t}" for f, t in chain_tests() if (f, t) not in covered]
    if missing:
        print("tests with no mutant:", ", ".join(missing))
        return 1
    named = {node for *_, tests in MUTANTS for node in tests}
    env = dict(os.environ, PYTHONPATH="src", PYTHONDONTWRITEBYTECODE="1")
    collected = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", CHAIN,
                                NET, SHADOW, ORDER, USERS, SOURCES, GH, UNK, TR, OD, ENT, FA, HD, TB, EST, XC, EG, SV, AM, JS, PK, MO, SO, DOCS, DK, UG, MC, FW, AP, CO, PO, PV, GC, GL, GU, FC, SOW, EF, MF, IT], cwd=ROOT, env=env,
                               capture_output=True, text=True).stdout.split()
    files = (NET, SHADOW, ORDER, USERS, SOURCES, GH, UNK, TR, OD, ENT, FA, HD, TB, EST, XC, EG, SV, AM, JS, PK, MO, SO, DOCS, DK, UG, MC, FW, AP, CO, PO, PV, GC, GL, GU, FC, SOW, EF, MF, IT)
    loose = [n for n in collected if "[" in n and n.startswith((CHAIN,) + files) and n not in named]
    for n in loose:
        print(f"parametrized case with no mutant of its own: {n}")
    if any(n.startswith(files) for n in loose):
        return 1
    nodes = sorted(named)
    baseline = [n for n in nodes if pytest(n) != 0]
    if baseline:
        print("tests that fail before any mutation:", ", ".join(baseline))
        return 1
    start = tree_state()
    results = []
    for name, file, old, new, tests in MUTANTS:
        path = ROOT / file
        original = path.read_text(encoding="utf-8")
        if original.count(old) != 1:
            results.append((name, "-", f"ANCHOR NOT FOUND EXACTLY ONCE ({original.count(old)})"))
            continue
        try:
            path.write_text(original.replace(old, new), encoding="utf-8")
            for node in tests:
                code = pytest(node)
                verdict = "caught" if code == 1 else ("SURVIVED" if code == 0 else f"BROKEN (exit {code})")
                results.append((name, node.split("::", 1)[1], verdict))
        finally:
            path.write_text(original, encoding="utf-8")
    width = max(len(r[0]) for r in results)
    for name, node, verdict in results:
        print(f"{verdict:<10} {name:<{width}}  {node}")
    caught = sum(r[2] == "caught" for r in results)
    print(f"\n{len(MUTANTS)} mutants, {len(results)} mutant-test pairs, {caught} caught, "
          f"{len(results) - caught} not caught; {len(chain_tests())} A-F, export, NetworkPolicy, -NP,"
          " order, ask, IAM user, source, GitHub, unknown-attr, trust, OIDC, Entra ID, Falco, hardening, time-bounds, estate, exit-code, egress, schema-version, ARN-field-mark, journal-size, packaging, machine-output, stays-open, docs, dead-trust, unread-group, MCP, forward, API, console, path-open, policy-variable, Google Cloud, grant-lines, unread-policy, future-change, self-owned, estate-file, member-forms and id-text tests,"
          " all covered")
    if tree_state() != start:
        print("THE TREE CHANGED during the run")
        return 1
    return 0 if caught == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
