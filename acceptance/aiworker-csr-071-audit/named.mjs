// Runs a test suite once and checks that every required regression test exists and passes.
// Usage: node named.mjs runner <phase>   (checks the runner tests of phases 1..<phase>)
//        node named.mjs contracts        (checks the contract tests of phase 12 and the csr-dev tests)
// Phase 11 also runs the tests that are also checked in the release profile (RELEASE), in a second cargo run.
import { spawnSync } from 'node:child_process';

const RUNNER = {
  1: ['audit_c_reader_rejects_large_content_length', 'audit_c_reader_stops_at_limit_without_length',
    'audit_c_reader_accepts_body_at_limit', 'audit_p4_1_monitor_answer_over_limit_is_error',
    'audit_p8_8_rpc_answer_over_limit_is_error', 'audit_p1_16_checked_capacity_sums',
    'audit_p4_1_network_answer_over_limit_is_error', 'audit_p4_1_monitor_info_over_limit_is_error'],
  2: ['audit_a_input_with_wrong_tx_hash_rejected', 'audit_a_capacity_taken_from_verified_tx', 'audit_a_absolute_fee_limit',
    'audit_p2_1_cell_with_longer_args_ignored', 'audit_p2_1_foreign_lock_input_not_signed',
    'audit_p8_1_understated_wallet_capacity_not_signed', 'audit_p8_1_localhost_uses_127_0_0_1',
    'audit_p5_1_fake_job_cell_not_settled', 'audit_p5_1_settlement_outputs_match_verified_inputs',
    'audit_p5_2_publish_update_type_built_locally', 'audit_p5_2_system_dep_group_built_in',
    'audit_p5_10_refresh_keeps_local_payout_and_endpoint', 'audit_p5_10_refresh_checks_attestation_signature'],
  3: ['audit_p1_1_invalid_dep_type_fails_only_that_run', 'audit_p1_1_invalid_output_hash_type_fails_only_that_run',
    'audit_p1_1_panic_in_submit_does_not_end_keeper', 'audit_p1_2_cells_query_invalid_hash_type_returns_code',
    'audit_p1_2_failure_stays_in_its_group', 'audit_p1_3_skeleton_size_and_counts_limited',
    'audit_p1_3_repeated_outpoints_rejected_before_rpc', 'audit_p1_9_kv_get_charged_full_size',
    'audit_p1_9_data_hash_charged_full_size', 'audit_p1_10_host_call_deadline',
    'audit_p1_11_revoked_service_not_started_or_sent', 'audit_p5_12_interrupted_runs_counted'],
  4: ['audit_p5_3_zero_fee_limit_not_run', 'audit_p5_3_unknown_refund_lock_not_run', 'audit_p5_3_permanent_error_not_retried',
    'audit_p5_3_low_max_cycles_does_not_jump_queue', 'audit_p5_6_job_near_expiry_not_run', 'audit_p6_4_underfunded_job_not_run',
    'audit_p6_8_oversized_job_not_run', 'audit_p5_9_refund_lock_lookup_bounded', 'audit_p5_9_watch_only_for_runnable_jobs',
    'audit_p5_4_guard_protects_old_deployments', 'audit_p5_4_guard_protects_32_byte_dual_lock_args',
    'audit_p3_10_approve_checks_shown_service_id'],
  5: ['audit_p5_7_dropped_parent_rebuilds_later_settlements', 'audit_p5_8_dead_dep_does_not_mark_lost',
    'audit_p5_11_settled_only_after_confirmations', 'audit_p8_5_no_final_state_while_not_synced',
    'audit_p2_4_journal_reserves_inputs_until_committed', 'audit_p2_4_replaced_payment_reported',
    'audit_p5_5_queue_loads_no_results', 'audit_p5_5_result_storage_limited', 'audit_p1_17_result_not_copied_into_event'],
  6: ['audit_p1_6_rule_kept_under_concurrent_watch', 'audit_p1_5_quota_counts_disk_cost_per_entry',
    'audit_p1_5_entry_count_limited', 'audit_p1_7_unreadable_rules_affect_only_their_service',
    'audit_p1_8_put_after_consume_refused', 'audit_p1_12_watch_requests_bounded',
    'audit_p1_13_deletion_waits_for_confirmations', 'audit_p1_14_tmp_files_removed_at_start',
    'audit_p1_15_total_quota_reserved', 'audit_p8_4_no_deletion_unless_synced'],
  7: ['audit_p3_1_every_write_needs_password_by_default', 'audit_p3_2_parallel_logins_limited',
    'audit_p3_3_aborted_login_keeps_slot', 'audit_p3_5_host_check_all_loopback_forms',
    'audit_p3_9_multibyte_type_id_rejected', 'audit_p2_7_prompt_uses_no_external_program',
    'audit_p2_7_prompt_hides_input_and_restores_the_terminal', 'audit_p3_5_host_check_uses_the_open_listener',
    'audit_p3_3_aborted_http_logins_run_two_hashes'],
  8: ['audit_p2_2_password_change_reaches_running_server', 'audit_p2_2_settings_save_keeps_new_hash',
    'audit_p3_4_send_needs_password_again', 'audit_p3_4_cookie_alone_not_enough', 'audit_p3_6_session_endpoint_stores_nothing',
    'audit_p3_6_lockout_uses_growing_delay', 'audit_p3_6_unlock_file_and_proxy_header',
    'audit_p3_7_logout_ends_session', 'audit_p3_7_cross_site_session_request_refused'],
  9: ['audit_p3_8_dashboard_header_timeout', 'audit_p4_3_ping_header_timeout', 'audit_p4_3_ping_connection_limit',
    'audit_p4_2_junk_does_not_block_signed_challenge', 'audit_p4_8_rejected_requests_not_stored',
    'audit_p4_5_outbound_accepts_only_checked_in_monitor', 'audit_p4_6_add_node_public_addresses_only',
    'audit_p4_7_monitor_error_code_sanitised', 'audit_p4_7_log_entry_size_limited', 'audit_p4_9_extreme_issued_at_rejected',
    'audit_p4_10_inbound_refused_when_off', 'audit_p4_11_sums_and_signature_small_limits',
    'audit_p3_8_production_dashboard_limits', 'audit_p4_3_production_ping_limits'],
  10: ['audit_p8_2_old_tip_not_synced', 'audit_p8_2_future_tip_not_synced', 'audit_p8_2_best_known_below_tip_not_synced',
    'audit_p8_3_genesis_hash_checked', 'audit_p8_6_rpc_url_change_waits_for_restart', 'audit_p8_7_whole_poll_timeout',
    'audit_p8_7_synced_state_expires', 'audit_p8_9_attest_request_needs_synced',
    'audit_p8_2_client_frozen_node_never_synced', 'audit_p8_2_client_height_zero_never_synced',
    'audit_p8_2_client_frozen_node_with_outages', 'audit_p8_2_client_counts_old_tips_while_synced',
    'audit_p8_3_client_requests_and_checks_genesis', 'audit_p8_7_node_and_resources_checked_before_runs'],
  11: ['audit_p1_4_run_local_uses_temporary_data_root', 'audit_p1_4_manifest_paths_restricted',
    'audit_p1_4_service_id_from_running_code', 'audit_p5_13_run_local_refused_on_mainnet',
    'audit_p5_13_approval_refused_on_mainnet', 'audit_p2_8_key_not_read_without_proof',
    'audit_p1_4_manifest_hard_links_refused', 'audit_p1_4_fake_identity_gets_own_storage_and_signature',
    'audit_p2_5_p2p_key_erased_after_each_use', 'audit_p2_5_no_p2p_key_copy_in_memory'],
};

// Also run in the release profile: they check what the optimised code leaves in memory.
const RELEASE = ['audit_p2_5_no_p2p_key_copy_in_memory'];

// Tests of csr-dev (checks before a deployment).
const DEV = ['audit_p6_7_job_lock_change_needs_new_registry_type_hash'];

const CONTRACTS = [
  'manifest_create_signed_only_by_attacker_rejected', 'manifest_create_signed_by_publisher_ok',
  'job_lock_refund_with_type_rejected', 'job_lock_refund_with_data_rejected', 'job_lock_tip_with_type_rejected',
  'job_lock_refund_path_short_refund_rejected', 'job_lock_refund_path_full_refund_ok',
  'registry_owner_path_acp_lock_rejected', 'registry_owner_path_sighash_ok', 'registry_stake_owner_acp_lock_rejected',
  'job_type_update_lock_change_rejected', 'job_type_update_unfunded_rejected', 'job_type_update_funded_run_ok',
  'job_type_payload_over_limit_rejected', 'job_lock_settle_at_payload_limit_ok',
  'config_clock_without_header_dep_rejected', 'config_clock_beyond_header_rejected', 'config_clock_within_header_ok',
  'config_lock_change_rejected',
  'registry_consent_v1_rejected', 'registry_consent_v2_other_owner_rejected', 'registry_consent_v2_expired_rejected',
  'registry_consent_v2_ok', 'registry_consent_v2_expiry_too_far_rejected',
  'registry_consent_v2_same_owner_reuse_accepted',
];

function run(args) {
  const r = spawnSync('bash', ['acceptance/a1/cargo.sh', ...args], { encoding: 'utf8', maxBuffer: 512 * 1024 * 1024 });
  return { status: r.status, out: `${r.stdout}\n${r.stderr}` };
}

const [kind, upto] = process.argv.slice(2);
// Each step is one cargo run and the tests that must pass in that run.
const steps = [];
if (kind === 'runner') {
  const n = Number(upto);
  if (!Number.isInteger(n) || n < 1 || n > 11) { console.error('usage: named.mjs runner <1..11>'); process.exit(2); }
  const wanted = Object.entries(RUNNER).filter(([k]) => Number(k) <= n).flatMap(([, v]) => v);
  steps.push([wanted, ['test', '-p', 'csr', '--bin', 'csr', '--', '--test-threads=1']]);
  if (n === 11) steps.push([RELEASE, ['test', '--release', '-p', 'csr', '--bin', 'csr', '--', '--test-threads=1', ...RELEASE]]);
} else if (kind === 'contracts') {
  steps.push([CONTRACTS, ['test', '--manifest-path', 'contracts/Cargo.toml', '-p', 'csr-contract-tests', '--', '--test-threads=1']]);
  steps.push([DEV, ['test', '-p', 'csr-dev', '--', '--test-threads=1']]);
} else {
  console.error('usage: named.mjs runner <phase> | contracts');
  process.exit(2);
}
for (const [wanted, args] of steps) {
  const r = run(args);
  const passed = [...r.out.matchAll(/^test (\S+) \.\.\. ok$/gm)].map((m) => m[1]);
  const missing = wanted.filter((w) => !passed.some((p) => p === w || p.endsWith(`::${w}`)));
  const dup = wanted.filter((w) => passed.filter((p) => p === w || p.endsWith(`::${w}`)).length > 1);
  if (r.status !== 0 || missing.length > 0) {
    console.log(r.out.slice(-40000));
    if (r.status !== 0) console.error(`cargo ${args.join(' ')} exited with ${r.status}`);
    if (missing.length) console.error(`required tests missing or not passing:\n  ${missing.join('\n  ')}`);
    process.exit(1);
  }
  if (dup.length) console.log(`note: names found more than once: ${dup.join(', ')}`);
  console.log(`cargo ${args.slice(0, args.indexOf('--')).join(' ')}: all ${wanted.length} required tests passed (${passed.length} tests passed in total)`);
}
