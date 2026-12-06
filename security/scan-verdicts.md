# Claude Security plugin scan of dfcee63: verdicts

Internal working file for the 0.7.1 verification of the Claude Security plugin scan candidates. It is not for publication before the release.

| ID | Verdict | Tests | Evidence |
|---|---|---|---|
| C1 | FIXED | node:scan_c1_listen_address_must_be_loopback_port, node:scan_c1_planted_ckb_toml_runs_no_command, node:scan_c1_csr_config_rpc_url_runs_no_command, node:scan_c1_write_instance_config_refuses_bad_url, node:scan_c1_rpc_argument_is_checked_and_normalised, node:scan_c1_config_values_are_written_as_data | Real (root code execution from a local account). Reproduced before fix: a planted <dir>/data/network/secret_key plus ckb.toml with listen_address "127.0.0.1:<fake node port>/<sed delimiter>;1e<program>;#" was returned by rpc_url_from_ckb_toml, accepted by find_nodes (curl ignores the path, the fake node answers) and spliced into the sed program of write_instance_config, which ran the program (marker file created; scan_c1_planted_ckb_toml_runs_no_command and scan_c1_csr_config_rpc_url_runs_no_command failed). The same URL through an existing config (line 292 of dfcee63) also ran it, --rpc accepted any suffix, and scan_c1_config_values_are_written_as_data failed because no data-safe writer existed. Fix: one validator loopback_rpc_url (scripts/install.sh:115) accepts only http://127.0.0.1, localhost or [::1] with a port of 1 to 5 digits in 1..65535 and nothing after it, and prints http://127.0.0.1:<port>; it is used for --rpc (scripts/install.sh:101), ckb.toml (scripts/install.sh:199), configs in the data dir (scripts/install.sh:209) and again inside write_instance_config (scripts/install.sh:385), which stops on anything else. No value is spliced into a sed program any more: every config write goes through toml_edit (scripts/install.sh:139), which passes the value to awk through the environment and writes it with printf, and refuses line breaks. The written configs are byte-identical to the old sed output for valid values. |
| C2 | FIXED | node:scan_c2_found_key_path_runs_no_command, node:scan_c2_configured_key_path_runs_no_command, node:scan_c2_key_argument_path_is_checked, node:scan_c2_key_path_rule, node:scan_c2_set_key_writes_the_path_as_data | Real (root code execution from a local account or from the csr account). Reproduced before fix: a 0600 file at <tmp>/x<sed delimiter>;1e<program>;#/data/network/secret_key, offered by the disk search, by p2p_key_file in the csr-owned config and by --key, reached set_key_in_config, whose sed program (both the commented-line branch and the insert-after-rpc_url branch) ran the program as the installer user (marker created in all three scan_c2_*_runs_no_command tests). Fix: safe_key_path (scripts/install.sh:127) accepts only absolute paths of A-Z a-z 0-9 . _ / - without // or ..; setup_identity checks every candidate first and skips any other path with a warning before ACL, config or drop-in (scripts/install.sh:499); set_key_in_config refuses such a path itself and writes through toml_edit as data (scripts/install.sh:433). Real node paths (e.g. /mnt/ps_data/02_NervosNetwork/...) still pass. |
| C27 | DUPLICATE C2 | - | Same root cause as C2: the key path (here from p2p_key_file in the csr-owned config, or the disk search) was spliced into the sed program of set_key_in_config. The configured-path variant is covered by node:scan_c2_configured_key_path_runs_no_command, which created the marker before the fix. |
| C38 | DUPLICATE C1 | - | Same root cause as C1: an RPC URL with unchecked text after the port (here rpc_url from a config owned by csr, read by configured_rpc_urls) was spliced into the root sed program of write_instance_config. Covered by node:scan_c1_csr_config_rpc_url_runs_no_command (marker created before the fix) and node:scan_c1_write_instance_config_refuses_bad_url. |
| C62 | FIXED | node:scan_c62_dropin_refuses_unit_syntax_in_key_path, node:scan_c62_home_key_with_mount_syntax_is_skipped | Real (unit-file value injection; impact limited to the mount list of csr@<net>). Reproduced before fix: write_dropin wrote BindReadOnlyPaths=/home/a b/k, /home/a:/etc/shadow/k and /home/a/%h/k unchanged into the drop-in (scan_c62_dropin_refuses_unit_syntax_in_key_path failed), and setup_identity accepted a home key whose path held a space and a colon and reported it proven (scan_c62_home_key_with_mount_syntax_is_skipped failed). Fix: the key-path rule of C2 excludes space, colon, percent, quotes and backslash; setup_identity skips such a path with a warning (scripts/install.sh:499) and write_dropin refuses to write one into a unit file (scripts/install.sh:470). Plain home paths still get the same drop-in. |
| C16 | FIXED | node:scan_c16_installer_key_matches_update_rs, node:scan_c16_good_signature_raw_and_hex, node:scan_c16_wrong_key_refused, node:scan_c16_changed_file_refused, node:scan_c16_malformed_signature_refused, node:scan_c16_missing_openssl_stops, node:scan_c16_unsigned_release_installs_nothing, node:scan_c16_signed_release_installs, node:scan_c16_signature_is_checked_before_any_hash | Real: install_binary trusted SHA256SUMS from the same release as the tarball. Reproduced before fix: with a fake release served via file:// that had no SHA256SUMS.sig, or a signature by another key, install_binary went on to the install commands (scan_c16_unsigned_release_installs_nothing failed; the key constant and verify_sums_signature did not exist). Fix (RD4): constant RELEASE_PUBKEY_PEM (scripts/install.sh:59), SubjectPublicKeyInfo of RELEASE_PUBKEY from runner/src/update.rs, compared by a test; verify_sums_signature SUMS SIG PEM (scripts/install.sh:294) accepts 64 raw bytes or 128 hex digits with surrounding white space (like parse_sig), refuses NUL bytes and files over 1 KiB, and returns 0 only when openssl pkeyutl -verify -rawin succeeds; without openssl it stops with a clear message (openssl is also added to the tools check_system installs). install_binary downloads SHA256SUMS.sig, writes the constant to a temp file and verifies before it reads any name or hash (scripts/install.sh:339); on failure, or with the all-zero key, it stops before anything is installed. The happy path is tested with a test key. Not done (out of scope): version downgrade check and signing the manual commands in docs. |
| L1 | FIXED | node:scan_l1_tarball_name_from_sums_is_checked | Lead at the checksum line of install_binary. Besides the missing signature (C16), the tarball name was taken unchecked from SHA256SUMS and used as a download path, a URL and a grep pattern. Reproduced before fix: a SHA256SUMS listing ../evil-linux-x86_64.tar.gz (with a matching hash) made curl write the download outside the installer temp directory (scan_l1_tarball_name_from_sums_is_checked failed: the file appeared in TMPDIR); two Linux lines also passed into the name. With C16 fixed this needs the release key, so it is defence in depth. Fix: release_tarball (scripts/install.sh:321) requires exactly one line <64 hex>  csr-<A-Za-z0-9._->-linux-x86_64.tar.gz without .. and the hash check matches the name exactly with awk instead of a grep regex (scripts/install.sh:344). |
| L2 | DUPLICATE C1 | - | The lead line is the host check in rpc_url_from_ckb_toml that took everything after the last colon as the port; that is the root cause of C1 and is fixed there (port now 1..65535 digits only, scripts/install.sh:199), tested by node:scan_c1_listen_address_must_be_loopback_port. |
| L3 | NO-ISSUE | - | Lead at choose_rpc returning the only answering URL without a question (scripts/install.sh:215). Reviewed: every URL that can reach choose_rpc is now a normalised http://127.0.0.1:<port> (from --rpc scripts/install.sh:101, ckb.toml scripts/install.sh:199, csr configs scripts/install.sh:209, or the constant default), the value is only written through toml_edit as data, and an unchosen case with several URLs and no terminal stops (scripts/install.sh:216). Auto-selecting a single answering loopback node is the documented design; each found node is printed before setup (scripts/install.sh:276). See Notes for the remaining design question (a local user who answers on a loopback port as a node). |
| C8 | OPEN | - | - |
| C15 | OPEN | - | - |
| C23 | OPEN | - | - |
| C31 | OPEN | - | - |
| C48 | OPEN | - | - |
| C22 | OPEN | - | - |
| C52 | OPEN | - | - |
| C57 | OPEN | - | - |
| C61 | OPEN | - | - |
| L5 | OPEN | - | - |
| L6 | OPEN | - | - |
| L7 | OPEN | - | - |
| L12 | OPEN | - | - |
| C24 | OPEN | - | - |
| C43 | OPEN | - | - |
| C44 | OPEN | - | - |
| C45 | OPEN | - | - |
| C46 | OPEN | - | - |
| C49 | OPEN | - | - |
| C50 | OPEN | - | - |
| C51 | OPEN | - | - |
| C54 | OPEN | - | - |
| C64 | OPEN | - | - |
| C152 | OPEN | - | - |
| C35 | OPEN | - | - |
| C36 | OPEN | - | - |
| L4 | OPEN | - | - |
| L13 | OPEN | - | - |
| C3 | OPEN | - | - |
| C30 | OPEN | - | - |
| C17 | OPEN | - | - |
| C56 | OPEN | - | - |
| C12 | OPEN | - | - |
| C32 | OPEN | - | - |
| C33 | OPEN | - | - |
| C53 | OPEN | - | - |
| C6 | OPEN | - | - |
| C7 | OPEN | - | - |
| C13 | OPEN | - | - |
| C37 | OPEN | - | - |
| C10 | OPEN | - | - |
| C55 | OPEN | - | - |
| C59 | OPEN | - | - |
| C63 | OPEN | - | - |
| C29 | OPEN | - | - |
| C18 | OPEN | - | - |
| C34 | OPEN | - | - |
| C4 | OPEN | - | - |
| C25 | OPEN | - | - |
| C26 | OPEN | - | - |
| C58 | OPEN | - | - |
| C39 | OPEN | - | - |
| C14 | OPEN | - | - |
| C19 | OPEN | - | - |
| C20 | OPEN | - | - |
| C60 | OPEN | - | - |
| C11 | OPEN | - | - |
| C40 | OPEN | - | - |
| C47 | OPEN | - | - |
| C28 | OPEN | - | - |
| C41 | OPEN | - | - |
| C42 | OPEN | - | - |
| C5 | OPEN | - | - |
| C9 | OPEN | - | - |
| C21 | OPEN | - | - |
| L8 | OPEN | - | - |
| L9 | OPEN | - | - |
| L10 | OPEN | - | - |
| L11 | OPEN | - | - |

## Notes

- Group 2: `low-index.md` C77 and C153 (both `setup_identity` / `grant_key_access`) are not the value-splicing cause of group 2; they stay Low for 0.7.2 (C153 is close to C15/C23 of group 3).
- Group 2 open question (L3): the installer treats whatever answers on a loopback port with a CKB chain name as a node. A local user can run such a listener (on the default 8114 when it is free, or on the port of a planted ckb.toml) and the installer would set up an instance for it without asking if it is the only answer for its network. No command execution or file access follows from it any more, but the owner may want a confirmation for nodes found only through a ckb.toml that root does not own, in 0.7.2.

