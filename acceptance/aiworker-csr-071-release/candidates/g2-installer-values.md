# Scan candidates, group g2-installer-values: Linux installer: values in sed programs and the release signature

Unverified output of the Claude Security plugin scan of commit `dfcee63` (6 Dec 2026). Every statement here is a
claim to check against the code, not a fact. Line numbers refer to `dfcee63`.

## C1: Root installer builds a sed script from the listen_address of any ckb.toml it finds, so a local user can run commands as root

- Location: `scripts/install.sh:300` (write_instance_config)
- Scan severity / confidence: HIGH / HIGH (unverified); CWE-94 (also CWE-74); reports merged: 2
- Preconditions:
  - The attacker has a local account, or code execution as a service that can write under a scanned root, and can listen on a loopback port
  - An administrator runs install.sh, for a first install or the documented upgrade, without --rpc
  - The attacker's URL is the only one answering for its network, for example mainnet on a testnet-only machine, or the administrator selects it
- Impact: An unprivileged local account, or a compromised service that can write under a scanned directory such as /var/lib, gets full root code execution.

Rationale: Source: listen_address in a ckb.toml that any local account can place next to a file named network/secret_key under /home, /var/lib, /srv or another scanned root. rpc_url_from_ckb_toml checks only the text before the last colon and never checks that the rest is a numeric port. Sink: root puts that text unescaped into a GNU sed script. A `|` ends the s command, and `1e<cmd>` then makes sed run a shell command. --rpc values go through parse_args, which also leaves the suffix unchecked, but those come from the operator. I read every hop: find_keys, find_nodes, choose_rpc, discover_nodes, setup_instance, check_node and write_instance_config. There is no escaping and no sed --sandbox. If only one URL answers for a network, choose_rpc does not ask. I did not run it. The result rests on the documented GNU sed `e` command and on curl accepting `|` and `;` in a URL path. Also CWE-74: Source: listen_address in a ckb.toml that find_keys locates under directories local users can write, such as /home. Sink: the root sed program. rpc_url_from_ckb_toml checks only the host part. Nothing checks that the text after the last colon is a port number, and it is not escaped for sed, whose program language can run commands and write files. The URL must also answer as a CKB node, which a local user's own loopback listener can do. If it is the only answer for a network, choose_rpc returns it without a question. Not settled: no run was made, so it is unconfirmed which special characters curl accepts in the URL before sed receives it.

Exploit scenario: The machine has a genuine testnet node. Local user alice creates /home/alice/x/data/network/secret_key. She also creates /home/alice/x/ckb.toml with `[rpc]` and `listen_address = "127.0.0.1:9999/|;1e/home/alice/p;#"`. She runs a small HTTP server on 127.0.0.1:9999. It returns `"chain":"ckb"` for get_blockchain_info and normal results for local_node_info and get_indexer_tip. The administrator runs `sudo bash install.sh`. Hers is the only mainnet URL, so it is chosen without a question. Line 300 becomes `s|...|rpc_url = "http://127.0.0.1:9999/|;1e/home/alice/p;#"|`, and sed runs /home/alice/p as root. On a later run with an existing config, line 292 has the same flaw.

Evidence (as the scan quoted it, line numbers may have moved):

    find_keys: find "${roots[@]}" -xdev -maxdepth 8 -type f -path '*/network/secret_key'   # roots include /home, /var/lib, /srv, /opt
    find_nodes: if u="$(rpc_url_from_ckb_toml "${k%/data/network/secret_key}/ckb.toml")"; then cands+=("$u"); fi
    rpc_url_from_ckb_toml: case "${addr%:*}" in 127.0.0.1|0.0.0.0|localhost) echo "http://127.0.0.1:${addr##*:}" ;;
    choose_rpc: if [ $# -eq 1 ]; then echo "$1"; return; fi
    292: sed -i -E "s|^rpc_url...|rpc_url = \"$url\"|" "$f"
    298: sed -i \
    300: -e "s|^rpc_url = \"[^\"]*\"|rpc_url = \"$url\"|" \

Snippet:

        -e "s|^rpc_url = \"[^\"]*\"|rpc_url = \"$url\"|" \

Scan recommendation: In rpc_url_from_ckb_toml, norm_rpc, parse_args and configured_rpc_urls, accept only http://<loopback>:<1-5 digit port>. Do not build sed scripts from data: write the TOML value with a tool that treats it as data, such as a csr subcommand. Run sed with --sandbox as an extra safeguard. Ignore ckb.toml and key files not owned by root or by the user running the node. Also CWE-74: Accept only a numeric port from 1 to 65535 and rebuild the URL from the checked parts. Do not put data in a sed program; let the csr binary edit the TOML as user csr. Ignore node folders not owned by root or the node's account.

## C2: A discovered key path is placed unescaped in a sed program that root runs

- Location: `scripts/install.sh:344` (set_key_in_config)
- Scan severity / confidence: HIGH / MEDIUM (unverified); CWE-74; reports merged: 1
- Preconditions:
  - A local account that can create folders below a searched directory or run a process named ckb
  - An administrator runs the installer without --no-identity
  - The candidate is the only one, or it is accepted by the operator or -y
  - GNU sed
- Impact: A local user can gain root.

Rationale: Source: directory names from the disk search, or the -C argument of any process named ckb. A local user controls both. Sink: the root sed program at line 344, with the same flaw at line 342, which the shipped example config uses. File names can contain the sed delimiter, and no step escapes or rejects it. The mode check does not check the owner or path text. A single candidate is used without a question, and -y accepts the first of several. Not settled: no run was made. If the real node's ckb.toml matches the RPC URL, the user's key must match too and be selected.

Exploit scenario: A local user creates a node-like folder whose name contains sed syntax. When the administrator runs the installer and that candidate is selected, its path becomes part of a sed program that runs as root.

Evidence (as the scan quoted it, line numbers may have moved):

    330: for r in /var/lib /home /root /opt /srv /data /mnt /media ...
    336: find "${roots[@]}" -xdev -maxdepth 8 -type f -path '*/network/secret_key' ...
    342: sed -i -E "s|^[#[:space:]]*p2p_key_file[[:space:]]*=.*|p2p_key_file = \"$1\"|" "$CONF"
    344: sed -i -E "s|^(rpc_url...)$|\1\np2p_key_file = \"$1\"|" "$CONF"
    407: if [ ${#candidates[@]} -gt 1 ] && ! ask "use the key $k ?" y; then continue; fi

Snippet:

        sed -i -E "s|^(rpc_url[[:space:]]*=.*)$|\1\np2p_key_file = \"$1\"|" "$CONF"

Scan recommendation: Reject key paths with characters outside a small safe set. Require the file and its parent directories to belong to root or the node's account. Write the value with a TOML-aware command that runs as csr, and always show the path before use.

## C27: Root installer puts the node key path into a sed script unescaped, so a crafted path runs commands as root

- Location: `scripts/install.sh:342` (set_key_in_config)
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-94; reports merged: 1
- Preconditions:
  - The attacker has code execution as csr, or a local account that can create files under a scanned directory
  - An administrator runs install.sh; rerunning it is the documented upgrade method
  - If the path comes from the disk search, it must be the only candidate or be accepted at the prompt, which defaults to yes
- Impact: The unprivileged csr service account, or a local user whose planted path is selected, gets root.

Rationale: Source: the key path. It comes either from p2p_key_file in /var/lib/csr/csr-<net>.toml, which the csr account owns, or from a disk search of /home, /var/lib and other folders where local users can create files. Sink: root puts it into a GNU sed script with `|` as the delimiter. A path containing `|;1e/path/to/cmd;#` ends the s command and uses sed's `e` command to run a shell command. The only checks are that the file exists and that its mode has no bits for other users. The attacker can meet both, because `|`, `;` and `#` are valid in file names. A configured path is the only candidate, so no question is asked. For a planted path found on disk, it depends on candidate order, and the prompt defaults to yes. I did not run it. It relies on the documented GNU sed `e` command.

Exploit scenario: An attacker running as csr creates an executable /var/lib/csr/p. The attacker also creates the directories and file for `/var/lib/csr/x|;1e/var/lib/csr/p;#/k` with mode 0600, then sets p2p_key_file to that path in csr-testnet.toml. The administrator reruns install.sh to upgrade. The file passes the checks and no prompt appears. The sed script becomes `s|...|p2p_key_file = "/var/lib/csr/x|;1e/var/lib/csr/p;#/k"|`, so /var/lib/csr/p runs as root. On a first install, a local user can instead create a path such as `/home/alice/x|;1e/home/alice/p;#/data/network/secret_key`. It works when that path is the only candidate or the administrator accepts it.

Evidence (as the scan quoted it, line numbers may have moved):

    391: configured="$(sed -nE 's/^p2p_key_file[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$CONF" | head -1)"
    394: elif [ -n "$configured" ]; then candidates=("$configured")
    395: else mapfile -t candidates < <(keys_for_node "$RPC")
    403: [ -f "$k" ] || { warn ...; continue; }
    407: if [ ${#candidates[@]} -gt 1 ] && ! ask "use the key $k ?" y; then continue; fi
    409: set_key_in_config "$k"
    342: sed -i -E "s|...|p2p_key_file = \"$1\"|" "$CONF"
    344: sed -i -E "s|^(rpc_url...)$|\1\np2p_key_file = \"$1\"|" "$CONF"

Snippet:

        sed -i -E "s|^[#[:space:]]*p2p_key_file[[:space:]]*=.*|p2p_key_file = \"$1\"|" "$CONF"

Scan recommendation: Reject key paths with characters outside a strict allow-list. Write the value without a sed script, for example with a csr subcommand run as the csr user. Use sed --sandbox wherever sed remains. Treat values read from the csr-owned config as untrusted.

## C38: rpc_url from a config that csr owns is placed unescaped in a sed program that root runs on reinstall

- Location: `scripts/install.sh:292` (write_instance_config)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-74; reports merged: 1
- Preconditions:
  - Code execution as csr
  - An administrator runs the installer again
  - The changed URL answers as a node and is selected
- Impact: The service account can gain root, which breaks the boundary between csr and the system.

Rationale: Source: rpc_url in /var/lib/csr/csr-*.toml, which the csr account can write. Sink: the root sed program. configured_rpc_urls checks only a prefix and accepts any other text except a double quote. The installer does this before the runner's stricter URL validation. Not settled: no run was made. The URL must pass curl and answer as a node, and it must be the only answer for its network or be selected by the operator.

Exploit scenario: A compromised csr account changes its configured RPC address. When the administrator runs the installer again to upgrade, that text becomes part of a root sed program.

Evidence (as the scan quoted it, line numbers may have moved):

    156: u="$(sed -nE 's/^rpc_url[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$f" | head -1)"
    157: case "$u" in http://127.0.0.1:*|http://localhost:*|http://\[::1\]:*) norm_rpc "$u" ;; esac
    198: ... done < <(configured_rpc_urls)
    292: sed -i -E "s|...|rpc_url = \"$url\"|" "$f"

Snippet:

        sed -i -E "s|^rpc_url[[:space:]]*=[[:space:]]*\"[^\"]*\"|rpc_url = \"$url\"|" "$f"

Scan recommendation: Strictly parse every URL from the data directory, including a numeric port and no extra text. Edit csr-owned configs as csr with a TOML-aware command, not with root sed.

## C62: A discovered key path is written to a systemd bind-mount option without escaping

- Location: `scripts/install.sh:377` (write_dropin)
- Scan severity / confidence: MEDIUM / LOW (unverified); CWE-116; reports merged: 1
- Preconditions:
  - A local account that can create folders under /home
  - An administrator runs the installer and the candidate is selected
  - systemd accepts the resulting mount entries
- Impact: A local user can change the files that csr sees. If this affects a file the service runs, the user could run code as csr and reach its wallet and storage keys. Otherwise, the service may not start.

Rationale: Source: a path under /home, including folder names that a local user controls. Sink: BindReadOnlyPaths in a root-owned unit file. This option uses spaces between entries, colons between source and destination, and percent signs for specifiers. None are quoted or escaped. A crafted path can therefore change the mount list for the csr service. The search reads one path per line, so this route cannot add a new unit directive. Not settled: no run was made. It is unconfirmed whether the search depth, mount order and private mounts allow a useful change to files that the service runs. The candidate must also be selected.

Exploit scenario: A local user creates a node-like folder whose name contains mount-list syntax. If the installer selects it, systemd can apply a mount the administrator did not intend when it starts csr.

Evidence (as the scan quoted it, line numbers may have moved):

    336: find "${roots[@]}" -xdev -maxdepth 8 -type f -path '*/network/secret_key' ...
    375: if hidden_by_unit "$1"; then
    377: printf '...ProtectHome=tmpfs\nBindReadOnlyPaths=%s\n' "$1" > "$dropin"
    423: write_dropin "$k"

Snippet:

        printf '# Written by scripts/install.sh: the node key lives under a home directory.\n[Service]\nProtectHome=tmpfs\nBindReadOnlyPaths=%s\n' "$1" > "$dropin"

Scan recommendation: Refuse paths with whitespace, colons, percent signs, quotes, backslashes or control characters. Alternatively, apply systemd's documented quoting and escaping rules. Use a fixed destination for the key and check the unit before starting it.

## C16: The installer installs a root-owned binary and scripts without checking the release signature

- Location: `scripts/install.sh:258` (install_binary)
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-347 (also CWE-494); reports merged: 2
- Preconditions:
  - The attacker can replace release files
  - An administrator installs or upgrades with this script
- Impact: The attacker gains root on affected machines. The changed files can also replace the trusted updater and its pinned key.

Rationale: Source: files from the latest GitHub release. Sink: the root installation of csr, which the script then runs as root. It also installs the root update helper and systemd units. SHA256SUMS comes from the same release as the tarball, so its hash does not prove who approved the files. The release process provides SHA256SUMS.sig, and runner/src/update.rs checks it with a pinned ed25519 key, but this script never downloads it. HTTPS protects the connection, not the release contents. Someone who can also change install.sh on main can bypass a check for new downloads. A separately checked or saved installer would still be protected. Also CWE-494: Source: the tarball and SHA256SUMS from the same GitHub release. Anyone who can change one release asset can change both, so the checksum adds no proof of who made the release. Sink: root installs and immediately runs the binary, then installs a helper script and systemd units. Releases include SHA256SUMS.sig, and the in-app updater checks it against the pinned RELEASE_PUBKEY because release hosting is not trusted. The installer never downloads or checks that signature. It also has no version check, so a rerun can install an older release. The manual commands in docs/install.md and docs/quickstart.md use the same unsigned checksum. HTTPS and GitHub access control still protect the download. The flaw matters when someone can change releases but does not hold the offline release key. The installer script comes from the main branch, so protecting that branch does not protect release assets.

Exploit scenario: Someone who can replace GitHub release files, but does not have the offline release key, supplies a changed tarball and matching SHA256SUMS. The installer accepts both and runs the changed program as root.

Evidence (as the scan quoted it, line numbers may have moved):

    246: curl -fsSL -o "$tmp/SHA256SUMS" "$BASE/SHA256SUMS" || die ...
    249: curl -fsSL -o "$tmp/$tarball" "$BASE/$tarball" || die ...
    250: (cd "$tmp" && grep "  $tarball\$" SHA256SUMS | sha256sum -c --quiet -) || die ...
    257: [ -x "$BIN" ] && old="$("$BIN" version 2>/dev/null || true)"
    258: install -m 0755 -o root -g root "$dir/csr" "$BIN"
    263: install -m 0755 -o root -g root "$dir/install-update.sh" /usr/local/lib/csr/install-update.sh

Snippet:

      install -m 0755 -o root -g root "$dir/csr" "$BIN"

Scan recommendation: Pin the release public key in install.sh. Download SHA256SUMS.sig and verify it before using any data from SHA256SUMS, with no unsigned fallback. Require one exact tarball name and refuse an older version on upgrade. Publish a separate way to verify install.sh. Also CWE-494: Put the release public key in install.sh. Download SHA256SUMS.sig and verify it, for example with `openssl pkeyutl -verify -rawin`, before using SHA256SUMS. Stop if verification is not possible. If csr is already installed, verify with its pinned key. Reject older versions and add the signature check to the manual commands.

## L1: review lead

- Location: `scripts/install.sh:250`
- Noted by a researcher as a possible flaw; never followed up (highest priority of the 82 unfollowed places).

## L2: review lead

- Location: `scripts/install.sh:147`
- Noted as a possible flaw; never followed up.

## L3: review lead

- Location: `scripts/install.sh:163`
- Noted as a possible flaw; never followed up.
