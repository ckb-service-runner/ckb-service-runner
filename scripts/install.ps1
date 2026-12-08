<#
CSR installer for Windows 10/11 x86_64 (PowerShell 5.1 or later). Windows support is a BETA: x86_64 only,
no code signing, no auto-update.

It finds the CKB full nodes on this PC (ckb.exe, or Neuron's internal MAINNET full node) and installs one CSR
instance per network, like scripts/install.sh does on Linux:
  testnet -> service CSR-testnet, %ProgramData%\csr\csr-testnet.toml, dashboard 8130, ping 8131
  mainnet -> service CSR-mainnet, %ProgramData%\csr\csr-mainnet.toml, dashboard 8140, ping 8141
On mainnet CSR is a node dashboard only: the Service Runtime stays off until Phase 2.
Neuron's testnet mode is a light client and is not supported.

Easiest: double-click install.cmd in the unpacked zip (it asks for Administrator rights and runs this script).
Or run it from the unpacked zip, in PowerShell started as Administrator:
  powershell -ExecutionPolicy Bypass -File .\install.ps1

Node key files are looked for only in known places: -CkbDir, the folders of the running ckb.exe processes (their
-C folder, which is also where Neuron keeps its internal node) and %APPDATA%\Neuron. Every key file the installer is
about to read is printed as "key candidate: <path>". Neuron's light-client folders (chains\light\...) are never
used. With -SearchWide (and only after you answer yes to a question) the user profile and LocalAppData are
searched as well.

What it does: copies csr.exe to %ProgramFiles%\csr, creates the data root %ProgramData%\csr, writes
csr-<network>.toml per node (only if it does not exist yet), links the node identity (the node's own
secret_key), registers one Windows service per network (CSR-<network>, delayed automatic start, restarts on
failure) that runs under the virtual account NT SERVICE\CSR-<network> (no password, not SYSTEM), restricts the
data root to Administrators and those accounts, gives each service account read-only access to exactly one file,
the node's P2P key, starts the services, and asks for a dashboard password. A firewall rule for the ping port is
added only when ranking.ping_mode is inbound or both (the default, outbound, opens no port). An older install with
a scheduled task running as SYSTEM (0.5.x/0.6.x) is migrated: the task is removed and the service takes over.
It never changes ckb.toml or the CKB node's data.

Updating: run the installer of the new zip again. It stops the services, replaces csr.exe, keeps configs, keys and
data, and starts the services again.

Parameters:
  -RepairDataRoot   take over an existing data folder that is not trusted (sets owner and permissions, lists
                    every key file in it, continues only after you type TRUST; never deletes keys)
  -Rpc <url[]>      node RPC URL(s) (loopback http only); may list a testnet and a mainnet node
  -CkbDir <dir[]>   folder(s) that contain a ckb.toml
  -SearchWide       also search the user profile and LocalAppData for node folders (asks first)
  -NoRanking        write [ranking] join = false
  -Source <dir>     the unpacked zip (default: the folder of this script)
  -NoBrowser        do not open the dashboard in the browser at the end
#>
[CmdletBinding()]
param(
    [string[]]$Rpc = @(),
    [string[]]$CkbDir = @(),
    [switch]$RepairDataRoot,
    [switch]$SearchWide,
    [switch]$NoRanking,
    [string]$Source = '',
    [switch]$NoBrowser
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- admin check
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Run PowerShell as Administrator (or double-click install.cmd, which asks for it)' -ForegroundColor Red
    exit 1
}

if (-not $Source) { $Source = $PSScriptRoot }
# Files from a downloaded zip carry the "from the internet" mark, which can block them or trigger prompts.
Get-ChildItem -LiteralPath $Source -Recurse -File -ErrorAction SilentlyContinue |
    Unblock-File -ErrorAction SilentlyContinue
$ProgData = $env:ProgramData
if (-not $ProgData) { $ProgData = 'C:\ProgramData' }
$ProgFiles = $env:ProgramFiles
if (-not $ProgFiles) { $ProgFiles = 'C:\Program Files' }
$Data = Join-Path $ProgData 'csr'
$InstallDir = Join-Path $ProgFiles 'csr'
$Exe = Join-Path $InstallDir 'csr.exe'
$Example = Join-Path $InstallDir 'csr.example.toml'
$script:RunningNodeDirs = @()
$script:LightClients = @()
$script:WideAnswer = $null

# ---------------------------------------------------------------- output helpers
function Write-Step([string]$Text) { Write-Host ''; Write-Host "==> $Text" -ForegroundColor Cyan }
function Write-Ok([string]$Text) { Write-Host "  OK $Text" -ForegroundColor Green }
function Write-Warn([string]$Text) { Write-Host "  ! $Text" -ForegroundColor Yellow }
function Stop-Install([string]$Text) { Write-Host ''; Write-Host "Error: $Text" -ForegroundColor Red; exit 1 }

# ---------------------------------------------------------------- helpers
function Test-LocalAbsolutePath([string]$Path) {
    # A path that comes from a source a normal user or the service account can write (a ckb.exe command line, the
    # service config) must be X:\... on a fixed local drive. Network (\\server\share), device (\\?\, \\.\),
    # relative, stream (second colon) and parent-folder (..) forms are refused before the file system is touched,
    # because opening a network path as Administrator starts a network login.
    if (-not $Path) { return $false }
    if ($Path -notmatch '^[A-Za-z]:\\') { return $false }
    if ($Path.IndexOf(':', 2) -ge 0) { return $false }
    if ($Path -match '[\x00-\x1f?*"<>|]') { return $false }
    if ($Path -match '(^|\\)\.\.(\\|$)') { return $false }
    try {
        if ([IO.DriveInfo]::new($Path.Substring(0, 1)).DriveType -ne [IO.DriveType]::Fixed) { return $false }
    } catch { return $false }
    return $true
}

function Test-PathHasLink([string]$Path) {
    # $true when the path, or any folder above it, is a link (junction, symbolic link) or cannot be inspected.
    $p = $Path
    while ($p) {
        try { $i = Get-Item -LiteralPath $p -Force -ErrorAction Stop } catch { return $true }
        if ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $true }
        $parent = Split-Path -Parent $p
        if (-not $parent -or $parent -eq $p) { break }
        $p = $parent
    }
    return $false
}

function Get-ChainNetwork([string]$Chain) {
    switch ($Chain) {
        'ckb' { return 'mainnet' }
        'ckb_testnet' { return 'testnet' }
        default { return $null }
    }
}

function Get-InstancePorts([string]$Net) {
    if ($Net -eq 'mainnet') { return @(8140, 8141) }
    return @(8130, 8131)
}

function Test-LoopbackUrl([string]$Url) {
    return ($Url -match '^http://(127\.0\.0\.1|localhost|\[::1\]):\d+')
}

function ConvertTo-LoopbackUrl([string]$Url) {
    # "localhost" is accepted but always connected as 127.0.0.1 (never resolved)
    return ($Url -replace '^(http://)localhost(:)', '${1}127.0.0.1${2}')
}

function Invoke-NodeRpc([string]$Url, [string]$Method) {
    # Returns the "result" of a JSON-RPC call, or $null on no answer or a JSON-RPC error
    # (a disabled module still answers HTTP 200, with an "error").
    try {
        $body = '{"id":1,"jsonrpc":"2.0","method":"' + $Method + '","params":[]}'
        $resp = Invoke-RestMethod -Uri $Url -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 5 -UseBasicParsing
        if ($null -eq $resp) { return $null }
        if ($resp.PSObject.Properties.Name -contains 'error' -and $null -ne $resp.error) { return $null }
        if ($resp.PSObject.Properties.Name -contains 'result') {
            if ($null -eq $resp.result) { return $true }
            return $resp.result
        }
        return $null
    } catch {
        return $null
    }
}

function Get-RpcUrlFromCkbToml([string]$Path) {
    # The node's RPC URL from [rpc] listen_address, if it is reachable on loopback; else $null.
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    $section = ''
    foreach ($line in (Get-Content -LiteralPath $Path -ErrorAction SilentlyContinue)) {
        if ($line -match '^\s*\[') {
            $section = ($line -replace '^\s*', '' -replace '\s*(#.*)?$', '')
            continue
        }
        if ($section -eq '[rpc]' -and $line -match '^\s*listen_address\s*=\s*"([^"]*)"') {
            $addr = $Matches[1]
            $i = $addr.LastIndexOf(':')
            if ($i -lt 0) { return $null }
            $hostPart = $addr.Substring(0, $i)
            $port = $addr.Substring($i + 1)
            if (@('127.0.0.1', '0.0.0.0', 'localhost') -contains $hostPart) { return "http://127.0.0.1:$port" }
            return $null
        }
    }
    return $null
}

function Get-CkbConfigDirFromCommandLine([string]$CommandLine) {
    # The folder given to ckb with -C / --config-dir, or $null. Handles quoted and unquoted paths.
    if (-not $CommandLine) { return $null }
    $m = [regex]::Match($CommandLine, '(?:^|\s)(?:-C|--config-dir)(?:\s+|=)(?:"([^"]+)"|(\S+))')
    if (-not $m.Success) { return $null }
    $d = $m.Groups[1].Value
    if (-not $d) { $d = $m.Groups[2].Value }
    return $d.TrimEnd('\')
}

function Test-LightClientPath([string]$Path) {
    # Neuron keeps its light clients under ...\chains\light\<network>: never a full node's key.
    return ($Path -match '[\\/]chains[\\/]light([\\/]|$)')
}

function Get-RunningNodeDirs {
    # Folders of the ckb.exe processes running now (Neuron's internal node included); empty if none.
    $dirs = @()
    try {
        $procs = @(Get-CimInstance Win32_Process -Filter "Name='ckb.exe'" -ErrorAction Stop)
    } catch {
        return @()
    }
    foreach ($p in $procs) {
        $d = Get-CkbConfigDirFromCommandLine ([string]$p.CommandLine)
        if (-not $d -and $p.ExecutablePath) { $d = Split-Path -Parent $p.ExecutablePath }
        # the command line belongs to a process of any user: only local absolute folders are looked at
        if ($d -and -not (Test-LocalAbsolutePath $d)) { Write-Warn "ignored ckb.exe folder (not a local absolute path): $d"; continue }
        if ($d -and -not (Test-LightClientPath $d) -and (Test-Path -LiteralPath $d -PathType Container)) { $dirs += $d }
    }
    return @($dirs | Select-Object -Unique)
}

function Search-KeyRoots([string[]]$Roots) {
    # <root>\data\network\secret_key directly or up to 6 levels below each root; light-client keys are skipped.
    $found = @()
    foreach ($r in $Roots) {
        if (-not $r -or -not (Test-Path -LiteralPath $r)) { continue }
        $direct = Join-Path $r 'data\network\secret_key'
        if ((Test-Path -LiteralPath $direct -PathType Leaf) -and -not (Test-LightClientPath $direct)) { $found += $direct }
        $hits = Get-ChildItem -LiteralPath $r -Filter 'secret_key' -File -Recurse -Depth 6 -Force -ErrorAction SilentlyContinue
        foreach ($h in $hits) {
            if (Test-LightClientPath $h.FullName) { continue }
            if ($h.Directory.Name -eq 'network' -and $h.Directory.Parent.Name -eq 'data') { $found += $h.FullName }
        }
    }
    return @($found | Select-Object -Unique)
}

function Find-NodeKeys {
    # Candidate P2P key files in known places only: -CkbDir, the running ckb.exe folders and Neuron's folder.
    $roots = @()
    $roots += $CkbDir
    $roots += $script:RunningNodeDirs
    if ($env:APPDATA) { $roots += (Join-Path $env:APPDATA 'Neuron') }
    $found = @(Search-KeyRoots $roots)
    if ($found.Count -eq 0 -and (Test-SearchWideAllowed)) { $found = @(Find-NodeKeysWide) }
    return $found
}

function Test-SearchWideAllowed {
    # The wider search needs -SearchWide AND a yes from the operator (asked once).
    if (-not $SearchWide) { return $false }
    if ($null -eq $script:WideAnswer) {
        $script:WideAnswer = $false
        if ([Environment]::UserInteractive) {
            $a = Read-Host -Prompt 'Search your user profile and LocalAppData for CKB node folders? (y/N)'
            if ($a -match '^\s*(y|yes)\s*$') { $script:WideAnswer = $true }
        }
    }
    return $script:WideAnswer
}

function Find-NodeKeysWide {
    # The old, wider places: the user profile and LocalAppData (only reached through Test-SearchWideAllowed).
    $roots = @()
    foreach ($v in @($env:USERPROFILE, $env:LOCALAPPDATA)) {
        if ($v) { $roots += $v }
    }
    return @(Search-KeyRoots $roots)
}

function Get-KeyNodeDir([string]$Key) {
    # <dir>\data\network\secret_key -> <dir>
    return (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $Key)))
}

function Get-ConfiguredRpcUrls {
    $urls = @()
    if (Test-Path -LiteralPath $Data) {
        foreach ($f in (Get-ChildItem -LiteralPath $Data -Filter 'csr-*.toml' -File -ErrorAction SilentlyContinue)) {
            foreach ($line in (Get-Content -LiteralPath $f.FullName)) {
                if ($line -match '^rpc_url\s*=\s*"([^"]+)"') {
                    if (Test-LoopbackUrl $Matches[1]) { $urls += (ConvertTo-LoopbackUrl $Matches[1]) }
                    break
                }
            }
        }
    }
    return $urls
}

function Select-NodeRpc([string]$Net, [string[]]$Urls, [string]$Preferred) {
    # One RPC URL for a network. Several answering URLs: ask which one; no terminal: stop and point to -Rpc.
    if ($Urls.Count -eq 1) { return $Urls[0] }
    $interactive = [Environment]::UserInteractive -and -not [Console]::IsInputRedirected
    if (-not $interactive) {
        Stop-Install "several RPC URLs answer for the $Net network ($($Urls -join ', ')) and there is no terminal to ask on. Pass -Rpc <url> to choose."
    }
    Write-Host "Several RPC URLs answer for the $Net network:"
    for ($i = 0; $i -lt $Urls.Count; $i++) {
        $note = ''
        if ($Urls[$i] -eq $Preferred) { $note = '  (from the ckb.toml next to the node key)' }
        Write-Host ("  {0}) {1}{2}" -f ($i + 1), $Urls[$i], $note)
    }
    while ($true) {
        $a = (Read-Host 'Which one should CSR use? [number]').Trim()
        if (-not $a -and $Preferred -and ($Urls -contains $Preferred)) { return $Preferred }
        $n = 0
        if ([int]::TryParse($a, [ref]$n) -and $n -ge 1 -and $n -le $Urls.Count) { return $Urls[$n - 1] }
    }
}

function Find-Nodes {
    # Returns objects with Network and Url; the RPC address from the ckb.toml next to the node key is preferred.
    $cands = @()
    $preferred = ''
    if ($Rpc.Count -gt 0) {
        foreach ($r in $Rpc) { $cands += (ConvertTo-LoopbackUrl $r) }
    } else {
        foreach ($d in @($CkbDir) + @($script:RunningNodeDirs)) {
            if (-not $d) { continue }
            $u = Get-RpcUrlFromCkbToml (Join-Path $d 'ckb.toml')
            if ($u) { $cands += $u }
        }
        foreach ($k in (Find-NodeKeys)) {
            $u = Get-RpcUrlFromCkbToml (Join-Path (Get-KeyNodeDir $k) 'ckb.toml')
            if ($u) { $cands += $u }
        }
        if ($cands.Count -gt 0) { $preferred = $cands[0] }
        $cands += 'http://127.0.0.1:8114'
        $cands += 'http://127.0.0.1:9000'   # Neuron's light client (only probed to report it clearly)
        $cands += Get-ConfiguredRpcUrls
    }
    $byNet = @{}
    $seen = @{}
    $script:LightClients = @()
    foreach ($u in $cands) {
        if ($seen.ContainsKey($u)) { continue }
        $seen[$u] = $true
        $info = Invoke-NodeRpc $u 'get_blockchain_info'
        if ($null -eq $info -or $info -eq $true) {
            # A light client (e.g. Neuron's testnet mode) answers get_tip_header but not get_blockchain_info.
            if ($null -ne (Invoke-NodeRpc $u 'get_tip_header')) { $script:LightClients += $u }
            continue
        }
        if (-not ($info.PSObject.Properties.Name -contains 'chain')) { continue }
        $net = Get-ChainNetwork ([string]$info.chain)
        if (-not $net) { continue }
        if (-not $byNet.ContainsKey($net)) { $byNet[$net] = @() }
        $byNet[$net] += $u
        if ($info.PSObject.Properties.Name -contains 'is_initial_block_download' -and $info.is_initial_block_download) {
            Write-Warn "the $net node at $u is still syncing (initial block download); CSR starts anyway and works once it is synced"
        }
    }
    $nodes = @()
    foreach ($net in @('testnet', 'mainnet')) {
        if (-not $byNet.ContainsKey($net)) { continue }
        $url = Select-NodeRpc $net @($byNet[$net]) $preferred
        $nodes += [pscustomobject]@{ Network = $net; Url = $url }
    }
    return @($nodes)
}

function Get-NodeCkbToml([string]$Url) {
    # The ckb.toml whose [rpc] address serves $Url, from -CkbDir, the running ckb.exe and the key folders.
    $dirs = @()
    $dirs += $CkbDir
    $dirs += $script:RunningNodeDirs
    foreach ($k in (Find-NodeKeys)) { $dirs += (Get-KeyNodeDir $k) }
    foreach ($d in $dirs) {
        $t = Join-Path $d 'ckb.toml'
        if ((Get-RpcUrlFromCkbToml $t) -eq $Url) { return $t }
    }
    return $null
}

function Test-NodeModules([string]$Net, [string]$Url) {
    Write-Step "Checking the $Net node at $Url"
    if ($null -eq (Invoke-NodeRpc $Url 'get_indexer_tip')) {
        Stop-Install "the $Net node's Indexer RPC module is off. In ckb.toml, under [rpc], add `"Indexer`" to modules (and keep `"Net`"), restart the node and run this script again."
    }
    Write-Ok 'Indexer module enabled'
    if ($null -eq (Invoke-NodeRpc $Url 'local_node_info')) {
        Write-Host "  The $Net node's Net RPC module is off. CSR needs it (node identity, NAT help)." -ForegroundColor Red
        $toml = Get-NodeCkbToml $Url
        if ($toml) {
            Write-Host "  Add `"Net`" to modules under [rpc] in: $toml"
            $neuron = Join-Path $env:APPDATA 'Neuron'
            if ($toml.StartsWith($neuron, [StringComparison]::OrdinalIgnoreCase)) {
                Write-Host '  Neuron may overwrite this file when it restarts its node; see docs/windows.md.'
            }
        } else {
            Write-Host '  Add "Net" to modules under [rpc] in the ckb.toml of that node (next to its data folder).'
            Write-Host '  If it is a Neuron node, Neuron may overwrite that file when it restarts its node; see docs/windows.md.'
        }
        Write-Host '  Then restart the node and run this script again. ckb.toml was not changed.'
        exit 1
    }
    Write-Ok 'Net module enabled'
}

# ---------------------------------------------------------------- config editing
function Read-Lines([string]$Path) { return @([System.IO.File]::ReadAllLines($Path)) }
function Save-Lines([string]$Path, [string[]]$Lines) {
    [System.IO.File]::WriteAllLines($Path, $Lines, (New-Object System.Text.UTF8Encoding($false)))
}

function Set-TomlValue([string[]]$Lines, [string]$Section, [string]$Key, [string]$Value, [switch]$MatchCommented) {
    # Replaces `Key = ...` inside [Section] (or adds it at the end of the section); returns the new lines.
    $out = New-Object System.Collections.Generic.List[string]
    $cur = ''
    $done = $false
    $lastInSection = -1
    $pat = '^\s*' + $(if ($MatchCommented) { '#?\s*' } else { '' }) + [regex]::Escape($Key) + '\s*='
    foreach ($line in $Lines) {
        if ($line -match '^\s*\[([^\]]+)\]') { $cur = $Matches[1] }
        if (-not $done -and $cur -eq $Section -and $line -match $pat) {
            $out.Add("$Key = $Value")
            $done = $true
            $lastInSection = $out.Count - 1
            continue
        }
        if ($cur -eq $Section -and $line.Trim() -ne '') { $lastInSection = $out.Count + 0 }
        $out.Add($line)
    }
    if (-not $done) {
        if ($lastInSection -ge 0) { $out.Insert($lastInSection + 1, "$Key = $Value") }
        else { $out.Add("[$Section]"); $out.Add("$Key = $Value") }
    }
    return $out.ToArray()
}

function Get-TomlValue([string]$Path, [string]$Section, [string]$Key) {
    $cur = ''
    foreach ($line in (Read-Lines $Path)) {
        if ($line -match '^\s*\[([^\]]+)\]') { $cur = $Matches[1]; continue }
        # The runner rewrites the file with single-quoted (literal) strings; the installer writes double-quoted ones.
        if ($cur -eq $Section -and $line -match ('^\s*' + [regex]::Escape($Key) + '\s*=\s*(?:"([^"]*)"|''([^'']*)'')')) {
            if ($null -ne $Matches[1] -and $Matches[1] -ne '') { return $Matches[1] }
            return $Matches[2]
        }
    }
    return $null
}

function Get-ConfigPath([string]$Net) { return (Join-Path $Data "csr-$Net.toml") }

function Write-InstanceConfig([string]$Net, [string]$Url) {
    $f = Get-ConfigPath $Net
    if (Test-Path -LiteralPath $f) {
        Save-Lines $f (Set-TomlValue (Read-Lines $f) 'node' 'rpc_url' "`"$Url`"")
        Write-Ok "keeping your existing $f (rpc_url = $Url)"
        return
    }
    $ports = Get-InstancePorts $Net
    $dash = $ports[0]; $ping = $ports[1]
    $join = 'true'
    if ($NoRanking) { $join = 'false' }
    $lines = Read-Lines $Example
    # `network` is a top-level key (before the first section)
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*\[') { break }
        if ($lines[$i] -match '^network\s*=') { $lines[$i] = "network = `"$Net`"" }
    }
    $lines = Set-TomlValue $lines 'node' 'rpc_url' "`"$Url`""
    $lines = Set-TomlValue $lines 'dashboard' 'bind' "`"127.0.0.1:$dash`""
    $lines = Set-TomlValue $lines 'ranking' 'join' $join
    $lines = Set-TomlValue $lines 'ranking' 'ping_bind' "`"0.0.0.0:$ping`""
    $lines = Set-TomlValue $lines 'ranking' 'ping_mode' '"outbound"'
    Save-Lines $f $lines
    Write-Ok "wrote $f ($Net, dashboard $dash, ping $ping, ping_mode = `"outbound`", ranking join = $join)"
}

function Set-PeerUrl([string]$Net, [string]$Url) {
    $f = Get-ConfigPath $Net
    $lines = Read-Lines $f
    # exactly one peer_url line in [dashboard]: drop duplicates first
    $out = New-Object System.Collections.Generic.List[string]
    $cur = ''; $seenPeer = $false
    foreach ($line in $lines) {
        if ($line -match '^\s*\[([^\]]+)\]') { $cur = $Matches[1] }
        if ($cur -eq 'dashboard' -and $line -match '^\s*peer_url\s*=') {
            if ($seenPeer) { continue }
            $seenPeer = $true
        }
        $out.Add($line)
    }
    Save-Lines $f (Set-TomlValue $out.ToArray() 'dashboard' 'peer_url' "`"$Url`"")
}

function Get-DashboardPort([string]$Net) {
    $b = Get-TomlValue (Get-ConfigPath $Net) 'dashboard' 'bind'
    if ($b -and $b -match ':(\d+)$') { return $Matches[1] }
    return [string](Get-InstancePorts $Net)[0]
}

# ---------------------------------------------------------------- csr.exe
function Invoke-Csr([string]$Net, [string[]]$CsrArgs, [string]$StdIn = $null) {
    # Runs csr.exe for one instance; returns @{ Code; Output }. Never throws on a non-zero exit.
    # csr.exe runs as Administrator and reads the config, which the service account can write: a key path in it
    # must be a local absolute path before csr.exe may open it.
    $cfgFile = Get-ConfigPath $Net
    if (Test-Path -LiteralPath $cfgFile -PathType Leaf) {
        $cfgKey = Get-TomlValue $cfgFile 'node' 'p2p_key_file'
        if ($cfgKey -and -not (Test-LocalAbsolutePath $cfgKey.Replace('\\', '\'))) {
            return @{ Code = 1; Output = "refused: node.p2p_key_file in $cfgFile is not a local absolute path ($cfgKey)" }
        }
    }
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $all = @('--data-root', $Data, '--config', (Get-ConfigPath $Net)) + $CsrArgs
        if ($null -ne $StdIn) { $text = $StdIn | & $Exe @all 2>&1 }
        else { $text = & $Exe @all 2>&1 }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $old
    }
    $joined = (@($text) | ForEach-Object { "$_" }) -join "`n"
    return @{ Code = $code; Output = $joined }
}

function Get-IdentityState([string]$Net) {
    $r = Invoke-Csr $Net @('check')   # `csr check` exits 2 while the node is not synced: still read its output
    foreach ($l in ($r.Output -split "`n")) {
        if ($l -match '^node identity:\s*(\S+)') { return $Matches[1] }
    }
    return ''
}

function Get-AclProblems([string]$Path) {
    # Owner and access list of one item: the owner must be Administrators, SYSTEM or a CSR service account, and
    # nobody else may have write, delete or permission rights. Reads only ACLs.
    $problems = @()
    $admin = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $system = [Security.Principal.SecurityIdentifier]::new([Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    try {
        $acl = Get-Acl -LiteralPath $Path
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier])
        $ownerName = [string]$acl.Owner
        if (-not ($owner.Equals($admin) -or $owner.Equals($system) -or $ownerName -like 'NT SERVICE\CSR-*')) {
            $problems += "the owner of $Path is $ownerName, not Administrators"
        }
        $writeBits = [Security.AccessControl.FileSystemRights]::WriteData -bor [Security.AccessControl.FileSystemRights]::AppendData -bor
            [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor [Security.AccessControl.FileSystemRights]::WriteAttributes -bor
            [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
            [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
        foreach ($ace in $acl.Access) {
            if ($ace.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
            $sid = $null
            try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]) } catch { }
            if ($null -ne $sid -and ($sid.Equals($admin) -or $sid.Equals($system))) { continue }
            if ([string]$ace.IdentityReference -like 'NT SERVICE\CSR-*') { continue }
            if (($ace.FileSystemRights -band $writeBits) -ne 0) {
                $problems += "$($ace.IdentityReference) has write access to $Path"
            }
        }
    } catch {
        $problems += "the permissions of $Path cannot be read: $($_.Exception.Message)"
    }
    return $problems
}

function Get-DataTree {
    # Every item below the data root, listed folder by folder WITHOUT entering a link (junction, symbolic link).
    # A link, or a folder that cannot be listed, is a problem: the tree is then not known. Nothing is changed.
    $items = New-Object System.Collections.Generic.List[object]
    $problems = New-Object System.Collections.Generic.List[string]
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($Data)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        try { $children = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop) }
        catch { $problems.Add("$dir cannot be listed: $($_.Exception.Message)"); continue }
        foreach ($c in $children) {
            $items.Add($c)
            if ($c.Attributes -band [IO.FileAttributes]::ReparsePoint) { $problems.Add("$($c.FullName) is a link (ReparsePoint)"); continue }
            if ($c.PSIsContainer) { $stack.Push($c.FullName) }
        }
    }
    return [pscustomobject]@{ Items = $items.ToArray(); Problems = $problems.ToArray() }
}

function Get-DataRootProblems {
    # What makes an existing data root untrusted (empty array = trusted): links, folders that cannot be listed,
    # and the owner and ACL of the data root and of EVERY item below it. Reads only ACLs and attributes.
    $problems = @()
    $item = Get-Item -LiteralPath $Data -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return @("$Data is a link") }
    $problems += @(Get-AclProblems $Data)
    $tree = Get-DataTree
    $problems += @($tree.Problems)
    foreach ($c in $tree.Items) {
        if ($c.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
        $problems += @(Get-AclProblems $c.FullName)
    }
    return $problems
}

function New-DataRoot {
    # Creates the data root with its final ACL in the same call (owner Administrators, no inheritance, only
    # Administrators), so there is no moment in which another user can write into it.
    $admin = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $sec = New-Object Security.AccessControl.DirectorySecurity
    $sec.SetOwner($admin)
    $sec.SetAccessRuleProtection($true, $false)
    $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($admin, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    $parent = Split-Path -Parent $Data
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
    $di = New-Object IO.DirectoryInfo($Data)
    try { $di.Create($sec) }
    catch [System.Management.Automation.MethodException] { [IO.FileSystemAclExtensions]::Create($di, $sec) }
}

function Initialize-DataRoot {
    # The data root holds the runner keys: create it with a closed ACL, or prove an existing one is trusted,
    # before anything is read from or written into it. The CSR services are stopped before this runs.
    Write-Step "Checking the data folder $Data"
    if (-not (Test-Path -LiteralPath $Data)) {
        New-DataRoot
        # the folder may have been created by someone else a moment earlier: check it as an existing one
        $adminSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
        $now = @(Get-DataRootProblems)
        if ($now.Count -gt 0) { Stop-Install "the new data folder $Data is not as expected: $($now -join '; ')" }
        foreach ($ace in (Get-Acl -LiteralPath $Data).Access) {
            $sid = $null
            try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]) } catch { }
            if ($null -eq $sid -or -not $sid.Equals($adminSid)) {
                Stop-Install "the new data folder $Data has an unexpected entry for $($ace.IdentityReference)"
            }
        }
        Write-Ok "created $Data (Administrators only)"
        return
    }
    $problems = @(Get-DataRootProblems)
    if ($problems.Count -eq 0) { Write-Ok "$Data is trusted"; return }
    Write-Host ''
    Write-Host "Error: the data folder $Data is not trusted:" -ForegroundColor Red
    foreach ($p in $problems) { Write-Host "       - $p" }
    if (-not $RepairDataRoot) {
        Write-Host '       Nothing in it was read. Check who created it, then run the installer again with -RepairDataRoot'
        Write-Host '       (see docs/windows.md), or move the folder away.'
        exit 1
    }
    # Links and folders that cannot be listed are never repaired: nothing is changed while any exists.
    if ((Get-Item -LiteralPath $Data -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        Stop-Install "$Data is a link; remove the link first (it is not followed)."
    }
    $tree = Get-DataTree
    if ($tree.Problems.Count -gt 0) {
        foreach ($p in $tree.Problems) { Write-Host "       - $p" }
        Stop-Install "the data folder $Data contains links or folders that cannot be listed; remove or fix them by hand. Nothing was changed."
    }
    # Everything that will be trusted, with its current owner, BEFORE anything is changed. Config files hold the
    # dashboard password hash and paths; key files hold the runner keys.
    Write-Host ''
    Write-Host "Everything in $Data that will be trusted if you continue (nothing is deleted):"
    foreach ($c in $tree.Items) {
        $who = '?'
        try { $who = [string](Get-Acl -LiteralPath $c.FullName).Owner } catch { }
        $kind = ''
        if ($c.PSIsContainer) { $kind = ' [folder]' }
        elseif ($c.Name -match '(key|secret|wallet|\.pem$)') { $kind = ' [KEY FILE]' }
        elseif ($c.Name -match '\.toml$') { $kind = ' [CONFIG]' }
        Write-Host "  $($c.FullName)$kind  owner: $who"
    }
    if ($tree.Items.Count -eq 0) { Write-Host '  (empty)' }
    $a = Read-Host 'Type TRUST to take over these files and keep using them'
    if ($a -cne 'TRUST') { Stop-Install 'not confirmed; nothing was changed.' }
    # check again right before the recursive change (the prompt can take long)
    $tree = Get-DataTree
    if ($tree.Problems.Count -gt 0) {
        foreach ($p in $tree.Problems) { Write-Host "       - $p" }
        Stop-Install "the data folder $Data changed while it was checked. Nothing was changed."
    }
    $null = & icacls.exe $Data /setowner '*S-1-5-32-544' /T /C 2>&1
    $null = & icacls.exe $Data /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' 2>&1
    if ($LASTEXITCODE -ne 0) { Stop-Install "could not set the permissions of $Data" }
    # /inheritance:r drops only INHERITED entries: an explicit entry on the root (e.g. for the user who created the
    # folder) stays and would be inherited again by every item after the /reset below. Remove all but Administrators.
    $adminSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
    foreach ($ace in (Get-Acl -LiteralPath $Data).Access) {
        $sid = $null
        try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]) } catch { }
        if ($null -ne $sid -and $sid.Equals($adminSid)) { continue }
        $id = [string]$ace.IdentityReference
        if ($null -ne $sid) { $id = "*$($sid.Value)" }
        $null = & icacls.exe $Data /remove $id 2>&1
        if ($LASTEXITCODE -ne 0) { Stop-Install "could not remove the entry for $($ace.IdentityReference) from $Data" }
    }
    if (Get-ChildItem -LiteralPath $Data -Force -ErrorAction SilentlyContinue) {
        $null = & icacls.exe "$Data\*" /reset /T /C 2>&1
    }
    # the result is checked for the WHOLE tree: failures of the recursive calls above are not ignored
    $left = @(Get-DataRootProblems)
    if ($left.Count -gt 0) {
        foreach ($p in $left) { Write-Host "       - $p" }
        Stop-Install "the data folder $Data is still not trusted after the repair: the entries listed above could not be removed."
    }
    Write-Ok "$Data repaired and trusted"
}

function Install-Files {
    Write-Step 'Installing CSR'
    foreach ($n in @('csr.exe', 'csr.example.toml')) {
        if (-not (Test-Path -LiteralPath (Join-Path $Source $n))) {
            Stop-Install "$n not found in $Source. Run install.ps1 from the unpacked zip, or pass -Source <folder>."
        }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $Source 'networks'))) {
        Stop-Install "the folder 'networks' is missing in $Source (unpack the whole zip)."
    }
    foreach ($net in @('testnet', 'mainnet')) {
        Stop-CsrService $net
        Remove-LegacyTask $net
    }
    # a running csr.exe would keep the file locked
    Stop-RunningCsr
    $old = ''
    if (Test-Path -LiteralPath $Exe) {
        $old = (& $Exe version 2>&1 | Out-String).Trim()
    }
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item -LiteralPath (Join-Path $Source 'csr.exe') -Destination $Exe -Force
    Copy-Item -LiteralPath (Join-Path $Source 'csr.example.toml') -Destination $Example -Force
    # keep the uninstaller with the program, so it is still there after the unpacked zip is deleted
    foreach ($u in @('uninstall.ps1', 'uninstall.cmd')) {
        $uninst = Join-Path $Source $u
        if (Test-Path -LiteralPath $uninst) {
            Copy-Item -LiteralPath $uninst -Destination (Join-Path $InstallDir $u) -Force
        }
    }
    $netDest = Join-Path $InstallDir 'networks'
    New-Item -ItemType Directory -Force -Path $netDest | Out-Null
    Copy-Item -Path (Join-Path (Join-Path $Source 'networks') '*') -Destination $netDest -Recurse -Force
    $v = (& $Exe version 2>&1 | Out-String).Trim()
    $was = ''
    if ($old) { $was = " (was: $old)" }
    Write-Ok "installed $v$was in $InstallDir"
    Write-Ok "data root: $Data"
}

function Restrict-DataRoot([string[]]$Nets) {
    # Administrators and each CSR service account only (runner keys, wallet, password hash). SYSTEM gets nothing.
    # The services have been stopped: look at the tree once more before anything is changed recursively, because
    # a service account can create links in its own folders.
    if ((Get-Item -LiteralPath $Data -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { Stop-Install "$Data is a link; nothing was changed." }
    $tree = Get-DataTree
    if ($tree.Problems.Count -gt 0) {
        foreach ($p in $tree.Problems) { Write-Host "       - $p" }
        Stop-Install "the data folder $Data contains links or folders that cannot be listed; remove or fix them by hand, then run the installer again. Nothing was changed."
    }
    $grants = @('*S-1-5-32-544:(OI)(CI)F')
    foreach ($n in $Nets) { $grants += "NT SERVICE\CSR-${n}:(OI)(CI)F" }
    $null = & icacls.exe $Data /inheritance:r /grant:r @grants 2>&1
    if ($LASTEXITCODE -ne 0) { Stop-Install "could not restrict the permissions of $Data" }
    # existing files take the new ACL from the folder; an old SYSTEM entry is removed everywhere
    if (Get-ChildItem -LiteralPath $Data -Force -ErrorAction SilentlyContinue) {
        $null = & icacls.exe "$Data\*" /reset /T /C 2>&1
    }
    $null = & icacls.exe $Data /remove:g '*S-1-5-18' /T /C 2>&1
    # read the result back: only Administrators and the CSR service accounts may have an entry
    $adminSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
    foreach ($ace in (Get-Acl -LiteralPath $Data).Access) {
        $sid = $null
        try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]) } catch { }
        $isAdmin = ($null -ne $sid -and $sid.Equals($adminSid))
        $isSvc = ([string]$ace.IdentityReference -like 'NT SERVICE\CSR-*')
        if (-not ($isAdmin -or $isSvc)) {
            Stop-Install "the permissions of $Data could not be restricted: unexpected entry for $($ace.IdentityReference)"
        }
    }
    $left = @(Get-DataRootProblems)
    if ($left.Count -gt 0) { Stop-Install "the data folder $Data is not trusted after the permissions were set: $($left -join '; ')" }
    Write-Ok "data root readable only by Administrators and the CSR service accounts ($($Nets -join ', '))"
}

function Get-NodeKeyPath([string]$Net) {
    $k = Get-TomlValue (Get-ConfigPath $Net) 'node' 'p2p_key_file'
    if (-not $k) { return $null }
    return $k.Replace('\\', '\')
}

function Grant-NodeKeyRead([string]$Net, [string]$Key) {
    # One read-only entry on the node's key file for this network's service account; nothing else is changed.
    # $Key comes from the config, which the service account can change, so it is only a proposal: it must be a
    # local absolute path to a plain file outside the data root with no link on the way, and either one the
    # installer found itself in a known node folder or one the operator confirms by name.
    if (-not (Test-LocalAbsolutePath $Key)) { Write-Warn "node key path is not a local absolute path, no access given: $Key"; return }
    if ($Key.StartsWith($Data + '\', [StringComparison]::OrdinalIgnoreCase)) { Write-Warn "node key path is inside the data root, no access given: $Key"; return }
    if (-not (Test-Path -LiteralPath $Key -PathType Leaf)) { return }
    if (Test-PathHasLink $Key) { Write-Warn "node key path goes through a link, no access given: $Key"; return }
    if (-not (@(Find-NodeKeys) -contains $Key)) {
        $interactive = [Environment]::UserInteractive -and -not [Console]::IsInputRedirected
        if (-not $interactive) { Write-Warn "node key $Key is not in a known node folder; no access given (run the installer in a console to confirm it)"; return }
        $a = Read-Host "Give NT SERVICE\CSR-$Net read access to $Key ? Type YES to confirm"
        if ($a -cne 'YES') { Write-Warn "not confirmed: no access given to $Key"; return }
    }
    $null = & icacls.exe $Key /grant "NT SERVICE\CSR-${Net}:(R)" 2>&1
    if ($LASTEXITCODE -eq 0) { Write-Ok "node key: read access for NT SERVICE\CSR-$Net on $Key" }
    else { Write-Warn "could not give NT SERVICE\CSR-$Net read access to $Key; the node identity cannot be proven" }
}

# ---------------------------------------------------------------- identity
function Set-NodeKey([string]$Net, [string]$Key) {
    $f = Get-ConfigPath $Net
    $esc = $Key.Replace('\', '\\')
    Save-Lines $f (Set-TomlValue (Read-Lines $f) 'node' 'p2p_key_file' "`"$esc`"" -MatchCommented)
}

function Clear-NodeKey([string]$Net) {
    $f = Get-ConfigPath $Net
    $lines = Read-Lines $f | ForEach-Object { if ($_ -match '^p2p_key_file\s*=') { '# p2p_key_file = ""' } else { $_ } }
    Save-Lines $f @($lines)
}

function Set-Identity([string]$Net, [string]$Url) {
    Write-Step "Node identity of the $Net node (lets the CSR monitor rank it)"
    $configured = Get-TomlValue (Get-ConfigPath $Net) 'node' 'p2p_key_file'
    $cands = @()
    # the configured path comes from a file the service account can write: only a local absolute path is used
    if ($configured -and -not (Test-LocalAbsolutePath $configured.Replace('\\', '\'))) {
        Write-Warn "node.p2p_key_file is not a local absolute path and is ignored: $configured"
        Clear-NodeKey $Net
        $configured = $null
    }
    if ($configured) {
        $cands = @($configured.Replace('\\', '\'))
    } else {
        $first = @(); $rest = @()
        foreach ($k in (Find-NodeKeys)) {
            $u = Get-RpcUrlFromCkbToml (Join-Path (Get-KeyNodeDir $k) 'ckb.toml')
            if ($u -and $u -eq $Url) { $first += $k } else { $rest += $k }
        }
        if ($first.Count -gt 0) { $cands = $first } else { $cands = $rest }
    }
    if ($cands.Count -eq 0) {
        Write-Warn "no CKB P2P key found. Set node.p2p_key_file in $(Get-ConfigPath $Net) to <ckb data dir>\network\secret_key"
        if (-not $SearchWide) { Write-Warn 'or run this script again with -CkbDir <node folder>, or with -SearchWide' }
        return
    }
    foreach ($k in $cands) {
        Write-Ok "key candidate: $k"
        if (-not (Test-Path -LiteralPath $k -PathType Leaf)) { Write-Warn "$k : not a file"; continue }
        Set-NodeKey $Net $k
        $state = Get-IdentityState $Net
        switch ($state) {
            'proven' { Write-Ok "node identity: proven ($k)"; return }
            'mismatch' { Clear-NodeKey $Net; Write-Warn "$k belongs to another node (mismatch), skipped" }
            'unreadable' { Clear-NodeKey $Net; Write-Warn "$k cannot be read (unreadable), skipped" }
            default {
                Write-Warn "node identity '$state' for $k : kept; CSR proves it once the node answers"
                return
            }
        }
    }
    Clear-NodeKey $Net
    Write-Warn 'node identity not proven; the node is not ranked. Fix later: see docs/windows.md'
}

# ---------------------------------------------------------------- firewall, service
function Set-PingFirewallRule([string]$Net) {
    $ping = (Get-InstancePorts $Net)[1]
    $name = "CSR ping $Net"
    $mode = Get-TomlValue (Get-ConfigPath $Net) 'ranking' 'ping_mode'
    if (-not $mode) { $mode = 'inbound' }   # the runner's own default when the key is missing
    Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if ($mode -eq 'inbound' -or $mode -eq 'both') {
        New-NetFirewallRule -DisplayName $name -Direction Inbound -Action Allow -Protocol TCP -LocalPort $ping -Profile Private,Domain | Out-Null
        Write-Ok "firewall: inbound TCP $ping allowed (Private, Domain) as '$name'; the dashboard port stays closed"
    } else {
        Write-Ok 'firewall: no inbound rule (ping_mode = outbound)'
    }
}

function Remove-LegacyTask([string]$Net) {
    # Installs of 0.5.x and 0.6.x ran CSR as a scheduled task under SYSTEM; the service replaces it.
    $name = "CSR-$Net"
    if (-not (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue)) { return }
    Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $name -Confirm:$false
    Write-Ok "removed the old scheduled task $name (the service takes over; data and keys are kept)"
}

function Stop-RunningCsr {
    # Ends a csr.exe of the install folder that still runs (a task or service that has not finished stopping).
    # Waits up to 30 seconds. Stop-Process, then taskkill (it enables the debug privilege, which a process of
    # another account such as SYSTEM or a service account needs). Never ends with a raw stack trace.
    $deadline = (Get-Date).AddSeconds(30)
    $tries = 0
    while ($true) {
        $procs = @(Get-Process -Name csr -ErrorAction SilentlyContinue | Where-Object { $_.Path -and ($_.Path -eq $Exe) })
        if ($procs.Count -eq 0) { return }
        if ((Get-Date) -gt $deadline) {
            Stop-Install "csr.exe is still running and cannot be stopped (process id $($procs[0].Id)). Stop the CSR service in services.msc or restart the PC, then run the installer again."
        }
        foreach ($p in $procs) {
            try { Stop-Process -Id $p.Id -Force -ErrorAction Stop }
            catch { $null = & taskkill.exe /F /PID $p.Id 2>&1 }
        }
        $tries++
        Start-Sleep -Milliseconds 500
    }
}

function Stop-CsrService([string]$Net) {
    $svc = Get-Service -Name "CSR-$Net" -ErrorAction SilentlyContinue
    if (-not $svc) { return }
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name "CSR-$Net" -Force -ErrorAction SilentlyContinue
        try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) } catch { Write-Warn "CSR-$Net did not stop within 30 seconds" }
    }
}

function Invoke-Sc([string[]]$ScArgs) {
    # sc.exe prints its own messages; a non-zero exit code stops the install.
    $null = & sc.exe @ScArgs
    if ($LASTEXITCODE -ne 0) { Stop-Install "sc.exe $($ScArgs -join ' ') failed (exit code $LASTEXITCODE)" }
}

function Remove-CsrService([string]$Net) {
    $name = "CSR-$Net"
    if (-not (Get-Service -Name $name -ErrorAction SilentlyContinue)) { return }
    Stop-CsrService $Net
    $null = & sc.exe delete $name
    for ($i = 0; $i -lt 30; $i++) {
        if (-not (Get-Service -Name $name -ErrorAction SilentlyContinue)) { return }
        Start-Sleep -Seconds 1
    }
    Stop-Install "the old service $name could not be deleted within 30 seconds (close services.msc and try again)"
}

function Register-CsrService([string]$Net) {
    # Windows service CSR-<net> under the virtual account NT SERVICE\CSR-<net>, created stopped.
    # sc.exe wants "name= value": the space after "=" is a separate argument, so each is its own array element.
    $name = "CSR-$Net"
    $acct = "NT SERVICE\CSR-$Net"
    $cfg = Get-ConfigPath $Net
    $bin = '\"' + $Exe + '\" --data-root \"' + $Data + '\" --config \"' + $cfg + '\" windows-service'
    Remove-CsrService $Net
    Invoke-Sc @('create', $name, 'binPath=', $bin, 'obj=', $acct, 'start=', 'delayed-auto', 'DisplayName=', "CSR (CKB Service Runner) $Net")
    Invoke-Sc @('description', $name, "CSR (CKB Service Runner), $Net instance, Windows beta")
    Invoke-Sc @('failure', $name, 'reset=', '86400', 'actions=', 'restart/60000/restart/60000/restart/60000')
    Invoke-Sc @('failureflag', $name, '1')
    Invoke-Sc @('privs', $name, 'SeChangeNotifyPrivilege')
    Write-Ok "service $name registered (account $acct, delayed automatic start, restarts on failure), not started yet"
}

function Start-CsrService([string]$Net) {
    $name = "CSR-$Net"
    try {
        Start-Service -Name $name
        (Get-Service -Name $name).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
        Write-Ok "service $name is running"
        return
    } catch {
        Write-Warn "service $name did not reach Running: $($_.Exception.Message)"
    }
    $log = Join-Path (Join-Path (Join-Path $Data $Net) 'logs') 'csr.log'
    if (Test-Path -LiteralPath $log) {
        Write-Host "  last lines of ${log}:"
        Get-Content -LiteralPath $log -Tail 15 | ForEach-Object { Write-Host "    $_" }
    }
    Write-Host "  Check it with: Get-Service $name   (or services.msc)"
}

function Set-DashboardPassword([string]$Net) {
    $f = Get-ConfigPath $Net
    if (Get-TomlValue $f 'dashboard' 'password_hash') { Write-Ok "$Net dashboard password already set"; return }
    Write-Step "Dashboard password ($Net)"
    Write-Host '  Without a password the dashboard is read-only (no updates, wallet, registration or settings).'
    if (-not [Environment]::UserInteractive) { Write-Warn 'not interactive: no password set'; return }
    $sec = Read-Host -Prompt '  Dashboard password (empty = skip)' -AsSecureString
    if ($sec.Length -eq 0) { Write-Warn "no password set. Later: & '$Exe' --data-root '$Data' --config '$f' set-password"; return }
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try { $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    $r = Invoke-Csr $Net @('set-password', '--password-stdin') $plain
    $plain = $null
    if ($r.Code -eq 0) {
        Write-Ok 'password set'
    } else {
        Write-Warn "password not set: $($r.Output)"
    }
}

# ---------------------------------------------------------------- shortcuts and browser
function Set-DashboardShortcut([string]$Net) {
    # Start menu entry "CSR\CSR Dashboard (<net>)" for all users; uninstall.ps1 removes the folder.
    try {
        $dir = Join-Path $ProgData 'Microsoft\Windows\Start Menu\Programs\CSR'
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $url = "http://127.0.0.1:$(Get-DashboardPort $Net)"
        $file = Join-Path $dir "CSR Dashboard ($Net).url"
        Set-Content -LiteralPath $file -Value @('[InternetShortcut]', "URL=$url") -Encoding ASCII
        Write-Ok "Start menu: CSR > CSR Dashboard ($Net)"
    } catch {
        Write-Warn "could not create the Start menu shortcut: $($_.Exception.Message)"
    }
}

function Open-Dashboards($Nodes) {
    if ($NoBrowser) { return }
    foreach ($n in $Nodes) {
        try { Start-Process "http://127.0.0.1:$(Get-DashboardPort $n.Network)" } catch { }
    }
}

# ---------------------------------------------------------------- summary
function Show-Summary($Nodes) {
    Write-Host ''
    Write-Host 'CSR is installed (Windows beta).' -ForegroundColor Green
    foreach ($n in $Nodes) {
        $net = $n.Network
        $id = Get-IdentityState $net
        if (-not $id) { $id = 'unknown' }
        Write-Host ''
        Write-Host "  $net" -ForegroundColor Cyan
        Write-Host "  Dashboard   http://127.0.0.1:$(Get-DashboardPort $net)  (on this PC)"
        Write-Host "  Service     CSR-$net, account NT SERVICE\CSR-$net (Get-Service CSR-$net, or services.msc; starts with Windows)"
        Write-Host "  Identity    $id"
        Write-Host "  Logs        $(Join-Path (Join-Path $Data $net) 'logs')"
        Write-Host "  Config      $(Get-ConfigPath $net)"
        if ($net -eq 'mainnet') { Write-Host '  Runtime     inactive on mainnet until Phase 2 (node dashboard and ranking only)' }
    }
    Write-Host ''
    Write-Host '  Updates     there is no auto-update on Windows (beta): download the new zip and run install.ps1 again.'
    Write-Host '              It keeps your configs, keys and data.'
    Write-Host "  Uninstall   double-click $InstallDir\uninstall.cmd, or run & '$InstallDir\uninstall.ps1' in an"
    Write-Host '              Administrator PowerShell (add -RemoveData to delete the data as well)'
    Write-Host ''
}

# ---------------------------------------------------------------- main
function Install-Csr {
    # The services run as accounts that can write the data root: stop them before it is checked or changed.
    foreach ($net in @('testnet', 'mainnet')) { Stop-CsrService $net }
    Initialize-DataRoot
    Write-Step 'Looking for CKB full nodes on this PC'
    $script:RunningNodeDirs = @(Get-RunningNodeDirs)
    foreach ($d in $script:RunningNodeDirs) { Write-Ok "running ckb.exe uses $d" }
    $nodes = @(Find-Nodes)
    if ($nodes.Count -eq 0 -and $script:LightClients.Count -gt 0) {
        Write-Host ''
        Write-Host "Error: a CKB light client answers at $($script:LightClients -join ', '), but CSR needs a full node." -ForegroundColor Red
        Write-Host "       This is usually Neuron in testnet mode, which runs a light client. CSR does not support"
        Write-Host '       light clients: it must prove a fully synced full node.'
        Write-Host "       Options: switch Neuron to mainnet (its internal full node), or run ckb.exe as a testnet"
        Write-Host '       full node and pass -CkbDir <folder with ckb.toml>. See docs/windows.md.'
        exit 1
    }
    if ($nodes.Count -eq 0) {
        Write-Host ''
        Write-Host 'Error: no CKB node answers on this PC.' -ForegroundColor Red
        Write-Host '       CSR must run on the SAME PC as your CKB full node (it only talks to a local node and reads'
        Write-Host "       the node's key file). If your node runs elsewhere, run this script on that PC."
        Write-Host '       If the node is on this PC: start it, or pass -Rpc http://127.0.0.1:<port> (its RPC port),'
        Write-Host '       or -CkbDir <folder with ckb.toml>.'
        Write-Host "       Neuron users: only Neuron's internal mainnet full node works; its testnet mode is a light client."
        exit 1
    }
    foreach ($n in $nodes) { Write-Ok "$($n.Network) node at $($n.Url)" }
    foreach ($n in $nodes) { Test-NodeModules $n.Network $n.Url }

    Install-Files

    foreach ($n in $nodes) {
        $net = $n.Network
        Write-Step "Setting up CSR for $net"
        Write-InstanceConfig $net $n.Url
        Set-Identity $net $n.Url
        if ($net -eq 'mainnet') {
            Write-Warn 'mainnet: dashboard only, the Service Runtime stays off until Phase 2'
            $c = Invoke-Csr $net @('confirm-mainnet')
            if ($c.Code -ne 0) { Stop-Install "could not confirm mainnet: $($c.Output)" }
            Write-Ok 'mainnet confirmed'
        }
        $v = Invoke-Csr $net @('config', 'validate')
        if ($v.Code -ne 0) { Stop-Install "the configuration is invalid: $($v.Output)" }
        Write-Ok 'configuration valid'
        Set-PingFirewallRule $net
    }
    if ($nodes.Count -eq 2) {
        Write-Step 'Linking the two dashboards'
        Set-PeerUrl 'testnet' 'http://127.0.0.1:8140'
        Set-PeerUrl 'mainnet' 'http://127.0.0.1:8130'
        Write-Ok 'each dashboard links to the other'
    }
    # the password step runs csr as the administrator; it must come before the services start
    foreach ($n in $nodes) { Set-DashboardPassword $n.Network }
    $nets = @($nodes | ForEach-Object { $_.Network })
    Write-Step 'Registering the Windows services'
    foreach ($net in $nets) { Register-CsrService $net }
    Write-Step 'Setting permissions'
    Restrict-DataRoot $nets
    foreach ($net in $nets) {
        $key = Get-NodeKeyPath $net
        if ($key) { Grant-NodeKeyRead $net $key }
    }
    foreach ($net in $nets) { Set-DashboardShortcut $net }
    foreach ($net in $nets) {
        Write-Step "Starting CSR-$net"
        Start-CsrService $net
    }
    Start-Sleep -Seconds 3
    Show-Summary $nodes
    Open-Dashboards $nodes
}

Install-Csr
