<#
CSR uninstaller for Windows (beta). Run it in PowerShell started as Administrator.

For each network (testnet, mainnet) it removes the read-only entry the installer added on the CKB node's P2P key
file for NT SERVICE\CSR-<network> (nothing else in the node's folders is touched), stops and deletes the Windows
service CSR-<network>, unregisters a scheduled task CSR-<network> left by an older install (0.5.x/0.6.x), and
removes the firewall rule "CSR ping <network>". Then it removes the Start menu folder CSR and %ProgramFiles%\csr.
Easiest: double-click uninstall.cmd (it asks for Administrator rights); uninstall.cmd -RemoveData from a
command prompt also deletes the data. The data root %ProgramData%\csr
(configs, runner keys, wallet, logs) is kept unless -RemoveData is given; then you must type DELETE to confirm.
It never touches the CKB node.
#>
[CmdletBinding()]
param(
    [switch]$RemoveData
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'Run PowerShell as Administrator (or double-click uninstall.cmd, which asks for it)' -ForegroundColor Red
    exit 1
}

$ProgData = $env:ProgramData
if (-not $ProgData) { $ProgData = 'C:\ProgramData' }
$ProgFiles = $env:ProgramFiles
if (-not $ProgFiles) { $ProgFiles = 'C:\Program Files' }
$Data = Join-Path $ProgData 'csr'
$InstallDir = Join-Path $ProgFiles 'csr'
$Exe = Join-Path $InstallDir 'csr.exe'

function Test-LocalAbsolutePath([string]$Path) {
    # A path from the service config (the service account can write it) must be X:\... on a fixed local drive:
    # network (\\server\share), device (\\?\, \\.\), relative, stream and parent-folder forms are refused
    # before the file system is touched, because opening a network path as Administrator starts a network login.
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

function Remove-DataTree {
    # Deletes the data folder without following links: every link (junction, symbolic link) below it is removed
    # as a link first (its target is not touched), folders are walked without entering links, then the rest goes.
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($Data)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        foreach ($c in @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)) {
            if ($c.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                if ($c.PSIsContainer) { [IO.Directory]::Delete($c.FullName) } else { [IO.File]::Delete($c.FullName) }
            } elseif ($c.PSIsContainer) {
                $stack.Push($c.FullName)
            }
        }
    }
    if ((Get-Item -LiteralPath $Data -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        [IO.Directory]::Delete($Data)
    } else {
        Remove-Item -LiteralPath $Data -Recurse -Force
    }
}

function Remove-KeyEntry([string]$Net) {
    # Takes back the one read entry the installer added on the node's key file. The account's SID only
    # resolves while the service exists, so this runs before the service is deleted.
    $cfg = Join-Path $Data "csr-$Net.toml"
    if (-not (Test-Path -LiteralPath $cfg -PathType Leaf)) { return }
    $key = $null
    $cur = ''
    foreach ($line in (Get-Content -LiteralPath $cfg)) {
        if ($line -match '^\s*\[([^\]]+)\]') { $cur = $Matches[1]; continue }
        if ($cur -eq 'node' -and $line -match '^\s*p2p_key_file\s*=\s*(?:"([^"]*)"|''([^'']*)'')') { $v = $Matches[1]; if (-not $v) { $v = $Matches[2] }; $key = $v.Replace('\\', '\'); break }
    }
    if (-not $key) { return }
    if (-not (Test-LocalAbsolutePath $key)) { Write-Host "  the key path in $cfg is not a local absolute path; it was left as it is"; return }
    if (-not (Test-Path -LiteralPath $key -PathType Leaf)) { return }
    try {
        $sid = (New-Object Security.Principal.NTAccount("NT SERVICE\CSR-$Net")).Translate([Security.Principal.SecurityIdentifier]).Value
    } catch {
        Write-Host "  could not resolve NT SERVICE\CSR-$Net; the key file $key was left as it is"
        return
    }
    $null = & icacls.exe $key /remove "*$sid"
    if ($LASTEXITCODE -eq 0) { Write-Host "  removed read access of NT SERVICE\CSR-$Net from $key" }
    else { Write-Host "  could not remove the entry of NT SERVICE\CSR-$Net from $key" }
}

function Remove-Service([string]$Name) {
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) { Write-Host "  service $Name not found"; return }
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
        try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) } catch { }
    }
    $null = & sc.exe delete $Name
    if ($LASTEXITCODE -eq 0) { Write-Host "  removed service $Name" }
    else { Write-Host "  could not delete service $Name (exit code $LASTEXITCODE)" }
}

foreach ($net in @('testnet', 'mainnet')) {
    $name = "CSR-$net"
    Remove-KeyEntry $net
    Remove-Service $name
    if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
        Write-Host "  removed old scheduled task $name"
    }
    $rule = Get-NetFirewallRule -DisplayName "CSR ping $net" -ErrorAction SilentlyContinue
    if ($rule) {
        $rule | Remove-NetFirewallRule
        Write-Host "  removed firewall rule 'CSR ping $net'"
    }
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
            Write-Host "  csr.exe is still running (process id $($procs[0].Id)) and could not be stopped; restart the PC to finish."; return
        }
        foreach ($p in $procs) {
            try { Stop-Process -Id $p.Id -Force -ErrorAction Stop }
            catch { $null = & taskkill.exe /F /PID $p.Id 2>&1 }
        }
        $tries++
        Start-Sleep -Milliseconds 500
    }
}

Stop-RunningCsr

$menu = Join-Path $ProgData 'Microsoft\Windows\Start Menu\Programs\CSR'
if (Test-Path -LiteralPath $menu) {
    Remove-Item -LiteralPath $menu -Recurse -Force
    Write-Host '  removed the Start menu folder CSR'
}

if (Test-Path -LiteralPath $InstallDir) {
    # Windows cannot delete the folder the shell is in (when run as & '...\csr\uninstall.ps1' from there)
    if ((Get-Location).Path -like "$InstallDir*") { Set-Location -LiteralPath $ProgData }
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
    Write-Host "  removed $InstallDir"
} else {
    Write-Host "  $InstallDir not found"
}

if ($RemoveData) {
    if (Test-Path -LiteralPath $Data) {
        $answer = Read-Host -Prompt 'Type DELETE to remove all CSR data, including runner keys'
        if ($answer -ceq 'DELETE') {
            Remove-DataTree
            Write-Host "  removed $Data"
        } else {
            Write-Host "  not confirmed: $Data was kept"
        }
    } else {
        Write-Host "  $Data not found"
    }
} else {
    Write-Host "  kept the data (configs, keys, logs) in $Data; use -RemoveData to delete it"
}
Write-Host 'CSR (Windows beta) is uninstalled.'
