# Register the idle fallback for plain Cargo invocations. No service or elevation required.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$script = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'target_budget.py')).Path
$python = (& python -I -B -c 'import sys; print(sys.executable)')
if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $python -PathType Leaf)) { throw 'Python not found' }
$account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$hash = [System.Security.Cryptography.SHA256]::Create()
try { $id = [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($root.ToLowerInvariant()))).Replace('-','').Substring(0,12) } finally { $hash.Dispose() }
$name = "Remu64-TargetBudget-$id"
$console = $python
$windowless = Join-Path (Split-Path -Parent $python) "pythonw.exe"
if (Test-Path -LiteralPath $windowless -PathType Leaf) { $python = $windowless }
$oldArguments = '-I -B "' + $script + '"'
$arguments = $oldArguments + " --scheduled"
$existing = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
if ($existing) {
    $existingSid = ([Security.Principal.NTAccount]::new($existing.Principal.UserId)).Translate([Security.Principal.SecurityIdentifier]).Value
    if (@($existing.Actions).Count -ne 1 -or $existing.Actions[0].Arguments -notin @($arguments,$oldArguments) -or
        $existing.Actions[0].Execute -notin @($python,$console) -or $existing.Actions[0].WorkingDirectory -ne $root -or
        $existingSid -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -or $existing.Principal.RunLevel -ne 'Limited') {
        throw "Refusing to replace unrelated task $name"
    }
}
$act = New-ScheduledTaskAction -Execute $python -Argument $arguments -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 15)
$who = New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$params = @{TaskName=$name; Action=$act; Trigger=$trigger; Principal=$who; Settings=$settings; Description='Remu64: reclaim idle Cargo cache only above 75 decimal GB.'}
if ($existing) { $params.Force = $true }
Register-ScheduledTask @params | Select-Object TaskName,State
