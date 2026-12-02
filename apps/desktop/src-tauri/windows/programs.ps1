# Used by the Windows installer: programs.ps1 stop|add|remove <install folder>
#   stop    ends the cerberus and cerberus-mcp programs that run from the folder, so they can be replaced
#   add     puts the folder at the end of the PATH of this person
#   remove  takes it out again
param([string]$Action, [string]$Folder)
$ErrorActionPreference = 'Stop'
$Folder = $Folder.TrimEnd('\')

if ($Action -eq 'stop') {
    foreach ($name in 'cerberus', 'cerberus-mcp') {
        $path = "$Folder\$name.exe"
        Get-Process -Name $name -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $path } |
            Stop-Process -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 300
    exit 0
}

# The registry, not [Environment]: that one would write %NAME% parts back expanded.
$key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
try {
    $old = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    $kind = 'ExpandString'
    if ($key.GetValueNames() -contains 'Path') { $kind = $key.GetValueKind('Path') }
    $parts = @($old.Split(';') | Where-Object { $_ -ne '' -and $_.TrimEnd('\') -ne $Folder })
    $there = @($old.Split(';') | Where-Object { $_.TrimEnd('\') -eq $Folder }).Count -gt 0
    if ($Action -eq 'add') {
        if ($there) { exit 0 }
        $parts += $Folder
    } elseif (-not $there) {
        exit 0
    }
    $key.SetValue('Path', ($parts -join ';'), $kind)
} finally {
    $key.Close()
}
# Tells open programs (Explorer, so new terminals too) that the environment changed.
[Environment]::SetEnvironmentVariable('CERBERUS_INSTALL_NOTIFY', $null, 'User')
