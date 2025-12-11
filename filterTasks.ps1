Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' } | where {$_.TaskPath -notlike "\Microsoft*"}| ForEach-Object {
    [PSCustomObject]@{
        TaskName   = $_.TaskName
        TaskPath   = $_.TaskPath
        State      = $_.State
        TaskToRun  = if ($_.Actions) { $_.Actions.Execute } else { "N/A" }
        Arguments  = if ($_.Actions) { $_.Actions.Arguments } else { "N/A" }
        StartIn    =  if ($_.Actions.WorkingDirectory -and $_.Actions.WorkingDirectory -ne "") { $_.Actions.WorkingDirectory } else { "N/A" }
        RunAsUser  = $_.Principal.UserId
    }
} | Format-List

