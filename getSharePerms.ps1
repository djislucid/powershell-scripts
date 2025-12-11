net share
Get-WmiObject -Class Win32_Share | ForEach-Object {
    $share = $_.Name
    Write-Host "`nShare: $share"
    $acl = Get-Acl "\\$env:COMPUTERNAME\$share"
    $acl.Access | Group-Object -Property IdentityReference | ForEach-Object {
        $identity = $_.Name
        $permissions = $_.Group | ForEach-Object { 
            $_.FileSystemRights.ToString("G")
        }
        Write-Host "$identity : $($permissions -join ', ')"
    }
}

