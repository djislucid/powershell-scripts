$files = Get-Content .\filelist.txt

# Which principals you consider "too permissive"
$badPrincipals = @(
    'Everyone',
    'NT AUTHORITY\Authenticated Users',
    'BUILTIN\Users'
)

foreach ($path in $files) {
    if (-not (Test-Path $path)) {
        Write-Verbose "Does not exist: $path"
        continue
    }

    try {
        $acl = Get-Acl -Path $path
    }
    catch {
        Write-Verbose "Failed to get ACL for $path: $_"
        continue
    }

    foreach ($ace in $acl.Access) {
        if ($badPrincipals -contains $ace.IdentityReference.Value -and
            $ace.AccessControlType -eq 'Allow') {

            # Check if any write-like right is present
            $writeMask = [System.Security.AccessControl.FileSystemRights]::Write `
                       -bor [System.Security.AccessControl.FileSystemRights]::Modify `
                       -bor [System.Security.AccessControl.FileSystemRights]::FullControl `
                       -bor [System.Security.AccessControl.FileSystemRights]::CreateFiles `
                       -bor [System.Security.AccessControl.FileSystemRights]::AppendData

            if ($ace.FileSystemRights -band $writeMask) {
                [PSCustomObject]@{
                    Path              = $path
                    Principal         = $ace.IdentityReference
                    Rights            = $ace.FileSystemRights
                    Inherited         = $ace.IsInherited
                }
            }
        }
    }
}
