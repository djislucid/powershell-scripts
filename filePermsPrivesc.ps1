param(
    [Parameter(Mandatory = $true)]
    [string]$ListPath,

    [string]$OutCsv = ".\weakperms_findings.csv"
)

$ErrorActionPreference = "SilentlyContinue"

# Principals that are typically meaningful for privesc (broad write access)
$RiskPrincipals = @(
    "Everyone",
    "NT AUTHORITY\Authenticated Users",
    "BUILTIN\Users"
)

# Rights that usually imply "can change contents" in a meaningful way
$WriteMask =
    [System.Security.AccessControl.FileSystemRights]::Write `
    -bor [System.Security.AccessControl.FileSystemRights]::Modify `
    -bor [System.Security.AccessControl.FileSystemRights]::FullControl `
    -bor [System.Security.AccessControl.FileSystemRights]::WriteData `
    -bor [System.Security.AccessControl.FileSystemRights]::CreateFiles `
    -bor [System.Security.AccessControl.FileSystemRights]::AppendData `
    -bor [System.Security.AccessControl.FileSystemRights]::Delete

# Extensions that are often high-value for escalation if writable AND used by a higher-priv process
$HighValueExt = @(".exe", ".dll", ".sys", ".jar", ".ps1", ".bat", ".cmd", ".vbs", ".js")
$MediumValueExt = @(".config", ".xml", ".ini", ".json", ".yml", ".yaml", ".properties")

function Get-RiskLevel([string]$Path) {
    $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant()

    if ($HighValueExt -contains $ext) { return "HIGH" }
    if ($MediumValueExt -contains $ext) { return "MEDIUM" }

    # Directories matter a lot too (DLL drop / replacement scenarios)
    if (Test-Path -LiteralPath $Path -PathType Container) { return "HIGH" }

    return "LOW"
}

function Get-PathType([string]$Path) {
    if (Test-Path -LiteralPath $Path -PathType Container) { return "Directory" }
    if (Test-Path -LiteralPath $Path -PathType Leaf)      { return "File" }
    return "Missing"
}

# Load + normalize + de-dupe
$paths = Get-Content -LiteralPath $ListPath |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ } |
    Sort-Object -Unique

$findings = New-Object System.Collections.Generic.List[object]

foreach ($path in $paths) {

    if (-not (Test-Path -LiteralPath $path)) {
        continue
    }

    $pathType = Get-PathType $path
    $risk = Get-RiskLevel $path

    try {
        $acl = Get-Acl -LiteralPath $path
    }
    catch {
        Write-Verbose "Failed to get ACL for ${path}: $_"
        continue
    }

    foreach ($ace in $acl.Access) {
        # Only "Allow" entries for risky principals
        if ($ace.AccessControlType -ne "Allow") { continue }

        $id = $ace.IdentityReference.Value

        # Match exactly OR match suffix (e.g., DOMAIN\Users)
        $principalMatch = ($RiskPrincipals -contains $id) -or
                          ($id -match '\\Users$') -or
                          ($id -match '\\Authenticated Users$')

        if (-not $principalMatch) { continue }

        # Check for meaningful write-ish rights
        if (($ace.FileSystemRights -band $WriteMask) -eq 0) { continue }

        # Record finding
        $findings.Add([PSCustomObject]@{
            Path       = $path
            Type       = $pathType
            RiskLevel  = $risk
            Principal  = $id
            Rights     = $ace.FileSystemRights.ToString()
            Inherited  = $ace.IsInherited
            Owner      = $acl.Owner
        }) | Out-Null
    }
}

# Output
$findings |
    Sort-Object RiskLevel, Path, Principal |
    Tee-Object -Variable results |
    Format-Table -AutoSize

$results | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $OutCsv

Write-Host "`nWrote: $OutCsv"
