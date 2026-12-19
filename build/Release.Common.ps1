# Helpers shared by the release scripts (release.ps1, publish.ps1, push-release.ps1, verify-package.ps1, sign.ps1);
# dot-sourced, never run on its own. Never prints key material.

# The path as it is spelled on disk. A caller may have started the script through a differently cased path
# (a folder name in the wrong case); the compiler's path mapping compares the paths case-sensitively and
# would then leave the local paths in the binaries and the symbols.
function Get-OnDiskPath([string]$Path) {
    $full = [System.IO.Path]::GetFullPath($Path)
    $root = [System.IO.Path]::GetPathRoot($full)
    if (-not $root) { return $full }
    $result = $root.ToUpperInvariant()
    $rest = $full.Substring($root.Length).Split([char[]]@('\', '/'), [System.StringSplitOptions]::RemoveEmptyEntries)
    foreach ($segment in $rest) {
        $match = @([System.IO.Directory]::EnumerateFileSystemEntries($result, $segment) | Select-Object -First 1)
        $result = if ($match.Count -gt 0) { Join-Path $result ([System.IO.Path]::GetFileName($match[0])) } else { Join-Path $result $segment }
    }
    return $result
}

$script:RepoRoot = Get-OnDiskPath (Join-Path $PSScriptRoot '..')

# The two packages, in the order they are built, signed and published: the generation package depends on the other.
$script:Packages = @(
    [pscustomobject]@{ Id = 'AlliedBits.LicenseKeyLib'; Project = Join-Path $script:RepoRoot 'src/AlliedBits.LicenseKeyLib/AlliedBits.LicenseKeyLib.csproj' }
    [pscustomobject]@{ Id = 'AlliedBits.LicenseKeyLib.Generation'; Project = Join-Path $script:RepoRoot 'src/AlliedBits.LicenseKeyLib.Generation/AlliedBits.LicenseKeyLib.Generation.csproj' }
)
$script:SolutionFile = Join-Path $script:RepoRoot 'AlliedBits.LicenseKeyLib.slnx'
$script:FrameworksExpected = @('net10.0', 'net11.0')

function Invoke-Checked([string]$What, [scriptblock]$Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit $LASTEXITCODE)." }
}

function Get-ProjectProperty([string]$Project, [string]$Name) {
    $value = (& dotnet msbuild $Project "-getProperty:$Name" -p:TargetFramework=net10.0 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $value) { throw "Could not read $Name from $(Split-Path -Leaf $Project): $value" }
    return $value
}

# The version of the release. Both packages are released together, so their projects must state the same version.
function Get-ReleaseVersion {
    $versions = @($script:Packages | ForEach-Object { Get-ProjectProperty $_.Project 'Version' } | Sort-Object -Unique)
    if ($versions.Count -ne 1) { throw "The packages must have one version, but the projects say: $($versions -join ', ')." }
    return $versions[0]
}

# The URL a source link has to point at: the repository the packages declare, in a form comparable with a remote URL.
function Get-RepositoryUrl {
    return (Get-ProjectProperty $script:Packages[0].Project 'RepositoryUrl')
}

function ConvertTo-ComparableRepositoryUrl([string]$Url) {
    $u = $Url.Trim().TrimEnd('/')
    if ($u.EndsWith('.git', [StringComparison]::OrdinalIgnoreCase)) { $u = $u.Substring(0, $u.Length - 4) }
    # git@github.com:owner/repo and ssh://git@github.com/owner/repo are the same repository as https://github.com/owner/repo
    $u = $u -replace '^(ssh://)?git@([^:/]+)[:/]', 'https://$2/'
    return $u.ToLowerInvariant()
}

# The name of the git remote that is the public GitHub repository the packages declare (the SourceLink target), or
# $null. A local checkout may have a private server as origin; releases must link their symbols to GitHub, not to it.
function Get-GitHubRemote {
    $want = ConvertTo-ComparableRepositoryUrl (Get-RepositoryUrl)
    foreach ($name in @(& git -C $script:RepoRoot remote)) {
        $url = (& git -C $script:RepoRoot remote get-url $name 2>$null | Select-Object -First 1)
        if ($url -and (ConvertTo-ComparableRepositoryUrl $url) -eq $want) { return $name }
    }
    return $null
}

function Find-SnExe {
    if (-not $IsWindows) { return $null }
    $pf = ${env:ProgramFiles(x86)}
    if (-not $pf) { return $null }
    $candidates = Get-ChildItem "$pf\Microsoft SDKs\Windows\*\bin\NETFX * Tools\x64\sn.exe", "$pf\Microsoft SDKs\Windows\*\bin\NETFX * Tools\sn.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1
    if ($candidates) { return $candidates.FullName }
    return $null
}

# A problem with the strong-name signature of an assembly (full verification with sn.exe -vf), or $null when it is valid.
function Test-StrongNameSignature([string]$Sn, [string]$File) {
    $r = & $Sn -q -vf $File 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { return "no valid full strong-name signature: $($r.Trim())" }
    return $null
}

# Reads a service index and returns the URL of the first resource of one of the given types, or $null.
function Get-NuGetServiceUrl([string]$Index, [string[]]$Types) {
    $doc = Invoke-RestMethod -Uri $Index
    foreach ($type in $Types) {
        $r = @($doc.resources | Where-Object { $_.'@type' -eq $type }) | Select-Object -First 1
        if ($r) { return $r.'@id' }
    }
    return $null
}

# Pushes one .nupkg or .snupkg to a NuGet push endpoint (the PackagePublish or SymbolPackagePublish resource) the way
# the NuGet clients do: PUT of a multipart form with the file, the key in the X-NuGet-ApiKey header. The key never
# appears on a command line. Returns 'Created' or 'Exists' (HTTP 409, which nuget.org answers for a version it has
# already); anything else throws, with the status and the server's message, never the key.
function Invoke-NuGetPush([string]$Url, [string]$File, [string]$ApiKey) {
    $client = [System.Net.Http.HttpClient]::new()
    $client.Timeout = [TimeSpan]::FromMinutes(10)
    $stream = [System.IO.File]::OpenRead($File)
    $content = [System.Net.Http.MultipartFormDataContent]::new()
    try {
        $part = [System.Net.Http.StreamContent]::new($stream)
        $part.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::new('application/octet-stream')
        $content.Add($part, 'package', 'package.nupkg')
        $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Put, $Url)
        $request.Headers.Add('X-NuGet-ApiKey', $ApiKey)
        $request.Headers.Add('X-NuGet-Client-Version', '6.0.0')
        $request.Content = $content
        $response = $client.Send($request)
        $status = [int]$response.StatusCode
        $body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if ($status -ge 200 -and $status -lt 300) { return 'Created' }
        if ($status -eq 409) { return 'Exists' }
        $hint = switch ($status) {
            401 { ' (the API key was not accepted)' }
            403 { ' (nuget.org rejected the API key: check that it has not expired, that its scope allows pushing new versions, that its glob pattern includes this package, and that its owner is the account that owns the package)' }
            default { '' }
        }
        $detail = if ($body.Length -gt 500) { $body.Substring(0, 500) } else { $body }
        throw "Pushing $(Split-Path -Leaf $File) failed: HTTP $status $($response.ReasonPhrase)$hint. $detail".Trim()
    } finally {
        $content.Dispose()
        $stream.Dispose()
        $client.Dispose()
    }
}

# The nuget.exe that pushes with the API key stored by 'nuget setapikey' (LICENSEKEYLIB_NUGET_EXE, else nuget on PATH),
# or $null. The key stays inside nuget.exe: it is encrypted in the user's NuGet.config and never read by these scripts.
function Get-NuGetExe {
    $exe = if ($env:LICENSEKEYLIB_NUGET_EXE) { $env:LICENSEKEYLIB_NUGET_EXE } else { (Get-Command nuget -ErrorAction SilentlyContinue | Select-Object -First 1).Source }
    if ($exe -and (Test-Path -LiteralPath $exe)) { return $exe }
    if ($env:LICENSEKEYLIB_NUGET_EXE) { throw "LICENSEKEYLIB_NUGET_EXE names '$($env:LICENSEKEYLIB_NUGET_EXE)', which does not exist." }
    return $null
}

# Pushes a .nupkg with nuget.exe and the stored key; nuget.exe pushes the .snupkg next to it to the symbol server too.
# Returns 'Created', 'Exists' (a version nuget.org already has) or 'NoKey' (no key stored for the source; nothing was
# sent). Anything else throws, with an explanation of a 403 (a rejected key).
function Invoke-NuGetExePush([string]$Exe, [string]$Package, [string]$Source) {
    $log = @(& $Exe push $Package -Source $Source -SkipDuplicate -NonInteractive 2>&1 | ForEach-Object { "$_" })
    $rc = $LASTEXITCODE
    $log | ForEach-Object { Write-Host $_ }
    $text = $log -join "`n"
    if ($text -match 'No API Key was provided|no API Key could be found') { return 'NoKey' }
    if ($rc -ne 0) {
        if ($text -match '\b403\b|Forbidden') {
            throw ('nuget.org rejected the stored API key (403). On nuget.org, check that the key has not expired, that its scope allows ' +
                'pushing new package versions, that its glob pattern includes this package, and that its owner is the account that ' +
                "owns the package; then store it again with: nuget setapikey <key> -Source $Source")
        }
        throw "Pushing $(Split-Path -Leaf $Package) failed (exit $rc); see the output above."
    }
    if ($text -match 'already exists') { return 'Exists' }
    return 'Created'
}
