#Requires -Version 7
<#
.SYNOPSIS
  Uploads the signed AlliedBits.LicenseKeyLib and AlliedBits.LicenseKeyLib.Generation packages made by
  build/release.ps1 to nuget.org, after an explicit confirmation.

.DESCRIPTION
  Nothing calls this script but you, and it uploads only after you type the confirmation text it asks for (there is no
  switch that skips it). It publishes only the version of the projects, only from artifacts/release/<version>/. Before
  anything is uploaded it checks that:
    - the folder holds exactly the four package files (a .nupkg and a .snupkg for each package);
    - build/verify-package.ps1 passes in its strictest form: the strong-name signature is real, the source link points
      at the public repository, and the README has no relative links (they are broken on nuget.org);
    - each .nupkg has a valid NuGet signature (dotnet nuget verify --all);
    - the tag v<version> exists and points at the commit the packages were built from;
    - that commit is on the GitHub remote's main branch (the source links of the symbols point at it: push main first).
  It then lists what is on nuget.org already and what will be pushed, and asks you to type "publish <version>".
  A version that nuget.org already has is skipped and reported; nuget.org does not allow replacing it.

  The API key is never passed on a command line, and these scripts never read or print it. It comes from, in order:
    1. the environment variable LICENSEKEYLIB_NUGET_API_KEY: the script uploads with HttpClient itself and sends the key
       only in the X-NuGet-ApiKey header;
    2. the key stored in your user NuGet.config by nuget.exe (as in the owner's other release scripts): store it once with
           nuget setapikey <key> -Source https://api.nuget.org/v3/index.json
       nuget.exe, found on PATH or named by LICENSEKEYLIB_NUGET_EXE, then does the push (and pushes the symbols package
       with it); the .NET CLI has no setapikey command;
    3. a hidden prompt, when neither exists (or no key is stored for nuget.org): HttpClient as in 1.
  Create the key on nuget.org with the scope "Push new packages and package versions", a glob pattern that includes
  AlliedBits.LicenseKeyLib*, and the package owner of the account that owns the packages.

  The packages are pushed in dependency order (AlliedBits.LicenseKeyLib first), each followed by its symbols package.

.PARAMETER DryRun
  Run every check and list what would be pushed, without asking for a key or uploading anything.

.EXAMPLE
  pwsh build/publish.ps1 -DryRun
#>
[CmdletBinding()]
param([switch]$DryRun)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Release.Common.ps1')
$root = $script:RepoRoot
$source = 'https://api.nuget.org/v3/index.json'

$version = Get-ReleaseVersion
$dir = Join-Path $root "artifacts/release/$version"
if (-not (Test-Path $dir)) { throw "There are no packages of version $version in $dir. Run build/release.ps1 first." }
$expectedFiles = @($script:Packages | ForEach-Object { "$($_.Id).$version.nupkg"; "$($_.Id).$version.snupkg" })
$present = @(Get-ChildItem $dir -File | ForEach-Object { $_.Name })
foreach ($name in $expectedFiles) { if ($present -notcontains $name) { throw "$name is missing in $dir. Run build/release.ps1 first." } }
$others = @($present | Where-Object { $expectedFiles -notcontains $_ })
if ($others.Count -gt 0) { throw "Unexpected files in ${dir}: $($others -join ', ')" }

# The commit the packages were built from, and the tag that marks it
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::OpenRead((Join-Path $dir "$($script:Packages[0].Id).$version.nupkg"))
try {
    $entry = $zip.GetEntry("$($script:Packages[0].Id).nuspec")
    $reader = [System.IO.StreamReader]::new($entry.Open())
    try { [xml]$nuspec = $reader.ReadToEnd() } finally { $reader.Dispose() }
} finally { $zip.Dispose() }
$commit = $nuspec.package.metadata.repository.commit
if ($commit -notmatch '^[0-9a-f]{40}$') { throw 'The package does not record the commit it was built from.' }
$tagCommit = (& git -C $root rev-parse --verify --quiet "refs/tags/v$version^{commit}") | Select-Object -First 1
if (-not $tagCommit) { throw "The tag v$version does not exist. build/release.ps1 creates it after a signed release build from a clean tree." }
if ($tagCommit.Trim() -ne $commit) { throw "The tag v$version points at $($tagCommit.Trim().Substring(0, 7)), but the packages were built from $($commit.Substring(0, 7))." }

# The packages
& pwsh -NoProfile -File (Join-Path $PSScriptRoot 'verify-package.ps1') -Artifacts $dir -Version $version -Commit $commit -FullStrongName -RequireAbsoluteReadmeLinks
if ($LASTEXITCODE -ne 0) { throw 'Package verification failed.' }
foreach ($pkg in $script:Packages) {
    $nupkg = Join-Path $dir "$($pkg.Id).$version.nupkg"
    $v = & dotnet nuget verify --all $nupkg 2>&1
    if ($LASTEXITCODE -ne 0) { $v | ForEach-Object { Write-Host $_ }; throw "$(Split-Path -Leaf $nupkg) is not signed or its signature is not valid." }
}

# The commit must be public, or the source links of the symbols lead nowhere
$remote = Get-GitHubRemote
if (-not $remote) { throw "No git remote has the URL of the public repository ($(Get-RepositoryUrl))." }
Invoke-Checked "Fetching $remote" { git -C $root fetch --quiet $remote }
& git -C $root merge-base --is-ancestor $commit "$remote/main"
if ($LASTEXITCODE -ne 0) { throw "Commit $commit is not on $remote/main: push main to GitHub first, so that the symbols' source links work." }
Write-Host "Commit $($commit.Substring(0, 7)) is on $remote/main, and tag v$version marks it."

# What nuget.org has
$onNuGet = @{}
foreach ($pkg in $script:Packages) {
    try {
        $versions = @((Invoke-RestMethod "https://api.nuget.org/v3-flatcontainer/$($pkg.Id.ToLowerInvariant())/index.json").versions)
    } catch {
        if ($_.Exception.Response.StatusCode -eq 404) { $versions = @() }
        else { throw "Could not read the published versions of $($pkg.Id) from nuget.org: $($_.Exception.Message)" }
    }
    $onNuGet[$pkg.Id] = $versions -contains $version.ToLowerInvariant()
}

Write-Host ''
Write-Host "To be published to ${source}:"
foreach ($pkg in $script:Packages) {
    Write-Host "  $($pkg.Id) $version$(if ($onNuGet[$pkg.Id]) { '  (already on nuget.org: will be skipped)' })"
}
$keySource = if (-not [string]::IsNullOrWhiteSpace($env:LICENSEKEYLIB_NUGET_API_KEY)) { 'the environment variable LICENSEKEYLIB_NUGET_API_KEY' }
    elseif (Get-NuGetExe) { "the key stored in NuGet, pushed with $(Get-NuGetExe)" }
    else { 'a hidden prompt (no nuget.exe found)' }
Write-Host "API key: $keySource"
Write-Host ''
if ($DryRun) { Write-Host 'Dry run: all checks passed; nothing was uploaded.'; exit 0 }
if (@($script:Packages | Where-Object { -not $onNuGet[$_.Id] }).Count -eq 0) { Write-Host "Both packages are already on nuget.org; nothing to do."; exit 0 }

# Explicit confirmation: the exact text, typed
$phrase = "publish $version"
$answer = Read-Host "Type '$phrase' to upload to nuget.org (anything else cancels)"
if ($answer -ne $phrase) { Write-Host 'Cancelled; nothing was published.'; exit 1 }

# Where the key comes from (see the description): the environment, the key stored by nuget.exe, or a prompt.
$nugetExe = $null
$apiKey = $env:LICENSEKEYLIB_NUGET_API_KEY
if (-not [string]::IsNullOrWhiteSpace($apiKey)) { $apiKey = $apiKey.Trim(); Write-Host 'API key: from LICENSEKEYLIB_NUGET_API_KEY.' }
else {
    $apiKey = $null
    $nugetExe = Get-NuGetExe
    if ($nugetExe) { Write-Host "API key: the one stored in NuGet, pushed with $nugetExe." }
}
$packageUrl = $null
$symbolUrl = $null

function Read-ApiKey {
    $secure = Read-Host 'nuget.org API key (input is hidden)' -AsSecureString
    $key = ConvertFrom-SecureString -SecureString $secure -AsPlainText
    if ([string]::IsNullOrWhiteSpace($key)) { throw 'No API key given; nothing more was published.' }
    return $key.Trim()
}

foreach ($pkg in $script:Packages) {
    $nupkg = Join-Path $dir "$($pkg.Id).$version.nupkg"
    if ($nugetExe) {
        $result = Invoke-NuGetExePush $nugetExe $nupkg $source
        if ($result -eq 'NoKey') {
            Write-Host "No API key is stored for $source (store one with: nuget setapikey <key> -Source $source)."
            $nugetExe = $null
        } else {
            if ($result -eq 'Exists') { Write-Host "$($pkg.Id) $version already exists on nuget.org; skipped." }
            else { Write-Host "Pushed $($pkg.Id) $version." }
            continue
        }
    }
    if (-not $apiKey) { $apiKey = Read-ApiKey }
    if (-not $packageUrl) {
        $packageUrl = Get-NuGetServiceUrl $source @('PackagePublish/2.0.0')
        $symbolUrl = Get-NuGetServiceUrl $source @('SymbolPackagePublish/4.9.0')
        if (-not $packageUrl -or -not $symbolUrl) { throw 'nuget.org did not list its push endpoints.' }
    }
    foreach ($file in "$($pkg.Id).$version.nupkg", "$($pkg.Id).$version.snupkg") {
        $url = if ($file.EndsWith('.snupkg')) { $symbolUrl } else { $packageUrl }
        $result = Invoke-NuGetPush $url (Join-Path $dir $file) $apiKey
        if ($result -eq 'Exists') { Write-Host "$file already exists on nuget.org; skipped." }
        else { Write-Host "Pushed $file." }
    }
}
$apiKey = $null
Write-Host "Published $version. nuget.org validates and indexes the packages before they appear; then run build/push-release.ps1."
