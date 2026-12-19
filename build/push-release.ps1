#Requires -Version 7
<#
.SYNOPSIS
  Pushes the release tag v<version> and the branch release/v<version> that build/release.ps1 created, to the GitHub
  remote.

.DESCRIPTION
  The version is the one set in the projects, as in build/release.ps1 and build/publish.ps1. Run it after
  build/publish.ps1 has published that version. The remote is the one whose URL is the public repository the packages
  declare, whatever it is called (a local checkout may have a private server as origin). Before pushing it checks that:
    - the tag v<version> and the branch release/v<version> exist locally and point at the same commit;
    - that commit is part of the remote main branch's history (the release was built from merged, pushed code);
    - both packages of the version are published on nuget.org (if not, it warns and asks, even with -Yes);
    - neither ref exists on the remote pointing at another commit (an existing ref at the same commit is skipped).
  It lists what will be pushed and asks for confirmation unless -Yes. Nothing is ever force-pushed.

.PARAMETER Version
  The version whose refs to push. Default: the version set in the projects.

.PARAMETER Yes
  Do not ask for confirmation (the nuget.org check still asks when the packages are not published).

.PARAMETER DryRun
  Run every check and show what would be pushed (git push --dry-run), without pushing.

.EXAMPLE
  pwsh build/push-release.ps1
#>
[CmdletBinding()]
param([string]$Version, [switch]$Yes, [switch]$DryRun)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Release.Common.ps1')
$root = $script:RepoRoot

function Invoke-Git([string[]]$GitArgs) {
    $out = & git -C $root @GitArgs 2>&1
    if ($LASTEXITCODE -ne 0) { throw "git $($GitArgs -join ' ') failed: $out" }
    return $out
}

# Version, remote and refs
$version = if ($Version) { $Version } else { Get-ReleaseVersion }
$remote = Get-GitHubRemote
if (-not $remote) { throw "No git remote has the URL of the public repository ($(Get-RepositoryUrl)). Add one (git remote add github <url>)." }
$tag = "v$version"
$branch = "release/v$version"
$refs = [ordered]@{ "refs/tags/$tag" = $null; "refs/heads/$branch" = $null }
foreach ($ref in @($refs.Keys)) {
    # ^{commit} peels an annotated tag to its commit.
    $sha = (& git -C $root rev-parse --verify --quiet "$ref^{commit}") | Select-Object -First 1
    if ($LASTEXITCODE -ne 0 -or -not $sha) {
        throw "$ref does not exist locally. build/release.ps1 creates it after a signed release build of $version from a clean tree."
    }
    $refs[$ref] = $sha.Trim()
}
$commit = $refs["refs/tags/$tag"]
if ($refs["refs/heads/$branch"] -ne $commit) {
    throw "$tag ($($commit.Substring(0, 7))) and $branch ($($refs["refs/heads/$branch"].Substring(0, 7))) point at different commits."
}
Write-Host "Version ${version}: $tag and $branch at $commit; remote $remote"

# The release commit must be merged and pushed
Invoke-Git @('fetch', '--quiet', $remote) | Out-Null
& git -C $root merge-base --is-ancestor $commit "$remote/main"
if ($LASTEXITCODE -ne 0) { throw "$commit is not in $remote/main's history: merge the release's changes into main and push main first." }

# Published on nuget.org?
$missing = @()
foreach ($pkg in $script:Packages) {
    try {
        $published = @((Invoke-RestMethod "https://api.nuget.org/v3-flatcontainer/$($pkg.Id.ToLowerInvariant())/index.json").versions)
        if ($published -notcontains $version.ToLowerInvariant()) { $missing += $pkg.Id }
    } catch {
        if ($_.Exception.Response.StatusCode -eq 404) { $missing += $pkg.Id }
        else { Write-Warning "Could not read the published versions of $($pkg.Id) from nuget.org: $($_.Exception.Message)"; $missing += $pkg.Id }
    }
}
if ($missing.Count -gt 0) {
    Write-Warning "$($missing -join ' and ') $version is not published on nuget.org (yet); build/publish.ps1 publishes it."
    if (-not $DryRun) {
        $answer = Read-Host 'Push the release refs anyway? [y/N]'
        if ($answer -ne 'y') { Write-Host 'Cancelled; nothing was pushed.'; exit 1 }
    }
}

# What the remote already has
$toPush = [System.Collections.Generic.List[string]]::new()
foreach ($ref in $refs.Keys) {
    $found = (Invoke-Git @('ls-remote', $remote, $ref)) | Where-Object { $_ } | Select-Object -First 1
    if (-not $found) {
        $toPush.Add($ref)
        continue
    }
    # For a tag, ls-remote lists the tag object; ^{} (when present) is the commit an annotated tag points at.
    $peeled = (Invoke-Git @('ls-remote', $remote, "$ref^{}")) | Where-Object { $_ } | Select-Object -First 1
    $remoteCommit = (($peeled ? $peeled : $found) -split '\s+')[0]
    if ($remoteCommit -ne $commit) {
        throw "$ref already exists on $remote at $($remoteCommit.Substring(0, 7)), not at $($commit.Substring(0, 7)); it is not overwritten."
    }
    Write-Host "$ref is already on $remote at the same commit; skipped."
}
if ($toPush.Count -eq 0) {
    Write-Host 'Nothing to push.'
    exit 0
}

Write-Host ''
Write-Host "To be pushed to ${remote}:"
$toPush | ForEach-Object { Write-Host "  $_" }
Write-Host ''
if ($DryRun) {
    $out = & git -C $root push --dry-run $remote @toPush 2>&1
    $out | ForEach-Object { Write-Host $_ }
    if ($LASTEXITCODE -ne 0) { throw 'git push --dry-run failed.' }
    Write-Host 'Dry run: nothing was pushed.'
    exit 0
}
if (-not $Yes) {
    $answer = Read-Host 'Push? [y/N]'
    if ($answer -ne 'y') { Write-Host 'Cancelled; nothing was pushed.'; exit 1 }
}
$out = & git -C $root push $remote @toPush 2>&1
$out | ForEach-Object { Write-Host $_ }
if ($LASTEXITCODE -ne 0) { throw 'git push failed.' }
Write-Host "Pushed $($toPush -join ' and ')."
