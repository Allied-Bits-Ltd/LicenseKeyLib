#Requires -Version 7
<#
.SYNOPSIS
  Builds the release packages of AlliedBits.LicenseKeyLib and AlliedBits.LicenseKeyLib.Generation: tested,
  strong-name signed with the private release key, checked, and Authenticode- and NuGet-signed.
  build/publish.ps1 uploads the result.

.DESCRIPTION
  Windows only (sn.exe, Authenticode). Steps:
    1. Refuses to run unless the branch is main and the working tree has no uncommitted changes or untracked files
       (-Dirty allows changes): the packages record the commit they were built from.
    2. Finds the git remote of the public GitHub repository (the RepositoryUrl of the projects). SourceLink embeds the
       URL of a remote in the symbols, and a local checkout may have a private server as origin, so the build is told
       to use the GitHub remote explicitly (-p:GitRepositoryRemoteName).
    3. Checks that the private key pair matches the committed public key (build/LicenseKeyLib.public.snk).
    4. Runs the whole test suite: dotnet test --solution AlliedBits.LicenseKeyLib.slnx.
    5. Deletes bin/Release and obj/Release of both projects, then builds them in Release with the private key and
       ContinuousIntegrationBuild.
    6. Verifies the full strong-name signature of every assembly with sn.exe -vf.
    7. Signs and packs with build/sign.ps1 -Stage All -Require, which calls the private signing commands outside the
       repository, or only packs with -NoSign.
    8. Checks the packages with build/verify-package.ps1 (contents, metadata, strong name, source link, no local
       paths, README and NOTICE).
    9. After a signed run from a clean tree, creates the local branch release/v<version> and the tag v<version> at
       the built commit unless they exist. Nothing is pushed, and nothing is published.

  The packages go to artifacts/release/<version>/. The script never handles passwords; the key file is passed to
  MSBuild by path only, and no key material is printed.

.PARAMETER KeyFile
  The private strong-name key pair. Default: $env:LICENSEKEYLIB_RELEASE_KEY, else ~/.LicenseKeyLib/LicenseKeyLib.release.snk.

.PARAMETER Dirty
  Allow uncommitted changes (the packages' commit will not match their contents; no branch or tag is created).

.PARAMETER NoSign
  Skip Authenticode and NuGet signing (for local checks; build/publish.ps1 refuses unsigned packages).
#>
[CmdletBinding()]
param([string]$KeyFile, [switch]$Dirty, [switch]$NoSign)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Release.Common.ps1')
. (Join-Path $PSScriptRoot 'StrongName.ps1')

if (-not $IsWindows) { throw 'release.ps1 runs on Windows (sn.exe, Authenticode, the certificate store).' }
$root = $script:RepoRoot

# Branch, commit and tree
$branch = (& git -C $root rev-parse --abbrev-ref HEAD).Trim()
if ($branch -ne 'main') { throw "Releases are built from main, but the current branch is '$branch'." }
$commit = (& git -C $root rev-parse HEAD).Trim()
$changes = @(& git -C $root status --porcelain --untracked-files=normal)
if ($changes.Count -gt 0 -and -not $Dirty) {
    throw "The working tree has uncommitted changes or untracked files, so the packages would not match commit $commit. Commit them or use -Dirty."
}
$version = Get-ReleaseVersion
$out = Join-Path $root "artifacts/release/$version"
Write-Host "Version $version, commit $commit, output $out"

# SourceLink must point at the public repository, whatever origin is
$remote = Get-GitHubRemote
if (-not $remote) {
    throw "No git remote has the URL of the public repository ($(Get-RepositoryUrl)). Add one (git remote add github <url>): the symbols' source links are built from it."
}
Write-Host "Source link remote: $remote ($(& git -C $root remote get-url $remote))"

# The private key must be the release key
if (-not $KeyFile) {
    $KeyFile = if ($env:LICENSEKEYLIB_RELEASE_KEY) { $env:LICENSEKEYLIB_RELEASE_KEY } else { Join-Path $HOME '.LicenseKeyLib/LicenseKeyLib.release.snk' }
}
if (-not (Test-Path -LiteralPath $KeyFile)) { throw "Release key not found at $KeyFile (set -KeyFile or LICENSEKEYLIB_RELEASE_KEY)." }
$KeyFile = (Resolve-Path -LiteralPath $KeyFile).Path
$expected = [System.IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'LicenseKeyLib.public.snk'))
$actual = Get-StrongNamePublicKeyFromKeyPair ([System.IO.File]::ReadAllBytes($KeyFile))
if (-not [System.Linq.Enumerable]::SequenceEqual($expected, $actual)) {
    throw "The key pair at $KeyFile does not match the committed public key build/LicenseKeyLib.public.snk."
}
Write-Host "Release key matches the committed public key (token $(Get-PublicKeyToken $expected))."

$sn = Find-SnExe
if (-not $sn) { throw 'sn.exe not found (install the .NET Framework developer pack / Windows SDK tools).' }

# The whole test suite (public-signed Debug build, as in development)
Invoke-Checked 'The test suite' { dotnet test --solution $script:SolutionFile }

# Clean build with the private key
foreach ($pkg in $script:Packages) {
    foreach ($d in 'bin/Release', 'obj/Release') {
        $p = Join-Path (Split-Path -Parent $pkg.Project) $d
        if (Test-Path $p) { Remove-Item -Recurse -Force $p }
    }
}
foreach ($pkg in $script:Packages) {
    Invoke-Checked "The build of $($pkg.Id)" { dotnet build $pkg.Project -c Release "-p:LicenseKeyLibKeyFile=$KeyFile" -p:ContinuousIntegrationBuild=true "-p:GitRepositoryRemoteName=$remote" -nologo }
}
foreach ($pkg in $script:Packages) {
    $dlls = @(Get-ChildItem (Join-Path (Split-Path -Parent $pkg.Project) 'bin/Release') -Recurse -Filter "$($pkg.Id).dll")
    if ($dlls.Count -ne $script:FrameworksExpected.Count) { throw "Expected $($pkg.Id).dll for $($script:FrameworksExpected -join ', '), found $($dlls.Count)." }
    foreach ($dll in $dlls) {
        $problem = Test-StrongNameSignature $sn $dll.FullName
        if ($problem) { throw "$($dll.Directory.Name)/$($pkg.Id).dll has $problem" }
        Write-Host "Strong-name signature verified: $($dll.Directory.Name)/$($pkg.Id).dll"
    }
}
# The tests and the build must not have changed anything that is tracked
if (-not $Dirty -and @(& git -C $root status --porcelain --untracked-files=normal).Count -gt 0) {
    throw 'The tests or the build changed the working tree; the packages would not match the commit.'
}

# Sign and pack
if (Test-Path $out) { Get-ChildItem $out -File | Where-Object { $_.Extension -in '.nupkg', '.snupkg' } | Remove-Item -Force }
New-Item -ItemType Directory -Force $out | Out-Null
if ($NoSign) {
    foreach ($pkg in $script:Packages) {
        $packArgs = @('pack', $pkg.Project, '-c', 'Release', '--no-build', '-o', $out, '-p:ContinuousIntegrationBuild=true', "-p:LicenseKeyLibKeyFile=$KeyFile", "-p:GitRepositoryRemoteName=$remote", '-nologo')
        Invoke-Checked "Packing $($pkg.Id)" { dotnet @packArgs }
    }
    Write-Host 'The packages are not signed (-NoSign).'
} else {
    Invoke-Checked 'Signing' { pwsh -NoProfile -File (Join-Path $PSScriptRoot 'sign.ps1') -Stage All -Require -Artifacts $out -KeyFile $KeyFile -GitRemote $remote }
}
Invoke-Checked 'Package verification' { pwsh -NoProfile -File (Join-Path $PSScriptRoot 'verify-package.ps1') -Artifacts $out -Version $version -Commit $commit -FullStrongName }

# Mark the commit
if (-not $NoSign -and $changes.Count -eq 0) {
    & git -C $root show-ref --verify --quiet "refs/heads/release/v$version"
    if ($LASTEXITCODE -ne 0) { Invoke-Checked 'Creating the release branch' { git -C $root branch "release/v$version" $commit }; Write-Host "Created branch release/v$version" }
    & git -C $root show-ref --verify --quiet "refs/tags/v$version"
    if ($LASTEXITCODE -ne 0) { Invoke-Checked 'Creating the tag' { git -C $root tag "v$version" $commit }; Write-Host "Created tag v$version" }
}
Write-Host "The packages are in $out"
Write-Host 'Next: push main to GitHub, then run build/publish.ps1, then build/push-release.ps1.'
