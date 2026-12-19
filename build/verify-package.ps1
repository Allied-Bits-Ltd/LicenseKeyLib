#Requires -Version 7
<#
.SYNOPSIS
  Checks the built packages of LicenseKeyLib: contents, metadata, dependencies, strong naming, source link, and that no
  local path of the build machine is in the binaries or the symbols.

.DESCRIPTION
  Looks at AlliedBits.LicenseKeyLib and AlliedBits.LicenseKeyLib.Generation (each a .nupkg and a .snupkg) in -Artifacts
  and fails with a list of everything that is wrong. It reads the packages only; it changes nothing.

    Contents      Exactly the package's files: the nuspec, README.md, NOTICE, and lib/<tfm>/<id>.dll and .xml for
                  net10.0 and net11.0; the symbols package has only lib/<tfm>/<id>.pdb. Nothing else is packed.
    Metadata      Id, version, authors, licence expression Apache-2.0, copyright, README, repository type and URL, and
                  (with -Commit) the commit the package was built from.
    Dependencies  AlliedBits.LicenseKeyLib: none. AlliedBits.LicenseKeyLib.Generation: AlliedBits.LicenseKeyLib at the
                  same version, nothing else.
    Strong name   Every assembly carries the committed public key (build/LicenseKeyLib.public.snk) by token. With
                  -FullStrongName it is also signed for real, not only public-signed: the signature blob is not empty
                  and sn.exe -vf accepts it (Windows; release builds).
    Source link   The symbols map /_/ to raw.githubusercontent.com of the repository in the nuspec at the commit in the
                  nuspec, and every source document of a symbols file lies under /_/ (the paths are mapped).
    Local paths   No assembly, XML documentation or symbols file contains this checkout's path, the user's profile
                  folder, or any -LocalPath, as text or as UTF-16.
    README        The packed README of nuget.org is shown without the repository, so every link and image must be a full
                  URL or an anchor. A relative one is a warning here, and an error with -RequireAbsoluteReadmeLinks
                  (build/publish.ps1 uses it).

.PARAMETER Artifacts
  The folder with the four package files (default: artifacts).

.PARAMETER Version
  Defaults to the version of the projects.

.PARAMETER ExpectedPublicKeyToken
  Defaults to the token of the committed public key, build/LicenseKeyLib.public.snk.

.PARAMETER Commit
  The commit the packages must have been built from (the nuspec repository commit). Not checked when omitted.

.PARAMETER LocalPath
  Further path fragments that must not appear in the binaries.

.PARAMETER FullStrongName
  Require a real strong-name signature (see above).

.PARAMETER RequireAbsoluteReadmeLinks
  Make a relative link or image in the packed README an error.
#>
[CmdletBinding()]
param(
    [string]$Artifacts = 'artifacts',
    [string]$Version,
    [string]$ExpectedPublicKeyToken,
    [string]$Commit,
    [string[]]$LocalPath = @(),
    [switch]$FullStrongName,
    [switch]$RequireAbsoluteReadmeLinks
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Release.Common.ps1')
. (Join-Path $PSScriptRoot 'StrongName.ps1')
Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -AssemblyName System.Reflection.Metadata

if (-not $Version) { $Version = Get-ReleaseVersion }
if (-not $ExpectedPublicKeyToken) {
    $ExpectedPublicKeyToken = Get-PublicKeyToken ([System.IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'LicenseKeyLib.public.snk')))
}
$expectedRepository = (Get-RepositoryUrl).TrimEnd('/')
if ($expectedRepository -notmatch '^https://github\.com/([^/]+/[^/]+)$') { throw "The repository URL '$expectedRepository' is not a GitHub URL." }
$rawBase = "https://raw.githubusercontent.com/$($Matches[1])"
$sn = if ($FullStrongName) { Find-SnExe } else { $null }
if ($FullStrongName -and -not $sn) { throw 'sn.exe not found (install the .NET Framework developer pack / Windows SDK tools): the strong-name signature cannot be verified.' }

$failures = New-Object System.Collections.Generic.List[string]
$warnings = New-Object System.Collections.Generic.List[string]
function Add-Failure([string]$Message) { $script:failures.Add($Message) }

# What must not be in a binary: this checkout, the profile folders and anything the caller names, with both slash
# styles, as 8-bit text and as UTF-16, compared without regard to case on the Latin-1 view of the bytes.
$latin1 = [System.Text.Encoding]::Latin1
$needles = [System.Collections.Generic.List[object]]::new()
foreach ($path in (@($script:RepoRoot, $HOME, $env:USERPROFILE) + $LocalPath)) {
    if ([string]::IsNullOrWhiteSpace($path) -or $path.Length -lt 4) { continue }
    $trimmed = $path.TrimEnd('\', '/')
    foreach ($form in @($trimmed, $trimmed.Replace('\', '/'), $trimmed.Replace('/', '\')) | Select-Object -Unique) {
        $needles.Add([pscustomobject]@{ Text = $form; Ascii = $form; Wide = $latin1.GetString([System.Text.Encoding]::Unicode.GetBytes($form)) })
    }
}
$genericPath = [regex]'[A-Za-z]:[\\/](Users|Projects)[\\/]'

function Find-LocalPath([byte[]]$Bytes) {
    $view = $latin1.GetString($Bytes)
    $hits = [System.Collections.Generic.List[string]]::new()
    foreach ($n in $needles) {
        if ($view.IndexOf($n.Ascii, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or $view.IndexOf($n.Wide, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hits.Add($n.Text) }
    }
    $m = $genericPath.Match($view)
    if ($m.Success) { $hits.Add("a path like '$($m.Value)'") }
    return @($hits | Select-Object -Unique)
}

function Get-Token([byte[]]$PublicKey) {
    $h = [System.Security.Cryptography.SHA1]::HashData($PublicKey)
    return ([BitConverter]::ToString([byte[]]($h[($h.Length - 1)..($h.Length - 8)])) -replace '-', '').ToLowerInvariant()
}

function Get-ZipEntryNames([string]$Zip) {
    $z = [System.IO.Compression.ZipFile]::OpenRead($Zip)
    try { return @($z.Entries | ForEach-Object { $_.FullName }) } finally { $z.Dispose() }
}

function Get-NuspecProblems($Metadata, [string]$Id, [string]$Label, [switch]$Symbols) {
    if ($Metadata.id -ne $Id) { Add-Failure "$Label id is '$($Metadata.id)'" }
    if ($Metadata.version -ne $Version) { Add-Failure "$Label version is '$($Metadata.version)'" }
    # A symbols package carries neither the authors nor the licence.
    if (-not $Symbols -and $Metadata.authors -ne 'Allied Bits Ltd.') { Add-Failure "$Label authors is '$($Metadata.authors)'" }
    if (-not $Symbols -and $Metadata.license.InnerText -ne 'Apache-2.0') { Add-Failure "$Label license expression is '$($Metadata.license.InnerText)'" }
    if ($Metadata.copyright -ne 'Copyright (c) Allied Bits Ltd.') { Add-Failure "$Label copyright is '$($Metadata.copyright)'" }
    if ($Metadata.repository.type -ne 'git' -or $Metadata.repository.url -ne $expectedRepository) { Add-Failure "$Label repository info is wrong: '$($Metadata.repository.type) $($Metadata.repository.url)'" }
    if (-not $Metadata.repository.commit -or $Metadata.repository.commit -notmatch '^[0-9a-f]{40}$') { Add-Failure "$Label has no repository commit" }
    elseif ($Commit -and $Metadata.repository.commit -ne $Commit) { Add-Failure "$Label was built from commit $($Metadata.repository.commit), not $Commit" }
}

function Test-Pdb([string]$File, [string]$Label, [string]$RepositoryCommit) {
    $stream = [System.IO.File]::OpenRead($File)
    try {
        $provider = [System.Reflection.Metadata.MetadataReaderProvider]::FromPortablePdbStream($stream)
        try {
            $md = $provider.GetMetadataReader()
            $json = $null
            foreach ($h in $md.CustomDebugInformation) {
                $cdi = $md.GetCustomDebugInformation($h)
                if ($md.GetGuid($cdi.Kind) -eq [Guid]'CC110556-A091-4D38-9FEC-25AB9A351A6A') { $json = [System.Text.Encoding]::UTF8.GetString($md.GetBlobBytes($cdi.Value)) }
            }
            if (-not $json) { Add-Failure "$Label has no source link information"; }
            else {
                $map = (ConvertFrom-Json $json).documents
                $target = $map.'/_/*'
                $want = "$rawBase/$RepositoryCommit/*"
                if (-not $target) { Add-Failure "$Label source link has no mapping for /_/*" }
                elseif ($RepositoryCommit -and $target -ne $want) { Add-Failure "$Label source link points at '$target', not at '$want' (build from a clone that has the GitHub repository as a remote)" }
                elseif (-not $RepositoryCommit -and $target -notlike "$rawBase/*") { Add-Failure "$Label source link points at '$target', not at $rawBase" }
                if (@($map.PSObject.Properties).Count -ne 1) { Add-Failure "$Label source link has more than one mapping" }
            }
            $unmapped = @($md.Documents | ForEach-Object { $md.GetString($md.GetDocument($_).Name) } | Where-Object { -not $_.StartsWith('/_/') })
            if ($unmapped.Count -gt 0) { Add-Failure "$Label has source documents outside /_/: $($unmapped[0]) (and $($unmapped.Count - 1) more)" }
        } finally { $provider.Dispose() }
    } catch {
        Add-Failure "$Label is not a readable portable PDB: $($_.Exception.Message)"
    } finally { $stream.Dispose() }
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ('licensekeylib-verify-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $listed = @(Get-ChildItem -Path $Artifacts -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.nupkg', '.snupkg' })
    $expectedNames = @($script:Packages | ForEach-Object { "$($_.Id).$Version.nupkg"; "$($_.Id).$Version.snupkg" })
    foreach ($name in $expectedNames) { if ($listed.Name -notcontains $name) { Add-Failure "$name not found in '$Artifacts'" } }
    foreach ($extra in @($listed | Where-Object { $expectedNames -notcontains $_.Name })) { Add-Failure "Unexpected package $($extra.Name) in '$Artifacts'; clean it first" }

    foreach ($pkg in $script:Packages) {
        $id = $pkg.Id
        $nupkg = Join-Path $Artifacts "$id.$Version.nupkg"
        $snupkg = Join-Path $Artifacts "$id.$Version.snupkg"
        if (-not (Test-Path $nupkg) -or -not (Test-Path $snupkg)) { continue }

        # Contents
        $expectedLib = @($script:FrameworksExpected | ForEach-Object { "lib/$_/$id.dll"; "lib/$_/$id.xml" })
        $expectedFiles = @("$id.nuspec", 'README.md', 'NOTICE') + $expectedLib
        $names = Get-ZipEntryNames $nupkg
        # .signature.p7s is the NuGet package signature, present once the package is signed.
        $isFixed = { param($n) $n -in @('_rels/.rels', '[Content_Types].xml', '.signature.p7s') -or $n -like 'package/services/metadata/core-properties/*.psmdcp' }
        foreach ($e in $expectedFiles) { if ($names -notcontains $e) { Add-Failure "$id.nupkg lacks $e" } }
        foreach ($n in $names) { if ($expectedFiles -notcontains $n -and -not (& $isFixed $n)) { Add-Failure "$id.nupkg contains an unexpected file: $n" } }
        $symbolNames = Get-ZipEntryNames $snupkg
        $expectedPdb = @($script:FrameworksExpected | ForEach-Object { "lib/$_/$id.pdb" })
        foreach ($e in $expectedPdb) { if ($symbolNames -notcontains $e) { Add-Failure "$id.snupkg lacks $e" } }
        foreach ($n in $symbolNames) { if ($expectedPdb -notcontains $n -and $n -ne "$id.nuspec" -and -not (& $isFixed $n)) { Add-Failure "$id.snupkg contains an unexpected file: $n" } }

        $dir = Join-Path $work $id
        [System.IO.Compression.ZipFile]::ExtractToDirectory($nupkg, (Join-Path $dir 'nupkg'))
        [System.IO.Compression.ZipFile]::ExtractToDirectory($snupkg, (Join-Path $dir 'snupkg'))
        $nu = Join-Path $dir 'nupkg'
        $sy = Join-Path $dir 'snupkg'

        # Metadata and dependencies
        [xml]$nuspec = Get-Content -Raw (Join-Path $nu "$id.nuspec")
        $m = $nuspec.package.metadata
        Get-NuspecProblems $m $id "$id.nupkg"
        if ($m.readme -ne 'README.md') { Add-Failure "$id.nupkg readme is not README.md" }
        if (-not $m.description) { Add-Failure "$id.nupkg has no description" }
        [xml]$symbolSpec = Get-Content -Raw (Join-Path $sy "$id.nuspec")
        Get-NuspecProblems $symbolSpec.package.metadata $id "$id.snupkg" -Symbols
        if ($symbolSpec.package.metadata.repository.commit -ne $m.repository.commit) { Add-Failure "$id.snupkg and $id.nupkg were built from different commits" }

        $groups = @{}
        foreach ($g in $m.dependencies.group) { $groups[$g.targetFramework] = @($g.dependency | Where-Object { $_ }) }
        if ((@($groups.Keys | Sort-Object) -join ',') -ne ($script:FrameworksExpected -join ',')) { Add-Failure "$id.nupkg dependency groups must be exactly $($script:FrameworksExpected -join ', '), found: $(@($groups.Keys | Sort-Object) -join ', ')" }
        foreach ($tfm in $script:FrameworksExpected) {
            if (-not $groups.ContainsKey($tfm)) { continue }
            $deps = @($groups[$tfm])
            if ($id -eq 'AlliedBits.LicenseKeyLib') {
                if ($deps.Count -ne 0) { Add-Failure "$id.nupkg $tfm must have no dependencies, found: $($deps.id -join ', ')" }
            } elseif ($deps.Count -ne 1 -or $deps[0].id -ne 'AlliedBits.LicenseKeyLib' -or $deps[0].version -ne $Version) {
                Add-Failure "$id.nupkg $tfm must depend on exactly AlliedBits.LicenseKeyLib $Version"
            }
        }

        # README
        $readmePath = Join-Path $nu 'README.md'
        if (Test-Path $readmePath) {
            $readme = Get-Content -Raw $readmePath
            if ([string]::IsNullOrWhiteSpace($readme)) { Add-Failure "$id.nupkg README.md is empty" }
            $relative = [System.Collections.Generic.List[string]]::new()
            foreach ($match in [regex]::Matches($readme, '\]\(\s*<?([^)\s>]+)')) {
                if ($match.Groups[1].Value -notmatch '^(https?://|#|mailto:)') { $relative.Add($match.Groups[1].Value) }
            }
            foreach ($match in [regex]::Matches($readme, '<img[^>]*\ssrc\s*=\s*["'']([^"'']+)')) {
                if ($match.Groups[1].Value -notmatch '^https?://') { $relative.Add($match.Groups[1].Value) }
            }
            if ($relative.Count -gt 0) {
                $text = "$id.nupkg README has $($relative.Count) relative link(s) or image(s), which are broken on nuget.org, such as: $($relative[0])"
                if ($RequireAbsoluteReadmeLinks) { Add-Failure $text } else { $warnings.Add($text) }
            }
        }
        $noticePath = Join-Path $nu 'NOTICE'
        if ((Test-Path $noticePath) -and [string]::IsNullOrWhiteSpace((Get-Content -Raw $noticePath))) { Add-Failure "$id.nupkg NOTICE is empty" }

        # Assemblies
        foreach ($tfm in $script:FrameworksExpected) {
            $dll = Join-Path $nu "lib/$tfm/$id.dll"
            if (-not (Test-Path $dll)) { continue }
            $label = "$id $tfm"
            $stream = [System.IO.File]::OpenRead($dll)
            $pe = New-Object System.Reflection.PortableExecutable.PEReader($stream)
            try {
                $md = [System.Reflection.Metadata.PEReaderExtensions]::GetMetadataReader($pe)
                $pkHandle = $md.GetAssemblyDefinition().PublicKey
                if ($pkHandle.IsNil) { Add-Failure "$label is not strong-named" }
                else {
                    $tok = Get-Token ($md.GetBlobBytes($pkHandle))
                    if ($tok -ne $ExpectedPublicKeyToken.ToLowerInvariant()) { Add-Failure "$label public key token $tok is not the expected $ExpectedPublicKeyToken" }
                }
                if ($FullStrongName) {
                    $dir = $pe.PEHeaders.CorHeader.StrongNameSignatureDirectory
                    $blob = if ($dir.Size -gt 0) { $pe.GetSectionData($dir.RelativeVirtualAddress).GetContent(0, $dir.Size) } else { @() }
                    if (@($blob | Where-Object { $_ -ne 0 }).Count -eq 0) { Add-Failure "$label is only public-signed: its strong-name signature is empty (build with -p:LicenseKeyLibKeyFile)" }
                }
            } finally { $pe.Dispose(); $stream.Dispose() }
            if ($FullStrongName) {
                $problem = Test-StrongNameSignature $sn $dll
                if ($problem) { Add-Failure "$label has $problem" }
            }
        }
        foreach ($tfm in $script:FrameworksExpected) {
            $pdb = Join-Path $sy "lib/$tfm/$id.pdb"
            if (Test-Path $pdb) { Test-Pdb $pdb "$id $tfm symbols" $m.repository.commit }
        }

        # Local paths in every file of both packages
        foreach ($root in $nu, $sy) {
            foreach ($file in Get-ChildItem -Path $root -Recurse -File | Where-Object { $_.Extension -in '.dll', '.pdb', '.xml' -or $_.Name -like '*.nuspec' }) {
                $hits = Find-LocalPath ([System.IO.File]::ReadAllBytes($file.FullName))
                if ($hits.Count -gt 0) {
                    Add-Failure "$id $($file.FullName.Substring($root.Length + 1).Replace('\', '/')) contains a local path: $($hits -join ', ')"
                }
            }
        }
        Write-Host "$id ${Version}: contents, metadata, dependencies, strong name$(if ($FullStrongName) { ' (signature)' }), source link and local paths checked."
    }
} finally { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }

foreach ($w in $warnings) { Write-Warning $w }
if ($failures.Count -gt 0) { $failures | ForEach-Object { Write-Error $_ -ErrorAction Continue }; exit 1 }
Write-Host "Package verification passed: $(($script:Packages | ForEach-Object { "$($_.Id) $Version" }) -join ' and ')."
