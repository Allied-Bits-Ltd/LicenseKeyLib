# AlliedBits.LicenseKeyLib

A .NET library for signed licence keys, in two packages:

- `AlliedBits.LicenseKeyLib` validates licence keys.
- `AlliedBits.LicenseKeyLib.Generation` generates them.

This repository is under construction; there is no released version yet.

## Building

```
dotnet build AlliedBits.LicenseKeyLib.slnx
dotnet test --solution AlliedBits.LicenseKeyLib.slnx
```

Ordinary builds public-sign with the committed public strong-name key. Release builds pass the private key pair with
`-p:LicenseKeyLibKeyFile=<path>`; the key is created once by `build/new-key.ps1` (default location
`~/.lockfob/LicenseKeyLib.release.snk`, kept outside the repository) and the release builds are expected to read its path from the
`LICENSEKEYLIB_RELEASE_KEY` environment variable by the release tooling.

## Licence

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
