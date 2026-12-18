// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib.Tests;

public class ScaffoldingTests
{
    [Fact]
    public void Core_assembly_is_strong_named()
    {
        Assert.NotEmpty(typeof(FormatConstants).Assembly.GetName().GetPublicKeyToken()!);
    }
}
