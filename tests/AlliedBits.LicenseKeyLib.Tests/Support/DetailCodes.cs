// Copyright (c) Allied Bits Ltd.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root.

namespace AlliedBits.LicenseKeyLib.Tests.Support;

/// <summary>Reads the detail code from a library exception, independently of the runtime's culture.</summary>
internal static class DetailCodes
{
    /// <summary>Returns the message without the parameter suffix that <see cref="ArgumentException"/> appends.</summary>
    /// <param name="exception">The exception.</param>
    /// <returns>The detail code.</returns>
    public static string Of(Exception exception)
    {
        var message = exception.Message;
        if (exception is ArgumentException { ParamName: { } paramName })
        {
            var suffix = new ArgumentException(string.Empty, paramName).Message;
            if (suffix.Length > 0 && message.EndsWith(suffix, StringComparison.Ordinal))
            {
                return message[..^suffix.Length].TrimEnd();
            }
        }

        return message;
    }
}
