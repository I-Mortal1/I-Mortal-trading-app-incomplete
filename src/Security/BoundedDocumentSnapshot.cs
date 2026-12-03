using System;
using System.Collections.Generic;
using System.IO;

namespace IMortal.TrustBroker.Security;

internal static class BoundedDocumentSnapshot
{
    internal static byte[] Read(string path, int limit)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var length = stream.Length;
        if (length < 1 || length > limit)
            throw new InvalidDataException();

        var bytes = new byte[(int)length];
        stream.ReadExactly(bytes);
        if (stream.ReadByte() != -1)
            throw new InvalidDataException();
        return bytes;
    }

    internal static string[] Lines(byte[] document)
    {
        using var reader = new StreamReader(new MemoryStream(document));
        var lines = new List<string>();
        while (reader.ReadLine() is { } line)
            lines.Add(line);
        return lines.ToArray();
    }
}
