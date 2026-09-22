// The host's reference for rdex's .NET metadata reader (wave 6 task 12):
// System.Reflection.Metadata — the runtime's own metadata reader, shipped
// in the .NET shared framework — asked for every table's row count, row
// size and offset, every heap's size, and every row of the tables rdex
// reads, and written one line per fact to a file.
//
// Compiled at test time by the host's .NET Framework `csc.exe` against the
// shared framework's own assemblies (`-nostdlib`), run by `dotnet` through a
// generated runtimeconfig.json: the host has the .NET runtime and no SDK.
// C# 5, so no `$""`, no `?.`, no `out var`.
//
// Usage: srm_dump <output file> <assembly or @list file>...
// A `@list` argument names a file of paths, one per line: the host's
// shipped assemblies are more than one command line holds.
// Each assembly's section starts `file\t<path>` and ends `end`; an assembly
// SRM refuses is `refused\t<exception type>\t<message>` instead of its rows.
// A method body SRM refuses (`GetMethodBody` throws) refuses that body only:
// `body\t<token>\trefused`, and the rest of the assembly is written.
//
// Two facts SRM keeps but does not expose publicly are read from its own
// private fields by reflection, named here so that nobody mistakes them for
// public API: `_sortedTables` (the table stream's `Sorted` mask as SRM read
// it) and `_metadataStreamKind` (`Compressed` for `#~`, `Uncompressed` for
// `#-`). The `Valid` mask SRM does not keep at all (a present table with no
// rows reads as absent), so `ValidMask` below reads it from the metadata
// block SRM located, with a root parser of its own: the one fact here that
// is not SRM's reading.
//
// The line format is `tests/clr_metadata_host_oracle.rs`'s to parse, and
// the oracle writes rdex's answer in the same format: every name escaped by
// `Esc` (backslash, tab, CR, LF and the other C0 controls), every blob as
// lower-case hex, every token as eight upper-case hex digits.

using System;
using System.IO;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text;

static class SrmDump
{
    static string Esc(string s)
    {
        var b = new StringBuilder(s.Length);
        foreach (char c in s)
        {
            if (c == '\\') b.Append("\\\\");
            else if (c == '\t') b.Append("\\t");
            else if (c == '\n') b.Append("\\n");
            else if (c == '\r') b.Append("\\r");
            else if (c < ' ') b.Append("\\x").Append(((int)c).ToString("x2"));
            else b.Append(c);
        }
        return b.ToString();
    }

    static string Hex(byte[] bytes)
    {
        var b = new StringBuilder(bytes.Length * 2);
        foreach (byte x in bytes) b.Append(x.ToString("x2"));
        return b.ToString();
    }

    static string Tok(Handle h)
    {
        return h.IsNil ? "00000000" : MetadataTokens.GetToken(h).ToString("X8");
    }

    static object Private(MetadataReader md, string field)
    {
        var f = typeof(MetadataReader).GetField(field, BindingFlags.NonPublic | BindingFlags.Instance);
        if (f == null) throw new MissingFieldException("MetadataReader." + field + " is not in this SRM");
        return f.GetValue(md);
    }

    static ulong ValidMask(byte[] m)
    {
        int versionLength = BitConverter.ToInt32(m, 12);
        int at = 16 + versionLength;
        int count = BitConverter.ToUInt16(m, at + 2);
        at += 4;
        for (int i = 0; i < count; i++)
        {
            int offset = BitConverter.ToInt32(m, at);
            int end = Array.IndexOf(m, (byte)0, at + 8);
            string name = Encoding.ASCII.GetString(m, at + 8, end - at - 8);
            if (name == "#~" || name == "#-") return BitConverter.ToUInt64(m, offset + 8);
            at += 8 + (end - at - 8 + 1 + 3) / 4 * 4;
        }
        throw new BadImageFormatException("no table stream");
    }

    static string HeapOffset(MetadataReader md, HeapIndex h)
    {
        return md.GetHeapSize(h) == 0 ? "-" : md.GetHeapMetadataOffset(h).ToString();
    }

    static string Ver(Version v)
    {
        return v.Major + "." + v.Minor + "." + v.Build + "." + v.Revision;
    }

    static void Dump(TextWriter w, string path)
    {
        using (var stream = File.OpenRead(path))
        using (var pe = new PEReader(stream))
        {
            if (!pe.HasMetadata)
            {
                w.WriteLine("native");
                return;
            }
            var md = pe.GetMetadataReader();
            var cor = pe.PEHeaders.CorHeader;
            w.WriteLine("version\t" + Esc(md.MetadataVersion));
            w.WriteLine("entry\t" + cor.EntryPointTokenOrRelativeVirtualAddress.ToString("X8") + "\t" + (((int)cor.Flags & 0x10) != 0 ? "native" : "token"));
            for (int t = 0; t <= 0x2C; t++)
            {
                var ti = (TableIndex)t;
                w.WriteLine("table\t" + t.ToString("X2") + "\t" + md.GetTableRowCount(ti) + "\t" + md.GetTableRowSize(ti) + "\t" + md.GetTableMetadataOffset(ti));
            }
            w.WriteLine("heap\tstrings\t" + md.GetHeapSize(HeapIndex.String));
            w.WriteLine("heap\tus\t" + md.GetHeapSize(HeapIndex.UserString));
            w.WriteLine("heap\tguid\t" + md.GetHeapSize(HeapIndex.Guid));
            w.WriteLine("heap\tblob\t" + md.GetHeapSize(HeapIndex.Blob));
            w.WriteLine("heapoffset\tstrings\t" + HeapOffset(md, HeapIndex.String));
            w.WriteLine("heapoffset\tus\t" + HeapOffset(md, HeapIndex.UserString));
            w.WriteLine("heapoffset\tguid\t" + HeapOffset(md, HeapIndex.Guid));
            w.WriteLine("heapoffset\tblob\t" + HeapOffset(md, HeapIndex.Blob));
            var metadata = pe.GetMetadata().GetContent();
            var metadataBytes = new byte[metadata.Length];
            metadata.CopyTo(metadataBytes);
            w.WriteLine("tables\t" + ValidMask(metadataBytes).ToString("X16") + "\t" + ((ulong)Private(md, "_sortedTables")).ToString("X16") + "\t" + Private(md, "_metadataStreamKind"));

            var module = md.GetModuleDefinition();
            w.WriteLine("module\t" + module.Generation + "\t" + Esc(md.GetString(module.Name)) + "\t" + (module.Mvid.IsNil ? "-" : Hex(md.GetGuid(module.Mvid).ToByteArray())));

            foreach (var h in md.TypeReferences)
            {
                var r = md.GetTypeReference(h);
                w.WriteLine("typeref\t" + Tok(h) + "\t" + Tok(r.ResolutionScope) + "\t" + Esc(md.GetString(r.Namespace)) + "\t" + Esc(md.GetString(r.Name)));
            }

            foreach (var h in md.TypeDefinitions)
            {
                var t = md.GetTypeDefinition(h);
                w.WriteLine("typedef\t" + Tok(h) + "\t" + ((int)t.Attributes).ToString("X8") + "\t" + Esc(md.GetString(t.Namespace)) + "\t" + Esc(md.GetString(t.Name)) + "\t" + Tok(t.BaseType) + "\t" + Tok(t.GetDeclaringType()));
                foreach (var g in t.GetGenericParameters())
                {
                    var p = md.GetGenericParameter(g);
                    w.WriteLine("gparam\t" + Tok(g) + "\t" + Tok(h) + "\t" + p.Index + "\t" + ((int)p.Attributes).ToString("X4") + "\t" + Esc(md.GetString(p.Name)));
                }
                foreach (var fh in t.GetFields())
                {
                    var f = md.GetFieldDefinition(fh);
                    w.WriteLine("field\t" + Tok(fh) + "\t" + Tok(h) + "\t" + ((int)f.Attributes).ToString("X4") + "\t" + Esc(md.GetString(f.Name)) + "\t" + Hex(md.GetBlobBytes(f.Signature)));
                }
                foreach (var mh in t.GetMethods())
                {
                    var m = md.GetMethodDefinition(mh);
                    int impl = (int)m.ImplAttributes;
                    w.WriteLine("method\t" + Tok(mh) + "\t" + Tok(h) + "\t" + m.RelativeVirtualAddress.ToString("X8") + "\t" + impl.ToString("X4") + "\t" + ((int)m.Attributes).ToString("X4") + "\t" + Esc(md.GetString(m.Name)) + "\t" + Hex(md.GetBlobBytes(m.Signature)));
                    if (m.RelativeVirtualAddress != 0 && (impl & 3) == 0)
                    {
                        // Code size, max stack, local signature, init-locals,
                        // exception sections, and (where there are none) the
                        // body's size, header and code: `Size` counts the
                        // sections too, so it measures the header only there.
                        string body;
                        try
                        {
                            var b = pe.GetMethodBody(m.RelativeVirtualAddress);
                            bool sections = b.ExceptionRegions.Length > 0;
                            body = b.GetILBytes().Length + "," + b.MaxStack + "," + Tok(b.LocalSignature) + "," + (b.LocalVariablesInitialized ? 1 : 0) + "," + (sections ? 1 : 0) + "," + (sections ? "-" : b.Size.ToString());
                        }
                        catch (BadImageFormatException)
                        {
                            body = "refused";
                        }
                        w.WriteLine("body\t" + Tok(mh) + "\t" + body);
                    }
                    foreach (var g in m.GetGenericParameters())
                    {
                        var p = md.GetGenericParameter(g);
                        w.WriteLine("gparam\t" + Tok(g) + "\t" + Tok(mh) + "\t" + p.Index + "\t" + ((int)p.Attributes).ToString("X4") + "\t" + Esc(md.GetString(p.Name)));
                    }
                    foreach (var ph in m.GetParameters())
                    {
                        var p = md.GetParameter(ph);
                        w.WriteLine("param\t" + Tok(ph) + "\t" + Tok(mh) + "\t" + ((int)p.Attributes).ToString("X4") + "\t" + p.SequenceNumber + "\t" + Esc(md.GetString(p.Name)));
                    }
                }
            }

            foreach (var h in md.MemberReferences)
            {
                var r = md.GetMemberReference(h);
                w.WriteLine("memberref\t" + Tok(h) + "\t" + Tok(r.Parent) + "\t" + Esc(md.GetString(r.Name)) + "\t" + Hex(md.GetBlobBytes(r.Signature)));
            }

            foreach (var h in md.CustomAttributes)
            {
                var a = md.GetCustomAttribute(h);
                w.WriteLine("attribute\t" + Tok(h) + "\t" + Tok(a.Parent) + "\t" + Tok(a.Constructor) + "\t" + Hex(md.GetBlobBytes(a.Value)));
            }

            if (md.IsAssembly)
            {
                var a = md.GetAssemblyDefinition();
                w.WriteLine("assembly\t" + Esc(md.GetString(a.Name)) + "\t" + Ver(a.Version) + "\t" + ((int)a.Flags).ToString("X8") + "\t" + Esc(md.GetString(a.Culture)) + "\t" + ((int)a.HashAlgorithm).ToString("X8") + "\t" + Hex(md.GetBlobBytes(a.PublicKey)));
            }

            foreach (var h in md.AssemblyReferences)
            {
                var r = md.GetAssemblyReference(h);
                w.WriteLine("assemblyref\t" + Tok(h) + "\t" + Esc(md.GetString(r.Name)) + "\t" + Ver(r.Version) + "\t" + ((int)r.Flags).ToString("X8") + "\t" + Esc(md.GetString(r.Culture)) + "\t" + Hex(md.GetBlobBytes(r.PublicKeyOrToken)) + "\t" + Hex(md.GetBlobBytes(r.HashValue)));
            }
        }
    }

    static int Main(string[] args)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: srm_dump <output file> <assembly>...");
            return 2;
        }
        using (var w = new StreamWriter(args[0], false, new UTF8Encoding(false)))
        {
            w.NewLine = "\n";
            w.WriteLine("srm\t" + typeof(MetadataReader).Assembly.GetName().Version);
            var paths = new System.Collections.Generic.List<string>();
            for (int i = 1; i < args.Length; i++)
            {
                if (args[i].StartsWith("@"))
                {
                    foreach (var line in File.ReadAllLines(args[i].Substring(1)))
                    {
                        if (line.Length > 0) paths.Add(line);
                    }
                }
                else
                {
                    paths.Add(args[i]);
                }
            }
            foreach (var path in paths)
            {
                w.WriteLine("file\t" + path);
                try
                {
                    Dump(w, path);
                }
                catch (Exception e)
                {
                    w.WriteLine("refused\t" + e.GetType().Name + "\t" + Esc(e.Message));
                }
                w.WriteLine("end");
            }
        }
        return 0;
    }
}
