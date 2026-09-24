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
//
// Two more modes (task R9 slice T1, the signature decoder):
//
// srm_dump --signatures <output file> <assembly or @list file>...
//   Per assembly, every `Field`, `MethodDef`, `MemberRef` and `TypeSpec`
//   signature decoded by SRM's own `SignatureDecoder` (`DecodeFieldSignature`,
//   `DecodeMethodSignature`, `DecodeType`; a `MemberRef` by
//   `MemberReference.GetKind()`), one line each:
//   `<kind>\t<token>\t<text>\trest=<bytes after it>`, or
//   `<kind>\t<token>\trefused` where SRM throws `BadImageFormatException`
//   (any other exception is `error\t<type>`, which rdex never writes).
//   `<text>` is `SigText`'s rendering below; the oracle renders rdex's tree
//   the same way.
//
// srm_dump --blobs <output file> <input file>
//   Each input line `<kind>\t<lower-case hex>` (kind `method`, `field`,
//   `memberref` or `typespec`) decoded from the bytes alone, with no
//   metadata reader: `blob\t<line number>\t<kind>\t<text or refused>`. A
//   `memberref` blob is dispatched on its header exactly as
//   `MemberReference.GetKind()` does it (a method kind to the method
//   decoder, `FIELD` to the field decoder, anything else refused).
//   Compiled with `-unsafe`: `BlobReader` over a byte array takes a pointer.

using System;
using System.Collections.Immutable;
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

    // --- The signature modes (R9 slice T1) ---------------------------------

    static string FieldText(SignatureDecoder<string, object> decoder, BlobReader reader)
    {
        try
        {
            var peek = reader;
            string type = decoder.DecodeFieldSignature(ref reader);
            return "field(" + peek.ReadSignatureHeader().RawValue.ToString("X2") + ";" + type + ")\trest=" + reader.RemainingBytes;
        }
        catch (BadImageFormatException)
        {
            return "refused";
        }
        catch (Exception e)
        {
            return "error\t" + e.GetType().Name;
        }
    }

    static string MethodText(SignatureDecoder<string, object> decoder, BlobReader reader)
    {
        try
        {
            var signature = decoder.DecodeMethodSignature(ref reader);
            return SigText.Method(signature) + "\trest=" + reader.RemainingBytes;
        }
        catch (BadImageFormatException)
        {
            return "refused";
        }
        catch (Exception e)
        {
            return "error\t" + e.GetType().Name;
        }
    }

    static string TypeText(SignatureDecoder<string, object> decoder, BlobReader reader)
    {
        try
        {
            string type = decoder.DecodeType(ref reader);
            return type + "\trest=" + reader.RemainingBytes;
        }
        catch (BadImageFormatException)
        {
            return "refused";
        }
        catch (Exception e)
        {
            return "error\t" + e.GetType().Name;
        }
    }

    // `MemberReference.GetKind()`'s rule on a blob with no metadata reader
    // behind it: the header's kind, `Method` or `Field`, and anything else
    // refused (it throws `BadImageFormatException`).
    static string MemberRefBlobText(SignatureDecoder<string, object> decoder, BlobReader reader)
    {
        SignatureKind kind;
        try
        {
            var peek = reader;
            kind = peek.ReadSignatureHeader().Kind;
        }
        catch (BadImageFormatException)
        {
            return "refused";
        }
        if (kind == SignatureKind.Method) return MethodText(decoder, reader);
        if (kind == SignatureKind.Field) return FieldText(decoder, reader);
        return "refused";
    }

    static void DumpSignatures(TextWriter w, string path)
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
            var decoder = new SignatureDecoder<string, object>(SigText.Instance, md, null);
            foreach (var th in md.TypeDefinitions)
            {
                var t = md.GetTypeDefinition(th);
                foreach (var fh in t.GetFields())
                {
                    w.WriteLine("field\t" + Tok(fh) + "\t" + FieldText(decoder, md.GetBlobReader(md.GetFieldDefinition(fh).Signature)));
                }
                foreach (var mh in t.GetMethods())
                {
                    w.WriteLine("method\t" + Tok(mh) + "\t" + MethodText(decoder, md.GetBlobReader(md.GetMethodDefinition(mh).Signature)));
                }
            }
            foreach (var h in md.MemberReferences)
            {
                var r = md.GetMemberReference(h);
                string text;
                MemberReferenceKind kind;
                try
                {
                    kind = r.GetKind();
                    text = kind == MemberReferenceKind.Method
                        ? MethodText(decoder, md.GetBlobReader(r.Signature))
                        : FieldText(decoder, md.GetBlobReader(r.Signature));
                }
                catch (BadImageFormatException)
                {
                    text = "refused";
                }
                w.WriteLine("memberref\t" + Tok(h) + "\t" + text);
            }
            int specs = md.GetTableRowCount(TableIndex.TypeSpec);
            for (int i = 1; i <= specs; i++)
            {
                var h = MetadataTokens.TypeSpecificationHandle(i);
                w.WriteLine("typespec\t" + Tok(h) + "\t" + TypeText(decoder, md.GetBlobReader(md.GetTypeSpecification(h).Signature)));
            }
        }
    }

    static byte[] FromHex(string hex)
    {
        var bytes = new byte[hex.Length / 2];
        for (int i = 0; i < bytes.Length; i++)
        {
            bytes[i] = Convert.ToByte(hex.Substring(2 * i, 2), 16);
        }
        return bytes;
    }

    static unsafe int DumpBlobs(string output, string input)
    {
        var decoder = new SignatureDecoder<string, object>(SigText.Instance, null, null);
        using (var w = new StreamWriter(output, false, new UTF8Encoding(false)))
        {
            w.NewLine = "\n";
            w.WriteLine("srm\t" + typeof(MetadataReader).Assembly.GetName().Version);
            int number = 0;
            foreach (var line in File.ReadAllLines(input))
            {
                number++;
                if (line.Length == 0) continue;
                var parts = line.Split('\t');
                var bytes = FromHex(parts.Length > 1 ? parts[1] : "");
                // One byte more than the blob, so the pointer is never null;
                // the reader is told the blob's own length.
                var buffer = new byte[bytes.Length + 1];
                Array.Copy(bytes, buffer, bytes.Length);
                string text;
                fixed (byte* p = buffer)
                {
                    var reader = new BlobReader(p, bytes.Length);
                    switch (parts[0])
                    {
                        case "method": text = MethodText(decoder, reader); break;
                        case "field": text = FieldText(decoder, reader); break;
                        case "memberref": text = MemberRefBlobText(decoder, reader); break;
                        case "typespec": text = TypeText(decoder, reader); break;
                        default: text = "error\tunknown kind " + parts[0]; break;
                    }
                }
                w.WriteLine("blob\t" + number + "\t" + parts[0] + "\t" + text);
            }
        }
        return 0;
    }

    static int Main(string[] args)
    {
        if (args.Length >= 3 && args[0] == "--blobs")
        {
            return DumpBlobs(args[1], args[2]);
        }
        bool signatures = args.Length >= 1 && args[0] == "--signatures";
        int first = signatures ? 1 : 0;
        if (args.Length < first + 2)
        {
            Console.Error.WriteLine("usage: srm_dump [--signatures] <output file> <assembly>... | srm_dump --blobs <output file> <input file>");
            return 2;
        }
        using (var w = new StreamWriter(args[first], false, new UTF8Encoding(false)))
        {
            w.NewLine = "\n";
            w.WriteLine("srm\t" + typeof(MetadataReader).Assembly.GetName().Version);
            var paths = new System.Collections.Generic.List<string>();
            for (int i = first + 1; i < args.Length; i++)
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
                    if (signatures) DumpSignatures(w, path);
                    else Dump(w, path);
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

// The one text form of a decoded signature, SRM's side (R9 slice T1). Each
// provider callback returns the text of what SRM decoded: a primitive by
// SRM's own `PrimitiveTypeCode` name, a type token as eight upper-case hex
// digits (`class(…)`/`valuetype(…)` by the raw type kind SRM hands over,
// bare for a modifier's token, whose kind SRM gives as 0), and every
// constructor as `name(parts)`. The oracle's `render` in
// `tests/clr_metadata_host_oracle.rs` writes rdex's tree in the same form.
sealed class SigText : ISignatureTypeProvider<string, object>
{
    public static readonly SigText Instance = new SigText();

    static string Kinded(EntityHandle handle, byte rawTypeKind)
    {
        string token = MetadataTokens.GetToken(handle).ToString("X8");
        if (rawTypeKind == 0x12) return "class(" + token + ")";
        if (rawTypeKind == 0x11) return "valuetype(" + token + ")";
        if (rawTypeKind == 0) return token;
        return "kind" + rawTypeKind.ToString("X2") + "(" + token + ")";
    }

    public static string Method(MethodSignature<string> m)
    {
        return "method(" + m.Header.RawValue.ToString("X2") + ";" + m.GenericParameterCount + ";" + m.RequiredParameterCount + ";" + m.ReturnType + ";" + string.Join(",", m.ParameterTypes) + ")";
    }

    public string GetPrimitiveType(PrimitiveTypeCode typeCode) { return typeCode.ToString(); }
    public string GetTypeFromDefinition(MetadataReader reader, TypeDefinitionHandle handle, byte rawTypeKind) { return Kinded(handle, rawTypeKind); }
    public string GetTypeFromReference(MetadataReader reader, TypeReferenceHandle handle, byte rawTypeKind) { return Kinded(handle, rawTypeKind); }
    public string GetTypeFromSpecification(MetadataReader reader, object genericContext, TypeSpecificationHandle handle, byte rawTypeKind) { return Kinded(handle, rawTypeKind); }
    public string GetSZArrayType(string elementType) { return "szarray(" + elementType + ")"; }
    public string GetPointerType(string elementType) { return "ptr(" + elementType + ")"; }
    public string GetByReferenceType(string elementType) { return "byref(" + elementType + ")"; }
    public string GetPinnedType(string elementType) { return "pinned(" + elementType + ")"; }
    public string GetGenericInstantiation(string genericType, ImmutableArray<string> typeArguments) { return "inst(" + genericType + ";" + string.Join(",", typeArguments) + ")"; }
    public string GetArrayType(string elementType, ArrayShape shape) { return "array(" + elementType + ";" + shape.Rank + ";" + string.Join(",", shape.Sizes) + ";" + string.Join(",", shape.LowerBounds) + ")"; }
    public string GetFunctionPointerType(MethodSignature<string> signature) { return "fnptr(" + Method(signature) + ")"; }
    public string GetGenericMethodParameter(object genericContext, int index) { return "!!" + index; }
    public string GetGenericTypeParameter(object genericContext, int index) { return "!" + index; }
    public string GetModifiedType(string modifier, string unmodifiedType, bool isRequired) { return (isRequired ? "modreq(" : "modopt(") + modifier + ";" + unmodifiedType + ")"; }
}
