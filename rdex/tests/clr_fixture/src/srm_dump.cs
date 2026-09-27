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
//
// Three more (task R9 slice T2, the interop tables and the values):
// `--interop`, `--attrblobs` and `--interophostile`, described above `Main`.
//
// And one for the fuzz seeds (task FUZZ): `--slice`, described above `Slice`.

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
                    // An RVA past int.MaxValue: SRM's `GetRva` throws for that
                    // method (task FUZZ), so its RVA is `refused` and it has no
                    // body to ask for; the rest of the file is written.
                    int rva = 0;
                    string rvaText;
                    try
                    {
                        rva = m.RelativeVirtualAddress;
                        rvaText = rva.ToString("X8");
                    }
                    catch (BadImageFormatException)
                    {
                        rvaText = "refused";
                    }
                    w.WriteLine("method\t" + Tok(mh) + "\t" + Tok(h) + "\t" + rvaText + "\t" + impl.ToString("X4") + "\t" + ((int)m.Attributes).ToString("X4") + "\t" + Esc(md.GetString(m.Name)) + "\t" + Hex(md.GetBlobBytes(m.Signature)));
                    if (rva != 0 && (impl & 3) == 0)
                    {
                        // Code size, max stack, local signature, init-locals,
                        // exception sections, and (where there are none) the
                        // body's size, header and code: `Size` counts the
                        // sections too, so it measures the header only there.
                        string body;
                        try
                        {
                            var b = pe.GetMethodBody(rva);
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

    // --- The interop modes (R9 slice T2) ------------------------------------
    //
    // srm_dump --interop <output file> <@resolution list> <assembly or @list>...
    //   Per assembly, what SRM answers for the interop tables and the values:
    //   every `ModuleRef`; `GetImport` of every method whose import is not the
    //   default, with its `MethodImportAttributes` taken apart by SRM's own
    //   masks; `GetLayout` of every type and its layout kind; `GetOffset` and
    //   `GetDefaultValue` of every field; `Attributes` (taken apart) and
    //   `GetDefaultValue` of every parameter; every `Constant` row and its
    //   `ReadConstant` value; every `CustomAttribute` row's `DecodeValue`.
    //   Enum arguments need their underlying types: a `TypeDef` of the module
    //   answers from its own first instance field; a `TypeRef` or a serialized
    //   name answers from a map of every enum `TypeDef` in the resolution list's
    //   files, by full name (`Ns.Outer+Inner`), a name two files disagree on
    //   answering nothing. rdex's oracle builds the same map from its own
    //   reading of the same files. A type neither `System.Type` nor an enum in
    //   the map is `unresolved` (rdex's `AttrError::Unresolved`); a value SRM
    //   refuses with `BadImageFormatException` is `refused`.
    //
    // srm_dump --attrblobs <output file> <input file>
    //   Each input line `<ctor signature hex>\t<value hex>\t<TypeSpec hex or ->`
    //   becomes one `MemberRef` `.ctor` (its parent the `TypeSpec`, or the
    //   `TypeRef` `Rdex.Attr`) and one `CustomAttribute` row whose parent is
    //   that `MemberRef`, in a metadata image built with SRM's own
    //   `MetadataBuilder`; the image is written to `<output file>.md` for rdex
    //   to read, and each row's `DecodeValue` is written as `cattr` lines. The
    //   image's `TypeRef`s are fixed (see `AttrBlobsImage`), and so are its enum
    //   `TypeDef`s; the enum map is the image's own.

    sealed class UnresolvedException : Exception
    {
        public UnresolvedException(string what) : base(what) { }
    }

    sealed class AttrType
    {
        public readonly string Text;
        public readonly EntityHandle Handle;
        public readonly string Name;
        public AttrType(string text) { Text = text; }
        public AttrType(string text, EntityHandle handle) { Text = text; Handle = handle; }
        public AttrType(string text, string name) { Text = text; Name = name; }
    }

    static bool IsTopLevelNamed(MetadataReader md, EntityHandle h, string ns, string name)
    {
        if (h.IsNil) throw new BadImageFormatException("a nil type handle");
        if (h.Kind == HandleKind.TypeReference)
        {
            var r = md.GetTypeReference((TypeReferenceHandle)h);
            return r.ResolutionScope.Kind != HandleKind.TypeReference && md.GetString(r.Namespace) == ns && md.GetString(r.Name) == name;
        }
        if (h.Kind == HandleKind.TypeDefinition)
        {
            var d = md.GetTypeDefinition((TypeDefinitionHandle)h);
            return d.GetDeclaringType().IsNil && md.GetString(d.Namespace) == ns && md.GetString(d.Name) == name;
        }
        return false;
    }

    // rdex's `names_a_row`: a `TypeDef` or `TypeRef` handle whose row is in
    // its table.
    static bool NamesARow(MetadataReader md, EntityHandle h)
    {
        int row = MetadataTokens.GetRowNumber(h);
        if (h.Kind == HandleKind.TypeDefinition) return row >= 1 && row <= md.GetTableRowCount(TableIndex.TypeDef);
        if (h.Kind == HandleKind.TypeReference) return row >= 1 && row <= md.GetTableRowCount(TableIndex.TypeRef);
        return false;
    }

    // The underlying type of an enum `TypeDef`: its base is `System.Enum`,
    // and its first instance field's signature is a primitive. A base that
    // names no row is no `System.Enum` (the oracle's rule, which rdex's
    // `enum_underlying_of` follows; task FUZZ: this helper threw reading the
    // row and printed a value `refused` where the rule says `unresolved`).
    static PrimitiveTypeCode? LocalEnum(MetadataReader md, TypeDefinitionHandle h)
    {
        var d = md.GetTypeDefinition(h);
        if (d.BaseType.IsNil || !NamesARow(md, d.BaseType) || !IsTopLevelNamed(md, d.BaseType, "System", "Enum")) return null;
        var decoder = new SignatureDecoder<string, object>(SigText.Instance, md, null);
        foreach (var fh in d.GetFields())
        {
            var f = md.GetFieldDefinition(fh);
            if ((f.Attributes & FieldAttributes.Static) != 0) continue;
            string text;
            try
            {
                var reader = md.GetBlobReader(f.Signature);
                text = decoder.DecodeFieldSignature(ref reader);
            }
            catch (BadImageFormatException)
            {
                return null;
            }
            if (!Enum.IsDefined(typeof(PrimitiveTypeCode), text)) return null;
            return (PrimitiveTypeCode)Enum.Parse(typeof(PrimitiveTypeCode), text);
        }
        return null;
    }

    static string FullName(MetadataReader md, TypeDefinitionHandle h)
    {
        var parts = new System.Collections.Generic.List<string>();
        var at = h;
        string ns = "";
        for (int depth = 0; depth <= 64 && !at.IsNil; depth++)
        {
            var d = md.GetTypeDefinition(at);
            parts.Add(md.GetString(d.Name));
            ns = md.GetString(d.Namespace);
            at = d.GetDeclaringType();
        }
        parts.Reverse();
        return (ns.Length > 0 ? ns + "." : "") + string.Join("+", parts);
    }

    // A `TypeRef`'s full name by the oracle's rule, which rdex's
    // `type_ref_full_name` follows: a resolution scope that is a nil `TypeRef`
    // or one past the table names no type, so the name is not known (task
    // FUZZ: this helper threw reading the row that is not there, and printed
    // `refused` where the rule says `unresolved`).
    static string RefFullName(MetadataReader md, TypeReferenceHandle h)
    {
        var parts = new System.Collections.Generic.List<string>();
        var at = h;
        int rows = md.GetTableRowCount(TableIndex.TypeRef);
        for (int depth = 0; depth <= 64; depth++)
        {
            var r = md.GetTypeReference(at);
            parts.Add(md.GetString(r.Name));
            if (r.ResolutionScope.Kind == HandleKind.TypeReference)
            {
                var scope = (TypeReferenceHandle)r.ResolutionScope;
                if (scope.IsNil || MetadataTokens.GetRowNumber(scope) > rows) return null;
                at = scope;
                continue;
            }
            parts.Reverse();
            string ns = md.GetString(r.Namespace);
            return (ns.Length > 0 ? ns + "." : "") + string.Join("+", parts);
        }
        return null;
    }

    // Every enum `TypeDef` of `md` into `map` by full name; a name two
    // readings disagree on maps to null.
    static void AddEnums(MetadataReader md, System.Collections.Generic.Dictionary<string, PrimitiveTypeCode?> map)
    {
        foreach (var h in md.TypeDefinitions)
        {
            PrimitiveTypeCode? code;
            try { code = LocalEnum(md, h); }
            catch (BadImageFormatException) { code = null; }
            if (code == null) continue;
            string name = FullName(md, h);
            PrimitiveTypeCode? seen;
            if (map.TryGetValue(name, out seen))
            {
                if (seen != code) map[name] = null;
            }
            else
            {
                map[name] = code;
            }
        }
    }

    // A serialized type name's type part: the text before the first comma
    // outside `[...]` (a generic's type arguments carry their own assembly
    // names). rdex's `serialized_type_name` is the same rule.
    static string TypePart(string name)
    {
        int depth = 0;
        for (int i = 0; i < name.Length; i++)
        {
            char c = name[i];
            if (c == '[') depth++;
            else if (c == ']') depth--;
            else if (c == ',' && depth == 0) return name.Substring(0, i);
        }
        return name;
    }

    sealed class AttrTypes : ICustomAttributeTypeProvider<AttrType>
    {
        readonly MetadataReader md;
        readonly System.Collections.Generic.Dictionary<string, PrimitiveTypeCode?> enums;
        public AttrTypes(MetadataReader md, System.Collections.Generic.Dictionary<string, PrimitiveTypeCode?> enums) { this.md = md; this.enums = enums; }

        public AttrType GetPrimitiveType(PrimitiveTypeCode typeCode) { return new AttrType(typeCode.ToString()); }
        public AttrType GetSystemType() { return new AttrType("type"); }
        public AttrType GetSZArrayType(AttrType elementType) { return new AttrType("szarray(" + elementType.Text + ")"); }
        public AttrType GetTypeFromDefinition(MetadataReader reader, TypeDefinitionHandle handle, byte rawTypeKind) { return new AttrType("def(" + Tok(handle) + ")", handle); }
        public AttrType GetTypeFromReference(MetadataReader reader, TypeReferenceHandle handle, byte rawTypeKind) { return new AttrType("ref(" + Tok(handle) + ")", handle); }
        public AttrType GetTypeFromSerializedName(string name) { return name == null ? null : new AttrType("name(" + Esc(name) + ")", name); }

        public bool IsSystemType(AttrType type)
        {
            return type.Name == null && IsTopLevelNamed(md, type.Handle, "System", "Type");
        }

        public PrimitiveTypeCode GetUnderlyingEnumType(AttrType type)
        {
            if (type == null) throw new UnresolvedException("a null enum type name");
            PrimitiveTypeCode? code = null;
            string name = null;
            if (type.Name != null)
            {
                name = TypePart(type.Name);
            }
            else if (type.Handle.Kind == HandleKind.TypeDefinition)
            {
                code = LocalEnum(md, (TypeDefinitionHandle)type.Handle);
            }
            else if (type.Handle.Kind == HandleKind.TypeReference)
            {
                name = RefFullName(md, (TypeReferenceHandle)type.Handle);
            }
            if (name != null) enums.TryGetValue(name, out code);
            if (code == null) throw new UnresolvedException(type.Text);
            return code.Value;
        }
    }

    static string Inv(object v)
    {
        return Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture);
    }

    static string Units(string s)
    {
        var b = new StringBuilder("U16:");
        foreach (char c in s) b.Append(((int)c).ToString("X4"));
        return b.ToString();
    }

    static string Val(object v)
    {
        if (v == null) return "null";
        if (v is bool) return "Z:" + ((bool)v ? "1" : "0");
        if (v is char) return "C:" + ((int)(char)v).ToString("X4");
        if (v is sbyte) return "I1:" + Inv(v);
        if (v is byte) return "U1:" + Inv(v);
        if (v is short) return "I2:" + Inv(v);
        if (v is ushort) return "U2:" + Inv(v);
        if (v is int) return "I4:" + Inv(v);
        if (v is uint) return "U4:" + Inv(v);
        if (v is long) return "I8:" + Inv(v);
        if (v is ulong) return "U8:" + Inv(v);
        if (v is float) return "R4:" + BitConverter.SingleToInt32Bits((float)v).ToString("X8");
        if (v is double) return "R8:" + BitConverter.DoubleToInt64Bits((double)v).ToString("X16");
        if (v is string) return "S:" + Esc((string)v);
        if (v is AttrType) return "T:" + ((AttrType)v).Text;
        if (v is ImmutableArray<CustomAttributeTypedArgument<AttrType>>)
        {
            var parts = new System.Collections.Generic.List<string>();
            foreach (var a in (ImmutableArray<CustomAttributeTypedArgument<AttrType>>)v) parts.Add(Arg(a));
            return "[" + string.Join(",", parts) + "]";
        }
        return "?" + v.GetType().Name;
    }

    static string Arg(CustomAttributeTypedArgument<AttrType> a)
    {
        return (a.Type == null ? "?" : a.Type.Text) + "=" + Val(a.Value);
    }

    static string AttributeText(MetadataReader md, CustomAttribute a, AttrTypes types)
    {
        try
        {
            var v = a.DecodeValue(types);
            var parts = new System.Collections.Generic.List<string>();
            foreach (var f in v.FixedArguments) parts.Add(Arg(f));
            var named = new System.Collections.Generic.List<string>();
            foreach (var n in v.NamedArguments)
            {
                named.Add((n.Kind == CustomAttributeNamedArgumentKind.Field ? "F:" : "P:") + (n.Name == null ? "null" : Esc(n.Name)) + ":" + (n.Type == null ? "?" : n.Type.Text) + "=" + Val(n.Value));
            }
            return string.Join(";", parts) + "|" + string.Join(";", named);
        }
        catch (UnresolvedException)
        {
            return "unresolved";
        }
        catch (BadImageFormatException)
        {
            return "refused";
        }
        catch (OutOfMemoryException)
        {
            // SRM reserves an array's elements before it reads one: a count
            // the blob cannot hold (2^31 - 1, say) fails the reservation
            // rather than the read. Its refusal of that count, measured
            // (the `--attrblobs` case "int32[] of length 0x7FFFFFFF").
            return "refused";
        }
        catch (Exception e)
        {
            return "error\t" + e.GetType().Name;
        }
    }

    static string ConstantText(MetadataReader md, Constant c)
    {
        try
        {
            var reader = md.GetBlobReader(c.Value);
            object v = reader.ReadConstant(c.TypeCode);
            if (v is string) return Units((string)v);
            return Val(v);
        }
        catch (BadImageFormatException)
        {
            return "refused";
        }
        catch (ArgumentOutOfRangeException)
        {
            // `ReadConstant`'s answer for a type byte it has no case for.
            return "refused";
        }
        catch (Exception e)
        {
            return "error\t" + e.GetType().Name;
        }
    }

    static string Bit(bool b) { return b ? "1" : "0"; }

    static void DumpInterop(TextWriter w, string path, System.Collections.Generic.Dictionary<string, PrimitiveTypeCode?> enums)
    {
        using (var stream = File.OpenRead(path))
        using (var pe = new PEReader(stream))
        {
            if (!pe.HasMetadata)
            {
                w.WriteLine("native");
                return;
            }
            DumpInteropOf(w, pe.GetMetadataReader(), enums);
        }
    }

    static void DumpInteropOf(TextWriter w, MetadataReader md, System.Collections.Generic.Dictionary<string, PrimitiveTypeCode?> enums)
    {
        int modules = md.GetTableRowCount(TableIndex.ModuleRef);
        for (int i = 1; i <= modules; i++)
        {
            var h = MetadataTokens.ModuleReferenceHandle(i);
            // A name past the heap throws on `GetString` alone: that row is
            // `refused` (task FUZZ fix round 1; rdex: `ModuleRefNameNotInHeap`).
            string name;
            try { name = Esc(md.GetString(md.GetModuleReference(h).Name)); }
            catch (BadImageFormatException) { name = "refused"; }
            w.WriteLine("moduleref\t" + Tok(h) + "\t" + name);
        }
        foreach (var th in md.TypeDefinitions)
        {
            var t = md.GetTypeDefinition(th);
            string layout;
            try
            {
                var l = t.GetLayout();
                layout = l.PackingSize + "\t" + l.Size;
            }
            catch (BadImageFormatException)
            {
                layout = "refused";
            }
            w.WriteLine("layout\t" + Tok(th) + "\t" + layout + "\t" + (((int)(t.Attributes & TypeAttributes.LayoutMask)) >> 3));
            foreach (var fh in t.GetFields())
            {
                var f = md.GetFieldDefinition(fh);
                string offset;
                try { offset = f.GetOffset().ToString(); }
                catch (BadImageFormatException) { offset = "refused"; }
                w.WriteLine("offset\t" + Tok(fh) + "\t" + offset);
                w.WriteLine("fdefault\t" + Tok(fh) + "\t" + Tok(f.GetDefaultValue()));
            }
            foreach (var mh in t.GetMethods())
            {
                var m = md.GetMethodDefinition(mh);
                var imp = m.GetImport();
                var a = imp.Attributes;
                if (a != MethodImportAttributes.None || !imp.Name.IsNil || !imp.Module.IsNil)
                {
                    // The scope's `ModuleRef` row, read alone: one past the
                    // table throws, and that one import is `refused` (task
                    // FUZZ; rdex withholds the entry, `ImportScopeOutOfRange`).
                    // A name that row holds past the heap refuses the import
                    // too (fix round 1; rdex: `ImportModuleNameNotInHeap`).
                    StringHandle moduleName = default(StringHandle);
                    bool scopeRefused = false;
                    if (!imp.Module.IsNil)
                    {
                        try
                        {
                            moduleName = md.GetModuleReference(imp.Module).Name;
                            md.GetString(moduleName);
                        }
                        catch (BadImageFormatException)
                        {
                            scopeRefused = true;
                        }
                    }
                    // The import's own name, read alone as well: one past the
                    // heap refuses that import (rdex: `ImportNameNotInHeap`).
                    string importName = null;
                    if (!scopeRefused)
                    {
                        try
                        {
                            importName = md.GetString(imp.Name);
                        }
                        catch (BadImageFormatException)
                        {
                            scopeRefused = true;
                        }
                    }
                    if (scopeRefused)
                    {
                        w.WriteLine("import\t" + Tok(mh) + "\trefused");
                    }
                    else
                    {
                        string module = imp.Module.IsNil ? "-" : Esc(md.GetString(moduleName));
                        // `MethodImportAttributes` is a `short`: printed as
                        // the row's 16 bits, not sign-extended (task FUZZ).
                        w.WriteLine("import\t" + Tok(mh) + "\t" + ((ushort)a).ToString("X4") + "\t" + Esc(importName) + "\t" + Tok(imp.Module) + "\t" + module
                            + "\tes=" + Bit((a & MethodImportAttributes.ExactSpelling) != 0)
                            + ",cs=" + (((int)(a & MethodImportAttributes.CharSetMask)) >> 1)
                            + ",bf=" + (((int)(a & MethodImportAttributes.BestFitMappingMask)) >> 4)
                            + ",tu=" + (((int)(a & MethodImportAttributes.ThrowOnUnmappableCharMask)) >> 12)
                            + ",sle=" + Bit((a & MethodImportAttributes.SetLastError) != 0)
                            + ",cc=" + (((int)(a & MethodImportAttributes.CallingConventionMask)) >> 8));
                    }
                }
                foreach (var ph in m.GetParameters())
                {
                    var p = md.GetParameter(ph);
                    var pa = p.Attributes;
                    w.WriteLine("pflags\t" + Tok(ph) + "\t" + p.SequenceNumber + "\t" + ((int)pa).ToString("X4")
                        + "\tin=" + Bit((pa & ParameterAttributes.In) != 0)
                        + ",out=" + Bit((pa & ParameterAttributes.Out) != 0)
                        + ",opt=" + Bit((pa & ParameterAttributes.Optional) != 0)
                        + ",def=" + Bit((pa & ParameterAttributes.HasDefault) != 0)
                        + ",fm=" + Bit((pa & ParameterAttributes.HasFieldMarshal) != 0));
                    w.WriteLine("pdefault\t" + Tok(ph) + "\t" + Tok(p.GetDefaultValue()));
                }
            }
        }
        int constants = md.GetTableRowCount(TableIndex.Constant);
        for (int i = 1; i <= constants; i++)
        {
            var h = MetadataTokens.ConstantHandle(i);
            var c = md.GetConstant(h);
            w.WriteLine("constant\t" + Tok(h) + "\t" + ((byte)c.TypeCode).ToString("X2") + "\t" + Tok(c.Parent) + "\t" + ConstantText(md, c));
        }
        var types = new AttrTypes(md, enums);
        foreach (var h in md.CustomAttributes)
        {
            w.WriteLine("cattr\t" + Tok(h) + "\t" + AttributeText(md, md.GetCustomAttribute(h), types));
        }
    }

    static System.Collections.Generic.Dictionary<string, PrimitiveTypeCode?> EnumsOf(System.Collections.Generic.IEnumerable<string> paths)
    {
        var map = new System.Collections.Generic.Dictionary<string, PrimitiveTypeCode?>();
        foreach (var path in paths)
        {
            try
            {
                using (var stream = File.OpenRead(path))
                using (var pe = new PEReader(stream))
                {
                    if (pe.HasMetadata) AddEnums(pe.GetMetadataReader(), map);
                }
            }
            catch (BadImageFormatException)
            {
            }
        }
        return map;
    }

    // The fixed part of the `--attrblobs` image: `TypeRef` 1 `System.Type`,
    // 2 `System.Enum`, 3 `Rdex.Attr`, 4 `Rdex.E4Ref` (an enum the image
    // defines, so the map resolves the reference by name), 5 `Rdex.Missing`
    // (no enum of that name); `TypeDef` 1 `<Module>`, then one enum per
    // underlying type in `AttrBlobEnums`' order, named `Rdex.E_<code>`, and
    // last `Rdex.E4Ref` over `Int16`.
    static readonly byte[] AttrBlobEnums = { 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x18 };

    static unsafe int DumpAttrBlobs(string output, string input)
    {
        var mb = new MetadataBuilder();
        mb.AddModule(0, mb.GetOrAddString("attrblobs.dll"), mb.GetOrAddGuid(new Guid("9d1f3c4e-2b6a-4c1d-8e7f-0a1b2c3d4e5f")), default(GuidHandle), default(GuidHandle));
        mb.AddAssembly(mb.GetOrAddString("attrblobs"), new Version(1, 0, 0, 0), default(StringHandle), default(BlobHandle), default(AssemblyFlags), AssemblyHashAlgorithm.None);
        var runtime = mb.AddAssemblyReference(mb.GetOrAddString("System.Runtime"), new Version(4, 0, 0, 0), default(StringHandle), default(BlobHandle), default(AssemblyFlags), default(BlobHandle));
        mb.AddTypeReference(runtime, mb.GetOrAddString("System"), mb.GetOrAddString("Type"));
        var systemEnum = mb.AddTypeReference(runtime, mb.GetOrAddString("System"), mb.GetOrAddString("Enum"));
        var attr = mb.AddTypeReference(runtime, mb.GetOrAddString("Rdex"), mb.GetOrAddString("Attr"));
        mb.AddTypeReference(runtime, mb.GetOrAddString("Rdex"), mb.GetOrAddString("E4Ref"));
        mb.AddTypeReference(runtime, mb.GetOrAddString("Rdex"), mb.GetOrAddString("Missing"));
        mb.AddTypeDefinition(default(TypeAttributes), default(StringHandle), mb.GetOrAddString("<Module>"), default(EntityHandle), MetadataTokens.FieldDefinitionHandle(1), MetadataTokens.MethodDefinitionHandle(1));
        int field = 1;
        var enums = new System.Collections.Generic.List<string[]>();
        foreach (byte code in AttrBlobEnums) enums.Add(new string[] { "E_" + code.ToString("X2"), code.ToString() });
        enums.Add(new string[] { "E4Ref", "6" });
        foreach (var e in enums)
        {
            mb.AddTypeDefinition(TypeAttributes.Public | TypeAttributes.Sealed, mb.GetOrAddString("Rdex"), mb.GetOrAddString(e[0]), systemEnum, MetadataTokens.FieldDefinitionHandle(field), MetadataTokens.MethodDefinitionHandle(1));
            mb.AddFieldDefinition(FieldAttributes.Public | FieldAttributes.SpecialName | FieldAttributes.RTSpecialName, mb.GetOrAddString("value__"), mb.GetOrAddBlob(new byte[] { 0x06, byte.Parse(e[1]) }));
            field++;
        }
        foreach (var line in File.ReadAllLines(input))
        {
            if (line.Length == 0) continue;
            var parts = line.Split('\t');
            EntityHandle parent = attr;
            if (parts.Length > 2 && parts[2] != "-") parent = mb.AddTypeSpecification(mb.GetOrAddBlob(FromHex(parts[2])));
            var ctor = mb.AddMemberReference(parent, mb.GetOrAddString(".ctor"), mb.GetOrAddBlob(FromHex(parts[0])));
            mb.AddCustomAttribute(ctor, ctor, mb.GetOrAddBlob(FromHex(parts.Length > 1 ? parts[1] : "")));
        }
        var built = new BlobBuilder();
        new MetadataRootBuilder(mb).Serialize(built, 0, 0);
        byte[] image = built.ToArray();
        File.WriteAllBytes(output + ".md", image);
        using (var w = new StreamWriter(output, false, new UTF8Encoding(false)))
        {
            w.NewLine = "\n";
            w.WriteLine("srm\t" + typeof(MetadataReader).Assembly.GetName().Version);
            fixed (byte* p = image)
            {
                var md = new MetadataReader(p, image.Length);
                var map = new System.Collections.Generic.Dictionary<string, PrimitiveTypeCode?>();
                AddEnums(md, map);
                var types = new AttrTypes(md, map);
                foreach (var h in md.CustomAttributes)
                {
                    w.WriteLine("cattr\t" + Tok(h) + "\t" + AttributeText(md, md.GetCustomAttribute(h), types));
                }
            }
        }
        return 0;
    }

    // srm_dump --interophostile <output file>
    //   One metadata image built with SRM's own `MetadataBuilder` (task R9
    //   slice T2 fix round 1, review M2), holding the interop rows ECMA-335
    //   forbids and SRM reads anyway: a type named by two `ClassLayout` rows
    //   (`Dup`, sizes 4 and 8), a `ClassSize` past `i32::MAX` (`Big`), a field
    //   named by two `FieldLayout` rows (`F2`, offsets 4 and 12), an `Offset`
    //   past `i32::MAX` (`F1`), a field named by two `Constant` rows (`F4`,
    //   1 and 2), and a method named by two `ImplMap` rows (`M1`, entries
    //   `First` and `Second`), each beside a row of its table that is sound.
    //   The image is written to `<output file>.md` for rdex to read, and the
    //   `--interop` lines of it to the output file.
    static unsafe int DumpInteropHostile(string output)
    {
        var mb = new MetadataBuilder();
        mb.AddModule(0, mb.GetOrAddString("hostile.dll"), mb.GetOrAddGuid(new Guid("5e1f3c4e-2b6a-4c1d-8e7f-0a1b2c3d4e60")), default(GuidHandle), default(GuidHandle));
        mb.AddAssembly(mb.GetOrAddString("hostile"), new Version(1, 0, 0, 0), default(StringHandle), default(BlobHandle), default(AssemblyFlags), AssemblyHashAlgorithm.None);
        var first = MetadataTokens.FieldDefinitionHandle(1);
        var firstMethod = MetadataTokens.MethodDefinitionHandle(1);
        mb.AddTypeDefinition(default(TypeAttributes), default(StringHandle), mb.GetOrAddString("<Module>"), default(EntityHandle), first, firstMethod);
        var dup = mb.AddTypeDefinition(TypeAttributes.Public | TypeAttributes.SequentialLayout, mb.GetOrAddString("Hostile"), mb.GetOrAddString("Dup"), default(EntityHandle), first, firstMethod);
        var big = mb.AddTypeDefinition(TypeAttributes.Public | TypeAttributes.SequentialLayout, mb.GetOrAddString("Hostile"), mb.GetOrAddString("Big"), default(EntityHandle), first, firstMethod);
        var ok = mb.AddTypeDefinition(TypeAttributes.Public | TypeAttributes.SequentialLayout, mb.GetOrAddString("Hostile"), mb.GetOrAddString("Ok"), default(EntityHandle), first, firstMethod);
        mb.AddTypeDefinition(TypeAttributes.Public | TypeAttributes.ExplicitLayout, mb.GetOrAddString("Hostile"), mb.GetOrAddString("Holder"), default(EntityHandle), first, firstMethod);
        var int32 = mb.GetOrAddBlob(new byte[] { 0x06, 0x08 });
        var fields = new FieldDefinitionHandle[6];
        for (int i = 1; i <= 5; i++)
        {
            fields[i] = mb.AddFieldDefinition(FieldAttributes.Public | (i >= 4 ? FieldAttributes.Static | FieldAttributes.Literal | FieldAttributes.HasDefault : (FieldAttributes)0), mb.GetOrAddString("F" + i), int32);
        }
        var voidSig = mb.GetOrAddBlob(new byte[] { 0x00, 0x00, 0x01 });
        var m1 = mb.AddMethodDefinition(MethodAttributes.Public | MethodAttributes.Static | MethodAttributes.PinvokeImpl, MethodImplAttributes.PreserveSig, mb.GetOrAddString("M1"), voidSig, -1, MetadataTokens.ParameterHandle(1));
        var m2 = mb.AddMethodDefinition(MethodAttributes.Public | MethodAttributes.Static | MethodAttributes.PinvokeImpl, MethodImplAttributes.PreserveSig, mb.GetOrAddString("M2"), voidSig, -1, MetadataTokens.ParameterHandle(1));
        var module = mb.AddModuleReference(mb.GetOrAddString("hostile.dll"));
        mb.AddTypeLayout(dup, 0, 4);
        mb.AddTypeLayout(dup, 0, 8);
        mb.AddTypeLayout(big, 0, 0x80000000u);
        mb.AddTypeLayout(ok, 4, 12);
        mb.AddFieldLayout(fields[1], unchecked((int)0x80000000u));
        mb.AddFieldLayout(fields[2], 4);
        mb.AddFieldLayout(fields[2], 12);
        mb.AddFieldLayout(fields[3], 8);
        mb.AddConstant(fields[4], 1);
        mb.AddConstant(fields[4], 2);
        mb.AddConstant(fields[5], 3);
        mb.AddMethodImport(m1, MethodImportAttributes.CallingConventionWinApi, mb.GetOrAddString("First"), module);
        mb.AddMethodImport(m1, MethodImportAttributes.CallingConventionCDecl | MethodImportAttributes.SetLastError, mb.GetOrAddString("Second"), module);
        mb.AddMethodImport(m2, MethodImportAttributes.CallingConventionWinApi, mb.GetOrAddString("Sound"), module);
        var built = new BlobBuilder();
        // Validation off: it is the duplicates it would refuse.
        new MetadataRootBuilder(mb, null, true).Serialize(built, 0, 0);
        byte[] image = built.ToArray();
        File.WriteAllBytes(output + ".md", image);
        using (var w = new StreamWriter(output, false, new UTF8Encoding(false)))
        {
            w.NewLine = "\n";
            w.WriteLine("srm\t" + typeof(MetadataReader).Assembly.GetName().Version);
            fixed (byte* p = image)
            {
                var md = new MetadataReader(p, image.Length);
                DumpInteropOf(w, md, new System.Collections.Generic.Dictionary<string, PrimitiveTypeCode?>());
            }
        }
        return 0;
    }

    // srm_dump --slice <input assembly> <output .md> <first type> <types> <members>
    //   A small metadata image cut from a large one (task FUZZ: the fuzz
    //   seeds "small slices of the pinned winmd"), built with SRM's own
    //   `MetadataBuilder` and written as a bare metadata root. It holds the
    //   `<Module>` type and `types` `TypeDef`s from row `first`, each with at
    //   most `members` fields and `members` methods (and every parameter of
    //   a method kept), and, for what it holds: every `AssemblyRef`, the
    //   `TypeRef`s and `ModuleRef`s named, the nesting, the layouts, the
    //   constants (read with `ReadConstant` and written back), the P/Invoke
    //   imports, and every custom attribute whose constructor is a
    //   `MemberRef` (copied with its parent). Signature and value blobs are
    //   copied byte for byte, so a token inside one names the row of the
    //   original file, whatever this image holds there: for a fuzz seed that
    //   is one more shape, not a defect.
    static int Slice(string input, string output, int first, int count, int members)
    {
        using (var stream = File.OpenRead(input))
        using (var pe = new PEReader(stream))
        {
            var md = pe.GetMetadataReader();
            var mb = new MetadataBuilder();
            Func<StringHandle, StringHandle> str = h => mb.GetOrAddString(md.GetString(h));
            Func<BlobHandle, BlobHandle> blob = h => mb.GetOrAddBlob(md.GetBlobBytes(h));
            var module = md.GetModuleDefinition();
            mb.AddModule(0, str(module.Name), mb.GetOrAddGuid(md.GetGuid(module.Mvid)), default(GuidHandle), default(GuidHandle));
            if (md.IsAssembly)
            {
                var a = md.GetAssemblyDefinition();
                mb.AddAssembly(str(a.Name), a.Version, str(a.Culture), blob(a.PublicKey), a.Flags, a.HashAlgorithm);
            }
            foreach (var h in md.AssemblyReferences)
            {
                var r = md.GetAssemblyReference(h);
                mb.AddAssemblyReference(str(r.Name), r.Version, str(r.Culture), blob(r.PublicKeyOrToken), r.Flags, blob(r.HashValue));
            }
            var typeRefs = new System.Collections.Generic.Dictionary<TypeReferenceHandle, EntityHandle>();
            Func<TypeReferenceHandle, EntityHandle> typeRef = null;
            typeRef = h =>
            {
                EntityHandle mapped;
                if (typeRefs.TryGetValue(h, out mapped)) return mapped;
                var r = md.GetTypeReference(h);
                EntityHandle scope = r.ResolutionScope;
                if (scope.Kind == HandleKind.TypeReference) scope = typeRef((TypeReferenceHandle)scope);
                else if (scope.Kind != HandleKind.AssemblyReference) scope = default(EntityHandle);
                mapped = mb.AddTypeReference(scope, str(r.Namespace), str(r.Name));
                typeRefs[h] = mapped;
                return mapped;
            };
            var moduleRefs = new System.Collections.Generic.Dictionary<ModuleReferenceHandle, ModuleReferenceHandle>();
            // The kept rows, old handle to new.
            var types = new System.Collections.Generic.Dictionary<TypeDefinitionHandle, TypeDefinitionHandle>();
            var kept = new System.Collections.Generic.List<TypeDefinitionHandle>();
            kept.Add(MetadataTokens.TypeDefinitionHandle(1));
            int total = md.GetTableRowCount(TableIndex.TypeDef);
            for (int i = first; i < first + count && i <= total; i++)
            {
                if (i != 1) kept.Add(MetadataTokens.TypeDefinitionHandle(i));
            }
            for (int i = 0; i < kept.Count; i++) types[kept[i]] = MetadataTokens.TypeDefinitionHandle(i + 1);
            Func<EntityHandle, EntityHandle> anyType = h =>
            {
                if (h.IsNil) return h;
                if (h.Kind == HandleKind.TypeReference) return typeRef((TypeReferenceHandle)h);
                TypeDefinitionHandle d;
                if (h.Kind == HandleKind.TypeDefinition && types.TryGetValue((TypeDefinitionHandle)h, out d)) return d;
                return default(EntityHandle);
            };
            var attributed = new System.Collections.Generic.List<System.Collections.Generic.KeyValuePair<EntityHandle, EntityHandle>>();
            int nextField = 1, nextMethod = 1, nextParam = 1;
            foreach (var th in kept)
            {
                var t = md.GetTypeDefinition(th);
                var newType = mb.AddTypeDefinition(t.Attributes, str(t.Namespace), str(t.Name), anyType(t.BaseType), MetadataTokens.FieldDefinitionHandle(nextField), MetadataTokens.MethodDefinitionHandle(nextMethod));
                attributed.Add(new System.Collections.Generic.KeyValuePair<EntityHandle, EntityHandle>(th, newType));
                var layout = t.GetLayout();
                if (!layout.IsDefault) mb.AddTypeLayout(newType, (ushort)layout.PackingSize, (uint)layout.Size);
                int n = 0;
                foreach (var fh in t.GetFields())
                {
                    if (n++ >= members) break;
                    var f = md.GetFieldDefinition(fh);
                    var newField = mb.AddFieldDefinition(f.Attributes, str(f.Name), blob(f.Signature));
                    nextField++;
                    attributed.Add(new System.Collections.Generic.KeyValuePair<EntityHandle, EntityHandle>(fh, newField));
                    int offset = f.GetOffset();
                    if (offset >= 0) mb.AddFieldLayout(newField, offset);
                    var c = f.GetDefaultValue();
                    if (!c.IsNil)
                    {
                        var constant = md.GetConstant(c);
                        mb.AddConstant(newField, md.GetBlobReader(constant.Value).ReadConstant(constant.TypeCode));
                    }
                }
                n = 0;
                foreach (var mh in t.GetMethods())
                {
                    if (n++ >= members) break;
                    var m = md.GetMethodDefinition(mh);
                    var newMethod = mb.AddMethodDefinition(m.Attributes, m.ImplAttributes, str(m.Name), blob(m.Signature), -1, MetadataTokens.ParameterHandle(nextParam));
                    nextMethod++;
                    attributed.Add(new System.Collections.Generic.KeyValuePair<EntityHandle, EntityHandle>(mh, newMethod));
                    foreach (var ph in m.GetParameters())
                    {
                        var p = md.GetParameter(ph);
                        var newParam = mb.AddParameter(p.Attributes, str(p.Name), p.SequenceNumber);
                        nextParam++;
                        attributed.Add(new System.Collections.Generic.KeyValuePair<EntityHandle, EntityHandle>(ph, newParam));
                        var c = p.GetDefaultValue();
                        if (!c.IsNil)
                        {
                            var constant = md.GetConstant(c);
                            mb.AddConstant(newParam, md.GetBlobReader(constant.Value).ReadConstant(constant.TypeCode));
                        }
                    }
                    var import = m.GetImport();
                    if (!import.Module.IsNil)
                    {
                        ModuleReferenceHandle newModule;
                        if (!moduleRefs.TryGetValue(import.Module, out newModule))
                        {
                            newModule = mb.AddModuleReference(str(md.GetModuleReference(import.Module).Name));
                            moduleRefs[import.Module] = newModule;
                        }
                        mb.AddMethodImport(newMethod, import.Attributes, str(import.Name), newModule);
                    }
                }
                var enclosing = t.GetDeclaringType();
                TypeDefinitionHandle newEnclosing;
                if (!enclosing.IsNil && types.TryGetValue(enclosing, out newEnclosing)) mb.AddNestedType(newType, newEnclosing);
            }
            foreach (var pair in attributed)
            {
                foreach (var ah in md.GetCustomAttributes(pair.Key))
                {
                    var a = md.GetCustomAttribute(ah);
                    if (a.Constructor.Kind != HandleKind.MemberReference) continue;
                    var ctor = md.GetMemberReference((MemberReferenceHandle)a.Constructor);
                    var parent = anyType(ctor.Parent);
                    if (parent.IsNil) continue;
                    var newCtor = mb.AddMemberReference(parent, str(ctor.Name), blob(ctor.Signature));
                    mb.AddCustomAttribute(pair.Value, newCtor, blob(a.Value));
                }
            }
            var built = new BlobBuilder();
            new MetadataRootBuilder(mb, null, true).Serialize(built, 0, 0);
            File.WriteAllBytes(output, built.ToArray());
        }
        return 0;
    }

    static int Main(string[] args)
    {
        if (args.Length >= 6 && args[0] == "--slice")
        {
            return Slice(args[1], args[2], int.Parse(args[3]), int.Parse(args[4]), int.Parse(args[5]));
        }
        if (args.Length >= 3 && args[0] == "--blobs")
        {
            return DumpBlobs(args[1], args[2]);
        }
        if (args.Length >= 3 && args[0] == "--attrblobs")
        {
            return DumpAttrBlobs(args[1], args[2]);
        }
        if (args.Length >= 2 && args[0] == "--interophostile")
        {
            return DumpInteropHostile(args[1]);
        }
        bool signatures = args.Length >= 1 && args[0] == "--signatures";
        bool interop = args.Length >= 1 && args[0] == "--interop";
        int first = signatures || interop ? 1 : 0;
        System.Collections.Generic.Dictionary<string, PrimitiveTypeCode?> enums = null;
        if (interop)
        {
            if (args.Length < 3 || !args[2].StartsWith("@"))
            {
                Console.Error.WriteLine("usage: srm_dump --interop <output file> <@resolution list> <assembly>...");
                return 2;
            }
            var resolution = new System.Collections.Generic.List<string>();
            foreach (var line in File.ReadAllLines(args[2].Substring(1)))
            {
                if (line.Length > 0) resolution.Add(line);
            }
            enums = EnumsOf(resolution);
        }
        if (args.Length < first + 2)
        {
            Console.Error.WriteLine("usage: srm_dump [--signatures] <output file> <assembly>... | srm_dump --blobs <output file> <input file> | srm_dump --interop <output file> <@resolution list> <assembly>... | srm_dump --attrblobs <output file> <input file>");
            return 2;
        }
        using (var w = new StreamWriter(args[first], false, new UTF8Encoding(false)))
        {
            w.NewLine = "\n";
            w.WriteLine("srm\t" + typeof(MetadataReader).Assembly.GetName().Version);
            var paths = new System.Collections.Generic.List<string>();
            for (int i = first + (interop ? 2 : 1); i < args.Length; i++)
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
                    else if (interop) DumpInterop(w, path, enums);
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
