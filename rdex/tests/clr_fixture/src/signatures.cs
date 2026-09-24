// The signature fixture (task R9 slice T1): one member per signature shape
// the C# 5 compiler can write, so that the decoder meets each of them in a
// compiled assembly as well as in the host's own. Compiled at test time by
// the Framework `csc.exe` with `-unsafe -target:library`; see
// `clr_fixture/mod.rs` (`build_signatures`).
//
// What each member exists for is named beside it.
// `clr_metadata_test.rs` (`the_signature_fixture_decodes_to_what_its_source_declares`)
// holds each member's decoded signature to this source, and
// `clr_metadata_host_oracle.rs` holds every signature here to SRM's.

using System;
using System.Collections.Generic;

namespace Rdex.Signatures
{
    public enum Small : byte { A, B }

    public struct Pair<TFirst, TSecond>
    {
        public TFirst First;
        public TSecond Second;
    }

    public unsafe class Shapes<T>
    {
        // modreq(IsVolatile) on a field.
        public volatile int Volatile;
        // PTR, and a pointer to a pointer.
        public int* Pointer;
        public byte** PointerToPointer;
        // A pointer to void.
        public void* Untyped;
        // ARRAY: rank 2 and rank 3, lower bounds written as zeros.
        public int[,] Grid;
        public double[,,] Cube;
        // SZARRAY of SZARRAY, and of ARRAY.
        public string[][] Jagged;
        public int[][,] JaggedOfGrid;
        // VAR, and GENERICINST over it.
        public T Own;
        public List<T> OwnList;
        // GENERICINST of a value type, nested inside a class one.
        public Dictionary<string, Pair<int, T>> Nested;
        // GENERICINST of a nested generic type.
        public Dictionary<int, List<string>>.Enumerator Enumerator;
        // VALUETYPE (an enum) and TYPEDBYREF is a parameter only, below.
        public Small Enum;
        // Every primitive a field can hold.
        public bool Z; public char C; public sbyte I1; public byte U1;
        public short I2; public ushort U2; public int I4; public uint U4;
        public long I8; public ulong U8; public float R4; public double R8;
        public IntPtr I; public UIntPtr U; public object O; public string S;

        // MVAR, BYREF, a generic method's own parameter in a GENERICINST.
        public TOut Convert<TOut>(ref T input, out TOut output, List<TOut> all)
        {
            output = default(TOut);
            return output;
        }

        // TYPEDBYREF.
        public static int Typed(TypedReference reference) { return 0; }

        // Pointers in parameters and return, BYREF of a pointer.
        public static byte* Walk(byte* start, ref int* cursor, int count) { return start + count; }

        // Many parameters.
        public static long Wide(int a, int b, int c, int d, int e, int f, int g, int h,
            int i, int j, int k, int l, int m, int n, int o, int p, int q, int r)
        {
            return a + r;
        }

        // A static generic method on a generic type: VAR and MVAR together.
        public static KeyValuePair<T, TMethod> Both<TMethod>(T first, TMethod second)
        {
            return new KeyValuePair<T, TMethod>(first, second);
        }

        // An instance method: HASTHIS.
        public int Instance(int[] values) { return values.Length; }
    }

    // VARARG, in a type of its own: C# allows no vararg method in a generic
    // type.
    public static class Varargs
    {
        // The definition has no sentinel; the call site below does.
        public static int Variadic(int fixedArgument, __arglist)
        {
            return new ArgIterator(__arglist).GetRemainingCount();
        }

        // A MemberRef with a SENTINEL: the vararg call site.
        public static int CallsVariadic()
        {
            return Variadic(1, __arglist(2, "three", 4.0));
        }
    }

    public static class Uses
    {
        // MemberRefs into generic instantiations (TypeSpec parents) and
        // generic method instantiations.
        public static int Use()
        {
            var shapes = new Shapes<string>();
            string result;
            string input = "x";
            shapes.Convert<string>(ref input, out result, new List<string>());
            var pair = new Pair<int, string>();
            pair.First = 1;
            var grid = new int[2, 3];
            grid[1, 2] = 5;
            return grid[1, 2] + pair.First + Shapes<int>.Typed(__makeref(pair));
        }
    }
}
