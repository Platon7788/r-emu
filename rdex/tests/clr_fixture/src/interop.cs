// The interop fixture (task R9 slice T2): one library with every shape of
// the interop tables and of custom-attribute values that the C# 5 compiler
// writes, for `tests/clr_metadata_host_oracle.rs` to read with rdex and with
// System.Reflection.Metadata and compare row for row.
//
// * `ImplMap`: every `CharSet`, every `CallingConvention`, `SetLastError`,
//   `ExactSpelling`, both `BestFitMapping` and `ThrowOnUnmappableChar`
//   values, an entry point by name and by ordinal, several modules.
// * `Param`: `[In]`, `[Out]`, `ref`, `out`, `[Optional]`, defaults, and a
//   return value with `MarshalAs` (a `Param` row of sequence 0).
// * `ClassLayout`/`FieldLayout`: every `LayoutKind`, `Pack` 1 to 128, `Size`
//   up to `int.MaxValue`, explicit offsets up to `int.MaxValue`.
// * `Constant`: every constant type, NaN, negative zero, the extremes,
//   strings with non-ASCII and a lone surrogate, null.
// * Custom attributes: every fixed-argument type (the primitives, `string`,
//   `Type`, `object` boxing each, enums of all eight underlying types, one
//   nested, arrays of each), named fields and properties of each, strings
//   whose lengths take one, two and four bytes, a string ending in NUL
//   (SRM 10.0 keeps the NUL, measured), and attributes on every kind of
//   parent C# can write one on.
//
// C# 5 (the .NET Framework's csc): no `$""`, no `nameof`, no `?.`.

using System;
using System.Runtime.InteropServices;

[assembly: Rdex.Interop.Args(1)]
[module: Rdex.Interop.Args("module")]

namespace Rdex.Interop
{
    public enum E1 : sbyte { A = -1, B = 1, Min = sbyte.MinValue }
    public enum E2 : byte { A = 255, B = 0 }
    public enum E3 : short { A = -300, Min = short.MinValue }
    public enum E4 : ushort { A = 65000 }
    public enum E5 : int { A = int.MinValue, B = int.MaxValue }
    public enum E6 : uint { A = 0xFFFFFFFF }
    public enum E7 : long { A = long.MinValue }
    public enum E8 : ulong { A = ulong.MaxValue, B = 0x8000000000000000 }

    [Flags]
    public enum Bits : uint { None = 0, X = 1, High = 0x80000000 }

    public static class Outer
    {
        public enum Inner : short { A = 7, B = -7 }
    }

    public static class Text
    {
        public const string S16 = "0123456789ABCDEF";
        public const string S127 = S16 + S16 + S16 + S16 + S16 + S16 + S16 + "0123456789ABCDE";
        public const string S128 = S16 + S16 + S16 + S16 + S16 + S16 + S16 + S16;
        public const string S1K = S128 + S128 + S128 + S128 + S128 + S128 + S128 + S128;
        public const string S16K = S1K + S1K + S1K + S1K + S1K + S1K + S1K + S1K + S1K + S1K + S1K + S1K + S1K + S1K + S1K + S1K;
    }

    [AttributeUsage(AttributeTargets.All, AllowMultiple = true)]
    public sealed class ArgsAttribute : Attribute
    {
        public ArgsAttribute() { }
        public ArgsAttribute(bool b, char c, sbyte i1, byte u1, short i2, ushort u2, int i4, uint u4, long i8, ulong u8, float r4, double r8, string s) { }
        public ArgsAttribute(E1 a, E2 b, E3 c, E4 d, E5 e, E6 f, E7 g, E8 h, Bits bits, Outer.Inner inner) { }
        public ArgsAttribute(Type t) { }
        public ArgsAttribute(object o) { }
        public ArgsAttribute(int i) { }
        public ArgsAttribute(string s) { }
        public ArgsAttribute(int[] a) { }
        public ArgsAttribute(E3[] a) { }
        public ArgsAttribute(E8[] a) { }
        public ArgsAttribute(object[] a) { }
        public ArgsAttribute(string[] a) { }
        public ArgsAttribute(Type[] a) { }
        public ArgsAttribute(char[] a, bool[] b, double[] c) { }

        public object O;
        public object[] Os;
        public E8 EnumField;
        public E1[] Enums;
        public Type T;
        public Type[] Ts;
        public string S;
        public char C;
        public bool B;
        public float F;
        public int I { get; set; }
        public Outer.Inner P { get; set; }
        public double D { get; set; }
        public long[] Ls { get; set; }
    }

    // --- Fixed arguments -------------------------------------------------

    [Args(true, 'x', -1, 255, -300, 65000, int.MinValue, uint.MaxValue, long.MinValue, ulong.MaxValue, 1.5f, -2.25, "hello")]
    [Args(false, '\uD800', sbyte.MinValue, 0, short.MaxValue, 0, int.MaxValue, 0, long.MaxValue, 0, float.NaN, double.NegativeInfinity, null)]
    [Args(true, '\u00E9', 0, 0, 0, 0, 0, 0, 0, 0, -0.0f, double.Epsilon, "")]
    [Args(E1.A, E2.A, E3.A, E4.A, E5.A, E6.A, E7.A, E8.A, Bits.X | Bits.High, Outer.Inner.A)]
    [Args(E1.Min, E2.B, E3.Min, E4.A, E5.B, E6.A, E7.A, E8.B, Bits.None, Outer.Inner.B)]
    [Args(typeof(int))]
    [Args(typeof(Outer.Inner))]
    [Args(typeof(int[]))]
    [Args(typeof(System.Collections.Generic.Dictionary<string, E8>))]
    [Args((Type)null)]
    public sealed class FixedArguments { }

    [Args((object)5)]
    [Args((object)"boxed")]
    [Args((object)E8.A)]
    [Args((object)Outer.Inner.B)]
    [Args((object)typeof(string))]
    [Args((object)new int[] { 1, 2 })]
    [Args((object)null)]
    [Args((object)(byte)3)]
    [Args((object)'c')]
    [Args((object)1.0f)]
    [Args((object)true)]
    [Args((object)ulong.MaxValue)]
    [Args((object)new object[] { 1, "a", null, E1.B, new int[] { 3 }, typeof(E2) })]
    [Args((object)new E3[] { E3.A })]
    public sealed class BoxedArguments { }

    [Args(new int[] { 1, 2, 3 })]
    [Args((int[])null)]
    [Args(new int[0])]
    [Args(new E3[] { E3.A, E3.Min })]
    [Args(new E8[] { E8.A })]
    [Args(new object[] { 1, "x", typeof(int), E2.A, null, new string[] { "in" } })]
    [Args(new string[] { "a", null, "" })]
    [Args(new Type[] { typeof(int), null })]
    [Args(new char[] { 'a', '\uFFFF' }, new bool[] { true, false }, new double[] { 1e300, -1e-300 })]
    public sealed class ArrayArguments { }

    // --- Strings: the length prefix at its widths ------------------------

    [Args(Text.S127)]
    [Args(Text.S128)]
    [Args(Text.S16K)]
    [Args("h\u00E9llo \u20AC \uD834\uDD1E")]
    [Args("tab\tnewline\nbackslash\\")]
    [Args("ends in NUL\0")]
    [Args(S = Text.S128, T = typeof(E7))]
    public sealed class Strings { }

    // --- Named arguments -------------------------------------------------

    [Args(O = 3, Os = new object[] { 1, E5.A }, EnumField = E8.A, Enums = new E1[] { E1.A, E1.B }, T = typeof(E1), S = null, I = 5, P = Outer.Inner.A, D = 3.5, C = 'q', B = true, F = float.PositiveInfinity)]
    [Args(Ts = new Type[] { typeof(Bits) }, Ls = new long[] { long.MinValue }, Enums = null, Os = null, O = null)]
    [Args(O = E4.A, Os = new object[] { new E1[] { E1.B } })]
    public sealed class NamedArguments { }

    // --- Where an attribute can stand ------------------------------------

    [Args(10)]
    public sealed class Parents<[Args(11)] T>
    {
        [Args(12)]
        public int Field;

        [Args(13)]
        public int Property { [Args(14)] get; [Args(15)] set; }

        [Args(16)]
        public event EventHandler Event;

        [Args(17)]
        [return: Args(18)]
        public int Method([Args(19)] int a)
        {
            if (Event != null) Event(this, EventArgs.Empty);
            return a;
        }
    }

    [Args(20)]
    public delegate int Callback([Args(21)] int a);

    [Args(22)]
    public interface IFace
    {
        [Args(23)]
        void M();
    }

    // --- P/Invokes ---------------------------------------------------------

    public static class Native
    {
        [DllImport("kernel32.dll")]
        public static extern uint GetTickCount();

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
        public static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);

        [DllImport("user32.dll", CharSet = CharSet.Ansi, BestFitMapping = false, ThrowOnUnmappableChar = true, CallingConvention = CallingConvention.StdCall)]
        public static extern int MessageBoxA(IntPtr window, string text, string caption, uint type);

        [DllImport("msvcrt.dll", CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Auto, EntryPoint = "printf")]
        public static extern int Printf(string format);

        [DllImport("thiscall.dll", CallingConvention = CallingConvention.ThisCall, BestFitMapping = true, ThrowOnUnmappableChar = false)]
        public static extern void ThisCall(IntPtr self);

        [DllImport("fastcall.dll", CallingConvention = CallingConvention.FastCall)]
        public static extern void FastCall(int a);

        [DllImport("winapi.dll", CallingConvention = CallingConvention.Winapi, PreserveSig = false, CharSet = CharSet.None)]
        public static extern void Winapi();

        [DllImport("kernel32.dll", EntryPoint = "#5")]
        public static extern void ByOrdinal();

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool Directions([In] int a, [Out] out int b, [In, Out] ref int c, [Optional] int d, [MarshalAs(UnmanagedType.LPWStr)] string e, [In, Out, Optional] int[] f);
    }

    // --- Layouts -----------------------------------------------------------

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct Pack1 { public byte A; public int B; }

    [StructLayout(LayoutKind.Sequential, Pack = 2)]
    public struct Pack2 { public byte A; public int B; }

    [StructLayout(LayoutKind.Sequential, Pack = 128, Size = 64)]
    public struct Pack128 { public long A; }

    [StructLayout(LayoutKind.Sequential, Size = 3)]
    public struct Sized { public byte A; }

    [StructLayout(LayoutKind.Sequential, Size = int.MaxValue)]
    public struct Huge { public byte A; }

    [StructLayout(LayoutKind.Explicit, Size = 12)]
    public struct Union
    {
        [FieldOffset(0)] public int A;
        [FieldOffset(0)] public float B;
        [FieldOffset(8)] public short C;
    }

    [StructLayout(LayoutKind.Explicit)]
    public struct FarOffsets
    {
        [FieldOffset(0x7FFFFFF0)] public byte X;
        [FieldOffset(int.MaxValue)] public byte Y;
        [FieldOffset(0)] public byte Z;
    }

    [StructLayout(LayoutKind.Auto)]
    public struct AutoLaid { public int A; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode, Pack = 4)]
    public class SequentialClass { public int A; public string B; }

    [StructLayout(LayoutKind.Explicit, CharSet = CharSet.Ansi, Pack = 8, Size = 16)]
    public class ExplicitClass { [FieldOffset(4)] public int A; }

    // --- Constants and defaults --------------------------------------------

    public static class Constants
    {
        public const bool Bool = true;
        public const char Char = '\uFFFF';
        public const char Surrogate = '\uDC00';
        public const sbyte I1 = sbyte.MinValue;
        public const byte U1 = byte.MaxValue;
        public const short I2 = short.MinValue;
        public const ushort U2 = ushort.MaxValue;
        public const int I4 = int.MinValue;
        public const uint U4 = uint.MaxValue;
        public const long I8 = long.MinValue;
        public const ulong U8 = ulong.MaxValue;
        public const float R4 = float.NaN;
        public const float NegativeZero = -0.0f;
        public const double R8 = double.MaxValue;
        public const string String = "h\u00E9llo \uD834\uDD1E";
        public const string Lone = "\uD800x";
        public const string Empty = "";
        public const string NullString = null;
        public const object NullObject = null;
        public const E8 Enum = E8.A;

        public static void Defaults([Optional, DefaultParameterValue(7)] int g, [Optional] int h, int a = 5, string b = "x", string c = null, E1 d = E1.A, double e = 1.5, object f = null, uint i = uint.MaxValue, char j = 'z', bool k = false)
        {
        }
    }
}
