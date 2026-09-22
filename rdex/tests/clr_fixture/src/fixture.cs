// The managed fixture of rdex's .NET metadata reader (wave 6 task 12).
//
// Every namespace, type and method below is listed in `../mod.rs`
// (`FIXTURE_TYPES`), and `clr_metadata_test.rs` checks both directions:
// each listed name is in this file, and the compiled assembly holds the
// listed names and nothing else. So a construct added here without a line
// there is a red test, not a silent gap. Every class declares its
// constructor so that `.ctor` is a name this source spells, not one the
// compiler invents; the only compiler-added row is the `<Module>` type.
//
// Compiled at test time by the host's `csc.exe` (the .NET Framework 4
// compiler, C# 5), never checked in as a binary.

using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

[assembly: System.Reflection.AssemblyVersion("1.2.3.4")]

namespace Rdex.Fixture
{
    [AttributeUsage(AttributeTargets.All)]
    public sealed class NoteAttribute : Attribute
    {
        public NoteAttribute(string text) { }
    }

    public interface IShape
    {
        double Area();
    }

    public interface IScalable
    {
        void Scale(double factor);
    }

    [Note("a circle")]
    public class Circle : IShape, IScalable
    {
        private double radius;

        public Circle(double radius) { this.radius = radius; }

        public double Area() { return 3.0 * radius * radius; }

        void IScalable.Scale(double factor) { radius *= factor; }

        public class Builder
        {
            public Builder() { }

            public Circle Build(double r) { return new Circle(r); }

            public class Step
            {
                public Step() { }

                public int Next(int value) { return value + 1; }
            }
        }
    }

    public abstract class Shape<T> where T : struct
    {
        protected Shape() { }

        public abstract T Measure();

        public TOut Convert<TOut>(Func<T, TOut> convert) { return convert(Measure()); }
    }

    public class Box<TKey, TValue>
    {
        private Dictionary<TKey, TValue> items;

        public Box() { items = new Dictionary<TKey, TValue>(); }

        public void Put(TKey key, TValue value) { items[key] = value; }

        public class Entry
        {
            public Entry() { }

            public TKey Key() { return default(TKey); }
        }
    }

    public struct Point
    {
        public int X;
        public int Y;

        public int Sum() { return X + Y; }
    }

    public enum Color
    {
        Red,
        Green,
    }

    internal static class Native
    {
        [DllImport("kernel32.dll")]
        public static extern uint GetTickCount();
    }

    public static class Program
    {
        public static void Main(string[] args)
        {
            var circle = new Circle.Builder().Build(2.0);
            ((IScalable)circle).Scale(2.0);
            var box = new Box<string, int>();
            box.Put("area", (int)circle.Area());
            var point = new Point();
            point.X = new Circle.Builder.Step().Next(1);
            Console.WriteLine(point.Sum() + (int)Native.GetTickCount() * 0 + Bodies.Guarded(1));
            Bodies.Empty();
        }
    }

    // Two method bodies whose headers are known from the source (fix round
    // 1): `Empty` compiles (`-optimize-`) to `nop; ret`, a tiny header
    // 0x0A with two bytes of code; `Guarded` has a local and a
    // `try/finally`, so a fat header (12 bytes, InitLocals, a local
    // signature, and an exception section after the code).
    public static class Bodies
    {
        public static void Empty() { }

        public static int Guarded(int value)
        {
            int result = value;
            try { result = result + 1; }
            finally { result = result * 2; }
            return result;
        }
    }
}

namespace Rdex.Fixture.Deep.Inner
{
    public class Leaf
    {
        public Leaf() { }

        public string Describe() { return "leaf"; }
    }
}
