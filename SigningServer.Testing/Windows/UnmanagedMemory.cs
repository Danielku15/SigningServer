using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace SigningServer.Testing.Windows;

/// <summary>
/// Holds copies of structures until it is disposed.
/// </summary>
internal sealed class UnmanagedMemory : IDisposable
{
    private readonly List<Action> _cleanup = [];

    public nint Add<T>(T value) where T : struct
    {
        var pointer = Marshal.AllocHGlobal(Marshal.SizeOf<T>());
        Marshal.StructureToPtr(value, pointer, false);
        _cleanup.Add(() =>
        {
            Marshal.DestroyStructure<T>(pointer);
            Marshal.FreeHGlobal(pointer);
        });
        return pointer;
    }

    public void Dispose() => _cleanup.ForEach(c => c());
}
