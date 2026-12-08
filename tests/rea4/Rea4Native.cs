using System;
using System.Runtime.InteropServices;
using System.Text;

// Sharnou-owned AMD64 interop declarations, checked against accepted REA.3 ABI evidence.
public static class Rea4NativeMethods
{
    public const uint LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800;

    [DllImport("kernel32.dll", EntryPoint="LoadLibraryExW", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern IntPtr LoadLibraryExW(string fileName, IntPtr fileHandle, uint flags);

    [DllImport("kernel32.dll", EntryPoint="GetProcAddress", CharSet=CharSet.Ansi, SetLastError=true)]
    public static extern IntPtr GetProcAddress(IntPtr module, string procedureName);

    [DllImport("kernel32.dll", EntryPoint="FreeLibrary", SetLastError=true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool FreeLibrary(IntPtr module);

    [DllImport("kernel32.dll", EntryPoint="GetModuleFileNameW", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern uint GetModuleFileNameW(IntPtr module, StringBuilder fileName, int size);
}

[UnmanagedFunctionPointer(CallingConvention.StdCall)]
public delegate int Rea4D3DCompileFn(
    IntPtr pSrcData, UIntPtr SrcDataSize, IntPtr pSourceName, IntPtr pDefines,
    IntPtr pInclude, IntPtr pEntrypoint, IntPtr pTarget, uint Flags1, uint Flags2,
    out IntPtr ppCode, out IntPtr ppErrorMsgs);

[UnmanagedFunctionPointer(CallingConvention.StdCall)]
public delegate IntPtr Rea4BlobGetBufferPointerFn(IntPtr self);
[UnmanagedFunctionPointer(CallingConvention.StdCall)]
public delegate UIntPtr Rea4BlobGetBufferSizeFn(IntPtr self);
[UnmanagedFunctionPointer(CallingConvention.StdCall)]
public delegate uint Rea4BlobReleaseFn(IntPtr self);
