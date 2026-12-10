#requires -Version 5.1
# DLL names native code loads at run time: the string a LoadLibrary call gets, read from the image.
#
# The import tables name the DLLs the loader binds by itself. A name passed to LoadLibrary stands in no
# table. The C runtime imports LoadLibraryExW, so nearly every native image has that import, and DLL
# names in the data are also used with GetModuleHandle, in messages and in block lists. The two facts
# side by side say nothing. What counts here is the call:
#
#   x64  lea rcx,[rip+name] ... call [rip+slot]     the first argument is in rcx, the flags in r8d
#   x86  push offset name ... call [slot]           or mov [esp],offset name
#
# slot is the import address table entry of LoadLibraryA / W / ExA / ExW, also reached through a jump
# stub (jmp [slot]). Every byte between the two instructions has to decode, with no other call and no
# other write to the argument. Both addresses are exact, so a chance match is out of the question.
#
# NOT SEEN: a name built at run time or kept in a table, a call through a register other than one the
# slot was loaded into (and there only a name that says .dll), LoadLibrary looked up with GetProcAddress,
# LdrLoadDll, ARM64 code, packed images.
# That a call is in the image does not show that it runs.
#
# Reads the sections of the file and nothing else: no overlay (the payload of an installer) and, for
# names without a call, no resources.

# A file whose sections end after this many bytes is not read.
$script:TcpkLoadSiteMaxBytes = 268435456
# Names without a call kept per file.
$script:TcpkLoadSiteMaxNames = 2000

# Windows PowerShell compiles this as C# 5 against mscorlib, System.dll and its own assembly only. HashSet
# and Linq are in System.Core.dll and are not found there.
$script:TcpkLoadSiteSource = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Tcpk
{
    public class NativeLoadSite
    {
        public string Name;      // as in the image
        public string Function;  // LoadLibraryA, LoadLibraryW, LoadLibraryExA or LoadLibraryExW
        public int Flags;        // dwFlags, 0 for the two without that argument, -1 when not recovered
        public long Rva;         // of the call
    }

    public class NativeLoadScan
    {
        public string Error = "";          // why the file was not read: not-pe, too-large, truncated
        public bool CodeRead;              // x86 or x64
        public bool ImportsLoader;         // a LoadLibrary function is in the import table
        public int OpenCalls;              // calls whose name is not a literal
        public bool NamesDefaultDirs;      // the text SetDefaultDllDirectories (import or GetProcAddress), not the C runtime's
        public bool NamesCapped;
        public List<NativeLoadSite> Sites = new List<NativeLoadSite>();
        public List<string> Names = new List<string>();   // <name>.dll strings, with or without a call
    }

    public class NativeLoadReader
    {
        private byte[] d;
        private bool is64;
        private ulong imageBase;
        private int count;
        private uint[] va, size, raw, chars;

        public static NativeLoadScan Scan(string path, long maxBytes, int maxNames)
        {
            NativeLoadReader r = new NativeLoadReader();
            NativeLoadScan s = new NativeLoadScan();
            r.Run(path, maxBytes, maxNames, s);
            return s;
        }

        private static ushort U16(byte[] b, int o) { return BitConverter.ToUInt16(b, o); }
        private static uint U32(byte[] b, int o) { return BitConverter.ToUInt32(b, o); }

        private static int Fill(Stream f, byte[] b, int n)
        {
            int got = 0;
            while (got < n)
            {
                int k = f.Read(b, got, n - got);
                if (k <= 0) break;
                got += k;
            }
            return got;
        }

        private void Run(string path, long maxBytes, int maxNames, NativeLoadScan s)
        {
            uint importRva, rsrcRva, rsrcSize;
            int machine;
            using (FileStream f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                byte[] h = new byte[(int)Math.Min(65536L, f.Length)];
                if (Fill(f, h, h.Length) < 256 || h[0] != 0x4D || h[1] != 0x5A) { s.Error = "not-pe"; return; }
                uint pe = U32(h, 0x3C);
                if (pe > (uint)h.Length - 256 || U32(h, (int)pe) != 0x4550) { s.Error = "not-pe"; return; }
                int o = (int)pe;
                machine = U16(h, o + 4);
                int n = U16(h, o + 6);
                int opt = o + 24;
                int optSize = U16(h, o + 20);
                int magic = U16(h, opt);
                if (magic != 0x10B && magic != 0x20B) { s.Error = "not-pe"; return; }
                is64 = (magic == 0x20B);
                imageBase = is64 ? BitConverter.ToUInt64(h, opt + 24) : U32(h, opt + 28);
                uint dirs = U32(h, opt + (is64 ? 108 : 92));
                int dd = opt + (is64 ? 112 : 96);
                importRva = dirs > 1 ? U32(h, dd + 8) : 0;
                rsrcRva = dirs > 2 ? U32(h, dd + 16) : 0;
                rsrcSize = dirs > 2 ? U32(h, dd + 20) : 0;
                va = new uint[n]; size = new uint[n]; raw = new uint[n]; chars = new uint[n];
                long end = 0;
                for (int i = 0; i < n; i++)
                {
                    int q = opt + optSize + i * 40;
                    if (q + 40 > h.Length) break;
                    uint rs = U32(h, q + 16);
                    raw[count] = U32(h, q + 20);
                    if (rs == 0 || raw[count] == 0 || raw[count] >= f.Length) continue;
                    va[count] = U32(h, q + 12);
                    size[count] = (uint)Math.Min((long)rs, f.Length - raw[count]);
                    chars[count] = U32(h, q + 36);
                    end = Math.Max(end, (long)raw[count] + size[count]);
                    count++;
                }
                if (end > maxBytes) { s.Error = "too-large"; return; }
                d = new byte[(int)end];
                f.Position = 0;
                if (Fill(f, d, d.Length) < d.Length) { s.Error = "truncated"; return; }
            }

            Dictionary<uint, string> slots = ReadSlots(importRva);
            s.ImportsLoader = slots.Count > 0;
            CollectNames(rsrcRva, rsrcSize, maxNames, s);
            s.CodeRead = (machine == 0x14C || machine == 0x8664);
            if (s.CodeRead && slots.Count > 0) FindCalls(slots, s);
        }

        private int Off(long rva)
        {
            for (int i = 0; i < count; i++)
                if (rva >= va[i] && rva < (long)va[i] + size[i]) return (int)(raw[i] + (rva - va[i]));
            return -1;
        }

        // Text at an RVA, null when it is not a terminated run of 1 to 260 printable characters.
        private string Text(long rva, bool wide)
        {
            int o = Off(rva);
            if (o < 0) return null;
            int step = wide ? 2 : 1;
            StringBuilder b = new StringBuilder();
            for (int i = o; i + step <= d.Length && b.Length <= 260; i += step)
            {
                int c = wide ? U16(d, i) : d[i];
                if (c == 0) return b.Length > 0 ? b.ToString() : null;
                if (c < 0x20 || c > 0x7E) return null;
                b.Append((char)c);
            }
            return null;
        }

        // Import address table entry (RVA) -> LoadLibrary function. Only the DLLs that have the
        // function: the same name exported by another DLL is that DLL's own.
        private Dictionary<uint, string> ReadSlots(uint importRva)
        {
            Dictionary<uint, string> slots = new Dictionary<uint, string>();
            if (importRva == 0) return slots;
            int width = is64 ? 8 : 4;
            for (int i = 0; i < 1000; i++)
            {
                int o = Off((long)importRva + i * 20);
                if (o < 0 || o + 20 > d.Length) break;
                uint names = U32(d, o), bound = U32(d, o + 4), dllRva = U32(d, o + 12), first = U32(d, o + 16);
                if (dllRva == 0) break;
                string dll = Text(dllRva, false);
                if (dll == null) continue;
                dll = dll.ToLowerInvariant();
                if (dll != "kernel32.dll" && dll != "kernelbase.dll" && !dll.StartsWith("api-ms-win-core-", StringComparison.Ordinal)) continue;
                if (names == 0) { if (bound != 0) continue; names = first; }
                for (int k = 0; k < 16384; k++)
                {
                    int t = Off((long)names + k * width);
                    if (t < 0 || t + width > d.Length) break;
                    ulong v = is64 ? BitConverter.ToUInt64(d, t) : U32(d, t);
                    if (v == 0) break;
                    if (v > 0x7FFFFFFF) continue;
                    string fn = Text((long)v + 2, false);
                    if (fn == "LoadLibraryA" || fn == "LoadLibraryW" || fn == "LoadLibraryExA" || fn == "LoadLibraryExW")
                        slots[first + (uint)(k * width)] = fn;
                }
            }
            return slots;
        }

        private static bool NameByte(int c)
        {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '+';
        }

        // The C runtime of Visual Studio 2013 looks up a table of functions by name. The next one after
        // SetDefaultDllDirectories is EnumSystemLocalesEx. It never calls the first, so its copy of the
        // text says nothing about the program.
        private bool IsCrtTable(int p, int to)
        {
            int pad = 0;
            while (p < to && pad < 16 && (d[p] == 0 || d[p] == 0x90)) { p++; pad++; }
            const string next = "EnumSystemLocalesEx";
            if (p + next.Length > to) return false;
            for (int i = 0; i < next.Length; i++) if (d[p + i] != next[i]) return false;
            return true;
        }

        // Every whole string of the form <name>.dll, narrow and wide, outside the resources.
        private void CollectNames(uint rsrcRva, uint rsrcSize, int maxNames, NativeLoadScan s)
        {
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            byte[] search = Encoding.ASCII.GetBytes("SetDefaultDllDirectories\0");
            for (int i = 0; i < count; i++)
            {
                if (rsrcRva != 0 && va[i] >= rsrcRva && va[i] < (long)rsrcRva + rsrcSize) continue;
                int from = (int)raw[i], to = (int)(raw[i] + size[i]);
                // A section that starts before the resources is read up to them.
                if (rsrcRva > va[i] && rsrcRva < (long)va[i] + size[i]) to = (int)(raw[i] + (rsrcRva - va[i]));
                for (int p = from; p + 4 < to; p++)
                {
                    if (d[p] == 'S' && !s.NamesDefaultDirs && p + search.Length <= to)
                    {
                        int m = 1;
                        while (m < search.Length && d[p + m] == search[m]) m++;
                        if (m == search.Length && !IsCrtTable(p + m, to)) s.NamesDefaultDirs = true;
                    }
                    if (d[p] != '.') continue;
                    int step = 0;
                    if ((d[p + 1] | 0x20) == 'd' && (d[p + 2] | 0x20) == 'l' && (d[p + 3] | 0x20) == 'l' && d[p + 4] == 0) step = 1;
                    else if (p + 10 <= to && d[p + 1] == 0 && (d[p + 2] | 0x20) == 'd' && d[p + 3] == 0 && (d[p + 4] | 0x20) == 'l' && d[p + 5] == 0 &&
                        (d[p + 6] | 0x20) == 'l' && d[p + 7] == 0 && d[p + 8] == 0 && d[p + 9] == 0) step = 2;
                    if (step == 0) continue;
                    int b = p;
                    while (b - step >= from && NameByte(d[b - step]) && (step == 1 || d[b - 1] == 0)) b -= step;
                    int len = (p - b) / step;
                    if (len < 1 || len > 64) continue;
                    if (b - step >= from && (d[b - step] != 0 || (step == 2 && d[b - 1] != 0))) continue;
                    StringBuilder t = new StringBuilder();
                    for (int q = b; q < p; q += step) t.Append((char)d[q]);
                    t.Append(".dll");
                    if (seen.ContainsKey(t.ToString())) continue;
                    seen[t.ToString()] = true;
                    if (s.Names.Count >= maxNames) { s.NamesCapped = true; continue; }
                    s.Names.Add(t.ToString());
                }
            }
        }

        // ---- code ----------------------------------------------------------------------------

        // One decoded instruction. Only what compilers put between an argument and its call is known;
        // anything else ends the walk.
        private int len;        // 0: not decoded
        private int dest;       // general register it writes, -1 for none
        private bool leaves;    // call, return or jump: what comes next is not reached with the arguments
        private bool stack;     // moves the stack pointer

        private void Decode(int p, int end)
        {
            len = 0; dest = -1; leaves = false; stack = false;
            int s = p, rex = 0;
            bool wide16 = false;
            while (p < end && (d[p] == 0x66 || d[p] == 0xF2 || d[p] == 0xF3)) { if (d[p] == 0x66) wide16 = true; p++; }
            if (is64 && p < end && (d[p] & 0xF0) == 0x40) { rex = d[p]; p++; }
            if (p >= end) return;
            int op = d[p++], imm = 0, word = wide16 ? 2 : 4;
            int rexR = (rex & 4) != 0 ? 8 : 0, rexB = (rex & 1) != 0 ? 8 : 0;
            bool modrm = false;
            int writes = 0;     // 1: the reg field, 2: the r/m field
            if (op < 0x40 && (op & 7) < 6)
            {
                bool cmp = (op & 0x38) == 0x38;
                if ((op & 7) == 4) { imm = 1; if (!cmp) dest = 0; }
                else if ((op & 7) == 5) { imm = word; if (!cmp) dest = 0; }
                else { modrm = true; if (!cmp) writes = (op & 2) != 0 ? 1 : 2; }
            }
            else if (op >= 0x40 && op < 0x50) { dest = op & 7; if (dest == 4) return; }
            else if (op >= 0x50 && op < 0x58) stack = true;
            else if (op >= 0x58 && op < 0x60) { stack = true; dest = (op & 7) + rexB; }
            else if (op == 0x63 && is64) { modrm = true; writes = 1; }
            else if (op == 0x68) { stack = true; imm = word; }
            else if (op == 0x6A) { stack = true; imm = 1; }
            else if (op >= 0x70 && op < 0x80) imm = 1;
            else if (op == 0x80 || op == 0x83 || op == 0x81)
            {
                modrm = true; imm = op == 0x81 ? word : 1;
                if (p < end && (d[p] & 0x38) != 0x38) writes = 2;
            }
            else if (op == 0x84 || op == 0x85) modrm = true;
            else if (op == 0x88 || op == 0x89) { modrm = true; writes = 2; }
            else if (op == 0x8A || op == 0x8B || op == 0x8D) { modrm = true; writes = 1; }
            else if (op == 0x90) { }
            else if (op == 0x99) dest = 2;
            else if (op == 0xA1 && !is64) { dest = 0; imm = 4; }
            else if (op == 0xA3 && !is64) imm = 4;
            else if (op == 0xA8) imm = 1;
            else if (op == 0xA9) imm = word;
            else if (op >= 0xB0 && op < 0xB8) { dest = (op & 7) + rexB; if (rex == 0) dest &= 3; imm = 1; }
            else if (op >= 0xB8 && op < 0xC0) { dest = (op & 7) + rexB; imm = (rex & 8) != 0 ? 8 : word; }
            else if (op == 0xC0 || op == 0xC1) { modrm = true; writes = 2; imm = 1; }
            else if (op >= 0xD0 && op < 0xD4) { modrm = true; writes = 2; }
            else if (op == 0xC6) { modrm = true; writes = 2; imm = 1; }
            else if (op == 0xC7) { modrm = true; writes = 2; imm = word; }
            else if (op == 0xE8 || op == 0xE9 || op == 0xEB || op == 0xC3 || op == 0xC2 || op == 0xCC) { leaves = true; return; }
            else if (op == 0xFF)
            {
                if (p >= end) return;
                int x = (d[p] >> 3) & 7;
                if (x >= 2 && x <= 5) { leaves = true; return; }
                modrm = true;
                if (x < 2) writes = 2; else stack = true;
            }
            else if (op == 0x0F)
            {
                if (p >= end) return;
                op = d[p++];
                if (op >= 0x80 && op < 0x90) imm = 4;
                else if (op >= 0x40 && op < 0x50) { modrm = true; writes = 1; }
                else if (op == 0xB6 || op == 0xB7 || op == 0xBE || op == 0xBF || op == 0xAF) { modrm = true; writes = 1; }
                else if (op >= 0x90 && op < 0xA0) { modrm = true; writes = 2; }
                else if (op == 0x10 || op == 0x11 || op == 0x1F || op == 0x28 || op == 0x29 || op == 0x57 || op == 0x6F || op == 0x7F) modrm = true;
                else return;
            }
            else return;
            if (modrm)
            {
                if (p >= end) return;
                int m = d[p++], mod = m >> 6, rm = m & 7;
                if (writes == 1) dest = ((m >> 3) & 7) + rexR;
                else if (writes == 2 && mod == 3) dest = rm + rexB;
                if (mod != 3)
                {
                    if (rm == 4) { if (p >= end) return; if (mod == 0 && (d[p] & 7) == 5) p += 4; p++; }
                    else if (mod == 0 && rm == 5) p += 4;
                    if (mod == 1) p += 1; else if (mod == 2) p += 4;
                }
                if (dest == 4) return;
            }
            p += imm;
            if (p <= end) len = p - s;
        }

        // Does the code from p get to the call at c with register keep untouched (-1: none) and, with
        // flat, the stack pointer where it is?
        private bool Reaches(int p, int c, int keep, bool flat)
        {
            while (p < c)
            {
                Decode(p, c);
                if (len == 0 || leaves || (keep >= 0 && dest == keep) || (flat && stack)) return false;
                p += len;
            }
            return p == c;
        }

        private const int Window = 96;

        private void FindCalls(Dictionary<uint, string> slots, NativeLoadScan s)
        {
            Dictionary<uint, string> stubs = new Dictionary<uint, string>();
            for (int pass = 0; pass < 2; pass++)
                for (int i = 0; i < count; i++)
                {
                    if ((chars[i] & 0x20000000) == 0) continue;
                    int from = (int)raw[i], to = (int)(raw[i] + size[i]);
                    long shift = (long)va[i] - raw[i];
                    string[] held = new string[16];    // register -> function loaded into it from a slot
                    int[] heldAt = new int[16];
                    for (int p = from; p + 6 <= to; p++)
                    {
                        long rva = p + shift;
                        string fn = null;
                        if (d[p] == 0xFF && (d[p + 1] == 0x15 || d[p + 1] == 0x25))
                        {
                            if (!slots.TryGetValue(Target(rva + 6, p + 2), out fn)) continue;
                            bool rexW = is64 && p > from && d[p - 1] == 0x48;
                            if (pass == 0)
                            {
                                if (d[p + 1] == 0x25) { stubs[(uint)rva] = fn; if (rexW) stubs[(uint)rva - 1] = fn; }
                                continue;
                            }
                            int at = rexW ? p - 1 : p;
                            bool hit = Site(at, from, shift, fn, false, s);
                            if (!hit && d[p + 1] == 0x15) s.OpenCalls++;
                        }
                        else if (pass == 0) continue;
                        else if (d[p] == 0xE8 && stubs.Count > 0)
                        {
                            if (!stubs.TryGetValue((uint)(rva + 5 + BitConverter.ToInt32(d, p + 1)), out fn)) continue;
                            if (!Site(p, from, shift, fn, false, s)) s.OpenCalls++;
                        }
                        else if (d[p] == 0x8B && (d[p + 1] & 0xC7) == 5 && (!is64 || (p > from && (d[p - 1] & 0xF8) == 0x48)))
                        {
                            // mov reg,[address]: where compilers keep a function they call more than once.
                            int r = ((d[p + 1] >> 3) & 7) + (is64 && (d[p - 1] & 4) != 0 ? 8 : 0);
                            slots.TryGetValue(Target(rva + 6, p + 2), out held[r]);
                            heldAt[r] = p + 6;
                        }
                        else if (!is64 && d[p] == 0xA1)
                        {
                            slots.TryGetValue(Target(0, p + 1), out held[0]);
                            heldAt[0] = p + 5;
                        }
                        else if (d[p] == 0xFF && d[p + 1] >= 0xD0 && d[p + 1] < 0xD8)
                        {
                            bool rexB = is64 && p > from && d[p - 1] == 0x41;
                            int r = (d[p + 1] & 7) + (rexB ? 8 : 0), at = rexB ? p - 1 : p;
                            if (held[r] == null || at - heldAt[r] > 2048) continue;
                            // A call changes eax, ecx and edx, on x64 r8 to r11 too. The others keep their value.
                            if ((r < 3 || (r > 7 && r < 12)) && !Reaches(heldAt[r], at, r, false)) continue;
                            if (!Site(at, from, shift, held[r], true, s)) s.OpenCalls++;
                        }
                    }
                }
        }

        // The address an indirect call or jump names, as RVA.
        private uint Target(long next, int at)
        {
            if (is64) return (uint)(next + BitConverter.ToInt32(d, at));
            return (uint)(U32(d, at) - imageBase);
        }

        // The arguments of the call at c. shift: what turns a file offset of this section into an RVA.
        private bool Site(int c, int from, long shift, string fn, bool viaReg, NativeLoadScan s)
        {
            bool wide = fn[fn.Length - 1] == 'W', ex = fn.StartsWith("LoadLibraryEx", StringComparison.Ordinal);
            int low = Math.Max(from, c - Window), flags = 0;
            string name = null;
            if (is64)
            {
                for (int k = c - 7; k >= low && name == null; k--)
                {
                    if (d[k] != 0x48 || d[k + 1] != 0x8D || d[k + 2] != 0x0D || !Reaches(k + 7, c, 1, false)) continue;
                    name = Text(k + shift + 7 + BitConverter.ToInt32(d, k + 3), wide);
                }
                if (name != null && ex) flags = Flags64(c, low);
            }
            else
            {
                for (int k = c - 5; k >= low && name == null; k--)
                {
                    if (d[k] == 0x68 && Reaches(k + 5, c, -1, true))
                    {
                        name = Text((long)U32(d, k + 1) - (long)imageBase, wide);
                        if (name != null && ex) flags = PushedFlags(k, from);
                    }
                    else if (d[k] == 0xC7 && d[k + 1] == 0x04 && d[k + 2] == 0x24 && k + 7 <= c && Reaches(k + 7, c, -1, true))
                    {
                        name = Text((long)U32(d, k + 3) - (long)imageBase, wide);
                        if (name != null && ex) flags = StoredFlags(c, low);
                    }
                }
            }
            // What a register holds is followed byte by byte and not along the code, so the string has to
            // look like a DLL as well.
            if (name == null || (viaReg && name.IndexOf(".dll", StringComparison.OrdinalIgnoreCase) < 1)) return false;
            NativeLoadSite x = new NativeLoadSite();
            x.Name = name; x.Function = fn; x.Flags = flags; x.Rva = c + shift;
            s.Sites.Add(x);
            return true;
        }

        // r8d at the call. hFile (rdx) has to be NULL, so a value made from edx is known too.
        private int Flags64(int c, int low)
        {
            for (int k = c - 3; k >= low; k--)
            {
                int v = -1, n = 0;
                if (d[k] == 0x41 && d[k + 1] == 0xB8 && k + 6 <= c) { v = BitConverter.ToInt32(d, k + 2); n = 6; }
                else if ((d[k] == 0x45 || d[k] == 0x4D) && (d[k + 1] == 0x33 || d[k + 1] == 0x31) && d[k + 2] == 0xC0) { v = 0; n = 3; }
                else if (d[k] == 0x44 && d[k + 1] == 0x8D && d[k + 2] == 0x42 && k + 4 <= c && Reaches(k + 4, c, 2, false)) { v = (sbyte)d[k + 3]; n = 4; }
                else if (d[k] == 0x44 && d[k + 1] == 0x8B && d[k + 2] == 0xC2 && Reaches(k + 3, c, 2, false)) { v = 0; n = 3; }
                if (n > 0 && v >= 0 && v <= 0xFFFF && Reaches(k + n, c, 8, false)) return v;
            }
            return -1;
        }

        // The two pushes before the push of the name at k: hFile, which has to be NULL, and before it the
        // flags.
        private int PushedFlags(int k, int from)
        {
            int p = k, reg = -1;
            if (p - 2 >= from && d[p - 2] == 0x6A && d[p - 1] == 0) p -= 2;
            else if (p - 1 >= from && d[p - 1] >= 0x50 && d[p - 1] < 0x58) { reg = d[p - 1]; p -= 1; }
            else return -1;
            if (p - 5 >= from && d[p - 5] == 0x68 && U32(d, p - 4) <= 0xFFFF) return (int)U32(d, p - 4);
            if (p - 2 >= from && d[p - 2] == 0x6A && d[p - 1] < 0x80) return d[p - 1];
            if (reg >= 0 && p - 1 >= from && d[p - 1] == reg) return 0;
            return -1;
        }

        // mov dword ptr [esp+8],flags
        private int StoredFlags(int c, int low)
        {
            for (int k = c - 8; k >= low; k--)
                if (d[k] == 0xC7 && d[k + 1] == 0x44 && d[k + 2] == 0x24 && d[k + 3] == 0x08 && U32(d, k + 4) <= 0xFFFF && Reaches(k + 8, c, -1, true))
                    return (int)U32(d, k + 4);
            return -1;
        }
    }
}
'@

# Compiles the reader on first use. $false when this host cannot (no compiler, constrained language).
function Initialize-TcpkLoadSiteReader {
    [CmdletBinding()] param()
    if ('Tcpk.NativeLoadReader' -as [type]) { return $true }
    try {
        Add-Type -TypeDefinition $script:TcpkLoadSiteSource -Language CSharp -ErrorAction Stop
        return $true
    } catch {
        Write-Verbose "native load sites: reader not available: $($_.Exception.Message)"
        return $false
    }
}

# The LoadLibrary calls and DLL names of one image. Never throws. Returns [pscustomobject]@{ Read; Why;
# CodeRead; ImportsLoader; OpenCalls; NamesDefaultDirs; NamesCapped; Calls; Names }.
#   Read=$false      nothing is known about the file. Why: reader-unavailable, not-pe, too-large,
#                    truncated or the error text
#   CodeRead         $false for a processor other than x86 and x64: Calls is empty and says nothing
#   ImportsLoader    a LoadLibrary function is in the import table
#   OpenCalls        calls whose name is not a literal
#   NamesDefaultDirs the image holds the text SetDefaultDllDirectories, as an import or for GetProcAddress.
#                    The copy in the function table of the C runtime does not count
#   Calls            one record per literal: { Name; Kind; Reach; Function; Flags; Rva }
#   Names            every <name>.dll string in the data, called or not
# The file is the target's, so nothing is kept between two calls.
function Get-TcpkNativeLoadSites {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $r = [pscustomobject]@{
        Read = $false; Why = ''; CodeRead = $false; ImportsLoader = $false; OpenCalls = 0
        NamesDefaultDirs = $false; NamesCapped = $false; Calls = @(); Names = @()
    }
    if (-not (Initialize-TcpkLoadSiteReader)) { $r.Why = 'reader-unavailable'; return $r }
    $s = $null
    try { $s = [Tcpk.NativeLoadReader]::Scan($Path, [long]$script:TcpkLoadSiteMaxBytes, [int]$script:TcpkLoadSiteMaxNames) }
    catch {
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        $r.Why = $e.Message
        return $r
    }
    if ($s.Error) { $r.Why = $s.Error; return $r }
    $r.Read = $true
    foreach ($n in 'CodeRead', 'ImportsLoader', 'OpenCalls', 'NamesDefaultDirs', 'NamesCapped') { $r.$n = $s.$n }
    $r.Names = $s.Names.ToArray()
    # A name loaded twice is kept once, with the call that searches furthest.
    $rank = @{ 'search' = 5; 'app-dir' = 4; 'unknown' = 3; 'closed' = 2; 'signed-only' = 1; 'no-code' = 0 }
    $best = [ordered]@{}
    foreach ($x in $s.Sites) {
        $c = [pscustomobject]@{ Name = $x.Name.Trim(); Kind = ''; Reach = (Get-TcpkLoadFlagReach -Flags $x.Flags); Function = $x.Function; Flags = $x.Flags; Rva = $x.Rva }
        if (-not $c.Name) { continue }
        $c.Kind = Get-TcpkLoadNameKind -Name $c.Name
        $k = $c.Name.ToLowerInvariant()
        if ($best.Contains($k) -and $rank[$best[$k].Reach] -ge $rank[$c.Reach]) { continue }
        $best[$k] = $c
    }
    $r.Calls = @($best.Values)
    return $r
}

# Where LoadLibrary looks for a bare name, by its flags (documented for LoadLibraryEx; values from the
# SDK headers):
#   search       no LOAD_LIBRARY_SEARCH_* flag: the standard search, with the application directory, the
#                current directory and PATH. LOAD_WITH_ALTERED_SEARCH_PATH (0x8) is documented for full
#                paths only and changes nothing here
#   app-dir      APPLICATION_DIR (0x200) or DEFAULT_DIRS (0x1000): the application directory is searched,
#                the current directory and PATH are not
#   closed       other LOAD_LIBRARY_SEARCH_* flags: System32, or directories the process adds
#   signed-only  REQUIRE_SIGNED_TARGET (0x80): a file without a valid signature is refused
#   no-code      the file is mapped as data or without calling it: AS_DATAFILE (0x2), AS_IMAGE_RESOURCE
#                (0x20), AS_DATAFILE_EXCLUSIVE (0x40), DONT_RESOLVE_DLL_REFERENCES (0x1)
#   unknown      the flags were not recovered from the code (-1)
function Get-TcpkLoadFlagReach {
    param([int]$Flags)
    if ($Flags -lt 0) { return 'unknown' }
    if (($Flags -band 0x63) -ne 0) { return 'no-code' }
    if (($Flags -band 0x80) -ne 0) { return 'signed-only' }
    if (($Flags -band 0x1200) -ne 0) { return 'app-dir' }
    if (($Flags -band 0x4D00) -ne 0) { return 'closed' }
    return 'search'
}

# How a name given to LoadLibrary is looked for:
#   bare      a file name: searched for
#   relative  with a separator and no root: appended to the directories of the search
#   absolute  C:\...: only there
#   network   a share. Never opened
#   other     depends on the current directory or drive (.\x.dll, ..\x.dll, \x\y.dll, C:x.dll), or names
#             a drive that does not exist here
#   not-a-name  characters no file name has, or %: LoadLibrary expands no variable
function Get-TcpkLoadNameKind {
    param([Parameter(Mandatory)][string]$Name)
    if ($Name.IndexOfAny([char[]]@('%', '"', '<', '>', '|', '*')) -ge 0) { return 'not-a-name' }
    if ($Name.StartsWith('\\') -or $Name.StartsWith('//')) {
        if ((Get-TcpkPathLocality -Path $Name).IsNetwork) { return 'network' }
        return 'other'
    }
    if ($Name.IndexOf('?') -ge 0) { return 'not-a-name' }
    if ($Name.Length -gt 2 -and $Name[1] -eq ':' -and ($Name[2] -eq '\' -or $Name[2] -eq '/')) {
        $loc = Get-TcpkPathLocality -Path $Name
        if ($loc.IsNetwork) { return 'network' }
        if ($loc.Class -eq 'missing-drive') { return 'other' }
        return 'absolute'
    }
    if ($Name.IndexOf(':') -ge 0) { return 'other' }
    if ($Name.IndexOfAny([char[]]@('\', '/')) -lt 0) { return 'bare' }
    if ($Name.StartsWith('\') -or $Name.StartsWith('/') -or $Name.StartsWith('.')) { return 'other' }
    return 'relative'
}
