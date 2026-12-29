// --- Function: sub_140001000 ---
void *sub_140001000()
{
  return &unk_1400057C0;
}


// --- Function: sub_140001010 ---
void *sub_140001010()
{
  return &unk_140005660;
}


// --- Function: sub_140001020 ---
int sub_140001020(char *Format, ...)
{
  FILE *v2; // rbx
  unsigned __int64 *v3; // rax
  va_list va; // [rsp+58h] [rbp+10h] BYREF

  va_start(va, Format);
  v2 = _acrt_iob_func(1u);
  v3 = (unsigned __int64 *)sub_140001000();
  return _stdio_common_vfprintf(*v3, v2, Format, 0i64, va);
}


// --- Function: sub_140001080 ---
int sub_140001080(char *Format, ...)
{
  FILE *v2; // rbx
  _QWORD *v3; // rax
  va_list va; // [rsp+58h] [rbp+10h] BYREF

  va_start(va, Format);
  v2 = _acrt_iob_func(0);
  v3 = sub_140001010();
  return _stdio_common_vfscanf(*v3 | 1i64, v2, Format, 0i64, va);
}


// --- Function: sub_1400010E0 ---
__int64 sub_1400010E0()
{
  unsigned int v0; // ebx
  HANDLE CurrentProcess; // rax
  HANDLE v2; // rax
  __int64 v4; // [rsp+30h] [rbp-28h] BYREF
  int v5; // [rsp+38h] [rbp-20h] BYREF

  if ( !IsDebuggerPresent() )
  {
    if ( !qword_140005750 )
      return 0i64;
    v0 = 0;
    v4 = 0i64;
    CurrentProcess = GetCurrentProcess();
    if ( (int)qword_140005750(CurrentProcess, 7i64, &v4, 8i64, 0i64) < 0 || !v4 )
    {
      v5 = 0;
      v2 = GetCurrentProcess();
      if ( (int)qword_140005750(v2, 31i64, &v5, 4i64, 0i64) >= 0 )
      {
        LOBYTE(v0) = v5 == 0;
        return v0;
      }
      return 0i64;
    }
  }
  return 1i64;
}


// --- Function: StartAddress ---
void __fastcall __noreturn StartAddress(LPVOID lpThreadParameter)
{
  do
    Sleep(0x96u);
  while ( !(unsigned int)sub_1400010E0() );
  ExitProcess(1u);
}


// --- Function: sub_1400011F0 ---
__int64 __fastcall sub_1400011F0(__int64 a1, __int64 a2)
{
  return a2 ^ a1;
}


// --- Function: Handler ---
__int64 __fastcall Handler(struct _EXCEPTION_POINTERS *ExceptionInfo)
{
  PCONTEXT ContextRecord; // rax
  ULONG_PTR v3; // rcx
  unsigned int v4; // edi
  __int64 *i; // rax
  __int128 v7; // xmm6
  unsigned __int8 v8; // al
  char *v9; // rdx
  __int64 v10; // rbx
  unsigned __int8 v11; // al
  char *v12; // rdx
  unsigned __int8 v13; // al
  char *v14; // rdx
  __int128 *v15; // rbp
  ULONGLONG TickCount64; // rax
  __int64 v17; // r14
  __int64 v18; // rax
  PCONTEXT v19; // rax
  __int64 v20; // rdx
  __int128 v21; // [rsp+40h] [rbp-88h] BYREF
  DWORD BytesReturned; // [rsp+50h] [rbp-78h] BYREF
  int OutBuffer[2]; // [rsp+58h] [rbp-70h] BYREF
  __int64 v24; // [rsp+60h] [rbp-68h]
  __int64 v25; // [rsp+68h] [rbp-60h]
  __int64 v26; // [rsp+70h] [rbp-58h]
  __int64 v27; // [rsp+78h] [rbp-50h]
  __int128 v28; // [rsp+80h] [rbp-48h]

  if ( ExceptionInfo->ExceptionRecord->ExceptionCode != -1073741819 )
    return 0i64;
  if ( (unsigned int)sub_1400010E0() )
    goto LABEL_41;
  ContextRecord = ExceptionInfo->ContextRecord;
  if ( ContextRecord->Dr0
    || ContextRecord->Dr1
    || ContextRecord->Dr2
    || ContextRecord->Dr3
    || LOBYTE(ContextRecord->Dr7) )
  {
    goto LABEL_41;
  }
  v3 = ExceptionInfo->ExceptionRecord->NumberParameters < 2 ? 0i64 : ExceptionInfo->ExceptionRecord->ExceptionInformation[1];
  v4 = 0;
  for ( i = &qword_1400056D0; v3 != *i; ++i )
  {
    if ( ++v4 >= 3 )
      return 0i64;
  }
  v7 = 0i64;
  v21 = 0i64;
  if ( v4 )
  {
    if ( v4 == 1 )
    {
      v11 = byte_140005710;
      v12 = &byte_140005710;
      v10 = 0xCBF29CE484222325ui64;
      if ( byte_140005710 )
      {
        do
        {
          if ( v11 == 10 )
            break;
          ++v12;
          v10 = 0x100000001B3i64 * (v11 ^ (unsigned __int64)v10);
          v11 = *v12;
        }
        while ( *v12 );
      }
    }
    else
    {
      v13 = byte_140005690;
      v14 = &byte_140005690;
      v10 = 0xCBF29CE484222325ui64;
      if ( byte_140005690 )
      {
        do
        {
          if ( v13 == 10 )
            break;
          ++v14;
          v10 = 0x100000001B3i64 * (v13 ^ (unsigned __int64)v10);
          v13 = *v14;
        }
        while ( *v14 );
      }
    }
  }
  else
  {
    v8 = byte_140005780;
    v9 = &byte_140005780;
    v10 = 0xCBF29CE484222325ui64;
    if ( byte_140005780 )
    {
      do
      {
        if ( v8 == 10 )
          break;
        ++v9;
        v10 = 0x100000001B3i64 * (v8 ^ (unsigned __int64)v10);
        v8 = *v9;
      }
      while ( *v9 );
    }
  }
  BytesReturned = 0;
  v15 = &v21;
  if ( v4 != 1 )
    v15 = 0i64;
  TickCount64 = GetTickCount64();
  v27 = 0i64;
  v17 = ((unsigned __int64)v4 << 48) ^ __rdtsc() ^ TickCount64;
  OutBuffer[0] = v4;
  v24 = qword_140005768;
  v28 = 0i64;
  OutBuffer[1] = -404880606;
  v25 = v17;
  v26 = v10;
  if ( !DeviceIoControl(hDevice, 0x222000u, OutBuffer, 0x38u, OutBuffer, 0x38u, &BytesReturned, 0i64)
    || BytesReturned < 0x38 )
  {
    goto LABEL_41;
  }
  v18 = sub_1400011F0(v27, v17);
  if ( v15 )
  {
    *v15 = v28;
    v7 = v21;
  }
  if ( v18 == 204 )
LABEL_41:
    ExitProcess(1u);
  if ( v4 )
  {
    if ( v4 == 1 )
    {
      qword_1400056F8 = v18 ^ v10;
      xmmword_140005758 = v7;
    }
    else
    {
      qword_140005700 = v18 ^ v10;
    }
  }
  else
  {
    qword_1400056F0 = v18 ^ v10;
  }
  v19 = ExceptionInfo->ContextRecord;
  ++dword_140005708;
  v20 = qword_140005770;
  v19->Rsp &= 0xFFFFFFFFFFFFFFF0ui64;
  ExceptionInfo->ContextRecord->Rsp -= 8i64;
  ExceptionInfo->ContextRecord->Rip = qword_140005670[v4 + 1] ^ v20;
  return 0xFFFFFFFFi64;
}


// --- Function: sub_140001570 ---
void __noreturn sub_140001570()
{
  _BYTE *v0; // r8
  __int64 i; // rdx
  HANDLE ProcessHeap; // rax
  __int64 v3; // rdx
  __m128i v4; // xmm1
  __int64 v5; // rbx
  __int64 v6; // rcx
  __m128 v7; // xmm2
  __m128 v8; // xmm0
  __m128i v9; // [rsp+40h] [rbp-C0h] BYREF
  __m128i v10; // [rsp+50h] [rbp-B0h] BYREF
  char v11[32]; // [rsp+60h] [rbp-A0h]
  DWORD BytesReturned; // [rsp+80h] [rbp-80h] BYREF
  int OutBuffer[2]; // [rsp+88h] [rbp-78h] BYREF
  __int128 InBuffer[2]; // [rsp+90h] [rbp-70h] BYREF
  __m128i v15[2]; // [rsp+B0h] [rbp-50h] BYREF
  __m128i v16[2]; // [rsp+D0h] [rbp-30h] BYREF

  *((_QWORD *)&InBuffer[0] + 1) = qword_140005768;
  BytesReturned = 0;
  *(_QWORD *)&InBuffer[0] = 3890086690i64;
  if ( DeviceIoControl(hDevice, 0x222008u, InBuffer, 0x10u, OutBuffer, 8u, &BytesReturned, 0i64)
    && OutBuffer[0] == -404880606
    && OutBuffer[1] == 3
    && dword_140005708 == 3 )
  {
    if ( Handle )
    {
      RemoveVectoredExceptionHandler(Handle);
      Handle = 0i64;
    }
    sub_140001020("\n  >(.)__ >(.)__\n");
    sub_140001020("   (___/  (___/  quack.\n\n");
    sub_140001020("[*] The ducks ponder your words and offer this in return:\n");
    sub_140001020("> ");
    v0 = lpMem;
    if ( v15 > (__m128i *)((char *)lpMem + 15) || (char *)&v15[1].m128i_u64[1] + 7 < lpMem )
    {
      v15[1] = (__m128i)xmmword_140005758;
      v15[0] = *(__m128i *)lpMem;
    }
    else
    {
      for ( i = 0i64; i < 16; ++i )
      {
        v15[0].m128i_i8[i] = v15[0].m128i_i8[i + v0 - (_BYTE *)v15];
        v15[1].m128i_i8[i] = *((_BYTE *)&xmmword_140005758 + i);
      }
    }
    memset(v0, 0, 0x10ui64);
    ProcessHeap = GetProcessHeap();
    HeapFree(ProcessHeap, 0, lpMem);
    lpMem = 0i64;
    v11[3] = unk_1400056F3;
    v11[8] = unk_1400056F0;
    v11[0] = unk_1400056F0;
    v9.m128i_i64[1] = qword_1400056F8;
    v9.m128i_i64[0] = qword_1400056F8;
    *((_QWORD *)&InBuffer[0] + 1) = qword_140005700;
    *(_QWORD *)&InBuffer[0] = qword_140005700;
    v11[9] = unk_1400056F1;
    v11[1] = unk_1400056F1;
    v11[10] = unk_1400056F2;
    v11[2] = unk_1400056F2;
    v11[11] = unk_1400056F3;
    v11[4] = unk_1400056F4;
    v11[5] = unk_1400056F5;
    v11[6] = unk_1400056F6;
    v11[7] = unk_1400056F7;
    v11[16] = unk_1400056F0;
    v10.m128i_i64[0] = qword_1400056F8;
    *(_QWORD *)&InBuffer[1] = qword_140005700;
    v11[17] = unk_1400056F1;
    v11[18] = unk_1400056F2;
    v11[19] = unk_1400056F3;
    v11[24] = unk_1400056F0;
    v10.m128i_i64[1] = qword_1400056F8;
    *((_QWORD *)&InBuffer[1] + 1) = qword_140005700;
    v11[25] = unk_1400056F1;
    v11[26] = unk_1400056F2;
    v11[27] = unk_1400056F3;
    v11[12] = unk_1400056F4;
    v11[13] = unk_1400056F5;
    v11[14] = unk_1400056F6;
    v11[15] = unk_1400056F7;
    v11[20] = unk_1400056F4;
    v11[21] = unk_1400056F5;
    v11[22] = unk_1400056F6;
    v11[23] = unk_1400056F7;
    v11[28] = unk_1400056F4;
    v11[29] = unk_1400056F5;
    v11[30] = unk_1400056F6;
    v11[31] = unk_1400056F7;
    v3 = 15i64;
    v4 = (__m128i)_mm_xor_ps(
                    _mm_xor_ps(
                      (__m128)_mm_loadu_si128((const __m128i *)((char *)InBuffer + 1)),
                      (__m128)_mm_loadu_si128(v15)),
                    (__m128)_mm_loadu_si128((const __m128i *)&v15[0].m128i_i8[1]));
    v5 = 0i64;
    v16[0].m128i_i8[0] = qword_140005700 ^ v15[0].m128i_i8[0];
    *(__m128i *)((char *)v16 + 1) = v4;
    v6 = 0i64;
    do
    {
      v16[1].m128i_i8[v6 + 1] = v15[1].m128i_i8[v6] ^ v15[1].m128i_i8[v6 + 1] ^ *((_BYTE *)&InBuffer[1] + v6 + 1);
      ++v6;
      --v3;
    }
    while ( v3 );
    v7 = (__m128)_mm_loadu_si128(&v16[1]);
    v8 = (__m128)_mm_loadu_si128(&v10);
    InBuffer[0] = (__int128)_mm_xor_ps((__m128)_mm_loadu_si128(&v9), (__m128)_mm_loadu_si128(v16));
    InBuffer[1] = (__int128)_mm_xor_ps(v7, v8);
    do
    {
      putchar((unsigned __int8)v11[v5] ^ *((unsigned __int8 *)InBuffer + v5));
      ++v5;
    }
    while ( v5 < 32 );
    memset(&unk_1400056F0, 0, 0x18ui64);
    memset(v15, 0, sizeof(v15));
    memset(InBuffer, 0, sizeof(InBuffer));
    memset(v16, 0, sizeof(v16));
    sub_140001020("\n\n[+] You know what to do next.\n\nPress ENTER to exit...\n");
    getchar();
    getchar();
    ExitProcess(0);
  }
  ExitProcess(1u);
}


// --- Function: sub_140001B60 ---
__int64 sub_140001B60()
{
  __int64 result; // rax

  sub_140001020("\nHOOOONK-honk-quack?\n> ");
  sub_140001080("%63s", &byte_140005690);
  result = qword_1400056E0;
  *(_QWORD *)qword_1400056E0 = 0i64;
  return result;
}


// --- Function: sub_140001BA0 ---
__int64 sub_140001BA0()
{
  __int64 result; // rax

  sub_140001020("\nSqueak-squeak-quack?\n> ");
  sub_140001080("%63s", &byte_140005710);
  result = qword_1400056D8;
  *(_QWORD *)qword_1400056D8 = 0i64;
  return result;
}


// --- Function: sub_140001BE0 ---
__int64 sub_140001BE0()
{
  __int64 result; // rax

  sub_140001020("\nQwack-quackity-quack?\n> ");
  sub_140001080("%63s", &byte_140005780);
  result = qword_1400056D0;
  *(_QWORD *)qword_1400056D0 = 0i64;
  return result;
}


// --- Function: main ---
int __cdecl main(int argc, const char **argv, const char **envp)
{
  HMODULE ModuleHandleA; // rax
  HMODULE v4; // r11
  __int64 v5; // rax
  unsigned int *v6; // r9
  char *v7; // rsi
  unsigned int v8; // ebx
  char *v9; // rbp
  unsigned int v10; // er10
  const char *v11; // rdx
  char *v12; // rax
  char i; // cl
  unsigned __int64 v14; // rbx
  ULONGLONG v15; // rcx
  unsigned __int64 v16; // rax
  HMODULE v17; // rax
  HANDLE ProcessHeap; // rax
  __m128 *v19; // rax
  char *v20; // r8
  __m128 *v21; // rcx
  __int64 v22; // rdx
  char v23; // al
  __int64 v24; // rcx
  HANDLE Thread; // rax
  DWORD BytesReturned; // [rsp+40h] [rbp-28h] BYREF
  int OutBuffer[2]; // [rsp+48h] [rbp-20h] BYREF
  __int64 v29; // [rsp+50h] [rbp-18h]

  sub_140001020("=== Ducks Ping-Pong | V1T CTF 2026 ===\n\n", argv, envp);
  if ( IsDebuggerPresent() )
    goto LABEL_14;
  ModuleHandleA = GetModuleHandleA("ntdll.dll");
  v4 = ModuleHandleA;
  if ( ModuleHandleA
    && (v5 = *(unsigned int *)((char *)ModuleHandleA + *((int *)ModuleHandleA + 15) + 136), (_DWORD)v5)
    && (v6 = (unsigned int *)((char *)v4 + *(unsigned int *)((char *)v4 + v5 + 32)),
        v7 = (char *)v4 + *(unsigned int *)((char *)v4 + v5 + 36),
        v8 = *(_DWORD *)((char *)v4 + v5 + 24),
        v9 = (char *)v4 + *(unsigned int *)((char *)v4 + v5 + 28),
        v10 = 0,
        v8) )
  {
    while ( 1 )
    {
      v11 = "NtQueryInformationProcess";
      v12 = (char *)v4 + *v6;
      for ( i = *v12; i; ++v11 )
      {
        if ( !*v11 )
          break;
        if ( i != *v11 )
          break;
        i = *++v12;
      }
      if ( *v12 == *v11 )
        break;
      ++v10;
      ++v6;
      if ( v10 >= v8 )
        goto LABEL_15;
    }
    qword_140005750 = (__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD, _QWORD, _QWORD))((char *)v4
                                                                                     + *(unsigned int *)&v9[4 * *(unsigned __int16 *)&v7[2 * v10]]);
    if ( qword_140005750 && (unsigned int)sub_1400010E0() )
LABEL_14:
      ExitProcess(1u);
  }
  else
  {
LABEL_15:
    qword_140005750 = 0i64;
  }
  v14 = 0x9E3779B97F4A7C15ui64 * GetCurrentProcessId();
  v15 = v14 ^ GetTickCount64();
  v16 = __rdtsc();
  qword_140005770 = v15 ^ (((unsigned __int64)HIDWORD(v16) << 32) | (unsigned int)v16);
  v17 = GetModuleHandleA(0i64);
  qword_140005768 = (unsigned __int64)v17 ^ qword_140005770 ^ *(unsigned int *)((char *)v17 + *((int *)v17 + 15) + 28) ^ ((unsigned __int64)*(unsigned int *)((char *)v17 + *((int *)v17 + 15) + 88) << 17);
  ProcessHeap = GetProcessHeap();
  v19 = (__m128 *)HeapAlloc(ProcessHeap, 0, 0x10ui64);
  lpMem = v19;
  if ( !v19 )
    goto LABEL_14;
  if ( v19 > (__m128 *)((char *)&xmmword_1400034E0 + 15) || (char *)&v19->m128_u32[3] + 3 < (char *)&xmmword_1400034E0 )
  {
    *v19 = _mm_xor_ps(
             (__m128)_mm_load_si128((const __m128i *)&xmmword_1400034F0),
             (__m128)_mm_loadu_si128((const __m128i *)&xmmword_1400034E0));
  }
  else
  {
    v20 = (char *)((char *)&xmmword_1400034E0 - (char *)v19);
    v21 = v19;
    v22 = 16i64;
    do
    {
      v23 = v20[(_QWORD)v21];
      v21 = (__m128 *)((char *)v21 + 1);
      v21[-1].m128_i8[15] = v23 ^ 0x55;
      --v22;
    }
    while ( v22 );
  }
  v24 = qword_140005770 & 0xFF0;
  qword_1400056D0 = v24 + 16;
  qword_1400056D8 = v24 + 4112;
  qword_1400056E0 = v24 + 8208;
  hDevice = CreateFileA("\\\\.\\DucksKD", 0xC0000000, 0, 0i64, 3u, 0x80u, 0i64);
  if ( hDevice == (HANDLE)-1i64 )
  {
    sub_140001020("[-] Cannot open \\Device\\DucksKD\n");
    getchar();
  }
  else
  {
    sub_140001020("[+] Kernel link established. The pond is open.\n\n");
    v29 = qword_140005768;
    BytesReturned = 0;
    OutBuffer[1] = 0;
    OutBuffer[0] = -404880606;
    if ( !DeviceIoControl(hDevice, 0x222004u, OutBuffer, 0x10u, OutBuffer, 0x10u, &BytesReturned, 0i64) )
      goto LABEL_14;
    qword_140005670[0] = 0i64;
    qword_140005678 = (unsigned __int64)sub_140001BA0 ^ qword_140005770;
    qword_140005680 = (unsigned __int64)sub_140001B60 ^ qword_140005770;
    qword_140005688 = (unsigned __int64)sub_140001570 ^ qword_140005770;
    Thread = CreateThread(0i64, 0i64, (LPTHREAD_START_ROUTINE)StartAddress, 0i64, 0, 0i64);
    CloseHandle(Thread);
    if ( (unsigned int)sub_1400010E0() )
      goto LABEL_14;
    Handle = AddVectoredExceptionHandler(1u, (PVECTORED_EXCEPTION_HANDLER)Handler);
    sub_140001020("[*] Initiating quack sequence...\n");
    sub_140001BE0();
  }
  return 1;
}


// --- Function: sub_140002000 ---
__int64 __fastcall sub_140002000(__int64 a1)
{
  __int64 v1; // rcx
  __int64 result; // rax

  if ( a1 == _security_cookie )
  {
    v1 = __ROL8__(a1, 16);
    if ( !(_WORD)v1 )
      return result;
    a1 = __ROR8__(v1, 16);
  }
  return sub_1400022C8(a1);
}


// --- Function: sub_1400022C8 ---
__int64 __fastcall sub_1400022C8(DWORD64 a1)
{
  DWORD64 retaddr; // [rsp+38h] [rbp+0h]
  DWORD64 v3; // [rsp+40h] [rbp+8h] BYREF

  v3 = a1;
  if ( IsProcessorFeaturePresent(0x17u) )
    __fastfail(2u);
  capture_previous_context(&ContextRecord);
  ContextRecord.Rip = retaddr;
  ContextRecord.Rsp = (DWORD64)&v3;
  qword_140005090 = retaddr;
  ContextRecord.Rcx = v3;
  dword_140005080 = -1073740791;
  dword_140005084 = 1;
  dword_140005098 = 1;
  unk_1400050A0 = 2i64;
  return _raise_securityfailure((struct _EXCEPTION_POINTERS *)&ExceptionInfo);
}


// --- Function: sub_14000244C ---
char __fastcall sub_14000244C(int a1)
{
  if ( !a1 )
    byte_140005600 = 1;
  sub_140002A04();
  if ( !(unsigned __int8)((__int64 (*)(void))sub_140002724)() )
    return 0;
  if ( !(unsigned __int8)((__int64 (*)(void))sub_140002724)() )
  {
    sub_140002724(0i64);
    return 0;
  }
  return 1;
}


// --- Function: sub_140002650 ---
__int64 sub_140002650()
{
  uintptr_t v0; // rax
  __int64 result; // rax
  unsigned __int64 v2; // [rsp+20h] [rbp-10h] BYREF
  struct _FILETIME SystemTimeAsFileTime; // [rsp+40h] [rbp+10h] BYREF
  LARGE_INTEGER PerformanceCount; // [rsp+48h] [rbp+18h] BYREF

  v0 = _security_cookie;
  if ( _security_cookie == 0x2B992DDFA232i64 )
  {
    SystemTimeAsFileTime = 0i64;
    GetSystemTimeAsFileTime(&SystemTimeAsFileTime);
    v2 = (unsigned __int64)SystemTimeAsFileTime;
    v2 ^= GetCurrentThreadId();
    v2 ^= GetCurrentProcessId();
    QueryPerformanceCounter(&PerformanceCount);
    v0 = ((unsigned __int64)&v2 ^ v2 ^ PerformanceCount.QuadPart ^ ((unsigned __int64)PerformanceCount.LowPart << 32)) & 0xFFFFFFFFFFFFi64;
    if ( v0 == 0x2B992DDFA232i64 )
      v0 = 0x2B992DDFA233i64;
    _security_cookie = v0;
  }
  result = ~v0;
  qword_140005040 = result;
  return result;
}


// --- Function: UserMathErrorFunction ---
__int64 __fastcall UserMathErrorFunction(struct _exception *a1)
{
  return 0i64;
}


// --- Function: sub_140002714 ---
void sub_140002714()
{
  InitializeSListHead(&stru_140005640);
}


// --- Function: sub_140002724 ---
char sub_140002724()
{
  return 1;
}


// --- Function: _guard_check_icall_nop ---
void guard_check_icall_nop()
{
  ;
}


// --- Function: sub_140002754 ---
void *sub_140002754()
{
  return &unk_1400057D0;
}


// --- Function: sub_14000275C ---
void *sub_14000275C()
{
  return &unk_1400057C8;
}


// --- Function: sub_140002764 ---
void sub_140002764()
{
  dword_140005650 = 0;
}


// --- Function: sub_140002770 ---
void __fastcall sub_140002770(unsigned int a1)
{
  DWORD64 Rip; // rbx
  struct _IMAGE_RUNTIME_FUNCTION_ENTRY *v3; // rax
  BOOL v4; // ebx
  struct _EXCEPTION_POINTERS ExceptionInfo; // [rsp+40h] [rbp-C0h] BYREF
  _QWORD v6[20]; // [rsp+50h] [rbp-B0h] BYREF
  struct _CONTEXT ContextRecord; // [rsp+F0h] [rbp-10h] BYREF
  DWORD64 retaddr; // [rsp+5C8h] [rbp+4C8h]
  __int64 v9; // [rsp+5D0h] [rbp+4D0h] BYREF
  unsigned __int64 ImageBase; // [rsp+5D8h] [rbp+4D8h] BYREF
  unsigned __int64 EstablisherFrame; // [rsp+5E0h] [rbp+4E0h] BYREF
  PVOID HandlerData; // [rsp+5E8h] [rbp+4E8h] BYREF

  if ( IsProcessorFeaturePresent(0x17u) )
    __fastfail(a1);
  sub_140002764();
  memset(&ContextRecord, 0, sizeof(ContextRecord));
  RtlCaptureContext(&ContextRecord);
  Rip = ContextRecord.Rip;
  v3 = RtlLookupFunctionEntry(ContextRecord.Rip, &ImageBase, 0i64);
  if ( v3 )
    RtlVirtualUnwind(0, ImageBase, Rip, v3, &ContextRecord, &HandlerData, &EstablisherFrame, 0i64);
  ContextRecord.Rip = retaddr;
  ContextRecord.Rsp = (DWORD64)&v9;
  memset(v6, 0, 0x98ui64);
  v6[2] = retaddr;
  v6[0] = 0x140000015i64;
  v4 = IsDebuggerPresent();
  ExceptionInfo.ExceptionRecord = (PEXCEPTION_RECORD)v6;
  ExceptionInfo.ContextRecord = &ContextRecord;
  SetUnhandledExceptionFilter(0i64);
  if ( !UnhandledExceptionFilter(&ExceptionInfo) && !v4 )
    sub_140002764();
}


// --- Function: j_UserMathErrorFunction ---
// attributes: thunk
__int64 __fastcall j_UserMathErrorFunction(struct _exception *a1)
{
  return UserMathErrorFunction(a1);
}


// --- Function: sub_1400028C4 ---
bool sub_1400028C4()
{
  HMODULE ModuleHandleW; // rax
  __int64 v1; // rcx
  bool result; // al

  ModuleHandleW = GetModuleHandleW(0i64);
  result = ModuleHandleW
        && *(_WORD *)ModuleHandleW == 23117
        && (v1 = *((int *)ModuleHandleW + 15), *(_DWORD *)((char *)ModuleHandleW + v1) == 17744)
        && *(_WORD *)((char *)ModuleHandleW + v1 + 24) == 523
        && *(_DWORD *)((char *)ModuleHandleW + v1 + 132) > 0xEu
        && *(_DWORD *)((char *)ModuleHandleW + v1 + 248) != 0;
  return result;
}


// --- Function: sub_140002918 ---
LPTOP_LEVEL_EXCEPTION_FILTER sub_140002918()
{
  return SetUnhandledExceptionFilter((LPTOP_LEVEL_EXCEPTION_FILTER)sub_140002928);
}


// --- Function: sub_140002928 ---
__int64 __fastcall sub_140002928(_QWORD *a1)
{
  _DWORD *v1; // rbx
  int v3; // edx
  __int64 v5; // rbx

  v1 = (_DWORD *)*a1;
  if ( *(_DWORD *)*a1 == -529697949 && v1[6] == 4 )
  {
    v3 = v1[8];
    if ( v3 == 429065504 || (unsigned int)(v3 - 429065505) <= 1 || v3 == 26820608 )
    {
      *(_QWORD *)_current_exception() = v1;
      v5 = a1[1];
      *(_QWORD *)_current_exception_context() = v5;
      terminate();
      JUMPOUT(0x14000298Ai64);
    }
  }
  return 0i64;
}


// --- Function: sub_14000298C ---
void sub_14000298C()
{
  void (**i)(void); // rbx

  for ( i = qword_140003A70; i < qword_140003A70; ++i )
  {
    if ( *i )
      (*i)();
  }
}


// --- Function: sub_1400029C8 ---
void __fastcall sub_1400029C8()
{
  void (**i)(void); // rbx

  for ( i = &qword_140003A80; i < &qword_140003A80; ++i )
  {
    if ( *i )
      (*i)();
  }
}


// --- Function: sub_140002A04 ---
__int64 sub_140002A04()
{
  int v5; // ebp
  bool v7; // zf
  int v12; // edi
  int v13; // eax
  unsigned __int64 v14; // rax
  __int64 v15; // rcx
  int v16; // er8
  int v17; // er9
  int v18; // esi
  int v19; // er10
  unsigned int v20; // er11
  unsigned __int64 v36; // rax
  int v37; // eax
  unsigned __int64 v38; // rax
  __int64 v39; // rcx
  int v41; // [rsp+20h] [rbp+8h]

  _RAX = 0i64;
  __asm { cpuid }
  v5 = _RAX;
  _RAX = 1i64;
  v7 = ((unsigned int)_RBX ^ 0x756E6547 | (unsigned int)_RCX ^ 0x6C65746E | (unsigned int)_RDX ^ 0x49656E69) == 0;
  __asm { cpuid }
  v12 = _RCX;
  if ( v7
    && ((v13 = _RAX & 0xFFF3FF0, qword_140005060 = 0x8000i64, qword_140005068 = -1i64, v13 == 67264)
     || v13 == 132704
     || v13 == 132720
     || (v14 = (unsigned int)(v13 - 198224), (unsigned int)v14 <= 0x20) && (v15 = 0x100010001i64, _bittest64(&v15, v14))) )
  {
    v16 = dword_140005658 | 1;
    dword_140005658 |= 1u;
  }
  else
  {
    v16 = dword_140005658;
  }
  v17 = 0;
  v18 = 0;
  v19 = 0;
  v20 = 0;
  if ( v5 >= 7 )
  {
    _RAX = 7i64;
    __asm { cpuid }
    v18 = _RDX;
    v17 = _RBX;
    if ( (_RBX & 0x200) != 0 )
      dword_140005658 = v16 | 2;
    if ( (int)_RAX >= 1 )
    {
      _RAX = 7i64;
      __asm { cpuid }
      v19 = _RDX;
    }
    _RAX = 36i64;
    if ( v5 >= 36 )
    {
      __asm { cpuid }
      v20 = _RBX;
    }
  }
  v36 = qword_140005050 & 0xFFFFFFFFFFFFFFFEui64;
  dword_140005058 = 1;
  dword_14000505C = 2;
  qword_140005050 &= ~1ui64;
  if ( (v12 & 0x100000) != 0 )
  {
    v36 &= ~0x10ui64;
    dword_140005058 = 2;
    qword_140005050 = v36;
    dword_14000505C = 6;
  }
  if ( (v12 & 0x8000000) != 0 )
  {
    __asm { xgetbv }
    v41 = v36;
    if ( (v12 & 0x10000000) == 0 || (v36 & 6) != 6 )
    {
LABEL_32:
      if ( (v19 & 0x200000) != 0 && (*(_QWORD *)&v41 & 0x80000i64) != 0 )
        qword_140005050 &= ~0x80ui64;
      return 0i64;
    }
    v37 = dword_14000505C | 8;
    dword_140005058 = 3;
    dword_14000505C |= 8u;
    if ( (v17 & 0x20) != 0 )
    {
      dword_140005058 = 5;
      dword_14000505C = v37 | 0x20;
      v38 = qword_140005050 & 0xFFFFFFFFFFFFFFFDui64;
      qword_140005050 &= ~2ui64;
      if ( (v17 & 0xD0030000) != -805109760 )
      {
LABEL_26:
        if ( (v18 & 0x800000) != 0 )
          qword_140005050 = v38 & 0xFFFFFFFFFEFFFFFFui64;
        if ( (v19 & 0x80000) != 0 && (v41 & 0xE0) == 0xE0 )
        {
          dword_140005654 = v20 & 0x400FF;
          v39 = qword_140005050 & ~(HIWORD(v20) & 6 | 0x1000029i64);
          qword_140005050 = v39;
          if ( (unsigned __int8)v20 > 1u )
            qword_140005050 = v39 & 0xFFFFFFFFFFFFFFBFui64;
        }
        goto LABEL_32;
      }
      if ( (v41 & 0xE0) == 0xE0 )
      {
        dword_14000505C |= 0x40u;
        v38 = qword_140005050 & 0xFFFFFFFFFFFFFFDBui64;
        dword_140005058 = 6;
        qword_140005050 &= 0xFFFFFFFFFFFFFFDBui64;
        goto LABEL_26;
      }
    }
    v38 = qword_140005050;
    goto LABEL_26;
  }
  return 0i64;
}


// --- Function: __C_specific_handler ---
// attributes: thunk
EXCEPTION_DISPOSITION __cdecl _C_specific_handler(
        struct _EXCEPTION_RECORD *ExceptionRecord,
        void *EstablisherFrame,
        struct _CONTEXT *ContextRecord,
        struct _DISPATCHER_CONTEXT *DispatcherContext)
{
  return __C_specific_handler(ExceptionRecord, EstablisherFrame, ContextRecord, DispatcherContext);
}


// --- Function: __current_exception ---
// attributes: thunk
__int64 _current_exception(void)
{
  return __current_exception();
}


// --- Function: __current_exception_context ---
// attributes: thunk
__int64 _current_exception_context(void)
{
  return __current_exception_context();
}


// --- Function: memset ---
// attributes: thunk
void *__cdecl memset(void *a1, int Val, size_t Size)
{
  return __imp_memset(a1, Val, Size);
}


// --- Function: _seh_filter_exe ---
// attributes: thunk
int __cdecl seh_filter_exe(unsigned int ExceptionNum, struct _EXCEPTION_POINTERS *ExceptionPtr)
{
  return _seh_filter_exe(ExceptionNum, ExceptionPtr);
}


// --- Function: _set_app_type ---
// attributes: thunk
void __cdecl set_app_type(_crt_app_type Type)
{
  _set_app_type(Type);
}


// --- Function: __setusermatherr ---
// attributes: thunk
void __cdecl _setusermatherr(_UserMathErrorFunctionPointer UserMathErrorFunction)
{
  __setusermatherr(UserMathErrorFunction);
}


// --- Function: _configure_narrow_argv ---
// attributes: thunk
errno_t __cdecl configure_narrow_argv(_crt_argv_mode mode)
{
  return _configure_narrow_argv(mode);
}


// --- Function: _initialize_narrow_environment ---
// attributes: thunk
int __cdecl initialize_narrow_environment()
{
  return _initialize_narrow_environment();
}


// --- Function: _get_initial_narrow_environment ---
// attributes: thunk
char **__cdecl get_initial_narrow_environment()
{
  return _get_initial_narrow_environment();
}


// --- Function: _initterm ---
// attributes: thunk
void __cdecl initterm(_PVFV *First, _PVFV *Last)
{
  _initterm(First, Last);
}


// --- Function: _initterm_e ---
// attributes: thunk
int __cdecl initterm_e(_PIFV *First, _PIFV *Last)
{
  return _initterm_e(First, Last);
}


// --- Function: exit ---
// attributes: thunk
void __cdecl __noreturn exit(int Code)
{
  __imp_exit(Code);
}


// --- Function: _exit ---
// attributes: thunk
void __cdecl __noreturn exit(int Code)
{
  _exit(Code);
}


// --- Function: _set_fmode ---
// attributes: thunk
errno_t __cdecl set_fmode(int Mode)
{
  return _set_fmode(Mode);
}


// --- Function: __p___argc ---
// attributes: thunk
int *__cdecl _p___argc()
{
  return __p___argc();
}


// --- Function: __p___argv ---
// attributes: thunk
char ***__cdecl _p___argv()
{
  return __p___argv();
}


// --- Function: _cexit ---
// attributes: thunk
void __cdecl cexit()
{
  _cexit();
}


// --- Function: _c_exit ---
// attributes: thunk
void __cdecl c_exit()
{
  _c_exit();
}


// --- Function: _register_thread_local_exe_atexit_callback ---
// attributes: thunk
void __cdecl register_thread_local_exe_atexit_callback(_tls_callback_type Callback)
{
  _register_thread_local_exe_atexit_callback(Callback);
}


// --- Function: _configthreadlocale ---
// attributes: thunk
int __cdecl configthreadlocale(int Flag)
{
  return _configthreadlocale(Flag);
}


// --- Function: _set_new_mode ---
// attributes: thunk
int __cdecl set_new_mode(int NewMode)
{
  return _set_new_mode(NewMode);
}


// --- Function: __p__commode ---
// attributes: thunk
int *__cdecl _p__commode()
{
  return __p__commode();
}


// --- Function: _initialize_onexit_table ---
// attributes: thunk
int __cdecl initialize_onexit_table(_onexit_table_t *Table)
{
  return _initialize_onexit_table(Table);
}


// --- Function: _register_onexit_function ---
// attributes: thunk
int __cdecl register_onexit_function(_onexit_table_t *Table, _onexit_t Function)
{
  return _register_onexit_function(Table, Function);
}


// --- Function: _crt_atexit ---
// attributes: thunk
int __cdecl crt_atexit(_PVFV Function)
{
  return _crt_atexit(Function);
}


// --- Function: terminate ---
// attributes: thunk
__int64 terminate(void)
{
  return __imp_terminate();
}


// --- Function: sub_140002D74 ---
__int64 __fastcall sub_140002D74(unsigned __int64 a1, __int64 a2, __int64 a3)
{
  unsigned __int64 v3; // r9
  unsigned __int64 v4; // r10
  __int64 v5; // rcx
  __int64 v6; // rax

  v3 = a1;
  v4 = a1;
  if ( (*(_BYTE *)a3 & 4) != 0 )
    v4 = -*(_DWORD *)(a3 + 8) & (a1 + *(int *)(a3 + 4));
  v5 = *(unsigned int *)(*(_QWORD *)(a2 + 16) + 8i64);
  v6 = *(_QWORD *)(a2 + 8);
  if ( (*(_BYTE *)(v5 + v6 + 3) & 0xF) != 0 )
    v3 += *(_BYTE *)(v5 + v6 + 3) & 0xF0;
  return sub_140002000(*(_QWORD *)((int)(*(_DWORD *)a3 & 0xFFFFFFF8) + v4) ^ v3);
}


// --- Function: memcpy ---
// attributes: thunk
void *__cdecl memcpy(void *a1, const void *Src, size_t Size)
{
  return __imp_memcpy(a1, Src, Size);
}


// --- Function: _guard_dispatch_icall_nop ---
__int64 __fastcall guard_dispatch_icall_nop()
{
  __int64 (*v0)(void); // rax

  return v0();
}


// --- Function: j__guard_dispatch_icall_nop ---
// attributes: thunk
__int64 __fastcall j__guard_dispatch_icall_nop()
{
  __int64 (*v0)(void); // rax

  return v0();
}


