// --- Function: sub_40105B ---
__int64 __fastcall sub_40105B(char a1, unsigned int a2)
{
  _BYTE *v2; // rdi

  if ( !a2 )
    JUMPOUT(0x40107Bi64);
  *v2 &= a1;
  MEMORY[0x4CC2894910458B48] = 0;
  return ((__int64 (__fastcall *)(_QWORD))loc_40C859)(a2);
}


// --- Function: sub_40108E ---
__int64 __fastcall sub_40108E(__int64 a1)
{
  if ( byte_4040FB == 731 )
    JUMPOUT(0x4010A2i64);
  return sub_40C888(a1);
}


// --- Function: sub_4010F4 ---
void sub_4010F4()
{
  JUMPOUT(0x40110Ci64);
}


// --- Function: sub_401255 ---
void sub_401255()
{
  JUMPOUT(0x40126Di64);
}


// --- Function: sub_401326 ---
void sub_401326()
{
  JUMPOUT(0x40133Ai64);
}


// --- Function: sub_401341 ---
void __noreturn sub_401341()
{
  while ( 1 )
    ;
}


// --- Function: sub_401593 ---
void sub_401593()
{
  JUMPOUT(0x4015A7i64);
}


// --- Function: sub_4015B6 ---
void sub_4015B6()
{
  JUMPOUT(0x4015CAi64);
}


// --- Function: sub_4015D9 ---
void sub_4015D9()
{
  JUMPOUT(0x4015EDi64);
}


// --- Function: sub_4015FC ---
void sub_4015FC()
{
  JUMPOUT(0x401610i64);
}


// --- Function: sub_40161F ---
void sub_40161F()
{
  JUMPOUT(0x401633i64);
}


// --- Function: sub_401642 ---
void sub_401642()
{
  JUMPOUT(0x401656i64);
}


// --- Function: sub_401665 ---
void sub_401665()
{
  JUMPOUT(0x401679i64);
}


// --- Function: sub_401688 ---
void sub_401688()
{
  JUMPOUT(0x40169Ci64);
}


// --- Function: sub_4016AB ---
void sub_4016AB()
{
  JUMPOUT(0x4016BFi64);
}


// --- Function: sub_40171B ---
void sub_40171B()
{
  JUMPOUT(0x40172Fi64);
}


// --- Function: sub_40173E ---
void sub_40173E()
{
  JUMPOUT(0x401752i64);
}


// --- Function: sub_401761 ---
void sub_401761()
{
  JUMPOUT(0x401775i64);
}


// --- Function: sub_401784 ---
void sub_401784()
{
  JUMPOUT(0x401798i64);
}


// --- Function: sub_4017A7 ---
double sub_4017A7()
{
  __int64 v0; // rdx
  __int64 v1; // kr00_8

  if ( IsDebuggerPresent()
    || (v1 = (byte_4040FC + byte_4040FB + byte_4040FC)
           * (byte_4040FB
            / ((unsigned int)((__int64 (*)(void))loc_40C8ED)() == 0)),
        v0 = HIDWORD(v1),
        LODWORD(v0) = v1 % byte_4040FD,
        (unsigned int)sub_40B07E((unsigned int)(v1 / byte_4040FD), v0)) )
  {
    sub_40B0BA(qword_404398);
    sub_401341();
  }
  return (double)!IsDebuggerPresent();
}


// --- Function: sub_401891 ---
__int64 __fastcall sub_401891(int a1, char a2)
{
  __int64 result; // rax

  if ( (a2 & 7) != 0 )
    LOBYTE(result) = (a1 >> (8 - (a2 & 7))) | (a1 << (a2 & 7));
  else
    LOBYTE(result) = a1;
  return (unsigned __int8)result;
}


// --- Function: sub_4018ED ---
__int64 __fastcall sub_4018ED(int a1, char a2)
{
  __int64 result; // rax

  if ( (a2 & 7) != 0 )
    LOBYTE(result) = (a1 << (8 - (a2 & 7))) | (a1 >> (a2 & 7));
  else
    LOBYTE(result) = a1;
  return (unsigned __int8)result;
}


// --- Function: sub_401949 ---
__int64 __fastcall sub_401949(__int64 a1, char a2)
{
  if ( (a2 & 0x3F) != 0 )
    return __ROL8__(a1, a2 & 0x3F);
  else
    return a1;
}


// --- Function: sub_40199F ---
__int64 __fastcall sub_40199F(int a1, int a2)
{
  unsigned int v3; // [rsp+Ch] [rbp-4h]
  unsigned int v4; // [rsp+Ch] [rbp-4h]

  v3 = 2146121005
     * ((((-1640531527 * a1) ^ (73244475 * a2) ^ 0x6D2B79F5u) >> 16) ^ (-1640531527 * a1) ^ (73244475 * a2) ^ 0x6D2B79F5);
  v4 = ((-2073254261 * ((v3 >> 15) ^ v3)) >> 16) ^ (-2073254261 * ((v3 >> 15) ^ v3));
  return (unsigned __int8)(HIBYTE(v4) ^ BYTE2(v4) ^ BYTE1(v4) ^ v4);
}


// --- Function: sub_401A3F ---
__int64 __fastcall sub_401A3F(_QWORD *a1, unsigned __int8 a2, _BYTE *a3)
{
  __int64 v4; // rdx
  char v5; // al
  char v6; // [rsp+2Bh] [rbp-5h]
  int v7; // [rsp+2Ch] [rbp-4h]

  if ( *a1 >= 0x16Dui64 )
    return 0i64;
  v7 = *(_DWORD *)a1;
  v4 = (*a1)++;
  v6 = byte_4043A8[v4];
  v5 = sub_40199F(v7, a2);
  *a3 = sub_4018ED((unsigned __int8)(v5 ^ v6), (a2 ^ v7) & 7);
  return 1i64;
}


// --- Function: sub_401AF9 ---
__int64 __fastcall sub_401AF9(__int64 a1, unsigned __int8 a2)
{
  char v2; // al
  _BYTE *v4; // [rsp+20h] [rbp-10h]
  char v5; // [rsp+2Ch] [rbp-4h]

  v5 = a1;
  v4 = (char *)&unk_404515 + a1;
  v2 = sub_40199F((int)a1 + 1280, a2);
  return (unsigned __int8)sub_4018ED((unsigned __int8)(v2 ^ *v4), (a2 ^ v5) & 7);
}


// --- Function: sub_401B75 ---
__int64 __fastcall sub_401B75(char a1, char a2, char a3, char a4, int a5)
{
  char v6; // [rsp+2Fh] [rbp-1h]

  v6 = sub_401891((unsigned __int8)(((a4 + a5) ^ a2) + ((a3 + a5) ^ a1)), (a4 ^ a3 ^ a5) & 7);
  return (unsigned __int8)(sub_401891(
                             (unsigned __int8)(((a5 >> 3) & 6 | 1) * a2 + (a5 & 6 | 1) * a1),
                             (a5 + a4 + a3) & 7) ^ v6);
}


// --- Function: sub_401C53 ---
unsigned __int64 __fastcall sub_401C53(__int64 a1)
{
  unsigned __int8 v2; // [rsp+2Fh] [rbp-11h]
  unsigned __int64 i; // [rsp+30h] [rbp-10h]
  unsigned __int64 v4; // [rsp+38h] [rbp-8h]

  v4 = 0x8F7C2A3D49E0176Dui64;
  for ( i = 0i64; i < 0x16; ++i )
  {
    v2 = sub_401891((unsigned __int8)(17 * i + *(_BYTE *)(i + a1)), (i + 3) & 7);
    v4 = sub_401949(0x100000001B3i64 * (((i << 32) + v2) ^ v4), 9) ^ 0xD6E8FEB86659FD93ui64;
  }
  return v4 ^ 0x98C475F0F066A9CEui64;
}


// --- Function: sub_401D6F ---
__int64 __fastcall sub_401D6F(unsigned __int8 a1)
{
  unsigned __int64 i; // [rsp+20h] [rbp-10h]
  __int64 v3; // [rsp+28h] [rbp-8h]

  v3 = 0i64;
  for ( i = 0i64; i < 8; ++i )
    v3 |= (unsigned __int64)(unsigned __int8)sub_401AF9(i, a1) << (8 * (unsigned __int8)i);
  return v3;
}


// --- Function: sub_401DF8 ---
__int64 __fastcall sub_401DF8(unsigned __int8 a1)
{
  if ( !(int)((double (__fastcall *)(__int64, __int64, __int64, __int64, __int64, __int64))loc_40B2C5)(
               qword_404590,
               4238577676i64,
               qword_404588,
               qword_404580,
               qword_404578,
               qword_404570) )
    ((double (__fastcall *)(__int64, __int64, __int64, __int64, __int64, __int64))loc_40B2C5)(
      qword_4045B8,
      3288222487i64,
      qword_4045B0,
      qword_4045A8,
      qword_4045A0,
      qword_404598);
  return a1;
}


// --- Function: sub_401F09 ---
__int64 __fastcall sub_401F09(_BYTE *a1, __int64 a2)
{
  __int64 v2; // rcx
  __int64 result; // rax
  _BYTE *v4; // rcx

  while ( 1 )
  {
    v2 = a2;
    result = --a2;
    if ( !v2 )
      break;
    v4 = a1++;
    *v4 = 0;
  }
  return result;
}


// --- Function: sub_401F57 ---
FARPROC sub_401F57()
{
  HMODULE hModule; // [rsp+28h] [rbp-8h]

  hModule = GetModuleHandleA(ModuleName);
  if ( hModule )
    return GetProcAddress(hModule, ProcName);
  else
    return 0i64;
}


// --- Function: sub_401FB8 ---
bool __fastcall sub_401FB8(__int64 a1, unsigned __int8 a2)
{
  unsigned __int8 v3; // [rsp+33h] [rbp-1Dh] BYREF
  unsigned __int8 v4; // [rsp+34h] [rbp-1Ch]
  unsigned __int8 v5; // [rsp+35h] [rbp-1Bh] BYREF
  unsigned __int8 v6; // [rsp+36h] [rbp-1Ah] BYREF
  unsigned __int8 v7; // [rsp+37h] [rbp-19h] BYREF
  unsigned __int8 v8; // [rsp+38h] [rbp-18h] BYREF
  unsigned __int8 v9; // [rsp+39h] [rbp-17h] BYREF
  char v10; // [rsp+3Ah] [rbp-16h] BYREF
  char v11; // [rsp+3Bh] [rbp-15h] BYREF
  char v12; // [rsp+3Ch] [rbp-14h] BYREF
  unsigned __int8 v13; // [rsp+3Dh] [rbp-13h] BYREF
  char v14; // [rsp+3Eh] [rbp-12h] BYREF
  unsigned __int8 v15; // [rsp+3Fh] [rbp-11h] BYREF
  int v16; // [rsp+40h] [rbp-10h]
  unsigned __int8 v17; // [rsp+45h] [rbp-Bh]
  unsigned __int8 v18; // [rsp+46h] [rbp-Ah]
  unsigned __int8 v19; // [rsp+47h] [rbp-9h]
  __int64 v20; // [rsp+48h] [rbp-8h] BYREF

  v20 = 0i64;
  v19 = 0;
  v18 = 0;
  v17 = 0;
  v16 = 0;
  while ( 1 )
  {
    while ( 1 )
    {
      while ( 1 )
      {
        if ( !(unsigned int)sub_401A3F(&v20, a2, &v15) )
          return 0;
        if ( v15 > 0x71u )
          break;
        if ( v15 >= 0x71u )
        {
          if ( !(unsigned int)sub_401A3F(&v20, a2, &v11) )
            return 0;
          v19 ^= v11;
        }
        else
        {
          switch ( v15 )
          {
            case 0x18u:
              if ( !(unsigned int)sub_401A3F(&v20, a2, &v10) )
                return 0;
              v19 = sub_401891(v19, v10);
              break;
            case 0x32u:
              if ( !(unsigned int)sub_401A3F(&v20, a2, &v12) )
                return 0;
              v19 += v12;
              break;
            case 0x4Bu:
              if ( !(unsigned int)sub_401A3F(&v20, a2, &v13) )
                return 0;
              if ( v13 >= 0x16u )
              {
                v16 |= 0x100u;
                v13 %= 0x16u;
              }
              v19 = *(_BYTE *)(v13 + a1);
              break;
            case 0x5Du:
              if ( !(unsigned int)sub_401A3F(&v20, a2, &v14) )
                return 0;
              v18 = sub_401891((unsigned __int8)(v14 + v18), (v18 + v20) & 7);
              v18 = sub_401DF8(v18);
              break;
            default:
              return 0;
          }
        }
      }
      if ( v15 != 169 )
        break;
      if ( !(unsigned int)sub_401A3F(&v20, a2, &v8)
        || !(unsigned int)sub_401A3F(&v20, a2, &v7)
        || !(unsigned int)sub_401A3F(&v20, a2, &v6)
        || !(unsigned int)sub_401A3F(&v20, a2, &v5) )
      {
        return 0;
      }
      if ( v8 >= 0x16u || v7 >= 0x16u )
      {
        v16 |= 0x200u;
        v8 %= 0x16u;
        v7 %= 0x16u;
      }
      v4 = sub_401B75(*(_BYTE *)(v8 + a1), *(_BYTE *)(v7 + a1), v8, v7, v6);
      v16 |= v5 ^ v4;
      ++v17;
    }
    if ( v15 != 212 )
      break;
    if ( !(unsigned int)sub_401A3F(&v20, a2, &v9) )
      return 0;
    v16 |= v9 ^ v19;
    ++v17;
  }
  if ( v15 != 238 )
    return 0;
  return (unsigned int)sub_401A3F(&v20, a2, &v3) && (v3 ^ v17 | v16) == 0;
}


// --- Function: sub_4024D9 ---
__int64 sub_4024D9()
{
  LARGE_INTEGER v1; // [rsp+28h] [rbp-28h] BYREF
  LARGE_INTEGER PerformanceCount; // [rsp+30h] [rbp-20h] BYREF
  LARGE_INTEGER Frequency; // [rsp+38h] [rbp-18h] BYREF
  FARPROC v4; // [rsp+40h] [rbp-10h]
  int v5; // [rsp+4Ch] [rbp-4h] BYREF

  v5 = 165 * (268 * byte_4040FB + byte_404101 + byte_4040FE - byte_404104);
  sub_4017A7();
  if ( IsDebuggerPresent() )
    return 19i64;
  v4 = sub_401F57();
  if ( v4 )
  {
    ((void (__fastcall *)(__int64, int *))v4)(-1i64, &v5);
    if ( v5 )
      return 41i64;
  }
  if ( QueryPerformanceFrequency(&Frequency) )
  {
    if ( QueryPerformanceCounter(&PerformanceCount) )
    {
      Sleep(0xCu);
      QueryPerformanceCounter(&v1);
      if ( 1000 * (v1.QuadPart - PerformanceCount.QuadPart) > 600 * Frequency.QuadPart )
        return 78i64;
    }
  }
  return 167i64;
}


// --- Function: sub_402618 ---
_BOOL8 __fastcall sub_402618(const char *a1, unsigned __int8 a2)
{
  size_t v2; // rax
  BOOL v3; // eax
  bool v5; // [rsp+26h] [rbp-3Ah]
  bool v6; // [rsp+27h] [rbp-39h]
  __int64 v7; // [rsp+28h] [rbp-38h]
  unsigned __int64 v8; // [rsp+30h] [rbp-30h]
  size_t v9; // [rsp+40h] [rbp-20h]
  char v10[22]; // [rsp+4Ah] [rbp-16h] BYREF

  memset(v10, 0, sizeof(v10));
  v9 = strlen(a1);
  if ( v9 < 0x16 )
    v2 = v9;
  else
    v2 = 22i64;
  memcpy(v10, a1, v2);
  v6 = sub_401FB8((__int64)v10, a2);
  v8 = sub_401C53((__int64)v10);
  v7 = sub_401D6F(a2);
  v3 = v6 && v9 == 22 && v8 == v7;
  v5 = v3;
  sub_401F09(v10, 22i64);
  return v5;
}


// --- Function: sub_40276F ---
__int64 __fastcall sub_40276F(const char *a1)
{
  const char *v1; // rcx
  __int64 result; // rax

  v1 = &a1[strcspn(a1, Control)];
  result = 0i64;
  *v1 = 0;
  return result;
}


// --- Function: sub_4027AA ---
int sub_4027AA()
{
  char *StdHandle; // rax
  DWORD Mode; // [rsp+24h] [rbp-Ch] BYREF
  HANDLE hConsoleHandle; // [rsp+28h] [rbp-8h]

  StdHandle = (char *)GetStdHandle(0xFFFFFFF5);
  hConsoleHandle = StdHandle;
  Mode = 0;
  if ( StdHandle != (char *)-1i64 )
  {
    LODWORD(StdHandle) = GetConsoleMode(hConsoleHandle, &Mode);
    if ( (_DWORD)StdHandle )
    {
      LODWORD(StdHandle) = SetConsoleMode(hConsoleHandle, Mode | 4);
      if ( (_DWORD)StdHandle )
      {
        off_404520 = a0m;
        off_404530 = a38545m;
        off_404540 = a2m;
        off_404550 = a38546m;
        StdHandle = a385196m;
        off_404560 = a385196m;
      }
    }
  }
  return (int)StdHandle;
}


// --- Function: sub_40286D ---
int sub_40286D()
{
  printf("%s+----------------------------------------+%s\n", (const char *)off_404530, (const char *)off_404520);
  printf(
    "%s|%s %-38s %s|%s\n",
    (const char *)off_404530,
    (const char *)off_404520,
    aTry_0,
    (const char *)off_404530,
    (const char *)off_404520);
  printf(
    "%s|%s %-38s %s|%s\n",
    (const char *)off_404530,
    (const char *)off_404520,
    aSealedInputVer,
    (const char *)off_404530,
    (const char *)off_404520);
  return printf(
           "%s+----------------------------------------+%s\n\n",
           (const char *)off_404530,
           (const char *)off_404520);
}


// --- Function: sub_402962 ---
__int64 sub_402962()
{
  FILE *v0; // rax
  FILE *v1; // rax
  bool v3; // [rsp+2Eh] [rbp-82h]
  unsigned __int8 v4; // [rsp+2Fh] [rbp-81h]
  char Buffer[128]; // [rsp+30h] [rbp-80h] BYREF

  memset(Buffer, 0, sizeof(Buffer));
  SetConsoleTitleA(ConsoleTitle);
  sub_4027AA();
  sub_40286D();
  printf("%sinput%s > ", (const char *)off_404540, (const char *)off_404520);
  v0 = _iob_func();
  fflush(v0 + 1);
  v1 = _iob_func();
  if ( fgets(Buffer, 128, v1) )
  {
    sub_40276F(Buffer);
    v4 = sub_4024D9();
    v3 = sub_402618(Buffer, v4);
    sub_401F09(Buffer, 128i64);
    if ( v3 )
    {
      printf("\n%s[+] accepted%s\n", (const char *)off_404550, (const char *)off_404520);
      return 0i64;
    }
    else
    {
      printf("\n%s[-] rejected%s\n", (const char *)off_404560, (const char *)off_404520);
      return 1i64;
    }
  }
  else
  {
    puts(&::Buffer);
    return 1i64;
  }
}


// --- Function: sub_402B13 ---
int __fastcall sub_402B13(char *a1, size_t a2, const char *a3, va_list a4)
{
  return vsnprintf(a1, a2, a3, a4);
}


// --- Function: sub_402B58 ---
__m128 __fastcall sub_402B58(__int64 a1)
{
  __m128 result; // xmm0
  __m128d v2; // xmm0
  __m128i v3; // [rsp+0h] [rbp-10h] BYREF

  v3.m128i_i64[1] = a1;
  if ( a1 < 0 )
  {
    *(double *)v3.m128i_i64 = (double)v3.m128i_i32[2] + *(double *)&qword_4046F0;
    v2 = (__m128d)_mm_loadl_epi64(&v3);
    return _mm_cvtpd_ps(_mm_unpacklo_pd(v2, v2));
  }
  else
  {
    result.m128_f32[0] = (float)v3.m128i_i32[2];
  }
  return result;
}


// --- Function: sub_402BD0 ---
__m128i __fastcall sub_402BD0(__int64 a1)
{
  __m128i result; // xmm0
  __m128i v2; // [rsp+0h] [rbp-10h] BYREF

  v2.m128i_i64[1] = a1;
  if ( a1 < 0 )
  {
    *(double *)v2.m128i_i64 = (double)v2.m128i_i32[2] + *(double *)&qword_4046F8;
    return _mm_loadl_epi64(&v2);
  }
  else
  {
    *(double *)result.m128i_i64 = (double)v2.m128i_i32[2];
  }
  return result;
}


// --- Function: sub_402C36 ---
__m128i __fastcall sub_402C36(__int64 a1)
{
  __m128i result; // xmm0
  __m128i v2; // [rsp+0h] [rbp-10h] BYREF

  v2.m128i_i64[1] = a1;
  if ( a1 < 0 )
  {
    *(double *)v2.m128i_i64 = (double)v2.m128i_i32[2] + *(double *)&qword_404700;
    return _mm_loadl_epi64(&v2);
  }
  else
  {
    *(double *)result.m128i_i64 = (double)v2.m128i_i32[2];
  }
  return result;
}


// --- Function: sub_402C9C ---
unsigned __int64 __fastcall sub_402C9C(float a1)
{
  unsigned int v2; // [rsp+14h] [rbp-Ch]
  int v3; // [rsp+18h] [rbp-8h]
  unsigned int v4; // [rsp+1Ch] [rbp-4h]

  v4 = _mm_cvtsi128_si32(_mm_cvtsi32_si128(LODWORD(a1)));
  if ( !v4 )
    return 0i64;
  v3 = (unsigned __int8)(v4 >> 23) - 150;
  v2 = v4 & 0x7FFFFF | 0x800000;
  if ( v3 >= 41 )
    return -1i64;
  if ( v3 >= 0 )
    return (unsigned __int64)v2 << v3;
  if ( v3 < -23 )
    return 0i64;
  return v2 >> -(char)v3;
}


// --- Function: sub_402D72 ---
unsigned __int64 __fastcall sub_402D72(float a1)
{
  BOOL v2; // [rsp+24h] [rbp-Ch]
  unsigned __int64 v3; // [rsp+28h] [rbp-8h]

  v2 = a1 >= *(float *)&dword_404708;
  if ( a1 < *(float *)&dword_404708 )
    a1 = *(float *)&dword_40470C - a1;
  v3 = sub_402C9C(a1);
  if ( v2 )
    return v3;
  else
    return -(__int64)v3;
}


// --- Function: sub_402E05 ---
__int64 __fastcall sub_402E05(double a1)
{
  unsigned __int64 v2; // [rsp+8h] [rbp-18h]
  int v3; // [rsp+14h] [rbp-Ch]

  if ( a1 == 0.0 )
    return 0i64;
  v3 = ((SHIDWORD(a1) >> 20) & 0x7FF) - 1075;
  v2 = *(_QWORD *)&a1 & 0xFFFFFFFFFFFFFi64 | 0x10000000000000i64;
  if ( v3 >= 12 )
    return -1i64;
  if ( v3 >= 0 )
    return v2 << v3;
  if ( v3 < -52 )
    return 0i64;
  return v2 >> -(char)v3;
}


// --- Function: sub_402EF4 ---
__int64 __fastcall sub_402EF4(double a1)
{
  double v1; // xmm0_8
  BOOL v3; // [rsp+24h] [rbp-Ch]
  __int64 v4; // [rsp+28h] [rbp-8h]
  double v5; // [rsp+40h] [rbp+10h]

  v5 = a1;
  v3 = a1 >= *(double *)&qword_404710;
  if ( a1 >= *(double *)&qword_404710 )
    v1 = v5;
  else
    v1 = *(double *)&qword_404718 - v5;
  v4 = sub_402E05(v1);
  if ( v3 )
    return v4;
  else
    return -v4;
}


// --- Function: sub_402F88 ---
__int64 __fastcall sub_402F88(double a1)
{
  int v2; // [rsp+1Ch] [rbp-14h]
  __int16 v3; // [rsp+28h] [rbp-8h]

  if ( a1 == 0.0 && !v3 )
    return 0i64;
  v2 = (v3 & 0x7FFF) - 16446;
  if ( v2 > 0 )
    return -1i64;
  if ( v2 < -63 )
    return 0i64;
  return *(_QWORD *)&a1 >> -(char)v2;
}


// --- Function: sub_403048 ---
__int64 __fastcall sub_403048(double a1)
{
  double v1; // xmm0_8
  BOOL v3; // [rsp+24h] [rbp-Ch]
  __int64 v4; // [rsp+28h] [rbp-8h]
  double v5; // [rsp+40h] [rbp+10h]

  v5 = a1;
  v3 = a1 >= *(double *)&qword_404720;
  if ( a1 >= *(double *)&qword_404720 )
    v1 = v5;
  else
    v1 = *(double *)&qword_404728 - v5;
  v4 = sub_402F88(v1);
  if ( v3 )
    return v4;
  else
    return -v4;
}


// --- Function: start ---
void __noreturn start()
{
  int v0; // eax
  int v1; // [rsp+4Ch] [rbp-4h] BYREF

  v1 = 0;
  _set_app_type(_crt_console_app);
  controlfp(0x10000u, 0x30000u);
  _getmainargs(*(_QWORD *)&_argc, _argv, environ, (unsigned int)dword_404E28, &v1);
  v0 = sub_402962();
  exit(v0);
}


// --- Function: sub_4031B0 ---
// write access to const memory has been detected, the output may be wrong!
__int64 __fastcall sub_4031B0(int a1, char **a2)
{
  _argc = a1;
  _argv = a2;
  controlfp(0x10000u, 0x30000u);
  return sub_402962();
}


// --- Function: sub_403238 ---
__int64 __fastcall sub_403238(__int64 a1)
{
  __int64 v1; // rax
  __int64 v2; // rbp
  void **v3; // rcx
  __int64 (__fastcall *v6)(__int64); // [rsp-8h] [rbp-8h]
  void *retaddr; // [rsp+0h] [rbp+0h] BYREF

  v6 = (__int64 (__fastcall *)(__int64))_InterlockedExchange64((volatile __int64 *)&retaddr, v2);
  v3 = &retaddr;
  v1 = (int)v1;
  do
  {
    v3 -= 512;
    v1 -= 4096i64;
  }
  while ( v1 >= 4096 );
  return v6(a1);
}


// --- Function: WriteConsoleA ---
// attributes: thunk
BOOL __stdcall WriteConsoleA(
        HANDLE hConsoleOutput,
        const void *lpBuffer,
        DWORD nNumberOfCharsToWrite,
        LPDWORD lpNumberOfCharsWritten,
        LPVOID lpReserved)
{
  return __imp_WriteConsoleA(hConsoleOutput, lpBuffer, nNumberOfCharsToWrite, lpNumberOfCharsWritten, lpReserved);
}


// --- Function: GetStdHandle ---
// attributes: thunk
HANDLE __stdcall GetStdHandle(DWORD nStdHandle)
{
  return __imp_GetStdHandle(nStdHandle);
}


// --- Function: GetModuleHandleA ---
// attributes: thunk
HMODULE __stdcall GetModuleHandleA(LPCSTR lpModuleName)
{
  return __imp_GetModuleHandleA(lpModuleName);
}


// --- Function: strcat ---
// attributes: thunk
char *__cdecl strcat(char *Destination, const char *Source)
{
  return __imp_strcat(Destination, Source);
}


// --- Function: sprintf ---
// attributes: thunk
int sprintf(char *const Buffer, const char *const Format, ...)
{
  return __imp_sprintf(Buffer, Format);
}


// --- Function: free ---
// attributes: thunk
void __cdecl free(void *Block)
{
  __imp_free(Block);
}


// --- Function: SuspendThread ---
// attributes: thunk
DWORD __stdcall SuspendThread(HANDLE hThread)
{
  return __imp_SuspendThread(hThread);
}


// --- Function: GetThreadContext ---
// attributes: thunk
BOOL __stdcall GetThreadContext(HANDLE hThread, LPCONTEXT lpContext)
{
  return __imp_GetThreadContext(hThread, lpContext);
}


// --- Function: ResumeThread ---
// attributes: thunk
DWORD __stdcall ResumeThread(HANDLE hThread)
{
  return __imp_ResumeThread(hThread);
}


// --- Function: CloseHandle ---
// attributes: thunk
BOOL __stdcall CloseHandle(HANDLE hObject)
{
  return __imp_CloseHandle(hObject);
}


// --- Function: memset ---
// attributes: thunk
void *__cdecl memset(void *a1, int Val, size_t Size)
{
  return __imp_memset(a1, Val, Size);
}


// --- Function: calloc ---
// attributes: thunk
void *__cdecl calloc(size_t Count, size_t Size)
{
  return __imp_calloc(Count, Size);
}


// --- Function: vsprintf ---
// attributes: thunk
int __cdecl vsprintf(char *const Buffer, const char *const Format, va_list ArgList)
{
  return __imp_vsprintf(Buffer, Format, ArgList);
}


// --- Function: system ---
// attributes: thunk
int __cdecl system(const char *Command)
{
  return __imp_system(Command);
}


// --- Function: _getcwd ---
// attributes: thunk
char *__cdecl getcwd(char *DstBuf, int SizeInBytes)
{
  return _getcwd(DstBuf, SizeInBytes);
}


// --- Function: toupper ---
// attributes: thunk
int __cdecl toupper(int C)
{
  return __imp_toupper(C);
}


// --- Function: IsDebuggerPresent ---
// attributes: thunk
BOOL __stdcall IsDebuggerPresent()
{
  return __imp_IsDebuggerPresent();
}


// --- Function: GetProcAddress ---
// attributes: thunk
FARPROC __stdcall GetProcAddress(HMODULE hModule, LPCSTR lpProcName)
{
  return __imp_GetProcAddress(hModule, lpProcName);
}


// --- Function: QueryPerformanceFrequency ---
// attributes: thunk
BOOL __stdcall QueryPerformanceFrequency(LARGE_INTEGER *lpFrequency)
{
  return __imp_QueryPerformanceFrequency(lpFrequency);
}


// --- Function: QueryPerformanceCounter ---
// attributes: thunk
BOOL __stdcall QueryPerformanceCounter(LARGE_INTEGER *lpPerformanceCount)
{
  return __imp_QueryPerformanceCounter(lpPerformanceCount);
}


// --- Function: Sleep ---
// attributes: thunk
void __stdcall Sleep(DWORD dwMilliseconds)
{
  __imp_Sleep(dwMilliseconds);
}


// --- Function: strlen ---
// attributes: thunk
size_t __cdecl strlen(const char *Str)
{
  return __imp_strlen(Str);
}


// --- Function: memcpy ---
// attributes: thunk
void *__cdecl memcpy(void *a1, const void *Src, size_t Size)
{
  return __imp_memcpy(a1, Src, Size);
}


// --- Function: strcspn ---
// attributes: thunk
size_t __cdecl strcspn(const char *Str, const char *Control)
{
  return __imp_strcspn(Str, Control);
}


// --- Function: GetConsoleMode ---
// attributes: thunk
BOOL __stdcall GetConsoleMode(HANDLE hConsoleHandle, LPDWORD lpMode)
{
  return __imp_GetConsoleMode(hConsoleHandle, lpMode);
}


// --- Function: SetConsoleMode ---
// attributes: thunk
BOOL __stdcall SetConsoleMode(HANDLE hConsoleHandle, DWORD dwMode)
{
  return __imp_SetConsoleMode(hConsoleHandle, dwMode);
}


// --- Function: printf ---
// attributes: thunk
int printf(const char *const Format, ...)
{
  return __imp_printf(Format);
}


// --- Function: SetConsoleTitleA ---
// attributes: thunk
BOOL __stdcall SetConsoleTitleA(LPCSTR lpConsoleTitle)
{
  return __imp_SetConsoleTitleA(lpConsoleTitle);
}


// --- Function: __iob_func ---
// attributes: thunk
FILE *__cdecl _iob_func()
{
  return __iob_func();
}


// --- Function: fflush ---
// attributes: thunk
int __cdecl fflush(FILE *Stream)
{
  return __imp_fflush(Stream);
}


// --- Function: fgets ---
// attributes: thunk
char *__cdecl fgets(char *Buffer, int MaxCount, FILE *Stream)
{
  return __imp_fgets(Buffer, MaxCount, Stream);
}


// --- Function: puts ---
// attributes: thunk
int __cdecl puts(const char *Buffer)
{
  return __imp_puts(Buffer);
}


// --- Function: _vsnprintf ---
// attributes: thunk
int __cdecl vsnprintf(char *const Buffer, const size_t BufferCount, const char *const Format, va_list ArgList)
{
  return _vsnprintf(Buffer, BufferCount, Format, ArgList);
}


// --- Function: __set_app_type ---
// attributes: thunk
void __cdecl _set_app_type(_crt_app_type Type)
{
  __set_app_type(Type);
}


// --- Function: _controlfp ---
// attributes: thunk
unsigned int __cdecl controlfp(unsigned int NewValue, unsigned int Mask)
{
  return _controlfp(NewValue, Mask);
}


// --- Function: __getmainargs ---
// attributes: thunk
__int64 __fastcall _getmainargs(__int64 a1, __int64 a2, __int64 a3, __int64 a4, __int64 a5)
{
  return __getmainargs(a1, a2, a3, a4, a5);
}


// --- Function: exit ---
// attributes: thunk
void __cdecl __noreturn exit(int Code)
{
  __imp_exit(Code);
}


// --- Function: sub_40B055 ---
void sub_40B055()
{
  JUMPOUT(0x40B079i64);
}


// --- Function: sub_40B07E ---
__int64 sub_40B07E()
{
  unsigned __int64 *v1; // [rsp+0h] [rbp-10h]
  int v2; // [rsp+Ch] [rbp-4h]
  __int64 savedregs; // [rsp+10h] [rbp+0h] BYREF

  v2 = 21438;
  v1 = &STACK[0x14F18];
  return *((unsigned int *)&savedregs + 4);
}


// --- Function: sub_40B0BA ---
double sub_40B0BA()
{
  unsigned __int64 *v1; // [rsp+0h] [rbp-10h]
  int v2; // [rsp+Ch] [rbp-4h]
  __int64 savedregs; // [rsp+10h] [rbp+0h] BYREF

  v2 = 21438;
  v1 = &STACK[0x29E10];
  return (double)*((int *)&savedregs + 21442);
}


// --- Function: sub_40B1FA ---
__int64 sub_40B1FA()
{
  unsigned __int64 *v1; // [rsp+0h] [rbp-10h]
  int v2; // [rsp+Ch] [rbp-4h]
  __int64 savedregs; // [rsp+10h] [rbp+0h] BYREF

  v2 = 21438;
  v1 = &STACK[0x14F20];
  return *((unsigned int *)&savedregs + 6);
}


// --- Function: sub_40B244 ---
__m128i sub_40B244()
{
  char v0; // zf
  __int64 v1; // rax
  __int64 v2; // rcx
  __int64 v3; // rcx
  __int64 v4; // rcx
  unsigned int v6; // [rsp+24h] [rbp-1Ch]

  if ( __rdtsc() != (int)sub_40B07E() )
    JUMPOUT(0x40B29Ai64);
  v1 = MEMORY[0xFFFFFFFF8A3979AD]();
  LOBYTE(v1) = __inbyte(0x89u);
  v3 = v2 - 1;
  if ( !v0 && v3 )
    JUMPOUT(0x40B22Fi64);
  v4 = v3 - 1;
  if ( !v0 && v4 )
    JUMPOUT(0x40B2EFi64);
  return sub_402BD0(v6 | (unsigned __int64)(unsigned int)v1);
}


// --- Function: sub_40C04F ---
void sub_40C04F()
{
  JUMPOUT(0x40C073i64);
}


// --- Function: sub_40C0AA ---
void sub_40C0AA()
{
  JUMPOUT(0x40C0C2i64);
}


// --- Function: nullsub_1 ---
void nullsub_1()
{
  ;
}


// --- Function: sub_40C4EA ---
void __fastcall sub_40C4EA(
        __int64 a1,
        __int64 a2,
        __int64 a3,
        __int64 a4,
        __int64 a5,
        __int64 a6,
        __int64 a7,
        __int64 a8,
        __int64 a9,
        __int64 a10,
        __int64 a11,
        __int64 a12,
        __int64 a13,
        __int64 a14,
        __int64 a15,
        __int64 a16,
        __int64 a17,
        __int64 a18,
        __int64 a19,
        __int64 a20,
        __int64 a21,
        __int64 a22,
        __int64 a23,
        __int64 a24,
        __int64 a25,
        __int64 a26,
        __int64 a27,
        __int64 a28,
        __int64 a29,
        __int64 a30,
        __int64 a31,
        __int64 a32,
        __int64 a33,
        __int64 a34,
        __int64 a35,
        __int64 a36,
        __int64 a37,
        __int64 a38,
        __int64 a39,
        __int64 a40,
        __int64 a41,
        __int64 a42,
        __int64 a43,
        __int64 a44,
        __int64 a45,
        __int64 a46,
        __int64 a47,
        __int64 a48,
        __int64 a49,
        __int64 a50,
        __int64 a51,
        __int64 a52,
        __int64 a53,
        __int64 a54,
        __int64 a55,
        __int64 a56,
        __int64 a57,
        __int64 a58,
        __int64 a59,
        __int64 a60,
        __int64 a61,
        __int64 a62,
        __int64 a63)
{
  _DWORD *v67; // rdi
  char *v68; // rax
  char *v69; // rax
  char v75; // al
  _BYTE *v76; // rcx
  __int64 v77; // rax
  char *v82; // rax
  char *v83; // rax
  char *Source; // [rsp+50h] [rbp-60h]
  char *v85; // [rsp+58h] [rbp-58h]
  char *v86; // [rsp+68h] [rbp-48h]
  char *v87; // [rsp+70h] [rbp-40h]
  char *v88; // [rsp+78h] [rbp-38h]
  char *v89; // [rsp+80h] [rbp-30h]
  char Buffer[32]; // [rsp+90h] [rbp-20h] BYREF

  if ( byte_4040FB )
  {
    if ( byte_4040FB == 1 )
      nullsub_1();
  }
  else
  {
    if ( byte_4040FB == 760 )
      JUMPOUT(0x40C509i64);
    if ( !qword_4042F0 )
    {
      v68 = (char *)((__int64 (__fastcall *)(_QWORD))loc_40BF3E)((unsigned int)byte_404101);
      v69 = strcat(v68, ::Source);
      sprintf(
        Buffer,
        v69,
        (unsigned int)byte_40B03F,
        (unsigned int)byte_40B039,
        (unsigned int)byte_40B046,
        (unsigned int)byte_40B042,
        (unsigned int)byte_40B039,
        (unsigned int)byte_40B040,
        (unsigned int)(byte_404103 * byte_4040FF));
      qword_4042E8 = ((__int64 (__fastcall *)(char *))loc_40C0E3)(Buffer);
      _RAX = qword_4042E8;
      if ( qword_4042E8 )
      {
        __asm { cpuid }
        sub_40B055();
        v89 = &byte_404E20[byte_4040FE];
        if ( *v89 != (unsigned int)sub_40B07E() )
        {
          v88 = &byte_404E20[byte_4040FF];
          *v88 = sub_40B07E();
          v87 = &byte_404E20[byte_4040FE];
          *v87 = sub_40B07E();
          v86 = &byte_404E20[byte_4040FD];
          v75 = sub_40B07E();
          v76 = v86;
          *v86 = v75;
          v77 = (unsigned int)byte_4040FB;
          if ( !byte_4040FB )
            JUMPOUT(0x40C6EDi64);
          *(_BYTE *)v67 += (_BYTE)v86;
          --*(_DWORD *)(v77 + 99);
          *(_BYTE *)(v77 - 115) = __ROR1__(*(_BYTE *)(v77 - 115), 13);
          *v67 = __ROR4__(*v67, 190);
          *v76 = sub_40B07E();
          v85 = &byte_404E20[byte_4040FB];
          *v85 = sub_40B07E();
        }
        Source = (char *)(int)((__int64 (__fastcall *)(__int64))loc_401030)(32i64);
        __asm { cpuid }
        v82 = strcat(Destination, aC);
        sprintf(Source, v82, (unsigned int)byte_40B051);
        v83 = strcat(byte_404E20, Source);
        qword_4042F0 = ((__int64 (__fastcall *)(__int64, char *))loc_40C35E)(qword_4042E8, v83);
        free(Source);
      }
    }
    if ( qword_4042F0 )
      JUMPOUT(0x40C80Fi64);
  }
}


// --- Function: sub_40C888 ---
void sub_40C888()
{
  JUMPOUT(0x40C8A9i64);
}


// --- Function: sub_40CE9D ---
void sub_40CE9D()
{
  JUMPOUT(0x40CEB1i64);
}


// --- Function: sub_40CF91 ---
void sub_40CF91()
{
  JUMPOUT(0x40CFB5i64);
}


// --- Function: WhatSoundDoesACowMake ---
__int64 WhatSoundDoesACowMake()
{
  __m128d v0; // xmm0
  __int64 v1; // rax
  __m128d v3; // xmm0
  char v4; // [rsp+2Ah] [rbp-6h] BYREF
  char var5[8]; // [rsp+2Bh] [rbp-5h] BYREF

  if ( (unsigned int)byte_4040FB >= 0x1B )
  {
    v3 = (__m128d)sub_40B244();
    return (float)_mm_unpacklo_pd(v3, v3).m128d_f64[0] == *(float *)&dword_404394;
  }
  else
  {
    v4 = 0;
    strcpy(var5, "Moo");
    var5[4] = 0;
    v0 = (__m128d)sub_40B244();
    v1 = 1i64;
    LOBYTE(v1) = (float)_mm_unpacklo_pd(v0, v0).m128d_f64[0] != *(double *)&qword_404388;
    return ((__int64 (__fastcall *)(char *, __int64))loc_40B0FB)(&v4, v1);
  }
}


