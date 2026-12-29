// --- Function: sub_140001000 ---
__int64 __fastcall sub_140001000(__int64 a1)
{
  BOOL v1; // eax
  int (__fastcall *v2)(HANDLE, __int64, __int64 *, __int64, _QWORD); // rsi
  int v3; // ebx
  HANDLE CurrentProcess; // rax
  int (__fastcall *v5)(HANDLE, __int64, int *, __int64, _QWORD); // rdi
  HANDLE v6; // rax
  HANDLE CurrentThread; // rax
  LONGLONG v8; // rcx
  __int64 result; // rax
  int v10; // [rsp+38h] [rbp-D0h] BYREF
  int v11; // [rsp+3Ch] [rbp-CCh] BYREF
  __int64 v12; // [rsp+40h] [rbp-C8h] BYREF
  LARGE_INTEGER v13; // [rsp+48h] [rbp-C0h] BYREF
  LARGE_INTEGER PerformanceCount; // [rsp+50h] [rbp-B8h] BYREF
  LARGE_INTEGER Frequency; // [rsp+58h] [rbp-B0h] BYREF
  int *v16; // [rsp+60h] [rbp-A8h] BYREF
  __int64 v17; // [rsp+68h] [rbp-A0h]
  __int128 *v18; // [rsp+70h] [rbp-98h]
  __int64 v19; // [rsp+78h] [rbp-90h]
  const char *v20; // [rsp+80h] [rbp-88h]
  __int64 v21; // [rsp+88h] [rbp-80h]
  struct _CONTEXT Context; // [rsp+98h] [rbp-70h] BYREF
  int v23[2]; // [rsp+568h] [rbp+460h] BYREF
  __int128 v24; // [rsp+570h] [rbp+468h] BYREF

  v16 = (int *)&unk_14001AA50;
  v18 = (__int128 *)v23;
  v23[0] = 1519918440;
  v20 = "client-mallard";
  LOBYTE(a1) = 36;
  v23[1] = 1402523860;
  v17 = 16i64;
  v19 = 8i64;
  v21 = 14i64;
  sub_140001D70(a1, &v16, 3i64, &v24);
  xmmword_140026B58 = v24;
  v1 = IsDebuggerPresent();
  v2 = (int (__fastcall *)(HANDLE, __int64, __int64 *, __int64, _QWORD))qword_140026B40;
  v3 = v1 ? 0x11 : 0;
  if ( qword_140026B40 )
  {
    v12 = 0i64;
    v11 = 0;
    CurrentProcess = GetCurrentProcess();
    if ( v2(CurrentProcess, 7i64, &v12, 8i64, 0i64) >= 0 && v12 )
      v3 ^= 0x22u;
    v5 = (int (__fastcall *)(HANDLE, __int64, int *, __int64, _QWORD))qword_140026B40;
    v6 = GetCurrentProcess();
    if ( v5(v6, 31i64, &v11, 4i64, 0i64) >= 0 && !v11 )
      v3 ^= 0x44u;
  }
  sub_140018800(&Context, 0i64, 1232i64);
  Context.ContextFlags = 1048592;
  CurrentThread = GetCurrentThread();
  if ( GetThreadContext(CurrentThread, &Context)
    && (Context.Dr0 || Context.Dr1 || Context.Dr2 || Context.Dr3 || LOBYTE(Context.Dr7)) )
  {
    v3 ^= 0x88u;
  }
  if ( QueryPerformanceFrequency(&Frequency) )
  {
    if ( QueryPerformanceCounter(&PerformanceCount) )
    {
      Sleep(2u);
      if ( QueryPerformanceCounter(&v13) )
      {
        v8 = v13.QuadPart - PerformanceCount.QuadPart;
        if ( v13.QuadPart - PerformanceCount.QuadPart > Frequency.QuadPart / 4 )
          v3 ^= 0x101u;
      }
    }
  }
  v10 = v3;
  v17 = 4i64;
  LOBYTE(v8) = 98;
  v19 = 16i64;
  v16 = &v10;
  v18 = &v24;
  result = sub_140001D70(v8, &v16, 2i64, &xmmword_140026B88);
  if ( !v3 )
  {
    result = 0i64;
    memset(&xmmword_140026B88, 0, sizeof(xmmword_140026B88));
  }
  return result;
}


// --- Function: sub_1400012A0 ---
__int64 __fastcall sub_1400012A0(char *a1, _OWORD *a2, _DWORD *a3)
{
  unsigned __int64 v3; // rsi
  char *v6; // rbx
  unsigned __int64 v7; // rbp
  unsigned __int64 v8; // rdx
  BOOL v9; // eax
  int v10; // ecx
  int v11; // eax
  unsigned __int64 v12; // rbp
  int v13; // ecx
  int v14; // edx
  char v15; // al
  unsigned int v17; // ebx
  unsigned __int64 v18; // rdi
  unsigned __int64 i; // r14
  int v20; // eax
  int v21; // ecx
  char v22[80]; // [rsp+20h] [rbp-98h]

  v3 = 0i64;
  *a2 = 0i64;
  v6 = a1;
  v7 = 0i64;
  if ( *a1 )
  {
    do
    {
      if ( v7 >= 0x4F )
        break;
      if ( !(unsigned int)sub_140006ED0((unsigned __int8)*v6) && *v6 != 45 )
        v22[v7++] = *v6;
      ++v6;
    }
    while ( *v6 );
    if ( v7 >= 0x50 )
    {
      sub_1400039C8();
      JUMPOUT(0x1400014BBi64);
    }
  }
  v22[v7] = 0;
  if ( !v7 )
    return 0i64;
  v8 = 0i64;
  v9 = (v7 & 1) == 0;
  do
  {
    if ( !v9 )
      goto LABEL_33;
    v10 = v22[v8];
    v11 = v10 - 48;
    if ( (unsigned int)(v10 - 48) > 9 )
    {
      if ( (unsigned int)(v10 - 97) > 5 )
      {
        v11 = v10 - 55;
        if ( (unsigned int)(v10 - 65) > 5 )
          v11 = -1;
      }
      else
      {
        v11 = v10 - 87;
      }
    }
    ++v8;
    v9 = v11 >= 0;
  }
  while ( v8 < v7 );
  if ( !v9 )
  {
LABEL_33:
    v17 = 0;
    v18 = 0i64;
    for ( i = 0i64; i < v7; ++i )
    {
      if ( v22[i] == 61 )
        break;
      v20 = toupper(v22[i]);
      v21 = v20 - 65;
      if ( (unsigned int)(v20 - 65) > 0x19 )
      {
        if ( (unsigned int)(v20 - 50) > 5 )
          return 0i64;
        v21 = v20 - 24;
      }
      if ( v21 < 0 )
        return 0i64;
      v17 += 5;
      for ( LODWORD(v3) = v21 | (32 * v3); v17 >= 8; *((_BYTE *)a2 + v18++) = (unsigned int)v3 >> v17 )
      {
        v17 -= 8;
        if ( v18 >= 0x10 )
          return 0i64;
      }
    }
    if ( v18 - 8 > 8 )
      return 0i64;
    *a3 = v18;
    return 1i64;
  }
  v12 = v7 >> 1;
  if ( v12 - 8 > 8 )
    return 0i64;
  if ( v12 )
  {
    do
    {
      v13 = v22[2 * v3];
      if ( (unsigned int)(v13 - 48) > 9 )
      {
        if ( (unsigned int)(v13 - 97) > 5 )
        {
          if ( (unsigned int)(v13 - 65) > 5 )
            LOBYTE(v13) = -1;
          else
            LOBYTE(v13) = v13 - 55;
        }
        else
        {
          LOBYTE(v13) = v13 - 87;
        }
      }
      v14 = v22[2 * v3 + 1];
      v15 = v14 - 48;
      if ( (unsigned int)(v14 - 48) > 9 )
      {
        if ( (unsigned int)(v14 - 97) > 5 )
        {
          v15 = v14 - 55;
          if ( (unsigned int)(v14 - 65) > 5 )
            v15 = -1;
        }
        else
        {
          v15 = v14 - 87;
        }
      }
      *((_BYTE *)a2 + v3++) = v15 | (16 * v13);
    }
    while ( v3 < v12 );
  }
  *a3 = v12;
  return 1i64;
}


// --- Function: sub_1400014C0 ---
__int64 __fastcall sub_1400014C0(int a1, __int64 a2)
{
  int v2; // edi
  char *v3; // rax
  char *v4; // rbx
  _BYTE *v5; // r10
  signed __int64 v6; // rsi
  __int64 v7; // r14
  int v8; // er8
  char v9; // r9
  int v10; // ecx
  int v11; // ecx
  int v12; // ecx
  int v13; // ecx
  int v14; // ecx
  int v15; // ecx
  int v16; // ecx
  int v17; // ecx
  int v18; // ecx
  int v19; // ecx
  int v20; // edi
  __int128 v21; // xmm1
  __int128 v22; // xmm0
  __int128 v23; // xmm1
  char v24; // al
  __int64 result; // rax
  __int128 v27[5]; // [rsp+60h] [rbp-88h] BYREF

  v2 = dword_14001A370[a1];
  if ( a1 )
  {
    switch ( a1 )
    {
      case 1:
        v3 = (char *)&unk_14001A3E0;
        break;
      case 2:
        v3 = (char *)&unk_14001A430;
        break;
      case 3:
        v3 = (char *)&unk_14001A480;
        break;
      default:
        v3 = (char *)&unk_14001A4D0;
        break;
    }
  }
  else
  {
    v3 = (char *)&unk_14001A390;
  }
  v4 = (char *)((char *)v27 - v3);
  v5 = v3 + 2;
  v6 = (char *)v27 + 1 - v3;
  v7 = -2i64 - (_QWORD)v3;
  do
  {
    v8 = v7 + (_DWORD)v5;
    v9 = 37 * (v7 + (_BYTE)v5);
    v10 = v7 + (_DWORD)v5 + 1664525 * v2 + 1013904223;
    v5[(_QWORD)v4 - 2] = *(v5 - 2) ^ (v9 + 93) ^ BYTE2(v10);
    v11 = v7 + (_DWORD)v5 + 1664525 * v10 + 1013904224;
    v5[v6 - 2] = *(v5 - 1) ^ (v9 - 126) ^ BYTE2(v11);
    v12 = v7 + (_DWORD)v5 + 1664525 * v11 + 1013904225;
    v4[(_QWORD)v5] = *v5 ^ (v9 - 89) ^ BYTE2(v12);
    v13 = v7 + (_DWORD)v5 + 1664525 * v12 + 1013904226;
    v5[v6] = v5[1] ^ (v9 - 52) ^ BYTE2(v13);
    v14 = v7 + (_DWORD)v5 + 1664525 * v13 + 1013904227;
    v5[(char *)v27 + 2 - v3] = v5[2] ^ (v9 - 15) ^ BYTE2(v14);
    v15 = v7 + (_DWORD)v5 + 1664525 * v14 + 1013904228;
    v5[(char *)v27 + 3 - v3] = v5[3] ^ (v9 + 22) ^ BYTE2(v15);
    v16 = v7 + (_DWORD)v5 + 1664525 * v15 + 1013904229;
    v5[(char *)v27 + 4 - v3] = v5[4] ^ (v9 + 59) ^ BYTE2(v16);
    v17 = v7 + (_DWORD)v5 + 1664525 * v16 + 1013904230;
    v5[(char *)v27 + 5 - v3] = v5[5] ^ (v9 + 96) ^ BYTE2(v17);
    v5[(char *)v27 + 6 - v3] = v5[6] ^ (v9 - 123) ^ ((unsigned int)(v7 + (_DWORD)v5 + 1664525 * v17 + 1013904231) >> 16);
    v18 = v7 + (_DWORD)v5 + 1664525 * (v7 + (_DWORD)v5 + 1664525 * v17 + 1013904231) + 1013904232;
    v5[(char *)v27 + 7 - v3] = v5[7] ^ (v9 - 86) ^ BYTE2(v18);
    v19 = v7 + (_DWORD)v5 + 1664525 * v18 + 1013904233;
    v5[(char *)v27 + 8 - v3] = v5[8] ^ (v9 - 49) ^ BYTE2(v19);
    v5[(char *)v27 + 9 - v3] = v5[9] ^ (v9 - 12) ^ ((unsigned int)(v7 + (_DWORD)v5 + 1664525 * v19 + 1013904234) >> 16);
    v5[(char *)v27 + 10 - v3] = v5[10] ^ (v9 + 25) ^ ((unsigned int)(v7
                                                                   + (_DWORD)v5
                                                                   + 1664525
                                                                   * (v7 + (_DWORD)v5 + 1664525 * v19 + 1013904234)
                                                                   + 1013904235) >> 16);
    v5[(char *)v27 + 11 - v3] = v5[11] ^ (v9 + 62) ^ ((unsigned int)(v7
                                                                   + (_DWORD)v5
                                                                   + 1664525
                                                                   * (v7
                                                                    + (_DWORD)v5
                                                                    + 1664525
                                                                    * (v7 + (_DWORD)v5 + 1664525 * v19 + 1013904234)
                                                                    + 1013904235)
                                                                   + 1013904236) >> 16);
    v5[(char *)v27 + 12 - v3] = v5[12] ^ (v9 + 99) ^ ((unsigned int)(v7
                                                                   + (_DWORD)v5
                                                                   + 1664525
                                                                   * (v7
                                                                    + (_DWORD)v5
                                                                    + 1664525
                                                                    * (v7
                                                                     + (_DWORD)v5
                                                                     + 1664525
                                                                     * (v7 + (_DWORD)v5 + 1664525 * v19 + 1013904234)
                                                                     + 1013904235)
                                                                    + 1013904236)
                                                                   + 1013904237) >> 16);
    v5[(char *)v27 + 13 - v3] = v5[13] ^ (v9 - 120) ^ ((unsigned int)(v7
                                                                    + (_DWORD)v5
                                                                    + 1664525
                                                                    * (v7
                                                                     + (_DWORD)v5
                                                                     + 1664525
                                                                     * (v7
                                                                      + (_DWORD)v5
                                                                      + 1664525
                                                                      * (v7
                                                                       + (_DWORD)v5
                                                                       + 1664525
                                                                       * (v7 + (_DWORD)v5 + 1664525 * v19 + 1013904234)
                                                                       + 1013904235)
                                                                      + 1013904236)
                                                                     + 1013904237)
                                                                    + 1013904238) >> 16);
    v20 = v7
        + (_DWORD)v5
        + 1664525
        * (v7
         + (_DWORD)v5
         + 1664525
         * (v7
          + (_DWORD)v5
          + 1664525
          * (v7
           + (_DWORD)v5
           + 1664525 * (v7 + (_DWORD)v5 + 1664525 * (v7 + (_DWORD)v5 + 1664525 * v19 + 1013904234) + 1013904235)
           + 1013904236)
          + 1013904237)
         + 1013904238)
        + 1013904239;
    v5[(char *)v27 + 14 - v3] = v5[14] ^ (v9 - 83) ^ BYTE2(v20);
    v5 += 18;
    v2 = v8 + 1664525 * v20 + 1013904240;
    v5[(char *)v27 + 15 - v3 - 18] = *(v5 - 3) ^ (v9 - 46) ^ BYTE2(v2);
  }
  while ( (unsigned __int64)&v5[v7] < 0x48 );
  v21 = v27[1];
  *(_OWORD *)a2 = v27[0];
  v22 = v27[2];
  *(_OWORD *)(a2 + 16) = v21;
  v23 = v27[3];
  *(_OWORD *)(a2 + 32) = v22;
  *(_OWORD *)(a2 + 48) = v23;
  if ( a1 == 1 )
  {
    *(_BYTE *)a2 ^= byte_140026B98;
    *(_BYTE *)(a2 + 1) ^= byte_140026B99;
    *(_BYTE *)(a2 + 2) ^= byte_140026B9A;
    *(_BYTE *)(a2 + 3) ^= byte_140026B9B;
    *(_BYTE *)(a2 + 4) ^= byte_140026B9C;
    *(_BYTE *)(a2 + 5) ^= byte_140026B9D;
    *(_BYTE *)(a2 + 6) ^= byte_140026B9E;
    *(_BYTE *)(a2 + 7) ^= byte_140026B9F;
    *(_BYTE *)(a2 + 8) ^= byte_140026BA0;
    *(_BYTE *)(a2 + 9) ^= byte_140026BA1;
    *(_BYTE *)(a2 + 10) ^= byte_140026BA2;
    *(_BYTE *)(a2 + 11) ^= byte_140026BA3;
    *(_BYTE *)(a2 + 12) ^= byte_140026B98;
    *(_BYTE *)(a2 + 13) ^= byte_140026B99;
    *(_BYTE *)(a2 + 14) ^= byte_140026B9A;
    v24 = byte_140026B9B;
LABEL_16:
    *(_BYTE *)(a2 + 15) ^= v24;
    goto LABEL_17;
  }
  if ( a1 == 3 )
  {
    *(_BYTE *)a2 ^= byte_140026BA4;
    *(_BYTE *)(a2 + 1) ^= byte_140026BA5;
    *(_BYTE *)(a2 + 2) ^= byte_140026BA6;
    *(_BYTE *)(a2 + 3) ^= byte_140026BA7;
    *(_BYTE *)(a2 + 4) ^= byte_140026BA8;
    *(_BYTE *)(a2 + 5) ^= byte_140026BA9;
    *(_BYTE *)(a2 + 6) ^= byte_140026BAA;
    *(_BYTE *)(a2 + 7) ^= byte_140026BAB;
    *(_BYTE *)(a2 + 8) ^= byte_140026BAC;
    *(_BYTE *)(a2 + 9) ^= byte_140026BAD;
    *(_BYTE *)(a2 + 10) ^= byte_140026BAE;
    *(_BYTE *)(a2 + 11) ^= byte_140026BAF;
    *(_BYTE *)(a2 + 12) ^= byte_140026BB0;
    *(_BYTE *)(a2 + 13) ^= byte_140026BA4;
    *(_BYTE *)(a2 + 14) ^= byte_140026BA5;
    v24 = byte_140026BA6;
    goto LABEL_16;
  }
LABEL_17:
  result = 0i64;
  memset(v27, 0, 0x48ui64);
  return result;
}


// --- Function: sub_140001A90 ---
__int64 __fastcall sub_140001A90(__int64 a1, __int64 a2, unsigned __int64 a3)
{
  __int64 v3; // r10
  __int64 v4; // r11
  _DWORD *v7; // rcx
  int v8; // eax
  __int64 v9; // r9
  _DWORD *v10; // rcx
  int v11; // eax
  __int64 v12; // r9
  _DWORD *v13; // rcx
  int v14; // eax
  __int64 v15; // r8
  _DWORD *v16; // rcx
  __int64 result; // rax
  unsigned __int64 i; // rbx
  int v19; // er9
  __int64 v20; // r8
  _DWORD *v21; // rcx

  v3 = a1;
  v4 = *(_DWORD *)(a1 + 16) & 3;
  *(_DWORD *)(a1 + 4 * v4) ^= (unsigned __int8)a3 << (8 * (*(_BYTE *)(a1 + 16) & 3));
  v7 = (_DWORD *)(a1 + 4i64 * (((_BYTE)v4 + 1) & 3));
  *v7 += *(_DWORD *)(v3 + 16) + (unsigned __int8)a3 + *(unsigned __int8 *)(v3 + 20);
  v8 = *(_DWORD *)(v3 + 16) + 1;
  *(_DWORD *)(v3 + 16) = v8;
  if ( (v8 & 3) == 0 )
    sub_140001C80(v3, v8 + (unsigned int)*(unsigned __int8 *)(v3 + 20));
  v9 = *(_DWORD *)(v3 + 16) & 3;
  *(_DWORD *)(v3 + 4 * v9) ^= BYTE1(a3) << (8 * (*(_BYTE *)(v3 + 16) & 3));
  v10 = (_DWORD *)(v3 + 4i64 * (((_BYTE)v9 + 1) & 3));
  *v10 += *(_DWORD *)(v3 + 16) + BYTE1(a3) + *(unsigned __int8 *)(v3 + 20);
  v11 = *(_DWORD *)(v3 + 16) + 1;
  *(_DWORD *)(v3 + 16) = v11;
  if ( (v11 & 3) == 0 )
    sub_140001C80(v3, v11 + (unsigned int)*(unsigned __int8 *)(v3 + 20));
  v12 = *(_DWORD *)(v3 + 16) & 3;
  *(_DWORD *)(v3 + 4 * v12) ^= BYTE2(a3) << (8 * (*(_BYTE *)(v3 + 16) & 3));
  v13 = (_DWORD *)(v3 + 4i64 * (((_BYTE)v12 + 1) & 3));
  *v13 += *(_DWORD *)(v3 + 16) + BYTE2(a3) + *(unsigned __int8 *)(v3 + 20);
  v14 = *(_DWORD *)(v3 + 16) + 1;
  *(_DWORD *)(v3 + 16) = v14;
  if ( (v14 & 3) == 0 )
    sub_140001C80(v3, v14 + (unsigned int)*(unsigned __int8 *)(v3 + 20));
  v15 = *(_DWORD *)(v3 + 16) & 3;
  *(_DWORD *)(v3 + 4 * v15) ^= BYTE3(a3) << (8 * (*(_BYTE *)(v3 + 16) & 3));
  v16 = (_DWORD *)(v3 + 4i64 * (((_BYTE)v15 + 1) & 3));
  *v16 += *(_DWORD *)(v3 + 16) + BYTE3(a3) + *(unsigned __int8 *)(v3 + 20);
  result = (unsigned int)(*(_DWORD *)(v3 + 16) + 1);
  *(_DWORD *)(v3 + 16) = result;
  if ( (result & 3) == 0 )
    result = sub_140001C80(v3, (unsigned int)result + *(unsigned __int8 *)(v3 + 20));
  for ( i = 0i64; i < a3; ++i )
  {
    v19 = *(unsigned __int8 *)(a2 + i);
    v20 = *(_DWORD *)(v3 + 16) & 3;
    *(_DWORD *)(v3 + 4 * v20) ^= v19 << (8 * (*(_BYTE *)(v3 + 16) & 3));
    v21 = (_DWORD *)(v3 + 4i64 * (((_BYTE)v20 + 1) & 3));
    *v21 += *(_DWORD *)(v3 + 16) + v19 + *(unsigned __int8 *)(v3 + 20);
    result = (unsigned int)(*(_DWORD *)(v3 + 16) + 1);
    *(_DWORD *)(v3 + 16) = result;
    if ( (result & 3) == 0 )
      result = sub_140001C80(v3, (unsigned int)result + *(unsigned __int8 *)(v3 + 20));
  }
  return result;
}


// --- Function: sub_140001C80 ---
__int64 __fastcall sub_140001C80(_DWORD *a1, unsigned int a2)
{
  int v2; // ebx
  int v3; // er9
  int v4; // er8
  int v5; // ebx
  int v6; // er9
  __int64 result; // rax

  v2 = a1[1];
  v3 = a1[2];
  v4 = *a1 + __ROL4__(v2 ^ (a2 - 1640531527), (a2 + 15 * (a2 / 0x11) + 3) & 0x1F);
  a1[1] = v4;
  v5 = __ROL4__(v4 + v3 + 2135587861, (a2 % 0xD + 5) & 0x1F) ^ v2;
  v6 = a1[3] + __ROL4__(v4 ^ 0xA5A5A5A5, (a2 % 0xB + 7) & 0x1F) + v3;
  *a1 = v6;
  result = (unsigned int)(a1[3] ^ __ROR4__(v6 + v5 - 2048144789, (a2 % 7 + 11) & 0x1F));
  a1[3] = v5;
  a1[2] = result;
  return result;
}


// --- Function: sub_140001D70 ---
__int64 __fastcall sub_140001D70(unsigned __int8 a1, __int64 a2, unsigned int a3, _BYTE *a4)
{
  int v5; // edx
  int v6; // esi
  int v7; // er9
  unsigned int v8; // er12
  unsigned int v9; // er15
  __int64 v10; // rdi
  unsigned int v11; // er13
  __int64 v12; // r14
  int v13; // er11
  int v14; // edi
  unsigned int v15; // er8
  int v16; // er9
  unsigned int v17; // ebx
  int v18; // esi
  int v19; // er8
  int v20; // er9
  int v21; // er11
  int v22; // edi
  int v23; // er8
  char v24; // cl
  unsigned int v25; // er10
  unsigned int v26; // er15
  int v27; // er9
  __int64 result; // rax
  int v30; // [rsp+28h] [rbp-60h] BYREF
  unsigned int v31; // [rsp+2Ch] [rbp-5Ch]
  int v32; // [rsp+30h] [rbp-58h]
  unsigned int v33; // [rsp+34h] [rbp-54h]
  int v34; // [rsp+38h] [rbp-50h]
  unsigned __int8 v35; // [rsp+3Ch] [rbp-4Ch]

  v5 = 0;
  v6 = a1 ^ 0x243F6A88;
  v7 = (a1 << 24) ^ 0x13198A2E;
  v30 = v6;
  v32 = v7;
  v8 = (73244475 * a1) ^ 0x3707344;
  v34 = 0;
  v9 = (-1640531527 * a3) ^ 0x85A308D3;
  v33 = v8;
  v31 = v9;
  v35 = a1;
  if ( a3 )
  {
    v10 = a3;
    do
    {
      sub_140001A90((__int64)&v30, *(_QWORD *)a2, *(_QWORD *)(a2 + 8));
      a2 += 16i64;
      --v10;
    }
    while ( v10 );
    a1 = v35;
    v5 = v34;
    v8 = v33;
    v7 = v32;
    v9 = v31;
    v6 = v30;
  }
  v11 = a1 + v5 + 1;
  v12 = 3i64;
  do
  {
    v13 = v6 + __ROL4__(v9 ^ (v11 - 1640531527), (v11 + 15 * (v11 / 0x11) + 3) & 0x1F);
    v14 = v9 ^ __ROL4__(v7 + v13 + 2135587861, (v11 % 0xD + 5) & 0x1F);
    v15 = v7 + v8 + __ROL4__(v13 ^ 0xA5A5A5A5, (v11 % 0xB + 7) & 0x1F);
    v16 = v8 ^ __ROR4__(v14 + v15 - 2048144789, (v11 % 7 + 11) & 0x1F);
    v17 = v15 + __ROL4__(v13 ^ (v11 - 1640531526), (v11 + 1 + 15 * ((v11 + 1) / 0x11) + 3) & 0x1F);
    v18 = v13 ^ __ROL4__(v17 + v16 + 2135587861, ((v11 + 1) % 0xD + 5) & 0x1F);
    v19 = v14 + v16 + __ROL4__(v17 ^ 0xA5A5A5A5, ((v11 + 1) % 0xB + 7) & 0x1F);
    v20 = v14 ^ __ROR4__(v19 + v18 - 2048144789, ((v11 + 1) % 7 + 11) & 0x1F);
    v21 = v19 + __ROL4__(v17 ^ (v11 - 1640531525), (v11 + 2 + 15 * ((v11 + 2) / 0x11) + 3) & 0x1F);
    v22 = v17 ^ __ROL4__(v21 + v20 + 2135587861, ((v11 + 2) % 0xD + 5) & 0x1F);
    v23 = v20 + v18 + __ROL4__(v21 ^ 0xA5A5A5A5, ((v11 + 2) % 0xB + 7) & 0x1F);
    v24 = ((v11 + 2) % 7 + 11) & 0x1F;
    v25 = v11 + 3;
    v26 = v11 - 1640531524;
    v11 += 4;
    v27 = v18 ^ __ROR4__(v23 + v22 - 2048144789, v24);
    v9 = v23 + __ROL4__(v21 ^ v26, (v25 + 15 * (v25 / 0x11) + 3) & 0x1F);
    v8 = v21 ^ __ROL4__(v9 + v27 + 2135587861, (v25 % 0xD + 5) & 0x1F);
    v6 = v27 + v22 + __ROL4__(v9 ^ 0xA5A5A5A5, (v25 % 0xB + 7) & 0x1F);
    v7 = v22 ^ __ROR4__(v6 + v8 - 2048144789, (v25 % 7 + 11) & 0x1F);
    --v12;
  }
  while ( v12 );
  a4[1] = BYTE1(v6);
  a4[2] = BYTE2(v6);
  a4[5] = BYTE1(v9);
  a4[6] = BYTE2(v9);
  a4[9] = BYTE1(v7);
  a4[10] = BYTE2(v7);
  a4[13] = BYTE1(v8);
  result = HIWORD(v8);
  *a4 = v6;
  a4[4] = v9;
  a4[8] = v7;
  a4[12] = v8;
  a4[15] = HIBYTE(v8);
  a4[3] = HIBYTE(v6);
  a4[7] = HIBYTE(v9);
  a4[11] = HIBYTE(v7);
  a4[14] = BYTE2(v8);
  return result;
}


// --- Function: sub_140002200 ---
__int64 __fastcall sub_140002200(
        __int64 a1,
        unsigned __int64 a2,
        __int64 a3,
        unsigned __int64 a4,
        unsigned __int64 *a5)
{
  unsigned int v5; // ebp
  unsigned __int64 v10; // rax
  unsigned __int64 v11; // rdi
  unsigned int v12; // esi
  unsigned int v13; // ecx
  char v14; // cl
  unsigned __int64 v15; // rdx
  char v16; // dl
  __int64 v17; // rcx
  unsigned __int8 v18; // cl
  unsigned __int64 v19; // rax
  _BYTE *v20; // r8
  _BYTE *v21; // rdx
  char v22; // r8
  char *v23; // r10
  char v24; // r9
  char *v25; // r10
  unsigned __int8 v26; // dl
  char *v27; // r8
  char *v28; // rdx
  char v29; // r9
  unsigned __int8 v30; // cl
  unsigned __int8 v31; // dl
  _BYTE *v32; // r8
  char v33; // cl
  unsigned __int8 v34; // cl
  __int64 v36; // [rsp+0h] [rbp-38h] BYREF

  v5 = 0;
  v36 = 0i64;
  v10 = 0i64;
  v11 = 0i64;
  v12 = 0;
  while ( v10 < a2 )
  {
    v13 = v12++;
    if ( v13 >= 0x4E20 )
      break;
    v14 = *(_BYTE *)(a1 + v10);
    v15 = v10 + 3;
    if ( v14 == 17 && v15 <= a2 )
    {
      v16 = *(_BYTE *)(a1 + v10 + 2);
      v17 = *(_BYTE *)(a1 + v10 + 1) & 7;
      v10 += 3i64;
      *((_BYTE *)&v36 + v17) = v16;
    }
    else
    {
      switch ( v14 )
      {
        case 34:
          if ( v15 > a2 )
            return 0i64;
          v18 = *(_BYTE *)(a1 + v10 + 1) & 7;
          v19 = v10 + 2;
          v20 = (_BYTE *)(a1 + v19);
          v10 = v19 + 1;
          *((_BYTE *)&v36 + v18) ^= *v20;
          break;
        case 51:
          if ( v15 > a2 )
            return 0i64;
          v21 = (char *)&v36 + (*(_BYTE *)(a1 + v10 + 1) & 7);
          *v21 += *(_BYTE *)(a1 + v10 + 2);
          v10 += 3i64;
          break;
        case 68:
          if ( v15 > a2 )
            return 0i64;
          v22 = *(_BYTE *)(a1 + v10 + 2) & 7;
          v23 = (char *)&v36 + (*(_BYTE *)(a1 + v10 + 1) & 7);
          v10 += 3i64;
          *v23 = __ROL1__(*v23, v22);
          break;
        case 85:
          if ( v15 > a2 )
            return 0i64;
          v24 = *(_BYTE *)(a1 + v10 + 2) & 7;
          v25 = (char *)&v36 + (*(_BYTE *)(a1 + v10 + 1) & 7);
          v10 += 3i64;
          *v25 = __ROR1__(*v25, v24);
          break;
        case 102:
          if ( v15 > a2 )
            return 0i64;
          v26 = *(_BYTE *)(a1 + v10 + 2) & 7;
          v27 = (char *)&v36 + (*(_BYTE *)(a1 + v10 + 1) & 7);
          v10 += 3i64;
          v28 = (char *)&v36 + v26;
          v29 = *v27;
          *v27 = *v28;
          *v28 = v29;
          break;
        case 119:
          if ( v10 + 2 > a2 )
            return 0i64;
          v30 = *(_BYTE *)(a1 + v10 + 1) & 7;
          v10 += 2i64;
          *((_BYTE *)&v36 + v30) = 123 - 59 * *((_BYTE *)&v36 + v30);
          break;
        case -120:
          if ( v15 > a2 )
            return 0i64;
          v31 = *(_BYTE *)(a1 + v10 + 2) & 7;
          v32 = (char *)&v36 + (*(_BYTE *)(a1 + v10 + 1) & 7);
          v10 += 3i64;
          *v32 = (*v32 + __ROR1__(*((_BYTE *)&v36 + v31), 5)) ^ 0xA7;
          break;
        case -103:
          if ( v10 + 2 > a2 )
            return 0i64;
          v33 = *(_BYTE *)(a1 + v10 + 1);
          v10 += 2i64;
          v34 = v33 & 7;
          if ( v11 < a4 )
            *(_BYTE *)(a3 + v11++) = *((_BYTE *)&v36 + v34);
          break;
        case -63:
          v10 += 3i64;
          if ( v15 > a2 )
            return 0i64;
          break;
        case -62:
          if ( v10 + 2 > a2 )
            return 0i64;
          v10 += *(unsigned __int8 *)(a1 + v10 + 1) + 2i64;
          break;
        case -86:
          *a5 = v11;
          LOBYTE(v5) = v11 == a4;
          return v5;
        default:
          return 0i64;
      }
    }
  }
  return 0i64;
}


// --- Function: sub_140002500 ---
__int64 __fastcall sub_140002500(unsigned int a1, __int64 a2, unsigned int a3)
{
  unsigned int v5; // er15
  __int64 v7; // rbx
  unsigned __int64 v8; // rdi
  ULONGLONG TickCount64; // rax
  __m128 v10; // xmm1
  __m128 v11; // xmm1
  __m128 v12; // xmm0
  __int64 result; // rax
  char v14[4]; // [rsp+40h] [rbp-C0h] BYREF
  DWORD BytesReturned[3]; // [rsp+44h] [rbp-BCh] BYREF
  __int128 *v16; // [rsp+50h] [rbp-B0h] BYREF
  __int64 v17; // [rsp+58h] [rbp-A8h]
  __int128 *v18; // [rsp+60h] [rbp-A0h]
  __int64 v19; // [rsp+68h] [rbp-98h]
  LARGE_INTEGER *v20; // [rsp+70h] [rbp-90h]
  __int64 v21; // [rsp+78h] [rbp-88h]
  __m128 *p_PerformanceCount; // [rsp+80h] [rbp-80h]
  __int64 v23; // [rsp+88h] [rbp-78h]
  char *v24; // [rsp+90h] [rbp-70h]
  __int64 v25; // [rsp+98h] [rbp-68h]
  __int64 v26; // [rsp+A0h] [rbp-60h]
  __int64 v27; // [rsp+A8h] [rbp-58h]
  _DWORD OutBuffer[2]; // [rsp+B0h] [rbp-50h] BYREF
  __int64 OutBuffer_8; // [rsp+B8h] [rbp-48h]
  __int128 v30; // [rsp+C0h] [rbp-40h] BYREF
  __int128 v31; // [rsp+D0h] [rbp-30h] BYREF
  __int128 v32; // [rsp+E0h] [rbp-20h] BYREF
  __int128 v33; // [rsp+F0h] [rbp-10h] BYREF
  __int128 v34; // [rsp+100h] [rbp+0h]
  char v35[64]; // [rsp+110h] [rbp+10h] BYREF
  LARGE_INTEGER PerformanceCount; // [rsp+150h] [rbp+50h] BYREF
  __int128 v37; // [rsp+158h] [rbp+58h] BYREF
  __m128 v38; // [rsp+168h] [rbp+68h] BYREF

  v5 = 0;
  BytesReturned[0] = 0;
  sub_1400014C0(a1, (__int64)v35);
  OutBuffer[0] = 1146443314;
  OutBuffer[1] = a1;
  v7 = a3;
  OutBuffer_8 = a3;
  v30 = (unsigned __int64)qword_140026B48;
  v31 = 0i64;
  v32 = 0i64;
  v33 = 0i64;
  v34 = 0i64;
  sub_140018160((char *)&v31 + 8, a2, a3);
  QueryPerformanceCounter(&PerformanceCount);
  v8 = ((unsigned __int64)a1 << 56) ^ __rdtsc();
  TickCount64 = GetTickCount64();
  *(_QWORD *)&v37 = v8;
  *((_QWORD *)&v37 + 1) = PerformanceCount.QuadPart ^ qword_140026B48 ^ (TickCount64 << 7);
  v17 = 16i64;
  v16 = &v37;
  v18 = &xmmword_140026B78;
  v19 = 16i64;
  sub_140001D70(a1 - 80, (__int64)&v16, 2u, (_BYTE *)&v30 + 8);
  PerformanceCount.QuadPart = qword_140026B50;
  v14[0] = a1;
  v16 = (__int128 *)v14;
  v17 = 1i64;
  p_PerformanceCount = (__m128 *)&PerformanceCount;
  v18 = (__int128 *)a2;
  v24 = v35;
  v26 = (__int64)&v30 + 8;
  v19 = v7;
  v20 = (LARGE_INTEGER *)&xmmword_140026B78;
  v21 = 16i64;
  v23 = 8i64;
  v25 = 16i64;
  v27 = 16i64;
  sub_140001D70(a1 + 48, (__int64)&v16, 6u, (_BYTE *)&v32 + 8);
  if ( DeviceIoControl(hObject, 0x222484u, OutBuffer, 0x60u, OutBuffer, 0x60u, BytesReturned, 0i64)
    && BytesReturned[0] >= 0x60
    && OutBuffer[0] == 1146443314 )
  {
    PerformanceCount.QuadPart = qword_140026B50;
    v17 = 16i64;
    v16 = &xmmword_140026B58;
    v19 = 16i64;
    v18 = &xmmword_140026B68;
    v21 = 8i64;
    v20 = &PerformanceCount;
    sub_140001D70(0x61u, (__int64)&v16, 3u, &v37);
    v10 = (__m128)_mm_loadu_si128((const __m128i *)&v37);
    v16 = (__int128 *)&v35[16];
    v17 = 16i64;
    v18 = (__int128 *)((char *)&v30 + 8);
    v19 = 16i64;
    p_PerformanceCount = &v38;
    v20 = (LARGE_INTEGER *)&xmmword_140026B78;
    v38 = _mm_xor_ps(v10, (__m128)_mm_loadu_si128((const __m128i *)&xmmword_140026B88));
    v21 = 16i64;
    v23 = 16i64;
    sub_140001D70(a1 - 96, (__int64)&v16, 4u, &v37);
    v11 = (__m128)_mm_loadu_si128((const __m128i *)&v37);
    v12 = (__m128)_mm_loadu_si128((const __m128i *)((char *)&v33 + 8));
    v18 = (__int128 *)v14;
    v14[0] = a1;
    v16 = &xmmword_140026B78;
    v20 = (LARGE_INTEGER *)&v32 + 1;
    v17 = 16i64;
    v19 = 1i64;
    v21 = 16i64;
    p_PerformanceCount = (__m128 *)((char *)&unk_140026BD0 + 16 * a1);
    *p_PerformanceCount = _mm_xor_ps(v11, v12);
    v23 = 16i64;
    sub_140001D70(a1 + 112, (__int64)&v16, 4u, &v37);
    xmmword_140026B78 = v37;
    if ( *((_QWORD *)&v34 + 1) == __PAIR64__(a1 + 1, 1364541763) )
      dword_140026C20 = HIDWORD(v34);
    memset(&v37, 0, sizeof(v37));
    memset(&v38, 0, sizeof(v38));
    LOBYTE(v5) = DWORD2(v34) == 1364541763;
    memset(v35, 0, sizeof(v35));
    return v5;
  }
  else
  {
    result = 0i64;
    memset(v35, 0, sizeof(v35));
  }
  return result;
}


// --- Function: sub_1400028B0 ---
__int64 sub_1400028B0()
{
  unsigned __int64 v0; // rbx
  HANDLE ProcessHeap; // rax
  char *v2; // rsi
  HANDLE v3; // rax
  _BYTE *v4; // rax
  _BYTE *v5; // r14
  int v6; // ecx
  int v7; // ecx
  int v8; // ecx
  int v9; // ecx
  int v10; // ecx
  int v11; // ecx
  int v12; // ecx
  int v13; // ecx
  int v14; // ecx
  int v15; // ecx
  int v16; // ecx
  int v17; // ecx
  int v18; // ecx
  int v19; // ecx
  int v20; // ecx
  int v21; // edx
  HANDLE v22; // rax
  HANDLE v23; // rax
  DWORD BytesReturned; // [rsp+40h] [rbp-C0h] BYREF
  DWORD lpBytesReturned[3]; // [rsp+44h] [rbp-BCh] BYREF
  __int64 v27[16]; // [rsp+50h] [rbp-B0h] BYREF
  __int64 v28[16]; // [rsp+D0h] [rbp-30h] BYREF
  _QWORD InBuffer[2]; // [rsp+150h] [rbp+50h] BYREF
  __int128 v30; // [rsp+160h] [rbp+60h]
  __int128 v31; // [rsp+170h] [rbp+70h]
  __int128 v32; // [rsp+180h] [rbp+80h]
  __int128 v33; // [rsp+190h] [rbp+90h]
  __int128 v34; // [rsp+1A0h] [rbp+A0h]
  __int64 v35; // [rsp+1B0h] [rbp+B0h]
  __int64 v36[7]; // [rsp+1C0h] [rbp+C0h] BYREF
  __int64 OutBuffer[4]; // [rsp+1F8h] [rbp+F8h] BYREF

  v0 = 0i64;
  OutBuffer[1] = qword_140026B48;
  lpBytesReturned[0] = 0;
  BytesReturned = 0;
  OutBuffer[0] = 1146443314i64;
  OutBuffer[2] = 0i64;
  if ( !DeviceIoControl(hObject, 0x222488u, OutBuffer, 0x18u, OutBuffer, 0x18u, &BytesReturned, 0i64) )
    return 0i64;
  if ( BytesReturned < 0x18 )
    return 0i64;
  if ( LODWORD(OutBuffer[0]) != 1146443314 )
    return 0i64;
  if ( OutBuffer[2] != 5 )
    return 0i64;
  v35 = 0i64;
  InBuffer[1] = qword_140026B48;
  v31 = 0i64;
  v32 = 0i64;
  v33 = 0i64;
  InBuffer[0] = 1146443314i64;
  v34 = 0i64;
  v30 = xmmword_140026B78;
  if ( !DeviceIoControl(hObject, 0x22248Cu, InBuffer, 0x68u, InBuffer, 0x68u, lpBytesReturned, 0i64)
    || lpBytesReturned[0] < 0x68
    || v35 != 0x5155414300000009i64 )
  {
    return 0i64;
  }
  ProcessHeap = GetProcessHeap();
  v2 = (char *)HeapAlloc(ProcessHeap, 0, 0x25ui64);
  v3 = GetProcessHeap();
  v4 = HeapAlloc(v3, 0, 0x26ui64);
  v5 = v4;
  if ( v2 )
  {
    if ( v4 )
    {
      v6 = 1699610411;
      do
      {
        v7 = v0 + 1664525 * v6 + 1013904223;
        *((_BYTE *)v36 + v0) = (37 * v0 + 93) ^ byte_14001A9F8[v0] ^ BYTE2(v7);
        v8 = v0 + 1664525 * v7 + 1013904224;
        *((_BYTE *)v36 + v0 + 1) = (37 * v0 - 126) ^ byte_14001A9F8[v0 + 1] ^ BYTE2(v8);
        v9 = v0 + 1664525 * v8 + 1013904225;
        *((_BYTE *)v36 + v0 + 2) = (37 * v0 - 89) ^ byte_14001A9F8[v0 + 2] ^ BYTE2(v9);
        v10 = v0 + 1664525 * v9 + 1013904226;
        *((_BYTE *)v36 + v0 + 3) = (37 * v0 - 52) ^ byte_14001A9F8[v0 + 3] ^ BYTE2(v10);
        v11 = v0 + 1664525 * v10 + 1013904227;
        *((_BYTE *)v36 + v0 + 4) = (37 * v0 - 15) ^ byte_14001A9F8[v0 + 4] ^ BYTE2(v11);
        v12 = v0 + 1664525 * v11 + 1013904228;
        *((_BYTE *)v36 + v0 + 5) = (37 * v0 + 22) ^ byte_14001A9F8[v0 + 5] ^ BYTE2(v12);
        v13 = v0 + 1664525 * v12 + 1013904229;
        *((_BYTE *)v36 + v0 + 6) = (37 * v0 + 59) ^ byte_14001A9F8[v0 + 6] ^ BYTE2(v13);
        v14 = v0 + 1664525 * v13 + 1013904230;
        *((_BYTE *)v36 + v0 + 7) = (37 * v0 + 96) ^ byte_14001A9F8[v0 + 7] ^ BYTE2(v14);
        *((_BYTE *)&v36[1] + v0) = (37 * v0 - 123) ^ byte_14001A9F8[v0 + 8] ^ ((unsigned int)(v0
                                                                                            + 1664525 * v14
                                                                                            + 1013904231) >> 16);
        v15 = v0 + 1664525 * (v0 + 1664525 * v14 + 1013904231) + 1013904232;
        *((_BYTE *)&v36[1] + v0 + 1) = (37 * v0 - 86) ^ byte_14001A9F8[v0 + 9] ^ BYTE2(v15);
        v16 = v0 + 1664525 * v15 + 1013904233;
        *((_BYTE *)&v36[1] + v0 + 2) = (37 * v0 - 49) ^ byte_14001A9F8[v0 + 10] ^ BYTE2(v16);
        v17 = v0 + 1664525 * v16 + 1013904234;
        *((_BYTE *)&v36[1] + v0 + 3) = (37 * v0 - 12) ^ byte_14001A9F8[v0 + 11] ^ BYTE2(v17);
        v18 = v0 + 1664525 * v17 + 1013904235;
        *((_BYTE *)&v36[1] + v0 + 4) = (37 * v0 + 25) ^ byte_14001A9F8[v0 + 12] ^ BYTE2(v18);
        v19 = v0 + 1664525 * v18 + 1013904236;
        *((_BYTE *)&v36[1] + v0 + 5) = (37 * v0 + 62) ^ byte_14001A9F8[v0 + 13] ^ BYTE2(v19);
        v20 = v0 + 1664525 * v19 + 1013904237;
        *((_BYTE *)&v36[1] + v0 + 6) = (37 * v0 + 99) ^ byte_14001A9F8[v0 + 14] ^ BYTE2(v20);
        v21 = v0 + 1664525 * v20 + 1013904238;
        *((_BYTE *)&v36[1] + v0 + 7) = (37 * v0 - 120) ^ byte_14001A9F8[v0 + 15] ^ BYTE2(v21);
        v6 = v0 + 1664525 * v21 + 1013904239;
        *((_BYTE *)&v36[2] + v0) = (37 * v0 - 83) ^ byte_14001A9F8[v0 + 16] ^ BYTE2(v6);
        v0 += 17i64;
      }
      while ( v0 < 0x33 );
      *(_QWORD *)v2 = v36[0];
      v2[8] = v36[1];
      *(_QWORD *)(v2 + 9) = v31;
      v2[17] = BYTE8(v31);
      *(_QWORD *)(v2 + 18) = qword_140026BB1;
      v2[26] = byte_140026BB9;
      v2[27] = BYTE1(v36[1]) ^ byte_140026BF0;
      v2[28] = BYTE2(v36[1]) ^ byte_140026BF1;
      v2[29] = BYTE3(v36[1]) ^ byte_140026BF2;
      v2[30] = BYTE4(v36[1]) ^ byte_140026BF3;
      v2[31] = BYTE5(v36[1]) ^ byte_140026BF4;
      v2[32] = BYTE6(v36[1]) ^ byte_140026BF5;
      v2[33] = HIBYTE(v36[1]) ^ byte_140026BF6;
      v2[34] = LOBYTE(v36[2]) ^ byte_140026BF7;
      v2[35] = BYTE1(v36[2]) ^ byte_140026BF8;
      v2[36] = BYTE2(v36[2]) ^ byte_140026BF9;
      v27[0] = (__int64)"pond-left";
      v27[14] = (__int64)&v36[2] + 3;
      v28[0] = (__int64)"pond-right";
      v28[2] = (__int64)&v36[2] + 3;
      v27[1] = 9i64;
      v27[2] = (__int64)&unk_140026BD0;
      v27[3] = 16i64;
      v27[4] = (__int64)&unk_140026BE0;
      v27[5] = 16i64;
      v27[6] = (__int64)&byte_140026BF0;
      v27[7] = 16i64;
      v27[8] = (__int64)&unk_140026C00;
      v27[9] = 16i64;
      v27[10] = (__int64)&unk_140026C10;
      v27[11] = 16i64;
      v27[12] = (__int64)&unk_140026BBA;
      v27[13] = 16i64;
      v27[15] = 16i64;
      v28[1] = 10i64;
      v28[3] = 16i64;
      v28[4] = (__int64)&unk_140026BBA;
      v28[5] = 16i64;
      v28[6] = (__int64)&unk_140026C10;
      v28[7] = 16i64;
      v28[8] = (__int64)&unk_140026C00;
      v28[9] = 16i64;
      v28[10] = (__int64)&byte_140026BF0;
      v28[11] = 16i64;
      v28[12] = (__int64)&unk_140026BE0;
      v28[13] = 16i64;
      v28[14] = (__int64)&unk_140026BD0;
      v28[15] = 16i64;
      sub_140001D70(0x91u, (__int64)v27, 8u, OutBuffer);
      sub_140001D70(0x92u, (__int64)v28, 8u, &OutBuffer[2]);
      sub_140003010(OutBuffer, v2, 37i64, v5);
      v5[37] = 0;
      sub_140003870("%s\n", v5);
      LODWORD(v0) = 1;
    }
    memset(v2, 0, 0x25ui64);
    v22 = GetProcessHeap();
    HeapFree(v22, 0, v2);
  }
  if ( v5 )
  {
    memset(v5, 0, 0x26ui64);
    v23 = GetProcessHeap();
    HeapFree(v23, 0, v5);
  }
  memset(OutBuffer, 0, sizeof(OutBuffer));
  memset(v36, 0, 0x33ui64);
  return (unsigned int)v0;
}


// --- Function: sub_140003010 ---
__int64 __fastcall sub_140003010(unsigned __int8 *a1, __int64 a2, unsigned __int64 a3, __int64 a4)
{
  int v6; // er11
  int v7; // ebx
  __int64 result; // rax
  char v9; // bp
  unsigned __int64 v10; // r10
  int v11; // esi
  __int64 v12; // r15
  unsigned int v13; // er8
  int v14; // edi
  int v15; // er9
  char v16; // cl
  int v17; // eax
  char *v18; // rdx
  char v19; // r9

  v6 = (*a1 | ((a1[1] | (*((unsigned __int16 *)a1 + 1) << 8)) << 8)) ^ (a1[16] | ((a1[17] | (*((unsigned __int16 *)a1 + 9) << 8)) << 8));
  v7 = (a1[4] | ((a1[5] | (*((unsigned __int16 *)a1 + 3) << 8)) << 8)) ^ (a1[20] | ((a1[21] | ((a1[22] | (a1[23] << 8)) << 8)) << 8));
  result = (a1[8] | ((a1[9] | (*((unsigned __int16 *)a1 + 5) << 8)) << 8)) ^ (a1[24] | ((a1[25] | (*((unsigned __int16 *)a1 + 13) << 8)) << 8));
  v9 = -89;
  v10 = 0i64;
  v11 = (a1[12] | ((a1[13] | (*((unsigned __int16 *)a1 + 7) << 8)) << 8)) ^ (a1[28] | ((a1[29] | (*((unsigned __int16 *)a1
                                                                                                  + 15) << 8)) << 8));
  if ( a3 )
  {
    v12 = a4 - a2;
    do
    {
      v13 = 0;
      do
      {
        v14 = __ROL4__(v7 ^ (v10 + 17 + v13), (v13 + 5) & 0x1F) + v6;
        v15 = __ROR4__(result + v14 + 1831565813, (v13 + 7) & 0x1F) ^ v7;
        v7 = v14;
        v16 = (v13 + 11) & 0x1F;
        v17 = v10 + __ROL4__(v15 ^ v11, (v13++ + 9) & 0x1F) + result;
        v6 = v17;
        result = (unsigned int)v11 ^ __ROL4__(v14 + 461845907 + v17, v16);
        v11 = v15;
      }
      while ( v13 < 4 );
      v18 = (char *)(v10 + a2);
      v19 = v10 ^ *(_BYTE *)(v10 + a2) ^ BYTE2(result) ^ BYTE1(v14) ^ HIBYTE(v15);
      ++v10;
      v18[v12] = v9 ^ v6 ^ v19;
      v9 = *v18;
    }
    while ( v10 < a3 );
  }
  return result;
}


// --- Function: sub_140003230 ---
void *sub_140003230()
{
  return &unk_140026B30;
}


// --- Function: main ---
int __cdecl main(int argc, const char **argv, const char **envp)
{
  unsigned __int64 v3; // rsi
  HMODULE ModuleHandleA; // rax
  HMODULE v5; // r10
  __int64 v6; // rcx
  unsigned int *v7; // r8
  char *v8; // rbx
  unsigned int v9; // er11
  char *v10; // r14
  unsigned int v11; // er9
  const char *v12; // rdx
  char *v13; // rax
  char i; // cl
  __int64 v15; // rax
  HANDLE ProcessHeap; // rax
  _BYTE *v17; // rax
  _BYTE *v18; // r14
  unsigned int v19; // er12
  unsigned int v20; // ebx
  unsigned int v21; // er15
  __int64 v22; // r8
  unsigned __int64 j; // rdi
  __int64 v24; // rdi
  unsigned __int64 k; // rdx
  char v26; // cl
  __int64 v27; // rdi
  unsigned __int64 m; // rdx
  char v29; // cl
  int v30; // ebx
  HANDLE v31; // rax
  __int64 v32; // rcx
  unsigned __int64 v33; // rdi
  unsigned int v34; // edi
  const char **v35; // r14
  unsigned int v36; // ebx
  FILE *v37; // rax
  unsigned int v38; // er8
  int v39; // eax
  const char *v40; // rcx
  FILE *v41; // rax
  int result; // eax
  unsigned int v43; // [rsp+40h] [rbp-C0h] BYREF
  LARGE_INTEGER PerformanceCount; // [rsp+48h] [rbp-B8h] BYREF
  int OutBuffer[2]; // [rsp+50h] [rbp-B0h] BYREF
  __int64 v46; // [rsp+58h] [rbp-A8h]
  __int128 v47; // [rsp+60h] [rbp-A0h]
  __int128 v48; // [rsp+70h] [rbp-90h]
  __int64 v49; // [rsp+80h] [rbp-80h]
  __int64 v50; // [rsp+88h] [rbp-78h]
  __int64 v51; // [rsp+90h] [rbp-70h] BYREF
  __int64 v52; // [rsp+98h] [rbp-68h] BYREF
  __int128 v53; // [rsp+A0h] [rbp-60h] BYREF
  __int64 v54[4]; // [rsp+B0h] [rbp-50h] BYREF
  __int128 *v55; // [rsp+D0h] [rbp-30h]
  __int64 v56; // [rsp+D8h] [rbp-28h]
  __int64 *v57; // [rsp+E0h] [rbp-20h]
  __int64 v58; // [rsp+E8h] [rbp-18h]
  char v59[128]; // [rsp+100h] [rbp+0h] BYREF

  v3 = 0i64;
  v43 = 0;
  sub_140003870("=== Ducks Ping-Pong v2 | V1T CTF 2026 ===\n\n", argv, envp);
  ModuleHandleA = GetModuleHandleA("ntdll.dll");
  v5 = ModuleHandleA;
  if ( ModuleHandleA
    && (v6 = *(unsigned int *)((char *)ModuleHandleA + *((int *)ModuleHandleA + 15) + 136), (_DWORD)v6)
    && (v7 = (unsigned int *)((char *)ModuleHandleA + *(unsigned int *)((char *)ModuleHandleA + v6 + 32)),
        v8 = (char *)ModuleHandleA + *(unsigned int *)((char *)ModuleHandleA + v6 + 36),
        v9 = *(_DWORD *)((char *)ModuleHandleA + v6 + 24),
        v10 = (char *)ModuleHandleA + *(unsigned int *)((char *)ModuleHandleA + v6 + 28),
        v11 = 0,
        v9) )
  {
    while ( 1 )
    {
      v12 = "NtQueryInformationProcess";
      v13 = (char *)v5 + *v7;
      for ( i = *v13; i; ++v12 )
      {
        if ( !*v12 )
          break;
        if ( i != *v12 )
          break;
        i = *++v13;
      }
      if ( *v13 == *v12 )
        break;
      ++v11;
      ++v7;
      if ( v11 >= v9 )
        goto LABEL_10;
    }
    v15 = (__int64)v5 + *(unsigned int *)&v10[4 * *(unsigned __int16 *)&v8[2 * v11]];
  }
  else
  {
LABEL_10:
    v15 = 0i64;
  }
  qword_140026B40 = v15;
  ProcessHeap = GetProcessHeap();
  v17 = HeapAlloc(ProcessHeap, 0, 0x4C8ui64);
  PerformanceCount.QuadPart = 0i64;
  v18 = v17;
  if ( !v17 )
    goto LABEL_44;
  v19 = 428695667;
  v20 = 391915106;
  v21 = 2082220458;
  sub_140018800(v17, 0i64, 1224i64);
  v22 = 0i64;
  for ( j = 0i64; j < 0x4C8; j += 3i64 )
  {
    ++v22;
    v20 = j + 1103515245 * v20 + 12345;
    v18[j] = (17 * j) ^ byte_14001A51F[v22] ^ (v20 >> 17);
  }
  v24 = 0i64;
  for ( k = 1i64; k < 0x4C9; k += 3i64 )
  {
    if ( k >= 0x4C8 )
      break;
    v21 = k + 1103515245 * v21 + 12345;
    v26 = byte_14001A51F[v24 + 417] ^ (v21 >> 17) ^ (17 * k + 29);
    ++v24;
    v18[k] = v26;
  }
  v27 = 0i64;
  for ( m = 2i64; m < 0x4CA; m += 3i64 )
  {
    if ( m >= 0x4C8 )
      break;
    v19 = m + 1103515245 * v19 + 12345;
    v29 = byte_14001A51F[v27 + 833] ^ (v19 >> 17) ^ (17 * m + 58);
    ++v27;
    v18[m] = v29;
  }
  v30 = sub_140002200(
          (__int64)v18,
          0x4C8ui64,
          (__int64)&byte_140026B98,
          0x32ui64,
          (unsigned __int64 *)&PerformanceCount.QuadPart);
  memset(v18, 0, 0x4C8ui64);
  v31 = GetProcessHeap();
  HeapFree(v31, 0, v18);
  if ( !v30 || PerformanceCount.QuadPart != 50 )
  {
LABEL_44:
    sub_140003870("[-] The warm-up paddle cracked.\n");
    return 1;
  }
  sub_140001000(v32);
  QueryPerformanceCounter(&PerformanceCount);
  v33 = (unsigned __int64)GetCurrentProcessId() << 32;
  qword_140026B48 = PerformanceCount.QuadPart ^ v33 ^ GetTickCount64() ^ __rdtsc();
  hObject = CreateFileA("\\\\.\\DucksKDv2", 0xC0000000, 0, 0i64, 3u, 0x80u, 0i64);
  if ( hObject == (HANDLE)-1i64 )
  {
    sub_140003870("[-] DucksKDv2 is not quacking on this machine.\n");
    sub_140003870("    Load the test-signed driver in a lab VM and try again.\n");
    return 1;
  }
  v46 = qword_140026B48;
  v48 = 0i64;
  PerformanceCount.LowPart = 0;
  v49 = 0i64;
  v50 = 0i64;
  OutBuffer[0] = 1146443314;
  OutBuffer[1] = 0x20000;
  v47 = xmmword_140026B58;
  if ( !DeviceIoControl(hObject, 0x222480u, OutBuffer, 0x40u, OutBuffer, 0x40u, (LPDWORD)&PerformanceCount, 0i64)
    || PerformanceCount.LowPart < 0x40
    || OutBuffer[0] != 1146443314
    || (_DWORD)v50 != 1364541763 )
  {
    sub_140003870("[-] The kernel pond refused today's bread crumbs.\n");
    CloseHandle(hObject);
    return 1;
  }
  v51 = qword_140026B48;
  v54[0] = (__int64)&v51;
  v54[2] = (__int64)&xmmword_140026B58;
  v55 = &xmmword_140026B68;
  qword_140026B50 = v49;
  v52 = v49;
  v57 = &v52;
  xmmword_140026B68 = v48;
  v54[1] = 8i64;
  v54[3] = 16i64;
  v56 = 16i64;
  v58 = 8i64;
  sub_140001D70(0x21u, (__int64)v54, 4u, &xmmword_140026B78);
  sub_140003870("[+] Kernel link established. The table is slippery.\n\n");
  v34 = 0;
  v35 = (const char **)off_140026008;
  do
  {
    v36 = v34 + 1;
    sub_140003870("[%lu/5] %s\n> ", v34 + 1, *v35);
    v37 = _acrt_iob_func(0);
    if ( !sub_140007490(v59, 128i64, v37) )
      break;
    if ( (unsigned int)sub_1400012A0(v59, &v53, &v43) )
    {
      v38 = v43;
    }
    else
    {
      v38 = 8;
      v53 = 0i64;
      v43 = 8;
    }
    v39 = sub_140002500(v34, (__int64)&v53, v38);
    v40 = "    quack.\n\n";
    if ( !v39 )
      v40 = "    The duck nods as if that meant something.\n\n";
    sub_140003870(v40);
    ++v35;
    memset(&v53, 0, sizeof(v53));
    ++v34;
  }
  while ( v36 < 5 );
  sub_140003870("  >(.)__   >(.)__\n");
  sub_140003870("   (___/    (___/   final rally:\n> ");
  if ( !(unsigned int)sub_1400028B0() )
  {
    do
    {
      *((_BYTE *)v54 + v3) = aD2570556725557[v3] ^ 0x55;
      ++v3;
    }
    while ( v3 < 0x25 );
    BYTE5(v55) = 0;
    sub_140003870("%s\n", (const char *)v54);
  }
  sub_140003870("\nPress ENTER to leave the pond...");
  v41 = _acrt_iob_func(0);
  sub_140007490(v59, 128i64, v41);
  if ( hObject != (HANDLE)-1i64 )
    CloseHandle(hObject);
  result = 0;
  memset(&unk_140026BD0, 0, 0x50ui64);
  memset(&xmmword_140026B78, 0, sizeof(xmmword_140026B78));
  memset(&byte_140026B98, 0, 0x32ui64);
  return result;
}


// --- Function: sub_140003870 ---
__int64 sub_140003870(const char *a1, ...)
{
  unsigned int v1; // ebx
  _QWORD *v2; // rax
  int v4; // [rsp+50h] [rbp+8h]
  va_list va; // [rsp+58h] [rbp+10h] BYREF

  va_start(va, a1);
  v4 = (int)a1;
  v1 = (unsigned int)_acrt_iob_func(1u);
  v2 = sub_140003230();
  return sub_1400093A4(*v2, v1, v4, 0, (__int64)va);
}


// --- Function: sub_1400038F4 ---
__int64 __fastcall sub_1400038F4(DWORD64 a1)
{
  DWORD64 retaddr; // [rsp+38h] [rbp+0h]
  DWORD64 v3; // [rsp+40h] [rbp+8h] BYREF

  v3 = a1;
  if ( IsProcessorFeaturePresent(0x17u) )
    __fastfail(2u);
  capture_previous_context(&ContextRecord);
  ContextRecord.Rip = retaddr;
  ContextRecord.Rsp = (DWORD64)&v3;
  qword_140026C40 = retaddr;
  ContextRecord.Rcx = v3;
  dword_140026C30 = -1073740791;
  dword_140026C34 = 1;
  dword_140026C48 = 1;
  unk_140026C50 = 2i64;
  return _raise_securityfailure((struct _EXCEPTION_POINTERS *)&ExceptionInfo);
}


// --- Function: sub_1400039C8 ---
__int64 sub_1400039C8()
{
  return sub_1400039DC(8i64);
}


// --- Function: sub_1400039DC ---
__int64 __fastcall sub_1400039DC(unsigned int a1)
{
  DWORD64 retaddr; // [rsp+28h] [rbp+0h]
  unsigned int v3; // [rsp+30h] [rbp+8h] BYREF

  v3 = a1;
  if ( IsProcessorFeaturePresent(0x17u) )
    __fastfail(v3);
  capture_current_context(&ContextRecord);
  ContextRecord.Rip = retaddr;
  ContextRecord.Rsp = (DWORD64)&v3;
  qword_140026C40 = retaddr;
  dword_140026C30 = -1073740791;
  dword_140026C34 = 1;
  dword_140026C48 = 1;
  unk_140026C50 = v3;
  return _raise_securityfailure((struct _EXCEPTION_POINTERS *)&ExceptionInfo);
}


// --- Function: sub_140003BF0 ---
__int64 __fastcall sub_140003BF0(DWORD64 a1)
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
  return sub_1400038F4(a1);
}


// --- Function: sub_140003EC0 ---
char __fastcall sub_140003EC0(int a1)
{
  if ( !a1 )
    byte_1400271B0 = 1;
  sub_14000446C();
  if ( !_vcrt_initialize() )
    return 0;
  if ( !(unsigned __int8)sub_14000A8F4() )
  {
    _vcrt_uninitialize(0);
    return 0;
  }
  return 1;
}


// --- Function: sub_1400040C4 ---
__int64 sub_1400040C4()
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
  qword_140026080 = result;
  return result;
}


// --- Function: UserMathErrorFunction ---
__int64 __fastcall UserMathErrorFunction(struct _exception *a1)
{
  return 0i64;
}


// --- Function: sub_140004184 ---
void sub_140004184()
{
  InitializeSListHead(&stru_1400271F0);
}


// --- Function: sub_140004194 ---
char sub_140004194()
{
  return 1;
}


// --- Function: _guard_check_icall_nop ---
void guard_check_icall_nop()
{
  ;
}


// --- Function: sub_14000419C ---
void *sub_14000419C()
{
  return &unk_140027200;
}


// --- Function: sub_1400041CC ---
void *sub_1400041CC()
{
  return &unk_140027DF0;
}


// --- Function: sub_1400041D4 ---
void *sub_1400041D4()
{
  return &unk_140027DE8;
}


// --- Function: sub_1400041DC ---
void sub_1400041DC()
{
  dword_140027208 = 0;
}


// --- Function: sub_1400041E4 ---
void __fastcall sub_1400041E4(unsigned int a1)
{
  DWORD64 Rip; // rbx
  struct _IMAGE_RUNTIME_FUNCTION_ENTRY *v3; // rax
  BOOL v4; // ebx
  struct _EXCEPTION_POINTERS ExceptionInfo; // [rsp+40h] [rbp-C0h] BYREF
  int v6[4]; // [rsp+50h] [rbp-B0h] BYREF
  DWORD64 v7; // [rsp+60h] [rbp-A0h]
  struct _CONTEXT ContextRecord; // [rsp+F0h] [rbp-10h] BYREF
  DWORD64 retaddr; // [rsp+5C8h] [rbp+4C8h]
  __int64 v10; // [rsp+5D0h] [rbp+4D0h] BYREF
  unsigned __int64 ImageBase; // [rsp+5D8h] [rbp+4D8h] BYREF
  unsigned __int64 EstablisherFrame; // [rsp+5E0h] [rbp+4E0h] BYREF
  PVOID HandlerData; // [rsp+5E8h] [rbp+4E8h] BYREF

  if ( IsProcessorFeaturePresent(0x17u) )
    __fastfail(a1);
  sub_1400041DC();
  sub_140018800(&ContextRecord, 0i64, 1232i64);
  RtlCaptureContext(&ContextRecord);
  Rip = ContextRecord.Rip;
  v3 = RtlLookupFunctionEntry(ContextRecord.Rip, &ImageBase, 0i64);
  if ( v3 )
    RtlVirtualUnwind(0, ImageBase, Rip, v3, &ContextRecord, &HandlerData, &EstablisherFrame, 0i64);
  ContextRecord.Rip = retaddr;
  ContextRecord.Rsp = (DWORD64)&v10;
  sub_140018800(v6, 0i64, 152i64);
  v7 = retaddr;
  v6[0] = 1073741845;
  v6[1] = 1;
  v4 = IsDebuggerPresent();
  ExceptionInfo.ExceptionRecord = (PEXCEPTION_RECORD)v6;
  ExceptionInfo.ContextRecord = &ContextRecord;
  SetUnhandledExceptionFilter(0i64);
  if ( !UnhandledExceptionFilter(&ExceptionInfo) && !v4 )
    sub_1400041DC();
}


// --- Function: j_UserMathErrorFunction ---
// attributes: thunk
__int64 __fastcall j_UserMathErrorFunction(struct _exception *a1)
{
  return UserMathErrorFunction(a1);
}


// --- Function: sub_140004334 ---
bool sub_140004334()
{
  HMODULE ModuleHandleW; // rax
  char *v1; // rcx
  bool result; // al

  ModuleHandleW = GetModuleHandleW(0i64);
  result = ModuleHandleW
        && *(_WORD *)ModuleHandleW == 23117
        && (v1 = (char *)ModuleHandleW + *((int *)ModuleHandleW + 15), *(_DWORD *)v1 == 17744)
        && *((_WORD *)v1 + 12) == 523
        && *((_DWORD *)v1 + 33) > 0xEu
        && *((_DWORD *)v1 + 62) != 0;
  return result;
}


// --- Function: sub_1400043F4 ---
void sub_1400043F4()
{
  void (**i)(void); // rbx

  for ( i = qword_1400237A8; i < qword_1400237A8; ++i )
  {
    if ( *i )
      (*i)();
  }
}


// --- Function: sub_140004430 ---
void __fastcall sub_140004430()
{
  void (**i)(void); // rbx

  for ( i = &qword_1400237B8; i < &qword_1400237B8; ++i )
  {
    if ( *i )
      (*i)();
  }
}


// --- Function: sub_14000446C ---
__int64 sub_14000446C()
{
  int v5; // er10
  int v6; // er8
  int v7; // er9
  int v8; // er14
  int v14; // edi
  int v15; // eax
  unsigned __int64 v16; // rax
  __int64 v17; // rcx
  int v18; // er8
  int v19; // er9
  int v20; // esi
  int v21; // er10
  unsigned int v22; // er11
  unsigned __int64 v38; // rax
  int v39; // eax
  unsigned __int64 v40; // rax
  __int64 v41; // rcx
  int v43; // [rsp+30h] [rbp+20h]

  _RAX = 0i64;
  __asm { cpuid }
  v5 = _RDX ^ 0x49656E69;
  v6 = _RCX ^ 0x6C65746E;
  v7 = _RBX;
  v8 = _RAX;
  _RAX = 1i64;
  __asm { cpuid }
  v14 = _RCX;
  if ( !(v7 ^ 0x756E6547 | v6 | v5)
    && ((qword_1400260A8 = -1i64, v15 = _RAX & 0xFFF3FF0, qword_1400260A0 = 0x8000i64, v15 == 67264)
     || v15 == 132704
     || v15 == 132720
     || (v16 = (unsigned int)(v15 - 198224), (unsigned int)v16 <= 0x20) && (v17 = 0x100010001i64, _bittest64(&v17, v16))) )
  {
    v18 = dword_140027210 | 1;
    dword_140027210 |= 1u;
  }
  else
  {
    v18 = dword_140027210;
  }
  v19 = 0;
  v20 = 0;
  v21 = 0;
  v22 = 0;
  if ( v8 >= 7 )
  {
    _RAX = 7i64;
    __asm { cpuid }
    v20 = _RDX;
    v19 = _RBX;
    if ( (_RBX & 0x200) != 0 )
      dword_140027210 = v18 | 2;
    if ( (int)_RAX >= 1 )
    {
      _RAX = 7i64;
      __asm { cpuid }
      v21 = _RDX;
    }
    _RAX = 36i64;
    if ( v8 >= 36 )
    {
      __asm { cpuid }
      v22 = _RBX;
    }
  }
  v38 = qword_140026090 & 0xFFFFFFFFFFFFFFFEui64;
  dword_140026098 = 1;
  dword_14002609C = 2;
  qword_140026090 &= ~1ui64;
  if ( (v14 & 0x100000) != 0 )
  {
    v38 &= ~0x10ui64;
    dword_140026098 = 2;
    qword_140026090 = v38;
    dword_14002609C = 6;
  }
  if ( (v14 & 0x8000000) != 0 )
  {
    __asm { xgetbv }
    v43 = v38;
    if ( (v14 & 0x10000000) == 0 || (v38 & 6) != 6 )
    {
LABEL_32:
      if ( (v21 & 0x200000) != 0 && (*(_QWORD *)&v43 & 0x80000i64) != 0 )
        qword_140026090 &= ~0x80ui64;
      return 0i64;
    }
    v39 = dword_14002609C | 8;
    dword_140026098 = 3;
    dword_14002609C |= 8u;
    if ( (v19 & 0x20) != 0 )
    {
      dword_140026098 = 5;
      dword_14002609C = v39 | 0x20;
      v40 = qword_140026090 & 0xFFFFFFFFFFFFFFFDui64;
      qword_140026090 &= ~2ui64;
      if ( (v19 & 0xD0030000) != -805109760 )
      {
LABEL_26:
        if ( (v20 & 0x800000) != 0 )
          qword_140026090 = v40 & 0xFFFFFFFFFEFFFFFFui64;
        if ( (v21 & 0x80000) != 0 && (v43 & 0xE0) == 0xE0 )
        {
          dword_14002720C = v22 & 0x400FF;
          v41 = qword_140026090 & ~(HIWORD(v22) & 7 | 0x1000028i64);
          qword_140026090 = v41;
          if ( (v22 & 0x400FF) > 1 )
            qword_140026090 = v41 & 0xFFFFFFFFFFFFFFBFui64;
        }
        goto LABEL_32;
      }
      if ( (v43 & 0xE0) == 0xE0 )
      {
        dword_14002609C |= 0x40u;
        v40 = qword_140026090 & 0xFFFFFFFFFFFFFFDBui64;
        dword_140026098 = 6;
        qword_140026090 &= 0xFFFFFFFFFFFFFFDBui64;
        goto LABEL_26;
      }
    }
    v40 = qword_140026090;
    goto LABEL_26;
  }
  return 0i64;
}


// --- Function: sub_140004750 ---
__int64 __fastcall sub_140004750(PEXCEPTION_RECORD ExceptionRecord, PVOID TargetFrame, __int64 a3, __int64 a4)
{
  __int64 v8; // r12
  unsigned int *v9; // rbx
  unsigned __int64 v10; // r14
  unsigned int v11; // edi
  int v12; // eax
  unsigned __int64 v14; // rbp
  unsigned int i; // edx
  __int64 v16; // rcx
  unsigned int v17; // er8
  __int64 v18[2]; // [rsp+30h] [rbp-38h] BYREF

  _except_validate_context_record(a3);
  v8 = *(_QWORD *)(a4 + 8);
  v9 = *(unsigned int **)(a4 + 56);
  v10 = *(_QWORD *)a4 - v8;
  v11 = *(_DWORD *)(a4 + 72);
  if ( (ExceptionRecord->ExceptionFlags & 0x66) != 0 )
  {
    v14 = *(_QWORD *)(a4 + 32) - v8;
    while ( 1 )
    {
      v17 = *v9;
      if ( v11 >= *v9 )
        break;
      if ( v10 >= v9[4 * v11 + 1] && v10 < v9[4 * v11 + 2] )
      {
        if ( (ExceptionRecord->ExceptionFlags & 0x20) != 0 )
        {
          for ( i = 0; i < v17; ++i )
          {
            if ( v14 >= v9[4 * i + 1]
              && v14 < v9[4 * i + 2]
              && v9[4 * i + 4] == v9[4 * v11 + 4]
              && v9[4 * i + 3] == v9[4 * v11 + 3] )
            {
              break;
            }
          }
          if ( i != *v9 )
            return 1i64;
        }
        v16 = 2i64 * v11;
        if ( v9[4 * v11 + 4] )
        {
          if ( v14 == v9[4 * v11 + 4] && (ExceptionRecord->ExceptionFlags & 0x20) != 0 )
            return 1i64;
        }
        else
        {
          *(_DWORD *)(a4 + 72) = v11 + 1;
          LOBYTE(v16) = 1;
          ((void (__fastcall *)(__int64, PVOID))(v8 + v9[4 * v11 + 3]))(v16, TargetFrame);
        }
      }
      ++v11;
    }
  }
  else
  {
    v18[0] = (__int64)ExceptionRecord;
    v18[1] = a3;
    while ( v11 < *v9 )
    {
      if ( v10 >= v9[4 * v11 + 1] && v10 < v9[4 * v11 + 2] && v9[4 * v11 + 4] )
      {
        if ( v9[4 * v11 + 3] == 1 )
          goto LABEL_10;
        v12 = ((__int64 (__fastcall *)(__int64 *, PVOID))(v8 + v9[4 * v11 + 3]))(v18, TargetFrame);
        if ( v12 < 0 )
          return 0i64;
        if ( v12 > 0 )
        {
LABEL_10:
          if ( ExceptionRecord->ExceptionCode == -529697949 && _DestructExceptionObject )
          {
            if ( (unsigned int)IsNonwritableInCurrentImage(&off_14001AE40) )
              _DestructExceptionObject(ExceptionRecord, 1i64);
          }
          sub_140004B70(v8 + v9[4 * v11 + 4], TargetFrame, 1i64);
          RtlUnwindEx(
            TargetFrame,
            (PVOID)(v8 + v9[4 * v11 + 4]),
            ExceptionRecord,
            (PVOID)ExceptionRecord->ExceptionCode,
            *(PCONTEXT *)(a4 + 40),
            *(PUNWIND_HISTORY_TABLE *)(a4 + 64));
          nullsub_1();
        }
      }
      ++v11;
    }
  }
  return 1i64;
}


// --- Function: ?_CallMemberFunction0@@YAXQEAX0@Z ---
void __fastcall _CallMemberFunction0(void *const a1, void *const a2)
{
  ((void (__fastcall *)(void *const))a2)(a1);
}


// --- Function: sub_140004B70 ---
void sub_140004B70()
{
  ;
}


// --- Function: nullsub_1 ---
void nullsub_1()
{
  ;
}


// --- Function: sub_140004DC4 ---
FARPROC __fastcall sub_140004DC4(unsigned int a1, const CHAR *a2, unsigned int *a3, unsigned int *a4)
{
  __int64 v4; // rdi
  unsigned int *v6; // rbp
  FARPROC result; // rax
  __int64 v9; // rsi
  HMODULE Library; // rbx
  const WCHAR *v11; // r15

  v4 = a1;
  v6 = a3;
  result = (FARPROC)qword_140027350[a1];
  if ( result == (FARPROC)-1i64 )
    return 0i64;
  if ( !result )
  {
    if ( a3 == a4 )
      goto LABEL_13;
    while ( 1 )
    {
      v9 = *v6;
      Library = (HMODULE)qword_140027338[v9];
      if ( Library )
      {
        if ( Library != (HMODULE)-1i64 )
          goto LABEL_18;
      }
      else
      {
        v11 = off_14001BC28[v9];
        Library = LoadLibraryExW(v11, 0i64, 0x800u);
        if ( Library
          || GetLastError() == 87 && wcsncmp(v11, L"api-ms-", 7ui64) && (Library = LoadLibraryExW(v11, 0i64, 0)) != 0i64 )
        {
          if ( _InterlockedExchange64(&qword_140027338[v9], (__int64)Library) )
            FreeLibrary(Library);
LABEL_18:
          result = GetProcAddress(Library, a2);
          if ( result )
          {
            _InterlockedExchange64(&qword_140027350[v4], (__int64)result);
            return result;
          }
LABEL_13:
          _InterlockedExchange64(&qword_140027350[v4], -1i64);
          return 0i64;
        }
        _InterlockedExchange64(&qword_140027338[v9], -1i64);
      }
      if ( ++v6 == a4 )
        goto LABEL_13;
    }
  }
  return result;
}


// --- Function: sub_1400050F8 ---
__int64 __fastcall sub_1400050F8(__int64 a1, int a2)
{
  int v2; // edi
  __int64 result; // rax

  v2 = *(_DWORD *)(a1 + 12);
  if ( !v2 )
    return 0i64;
  while ( 1 )
  {
    result = *(_QWORD *)(_vcrt_getptd() + 96) + 20i64 * (unsigned int)--v2 + *(int *)(a1 + 16);
    if ( a2 > *(_DWORD *)(result + 4) && a2 <= *(_DWORD *)(result + 8) )
      break;
    if ( !v2 )
      return 0i64;
  }
  return result;
}


// --- Function: sub_1400051EC ---
_QWORD *__fastcall sub_1400051EC(_QWORD *a1, ULONG64 *a2, __int64 a3, _QWORD *a4)
{
  int v4; // esi
  int v9; // ebp
  _DWORD *v10; // rbx
  PRUNTIME_FUNCTION v11; // rax
  __int64 v12; // rcx
  unsigned __int64 v13; // r8
  unsigned int v14; // er9
  _DWORD *v15; // rdx
  unsigned __int64 ImageBase; // [rsp+50h] [rbp+8h] BYREF

  v4 = *(_DWORD *)(a3 + 12);
  v9 = sub_140005700(a3);
  *a4 = *a1;
  while ( v4 )
  {
    v10 = (_DWORD *)(a2[1] + *(int *)(a3 + 16) + 20i64 * (unsigned int)--v4);
    if ( v9 > v10[1] && v9 <= v10[2] )
    {
      v11 = RtlLookupFunctionEntry(*a2, &ImageBase, 0i64);
      v12 = 0i64;
      v13 = ImageBase + (int)v10[4];
      v14 = v10[3];
      if ( v14 )
      {
        v15 = (_DWORD *)(v13 + 12);
        do
        {
          if ( *v15 == (unsigned __int64)v11->BeginAddress )
            break;
          v12 = (unsigned int)(v12 + 1);
          v15 += 5;
        }
        while ( (unsigned int)v12 < v14 );
      }
      if ( (unsigned int)v12 < v14 )
      {
        *a4 = *(_QWORD *)(*(int *)(v13 + 20 * v12 + 16) + *a1);
        return a4;
      }
    }
  }
  return a4;
}


// --- Function: sub_1400052BC ---
_OWORD *__fastcall sub_1400052BC(_OWORD *a1, __int64 a2, int a3, __int64 a4, __int64 a5)
{
  unsigned int v9; // ebp
  int v10; // eax
  int v11; // er10
  int v12; // er9
  __int64 v13; // r11
  __int64 v14; // rbx
  int v15; // er8
  int v16; // er13
  unsigned int v17; // edx
  __int64 v18; // rdi
  __int64 v19; // rax
  __int64 v20; // r9
  unsigned int v21; // edx
  _DWORD *v22; // rcx
  int v23; // eax
  _OWORD *result; // rax
  __int128 v25; // [rsp+20h] [rbp-48h]
  __int128 v26; // [rsp+30h] [rbp-38h]

  v9 = *(_DWORD *)(a5 + 12);
  v10 = sub_140005700(a5);
  v11 = 0;
  v12 = v10;
  if ( !v9 )
    abort();
  v13 = *(_QWORD *)(a4 + 8);
  v14 = *(int *)(a5 + 16);
  v15 = -1;
  v16 = -1;
  v17 = v9;
  do
  {
    v18 = v17 - 1;
    v19 = v13 + 20 * v18;
    if ( v12 > *(_DWORD *)(v19 + v14 + 4) && v12 <= *(_DWORD *)(v19 + v14 + 8) )
      break;
    --v17;
  }
  while ( (_DWORD)v18 );
  if ( v17 )
    v20 = v14 + v13 + 20i64 * (v17 - 1);
  else
    v20 = 0i64;
  v21 = 0;
  v22 = (_DWORD *)(v13 + v14);
  do
  {
    if ( (!v20 || *v22 > *(_DWORD *)(v20 + 4) && v22[1] <= *(_DWORD *)(v20 + 8)) && a3 >= *v22 && a3 <= v22[1] )
    {
      v16 = v21;
      if ( v15 == -1 )
        v15 = v21;
    }
    ++v21;
    v22 += 5;
  }
  while ( v21 < v9 );
  v23 = 0;
  *(_QWORD *)&v25 = a2;
  *(_QWORD *)&v26 = a2;
  if ( v15 != -1 )
    v23 = v15;
  DWORD2(v25) = v23;
  if ( v15 != -1 )
    v11 = v16 + 1;
  result = a1;
  DWORD2(v26) = v11;
  *a1 = v25;
  a1[1] = v26;
  return result;
}


// --- Function: sub_140005664 ---
__int64 __fastcall sub_140005664(_QWORD *a1, _QWORD *a2, __int64 a3)
{
  __int64 result; // rax

  result = *(unsigned int *)(*(int *)(a3 + 28) + *a1);
  if ( (_DWORD)result == -2 )
    return sub_140005708(a3, a2, *a2);
  return result;
}


// --- Function: sub_14000568C ---
__int64 __fastcall sub_14000568C(_QWORD *a1, ULONG64 *a2, __int64 a3)
{
  __int64 v4; // rcx
  __int64 v5; // rax
  __int64 v7; // [rsp+40h] [rbp+18h] BYREF

  v4 = *sub_1400051EC(a1, a2, a3, &v7);
  v5 = *(int *)(a3 + 28);
  v7 = v4;
  return *(unsigned int *)(v5 + v4 + 4);
}


// --- Function: sub_1400056C4 ---
__int64 __fastcall sub_1400056C4(_QWORD *a1, ULONG64 *a2, __int64 a3, int a4)
{
  __int64 v6; // rcx
  __int64 result; // rax
  __int64 v8; // [rsp+40h] [rbp+18h] BYREF

  v6 = *sub_1400051EC(a1, a2, a3, &v8);
  result = *(int *)(a3 + 28);
  v8 = v6;
  if ( a4 > *(_DWORD *)(result + v6 + 4) )
    *(_DWORD *)(result + v6 + 4) = a4;
  return result;
}


// --- Function: sub_140005700 ---
__int64 __fastcall sub_140005700(__int64 a1, _QWORD *a2)
{
  return sub_140005708(a1, a2, *a2);
}


// --- Function: sub_140005708 ---
__int64 __fastcall sub_140005708(__int64 a1, __int64 a2, unsigned __int64 a3)
{
  __int64 v4; // r11
  __int64 v5; // r10
  unsigned int v6; // er8
  __int64 v7; // r9

  if ( !a1 || (v4 = *(int *)(a1 + 24), v5 = *(_QWORD *)(a2 + 8), !(v5 + v4)) )
    abort();
  v6 = *(_DWORD *)(a1 + 20);
  v7 = 0i64;
  if ( !v6 )
    return 0xFFFFFFFFi64;
  do
  {
    if ( a3 < v5 + *(int *)(v4 + 8 * v7 + v5) )
      break;
    v7 = (unsigned int)(v7 + 1);
  }
  while ( (unsigned int)v7 < v6 );
  if ( (_DWORD)v7 )
    return *(unsigned int *)(v5 + 8i64 * (unsigned int)(v7 - 1) + v4 + 4);
  else
    return 0xFFFFFFFFi64;
}


// --- Function: sub_140005770 ---
__int64 __fastcall sub_140005770(__int64 a1, __int64 *a2, int *a3, __int64 a4)
{
  unsigned int v8; // edi
  __int64 v9; // r15
  __int64 v10; // rdx
  __int64 v11; // rcx
  __int64 v12; // rax
  __int64 v13; // rcx
  __int64 v14; // rdx
  __int64 v15; // rbx
  __int64 v16; // rcx
  __int64 v17; // rbx
  __int64 v18; // rax
  __int64 v19; // rcx

  v8 = 0;
  if ( a3[1] )
  {
    v9 = a3[1];
    v10 = v9 + GetImageBase();
  }
  else
  {
    v10 = 0i64;
    LODWORD(v9) = 0;
  }
  if ( v10 )
  {
    v11 = (_DWORD)v9 ? a3[1] + GetImageBase() : 0i64;
    if ( *(_BYTE *)(v11 + 16) && (a3[2] || *a3 < 0) )
    {
      if ( *a3 >= 0 )
        a2 = (__int64 *)(*a2 + a3[2]);
      if ( *(char *)a3 < 0 && (*(_BYTE *)a4 & 0x10) != 0 && qword_140027218 )
      {
        v12 = qword_140027218();
        if ( !v12 || !a2 )
          abort();
        *a2 = v12;
        v13 = v12;
      }
      else if ( (*(_BYTE *)a3 & 8) != 0 )
      {
        v13 = *(_QWORD *)(a1 + 40);
        if ( !v13 || !a2 )
          abort();
        *a2 = v13;
      }
      else
      {
        if ( (*(_BYTE *)a4 & 1) == 0 )
        {
          if ( *(_DWORD *)(a4 + 24) )
          {
            v15 = *(int *)(a4 + 24);
            v16 = v15 + GetThrowImageBase();
          }
          else
          {
            v16 = 0i64;
            LODWORD(v15) = 0;
          }
          if ( v16 )
          {
            if ( !*(_QWORD *)(a1 + 40)
              || !a2
              || (!(_DWORD)v15 ? (v19 = 0i64) : (v19 = *(int *)(a4 + 24) + GetThrowImageBase()), !v19) )
            {
              abort();
            }
            return (unsigned int)((*(_BYTE *)a4 & 4) != 0) + 1;
          }
          else
          {
            if ( !*(_QWORD *)(a1 + 40) || !a2 )
              abort();
            v17 = *(int *)(a4 + 20);
            v18 = _AdjustPointer(*(_QWORD *)(a1 + 40), a4 + 8);
            sub_140018160(a2, v18, v17);
          }
          return v8;
        }
        v14 = *(_QWORD *)(a1 + 40);
        if ( !v14 || !a2 )
          abort();
        sub_140018160(a2, v14, *(int *)(a4 + 20));
        if ( *(_DWORD *)(a4 + 20) != 8 || !*a2 )
          return v8;
        v13 = *a2;
      }
      *a2 = _AdjustPointer(v13, a4 + 8);
      return v8;
    }
  }
  return 0i64;
}


// --- Function: sub_140005B04 ---
__int64 __fastcall sub_140005B04(
        struct EHExceptionRecord *a1,
        unsigned __int64 *a2,
        struct _CONTEXT *a3,
        struct _xDISPATCHER_CONTEXT *a4,
        struct _s_FuncInfo *a5,
        char a6,
        int a7,
        __int64 a8)
{
  unsigned __int64 *v8; // r12
  __ehstate_t HandlerSearchState; // eax
  int v12; // er14
  __int64 result; // rax
  const struct _s_ESTypeList *v14; // r15
  __int64 v15; // rdx
  unsigned int v16; // er15
  __int64 v17; // r9
  __int64 v18; // rax
  __int64 v19; // r8
  __m128i v20; // xmm0
  __int64 v21; // rcx
  __int64 v22; // rcx
  __int64 v23; // r12
  unsigned __int64 v24; // xmm0_8
  int i; // er13
  __int64 ThrowImageBase; // rax
  ThrowInfo *pThrowInfo; // r8
  const struct _s_ESTypeList *v28; // rdx
  unsigned __int64 *v29; // rax
  int v30; // [rsp+50h] [rbp-B0h]
  char v31; // [rsp+60h] [rbp-A0h]
  int *v33; // [rsp+70h] [rbp-90h]
  __int64 v35; // [rsp+80h] [rbp-80h] BYREF
  __int64 v36; // [rsp+88h] [rbp-78h]
  unsigned __int64 v37; // [rsp+90h] [rbp-70h]
  __int64 v38; // [rsp+98h] [rbp-68h]
  int v39[2]; // [rsp+A0h] [rbp-60h]
  __m128i pExceptionObject; // [rsp+A8h] [rbp-58h] BYREF
  int v41; // [rsp+B8h] [rbp-48h]
  __int64 v42[2]; // [rsp+C0h] [rbp-40h] BYREF
  __m128i v43; // [rsp+D0h] [rbp-30h]
  __m128i v44; // [rsp+E0h] [rbp-20h] BYREF
  unsigned int v45; // [rsp+F8h] [rbp-8h]
  struct _s_HandlerType v46; // [rsp+100h] [rbp+0h] BYREF

  v8 = a2;
  *(_QWORD *)v39 = a8;
  v31 = 0;
  HandlerSearchState = __FrameHandler3::GetHandlerSearchState(a2, a4, a5);
  v12 = HandlerSearchState;
  if ( HandlerSearchState < -1 || HandlerSearchState >= a5->maxState )
    goto LABEL_54;
  if ( a1->ExceptionCode == -529697949
    && a1->NumberParameters == 4
    && a1->params.magicNumber - 429065504 <= 2
    && !a1->params.pThrowInfo )
  {
    result = _vcrt_getptd();
    if ( !*(_QWORD *)(result + 32) )
      return result;
    a1 = *(struct EHExceptionRecord **)(_vcrt_getptd() + 32);
    v31 = 1;
    a3 = *(struct _CONTEXT **)(_vcrt_getptd() + 40);
    SetThrowImageBase(a1->params.pThrowImageBase);
    if ( a1->ExceptionCode == -529697949
      && a1->NumberParameters == 4
      && a1->params.magicNumber - 429065504 <= 2
      && !a1->params.pThrowInfo )
    {
      goto LABEL_54;
    }
    if ( *(_QWORD *)(_vcrt_getptd() + 56) )
    {
      v14 = *(const struct _s_ESTypeList **)(_vcrt_getptd() + 56);
      *(_QWORD *)(_vcrt_getptd() + 56) = 0i64;
      if ( !IsInExceptionSpec(a1, v14) )
      {
        if ( Is_bad_exception_allowed(v14) )
        {
          LOBYTE(v15) = 1;
          _DestructExceptionObject(a1, v15);
          sub_140006600(&pExceptionObject);
          CxxThrowException(&pExceptionObject, (_ThrowInfo *)&_TI2_AVbad_exception_std__);
        }
        sub_14000A940();
      }
    }
  }
  v42[1] = a4->ImageBase;
  v42[0] = (__int64)a5;
  if ( a1->ExceptionCode == -529697949 && a1->NumberParameters == 4 && a1->params.magicNumber - 429065504 <= 2 )
  {
    if ( a5->nTryBlocks )
    {
      sub_1400052BC(&v44, (__int64)v42, v12, (__int64)a4, (__int64)a5);
      v43 = v44;
      if ( _mm_cvtsi128_si32(_mm_srli_si128(v44, 8)) < v45 )
      {
        v16 = v43.m128i_u32[2];
        v17 = v44.m128i_i64[0];
        v36 = v44.m128i_i64[0];
        do
        {
          v18 = *(_QWORD *)(v17 + 8);
          v19 = *(int *)(*(_QWORD *)v43.m128i_i64[0] + 16i64) + 20i64 * v16;
          v20 = *(__m128i *)(v19 + v18);
          v21 = *(int *)(v19 + v18 + 16);
          v41 = *(_DWORD *)(v19 + v18 + 16);
          pExceptionObject = v20;
          if ( _mm_cvtsi128_si32(v20) <= v12 && v12 <= v20.m128i_i32[1] )
          {
            v22 = a4->ImageBase + v21;
            v23 = 0i64;
            v24 = _mm_srli_si128(v20, 8).m128i_u64[0];
            v38 = v22;
            v37 = HIDWORD(v24);
            if ( HIDWORD(v24) )
            {
              while ( 2 )
              {
                v46 = *(struct _s_HandlerType *)(v22 + 20 * v23);
                v33 = (int *)(a1->params.pThrowInfo->pCatchableTypeArray + GetThrowImageBase() + 4);
                for ( i = *(_DWORD *)(GetThrowImageBase() + a1->params.pThrowInfo->pCatchableTypeArray); i > 0; --i )
                {
                  ThrowImageBase = GetThrowImageBase();
                  pThrowInfo = a1->params.pThrowInfo;
                  v35 = *v33 + ThrowImageBase;
                  if ( (unsigned int)TypeMatchHelper<__FrameHandler3>(&v46, v35, pThrowInfo) )
                  {
                    v8 = a2;
                    LOBYTE(v30) = v31;
                    CatchIt<__FrameHandler3>(a1, a2, a5, &v46, v35, (__int64)&pExceptionObject, a7, v39[0], v30, a6);
                    goto LABEL_34;
                  }
                  ++v33;
                }
                v23 = (unsigned int)(v23 + 1);
                if ( (_DWORD)v23 != (_DWORD)v37 )
                {
                  v22 = v38;
                  continue;
                }
                break;
              }
              v8 = a2;
LABEL_34:
              v17 = v36;
            }
            else
            {
              v8 = a2;
            }
          }
          ++v16;
        }
        while ( v16 < v45 );
      }
    }
    if ( (*(_DWORD *)a5 & 0x1FFFFFFFu) >= 0x19930521
      && (a5->dispESTypeList && a5->dispESTypeList + GetImageBase()
       || (a5->EHFlags & 4) != 0 && !__FrameHandler3::ExecutionInCatch(a4, a5)) )
    {
      if ( (a5->EHFlags & 4) != 0 )
      {
        *(_QWORD *)(_vcrt_getptd() + 32) = a1;
        *(_QWORD *)(_vcrt_getptd() + 40) = a3;
        sub_14000A940();
      }
      if ( a5->dispESTypeList )
        v28 = (const struct _s_ESTypeList *)(a5->dispESTypeList + GetImageBase());
      else
        v28 = 0i64;
      if ( !IsInExceptionSpec(a1, v28) )
      {
        v29 = sub_1400051EC(v8, (ULONG64 *)a4, (__int64)a5, &v35);
        __FrameHandler3::UnwindNestedFrames(v8, a1, a3, v29, 0i64, a5, -1, -1, 0i64, a4, a6);
      }
    }
  }
  else if ( a5->nTryBlocks )
  {
    if ( a6 )
      goto LABEL_54;
    sub_140005FD4(a1, a5, v12, a7, a8);
  }
  result = _vcrt_getptd();
  if ( *(_QWORD *)(result + 56) )
LABEL_54:
    abort();
  return result;
}


// --- Function: sub_140005FD4 ---
void __fastcall sub_140005FD4(
        struct EHExceptionRecord *a1,
        unsigned __int64 *a2,
        __int64 a3,
        __int64 a4,
        struct _s_FuncInfo *a5,
        int a6,
        int a7,
        __int64 a8)
{
  PVOID v12; // rbx
  unsigned int v13; // er14
  __int64 v14; // r9
  __int64 v15; // rax
  __int64 v16; // r8
  __m128i v17; // xmm0
  __int64 v18; // rdx
  struct _s_HandlerType *v19; // rbx
  __int64 dispType; // r12
  __int64 v21; // rax
  int v22; // [rsp+50h] [rbp-A8h]
  __int64 v23[2]; // [rsp+60h] [rbp-98h] BYREF
  __m128i v24; // [rsp+70h] [rbp-88h]
  __int64 v25[2]; // [rsp+80h] [rbp-78h] BYREF
  int v26; // [rsp+90h] [rbp-68h]
  __m128i v27; // [rsp+98h] [rbp-60h] BYREF
  unsigned int v28; // [rsp+B0h] [rbp-48h]
  __int64 v29; // [rsp+100h] [rbp+8h]

  if ( a1->ExceptionCode != -2147483645 )
  {
    if ( !*(_QWORD *)(_vcrt_getptd() + 16)
      || (v12 = EncodePointer(0i64), *(PVOID *)(_vcrt_getptd() + 16) == v12)
      || a1->ExceptionCode == -532459699
      || a1->ExceptionCode == -532462766
      || !(unsigned int)_CallSETranslator<__FrameHandler4>(a1, a2, a3, a4, a5, a7, a8, a6) )
    {
      v23[1] = *(_QWORD *)(a4 + 8);
      v23[0] = (__int64)a5;
      if ( !a5->nTryBlocks )
        abort();
      sub_1400052BC(&v27, (__int64)v23, a6, a4, (__int64)a5);
      v24 = v27;
      if ( _mm_cvtsi128_si32(_mm_srli_si128(v27, 8)) < v28 )
      {
        v13 = v24.m128i_u32[2];
        v14 = v27.m128i_i64[0];
        v29 = v27.m128i_i64[0];
        do
        {
          v15 = *(_QWORD *)(v14 + 8);
          v16 = *(int *)(*(_QWORD *)v24.m128i_i64[0] + 16i64) + 20i64 * v13;
          v17 = *(__m128i *)(v16 + v15);
          v18 = *(int *)(v16 + v15 + 16);
          v26 = *(_DWORD *)(v16 + v15 + 16);
          *(__m128i *)v25 = v17;
          if ( _mm_cvtsi128_si32(v17) <= a6 && a6 <= v17.m128i_i32[1] )
          {
            if ( (v19 = (struct _s_HandlerType *)(v18
                                                + 20 * HIDWORD(_mm_srli_si128(v17, 8).m128i_u64[0])
                                                + *(_QWORD *)(a4 + 8)
                                                - 20i64),
                  !v19->dispType)
              || (dispType = v19->dispType, !(dispType + GetImageBase()))
              || (!(_DWORD)dispType ? (v21 = 0i64) : (v21 = v19->dispType + GetImageBase()), !*(_BYTE *)(v21 + 16)) )
            {
              if ( (v19->adjectives & 0x40) == 0 )
              {
                LOBYTE(v22) = 1;
                CatchIt<__FrameHandler3>(a1, a2, a5, v19, 0i64, (__int64)v25, a7, a8, v22, 0);
              }
            }
          }
          ++v13;
          v14 = v29;
        }
        while ( v13 < v28 );
      }
    }
  }
}


// --- Function: sub_140006384 ---
__int64 __fastcall sub_140006384(
        struct EHExceptionRecord *a1,
        unsigned __int64 *a2,
        struct _CONTEXT *a3,
        struct _xDISPATCHER_CONTEXT *a4,
        struct _s_FuncInfo *a5,
        int a6,
        __int64 a7,
        char a8)
{
  __int64 v12; // rax
  __int64 dispESTypeList; // rcx
  __int64 v14; // rdx
  __ehstate_t v15; // eax
  int pThrowImageBase; // er9
  unsigned __int64 *pExceptionObject; // rcx
  __int64 ImageBase; // rax
  __int64 (__fastcall *v19)(struct EHExceptionRecord *, unsigned __int64 *, struct _CONTEXT *, struct _xDISPATCHER_CONTEXT *, struct _s_FuncInfo *, int, __int64, _DWORD); // r10

  _except_validate_context_record(a3);
  v12 = _vcrt_getptd();
  dispESTypeList = 2147483689i64;
  v14 = 2147483686i64;
  if ( *(_DWORD *)(v12 + 64) || a1->ExceptionCode == -529697949 )
    goto LABEL_9;
  if ( a1->ExceptionCode != -2147483607 )
    goto LABEL_6;
  if ( a1->NumberParameters == 15 )
  {
    if ( *(_QWORD *)&a1[1].params.magicNumber == 429065504i64 )
      goto LABEL_9;
LABEL_6:
    if ( a1->ExceptionCode == -2147483610 )
      goto LABEL_9;
  }
  if ( (*(_DWORD *)a5 & 0x1FFFFFFFu) >= 0x19930522 && (a5->EHFlags & 1) != 0 )
    return 1i64;
LABEL_9:
  if ( (a1->ExceptionFlags & 0x66) != 0 )
  {
    if ( !a5->maxState || a6 )
      return 1i64;
    if ( (a1->ExceptionFlags & 0x20) != 0 )
    {
      if ( a1->ExceptionCode == -2147483610 )
      {
        v15 = sub_140005708((__int64)a5, (__int64)a4, a4->TargetIp);
        if ( v15 >= -1 && v15 < a5->maxState )
        {
          pThrowImageBase = v15;
          pExceptionObject = a2;
LABEL_17:
          __FrameHandler3::FrameUnwindToState(pExceptionObject, a4, a5, pThrowImageBase);
          return 1i64;
        }
        goto LABEL_37;
      }
      if ( a1->ExceptionCode == -2147483607 )
      {
        pThrowImageBase = (int)a1->params.pThrowImageBase;
        if ( pThrowImageBase >= -1 && pThrowImageBase < a5->maxState )
        {
          pExceptionObject = (unsigned __int64 *)a1->params.pExceptionObject;
          goto LABEL_17;
        }
LABEL_37:
        abort();
      }
    }
    __FrameHandler3::FrameUnwindToEmptyState(a2, a4, a5);
    return 1i64;
  }
  if ( a5->nTryBlocks
    || (*(_DWORD *)a5 & 0x1FFFFFFFu) >= 0x19930521
    && a5->dispESTypeList
    && (ImageBase = GetImageBase(2147483689i64, 2147483686i64),
        dispESTypeList = a5->dispESTypeList,
        dispESTypeList + ImageBase)
    || (*(_DWORD *)a5 & 0x1FFFFFFFu) >= 0x19930522 && (a5->EHFlags & 4) != 0 )
  {
    if ( a1->ExceptionCode == -529697949 && a1->NumberParameters >= 3 && a1->params.magicNumber > 0x19930522 )
    {
      if ( a1->params.pThrowInfo->pForwardCompat )
      {
        v19 = (__int64 (__fastcall *)(struct EHExceptionRecord *, unsigned __int64 *, struct _CONTEXT *, struct _xDISPATCHER_CONTEXT *, struct _s_FuncInfo *, int, __int64, _DWORD))(a1->params.pThrowInfo->pForwardCompat + GetThrowImageBase(dispESTypeList, v14));
        if ( v19 )
          return v19(a1, a2, a3, a4, a5, a6, a7, (unsigned __int8)a8);
      }
    }
    sub_140005B04(a1, a2, a3, a4, a5, a8, a6, a7);
  }
  return 1i64;
}


// --- Function: sub_1400065BC ---
// attributes: thunk
__int64 __fastcall sub_1400065BC(
        struct EHExceptionRecord *a1,
        unsigned __int64 *a2,
        struct _CONTEXT *a3,
        struct _xDISPATCHER_CONTEXT *a4,
        struct _s_FuncInfo *a5,
        int a6,
        __int64 a7,
        char a8)
{
  return sub_140006384(a1, a2, a3, a4, a5, a6, a7, a8);
}


// --- Function: sub_1400065C4 ---
__int64 __fastcall sub_1400065C4(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  _std_exception_copy(a2 + 8);
  *(_QWORD *)a1 = &std::bad_exception::`vftable';
  return a1;
}


// --- Function: sub_140006600 ---
_QWORD *__fastcall sub_140006600(_QWORD *a1)
{
  a1[2] = 0i64;
  a1[1] = "bad exception";
  *a1 = &std::bad_exception::`vftable';
  return a1;
}


// --- Function: sub_140006898 ---
__int64 __fastcall sub_140006898(__int64 *a1, __int64 a2, _DWORD *a3)
{
  __int64 v3; // r9
  __int64 v5; // rcx
  __int64 result; // rax

  v3 = *a1;
  *a3 = 0;
  if ( *(_DWORD *)v3 != -529697949 )
    return 0i64;
  if ( *(_DWORD *)(v3 + 24) == 4
    && (unsigned int)(*(_DWORD *)(v3 + 32) - 429065504) <= 2
    && *(_QWORD *)(v3 + 40) == *(_QWORD *)(a2 + 40) )
  {
    *a3 = 1;
  }
  if ( *(_DWORD *)v3 != -529697949 )
    return 0i64;
  if ( *(_DWORD *)(v3 + 24) != 4 )
    return 0i64;
  v5 = (unsigned int)(*(_DWORD *)(v3 + 32) - 429065504);
  if ( (unsigned int)v5 > 2 || *(_QWORD *)(v3 + 48) )
    return 0i64;
  *(_DWORD *)(_vcrt_getptd(v5, a2, 429065504i64) + 64) = 1;
  result = 1i64;
  *a3 = 1;
  return result;
}


// --- Function: sub_140006ED0 ---
__int64 __fastcall sub_140006ED0(int a1)
{
  __int64 v1; // rbx
  unsigned int v2; // edi
  struct __acrt_ptd *v4; // rax
  __int64 v5; // [rsp+38h] [rbp+10h] BYREF

  v1 = a1;
  v2 = a1 + 1;
  if ( dword_140027510 )
  {
    v4 = internal_getptd_noexit();
    v5 = *((_QWORD *)v4 + 18);
    sub_14000B2EC(v4, &v5);
    if ( v2 <= 0x100 )
      return *(_WORD *)(*(_QWORD *)v5 + 2 * v1) & 8;
    if ( *(int *)(v5 + 8) > 1 )
      return sub_14000AB0C((unsigned int)v1, 8i64);
  }
  else if ( v2 <= 0x100 )
  {
    return off_1400261E0[a1] & 8;
  }
  return 0i64;
}


// --- Function: sub_140007014 ---
__int64 __fastcall sub_140007014(unsigned int a1, struct __crt_locale_pointers *a2)
{
  unsigned int v2; // er8
  struct __crt_locale_data *locinfo; // rdx
  int v5; // ecx
  int *v6; // rax
  int v7; // eax
  __int64 v9; // [rsp+50h] [rbp-20h] BYREF
  struct __crt_locale_pointers v10; // [rsp+58h] [rbp-18h] BYREF
  char v11; // [rsp+68h] [rbp-8h]
  char v12; // [rsp+80h] [rbp+10h] BYREF
  char v13; // [rsp+81h] [rbp+11h]
  char v14; // [rsp+82h] [rbp+12h]
  __int16 v15; // [rsp+90h] [rbp+20h] BYREF
  char v16; // [rsp+92h] [rbp+22h]

  v2 = -1;
  if ( a1 != -1 )
  {
    _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&v9, a2);
    if ( a1 >= 0x100 )
    {
      locinfo = v10.locinfo;
      v14 = 0;
      if ( *((int *)v10.locinfo + 2) <= 1 || *(__int16 *)(*(_QWORD *)v10.locinfo + 2i64 * BYTE1(a1)) >= 0 )
      {
        v6 = errno();
        v5 = 1;
        *v6 = 42;
        locinfo = v10.locinfo;
        v12 = a1;
        v13 = 0;
      }
      else
      {
        v12 = BYTE1(a1);
        v5 = 2;
        v13 = a1;
      }
      v15 = 0;
      v16 = 0;
      v7 = sub_14000B7EC(
             &v10,
             *((wchar_t **)locinfo + 39),
             0x200u,
             &v12,
             v5,
             (char *)&v15,
             3,
             *((_DWORD *)locinfo + 3),
             1);
      if ( v7 )
      {
        v2 = (unsigned __int8)v15;
        if ( v7 != 1 )
          v2 = HIBYTE(v15) | ((unsigned __int8)v15 << 8);
      }
      else
      {
        v2 = a1;
      }
      if ( v11 )
        *(_DWORD *)(v9 + 936) &= ~2u;
    }
    else
    {
      v2 = *(unsigned __int8 *)(*((_QWORD *)v10.locinfo + 35) + (unsigned __int8)a1);
      if ( v11 )
        *(_DWORD *)(v9 + 936) &= ~2u;
    }
  }
  return v2;
}


// --- Function: sub_140007304 ---
void __fastcall sub_140007304(__int64 a1)
{
  EnterCriticalSection((LPCRITICAL_SECTION)(a1 + 48));
}


// --- Function: sub_140007310 ---
void __fastcall sub_140007310(__int64 a1)
{
  LeaveCriticalSection((LPCRITICAL_SECTION)(a1 + 48));
}


// --- Function: sub_14000731C ---
_BYTE *__fastcall sub_14000731C(_BYTE *a1, int a2, FILE *a3)
{
  _BYTE *v6; // rdi
  int v7; // eax
  _BYTE *v9; // rsi
  int i; // er14
  int v11; // eax

  v6 = 0i64;
  if ( a1 || (v7 = 0, !a2) )
    v7 = 1;
  if ( !v7 || a2 < 0 || !a3 )
  {
    *errno() = 22;
    invalid_parameter_noinfo();
    return 0i64;
  }
  if ( !a2 )
    return 0i64;
  sub_140007304((__int64)a3);
  if ( (unsigned __int8)sub_1400073F4(a3) )
  {
    v9 = a1;
    for ( i = 1; i != a2; ++i )
    {
      v11 = j__fgetc_nolock(a3);
      if ( v11 == -1 )
      {
        if ( v9 == a1 )
          goto LABEL_19;
        break;
      }
      *v9++ = v11;
      if ( (_BYTE)v11 == 10 )
        break;
    }
    *v9 = 0;
    v6 = a1;
  }
LABEL_19:
  sub_140007310((__int64)a3);
  return v6;
}


// --- Function: sub_1400073F4 ---
char __fastcall sub_1400073F4(__int64 a1)
{
  int v1; // eax
  _BYTE *v2; // r10
  _BYTE *v3; // rdx

  if ( (*(_DWORD *)(a1 + 20) & 0x1000) != 0 )
    return 1;
  v1 = sub_14000C960();
  v2 = &unk_140026360;
  v3 = (unsigned int)(v1 + 2) <= 1 ? &unk_140026360 : (_BYTE *)(qword_140027710[(__int64)v1 >> 6] + 72i64 * (v1 & 0x3F));
  if ( !v3[57] )
  {
    if ( (unsigned int)(v1 + 2) > 1 )
      v2 = (_BYTE *)(qword_140027710[(__int64)v1 >> 6] + 72i64 * (v1 & 0x3F));
    if ( (v2[61] & 1) == 0 )
      return 1;
  }
  *errno() = 22;
  invalid_parameter_noinfo();
  return 0;
}


// --- Function: sub_140007490 ---
// attributes: thunk
_BYTE *__fastcall sub_140007490(_BYTE *a1, int a2, FILE *a3)
{
  return sub_14000731C(a1, a2, a3);
}


// --- Function: sub_1400074D8 ---
char __fastcall sub_1400074D8(__int64 a1, unsigned __int64 a2, __int64 a3)
{
  char result; // al
  char v5; // di
  unsigned __int64 v6; // rsi
  void *v7; // rbx

  if ( a2 <= 0x7FFFFFFFFFFFFFFFi64 )
  {
    v5 = 0;
    v6 = 2 * a2;
    if ( (*(_QWORD *)(a1 + 1032) || v6 > 0x400) && v6 > *(_QWORD *)(a1 + 1024) )
    {
      v7 = malloc_base(2 * a2);
      if ( v7 )
      {
        sub_14000BCE8(*(LPVOID *)(a1 + 1032));
        *(_QWORD *)(a1 + 1032) = v7;
        v5 = 1;
        *(_QWORD *)(a1 + 1024) = v6;
      }
      sub_14000BCE8(0i64);
      return v5;
    }
    else
    {
      return 1;
    }
  }
  else
  {
    *(_BYTE *)(a3 + 48) = 1;
    result = 0;
    *(_DWORD *)(a3 + 44) = 12;
  }
  return result;
}


// --- Function: sub_140007580 ---
__int64 __fastcall sub_140007580(__int64 a1, __int64 a2, int a3, unsigned __int8 a4)
{
  char *v4; // r12
  unsigned int v5; // ebp
  _QWORD *v8; // rcx
  char v9; // si
  char *v10; // rcx
  unsigned int v11; // er14
  int v12; // edi
  int v13; // eax
  char v14; // dl
  int v15; // eax
  int v16; // eax
  char *v17; // r8
  unsigned int v18; // er9
  unsigned int v19; // ecx
  unsigned int v20; // edx
  BOOL v21; // ecx
  bool v22; // cf
  bool v23; // zf
  char **v24; // rax
  int v26; // eax
  int v27; // ecx
  int v28; // edi
  _QWORD *v29; // rdx
  _QWORD *v30; // rax

  v4 = *(char **)a2;
  v5 = a3;
  if ( !*(_QWORD *)a2 )
  {
    *errno() = 22;
    invalid_parameter_noinfo();
    goto LABEL_6;
  }
  if ( a3 && (unsigned int)(a3 - 2) > 0x22 )
  {
    *(_BYTE *)(a1 + 48) = 1;
    *(_DWORD *)(a1 + 44) = 22;
    sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, a1);
LABEL_6:
    v8 = *(_QWORD **)(a2 + 8);
    if ( v8 )
      *v8 = *(_QWORD *)a2;
    return 0i64;
  }
  v9 = *v4;
  v10 = v4 + 1;
  v11 = 0;
  *(_QWORD *)a2 = v4 + 1;
  v12 = a4 | 2;
  if ( v9 != 45 )
    v12 = a4;
  if ( v9 == 45 || v9 == 43 )
  {
    v9 = *v10;
    v10 = v4 + 2;
    *(_QWORD *)a2 = v4 + 2;
  }
  if ( (a3 & 0xFFFFFFEF) == 0 )
  {
    if ( (unsigned __int8)(v9 - 48) > 9u )
    {
      if ( (unsigned __int8)(v9 - 97) > 0x19u )
      {
        if ( (unsigned __int8)(v9 - 65) > 0x19u )
          goto LABEL_28;
        v13 = v9 - 55;
      }
      else
      {
        v13 = v9 - 87;
      }
    }
    else
    {
      v13 = v9 - 48;
    }
    if ( !v13 )
    {
      v14 = *v10;
      *(_QWORD *)a2 = v10 + 1;
      if ( ((v14 - 88) & 0xDF) != 0 )
      {
        *(_QWORD *)a2 = v10;
        v15 = 8;
        if ( a3 )
          v15 = a3;
        v5 = v15;
        if ( v14 && *v10 != v14 )
        {
          *errno() = 22;
          invalid_parameter_noinfo();
        }
        goto LABEL_32;
      }
      v9 = v10[1];
      *(_QWORD *)a2 = v10 + 2;
      v16 = 16;
      goto LABEL_29;
    }
LABEL_28:
    v16 = 10;
LABEL_29:
    if ( a3 )
      v16 = a3;
    v5 = v16;
  }
LABEL_32:
  v17 = *(char **)a2;
  v18 = 0xFFFFFFFF / v5;
  while ( 1 )
  {
    if ( (unsigned __int8)(v9 - 48) > 9u )
    {
      if ( (unsigned __int8)(v9 - 97) > 0x19u )
        v19 = (unsigned __int8)(v9 - 65) > 0x19u ? -1 : v9 - 55;
      else
        v19 = v9 - 87;
    }
    else
    {
      v19 = v9 - 48;
    }
    if ( v19 >= v5 )
      break;
    v9 = *v17;
    v20 = v5 * v11 + v19;
    v21 = v20 < v5 * v11;
    v22 = v11 < v18;
    v23 = v11 == v18;
    v11 = v20;
    v12 |= (4 * (!v22 && !v23 || v21)) | 8;
    *(_QWORD *)a2 = ++v17;
  }
  *(_QWORD *)a2 = v17 - 1;
  if ( v9 && *(v17 - 1) != v9 )
  {
    *errno() = 22;
    invalid_parameter_noinfo();
  }
  if ( (v12 & 8) == 0 )
  {
    v24 = *(char ***)(a2 + 8);
    *(_QWORD *)a2 = v4;
    if ( v24 )
      *v24 = v4;
    return 0i64;
  }
  if ( (v12 & 4) != 0 )
  {
    v26 = 1;
    v27 = v12;
    goto LABEL_57;
  }
  if ( (v12 & 1) == 0 )
  {
    if ( (v12 & 2) == 0 )
      goto LABEL_68;
    goto LABEL_67;
  }
  if ( (v12 & 2) == 0 )
  {
    if ( v11 <= 0x7FFFFFFF )
    {
LABEL_68:
      v30 = *(_QWORD **)(a2 + 8);
      if ( v30 )
        *v30 = *(_QWORD *)a2;
      return v11;
    }
    goto LABEL_56;
  }
  if ( v11 <= 0x80000000 )
  {
LABEL_67:
    v11 = -v11;
    goto LABEL_68;
  }
LABEL_56:
  v27 = 1;
  v26 = v12;
LABEL_57:
  v28 = v12 & 2;
  *(_BYTE *)(a1 + 48) = 1;
  *(_DWORD *)(a1 + 44) = 34;
  if ( (v27 & v26) == 0 )
  {
    v11 = -1;
    goto LABEL_68;
  }
  v29 = *(_QWORD **)(a2 + 8);
  if ( v28 )
  {
    if ( v29 )
      *v29 = *(_QWORD *)a2;
    return 0x80000000i64;
  }
  else
  {
    if ( v29 )
      *v29 = *(_QWORD *)a2;
    return 0x7FFFFFFFi64;
  }
}


// --- Function: sub_140007834 ---
char __fastcall sub_140007834(__int64 a1, char a2)
{
  __int64 v2; // r8
  int v5; // edx
  __int64 v6; // rdi
  __int64 *v7; // rcx
  __int64 v8; // rsi
  unsigned __int16 *v9; // rcx
  unsigned __int8 *v10; // rcx
  __int64 v11; // rax
  unsigned int *v13; // rcx
  __int64 v14; // r8

  v2 = *(unsigned int *)(a1 + 52);
  if ( (int)v2 > 5 )
  {
    v2 = (unsigned int)(v2 - 6);
    if ( (_DWORD)v2 )
    {
      v2 = (unsigned int)(v2 - 1);
      if ( (_DWORD)v2 )
      {
        v2 = (unsigned int)(v2 - 2);
        if ( (_DWORD)v2 )
          goto LABEL_6;
      }
    }
  }
  else if ( (_DWORD)v2 != 5 )
  {
    if ( !(_DWORD)v2 )
      goto LABEL_25;
    v2 = (unsigned int)(v2 - 1);
    if ( !(_DWORD)v2 )
    {
      v5 = *(_DWORD *)(a1 + 40);
      v6 = 1i64;
      v10 = *(unsigned __int8 **)(a1 + 24);
      *(_QWORD *)(a1 + 24) = v10 + 8;
      if ( (v5 & 0x10) != 0 )
        v8 = (char)*v10;
      else
        v8 = *v10;
      goto LABEL_9;
    }
    v2 = (unsigned int)(v2 - 1);
    if ( !(_DWORD)v2 )
    {
      v5 = *(_DWORD *)(a1 + 40);
      v6 = 2i64;
      v9 = *(unsigned __int16 **)(a1 + 24);
      *(_QWORD *)(a1 + 24) = v9 + 4;
      if ( (v5 & 0x10) != 0 )
        v8 = (__int16)*v9;
      else
        v8 = *v9;
      goto LABEL_9;
    }
LABEL_6:
    v2 = (unsigned int)(v2 - 1);
    if ( (_DWORD)v2 )
    {
      if ( (_DWORD)v2 != 1 )
      {
        v11 = *(_QWORD *)(a1 + 8);
        *(_BYTE *)(v11 + 48) = 1;
        *(_DWORD *)(v11 + 44) = 22;
        sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
        return 0;
      }
      goto LABEL_8;
    }
LABEL_25:
    v5 = *(_DWORD *)(a1 + 40);
    v6 = 4i64;
    v13 = *(unsigned int **)(a1 + 24);
    *(_QWORD *)(a1 + 24) = v13 + 2;
    if ( (v5 & 0x10) != 0 )
      v8 = (int)*v13;
    else
      v8 = *v13;
    goto LABEL_9;
  }
LABEL_8:
  v5 = *(_DWORD *)(a1 + 40);
  v6 = 8i64;
  v7 = *(__int64 **)(a1 + 24);
  *(_QWORD *)(a1 + 24) = v7 + 1;
  v8 = *v7;
LABEL_9:
  if ( (v5 & 0x10) != 0 && v8 < 0 )
  {
    v8 = -v8;
    v5 |= 0x40u;
    *(_DWORD *)(a1 + 40) = v5;
  }
  if ( *(int *)(a1 + 48) >= 0 )
  {
    v14 = *(_QWORD *)(a1 + 8);
    *(_DWORD *)(a1 + 40) = v5 & 0xFFFFFFF7;
    sub_1400074D8(a1 + 80, *(int *)(a1 + 48), v14);
  }
  else
  {
    *(_DWORD *)(a1 + 48) = 1;
  }
  if ( !v8 )
    *(_DWORD *)(a1 + 40) &= ~0x20u;
  *(_BYTE *)(a1 + 76) = 0;
  LOBYTE(v2) = a2;
  if ( v6 == 8 )
    sub_140007FE0(a1, v8, v2);
  else
    sub_140007E40(a1, (unsigned int)v8, v2);
  if ( (*(_DWORD *)(a1 + 40) & 0x80) != 0 && (!*(_DWORD *)(a1 + 72) || **(_BYTE **)(a1 + 64) != 48) )
  {
    *(_BYTE *)--*(_QWORD *)(a1 + 64) = 48;
    ++*(_DWORD *)(a1 + 72);
  }
  return 1;
}


// --- Function: sub_140007A38 ---
char __fastcall sub_140007A38(__int64 a1, char a2)
{
  __int64 v2; // r8
  int v5; // edx
  __int64 v6; // rdi
  __int64 *v7; // rcx
  __int64 v8; // rsi
  unsigned __int16 *v9; // rcx
  unsigned __int8 *v10; // rcx
  __int64 v11; // rax
  unsigned int *v13; // rcx
  __int64 v14; // r8

  v2 = *(unsigned int *)(a1 + 52);
  if ( (int)v2 > 5 )
  {
    v2 = (unsigned int)(v2 - 6);
    if ( (_DWORD)v2 )
    {
      v2 = (unsigned int)(v2 - 1);
      if ( (_DWORD)v2 )
      {
        v2 = (unsigned int)(v2 - 2);
        if ( (_DWORD)v2 )
          goto LABEL_6;
      }
    }
  }
  else if ( (_DWORD)v2 != 5 )
  {
    if ( !(_DWORD)v2 )
      goto LABEL_25;
    v2 = (unsigned int)(v2 - 1);
    if ( !(_DWORD)v2 )
    {
      v5 = *(_DWORD *)(a1 + 40);
      v6 = 1i64;
      v10 = *(unsigned __int8 **)(a1 + 24);
      *(_QWORD *)(a1 + 24) = v10 + 8;
      if ( (v5 & 0x10) != 0 )
        v8 = (char)*v10;
      else
        v8 = *v10;
      goto LABEL_9;
    }
    v2 = (unsigned int)(v2 - 1);
    if ( !(_DWORD)v2 )
    {
      v5 = *(_DWORD *)(a1 + 40);
      v6 = 2i64;
      v9 = *(unsigned __int16 **)(a1 + 24);
      *(_QWORD *)(a1 + 24) = v9 + 4;
      if ( (v5 & 0x10) != 0 )
        v8 = (__int16)*v9;
      else
        v8 = *v9;
      goto LABEL_9;
    }
LABEL_6:
    v2 = (unsigned int)(v2 - 1);
    if ( (_DWORD)v2 )
    {
      if ( (_DWORD)v2 != 1 )
      {
        v11 = *(_QWORD *)(a1 + 8);
        *(_BYTE *)(v11 + 48) = 1;
        *(_DWORD *)(v11 + 44) = 22;
        sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
        return 0;
      }
      goto LABEL_8;
    }
LABEL_25:
    v5 = *(_DWORD *)(a1 + 40);
    v6 = 4i64;
    v13 = *(unsigned int **)(a1 + 24);
    *(_QWORD *)(a1 + 24) = v13 + 2;
    if ( (v5 & 0x10) != 0 )
      v8 = (int)*v13;
    else
      v8 = *v13;
    goto LABEL_9;
  }
LABEL_8:
  v5 = *(_DWORD *)(a1 + 40);
  v6 = 8i64;
  v7 = *(__int64 **)(a1 + 24);
  *(_QWORD *)(a1 + 24) = v7 + 1;
  v8 = *v7;
LABEL_9:
  if ( (v5 & 0x10) != 0 && v8 < 0 )
  {
    v8 = -v8;
    v5 |= 0x40u;
    *(_DWORD *)(a1 + 40) = v5;
  }
  if ( *(int *)(a1 + 48) >= 0 )
  {
    v14 = *(_QWORD *)(a1 + 8);
    *(_DWORD *)(a1 + 40) = v5 & 0xFFFFFFF7;
    sub_1400074D8(a1 + 80, *(int *)(a1 + 48), v14);
  }
  else
  {
    *(_DWORD *)(a1 + 48) = 1;
  }
  if ( !v8 )
    *(_DWORD *)(a1 + 40) &= ~0x20u;
  *(_BYTE *)(a1 + 76) = 0;
  LOBYTE(v2) = a2;
  if ( v6 == 8 )
    sub_140008050(a1, v8, v2);
  else
    sub_140007EB0(a1, (unsigned int)v8, v2);
  if ( (*(_DWORD *)(a1 + 40) & 0x80) != 0 && (!*(_DWORD *)(a1 + 72) || **(_BYTE **)(a1 + 64) != 48) )
  {
    *(_BYTE *)--*(_QWORD *)(a1 + 64) = 48;
    ++*(_DWORD *)(a1 + 72);
  }
  return 1;
}


// --- Function: sub_140007C3C ---
char __fastcall sub_140007C3C(__int64 a1, char a2)
{
  __int64 v2; // r8
  int v5; // edx
  __int64 v6; // rdi
  __int64 *v7; // rcx
  __int64 v8; // rsi
  unsigned __int16 *v9; // rcx
  unsigned __int8 *v10; // rcx
  __int64 v11; // rax
  unsigned int *v13; // rcx
  __int64 v14; // r8

  v2 = *(unsigned int *)(a1 + 52);
  if ( (int)v2 > 5 )
  {
    v2 = (unsigned int)(v2 - 6);
    if ( (_DWORD)v2 )
    {
      v2 = (unsigned int)(v2 - 1);
      if ( (_DWORD)v2 )
      {
        v2 = (unsigned int)(v2 - 2);
        if ( (_DWORD)v2 )
          goto LABEL_6;
      }
    }
  }
  else if ( (_DWORD)v2 != 5 )
  {
    if ( !(_DWORD)v2 )
      goto LABEL_25;
    v2 = (unsigned int)(v2 - 1);
    if ( !(_DWORD)v2 )
    {
      v5 = *(_DWORD *)(a1 + 40);
      v6 = 1i64;
      v10 = *(unsigned __int8 **)(a1 + 24);
      *(_QWORD *)(a1 + 24) = v10 + 8;
      if ( (v5 & 0x10) != 0 )
        v8 = (char)*v10;
      else
        v8 = *v10;
      goto LABEL_9;
    }
    v2 = (unsigned int)(v2 - 1);
    if ( !(_DWORD)v2 )
    {
      v5 = *(_DWORD *)(a1 + 40);
      v6 = 2i64;
      v9 = *(unsigned __int16 **)(a1 + 24);
      *(_QWORD *)(a1 + 24) = v9 + 4;
      if ( (v5 & 0x10) != 0 )
        v8 = (__int16)*v9;
      else
        v8 = *v9;
      goto LABEL_9;
    }
LABEL_6:
    v2 = (unsigned int)(v2 - 1);
    if ( (_DWORD)v2 )
    {
      if ( (_DWORD)v2 != 1 )
      {
        v11 = *(_QWORD *)(a1 + 8);
        *(_BYTE *)(v11 + 48) = 1;
        *(_DWORD *)(v11 + 44) = 22;
        sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
        return 0;
      }
      goto LABEL_8;
    }
LABEL_25:
    v5 = *(_DWORD *)(a1 + 40);
    v6 = 4i64;
    v13 = *(unsigned int **)(a1 + 24);
    *(_QWORD *)(a1 + 24) = v13 + 2;
    if ( (v5 & 0x10) != 0 )
      v8 = (int)*v13;
    else
      v8 = *v13;
    goto LABEL_9;
  }
LABEL_8:
  v5 = *(_DWORD *)(a1 + 40);
  v6 = 8i64;
  v7 = *(__int64 **)(a1 + 24);
  *(_QWORD *)(a1 + 24) = v7 + 1;
  v8 = *v7;
LABEL_9:
  if ( (v5 & 0x10) != 0 && v8 < 0 )
  {
    v8 = -v8;
    v5 |= 0x40u;
    *(_DWORD *)(a1 + 40) = v5;
  }
  if ( *(int *)(a1 + 48) >= 0 )
  {
    v14 = *(_QWORD *)(a1 + 8);
    *(_DWORD *)(a1 + 40) = v5 & 0xFFFFFFF7;
    sub_1400074D8(a1 + 80, *(int *)(a1 + 48), v14);
  }
  else
  {
    *(_DWORD *)(a1 + 48) = 1;
  }
  if ( !v8 )
    *(_DWORD *)(a1 + 40) &= ~0x20u;
  *(_BYTE *)(a1 + 76) = 0;
  LOBYTE(v2) = a2;
  if ( v6 == 8 )
    sub_140008100(a1, v8, v2);
  else
    sub_140007F5C(a1, (unsigned int)v8, v2);
  if ( (*(_DWORD *)(a1 + 40) & 0x80) != 0 && (!*(_DWORD *)(a1 + 72) || **(_BYTE **)(a1 + 64) != 48) )
  {
    *(_BYTE *)--*(_QWORD *)(a1 + 64) = 48;
    ++*(_DWORD *)(a1 + 72);
  }
  return 1;
}


// --- Function: sub_140007E40 ---
_BYTE *__fastcall sub_140007E40(__int64 a1, unsigned int a2)
{
  __int64 v2; // r8
  __int64 v4; // rax
  _BYTE *v5; // rdx
  _BYTE *i; // r8
  int v7; // eax
  char v8; // al
  _BYTE *result; // rax

  v2 = a1 + 80;
  if ( *(_QWORD *)(a1 + 1112) )
  {
    v2 = *(_QWORD *)(a1 + 1112);
    v4 = *(_QWORD *)(a1 + 1104) >> 1;
  }
  else
  {
    v4 = 512i64;
  }
  v5 = (_BYTE *)(v4 + v2 - 1);
  *(_QWORD *)(a1 + 64) = v5;
  for ( i = v5; ; i = *(_BYTE **)(a1 + 64) )
  {
    v7 = *(_DWORD *)(a1 + 48);
    if ( v7 <= 0 && !a2 )
      break;
    *(_DWORD *)(a1 + 48) = v7 - 1;
    v8 = a2 & 7;
    a2 >>= 3;
    *i = v8 + 48;
    --*(_QWORD *)(a1 + 64);
  }
  result = i + 1;
  *(_DWORD *)(a1 + 72) = (_DWORD)v5 - *(_DWORD *)(a1 + 64);
  *(_QWORD *)(a1 + 64) = i + 1;
  return result;
}


// --- Function: sub_140007EB0 ---
_BYTE *__fastcall sub_140007EB0(__int64 a1, unsigned int a2, char a3)
{
  __int64 v3; // rax
  __int64 v5; // rcx
  __int64 v8; // rax
  char *v9; // r8
  char *i; // r10
  int v11; // eax
  char v12; // al
  _BYTE *result; // rax

  v3 = *(_QWORD *)(a1 + 1112);
  v5 = a1 + 80;
  if ( v3 )
  {
    v5 = v3;
    v8 = *(_QWORD *)(a1 + 1104) >> 1;
  }
  else
  {
    v8 = 512i64;
  }
  v9 = (char *)(v8 + v5 - 1);
  *(_QWORD *)(a1 + 64) = v9;
  for ( i = v9; ; i = *(char **)(a1 + 64) )
  {
    v11 = *(_DWORD *)(a1 + 48);
    if ( v11 <= 0 && !a2 )
      break;
    *(_DWORD *)(a1 + 48) = v11 - 1;
    v12 = a2 % 0xA + 48;
    a2 /= 0xAu;
    if ( v12 > 57 )
      v12 += 32 * (a3 ^ 1) + 7;
    *i = v12;
    --*(_QWORD *)(a1 + 64);
  }
  result = i + 1;
  *(_DWORD *)(a1 + 72) = (_DWORD)v9 - *(_DWORD *)(a1 + 64);
  *(_QWORD *)(a1 + 64) = i + 1;
  return result;
}


// --- Function: sub_140007F5C ---
_BYTE *__fastcall sub_140007F5C(__int64 a1, unsigned int a2, char a3)
{
  __int64 v3; // r9
  __int64 v6; // rax
  unsigned __int8 *v7; // rdx
  unsigned __int8 *i; // r8
  int v9; // eax
  char v10; // al
  unsigned __int8 v11; // al
  _BYTE *result; // rax

  v3 = a1 + 80;
  if ( *(_QWORD *)(a1 + 1112) )
  {
    v3 = *(_QWORD *)(a1 + 1112);
    v6 = *(_QWORD *)(a1 + 1104) >> 1;
  }
  else
  {
    v6 = 512i64;
  }
  v7 = (unsigned __int8 *)(v6 + v3 - 1);
  *(_QWORD *)(a1 + 64) = v7;
  for ( i = v7; ; i = *(unsigned __int8 **)(a1 + 64) )
  {
    v9 = *(_DWORD *)(a1 + 48);
    if ( v9 <= 0 && !a2 )
      break;
    *(_DWORD *)(a1 + 48) = v9 - 1;
    v10 = a2 & 0xF;
    a2 >>= 4;
    v11 = v10 + 48;
    if ( v11 > 0x39u )
      v11 += 32 * (a3 ^ 1) + 7;
    *i = v11;
    --*(_QWORD *)(a1 + 64);
  }
  result = i + 1;
  *(_DWORD *)(a1 + 72) = (_DWORD)v7 - *(_DWORD *)(a1 + 64);
  *(_QWORD *)(a1 + 64) = i + 1;
  return result;
}


// --- Function: sub_140007FE0 ---
_BYTE *__fastcall sub_140007FE0(__int64 a1, unsigned __int64 a2)
{
  __int64 v2; // r8
  __int64 v4; // rax
  _BYTE *v5; // rdx
  _BYTE *i; // r8
  int v7; // eax
  char v8; // al
  _BYTE *result; // rax

  v2 = a1 + 80;
  if ( *(_QWORD *)(a1 + 1112) )
  {
    v2 = *(_QWORD *)(a1 + 1112);
    v4 = *(_QWORD *)(a1 + 1104) >> 1;
  }
  else
  {
    v4 = 512i64;
  }
  v5 = (_BYTE *)(v4 + v2 - 1);
  *(_QWORD *)(a1 + 64) = v5;
  for ( i = v5; ; i = *(_BYTE **)(a1 + 64) )
  {
    v7 = *(_DWORD *)(a1 + 48);
    if ( v7 <= 0 && !a2 )
      break;
    *(_DWORD *)(a1 + 48) = v7 - 1;
    v8 = a2 & 7;
    a2 >>= 3;
    *i = v8 + 48;
    --*(_QWORD *)(a1 + 64);
  }
  result = i + 1;
  *(_DWORD *)(a1 + 72) = (_DWORD)v5 - *(_DWORD *)(a1 + 64);
  *(_QWORD *)(a1 + 64) = i + 1;
  return result;
}


// --- Function: sub_140008050 ---
_BYTE *__fastcall sub_140008050(__int64 a1, unsigned __int64 a2, char a3)
{
  __int64 v3; // rax
  __int64 v5; // rcx
  __int64 v8; // rax
  char *v9; // r8
  char *i; // r10
  int v11; // eax
  char v12; // al
  _BYTE *result; // rax

  v3 = *(_QWORD *)(a1 + 1112);
  v5 = a1 + 80;
  if ( v3 )
  {
    v5 = v3;
    v8 = *(_QWORD *)(a1 + 1104) >> 1;
  }
  else
  {
    v8 = 512i64;
  }
  v9 = (char *)(v8 + v5 - 1);
  *(_QWORD *)(a1 + 64) = v9;
  for ( i = v9; ; i = *(char **)(a1 + 64) )
  {
    v11 = *(_DWORD *)(a1 + 48);
    if ( v11 <= 0 && !a2 )
      break;
    *(_DWORD *)(a1 + 48) = v11 - 1;
    v12 = a2 % 0xA + 48;
    a2 /= 0xAui64;
    if ( v12 > 57 )
      v12 += 32 * (a3 ^ 1) + 7;
    *i = v12;
    --*(_QWORD *)(a1 + 64);
  }
  result = i + 1;
  *(_DWORD *)(a1 + 72) = (_DWORD)v9 - *(_DWORD *)(a1 + 64);
  *(_QWORD *)(a1 + 64) = i + 1;
  return result;
}


// --- Function: sub_140008100 ---
_BYTE *__fastcall sub_140008100(__int64 a1, unsigned __int64 a2, char a3)
{
  __int64 v3; // r9
  __int64 v6; // rax
  unsigned __int8 *v7; // rdx
  unsigned __int8 *i; // r8
  int v9; // eax
  char v10; // al
  unsigned __int8 v11; // al
  _BYTE *result; // rax

  v3 = a1 + 80;
  if ( *(_QWORD *)(a1 + 1112) )
  {
    v3 = *(_QWORD *)(a1 + 1112);
    v6 = *(_QWORD *)(a1 + 1104) >> 1;
  }
  else
  {
    v6 = 512i64;
  }
  v7 = (unsigned __int8 *)(v6 + v3 - 1);
  *(_QWORD *)(a1 + 64) = v7;
  for ( i = v7; ; i = *(unsigned __int8 **)(a1 + 64) )
  {
    v9 = *(_DWORD *)(a1 + 48);
    if ( v9 <= 0 && !a2 )
      break;
    *(_DWORD *)(a1 + 48) = v9 - 1;
    v10 = a2 & 0xF;
    a2 >>= 4;
    v11 = v10 + 48;
    if ( v11 > 0x39u )
      v11 += 32 * (a3 ^ 1) + 7;
    *i = v11;
    --*(_QWORD *)(a1 + 64);
  }
  result = i + 1;
  *(_DWORD *)(a1 + 72) = (_DWORD)v7 - *(_DWORD *)(a1 + 64);
  *(_QWORD *)(a1 + 64) = i + 1;
  return result;
}


// --- Function: sub_140008184 ---
__int64 __fastcall sub_140008184(__int64 **a1)
{
  __int64 **v1; // rbx
  __int64 *v2; // r14
  __int64 v3; // r15
  char v4; // si
  __int64 v5; // r11
  __int64 v6; // r9
  __int64 v7; // rdi
  __int64 v8; // r10
  __int64 v9; // rcx
  __int64 v10; // rcx
  __int64 v12[4]; // [rsp+28h] [rbp-E0h] BYREF
  int v13; // [rsp+48h] [rbp-C0h]
  int v14; // [rsp+4Ch] [rbp-BCh]
  int v15; // [rsp+50h] [rbp-B8h]
  int v16; // [rsp+54h] [rbp-B4h]
  int v17; // [rsp+58h] [rbp-B0h]
  __int16 v18; // [rsp+60h] [rbp-A8h]
  int v19; // [rsp+70h] [rbp-98h]
  char v20; // [rsp+74h] [rbp-94h]
  LPVOID lpMem[2]; // [rsp+478h] [rbp+370h]
  __int64 v22; // [rsp+488h] [rbp+380h]
  int v23; // [rsp+490h] [rbp+388h]

  v1 = a1;
  v2 = a1[1];
  v3 = **a1;
  v4 = sub_14000DEFC(v3);
  v5 = *v1[3];
  v6 = **v1;
  v7 = *v1[4];
  v8 = *v1[2];
  v9 = (__int64)v1[1];
  v13 = 0;
  v15 = 0;
  v16 = 0;
  v17 = 0;
  v18 = 0;
  v19 = 0;
  v23 = 0;
  v12[1] = v9;
  LOBYTE(v14) = 0;
  v20 = 0;
  *(_OWORD *)lpMem = 0i64;
  v22 = v6;
  v12[0] = v8;
  v12[2] = v5;
  v12[3] = v7;
  LODWORD(v1) = sub_140008408(v12);
  sub_14000BCE8(lpMem[1]);
  lpMem[1] = 0i64;
  LOBYTE(v10) = v4;
  sub_14000DFC4(v10, v3, v2);
  return (unsigned int)v1;
}


// --- Function: sub_1400082A0 ---
char __fastcall sub_1400082A0(char *a1, __int64 a2)
{
  char v2; // r9
  char result; // al
  char v4; // dl
  _BYTE *v5; // rcx
  _BYTE *v6; // r8
  _BYTE *v7; // rdx
  __int64 v8; // r8

  v2 = ***(_BYTE ***)(*(_QWORD *)a2 + 248i64);
  result = *a1;
  if ( *a1 )
  {
    v4 = *a1;
    do
    {
      result = v4;
      if ( v4 == v2 )
        break;
      result = *++a1;
      v4 = *a1;
    }
    while ( *a1 );
  }
  v5 = a1 + 1;
  if ( result )
  {
    while ( *v5 && ((*v5 - 69) & 0xDF) != 0 )
      ++v5;
    v6 = v5;
    do
      --v5;
    while ( *v5 == 48 );
    v7 = v5 - 1;
    if ( *v5 != v2 )
      v7 = v5;
    v8 = v6 - v7;
    do
    {
      result = (v7++)[v8];
      *v7 = result;
    }
    while ( result );
  }
  return result;
}


// --- Function: sub_140008310 ---
__int64 __fastcall sub_140008310(__int64 a1)
{
  DWORD LastError; // eax
  bool v3; // zf
  __int64 v4; // rax
  DWORD v5; // ecx
  __int64 v6; // rbx
  DWORD dwErrCode; // [rsp+30h] [rbp+8h] BYREF

  if ( !*(_QWORD *)a1 )
  {
    LastError = GetLastError();
    v3 = *(_BYTE *)(a1 + 16) == 0;
    dwErrCode = LastError;
    if ( v3 )
    {
      *(_BYTE *)(a1 + 16) = 1;
      *(_QWORD *)(a1 + 8) = 0i64;
    }
    v4 = sub_14000B1CC(&dwErrCode);
    v5 = dwErrCode;
    v6 = v4;
    *(_QWORD *)a1 = v4;
    SetLastError(v5);
    if ( !v6 )
      abort();
  }
  return *(_QWORD *)a1;
}


// --- Function: sub_140008378 ---
char __fastcall sub_140008378(__int64 a1, _DWORD *a2)
{
  __int64 v2; // rbp
  __int64 v4; // rax
  __int64 v5; // rbx
  char v6; // cl
  __int64 v7; // rax
  char result; // al
  _QWORD v9[3]; // [rsp+20h] [rbp-18h] BYREF
  unsigned __int64 v10; // [rsp+40h] [rbp+8h] BYREF

  v2 = *(_QWORD *)(a1 + 8);
  v4 = *(_QWORD *)(a1 + 16) - 1i64;
  v9[1] = &v10;
  v5 = *(_QWORD *)(v2 + 44);
  v10 = v4;
  v9[0] = v4;
  *a2 = sub_140007580(v2, (__int64)v9, 10, 1u);
  v6 = 0;
  v7 = *(_QWORD *)(a1 + 8);
  if ( (!*(_BYTE *)(v7 + 48) || *(_DWORD *)(v7 + 44) != 34) && v10 >= *(_QWORD *)(a1 + 16) )
  {
    *(_QWORD *)(a1 + 16) = v10;
    v6 = 1;
  }
  result = v6;
  *(_QWORD *)(v2 + 44) = v5;
  return result;
}


// --- Function: sub_140008408 ---
__int64 __fastcall sub_140008408(__int64 a1)
{
  __int64 v1; // rax
  __int64 v3; // rcx
  char *v4; // rcx
  __int64 v5; // rax
  int v7; // eax
  char v8; // r8
  unsigned __int8 v9; // cl
  int v10; // eax
  char v11; // al
  _DWORD *v12; // rdx
  int *v13; // rcx
  int v14; // ecx
  int *v15; // rcx
  int v16; // eax
  __int64 v17; // rdi
  __int64 v18; // r8
  _BYTE *v19; // rax
  char *v20; // rax
  __int64 v21; // rax
  __int64 v22; // rax

  v1 = *(_QWORD *)(a1 + 8);
  v3 = *(_QWORD *)(a1 + 1120);
  if ( !v3 )
  {
    *(_BYTE *)(v1 + 48) = 1;
    *(_DWORD *)(v1 + 44) = 22;
LABEL_68:
    sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, v1);
    return 0xFFFFFFFFi64;
  }
  if ( !sub_1400073F4(v3) )
    return 0xFFFFFFFFi64;
  v4 = *(char **)(a1 + 16);
  if ( !v4 )
  {
    v5 = *(_QWORD *)(a1 + 8);
    *(_BYTE *)(v5 + 48) = 1;
    *(_DWORD *)(v5 + 44) = 22;
    sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
    return 0xFFFFFFFFi64;
  }
  v7 = *(_DWORD *)(a1 + 1128) + 1;
  *(_DWORD *)(a1 + 1128) = v7;
  if ( v7 == 2 )
    return *(unsigned int *)(a1 + 32);
  while ( 2 )
  {
    *(_DWORD *)(a1 + 72) = 0;
    *(_BYTE *)(a1 + 36) = 0;
    v8 = *v4++;
    while ( 1 )
    {
      *(_QWORD *)(a1 + 16) = v4;
      *(_BYTE *)(a1 + 57) = v8;
      if ( !v8 || *(int *)(a1 + 32) < 0 )
        break;
      if ( (unsigned __int8)(v8 - 32) > 0x5Au )
        v9 = 0;
      else
        v9 = byte_14001BE60[2 * ((v8 - 32) & 0x7F) + 1];
      v10 = byte_14001BE60[2 * ((*(_BYTE *)(a1 + 36) + 8 * v9) & 0x7F)];
      *(_BYTE *)(a1 + 36) = v10;
      if ( (unsigned __int8)v10 >= 8u )
        goto LABEL_67;
      if ( (_BYTE)v10 )
      {
        if ( v10 == 1 )
        {
          *(_QWORD *)(a1 + 40) = 0i64;
          *(_BYTE *)(a1 + 56) = 0;
          *(_DWORD *)(a1 + 48) = -1;
          *(_DWORD *)(a1 + 52) = 0;
          *(_BYTE *)(a1 + 76) = 0;
          goto LABEL_62;
        }
        if ( v10 == 2 )
        {
          switch ( v8 )
          {
            case ' ':
              *(_DWORD *)(a1 + 40) |= 2u;
              break;
            case '#':
              *(_DWORD *)(a1 + 40) |= 0x20u;
              break;
            case '+':
              *(_DWORD *)(a1 + 40) |= 1u;
              break;
            case '-':
              *(_DWORD *)(a1 + 40) |= 4u;
              break;
            case '0':
              *(_DWORD *)(a1 + 40) |= 8u;
              break;
          }
          goto LABEL_62;
        }
        if ( v10 == 3 )
        {
          if ( v8 != 42 )
          {
            v12 = (_DWORD *)(a1 + 44);
            goto LABEL_24;
          }
          v15 = *(int **)(a1 + 24);
          *(_QWORD *)(a1 + 24) = v15 + 2;
          v16 = *v15;
          *(_DWORD *)(a1 + 44) = *v15;
          if ( v16 < 0 )
          {
            *(_DWORD *)(a1 + 40) |= 4u;
            *(_DWORD *)(a1 + 44) = -v16;
          }
        }
        else
        {
          if ( v10 == 4 )
          {
            *(_DWORD *)(a1 + 48) = 0;
            goto LABEL_62;
          }
          if ( v10 != 5 )
          {
            if ( v10 == 6 )
              v11 = sub_1400087A0(a1);
            else
              v11 = sub_140008928(a1);
LABEL_34:
            if ( !v11 )
              return 0xFFFFFFFFi64;
            goto LABEL_62;
          }
          if ( v8 != 42 )
          {
            v12 = (_DWORD *)(a1 + 48);
LABEL_24:
            v11 = sub_140008378(a1, v12);
            goto LABEL_34;
          }
          v13 = *(int **)(a1 + 24);
          *(_QWORD *)(a1 + 24) = v13 + 2;
          v14 = *v13;
          if ( v14 < 0 )
            v14 = -1;
          *(_DWORD *)(a1 + 48) = v14;
        }
        v11 = 1;
        goto LABEL_34;
      }
      v17 = *(_QWORD *)(a1 + 8);
      *(_BYTE *)(a1 + 76) = 0;
      if ( !*(_BYTE *)(v17 + 40) )
        sub_140009260(v17);
      v18 = *(char *)(a1 + 57);
      if ( (int)v18 >= -1 && *(__int16 *)(**(_QWORD **)(v17 + 24) + 2 * v18) < 0 )
      {
        if ( ((*(_DWORD *)(*(_QWORD *)(a1 + 1120) + 20i64) & 0x1000) == 0 || *(_QWORD *)(*(_QWORD *)(a1 + 1120) + 8i64))
          && putc_nolock(v18, *(FILE **)(a1 + 1120)) == -1 )
        {
          *(_DWORD *)(a1 + 32) = -1;
        }
        else
        {
          ++*(_DWORD *)(a1 + 32);
        }
        v19 = *(_BYTE **)(a1 + 16);
        LOBYTE(v18) = *v19;
        *(_QWORD *)(a1 + 16) = v19 + 1;
        *(_BYTE *)(a1 + 57) = v18;
        if ( !(_BYTE)v18 )
        {
          v21 = *(_QWORD *)(a1 + 8);
          *(_BYTE *)(v21 + 48) = 1;
          *(_DWORD *)(v21 + 44) = 22;
          sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
LABEL_67:
          v22 = *(_QWORD *)(a1 + 8);
          *(_BYTE *)(v22 + 48) = 1;
          *(_DWORD *)(v22 + 44) = 22;
          v1 = *(_QWORD *)(a1 + 8);
          goto LABEL_68;
        }
      }
      if ( ((*(_DWORD *)(*(_QWORD *)(a1 + 1120) + 20i64) & 0x1000) == 0 || *(_QWORD *)(*(_QWORD *)(a1 + 1120) + 8i64))
        && putc_nolock((char)v18, *(FILE **)(a1 + 1120)) == -1 )
      {
        *(_DWORD *)(a1 + 32) = -1;
      }
      else
      {
        ++*(_DWORD *)(a1 + 32);
      }
LABEL_62:
      v20 = *(char **)(a1 + 16);
      v8 = *v20;
      v4 = v20 + 1;
    }
    if ( ++*(_DWORD *)(a1 + 1128) != 2 )
      continue;
    return *(unsigned int *)(a1 + 32);
  }
}


// --- Function: sub_1400087A0 ---
char __fastcall sub_1400087A0(__int64 a1)
{
  unsigned __int64 v1; // rax
  char v2; // al
  __int64 v4; // rax
  _BYTE *v5; // rax
  int v6; // eax
  _BYTE *v7; // rax
  char *v8; // r8
  char v9; // al
  __int64 v10; // rdx

  v2 = *(_BYTE *)(a1 + 57);
  if ( v2 == 70 )
  {
    if ( (*(_BYTE *)a1 & 8) == 0 )
    {
      *(_BYTE *)(a1 + 36) = 7;
      return sub_140008928(a1);
    }
    return 1;
  }
  if ( v2 == 78 )
  {
    if ( (*(_BYTE *)a1 & 8) == 0 )
    {
      *(_BYTE *)(a1 + 36) = 8;
LABEL_7:
      v4 = *(_QWORD *)(a1 + 8);
      *(_BYTE *)(v4 + 48) = 1;
      *(_DWORD *)(v4 + 44) = 22;
      sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
      return 0;
    }
  }
  else
  {
    if ( *(_DWORD *)(a1 + 52) )
      goto LABEL_7;
    switch ( v2 )
    {
      case 'I':
        v8 = *(char **)(a1 + 16);
        v9 = *v8;
        if ( *v8 == 51 && v8[1] == 50 )
        {
          *(_DWORD *)(a1 + 52) = 10;
          *(_QWORD *)(a1 + 16) = v8 + 2;
        }
        else if ( v9 == 54 )
        {
          if ( v8[1] == 52 )
          {
            *(_DWORD *)(a1 + 52) = 11;
            *(_QWORD *)(a1 + 16) = v8 + 2;
          }
        }
        else
        {
          LOBYTE(v1) = v9 - 88;
          if ( (unsigned __int8)v1 <= 0x20u )
          {
            v10 = 0x120821001i64;
            if ( _bittest64(&v10, v1) )
              *(_DWORD *)(a1 + 52) = 9;
          }
        }
        return 1;
      case 'L':
        *(_DWORD *)(a1 + 52) = 8;
        return 1;
      case 'T':
        *(_DWORD *)(a1 + 52) = 13;
        return 1;
      case 'h':
        v7 = *(_BYTE **)(a1 + 16);
        if ( *v7 == 104 )
        {
          *(_QWORD *)(a1 + 16) = v7 + 1;
          v6 = 1;
        }
        else
        {
          v6 = 2;
        }
        break;
      case 'j':
        *(_DWORD *)(a1 + 52) = 5;
        return 1;
      case 'l':
        v5 = *(_BYTE **)(a1 + 16);
        if ( *v5 == 108 )
        {
          *(_QWORD *)(a1 + 16) = v5 + 1;
          v6 = 4;
        }
        else
        {
          v6 = 3;
        }
        break;
      default:
        switch ( v2 )
        {
          case 't':
            *(_DWORD *)(a1 + 52) = 7;
            break;
          case 'w':
            *(_DWORD *)(a1 + 52) = 12;
            break;
          case 'z':
            *(_DWORD *)(a1 + 52) = 6;
            break;
        }
        return 1;
    }
    *(_DWORD *)(a1 + 52) = v6;
  }
  return 1;
}


// --- Function: sub_140008928 ---
char __fastcall sub_140008928(__int64 a1)
{
  int v1; // edx
  char v3; // di
  int v4; // edx
  int v5; // edx
  int v6; // edx
  int v7; // edx
  char v8; // al
  int v9; // edx
  int v10; // edx
  int v11; // edx
  int v12; // edx
  int v13; // ecx
  char v14; // dl
  int v16; // edx
  __int64 v17; // rsi
  char v18; // cl
  bool v19; // r8
  int v20; // er15
  int v21; // edi
  int v22; // ecx
  FILE **v23; // r14
  int *v24; // rdi
  int v25; // ecx
  int v26; // esi
  int v27; // ecx
  unsigned __int16 *v28; // r12
  int v29; // esi
  __int64 v30; // rax
  int v31; // er9
  int v32; // er8
  int v33; // ebx
  int v34; // ecx
  int v35; // [rsp+30h] [rbp-20h] BYREF
  char v36[12]; // [rsp+34h] [rbp-1Ch] BYREF

  v1 = *(char *)(a1 + 57);
  v3 = 120;
  if ( v1 <= 100 )
  {
    if ( v1 != 100 )
    {
      if ( v1 <= 83 )
      {
        if ( v1 != 83 )
        {
          v4 = v1 - 65;
          if ( v4 )
          {
            v5 = v4 - 2;
            if ( v5 )
            {
              v6 = v5 - 2;
              if ( v6 )
              {
                v7 = v6 - 1;
                if ( v7 )
                {
                  if ( v7 != 1 )
                    return 0;
                }
              }
              goto LABEL_10;
            }
            goto LABEL_15;
          }
LABEL_10:
          v8 = sub_140008DDC();
          goto LABEL_39;
        }
        goto LABEL_35;
      }
      if ( v1 != 88 )
      {
        switch ( v1 )
        {
          case 'Z':
            v8 = sub_140008D60();
            goto LABEL_39;
          case 'a':
            goto LABEL_10;
          case 'c':
LABEL_15:
            v8 = sub_140009030(a1, 0i64);
            goto LABEL_39;
        }
        return 0;
      }
      goto LABEL_37;
    }
    goto LABEL_25;
  }
  if ( v1 > 111 )
  {
    if ( v1 == 112 )
    {
      *(_DWORD *)(a1 + 48) = 16;
      *(_DWORD *)(a1 + 52) = 11;
LABEL_37:
      v14 = 1;
LABEL_38:
      v8 = sub_140007C3C(a1, v14);
      goto LABEL_39;
    }
    if ( v1 == 115 )
    {
LABEL_35:
      v8 = sub_1400091BC();
      goto LABEL_39;
    }
    if ( v1 != 117 )
    {
      if ( v1 != 120 )
        return 0;
      v14 = 0;
      goto LABEL_38;
    }
LABEL_26:
    v8 = sub_140007A38(a1, 0);
    goto LABEL_39;
  }
  if ( v1 != 111 )
  {
    v9 = v1 - 101;
    if ( !v9 )
      goto LABEL_10;
    v10 = v9 - 1;
    if ( !v10 )
      goto LABEL_10;
    v11 = v10 - 1;
    if ( !v11 )
      goto LABEL_10;
    v12 = v11 - 2;
    if ( v12 )
    {
      if ( v12 == 5 )
      {
        v8 = sub_140009104();
        goto LABEL_39;
      }
      return 0;
    }
LABEL_25:
    *(_DWORD *)(a1 + 40) |= 0x10u;
    goto LABEL_26;
  }
  v13 = *(_DWORD *)(a1 + 40);
  if ( (v13 & 0x20) != 0 )
    *(_DWORD *)(a1 + 40) = v13 | 0x80;
  v8 = sub_140007834(a1, 0);
LABEL_39:
  if ( !v8 )
    return 0;
  if ( !*(_BYTE *)(a1 + 56) )
  {
    v16 = *(_DWORD *)(a1 + 40);
    LOWORD(v35) = 0;
    v17 = 0i64;
    BYTE2(v35) = 0;
    if ( (v16 & 0x10) == 0 )
      goto LABEL_50;
    if ( (v16 & 0x40) != 0 )
    {
      LOBYTE(v35) = 45;
    }
    else if ( (v16 & 1) != 0 )
    {
      LOBYTE(v35) = 43;
    }
    else
    {
      if ( (v16 & 2) == 0 )
        goto LABEL_50;
      LOBYTE(v35) = 32;
    }
    v17 = 1i64;
LABEL_50:
    v18 = *(_BYTE *)(a1 + 57);
    v19 = ((v18 - 88) & 0xDF) == 0 && (v16 & 0x20) != 0;
    if ( v19 || ((v18 - 65) & 0xDF) == 0 )
    {
      v36[v17 - 4] = 48;
      if ( v18 == 88 || v18 == 65 )
        v3 = 88;
      v36[v17 - 3] = v3;
      LODWORD(v17) = v17 + 2;
    }
    v20 = *(_DWORD *)(a1 + 44) - v17 - *(_DWORD *)(a1 + 72);
    if ( (v16 & 0xC) == 0 )
    {
      v21 = 0;
      if ( v20 > 0 )
      {
        while ( (*(_DWORD *)(*(_QWORD *)(a1 + 1120) + 20i64) & 0x1000) != 0
             && !*(_QWORD *)(*(_QWORD *)(a1 + 1120) + 8i64)
             || putc_nolock(32, *(FILE **)(a1 + 1120)) != -1 )
        {
          v22 = *(_DWORD *)(a1 + 32);
          *(_DWORD *)(a1 + 32) = v22 + 1;
          if ( v22 != -2 && ++v21 < v20 )
            continue;
          goto LABEL_69;
        }
        *(_DWORD *)(a1 + 32) = -1;
      }
    }
LABEL_69:
    v23 = (FILE **)(a1 + 1120);
    v24 = (int *)(a1 + 32);
    if ( (*(_DWORD *)(*(_QWORD *)(a1 + 1120) + 20i64) & 0x1000) == 0 || *(_QWORD *)&(*v23)->_cnt )
      sub_1400092D8(a1 + 1120, (unsigned int)&v35, v17, a1 + 32, *(_QWORD *)(a1 + 8));
    else
      *v24 += v17;
    v25 = *(_DWORD *)(a1 + 40);
    if ( (v25 & 8) != 0 && (v25 & 4) == 0 )
    {
      v26 = 0;
      if ( v20 > 0 )
      {
        while ( (HIDWORD((*v23)->_base) & 0x1000) != 0 && !*(_QWORD *)&(*v23)->_cnt || putc_nolock(48, *v23) != -1 )
        {
          v27 = (*v24)++;
          if ( v27 != -2 && ++v26 < v20 )
            continue;
          goto LABEL_83;
        }
        *v24 = -1;
      }
    }
LABEL_83:
    if ( *(_BYTE *)(a1 + 76) && *(int *)(a1 + 72) > 0 )
    {
      v28 = *(unsigned __int16 **)(a1 + 64);
      v29 = 0;
      while ( 1 )
      {
        v30 = *(_QWORD *)(a1 + 8);
        v31 = *v28;
        v35 = 0;
        ++v28;
        if ( (unsigned int)sub_14000DB58((unsigned int)&v35, (unsigned int)v36, 6, v31, v30) || !v35 )
          break;
        if ( (HIDWORD((*v23)->_base) & 0x1000) == 0 || *(_QWORD *)&(*v23)->_cnt )
          sub_1400092D8(a1 + 1120, (unsigned int)v36, v35, a1 + 32, *(_QWORD *)(a1 + 8));
        else
          *v24 += v35;
        if ( ++v29 == *(_DWORD *)(a1 + 72) )
          goto LABEL_99;
      }
      *v24 = -1;
    }
    else
    {
      v32 = *(_DWORD *)(a1 + 72);
      if ( (HIDWORD((*v23)->_base) & 0x1000) == 0 || *(_QWORD *)&(*v23)->_cnt )
        sub_1400092D8(a1 + 1120, *(_QWORD *)(a1 + 64), v32, a1 + 32, *(_QWORD *)(a1 + 8));
      else
        *v24 += v32;
    }
LABEL_99:
    if ( *v24 >= 0 && (*(_DWORD *)(a1 + 40) & 4) != 0 )
    {
      v33 = 0;
      if ( v20 > 0 )
      {
        while ( (HIDWORD((*v23)->_base) & 0x1000) != 0 && !*(_QWORD *)&(*v23)->_cnt || putc_nolock(32, *v23) != -1 )
        {
          v34 = (*v24)++;
          if ( v34 != -2 && ++v33 < v20 )
            continue;
          return 1;
        }
        *v24 = -1;
      }
    }
  }
  return 1;
}


// --- Function: sub_140008D60 ---
char __fastcall sub_140008D60(__int64 a1)
{
  unsigned __int16 **v1; // rdx
  unsigned __int16 *v2; // r9
  __int64 v3; // r10
  bool v4; // al
  bool v5; // zf
  unsigned int v6; // eax

  v1 = *(unsigned __int16 ***)(a1 + 24);
  *(_QWORD *)(a1 + 24) = v1 + 1;
  v2 = *v1;
  if ( !*v1 || (v3 = *((_QWORD *)v2 + 1)) == 0 )
  {
    v6 = 6;
    *(_QWORD *)(a1 + 64) = "(null)";
    goto LABEL_13;
  }
  if ( *(_DWORD *)(a1 + 52) != 2 )
  {
    if ( *(_DWORD *)(a1 + 52) == 3 || *(_DWORD *)(a1 + 52) == 12 )
    {
      v4 = 1;
      goto LABEL_10;
    }
    if ( *(_DWORD *)(a1 + 52) != 13 )
    {
      v4 = ((*(_BYTE *)(a1 + 57) - 99) & 0xEF) != 0;
      goto LABEL_10;
    }
  }
  v4 = 0;
LABEL_10:
  *(_QWORD *)(a1 + 64) = v3;
  v5 = !v4;
  v6 = *v2;
  if ( v5 )
  {
LABEL_13:
    *(_BYTE *)(a1 + 76) = 0;
    goto LABEL_14;
  }
  *(_BYTE *)(a1 + 76) = 1;
  v6 >>= 1;
LABEL_14:
  *(_DWORD *)(a1 + 72) = v6;
  return 1;
}


// --- Function: sub_140008DDC ---
char __fastcall sub_140008DDC(__int64 *a1)
{
  int v2; // eax
  __int64 *v3; // rdi
  char v4; // al
  __int64 v5; // r8
  unsigned __int64 v6; // rax
  int v7; // edx
  __int64 *v8; // rax
  __int64 *v9; // rcx
  __int64 *v10; // r10
  __int64 v11; // r11
  __int64 v12; // rsi
  int v13; // ebp
  __int64 *v14; // r9
  __int64 v15; // rcx
  unsigned __int64 v16; // r9
  unsigned __int64 v17; // rax
  __int64 v18; // rdi
  unsigned __int8 *v19; // rcx
  _QWORD *v20; // r9
  __int64 v21; // r8
  __int64 v22; // rdx
  bool v23; // zf
  _BYTE *v24; // rdx
  char *v25; // rdx
  char v26; // al
  char v27; // cl
  __int64 v28; // rdi
  char *v29; // rcx
  char v30; // al
  __int64 v31; // rdx
  __int64 v32; // rdx
  char result; // al
  __int64 v34; // [rsp+60h] [rbp+8h] BYREF

  *((_DWORD *)a1 + 10) |= 0x10u;
  v2 = *((_DWORD *)a1 + 12);
  if ( v2 >= 0 )
  {
    if ( !v2 && (*((_BYTE *)a1 + 57) == 103 || *((_BYTE *)a1 + 57) == 71) )
    {
      *((_DWORD *)a1 + 12) = 1;
      v2 = 1;
    }
  }
  else
  {
    v2 = ((*((_BYTE *)a1 + 57) - 65) & 0xDF) != 0 ? 6 : 13;
    *((_DWORD *)a1 + 12) = v2;
  }
  v3 = a1 + 10;
  v4 = sub_1400074D8((__int64)(a1 + 10), v2 + 349, a1[1]);
  v5 = 512i64;
  if ( v4 )
  {
    v7 = *((_DWORD *)a1 + 12);
  }
  else
  {
    if ( a1[139] )
      v6 = (unsigned __int64)a1[138] >> 1;
    else
      LODWORD(v6) = 512;
    v7 = v6 - 349;
    *((_DWORD *)a1 + 12) = v6 - 349;
  }
  v8 = (__int64 *)v3[129];
  if ( !v8 )
    v8 = v3;
  a1[8] = (__int64)v8;
  v9 = (__int64 *)a1[3];
  v34 = 0i64;
  a1[3] = (__int64)(v9 + 1);
  v10 = (__int64 *)a1[139];
  v11 = a1[1];
  v12 = *a1;
  v13 = *((char *)a1 + 57);
  v34 = *v9;
  if ( v10 )
  {
    v16 = v3[128];
    v3 = v10;
    v14 = (__int64 *)((char *)v10 + (v16 >> 1));
    v15 = (unsigned __int64)a1[138] >> 1;
    v5 = v15;
  }
  else
  {
    v14 = v3 + 64;
    v15 = 512i64;
  }
  sub_14000D870(&v34, v3, v5, v14, v15, v13, v7, v12, 1, v11);
  v17 = *((_DWORD *)a1 + 10) >> 5;
  if ( (a1[5] & 0x20) != 0 && !*((_DWORD *)a1 + 12) )
  {
    v18 = a1[1];
    if ( !*(_BYTE *)(v18 + 40) )
      sub_140009260(a1[1]);
    v19 = (unsigned __int8 *)a1[8];
    v20 = *(_QWORD **)(v18 + 24);
    v21 = *v19;
    v22 = v20[34];
    if ( *(_BYTE *)(v21 + v22) != 101 )
    {
      do
        v21 = *++v19;
      while ( (*(_BYTE *)(*v20 + 2 * v21) & 4) != 0 );
    }
    v23 = *(_BYTE *)((unsigned __int8)v21 + v22) == 120;
    if ( *(_BYTE *)((unsigned __int8)v21 + v22) == 120 )
      LOBYTE(v21) = v19[2];
    v17 = v20[31];
    v24 = v19 + 2;
    if ( !v23 )
      v24 = v19;
    *v24 = **(_BYTE **)v17;
    v25 = v24 + 1;
    do
    {
      v26 = *v25;
      v27 = v21;
      *v25++ = v21;
      LOBYTE(v21) = v26;
    }
    while ( v27 );
  }
  if ( ((*((_BYTE *)a1 + 57) - 71) & 0xDF) == 0 )
  {
    v17 = *((_DWORD *)a1 + 10) >> 5;
    if ( (a1[5] & 0x20) == 0 )
    {
      v28 = a1[1];
      if ( !*(_BYTE *)(v28 + 40) )
        sub_140009260(a1[1]);
      sub_1400082A0((char *)a1[8], v28 + 24);
    }
  }
  v29 = (char *)a1[8];
  v30 = *v29;
  if ( *v29 == 45 )
  {
    *((_DWORD *)a1 + 10) |= 0x40u;
    a1[8] = (__int64)++v29;
    v30 = *v29;
  }
  LOBYTE(v17) = v30 - 73;
  if ( (unsigned __int8)v17 <= 0x25u )
  {
    v31 = 0x2100000021i64;
    if ( _bittest64(&v31, v17) )
    {
      *((_DWORD *)a1 + 10) &= ~8u;
      *((_BYTE *)a1 + 57) = 115;
    }
  }
  v32 = -1i64;
  do
    ++v32;
  while ( v29[v32] );
  result = 1;
  *((_DWORD *)a1 + 18) = v32;
  return result;
}


// --- Function: sub_140009030 ---
char __fastcall sub_140009030(__int64 a1)
{
  char v1; // dl
  int v3; // ecx
  int v4; // ecx
  unsigned __int16 *v5; // rcx
  __int64 v6; // rdx
  __int64 v7; // r8
  __int64 v8; // rdi
  _BYTE *v9; // rcx
  _BYTE *v10; // rdx
  __int64 v11; // rcx
  char result; // al

  v1 = *(_BYTE *)(a1 + 57);
  v3 = *(_DWORD *)(a1 + 52) - 2;
  if ( v3 && ((v4 = v3 - 1) == 0 || v4 == 9 || *(_DWORD *)(a1 + 52) != 13 && ((v1 - 99) & 0xEF) != 0) )
  {
    v5 = *(unsigned __int16 **)(a1 + 24);
    *(_QWORD *)(a1 + 24) = v5 + 4;
    v6 = *(_QWORD *)(a1 + 1112);
    if ( v6 )
    {
      v8 = a1 + 80;
      v7 = *(_QWORD *)(a1 + 1104) >> 1;
    }
    else
    {
      LODWORD(v6) = a1 + 80;
      LODWORD(v7) = 512;
      v8 = a1 + 80;
    }
    if ( (unsigned int)sub_14000DB58((int)a1 + 72, v6, v7, *v5, *(_QWORD *)(a1 + 8)) )
      *(_BYTE *)(a1 + 56) = 1;
  }
  else
  {
    v9 = *(_BYTE **)(a1 + 24);
    v8 = a1 + 80;
    v10 = *(_BYTE **)(a1 + 1112);
    if ( !v10 )
      v10 = (_BYTE *)(a1 + 80);
    *(_QWORD *)(a1 + 24) = v9 + 8;
    *v10 = *v9;
    *(_DWORD *)(a1 + 72) = 1;
  }
  v11 = *(_QWORD *)(v8 + 1032);
  result = 1;
  if ( !v11 )
    v11 = v8;
  *(_QWORD *)(a1 + 64) = v11;
  return result;
}


// --- Function: sub_140009104 ---
char __fastcall sub_140009104(__int64 a1)
{
  _QWORD **v1; // rdx
  _QWORD *v3; // rdi
  __int64 v4; // rax
  int v6; // ecx
  int v7; // ecx
  int v8; // ecx
  int v9; // ecx
  int v10; // ecx
  int v11; // ecx

  v1 = *(_QWORD ***)(a1 + 24);
  *(_QWORD *)(a1 + 24) = v1 + 1;
  v3 = *v1;
  if ( !get_printf_count_output() )
    goto LABEL_2;
  v6 = *(_DWORD *)(a1 + 52);
  if ( v6 > 5 )
  {
    v9 = v6 - 6;
    if ( v9 )
    {
      v10 = v9 - 1;
      if ( v10 )
      {
        v8 = v10 - 2;
        if ( v8 )
          goto LABEL_13;
      }
    }
LABEL_15:
    *v3 = *(int *)(a1 + 32);
    goto LABEL_16;
  }
  if ( v6 == 5 )
    goto LABEL_15;
  if ( !v6 )
    goto LABEL_17;
  v7 = v6 - 1;
  if ( !v7 )
  {
    *(_BYTE *)v3 = *(_BYTE *)(a1 + 32);
    goto LABEL_16;
  }
  v8 = v7 - 1;
  if ( v8 )
  {
LABEL_13:
    v11 = v8 - 1;
    if ( v11 )
    {
      if ( v11 != 1 )
      {
LABEL_2:
        v4 = *(_QWORD *)(a1 + 8);
        *(_BYTE *)(v4 + 48) = 1;
        *(_DWORD *)(v4 + 44) = 22;
        sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
        return 0;
      }
      goto LABEL_15;
    }
LABEL_17:
    *(_DWORD *)v3 = *(_DWORD *)(a1 + 32);
    goto LABEL_16;
  }
  *(_WORD *)v3 = *(_WORD *)(a1 + 32);
LABEL_16:
  *(_BYTE *)(a1 + 56) = 1;
  return 1;
}


// --- Function: sub_1400091BC ---
char __fastcall sub_1400091BC(__int64 a1)
{
  const wchar_t **v1; // rdx
  const wchar_t *v3; // rcx
  int v4; // er8
  int v5; // edx
  char v6; // r9
  int v7; // edx
  int v8; // edx
  int v9; // eax

  v1 = *(const wchar_t ***)(a1 + 24);
  *(_QWORD *)(a1 + 24) = v1 + 1;
  v3 = *v1;
  v4 = *(_DWORD *)(a1 + 48);
  v5 = *(_DWORD *)(a1 + 52);
  v6 = *(_BYTE *)(a1 + 57);
  if ( v4 == -1 )
    v4 = 0x7FFFFFFF;
  *(_QWORD *)(a1 + 64) = v3;
  v7 = v5 - 2;
  if ( v7 && ((v8 = v7 - 1) == 0 || v8 == 9 || *(_DWORD *)(a1 + 52) != 13 && ((v6 - 99) & 0xEF) != 0) )
  {
    if ( !v3 )
    {
      v3 = L"(null)";
      *(_QWORD *)(a1 + 64) = L"(null)";
    }
    *(_BYTE *)(a1 + 76) = 1;
    v9 = wcsnlen(v3, v4);
  }
  else
  {
    if ( !v3 )
    {
      v3 = (const wchar_t *)"(null)";
      *(_QWORD *)(a1 + 64) = "(null)";
    }
    v9 = strnlen((const char *)v3, v4);
  }
  *(_DWORD *)(a1 + 72) = v9;
  return 1;
}


// --- Function: sub_140009260 ---
__int64 __fastcall sub_140009260(__int64 a1)
{
  __int64 v2; // rsi
  __int64 result; // rax

  v2 = sub_140008310(a1);
  *(_QWORD *)(a1 + 24) = *(_QWORD *)(v2 + 144);
  *(_QWORD *)(a1 + 32) = *(_QWORD *)(v2 + 136);
  sub_14000B320(v2, a1 + 24, *(_QWORD *)(a1 + 8));
  sub_14000B38C(v2, a1 + 32, *(_QWORD *)(a1 + 8));
  result = *(unsigned int *)(v2 + 936);
  if ( (result & 2) == 0 )
  {
    result = (unsigned int)result | 2;
    *(_DWORD *)(v2 + 936) = result;
    *(_BYTE *)(a1 + 40) = 2;
  }
  return result;
}


// --- Function: sub_1400092D8 ---
void __fastcall sub_1400092D8(FILE **a1, char *a2, int a3, _DWORD *a4, __int64 a5)
{
  char *v6; // r14
  char *v7; // rbp
  bool v9; // zf
  __int64 v10; // rbx

  v6 = a2;
  v7 = &a2[a3];
  v9 = a2 == v7;
  v10 = *(_QWORD *)(a5 + 44);
  while ( !v9 )
  {
    if ( (HIDWORD((*a1)->_base) & 0x1000) != 0 && !*(_QWORD *)&(*a1)->_cnt || putc_nolock(*v6, *a1) != -1 )
      goto LABEL_11;
    if ( !*(_BYTE *)(a5 + 48) || *(_DWORD *)(a5 + 44) != 42 )
    {
      *a4 = -1;
      break;
    }
    if ( ((HIDWORD((*a1)->_base) & 0x1000) == 0 || *(_QWORD *)&(*a1)->_cnt) && putc_nolock(63, *a1) == -1 )
      *a4 = -1;
    else
LABEL_11:
      ++*a4;
    v9 = ++v6 == v7;
  }
  *(_QWORD *)(a5 + 44) = v10;
}


// --- Function: sub_1400093A4 ---
__int64 __fastcall sub_1400093A4(__int64 a1, __int64 a2, __int64 a3, __int128 *a4, __int64 a5)
{
  __int128 v5; // xmm0
  unsigned int v6; // edi
  int v7; // ebx
  int v8; // ebx
  __int64 v10[2]; // [rsp+30h] [rbp-41h] BYREF
  char v11; // [rsp+40h] [rbp-31h]
  __int128 v12; // [rsp+48h] [rbp-29h]
  char v13; // [rsp+58h] [rbp-19h]
  int v14; // [rsp+5Ch] [rbp-15h]
  char v15; // [rsp+60h] [rbp-11h]
  int v16; // [rsp+64h] [rbp-Dh]
  char v17; // [rsp+68h] [rbp-9h]
  __int64 v18; // [rsp+70h] [rbp-1h] BYREF
  __int64 v19; // [rsp+78h] [rbp+7h] BYREF
  __int64 v20[8]; // [rsp+80h] [rbp+Fh] BYREF
  __int64 v21; // [rsp+D0h] [rbp+5Fh] BYREF
  __int64 v22; // [rsp+D8h] [rbp+67h] BYREF
  __int64 v23; // [rsp+E0h] [rbp+6Fh] BYREF
  __int64 v24; // [rsp+E8h] [rbp+77h] BYREF

  v10[0] = 0i64;
  v11 = 0;
  v13 = 0;
  v15 = 0;
  v17 = 0;
  if ( a4 )
  {
    v5 = *a4;
LABEL_5:
    v13 = 1;
    v12 = v5;
    goto LABEL_6;
  }
  if ( !dword_140027510 )
  {
    v5 = *(_OWORD *)&off_140026338;
    goto LABEL_5;
  }
LABEL_6:
  v24 = a5;
  v23 = a3;
  v21 = a2;
  v22 = a1;
  if ( a2 && a3 )
  {
    v18 = a2;
    v20[0] = (__int64)&v21;
    v19 = a2;
    v20[1] = (__int64)v10;
    v20[2] = (__int64)&v22;
    v20[3] = (__int64)&v23;
    v20[4] = (__int64)&v24;
    v6 = __crt_seh_guarded_call<int>::operator()<_lambda_a81aa23bb2c9577c1e55b9d0b57d9de4_,_lambda_9a20e10065b92b5193c3597a66cba9d4_ &,_lambda_cb3a421ff86d8a5f008440ee6b28fa9c_>(
           &a5,
           &v19,
           v20,
           &v18);
  }
  else
  {
    v15 = 1;
    v14 = 22;
    sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, (__int64)v10);
    v6 = -1;
  }
  if ( v13 == 2 )
    *(_DWORD *)(v10[0] + 936) &= ~2u;
  if ( v15 )
  {
    v7 = v14;
    *(_DWORD *)(sub_140008310((__int64)v10) + 32) = v7;
  }
  if ( v17 )
  {
    v8 = v16;
    *(_DWORD *)(sub_140008310((__int64)v10) + 36) = v8;
  }
  return v6;
}


// --- Function: sub_1400094C8 ---
__int64 __fastcall sub_1400094C8(int a1, __int64 a2)
{
  struct __acrt_ptd *v4; // rax
  struct __acrt_ptd *v5; // rbx
  __int64 v6; // rcx
  __int64 v7; // rax
  __int64 v9; // r8
  __int64 v10; // rbp
  __int64 v11; // rcx
  __int64 v12; // rdx
  int v13; // edi
  int v14; // edx

  v4 = internal_getptd_noexit();
  v5 = v4;
  if ( !v4 )
    return 0i64;
  v6 = *(_QWORD *)v4;
  v7 = v6;
  if ( v6 == v6 + 192 )
    return 0i64;
  while ( *(_DWORD *)v7 != a1 )
  {
    v7 += 16i64;
    if ( v7 == v6 + 192 )
      return 0i64;
  }
  if ( !v7 )
    return 0i64;
  v9 = *(_QWORD *)(v7 + 8);
  if ( !v9 )
    return 0i64;
  if ( v9 == 5 )
  {
    *(_QWORD *)(v7 + 8) = 0i64;
    return 1i64;
  }
  if ( v9 != 1 )
  {
    v10 = *((_QWORD *)v5 + 1);
    *((_QWORD *)v5 + 1) = a2;
    if ( *(_DWORD *)(v7 + 4) != 8 )
    {
      *(_QWORD *)(v7 + 8) = 0i64;
      j__guard_dispatch_icall_nop(*(unsigned int *)(v7 + 4));
      goto LABEL_37;
    }
    v11 = v6 + 48;
    v12 = v11 + 144;
    while ( v11 != v12 )
    {
      *(_QWORD *)(v11 + 8) = 0i64;
      v11 += 16i64;
    }
    v13 = *((_DWORD *)v5 + 4);
    switch ( *(_DWORD *)v7 )
    {
      case 0xC000008D:
        v14 = 130;
        break;
      case 0xC000008E:
        v14 = 131;
        break;
      case 0xC000008F:
        v14 = 134;
        break;
      case 0xC0000090:
        v14 = 129;
        break;
      case 0xC0000091:
        v14 = 132;
        break;
      case 0xC0000092:
        v14 = 138;
        break;
      case 0xC0000093:
        v14 = 133;
        break;
      case 0xC00002B4:
        v14 = 142;
        break;
      case 0xC00002B5:
        v14 = 141;
        break;
      default:
LABEL_35:
        j__guard_dispatch_icall_nop(8i64);
        *((_DWORD *)v5 + 4) = v13;
LABEL_37:
        *((_QWORD *)v5 + 1) = v10;
        return 0xFFFFFFFFi64;
    }
    *((_DWORD *)v5 + 4) = v14;
    goto LABEL_35;
  }
  return 0xFFFFFFFFi64;
}


// --- Function: sub_14000964C ---
__int64 sub_14000964C()
{
  return (unsigned int)dword_140027394;
}


// --- Function: sub_140009654 ---
void __fastcall sub_140009654(int a1)
{
  dword_140027394 = a1;
}


// --- Function: sub_14000965C ---
bool sub_14000965C()
{
  return __ROR8__(_security_cookie ^ qword_140027398, _security_cookie & 0x3F) != 0i64;
}


// --- Function: sub_14000967C ---
void __fastcall sub_14000967C(__int64 a1)
{
  qword_140027398 = a1;
}


// --- Function: sub_140009684 ---
__int64 __fastcall sub_140009684(__int64 a1)
{
  if ( __ROR8__(_security_cookie ^ qword_140027398, _security_cookie & 0x3F) )
    return j__guard_dispatch_icall_nop(a1);
  else
    return 0i64;
}


// --- Function: sub_1400096E8 ---
char __fastcall sub_1400096E8(char *a1, char **a2, char *a3, _QWORD *a4, _QWORD *a5)
{
  char *v6; // rbx
  char **v7; // r14
  bool v9; // bp
  char *v10; // r15
  unsigned int v11; // esi
  bool v12; // si
  char result; // al
  int v14; // edx
  unsigned int v15; // eax
  char v16; // al

  v6 = a3;
  v7 = a2;
  *a5 = 0i64;
  *a4 = 1i64;
  if ( a2 )
  {
    *a2 = a3;
    v7 = a2 + 1;
  }
  v9 = 0;
  do
  {
    v10 = a1;
    if ( *a1 == 34 )
    {
      LOBYTE(v11) = 34;
      v9 = !v9;
      ++a1;
    }
    else
    {
      ++*a5;
      if ( v6 )
        *v6++ = *a1;
      v11 = *a1++;
      if ( (unsigned int)sub_14000F828(v11) )
      {
        ++*a5;
        if ( v6 )
          *v6++ = *a1;
        a1 = v10 + 2;
      }
      if ( !(_BYTE)v11 )
      {
        --a1;
        goto LABEL_19;
      }
    }
  }
  while ( v9 || (_BYTE)v11 != 32 && (_BYTE)v11 != 9 );
  if ( v6 )
    *(v6 - 1) = 0;
LABEL_19:
  v12 = 0;
  while ( 1 )
  {
    result = *a1;
    if ( !*a1 )
      break;
    while ( result == 32 || result == 9 )
      result = *++a1;
    if ( !result )
      break;
    if ( v7 )
      *v7++ = v6;
    ++*a4;
    while ( 1 )
    {
      v14 = 1;
      v15 = 0;
      while ( *a1 == 92 )
      {
        ++a1;
        ++v15;
      }
      if ( *a1 == 34 )
      {
        if ( (v15 & 1) == 0 )
        {
          if ( v12 && a1[1] == 34 )
          {
            ++a1;
          }
          else
          {
            v14 = 0;
            v12 = !v12;
          }
        }
        v15 >>= 1;
      }
      while ( v15 )
      {
        --v15;
        if ( v6 )
          *v6++ = 92;
        ++*a5;
      }
      v16 = *a1;
      if ( !*a1 || !v12 && (v16 == 32 || v16 == 9) )
        break;
      if ( v14 )
      {
        if ( v6 )
          *v6++ = v16;
        if ( (unsigned int)sub_14000F828(*a1) )
        {
          ++*a5;
          ++a1;
          if ( v6 )
            *v6++ = *a1;
        }
        ++*a5;
      }
      ++a1;
    }
    if ( v6 )
      *v6++ = 0;
    ++*a5;
  }
  if ( v7 )
    *v7 = 0i64;
  ++*a4;
  return result;
}


// --- Function: sub_1400098B0 ---
void *__fastcall sub_1400098B0(unsigned __int64 a1, unsigned __int64 a2, unsigned __int64 a3)
{
  __int64 v3; // rcx
  void *v4; // rbx

  if ( a1 >= 0x1FFFFFFFFFFFFFFFi64 )
    return 0i64;
  if ( a2 >= 0xFFFFFFFFFFFFFFFFui64 / a3 )
    return 0i64;
  v3 = 8 * a1;
  if ( ~v3 <= a3 * a2 )
    return 0i64;
  v4 = calloc_base(a3 * a2 + v3, 1ui64);
  sub_14000BCE8(0i64);
  return v4;
}


// --- Function: sub_140009A98 ---
__int64 sub_140009A98()
{
  unsigned int v0; // edi
  char *v2; // rax
  char *v3; // rbx
  void *v4; // rax

  v0 = 0;
  if ( Block )
    return 0i64;
  _acrt_initialize_multibyte();
  v2 = (char *)sub_14000F9AC();
  v3 = v2;
  if ( v2 )
  {
    v4 = (void *)sub_140009B0C(v2);
    if ( v4 )
    {
      qword_1400274C0 = v4;
      Block = v4;
    }
    else
    {
      v0 = -1;
    }
    sub_14000BCE8(0i64);
    sub_14000BCE8(v3);
    return v0;
  }
  else
  {
    sub_14000BCE8(0i64);
    return 0xFFFFFFFFi64;
  }
}


// --- Function: sub_140009B0C ---
void *__fastcall sub_140009B0C(char *Source)
{
  __int64 v2; // rcx
  char *v3; // r8
  char i; // dl
  __int64 v5; // rax
  __int64 v6; // rax
  void *v7; // rax
  void *v8; // rbx
  char **v10; // r14
  __int64 v11; // rbp
  size_t v12; // rbp
  char *v13; // rax
  char *v14; // rdi

  v2 = 0i64;
  v3 = Source;
  for ( i = *Source; i; i = *v3 )
  {
    v5 = v2 + 1;
    if ( i == 61 )
      v5 = v2;
    v2 = v5;
    v6 = -1i64;
    do
      ++v6;
    while ( v3[v6] );
    v3 += v6 + 1;
  }
  v7 = calloc_base(v2 + 1, 8ui64);
  v8 = v7;
  if ( v7 )
  {
    v10 = (char **)v7;
    while ( *Source )
    {
      v11 = -1i64;
      do
        ++v11;
      while ( Source[v11] );
      v12 = v11 + 1;
      if ( *Source != 61 )
      {
        v13 = (char *)calloc_base(v12, 1ui64);
        v14 = v13;
        if ( !v13 )
        {
          unknown_libname_12(v8);
          sub_14000BCE8(0i64);
          goto LABEL_9;
        }
        if ( strcpy_s(v13, v12, Source) )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        *v10++ = v14;
        sub_14000BCE8(0i64);
      }
      Source += v12;
    }
    sub_14000BCE8(0i64);
    return v8;
  }
  else
  {
LABEL_9:
    sub_14000BCE8(0i64);
    return 0i64;
  }
}


// --- Function: sub_140009C60 ---
__int64 sub_140009C60()
{
  __int64 *v0; // rdi
  __int64 result; // rax
  int v2; // eax
  int v3; // esi
  void *v4; // rax
  void *v5; // rbx
  int v6; // eax
  void *v7; // rcx

  v0 = (__int64 *)qword_1400274B0;
  if ( !qword_1400274B0 )
    return 0xFFFFFFFFi64;
  while ( 1 )
  {
    result = *v0;
    if ( !*v0 )
      return result;
    v2 = sub_14000F8CC(0, 0, result, -1, 0, 0, 0i64, 0i64);
    v3 = v2;
    if ( !v2 )
      return 0xFFFFFFFFi64;
    v4 = calloc_base(v2, 1ui64);
    v5 = v4;
    if ( !v4 )
    {
      v7 = 0i64;
LABEL_10:
      sub_14000BCE8(v7);
      return 0xFFFFFFFFi64;
    }
    v6 = sub_14000F8CC(0, 0, *v0, -1, (_DWORD)v4, v3, 0i64, 0i64);
    v7 = v5;
    if ( !v6 )
      goto LABEL_10;
    sub_14000FEFC(v5);
    sub_14000BCE8(0i64);
    ++v0;
  }
}


// --- Function: sub_140009D40 ---
__int64 __fastcall sub_140009D40(void **a1)
{
  LPVOID v1; // rcx
  __int64 result; // rax

  v1 = *a1;
  if ( v1 != qword_1400274C0 )
    return unknown_libname_12(v1);
  return result;
}


// --- Function: sub_140009D5C ---
__int64 __fastcall sub_140009D5C(void **a1)
{
  LPVOID v1; // rcx
  __int64 result; // rax

  v1 = *a1;
  if ( v1 != qword_1400274B8 )
    return unknown_libname_12(v1);
  return result;
}


// --- Function: sub_140009DB4 ---
__int64 sub_140009DB4()
{
  sub_140009D40(&Block);
  sub_140009D5C((void **)&qword_1400274B0);
  unknown_libname_12(qword_1400274C0);
  return unknown_libname_12(qword_1400274B8);
}


// --- Function: sub_140009E48 ---
// attributes: thunk
__int64 sub_140009E48()
{
  return sub_140009A98();
}


// --- Function: sub_140009E50 ---
__int64 __fastcall sub_140009E50(__int64 *a1, __int64 *a2)
{
  __int64 *v3; // rbx
  __int64 result; // rax

  if ( a1 != a2 )
  {
    v3 = a1;
    do
    {
      result = *v3;
      if ( *v3 )
        result = j__guard_dispatch_icall_nop(a1);
      ++v3;
    }
    while ( v3 != a2 );
  }
  return result;
}


// --- Function: sub_140009E94 ---
__int64 __fastcall sub_140009E94(_QWORD *a1, _QWORD *a2)
{
  _QWORD *v3; // rbx
  bool i; // zf
  __int64 result; // rax

  v3 = a1;
  for ( i = a1 == a2; !i; i = v3 == a2 )
  {
    if ( *v3 )
    {
      result = j__guard_dispatch_icall_nop(a1);
      if ( (_DWORD)result )
        return result;
    }
    ++v3;
  }
  return 0i64;
}


// --- Function: sub_140009F14 ---
int *__fastcall sub_140009F14(int **a1)
{
  int v2; // ecx
  _onexit_table_t *v3; // rcx
  int *result; // rax

  if ( byte_1400274D8 )
    return result;
  _InterlockedExchange(&dword_1400274C8, 1);
  v2 = **a1;
  if ( !v2 )
  {
    if ( qword_1400274D0 != _security_cookie )
      j__guard_dispatch_icall_nop(0i64);
    v3 = &stru_140027520;
    goto LABEL_8;
  }
  if ( v2 == 1 )
  {
    v3 = (_onexit_table_t *)&unk_140027538;
LABEL_8:
    sub_14000A714(v3);
  }
  if ( !**a1 )
    sub_140009E50(&qword_14001A338, &qword_14001A358);
  sub_140009E50(&qword_14001A360, &qword_14001A368);
  result = a1[1];
  if ( !*result )
  {
    byte_1400274D8 = 1;
    result = a1[2];
    *(_BYTE *)result = 1;
  }
  return result;
}


// --- Function: sub_140009FE0 ---
__int64 __fastcall sub_140009FE0(UINT uExitCode, int a2, int a3)
{
  HMODULE ModuleHandleW; // rax
  char *v5; // rcx
  __int64 result; // rax
  char v7[4]; // [rsp+20h] [rbp-30h] BYREF
  int v8; // [rsp+24h] [rbp-2Ch] BYREF
  int v9; // [rsp+28h] [rbp-28h] BYREF
  __int64 v10; // [rsp+30h] [rbp-20h]
  __int64 v11[3]; // [rsp+38h] [rbp-18h] BYREF
  int v12; // [rsp+68h] [rbp+18h] BYREF
  int v13; // [rsp+70h] [rbp+20h] BYREF
  char v14; // [rsp+78h] [rbp+28h] BYREF

  v13 = a3;
  v12 = a2;
  v10 = -2i64;
  if ( !a3 )
  {
    ModuleHandleW = GetModuleHandleW(0i64);
    if ( ModuleHandleW )
    {
      if ( *(_WORD *)ModuleHandleW == 23117 )
      {
        v5 = (char *)ModuleHandleW + *((int *)ModuleHandleW + 15);
        if ( *(_DWORD *)v5 == 17744 && *((_WORD *)v5 + 12) == 523 && *((_DWORD *)v5 + 33) > 0xEu && *((_DWORD *)v5 + 62) )
          sub_14000A100(uExitCode);
      }
    }
  }
  v14 = 0;
  v11[0] = (__int64)&v12;
  v11[1] = (__int64)&v13;
  v11[2] = (__int64)&v14;
  v8 = 2;
  v9 = 2;
  result = __crt_seh_guarded_call<void>::operator()<_lambda_99476a1ad63dd22509b5d3e65b0ffc95_,_lambda_ad1ced32f4ac17aa236e5ef05d6b3b7c_ &,_lambda_f7424dd8d45958661754dc4f2697e9c3_>(
             v7,
             &v9,
             v11,
             &v8);
  if ( !v13 )
    sub_14000A0A8(uExitCode);
  return result;
}


// --- Function: sub_14000A0A8 ---
void __fastcall __noreturn sub_14000A0A8(UINT uExitCode)
{
  HANDLE CurrentProcess; // rax

  if ( (unsigned __int8)sub_14000A0DC() )
  {
    CurrentProcess = GetCurrentProcess();
    TerminateProcess(CurrentProcess, uExitCode);
  }
  sub_14000A100(uExitCode);
  ExitProcess(uExitCode);
}


// --- Function: sub_14000A0DC ---
bool sub_14000A0DC()
{
  return (unsigned int)sub_14000FFF0() != 1 && (unsigned __int8)sub_14000FFBC() == 0;
}


// --- Function: sub_14000A100 ---
int __fastcall sub_14000A100(unsigned int a1)
{
  FARPROC CorExitProcess; // rax
  HMODULE v3; // rcx
  HMODULE phModule; // [rsp+48h] [rbp+10h] BYREF

  phModule = 0i64;
  LODWORD(CorExitProcess) = GetModuleHandleExW(0, L"mscoree.dll", &phModule);
  v3 = phModule;
  if ( (_DWORD)CorExitProcess )
  {
    CorExitProcess = GetProcAddress(phModule, "CorExitProcess");
    if ( CorExitProcess )
      LODWORD(CorExitProcess) = j__guard_dispatch_icall_nop(a1);
    v3 = phModule;
  }
  if ( v3 )
    LODWORD(CorExitProcess) = FreeLibrary(v3);
  return (int)CorExitProcess;
}


// --- Function: sub_14000A170 ---
void __fastcall sub_14000A170(__int64 a1)
{
  qword_1400274D0 = a1;
}


// --- Function: sub_14000A1A4 ---
__int64 __fastcall sub_14000A1A4(__int64 a1)
{
  int v2; // ecx
  __int64 result; // rax

  if ( qword_1400274D0 != _security_cookie )
    sub_14000A940(a1, a1);
  v2 = _security_cookie & 0x3F;
  result = (unsigned int)(64 - v2);
  qword_1400274D0 = _security_cookie ^ __ROR8__(a1, 64 - (unsigned __int8)v2);
  return result;
}


// --- Function: sub_14000A1E4 ---
__int64 __fastcall sub_14000A1E4(UINT a1)
{
  return sub_140009FE0(a1, 0, 0);
}


// --- Function: sub_14000A258 ---
int *sub_14000A258()
{
  return &dword_1400274E8;
}


// --- Function: sub_14000A260 ---
LPVOID *sub_14000A260()
{
  return &qword_1400274F0;
}


// --- Function: sub_14000A380 ---
__int64 sub_14000A380()
{
  return (unsigned int)dword_140027514;
}


// --- Function: sub_14000A3B4 ---
void *sub_14000A3B4()
{
  return &unk_140027518;
}


// --- Function: sub_14000A434 ---
__int64 __fastcall sub_14000A434(_QWORD **a1)
{
  _QWORD *v2; // rdx
  uintptr_t v3; // r10
  _BYTE *v4; // rsi
  uintptr_t *v5; // r9
  char *v6; // rbx
  unsigned __int64 v7; // rbx
  __int64 v8; // rdi
  size_t v9; // rdi
  char *v10; // r14
  unsigned __int64 v11; // rcx
  __int64 result; // rax

  v2 = (_QWORD *)**a1;
  if ( v2 )
  {
    v3 = _security_cookie;
    v4 = (_BYTE *)__ROR8__(*v2 ^ _security_cookie, _security_cookie & 0x3F);
    v5 = (uintptr_t *)__ROR8__(v2[1] ^ _security_cookie, _security_cookie & 0x3F);
    v6 = (char *)__ROR8__(v2[2] ^ _security_cookie, _security_cookie & 0x3F);
    if ( v5 != (uintptr_t *)v6 )
    {
LABEL_14:
      *v5 = v3 ^ __ROR8__(*a1[1], 64 - ((unsigned __int8)v3 & 0x3Fu));
      *(_QWORD *)**a1 = _security_cookie ^ __ROR8__(v4, 64 - ((unsigned __int8)_security_cookie & 0x3Fu));
      *(_QWORD *)(**a1 + 8i64) = _security_cookie ^ __ROR8__(v5 + 1, 64 - ((unsigned __int8)_security_cookie & 0x3Fu));
      result = 0i64;
      *(_QWORD *)(**a1 + 16i64) = _security_cookie ^ __ROR8__(v6, 64 - ((unsigned __int8)_security_cookie & 0x3Fu));
      return result;
    }
    v7 = (v6 - v4) >> 3;
    v8 = v7;
    if ( v7 > 0x200 )
      v8 = 512i64;
    v9 = v7 + v8;
    if ( !v9 )
      v9 = 32i64;
    if ( v9 >= v7 && (v10 = (char *)recalloc_base(v4, v9, 8ui64), sub_14000BCE8(0i64), v10)
      || (v9 = v7 + 4, v10 = (char *)recalloc_base(v4, v7 + 4, 8ui64), sub_14000BCE8(0i64), v10) )
    {
      v3 = _security_cookie;
      v5 = (uintptr_t *)&v10[8 * v7];
      v6 = &v10[8 * v9];
      v4 = v10;
      v11 = (unsigned __int64)(v6 - (char *)v5 + 7) >> 3;
      if ( v5 > (uintptr_t *)v6 )
        v11 = 0i64;
      if ( v11 )
      {
        memset64(v5, _security_cookie, v11);
        v3 = _security_cookie;
      }
      goto LABEL_14;
    }
  }
  return 0xFFFFFFFFi64;
}


// --- Function: sub_14000A5E4 ---
__int64 __fastcall sub_14000A5E4(_QWORD **a1)
{
  _QWORD *v2; // rdx
  uintptr_t v4; // r8
  uintptr_t *v5; // rdi
  uintptr_t *v6; // rbx
  uintptr_t v7; // r14
  uintptr_t v8; // rcx
  uintptr_t *v9; // r15
  uintptr_t *v10; // rbp
  _QWORD *v11; // rdx
  char *v12; // r9
  uintptr_t *v13; // rax

  v2 = (_QWORD *)**a1;
  if ( !v2 )
    return 0xFFFFFFFFi64;
  v4 = _security_cookie;
  v5 = (uintptr_t *)__ROR8__(*v2 ^ _security_cookie, _security_cookie & 0x3F);
  v6 = (uintptr_t *)__ROR8__(v2[1] ^ _security_cookie, _security_cookie & 0x3F);
  if ( (unsigned __int64)v5 - 1 <= 0xFFFFFFFFFFFFFFFDui64 )
  {
    v7 = _security_cookie;
    v8 = _security_cookie & 0x3F;
    v9 = v5;
    v10 = v6;
    while ( --v6 >= v5 )
    {
      if ( *v6 != v7 )
      {
        *v6 = v7;
        j__guard_dispatch_icall_nop(v8);
        v4 = _security_cookie;
        v8 = _security_cookie & 0x3F;
        v11 = (_QWORD *)**a1;
        v12 = (char *)__ROR8__(*v11 ^ _security_cookie, v8);
        v13 = (uintptr_t *)__ROR8__(v11[1] ^ _security_cookie, v8);
        if ( v12 != (char *)v9 || v13 != v10 )
        {
          v9 = (uintptr_t *)v12;
          v5 = (uintptr_t *)v12;
          v10 = v13;
          v6 = v13;
        }
      }
    }
    if ( v5 != (uintptr_t *)-1i64 )
    {
      sub_14000BCE8(v5);
      v4 = _security_cookie;
    }
    *(_QWORD *)**a1 = v4;
    *(_QWORD *)(**a1 + 8i64) = v4;
    *(_QWORD *)(**a1 + 16i64) = v4;
  }
  return 0i64;
}


// --- Function: sub_14000A704 ---
int __fastcall sub_14000A704(_onexit_t Function)
{
  return register_onexit_function(&stru_140027520, Function);
}


// --- Function: sub_14000A714 ---
__int64 __fastcall sub_14000A714(__int64 a1)
{
  __int64 v2; // [rsp+20h] [rbp-18h] BYREF
  __int64 v3; // [rsp+40h] [rbp+8h] BYREF
  __int64 v4; // [rsp+48h] [rbp+10h] BYREF
  int v5; // [rsp+50h] [rbp+18h] BYREF
  int v6; // [rsp+58h] [rbp+20h] BYREF

  v3 = a1;
  v5 = 2;
  v6 = 2;
  return __crt_seh_guarded_call<int>::operator()<_lambda_b8c45f8f788dd370798f47cfe8ac3a86_,_lambda_4e60a939b0d047cfe11ddc22648dfba9_ &,_lambda_332c3edc96d0294ec56c57d38c1cdfd5_>(
           &v4,
           &v6,
           &v2,
           &v5,
           &v3,
           -2i64);
}


// --- Function: sub_14000A758 ---
__int64 __fastcall sub_14000A758(uintptr_t *a1)
{
  uintptr_t v2; // rax

  if ( !a1 )
    return 0xFFFFFFFFi64;
  if ( *a1 == a1[2] )
  {
    v2 = _security_cookie;
    *a1 = _security_cookie;
    a1[1] = v2;
    a1[2] = v2;
  }
  return 0i64;
}


// --- Function: sub_14000A810 ---
char sub_14000A810()
{
  __int64 v0; // rbx

  v0 = _security_cookie;
  sub_14000BA98(_security_cookie);
  sub_140010D4C(v0);
  _acrt_initialize_signal_handlers(v0);
  sub_14000967C(v0);
  sub_14000A170(v0);
  return 1;
}


// --- Function: sub_14000A850 ---
__vcrt_bool sub_14000A850()
{
  return _vcrt_uninitialize(0);
}


// --- Function: sub_14000A8F4 ---
__int64 sub_14000A8F4()
{
  return sub_140010C70(&off_14001C120, &off_14001C220);
}


// --- Function: sub_14000A940 ---
void __noreturn sub_14000A940()
{
  __int64 v0; // rcx

  if ( *((_QWORD *)internal_getptd_noexit() + 3) )
    j__guard_dispatch_icall_nop(v0);
  abort();
}


// --- Function: j__malloc_base ---
// attributes: thunk
void *__cdecl j__malloc_base(size_t Size)
{
  return malloc_base(Size);
}


// --- Function: j__calloc_base ---
// attributes: thunk
void *__cdecl j__calloc_base(size_t Count, size_t Size)
{
  return calloc_base(Count, Size);
}


// --- Function: sub_14000AB0C ---
__int64 __fastcall sub_14000AB0C(int a1, int a2, struct __crt_locale_pointers *a3)
{
  __int64 v4; // rdi
  unsigned int v5; // eax
  __int64 result; // rax
  __int64 v7; // [rsp+48h] [rbp-38h] BYREF
  struct __crt_locale_pointers v8; // [rsp+50h] [rbp-30h] BYREF
  char v9; // [rsp+60h] [rbp-20h]
  WORD CharType[2]; // [rsp+68h] [rbp-18h] BYREF
  __int16 v11; // [rsp+6Ch] [rbp-14h]

  v4 = a1;
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&v7, a3);
  if ( (unsigned int)(v4 + 1) <= 0x100 )
  {
    v5 = *(unsigned __int16 *)(*(_QWORD *)v8.locinfo + 2 * v4);
    goto LABEL_8;
  }
  *(_DWORD *)CharType = 0;
  v11 = 0;
  if ( (unsigned int)_acrt_GetStringTypeA(&v8, 1u, CharType, *((_DWORD *)v8.locinfo + 3), 1) )
  {
    v5 = CharType[0];
LABEL_8:
    result = a2 & v5;
    if ( v9 )
      *(_DWORD *)(v7 + 936) &= ~2u;
    return result;
  }
  if ( v9 )
    *(_DWORD *)(v7 + 936) &= ~2u;
  return 0i64;
}


// --- Function: sub_14000B060 ---
struct __acrt_ptd *sub_14000B060()
{
  DWORD v0; // ecx
  struct __acrt_ptd *Value; // rax
  struct __acrt_ptd *v2; // rbx
  struct __acrt_ptd *v3; // rax
  struct __acrt_ptd *v4; // rcx

  v0 = dwFlsIndex;
  if ( dwFlsIndex != -1 )
  {
    Value = (struct __acrt_ptd *)FlsGetValue(dwFlsIndex);
    v2 = Value;
    if ( Value )
    {
      if ( Value != (struct __acrt_ptd *)-1i64 )
        return v2;
LABEL_14:
      abort();
    }
    v0 = dwFlsIndex;
  }
  if ( !FlsSetValue(v0, (PVOID)0xFFFFFFFFFFFFFFFFi64) )
    goto LABEL_14;
  v3 = (struct __acrt_ptd *)calloc_base(1ui64, 0x3C8ui64);
  v2 = v3;
  if ( !v3 )
  {
    FlsSetValue(dwFlsIndex, 0i64);
    v4 = 0i64;
LABEL_9:
    sub_14000BCE8(v4);
    goto LABEL_14;
  }
  if ( !FlsSetValue(dwFlsIndex, v3) )
  {
    FlsSetValue(dwFlsIndex, 0i64);
    v4 = v2;
    goto LABEL_9;
  }
  construct_ptd_array(v2);
  sub_14000BCE8(0i64);
  return v2;
}


// --- Function: sub_14000B1CC ---
char *__fastcall sub_14000B1CC(__int64 a1, __int64 a2)
{
  DWORD v2; // ecx
  __int64 v3; // rbx
  struct __acrt_ptd *Value; // rax
  struct __acrt_ptd *v6; // rdi
  struct __acrt_ptd *v7; // rax
  struct __acrt_ptd *v8; // rcx

  v2 = dwFlsIndex;
  v3 = 0i64;
  if ( dwFlsIndex != -1 )
  {
    Value = (struct __acrt_ptd *)FlsGetValue(dwFlsIndex);
    v6 = Value;
    if ( Value )
    {
      if ( Value != (struct __acrt_ptd *)-1i64 )
        return (char *)v6 + 968 * a2;
      return (char *)v3;
    }
    v2 = dwFlsIndex;
  }
  if ( FlsSetValue(v2, (PVOID)0xFFFFFFFFFFFFFFFFi64) )
  {
    v7 = (struct __acrt_ptd *)calloc_base(1ui64, 0x3C8ui64);
    v6 = v7;
    if ( v7 )
    {
      if ( FlsSetValue(dwFlsIndex, v7) )
      {
        construct_ptd_array(v6);
        sub_14000BCE8(0i64);
        return (char *)v6 + 968 * a2;
      }
      FlsSetValue(dwFlsIndex, 0i64);
      v8 = v6;
    }
    else
    {
      FlsSetValue(dwFlsIndex, 0i64);
      v8 = 0i64;
    }
    sub_14000BCE8(v8);
  }
  return (char *)v3;
}


// --- Function: sub_14000B2EC ---
__int64 __fastcall sub_14000B2EC(__int64 a1, __int64 *a2)
{
  __int64 result; // rax

  result = qword_140027550;
  if ( *a2 != qword_140027550 )
  {
    result = *(unsigned int *)(a1 + 936);
    if ( ((unsigned int)result & dword_140026990) == 0 )
    {
      result = _acrt_update_thread_locale_data();
      *a2 = result;
    }
  }
  return result;
}


// --- Function: sub_14000B320 ---
__int64 __fastcall sub_14000B320(__int64 a1, __int64 *a2, __int64 a3)
{
  __int64 result; // rax

  result = qword_140027550[a3];
  if ( *a2 != result )
  {
    result = *(unsigned int *)(a1 + 936);
    if ( ((unsigned int)result & dword_140026990) == 0 )
    {
      result = _acrt_update_thread_locale_data();
      *a2 = result;
    }
  }
  return result;
}


// --- Function: sub_14000B358 ---
__int64 __fastcall sub_14000B358(__int64 a1, __int64 *a2)
{
  __int64 result; // rax

  result = (__int64)qword_140027B48;
  if ( (struct __crt_multibyte_data *)*a2 != qword_140027B48 )
  {
    result = *(unsigned int *)(a1 + 936);
    if ( ((unsigned int)result & dword_140026990) == 0 )
    {
      result = sub_14000F4D8();
      *a2 = result;
    }
  }
  return result;
}


// --- Function: sub_14000B38C ---
__int64 __fastcall sub_14000B38C(__int64 a1, __int64 *a2, __int64 a3)
{
  __int64 result; // rax

  result = (__int64)*(&qword_140027B48 + a3);
  if ( *a2 != result )
  {
    result = *(unsigned int *)(a1 + 936);
    if ( ((unsigned int)result & dword_140026990) == 0 )
    {
      result = sub_14000F4D8();
      *a2 = result;
    }
  }
  return result;
}


// --- Function: sub_14000B40C ---
struct __acrt_ptd *__fastcall sub_14000B40C(unsigned int a1)
{
  struct __acrt_ptd *v2; // rax
  unsigned int *v3; // rax
  int v4; // ebx
  struct __acrt_ptd *result; // rax
  _DWORD *v6; // rcx

  v2 = internal_getptd_noexit();
  if ( v2 )
    v3 = (unsigned int *)((char *)v2 + 36);
  else
    v3 = (unsigned int *)&unk_140026350;
  *v3 = a1;
  v4 = _acrt_errno_from_os_error(a1);
  result = internal_getptd_noexit();
  v6 = &unk_14002634C;
  if ( result )
    v6 = (_DWORD *)((char *)result + 32);
  *v6 = v4;
  return result;
}


// --- Function: sub_14000B454 ---
__int64 __fastcall sub_14000B454(__int64 a1, __int64 a2)
{
  __int64 result; // rax

  *(_BYTE *)(a2 + 56) = 1;
  *(_DWORD *)(a2 + 52) = a1;
  result = _acrt_errno_from_os_error(a1);
  *(_DWORD *)(a2 + 44) = result;
  *(_BYTE *)(a2 + 48) = 1;
  return result;
}


// --- Function: sub_14000B884 ---
char *__fastcall sub_14000B884(__int64 a1)
{
  char *v1; // rsi
  __int64 v2; // rdi
  char *v4; // rax
  DWORD v5; // ecx
  DWORD dwErrCode; // [rsp+30h] [rbp+8h] BYREF

  v1 = *(char **)a1;
  v2 = 0i64;
  if ( !*(_QWORD *)a1 )
  {
    dwErrCode = GetLastError();
    if ( *(_BYTE *)(a1 + 16) )
    {
      v2 = *(_QWORD *)(a1 + 8);
    }
    else
    {
      *(_QWORD *)(a1 + 8) = 0i64;
      *(_BYTE *)(a1 + 16) = 1;
    }
    v4 = sub_14000B1CC((__int64)&dwErrCode, v2);
    v5 = dwErrCode;
    v1 = v4;
    *(_QWORD *)a1 = v4;
    SetLastError(v5);
  }
  return v1;
}


// --- Function: sub_14000B8F0 ---
__int64 __fastcall sub_14000B8F0(__int64 a1, __int64 a2)
{
  __int64 v2; // rbx
  DWORD LastError; // eax

  v2 = 0i64;
  if ( *(_BYTE *)(a2 + 16) )
  {
    v2 = *(_QWORD *)(a2 + 8);
  }
  else
  {
    LastError = GetLastError();
    *(_QWORD *)(a2 + 8) = 0i64;
    *(_BYTE *)(a2 + 16) = 1;
    SetLastError(LastError);
  }
  return a1 + 8 * v2;
}


// --- Function: sub_14000BA98 ---
void __fastcall sub_14000BA98(__int64 a1)
{
  qword_140027558 = a1;
}


// --- Function: sub_14000BAA0 ---
__int64 __fastcall sub_14000BAA0(wchar_t *a1, wchar_t *a2, wchar_t *a3, unsigned int a4, uintptr_t a5)
{
  __int64 result; // rax
  int v6; // ebx
  int v7; // ebx
  __int64 v8[2]; // [rsp+30h] [rbp-40h] BYREF
  char v9; // [rsp+40h] [rbp-30h]
  __int128 v10; // [rsp+48h] [rbp-28h]
  char v11; // [rsp+58h] [rbp-18h]
  int v12; // [rsp+5Ch] [rbp-14h]
  char v13; // [rsp+60h] [rbp-10h]
  int v14; // [rsp+64h] [rbp-Ch]
  char v15; // [rsp+68h] [rbp-8h]

  v8[0] = 0i64;
  v9 = 0;
  v11 = 0;
  v13 = 0;
  v15 = 0;
  if ( !dword_140027510 )
  {
    v11 = 1;
    v10 = *(_OWORD *)&off_140026338;
  }
  result = sub_14000BB3C(a1, a2, a3, a4, a5, (__int64)v8);
  if ( v11 == 2 )
  {
    result = v8[0];
    *(_DWORD *)(v8[0] + 936) &= ~2u;
  }
  if ( v13 )
  {
    v6 = v12;
    result = sub_140008310((__int64)v8);
    *(_DWORD *)(result + 32) = v6;
  }
  if ( v15 )
  {
    v7 = v14;
    result = sub_140008310((__int64)v8);
    *(_DWORD *)(result + 36) = v7;
  }
  return result;
}


// --- Function: sub_14000BB3C ---
__int64 __fastcall sub_14000BB3C(
        wchar_t *Expression,
        wchar_t *FunctionName,
        wchar_t *FileName,
        unsigned int LineNo,
        uintptr_t Reserved,
        __int64 a6)
{
  char *v10; // rax

  v10 = sub_14000B884(a6);
  if ( (!v10 || !*((_QWORD *)v10 + 119))
    && !__ROR8__(_security_cookie ^ *(_QWORD *)sub_14000B8F0((__int64)&qword_140027558, a6), _security_cookie & 0x3F) )
  {
    invoke_watson(Expression, FunctionName, FileName, LineNo, Reserved);
  }
  return j__guard_dispatch_icall_nop(Expression);
}


// --- Function: sub_14000BCE8 ---
void __fastcall sub_14000BCE8(LPVOID lpMem)
{
  DWORD LastError; // eax
  int v2; // ebx

  if ( lpMem )
  {
    if ( !HeapFree(hHeap, 0, lpMem) )
    {
      LastError = GetLastError();
      v2 = _acrt_errno_from_os_error(LastError);
      *errno() = v2;
    }
  }
}


// --- Function: sub_14000BF38 ---
__int64 sub_14000BF38()
{
  __int64 v0; // rcx

  if ( try_get_function(0i64, "AreFileApisANSI", &unk_14001CF68, &unk_14001CF6C) )
    return j__guard_dispatch_icall_nop(v0);
  else
    return 1i64;
}


// --- Function: FlsAlloc ---
// attributes: thunk
DWORD __stdcall FlsAlloc(PFLS_CALLBACK_FUNCTION lpCallback)
{
  return __imp_FlsAlloc(lpCallback);
}


// --- Function: FlsFree ---
// attributes: thunk
BOOL __stdcall FlsFree(DWORD dwFlsIndex)
{
  return __imp_FlsFree(dwFlsIndex);
}


// --- Function: FlsGetValue ---
// attributes: thunk
PVOID __stdcall FlsGetValue(DWORD dwFlsIndex)
{
  return __imp_FlsGetValue(dwFlsIndex);
}


// --- Function: FlsSetValue ---
// attributes: thunk
BOOL __stdcall FlsSetValue(DWORD dwFlsIndex, PVOID lpFlsData)
{
  return __imp_FlsSetValue(dwFlsIndex, lpFlsData);
}


// --- Function: sub_14000C0F8 ---
int __fastcall sub_14000C0F8(__int64 a1, DWORD a2, const WCHAR *a3, int a4, WCHAR *lpDestStr, int cchDest)
{
  LCID v11; // eax

  if ( try_get_function(17i64, "LCMapStringEx", &unk_14001CFA0, "LCMapStringEx") )
    return j__guard_dispatch_icall_nop(a1);
  v11 = sub_14000C1E4(a1, 0i64);
  return LCMapStringW(v11, a2, a3, a4, lpDestStr, cchDest);
}


// --- Function: sub_14000C1E4 ---
__int64 __fastcall sub_14000C1E4(__int64 a1)
{
  if ( try_get_function(19i64, "LocaleNameToLCID", &unk_14001CFB8, "LocaleNameToLCID") )
    return j__guard_dispatch_icall_nop(a1);
  else
    return sub_1400110F8(a1);
}


// --- Function: sub_14000C244 ---
char sub_14000C244()
{
  memset64(&qword_140027610, _security_cookie, 0x1Fui64);
  return 1;
}


// --- Function: sub_14000C2AC ---
__int64 sub_14000C2AC()
{
  int i; // ebx
  __int64 v1; // rcx
  unsigned int v3; // [rsp+20h] [rbp-18h]

  v3 = 0;
  sub_14000FF4C(8i64);
  for ( i = 3; i != dword_140027380; ++i )
  {
    v1 = *((_QWORD *)lpMem + i);
    if ( v1 )
    {
      if ( (*(_DWORD *)(v1 + 20) & 0x2000) != 0 && (unsigned int)sub_1400112C0(*((_QWORD *)lpMem + i)) != -1 )
        ++v3;
      DeleteCriticalSection((LPCRITICAL_SECTION)(*((_QWORD *)lpMem + i) + 48i64));
      sub_14000BCE8(*((LPVOID *)lpMem + i));
      *((_QWORD *)lpMem + i) = 0i64;
    }
  }
  sub_14000FFA0(8i64);
  return v3;
}


// --- Function: sub_14000C360 ---
void __fastcall sub_14000C360(__int64 a1, __int64 *a2, __int64 **a3, __int64 *a4)
{
  __int64 *v6; // rdx
  __int64 v7; // rcx
  int v8; // ecx

  sub_140007304(*a2);
  v6 = a3[1];
  v7 = **a3;
  if ( v7 )
  {
    v8 = *(_DWORD *)(v7 + 20);
    if ( (v8 & 0x2000) != 0 )
    {
      if ( (v8 & 3) == 2 && (v8 & 0xC0) != 0 || (v8 & 0x800) != 0 )
      {
        if ( *(_BYTE *)a3[2] || (*(_DWORD *)(**a3 + 20) & 2) != 0 )
        {
          if ( (unsigned int)sub_14000C5CC(**a3, v6) == -1 )
            *(_DWORD *)a3[3] = -1;
          else
            ++*(_DWORD *)a3[1];
        }
      }
      else
      {
        ++*(_DWORD *)v6;
      }
    }
  }
  sub_140007310(*a4);
}


// --- Function: sub_14000C3FC ---
__int64 __fastcall sub_14000C3FC(__int64 a1, unsigned int *a2, __int64 **a3, unsigned int *a4)
{
  __int64 *v6; // rbx
  __int64 *v7; // r14
  __int64 v8; // rax
  int v9; // ecx
  __int64 *v10; // rdx
  __int64 *v11; // rcx
  __int64 *v12; // rax
  __int64 v14; // [rsp+20h] [rbp-58h] BYREF
  __int64 v15; // [rsp+28h] [rbp-50h] BYREF
  __int64 v16[2]; // [rsp+30h] [rbp-48h] BYREF
  __int64 *v17[7]; // [rsp+40h] [rbp-38h] BYREF
  char v18; // [rsp+88h] [rbp+10h] BYREF
  unsigned int *v19; // [rsp+98h] [rbp+20h]

  v19 = a4;
  sub_14000FF4C(*a2);
  v6 = (__int64 *)lpMem;
  v7 = (__int64 *)((char *)lpMem + 8 * dword_140027380);
  while ( 1 )
  {
    v16[1] = (__int64)v6;
    if ( v6 == v7 )
      break;
    v8 = *v6;
    v14 = v8;
    if ( v8 )
    {
      v9 = *(_DWORD *)(v8 + 20);
      if ( (v9 & 0x2000) != 0 )
      {
        if ( (v9 & 3) == 2 && (v9 & 0xC0) != 0 || (v9 & 0x800) != 0 )
        {
          v10 = a3[2];
          v11 = a3[1];
          v12 = *a3;
          v17[0] = &v14;
          v17[1] = v12;
          v17[2] = v11;
          v17[3] = v10;
          v15 = v14;
          v16[0] = v14;
          sub_14000C360((__int64)&v18, v16, v17, &v15);
        }
        else
        {
          ++*(_DWORD *)*a3;
        }
      }
    }
    ++v6;
  }
  return sub_14000FFA0(*a4);
}


// --- Function: sub_14000C540 ---
__int64 __fastcall sub_14000C540(__int64 a1, __int64 a2)
{
  int v4; // ecx
  int v5; // edi
  __int64 v6; // rsi
  unsigned int v7; // eax

  v4 = *(_DWORD *)(a1 + 20);
  if ( (v4 & 3) == 2 && (v4 & 0xC0) != 0 )
  {
    v5 = *(_DWORD *)a1 - *(_DWORD *)(a1 + 8);
    *(_DWORD *)(a1 + 16) = 0;
    v6 = *(_QWORD *)(a1 + 8);
    *(_QWORD *)a1 = v6;
    if ( v5 > 0 )
    {
      v7 = sub_14000C960(a1);
      if ( v5 != (unsigned int)sub_140011C80(v7, v6, (unsigned int)v5, a2) )
      {
        _InterlockedOr((volatile signed __int32 *)(a1 + 20), 0x10u);
        return 0xFFFFFFFFi64;
      }
      if ( (*(_DWORD *)(a1 + 20) & 4) != 0 )
        _InterlockedAnd((volatile signed __int32 *)(a1 + 20), 0xFFFFFFFD);
    }
  }
  return 0i64;
}


// --- Function: sub_14000C5CC ---
__int64 __fastcall sub_14000C5CC(__int64 a1)
{
  unsigned int v2; // edi
  int v3; // eax
  int v4; // ebx
  int v5; // ebx
  __int64 v7[2]; // [rsp+20h] [rbp-40h] BYREF
  char v8; // [rsp+30h] [rbp-30h]
  __int128 v9; // [rsp+38h] [rbp-28h]
  char v10; // [rsp+48h] [rbp-18h]
  int v11; // [rsp+4Ch] [rbp-14h]
  char v12; // [rsp+50h] [rbp-10h]
  int v13; // [rsp+54h] [rbp-Ch]
  char v14; // [rsp+58h] [rbp-8h]

  v7[0] = 0i64;
  v8 = 0;
  v10 = 0;
  v12 = 0;
  v14 = 0;
  if ( !dword_140027510 )
  {
    v10 = 1;
    v9 = *(_OWORD *)&off_140026338;
  }
  if ( a1 )
  {
    if ( (unsigned int)sub_14000C540(a1, (__int64)v7)
      || (*(_DWORD *)(a1 + 20) & 0x800) != 0 && (v3 = sub_14000C960(a1), commit(v3)) )
    {
      v2 = -1;
    }
    else
    {
      v2 = 0;
    }
  }
  else
  {
    v2 = common_flush_all(0);
  }
  if ( v10 == 2 )
    *(_DWORD *)(v7[0] + 936) &= ~2u;
  if ( v12 )
  {
    v4 = v11;
    *(_DWORD *)(sub_140008310((__int64)v7) + 32) = v4;
  }
  if ( v14 )
  {
    v5 = v13;
    *(_DWORD *)(sub_140008310((__int64)v7) + 36) = v5;
  }
  return v2;
}


// --- Function: sub_14000C6A8 ---
__int64 __fastcall sub_14000C6A8(__int64 a1)
{
  __int64 result; // rax

  result = *(_DWORD *)(a1 + 20) >> 13;
  if ( (*(_DWORD *)(a1 + 20) & 0x2000) != 0 )
  {
    result = *(_DWORD *)(a1 + 20) >> 6;
    if ( (*(_DWORD *)(a1 + 20) & 0x40) != 0 )
    {
      sub_14000BCE8(*(LPVOID *)(a1 + 8));
      _InterlockedAnd((volatile signed __int32 *)(a1 + 20), 0xFFFFFEBF);
      result = 0i64;
      *(_QWORD *)(a1 + 8) = 0i64;
      *(_QWORD *)a1 = 0i64;
      *(_DWORD *)(a1 + 16) = 0;
    }
  }
  return result;
}


// --- Function: sub_14000C7DC ---
__int64 sub_14000C7DC()
{
  int v0; // esi
  __int64 v1; // r14
  __int64 v2; // rcx
  __int64 v3; // rbx
  __int64 v4; // rdi
  __int64 v5; // rax
  __int64 result; // rax
  bool v7; // cf
  DWORD v8; // ecx
  HANDLE StdHandle; // rax
  HANDLE v10; // rbp

  v0 = 0;
  v1 = 0i64;
  do
  {
    v2 = v0 & 0x3F;
    v3 = 9 * v2;
    v4 = qword_140027710[(__int64)v0 >> 6];
    v5 = *(_QWORD *)(v4 + 72 * v2 + 40);
    v7 = v5 == -2;
    result = v5 + 2;
    if ( v7 || result == 1 )
    {
      *(_BYTE *)(v4 + 72 * v2 + 56) = -127;
      if ( v0 )
      {
        if ( v0 == 1 )
          v8 = -11;
        else
          v8 = -12;
      }
      else
      {
        v8 = -10;
      }
      StdHandle = GetStdHandle(v8);
      v10 = StdHandle;
      if ( (unsigned __int64)StdHandle + 1 > 1 && (LODWORD(result) = GetFileType(StdHandle), (_DWORD)result) )
      {
        result = (unsigned __int8)result;
        *(_QWORD *)(v4 + 8 * v3 + 40) = v10;
        if ( (unsigned __int8)result == 2 )
        {
          *(_BYTE *)(v4 + 8 * v3 + 56) |= 0x40u;
        }
        else if ( (_DWORD)result == 3 )
        {
          *(_BYTE *)(v4 + 8 * v3 + 56) |= 8u;
        }
      }
      else
      {
        *(_BYTE *)(v4 + 8 * v3 + 56) |= 0x40u;
        *(_QWORD *)(v4 + 8 * v3 + 40) = -2i64;
        result = (__int64)lpMem;
        if ( lpMem )
        {
          result = *(_QWORD *)((char *)lpMem + v1);
          *(_DWORD *)(result + 24) = -2;
        }
      }
    }
    else
    {
      *(_BYTE *)(v4 + 72 * v2 + 56) |= 0x80u;
    }
    ++v0;
    v1 += 8i64;
  }
  while ( v0 != 3 );
  return result;
}


// --- Function: sub_14000C960 ---
__int64 __fastcall sub_14000C960(__int64 a1)
{
  if ( a1 )
    return *(unsigned int *)(a1 + 24);
  *errno() = 22;
  invalid_parameter_noinfo();
  return 0xFFFFFFFFi64;
}


// --- Function: j__fgetc_nolock ---
// attributes: thunk
int __cdecl j__fgetc_nolock(FILE *Stream)
{
  return fgetc_nolock(Stream);
}


// --- Function: sub_14000CD5C ---
__int64 __fastcall sub_14000CD5C(
        __int64 *a1,
        __int64 a2,
        unsigned __int64 a3,
        int a4,
        __int64 a5,
        int a6,
        char a7,
        int a8,
        unsigned int a9,
        __int64 a10)
{
  int v10; // edi
  _BYTE *v11; // rbx
  __int64 result; // rax
  _BYTE *v14; // rax
  char *v15; // r12
  __int64 v16; // r15
  _BYTE *v17; // rsi
  char v18; // al
  unsigned __int64 v19; // r10
  unsigned __int16 v20; // ax
  char *i; // rcx
  char v22; // dl
  _BYTE *v23; // r9
  __int64 v24; // rcx
  __int64 v25; // rdx
  char v26; // al
  _BYTE *v27; // r8

  *(_BYTE *)a2 = 0;
  v10 = 0;
  if ( a6 >= 0 )
    v10 = a6;
  v11 = (_BYTE *)a2;
  if ( a3 <= v10 + 11 )
  {
    *(_BYTE *)(a10 + 48) = 1;
    *(_DWORD *)(a10 + 44) = 34;
    sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, a10);
    return 34i64;
  }
  if ( (((unsigned __int64)*a1 >> 52) & 0x7FF) != 2047 )
  {
    if ( *a1 < 0 )
    {
      *(_BYTE *)a2 = 45;
      v11 = (_BYTE *)(a2 + 1);
    }
    v15 = v11 + 1;
    v16 = 1023i64;
    if ( (*a1 & 0x7FF0000000000000i64) != 0 )
    {
      *v11 = 49;
    }
    else
    {
      *v11 = 48;
      v16 = (*a1 & 0xFFFFFFFFFFFFFi64) != 0 ? 0x3FE : 0;
    }
    v17 = v11 + 2;
    if ( v10 )
    {
      if ( !*(_BYTE *)(a10 + 40) )
        sub_140009260(a10);
      v18 = ***(_BYTE ***)(*(_QWORD *)(a10 + 24) + 248i64);
    }
    else
    {
      v18 = 0;
    }
    *v15 = v18;
    if ( (*a1 & 0xFFFFFFFFFFFFFi64) != 0 )
    {
      a2 = 48i64;
      v19 = 0xF000000000000i64;
      while ( v10 > 0 )
      {
        v20 = ((v19 & *a1 & 0xFFFFFFFFFFFFFi64) >> a2) + 48;
        if ( v20 > 0x39u )
          LOBYTE(v20) = 32 * (a7 ^ 1) + 7 + v20;
        *v17 = v20;
        --v10;
        ++v17;
        v19 >>= 4;
        LOWORD(a2) = a2 - 4;
        if ( (a2 & 0x8000u) != 0i64 )
          goto LABEL_36;
      }
      if ( !(unsigned __int8)sub_14000D758(a1, v19, (unsigned __int16)a2, a9) )
        goto LABEL_38;
      for ( i = v17 - 1; ; --i )
      {
        v22 = *i;
        if ( ((*i - 70) & 0xDF) != 0 )
          break;
        *i = 48;
      }
      if ( i == v15 )
      {
        ++*(i - 1);
      }
      else
      {
        if ( v22 == 57 )
          v22 = 32 * (a7 ^ 1) + 64;
        *i = v22 + 1;
      }
    }
LABEL_36:
    if ( v10 > 0 )
    {
      LOBYTE(a2) = 48;
      sub_140018800(v17, a2, (unsigned int)v10);
      v17 += (unsigned int)v10;
    }
LABEL_38:
    if ( !*v15 )
      v17 = v11 + 1;
    *v17 = 32 * (a7 ^ 1) + 80;
    v23 = v17 + 2;
    v24 = (((unsigned __int64)*a1 >> 52) & 0x7FF) - v16;
    v25 = v24;
    if ( v24 < 0 )
      v24 = v16 - (((unsigned __int64)*a1 >> 52) & 0x7FF);
    v26 = 43;
    v27 = v17 + 2;
    if ( v25 < 0 )
      v26 = 45;
    v17[1] = v26;
    *v23 = 48;
    if ( (v24 >= 1000 && (v27 = v17 + 3, *v23 = v24 / 1000 + 48, v24 %= 1000i64, v17 + 3 != v17 + 2) || v24 >= 100)
      && (*v27 = v24 / 100 + 48, ++v27, v24 %= 100i64, v27 != v23)
      || v24 >= 10 )
    {
      *v27++ = v24 / 10 + 48;
      v24 %= 10i64;
    }
    *v27 = v24 + 48;
    v27[1] = 0;
    return 0i64;
  }
  result = sub_14000D0F4((_DWORD)a1, a2, a3, a4, a5, v10, 0, a8, a9, a10);
  if ( (_DWORD)result )
  {
    *v11 = 0;
    return result;
  }
  v14 = (_BYTE *)sub_140017F30(v11, 101i64);
  if ( v14 )
  {
    *v14 = 32 * (a7 ^ 1) + 80;
    v14[3] = 0;
  }
  return 0i64;
}


// --- Function: sub_14000D0F4 ---
__int64 __fastcall sub_14000D0F4(
        _QWORD *a1,
        _BYTE *a2,
        __int64 a3,
        char *a4,
        rsize_t a5,
        unsigned int a6,
        char a7,
        int a8,
        int a9,
        __int64 a10)
{
  int v12; // eax
  BOOL v13; // er9
  BOOL v14; // ecx
  int v15; // edx
  __int64 result; // rax
  __int64 v17; // r9
  int v18; // [rsp+30h] [rbp-28h]
  int v19[6]; // [rsp+40h] [rbp-18h] BYREF

  v12 = sub_14001288C(*a1, a6 + 1, 1, (int)v19, a4, a5);
  v13 = v19[0] == 45;
  v14 = (int)a6 > 0;
  v15 = a3 - v14 - v13;
  if ( a3 == -1 )
    v15 = -1;
  result = sub_1400122E0((int)a2 + v13 + v14, v15, a6 + 1, (unsigned int)v19, v12, a9, a10);
  if ( (_DWORD)result )
  {
    *a2 = 0;
  }
  else
  {
    LOBYTE(v17) = a7;
    LOBYTE(v18) = 0;
    return sub_14000D1F0(a2, a3, a6, v17, a8, v19, v18, a10);
  }
  return result;
}


// --- Function: sub_14000D1F0 ---
__int64 __fastcall sub_14000D1F0(
        _BYTE *a1,
        unsigned __int64 a2,
        int a3,
        char a4,
        int a5,
        __int64 a6,
        unsigned __int8 a7,
        __int64 a8)
{
  int v8; // eax
  __int64 v9; // rbp
  _BYTE *v14; // rdx
  __int64 v15; // r8
  _BYTE *v16; // rbx
  char *v17; // rbx
  rsize_t v18; // rdx
  _BYTE *v19; // rcx
  int v20; // er8

  v8 = 0;
  v9 = a3;
  if ( a3 > 0 )
    v8 = a3;
  if ( a2 > v8 + 9 )
  {
    if ( a7 )
    {
      v14 = &a1[*(_DWORD *)a6 == 45];
      if ( a3 > 0 )
      {
        v15 = -1i64;
        do
          ++v15;
        while ( v14[v15] );
        sub_140018160(v14 + 1, v14, v15 + 1);
      }
    }
    v16 = a1;
    if ( *(_DWORD *)a6 == 45 )
    {
      *a1 = 45;
      v16 = a1 + 1;
    }
    if ( (int)v9 > 0 )
    {
      *v16 = v16[1];
      ++v16;
      if ( !*(_BYTE *)(a8 + 40) )
        sub_140009260(a8);
      *v16 = ***(_BYTE ***)(*(_QWORD *)(a8 + 24) + 248i64);
    }
    v17 = &v16[v9 + (a7 ^ 1i64)];
    v18 = a2 + a1 - v17;
    if ( a2 == -1i64 )
      v18 = -1i64;
    if ( strcpy_s(v17, v18, "e+000") )
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    v19 = v17 + 2;
    if ( a4 )
      *v17 = 69;
    if ( **(_BYTE **)(a6 + 8) != 48 )
    {
      v20 = *(_DWORD *)(a6 + 4) - 1;
      if ( v20 < 0 )
      {
        v20 = 1 - *(_DWORD *)(a6 + 4);
        v17[1] = 45;
      }
      if ( v20 >= 100 )
      {
        v17[2] += v20 / 100;
        v20 %= 100;
      }
      if ( v20 >= 10 )
      {
        v17[3] += v20 / 10;
        LOBYTE(v20) = v20 % 10;
      }
      v17[4] += v20;
    }
    if ( a5 == 2 && *v19 == 48 )
      sub_140018160(v19, v17 + 3, 3i64);
    return 0i64;
  }
  else
  {
    *(_BYTE *)(a8 + 48) = 1;
    *(_DWORD *)(a8 + 44) = 34;
    sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, a8);
    return 34i64;
  }
}


// --- Function: sub_14000D3D4 ---
__int64 __fastcall sub_14000D3D4(__int64 *a1, _BYTE *a2, __int64 a3, char *a4, rsize_t a5, int a6, int a7, __int64 a8)
{
  __int64 v10; // rcx
  int v11; // eax
  BOOL v12; // er9
  int v13; // edx
  __int64 result; // rax
  __int128 v15; // [rsp+40h] [rbp-18h] BYREF

  v10 = *a1;
  v15 = 0i64;
  v11 = sub_14001288C(v10, a6, 0, (int)&v15, a4, a5);
  v12 = v15 == 45;
  v13 = a3 - v12;
  if ( a3 == -1 )
    v13 = -1;
  result = sub_1400122E0(v12 + (int)a2, v13, a6 + DWORD1(v15), (unsigned int)&v15, v11, a7, a8);
  if ( !(_DWORD)result )
    return sub_14000D4AC((_DWORD)a2, a3, a6, (unsigned int)&v15, 0, a8);
  *a2 = 0;
  return result;
}


// --- Function: sub_14000D4AC ---
__int64 __fastcall sub_14000D4AC(_BYTE *a1, __int64 a2, int a3, __int64 a4, char a5, __int64 a6)
{
  __int64 v7; // rcx
  int v9; // ebp
  __int64 v10; // rax
  __int64 v11; // rdi
  bool v12; // al
  _BYTE *v13; // rsi
  __int64 v14; // r8
  _BYTE *v15; // rbx
  _BYTE *v16; // rsi
  __int64 v17; // r8
  int v18; // eax
  int v19; // eax

  v7 = *(int *)(a4 + 4);
  v9 = a3;
  if ( a5 && (_DWORD)v7 - 1 == a3 )
    *(_WORD *)&a1[(*(_DWORD *)a4 == 45) - 1 + v7] = 48;
  if ( *(_DWORD *)a4 == 45 )
    *a1++ = 45;
  v10 = *(int *)(a4 + 4);
  v11 = -1i64;
  if ( (int)v10 > 0 )
  {
    v15 = &a1[v10];
  }
  else
  {
    v12 = !(_DWORD)v10 && **(_BYTE **)(a4 + 8) == 48;
    if ( a5 && v12 )
    {
      v13 = a1 + 1;
    }
    else
    {
      v13 = a1 + 1;
      v14 = -1i64;
      do
        ++v14;
      while ( a1[v14] );
      sub_140018160(a1 + 1, a1, v14 + 1);
    }
    *a1 = 48;
    v15 = v13;
  }
  if ( v9 > 0 )
  {
    v16 = v15 + 1;
    v17 = -1i64;
    do
      ++v17;
    while ( v15[v17] );
    sub_140018160(v15 + 1, v15, v17 + 1);
    if ( !*(_BYTE *)(a6 + 40) )
      sub_140009260(a6);
    *v15 = ***(_BYTE ***)(*(_QWORD *)(a6 + 24) + 248i64);
    v18 = *(_DWORD *)(a4 + 4);
    if ( v18 < 0 )
    {
      v19 = -v18;
      if ( a5 || v19 < v9 )
        v9 = v19;
      do
        ++v11;
      while ( v16[v11] );
      sub_140018160(&v16[v9], v16, v11 + 1);
      sub_140018800(v16, 48i64, v9);
    }
  }
  return 0i64;
}


// --- Function: sub_14000D604 ---
__int64 __fastcall sub_14000D604(
        __int64 *a1,
        _BYTE *a2,
        unsigned __int64 a3,
        char *a4,
        rsize_t a5,
        int a6,
        char a7,
        int a8,
        int a9,
        __int64 a10)
{
  __int64 v11; // rcx
  int v13; // eax
  _BOOL8 v14; // r8
  int v15; // edx
  int v16; // er15
  _BYTE *v17; // rbx
  __int64 result; // rax
  int v19; // eax
  __int128 v21; // [rsp+40h] [rbp-18h] BYREF

  v11 = *a1;
  v21 = 0i64;
  v13 = sub_14001288C(v11, a6, 0, (int)&v21, a4, a5);
  v14 = (_DWORD)v21 == 45;
  v15 = a3 - v14;
  v16 = DWORD1(v21) - 1;
  v17 = &a2[v14];
  if ( a3 == -1i64 )
    v15 = -1;
  result = sub_1400122E0((_DWORD)v17, v15, a6, (unsigned int)&v21, v13, a9, a10);
  if ( (_DWORD)result )
  {
    *a2 = 0;
  }
  else
  {
    v19 = DWORD1(v21) - 1;
    if ( DWORD1(v21) - 1 < -4 || v19 >= a6 )
    {
      return sub_14000D1F0(a2, a3, a6, a7, a8, (__int64)&v21, 1u, a10);
    }
    else
    {
      if ( v16 < v19 )
      {
        while ( *v17++ )
          ;
        *(v17 - 2) = 0;
      }
      return sub_14000D4AC(a2, a3, a6, (__int64)&v21, 1, a10);
    }
  }
  return result;
}


// --- Function: sub_14000D758 ---
char __fastcall sub_14000D758(unsigned __int64 *a1, __int64 a2, __int16 a3, int a4)
{
  int v4; // er14
  unsigned __int64 v6; // rbx
  int v9; // eax
  unsigned __int64 v10; // r8
  unsigned __int64 v11; // rax
  char v12; // dl

  v4 = a3;
  v6 = (a2 & *a1 & 0xFFFFFFFFFFFFFi64) >> a3;
  if ( !a4 )
    return (unsigned __int16)v6 >= 8u;
  v9 = fegetround();
  switch ( v9 )
  {
    case 0:
      v10 = *a1;
      v11 = (a2 & *a1 & 0xFFFFFFFFFFFFFi64) >> v4;
      if ( (unsigned __int16)v11 > 8u )
        return 1;
      if ( (unsigned __int16)v11 >= 8u )
      {
        v12 = 1;
        if ( (v10 & ((1i64 << v4) - 1) & 0xFFFFFFFFFFFFFi64) == 0 )
        {
          if ( v4 == 48 )
            LOBYTE(v10) = (v10 & 0x7FF0000000000000i64) != 0;
          else
            v10 = (a2 & (v10 >> 4) & 0xFFFFFFFFFFFFi64) >> v4;
          return v10 & 1;
        }
        return v12;
      }
      return 0;
    case 512:
      return (_WORD)v6 && (*a1 & 0x8000000000000000ui64) == 0i64;
    case 256:
      return (_WORD)v6 && (*a1 & 0x8000000000000000ui64) != 0i64;
  }
  return 0;
}


// --- Function: sub_14000D870 ---
__int64 __fastcall sub_14000D870(
        __int64 *a1,
        char *a2,
        unsigned __int64 a3,
        char *a4,
        rsize_t a5,
        int a6,
        unsigned int a7,
        unsigned __int64 a8,
        int a9,
        __int64 a10)
{
  rsize_t v10; // r11
  char *v11; // r10
  bool v13; // si
  __int64 v14; // rdx
  unsigned int v15; // er8
  unsigned __int64 v16; // rcx
  unsigned __int64 v17; // rdx
  unsigned __int64 v18; // r8
  int v19; // edx
  unsigned int v20; // ebx

  v10 = a3;
  v11 = a2;
  if ( !a2 || !a3 || !a4 || !a5 )
  {
    *(_BYTE *)(a10 + 48) = 1;
    *(_DWORD *)(a10 + 44) = 22;
    sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, a10);
    return 22i64;
  }
  v13 = a6 == 65 || (unsigned int)(a6 - 69) <= 2;
  if ( (a8 & 8) != 0 || (v14 = *a1, (((unsigned __int64)*a1 >> 52) & 0x7FF) != 2047) )
  {
    v19 = (a8 >> 4) & 1 | 2;
    v20 = (a8 & 0x20) != 0 ? a9 : 0;
    if ( a6 != 65 )
    {
      switch ( a6 )
      {
        case 'E':
          return sub_14000D0F4(a1, v11, a3, a4, a5, a7, v13, v19, v20, a10);
        case 'F':
          return sub_14000D3D4(a1, v11, a3, a4, a5, a7, v20, a10);
        case 'G':
          return sub_14000D604(a1, v11, a3, a4, a5, a7, v13, v19, v20, a10);
      }
      if ( a6 != 97 )
      {
        if ( a6 != 101 )
        {
          if ( a6 != 102 )
            return sub_14000D604(a1, v11, a3, a4, a5, a7, v13, v19, v20, a10);
          return sub_14000D3D4(a1, v11, a3, a4, a5, a7, v20, a10);
        }
        return sub_14000D0F4(a1, v11, a3, a4, a5, a7, v13, v19, v20, a10);
      }
    }
    return sub_14000CD5C(a1, (__int64)v11, a3, (int)a4, a5, a7, v13, v19, v20, a10);
  }
  v15 = 12;
  if ( (v14 & 0xFFFFFFFFFFFFFi64) != 0 )
  {
    if ( v14 < 0 && (v14 & 0xFFFFFFFFFFFFFi64) == 0x8000000000000i64 )
      v16 = 12i64;
    else
      v16 = (-(__int64)((v14 & 0x8000000000000i64) != 0) & 0xFFFFFFFFFFFFFFFCui64) + 8;
  }
  else
  {
    v16 = 0i64;
  }
  v17 = (unsigned __int64)v14 >> 63;
  if ( v10 >= v17 + 4 )
  {
    v18 = -1i64;
    if ( (_BYTE)v17 )
    {
      *v11++ = 45;
      *v11 = 0;
      if ( v10 != -1i64 )
        --v10;
    }
    do
      ++v18;
    while ( *((_BYTE *)*(&off_14001D000 + 2 * !v13 + v16) + v18) );
    if ( strcpy_s(v11, v10, (const char *)*(&off_14001D000 + 2 * !v13 + v16 + (v10 <= v18))) )
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    return 0;
  }
  else
  {
    *v11 = 0;
  }
  return v15;
}


// --- Function: sub_14000DB58 ---
__int64 __fastcall sub_14000DB58(int *a1, _BYTE *a2, unsigned __int64 a3, unsigned __int16 a4, __int64 a5)
{
  unsigned int v5; // ebx
  __int64 v9; // rdi
  unsigned int v10; // esi
  __int64 v11; // rax
  int v12; // ecx
  int v13; // eax
  __int64 result; // rax
  int v15; // eax
  __int64 v16; // [rsp+68h] [rbp+10h] BYREF
  unsigned __int16 v17; // [rsp+78h] [rbp+20h] BYREF

  v17 = a4;
  v5 = 0;
  if ( !a2 && a3 )
  {
    if ( a1 )
      *a1 = 0;
    return 0i64;
  }
  if ( a1 )
    *a1 = -1;
  v9 = a5;
  if ( a3 > 0x7FFFFFFF )
  {
    v10 = 22;
LABEL_39:
    *(_DWORD *)(v9 + 44) = v10;
    *(_BYTE *)(v9 + 48) = 1;
    sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, v9);
    return v10;
  }
  if ( !*(_BYTE *)(a5 + 40) )
  {
    sub_140009260(a5);
    a4 = v17;
  }
  v11 = *(_QWORD *)(v9 + 24);
  v12 = *(_DWORD *)(v11 + 12);
  if ( v12 != 65001 )
  {
    if ( !*(_QWORD *)(v11 + 312) )
    {
      if ( a4 > 0xFFu )
      {
        if ( a2 && a3 )
          sub_140018800(a2, 0i64, a3);
        goto LABEL_23;
      }
      if ( !a2 )
      {
LABEL_27:
        if ( a1 )
          *a1 = 1;
        return 0i64;
      }
      if ( a3 )
      {
        *a2 = a4;
        goto LABEL_27;
      }
LABEL_38:
      v10 = 34;
      goto LABEL_39;
    }
    LODWORD(v16) = 0;
    v15 = sub_14000F8CC(v12, 0, (unsigned int)&v17, 1, (_DWORD)a2, a3, 0i64, (__int64)&v16);
    if ( v15 )
    {
      if ( !(_DWORD)v16 )
      {
        if ( a1 )
          *a1 = v15;
        return 0i64;
      }
    }
    else if ( GetLastError() == 122 )
    {
      if ( a2 && a3 )
        sub_140018800(a2, 0i64, a3);
      goto LABEL_38;
    }
LABEL_23:
    result = 42i64;
    *(_DWORD *)(v9 + 44) = 42;
    *(_BYTE *)(v9 + 48) = 1;
    return result;
  }
  v16 = 0i64;
  v13 = sub_140013BB8(a2, a4, &v16, v9);
  if ( a1 )
    *a1 = v13;
  if ( v13 <= 4 )
    return 0i64;
  if ( *(_BYTE *)(v9 + 48) )
    return *(unsigned int *)(v9 + 44);
  return v5;
}


// --- Function: sub_14000DD08 ---
__int64 __fastcall sub_14000DD08(_WORD *a1, unsigned __int8 *a2, unsigned __int64 a3, __int64 a4)
{
  __int64 v8; // rdx
  unsigned int v9; // er10
  __int64 result; // rax
  int v11; // er9

  if ( !a2 || !a3 )
  {
    qword_140027B18 = 0i64;
    return 0i64;
  }
  if ( !*a2 )
  {
    if ( a1 )
      *a1 = 0;
    return 0i64;
  }
  if ( !*(_BYTE *)(a4 + 40) )
    sub_140009260(a4);
  v8 = *(_QWORD *)(a4 + 24);
  v9 = *(_DWORD *)(v8 + 12);
  if ( v9 != 65001 )
  {
    if ( !*(_QWORD *)(v8 + 312) )
    {
      if ( a1 )
        *a1 = *a2;
      return 1i64;
    }
    if ( *(__int16 *)(*(_QWORD *)v8 + 2i64 * *a2) >= 0 )
    {
      if ( (unsigned int)sub_14000F83C(v9, 9i64, a2) )
        return 1i64;
    }
    else
    {
      v11 = *(_DWORD *)(v8 + 8);
      if ( v11 > 1 && (int)a3 >= v11 && (unsigned int)sub_14000F83C(v9, 9i64, a2)
        || a3 >= *(int *)(*(_QWORD *)(a4 + 24) + 8i64) && a2[1] )
      {
        return *(unsigned int *)(*(_QWORD *)(a4 + 24) + 8i64);
      }
    }
    *(_BYTE *)(a4 + 48) = 1;
    result = 0xFFFFFFFFi64;
    *(_DWORD *)(a4 + 44) = 42;
    return result;
  }
  result = sub_140013C5C((_DWORD)a1, (_DWORD)a2, a3, (unsigned int)&qword_140027B18, a4);
  if ( (int)result < 0 )
    return 0xFFFFFFFFi64;
  return result;
}


// --- Function: sub_14000DEB0 ---
bool __fastcall sub_14000DEB0(FILE *a1)
{
  int v2; // eax

  if ( a1 == _acrt_iob_func(2u) )
    return 1;
  if ( a1 != _acrt_iob_func(1u) )
    return 0;
  v2 = sub_14000C960((__int64)a1);
  return isatty(v2) != 0;
}


// --- Function: sub_14000DEFC ---
char __fastcall sub_14000DEFC(__int64 a1)
{
  LPVOID *v2; // rdi

  if ( !sub_14000DEB0((FILE *)a1) )
    return 0;
  if ( (FILE *)a1 == _acrt_iob_func(1u) )
  {
    v2 = &qword_140027B28;
  }
  else
  {
    if ( (FILE *)a1 != _acrt_iob_func(2u) )
      return 0;
    v2 = &qword_140027B30;
  }
  ++dword_140027390;
  if ( (*(_DWORD *)(a1 + 20) & 0x4C0) != 0 )
    return 0;
  _InterlockedOr((volatile signed __int32 *)(a1 + 20), 0x282u);
  if ( !*v2 )
  {
    *v2 = malloc_base(0x1000ui64);
    sub_14000BCE8(0i64);
  }
  if ( *v2 )
  {
    *(_QWORD *)(a1 + 8) = *v2;
    *(_QWORD *)a1 = *v2;
    *(_DWORD *)(a1 + 16) = 4096;
    *(_DWORD *)(a1 + 32) = 4096;
  }
  else
  {
    *(_DWORD *)(a1 + 16) = 2;
    *(_QWORD *)(a1 + 8) = a1 + 28;
    *(_QWORD *)a1 = a1 + 28;
    *(_DWORD *)(a1 + 32) = 2;
  }
  return 1;
}


// --- Function: sub_14000DFC4 ---
__int64 __fastcall sub_14000DFC4(char a1, __int64 a2, __int64 a3)
{
  __int64 result; // rax

  if ( a1 )
  {
    result = *(_DWORD *)(a2 + 20) >> 9;
    if ( (*(_DWORD *)(a2 + 20) & 0x200) != 0 )
    {
      result = sub_14000C540(a2, a3);
      _InterlockedAnd((volatile signed __int32 *)(a2 + 20), 0xFFFFFD7F);
      *(_DWORD *)(a2 + 32) = 0;
      *(_QWORD *)(a2 + 8) = 0i64;
      *(_QWORD *)a2 = 0i64;
    }
  }
  return result;
}


// --- Function: sub_14000E018 ---
__int64 __fastcall sub_14000E018(_BYTE *a1, __int64 a2, __int64 a3, unsigned int a4)
{
  void *v7; // rax
  __int64 result; // rax
  int v9; // eax
  __int64 v10; // rsi
  unsigned int LastError; // eax
  void *v12; // rax
  __int64 v13; // rdx
  int v14; // eax

  if ( !a1 )
  {
    if ( *(_BYTE *)(a2 + 40) )
    {
      sub_14000BCE8(*(LPVOID *)(a2 + 16));
      *(_BYTE *)(a2 + 40) = 0;
    }
    *(_QWORD *)(a2 + 16) = 0i64;
    *(_QWORD *)(a2 + 24) = 0i64;
    goto LABEL_5;
  }
  if ( *a1 )
  {
    v9 = sub_14000F83C(a4, 9i64, a1);
    v10 = v9;
    if ( v9 )
    {
      if ( (unsigned __int64)v9 > *(_QWORD *)(a2 + 24) )
      {
        if ( *(_BYTE *)(a2 + 40) )
        {
          sub_14000BCE8(*(LPVOID *)(a2 + 16));
          *(_BYTE *)(a2 + 40) = 0;
        }
        v12 = malloc_base(2 * v10);
        *(_QWORD *)(a2 + 16) = v12;
        v13 = 0i64;
        result = v12 == 0i64 ? 0xC : 0;
        if ( !(_DWORD)result )
          v13 = v10;
        *(_BYTE *)(a2 + 40) = (_DWORD)result == 0;
        *(_QWORD *)(a2 + 24) = v13;
        if ( (_DWORD)result )
          return result;
      }
      v14 = sub_14000F83C(a4, 9i64, a1);
      if ( v14 )
      {
        *(_QWORD *)(a2 + 32) = v14 - 1i64;
        return 0i64;
      }
    }
    LastError = GetLastError();
    sub_14000B40C(LastError);
    return (unsigned int)*errno();
  }
  if ( *(_QWORD *)(a2 + 24) )
    goto LABEL_11;
  if ( *(_BYTE *)(a2 + 40) )
  {
    sub_14000BCE8(*(LPVOID *)(a2 + 16));
    *(_BYTE *)(a2 + 40) = 0;
  }
  v7 = malloc_base(2ui64);
  *(_QWORD *)(a2 + 16) = v7;
  result = v7 == 0i64 ? 0xC : 0;
  *(_BYTE *)(a2 + 40) = (_DWORD)result == 0;
  *(_QWORD *)(a2 + 24) = (_DWORD)result == 0;
  if ( !(_DWORD)result )
  {
LABEL_11:
    **(_WORD **)(a2 + 16) = 0;
LABEL_5:
    *(_QWORD *)(a2 + 32) = 0i64;
    return 0i64;
  }
  return result;
}


// --- Function: sub_14000E194 ---
__int64 __fastcall sub_14000E194(_WORD *a1, __int64 a2, __int64 a3, int a4)
{
  int v6; // edi
  void *v7; // rax
  __int64 result; // rax
  int v9; // eax
  size_t v10; // rsi
  unsigned int LastError; // eax
  unsigned __int64 v12; // rdx
  void *v13; // rax
  int v14; // eax

  v6 = (int)a1;
  if ( !a1 )
  {
    if ( *(_BYTE *)(a2 + 40) )
    {
      sub_14000BCE8(*(LPVOID *)(a2 + 16));
      *(_BYTE *)(a2 + 40) = 0;
    }
    *(_QWORD *)(a2 + 16) = 0i64;
    *(_QWORD *)(a2 + 24) = 0i64;
    goto LABEL_5;
  }
  if ( *a1 )
  {
    v9 = sub_14000F8CC(a4, 0, (_DWORD)a1, -1, 0, 0, 0i64, 0i64);
    v10 = v9;
    if ( v9 )
    {
      v12 = *(_QWORD *)(a2 + 24);
      if ( v9 > v12 )
      {
        if ( *(_BYTE *)(a2 + 40) )
        {
          sub_14000BCE8(*(LPVOID *)(a2 + 16));
          *(_BYTE *)(a2 + 40) = 0;
        }
        v13 = malloc_base(v10);
        *(_QWORD *)(a2 + 16) = v13;
        v12 = 0i64;
        result = v13 == 0i64 ? 0xC : 0;
        if ( !(_DWORD)result )
          v12 = v10;
        *(_BYTE *)(a2 + 40) = (_DWORD)result == 0;
        *(_QWORD *)(a2 + 24) = v12;
        if ( (_DWORD)result )
          return result;
      }
      v14 = sub_14000F8CC(a4, 0, v6, -1, *(_QWORD *)(a2 + 16), v12, 0i64, 0i64);
      if ( v14 )
      {
        *(_QWORD *)(a2 + 32) = v14 - 1i64;
        return 0i64;
      }
    }
    LastError = GetLastError();
    sub_14000B40C(LastError);
    return (unsigned int)*errno();
  }
  if ( *(_QWORD *)(a2 + 24) )
    goto LABEL_11;
  if ( *(_BYTE *)(a2 + 40) )
  {
    sub_14000BCE8(*(LPVOID *)(a2 + 16));
    *(_BYTE *)(a2 + 40) = 0;
  }
  v7 = malloc_base(1ui64);
  *(_QWORD *)(a2 + 16) = v7;
  result = v7 == 0i64 ? 0xC : 0;
  *(_BYTE *)(a2 + 40) = (_DWORD)result == 0;
  *(_QWORD *)(a2 + 24) = (_DWORD)result == 0;
  if ( !(_DWORD)result )
  {
LABEL_11:
    **(_BYTE **)(a2 + 16) = 0;
LABEL_5:
    *(_QWORD *)(a2 + 32) = 0i64;
    return 0i64;
  }
  return result;
}


// --- Function: sub_14000E320 ---
__int64 __fastcall sub_14000E320(unsigned __int8 **a1, _QWORD *a2)
{
  unsigned __int8 **v3; // rbx
  unsigned __int8 *v5; // rax
  __int64 v6; // rax
  unsigned __int8 *v7; // rcx
  unsigned int v8; // esi
  LPVOID *v9; // rdi
  LPVOID *j; // rbx
  LPVOID *i; // rbx
  LPVOID *v12; // rsi
  unsigned __int64 v13; // rdx
  _QWORD *v14; // rax
  signed __int64 v15; // r14
  __int64 v16; // rcx
  _BYTE *v17; // rax
  _BYTE *v18; // rbx
  LPVOID *k; // rbx
  __int64 v20; // rcx
  LPVOID *v21; // r14
  __int64 v22; // r12
  _BYTE *v23; // r8
  __int64 v24; // r15
  __int64 v25; // r15
  LPVOID *m; // rbx
  LPVOID lpMem[2]; // [rsp+30h] [rbp-20h] BYREF
  __int64 v28; // [rsp+40h] [rbp-10h]
  __int64 v29; // [rsp+98h] [rbp+48h] BYREF
  unsigned __int64 v30; // [rsp+A0h] [rbp+50h]
  __int64 v31; // [rsp+A8h] [rbp+58h]

  v3 = a1;
  if ( a2 )
  {
    *a2 = 0i64;
    v5 = *a1;
    *(_OWORD *)lpMem = 0i64;
    v28 = 0i64;
    while ( v5 )
    {
      strcpy((char *)&v29, "*?");
      v6 = sub_140014690(v5, &v29);
      v7 = *v3;
      if ( v6 )
      {
        v8 = sub_14000E6E8(v7);
        if ( v8 )
        {
          v9 = (LPVOID *)lpMem[0];
          for ( i = (LPVOID *)lpMem[0]; i != lpMem[1]; ++i )
            sub_14000BCE8(*i);
          goto LABEL_24;
        }
      }
      else
      {
        v8 = sub_14000E564(v7, 0i64, 0i64, lpMem);
        if ( v8 )
        {
          v9 = (LPVOID *)lpMem[0];
          for ( j = (LPVOID *)lpMem[0]; j != lpMem[1]; ++j )
            sub_14000BCE8(*j);
LABEL_24:
          sub_14000BCE8(v9);
          return v8;
        }
      }
      v5 = *++v3;
    }
    v9 = (LPVOID *)lpMem[0];
    v12 = (LPVOID *)lpMem[1];
    v13 = 0i64;
    v30 = 0i64;
    v14 = lpMem[0];
    v15 = ((lpMem[1] - lpMem[0]) >> 3) + 1;
    if ( lpMem[0] != lpMem[1] )
    {
      do
      {
        v16 = -1i64;
        do
          ++v16;
        while ( *(_BYTE *)(*v14 + v16) );
        ++v14;
        v13 += v16 + 1;
      }
      while ( v14 != lpMem[1] );
      v30 = v13;
    }
    v17 = sub_1400098B0(((lpMem[1] - lpMem[0]) >> 3) + 1, v13, 1ui64);
    v18 = v17;
    if ( !v17 )
    {
      sub_14000BCE8(0i64);
      for ( k = v9; k != v12; ++k )
        sub_14000BCE8(*k);
      v8 = -1;
      goto LABEL_24;
    }
    v20 = (__int64)&v17[8 * v15];
    v21 = v9;
    v31 = v20;
    v22 = v20;
    if ( v9 != v12 )
    {
      v29 = v17 - (_BYTE *)v9;
      do
      {
        v23 = *v21;
        v24 = -1i64;
        do
          ++v24;
        while ( v23[v24] );
        v25 = v24 + 1;
        if ( (unsigned int)sub_140014500(v22, v30 + v20 - v22, v23, v25) )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        v20 = v31;
        *(LPVOID *)((char *)v21 + v29) = (LPVOID)v22;
        v22 += v25;
        ++v21;
      }
      while ( v21 != v12 );
    }
    *a2 = v18;
    sub_14000BCE8(0i64);
    for ( m = v9; m != v12; ++m )
      sub_14000BCE8(*m);
    sub_14000BCE8(v9);
    return 0i64;
  }
  else
  {
    *errno() = 22;
    invalid_parameter_noinfo();
    return 22i64;
  }
}


// --- Function: sub_14000E564 ---
__int64 __fastcall sub_14000E564(__int64 a1, __int64 a2, __int64 a3, void **a4)
{
  __int64 v4; // rbp
  unsigned int v6; // edi
  unsigned __int64 v10; // rbp
  size_t v12; // r15
  char *v13; // rax
  char *v14; // rbx
  char *v15; // r14
  char *v16; // rax
  unsigned __int64 v17; // r14
  char *v18; // rax

  v4 = -1i64;
  v6 = 0;
  do
    ++v4;
  while ( *(_BYTE *)(a1 + v4) );
  v10 = v4 + 1;
  if ( v10 > ~a3 )
    return 12i64;
  v12 = v10 + a3 + 1;
  v13 = (char *)calloc_base(v12, 1ui64);
  v14 = v13;
  if ( a3 && (unsigned int)sub_140014500(v13, v12, a2, a3) || (unsigned int)sub_140014500(&v14[a3], v12 - a3, a1, v10) )
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  v15 = (char *)a4[2];
  if ( a4[1] != v15 )
    goto LABEL_17;
  if ( *a4 )
  {
    v17 = (v15 - (_BYTE *)*a4) >> 3;
    if ( v17 <= 0x7FFFFFFFFFFFFFFFi64 )
    {
      v18 = (char *)recalloc_base(*a4, 2 * v17, 8ui64);
      if ( v18 )
      {
        *a4 = v18;
        a4[1] = &v18[8 * v17];
        a4[2] = &v18[16 * v17];
        sub_14000BCE8(0i64);
        goto LABEL_17;
      }
      sub_14000BCE8(0i64);
    }
  }
  else
  {
    *a4 = calloc_base(4ui64, 8ui64);
    sub_14000BCE8(0i64);
    v16 = (char *)*a4;
    if ( *a4 )
    {
      a4[1] = v16;
      a4[2] = v16 + 32;
LABEL_17:
      *(_QWORD *)a4[1] = v14;
      a4[1] = (char *)a4[1] + 8;
      goto LABEL_18;
    }
  }
  v6 = 12;
  sub_14000BCE8(v14);
LABEL_18:
  sub_14000BCE8(0i64);
  return v6;
}


// --- Function: sub_14000E6E8 ---
__int64 __fastcall sub_14000E6E8(unsigned __int8 *Start, unsigned __int8 *a2, __int64 a3)
{
  __int64 i; // rbx
  unsigned __int8 v6; // al
  unsigned __int8 v8; // r8
  char v9; // al
  __int64 v10; // r13
  unsigned int v11; // er9
  int v12; // eax
  const WCHAR *v13; // rcx
  HANDLE FirstFile; // rbx
  unsigned int v15; // ebx
  __int64 v16; // rsi
  int v17; // er9
  int v18; // eax
  void *v19; // r14
  _BYTE *v20; // rcx
  char v21; // al
  unsigned int v22; // er13
  __int64 v23; // rdx
  char v24[8]; // [rsp+30h] [rbp-D0h] BYREF
  __int64 v25; // [rsp+38h] [rbp-C8h]
  __int64 v26[2]; // [rsp+40h] [rbp-C0h] BYREF
  LPVOID lpMem; // [rsp+50h] [rbp-B0h]
  __int64 v28; // [rsp+58h] [rbp-A8h]
  __int64 v29; // [rsp+60h] [rbp-A0h]
  char v30; // [rsp+68h] [rbp-98h]
  __int64 v31[3]; // [rsp+70h] [rbp-90h] BYREF
  char v32; // [rsp+88h] [rbp-78h]
  __int64 v33[3]; // [rsp+90h] [rbp-70h] BYREF
  char v34; // [rsp+A8h] [rbp-58h]
  __int64 v35[2]; // [rsp+B0h] [rbp-50h] BYREF
  LPVOID v36; // [rsp+C0h] [rbp-40h]
  __int64 v37; // [rsp+C8h] [rbp-38h]
  __int64 v38; // [rsp+D0h] [rbp-30h]
  char v39; // [rsp+D8h] [rbp-28h]
  struct _WIN32_FIND_DATAW FindFileData; // [rsp+E0h] [rbp-20h] BYREF

  for ( i = 0x200000000801i64; a2 != Start; a2 = mbsdec(Start, a2) )
  {
    v6 = *a2 - 47;
    if ( v6 <= 0x2Du && _bittest64(&i, (char)v6) )
      break;
  }
  if ( *a2 == 58 && a2 != Start + 1 )
    return sub_14000E564((__int64)Start, 0i64, 0i64, (void **)a3);
  v8 = *a2 - 47;
  if ( v8 > 0x2Du || (v9 = 1, !_bittest64(&i, (char)v8)) )
    v9 = 0;
  v26[0] = 0i64;
  v26[1] = 0i64;
  lpMem = 0i64;
  v28 = 0i64;
  v29 = 0i64;
  v10 = (a2 - Start + 1) & -(__int64)(v9 != 0);
  v30 = 0;
  v25 = v10;
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)v31, 0i64);
  if ( *(_DWORD *)(v31[1] + 12) == 65001 )
  {
    if ( v32 )
      *(_DWORD *)(v31[0] + 936) &= ~2u;
    v11 = 65001;
  }
  else if ( (unsigned int)sub_14000BF38() )
  {
    if ( v32 )
      *(_DWORD *)(v31[0] + 936) &= ~2u;
    v11 = 0;
  }
  else
  {
    if ( v32 )
      *(_DWORD *)(v31[0] + 936) &= ~2u;
    v11 = 1;
  }
  v12 = sub_14000E018(Start, (__int64)v26, (__int64)v24, v11);
  v13 = (const WCHAR *)lpMem;
  if ( v12 )
    v13 = 0i64;
  FirstFile = FindFirstFileExW(v13, FindExInfoStandard, &FindFileData, FindExSearchNameMatch, 0i64, 0);
  if ( FirstFile == (HANDLE)-1i64 )
  {
    v15 = sub_14000E564((__int64)Start, 0i64, 0i64, (void **)a3);
    if ( v30 )
      sub_14000BCE8(lpMem);
    return v15;
  }
  v16 = (__int64)(*(_QWORD *)(a3 + 8) - *(_QWORD *)a3) >> 3;
  while ( 1 )
  {
    v35[0] = 0i64;
    v35[1] = 0i64;
    v36 = 0i64;
    v37 = 0i64;
    v38 = 0i64;
    v39 = 0;
    _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)v33, 0i64);
    if ( *(_DWORD *)(v33[1] + 12) == 65001 )
    {
      if ( v34 )
        *(_DWORD *)(v33[0] + 936) &= ~2u;
      v17 = 65001;
    }
    else if ( (unsigned int)sub_14000BF38() )
    {
      if ( v34 )
        *(_DWORD *)(v33[0] + 936) &= ~2u;
      v17 = 0;
    }
    else
    {
      if ( v34 )
        *(_DWORD *)(v33[0] + 936) &= ~2u;
      v17 = 1;
    }
    v18 = sub_14000E194(FindFileData.cFileName, (__int64)v35, (__int64)v24, v17);
    v19 = v36;
    v20 = v36;
    if ( v18 )
      v20 = 0i64;
    if ( *v20 == 46 )
    {
      v21 = v20[1];
      if ( !v21 || v21 == 46 && !v20[2] )
      {
        if ( v39 )
          sub_14000BCE8(v36);
        goto LABEL_52;
      }
    }
    v22 = sub_14000E564((__int64)v20, (__int64)Start, v10, (void **)a3);
    if ( v22 )
      break;
    if ( v39 )
      sub_14000BCE8(v19);
    v10 = v25;
LABEL_52:
    if ( !FindNextFileW(FirstFile, &FindFileData) )
    {
      v23 = (__int64)(*(_QWORD *)(a3 + 8) - *(_QWORD *)a3) >> 3;
      if ( v16 != v23 )
        qsort((void *)(*(_QWORD *)a3 + 8 * v16), v23 - v16, 8ui64, CompareFunction);
      FindClose(FirstFile);
      if ( v30 )
        sub_14000BCE8(lpMem);
      return 0i64;
    }
  }
  if ( v39 )
    sub_14000BCE8(v19);
  FindClose(FirstFile);
  if ( v30 )
    sub_14000BCE8(lpMem);
  return v22;
}


// --- Function: sub_14000EA38 ---
// attributes: thunk
__int64 __fastcall sub_14000EA38(unsigned __int8 **a1, _QWORD *a2)
{
  return sub_14000E320(a1, a2);
}


// --- Function: sub_14000EA40 ---
__int64 __fastcall sub_14000EA40(_WORD *a1, __int64 a2, __int64 a3, int a4)
{
  int v6; // edi
  __int64 result; // rax
  int v8; // eax
  unsigned int LastError; // eax
  unsigned __int64 v10; // rcx
  int v11; // eax

  v6 = (int)a1;
  if ( !a1 )
  {
    if ( *(_BYTE *)(a2 + 40) )
      *(_BYTE *)(a2 + 40) = 0;
    *(_QWORD *)(a2 + 16) = 0i64;
    *(_QWORD *)(a2 + 24) = 0i64;
    goto LABEL_5;
  }
  if ( *a1 )
  {
    v8 = sub_14000F8CC(a4, 0, (_DWORD)a1, -1, 0, 0, 0i64, 0i64);
    if ( v8 )
    {
      v10 = *(_QWORD *)(a2 + 24);
      if ( v8 > v10 )
      {
        if ( *(_BYTE *)(a2 + 40) )
          *(_BYTE *)(a2 + 40) = 0;
        goto LABEL_10;
      }
      v11 = sub_14000F8CC(a4, 0, v6, -1, *(_QWORD *)(a2 + 16), v10, 0i64, 0i64);
      if ( v11 )
      {
        *(_QWORD *)(a2 + 32) = v11 - 1i64;
        return 0i64;
      }
    }
    LastError = GetLastError();
    sub_14000B40C(LastError);
    return (unsigned int)*errno();
  }
  if ( !*(_QWORD *)(a2 + 24) )
  {
    if ( *(_BYTE *)(a2 + 40) )
      *(_BYTE *)(a2 + 40) = 0;
LABEL_10:
    *errno() = 34;
    result = 34i64;
    *(_BYTE *)(a2 + 40) = 0;
    *(_QWORD *)(a2 + 24) = 0i64;
    return result;
  }
  **(_BYTE **)(a2 + 16) = 0;
LABEL_5:
  *(_QWORD *)(a2 + 32) = 0i64;
  return 0i64;
}


// --- Function: sub_14000EB5C ---
__int64 __fastcall sub_14000EB5C(HMODULE a1, __int64 a2, unsigned int a3)
{
  __int64 v3; // rdi
  unsigned int LastError; // eax
  int v7; // er9
  char v8[8]; // [rsp+20h] [rbp-E0h] BYREF
  __int64 v9[3]; // [rsp+28h] [rbp-D8h] BYREF
  char v10; // [rsp+40h] [rbp-C0h]
  __int64 v11[4]; // [rsp+48h] [rbp-B8h] BYREF
  __int64 v12; // [rsp+68h] [rbp-98h]
  char v13; // [rsp+70h] [rbp-90h]
  WCHAR Filename[264]; // [rsp+80h] [rbp-80h] BYREF

  v3 = a3;
  if ( GetModuleFileNameW(a1, Filename, 0x105u) )
  {
    v12 = 0i64;
    v11[0] = a2;
    v11[1] = v3;
    v11[3] = v3;
    v11[2] = a2;
    v13 = 0;
    _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)v9, 0i64);
    v7 = 65001;
    if ( *(_DWORD *)(v9[1] + 12) == 65001 )
    {
      if ( v10 )
        *(_DWORD *)(v9[0] + 936) &= ~2u;
    }
    else if ( (unsigned int)sub_14000BF38() )
    {
      if ( v10 )
        *(_DWORD *)(v9[0] + 936) &= ~2u;
      v7 = 0;
    }
    else
    {
      if ( v10 )
        *(_DWORD *)(v9[0] + 936) &= ~2u;
      v7 = 1;
    }
    sub_14000EA40(Filename, (__int64)v11, (__int64)v8, v7);
    return (unsigned int)v12;
  }
  else
  {
    LastError = GetLastError();
    sub_14000B40C(LastError);
    return 0i64;
  }
}


// --- Function: sub_14000EC80 ---
__int64 __fastcall sub_14000EC80(__int64 a1, unsigned int *a2, volatile signed __int32 ****a3, unsigned int *a4)
{
  _OWORD *v6; // rax
  _OWORD *v7; // rcx
  __int64 v8; // r8
  __int64 v9; // r9
  _OWORD *v10; // rax
  _OWORD *v11; // rcx
  LPVOID *v12; // rcx

  sub_14000FF4C(*a2);
  v6 = (**a3)[17] + 6;
  v7 = (_OWORD *)qword_140027B38;
  if ( !qword_140027B38 )
    goto LABEL_7;
  if ( (**a3)[17] == (volatile signed __int32 *)-24i64 )
  {
    sub_140018800(qword_140027B38, 0i64, 257i64);
LABEL_7:
    *errno() = 22;
    invalid_parameter_noinfo();
    v8 = 2i64;
    goto LABEL_8;
  }
  v8 = 2i64;
  v9 = 2i64;
  do
  {
    *v7 = *v6;
    v7[1] = v6[1];
    v7[2] = v6[2];
    v7[3] = v6[3];
    v7[4] = v6[4];
    v7[5] = v6[5];
    v7[6] = v6[6];
    v7 += 8;
    *(v7 - 1) = v6[7];
    v6 += 8;
    --v9;
  }
  while ( v9 );
  *(_BYTE *)v7 = *(_BYTE *)v6;
LABEL_8:
  v10 = (_OWORD *)((char *)(**a3)[17] + 281);
  v11 = (_OWORD *)qword_140027B40;
  if ( !qword_140027B40 )
  {
LABEL_13:
    *errno() = 22;
    invalid_parameter_noinfo();
    goto LABEL_14;
  }
  if ( (**a3)[17] == (volatile signed __int32 *)-281i64 )
  {
    sub_140018800(qword_140027B40, 0i64, 256i64);
    goto LABEL_13;
  }
  do
  {
    *v11 = *v10;
    v11[1] = v10[1];
    v11[2] = v10[2];
    v11[3] = v10[3];
    v11[4] = v10[4];
    v11[5] = v10[5];
    v11[6] = v10[6];
    v11 += 8;
    *(v11 - 1) = v10[7];
    v10 += 8;
    --v8;
  }
  while ( v8 );
LABEL_14:
  if ( _InterlockedExchangeAdd(**a3[1], 0xFFFFFFFF) == 1 )
  {
    v12 = (LPVOID *)*a3[1];
    if ( *v12 != &unk_1400263B0 )
      sub_14000BCE8(*v12);
  }
  **a3[1] = (**a3)[17];
  _InterlockedIncrement((**a3)[17]);
  return sub_14000FFA0(*a4);
}


// --- Function: sub_14000EED0 ---
char __fastcall sub_14000EED0(__int64 a1)
{
  __int64 v2; // rdx
  _WORD *v3; // rdi
  __int64 i; // rcx
  __int64 j; // rdi
  char *v6; // rcx
  __int64 v7; // rbx
  char *v8; // rcx
  char result; // al

  sub_140018800(a1 + 24, 0i64, 257i64);
  v2 = 0i64;
  v3 = (_WORD *)(a1 + 12);
  *(_QWORD *)(a1 + 4) = 0i64;
  *(_QWORD *)(a1 + 544) = 0i64;
  for ( i = 6i64; i; --i )
    *v3++ = 0;
  for ( j = 0i64; j < 257; ++j )
  {
    v6 = (char *)&unk_1400263B0 + j;
    v6[a1 - (_QWORD)&unk_1400263C8 + 48] = v6[24];
  }
  v7 = a1 - (_QWORD)&unk_1400264C9;
  do
  {
    v8 = (char *)&unk_1400263B0 + v2++;
    result = v8[281];
    v8[v7 + 562] = result;
  }
  while ( v2 < 256 );
  return result;
}


// --- Function: sub_14000F150 ---
__int64 sub_14000F150(int a1, char a2, ...)
{
  unsigned int SystemCP; // edi
  _DWORD *v6; // rbx
  char *v7; // rcx
  __int64 v8; // rdx
  __int64 v9; // r8
  _OWORD *v10; // rax
  __int128 v11; // xmm1
  __int128 v12; // xmm0
  __int128 v13; // xmm1
  __int128 v14; // xmm0
  __int128 v15; // xmm1
  __int128 v16; // xmm0
  __int128 v17; // xmm1
  __int128 v18; // xmm0
  __int128 v19; // xmm1
  __int64 v20; // rax
  _OWORD *v21; // rcx
  char *v22; // rax
  __int128 v23; // xmm1
  __int128 v24; // xmm0
  __int128 v25; // xmm1
  __int128 v26; // xmm0
  __int128 v27; // xmm1
  __int128 v28; // xmm0
  __int128 v29; // xmm1
  __int128 v30; // xmm0
  __int128 v31; // xmm1
  __int64 v32; // rax
  unsigned int v33; // esi
  void *v34; // rcx
  int v35; // [rsp+28h] [rbp-E0h] BYREF
  unsigned int v36; // [rsp+2Ch] [rbp-DCh] BYREF
  __int64 v37; // [rsp+30h] [rbp-D8h] BYREF
  volatile signed __int32 ***v38[2]; // [rsp+38h] [rbp-D0h] BYREF
  char v39[560]; // [rsp+48h] [rbp-C0h] BYREF
  struct __acrt_ptd *v40; // [rsp+2A8h] [rbp+1A0h] BYREF
  va_list va; // [rsp+2A8h] [rbp+1A0h]
  struct __crt_multibyte_data **v42; // [rsp+2B0h] [rbp+1A8h] BYREF
  va_list va1; // [rsp+2B0h] [rbp+1A8h]
  va_list va2; // [rsp+2B8h] [rbp+1B0h] BYREF

  va_start(va2, a2);
  va_start(va1, a2);
  va_start(va, a2);
  v40 = va_arg(va1, struct __acrt_ptd *);
  va_copy(va2, va1);
  v42 = va_arg(va2, struct __crt_multibyte_data **);
  update_thread_multibyte_data_internal(v40, v42);
  SystemCP = getSystemCP(a1);
  if ( SystemCP == *(_DWORD *)(*((_QWORD *)v40 + 17) + 4i64) )
    return 0i64;
  v6 = malloc_base(0x228ui64);
  if ( v6 )
  {
    v7 = v39;
    v8 = 4i64;
    v9 = 4i64;
    v10 = (_OWORD *)*((_QWORD *)v40 + 17);
    do
    {
      v11 = v10[1];
      *(_OWORD *)v7 = *v10;
      v12 = v10[2];
      *((_OWORD *)v7 + 1) = v11;
      v13 = v10[3];
      *((_OWORD *)v7 + 2) = v12;
      v14 = v10[4];
      *((_OWORD *)v7 + 3) = v13;
      v15 = v10[5];
      *((_OWORD *)v7 + 4) = v14;
      v16 = v10[6];
      *((_OWORD *)v7 + 5) = v15;
      v17 = v10[7];
      v10 += 8;
      *((_OWORD *)v7 + 6) = v16;
      v7 += 128;
      *((_OWORD *)v7 - 1) = v17;
      --v9;
    }
    while ( v9 );
    v18 = *v10;
    v19 = v10[1];
    v20 = *((_QWORD *)v10 + 4);
    *(_OWORD *)v7 = v18;
    *((_OWORD *)v7 + 1) = v19;
    *((_QWORD *)v7 + 4) = v20;
    v21 = v6;
    v22 = v39;
    do
    {
      v23 = *((_OWORD *)v22 + 1);
      *v21 = *(_OWORD *)v22;
      v24 = *((_OWORD *)v22 + 2);
      v21[1] = v23;
      v25 = *((_OWORD *)v22 + 3);
      v21[2] = v24;
      v26 = *((_OWORD *)v22 + 4);
      v21[3] = v25;
      v27 = *((_OWORD *)v22 + 5);
      v21[4] = v26;
      v28 = *((_OWORD *)v22 + 6);
      v21[5] = v27;
      v29 = *((_OWORD *)v22 + 7);
      v22 += 128;
      v21[6] = v28;
      v21 += 8;
      *(v21 - 1) = v29;
      --v8;
    }
    while ( v8 );
    v30 = *(_OWORD *)v22;
    v31 = *((_OWORD *)v22 + 1);
    v32 = *((_QWORD *)v22 + 4);
    *v21 = v30;
    v21[1] = v31;
    *((_QWORD *)v21 + 4) = v32;
    *v6 = 0;
    v33 = sub_14000F4F4(SystemCP, v6, 0i64, 128i64);
    if ( v33 == -1 )
    {
      *errno() = 22;
      sub_14000BCE8(v6);
      return 0xFFFFFFFFi64;
    }
    else
    {
      if ( !a2 )
        _acrt_set_locale_changed();
      if ( _InterlockedExchangeAdd(*((volatile signed __int32 **)v40 + 17), 0xFFFFFFFF) == 1 )
      {
        v34 = (void *)*((_QWORD *)v40 + 17);
        if ( v34 != &unk_1400263B0 )
          sub_14000BCE8(v34);
      }
      *v6 = 1;
      *((_QWORD *)v40 + 17) = v6;
      if ( (*((_DWORD *)v40 + 234) & dword_140026990) == 0 )
      {
        va_copy((va_list)v38, va);
        va_copy((va_list)&v38[1], va1);
        v36 = 5;
        LODWORD(v37) = 5;
        sub_14000EC80((__int64)&v35, (unsigned int *)&v37, v38, &v36);
        if ( a2 )
          off_140026340 = *v42;
      }
      sub_14000BCE8(0i64);
      return v33;
    }
  }
  else
  {
    sub_14000BCE8(0i64);
    return 0xFFFFFFFFi64;
  }
}


// --- Function: sub_14000F4D8 ---
struct __crt_multibyte_data *sub_14000F4D8()
{
  struct __acrt_ptd *v0; // rax

  v0 = internal_getptd_noexit();
  return update_thread_multibyte_data_internal(v0, &qword_140027B48);
}


// --- Function: sub_14000F4F4 ---
__int64 __fastcall sub_14000F4F4(int a1, __int64 a2)
{
  const wchar_t *v3; // rbx
  UINT SystemCP; // edi
  unsigned int v5; // er14
  _DWORD *v6; // rax
  int v7; // ebp
  _WORD *v8; // rdi
  __int64 j; // rcx
  bool v10; // zf
  BYTE *i; // rcx
  unsigned int v12; // eax
  unsigned int v13; // edx
  __int64 v14; // rdi
  __int64 v15; // rdx
  _BYTE *v16; // rax
  __int64 v17; // rcx
  const wchar_t *v18; // rax
  __int64 v20; // rax
  _BYTE *v21; // r11
  __int64 v22; // r14
  char *v23; // r9
  unsigned __int8 *v24; // rdx
  unsigned int v25; // er8
  __int64 v26; // r10
  UINT v27; // edi
  UINT v28; // edi
  UINT v29; // edi
  __int16 *v30; // rdi
  _WORD *v31; // rdx
  __int64 v32; // rcx
  __int16 v33; // ax
  struct _cpinfo CPInfo; // [rsp+20h] [rbp-48h] BYREF

  v3 = 0i64;
  SystemCP = getSystemCP(a1);
  if ( !SystemCP )
  {
LABEL_57:
    sub_14000EED0(a2);
    return 0i64;
  }
  v5 = 0;
  v6 = &unk_140026800;
  v7 = 1;
  do
  {
    if ( *v6 == SystemCP )
    {
      sub_140018800(a2 + 24, 0i64, 257i64);
      v20 = v5;
      v21 = &unk_1400267F0;
      v22 = 4i64;
      v23 = (char *)&unk_140026800 + 48 * v20 + 16;
      do
      {
        v24 = (unsigned __int8 *)v23;
        if ( *v23 )
        {
          do
          {
            if ( !v24[1] )
              break;
            v25 = *v24;
            if ( v25 <= v24[1] )
            {
              v26 = v25 + 1;
              do
              {
                if ( (unsigned int)v26 >= 0x101 )
                  break;
                ++v25;
                *(_BYTE *)(v26 + a2 + 24) |= *v21;
                v26 = (unsigned int)(v26 + 1);
              }
              while ( v25 <= v24[1] );
            }
            v24 += 2;
          }
          while ( *v24 );
        }
        v23 += 8;
        ++v21;
        --v22;
      }
      while ( v22 );
      *(_DWORD *)(a2 + 4) = SystemCP;
      *(_DWORD *)(a2 + 8) = 1;
      v27 = SystemCP - 932;
      if ( v27 )
      {
        v28 = v27 - 4;
        if ( v28 )
        {
          v29 = v28 - 13;
          if ( v29 )
          {
            if ( v29 == 1 )
              v3 = L"zh-TW";
          }
          else
          {
            v3 = L"ko-KR";
          }
        }
        else
        {
          v3 = L"zh-CN";
        }
      }
      else
      {
        v3 = L"ja-JP";
      }
      *(_QWORD *)(a2 + 544) = v3;
      v30 = (__int16 *)((char *)&unk_140026800 + 48 * v20 + 4);
      v31 = (_WORD *)(a2 + 12);
      v32 = 6i64;
      do
      {
        v33 = *v30++;
        *v31++ = v33;
        --v32;
      }
      while ( v32 );
      goto LABEL_56;
    }
    ++v5;
    v6 += 12;
  }
  while ( v5 < 5 );
  if ( SystemCP == 65000 || !IsValidCodePage((unsigned __int16)SystemCP) )
    return 0xFFFFFFFFi64;
  if ( SystemCP == 65001 )
  {
    *(_QWORD *)(a2 + 4) = 65001i64;
    *(_QWORD *)(a2 + 544) = 0i64;
    *(_DWORD *)(a2 + 24) = 0;
    *(_WORD *)(a2 + 28) = 0;
    goto LABEL_9;
  }
  if ( !GetCPInfo(SystemCP, &CPInfo) )
  {
    if ( dword_140027B50 )
      goto LABEL_57;
    return 0xFFFFFFFFi64;
  }
  sub_140018800(a2 + 24, 0i64, 257i64);
  v10 = CPInfo.MaxCharSize == 2;
  *(_DWORD *)(a2 + 4) = SystemCP;
  *(_QWORD *)(a2 + 544) = 0i64;
  if ( v10 )
  {
    for ( i = CPInfo.LeadByte; *i; i += 2 )
    {
      if ( !i[1] )
        break;
      v12 = i[1];
      v13 = *i;
      if ( v13 <= v12 )
      {
        v14 = v13 + 1;
        v15 = v12 - v13 + 1;
        do
        {
          *(_BYTE *)(v14 + a2 + 24) |= 4u;
          v14 = (unsigned int)(v14 + 1);
          --v15;
        }
        while ( v15 );
      }
    }
    v16 = (_BYTE *)(a2 + 26);
    v17 = 254i64;
    do
    {
      *v16++ |= 8u;
      --v17;
    }
    while ( v17 );
    switch ( *(_DWORD *)(a2 + 4) )
    {
      case 0x3A4:
        v18 = L"ja-JP";
        break;
      case 0x3A8:
        v18 = L"zh-CN";
        break;
      case 0x3B5:
        v18 = L"ko-KR";
        break;
      case 0x3B6:
        v18 = L"zh-TW";
        break;
      default:
        v18 = 0i64;
        break;
    }
    *(_QWORD *)(a2 + 544) = v18;
  }
  else
  {
    v7 = 0;
  }
  *(_DWORD *)(a2 + 8) = v7;
LABEL_9:
  v8 = (_WORD *)(a2 + 12);
  for ( j = 6i64; j; --j )
    *v8++ = 0;
LABEL_56:
  setSBUpLow((struct __crt_multibyte_data *)a2);
  return 0i64;
}


// --- Function: sub_14000F83C ---
int __fastcall sub_14000F83C(UINT a1, char a2, const CHAR *a3, int a4, WCHAR *a5, int a6)
{
  bool v6; // zf

  if ( a1 > 0xDEAC )
  {
    if ( a1 == 57005
      || a1 == 57006
      || a1 == 57007
      || a1 == 57008
      || a1 == 57009
      || a1 == 57010
      || a1 == 57011
      || a1 == 65000 )
    {
      goto LABEL_15;
    }
    if ( a1 != 65001 )
      return MultiByteToWideChar(a1, a2, a3, a4, a5, a6);
    goto LABEL_26;
  }
  if ( a1 == 57004 )
    goto LABEL_15;
  if ( a1 > 0xC433 )
  {
    if ( a1 == 50229 )
      goto LABEL_15;
    if ( a1 != 54936 )
    {
      if ( a1 != 57002 )
      {
        v6 = a1 == 57003;
        goto LABEL_14;
      }
LABEL_15:
      a2 = 0;
      return MultiByteToWideChar(a1, a2, a3, a4, a5, a6);
    }
LABEL_26:
    a2 &= 8u;
    return MultiByteToWideChar(a1, a2, a3, a4, a5, a6);
  }
  if ( a1 == 50227 || a1 == 42 || a1 == 50220 || a1 == 50221 || a1 == 50222 )
    goto LABEL_15;
  v6 = a1 == 50225;
LABEL_14:
  if ( v6 )
    goto LABEL_15;
  return MultiByteToWideChar(a1, a2, a3, a4, a5, a6);
}


// --- Function: sub_14000F8CC ---
int __fastcall sub_14000F8CC(UINT a1, int a2, const WCHAR *a3, int a4, CHAR *a5, int a6, const CHAR *a7, BOOL *a8)
{
  bool v10; // zf
  bool v11; // zf
  UINT v12; // eax
  unsigned int v13; // edx
  BOOL *v15; // r8

  if ( a1 > 0xDEAC )
  {
    if ( a1 == 57005 || a1 == 57006 || a1 == 57007 || a1 == 57008 || a1 == 57009 || a1 == 57010 || a1 == 57011 )
      goto LABEL_25;
    v12 = a1 - 65000;
    v11 = a1 == 65000;
LABEL_21:
    if ( v11 )
      goto LABEL_25;
    v10 = v12 == 1;
    goto LABEL_23;
  }
  if ( a1 == 57004 )
    goto LABEL_25;
  if ( a1 > 0xC433 )
  {
    if ( a1 == 50229 || a1 == 54936 )
      goto LABEL_25;
    v12 = a1 - 57002;
    v11 = a1 == 57002;
    goto LABEL_21;
  }
  if ( a1 == 50227 || a1 == 42 || a1 == 50220 || a1 == 50221 || a1 == 50222 )
    goto LABEL_25;
  v10 = a1 == 50225;
LABEL_23:
  if ( !v10 )
  {
    v13 = a2 & 0xFFFFFF7F;
    goto LABEL_26;
  }
LABEL_25:
  v13 = 0;
LABEL_26:
  v15 = a8;
  if ( a1 - 65000 <= 1 )
    v15 = 0i64;
  if ( a1 - 65000 <= 1 )
  {
    a7 = 0i64;
    if ( a8 )
      *a8 = 0;
  }
  return WideCharToMultiByte(a1, v13, a3, a4, a5, a6, a7, v15);
}


// --- Function: sub_14000F9AC ---
CHAR *sub_14000F9AC()
{
  LPWCH EnvironmentStringsW; // rax
  CHAR *v1; // rsi
  WCHAR *v2; // rbx
  char *v4; // rbp
  __int64 v5; // rax
  __int64 v6; // rbp
  int v7; // eax
  int v8; // er14
  CHAR *v9; // rax
  CHAR *v10; // rdi

  EnvironmentStringsW = GetEnvironmentStringsW();
  v1 = 0i64;
  v2 = EnvironmentStringsW;
  if ( !EnvironmentStringsW )
    return 0i64;
  v4 = (char *)EnvironmentStringsW;
  if ( *EnvironmentStringsW )
  {
    do
    {
      v5 = -1i64;
      do
        ++v5;
      while ( *(_WORD *)&v4[2 * v5] );
      v4 += 2 * v5 + 2;
    }
    while ( *(_WORD *)v4 );
  }
  v6 = (v4 - (char *)v2 + 2) >> 1;
  v7 = sub_14000F8CC(0, 0, v2, v6, 0i64, 0, 0i64, 0i64);
  v8 = v7;
  if ( !v7 )
  {
LABEL_8:
    FreeEnvironmentStringsW(v2);
    return 0i64;
  }
  v9 = (CHAR *)malloc_base(v7);
  v10 = v9;
  if ( !v9 )
  {
    sub_14000BCE8(0i64);
    goto LABEL_8;
  }
  if ( sub_14000F8CC(0, 0, v2, v6, v9, v8, 0i64, 0i64) )
  {
    sub_14000BCE8(0i64);
    v1 = v10;
  }
  else
  {
    sub_14000BCE8(v10);
  }
  FreeEnvironmentStringsW(v2);
  return v1;
}


// --- Function: sub_14000FABC ---
__int64 __fastcall sub_14000FABC(LPVOID lpMem, int a2)
{
  unsigned int v2; // esi
  void *v5; // rdi
  _BYTE *v6; // rax
  _BYTE *v7; // r13
  _QWORD *v8; // r14
  char v9; // bp
  unsigned int v10; // ebp
  const char *v12; // rax
  __int64 v13; // r12
  _QWORD *v14; // rbx
  __int64 v15; // rbx
  void *v16; // rbx
  unsigned __int64 v17; // rbx
  size_t v18; // rdx
  _QWORD *v19; // r14
  __int64 v20; // r14
  char *v21; // rax
  char *v22; // rbx

  v2 = 0;
  if ( lpMem )
  {
    v5 = lpMem;
    v6 = (_BYTE *)sub_140018068(lpMem, 61i64);
    v7 = v6;
    if ( !v6 || v6 == lpMem )
    {
      *errno() = 22;
      sub_14000BCE8(lpMem);
      return -1i64;
    }
    v8 = Block;
    v9 = v6[1];
    if ( Block == qword_1400274C0 )
    {
      v8 = (_QWORD *)sub_14000FE14(Block);
      Block = v8;
    }
    if ( !v8 )
    {
      if ( a2 && qword_1400274B0 )
      {
        if ( !unknown_libname_13() )
        {
          *errno() = 22;
LABEL_12:
          v10 = -1;
LABEL_13:
          sub_14000BCE8(lpMem);
          return v10;
        }
        v8 = Block;
        if ( Block == qword_1400274C0 )
        {
          v8 = (_QWORD *)sub_14000FE14(Block);
          Block = v8;
        }
      }
      else
      {
        if ( !v9 )
          goto LABEL_39;
        Block = calloc_base(1ui64, 8ui64);
        sub_14000BCE8(0i64);
        v8 = Block;
        if ( !Block )
          goto LABEL_12;
        if ( !qword_1400274B0 )
        {
          qword_1400274B0 = (__int64)calloc_base(1ui64, 8ui64);
          sub_14000BCE8(0i64);
          if ( !qword_1400274B0 )
            goto LABEL_12;
          v8 = Block;
        }
      }
      if ( !v8 )
        goto LABEL_12;
    }
    v12 = (const char *)*v8;
    v13 = v7 - (_BYTE *)lpMem;
    v14 = v8;
    while ( v12 )
    {
      if ( !strnicoll((const char *)lpMem, v12, v7 - (_BYTE *)lpMem)
        && (*(_BYTE *)(v13 + *v14) == 61 || !*(_BYTE *)(v13 + *v14)) )
      {
        v15 = v14 - v8;
        goto LABEL_30;
      }
      v12 = (const char *)*++v14;
    }
    v15 = -(v14 - v8);
LABEL_30:
    if ( v15 >= 0 && *v8 )
    {
      sub_14000BCE8((LPVOID)v8[v15]);
      if ( !v9 )
      {
        while ( v8[v15] )
        {
          v8[v15] = v8[v15 + 1];
          ++v15;
        }
        v16 = recalloc_base(v8, v15, 8ui64);
        sub_14000BCE8(0i64);
        if ( v16 )
          Block = v16;
LABEL_45:
        if ( a2 )
        {
          v20 = -1i64;
          do
            ++v20;
          while ( *((_BYTE *)lpMem + v20) );
          v21 = (char *)calloc_base(v20 + 2, 1ui64);
          v22 = v21;
          if ( !v21 )
          {
            sub_14000BCE8(0i64);
LABEL_53:
            sub_14000BCE8(v5);
            return v2;
          }
          if ( strcpy_s(v21, v20 + 2, (const char *)lpMem) )
            invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
          v7[v22 - (_BYTE *)lpMem] = 0;
          if ( !(unsigned int)sub_140014C24(v22, (unsigned __int64)&v7[v22 - (_BYTE *)lpMem + 1] & -(__int64)(v9 != 0)) )
          {
            *errno() = 42;
            sub_14000BCE8(v22);
            v2 = -1;
            goto LABEL_53;
          }
          sub_14000BCE8(v22);
        }
        sub_14000BCE8(v5);
        return 0i64;
      }
      v8[v15] = lpMem;
LABEL_44:
      v5 = 0i64;
      goto LABEL_45;
    }
    if ( v9 )
    {
      v17 = -v15;
      v18 = v17 + 2;
      if ( v17 + 2 < v17 )
        goto LABEL_12;
      if ( v18 >= 0x1FFFFFFFFFFFFFFFi64 )
        goto LABEL_12;
      v19 = recalloc_base(v8, v18, 8ui64);
      sub_14000BCE8(0i64);
      if ( !v19 )
        goto LABEL_12;
      v19[v17] = lpMem;
      v19[v17 + 1] = 0i64;
      Block = v19;
      goto LABEL_44;
    }
LABEL_39:
    v10 = 0;
    goto LABEL_13;
  }
  *errno() = 22;
  return -1i64;
}


// --- Function: sub_14000FE14 ---
_BYTE *__fastcall sub_14000FE14(const char **a1)
{
  const char **v1; // rdi
  __int64 v3; // rcx
  const char **i; // rax
  _BYTE *v5; // rbx
  const char *v6; // rax
  signed __int64 v7; // r14
  __int64 v8; // rsi
  char *v9; // rcx

  v1 = a1;
  if ( !a1 )
    return 0i64;
  v3 = 0i64;
  for ( i = v1; *i; ++i )
    ++v3;
  v5 = calloc_base(v3 + 1, 8ui64);
  if ( !v5 )
LABEL_15:
    abort();
  v6 = *v1;
  if ( *v1 )
  {
    v7 = v5 - (_BYTE *)v1;
    do
    {
      v8 = -1i64;
      do
        ++v8;
      while ( v6[v8] );
      *(const char **)((char *)v1 + v7) = (const char *)calloc_base(v8 + 1, 1ui64);
      sub_14000BCE8(0i64);
      v9 = *(char **)((char *)v1 + v7);
      if ( !v9 )
        goto LABEL_15;
      if ( strcpy_s(v9, v8 + 1, *v1) )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v6 = *++v1;
    }
    while ( *v1 );
  }
  sub_14000BCE8(0i64);
  return v5;
}


// --- Function: sub_14000FEFC ---
// attributes: thunk
__int64 __fastcall sub_14000FEFC(LPVOID lpMem, int a2)
{
  return sub_14000FABC(lpMem, a2);
}


// --- Function: sub_14000FF4C ---
void __fastcall sub_14000FF4C(int a1)
{
  EnterCriticalSection((LPCRITICAL_SECTION)&unk_140027B60 + a1);
}


// --- Function: sub_14000FFA0 ---
void __fastcall sub_14000FFA0(int a1)
{
  LeaveCriticalSection((LPCRITICAL_SECTION)&unk_140027B60 + a1);
}


// --- Function: sub_14000FFBC ---
char sub_14000FFBC()
{
  return BYTE1(NtCurrentTeb()->ProcessEnvironmentBlock->NtGlobalFlag) & 1;
}


// --- Function: sub_14000FFD8 ---
__int64 sub_14000FFD8()
{
  return NtCurrentTeb()->ProcessEnvironmentBlock->ProcessParameters->Flags >> 31;
}


// --- Function: sub_14000FFF0 ---
__int64 sub_14000FFF0()
{
  unsigned int v0; // ebx
  int v2; // [rsp+30h] [rbp+8h] BYREF

  v0 = 0;
  v2 = 0;
  if ( !(unsigned __int8)sub_14000FFD8() )
    sub_14000BEE0(&v2);
  LOBYTE(v0) = v2 != 1;
  return v0;
}


// --- Function: sub_140010020 ---
char *sub_140010020()
{
  char *v0; // rax
  char *v1; // rsi
  char *v2; // rbx
  char *v3; // rbp
  char *v4; // rdi
  _BYTE *v5; // rcx
  unsigned int v6; // eax

  v0 = (char *)calloc_base(0x40ui64, 0x48ui64);
  v1 = 0i64;
  v2 = v0;
  if ( v0 )
  {
    v3 = v0 + 4608;
    if ( v0 != v0 + 4608 )
    {
      v4 = v0 + 48;
      do
      {
        _vcrt_InitializeCriticalSectionEx_0((LPCRITICAL_SECTION)(v4 - 48), 0xFA0u);
        *((_QWORD *)v4 - 1) = -1i64;
        v5 = v4 + 14;
        v4[13] &= 0xF8u;
        v6 = 0;
        *(_QWORD *)v4 = 0i64;
        *((_DWORD *)v4 + 2) = 168427520;
        v4[12] = 10;
        do
        {
          *v5 = 0;
          ++v6;
          ++v5;
        }
        while ( v6 < 5 );
        v4 += 72;
      }
      while ( v4 - 48 != v3 );
    }
    v1 = v2;
  }
  sub_14000BCE8(0i64);
  return v1;
}


// --- Function: sub_1400100C8 ---
void __fastcall sub_1400100C8(LPVOID lpMem)
{
  struct _RTL_CRITICAL_SECTION *v1; // rsi
  struct _RTL_CRITICAL_SECTION *v3; // rdi

  if ( lpMem )
  {
    v1 = (struct _RTL_CRITICAL_SECTION *)((char *)lpMem + 4608);
    v3 = (struct _RTL_CRITICAL_SECTION *)lpMem;
    if ( lpMem != (char *)lpMem + 4608 )
    {
      do
      {
        DeleteCriticalSection(v3);
        v3 = (struct _RTL_CRITICAL_SECTION *)((char *)v3 + 72);
      }
      while ( v3 != v1 );
    }
    sub_14000BCE8(lpMem);
  }
}


// --- Function: sub_140010118 ---
__int64 __fastcall sub_140010118(unsigned int a1)
{
  unsigned int v3; // edi
  __int64 v4; // rbx
  int v5; // eax
  char *v6; // rax

  if ( a1 < 0x2000 )
  {
    v3 = 0;
    sub_14000FF4C(7);
    v4 = 0i64;
    v5 = dword_140027B10;
    while ( (int)a1 >= v5 )
    {
      if ( !qword_140027710[v4] )
      {
        v6 = sub_140010020();
        qword_140027710[v4] = (__int64)v6;
        if ( !v6 )
        {
          v3 = 12;
          break;
        }
        v5 = dword_140027B10 + 64;
        dword_140027B10 += 64;
      }
      ++v4;
    }
    sub_14000FFA0(7);
    return v3;
  }
  else
  {
    *errno() = 9;
    invalid_parameter_noinfo();
    return 9i64;
  }
}


// --- Function: sub_1400101C0 ---
void __fastcall sub_1400101C0(int a1)
{
  EnterCriticalSection((LPCRITICAL_SECTION)(qword_140027710[(__int64)a1 >> 6] + 72i64 * (a1 & 0x3F)));
}


// --- Function: sub_1400101E8 ---
void __fastcall sub_1400101E8(int a1)
{
  LeaveCriticalSection((LPCRITICAL_SECTION)(qword_140027710[(__int64)a1 >> 6] + 72i64 * (a1 & 0x3F)));
}


// --- Function: sub_140010344 ---
__int64 sub_140010344()
{
  int v0; // eax

  v0 = dword_140027D94;
  if ( !dword_140027D94 )
    v0 = 0x4000;
  dword_140027D94 = v0;
  return 0i64;
}


// --- Function: sub_1400104D8 ---
void __fastcall sub_1400104D8(LPVOID *a1, __int64 a2)
{
  LPVOID *v2; // rdi
  LPVOID *i; // rbx

  v2 = &a1[a2];
  for ( i = a1; i != v2; ++i )
    sub_14000BCE8(*i);
}


// --- Function: sub_1400109D0 ---
void __fastcall sub_1400109D0(LPVOID lpMem)
{
  if ( lpMem && lpMem != &off_14001C220 && !*((_DWORD *)lpMem + 87) )
  {
    _acrt_locale_free_time();
    sub_14000BCE8(lpMem);
  }
}


// --- Function: sub_140010C64 ---
char sub_140010C64()
{
  hHeap = 0i64;
  return 1;
}


// --- Function: sub_140010C70 ---
char __fastcall sub_140010C70(_QWORD *a1, _QWORD *a2)
{
  _QWORD *v4; // rbx
  _QWORD *v5; // rbx

  if ( a1 == a2 )
    return 1;
  v4 = a1;
  do
  {
    if ( *v4 && !(unsigned __int8)j__guard_dispatch_icall_nop(a1) )
      break;
    v4 += 2;
  }
  while ( v4 != a2 );
  if ( v4 == a2 )
    return 1;
  if ( v4 != a1 )
  {
    v5 = v4 - 1;
    do
    {
      if ( *(v5 - 1) )
      {
        if ( *v5 )
          j__guard_dispatch_icall_nop(0i64);
      }
      v5 -= 2;
    }
    while ( v5 + 1 != a1 );
  }
  return 0;
}


// --- Function: sub_140010D04 ---
char __fastcall sub_140010D04(__int64 a1, __int64 a2)
{
  __int64 i; // rbx

  for ( i = a2; i != a1; i -= 16i64 )
  {
    if ( *(_QWORD *)(i - 8) )
      j__guard_dispatch_icall_nop(0i64);
  }
  return 1;
}


// --- Function: sub_140010D4C ---
void __fastcall sub_140010D4C(__int64 a1)
{
  qword_140027DA8 = a1;
}


// --- Function: sub_140010D54 ---
__int64 __fastcall sub_140010D54(__int64 a1)
{
  __int64 result; // rax
  unsigned int v3; // ebx

  result = sub_140010D94();
  v3 = 0;
  if ( result )
  {
    LOBYTE(v3) = (unsigned int)j__guard_dispatch_icall_nop(a1) != 0;
    return v3;
  }
  return result;
}


// --- Function: sub_140010D94 ---
__int64 sub_140010D94()
{
  __int64 v0; // rbx

  sub_14000FF4C(0);
  v0 = __ROR8__(_security_cookie ^ qword_140027DA8, _security_cookie & 0x3F);
  sub_14000FFA0(0);
  return v0;
}


// --- Function: sub_140010DCC ---
__int64 __fastcall sub_140010DCC(__int64 a1, int *a2, __int64 a3, int *a4)
{
  __int64 v5; // rbx

  sub_14000FF4C(*a2);
  v5 = __ROR8__(_security_cookie ^ qword_140027DC0, _security_cookie & 0x3F);
  sub_14000FFA0(*a4);
  return v5;
}


// --- Function: sub_140010E64 ---
__int64 __fastcall sub_140010E64(unsigned int a1)
{
  struct __acrt_ptd *v2; // r15
  char v3; // r14
  unsigned int v4; // ecx
  unsigned int v5; // ecx
  unsigned int v6; // ecx
  unsigned int v7; // ecx
  __int64 *v8; // rdi
  struct __acrt_ptd *v9; // rax
  __int64 v11; // rax
  __int64 v12; // rcx
  __int64 v13; // r13
  __int64 v14; // rsi
  int v15; // er12
  __int64 v16; // rax
  __int64 v17; // rcx
  int v18; // [rsp+78h] [rbp+10h]

  v2 = 0i64;
  v18 = 0;
  v3 = 1;
  if ( a1 != 2 )
  {
    switch ( a1 )
    {
      case 4u:
        goto LABEL_15;
      case 6u:
        goto LABEL_9;
      case 8u:
      case 0xBu:
LABEL_15:
        v9 = internal_getptd_noexit();
        v2 = v9;
        if ( !v9 )
          return 0xFFFFFFFFi64;
        v11 = *(_QWORD *)v9;
        v12 = v11 + 192;
        while ( v11 != v12 )
        {
          if ( *(_DWORD *)(v11 + 4) == a1 )
            goto LABEL_22;
          v11 += 16i64;
        }
        v11 = 0i64;
LABEL_22:
        if ( v11 )
        {
          v8 = (__int64 *)(v11 + 8);
          v3 = 0;
          goto LABEL_29;
        }
        break;
      case 0xFu:
      case 0x15u:
      case 0x16u:
        goto LABEL_9;
    }
    *errno() = 22;
    invalid_parameter_noinfo();
    return 0xFFFFFFFFi64;
  }
LABEL_9:
  v4 = a1 - 2;
  if ( v4 )
  {
    v5 = v4 - 4;
    if ( !v5 )
    {
LABEL_25:
      v8 = &qword_140027DC0;
      goto LABEL_29;
    }
    v6 = v5 - 9;
    if ( v6 )
    {
      v7 = v6 - 6;
      if ( v7 )
      {
        if ( v7 != 1 )
        {
          v8 = 0i64;
          goto LABEL_29;
        }
        goto LABEL_25;
      }
      v8 = &qword_140027DB8;
    }
    else
    {
      v8 = &qword_140027DC8;
    }
  }
  else
  {
    v8 = &qword_140027DB0;
  }
LABEL_29:
  v13 = 0i64;
  if ( v3 )
    sub_14000FF4C(3);
  v14 = *v8;
  if ( v3 )
    v14 = __ROR8__(_security_cookie ^ v14, _security_cookie & 0x3F);
  if ( v14 == 1 )
  {
    v15 = 2320;
    goto LABEL_45;
  }
  if ( !v14 )
  {
    if ( v3 )
      sub_14000FFA0(3);
    exit(3);
  }
  v15 = 2320;
  if ( a1 > 0xB || !_bittest(&v15, a1) )
    goto LABEL_39;
  v13 = *((_QWORD *)v2 + 1);
  *((_QWORD *)v2 + 1) = 0i64;
  if ( a1 == 8 )
  {
    v18 = *((_DWORD *)internal_getptd_noexit() + 4);
    *((_DWORD *)internal_getptd_noexit() + 4) = 140;
LABEL_39:
    if ( a1 == 8 )
    {
      v16 = *(_QWORD *)v2 + 48i64;
      v17 = *(_QWORD *)v2 + 192i64;
      while ( v16 != v17 )
      {
        *(_QWORD *)(v16 + 8) = 0i64;
        v16 += 16i64;
      }
      goto LABEL_45;
    }
  }
  *v8 = _security_cookie;
LABEL_45:
  if ( v3 )
    sub_14000FFA0(3);
  if ( v14 != 1 )
  {
    if ( a1 == 8 )
    {
      internal_getptd_noexit();
      j__guard_dispatch_icall_nop(8i64);
    }
    else
    {
      j__guard_dispatch_icall_nop(a1);
    }
    if ( a1 <= 0xB && _bittest(&v15, a1) )
    {
      *((_QWORD *)v2 + 1) = v13;
      if ( a1 == 8 )
        *((_DWORD *)internal_getptd_noexit() + 4) = v18;
    }
  }
  return 0i64;
}


// --- Function: sub_1400110F8 ---
__int64 __fastcall sub_1400110F8(__int64 a1)
{
  int v2; // ebx
  int v3; // edi
  __int64 v4; // rsi
  int v5; // eax
  unsigned __int64 v7; // rax

  if ( !a1 )
    return 0i64;
  v2 = 0;
  v3 = 227;
  while ( 1 )
  {
    v4 = (v3 + v2) / 2;
    v5 = sub_140014DC4(a1, *(&off_14001F1B0 + 2 * v4), 85i64);
    if ( !v5 )
      break;
    if ( v5 >= 0 )
      v2 = v4 + 1;
    else
      v3 = v4 - 1;
    if ( v2 > v3 )
      return 0i64;
  }
  v7 = dword_14001F1B8[4 * v4];
  if ( (v7 & 0x80000000) == 0i64 && v7 < 0xE4 )
    return (unsigned int)dword_14001D750[4 * v7];
  else
    return 0i64;
}


// --- Function: sub_14001119C ---
__int64 __fastcall sub_14001119C(__int64 a1, __int64 a2)
{
  unsigned int v5; // edi

  if ( !a1 )
  {
    *(_BYTE *)(a2 + 48) = 1;
    *(_DWORD *)(a2 + 44) = 22;
    sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, a2);
    return 0xFFFFFFFFi64;
  }
  if ( (*(_DWORD *)(a1 + 20) & 0x1000) != 0 )
  {
    __acrt_stdio_free_stream();
    return 0xFFFFFFFFi64;
  }
  sub_140007304(a1);
  v5 = sub_140011218(a1, a2);
  sub_140007310(a1);
  return v5;
}


// --- Function: sub_140011218 ---
__int64 __fastcall sub_140011218(__int64 a1, __int64 a2)
{
  unsigned int v5; // esi
  unsigned int v6; // eax
  void *v7; // rcx

  if ( a1 )
  {
    v5 = -1;
    if ( (*(_DWORD *)(a1 + 20) & 0x2000) != 0 )
    {
      v5 = sub_14000C540(a1, a2);
      sub_14000C6A8(a1);
      v6 = sub_14000C960(a1);
      if ( (int)sub_140014F40(v6, a2) >= 0 )
      {
        v7 = *(void **)(a1 + 40);
        if ( v7 )
        {
          sub_14000BCE8(v7);
          *(_QWORD *)(a1 + 40) = 0i64;
        }
      }
      else
      {
        v5 = -1;
      }
    }
    __acrt_stdio_free_stream(a1);
    return v5;
  }
  else
  {
    *(_BYTE *)(a2 + 48) = 1;
    *(_DWORD *)(a2 + 44) = 22;
    sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, a2);
    return 0xFFFFFFFFi64;
  }
}


// --- Function: sub_1400112C0 ---
__int64 __fastcall sub_1400112C0(__int64 a1)
{
  unsigned int v1; // edi
  int v2; // ebx
  int v3; // ebx
  __int64 v5[2]; // [rsp+20h] [rbp-40h] BYREF
  char v6; // [rsp+30h] [rbp-30h]
  __int128 v7; // [rsp+38h] [rbp-28h]
  char v8; // [rsp+48h] [rbp-18h]
  int v9; // [rsp+4Ch] [rbp-14h]
  char v10; // [rsp+50h] [rbp-10h]
  int v11; // [rsp+54h] [rbp-Ch]
  char v12; // [rsp+58h] [rbp-8h]

  v5[0] = 0i64;
  v6 = 0;
  v8 = 0;
  v10 = 0;
  v12 = 0;
  if ( !dword_140027510 )
  {
    v8 = 1;
    v7 = *(_OWORD *)&off_140026338;
  }
  v1 = sub_14001119C(a1, (__int64)v5);
  if ( v8 == 2 )
    *(_DWORD *)(v5[0] + 936) &= ~2u;
  if ( v10 )
  {
    v2 = v9;
    *(_DWORD *)(sub_140008310((__int64)v5) + 32) = v2;
  }
  if ( v12 )
  {
    v3 = v11;
    *(_DWORD *)(sub_140008310((__int64)v5) + 36) = v3;
  }
  return v1;
}


// --- Function: sub_140011358 ---
__int64 __fastcall sub_140011358(__int64 a1, int *a2, int **a3, int *a4)
{
  void *osfhandle; // rax
  unsigned int v7; // ebx
  unsigned int LastError; // ebx

  sub_1400101C0(*a2);
  if ( (*(_BYTE *)(qword_140027710[(__int64)**a3 >> 6] + 72i64 * (**a3 & 0x3F) + 56) & 1) == 0 )
    goto LABEL_4;
  osfhandle = (void *)get_osfhandle(**a3);
  v7 = 0;
  if ( !FlushFileBuffers(osfhandle) )
  {
    LastError = GetLastError();
    *_doserrno() = LastError;
LABEL_4:
    *errno() = 9;
    v7 = -1;
  }
  sub_1400101E8(*a4);
  return v7;
}


// --- Function: sub_140011478 ---
__int64 __fastcall sub_140011478(__int64 a1, int a2, unsigned __int64 a3, unsigned int a4, __int64 a5)
{
  unsigned __int8 *v5; // rsi
  __int64 v6; // r14
  __int64 v8; // r13
  __int64 v9; // r15
  unsigned __int64 v10; // r12
  int v11; // edi
  __int64 v12; // r10
  int v13; // ecx
  __int64 v14; // r9
  int v15; // edx
  int v16; // er12
  int v17; // edx
  __int64 v18; // r14
  _BYTE *v19; // rcx
  int v20; // er12
  __int64 v21; // rdx
  __int64 v22; // r8
  __int64 v23; // rcx
  char *v24; // rdx
  __int64 i; // rdx
  __int64 v26; // r13
  __int64 v27; // r8
  int v28; // er14
  __int64 v29; // r8
  char v30; // cl
  unsigned __int64 v31; // r8
  unsigned __int8 *v32; // rdx
  __int64 v33; // r9
  int v34; // eax
  DWORD v35; // er14
  HANDLE v36; // r12
  unsigned __int8 *v37; // rsi
  __int64 v38; // rdx
  __int64 v39; // r9
  __int16 v41[2]; // [rsp+48h] [rbp-71h] BYREF
  int v42; // [rsp+4Ch] [rbp-6Dh] BYREF
  DWORD NumberOfBytesWritten; // [rsp+50h] [rbp-69h] BYREF
  unsigned __int64 v44; // [rsp+58h] [rbp-61h]
  __int64 v45; // [rsp+60h] [rbp-59h]
  __int64 v46; // [rsp+68h] [rbp-51h] BYREF
  UINT ConsoleOutputCP; // [rsp+70h] [rbp-49h]
  int v48; // [rsp+74h] [rbp-45h]
  unsigned __int64 v49; // [rsp+78h] [rbp-41h]
  __int64 v50; // [rsp+80h] [rbp-39h]
  __int64 v51; // [rsp+88h] [rbp-31h] BYREF
  char *v52; // [rsp+90h] [rbp-29h] BYREF
  unsigned __int8 *v53; // [rsp+98h] [rbp-21h] BYREF
  HANDLE hFile; // [rsp+A0h] [rbp-19h]
  __int64 v55; // [rsp+A8h] [rbp-11h]
  __int64 v56; // [rsp+B0h] [rbp-9h]
  char v57[8]; // [rsp+B8h] [rbp-1h] BYREF
  char v58[8]; // [rsp+C0h] [rbp+7h] BYREF
  CHAR Buffer[8]; // [rsp+C8h] [rbp+Fh] BYREF

  v56 = -2i64;
  v5 = (unsigned __int8 *)a3;
  v49 = a3;
  v6 = a2;
  v45 = a5;
  v8 = (__int64)a2 >> 6;
  v50 = v8;
  v9 = 9i64 * (a2 & 0x3F);
  hFile = *(HANDLE *)(qword_140027710[v8] + 72i64 * (a2 & 0x3F) + 40);
  v10 = a3 + a4;
  v44 = v10;
  ConsoleOutputCP = GetConsoleOutputCP();
  v11 = 0;
  v12 = a5;
  if ( !*(_BYTE *)(a5 + 40) )
  {
    sub_140009260(v45);
    v12 = v45;
  }
  v13 = *(_DWORD *)(*(_QWORD *)(v12 + 24) + 12i64);
  v48 = v13;
  *(_QWORD *)a1 = 0i64;
  *(_DWORD *)(a1 + 8) = 0;
  if ( v49 < v10 )
  {
    v14 = v6 >> 6;
    v55 = v6 >> 6;
    v15 = 0;
    while ( 1 )
    {
      LOBYTE(v41[0]) = *v5;
      v42 = 0;
      v16 = 1;
      if ( v13 == 65001 )
      {
        v17 = 0;
        v18 = 0i64;
        v19 = (_BYTE *)(qword_140027710[v14] + 8 * v9 + 62);
        do
        {
          if ( !*v19 )
            break;
          ++v17;
          ++v18;
          ++v19;
        }
        while ( v18 < 5 );
        if ( v18 <= 0 )
        {
          v26 = byte_1400269A0[*v5];
          v27 = v44 - (_QWORD)v5;
          if ( (int)v26 + 1 > (__int64)(v44 - (_QWORD)v5) )
          {
            if ( v27 > 0 )
            {
              v38 = 0i64;
              v39 = v50;
              do
              {
                *(_BYTE *)(v38 + qword_140027710[v39] + 8 * v9 + 62) = v5[v38];
                ++v11;
                ++v38;
              }
              while ( v11 < v27 );
            }
            *(_DWORD *)(a1 + 4) += v27;
            return a1;
          }
          v46 = 0i64;
          v53 = v5;
          v28 = ((_DWORD)v26 == 3) + 1;
          if ( sub_140013CA0((unsigned int)&v42, (unsigned int)&v53, v28, (unsigned int)&v46, v12) == -1 )
            return a1;
          v5 += v26;
          v16 = v28;
          v8 = v50;
        }
        else
        {
          v20 = byte_1400269A0[*(unsigned __int8 *)(qword_140027710[v8] + 8 * v9 + 62)] + 1;
          LODWORD(v46) = v20 - v17;
          v21 = v44 - (_QWORD)v5;
          v22 = (int)v46;
          if ( (int)v46 > (__int64)(v44 - (_QWORD)v5) )
          {
            if ( v21 > 0 )
            {
              v37 = &v5[-v18];
              do
              {
                *(_BYTE *)(v18 + qword_140027710[v8] + 8 * v9 + 62) = v37[v18];
                ++v11;
                ++v18;
              }
              while ( v11 < v21 );
            }
            *(_DWORD *)(a1 + 4) += v21;
            return a1;
          }
          v23 = 0i64;
          v24 = (char *)(qword_140027710[v14] + 8 * v9 + 62);
          do
            v57[v23++] = *v24++;
          while ( v23 < v18 );
          if ( v22 > 0 )
          {
            sub_140018160(&v57[v18], v5, v22);
            v12 = v45;
          }
          for ( i = 0i64; i < v18; ++i )
            *(_BYTE *)(i + qword_140027710[v8] + 8 * v9 + 62) = 0;
          v51 = 0i64;
          v52 = v57;
          v16 = (v20 == 4) + 1;
          if ( sub_140013CA0((unsigned int)&v42, (unsigned int)&v52, v16, (unsigned int)&v51, v12) == -1 )
            return a1;
          v5 += (int)v46 - 1;
        }
      }
      else
      {
        v29 = qword_140027710[v8];
        v30 = *(_BYTE *)(v29 + 8 * v9 + 61);
        if ( (v30 & 4) != 0 )
        {
          v58[0] = *(_BYTE *)(v29 + 8 * v9 + 62);
          v58[1] = *v5;
          *(_BYTE *)(v29 + 8 * v9 + 61) = v30 & 0xFB;
          v31 = 2i64;
          v32 = (unsigned __int8 *)v58;
          goto LABEL_29;
        }
        v33 = *v5;
        if ( *(__int16 *)(**(_QWORD **)(v12 + 24) + 2 * v33) >= 0 )
        {
          v31 = 1i64;
          v32 = v5;
LABEL_29:
          if ( (unsigned int)sub_14000DD08(&v42, v32, v31, v12) == -1 )
            return a1;
          goto LABEL_30;
        }
        if ( (unsigned __int64)(v5 + 1) >= v44 )
        {
          *(_BYTE *)(v29 + 8 * v9 + 62) = v33;
          *(_BYTE *)(qword_140027710[v8] + 8 * v9 + 61) |= 4u;
          *(_DWORD *)(a1 + 4) = v15 + 1;
          return a1;
        }
        if ( (unsigned int)sub_14000DD08(&v42, v5, 2ui64, v12) == -1 )
          return a1;
        ++v5;
      }
LABEL_30:
      ++v5;
      v34 = sub_14000F8CC(ConsoleOutputCP, 0, (const WCHAR *)&v42, v16, Buffer, 5, 0i64, 0i64);
      v35 = v34;
      if ( !v34 )
        return a1;
      v36 = hFile;
      if ( !WriteFile(hFile, Buffer, v34, &NumberOfBytesWritten, 0i64) )
      {
LABEL_48:
        *(_DWORD *)a1 = GetLastError();
        return a1;
      }
      v15 = *(_DWORD *)(a1 + 8) + (_DWORD)v5 - v49;
      *(_DWORD *)(a1 + 4) = v15;
      if ( NumberOfBytesWritten < v35 )
        return a1;
      if ( LOBYTE(v41[0]) == 10 )
      {
        v41[0] = 13;
        if ( !WriteFile(v36, v41, 1u, &NumberOfBytesWritten, 0i64) )
          goto LABEL_48;
        if ( !NumberOfBytesWritten )
          return a1;
        ++*(_DWORD *)(a1 + 8);
        v15 = ++*(_DWORD *)(a1 + 4);
      }
      if ( (unsigned __int64)v5 >= v44 )
        return a1;
      v12 = v45;
      v14 = v55;
      v13 = v48;
    }
  }
  return a1;
}


// --- Function: sub_140011C80 ---
__int64 __fastcall sub_140011C80(int a1, __int64 a2, unsigned int a3, __int64 a4)
{
  BOOL v8; // eax
  __int64 v9; // r15
  unsigned int v10; // er14

  if ( a1 == -2 )
  {
    *(_BYTE *)(a4 + 56) = 1;
    *(_DWORD *)(a4 + 52) = 0;
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 9;
    return 0xFFFFFFFFi64;
  }
  v8 = a1 >= 0 && a1 < (unsigned int)dword_140027B10;
  if ( !v8 || (v9 = (__int64)a1 >> 6, (*(_BYTE *)(qword_140027710[v9] + 72i64 * (a1 & 0x3F) + 56) & 1) == 0) )
  {
    *(_BYTE *)(a4 + 56) = 1;
    *(_DWORD *)(a4 + 52) = 0;
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 9;
    sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, a4);
    return 0xFFFFFFFFi64;
  }
  sub_1400101C0(a1);
  v10 = -1;
  if ( (*(_BYTE *)(qword_140027710[v9] + 72i64 * (a1 & 0x3F) + 56) & 1) != 0 )
  {
    v10 = sub_140011DA0((unsigned int)a1, a2, a3, a4);
  }
  else
  {
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 9;
    *(_BYTE *)(a4 + 56) = 1;
    *(_DWORD *)(a4 + 52) = 0;
  }
  sub_1400101E8(a1);
  return v10;
}


// --- Function: sub_140011DA0 ---
__int64 __fastcall sub_140011DA0(unsigned int a1, unsigned __int16 *a2, unsigned int a3, __int64 a4)
{
  int v4; // edi
  __int64 v5; // r14
  __int64 v10; // rax
  __int64 v11; // r12
  __int64 v12; // r13
  __int64 v13; // rcx
  unsigned __int16 *v14; // r12
  unsigned __int16 *v15; // r15
  DWORD v16; // er14
  __int64 v17; // rax
  __int64 v18; // xmm0_8
  __int64 v19; // rcx
  void *v20; // rcx
  char v21; // [rsp+30h] [rbp-48h]
  __int16 v22; // [rsp+30h] [rbp-48h]
  DWORD NumberOfBytesWritten[2]; // [rsp+38h] [rbp-40h] BYREF
  int v24; // [rsp+40h] [rbp-38h]
  __int64 v25; // [rsp+48h] [rbp-30h]
  DWORD Mode; // [rsp+58h] [rbp-20h] BYREF
  __int64 v27; // [rsp+60h] [rbp-18h]

  v4 = 0;
  v5 = a3;
  if ( !a3 )
    return 0i64;
  if ( !a2
    || (v10 = a1 & 0x3F,
        v11 = (__int64)(int)a1 >> 6,
        v27 = v11,
        v12 = 9 * v10,
        v13 = qword_140027710[v11],
        v21 = *(_BYTE *)(v13 + 72 * v10 + 57),
        (unsigned __int8)(v21 - 1) <= 1u)
    && (a3 & 1) != 0 )
  {
    *(_BYTE *)(a4 + 56) = 1;
    *(_DWORD *)(a4 + 52) = 0;
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 22;
    sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, a4);
    return 0xFFFFFFFFi64;
  }
  if ( (*(_BYTE *)(v13 + 72 * v10 + 56) & 0x20) != 0 )
    sub_1400153F4(a1, 0i64, 2i64);
  v25 = 0i64;
  if ( isatty(a1) && *(char *)(qword_140027710[v11] + 8 * v12 + 56) < 0 )
  {
    if ( !*(_BYTE *)(a4 + 40) )
      sub_140009260(a4);
    if ( (*(_QWORD *)(*(_QWORD *)(a4 + 24) + 312i64) || *(_BYTE *)(qword_140027710[v11] + 8 * v12 + 57))
      && GetConsoleMode(*(HANDLE *)(qword_140027710[v11] + 8 * v12 + 40), &Mode) )
    {
      if ( v21 )
      {
        if ( v21 != 1 && v21 != 2 )
          goto LABEL_43;
        v14 = (unsigned __int16 *)((char *)a2 + v5);
        *(_QWORD *)NumberOfBytesWritten = 0i64;
        v15 = a2;
        if ( a2 < (unsigned __int16 *)((char *)a2 + v5) )
        {
          v16 = NumberOfBytesWritten[1];
          while ( 1 )
          {
            v22 = *v15;
            if ( (unsigned __int16)sub_1400153FC(*v15) != v22 )
              break;
            v16 += 2;
            NumberOfBytesWritten[1] = v16;
            if ( v22 == 10 )
            {
              if ( (unsigned __int16)sub_1400153FC(13i64) != 13 )
                break;
              NumberOfBytesWritten[1] = ++v16;
              ++v4;
            }
            if ( ++v15 >= v14 )
              goto LABEL_28;
          }
          NumberOfBytesWritten[0] = GetLastError();
        }
LABEL_28:
        v11 = v27;
        goto LABEL_41;
      }
      v17 = sub_140011478((__int64)NumberOfBytesWritten, a1, (unsigned __int64)a2, v5, a4);
LABEL_30:
      v18 = *(_QWORD *)v17;
      v4 = *(_DWORD *)(v17 + 8);
LABEL_42:
      v25 = v18;
      goto LABEL_43;
    }
  }
  v19 = qword_140027710[v11];
  if ( *(char *)(v19 + 8 * v12 + 56) >= 0 )
  {
    v20 = *(void **)(v19 + 8 * v12 + 40);
    *(_QWORD *)NumberOfBytesWritten = 0i64;
    v24 = 0;
    if ( !WriteFile(v20, a2, v5, &NumberOfBytesWritten[1], 0i64) )
      NumberOfBytesWritten[0] = GetLastError();
    v4 = v24;
LABEL_41:
    v18 = *(_QWORD *)NumberOfBytesWritten;
    goto LABEL_42;
  }
  switch ( v21 )
  {
    case 0:
      v17 = write_text_ansi_nolock(NumberOfBytesWritten, a1, a2, (unsigned int)v5);
      goto LABEL_30;
    case 1:
      v17 = write_text_utf8_nolock(NumberOfBytesWritten, a1, a2, (unsigned int)v5);
      goto LABEL_30;
    case 2:
      v17 = write_text_utf16le_nolock(NumberOfBytesWritten, a1, a2, (unsigned int)v5);
      goto LABEL_30;
  }
LABEL_43:
  if ( HIDWORD(v25) )
    return (unsigned int)(HIDWORD(v25) - v4);
  if ( (_DWORD)v25 )
  {
    if ( (_DWORD)v25 == 5 )
    {
      *(_BYTE *)(a4 + 48) = 1;
      *(_DWORD *)(a4 + 44) = 9;
      *(_BYTE *)(a4 + 56) = 1;
      *(_DWORD *)(a4 + 52) = 5;
    }
    else
    {
      sub_14000B454((unsigned int)v25, a4);
    }
    return 0xFFFFFFFFi64;
  }
  if ( (*(_BYTE *)(qword_140027710[v11] + 8 * v12 + 56) & 0x40) == 0 || *(_BYTE *)a2 != 26 )
  {
    *(_DWORD *)(a4 + 52) = 0;
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 28;
    *(_BYTE *)(a4 + 56) = 1;
    return 0xFFFFFFFFi64;
  }
  return 0i64;
}


// --- Function: sub_1400120A8 ---
__int64 __fastcall sub_1400120A8(__int64 a1)
{
  unsigned int v2; // edi
  __int64 v4; // rdi
  unsigned int v5; // ebx
  unsigned int v6; // eax
  int v7; // eax
  __int64 v8; // rbx
  _BYTE *v9; // rdx
  unsigned __int8 *v10; // rax

  if ( !a1 )
  {
    *errno() = 22;
    invalid_parameter_noinfo();
    return (unsigned int)-1;
  }
  if ( (*(_DWORD *)(a1 + 20) & 0x2000) == 0 || (*(_DWORD *)(a1 + 20) & 0x1000) != 0 )
    return (unsigned int)-1;
  if ( (*(_DWORD *)(a1 + 20) & 2) != 0 )
  {
    _InterlockedOr((volatile signed __int32 *)(a1 + 20), 0x10u);
    return (unsigned int)-1;
  }
  _InterlockedOr((volatile signed __int32 *)(a1 + 20), 1u);
  if ( (*(_DWORD *)(a1 + 20) & 0x4C0) == 0 )
    sub_140015E30();
  v4 = *(_QWORD *)(a1 + 8);
  v5 = *(_DWORD *)(a1 + 32);
  *(_QWORD *)a1 = v4;
  v6 = sub_14000C960(a1);
  v7 = sub_1400158C0(v6, v4, v5);
  *(_DWORD *)(a1 + 16) = v7;
  if ( (unsigned int)(v7 + 1) <= 1 )
  {
    _InterlockedOr((volatile signed __int32 *)(a1 + 20), v7 != 0 ? 16 : 8);
    *(_DWORD *)(a1 + 16) = 0;
    return (unsigned int)-1;
  }
  if ( (*(_DWORD *)(a1 + 20) & 6) == 0 )
  {
    if ( (unsigned int)sub_14000C960(a1) == -1 || (unsigned int)sub_14000C960(a1) == -2 )
    {
      v9 = &unk_140026360;
    }
    else
    {
      v8 = (__int64)(int)sub_14000C960(a1) >> 6;
      v9 = (_BYTE *)(qword_140027710[v8] + 72 * (sub_14000C960(a1) & 0x3F));
    }
    if ( (v9[56] & 0x82) == 0x82 )
      _InterlockedOr((volatile signed __int32 *)(a1 + 20), 0x20u);
  }
  if ( *(_DWORD *)(a1 + 32) == 512 && (*(_DWORD *)(a1 + 20) & 0x40) != 0 && (*(_DWORD *)(a1 + 20) & 0x100) == 0 )
    *(_DWORD *)(a1 + 32) = 4096;
  v10 = *(unsigned __int8 **)a1;
  --*(_DWORD *)(a1 + 16);
  v2 = *v10;
  *(_QWORD *)a1 = v10 + 1;
  return v2;
}


// --- Function: sub_140012210 ---
bool __fastcall sub_140012210(char *a1, char *a2, int a3, int a4, int a5)
{
  char *v7; // rbx
  int v10; // eax
  char v11; // cl
  _BYTE *v12; // rax

  v7 = a2;
  if ( !a5 )
    return *a2 >= 53;
  v10 = fegetround();
  if ( v10 )
  {
    if ( v10 == 512 )
    {
      v11 = 1;
      if ( !a4 )
        goto LABEL_19;
      while ( *v7 == 48 )
        ++v7;
      if ( *v7 )
      {
LABEL_19:
        if ( a3 != 45 )
          return v11;
      }
    }
    else
    {
      if ( v10 != 256 )
        return 0;
      v11 = 1;
      if ( !a4 )
        goto LABEL_27;
      while ( *v7 == 48 )
        ++v7;
      if ( *v7 )
      {
LABEL_27:
        if ( a3 == 45 )
          return v11;
      }
    }
    return 0;
  }
  v11 = 1;
  if ( *v7 > 53 )
    return v11;
  if ( *v7 < 53 )
    return 0;
  v12 = v7 + 1;
  if ( !a4 )
    return v11;
  while ( *v12 == 48 )
    ++v12;
  if ( *v12 )
    return v11;
  if ( v7 != a1 )
    return *(v7 - 1) & 1;
  return 0;
}


// --- Function: sub_1400122E0 ---
__int64 __fastcall sub_1400122E0(_BYTE *a1, unsigned __int64 a2, int a3, __int64 a4, int a5, int a6, __int64 a7)
{
  unsigned int v9; // ebx
  int v11; // eax
  char *v12; // rcx
  char *v13; // rbx
  char *v14; // rdx
  char v15; // al
  __int64 v16; // r8

  if ( !a1 || !a2 )
    goto LABEL_2;
  v11 = 0;
  *a1 = 0;
  if ( a3 > 0 )
    v11 = a3;
  if ( a2 <= v11 + 1 )
  {
    v9 = 34;
    goto LABEL_3;
  }
  if ( !a4 )
  {
LABEL_2:
    v9 = 22;
LABEL_3:
    *(_DWORD *)(a7 + 44) = v9;
    *(_BYTE *)(a7 + 48) = 1;
    sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, a7);
    return v9;
  }
  v12 = *(char **)(a4 + 8);
  v13 = a1 + 1;
  v14 = v12;
  *a1 = 48;
  while ( a3 > 0 )
  {
    v15 = *v14;
    if ( *v14 )
      ++v14;
    else
      v15 = 48;
    *v13++ = v15;
    --a3;
  }
  *v13 = 0;
  if ( a3 >= 0 && sub_140012210(v12, v14, *(_DWORD *)a4, a5, a6) )
  {
    while ( *--v13 == 57 )
      *v13 = 48;
    ++*v13;
  }
  if ( *a1 == 49 )
  {
    ++*(_DWORD *)(a4 + 4);
  }
  else
  {
    v16 = -1i64;
    do
      ++v16;
    while ( a1[v16 + 1] );
    sub_140018160(a1, a1 + 1, v16 + 1);
  }
  return 0i64;
}


// --- Function: sub_1400123F0 ---
__int64 __fastcall sub_1400123F0(char *a1, unsigned int *a2)
{
  unsigned int v4; // edi
  __int64 v5; // r10
  __int64 v6; // rbp
  unsigned __int64 v7; // r12
  int v8; // ebp
  unsigned int v9; // ebx
  __int64 result; // rax
  unsigned int v11; // edi
  __int64 v12; // r14
  unsigned __int64 v13; // rdi
  __int64 v14; // r8
  unsigned __int64 v15; // r8
  __int64 v16; // rdx
  int v17; // er8
  int v18; // er9
  signed __int64 v19; // r11
  char *v20; // rcx
  unsigned int v21; // er9
  unsigned int v22; // er11
  bool v23; // zf
  int v24; // eax
  int v25; // ebx
  char v26; // r14
  unsigned int v27; // eax
  unsigned int v28; // er9
  unsigned int v29; // er11
  int v30; // er12
  __int64 v31; // r11
  __int64 v32; // r13
  unsigned int v33; // edx
  __int64 v34; // r11
  unsigned __int64 v35; // r8
  unsigned __int64 v36; // r9
  unsigned __int64 v37; // r8
  unsigned __int64 v38; // rax
  unsigned __int64 v39; // rax
  unsigned __int64 v40; // r10
  unsigned int v41; // er11
  unsigned int *v42; // r14
  __int64 v43; // rax
  unsigned __int64 v44; // r10
  unsigned int v45; // er8
  __int64 v46; // rcx
  unsigned int v47; // eax
  unsigned __int64 v48; // rdx
  unsigned int *v49; // r11
  unsigned int v50; // er10
  unsigned __int64 v51; // r8
  __int64 v52; // rax
  __int64 v53; // rcx
  char *v54; // rdx
  __int64 v55; // rax
  unsigned __int64 v56; // r8
  unsigned int v57; // er10
  unsigned int i; // ecx
  __int64 v59; // rax
  unsigned __int64 v60; // [rsp+20h] [rbp-238h]
  unsigned __int64 v61; // [rsp+28h] [rbp-230h]
  __int64 v62; // [rsp+30h] [rbp-228h]
  char v63; // [rsp+38h] [rbp-220h]
  char Source[468]; // [rsp+44h] [rbp-214h] BYREF
  char v65; // [rsp+260h] [rbp+8h]
  unsigned int v67; // [rsp+270h] [rbp+18h]
  unsigned int v68; // [rsp+278h] [rbp+20h]

  if ( !*(_DWORD *)a1 )
    return 0i64;
  v4 = *a2;
  if ( !*a2 )
    return 0i64;
  v5 = (unsigned int)(*(_DWORD *)a1 - 1);
  v6 = v4 - 1;
  if ( v4 == 1 )
  {
    v7 = a2[1];
    v8 = 0;
    if ( (_DWORD)v7 == 1 )
    {
      v9 = *((_DWORD *)a1 + 1);
      *(_DWORD *)a1 = 0;
      memcpy_s(a1 + 4, 0x1CCui64, Source, 0i64);
      return v9;
    }
    else if ( *(_DWORD *)a1 == 1 )
    {
      v11 = *((_DWORD *)a1 + 1);
      *(_DWORD *)a1 = 0;
      memcpy_s(a1 + 4, 0x1CCui64, Source, 0i64);
      *((_DWORD *)a1 + 1) = v11 % (unsigned int)v7;
      LOBYTE(v8) = v11 % (unsigned int)v7 != 0;
      result = v11 / (unsigned int)v7;
      *(_DWORD *)a1 = v8;
    }
    else
    {
      v12 = 0i64;
      v13 = 0i64;
      if ( *(_DWORD *)a1 )
      {
        do
        {
          v14 = *(unsigned int *)&a1[4 * v5 + 4];
          v5 = (unsigned int)(v5 - 1);
          v15 = (v13 << 32) | v14;
          v12 = (unsigned int)(v15 / v7) + (v12 << 32);
          v13 = v15 % v7;
        }
        while ( (_DWORD)v5 != -1 );
      }
      *(_DWORD *)a1 = 0;
      memcpy_s(a1 + 4, 0x1CCui64, Source, 0i64);
      *(_QWORD *)(a1 + 4) = v13;
      result = v12;
      LOBYTE(v8) = HIDWORD(v13) != 0;
      *(_DWORD *)a1 = v8 + 1;
    }
    return result;
  }
  if ( (unsigned int)v6 > (unsigned int)v5 )
    return 0i64;
  v16 = (int)v5;
  v17 = v5 - v6;
  v18 = *(_DWORD *)a1 - 1;
  if ( (int)v5 < (__int64)((int)v5 - (int)v6) )
    goto LABEL_18;
  v19 = (char *)&a2[-v17] - a1;
  v20 = &a1[4 * (int)v5 + 4];
  while ( *(_DWORD *)&v20[v19] == *(_DWORD *)v20 )
  {
    --v18;
    --v16;
    v20 -= 4;
    if ( v16 < v17 )
      goto LABEL_18;
  }
  if ( a2[v18 - v17 + 1] < *(_DWORD *)&a1[4 * v18 + 4] )
LABEL_18:
    ++v17;
  if ( !v17 )
    return 0i64;
  v21 = a2[v6 + 1];
  v22 = a2[v4 - 1];
  v23 = !_BitScanReverse((unsigned int *)&v24, v21);
  v67 = v22;
  if ( v23 )
  {
    v25 = 32;
    v65 = 0;
    v26 = 0;
    goto LABEL_24;
  }
  v25 = 31 - v24;
  v26 = 32 - (31 - v24);
  v65 = v26;
  if ( v24 != 31 )
  {
LABEL_24:
    v27 = v21 << v25;
    v28 = v22 >> v26;
    v29 = v22 << v25;
    v21 = v27 | v28;
    v67 = v29;
    if ( v4 > 2 )
      v67 = (a2[v4 - 2] >> v26) | v29;
  }
  v30 = v17 - 1;
  v62 = 0i64;
  v31 = 0i64;
  if ( v17 - 1 >= 0 )
  {
    v63 = v26;
    v32 = v30 + v4;
    v61 = v21;
    do
    {
      if ( (unsigned int)v32 > (unsigned int)v5 )
        v33 = 0;
      else
        v33 = *(_DWORD *)&a1[4 * v32 + 4];
      v68 = v33;
      v34 = *(unsigned int *)&a1[4 * (unsigned int)(v32 - 2) + 4];
      LODWORD(v60) = *(_DWORD *)&a1[4 * (unsigned int)(v32 - 1) + 4];
      HIDWORD(v60) = v33;
      if ( v25 )
      {
        v35 = (v60 << v25) | ((unsigned __int64)(unsigned int)v34 >> v63);
        v34 = (unsigned int)((_DWORD)v34 << v25);
        if ( (unsigned int)v32 >= 3 )
          v34 = (*(_DWORD *)&a1[4 * (unsigned int)(v32 - 3) + 4] >> v26) | (unsigned int)v34;
      }
      else
      {
        v35 = v60;
      }
      v36 = v35 / v61;
      v37 = (unsigned int)(v35 % v61);
      if ( v36 > 0xFFFFFFFF )
      {
        v38 = v36 - 0xFFFFFFFF;
        v36 = 0xFFFFFFFFi64;
        v37 += v61 * v38;
      }
      if ( v37 <= 0xFFFFFFFF )
      {
        v39 = v36 * v67;
        do
        {
          if ( v39 <= (v34 | (v37 << 32)) )
            break;
          --v36;
          v39 -= v67;
          v37 += v61;
        }
        while ( v37 <= 0xFFFFFFFF );
        v26 = v65;
      }
      if ( v36 )
      {
        v40 = 0i64;
        v41 = 0;
        if ( v4 )
        {
          v42 = a2 + 1;
          do
          {
            v43 = *v42++;
            v44 = v36 * v43 + v40;
            v45 = v44;
            v46 = v41 + v30;
            v47 = *(_DWORD *)&a1[4 * v46 + 4];
            v48 = HIDWORD(v44);
            v40 = HIDWORD(v44) + 1;
            if ( v47 >= v45 )
              v40 = v48;
            ++v41;
            *(_DWORD *)&a1[4 * v46 + 4] = v47 - v45;
          }
          while ( v41 < v4 );
          v26 = v65;
        }
        v49 = a2 + 1;
        if ( v68 < v40 )
        {
          v50 = 0;
          if ( v4 )
          {
            v51 = 0i64;
            do
            {
              v52 = v50 + v30;
              ++v50;
              v53 = *(unsigned int *)&a1[4 * v52 + 4];
              v54 = &a1[4 * v52];
              v55 = *v49++;
              v56 = v53 + v55 + v51;
              *((_DWORD *)v54 + 1) = v56;
              v51 = HIDWORD(v56);
            }
            while ( v50 < v4 );
          }
          LODWORD(v36) = v36 - 1;
        }
        LODWORD(v5) = v32 - 1;
      }
      v32 = (unsigned int)(v32 - 1);
      v31 = (unsigned int)v36 + (v62 << 32);
      --v30;
      v62 = v31;
    }
    while ( v30 >= 0 );
  }
  v57 = v5 + 1;
  for ( i = v57; i < *(_DWORD *)a1; *(_DWORD *)&a1[4 * v59 + 4] = 0 )
    v59 = i++;
  for ( *(_DWORD *)a1 = v57; v57; *(_DWORD *)a1 = v57 )
  {
    if ( *(_DWORD *)&a1[4 * --v57 + 4] )
      break;
  }
  return v31;
}


// --- Function: sub_14001288C ---
__int64 __fastcall sub_14001288C(__int64 a1, int a2, unsigned int a3, __int64 a4, char *a5, rsize_t SizeInBytes)
{
  unsigned int v8; // er15
  double v9; // rbx
  int v10; // eax
  const char *v11; // r8
  int v12; // eax
  int v13; // eax
  int v14; // eax
  int v15; // eax
  unsigned __int64 v16; // rbx
  unsigned int v17; // er12
  double v18; // xmm0_8
  double v19; // xmm0_8
  unsigned __int64 v20; // rbx
  unsigned int v21; // edx
  __int64 v22; // r8
  unsigned int v23; // er11
  unsigned int v24; // er8
  int v25; // ebx
  bool v26; // zf
  int v27; // eax
  int v28; // eax
  unsigned int v29; // er14
  __int64 v30; // r10
  __int64 v31; // rax
  __int64 v32; // rcx
  int v33; // er9
  int v34; // edx
  __int64 v35; // rcx
  unsigned int v36; // er12
  unsigned int v37; // er11
  unsigned int v38; // er8
  int v39; // ebx
  int v40; // eax
  int v41; // eax
  __int64 v42; // r10
  __int64 v43; // rax
  __int64 v44; // rcx
  int v45; // er9
  int v46; // edx
  __int64 v47; // rcx
  __int64 v48; // r8
  int v49; // eax
  int v50; // eax
  __int64 v51; // rdi
  unsigned __int64 v52; // r8
  unsigned int v53; // eax
  __int64 v54; // r10
  __int64 v55; // r8
  int v56; // er9
  unsigned int v57; // ecx
  int v58; // eax
  int v59; // eax
  unsigned int v60; // eax
  __int64 v61; // r10
  __int64 v62; // r8
  int v63; // er9
  unsigned int v64; // ecx
  unsigned int v65; // eax
  unsigned int v66; // ecx
  int v67; // eax
  __int64 v68; // rax
  __int64 v69; // rdi
  __int64 v70; // rcx
  __int64 v71; // rsi
  __int64 v72; // rbx
  unsigned int v73; // er9
  unsigned __int64 v74; // r8
  __int64 v75; // r10
  __int64 v76; // r9
  unsigned __int64 v77; // rcx
  __int64 v78; // rbx
  unsigned __int64 v79; // r8
  __int64 v80; // r9
  unsigned __int64 v81; // rcx
  char v82; // al
  char *v83; // rsi
  char *v84; // rbx
  unsigned __int64 v85; // r8
  __int64 v86; // r9
  unsigned __int64 v87; // r8
  unsigned int v88; // ebx
  int *p_Source; // rcx
  int *v90; // rdx
  __int64 v91; // r10
  __int64 v92; // rsi
  unsigned __int64 v93; // r11
  unsigned int v94; // er8
  __int64 v95; // rdi
  int v96; // eax
  unsigned __int64 v97; // rdx
  int v98; // eax
  __int64 v99; // rdx
  unsigned __int64 v100; // rcx
  unsigned __int64 v101; // r8
  int v102; // eax
  unsigned int v103; // eax
  unsigned __int64 v104; // r8
  __int64 v105; // r9
  unsigned __int64 v106; // rcx
  int v107; // ecx
  unsigned int v108; // eax
  unsigned int v109; // edx
  int v110; // eax
  __int64 v111; // rdi
  __int64 v112; // rcx
  __int64 v113; // rsi
  __int64 v114; // rbx
  unsigned int v115; // er9
  unsigned __int64 v116; // r8
  __int64 v117; // r10
  __int64 v118; // r9
  unsigned __int64 v119; // rcx
  __int64 v120; // rbx
  unsigned __int64 v121; // r8
  __int64 v122; // r9
  unsigned __int64 v123; // rcx
  char v124; // al
  unsigned int v125; // er11
  int *v126; // rcx
  int *v127; // rdx
  __int64 v128; // r10
  __int64 v129; // rsi
  unsigned __int64 v130; // rbx
  unsigned int v131; // er8
  __int64 v132; // rdi
  int v133; // eax
  unsigned __int64 v134; // rdx
  int v135; // eax
  __int64 v136; // rdx
  unsigned __int64 v137; // rcx
  unsigned __int64 v138; // r8
  unsigned int v139; // ecx
  unsigned int v140; // eax
  unsigned __int64 v141; // r8
  __int64 v142; // r9
  unsigned __int64 v143; // rcx
  int v144; // eax
  int v145; // edi
  unsigned __int64 v146; // r8
  __int64 v147; // r9
  unsigned __int64 v148; // r8
  unsigned int v149; // eax
  rsize_t v150; // rdi
  char *v151; // rdi
  char v152; // si
  unsigned int v153; // er9
  unsigned __int64 v154; // r8
  __int64 v155; // r10
  unsigned __int64 v156; // rcx
  unsigned int v157; // er8
  unsigned int i; // er9
  char v159; // cl
  __int64 v160; // rax
  unsigned int v162; // [rsp+30h] [rbp-D0h]
  unsigned int v163; // [rsp+34h] [rbp-CCh]
  unsigned int v164; // [rsp+34h] [rbp-CCh]
  unsigned int v165; // [rsp+38h] [rbp-C8h]
  unsigned int v166; // [rsp+38h] [rbp-C8h]
  unsigned int v167[2]; // [rsp+40h] [rbp-C0h] BYREF
  unsigned int v168; // [rsp+48h] [rbp-B8h]
  double X; // [rsp+50h] [rbp-B0h]
  double v170; // [rsp+58h] [rbp-A8h]
  unsigned int v171; // [rsp+60h] [rbp-A0h]
  unsigned int v172; // [rsp+64h] [rbp-9Ch] BYREF
  unsigned int NewValue; // [rsp+68h] [rbp-98h] BYREF
  unsigned int Mask; // [rsp+6Ch] [rbp-94h]
  fenv_t Env; // [rsp+70h] [rbp-90h] BYREF
  char v176; // [rsp+78h] [rbp-88h]
  unsigned int CurrentState; // [rsp+80h] [rbp-80h] BYREF
  char *v178; // [rsp+88h] [rbp-78h]
  int *v179; // [rsp+90h] [rbp-70h]
  __int64 v180; // [rsp+98h] [rbp-68h]
  unsigned int v181; // [rsp+A0h] [rbp-60h] BYREF
  int Destination[115]; // [rsp+A4h] [rbp-5Ch] BYREF
  unsigned int v183; // [rsp+270h] [rbp+170h] BYREF
  unsigned int v184[115]; // [rsp+274h] [rbp+174h] BYREF
  unsigned int v185; // [rsp+440h] [rbp+340h]
  unsigned int Source; // [rsp+444h] [rbp+344h] BYREF
  int v187; // [rsp+448h] [rbp+348h]
  int v188; // [rsp+610h] [rbp+510h]
  int v189[115]; // [rsp+614h] [rbp+514h] BYREF

  *(_QWORD *)&X = a1;
  v178 = a5;
  v180 = a4;
  v172 = a3;
  fegetenv(&Env);
  v8 = 1;
  if ( (Env._Fe_ctl & 0x1F) == 31 )
  {
    v176 = 0;
  }
  else
  {
    sub_140015F78(&Env);
    v176 = 1;
  }
  v9 = X;
  v10 = 32;
  *(_QWORD *)(a4 + 8) = a5;
  if ( v9 < 0.0 )
    v10 = 45;
  *(_DWORD *)a4 = v10;
  controlfp_s(&CurrentState, 0, 0);
  if ( ((*(_QWORD *)&v9 >> 52) & 0x7FFi64) != 0 )
  {
    if ( ((*(_QWORD *)&v9 >> 52) & 0x7FFi64) != 2047 )
      goto LABEL_28;
    if ( (*(_QWORD *)&v9 & 0xFFFFFFFFFFFFFi64) != 0 )
    {
      if ( v9 < 0.0 && (*(_QWORD *)&v9 & 0xFFFFFFFFFFFFFi64) == 0x8000000000000i64 )
        v12 = 4;
      else
        v12 = (((*(_QWORD *)&v9 >> 51) & 1) == 0) | 2;
    }
    else
    {
      v12 = 1;
    }
    *(_DWORD *)(a4 + 4) = 1;
    v13 = v12 - 1;
    if ( !v13 )
    {
      if ( !strcpy_s(a5, SizeInBytes, "1#INF") )
      {
        v8 = 0;
        goto LABEL_309;
      }
      goto LABEL_312;
    }
    v14 = v13 - 1;
    if ( v14 )
    {
      v15 = v14 - 1;
      if ( v15 )
      {
        if ( v15 != 1 )
          goto LABEL_28;
        v11 = "1#IND";
      }
      else
      {
        v11 = "1#SNAN";
      }
    }
    else
    {
      v11 = "1#QNAN";
    }
LABEL_22:
    if ( !strcpy_s(a5, SizeInBytes, v11) )
      goto LABEL_309;
LABEL_312:
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
  if ( (*(_QWORD *)&v9 & 0xFFFFFFFFFFFFFi64) == 0 || (CurrentState & 0x1000000) != 0 )
  {
    *(_DWORD *)(a4 + 4) = 0;
    v11 = (const char *)&unk_14002143C;
    goto LABEL_22;
  }
LABEL_28:
  *(_QWORD *)&X = *(_QWORD *)&v9 & 0x7FFFFFFFFFFFFFFFi64;
  Mask = 524319;
  controlfp_s(&NewValue, 0, 0);
  controlfp_s(v167, 0x8001Fu, Mask);
  v170 = X;
  v171 = a2 + 1;
  v16 = (*(_QWORD *)&X & 0xFFFFFFFFFFFFFi64)
      + (-(__int64)(((*(_QWORD *)&X >> 52) & 0x7FFi64) != 0) & 0x10000000000000i64);
  v17 = ((*(_QWORD *)&X >> 52) & 0x7FF) + 2 - (((*(_QWORD *)&X >> 52) & 0x7FFi64) != 0);
  v18 = log10(X);
  v19 = ceil(v18);
  Destination[0] = v16;
  v20 = HIDWORD(v16);
  Destination[1] = v20;
  v162 = (((int)v19 - 0x7FFFFFFF) & 0xFFFFFFFE) != 0 ? (int)v19 : 0;
  v21 = ((_DWORD)v20 != 0) + 1;
  v181 = v21;
  if ( v17 < 0x434 )
  {
    if ( v17 != 54 )
    {
      v187 = 0x100000;
      Source = 0;
      v185 = 2;
      if ( (_DWORD)v20 )
      {
        v48 = 0i64;
        while ( *(&Source + v48) == Destination[v48] )
        {
          v48 = (unsigned int)(v48 + 1);
          if ( (_DWORD)v48 == 2 )
          {
            v167[0] = 0;
            v26 = !_BitScanReverse((unsigned int *)&v49, v20);
            if ( v26 )
              v50 = 0;
            else
              v50 = v49 + 1;
            v29 = v21 + ((unsigned int)(32 - v50) < 2);
            if ( v29 <= 0x73 )
            {
              v53 = v29 - 1;
              if ( v29 )
              {
                while ( 1 )
                {
                  v54 = v53;
                  v55 = v53 - 1;
                  v56 = v53 >= v21 ? 0 : Destination[v53];
                  v57 = (unsigned int)v55 >= v21 ? 0 : Destination[v55];
                  --v53;
                  Destination[v54] = (4 * v56) | (v57 >> 30);
                  if ( (_DWORD)v55 == -1 )
                    break;
                  v21 = v181;
                }
              }
            }
            else
            {
              v29 = 0;
            }
            v181 = v29;
            v51 = (1078 - v17) >> 5;
            sub_140018800(&Source, 0i64, 4 * v51);
            *(&Source + v51) = 1 << ((54 - v17) & 0x1F);
            goto LABEL_82;
          }
        }
      }
    }
    v167[0] = 0;
    v26 = !_BitScanReverse((unsigned int *)&v58, *(int *)((char *)Destination + ((_DWORD)v20 != 0 ? 4 : 0)));
    if ( v26 )
      v59 = 0;
    else
      v59 = v58 + 1;
    v29 = v21 + (v59 == 32);
    if ( v29 <= 0x73 )
    {
      v60 = v29 - 1;
      if ( v29 )
      {
        while ( 1 )
        {
          v61 = v60;
          v62 = v60 - 1;
          v63 = v60 >= v21 ? 0 : Destination[v60];
          v64 = (unsigned int)v62 >= v21 ? 0 : Destination[v62];
          --v60;
          Destination[v61] = (2 * v63) | (v64 >> 31);
          if ( (_DWORD)v62 == -1 )
            break;
          v21 = v181;
        }
      }
    }
    else
    {
      v29 = 0;
    }
    v181 = v29;
    v51 = (1077 - v17) >> 5;
    sub_140018800(&Source, 0i64, 4 * v51);
    *(&Source + v51) = 1 << ((53 - v17) & 0x1F);
LABEL_82:
    v36 = v51 + 1;
    v52 = 4i64 * (unsigned int)(v51 + 1);
    v185 = v51 + 1;
    v183 = v51 + 1;
    if ( v52 )
    {
      if ( v52 > 0x1CC )
      {
        sub_140018800(v184, 0i64, 460i64);
        *errno() = 34;
        invalid_parameter_noinfo();
      }
      else
      {
        sub_140018160(v184, &Source, v52);
      }
      v36 = v183;
    }
  }
  else
  {
    v187 = 0x100000;
    Source = 0;
    v185 = 2;
    if ( (_DWORD)v20 )
    {
      v22 = 0i64;
      while ( *(&Source + v22) == Destination[v22] )
      {
        v22 = (unsigned int)(v22 + 1);
        if ( (_DWORD)v22 == 2 )
        {
          v167[0] = 0;
          v23 = (v17 - 1074) & 0x1F;
          v24 = (v17 - 1074) >> 5;
          v25 = (1i64 << (32 - ((v17 - 50) & 0x1F))) - 1;
          v26 = !_BitScanReverse((unsigned int *)&v27, Destination[v21 - 1]);
          if ( v26 )
            v28 = 0;
          else
            v28 = v27 + 1;
          if ( v21 + v24 > 0x73 || (v29 = v24 + v21 + (v23 > 32 - v28), v29 > 0x73) )
          {
            v29 = 0;
          }
          else
          {
            v30 = v29 - 1;
            if ( (_DWORD)v30 != v24 - 1 )
            {
              while ( 1 )
              {
                v31 = (unsigned int)v30 - v24;
                v32 = (unsigned int)(v31 - 1);
                v33 = (unsigned int)v31 >= v21 ? 0 : Destination[v31];
                v34 = (unsigned int)v32 >= v21 ? 0 : Destination[v32];
                Destination[v30] = ((v25 & v33) << v23) | ((~v25 & (unsigned int)v34) >> (32 - v23));
                v30 = (unsigned int)(v30 - 1);
                if ( (_DWORD)v30 == v24 - 1 )
                  break;
                v21 = v181;
              }
            }
            v35 = 0i64;
            if ( v24 )
            {
              do
              {
                Destination[v35] = 0;
                v35 = (unsigned int)(v35 + 1);
              }
              while ( (_DWORD)v35 != v24 );
            }
          }
          v181 = v29;
          v36 = 1;
          v183 = 1;
          v184[0] = 4;
          goto LABEL_111;
        }
      }
    }
    v167[0] = 0;
    v37 = (v17 - 1075) & 0x1F;
    v38 = (v17 - 1075) >> 5;
    v39 = (1i64 << (32 - ((v17 - 51) & 0x1F))) - 1;
    v26 = !_BitScanReverse((unsigned int *)&v40, Destination[v21 - 1]);
    if ( v26 )
      v41 = 0;
    else
      v41 = v40 + 1;
    if ( v21 + v38 > 0x73 || (v29 = v38 + v21 + (v37 > 32 - v41), v29 > 0x73) )
    {
      v29 = 0;
    }
    else
    {
      v42 = v29 - 1;
      if ( (_DWORD)v42 != v38 - 1 )
      {
        while ( 1 )
        {
          v43 = (unsigned int)v42 - v38;
          v44 = (unsigned int)(v43 - 1);
          v45 = (unsigned int)v43 >= v21 ? 0 : Destination[v43];
          v46 = (unsigned int)v44 >= v21 ? 0 : Destination[v44];
          Destination[v42] = ((v39 & v45) << v37) | ((~v39 & (unsigned int)v46) >> (32 - v37));
          v42 = (unsigned int)(v42 - 1);
          if ( (_DWORD)v42 == v38 - 1 )
            break;
          v21 = v181;
        }
      }
      v47 = 0i64;
      if ( v38 )
      {
        do
        {
          Destination[v47] = 0;
          v47 = (unsigned int)(v47 + 1);
        }
        while ( (_DWORD)v47 != v38 );
      }
    }
    v181 = v29;
    v36 = 1;
    v183 = 1;
    v184[0] = 2;
  }
LABEL_111:
  if ( (v162 & 0x80000000) == 0 )
  {
    v65 = v162 / 0xA;
    LODWORD(X) = v162 / 0xA;
    v66 = v162 / 0xA;
    v165 = v162 / 0xA;
    if ( !(v162 / 0xA) )
    {
LABEL_184:
      v102 = 10 * v65;
      if ( v162 != v102 )
      {
        v103 = dword_140021418[v162 - v102 - 1];
        if ( !v103 )
          goto LABEL_142;
        if ( v103 != 1 && v36 )
        {
          LODWORD(v104) = 0;
          v105 = 0i64;
          do
          {
            v106 = (unsigned int)v104 + v103 * (unsigned __int64)v184[v105];
            v184[v105] = v106;
            v104 = HIDWORD(v106);
            v105 = (unsigned int)(v105 + 1);
          }
          while ( (_DWORD)v105 != v36 );
          if ( HIDWORD(v106) )
          {
            if ( v183 >= 0x73 )
              goto LABEL_142;
            v184[v183] = HIDWORD(v106);
            v36 = v183 + 1;
            goto LABEL_143;
          }
          v36 = v183;
        }
      }
LABEL_144:
      v83 = v178;
      v84 = v178;
      if ( v29 )
      {
        LODWORD(v85) = 0;
        v86 = 0i64;
        do
        {
          v87 = (unsigned int)v85 + 10i64 * (unsigned int)Destination[v86];
          Destination[v86] = v87;
          v86 = (unsigned int)(v86 + 1);
          v85 = HIDWORD(v87);
        }
        while ( (_DWORD)v86 != v29 );
        if ( (_DWORD)v85 )
        {
          if ( v181 >= 0x73 )
          {
            v185 = 0;
            v181 = 0;
            memcpy_s(Destination, 0x1CCui64, &Source, 0i64);
          }
          else
          {
            Destination[v181++] = v85;
          }
        }
      }
      goto LABEL_270;
    }
    while ( 1 )
    {
      v67 = v66;
      if ( v66 > 0x26 )
        v67 = 38;
      v168 = v67;
      v68 = (unsigned int)(v67 - 1);
      v69 = (unsigned int)v68;
      v70 = (unsigned __int8)byte_140021382[4 * v68];
      v71 = (unsigned __int8)byte_140021383[4 * v68];
      v72 = 4 * v70;
      v185 = v71 + v70;
      sub_140018800(&Source, 0i64, 4 * v70);
      sub_140018160(
        (char *)&Source + v72,
        (char *)&unk_140020A70 + 4 * (unsigned __int16)word_140021380[2 * v69],
        4 * v71);
      v73 = v185;
      if ( v185 > 1 )
      {
        if ( v36 > 1 )
        {
          v88 = v36;
          p_Source = (int *)&Source;
          if ( v185 >= v36 )
            p_Source = (int *)v184;
          if ( v185 < v36 )
            v88 = v185;
          v170 = *(double *)&p_Source;
          v163 = v88;
          v90 = (int *)v184;
          if ( v185 >= v36 )
            v90 = (int *)&Source;
          *(_QWORD *)v167 = v90;
          if ( v185 < v36 )
            v73 = v36;
          v36 = 0;
          v91 = 0i64;
          v188 = 0;
          while ( 1 )
          {
            v92 = (unsigned int)p_Source[v91];
            if ( (_DWORD)v92 )
            {
              LODWORD(v93) = 0;
              v94 = v91;
              if ( v73 )
              {
                while ( v94 != 115 )
                {
                  v95 = v94;
                  if ( v94 == v36 )
                  {
                    v189[v94] = 0;
                    v188 = v94 + 1;
                  }
                  v96 = v94++;
                  v97 = (unsigned int)v189[v95] + (unsigned int)v93 + v92 * (unsigned int)v90[(unsigned int)(v96 - v91)];
                  v189[v95] = v97;
                  v36 = v188;
                  v93 = HIDWORD(v97);
                  if ( v94 - (_DWORD)v91 == v73 )
                    break;
                  v90 = *(int **)v167;
                }
                if ( (_DWORD)v93 )
                {
                  while ( v94 != 115 )
                  {
                    v98 = v94 + 1;
                    v99 = v94;
                    v26 = v94++ == v36;
                    if ( v26 )
                    {
                      v189[v99] = 0;
                      v188 = v98;
                    }
                    v100 = (unsigned int)v189[v99] + (unsigned __int64)(unsigned int)v93;
                    v189[v99] = v100;
                    v36 = v188;
                    LODWORD(v93) = HIDWORD(v100);
                    if ( !HIDWORD(v100) )
                      goto LABEL_173;
                  }
LABEL_142:
                  v36 = 0;
LABEL_143:
                  v183 = v36;
                  goto LABEL_144;
                }
LABEL_173:
                v88 = v163;
              }
              if ( v94 == 115 )
                goto LABEL_142;
              p_Source = *(int **)&v170;
              v90 = *(int **)v167;
            }
            else if ( (_DWORD)v91 == v36 )
            {
              v189[v91] = 0;
              v36 = v91 + 1;
              v188 = v91 + 1;
            }
            v91 = (unsigned int)(v91 + 1);
            if ( (_DWORD)v91 == v88 )
            {
              v101 = 4i64 * v36;
              v183 = v36;
              if ( v101 )
              {
                if ( v101 > 0x1CC )
                {
                  sub_140018800(v184, 0i64, 460i64);
                  *errno() = 34;
                  invalid_parameter_noinfo();
                }
                else
                {
                  sub_140018160(v184, v189, v101);
                }
                v36 = v183;
              }
              goto LABEL_182;
            }
          }
        }
        v78 = v184[0];
        v79 = 4i64 * v185;
        v36 = v185;
        v183 = v185;
        if ( v79 )
        {
          if ( v79 > 0x1CC )
          {
            sub_140018800(v184, 0i64, 460i64);
            *errno() = 34;
            invalid_parameter_noinfo();
          }
          else
          {
            sub_140018160(v184, &Source, v79);
          }
          v36 = v183;
        }
        if ( !(_DWORD)v78 )
        {
LABEL_117:
          v36 = 0;
          goto LABEL_137;
        }
        if ( (_DWORD)v78 == 1 || !v36 )
          goto LABEL_140;
        LODWORD(v74) = 0;
        v80 = 0i64;
        do
        {
          v81 = (unsigned int)v74 + v78 * v184[v80];
          v184[v80] = v81;
          v74 = HIDWORD(v81);
          v80 = (unsigned int)(v80 + 1);
        }
        while ( (_DWORD)v80 != v36 );
      }
      else
      {
        if ( !Source )
          goto LABEL_117;
        if ( Source == 1 || !v36 )
          goto LABEL_140;
        LODWORD(v74) = 0;
        v75 = Source;
        v76 = 0i64;
        do
        {
          v77 = (unsigned int)v74 + v75 * v184[v76];
          v184[v76] = v77;
          v74 = HIDWORD(v77);
          v76 = (unsigned int)(v76 + 1);
        }
        while ( (_DWORD)v76 != v36 );
      }
      if ( !(_DWORD)v74 )
        break;
      if ( v183 < 0x73 )
      {
        v184[v183] = v74;
        v36 = v183 + 1;
LABEL_137:
        v183 = v36;
LABEL_140:
        v82 = 1;
        goto LABEL_141;
      }
      v36 = 0;
      v82 = 0;
      v183 = 0;
LABEL_141:
      if ( !v82 )
        goto LABEL_142;
LABEL_182:
      v26 = v165 == v168;
      v66 = v165 - v168;
      v165 -= v168;
      if ( v26 )
      {
        v65 = LODWORD(X);
        goto LABEL_184;
      }
    }
    v36 = v183;
    goto LABEL_140;
  }
  v107 = -v162;
  v168 = -v162;
  v108 = -v162 / 0xA;
  v167[0] = v108;
  v109 = v108;
  v164 = v108;
  if ( !v108 )
    goto LABEL_259;
  while ( 1 )
  {
    v110 = v109;
    if ( v109 > 0x26 )
      v110 = 38;
    LODWORD(X) = v110;
    v111 = (unsigned int)(v110 - 1);
    v112 = (unsigned __int8)byte_140021382[4 * v111];
    v113 = (unsigned __int8)byte_140021383[4 * v111];
    v114 = 4 * v112;
    v185 = v113 + v112;
    sub_140018800(&Source, 0i64, 4 * v112);
    sub_140018160(
      (char *)&Source + v114,
      (char *)&unk_140020A70 + 4 * (unsigned __int16)word_140021380[2 * v111],
      4 * v113);
    v115 = v185;
    if ( v185 <= 1 )
    {
      if ( !Source )
        goto LABEL_199;
      if ( Source == 1 || !v29 )
        goto LABEL_222;
      LODWORD(v116) = 0;
      v117 = Source;
      v118 = 0i64;
      do
      {
        v119 = (unsigned int)v116 + v117 * (unsigned int)Destination[v118];
        Destination[v118] = v119;
        v116 = HIDWORD(v119);
        v118 = (unsigned int)(v118 + 1);
      }
      while ( (_DWORD)v118 != v29 );
      goto LABEL_216;
    }
    if ( v29 > 1 )
      break;
    v120 = (unsigned int)Destination[0];
    v121 = 4i64 * v185;
    v29 = v185;
    v181 = v185;
    if ( v121 )
    {
      if ( v121 > 0x1CC )
      {
        sub_140018800(Destination, 0i64, 460i64);
        *errno() = 34;
        invalid_parameter_noinfo();
      }
      else
      {
        sub_140018160(Destination, &Source, v121);
      }
      v29 = v181;
    }
    if ( !(_DWORD)v120 )
    {
LABEL_199:
      v29 = 0;
      goto LABEL_219;
    }
    if ( (_DWORD)v120 == 1 || !v29 )
      goto LABEL_222;
    LODWORD(v116) = 0;
    v122 = 0i64;
    do
    {
      v123 = (unsigned int)v116 + v120 * (unsigned int)Destination[v122];
      Destination[v122] = v123;
      v116 = HIDWORD(v123);
      v122 = (unsigned int)(v122 + 1);
    }
    while ( (_DWORD)v122 != v29 );
LABEL_216:
    if ( !(_DWORD)v116 )
    {
      v29 = v181;
      goto LABEL_222;
    }
    if ( v181 < 0x73 )
    {
      Destination[v181] = v116;
      v29 = v181 + 1;
LABEL_219:
      v181 = v29;
LABEL_222:
      v124 = 1;
      goto LABEL_223;
    }
    v29 = 0;
    v124 = 0;
    v181 = 0;
LABEL_223:
    if ( !v124 )
      goto LABEL_224;
LABEL_257:
    v26 = v164 == LODWORD(X);
    v109 = v164 - LODWORD(X);
    v164 -= LODWORD(X);
    if ( v26 )
    {
      v107 = v168;
      v108 = v167[0];
LABEL_259:
      v139 = v107 - 10 * v108;
      if ( !v139 )
        goto LABEL_144;
      v140 = dword_140021418[v139 - 1];
      if ( v140 )
      {
        if ( v140 == 1 || !v29 )
          goto LABEL_144;
        LODWORD(v141) = 0;
        v142 = 0i64;
        do
        {
          v143 = (unsigned int)v141 + v140 * (unsigned __int64)(unsigned int)Destination[v142];
          Destination[v142] = v143;
          v141 = HIDWORD(v143);
          v142 = (unsigned int)(v142 + 1);
        }
        while ( (_DWORD)v142 != v29 );
        if ( !HIDWORD(v143) )
        {
          v29 = v181;
          goto LABEL_144;
        }
        if ( v181 < 0x73 )
        {
          Destination[v181] = HIDWORD(v143);
          v29 = ++v181;
          goto LABEL_144;
        }
      }
      goto LABEL_224;
    }
  }
  v125 = v29;
  v126 = (int *)&Source;
  if ( v185 >= v29 )
    v126 = Destination;
  if ( v185 < v29 )
    v125 = v185;
  v179 = v126;
  v166 = v125;
  v127 = Destination;
  if ( v185 >= v29 )
    v127 = (int *)&Source;
  v170 = *(double *)&v127;
  if ( v185 < v29 )
    v115 = v29;
  v29 = 0;
  v128 = 0i64;
  v188 = 0;
  while ( 1 )
  {
    v129 = (unsigned int)v126[v128];
    if ( (_DWORD)v129 )
      break;
    if ( (_DWORD)v128 == v29 )
    {
      v189[v128] = 0;
      v29 = v128 + 1;
      v188 = v128 + 1;
    }
LABEL_251:
    v128 = (unsigned int)(v128 + 1);
    if ( (_DWORD)v128 == v125 )
    {
      v138 = 4i64 * v29;
      v181 = v29;
      if ( v138 )
      {
        if ( v138 > 0x1CC )
        {
          sub_140018800(Destination, 0i64, 460i64);
          *errno() = 34;
          invalid_parameter_noinfo();
        }
        else
        {
          sub_140018160(Destination, v189, v138);
        }
        v29 = v181;
      }
      goto LABEL_257;
    }
  }
  LODWORD(v130) = 0;
  v131 = v128;
  if ( !v115 )
  {
LABEL_249:
    if ( v131 == 115 )
      goto LABEL_224;
    v126 = v179;
    v127 = *(int **)&v170;
    goto LABEL_251;
  }
  while ( v131 != 115 )
  {
    v132 = v131;
    if ( v131 == v29 )
    {
      v189[v131] = 0;
      v188 = v131 + 1;
    }
    v133 = v131++;
    v134 = (unsigned int)v130 + (unsigned int)v189[v132] + v129 * (unsigned int)v127[(unsigned int)(v133 - v128)];
    v189[v132] = v134;
    v29 = v188;
    v130 = HIDWORD(v134);
    if ( v131 - (_DWORD)v128 == v115 )
      break;
    v127 = *(int **)&v170;
  }
  if ( !(_DWORD)v130 )
  {
LABEL_248:
    v125 = v166;
    goto LABEL_249;
  }
  while ( v131 != 115 )
  {
    v135 = v131 + 1;
    v136 = v131;
    v26 = v131++ == v29;
    if ( v26 )
    {
      v189[v136] = 0;
      v188 = v135;
    }
    v137 = (unsigned int)v130 + (unsigned __int64)(unsigned int)v189[v136];
    v189[v136] = v137;
    v29 = v188;
    LODWORD(v130) = HIDWORD(v137);
    if ( !HIDWORD(v137) )
      goto LABEL_248;
  }
LABEL_224:
  v83 = v178;
  v181 = 0;
  v84 = v178;
LABEL_270:
  v144 = sub_1400123F0((char *)&v181, &v183);
  v145 = (((int)v19 - 0x7FFFFFFF) & 0xFFFFFFFE) != 0 ? (int)v19 : 0;
  if ( v144 == 10 )
  {
    v145 = v162 + 1;
    *v83 = 49;
    v84 = v83 + 1;
    if ( v36 )
    {
      LODWORD(v146) = 0;
      v147 = 0i64;
      do
      {
        v148 = (unsigned int)v146 + 10i64 * v184[v147];
        v184[v147] = v148;
        v147 = (unsigned int)(v147 + 1);
        v146 = HIDWORD(v148);
      }
      while ( (_DWORD)v147 != v36 );
      if ( (_DWORD)v146 )
      {
        if ( v183 >= 0x73 )
        {
          v185 = 0;
          v183 = 0;
          memcpy_s(v184, 0x1CCui64, &Source, 0i64);
        }
        else
        {
          v184[v183++] = v146;
        }
      }
    }
  }
  else if ( v144 )
  {
    v84 = v83 + 1;
    *v83 = v144 + 48;
  }
  else
  {
    v145 = v162 - 1;
  }
  *(_DWORD *)(v180 + 4) = v145;
  v149 = v171;
  if ( v145 >= 0 && v171 <= 0x7FFFFFFF && !v172 )
    v149 = v145 + v171;
  v150 = v149;
  if ( SizeInBytes - 1 < v149 )
    v150 = SizeInBytes - 1;
  v151 = &v83[v150];
  v152 = 0;
  if ( v84 == v151 )
  {
LABEL_304:
    v153 = v181;
  }
  else
  {
    while ( 1 )
    {
      v153 = v181;
      if ( !v181 )
        break;
      LODWORD(v154) = 0;
      v155 = 0i64;
      do
      {
        v156 = (unsigned int)v154 + 1000000000i64 * (unsigned int)Destination[v155];
        Destination[v155] = v156;
        v154 = HIDWORD(v156);
        v155 = (unsigned int)(v155 + 1);
      }
      while ( (_DWORD)v155 != v153 );
      if ( HIDWORD(v156) )
      {
        if ( v181 >= 0x73 )
        {
          v185 = 0;
          v181 = 0;
          memcpy_s(Destination, 0x1CCui64, &Source, 0i64);
        }
        else
        {
          Destination[v181++] = HIDWORD(v156);
        }
      }
      v157 = sub_1400123F0((char *)&v181, &v183);
      for ( i = 8; i != -1; --i )
      {
        v159 = v157 % 0xA + 48;
        v157 /= 0xAu;
        if ( (int)v151 - (int)v84 > i )
        {
          v84[i] = v159;
        }
        else if ( v159 != 48 )
        {
          v152 = 1;
        }
      }
      v160 = v151 - v84;
      if ( v151 - v84 > 9 )
        v160 = 9i64;
      v84 += v160;
      if ( v84 == v151 )
        goto LABEL_304;
    }
  }
  *v84 = 0;
  if ( v153 || v152 )
    v8 = 0;
  controlfp_s(&v172, NewValue, Mask);
LABEL_309:
  if ( v176 )
    sub_140015F20(&Env);
  return v8;
}


// --- Function: sub_140013BB8 ---
__int64 __fastcall sub_140013BB8(_BYTE *a1, unsigned int a2, _QWORD *a3, __int64 a4)
{
  __int64 v6; // rcx
  char v7; // r9
  __int64 v8; // r11
  char v9; // al

  if ( !a1 )
    goto LABEL_2;
  if ( !a2 )
  {
    *a1 = 0;
LABEL_2:
    *a3 = 0i64;
    return 1i64;
  }
  if ( (a2 & 0xFFFFFF80) == 0 )
  {
    *a1 = a2;
    return 1i64;
  }
  if ( (a2 & 0xFFFFF800) == 0 )
  {
    v6 = 1i64;
    v7 = -64;
    goto LABEL_16;
  }
  if ( (a2 & 0xFFFF0000) == 0 )
  {
    if ( a2 - 55296 > 0x7FF )
    {
      v6 = 2i64;
      v7 = -32;
      goto LABEL_16;
    }
    return sub_140016938(a3, a4);
  }
  if ( (a2 & 0xFFE00000) != 0 || a2 > 0x10FFFF )
    return sub_140016938(a3, a4);
  v6 = 3i64;
  v7 = -16;
LABEL_16:
  v8 = v6;
  do
  {
    v9 = a2;
    a2 >>= 6;
    a1[v8--] = v9 & 0x3F | 0x80;
  }
  while ( v8 );
  *a1 = v7 | a2;
  return sub_140016930(v6 + 1, a3);
}


// --- Function: sub_140013C5C ---
unsigned __int64 __fastcall sub_140013C5C(__int16 *a1, int a2, int a3, int a4, __int64 a5)
{
  unsigned __int64 result; // rax
  __int16 v7; // dx
  unsigned int v8; // [rsp+30h] [rbp-18h] BYREF

  result = sub_14001694C((unsigned int)&v8, a2, a3, a4, a5);
  if ( result <= 4 )
  {
    v7 = v8;
    if ( v8 > 0xFFFF )
      v7 = -3;
    if ( a1 )
      *a1 = v7;
  }
  return result;
}


// --- Function: sub_140013CA0 ---
__int64 __fastcall sub_140013CA0(_WORD *a1, _BYTE **a2, unsigned __int64 a3, int a4, __int64 a5)
{
  _BYTE *v5; // rdi
  unsigned __int64 v7; // rbp
  _WORD *v10; // rbx
  __int64 v11; // r13
  int v12; // er8
  __int64 v13; // rdx
  __int16 v14; // cx
  unsigned int v15; // ecx
  __int64 i; // rbx
  __int64 v18; // rbp
  int v19; // er8
  __int64 v20; // rax
  unsigned int v21; // [rsp+60h] [rbp+8h] BYREF

  v5 = *a2;
  v7 = a3;
  if ( !a1 )
  {
    v18 = a5;
    for ( i = 0i64; ; ++i )
    {
      if ( *v5 )
        v19 = v5[1] ? (v5[2] != 0) + 3 : 2;
      else
        v19 = 1;
      v20 = sub_14001694C(0, (_DWORD)v5, v19, a4, v18);
      if ( v20 == -1 )
        break;
      if ( !v20 )
        return i;
      if ( v20 == 4 )
        ++i;
      v5 += v20;
    }
    *(_BYTE *)(v18 + 48) = 1;
    *(_DWORD *)(v18 + 44) = 42;
    return -1i64;
  }
  v10 = a1;
  if ( a3 )
  {
    v11 = a5;
    while ( 1 )
    {
      if ( *v5 )
        v12 = v5[1] ? (v5[2] != 0) + 3 : 2;
      else
        v12 = 1;
      v13 = sub_14001694C((unsigned int)&v21, (_DWORD)v5, v12, a4, v11);
      if ( v13 == -1 )
        break;
      if ( !v13 )
      {
        v5 = 0i64;
        *v10 = 0;
        goto LABEL_15;
      }
      v14 = v21;
      if ( v21 > 0xFFFF )
      {
        if ( v7 <= 1 )
          goto LABEL_15;
        v15 = v21 - 0x10000;
        v21 = v15;
        --v7;
        *v10++ = (v15 >> 10) | 0xD800;
        v14 = v15 & 0x3FF | 0xDC00;
      }
      *v10 = v14;
      v5 += v13;
      ++v10;
      if ( !--v7 )
        goto LABEL_15;
    }
    *a2 = v5;
    *(_BYTE *)(v11 + 48) = 1;
    *(_DWORD *)(v11 + 44) = 42;
    return -1i64;
  }
LABEL_15:
  *a2 = v5;
  return v10 - a1;
}


// --- Function: sub_140013E44 ---
bool __fastcall sub_140013E44(char a1, __int64 a2, __int64 a3)
{
  int v5; // eax
  int v6; // ebp
  __int64 v7; // rdx
  signed int v8; // edi
  bool v9; // zf
  _BYTE *v10; // rdx
  char v12; // [rsp+30h] [rbp+8h] BYREF

  v12 = a1;
  v5 = sub_14000C960(a2);
  if ( (*(_DWORD *)(a2 + 20) & 0xC0) == 0 )
    return (unsigned int)sub_140011C80(v5, (__int64)&v12, 1u, a3) == 1;
  v6 = 0;
  v7 = *(_QWORD *)(a2 + 8);
  v8 = *(_DWORD *)a2 - *(_DWORD *)(a2 + 8);
  *(_QWORD *)a2 = v7 + 1;
  *(_DWORD *)(a2 + 16) = *(_DWORD *)(a2 + 32) - 1;
  if ( v8 <= 0 )
  {
    if ( (unsigned int)(v5 + 2) <= 1 )
      v10 = &unk_140026360;
    else
      v10 = (_BYTE *)(qword_140027710[(__int64)v5 >> 6] + 72i64 * (v5 & 0x3F));
    if ( (v10[56] & 0x20) != 0 && sub_1400152BC((unsigned int)v5, 0i64, 2i64) == -1 )
    {
      _InterlockedOr((volatile signed __int32 *)(a2 + 20), 0x10u);
      return 1;
    }
  }
  else
  {
    v6 = sub_140011C80(v5, v7, v8, a3);
  }
  v9 = v6 == v8;
  **(_BYTE **)(a2 + 8) = v12;
  return v9;
}


// --- Function: sub_140013F3C ---
bool __fastcall sub_140013F3C(__int64 a1)
{
  void *osfhandle; // rax
  void *v3; // rbx
  LARGE_INTEGER FileSize; // [rsp+30h] [rbp+8h] BYREF
  LARGE_INTEGER NewFilePointer; // [rsp+38h] [rbp+10h] BYREF

  if ( (*(_DWORD *)(a1 + 20) & 8) != 0 )
    return 1;
  if ( (*(_DWORD *)(a1 + 20) & 0xC0) != 0 && *(_QWORD *)a1 == *(_QWORD *)(a1 + 8) )
    return 0;
  osfhandle = (void *)get_osfhandle(*(_DWORD *)(a1 + 24));
  v3 = osfhandle;
  if ( osfhandle == (void *)-1i64
    || !SetFilePointerEx(osfhandle, 0i64, &NewFilePointer, 1u)
    || !GetFileSizeEx(v3, &FileSize) )
  {
    return 0;
  }
  return NewFilePointer.QuadPart == FileSize.QuadPart;
}


// --- Function: sub_140013FB8 ---
__int64 __fastcall sub_140013FB8(unsigned __int8 a1, __int64 a2, __int64 a3)
{
  bool v7; // al

  sub_14000C960(a2);
  if ( (*(_DWORD *)(a2 + 20) & 6) == 0 )
  {
    *(_DWORD *)(a3 + 44) = 9;
LABEL_3:
    *(_BYTE *)(a3 + 48) = 1;
LABEL_4:
    _InterlockedOr((volatile signed __int32 *)(a2 + 20), 0x10u);
    return 0xFFFFFFFFi64;
  }
  if ( (*(_DWORD *)(a2 + 20) & 0x1000) != 0 )
  {
    *(_DWORD *)(a3 + 44) = 34;
    goto LABEL_3;
  }
  if ( (*(_DWORD *)(a2 + 20) & 1) != 0 )
  {
    v7 = sub_140013F3C(a2);
    *(_DWORD *)(a2 + 16) = 0;
    if ( !v7 )
      goto LABEL_4;
    *(_QWORD *)a2 = *(_QWORD *)(a2 + 8);
    _InterlockedAnd((volatile signed __int32 *)(a2 + 20), 0xFFFFFFFE);
  }
  _InterlockedOr((volatile signed __int32 *)(a2 + 20), 2u);
  _InterlockedAnd((volatile signed __int32 *)(a2 + 20), 0xFFFFFFF7);
  *(_DWORD *)(a2 + 16) = 0;
  if ( (*(_DWORD *)(a2 + 20) & 0x4C0) == 0 && !sub_14000DEB0((FILE *)a2) )
    sub_140015E30(a2);
  if ( !sub_140013E44(a1, a2, a3) )
    goto LABEL_4;
  return a1;
}


// --- Function: sub_140014500 ---
__int64 __fastcall sub_140014500(_BYTE *a1, __int64 a2, __int64 a3, __int64 a4)
{
  unsigned int v4; // er10
  int *v6; // rax
  unsigned int v7; // ebx
  __int64 v9; // rbx
  _BYTE *v10; // rdx
  __int64 v11; // r8
  __int64 v12; // rdi
  char v13; // al
  char v14; // al
  __int64 v15; // rsi
  __int64 v16; // rax

  v4 = 0;
  if ( a4 )
  {
    if ( !a1 )
      goto LABEL_4;
  }
  else if ( !a1 )
  {
    if ( !a2 )
      return v4;
    goto LABEL_4;
  }
  if ( !a2 )
  {
LABEL_4:
    v6 = errno();
    v7 = 22;
LABEL_5:
    *v6 = v7;
    invalid_parameter_noinfo();
    return v7;
  }
  if ( !a4 )
  {
    *a1 = 0;
    return v4;
  }
  if ( !a3 )
  {
    *a1 = 0;
    goto LABEL_4;
  }
  v9 = a3 - (_QWORD)a1;
  v10 = a1;
  v11 = a2;
  v12 = a4;
  if ( a4 == -1 )
  {
    while ( 1 )
    {
      v13 = v10[v9];
      *v10++ = v13;
      if ( !v13 )
        break;
      if ( !--v11 )
        goto LABEL_24;
    }
  }
  else
  {
    while ( 1 )
    {
      v14 = v10[v9];
      v15 = v12;
      *v10++ = v14;
      if ( !v14 )
        break;
      if ( --v11 )
      {
        if ( --v12 )
          continue;
      }
      v16 = v15 - 1;
      if ( !v11 )
        v16 = v15;
      if ( !v16 )
        *v10 = 0;
LABEL_24:
      if ( v11 )
        return v4;
      if ( a4 == -1 )
      {
        a1[a2 - 1] = 0;
        return 80;
      }
      *a1 = 0;
      v6 = errno();
      v7 = 34;
      goto LABEL_5;
    }
  }
  return v4;
}


// --- Function: sub_140014690 ---
__int64 __fastcall sub_140014690(char *a1, __int64 a2)
{
  __int64 v2; // r10
  const __m128i *v3; // rdi
  char *v5; // r8
  __m128i v6; // xmm1
  unsigned int v7; // eax
  unsigned int v8; // edx
  BOOL v9; // er11
  __m128i v10; // xmm2
  unsigned int v11; // eax
  unsigned int v13; // ecx
  char v14; // al
  __m128i v15; // xmm0
  __m128i v16; // xmm0

  v2 = a2 & 0xF;
  v3 = (const __m128i *)(a2 - v2);
  v5 = a1;
  v6 = _mm_loadu_si128((const __m128i *)(a2 - v2));
  switch ( a2 & 0xF )
  {
    case 1i64:
      v6 = _mm_srli_si128(v6, 1);
      break;
    case 2i64:
      v6 = _mm_srli_si128(v6, 2);
      break;
    case 3i64:
      v6 = _mm_srli_si128(v6, 3);
      break;
    case 4i64:
      v6 = _mm_srli_si128(v6, 4);
      break;
    case 5i64:
      v6 = _mm_srli_si128(v6, 5);
      break;
    case 6i64:
      v6 = _mm_srli_si128(v6, 6);
      break;
    case 7i64:
      v6 = _mm_srli_si128(v6, 7);
      break;
    case 8i64:
      v6 = _mm_srli_si128(v6, 8);
      break;
    case 9i64:
      v6 = _mm_srli_si128(v6, 9);
      break;
    case 0xAi64:
      v6 = _mm_srli_si128(v6, 10);
      break;
    case 0xBi64:
      v6 = _mm_srli_si128(v6, 11);
      break;
    case 0xCi64:
      v6 = _mm_srli_si128(v6, 12);
      break;
    case 0xDi64:
      v6 = _mm_srli_si128(v6, 13);
      break;
    case 0xEi64:
      v6 = _mm_srli_si128(v6, 14);
      break;
    case 0xFi64:
      v6 = _mm_srli_si128(v6, 15);
      break;
    default:
      break;
  }
  v7 = _mm_movemask_epi8(_mm_cmpeq_epi8((__m128i)0i64, v6));
  if ( v7 )
  {
    _BitScanForward(&v8, v7);
    if ( v2 )
      v9 = v8 < (unsigned __int64)(16 - v2);
    else
      v9 = 1;
    if ( 15 - v8 <= 0xF )
    {
      switch ( 15 - v8 )
      {
        case 0u:
          v6 = _mm_srli_si128(_mm_slli_si128(v6, 1), 1);
          break;
        case 1u:
          v6 = _mm_srli_si128(_mm_slli_si128(v6, 2), 2);
          break;
        case 2u:
          v6 = _mm_srli_si128(_mm_slli_si128(v6, 3), 3);
          break;
        case 3u:
          v6 = _mm_srli_si128(_mm_slli_si128(v6, 4), 4);
          break;
        case 4u:
          v6 = _mm_srli_si128(_mm_slli_si128(v6, 5), 5);
          break;
        case 5u:
          v6 = _mm_srli_si128(_mm_slli_si128(v6, 6), 6);
          break;
        case 6u:
          v6 = _mm_srli_si128(_mm_slli_si128(v6, 7), 7);
          break;
        case 7u:
          v6 = _mm_srli_si128(_mm_slli_si128(v6, 8), 8);
          break;
        case 8u:
          v6 = _mm_srli_si128(_mm_slli_si128(v6, 9), 9);
          break;
        case 9u:
          v6 = _mm_srli_si128(_mm_slli_si128(v6, 10), 10);
          break;
        case 0xAu:
          v6 = _mm_srli_si128(_mm_slli_si128(v6, 11), 11);
          break;
        case 0xBu:
          v6 = _mm_srli_si128(_mm_slli_si128(v6, 12), 12);
          break;
        case 0xCu:
          v6 = _mm_srli_si128(_mm_slli_si128(v6, 13), 13);
          break;
        case 0xDu:
          v6 = _mm_srli_si128(_mm_slli_si128(v6, 14), 14);
          break;
        case 0xEu:
          v6 = _mm_srli_si128(_mm_slli_si128(v6, 15), 15);
          break;
        case 0xFu:
          v6 = 0i64;
          break;
      }
    }
    if ( !v9 )
      goto LABEL_40;
  }
  else
  {
    if ( (a2 & 0xF) != 0 )
    {
LABEL_40:
      v10 = _mm_loadu_si128(v3 + 1);
      v11 = _mm_movemask_epi8(_mm_cmpeq_epi8(v10, (__m128i)0i64));
      if ( !v11 )
        return unknown_libname_16(v5, a2, v5, 15i64);
      _BitScanForward(&v13, v11);
      if ( (unsigned __int64)v13 - v2 < 0xFFFFFFFFFFFFFFF0ui64 && v13 - v2 != 0 )
        return unknown_libname_16(v5, a2, v5, 15i64);
      switch ( 15 - v13 )
      {
        case 0u:
          v10 = _mm_slli_si128(v10, 1);
          break;
        case 1u:
          v10 = _mm_slli_si128(v10, 2);
          break;
        case 2u:
          v10 = _mm_slli_si128(v10, 3);
          break;
        case 3u:
          v10 = _mm_slli_si128(v10, 4);
          break;
        case 4u:
          v10 = _mm_slli_si128(v10, 5);
          break;
        case 5u:
          v10 = _mm_slli_si128(v10, 6);
          break;
        case 6u:
          v10 = _mm_slli_si128(v10, 7);
          break;
        case 7u:
          v10 = _mm_slli_si128(v10, 8);
          break;
        case 8u:
          v10 = _mm_slli_si128(v10, 9);
          break;
        case 9u:
          v10 = _mm_slli_si128(v10, 10);
          break;
        case 0xAu:
          v10 = _mm_slli_si128(v10, 11);
          break;
        case 0xBu:
          v10 = _mm_slli_si128(v10, 12);
          break;
        case 0xCu:
          v10 = _mm_slli_si128(v10, 13);
          break;
        case 0xDu:
          v10 = _mm_slli_si128(v10, 14);
          break;
        case 0xEu:
          v10 = _mm_slli_si128(v10, 15);
          break;
        case 0xFu:
          v10 = 0i64;
          break;
        default:
          break;
      }
      v6 = _mm_or_si128(v6, v10);
      goto LABEL_64;
    }
    if ( v3->m128i_i8[1] )
      return unknown_libname_16(a1, a2, a1, 15i64);
  }
LABEL_64:
  v14 = *v5;
  if ( !*v5 )
    return 0i64;
  while ( 1 )
  {
    v15 = _mm_cvtsi32_si128(v14);
    v16 = _mm_unpacklo_epi8(v15, v15);
    if ( _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_shuffle_epi32(_mm_unpacklo_epi8(v16, v16), 0), v6)) )
      break;
    v14 = *++v5;
    if ( !v14 )
      return 0i64;
  }
  return (__int64)v5;
}


// --- Function: sub_140014C24 ---
__int64 __fastcall sub_140014C24(_BYTE *a1, _BYTE *a2)
{
  WCHAR *v4; // rdi
  unsigned int v5; // ebx
  unsigned int v6; // er9
  int v7; // eax
  unsigned int v8; // ebx
  __int64 v10; // [rsp+28h] [rbp-39h] BYREF
  __int64 v11; // [rsp+30h] [rbp-31h]
  char v12; // [rsp+40h] [rbp-21h]
  __int64 v13[2]; // [rsp+48h] [rbp-19h] BYREF
  LPCWSTR lpValue; // [rsp+58h] [rbp-9h]
  __int64 v15; // [rsp+60h] [rbp-1h]
  __int64 v16; // [rsp+68h] [rbp+7h]
  char v17; // [rsp+70h] [rbp+Fh]
  __int64 v18[2]; // [rsp+78h] [rbp+17h] BYREF
  LPCWSTR lpName; // [rsp+88h] [rbp+27h]
  __int64 v20; // [rsp+90h] [rbp+2Fh]
  __int64 v21; // [rsp+98h] [rbp+37h]
  char v22; // [rsp+A0h] [rbp+3Fh]
  char v23; // [rsp+D8h] [rbp+77h] BYREF

  v18[0] = 0i64;
  v18[1] = 0i64;
  lpName = 0i64;
  v20 = 0i64;
  v4 = 0i64;
  v21 = 0i64;
  v22 = 0;
  v13[0] = 0i64;
  v13[1] = 0i64;
  lpValue = 0i64;
  v15 = 0i64;
  v16 = 0i64;
  v17 = 0;
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&v10, 0i64);
  v5 = 65001;
  if ( *(_DWORD *)(v11 + 12) == 65001 )
  {
    if ( v12 )
      *(_DWORD *)(v10 + 936) &= ~2u;
    v6 = 65001;
  }
  else if ( (unsigned int)sub_14000BF38() )
  {
    if ( v12 )
      *(_DWORD *)(v10 + 936) &= ~2u;
    v6 = 0;
  }
  else
  {
    if ( v12 )
      *(_DWORD *)(v10 + 936) &= ~2u;
    v6 = 1;
  }
  if ( (unsigned int)sub_14000E018(a1, (__int64)v18, (__int64)&v23, v6) )
    goto LABEL_25;
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&v10, 0i64);
  if ( *(_DWORD *)(v11 + 12) == 65001 )
  {
    if ( v12 )
      *(_DWORD *)(v10 + 936) &= ~2u;
  }
  else if ( (unsigned int)sub_14000BF38() )
  {
    if ( v12 )
      *(_DWORD *)(v10 + 936) &= ~2u;
    v5 = 0;
  }
  else
  {
    if ( v12 )
      *(_DWORD *)(v10 + 936) &= ~2u;
    v5 = 1;
  }
  v7 = sub_14000E018(a2, (__int64)v13, (__int64)&v23, v5);
  v4 = (WCHAR *)lpValue;
  if ( v7 )
LABEL_25:
    v8 = 0;
  else
    v8 = SetEnvironmentVariableW(lpName, lpValue);
  if ( v17 )
    sub_14000BCE8(v4);
  if ( v22 )
    sub_14000BCE8((LPVOID)lpName);
  return v8;
}


// --- Function: sub_140014DC4 ---
__int64 __fastcall sub_140014DC4(unsigned __int16 *a1, unsigned __int16 *a2, __int64 a3)
{
  __int64 result; // rax
  int v6; // ecx
  int v7; // edx
  int v8; // er9
  int v9; // ecx

  if ( !a3 )
    return 0i64;
  do
  {
    v6 = *a1++;
    v7 = *a2++;
    v8 = v6 + 32;
    if ( (unsigned int)(v6 - 65) > 0x19 )
      v8 = v6;
    v9 = v7 + 32;
    if ( (unsigned int)(v7 - 65) > 0x19 )
      v9 = v7;
    result = (unsigned int)(v8 - v9);
    if ( (_DWORD)result )
      break;
    if ( !v8 )
      break;
    --a3;
  }
  while ( a3 );
  return result;
}


// --- Function: sub_140014EC8 ---
__int64 __fastcall sub_140014EC8(__int64 a1, int *a2, int **a3, int *a4)
{
  int *v6; // rdx
  unsigned int v7; // ebx

  sub_1400101C0(*a2);
  v6 = a3[1];
  if ( (*(_BYTE *)(qword_140027710[(__int64)**a3 >> 6] + 72i64 * (**a3 & 0x3F) + 56) & 1) != 0 )
  {
    v7 = sub_140015004(**a3, v6);
  }
  else
  {
    *((_BYTE *)v6 + 48) = 1;
    v6[11] = 9;
    v7 = -1;
  }
  sub_1400101E8(*a4);
  return v7;
}


// --- Function: sub_140014F40 ---
__int64 __fastcall sub_140014F40(int a1, __int64 a2)
{
  int v3; // [rsp+30h] [rbp-28h] BYREF
  int *v4[4]; // [rsp+38h] [rbp-20h] BYREF
  int v5; // [rsp+60h] [rbp+8h] BYREF
  char v6; // [rsp+70h] [rbp+18h] BYREF
  int v7; // [rsp+78h] [rbp+20h] BYREF

  v5 = a1;
  if ( a1 == -2 )
  {
    *(_BYTE *)(a2 + 56) = 1;
    *(_DWORD *)(a2 + 52) = 0;
    *(_BYTE *)(a2 + 48) = 1;
    *(_DWORD *)(a2 + 44) = 9;
  }
  else
  {
    if ( a1 >= 0
      && a1 < (unsigned int)dword_140027B10
      && (*(_BYTE *)(qword_140027710[(__int64)a1 >> 6] + 72i64 * (a1 & 0x3F) + 56) & 1) != 0 )
    {
      v4[1] = (int *)a2;
      v7 = a1;
      v3 = a1;
      v4[0] = &v5;
      return sub_140014EC8((__int64)&v6, &v3, v4, &v7);
    }
    *(_BYTE *)(a2 + 56) = 1;
    *(_DWORD *)(a2 + 52) = 0;
    *(_BYTE *)(a2 + 48) = 1;
    *(_DWORD *)(a2 + 44) = 9;
    sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, a2);
  }
  return 0xFFFFFFFFi64;
}


// --- Function: sub_140015004 ---
__int64 __fastcall sub_140015004(int a1, __int64 a2)
{
  __int64 v2; // rdi
  DWORD LastError; // ebx
  intptr_t osfhandle; // rbx
  void *v6; // rax

  v2 = a1;
  if ( get_osfhandle(a1) == -1
    || ((_DWORD)v2 == 1 && (*(_BYTE *)(qword_140027710[0] + 200) & 1) != 0
     || (_DWORD)v2 == 2 && (*(_BYTE *)(qword_140027710[0] + 128) & 1) != 0)
    && (osfhandle = get_osfhandle(2), get_osfhandle(1) == osfhandle)
    || (v6 = (void *)get_osfhandle(v2), CloseHandle(v6)) )
  {
    LastError = 0;
  }
  else
  {
    LastError = GetLastError();
  }
  free_osfhnd((unsigned int)v2);
  *(_BYTE *)(qword_140027710[v2 >> 6] + 72 * (v2 & 0x3F) + 56) = 0;
  if ( !LastError )
    return 0i64;
  sub_14000B454(LastError, a2);
  return 0xFFFFFFFFi64;
}


// --- Function: sub_1400150F0 ---
__int64 __fastcall sub_1400150F0(int a1, __int64 a2, unsigned int a3, __int64 a4)
{
  BOOL v8; // eax
  __int64 v9; // r15
  __int64 v10; // r14

  if ( a1 == -2 )
  {
    *(_BYTE *)(a4 + 56) = 1;
    *(_DWORD *)(a4 + 52) = 0;
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 9;
    return -1i64;
  }
  v8 = a1 >= 0 && a1 < (unsigned int)dword_140027B10;
  if ( !v8 || (v9 = (__int64)a1 >> 6, (*(_BYTE *)(qword_140027710[v9] + 72i64 * (a1 & 0x3F) + 56) & 1) == 0) )
  {
    *(_BYTE *)(a4 + 56) = 1;
    *(_DWORD *)(a4 + 52) = 0;
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 9;
    sub_14000BB3C(0i64, 0i64, 0i64, 0, 0i64, a4);
    return -1i64;
  }
  sub_1400101C0(a1);
  v10 = -1i64;
  if ( (*(_BYTE *)(qword_140027710[v9] + 72i64 * (a1 & 0x3F) + 56) & 1) != 0 )
  {
    v10 = sub_140015210((unsigned int)a1, a2, a3, a4);
  }
  else
  {
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 9;
    *(_BYTE *)(a4 + 56) = 1;
    *(_DWORD *)(a4 + 52) = 0;
  }
  sub_1400101E8(a1);
  return v10;
}


// --- Function: sub_140015210 ---
LARGE_INTEGER __fastcall sub_140015210(int a1, LARGE_INTEGER a2, DWORD a3, __int64 a4)
{
  __int64 v4; // rdi
  void *osfhandle; // rax
  LARGE_INTEGER result; // rax
  DWORD LastError; // eax
  LARGE_INTEGER NewFilePointer; // [rsp+20h] [rbp-18h] BYREF

  v4 = a1;
  osfhandle = (void *)get_osfhandle(a1);
  if ( osfhandle == (void *)-1i64 )
  {
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 9;
    return (LARGE_INTEGER)-1i64;
  }
  if ( !SetFilePointerEx(osfhandle, a2, &NewFilePointer, a3) )
  {
    LastError = GetLastError();
    sub_14000B454(LastError, a4);
    return (LARGE_INTEGER)-1i64;
  }
  result = NewFilePointer;
  if ( NewFilePointer.QuadPart == -1 )
    return (LARGE_INTEGER)-1i64;
  *(_BYTE *)(qword_140027710[v4 >> 6] + 72 * (v4 & 0x3F) + 56) &= ~2u;
  return result;
}


// --- Function: sub_1400152BC ---
__int64 __fastcall sub_1400152BC(int a1, __int64 a2, unsigned int a3)
{
  __int64 v3; // rdi
  int v4; // ebx
  int v5; // ebx
  __int64 v7[2]; // [rsp+20h] [rbp-40h] BYREF
  char v8; // [rsp+30h] [rbp-30h]
  __int128 v9; // [rsp+38h] [rbp-28h]
  char v10; // [rsp+48h] [rbp-18h]
  int v11; // [rsp+4Ch] [rbp-14h]
  char v12; // [rsp+50h] [rbp-10h]
  int v13; // [rsp+54h] [rbp-Ch]
  char v14; // [rsp+58h] [rbp-8h]

  v7[0] = 0i64;
  v8 = 0;
  v10 = 0;
  v12 = 0;
  v14 = 0;
  if ( !dword_140027510 )
  {
    v10 = 1;
    v9 = *(_OWORD *)&off_140026338;
  }
  v3 = sub_1400150F0(a1, a2, a3, (__int64)v7);
  if ( v10 == 2 )
    *(_DWORD *)(v7[0] + 936) &= ~2u;
  if ( v12 )
  {
    v4 = v11;
    *(_DWORD *)(sub_140008310((__int64)v7) + 32) = v4;
  }
  if ( v14 )
  {
    v5 = v13;
    *(_DWORD *)(sub_140008310((__int64)v7) + 36) = v5;
  }
  return v3;
}


// --- Function: sub_140015358 ---
LARGE_INTEGER __fastcall sub_140015358(int a1, LARGE_INTEGER a2, DWORD a3)
{
  LARGE_INTEGER v3; // rdi
  int v4; // ebx
  int v5; // ebx
  __int64 v7[2]; // [rsp+20h] [rbp-40h] BYREF
  char v8; // [rsp+30h] [rbp-30h]
  __int128 v9; // [rsp+38h] [rbp-28h]
  char v10; // [rsp+48h] [rbp-18h]
  int v11; // [rsp+4Ch] [rbp-14h]
  char v12; // [rsp+50h] [rbp-10h]
  int v13; // [rsp+54h] [rbp-Ch]
  char v14; // [rsp+58h] [rbp-8h]

  v7[0] = 0i64;
  v8 = 0;
  v10 = 0;
  v12 = 0;
  v14 = 0;
  if ( !dword_140027510 )
  {
    v10 = 1;
    v9 = *(_OWORD *)&off_140026338;
  }
  v3 = sub_140015210(a1, a2, a3, (__int64)v7);
  if ( v10 == 2 )
    *(_DWORD *)(v7[0] + 936) &= ~2u;
  if ( v12 )
  {
    v4 = v11;
    *(_DWORD *)(sub_140008310((__int64)v7) + 32) = v4;
  }
  if ( v14 )
  {
    v5 = v13;
    *(_DWORD *)(sub_140008310((__int64)v7) + 36) = v5;
  }
  return v3;
}


// --- Function: sub_1400153F4 ---
// attributes: thunk
LARGE_INTEGER __fastcall sub_1400153F4(int a1, LARGE_INTEGER a2, DWORD a3, __int64 a4)
{
  return sub_140015210(a1, a2, a3, a4);
}


// --- Function: sub_1400153FC ---
__int64 __fastcall sub_1400153FC(unsigned __int16 a1)
{
  unsigned __int16 Buffer; // [rsp+30h] [rbp+8h] BYREF
  DWORD NumberOfCharsWritten; // [rsp+38h] [rbp+10h] BYREF

  Buffer = a1;
  if ( (unsigned int)_dcrt_lowio_ensure_console_output_initialized()
    && (unsigned int)unknown_libname_17(&Buffer, 1u, &NumberOfCharsWritten) )
  {
    return Buffer;
  }
  else
  {
    return 0xFFFFi64;
  }
}


// --- Function: sub_140015438 ---
__int64 __fastcall sub_140015438(int a1, _WORD *a2, __int64 a3)
{
  __int64 v4; // rbp
  __int64 v5; // rsi
  _WORD *v6; // r14
  __int64 v7; // rdi
  __int64 v8; // rax
  void *v9; // r10
  _WORD *v10; // r8
  __int16 *v11; // rbx
  __int16 v12; // cx
  _WORD *v13; // r9
  __int64 v14; // rax
  __int16 v15; // ax
  __int64 v17; // rdx
  char v18; // al
  __int16 Buffer; // [rsp+70h] [rbp+8h] BYREF
  __int16 v20; // [rsp+78h] [rbp+10h]
  DWORD NumberOfBytesRead; // [rsp+80h] [rbp+18h] BYREF

  v4 = (__int64)a1 >> 6;
  v5 = 0i64;
  v6 = a2;
  v7 = 9i64 * (a1 & 0x3F);
  v8 = qword_140027710[v4];
  v9 = *(void **)(v8 + 72i64 * (a1 & 0x3F) + 40);
  if ( a3 && *a2 == 10 )
    *(_BYTE *)(v8 + 72i64 * (a1 & 0x3F) + 56) |= 4u;
  else
    *(_BYTE *)(v8 + 72i64 * (a1 & 0x3F) + 56) &= ~4u;
  v10 = &a2[a3];
  v11 = a2;
  if ( a2 < v10 )
  {
    while ( 1 )
    {
      v12 = *a2;
      if ( *a2 == 26 )
        break;
      v13 = a2 + 1;
      if ( v12 == 13 )
      {
        if ( v13 >= v10 )
        {
          if ( ReadFile(v9, &Buffer, 2u, &NumberOfBytesRead, 0i64) && NumberOfBytesRead )
          {
            if ( (*(_BYTE *)(qword_140027710[v4] + 8 * v7 + 56) & 0x48) != 0 )
            {
              if ( Buffer == 10 )
                goto LABEL_21;
              v20 = Buffer;
              *v11 = 13;
              do
              {
                *(_BYTE *)(qword_140027710[v4] + 8 * v7 + v5 + 58) = *((_BYTE *)&v20 + v5);
                ++v5;
              }
              while ( v5 < 2 );
              *(_BYTE *)(qword_140027710[v4] + 8 * v7 + 60) = 10;
LABEL_30:
              ++v11;
              return 2 * (unsigned int)(v11 - v6);
            }
            if ( Buffer == 10 && v11 == v6 )
            {
LABEL_21:
              *v11 = 10;
              goto LABEL_30;
            }
            sub_140015358(a1, (LARGE_INTEGER)-2i64, 1u);
            if ( Buffer == 10 )
              return 2 * (unsigned int)(v11 - v6);
          }
          v12 = 13;
LABEL_29:
          *v11 = v12;
          goto LABEL_30;
        }
        v14 = 2i64;
        if ( *v13 == 10 )
          v14 = 4i64;
        a2 = (_WORD *)((char *)a2 + v14);
        v15 = 10;
        if ( *v13 != 10 )
          v15 = 13;
        *v11 = v15;
      }
      else
      {
        ++a2;
        *v11 = v12;
      }
      ++v11;
      if ( a2 >= v10 )
        return 2 * (unsigned int)(v11 - v6);
    }
    v17 = qword_140027710[v4];
    v18 = *(_BYTE *)(v17 + 8 * v7 + 56);
    if ( (v18 & 0x40) != 0 )
      goto LABEL_29;
    *(_BYTE *)(v17 + 8 * v7 + 56) = v18 | 2;
  }
  return 2 * (unsigned int)(v11 - v6);
}


// --- Function: sub_1400155F8 ---
__int64 __fastcall sub_1400155F8(int a1, const CHAR *a2, __int64 a3, WCHAR *a4, int a5)
{
  __int64 v6; // rbp
  __int64 v9; // rdi
  __int64 v10; // rax
  void *v11; // r10
  const CHAR *v12; // r9
  const CHAR *v13; // rax
  CHAR *v14; // rbx
  CHAR v15; // cl
  const CHAR *v16; // rdx
  __int64 v17; // rcx
  char v18; // cl
  __int64 v19; // rdx
  char v20; // al
  unsigned int v21; // ebx
  __int64 result; // rax
  __int64 v23; // r8
  const CHAR *v24; // rcx
  unsigned __int8 *v25; // rbx
  unsigned int i; // edx
  __int64 v27; // rcx
  char v28; // cl
  unsigned __int8 v29; // cl
  int v30; // ebx
  int v31; // eax
  unsigned int LastError; // eax
  __int64 v33; // rdx
  char v34; // cl
  char Buffer; // [rsp+60h] [rbp+8h] BYREF
  DWORD NumberOfBytesRead; // [rsp+68h] [rbp+10h] BYREF

  v6 = (__int64)a1 >> 6;
  v9 = 9i64 * (a1 & 0x3F);
  v10 = qword_140027710[v6];
  v11 = *(void **)(v10 + 72i64 * (a1 & 0x3F) + 40);
  if ( a3 && *a2 == 10 )
    *(_BYTE *)(v10 + 72i64 * (a1 & 0x3F) + 56) |= 4u;
  else
    *(_BYTE *)(v10 + 72i64 * (a1 & 0x3F) + 56) &= ~4u;
  v12 = &a2[a3];
  v13 = a2;
  v14 = (CHAR *)a2;
  if ( a2 >= &a2[a3] )
    goto LABEL_31;
  while ( 1 )
  {
    v15 = *v13;
    if ( *v13 == 26 )
    {
      v19 = qword_140027710[v6];
      v20 = *(_BYTE *)(v19 + 8 * v9 + 56);
      if ( (v20 & 0x40) == 0 )
      {
        *(_BYTE *)(v19 + 8 * v9 + 56) = v20 | 2;
        goto LABEL_31;
      }
      *v14 = 26;
      goto LABEL_30;
    }
    v16 = v13 + 1;
    if ( v15 == 13 )
      break;
    ++v13;
    *v14 = v15;
LABEL_14:
    ++v14;
    if ( v13 >= v12 )
      goto LABEL_31;
  }
  if ( v16 < v12 )
  {
    if ( *v16 == 10 )
    {
      *v14 = 10;
      v17 = 2i64;
    }
    else
    {
      *v14 = 13;
      v17 = 1i64;
    }
    v13 += v17;
    goto LABEL_14;
  }
  if ( ReadFile(v11, &Buffer, 1u, &NumberOfBytesRead, 0i64) && NumberOfBytesRead )
  {
    if ( (*(_BYTE *)(qword_140027710[v6] + 8 * v9 + 56) & 0x48) != 0 )
    {
      v18 = Buffer;
      if ( Buffer == 10 )
      {
LABEL_20:
        *v14 = 10;
        goto LABEL_30;
      }
      *v14 = 13;
      *(_BYTE *)(qword_140027710[v6] + 8 * v9 + 58) = v18;
    }
    else
    {
      if ( Buffer == 10 && v14 == a2 )
        goto LABEL_20;
      sub_140015358(a1, (LARGE_INTEGER)-1i64, 1u);
      if ( Buffer == 10 )
        goto LABEL_31;
      *v14 = 13;
    }
  }
  else
  {
    *v14 = 13;
  }
LABEL_30:
  LODWORD(v14) = (_DWORD)v14 + 1;
LABEL_31:
  v21 = (_DWORD)v14 - (_DWORD)a2;
  if ( !v21 )
    return 0i64;
  v23 = qword_140027710[v6];
  if ( !*(_BYTE *)(v23 + 8 * v9 + 57) )
    return v21;
  v24 = &a2[v21];
  v25 = (unsigned __int8 *)(v24 - 1);
  if ( *(v24 - 1) >= 0 )
  {
    LODWORD(v25) = (_DWORD)v24;
    goto LABEL_54;
  }
  for ( i = 1; !byte_1400269A0[*v25] && i <= 4 && v25 >= (unsigned __int8 *)a2; ++i )
    --v25;
  v27 = *v25;
  if ( !byte_1400269A0[v27] )
  {
    *errno() = 42;
    return 0xFFFFFFFFi64;
  }
  if ( byte_1400269A0[v27] + 1 == i )
  {
    LODWORD(v25) = i + (_DWORD)v25;
  }
  else if ( (*(_BYTE *)(v23 + 8 * v9 + 56) & 0x48) != 0 )
  {
    ++v25;
    *(_BYTE *)(v23 + 8 * v9 + 58) = v27;
    if ( i >= 2 )
    {
      v28 = *v25++;
      *(_BYTE *)(qword_140027710[v6] + 8 * v9 + 59) = v28;
    }
    if ( i == 3 )
    {
      v29 = *v25;
      LODWORD(v25) = (_DWORD)v25 + 1;
      *(_BYTE *)(qword_140027710[v6] + 8 * v9 + 60) = v29;
    }
    LODWORD(v25) = (_DWORD)v25 - i;
  }
  else
  {
    sub_140015358(a1, (LARGE_INTEGER)-i, 1u);
  }
LABEL_54:
  v30 = (_DWORD)v25 - (_DWORD)a2;
  v31 = sub_14000F83C(0xFDE9u, 0, a2, v30, a4, a5);
  if ( v31 )
  {
    v33 = qword_140027710[v6];
    v34 = *(_BYTE *)(v33 + 8 * v9 + 61) & 0xFD | (v30 != v31 ? 2 : 0);
    result = (unsigned int)(2 * v31);
    *(_BYTE *)(v33 + 8 * v9 + 61) = v34;
  }
  else
  {
    LastError = GetLastError();
    sub_14000B40C(LastError);
    return 0xFFFFFFFFi64;
  }
  return result;
}


// --- Function: sub_1400158C0 ---
__int64 __fastcall sub_1400158C0(int a1, __int64 a2, unsigned int a3)
{
  BOOL v7; // eax
  __int64 v8; // r15
  unsigned int nolock; // ebx

  if ( a1 == -2 )
  {
    *_doserrno() = 0;
    *errno() = 9;
    return 0xFFFFFFFFi64;
  }
  v7 = a1 >= 0 && a1 < (unsigned int)dword_140027B10;
  if ( !v7 || (v8 = (__int64)a1 >> 6, (*(_BYTE *)(qword_140027710[v8] + 72i64 * (a1 & 0x3F) + 56) & 1) == 0) )
  {
    *_doserrno() = 0;
    *errno() = 9;
LABEL_10:
    invalid_parameter_noinfo();
    return 0xFFFFFFFFi64;
  }
  if ( a3 > 0x7FFFFFFF )
  {
    *_doserrno() = 0;
    *errno() = 22;
    goto LABEL_10;
  }
  sub_1400101C0(a1);
  nolock = -1;
  if ( (*(_BYTE *)(qword_140027710[v8] + 72i64 * (a1 & 0x3F) + 56) & 1) != 0 )
  {
    nolock = read_nolock((unsigned int)a1, a2, a3);
  }
  else
  {
    *errno() = 9;
    *_doserrno() = 0;
  }
  sub_1400101E8(a1);
  return nolock;
}


// --- Function: sub_140015F20 ---
__int64 __fastcall sub_140015F20(unsigned int *a1)
{
  unsigned int v2; // edi
  fenv_t Env; // [rsp+30h] [rbp+8h] BYREF

  sub_140016784(*a1);
  sub_1400168BC(a1[1]);
  v2 = 0;
  Env = 0i64;
  if ( fegetenv(&Env) || *a1 != Env._Fe_ctl )
    return 1i64;
  LOBYTE(v2) = a1[1] != Env._Fe_stat;
  return v2;
}


// --- Function: sub_140015F78 ---
__int64 __fastcall sub_140015F78(fenv_t *a1)
{
  fenv_t v2; // rax
  fenv_t Env; // [rsp+38h] [rbp+10h] BYREF

  Env._Fe_ctl = 0;
  Env._Fe_stat = 0;
  if ( fegetenv(&Env) )
    return 1i64;
  v2 = Env;
  Env._Fe_ctl |= 0x1Fu;
  *a1 = v2;
  if ( (unsigned int)sub_140015F20((unsigned int *)&Env) )
    return 1i64;
  sub_1400171B4();
  return 0i64;
}


// --- Function: sub_140016648 ---
__int64 sub_140016648()
{
  unsigned int v0; // er9
  __int16 v1; // ax
  int v2; // er8
  int v3; // eax
  int v4; // ecx
  unsigned int v5; // edx

  v0 = _mm_getcsr();
  v1 = v0 & 0x8040;
  if ( (v0 & 0x8040) == 0x8000 )
  {
    v2 = 3072;
  }
  else if ( v1 == 64 )
  {
    v2 = 2048;
  }
  else
  {
    v2 = 0;
    if ( v1 == -32704 )
      v2 = 1024;
  }
  v3 = v0 & 0x6000;
  if ( (v0 & 0x6000) != 0 )
  {
    if ( v3 == 0x2000 )
    {
      v4 = 256;
    }
    else if ( v3 == 0x4000 )
    {
      v4 = 512;
    }
    else
    {
      v4 = 768;
      if ( v3 != 24576 )
        v4 = 0;
    }
  }
  else
  {
    v4 = 0;
  }
  v5 = v4 | v2 | ((v0 & 0x180 | ((v0 & 0x200 | ((v0 & 0x400 | ((v0 & 0x800 | (v0 >> 2) & 0x400) >> 2)) >> 2)) >> 3)) >> 3);
  return v5 | (((4 * v5) | v5 & 0xFFFFFF00) << 22);
}


// --- Function: sub_14001672C ---
__int64 sub_14001672C()
{
  unsigned int v0; // er8
  char v2; // [rsp+8h] [rbp+8h]

  v2 = _mm_getcsr();
  v0 = (16 * (v2 & 1)) | (2 * (v2 & 4 | (8 * (v2 & 2)))) | ((v2 & 8 | ((v2 & 0x10 | ((unsigned __int8)(v2 & 0x3F) >> 2) & 8u) >> 2)) >> 1);
  return v0 | (v0 << 24);
}


// --- Function: sub_140016784 ---
__int64 __fastcall sub_140016784(unsigned int a1)
{
  int v1; // edx
  __int16 v2; // di
  __int16 v3; // r11
  int v4; // ecx
  __int16 v5; // r9
  __int16 v6; // bx
  __int16 v7; // r10
  int v8; // eax
  __int16 v9; // r8
  __int16 v10; // cx
  __int16 v11; // cx
  __int16 v12; // cx
  __int16 v13; // cx
  __int16 v14; // ax
  __int16 v15; // cx
  int v16; // et0
  int v17; // ecx
  __int64 result; // rax

  v1 = (a1 >> 22) & 0x300 | HIBYTE(a1) & 0x3F;
  v2 = 1024;
  v3 = 2048;
  v4 = a1 & 0xC00;
  switch ( v4 )
  {
    case 1024:
      v5 = -32704;
      break;
    case 2048:
      v5 = 64;
      break;
    case 3072:
      v5 = 0x8000;
      break;
    default:
      v5 = 0;
      break;
  }
  v6 = 256;
  v7 = 512;
  v8 = v1 & 0x300;
  if ( (v1 & 0x300) != 0 )
  {
    switch ( v8 )
    {
      case 256:
        v9 = 0x2000;
        goto LABEL_16;
      case 512:
        v9 = 0x4000;
        goto LABEL_16;
      case 768:
        v9 = 24576;
        goto LABEL_16;
    }
  }
  v9 = 0;
LABEL_16:
  if ( (v1 & 1) != 0 )
    v10 = 4096;
  else
    v10 = 0;
  if ( (v1 & 2) == 0 )
    v3 = 0;
  v11 = v3 | v10;
  if ( (v1 & 4) == 0 )
    v2 = 0;
  v12 = v2 | v11;
  if ( (v1 & 8) == 0 )
    v7 = 0;
  v13 = v7 | v12;
  if ( (v1 & 0x10) != 0 )
    v14 = 128;
  else
    v14 = 0;
  v15 = v14 | v13;
  if ( (v1 & 0x20) == 0 )
    v6 = 0;
  v16 = _mm_getcsr();
  v17 = ((unsigned __int16)v5 | (unsigned __int16)(v6 | v15 | v9)) & 0xFFC0;
  result = v17 | v16 & 0xFFFF003F;
  _mm_setcsr(v17 | v16 & 0xFFFF003F);
  return result;
}


// --- Function: sub_1400168BC ---
__int64 __fastcall sub_1400168BC(int a1)
{
  int v1; // et0
  int v2; // ecx
  __int64 result; // rax

  v1 = _mm_getcsr();
  v2 = ((a1 & 0x20000000) != 0 ? 2 : 0) | ((a1 & 0x10000000) != 0) | ((a1 & 0x8000000) != 0 ? 4 : 0) | ((a1 & 0x4000000) != 0 ? 8 : 0) | ((a1 & 0x2000000) != 0 ? 0x10 : 0) | ((a1 & 0x1000000) != 0 ? 0x20 : 0);
  result = v2 | v1 & 0xFFFFFFC0;
  _mm_setcsr(v2 | v1 & 0xFFFFFFC0);
  return result;
}


// --- Function: sub_140016930 ---
__int64 __fastcall sub_140016930(__int64 a1, _QWORD *a2)
{
  *a2 = 0i64;
  return a1;
}


// --- Function: sub_140016938 ---
__int64 __fastcall sub_140016938(_QWORD *a1, __int64 a2)
{
  __int64 result; // rax

  *a1 = 0i64;
  result = -1i64;
  *(_BYTE *)(a2 + 48) = 1;
  *(_DWORD *)(a2 + 44) = 42;
  return result;
}


// --- Function: sub_14001694C ---
__int64 __fastcall sub_14001694C(__int64 a1, char *a2, unsigned __int64 a3, _QWORD *a4, __int64 a5)
{
  _QWORD *v5; // r10
  __int64 v6; // r11
  char *v7; // rdi
  unsigned __int64 v9; // r15
  _DWORD *v10; // r14
  int v12; // er9
  unsigned __int8 v13; // r8
  unsigned __int8 v14; // bl
  unsigned int v15; // edx
  unsigned __int64 v16; // r9
  char v17; // cl
  int v18[6]; // [rsp+18h] [rbp-60h]

  v5 = &unk_140027DD0;
  v6 = 0i64;
  v7 = (char *)&unk_14001B642;
  if ( a4 )
    v5 = a4;
  if ( a2 )
    v7 = a2;
  v9 = 1i64;
  if ( a2 )
    v9 = a3;
  v10 = (_DWORD *)(a1 & -(__int64)(a2 != 0i64));
  if ( !v9 )
    return -2i64;
  if ( !*((_WORD *)v5 + 3) )
  {
    v12 = (unsigned __int8)*v7++;
    if ( (v12 & 0x80u) == 0 )
    {
      if ( v10 )
        *v10 = v12;
      LOBYTE(v6) = (_BYTE)v12 != 0;
      return v6;
    }
    if ( (v12 & 0xE0) == 0xC0 )
    {
      v13 = 2;
LABEL_20:
      v14 = v13;
      v15 = v12 & ((1 << (7 - v13)) - 1);
      goto LABEL_24;
    }
    if ( (v12 & 0xF0) == 0xE0 )
    {
      v13 = 3;
      goto LABEL_20;
    }
    if ( (v12 & 0xF8) == 0xF0 )
    {
      v13 = 4;
      goto LABEL_20;
    }
    return sub_140016938(v5, a5);
  }
  v13 = *((_BYTE *)v5 + 4);
  v15 = *(_DWORD *)v5;
  v14 = *((_BYTE *)v5 + 6);
  if ( (unsigned __int8)(v13 - 2) > 2u || !v14 || v14 >= v13 )
    return sub_140016938(v5, a5);
LABEL_24:
  v16 = v14;
  if ( v14 >= v9 )
    v16 = v9;
  while ( v7 - a2 < v16 )
  {
    v17 = *v7++;
    if ( (v17 & 0xC0) != 0x80 )
      return sub_140016938(v5, a5);
    v15 = (v15 << 6) | v17 & 0x3F;
  }
  if ( v16 < v14 )
  {
    *((_WORD *)v5 + 2) = v13;
    *((_WORD *)v5 + 3) = (unsigned __int8)(v14 - v16);
    *(_DWORD *)v5 = v15;
    return -2i64;
  }
  if ( v15 - 55296 <= 0x7FF )
    return sub_140016938(v5, a5);
  if ( v15 >= 0x110000 )
    return sub_140016938(v5, a5);
  v18[2] = 128;
  v18[3] = 2048;
  v18[4] = 0x10000;
  if ( v15 < v18[v13] )
    return sub_140016938(v5, a5);
  if ( v10 )
    *v10 = v15;
  return sub_140016930(v14 & (unsigned __int64)-(__int64)(v15 != 0), v5);
}


// --- Function: sub_140016B28 ---
__int64 __fastcall sub_140016B28(unsigned __int8 *a1, unsigned __int8 *a2, __int64 a3)
{
  __int64 result; // rax
  int v6; // ecx
  int v7; // edx
  int v8; // er9
  int v9; // ecx

  if ( !a3 )
    return 0i64;
  do
  {
    v6 = *a1++;
    v7 = *a2;
    v8 = v6 + 32;
    if ( (unsigned int)(v6 - 65) > 0x19 )
      v8 = v6;
    ++a2;
    v9 = v7 + 32;
    if ( (unsigned int)(v7 - 65) > 0x19 )
      v9 = v7;
    result = (unsigned int)(v8 - v9);
    if ( (_DWORD)result )
      break;
    if ( !v8 )
      break;
    --a3;
  }
  while ( a3 );
  return result;
}


// --- Function: sub_140016B74 ---
__int64 __fastcall sub_140016B74(unsigned __int8 *a1, unsigned __int8 *a2, unsigned __int64 a3)
{
  if ( dword_140027510 )
    return sub_140016BC4(a1, a2, a3, 0i64);
  if ( a1 && a2 && a3 <= 0x7FFFFFFF )
    return sub_140016B28(a1, a2, a3);
  *errno() = 22;
  invalid_parameter_noinfo();
  return 0x7FFFFFFFi64;
}


// --- Function: sub_140016BC4 ---
__int64 __fastcall sub_140016BC4(
        unsigned __int8 *a1,
        unsigned __int8 *a2,
        unsigned __int64 a3,
        struct __crt_locale_pointers *a4)
{
  unsigned __int64 v4; // rbx
  unsigned __int8 *v5; // rdi
  unsigned __int8 *v6; // rsi
  __int64 result; // rax
  __int64 v8; // r8
  __int64 v9; // rax
  int v10; // edx
  __int64 v11; // rax
  int v12; // ecx
  __int64 v13[3]; // [rsp+20h] [rbp-28h] BYREF
  char v14; // [rsp+38h] [rbp-10h]

  v4 = a3;
  v5 = a2;
  v6 = a1;
  if ( a1 && a2 && a3 <= 0x7FFFFFFF )
  {
    if ( a3 )
    {
      _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)v13, a4);
      v8 = *(_QWORD *)(v13[1] + 272);
      do
      {
        v9 = *v6++;
        v10 = *(unsigned __int8 *)(v9 + v8);
        v11 = *v5++;
        v12 = *(unsigned __int8 *)(v11 + v8);
        result = (unsigned int)(v10 - v12);
        if ( v10 != v12 )
          break;
        if ( !v10 )
          break;
        --v4;
      }
      while ( v4 );
      if ( v14 )
        *(_DWORD *)(v13[0] + 936) &= ~2u;
    }
    else
    {
      return 0i64;
    }
  }
  else
  {
    *errno() = 22;
    invalid_parameter_noinfo();
    return 0x7FFFFFFFi64;
  }
  return result;
}


// --- Function: sub_140016C74 ---
__int64 __fastcall sub_140016C74(
        __int64 a1,
        __int64 a2,
        unsigned int a3,
        const char *a4,
        int a5,
        char *String,
        int a7,
        UINT CodePage)
{
  int v8; // edi
  int v11; // esi
  UINT v12; // er15
  BYTE *LeadByte; // rax
  BYTE *v15; // rax
  int v16; // eax
  unsigned int v17; // er13
  unsigned __int64 v18; // rdx
  __int64 v19; // rax
  void *v20; // rsp
  WCHAR *v21; // rbx
  WCHAR *v22; // rax
  int v23; // eax
  int v24; // er12
  unsigned __int64 v25; // rcx
  __int64 v26; // rax
  void *v27; // rsp
  WCHAR *v28; // rdi
  WCHAR *v29; // rax
  WCHAR *v30; // r14
  WCHAR *v31; // rcx
  bool v32; // zf
  unsigned int v33; // edi
  _BYTE v34[32]; // [rsp+0h] [rbp-50h] BYREF
  unsigned int v35; // [rsp+50h] [rbp+0h] BYREF
  const CHAR *v36; // [rsp+58h] [rbp+8h]
  __int64 v37; // [rsp+60h] [rbp+10h]
  struct _cpinfo CPInfo; // [rsp+68h] [rbp+18h] BYREF

  v8 = a5;
  v35 = a3;
  v37 = a2;
  v36 = String;
  if ( a5 <= 0 )
  {
    if ( a5 < -1 )
      return 0i64;
  }
  else
  {
    v8 = _strncnt(a4, a5);
  }
  v11 = a7;
  if ( a7 <= 0 )
  {
    if ( a7 < -1 )
      return 0i64;
  }
  else
  {
    v11 = _strncnt(String, a7);
  }
  v12 = CodePage;
  if ( !CodePage )
    v12 = *(_DWORD *)(*(_QWORD *)a1 + 12i64);
  if ( !v8 || !v11 )
  {
    if ( v8 == v11 )
      return 2i64;
    if ( v11 > 1 )
      return 1i64;
    if ( v8 > 1 )
      return 3i64;
    if ( !GetCPInfo(v12, &CPInfo) )
      return 0i64;
    if ( v8 > 0 )
    {
      if ( CPInfo.MaxCharSize >= 2 )
      {
        LeadByte = CPInfo.LeadByte;
        if ( CPInfo.LeadByte[0] )
        {
          while ( LeadByte[1] )
          {
            if ( (unsigned int)*a4 >= *LeadByte && (unsigned int)*a4 <= LeadByte[1] )
              return 2i64;
            LeadByte += 2;
            if ( !*LeadByte )
              return 3i64;
          }
        }
      }
      return 3i64;
    }
    if ( v11 > 0 )
    {
      if ( CPInfo.MaxCharSize >= 2 )
      {
        v15 = CPInfo.LeadByte;
        if ( CPInfo.LeadByte[0] )
        {
          while ( v15[1] )
          {
            if ( (unsigned __int8)*String >= *v15 && (unsigned __int8)*String <= v15[1] )
              return 2i64;
            v15 += 2;
            if ( !*v15 )
              return 1i64;
          }
        }
      }
      return 1i64;
    }
  }
  v16 = sub_14000F83C(v12, 9, a4, v8, 0i64, 0);
  v17 = v16;
  if ( !v16 )
    return 0i64;
  v18 = (2i64 * v16 + 16) & -(__int64)(2i64 * v16 < (unsigned __int64)(2i64 * v16 + 16));
  if ( !v18 )
    return 0i64;
  if ( v18 > 0x400 )
  {
    v22 = (WCHAR *)malloc_base(v18);
    v21 = v22;
    if ( !v22 )
      goto LABEL_41;
    *(_DWORD *)v22 = 56797;
  }
  else
  {
    v19 = v18 + 15;
    if ( v18 + 15 <= v18 )
      v19 = 0xFFFFFFFFFFFFFF0i64;
    v20 = alloca(v19 & 0xFFFFFFFFFFFFFFF0ui64);
    v21 = (WCHAR *)&v35;
    if ( v34 == (_BYTE *)-80i64 )
      return 0i64;
    v35 = 52428;
  }
  v21 += 8;
LABEL_41:
  if ( !v21 )
    return 0i64;
  if ( !sub_14000F83C(v12, 1, a4, v8, v21, v17) )
    goto LABEL_63;
  v23 = sub_14000F83C(v12, 9, String, v11, 0i64, 0);
  v24 = v23;
  if ( !v23 )
    goto LABEL_63;
  v25 = (2i64 * v23 + 16) & -(__int64)(2i64 * v23 < (unsigned __int64)(2i64 * v23 + 16));
  if ( !v25 )
    goto LABEL_63;
  if ( v25 > 0x400 )
  {
    v29 = (WCHAR *)malloc_base(v25);
    v28 = v29;
    if ( !v29 )
      goto LABEL_53;
    *(_DWORD *)v29 = 56797;
  }
  else
  {
    v26 = v25 + 15;
    if ( v25 + 15 <= v25 )
      v26 = 0xFFFFFFFFFFFFFF0i64;
    v27 = alloca(v26 & 0xFFFFFFFFFFFFFFF0ui64);
    v28 = (WCHAR *)&v35;
    if ( v34 == (_BYTE *)-80i64 )
      goto LABEL_63;
    v35 = 52428;
  }
  v28 += 8;
LABEL_53:
  if ( !v28 )
  {
LABEL_63:
    v31 = v21 - 8;
    v32 = *((_DWORD *)v21 - 4) == 56797;
LABEL_64:
    if ( v32 )
      sub_14000BCE8(v31);
    return 0i64;
  }
  v30 = v28 - 8;
  if ( !sub_14000F83C(v12, 1, v36, v11, v28, v24) )
  {
    if ( *(_DWORD *)v30 == 56797 )
      sub_14000BCE8(v30);
    v31 = v21 - 8;
    v32 = *((_DWORD *)v21 - 4) == 56797;
    goto LABEL_64;
  }
  v33 = _acrt_CompareStringEx(v37, v35, v21, v17, v28, v24, 0i64, 0i64, 0i64);
  if ( *(_DWORD *)v30 == 56797 )
    sub_14000BCE8(v30);
  if ( *((_DWORD *)v21 - 4) == 56797 )
    sub_14000BCE8(v21 - 8);
  return v33;
}


// --- Function: sub_1400170D8 ---
BOOL sub_1400170D8()
{
  BOOL result; // eax

  if ( (unsigned __int64)hConsoleOutput <= 0xFFFFFFFFFFFFFFFDui64 )
    return CloseHandle(hConsoleOutput);
  return result;
}


// --- Function: sub_1400171B4 ---
__int64 sub_1400171B4()
{
  char fpsr; // bl
  unsigned int v1; // er9
  int v2; // er8
  int v3; // ecx
  int v4; // edx

  fpsr = get_fpsr();
  fclrf();
  v1 = 0;
  if ( (fpsr & 0x3F) != 0 )
  {
    v2 = (16 * (fpsr & 1)) | 8;
    if ( (fpsr & 4) == 0 )
      v2 = 16 * (fpsr & 1);
    v3 = v2 | 4;
    if ( (fpsr & 8) == 0 )
      v3 = v2;
    v4 = v3 | 2;
    if ( (fpsr & 0x10) == 0 )
      v4 = v3;
    v1 = v4 | 1;
    if ( (fpsr & 0x20) == 0 )
      v1 = v4;
    if ( (fpsr & 2) != 0 )
      v1 |= 0x80000u;
  }
  return v1;
}


// --- Function: sub_140017220 ---
// attributes: thunk
__int64 sub_140017220()
{
  return sub_140017228();
}


// --- Function: sub_140017228 ---
__int64 __fastcall sub_140017228(int a1, int a2)
{
  int v3; // er12
  unsigned int fpsr; // eax
  __int16 v5; // r10
  int v6; // edx
  int v7; // ecx
  int v8; // edx
  int v9; // ecx
  unsigned int v10; // edx
  int v11; // eax
  int v12; // er10
  int v13; // er10
  int v14; // er8
  int v15; // edx
  int v16; // ecx
  int v17; // edx
  int v18; // ecx
  unsigned int v19; // ebx
  int v20; // eax
  int v21; // er8
  int v22; // edx
  int v23; // ecx
  int v24; // edx
  int v25; // ecx
  int v26; // eax
  int v27; // ebx
  int v28; // ebx

  v3 = a2 & 0x308031F;
  fpsr = get_fpsr();
  v5 = fpsr;
  v6 = (fpsr >> 3) & 0x10 | 8;
  if ( (fpsr & 0x200) == 0 )
    v6 = (fpsr >> 3) & 0x10;
  v7 = v6 | 4;
  if ( (fpsr & 0x400) == 0 )
    v7 = v6;
  v8 = v7 | 2;
  if ( (fpsr & 0x800) == 0 )
    v8 = v7;
  v9 = v8 | 1;
  if ( (fpsr & 0x1000) == 0 )
    v9 = v8;
  v10 = v9 | 0x80000;
  if ( (fpsr & 0x100) == 0 )
    v10 = v9;
  v11 = fpsr & 0x6000;
  if ( v11 )
  {
    switch ( v11 )
    {
      case 8192:
        v10 |= 0x100u;
        break;
      case 16384:
        v10 |= 0x200u;
        break;
      case 24576:
        v10 |= 0x300u;
        break;
    }
  }
  v12 = (v5 & 0x8040) - 64;
  if ( v12 )
  {
    v13 = v12 - 32704;
    if ( v13 )
    {
      if ( v13 == 64 )
        v10 |= 0x1000000u;
    }
    else
    {
      v10 |= 0x3000000u;
    }
  }
  else
  {
    v10 |= 0x2000000u;
  }
  v14 = v3 & a1 | v10 & ~v3;
  if ( v14 != v10 )
  {
    v15 = (8 * (v14 & 0x10)) | 0x200;
    if ( (v14 & 8) == 0 )
      v15 = 8 * (v14 & 0x10);
    v16 = v15 | 0x400;
    if ( (v14 & 4) == 0 )
      v16 = v15;
    v17 = v16 | 0x800;
    if ( (v14 & 2) == 0 )
      v17 = v16;
    v18 = v17 | 0x1000;
    if ( (v14 & 1) == 0 )
      v18 = v17;
    v19 = v18 | 0x100;
    if ( (v14 & 0x80000) == 0 )
      v19 = v18;
    v20 = v14 & 0x300;
    if ( (v14 & 0x300) != 0 )
    {
      switch ( v20 )
      {
        case 256:
          v19 |= 0x2000u;
          break;
        case 512:
          v19 |= 0x4000u;
          break;
        case 768:
          v19 |= 0x6000u;
          break;
      }
    }
    v21 = v14 & 0x3000000;
    switch ( v21 )
    {
      case 16777216:
        v19 |= 0x8040u;
        break;
      case 33554432:
        v19 |= 0x40u;
        break;
      case 50331648:
        v19 |= 0x8000u;
        break;
    }
    if ( byte_140026AA8 && (v19 & 0x40) != 0 )
    {
      set_fpsr(v19);
    }
    else
    {
      v19 &= ~0x40u;
      set_fpsr(v19);
    }
    v22 = (v19 >> 3) & 0x10 | 8;
    if ( (v19 & 0x200) == 0 )
      v22 = (v19 >> 3) & 0x10;
    v23 = v22 | 4;
    if ( (v19 & 0x400) == 0 )
      v23 = v22;
    v24 = v23 | 2;
    if ( (v19 & 0x800) == 0 )
      v24 = v23;
    v25 = v24 | 1;
    if ( (v19 & 0x1000) == 0 )
      v25 = v24;
    v10 = v25 | 0x80000;
    if ( (v19 & 0x100) == 0 )
      v10 = v25;
    v26 = v19 & 0x6000;
    if ( (v19 & 0x6000) != 0 )
    {
      switch ( v26 )
      {
        case 8192:
          v10 |= 0x100u;
          break;
        case 16384:
          v10 |= 0x200u;
          break;
        case 24576:
          v10 |= 0x300u;
          break;
      }
    }
    v27 = (v19 & 0x8040) - 64;
    if ( v27 )
    {
      v28 = v27 - 32704;
      if ( v28 )
      {
        if ( v28 == 64 )
          v10 |= 0x1000000u;
      }
      else
      {
        v10 |= 0x3000000u;
      }
    }
    else
    {
      v10 |= 0x2000000u;
    }
  }
  return v10;
}


// --- Function: sub_1400175E8 ---
double __fastcall sub_1400175E8(
        int a1,
        int a2,
        __int64 a3,
        unsigned int a4,
        unsigned int a5,
        int a6,
        __int64 a7,
        __int64 a8,
        int a9)
{
  int v13; // eax
  __int64 v14; // xmm6_8
  int v15; // er9
  double result; // xmm0_8
  double v17; // [rsp+48h] [rbp-91h] BYREF
  __int64 v18; // [rsp+50h] [rbp-89h] BYREF
  _QWORD v19[8]; // [rsp+58h] [rbp-81h] BYREF
  unsigned int v20; // [rsp+98h] [rbp-41h]

  v18 = ctrlfp(8064i64, 65472i64);
  v17 = *(double *)&a3;
  v13 = exception_enabled(a5, v18);
  v14 = a8;
  if ( !v13 )
  {
    if ( a9 == 2 )
    {
      v19[6] = a8;
      v20 = v20 & 0xFFFFFFE0 | 3;
    }
    raise_exc((unsigned int)v19, (unsigned int)&v18, a5, a2, (__int64)&a7, (__int64)&v17);
  }
  if ( sub_14000965C() && a4 )
  {
    result = v17;
    call_matherr(a4, a6, a1, v15, v14, *(__int64 *)&v17, v18);
  }
  else
  {
    sub_140017BF0(a4);
    ctrlfp(v18, 65472i64);
    return v17;
  }
  return result;
}


// --- Function: sub_140017BF0 ---
void __fastcall sub_140017BF0(int a1)
{
  int v1; // ecx
  int v2; // ecx

  v1 = a1 - 1;
  if ( v1 )
  {
    v2 = v1 - 1;
    if ( !v2 || v2 == 1 )
      *errno() = 34;
  }
  else
  {
    *errno() = 33;
  }
}


// --- Function: sub_140017D90 ---
_BOOL8 __fastcall sub_140017D90(__int64 a1)
{
  __int64 v1; // rdx

  if ( *(_WORD *)a1 == 23117 && (v1 = a1 + *(int *)(a1 + 60), *(_DWORD *)v1 == 17744) )
    return *(_WORD *)(v1 + 24) == 523;
  else
    return 0i64;
}


// --- Function: sub_140017DBC ---
_QWORD *__fastcall sub_140017DBC(_QWORD *a1, char a2)
{
  *a1 = &type_info::`vftable';
  if ( (a2 & 1) != 0 )
    j_j_free(a1);
  return a1;
}


// --- Function: j_j_free ---
// attributes: thunk
void __cdecl j_j_free(void *Block)
{
  j_free(Block);
}


// --- Function: __alloca_probe ---
unsigned __int64 __fastcall _alloca_probe()
{
  unsigned __int64 result; // rax
  char *v1; // r10
  char *StackLimit; // r11
  char v3; // [rsp+18h] [rbp+8h] BYREF

  v1 = &v3 - result;
  if ( (unsigned __int64)&v3 < result )
    v1 = 0i64;
  StackLimit = (char *)NtCurrentTeb()->NtTib.StackLimit;
  if ( v1 < StackLimit )
  {
    LOWORD(v1) = (unsigned __int16)v1 & 0xF000;
    do
    {
      StackLimit -= 4096;
      *StackLimit = 0;
    }
    while ( v1 != StackLimit );
  }
  return result;
}


// --- Function: j_free ---
// attributes: thunk
void __cdecl j_free(void *Block)
{
  free(Block);
}


// --- Function: sub_140017F30 ---
__m128i *__fastcall sub_140017F30(__m128i *a1, unsigned __int8 a2)
{
  __m128i *v2; // r9
  __m128i *v3; // r8
  __m128i *v4; // rdx
  __int64 v5; // rax
  __m128i *v7; // r11
  int v8; // er10
  __m128i v9; // xmm2
  int v10; // edx
  int i; // ebx
  __int64 v12; // rcx
  __m128i *v13; // rcx
  int v14; // edx
  __int64 v15; // rcx
  __int8 *v16; // rcx
  __m128i v17; // xmm0
  unsigned __int8 v18; // zf
  int v19; // ecx

  v2 = 0i64;
  v3 = a1;
  if ( a2 )
  {
    if ( dword_140026098 >= 2 )
    {
      while ( ((unsigned __int8)v3 & 0xF) != 0 )
      {
        if ( v3->m128i_i8[0] == a2 )
          v2 = v3;
        if ( !v3->m128i_i8[0] )
          return v2;
        v3 = (__m128i *)((char *)v3 + 1);
      }
      v17 = _mm_cvtsi32_si128(a2);
      while ( 1 )
      {
        v19 = _mm_cmpistri(v17, *v3, 64);
        v18 = _mm_cmpistrz(v17, *v3, 64);
        if ( _mm_cmpistrc(v17, *v3, 64) )
        {
          v2 = (__m128i *)((char *)v3 + v19);
          v18 = _mm_cmpistrz(v17, *v3, 64);
        }
        if ( v18 )
          break;
        ++v3;
      }
    }
    else
    {
      v7 = (__m128i *)((unsigned __int64)a1 & 0xFFFFFFFFFFFFFFF0ui64);
      v8 = -1 << ((unsigned __int8)a1 & 0xF);
      v9 = _mm_shuffle_epi32(_mm_shufflelo_epi16(_mm_cvtsi32_si128(a2 | (a2 << 8)), 0), 0);
      v10 = v8 & _mm_movemask_epi8(_mm_cmpeq_epi8(v9, *(__m128i *)((unsigned __int64)a1 & 0xFFFFFFFFFFFFFFF0ui64)));
      for ( i = v8 & _mm_movemask_epi8(_mm_cmpeq_epi8((__m128i)0i64, *(__m128i *)((unsigned __int64)a1 & 0xFFFFFFFFFFFFFFF0ui64)));
            !i;
            v10 = _mm_movemask_epi8(_mm_cmpeq_epi8(v9, *v7)) )
      {
        _BitScanReverse((unsigned int *)&v12, v10);
        v13 = (__m128i *)((char *)v7 + v12);
        if ( v10 )
          v2 = v13;
        i = _mm_movemask_epi8(_mm_cmpeq_epi8((__m128i)0i64, *++v7));
      }
      v14 = ((i & -i) - 1) & v10;
      _BitScanReverse((unsigned int *)&v15, v14);
      v16 = &v7->m128i_i8[v15];
      if ( v14 )
        return (__m128i *)v16;
    }
    return v2;
  }
  else
  {
    v4 = (__m128i *)((unsigned __int64)a1 & 0xFFFFFFFFFFFFFFF0ui64);
    for ( LODWORD(v5) = (-1 << ((unsigned __int8)a1 & 0xF)) & _mm_movemask_epi8(
                                                                _mm_cmpeq_epi8(
                                                                  (__m128i)0i64,
                                                                  *(__m128i *)((unsigned __int64)a1 & 0xFFFFFFFFFFFFFFF0ui64)));
          !(_DWORD)v5;
          LODWORD(v5) = _mm_movemask_epi8(_mm_cmpeq_epi8((__m128i)0i64, *v4)) )
    {
      ++v4;
    }
    _BitScanForward((unsigned int *)&v5, v5);
    return (__m128i *)((char *)v4 + v5);
  }
}


// --- Function: sub_140018068 ---
__int8 *__fastcall sub_140018068(__int64 a1, unsigned __int8 a2)
{
  __m128i *v2; // r8
  int v3; // er10
  __int64 v4; // r9
  __m128i v5; // xmm2
  __int64 v6; // rdx
  __int8 *v7; // rdx

  v2 = (__m128i *)(a1 & 0xFFFFFFFFFFFFFFF0ui64);
  v3 = a2 | (a2 << 8);
  v4 = 0i64;
  v5 = _mm_shuffle_epi32(_mm_shufflelo_epi16(_mm_cvtsi32_si128(v3), 0), 0);
  for ( LODWORD(v6) = (-1 << (a1 & 0xF)) & _mm_movemask_epi8((__m128i)_mm_or_ps(
                                                                        (__m128)_mm_cmpeq_epi8(
                                                                                  v5,
                                                                                  *(__m128i *)(a1 & 0xFFFFFFFFFFFFFFF0ui64)),
                                                                        (__m128)_mm_cmpeq_epi8(
                                                                                  (__m128i)0i64,
                                                                                  *(__m128i *)(a1 & 0xFFFFFFFFFFFFFFF0ui64))));
        !(_DWORD)v6;
        LODWORD(v6) = _mm_movemask_epi8((__m128i)_mm_or_ps(
                                                   (__m128)_mm_cmpeq_epi8(v5, *v2),
                                                   (__m128)_mm_cmpeq_epi8((__m128i)0i64, *v2))) )
  {
    ++v2;
  }
  _BitScanForward((unsigned int *)&v6, v6);
  v7 = &v2->m128i_i8[v6];
  if ( *v7 == (_BYTE)v3 )
    return v7;
  return (__int8 *)v4;
}


// --- Function: _guard_dispatch_icall_nop ---
__int64 __fastcall guard_dispatch_icall_nop()
{
  __int64 (*v0)(void); // rax

  return v0();
}


// --- Function: j__guard_dispatch_icall_nop ---
// attributes: thunk
__int64 __fastcall j__guard_dispatch_icall_nop(__int64 a1)
{
  __int64 (__fastcall *v1)(__int64); // rax

  return v1(a1);
}


// --- Function: sub_140018150 ---
void __fastcall sub_140018150(void *a1, const void *a2, unsigned __int64 a3)
{
  qmemcpy(a1, a2, a3);
}


// --- Function: sub_140018160 ---
void __fastcall sub_140018160(__m128i *_RCX, const __m128i *_RDX, unsigned __int64 _R8)
{
  __int32 v4; // ecx
  __int16 v5; // r9
  __int8 v6; // r10
  __int16 v7; // cx
  __int8 v8; // r9
  __int16 v9; // r8
  __int8 v10; // r9
  __int32 v11; // ecx
  __int16 v12; // r9
  __int8 v13; // r8
  __int32 v14; // ecx
  __int8 v15; // r9
  __int16 v16; // cx
  __int8 v17; // cl
  __int32 v18; // ecx
  __int16 v19; // r8
  __int8 v20; // r8
  __m128i v21; // xmm2
  __m128i *v22; // r9
  __int64 v25; // r9
  __m128i v58; // xmm0
  __m128i v59; // xmm5
  __int64 v60; // r9
  __m128i v61; // xmm2
  __m128i v62; // xmm3
  __m128i v63; // xmm4
  __m128i v64; // xmm2
  __m128i v65; // xmm3
  __m128i v66; // xmm4
  unsigned __int64 v67; // r9
  __m128i v68; // xmm2
  signed __int64 v69; // rdx
  __int8 *v70; // rcx
  __int128 v71; // xmm0
  unsigned __int64 v72; // rcx
  unsigned __int64 v73; // r8
  _OWORD *v74; // r9
  __int128 v75; // xmm1
  unsigned __int64 v76; // r9
  __int128 v77; // xmm0
  __int128 v78; // xmm1
  __int128 v79; // xmm1
  __int128 v80; // xmm1
  __int128 v81; // xmm0
  __int128 v82; // xmm1
  unsigned __int64 i; // r9

  _RAX = _RCX;
  switch ( _R8 )
  {
    case 0ui64:
      return;
    case 1ui64:
      _RCX->m128i_i8[0] = _RDX->m128i_i8[0];
      return;
    case 2ui64:
      _RCX->m128i_i16[0] = _RDX->m128i_i16[0];
      return;
    case 3ui64:
      v13 = _RDX->m128i_i8[2];
      _RCX->m128i_i16[0] = _RDX->m128i_i16[0];
      _RCX->m128i_i8[2] = v13;
      return;
    case 4ui64:
      _RCX->m128i_i32[0] = _RDX->m128i_i32[0];
      return;
    case 5ui64:
      v20 = _RDX->m128i_i8[4];
      _RCX->m128i_i32[0] = _RDX->m128i_i32[0];
      _RCX->m128i_i8[4] = v20;
      return;
    case 6ui64:
      v19 = _RDX->m128i_i16[2];
      _RCX->m128i_i32[0] = _RDX->m128i_i32[0];
      _RCX->m128i_i16[2] = v19;
      return;
    case 7ui64:
      v9 = _RDX->m128i_i16[2];
      v10 = _RDX->m128i_i8[6];
      _RCX->m128i_i32[0] = _RDX->m128i_i32[0];
      _RCX->m128i_i16[2] = v9;
      _RCX->m128i_i8[6] = v10;
      return;
    case 8ui64:
      _RCX->m128i_i64[0] = _RDX->m128i_i64[0];
      return;
    case 9ui64:
      v17 = _RDX->m128i_i8[8];
      _RAX->m128i_i64[0] = _RDX->m128i_i64[0];
      _RAX->m128i_i8[8] = v17;
      return;
    case 0xAui64:
      v16 = _RDX->m128i_i16[4];
      _RAX->m128i_i64[0] = _RDX->m128i_i64[0];
      _RAX->m128i_i16[4] = v16;
      return;
    case 0xBui64:
      v7 = _RDX->m128i_i16[4];
      v8 = _RDX->m128i_i8[10];
      _RAX->m128i_i64[0] = _RDX->m128i_i64[0];
      _RAX->m128i_i16[4] = v7;
      _RAX->m128i_i8[10] = v8;
      return;
    case 0xCui64:
      v18 = _RDX->m128i_i32[2];
      _RAX->m128i_i64[0] = _RDX->m128i_i64[0];
      _RAX->m128i_i32[2] = v18;
      return;
    case 0xDui64:
      v14 = _RDX->m128i_i32[2];
      v15 = _RDX->m128i_i8[12];
      _RAX->m128i_i64[0] = _RDX->m128i_i64[0];
      _RAX->m128i_i32[2] = v14;
      _RAX->m128i_i8[12] = v15;
      return;
    case 0xEui64:
      v11 = _RDX->m128i_i32[2];
      v12 = _RDX->m128i_i16[6];
      _RAX->m128i_i64[0] = _RDX->m128i_i64[0];
      _RAX->m128i_i32[2] = v11;
      _RAX->m128i_i16[6] = v12;
      return;
    case 0xFui64:
      v4 = _RDX->m128i_i32[2];
      v5 = _RDX->m128i_i16[6];
      v6 = _RDX->m128i_i8[14];
      _RAX->m128i_i64[0] = _RDX->m128i_i64[0];
      _RAX->m128i_i32[2] = v4;
      _RAX->m128i_i16[6] = v5;
      _RAX->m128i_i8[14] = v6;
      return;
    default:
      if ( _R8 <= 0x20 )
      {
        v21 = _mm_loadu_si128((const __m128i *)((char *)_RDX + _R8 - 16));
        *_RCX = _mm_loadu_si128(_RDX);
        *(__m128i *)((char *)&_RCX[-1] + _R8) = v21;
        return;
      }
      v22 = (__m128i *)((char *)_RDX + _R8);
      if ( _RCX <= _RDX )
        v22 = _RCX;
      if ( _RCX < v22 )
      {
        v68 = *_RDX;
        v69 = (char *)_RDX - (char *)_RCX;
        v70 = &_RCX->m128i_i8[_R8];
        v71 = *(_OWORD *)&v70[v69 - 16];
        v72 = (unsigned __int64)(v70 - 16);
        v73 = _R8 - 16;
        if ( (v72 & 0xF) != 0 )
        {
          v74 = (_OWORD *)v72;
          v72 &= 0xFFFFFFFFFFFFFFF0ui64;
          v75 = v71;
          v71 = *(_OWORD *)(v72 + v69);
          *v74 = v75;
          v73 = v72 - (_QWORD)_RAX;
        }
        v76 = v73 >> 7;
        if ( v73 >> 7 )
        {
          for ( *(_OWORD *)v72 = v71; ; *(_OWORD *)v72 = v82 )
          {
            v77 = *(_OWORD *)(v72 + v69 - 16);
            v78 = *(_OWORD *)(v72 + v69 - 32);
            v72 -= 128i64;
            *(_OWORD *)(v72 + 112) = v77;
            *(_OWORD *)(v72 + 96) = v78;
            v79 = *(_OWORD *)(v72 + v69 + 64);
            --v76;
            *(_OWORD *)(v72 + 80) = *(_OWORD *)(v72 + v69 + 80);
            *(_OWORD *)(v72 + 64) = v79;
            v80 = *(_OWORD *)(v72 + v69 + 32);
            *(_OWORD *)(v72 + 48) = *(_OWORD *)(v72 + v69 + 48);
            *(_OWORD *)(v72 + 32) = v80;
            v81 = *(_OWORD *)(v72 + v69 + 16);
            v82 = *(_OWORD *)(v72 + v69);
            if ( !v76 )
              break;
            *(_OWORD *)(v72 + 16) = v81;
          }
          *(_OWORD *)(v72 + 16) = v81;
          v73 &= 0x7Fu;
          v71 = v82;
        }
        for ( i = v73 >> 4; i; --i )
        {
          *(_OWORD *)v72 = v71;
          v72 -= 16i64;
          v71 = *(_OWORD *)(v72 + v69);
        }
        if ( (v73 & 0xF) != 0 )
          *_RAX = v68;
        *(_OWORD *)v72 = v71;
        return;
      }
      if ( (unsigned int)dword_140026098 < 3 )
      {
        if ( _R8 <= 0x800 || (dword_140027210 & 2) == 0 )
        {
          v58 = _mm_loadu_si128(_RDX);
          v59 = _mm_loadu_si128((const __m128i *)((char *)_RDX + _R8 - 16));
          if ( _R8 > 0x80 )
          {
            v60 = ((unsigned __int8)_RCX & 0xF) - 16i64;
            _RCX = (__m128i *)((char *)_RCX - v60);
            _RDX = (const __m128i *)((char *)_RDX - v60);
            _R8 += v60;
            if ( _R8 > 0x80 )
            {
              do
              {
                v61 = _mm_loadu_si128(_RDX + 1);
                v62 = _mm_loadu_si128(_RDX + 2);
                v63 = _mm_loadu_si128(_RDX + 3);
                *_RCX = _mm_loadu_si128(_RDX);
                _RCX[1] = v61;
                _RCX[2] = v62;
                _RCX[3] = v63;
                v64 = _mm_loadu_si128(_RDX + 5);
                v65 = _mm_loadu_si128(_RDX + 6);
                v66 = _mm_loadu_si128(_RDX + 7);
                _RCX[4] = _mm_loadu_si128(_RDX + 4);
                _RCX[5] = v64;
                _RCX[6] = v65;
                _RCX[7] = v66;
                _RCX += 8;
                _RDX += 8;
                _R8 -= 128i64;
              }
              while ( _R8 >= 0x80 );
            }
          }
          v67 = (_R8 + 15) & 0xFFFFFFFFFFFFFFF0ui64;
          switch ( v67 >> 4 )
          {
            case 0ui64:
              goto LABEL_65;
            case 1ui64:
              goto LABEL_64;
            case 2ui64:
              goto LABEL_63;
            case 3ui64:
              goto LABEL_62;
            case 4ui64:
              goto LABEL_61;
            case 5ui64:
              goto LABEL_60;
            case 6ui64:
              goto LABEL_59;
            case 7ui64:
              goto LABEL_58;
            case 8ui64:
              *(__m128i *)((char *)&_RCX[-8] + v67) = _mm_loadu_si128((const __m128i *)((char *)_RDX + v67 - 128));
LABEL_58:
              *(__m128i *)((char *)&_RCX[-7] + v67) = _mm_loadu_si128((const __m128i *)((char *)_RDX + v67 - 112));
LABEL_59:
              *(__m128i *)((char *)&_RCX[-6] + v67) = _mm_loadu_si128((const __m128i *)((char *)_RDX + v67 - 96));
LABEL_60:
              *(__m128i *)((char *)&_RCX[-5] + v67) = _mm_loadu_si128((const __m128i *)((char *)_RDX + v67 - 80));
LABEL_61:
              *(__m128i *)((char *)&_RCX[-4] + v67) = _mm_loadu_si128((const __m128i *)((char *)_RDX + v67 - 64));
LABEL_62:
              *(__m128i *)((char *)&_RCX[-3] + v67) = _mm_loadu_si128((const __m128i *)((char *)_RDX + v67 - 48));
LABEL_63:
              *(__m128i *)((char *)&_RCX[-2] + v67) = _mm_loadu_si128((const __m128i *)((char *)_RDX + v67 - 32));
LABEL_64:
              *(__m128i *)((char *)&_RCX[-1] + _R8) = v59;
LABEL_65:
              *_RAX = v58;
              break;
          }
          return;
        }
LABEL_78:
        sub_140018150(_RCX, _RDX, _R8);
        return;
      }
      if ( _R8 > 0x2000 && _R8 <= 0x180000 && (dword_140027210 & 2) != 0 )
        goto LABEL_78;
      __asm
      {
        vmovdqu ymm0, ymmword ptr [rdx]
        vmovdqu ymm5, ymmword ptr [rdx+r8-20h]
      }
      if ( _R8 <= 0x100
        || (v25 = ((unsigned __int8)_RCX & 0x1F) - 32i64,
            _RCX = (__m128i *)((char *)_RCX - v25),
            _RDX = (const __m128i *)((char *)_RDX - v25),
            _R8 += v25,
            _R8 <= 0x100) )
      {
LABEL_30:
        _R9 = (_R8 + 31) & 0xFFFFFFFFFFFFFFE0ui64;
        switch ( _R9 >> 5 )
        {
          case 0ui64:
            goto LABEL_39;
          case 1ui64:
            goto LABEL_38;
          case 2ui64:
            goto LABEL_37;
          case 3ui64:
            goto LABEL_36;
          case 4ui64:
            goto LABEL_35;
          case 5ui64:
            goto LABEL_34;
          case 6ui64:
            goto LABEL_33;
          case 7ui64:
            goto LABEL_32;
          case 8ui64:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-100h]; jumptable 00000001400183D2 case 8
              vmovdqu ymmword ptr [rcx+r9-100h], ymm1
            }
LABEL_32:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-0E0h]; jumptable 00000001400183D2 case 7
              vmovdqu ymmword ptr [rcx+r9-0E0h], ymm1
            }
LABEL_33:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-0C0h]; jumptable 00000001400183D2 case 6
              vmovdqu ymmword ptr [rcx+r9-0C0h], ymm1
            }
LABEL_34:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-0A0h]; jumptable 00000001400183D2 case 5
              vmovdqu ymmword ptr [rcx+r9-0A0h], ymm1
            }
LABEL_35:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-80h]; jumptable 00000001400183D2 case 4
              vmovdqu ymmword ptr [rcx+r9-80h], ymm1
            }
LABEL_36:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-60h]; jumptable 00000001400183D2 case 3
              vmovdqu ymmword ptr [rcx+r9-60h], ymm1
            }
LABEL_37:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-40h]; jumptable 00000001400183D2 case 2
              vmovdqu ymmword ptr [rcx+r9-40h], ymm1
            }
LABEL_38:
            __asm { vmovdqu ymmword ptr [rcx+r8-20h], ymm5; jumptable 00000001400183D2 case 1 }
LABEL_39:
            __asm
            {
              vmovdqu ymmword ptr [rax], ymm0; jumptable 00000001400183D2 case 0
              vzeroupper
            }
            break;
        }
        return;
      }
      if ( _R8 <= 0x180000 )
      {
        do
        {
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx]
            vmovdqu ymm2, ymmword ptr [rdx+20h]
            vmovdqu ymm3, ymmword ptr [rdx+40h]
            vmovdqu ymm4, ymmword ptr [rdx+60h]
            vmovdqa ymmword ptr [rcx], ymm1
            vmovdqa ymmword ptr [rcx+20h], ymm2
            vmovdqa ymmword ptr [rcx+40h], ymm3
            vmovdqa ymmword ptr [rcx+60h], ymm4
            vmovdqu ymm1, ymmword ptr [rdx+80h]
            vmovdqu ymm2, ymmword ptr [rdx+0A0h]
            vmovdqu ymm3, ymmword ptr [rdx+0C0h]
            vmovdqu ymm4, ymmword ptr [rdx+0E0h]
            vmovdqa ymmword ptr [rcx+80h], ymm1
            vmovdqa ymmword ptr [rcx+0A0h], ymm2
            vmovdqa ymmword ptr [rcx+0C0h], ymm3
            vmovdqa ymmword ptr [rcx+0E0h], ymm4
          }
          _RCX += 16;
          _RDX += 16;
          _R8 -= 256i64;
        }
        while ( _R8 >= 0x100 );
        goto LABEL_30;
      }
      do
      {
        __asm
        {
          vmovdqu ymm1, ymmword ptr [rdx]
          vmovdqu ymm2, ymmword ptr [rdx+20h]
          vmovdqu ymm3, ymmword ptr [rdx+40h]
          vmovdqu ymm4, ymmword ptr [rdx+60h]
          vmovntdq ymmword ptr [rcx], ymm1
          vmovntdq ymmword ptr [rcx+20h], ymm2
          vmovntdq ymmword ptr [rcx+40h], ymm3
          vmovntdq ymmword ptr [rcx+60h], ymm4
          vmovdqu ymm1, ymmword ptr [rdx+80h]
          vmovdqu ymm2, ymmword ptr [rdx+0A0h]
          vmovdqu ymm3, ymmword ptr [rdx+0C0h]
          vmovdqu ymm4, ymmword ptr [rdx+0E0h]
          vmovntdq ymmword ptr [rcx+80h], ymm1
          vmovntdq ymmword ptr [rcx+0A0h], ymm2
          vmovntdq ymmword ptr [rcx+0C0h], ymm3
          vmovntdq ymmword ptr [rcx+0E0h], ymm4
        }
        _RCX += 16;
        _RDX += 16;
        _R8 -= 256i64;
      }
      while ( _R8 >= 0x100 );
      _R9 = (_R8 + 31) & 0xFFFFFFFFFFFFFFE0ui64;
      switch ( _R9 >> 5 )
      {
        case 0ui64:
          goto LABEL_50;
        case 1ui64:
          goto LABEL_49;
        case 2ui64:
          goto LABEL_48;
        case 3ui64:
          goto LABEL_47;
        case 4ui64:
          goto LABEL_46;
        case 5ui64:
          goto LABEL_45;
        case 6ui64:
          goto LABEL_44;
        case 7ui64:
          goto LABEL_43;
        case 8ui64:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-100h]; jumptable 0000000140018502 case 8
            vmovntdq ymmword ptr [rcx+r9-100h], ymm1
          }
LABEL_43:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-0E0h]; jumptable 0000000140018502 case 7
            vmovntdq ymmword ptr [rcx+r9-0E0h], ymm1
          }
LABEL_44:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-0C0h]; jumptable 0000000140018502 case 6
            vmovntdq ymmword ptr [rcx+r9-0C0h], ymm1
          }
LABEL_45:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-0A0h]; jumptable 0000000140018502 case 5
            vmovntdq ymmword ptr [rcx+r9-0A0h], ymm1
          }
LABEL_46:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-80h]; jumptable 0000000140018502 case 4
            vmovntdq ymmword ptr [rcx+r9-80h], ymm1
          }
LABEL_47:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-60h]; jumptable 0000000140018502 case 3
            vmovntdq ymmword ptr [rcx+r9-60h], ymm1
          }
LABEL_48:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-40h]; jumptable 0000000140018502 case 2
            vmovntdq ymmword ptr [rcx+r9-40h], ymm1
          }
LABEL_49:
          __asm { vmovdqu ymmword ptr [rcx+r8-20h], ymm5; jumptable 0000000140018502 case 1 }
LABEL_50:
          __asm { vmovdqu ymmword ptr [rax], ymm0; jumptable 0000000140018502 case 0 }
          _mm_sfence();
          __asm { vzeroupper }
          break;
      }
      return;
  }
}


// --- Function: sub_1400187F0 ---
__int64 __fastcall sub_1400187F0(void *a1, char a2, unsigned __int64 a3, __int64 a4)
{
  memset(a1, a2, a3);
  return a4;
}


// --- Function: sub_140018800 ---
_OWORD *__fastcall sub_140018800(__int64 a1, unsigned __int8 a2, unsigned __int64 a3)
{
  _OWORD *result; // rax
  __int64 v6; // r11
  __m128i *v7; // rcx
  __m128i v8; // xmm0
  __int64 v10; // r9
  __int64 v15; // r9
  __m128i *v16; // rcx
  unsigned __int64 v17; // r8
  unsigned __int64 v18; // r9

  result = (_OWORD *)a1;
  v6 = 0x101010101010101i64 * a2;
  v7 = (__m128i *)(a3 + a1);
  switch ( a3 )
  {
    case 0ui64:
      return result;
    case 1ui64:
      goto LABEL_5;
    case 2ui64:
      goto LABEL_8;
    case 3ui64:
      goto LABEL_4;
    case 4ui64:
      goto LABEL_12;
    case 5ui64:
      goto LABEL_10;
    case 6ui64:
      goto LABEL_7;
    case 7ui64:
      goto LABEL_3;
    case 8ui64:
      v7[-1].m128i_i64[1] = v6;
      return result;
    case 9ui64:
      *(__int64 *)((char *)v7[-1].m128i_i64 + 7) = v6;
      v7[-1].m128i_i8[15] = a2;
      return result;
    case 0xAui64:
      *(__int64 *)((char *)v7[-1].m128i_i64 + 6) = v6;
      v7[-1].m128i_i16[7] = v6;
      return result;
    case 0xBui64:
      *(__int64 *)((char *)v7[-1].m128i_i64 + 5) = v6;
      *(__int16 *)((char *)&v7[-1].m128i_i16[6] + 1) = v6;
      v7[-1].m128i_i8[15] = a2;
      return result;
    case 0xCui64:
      *(__int64 *)((char *)v7[-1].m128i_i64 + 4) = v6;
LABEL_12:
      v7[-1].m128i_i32[3] = v6;
      return result;
    case 0xDui64:
      *(__int64 *)((char *)v7[-1].m128i_i64 + 3) = v6;
LABEL_10:
      *(__int32 *)((char *)&v7[-1].m128i_i32[2] + 3) = v6;
      v7[-1].m128i_i8[15] = a2;
      return result;
    case 0xEui64:
      *(__int64 *)((char *)v7[-1].m128i_i64 + 2) = v6;
LABEL_7:
      *(__int32 *)((char *)&v7[-1].m128i_i32[2] + 2) = v6;
LABEL_8:
      v7[-1].m128i_i16[7] = v6;
      return result;
    case 0xFui64:
      *(__int64 *)((char *)v7[-1].m128i_i64 + 1) = v6;
LABEL_3:
      *(__int32 *)((char *)&v7[-1].m128i_i32[2] + 1) = v6;
LABEL_4:
      *(__int16 *)((char *)&v7[-1].m128i_i16[6] + 1) = v6;
LABEL_5:
      v7[-1].m128i_i8[15] = a2;
      return result;
    default:
      v8 = _mm_unpacklo_epi64((__m128i)(unsigned __int64)v6, (__m128i)(unsigned __int64)v6);
      if ( a3 <= 0x20 )
      {
        *v7 = v8;
        *(__m128i *)((char *)&v7[-1] + a3) = v8;
        return result;
      }
      if ( (unsigned int)dword_140026098 < 3 )
      {
        if ( a3 <= qword_1400260A0 || (dword_140027210 & 2) == 0 )
        {
          v15 = ((unsigned __int8)v7 & 0xF) - 16i64;
          v16 = (__m128i *)((char *)v7 - v15);
          v17 = v15 + a3;
          if ( v17 > 0x80 )
          {
            do
            {
              *v16 = v8;
              v16[1] = v8;
              v16[2] = v8;
              v16[3] = v8;
              v16[4] = v8;
              v16[5] = v8;
              v16[6] = v8;
              v16[7] = v8;
              v16 += 8;
              v17 -= 128i64;
            }
            while ( v17 >= 0x80 );
          }
          v18 = (v17 + 15) & 0xFFFFFFFFFFFFFFF0ui64;
          switch ( v18 >> 4 )
          {
            case 0ui64:
              goto LABEL_60;
            case 1ui64:
              goto LABEL_59;
            case 2ui64:
              goto LABEL_58;
            case 3ui64:
              goto LABEL_57;
            case 4ui64:
              goto LABEL_56;
            case 5ui64:
              goto LABEL_55;
            case 6ui64:
              goto LABEL_54;
            case 7ui64:
              goto LABEL_53;
            case 8ui64:
              *(__m128i *)((char *)&v16[-8] + v18) = v8;
LABEL_53:
              *(__m128i *)((char *)&v16[-7] + v18) = v8;
LABEL_54:
              *(__m128i *)((char *)&v16[-6] + v18) = v8;
LABEL_55:
              *(__m128i *)((char *)&v16[-5] + v18) = v8;
LABEL_56:
              *(__m128i *)((char *)&v16[-4] + v18) = v8;
LABEL_57:
              *(__m128i *)((char *)&v16[-3] + v18) = v8;
LABEL_58:
              *(__m128i *)((char *)&v16[-2] + v18) = v8;
LABEL_59:
              *(__m128i *)((char *)&v16[-1] + v17) = v8;
LABEL_60:
              *result = v8;
              break;
          }
          return result;
        }
        return (_OWORD *)sub_1400187F0(v7, a2, a3, a1);
      }
      if ( a3 > qword_1400260A0 && a3 <= qword_1400260A8 && (dword_140027210 & 2) != 0 )
        return (_OWORD *)sub_1400187F0(v7, a2, a3, a1);
      __asm { vinsertf128 ymm0, ymm0, xmm0, 1 }
      v10 = ((unsigned __int8)v7 & 0x1F) - 32i64;
      _RCX = &v7->m128i_i8[-v10];
      _R8 = v10 + a3;
      if ( _R8 <= 0x100 )
        goto LABEL_26;
      if ( _R8 <= qword_1400260A8 )
      {
        do
        {
          __asm
          {
            vmovdqa ymmword ptr [rcx], ymm0
            vmovdqa ymmword ptr [rcx+20h], ymm0
            vmovdqa ymmword ptr [rcx+40h], ymm0
            vmovdqa ymmword ptr [rcx+60h], ymm0
            vmovdqa ymmword ptr [rcx+80h], ymm0
            vmovdqa ymmword ptr [rcx+0A0h], ymm0
            vmovdqa ymmword ptr [rcx+0C0h], ymm0
            vmovdqa ymmword ptr [rcx+0E0h], ymm0
          }
          _RCX += 256;
          _R8 -= 256i64;
        }
        while ( _R8 >= 0x100 );
LABEL_26:
        _R9 = (_R8 + 31) & 0xFFFFFFFFFFFFFFE0ui64;
        switch ( _R9 >> 5 )
        {
          case 0ui64:
            goto LABEL_35;
          case 1ui64:
            goto LABEL_34;
          case 2ui64:
            goto LABEL_33;
          case 3ui64:
            goto LABEL_32;
          case 4ui64:
            goto LABEL_31;
          case 5ui64:
            goto LABEL_30;
          case 6ui64:
            goto LABEL_29;
          case 7ui64:
            goto LABEL_28;
          case 8ui64:
            __asm { vmovdqu ymmword ptr [rcx+r9-100h], ymm0; jumptable 0000000140018994 case 8 }
LABEL_28:
            __asm { vmovdqu ymmword ptr [rcx+r9-0E0h], ymm0; jumptable 0000000140018994 case 7 }
LABEL_29:
            __asm { vmovdqu ymmword ptr [rcx+r9-0C0h], ymm0; jumptable 0000000140018994 case 6 }
LABEL_30:
            __asm { vmovdqu ymmword ptr [rcx+r9-0A0h], ymm0; jumptable 0000000140018994 case 5 }
LABEL_31:
            __asm { vmovdqu ymmword ptr [rcx+r9-80h], ymm0; jumptable 0000000140018994 case 4 }
LABEL_32:
            __asm { vmovdqu ymmword ptr [rcx+r9-60h], ymm0; jumptable 0000000140018994 case 3 }
LABEL_33:
            __asm { vmovdqu ymmword ptr [rcx+r9-40h], ymm0; jumptable 0000000140018994 case 2 }
LABEL_34:
            __asm { vmovdqu ymmword ptr [rcx+r8-20h], ymm0; jumptable 0000000140018994 case 1 }
LABEL_35:
            __asm
            {
              vmovdqu ymmword ptr [rax], ymm0; jumptable 0000000140018994 case 0
              vzeroupper
            }
            break;
        }
        return result;
      }
      do
      {
        __asm
        {
          vmovntdq ymmword ptr [rcx], ymm0
          vmovntdq ymmword ptr [rcx+20h], ymm0
          vmovntdq ymmword ptr [rcx+40h], ymm0
          vmovntdq ymmword ptr [rcx+60h], ymm0
          vmovntdq ymmword ptr [rcx+80h], ymm0
          vmovntdq ymmword ptr [rcx+0A0h], ymm0
          vmovntdq ymmword ptr [rcx+0C0h], ymm0
          vmovntdq ymmword ptr [rcx+0E0h], ymm0
        }
        _RCX += 256;
        _R8 -= 256i64;
      }
      while ( _R8 >= 0x100 );
      _R9 = (_R8 + 31) & 0xFFFFFFFFFFFFFFE0ui64;
      switch ( _R9 >> 5 )
      {
        case 0ui64:
          goto LABEL_46;
        case 1ui64:
          goto LABEL_45;
        case 2ui64:
          goto LABEL_44;
        case 3ui64:
          goto LABEL_43;
        case 4ui64:
          goto LABEL_42;
        case 5ui64:
          goto LABEL_41;
        case 6ui64:
          goto LABEL_40;
        case 7ui64:
          goto LABEL_39;
        case 8ui64:
          __asm { vmovntdq ymmword ptr [rcx+r9-100h], ymm0; jumptable 0000000140018A54 case 8 }
LABEL_39:
          __asm { vmovntdq ymmword ptr [rcx+r9-0E0h], ymm0; jumptable 0000000140018A54 case 7 }
LABEL_40:
          __asm { vmovntdq ymmword ptr [rcx+r9-0C0h], ymm0; jumptable 0000000140018A54 case 6 }
LABEL_41:
          __asm { vmovntdq ymmword ptr [rcx+r9-0A0h], ymm0; jumptable 0000000140018A54 case 5 }
LABEL_42:
          __asm { vmovntdq ymmword ptr [rcx+r9-80h], ymm0; jumptable 0000000140018A54 case 4 }
LABEL_43:
          __asm { vmovntdq ymmword ptr [rcx+r9-60h], ymm0; jumptable 0000000140018A54 case 3 }
LABEL_44:
          __asm { vmovntdq ymmword ptr [rcx+r9-40h], ymm0; jumptable 0000000140018A54 case 2 }
LABEL_45:
          __asm { vmovdqu ymmword ptr [rcx+r8-20h], ymm0; jumptable 0000000140018A54 case 1 }
LABEL_46:
          __asm { vmovdqu ymmword ptr [rax], ymm0; jumptable 0000000140018A54 case 0 }
          _mm_sfence();
          __asm { vzeroupper }
          break;
      }
      return result;
  }
}


// --- Function: sub_140018C6C ---
__int64 __fastcall sub_140018C6C(__int64 a1, __int64 a2, __int64 a3)
{
  __int64 v4; // rax
  __int64 v5; // rcx
  struct _xDISPATCHER_CONTEXT *v6; // rdi
  __int64 ImageBase; // rbx
  __int64 v8; // rdx
  __int64 v9; // r8
  _QWORD *v10; // rax
  __int64 v11; // rbx
  __int64 v12; // rdx
  __int64 v13; // r8
  __int64 v14; // rdx
  __int64 v15; // rcx
  __int64 v16; // r8

  *(_QWORD *)(a2 + 80) = a1;
  *(_QWORD *)(a2 + 72) = a1;
  v4 = _vcrt_getptd(a1, a2, a3);
  v5 = *(_QWORD *)(a2 + 128);
  *(_QWORD *)(v4 + 112) = v5;
  v6 = *(struct _xDISPATCHER_CONTEXT **)(a2 + 152);
  ImageBase = v6->ImageBase;
  *(_QWORD *)(_vcrt_getptd(v5, v8, v9) + 96) = ImageBase;
  v10 = *(_QWORD **)(a2 + 72);
  v11 = *(_QWORD *)(*v10 + 56i64);
  *(_QWORD *)(_vcrt_getptd(*v10, v12, v13) + 104) = v11;
  sub_1400065BC(
    **(struct EHExceptionRecord ***)(a2 + 72),
    *(unsigned __int64 **)(a2 + 136),
    *(struct _CONTEXT **)(a2 + 144),
    v6,
    *(struct _s_FuncInfo **)(a2 + 160),
    0,
    0i64,
    1);
  *(_QWORD *)(_vcrt_getptd(v15, v14, v16) + 112) = 0i64;
  *(_DWORD *)(a2 + 64) = 1;
  *(_DWORD *)(a2 + 68) = 1;
  return *(unsigned int *)(a2 + 68);
}


// --- Function: sub_140018E45 ---
__int64 __fastcall sub_140018E45(int **a1, __int64 a2)
{
  int v2; // ecx

  *(_QWORD *)(a2 + 40) = a1;
  v2 = **a1;
  *(_DWORD *)(a2 + 36) = v2;
  *(_DWORD *)(a2 + 32) = v2 == -529697949;
  return *(unsigned int *)(a2 + 32);
}


// --- Function: sub_140018EDB ---
void __fastcall sub_140018EDB(__int64 a1, __int64 a2)
{
  sub_14000FFA0(**(_DWORD **)(a2 + 104));
}


// --- Function: sub_140018F5E ---
void __fastcall sub_140018F5E(__int64 a1, __int64 a2)
{
  sub_140007310(*(_QWORD *)(a2 + 64));
}


// --- Function: sub_140018F90 ---
void __fastcall sub_140018F90(__int64 a1, __int64 a2)
{
  sub_1400101E8(*(_DWORD *)(a2 + 96));
}


