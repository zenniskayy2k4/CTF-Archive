// --- Function: sub_140001000 ---
void *sub_140001000()
{
  return &unk_140026CC8;
}


// --- Function: sub_140001010 ---
__int64 sub_140001010(int a1, int a2, ...)
{
  _QWORD *v4; // rax
  va_list va; // [rsp+60h] [rbp+18h] BYREF

  va_start(va, a2);
  v4 = sub_140001000();
  return sub_140009E04(*v4, a1, a2, 0, (__int64)va);
}


// --- Function: sub_1400010C0 ---
char sub_1400010C0()
{
  _DWORD *v0; // rbx
  int v1; // eax
  __int64 v2; // r11
  bool v3; // zf
  char *v4; // r11
  int v6; // er10
  bool v7; // sf
  unsigned __int8 v8; // dl
  unsigned __int8 v9; // r8
  unsigned int v10; // er8

  dword_140026CA0 = GetCurrentProcessId();
  WaitForSingleObject(hMutex, 0xFFFFFFFF);
  v0 = lpBaseAddress;
  v1 = 0;
  while ( 1 )
  {
    v2 = v1 + 2i64 * v1 + 71;
    v3 = *((_DWORD *)lpBaseAddress + 2 * v2) == 0;
    v4 = (char *)lpBaseAddress + 8 * v2;
    if ( v3 )
      break;
    if ( ++v1 >= 100 )
    {
      ReleaseMutex(hMutex);
      return 0;
    }
  }
  v6 = dword_140026CA0;
  *(_DWORD *)v4 = dword_140026CA0;
  *((_DWORD *)v4 + 1) = v0[4];
  v7 = dword_140025A70 < 0;
  v8 = dword_140025A70;
  *(_DWORD *)(v4 + 18) = 0x10000;
  v9 = v1;
  v4[16] = v1;
  if ( !v7 )
    v9 = v8;
  v4[17] = v9;
  dword_140025A74 = v1;
  *((_DWORD *)v4 + 3) = (-2073254261
                       * ((2146121005 * (v0[1] ^ (-1640531527 * v9) ^ ((v0[1] ^ (-1640531527 * (unsigned int)v9)) >> 16))) ^ ((2146121005 * (v0[1] ^ (-1640531527 * v9) ^ ((v0[1] ^ (-1640531527 * (unsigned int)v9)) >> 16))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v0[1] ^ (-1640531527 * v9) ^ ((v0[1] ^ (-1640531527 * (unsigned int)v9)) >> 16))) ^ ((2146121005 * (v0[1] ^ (-1640531527 * v9) ^ ((v0[1] ^ (-1640531527 * (unsigned int)v9)) >> 16))) >> 15))) >> 16);
  v10 = v6 ^ (73244475 * v1) ^ (668265261 * v9) ^ (v0[1] + 2 * v0[2]);
  *((_DWORD *)v4 + 2) = (-2073254261 * ((2146121005 * (v10 ^ HIWORD(v10))) ^ ((2146121005 * (v10 ^ HIWORD(v10))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v10 ^ HIWORD(v10))) ^ ((2146121005 * (v10 ^ HIWORD(v10))) >> 15))) >> 16);
  ReleaseMutex(hMutex);
  return 1;
}


// --- Function: sub_1400011F0 ---
char __fastcall sub_1400011F0(int a1, unsigned int a2)
{
  __int64 v2; // rsi
  _DWORD *v4; // r10
  int v5; // er14
  unsigned int v6; // er9
  signed int v7; // ebp
  char *v8; // rax
  int v9; // er15
  int v10; // er13
  int v11; // edi
  __int64 v12; // rcx
  unsigned int v13; // ebx

  v2 = (int)a2;
  if ( a2 <= 2 )
  {
    v4 = lpBaseAddress;
    v5 = 0;
    v6 = *((_DWORD *)lpBaseAddress + 1) ^ *((_DWORD *)lpBaseAddress + 2) ^ (-1556008596
                                                                          * (*((_DWORD *)lpBaseAddress + 7) + 1)) ^ (1476639724 - 939442524 * a2);
    v7 = ((-2073254261 * ((2146121005 * (v6 ^ HIWORD(v6))) ^ ((2146121005 * (v6 ^ HIWORD(v6))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v6 ^ HIWORD(v6))) ^ ((2146121005 * (v6 ^ HIWORD(v6))) >> 15))) >> 16))
       % 0x64;
    v8 = (char *)&unk_1400228D0 + 4 * (int)a2;
    v9 = 0;
    v10 = dword_1400227B0[((unsigned __int64)((-2073254261
                                             * ((2146121005 * (v6 ^ HIWORD(v6))) ^ ((2146121005 * (v6 ^ HIWORD(v6))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v6 ^ HIWORD(v6))) ^ ((2146121005 * (v6 ^ HIWORD(v6))) >> 15))) >> 16)) >> 8)
                        % 0x13];
    while ( v5 < *(_DWORD *)v8 )
    {
      v11 = v7 % 100;
      if ( (unsigned int)(v7 % 100) <= 0x63 && v4[6 * v11 + 142] )
      {
        v12 = 0i64;
        while ( *((unsigned __int8 *)v4 + v12 + 54) != v11 )
        {
          if ( ++v12 >= 6 )
          {
            v13 = 0;
            if ( (int)v2 > 0 )
            {
              while ( !(unsigned __int8)sub_1400011F0((unsigned int)v11, v13) )
              {
                if ( (int)++v13 >= (int)v2 )
                {
                  v4 = lpBaseAddress;
                  goto LABEL_13;
                }
              }
              v4 = lpBaseAddress;
              break;
            }
LABEL_13:
            if ( v11 != a1 )
            {
              ++v5;
              break;
            }
            return 1;
          }
        }
      }
      ++v9;
      v7 += v10;
      if ( v9 >= 400 )
        break;
      v8 = (char *)&unk_1400228D0 + 4 * v2;
    }
  }
  return 0;
}


// --- Function: sub_140001390 ---
char __fastcall sub_140001390(unsigned int a1)
{
  __int64 i; // rax
  __int64 v2; // rax
  int v4; // er11
  int v5; // er11

  for ( i = 0i64; i < 6; ++i )
  {
    if ( *((_BYTE *)lpBaseAddress + i + 54) >= 0x64u )
      return 4;
  }
  if ( a1 > 0x63
    || !*((_DWORD *)lpBaseAddress + 6 * (int)a1 + 142)
    || (*((_BYTE *)lpBaseAddress + 24 * (int)a1 + 586) & 4) != 0 )
  {
    return 0;
  }
  v2 = *((unsigned int *)lpBaseAddress + 7);
  if ( (unsigned int)v2 < 6 && *((unsigned __int8 *)lpBaseAddress + v2 + 54) == a1 )
    return 1;
  if ( sub_1400011F0(a1, 0) )
    return 5;
  if ( sub_1400011F0(v4, 1u) )
    return 2;
  return (sub_1400011F0(v5, 2u) == 0) + 3;
}


// --- Function: sub_140001440 ---
__int64 __fastcall sub_140001440(int a1, __int64 a2, unsigned __int8 *a3)
{
  __int64 v4; // r15
  unsigned __int8 v5; // si
  char v6; // r12
  unsigned __int8 v7; // r8
  __int64 result; // rax
  unsigned __int8 v9; // di
  unsigned __int8 *v10; // r8
  unsigned __int8 v11; // r14
  int v12; // ebx
  char v13; // r10
  char v14; // dl
  char v15; // r10
  unsigned __int8 v16; // dl

  v4 = 7i64 * a1;
  v5 = 0;
  v6 = 29 * a1;
  v7 = ((29 * a1 - 89) ^ __ROR1__(
                           byte_140022718[v4],
                           (a1
                          - -3
                          * (((int)((unsigned __int64)(1717986919i64 * a1) >> 32) >> 1 < 0)
                           + ((int)((unsigned __int64)(1717986919i64 * a1) >> 32) >> 1))
                          + 1) & 7))
     - 3 * a1
     - 3;
  result = v7;
  if ( v7 <= 2u )
    v5 = v7;
  v9 = 0;
  *a3 = v5;
  if ( v5 )
  {
    v10 = (unsigned __int8 *)(a2 + 2);
    v11 = a1 + 1;
    do
    {
      v12 = 3 * v9;
      v13 = byte_140022718[v4 + (unsigned int)(v12 + 2)];
      *(v10 - 2) = ((v6 + 37 * (3 * v9 + 1) - 89) ^ __ROR1__(
                                                      byte_140022718[v4 + (unsigned int)(v12 + 1)],
                                                      ((char)(3 * v9 + 1 + a1) % 5 + 1) & 7))
                 - v11 * (3 * v9 + 4);
      v14 = __ROR1__(v13, ((char)(3 * v9 + 2 + a1) % 5 + 1) & 7);
      v15 = byte_140022718[v4 + (unsigned int)(v12 + 3)];
      *(v10 - 1) = ((v6 + 37 * (3 * v9 + 2) - 89) ^ v14) - v11 * (3 * v9 + 5);
      result = v11;
      v16 = ((v6 + 37 * (3 * v9 + 3) - 89) ^ __ROR1__(v15, ((char)(3 * v9 + 3 + a1) % 5 + 1) & 7)) - v11 * (3 * v9 + 6);
      *v10 = v16;
      if ( v16 > 4u )
        *v10 = 4;
      ++v9;
      v10 += 3;
    }
    while ( v9 < v5 );
  }
  return result;
}


// --- Function: sub_140001680 ---
__int64 __fastcall sub_140001680(int a1, __int64 a2)
{
  _DWORD *v4; // r14
  unsigned int v5; // ecx
  int v6; // er9
  bool v7; // zf
  int v8; // ecx
  unsigned int v9; // ecx
  unsigned int v10; // ecx
  unsigned int v11; // ecx
  __int64 result; // rax
  unsigned int v13; // esi
  unsigned int v14; // er12
  int i; // er15
  __int64 v16; // rbp
  _DWORD *v17; // rbp
  __int64 v18; // r11
  __int64 v19; // rax
  __int64 v20; // rax
  unsigned __int8 v21; // r10
  int v22; // er11
  int v23; // er11
  char v24; // r15
  unsigned __int8 v25; // di
  __int64 v26; // rcx
  __int64 v27; // rsi
  unsigned int v28; // er8
  unsigned int v29; // ecx
  unsigned int v30; // edx
  unsigned int v31; // er13
  unsigned __int8 *v32; // rbp
  int v33; // er11
  int v34; // er10
  unsigned __int8 *v35; // r8
  unsigned __int8 *v36; // r9
  __int64 v37; // rdi
  int v38; // edx
  unsigned __int8 v39; // al
  unsigned __int8 v40; // si
  unsigned __int8 *v41; // r10
  __int64 v42; // rdi
  unsigned __int8 v43; // r11
  unsigned __int8 v44; // r9
  int v45; // eax
  int v46; // er8
  __int64 v47; // rdx
  unsigned int v48; // er8
  unsigned int v49; // edx
  unsigned int v51; // [rsp+78h] [rbp+10h]
  int v52; // [rsp+78h] [rbp+10h]
  unsigned int v53; // [rsp+80h] [rbp+18h]
  unsigned int v54; // [rsp+88h] [rbp+20h]

  *(_OWORD *)a2 = 0i64;
  *(_OWORD *)(a2 + 16) = 0i64;
  *(_OWORD *)(a2 + 32) = 0i64;
  *(_QWORD *)(a2 + 48) = 0i64;
  sub_140001440(a1, a2, (unsigned __int8 *)(a2 + 6));
  v4 = lpBaseAddress;
  v5 = -2073254261
     * ((2146121005
       * (*((_DWORD *)lpBaseAddress + 1) ^ (*((_DWORD *)lpBaseAddress + 2) - 1150833019) ^ (1013904242
                                                                                          * *((_DWORD *)lpBaseAddress + 6)) ^ (-1521486534 * (a1 + 1)) ^ 0x6A09E667 ^ ((*((_DWORD *)lpBaseAddress + 1) ^ (*((_DWORD *)lpBaseAddress + 2) - 1150833019) ^ (1013904242 * *((_DWORD *)lpBaseAddress + 6)) ^ (-1521486534 * (a1 + 1)) ^ 0x6A09E667u) >> 16))) ^ ((2146121005 * (*((_DWORD *)lpBaseAddress + 1) ^ (*((_DWORD *)lpBaseAddress + 2) - 1150833019) ^ (1013904242 * *((_DWORD *)lpBaseAddress + 6)) ^ (-1521486534 * (a1 + 1)) ^ 0x6A09E667 ^ ((*((_DWORD *)lpBaseAddress + 1) ^ (*((_DWORD *)lpBaseAddress + 2) - 1150833019) ^ (1013904242 * *((_DWORD *)lpBaseAddress + 6)) ^ (-1521486534 * (a1 + 1)) ^ 0x6A09E667u) >> 16))) >> 15));
  v6 = v5 ^ HIWORD(v5);
  *(_DWORD *)(a2 + 12) = v6;
  v7 = *(_BYTE *)(a2 + 6) == 0;
  v54 = (-2073254261
       * ((2146121005 * ((-1640531527 * (a1 + 1)) ^ 0xD1B54A32 ^ (((-1640531527 * (a1 + 1)) ^ 0xD1B54A32) >> 16))) ^ ((2146121005 * ((-1640531527 * (a1 + 1)) ^ 0xD1B54A32 ^ (((-1640531527 * (a1 + 1)) ^ 0xD1B54A32) >> 16))) >> 15))) ^ ((-2073254261 * ((2146121005 * ((-1640531527 * (a1 + 1)) ^ 0xD1B54A32 ^ (((-1640531527 * (a1 + 1)) ^ 0xD1B54A32) >> 16))) ^ ((2146121005 * ((-1640531527 * (a1 + 1)) ^ 0xD1B54A32 ^ (((-1640531527 * (a1 + 1)) ^ 0xD1B54A32) >> 16))) >> 15))) >> 16);
  *(_DWORD *)(a2 + 16) = v54;
  if ( v7 )
  {
    v8 = 0;
    *(_BYTE *)(a2 + 9) = 100;
    *(_BYTE *)(a2 + 11) = 1;
    if ( a1 >= 0 )
      v8 = a1;
    if ( v8 >= 6 )
      v8 = 5;
    v9 = v4[1] ^ v4[6] ^ v4[2] ^ (1831565813 * (v8 + 1));
    v10 = -2073254261 * ((2146121005 * (v9 ^ HIWORD(v9))) ^ ((2146121005 * (v9 ^ HIWORD(v9))) >> 15));
    v11 = 2146121005
        * (v6 ^ v4[6] ^ v10 ^ v4[3] ^ HIWORD(v10) ^ 0x64000000 ^ ((v6 ^ v4[6] ^ v10 ^ v4[3] ^ HIWORD(v10) ^ 0x64000000) >> 16));
    result = (-2073254261 * (v11 ^ (v11 >> 15))) ^ ((-2073254261 * (v11 ^ (v11 >> 15))) >> 16);
    *(_DWORD *)(a2 + 52) = result;
    return result;
  }
  v13 = v4[5];
  v14 = v4[6] + 1;
  v51 = v14;
  v53 = v13;
  if ( v13 >= 0x80 )
  {
    if ( v14 < v13 - 127 )
      v14 = v13 - 127;
    v51 = v14;
  }
  for ( i = 0; v14 <= v13; v51 = v14 )
  {
    v16 = (v14 & 0x7F) + 4i64 * (v14 & 0x7F) + 742;
    v7 = v4[v16] == v14;
    v17 = &v4[v16];
    if ( v7 && *((_BYTE *)v17 + 16) < 0x64u )
    {
      v18 = *((unsigned __int8 *)v17 + 16);
      v19 = 0i64;
      if ( *((_BYTE *)v17 + 17) == 2 )
      {
        while ( *((_BYTE *)v4 + v19 + 54) < 0x64u )
        {
          if ( ++v19 >= 6 )
          {
            if ( !v4[6 * *((unsigned __int8 *)v17 + 16) + 142] )
              goto LABEL_24;
            goto LABEL_18;
          }
        }
      }
      else
      {
        while ( *((_BYTE *)v4 + v19 + 54) < 0x64u )
        {
          if ( ++v19 >= 6 )
          {
            if ( v4[6 * v18 + 142] )
            {
              if ( (v4[6 * v18 + 146] & 0x40000) != 0 )
              {
                v21 = 0;
              }
              else
              {
LABEL_18:
                v20 = (unsigned int)v4[7];
                if ( (unsigned int)v20 < 6 && *((unsigned __int8 *)v4 + v20 + 54) == (_DWORD)v18 )
                {
                  v21 = 1;
                }
                else if ( sub_1400011F0(v18, 0) )
                {
                  v21 = 5;
                }
                else if ( sub_1400011F0(v22, 1u) )
                {
                  v21 = 2;
                }
                else
                {
                  v21 = (sub_1400011F0(v23, 2u) == 0) + 3;
                }
              }
            }
            else
            {
LABEL_24:
              v21 = 0;
            }
            goto LABEL_33;
          }
        }
      }
      v21 = 4;
LABEL_33:
      v24 = 0;
      v25 = 0;
      if ( !*(_BYTE *)(a2 + 6) )
        goto LABEL_42;
      do
      {
        v26 = a2 + 2i64 * v25;
        if ( *((_BYTE *)v17 + 17) == *(_BYTE *)(v26 + v25) && v21 == *(_BYTE *)(v26 + v25 + 1) )
        {
          v27 = *(unsigned __int8 *)(a2 + v25 + 7);
          v24 = 1;
          if ( (unsigned __int8)v27 < *(_BYTE *)(v26 + v25 + 2) )
          {
            *(_BYTE *)(a2 + v25 + 7) = v27 + 1;
            v28 = (-2073254261
                 * ((2146121005
                   * (v17[3] ^ (-1028477387 * *((unsigned __int8 *)v17 + 16)) ^ ((v17[3] ^ (-1028477387
                                                                                          * (unsigned int)*((unsigned __int8 *)v17 + 16))) >> 16))) ^ ((2146121005 * (v17[3] ^ (-1028477387 * *((unsigned __int8 *)v17 + 16)) ^ ((v17[3] ^ (-1028477387 * (unsigned int)*((unsigned __int8 *)v17 + 16))) >> 16))) >> 15))) ^ v4[2] ^ v4[6] ^ v17[2] ^ ((-2073254261 * ((2146121005 * (v17[3] ^ (-1028477387 * *((unsigned __int8 *)v17 + 16)) ^ ((v17[3] ^ (-1028477387 * (unsigned int)*((unsigned __int8 *)v17 + 16))) >> 16))) ^ ((2146121005 * (v17[3] ^ (-1028477387 * *((unsigned __int8 *)v17 + 16)) ^ ((v17[3] ^ (-1028477387 * (unsigned int)*((unsigned __int8 *)v17 + 16))) >> 16))) >> 15))) >> 16) ^ (16777619 * *v17) ^ (668265261 * *((unsigned __int8 *)v17 + 17)) ^ (-2048144789 * v17[1]) ^ (-1798288965 * (a1 + 1)) ^ (374761393 * v21) ^ (2135587861 * (v27 + 1)) ^ (-1640531527 * (v25 + 1));
            v29 = -2073254261 * ((2146121005 * (v28 ^ HIWORD(v28))) ^ ((2146121005 * (v28 ^ HIWORD(v28))) >> 15));
            v30 = v29 ^ (*(_DWORD *)(a2 + 12) << 7) ^ ((*(_DWORD *)(a2 + 12) ^ (v29 >> 13)) >> 3);
            *(_DWORD *)(a2 + 12) = (-2073254261
                                  * ((2146121005 * (v30 ^ HIWORD(v30))) ^ ((2146121005 * (v30 ^ HIWORD(v30))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v30 ^ HIWORD(v30))) ^ ((2146121005 * (v30 ^ HIWORD(v30))) >> 15))) >> 16);
            if ( v25 < 2u && (unsigned __int8)v27 < 4u )
              *(_DWORD *)(a2 + 4 * (v27 + 4i64 * v25) + 20) = v17[3];
          }
        }
        ++v25;
      }
      while ( v25 < *(_BYTE *)(a2 + 6) );
      v14 = v51;
      v13 = v53;
      if ( !v24 )
      {
LABEL_42:
        if ( (unsigned __int8)(*((_BYTE *)v17 + 17) - 1) <= 2u )
          ++*(_BYTE *)(a2 + 10);
      }
      i = 0;
    }
    ++v14;
  }
  v31 = *(unsigned __int8 *)(a2 + 6);
  v32 = (unsigned __int8 *)(a2 + 7);
  *(_BYTE *)(a2 + 11) = 1;
  v33 = 0;
  v34 = 0;
  if ( (_BYTE)v31 )
  {
    v35 = (unsigned __int8 *)(a2 + 7);
    v36 = (unsigned __int8 *)(a2 + 2);
    v37 = v31;
    do
    {
      v38 = *v36;
      v39 = *v35;
      if ( *v35 >= (unsigned __int8)v38 )
        v39 = *v36;
      v34 += v38;
      v33 += v39;
      if ( *v35 < (unsigned __int8)v38 )
        *(_BYTE *)(a2 + 11) = 0;
      v36 += 3;
      ++v35;
      --v37;
    }
    while ( v37 );
    if ( v34 )
    {
      v40 = 0;
      v52 = 100 * v33 / v34;
      *(_BYTE *)(a2 + 9) = v52;
      *(_DWORD *)(a2 + 16) = v54;
      goto LABEL_56;
    }
  }
  v40 = 0;
  *(_BYTE *)(a2 + 9) = 100;
  *(_DWORD *)(a2 + 16) = v54;
  LOBYTE(v52) = 100;
  if ( (_BYTE)v31 )
  {
LABEL_56:
    v41 = (unsigned __int8 *)(a2 + 1);
    v42 = 0i64;
    do
    {
      v43 = *v32;
      if ( *v32 >= v41[1] )
        v43 = v41[1];
      v44 = 0;
      if ( v43 )
      {
        v45 = *(_DWORD *)(a2 + 16);
        do
        {
          v46 = -1798288965 * (v44 + 1);
          v47 = v42 + v44++;
          v48 = (-776648139 * (v40 + 1)) ^ (-1602871963 * (a1 + 1)) ^ (-419201327 * *(v41 - 1)) ^ (-1900254479 * *v41) ^ *(_DWORD *)(a2 + 4 * v47 + 20) ^ v46;
          LODWORD(v47) = -2073254261 * ((2146121005 * (v48 ^ HIWORD(v48))) ^ ((2146121005 * (v48 ^ HIWORD(v48))) >> 15));
          v45 = (-2073254261
               * ((2146121005
                 * (v47 ^ (32 * v45) ^ ((v45 ^ ((unsigned int)v47 >> 14)) >> 2) ^ (((unsigned int)v47 ^ (32 * v45) ^ ((v45 ^ ((unsigned int)v47 >> 14)) >> 2)) >> 16))) ^ ((2146121005 * ((unsigned int)v47 ^ (32 * v45) ^ ((v45 ^ ((unsigned int)v47 >> 14)) >> 2) ^ (((unsigned int)v47 ^ (32 * v45) ^ ((v45 ^ ((unsigned int)v47 >> 14)) >> 2)) >> 16))) >> 15))) ^ ((-2073254261 * ((2146121005 * ((unsigned int)v47 ^ (32 * v45) ^ ((v45 ^ ((unsigned int)v47 >> 14)) >> 2) ^ (((unsigned int)v47 ^ (32 * v45) ^ ((v45 ^ ((unsigned int)v47 >> 14)) >> 2)) >> 16))) ^ ((2146121005 * ((unsigned int)v47 ^ (32 * v45) ^ ((v45 ^ ((unsigned int)v47 >> 14)) >> 2) ^ (((unsigned int)v47 ^ (32 * v45) ^ ((v45 ^ ((unsigned int)v47 >> 14)) >> 2)) >> 16))) >> 15))) >> 16);
          *(_DWORD *)(a2 + 16) = v45;
        }
        while ( v44 < v43 );
      }
      ++v40;
      ++v32;
      v42 += 4i64;
      v41 += 3;
    }
    while ( v40 < (unsigned __int8)v31 );
    v4 = lpBaseAddress;
    i = 0;
  }
  if ( a1 >= 0 )
    i = a1;
  if ( i >= 6 )
    i = 5;
  v49 = (-2073254261
       * ((2146121005
         * (v4[6] ^ v4[1] ^ v4[2] ^ (1831565813 * (i + 1)) ^ ((v4[6] ^ v4[1] ^ v4[2] ^ (unsigned int)(1831565813 * (i + 1))) >> 16))) ^ ((2146121005 * (v4[6] ^ v4[1] ^ v4[2] ^ (1831565813 * (i + 1)) ^ ((v4[6] ^ v4[1] ^ v4[2] ^ (unsigned int)(1831565813 * (i + 1))) >> 16))) >> 15))) ^ v4[6] ^ *(_DWORD *)(a2 + 12) ^ v4[3] ^ ((-2073254261 * ((2146121005 * (v4[6] ^ v4[1] ^ v4[2] ^ (1831565813 * (i + 1)) ^ ((v4[6] ^ v4[1] ^ v4[2] ^ (unsigned int)(1831565813 * (i + 1))) >> 16))) ^ ((2146121005 * (v4[6] ^ v4[1] ^ v4[2] ^ (1831565813 * (i + 1)) ^ ((v4[6] ^ v4[1] ^ v4[2] ^ (unsigned int)(1831565813 * (i + 1))) >> 16))) >> 15))) >> 16) ^ ((unsigned __int8)v52 << 24);
  result = (-2073254261 * ((2146121005 * (v49 ^ HIWORD(v49))) ^ ((2146121005 * (v49 ^ HIWORD(v49))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v49 ^ HIWORD(v49))) ^ ((2146121005 * (v49 ^ HIWORD(v49))) >> 15))) >> 16);
  *(_DWORD *)(a2 + 52) = result;
  return result;
}


// --- Function: sub_140001D20 ---
char __fastcall sub_140001D20(int a1, __int64 a2)
{
  __int64 v2; // r9
  unsigned int v3; // eax
  unsigned int v4; // ecx
  char *v5; // rsi
  __int64 v6; // r13
  char v7; // r14
  int v8; // er12
  int v9; // ebp
  char v10; // r11
  int v11; // er15
  char v12; // di
  unsigned int v13; // ecx
  _DWORD *v14; // rbp
  int v16; // [rsp+40h] [rbp+8h]

  v2 = a1;
  LOBYTE(v3) = a1 - 1;
  if ( (unsigned int)(a1 - 1) <= 4 )
  {
    if ( *(_BYTE *)(a2 + 10) )
    {
      if ( *(_BYTE *)(a2 + 9) < 0x64u )
      {
        v4 = *((_DWORD *)lpBaseAddress + 4) + dword_140025A74;
        v3 = 5 * (v4 / 5);
        if ( v4 == v3 )
        {
          LOBYTE(v3) = 5 * v2;
          v5 = (char *)lpBaseAddress + 40 * v2;
          if ( (v5[69] & 1) == 0 )
          {
            v6 = 0i64;
            v5[68] = byte_1400227FC[v2];
            v7 = v2 + 2;
            v8 = -1640531535 * (v2 + 1);
            v9 = v2 + 2;
            v10 = v2 + 2;
            v11 = 198677742;
            v16 = v2 + 2;
            do
            {
              v12 = 41 * v2 + 23 * v6;
              v5[v6 + 88] = (v12 + 93) ^ __ROR1__(
                                           (-117
                                          * ((45
                                            * (v8 ^ (v11 - 119) ^ 0x5E ^ ((v8 ^ (v11 + 2048144777) ^ 0xD15EA5Eu) >> 16))) ^ ((2146121005 * (v8 ^ (v11 + 2048144777) ^ 0xD15EA5E ^ ((v8 ^ (v11 + 2048144777) ^ 0xD15EA5Eu) >> 16))) >> 15))) ^ byte_1400227FC[16 * v2 + 20 + v6] ^ ((-2073254261 * ((2146121005 * (v8 ^ (v11 + 2048144777) ^ 0xD15EA5E ^ ((v8 ^ (v11 + 2048144777) ^ 0xD15EA5Eu) >> 16))) ^ ((2146121005 * (v8 ^ (v11 + 2048144777) ^ 0xD15EA5E ^ ((v8 ^ (v11 + 2048144777) ^ 0xD15EA5Eu) >> 16))) >> 15))) >> 16),
                                           ((char)(v9 - 2) % 6 + 1) & 7);
              v5[v6 + 89] = (v12 + 116) ^ __ROR1__(
                                            (-117
                                           * ((45 * (v11 ^ v8 ^ 0x5E ^ ((v11 ^ v8 ^ 0xD15EA5Eu) >> 16))) ^ ((2146121005 * (v11 ^ v8 ^ 0xD15EA5E ^ ((v11 ^ v8 ^ 0xD15EA5Eu) >> 16))) >> 15))) ^ byte_1400227FC[16 * v2 + 21 + v6] ^ ((-2073254261 * ((2146121005 * (v11 ^ v8 ^ 0xD15EA5E ^ ((v11 ^ v8 ^ 0xD15EA5Eu) >> 16))) ^ ((2146121005 * (v11 ^ v8 ^ 0xD15EA5E ^ ((v11 ^ v8 ^ 0xD15EA5Eu) >> 16))) >> 15))) >> 16),
                                            ((char)(v10 - 1) % 6 + 1) & 7);
              v5[v6 + 90] = (v12 - 117) ^ __ROR1__(
                                            (-117
                                           * ((45
                                             * (v8 ^ (v11 + 119) ^ 0x5E ^ ((v8 ^ (v11 - 2048144777) ^ 0xD15EA5Eu) >> 16))) ^ ((2146121005 * (v8 ^ (v11 - 2048144777) ^ 0xD15EA5E ^ ((v8 ^ (v11 - 2048144777) ^ 0xD15EA5Eu) >> 16))) >> 15))) ^ byte_1400227FC[16 * v2 + 22 + v6] ^ ((-2073254261 * ((2146121005 * (v8 ^ (v11 - 2048144777) ^ 0xD15EA5E ^ ((v8 ^ (v11 - 2048144777) ^ 0xD15EA5Eu) >> 16))) ^ ((2146121005 * (v8 ^ (v11 - 2048144777) ^ 0xD15EA5E ^ ((v8 ^ (v11 - 2048144777) ^ 0xD15EA5Eu) >> 16))) >> 15))) >> 16),
                                            ((char)(v7 + v6) % 6 + 1) & 7);
              v5[v6 + 91] = (v12 - 94) ^ __ROR1__(
                                           (-117
                                          * ((45
                                            * (v8 ^ (v11 - 18) ^ 0x5E ^ ((v8 ^ (v11 + 198677742) ^ 0xD15EA5Eu) >> 16))) ^ ((2146121005 * (v8 ^ (v11 + 198677742) ^ 0xD15EA5E ^ ((v8 ^ (v11 + 198677742) ^ 0xD15EA5Eu) >> 16))) >> 15))) ^ byte_1400227FC[16 * v2 + 23 + v6] ^ ((-2073254261 * ((2146121005 * (v8 ^ (v11 + 198677742) ^ 0xD15EA5E ^ ((v8 ^ (v11 + 198677742) ^ 0xD15EA5Eu) >> 16))) ^ ((2146121005 * (v8 ^ (v11 + 198677742) ^ 0xD15EA5E ^ ((v8 ^ (v11 + 198677742) ^ 0xD15EA5Eu) >> 16))) >> 15))) >> 16),
                                           ((char)(v7 + v6 + 1) % 6 + 1) & 7);
              v5[v6 + 92] = (v12 - 71) ^ __ROR1__(
                                           (-117
                                          * ((45
                                            * (v8 ^ (v11 + 101) ^ 0x5E ^ ((v8 ^ (v11 - 1849467035) ^ 0xD15EA5Eu) >> 16))) ^ ((2146121005 * (v8 ^ (v11 - 1849467035) ^ 0xD15EA5E ^ ((v8 ^ (v11 - 1849467035) ^ 0xD15EA5Eu) >> 16))) >> 15))) ^ byte_1400227FC[16 * v2 + 24 + v6] ^ ((-2073254261 * ((2146121005 * (v8 ^ (v11 - 1849467035) ^ 0xD15EA5E ^ ((v8 ^ (v11 - 1849467035) ^ 0xD15EA5Eu) >> 16))) ^ ((2146121005 * (v8 ^ (v11 - 1849467035) ^ 0xD15EA5E ^ ((v8 ^ (v11 - 1849467035) ^ 0xD15EA5Eu) >> 16))) >> 15))) >> 16),
                                           ((char)(v7 + v6 + 2) % 6 + 1) & 7);
              v5[v6 + 93] = (v12 - 48) ^ __ROR1__(
                                           (-117
                                          * ((45
                                            * (v8 ^ (v11 - 36) ^ 0x5E ^ ((v8 ^ (v11 + 397355484) ^ 0xD15EA5Eu) >> 16))) ^ ((2146121005 * (v8 ^ (v11 + 397355484) ^ 0xD15EA5E ^ ((v8 ^ (v11 + 397355484) ^ 0xD15EA5Eu) >> 16))) >> 15))) ^ byte_1400227FC[16 * v2 + 25 + v6] ^ ((-2073254261 * ((2146121005 * (v8 ^ (v11 + 397355484) ^ 0xD15EA5E ^ ((v8 ^ (v11 + 397355484) ^ 0xD15EA5Eu) >> 16))) ^ ((2146121005 * (v8 ^ (v11 + 397355484) ^ 0xD15EA5E ^ ((v8 ^ (v11 + 397355484) ^ 0xD15EA5Eu) >> 16))) >> 15))) >> 16),
                                           ((char)(v7 + v6 + 3) % 6 + 1) & 7);
              v9 += 8;
              v5[v6 + 94] = (v12 - 25) ^ __ROR1__(
                                           (-117
                                          * ((45
                                            * (v8 ^ (v11 + 83) ^ 0x5E ^ ((v8 ^ (v11 - 1650789293) ^ 0xD15EA5Eu) >> 16))) ^ ((2146121005 * (v8 ^ (v11 - 1650789293) ^ 0xD15EA5E ^ ((v8 ^ (v11 - 1650789293) ^ 0xD15EA5Eu) >> 16))) >> 15))) ^ byte_1400227FC[16 * v2 + 26 + v6] ^ ((-2073254261 * ((2146121005 * (v8 ^ (v11 - 1650789293) ^ 0xD15EA5E ^ ((v8 ^ (v11 - 1650789293) ^ 0xD15EA5Eu) >> 16))) ^ ((2146121005 * (v8 ^ (v11 - 1650789293) ^ 0xD15EA5E ^ ((v8 ^ (v11 - 1650789293) ^ 0xD15EA5Eu) >> 16))) >> 15))) >> 16),
                                           ((char)(v7 + v6 + 4) % 6 + 1) & 7);
              v10 = v16 + 8;
              v13 = 2146121005 * (v8 ^ (v11 + 596033226) ^ 0xD15EA5E ^ ((v8 ^ (v11 + 596033226) ^ 0xD15EA5Eu) >> 16));
              v11 += 794710968;
              v16 += 8;
              LOBYTE(v3) = (v12 - 2) ^ __ROR1__(
                                         (-117 * (v13 ^ (v13 >> 15))) ^ byte_1400227FC[16 * v2 + 27 + v6] ^ ((-2073254261 * (v13 ^ (v13 >> 15))) >> 16),
                                         ((char)(v7 + v6 + 5) % 6 + 1) & 7);
              v5[v6 + 95] = v3;
              v6 = (unsigned int)(v6 + 8);
            }
            while ( (int)v6 < 16 );
            v14 = lpBaseAddress;
            v5[69] |= 0x80u;
            ++v14[10];
          }
        }
      }
    }
  }
  return v3;
}


// --- Function: sub_1400022F0 ---
void __fastcall sub_1400022F0(signed int a1, unsigned __int8 a2, __int64 a3)
{
  int v3; // esi
  __int64 v4; // r9
  _DWORD *v5; // r15
  int v6; // eax
  unsigned int v7; // eax
  int v8; // ebp
  unsigned int v9; // eax
  char *v10; // r12
  int v11; // er13
  char v12; // al
  void *v13; // rdx
  _BYTE *v14; // r11
  unsigned int v15; // er10
  int v16; // er9
  int v17; // edi
  int v18; // er8
  int v19; // eax
  int v20; // edx
  __int64 v21; // rbp
  __int64 v22; // rbx
  unsigned int v23; // ecx
  unsigned int v24; // er8
  char v25; // di
  unsigned int v26; // ecx
  unsigned int v27; // ecx
  unsigned int v28; // ecx
  char v29; // dl
  int v30; // er10
  int v31; // eax
  int v32; // er11
  unsigned int v33; // ebx
  int v34; // edi
  int v35; // er12
  __int64 v36; // r8
  unsigned int v37; // edx
  int v38; // er10
  int v39; // ecx
  int v40; // er9
  unsigned int v41; // ebp
  int v42; // ecx
  unsigned int v43; // edx
  unsigned int v44; // ecx
  int v45; // er10
  unsigned int v46; // er9
  char v47; // r11
  char v48; // al
  unsigned int v49; // edx
  int v50; // ecx
  unsigned int v51; // edx
  unsigned int v52; // ecx
  unsigned int v53; // er10
  __int64 v54; // r9
  char v55; // al
  char v56; // cl
  unsigned int v57; // er8
  _DWORD *v58; // r15
  unsigned __int16 v59; // r8
  int v60; // er14
  char *v61; // r9
  int v62; // ecx
  int v63; // er11
  __int64 *v64; // r10
  char v65; // cl
  int v66; // [rsp+20h] [rbp-C8h]
  int v67; // [rsp+20h] [rbp-C8h]
  int v68; // [rsp+24h] [rbp-C4h]
  int v69; // [rsp+28h] [rbp-C0h]
  int v70; // [rsp+28h] [rbp-C0h]
  int v71; // [rsp+2Ch] [rbp-BCh]
  int v72; // [rsp+2Ch] [rbp-BCh]
  int v73; // [rsp+30h] [rbp-B8h]
  char v74; // [rsp+30h] [rbp-B8h]
  int v75; // [rsp+34h] [rbp-B4h]
  int v76; // [rsp+34h] [rbp-B4h]
  int v77; // [rsp+38h] [rbp-B0h]
  unsigned int v78; // [rsp+3Ch] [rbp-ACh]
  int v79; // [rsp+40h] [rbp-A8h]
  int v80; // [rsp+44h] [rbp-A4h]
  int v81; // [rsp+48h] [rbp-A0h]
  char v83; // [rsp+50h] [rbp-98h]
  int v84; // [rsp+50h] [rbp-98h]
  __int64 v85; // [rsp+58h] [rbp-90h]
  unsigned int v86; // [rsp+60h] [rbp-88h]
  char v87; // [rsp+64h] [rbp-84h]
  _BYTE *v89; // [rsp+78h] [rbp-70h]
  char *v90; // [rsp+80h] [rbp-68h]
  __int64 v91; // [rsp+88h] [rbp-60h]
  __int64 v92; // [rsp+90h] [rbp-58h] BYREF
  char v93; // [rsp+98h] [rbp-50h]
  char v94; // [rsp+99h] [rbp-4Fh]
  char v95; // [rsp+9Ah] [rbp-4Eh]
  char v96; // [rsp+9Bh] [rbp-4Dh]
  char v97; // [rsp+9Ch] [rbp-4Ch]
  char v98; // [rsp+9Dh] [rbp-4Bh]
  char v99; // [rsp+9Eh] [rbp-4Ah]
  char v100; // [rsp+9Fh] [rbp-49h]

  v3 = a1;
  v4 = a3;
  if ( (unsigned int)a1 <= 5 )
  {
    v5 = lpBaseAddress;
    v6 = *((_DWORD *)lpBaseAddress + 9);
    if ( !_bittest(&v6, a1) )
    {
      if ( *(_BYTE *)(a3 + 11) )
      {
        if ( a2 < 2u )
        {
          v8 = -1;
        }
        else
        {
          v7 = (2146121005
              * (*(_DWORD *)(a3 + 12) ^ (73244475 * dword_140025A74) ^ (668265261 * a1) ^ (374761393 * a2) ^ ((*(_DWORD *)(a3 + 12) ^ (73244475 * dword_140025A74) ^ (668265261 * a1) ^ (374761393 * (unsigned int)a2)) >> 16))) ^ ((2146121005 * (*(_DWORD *)(a3 + 12) ^ (73244475 * dword_140025A74) ^ (668265261 * a1) ^ (374761393 * a2) ^ ((*(_DWORD *)(a3 + 12) ^ (73244475 * dword_140025A74) ^ (668265261 * a1) ^ (374761393 * (unsigned int)a2)) >> 16))) >> 15);
          v8 = ((unsigned __int8)(-117 * v7) ^ (unsigned __int8)((-2073254261 * v7) >> 16)) & 1;
        }
        v73 = v8;
        if ( !a1 && a2 != 1 )
        {
          v9 = (2146121005
              * (*((_DWORD *)lpBaseAddress + 2) ^ dword_140025A74 ^ ((*((_DWORD *)lpBaseAddress + 2) ^ (unsigned int)dword_140025A74) >> 16))) ^ ((2146121005 * (*((_DWORD *)lpBaseAddress + 2) ^ dword_140025A74 ^ ((*((_DWORD *)lpBaseAddress + 2) ^ (unsigned int)dword_140025A74) >> 16))) >> 15);
          v8 = ((unsigned __int8)(-117 * v9) ^ (unsigned __int8)((-2073254261 * v9) >> 16)) & 1;
          v73 = v8;
        }
        if ( (unsigned int)v8 <= 1 )
        {
          v10 = (char *)lpBaseAddress + 44 * a1 + 304;
          v83 = 1 << v8;
          v90 = v10;
          v11 = 988916676;
          v12 = v10[9];
          if ( ((unsigned __int8)v12 & (unsigned __int8)(1 << v8)) == 0 )
          {
            v78 = 0;
            v75 = 0;
            v79 = -945509662;
            v80 = -911337803;
            v13 = &unk_140022870;
            v14 = &unk_140022870;
            v91 = 16i64 * a1;
            v86 = (-2073254261
                 * ((2146121005
                   * (*((_DWORD *)lpBaseAddress + 2) ^ *((_DWORD *)lpBaseAddress + 1) ^ *((_DWORD *)lpBaseAddress + 6) ^ (1831565813 * (a1 + 1)) ^ ((*((_DWORD *)lpBaseAddress + 2) ^ *((_DWORD *)lpBaseAddress + 1) ^ *((_DWORD *)lpBaseAddress + 6) ^ (unsigned int)(1831565813 * (a1 + 1))) >> 16))) ^ ((2146121005 * (*((_DWORD *)lpBaseAddress + 2) ^ *((_DWORD *)lpBaseAddress + 1) ^ *((_DWORD *)lpBaseAddress + 6) ^ (1831565813 * (a1 + 1)) ^ ((*((_DWORD *)lpBaseAddress + 2) ^ *((_DWORD *)lpBaseAddress + 1) ^ *((_DWORD *)lpBaseAddress + 6) ^ (unsigned int)(1831565813 * (a1 + 1))) >> 16))) >> 15))) ^ *((_DWORD *)lpBaseAddress + 2) ^ *((_DWORD *)lpBaseAddress + 3) ^ ((-2073254261 * ((2146121005 * (*((_DWORD *)lpBaseAddress + 2) ^ *((_DWORD *)lpBaseAddress + 1) ^ *((_DWORD *)lpBaseAddress + 6) ^ (1831565813 * (a1 + 1)) ^ ((*((_DWORD *)lpBaseAddress + 2) ^ *((_DWORD *)lpBaseAddress + 1) ^ *((_DWORD *)lpBaseAddress + 6) ^ (unsigned int)(1831565813 * (a1 + 1))) >> 16))) ^ ((2146121005 * (*((_DWORD *)lpBaseAddress + 2) ^ *((_DWORD *)lpBaseAddress + 1) ^ *((_DWORD *)lpBaseAddress + 6) ^ (1831565813 * (a1 + 1)) ^ ((*((_DWORD *)lpBaseAddress + 2) ^ *((_DWORD *)lpBaseAddress + 1) ^ *((_DWORD *)lpBaseAddress + 6) ^ (unsigned int)(1831565813 * (a1 + 1))) >> 16))) >> 15))) >> 16);
            v15 = 0;
            v10[8] = byte_1400226B0[a1 + 96];
            if ( v8 )
              v14 = &unk_140022750;
            v89 = v14;
            v16 = (-1556008596 * (a1 + 1)) ^ (-939442524 * (v8 + 1));
            v77 = -1602871963 * (a1 + 1);
            v81 = v16;
            v17 = -316247301 - 419201327 * v8;
            v66 = v17;
            if ( v8 )
              v13 = &unk_140022750;
            v18 = 0;
            v87 = 47 * v8;
            v85 = 16i64 * v8;
            v19 = v8 + a1 + 2;
            v92 = (__int64)v13 + 16 * a1;
            v20 = 0;
            v21 = v92;
            v69 = v19;
            v71 = v19;
            v68 = 0;
            do
            {
              v22 = v15;
              v23 = 2146121005 * (v86 ^ v16 ^ (-1091353493 - v20) ^ ((v86 ^ v16 ^ (-1091353493 - v20)) >> 16));
              v24 = -2073254261
                  * ((2146121005
                    * (v77 ^ v17 ^ *(_DWORD *)(a3 + 52) ^ (-1405796141 - v18) ^ (-1640531527 * *(_DWORD *)(a3 + 12)) ^ ((v77 ^ v17 ^ *(_DWORD *)(a3 + 52) ^ (-1405796141 - v18) ^ (unsigned int)(-1640531527 * *(_DWORD *)(a3 + 12))) >> 16))) ^ ((2146121005 * (v77 ^ v17 ^ *(_DWORD *)(a3 + 52) ^ (-1405796141 - v18) ^ (-1640531527 * *(_DWORD *)(a3 + 12)) ^ ((v77 ^ v17 ^ *(_DWORD *)(a3 + 52) ^ (-1405796141 - v18) ^ (unsigned int)(-1640531527 * *(_DWORD *)(a3 + 12))) >> 16))) >> 15));
              v25 = 11 * v3 + v87 + 19 * v78;
              v10[v15 + 12 + v85] = v24 ^ (v25 - 61) ^ BYTE2(v24) ^ __ROR1__(
                                                                      (-117 * (v23 ^ (v23 >> 15))) ^ v14[v91 + v15] ^ ((-2073254261 * (v23 ^ (v23 >> 15))) >> 16),
                                                                      ((char)(v69 - 2) % 7 + 1) & 7);
              v26 = -2073254261
                  * ((2146121005 * (v86 ^ v81 ^ (1820572648 - v68) ^ ((v86 ^ v81 ^ (1820572648 - v68)) >> 16))) ^ ((2146121005 * (v86 ^ v81 ^ (1820572648 - v68) ^ ((v86 ^ v81 ^ (1820572648 - v68)) >> 16))) >> 15));
              v10[v15 + 13 + v85] = (-117
                                   * ((45
                                     * (v77 ^ v66 ^ *(_BYTE *)(a3 + 52) ^ (v80 + 15) ^ (-71 * *(_BYTE *)(a3 + 12)) ^ ((v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (v80 + 1900254479) ^ (unsigned int)(-1640531527 * *(_DWORD *)(a3 + 12))) >> 16))) ^ ((2146121005 * (v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (v80 + 1900254479) ^ (-1640531527 * *(_DWORD *)(a3 + 12)) ^ ((v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (v80 + 1900254479) ^ (unsigned int)(-1640531527 * *(_DWORD *)(a3 + 12))) >> 16))) >> 15))) ^ (v25 - 42) ^ ((-2073254261 * ((2146121005 * (v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (v80 + 1900254479) ^ (-1640531527 * *(_DWORD *)(a3 + 12)) ^ ((v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (v80 + 1900254479) ^ (unsigned int)(-1640531527 * *(_DWORD *)(a3 + 12))) >> 16))) ^ ((2146121005 * (v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (v80 + 1900254479) ^ (-1640531527 * *(_DWORD *)(a3 + 12)) ^ ((v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (v80 + 1900254479) ^ (unsigned int)(-1640531527 * *(_DWORD *)(a3 + 12))) >> 16))) >> 15))) >> 16) ^ __ROR1__(v26 ^ v14[v91 + 1 + v15] ^ BYTE2(v26), ((char)(v71 - 1) % 7 + 1) & 7);
              v27 = -2073254261
                  * ((2146121005 * (v86 ^ v81 ^ (v79 + 1383041155) ^ ((v86 ^ v81 ^ (v79 + 1383041155)) >> 16))) ^ ((2146121005 * (v86 ^ v81 ^ (v79 + 1383041155) ^ ((v86 ^ v81 ^ (v79 + 1383041155)) >> 16))) >> 15));
              v10[v15 + 14 + v85] = (-117
                                   * ((45
                                     * (v80 ^ v77 ^ v66 ^ *(_BYTE *)(a3 + 52) ^ (-71 * *(_BYTE *)(a3 + 12)) ^ ((v80 ^ v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (unsigned int)(-1640531527 * *(_DWORD *)(a3 + 12))) >> 16))) ^ ((2146121005 * (v80 ^ v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (-1640531527 * *(_DWORD *)(a3 + 12)) ^ ((v80 ^ v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (unsigned int)(-1640531527 * *(_DWORD *)(a3 + 12))) >> 16))) >> 15))) ^ (v25 - 23) ^ ((-2073254261 * ((2146121005 * (v80 ^ v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (-1640531527 * *(_DWORD *)(a3 + 12)) ^ ((v80 ^ v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (unsigned int)(-1640531527 * *(_DWORD *)(a3 + 12))) >> 16))) ^ ((2146121005 * (v80 ^ v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (-1640531527 * *(_DWORD *)(a3 + 12)) ^ ((v80 ^ v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (unsigned int)(-1640531527 * *(_DWORD *)(a3 + 12))) >> 16))) >> 15))) >> 16) ^ __ROR1__(v27 ^ v14[v91 + 2 + v15] ^ BYTE2(v27), ((char)(v78 + v19) % 7 + 1) & 7);
              v28 = -2073254261
                  * ((2146121005 * (v86 ^ v79 ^ v81 ^ ((v86 ^ v79 ^ v81) >> 16))) ^ ((2146121005
                                                                                    * (v86 ^ v79 ^ v81 ^ ((v86 ^ v79 ^ v81) >> 16))) >> 15));
              v29 = (-117
                   * ((45
                     * (v77 ^ v66 ^ *(_BYTE *)(a3 + 52) ^ (v80 - 15) ^ (-71 * *(_BYTE *)(a3 + 12)) ^ ((v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (v80 - 1900254479) ^ (unsigned int)(-1640531527 * *(_DWORD *)(a3 + 12))) >> 16))) ^ ((2146121005 * (v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (v80 - 1900254479) ^ (-1640531527 * *(_DWORD *)(a3 + 12)) ^ ((v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (v80 - 1900254479) ^ (unsigned int)(-1640531527 * *(_DWORD *)(a3 + 12))) >> 16))) >> 15))) ^ (v25 - 4) ^ ((-2073254261 * ((2146121005 * (v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (v80 - 1900254479) ^ (-1640531527 * *(_DWORD *)(a3 + 12)) ^ ((v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (v80 - 1900254479) ^ (unsigned int)(-1640531527 * *(_DWORD *)(a3 + 12))) >> 16))) ^ ((2146121005 * (v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (v80 - 1900254479) ^ (-1640531527 * *(_DWORD *)(a3 + 12)) ^ ((v77 ^ v66 ^ *(_DWORD *)(a3 + 52) ^ (v80 - 1900254479) ^ (unsigned int)(-1640531527 * *(_DWORD *)(a3 + 12))) >> 16))) >> 15))) >> 16) ^ __ROR1__(v28 ^ *(_BYTE *)(v15 + v21 + 3) ^ BYTE2(v28), ((char)(v78 + v19 + 1) % 7 + 1) & 7);
              v79 -= 1237197324;
              v15 = v78 + 4;
              v69 += 4;
              v18 = v75 - 988916676;
              v71 += 4;
              v16 = v81;
              v17 = v66;
              v10[v22 + 15 + v85] = v29;
              v20 = v68 + 1237197324;
              v80 += 988916676;
              v14 = v89;
              v78 = v15;
              v75 -= 988916676;
              v68 += 1237197324;
            }
            while ( (int)v15 < 16 );
            v5 = lpBaseAddress;
            v4 = a3;
            v3 = a1;
            *(_DWORD *)&v10[4 * v73] = *(_DWORD *)(a3 + 12) ^ *(_DWORD *)(a3 + 52) ^ (a1
                                                                                    + *((_DWORD *)lpBaseAddress + 4)
                                                                                    + *((_DWORD *)lpBaseAddress + 5)
                                                                                    + v73
                                                                                    + 1);
            v10[9] |= v83;
            v12 = v10[9];
          }
          if ( (v12 & 3) == 3 )
          {
            v30 = *(_DWORD *)(v4 + 12);
            v31 = 0;
            if ( v3 >= 0 )
              v31 = v3;
            v32 = *(_DWORD *)(v4 + 16);
            v84 = *(_DWORD *)(v4 + 12);
            v33 = 0;
            if ( v31 >= 6 )
              v31 = 5;
            v70 = *(_DWORD *)(v4 + 16);
            v34 = 0;
            v35 = 698389366;
            v36 = 16i64 * v3;
            v37 = (-2073254261
                 * ((2146121005
                   * (v5[6] ^ v5[1] ^ v5[2] ^ (1831565813 * (v31 + 1)) ^ ((v5[6] ^ v5[1] ^ v5[2] ^ (unsigned int)(1831565813 * (v31 + 1))) >> 16))) ^ ((2146121005 * (v5[6] ^ v5[1] ^ v5[2] ^ (1831565813 * (v31 + 1)) ^ ((v5[6] ^ v5[1] ^ v5[2] ^ (unsigned int)(1831565813 * (v31 + 1))) >> 16))) >> 15))) ^ v30 ^ v5[6] ^ v5[3] ^ ((-2073254261 * ((2146121005 * (v5[6] ^ v5[1] ^ v5[2] ^ (1831565813 * (v31 + 1)) ^ ((v5[6] ^ v5[1] ^ v5[2] ^ (unsigned int)(1831565813 * (v31 + 1))) >> 16))) ^ ((2146121005 * (v5[6] ^ v5[1] ^ v5[2] ^ (1831565813 * (v31 + 1)) ^ ((v5[6] ^ v5[1] ^ v5[2] ^ (unsigned int)(1831565813 * (v31 + 1))) >> 16))) >> 15))) >> 16) ^ (*(unsigned __int8 *)(v4 + 9) << 24);
            v38 = -1640531527 * v30;
            v67 = v38;
            v39 = *(_DWORD *)(v4 + 52);
            v40 = -1602871963 * (v3 + 1);
            v72 = v39;
            v76 = 2135587861 * (v3 + 1);
            v41 = (-2073254261 * ((2146121005 * (v37 ^ HIWORD(v37))) ^ ((2146121005 * (v37 ^ HIWORD(v37))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v37 ^ HIWORD(v37))) ^ ((2146121005 * (v37 ^ HIWORD(v37))) >> 15))) >> 16) ^ v39;
            v74 = 31 * v3;
            do
            {
              v42 = v39 ^ v40 ^ v38 ^ (v11 + 1900254479);
              v43 = v42 ^ 0xD429F1CC;
              v44 = 2146121005 * (v42 ^ 0xED2672FB ^ ((v42 ^ 0xED2672FB) >> 16));
              v45 = -2073254261 * (v44 ^ (v44 >> 15));
              v46 = -2073254261 * ((2146121005 * (v43 ^ HIWORD(v43))) ^ ((2146121005 * (v43 ^ HIWORD(v43))) >> 15));
              v47 = v45 ^ v46 ^ v90[v33 + 12] ^ v90[v33 + 28] ^ BYTE2(v45) ^ BYTE2(v46) ^ (v74 + 13 * (v33 + 13)) ^ __ROR1__((-117 * ((45 * (v32 ^ v76 ^ (v35 + 69) ^ 0xDE ^ ((v32 ^ v76 ^ (v35 + 1798288965) ^ 0xBEEFC0DE) >> 16))) ^ ((2146121005 * (v32 ^ v76 ^ (v35 + 1798288965) ^ 0xBEEFC0DE ^ ((v32 ^ v76 ^ (v35 + 1798288965) ^ 0xBEEFC0DE) >> 16))) >> 15))) ^ byte_1400226B0[v36 + v33] ^ ((-2073254261 * ((2146121005 * (v32 ^ v76 ^ (v35 + 1798288965) ^ 0xBEEFC0DE ^ ((v32 ^ v76 ^ (v35 + 1798288965) ^ 0xBEEFC0DE) >> 16))) ^ ((2146121005 * (v32 ^ v76 ^ (v35 + 1798288965) ^ 0xBEEFC0DE ^ ((v32 ^ v76 ^ (v35 + 1798288965) ^ 0xBEEFC0DE) >> 16))) >> 15))) >> 16), ((char)(v33 + 3 * v3) % 7 + 1) & 7);
              if ( v41 )
              {
                v49 = v41 ^ (-1798288965 * (v3 + 1)) ^ (v84 - v34 - 776648139);
                v48 = (-117 * ((45 * (v49 ^ BYTE2(v49))) ^ ((2146121005 * (v49 ^ HIWORD(v49))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v49 ^ HIWORD(v49))) ^ ((2146121005 * (v49 ^ HIWORD(v49))) >> 15))) >> 16);
              }
              else
              {
                v48 = 0;
              }
              *((_BYTE *)&v92 + v33) = v47 ^ v48;
              v50 = v72 ^ (-1602871963 * (v3 + 1)) ^ v11 ^ v67;
              v51 = v50 ^ 0xD429F1CC;
              v52 = 2146121005 * (v50 ^ 0xED2672FB ^ ((v50 ^ 0xED2672FB) >> 16));
              v53 = -2073254261 * ((2146121005 * (v51 ^ HIWORD(v51))) ^ ((2146121005 * (v51 ^ HIWORD(v51))) >> 15));
              v54 = v33 + 1i64;
              v55 = (-117 * (v52 ^ (v52 >> 15))) ^ v53 ^ v90[v54 + 12] ^ v90[v54 + 28] ^ ((-2073254261
                                                                                         * (v52 ^ (v52 >> 15))) >> 16) ^ BYTE2(v53) ^ (v74 + 13 * v33 - 74) ^ __ROR1__((-117 * ((45 * (v70 ^ v35 ^ v76 ^ 0xDE ^ ((v70 ^ v35 ^ v76 ^ 0xBEEFC0DE) >> 16))) ^ ((2146121005 * (v70 ^ v35 ^ v76 ^ 0xBEEFC0DE ^ ((v70 ^ v35 ^ v76 ^ 0xBEEFC0DE) >> 16))) >> 15))) ^ byte_1400226B0[16 * v3 + v54] ^ ((-2073254261 * ((2146121005 * (v70 ^ v35 ^ v76 ^ 0xBEEFC0DE ^ ((v70 ^ v35 ^ v76 ^ 0xBEEFC0DE) >> 16))) ^ ((2146121005 * (v70 ^ v35 ^ v76 ^ 0xBEEFC0DE ^ ((v70 ^ v35 ^ v76 ^ 0xBEEFC0DE) >> 16))) >> 15))) >> 16), ((char)(v33 + v3 + 2 * v3 + 1) % 7 + 1) & 7);
              if ( v41 )
              {
                v57 = v41 ^ (-1798288965 * (v3 + 1)) ^ (v84 - v34 - 1553296278);
                v56 = (-117 * ((45 * (v57 ^ BYTE2(v57))) ^ ((2146121005 * (v57 ^ HIWORD(v57))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v57 ^ HIWORD(v57))) ^ ((2146121005 * (v57 ^ HIWORD(v57))) >> 15))) >> 16);
              }
              else
              {
                v56 = 0;
              }
              v36 = 16i64 * v3;
              v32 = v70;
              v33 += 2;
              v38 = v67;
              v11 += 494458338;
              *((_BYTE *)&v92 + v54) = v55 ^ v56;
              v35 += 698389366;
              v39 = v72;
              v34 += 1553296278;
              v40 = -1602871963 * (v3 + 1);
            }
            while ( (int)v33 < 16 );
            v58 = lpBaseAddress;
            v59 = 1235;
            v60 = 0;
            v61 = (char *)lpBaseAddress + 40 * v3;
            v62 = (unsigned __int8)v90[8];
            v61[68] = v62;
            if ( (_BYTE)v62 )
            {
              v63 = v62;
              v64 = &v92;
              do
              {
                v64 = (__int64 *)((char *)v64 + 1);
                v65 = 17 * v60++;
                v59 = (32 * v59) ^ (unsigned __int8)(*((_BYTE *)v64 - 1) ^ v65) ^ (v59 >> 1);
              }
              while ( v60 < v63 );
            }
            *((_WORD *)v61 + 35) = v59 ^ *(_WORD *)(a3 + 14) ^ *(_WORD *)(a3 + 52);
            *((_QWORD *)v61 + 9) = v92;
            v61[80] = v93;
            v61[81] = v94;
            v61[82] = v95;
            v61[83] = v96;
            v61[84] = v97;
            v61[85] = v98;
            v61[86] = v99;
            v61[87] = v100;
            v61[69] |= 1u;
            *((_DWORD *)v61 + 16) = v58[4] + v58[5] + 257 * (v3 + 1);
            v58[9] |= 1 << v3;
            if ( v3 > 0 )
              v58[8] = v3;
          }
        }
      }
      else
      {
        sub_140001D20(a1, a3);
      }
    }
  }
}


// --- Function: sub_140002F90 ---
char __fastcall sub_140002F90(unsigned __int8 a1, __int64 a2)
{
  _BYTE *v2; // r8
  char v5; // bl
  unsigned int v6; // eax
  __int64 v7; // rcx
  unsigned int v8; // ecx
  unsigned int v9; // ecx
  unsigned int v10; // er9
  char v11; // al
  unsigned __int8 v12; // dl
  char *v13; // r8
  __int64 v14; // rcx
  char *v15; // r8
  int v16; // ecx

  v2 = lpBaseAddress;
  v5 = *((_BYTE *)lpBaseAddress + 28);
  if ( (unsigned __int8)(v5 + 1) < 6u )
  {
    v8 = *((_DWORD *)lpBaseAddress + 2) ^ *((_DWORD *)lpBaseAddress + 4) ^ (-1640531527 * dword_140025A74) ^ (-2048144789 * a1);
    v9 = -2073254261 * ((2146121005 * (v8 ^ HIWORD(v8))) ^ ((2146121005 * (v8 ^ HIWORD(v8))) >> 15));
    v10 = v9 ^ HIWORD(v9);
    v11 = 0;
    v12 = (v9 ^ BYTE2(v9)) - 100 * (v10 / 0x64);
    if ( a1 == 3 )
      v11 = 7;
    if ( ((*(_BYTE *)(a2 + 10) + *((_BYTE *)lpBaseAddress + 61) + v11) & 0x1F) != 0
      && a1 == 3
      && (((unsigned __int8)v9 ^ BYTE2(v9)) & 7) == 0 )
    {
      v13 = (char *)lpBaseAddress + 24 * dword_140025A74;
      v13[587] = v10 % 6;
      LOBYTE(v6) = v10 / 0x13;
      v13[588] = v10 % 0x13 + 8;
    }
    else
    {
      v14 = 3i64 * dword_140025A74;
      if ( v12 >= *(_BYTE *)(a2 + 9) )
      {
        v15 = (char *)lpBaseAddress + 24 * dword_140025A74;
        v15[587] = v5;
        v16 = 100 - *(unsigned __int8 *)(a2 + 9);
        v6 = (unsigned int)((unsigned __int64)(1431655766i64 * v16) >> 32) >> 31;
        v15[588] = v16 / 3 + 35;
      }
      else
      {
        *((_BYTE *)lpBaseAddress + 24 * dword_140025A74 + 587) = v5 + 1;
        LOBYTE(v6) = (*(_BYTE *)(a2 + 9) >> 1) + 25;
        v2[8 * v14 + 588] = v6;
      }
    }
  }
  else
  {
    LOBYTE(v6) = dword_140025A74;
    v7 = 3i64 * dword_140025A74;
    *((_BYTE *)lpBaseAddress + 8 * v7 + 587) = v5;
    v2[8 * v7 + 588] = 70;
  }
  return v6;
}


// --- Function: sub_140003120 ---
__int64 __fastcall sub_140003120(unsigned __int8 a1)
{
  int v1; // edi
  int v2; // ebp
  unsigned int v3; // esi
  unsigned int v4; // er10
  unsigned int v5; // eax
  unsigned int v6; // ebx
  unsigned __int8 v7; // dl
  int v9; // er10
  int v10; // er8
  unsigned int v11; // eax
  unsigned int v12; // edx
  int i; // ecx
  unsigned int v14; // eax
  unsigned int v15; // er9
  int j; // ecx
  unsigned int v17; // eax
  unsigned int v18; // er9
  unsigned int v19; // edx
  unsigned __int8 v20; // [rsp+48h] [rbp+10h] BYREF
  char v21; // [rsp+50h] [rbp+18h] BYREF
  char v22[3]; // [rsp+51h] [rbp+19h]

  v1 = a1;
  v2 = *((_DWORD *)lpBaseAddress + 2);
  v3 = *((_DWORD *)lpBaseAddress + 7);
  v4 = *((_DWORD *)lpBaseAddress + 6 * dword_140025A74 + 142) ^ (73244475 * dword_140025A74) ^ (668265261
                                                                                              * *((unsigned __int8 *)lpBaseAddress
                                                                                                + 24 * dword_140025A74
                                                                                                + 585)) ^ (*((_DWORD *)lpBaseAddress + 1) + 2 * v2);
  v5 = (2146121005 * (v4 ^ HIWORD(v4))) ^ ((2146121005 * (v4 ^ HIWORD(v4))) >> 15);
  v6 = (-2073254261 * v5) ^ ((-2073254261 * v5) >> 16);
  if ( v3 > 4 )
    return v6;
  v20 = 0;
  sub_140001440(v3 + 1, (__int64)&v21, &v20);
  v7 = 0;
  if ( !v20 )
    return v6;
  while ( v22[3 * v7] != (_BYTE)v1 )
  {
    if ( ++v7 >= v20 )
      return v6;
  }
  v9 = (unsigned __int8)v22[3 * v7 - 1];
  v10 = 16;
  v11 = (2146121005
       * ((668265261 * v9) ^ (374761393 * v1) ^ (-2048144789 * (v3 + 2)) ^ 0xC0FFEE11 ^ (((668265261 * v9) ^ (374761393 * v1) ^ (-2048144789 * (v3 + 2)) ^ 0xC0FFEE11) >> 16))) ^ ((2146121005 * ((668265261 * v9) ^ (374761393 * v1) ^ (-2048144789 * (v3 + 2)) ^ 0xC0FFEE11 ^ (((668265261 * v9) ^ (374761393 * v1) ^ (-2048144789 * (v3 + 2)) ^ 0xC0FFEE11) >> 16))) >> 15);
  v12 = (-2073254261 * v11) ^ ((-2073254261 * v11) >> 16);
  for ( i = 16; i < 32; i *= 2 )
  {
    v14 = v12 >> i;
    v12 ^= v14;
  }
  v15 = 1124208931 * v12;
  for ( j = 15; j < 32; j *= 2 )
  {
    v17 = v15 >> j;
    v15 ^= v17;
  }
  v18 = 493478565 * v15;
  do
  {
    v19 = v18 >> v10;
    v10 *= 2;
    v18 ^= v19;
  }
  while ( v10 < 32 );
  return v18 ^ v2 ^ v9;
}


// --- Function: sub_1400032B0 ---
unsigned int sub_1400032B0()
{
  int v0; // er12
  DWORD v1; // esi
  int v2; // edi
  int v3; // ebx
  unsigned int result; // eax
  HANDLE CurrentProcess; // rax
  __int64 v6; // rsi
  unsigned __int8 v7; // al
  int v8; // eax
  _BYTE *v9; // r9
  int v10; // ecx
  unsigned int v11; // ecx
  _DWORD *v12; // r14
  __int64 v13; // rsi
  unsigned int v14; // er13
  unsigned __int8 v15; // al
  unsigned int v16; // er15
  char *v17; // rdi
  int v18; // eax
  unsigned int v19; // er8
  __int64 v20; // rdx
  int v21; // edi
  HANDLE FileA; // rdi
  int v23; // eax
  HANDLE v24; // rax
  void *v25; // rbx
  int v26; // edi
  __int64 dwCreationDisposition; // [rsp+20h] [rbp-E0h]
  __int64 dwCreationDispositiona; // [rsp+20h] [rbp-E0h]
  __int64 dwFlagsAndAttributes; // [rsp+28h] [rbp-D8h]
  HANDLE hTemplateFile; // [rsp+30h] [rbp-D0h]
  BOOL pbDebuggerPresent; // [rsp+40h] [rbp-C0h] BYREF
  DWORD TickCount; // [rsp+44h] [rbp-BCh]
  DWORD NumberOfBytesRead; // [rsp+48h] [rbp-B8h] BYREF
  DWORD NumberOfBytesWritten; // [rsp+4Ch] [rbp-B4h] BYREF
  char v35[16]; // [rsp+50h] [rbp-B0h] BYREF
  __int128 v36; // [rsp+60h] [rbp-A0h]
  __int128 v37; // [rsp+70h] [rbp-90h]
  __int64 v38; // [rsp+80h] [rbp-80h]
  char v39[32]; // [rsp+B0h] [rbp-50h] BYREF
  CHAR Buffer[272]; // [rsp+D0h] [rbp-30h] BYREF
  CHAR FileName[272]; // [rsp+1E0h] [rbp+E0h] BYREF

  v0 = 0;
  TickCount = GetTickCount();
  v1 = TickCount;
  Sleep(0x1C2u);
  WaitForSingleObject(hMutex, 0xFFFFFFFF);
  v2 = *(_DWORD *)lpBaseAddress;
  v3 = *((_DWORD *)lpBaseAddress + 4);
  result = ReleaseMutex(hMutex);
  if ( v2 == 1212428886 )
  {
    do
    {
      result = GetTickCount() - v1;
      if ( result > 0xDBBA0 )
        break;
      if ( v3 != v0 )
      {
        v0 = v3;
        if ( IsDebuggerPresent()
          || (pbDebuggerPresent = 0,
              CurrentProcess = GetCurrentProcess(),
              CheckRemoteDebuggerPresent(CurrentProcess, &pbDebuggerPresent),
              pbDebuggerPresent)
          || (NtCurrentPeb()->NtGlobalFlag & 0x70) != 0 )
        {
          WaitForSingleObject(hMutex, 0xFFFFFFFF);
          v6 = dword_140025A74;
          if ( dword_140025A74 >= 0 )
          {
            v7 = sub_140001390(dword_140025A74);
            v8 = sub_140003120(v7);
            v9 = lpBaseAddress;
            *((_DWORD *)lpBaseAddress + 6 * v6 + 144) = v8;
            v9[24 * v6 + 586] |= 1u;
            v10 = *((_DWORD *)v9 + 2) ^ dword_140026CA0;
            ++v9[61];
            v11 = 2146121005 * (v3 ^ v10 ^ 0xA77A9E11 ^ ((v3 ^ v10 ^ 0xA77A9E11) >> 16));
            *(_DWORD *)&v9[(23 * (int)v6 + 3) % 2040 + 5528] = (-2073254261 * (v11 ^ (v11 >> 15))) ^ ((-2073254261 * (v11 ^ (v11 >> 15))) >> 16);
          }
          ReleaseMutex(hMutex);
        }
        WaitForSingleObject(hMutex, 0xFFFFFFFF);
        v12 = lpBaseAddress;
        v13 = dword_140025A74;
        v14 = *((_DWORD *)lpBaseAddress + 7);
        v15 = sub_140001390(dword_140025A74);
        v16 = v15;
        v17 = (char *)&v12[6 * v13];
        *((_DWORD *)v17 + 143) = v3;
        v18 = sub_140003120(v15);
        *((_DWORD *)v17 + 144) = v18;
        v17[589] = (-117
                  * ((45 * (v3 ^ v18 ^ v16 ^ ((v3 ^ v18 ^ v16) >> 16))) ^ ((2146121005
                                                                          * (v3 ^ v18 ^ v16 ^ ((v3 ^ v18 ^ v16) >> 16))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v3 ^ v18 ^ v16 ^ ((v3 ^ v18 ^ v16) >> 16))) ^ ((2146121005 * (v3 ^ v18 ^ v16 ^ ((v3 ^ v18 ^ v16) >> 16))) >> 15))) >> 16);
        v19 = (-2073254261
             * ((2146121005
               * (dword_140026CA0 ^ v12[2] ^ (270549121 * v16) ^ (73244475 * v3) ^ ((dword_140026CA0 ^ v12[2] ^ (270549121 * v16) ^ (73244475 * v3)) >> 16))) ^ ((2146121005 * (dword_140026CA0 ^ v12[2] ^ (270549121 * v16) ^ (73244475 * v3) ^ ((dword_140026CA0 ^ v12[2] ^ (270549121 * v16) ^ (73244475 * v3)) >> 16))) >> 15))) ^ ((-2073254261 * ((2146121005 * (dword_140026CA0 ^ v12[2] ^ (270549121 * v16) ^ (73244475 * v3) ^ ((dword_140026CA0 ^ v12[2] ^ (270549121 * v16) ^ (73244475 * v3)) >> 16))) ^ ((2146121005 * (dword_140026CA0 ^ v12[2] ^ (270549121 * v16) ^ (73244475 * v3) ^ ((dword_140026CA0 ^ v12[2] ^ (270549121 * v16) ^ (73244475 * v3)) >> 16))) >> 15))) >> 16);
        v20 = 20 * (int)v13 % 2036;
        *(_DWORD *)((char *)v12 + v20 + 5528) = v19;
        *(_DWORD *)((char *)v12 + v20 + 5532) = v12[11] ^ v19;
        *((_BYTE *)v12 + v20 + 5536) = v19 ^ (v19 >> 11) ^ (v19 >> 19);
        if ( v14 < 6 )
        {
          sub_140001680(0, (__int64)v35);
          if ( (*((_BYTE *)lpBaseAddress + 36) & 1) == 0 )
            sub_1400022F0(0, v16, (__int64)v35);
        }
        v21 = v14 + 1;
        if ( v14 + 1 >= 6 )
        {
          *(_OWORD *)v35 = 0i64;
          v35[9] = 100;
          v36 = 0i64;
          v38 = 0i64;
          v37 = 0i64;
          sub_140002F90(v16, (__int64)v35);
        }
        else
        {
          sub_140001680(v21, (__int64)v35);
          sub_140002F90(v16, (__int64)v35);
          sub_1400022F0(v21, v16, (__int64)v35);
        }
        ReleaseMutex(hMutex);
        GetTempPathA(0x104u, Buffer);
        LODWORD(dwCreationDisposition) = (unsigned __int16)dword_140026CA0;
        sprintf_s(FileName, 0x104ui64, "%sherdpond_v2_%04X.dat", Buffer, dwCreationDisposition);
        FileA = CreateFileA(FileName, 0x40000000u, 1u, 0i64, 2u, 0x80u, 0i64);
        if ( FileA != (HANDLE)-1i64 )
        {
          LODWORD(hTemplateFile) = v3;
          LODWORD(dwFlagsAndAttributes) = (unsigned __int8)((-117
                                                           * ((45
                                                             * (v3 ^ dword_140026CA0 ^ (45 * dword_140025A74) ^ ((v3 ^ dword_140026CA0 ^ (unsigned int)(826366253 * dword_140025A74)) >> 16))) ^ ((2146121005 * (v3 ^ dword_140026CA0 ^ (826366253 * dword_140025A74) ^ ((v3 ^ dword_140026CA0 ^ (unsigned int)(826366253 * dword_140025A74)) >> 16))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v3 ^ dword_140026CA0 ^ (826366253 * dword_140025A74) ^ ((v3 ^ dword_140026CA0 ^ (unsigned int)(826366253 * dword_140025A74)) >> 16))) ^ ((2146121005 * (v3 ^ dword_140026CA0 ^ (826366253 * dword_140025A74) ^ ((v3 ^ dword_140026CA0 ^ (unsigned int)(826366253 * dword_140025A74)) >> 16))) >> 15))) >> 16));
          LODWORD(dwCreationDispositiona) = (-2073254261
                                           * ((2146121005
                                             * (v3 ^ dword_140026CA0 ^ (826366253 * dword_140025A74) ^ ((v3 ^ dword_140026CA0 ^ (unsigned int)(826366253 * dword_140025A74)) >> 16))) ^ ((2146121005 * (v3 ^ dword_140026CA0 ^ (826366253 * dword_140025A74) ^ ((v3 ^ dword_140026CA0 ^ (unsigned int)(826366253 * dword_140025A74)) >> 16))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v3 ^ dword_140026CA0 ^ (826366253 * dword_140025A74) ^ ((v3 ^ dword_140026CA0 ^ (unsigned int)(826366253 * dword_140025A74)) >> 16))) ^ ((2146121005 * (v3 ^ dword_140026CA0 ^ (826366253 * dword_140025A74) ^ ((v3 ^ dword_140026CA0 ^ (unsigned int)(826366253 * dword_140025A74)) >> 16))) >> 15))) >> 16);
          v23 = sprintf_s(
                  v35,
                  0x60ui64,
                  "pond=%08X pulse=%08X tide=%02X tick=%u\n",
                  dword_140026CA0 ^ 0xD00DFEED,
                  dwCreationDispositiona,
                  dwFlagsAndAttributes,
                  hTemplateFile);
          WriteFile(FileA, v35, v23, &NumberOfBytesWritten, 0i64);
          CloseHandle(FileA);
        }
        v24 = CreateFileA("\\\\.\\pipe\\HerdTick_v2", 0x80000000, 3u, 0i64, 3u, 0, 0i64);
        v25 = v24;
        if ( v24 != (HANDLE)-1i64 )
        {
          NumberOfBytesRead = 0;
          ReadFile(v24, v39, 0x14u, &NumberOfBytesRead, 0i64);
          CloseHandle(v25);
        }
        v1 = TickCount;
      }
      Sleep(0x1C2u);
      WaitForSingleObject(hMutex, 0xFFFFFFFF);
      v26 = *(_DWORD *)lpBaseAddress;
      v3 = *((_DWORD *)lpBaseAddress + 4);
      result = ReleaseMutex(hMutex);
    }
    while ( v26 == 1212428886 );
  }
  return result;
}


// --- Function: main ---
int __cdecl main(int argc, const char **argv, const char **envp)
{
  int v6; // eax
  const char *v7; // rcx
  int v8; // ebx
  int v9; // ecx
  int i; // ebx
  HANDLE v11; // rax
  int v12; // ecx
  int j; // ebx
  __int64 bInheritHandles; // [rsp+20h] [rbp-E0h]
  __int64 dwCreationFlags; // [rsp+28h] [rbp-D8h]
  struct _PROCESS_INFORMATION ProcessInformation; // [rsp+50h] [rbp-B0h] BYREF
  struct _STARTUPINFOA StartupInfo; // [rsp+70h] [rbp-90h] BYREF
  CHAR Filename[272]; // [rsp+E0h] [rbp-20h] BYREF
  CHAR CommandLine[336]; // [rsp+1F0h] [rbp+F0h] BYREF

  if ( argc < 3 )
    return 1;
  if ( !stricmp(argv[1], "orphan") )
  {
    GetModuleFileNameA(0i64, Filename, 0x104u);
    sprintf_s(CommandLine, 0x144ui64, "\"%s\" parent %s", Filename, argv[2]);
    memset(&StartupInfo, 0, sizeof(StartupInfo));
    StartupInfo.cb = 104;
    StartupInfo.dwFlags = 1;
    StartupInfo.wShowWindow = 0;
    memset(&ProcessInformation, 0, sizeof(ProcessInformation));
    if ( CreateProcessA(0i64, CommandLine, 0i64, 0i64, 0, 8u, 0i64, 0i64, &StartupInfo, &ProcessInformation) )
    {
      CloseHandle(ProcessInformation.hProcess);
      CloseHandle(ProcessInformation.hThread);
      return 0;
    }
    return 0;
  }
  v6 = stricmp(argv[1], "parent");
  v7 = argv[2];
  byte_140026CB8 = v6 == 0;
  dword_140025A70 = sub_14000A54C(v7);
  if ( !byte_140026CB8 && argc >= 4 )
    sub_14000A54C(argv[3]);
  v8 = 0;
  while ( 1 )
  {
    hMutex = OpenMutexA(0x1F0001u, 0, "Global\\HerdMutex_v2");
    if ( hMutex )
      break;
    Sleep(0x64u);
    if ( ++v8 >= 100 )
    {
      v9 = (unsigned int)_acrt_iob_func(2u);
      sub_140001010(v9, (int)"[!] Cannot open the pond gate.\n");
      return 1;
    }
  }
  for ( i = 0; i < 100; ++i )
  {
    v11 = OpenFileMappingA(0xF001Fu, 0, "Global\\HerdPond_v2");
    hObject = v11;
    if ( v11 )
      goto LABEL_17;
    Sleep(0x64u);
  }
  v11 = hObject;
  if ( !hObject )
  {
LABEL_18:
    v12 = (unsigned int)_acrt_iob_func(2u);
    sub_140001010(v12, (int)"[!] Cannot read the pond surface.\n");
    return 1;
  }
LABEL_17:
  lpBaseAddress = MapViewOfFile(v11, 0xF001Fu, 0, 0, 0x2000ui64);
  if ( !lpBaseAddress )
    goto LABEL_18;
  if ( byte_140026CB8 )
  {
    if ( sub_1400010C0() )
    {
      GetModuleFileNameA(0i64, Filename, 0x104u);
      for ( j = 0; j < 9; ++j )
      {
        LODWORD(dwCreationFlags) = j;
        LODWORD(bInheritHandles) = dword_140025A70;
        sprintf_s(CommandLine, 0x144ui64, "\"%s\" child %d %d", Filename, bInheritHandles, dwCreationFlags);
        memset(&StartupInfo, 0, sizeof(StartupInfo));
        StartupInfo.cb = 104;
        StartupInfo.dwFlags = 1;
        StartupInfo.wShowWindow = 0;
        memset(&ProcessInformation, 0, sizeof(ProcessInformation));
        if ( CreateProcessA(0i64, CommandLine, 0i64, 0i64, 0, 8u, 0i64, 0i64, &StartupInfo, &ProcessInformation) )
        {
          CloseHandle(ProcessInformation.hProcess);
          CloseHandle(ProcessInformation.hThread);
        }
        Sleep(0x1Eu);
      }
      goto LABEL_27;
    }
    return 1;
  }
  if ( !sub_1400010C0() )
    return 1;
LABEL_27:
  sub_1400032B0();
  if ( lpBaseAddress )
    UnmapViewOfFile(lpBaseAddress);
  if ( hObject )
    CloseHandle(hObject);
  if ( hMutex )
    CloseHandle(hMutex);
  return 0;
}


// --- Function: sub_140003BC0 ---
__int64 __fastcall sub_140003BC0(__int64 a1)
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
  return sub_140003E88(a1);
}


// --- Function: sub_140003E88 ---
__int64 __fastcall sub_140003E88(DWORD64 a1)
{
  DWORD64 retaddr; // [rsp+38h] [rbp+0h]
  DWORD64 v3; // [rsp+40h] [rbp+8h] BYREF

  v3 = a1;
  if ( IsProcessorFeaturePresent(0x17u) )
    __fastfail(2u);
  capture_previous_context(&ContextRecord);
  ContextRecord.Rip = retaddr;
  ContextRecord.Rsp = (DWORD64)&v3;
  qword_140025B00 = retaddr;
  ContextRecord.Rcx = v3;
  dword_140025AF0 = -1073740791;
  dword_140025AF4 = 1;
  dword_140025B08 = 1;
  unk_140025B10 = 2i64;
  return _raise_securityfailure((struct _EXCEPTION_POINTERS *)&ExceptionInfo);
}


// --- Function: sub_140003F5C ---
__int64 sub_140003F5C()
{
  return sub_140003F70(8i64);
}


// --- Function: sub_140003F70 ---
__int64 __fastcall sub_140003F70(unsigned int a1)
{
  DWORD64 retaddr; // [rsp+28h] [rbp+0h]
  unsigned int v3; // [rsp+30h] [rbp+8h] BYREF

  v3 = a1;
  if ( IsProcessorFeaturePresent(0x17u) )
    __fastfail(v3);
  capture_current_context(&ContextRecord);
  ContextRecord.Rip = retaddr;
  ContextRecord.Rsp = (DWORD64)&v3;
  qword_140025B00 = retaddr;
  dword_140025AF0 = -1073740791;
  dword_140025AF4 = 1;
  dword_140025B08 = 1;
  unk_140025B10 = v3;
  return _raise_securityfailure((struct _EXCEPTION_POINTERS *)&ExceptionInfo);
}


// --- Function: sub_140004130 ---
char __fastcall sub_140004130(int a1)
{
  if ( !a1 )
    byte_140026070 = 1;
  sub_1400046DC();
  if ( !_vcrt_initialize() )
    return 0;
  if ( !(unsigned __int8)sub_14000BA28() )
  {
    _vcrt_uninitialize(0);
    return 0;
  }
  return 1;
}


// --- Function: sub_140004334 ---
__int64 sub_140004334()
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
  qword_140025040 = result;
  return result;
}


// --- Function: UserMathErrorFunction ---
__int64 __fastcall UserMathErrorFunction(struct _exception *a1)
{
  return 0i64;
}


// --- Function: sub_1400043F4 ---
void sub_1400043F4()
{
  InitializeSListHead(&stru_1400260B0);
}


// --- Function: sub_140004404 ---
char sub_140004404()
{
  return 1;
}


// --- Function: _guard_check_icall_nop ---
void guard_check_icall_nop()
{
  ;
}


// --- Function: sub_14000440C ---
void *sub_14000440C()
{
  return &unk_1400260C0;
}


// --- Function: sub_14000443C ---
void *sub_14000443C()
{
  return &unk_140026CE0;
}


// --- Function: sub_140004444 ---
void *sub_140004444()
{
  return &unk_140026CD8;
}


// --- Function: sub_14000444C ---
void sub_14000444C()
{
  dword_1400260C8 = 0;
}


// --- Function: sub_140004454 ---
void __fastcall sub_140004454(unsigned int a1)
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
  sub_14000444C();
  sub_1400186F0(&ContextRecord, 0i64, 1232i64);
  RtlCaptureContext(&ContextRecord);
  Rip = ContextRecord.Rip;
  v3 = RtlLookupFunctionEntry(ContextRecord.Rip, &ImageBase, 0i64);
  if ( v3 )
    RtlVirtualUnwind(0, ImageBase, Rip, v3, &ContextRecord, &HandlerData, &EstablisherFrame, 0i64);
  ContextRecord.Rip = retaddr;
  ContextRecord.Rsp = (DWORD64)&v10;
  sub_1400186F0(v6, 0i64, 152i64);
  v7 = retaddr;
  v6[0] = 1073741845;
  v6[1] = 1;
  v4 = IsDebuggerPresent();
  ExceptionInfo.ExceptionRecord = (PEXCEPTION_RECORD)v6;
  ExceptionInfo.ContextRecord = &ContextRecord;
  SetUnhandledExceptionFilter(0i64);
  if ( !UnhandledExceptionFilter(&ExceptionInfo) && !v4 )
    sub_14000444C();
}


// --- Function: j_UserMathErrorFunction ---
// attributes: thunk
__int64 __fastcall j_UserMathErrorFunction(struct _exception *a1)
{
  return UserMathErrorFunction(a1);
}


// --- Function: sub_1400045A4 ---
bool sub_1400045A4()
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


// --- Function: sub_140004664 ---
void sub_140004664()
{
  void (**i)(void); // rbx

  for ( i = qword_1400231B0; i < qword_1400231B0; ++i )
  {
    if ( *i )
      (*i)();
  }
}


// --- Function: sub_1400046A0 ---
void __fastcall sub_1400046A0()
{
  void (**i)(void); // rbx

  for ( i = &qword_1400231C0; i < &qword_1400231C0; ++i )
  {
    if ( *i )
      (*i)();
  }
}


// --- Function: sub_1400046DC ---
__int64 sub_1400046DC()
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
    && ((qword_140025068 = -1i64, v15 = _RAX & 0xFFF3FF0, qword_140025060 = 0x8000i64, v15 == 67264)
     || v15 == 132704
     || v15 == 132720
     || (v16 = (unsigned int)(v15 - 198224), (unsigned int)v16 <= 0x20) && (v17 = 0x100010001i64, _bittest64(&v17, v16))) )
  {
    v18 = dword_1400260D0 | 1;
    dword_1400260D0 |= 1u;
  }
  else
  {
    v18 = dword_1400260D0;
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
      dword_1400260D0 = v18 | 2;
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
  v38 = qword_140025050 & 0xFFFFFFFFFFFFFFFEui64;
  dword_140025058 = 1;
  dword_14002505C = 2;
  qword_140025050 &= ~1ui64;
  if ( (v14 & 0x100000) != 0 )
  {
    v38 &= ~0x10ui64;
    dword_140025058 = 2;
    qword_140025050 = v38;
    dword_14002505C = 6;
  }
  if ( (v14 & 0x8000000) != 0 )
  {
    __asm { xgetbv }
    v43 = v38;
    if ( (v14 & 0x10000000) == 0 || (v38 & 6) != 6 )
    {
LABEL_32:
      if ( (v21 & 0x200000) != 0 && (*(_QWORD *)&v43 & 0x80000i64) != 0 )
        qword_140025050 &= ~0x80ui64;
      return 0i64;
    }
    v39 = dword_14002505C | 8;
    dword_140025058 = 3;
    dword_14002505C |= 8u;
    if ( (v19 & 0x20) != 0 )
    {
      dword_140025058 = 5;
      dword_14002505C = v39 | 0x20;
      v40 = qword_140025050 & 0xFFFFFFFFFFFFFFFDui64;
      qword_140025050 &= ~2ui64;
      if ( (v19 & 0xD0030000) != -805109760 )
      {
LABEL_26:
        if ( (v20 & 0x800000) != 0 )
          qword_140025050 = v40 & 0xFFFFFFFFFEFFFFFFui64;
        if ( (v21 & 0x80000) != 0 && (v43 & 0xE0) == 0xE0 )
        {
          dword_1400260CC = v22 & 0x400FF;
          v41 = qword_140025050 & ~(HIWORD(v22) & 7 | 0x1000028i64);
          qword_140025050 = v41;
          if ( (v22 & 0x400FF) > 1 )
            qword_140025050 = v41 & 0xFFFFFFFFFFFFFFBFui64;
        }
        goto LABEL_32;
      }
      if ( (v43 & 0xE0) == 0xE0 )
      {
        dword_14002505C |= 0x40u;
        v40 = qword_140025050 & 0xFFFFFFFFFFFFFFDBui64;
        dword_140025058 = 6;
        qword_140025050 &= 0xFFFFFFFFFFFFFFDBui64;
        goto LABEL_26;
      }
    }
    v40 = qword_140025050;
    goto LABEL_26;
  }
  return 0i64;
}


// --- Function: sub_1400049C0 ---
__int64 __fastcall sub_1400049C0(PEXCEPTION_RECORD ExceptionRecord, PVOID TargetFrame, __int64 a3, __int64 a4)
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
            if ( (unsigned int)IsNonwritableInCurrentImage(&off_14001A3B0) )
              _DestructExceptionObject(ExceptionRecord, 1i64);
          }
          sub_140004DE0(v8 + v9[4 * v11 + 4], TargetFrame, 1i64);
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


// --- Function: sub_140004DE0 ---
void sub_140004DE0()
{
  ;
}


// --- Function: nullsub_1 ---
void nullsub_1()
{
  ;
}


// --- Function: sub_140005034 ---
FARPROC __fastcall sub_140005034(unsigned int a1, const CHAR *a2, unsigned int *a3, unsigned int *a4)
{
  __int64 v4; // rdi
  unsigned int *v6; // rbp
  FARPROC result; // rax
  __int64 v9; // rsi
  HMODULE Library; // rbx
  const WCHAR *v11; // r15

  v4 = a1;
  v6 = a3;
  result = (FARPROC)qword_140026210[a1];
  if ( result == (FARPROC)-1i64 )
    return 0i64;
  if ( !result )
  {
    if ( a3 == a4 )
      goto LABEL_13;
    while ( 1 )
    {
      v9 = *v6;
      Library = (HMODULE)qword_1400261F8[v9];
      if ( Library )
      {
        if ( Library != (HMODULE)-1i64 )
          goto LABEL_18;
      }
      else
      {
        v11 = off_14001B198[v9];
        Library = LoadLibraryExW(v11, 0i64, 0x800u);
        if ( Library
          || GetLastError() == 87 && wcsncmp(v11, L"api-ms-", 7ui64) && (Library = LoadLibraryExW(v11, 0i64, 0)) != 0i64 )
        {
          if ( _InterlockedExchange64(&qword_1400261F8[v9], (__int64)Library) )
            FreeLibrary(Library);
LABEL_18:
          result = GetProcAddress(Library, a2);
          if ( result )
          {
            _InterlockedExchange64(&qword_140026210[v4], (__int64)result);
            return result;
          }
LABEL_13:
          _InterlockedExchange64(&qword_140026210[v4], -1i64);
          return 0i64;
        }
        _InterlockedExchange64(&qword_1400261F8[v9], -1i64);
      }
      if ( ++v6 == a4 )
        goto LABEL_13;
    }
  }
  return result;
}


// --- Function: sub_140005368 ---
__int64 __fastcall sub_140005368(__int64 a1, int a2)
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


// --- Function: sub_14000545C ---
_QWORD *__fastcall sub_14000545C(_QWORD *a1, ULONG64 *a2, __int64 a3, _QWORD *a4)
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
  v9 = sub_14000597C(a3);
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


// --- Function: sub_14000552C ---
_OWORD *__fastcall sub_14000552C(_OWORD *a1, __int64 a2, int a3, __int64 a4, __int64 a5)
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
  v10 = sub_14000597C(a5);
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


// --- Function: sub_1400058E0 ---
__int64 __fastcall sub_1400058E0(_QWORD *a1, _QWORD *a2, __int64 a3)
{
  __int64 result; // rax

  result = *(unsigned int *)(*(int *)(a3 + 28) + *a1);
  if ( (_DWORD)result == -2 )
    return sub_140005984(a3, a2, *a2);
  return result;
}


// --- Function: sub_140005908 ---
__int64 __fastcall sub_140005908(_QWORD *a1, ULONG64 *a2, __int64 a3)
{
  __int64 v4; // rcx
  __int64 v5; // rax
  __int64 v7; // [rsp+40h] [rbp+18h] BYREF

  v4 = *sub_14000545C(a1, a2, a3, &v7);
  v5 = *(int *)(a3 + 28);
  v7 = v4;
  return *(unsigned int *)(v5 + v4 + 4);
}


// --- Function: sub_140005940 ---
__int64 __fastcall sub_140005940(_QWORD *a1, ULONG64 *a2, __int64 a3, int a4)
{
  __int64 v6; // rcx
  __int64 result; // rax
  __int64 v8; // [rsp+40h] [rbp+18h] BYREF

  v6 = *sub_14000545C(a1, a2, a3, &v8);
  result = *(int *)(a3 + 28);
  v8 = v6;
  if ( a4 > *(_DWORD *)(result + v6 + 4) )
    *(_DWORD *)(result + v6 + 4) = a4;
  return result;
}


// --- Function: sub_14000597C ---
__int64 __fastcall sub_14000597C(__int64 a1, _QWORD *a2)
{
  return sub_140005984(a1, a2, *a2);
}


// --- Function: sub_140005984 ---
__int64 __fastcall sub_140005984(__int64 a1, __int64 a2, unsigned __int64 a3)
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


// --- Function: sub_1400059EC ---
__int64 __fastcall sub_1400059EC(__int64 a1, __int64 *a2, int *a3, __int64 a4)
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
      if ( *(char *)a3 < 0 && (*(_BYTE *)a4 & 0x10) != 0 && qword_1400260D8 )
      {
        v12 = qword_1400260D8();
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
            sub_140018AB0(a2, v18, v17);
          }
          return v8;
        }
        v14 = *(_QWORD *)(a1 + 40);
        if ( !v14 || !a2 )
          abort();
        sub_140018AB0(a2, v14, *(int *)(a4 + 20));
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


// --- Function: sub_140005D80 ---
__int64 __fastcall sub_140005D80(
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
          sub_14000687C(&pExceptionObject);
          CxxThrowException(&pExceptionObject, (_ThrowInfo *)&_TI2_AVbad_exception_std__);
        }
        sub_14000BA74();
      }
    }
  }
  v42[1] = a4->ImageBase;
  v42[0] = (__int64)a5;
  if ( a1->ExceptionCode == -529697949 && a1->NumberParameters == 4 && a1->params.magicNumber - 429065504 <= 2 )
  {
    if ( a5->nTryBlocks )
    {
      sub_14000552C(&v44, (__int64)v42, v12, (__int64)a4, (__int64)a5);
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
        sub_14000BA74();
      }
      if ( a5->dispESTypeList )
        v28 = (const struct _s_ESTypeList *)(a5->dispESTypeList + GetImageBase());
      else
        v28 = 0i64;
      if ( !IsInExceptionSpec(a1, v28) )
      {
        v29 = sub_14000545C(v8, (ULONG64 *)a4, (__int64)a5, &v35);
        __FrameHandler3::UnwindNestedFrames(v8, a1, a3, v29, 0i64, a5, -1, -1, 0i64, a4, a6);
      }
    }
  }
  else if ( a5->nTryBlocks )
  {
    if ( a6 )
      goto LABEL_54;
    sub_140006250(a1, a5, v12, a7, a8);
  }
  result = _vcrt_getptd();
  if ( *(_QWORD *)(result + 56) )
LABEL_54:
    abort();
  return result;
}


// --- Function: sub_140006250 ---
void __fastcall sub_140006250(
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
      sub_14000552C(&v27, (__int64)v23, a6, a4, (__int64)a5);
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


// --- Function: sub_140006600 ---
__int64 __fastcall sub_140006600(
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
        v15 = sub_140005984((__int64)a5, (__int64)a4, a4->TargetIp);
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
    sub_140005D80(a1, a2, a3, a4, a5, a8, a6, a7);
  }
  return 1i64;
}


// --- Function: sub_140006838 ---
// attributes: thunk
__int64 __fastcall sub_140006838(
        struct EHExceptionRecord *a1,
        unsigned __int64 *a2,
        struct _CONTEXT *a3,
        struct _xDISPATCHER_CONTEXT *a4,
        struct _s_FuncInfo *a5,
        int a6,
        __int64 a7,
        char a8)
{
  return sub_140006600(a1, a2, a3, a4, a5, a6, a7, a8);
}


// --- Function: sub_140006840 ---
__int64 __fastcall sub_140006840(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  _std_exception_copy(a2 + 8);
  *(_QWORD *)a1 = &std::bad_exception::`vftable';
  return a1;
}


// --- Function: sub_14000687C ---
_QWORD *__fastcall sub_14000687C(_QWORD *a1)
{
  a1[2] = 0i64;
  a1[1] = "bad exception";
  *a1 = &std::bad_exception::`vftable';
  return a1;
}


// --- Function: sub_140006B14 ---
__int64 __fastcall sub_140006B14(__int64 *a1, __int64 a2, _DWORD *a3)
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


// --- Function: sub_1400072E0 ---
void __fastcall sub_1400072E0(__int64 a1)
{
  EnterCriticalSection((LPCRITICAL_SECTION)(a1 + 48));
}


// --- Function: sub_1400072EC ---
void __fastcall sub_1400072EC(__int64 a1)
{
  LeaveCriticalSection((LPCRITICAL_SECTION)(a1 + 48));
}


// --- Function: sub_140007338 ---
__int64 __fastcall sub_140007338(__int64 a1, _BYTE *a2, unsigned __int64 a3, __int64 a4, __int64 a5, __int64 a6)
{
  char v8; // r15
  int v10; // eax
  unsigned __int64 v11; // rbx
  __int64 v12; // rax
  __int64 v13[2]; // [rsp+30h] [rbp-D0h] BYREF
  __int64 v14; // [rsp+40h] [rbp-C0h]
  char v15; // [rsp+48h] [rbp-B8h]
  int v16; // [rsp+49h] [rbp-B7h]
  __int16 v17; // [rsp+4Dh] [rbp-B3h]
  char v18; // [rsp+4Fh] [rbp-B1h]
  __int64 v19[4]; // [rsp+50h] [rbp-B0h] BYREF
  int v20; // [rsp+70h] [rbp-90h]
  char v21; // [rsp+74h] [rbp-8Ch]
  __int64 v22; // [rsp+78h] [rbp-88h]
  int v23; // [rsp+80h] [rbp-80h]
  __int16 v24; // [rsp+88h] [rbp-78h]
  int v25; // [rsp+98h] [rbp-68h]
  char v26; // [rsp+9Ch] [rbp-64h]
  LPVOID lpMem[2]; // [rsp+4A0h] [rbp+3A0h]
  __int64 *v28; // [rsp+4B0h] [rbp+3B0h]
  int v29; // [rsp+4B8h] [rbp+3B8h]

  v8 = a1;
  if ( !a4 || a3 && !a2 )
  {
    *(_BYTE *)(a5 + 48) = 1;
    *(_DWORD *)(a5 + 44) = 22;
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, a5);
    return 0xFFFFFFFFi64;
  }
  v16 = 0;
  v17 = 0;
  v18 = 0;
  v13[0] = (__int64)a2;
  v13[1] = a3;
  v14 = 0i64;
  if ( (a1 & 2) != 0 || (v15 = 0, !a2) )
    v15 = 1;
  v19[1] = a5;
  v20 = 0;
  v28 = v13;
  v19[3] = a6;
  v21 = 0;
  v22 = 0i64;
  v23 = 0;
  v24 = 0;
  v25 = 0;
  v26 = 0;
  *(_OWORD *)lpMem = 0i64;
  v19[0] = a1;
  v19[2] = a4;
  v29 = 0;
  v10 = sub_1400087B0(v19);
  v11 = v10;
  if ( a2 )
  {
    if ( (v8 & 1) != 0 )
    {
      if ( !a3 && v10 )
        goto LABEL_12;
      v12 = v14;
      if ( v14 == a3 )
      {
        if ( (v11 & 0x80000000) != 0i64 || v11 <= a3 )
          goto LABEL_23;
        goto LABEL_12;
      }
      goto LABEL_22;
    }
    if ( (v8 & 2) != 0 )
    {
      if ( !a3 )
        goto LABEL_23;
      if ( v10 < 0 )
      {
        *a2 = 0;
        goto LABEL_23;
      }
      v12 = v14;
      if ( v14 != a3 )
        goto LABEL_22;
    }
    else
    {
      if ( !a3 )
      {
LABEL_12:
        LODWORD(v11) = -1;
        goto LABEL_23;
      }
      v12 = v14;
      if ( v14 != a3 )
      {
LABEL_22:
        a2[v12] = 0;
        goto LABEL_23;
      }
      LODWORD(v11) = -2;
    }
    a2[a3 - 1] = 0;
  }
LABEL_23:
  sub_14000C194(lpMem[1]);
  return (unsigned int)v11;
}


// --- Function: sub_1400074E8 ---
char __fastcall sub_1400074E8(__int64 a1, unsigned __int64 a2, __int64 a3)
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
        sub_14000C194(*(LPVOID *)(a1 + 1032));
        *(_QWORD *)(a1 + 1032) = v7;
        v5 = 1;
        *(_QWORD *)(a1 + 1024) = v6;
      }
      sub_14000C194(0i64);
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


// --- Function: sub_140007590 ---
__int64 __fastcall sub_140007590(__int64 a1, __int64 a2, int a3, unsigned __int8 a4)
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
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, a1);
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


// --- Function: sub_140007844 ---
char __fastcall sub_140007844(__int64 a1, char a2)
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
        sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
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
    sub_1400074E8(a1 + 80, *(int *)(a1 + 48), v14);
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
    sub_140007FF0(a1, v8, v2);
  else
    sub_140007E50(a1, (unsigned int)v8, v2);
  if ( (*(_DWORD *)(a1 + 40) & 0x80) != 0 && (!*(_DWORD *)(a1 + 72) || **(_BYTE **)(a1 + 64) != 48) )
  {
    *(_BYTE *)--*(_QWORD *)(a1 + 64) = 48;
    ++*(_DWORD *)(a1 + 72);
  }
  return 1;
}


// --- Function: sub_140007A48 ---
char __fastcall sub_140007A48(__int64 a1, char a2)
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
        sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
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
    sub_1400074E8(a1 + 80, *(int *)(a1 + 48), v14);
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
    sub_140008060(a1, v8, v2);
  else
    sub_140007EC0(a1, (unsigned int)v8, v2);
  if ( (*(_DWORD *)(a1 + 40) & 0x80) != 0 && (!*(_DWORD *)(a1 + 72) || **(_BYTE **)(a1 + 64) != 48) )
  {
    *(_BYTE *)--*(_QWORD *)(a1 + 64) = 48;
    ++*(_DWORD *)(a1 + 72);
  }
  return 1;
}


// --- Function: sub_140007C4C ---
char __fastcall sub_140007C4C(__int64 a1, char a2)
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
        sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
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
    sub_1400074E8(a1 + 80, *(int *)(a1 + 48), v14);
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
    sub_140008110(a1, v8, v2);
  else
    sub_140007F6C(a1, (unsigned int)v8, v2);
  if ( (*(_DWORD *)(a1 + 40) & 0x80) != 0 && (!*(_DWORD *)(a1 + 72) || **(_BYTE **)(a1 + 64) != 48) )
  {
    *(_BYTE *)--*(_QWORD *)(a1 + 64) = 48;
    ++*(_DWORD *)(a1 + 72);
  }
  return 1;
}


// --- Function: sub_140007E50 ---
_BYTE *__fastcall sub_140007E50(__int64 a1, unsigned int a2)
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


// --- Function: sub_140007EC0 ---
_BYTE *__fastcall sub_140007EC0(__int64 a1, unsigned int a2, char a3)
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


// --- Function: sub_140007F6C ---
_BYTE *__fastcall sub_140007F6C(__int64 a1, unsigned int a2, char a3)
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


// --- Function: sub_140007FF0 ---
_BYTE *__fastcall sub_140007FF0(__int64 a1, unsigned __int64 a2)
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


// --- Function: sub_140008060 ---
_BYTE *__fastcall sub_140008060(__int64 a1, unsigned __int64 a2, char a3)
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


// --- Function: sub_140008110 ---
_BYTE *__fastcall sub_140008110(__int64 a1, unsigned __int64 a2, char a3)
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


// --- Function: sub_140008194 ---
__int64 __fastcall sub_140008194(__int64 **a1)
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
  v4 = sub_14000E434(v3);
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
  LODWORD(v1) = sub_140008418(v12);
  sub_14000C194(lpMem[1]);
  lpMem[1] = 0i64;
  LOBYTE(v10) = v4;
  sub_14000E4FC(v10, v3, v2);
  return (unsigned int)v1;
}


// --- Function: sub_1400082B0 ---
char __fastcall sub_1400082B0(char *a1, __int64 a2)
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


// --- Function: sub_140008320 ---
__int64 __fastcall sub_140008320(__int64 a1)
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
    v4 = sub_14000EAF4(&dwErrCode);
    v5 = dwErrCode;
    v6 = v4;
    *(_QWORD *)a1 = v4;
    SetLastError(v5);
    if ( !v6 )
      abort();
  }
  return *(_QWORD *)a1;
}


// --- Function: sub_140008388 ---
char __fastcall sub_140008388(__int64 a1, _DWORD *a2)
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
  *a2 = sub_140007590(v2, (__int64)v9, 10, 1u);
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


// --- Function: sub_140008418 ---
__int64 __fastcall sub_140008418(__int64 a1)
{
  __int64 v1; // rax
  char *v3; // rcx
  __int64 v4; // rax
  int v6; // eax
  char v7; // r8
  unsigned __int8 v8; // cl
  int v9; // eax
  char v10; // al
  _DWORD *v11; // rdx
  int *v12; // rcx
  int v13; // ecx
  int *v14; // rcx
  int v15; // eax
  __int64 v16; // rdi
  __int64 v17; // r8
  _BYTE *v18; // rax
  char *v19; // rax
  __int64 v20; // rax
  __int64 v21; // rax

  v1 = *(_QWORD *)(a1 + 8);
  if ( !*(_QWORD *)(a1 + 1120) )
  {
    *(_BYTE *)(v1 + 48) = 1;
    *(_DWORD *)(v1 + 44) = 22;
LABEL_68:
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, v1);
    return 0xFFFFFFFFi64;
  }
  if ( !(unsigned __int8)sub_140009BF8() )
    return 0xFFFFFFFFi64;
  v3 = *(char **)(a1 + 16);
  if ( !v3 )
  {
    v4 = *(_QWORD *)(a1 + 8);
    *(_BYTE *)(v4 + 48) = 1;
    *(_DWORD *)(v4 + 44) = 22;
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
    return 0xFFFFFFFFi64;
  }
  v6 = *(_DWORD *)(a1 + 1128) + 1;
  *(_DWORD *)(a1 + 1128) = v6;
  if ( v6 == 2 )
    return *(unsigned int *)(a1 + 32);
  while ( 2 )
  {
    *(_DWORD *)(a1 + 72) = 0;
    *(_BYTE *)(a1 + 36) = 0;
    v7 = *v3++;
    while ( 1 )
    {
      *(_QWORD *)(a1 + 16) = v3;
      *(_BYTE *)(a1 + 57) = v7;
      if ( !v7 || *(int *)(a1 + 32) < 0 )
        break;
      if ( (unsigned __int8)(v7 - 32) > 0x5Au )
        v8 = 0;
      else
        v8 = byte_14001B3D0[2 * ((v7 - 32) & 0x7F) + 1];
      v9 = byte_14001B3D0[2 * ((*(_BYTE *)(a1 + 36) + 8 * v8) & 0x7F)];
      *(_BYTE *)(a1 + 36) = v9;
      if ( (unsigned __int8)v9 >= 8u )
        goto LABEL_67;
      if ( (_BYTE)v9 )
      {
        if ( v9 == 1 )
        {
          *(_QWORD *)(a1 + 40) = 0i64;
          *(_BYTE *)(a1 + 56) = 0;
          *(_DWORD *)(a1 + 48) = -1;
          *(_DWORD *)(a1 + 52) = 0;
          *(_BYTE *)(a1 + 76) = 0;
          goto LABEL_62;
        }
        if ( v9 == 2 )
        {
          switch ( v7 )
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
        if ( v9 == 3 )
        {
          if ( v7 != 42 )
          {
            v11 = (_DWORD *)(a1 + 44);
            goto LABEL_24;
          }
          v14 = *(int **)(a1 + 24);
          *(_QWORD *)(a1 + 24) = v14 + 2;
          v15 = *v14;
          *(_DWORD *)(a1 + 44) = *v14;
          if ( v15 < 0 )
          {
            *(_DWORD *)(a1 + 40) |= 4u;
            *(_DWORD *)(a1 + 44) = -v15;
          }
        }
        else
        {
          if ( v9 == 4 )
          {
            *(_DWORD *)(a1 + 48) = 0;
            goto LABEL_62;
          }
          if ( v9 != 5 )
          {
            if ( v9 == 6 )
              v10 = sub_140008B34(a1);
            else
              v10 = sub_140008E44(a1);
LABEL_34:
            if ( !v10 )
              return 0xFFFFFFFFi64;
            goto LABEL_62;
          }
          if ( v7 != 42 )
          {
            v11 = (_DWORD *)(a1 + 48);
LABEL_24:
            v10 = sub_140008388(a1, v11);
            goto LABEL_34;
          }
          v12 = *(int **)(a1 + 24);
          *(_QWORD *)(a1 + 24) = v12 + 2;
          v13 = *v12;
          if ( v13 < 0 )
            v13 = -1;
          *(_DWORD *)(a1 + 48) = v13;
        }
        v10 = 1;
        goto LABEL_34;
      }
      v16 = *(_QWORD *)(a1 + 8);
      *(_BYTE *)(a1 + 76) = 0;
      if ( !*(_BYTE *)(v16 + 40) )
        sub_140009B80(v16);
      v17 = *(char *)(a1 + 57);
      if ( (int)v17 >= -1 && *(__int16 *)(**(_QWORD **)(v16 + 24) + 2 * v17) < 0 )
      {
        if ( ((*(_DWORD *)(*(_QWORD *)(a1 + 1120) + 20i64) & 0x1000) == 0 || *(_QWORD *)(*(_QWORD *)(a1 + 1120) + 8i64))
          && putc_nolock(v17, *(FILE **)(a1 + 1120)) == -1 )
        {
          *(_DWORD *)(a1 + 32) = -1;
        }
        else
        {
          ++*(_DWORD *)(a1 + 32);
        }
        v18 = *(_BYTE **)(a1 + 16);
        LOBYTE(v17) = *v18;
        *(_QWORD *)(a1 + 16) = v18 + 1;
        *(_BYTE *)(a1 + 57) = v17;
        if ( !(_BYTE)v17 )
        {
          v20 = *(_QWORD *)(a1 + 8);
          *(_BYTE *)(v20 + 48) = 1;
          *(_DWORD *)(v20 + 44) = 22;
          sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
LABEL_67:
          v21 = *(_QWORD *)(a1 + 8);
          *(_BYTE *)(v21 + 48) = 1;
          *(_DWORD *)(v21 + 44) = 22;
          v1 = *(_QWORD *)(a1 + 8);
          goto LABEL_68;
        }
      }
      if ( ((*(_DWORD *)(*(_QWORD *)(a1 + 1120) + 20i64) & 0x1000) == 0 || *(_QWORD *)(*(_QWORD *)(a1 + 1120) + 8i64))
        && putc_nolock((char)v17, *(FILE **)(a1 + 1120)) == -1 )
      {
        *(_DWORD *)(a1 + 32) = -1;
      }
      else
      {
        ++*(_DWORD *)(a1 + 32);
      }
LABEL_62:
      v19 = *(char **)(a1 + 16);
      v7 = *v19;
      v3 = v19 + 1;
    }
    if ( ++*(_DWORD *)(a1 + 1128) != 2 )
      continue;
    return *(unsigned int *)(a1 + 32);
  }
}


// --- Function: sub_1400087B0 ---
__int64 __fastcall sub_1400087B0(__int64 a1)
{
  __int64 v1; // rax
  char *v3; // rcx
  int v5; // eax
  char v6; // dl
  unsigned __int8 v7; // cl
  int v8; // eax
  char v9; // al
  _DWORD *v10; // rdx
  int *v11; // rcx
  int v12; // ecx
  int *v13; // rcx
  int v14; // eax
  __int64 v15; // rdi
  __int64 v16; // r8
  __int64 v17; // rcx
  _BYTE *v18; // rax
  __int64 v19; // rcx
  char *v20; // rax
  char v21; // al
  __int64 v22; // rax
  __int64 v23; // rax

  v1 = *(_QWORD *)(a1 + 8);
  if ( !*(_QWORD *)(a1 + 1120) )
  {
    *(_BYTE *)(v1 + 48) = 1;
    *(_DWORD *)(v1 + 44) = 22;
LABEL_69:
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, v1);
    return 0xFFFFFFFFi64;
  }
  v3 = *(char **)(a1 + 16);
  if ( !v3 )
  {
    *(_BYTE *)(v1 + 48) = 1;
    *(_DWORD *)(v1 + 44) = 22;
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
    return 0xFFFFFFFFi64;
  }
  v5 = *(_DWORD *)(a1 + 1128) + 1;
  *(_DWORD *)(a1 + 1128) = v5;
  if ( v5 == 2 )
    return *(unsigned int *)(a1 + 32);
  while ( 2 )
  {
    *(_DWORD *)(a1 + 72) = 0;
    *(_BYTE *)(a1 + 36) = 0;
    v6 = *v3++;
    while ( 1 )
    {
      *(_QWORD *)(a1 + 16) = v3;
      *(_BYTE *)(a1 + 57) = v6;
      if ( !v6 || *(int *)(a1 + 32) < 0 )
        break;
      if ( (unsigned __int8)(v6 - 32) > 0x5Au )
        v7 = 0;
      else
        v7 = byte_14001B4D0[2 * ((v6 - 32) & 0x7F) + 1];
      v8 = byte_14001B4D0[2 * ((*(_BYTE *)(a1 + 36) + 9 * v7) & 0x7F)];
      *(_BYTE *)(a1 + 36) = v8;
      if ( (unsigned __int8)v8 >= 8u )
        goto LABEL_68;
      if ( (_BYTE)v8 )
      {
        if ( v8 == 1 )
        {
          *(_QWORD *)(a1 + 40) = 0i64;
          *(_BYTE *)(a1 + 56) = 0;
          *(_DWORD *)(a1 + 48) = -1;
          *(_DWORD *)(a1 + 52) = 0;
          *(_BYTE *)(a1 + 76) = 0;
          goto LABEL_61;
        }
        if ( v8 == 2 )
        {
          switch ( v6 )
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
          goto LABEL_61;
        }
        if ( v8 == 3 )
        {
          if ( v6 != 42 )
          {
            v10 = (_DWORD *)(a1 + 44);
            goto LABEL_23;
          }
          v13 = *(int **)(a1 + 24);
          *(_QWORD *)(a1 + 24) = v13 + 2;
          v14 = *v13;
          *(_DWORD *)(a1 + 44) = *v13;
          if ( v14 < 0 )
          {
            *(_DWORD *)(a1 + 40) |= 4u;
            *(_DWORD *)(a1 + 44) = -v14;
          }
        }
        else
        {
          if ( v8 == 4 )
          {
            *(_DWORD *)(a1 + 48) = 0;
            goto LABEL_61;
          }
          if ( v8 != 5 )
          {
            if ( v8 == 6 )
              v9 = sub_140008CBC(a1);
            else
              v9 = sub_14000927C(a1);
LABEL_33:
            if ( !v9 )
              return 0xFFFFFFFFi64;
            goto LABEL_61;
          }
          if ( v6 != 42 )
          {
            v10 = (_DWORD *)(a1 + 48);
LABEL_23:
            v9 = sub_140008388(a1, v10);
            goto LABEL_33;
          }
          v11 = *(int **)(a1 + 24);
          *(_QWORD *)(a1 + 24) = v11 + 2;
          v12 = *v11;
          if ( v12 < 0 )
            v12 = -1;
          *(_DWORD *)(a1 + 48) = v12;
        }
        v9 = 1;
        goto LABEL_33;
      }
      v15 = *(_QWORD *)(a1 + 8);
      *(_BYTE *)(a1 + 76) = 0;
      if ( !*(_BYTE *)(v15 + 40) )
        sub_140009B80(v15);
      v16 = *(char *)(a1 + 57);
      if ( (int)v16 >= -1 && *(__int16 *)(**(_QWORD **)(v15 + 24) + 2 * v16) < 0 )
      {
        v17 = *(_QWORD *)(a1 + 1120);
        if ( *(_QWORD *)(v17 + 16) == *(_QWORD *)(v17 + 8) )
        {
          if ( *(_BYTE *)(v17 + 24) )
            ++*(_DWORD *)(a1 + 32);
          else
            *(_DWORD *)(a1 + 32) = -1;
        }
        else
        {
          ++*(_DWORD *)(a1 + 32);
          ++*(_QWORD *)(v17 + 16);
          *(_BYTE *)(**(_QWORD **)(a1 + 1120))++ = v16;
        }
        v18 = *(_BYTE **)(a1 + 16);
        LOBYTE(v16) = *v18;
        *(_QWORD *)(a1 + 16) = v18 + 1;
        *(_BYTE *)(a1 + 57) = v16;
        if ( !(_BYTE)v16 )
        {
          v22 = *(_QWORD *)(a1 + 8);
          *(_BYTE *)(v22 + 48) = 1;
          *(_DWORD *)(v22 + 44) = 22;
          sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
LABEL_68:
          v23 = *(_QWORD *)(a1 + 8);
          *(_BYTE *)(v23 + 48) = 1;
          *(_DWORD *)(v23 + 44) = 22;
          v1 = *(_QWORD *)(a1 + 8);
          goto LABEL_69;
        }
      }
      v19 = *(_QWORD *)(a1 + 1120);
      if ( *(_QWORD *)(v19 + 16) == *(_QWORD *)(v19 + 8) )
      {
        if ( *(_BYTE *)(v19 + 24) )
          ++*(_DWORD *)(a1 + 32);
        else
          *(_DWORD *)(a1 + 32) = -1;
      }
      else
      {
        ++*(_DWORD *)(a1 + 32);
        ++*(_QWORD *)(v19 + 16);
        *(_BYTE *)(**(_QWORD **)(a1 + 1120))++ = v16;
      }
LABEL_61:
      v20 = *(char **)(a1 + 16);
      v6 = *v20;
      v3 = v20 + 1;
    }
    v21 = *(_BYTE *)(a1 + 36);
    if ( v21 && v21 != 7 )
      goto LABEL_68;
    if ( ++*(_DWORD *)(a1 + 1128) != 2 )
      continue;
    return *(unsigned int *)(a1 + 32);
  }
}


// --- Function: sub_140008B34 ---
char __fastcall sub_140008B34(__int64 a1)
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
      return sub_140008E44(a1);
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
      sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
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


// --- Function: sub_140008CBC ---
char __fastcall sub_140008CBC(__int64 a1)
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
      return sub_14000927C(a1);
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
      sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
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


// --- Function: sub_140008E44 ---
char __fastcall sub_140008E44(__int64 a1)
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
          v8 = sub_1400096FC();
          goto LABEL_39;
        }
        goto LABEL_35;
      }
      if ( v1 != 88 )
      {
        switch ( v1 )
        {
          case 'Z':
            v8 = sub_140009680();
            goto LABEL_39;
          case 'a':
            goto LABEL_10;
          case 'c':
LABEL_15:
            v8 = sub_140009950(a1, 0i64);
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
      v8 = sub_140007C4C(a1, v14);
      goto LABEL_39;
    }
    if ( v1 == 115 )
    {
LABEL_35:
      v8 = sub_140009ADC();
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
    v8 = sub_140007A48(a1, 0);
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
        v8 = sub_140009A24();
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
  v8 = sub_140007844(a1, 0);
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
      sub_140009D38(a1 + 1120, (unsigned int)&v35, v17, a1 + 32, *(_QWORD *)(a1 + 8));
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
        if ( (unsigned int)sub_14000E068((unsigned int)&v35, (unsigned int)v36, 6, v31, v30) || !v35 )
          break;
        if ( (HIDWORD((*v23)->_base) & 0x1000) == 0 || *(_QWORD *)&(*v23)->_cnt )
          sub_140009D38(a1 + 1120, (unsigned int)v36, v35, a1 + 32, *(_QWORD *)(a1 + 8));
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
        sub_140009D38(a1 + 1120, *(_QWORD *)(a1 + 64), v32, a1 + 32, *(_QWORD *)(a1 + 8));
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


// --- Function: sub_14000927C ---
char __fastcall sub_14000927C(__int64 a1)
{
  char v1; // di
  int v3; // ecx
  int v4; // ecx
  int v5; // ecx
  int v6; // ecx
  int v7; // ecx
  char v8; // al
  int v9; // ecx
  int v10; // ecx
  int v11; // ecx
  int v12; // ecx
  char v13; // dl
  int v15; // ecx
  __int64 v16; // rdx
  char v17; // r8
  bool v18; // r9
  int v19; // esi
  int v20; // er9
  int v21; // er8
  __int64 v22; // rcx
  int v23; // er8
  int *v24; // rdi
  __int64 v25; // r14
  int v26; // ecx
  int v27; // er8
  int v28; // edx
  _QWORD *v29; // rcx
  int v30; // edx
  unsigned __int16 *v31; // r12
  int v32; // er15
  __int64 v33; // rax
  int v34; // er9
  int v35; // ecx
  int i; // er8
  __int64 v37; // rdx
  int v38; // ecx
  unsigned int v39; // [rsp+30h] [rbp-20h] BYREF
  char v40[12]; // [rsp+34h] [rbp-1Ch] BYREF

  v1 = 120;
  v3 = *(char *)(a1 + 57);
  if ( v3 <= 100 )
  {
    if ( v3 != 100 )
    {
      if ( v3 <= 83 )
      {
        if ( v3 != 83 )
        {
          v4 = v3 - 65;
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
          v8 = sub_1400096FC(a1);
          goto LABEL_39;
        }
        goto LABEL_35;
      }
      if ( v3 != 88 )
      {
        switch ( v3 )
        {
          case 'Z':
            v8 = sub_140009680(a1);
            goto LABEL_39;
          case 'a':
            goto LABEL_10;
          case 'c':
LABEL_15:
            v8 = sub_140009950(a1, 0i64);
            goto LABEL_39;
        }
        return 0;
      }
      goto LABEL_37;
    }
    goto LABEL_25;
  }
  if ( v3 > 111 )
  {
    if ( v3 == 112 )
    {
      *(_DWORD *)(a1 + 48) = 16;
      *(_DWORD *)(a1 + 52) = 11;
LABEL_37:
      v13 = 1;
LABEL_38:
      v8 = sub_140007C4C(a1, v13);
      goto LABEL_39;
    }
    if ( v3 == 115 )
    {
LABEL_35:
      v8 = sub_140009ADC(a1);
      goto LABEL_39;
    }
    if ( v3 != 117 )
    {
      if ( v3 != 120 )
        return 0;
      v13 = 0;
      goto LABEL_38;
    }
LABEL_26:
    v8 = sub_140007A48(a1, 0);
    goto LABEL_39;
  }
  if ( v3 != 111 )
  {
    v9 = v3 - 101;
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
        v8 = sub_140009A24(a1);
        goto LABEL_39;
      }
      return 0;
    }
LABEL_25:
    *(_DWORD *)(a1 + 40) |= 0x10u;
    goto LABEL_26;
  }
  if ( (*(_DWORD *)(a1 + 40) & 0x20) != 0 )
    *(_DWORD *)(a1 + 40) |= 0x80u;
  v8 = sub_140007844(a1, 0);
LABEL_39:
  if ( !v8 )
    return 0;
  if ( !*(_BYTE *)(a1 + 56) )
  {
    v15 = *(_DWORD *)(a1 + 40);
    LOWORD(v39) = 0;
    v16 = 0i64;
    BYTE2(v39) = 0;
    if ( (v15 & 0x10) == 0 )
      goto LABEL_50;
    if ( (v15 & 0x40) != 0 )
    {
      LOBYTE(v39) = 45;
    }
    else if ( (v15 & 1) != 0 )
    {
      LOBYTE(v39) = 43;
    }
    else
    {
      if ( (v15 & 2) == 0 )
        goto LABEL_50;
      LOBYTE(v39) = 32;
    }
    v16 = 1i64;
LABEL_50:
    v17 = *(_BYTE *)(a1 + 57);
    v18 = ((v17 - 88) & 0xDF) == 0 && (v15 & 0x20) != 0;
    if ( v18 || ((v17 - 65) & 0xDF) == 0 )
    {
      v40[v16 - 4] = 48;
      if ( v17 == 88 || v17 == 65 )
        v1 = 88;
      v40[v16 - 3] = v1;
      LODWORD(v16) = v16 + 2;
    }
    v19 = *(_DWORD *)(a1 + 44) - v16 - *(_DWORD *)(a1 + 72);
    if ( (v15 & 0xC) == 0 )
    {
      v20 = 0;
      if ( v19 > 0 )
      {
        v21 = *(_DWORD *)(a1 + 32);
        do
        {
          v22 = *(_QWORD *)(a1 + 1120);
          if ( *(_QWORD *)(v22 + 16) == *(_QWORD *)(v22 + 8) )
          {
            if ( *(_BYTE *)(v22 + 24) )
              v23 = v21 + 1;
            else
              v23 = -1;
            *(_DWORD *)(a1 + 32) = v23;
          }
          else
          {
            *(_DWORD *)(a1 + 32) = v21 + 1;
            ++*(_QWORD *)(v22 + 16);
            *(_BYTE *)(**(_QWORD **)(a1 + 1120))++ = 32;
          }
          v21 = *(_DWORD *)(a1 + 32);
          if ( v21 == -1 )
            break;
          ++v20;
        }
        while ( v20 < v19 );
      }
    }
    v24 = (int *)(a1 + 32);
    v25 = a1 + 1120;
    __crt_stdio_output::string_output_adapter<char>::write_string(
      a1 + 1120,
      &v39,
      (unsigned int)v16,
      a1 + 32,
      *(_QWORD *)(a1 + 8));
    v26 = *(_DWORD *)(a1 + 40);
    if ( (v26 & 8) != 0 && (v26 & 4) == 0 )
    {
      v27 = 0;
      if ( v19 > 0 )
      {
        v28 = *v24;
        do
        {
          v29 = *(_QWORD **)v25;
          if ( *(_QWORD *)(*(_QWORD *)v25 + 16i64) == *(_QWORD *)(*(_QWORD *)v25 + 8i64) )
          {
            if ( *((_BYTE *)v29 + 24) )
              v30 = v28 + 1;
            else
              v30 = -1;
            *v24 = v30;
          }
          else
          {
            *v24 = v28 + 1;
            ++v29[2];
            *(_BYTE *)(**(_QWORD **)v25)++ = 48;
          }
          v28 = *v24;
          if ( *v24 == -1 )
            break;
          ++v27;
        }
        while ( v27 < v19 );
      }
    }
    if ( *(_BYTE *)(a1 + 76) && *(int *)(a1 + 72) > 0 )
    {
      v31 = *(unsigned __int16 **)(a1 + 64);
      v32 = 0;
      while ( 1 )
      {
        v33 = *(_QWORD *)(a1 + 8);
        v34 = *v31;
        v39 = 0;
        ++v31;
        if ( (unsigned int)sub_14000E068((unsigned int)&v39, (unsigned int)v40, 6, v34, v33) || !v39 )
          break;
        __crt_stdio_output::string_output_adapter<char>::write_string(a1 + 1120, v40, v39, a1 + 32, *(_QWORD *)(a1 + 8));
        if ( ++v32 == *(_DWORD *)(a1 + 72) )
          goto LABEL_92;
      }
      *v24 = -1;
    }
    else
    {
      __crt_stdio_output::string_output_adapter<char>::write_string(
        a1 + 1120,
        *(_QWORD *)(a1 + 64),
        *(unsigned int *)(a1 + 72),
        a1 + 32,
        *(_QWORD *)(a1 + 8));
    }
LABEL_92:
    v35 = *v24;
    if ( *v24 >= 0 && (*(_DWORD *)(a1 + 40) & 4) != 0 )
    {
      for ( i = 0; i < v19; ++i )
      {
        v37 = *(_QWORD *)v25;
        if ( *(_QWORD *)(*(_QWORD *)v25 + 16i64) == *(_QWORD *)(*(_QWORD *)v25 + 8i64) )
        {
          if ( *(_BYTE *)(v37 + 24) )
            v38 = v35 + 1;
          else
            v38 = -1;
          *v24 = v38;
        }
        else
        {
          *v24 = v35 + 1;
          ++*(_QWORD *)(v37 + 16);
          *(_BYTE *)(**(_QWORD **)v25)++ = 32;
        }
        v35 = *v24;
        if ( *v24 == -1 )
          break;
      }
    }
  }
  return 1;
}


// --- Function: sub_140009680 ---
char __fastcall sub_140009680(__int64 a1)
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


// --- Function: sub_1400096FC ---
char __fastcall sub_1400096FC(__int64 *a1)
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
  v4 = sub_1400074E8((__int64)(a1 + 10), v2 + 349, a1[1]);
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
  sub_14000DD80(&v34, v3, v5, v14, v15, v13, v7, v12, 1, v11);
  v17 = *((_DWORD *)a1 + 10) >> 5;
  if ( (a1[5] & 0x20) != 0 && !*((_DWORD *)a1 + 12) )
  {
    v18 = a1[1];
    if ( !*(_BYTE *)(v18 + 40) )
      sub_140009B80(a1[1]);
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
        sub_140009B80(a1[1]);
      sub_1400082B0((char *)a1[8], v28 + 24);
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


// --- Function: sub_140009950 ---
char __fastcall sub_140009950(__int64 a1)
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
    if ( (unsigned int)sub_14000E068((int)a1 + 72, v6, v7, *v5, *(_QWORD *)(a1 + 8)) )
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


// --- Function: sub_140009A24 ---
char __fastcall sub_140009A24(__int64 a1)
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
        sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, *(_QWORD *)(a1 + 8));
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


// --- Function: sub_140009ADC ---
char __fastcall sub_140009ADC(__int64 a1)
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


// --- Function: sub_140009B80 ---
__int64 __fastcall sub_140009B80(__int64 a1)
{
  __int64 v2; // rsi
  __int64 result; // rax

  v2 = sub_140008320(a1);
  *(_QWORD *)(a1 + 24) = *(_QWORD *)(v2 + 144);
  *(_QWORD *)(a1 + 32) = *(_QWORD *)(v2 + 136);
  sub_14000D1C8(v2, a1 + 24, *(_QWORD *)(a1 + 8));
  sub_14000D234(v2, a1 + 32, *(_QWORD *)(a1 + 8));
  result = *(unsigned int *)(v2 + 936);
  if ( (result & 2) == 0 )
  {
    result = (unsigned int)result | 2;
    *(_DWORD *)(v2 + 936) = result;
    *(_BYTE *)(a1 + 40) = 2;
  }
  return result;
}


// --- Function: sub_140009BF8 ---
char __fastcall sub_140009BF8(__int64 a1)
{
  int v1; // eax
  _BYTE *v2; // r10
  _BYTE *v3; // rdx

  if ( (*(_DWORD *)(a1 + 20) & 0x1000) != 0 )
    return 1;
  v1 = sub_14000E390();
  v2 = &unk_1400251A0;
  v3 = (unsigned int)(v1 + 2) <= 1 ? &unk_1400251A0 : (_BYTE *)(qword_1400265D0[(__int64)v1 >> 6] + 72i64 * (v1 & 0x3F));
  if ( !v3[57] )
  {
    if ( (unsigned int)(v1 + 2) > 1 )
      v2 = (_BYTE *)(qword_1400265D0[(__int64)v1 >> 6] + 72i64 * (v1 & 0x3F));
    if ( (v2[61] & 1) == 0 )
      return 1;
  }
  *errno() = 22;
  invalid_parameter_noinfo();
  return 0;
}


// --- Function: sub_140009D38 ---
void __fastcall sub_140009D38(FILE **a1, char *a2, int a3, _DWORD *a4, __int64 a5)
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


// --- Function: sub_140009E04 ---
__int64 __fastcall sub_140009E04(__int64 a1, __int64 a2, __int64 a3, __int128 *a4, __int64 a5)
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
  if ( !dword_1400263D0 )
  {
    v5 = *(_OWORD *)&off_140025348;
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
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, (__int64)v10);
    v6 = -1;
  }
  if ( v13 == 2 )
    *(_DWORD *)(v10[0] + 936) &= ~2u;
  if ( v15 )
  {
    v7 = v14;
    *(_DWORD *)(sub_140008320((__int64)v10) + 32) = v7;
  }
  if ( v17 )
  {
    v8 = v16;
    *(_DWORD *)(sub_140008320((__int64)v10) + 36) = v8;
  }
  return v6;
}


// --- Function: sub_140009F28 ---
__int64 __fastcall sub_140009F28(__int64 a1, _BYTE *a2, unsigned __int64 a3, __int64 a4, __int128 *a5, __int64 a6)
{
  __int128 v7; // xmm0
  int v8; // eax
  unsigned int v9; // edi
  int v10; // ebx
  int v11; // ebx
  __int64 v13[2]; // [rsp+30h] [rbp-40h] BYREF
  char v14; // [rsp+40h] [rbp-30h]
  __int128 v15; // [rsp+48h] [rbp-28h]
  char v16; // [rsp+58h] [rbp-18h]
  int v17; // [rsp+5Ch] [rbp-14h]
  char v18; // [rsp+60h] [rbp-10h]
  int v19; // [rsp+64h] [rbp-Ch]
  char v20; // [rsp+68h] [rbp-8h]

  v13[0] = 0i64;
  v14 = 0;
  v16 = 0;
  v18 = 0;
  v20 = 0;
  if ( a5 )
  {
    v7 = *a5;
LABEL_5:
    v16 = 1;
    v15 = v7;
    goto LABEL_6;
  }
  if ( !dword_1400263D0 )
  {
    v7 = *(_OWORD *)&off_140025348;
    goto LABEL_5;
  }
LABEL_6:
  if ( !a4 || !a2 || !a3 )
  {
    v17 = 22;
    goto LABEL_14;
  }
  v8 = sub_140007338(a1, a2, a3, a4, (__int64)v13, a6);
  v9 = v8;
  if ( v8 < 0 )
    *a2 = 0;
  if ( v8 == -2 )
  {
    v17 = 34;
LABEL_14:
    v18 = 1;
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, (__int64)v13);
    v9 = -1;
  }
  if ( v16 == 2 )
    *(_DWORD *)(v13[0] + 936) &= ~2u;
  if ( v18 )
  {
    v10 = v17;
    *(_DWORD *)(sub_140008320((__int64)v13) + 32) = v10;
  }
  if ( v20 )
  {
    v11 = v19;
    *(_DWORD *)(sub_140008320((__int64)v13) + 36) = v11;
  }
  return v9;
}


// --- Function: sub_14000A0D8 ---
__int64 __fastcall sub_14000A0D8(unsigned __int8 *a1, unsigned __int8 *a2)
{
  int v4; // er8
  int v5; // edx
  int v6; // er9
  int v7; // ecx
  __int64 result; // rax

  do
  {
    v4 = *a1++;
    v5 = *a2;
    v6 = v4 + 32;
    if ( (unsigned int)(v4 - 65) > 0x19 )
      v6 = v4;
    v7 = v5 + 32;
    ++a2;
    if ( (unsigned int)(v5 - 65) > 0x19 )
      v7 = v5;
    result = (unsigned int)(v6 - v7);
  }
  while ( !(_DWORD)result && v6 );
  return result;
}


// --- Function: sub_14000A15C ---
__int64 __fastcall sub_14000A15C(unsigned __int8 *a1, unsigned __int8 *a2, struct __crt_locale_pointers *a3)
{
  unsigned __int8 *v3; // rbx
  unsigned __int8 *v4; // rdi
  __int64 result; // rax
  __int64 v6; // r8
  __int64 v7; // rax
  int v8; // edx
  __int64 v9; // rax
  int v10; // ecx
  __int64 v11[3]; // [rsp+20h] [rbp-28h] BYREF
  char v12; // [rsp+38h] [rbp-10h]

  v3 = a2;
  v4 = a1;
  if ( a1 && a2 )
  {
    _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)v11, a3);
    v6 = *(_QWORD *)(v11[1] + 272);
    do
    {
      v7 = *v4++;
      v8 = *(unsigned __int8 *)(v7 + v6);
      v9 = *v3++;
      v10 = *(unsigned __int8 *)(v9 + v6);
      result = (unsigned int)(v8 - v10);
    }
    while ( v8 == v10 && v8 );
    if ( v12 )
      *(_DWORD *)(v11[0] + 936) &= ~2u;
  }
  else
  {
    *errno() = 22;
    invalid_parameter_noinfo();
    return 0x7FFFFFFFi64;
  }
  return result;
}


// --- Function: sub_14000A1E4 ---
__int64 __fastcall sub_14000A1E4(__int64 a1, unsigned __int8 **a2, unsigned int a3, unsigned __int8 a4)
{
  unsigned __int8 *v4; // r12
  unsigned int v5; // ebp
  int v6; // er15
  unsigned __int8 *v9; // rcx
  unsigned int v10; // esi
  unsigned int v11; // er14
  int v12; // edi
  int v13; // eax
  unsigned __int8 *v14; // rcx
  char v15; // dl
  unsigned __int8 *v16; // r8
  int v17; // eax
  int v18; // eax
  unsigned int v19; // er9
  unsigned int v20; // ecx
  unsigned __int8 *v21; // r8
  unsigned int v22; // edx
  BOOL v23; // ecx
  bool v24; // cf
  bool v25; // zf
  unsigned __int8 *v26; // rax
  int v28; // eax
  int v29; // ecx
  int v30; // edi
  unsigned __int8 *v31; // rdx
  unsigned __int8 *v32; // rax

  v4 = *a2;
  v5 = a3;
  v6 = a4;
  if ( !*a2 )
  {
    *errno() = 22;
    invalid_parameter_noinfo();
    goto LABEL_6;
  }
  if ( a3 && a3 - 2 > 0x22 )
  {
    *(_BYTE *)(a1 + 48) = 1;
    *(_DWORD *)(a1 + 44) = 22;
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, a1);
LABEL_6:
    v9 = a2[1];
    if ( v9 )
      *(_QWORD *)v9 = *a2;
    return 0i64;
  }
  v10 = *v4;
  v11 = 0;
  *a2 = v4 + 1;
  if ( !*(_BYTE *)(a1 + 40) )
    sub_140009B80(a1);
  while ( (unsigned int)sub_14000A4D4(v10, 8i64, a1 + 24) )
    v10 = *(*a2)++;
  v12 = v6 | 2;
  if ( (_BYTE)v10 != 45 )
    v12 = v6;
  if ( (((_BYTE)v10 - 43) & 0xFD) == 0 )
    LOBYTE(v10) = *(*a2)++;
  if ( (v5 & 0xFFFFFFEF) == 0 )
  {
    if ( (unsigned __int8)(v10 - 48) > 9u )
    {
      if ( (unsigned __int8)(v10 - 97) > 0x19u )
      {
        if ( (unsigned __int8)(v10 - 65) > 0x19u )
          goto LABEL_31;
        v13 = (char)v10 - 55;
      }
      else
      {
        v13 = (char)v10 - 87;
      }
    }
    else
    {
      v13 = (char)v10 - 48;
    }
    if ( !v13 )
    {
      v14 = *a2;
      v15 = **a2;
      v16 = *a2 + 1;
      *a2 = v16;
      if ( ((v15 - 88) & 0xDF) != 0 )
      {
        *a2 = v14;
        v17 = 8;
        if ( v5 )
          v17 = v5;
        v5 = v17;
        if ( v15 && *v14 != v15 )
        {
          *errno() = 22;
          invalid_parameter_noinfo();
        }
        goto LABEL_35;
      }
      LOBYTE(v10) = *v16;
      *a2 = v16 + 1;
      v18 = 16;
      goto LABEL_32;
    }
LABEL_31:
    v18 = 10;
LABEL_32:
    if ( v5 )
      v18 = v5;
    v5 = v18;
  }
LABEL_35:
  v19 = 0xFFFFFFFF / v5;
  while ( 1 )
  {
    if ( (unsigned __int8)(v10 - 48) > 9u )
    {
      if ( (unsigned __int8)(v10 - 97) > 0x19u )
        v20 = (unsigned __int8)(v10 - 65) > 0x19u ? -1 : (char)v10 - 55;
      else
        v20 = (char)v10 - 87;
    }
    else
    {
      v20 = (char)v10 - 48;
    }
    v21 = *a2;
    if ( v20 >= v5 )
      break;
    LOBYTE(v10) = *v21;
    v22 = v5 * v11 + v20;
    v23 = v22 < v5 * v11;
    v24 = v11 < v19;
    v25 = v11 == v19;
    v11 = v22;
    *a2 = v21 + 1;
    v12 |= (4 * (!v24 && !v25 || v23)) | 8;
  }
  *a2 = v21 - 1;
  if ( (_BYTE)v10 && *(v21 - 1) != (_BYTE)v10 )
  {
    *errno() = 22;
    invalid_parameter_noinfo();
  }
  if ( (v12 & 8) == 0 )
  {
    v26 = a2[1];
    *a2 = v4;
    if ( v26 )
      *(_QWORD *)v26 = v4;
    return 0i64;
  }
  if ( (v12 & 4) != 0 )
  {
    v28 = 1;
    v29 = v12;
    goto LABEL_60;
  }
  if ( (v12 & 1) == 0 )
  {
    if ( (v12 & 2) == 0 )
      goto LABEL_71;
    goto LABEL_70;
  }
  if ( (v12 & 2) == 0 )
  {
    if ( v11 <= 0x7FFFFFFF )
    {
LABEL_71:
      v32 = a2[1];
      if ( v32 )
        *(_QWORD *)v32 = *a2;
      return v11;
    }
    goto LABEL_59;
  }
  if ( v11 <= 0x80000000 )
  {
LABEL_70:
    v11 = -v11;
    goto LABEL_71;
  }
LABEL_59:
  v29 = 1;
  v28 = v12;
LABEL_60:
  v30 = v12 & 2;
  *(_BYTE *)(a1 + 48) = 1;
  *(_DWORD *)(a1 + 44) = 34;
  if ( (v29 & v28) == 0 )
  {
    v11 = -1;
    goto LABEL_71;
  }
  v31 = a2[1];
  if ( v30 )
  {
    if ( v31 )
      *(_QWORD *)v31 = *a2;
    return 0x80000000i64;
  }
  else
  {
    if ( v31 )
      *(_QWORD *)v31 = *a2;
    return 0x7FFFFFFFi64;
  }
}


// --- Function: sub_14000A4D4 ---
__int64 __fastcall sub_14000A4D4(unsigned int a1, __int16 a2, __int64 *a3)
{
  __int64 v3; // rdi
  unsigned int v4; // ebx
  unsigned int v6; // ebp
  const unsigned __int16 *v7; // rax
  __int64 v9; // rax

  v3 = (int)a1;
  v4 = 0;
  v6 = a1 + 1;
  if ( a3 )
  {
    v9 = *a3;
    if ( v6 > 0x100 )
    {
      if ( *(int *)(v9 + 8) <= 1 )
        return 0i64;
      else
        return sub_14000EC44(a1);
    }
    else
    {
      return (unsigned __int16)(a2 & *(_WORD *)(*(_QWORD *)v9 + 2i64 * (int)a1));
    }
  }
  else
  {
    v7 = _pctype_func();
    if ( v6 <= 0x100 )
      return (unsigned __int16)(a2 & v7[v3]);
    return v4;
  }
}


// --- Function: sub_14000A54C ---
__int64 __fastcall sub_14000A54C(unsigned __int8 *a1)
{
  unsigned int v1; // edi
  int v2; // ebx
  int v3; // ebx
  unsigned __int8 *v5[2]; // [rsp+20h] [rbp-50h] BYREF
  __int64 v6[2]; // [rsp+30h] [rbp-40h] BYREF
  char v7; // [rsp+40h] [rbp-30h]
  __int128 v8; // [rsp+48h] [rbp-28h]
  char v9; // [rsp+58h] [rbp-18h]
  int v10; // [rsp+5Ch] [rbp-14h]
  char v11; // [rsp+60h] [rbp-10h]
  int v12; // [rsp+64h] [rbp-Ch]
  char v13; // [rsp+68h] [rbp-8h]

  v6[0] = 0i64;
  v7 = 0;
  v9 = 0;
  v11 = 0;
  v13 = 0;
  if ( !dword_1400263D0 )
  {
    v9 = 1;
    v8 = *(_OWORD *)&off_140025348;
  }
  v5[1] = 0i64;
  v5[0] = a1;
  v1 = sub_14000A1E4((__int64)v6, v5, 0xAu, 1u);
  if ( v9 == 2 )
    *(_DWORD *)(v6[0] + 936) &= ~2u;
  if ( v11 )
  {
    v2 = v10;
    *(_DWORD *)(sub_140008320((__int64)v6) + 32) = v2;
  }
  if ( v13 )
  {
    v3 = v12;
    *(_DWORD *)(sub_140008320((__int64)v6) + 36) = v3;
  }
  return v1;
}


// --- Function: sub_14000A5FC ---
__int64 __fastcall sub_14000A5FC(int a1, __int64 a2)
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


// --- Function: sub_14000A780 ---
__int64 sub_14000A780()
{
  return (unsigned int)dword_140026254;
}


// --- Function: sub_14000A788 ---
void __fastcall sub_14000A788(int a1)
{
  dword_140026254 = a1;
}


// --- Function: sub_14000A790 ---
bool sub_14000A790()
{
  return __ROR8__(_security_cookie ^ qword_140026258, _security_cookie & 0x3F) != 0i64;
}


// --- Function: sub_14000A7B0 ---
void __fastcall sub_14000A7B0(__int64 a1)
{
  qword_140026258 = a1;
}


// --- Function: sub_14000A7B8 ---
__int64 __fastcall sub_14000A7B8(__int64 a1)
{
  if ( __ROR8__(_security_cookie ^ qword_140026258, _security_cookie & 0x3F) )
    return j__guard_dispatch_icall_nop(a1);
  else
    return 0i64;
}


// --- Function: sub_14000A81C ---
char __fastcall sub_14000A81C(char *a1, char **a2, char *a3, _QWORD *a4, _QWORD *a5)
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
      if ( (unsigned int)sub_140010570(v11) )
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
        if ( (unsigned int)sub_140010570(*a1) )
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


// --- Function: sub_14000A9E4 ---
void *__fastcall sub_14000A9E4(unsigned __int64 a1, unsigned __int64 a2, unsigned __int64 a3)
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
  sub_14000C194(0i64);
  return v4;
}


// --- Function: sub_14000ABCC ---
__int64 sub_14000ABCC()
{
  unsigned int v0; // edi
  char *v2; // rax
  char *v3; // rbx
  void *v4; // rax

  v0 = 0;
  if ( Block )
    return 0i64;
  _acrt_initialize_multibyte();
  v2 = (char *)sub_1400106F4();
  v3 = v2;
  if ( v2 )
  {
    v4 = (void *)sub_14000AC40(v2);
    if ( v4 )
    {
      qword_140026380 = v4;
      Block = v4;
    }
    else
    {
      v0 = -1;
    }
    sub_14000C194(0i64);
    sub_14000C194(v3);
    return v0;
  }
  else
  {
    sub_14000C194(0i64);
    return 0xFFFFFFFFi64;
  }
}


// --- Function: sub_14000AC40 ---
void *__fastcall sub_14000AC40(char *Source)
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
          sub_14000C194(0i64);
          goto LABEL_9;
        }
        if ( strcpy_s(v13, v12, Source) )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        *v10++ = v14;
        sub_14000C194(0i64);
      }
      Source += v12;
    }
    sub_14000C194(0i64);
    return v8;
  }
  else
  {
LABEL_9:
    sub_14000C194(0i64);
    return 0i64;
  }
}


// --- Function: sub_14000AD94 ---
__int64 sub_14000AD94()
{
  __int64 *v0; // rdi
  __int64 result; // rax
  int v2; // eax
  int v3; // esi
  void *v4; // rax
  void *v5; // rbx
  int v6; // eax
  void *v7; // rcx

  v0 = (__int64 *)qword_140026370;
  if ( !qword_140026370 )
    return 0xFFFFFFFFi64;
  while ( 1 )
  {
    result = *v0;
    if ( !*v0 )
      return result;
    v2 = sub_140010614(0, 0, result, -1, 0, 0, 0i64, 0i64);
    v3 = v2;
    if ( !v2 )
      return 0xFFFFFFFFi64;
    v4 = calloc_base(v2, 1ui64);
    v5 = v4;
    if ( !v4 )
    {
      v7 = 0i64;
LABEL_10:
      sub_14000C194(v7);
      return 0xFFFFFFFFi64;
    }
    v6 = sub_140010614(0, 0, *v0, -1, (_DWORD)v4, v3, 0i64, 0i64);
    v7 = v5;
    if ( !v6 )
      goto LABEL_10;
    sub_140010C44(v5);
    sub_14000C194(0i64);
    ++v0;
  }
}


// --- Function: sub_14000AE74 ---
__int64 __fastcall sub_14000AE74(void **a1)
{
  LPVOID v1; // rcx
  __int64 result; // rax

  v1 = *a1;
  if ( v1 != qword_140026380 )
    return unknown_libname_12(v1);
  return result;
}


// --- Function: sub_14000AE90 ---
__int64 __fastcall sub_14000AE90(void **a1)
{
  LPVOID v1; // rcx
  __int64 result; // rax

  v1 = *a1;
  if ( v1 != qword_140026378 )
    return unknown_libname_12(v1);
  return result;
}


// --- Function: sub_14000AEE8 ---
__int64 sub_14000AEE8()
{
  sub_14000AE74(&Block);
  sub_14000AE90((void **)&qword_140026370);
  unknown_libname_12(qword_140026380);
  return unknown_libname_12(qword_140026378);
}


// --- Function: sub_14000AF7C ---
// attributes: thunk
__int64 sub_14000AF7C()
{
  return sub_14000ABCC();
}


// --- Function: sub_14000AF84 ---
__int64 __fastcall sub_14000AF84(__int64 *a1, __int64 *a2)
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


// --- Function: sub_14000AFC8 ---
__int64 __fastcall sub_14000AFC8(_QWORD *a1, _QWORD *a2)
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


// --- Function: sub_14000B048 ---
int *__fastcall sub_14000B048(int **a1)
{
  int v2; // ecx
  _onexit_table_t *v3; // rcx
  int *result; // rax

  if ( byte_140026398 )
    return result;
  _InterlockedExchange(&dword_140026388, 1);
  v2 = **a1;
  if ( !v2 )
  {
    if ( qword_140026390 != _security_cookie )
      j__guard_dispatch_icall_nop(0i64);
    v3 = &stru_1400263E0;
    goto LABEL_8;
  }
  if ( v2 == 1 )
  {
    v3 = (_onexit_table_t *)&unk_1400263F8;
LABEL_8:
    sub_14000B848(v3);
  }
  if ( !**a1 )
    sub_14000AF84(&qword_14001A358, &qword_14001A378);
  sub_14000AF84(&qword_14001A380, &qword_14001A388);
  result = a1[1];
  if ( !*result )
  {
    byte_140026398 = 1;
    result = a1[2];
    *(_BYTE *)result = 1;
  }
  return result;
}


// --- Function: sub_14000B114 ---
__int64 __fastcall sub_14000B114(UINT uExitCode, int a2, int a3)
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
          sub_14000B234(uExitCode);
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
    sub_14000B1DC(uExitCode);
  return result;
}


// --- Function: sub_14000B1DC ---
void __fastcall __noreturn sub_14000B1DC(UINT uExitCode)
{
  HANDLE CurrentProcess; // rax

  if ( (unsigned __int8)sub_14000B210() )
  {
    CurrentProcess = GetCurrentProcess();
    TerminateProcess(CurrentProcess, uExitCode);
  }
  sub_14000B234(uExitCode);
  ExitProcess(uExitCode);
}


// --- Function: sub_14000B210 ---
bool sub_14000B210()
{
  return (unsigned int)sub_140010D38() != 1 && (unsigned __int8)sub_140010D04() == 0;
}


// --- Function: sub_14000B234 ---
int __fastcall sub_14000B234(unsigned int a1)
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


// --- Function: sub_14000B2A4 ---
void __fastcall sub_14000B2A4(__int64 a1)
{
  qword_140026390 = a1;
}


// --- Function: sub_14000B2D8 ---
__int64 __fastcall sub_14000B2D8(__int64 a1)
{
  int v2; // ecx
  __int64 result; // rax

  if ( qword_140026390 != _security_cookie )
    sub_14000BA74(a1, a1);
  v2 = _security_cookie & 0x3F;
  result = (unsigned int)(64 - v2);
  qword_140026390 = _security_cookie ^ __ROR8__(a1, 64 - (unsigned __int8)v2);
  return result;
}


// --- Function: sub_14000B318 ---
__int64 __fastcall sub_14000B318(UINT a1)
{
  return sub_14000B114(a1, 0, 0);
}


// --- Function: sub_14000B38C ---
int *sub_14000B38C()
{
  return &dword_1400263A8;
}


// --- Function: sub_14000B394 ---
LPVOID *sub_14000B394()
{
  return &qword_1400263B0;
}


// --- Function: sub_14000B4B4 ---
__int64 sub_14000B4B4()
{
  return (unsigned int)dword_1400263D4;
}


// --- Function: sub_14000B4E8 ---
void *sub_14000B4E8()
{
  return &unk_1400263D8;
}


// --- Function: sub_14000B568 ---
__int64 __fastcall sub_14000B568(_QWORD **a1)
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
    if ( v9 >= v7 && (v10 = (char *)recalloc_base(v4, v9, 8ui64), sub_14000C194(0i64), v10)
      || (v9 = v7 + 4, v10 = (char *)recalloc_base(v4, v7 + 4, 8ui64), sub_14000C194(0i64), v10) )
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


// --- Function: sub_14000B718 ---
__int64 __fastcall sub_14000B718(_QWORD **a1)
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
      sub_14000C194(v5);
      v4 = _security_cookie;
    }
    *(_QWORD *)**a1 = v4;
    *(_QWORD *)(**a1 + 8i64) = v4;
    *(_QWORD *)(**a1 + 16i64) = v4;
  }
  return 0i64;
}


// --- Function: sub_14000B838 ---
int __fastcall sub_14000B838(_onexit_t Function)
{
  return register_onexit_function(&stru_1400263E0, Function);
}


// --- Function: sub_14000B848 ---
__int64 __fastcall sub_14000B848(__int64 a1)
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


// --- Function: sub_14000B88C ---
__int64 __fastcall sub_14000B88C(uintptr_t *a1)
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


// --- Function: sub_14000B944 ---
char sub_14000B944()
{
  __int64 v0; // rbx

  v0 = _security_cookie;
  sub_14000BE50(_security_cookie);
  sub_140011A94(v0);
  _acrt_initialize_signal_handlers(v0);
  sub_14000A7B0(v0);
  sub_14000B2A4(v0);
  return 1;
}


// --- Function: sub_14000B984 ---
__vcrt_bool sub_14000B984()
{
  return _vcrt_uninitialize(0);
}


// --- Function: sub_14000BA28 ---
__int64 sub_14000BA28()
{
  return sub_1400119B8(&off_14001B790, &unk_14001B890);
}


// --- Function: sub_14000BA74 ---
void __noreturn sub_14000BA74()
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


// --- Function: sub_14000BC3C ---
__int64 __fastcall sub_14000BC3C(__int64 a1)
{
  __int64 v1; // rsi
  __int64 v3; // rax
  DWORD v4; // ecx
  DWORD dwErrCode; // [rsp+30h] [rbp+8h] BYREF

  v1 = *(_QWORD *)a1;
  if ( !*(_QWORD *)a1 )
  {
    dwErrCode = GetLastError();
    if ( !*(_BYTE *)(a1 + 16) )
    {
      *(_QWORD *)(a1 + 8) = 0i64;
      *(_BYTE *)(a1 + 16) = 1;
    }
    v3 = sub_14000EAF4(&dwErrCode);
    v4 = dwErrCode;
    v1 = v3;
    *(_QWORD *)a1 = v3;
    SetLastError(v4);
  }
  return v1;
}


// --- Function: sub_14000BCA8 ---
__int64 __fastcall sub_14000BCA8(__int64 a1, __int64 a2)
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


// --- Function: sub_14000BE50 ---
void __fastcall sub_14000BE50(__int64 a1)
{
  qword_140026410 = a1;
}


// --- Function: sub_14000BE58 ---
__int64 __fastcall sub_14000BE58(wchar_t *a1, wchar_t *a2, wchar_t *a3, unsigned int a4, uintptr_t a5)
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
  if ( !dword_1400263D0 )
  {
    v11 = 1;
    v10 = *(_OWORD *)&off_140025348;
  }
  result = sub_14000BEF4(a1, a2, a3, a4, a5, (__int64)v8);
  if ( v11 == 2 )
  {
    result = v8[0];
    *(_DWORD *)(v8[0] + 936) &= ~2u;
  }
  if ( v13 )
  {
    v6 = v12;
    result = sub_140008320((__int64)v8);
    *(_DWORD *)(result + 32) = v6;
  }
  if ( v15 )
  {
    v7 = v14;
    result = sub_140008320((__int64)v8);
    *(_DWORD *)(result + 36) = v7;
  }
  return result;
}


// --- Function: sub_14000BEF4 ---
__int64 __fastcall sub_14000BEF4(
        wchar_t *Expression,
        wchar_t *FunctionName,
        wchar_t *FileName,
        unsigned int LineNo,
        uintptr_t Reserved,
        __int64 a6)
{
  __int64 v10; // rax

  v10 = sub_14000BC3C(a6);
  if ( (!v10 || !*(_QWORD *)(v10 + 952))
    && !__ROR8__(_security_cookie ^ *(_QWORD *)sub_14000BCA8((__int64)&qword_140026410, a6), _security_cookie & 0x3F) )
  {
    invoke_watson(Expression, FunctionName, FileName, LineNo, Reserved);
  }
  return j__guard_dispatch_icall_nop(Expression);
}


// --- Function: sub_14000C070 ---
struct __acrt_ptd *__fastcall sub_14000C070(unsigned int a1)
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
    v3 = (unsigned int *)&unk_140025194;
  *v3 = a1;
  v4 = _acrt_errno_from_os_error(a1);
  result = internal_getptd_noexit();
  v6 = &unk_140025190;
  if ( result )
    v6 = (_DWORD *)((char *)result + 32);
  *v6 = v4;
  return result;
}


// --- Function: sub_14000C0B8 ---
__int64 __fastcall sub_14000C0B8(__int64 a1, __int64 a2)
{
  __int64 result; // rax

  *(_BYTE *)(a2 + 56) = 1;
  *(_DWORD *)(a2 + 52) = a1;
  result = _acrt_errno_from_os_error(a1);
  *(_DWORD *)(a2 + 44) = result;
  *(_BYTE *)(a2 + 48) = 1;
  return result;
}


// --- Function: sub_14000C194 ---
void __fastcall sub_14000C194(LPVOID lpMem)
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


// --- Function: sub_14000C3E4 ---
__int64 sub_14000C3E4()
{
  __int64 v0; // rcx

  if ( try_get_function(0i64, "AreFileApisANSI", &unk_14001BF58, &unk_14001BF5C) )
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


// --- Function: sub_14000C5A4 ---
int __fastcall sub_14000C5A4(__int64 a1, DWORD a2, const WCHAR *a3, int a4, WCHAR *lpDestStr, int cchDest)
{
  LCID v11; // eax

  if ( try_get_function(17i64, "LCMapStringEx", &unk_14001BF90, "LCMapStringEx") )
    return j__guard_dispatch_icall_nop(a1);
  v11 = sub_14000C690(a1, 0i64);
  return LCMapStringW(v11, a2, a3, a4, lpDestStr, cchDest);
}


// --- Function: sub_14000C690 ---
__int64 __fastcall sub_14000C690(__int64 a1)
{
  if ( try_get_function(19i64, "LocaleNameToLCID", &unk_14001BFA8, "LocaleNameToLCID") )
    return j__guard_dispatch_icall_nop(a1);
  else
    return sub_140011E28(a1);
}


// --- Function: sub_14000C6F0 ---
char sub_14000C6F0()
{
  memset64(&qword_1400264D0, _security_cookie, 0x1Fui64);
  return 1;
}


// --- Function: sub_14000C758 ---
__int64 sub_14000C758()
{
  int i; // ebx
  __int64 v1; // rcx
  unsigned int v3; // [rsp+20h] [rbp-18h]

  v3 = 0;
  sub_140010C94(8i64);
  for ( i = 3; i != dword_140026240; ++i )
  {
    v1 = *((_QWORD *)lpMem + i);
    if ( v1 )
    {
      if ( (*(_DWORD *)(v1 + 20) & 0x2000) != 0 && (unsigned int)sub_140011FF0(*((_QWORD *)lpMem + i)) != -1 )
        ++v3;
      DeleteCriticalSection((LPCRITICAL_SECTION)(*((_QWORD *)lpMem + i) + 48i64));
      sub_14000C194(*((LPVOID *)lpMem + i));
      *((_QWORD *)lpMem + i) = 0i64;
    }
  }
  sub_140010CE8(8i64);
  return v3;
}


// --- Function: sub_14000C80C ---
void __fastcall sub_14000C80C(__int64 a1, __int64 *a2, __int64 **a3, __int64 *a4)
{
  __int64 *v6; // rdx
  __int64 v7; // rcx
  int v8; // ecx

  sub_1400072E0(*a2);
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
          if ( (unsigned int)sub_14000CA78(**a3, v6) == -1 )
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
  sub_1400072EC(*a4);
}


// --- Function: sub_14000C8A8 ---
__int64 __fastcall sub_14000C8A8(__int64 a1, unsigned int *a2, __int64 **a3, unsigned int *a4)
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
  sub_140010C94(*a2);
  v6 = (__int64 *)lpMem;
  v7 = (__int64 *)((char *)lpMem + 8 * dword_140026240);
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
          sub_14000C80C((__int64)&v18, v16, v17, &v15);
        }
        else
        {
          ++*(_DWORD *)*a3;
        }
      }
    }
    ++v6;
  }
  return sub_140010CE8(*a4);
}


// --- Function: sub_14000C9EC ---
__int64 __fastcall sub_14000C9EC(__int64 a1, __int64 a2)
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
      v7 = sub_14000E390(a1);
      if ( v5 != (unsigned int)sub_1400129B0(v7, v6, (unsigned int)v5, a2) )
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


// --- Function: sub_14000CA78 ---
__int64 __fastcall sub_14000CA78(__int64 a1)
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
  if ( !dword_1400263D0 )
  {
    v10 = 1;
    v9 = *(_OWORD *)&off_140025348;
  }
  if ( a1 )
  {
    if ( (unsigned int)sub_14000C9EC(a1, (__int64)v7)
      || (*(_DWORD *)(a1 + 20) & 0x800) != 0 && (v3 = sub_14000E390(a1), commit(v3)) )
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
    *(_DWORD *)(sub_140008320((__int64)v7) + 32) = v4;
  }
  if ( v14 )
  {
    v5 = v13;
    *(_DWORD *)(sub_140008320((__int64)v7) + 36) = v5;
  }
  return v2;
}


// --- Function: sub_14000CB54 ---
__int64 __fastcall sub_14000CB54(__int64 a1)
{
  __int64 result; // rax

  result = *(_DWORD *)(a1 + 20) >> 13;
  if ( (*(_DWORD *)(a1 + 20) & 0x2000) != 0 )
  {
    result = *(_DWORD *)(a1 + 20) >> 6;
    if ( (*(_DWORD *)(a1 + 20) & 0x40) != 0 )
    {
      sub_14000C194(*(LPVOID *)(a1 + 8));
      _InterlockedAnd((volatile signed __int32 *)(a1 + 20), 0xFFFFFEBF);
      result = 0i64;
      *(_QWORD *)(a1 + 8) = 0i64;
      *(_QWORD *)a1 = 0i64;
      *(_DWORD *)(a1 + 16) = 0;
    }
  }
  return result;
}


// --- Function: sub_14000CC88 ---
__int64 sub_14000CC88()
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
    v4 = qword_1400265D0[(__int64)v0 >> 6];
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


// --- Function: sub_14000D194 ---
__int64 __fastcall sub_14000D194(__int64 a1, __int64 *a2)
{
  __int64 result; // rax

  result = qword_1400269F8;
  if ( *a2 != qword_1400269F8 )
  {
    result = *(unsigned int *)(a1 + 936);
    if ( ((unsigned int)result & dword_140025940) == 0 )
    {
      result = _acrt_update_thread_locale_data();
      *a2 = result;
    }
  }
  return result;
}


// --- Function: sub_14000D1C8 ---
__int64 __fastcall sub_14000D1C8(__int64 a1, __int64 *a2, __int64 a3)
{
  __int64 result; // rax

  result = qword_1400269F8[a3];
  if ( *a2 != result )
  {
    result = *(unsigned int *)(a1 + 936);
    if ( ((unsigned int)result & dword_140025940) == 0 )
    {
      result = _acrt_update_thread_locale_data();
      *a2 = result;
    }
  }
  return result;
}


// --- Function: sub_14000D200 ---
__int64 __fastcall sub_14000D200(__int64 a1, __int64 *a2)
{
  __int64 result; // rax

  result = (__int64)qword_140026A10;
  if ( (struct __crt_multibyte_data *)*a2 != qword_140026A10 )
  {
    result = *(unsigned int *)(a1 + 936);
    if ( ((unsigned int)result & dword_140025940) == 0 )
    {
      result = sub_140010220();
      *a2 = result;
    }
  }
  return result;
}


// --- Function: sub_14000D234 ---
__int64 __fastcall sub_14000D234(__int64 a1, __int64 *a2, __int64 a3)
{
  __int64 result; // rax

  result = (__int64)*(&qword_140026A10 + a3);
  if ( *a2 != result )
  {
    result = *(unsigned int *)(a1 + 936);
    if ( ((unsigned int)result & dword_140025940) == 0 )
    {
      result = sub_140010220();
      *a2 = result;
    }
  }
  return result;
}


// --- Function: sub_14000D26C ---
__int64 __fastcall sub_14000D26C(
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
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, a10);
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
        sub_140009B80(a10);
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
      if ( !(unsigned __int8)sub_14000DC68(a1, v19, (unsigned __int16)a2, a9) )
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
      sub_1400186F0(v17, a2, (unsigned int)v10);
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
  result = sub_14000D604((_DWORD)a1, a2, a3, a4, a5, v10, 0, a8, a9, a10);
  if ( (_DWORD)result )
  {
    *v11 = 0;
    return result;
  }
  v14 = (_BYTE *)sub_1400184CC(v11, 101i64);
  if ( v14 )
  {
    *v14 = 32 * (a7 ^ 1) + 80;
    v14[3] = 0;
  }
  return 0i64;
}


// --- Function: sub_14000D604 ---
__int64 __fastcall sub_14000D604(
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

  v12 = sub_14001345C(*a1, a6 + 1, 1, (int)v19, a4, a5);
  v13 = v19[0] == 45;
  v14 = (int)a6 > 0;
  v15 = a3 - v14 - v13;
  if ( a3 == -1 )
    v15 = -1;
  result = sub_140012EA8((int)a2 + v13 + v14, v15, a6 + 1, (unsigned int)v19, v12, a9, a10);
  if ( (_DWORD)result )
  {
    *a2 = 0;
  }
  else
  {
    LOBYTE(v17) = a7;
    LOBYTE(v18) = 0;
    return sub_14000D700(a2, a3, a6, v17, a8, v19, v18, a10);
  }
  return result;
}


// --- Function: sub_14000D700 ---
__int64 __fastcall sub_14000D700(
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
        sub_140018AB0(v14 + 1, v14, v15 + 1);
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
        sub_140009B80(a8);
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
      sub_140018AB0(v19, v17 + 3, 3i64);
    return 0i64;
  }
  else
  {
    *(_BYTE *)(a8 + 48) = 1;
    *(_DWORD *)(a8 + 44) = 34;
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, a8);
    return 34i64;
  }
}


// --- Function: sub_14000D8E4 ---
__int64 __fastcall sub_14000D8E4(__int64 *a1, _BYTE *a2, __int64 a3, char *a4, rsize_t a5, int a6, int a7, __int64 a8)
{
  __int64 v10; // rcx
  int v11; // eax
  BOOL v12; // er9
  int v13; // edx
  __int64 result; // rax
  __int128 v15; // [rsp+40h] [rbp-18h] BYREF

  v10 = *a1;
  v15 = 0i64;
  v11 = sub_14001345C(v10, a6, 0, (int)&v15, a4, a5);
  v12 = v15 == 45;
  v13 = a3 - v12;
  if ( a3 == -1 )
    v13 = -1;
  result = sub_140012EA8(v12 + (int)a2, v13, a6 + DWORD1(v15), (unsigned int)&v15, v11, a7, a8);
  if ( !(_DWORD)result )
    return sub_14000D9BC((_DWORD)a2, a3, a6, (unsigned int)&v15, 0, a8);
  *a2 = 0;
  return result;
}


// --- Function: sub_14000D9BC ---
__int64 __fastcall sub_14000D9BC(_BYTE *a1, __int64 a2, int a3, __int64 a4, char a5, __int64 a6)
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
      sub_140018AB0(a1 + 1, a1, v14 + 1);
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
    sub_140018AB0(v15 + 1, v15, v17 + 1);
    if ( !*(_BYTE *)(a6 + 40) )
      sub_140009B80(a6);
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
      sub_140018AB0(&v16[v9], v16, v11 + 1);
      sub_1400186F0(v16, 48i64, v9);
    }
  }
  return 0i64;
}


// --- Function: sub_14000DB14 ---
__int64 __fastcall sub_14000DB14(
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
  v13 = sub_14001345C(v11, a6, 0, (int)&v21, a4, a5);
  v14 = (_DWORD)v21 == 45;
  v15 = a3 - v14;
  v16 = DWORD1(v21) - 1;
  v17 = &a2[v14];
  if ( a3 == -1i64 )
    v15 = -1;
  result = sub_140012EA8((_DWORD)v17, v15, a6, (unsigned int)&v21, v13, a9, a10);
  if ( (_DWORD)result )
  {
    *a2 = 0;
  }
  else
  {
    v19 = DWORD1(v21) - 1;
    if ( DWORD1(v21) - 1 < -4 || v19 >= a6 )
    {
      return sub_14000D700(a2, a3, a6, a7, a8, (__int64)&v21, 1u, a10);
    }
    else
    {
      if ( v16 < v19 )
      {
        while ( *v17++ )
          ;
        *(v17 - 2) = 0;
      }
      return sub_14000D9BC(a2, a3, a6, (__int64)&v21, 1, a10);
    }
  }
  return result;
}


// --- Function: sub_14000DC68 ---
char __fastcall sub_14000DC68(unsigned __int64 *a1, __int64 a2, __int16 a3, int a4)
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


// --- Function: sub_14000DD80 ---
__int64 __fastcall sub_14000DD80(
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
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, a10);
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
          return sub_14000D604(a1, v11, a3, a4, a5, a7, v13, v19, v20, a10);
        case 'F':
          return sub_14000D8E4(a1, v11, a3, a4, a5, a7, v20, a10);
        case 'G':
          return sub_14000DB14(a1, v11, a3, a4, a5, a7, v13, v19, v20, a10);
      }
      if ( a6 != 97 )
      {
        if ( a6 != 101 )
        {
          if ( a6 != 102 )
            return sub_14000DB14(a1, v11, a3, a4, a5, a7, v13, v19, v20, a10);
          return sub_14000D8E4(a1, v11, a3, a4, a5, a7, v20, a10);
        }
        return sub_14000D604(a1, v11, a3, a4, a5, a7, v13, v19, v20, a10);
      }
    }
    return sub_14000D26C(a1, (__int64)v11, a3, (int)a4, a5, a7, v13, v19, v20, a10);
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
    while ( *((_BYTE *)*(&off_14001BFF0 + 2 * !v13 + v16) + v18) );
    if ( strcpy_s(v11, v10, (const char *)*(&off_14001BFF0 + 2 * !v13 + v16 + (v10 <= v18))) )
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    return 0;
  }
  else
  {
    *v11 = 0;
  }
  return v15;
}


// --- Function: sub_14000E068 ---
__int64 __fastcall sub_14000E068(int *a1, _BYTE *a2, unsigned __int64 a3, unsigned __int16 a4, __int64 a5)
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
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, v9);
    return v10;
  }
  if ( !*(_BYTE *)(a5 + 40) )
  {
    sub_140009B80(a5);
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
          sub_1400186F0(a2, 0i64, a3);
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
    v15 = sub_140010614(v12, 0, (unsigned int)&v17, 1, (_DWORD)a2, a3, 0i64, (__int64)&v16);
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
        sub_1400186F0(a2, 0i64, a3);
      goto LABEL_38;
    }
LABEL_23:
    result = 42i64;
    *(_DWORD *)(v9 + 44) = 42;
    *(_BYTE *)(v9 + 48) = 1;
    return result;
  }
  v16 = 0i64;
  v13 = sub_140014788(a2, a4, &v16, v9);
  if ( a1 )
    *a1 = v13;
  if ( v13 <= 4 )
    return 0i64;
  if ( *(_BYTE *)(v9 + 48) )
    return *(unsigned int *)(v9 + 44);
  return v5;
}


// --- Function: sub_14000E218 ---
__int64 __fastcall sub_14000E218(_WORD *a1, unsigned __int8 *a2, unsigned __int64 a3, __int64 a4)
{
  __int64 v8; // rdx
  unsigned int v9; // er10
  __int64 result; // rax
  int v11; // er9

  if ( !a2 || !a3 )
  {
    qword_1400269D8 = 0i64;
    return 0i64;
  }
  if ( !*a2 )
  {
    if ( a1 )
      *a1 = 0;
    return 0i64;
  }
  if ( !*(_BYTE *)(a4 + 40) )
    sub_140009B80(a4);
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
      if ( (unsigned int)sub_140010584(v9, 9i64, a2) )
        return 1i64;
    }
    else
    {
      v11 = *(_DWORD *)(v8 + 8);
      if ( v11 > 1 && (int)a3 >= v11 && (unsigned int)sub_140010584(v9, 9i64, a2)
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
  result = sub_14001482C((_DWORD)a1, (_DWORD)a2, a3, (unsigned int)&qword_1400269D8, a4);
  if ( (int)result < 0 )
    return 0xFFFFFFFFi64;
  return result;
}


// --- Function: sub_14000E390 ---
__int64 __fastcall sub_14000E390(__int64 a1)
{
  if ( a1 )
    return *(unsigned int *)(a1 + 24);
  *errno() = 22;
  invalid_parameter_noinfo();
  return 0xFFFFFFFFi64;
}


// --- Function: sub_14000E3E8 ---
bool __fastcall sub_14000E3E8(FILE *a1)
{
  int v2; // eax

  if ( a1 == _acrt_iob_func(2u) )
    return 1;
  if ( a1 != _acrt_iob_func(1u) )
    return 0;
  v2 = sub_14000E390((__int64)a1);
  return isatty(v2) != 0;
}


// --- Function: sub_14000E434 ---
char __fastcall sub_14000E434(__int64 a1)
{
  LPVOID *v2; // rdi

  if ( !sub_14000E3E8((FILE *)a1) )
    return 0;
  if ( (FILE *)a1 == _acrt_iob_func(1u) )
  {
    v2 = &qword_1400269E8;
  }
  else
  {
    if ( (FILE *)a1 != _acrt_iob_func(2u) )
      return 0;
    v2 = &qword_1400269F0;
  }
  ++dword_140026250;
  if ( (*(_DWORD *)(a1 + 20) & 0x4C0) != 0 )
    return 0;
  _InterlockedOr((volatile signed __int32 *)(a1 + 20), 0x282u);
  if ( !*v2 )
  {
    *v2 = malloc_base(0x1000ui64);
    sub_14000C194(0i64);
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


// --- Function: sub_14000E4FC ---
__int64 __fastcall sub_14000E4FC(char a1, __int64 a2, __int64 a3)
{
  __int64 result; // rax

  if ( a1 )
  {
    result = *(_DWORD *)(a2 + 20) >> 9;
    if ( (*(_DWORD *)(a2 + 20) & 0x200) != 0 )
    {
      result = sub_14000C9EC(a2, a3);
      _InterlockedAnd((volatile signed __int32 *)(a2 + 20), 0xFFFFFD7F);
      *(_DWORD *)(a2 + 32) = 0;
      *(_QWORD *)(a2 + 8) = 0i64;
      *(_QWORD *)a2 = 0i64;
    }
  }
  return result;
}


// --- Function: sub_14000E988 ---
struct __acrt_ptd *sub_14000E988()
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
    sub_14000C194(v4);
    goto LABEL_14;
  }
  if ( !FlsSetValue(dwFlsIndex, v3) )
  {
    FlsSetValue(dwFlsIndex, 0i64);
    v4 = v2;
    goto LABEL_9;
  }
  construct_ptd_array(v2);
  sub_14000C194(0i64);
  return v2;
}


// --- Function: sub_14000EAF4 ---
char *__fastcall sub_14000EAF4(__int64 a1, __int64 a2)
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
        sub_14000C194(0i64);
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
    sub_14000C194(v8);
  }
  return (char *)v3;
}


// --- Function: sub_14000EC44 ---
__int64 __fastcall sub_14000EC44(int a1, int a2, struct __crt_locale_pointers *a3)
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


// --- Function: sub_14000ED60 ---
__int64 __fastcall sub_14000ED60(_BYTE *a1, __int64 a2, __int64 a3, unsigned int a4)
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
      sub_14000C194(*(LPVOID *)(a2 + 16));
      *(_BYTE *)(a2 + 40) = 0;
    }
    *(_QWORD *)(a2 + 16) = 0i64;
    *(_QWORD *)(a2 + 24) = 0i64;
    goto LABEL_5;
  }
  if ( *a1 )
  {
    v9 = sub_140010584(a4, 9i64, a1);
    v10 = v9;
    if ( v9 )
    {
      if ( (unsigned __int64)v9 > *(_QWORD *)(a2 + 24) )
      {
        if ( *(_BYTE *)(a2 + 40) )
        {
          sub_14000C194(*(LPVOID *)(a2 + 16));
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
      v14 = sub_140010584(a4, 9i64, a1);
      if ( v14 )
      {
        *(_QWORD *)(a2 + 32) = v14 - 1i64;
        return 0i64;
      }
    }
    LastError = GetLastError();
    sub_14000C070(LastError);
    return (unsigned int)*errno();
  }
  if ( *(_QWORD *)(a2 + 24) )
    goto LABEL_11;
  if ( *(_BYTE *)(a2 + 40) )
  {
    sub_14000C194(*(LPVOID *)(a2 + 16));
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


// --- Function: sub_14000EEDC ---
__int64 __fastcall sub_14000EEDC(_WORD *a1, __int64 a2, __int64 a3, int a4)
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
      sub_14000C194(*(LPVOID *)(a2 + 16));
      *(_BYTE *)(a2 + 40) = 0;
    }
    *(_QWORD *)(a2 + 16) = 0i64;
    *(_QWORD *)(a2 + 24) = 0i64;
    goto LABEL_5;
  }
  if ( *a1 )
  {
    v9 = sub_140010614(a4, 0, (_DWORD)a1, -1, 0, 0, 0i64, 0i64);
    v10 = v9;
    if ( v9 )
    {
      v12 = *(_QWORD *)(a2 + 24);
      if ( v9 > v12 )
      {
        if ( *(_BYTE *)(a2 + 40) )
        {
          sub_14000C194(*(LPVOID *)(a2 + 16));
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
      v14 = sub_140010614(a4, 0, v6, -1, *(_QWORD *)(a2 + 16), v12, 0i64, 0i64);
      if ( v14 )
      {
        *(_QWORD *)(a2 + 32) = v14 - 1i64;
        return 0i64;
      }
    }
    LastError = GetLastError();
    sub_14000C070(LastError);
    return (unsigned int)*errno();
  }
  if ( *(_QWORD *)(a2 + 24) )
    goto LABEL_11;
  if ( *(_BYTE *)(a2 + 40) )
  {
    sub_14000C194(*(LPVOID *)(a2 + 16));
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


// --- Function: sub_14000F068 ---
__int64 __fastcall sub_14000F068(unsigned __int8 **a1, _QWORD *a2)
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
      v6 = sub_140015260(v5, &v29);
      v7 = *v3;
      if ( v6 )
      {
        v8 = sub_14000F430(v7);
        if ( v8 )
        {
          v9 = (LPVOID *)lpMem[0];
          for ( i = (LPVOID *)lpMem[0]; i != lpMem[1]; ++i )
            sub_14000C194(*i);
          goto LABEL_24;
        }
      }
      else
      {
        v8 = sub_14000F2AC(v7, 0i64, 0i64, lpMem);
        if ( v8 )
        {
          v9 = (LPVOID *)lpMem[0];
          for ( j = (LPVOID *)lpMem[0]; j != lpMem[1]; ++j )
            sub_14000C194(*j);
LABEL_24:
          sub_14000C194(v9);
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
    v17 = sub_14000A9E4(((lpMem[1] - lpMem[0]) >> 3) + 1, v13, 1ui64);
    v18 = v17;
    if ( !v17 )
    {
      sub_14000C194(0i64);
      for ( k = v9; k != v12; ++k )
        sub_14000C194(*k);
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
        if ( (unsigned int)sub_1400150D0(v22, v30 + v20 - v22, v23, v25) )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        v20 = v31;
        *(LPVOID *)((char *)v21 + v29) = (LPVOID)v22;
        v22 += v25;
        ++v21;
      }
      while ( v21 != v12 );
    }
    *a2 = v18;
    sub_14000C194(0i64);
    for ( m = v9; m != v12; ++m )
      sub_14000C194(*m);
    sub_14000C194(v9);
    return 0i64;
  }
  else
  {
    *errno() = 22;
    invalid_parameter_noinfo();
    return 22i64;
  }
}


// --- Function: sub_14000F2AC ---
__int64 __fastcall sub_14000F2AC(__int64 a1, __int64 a2, __int64 a3, void **a4)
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
  if ( a3 && (unsigned int)sub_1400150D0(v13, v12, a2, a3) || (unsigned int)sub_1400150D0(&v14[a3], v12 - a3, a1, v10) )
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
        sub_14000C194(0i64);
        goto LABEL_17;
      }
      sub_14000C194(0i64);
    }
  }
  else
  {
    *a4 = calloc_base(4ui64, 8ui64);
    sub_14000C194(0i64);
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
  sub_14000C194(v14);
LABEL_18:
  sub_14000C194(0i64);
  return v6;
}


// --- Function: sub_14000F430 ---
__int64 __fastcall sub_14000F430(unsigned __int8 *Start, unsigned __int8 *a2, __int64 a3)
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
    return sub_14000F2AC((__int64)Start, 0i64, 0i64, (void **)a3);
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
  else if ( (unsigned int)sub_14000C3E4() )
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
  v12 = sub_14000ED60(Start, (__int64)v26, (__int64)v24, v11);
  v13 = (const WCHAR *)lpMem;
  if ( v12 )
    v13 = 0i64;
  FirstFile = FindFirstFileExW(v13, FindExInfoStandard, &FindFileData, FindExSearchNameMatch, 0i64, 0);
  if ( FirstFile == (HANDLE)-1i64 )
  {
    v15 = sub_14000F2AC((__int64)Start, 0i64, 0i64, (void **)a3);
    if ( v30 )
      sub_14000C194(lpMem);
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
    else if ( (unsigned int)sub_14000C3E4() )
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
    v18 = sub_14000EEDC(FindFileData.cFileName, (__int64)v35, (__int64)v24, v17);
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
          sub_14000C194(v36);
        goto LABEL_52;
      }
    }
    v22 = sub_14000F2AC((__int64)v20, (__int64)Start, v10, (void **)a3);
    if ( v22 )
      break;
    if ( v39 )
      sub_14000C194(v19);
    v10 = v25;
LABEL_52:
    if ( !FindNextFileW(FirstFile, &FindFileData) )
    {
      v23 = (__int64)(*(_QWORD *)(a3 + 8) - *(_QWORD *)a3) >> 3;
      if ( v16 != v23 )
        qsort((void *)(*(_QWORD *)a3 + 8 * v16), v23 - v16, 8ui64, CompareFunction);
      FindClose(FirstFile);
      if ( v30 )
        sub_14000C194(lpMem);
      return 0i64;
    }
  }
  if ( v39 )
    sub_14000C194(v19);
  FindClose(FirstFile);
  if ( v30 )
    sub_14000C194(lpMem);
  return v22;
}


// --- Function: sub_14000F780 ---
// attributes: thunk
__int64 __fastcall sub_14000F780(unsigned __int8 **a1, _QWORD *a2)
{
  return sub_14000F068(a1, a2);
}


// --- Function: sub_14000F788 ---
__int64 __fastcall sub_14000F788(_WORD *a1, __int64 a2, __int64 a3, int a4)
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
    v8 = sub_140010614(a4, 0, (_DWORD)a1, -1, 0, 0, 0i64, 0i64);
    if ( v8 )
    {
      v10 = *(_QWORD *)(a2 + 24);
      if ( v8 > v10 )
      {
        if ( *(_BYTE *)(a2 + 40) )
          *(_BYTE *)(a2 + 40) = 0;
        goto LABEL_10;
      }
      v11 = sub_140010614(a4, 0, v6, -1, *(_QWORD *)(a2 + 16), v10, 0i64, 0i64);
      if ( v11 )
      {
        *(_QWORD *)(a2 + 32) = v11 - 1i64;
        return 0i64;
      }
    }
    LastError = GetLastError();
    sub_14000C070(LastError);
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


// --- Function: sub_14000F8A4 ---
__int64 __fastcall sub_14000F8A4(HMODULE a1, __int64 a2, unsigned int a3)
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
    else if ( (unsigned int)sub_14000C3E4() )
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
    sub_14000F788(Filename, (__int64)v11, (__int64)v8, v7);
    return (unsigned int)v12;
  }
  else
  {
    LastError = GetLastError();
    sub_14000C070(LastError);
    return 0i64;
  }
}


// --- Function: sub_14000F9C8 ---
__int64 __fastcall sub_14000F9C8(__int64 a1, unsigned int *a2, volatile signed __int32 ****a3, unsigned int *a4)
{
  _OWORD *v6; // rax
  _OWORD *v7; // rcx
  __int64 v8; // r8
  __int64 v9; // r9
  _OWORD *v10; // rax
  _OWORD *v11; // rcx
  LPVOID *v12; // rcx

  sub_140010C94(*a2);
  v6 = (**a3)[17] + 6;
  v7 = (_OWORD *)qword_140026A00;
  if ( !qword_140026A00 )
    goto LABEL_7;
  if ( (**a3)[17] == (volatile signed __int32 *)-24i64 )
  {
    sub_1400186F0(qword_140026A00, 0i64, 257i64);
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
  v11 = (_OWORD *)qword_140026A08;
  if ( !qword_140026A08 )
  {
LABEL_13:
    *errno() = 22;
    invalid_parameter_noinfo();
    goto LABEL_14;
  }
  if ( (**a3)[17] == (volatile signed __int32 *)-281i64 )
  {
    sub_1400186F0(qword_140026A08, 0i64, 256i64);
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
    if ( *v12 != &unk_140025360 )
      sub_14000C194(*v12);
  }
  **a3[1] = (**a3)[17];
  _InterlockedIncrement((**a3)[17]);
  return sub_140010CE8(*a4);
}


// --- Function: sub_14000FC18 ---
char __fastcall sub_14000FC18(__int64 a1)
{
  __int64 v2; // rdx
  _WORD *v3; // rdi
  __int64 i; // rcx
  __int64 j; // rdi
  char *v6; // rcx
  __int64 v7; // rbx
  char *v8; // rcx
  char result; // al

  sub_1400186F0(a1 + 24, 0i64, 257i64);
  v2 = 0i64;
  v3 = (_WORD *)(a1 + 12);
  *(_QWORD *)(a1 + 4) = 0i64;
  *(_QWORD *)(a1 + 544) = 0i64;
  for ( i = 6i64; i; --i )
    *v3++ = 0;
  for ( j = 0i64; j < 257; ++j )
  {
    v6 = (char *)&unk_140025360 + j;
    v6[a1 - (_QWORD)&unk_140025378 + 48] = v6[24];
  }
  v7 = a1 - (_QWORD)&unk_140025479;
  do
  {
    v8 = (char *)&unk_140025360 + v2++;
    result = v8[281];
    v8[v7 + 562] = result;
  }
  while ( v2 < 256 );
  return result;
}


// --- Function: sub_14000FE98 ---
__int64 sub_14000FE98(int a1, char a2, ...)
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
    v33 = sub_14001023C(SystemCP, v6, 0i64, 128i64);
    if ( v33 == -1 )
    {
      *errno() = 22;
      sub_14000C194(v6);
      return 0xFFFFFFFFi64;
    }
    else
    {
      if ( !a2 )
        _acrt_set_locale_changed();
      if ( _InterlockedExchangeAdd(*((volatile signed __int32 **)v40 + 17), 0xFFFFFFFF) == 1 )
      {
        v34 = (void *)*((_QWORD *)v40 + 17);
        if ( v34 != &unk_140025360 )
          sub_14000C194(v34);
      }
      *v6 = 1;
      *((_QWORD *)v40 + 17) = v6;
      if ( (*((_DWORD *)v40 + 234) & dword_140025940) == 0 )
      {
        va_copy((va_list)v38, va);
        va_copy((va_list)&v38[1], va1);
        v36 = 5;
        LODWORD(v37) = 5;
        sub_14000F9C8((__int64)&v35, (unsigned int *)&v37, v38, &v36);
        if ( a2 )
          off_140025350 = *v42;
      }
      sub_14000C194(0i64);
      return v33;
    }
  }
  else
  {
    sub_14000C194(0i64);
    return 0xFFFFFFFFi64;
  }
}


// --- Function: sub_140010220 ---
struct __crt_multibyte_data *sub_140010220()
{
  struct __acrt_ptd *v0; // rax

  v0 = internal_getptd_noexit();
  return update_thread_multibyte_data_internal(v0, &qword_140026A10);
}


// --- Function: sub_14001023C ---
__int64 __fastcall sub_14001023C(int a1, __int64 a2)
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
    sub_14000FC18(a2);
    return 0i64;
  }
  v5 = 0;
  v6 = &unk_1400257B0;
  v7 = 1;
  do
  {
    if ( *v6 == SystemCP )
    {
      sub_1400186F0(a2 + 24, 0i64, 257i64);
      v20 = v5;
      v21 = &unk_1400257A0;
      v22 = 4i64;
      v23 = (char *)&unk_1400257B0 + 48 * v20 + 16;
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
      v30 = (__int16 *)((char *)&unk_1400257B0 + 48 * v20 + 4);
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
    if ( dword_140026A18 )
      goto LABEL_57;
    return 0xFFFFFFFFi64;
  }
  sub_1400186F0(a2 + 24, 0i64, 257i64);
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


// --- Function: sub_140010584 ---
int __fastcall sub_140010584(UINT a1, char a2, const CHAR *a3, int a4, WCHAR *a5, int a6)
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


// --- Function: sub_140010614 ---
int __fastcall sub_140010614(UINT a1, int a2, const WCHAR *a3, int a4, CHAR *a5, int a6, const CHAR *a7, BOOL *a8)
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


// --- Function: sub_1400106F4 ---
CHAR *sub_1400106F4()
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
  v7 = sub_140010614(0, 0, v2, v6, 0i64, 0, 0i64, 0i64);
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
    sub_14000C194(0i64);
    goto LABEL_8;
  }
  if ( sub_140010614(0, 0, v2, v6, v9, v8, 0i64, 0i64) )
  {
    sub_14000C194(0i64);
    v1 = v10;
  }
  else
  {
    sub_14000C194(v10);
  }
  FreeEnvironmentStringsW(v2);
  return v1;
}


// --- Function: sub_140010804 ---
__int64 __fastcall sub_140010804(LPVOID lpMem, int a2)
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
    v6 = (_BYTE *)sub_140018604(lpMem, 61i64);
    v7 = v6;
    if ( !v6 || v6 == lpMem )
    {
      *errno() = 22;
      sub_14000C194(lpMem);
      return -1i64;
    }
    v8 = Block;
    v9 = v6[1];
    if ( Block == qword_140026380 )
    {
      v8 = (_QWORD *)sub_140010B5C(Block);
      Block = v8;
    }
    if ( !v8 )
    {
      if ( a2 && qword_140026370 )
      {
        if ( !unknown_libname_13() )
        {
          *errno() = 22;
LABEL_12:
          v10 = -1;
LABEL_13:
          sub_14000C194(lpMem);
          return v10;
        }
        v8 = Block;
        if ( Block == qword_140026380 )
        {
          v8 = (_QWORD *)sub_140010B5C(Block);
          Block = v8;
        }
      }
      else
      {
        if ( !v9 )
          goto LABEL_39;
        Block = calloc_base(1ui64, 8ui64);
        sub_14000C194(0i64);
        v8 = Block;
        if ( !Block )
          goto LABEL_12;
        if ( !qword_140026370 )
        {
          qword_140026370 = (__int64)calloc_base(1ui64, 8ui64);
          sub_14000C194(0i64);
          if ( !qword_140026370 )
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
      sub_14000C194((LPVOID)v8[v15]);
      if ( !v9 )
      {
        while ( v8[v15] )
        {
          v8[v15] = v8[v15 + 1];
          ++v15;
        }
        v16 = recalloc_base(v8, v15, 8ui64);
        sub_14000C194(0i64);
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
            sub_14000C194(0i64);
LABEL_53:
            sub_14000C194(v5);
            return v2;
          }
          if ( strcpy_s(v21, v20 + 2, (const char *)lpMem) )
            invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
          v7[v22 - (_BYTE *)lpMem] = 0;
          if ( !(unsigned int)sub_140015BC0(v22, (unsigned __int64)&v7[v22 - (_BYTE *)lpMem + 1] & -(__int64)(v9 != 0)) )
          {
            *errno() = 42;
            sub_14000C194(v22);
            v2 = -1;
            goto LABEL_53;
          }
          sub_14000C194(v22);
        }
        sub_14000C194(v5);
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
      sub_14000C194(0i64);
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


// --- Function: sub_140010B5C ---
_BYTE *__fastcall sub_140010B5C(const char **a1)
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
      sub_14000C194(0i64);
      v9 = *(char **)((char *)v1 + v7);
      if ( !v9 )
        goto LABEL_15;
      if ( strcpy_s(v9, v8 + 1, *v1) )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v6 = *++v1;
    }
    while ( *v1 );
  }
  sub_14000C194(0i64);
  return v5;
}


// --- Function: sub_140010C44 ---
// attributes: thunk
__int64 __fastcall sub_140010C44(LPVOID lpMem, int a2)
{
  return sub_140010804(lpMem, a2);
}


// --- Function: sub_140010C94 ---
void __fastcall sub_140010C94(int a1)
{
  EnterCriticalSection((LPCRITICAL_SECTION)&unk_140026A20 + a1);
}


// --- Function: sub_140010CE8 ---
void __fastcall sub_140010CE8(int a1)
{
  LeaveCriticalSection((LPCRITICAL_SECTION)&unk_140026A20 + a1);
}


// --- Function: sub_140010D04 ---
char sub_140010D04()
{
  return BYTE1(NtCurrentTeb()->ProcessEnvironmentBlock->NtGlobalFlag) & 1;
}


// --- Function: sub_140010D20 ---
__int64 sub_140010D20()
{
  return NtCurrentTeb()->ProcessEnvironmentBlock->ProcessParameters->Flags >> 31;
}


// --- Function: sub_140010D38 ---
__int64 sub_140010D38()
{
  unsigned int v0; // ebx
  int v2; // [rsp+30h] [rbp+8h] BYREF

  v0 = 0;
  v2 = 0;
  if ( !(unsigned __int8)sub_140010D20() )
    sub_14000C38C(&v2);
  LOBYTE(v0) = v2 != 1;
  return v0;
}


// --- Function: sub_140010D68 ---
char *sub_140010D68()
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
  sub_14000C194(0i64);
  return v1;
}


// --- Function: sub_140010E10 ---
void __fastcall sub_140010E10(LPVOID lpMem)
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
    sub_14000C194(lpMem);
  }
}


// --- Function: sub_140010E60 ---
__int64 __fastcall sub_140010E60(unsigned int a1)
{
  unsigned int v3; // edi
  __int64 v4; // rbx
  int v5; // eax
  char *v6; // rax

  if ( a1 < 0x2000 )
  {
    v3 = 0;
    sub_140010C94(7);
    v4 = 0i64;
    v5 = dword_1400269D0;
    while ( (int)a1 >= v5 )
    {
      if ( !qword_1400265D0[v4] )
      {
        v6 = sub_140010D68();
        qword_1400265D0[v4] = (__int64)v6;
        if ( !v6 )
        {
          v3 = 12;
          break;
        }
        v5 = dword_1400269D0 + 64;
        dword_1400269D0 += 64;
      }
      ++v4;
    }
    sub_140010CE8(7);
    return v3;
  }
  else
  {
    *errno() = 9;
    invalid_parameter_noinfo();
    return 9i64;
  }
}


// --- Function: sub_140010F08 ---
void __fastcall sub_140010F08(int a1)
{
  EnterCriticalSection((LPCRITICAL_SECTION)(qword_1400265D0[(__int64)a1 >> 6] + 72i64 * (a1 & 0x3F)));
}


// --- Function: sub_140010F30 ---
void __fastcall sub_140010F30(int a1)
{
  LeaveCriticalSection((LPCRITICAL_SECTION)(qword_1400265D0[(__int64)a1 >> 6] + 72i64 * (a1 & 0x3F)));
}


// --- Function: sub_14001108C ---
__int64 sub_14001108C()
{
  int v0; // eax

  v0 = dword_140026C54;
  if ( !dword_140026C54 )
    v0 = 0x4000;
  dword_140026C54 = v0;
  return 0i64;
}


// --- Function: sub_140011220 ---
void __fastcall sub_140011220(LPVOID *a1, __int64 a2)
{
  LPVOID *v2; // rdi
  LPVOID *i; // rbx

  v2 = &a1[a2];
  for ( i = a1; i != v2; ++i )
    sub_14000C194(*i);
}


// --- Function: sub_140011718 ---
void __fastcall sub_140011718(LPVOID lpMem)
{
  if ( lpMem && lpMem != &off_14001C0D0 && !*((_DWORD *)lpMem + 87) )
  {
    _acrt_locale_free_time();
    sub_14000C194(lpMem);
  }
}


// --- Function: sub_1400119AC ---
char sub_1400119AC()
{
  hHeap = 0i64;
  return 1;
}


// --- Function: sub_1400119B8 ---
char __fastcall sub_1400119B8(_QWORD *a1, _QWORD *a2)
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


// --- Function: sub_140011A4C ---
char __fastcall sub_140011A4C(__int64 a1, __int64 a2)
{
  __int64 i; // rbx

  for ( i = a2; i != a1; i -= 16i64 )
  {
    if ( *(_QWORD *)(i - 8) )
      j__guard_dispatch_icall_nop(0i64);
  }
  return 1;
}


// --- Function: sub_140011A94 ---
void __fastcall sub_140011A94(__int64 a1)
{
  qword_140026C68 = a1;
}


// --- Function: sub_140011A9C ---
__int64 __fastcall sub_140011A9C(__int64 a1)
{
  __int64 result; // rax
  unsigned int v3; // ebx

  result = sub_140011ADC();
  v3 = 0;
  if ( result )
  {
    LOBYTE(v3) = (unsigned int)j__guard_dispatch_icall_nop(a1) != 0;
    return v3;
  }
  return result;
}


// --- Function: sub_140011ADC ---
__int64 sub_140011ADC()
{
  __int64 v0; // rbx

  sub_140010C94(0);
  v0 = __ROR8__(_security_cookie ^ qword_140026C68, _security_cookie & 0x3F);
  sub_140010CE8(0);
  return v0;
}


// --- Function: sub_140011B14 ---
__int64 __fastcall sub_140011B14(__int64 a1, int *a2, __int64 a3, int *a4)
{
  __int64 v5; // rbx

  sub_140010C94(*a2);
  v5 = __ROR8__(_security_cookie ^ qword_140026C80, _security_cookie & 0x3F);
  sub_140010CE8(*a4);
  return v5;
}


// --- Function: sub_140011BAC ---
__int64 __fastcall sub_140011BAC(unsigned int a1)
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
      v8 = &qword_140026C80;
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
      v8 = &qword_140026C78;
    }
    else
    {
      v8 = &qword_140026C88;
    }
  }
  else
  {
    v8 = &qword_140026C70;
  }
LABEL_29:
  v13 = 0i64;
  if ( v3 )
    sub_140010C94(3);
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
      sub_140010CE8(3);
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
    sub_140010CE8(3);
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


// --- Function: sub_140011E28 ---
__int64 __fastcall sub_140011E28(__int64 a1)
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
    v5 = sub_140015D60(a1, *(&off_14001E820 + 2 * v4), 85i64);
    if ( !v5 )
      break;
    if ( v5 >= 0 )
      v2 = v4 + 1;
    else
      v3 = v4 - 1;
    if ( v2 > v3 )
      return 0i64;
  }
  v7 = dword_14001E828[4 * v4];
  if ( (v7 & 0x80000000) == 0i64 && v7 < 0xE4 )
    return (unsigned int)dword_14001CDC0[4 * v7];
  else
    return 0i64;
}


// --- Function: sub_140011ECC ---
__int64 __fastcall sub_140011ECC(__int64 a1, __int64 a2)
{
  unsigned int v5; // edi

  if ( !a1 )
  {
    *(_BYTE *)(a2 + 48) = 1;
    *(_DWORD *)(a2 + 44) = 22;
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, a2);
    return 0xFFFFFFFFi64;
  }
  if ( (*(_DWORD *)(a1 + 20) & 0x1000) != 0 )
  {
    __acrt_stdio_free_stream();
    return 0xFFFFFFFFi64;
  }
  sub_1400072E0(a1);
  v5 = sub_140011F48(a1, a2);
  sub_1400072EC(a1);
  return v5;
}


// --- Function: sub_140011F48 ---
__int64 __fastcall sub_140011F48(__int64 a1, __int64 a2)
{
  unsigned int v5; // esi
  unsigned int v6; // eax
  void *v7; // rcx

  if ( a1 )
  {
    v5 = -1;
    if ( (*(_DWORD *)(a1 + 20) & 0x2000) != 0 )
    {
      v5 = sub_14000C9EC(a1, a2);
      sub_14000CB54(a1);
      v6 = sub_14000E390(a1);
      if ( (int)sub_140015EDC(v6, a2) >= 0 )
      {
        v7 = *(void **)(a1 + 40);
        if ( v7 )
        {
          sub_14000C194(v7);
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
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, a2);
    return 0xFFFFFFFFi64;
  }
}


// --- Function: sub_140011FF0 ---
__int64 __fastcall sub_140011FF0(__int64 a1)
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
  if ( !dword_1400263D0 )
  {
    v8 = 1;
    v7 = *(_OWORD *)&off_140025348;
  }
  v1 = sub_140011ECC(a1, (__int64)v5);
  if ( v8 == 2 )
    *(_DWORD *)(v5[0] + 936) &= ~2u;
  if ( v10 )
  {
    v2 = v9;
    *(_DWORD *)(sub_140008320((__int64)v5) + 32) = v2;
  }
  if ( v12 )
  {
    v3 = v11;
    *(_DWORD *)(sub_140008320((__int64)v5) + 36) = v3;
  }
  return v1;
}


// --- Function: sub_140012088 ---
__int64 __fastcall sub_140012088(__int64 a1, int *a2, int **a3, int *a4)
{
  void *osfhandle; // rax
  unsigned int v7; // ebx
  unsigned int LastError; // ebx

  sub_140010F08(*a2);
  if ( (*(_BYTE *)(qword_1400265D0[(__int64)**a3 >> 6] + 72i64 * (**a3 & 0x3F) + 56) & 1) == 0 )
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
  sub_140010F30(*a4);
  return v7;
}


// --- Function: sub_1400121A8 ---
__int64 __fastcall sub_1400121A8(__int64 a1, int a2, unsigned __int64 a3, unsigned int a4, __int64 a5)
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
  hFile = *(HANDLE *)(qword_1400265D0[v8] + 72i64 * (a2 & 0x3F) + 40);
  v10 = a3 + a4;
  v44 = v10;
  ConsoleOutputCP = GetConsoleOutputCP();
  v11 = 0;
  v12 = a5;
  if ( !*(_BYTE *)(a5 + 40) )
  {
    sub_140009B80(v45);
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
        v19 = (_BYTE *)(qword_1400265D0[v14] + 8 * v9 + 62);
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
          v26 = byte_140025950[*v5];
          v27 = v44 - (_QWORD)v5;
          if ( (int)v26 + 1 > (__int64)(v44 - (_QWORD)v5) )
          {
            if ( v27 > 0 )
            {
              v38 = 0i64;
              v39 = v50;
              do
              {
                *(_BYTE *)(v38 + qword_1400265D0[v39] + 8 * v9 + 62) = v5[v38];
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
          if ( sub_140014870((unsigned int)&v42, (unsigned int)&v53, v28, (unsigned int)&v46, v12) == -1 )
            return a1;
          v5 += v26;
          v16 = v28;
          v8 = v50;
        }
        else
        {
          v20 = byte_140025950[*(unsigned __int8 *)(qword_1400265D0[v8] + 8 * v9 + 62)] + 1;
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
                *(_BYTE *)(v18 + qword_1400265D0[v8] + 8 * v9 + 62) = v37[v18];
                ++v11;
                ++v18;
              }
              while ( v11 < v21 );
            }
            *(_DWORD *)(a1 + 4) += v21;
            return a1;
          }
          v23 = 0i64;
          v24 = (char *)(qword_1400265D0[v14] + 8 * v9 + 62);
          do
            v57[v23++] = *v24++;
          while ( v23 < v18 );
          if ( v22 > 0 )
          {
            sub_140018AB0(&v57[v18], v5, v22);
            v12 = v45;
          }
          for ( i = 0i64; i < v18; ++i )
            *(_BYTE *)(i + qword_1400265D0[v8] + 8 * v9 + 62) = 0;
          v51 = 0i64;
          v52 = v57;
          v16 = (v20 == 4) + 1;
          if ( sub_140014870((unsigned int)&v42, (unsigned int)&v52, v16, (unsigned int)&v51, v12) == -1 )
            return a1;
          v5 += (int)v46 - 1;
        }
      }
      else
      {
        v29 = qword_1400265D0[v8];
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
          if ( (unsigned int)sub_14000E218(&v42, v32, v31, v12) == -1 )
            return a1;
          goto LABEL_30;
        }
        if ( (unsigned __int64)(v5 + 1) >= v44 )
        {
          *(_BYTE *)(v29 + 8 * v9 + 62) = v33;
          *(_BYTE *)(qword_1400265D0[v8] + 8 * v9 + 61) |= 4u;
          *(_DWORD *)(a1 + 4) = v15 + 1;
          return a1;
        }
        if ( (unsigned int)sub_14000E218(&v42, v5, 2ui64, v12) == -1 )
          return a1;
        ++v5;
      }
LABEL_30:
      ++v5;
      v34 = sub_140010614(ConsoleOutputCP, 0, (const WCHAR *)&v42, v16, Buffer, 5, 0i64, 0i64);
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


// --- Function: sub_1400129B0 ---
__int64 __fastcall sub_1400129B0(int a1, __int64 a2, unsigned int a3, __int64 a4)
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
  v8 = a1 >= 0 && a1 < (unsigned int)dword_1400269D0;
  if ( !v8 || (v9 = (__int64)a1 >> 6, (*(_BYTE *)(qword_1400265D0[v9] + 72i64 * (a1 & 0x3F) + 56) & 1) == 0) )
  {
    *(_BYTE *)(a4 + 56) = 1;
    *(_DWORD *)(a4 + 52) = 0;
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 9;
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, a4);
    return 0xFFFFFFFFi64;
  }
  sub_140010F08(a1);
  v10 = -1;
  if ( (*(_BYTE *)(qword_1400265D0[v9] + 72i64 * (a1 & 0x3F) + 56) & 1) != 0 )
  {
    v10 = sub_140012AD0((unsigned int)a1, a2, a3, a4);
  }
  else
  {
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 9;
    *(_BYTE *)(a4 + 56) = 1;
    *(_DWORD *)(a4 + 52) = 0;
  }
  sub_140010F30(a1);
  return v10;
}


// --- Function: sub_140012AD0 ---
__int64 __fastcall sub_140012AD0(unsigned int a1, unsigned __int16 *a2, unsigned int a3, __int64 a4)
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
        v13 = qword_1400265D0[v11],
        v21 = *(_BYTE *)(v13 + 72 * v10 + 57),
        (unsigned __int8)(v21 - 1) <= 1u)
    && (a3 & 1) != 0 )
  {
    *(_BYTE *)(a4 + 56) = 1;
    *(_DWORD *)(a4 + 52) = 0;
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 22;
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, a4);
    return 0xFFFFFFFFi64;
  }
  if ( (*(_BYTE *)(v13 + 72 * v10 + 56) & 0x20) != 0 )
    sub_1400162F4(a1, 0i64, 2i64);
  v25 = 0i64;
  if ( isatty(a1) && *(char *)(qword_1400265D0[v11] + 8 * v12 + 56) < 0 )
  {
    if ( !*(_BYTE *)(a4 + 40) )
      sub_140009B80(a4);
    if ( (*(_QWORD *)(*(_QWORD *)(a4 + 24) + 312i64) || *(_BYTE *)(qword_1400265D0[v11] + 8 * v12 + 57))
      && GetConsoleMode(*(HANDLE *)(qword_1400265D0[v11] + 8 * v12 + 40), &Mode) )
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
            if ( (unsigned __int16)sub_1400162FC(*v15) != v22 )
              break;
            v16 += 2;
            NumberOfBytesWritten[1] = v16;
            if ( v22 == 10 )
            {
              if ( (unsigned __int16)sub_1400162FC(13i64) != 13 )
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
      v17 = sub_1400121A8((__int64)NumberOfBytesWritten, a1, (unsigned __int64)a2, v5, a4);
LABEL_30:
      v18 = *(_QWORD *)v17;
      v4 = *(_DWORD *)(v17 + 8);
LABEL_42:
      v25 = v18;
      goto LABEL_43;
    }
  }
  v19 = qword_1400265D0[v11];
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
      sub_14000C0B8((unsigned int)v25, a4);
    }
    return 0xFFFFFFFFi64;
  }
  if ( (*(_BYTE *)(qword_1400265D0[v11] + 8 * v12 + 56) & 0x40) == 0 || *(_BYTE *)a2 != 26 )
  {
    *(_DWORD *)(a4 + 52) = 0;
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 28;
    *(_BYTE *)(a4 + 56) = 1;
    return 0xFFFFFFFFi64;
  }
  return 0i64;
}


// --- Function: sub_140012DD8 ---
bool __fastcall sub_140012DD8(char *a1, char *a2, int a3, int a4, int a5)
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


// --- Function: sub_140012EA8 ---
__int64 __fastcall sub_140012EA8(_BYTE *a1, unsigned __int64 a2, int a3, __int64 a4, int a5, int a6, __int64 a7)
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
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, a7);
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
  if ( a3 >= 0 && sub_140012DD8(v12, v14, *(_DWORD *)a4, a5, a6) )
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
    sub_140018AB0(a1, a1 + 1, v16 + 1);
  }
  return 0i64;
}


// --- Function: sub_140012FC0 ---
__int64 __fastcall sub_140012FC0(char *a1, unsigned int *a2)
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


// --- Function: sub_14001345C ---
__int64 __fastcall sub_14001345C(__int64 a1, int a2, unsigned int a3, __int64 a4, char *a5, rsize_t SizeInBytes)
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
    sub_140016414(&Env);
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
    v11 = (const char *)&unk_140020AAC;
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
            sub_1400186F0(&Source, 0i64, 4 * v51);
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
    sub_1400186F0(&Source, 0i64, 4 * v51);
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
        sub_1400186F0(v184, 0i64, 460i64);
        *errno() = 34;
        invalid_parameter_noinfo();
      }
      else
      {
        sub_140018AB0(v184, &Source, v52);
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
        v103 = dword_140020A88[v162 - v102 - 1];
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
      v70 = (unsigned __int8)byte_1400209F2[4 * v68];
      v71 = (unsigned __int8)byte_1400209F3[4 * v68];
      v72 = 4 * v70;
      v185 = v71 + v70;
      sub_1400186F0(&Source, 0i64, 4 * v70);
      sub_140018AB0(
        (char *)&Source + v72,
        (char *)&unk_1400200E0 + 4 * (unsigned __int16)word_1400209F0[2 * v69],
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
                  sub_1400186F0(v184, 0i64, 460i64);
                  *errno() = 34;
                  invalid_parameter_noinfo();
                }
                else
                {
                  sub_140018AB0(v184, v189, v101);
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
            sub_1400186F0(v184, 0i64, 460i64);
            *errno() = 34;
            invalid_parameter_noinfo();
          }
          else
          {
            sub_140018AB0(v184, &Source, v79);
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
    v112 = (unsigned __int8)byte_1400209F2[4 * v111];
    v113 = (unsigned __int8)byte_1400209F3[4 * v111];
    v114 = 4 * v112;
    v185 = v113 + v112;
    sub_1400186F0(&Source, 0i64, 4 * v112);
    sub_140018AB0(
      (char *)&Source + v114,
      (char *)&unk_1400200E0 + 4 * (unsigned __int16)word_1400209F0[2 * v111],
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
        sub_1400186F0(Destination, 0i64, 460i64);
        *errno() = 34;
        invalid_parameter_noinfo();
      }
      else
      {
        sub_140018AB0(Destination, &Source, v121);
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
      v140 = dword_140020A88[v139 - 1];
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
          sub_1400186F0(Destination, 0i64, 460i64);
          *errno() = 34;
          invalid_parameter_noinfo();
        }
        else
        {
          sub_140018AB0(Destination, v189, v138);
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
  v144 = sub_140012FC0((char *)&v181, &v183);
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
      v157 = sub_140012FC0((char *)&v181, &v183);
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
    sub_1400163BC(&Env);
  return v8;
}


// --- Function: sub_140014788 ---
__int64 __fastcall sub_140014788(_BYTE *a1, unsigned int a2, _QWORD *a3, __int64 a4)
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
    return sub_140016DD8(a3, a4);
  }
  if ( (a2 & 0xFFE00000) != 0 || a2 > 0x10FFFF )
    return sub_140016DD8(a3, a4);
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
  return sub_140016DD0(v6 + 1, a3);
}


// --- Function: sub_14001482C ---
unsigned __int64 __fastcall sub_14001482C(__int16 *a1, int a2, int a3, int a4, __int64 a5)
{
  unsigned __int64 result; // rax
  __int16 v7; // dx
  unsigned int v8; // [rsp+30h] [rbp-18h] BYREF

  result = sub_140016DEC((unsigned int)&v8, a2, a3, a4, a5);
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


// --- Function: sub_140014870 ---
__int64 __fastcall sub_140014870(_WORD *a1, _BYTE **a2, unsigned __int64 a3, int a4, __int64 a5)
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
      v20 = sub_140016DEC(0, (_DWORD)v5, v19, a4, v18);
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
      v13 = sub_140016DEC((unsigned int)&v21, (_DWORD)v5, v12, a4, v11);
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


// --- Function: sub_140014A14 ---
bool __fastcall sub_140014A14(char a1, __int64 a2, __int64 a3)
{
  int v5; // eax
  int v6; // ebp
  __int64 v7; // rdx
  signed int v8; // edi
  bool v9; // zf
  _BYTE *v10; // rdx
  char v12; // [rsp+30h] [rbp+8h] BYREF

  v12 = a1;
  v5 = sub_14000E390(a2);
  if ( (*(_DWORD *)(a2 + 20) & 0xC0) == 0 )
    return (unsigned int)sub_1400129B0(v5, (__int64)&v12, 1u, a3) == 1;
  v6 = 0;
  v7 = *(_QWORD *)(a2 + 8);
  v8 = *(_DWORD *)a2 - *(_DWORD *)(a2 + 8);
  *(_QWORD *)a2 = v7 + 1;
  *(_DWORD *)(a2 + 16) = *(_DWORD *)(a2 + 32) - 1;
  if ( v8 <= 0 )
  {
    if ( (unsigned int)(v5 + 2) <= 1 )
      v10 = &unk_1400251A0;
    else
      v10 = (_BYTE *)(qword_1400265D0[(__int64)v5 >> 6] + 72i64 * (v5 & 0x3F));
    if ( (v10[56] & 0x20) != 0 && sub_140016258((unsigned int)v5, 0i64, 2i64) == -1 )
    {
      _InterlockedOr((volatile signed __int32 *)(a2 + 20), 0x10u);
      return 1;
    }
  }
  else
  {
    v6 = sub_1400129B0(v5, v7, v8, a3);
  }
  v9 = v6 == v8;
  **(_BYTE **)(a2 + 8) = v12;
  return v9;
}


// --- Function: sub_140014B0C ---
bool __fastcall sub_140014B0C(__int64 a1)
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


// --- Function: sub_140014B88 ---
__int64 __fastcall sub_140014B88(unsigned __int8 a1, __int64 a2, __int64 a3)
{
  bool v7; // al

  sub_14000E390(a2);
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
    v7 = sub_140014B0C(a2);
    *(_DWORD *)(a2 + 16) = 0;
    if ( !v7 )
      goto LABEL_4;
    *(_QWORD *)a2 = *(_QWORD *)(a2 + 8);
    _InterlockedAnd((volatile signed __int32 *)(a2 + 20), 0xFFFFFFFE);
  }
  _InterlockedOr((volatile signed __int32 *)(a2 + 20), 2u);
  _InterlockedAnd((volatile signed __int32 *)(a2 + 20), 0xFFFFFFF7);
  *(_DWORD *)(a2 + 16) = 0;
  if ( (*(_DWORD *)(a2 + 20) & 0x4C0) == 0 && !sub_14000E3E8((FILE *)a2) )
    sub_140016FC8(a2);
  if ( !sub_140014A14(a1, a2, a3) )
    goto LABEL_4;
  return a1;
}


// --- Function: sub_1400150D0 ---
__int64 __fastcall sub_1400150D0(_BYTE *a1, __int64 a2, __int64 a3, __int64 a4)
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


// --- Function: sub_140015260 ---
__int64 __fastcall sub_140015260(char *a1, __int64 a2)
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


// --- Function: sub_140015BC0 ---
__int64 __fastcall sub_140015BC0(_BYTE *a1, _BYTE *a2)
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
  else if ( (unsigned int)sub_14000C3E4() )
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
  if ( (unsigned int)sub_14000ED60(a1, (__int64)v18, (__int64)&v23, v6) )
    goto LABEL_25;
  _LocaleUpdate::_LocaleUpdate((_LocaleUpdate *)&v10, 0i64);
  if ( *(_DWORD *)(v11 + 12) == 65001 )
  {
    if ( v12 )
      *(_DWORD *)(v10 + 936) &= ~2u;
  }
  else if ( (unsigned int)sub_14000C3E4() )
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
  v7 = sub_14000ED60(a2, (__int64)v13, (__int64)&v23, v5);
  v4 = (WCHAR *)lpValue;
  if ( v7 )
LABEL_25:
    v8 = 0;
  else
    v8 = SetEnvironmentVariableW(lpName, lpValue);
  if ( v17 )
    sub_14000C194(v4);
  if ( v22 )
    sub_14000C194((LPVOID)lpName);
  return v8;
}


// --- Function: sub_140015D60 ---
__int64 __fastcall sub_140015D60(unsigned __int16 *a1, unsigned __int16 *a2, __int64 a3)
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


// --- Function: sub_140015E64 ---
__int64 __fastcall sub_140015E64(__int64 a1, int *a2, int **a3, int *a4)
{
  int *v6; // rdx
  unsigned int v7; // ebx

  sub_140010F08(*a2);
  v6 = a3[1];
  if ( (*(_BYTE *)(qword_1400265D0[(__int64)**a3 >> 6] + 72i64 * (**a3 & 0x3F) + 56) & 1) != 0 )
  {
    v7 = sub_140015FA0(**a3, v6);
  }
  else
  {
    *((_BYTE *)v6 + 48) = 1;
    v6[11] = 9;
    v7 = -1;
  }
  sub_140010F30(*a4);
  return v7;
}


// --- Function: sub_140015EDC ---
__int64 __fastcall sub_140015EDC(int a1, __int64 a2)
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
      && a1 < (unsigned int)dword_1400269D0
      && (*(_BYTE *)(qword_1400265D0[(__int64)a1 >> 6] + 72i64 * (a1 & 0x3F) + 56) & 1) != 0 )
    {
      v4[1] = (int *)a2;
      v7 = a1;
      v3 = a1;
      v4[0] = &v5;
      return sub_140015E64((__int64)&v6, &v3, v4, &v7);
    }
    *(_BYTE *)(a2 + 56) = 1;
    *(_DWORD *)(a2 + 52) = 0;
    *(_BYTE *)(a2 + 48) = 1;
    *(_DWORD *)(a2 + 44) = 9;
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, a2);
  }
  return 0xFFFFFFFFi64;
}


// --- Function: sub_140015FA0 ---
__int64 __fastcall sub_140015FA0(int a1, __int64 a2)
{
  __int64 v2; // rdi
  DWORD LastError; // ebx
  intptr_t osfhandle; // rbx
  void *v6; // rax

  v2 = a1;
  if ( get_osfhandle(a1) == -1
    || ((_DWORD)v2 == 1 && (*(_BYTE *)(qword_1400265D0[0] + 200) & 1) != 0
     || (_DWORD)v2 == 2 && (*(_BYTE *)(qword_1400265D0[0] + 128) & 1) != 0)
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
  *(_BYTE *)(qword_1400265D0[v2 >> 6] + 72 * (v2 & 0x3F) + 56) = 0;
  if ( !LastError )
    return 0i64;
  sub_14000C0B8(LastError, a2);
  return 0xFFFFFFFFi64;
}


// --- Function: sub_14001608C ---
__int64 __fastcall sub_14001608C(int a1, __int64 a2, unsigned int a3, __int64 a4)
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
  v8 = a1 >= 0 && a1 < (unsigned int)dword_1400269D0;
  if ( !v8 || (v9 = (__int64)a1 >> 6, (*(_BYTE *)(qword_1400265D0[v9] + 72i64 * (a1 & 0x3F) + 56) & 1) == 0) )
  {
    *(_BYTE *)(a4 + 56) = 1;
    *(_DWORD *)(a4 + 52) = 0;
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 9;
    sub_14000BEF4(0i64, 0i64, 0i64, 0, 0i64, a4);
    return -1i64;
  }
  sub_140010F08(a1);
  v10 = -1i64;
  if ( (*(_BYTE *)(qword_1400265D0[v9] + 72i64 * (a1 & 0x3F) + 56) & 1) != 0 )
  {
    v10 = sub_1400161AC((unsigned int)a1, a2, a3, a4);
  }
  else
  {
    *(_BYTE *)(a4 + 48) = 1;
    *(_DWORD *)(a4 + 44) = 9;
    *(_BYTE *)(a4 + 56) = 1;
    *(_DWORD *)(a4 + 52) = 0;
  }
  sub_140010F30(a1);
  return v10;
}


// --- Function: sub_1400161AC ---
LARGE_INTEGER __fastcall sub_1400161AC(int a1, LARGE_INTEGER a2, DWORD a3, __int64 a4)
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
    sub_14000C0B8(LastError, a4);
    return (LARGE_INTEGER)-1i64;
  }
  result = NewFilePointer;
  if ( NewFilePointer.QuadPart == -1 )
    return (LARGE_INTEGER)-1i64;
  *(_BYTE *)(qword_1400265D0[v4 >> 6] + 72 * (v4 & 0x3F) + 56) &= ~2u;
  return result;
}


// --- Function: sub_140016258 ---
__int64 __fastcall sub_140016258(int a1, __int64 a2, unsigned int a3)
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
  if ( !dword_1400263D0 )
  {
    v10 = 1;
    v9 = *(_OWORD *)&off_140025348;
  }
  v3 = sub_14001608C(a1, a2, a3, (__int64)v7);
  if ( v10 == 2 )
    *(_DWORD *)(v7[0] + 936) &= ~2u;
  if ( v12 )
  {
    v4 = v11;
    *(_DWORD *)(sub_140008320((__int64)v7) + 32) = v4;
  }
  if ( v14 )
  {
    v5 = v13;
    *(_DWORD *)(sub_140008320((__int64)v7) + 36) = v5;
  }
  return v3;
}


// --- Function: sub_1400162F4 ---
// attributes: thunk
LARGE_INTEGER __fastcall sub_1400162F4(int a1, LARGE_INTEGER a2, DWORD a3, __int64 a4)
{
  return sub_1400161AC(a1, a2, a3, a4);
}


// --- Function: sub_1400162FC ---
__int64 __fastcall sub_1400162FC(unsigned __int16 a1)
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


// --- Function: sub_1400163BC ---
__int64 __fastcall sub_1400163BC(unsigned int *a1)
{
  unsigned int v2; // edi
  fenv_t Env; // [rsp+30h] [rbp+8h] BYREF

  sub_140016C24(*a1);
  sub_140016D5C(a1[1]);
  v2 = 0;
  Env = 0i64;
  if ( fegetenv(&Env) || *a1 != Env._Fe_ctl )
    return 1i64;
  LOBYTE(v2) = a1[1] != Env._Fe_stat;
  return v2;
}


// --- Function: sub_140016414 ---
__int64 __fastcall sub_140016414(fenv_t *a1)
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
  if ( (unsigned int)sub_1400163BC((unsigned int *)&Env) )
    return 1i64;
  sub_1400176D8();
  return 0i64;
}


// --- Function: sub_140016AE8 ---
__int64 sub_140016AE8()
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


// --- Function: sub_140016BCC ---
__int64 sub_140016BCC()
{
  unsigned int v0; // er8
  char v2; // [rsp+8h] [rbp+8h]

  v2 = _mm_getcsr();
  v0 = (16 * (v2 & 1)) | (2 * (v2 & 4 | (8 * (v2 & 2)))) | ((v2 & 8 | ((v2 & 0x10 | ((unsigned __int8)(v2 & 0x3F) >> 2) & 8u) >> 2)) >> 1);
  return v0 | (v0 << 24);
}


// --- Function: sub_140016C24 ---
__int64 __fastcall sub_140016C24(unsigned int a1)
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


// --- Function: sub_140016D5C ---
__int64 __fastcall sub_140016D5C(int a1)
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


// --- Function: sub_140016DD0 ---
__int64 __fastcall sub_140016DD0(__int64 a1, _QWORD *a2)
{
  *a2 = 0i64;
  return a1;
}


// --- Function: sub_140016DD8 ---
__int64 __fastcall sub_140016DD8(_QWORD *a1, __int64 a2)
{
  __int64 result; // rax

  *a1 = 0i64;
  result = -1i64;
  *(_BYTE *)(a2 + 48) = 1;
  *(_DWORD *)(a2 + 44) = 42;
  return result;
}


// --- Function: sub_140016DEC ---
__int64 __fastcall sub_140016DEC(__int64 a1, char *a2, unsigned __int64 a3, _QWORD *a4, __int64 a5)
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

  v5 = &unk_140026C90;
  v6 = 0i64;
  v7 = (char *)&unk_14001ABB2;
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
    return sub_140016DD8(v5, a5);
  }
  v13 = *((_BYTE *)v5 + 4);
  v15 = *(_DWORD *)v5;
  v14 = *((_BYTE *)v5 + 6);
  if ( (unsigned __int8)(v13 - 2) > 2u || !v14 || v14 >= v13 )
    return sub_140016DD8(v5, a5);
LABEL_24:
  v16 = v14;
  if ( v14 >= v9 )
    v16 = v9;
  while ( v7 - a2 < v16 )
  {
    v17 = *v7++;
    if ( (v17 & 0xC0) != 0x80 )
      return sub_140016DD8(v5, a5);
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
    return sub_140016DD8(v5, a5);
  if ( v15 >= 0x110000 )
    return sub_140016DD8(v5, a5);
  v18[2] = 128;
  v18[3] = 2048;
  v18[4] = 0x10000;
  if ( v15 < v18[v13] )
    return sub_140016DD8(v5, a5);
  if ( v10 )
    *v10 = v15;
  return sub_140016DD0(v14 & (unsigned __int64)-(__int64)(v15 != 0), v5);
}


// --- Function: sub_140016FC8 ---
__int64 __fastcall sub_140016FC8(__int64 a1)
{
  int v2; // edi
  __int64 result; // rax

  ++dword_140026250;
  v2 = 4096;
  *(_QWORD *)(a1 + 8) = calloc_base(0x1000ui64, 1ui64);
  sub_14000C194(0i64);
  if ( *(_QWORD *)(a1 + 8) )
  {
    _InterlockedOr((volatile signed __int32 *)(a1 + 20), 0x40u);
  }
  else
  {
    _InterlockedOr((volatile signed __int32 *)(a1 + 20), 0x400u);
    v2 = 2;
    *(_QWORD *)(a1 + 8) = a1 + 28;
  }
  *(_DWORD *)(a1 + 32) = v2;
  result = *(_QWORD *)(a1 + 8);
  *(_DWORD *)(a1 + 16) = 0;
  *(_QWORD *)a1 = result;
  return result;
}


// --- Function: sub_14001704C ---
__int64 __fastcall sub_14001704C(unsigned __int8 *a1, unsigned __int8 *a2, __int64 a3)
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


// --- Function: sub_140017098 ---
__int64 __fastcall sub_140017098(unsigned __int8 *a1, unsigned __int8 *a2, unsigned __int64 a3)
{
  if ( dword_1400263D0 )
    return sub_1400170E8(a1, a2, a3, 0i64);
  if ( a1 && a2 && a3 <= 0x7FFFFFFF )
    return sub_14001704C(a1, a2, a3);
  *errno() = 22;
  invalid_parameter_noinfo();
  return 0x7FFFFFFFi64;
}


// --- Function: sub_1400170E8 ---
__int64 __fastcall sub_1400170E8(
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


// --- Function: sub_140017198 ---
__int64 __fastcall sub_140017198(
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
  v16 = sub_140010584(v12, 9, a4, v8, 0i64, 0);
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
  if ( !sub_140010584(v12, 1, a4, v8, v21, v17) )
    goto LABEL_63;
  v23 = sub_140010584(v12, 9, String, v11, 0i64, 0);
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
      sub_14000C194(v31);
    return 0i64;
  }
  v30 = v28 - 8;
  if ( !sub_140010584(v12, 1, v36, v11, v28, v24) )
  {
    if ( *(_DWORD *)v30 == 56797 )
      sub_14000C194(v30);
    v31 = v21 - 8;
    v32 = *((_DWORD *)v21 - 4) == 56797;
    goto LABEL_64;
  }
  v33 = _acrt_CompareStringEx(v37, v35, v21, v17, v28, v24, 0i64, 0i64, 0i64);
  if ( *(_DWORD *)v30 == 56797 )
    sub_14000C194(v30);
  if ( *((_DWORD *)v21 - 4) == 56797 )
    sub_14000C194(v21 - 8);
  return v33;
}


// --- Function: sub_1400175FC ---
BOOL sub_1400175FC()
{
  BOOL result; // eax

  if ( (unsigned __int64)hConsoleOutput <= 0xFFFFFFFFFFFFFFFDui64 )
    return CloseHandle(hConsoleOutput);
  return result;
}


// --- Function: sub_1400176D8 ---
__int64 sub_1400176D8()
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


// --- Function: sub_140017744 ---
// attributes: thunk
__int64 sub_140017744()
{
  return sub_14001774C();
}


// --- Function: sub_14001774C ---
__int64 __fastcall sub_14001774C(int a1, int a2)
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
    if ( byte_140025A58 && (v19 & 0x40) != 0 )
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


// --- Function: sub_140017B0C ---
double __fastcall sub_140017B0C(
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
  if ( sub_14000A790() && a4 )
  {
    result = v17;
    call_matherr(a4, a6, a1, v15, v14, *(__int64 *)&v17, v18);
  }
  else
  {
    sub_140018110(a4);
    ctrlfp(v18, 65472i64);
    return v17;
  }
  return result;
}


// --- Function: sub_140018110 ---
void __fastcall sub_140018110(int a1)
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


// --- Function: sub_1400182B0 ---
_BOOL8 __fastcall sub_1400182B0(__int64 a1)
{
  __int64 v1; // rdx

  if ( *(_WORD *)a1 == 23117 && (v1 = a1 + *(int *)(a1 + 60), *(_DWORD *)v1 == 17744) )
    return *(_WORD *)(v1 + 24) == 523;
  else
    return 0i64;
}


// --- Function: sub_1400182DC ---
_QWORD *__fastcall sub_1400182DC(_QWORD *a1, char a2)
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


// --- Function: sub_1400184CC ---
__m128i *__fastcall sub_1400184CC(__m128i *a1, unsigned __int8 a2)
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
    if ( dword_140025058 >= 2 )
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


// --- Function: sub_140018604 ---
__int8 *__fastcall sub_140018604(__int64 a1, unsigned __int8 a2)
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


// --- Function: sub_1400186E0 ---
__int64 __fastcall sub_1400186E0(void *a1, char a2, unsigned __int64 a3, __int64 a4)
{
  memset(a1, a2, a3);
  return a4;
}


// --- Function: sub_1400186F0 ---
_OWORD *__fastcall sub_1400186F0(__int64 a1, unsigned __int8 a2, unsigned __int64 a3)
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
      if ( (unsigned int)dword_140025058 < 3 )
      {
        if ( a3 <= qword_140025060 || (dword_1400260D0 & 2) == 0 )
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
        return (_OWORD *)sub_1400186E0(v7, a2, a3, a1);
      }
      if ( a3 > qword_140025060 && a3 <= qword_140025068 && (dword_1400260D0 & 2) != 0 )
        return (_OWORD *)sub_1400186E0(v7, a2, a3, a1);
      __asm { vinsertf128 ymm0, ymm0, xmm0, 1 }
      v10 = ((unsigned __int8)v7 & 0x1F) - 32i64;
      _RCX = &v7->m128i_i8[-v10];
      _R8 = v10 + a3;
      if ( _R8 <= 0x100 )
        goto LABEL_26;
      if ( _R8 <= qword_140025068 )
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
            __asm { vmovdqu ymmword ptr [rcx+r9-100h], ymm0; jumptable 0000000140018884 case 8 }
LABEL_28:
            __asm { vmovdqu ymmword ptr [rcx+r9-0E0h], ymm0; jumptable 0000000140018884 case 7 }
LABEL_29:
            __asm { vmovdqu ymmword ptr [rcx+r9-0C0h], ymm0; jumptable 0000000140018884 case 6 }
LABEL_30:
            __asm { vmovdqu ymmword ptr [rcx+r9-0A0h], ymm0; jumptable 0000000140018884 case 5 }
LABEL_31:
            __asm { vmovdqu ymmword ptr [rcx+r9-80h], ymm0; jumptable 0000000140018884 case 4 }
LABEL_32:
            __asm { vmovdqu ymmword ptr [rcx+r9-60h], ymm0; jumptable 0000000140018884 case 3 }
LABEL_33:
            __asm { vmovdqu ymmword ptr [rcx+r9-40h], ymm0; jumptable 0000000140018884 case 2 }
LABEL_34:
            __asm { vmovdqu ymmword ptr [rcx+r8-20h], ymm0; jumptable 0000000140018884 case 1 }
LABEL_35:
            __asm
            {
              vmovdqu ymmword ptr [rax], ymm0; jumptable 0000000140018884 case 0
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
          __asm { vmovntdq ymmword ptr [rcx+r9-100h], ymm0; jumptable 0000000140018944 case 8 }
LABEL_39:
          __asm { vmovntdq ymmword ptr [rcx+r9-0E0h], ymm0; jumptable 0000000140018944 case 7 }
LABEL_40:
          __asm { vmovntdq ymmword ptr [rcx+r9-0C0h], ymm0; jumptable 0000000140018944 case 6 }
LABEL_41:
          __asm { vmovntdq ymmword ptr [rcx+r9-0A0h], ymm0; jumptable 0000000140018944 case 5 }
LABEL_42:
          __asm { vmovntdq ymmword ptr [rcx+r9-80h], ymm0; jumptable 0000000140018944 case 4 }
LABEL_43:
          __asm { vmovntdq ymmword ptr [rcx+r9-60h], ymm0; jumptable 0000000140018944 case 3 }
LABEL_44:
          __asm { vmovntdq ymmword ptr [rcx+r9-40h], ymm0; jumptable 0000000140018944 case 2 }
LABEL_45:
          __asm { vmovdqu ymmword ptr [rcx+r8-20h], ymm0; jumptable 0000000140018944 case 1 }
LABEL_46:
          __asm { vmovdqu ymmword ptr [rax], ymm0; jumptable 0000000140018944 case 0 }
          _mm_sfence();
          __asm { vzeroupper }
          break;
      }
      return result;
  }
}


// --- Function: sub_140018AA0 ---
void __fastcall sub_140018AA0(void *a1, const void *a2, unsigned __int64 a3)
{
  qmemcpy(a1, a2, a3);
}


// --- Function: sub_140018AB0 ---
void __fastcall sub_140018AB0(__m128i *_RCX, const __m128i *_RDX, unsigned __int64 _R8)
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
      if ( (unsigned int)dword_140025058 < 3 )
      {
        if ( _R8 <= 0x800 || (dword_1400260D0 & 2) == 0 )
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
        sub_140018AA0(_RCX, _RDX, _R8);
        return;
      }
      if ( _R8 > 0x2000 && _R8 <= 0x180000 && (dword_1400260D0 & 2) != 0 )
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
              vmovdqu ymm1, ymmword ptr [rdx+r9-100h]; jumptable 0000000140018D22 case 8
              vmovdqu ymmword ptr [rcx+r9-100h], ymm1
            }
LABEL_32:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-0E0h]; jumptable 0000000140018D22 case 7
              vmovdqu ymmword ptr [rcx+r9-0E0h], ymm1
            }
LABEL_33:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-0C0h]; jumptable 0000000140018D22 case 6
              vmovdqu ymmword ptr [rcx+r9-0C0h], ymm1
            }
LABEL_34:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-0A0h]; jumptable 0000000140018D22 case 5
              vmovdqu ymmword ptr [rcx+r9-0A0h], ymm1
            }
LABEL_35:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-80h]; jumptable 0000000140018D22 case 4
              vmovdqu ymmword ptr [rcx+r9-80h], ymm1
            }
LABEL_36:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-60h]; jumptable 0000000140018D22 case 3
              vmovdqu ymmword ptr [rcx+r9-60h], ymm1
            }
LABEL_37:
            __asm
            {
              vmovdqu ymm1, ymmword ptr [rdx+r9-40h]; jumptable 0000000140018D22 case 2
              vmovdqu ymmword ptr [rcx+r9-40h], ymm1
            }
LABEL_38:
            __asm { vmovdqu ymmword ptr [rcx+r8-20h], ymm5; jumptable 0000000140018D22 case 1 }
LABEL_39:
            __asm
            {
              vmovdqu ymmword ptr [rax], ymm0; jumptable 0000000140018D22 case 0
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
            vmovdqu ymm1, ymmword ptr [rdx+r9-100h]; jumptable 0000000140018E52 case 8
            vmovntdq ymmword ptr [rcx+r9-100h], ymm1
          }
LABEL_43:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-0E0h]; jumptable 0000000140018E52 case 7
            vmovntdq ymmword ptr [rcx+r9-0E0h], ymm1
          }
LABEL_44:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-0C0h]; jumptable 0000000140018E52 case 6
            vmovntdq ymmword ptr [rcx+r9-0C0h], ymm1
          }
LABEL_45:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-0A0h]; jumptable 0000000140018E52 case 5
            vmovntdq ymmword ptr [rcx+r9-0A0h], ymm1
          }
LABEL_46:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-80h]; jumptable 0000000140018E52 case 4
            vmovntdq ymmword ptr [rcx+r9-80h], ymm1
          }
LABEL_47:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-60h]; jumptable 0000000140018E52 case 3
            vmovntdq ymmword ptr [rcx+r9-60h], ymm1
          }
LABEL_48:
          __asm
          {
            vmovdqu ymm1, ymmword ptr [rdx+r9-40h]; jumptable 0000000140018E52 case 2
            vmovntdq ymmword ptr [rcx+r9-40h], ymm1
          }
LABEL_49:
          __asm { vmovdqu ymmword ptr [rcx+r8-20h], ymm5; jumptable 0000000140018E52 case 1 }
LABEL_50:
          __asm { vmovdqu ymmword ptr [rax], ymm0; jumptable 0000000140018E52 case 0 }
          _mm_sfence();
          __asm { vzeroupper }
          break;
      }
      return;
  }
}


// --- Function: sub_1400191FC ---
__int64 __fastcall sub_1400191FC(__int64 a1, __int64 a2, __int64 a3)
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
  sub_140006838(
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


// --- Function: sub_1400193BD ---
__int64 __fastcall sub_1400193BD(int **a1, __int64 a2)
{
  int v2; // ecx

  *(_QWORD *)(a2 + 40) = a1;
  v2 = **a1;
  *(_DWORD *)(a2 + 36) = v2;
  *(_DWORD *)(a2 + 32) = v2 == -529697949;
  return *(unsigned int *)(a2 + 32);
}


// --- Function: sub_140019453 ---
void __fastcall sub_140019453(__int64 a1, __int64 a2)
{
  sub_140010CE8(**(_DWORD **)(a2 + 104));
}


// --- Function: sub_1400194D6 ---
void __fastcall sub_1400194D6(__int64 a1, __int64 a2)
{
  sub_1400072EC(*(_QWORD *)(a2 + 64));
}


// --- Function: sub_140019508 ---
void __fastcall sub_140019508(__int64 a1, __int64 a2)
{
  sub_140010F30(*(_DWORD *)(a2 + 96));
}


