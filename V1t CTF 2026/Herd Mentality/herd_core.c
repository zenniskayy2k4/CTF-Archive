
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdbool.h>
#define _OWORD __int128
#define _DWORD uint32_t
#define _WORD uint16_t
#define _QWORD uint64_t
#define _BYTE uint8_t
#define BYTE2(x) ((uint8_t)(((uint32_t)(x)>>16)&0xff))
#define HIWORD(x) ((uint16_t)(((uint32_t)(x)>>16)&0xffff))
static inline uint8_t __ROR1__(uint8_t x,unsigned int n){n&=7; return n?(uint8_t)((x>>n)|(x<<(8-n))):x;}
static inline uint32_t __ROR4__(uint32_t x,unsigned int n){n&=31; return n?(x>>n)|(x<<(32-n)):x;}
static inline int _bittest(int *p,int b){return (((uint32_t)*p)>>b)&1;}
void *lpBaseAddress;
int dword_140025A74;
long long qword_140027CF0;
uint8_t byte_140022718[64]={73,35,167,1,135,208,50,15,7,32,199,172,181,133,95,128,39,136,129,20,74,63,6,162,209,116,121,31,65,172,225,172,184,255,175,88,25,21,40,252,137,132,0,0,0,0,0,0,0,0,0,0,0,0,0,0,136,51,171,169,129,118,67,38};
uint8_t byte_1400226B0[128]={198,176,247,157,84,40,194,114,200,147,57,134,134,156,248,77,135,34,8,192,119,17,241,1,87,250,79,79,150,27,47,234,127,18,170,173,250,9,55,71,27,149,126,36,14,35,96,61,67,130,158,80,57,44,205,4,205,131,10,146,51,180,75,166,132,170,93,22,124,246,50,212,97,99,179,198,223,13,103,61,235,66,102,49,198,146,30,180,113,70,79,53,70,70,15,225,4,7,5,6,6,10,0,0,73,35,167,1,135,208,50,15,7,32,199,172,181,133,95,128,39,136,129,20,74,63,6,162};
uint8_t byte_140022750[96]={136,51,171,169,129,118,67,38,249,104,186,239,181,210,55,27,75,149,178,133,17,83,89,199,109,237,186,246,46,216,163,67,63,75,78,1,249,85,96,214,226,118,107,60,75,249,229,108,32,41,198,21,252,92,44,98,40,39,184,166,234,240,152,109,210,144,125,209,5,86,146,252,119,175,118,215,61,34,242,37,16,16,165,29,94,89,246,91,125,254,215,150,2,84,194,231};
uint8_t byte_140022870[96]={12,226,42,228,221,217,120,45,108,122,107,32,35,134,235,244,95,240,113,232,180,142,129,46,187,96,83,193,214,80,61,190,170,44,129,25,107,43,76,118,19,193,39,195,37,133,75,57,170,55,204,182,51,110,87,34,99,183,55,26,66,189,134,79,161,96,191,130,199,101,247,55,5,26,197,194,213,7,196,238,69,8,179,50,205,188,195,33,156,79,226,53,90,180,72,116};
uint32_t dword_1400227B0[19]={3,7,9,11,13,17,19,21,23,27,29,31,33,37,39,41,43,47,49};
uint32_t unk_1400228D0[3]={10,15,20};
#define unk_140022870 byte_140022870[0]
#define unk_140022750 byte_140022750[0]
void sub_140001D20(int a1,long long a3){}
char  sub_1400011F0(int a1, unsigned int a2)
{
  long long v2; // rsi
  _DWORD *v4; // r10
  int v5; // er14
  unsigned int v6; // er9
  signed int v7; // ebp
  char *v8; // rax
  int v9; // er15
  int v10; // er13
  int v11; // edi
  long long v12; // rcx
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
    v10 = dword_1400227B0[((unsigned long long)((-2073254261
                                             * ((2146121005 * (v6 ^ HIWORD(v6))) ^ ((2146121005 * (v6 ^ HIWORD(v6))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v6 ^ HIWORD(v6))) ^ ((2146121005 * (v6 ^ HIWORD(v6))) >> 15))) >> 16)) >> 8)
                        % 0x13];
    while ( v5 < *(_DWORD *)v8 )
    {
      v11 = v7 % 100;
      if ( (unsigned int)(v7 % 100) <= 0x63 && v4[6 * v11 + 142] )
      {
        v12 = 0LL;
        while ( *((unsigned char *)v4 + v12 + 54) != v11 )
        {
          if ( ++v12 >= 6 )
          {
            v13 = 0;
            if ( (int)v2 > 0 )
            {
              while ( !(unsigned char)sub_1400011F0((unsigned int)v11, v13) )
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


char  sub_140001390(unsigned int a1)
{
  long long i; // rax
  long long v2; // rax
  int v4; // er11
  int v5; // er11

  for ( i = 0LL; i < 6; ++i )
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
  if ( (unsigned int)v2 < 6 && *((unsigned char *)lpBaseAddress + v2 + 54) == a1 )
    return 1;
  if ( sub_1400011F0(a1, 0) )
    return 5;
  if ( sub_1400011F0(a1, 1u) )
    return 2;
  return (sub_1400011F0(a1, 2u) == 0) + 3;
}


long long  sub_140001440(int a1, long long a2, unsigned char *a3)
{
  long long v4; // r15
  unsigned char v5; // si
  char v6; // r12
  unsigned char v7; // r8
  long long result; // rax
  unsigned char v9; // di
  unsigned char *v10; // r8
  unsigned char v11; // r14
  int v12; // ebx
  char v13; // r10
  char v14; // dl
  char v15; // r10
  unsigned char v16; // dl

  v4 = 7LL * a1;
  v5 = 0;
  v6 = 29 * a1;
  v7 = ((29 * a1 - 89) ^ __ROR1__(
                           byte_140022718[v4],
                           (a1
                          - -3
                          * (((int)((unsigned long long)(1717986919LL * a1) >> 32) >> 1 < 0)
                           + ((int)((unsigned long long)(1717986919LL * a1) >> 32) >> 1))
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
    v10 = (unsigned char *)(a2 + 2);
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


long long  sub_140001680(int a1, long long a2)
{
  _DWORD *v4; // r14
  unsigned int v5; // ecx
  int v6; // er9
  bool v7; // zf
  int v8; // ecx
  unsigned int v9; // ecx
  unsigned int v10; // ecx
  unsigned int v11; // ecx
  long long result; // rax
  unsigned int v13; // esi
  unsigned int v14; // er12
  int i; // er15
  long long v16; // rbp
  _DWORD *v17; // rbp
  long long v18; // r11
  long long v19; // rax
  long long v20; // rax
  unsigned char v21; // r10
  int v22; // er11
  int v23; // er11
  char v24; // r15
  unsigned char v25; // di
  long long v26; // rcx
  long long v27; // rsi
  unsigned int v28; // er8
  unsigned int v29; // ecx
  unsigned int v30; // edx
  unsigned int v31; // er13
  unsigned char *v32; // rbp
  int v33; // er11
  int v34; // er10
  unsigned char *v35; // r8
  unsigned char *v36; // r9
  long long v37; // rdi
  int v38; // edx
  unsigned char v39; // al
  unsigned char v40; // si
  unsigned char *v41; // r10
  long long v42; // rdi
  unsigned char v43; // r11
  unsigned char v44; // r9
  int v45; // eax
  int v46; // er8
  long long v47; // rdx
  unsigned int v48; // er8
  unsigned int v49; // edx
  unsigned int v51; // [rsp+78h] [rbp+10h]
  int v52; // [rsp+78h] [rbp+10h]
  unsigned int v53; // [rsp+80h] [rbp+18h]
  unsigned int v54; // [rsp+88h] [rbp+20h]

  *(_OWORD *)a2 = 0LL;
  *(_OWORD *)(a2 + 16) = 0LL;
  *(_OWORD *)(a2 + 32) = 0LL;
  *(_QWORD *)(a2 + 48) = 0LL;
  sub_140001440(a1, a2, (unsigned char *)(a2 + 6));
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
    v16 = (v14 & 0x7F) + 4LL * (v14 & 0x7F) + 742;
    v7 = v4[v16] == v14;
    v17 = &v4[v16];
    if ( v7 && *((_BYTE *)v17 + 16) < 0x64u )
    {
      v18 = *((unsigned char *)v17 + 16);
      v19 = 0LL;
      if ( *((_BYTE *)v17 + 17) == 2 )
      {
        while ( *((_BYTE *)v4 + v19 + 54) < 0x64u )
        {
          if ( ++v19 >= 6 )
          {
            if ( !v4[6 * *((unsigned char *)v17 + 16) + 142] )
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
                if ( (unsigned int)v20 < 6 && *((unsigned char *)v4 + v20 + 54) == (_DWORD)v18 )
                {
                  v21 = 1;
                }
                else if ( sub_1400011F0(v18, 0) )
                {
                  v21 = 5;
                }
                else if ( sub_1400011F0(v18, 1u) )
                {
                  v21 = 2;
                }
                else
                {
                  v21 = (sub_1400011F0(v18, 2u) == 0) + 3;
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
        v26 = a2 + 2LL * v25;
        if ( *((_BYTE *)v17 + 17) == *(_BYTE *)(v26 + v25) && v21 == *(_BYTE *)(v26 + v25 + 1) )
        {
          v27 = *(unsigned char *)(a2 + v25 + 7);
          v24 = 1;
          if ( (unsigned char)v27 < *(_BYTE *)(v26 + v25 + 2) )
          {
            *(_BYTE *)(a2 + v25 + 7) = v27 + 1;
            v28 = (-2073254261
                 * ((2146121005
                   * (v17[3] ^ (-1028477387 * *((unsigned char *)v17 + 16)) ^ ((v17[3] ^ (-1028477387
                                                                                          * (unsigned int)*((unsigned char *)v17 + 16))) >> 16))) ^ ((2146121005 * (v17[3] ^ (-1028477387 * *((unsigned char *)v17 + 16)) ^ ((v17[3] ^ (-1028477387 * (unsigned int)*((unsigned char *)v17 + 16))) >> 16))) >> 15))) ^ v4[2] ^ v4[6] ^ v17[2] ^ ((-2073254261 * ((2146121005 * (v17[3] ^ (-1028477387 * *((unsigned char *)v17 + 16)) ^ ((v17[3] ^ (-1028477387 * (unsigned int)*((unsigned char *)v17 + 16))) >> 16))) ^ ((2146121005 * (v17[3] ^ (-1028477387 * *((unsigned char *)v17 + 16)) ^ ((v17[3] ^ (-1028477387 * (unsigned int)*((unsigned char *)v17 + 16))) >> 16))) >> 15))) >> 16) ^ (16777619 * *v17) ^ (668265261 * *((unsigned char *)v17 + 17)) ^ (-2048144789 * v17[1]) ^ (-1798288965 * (a1 + 1)) ^ (374761393 * v21) ^ (2135587861 * (v27 + 1)) ^ (-1640531527 * (v25 + 1));
            v29 = -2073254261 * ((2146121005 * (v28 ^ HIWORD(v28))) ^ ((2146121005 * (v28 ^ HIWORD(v28))) >> 15));
            v30 = v29 ^ (*(_DWORD *)(a2 + 12) << 7) ^ ((*(_DWORD *)(a2 + 12) ^ (v29 >> 13)) >> 3);
            *(_DWORD *)(a2 + 12) = (-2073254261
                                  * ((2146121005 * (v30 ^ HIWORD(v30))) ^ ((2146121005 * (v30 ^ HIWORD(v30))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v30 ^ HIWORD(v30))) ^ ((2146121005 * (v30 ^ HIWORD(v30))) >> 15))) >> 16);
            if ( v25 < 2u && (unsigned char)v27 < 4u )
              *(_DWORD *)(a2 + 4 * (v27 + 4LL * v25) + 20) = v17[3];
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
        if ( (unsigned char)(*((_BYTE *)v17 + 17) - 1) <= 2u )
          ++*(_BYTE *)(a2 + 10);
      }
      i = 0;
    }
    ++v14;
  }
  v31 = *(unsigned char *)(a2 + 6);
  v32 = (unsigned char *)(a2 + 7);
  *(_BYTE *)(a2 + 11) = 1;
  v33 = 0;
  v34 = 0;
  if ( (_BYTE)v31 )
  {
    v35 = (unsigned char *)(a2 + 7);
    v36 = (unsigned char *)(a2 + 2);
    v37 = v31;
    do
    {
      v38 = *v36;
      v39 = *v35;
      if ( *v35 >= (unsigned char)v38 )
        v39 = *v36;
      v34 += v38;
      v33 += v39;
      if ( *v35 < (unsigned char)v38 )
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
  v52 = 100;
  if ( (_BYTE)v31 )
  {
LABEL_56:
    v41 = (unsigned char *)(a2 + 1);
    v42 = 0LL;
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
          v47 = (uint32_t) -2073254261 * ((2146121005 * (v48 ^ HIWORD(v48))) ^ ((2146121005 * (v48 ^ HIWORD(v48))) >> 15));
          v45 = (-2073254261
               * ((2146121005
                 * (v47 ^ (32 * v45) ^ ((v45 ^ ((unsigned int)v47 >> 14)) >> 2) ^ (((unsigned int)v47 ^ (32 * v45) ^ ((v45 ^ ((unsigned int)v47 >> 14)) >> 2)) >> 16))) ^ ((2146121005 * ((unsigned int)v47 ^ (32 * v45) ^ ((v45 ^ ((unsigned int)v47 >> 14)) >> 2) ^ (((unsigned int)v47 ^ (32 * v45) ^ ((v45 ^ ((unsigned int)v47 >> 14)) >> 2)) >> 16))) >> 15))) ^ ((-2073254261 * ((2146121005 * ((unsigned int)v47 ^ (32 * v45) ^ ((v45 ^ ((unsigned int)v47 >> 14)) >> 2) ^ (((unsigned int)v47 ^ (32 * v45) ^ ((v45 ^ ((unsigned int)v47 >> 14)) >> 2)) >> 16))) ^ ((2146121005 * ((unsigned int)v47 ^ (32 * v45) ^ ((v45 ^ ((unsigned int)v47 >> 14)) >> 2) ^ (((unsigned int)v47 ^ (32 * v45) ^ ((v45 ^ ((unsigned int)v47 >> 14)) >> 2)) >> 16))) >> 15))) >> 16);
          *(_DWORD *)(a2 + 16) = v45;
        }
        while ( v44 < v43 );
      }
      ++v40;
      ++v32;
      v42 += 4LL;
      v41 += 3;
    }
    while ( v40 < (unsigned char)v31 );
    v4 = lpBaseAddress;
    i = 0;
  }
  if ( a1 >= 0 )
    i = a1;
  if ( i >= 6 )
    i = 5;
  v49 = (-2073254261
       * ((2146121005
         * (v4[6] ^ v4[1] ^ v4[2] ^ (1831565813 * (i + 1)) ^ ((v4[6] ^ v4[1] ^ v4[2] ^ (unsigned int)(1831565813 * (i + 1))) >> 16))) ^ ((2146121005 * (v4[6] ^ v4[1] ^ v4[2] ^ (1831565813 * (i + 1)) ^ ((v4[6] ^ v4[1] ^ v4[2] ^ (unsigned int)(1831565813 * (i + 1))) >> 16))) >> 15))) ^ v4[6] ^ *(_DWORD *)(a2 + 12) ^ v4[3] ^ ((-2073254261 * ((2146121005 * (v4[6] ^ v4[1] ^ v4[2] ^ (1831565813 * (i + 1)) ^ ((v4[6] ^ v4[1] ^ v4[2] ^ (unsigned int)(1831565813 * (i + 1))) >> 16))) ^ ((2146121005 * (v4[6] ^ v4[1] ^ v4[2] ^ (1831565813 * (i + 1)) ^ ((v4[6] ^ v4[1] ^ v4[2] ^ (unsigned int)(1831565813 * (i + 1))) >> 16))) >> 15))) >> 16) ^ ((unsigned char)v52 << 24);
  result = (-2073254261 * ((2146121005 * (v49 ^ HIWORD(v49))) ^ ((2146121005 * (v49 ^ HIWORD(v49))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v49 ^ HIWORD(v49))) ^ ((2146121005 * (v49 ^ HIWORD(v49))) >> 15))) >> 16);
  *(_DWORD *)(a2 + 52) = result;
  return result;
}


void  sub_1400022F0(signed int a1, unsigned char a2, long long a3)
{
  int v3; // esi
  long long v4; // r9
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
  long long v21; // rbp
  long long v22; // rbx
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
  long long v36; // r8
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
  long long v54; // r9
  char v55; // al
  char v56; // cl
  unsigned int v57; // er8
  _DWORD *v58; // r15
  unsigned short v59; // r8
  int v60; // er14
  char *v61; // r9
  int v62; // ecx
  int v63; // er11
  long long *v64; // r10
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
  long long v85; // [rsp+58h] [rbp-90h]
  unsigned int v86; // [rsp+60h] [rbp-88h]
  char v87; // [rsp+64h] [rbp-84h]
  _BYTE *v89; // [rsp+78h] [rbp-70h]
  char *v90; // [rsp+80h] [rbp-68h]
  long long v91; // [rsp+88h] [rbp-60h]
  struct { long long v92; char v93; char v94; char v95; char v96; char v97; char v98; char v99; char v100; } vv;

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
          v8 = ((unsigned char)(-117 * v7) ^ (unsigned char)((-2073254261 * v7) >> 16)) & 1;
        }
        v73 = v8;
        if ( !a1 && a2 != 1 )
        {
          v9 = (2146121005
              * (*((_DWORD *)lpBaseAddress + 2) ^ dword_140025A74 ^ ((*((_DWORD *)lpBaseAddress + 2) ^ (unsigned int)dword_140025A74) >> 16))) ^ ((2146121005 * (*((_DWORD *)lpBaseAddress + 2) ^ dword_140025A74 ^ ((*((_DWORD *)lpBaseAddress + 2) ^ (unsigned int)dword_140025A74) >> 16))) >> 15);
          v8 = ((unsigned char)(-117 * v9) ^ (unsigned char)((-2073254261 * v9) >> 16)) & 1;
          v73 = v8;
        }
        if ( (unsigned int)v8 <= 1 )
        {
          v10 = (char *)lpBaseAddress + 44 * a1 + 304;
          v83 = 1 << v8;
          v90 = v10;
          v11 = 988916676;
          v12 = v10[9];
          if ( ((unsigned char)v12 & (unsigned char)(1 << v8)) == 0 )
          {
            v78 = 0;
            v75 = 0;
            v79 = -945509662;
            v80 = -911337803;
            v13 = &unk_140022870;
            v14 = &unk_140022870;
            v91 = 16LL * a1;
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
            v85 = 16LL * v8;
            v19 = v8 + a1 + 2;
            vv.v92 = (long long)v13 + 16 * a1;
            v20 = 0;
            v21 = vv.v92;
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
            v36 = 16LL * v3;
            v37 = (-2073254261
                 * ((2146121005
                   * (v5[6] ^ v5[1] ^ v5[2] ^ (1831565813 * (v31 + 1)) ^ ((v5[6] ^ v5[1] ^ v5[2] ^ (unsigned int)(1831565813 * (v31 + 1))) >> 16))) ^ ((2146121005 * (v5[6] ^ v5[1] ^ v5[2] ^ (1831565813 * (v31 + 1)) ^ ((v5[6] ^ v5[1] ^ v5[2] ^ (unsigned int)(1831565813 * (v31 + 1))) >> 16))) >> 15))) ^ v30 ^ v5[6] ^ v5[3] ^ ((-2073254261 * ((2146121005 * (v5[6] ^ v5[1] ^ v5[2] ^ (1831565813 * (v31 + 1)) ^ ((v5[6] ^ v5[1] ^ v5[2] ^ (unsigned int)(1831565813 * (v31 + 1))) >> 16))) ^ ((2146121005 * (v5[6] ^ v5[1] ^ v5[2] ^ (1831565813 * (v31 + 1)) ^ ((v5[6] ^ v5[1] ^ v5[2] ^ (unsigned int)(1831565813 * (v31 + 1))) >> 16))) >> 15))) >> 16) ^ (*(unsigned char *)(v4 + 9) << 24);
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
              *((_BYTE *)&vv.v92 + v33) = v47 ^ v48;
              v50 = v72 ^ (-1602871963 * (v3 + 1)) ^ v11 ^ v67;
              v51 = v50 ^ 0xD429F1CC;
              v52 = 2146121005 * (v50 ^ 0xED2672FB ^ ((v50 ^ 0xED2672FB) >> 16));
              v53 = -2073254261 * ((2146121005 * (v51 ^ HIWORD(v51))) ^ ((2146121005 * (v51 ^ HIWORD(v51))) >> 15));
              v54 = v33 + 1LL;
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
              v36 = 16LL * v3;
              v32 = v70;
              v33 += 2;
              v38 = v67;
              v11 += 494458338;
              *((_BYTE *)&vv.v92 + v54) = v55 ^ v56;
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
            v62 = (unsigned char)v90[8];
            v61[68] = v62;
            if ( (_BYTE)v62 )
            {
              v63 = v62;
              v64 = &vv.v92;
              do
              {
                v64 = (long long *)((char *)v64 + 1);
                v65 = 17 * v60++;
                v59 = (32 * v59) ^ (unsigned char)(*((_BYTE *)v64 - 1) ^ v65) ^ (v59 >> 1);
              }
              while ( v60 < v63 );
            }
            *((_WORD *)v61 + 35) = v59 ^ *(_WORD *)(a3 + 14) ^ *(_WORD *)(a3 + 52);
            *((_QWORD *)v61 + 9) = vv.v92;
            v61[80] = vv.v93;
            v61[81] = vv.v94;
            v61[82] = vv.v95;
            v61[83] = vv.v96;
            v61[84] = vv.v97;
            v61[85] = vv.v98;
            v61[86] = vv.v99;
            v61[87] = vv.v100;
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


long long sub_140001520()
{
  long long v0; // r9
  int v1; // er10
  unsigned int v2; // ebx
  int v3; // er11
  long long v4; // rdi
  _DWORD *v5; // r8
  unsigned int v6; // ecx
  int v7; // eax
  unsigned int v8; // edx
  unsigned int v9; // eax
  unsigned int v10; // edx
  unsigned int v11; // ecx
  unsigned int v12; // ecx
  unsigned int v13; // ecx
  unsigned int v14; // ecx
  int v15; // eax
  int v16; // ecx
  unsigned int v17; // ecx
  unsigned char v18; // r8
  int i; // er10
  unsigned char v20; // r8
  int v21; // er11
  int v22; // ecx
  _BYTE *v23; // rax
  unsigned char v24; // r8
  int v25; // er11
  int v26; // ecx
  _BYTE *v27; // rax
  unsigned char v28; // r8
  int v29; // er11
  int v30; // ecx
  _BYTE *v31; // rax
  unsigned char v32; // r8
  int v33; // er11
  int v34; // ecx
  _BYTE *v35; // rax
  unsigned int v36; // ebx
  unsigned char v37; // r8
  int v38; // er11
  int v39; // ecx
  _BYTE *v40; // rax
  long long result; // rax

  v0 = qword_140027CF0;
  v1 = 0;
  v2 = -1052792407;
  v3 = 0;
  v4 = 10LL;
  v5 = (_DWORD *)(qword_140027CF0 + 592);
  do
  {
    v6 = 2146121005
       * (*v5 ^ (-2073254261
               * ((2146121005 * (v2 ^ *(v5 - 6) ^ v3 ^ ((v2 ^ *(v5 - 6) ^ v3) >> 16))) ^ ((2146121005
                                                                                         * (v2 ^ *(v5 - 6) ^ v3 ^ ((v2 ^ *(v5 - 6) ^ v3) >> 16))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v2 ^ *(v5 - 6) ^ v3 ^ ((v2 ^ *(v5 - 6) ^ v3) >> 16))) ^ ((2146121005 * (v2 ^ *(v5 - 6) ^ v3 ^ ((v2 ^ *(v5 - 6) ^ v3) >> 16))) >> 15))) >> 16) ^ (-1640531527 - v1) ^ ((*v5 ^ (-2073254261 * ((2146121005 * (v2 ^ *(v5 - 6) ^ v3 ^ ((v2 ^ *(v5 - 6) ^ v3) >> 16))) ^ ((2146121005 * (v2 ^ *(v5 - 6) ^ v3 ^ ((v2 ^ *(v5 - 6) ^ v3) >> 16))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v2 ^ *(v5 - 6) ^ v3 ^ ((v2 ^ *(v5 - 6) ^ v3) >> 16))) ^ ((2146121005 * (v2 ^ *(v5 - 6) ^ v3 ^ ((v2 ^ *(v5 - 6) ^ v3) >> 16))) >> 15))) >> 16) ^ (-1640531527 - v1)) >> 16));
    v7 = v6 ^ (v6 >> 15);
    v8 = ((-2073254261
         * ((2146121005
           * (((unsigned int)(-2073254261 * v7) >> 16) ^ v5[6] ^ (1013904242 - v1) ^ (-2073254261 * v7) ^ ((((unsigned int)(-2073254261 * v7) >> 16) ^ v5[6] ^ (1013904242 - v1) ^ (-2073254261 * v7)) >> 16))) ^ ((2146121005 * (((unsigned int)(-2073254261 * v7) >> 16) ^ v5[6] ^ (1013904242 - v1) ^ (-2073254261 * v7) ^ ((((unsigned int)(-2073254261 * v7) >> 16) ^ v5[6] ^ (1013904242 - v1) ^ (-2073254261 * v7)) >> 16))) >> 15))) >> 16) ^ v5[12] ^ (-626627285 - v1) ^ (-2073254261 * ((2146121005 * (((unsigned int)(-2073254261 * v7) >> 16) ^ v5[6] ^ (1013904242 - v1) ^ (-2073254261 * v7) ^ ((((unsigned int)(-2073254261 * v7) >> 16) ^ v5[6] ^ (1013904242 - v1) ^ (-2073254261 * v7)) >> 16))) ^ ((2146121005 * (((unsigned int)(-2073254261 * v7) >> 16) ^ v5[6] ^ (1013904242 - v1) ^ (-2073254261 * v7) ^ ((((unsigned int)(-2073254261 * v7) >> 16) ^ v5[6] ^ (1013904242 - v1) ^ (-2073254261 * v7)) >> 16))) >> 15)));
    v9 = (2146121005 * (v8 ^ HIWORD(v8))) ^ ((2146121005 * (v8 ^ HIWORD(v8))) >> 15);
    v10 = ((-2073254261
          * ((2146121005
            * (((-2073254261 * v9) >> 16) ^ v5[18] ^ (2027808484 - v1) ^ (-2073254261 * v9) ^ ((((-2073254261 * v9) >> 16) ^ v5[18] ^ (2027808484 - v1) ^ (-2073254261 * v9)) >> 16))) ^ ((2146121005 * (((-2073254261 * v9) >> 16) ^ v5[18] ^ (2027808484 - v1) ^ (-2073254261 * v9) ^ ((((-2073254261 * v9) >> 16) ^ v5[18] ^ (2027808484 - v1) ^ (-2073254261 * v9)) >> 16))) >> 15))) >> 16) ^ v5[24] ^ (387276957 - v1) ^ (-2073254261 * ((2146121005 * (((-2073254261 * v9) >> 16) ^ v5[18] ^ (2027808484 - v1) ^ (-2073254261 * v9) ^ ((((-2073254261 * v9) >> 16) ^ v5[18] ^ (2027808484 - v1) ^ (-2073254261 * v9)) >> 16))) ^ ((2146121005 * (((-2073254261 * v9) >> 16) ^ v5[18] ^ (2027808484 - v1) ^ (-2073254261 * v9) ^ ((((-2073254261 * v9) >> 16) ^ v5[18] ^ (2027808484 - v1) ^ (-2073254261 * v9)) >> 16))) >> 15)));
    v11 = 2146121005 * (v10 ^ HIWORD(v10));
    v5 += 60;
    v3 += 774553914;
    v12 = 2146121005
        * (((-2073254261 * (v11 ^ (v11 >> 15))) >> 16) ^ *(v5 - 30) ^ (-1253254570 - v1) ^ (-2073254261
                                                                                          * (v11 ^ (v11 >> 15))) ^ ((((-2073254261 * (v11 ^ (v11 >> 15))) >> 16) ^ *(v5 - 30) ^ (-1253254570 - v1) ^ (-2073254261 * (v11 ^ (v11 >> 15)))) >> 16));
    v13 = 2146121005
        * (((-2073254261 * (v12 ^ (v12 >> 15))) >> 16) ^ *(v5 - 24) ^ (1401181199 - v1) ^ (-2073254261
                                                                                         * (v12 ^ (v12 >> 15))) ^ ((((-2073254261 * (v12 ^ (v12 >> 15))) >> 16) ^ *(v5 - 24) ^ (1401181199 - v1) ^ (-2073254261 * (v12 ^ (v12 >> 15)))) >> 16));
    v14 = 2146121005
        * (((-2073254261 * (v13 ^ (v13 >> 15))) >> 16) ^ *(v5 - 18) ^ (-239350328 - v1) ^ (-2073254261
                                                                                         * (v13 ^ (v13 >> 15))) ^ ((((-2073254261 * (v13 ^ (v13 >> 15))) >> 16) ^ *(v5 - 18) ^ (-239350328 - v1) ^ (-2073254261 * (v13 ^ (v13 >> 15)))) >> 16));
    v15 = v14 ^ (v14 >> 15);
    v16 = *(v5 - 12) ^ (-1879881855 - v1);
    v1 -= 774553914;
    v17 = 2146121005
        * (((unsigned int)(-2073254261 * v15) >> 16) ^ v16 ^ (-2073254261 * v15) ^ ((((unsigned int)(-2073254261 * v15) >> 16) ^ v16 ^ (-2073254261 * v15)) >> 16));
    v2 = (-2073254261 * (v17 ^ (v17 >> 15))) ^ ((-2073254261 * (v17 ^ (v17 >> 15))) >> 16);
    --v4;
  }
  while ( v4 );
  v18 = ((-2073254261
        * ((2146121005
          * (*(_DWORD *)(qword_140027CF0 + 4) ^ v2 ^ 0x7F4A7C15 ^ ((*(_DWORD *)(qword_140027CF0 + 4) ^ v2 ^ 0x7F4A7C15) >> 16))) ^ ((2146121005 * (*(_DWORD *)(qword_140027CF0 + 4) ^ v2 ^ 0x7F4A7C15 ^ ((*(_DWORD *)(qword_140027CF0 + 4) ^ v2 ^ 0x7F4A7C15) >> 16))) >> 15))) ^ ((-2073254261 * ((2146121005 * (*(_DWORD *)(qword_140027CF0 + 4) ^ v2 ^ 0x7F4A7C15 ^ ((*(_DWORD *)(qword_140027CF0 + 4) ^ v2 ^ 0x7F4A7C15) >> 16))) ^ ((2146121005 * (*(_DWORD *)(qword_140027CF0 + 4) ^ v2 ^ 0x7F4A7C15 ^ ((*(_DWORD *)(qword_140027CF0 + 4) ^ v2 ^ 0x7F4A7C15) >> 16))) >> 15))) >> 16))
      % 0x64;
  for ( i = 0; i < 200; ++i )
  {
    if ( *(_DWORD *)(qword_140027CF0 + 24LL * v18 + 568) && (*(_BYTE *)(qword_140027CF0 + 24LL * v18 + 586) & 4) == 0 )
      break;
    v18 = ((unsigned int)v18 + 7) % 0x64;
  }
  *(_BYTE *)(qword_140027CF0 + 54) = v18;
  v20 = ((-2073254261
        * ((2146121005 * (*(_DWORD *)(v0 + 4) ^ v2 ^ 0xFE94F82A ^ ((*(_DWORD *)(v0 + 4) ^ v2 ^ 0xFE94F82A) >> 16))) ^ ((2146121005 * (*(_DWORD *)(v0 + 4) ^ v2 ^ 0xFE94F82A ^ ((*(_DWORD *)(v0 + 4) ^ v2 ^ 0xFE94F82A) >> 16))) >> 15))) ^ ((-2073254261 * ((2146121005 * (*(_DWORD *)(v0 + 4) ^ v2 ^ 0xFE94F82A ^ ((*(_DWORD *)(v0 + 4) ^ v2 ^ 0xFE94F82A) >> 16))) ^ ((2146121005 * (*(_DWORD *)(v0 + 4) ^ v2 ^ 0xFE94F82A ^ ((*(_DWORD *)(v0 + 4) ^ v2 ^ 0xFE94F82A) >> 16))) >> 15))) >> 16))
      % 0x64;
  v21 = 0;
  while ( 2 )
  {
    v22 = 0;
    v23 = (_BYTE *)(v0 + 54);
    while ( *v23 != v20 )
    {
      ++v22;
      ++v23;
      if ( v22 >= 1 )
      {
        if ( *(_DWORD *)(v0 + 24LL * v20 + 568) && (*(_BYTE *)(v0 + 24LL * v20 + 586) & 4) == 0 )
          goto LABEL_14;
        break;
      }
    }
    ++v21;
    v20 = ((unsigned int)v20 + 7) % 0x64;
    if ( v21 < 200 )
      continue;
    break;
  }
LABEL_14:
  *(_BYTE *)(v0 + 55) = v20;
  v24 = ((-2073254261
        * ((2146121005 * (*(_DWORD *)(v0 + 4) ^ v2 ^ 0x7DDF743F ^ ((*(_DWORD *)(v0 + 4) ^ v2 ^ 0x7DDF743F) >> 16))) ^ ((2146121005 * (*(_DWORD *)(v0 + 4) ^ v2 ^ 0x7DDF743F ^ ((*(_DWORD *)(v0 + 4) ^ v2 ^ 0x7DDF743F) >> 16))) >> 15))) ^ ((-2073254261 * ((2146121005 * (*(_DWORD *)(v0 + 4) ^ v2 ^ 0x7DDF743F ^ ((*(_DWORD *)(v0 + 4) ^ v2 ^ 0x7DDF743F) >> 16))) ^ ((2146121005 * (*(_DWORD *)(v0 + 4) ^ v2 ^ 0x7DDF743F ^ ((*(_DWORD *)(v0 + 4) ^ v2 ^ 0x7DDF743F) >> 16))) >> 15))) >> 16))
      % 0x64;
  v25 = 0;
  while ( 2 )
  {
    v26 = 0;
    v27 = (_BYTE *)(v0 + 54);
    while ( *v27 != v24 )
    {
      ++v26;
      ++v27;
      if ( v26 >= 2 )
      {
        if ( *(_DWORD *)(v0 + 24LL * v24 + 568) && (*(_BYTE *)(v0 + 24LL * v24 + 586) & 4) == 0 )
          goto LABEL_21;
        break;
      }
    }
    ++v25;
    v24 = ((unsigned int)v24 + 7) % 0x64;
    if ( v25 < 200 )
      continue;
    break;
  }
LABEL_21:
  *(_BYTE *)(v0 + 56) = v24;
  v28 = ((-2073254261
        * ((2146121005 * (*(_DWORD *)(v0 + 4) ^ v2 ^ 0xFD29F054 ^ ((*(_DWORD *)(v0 + 4) ^ v2 ^ 0xFD29F054) >> 16))) ^ ((2146121005 * (*(_DWORD *)(v0 + 4) ^ v2 ^ 0xFD29F054 ^ ((*(_DWORD *)(v0 + 4) ^ v2 ^ 0xFD29F054) >> 16))) >> 15))) ^ ((-2073254261 * ((2146121005 * (*(_DWORD *)(v0 + 4) ^ v2 ^ 0xFD29F054 ^ ((*(_DWORD *)(v0 + 4) ^ v2 ^ 0xFD29F054) >> 16))) ^ ((2146121005 * (*(_DWORD *)(v0 + 4) ^ v2 ^ 0xFD29F054 ^ ((*(_DWORD *)(v0 + 4) ^ v2 ^ 0xFD29F054) >> 16))) >> 15))) >> 16))
      % 0x64;
  v29 = 0;
  while ( 2 )
  {
    v30 = 0;
    v31 = (_BYTE *)(v0 + 54);
    while ( *v31 != v28 )
    {
      ++v30;
      ++v31;
      if ( v30 >= 3 )
      {
        if ( *(_DWORD *)(v0 + 24LL * v28 + 568) && (*(_BYTE *)(v0 + 24LL * v28 + 586) & 4) == 0 )
          goto LABEL_28;
        break;
      }
    }
    ++v29;
    v28 = ((unsigned int)v28 + 7) % 0x64;
    if ( v29 < 200 )
      continue;
    break;
  }
LABEL_28:
  *(_BYTE *)(v0 + 57) = v28;
  v32 = ((-2073254261
        * ((2146121005 * (*(_DWORD *)(v0 + 4) ^ v2 ^ 0x7C746C69 ^ ((*(_DWORD *)(v0 + 4) ^ v2 ^ 0x7C746C69) >> 16))) ^ ((2146121005 * (*(_DWORD *)(v0 + 4) ^ v2 ^ 0x7C746C69 ^ ((*(_DWORD *)(v0 + 4) ^ v2 ^ 0x7C746C69) >> 16))) >> 15))) ^ ((-2073254261 * ((2146121005 * (*(_DWORD *)(v0 + 4) ^ v2 ^ 0x7C746C69 ^ ((*(_DWORD *)(v0 + 4) ^ v2 ^ 0x7C746C69) >> 16))) ^ ((2146121005 * (*(_DWORD *)(v0 + 4) ^ v2 ^ 0x7C746C69 ^ ((*(_DWORD *)(v0 + 4) ^ v2 ^ 0x7C746C69) >> 16))) >> 15))) >> 16))
      % 0x64;
  v33 = 0;
  while ( 2 )
  {
    v34 = 0;
    v35 = (_BYTE *)(v0 + 54);
    while ( *v35 != v32 )
    {
      ++v34;
      ++v35;
      if ( v34 >= 4 )
      {
        if ( *(_DWORD *)(v0 + 24LL * v32 + 568) && (*(_BYTE *)(v0 + 24LL * v32 + 586) & 4) == 0 )
          goto LABEL_35;
        break;
      }
    }
    ++v33;
    v32 = ((unsigned int)v32 + 7) % 0x64;
    if ( v33 < 200 )
      continue;
    break;
  }
LABEL_35:
  *(_BYTE *)(v0 + 58) = v32;
  v36 = *(_DWORD *)(v0 + 4) ^ v2 ^ 0xFBBEE87E;
  v37 = ((-2073254261 * ((2146121005 * (v36 ^ HIWORD(v36))) ^ ((2146121005 * (v36 ^ HIWORD(v36))) >> 15))) ^ ((-2073254261 * ((2146121005 * (v36 ^ HIWORD(v36))) ^ ((2146121005 * (v36 ^ HIWORD(v36))) >> 15))) >> 16))
      % 0x64;
  v38 = 0;
  while ( 2 )
  {
    v39 = 0;
    v40 = (_BYTE *)(v0 + 54);
    while ( *v40 != v37 )
    {
      ++v39;
      ++v40;
      if ( v39 >= 5 )
      {
        if ( *(_DWORD *)(v0 + 24LL * v37 + 568) && (*(_BYTE *)(v0 + 24LL * v37 + 586) & 4) == 0 )
          goto LABEL_42;
        break;
      }
    }
    ++v38;
    v37 = ((unsigned int)v37 + 7) % 0x64;
    if ( v38 < 200 )
      continue;
    break;
  }
LABEL_42:
  *(_BYTE *)(v0 + 59) = v37;
  result = *(unsigned char *)(v0 + 54);
  *(_BYTE *)(v0 + 60) = result;
  return result;
}


static inline uint32_t U(uint64_t x){return (uint32_t)x;}
static inline uint32_t part(uint32_t expr){uint32_t t=2146121005u*(expr^(expr>>16)); return t^(t>>15);} 
static inline uint32_t part2(uint32_t expr){return (uint32_t)((uint32_t)-2073254261 * part(expr));}
static inline uint32_t fmix(uint32_t expr){uint32_t x=part2(expr); return x^(x>>16);} 
uint8_t mem[0x2000];
static inline uint32_t gd(int off){return *(uint32_t*)(mem+off);} static inline void sd(int off,uint32_t v){*(uint32_t*)(mem+off)=v;}
static inline uint16_t gw(int off){return *(uint16_t*)(mem+off);} static inline void sw(int off,uint16_t v){*(uint16_t*)(mem+off)=v;}
void init(uint32_t seed){
 memset(mem,0,sizeof(mem)); lpBaseAddress=mem; qword_140027CF0=(long long)(uintptr_t)mem; sd(0,1212428886); sd(4,seed); sd(8,fmix(seed^0xC0A1C0DEu)); sd(12,fmix(gd(8)^gd(4)^0x6D2B79F5u)^gd(8)^0x9C3E7A11u);
 *(uint32_t*)(mem+54)=0xffffffffu; sd(58,0x00ffffffu);
 for(int i=0;i<100;i++){int off=568+24*i; uint32_t pid=0x5000+i; int parent=i/10; sd(off,pid); sd(off+4,gd(16)); mem[off+16]=i; mem[off+17]=parent; sd(off+18,0x10000); sd(off+12,fmix(gd(4) ^ U(-1640531527u*(uint32_t)parent))); sd(off+8,fmix(pid ^ U(73244475u*i) ^ U(668265261u*parent) ^ (gd(4)+2*gd(8))));}
 sub_140001520(); mem[60]=mem[54];
}
void add_event(int slot,int type){
 sd(16,gd(16)+1); uint32_t ev=gd(20)+1; sd(20,ev); int off=2968+20*(ev&0x7f); sd(off,ev); sd(off+4,gd(16)); sd(off+8,fmix(ev^gd(4)^gd(568+24*slot))); sd(off+12,fmix(gd(8)^gd(568+24*slot+8)^type)); mem[off+16]=slot; mem[off+17]=type; mem[off+18]=0; if(type==1){mem[568+24*slot+18]|=3; mem[61]+=2;} else if(type==2){mem[568+24*slot+18]|=4; mem[61]+=1;} else if(type==3){mem[568+24*slot+18]|=8; mem[61]+=1;}}
void special0(){uint32_t v60=gd(20); uint32_t v61=gd(8)^v60^0xB16B00B5u; sd(24,v60); mem[61]=0; sd(8,fmix(v61)); uint32_t v63=gd(8); sd(12,fmix(v60^gd(4)^v63^0xDA56F3EAu)^v63^0x274F91C5u);} 
uint32_t DFC8[6]={0x3d815bf9,0x3639a2b3,0xc46e38c0,0x518412b6,0x7024a3b7,0xc8d48641};
void sub_11A0(uint32_t a1){uint32_t v1=5; if(a1<6)v1=a1; uint32_t tmp=fmix(gd(8)^gd(4)^gd(24)^U(1831565813u*(v1+1))); sd(12,tmp^gd(8)^U(1850046630u-1640531527u*v1)^__ROR4__(DFC8[v1],(5*v1+7)&31));}
void advance(int c){uint32_t v5=c; uint32_t sel=mem[54+v5]; if(sel>=100 || gd(568+24*sel)==0 || (mem[568+24*sel+18]&4)){uint32_t v9=part2(gd(4)^gd(8)^U(826366253u*(v5+1))); uint32_t v10=v9^(v9>>16); for(int k=0;k<200;k++){uint32_t cand=(v10+11*k)%100; int used=0; for(uint32_t j=0;j<v5;j++) if(mem[54+j]==cand) used=1; if(!used && gd(568+24*cand)!=0 && !(mem[568+24*cand+18]&4)){mem[54+v5]=cand; break;}}}
 uint32_t v14=gd(20); sd(28,v5); mem[60]=mem[54+v5]; sd(24,v14); sd(32,0); mem[61]=0; sd(8,fmix(v14^gd(8)^U(-1640531527u*(v5+1)))); for(uint32_t i=v5+1;i<6;i++){memset(mem+40*i+64,0,40); memset(mem+304+44*i,0,44); sd(36,gd(36)&~(1u<<i));} sub_11A0(v5+1);}
int status_for_event(int slot,int type){
 // direct use sub_140001390 before event; for dead type2, this will be called only before add_event in choosing
 return sub_140001390(slot);
}
int choose_slot(int desired_status,int type){for(int s=0;s<100;s++){ // alive candidates before event
 if(gd(568+24*s) && !(mem[568+24*s+18]&4) && sub_140001390(s)==desired_status) return s;} return -1;}
void fill_stages(int crown,uint8_t *p){for(int pass=0;pass<3 && !(gd(36)&(1u<<crown));pass++){for(int s=0;s<100;s++){if(gd(568+24*s) && !(mem[568+24*s+18]&4)){dword_140025A74=s; uint8_t st=sub_140001390(s); sub_1400022F0(crown,st,(long long)(uintptr_t)p);}}}}
void print_shard(int c){int len=mem[40*c+68]; printf("c%d len=%d seal=%04x shard=",c,len,gw(40*c+70)); for(int i=0;i<len;i++){uint8_t ch=mem[40*c+72+i]; if(ch>=32&&ch<127) putchar(ch); else printf("\\x%02x",ch);} printf("\n");}


int okchar(uint8_t c){ return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'||c=='{'||c=='}'||c=='-'; }
int good_shard_len(int c){ int len=mem[40*c+68]; if(len<=0||len>16) return 0; for(int i=0;i<len;i++){ if(!okchar(mem[40*c+72+i])) return 0; } return 1; }
void get_shard(int c,char *out){int len=mem[40*c+68]; for(int i=0;i<len;i++) out[i]=mem[40*c+72+i]; out[len]=0;}

uint32_t sub_140003120_port(uint8_t a1){
  uint32_t v1=a1;
  uint32_t v2=gd(8);
  uint32_t v3=gd(28);
  int slot=dword_140025A74;
  uint32_t v4=gd(568+24*slot) ^ U(73244475u*(uint32_t)slot) ^ U(668265261u*(uint32_t)mem[568+24*slot+17]) ^ (gd(4)+2*v2);
  uint32_t v6=fmix(v4);
  if(v3>4) return v6;
  uint8_t cnt=0; uint8_t rulesbuf[8]={0};
  sub_140001440((int)v3+1,(long long)(uintptr_t)rulesbuf,&cnt);
  if(!cnt) return v6;
  uint8_t idx=0;
  while(rulesbuf[1+3*idx] != (uint8_t)v1){ if(++idx>=cnt) return v6; }
  uint32_t v9=rulesbuf[3*idx];
  uint32_t expr=U(668265261u*v9) ^ U(374761393u*v1) ^ U((uint32_t)-2048144789u*(v3+2)) ^ 0xC0FFEE11u;
  uint32_t v12=fmix(expr);
  for(int i=16;i<32;i*=2) v12 ^= v12 >> i;
  uint32_t v15=1124208931u*v12;
  for(int j=15;j<32;j*=2) v15 ^= v15 >> j;
  uint32_t v18=493478565u*v15;
  for(int k=16;k<32;k*=2) v18 ^= v18 >> k;
  return v18 ^ v2 ^ v9;
}
void update_all_duck_hashes(void){
  for(int s=0;s<100;s++){
    if(!gd(568+24*s)) continue;
    if(mem[568+24*s+18]&4) continue;
    dword_140025A74=s;
    uint8_t st=sub_140001390((unsigned)s);
    sd(568+24*s+4, gd(16));
    sd(568+24*s+8, sub_140003120_port(st));
    mem[568+24*s+21] = (uint8_t)(fmix(gd(16) ^ gd(568+24*s+8) ^ st) & 0xff);
  }
}
