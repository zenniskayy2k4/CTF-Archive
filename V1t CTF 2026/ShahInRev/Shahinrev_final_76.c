// --- Function: .init_proc ---
__int64 (**init_proc())(void)
{
  __int64 (**result)(void); // rax

  result = &_gmon_start__;
  if ( &_gmon_start__ )
    return (__int64 (**)(void))_gmon_start__();
  return result;
}


// --- Function: sub_1020 ---
void sub_1020()
{
  JUMPOUT(0LL);
}


// --- Function: .__isoc23_strtoul ---
// attributes: thunk
__int64 __isoc23_strtoul()
{
  return _isoc23_strtoul();
}


// --- Function: .puts ---
// attributes: thunk
int puts(const char *s)
{
  return puts(s);
}


// --- Function: .fclose ---
// attributes: thunk
int fclose(FILE *stream)
{
  return fclose(stream);
}


// --- Function: .strlen ---
// attributes: thunk
size_t strlen(const char *s)
{
  return strlen(s);
}


// --- Function: .snprintf ---
// attributes: thunk
int snprintf(char *s, size_t maxlen, const char *format, ...)
{
  return snprintf(s, maxlen, format);
}


// --- Function: .fputs ---
// attributes: thunk
int fputs(const char *s, FILE *stream)
{
  return fputs(s, stream);
}


// --- Function: .fgets ---
// attributes: thunk
char *fgets(char *s, int n, FILE *stream)
{
  return fgets(s, n, stream);
}


// --- Function: .fopen ---
// attributes: thunk
FILE *fopen(const char *filename, const char *modes)
{
  return fopen(filename, modes);
}


// --- Function: __cxa_finalize ---
// attributes: thunk
int __fastcall _cxa_finalize(void *a1)
{
  return __cxa_finalize(a1);
}


// --- Function: main ---
__int64 __fastcall main(int a1, char **a2, char **a3)
{
  int v3; // ebp
  int v4; // ebx
  int v5; // ebx
  __int64 v7; // [rsp+0h] [rbp-C8h] BYREF
  __int64 v8; // [rsp+8h] [rbp-C0h] BYREF
  char s[184]; // [rsp+10h] [rbp-B8h] BYREF

  if ( a1 <= 1 )
  {
    if ( !fgets(s, 160, stdin) )
      return 1LL;
  }
  else
  {
    snprintf(s, 0xA0uLL, format, a2[1]);
  }
  v8 = 0LL;
  v3 = sub_13F0(s, &v8);
  v4 = sub_13A0(s, &v7);
  v5 = sub_1570(&v8) & v3 & (v4 ^ 1);
  if ( v5 )
    sub_1B70(v7);
  else
    puts("no");
  return v5 ^ 1u;
}


// --- Function: start ---
// positive sp value has been detected, the output may be wrong!
void __fastcall __noreturn start(__int64 a1, __int64 a2, void (*a3)(void))
{
  __int64 v3; // rax
  int v4; // esi
  __int64 v5; // [rsp-8h] [rbp-8h] BYREF
  char *retaddr; // [rsp+0h] [rbp+0h] BYREF

  v4 = v5;
  v5 = v3;
  _libc_start_main((int (__fastcall *)(int, char **, char **))main, v4, &retaddr, 0LL, 0LL, a3, &v5);
  __halt();
}


// --- Function: sub_11C0 ---
FILE **sub_11C0()
{
  return &stdout;
}


// --- Function: sub_11F0 ---
__int64 sub_11F0()
{
  return 0LL;
}


// --- Function: sub_1230 ---
FILE **sub_1230()
{
  FILE **result; // rax

  if ( !byte_12068 )
  {
    if ( &__cxa_finalize )
      _cxa_finalize(off_12048);
    result = sub_11C0();
    byte_12068 = 1;
  }
  return result;
}


// --- Function: sub_1270 ---
// attributes: thunk
__int64 sub_1270()
{
  return sub_11F0();
}


// --- Function: sub_1280 ---
__int64 sub_1280()
{
  __int64 v0; // rdi
  unsigned int v1; // ecx
  __int64 v2; // rsi
  unsigned __int8 *v3; // rdx
  unsigned __int8 *v4; // rsi
  int v5; // eax
  __m128i si128; // [rsp+0h] [rbp-68h]
  __int64 v8; // [rsp+10h] [rbp-58h]
  int v9; // [rsp+18h] [rbp-50h]
  __int128 v10[3]; // [rsp+20h] [rbp-48h]
  void *v11; // [rsp+50h] [rbp-18h]

  v0 = 0LL;
  v1 = -2128831035;
  v9 = 45;
  v10[0] = (__int128)_mm_unpacklo_epi64(
                       _mm_loadl_epi64((const __m128i *)&off_11DC8),
                       (__m128i)(unsigned __int64)&unk_5B00);
  v11 = &unk_2100;
  v10[1] = (__int128)_mm_unpacklo_epi64(
                       _mm_loadl_epi64((const __m128i *)&off_11DD0),
                       (__m128i)(unsigned __int64)&unk_10880);
  v8 = 0x2D00000100LL;
  v10[2] = (__int128)_mm_unpacklo_epi64(
                       _mm_loadl_epi64((const __m128i *)&off_11DD8),
                       (__m128i)(unsigned __int64)&unk_2140);
  si128 = _mm_load_si128((const __m128i *)&xmmword_10890);
  do
  {
    v2 = si128.m128i_u32[v0];
    if ( (_DWORD)v2 )
    {
      v3 = (unsigned __int8 *)*((_QWORD *)v10 + v0);
      v4 = &v3[v2];
      do
      {
        v5 = *v3++;
        v1 = (16777619 * (v1 ^ v5)) ^ ((16777619 * (v1 ^ v5)) >> 13);
      }
      while ( v4 != v3 );
    }
    ++v0;
  }
  while ( v0 != 7 );
  return (unsigned __int8)v1;
}


// --- Function: sub_1350 ---
_BOOL8 __fastcall sub_1350(char a1)
{
  return ((a1 * (a1 + 1)) & 1) == 0;
}


// --- Function: sub_1360 ---
unsigned __int64 __fastcall sub_1360(__int64 a1, char a2, char a3)
{
  return 0xBF58476D1CE4E5B9LL * __ROL8__(a1 ^ (0x100000001B3LL * (unsigned __int8)(a2 + a3)), 13) - 0x6B2FB644ECCEEE15LL;
}


// --- Function: sub_13A0 ---
_BOOL8 __fastcall sub_13A0(unsigned __int8 *a1)
{
  int v1; // edx
  int v2; // ecx
  int v4; // [rsp+0h] [rbp-4h]

  v1 = *a1;
  v4 = 0;
  if ( (_BYTE)v1 )
  {
    v2 = 0;
    do
    {
      v4 = v1 + 131 * v4;
      v1 = a1[++v2];
    }
    while ( (_BYTE)v1 );
  }
  return v4 == 305419896;
}


// --- Function: sub_13F0 ---
__int64 __fastcall sub_13F0(__int64 a1, __int64 a2)
{
  int v3; // eax
  _BOOL4 v4; // edx
  int v5; // ecx
  int v6; // eax
  int v7; // eax
  int v8; // eax
  _BOOL4 v9; // er8
  __int64 v10; // rcx
  unsigned int v11; // er8
  char v12; // al
  char v13; // al
  char v14; // si
  _BYTE *v15; // rdx

  v3 = strlen((const char *)a1);
  v5 = v3;
  if ( v3 )
  {
    v4 = *(_BYTE *)(a1 + (unsigned int)(v3 - 1)) == 13 || *(_BYTE *)(a1 + (unsigned int)(v3 - 1)) == 10;
    v5 = v3 - v4;
  }
  LOBYTE(v3) = *(_BYTE *)a1 == 86;
  LOBYTE(v4) = *(_BYTE *)(a1 + 1) == 49;
  v6 = v4 & v3;
  LOBYTE(v4) = *(_BYTE *)(a1 + 2) == 116;
  v7 = v4 & v6;
  LOBYTE(v4) = *(_BYTE *)(a1 + 3) == 123;
  v8 = v4 & v7;
  LOBYTE(v4) = *(_BYTE *)(a1 + 20) == 125;
  v9 = v5 == 21;
  v10 = 0LL;
  v11 = v4 & v8 & v9;
  do
  {
    while ( 1 )
    {
      v12 = *(_BYTE *)(a1 + v10 + 4);
      if ( (unsigned __int8)(v12 - 48) > 9u )
      {
        if ( (unsigned __int8)(v12 - 97) > 5u )
        {
          if ( (unsigned __int8)(v12 - 65) > 5u )
          {
            v11 = 0;
            v14 = 0;
            v13 = 0;
          }
          else
          {
            v13 = v12 - 55;
            v14 = v13;
          }
        }
        else
        {
          v13 = v12 - 87;
          v14 = v13;
        }
      }
      else
      {
        v13 = v12 - 48;
        v14 = v13;
      }
      v15 = (_BYTE *)(a2 + ((unsigned int)v10 >> 1));
      if ( (v10 & 1) != 0 )
        break;
      ++v10;
      *v15 = 16 * v13;
      if ( v10 == 16 )
        return v11;
    }
    ++v10;
    *v15 |= v14;
  }
  while ( v10 != 16 );
  return v11;
}


// --- Function: sub_14E0 ---
_BOOL8 sub_14E0()
{
  FILE *v0; // rax
  FILE *v1; // rbp
  int v2; // ebx
  __int64 v4; // [rsp+0h] [rbp-98h] BYREF
  __int16 v5; // [rsp+8h] [rbp-90h]

  v0 = fopen("/proc/self/status", "r");
  if ( !v0 )
    return 0LL;
  v1 = v0;
  while ( fgets((char *)&v4, 128, v1) )
  {
    if ( v4 == 0x6950726563617254LL && v5 == 14948 )
    {
      v2 = __isoc23_strtoul();
      goto LABEL_7;
    }
  }
  v2 = 0;
LABEL_7:
  fclose(v1);
  return v2 != 0;
}


// --- Function: sub_1570 ---
__int64 __fastcall sub_1570(__int64 *a1, __int64 *a2)
{
  __int64 v2; // r8
  __int64 v3; // rdx
  __int64 v5; // rax
  __int64 v6; // rcx
  char v7; // al
  __int64 v8; // rsi
  char v9; // r15
  char v10; // r14
  char v11; // dl
  int v12; // er8
  unsigned int v13; // esi
  int v14; // er13
  int v15; // er9
  int v16; // ebx
  int v17; // ebp
  __int64 *v18; // rdi
  int v19; // er11
  int v20; // er12
  int v21; // er10
  unsigned int v22; // eax
  unsigned int v23; // eax
  unsigned int v24; // eax
  char v25; // al
  char v26; // cl
  __int64 v27; // r8
  char v28; // al
  char v29; // al
  char v30; // cl
  char v31; // al
  char v32; // cl
  unsigned int v33; // er8
  char v34; // bl
  __int16 v35; // r11
  unsigned __int8 v36; // bp
  int v37; // er10
  int v38; // er9
  __int64 v39; // rsi
  __int64 v40; // rdx
  __int64 v41; // rcx
  int v42; // edi
  int v43; // edx
  unsigned int v44; // er10
  char v46; // al
  int v47; // [rsp+8h] [rbp-C0h]
  char v48; // [rsp+Ch] [rbp-BCh]
  int v49; // [rsp+10h] [rbp-B8h]
  char v50; // [rsp+14h] [rbp-B4h]
  int v51; // [rsp+18h] [rbp-B0h]
  int v52; // [rsp+1Ch] [rbp-ACh]
  __int64 v53; // [rsp+30h] [rbp-98h]
  __int64 *v54; // [rsp+38h] [rbp-90h]
  char v55; // [rsp+48h] [rbp-80h] BYREF
  unsigned __int8 v56; // [rsp+49h] [rbp-7Fh]
  unsigned __int8 v57; // [rsp+4Ah] [rbp-7Eh]
  unsigned __int8 v58; // [rsp+4Bh] [rbp-7Dh]
  char v59; // [rsp+4Ch] [rbp-7Ch]
  char v60; // [rsp+4Dh] [rbp-7Bh]
  unsigned __int16 v61; // [rsp+4Eh] [rbp-7Ah]
  __int64 v62; // [rsp+50h] [rbp-78h] BYREF
  char v63; // [rsp+58h] [rbp-70h]

  LODWORD(v2) = -96;
  v3 = 9LL;
  v5 = *a1;
  LODWORD(a1) = 32;
  v63 = 0x80;
  v62 = v5;
  do
  {
    v8 = byte_10780[(unsigned __int8)a1];
    v6 = (unsigned int)v3;
    v7 = v2 ^ byte_2138[v3] ^ byte_20F8[v3];
    ++v3;
    a1 = (__int64 *)(unsigned int)((_DWORD)a1 + 23);
    v2 = (unsigned int)(v2 + 41);
    LOBYTE(v8) = __ROL1__(v8, v6);
    *((_BYTE *)&v62 + v3 - 1) = v8 ^ v7;
  }
  while ( v3 != 53 );
  v9 = 18;
  v10 = 98;
  v52 = sub_1280(a1, v8, 53LL, v6, v2, byte_2138);
  sub_14E0();
  v54 = a2;
  v11 = -30;
  v12 = 202;
  v53 = 0xCBF29CE484222325LL;
  v48 = 1;
  v47 = 0;
LABEL_4:
  v49 = v12;
  v51 = 8 * v12;
  v13 = 8 * v12;
  v14 = 104 * v12;
  v15 = 56 * v12 + 12;
  v16 = 17 * v47 + v52 + 37 * v12;
  v17 = 248 * v12 + 109;
  v18 = (__int64 *)&v55;
  v19 = 1096 * v12 + 208;
  v50 = v52 + v47 + v12;
  v20 = v52 + v47 + v12;
  v21 = 152 * v12 + 30;
  while ( 1 )
  {
    v25 = v14;
    v26 = v20;
    v27 = v13;
    v14 += 13;
    ++v20;
    v18 = (__int64 *)((char *)v18 + 1);
    v28 = v16 + (v25 ^ 0xA7);
    v16 += 29;
    v29 = __ROL1__(v28, v26);
    v30 = v17 ^ (v13 >> 2);
    v17 += 31;
    v31 = v30 ^ 0xB7 ^ v29;
    v32 = v13++ + 3;
    *((_BYTE *)v18 - 1) = v11 ^ v9 ^ v10 ^ __ROL1__(byte_9480[v27], v32) ^ v31;
    if ( &v62 == v18 )
      break;
    v22 = v19;
    v19 += 137;
    v10 = byte_CE00[v22 % 0x3950];
    v23 = v21;
    v21 += 19;
    v9 = byte_5B00[v23 % 0x3950];
    v24 = v15;
    v15 += 7;
    v11 = byte_2180[v24 % 0x3950];
  }
  v33 = v49;
  v34 = v59;
  v35 = 8 * v47;
  v36 = v58;
  v37 = v61;
  v48 &= ((unsigned __int8)(__ROL1__(HIBYTE(v61), 4) ^ __ROL1__(v56, 1) ^ v61 ^ v59 ^ v55 ^ (v52
                                                                                           + 8 * v49
                                                                                           - v49
                                                                                           + 13 * v47) ^ __ROL1__(v57, 2) ^ __ROL1__(v58, 3)) ^ 0xA5) == v60;
  v38 = (7 * v47 + v49 + 2 * (v49 + v51) + 45) % 53;
  v39 = (unsigned int)((v38 + v56) % 53);
  v40 = 0LL;
  v41 = (unsigned int)((v38 + v57) % 53);
  do
  {
    if ( byte_10880[v40] == v55 )
      break;
    ++v40;
  }
  while ( v40 != 15 );
  v42 = 0;
  while ( 2 )
  {
    switch ( v42 )
    {
      case 0:
        if ( !sub_1350(v50) )
          goto LABEL_13;
        v42 = v43 + 1;
        continue;
      case 1:
      case 30:
        goto LABEL_14;
      case 2:
        *((_BYTE *)&v62 + v39) ^= *((_BYTE *)&v62 + v41);
        goto LABEL_14;
      case 3:
        *((_BYTE *)&v62 + v39) += *((_BYTE *)&v62 + v41);
        goto LABEL_14;
      case 4:
        *((_BYTE *)&v62 + v39) -= *((_BYTE *)&v62 + v41);
        goto LABEL_14;
      case 5:
        *((_BYTE *)&v62 + v39) ^= v34;
        goto LABEL_14;
      case 6:
        *((_BYTE *)&v62 + v39) += v34;
        goto LABEL_14;
      case 7:
        *((_BYTE *)&v62 + v39) = __ROL1__(*((_BYTE *)&v62 + v39), v34);
        goto LABEL_14;
      case 8:
        *((_BYTE *)&v62 + v39) = __ROR1__(*((_BYTE *)&v62 + v39), v34);
        goto LABEL_14;
      case 9:
        *((_BYTE *)&v62 + v39) *= (unsigned __int8)v34 | 1;
        goto LABEL_14;
      case 10:
        *((_BYTE *)&v62 + v39) = byte_10780[*((unsigned __int8 *)&v62 + v39)];
        goto LABEL_14;
      case 11:
        v46 = *((_BYTE *)&v62 + v39);
        *((_BYTE *)&v62 + v39) = *((_BYTE *)&v62 + v41);
        *((_BYTE *)&v62 + v41) = v46;
        goto LABEL_14;
      case 12:
        *((_BYTE *)&v62 + v39) ^= __ROL1__(v34 + *((_BYTE *)&v62 + v41), v34 ^ ((v38 + (unsigned int)v36) % 0x35));
        goto LABEL_14;
      case 13:
        v48 &= *((_BYTE *)&v62 + v39) == (unsigned __int8)v34;
        goto LABEL_14;
      case 14:
        v53 = sub_1360(v53, *((_BYTE *)&v62 + v39), v34);
        goto LABEL_14;
      case 15:
        goto LABEL_16;
      default:
LABEL_13:
        v48 = 0;
LABEL_14:
        v44 = (unsigned __int16)((v33 >> 3) ^ (v47 + v35 + 5 * v52 + 4919 + 17 * v33)) ^ v37;
        v12 = v44;
        v48 &= v44 <= 0x729;
        if ( ++v47 != 100000 )
        {
          v10 = byte_CE00[(1096 * v44 + 71) % 0x3950];
          v9 = byte_5B00[(152 * v44 + 11) % 0x3950];
          v11 = byte_2180[(56 * v44 + 5) % 0x3950];
          goto LABEL_4;
        }
LABEL_16:
        *v54 = v53;
        return (unsigned __int8)v48 & (v53 == 0x3A9B7BAA7C919EC8LL);
    }
  }
}


// --- Function: sub_1B70 ---
int __fastcall sub_1B70(unsigned __int64 a1)
{
  int v1; // er8
  __int64 i; // rax
  char v3; // dl
  char v5[40]; // [rsp+0h] [rbp-28h] BYREF

  v1 = 49;
  for ( i = 0LL; i != 21; ++i )
  {
    v3 = v1;
    v1 += 93;
    v5[i] = (a1 >> (8 * ((unsigned __int8)i & 7u))) ^ byte_20C0[i] ^ __ROL1__(v3, i);
  }
  if ( v5[0] == 83 && v5[1] == 104 )
    return fputs(v5, stdout);
  else
    return puts("no");
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


