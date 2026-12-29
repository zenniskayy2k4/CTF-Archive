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


// --- Function: .free ---
// attributes: thunk
void free(void *ptr)
{
  free(ptr);
}


// --- Function: ._exit ---
// attributes: thunk
void __noreturn _exit(int status)
{
  exit(status);
}


// --- Function: .puts ---
// attributes: thunk
int puts(const char *s)
{
  return puts(s);
}


// --- Function: .fread ---
// attributes: thunk
size_t fread(void *ptr, size_t size, size_t n, FILE *stream)
{
  return fread(ptr, size, n, stream);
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


// --- Function: .__stack_chk_fail ---
// attributes: thunk
void __noreturn __stack_chk_fail()
{
  _stack_chk_fail();
}


// --- Function: .printf ---
// attributes: thunk
int printf(const char *format, ...)
{
  return printf(format);
}


// --- Function: .fputc ---
// attributes: thunk
int fputc(int c, FILE *stream)
{
  return fputc(c, stream);
}


// --- Function: .memcmp ---
// attributes: thunk
int memcmp(const void *s1, const void *s2, size_t n)
{
  return memcmp(s1, s2, n);
}


// --- Function: .calloc ---
// attributes: thunk
void *calloc(size_t nmemb, size_t size)
{
  return calloc(nmemb, size);
}


// --- Function: .fprintf ---
// attributes: thunk
int fprintf(FILE *stream, const char *format, ...)
{
  return fprintf(stream, format);
}


// --- Function: .ftell ---
// attributes: thunk
__int64 ftell(FILE *stream)
{
  return ftell(stream);
}


// --- Function: .memcpy ---
// attributes: thunk
void *memcpy(void *dest, const void *src, size_t n)
{
  return memcpy(dest, src, n);
}


// --- Function: .malloc ---
// attributes: thunk
void *malloc(size_t size)
{
  return malloc(size);
}


// --- Function: .fseek ---
// attributes: thunk
int fseek(FILE *stream, __int64 off, int whence)
{
  return fseek(stream, off, whence);
}


// --- Function: .realloc ---
// attributes: thunk
void *realloc(void *ptr, size_t size)
{
  return realloc(ptr, size);
}


// --- Function: .memmove ---
// attributes: thunk
void *memmove(void *dest, const void *src, size_t n)
{
  return memmove(dest, src, n);
}


// --- Function: .fopen ---
// attributes: thunk
FILE *fopen(const char *filename, const char *modes)
{
  return fopen(filename, modes);
}


// --- Function: .sysconf ---
// attributes: thunk
__int64 sysconf(int name)
{
  return sysconf(name);
}


// --- Function: .exit ---
// attributes: thunk
void __noreturn exit(int status)
{
  exit(status);
}


// --- Function: .fwrite ---
// attributes: thunk
size_t fwrite(const void *ptr, size_t size, size_t n, FILE *s)
{
  return fwrite(ptr, size, n, s);
}


// --- Function: main ---
__int64 __fastcall main(unsigned int a1, char **a2, char **a3)
{
  unsigned int v3; // ebx
  __int16 *v4; // rdx
  int v5; // eax
  int v6; // eax
  unsigned int v7; // ecx
  int v8; // er9
  __int64 i; // rax
  __int64 v10; // rdx
  unsigned __int64 v11; // rbp
  unsigned __int64 v12; // rbx
  int v14[4]; // [rsp+20h] [rbp-58h] BYREF
  __int64 v15[9]; // [rsp+30h] [rbp-48h] BYREF

  v3 = -1059130965;
  v15[1] = __readfsqword(0x28u);
  v4 = (__int16 *)sub_4340;
  if ( (__int16 *)sub_4340 < &word_457E )
  {
    do
    {
      v5 = *(unsigned __int8 *)v4;
      v4 = (__int16 *)((char *)v4 + 1);
      v3 = (1540483477 * (v3 ^ v5)) ^ ((1540483477 * (v3 ^ v5)) >> 15);
    }
    while ( v4 != &word_457E );
  }
  v6 = sub_4370();
  v7 = 90;
  v8 = v6;
  for ( i = 0LL; i != 4; ++i )
    v14[i] = dword_7010[(int)i] ^ v3 ^ dword_7000[i];
  if ( v8 )
    v14[0] ^= 0xDEADBEEF;
  BYTE1(v7) = 90;
  v15[0] = _mm_xor_si128(_mm_shufflelo_epi16(_mm_cvtsi32_si128(v7), 0), _mm_loadl_epi64((const __m128i *)&qword_7020)).m128i_u64[0];
  v10 = sysconf(30);
  v11 = (unsigned __int64)qword_5000 & -v10;
  v12 = -v10 & ((unsigned __int64)term_proc + v10 - v11 - 1);
  if ( sys_mprotect(v11, v12, 7uLL)
    || (sub_2940(v14, v15, qword_5000, (char *)term_proc - (char *)qword_5000), sys_mprotect(v11, v12, 5uLL)) )
  {
    _exit(3);
  }
  return sub_5220(a1, a2);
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


// --- Function: sub_1370 ---
void *sub_1370()
{
  return &unk_90B8;
}


// --- Function: sub_13A0 ---
__int64 sub_13A0()
{
  return 0LL;
}


// --- Function: sub_13E0 ---
void *sub_13E0()
{
  void *result; // rax

  if ( !byte_90E8 )
  {
    if ( &_cxa_finalize )
      _cxa_finalize(off_90B0);
    result = sub_1370();
    byte_90E8 = 1;
  }
  return result;
}


// --- Function: sub_1430 ---
// attributes: thunk
__int64 sub_1430()
{
  return sub_13A0();
}


// --- Function: sub_1440 ---
__int64 __fastcall sub_1440(
        __int64 a1,
        int a2,
        int a3,
        int a4,
        __int64 a5,
        int a6,
        int a7,
        unsigned int a8,
        unsigned int a9)
{
  __int64 v10; // r11
  char v11; // si
  __int64 v12; // rdx
  _WORD *v13; // r9
  __int16 v14; // r10
  char v15; // si
  char v16; // di
  char v17; // cl
  int v19[2]; // [rsp+0h] [rbp-28h]
  unsigned __int64 v20; // [rsp+8h] [rbp-20h]

  v20 = __readfsqword(0x28u);
  v19[0] = a3 ^ a7;
  v10 = a3 ^ a7 ^ a9;
  v19[1] = a8 ^ a4;
  if ( (a7 ^ a9) != a3 )
  {
    v11 = a3 ^ a7;
    v12 = 0LL;
    v13 = (_WORD *)(a1 + (a6 ^ a2 ^ a8));
    v14 = *v13 ^ a7 ^ 0x7DD1;
    while ( 1 )
    {
      v15 = *((_BYTE *)v13 + v12 + 2) ^ v11;
      v16 = HIBYTE(v14);
      v17 = v12;
      if ( (v12 & 1) == 0 )
        v16 = v14;
      *(_BYTE *)(a5 + v12++) = v16 ^ v15;
      if ( (unsigned int)v12 >= (unsigned int)v10 )
        break;
      v11 = *((_BYTE *)v19 + ((v17 + 1) & 7));
    }
  }
  *(_BYTE *)(a5 + v10) = 0;
  return a5;
}


// --- Function: sub_1570 ---
__int64 __fastcall sub_1570(__int64 *a1, unsigned int *a2)
{
  unsigned __int64 v2; // rax
  __int64 v3; // rdx
  int v4; // edi
  int v5; // ecx
  __int64 result; // rax
  unsigned int *v7; // rdx
  __m128i v8; // xmm0
  unsigned int v9; // eax
  __int64 v10; // r10
  __m128i v11; // xmm1

  v2 = a1[1];
  v3 = *a1;
  *((_QWORD *)a2 + 1) = v2;
  *(_QWORD *)a2 = v3;
  v4 = 1;
  v5 = 16;
  result = BYTE4(v2) | ((BYTE5(v2) | ((BYTE6(v2) | ((unsigned int)HIBYTE(v2) << 8)) << 8)) << 8);
  v7 = a2;
  v8 = _mm_cvtsi32_si128(result);
  while ( 1 )
  {
    for ( ; (v5 & 0xF) == 0; v7[3] = _mm_cvtsi128_si32(v8) )
    {
      v9 = _mm_cvtsi128_si32(v8);
      v10 = v4;
      v11 = _mm_cvtsi32_si128(*v7);
      v5 += 4;
      ++v7;
      ++v4;
      result = (unsigned __int8)(byte_7148[v10] ^ byte_7260[BYTE1(v9)]) | ((byte_7260[BYTE2(v9)] | ((byte_7260[HIBYTE(v9)] | (byte_7260[(unsigned __int8)v9] << 8)) << 8)) << 8);
      v8 = _mm_xor_si128(_mm_cvtsi32_si128(result), v11);
    }
    v5 += 4;
    v8 = _mm_xor_si128(v8, _mm_cvtsi32_si128(*v7));
    v7[4] = _mm_cvtsi128_si32(v8);
    if ( v5 == 176 )
      break;
    ++v7;
  }
  return result;
}


// --- Function: sub_1680 ---
unsigned __int64 __fastcall sub_1680(const __m128i *a1, const __m128i *a2, __m128i *a3)
{
  const __m128i *v4; // rbx
  __int8 v5; // al
  __int8 v6; // dl
  __int8 v7; // dl
  __int8 v8; // dl
  __int8 v9; // al
  __int8 v10; // dl
  __m128i *v11; // rax
  __int64 v12; // rdx
  __m128i *v13; // r11
  int v14; // esi
  int v15; // ecx
  int v16; // er14
  int v17; // er15
  int v18; // edx
  unsigned __int8 v19; // r13
  int v20; // er8
  unsigned __int8 v21; // r12
  int v22; // er8
  int v23; // er13
  int v24; // er15
  unsigned __int8 v25; // r12
  unsigned __int8 v26; // al
  __int8 v27; // al
  int v28; // er8
  int v29; // er13
  int v30; // er15
  unsigned __int8 v31; // r12
  unsigned __int8 v32; // r14
  int v33; // er8
  int v34; // er13
  unsigned __int8 v35; // r12
  char v36; // r14
  int v37; // er15
  unsigned __int8 v38; // r14
  int v39; // er8
  unsigned __int8 v40; // r13
  __int8 v41; // r14
  int v42; // er15
  int v43; // er14
  unsigned __int8 v44; // r12
  int v45; // er8
  int v46; // er13
  int v47; // er15
  unsigned __int8 v48; // r12
  unsigned __int8 v49; // al
  int v50; // eax
  int v51; // er8
  int v52; // er13
  int v53; // er15
  unsigned __int8 v54; // r12
  unsigned __int8 v55; // r14
  int v56; // er8
  int v57; // er13
  unsigned __int8 v58; // r12
  char v59; // r14
  int v60; // er15
  unsigned __int8 v61; // r14
  int v62; // er8
  unsigned __int8 v63; // r13
  __int8 v64; // r14
  int v65; // er15
  int v66; // er14
  unsigned __int8 v67; // r12
  int v68; // er8
  int v69; // er13
  int v70; // er15
  unsigned __int8 v71; // r12
  unsigned __int8 v72; // r14
  int v73; // er8
  int v74; // er13
  unsigned __int8 v75; // r12
  char v76; // r14
  int v77; // er15
  unsigned __int8 v78; // r14
  int v79; // er8
  int v80; // er13
  unsigned __int8 v81; // r12
  char v82; // r14
  int v83; // er15
  unsigned __int8 v84; // r14
  int v85; // er13
  unsigned __int8 v86; // r12
  int v87; // er14
  unsigned __int8 v88; // r8
  int v89; // er12
  int v90; // er14
  unsigned __int8 v91; // r8
  unsigned __int8 v92; // si
  char v93; // r13
  int v94; // er8
  int v95; // er12
  unsigned __int8 v96; // si
  unsigned __int8 v97; // cl
  char v98; // r12
  int v99; // esi
  int v100; // er8
  unsigned __int8 v101; // cl
  unsigned __int8 v102; // dl
  __int8 v103; // al
  __m128i *v104; // r11
  __int8 v105; // dl
  __int8 v106; // dl
  __int8 v107; // dl
  __int8 v108; // al
  __int8 v109; // dl
  __int64 v110; // rax
  char v112; // [rsp+7h] [rbp-61h]
  char v113; // [rsp+7h] [rbp-61h]
  unsigned __int8 v114; // [rsp+7h] [rbp-61h]
  char v115; // [rsp+7h] [rbp-61h]
  char v116; // [rsp+7h] [rbp-61h]
  char v117; // [rsp+7h] [rbp-61h]
  char v118; // [rsp+7h] [rbp-61h]
  char v119; // [rsp+7h] [rbp-61h]
  const __m128i *v120; // [rsp+8h] [rbp-60h]
  __m128i v121; // [rsp+10h] [rbp-58h] BYREF
  char v122; // [rsp+20h] [rbp-48h] BYREF
  unsigned __int64 v123; // [rsp+28h] [rbp-40h]

  v4 = a1 + 9;
  v123 = __readfsqword(0x28u);
  v121 = _mm_xor_si128(_mm_loadu_si128(a2), _mm_loadu_si128(a1 + 10));
  do
  {
    v5 = v121.m128i_i8[13];
    v121.m128i_i8[13] = v121.m128i_i8[9];
    v121.m128i_i8[9] = v121.m128i_i8[5];
    v6 = v121.m128i_i8[1];
    v121.m128i_i8[1] = v5;
    v121.m128i_i8[5] = v6;
    v7 = v121.m128i_i8[10];
    v121.m128i_i8[10] = v121.m128i_i8[2];
    v121.m128i_i8[2] = v7;
    v8 = v121.m128i_i8[14];
    v121.m128i_i8[14] = v121.m128i_i8[6];
    v9 = v121.m128i_i8[7];
    v121.m128i_i8[6] = v8;
    v121.m128i_i8[7] = v121.m128i_i8[11];
    v121.m128i_i8[11] = v121.m128i_i8[15];
    v10 = v121.m128i_i8[3];
    v121.m128i_i8[3] = v9;
    v11 = &v121;
    v121.m128i_i8[15] = v10;
    do
    {
      v12 = v11->m128i_u8[0];
      v11 = (__m128i *)((char *)v11 + 1);
      v11[-1].m128i_i8[15] = byte_7160[v12];
    }
    while ( v11 != (__m128i *)&v122 );
    v120 = v4;
    v13 = &v121;
    v121 = _mm_xor_si128(_mm_loadu_si128(v4), v121);
    do
    {
      v14 = v13->m128i_u8[0];
      v15 = v13->m128i_u8[1];
      v16 = 0;
      v17 = 8;
      v18 = v13->m128i_u8[2];
      v19 = 14;
      v20 = v14;
      do
      {
        v21 = v19;
        v19 >>= 1;
        v16 ^= v20 & -(v21 & 1);
        v20 = ((char)v20 >> 7) & 0x1B ^ (2 * v20);
        --v17;
      }
      while ( v17 );
      v22 = v13->m128i_u8[1];
      v23 = 8;
      v24 = 0;
      v25 = 11;
      do
      {
        v26 = v25;
        v25 >>= 1;
        v24 ^= v22 & -(v26 & 1);
        v22 = ((char)v22 >> 7) & 0x1B ^ (2 * v22);
        --v23;
      }
      while ( v23 );
      v27 = v13->m128i_i8[3];
      v28 = v13->m128i_u8[2];
      v29 = 8;
      v112 = v24 ^ v16;
      v30 = 0;
      v31 = 13;
      do
      {
        v32 = v31;
        v31 >>= 1;
        v30 ^= v28 & -(v32 & 1);
        v28 = ((char)v28 >> 7) & 0x1B ^ (2 * v28);
        --v29;
      }
      while ( v29 );
      v33 = v13->m128i_u8[3];
      v34 = 8;
      v35 = 9;
      v36 = v30 ^ v112;
      v37 = 0;
      v113 = v36;
      do
      {
        v38 = v35;
        v35 >>= 1;
        v37 ^= v33 & -(v38 & 1);
        v33 = ((char)v33 >> 7) & 0x1B ^ (2 * v33);
        --v34;
      }
      while ( v34 );
      v39 = v13->m128i_u8[0];
      v40 = 9;
      v41 = v37 ^ v113;
      v42 = 8;
      v13->m128i_i8[0] = v41;
      v43 = 0;
      do
      {
        v44 = v40;
        v40 >>= 1;
        v43 ^= v39 & -(v44 & 1);
        v39 = ((char)v39 >> 7) & 0x1B ^ (2 * v39);
        --v42;
      }
      while ( v42 );
      v114 = v27;
      v45 = v15;
      v46 = 8;
      v47 = 0;
      v48 = 14;
      do
      {
        v49 = v48;
        v48 >>= 1;
        v47 ^= v45 & -(v49 & 1);
        v45 = ((char)v45 >> 7) & 0x1B ^ (2 * v45);
        --v46;
      }
      while ( v46 );
      v50 = v114;
      v51 = v18;
      v52 = 8;
      v115 = v47 ^ v43;
      v53 = 0;
      v54 = 11;
      do
      {
        v55 = v54;
        v54 >>= 1;
        v53 ^= v51 & -(v55 & 1);
        v51 = ((char)v51 >> 7) & 0x1B ^ (2 * v51);
        --v52;
      }
      while ( v52 );
      v56 = v50;
      v57 = 8;
      v58 = 13;
      v59 = v53 ^ v115;
      v60 = 0;
      v116 = v59;
      do
      {
        v61 = v58;
        v58 >>= 1;
        v60 ^= v56 & -(v61 & 1);
        v56 = ((char)v56 >> 7) & 0x1B ^ (2 * v56);
        --v57;
      }
      while ( v57 );
      v62 = v14;
      v63 = 13;
      v64 = v60 ^ v116;
      v65 = 8;
      v13->m128i_i8[1] = v64;
      v66 = 0;
      do
      {
        v67 = v63;
        v63 >>= 1;
        v66 ^= v62 & -(v67 & 1);
        v62 = ((char)v62 >> 7) & 0x1B ^ (2 * v62);
        --v65;
      }
      while ( v65 );
      v117 = v66;
      v68 = v15;
      v69 = 8;
      v70 = 0;
      v71 = 9;
      do
      {
        v72 = v71;
        v71 >>= 1;
        v70 ^= v68 & -(v72 & 1);
        v68 = ((char)v68 >> 7) & 0x1B ^ (2 * v68);
        --v69;
      }
      while ( v69 );
      v73 = v18;
      v74 = 8;
      v75 = 14;
      v76 = v70 ^ v117;
      v77 = 0;
      v118 = v76;
      do
      {
        v78 = v75;
        v75 >>= 1;
        v77 ^= v73 & -(v78 & 1);
        v73 = ((char)v73 >> 7) & 0x1B ^ (2 * v73);
        --v74;
      }
      while ( v74 );
      v79 = v50;
      v80 = 8;
      v81 = 11;
      v82 = v77 ^ v118;
      v83 = 0;
      v119 = v82;
      do
      {
        v84 = v81;
        v81 >>= 1;
        v83 ^= v79 & -(v84 & 1);
        v79 = ((char)v79 >> 7) & 0x1B ^ (2 * v79);
        --v80;
      }
      while ( v80 );
      v85 = 0;
      v86 = 11;
      v13->m128i_i8[2] = v83 ^ v119;
      v87 = 8;
      do
      {
        v88 = v86;
        v86 >>= 1;
        v85 ^= v14 & -(v88 & 1);
        v14 = ((char)v14 >> 7) & 0x1B ^ (2 * v14);
        --v87;
      }
      while ( v87 );
      v89 = 8;
      v90 = 0;
      v91 = 13;
      do
      {
        v92 = v91;
        v91 >>= 1;
        v90 ^= v15 & -(v92 & 1);
        v15 = ((char)v15 >> 7) & 0x1B ^ (2 * v15);
        --v89;
      }
      while ( v89 );
      v93 = v90 ^ v85;
      v94 = 8;
      v95 = 0;
      v96 = 9;
      do
      {
        v97 = v96;
        v96 >>= 1;
        v95 ^= v18 & -(v97 & 1);
        v18 = ((char)v18 >> 7) & 0x1B ^ (2 * v18);
        --v94;
      }
      while ( v94 );
      v98 = v93 ^ v95;
      v99 = 8;
      v100 = 0;
      v101 = 14;
      do
      {
        v102 = v101;
        v101 >>= 1;
        v100 ^= v50 & -(v102 & 1);
        v50 = ((char)v50 >> 7) & 0x1B ^ (2 * v50);
        --v99;
      }
      while ( v99 );
      v13 = (__m128i *)((char *)v13 + 4);
      v13[-1].m128i_i8[15] = v100 ^ v98;
    }
    while ( v13 != (__m128i *)&v122 );
    --v4;
  }
  while ( &v120[-1] != a1 );
  v103 = v121.m128i_i8[13];
  v104 = &v121;
  v121.m128i_i8[13] = v121.m128i_i8[9];
  v121.m128i_i8[9] = v121.m128i_i8[5];
  v105 = v121.m128i_i8[1];
  v121.m128i_i8[1] = v103;
  v121.m128i_i8[5] = v105;
  v106 = v121.m128i_i8[10];
  v121.m128i_i8[10] = v121.m128i_i8[2];
  v121.m128i_i8[2] = v106;
  v107 = v121.m128i_i8[14];
  v121.m128i_i8[14] = v121.m128i_i8[6];
  v108 = v121.m128i_i8[7];
  v121.m128i_i8[6] = v107;
  v121.m128i_i8[7] = v121.m128i_i8[11];
  v121.m128i_i8[11] = v121.m128i_i8[15];
  v109 = v121.m128i_i8[3];
  v121.m128i_i8[3] = v108;
  v121.m128i_i8[15] = v109;
  do
  {
    v110 = v104->m128i_u8[0];
    v104 = (__m128i *)((char *)v104 + 1);
    v104[-1].m128i_i8[15] = byte_7160[v110];
  }
  while ( &v122 != (char *)v104 );
  *a3 = _mm_xor_si128(_mm_loadu_si128(a1), v121);
  return v123 - __readfsqword(0x28u);
}


// --- Function: sub_1F10 ---
__int64 __fastcall sub_1F10(__int64 *a1, const __m128i *a2, __int64 a3, unsigned __int64 a4, int a5)
{
  unsigned __int64 v6; // r15
  __m128i v8; // xmm0
  __int64 v9; // r12
  __int64 v10; // r13
  __m128i v11; // xmm0
  __int64 result; // rax
  int v13; // edx
  _BYTE *v14; // rax
  __m128i v15; // [rsp+0h] [rbp-148h] BYREF
  const __m128i *v16; // [rsp+18h] [rbp-130h]
  __m128i *v17; // [rsp+20h] [rbp-128h]
  int v18; // [rsp+2Ch] [rbp-11Ch]
  __m128i v19; // [rsp+30h] [rbp-118h] BYREF
  __int64 v20[2]; // [rsp+40h] [rbp-108h] BYREF
  __m128i v21[11]; // [rsp+50h] [rbp-F8h] BYREF
  unsigned __int64 v22; // [rsp+108h] [rbp-40h]

  v18 = a5;
  v22 = __readfsqword(0x28u);
  if ( !a4 )
    return 0xFFFFFFFFLL;
  v6 = a4 & 0xF;
  if ( (a4 & 0xF) != 0 )
    return 0xFFFFFFFFLL;
  sub_1570(a1, (unsigned int *)v21);
  v8 = _mm_loadu_si128(a2);
  v17 = &v19;
  v16 = (const __m128i *)v20;
  do
  {
    v9 = *(_QWORD *)(a3 + v6);
    v10 = *(_QWORD *)(a3 + v6 + 8);
    v15 = v8;
    v20[0] = v9;
    v20[1] = v10;
    sub_1680(v21, v16, v17);
    v11 = _mm_xor_si128(_mm_load_si128(&v15), v19);
    v15.m128i_i64[0] = v9;
    v15.m128i_i64[1] = v10;
    *(__m128i *)(a3 + v6) = v11;
    v6 += 16LL;
    v8 = _mm_load_si128(&v15);
  }
  while ( v6 < a4 );
  result = (unsigned int)a4;
  if ( v18 )
  {
    v13 = *(unsigned __int8 *)(a3 + a4 - 1);
    if ( (unsigned __int8)(v13 - 1) <= 0xFu )
    {
      v14 = (_BYTE *)(a3 + a4 - 1);
      while ( *v14 == (_BYTE)v13 )
      {
        if ( (_BYTE *)(a3 + a4 - 1 - (unsigned __int8)v13) == --v14 )
          return (unsigned int)(a4 - v13);
      }
    }
    return 0xFFFFFFFFLL;
  }
  return result;
}


// --- Function: sub_2050 ---
unsigned __int64 __fastcall sub_2050(__m128i *a1, const __m128i *a2)
{
  __m128i v2; // xmm2
  __m128i v3; // xmm8
  __m128i v5; // xmm3
  __m128i v6; // xmm6
  __int128 *v7; // rbp
  char *v8; // rax
  __m128i v9; // xmm1
  __m128i v10; // xmm4
  __m128i v11; // xmm0
  __m128i v12; // xmm7
  __m128i v13; // xmm5
  __m128i v14; // xmm2
  __m128i v15; // xmm3
  __m128i v16; // xmm6
  __m128i v17; // xmm2
  __m128i v18; // xmm4
  __m128i v19; // xmm8
  __m128i v20; // xmm1
  __m128i v21; // xmm6
  __m128i v22; // xmm7
  __m128i v23; // xmm10
  __m128i v24; // xmm2
  __m128i v25; // xmm10
  __m128i v26; // xmm11
  __m128i v27; // xmm9
  __m128i v28; // xmm0
  __m128i v29; // xmm2
  char *v30; // r9
  __m128i v31; // xmm2
  unsigned int v32; // er12
  unsigned int v33; // edi
  unsigned int v34; // esi
  __m128i v35; // xmm1
  unsigned int v36; // er8
  unsigned int v37; // er10
  unsigned int v38; // ecx
  unsigned int v39; // er11
  unsigned int v40; // ebx
  unsigned int v41; // eax
  unsigned int v42; // er15
  unsigned int v43; // eax
  __int128 v45[3]; // [rsp+0h] [rbp-148h] BYREF
  __m128i v46; // [rsp+30h] [rbp-118h]
  char v47; // [rsp+40h] [rbp-108h] BYREF
  char v48; // [rsp+100h] [rbp-48h] BYREF
  unsigned __int64 v49; // [rsp+108h] [rbp-40h]

  v2 = _mm_loadu_si128(a2);
  v3 = _mm_loadu_si128(a2 + 1);
  v49 = __readfsqword(0x28u);
  v5 = _mm_loadu_si128(a2 + 2);
  v6 = _mm_loadu_si128(a2 + 3);
  v7 = v45;
  v8 = &v47;
  v9 = _mm_packus_epi16(_mm_srli_epi16(v2, 8u), _mm_srli_epi16(v3, 8u));
  v10 = _mm_packus_epi16(_mm_srli_epi16(v5, 8u), _mm_srli_epi16(v6, 8u));
  v11 = _mm_srli_epi16((__m128i)-1LL, 8u);
  v12 = _mm_packus_epi16(_mm_srli_epi16(v9, 8u), _mm_srli_epi16(v10, 8u));
  v13 = _mm_unpackhi_epi8(v12, (__m128i)0LL);
  v14 = _mm_packus_epi16(_mm_and_si128(v2, v11), _mm_and_si128(v3, v11));
  v15 = _mm_packus_epi16(_mm_and_si128(v5, v11), _mm_and_si128(v6, v11));
  v16 = _mm_and_si128(v11, v14);
  v17 = _mm_packus_epi16(_mm_srli_epi16(v14, 8u), _mm_srli_epi16(v15, 8u));
  v18 = _mm_packus_epi16(_mm_and_si128(v9, v11), _mm_and_si128(v10, v11));
  v19 = _mm_packus_epi16(v16, _mm_and_si128(v11, v15));
  v20 = _mm_unpackhi_epi8(v18, (__m128i)0LL);
  v21 = _mm_unpackhi_epi8(v19, (__m128i)0LL);
  v22 = _mm_unpacklo_epi8(v12, (__m128i)0LL);
  v23 = _mm_unpacklo_epi8(v17, (__m128i)0LL);
  v24 = _mm_slli_epi16(_mm_unpackhi_epi8(v17, (__m128i)0LL), 8u);
  v25 = _mm_slli_epi16(v23, 8u);
  v26 = _mm_unpacklo_epi8(v19, (__m128i)0LL);
  v27 = _mm_unpacklo_epi8(v18, (__m128i)0LL);
  v46 = _mm_or_si128(
          _mm_or_si128(
            _mm_slli_epi32(_mm_unpackhi_epi16(v20, (__m128i)0LL), 0x10u),
            _mm_slli_epi32(_mm_unpackhi_epi16(v21, (__m128i)0LL), 0x18u)),
          _mm_or_si128(_mm_unpackhi_epi16(v13, (__m128i)0LL), _mm_unpackhi_epi16(v24, (__m128i)0LL)));
  v28 = _mm_srli_si128(v46, 8);
  v45[0] = (__int128)_mm_or_si128(
                       _mm_or_si128(
                         _mm_slli_epi32(_mm_unpacklo_epi16(v27, (__m128i)0LL), 0x10u),
                         _mm_slli_epi32(_mm_unpacklo_epi16(v26, (__m128i)0LL), 0x18u)),
                       _mm_or_si128(_mm_unpacklo_epi16(v22, (__m128i)0LL), _mm_unpacklo_epi16(v25, (__m128i)0LL)));
  v45[1] = (__int128)_mm_or_si128(
                       _mm_or_si128(
                         _mm_slli_epi32(_mm_unpackhi_epi16(v27, (__m128i)0LL), 0x10u),
                         _mm_slli_epi32(_mm_unpackhi_epi16(v26, (__m128i)0LL), 0x18u)),
                       _mm_or_si128(_mm_unpackhi_epi16(v22, (__m128i)0LL), _mm_unpackhi_epi16(v25, (__m128i)0LL)));
  v45[2] = (__int128)_mm_or_si128(
                       _mm_or_si128(
                         _mm_slli_epi32(_mm_unpacklo_epi16(v20, (__m128i)0LL), 0x10u),
                         _mm_slli_epi32(_mm_unpacklo_epi16(v21, (__m128i)0LL), 0x18u)),
                       _mm_or_si128(_mm_unpacklo_epi16(v13, (__m128i)0LL), _mm_unpacklo_epi16(v24, (__m128i)0LL)));
  do
  {
    v8 += 8;
    v29 = _mm_loadl_epi64((const __m128i *)(v8 - 68));
    v28 = _mm_add_epi32(
            _mm_add_epi32(_mm_loadl_epi64((const __m128i *)(v8 - 36)), _mm_loadl_epi64((const __m128i *)(v8 - 72))),
            _mm_add_epi32(
              _mm_xor_si128(
                _mm_xor_si128(
                  _mm_or_si128(_mm_slli_epi32(v28, 0xDu), _mm_srli_epi32(v28, 0x13u)),
                  _mm_or_si128(_mm_slli_epi32(v28, 0xFu), _mm_srli_epi32(v28, 0x11u))),
                _mm_srli_epi32(v28, 0xAu)),
              _mm_xor_si128(
                _mm_xor_si128(
                  _mm_or_si128(_mm_slli_epi32(v29, 0xEu), _mm_srli_epi32(v29, 0x12u)),
                  _mm_or_si128(_mm_slli_epi32(v29, 0x19u), _mm_srli_epi32(v29, 7u))),
                _mm_srli_epi32(v29, 3u))));
    *((_QWORD *)v8 - 1) = v28.m128i_i64[0];
  }
  while ( &v48 != v8 );
  v30 = (char *)&unk_7360;
  v31 = _mm_loadu_si128(a1);
  v32 = a1->m128i_u32[3];
  v33 = a1[1].m128i_u32[3];
  v34 = a1->m128i_i32[0];
  v35 = _mm_loadu_si128(a1 + 1);
  v36 = a1->m128i_u32[1];
  v37 = a1->m128i_u32[2];
  v38 = a1[1].m128i_u32[0];
  v39 = a1[1].m128i_u32[1];
  v40 = a1[1].m128i_u32[2];
  while ( 1 )
  {
    v30 += 4;
    v7 = (__int128 *)((char *)v7 + 4);
    v41 = v33
        + (v39 & v38 ^ v40 & ~v38)
        + *((_DWORD *)v30 - 1)
        + *((_DWORD *)v7 - 1)
        + (__ROL4__(v38, 7) ^ __ROR4__(v38, 11) ^ __ROR4__(v38, 6));
    v42 = v41 + v32;
    v32 = v37;
    v33 = v40;
    v43 = (v37 & v36 ^ v34 & (v37 ^ v36)) + (__ROL4__(v34, 10) ^ __ROR4__(v34, 13) ^ __ROR4__(v34, 2)) + v41;
    if ( v30 == (char *)&unk_7360 + 256 )
      break;
    v40 = v39;
    v37 = v36;
    v39 = v38;
    v36 = v34;
    v38 = v42;
    v34 = v43;
  }
  *a1 = _mm_add_epi32(
          _mm_unpacklo_epi64(
            _mm_unpacklo_epi32(_mm_cvtsi32_si128(v43), _mm_cvtsi32_si128(v34)),
            _mm_unpacklo_epi32(_mm_cvtsi32_si128(v36), _mm_cvtsi32_si128(v37))),
          v31);
  a1[1] = _mm_add_epi32(
            _mm_unpacklo_epi64(
              _mm_unpacklo_epi32(_mm_cvtsi32_si128(v42), _mm_cvtsi32_si128(v38)),
              _mm_unpacklo_epi32(_mm_cvtsi32_si128(v39), _mm_cvtsi32_si128(v40))),
            v35);
  return v49 - __readfsqword(0x28u);
}


// --- Function: sub_2460 ---
unsigned __int64 __fastcall sub_2460(unsigned __int64 a1, unsigned __int64 a2, _QWORD *a3)
{
  unsigned __int64 v3; // r14
  unsigned __int64 v4; // r12
  unsigned __int64 v5; // rbx
  const __m128i *v6; // r15
  unsigned __int64 v7; // r13
  const __m128i *v8; // rsi
  unsigned __int64 v9; // rax
  _DWORD *v10; // rax
  __m128i *v11; // rdi
  __int64 v12; // rdx
  __int64 v13; // rax
  __int64 v14; // rbx
  __int8 *v15; // rax
  int i; // ecx
  unsigned __int64 v17; // rdx
  __m128i v18; // xmm0
  __m128i v19; // xmm7
  __m128i v20; // xmm2
  __m128i v21; // xmm5
  __m128i v22; // xmm4
  __m128i v23; // xmm1
  __m128i v24; // xmm6
  __m128i v25; // xmm9
  __m128i v26; // xmm1
  __m128i v27; // xmm3
  __m128i v28; // xmm10
  __m128i v29; // xmm0
  __m128i v30; // xmm2
  __m128i v31; // xmm2
  __m128i v32; // xmm1
  __int64 v34; // rax
  __int64 v35; // rdx
  __m128i si128; // [rsp+10h] [rbp-E8h] BYREF
  __m128i v38; // [rsp+20h] [rbp-D8h] BYREF
  __m128i v39; // [rsp+30h] [rbp-C8h] BYREF
  __m128i v40[4]; // [rsp+70h] [rbp-88h] BYREF
  unsigned __int64 v41; // [rsp+B8h] [rbp-40h]

  v3 = a1;
  v4 = 8 * a2;
  v5 = a2;
  v41 = __readfsqword(0x28u);
  si128 = _mm_load_si128((const __m128i *)&xmmword_7050);
  v38 = _mm_load_si128((const __m128i *)&xmmword_7060);
  if ( a2 > 0x3F )
  {
    v6 = (const __m128i *)a1;
    v7 = a1 + a2;
    do
    {
      v8 = v6;
      v6 += 4;
      sub_2050(&si128, v8);
    }
    while ( v7 - (unsigned __int64)v6 > 0x3F );
    v9 = v5 - 64;
    v5 &= 0x3Fu;
    v3 = a1 + (v9 & 0xFFFFFFFFFFFFFFC0LL) + 64;
  }
  v10 = (_DWORD *)v3;
  memset(&v39, 0, 64);
  v11 = &v39;
  memset(v40, 0, sizeof(v40));
  if ( (unsigned int)v5 >= 8 )
  {
    LODWORD(v34) = 0;
    do
    {
      v35 = (unsigned int)v34;
      v34 = (unsigned int)(v34 + 8);
      *(__int64 *)((char *)v39.m128i_i64 + v35) = *(_QWORD *)(v3 + v35);
    }
    while ( (unsigned int)v34 < (v5 & 0xFFFFFFF8) );
    v11 = (__m128i *)((char *)&v39 + v34);
    v10 = (_DWORD *)(v3 + v34);
  }
  v12 = 0LL;
  if ( (v5 & 4) != 0 )
  {
    v11->m128i_i32[0] = *v10;
    v12 = 2LL;
    if ( (v5 & 2) == 0 )
    {
LABEL_8:
      if ( (v5 & 1) == 0 )
        goto LABEL_9;
LABEL_17:
      v11->m128i_i8[v12 * 2] = *((_BYTE *)v10 + v12 * 2);
      v39.m128i_i8[v5] = 0x80;
      if ( v5 > 0x37 )
        goto LABEL_10;
LABEL_16:
      v13 = 63LL;
      v14 = 64LL;
      goto LABEL_11;
    }
  }
  else if ( (v5 & 2) == 0 )
  {
    goto LABEL_8;
  }
  v11->m128i_i16[v12] = *(_WORD *)((char *)v10 + v12 * 2);
  ++v12;
  if ( (v5 & 1) != 0 )
    goto LABEL_17;
LABEL_9:
  v39.m128i_i8[v5] = 0x80;
  if ( v5 <= 0x37 )
    goto LABEL_16;
LABEL_10:
  v13 = 127LL;
  v14 = 128LL;
LABEL_11:
  v15 = &v39.m128i_i8[v13];
  for ( i = 0; i != 64; i += 8 )
  {
    --v15;
    v17 = v4 >> i;
    v15[1] = v17;
  }
  sub_2050(&si128, &v39);
  if ( v14 == 128 )
    sub_2050(&si128, v40);
  v18 = _mm_loadl_epi64(&si128);
  v19 = _mm_loadl_epi64((const __m128i *)&si128.m128i_i8[8]);
  v20 = _mm_loadl_epi64(&v38);
  v21 = _mm_loadl_epi64((const __m128i *)&v38.m128i_i8[8]);
  v22 = _mm_loadl_epi64((const __m128i *)&qword_7030);
  v23 = _mm_unpacklo_epi16(_mm_unpacklo_epi16(v18, v19), _mm_shuffle_epi32(_mm_unpacklo_epi16(v18, v19), 78));
  v24 = _mm_unpacklo_epi16(_mm_unpacklo_epi16(v20, v21), _mm_shuffle_epi32(_mm_unpacklo_epi16(v20, v21), 78));
  v25 = _mm_unpacklo_epi8(
          _mm_shuffle_epi32(
            _mm_packus_epi16(_mm_and_si128(_mm_srli_epi16(v23, 8u), v22), _mm_and_si128(_mm_srli_epi16(v24, 8u), v22)),
            8),
          _mm_shuffle_epi32(_mm_packus_epi16(_mm_and_si128(v22, v23), _mm_and_si128(v22, v24)), 8));
  v26 = _mm_unpacklo_epi16(_mm_srli_epi32(v18, 0x10u), _mm_srli_epi32(v19, 0x10u));
  v27 = _mm_shuffle_epi32(v25, 78);
  v28 = _mm_unpacklo_epi16(_mm_srli_epi32(v20, 0x10u), _mm_srli_epi32(v21, 0x10u));
  v29 = _mm_unpacklo_epi16(_mm_srli_epi32(v18, 0x18u), _mm_srli_epi32(v19, 0x18u));
  v30 = _mm_unpacklo_epi16(_mm_srli_epi32(v20, 0x18u), _mm_srli_epi32(v21, 0x18u));
  v31 = _mm_unpacklo_epi8(
          _mm_shuffle_epi32(
            _mm_packus_epi16(
              _mm_and_si128(_mm_unpacklo_epi16(v29, _mm_shuffle_epi32(v29, 78)), v22),
              _mm_and_si128(v22, _mm_unpacklo_epi16(v30, _mm_shuffle_epi32(v30, 78)))),
            8),
          _mm_shuffle_epi32(
            _mm_packus_epi16(
              _mm_and_si128(_mm_unpacklo_epi16(v26, _mm_shuffle_epi32(v26, 78)), v22),
              _mm_and_si128(_mm_unpacklo_epi16(v28, _mm_shuffle_epi32(v28, 78)), v22)),
            8));
  *a3 = _mm_unpacklo_epi16(v31, v25).m128i_u64[0];
  v32 = _mm_shuffle_epi32(v31, 78);
  a3[1] = _mm_shuffle_epi32(_mm_unpacklo_epi16(v31, v25), 78).m128i_u64[0];
  a3[2] = _mm_unpacklo_epi16(v32, v27).m128i_u64[0];
  a3[3] = _mm_shuffle_epi32(_mm_unpacklo_epi16(v32, v27), 78).m128i_u64[0];
  return v41 - __readfsqword(0x28u);
}


// --- Function: sub_2880 ---
__int64 __fastcall sub_2880(int *a1, unsigned int *a2)
{
  int v2; // er10
  int v4; // er9
  int v5; // er8
  int v6; // edi
  unsigned int v7; // ecx
  unsigned int v8; // edx
  int v9; // esi
  __int64 result; // rax

  v2 = *a1;
  v4 = a1[1];
  v5 = a1[2];
  v6 = a1[3];
  v7 = *a2;
  v8 = a2[1];
  v9 = 0;
  do
  {
    v9 -= 1640531527;
    v7 += (v9 + v8) ^ (v4 + (v8 >> 5)) ^ (v2 + 16 * v8);
    result = (v9 + v7) ^ (v6 + (v7 >> 5)) ^ (v5 + 16 * v7);
    v8 += result;
  }
  while ( v9 != -957401312 );
  *a2 = v7;
  a2[1] = v8;
  return result;
}


// --- Function: sub_2940 ---
unsigned __int64 __fastcall sub_2940(int *a1, __int64 *a2, __int64 *a3, unsigned __int64 a4)
{
  __int64 v6; // rdi
  __int64 *v8; // r14
  unsigned __int64 i; // r15
  __int64 *v10; // rsi
  __int64 v11; // rax
  unsigned __int64 v13; // rbx
  unsigned __int64 v14; // rax
  __int64 v15; // [rsp+8h] [rbp-50h] BYREF
  __int64 v16; // [rsp+10h] [rbp-48h] BYREF
  unsigned __int64 v17; // [rsp+18h] [rbp-40h]

  v6 = *a2;
  v17 = __readfsqword(0x28u);
  if ( a4 <= 7 )
  {
    i = 0LL;
  }
  else
  {
    v8 = a3;
    for ( i = 8LL; ; i += 8LL )
    {
      v15 = v6;
      sub_2880(a1, (unsigned int *)&v15);
      v6 = *v8;
      v10 = &v16;
      v11 = 0LL;
      v16 = *v8;
      do
      {
        v10 = (__int64 *)((char *)v10 + 1);
        *((_BYTE *)v8 + v11) = *((_BYTE *)v10 - 1) ^ (*((_DWORD *)&v15 + ((int)v11 >> 2)) >> (8 * (v11 & 3)));
        ++v11;
      }
      while ( v11 != 8 );
      ++v8;
      if ( a4 < i + 8 )
        break;
    }
  }
  if ( i < a4 )
  {
    v15 = v6;
    v13 = a4 - i;
    sub_2880(a1, (unsigned int *)&v15);
    v14 = 0LL;
    do
    {
      *((_BYTE *)&a3[i / 8] + v14) ^= *((_DWORD *)&v15 + (v14 >> 2)) >> (8 * (v14 & 3));
      ++v14;
    }
    while ( v14 != v13 );
  }
  return v17 - __readfsqword(0x28u);
}


// --- Function: sub_2A70 ---
__int64 __fastcall sub_2A70(void *dest, unsigned __int64 a2)
{
  char v2; // r14
  unsigned __int64 v3; // r12
  unsigned __int64 v4; // r13
  unsigned __int8 v5; // bp
  unsigned __int8 v6; // bl
  size_t n; // [rsp+8h] [rbp-170h]
  char *src; // [rsp+28h] [rbp-150h]
  __int64 v10[2]; // [rsp+40h] [rbp-138h] BYREF
  __m128i v11; // [rsp+50h] [rbp-128h] BYREF
  __m128i v12; // [rsp+60h] [rbp-118h] BYREF
  __m128i v13; // [rsp+70h] [rbp-108h] BYREF
  __m128i v14[11]; // [rsp+80h] [rbp-F8h] BYREF
  unsigned __int64 v15; // [rsp+138h] [rbp-40h]

  v15 = __readfsqword(0x28u);
  if ( a2 <= 0x4F || (a2 & 0xF) != 0 )
    return 0xFFFFFFFFLL;
  v2 = 0;
  v3 = a2 & 0xF;
  src = (char *)dest + 64;
  n = a2 - 64;
  while ( 1 )
  {
    v4 = n - v3;
    if ( n - v3 > 0x40 )
      v4 = 64LL;
    v5 = *((_BYTE *)dest + ((v2 + 11) & 0x3F)) & 0x1F;
    v6 = *((_BYTE *)dest + ((v2 + 17) & 0x3F)) & 0x1F;
    sub_2E90(*((_BYTE *)dest + (v2 & 0x3F)) & 0x1F, v10);
    sub_2E90(v5, &v11);
    sub_2E90(v6, &v12);
    sub_1570(v10, (unsigned int *)v14);
    sub_1680(v14, &v11, &v13);
    if ( (int)sub_1F10(v13.m128i_i64, &v12, (__int64)&src[v3], v4, 0) < 0 )
      break;
    v3 += v4;
    ++v2;
    if ( v3 >= n )
    {
      memmove(dest, src, n);
      return (unsigned int)n;
    }
  }
  return 4294967293LL;
}


// --- Function: sub_2E90 ---
__m128i *__fastcall sub_2E90(int a1, __m128i *a2)
{
  __m128i v2; // xmm0
  __m128i *result; // rax
  __m128i v4; // xmm0

  v2 = _mm_cvtsi32_si128(-98 * (a1 + 1));
  result = stru_7460;
  v4 = _mm_unpacklo_epi8(v2, v2);
  *a2 = _mm_xor_si128(
          _mm_xor_si128(_mm_shuffle_epi32(_mm_unpacklo_epi16(v4, v4), 0), stru_7460[a1]),
          (__m128i)xmmword_7070);
  return result;
}


// --- Function: sub_2F00 ---
__int64 __fastcall sub_2F00(__int64 a1, __int64 a2, const __m128i *a3, int a4, __m128i *a5, int a6)
{
  int v6; // eax
  __m128i *v10; // r14
  __m128i *i; // rcx
  int v12; // edi
  unsigned int v13; // ebx
  __int64 v14; // r10
  unsigned __int64 v15; // rdx
  __int64 v16; // r15
  __int64 v17; // r14
  __int64 v18; // r13
  unsigned __int8 v19; // r12
  __int64 result; // rax
  unsigned __int64 v21; // rdx
  int v22; // er9
  size_t v23; // r8
  __int64 v24; // rdi
  __int32 v25; // esi
  __int64 v26; // rcx
  __m128i v27; // xmm0
  int v28; // edi
  __int64 v29; // rdx
  int v30; // er9
  void *v31; // r10
  unsigned __int64 v32; // rcx
  int v33; // edi
  signed __int64 v34; // rsi
  _DWORD *v35; // rcx
  int v36; // eax
  signed __int64 v37; // r8
  size_t v38; // rax
  int v39; // edi
  int v40; // eax
  size_t v41; // rdx
  size_t v42; // r8
  unsigned __int64 v43; // r9
  __int64 v44; // rsi
  __int64 v45; // rcx
  int v46; // ecx
  __int64 v47; // rsi
  size_t v48; // rdi
  int v49; // eax
  int v50; // ecx
  int v51; // esi
  int v52; // er13
  __int64 v53; // rdx
  _QWORD *v54; // rdx
  unsigned __int64 v55; // rsi
  unsigned __int64 v56; // rdi
  unsigned __int8 v57; // cl
  __int64 v58; // rsi
  __int64 v59; // rcx
  size_t v60; // rdi
  int v61; // edi
  __int64 v62; // rcx
  int v63; // er9
  _DWORD *v64; // rcx
  __int64 v65; // rcx
  int v66; // esi
  int v67; // er12
  unsigned __int8 v68; // si
  __int64 v69; // rcx
  __int64 v70; // r13
  int v71; // edi
  unsigned __int64 v72; // rdx
  int v73; // er10
  __int64 v74; // r9
  __int64 v75; // r8
  unsigned int v76; // edi
  unsigned __int64 v77; // rax
  size_t v78; // rsi
  bool v79; // zf
  char *v80; // r9
  char *v81; // r12
  const void *v82; // rsi
  _DWORD *v83; // rcx
  __int64 v84; // r8
  int v85; // eax
  int v86; // ecx
  unsigned __int16 v87; // dx
  size_t v88; // rdi
  int v89; // esi
  __int64 v90; // rdx
  int v91; // ecx
  size_t v92; // rdi
  __int64 v93; // rsi
  unsigned __int64 v94; // rsi
  __int64 v95; // rcx
  int v96; // esi
  _DWORD *v97; // rdi
  __int64 v98; // rcx
  int v99; // eax
  size_t v100; // rax
  __int64 v101; // rcx
  __int64 v102; // rax
  __m128i si128; // xmm0
  int v104; // edx
  __int64 v105; // rdi
  __int64 v106; // rsi
  int v107; // ecx
  int v108; // esi
  __int64 v109; // rsi
  __int64 v110; // rcx
  __int64 v111; // r10
  unsigned int v112; // er9
  __int64 v113; // rdi
  __int64 v114; // rdx
  unsigned int v115; // esi
  const void *v116; // rax
  const void *v117; // rdi
  int v120; // [rsp+18h] [rbp-10A0h]
  size_t v121; // [rsp+18h] [rbp-10A0h]
  int v122; // [rsp+18h] [rbp-10A0h]
  int v123; // [rsp+20h] [rbp-1098h]
  int v124; // [rsp+20h] [rbp-1098h]
  _DWORD *v125; // [rsp+20h] [rbp-1098h]
  void *src; // [rsp+28h] [rbp-1090h]
  void *srca; // [rsp+28h] [rbp-1090h]
  __int64 v128; // [rsp+30h] [rbp-1088h]
  __int64 v129; // [rsp+38h] [rbp-1080h]
  _DWORD *v130; // [rsp+40h] [rbp-1078h]
  int v131; // [rsp+48h] [rbp-1070h]
  _DWORD v132[5]; // [rsp+4Ch] [rbp-106Ch] BYREF
  __m128i v133; // [rsp+60h] [rbp-1058h] BYREF
  __int128 v134; // [rsp+70h] [rbp-1048h] BYREF
  size_t n[2]; // [rsp+80h] [rbp-1038h] BYREF
  int v136[1018]; // [rsp+90h] [rbp-1028h]
  unsigned __int64 v137; // [rsp+1078h] [rbp-40h]

  v137 = __readfsqword(0x28u);
  v6 = 0;
  if ( a6 == 17 )
    return 4294967195LL;
  v10 = a5;
  if ( a4 )
  {
    for ( i = (__m128i *)&v134; ; i += 2 )
    {
      v12 = v6++;
      *i = _mm_loadu_si128(a3);
      i[1] = _mm_loadu_si128(a3 + 1);
      if ( a4 == v6 )
        break;
      a3 += 2;
      if ( v6 == 128 )
        return 4294967194LL;
    }
    v13 = *(_DWORD *)(a2 + 72);
    if ( !v13 )
      goto LABEL_147;
    v14 = *(_QWORD *)(a2 + 64);
  }
  else
  {
    v13 = *(_DWORD *)(a2 + 72);
    if ( !v13 )
      goto LABEL_17;
    v14 = *(_QWORD *)(a2 + 64);
    v6 = 0;
  }
  LODWORD(v15) = 0;
  v16 = a2;
  v17 = v14;
  while ( 2 )
  {
    v18 = (unsigned int)(v15 + 1);
    v19 = *(_BYTE *)(v17 + (unsigned int)v15);
    switch ( v19 )
    {
      case 0xBu:
      case 0x1Fu:
      case 0x24u:
      case 0x34u:
      case 0x43u:
        if ( v6 <= 0 )
          return 4294967193LL;
        v39 = v6 - 1;
        if ( v6 == 1 )
          return 4294967193LL;
        if ( !(LODWORD(n[4 * v39 - 2]) | v132[8 * v39 + 1]) )
        {
          v40 = v6 - 2;
          v41 = n[4 * v39 - 1];
          v42 = n[4 * v40 - 1];
          if ( v19 == 36 )
          {
            v15 = (unsigned int)(v42 * v41);
          }
          else if ( v19 > 0x24u )
          {
            v112 = __ROR4__(v42, v41);
            v15 = (unsigned int)__ROL4__(v42, v41);
            if ( v19 != 52 )
              v15 = v112;
          }
          else
          {
            v43 = (unsigned int)v42 >> v41;
            v15 = (unsigned int)((_DWORD)v42 << v41);
            if ( v19 != 11 )
              v15 = v43;
          }
          if ( v40 <= 127 )
          {
            v44 = 4LL * v40;
            v6 = v39;
            n[v44 - 1] = v15;
            LODWORD(v15) = v18;
            n[v44] = 0LL;
            LODWORD(n[v44 + 1]) = 0;
            goto LABEL_15;
          }
          return 4294967192LL;
        }
        return 4294967136LL;
      case 0x15u:
        if ( v6 <= 0 )
          return 4294967193LL;
        --v6;
        LODWORD(v15) = v15 + 1;
        goto LABEL_15;
      case 0x1Du:
        v10 = a5;
        if ( v6 <= 0 )
          goto LABEL_17;
        v102 = 4LL * (v6 - 1);
        *a5 = _mm_load_si128((const __m128i *)&n[v102 - 2]);
        si128 = _mm_load_si128((const __m128i *)&n[v102]);
        result = 0LL;
        a5[1] = si128;
        return result;
      case 0x28u:
        if ( v6 <= 0 )
          return 4294967187LL;
        if ( v6 > 127 )
          return 4294967192LL;
        v104 = v6++ - 1;
        v15 = 32LL * v104;
        v105 = *(size_t *)((char *)&n[-1] + v15);
        v106 = *(size_t *)((char *)n + v15);
        v107 = *(_DWORD *)((char *)&n[1] + v15);
        *(int *)((char *)v136 + v15) = *(_DWORD *)((char *)&n[-2] + v15);
        *(_QWORD *)((char *)&v136[2] + v15) = v105;
        *(_QWORD *)((char *)&v136[4] + v15) = v106;
        *(int *)((char *)&v136[6] + v15) = v107;
        LODWORD(v15) = v18;
        goto LABEL_15;
      case 0x2Au:
        if ( v6 <= 0 )
          return 4294967193LL;
        v108 = v6 - 1;
        if ( *((_DWORD *)&v134 + 8 * v6 - 8) != 1 )
          return 4294967177LL;
        if ( v108 > 127 )
          return 4294967192LL;
        v109 = LODWORD(n[4 * v108 + 1]);
        *((_DWORD *)&v134 + 8 * v6 - 8) = 0;
        n[4 * v6 - 4] = 0LL;
        *((_QWORD *)&v134 + 4 * v6 - 3) = v109;
        LODWORD(n[4 * v6 - 3]) = 0;
        goto LABEL_14;
      case 0x37u:
        if ( v13 < (int)v15 + 5 )
          return 4294967191LL;
        if ( v6 > 127 )
          return 4294967192LL;
        v110 = v6++;
        v110 *= 32LL;
        *(size_t *)((char *)&n[-1] + v110) = *(unsigned __int8 *)(v17 + v18) | (*(unsigned __int8 *)(v17 + (unsigned int)(v15 + 3)) << 16) | (*(unsigned __int8 *)(v17 + (unsigned int)(v15 + 2)) << 8) | (*(unsigned __int8 *)(v17 + (unsigned int)(v15 + 4)) << 24);
        LODWORD(v15) = v15 + 5;
        *(_DWORD *)((char *)&n[-2] + v110) = 0;
        *(size_t *)((char *)n + v110) = 0LL;
        *(_DWORD *)((char *)&n[1] + v110) = 0;
        goto LABEL_15;
      case 0x3Cu:
      case 0x52u:
      case 0x5Eu:
      case 0x71u:
      case 0x79u:
      case 0x89u:
      case 0xB1u:
      case 0xC6u:
      case 0xD7u:
        if ( v6 <= 0 )
          return 4294967193LL;
        v28 = v6 - 1;
        v120 = v6 - 1;
        if ( v6 == 1 )
          return 4294967193LL;
        v29 = v28;
        v30 = v6 - 2;
        v31 = (void *)v30;
        v32 = 8LL * v28;
        v33 = n[v32 / 2 - 2];
        v34 = n[v32 / 2 - 1];
        v35 = &v132[v32 + 1];
        v36 = *v35;
        v37 = n[4 * v30 - 1];
        if ( v19 == 60 || v19 == 0x89 )
        {
          if ( v36 == 1 )
          {
            if ( v33 != 1 )
              return 4294967185LL;
            v114 = 4 * v29;
            LODWORD(v38) = 0;
            v115 = n[4 * v30 + 1];
            if ( v115 == LODWORD(n[v114 + 1]) )
            {
              v116 = (const void *)n[v114];
              v117 = (const void *)n[4 * v30];
              srca = (void *)v30;
              v125 = v35;
              v131 = v30;
              LODWORD(v38) = memcmp(v117, v116, v115);
              v30 = v131;
              v35 = v125;
              v31 = srca;
              LODWORD(v38) = v38 == 0;
            }
          }
          else
          {
            if ( v33 | v36 )
              return 4294967185LL;
            LODWORD(v38) = v37 == v34;
          }
          if ( v19 != 60 )
            LODWORD(v38) = v38 ^ 1;
          if ( v30 > 127 )
            return 4294967192LL;
          *v35 = 0;
          v38 = (int)v38;
        }
        else
        {
          if ( v33 | v36 )
            return 4294967184LL;
          if ( v19 == 121 )
          {
            v38 = v37 - v34;
          }
          else if ( v19 <= 0x79u )
          {
            if ( v19 == 94 )
            {
              v38 = v37 < v34;
            }
            else
            {
              v38 = v37 + v34;
              if ( v19 == 113 )
                v38 = v37 > v34;
            }
          }
          else
          {
            v38 = v34 & v37;
            if ( v19 != 0xC6 )
            {
              v38 = v34 | v37;
              if ( v19 != 0xD7 )
                v38 = v34 ^ v37;
            }
          }
          if ( v30 > 127 )
            return 4294967192LL;
        }
        v111 = 4LL * (_QWORD)v31;
        LODWORD(v15) = v18;
        n[v111 - 1] = v38;
        v6 = v120;
        n[v111] = 0LL;
        LODWORD(n[v111 + 1]) = 0;
        goto LABEL_15;
      case 0x47u:
        if ( v6 <= 0 )
          return 4294967193LL;
        if ( v6 == 1 )
          return 4294967193LL;
        v46 = v6 - 2;
        if ( v6 == 2 )
          return 4294967193LL;
        if ( *((_DWORD *)&v134 + 8 * v6 - 8) | v132[8 * v6 - 7] || *((_DWORD *)&v128 + 8 * v6 - 8) != 1 )
          return 4294967179LL;
        v47 = *((_QWORD *)&v134 + 4 * v6 - 3);
        v48 = n[4 * v46 - 1];
        if ( ((v48 | v47) & 0x8000000000000000LL) != 0LL )
          return 4294967178LL;
        v49 = v6 - 3;
        v15 = 32LL * v49;
        if ( (__int64)(v47 + v48) > *(unsigned int *)((char *)&n[1] + v15) )
          return 4294967178LL;
        if ( v49 > 127 )
          return 4294967192LL;
        n[4 * v49] += v48;
        v6 = v46;
        *(size_t *)((char *)&n[-1] + v15) = 0LL;
        *(_DWORD *)((char *)&n[1] + v15) = v47;
        LODWORD(v15) = v18;
        goto LABEL_15;
      case 0x4Du:
        if ( v6 <= 1 )
          return 4294967186LL;
        v21 = 32LL * (v6 - 1);
        v22 = n[v21 / 8 - 2];
        v23 = n[v21 / 8 - 1];
        v24 = n[v21 / 8];
        v25 = n[v21 / 8 + 1];
        v26 = 4LL * (v6 - 2);
        *(__m128i *)&n[v21 / 8 - 2] = _mm_load_si128((const __m128i *)&n[v26 - 2]);
        v27 = _mm_load_si128((const __m128i *)&n[v26]);
        v132[v21 / 4 + 1] = v22;
        *(_QWORD *)&v132[v21 / 4 + 3] = v23;
        v133.m128i_i64[v21 / 8] = v24;
        v133.m128i_i32[v21 / 4 + 2] = v25;
        *(__m128i *)&n[v21 / 8] = v27;
        goto LABEL_14;
      case 0x58u:
        v50 = v15 + 3;
        if ( v13 < (int)v15 + 3 )
          return 4294967191LL;
        v51 = *(unsigned __int8 *)(v17 + (unsigned int)(v15 + 2));
        if ( v51 > v6 )
          return 4294967176LL;
        if ( *(_BYTE *)(v17 + v18) != 2 )
          return 4294967161LL;
        if ( (_BYTE)v51 != 1 )
          return 4294967170LL;
        v52 = v6 - 1;
        if ( *((_DWORD *)&v134 + 8 * v6 - 8) != 1 )
          return 4294967170LL;
        v53 = *(_QWORD *)(a1 + 48);
        if ( *(_QWORD *)(a1 + 40) < (unsigned __int64)(v53 + 32) )
          return 4294967169LL;
        *(_QWORD *)(a1 + 48) = v53 + 32;
        v54 = (_QWORD *)(*(_QWORD *)(a1 + 32) + v53);
        if ( !v54 )
          return 4294967169LL;
        v55 = LODWORD(n[4 * v52 + 1]);
        v56 = n[4 * v52];
        v121 = (size_t)v54;
        v131 = v50;
        v123 = v6;
        sub_2460(v56, v55, v54);
        if ( v52 > 127 )
          return 4294967192LL;
        v6 = v123;
        LODWORD(n[4 * v52 - 2]) = 1;
        n[4 * v52 - 1] = 0LL;
        n[4 * v52] = v121;
        LODWORD(v15) = v131;
        LODWORD(n[4 * v52 + 1]) = 32;
        goto LABEL_15;
      case 0x5Au:
        LODWORD(v15) = v15 + 2;
        if ( v13 < (unsigned int)v15 )
          return 4294967191LL;
        v57 = *(_BYTE *)(v17 + v18);
        if ( v57 > 0xFu )
          return 4294967135LL;
        if ( v6 > 127 )
          return 4294967192LL;
        v58 = v57;
        v59 = v6++;
        v60 = *(unsigned int *)(a1 + 4 * v58 + 56);
        v59 *= 32LL;
        *(_DWORD *)((char *)&n[-2] + v59) = 0;
        *(size_t *)((char *)&n[-1] + v59) = v60;
        *(size_t *)((char *)n + v59) = 0LL;
        *(_DWORD *)((char *)&n[1] + v59) = 0;
        goto LABEL_15;
      case 0x62u:
      case 0xABu:
      case 0xDCu:
        v45 = (unsigned int)(v15 + 3);
        if ( v13 < (unsigned int)v45 )
          return 4294967191LL;
        if ( v19 == 98 )
          goto LABEL_44;
        if ( v6 <= 0 )
          return 4294967193LL;
        if ( !LODWORD(n[4 * --v6 - 2]) )
        {
          if ( (n[4 * v6 - 1] != 0) == (v19 == 0xAB) )
          {
            LODWORD(v15) = v15 + 3;
          }
          else
          {
LABEL_44:
            v15 = v45
                + (__int16)(*(unsigned __int8 *)(v17 + v18) | (*(unsigned __int8 *)(v17 + (unsigned int)(v15 + 2)) << 8));
            if ( v13 < v15 )
              return 4294967182LL;
          }
LABEL_15:
          if ( (unsigned int)v15 >= v13 )
          {
            v10 = a5;
            if ( v6 <= 0 )
            {
LABEL_17:
              v10->m128i_i32[0] = 0;
              result = 0LL;
              v10->m128i_i64[1] = 0LL;
              v10[1].m128i_i64[0] = 0LL;
              v10[1].m128i_i32[2] = 0;
              return result;
            }
            v12 = v6 - 1;
LABEL_147:
            result = 0LL;
            v113 = 4LL * v12;
            *v10 = _mm_load_si128((const __m128i *)&n[v113 - 2]);
            v10[1] = _mm_load_si128((const __m128i *)&n[v113]);
            return result;
          }
          continue;
        }
        return 4294967183LL;
      case 0x66u:
        LODWORD(v15) = v15 + 2;
        if ( v13 < (unsigned int)v15 )
          return 4294967191LL;
        v101 = *(unsigned __int8 *)(v17 + v18);
        if ( (unsigned __int8)v101 > 0xFu )
          return 4294967134LL;
        if ( v6 <= 0 )
          return 4294967193LL;
        if ( LODWORD(n[4 * --v6 - 2]) )
          return 4294967133LL;
        *(_DWORD *)(a1 + 4 * v101 + 56) = n[4 * v6 - 1];
        goto LABEL_15;
      case 0x6Bu:
        LODWORD(v15) = v15 + 9;
        if ( v13 < (unsigned int)v15 )
          return 4294967191LL;
        v91 = 0;
        v92 = 0LL;
        do
        {
          v93 = (unsigned int)v18;
          LODWORD(v18) = v18 + 1;
          v94 = (unsigned __int64)*(unsigned __int8 *)(v17 + v93) << v91;
          v91 += 8;
          v92 |= v94;
        }
        while ( v91 != 64 );
        if ( v6 > 127 )
          return 4294967192LL;
        v95 = v6++;
        v95 *= 32LL;
        *(_DWORD *)((char *)&n[-2] + v95) = 0;
        *(size_t *)((char *)&n[-1] + v95) = v92;
        *(size_t *)((char *)n + v95) = 0LL;
        *(_DWORD *)((char *)&n[1] + v95) = 0;
        goto LABEL_15;
      case 0x7Eu:
        if ( v6 <= 0 )
          return 4294967193LL;
        v96 = v6 - 1;
        if ( v6 == 1 )
          return 4294967193LL;
        v97 = &v132[8 * v96 + 1];
        if ( LODWORD(n[4 * v96 - 2]) || *v97 != 1 )
          return 4294967132LL;
        v98 = n[4 * v96 - 1];
        if ( v98 < 0 )
          return 4294967131LL;
        v99 = v6 - 2;
        v15 = 32LL * v99;
        if ( v98 + 3 >= *(unsigned int *)((char *)&n[1] + v15) )
          return 4294967131LL;
        if ( v99 > 127 )
          return 4294967192LL;
        v100 = n[4 * v99];
        *v97 = 0;
        *(size_t *)((char *)n + v15) = 0LL;
        *(_DWORD *)((char *)&n[1] + v15) = 0;
        *(size_t *)((char *)&n[-1] + v15) = *(unsigned int *)(v100 + v98);
        LODWORD(v15) = v18;
        v6 = v96;
        goto LABEL_15;
      case 0x8Au:
        goto LABEL_14;
      case 0x8Cu:
        if ( v6 <= 0 )
          return 4294967193LL;
        v61 = v6 - 1;
        if ( *((_DWORD *)&v134 + 8 * v6 - 8) )
          return 4294967130LL;
        v62 = *(_QWORD *)(a1 + 48);
        if ( *(_QWORD *)(a1 + 40) < (unsigned __int64)(v62 + 4) )
          return 4294967129LL;
        v63 = n[4 * v61 - 1];
        *(_QWORD *)(a1 + 48) = v62 + 4;
        v64 = (_DWORD *)(*(_QWORD *)(a1 + 32) + v62);
        if ( !v64 )
          return 4294967129LL;
        *v64 = v63;
        if ( v61 > 127 )
          return 4294967192LL;
        LODWORD(n[4 * v61 - 2]) = 1;
        n[4 * v61 - 1] = 0LL;
        n[4 * v61] = (size_t)v64;
        LODWORD(n[4 * v61 + 1]) = 4;
LABEL_14:
        LODWORD(v15) = v18;
        goto LABEL_15;
      case 0x93u:
        if ( v6 <= 0 )
          return 4294967193LL;
        v71 = v6 - 1;
        v122 = v6 - 1;
        if ( v6 == 1 )
          return 4294967193LL;
        v72 = 8LL * v71;
        if ( LODWORD(n[v72 / 2 - 2]) != 1 || v132[8 * v71 + 1] != 1 )
          return 4294967181LL;
        v73 = n[4 * v71 + 1];
        v74 = *(_QWORD *)(a1 + 48);
        v124 = v6 - 2;
        v75 = 4LL * (v6 - 2);
        v76 = n[v75 + 1];
        v131 = v73 + v76;
        v77 = v74 + v73 + v76;
        if ( *(_QWORD *)(a1 + 40) < v77 )
          return 4294967180LL;
        v78 = n[v72 / 2];
        v79 = *(_QWORD *)(a1 + 32) + v74 == 0;
        v80 = (char *)(*(_QWORD *)(a1 + 32) + v74);
        *(_QWORD *)(a1 + 48) = v77;
        v81 = v80;
        src = (void *)v78;
        v82 = (const void *)n[v75];
        if ( v79 )
          return 4294967180LL;
        v129 = v75 * 8;
        v128 = v76;
        v130 = &v132[v72 + 1];
        v132[0] = v73;
        memcpy(v80, v82, v76);
        memcpy(&v81[v128], src, v132[0]);
        if ( v124 > 127 )
          return 4294967192LL;
        v83 = v130;
        v84 = v129;
        LODWORD(v15) = v18;
        v85 = v131;
        *v130 = 1;
        *(size_t *)((char *)&n[-1] + v84) = 0LL;
        *((_QWORD *)v83 + 2) = v81;
        *(_DWORD *)((char *)&n[1] + v84) = v85;
        v6 = v122;
        goto LABEL_15;
      case 0x9Fu:
        v86 = v15 + 3;
        if ( v13 < (int)v15 + 3 )
          return 4294967191LL;
        v87 = *(unsigned __int8 *)(v17 + v18) | (*(unsigned __int8 *)(v17 + (unsigned int)(v15 + 2)) << 8);
        if ( (unsigned int)v87 >= *(_DWORD *)(v16 + 40) )
          return 4294967190LL;
        if ( v6 > 127 )
          return 4294967192LL;
        v88 = *(_QWORD *)(*(_QWORD *)(v16 + 48) + 8LL * v87);
        v89 = *(_DWORD *)(*(_QWORD *)(v16 + 56) + 4LL * v87);
        v90 = v6++;
        v15 = 32 * v90;
        *(_DWORD *)((char *)&n[-2] + v15) = 1;
        *(size_t *)((char *)&n[-1] + v15) = 0LL;
        *(size_t *)((char *)n + v15) = v88;
        *(_DWORD *)((char *)&n[1] + v15) = v89;
        LODWORD(v15) = v86;
        goto LABEL_15;
      case 0xA2u:
        LODWORD(v15) = v15 + 2;
        if ( v13 < (unsigned int)v15 )
          return 4294967191LL;
        if ( v6 > 127 )
          return 4294967189LL;
        if ( *(_BYTE *)(v17 + v18) )
          return 4294967188LL;
        v65 = v6++;
        v65 *= 32LL;
        *(size_t *)((char *)n + v65) = *(_QWORD *)(a1 + 16);
        v66 = *(_DWORD *)(a1 + 24);
        *(_DWORD *)((char *)&n[-2] + v65) = 1;
        *(_DWORD *)((char *)&n[1] + v65) = v66;
        goto LABEL_15;
      case 0xE4u:
        v67 = v15 + 3;
        if ( v13 < (int)v15 + 3 )
          return 4294967191LL;
        v68 = *(_BYTE *)(v17 + v18);
        if ( (unsigned int)v68 >= *(_DWORD *)(a1 + 8) )
          return 4294967156LL;
        v69 = *(unsigned __int8 *)(v17 + (unsigned int)(v15 + 2));
        if ( (int)v69 > v6 )
          return 4294967155LL;
        v70 = v6 - (int)v69;
        result = sub_2F00(a1, *(_QWORD *)a1 + 80LL * v68, &n[4 * v70 - 2], v69, &v132[1], (unsigned int)(a6 + 1));
        if ( (_DWORD)result )
          return result;
        if ( (int)v70 > 127 )
          return 4294967192LL;
        v6 = v70 + 1;
        LODWORD(v15) = v67;
        *(__m128i *)&n[4 * v70 - 2] = _mm_load_si128((const __m128i *)&v132[1]);
        *(__m128i *)&n[4 * v70] = _mm_load_si128(&v133);
        goto LABEL_15;
      case 0xFEu:
        return 4294967097LL;
      default:
        return 4294967146LL;
    }
  }
}


// --- Function: sub_3CE0 ---
__int64 __fastcall sub_3CE0(_BYTE *a1, __int64 a2, unsigned int a3)
{
  _BYTE *v3; // rsi
  __int64 result; // rax

  if ( a2 )
  {
    v3 = &a1[a2];
    do
    {
      result = HIWORD(a3);
      a3 = result + 18000 * (unsigned __int16)a3;
      *a1++ ^= a3;
    }
    while ( a1 != v3 );
  }
  return result;
}


// --- Function: sub_4340 ---
__int64 __fastcall sub_4340(__int64 a1)
{
  __int64 result; // rax

  result = a1;
  __asm { syscall; LINUX - }
  return result;
}


// --- Function: sub_4350 ---
signed __int64 sub_4350()
{
  return sys_ptrace(0LL, 0LL, 0LL, 0LL);
}


// --- Function: sub_4370 ---
__int64 sub_4370()
{
  __m128i v0; // xmm0
  __m128i v1; // xmm0
  unsigned __int8 v2; // r9
  unsigned int v3; // eax
  char *v4; // rdx
  char *v5; // rax
  unsigned __int64 *v6; // rcx
  char v7; // dl
  int v8; // ecx
  __int64 result; // rax
  char v10; // al
  __int64 v11; // [rsp+8h] [rbp-1060h]
  unsigned __int64 v12; // [rsp+20h] [rbp-1048h] BYREF
  char v13; // [rsp+28h] [rbp-1040h]
  char v14; // [rsp+29h] [rbp-103Fh]
  __m128i v15; // [rsp+30h] [rbp-1038h]
  char v16; // [rsp+40h] [rbp-1028h]
  char v17; // [rsp+41h] [rbp-1027h]
  char v18[4104]; // [rsp+50h] [rbp-1018h] BYREF
  unsigned __int64 v19; // [rsp+1058h] [rbp-10h]

  v19 = __readfsqword(0x28u);
  v0 = _mm_cvtsi32_si128(0x5Au);
  v1 = _mm_unpacklo_epi8(v0, v0);
  v16 = 115;
  v17 = 0;
  v15 = _mm_xor_si128(_mm_shuffle_epi32(_mm_unpacklo_epi16(v1, v1), 0), (__m128i)xmmword_7040);
  if ( sub_4340(2LL) >= 0 )
  {
    v11 = sub_4340(0LL);
    sub_4340(3LL);
    if ( v11 > 0 )
    {
      v3 = v2;
      v18[v11] = 0;
      v4 = v18;
      BYTE1(v3) = v2;
      v14 = v2 ^ 0x60;
      v13 = v2 ^ 0x3E;
      v12 = _mm_xor_si128(_mm_shufflelo_epi16(_mm_cvtsi32_si128(v3), 0), _mm_loadl_epi64((const __m128i *)&qword_7028)).m128i_u64[0];
LABEL_4:
      if ( *v4 )
      {
        v5 = v4;
        v6 = &v12;
        do
        {
          if ( *v5 != *(_BYTE *)v6 )
          {
            if ( *v4 == 10 )
            {
LABEL_20:
              ++v4;
              goto LABEL_4;
            }
            while ( 1 )
            {
              v10 = *++v4;
              if ( !v10 )
                return sub_4350() == -1;
              if ( v10 == 10 )
                goto LABEL_20;
            }
          }
          ++v5;
          v6 = (unsigned __int64 *)((char *)v6 + 1);
        }
        while ( v5 != v4 + 10 );
        v7 = v4[10];
        if ( v7 != 32 )
          goto LABEL_10;
        do
        {
          do
            v7 = *++v5;
          while ( v7 == 32 );
LABEL_10:
          ;
        }
        while ( v7 == 9 );
        if ( (unsigned __int8)(v7 - 48) <= 9u )
        {
          v8 = 0;
          do
          {
            ++v5;
            v8 = (char)(v7 - 48) + 10 * v8;
            v7 = *v5;
          }
          while ( (unsigned __int8)(*v5 - 48) <= 9u );
          result = 1LL;
          if ( v8 )
            return result;
        }
      }
    }
  }
  return sub_4350() == -1;
}


// --- Function: sub_5220 ---
void __fastcall sub_5220(__int64 a1, __int64 _RSI, unsigned __int16 a3)
{
  __indword(a3);
  __asm { outsd }
  __indword(a3);
  __asm { retnq }
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


