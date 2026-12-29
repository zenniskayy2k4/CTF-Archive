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


// --- Function: .ftell ---
// attributes: thunk
__int64 ftell(FILE *stream)
{
  return ftell(stream);
}


// --- Function: .strcspn ---
// attributes: thunk
size_t strcspn(const char *s, const char *reject)
{
  return strcspn(s, reject);
}


// --- Function: .sincosf ---
// attributes: thunk
void sincosf(float x, float *sinx, float *cosx)
{
  sincosf(x, sinx, cosx);
}


// --- Function: .strlen ---
// attributes: thunk
size_t strlen(const char *s)
{
  return strlen(s);
}


// --- Function: .memcmp ---
// attributes: thunk
int memcmp(const void *s1, const void *s2, size_t n)
{
  return memcmp(s1, s2, n);
}


// --- Function: ._ZSt20__throw_length_errorPKc ---
// attributes: thunk
void __fastcall __noreturn std::__throw_length_error(const char *a1)
{
  _ZSt20__throw_length_errorPKc(a1);
}


// --- Function: .memset ---
// attributes: thunk
void *memset(void *s, int c, size_t n)
{
  return memset(s, c, n);
}


// --- Function: .calloc ---
// attributes: thunk
void *calloc(size_t nmemb, size_t size)
{
  return calloc(nmemb, size);
}


// --- Function: .cosf ---
// attributes: thunk
float cosf(float x)
{
  return cosf(x);
}


// --- Function: .memcpy ---
// attributes: thunk
void *memcpy(void *dest, const void *src, size_t n)
{
  return memcpy(dest, src, n);
}


// --- Function: .sinf ---
// attributes: thunk
float sinf(float x)
{
  return sinf(x);
}


// --- Function: .fclose ---
// attributes: thunk
int fclose(FILE *stream)
{
  return fclose(stream);
}


// --- Function: ._Znwm ---
// attributes: thunk
__int64 __fastcall operator new(unsigned __int64 a1)
{
  return _Znwm(a1);
}


// --- Function: ._ZdlPvm ---
// attributes: thunk
void __fastcall operator delete(void *a1, unsigned __int64 a2)
{
  _ZdlPvm(a1, a2);
}


// --- Function: .fseek ---
// attributes: thunk
int fseek(FILE *stream, __int64 off, int whence)
{
  return fseek(stream, off, whence);
}


// --- Function: .__stack_chk_fail ---
// attributes: thunk
void __noreturn __stack_chk_fail()
{
  _stack_chk_fail();
}


// --- Function: .fopen ---
// attributes: thunk
FILE *fopen(const char *filename, const char *modes)
{
  return fopen(filename, modes);
}


// --- Function: .free ---
// attributes: thunk
void free(void *ptr)
{
  free(ptr);
}


// --- Function: .malloc ---
// attributes: thunk
void *malloc(size_t size)
{
  return malloc(size);
}


// --- Function: .putchar ---
// attributes: thunk
int putchar(int c)
{
  return putchar(c);
}


// --- Function: .fread ---
// attributes: thunk
size_t fread(void *ptr, size_t size, size_t n, FILE *stream)
{
  return fread(ptr, size, n, stream);
}


// --- Function: .fgets ---
// attributes: thunk
char *fgets(char *s, int n, FILE *stream)
{
  return fgets(s, n, stream);
}


// --- Function: .memmove ---
// attributes: thunk
void *memmove(void *dest, const void *src, size_t n)
{
  return memmove(dest, src, n);
}


// --- Function: .realloc ---
// attributes: thunk
void *realloc(void *ptr, size_t size)
{
  return realloc(ptr, size);
}


// --- Function: ._Unwind_Resume ---
// attributes: thunk
void __noreturn _Unwind_Resume(struct _Unwind_Exception *a1)
{
  Unwind_Resume(a1);
}


// --- Function: .fmodf ---
// attributes: thunk
float fmodf(float x, float y)
{
  return fmodf(x, y);
}


// --- Function: .fwrite ---
// attributes: thunk
size_t fwrite(const void *ptr, size_t size, size_t n, FILE *s)
{
  return fwrite(ptr, size, n, s);
}


// --- Function: _ZNSt6vectorIhSaIhEE15_M_range_insertIPhEEvN9__gnu_cxx17__normal_iteratorIS3_S1_EET_S7_St20forward_iterator_tag.isra.0.cold ---
void __noreturn std::vector<unsigned char>::_M_range_insert<unsigned char *>()
{
  std::__throw_length_error("vector::_M_range_insert");
}


// --- Function: _ZL6filterPhPKhjjPK16LodePNGColorModePK22LodePNGEncoderSettings.cold ---
void filter()
{
  JUMPOUT(0xCB28LL);
}


// --- Function: _ZN7lodepng9load_fileERSt6vectorIhSaIhEERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE.cold ---
void __noreturn lodepng::load_file()
{
  std::__throw_length_error("vector::_M_default_append");
}


// --- Function: _ZN7lodepng6decodeERSt6vectorIhSaIhEERjS4_PKhm16LodePNGColorTypej.cold ---
void __fastcall __noreturn lodepng::decode(
        __int64 a1,
        __int64 a2,
        __int64 a3,
        __int64 a4,
        __int64 a5,
        __int64 a6,
        __int64 a7,
        char a8)
{
  struct _Unwind_Exception *v8; // rbx

  lodepng::State::~State((lodepng::State *)&a8);
  _Unwind_Resume(v8);
}


// --- Function: _ZN7lodepng6decodeERSt6vectorIhSaIhEERjS4_RKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE16LodePNGColorTypej.cold ---
void __fastcall __noreturn lodepng::decode(
        __int64 a1,
        __int64 a2,
        __int64 a3,
        __int64 a4,
        __int64 a5,
        __int64 a6,
        __int64 a7,
        void *a8,
        __int64 a9,
        __int64 a10)
{
  struct _Unwind_Exception *v10; // rbx

  if ( a8 )
    operator delete(a8, a10 - (_QWORD)a8);
  _Unwind_Resume(v10);
}


// --- Function: _ZN7lodepng6encodeERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPKhjj16LodePNGColorTypej.cold ---
void __fastcall __noreturn lodepng::encode(
        __int64 a1,
        __int64 a2,
        __int64 a3,
        __int64 a4,
        __int64 a5,
        __int64 a6,
        __int64 a7,
        void *a8,
        __int64 a9,
        __int64 a10)
{
  struct _Unwind_Exception *v10; // rbx

  if ( a8 )
    operator delete(a8, a10 - (_QWORD)a8);
  _Unwind_Resume(v10);
}


// --- Function: compare_hand_png_i32.cold ---
void __fastcall __noreturn compare_hand_png_i32_cold()
{
  struct _Unwind_Exception *v0; // rbx
  __int64 v1; // rbp

  std::_Vector_base<unsigned char>::~_Vector_base(v1 - 416);
  std::_Vector_base<unsigned char>::~_Vector_base(v1 - 448);
  _Unwind_Resume(v0);
}


// --- Function: _start ---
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


// --- Function: deregister_tm_clones ---
char *deregister_tm_clones()
{
  return &_bss_start;
}


// --- Function: register_tm_clones ---
__int64 register_tm_clones()
{
  return 0LL;
}


// --- Function: __do_global_dtors_aux ---
char *_do_global_dtors_aux()
{
  char *result; // rax

  if ( !_bss_start )
  {
    if ( &_cxa_finalize )
      _cxa_finalize(_dso_handle);
    result = deregister_tm_clones();
    _bss_start = 1;
  }
  return result;
}


// --- Function: frame_dummy ---
__int64 frame_dummy()
{
  return register_tm_clones();
}


// --- Function: print_obfuscated ---
int __fastcall print_obfuscated(__int64 a1, unsigned __int64 a2, char a3)
{
  unsigned __int64 i; // [rsp+10h] [rbp-10h]
  unsigned __int8 v6; // [rsp+1Fh] [rbp-1h]

  for ( i = 0LL; i < a2; ++i )
  {
    v6 = a3 ^ *(_BYTE *)(a1 + i);
    if ( !(unsigned int)compare_hand_png_i32(v6, &unk_180F0, 23405LL) )
      putchar(v6);
  }
  return putchar(10);
}


// --- Function: print_prompt ---
unsigned __int64 __fastcall print_prompt(__int64 a1, unsigned __int64 a2, char a3)
{
  unsigned __int64 result; // rax
  unsigned __int64 i; // [rsp+10h] [rbp-10h]
  unsigned __int8 v6; // [rsp+1Fh] [rbp-1h]

  for ( i = 0LL; ; ++i )
  {
    result = i;
    if ( i >= a2 )
      break;
    v6 = a3 ^ *(_BYTE *)(a1 + i);
    if ( !(unsigned int)compare_hand_png_i32(v6, &unk_1DC60, 23405LL) )
      putchar(v6);
  }
  return result;
}


// --- Function: validate_checksum_v2 ---
_BOOL8 __fastcall validate_checksum_v2(_DWORD *a1)
{
  unsigned int v2; // [rsp+4h] [rbp-2Ch]
  unsigned int v3; // [rsp+8h] [rbp-28h]
  unsigned int v4; // [rsp+Ch] [rbp-24h]
  unsigned int v5; // [rsp+10h] [rbp-20h]
  unsigned int v6; // [rsp+14h] [rbp-1Ch]
  unsigned int v7; // [rsp+18h] [rbp-18h]
  unsigned int v8; // [rsp+1Ch] [rbp-14h]

  v2 = *a1 + 287454020;
  if ( (unsigned int)compare_hand_png_i32(v2, &unk_237D0, 33093LL) )
  {
    v3 = v2 ^ a1[1];
    if ( (unsigned int)compare_hand_png_i32(v3, &unk_2B920, 30908LL) )
    {
      v4 = a1[2] - v3;
      if ( (unsigned int)compare_hand_png_i32(v4, &unk_331E0, 31531LL) )
      {
        v5 = v4 ^ a1[3];
        if ( (unsigned int)compare_hand_png_i32(v5, &unk_3AD10, 28920LL) )
        {
          v6 = v5 + a1[4];
          if ( (unsigned int)compare_hand_png_i32(v6, &unk_41E10, 29141LL) )
          {
            v7 = v6 ^ a1[5];
            if ( (unsigned int)compare_hand_png_i32(v7, &unk_48FF0, 29332LL) )
            {
              v8 = a1[6] - v7;
              return (unsigned int)compare_hand_png_i32(v8, &unk_50290, 33585LL)
                  && compare_hand_png_i32(v8 ^ a1[7], &unk_585D0, 30602LL) != 0;
            }
            else
            {
              return 0;
            }
          }
          else
          {
            return 0;
          }
        }
        else
        {
          return 0;
        }
      }
      else
      {
        return 0;
      }
    }
    else
    {
      return 0;
    }
  }
  else
  {
    return 0;
  }
}


// --- Function: main ---
int __cdecl main(int argc, const char **argv, const char **envp)
{
  unsigned int s; // [rsp+0h] [rbp-70h] BYREF
  char v5; // [rsp+5h] [rbp-6Bh]
  const char **v6; // [rsp+40h] [rbp-30h]
  int v7; // [rsp+4Ch] [rbp-24h]
  unsigned int *p_s; // [rsp+50h] [rbp-20h]
  unsigned int v9; // [rsp+5Ch] [rbp-14h]
  unsigned int v10; // [rsp+60h] [rbp-10h]
  int v11; // [rsp+64h] [rbp-Ch]
  _BOOL4 v12; // [rsp+68h] [rbp-8h]
  int v13; // [rsp+6Ch] [rbp-4h]

  v13 = 0;
  v7 = argc;
  v6 = argv;
  memset(&s, 0, 0x40uLL);
  print_prompt((__int64)&Prompt, 0x10uLL, 163);
  if ( !fgets((char *)&s, 64, stdin) )
    return 1;
  *((_BYTE *)&s + strcspn((const char *)&s, (const char *)&qword_79DA9 + 7)) = 0;
  v9 = strlen((const char *)&s);
  if ( (unsigned int)compare_hand_png_i32(v9, &unk_5FD60, 26557LL)
    && (p_s = &s, v10 = s, (unsigned int)compare_hand_png_i32(s, &unk_66520, 28444LL))
    && (v11 = v5, (unsigned int)compare_hand_png_i32((unsigned int)v5, &unk_6D440, 26664LL))
    && (v12 = validate_checksum_v2(p_s), (unsigned int)compare_hand_png_i32(v12, &unk_73C70, 24751LL)) )
  {
    print_obfuscated((__int64)&Correct_Flag, 0x2BuLL, 90);
    return 0;
  }
  else
  {
    print_obfuscated((__int64)&Incorrect, 0xFuLL, 157);
    return 1;
  }
}


// --- Function: _ZL14bpmnode_createP8BPMListsijP7BPMNode ---
__int64 __fastcall bpmnode_create(unsigned int *a1, int a2, int a3, __int64 a4)
{
  __int64 v5; // rax
  __int64 v7; // rbx
  int v8; // edx
  __int64 v9; // rax
  __int64 result; // rax
  unsigned int v11; // ebp
  __int64 v12; // rax
  __int64 v13; // rcx
  _DWORD *v14; // rdx
  __int64 v15; // r10
  unsigned int v16; // er10
  __int64 v17; // rbx
  __int64 v18; // r11
  unsigned int i; // edx
  __int64 j; // rax
  __int64 k; // rax
  __int64 v22; // rdx
  __int64 v23; // r10
  __int64 v24; // rax
  __int64 v25; // rcx

  v5 = a1[5];
  if ( (unsigned int)v5 >= a1[4] )
  {
    v11 = *a1;
    if ( *a1 )
    {
      v12 = *((_QWORD *)a1 + 1);
      v13 = v11;
      v14 = (_DWORD *)(v12 + 16);
      v15 = v12 + 16 + 24LL * v11;
      if ( ((3 * v11) & 1) == 0 || (*v14 = 0, v14 = (_DWORD *)(v12 + 40), v15 != v12 + 40) )
      {
        do
        {
          *v14 = 0;
          v14 += 12;
          *(v14 - 6) = 0;
        }
        while ( (_DWORD *)v15 != v14 );
      }
      v16 = a1[8];
      if ( !v16 )
      {
        a1[4] = 0;
LABEL_17:
        v7 = *((_QWORD *)a1 + 3);
        v22 = 0LL;
        v23 = 24 * v13;
        while ( 1 )
        {
          v24 = v22 + v12;
          if ( !*(_DWORD *)(v24 + 16) )
          {
            v25 = a1[4];
            a1[4] = v25 + 1;
            *(_QWORD *)(v7 + 8 * v25) = v24;
          }
          v22 += 24LL;
          if ( v22 == v23 )
            break;
          v12 = *((_QWORD *)a1 + 1);
        }
        goto LABEL_22;
      }
    }
    else
    {
      v16 = a1[8];
      if ( !v16 )
      {
        a1[4] = 0;
        goto LABEL_25;
      }
    }
    v17 = *((_QWORD *)a1 + 5);
    v18 = *((_QWORD *)a1 + 6);
    for ( i = 0; i != v16; ++i )
    {
      for ( j = *(_QWORD *)(v17 + 8LL * i); j; j = *(_QWORD *)(j + 8) )
        *(_DWORD *)(j + 16) = 1;
      for ( k = *(_QWORD *)(v18 + 8LL * i); k; k = *(_QWORD *)(k + 8) )
        *(_DWORD *)(k + 16) = 1;
    }
    a1[4] = 0;
    if ( v11 )
    {
      v12 = *((_QWORD *)a1 + 1);
      v13 = v11;
      goto LABEL_17;
    }
LABEL_25:
    v7 = *((_QWORD *)a1 + 3);
LABEL_22:
    v9 = 0LL;
    v8 = 1;
    goto LABEL_3;
  }
  v7 = *((_QWORD *)a1 + 3);
  v8 = v5 + 1;
  v9 = 8 * v5;
LABEL_3:
  result = *(_QWORD *)(v7 + v9);
  a1[5] = v8;
  *(_DWORD *)result = a2;
  *(_DWORD *)(result + 4) = a3;
  *(_QWORD *)(result + 8) = a4;
  return result;
}


// --- Function: _ZL10boundaryPMP8BPMListsP7BPMNodemii ---
__int64 __fastcall boundaryPM(__int64 a1, __int64 a2, unsigned __int64 a3, int a4, unsigned int a5)
{
  bool v5; // zf
  __int64 v6; // r15
  __int64 v7; // r14
  __int64 *v8; // rbx
  __int64 v9; // rcx
  unsigned int v11; // edx
  __int64 v12; // r13
  int v13; // esi
  int v14; // eax
  __int64 result; // rax
  int v18; // [rsp+1Ch] [rbp-3Ch]

  v5 = a4 == 0;
  v6 = *(_QWORD *)(a1 + 48);
  v7 = a4;
  v8 = (__int64 *)(v6 + 8LL * a4);
  v9 = *v8;
  v11 = *(_DWORD *)(*v8 + 4);
  if ( v5 )
  {
LABEL_8:
    result = v11;
    if ( v11 < a3 )
    {
      **(_QWORD **)(a1 + 40) = v9;
      result = bpmnode_create((unsigned int *)a1, *(_DWORD *)(a2 + 24LL * v11), v11 + 1, 0LL);
      *v8 = result;
    }
  }
  else
  {
    v12 = *(_QWORD *)(a1 + 40);
    v18 = a5 + 1;
    while ( 1 )
    {
      v13 = **(_DWORD **)(v12 + 8 * v7 - 8) + **(_DWORD **)(v6 + 8 * v7 - 8);
      *(_QWORD *)(v12 + 8 * v7) = v9;
      if ( v11 < a3 )
      {
        v14 = *(_DWORD *)(a2 + 24LL * v11);
        if ( v14 < v13 )
          break;
      }
      result = bpmnode_create((unsigned int *)a1, v13, v11, *(_QWORD *)(v6 + 8 * v7 - 8));
      *v8 = result;
      if ( v18 >= 2 * (int)a3 - 2 )
        return result;
      --v7;
      --v8;
      boundaryPM(a1, a2, a3, (unsigned int)v7, a5);
      v9 = *(_QWORD *)(v6 + 8 * v7);
      v11 = *(_DWORD *)(v9 + 4);
      if ( !(_DWORD)v7 )
        goto LABEL_8;
    }
    result = bpmnode_create((unsigned int *)a1, v14, v11 + 1, *(_QWORD *)(v9 + 8));
    *v8 = result;
  }
  return result;
}


// --- Function: _ZL7getHashPKhmm ---
__int64 __fastcall getHash(const unsigned __int8 *a1, unsigned __int64 a2, unsigned __int64 a3)
{
  __int64 result; // rax
  unsigned __int64 v4; // rsi
  const unsigned __int8 *v5; // r8
  __int64 v6; // rdx
  int v7; // edi
  char v8; // cl

  if ( a3 + 2 < a2 )
    return a1[a3] ^ (a1[a3 + 2] << 8) ^ (16 * (unsigned int)a1[a3 + 1]);
  result = 0LL;
  if ( a3 < a2 )
  {
    v4 = a2 - a3;
    v5 = &a1[a3];
    v6 = 0LL;
    do
    {
      v7 = v5[v6];
      v8 = 8 * v6++;
      LODWORD(result) = (v7 << v8) ^ result;
    }
    while ( v4 != v6 );
    return (unsigned __int16)result;
  }
  return result;
}


// --- Function: _ZL15updateHashChainP4Hashmjt ---
_DWORD *__fastcall updateHashChain(_QWORD *a1, __int64 a2, unsigned int a3, unsigned __int16 a4)
{
  _DWORD *v4; // rax
  _DWORD *result; // rax

  *(_DWORD *)(a1[2] + 4 * a2) = a3;
  v4 = (_DWORD *)(*a1 + 4LL * a3);
  if ( *v4 != -1 )
    *(_WORD *)(a1[1] + 2 * a2) = *v4;
  *v4 = a2;
  *(_WORD *)(a1[5] + 2 * a2) = a4;
  result = (_DWORD *)(a1[3] + 4LL * a4);
  if ( *result != -1 )
    *(_WORD *)(a1[4] + 2 * a2) = *result;
  *result = a2;
  return result;
}


// --- Function: _ZL18checkColorValidity16LodePNGColorTypej ---
__int64 __fastcall checkColorValidity(unsigned int a1, unsigned __int64 a2)
{
  __int64 result; // rax
  __int64 v3; // rdx

  switch ( a1 )
  {
    case 0u:
      result = 37LL;
      if ( (unsigned int)a2 <= 0x10 )
      {
        v3 = -65815LL;
        if ( !_bittest64(&v3, a2) )
          result = a1;
      }
      break;
    case 2u:
    case 4u:
    case 6u:
      result = (((_DWORD)a2 - 8) & 0xFFFFFFF7) != 0 ? 0x25 : 0;
      break;
    case 3u:
      if ( (((_DWORD)a2 - 4) & 0xFFFFFFFB) == 0 || (result = 37LL, (unsigned int)(a2 - 1) <= 1) )
        result = 0LL;
      break;
    default:
      result = 31LL;
      break;
  }
  return result;
}


// --- Function: _ZL12addColorBitsPhmjj ---
__int64 __fastcall addColorBits(unsigned __int8 *a1, __int64 a2, unsigned int a3, int a4)
{
  int v5; // esi
  int v6; // er8
  char v7; // si
  unsigned __int8 *v8; // rdi
  __int64 result; // rax
  int v10; // edx

  v5 = 7;
  if ( a3 != 1 )
    v5 = 2 * (a3 == 2) + 1;
  v6 = a2 & v5;
  v7 = a3 * (v5 - (a2 & v5));
  v8 = &a1[(a2 * (unsigned __int64)a3) >> 3];
  result = (a4 & (unsigned int)~(-1 << a3)) << v7;
  v10 = (a4 & ~(-1 << a3)) << v7;
  if ( v6 )
    LOBYTE(v10) = *v8 | v10;
  *v8 = v10;
  return result;
}


// --- Function: _ZL14color_tree_getP9ColorTreehhhh ---
__int64 __fastcall color_tree_get(
        __int64 a1,
        unsigned __int8 a2,
        unsigned __int8 a3,
        unsigned __int8 a4,
        unsigned __int8 a5)
{
  int v5; // er9
  int v6; // esi
  int v7; // edx
  int v8; // ecx

  v5 = a2;
  v6 = a3;
  v7 = a4;
  v8 = 0;
  while ( 1 )
  {
    a1 = *(_QWORD *)(a1
                   + 8LL
                   * ((((int)a5 >> v8) & 1) + 2 * (((v7 >> v8) & 1) + 2 * (((v6 >> v8) & 1) + 2 * ((v5 >> v8) & 1u)))));
    if ( !a1 )
      break;
    if ( ++v8 == 8 )
      return *(unsigned int *)(a1 + 128);
  }
  return 0xFFFFFFFFLL;
}


// --- Function: _ZL19getPixelColorRGBA16PtS_S_S_PKhmPK16LodePNGColorMode ---
__int64 __fastcall getPixelColorRGBA16(
        _WORD *a1,
        _WORD *a2,
        _WORD *a3,
        _WORD *a4,
        __int64 a5,
        __int64 a6,
        unsigned int *a7)
{
  __int64 result; // rax
  unsigned __int8 *v8; // r11
  int v9; // er9
  unsigned __int8 *v10; // r11
  __int16 v11; // ax

  result = *a7;
  switch ( (_DWORD)result )
  {
    case 0:
      v8 = (unsigned __int8 *)(a5 + 2 * a6);
      v9 = v8[1];
      result = v9 + (*v8 << 8);
      *a3 = v9 + (*v8 << 8);
      *a2 = result;
      *a1 = result;
      if ( a7[6] )
      {
        result = v8[1] + (*v8 << 8);
        if ( (_DWORD)result == a7[7] )
        {
LABEL_10:
          *a4 = 0;
          return result;
        }
      }
      goto LABEL_3;
    case 2:
      v10 = (unsigned __int8 *)(a5 + 6 * a6);
      *a1 = v10[1] + (*v10 << 8);
      *a2 = v10[3] + (v10[2] << 8);
      *a3 = v10[5] + (v10[4] << 8);
      result = a7[6];
      if ( (_DWORD)result )
      {
        result = v10[1] + (*v10 << 8);
        if ( (_DWORD)result == a7[7] )
        {
          result = v10[3] + (v10[2] << 8);
          if ( (_DWORD)result == a7[8] )
          {
            result = v10[5] + (v10[4] << 8);
            if ( (_DWORD)result == a7[9] )
              goto LABEL_10;
          }
        }
      }
LABEL_3:
      *a4 = -1;
      return result;
    case 4:
      v11 = *(unsigned __int8 *)(a5 + 4 * a6 + 1) + (*(unsigned __int8 *)(a5 + 4 * a6) << 8);
      *a3 = v11;
      *a2 = v11;
      *a1 = v11;
      result = *(unsigned __int8 *)(a5 + 4 * a6 + 3) + (*(unsigned __int8 *)(a5 + 4 * a6 + 2) << 8);
      *a4 = *(unsigned __int8 *)(a5 + 4 * a6 + 3) + (*(unsigned __int8 *)(a5 + 4 * a6 + 2) << 8);
      break;
    case 6:
      *a1 = *(unsigned __int8 *)(a5 + 8 * a6 + 1) + (*(unsigned __int8 *)(a5 + 8 * a6) << 8);
      *a2 = *(unsigned __int8 *)(a5 + 8 * a6 + 3) + (*(unsigned __int8 *)(a5 + 8 * a6 + 2) << 8);
      *a3 = *(unsigned __int8 *)(a5 + 8 * a6 + 5) + (*(unsigned __int8 *)(a5 + 8 * a6 + 4) << 8);
      result = *(unsigned __int8 *)(a5 + 8 * a6 + 7) + (*(unsigned __int8 *)(a5 + 8 * a6 + 6) << 8);
      *a4 = *(unsigned __int8 *)(a5 + 8 * a6 + 7) + (*(unsigned __int8 *)(a5 + 8 * a6 + 6) << 8);
      break;
  }
  return result;
}


// --- Function: _ZL19Adam7_getpassvaluesPjS_PmS0_S0_jjj ---
unsigned __int64 __fastcall Adam7_getpassvalues(
        unsigned int *a1,
        unsigned int *a2,
        unsigned __int64 *a3,
        unsigned __int64 *a4,
        unsigned __int64 *a5,
        int a6,
        unsigned int a7,
        unsigned int a8)
{
  int v10; // er15
  __int64 i; // rcx
  unsigned int v13; // edx
  unsigned int v14; // er9
  unsigned int v15; // esi
  __int64 v16; // rdx
  unsigned __int64 v17; // rsi
  unsigned int v18; // eax
  unsigned int v19; // er9
  unsigned int v20; // ecx
  unsigned __int64 result; // rax

  v10 = a6 - 1;
  for ( i = 0LL; i != 7; ++i )
  {
    while ( 1 )
    {
      v14 = *(_DWORD *)((char *)&ADAM7_DY + i * 4);
      a1[i] = (unsigned int)(v10 + *(_DWORD *)((char *)&ADAM7_DX + i * 4) - *(_DWORD *)((char *)&ADAM7_IX + i * 4))
            / *(_DWORD *)((char *)&ADAM7_DX + i * 4);
      v15 = a7 - 1 + v14 - *(_DWORD *)((char *)&ADAM7_IY + i * 4);
      a2[i] = v15 / v14;
      if ( a1[i] )
        break;
      a2[i] = 0;
      a1[i++] = 0;
      if ( i == 7 )
        goto LABEL_7;
    }
    a2[i] = v15 / v14;
    if ( v15 < v14 )
      v13 = 0;
    else
      v13 = a1[i];
    a1[i] = v13;
  }
LABEL_7:
  *a5 = 0LL;
  v16 = 0LL;
  v17 = 0LL;
  *a4 = 0LL;
  *a3 = 0LL;
  while ( 1 )
  {
    v18 = a2[v16];
    v19 = a8 * a1[v16];
    v20 = (v19 + 7) >> 3;
    if ( a1[v16] )
    {
      if ( v18 )
        v17 += v18 * (v20 + 1);
    }
    a3[v16 + 1] = v17;
    a4[v16 + 1] = a4[v16] + v18 * v20;
    result = a5[v16] + ((v19 * v18 + 7) >> 3);
    a5[++v16] = result;
    if ( v16 == 7 )
      break;
    v17 = a3[v16];
  }
  return result;
}


// --- Function: _ZL14readChunk_tRNSP16LodePNGColorModePKhm ---
__int64 __fastcall readChunk_tRNS(unsigned int *a1, unsigned __int8 *a2, unsigned __int64 a3)
{
  __int64 result; // rax
  int v4; // edx
  unsigned __int8 *v5; // rcx
  unsigned __int8 *v6; // rdx
  unsigned __int8 v7; // r9
  __int64 v8; // rsi

  result = *a1;
  if ( (_DWORD)result != 3 )
  {
    if ( !(_DWORD)result )
    {
      if ( a3 != 2 )
        return 30LL;
      a1[6] = 1;
      v4 = a2[1] + (*a2 << 8);
      a1[9] = v4;
      a1[8] = v4;
      a1[7] = v4;
      return result;
    }
    if ( (_DWORD)result != 2 )
      return 42LL;
    result = 41LL;
    if ( a3 != 6 )
      return result;
    a1[6] = 1;
    a1[7] = a2[1] + (*a2 << 8);
    a1[8] = a2[3] + (a2[2] << 8);
    a1[9] = a2[5] + (a2[4] << 8);
    return 0LL;
  }
  if ( *((_QWORD *)a1 + 2) < a3 )
    return 39LL;
  if ( !a3 )
    return 0LL;
  v5 = a2;
  v6 = &a2[a3];
  do
  {
    v7 = *v5;
    v8 = (unsigned int)result;
    ++v5;
    LODWORD(result) = result + 4;
    *(_BYTE *)(*((_QWORD *)a1 + 1) + v8) = v7;
  }
  while ( v6 != v5 );
  return 0LL;
}


// --- Function: _ZL14readChunk_bKGDP11LodePNGInfoPKhm ---
__int64 __fastcall readChunk_bKGD(__int64 a1, unsigned __int8 *a2, __int64 a3)
{
  __int64 result; // rax
  int v4; // eax
  int v5; // eax

  switch ( *(_DWORD *)(a1 + 16) )
  {
    case 0:
    case 4:
      result = 44LL;
      if ( a3 == 2 )
      {
        *(_DWORD *)(a1 + 56) = 1;
        v4 = a2[1] + (*a2 << 8);
        *(_DWORD *)(a1 + 68) = v4;
        *(_DWORD *)(a1 + 64) = v4;
        *(_DWORD *)(a1 + 60) = v4;
        goto LABEL_4;
      }
      break;
    case 2:
    case 6:
      result = 45LL;
      if ( a3 == 6 )
      {
        *(_DWORD *)(a1 + 56) = 1;
        *(_DWORD *)(a1 + 60) = a2[1] + (*a2 << 8);
        *(_DWORD *)(a1 + 64) = a2[3] + (a2[2] << 8);
        *(_DWORD *)(a1 + 68) = a2[5] + (a2[4] << 8);
        result = 0LL;
      }
      break;
    case 3:
      result = 43LL;
      if ( a3 == 1 )
      {
        result = 103LL;
        if ( (unsigned __int64)*a2 < *(_QWORD *)(a1 + 32) )
        {
          *(_DWORD *)(a1 + 56) = 1;
          v5 = *a2;
          *(_DWORD *)(a1 + 68) = v5;
          *(_DWORD *)(a1 + 64) = v5;
          *(_DWORD *)(a1 + 60) = v5;
          result = 0LL;
        }
      }
      break;
    default:
LABEL_4:
      result = 0LL;
      break;
  }
  return result;
}


// --- Function: _ZL14readChunk_sBITP11LodePNGInfoPKhm ---
__int64 __fastcall readChunk_sBIT(unsigned int *a1, unsigned __int8 *a2, __int64 a3)
{
  __int64 result; // rax
  unsigned int v4; // ecx
  unsigned int v5; // edx
  unsigned int v6; // edx
  unsigned int v7; // eax
  unsigned int v8; // edx
  unsigned int v9; // er8
  unsigned int v10; // eax
  unsigned int v11; // edx
  unsigned int v12; // eax
  unsigned int v13; // eax
  unsigned int v14; // edx
  unsigned int v15; // er8
  unsigned int v16; // er9

  result = a1[4];
  if ( (_DWORD)result == 3 )
  {
    v4 = 8;
    goto LABEL_8;
  }
  v4 = a1[5];
  if ( !(_DWORD)result )
  {
    if ( a3 == 1 )
    {
      v5 = *a2;
      if ( (_BYTE)v5 && v4 >= v5 )
      {
        a1[88] = 1;
        v6 = *a2;
        a1[91] = v6;
        a1[90] = v6;
        a1[89] = v6;
        return result;
      }
      return 115LL;
    }
    return 114LL;
  }
  if ( (unsigned int)(result - 2) <= 1 )
  {
LABEL_8:
    if ( a3 != 3 )
      return 114LL;
    v7 = *a2;
    if ( (_BYTE)v7 )
    {
      v8 = a2[1];
      if ( (_BYTE)v8 )
      {
        v9 = a2[2];
        if ( v7 < v8 )
          v7 = a2[1];
        if ( (_BYTE)v9 != 0 && v4 >= v7 && v4 >= v9 )
        {
          a1[88] = 1;
          a1[89] = *a2;
          a1[90] = a2[1];
          a1[91] = a2[2];
          return 0LL;
        }
      }
    }
    return 115LL;
  }
  if ( (_DWORD)result == 4 )
  {
    if ( a3 != 2 )
      return 114LL;
    v10 = *a2;
    if ( (_BYTE)v10 )
    {
      v11 = a2[1];
      if ( v10 < v11 )
        v10 = a2[1];
      if ( v4 >= v10 && (_BYTE)v11 )
      {
        a1[88] = 1;
        v12 = *a2;
        a1[91] = v12;
        a1[90] = v12;
        a1[89] = v12;
        a1[92] = a2[1];
        return 0LL;
      }
    }
    return 115LL;
  }
  if ( (_DWORD)result == 6 )
  {
    if ( a3 != 4 )
      return 114LL;
    v13 = *a2;
    if ( (_BYTE)v13 )
    {
      v14 = a2[1];
      if ( (_BYTE)v14 )
      {
        v15 = a2[2];
        if ( (_BYTE)v15 )
        {
          v16 = a2[3];
          if ( v13 < v14 )
            v13 = a2[1];
          if ( v4 >= v15 && (_BYTE)v16 != 0 && v4 >= v13 && v4 >= v16 )
          {
            a1[88] = 1;
            a1[89] = *a2;
            a1[90] = a2[1];
            a1[91] = a2[2];
            a1[92] = a2[3];
            return 0LL;
          }
        }
      }
    }
    return 115LL;
  }
  return 0LL;
}


// --- Function: _ZL16lodepng_filesizeP8_IO_FILE ---
__int64 __fastcall lodepng_filesize(_IO_FILE *stream)
{
  __int64 v1; // rbx
  bool v2; // zf
  __int64 result; // rax

  if ( fseek(stream, 0LL, 2) )
    return -1LL;
  v1 = ftell(stream);
  if ( v1 == 0x7FFFFFFFFFFFFFFFLL )
    return -1LL;
  v2 = fseek(stream, 0LL, 0) == 0;
  result = -1LL;
  if ( v2 )
    return v1;
  return result;
}


// --- Function: _ZL14color_tree_addP9ColorTreehhhhj ---
__int64 __fastcall color_tree_add(
        __int64 a1,
        unsigned __int8 a2,
        unsigned __int8 a3,
        unsigned __int8 a4,
        int a5,
        int a6)
{
  int v6; // er10
  int v7; // esi
  int v8; // edx
  int v9; // ecx
  __int64 *v10; // r11
  _DWORD *v12; // rax
  int v13; // [rsp+0h] [rbp-28h]
  int v14; // [rsp+8h] [rbp-20h]
  int v15; // [rsp+Ch] [rbp-1Ch]
  __int64 *v16; // [rsp+10h] [rbp-18h]
  int v17; // [rsp+18h] [rbp-10h]
  int v18; // [rsp+1Ch] [rbp-Ch]

  v6 = a2;
  v7 = a3;
  a5 = (unsigned __int8)a5;
  v8 = a4;
  v9 = 0;
  while ( 1 )
  {
    v10 = (__int64 *)(a1
                    + 8LL * (((a5 >> v9) & 1) + 2 * (((v8 >> v9) & 1) + 2 * (((v7 >> v9) & 1) + 2 * ((v6 >> v9) & 1u)))));
    a1 = *v10;
    if ( !*v10 )
      break;
LABEL_3:
    if ( ++v9 == 8 )
    {
      *(_DWORD *)(a1 + 128) = a6;
      return 0LL;
    }
  }
  v16 = v10;
  v18 = a6;
  v17 = v9;
  v15 = a5;
  v14 = v8;
  v13 = v6;
  v12 = malloc(0x88uLL);
  *v16 = (__int64)v12;
  if ( v12 )
  {
    a6 = v18;
    v9 = v17;
    v12[32] = -1;
    *(_OWORD *)v12 = 0LL;
    a5 = v15;
    v8 = v14;
    *((_OWORD *)v12 + 1) = 0LL;
    v6 = v13;
    *((_OWORD *)v12 + 2) = 0LL;
    *((_OWORD *)v12 + 3) = 0LL;
    *((_OWORD *)v12 + 4) = 0LL;
    *((_OWORD *)v12 + 5) = 0LL;
    *((_OWORD *)v12 + 6) = 0LL;
    *((_OWORD *)v12 + 7) = 0LL;
    a1 = *v16;
    goto LABEL_3;
  }
  return 83LL;
}


// --- Function: _ZL28HuffmanTree_makeFromLengths2P11HuffmanTree ---
__int64 __fastcall HuffmanTree_makeFromLengths2(__int64 a1)
{
  __int64 v2; // rbx
  _DWORD *v3; // rax
  unsigned int v4; // ecx
  _DWORD *v5; // r12
  __int64 v6; // r15
  void *v7; // r13
  void *v8; // rax
  void *v9; // r14
  unsigned int v10; // ecx
  __int64 v11; // r8
  int v12; // er9
  unsigned int *v13; // rsi
  unsigned int *v14; // rax
  unsigned int *v15; // rdx
  unsigned int v16; // edx
  __int64 v17; // rsi
  __int64 v18; // rdi
  unsigned __int64 v19; // rax
  __int64 v20; // rdx
  int v21; // edi
  _DWORD *v22; // r14
  __int64 v23; // r11
  __int64 v24; // rdi
  unsigned int v25; // er10
  __int64 v26; // rsi
  int i; // edx
  int v28; // eax
  char v29; // cl
  unsigned int v30; // eax
  _DWORD *v31; // rax
  size_t v32; // rbx
  _BYTE *v33; // rax
  _BYTE *v34; // r12
  void *v35; // rax
  __int64 j; // rax
  __int64 v37; // rdx
  __int64 k; // rax
  unsigned int v39; // ecx
  unsigned __int64 v40; // r9
  unsigned __int64 v41; // r8
  unsigned int v42; // esi
  unsigned int v43; // edi
  int m; // edx
  int v45; // eax
  char v46; // cl
  int v47; // edx
  __int64 v48; // rax
  _BYTE *v49; // rcx
  __int64 v51; // rdx
  __int64 v52; // rax
  unsigned int v53; // ecx
  unsigned int v54; // edi
  int v55; // er12
  __int64 v56; // rax
  int v57; // eax
  int v58; // edx
  __int64 v59; // rdx
  _BYTE *v60; // rax
  _BYTE *v61; // rbx
  unsigned __int64 v62; // rax
  _BYTE *v63; // rdx
  unsigned int v64; // [rsp+8h] [rbp-40h]
  int v65; // [rsp+8h] [rbp-40h]
  int v66; // [rsp+Ch] [rbp-3Ch]
  unsigned int v67; // [rsp+Ch] [rbp-3Ch]

  v2 = *(unsigned int *)(a1 + 20);
  v66 = *(_DWORD *)(a1 + 20);
  v3 = malloc(4 * v2);
  v4 = *(_DWORD *)(a1 + 16);
  *(_QWORD *)a1 = v3;
  v5 = v3;
  v6 = v4 + 1;
  v64 = v4;
  v7 = malloc(4 * v6);
  v8 = malloc(4 * v6);
  v9 = v8;
  if ( !v5 || !v7 || !v8 )
  {
    free(v7);
    free(v9);
    return 83LL;
  }
  v10 = v64;
  v11 = 4 * v2;
  v12 = v66;
  if ( v64 != -1 )
  {
    v67 = v64;
    v65 = v12;
    memset(v8, 0, 4 * v6);
    memset(v7, 0, 4 * v6);
    v12 = v65;
    v11 = 4 * v2;
    v10 = v67;
    if ( !v65 )
    {
      if ( !v67 )
        goto LABEL_66;
      goto LABEL_10;
    }
    goto LABEL_6;
  }
  if ( v66 )
  {
LABEL_6:
    v13 = *(unsigned int **)(a1 + 8);
    v14 = v13 + 1;
    v15 = v13;
    while ( 1 )
    {
      ++*((_DWORD *)v7 + *v15);
      v15 = v14;
      if ( &v13[v12 - 1 + 1] == v14 )
        break;
      ++v14;
    }
    if ( !v10 )
    {
LABEL_14:
      v19 = 0LL;
      do
      {
        v20 = v13[v19 / 4];
        if ( (_DWORD)v20 )
        {
          v21 = *((_DWORD *)v9 + v20);
          v5[v19 / 4] = v21;
          *((_DWORD *)v9 + v20) = v21 + 1;
          v5[v19 / 4] = v21 & ~(-1 << v13[v19 / 4]);
        }
        v19 += 4LL;
      }
      while ( v11 != v19 );
      free(v7);
      free(v9);
      v22 = calloc(0x800uLL, 1uLL);
      if ( !v22 )
        return 83LL;
      v23 = *(_QWORD *)(a1 + 8);
      v24 = 0LL;
      do
      {
        while ( 1 )
        {
          v25 = *(_DWORD *)(v23 + 4 * v24);
          if ( v25 > 9 )
            break;
          if ( v2 == ++v24 )
            goto LABEL_27;
        }
        LODWORD(v26) = 0;
        for ( i = 0; i != 9; ++i )
        {
          v28 = v5[v24] >> (v25 - 9) >> (8 - i);
          v29 = i;
          v26 = ((v28 & 1) << v29) | (unsigned int)v26;
        }
        v30 = v22[v26];
        if ( v30 < v25 )
          v30 = *(_DWORD *)(v23 + 4 * v24);
        ++v24;
        v22[v26] = v30;
      }
      while ( v2 != v24 );
      goto LABEL_27;
    }
  }
LABEL_10:
  v16 = 1;
  do
  {
    v17 = v16 - 1;
    v18 = v16++;
    *((_DWORD *)v9 + v18) = 2 * (*((_DWORD *)v9 + v17) + *((_DWORD *)v7 + v17));
  }
  while ( v10 >= v16 );
  if ( v12 )
  {
    v13 = *(unsigned int **)(a1 + 8);
    goto LABEL_14;
  }
LABEL_66:
  free(v7);
  free(v9);
  v22 = calloc(0x800uLL, 1uLL);
  if ( !v22 )
    return 83LL;
LABEL_27:
  v31 = v22;
  v32 = 512LL;
  do
  {
    if ( *v31 >= 0xAu )
      v32 += 1LL << ((unsigned __int8)*v31 - 9);
    ++v31;
  }
  while ( v22 + 512 != v31 );
  v33 = malloc(v32);
  *(_QWORD *)(a1 + 24) = v33;
  v34 = v33;
  v35 = malloc(2 * v32);
  *(_QWORD *)(a1 + 32) = v35;
  if ( !v34 || !v35 )
  {
    free(v22);
    return 83LL;
  }
  if ( v32 )
  {
    *v34 = 16;
    if ( v32 != 1 )
    {
      for ( j = 1LL; j != v32; ++j )
        *(_BYTE *)(*(_QWORD *)(a1 + 24) + j) = 16;
    }
  }
  v37 = 512LL;
  for ( k = 0LL; k != 512; ++k )
  {
    v39 = v22[k];
    if ( v39 > 9 )
    {
      *(_BYTE *)(*(_QWORD *)(a1 + 24) + k) = v39;
      *(_WORD *)(*(_QWORD *)(a1 + 32) + 2 * k) = v37;
      v37 += 1LL << ((unsigned __int8)v39 - 9);
    }
  }
  free(v22);
  if ( !*(_DWORD *)(a1 + 20) )
    goto LABEL_70;
  v40 = 0LL;
  v41 = 0LL;
  do
  {
    while ( 1 )
    {
      v42 = *(_DWORD *)(*(_QWORD *)(a1 + 8) + 4 * v41);
      if ( v42 )
      {
        v43 = 0;
        for ( m = 0; m != v42; ++m )
        {
          v45 = *(_DWORD *)(*(_QWORD *)a1 + 4 * v41) >> (v42 - 1 - m);
          v46 = m;
          v43 |= (v45 & 1) << v46;
        }
        ++v40;
        if ( v42 <= 9 )
        {
          v47 = 0;
          while ( 1 )
          {
            v48 = v43 | (v47 << v42);
            v49 = (_BYTE *)(v48 + *(_QWORD *)(a1 + 24));
            if ( *v49 != 16 )
              return 55LL;
            *v49 = v42;
            ++v47;
            *(_WORD *)(*(_QWORD *)(a1 + 32) + 2 * v48) = v41;
            if ( 1 << (9 - v42) == v47 )
              goto LABEL_43;
          }
        }
        v51 = *(_QWORD *)(a1 + 24);
        v52 = v43 & 0x1FF;
        v53 = *(unsigned __int8 *)(v51 + v52);
        if ( v53 < v42 )
          return 55LL;
        v54 = v43 >> 9;
        v55 = *(unsigned __int16 *)(*(_QWORD *)(a1 + 32) + 2 * v52);
        v56 = v55 + v54;
        *(_BYTE *)(v51 + v56) = v42;
        *(_WORD *)(*(_QWORD *)(a1 + 32) + 2 * v56) = v41;
        if ( v42 != v53 )
          break;
      }
LABEL_43:
      if ( ++v41 >= *(unsigned int *)(a1 + 20) )
        goto LABEL_59;
    }
    v57 = 1;
    do
    {
      v58 = v57++;
      v59 = v55 + (v54 | (v58 << (v42 - 9)));
      *(_BYTE *)(*(_QWORD *)(a1 + 24) + v59) = v42;
      *(_WORD *)(*(_QWORD *)(a1 + 32) + 2 * v59) = v41;
    }
    while ( 1 << (v53 - v42) != v57 );
    ++v41;
  }
  while ( v41 < *(unsigned int *)(a1 + 20) );
LABEL_59:
  if ( v40 > 1 )
  {
    if ( v32 )
    {
      v60 = *(_BYTE **)(a1 + 24);
      v61 = &v60[v32];
      while ( *v60 != 16 )
      {
        if ( v61 == ++v60 )
          return 0LL;
      }
      return 55LL;
    }
  }
  else
  {
LABEL_70:
    v62 = 0LL;
    if ( v32 )
    {
      do
      {
        v63 = (_BYTE *)(v62 + *(_QWORD *)(a1 + 24));
        if ( *v63 == 16 )
        {
          *v63 = v62 < 0x200 ? 1 : 10;
          *(_WORD *)(*(_QWORD *)(a1 + 32) + 2 * v62) = -1;
        }
        ++v62;
      }
      while ( v32 != v62 );
    }
  }
  return 0LL;
}


// --- Function: _ZL19LodePNGText_cleanupP11LodePNGInfo ---
void __fastcall LodePNGText_cleanup(__int64 a1)
{
  __int64 v1; // rbp
  __int64 v2; // rbx
  void **v3; // r13
  void **v4; // rbx

  if ( *(_QWORD *)(a1 + 72) )
  {
    v1 = 0LL;
    do
    {
      v2 = 8 * v1++;
      v3 = (void **)(v2 + *(_QWORD *)(a1 + 80));
      free(*v3);
      v4 = (void **)(*(_QWORD *)(a1 + 88) + v2);
      *v3 = 0LL;
      free(*v4);
      *v4 = 0LL;
    }
    while ( *(_QWORD *)(a1 + 72) != v1 );
  }
  free(*(void **)(a1 + 80));
  free(*(void **)(a1 + 88));
}


// --- Function: _ZL20LodePNGIText_cleanupP11LodePNGInfo ---
void __fastcall LodePNGIText_cleanup(__int64 a1)
{
  __int64 v1; // r12
  __int64 v2; // rbx
  void **v3; // r13
  void **v4; // r13
  void **v5; // r13
  void **v6; // rbx

  if ( *(_QWORD *)(a1 + 96) )
  {
    v1 = 0LL;
    do
    {
      v2 = 8 * v1++;
      v3 = (void **)(v2 + *(_QWORD *)(a1 + 104));
      free(*v3);
      *v3 = 0LL;
      v4 = (void **)(v2 + *(_QWORD *)(a1 + 112));
      free(*v4);
      *v4 = 0LL;
      v5 = (void **)(v2 + *(_QWORD *)(a1 + 120));
      free(*v5);
      v6 = (void **)(*(_QWORD *)(a1 + 128) + v2);
      *v5 = 0LL;
      free(*v6);
      *v6 = 0LL;
    }
    while ( *(_QWORD *)(a1 + 96) != v1 );
  }
  free(*(void **)(a1 + 104));
  free(*(void **)(a1 + 112));
  free(*(void **)(a1 + 120));
  free(*(void **)(a1 + 128));
}


// --- Function: _ZL24lodepng_color_mode_equalPK16LodePNGColorModeS1_ ---
__int64 __fastcall lodepng_color_mode_equal(__int64 a1, __int64 a2)
{
  int v3; // eax
  __int64 v4; // rdx
  __int64 v5; // rdx
  __int64 v6; // rdi
  __int64 v7; // rax

  if ( *(_DWORD *)a1 != *(_DWORD *)a2 )
    return 0LL;
  if ( *(_DWORD *)(a1 + 4) != *(_DWORD *)(a2 + 4) )
    return 0LL;
  v3 = *(_DWORD *)(a1 + 24);
  if ( v3 != *(_DWORD *)(a2 + 24)
    || v3
    && (*(_DWORD *)(a1 + 28) != *(_DWORD *)(a2 + 28)
     || *(_DWORD *)(a1 + 32) != *(_DWORD *)(a2 + 32)
     || *(_DWORD *)(a1 + 36) != *(_DWORD *)(a2 + 36)) )
  {
    return 0LL;
  }
  v4 = *(_QWORD *)(a1 + 16);
  if ( v4 != *(_QWORD *)(a2 + 16) )
    return 0LL;
  v5 = 4 * v4;
  if ( v5 )
  {
    v6 = *(_QWORD *)(a1 + 8);
    v7 = 0LL;
    while ( *(_BYTE *)(v6 + v7) == *(_BYTE *)(*(_QWORD *)(a2 + 8) + v7) )
    {
      if ( v5 == ++v7 )
        return 1LL;
    }
    return 0LL;
  }
  return 1LL;
}


// --- Function: _ZL14readChunk_pHYsP11LodePNGInfoPKhm.part.0 ---
__int64 __fastcall readChunk_pHYs(_DWORD *a1, unsigned __int8 *a2)
{
  a1[46] = 1;
  a1[47] = a2[3] + ((a2[2] + ((a2[1] + (*a2 << 8)) << 8)) << 8);
  a1[48] = a2[7] + ((a2[6] + ((a2[5] + (a2[4] << 8)) << 8)) << 8);
  a1[49] = a2[8];
  return 0LL;
}


// --- Function: _ZL14readChunk_cHRMP11LodePNGInfoPKhm.part.0 ---
__int64 __fastcall readChunk_cHRM(_DWORD *a1, unsigned __int8 *a2)
{
  a1[52] = 1;
  a1[53] = a2[3] + ((a2[2] + ((a2[1] + (*a2 << 8)) << 8)) << 8);
  a1[54] = a2[7] + ((a2[6] + ((a2[5] + (a2[4] << 8)) << 8)) << 8);
  a1[55] = a2[11] + ((a2[10] + ((a2[9] + (a2[8] << 8)) << 8)) << 8);
  a1[56] = a2[15] + ((a2[14] + ((a2[13] + (a2[12] << 8)) << 8)) << 8);
  a1[57] = a2[19] + ((a2[18] + ((a2[17] + (a2[16] << 8)) << 8)) << 8);
  a1[58] = a2[23] + ((a2[22] + ((a2[21] + (a2[20] << 8)) << 8)) << 8);
  a1[59] = a2[27] + ((a2[26] + ((a2[25] + (a2[24] << 8)) << 8)) << 8);
  a1[60] = a2[31] + ((a2[30] + ((a2[29] + (a2[28] << 8)) << 8)) << 8);
  return 0LL;
}


// --- Function: _ZL14readChunk_mDCVP11LodePNGInfoPKhm.part.0 ---
__int64 __fastcall readChunk_mDCV(_DWORD *a1, unsigned __int8 *a2)
{
  a1[74] = 1;
  a1[75] = a2[1] + (*a2 << 8);
  a1[76] = a2[3] + (a2[2] << 8);
  a1[77] = a2[5] + (a2[4] << 8);
  a1[78] = a2[7] + (a2[6] << 8);
  a1[79] = a2[9] + (a2[8] << 8);
  a1[80] = a2[11] + (a2[10] << 8);
  a1[81] = a2[13] + (a2[12] << 8);
  a1[82] = a2[15] + (a2[14] << 8);
  a1[83] = a2[19] + ((a2[18] + ((a2[17] + (a2[16] << 8)) << 8)) << 8);
  a1[84] = a2[23] + ((a2[22] + ((a2[21] + (a2[20] << 8)) << 8)) << 8);
  return 0LL;
}


// --- Function: _ZL14readChunk_cLLIP11LodePNGInfoPKhm.part.0 ---
__int64 __fastcall readChunk_cLLI(_DWORD *a1, unsigned __int8 *a2)
{
  a1[85] = 1;
  a1[86] = a2[3] + ((a2[2] + ((a2[1] + (*a2 << 8)) << 8)) << 8);
  a1[87] = a2[7] + ((a2[6] + ((a2[5] + (a2[4] << 8)) << 8)) << 8);
  return 0LL;
}


// --- Function: _ZL32lodepng_color_mode_alloc_paletteP16LodePNGColorMode ---
Elf64_Sym *__fastcall lodepng_color_mode_alloc_palette(__int64 a1)
{
  Elf64_Sym *result; // rax
  __int64 v2; // rdx

  result = *(Elf64_Sym **)(a1 + 8);
  v2 = a1;
  if ( result || (result = (Elf64_Sym *)malloc(0x400uLL), v2 = a1, (*(_QWORD *)(a1 + 8) = result) != 0LL) )
  {
    LOBYTE(result->st_name) = 0;
    *(_BYTE *)(*(_QWORD *)(v2 + 8) + 1LL) = 0;
    *(_BYTE *)(*(_QWORD *)(v2 + 8) + 2LL) = 0;
    *(_BYTE *)(*(_QWORD *)(v2 + 8) + 3LL) = -1;
    result = (Elf64_Sym *)&byte_4;
    do
    {
      *((_BYTE *)&result->st_name + *(_QWORD *)(v2 + 8)) = 0;
      *((_BYTE *)&result->st_name + *(_QWORD *)(v2 + 8) + 1) = 0;
      *((_BYTE *)&result->st_name + *(_QWORD *)(v2 + 8) + 2) = 0;
      *((_BYTE *)&result->st_name + *(_QWORD *)(v2 + 8) + 3) = -1;
      result = (Elf64_Sym *)((char *)result + 4);
    }
    while ( result != &stru_400 );
  }
  return result;
}


// --- Function: _ZL14readChunk_PLTEP16LodePNGColorModePKhm ---
__int64 __fastcall readChunk_PLTE(__int64 a1, _BYTE *a2, unsigned __int64 a3)
{
  __int64 result; // rax
  unsigned __int64 v4; // rdx
  _BYTE *v6; // rax
  __int64 v7; // rdx
  unsigned int v8; // eax
  int v9; // edx
  __int64 v10; // rcx
  int v11; // esi
  __int64 v12; // rsi

  result = 38LL;
  v4 = a3 / 3;
  *(_QWORD *)(a1 + 16) = v4;
  if ( v4 - 1 <= 0xFF )
  {
    lodepng_color_mode_alloc_palette(a1);
    v6 = *(_BYTE **)(a1 + 8);
    v7 = *(_QWORD *)(a1 + 16);
    if ( v6 )
    {
      if ( v7 )
      {
        *v6 = *a2;
        *(_BYTE *)(*(_QWORD *)(a1 + 8) + 1LL) = a2[1];
        *(_BYTE *)(*(_QWORD *)(a1 + 8) + 2LL) = a2[2];
        *(_BYTE *)(*(_QWORD *)(a1 + 8) + 3LL) = -1;
        if ( *(_QWORD *)(a1 + 16) != 1LL )
        {
          v8 = 4;
          v9 = 0;
          LODWORD(v10) = 1;
          do
          {
            v11 = v9;
            v9 += 3;
            *(_BYTE *)(*(_QWORD *)(a1 + 8) + v8) = a2[v9];
            *(_BYTE *)(*(_QWORD *)(a1 + 8) + v8 + 1) = a2[v11 + 4];
            *(_BYTE *)(*(_QWORD *)(a1 + 8) + v8 + 2) = a2[v11 + 5];
            v12 = v8 + 3;
            v8 += 4;
            *(_BYTE *)(*(_QWORD *)(a1 + 8) + v12) = -1;
            v10 = (unsigned int)(v10 + 1);
          }
          while ( v10 != *(_QWORD *)(a1 + 16) );
        }
      }
    }
    else if ( v7 )
    {
      *(_QWORD *)(a1 + 16) = 0LL;
      return 83LL;
    }
    return 0LL;
  }
  return result;
}


// --- Function: _ZL19huffmanDecodeSymbolP16LodePNGBitReaderPK11HuffmanTree.isra.0 ---
__int64 __fastcall huffmanDecodeSymbol(__int64 a1, __int64 a2, __int64 a3)
{
  unsigned int v5; // edx
  __int64 v6; // r9
  __int64 v7; // rax
  __int64 v8; // rcx
  unsigned __int16 v9; // r11
  unsigned int v10; // edx
  __int64 v11; // rcx
  __int64 result; // rax
  unsigned int v13; // edx
  __int64 v14; // r9
  __int64 v15; // rax
  __int64 v16; // rcx

  v5 = *(_DWORD *)(a1 + 32);
  v6 = *(_QWORD *)(a1 + 24);
  v7 = v5 & 0x1FF;
  v8 = *(unsigned __int8 *)(a2 + v7);
  v9 = *(_WORD *)(a3 + 2 * v7);
  if ( (unsigned __int8)v8 > 9u )
  {
    v13 = v5 >> 9;
    v14 = v6 + 9;
    *(_DWORD *)(a1 + 32) = v13;
    *(_QWORD *)(a1 + 24) = v14;
    v15 = (unsigned __int16)(v9 + (v13 & ~(unsigned __int16)(-1 << (v8 - 9))));
    v16 = (unsigned int)*(unsigned __int8 *)(a2 + v15) - 9;
    result = *(unsigned __int16 *)(a3 + 2 * v15);
    v10 = v13 >> v16;
    v11 = v14 + v16;
  }
  else
  {
    v10 = v5 >> v8;
    v11 = v6 + v8;
    result = v9;
  }
  *(_DWORD *)(a1 + 32) = v10;
  *(_QWORD *)(a1 + 24) = v11;
  return result;
}


// --- Function: _ZNSt6vectorIhSaIhEE15_M_range_insertIPhEEvN9__gnu_cxx17__normal_iteratorIS3_S1_EET_S7_St20forward_iterator_tag.isra.0 ---
void __fastcall std::vector<unsigned char>::_M_range_insert<unsigned char *>(
        __int64 a1,
        _BYTE *a2,
        _BYTE *a3,
        _BYTE *a4)
{
  size_t v7; // rbp
  __int64 v8; // r15
  _BYTE *v9; // rbx
  signed __int64 v10; // r15
  _BYTE *v11; // rdx
  _BYTE *v12; // rdi
  bool v13; // zf
  size_t v14; // r9
  char *v15; // rax
  unsigned __int64 v16; // rsi
  unsigned __int64 v17; // rax
  char *v18; // rax
  size_t v19; // r9
  char *v20; // rcx
  _BYTE *v21; // rax
  _BYTE *v22; // rsi
  char *v23; // rax
  char *v24; // rcx
  void *v25; // r8
  char *v26; // rbp
  char *v27; // rdi
  _BYTE *v28; // rsi
  signed __int64 v29; // rdx
  size_t v30; // rbp
  __int64 v31; // rbx
  __int64 v32; // rax
  char *v33; // rax
  unsigned __int64 v34; // [rsp+0h] [rbp-58h]
  char *src; // [rsp+8h] [rbp-50h]
  char *srca; // [rsp+8h] [rbp-50h]
  void *srcc; // [rsp+8h] [rbp-50h]
  char *srcd; // [rsp+8h] [rbp-50h]
  _BYTE *srcb; // [rsp+8h] [rbp-50h]
  size_t n; // [rsp+10h] [rbp-48h]
  size_t nb; // [rsp+10h] [rbp-48h]
  size_t na; // [rsp+10h] [rbp-48h]
  char *v43; // [rsp+18h] [rbp-40h]

  if ( a3 == a4 )
    return;
  v7 = a4 - a3;
  v8 = *(_QWORD *)(a1 + 16);
  v9 = *(_BYTE **)(a1 + 8);
  if ( v8 - (__int64)v9 < (unsigned __int64)(a4 - a3) )
  {
    v14 = (size_t)&v9[-*(_QWORD *)a1];
    if ( 0x7FFFFFFFFFFFFFFFLL - v14 < v7 )
      std::vector<unsigned char>::_M_range_insert<unsigned char *>();
    v15 = &v9[-*(_QWORD *)a1];
    n = *(_QWORD *)a1;
    if ( v7 >= v14 )
      v15 = (char *)(a4 - a3);
    src = &v9[-*(_QWORD *)a1];
    v16 = (unsigned __int64)&v15[v14];
    v17 = 0x7FFFFFFFFFFFFFFFLL;
    if ( v16 <= 0x7FFFFFFFFFFFFFFFLL )
      v17 = v16;
    v34 = v17;
    v18 = (char *)operator new(v17);
    v19 = (size_t)src;
    v20 = v18;
    if ( a2 == (_BYTE *)n )
    {
      srcb = (_BYTE *)n;
      na = v19;
      v33 = (char *)memcpy(v18, a3, v7);
      v25 = srcb;
      v24 = v33;
      v26 = &v33[v7];
      if ( srcb != v9 )
      {
        v43 = v33;
        memcpy(v26, srcb, na);
        v24 = v43;
        v25 = srcb;
        v26 += na;
      }
      if ( !v25 )
        goto LABEL_21;
    }
    else
    {
      v21 = 0LL;
      v22 = &a2[-n];
      do
      {
        v21[(_QWORD)v20] = v21[n];
        ++v21;
      }
      while ( v22 != v21 );
      srca = v20;
      v23 = (char *)memcpy(&v22[(_QWORD)v20], a3, v7);
      v24 = srca;
      v25 = (void *)n;
      v26 = &v23[v7];
      if ( a2 != v9 )
      {
        v27 = v26;
        nb = (size_t)srca;
        srcc = v25;
        v26 += v9 - a2;
        memcpy(v27, a2, v9 - a2);
        v25 = srcc;
        v24 = (char *)nb;
      }
    }
    srcd = v24;
    operator delete(v25, v8 - (_QWORD)v25);
    v24 = srcd;
LABEL_21:
    *(_QWORD *)a1 = v24;
    *(_QWORD *)(a1 + 8) = v26;
    *(_QWORD *)(a1 + 16) = &v24[v34];
    return;
  }
  v10 = v9 - a2;
  if ( v7 >= v9 - a2 )
  {
    v28 = &a3[v10];
    v29 = a4 - &a3[v10];
    if ( v29 > 0 )
      memcpy(*(void **)(a1 + 8), v28, v29);
    v30 = *(_QWORD *)(a1 + 8) + v7 - v10;
    *(_QWORD *)(a1 + 8) = v30;
    if ( a2 != v9 )
    {
      v31 = v9 - a2;
      v32 = 0LL;
      do
      {
        *(_BYTE *)(v30 + v32) = a2[v32];
        ++v32;
      }
      while ( v32 != v31 );
      v30 = *(_QWORD *)(a1 + 8);
    }
    *(_QWORD *)(a1 + 8) = v10 + v30;
    v13 = v10 == 1;
    if ( v10 > 1 )
      goto LABEL_9;
  }
  else
  {
    v10 = 0LL;
    v11 = &v9[a3 - a4];
    do
    {
      v9[v10] = v11[v10];
      ++v10;
    }
    while ( v7 != v10 );
    *(_QWORD *)(a1 + 8) += v7;
    v12 = &v9[a2 - v11];
    if ( v11 - a2 <= 1 )
    {
      if ( v11 - a2 == 1 )
        *v12 = *a2;
    }
    else
    {
      memmove(v12, a2, v11 - a2);
    }
    v13 = v7 == 1;
    if ( (__int64)v7 > 1 )
    {
LABEL_9:
      memmove(a2, a3, v10);
      return;
    }
  }
  if ( v13 )
    *a2 = *a3;
}


// --- Function: _ZL14addPaddingBitsPhPKhmmj ---
void __fastcall addPaddingBits(unsigned __int8 *a1, const unsigned __int8 *a2, __int64 a3, __int64 a4, int a5)
{
  int v6; // esi
  __int64 v8; // r13
  __int64 v9; // r14
  unsigned __int64 v10; // r9
  int v11; // er8
  unsigned __int64 v12; // rax
  int v13; // er10
  __int64 v14; // rdx
  char v15; // r15
  unsigned __int64 v16; // rsi
  int v17; // er11
  unsigned __int8 *v18; // rsi
  int v19; // ecx
  char v20; // r13
  unsigned __int8 v21; // cl
  unsigned __int8 v22; // r13
  unsigned __int64 v23; // rdx
  char v24; // cl
  unsigned __int64 v25; // r10
  int i; // eax
  __int64 v27; // [rsp+0h] [rbp-38h]

  if ( a5 )
  {
    v6 = a5;
    v8 = a3 - a4;
    if ( a4 )
    {
      v9 = 0LL;
      v10 = 0LL;
      v11 = 0;
LABEL_4:
      v12 = v10;
      v13 = v6;
      while ( 1 )
      {
        v27 = v8;
        v10 = a4 + v12;
        v14 = v9 - v12;
        v15 = v12 - v9;
        do
        {
          v16 = v12 + v14;
          v17 = a2[v12 >> 3];
          LOBYTE(v17) = _bittest(&v17, ~(_BYTE)v12++ & 7);
          v18 = &a1[v16 >> 3];
          v19 = 1 << ((v15 - v12) & 7);
          v20 = ~(_BYTE)v19;
          v21 = *v18 | v19;
          v22 = *v18 & v20;
          if ( !(_BYTE)v17 )
            v21 = v22;
          *v18 = v21;
        }
        while ( v12 != v10 );
        v8 = v27;
        v23 = a4 + v9;
        if ( v27 )
          break;
        if ( v13 == ++v11 )
          return;
        v9 += a4;
      }
      v6 = v13;
LABEL_11:
      while ( 1 )
      {
        v9 = v8 + v23;
        do
        {
          v24 = v23;
          v25 = v23++;
          a1[v25 >> 3] &= ~(1 << (~v24 & 7));
        }
        while ( v23 != v9 );
        if ( v6 == ++v11 )
          break;
        if ( a4 )
          goto LABEL_4;
      }
    }
    else
    {
      v23 = 0LL;
      v10 = 0LL;
      v11 = 0;
      if ( v8 )
        goto LABEL_11;
      for ( i = 1; v6 != i; i += 2 )
      {
        if ( v6 == i + 1 )
          break;
      }
    }
  }
}


// --- Function: _ZL17removePaddingBitsPhPKhmmj ---
void __fastcall removePaddingBits(unsigned __int8 *a1, const unsigned __int8 *a2, __int64 a3, __int64 a4, int a5)
{
  unsigned __int64 v9; // rdi
  __int64 v10; // r13
  int v11; // er14
  unsigned __int64 v12; // rax
  __int64 v13; // r10
  char v14; // r9
  unsigned __int64 v15; // rdx
  int v16; // er13
  unsigned __int8 *v17; // rdx
  int v18; // ecx
  char v19; // r14
  unsigned __int8 v20; // cl
  unsigned __int8 v21; // r14
  int i; // edx
  int v23; // [rsp+0h] [rbp-3Ch]
  __int64 v24; // [rsp+4h] [rbp-38h]

  if ( a5 )
  {
    if ( a3 )
    {
      v9 = 0LL;
      v10 = 0LL;
      v11 = 0;
      do
      {
        v23 = v11;
        v24 = v10;
        v12 = v9;
        v13 = v10 - v9;
        v14 = v9 - v10;
        do
        {
          v15 = v12 + v13;
          v16 = a2[v12 >> 3];
          LOBYTE(v16) = _bittest(&v16, ~(_BYTE)v12++ & 7);
          v17 = &a1[v15 >> 3];
          v18 = 1 << ((v14 - v12) & 7);
          v19 = ~(_BYTE)v18;
          v20 = *v17 | v18;
          v21 = *v17 & v19;
          if ( !(_BYTE)v16 )
            v20 = v21;
          *v17 = v20;
        }
        while ( a3 + v9 != v12 );
        v9 += a4;
        v11 = v23 + 1;
        v10 = a3 + v24;
      }
      while ( a5 != v23 + 1 );
    }
    else
    {
      for ( i = 0; i != a5; i += 2 )
      {
        if ( a5 == i + 1 )
          break;
      }
    }
  }
}


// --- Function: _ZL18uivector_push_backP8uivectorj ---
__int64 __fastcall uivector_push_back(__int64 a1, int a2)
{
  __int64 v2; // r8
  unsigned __int64 v3; // rax
  unsigned __int64 v4; // rcx
  _DWORD *v5; // rax
  _DWORD *v7; // rax
  size_t v8; // [rsp+0h] [rbp-30h]
  __int64 v9; // [rsp+10h] [rbp-20h]
  __int64 v10; // [rsp+18h] [rbp-18h]

  v2 = *(_QWORD *)(a1 + 8);
  v3 = *(_QWORD *)(a1 + 16);
  v4 = 4 * (v2 + 1);
  if ( v3 < v4 )
  {
    v10 = v2 + 1;
    v9 = *(_QWORD *)(a1 + 8);
    v8 = (v3 >> 1) + v4;
    v7 = realloc(*(void **)a1, v8);
    if ( v7 )
    {
      *(_QWORD *)a1 = v7;
      *(_QWORD *)(a1 + 16) = v8;
      *(_QWORD *)(a1 + 8) = v10;
      v7[v9] = a2;
      return 1LL;
    }
    else
    {
      return 0LL;
    }
  }
  else
  {
    v5 = *(_DWORD **)a1;
    *(_QWORD *)(a1 + 8) = v2 + 1;
    v5[v2] = a2;
    return 1LL;
  }
}


// --- Function: _ZL12alloc_stringPKc ---
void *__fastcall alloc_string(const char *src)
{
  const char *v1; // rdx
  char *v2; // rax
  void *v3; // rcx
  char *v4; // rbp
  void *v6; // rax
  size_t n; // [rsp+8h] [rbp-20h]

  if ( !*src )
  {
    v6 = malloc(1uLL);
    v3 = v6;
    if ( !v6 )
      return v3;
    v4 = (char *)v6;
    goto LABEL_7;
  }
  v1 = src;
  do
    ++v1;
  while ( *v1 );
  n = v1 - src;
  v2 = (char *)malloc(v1 - src + 1);
  v3 = v2;
  if ( v2 )
  {
    v4 = &v2[n];
    if ( n )
      v3 = memcpy(v2, src, n);
LABEL_7:
    *v4 = 0;
  }
  return v3;
}


// --- Function: _ZL23lodepng_add_itext_sizedP11LodePNGInfoPKcS2_S2_S2_m ---
__int64 __fastcall lodepng_add_itext_sized(
        __int64 a1,
        const char *a2,
        const char *a3,
        const char *a4,
        const void *a5,
        size_t a6)
{
  void *v8; // r12
  void *v9; // r13
  void *v10; // rbx
  void *v11; // rax
  __int64 v12; // rbx
  __int64 v13; // r12
  __int64 v14; // rax
  void *v15; // rax
  __int64 v16; // r14
  void *v17; // rax
  __int64 v18; // r13
  _QWORD *v19; // r13
  void *v20; // rax
  _QWORD *v21; // rbx
  _BYTE *v22; // rax
  _BYTE *v23; // rcx

  v8 = realloc(*(void **)(a1 + 104), 8LL * *(_QWORD *)(a1 + 96) + 8);
  v9 = realloc(*(void **)(a1 + 112), 8LL * *(_QWORD *)(a1 + 96) + 8);
  v10 = realloc(*(void **)(a1 + 120), 8LL * *(_QWORD *)(a1 + 96) + 8);
  v11 = realloc(*(void **)(a1 + 128), 8LL * *(_QWORD *)(a1 + 96) + 8);
  if ( v8 )
    *(_QWORD *)(a1 + 104) = v8;
  if ( !v9 )
  {
    if ( v10 )
    {
      *(_QWORD *)(a1 + 120) = v10;
      if ( !v11 )
        return 83LL;
    }
    else if ( !v11 )
    {
      return 83LL;
    }
    *(_QWORD *)(a1 + 128) = v11;
    return 83LL;
  }
  *(_QWORD *)(a1 + 112) = v9;
  if ( v10 )
    *(_QWORD *)(a1 + 120) = v10;
  if ( !v11 )
    return 83LL;
  *(_QWORD *)(a1 + 128) = v11;
  if ( !v8 || !v10 )
    return 83LL;
  v12 = *(_QWORD *)(a1 + 96);
  v13 = *(_QWORD *)(a1 + 104);
  v14 = v12 + 1;
  v12 *= 8LL;
  *(_QWORD *)(a1 + 96) = v14;
  v15 = alloc_string(a2);
  v16 = *(_QWORD *)(a1 + 112);
  *(_QWORD *)(v12 + v13) = v15;
  v17 = alloc_string(a3);
  v18 = *(_QWORD *)(a1 + 120);
  *(_QWORD *)(v12 + v16) = v17;
  v19 = (_QWORD *)(v12 + v18);
  v20 = alloc_string(a4);
  v21 = (_QWORD *)(*(_QWORD *)(a1 + 128) + v12);
  *v19 = v20;
  v22 = malloc(a6 + 1);
  v23 = v22;
  if ( v22 )
  {
    if ( a6 )
      v23 = memcpy(v22, a5, a6);
    v23[a6] = 0;
  }
  *v21 = v23;
  return 0LL;
}


// --- Function: _ZL10encodeLZ77P8uivectorP4HashPKhmmjjjj.constprop.0 ---
__int64 __fastcall encodeLZ77(
        void **a1,
        _QWORD *a2,
        const unsigned __int8 *a3,
        unsigned __int64 a4,
        unsigned __int64 a5,
        unsigned int a6,
        unsigned int a7,
        unsigned int a8,
        int a9)
{
  int v10; // ecx
  unsigned int v11; // eax
  unsigned int v12; // ebx
  int v14; // esi
  int v15; // eax
  unsigned __int64 v16; // r13
  unsigned __int64 v17; // r15
  unsigned int v18; // er14
  unsigned int Hash; // eax
  __int64 v20; // r10
  __int64 v21; // r10
  unsigned __int64 v22; // rax
  unsigned __int16 v23; // cx
  unsigned __int64 v24; // r10
  unsigned __int64 v25; // rax
  __int64 v26; // r11
  int v27; // er8
  unsigned int v28; // ecx
  unsigned int v29; // ebx
  const unsigned __int8 *v30; // r9
  unsigned int v31; // edx
  __int64 v32; // rdx
  __int64 v33; // rax
  unsigned int v34; // esi
  __int64 v35; // r13
  const unsigned __int8 *v36; // rax
  const unsigned __int8 *v37; // rdx
  unsigned int v38; // eax
  bool v39; // bp
  unsigned __int64 v40; // rcx
  unsigned __int64 v41; // rdx
  unsigned __int64 v42; // rax
  int v43; // er8
  unsigned __int64 v44; // rcx
  unsigned int v45; // er10
  unsigned __int64 v46; // rdx
  unsigned __int64 v47; // rax
  int v48; // ecx
  unsigned int v49; // edx
  char *v50; // rbp
  unsigned __int64 v51; // rax
  void *v52; // rdi
  void *v53; // r11
  unsigned __int64 v54; // r9
  __int64 v55; // r10
  __int64 v56; // r9
  unsigned __int64 v57; // rax
  unsigned __int16 v58; // cx
  __int64 v59; // r11
  __int64 v60; // r15
  __int64 v61; // rbp
  unsigned int v62; // edx
  const unsigned __int8 *v63; // r10
  unsigned __int64 v64; // rdx
  const unsigned __int8 *v66; // rsi
  unsigned __int64 v67; // rdx
  const unsigned __int8 *v68; // rax
  unsigned int v69; // eax
  const unsigned __int8 *v70; // rcx
  const unsigned __int8 *i; // rax
  unsigned int v72; // eax
  unsigned int v73; // [rsp+4h] [rbp-A4h]
  unsigned int v74; // [rsp+8h] [rbp-A0h]
  size_t v75; // [rsp+8h] [rbp-A0h]
  const unsigned __int8 *v76; // [rsp+10h] [rbp-98h]
  unsigned __int64 v77; // [rsp+10h] [rbp-98h]
  int v78; // [rsp+10h] [rbp-98h]
  const unsigned __int8 *v79; // [rsp+18h] [rbp-90h]
  unsigned int v80; // [rsp+18h] [rbp-90h]
  int v81; // [rsp+20h] [rbp-88h]
  unsigned __int64 v83; // [rsp+30h] [rbp-78h]
  unsigned int v84; // [rsp+30h] [rbp-78h]
  unsigned int v85; // [rsp+38h] [rbp-70h]
  unsigned __int64 v87; // [rsp+40h] [rbp-68h]
  __int64 v88; // [rsp+48h] [rbp-60h]
  unsigned int v90; // [rsp+58h] [rbp-50h]
  int v91; // [rsp+5Ch] [rbp-4Ch]
  unsigned int v92; // [rsp+60h] [rbp-48h]
  unsigned int v93; // [rsp+64h] [rbp-44h]
  unsigned int v94; // [rsp+68h] [rbp-40h]

  if ( a6 > 0x1FFF )
  {
    v73 = a6;
    v10 = 258;
  }
  else
  {
    v10 = 64;
    v73 = a6 >> 3;
  }
  v11 = a6 - 1;
  v12 = 60;
  if ( a6 - 1 <= 0x7FFF )
  {
    v12 = v11 & a6;
    if ( (v11 & a6) != 0 )
      return 90;
    if ( a4 < a5 )
    {
      v14 = 258;
      if ( a8 <= 0x102 )
        v14 = a8;
      v88 = a6 - 1;
      v15 = 257;
      if ( v10 == 64 )
        v15 = 64;
      v90 = v14;
      v93 = v15;
      v94 = 0;
      v92 = 0;
      v91 = 0;
      v16 = a5;
      v17 = a4;
      v18 = 0;
      while ( 1 )
      {
        Hash = getHash(a3, v16, v17);
        v21 = v17 & v20;
        v74 = Hash;
        if ( Hash )
        {
          v18 = 0;
          v23 = 0;
        }
        else if ( v18 )
        {
          v22 = v17 + v18;
          if ( v16 < v22 || a3[v22 - 1] )
            --v18;
          v23 = v18;
        }
        else
        {
          v66 = &a3[v17];
          v67 = (unsigned __int64)&a3[v17 + 258];
          if ( v67 > (unsigned __int64)&a3[v16] )
            v67 = (unsigned __int64)&a3[v16];
          v68 = &a3[v17];
          if ( v66 != (const unsigned __int8 *)v67 )
          {
            do
            {
              if ( *v68 )
                break;
              ++v68;
            }
            while ( (const unsigned __int8 *)v67 != v68 );
          }
          v69 = (_DWORD)v68 - (_DWORD)v66;
          v23 = v69;
          v18 = v69;
        }
        updateHashChain(a2, v21, v74, v23);
        if ( !v73 )
        {
          if ( a9 && v91 )
          {
            if ( !v17 )
              return 81;
            v64 = v17 - 1;
LABEL_78:
            v17 = v64;
            v91 = 0;
            v29 = v92;
            *(_DWORD *)(*a2 + 4LL * v74) = -1;
            *(_DWORD *)(a2[3] + 4LL * v18) = -1;
            v39 = v92 > 2;
            v85 = v94;
LABEL_79:
            if ( a6 < v85 && v39 )
              return 86;
            if ( v29 > 2 && v29 >= a7 && (v29 != 3 || v85 <= 0x1000) )
              goto LABEL_48;
          }
LABEL_85:
          if ( (unsigned int)uivector_push_back((__int64)a1, a3[v17]) )
            goto LABEL_86;
          return 83;
        }
        v25 = v17 + 258;
        v26 = a2[1];
        v87 = v16;
        v27 = 1;
        if ( v17 + 258 > v16 )
          v25 = v16;
        v28 = *(unsigned __int16 *)(v26 + 2 * v24);
        v85 = 0;
        v29 = 0;
        v30 = &a3[v25];
        v83 = v25;
        v31 = 0;
        v79 = &a3[v17];
        while ( 1 )
        {
          v34 = a6 + v24 - v28;
          if ( v24 >= v28 )
            v34 = v24 - v28;
          if ( v34 < v31 )
          {
LABEL_41:
            v16 = v87;
            goto LABEL_42;
          }
          if ( !v34 )
          {
LABEL_21:
            v32 = *(unsigned __int16 *)(v26 + 2LL * v28);
            v33 = v32;
            if ( (_DWORD)v32 == v28 )
              goto LABEL_41;
            goto LABEL_22;
          }
          v76 = &a3[v17 - v34];
          if ( v18 <= 2 )
          {
            v36 = &a3[v17];
            if ( v83 == v17 )
            {
              v33 = *(unsigned __int16 *)(v26 + 2LL * v28);
              LODWORD(v32) = (unsigned __int16)v33;
              if ( (unsigned __int16)v33 == v28 )
                goto LABEL_41;
              goto LABEL_73;
            }
LABEL_35:
            v37 = v76;
            do
            {
              if ( *v37 != *v36 )
                break;
              ++v36;
              ++v37;
            }
            while ( v30 != v36 );
            goto LABEL_38;
          }
          v35 = *(unsigned __int16 *)(a2[5] + 2LL * v28);
          if ( (unsigned int)v35 > v18 )
            v35 = v18;
          v36 = &v79[v35];
          v76 = &a3[v17 - v34 + v35];
          if ( v30 != &v79[v35] )
            goto LABEL_35;
LABEL_38:
          v38 = (_DWORD)v36 - (_DWORD)v79;
          if ( v29 >= v38 )
            goto LABEL_21;
          if ( v38 >= v90 )
            break;
          v32 = *(unsigned __int16 *)(v26 + 2LL * v28);
          v29 = v38;
          v85 = v34;
          v33 = v32;
          if ( (_DWORD)v32 == v28 )
            goto LABEL_41;
LABEL_22:
          if ( v18 < v29 && v18 > 2 )
          {
            v28 = *(unsigned __int16 *)(a2[4] + 2LL * v28);
            if ( v18 != *(unsigned __int16 *)(a2[5] + 2LL * (unsigned __int16)v28) )
              goto LABEL_41;
            goto LABEL_25;
          }
LABEL_73:
          if ( *(_DWORD *)(a2[2] + 4 * v33) != v74 )
            goto LABEL_41;
          v28 = v32;
LABEL_25:
          if ( v73 == v27 )
            goto LABEL_41;
          v31 = v34;
          ++v27;
        }
        v16 = v87;
        v85 = v34;
        v29 = v38;
LABEL_42:
        v39 = v29 > 2;
        if ( !a9 )
          goto LABEL_79;
        if ( v91 )
        {
          if ( v17 )
          {
            v64 = v17 - 1;
            if ( v92 + 1 >= v29 )
              goto LABEL_78;
            if ( (unsigned int)uivector_push_back((__int64)a1, a3[v17 - 1]) )
            {
              v91 = 0;
              goto LABEL_79;
            }
            return 83;
          }
          return 81;
        }
        if ( v29 <= 2 )
          goto LABEL_79;
        if ( v93 >= v29 )
        {
          v92 = v29;
          v91 = 1;
          v94 = v85;
          goto LABEL_86;
        }
        if ( a6 < v85 )
          return 86;
        if ( v29 < a7 )
          goto LABEL_85;
LABEL_48:
        v40 = 28LL;
        v41 = 1LL;
        do
        {
          while ( 1 )
          {
            v42 = (v41 + v40) >> 1;
            if ( LENGTHBASE[v42] < (unsigned __int64)v29 )
              break;
            v40 = v42 - 1;
            if ( v42 - 1 < v41 )
              goto LABEL_52;
          }
          v41 = v42 + 1;
        }
        while ( v40 >= v42 + 1 );
LABEL_52:
        if ( v41 > 0x1C || v29 < (unsigned __int64)LENGTHBASE[v41] )
          LODWORD(v41) = v41 - 1;
        v43 = v41;
        v44 = 29LL;
        v45 = LENGTHBASE[(unsigned int)v41];
        v46 = 1LL;
        do
        {
          while ( 1 )
          {
            v47 = (v46 + v44) >> 1;
            if ( DISTANCEBASE[v47] < (unsigned __int64)v85 )
              break;
            v44 = v47 - 1;
            if ( v47 - 1 < v46 )
              goto LABEL_58;
          }
          v46 = v47 + 1;
        }
        while ( v44 >= v47 + 1 );
LABEL_58:
        if ( v46 > 0x1D || v85 < (unsigned __int64)DISTANCEBASE[v46] )
          LODWORD(v46) = v46 - 1;
        v48 = v46;
        v49 = DISTANCEBASE[(unsigned int)v46];
        v50 = (char *)a1[1];
        v51 = (unsigned __int64)a1[2];
        v52 = *a1;
        v53 = v50 + 4;
        v54 = 4LL * (_QWORD)(v50 + 4);
        if ( v51 < v54 )
        {
          v84 = v49;
          v81 = v48;
          v80 = v45;
          v78 = v43;
          v75 = (v51 >> 1) + v54;
          v52 = realloc(v52, v75);
          if ( v52 )
          {
            v53 = v50 + 4;
            v49 = v84;
            v48 = v81;
            v45 = v80;
            a1[2] = (void *)v75;
            *a1 = v52;
            v43 = v78;
            goto LABEL_61;
          }
        }
        else
        {
LABEL_61:
          a1[1] = v53;
          *((_DWORD *)v52 + (_QWORD)v50) = v43 + 257;
          *((_DWORD *)v52 + (_QWORD)v50 + 1) = v29 - v45;
          *((_DWORD *)v52 + (_QWORD)v50 + 2) = v48;
          *((_DWORD *)v52 + (_QWORD)v50 + 3) = v85 - v49;
        }
        v77 = v17;
        v55 = (__int64)&a3[v17 + 1];
        v56 = v88;
        do
        {
          v60 = v55 - (_QWORD)a3;
          v61 = (v55 - (_QWORD)a3) & v56;
          v62 = getHash(a3, v16, v55 - (_QWORD)a3);
          if ( v62 )
          {
            v18 = 0;
            v58 = 0;
          }
          else if ( v18 )
          {
            v57 = v60 + v18;
            if ( v16 < v57 || a3[v57 - 1] )
              --v18;
            v58 = v18;
          }
          else
          {
            v70 = v63 + 258;
            if ( v63 + 258 > &a3[v16] )
              v70 = &a3[v16];
            for ( i = v63; v70 != i; ++i )
            {
              if ( *i )
                break;
            }
            v72 = (_DWORD)i - (_DWORD)v63;
            v58 = v72;
            v18 = v72;
          }
          updateHashChain(a2, v61, v62, v58);
        }
        while ( v59 != v55 );
        v17 = v29 - 2 + v77 + 1;
LABEL_86:
        if ( ++v17 >= v16 )
          return 0;
      }
    }
  }
  return v12;
}


// --- Function: _ZL22lodepng_add_text_sizedP11LodePNGInfoPKcS2_m ---
__int64 __fastcall lodepng_add_text_sized(__int64 a1, const char *a2, const void *a3, size_t a4)
{
  char *v6; // r15
  void *v7; // rax
  __int64 v8; // rbp
  __int64 v9; // rax
  char *v10; // r15
  void *v11; // rax
  _QWORD *v12; // rbp
  _BYTE *v13; // rax
  _BYTE *v14; // rcx

  v6 = (char *)realloc(*(void **)(a1 + 80), 8LL * *(_QWORD *)(a1 + 72) + 8);
  v7 = realloc(*(void **)(a1 + 88), 8LL * *(_QWORD *)(a1 + 72) + 8);
  if ( !v6 )
  {
    if ( v7 )
      *(_QWORD *)(a1 + 88) = v7;
    return 83LL;
  }
  *(_QWORD *)(a1 + 80) = v6;
  if ( !v7 )
    return 83LL;
  v8 = *(_QWORD *)(a1 + 72);
  *(_QWORD *)(a1 + 88) = v7;
  v9 = v8 + 1;
  v8 *= 8LL;
  *(_QWORD *)(a1 + 72) = v9;
  v10 = &v6[v8];
  v11 = alloc_string(a2);
  v12 = (_QWORD *)(*(_QWORD *)(a1 + 88) + v8);
  *(_QWORD *)v10 = v11;
  v13 = malloc(a4 + 1);
  v14 = v13;
  if ( !v13 )
  {
    *v12 = 0LL;
    return 83LL;
  }
  if ( a4 )
    v14 = memcpy(v13, a3, a4);
  v14[a4] = 0;
  *v12 = v14;
  return *(_QWORD *)v10 == 0LL ? 0x53 : 0;
}


// --- Function: _ZL17writeBitsReversedP16LodePNGBitWriterjm ---
void __fastcall writeBitsReversed(_BYTE *a1, unsigned int a2, __int64 a3)
{
  int v4; // ebx
  char v5; // cl
  char v7; // al
  void **v8; // r13
  __int64 v9; // rdx
  unsigned __int64 v10; // rax
  void *v11; // rdi
  size_t v12; // r14
  void *v13; // rax

  if ( a3 )
  {
    v4 = a3 - 1;
    v5 = a1[8];
    do
    {
      v7 = v5 & 7;
      if ( (v5 & 7) == 0 )
      {
        v8 = *(void ***)a1;
        v9 = *(_QWORD *)(*(_QWORD *)a1 + 8LL);
        v10 = *(_QWORD *)(*(_QWORD *)a1 + 16LL);
        v11 = **(void ***)a1;
        *(_QWORD *)(*(_QWORD *)a1 + 8LL) = v9 + 1;
        if ( v10 < v9 + 1 )
        {
          v12 = (v10 >> 1) + v9 + 1;
          v13 = realloc(v11, v12);
          if ( !v13 )
            return;
          *v8 = v13;
          v8[2] = (void *)v12;
          v8 = *(void ***)a1;
          v9 = *(_QWORD *)(*(_QWORD *)a1 + 8LL) - 1LL;
        }
        *((_BYTE *)*v8 + v9) = 0;
        v7 = a1[8] & 7;
      }
      *(_BYTE *)(**(_QWORD **)a1 + *(_QWORD *)(*(_QWORD *)a1 + 8LL) - 1LL) |= ((a2 >> v4) & 1) << v7;
      v5 = a1[8] + 1;
      a1[8] = v5;
    }
    while ( v4-- != 0 );
  }
}


// --- Function: _ZL25generateFixedDistanceTreeP11HuffmanTree ---
__int64 __fastcall generateFixedDistanceTree(__int64 a1)
{
  __m128i *v1; // rax
  __m128i *v2; // rdx
  __m128i *v3; // rbx
  __m128i v4; // xmm0
  __m128i *v5; // rax
  unsigned int v6; // ebp

  v1 = (__m128i *)malloc(0x80uLL);
  if ( v1 )
  {
    v2 = v1 + 8;
    v3 = v1;
    v4 = _mm_shuffle_epi32(_mm_cvtsi32_si128(5u), 0);
    do
    {
      *v1 = v4;
      v1 += 2;
      v1[-1] = v4;
    }
    while ( v2 != v1 );
    v5 = (__m128i *)malloc(0x80uLL);
    *(_QWORD *)(a1 + 8) = v5;
    if ( v5 )
    {
      *v5 = _mm_loadu_si128(v3);
      v5[1] = _mm_loadu_si128(v3 + 1);
      v5[2] = _mm_loadu_si128(v3 + 2);
      v5[3] = _mm_loadu_si128(v3 + 3);
      v5[4] = _mm_loadu_si128(v3 + 4);
      v5[5] = _mm_loadu_si128(v3 + 5);
      v5[6] = _mm_loadu_si128(v3 + 6);
      v5[7] = _mm_loadu_si128(v3 + 7);
      *(_QWORD *)(a1 + 16) = 0x200000000FLL;
      v6 = HuffmanTree_makeFromLengths2(a1);
    }
    else
    {
      v6 = 83;
    }
    free(v3);
  }
  else
  {
    return 83;
  }
  return v6;
}


// --- Function: _ZL23generateFixedLitLenTreeP11HuffmanTree.constprop.0 ---
__int64 __fastcall generateFixedLitLenTree(__int64 a1)
{
  __m128i *v1; // rax
  __m128i *v2; // rbx
  __m128i *v3; // rdx
  __m128i v4; // xmm1
  __m128i *v5; // rax
  __m128i v6; // xmm0
  __m128i v7; // xmm0
  void *v8; // rax
  unsigned int v9; // ebp

  v1 = (__m128i *)malloc(0x480uLL);
  if ( v1 )
  {
    v2 = v1;
    v3 = v1 + 36;
    v4 = _mm_shuffle_epi32(_mm_cvtsi32_si128(8u), 0);
    do
    {
      *v1 = v4;
      v1 += 2;
      v1[-1] = v4;
    }
    while ( v1 != v3 );
    v5 = v2 + 64;
    v6 = _mm_shuffle_epi32(_mm_cvtsi32_si128(9u), 0);
    if ( (((_BYTE)v2 - (_BYTE)v3) & 0x10) == 0 || (*v3 = v6, ++v3, v5 != v3) )
    {
      do
      {
        *v3 = v6;
        v3 += 2;
        v3[-1] = v6;
      }
      while ( v5 != v3 );
    }
    v7 = _mm_srli_epi32((__m128i)-1LL, 0x1Du);
    do
    {
      *v5 = v7;
      v5 += 2;
      v5[-1] = v7;
    }
    while ( v5 != &v2[70] );
    v2[70] = v4;
    v2[71] = v4;
    v8 = malloc(0x480uLL);
    *(_QWORD *)(a1 + 8) = v8;
    if ( v8 )
    {
      memcpy(v8, v2, 0x480uLL);
      *(_QWORD *)(a1 + 16) = 0x1200000000FLL;
      v9 = HuffmanTree_makeFromLengths2(a1);
    }
    else
    {
      v9 = 83;
    }
    free(v2);
  }
  else
  {
    return 83;
  }
  return v9;
}


// --- Function: _ZL18color_tree_cleanupP9ColorTree ---
void __fastcall color_tree_cleanup(void **a1)
{
  __int64 v1; // r12
  void **v2; // rbp
  void **v3; // r13
  __int64 v4; // r15
  void **v5; // rbx
  __int64 v6; // r12
  void **v7; // r14
  void **v8; // r13
  void **v9; // r14
  void **v10; // rbp
  void **v11; // r15
  __int64 v12; // rbp
  void **v13; // r12
  __int64 v14; // r13
  void **v15; // rbp
  void **v16; // rbx
  void **v17; // rax
  __int64 v18; // [rsp+0h] [rbp-98h]
  __int64 v19; // [rsp+8h] [rbp-90h]
  __int64 v20; // [rsp+10h] [rbp-88h]
  __int64 v21; // [rsp+18h] [rbp-80h]
  void **v22; // [rsp+28h] [rbp-70h]
  __int64 v23; // [rsp+30h] [rbp-68h]
  void **v24; // [rsp+38h] [rbp-60h]
  void **v25; // [rsp+40h] [rbp-58h]
  void **v26; // [rsp+48h] [rbp-50h]
  __int64 v27; // [rsp+50h] [rbp-48h]
  void **v28; // [rsp+58h] [rbp-40h]
  __int64 v29; // [rsp+78h] [rbp-20h]

  v2 = a1;
  do
  {
    if ( *v2 )
    {
      v29 = v1;
      v3 = (void **)*v2;
      v4 = (__int64)*v2 + 128;
      do
      {
        if ( *v3 )
        {
          v5 = (void **)*v3;
          v21 = (__int64)*v3 + 128;
          do
          {
            if ( *v5 )
            {
              v6 = (__int64)*v5 + 128;
              v7 = (void **)*v5;
              do
              {
                if ( *v7 )
                {
                  v23 = v4;
                  v20 = (__int64)*v7 + 128;
                  v22 = v3;
                  v8 = (void **)*v7;
                  do
                  {
                    if ( *v8 )
                    {
                      v24 = v7;
                      v19 = (__int64)*v8 + 128;
                      v9 = (void **)*v8;
                      v25 = v2;
                      v10 = v5;
                      do
                      {
                        if ( *v9 )
                        {
                          v26 = v8;
                          v11 = v10;
                          v12 = (__int64)*v9 + 128;
                          v27 = v6;
                          v13 = (void **)*v9;
                          do
                          {
                            if ( *v13 )
                            {
                              v18 = v12;
                              v14 = (__int64)*v13 + 128;
                              v15 = (void **)*v13;
                              do
                              {
                                v16 = (void **)*v15;
                                if ( *v15 )
                                {
                                  v17 = v16 + 16;
                                  do
                                  {
                                    if ( *v16 )
                                    {
                                      v28 = v17;
                                      color_tree_cleanup();
                                      free(*v16);
                                      v17 = v28;
                                    }
                                    ++v16;
                                  }
                                  while ( v16 != v17 );
                                  free(*v15);
                                }
                                ++v15;
                              }
                              while ( v15 != (void **)v14 );
                              v12 = v18;
                              free(*v13);
                            }
                            ++v13;
                          }
                          while ( v13 != (void **)v12 );
                          v8 = v26;
                          v10 = v11;
                          v6 = v27;
                          free(*v9);
                        }
                        ++v9;
                      }
                      while ( v9 != (void **)v19 );
                      v5 = v10;
                      v7 = v24;
                      v2 = v25;
                      free(*v8);
                    }
                    ++v8;
                  }
                  while ( v8 != (void **)v20 );
                  v3 = v22;
                  v4 = v23;
                  free(*v7);
                }
                ++v7;
              }
              while ( v7 != (void **)v6 );
              free(*v5);
            }
            ++v5;
          }
          while ( v5 != (void **)v21 );
          free(*v3);
        }
        ++v3;
      }
      while ( v3 != (void **)v4 );
      free(*v2);
      v1 = v29;
    }
    ++v2;
  }
  while ( v2 != a1 + 16 );
}


// --- Function: _ZL18lodepng_chunk_initPPhP8ucvectormPKc ---
__int64 __fastcall lodepng_chunk_init(__int64 a1, char **a2, __int64 a3, _DWORD *a4)
{
  char *v4; // rax
  bool v5; // cf
  unsigned __int64 v6; // rax
  unsigned __int64 v7; // r8
  __int64 v9; // rcx
  unsigned __int64 v11; // rsi
  char *v13; // rdi
  char *v14; // rax
  char *v16; // rax
  size_t v17; // [rsp+0h] [rbp-38h]
  unsigned __int64 v18; // [rsp+8h] [rbp-30h]
  __int64 v19; // [rsp+10h] [rbp-28h]
  char **v20; // [rsp+18h] [rbp-20h]
  __int64 v21; // [rsp+20h] [rbp-18h]
  _DWORD *v22; // [rsp+28h] [rbp-10h]

  v4 = &a2[1][a3];
  if ( __CFADD__(a2[1], a3) )
    return 77LL;
  v5 = __CFADD__(v4, 12LL);
  v6 = (unsigned __int64)(v4 + 12);
  v7 = v6;
  if ( v5 )
    return 77LL;
  a2[1] = (char *)v6;
  v9 = a3;
  v11 = (unsigned __int64)a2[2];
  v13 = *a2;
  if ( v11 >= v6 )
  {
LABEL_4:
    v14 = &v13[v7 - v9 - 12];
    *(_QWORD *)a1 = v14;
    *(_DWORD *)v14 = _byteswap_ulong(v9);
    *(_DWORD *)(*(_QWORD *)a1 + 4LL) = *a4;
    return 0LL;
  }
  v22 = a4;
  v21 = v9;
  v20 = a2;
  v19 = a1;
  v18 = v6;
  v17 = v6 + (v11 >> 1);
  v16 = (char *)realloc(v13, v17);
  v13 = v16;
  if ( v16 )
  {
    a4 = v22;
    v9 = v21;
    a1 = v19;
    v7 = v18;
    v20[2] = (char *)v17;
    *v20 = v16;
    goto LABEL_4;
  }
  return 83LL;
}


// --- Function: _ZL18getPixelColorRGBA8PhS_S_S_PKhmPK16LodePNGColorMode ---
__int64 __fastcall getPixelColorRGBA8(_BYTE *a1, _BYTE *a2, _BYTE *a3, _BYTE *a4, __int64 a5, __int64 a6, int *a7)
{
  int v8; // esi
  __int64 result; // rax
  __int64 v12; // rax
  _BYTE *v13; // rsi
  int v14; // ecx
  unsigned int v15; // ecx
  char v16; // al
  __int64 v17; // rcx
  int v18; // eax
  __int64 v19; // rsi
  __int64 v20; // rdx
  __int64 v21; // rax
  char v22; // al
  unsigned __int64 v23; // r9
  __int64 v24; // rcx
  int v25; // esi
  unsigned __int8 v26; // cf
  char v27; // al
  unsigned __int64 v28; // r9
  unsigned int v29; // er14
  unsigned __int64 v30; // rdx
  int v31; // ecx
  unsigned int v32; // eax

  v8 = *a7;
  result = (unsigned int)*a7;
  switch ( *a7 )
  {
    case 0:
      v15 = a7[1];
      if ( v15 == 8 )
      {
        result = *(unsigned __int8 *)(a5 + a6);
        *a3 = result;
        *a2 = result;
        *a1 = result;
        if ( !a7[6] || (_DWORD)result != a7[7] )
          goto LABEL_5;
      }
      else if ( v15 == 16 )
      {
        v16 = *(_BYTE *)(a5 + 2 * a6);
        *a3 = v16;
        *a2 = v16;
        *a1 = v16;
        result = (unsigned int)a7[6];
        if ( !(_DWORD)result )
          goto LABEL_5;
        result = (*(unsigned __int8 *)(a5 + 2 * a6) << 8) + (unsigned int)*(unsigned __int8 *)(a5 + 2 * a6 + 1);
        if ( (_DWORD)result != a7[7] )
          goto LABEL_5;
      }
      else
      {
        if ( v15 )
        {
          v28 = v15 * a6;
          v29 = (1 << v15) - 1;
          v30 = v28 + v15;
          do
          {
            v31 = *(unsigned __int8 *)(a5 + (v28 >> 3));
            v26 = _bittest(&v31, ~(_BYTE)v28++ & 7);
            v8 = v26 | (2 * v8);
          }
          while ( v28 != v30 );
          v32 = 255 * v8 / v29;
        }
        else
        {
          LOBYTE(v32) = 0;
        }
        *a3 = v32;
        *a2 = v32;
        *a1 = v32;
        result = (unsigned int)a7[6];
        if ( !(_DWORD)result || a7[7] != v8 )
          goto LABEL_5;
      }
      goto LABEL_41;
    case 2:
      v12 = 3 * a6;
      if ( a7[1] == 8 )
      {
        *a1 = *(_BYTE *)(a5 + 3 * a6);
        *a2 = *(_BYTE *)(a5 + v12 + 1);
        result = *(unsigned __int8 *)(a5 + v12 + 2);
        *a3 = result;
        if ( !a7[6] || (unsigned __int8)*a1 != a7[7] || (unsigned __int8)*a2 != a7[8] )
          goto LABEL_5;
      }
      else
      {
        result = 6 * a6;
        v13 = (_BYTE *)(a5 + 6 * a6 + 2);
        *a1 = *(_BYTE *)(a5 + 6 * a6);
        *a2 = *v13;
        v14 = *(unsigned __int8 *)(a5 + 6 * a6 + 4);
        *a3 = v14;
        if ( !a7[6]
          || *(unsigned __int8 *)(a5 + 6 * a6 + 1) + (*(unsigned __int8 *)(a5 + 6 * a6) << 8) != a7[7]
          || ((unsigned __int8)*v13 << 8) + *(unsigned __int8 *)(a5 + result + 3) != a7[8] )
        {
          goto LABEL_5;
        }
        result = (v14 << 8) + (unsigned int)*(unsigned __int8 *)(a5 + result + 5);
      }
      if ( (_DWORD)result == a7[9] )
      {
LABEL_41:
        *a4 = 0;
        return result;
      }
LABEL_5:
      *a4 = -1;
      return result;
    case 3:
      v17 = (unsigned int)a7[1];
      if ( (_DWORD)v17 == 8 )
      {
        v18 = *(unsigned __int8 *)(a5 + a6);
LABEL_16:
        v17 = (unsigned int)(4 * v18);
        v19 = (unsigned int)(v17 + 1);
        v20 = (unsigned int)(v17 + 2);
        v21 = (unsigned int)(v17 + 3);
        goto LABEL_17;
      }
      if ( a7[1] )
      {
        v23 = v17 * a6;
        v18 = 0;
        v24 = v23 + v17;
        do
        {
          v25 = *(unsigned __int8 *)(a5 + (v23 >> 3));
          v26 = _bittest(&v25, ~(_BYTE)v23++ & 7);
          v18 = v26 | (2 * v18);
        }
        while ( v23 != v24 );
        goto LABEL_16;
      }
      v21 = 3LL;
      v20 = 2LL;
      v19 = 1LL;
LABEL_17:
      *a1 = *(_BYTE *)(*((_QWORD *)a7 + 1) + v17);
      *a2 = *(_BYTE *)(*((_QWORD *)a7 + 1) + v19);
      *a3 = *(_BYTE *)(*((_QWORD *)a7 + 1) + v20);
      result = *(unsigned __int8 *)(*((_QWORD *)a7 + 1) + v21);
      *a4 = result;
      return result;
    case 4:
      if ( a7[1] == 8 )
      {
        v27 = *(_BYTE *)(a5 + 2 * a6);
        *a3 = v27;
        *a2 = v27;
        *a1 = v27;
        result = *(unsigned __int8 *)(a5 + 2 * a6 + 1);
      }
      else
      {
        v22 = *(_BYTE *)(a5 + 4 * a6);
        *a3 = v22;
        *a2 = v22;
        *a1 = v22;
        result = *(unsigned __int8 *)(a5 + 4 * a6 + 2);
      }
      *a4 = result;
      return result;
    case 6:
      if ( a7[1] == 8 )
      {
        *a1 = *(_BYTE *)(a5 + 4 * a6);
        *a2 = *(_BYTE *)(a5 + 4 * a6 + 1);
        *a3 = *(_BYTE *)(a5 + 4 * a6 + 2);
        result = *(unsigned __int8 *)(a5 + 4 * a6 + 3);
      }
      else
      {
        *a1 = *(_BYTE *)(a5 + 8 * a6);
        *a2 = *(_BYTE *)(a5 + 8 * a6 + 2);
        *a3 = *(_BYTE *)(a5 + 8 * a6 + 4);
        result = *(unsigned __int8 *)(a5 + 8 * a6 + 6);
      }
      *a4 = result;
      return result;
    default:
      return result;
  }
}


// --- Function: _ZL9writeBitsP16LodePNGBitWriterjm ---
void __fastcall writeBits(void ***a1, unsigned int a2, __int64 a3)
{
  __int64 v5; // rbp
  char v6; // cl
  char v7; // cl
  char v8; // al
  void **v9; // r14
  __int64 v10; // rdx
  unsigned __int64 v11; // rax
  void *v12; // rdi
  size_t v13; // r15
  void *v14; // rax
  char v15; // cl
  void **v16; // rbp
  __int64 v17; // rdx
  unsigned __int64 v18; // rax
  void *v19; // rdi
  size_t v20; // r13
  void *v21; // rax

  if ( a3 == 1 )
  {
    v15 = (_BYTE)a1[1] & 7;
    if ( !v15 )
    {
      v16 = *a1;
      v17 = (__int64)(*a1)[1];
      v18 = (unsigned __int64)(*a1)[2];
      v19 = **a1;
      v16[1] = (void *)(v17 + 1);
      if ( v18 < v17 + 1 )
      {
        v20 = (v18 >> 1) + v17 + 1;
        v21 = realloc(v19, v20);
        if ( !v21 )
          return;
        v16[2] = (void *)v20;
        *v16 = v21;
        v16 = *a1;
        v17 = (__int64)(*a1)[1] - 1;
      }
      *((_BYTE *)*v16 + v17) = 0;
      v15 = (_BYTE)a1[1] & 7;
    }
    *((_BYTE *)(*a1)[1] + (_QWORD)**a1 - 1) |= a2 << v15;
    ++*((_BYTE *)a1 + 8);
    return;
  }
  if ( a3 )
  {
    v5 = 0LL;
    v6 = *((_BYTE *)a1 + 8);
    do
    {
      v8 = v6 & 7;
      if ( (v6 & 7) == 0 )
      {
        v9 = *a1;
        v10 = (__int64)(*a1)[1];
        v11 = (unsigned __int64)(*a1)[2];
        v12 = **a1;
        (*a1)[1] = (void *)(v10 + 1);
        if ( v11 < v10 + 1 )
        {
          v13 = (v11 >> 1) + v10 + 1;
          v14 = realloc(v12, v13);
          if ( !v14 )
            return;
          *v9 = v14;
          v9[2] = (void *)v13;
          v9 = *a1;
          v10 = (__int64)(*a1)[1] - 1;
        }
        *((_BYTE *)*v9 + v10) = 0;
        v8 = (_BYTE)a1[1] & 7;
      }
      v7 = v5++;
      *((_BYTE *)(*a1)[1] + (_QWORD)**a1 - 1) |= ((a2 >> v7) & 1) << v8;
      v6 = *((_BYTE *)a1 + 8) + 1;
      *((_BYTE *)a1 + 8) = v6;
    }
    while ( a3 != v5 );
  }
}


// --- Function: _ZL13writeLZ77dataP16LodePNGBitWriterPK8uivectorPK11HuffmanTreeS6_ ---
void __fastcall writeLZ77data(void ***a1, _QWORD *a2, _QWORD *a3, _QWORD *a4)
{
  __int64 v4; // r15
  __int64 v6; // rbp
  __int64 v7; // rdx
  unsigned int v8; // er13
  unsigned int v9; // [rsp+0h] [rbp-50h]
  unsigned int v10; // [rsp+4h] [rbp-4Ch]
  __int64 v11; // [rsp+8h] [rbp-48h]

  if ( a2[1] )
  {
    v4 = 0LL;
    do
    {
      while ( 1 )
      {
        v6 = 4 * v4;
        v7 = *(unsigned int *)(*a2 + 4 * v4);
        v8 = *(_DWORD *)(*a2 + 4 * v4);
        writeBitsReversed(a1, *(_DWORD *)(*a3 + 4 * v7), *(unsigned int *)(a3[1] + 4 * v7));
        if ( v8 > 0x100 )
          break;
        if ( a2[1] == ++v4 )
          return;
      }
      v4 += 4LL;
      v10 = *(_DWORD *)(*a2 + v6 + 12);
      v11 = *(unsigned int *)(*a2 + v6 + 8);
      v9 = DISTANCEEXTRA[v11];
      writeBits(a1, *(_DWORD *)(*a2 + v6 + 4), LENGTHEXTRA[v8 - 257]);
      writeBitsReversed(a1, *(_DWORD *)(*a4 + 4 * v11), *(unsigned int *)(a4[1] + 4 * v11));
      writeBits(a1, v10, v9);
    }
    while ( a2[1] != v4 );
  }
}


// --- Function: _ZL14filterScanlinePhPKhS1_mmh ---
void __fastcall filterScanline(
        unsigned __int8 *a1,
        const unsigned __int8 *a2,
        const unsigned __int8 *a3,
        unsigned __int64 a4,
        unsigned __int64 a5,
        char a6)
{
  __int64 k; // rax
  const unsigned __int8 *v8; // r9
  __int64 m; // rax
  const unsigned __int8 *v10; // r14
  const unsigned __int8 *v11; // r13
  int v12; // er12
  int v13; // ebx
  unsigned __int8 v14; // dl
  __int16 v15; // r9
  __int16 v16; // r10
  int v17; // eax
  bool v18; // cc
  __int64 v19; // rax
  const unsigned __int8 *v20; // rdx
  __int64 i; // rax
  __int64 j; // rax
  __int64 v23; // rax
  const unsigned __int8 *v24; // r9
  __int64 v25; // rax
  __int64 v26; // rax
  const unsigned __int8 *v27; // rdx

  switch ( a6 )
  {
    case 0:
      if ( a4 )
      {
        for ( i = 0LL; i != a4; ++i )
          a1[i] = a2[i];
      }
      break;
    case 1:
      v19 = 0LL;
      if ( a5 )
      {
        do
        {
          a1[v19] = a2[v19];
          ++v19;
        }
        while ( a5 != v19 );
      }
      if ( a5 < a4 )
      {
        v20 = &a2[-a5];
        do
        {
          a1[a5] = a2[a5] - v20[a5];
          ++a5;
        }
        while ( a4 != a5 );
      }
      break;
    case 2:
      if ( a3 )
      {
        if ( a4 )
        {
          for ( j = 0LL; j != a4; ++j )
            a1[j] = a2[j] - a3[j];
        }
      }
      else
      {
        v25 = 0LL;
        if ( a4 )
        {
          do
          {
            a1[v25] = a2[v25];
            ++v25;
          }
          while ( a4 != v25 );
        }
      }
      break;
    case 3:
      if ( a3 )
      {
        if ( a5 )
        {
          for ( k = 0LL; k != a5; ++k )
            a1[k] = a2[k] - (a3[k] >> 1);
        }
        if ( a5 < a4 )
        {
          v8 = &a2[-a5];
          do
          {
            a1[a5] = a2[a5] - ((a3[a5] + v8[a5]) >> 1);
            ++a5;
          }
          while ( a4 != a5 );
        }
      }
      else
      {
        v23 = 0LL;
        if ( a5 )
        {
          do
          {
            a1[v23] = a2[v23];
            ++v23;
          }
          while ( a5 != v23 );
        }
        if ( a5 < a4 )
        {
          v24 = &a2[-a5];
          do
          {
            a1[a5] = a2[a5] - (v24[a5] >> 1);
            ++a5;
          }
          while ( a4 != a5 );
        }
      }
      break;
    case 4:
      if ( a3 )
      {
        if ( a5 )
        {
          for ( m = 0LL; m != a5; ++m )
            a1[m] = a2[m] - a3[m];
        }
        if ( a5 < a4 )
        {
          v10 = &a2[-a5];
          v11 = &a3[-a5];
          do
          {
            v12 = a3[a5];
            v13 = v11[a5];
            v14 = a3[a5];
            v15 = v13 - v12;
            if ( v13 - v12 < 0 )
              v15 = v12 - v13;
            v16 = v10[a5] - (_WORD)v13;
            if ( v13 - v10[a5] >= 0 )
              v16 = v13 - v10[a5];
            v17 = v12 + v10[a5] - v13 - v13;
            if ( v17 <= 0 )
              LOWORD(v17) = v13 - (v12 + v10[a5] - v13);
            v18 = v16 < v15;
            if ( v16 < v15 )
              v15 = v16;
            if ( !v18 )
              v14 = v10[a5];
            if ( v15 > (__int16)v17 )
              v14 = v11[a5];
            a1[a5] = a2[a5] - v14;
            ++a5;
          }
          while ( a4 != a5 );
        }
      }
      else
      {
        v26 = 0LL;
        if ( a5 )
        {
          do
          {
            a1[v26] = a2[v26];
            ++v26;
          }
          while ( a5 != v26 );
        }
        if ( a5 < a4 )
        {
          v27 = &a2[-a5];
          do
          {
            a1[a5] = a2[a5] - v27[a5];
            ++a5;
          }
          while ( a4 != a5 );
        }
      }
      break;
    default:
      return;
  }
}


// --- Function: _ZL16lodepng_inflatevP8ucvectorPKhmPK25LodePNGDecompressSettings ---
__int64 __fastcall lodepng_inflatev(_QWORD *a1, __int64 a2, unsigned __int64 a3, __int64 a4)
{
  __int64 v4; // rbp
  unsigned __int64 v6; // r14
  unsigned int v8; // er10
  unsigned __int64 v9; // r13
  unsigned __int64 v10; // rdx
  unsigned int v11; // eax
  int v12; // ebp
  unsigned __int64 v13; // rdx
  unsigned __int64 v14; // rax
  unsigned __int64 v15; // rcx
  unsigned __int64 v16; // rax
  char v17; // cl
  unsigned __int64 v18; // rax
  unsigned int v19; // ebp
  _DWORD *v20; // rax
  unsigned __int64 v21; // r10
  _DWORD *v22; // r9
  unsigned int v23; // esi
  __int64 v24; // rax
  unsigned int *v25; // rdx
  unsigned int v26; // eax
  __int64 v27; // rcx
  unsigned __int64 v28; // rbp
  char v29; // cl
  unsigned __int64 v30; // r14
  unsigned __int64 v31; // r12
  unsigned int v32; // ebp
  size_t v33; // rdx
  unsigned __int64 v34; // rax
  unsigned __int64 v35; // rcx
  unsigned __int64 v36; // r14
  unsigned __int64 v37; // rax
  size_t v39; // r12
  void *v40; // rax
  int FixedLitLenTree; // eax
  void *v42; // rbp
  int FixedDistanceTree; // esi
  const void *v44; // rsi
  unsigned int v45; // edx
  unsigned __int64 v46; // rax
  __int64 v47; // r13
  unsigned __int64 v48; // rbx
  unsigned __int64 v49; // r12
  unsigned __int64 v50; // rdx
  char v51; // si
  int v52; // eax
  unsigned int v53; // eax
  __int64 v54; // rdx
  __int64 v55; // r10
  unsigned int v56; // edx
  unsigned __int64 v57; // rdx
  char v58; // si
  int v59; // eax
  unsigned int v60; // eax
  void *v61; // r10
  size_t v62; // rdx
  unsigned int v63; // ecx
  size_t v64; // rax
  size_t v65; // rcx
  char *v66; // rsi
  char *v67; // rcx
  __int64 v68; // r10
  char *v69; // rdi
  char *v70; // rsi
  char *v71; // rdx
  int v72; // edx
  unsigned __int64 v73; // rcx
  __int64 v74; // rax
  unsigned __int64 v75; // rax
  unsigned int v76; // eax
  __int64 v77; // rdx
  _BYTE *v78; // rcx
  __int64 v79; // rdx
  _BYTE *v80; // rcx
  unsigned __int64 v81; // rax
  void *v82; // rdi
  void *v83; // rax
  __int64 v84; // rcx
  unsigned __int64 v85; // rax
  unsigned int v86; // eax
  unsigned __int64 v87; // rsi
  char v88; // cl
  unsigned int v89; // eax
  unsigned int v90; // eax
  __m128i *v91; // r11
  int v92; // esi
  size_t v93; // r14
  void *v94; // rax
  char v95; // bp
  __int64 v96; // r12
  __int64 v97; // rax
  _OWORD *v98; // rax
  __m128i v99; // xmm0
  __m128i v100; // xmm0
  int v101; // eax
  unsigned __int64 v102; // rax
  void *v103; // r14
  __m128i *v104; // rax
  void *v105; // rdi
  int v106; // ecx
  unsigned int v107; // ebp
  unsigned int v108; // er14
  __m128i *v109; // r11
  __int64 v110; // r9
  int v111; // eax
  __m128i *v112; // r12
  int v113; // er15
  unsigned int v114; // edx
  unsigned int v115; // eax
  unsigned int v116; // er8
  unsigned __int64 v117; // rax
  char v118; // cl
  unsigned int v119; // edx
  int v120; // edx
  _DWORD *v121; // rax
  unsigned __int64 v122; // rax
  unsigned __int64 v123; // rdi
  unsigned __int64 v124; // rax
  int v125; // edx
  _DWORD *v126; // rax
  __int32 v127; // ecx
  __int64 v128; // rax
  _DWORD *v129; // r9
  unsigned __int64 v130; // rdx
  void *v131; // rax
  void *v132; // r14
  int v133; // eax
  __m128i *v134; // rax
  __m128i v135; // xmm0
  __m128i si128; // xmm2
  __m128i v137; // xmm0
  __m128i v138; // xmm0
  __m128i v139; // xmm0
  __m128i v140; // xmm0
  int v141; // eax
  __int64 v142; // rt1
  unsigned __int64 v143; // [rsp+8h] [rbp-1A0h]
  void *v144; // [rsp+10h] [rbp-198h]
  char v145; // [rsp+10h] [rbp-198h]
  void *v146; // [rsp+10h] [rbp-198h]
  void *v147; // [rsp+10h] [rbp-198h]
  void *v148; // [rsp+10h] [rbp-198h]
  __m128i *v149; // [rsp+10h] [rbp-198h]
  int v150; // [rsp+10h] [rbp-198h]
  _BYTE v151[24]; // [rsp+18h] [rbp-190h] BYREF
  void *v152[2]; // [rsp+30h] [rbp-178h] BYREF
  void *v153; // [rsp+40h] [rbp-168h]
  unsigned __int64 v154; // [rsp+48h] [rbp-160h]
  unsigned int v155; // [rsp+54h] [rbp-154h]
  void *src; // [rsp+58h] [rbp-150h]
  void *v157; // [rsp+60h] [rbp-148h]
  __int64 v158; // [rsp+68h] [rbp-140h]
  __m128i v159; // [rsp+70h] [rbp-138h]
  __int128 ptr; // [rsp+80h] [rbp-128h]
  void *v161; // [rsp+90h] [rbp-118h]
  void *v162; // [rsp+98h] [rbp-110h]
  unsigned __int64 v163; // [rsp+A0h] [rbp-108h]
  _DWORD *v164; // [rsp+A8h] [rbp-100h]
  __int64 v165; // [rsp+B0h] [rbp-F8h] BYREF
  unsigned __int64 v166; // [rsp+B8h] [rbp-F0h]
  unsigned __int64 v167; // [rsp+C0h] [rbp-E8h]
  unsigned __int64 v168; // [rsp+C8h] [rbp-E0h]
  unsigned int v169; // [rsp+D0h] [rbp-D8h]
  __int128 v170; // [rsp+E0h] [rbp-C8h] BYREF
  __int64 v171; // [rsp+F0h] [rbp-B8h]
  void *v172[2]; // [rsp+F8h] [rbp-B0h]
  __m128i v173; // [rsp+110h] [rbp-98h] BYREF
  __int64 v174; // [rsp+120h] [rbp-88h]
  __m128i v175; // [rsp+128h] [rbp-80h]
  void *v176; // [rsp+140h] [rbp-68h] BYREF
  void *v177; // [rsp+148h] [rbp-60h]
  __int64 v178; // [rsp+150h] [rbp-58h]
  __int128 v179; // [rsp+158h] [rbp-50h]
  unsigned __int64 v180; // [rsp+168h] [rbp-40h]
  __int64 v181; // [rsp+180h] [rbp-28h]

  LOBYTE(v6) = a3 >> 61 != 0;
  v158 = a4;
  v180 = __readfsqword(0x28u);
  if ( a3 )
  {
    v6 = (unsigned __int8)v6;
    if ( a3 >> 61 || 8 * a3 > 0xFFFFFFFFFFFFFFBFLL )
    {
      v8 = 105;
      goto LABEL_39;
    }
    v181 = v4;
  }
  else
  {
    v181 = v4;
    v6 = 0LL;
  }
  v154 = 8 * a3;
  v9 = a3;
  while ( 1 )
  {
    if ( v154 - v6 <= 2 )
      goto LABEL_49;
    v10 = v6 >> 3;
    if ( (v6 >> 3) + 1 < v9 )
    {
      v11 = (unsigned int)(*(unsigned __int8 *)(a2 + v10) | (*(unsigned __int8 *)(a2 + v10 + 1) << 8)) >> (v6 & 7);
      v12 = (v11 >> 1) & 3;
      if ( v12 == 3 )
        goto LABEL_26;
      goto LABEL_9;
    }
    if ( v10 >= v9 )
      break;
    v11 = *(unsigned __int8 *)(a2 + v10) >> (v6 & 7);
    v12 = (v11 >> 1) & 3;
    if ( v12 == 3 )
    {
LABEL_26:
      v4 = v181;
      v8 = 20;
      goto LABEL_39;
    }
LABEL_9:
    v155 = v11 & 1;
    if ( !v12 )
      goto LABEL_28;
    v13 = a1[2];
    v143 = *(_QWORD *)(v158 + 8);
    v14 = a1[1] + 260LL;
    if ( v13 < v14 )
    {
      v39 = (v13 >> 1) + v14;
      v40 = realloc((void *)*a1, v39);
      if ( !v40 )
        goto LABEL_118;
      a1[2] = v39;
      v15 = v6 + 3;
      *a1 = v40;
      if ( v12 != 1 )
      {
LABEL_12:
        if ( v154 - v15 <= 0xD )
        {
          v153 = 0LL;
          v6 = v15;
          v42 = 0LL;
          FixedDistanceTree = 49;
          v152[0] = 0LL;
          v159 = 0uLL;
          v146 = 0LL;
          ptr = 0uLL;
          goto LABEL_47;
        }
        v16 = v15;
        v17 = v15 & 7;
        v18 = v16 >> 3;
        if ( v18 + 2 >= v9 )
        {
          v45 = 0;
          if ( v18 < v9 )
            v45 = *(unsigned __int8 *)(a2 + v18);
          if ( v18 + 1 < v9 )
            v45 |= *(unsigned __int8 *)(a2 + v18 + 1) << 8;
          v19 = v45 >> v17;
        }
        else
        {
          v19 = ((*(unsigned __int8 *)(a2 + v18 + 2) << 16) | (*(unsigned __int8 *)(a2 + v18 + 1) << 8) | (unsigned int)*(unsigned __int8 *)(a2 + v18)) >> v17;
        }
        v144 = (void *)(v6 + 17);
        v20 = malloc(0x4CuLL);
        v21 = v6 + 17;
        v22 = v20;
        if ( !v20 )
        {
          v42 = 0LL;
          v6 += 17LL;
          FixedDistanceTree = 83;
          v153 = 0LL;
          v152[0] = 0LL;
          v159 = 0uLL;
          v146 = 0LL;
          ptr = 0uLL;
          goto LABEL_47;
        }
        v23 = (v19 >> 10) & 0xF;
        v24 = 3 * (v23 + 4);
        if ( v154 < (unsigned __int64)v144 + v24 || __CFADD__(v144, v24) )
        {
          *(_QWORD *)&v151[8] = 0LL;
          v42 = 0LL;
          v91 = 0LL;
          v92 = 50;
          *(_QWORD *)v151 = 0LL;
          v161 = 0LL;
          v157 = 0LL;
          v153 = 0LL;
          v152[0] = 0LL;
          v159 = 0uLL;
          v146 = 0LL;
          ptr = 0uLL;
          src = 0LL;
        }
        else
        {
          v145 = v19;
          v25 = CLCL_ORDER;
          do
          {
            v28 = v21 >> 3;
            v29 = v21 & 7;
            if ( (v21 >> 3) + 1 < v9 )
            {
              v26 = ((unsigned int)(*(unsigned __int8 *)(a2 + v28) | (*(unsigned __int8 *)(a2 + v28 + 1) << 8)) >> v29) & 7;
            }
            else
            {
              v26 = 0;
              if ( v28 < v9 )
                v26 = (*(unsigned __int8 *)(a2 + v28) >> v29) & 7;
            }
            v27 = *v25;
            v21 += 3LL;
            ++v25;
            v22[v27] = v26;
          }
          while ( v21 != v6 + 3LL * v23 + 29 );
          v95 = v145;
          if ( v23 != 15 )
          {
            v96 = v23 + 4LL;
            do
            {
              v97 = CLCL_ORDER[v96++];
              v22[v97] = 0;
            }
            while ( (_DWORD)v96 != 19 );
          }
          *(_QWORD *)v151 = v22;
          v98 = malloc(0x4CuLL);
          v21 = v6 + 3LL * (v23 + 3) + 20;
          v22 = *(_DWORD **)v151;
          src = v98;
          if ( v98 )
          {
            v99 = _mm_loadu_si128(*(const __m128i **)v151);
            v177 = v98;
            v152[0] = (void *)(v6 + 3LL * (v23 + 3) + 20);
            *v98 = v99;
            v147 = *(void **)v151;
            v98[1] = _mm_loadu_si128((const __m128i *)(*(_QWORD *)v151 + 16LL));
            v100 = _mm_loadu_si128((const __m128i *)(*(_QWORD *)v151 + 32LL));
            v176 = 0LL;
            v98[2] = v100;
            v98[3] = _mm_loadu_si128((const __m128i *)(*(_QWORD *)v151 + 48LL));
            *(__m128i *)((char *)v98 + 60) = _mm_loadu_si128((const __m128i *)(*(_QWORD *)v151 + 60LL));
            v178 = 0x1300000007LL;
            v179 = 0LL;
            v101 = HuffmanTree_makeFromLengths2((__int64)&v176);
            v22 = *(_DWORD **)v151;
            v21 = (unsigned __int64)v152[0];
            v92 = v101;
            v157 = v176;
            v161 = v177;
            *(_OWORD *)v151 = v179;
            if ( v101 )
            {
              v153 = 0LL;
              v42 = 0LL;
              v91 = 0LL;
              v152[0] = 0LL;
              v159 = 0uLL;
              v146 = 0LL;
              ptr = 0uLL;
              src = 0LL;
            }
            else
            {
              v152[0] = v147;
              v148 = (void *)v21;
              v103 = malloc(0x480uLL);
              src = v103;
              v104 = (__m128i *)malloc(0x80uLL);
              v21 = (unsigned __int64)v148;
              v105 = v103;
              v22 = v152[0];
              v91 = v104;
              if ( v103 && v104 )
              {
                v149 = v104;
                v106 = v95 & 0x1F;
                v159.m128i_i64[1] = (__int64)v152[0];
                LODWORD(v153) = v106;
                v107 = 0;
                v159.m128i_i64[0] = v21;
                v108 = v106 + 257;
                LODWORD(v152[0]) = v106 + 258;
                memset(v105, 0, 0x480uLL);
                v109 = v149;
                v110 = v159.m128i_i64[1];
                v21 = v159.m128i_i64[0];
                v150 = 0;
                v111 = -257 - (_DWORD)v153;
                *v109 = 0LL;
                v153 = a1;
                v112 = v109;
                v113 = v111;
                v159.m128i_i64[0] = v110;
                v109[1] = 0LL;
                v109[2] = 0LL;
                v109[3] = 0LL;
                v109[4] = 0LL;
                v109[5] = 0LL;
                v109[6] = 0LL;
                v109[7] = 0LL;
                do
                {
                  v117 = v21 >> 3;
                  v118 = v21 & 7;
                  if ( (v21 >> 3) + 3 < v9 )
                  {
                    v114 = ((*(unsigned __int8 *)(a2 + v117 + 3) << 24) | (*(unsigned __int8 *)(a2 + v117 + 1) << 8) | (*(unsigned __int8 *)(a2 + v117 + 2) << 16) | (unsigned int)*(unsigned __int8 *)(a2 + v117)) >> v118;
                  }
                  else
                  {
                    v119 = 0;
                    if ( v117 < v9 )
                      v119 = *(unsigned __int8 *)(a2 + v117);
                    if ( (v21 >> 3) + 1 < v9 )
                      v119 |= *(unsigned __int8 *)(a2 + v117 + 1) << 8;
                    if ( (v21 >> 3) + 2 < v9 )
                      v119 |= *(unsigned __int8 *)(a2 + v117 + 2) << 16;
                    v114 = v119 >> v118;
                  }
                  v169 = v114;
                  v168 = v21;
                  v165 = a2;
                  v166 = v9;
                  v167 = v154;
                  v115 = huffmanDecodeSymbol((__int64)&v165, *(__int64 *)v151, *(__int64 *)&v151[8]);
                  v21 = v168;
                  if ( v115 > 0xF )
                  {
                    switch ( v115 )
                    {
                      case 0x10u:
                        if ( !v107 )
                        {
                          a1 = v153;
                          v22 = (_DWORD *)v159.m128i_i64[0];
                          v91 = v112;
                          v42 = 0LL;
                          v153 = 0LL;
                          v92 = 54;
                          v152[0] = 0LL;
                          v159 = 0uLL;
                          v146 = 0LL;
                          ptr = 0uLL;
                          goto LABEL_117;
                        }
                        v21 = v168 + 2;
                        if ( v107 < LODWORD(v152[0]) )
                          v127 = *((_DWORD *)src + v107 - 1);
                        else
                          v127 = v112->m128i_i32[v107 - v108 - 1];
                        v128 = v107;
                        v129 = src;
                        v130 = v107 + (unsigned __int64)((v169 & 3) + 3);
                        while ( 1 )
                        {
                          v107 = v128;
                          if ( (unsigned int)v128 >= v116 )
                            break;
                          if ( (unsigned int)v128 < v108 )
                            v129[v128] = v127;
                          else
                            v112->m128i_i32[(unsigned int)(v113 + v128)] = v127;
                          if ( ++v128 == v130 )
                            goto LABEL_140;
                        }
                        v150 = 13;
                        break;
                      case 0x11u:
                        v21 = v168 + 3;
                        v125 = v107 + (v169 & 7) + 3;
                        v126 = (char *)src + 4 * v107;
                        while ( v107 < v116 )
                        {
                          if ( v107 < v108 )
                            *v126 = 0;
                          else
                            v112->m128i_i32[v113 + v107] = 0;
                          ++v107;
                          ++v126;
                          if ( v125 == v107 )
                            goto LABEL_141;
                        }
                        v150 = 14;
                        break;
                      case 0x12u:
                        v21 = v168 + 7;
                        v120 = v107 + (v169 & 0x7F) + 11;
                        v121 = (char *)src + 4 * v107;
                        while ( v107 < v116 )
                        {
                          if ( v107 < v108 )
                            *v121 = 0;
                          else
                            v112->m128i_i32[v113 + v107] = 0;
                          ++v107;
                          ++v121;
                          if ( v107 == v120 )
                            goto LABEL_141;
                        }
                        v150 = 15;
                        break;
                      default:
                        a1 = v153;
                        v22 = (_DWORD *)v159.m128i_i64[0];
                        v91 = v112;
                        v42 = 0LL;
                        v153 = 0LL;
                        v92 = 16;
                        v152[0] = 0LL;
                        v159 = 0uLL;
                        v146 = 0LL;
                        ptr = 0uLL;
                        goto LABEL_117;
                    }
                  }
                  else
                  {
                    if ( v107 >= v108 )
                      v112->m128i_i32[v107 - v108] = v115;
                    else
                      *((_DWORD *)src + v107) = v115;
LABEL_140:
                    ++v107;
                  }
LABEL_141:
                  if ( v154 < v21 )
                  {
                    a1 = v153;
                    v22 = (_DWORD *)v159.m128i_i64[0];
                    v91 = v112;
                    v42 = 0LL;
                    v153 = 0LL;
                    v92 = 50;
                    v152[0] = 0LL;
                    v159 = 0uLL;
                    v146 = 0LL;
                    ptr = 0uLL;
                    goto LABEL_117;
                  }
                }
                while ( v107 < v116 );
                a1 = v153;
                v91 = v112;
                v22 = (_DWORD *)v159.m128i_i64[0];
                if ( v150 )
                {
                  v92 = v150;
                  v42 = 0LL;
                  v153 = 0LL;
                  v152[0] = 0LL;
                  v159 = 0uLL;
                  v146 = 0LL;
                  ptr = 0uLL;
                }
                else if ( *((_DWORD *)src + 256) )
                {
                  v153 = (void *)v159.m128i_i64[0];
                  v152[0] = (void *)v21;
                  v131 = malloc(0x480uLL);
                  v91 = v112;
                  v21 = (unsigned __int64)v152[0];
                  *(_QWORD *)&ptr = v131;
                  v22 = v153;
                  v132 = v131;
                  if ( v131 )
                  {
                    v159.m128i_i64[1] = (__int64)v153;
                    v159.m128i_i64[0] = (__int64)v152[0];
                    v153 = v112;
                    memcpy(v131, src, 0x480uLL);
                    v171 = 0x1200000000FLL;
                    *(_QWORD *)&v170 = 0LL;
                    *((_QWORD *)&v170 + 1) = v132;
                    *(_OWORD *)v152 = 0LL;
                    *(_OWORD *)v172 = 0LL;
                    v133 = HuffmanTree_makeFromLengths2((__int64)&v170);
                    v91 = (__m128i *)v153;
                    v21 = v159.m128i_i64[0];
                    v92 = v133;
                    v42 = v172[1];
                    v22 = (_DWORD *)v159.m128i_i64[1];
                    ptr = v170;
                    v146 = v172[0];
                    if ( v133 )
                    {
                      v153 = 0LL;
                      v152[0] = 0LL;
                      v159 = 0uLL;
                    }
                    else
                    {
                      v162 = (void *)v159.m128i_i64[1];
                      v159.m128i_i64[1] = v159.m128i_i64[0];
                      v134 = (__m128i *)malloc(0x80uLL);
                      v91 = (__m128i *)v153;
                      v21 = v159.m128i_u64[1];
                      v159.m128i_i64[0] = (__int64)v134;
                      v22 = v162;
                      if ( v134 )
                      {
                        v135 = _mm_loadu_si128((const __m128i *)v153);
                        si128 = _mm_load_si128((const __m128i *)v152);
                        v173.m128i_i64[1] = (__int64)v134;
                        v164 = v162;
                        *v134 = v135;
                        v137 = _mm_loadu_si128(v91 + 1);
                        v163 = v21;
                        v134[1] = v137;
                        v138 = _mm_loadu_si128(v91 + 2);
                        v162 = v91;
                        v134[2] = v138;
                        v139 = _mm_loadu_si128(v91 + 3);
                        v173.m128i_i64[0] = 0LL;
                        v134[3] = v139;
                        v140 = _mm_loadu_si128(v91 + 4);
                        v175 = si128;
                        v134[4] = v140;
                        v134[5] = _mm_loadu_si128(v91 + 5);
                        v134[6] = _mm_loadu_si128(v91 + 6);
                        v134[7] = _mm_loadu_si128(v91 + 7);
                        v174 = 0x200000000FLL;
                        v141 = HuffmanTree_makeFromLengths2((__int64)&v173);
                        v91 = (__m128i *)v162;
                        v21 = v163;
                        v92 = v141;
                        v22 = v164;
                        v159 = v173;
                        v153 = (void *)v175.m128i_i64[1];
                        v152[0] = (void *)v175.m128i_i64[0];
                      }
                      else
                      {
                        v159 = 0uLL;
                        v92 = 83;
                        v153 = 0LL;
                        v152[0] = 0LL;
                      }
                    }
                  }
                  else
                  {
                    ptr = 0uLL;
                    v42 = 0LL;
                    v146 = 0LL;
                    v92 = 83;
                    v153 = 0LL;
                    v152[0] = 0LL;
                    v159 = 0uLL;
                  }
                }
                else
                {
                  v153 = 0LL;
                  v42 = 0LL;
                  v92 = 64;
                  v152[0] = 0LL;
                  v159 = 0uLL;
                  v146 = 0LL;
                  ptr = 0uLL;
                }
              }
              else
              {
                v92 = 83;
                v153 = 0LL;
                v152[0] = 0LL;
                v159 = 0uLL;
                v42 = 0LL;
                v146 = 0LL;
                ptr = 0uLL;
              }
            }
          }
          else
          {
            v42 = 0LL;
            v91 = 0LL;
            *(_QWORD *)&v151[8] = 0LL;
            v92 = 83;
            *(_QWORD *)v151 = 0LL;
            v161 = 0LL;
            v157 = 0LL;
            v153 = 0LL;
            v152[0] = 0LL;
            v159 = 0uLL;
            v146 = 0LL;
            ptr = 0uLL;
          }
        }
LABEL_117:
        LODWORD(v164) = v92;
        v163 = v21;
        v162 = v91;
        free(v22);
        free(src);
        free(v162);
        free(v157);
        free(v161);
        free(*(void **)v151);
        free(*(void **)&v151[8]);
        v6 = v163;
        FixedDistanceTree = (int)v164;
        goto LABEL_56;
      }
    }
    else
    {
      v15 = v6 + 3;
      if ( v12 != 1 )
        goto LABEL_12;
    }
    *(_QWORD *)v151 = v15;
    v170 = 0LL;
    *(_OWORD *)v172 = 0LL;
    *(_OWORD *)&v151[8] = 0LL;
    FixedLitLenTree = generateFixedLitLenTree((__int64)&v170);
    v42 = v172[1];
    FixedDistanceTree = FixedLitLenTree;
    ptr = v170;
    v146 = v172[0];
    if ( FixedLitLenTree )
    {
      v153 = 0LL;
      v6 = *(_QWORD *)v151;
      v152[0] = 0LL;
      v159 = 0uLL;
      goto LABEL_47;
    }
    v173 = _mm_load_si128((const __m128i *)&v151[8]);
    v175 = v173;
    v6 = *(_QWORD *)v151;
    FixedDistanceTree = generateFixedDistanceTree((__int64)&v173);
    v159 = v173;
    v153 = (void *)v175.m128i_i64[1];
    v152[0] = (void *)v175.m128i_i64[0];
LABEL_56:
    if ( FixedDistanceTree )
      goto LABEL_47;
    LODWORD(v161) = 0;
    v46 = v9;
    v47 = a2;
    v48 = v46;
    v49 = v154;
    while ( 1 )
    {
      v50 = v6 >> 3;
      v51 = v6 & 7;
      if ( (v6 >> 3) + 4 >= v48 )
      {
        v76 = 0;
        if ( v50 < v48 )
          v76 = *(unsigned __int8 *)(v47 + v50);
        if ( (v6 >> 3) + 1 < v48 )
          v76 |= *(unsigned __int8 *)(v47 + v50 + 1) << 8;
        if ( (v6 >> 3) + 2 < v48 )
          v76 |= *(unsigned __int8 *)(v47 + v50 + 2) << 16;
        if ( (v6 >> 3) + 3 < v48 )
          v76 |= *(unsigned __int8 *)(v47 + v50 + 3) << 24;
        v52 = v76 >> v51;
      }
      else
      {
        v52 = (*(unsigned __int8 *)(v47 + v50 + 4) << 24 << (8 - v51)) | ((unsigned int)((*(unsigned __int8 *)(v47 + v50 + 3) << 24) | *(unsigned __int8 *)(v47 + v50) | (*(unsigned __int8 *)(v47 + v50 + 2) << 16) | (*(unsigned __int8 *)(v47 + v50 + 1) << 8)) >> v51);
      }
      v168 = v6;
      v165 = v47;
      v166 = v48;
      v167 = v49;
      v169 = v52;
      v53 = huffmanDecodeSymbol((__int64)&v165, (__int64)v146, (__int64)v42);
      v6 = v168;
      if ( v53 > 0xFF
        || (v77 = a1[1],
            v78 = (_BYTE *)*a1,
            a1[1] = v77 + 1,
            v78[v77] = v53,
            v53 = huffmanDecodeSymbol((__int64)&v165, (__int64)v146, (__int64)v42),
            v6 = v168,
            v53 > 0xFF) )
      {
        v54 = v53 - 257;
        if ( (unsigned int)v54 > 0x1C )
        {
          if ( v53 != 256 )
          {
            v122 = v48;
            a2 = v47;
            FixedDistanceTree = 16;
            v9 = v122;
            goto LABEL_47;
          }
          v72 = 1;
        }
        else
        {
          v55 = LENGTHBASE[v54];
          v56 = LENGTHEXTRA[v54];
          if ( v56 )
          {
            v87 = v6 >> 3;
            v88 = v6 & 7;
            if ( (v6 >> 3) + 3 >= v48 )
            {
              v90 = 0;
              if ( v87 < v48 )
                v90 = *(unsigned __int8 *)(v47 + v87);
              if ( (v6 >> 3) + 1 < v48 )
                v90 |= *(unsigned __int8 *)(v47 + v87 + 1) << 8;
              if ( (v6 >> 3) + 2 < v48 )
                v90 |= *(unsigned __int8 *)(v47 + v87 + 2) << 16;
              v89 = v90 >> v88;
            }
            else
            {
              v89 = (unsigned int)((*(unsigned __int8 *)(v47 + v87 + 3) << 24) | *(unsigned __int8 *)(v47 + v87) | (*(unsigned __int8 *)(v47 + v87 + 2) << 16) | (*(unsigned __int8 *)(v47 + v87 + 1) << 8)) >> v88;
            }
            v6 += v56;
            v55 += v89 & ~(-1 << v56);
          }
          v57 = v6 >> 3;
          v58 = v6 & 7;
          if ( (v6 >> 3) + 4 >= v48 )
          {
            v86 = 0;
            if ( v57 < v48 )
              v86 = *(unsigned __int8 *)(v47 + v57);
            if ( (v6 >> 3) + 1 < v48 )
              v86 |= *(unsigned __int8 *)(v47 + v57 + 1) << 8;
            if ( (v6 >> 3) + 2 < v48 )
              v86 |= *(unsigned __int8 *)(v47 + v57 + 2) << 16;
            if ( (v6 >> 3) + 3 < v48 )
              v86 |= *(unsigned __int8 *)(v47 + v57 + 3) << 24;
            v59 = v86 >> v58;
          }
          else
          {
            v59 = (*(unsigned __int8 *)(v47 + v57 + 4) << 24 << (8 - v58)) | ((unsigned int)((*(unsigned __int8 *)(v47 + v57 + 3) << 24) | *(unsigned __int8 *)(v47 + v57) | (*(unsigned __int8 *)(v47 + v57 + 2) << 16) | (*(unsigned __int8 *)(v47 + v57 + 1) << 8)) >> v58);
          }
          *(_QWORD *)&v151[8] = v55;
          v168 = v6;
          v169 = v59;
          v60 = huffmanDecodeSymbol((__int64)&v165, (__int64)v152[0], (__int64)v153);
          v6 = v168;
          v61 = *(void **)&v151[8];
          if ( v60 > 0x1D )
          {
            v123 = v48;
            a2 = v47;
            v9 = v123;
            FixedDistanceTree = v60 < 0x20 ? 18 : 16;
            goto LABEL_47;
          }
          v62 = DISTANCEBASE[v60];
          v63 = DISTANCEEXTRA[v60];
          if ( v63 )
          {
            v6 = v63 + v168;
            v62 = (v169 & ~(-1 << v63)) + (unsigned int)v62;
          }
          v64 = a1[1];
          if ( v64 < v62 )
          {
            v124 = v48;
            a2 = v47;
            FixedDistanceTree = 52;
            v9 = v124;
            goto LABEL_47;
          }
          a1[1] = v64 + *(_QWORD *)&v151[8];
          v65 = v64 - v62;
          v66 = (char *)*a1;
          if ( v62 >= (unsigned __int64)v61 )
          {
            memcpy(&v66[v64], &v66[v65], (size_t)v61);
          }
          else
          {
            v157 = v61;
            src = (void *)(v64 - v62);
            *(_QWORD *)&v151[8] = v62;
            memcpy(&v66[v64], &v66[v65], v62);
            v67 = (char *)src;
            v68 = 2LL * *(_QWORD *)&v151[8];
            v69 = (char *)src + (_QWORD)v157 - *(_QWORD *)&v151[8];
            do
            {
              v70 = v67;
              v71 = &(v67++)[v68];
              v71[*a1] = v70[*a1];
            }
            while ( v67 != v69 );
          }
          v72 = 0;
        }
      }
      else
      {
        v79 = a1[1];
        v80 = (_BYTE *)*a1;
        a1[1] = v79 + 1;
        v80[v79] = v53;
        v72 = 0;
      }
      v73 = a1[2];
      v74 = a1[1];
      if ( v73 - v74 > 0x103 || (v81 = v74 + 260, v73 >= v81) )
      {
        if ( v49 < v6 )
          goto LABEL_95;
        goto LABEL_75;
      }
      v82 = (void *)*a1;
      LODWORD(src) = v72;
      *(_QWORD *)&v151[8] = v81 + (v73 >> 1);
      v83 = realloc(v82, *(size_t *)&v151[8]);
      if ( !v83 )
        break;
      v84 = *(_QWORD *)&v151[8];
      v72 = (int)src;
      *a1 = v83;
      a1[2] = v84;
      if ( v49 < v6 )
      {
LABEL_95:
        v85 = v48;
        a2 = v47;
        FixedDistanceTree = 51;
        v9 = v85;
        goto LABEL_47;
      }
LABEL_75:
      if ( v143 && v143 < a1[1] )
      {
        v102 = v48;
        a2 = v47;
        FixedDistanceTree = 109;
        v9 = v102;
        goto LABEL_47;
      }
      if ( v72 )
      {
        v75 = v48;
        a2 = v47;
        FixedDistanceTree = (int)v161;
        v9 = v75;
        goto LABEL_47;
      }
    }
    v142 = v47;
    v9 = v48;
    a2 = v142;
    FixedDistanceTree = 83;
LABEL_47:
    free((void *)ptr);
    free(*((void **)&ptr + 1));
    free(v146);
    free(v42);
    free((void *)v159.m128i_i64[0]);
    free((void *)v159.m128i_i64[1]);
    free(v152[0]);
    free(v153);
    if ( FixedDistanceTree )
    {
      v4 = v181;
      v8 = FixedDistanceTree;
      goto LABEL_39;
    }
LABEL_36:
    v37 = *(_QWORD *)(v158 + 8);
    if ( v37 && v37 < a1[1] )
    {
      v4 = v181;
      v8 = 109;
      goto LABEL_39;
    }
    if ( v155 )
    {
      v4 = v181;
      v8 = 0;
      goto LABEL_39;
    }
  }
  v155 = 0;
LABEL_28:
  v30 = (v6 + 10) >> 3;
  v31 = v30 + 4;
  if ( v30 + 4 >= v9 )
  {
LABEL_49:
    v4 = v181;
    v8 = 52;
  }
  else
  {
    v32 = *(unsigned __int8 *)(a2 + v30) + (*(unsigned __int8 *)(a2 + v30 + 1) << 8);
    if ( *(_DWORD *)(v158 + 4)
      || v32 + *(unsigned __int8 *)(a2 + v30 + 2) + (*(unsigned __int8 *)(a2 + v30 + 3) << 8) == 0xFFFF )
    {
      v33 = v32;
      v34 = a1[2];
      v35 = v32 + a1[1];
      a1[1] = v35;
      if ( v34 < v35 )
      {
        v93 = (v34 >> 1) + v35;
        v94 = realloc((void *)*a1, v93);
        v33 = v32;
        if ( v94 )
        {
          a1[2] = v93;
          v36 = v31 + v32;
          *a1 = v94;
          if ( v9 >= v36 )
            goto LABEL_33;
          goto LABEL_121;
        }
LABEL_118:
        v4 = v181;
        v8 = 83;
      }
      else
      {
        v36 = v31 + v32;
        if ( v9 >= v36 )
        {
LABEL_33:
          if ( v32 )
          {
            v44 = (const void *)(a2 + v31);
            v31 = v36;
            memcpy((void *)(*a1 + a1[1] - v33), v44, v33);
          }
          v6 = 8 * v31;
          goto LABEL_36;
        }
LABEL_121:
        v4 = v181;
        v8 = 23;
      }
    }
    else
    {
      v4 = v181;
      v8 = 21;
    }
  }
LABEL_39:
  if ( v180 != __readfsqword(0x28u) )
    v181 = v4;
  return v8;
}


// --- Function: _ZL24lodepng_zlib_decompressvP8ucvectorPKhmPK25LodePNGDecompressSettings ---
__int64 __fastcall lodepng_zlib_decompressv(unsigned __int8 **a1, unsigned __int8 *a2, unsigned __int64 a3, __int64 a4)
{
  int v6; // ecx
  int v7; // er9
  __int64 result; // rax
  __int64 (__fastcall *v9)(unsigned __int8 **, unsigned __int8 **, __int64, unsigned __int64); // rax
  unsigned __int64 v11; // rdx
  __int64 v12; // rsi
  int v13; // eax
  unsigned int *v14; // r8
  bool v15; // zf
  unsigned __int8 *v16; // r9
  unsigned __int64 v17; // rax
  unsigned int v18; // ecx
  unsigned __int32 v19; // er9
  unsigned int v20; // er8
  unsigned __int8 *v21; // r10
  unsigned int v22; // edx
  unsigned int v23; // ebx
  unsigned __int8 *v24; // rax
  int v25; // esi
  int v26; // ecx
  __int64 v27; // [rsp+8h] [rbp-18h]
  unsigned int *v28; // [rsp+8h] [rbp-18h]
  unsigned __int8 *v29; // [rsp+10h] [rbp-10h]

  if ( a3 <= 1 )
    return 53LL;
  v6 = *a2;
  v7 = a2[1];
  result = 24LL;
  if ( (unsigned int)(-1108378657 * (v7 + (v6 << 8))) <= 0x8421084 )
  {
    if ( (v6 & 0xF) != 8 || (v6 & 0x80u) != 0 )
      return 25LL;
    result = 26LL;
    if ( (v7 & 0x20) == 0 )
    {
      v9 = *(__int64 (__fastcall **)(unsigned __int8 **, unsigned __int8 **, __int64, unsigned __int64))(a4 + 24);
      v11 = a3 - 2;
      v12 = (__int64)(a2 + 2);
      v29 = a2;
      if ( v9 )
      {
        v27 = a4;
        v13 = v9(a1, a1 + 1, v12, a3 - 2);
        v14 = (unsigned int *)v27;
        v15 = v13 == 0;
        v16 = v29;
        v17 = (unsigned __int64)a1[1];
        a1[2] = (unsigned __int8 *)v17;
        if ( !v15 )
          return 110 - (unsigned int)(*(_QWORD *)(v27 + 8) != 0LL && *(_QWORD *)(v27 + 8) < v17);
      }
      else
      {
        v28 = (unsigned int *)a4;
        result = lodepng_inflatev(a1, v12, v11, a4);
        v14 = v28;
        v16 = v29;
        if ( (_DWORD)result )
          return result;
      }
      v18 = *v14;
      result = 0LL;
      if ( !*v14 )
      {
        v19 = _byteswap_ulong(*(_DWORD *)&v16[a3 - 4]);
        v20 = (unsigned int)a1[1];
        if ( v20 )
        {
          v21 = *a1;
          v22 = 1;
          do
          {
            v23 = 5552;
            v24 = v21;
            if ( v20 <= 0x15B0 )
              v23 = v20;
            v20 -= v23;
            do
            {
              v25 = *v24++;
              v22 += v25;
              v18 += v22;
            }
            while ( &v21[v23] != v24 );
            v21 += v23;
            v22 %= 0xFFF1u;
            v18 %= 0xFFF1u;
          }
          while ( v20 );
          v26 = v22 | (v18 << 16);
        }
        else
        {
          v26 = 1;
        }
        result = 58LL;
        if ( v19 == v26 )
          return 0LL;
      }
    }
  }
  return result;
}


// --- Function: _ZL15zlib_decompressPPhPmmPKhmPK25LodePNGDecompressSettings ---
__int64 __fastcall zlib_decompress(
        unsigned __int8 **a1,
        unsigned __int64 *a2,
        __int64 a3,
        unsigned __int8 *a4,
        unsigned __int64 a5,
        __int64 a6)
{
  unsigned __int8 **v6; // r10
  unsigned __int8 *v8; // r11
  __int64 (__fastcall *v10)(unsigned __int8 **, unsigned __int64 *, unsigned __int8 *, unsigned __int64, __int64); // rax
  unsigned __int64 v11; // rdx
  __int64 result; // rax
  unsigned __int64 v13; // rdx
  unsigned __int64 v14; // rax
  unsigned __int8 *v15; // rdi
  __m128i v16; // xmm0
  unsigned __int64 v17; // rsi
  unsigned __int8 *v18; // rax
  __int64 v19; // [rsp+8h] [rbp-50h]
  unsigned __int8 **v20; // [rsp+8h] [rbp-50h]
  size_t v21; // [rsp+8h] [rbp-50h]
  unsigned __int8 **v22; // [rsp+10h] [rbp-48h]
  __int64 v25; // [rsp+28h] [rbp-30h]
  unsigned __int8 *v26; // [rsp+30h] [rbp-28h] BYREF
  __m128i v27; // [rsp+38h] [rbp-20h]
  unsigned __int64 v28; // [rsp+48h] [rbp-10h]

  v6 = a1;
  v8 = a4;
  v10 = *(__int64 (__fastcall **)(unsigned __int8 **, unsigned __int64 *, unsigned __int8 *, unsigned __int64, __int64))(a6 + 16);
  v28 = __readfsqword(0x28u);
  v11 = a5;
  if ( v10 )
  {
    v19 = a6;
    result = v10(a1, a2, a4, a5, a6);
    if ( (_DWORD)result )
    {
      result = 110LL;
      v13 = *(_QWORD *)(v19 + 8);
      if ( v13 )
        return (unsigned int)(v13 >= *a2) + 109;
    }
  }
  else
  {
    v14 = *a2;
    v15 = *a1;
    v16 = (__m128i)*a2;
    v26 = v15;
    v27 = _mm_unpacklo_epi64(v16, v16);
    if ( a3 )
    {
      v17 = v14 + a3;
      v27.m128i_i64[0] = v17;
      if ( v14 < v17 )
      {
        v25 = a6;
        v22 = v6;
        v21 = (v14 >> 1) + v17;
        v18 = (unsigned __int8 *)realloc(v15, v21);
        v6 = v22;
        v8 = a4;
        v11 = a5;
        a6 = v25;
        if ( v18 )
        {
          v27.m128i_i64[1] = v21;
          v26 = v18;
        }
        v14 = *a2;
      }
      v27.m128i_i64[0] = v14;
    }
    v20 = v6;
    result = lodepng_zlib_decompressv(&v26, v8, v11, a6);
    *v20 = v26;
    *a2 = v27.m128i_i64[0];
  }
  return result;
}


// --- Function: _ZL14readChunk_zTXtP11LodePNGInfoPK22LodePNGDecoderSettingsPKhm ---
__int64 __fastcall readChunk_zTXt(__int64 a1, const __m128i *a2, _BYTE *a3, unsigned __int64 a4)
{
  __int64 v4; // r12
  __int64 v5; // r13
  __int64 v6; // r14
  size_t v7; // r15
  __int64 v8; // rax
  __int64 v10; // rbx
  int v11; // eax
  unsigned __int64 v12; // r14
  unsigned __int8 *v13; // rbp
  char *v14; // r10
  unsigned int v15; // ebx
  char *v17; // rax
  char *v18; // rax
  int v19; // eax
  int v20; // edx
  unsigned int v21; // eax
  int v22; // [rsp+10h] [rbp-88h]
  const char *v23; // [rsp+18h] [rbp-80h]
  unsigned __int8 *v24; // [rsp+20h] [rbp-78h] BYREF
  size_t v25; // [rsp+28h] [rbp-70h] BYREF
  __int128 v26[2]; // [rsp+30h] [rbp-68h] BYREF
  __int64 v27; // [rsp+50h] [rbp-48h]
  unsigned __int64 v28; // [rsp+58h] [rbp-40h]
  __int64 v29; // [rsp+78h] [rbp-20h]
  __int64 v30; // [rsp+80h] [rbp-18h]
  __int64 v31; // [rsp+88h] [rbp-10h]
  size_t v32; // [rsp+90h] [rbp-8h]

  v28 = __readfsqword(0x28u);
  v8 = a2[2].m128i_i64[0];
  v26[0] = (__int128)_mm_loadu_si128(a2);
  v24 = 0LL;
  v27 = v8;
  v25 = 0LL;
  v26[1] = (__int128)_mm_loadu_si128(a2 + 1);
  if ( a4 )
  {
    v4 = (__int64)a2;
    v10 = 0LL;
    v31 = v6;
    while ( 1 )
    {
      v11 = v10;
      if ( !a3[v10] )
        break;
      if ( a4 == ++v10 )
      {
        v12 = (unsigned int)(++v11 + 2);
        if ( v12 >= a4 )
          goto LABEL_14;
        goto LABEL_6;
      }
    }
    v12 = (unsigned int)(v10 + 2);
    if ( v12 >= a4 )
    {
LABEL_14:
      v6 = v31;
      goto LABEL_15;
    }
LABEL_6:
    if ( (unsigned int)(v11 - 1) <= 0x4E )
    {
      v7 = (unsigned int)(v11 + 1);
      v22 = a4;
      v17 = (char *)malloc(v7);
      v14 = v17;
      if ( v17 )
      {
        v18 = (char *)memcpy(v17, a3, (v10 == 0) + v10);
        v18[v10] = 0;
        v14 = v18;
        if ( a3[v7] )
        {
          v13 = 0LL;
          v15 = 72;
          v6 = v31;
        }
        else
        {
          v23 = v18;
          *((_QWORD *)&v26[0] + 1) = a2[4].m128i_i64[0];
          v19 = zlib_decompress(&v24, &v25, 0LL, &a3[v12], (unsigned int)(v22 - v12), (__int64)v26);
          v13 = v24;
          v14 = (char *)v23;
          if ( v19 )
          {
            v20 = 112;
            if ( *((_QWORD *)&v26[0] + 1) >= v25 )
              v20 = v19;
            v6 = v31;
            v15 = v20;
          }
          else
          {
            v21 = lodepng_add_text_sized(a1, v23, v24, v25);
            v13 = v24;
            v14 = (char *)v23;
            v15 = v21;
            v6 = v31;
          }
        }
      }
      else
      {
        v13 = 0LL;
        v15 = 83;
        v6 = v31;
      }
    }
    else
    {
      v13 = 0LL;
      v14 = 0LL;
      v15 = 89;
      v6 = v31;
    }
  }
  else
  {
LABEL_15:
    v13 = 0LL;
    v14 = 0LL;
    v15 = 75;
  }
  free(v14);
  free(v13);
  if ( v28 != __readfsqword(0x28u) )
  {
    v29 = v4;
    v30 = v5;
    v31 = v6;
    v32 = v7;
  }
  return v15;
}


// --- Function: _ZL14readChunk_iTXtP11LodePNGInfoPK22LodePNGDecoderSettingsPKhm ---
__int64 __fastcall readChunk_iTXt(__int64 a1, const __m128i *a2, _BYTE *a3, unsigned __int64 a4)
{
  __int64 v4; // r14
  unsigned __int64 v5; // r15
  __int64 v6; // rax
  __int64 v8; // r12
  int v9; // er8
  size_t v10; // rbp
  char *v11; // rax
  char *v12; // r13
  int v13; // er8
  unsigned int v14; // edx
  unsigned __int64 v15; // rax
  unsigned int v16; // ebp
  char *v17; // rax
  char *v18; // r12
  int v19; // er8
  size_t v20; // r9
  size_t v21; // rcx
  char *v22; // rcx
  unsigned int v23; // edx
  __int64 v24; // rax
  char *v25; // rbp
  size_t v26; // rsi
  size_t v27; // r8
  unsigned int v28; // ecx
  unsigned int v29; // ecx
  char *v30; // r8
  int v31; // edx
  __int64 v32; // rax
  bool v33; // cf
  unsigned __int8 *v34; // rcx
  __int64 v35; // rax
  int v36; // eax
  int v37; // edx
  unsigned int v38; // ebx
  char *v40; // rax
  char *v41; // rax
  char *v42; // rax
  int v43; // [rsp+14h] [rbp-94h]
  char v44; // [rsp+14h] [rbp-94h]
  size_t n; // [rsp+18h] [rbp-90h]
  unsigned int na; // [rsp+18h] [rbp-90h]
  size_t nc; // [rsp+18h] [rbp-90h]
  unsigned int nb; // [rsp+18h] [rbp-90h]
  int v49; // [rsp+20h] [rbp-88h]
  int v50; // [rsp+20h] [rbp-88h]
  unsigned int v51; // [rsp+20h] [rbp-88h]
  size_t v52; // [rsp+20h] [rbp-88h]
  int v53; // [rsp+20h] [rbp-88h]
  size_t v54; // [rsp+20h] [rbp-88h]
  size_t v55; // [rsp+28h] [rbp-80h]
  size_t v56; // [rsp+28h] [rbp-80h]
  unsigned int v57; // [rsp+28h] [rbp-80h]
  unsigned int v58; // [rsp+28h] [rbp-80h]
  void *ptr; // [rsp+30h] [rbp-78h] BYREF
  size_t v60; // [rsp+38h] [rbp-70h] BYREF
  __int128 v61[2]; // [rsp+40h] [rbp-68h] BYREF
  __int64 v62; // [rsp+60h] [rbp-48h]
  unsigned __int64 v63; // [rsp+68h] [rbp-40h]
  __int64 v64; // [rsp+98h] [rbp-10h]
  unsigned __int64 v65; // [rsp+A0h] [rbp-8h]

  v63 = __readfsqword(0x28u);
  v6 = a2[2].m128i_i64[0];
  v61[0] = (__int128)_mm_loadu_si128(a2);
  v62 = v6;
  v61[1] = (__int128)_mm_loadu_si128(a2 + 1);
  if ( a4 <= 4 )
  {
    v25 = 0LL;
    v18 = 0LL;
    v12 = 0LL;
    v38 = 30;
  }
  else
  {
    v4 = (__int64)a2;
    v8 = 0LL;
    v5 = a4;
    while ( 1 )
    {
      v9 = v8;
      if ( !a3[v8] )
        break;
      if ( a4 == ++v8 )
      {
        ++v9;
        break;
      }
    }
    if ( (unsigned int)(v9 + 3) >= a4 )
    {
      v25 = 0LL;
      v18 = 0LL;
      v12 = 0LL;
      v38 = 75;
    }
    else if ( (unsigned int)(v9 - 1) > 0x4E )
    {
      v25 = 0LL;
      v18 = 0LL;
      v12 = 0LL;
      v38 = 89;
    }
    else
    {
      v10 = (unsigned int)(v9 + 1);
      v43 = v9;
      n = (unsigned int)(v9 + 3);
      v11 = (char *)malloc(v10);
      v12 = v11;
      if ( v11 )
      {
        memcpy(v11, a3, (v8 == 0) + v8);
        v13 = v43;
        v12[v8] = 0;
        if ( a3[v43 + 2] )
        {
          v25 = 0LL;
          v18 = 0LL;
          v38 = 72;
        }
        else
        {
          v14 = 0;
          v44 = a3[v10];
          v15 = n;
          while ( a3[v15] )
          {
            ++v15;
            v16 = v14 + 1;
            if ( v15 >= v5 )
            {
              v53 = v13;
              v40 = (char *)malloc(v14 + 2);
              v20 = n;
              v19 = v53;
              v18 = v40;
              if ( v40 )
              {
                v21 = v16;
LABEL_17:
                v50 = v19;
                nc = v21;
                memcpy(v18, &a3[v20], v21);
                v19 = v50;
                v22 = &v18[nc];
                goto LABEL_18;
              }
LABEL_52:
              v25 = 0LL;
              goto LABEL_49;
            }
            ++v14;
          }
          v49 = v13;
          v55 = n;
          na = v14;
          v17 = (char *)malloc(v14 + 1);
          v18 = v17;
          if ( !v17 )
            goto LABEL_52;
          v19 = v49;
          if ( na )
          {
            v20 = v55;
            v21 = na;
            v16 = na;
            goto LABEL_17;
          }
          v22 = v17;
          v16 = 0;
LABEL_18:
          *v22 = 0;
          v23 = 0;
          nb = v19 + v16 + 4;
          v24 = nb;
          if ( nb < v5 )
          {
            while ( 1 )
            {
              if ( !a3[v24] )
              {
                v56 = v19 + v16 + 4;
                v51 = v23;
                v25 = (char *)malloc(v23 + 1);
                if ( !v25 )
                  goto LABEL_49;
                if ( v51 )
                {
                  v26 = v56;
                  v27 = v51;
                  v28 = v51;
LABEL_26:
                  v57 = v28;
                  v52 = v27;
                  memcpy(v25, &a3[v26], v27);
                  v29 = v57;
                  v30 = &v25[v52];
                  goto LABEL_27;
                }
                goto LABEL_47;
              }
              if ( ++v24 >= v5 )
                break;
              ++v23;
            }
            v58 = v23 + 1;
            v54 = v19 + v16 + 4;
            v41 = (char *)malloc(v23 + 2);
            v26 = v54;
            v28 = v58;
            v25 = v41;
            if ( v41 )
            {
              v27 = v58;
              goto LABEL_26;
            }
            goto LABEL_49;
          }
          v42 = (char *)malloc(1uLL);
          v25 = v42;
          if ( !v42 )
          {
LABEL_49:
            v38 = 83;
            goto LABEL_36;
          }
LABEL_47:
          v30 = v25;
          v29 = 0;
LABEL_27:
          v31 = 0;
          *v30 = 0;
          v32 = nb + v29 + 1;
          v33 = (unsigned int)v5 < (unsigned int)v32;
          LODWORD(v5) = v5 - v32;
          v34 = &a3[v32];
          if ( !v33 )
            v31 = v5;
          if ( v44 )
          {
            v35 = *(_QWORD *)(v4 + 64);
            ptr = 0LL;
            v60 = 0LL;
            *((_QWORD *)&v61[0] + 1) = v35;
            v36 = zlib_decompress((unsigned __int8 **)&ptr, &v60, 0LL, v34, v31, (__int64)v61);
            if ( v36 )
            {
              v37 = 112;
              if ( *((_QWORD *)&v61[0] + 1) >= v60 )
                v37 = v36;
              v38 = v37;
            }
            else
            {
              v38 = lodepng_add_itext_sized(a1, v12, v18, v25, ptr, v60);
            }
            free(ptr);
          }
          else
          {
            v38 = lodepng_add_itext_sized(a1, v12, v18, v25, &a3[v32], v31);
          }
        }
      }
      else
      {
        v25 = 0LL;
        v18 = 0LL;
        v38 = 83;
      }
    }
  }
LABEL_36:
  free(v12);
  free(v18);
  free(v25);
  if ( v63 != __readfsqword(0x28u) )
  {
    v64 = v4;
    v65 = v5;
  }
  return v38;
}


// --- Function: _ZL8unfilterPhPKhjjj ---
__int64 __fastcall unfilter(
        unsigned __int8 *a1,
        const unsigned __int8 *a2,
        unsigned int a3,
        int a4,
        unsigned int a5,
        __m128i a6,
        double a7,
        __m128i a8,
        __m128i a9,
        double a10,
        __m128i inserted)
{
  const unsigned __int8 *v11; // r11
  unsigned __int8 *v12; // r10
  int v13; // esi
  __int64 v14; // rbp
  unsigned __int8 *v15; // r14
  unsigned __int64 v16; // r15
  unsigned __int64 v17; // r9
  unsigned __int8 *v18; // r13
  const unsigned __int8 *v19; // rdx
  __int64 v20; // rax
  __int64 v21; // rcx
  const unsigned __int8 *v22; // r12
  unsigned int v23; // ebx
  unsigned __int16 v24; // dx
  int v25; // edi
  int v26; // esi
  __m128i v27; // xmm0
  __m128i v28; // xmm0
  unsigned __int64 v29; // rdx
  __m128i v30; // xmm1
  int v31; // er8
  unsigned __int8 *j; // rcx
  __int64 v34; // rax
  __int64 v35; // rax
  __int64 v36; // rax
  __int64 i; // rax
  __int64 v38; // rax
  __int64 v39; // rax
  __int64 v40; // rax
  __int64 k; // rax
  int v42; // edi
  int v43; // er8
  int v44; // er9
  unsigned __int64 v45; // rdi
  unsigned __int8 *v46; // r12
  unsigned __int8 *v47; // rbx
  const unsigned __int8 *v48; // r8
  unsigned __int8 v49; // cl
  unsigned __int8 v50; // r15
  unsigned __int8 v51; // r14
  unsigned __int8 v52; // r13
  unsigned __int8 v53; // bp
  unsigned __int8 v54; // r10
  __int16 v55; // si
  __int16 v56; // di
  __int16 v57; // r9
  bool v58; // cc
  unsigned __int8 v59; // al
  __int16 v60; // si
  unsigned __int8 v61; // r11
  __int16 v62; // di
  __int16 v63; // r9
  bool v64; // cc
  unsigned __int8 v65; // di
  __int16 v66; // si
  __int16 v67; // di
  __int16 v68; // r9
  bool v69; // cc
  __int16 v70; // si
  __int16 v71; // di
  __int16 v72; // r9
  bool v73; // cc
  __int16 v74; // si
  __int16 v75; // di
  __int16 v76; // r9
  bool v77; // cc
  __int16 v78; // si
  __int16 v79; // di
  __int16 v80; // r9
  bool v81; // cc
  __int16 v82; // si
  __int16 v83; // di
  __int16 v84; // r9
  bool v85; // cc
  __int16 v86; // si
  __int16 v87; // di
  __int16 v88; // r9
  bool v89; // cc
  unsigned __int8 v90; // al
  unsigned __int8 v91; // si
  char v92; // al
  unsigned __int8 v93; // si
  unsigned __int64 v94; // rdx
  unsigned __int8 *v95; // r12
  int v96; // ebp
  int v97; // er8
  unsigned __int8 v98; // bl
  unsigned __int8 v99; // cl
  __int16 v100; // si
  __int16 v101; // di
  int v102; // eax
  __int16 v103; // r8
  bool v104; // cc
  unsigned __int8 v105; // cl
  unsigned __int8 v106; // r12
  __int64 v107; // rdx
  unsigned __int8 v108; // r9
  unsigned __int8 v109; // r10
  int v110; // er8
  unsigned __int8 v111; // bp
  unsigned __int8 v112; // r13
  int v113; // er15
  __int16 v114; // si
  __int16 v115; // di
  int v116; // eax
  __int16 v117; // r8
  bool v118; // cc
  __int16 v119; // si
  __int16 v120; // di
  __int16 v121; // r8
  bool v122; // cc
  unsigned __int8 v123; // bl
  unsigned __int8 v124; // r12
  unsigned __int8 v125; // r8
  __int64 v126; // rax
  unsigned __int8 v127; // r9
  unsigned __int8 v128; // r10
  unsigned __int8 v129; // r11
  unsigned __int8 v130; // r14
  unsigned __int8 v131; // r13
  int v132; // ebp
  int v133; // edi
  __int16 v134; // cx
  __int16 v135; // si
  int v136; // edx
  __int16 v137; // di
  bool v138; // cc
  __int16 v139; // cx
  __int16 v140; // si
  __int16 v141; // di
  bool v142; // cc
  __int16 v143; // cx
  __int16 v144; // si
  __int16 v145; // di
  bool v146; // cc
  const unsigned __int8 *v147; // rdi
  unsigned __int8 *v148; // rcx
  unsigned __int8 v149; // r12
  unsigned __int8 *v150; // r8
  int v151; // edx
  unsigned __int8 v152; // r15
  unsigned __int8 v153; // r11
  unsigned __int8 v154; // r14
  unsigned __int8 v155; // r13
  int v156; // ebp
  int v157; // ebx
  int v158; // er10
  int v159; // er9
  int v160; // esi
  __int16 v161; // r9
  int v162; // eax
  __int16 v163; // r10
  bool v164; // cc
  int v165; // esi
  __int16 v166; // r9
  __int16 v167; // r10
  bool v168; // cc
  int v169; // esi
  __int16 v170; // r9
  __int16 v171; // r10
  bool v172; // cc
  int v173; // esi
  __int16 v174; // r9
  __int16 v175; // r10
  bool v176; // cc
  unsigned __int8 *v177; // rdi
  unsigned __int8 *v178; // r9
  unsigned __int8 v179; // r12
  const unsigned __int8 *v180; // r8
  unsigned __int8 v181; // r15
  unsigned __int8 v182; // r14
  unsigned __int8 v183; // r13
  unsigned __int8 v184; // bp
  unsigned __int8 v185; // bl
  unsigned __int8 v186; // cl
  int v187; // esi
  int v188; // er11
  __int16 v189; // r10
  int v190; // edx
  int v191; // edx
  __int16 v192; // r10
  int v193; // eax
  __int16 v194; // r11
  bool v195; // cc
  int v196; // edx
  __int16 v197; // r10
  __int16 v198; // r11
  bool v199; // cc
  __int16 v200; // dx
  __int16 v201; // r10
  __int16 v202; // r11
  bool v203; // cc
  __int16 v204; // dx
  __int16 v205; // r10
  __int16 v206; // r11
  bool v207; // cc
  __int16 v208; // dx
  int v209; // er10
  __int16 v210; // r11
  bool v211; // cc
  unsigned __int8 v212; // al
  __int16 v213; // dx
  int v214; // er10
  __int16 v215; // r11
  bool v216; // cc
  unsigned __int8 v217; // al
  unsigned __int8 v218; // cl
  unsigned __int8 v219; // al
  unsigned __int8 v220; // bl
  unsigned __int8 v221; // dl
  __int64 v222; // rdi
  int v223; // er13
  int v224; // er8
  unsigned __int8 v225; // r12
  __int16 v226; // cx
  __int16 v227; // si
  int v228; // eax
  __int16 v229; // r8
  bool v230; // cc
  const unsigned __int8 *v231; // r11
  unsigned int v232; // er9
  unsigned int v233; // ebx
  int v234; // esi
  __m128i v235; // xmm0
  unsigned __int64 v236; // rdx
  __m128i v237; // xmm1
  unsigned __int64 v238; // [rsp+0h] [rbp-120h]
  unsigned __int8 v239; // [rsp+0h] [rbp-120h]
  unsigned __int8 *v240; // [rsp+0h] [rbp-120h]
  unsigned __int8 v241; // [rsp+0h] [rbp-120h]
  unsigned __int8 v242; // [rsp+0h] [rbp-120h]
  unsigned __int8 v243; // [rsp+0h] [rbp-120h]
  unsigned __int8 v245; // [rsp+10h] [rbp-110h]
  int v246; // [rsp+10h] [rbp-110h]
  unsigned __int64 v247; // [rsp+10h] [rbp-110h]
  unsigned __int8 v248; // [rsp+10h] [rbp-110h]
  unsigned __int8 v249; // [rsp+10h] [rbp-110h]
  int v250; // [rsp+10h] [rbp-110h]
  unsigned __int64 v251; // [rsp+10h] [rbp-110h]
  int v252; // [rsp+18h] [rbp-108h]
  unsigned __int8 v253; // [rsp+18h] [rbp-108h]
  __int64 v254; // [rsp+18h] [rbp-108h]
  unsigned __int64 v255; // [rsp+18h] [rbp-108h]
  unsigned __int8 *v256; // [rsp+18h] [rbp-108h]
  unsigned __int8 v257; // [rsp+18h] [rbp-108h]
  unsigned __int8 v258; // [rsp+18h] [rbp-108h]
  unsigned __int8 *v259; // [rsp+18h] [rbp-108h]
  int v260; // [rsp+18h] [rbp-108h]
  unsigned __int8 v261; // [rsp+20h] [rbp-100h]
  int v262; // [rsp+20h] [rbp-100h]
  unsigned __int8 *v263; // [rsp+20h] [rbp-100h]
  unsigned __int8 v264; // [rsp+20h] [rbp-100h]
  unsigned __int8 v265; // [rsp+20h] [rbp-100h]
  unsigned __int8 *v266; // [rsp+20h] [rbp-100h]
  const unsigned __int8 *v267; // [rsp+20h] [rbp-100h]
  unsigned __int8 v268; // [rsp+28h] [rbp-F8h]
  unsigned __int64 v269; // [rsp+28h] [rbp-F8h]
  const unsigned __int8 *v270; // [rsp+28h] [rbp-F8h]
  unsigned __int8 v271; // [rsp+28h] [rbp-F8h]
  unsigned __int8 v272; // [rsp+28h] [rbp-F8h]
  unsigned __int8 v273; // [rsp+30h] [rbp-F0h]
  unsigned __int64 v274; // [rsp+30h] [rbp-F0h]
  unsigned __int64 v275; // [rsp+30h] [rbp-F0h]
  unsigned __int8 v276; // [rsp+30h] [rbp-F0h]
  unsigned __int8 v277; // [rsp+38h] [rbp-E8h]
  unsigned __int8 *v278; // [rsp+38h] [rbp-E8h]
  int v279; // [rsp+38h] [rbp-E8h]
  unsigned __int64 v280; // [rsp+38h] [rbp-E8h]
  unsigned __int8 v281; // [rsp+38h] [rbp-E8h]
  unsigned __int8 v282; // [rsp+40h] [rbp-E0h]
  __int64 v283; // [rsp+40h] [rbp-E0h]
  unsigned __int8 *v284; // [rsp+40h] [rbp-E0h]
  unsigned __int64 v285; // [rsp+40h] [rbp-E0h]
  unsigned __int8 v286; // [rsp+40h] [rbp-E0h]
  unsigned __int8 v287; // [rsp+48h] [rbp-D8h]
  __int64 v288; // [rsp+48h] [rbp-D8h]
  int v289; // [rsp+48h] [rbp-D8h]
  unsigned __int8 v290; // [rsp+48h] [rbp-D8h]
  unsigned __int8 v291; // [rsp+50h] [rbp-D0h]
  unsigned __int64 v292; // [rsp+50h] [rbp-D0h]
  unsigned __int8 v293; // [rsp+50h] [rbp-D0h]
  unsigned __int8 v294; // [rsp+58h] [rbp-C8h]
  unsigned __int8 *v295; // [rsp+58h] [rbp-C8h]
  unsigned __int8 v296; // [rsp+60h] [rbp-C0h]
  unsigned __int64 v297; // [rsp+60h] [rbp-C0h]
  unsigned __int8 v298; // [rsp+60h] [rbp-C0h]
  unsigned __int8 v299; // [rsp+68h] [rbp-B8h]
  unsigned __int8 *v300; // [rsp+68h] [rbp-B8h]
  __int64 v301; // [rsp+68h] [rbp-B8h]
  unsigned __int8 v302; // [rsp+70h] [rbp-B0h]
  const unsigned __int8 *v303; // [rsp+70h] [rbp-B0h]
  unsigned __int64 v304; // [rsp+70h] [rbp-B0h]
  int v305; // [rsp+78h] [rbp-A8h]
  unsigned __int8 *v306; // [rsp+78h] [rbp-A8h]
  unsigned __int64 v307; // [rsp+78h] [rbp-A8h]
  unsigned __int8 v308; // [rsp+80h] [rbp-A0h]
  __int64 v309; // [rsp+80h] [rbp-A0h]
  int v310; // [rsp+80h] [rbp-A0h]
  unsigned __int8 v311; // [rsp+88h] [rbp-98h]
  unsigned __int8 *v312; // [rsp+88h] [rbp-98h]
  unsigned __int8 v313; // [rsp+90h] [rbp-90h]
  unsigned __int8 *v314; // [rsp+90h] [rbp-90h]
  unsigned __int8 v315; // [rsp+98h] [rbp-88h]
  const unsigned __int8 *v316; // [rsp+98h] [rbp-88h]
  unsigned __int64 v317; // [rsp+A0h] [rbp-80h]
  unsigned __int8 *v318; // [rsp+A0h] [rbp-80h]
  unsigned __int64 v319; // [rsp+A8h] [rbp-78h]
  __int64 v320; // [rsp+A8h] [rbp-78h]
  unsigned int v321; // [rsp+B0h] [rbp-70h]
  int v322; // [rsp+B4h] [rbp-6Ch]
  unsigned __int64 v323; // [rsp+B8h] [rbp-68h]
  unsigned __int8 *v324; // [rsp+C0h] [rbp-60h]
  unsigned __int64 v325; // [rsp+C8h] [rbp-58h]
  unsigned __int8 *v326; // [rsp+D0h] [rbp-50h]
  const unsigned __int8 *v327; // [rsp+D8h] [rbp-48h]
  unsigned __int8 *v328; // [rsp+E0h] [rbp-40h]
  __int64 v329; // [rsp+E8h] [rbp-38h]

  if ( !a4 )
    return 0LL;
  v11 = a2 + 1;
  v12 = 0LL;
  v13 = 0;
  v321 = (a5 + 7) >> 3;
  v14 = v321;
  v15 = a1;
  v16 = ((a5 * (a3 & 7) + 7) >> 3) + a5 * (unsigned __int64)(a3 >> 3);
  v17 = v16 + 1;
  v18 = &a1[-v321];
  while ( 2 )
  {
    v19 = v11;
    switch ( *(v11 - 1) )
    {
      case 0u:
LABEL_32:
        if ( v16 )
        {
          for ( i = 0LL; i != v16; ++i )
            v15[i] = v11[i];
        }
        goto LABEL_16;
      case 1u:
LABEL_25:
        if ( v321 )
        {
LABEL_26:
          v35 = 0LL;
          do
          {
            v15[v35] = v19[v35];
            ++v35;
          }
          while ( v14 != v35 );
        }
        if ( v14 != v16 )
        {
          v36 = v14;
          do
          {
            v15[v36] = v19[v36] + v18[v36];
            ++v36;
          }
          while ( v16 != v36 );
        }
        goto LABEL_16;
      case 2u:
LABEL_21:
        v34 = 0LL;
        if ( v12 )
        {
          if ( v16 )
          {
            do
            {
              v15[v34] = v11[v34] + v12[v34];
              ++v34;
            }
            while ( v16 != v34 );
          }
        }
        else if ( v16 )
        {
          do
          {
            v15[v34] = v11[v34];
            ++v34;
          }
          while ( v16 != v34 );
        }
        goto LABEL_16;
      case 3u:
LABEL_5:
        if ( v12 )
        {
          if ( !v321 )
          {
            v21 = 0LL;
            v20 = 0LL;
            goto LABEL_14;
          }
LABEL_7:
          v20 = 0LL;
          do
          {
            v15[v20] = v19[v20] + (v12[v20] >> 1);
            ++v20;
          }
          while ( v14 != v20 );
          if ( v321 <= 3 )
          {
            if ( v321 == 3 )
            {
              v21 = 0LL;
              v20 = 3LL;
              if ( v16 > 5 )
              {
                v251 = v17;
                v260 = v13;
                v267 = v11;
                v231 = v19;
                do
                {
                  v232 = *(unsigned __int16 *)&v15[v21];
                  v233 = *(unsigned __int16 *)&v12[v20];
                  inserted = _mm_insert_epi16(inserted, 0x101u, 0);
                  v234 = v15[v21 + 2];
                  v21 += 3LL;
                  v235 = _mm_and_si128(
                           _mm_and_si128(_mm_insert_epi16(a6, (unsigned __int16)v233, 0), _mm_cvtsi32_si128(v232)),
                           inserted);
                  LOBYTE(v233) = ((unsigned __int8)v232 >> 1) + ((unsigned __int8)v233 >> 1);
                  BYTE1(v233) = (BYTE1(v232) >> 1) + (BYTE1(v233) >> 1);
                  v236 = v20 + 5;
                  v237 = _mm_add_epi8(_mm_cvtsi32_si128(v233), v235);
                  a6 = _mm_insert_epi16(v235, *(unsigned __int16 *)&v231[v20], 0);
                  v15[v20 + 2] = ((v12[v20 + 2] + v234) >> 1) + v231[v20 + 2];
                  *(_WORD *)&v15[v20] = _mm_cvtsi128_si32(_mm_add_epi8(v237, a6));
                  v20 += 3LL;
                }
                while ( v236 < v16 );
                v19 = v231;
                v17 = v251;
                v13 = v260;
                v11 = v267;
              }
              goto LABEL_14;
            }
            if ( v321 == 2 )
            {
              v21 = 0LL;
              v20 = 2LL;
              if ( v16 > 3 )
              {
                v238 = v17;
                do
                {
                  v42 = v15[v21 + 1];
                  v43 = v15[v21];
                  v21 += 2LL;
                  v44 = ((v12[v20 + 1] + v42) >> 1) + v19[v20 + 1];
                  v45 = v20 + 3;
                  v15[v20] = v19[v20] + ((v12[v20] + v43) >> 1);
                  v15[v20 + 1] = v44;
                  v20 += 2LL;
                }
                while ( v45 < v16 );
                v17 = v238;
              }
              goto LABEL_14;
            }
          }
          else if ( v321 + 3 < v16 )
          {
            v21 = 0LL;
            v22 = v19;
            v252 = v13;
            do
            {
              v23 = *(unsigned __int16 *)&v12[v20];
              v24 = *(_WORD *)&v15[v21];
              a8 = _mm_insert_epi16(a8, v24, 0);
              a9 = _mm_insert_epi16(a9, 0x101u, 0);
              v25 = v15[v21 + 2];
              v26 = v15[v21 + 3];
              v21 += 4LL;
              v27 = _mm_insert_epi16(a6, (unsigned __int16)v23, 0);
              LOBYTE(v23) = ((unsigned __int8)v24 >> 1) + ((unsigned __int8)v23 >> 1);
              BYTE1(v23) = (HIBYTE(v24) >> 1) + (BYTE1(v23) >> 1);
              v28 = _mm_and_si128(_mm_and_si128(v27, a8), a9);
              v29 = v20 + 7;
              v30 = _mm_add_epi8(_mm_cvtsi32_si128(v23), v28);
              a6 = _mm_insert_epi16(v28, *(unsigned __int16 *)&v22[v20], 0);
              v31 = ((v12[v20 + 3] + v26) >> 1) + v22[v20 + 3];
              v15[v20 + 2] = ((v12[v20 + 2] + v25) >> 1) + v22[v20 + 2];
              v15[v20 + 3] = v31;
              *(_WORD *)&v15[v20] = _mm_cvtsi128_si32(_mm_add_epi8(v30, a6));
              v20 += 4LL;
            }
            while ( v29 < v16 );
            v13 = v252;
            v19 = v22;
LABEL_14:
            for ( j = &v15[v21 - v20]; v16 != v20; ++v20 )
              v15[v20] = v19[v20] + ((v12[v20] + j[v20]) >> 1);
            goto LABEL_16;
          }
          v21 = 0LL;
          goto LABEL_14;
        }
        if ( v321 )
        {
LABEL_40:
          v38 = 0LL;
          do
          {
            v15[v38] = v19[v38];
            ++v38;
          }
          while ( v14 != v38 );
        }
        if ( v14 != v16 )
        {
          v39 = v14;
          do
          {
            v15[v39] = v19[v39] + (v18[v39] >> 1);
            ++v39;
          }
          while ( v16 != v39 );
        }
        goto LABEL_16;
      case 4u:
        if ( !v12 )
        {
LABEL_46:
          if ( !v321 )
            goto LABEL_49;
          goto LABEL_47;
        }
        switch ( v14 )
        {
          case 1LL:
            v266 = v15;
LABEL_381:
            v220 = 0;
            v221 = 0;
            v222 = 0LL;
            if ( v16 )
            {
              v250 = v13;
              v259 = v18;
              do
              {
                v223 = v12[v222];
                v224 = v220;
                v225 = v220;
                v220 = v12[v222];
                v226 = v224 - v223;
                if ( v224 - v223 < 0 )
                  v226 = v223 - v224;
                v227 = v224 - v221;
                if ( v224 - v221 < 0 )
                  v227 = v221 - (_WORD)v224;
                v228 = v223 + v221 - v224 - v224;
                v229 = v224 - (v223 + v221 - v224);
                if ( v228 > 0 )
                  v229 = v228;
                v230 = v227 < v226;
                if ( v227 < v226 )
                  v226 = v227;
                if ( v230 )
                  v221 = v12[v222];
                if ( v226 > v229 )
                  v221 = v225;
                v221 += v11[v222];
                v15[v222++] = v221;
              }
              while ( v16 != v222 );
              v13 = v250 + 1;
              if ( a4 != v250 + 1 )
              {
                v11 += v17;
                v15 += v16;
                v18 = &v259[v16];
                v19 = v11;
                switch ( *(v11 - 1) )
                {
                  case 0u:
                    goto LABEL_32;
                  case 1u:
                    goto LABEL_25;
                  case 2u:
                    v12 = v266;
                    goto LABEL_21;
                  case 3u:
                    v12 = v266;
                    goto LABEL_5;
                  case 4u:
                    if ( v266 )
                      goto LABEL_404;
                    goto LABEL_46;
                  default:
                    return 36LL;
                }
              }
              return 0LL;
            }
            if ( a4 == v13 + 1 )
              return 0LL;
            break;
          case 2LL:
            if ( v16 <= 1 )
              goto LABEL_402;
            v262 = v13;
            v105 = 0;
            v106 = 0;
            v269 = v16;
            v107 = 0LL;
            v274 = v16 - 2;
            v278 = v18;
            v247 = 2 * ((v16 - 2) >> 1) + 2;
            v283 = v14;
            v255 = v17;
            v108 = 0;
            v240 = v12;
            v109 = 0;
            do
            {
              v110 = v109;
              v111 = v108;
              v112 = v109;
              v113 = v240[v107];
              v108 = v240[v107 + 1];
              v109 = v240[v107];
              v114 = v110 - v113;
              if ( v110 - v113 < 0 )
                v114 = v113 - v110;
              v115 = v110 - v106;
              if ( v110 - v106 < 0 )
                v115 = v106 - (_WORD)v110;
              v116 = v113 + v106 - v110 - v110;
              v117 = v110 - (v113 + v106 - v110);
              if ( v116 > 0 )
                v117 = v116;
              v118 = v115 < v114;
              if ( v115 < v114 )
                v114 = v115;
              if ( v118 )
                v106 = v240[v107];
              if ( v114 > v117 )
                v106 = v112;
              v106 += v11[v107];
              v119 = v111 - v108;
              if ( v111 - v108 < 0 )
                v119 = v108 - v111;
              v120 = v111 - v105;
              if ( v111 - v105 < 0 )
                v120 = v105 - v111;
              v121 = v111 - (v108 + v105 - v111);
              if ( v108 + v105 - v111 - v111 > 0 )
                v121 = v108 + v105 - v111 - v111;
              v122 = v120 < v119;
              if ( v120 < v119 )
                v119 = v120;
              if ( v122 )
                v105 = v240[v107 + 1];
              if ( v119 > v121 )
                v105 = v111;
              v105 += v11[v107 + 1];
              v15[v107] = v106;
              v15[v107 + 1] = v105;
              v107 += 2LL;
            }
            while ( v107 != v247 );
            v17 = v255;
            v13 = v262;
            v16 = v269;
            v12 = v240;
            v18 = v278;
            v14 = v283;
            v94 = (v274 & 0xFFFFFFFFFFFFFFFELL) + 2;
            goto LABEL_161;
          case 3LL:
            if ( v16 <= 2 )
              goto LABEL_402;
            v123 = 0;
            v275 = v17;
            v124 = 0;
            v125 = 0;
            v256 = v12;
            v126 = 0LL;
            v127 = 0;
            v128 = 0;
            v270 = v11;
            v129 = 0;
            v279 = v13;
            v263 = v15;
            v284 = v18;
            v288 = v14;
            while ( 1 )
            {
              v130 = v123;
              v131 = v128;
              v241 = v127;
              v132 = v256[v126];
              v128 = v256[v126 + 1];
              v127 = v256[v126 + 2];
              v133 = v123;
              v123 = v256[v126];
              v134 = v133 - v132;
              if ( v133 - v132 < 0 )
                v134 = v132 - v133;
              v135 = v129 - (_WORD)v133;
              if ( v133 - v129 >= 0 )
                v135 = v133 - v129;
              v136 = v132 + v129 - v133 - v133;
              v137 = v133 - (v132 + v129 - v133);
              if ( v136 > 0 )
                v137 = v136;
              v138 = v135 < v134;
              if ( v135 < v134 )
                v134 = v135;
              if ( v138 )
                v129 = v256[v126];
              if ( v134 > v137 )
                v129 = v130;
              v129 += v270[v126];
              v139 = v131 - v128;
              if ( v131 - v128 < 0 )
                v139 = v128 - v131;
              v140 = v131 - v125;
              if ( v131 - v125 < 0 )
                v140 = v125 - v131;
              v141 = v131 - (v128 + v125 - v131);
              if ( v128 + v125 - v131 - v131 > 0 )
                v141 = v128 + v125 - v131 - v131;
              v142 = v140 < v139;
              if ( v140 < v139 )
                v139 = v140;
              if ( v142 )
                v125 = v256[v126 + 1];
              if ( v139 > v141 )
                v125 = v131;
              v125 += v270[v126 + 1];
              v143 = v241 - v127;
              if ( v241 - v127 < 0 )
                v143 = v127 - v241;
              v144 = v241 - v124;
              if ( v241 - v124 < 0 )
                v144 = v124 - v241;
              v145 = v241 - (v127 + v124 - v241);
              if ( v127 + v124 - v241 - v241 > 0 )
                v145 = v127 + v124 - v241 - v241;
              v146 = v144 < v143;
              v94 = v126 + 3;
              if ( v144 < v143 )
                v143 = v144;
              if ( v146 )
                v124 = v256[v126 + 2];
              if ( v143 > v145 )
                v124 = v241;
              v124 += v270[v126 + 2];
              v263[v126 + 2] = v124;
              v263[v126] = v129;
              v263[v126 + 1] = v125;
              if ( v126 + 5 >= v16 )
                break;
              v126 += 3LL;
            }
            v17 = v275;
            v13 = v279;
            v12 = v256;
            v15 = v263;
            v11 = v270;
            v18 = v284;
            v14 = v288;
            goto LABEL_161;
          case 4LL:
            if ( v16 <= 3 )
              goto LABEL_402;
            v147 = v11;
            v148 = v12;
            v257 = 0;
            v149 = 0;
            v150 = v15;
            v264 = 0;
            v242 = 0;
            v151 = 0;
            v280 = (unsigned __int64)&v12[4 * ((v16 - 4) >> 2) + 4];
            v248 = 0;
            v285 = v17;
            v289 = v13;
            v295 = v12;
            v297 = v16 - 4;
            v300 = v15;
            v306 = v18;
            v309 = v14;
            v292 = v16;
            v152 = 0;
            v303 = v11;
            v153 = 0;
            do
            {
              v154 = v248;
              v155 = v242;
              v271 = v257;
              LOBYTE(v156) = v264;
              v242 = v148[1];
              v157 = *v148;
              v264 = v148[2];
              v257 = v148[3];
              v158 = v248;
              v159 = v157 - v248;
              v248 = *v148;
              v160 = -v159;
              if ( v159 > 0 )
                LOWORD(v160) = v159;
              v161 = v153 - (_WORD)v158;
              if ( v158 - v153 >= 0 )
                v161 = v158 - v153;
              v162 = v157 + v153 - v158 - v158;
              v163 = v158 - (v157 + v153 - v158);
              if ( v162 > 0 )
                v163 = v162;
              v164 = v161 < (__int16)v160;
              if ( v161 < (__int16)v160 )
                LOWORD(v160) = v161;
              if ( v164 )
                v153 = *v148;
              if ( (__int16)v160 > v163 )
                v153 = v154;
              v153 += *v147;
              v165 = v155 - v242;
              if ( v165 < 0 )
                LOWORD(v165) = v242 - v155;
              v166 = v155 - v152;
              if ( v155 - v152 < 0 )
                v166 = v152 - v155;
              v167 = v155 - (v242 + v152 - v155);
              if ( v242 + v152 - v155 - v155 > 0 )
                v167 = v242 + v152 - v155 - v155;
              v168 = v166 < (__int16)v165;
              if ( v166 < (__int16)v165 )
                LOWORD(v165) = v166;
              if ( v168 )
                v152 = v148[1];
              if ( (__int16)v165 > v167 )
                v152 = v155;
              v152 += v147[1];
              v156 = (unsigned __int8)v156;
              v169 = (unsigned __int8)v156 - v264;
              if ( v169 < 0 )
                LOWORD(v169) = v264 - (unsigned __int8)v156;
              v170 = (unsigned __int8)v156 - (unsigned __int8)v151;
              if ( (unsigned __int8)v156 - (unsigned __int8)v151 < 0 )
                v170 = (unsigned __int8)v151 - (unsigned __int8)v156;
              v171 = (unsigned __int8)v156 - (v264 + (unsigned __int8)v151 - (unsigned __int8)v156);
              if ( v264 + (unsigned __int8)v151 - (unsigned __int8)v156 - (unsigned __int8)v156 > 0 )
                v171 = v264 + (unsigned __int8)v151 - (unsigned __int8)v156 - (unsigned __int8)v156;
              v172 = v170 < (__int16)v169;
              if ( v170 < (__int16)v169 )
                LOWORD(v169) = v170;
              if ( v172 )
                v151 = v264;
              if ( (__int16)v169 <= v171 )
                v156 = v151;
              v151 = v156 + v147[2];
              v173 = v271 - v257;
              if ( v173 < 0 )
                LOWORD(v173) = v257 - v271;
              v174 = v271 - v149;
              if ( v271 - v149 < 0 )
                v174 = v149 - v271;
              v175 = v271 - (v257 + v149 - v271);
              if ( v257 + v149 - v271 - v271 > 0 )
                v175 = v257 + v149 - v271 - v271;
              v176 = v174 < (__int16)v173;
              if ( v174 < (__int16)v173 )
                LOWORD(v173) = v174;
              if ( v176 )
                v149 = v148[3];
              if ( (__int16)v173 > v175 )
                v149 = v271;
              v149 += v147[3];
              v148 += 4;
              *v150 = v153;
              v150[1] = v152;
              v147 += 4;
              v150 += 4;
              *(v150 - 2) = v151;
              *(v150 - 1) = v149;
            }
            while ( v148 != (unsigned __int8 *)v280 );
            v17 = v285;
            v13 = v289;
            v16 = v292;
            v12 = v295;
            v15 = v300;
            v11 = v303;
            v18 = v306;
            v94 = (v297 & 0xFFFFFFFFFFFFFFFCLL) + 4;
            v14 = v309;
            goto LABEL_161;
          case 6LL:
            if ( v16 <= 5 )
              goto LABEL_402;
            v307 = v17;
            v177 = v12;
            v178 = v15;
            v179 = 0;
            v304 = v16;
            v180 = v11;
            v181 = 0;
            v314 = v15;
            v182 = 0;
            v318 = v18;
            v183 = 0;
            v272 = 0;
            v276 = 0;
            v281 = 0;
            v243 = 0;
            v249 = 0;
            v258 = 0;
            v301 = 0LL;
            v310 = v13;
            v312 = v12;
            v286 = 0;
            v265 = 0;
            v316 = v11;
            v320 = v14;
            while ( 1 )
            {
              v184 = v281;
              v185 = v258;
              v281 = v177[3];
              v186 = v249;
              v290 = v243;
              v249 = v177[1];
              v293 = v272;
              v243 = v177[2];
              v298 = v276;
              v187 = *v177;
              v272 = v177[5];
              v188 = v258;
              v189 = *v177 - v258;
              v276 = v177[4];
              v190 = v187 - v258;
              v258 = *v177;
              v191 = -v190;
              if ( v191 < 0 )
                LOWORD(v191) = v189;
              v192 = v182 - (_WORD)v188;
              if ( v188 - v182 >= 0 )
                v192 = v188 - v182;
              v193 = v187 + v182 - v188 - v188;
              v194 = v188 - (v187 + v182 - v188);
              if ( v193 > 0 )
                v194 = v193;
              v195 = v192 < (__int16)v191;
              if ( v192 < (__int16)v191 )
                LOWORD(v191) = v192;
              if ( v195 )
                v182 = *v177;
              if ( (__int16)v191 > v194 )
                v182 = v185;
              v182 += *v180;
              v196 = v186 - v249;
              if ( v196 < 0 )
                LOWORD(v196) = v249 - v186;
              v197 = v183 - v186;
              if ( v186 - v183 >= 0 )
                v197 = v186 - v183;
              v198 = v186 - (v249 + v183 - v186);
              if ( v249 + v183 - v186 - v186 > 0 )
                v198 = v249 + v183 - v186 - v186;
              v199 = v197 < (__int16)v196;
              if ( v197 < (__int16)v196 )
                LOWORD(v196) = v197;
              if ( v199 )
                v183 = v177[1];
              if ( (__int16)v196 > v198 )
                v183 = v186;
              v183 += v180[1];
              v200 = v290 - v243;
              if ( v290 - v243 < 0 )
                v200 = v243 - v290;
              v201 = v179 - v290;
              if ( v290 - v179 >= 0 )
                v201 = v290 - v179;
              v202 = v290 - (v243 + v179 - v290);
              if ( v243 + v179 - v290 - v290 > 0 )
                v202 = v243 + v179 - v290 - v290;
              v203 = v201 < v200;
              if ( v201 < v200 )
                v200 = v201;
              if ( v203 )
                v179 = v177[2];
              if ( v200 > v202 )
                v179 = v290;
              v179 += v180[2];
              v204 = v184 - v281;
              if ( v184 - v281 < 0 )
                v204 = v281 - v184;
              v205 = v181 - v184;
              if ( v184 - v181 >= 0 )
                v205 = v184 - v181;
              v206 = v184 - (v281 + v181 - v184);
              if ( v281 + v181 - v184 - v184 > 0 )
                v206 = v281 + v181 - v184 - v184;
              v207 = v205 < v204;
              if ( v205 < v204 )
                v204 = v205;
              if ( v207 )
                v181 = v177[3];
              if ( v204 > v206 )
                v181 = v184;
              v181 += v180[3];
              v208 = v298 - v276;
              if ( v298 - v276 < 0 )
                v208 = v276 - v298;
              v209 = v298 - v265;
              if ( v209 < 0 )
                LOWORD(v209) = v265 - v298;
              v210 = v298 - (v276 + v265 - v298);
              if ( v276 + v265 - v298 - v298 > 0 )
                v210 = v276 + v265 - v298 - v298;
              v211 = (__int16)v209 < v208;
              v212 = v177[4];
              if ( (__int16)v209 < v208 )
                v208 = v209;
              if ( !v211 )
                v212 = v265;
              if ( v208 > v210 )
                v212 = v298;
              v265 = v180[4] + v212;
              v213 = v293 - v272;
              if ( v293 - v272 < 0 )
                v213 = v272 - v293;
              v214 = v293 - v286;
              if ( v214 < 0 )
                LOWORD(v214) = v286 - v293;
              v215 = v293 - (v272 + v286 - v293);
              if ( v272 + v286 - v293 - v293 > 0 )
                v215 = v272 + v286 - v293 - v293;
              v216 = (__int16)v214 < v213;
              v217 = v177[5];
              if ( (__int16)v214 < v213 )
                v213 = v214;
              if ( !v216 )
                v217 = v286;
              if ( v213 > v215 )
                v217 = v293;
              v218 = v180[5];
              v178[4] = v265;
              v177 += 6;
              *v178 = v182;
              v180 += 6;
              v178 += 6;
              v219 = v218 + v217;
              *(v178 - 5) = v183;
              *(v178 - 1) = v219;
              v286 = v219;
              *(v178 - 4) = v179;
              v94 = v301 + 6;
              *(v178 - 3) = v181;
              if ( v301 + 11 >= v304 )
                break;
              v301 += 6LL;
            }
            v17 = v307;
            v13 = v310;
            v16 = v304;
            v12 = v312;
            v15 = v314;
            v11 = v316;
            v18 = v318;
            v14 = v320;
            goto LABEL_161;
          case 8LL:
            if ( v16 <= 7 )
              goto LABEL_402;
            v239 = 0;
            v46 = v15;
            v47 = v12;
            v282 = 0;
            v48 = v11;
            v49 = 0;
            v245 = 0;
            v253 = 0;
            v317 = (unsigned __int64)&v12[8 * ((v16 - 8) >> 3) + 8];
            v261 = 0;
            v294 = 0;
            v268 = 0;
            v273 = 0;
            v287 = 0;
            v277 = 0;
            v291 = 0;
            v319 = v17;
            v322 = v13;
            v324 = v12;
            v325 = v16 - 8;
            v327 = v11;
            v323 = v16;
            v50 = 0;
            v326 = v15;
            v51 = 0;
            v328 = v18;
            v52 = 0;
            v329 = v14;
            v53 = 0;
            do
            {
              v54 = v277;
              v296 = v294;
              v311 = v273;
              v273 = v47[1];
              v294 = v47[3];
              v315 = v268;
              v302 = v261;
              v299 = v253;
              v261 = v47[4];
              v313 = v245;
              v277 = *v47;
              v305 = *v47;
              v268 = v47[2];
              v253 = v47[5];
              v245 = v47[6];
              v55 = v54 - (_WORD)v305;
              v308 = v239;
              if ( v305 - v54 > 0 )
                v55 = v305 - v54;
              v239 = v47[7];
              v56 = v291 - v54;
              if ( v54 - v291 >= 0 )
                v56 = v54 - v291;
              v57 = v54 - (v305 + v291 - v54);
              if ( v305 + v291 - v54 - v54 > 0 )
                v57 = v305 + v291 - v54 - v54;
              v58 = v56 < v55;
              v59 = v291;
              if ( v56 < v55 )
                v55 = v56;
              if ( v58 )
                v59 = *v47;
              if ( v55 > v57 )
                v59 = v54;
              v291 = *v48 + v59;
              v60 = v311 - v273;
              if ( v311 - v273 < 0 )
                v60 = v273 - v311;
              v61 = v287;
              v62 = v287 - v311;
              if ( v311 - v287 >= 0 )
                v62 = v311 - v287;
              v63 = v311 - (v273 + v287 - v311);
              if ( v273 + v287 - v311 - v311 > 0 )
                v63 = v273 + v287 - v311 - v311;
              v64 = v62 < v60;
              if ( v62 < v60 )
                v60 = v62;
              if ( v64 )
                v61 = v47[1];
              v65 = v311;
              if ( v60 <= v63 )
                v65 = v61;
              v287 = v48[1] + v65;
              v66 = v315 - v268;
              if ( v315 - v268 < 0 )
                v66 = v268 - v315;
              v67 = v51 - v315;
              if ( v315 - v51 >= 0 )
                v67 = v315 - v51;
              v68 = v315 - (v268 + v51 - v315);
              if ( v268 + v51 - v315 - v315 > 0 )
                v68 = v268 + v51 - v315 - v315;
              v69 = v67 < v66;
              if ( v67 < v66 )
                v66 = v67;
              if ( v69 )
                v51 = v47[2];
              if ( v66 > v68 )
                v51 = v315;
              v51 += v48[2];
              v70 = v296 - v294;
              if ( v296 - v294 < 0 )
                v70 = v294 - v296;
              v71 = v52 - v296;
              if ( v296 - v52 >= 0 )
                v71 = v296 - v52;
              v72 = v296 - (v294 + v52 - v296);
              if ( v294 + v52 - v296 - v296 > 0 )
                v72 = v294 + v52 - v296 - v296;
              v73 = v71 < v70;
              if ( v71 < v70 )
                v70 = v71;
              if ( v73 )
                v52 = v47[3];
              if ( v70 > v72 )
                v52 = v296;
              v52 += v48[3];
              v74 = v302 - v261;
              if ( v302 - v261 < 0 )
                v74 = v261 - v302;
              v75 = v302 - v53;
              if ( v302 - v53 < 0 )
                v75 = v53 - v302;
              v76 = v302 - (v261 + v53 - v302);
              if ( v261 + v53 - v302 - v302 > 0 )
                v76 = v261 + v53 - v302 - v302;
              v77 = v75 < v74;
              if ( v75 < v74 )
                v74 = v75;
              if ( v77 )
                v53 = v47[4];
              if ( v74 > v76 )
                v53 = v302;
              v53 += v48[4];
              v78 = v299 - v253;
              if ( v299 - v253 < 0 )
                v78 = v253 - v299;
              v79 = v299 - v50;
              if ( v299 - v50 < 0 )
                v79 = v50 - v299;
              v80 = v299 - (v253 + v50 - v299);
              if ( v253 + v50 - v299 - v299 > 0 )
                v80 = v253 + v50 - v299 - v299;
              v81 = v79 < v78;
              if ( v79 < v78 )
                v78 = v79;
              if ( v81 )
                v50 = v47[5];
              if ( v78 > v80 )
                v50 = v299;
              v50 += v48[5];
              v82 = v313 - v245;
              if ( v313 - v245 < 0 )
                v82 = v245 - v313;
              v83 = v313 - v49;
              if ( v313 - v49 < 0 )
                v83 = v49 - v313;
              v84 = v313 - (v245 + v49 - v313);
              if ( v245 + v49 - v313 - v313 > 0 )
                v84 = v245 + v49 - v313 - v313;
              v85 = v83 < v82;
              if ( v83 < v82 )
                v82 = v83;
              if ( v85 )
                v49 = v47[6];
              if ( v82 > v84 )
                v49 = v313;
              v49 += v48[6];
              v86 = v308 - v239;
              if ( v239 - v308 > 0 )
                v86 = v239 - v308;
              v87 = v308 - v282;
              if ( v308 - v282 < 0 )
                v87 = v282 - v308;
              v88 = v308 - (v239 + v282 - v308);
              if ( v239 + v282 - v308 - v308 > 0 )
                v88 = v239 + v282 - v308 - v308;
              v89 = v87 < v86;
              v90 = v282;
              if ( v87 < v86 )
                v86 = v87;
              if ( v89 )
                v90 = v47[7];
              if ( v86 > v88 )
                v90 = v308;
              v47 += 8;
              v48 += 8;
              v46 += 8;
              v91 = v90;
              v92 = *(v48 - 1);
              *(v46 - 7) = v287;
              *(v46 - 6) = v51;
              v93 = v92 + v91;
              *(v46 - 5) = v52;
              *(v46 - 4) = v53;
              *(v46 - 8) = v291;
              *(v46 - 3) = v50;
              *(v46 - 2) = v49;
              *(v46 - 1) = v93;
              v282 = v93;
            }
            while ( v47 != (unsigned __int8 *)v317 );
            v17 = v319;
            v13 = v322;
            v16 = v323;
            v12 = v324;
            v15 = v326;
            v11 = v327;
            v18 = v328;
            v94 = (v325 & 0xFFFFFFFFFFFFFFF8LL) + 8;
            v14 = v329;
            goto LABEL_161;
          default:
            v94 = 0LL;
            if ( v321 )
            {
              do
              {
                v15[v94] = v11[v94] + v12[v94];
                ++v94;
              }
              while ( v14 != v94 );
            }
            else
            {
LABEL_402:
              v94 = 0LL;
            }
LABEL_161:
            if ( v16 != v94 )
            {
              v246 = v13;
              v95 = &v12[-v14];
              v254 = v14;
              do
              {
                v96 = v12[v94];
                v97 = v95[v94];
                v98 = v18[v94];
                v99 = v12[v94];
                v100 = v97 - v96;
                if ( v97 - v96 < 0 )
                  v100 = v96 - v97;
                v101 = v97 - v98;
                if ( v97 - v98 < 0 )
                  v101 = v98 - (_WORD)v97;
                v102 = v96 + v98 - v97 - v97;
                v103 = v97 - (v96 + v98 - v97);
                if ( v102 > 0 )
                  v103 = v102;
                v104 = v100 <= v101;
                if ( v100 > v101 )
                  v100 = v101;
                if ( v104 )
                  v99 = v18[v94];
                if ( v100 > v103 )
                  v99 = v95[v94];
                v15[v94] = v11[v94] + v99;
                ++v94;
              }
              while ( v16 != v94 );
              v13 = v246;
              v14 = v254;
            }
            goto LABEL_16;
        }
        break;
      default:
        return 36LL;
    }
    v19 = v11 + 1;
    switch ( *v11 )
    {
      case 0u:
      case 2u:
        v12 = v15;
        ++v11;
        ++v13;
        goto LABEL_17;
      case 1u:
        ++v11;
        ++v13;
        goto LABEL_26;
      case 3u:
        ++v11;
        ++v13;
        if ( !v15 )
          goto LABEL_40;
        v12 = v15;
        goto LABEL_7;
      case 4u:
        if ( !v15 )
        {
          ++v11;
          ++v13;
LABEL_47:
          v40 = 0LL;
          do
          {
            v15[v40] = v19[v40];
            ++v40;
          }
          while ( v14 != v40 );
LABEL_49:
          for ( k = v14; v16 != k; ++k )
            v15[k] = v19[k] + v18[k];
LABEL_16:
          v12 = v15;
LABEL_17:
          ++v13;
          v15 += v16;
          v11 += v17;
          v18 += v16;
          if ( a4 == v13 )
            return 0LL;
          continue;
        }
        v13 += 2;
        if ( a4 != v13 )
        {
          v11 += 2;
          v19 = v11;
          switch ( *(v11 - 1) )
          {
            case 0u:
              goto LABEL_16;
            case 1u:
              goto LABEL_25;
            case 2u:
              v12 = v15;
              goto LABEL_21;
            case 3u:
              v12 = v15;
              goto LABEL_5;
            case 4u:
LABEL_404:
              v12 = v266;
              v266 = v15;
              goto LABEL_381;
            default:
              return 36LL;
          }
        }
        return 0LL;
      default:
        return 36LL;
    }
  }
}


// --- Function: _Z17lodepng_load_filePPhPmPKc ---
__int64 __fastcall lodepng_load_file(unsigned __int8 **a1, unsigned __int64 *a2, const char *a3)
{
  FILE *v3; // rax
  FILE *v4; // rbx
  unsigned int v5; // ebp
  signed __int64 v6; // rax
  unsigned __int8 *v7; // rax
  size_t n; // [rsp+8h] [rbp-30h]

  v3 = fopen(a3, "rb");
  if ( v3 )
  {
    v4 = v3;
    v5 = 78;
    v6 = lodepng_filesize(v3);
    if ( v6 >= 0 )
    {
      *a2 = v6;
      n = v6;
      v7 = (unsigned __int8 *)malloc(v6);
      *a1 = v7;
      if ( n && !v7 )
      {
        v5 = 83;
      }
      else
      {
        v5 = 78;
        if ( fread(v7, 1uLL, n, v4) == *a2 )
          v5 = 0;
      }
    }
    fclose(v4);
  }
  else
  {
    return 78;
  }
  return v5;
}


// --- Function: _Z17lodepng_save_filePKhmPKc ---
__int64 __fastcall lodepng_save_file(const unsigned __int8 *ptr, size_t n, const char *filename)
{
  FILE *v3; // rax
  FILE *v4; // rbx

  v3 = fopen(filename, "wb");
  if ( !v3 )
    return 79LL;
  v4 = v3;
  fwrite(ptr, 1uLL, n, v3);
  fclose(v4);
  return 0LL;
}


// --- Function: _Z28lodepng_huffman_code_lengthsPjPKjmj ---
__int64 __fastcall lodepng_huffman_code_lengths(unsigned int *s, const unsigned int *a2, __int64 a3, unsigned int a4)
{
  unsigned int *v4; // rbp
  __int64 v5; // r12
  __int64 v6; // r13
  __int64 v7; // r14
  __int64 v8; // r15
  unsigned int *v10; // r14
  unsigned int v11; // eax
  unsigned __int64 v12; // rbx
  __int64 v13; // rdx
  unsigned int v14; // edx
  __int64 v15; // rcx
  unsigned int v16; // ebx
  __int64 v18; // rdx
  __int64 v19; // r15
  int *v20; // rcx
  __int64 v21; // rax
  int *v22; // r11
  int *v23; // rbp
  unsigned __int64 v24; // r12
  unsigned __int64 v25; // r10
  int *v26; // r14
  unsigned __int64 v27; // rsi
  unsigned __int64 v28; // r8
  int *v29; // rax
  unsigned __int64 v30; // rcx
  unsigned __int64 v31; // r9
  unsigned __int64 v32; // rdx
  const __m128i *v33; // rbx
  const __m128i *v34; // rdi
  size_t v35; // r15
  int v36; // esi
  __int64 v37; // r13
  void *v38; // rax
  char *v39; // rdx
  __int64 v40; // r8
  char *v41; // rax
  char *v42; // rcx
  __int64 v43; // r8
  void *v44; // rdx
  __int64 v45; // rax
  char *v46; // rcx
  __int64 v47; // r12
  __int64 v48; // rbp
  __int64 i; // rcx
  unsigned int v50; // eax
  __int64 v51; // rdx
  __int64 v52; // rdx
  unsigned __int64 v53; // [rsp+8h] [rbp-B0h]
  int *v54; // [rsp+8h] [rbp-B0h]
  __int64 v55; // [rsp+8h] [rbp-B0h]
  __int64 v56; // [rsp+10h] [rbp-A8h]
  __int64 v57; // [rsp+18h] [rbp-A0h]
  int *dest; // [rsp+20h] [rbp-98h]
  __int64 n; // [rsp+28h] [rbp-90h]
  unsigned int v61; // [rsp+3Ch] [rbp-7Ch]
  int v62; // [rsp+40h] [rbp-78h] BYREF
  void *ptr; // [rsp+48h] [rbp-70h]
  int v64; // [rsp+50h] [rbp-68h]
  int v65; // [rsp+54h] [rbp-64h]
  void *v66; // [rsp+58h] [rbp-60h]
  unsigned int v67; // [rsp+60h] [rbp-58h]
  void *v68; // [rsp+68h] [rbp-50h]
  void *v69; // [rsp+70h] [rbp-48h]
  unsigned __int64 v70; // [rsp+78h] [rbp-40h]
  unsigned int *v71; // [rsp+90h] [rbp-28h]
  __int64 v72; // [rsp+98h] [rbp-20h]
  __int64 v73; // [rsp+A0h] [rbp-18h]
  __int64 v74; // [rsp+A8h] [rbp-10h]
  __int64 v75; // [rsp+B0h] [rbp-8h]

  v70 = __readfsqword(0x28u);
  if ( !a3 )
    goto LABEL_18;
  v72 = v5;
  v6 = a3;
  if ( 1 << a4 < (unsigned int)a3 )
  {
    v5 = v72;
LABEL_18:
    v16 = 80;
    goto LABEL_13;
  }
  v4 = s;
  v74 = v7;
  v75 = v8;
  v10 = (unsigned int *)malloc(24 * a3);
  if ( !v10 )
  {
    v16 = 83;
    goto LABEL_12;
  }
  v11 = 0;
  v12 = 0LL;
  v13 = 0LL;
  do
  {
    v14 = a2[v13];
    if ( v14 )
    {
      v15 = 3 * v12++;
      v10[2 * v15] = v14;
      v10[2 * v15 + 1] = v11;
    }
    v13 = ++v11;
  }
  while ( v6 != v11 );
  memset(s, 0, 4 * v6);
  if ( !v12 )
  {
    *(_QWORD *)s = 0x100000001LL;
LABEL_10:
    v16 = 0;
    goto LABEL_11;
  }
  if ( v12 == 1 )
  {
    v18 = v10[1];
    s[v18] = 1;
    s[(_DWORD)v18 == 0] = 1;
    goto LABEL_10;
  }
  v19 = 1LL;
  v20 = (int *)malloc(24 * v12);
  v21 = 0LL;
  v61 = a4;
  n = 24 * v12;
  dest = (int *)v10;
  while ( 2 )
  {
    v22 = dest;
    v23 = v20;
LABEL_21:
    v24 = 2 * v19;
    v57 = v21;
    v25 = 0LL;
    v26 = v20;
    do
    {
      v27 = v25;
      v25 += v24;
      v28 = v25;
      if ( v12 <= v25 )
        v28 = v12;
      if ( v27 < v28 )
      {
        v53 = v12;
        v29 = v23;
        v30 = v27;
        v31 = v25 - v19;
        if ( v25 - v19 > v12 )
          v31 = v12;
        v32 = v31;
        while ( 1 )
        {
          if ( v27 < v31 )
          {
            v33 = (const __m128i *)&v22[6 * v27];
            if ( v32 < v28 )
            {
              v34 = (const __m128i *)&v22[6 * v32];
              if ( v33->m128i_i32[0] > v34->m128i_i32[0] )
                goto LABEL_33;
            }
            ++v30;
            ++v27;
            v29 += 6;
            *(__m128i *)(v29 - 6) = _mm_loadu_si128(v33);
            *((_QWORD *)v29 - 1) = v33[1].m128i_i64[0];
            if ( v28 == v30 )
              goto LABEL_34;
          }
          else
          {
            v34 = (const __m128i *)&v22[6 * v32];
LABEL_33:
            ++v30;
            ++v32;
            v29 += 6;
            *(__m128i *)(v29 - 6) = _mm_loadu_si128(v34);
            *((_QWORD *)v29 - 1) = v34[1].m128i_i64[0];
            if ( v28 == v30 )
            {
LABEL_34:
              v12 = v53;
              break;
            }
          }
        }
      }
      v23 += 12 * v19;
    }
    while ( v25 < v12 );
    v20 = v26;
    v21 = v57 + 1;
    if ( v24 < v12 )
    {
      v19 *= 2LL;
      if ( (v21 & 1) == 0 )
        continue;
      v23 = dest;
      v22 = v26;
      goto LABEL_21;
    }
    break;
  }
  v4 = s;
  v10 = (unsigned int *)dest;
  if ( (v21 & 1) != 0 && n )
  {
    v54 = v20;
    memcpy(dest, v20, n);
    v20 = v54;
  }
  free(v20);
  v67 = v61;
  v35 = 8LL * v61;
  v36 = v61 * (v61 + 1);
  v65 = 0;
  v37 = (unsigned int)(2 * v36);
  v62 = 2 * v36;
  v64 = 2 * v36;
  v56 = 8 * v37;
  ptr = malloc(24 * v37);
  v66 = malloc(8 * v37);
  v6 = (__int64)malloc(v35);
  v68 = (void *)v6;
  v38 = malloc(v35);
  v39 = (char *)ptr;
  v69 = v38;
  v40 = (__int64)v38;
  if ( v6 == 0 || v66 == 0LL || ptr == 0LL || !v38 )
  {
    v16 = 83;
  }
  else
  {
    if ( 2 * v36 )
    {
      v41 = (char *)v66;
      v42 = (char *)v66 + v56;
      do
      {
        *(_QWORD *)v41 = v39;
        v41 += 8;
        v39 += 24;
      }
      while ( v42 != v41 );
    }
    v55 = v40;
    bpmnode_create((unsigned int *)&v62, *dest, 1, 0LL);
    bpmnode_create((unsigned int *)&v62, dest[6], 2, 0LL);
    v43 = v55;
    if ( v61 )
    {
      v44 = ptr;
      v45 = 0LL;
      v46 = (char *)ptr + 24;
      do
      {
        *(_QWORD *)(v6 + v45) = v44;
        *(_QWORD *)(v55 + v45) = v46;
        v45 += 8LL;
      }
      while ( v35 != v45 );
    }
    if ( 2 * v12 == 4 )
    {
      v47 = v61 - 1;
    }
    else
    {
      v47 = v61 - 1;
      LODWORD(v48) = 2;
      v6 = v55;
      do
      {
        boundaryPM((__int64)&v62, (__int64)dest, v12, v47, v48);
        v48 = (unsigned int)(v48 + 1);
      }
      while ( v48 != 2 * v12 - 2 );
      v4 = s;
      v43 = v55;
    }
    for ( i = *(_QWORD *)(v43 + 8 * v47); i; i = *(_QWORD *)(i + 8) )
    {
      v50 = 0;
      if ( *(_DWORD *)(i + 4) )
      {
        do
        {
          v51 = v50++;
          v52 = (unsigned int)dest[6 * v51 + 1];
          ++v4[v52];
        }
        while ( v50 != *(_DWORD *)(i + 4) );
      }
    }
    v16 = 0;
  }
  free(ptr);
  free(v66);
  free(v68);
  free(v69);
LABEL_11:
  free(v10);
LABEL_12:
  v5 = v72;
  v7 = v74;
  v8 = v75;
LABEL_13:
  if ( v70 != __readfsqword(0x28u) )
  {
    v71 = v4;
    v72 = v5;
    v73 = v6;
    v74 = v7;
    v75 = v8;
  }
  return v16;
}


// --- Function: _Z15lodepng_inflatePPhPmPKhmPK25LodePNGDecompressSettings ---
__int64 __fastcall lodepng_inflate(__int64 *a1, __m128i *a2, __int64 a3, unsigned __int64 a4, __int64 a5)
{
  __m128i v5; // xmm0
  __int64 v6; // rax
  unsigned int v7; // edx
  __int64 v9; // [rsp+0h] [rbp-38h] BYREF
  __m128i v10; // [rsp+8h] [rbp-30h]
  unsigned __int64 v11; // [rsp+18h] [rbp-20h]

  v5 = _mm_loadl_epi64(a2);
  v6 = *a1;
  v11 = __readfsqword(0x28u);
  v9 = v6;
  v10 = _mm_unpacklo_epi64(v5, v5);
  v7 = lodepng_inflatev(&v9, a3, a4, a5);
  *a1 = v9;
  a2->m128i_i64[0] = v10.m128i_i64[0];
  return v7;
}


// --- Function: _Z15lodepng_deflatePPhPmPKhmPK23LodePNGCompressSettings ---
__int64 __fastcall lodepng_deflate(void **a1, __int64 *a2, const unsigned __int8 *a3, size_t a4, unsigned int *a5)
{
  __int64 v5; // rbx
  __int64 v6; // rbp
  __int64 v7; // r14
  unsigned __int64 v8; // r15
  unsigned int v9; // er11
  void *v10; // r13
  __int64 v11; // r12
  void *v12; // rax
  unsigned __int64 v13; // rbx
  size_t v14; // rax
  __int64 v15; // rbx
  size_t v16; // rbp
  unsigned int v17; // er14
  unsigned int v18; // ebx
  int v19; // er11
  __m128i v20; // xmm6
  __m128i v21; // xmm1
  __m128i v22; // xmm5
  __m128i *v23; // rdx
  __m128i v24; // xmm2
  __m128i *v25; // rcx
  __m128i v26; // xmm0
  __m128i v27; // xmm3
  __m128i v28; // xmm4
  __m128i v29; // xmm3
  __m128i v30; // xmm4
  unsigned int v31; // eax
  _WORD *v32; // rcx
  int v33; // er11
  __m128i v34; // xmm1
  __m128i v35; // xmm5
  __m128i v36; // xmm4
  __m128i *v37; // rdx
  __m128i *v38; // rcx
  __m128i v39; // xmm0
  __m128i v40; // xmm2
  __m128i v41; // xmm3
  __m128i v42; // xmm2
  __m128i v43; // xmm3
  unsigned int v44; // eax
  _WORD *v45; // rcx
  char *v46; // r14
  unsigned __int64 v47; // r13
  int i; // ebx
  int v49; // ebx
  __int64 v50; // r10
  unsigned int *v51; // r8
  int FixedLitLenTree; // eax
  unsigned int *v53; // rbp
  __m128i si128; // xmm0
  void *v55; // r10
  char v56; // r12
  int v57; // er11
  _DWORD *v59; // rbp
  _QWORD *v60; // r12
  unsigned int *v61; // rax
  void *v62; // r10
  unsigned int *v63; // rbx
  char *v64; // r8
  _DWORD *v65; // rbx
  int v66; // er9
  __int64 v67; // r9
  __int64 v68; // rbx
  unsigned __int64 v69; // rdx
  const unsigned __int8 *v70; // rsi
  __int64 v71; // rax
  __m128i v72; // xmm1
  __m128i v73; // xmm4
  __m128i v74; // xmm1
  unsigned __int64 v75; // rax
  const unsigned __int8 *v76; // rsi
  __int64 v77; // rax
  __int64 v78; // rcx
  __int64 v79; // rdx
  __int64 v80; // rax
  __int64 v81; // r13
  size_t v82; // rdi
  void *v83; // rax
  int v84; // eax
  unsigned int *v85; // r13
  _DWORD *v86; // r11
  size_t v87; // rax
  _BYTE *v89; // rdi
  unsigned __int64 v90; // rsi
  __int64 v91; // r13
  char *v92; // rbx
  int v93; // ecx
  __int32 v94; // edx
  __int64 v95; // r8
  size_t v96; // rax
  size_t v97; // r14
  _BYTE *v98; // rax
  int v99; // er9
  unsigned int v100; // edx
  unsigned int v101; // eax
  int v102; // eax
  int FixedDistanceTree; // eax
  __m128i v104; // xmm0
  unsigned int v105; // esi
  __m128i v106; // xmm0
  void *v107; // r10
  const unsigned __int8 *v108; // r12
  const unsigned __int8 *v109; // r13
  const unsigned __int8 *v110; // rbx
  _BYTE *v111; // r12
  __int64 v112; // rdx
  __int64 v113; // rdx
  unsigned int v114; // esi
  int v115; // eax
  __int64 v116; // rax
  __int64 v117; // r13
  size_t v118; // rdi
  void *v119; // rax
  int v120; // eax
  void *v121; // rax
  int v122; // eax
  int v123; // er13
  unsigned int v124; // eax
  unsigned int v125; // ebx
  char *v126; // rdx
  __int64 v127; // rax
  void *v128; // rax
  unsigned __int64 v129; // r8
  void *v130; // r9
  __int64 v131; // r13
  void *v132; // rdi
  char *v133; // rax
  __m128i *v134; // rax
  unsigned int v135; // edx
  __int64 v136; // r13
  unsigned __int64 v137; // rsi
  size_t v138; // r9
  unsigned __int64 v139; // rdx
  int v140; // ecx
  __int64 v141; // rax
  unsigned __int64 v142; // rsi
  __int64 v143; // rsi
  size_t v144; // rdi
  unsigned int v145; // ecx
  unsigned int *v146; // rsi
  unsigned int v147; // er10
  int v148; // ecx
  size_t v149; // rsi
  unsigned int *v150; // rcx
  __int64 v151; // rdx
  unsigned int *v152; // rax
  int v153; // eax
  __int64 v154; // rsi
  unsigned __int64 v155; // r10
  unsigned int v156; // ebx
  unsigned __int64 v157; // rcx
  __int64 v158; // rax
  int v159; // edi
  unsigned int v160; // edx
  unsigned int v161; // eax
  int v162; // eax
  char *v163; // rdi
  __int64 v164; // rcx
  unsigned int v165; // edx
  __m128i *v166; // rsi
  const __m128i *v167; // rcx
  unsigned int v168; // edx
  unsigned int v169; // esi
  __int64 v170; // rcx
  __m128i v171; // xmm2
  __m128i v172; // xmm1
  __m128i v173; // xmm0
  int v174; // eax
  __int64 v175; // rcx
  __int64 v176; // rdx
  int v177; // eax
  unsigned int v178; // esi
  void *v179; // rcx
  void ***v180; // rbp
  unsigned int *v181; // r15
  unsigned int *v182; // rbx
  __int64 v183; // rdx
  void *v184; // r8
  void *v185; // r10
  void *v186; // r11
  __int64 v187; // r9
  size_t v188; // rbx
  void *v189; // r15
  void *v190; // rbp
  __int64 v191; // rdx
  __int64 v192; // r12
  int v193; // er14
  unsigned int v194; // eax
  __m128i *v195; // rdx
  unsigned int v196; // eax
  char *v197; // rdi
  __int64 v198; // rcx
  unsigned int v199; // eax
  __m128i *v200; // rsi
  const __m128i *v201; // rcx
  unsigned int v202; // eax
  unsigned int v203; // esi
  __int64 v204; // rcx
  __m128i v205; // xmm2
  __m128i v206; // xmm1
  __m128i v207; // xmm0
  char *v208; // rbx
  char *v209; // rbx
  char *v210; // roff
  char *v211; // rbx
  const __m128i *v212; // roff
  __int64 v213; // rax
  char *v214; // rbx
  char *v215; // rbx
  __int64 v216; // rcx
  __int64 v217; // rax
  const __m128i *v218; // roff
  char *v219; // rbx
  char *v220; // roff
  void *v221[2]; // [rsp+0h] [rbp-2B8h] BYREF
  size_t v222; // [rsp+18h] [rbp-2A0h]
  size_t v223; // [rsp+20h] [rbp-298h]
  size_t v224; // [rsp+28h] [rbp-290h]
  __m128i v225; // [rsp+30h] [rbp-288h] BYREF
  const unsigned __int8 *v226; // [rsp+40h] [rbp-278h]
  char *v227; // [rsp+48h] [rbp-270h]
  void *v228; // [rsp+50h] [rbp-268h]
  void *v229; // [rsp+58h] [rbp-260h]
  __m128i v230; // [rsp+60h] [rbp-258h] BYREF
  void *v231; // [rsp+70h] [rbp-248h]
  void *v232; // [rsp+78h] [rbp-240h]
  void **v233; // [rsp+80h] [rbp-238h]
  __int64 *v234; // [rsp+88h] [rbp-230h]
  void *s; // [rsp+90h] [rbp-228h]
  void *v236; // [rsp+98h] [rbp-220h]
  void *src[2]; // [rsp+A0h] [rbp-218h] BYREF
  void *v238; // [rsp+B0h] [rbp-208h]
  void *v239; // [rsp+B8h] [rbp-200h]
  unsigned int *v240; // [rsp+C0h] [rbp-1F8h]
  void *v241; // [rsp+C8h] [rbp-1F0h]
  void *dest[2]; // [rsp+D0h] [rbp-1E8h] BYREF
  size_t size; // [rsp+E0h] [rbp-1D8h]
  void *v244; // [rsp+E8h] [rbp-1D0h]
  void *v245[2]; // [rsp+F0h] [rbp-1C8h] BYREF
  void *v246; // [rsp+100h] [rbp-1B8h]
  void *v247; // [rsp+108h] [rbp-1B0h]
  void *v248; // [rsp+110h] [rbp-1A8h]
  void *v249; // [rsp+118h] [rbp-1A0h]
  void *v250; // [rsp+120h] [rbp-198h]
  void *v251; // [rsp+128h] [rbp-190h]
  void *v252; // [rsp+130h] [rbp-188h]
  void *v253; // [rsp+138h] [rbp-180h]
  char *v254; // [rsp+140h] [rbp-178h]
  int v255; // [rsp+14Ch] [rbp-16Ch]
  _DWORD *v256; // [rsp+150h] [rbp-168h]
  char *v257; // [rsp+158h] [rbp-160h]
  void **v258; // [rsp+160h] [rbp-158h] BYREF
  char v259; // [rsp+168h] [rbp-150h]
  void *v260; // [rsp+170h] [rbp-148h] BYREF
  __m128i v261; // [rsp+178h] [rbp-140h]
  unsigned __int64 v262; // [rsp+190h] [rbp-128h] BYREF
  __int64 v263; // [rsp+198h] [rbp-120h]
  __int64 v264; // [rsp+1A0h] [rbp-118h]
  void *v265; // [rsp+1B0h] [rbp-108h] BYREF
  __m128i v266; // [rsp+1B8h] [rbp-100h]
  __int128 v267; // [rsp+1C8h] [rbp-F0h]
  void *ptr[2]; // [rsp+1E0h] [rbp-D8h] BYREF
  int v269; // [rsp+1F0h] [rbp-C8h]
  unsigned int v270; // [rsp+1F4h] [rbp-C4h]
  __int128 v271; // [rsp+1F8h] [rbp-C0h]
  __m128i v272; // [rsp+210h] [rbp-A8h] BYREF
  __int64 v273; // [rsp+220h] [rbp-98h]
  __m128i v274; // [rsp+228h] [rbp-90h]
  void *v275; // [rsp+240h] [rbp-78h] BYREF
  void *v276; // [rsp+248h] [rbp-70h]
  void *v277; // [rsp+250h] [rbp-68h]
  void *v278; // [rsp+258h] [rbp-60h]
  void *v279; // [rsp+260h] [rbp-58h]
  void *v280; // [rsp+268h] [rbp-50h]
  unsigned __int64 v281; // [rsp+278h] [rbp-40h]
  __int64 v282; // [rsp+288h] [rbp-30h]
  __int64 v283; // [rsp+290h] [rbp-28h]
  __int64 v284; // [rsp+2A8h] [rbp-10h]
  unsigned __int64 v285; // [rsp+2B0h] [rbp-8h]

  v9 = *a5;
  v10 = *a1;
  v233 = a1;
  v234 = a2;
  v226 = a3;
  v222 = a4;
  v281 = __readfsqword(0x28u);
  v11 = *a2;
  v260 = v10;
  v258 = &v260;
  v259 = 0;
  v261 = _mm_unpacklo_epi64((__m128i)(unsigned __int64)v11, (__m128i)(unsigned __int64)v11);
  if ( v9 > 2 )
  {
    v9 = 61;
    goto LABEL_38;
  }
  v283 = v6;
  if ( v9 )
  {
    v8 = (unsigned __int64)a5;
    v282 = v5;
    v284 = v7;
    v223 = v222;
    if ( v9 != 1 )
    {
      v12 = &unk_40000;
      if ( (v222 >> 3) + 8 <= (unsigned __int64)&unk_40000 )
        v12 = (void *)((v222 >> 3) + 8);
      v13 = (unsigned __int64)v12;
      v14 = 0x10000LL;
      if ( v13 >= 0x10000 )
        v14 = v13;
      v223 = v14;
    }
    if ( __CFADD__(v223, v222 - 1) )
      v224 = 1LL;
    else
      v224 = (v223 + v222 - 1) / v223;
    v15 = a5[2];
    LODWORD(v221[0]) = v9;
    v16 = 4 * v15;
    s = malloc((size_t)&unk_40000);
    v17 = v15;
    v231 = malloc(4 * v15);
    v228 = malloc(2 * v15);
    v236 = malloc(2 * v15);
    v229 = malloc(0x40CuLL);
    v232 = malloc(2 * v15);
    if ( v236 == 0LL || v232 == 0LL || v229 == 0LL || v231 == 0LL || v228 == 0LL || s == 0LL )
    {
      v57 = 83;
      goto LABEL_37;
    }
    memset(s, 255, (size_t)&unk_40000);
    if ( !(_DWORD)v15 )
    {
      memset(v229, 255, 0x40CuLL);
      v33 = (int)v221[0];
LABEL_24:
      if ( !v224 )
      {
        v57 = 0;
        goto LABEL_37;
      }
      v225.m128i_i64[0] = v8;
      v46 = 0LL;
      v47 = 0LL;
      v227 = (char *)(v224 - 1);
      for ( i = v33; ; i = *(_DWORD *)v225.m128i_i64[0] )
      {
        v230.m128i_i32[0] = v227 == v46;
        v50 = v223 + v47;
        v51 = (unsigned int *)v222;
        if ( v222 > v223 + v47 )
          v51 = (unsigned int *)(v223 + v47);
        LOBYTE(v221[0]) = v224 != (_QWORD)++v46;
        if ( i != 1 )
          break;
        v240 = v51;
        v238 = (void *)(v223 + v47);
        *(_OWORD *)ptr = 0LL;
        v271 = 0LL;
        *(_OWORD *)src = 0LL;
        FixedLitLenTree = generateFixedLitLenTree((__int64)ptr);
        v8 = (unsigned __int64)ptr[0];
        v53 = (unsigned int *)ptr[1];
        v49 = FixedLitLenTree;
        si128 = _mm_load_si128((const __m128i *)src);
        v55 = v238;
        size = *((_QWORD *)&v271 + 1);
        v239 = (void *)v271;
        if ( FixedLitLenTree )
        {
          v240 = 0LL;
          v56 = 0;
          src[0] = 0LL;
          v241 = 0LL;
          v238 = 0LL;
          goto LABEL_35;
        }
        v245[0] = v240;
        v56 = 0;
        v244 = v238;
        v272 = si128;
        v274 = si128;
        *(__m128i *)dest = si128;
        FixedDistanceTree = generateFixedDistanceTree((__int64)&v272);
        v55 = v244;
        v104 = _mm_load_si128((const __m128i *)dest);
        v49 = FixedDistanceTree;
        v241 = (void *)v272.m128i_i64[1];
        v238 = (void *)v272.m128i_i64[0];
        v240 = (unsigned int *)v274.m128i_i64[1];
        src[0] = (void *)v274.m128i_i64[0];
        if ( !FixedDistanceTree )
        {
          v105 = v230.m128i_i32[0];
          v244 = v245[0];
          dest[0] = v55;
          v230.m128i_i64[0] = (__int64)&v258;
          *(__m128i *)v245 = v104;
          writeBits(&v258, v105, 1LL);
          writeBits((void ***)v230.m128i_i64[0], 1u, 1LL);
          writeBits((void ***)v230.m128i_i64[0], 0, 1LL);
          v106 = _mm_load_si128((const __m128i *)v245);
          v107 = dest[0];
          if ( !*(_DWORD *)(v225.m128i_i64[0] + 4) )
          {
            v108 = &v226[v47];
            if ( v47 < (unsigned __int64)v244 )
            {
              v109 = (const unsigned __int8 *)v244 + (_QWORD)v226;
              LODWORD(v244) = 0;
              v110 = v108;
              v111 = (_BYTE *)v230.m128i_i64[0];
              do
              {
                v112 = *v110++;
                writeBitsReversed(v111, *(_DWORD *)(v8 + 4 * v112), v53[v112]);
              }
              while ( v109 != v110 );
              v107 = dest[0];
              v49 = (int)v244;
            }
            goto LABEL_87;
          }
          v265 = 0LL;
          v159 = *(_DWORD *)(v225.m128i_i64[0] + 20);
          v160 = *(_DWORD *)(v225.m128i_i64[0] + 16);
          v275 = s;
          v161 = *(_DWORD *)(v225.m128i_i64[0] + 12);
          v266 = v106;
          v276 = v228;
          v277 = v231;
          v278 = v229;
          v279 = v232;
          v280 = v236;
          v162 = encodeLZ77(
                   &v265,
                   &v275,
                   v226,
                   v47,
                   (unsigned __int64)v244,
                   *(_DWORD *)(v225.m128i_i64[0] + 8),
                   v161,
                   v160,
                   v159);
          if ( !v162 )
          {
            v244 = v265;
            writeLZ77data((void ***)v230.m128i_i64[0], &v265, ptr, &v272);
            free(v244);
            v107 = dest[0];
LABEL_87:
            v113 = v53[256];
            v114 = *(_DWORD *)(v8 + 1024);
            dest[0] = v107;
            v56 = 1;
            writeBitsReversed(v230.m128i_i64[0], v114, v113);
            v55 = dest[0];
            goto LABEL_35;
          }
          v230.m128i_i64[0] = (__int64)dest[0];
          v49 = v162;
          free(v265);
          v55 = (void *)v230.m128i_i64[0];
        }
LABEL_35:
        v230.m128i_i64[0] = (__int64)v55;
        free((void *)v8);
        free(v53);
        free(v239);
        free((void *)size);
        free(v238);
        free(v241);
        free(src[0]);
        free(v240);
        LOBYTE(v221[0]) &= v56;
        v50 = v230.m128i_i64[0];
        if ( !LOBYTE(v221[0]) )
        {
LABEL_36:
          v10 = v260;
          v11 = v261.m128i_i64[0];
          v57 = v49;
LABEL_37:
          LODWORD(v221[0]) = v57;
          free(s);
          free(v231);
          free(v228);
          free(v236);
          free(v229);
          free(v232);
          v9 = (unsigned int)v221[0];
          v5 = v282;
          v6 = v283;
          v7 = v284;
          goto LABEL_38;
        }
LABEL_29:
        v47 = v50;
      }
      if ( i != 2 )
      {
        v49 = 0;
        goto LABEL_28;
      }
      src[0] = (void *)(v223 + v47);
      v238 = v51;
      v264 = 0LL;
      v59 = malloc(0x478uLL);
      v60 = malloc(0x78uLL);
      v61 = (unsigned int *)malloc(0x4CuLL);
      v62 = src[0];
      v63 = v61;
      v240 = v61;
      LOBYTE(v241) = v61 == 0LL || v60 == 0LL || v59 == 0LL;
      if ( (_BYTE)v241 )
      {
        LOBYTE(v241) = 0;
        dest[0] = 0LL;
        v85 = 0LL;
        v8 = 0LL;
        v86 = 0LL;
        v244 = 0LL;
        v49 = 83;
        v238 = 0LL;
        v246 = 0LL;
        v248 = 0LL;
        v239 = 0LL;
        v245[0] = 0LL;
        v249 = 0LL;
        v250 = 0LL;
        src[0] = 0LL;
        v247 = 0LL;
        size = 0LL;
      }
      else
      {
        memset(v59, 0, 0x478uLL);
        v60[14] = 0LL;
        v62 = src[0];
        *(_OWORD *)v63 = 0LL;
        v64 = (char *)v238;
        *((_OWORD *)v63 + 3) = 0LL;
        *((_OWORD *)v63 + 1) = 0LL;
        *((_OWORD *)v63 + 2) = 0LL;
        *(_OWORD *)(v63 + 15) = 0LL;
        v65 = (_DWORD *)v225.m128i_i64[0];
        *(_OWORD *)v60 = 0LL;
        v66 = v65[1];
        *((_OWORD *)v60 + 1) = 0LL;
        *((_OWORD *)v60 + 2) = 0LL;
        *((_OWORD *)v60 + 3) = 0LL;
        *((_OWORD *)v60 + 4) = 0LL;
        *((_OWORD *)v60 + 5) = 0LL;
        *((_OWORD *)v60 + 6) = 0LL;
        if ( v66 )
        {
          v99 = v65[5];
          v262 = 0LL;
          v100 = v65[4];
          v263 = 0LL;
          v278 = v229;
          v275 = s;
          v101 = v65[3];
          v280 = v236;
          v276 = v228;
          v277 = v231;
          v279 = v232;
          v102 = encodeLZ77((void **)&v262, &v275, v226, v47, (unsigned __int64)v64, v65[2], v101, v100, v99);
          v8 = v262;
          v62 = src[0];
          v49 = v102;
          if ( v102 )
          {
            dest[0] = 0LL;
            v85 = 0LL;
            v86 = 0LL;
            v244 = 0LL;
            v238 = 0LL;
            v246 = 0LL;
            v248 = 0LL;
            v239 = 0LL;
            v245[0] = 0LL;
            v249 = 0LL;
            v250 = 0LL;
            src[0] = 0LL;
            v247 = 0LL;
            size = 0LL;
            goto LABEL_79;
          }
          v67 = v263;
          goto LABEL_51;
        }
        v8 = 0LL;
        v67 = (__int64)&v64[-v47];
        v68 = 4LL * (_QWORD)&v64[-v47];
        if ( !v68 )
          goto LABEL_43;
        src[0] = v62;
        v239 = &v64[-v47];
        v238 = v64;
        v121 = malloc(4LL * (_QWORD)&v64[-v47]);
        v62 = src[0];
        v8 = (unsigned __int64)v121;
        if ( v121 )
        {
          v264 = v68;
          v67 = (__int64)v239;
          v64 = (char *)v238;
LABEL_43:
          if ( v47 >= (unsigned __int64)v64 )
            goto LABEL_51;
          if ( (unsigned __int64)(v67 - 1) <= 0xE )
          {
            v75 = v47;
            goto LABEL_49;
          }
          v69 = v67 & 0xFFFFFFFFFFFFFFF0LL;
          v70 = &v226[v47];
          v71 = 0LL;
          do
          {
            v72 = _mm_loadu_si128((const __m128i *)&v70[v71]);
            v73 = _mm_unpacklo_epi8(v72, (__m128i)0LL);
            *(__m128i *)(v8 + 4 * v71 + 16) = _mm_unpackhi_epi16(v73, (__m128i)0LL);
            v74 = _mm_unpackhi_epi8(v72, (__m128i)0LL);
            *(__m128i *)(v8 + 4 * v71) = _mm_unpacklo_epi16(v73, (__m128i)0LL);
            *(__m128i *)(v8 + 4 * v71 + 32) = _mm_unpacklo_epi16(v74, (__m128i)0LL);
            *(__m128i *)(v8 + 4 * v71 + 48) = _mm_unpackhi_epi16(v74, (__m128i)0LL);
            v71 += 16LL;
          }
          while ( v69 != v71 );
          if ( v67 == v69 )
            goto LABEL_52;
          v75 = v47 + v69;
LABEL_49:
          v76 = v226;
          do
          {
            *(_DWORD *)(v8 - 4 * v47 + 4 * v75) = v76[v75];
            ++v75;
          }
          while ( v75 < (unsigned __int64)v64 );
LABEL_51:
          if ( v67 )
          {
LABEL_52:
            v77 = 0LL;
            do
            {
              v78 = *(unsigned int *)(v8 + 4 * v77);
              ++v59[v78];
              if ( (unsigned int)v78 > 0x100 )
              {
                v79 = *(unsigned int *)(v8 + 4 * v77 + 8);
                v77 += 3LL;
                ++*((_DWORD *)v60 + v79);
              }
              ++v77;
            }
            while ( v77 != v67 );
          }
          v59[256] = 1;
          v80 = 286LL;
          do
          {
            v81 = v80--;
            if ( v59[v81 - 1] )
            {
              v82 = 4 * v81;
              goto LABEL_60;
            }
          }
          while ( v80 != 256 );
          v81 = 257LL;
          v82 = 1028LL;
LABEL_60:
          v238 = v62;
          v239 = (void *)v67;
          v83 = malloc(v82);
          v62 = v238;
          src[0] = v83;
          if ( v83 )
          {
            v266.m128i_i32[2] = 15;
            v84 = lodepng_huffman_code_lengths((unsigned int *)v83, v59, v81, 0xFu);
            v62 = v238;
            v49 = v84;
            if ( v84 )
            {
              dest[0] = 0LL;
              v85 = 0LL;
              v86 = 0LL;
              v244 = 0LL;
              v238 = 0LL;
              v246 = 0LL;
              v248 = 0LL;
              v239 = 0LL;
              v245[0] = 0LL;
              v249 = 0LL;
              v250 = 0LL;
              v247 = 0LL;
              size = 0LL;
              goto LABEL_79;
            }
            v265 = 0LL;
            v266.m128i_i32[3] = v81;
            v266.m128i_i64[0] = (__int64)src[0];
            v267 = 0LL;
            v115 = HuffmanTree_makeFromLengths2((__int64)&v265);
            v62 = v238;
            v49 = v115;
            v247 = v265;
            src[0] = (void *)v266.m128i_i64[0];
            v249 = (void *)*((_QWORD *)&v267 + 1);
            v250 = (void *)v267;
            if ( v115 )
            {
              v85 = 0LL;
              dest[0] = 0LL;
              v244 = 0LL;
              v86 = 0LL;
              v238 = 0LL;
              v246 = 0LL;
              v248 = 0LL;
              v239 = 0LL;
              v245[0] = 0LL;
              size = 0LL;
            }
            else
            {
              LODWORD(dest[0]) = v266.m128i_i32[3];
              v116 = 30LL;
              do
              {
                v117 = v116--;
                if ( *((_DWORD *)v60 + v117 - 1) )
                {
                  v118 = 4 * v117;
                  goto LABEL_96;
                }
              }
              while ( v116 != 1 );
              v117 = 2LL;
              v118 = 8LL;
LABEL_96:
              size = (size_t)v239;
              v119 = malloc(v118);
              v62 = v238;
              v239 = v119;
              if ( v119 )
              {
                v269 = 15;
                v120 = lodepng_huffman_code_lengths((unsigned int *)v119, (const unsigned int *)v60, v117, 0xFu);
                v62 = v238;
                v49 = v120;
                if ( v120 )
                {
                  dest[0] = 0LL;
                  v85 = 0LL;
                  v86 = 0LL;
                  v244 = 0LL;
                  v238 = 0LL;
                  v246 = 0LL;
                  v248 = 0LL;
                  v245[0] = 0LL;
                  size = 0LL;
                  goto LABEL_79;
                }
                v253 = (void *)size;
                ptr[0] = 0LL;
                ptr[1] = v239;
                v270 = v117;
                v271 = 0LL;
                v122 = HuffmanTree_makeFromLengths2((__int64)ptr);
                v62 = v238;
                v49 = v122;
                v245[0] = ptr[0];
                v239 = ptr[1];
                v246 = (void *)*((_QWORD *)&v271 + 1);
                v248 = (void *)v271;
                if ( v122 )
                {
                  v85 = 0LL;
                  v86 = 0LL;
                  dest[0] = 0LL;
                  v244 = 0LL;
                  v238 = 0LL;
                  size = 0LL;
                }
                else
                {
                  v123 = (int)dest[0];
                  v124 = 286;
                  v125 = v270;
                  v252 = v238;
                  if ( LODWORD(dest[0]) <= 0x11E )
                    v124 = (unsigned int)dest[0];
                  v126 = (char *)v124;
                  LODWORD(v254) = v124;
                  v127 = 30LL;
                  v251 = v126;
                  if ( v270 <= 0x1E )
                    v127 = v270;
                  v255 = v127;
                  v244 = &v126[v127];
                  size = 4LL * (_QWORD)&v126[v127];
                  v238 = (void *)v127;
                  dest[0] = malloc(size);
                  v128 = malloc(size);
                  v86 = dest[0];
                  v62 = v252;
                  size = (size_t)v128;
                  if ( v128 == 0LL || dest[0] == 0LL )
                  {
                    v85 = 0LL;
                    v49 = 83;
                    dest[0] = 0LL;
                    v244 = 0LL;
                    v238 = 0LL;
                  }
                  else
                  {
                    v129 = (unsigned __int64)v244;
                    v130 = v253;
                    if ( v123 )
                    {
                      v131 = 4LL * (_QWORD)v251;
                      v132 = dest[0];
                      dest[0] = v253;
                      v241 = v252;
                      v133 = (char *)memcpy(v132, src[0], 4LL * (_QWORD)v251);
                      v62 = v241;
                      v130 = dest[0];
                      v129 = (unsigned __int64)v244;
                      v86 = v133;
                      if ( v125 )
                      {
                        v134 = (__m128i *)&v133[v131];
                        v135 = 4 * (_DWORD)v238;
                        if ( (unsigned int)(4 * (_DWORD)v238) >= 0x40 )
                        {
                          v163 = (char *)v239;
                          v164 = v135;
                          v165 = v135 - 1;
                          v166 = (__m128i *)((char *)v134 + v164);
                          v167 = (const __m128i *)((char *)v239 + v164);
                          v166[-4] = _mm_loadu_si128(v167 - 4);
                          v166[-3] = _mm_loadu_si128(v167 - 3);
                          v166[-2] = _mm_loadu_si128(v167 - 2);
                          v166[-1] = _mm_loadu_si128(v167 - 1);
                          if ( v165 >= 0x40 )
                          {
                            v168 = v165 & 0xFFFFFFC0;
                            v169 = 0;
                            do
                            {
                              v170 = v169;
                              v169 += 64;
                              v171 = _mm_loadu_si128((const __m128i *)&v163[v170 + 16]);
                              v172 = _mm_loadu_si128((const __m128i *)&v163[v170 + 32]);
                              v173 = _mm_loadu_si128((const __m128i *)&v163[v170 + 48]);
                              *(__m128i *)((char *)v134 + v170) = _mm_loadu_si128((const __m128i *)&v163[v170]);
                              *(__m128i *)((char *)&v134[1] + v170) = v171;
                              *(__m128i *)((char *)&v134[2] + v170) = v172;
                              *(__m128i *)((char *)&v134[3] + v170) = v173;
                            }
                            while ( v169 < v168 );
                          }
                        }
                        else if ( (v135 & 0x20) != 0 )
                        {
                          v211 = (char *)v239;
                          v212 = (const __m128i *)v239;
                          *v134 = _mm_loadu_si128((const __m128i *)v239);
                          v134[1] = _mm_loadu_si128(v212 + 1);
                          v213 = (__int64)v134[2].m128i_i64 + v135;
                          *(__m128i *)(v213 - 64) = _mm_loadu_si128((const __m128i *)&v211[v135 - 32]);
                          *(__m128i *)(v213 - 48) = _mm_loadu_si128((const __m128i *)&v211[v135 - 16]);
                        }
                        else if ( (v135 & 0x10) != 0 )
                        {
                          v210 = (char *)v239;
                          *v134 = _mm_loadu_si128((const __m128i *)v239);
                          *(__m128i *)((char *)&v134[-1] + v135) = _mm_loadu_si128((const __m128i *)&v210[v135 - 16]);
                        }
                        else if ( (v135 & 8) != 0 )
                        {
                          v209 = (char *)v239;
                          v134->m128i_i64[0] = *(_QWORD *)v239;
                          *(__int64 *)((char *)&v134->m128i_i64[-1] + v135) = *(_QWORD *)&v209[v135 - 8];
                        }
                        else if ( (v135 & 4) != 0 )
                        {
                          v208 = (char *)v239;
                          v134->m128i_i32[0] = *(_DWORD *)v239;
                          v134->m128i_i32[v135 / 4 - 1] = *(_DWORD *)&v208[v135 - 4];
                        }
                        else if ( v135 )
                        {
                          v134->m128i_i8[0] = *(_BYTE *)v239;
                        }
                      }
                    }
                    else
                    {
                      if ( !v244 )
                        goto LABEL_135;
                      v195 = (__m128i *)((char *)dest[0] + 4 * (_QWORD)v251);
                      v196 = 4 * (_DWORD)v238;
                      if ( (unsigned int)(4 * (_DWORD)v238) >= 0x40 )
                      {
                        v197 = (char *)v239;
                        v198 = v196;
                        v199 = v196 - 1;
                        v200 = (__m128i *)((char *)v195 + v198);
                        v201 = (const __m128i *)((char *)v239 + v198);
                        v200[-4] = _mm_loadu_si128(v201 - 4);
                        v200[-3] = _mm_loadu_si128(v201 - 3);
                        v200[-2] = _mm_loadu_si128(v201 - 2);
                        v200[-1] = _mm_loadu_si128(v201 - 1);
                        if ( v199 >= 0x40 )
                        {
                          v202 = v199 & 0xFFFFFFC0;
                          v203 = 0;
                          do
                          {
                            v204 = v203;
                            v203 += 64;
                            v205 = _mm_loadu_si128((const __m128i *)&v197[v204 + 16]);
                            v206 = _mm_loadu_si128((const __m128i *)&v197[v204 + 32]);
                            v207 = _mm_loadu_si128((const __m128i *)&v197[v204 + 48]);
                            *(__m128i *)((char *)v195 + v204) = _mm_loadu_si128((const __m128i *)&v197[v204]);
                            *(__m128i *)((char *)&v195[1] + v204) = v205;
                            *(__m128i *)((char *)&v195[2] + v204) = v206;
                            *(__m128i *)((char *)&v195[3] + v204) = v207;
                          }
                          while ( v203 < v202 );
                        }
                      }
                      else if ( (v196 & 0x20) != 0 )
                      {
                        v215 = (char *)v239;
                        v216 = v196;
                        v217 = (__int64)v195[2].m128i_i64 + v196;
                        v218 = (const __m128i *)v239;
                        *v195 = _mm_loadu_si128((const __m128i *)v239);
                        v195[1] = _mm_loadu_si128(v218 + 1);
                        *(__m128i *)(v217 - 64) = _mm_loadu_si128((const __m128i *)&v215[v216 - 32]);
                        *(__m128i *)(v217 - 48) = _mm_loadu_si128((const __m128i *)&v215[v216 - 16]);
                      }
                      else if ( (v196 & 0x10) != 0 )
                      {
                        v220 = (char *)v239;
                        *v195 = _mm_loadu_si128((const __m128i *)v239);
                        *(__m128i *)((char *)&v195[-1] + v196) = _mm_loadu_si128((const __m128i *)&v220[v196 - 16]);
                      }
                      else if ( (v196 & 8) != 0 )
                      {
                        v219 = (char *)v239;
                        v195->m128i_i64[0] = *(_QWORD *)v239;
                        *(__int64 *)((char *)&v195->m128i_i64[-1] + v196) = *(_QWORD *)&v219[v196 - 8];
                      }
                      else if ( (v196 & 4) != 0 )
                      {
                        v214 = (char *)v239;
                        v195->m128i_i32[0] = *(_DWORD *)v239;
                        v195->m128i_i32[v196 / 4 - 1] = *(_DWORD *)&v214[v196 - 4];
                      }
                      else if ( v196 )
                      {
                        v195->m128i_i8[0] = *(_BYTE *)v239;
                      }
                    }
                    v238 = v62;
                    v136 = 0LL;
                    v137 = 0LL;
                    dest[0] = (void *)v8;
                    v241 = v130;
                    v138 = size;
                    while ( 2 )
                    {
                      v139 = v137 + 1;
                      v140 = v86[v137];
                      LODWORD(v141) = 0;
                      v142 = v139;
                      if ( v139 < v129 )
                      {
                        do
                        {
                          if ( v86[v142] != v140 )
                            break;
                          v141 = (unsigned int)(v141 + 1);
                          v142 = v139 + v141;
                        }
                        while ( v139 + v141 < v129 );
                        v143 = 4 * v136;
                        v144 = v138 + 4 * v136;
                        if ( v140 )
                        {
                          if ( (unsigned int)v141 <= 2 )
                            goto LABEL_138;
                          v154 = (unsigned int)v141;
                          *(_DWORD *)v144 = v140;
                          v155 = (unsigned int)v141 / 6;
                          v156 = (unsigned int)v141 % 6;
                          if ( (unsigned int)v141 <= 5 )
                          {
                            ++v136;
                          }
                          else
                          {
                            v157 = 1LL;
                            *(_QWORD *)(v144 + 4) = 0x300000010LL;
                            if ( v155 > 1 )
                            {
                              if ( (((_BYTE)v155 - 1) & 1) == 0
                                || (v157 = 2LL, *(_QWORD *)(v144 + 12) = 0x300000010LL, v155 > 2) )
                              {
                                do
                                {
                                  *(_QWORD *)(v144 + 8 * v157 + 4) = 0x300000010LL;
                                  *(_QWORD *)(v144 + 8 * v157 + 12) = 0x300000010LL;
                                  v157 += 2LL;
                                }
                                while ( v157 < v155 );
                              }
                            }
                            v136 += 2 * v155 + 1;
                          }
                          if ( v156 <= 2 )
                          {
                            v154 = (unsigned int)v141 - v156;
                          }
                          else
                          {
                            v158 = 4 * v136;
                            *(_DWORD *)(v138 + 4 * v136) = 16;
                            v136 += 2LL;
                            *(_DWORD *)(v138 + v158 + 4) = v156 - 3;
                          }
                          v137 = v139 + v154;
                        }
                        else
                        {
                          if ( (unsigned int)v141 <= 1 )
                            goto LABEL_138;
                          v145 = v141 + 1;
                          v136 += 2LL;
                          v146 = (unsigned int *)(v138 + v143 + 4);
                          if ( (unsigned int)(v141 + 1) > 0xA )
                          {
                            if ( v145 > 0x8A )
                              v145 = 138;
                            v147 = v145 - 11;
                            LODWORD(v141) = v145 - 1;
                            v148 = 18;
                          }
                          else
                          {
                            v147 = v141 - 2;
                            v148 = 17;
                          }
                          *(_DWORD *)v144 = v148;
                          *v146 = v147;
                          v137 = v139 + (unsigned int)v141;
                        }
                      }
                      else
                      {
LABEL_138:
                        *(_DWORD *)(v138 + 4 * v136) = v140;
                        v137 = v139;
                        ++v136;
                      }
                      if ( v129 != v137 )
                        continue;
                      break;
                    }
                    v62 = v238;
                    v130 = v241;
                    v129 = 0LL;
                    v8 = (unsigned __int64)dest[0];
                    if ( v136 )
                    {
                      v149 = size;
                      v150 = v240;
                      do
                      {
                        v151 = *(unsigned int *)(v149 + 4 * v129);
                        ++v150[v151];
                        v129 = v129 - (((unsigned int)v151 < 0x10) - 1LL) + 1;
                      }
                      while ( v136 != v129 );
                    }
LABEL_135:
                    v241 = v86;
                    v238 = v62;
                    v244 = (void *)v129;
                    dest[0] = v130;
                    v152 = (unsigned int *)malloc(0x4CuLL);
                    v62 = v238;
                    v86 = v241;
                    v85 = v152;
                    if ( v152 )
                    {
                      v273 = 0x1300000007LL;
                      v153 = lodepng_huffman_code_lengths(v152, v240, 19LL, 7u);
                      v62 = v238;
                      v86 = v241;
                      v49 = v153;
                      if ( v153 )
                      {
                        LOBYTE(v241) = 0;
                        dest[0] = 0LL;
                        v244 = 0LL;
                        v238 = 0LL;
                        goto LABEL_79;
                      }
                      v251 = v241;
                      v241 = v238;
                      v272.m128i_i64[1] = (__int64)v85;
                      v253 = v244;
                      v252 = dest[0];
                      v272.m128i_i64[0] = 0LL;
                      v274 = 0LL;
                      v174 = HuffmanTree_makeFromLengths2((__int64)&v272);
                      v85 = (unsigned int *)v272.m128i_i64[1];
                      v62 = v241;
                      v49 = v174;
                      v86 = v251;
                      v238 = (void *)v272.m128i_i64[0];
                      dest[0] = (void *)v274.m128i_i64[1];
                      v244 = (void *)v274.m128i_i64[0];
                      if ( v174 )
                      {
                        LOBYTE(v241) = 0;
                      }
                      else
                      {
                        v175 = 19LL;
                        while ( 1 )
                        {
                          v176 = v175--;
                          v177 = *(_DWORD *)(v272.m128i_i64[1] + 4LL * CLCL_ORDER[v175]);
                          if ( v177 )
                            break;
                          if ( v175 == 4 )
                            goto LABEL_165;
                        }
                        v177 = v176 - 4;
                        v175 = v176;
LABEL_165:
                        v178 = v230.m128i_i32[0];
                        LODWORD(v256) = v177;
                        v257 = (char *)v253;
                        v253 = (void *)v175;
                        v230.m128i_i64[0] = (__int64)&v258;
                        writeBits(&v258, v178, 1LL);
                        writeBits((void ***)v230.m128i_i64[0], 0, 1LL);
                        writeBits((void ***)v230.m128i_i64[0], 1u, 1LL);
                        writeBits((void ***)v230.m128i_i64[0], (_DWORD)v254 - 257, 5LL);
                        writeBits((void ***)v230.m128i_i64[0], v255 - 1, 5LL);
                        writeBits((void ***)v230.m128i_i64[0], (unsigned int)v256, 4LL);
                        v179 = v253;
                        v256 = v59;
                        v180 = (void ***)v230.m128i_i64[0];
                        v253 = (void *)v8;
                        v254 = v257;
                        v181 = &CLCL_ORDER[(_QWORD)v179];
                        v255 = 0;
                        v182 = CLCL_ORDER;
                        do
                        {
                          v183 = *v182++;
                          writeBits(v180, v85[v183], 3LL);
                        }
                        while ( v182 != v181 );
                        v184 = v254;
                        v185 = v241;
                        v186 = v251;
                        v187 = (__int64)v252;
                        v8 = (unsigned __int64)v253;
                        v49 = v255;
                        v59 = v256;
                        if ( v254 )
                        {
                          v254 = v46;
                          v188 = size;
                          v189 = v184;
                          v190 = 0LL;
                          v257 = (char *)v60;
                          while ( 1 )
                          {
                            v191 = *(unsigned int *)(v188 + 4LL * (_QWORD)v190);
                            v192 = 4LL * (_QWORD)v190;
                            v190 = (char *)v190 + 1;
                            v193 = v191;
                            writeBitsReversed(v230.m128i_i64[0], *((_DWORD *)v238 + v191), v85[v191]);
                            if ( v193 == 16 )
                              break;
                            if ( v193 == 17 )
                            {
                              writeBits((void ***)v230.m128i_i64[0], *(_DWORD *)(v188 + v192 + 4), 3LL);
                              goto LABEL_174;
                            }
                            if ( v193 == 18 )
                            {
                              writeBits((void ***)v230.m128i_i64[0], *(_DWORD *)(v188 + v192 + 4), 7LL);
                              goto LABEL_174;
                            }
LABEL_171:
                            if ( v190 == v189 )
                            {
                              v185 = v241;
                              v186 = v251;
                              v187 = (__int64)v252;
                              v8 = (unsigned __int64)v253;
                              v46 = v254;
                              v49 = v255;
                              v59 = v256;
                              v60 = v257;
                              goto LABEL_178;
                            }
                          }
                          writeBits((void ***)v230.m128i_i64[0], *(_DWORD *)(v188 + v192 + 4), 2LL);
LABEL_174:
                          v190 = (char *)v190 + 1;
                          goto LABEL_171;
                        }
LABEL_178:
                        v251 = v186;
                        v241 = v185;
                        v262 = v8;
                        v263 = v187;
                        writeLZ77data((void ***)v230.m128i_i64[0], &v262, &v265, ptr);
                        v62 = v241;
                        v86 = v251;
                        v194 = *((_DWORD *)src[0] + 256);
                        if ( v194 )
                        {
                          v252 = v251;
                          v251 = v241;
                          writeBitsReversed(v230.m128i_i64[0], *((_DWORD *)v247 + 256), v194);
                          v62 = v251;
                          v86 = v252;
                          LOBYTE(v241) = v221[0];
                        }
                        else
                        {
                          LOBYTE(v241) = 0;
                          v49 = 64;
                        }
                      }
                    }
                    else
                    {
                      LOBYTE(v241) = 0;
                      v49 = 83;
                      dest[0] = 0LL;
                      v244 = 0LL;
                      v238 = 0LL;
                    }
                  }
                }
              }
              else
              {
                v85 = 0LL;
                v86 = 0LL;
                dest[0] = 0LL;
                v49 = 83;
                v244 = 0LL;
                v238 = 0LL;
                v246 = 0LL;
                v248 = 0LL;
                v245[0] = 0LL;
                size = 0LL;
              }
            }
          }
          else
          {
            v85 = 0LL;
            v86 = 0LL;
            v49 = 83;
            dest[0] = 0LL;
            v244 = 0LL;
            v238 = 0LL;
            v246 = 0LL;
            v248 = 0LL;
            v239 = 0LL;
            v245[0] = 0LL;
            v249 = 0LL;
            v250 = 0LL;
            v247 = 0LL;
            size = 0LL;
          }
        }
        else
        {
          v85 = 0LL;
          v86 = 0LL;
          v49 = 83;
          dest[0] = 0LL;
          v244 = 0LL;
          v238 = 0LL;
          v246 = 0LL;
          v248 = 0LL;
          v239 = 0LL;
          v245[0] = 0LL;
          v249 = 0LL;
          v250 = 0LL;
          src[0] = 0LL;
          v247 = 0LL;
          size = 0LL;
        }
      }
LABEL_79:
      v230.m128i_i64[0] = (__int64)v62;
      v221[0] = v86;
      free((void *)v8);
      free(v247);
      free(src[0]);
      free(v250);
      free(v249);
      free(v245[0]);
      free(v239);
      free(v248);
      free(v246);
      free(v238);
      free(v85);
      free(v244);
      free(dest[0]);
      free(v59);
      free(v60);
      free(v240);
      free(v221[0]);
      free((void *)size);
      v50 = v230.m128i_i64[0];
      LOBYTE(v221[0]) = (_BYTE)v241;
LABEL_28:
      if ( !LOBYTE(v221[0]) )
        goto LABEL_36;
      goto LABEL_29;
    }
    v18 = v15 - 1;
    LODWORD(v227) = v221[0];
    v225 = _mm_shuffle_epi32(_mm_cvtsi32_si128(8u), 0);
    *(__m128i *)v221 = _mm_shuffle_epi32(_mm_cvtsi32_si128(4u), 0);
    memset(v231, 255, v16);
    v19 = (int)v227;
    if ( v18 <= 6 )
    {
      v32 = v228;
      v31 = 0;
    }
    else
    {
      v20 = _mm_load_si128((const __m128i *)v221);
      v21 = _mm_load_si128((const __m128i *)&xmmword_7DA10);
      v22 = _mm_load_si128(&v225);
      v23 = (__m128i *)v228;
      v24 = v21;
      v25 = (__m128i *)((char *)v228 + 16 * (v17 >> 3));
      do
      {
        v26 = v24;
        v27 = v24;
        ++v23;
        v28 = _mm_add_epi32(v24, v20);
        v24 = _mm_add_epi32(v24, v22);
        v29 = _mm_unpackhi_epi16(v27, v28);
        v30 = _mm_unpacklo_epi16(v26, v28);
        v23[-1] = _mm_unpacklo_epi16(_mm_unpacklo_epi16(v30, v29), _mm_unpackhi_epi16(v30, v29));
      }
      while ( v25 != v23 );
      v31 = 8 * (v17 >> 3);
      v32 = v228;
      if ( v17 == v31 )
      {
        LODWORD(v227) = v19;
        v230 = v21;
        memset(v229, 255, 0x40CuLL);
        v33 = (int)v227;
        v34 = _mm_load_si128(&v230);
        goto LABEL_20;
      }
    }
    do
    {
      v32[v31] = v31;
      ++v31;
    }
    while ( v17 != v31 );
    LODWORD(v227) = v19;
    memset(v229, 255, 0x40CuLL);
    v33 = (int)v227;
    if ( v18 <= 6 )
    {
      v45 = v232;
      v44 = 0;
      do
      {
LABEL_23:
        v45[v44] = v44;
        ++v44;
      }
      while ( v17 != v44 );
      goto LABEL_24;
    }
    v34 = _mm_load_si128((const __m128i *)&xmmword_7DA10);
LABEL_20:
    v35 = _mm_load_si128((const __m128i *)v221);
    v36 = _mm_load_si128(&v225);
    v37 = (__m128i *)v232;
    v38 = (__m128i *)((char *)v232 + 16 * (v17 >> 3));
    do
    {
      v39 = v34;
      v40 = v34;
      ++v37;
      v41 = _mm_add_epi32(v34, v35);
      v34 = _mm_add_epi32(v34, v36);
      v42 = _mm_unpackhi_epi16(v40, v41);
      v43 = _mm_unpacklo_epi16(v39, v41);
      v37[-1] = _mm_unpacklo_epi16(_mm_unpacklo_epi16(v43, v42), _mm_unpackhi_epi16(v43, v42));
    }
    while ( v38 != v37 );
    v44 = 8 * (v17 >> 3);
    v45 = v232;
    if ( v17 == v44 )
      goto LABEL_24;
    goto LABEL_23;
  }
  v87 = a4 + 65534;
  if ( a4 >= 0xFFFFFFFFFFFF0002LL || a4 == 0 )
  {
    v6 = v283;
    goto LABEL_38;
  }
  v89 = v10;
  LODWORD(v227) = 0;
  v90 = v11;
  v282 = v5;
  v91 = 0LL;
  v92 = 0LL;
  v284 = v7;
  v8 = v87 / 0xFFFF;
  v221[0] = (void *)(v87 / 0xFFFF - 1);
  while ( 1 )
  {
    v97 = a4 - v91;
    if ( a4 - v91 <= 0xFFFE )
    {
      v93 = a4 - v91;
      v94 = v91 - a4 + 0xFFFF;
    }
    else
    {
      v94 = 0;
      v97 = 0xFFFFLL;
      v93 = 0xFFFF;
    }
    v95 = v11 + 5;
    v96 = v11 + 5 + v97;
    v261.m128i_i64[0] = v96;
    if ( v90 < v96 )
      break;
LABEL_68:
    v89[v11] = v221[0] == v92;
    *(_WORD *)((char *)v260 + v11 + 1) = v93;
    *(_WORD *)((char *)v260 + v11 + 3) = v94;
    v89 = v260;
    if ( v97 )
    {
      memcpy((char *)v260 + v95, &v226[v91], v97);
      v89 = v260;
    }
    ++v92;
    v11 = v261.m128i_i64[0];
    if ( (char *)v8 == v92 )
    {
      v9 = (unsigned int)v227;
      v5 = v282;
      v10 = v89;
      v6 = v283;
      v7 = v284;
      goto LABEL_38;
    }
    v90 = v261.m128i_u64[1];
    v91 += v97;
  }
  v225.m128i_i32[0] = v94;
  LODWORD(v223) = v93;
  v222 = v96 + (v90 >> 1);
  v98 = realloc(v89, v222);
  LOWORD(v93) = v223;
  v95 = v11 + 5;
  LOWORD(v94) = v225.m128i_i16[0];
  v89 = v98;
  if ( v98 )
  {
    v261.m128i_i64[1] = v222;
    v260 = v98;
    goto LABEL_68;
  }
  v10 = v260;
  v11 = v261.m128i_i64[0];
  v9 = 83;
  v5 = v282;
  v6 = v283;
  v7 = v284;
LABEL_38:
  *v233 = v10;
  *v234 = v11;
  if ( v281 != __readfsqword(0x28u) )
  {
    v282 = v5;
    v283 = v6;
    v284 = v7;
    v285 = v8;
  }
  return v9;
}


// --- Function: _Z23lodepng_zlib_decompressPPhPmPKhmPK25LodePNGDecompressSettings ---
__int64 __fastcall lodepng_zlib_decompress(
        unsigned __int8 **a1,
        __m128i *a2,
        unsigned __int8 *a3,
        unsigned __int64 a4,
        __int64 a5)
{
  __m128i v5; // xmm0
  unsigned __int8 *v6; // rax
  unsigned int v7; // edx
  unsigned __int8 *v9; // [rsp+0h] [rbp-38h] BYREF
  __m128i v10; // [rsp+8h] [rbp-30h]
  unsigned __int64 v11; // [rsp+18h] [rbp-20h]

  v5 = _mm_loadl_epi64(a2);
  v6 = *a1;
  v11 = __readfsqword(0x28u);
  v9 = v6;
  v10 = _mm_unpacklo_epi64(v5, v5);
  v7 = lodepng_zlib_decompressv(&v9, a3, a4, a5);
  *a1 = v9;
  a2->m128i_i64[0] = v10.m128i_i64[0];
  return v7;
}


// --- Function: _Z21lodepng_zlib_compressPPhPmPKhmPK23LodePNGCompressSettings ---
__int64 __fastcall lodepng_zlib_compress(_QWORD *a1, __int64 *a2, const unsigned __int8 *a3, size_t a4, __int64 a5)
{
  const unsigned __int8 *v5; // r12
  unsigned int (__fastcall *v8)(void **, __int64 *); // rax
  unsigned int v9; // er13
  __int64 v10; // r14
  size_t v11; // rdi
  _WORD *v12; // rax
  _WORD *v13; // r9
  unsigned int v14; // er10
  unsigned int v15; // edx
  unsigned int v16; // ecx
  unsigned int v17; // er13
  unsigned __int8 *v18; // rax
  int v19; // esi
  unsigned int v20; // ecx
  char v21; // di
  unsigned int v22; // esi
  unsigned int v23; // er10
  __int64 v24; // rax
  __int64 v25; // rax
  unsigned int v26; // er14
  unsigned int v28; // eax
  void *ptr; // [rsp+8h] [rbp-40h] BYREF
  __int64 v30[7]; // [rsp+10h] [rbp-38h] BYREF

  v5 = a3;
  v8 = *(unsigned int (__fastcall **)(void **, __int64 *))(a5 + 32);
  v30[1] = __readfsqword(0x28u);
  v9 = a4;
  ptr = 0LL;
  v30[0] = 0LL;
  if ( v8 )
  {
    if ( v8(&ptr, v30) )
    {
      *a1 = 0LL;
      v26 = 111;
      *a2 = 0LL;
      goto LABEL_18;
    }
  }
  else
  {
    v28 = lodepng_deflate(&ptr, v30, a3, a4, (unsigned int *)a5);
    *a1 = 0LL;
    v26 = v28;
    *a2 = 0LL;
    if ( v28 )
      goto LABEL_18;
  }
  v10 = v30[0];
  v11 = v30[0] + 6;
  *a2 = v30[0] + 6;
  v12 = malloc(v11);
  *a1 = v12;
  v13 = v12;
  if ( v12 )
  {
    v14 = v9;
    if ( v9 )
    {
      v15 = 1;
      v16 = 0;
      do
      {
        v17 = 5552;
        v18 = (unsigned __int8 *)v5;
        if ( v14 <= 0x15B0 )
          v17 = v14;
        v14 -= v17;
        do
        {
          v19 = *v18++;
          v15 += v19;
          v16 += v15;
        }
        while ( v18 != &v5[v17] );
        v5 += v17;
        v15 %= 0xFFF1u;
        v16 %= 0xFFF1u;
      }
      while ( v14 );
      v20 = v15 | (v16 << 16);
      v21 = BYTE1(v20);
      v22 = HIWORD(v20);
      v23 = HIBYTE(v20);
    }
    else
    {
      LOBYTE(v20) = 1;
      v21 = 0;
      LOBYTE(v22) = 0;
      LOBYTE(v23) = 0;
    }
    *v13 = 376;
    if ( v10 )
    {
      v24 = 0LL;
      do
      {
        *((_BYTE *)v13 + v24 + 2) = *((_BYTE *)ptr + v24);
        ++v24;
        v13 = (_WORD *)*a1;
      }
      while ( v30[0] != v24 );
      v25 = *a2;
    }
    else
    {
      v25 = 6LL;
    }
    *((_BYTE *)v13 + v25 - 4) = v23;
    v26 = 0;
    *((_BYTE *)v13 + v25 - 3) = v22;
    *((_BYTE *)v13 + v25 - 2) = v21;
    *((_BYTE *)v13 + v25 - 1) = v20;
  }
  else
  {
    v26 = 83;
  }
LABEL_18:
  free(ptr);
  return v26;
}


// --- Function: _Z30lodepng_compress_settings_initP23LodePNGCompressSettings ---
__int64 __fastcall lodepng_compress_settings_init(__int64 a1)
{
  __m128i si128; // xmm0
  __int64 result; // rax

  si128 = _mm_load_si128((const __m128i *)&xmmword_7DA20);
  *(_QWORD *)(a1 + 40) = 0LL;
  result = 0x100000080LL;
  *(_QWORD *)(a1 + 16) = 0x100000080LL;
  *(__m128i *)a1 = si128;
  *(_OWORD *)(a1 + 24) = 0LL;
  return result;
}


// --- Function: _Z32lodepng_decompress_settings_initP25LodePNGDecompressSettings ---
void __fastcall lodepng_decompress_settings_init(__int64 a1)
{
  *(_QWORD *)a1 = 0LL;
  *(_QWORD *)(a1 + 8) = 0LL;
  *(_QWORD *)(a1 + 32) = 0LL;
  *(_OWORD *)(a1 + 16) = 0LL;
}


// --- Function: _Z13lodepng_crc32PKhm ---
__int64 __fastcall lodepng_crc32(const unsigned __int8 *a1, unsigned __int64 a2)
{
  unsigned __int64 v2; // r15
  const unsigned __int8 *v3; // rcx
  const unsigned __int8 *v4; // r14
  unsigned int v5; // eax
  __int64 v6; // rdi
  __int64 v7; // rdx
  const unsigned __int8 *v8; // r15
  char v9; // dl
  const unsigned __int8 *v11; // [rsp+8h] [rbp-38h]

  v2 = a2;
  if ( a2 <= 7 )
  {
    v5 = -1;
  }
  else
  {
    v3 = a1;
    v11 = a1;
    v4 = &a1[8 * (a2 >> 3)];
    v5 = -1;
    do
    {
      v6 = v3[5];
      v7 = v3[4];
      v3 += 8;
      v5 = lodepng_crc32_table5[(unsigned __int8)(*(v3 - 6) ^ BYTE2(v5))] ^ lodepng_crc32_table6[(unsigned __int8)(BYTE1(v5) ^ *(v3 - 7))] ^ lodepng_crc32_table7[(unsigned __int8)(v5 ^ *(v3 - 8))] ^ lodepng_crc32_table0[*(v3 - 1)] ^ lodepng_crc32_table1[*(v3 - 2)] ^ lodepng_crc32_table2[v6] ^ lodepng_crc32_table3[v7] ^ lodepng_crc32_table4[(unsigned __int8)(*(v3 - 5) ^ HIBYTE(v5))];
    }
    while ( v3 != v4 );
    v2 = a2 & 7;
    a1 = &v11[8 * (a2 >> 3)];
  }
  if ( v2 )
  {
    v8 = &a1[v2];
    do
    {
      v9 = *a1++;
      v5 = lodepng_crc32_table0[(unsigned __int8)(v5 ^ v9)] ^ (v5 >> 8);
    }
    while ( a1 != v8 );
  }
  return ~v5;
}


// --- Function: _Z20lodepng_chunk_lengthPKh ---
__int64 __fastcall lodepng_chunk_length(const unsigned __int8 *a1)
{
  return _byteswap_ulong(*(_DWORD *)a1);
}


// --- Function: _Z18lodepng_chunk_typePcPKh ---
__int64 __fastcall lodepng_chunk_type(char *a1, const unsigned __int8 *a2)
{
  __int64 result; // rax

  for ( result = 0LL; result != 4; ++result )
    a1[result] = a2[result + 4];
  a1[4] = 0;
  return result;
}


// --- Function: _Z25lodepng_chunk_type_equalsPKhPKc ---
bool __fastcall lodepng_chunk_type_equals(const unsigned __int8 *a1, const char *a2)
{
  const char *v2; // rax

  if ( !*a2 )
    return 0;
  v2 = a2;
  do
    ++v2;
  while ( *v2 );
  return v2 - a2 == 4 && a1[4] == *a2 && a1[5] == a2[1] && a1[6] == a2[2] && a1[7] == a2[3];
}


// --- Function: _Z23lodepng_chunk_ancillaryPKh ---
_BOOL8 __fastcall lodepng_chunk_ancillary(const unsigned __int8 *a1)
{
  return (a1[4] & 0x20) != 0;
}


// --- Function: _Z21lodepng_chunk_privatePKh ---
_BOOL8 __fastcall lodepng_chunk_private(const unsigned __int8 *a1)
{
  return (a1[5] & 0x20) != 0;
}


// --- Function: _Z24lodepng_chunk_safetocopyPKh ---
_BOOL8 __fastcall lodepng_chunk_safetocopy(const unsigned __int8 *a1)
{
  return (a1[7] & 0x20) != 0;
}


// --- Function: _Z18lodepng_chunk_dataPh ---
unsigned __int8 *__fastcall lodepng_chunk_data(unsigned __int8 *a1)
{
  return a1 + 8;
}


// --- Function: _Z24lodepng_chunk_data_constPKh ---
const unsigned __int8 *__fastcall lodepng_chunk_data_const(const unsigned __int8 *a1)
{
  return a1 + 8;
}


// --- Function: _Z23lodepng_chunk_check_crcPKh ---
_BOOL8 __fastcall lodepng_chunk_check_crc(const unsigned __int8 *a1)
{
  int v1; // eax

  v1 = lodepng_chunk_length(a1);
  return (unsigned int)lodepng_crc32(a1 + 4, (unsigned int)(v1 + 4)) != _byteswap_ulong(*(_DWORD *)&a1[v1 + 8]);
}


// --- Function: _Z26lodepng_chunk_generate_crcPh ---
__int64 __fastcall lodepng_chunk_generate_crc(unsigned __int8 *a1)
{
  unsigned int v1; // eax
  __int64 v2; // rbx
  __int64 result; // rax

  v1 = lodepng_chunk_length(a1);
  v2 = v1;
  result = _byteswap_ulong(lodepng_crc32(a1 + 4, v1 + 4));
  *(_DWORD *)&a1[v2 + 8] = result;
  return result;
}


// --- Function: _ZL13addChunk_PLTEP8ucvectorPK16LodePNGColorMode ---
__int64 __fastcall addChunk_PLTE(char **a1, __int64 a2)
{
  __int64 v2; // rbx
  unsigned int v3; // er8
  __int64 v4; // rax
  unsigned __int8 *v5; // rdi
  unsigned __int8 *v6; // rdx
  __int64 v7; // rax
  __int64 v8; // rcx
  unsigned __int8 v9; // si
  unsigned __int8 *v11; // [rsp+10h] [rbp-18h] BYREF
  unsigned __int64 v12; // [rsp+18h] [rbp-10h]
  __int64 v13; // [rsp+20h] [rbp-8h]

  v3 = 68;
  v12 = __readfsqword(0x28u);
  v4 = *(_QWORD *)(a2 + 16);
  if ( (unsigned __int64)(v4 - 1) <= 0xFF )
  {
    v2 = a2;
    v3 = lodepng_chunk_init((__int64)&v11, a1, 3 * v4, "PLTE");
    if ( !v3 )
    {
      v5 = v11;
      if ( *(_QWORD *)(a2 + 16) )
      {
        v6 = v11 + 8;
        v7 = 0LL;
        v8 = 0LL;
        do
        {
          ++v8;
          v6 += 3;
          *(v6 - 3) = *(_BYTE *)(*(_QWORD *)(v2 + 8) + v7);
          *(v6 - 2) = *(_BYTE *)(*(_QWORD *)(v2 + 8) + v7 + 1);
          v9 = *(_BYTE *)(*(_QWORD *)(v2 + 8) + v7 + 2);
          v7 += 4LL;
          *(v6 - 1) = v9;
        }
        while ( *(_QWORD *)(v2 + 16) != v8 );
      }
      lodepng_chunk_generate_crc(v5);
      v3 = 0;
    }
  }
  if ( v12 != __readfsqword(0x28u) )
    v13 = v2;
  return v3;
}


// --- Function: _ZL13addChunk_tEXtP8ucvectorPKcS2_ ---
__int64 __fastcall addChunk_tEXt(char **a1, _BYTE *a2, _BYTE *a3)
{
  unsigned __int8 *v3; // r15
  _BYTE *v5; // rax
  __int64 v6; // rbp
  __int64 v7; // rdx
  unsigned __int64 v8; // rcx
  _BYTE *v9; // rax
  size_t v10; // rbx
  unsigned int v11; // er14
  unsigned __int8 *v13; // [rsp+0h] [rbp-48h] BYREF
  unsigned __int64 v14; // [rsp+8h] [rbp-40h]
  unsigned __int8 *v15; // [rsp+40h] [rbp-8h]

  v14 = __readfsqword(0x28u);
  v13 = 0LL;
  if ( *a2 )
  {
    v5 = a2;
    do
      ++v5;
    while ( *v5 );
    v6 = v5 - a2;
    v7 = v5 - a2 + 1;
    v8 = v5 - a2 - 1;
    if ( !*a3 )
    {
      v10 = 0LL;
      goto LABEL_8;
    }
  }
  else
  {
    v8 = -1LL;
    v7 = 1LL;
    v6 = 0LL;
    if ( !*a3 )
      goto LABEL_16;
  }
  v9 = a3;
  do
    ++v9;
  while ( *v9 );
  v10 = v9 - a3;
  v7 += v9 - a3;
LABEL_8:
  if ( v8 > 0x4E )
  {
LABEL_16:
    v11 = 89;
    goto LABEL_13;
  }
  v11 = lodepng_chunk_init((__int64)&v13, a1, v7, "tEXt");
  if ( !v11 )
  {
    v3 = v13;
    memcpy(v13 + 8, a2, (v6 == 0) + v6);
    v3[v6 + 8] = 0;
    if ( v10 )
      memcpy(&v3[v6 + 9], a3, v10);
    lodepng_chunk_generate_crc(v3);
  }
LABEL_13:
  if ( v14 != __readfsqword(0x28u) )
    v15 = v3;
  return v11;
}


// --- Function: _Z18lodepng_chunk_nextPhS_.localalias ---
unsigned __int64 __fastcall lodepng_chunk_next(unsigned __int64 a1, unsigned __int64 a2)
{
  unsigned __int64 v2; // rbx
  unsigned __int64 v3; // rax
  unsigned __int64 result; // rax

  v2 = a2 - a1;
  if ( a1 >= a2 || v2 <= 0xB )
    return a2;
  if ( *(_BYTE *)a1 != 0x89
    || *(_BYTE *)(a1 + 1) != 80
    || *(_BYTE *)(a1 + 2) != 78
    || *(_BYTE *)(a1 + 3) != 71
    || *(_BYTE *)(a1 + 4) != 13
    || *(_BYTE *)(a1 + 5) != 10
    || *(_BYTE *)(a1 + 6) != 26
    || (result = a1 + 8, *(_BYTE *)(a1 + 7) != 10) )
  {
    v3 = (unsigned int)lodepng_chunk_length((const unsigned __int8 *)a1) + 12LL;
    if ( v2 >= v3 )
      return a1 + v3;
    return a2;
  }
  return result;
}


// --- Function: _Z24lodepng_chunk_next_constPKhS0_ ---
// attributes: thunk
unsigned __int64 __fastcall lodepng_chunk_next_const(const unsigned __int8 *a1, const unsigned __int8 *a2)
{
  return lodepng_chunk_next((unsigned __int64)a1, (unsigned __int64)a2);
}


// --- Function: _Z18lodepng_chunk_findPhS_PKc ---
unsigned __int64 __fastcall lodepng_chunk_find(unsigned __int8 *a1, unsigned __int8 *a2, const char *a3)
{
  unsigned __int64 v4; // rbx

  if ( a1 >= a2 )
    return 0LL;
  v4 = (unsigned __int64)a1;
  while ( 1 )
  {
    if ( (__int64)&a2[-v4] <= 11 )
      return 0LL;
    if ( lodepng_chunk_type_equals((const unsigned __int8 *)v4, a3) )
      break;
    v4 = lodepng_chunk_next(v4, (unsigned __int64)a2);
    if ( v4 >= (unsigned __int64)a2 )
      return 0LL;
  }
  return v4;
}


// --- Function: _Z24lodepng_chunk_find_constPKhS0_PKc ---
unsigned __int64 __fastcall lodepng_chunk_find_const(
        const unsigned __int8 *a1,
        const unsigned __int8 *a2,
        const char *a3)
{
  unsigned __int64 v4; // rbx

  if ( a1 >= a2 )
    return 0LL;
  v4 = (unsigned __int64)a1;
  while ( 1 )
  {
    if ( (__int64)&a2[-v4] <= 11 )
      return 0LL;
    if ( lodepng_chunk_type_equals((const unsigned __int8 *)v4, a3) )
      break;
    v4 = lodepng_chunk_next_const((const unsigned __int8 *)v4, a2);
    if ( v4 >= (unsigned __int64)a2 )
      return 0LL;
  }
  return v4;
}


// --- Function: _Z20lodepng_chunk_appendPPhPmPKh ---
__int64 __fastcall lodepng_chunk_append(unsigned __int8 **a1, unsigned __int64 *a2, const unsigned __int8 *a3)
{
  const unsigned __int8 *v3; // rcx
  __int64 result; // rax
  unsigned int v8; // eax
  unsigned __int64 v9; // r8
  __int64 v10; // rdx
  __int64 v11; // rdx
  size_t v12; // rsi
  unsigned __int8 *v13; // rax
  unsigned __int8 *v14; // rdi
  int v15; // eax
  __int64 v16; // rcx
  unsigned __int64 v17; // [rsp+0h] [rbp-38h]
  _BOOL8 v18; // [rsp+8h] [rbp-30h]
  unsigned __int64 v19; // [rsp+10h] [rbp-28h]
  __int64 v20; // [rsp+18h] [rbp-20h]

  v3 = a3 + 4;
  do
  {
    if ( (unsigned __int8)((*v3 & 0xDF) - 65) > 0x19u )
      return 121LL;
    ++v3;
  }
  while ( a3 + 8 != v3 );
  result = 122LL;
  if ( (a3[6] & 0x20) == 0 )
  {
    v8 = lodepng_chunk_length(a3);
    v9 = *a2;
    v10 = v8;
    result = 77LL;
    v11 = v10 + 12;
    v12 = *a2 + v11;
    if ( !__CFADD__(*a2, v11) )
    {
      v17 = *a2 + v11;
      v18 = __CFADD__(*a2, v11);
      v19 = v9;
      v20 = v11;
      v13 = (unsigned __int8 *)realloc(*a1, v12);
      v14 = v13;
      if ( v13 )
      {
        *a1 = v13;
        v15 = 0;
        v16 = v18;
        *a2 = v17;
        do
        {
          v14[v16 + v19] = a3[v16];
          v16 = (unsigned int)++v15;
        }
        while ( v20 != v15 );
        return 0LL;
      }
      else
      {
        return 83LL;
      }
    }
  }
  return result;
}


// --- Function: _Z20lodepng_chunk_createPPhPmmPKcPKh ---
__int64 __fastcall lodepng_chunk_create(
        unsigned __int8 **a1,
        unsigned __int64 *a2,
        size_t a3,
        const char *a4,
        const unsigned __int8 *a5)
{
  __m128i v6; // xmm0
  unsigned __int8 *v7; // rax
  unsigned int v8; // eax
  unsigned __int8 *v9; // r14
  unsigned __int64 v10; // r13
  unsigned int v11; // ebx
  unsigned __int8 *v12; // rcx
  unsigned __int8 *v15; // [rsp+8h] [rbp-70h]
  unsigned __int8 *v16; // [rsp+18h] [rbp-60h] BYREF
  char *v17; // [rsp+20h] [rbp-58h] BYREF
  __m128i v18; // [rsp+28h] [rbp-50h]
  unsigned __int64 v19; // [rsp+38h] [rbp-40h]

  v6 = _mm_loadl_epi64((const __m128i *)a2);
  v19 = __readfsqword(0x28u);
  v7 = *a1;
  v18 = _mm_unpacklo_epi64(v6, v6);
  v17 = (char *)v7;
  v8 = lodepng_chunk_init((__int64)&v16, &v17, a3, a4);
  v9 = (unsigned __int8 *)v17;
  v10 = v18.m128i_i64[0];
  v11 = v8;
  if ( !v8 )
  {
    v12 = v16;
    if ( a3 )
    {
      v15 = v16;
      memcpy(v16 + 8, a5, a3);
      v12 = v15;
    }
    lodepng_chunk_generate_crc(v12);
  }
  *a1 = v9;
  *a2 = v10;
  return v11;
}


// --- Function: _Z23lodepng_color_mode_initP16LodePNGColorMode ---
__int64 __fastcall lodepng_color_mode_init(__int64 a1)
{
  __int64 result; // rax

  *(_QWORD *)(a1 + 8) = 0LL;
  result = 0x800000006LL;
  *(_QWORD *)a1 = 0x800000006LL;
  *(_QWORD *)(a1 + 16) = 0LL;
  *(_OWORD *)(a1 + 24) = 0LL;
  return result;
}


// --- Function: _Z23lodepng_color_mode_make16LodePNGColorTypej ---
_DWORD *__fastcall lodepng_color_mode_make(_DWORD *a1, int a2, int a3)
{
  _DWORD *result; // rax

  lodepng_color_mode_init((__int64)a1);
  *a1 = a2;
  result = a1;
  a1[1] = a3;
  return result;
}


// --- Function: _Z21lodepng_palette_clearP16LodePNGColorMode ---
__int64 __fastcall lodepng_palette_clear(__int64 a1)
{
  __int64 result; // rax
  void *v2; // rdi
  __int64 v3; // [rsp+0h] [rbp-10h]

  result = a1;
  v2 = *(void **)(a1 + 8);
  if ( v2 )
  {
    v3 = result;
    free(v2);
    result = v3;
    *(_QWORD *)(v3 + 8) = 0LL;
    *(_QWORD *)(v3 + 16) = 0LL;
  }
  else
  {
    *(_QWORD *)(result + 8) = 0LL;
    *(_QWORD *)(result + 16) = 0LL;
  }
  return result;
}


// --- Function: _Z26lodepng_color_mode_cleanupP16LodePNGColorMode ---
// attributes: thunk
__int64 __fastcall lodepng_color_mode_cleanup(__int64 a1)
{
  return lodepng_palette_clear(a1);
}


// --- Function: _Z23lodepng_color_mode_copyP16LodePNGColorModePKS_ ---
__int64 __fastcall lodepng_color_mode_copy(__m128i *a1, __int64 a2)
{
  void *v2; // rax
  __int64 v3; // rdx
  size_t v4; // rdx

  lodepng_color_mode_cleanup((__int64)a1);
  *a1 = _mm_loadu_si128((const __m128i *)a2);
  a1[1] = _mm_loadu_si128((const __m128i *)(a2 + 16));
  a1[2].m128i_i64[0] = *(_QWORD *)(a2 + 32);
  if ( !*(_QWORD *)(a2 + 8) )
    return 0LL;
  v2 = malloc(0x400uLL);
  v3 = *(_QWORD *)(a2 + 16);
  a1->m128i_i64[1] = (__int64)v2;
  if ( v2 )
  {
    v4 = 4 * v3;
    if ( v4 )
      memcpy(v2, *(const void **)(a2 + 8), v4);
    return 0LL;
  }
  return v3 != 0 ? 0x53 : 0;
}


// --- Function: _Z19lodepng_palette_addP16LodePNGColorModehhhh ---
__int64 __fastcall lodepng_palette_add(__int64 a1, char a2, char a3, char a4, char a5)
{
  char v6; // si
  unsigned __int64 v7; // rdx
  __int64 result; // rax
  char v9; // [rsp+Ch] [rbp-Ch]
  char v11; // [rsp+Eh] [rbp-Ah]
  char v12; // [rsp+Fh] [rbp-9h]

  v6 = a3;
  if ( !*(_QWORD *)(a1 + 8) )
  {
    v12 = a5;
    v11 = a4;
    v9 = a2;
    lodepng_color_mode_alloc_palette(a1);
    a2 = v9;
    v6 = a3;
    a4 = v11;
    a5 = v12;
    if ( !*(_QWORD *)(a1 + 8) )
      return 83LL;
  }
  v7 = *(_QWORD *)(a1 + 16);
  result = 108LL;
  if ( v7 <= 0xFF )
  {
    *(_BYTE *)(*(_QWORD *)(a1 + 8) + 4 * v7) = a2;
    *(_BYTE *)(*(_QWORD *)(a1 + 8) + 4LL * *(_QWORD *)(a1 + 16) + 1) = v6;
    *(_BYTE *)(*(_QWORD *)(a1 + 8) + 4LL * *(_QWORD *)(a1 + 16) + 2) = a4;
    *(_BYTE *)(*(_QWORD *)(a1 + 8) + 4LL * *(_QWORD *)(a1 + 16) + 3) = a5;
    result = 0LL;
    ++*(_QWORD *)(a1 + 16);
  }
  return result;
}


// --- Function: _Z15lodepng_get_bppPK16LodePNGColorMode ---
__int64 __fastcall lodepng_get_bpp(unsigned int *a1)
{
  __int64 v1; // rdx
  __int64 result; // rax

  v1 = *a1;
  result = 0LL;
  if ( (unsigned int)v1 <= 6 )
    return CSWTCH_573[v1] * a1[1];
  return result;
}


// --- Function: _ZL20postProcessScanlinesPhS_jjPK11LodePNGInfo ---
__int64 __fastcall postProcessScanlines(
        unsigned __int8 *a1,
        unsigned __int8 *a2,
        unsigned int a3,
        unsigned int a4,
        __int64 a5,
        __m128i a6,
        double a7,
        __m128i a8,
        __m128i a9)
{
  unsigned int bpp; // er15
  double v13; // xmm4_8
  __m128i v14; // xmm5
  __int64 result; // rax
  double v16; // xmm4_8
  __m128i v17; // xmm5
  __int64 v18; // r12
  int v19; // ebp
  unsigned int v20; // er14
  unsigned __int8 *v21; // rbx
  unsigned int v22; // eax
  unsigned __int64 v23; // rdi
  unsigned __int8 *v25; // r12
  unsigned int v26; // eax
  unsigned int v27; // ecx
  unsigned int *v28; // rdx
  __int64 v29; // r15
  unsigned int v30; // ecx
  unsigned int v31; // esi
  int v32; // ebx
  unsigned int v33; // er11
  __int64 v34; // rax
  int v35; // er8
  __int64 v36; // r13
  __int64 v37; // rdx
  __int64 v38; // r14
  unsigned __int64 v39; // r10
  __int64 v40; // r15
  unsigned int v41; // er9
  unsigned __int8 *v42; // rsi
  __int64 v43; // rax
  unsigned int *v44; // r8
  __int64 v45; // rdx
  __int64 v46; // r10
  unsigned int *v47; // r11
  unsigned int v48; // ebx
  __int64 v49; // rcx
  __int64 v50; // rax
  __int64 v51; // r9
  __int64 v52; // r15
  __int64 v53; // r13
  __int64 v54; // rdi
  __int64 v55; // rsi
  unsigned int v56; // er10
  unsigned int v57; // ebx
  int v58; // edi
  __int64 v59; // r8
  __int64 v60; // rsi
  unsigned __int64 v61; // rax
  __int64 v62; // r15
  __int64 v63; // r11
  char v64; // r10
  unsigned __int64 v65; // rdx
  int v66; // er9
  unsigned __int8 *v67; // rdx
  int v68; // ecx
  unsigned __int8 v69; // bl
  unsigned __int8 v70; // cl
  __int64 v71; // rax
  __int64 v72; // rax
  unsigned int v73; // [rsp+8h] [rbp-2C0h]
  unsigned int v74; // [rsp+8h] [rbp-2C0h]
  __int64 v76; // [rsp+10h] [rbp-2B8h]
  unsigned __int64 v77; // [rsp+10h] [rbp-2B8h]
  unsigned int v78; // [rsp+18h] [rbp-2B0h]
  __int64 v79; // [rsp+18h] [rbp-2B0h]
  unsigned int v80; // [rsp+18h] [rbp-2B0h]
  unsigned int v81; // [rsp+20h] [rbp-2A8h]
  __int64 v82; // [rsp+20h] [rbp-2A8h]
  unsigned int v83; // [rsp+20h] [rbp-2A8h]
  __int64 v84; // [rsp+28h] [rbp-2A0h]
  __int64 v85; // [rsp+28h] [rbp-2A0h]
  unsigned int *v86; // [rsp+30h] [rbp-298h]
  unsigned int v87; // [rsp+30h] [rbp-298h]
  unsigned int v88; // [rsp+38h] [rbp-290h]
  __int64 v89; // [rsp+38h] [rbp-290h]
  __int64 v90; // [rsp+40h] [rbp-288h]
  __int64 v91; // [rsp+48h] [rbp-280h]
  __int64 v92; // [rsp+50h] [rbp-278h]
  __int64 v93; // [rsp+58h] [rbp-270h]
  __int64 v94; // [rsp+60h] [rbp-268h]
  unsigned int *v95; // [rsp+68h] [rbp-260h]
  unsigned int *v96; // [rsp+70h] [rbp-258h]
  int v97; // [rsp+78h] [rbp-250h]
  unsigned int v98; // [rsp+7Ch] [rbp-24Ch]
  unsigned int v99[8]; // [rsp+80h] [rbp-248h] BYREF
  unsigned int v100[8]; // [rsp+A0h] [rbp-228h] BYREF
  unsigned int v101[8]; // [rsp+C0h] [rbp-208h] BYREF
  unsigned int v102[8]; // [rsp+E0h] [rbp-1E8h] BYREF
  unsigned __int64 v103[8]; // [rsp+100h] [rbp-1C8h] BYREF
  unsigned __int64 v104[8]; // [rsp+140h] [rbp-188h] BYREF
  unsigned __int64 v105[8]; // [rsp+180h] [rbp-148h] BYREF
  unsigned __int64 v106[8]; // [rsp+1C0h] [rbp-108h] BYREF
  unsigned __int64 v107[8]; // [rsp+200h] [rbp-C8h] BYREF
  unsigned __int64 v108[17]; // [rsp+240h] [rbp-88h] BYREF

  v108[9] = __readfsqword(0x28u);
  bpp = lodepng_get_bpp((unsigned int *)(a5 + 16));
  result = 31LL;
  if ( bpp )
  {
    if ( *(_DWORD *)(a5 + 8) )
    {
      Adam7_getpassvalues(v99, v100, v103, v104, v105, a3, a4, bpp);
      v18 = 0LL;
      v73 = a4;
      v78 = a3;
      while ( 1 )
      {
        v19 = v100[v18];
        v20 = v99[v18];
        v21 = &a2[v104[v18]];
        v22 = unfilter(v21, &a2[v103[v18]], v20, v19, bpp, a6, a7, a8, a9, v16, v17);
        if ( v22 )
          break;
        if ( bpp > 7 )
        {
          if ( ++v18 == 7 )
            goto LABEL_12;
        }
        else
        {
          v23 = v105[v18++];
          removePaddingBits(&a2[v23], v21, bpp * v20, (bpp * v20 + 7) & 0xFFFFFFF8, v19);
          v22 = 0;
          if ( v18 == 7 )
          {
LABEL_12:
            v81 = v22;
            v25 = a1;
            Adam7_getpassvalues(v101, v102, v106, v107, v108, v78, v73, bpp);
            v26 = v81;
            if ( bpp <= 7 )
            {
              v44 = v101;
              v45 = bpp;
              v46 = 0LL;
              v47 = v102;
              v48 = v81;
              v93 = bpp * v78;
              do
              {
                if ( *v47 )
                {
                  v49 = *v47;
                  v83 = *v44;
                  if ( *v44 )
                  {
                    v95 = v47;
                    v50 = v46;
                    v51 = 0LL;
                    v96 = v44;
                    v94 = *v47;
                    v97 = bpp * *v44;
                    v98 = v48;
                    v80 = bpp;
                    v52 = v45 * *(unsigned int *)((char *)&ADAM7_DX + v46);
                    v53 = v45;
                    v90 = *(unsigned int *)((char *)&ADAM7_DY + v46);
                    v54 = *(unsigned int *)((char *)&ADAM7_IY + v46);
                    v55 = *(unsigned int *)((char *)&ADAM7_IX + v46);
                    v56 = 0;
                    v91 = v54;
                    v92 = v45 * v55;
                    do
                    {
                      v57 = v56;
                      v58 = 0;
                      v59 = v52;
                      v85 = v51;
                      v87 = v56;
                      v77 = 8 * *(unsigned __int64 *)((char *)v108 + 2 * v50);
                      v89 = v50;
                      v60 = v92 + v93 * (v91 + v51 * v90);
                      do
                      {
                        v74 = v57;
                        v61 = v77 + v57;
                        v62 = v53 + v61;
                        v63 = v60 - v61;
                        v64 = v77 + v57 - v60;
                        do
                        {
                          v65 = v63 + v61;
                          v66 = a2[v61 >> 3];
                          LOBYTE(v66) = _bittest(&v66, ~(_BYTE)v61++ & 7);
                          v67 = &v25[v65 >> 3];
                          v68 = 1 << ((v64 - v61) & 7);
                          v69 = v68 | *v67;
                          v70 = *v67 & ~(_BYTE)v68;
                          if ( (_BYTE)v66 )
                            v70 = v69;
                          *v67 = v70;
                        }
                        while ( v62 != v61 );
                        ++v58;
                        v57 = v80 + v74;
                        v60 += v59;
                      }
                      while ( v83 != v58 );
                      v52 = v59;
                      v50 = v89;
                      v56 = v97 + v87;
                      v51 = v85 + 1;
                    }
                    while ( v85 + 1 != v94 );
                    bpp = v80;
                    v47 = v95;
                    v46 = v89;
                    v45 = v53;
                    v44 = v96;
                    v48 = v98;
                  }
                  else
                  {
                    v72 = 0LL;
                    do
                    {
                      if ( v72 + 1 == v49 )
                        break;
                      v72 += 2LL;
                    }
                    while ( v72 != v49 );
                  }
                }
                v46 += 4LL;
                ++v47;
                ++v44;
              }
              while ( v46 != 28 );
              return v48;
            }
            else
            {
              v27 = bpp;
              v28 = v102;
              v29 = 0LL;
              v82 = v78;
              v30 = v27 >> 3;
              v31 = v26;
              do
              {
                if ( *v28 )
                {
                  v32 = *(unsigned int *)((char *)v101 + v29);
                  v84 = *v28;
                  if ( v32 )
                  {
                    v88 = v31;
                    v33 = 0;
                    v34 = 0LL;
                    v86 = v28;
                    v35 = *(unsigned int *)((char *)v101 + v29);
                    v36 = *(unsigned int *)((char *)&ADAM7_DY + v29);
                    v37 = v29;
                    v38 = *(unsigned int *)((char *)&ADAM7_IY + v29);
                    v39 = v30 * (unsigned __int64)*(unsigned int *)((char *)&ADAM7_DX + v29);
                    v79 = *(unsigned int *)((char *)&ADAM7_IX + v29);
                    do
                    {
                      v76 = v34;
                      v40 = *(unsigned __int64 *)((char *)v108 + 2 * v37);
                      v41 = v33;
                      v42 = &v25[v30 * (v79 + v82 * (v38 + v34 * v36))];
                      do
                      {
                        v43 = 0LL;
                        do
                        {
                          v42[v43] = a2[v40 + v30 * (unsigned __int64)v41 + v43];
                          ++v43;
                        }
                        while ( v30 != v43 );
                        ++v41;
                        v42 += v39;
                      }
                      while ( v35 != v41 );
                      v35 += v32;
                      v33 += v32;
                      v34 = v76 + 1;
                    }
                    while ( v76 + 1 != v84 );
                    v29 = v37;
                    v31 = v88;
                    v28 = v86;
                  }
                  else
                  {
                    v71 = 0LL;
                    do
                    {
                      if ( v71 + 1 == v84 )
                        break;
                      v71 += 2LL;
                    }
                    while ( v71 != v84 );
                  }
                }
                v29 += 4LL;
                ++v28;
              }
              while ( v29 != 28 );
              return v31;
            }
          }
        }
      }
    }
    else
    {
      if ( bpp > 7 || a3 * bpp == ((a3 * bpp + 7) & 0xFFFFFFF8) )
        return (unsigned int)unfilter(a1, a2, a3, a4, bpp, a6, a7, a8, a9, v13, v14) != 0 ? 0x24 : 0;
      if ( !(unsigned int)unfilter(a2, a2, a3, a4, bpp, a6, a7, a8, a9, v13, v14) )
      {
        removePaddingBits(a1, a2, a3 * bpp, (a3 * bpp + 7) & 0xFFFFFFF8, a4);
        return 0LL;
      }
    }
    return 36LL;
  }
  return result;
}


// --- Function: _ZL6filterPhPKhjjPK16LodePNGColorModePK22LodePNGEncoderSettings ---
__int64 __fastcall filter(
        __int64 a1,
        const unsigned __int8 *a2,
        unsigned int a3,
        int a4,
        unsigned int *a5,
        const __m128i *a6)
{
  __int64 v8; // rbp
  int v9; // er12
  unsigned int bpp; // eax
  size_t v12; // r12
  char v13; // r14
  size_t v14; // rax
  unsigned __int64 v15; // r15
  unsigned __int8 *v16; // r13
  const unsigned __int8 *v17; // rbp
  int v18; // er12
  size_t v19; // rbx
  const unsigned __int8 *v20; // rdx
  unsigned __int8 *v21; // rdi
  char *v23; // rbx
  void *v24; // rax
  bool v25; // zf
  int v26; // eax
  unsigned __int8 *v27; // r8
  __int64 v28; // r9
  int v29; // er10
  unsigned __int64 v30; // r15
  __int64 v31; // rcx
  void (__fastcall *v32)(void **, __int64 *, unsigned __int8 *, size_t, __m128i *); // r13
  unsigned __int64 v33; // r14
  int v34; // er12
  __int64 *v35; // rbp
  __int64 v36; // rbx
  unsigned __int8 *v37; // rdi
  unsigned __int64 v38; // rax
  size_t v39; // rbp
  unsigned __int8 *v40; // r13
  unsigned __int64 v41; // rbx
  __int64 v42; // r15
  const __m128i *v43; // rax
  const unsigned __int8 *v44; // r14
  const __m128i *v45; // r12
  unsigned __int8 *v46; // rdi
  char v47; // r9
  const unsigned __int8 *v48; // rdx
  char *v49; // rbx
  void *v50; // rax
  int v51; // eax
  int v52; // ebp
  unsigned __int64 v53; // r15
  __int64 v54; // r14
  int v55; // er13
  __int64 v56; // rbp
  int v57; // ebx
  unsigned __int8 *v58; // rdi
  __m128i v59; // xmm4
  unsigned __int64 v60; // rax
  __m128i v61; // xmm3
  const __m128i *v62; // rax
  __int64 v63; // rdx
  __m128i v64; // xmm1
  __m128i v65; // xmm10
  __m128i v66; // xmm11
  __m128i v67; // xmm1
  __m128i v68; // xmm11
  __m128i v69; // xmm13
  __m128i v70; // xmm10
  __m128i v71; // xmm13
  __m128i v72; // xmm12
  __m128i v73; // xmm11
  __m128i v74; // xmm0
  __m128i v75; // xmm9
  __m128i v76; // xmm1
  __m128i v77; // xmm14
  __m128i v78; // xmm0
  __m128i v79; // xmm9
  __m128i v80; // xmm0
  __m128i v81; // xmm9
  __m128i v82; // xmm13
  __m128i v83; // xmm10
  __m128i v84; // xmm1
  __m128i v85; // xmm11
  __m128i v86; // xmm1
  __m128i v87; // xmm0
  __m128i v88; // xmm11
  int v89; // esi
  int v90; // ecx
  __int64 v91; // rdx
  int v92; // edx
  __int64 v93; // rsi
  __int64 v94; // rax
  char *v95; // rbx
  void *v96; // rdi
  char *v97; // r15
  char *v98; // rbx
  void *v99; // rax
  int v100; // eax
  unsigned __int8 *v101; // rdx
  int v102; // er11
  __int64 v103; // r9
  unsigned __int8 *v104; // rdi
  __int64 v105; // rsi
  unsigned __int64 v106; // r15
  __int64 v107; // r12
  unsigned __int8 *v108; // r13
  int v109; // edx
  __int64 v110; // rax
  char *v111; // rsi
  unsigned __int8 *v112; // rax
  unsigned __int64 v113; // rdi
  unsigned __int64 v114; // rdx
  __int64 v115; // rcx
  unsigned __int8 *v116; // r10
  __int64 v117; // r8
  __int64 v118; // rcx
  __int64 v119; // rax
  int v120; // ecx
  void *v121; // rdi
  __m128i v122; // xmm3
  const __m128i *v123; // rax
  __int64 v124; // rdx
  __m128i v125; // xmm9
  __m128i v126; // xmm1
  __m128i v127; // xmm10
  __m128i v128; // xmm9
  __m128i v129; // xmm0
  __m128i v130; // xmm1
  __m128i v131; // xmm11
  __m128i v132; // xmm0
  __m128i v133; // xmm11
  int v134; // eax
  int v135; // edx
  __int64 v136; // r11
  __int64 v137; // rax
  int v138; // esi
  __int64 v139; // rdx
  __int64 v140; // r9
  __int64 v141; // rdx
  int v142; // edx
  __int64 v143; // rax
  char *v144; // rbx
  void *v145; // rdi
  unsigned __int64 v146; // [rsp+8h] [rbp-520h]
  unsigned int v147; // [rsp+10h] [rbp-518h]
  unsigned __int8 *v149; // [rsp+20h] [rbp-508h]
  unsigned __int8 *v150; // [rsp+20h] [rbp-508h]
  unsigned __int8 *v151; // [rsp+20h] [rbp-508h]
  unsigned __int8 *v152; // [rsp+28h] [rbp-500h]
  unsigned __int8 *v153; // [rsp+28h] [rbp-500h]
  unsigned __int8 *v154; // [rsp+28h] [rbp-500h]
  unsigned __int8 *v155; // [rsp+30h] [rbp-4F8h]
  size_t v156; // [rsp+38h] [rbp-4F0h]
  int v157; // [rsp+38h] [rbp-4F0h]
  int v158; // [rsp+38h] [rbp-4F0h]
  int v159; // [rsp+40h] [rbp-4E8h]
  unsigned __int8 *v160; // [rsp+40h] [rbp-4E8h]
  unsigned __int8 *v161; // [rsp+40h] [rbp-4E8h]
  __int64 v162; // [rsp+48h] [rbp-4E0h]
  int v163; // [rsp+48h] [rbp-4E0h]
  __int64 v164; // [rsp+50h] [rbp-4D8h]
  __int64 v166; // [rsp+50h] [rbp-4D8h]
  unsigned __int8 *v167; // [rsp+58h] [rbp-4D0h]
  __int64 v168; // [rsp+58h] [rbp-4D0h]
  size_t v169; // [rsp+60h] [rbp-4C8h]
  size_t v170; // [rsp+60h] [rbp-4C8h]
  void *ptr; // [rsp+78h] [rbp-4B0h] BYREF
  __m128i v172; // [rsp+80h] [rbp-4A8h] BYREF
  unsigned __int64 v173; // [rsp+90h] [rbp-498h]
  __int128 v174; // [rsp+98h] [rbp-490h]
  __int64 v175; // [rsp+A8h] [rbp-480h]
  unsigned __int8 *v176[5]; // [rsp+B0h] [rbp-478h] BYREF
  char v177; // [rsp+D8h] [rbp-450h] BYREF
  __int64 s[5]; // [rsp+E0h] [rbp-448h] BYREF
  char v179[984]; // [rsp+108h] [rbp-420h] BYREF
  char v180; // [rsp+4E0h] [rbp-48h] BYREF
  unsigned __int64 v181; // [rsp+4E8h] [rbp-40h]

  v8 = a3 >> 3;
  v9 = a3 & 7;
  v181 = __readfsqword(0x28u);
  bpp = lodepng_get_bpp(a5);
  v146 = (bpp + 7) >> 3;
  v12 = bpp * v8 + ((bpp * v9 + 7) >> 3);
  if ( a6[3].m128i_i32[1] && (*a5 == 3 || a5[1] <= 7) )
  {
    v13 = 0;
    if ( bpp )
    {
LABEL_7:
      if ( a4 )
      {
        v14 = v12 + 1;
        v15 = v12;
        v16 = (unsigned __int8 *)(a1 + 1);
        v17 = 0LL;
        v18 = 0;
        v19 = v14;
        do
        {
          *(v16 - 1) = v13;
          v20 = v17;
          v21 = v16;
          v17 = a2;
          ++v18;
          v16 += v19;
          filterScanline(v21, a2, v20, v15, v146, v13);
          a2 += v15;
        }
        while ( a4 != v18 );
        return 0;
      }
      else
      {
        return 0;
      }
    }
    return 31;
  }
  if ( !bpp )
    return 31;
  switch ( a6[3].m128i_i32[2] )
  {
    case 0:
    case 1:
    case 2:
    case 3:
    case 4:
      v13 = a6[3].m128i_i32[2];
      goto LABEL_7;
    case 5:
      v147 = 0;
      v49 = (char *)s;
      do
      {
        v50 = malloc(v12);
        v25 = v50 == 0LL;
        *(_QWORD *)v49 = v50;
        v51 = v147;
        if ( v25 )
          v51 = 83;
        v49 += 8;
        v147 = v51;
      }
      while ( v49 != v179 );
      if ( v51 || !a4 )
      {
        v95 = (char *)s;
      }
      else
      {
        v52 = 0;
        v157 = 0;
        v160 = 0LL;
        v150 = (unsigned __int8 *)a2;
        v53 = 0LL;
        v54 = 1LL;
        do
        {
          v55 = v52;
          v56 = 0LL;
          v153 = v160;
          v160 = v150;
          do
          {
            while ( 1 )
            {
              v57 = v56;
              v58 = (unsigned __int8 *)s[v56];
              filterScanline(v58, v150, v153, v12, v146, v56);
              if ( (_BYTE)v56 )
                break;
              if ( v12 )
              {
                if ( v12 - 16 > 0xFFFFFFEF )
                {
                  v142 = 0;
                  v53 = 0LL;
                  v143 = 0LL;
                  do
                  {
                    v53 += v58[v143];
                    v143 = (unsigned int)++v142;
                  }
                  while ( v142 != v12 );
                  ++v56;
                  v55 = v57;
                }
                else
                {
                  v122 = 0LL;
                  v123 = (const __m128i *)v58;
                  v124 = 16 * (v12 >> 4);
                  do
                  {
                    v125 = _mm_loadu_si128(v123++);
                    v126 = v125;
                    v127 = _mm_unpackhi_epi8(v125, (__m128i)0LL);
                    v128 = _mm_unpackhi_epi16(v127, (__m128i)0LL);
                    v129 = _mm_unpacklo_epi8(v126, (__m128i)0LL);
                    v130 = _mm_unpackhi_epi16(v129, (__m128i)0LL);
                    v131 = _mm_unpacklo_epi16(v129, (__m128i)0LL);
                    v132 = _mm_add_epi64(
                             _mm_add_epi64(
                               _mm_unpackhi_epi32(v131, (__m128i)0LL),
                               _mm_unpacklo_epi32(v131, (__m128i)0LL)),
                             _mm_unpacklo_epi32(v128, (__m128i)0LL));
                    v133 = _mm_unpacklo_epi16(v127, (__m128i)0LL);
                    v122 = _mm_add_epi64(
                             v122,
                             _mm_add_epi64(
                               _mm_add_epi64(
                                 v132,
                                 _mm_add_epi64(
                                   _mm_unpacklo_epi32(v133, (__m128i)0LL),
                                   _mm_unpackhi_epi32(v133, (__m128i)0LL))),
                               _mm_add_epi64(
                                 _mm_add_epi64(
                                   _mm_unpackhi_epi32(v130, (__m128i)0LL),
                                   _mm_unpacklo_epi32(v130, (__m128i)0LL)),
                                 _mm_unpackhi_epi32(v128, (__m128i)0LL))));
                  }
                  while ( v123 != (const __m128i *)&v58[v124] );
                  v53 = _mm_add_epi64(v122, _mm_srli_si128(v122, 8)).m128i_u64[0];
                  if ( v124 != v12 )
                  {
                    v134 = 16 * (v12 >> 4);
                    do
                    {
                      v53 += v58[v124];
                      v124 = (unsigned int)++v134;
                    }
                    while ( v12 != v134 );
                  }
                  ++v56;
                  v55 = v57;
                }
              }
              else
              {
                ++v56;
                v55 = 0;
                v53 = 0LL;
              }
            }
            v60 = 0LL;
            if ( v12 )
            {
              if ( v12 - 16 > 0xFFFFFFEF )
              {
                v138 = 0;
                v60 = 0LL;
                v139 = 0LL;
                do
                {
                  v140 = v58[v139];
                  v141 = 255 - (unsigned int)(unsigned __int8)v140;
                  if ( (v140 & 0x80u) == 0LL )
                    v141 = v140;
                  v60 += v141;
                  v139 = (unsigned int)++v138;
                }
                while ( v12 != v138 );
              }
              else
              {
                v61 = 0LL;
                v62 = (const __m128i *)v58;
                v63 = 16 * (v12 >> 4);
                do
                {
                  v64 = _mm_loadu_si128(v62++);
                  v65 = v64;
                  v66 = v64;
                  v67 = _mm_cmpgt_epi8(v64, (__m128i)-1LL);
                  v68 = _mm_unpackhi_epi8(v66, (__m128i)0LL);
                  v69 = _mm_unpacklo_epi8(v65, (__m128i)0LL);
                  v70 = _mm_unpackhi_epi16(v69, (__m128i)0LL);
                  v71 = _mm_unpacklo_epi16(v69, (__m128i)0LL);
                  v72 = _mm_unpacklo_epi16(v68, (__m128i)0LL);
                  v73 = _mm_unpackhi_epi16(v68, (__m128i)0LL);
                  v74 = _mm_cmpgt_epi8((__m128i)0LL, v67);
                  v75 = _mm_unpacklo_epi8(v67, v74);
                  v76 = _mm_unpackhi_epi8(v67, v74);
                  v77 = _mm_srai_epi16(v75, 0xFu);
                  v78 = _mm_unpacklo_epi16(v75, v77);
                  v79 = _mm_unpackhi_epi16(v75, v77);
                  v80 = _mm_or_si128(_mm_andnot_si128(v78, _mm_sub_epi32(v59, v71)), _mm_and_si128(v71, v78));
                  v81 = _mm_or_si128(_mm_andnot_si128(v79, _mm_sub_epi32(v59, v70)), _mm_and_si128(v70, v79));
                  v82 = _mm_srai_epi16(v76, 0xFu);
                  v83 = _mm_unpacklo_epi16(v76, v82);
                  v84 = _mm_unpackhi_epi16(v76, v82);
                  v85 = _mm_or_si128(_mm_andnot_si128(v84, _mm_sub_epi32(v59, v73)), _mm_and_si128(v73, v84));
                  v86 = _mm_unpackhi_epi32(v85, (__m128i)0LL);
                  v87 = _mm_add_epi64(
                          _mm_add_epi64(_mm_unpackhi_epi32(v80, (__m128i)0LL), _mm_unpacklo_epi32(v80, (__m128i)0LL)),
                          _mm_unpacklo_epi32(v85, (__m128i)0LL));
                  v88 = _mm_or_si128(_mm_andnot_si128(v83, _mm_sub_epi32(v59, v72)), _mm_and_si128(v72, v83));
                  v61 = _mm_add_epi64(
                          v61,
                          _mm_add_epi64(
                            _mm_add_epi64(
                              v86,
                              _mm_add_epi64(
                                _mm_unpackhi_epi32(v81, (__m128i)0LL),
                                _mm_unpacklo_epi32(v81, (__m128i)0LL))),
                            _mm_add_epi64(
                              v87,
                              _mm_add_epi64(
                                _mm_unpackhi_epi32(v88, (__m128i)0LL),
                                _mm_unpacklo_epi32(v88, (__m128i)0LL)))));
                }
                while ( v62 != (const __m128i *)&v58[v63] );
                v60 = _mm_add_epi64(v61, _mm_srli_si128(v61, 8)).m128i_u64[0];
                if ( v63 != v12 )
                {
                  v89 = 16 * (v12 >> 4);
                  do
                  {
                    v90 = v58[v63];
                    v91 = (unsigned __int8)v90;
                    if ( (v90 & 0x80u) != 0 )
                      v91 = (unsigned int)(255 - v90);
                    v60 += v91;
                    v63 = (unsigned int)++v89;
                  }
                  while ( v12 != v89 );
                }
              }
            }
            if ( v60 < v53 )
              v55 = v56;
            if ( v60 < v53 )
              v53 = v60;
            ++v56;
          }
          while ( v56 != 5 );
          v52 = v55;
          *(_BYTE *)(a1 + v54 - 1) = v55;
          if ( v12 )
          {
            v92 = 0;
            v93 = s[(unsigned __int8)v55];
            v94 = 0LL;
            do
            {
              *(_BYTE *)(a1 + v94 + v54) = *(_BYTE *)(v93 + v94);
              v94 = (unsigned int)++v92;
            }
            while ( v92 != v12 );
          }
          ++v157;
          v54 += v12 + 1;
          v150 += v12;
        }
        while ( a4 != v157 );
        v95 = (char *)s;
      }
      do
      {
        v96 = *(void **)v95;
        v95 += 8;
        free(v96);
      }
      while ( v95 != v179 );
      return v147;
    case 6:
      v147 = 0;
      v97 = (char *)v176;
      v98 = (char *)v176;
      do
      {
        v99 = malloc(v12);
        v25 = v99 == 0LL;
        *(_QWORD *)v98 = v99;
        v100 = v147;
        if ( v25 )
          v100 = 83;
        v98 += 8;
        v147 = v100;
      }
      while ( &v177 != v98 );
      if ( v100 || !a4 )
        goto LABEL_106;
      v101 = (unsigned __int8 *)a2;
      v102 = 0;
      v170 = v12 + 1;
      v103 = 1LL;
      v104 = 0LL;
      v105 = a1;
      v158 = 0;
      v154 = 0LL;
      while ( 1 )
      {
        v155 = v104;
        v106 = v12;
        v107 = 0LL;
        v161 = v101;
        v151 = v101;
        v163 = v102;
        v166 = v103;
        v168 = v105;
        do
        {
          v108 = v176[v107];
          filterScanline(v108, v151, v155, v106, v146, v107);
          memset(s, 0, 0x400uLL);
          if ( v106 )
          {
            v109 = 0;
            v110 = 0LL;
            do
            {
              ++*((_DWORD *)s + v108[v110]);
              v110 = (unsigned int)++v109;
            }
            while ( v109 != v106 );
          }
          ++*((_DWORD *)s + v107);
          v111 = (char *)s;
          v112 = 0LL;
          do
          {
            v113 = *(unsigned int *)v111;
            if ( *(_DWORD *)v111 )
            {
              v114 = *(unsigned int *)v111;
              v115 = 0LL;
              if ( v113 > 0xFFFF )
              {
                v114 = v113 >> 16;
                v115 = 16LL;
              }
              if ( v114 >= 0x100 )
                v115 += 8LL;
              if ( v114 >= 0x100 )
                v114 >>= 8;
              if ( v114 >= 0x10 )
                v115 += 4LL;
              if ( v114 >= 0x10 )
                v114 >>= 4;
              if ( v114 >= 4 )
                v115 += 2LL;
              if ( v114 >= 4 )
                v114 >>= 2;
              v112 += 2 * (v113 - (1LL << ((v114 != 1) + (unsigned __int8)v115))) + v113 * ((v114 != 1) + v115);
            }
            v111 += 4;
          }
          while ( v111 != &v180 );
          if ( !v107 || v154 < v112 )
          {
            v158 = v107;
            v154 = v112;
          }
          ++v107;
        }
        while ( v107 != 5 );
        v105 = v168;
        v12 = v106;
        v104 = v161;
        *(_BYTE *)(v168 + v166 - 1) = v158;
        if ( !v106 )
          goto LABEL_104;
        v116 = v176[v158];
        if ( v106 - 1 <= 0xE )
        {
          v120 = 0;
          v119 = 0LL;
          v117 = v168 + v166;
        }
        else
        {
          v117 = v168 + v166;
          v118 = 0LL;
          v119 = 16 * (v106 >> 4);
          do
          {
            *(__m128i *)(v117 + v118) = _mm_loadu_si128((const __m128i *)&v116[v118]);
            v118 += 16LL;
          }
          while ( v118 != v119 );
          if ( v119 == v106 )
            goto LABEL_104;
          v120 = 16 * (v106 >> 4);
        }
        do
        {
          *(_BYTE *)(v117 + v119) = v116[v119];
          v119 = (unsigned int)++v120;
        }
        while ( v106 != v120 );
LABEL_104:
        v102 = v163 + 1;
        v101 = &v151[v106];
        v103 = v170 + v166;
        if ( a4 == v163 + 1 )
        {
          v97 = (char *)v176;
          do
          {
LABEL_106:
            v121 = *(void **)v97;
            v97 += 8;
            free(v121);
          }
          while ( &v177 != v97 );
          return v147;
        }
      }
    case 7:
      v147 = 0;
      v172 = _mm_loadu_si128(a6);
      v172.m128i_i32[0] = 1;
      v173 = _mm_loadu_si128(a6 + 1).m128i_u64[0];
      v23 = (char *)s;
      v175 = *(unsigned __int128 *)&_mm_loadu_si128(a6 + 2) >> 64;
      v174 = 0LL;
      do
      {
        v24 = malloc(v12);
        v25 = v24 == 0LL;
        *(_QWORD *)v23 = v24;
        v26 = v147;
        if ( v25 )
          v26 = 83;
        v23 += 8;
        v147 = v26;
      }
      while ( v179 != v23 );
      if ( v26 || !a4 )
      {
        v144 = (char *)s;
        goto LABEL_134;
      }
      v27 = (unsigned __int8 *)a2;
      v28 = a1;
      v156 = (unsigned int)v12;
      v29 = 0;
      v30 = 0LL;
      v169 = v12 + 1;
      v31 = 1LL;
      v32 = 0LL;
      v152 = 0LL;
      v33 = v12;
      v34 = 0;
      while ( 2 )
      {
        v167 = v27;
        v35 = (__int64 *)v176;
        v36 = 0LL;
        v159 = v29;
        v162 = v31;
        v149 = v27;
        v164 = v28;
        while ( 2 )
        {
          v37 = (unsigned __int8 *)s[v36];
          filterScanline(v37, v149, v152, v33, v146, v36);
          *v35 = 0LL;
          ptr = 0LL;
          if ( v32 )
            v32(&ptr, v35, v37, v156, &v172);
          else
            lodepng_zlib_compress(&ptr, v35, v37, v156, (__int64)&v172);
          free(ptr);
          v38 = *v35;
          if ( !v36 )
          {
            ++v35;
            v34 = 0;
            v30 = v38;
            v36 = 1LL;
            goto LABEL_30;
          }
          if ( v38 < v30 )
            v34 = v36;
          if ( v38 < v30 )
            v30 = *v35;
          if ( ++v36 != 5 )
          {
            ++v35;
LABEL_30:
            v32 = (void (__fastcall *)(void **, __int64 *, unsigned __int8 *, size_t, __m128i *))v174;
            continue;
          }
          break;
        }
        v28 = v164;
        *(_BYTE *)(v164 + v162 - 1) = v34;
        if ( v33 )
        {
          v135 = 0;
          v136 = s[v34];
          v137 = 0LL;
          do
          {
            *(_BYTE *)(v164 + v137 + v162) = *(_BYTE *)(v136 + v137);
            v137 = (unsigned int)++v135;
          }
          while ( v135 != v33 );
        }
        v29 = v159 + 1;
        if ( a4 != v159 + 1 )
        {
          v32 = (void (__fastcall *)(void **, __int64 *, unsigned __int8 *, size_t, __m128i *))v174;
          v27 = &v149[v33];
          v31 = v169 + v162;
          v152 = v167;
          continue;
        }
        break;
      }
      v144 = (char *)s;
      do
      {
LABEL_134:
        v145 = *(void **)v144;
        v144 += 8;
        free(v145);
      }
      while ( v144 != v179 );
      break;
    case 8:
      if ( !a4 )
        return 0;
      v39 = v12 + 1;
      v40 = (unsigned __int8 *)(a1 + 1);
      v41 = v12;
      v42 = 0LL;
      v43 = a6;
      v44 = 0LL;
      v45 = v43;
      do
      {
        v46 = v40;
        v47 = *(_BYTE *)(v45[4].m128i_i64[0] + v42);
        v48 = v44;
        ++v42;
        v44 = a2;
        *(v40 - 1) = v47;
        v40 += v39;
        filterScanline(v46, a2, v48, v41, v146, v47);
        a2 += v41;
      }
      while ( a4 != v42 );
      return 0;
    default:
      JUMPOUT(0x120CLL);
  }
  return v147;
}


// --- Function: _ZL19preProcessScanlinesPPhPmPKhjjPK11LodePNGInfoPK22LodePNGEncoderSettings.constprop.0 ---
__int64 __fastcall preProcessScanlines(
        _QWORD *a1,
        size_t *a2,
        const unsigned __int8 *a3,
        unsigned int a4,
        unsigned int a5,
        __int64 a6,
        const __m128i *a7)
{
  unsigned int bpp; // eax
  unsigned int v12; // er14
  __int64 v13; // r14
  void *v14; // rax
  unsigned __int64 v15; // rdx
  __int64 v16; // rbp
  __int64 v17; // r15
  size_t v19; // rdi
  void *v20; // rax
  size_t v21; // rbp
  unsigned __int8 *v22; // r13
  unsigned int v23; // esi
  __int64 v24; // r9
  unsigned int *v25; // rdi
  unsigned int *v26; // r11
  int v27; // eax
  unsigned __int8 *v28; // r14
  unsigned int v29; // ecx
  unsigned int v30; // edx
  int v31; // er10
  unsigned int v32; // er13
  unsigned int v33; // eax
  unsigned int v34; // er11
  int v35; // ebp
  int v36; // edx
  unsigned __int64 v37; // rsi
  unsigned int v38; // edi
  unsigned __int64 v39; // rax
  unsigned __int64 v40; // rcx
  char v41; // r9
  unsigned __int64 v42; // r10
  unsigned __int64 v43; // r8
  int v44; // er11
  unsigned __int8 *v45; // r8
  int v46; // ecx
  char v47; // r13
  unsigned __int8 v48; // cl
  unsigned __int8 v49; // r13
  unsigned __int64 v50; // rax
  __int64 j; // rbp
  int v52; // er14
  __int64 v53; // r12
  unsigned int v54; // er14
  unsigned __int8 *v55; // rax
  unsigned __int8 *v56; // rbx
  unsigned __int8 *v57; // rax
  unsigned int v58; // ebp
  unsigned __int8 *v59; // r8
  __int64 v60; // rcx
  const unsigned __int8 *v61; // r14
  size_t v62; // r15
  int v63; // edx
  int v64; // er11
  int v65; // ebp
  int v66; // eax
  int v67; // er10
  size_t v68; // rax
  __int64 v69; // r12
  unsigned int v70; // er15
  unsigned int v71; // ebx
  size_t v72; // r13
  __int64 v73; // rdi
  int v74; // ecx
  __int64 i; // rbx
  unsigned int v76; // [rsp+0h] [rbp-2A8h]
  unsigned __int8 *v77; // [rsp+0h] [rbp-2A8h]
  unsigned __int64 v78; // [rsp+8h] [rbp-2A0h]
  unsigned int v79; // [rsp+10h] [rbp-298h]
  int v80; // [rsp+10h] [rbp-298h]
  unsigned int v81; // [rsp+14h] [rbp-294h]
  int v82; // [rsp+14h] [rbp-294h]
  int v83; // [rsp+18h] [rbp-290h]
  __int64 v84; // [rsp+18h] [rbp-290h]
  __int64 v86; // [rsp+20h] [rbp-288h]
  unsigned int v87; // [rsp+28h] [rbp-280h]
  int v88; // [rsp+28h] [rbp-280h]
  int v89; // [rsp+2Ch] [rbp-27Ch]
  int v90; // [rsp+2Ch] [rbp-27Ch]
  unsigned int v91; // [rsp+30h] [rbp-278h]
  int v92; // [rsp+30h] [rbp-278h]
  int v93; // [rsp+34h] [rbp-274h]
  int v94; // [rsp+34h] [rbp-274h]
  unsigned int *v95; // [rsp+38h] [rbp-270h]
  unsigned int *v97; // [rsp+50h] [rbp-258h]
  unsigned int *v98; // [rsp+58h] [rbp-250h]
  unsigned int v99[8]; // [rsp+60h] [rbp-248h] BYREF
  unsigned int v100[8]; // [rsp+80h] [rbp-228h] BYREF
  unsigned int v101[8]; // [rsp+A0h] [rbp-208h] BYREF
  unsigned int v102[8]; // [rsp+C0h] [rbp-1E8h] BYREF
  unsigned __int64 v103[7]; // [rsp+E0h] [rbp-1C8h] BYREF
  size_t size; // [rsp+118h] [rbp-190h]
  unsigned __int64 v105[8]; // [rsp+120h] [rbp-188h] BYREF
  unsigned __int64 v106[8]; // [rsp+160h] [rbp-148h] BYREF
  unsigned __int64 v107[8]; // [rsp+1A0h] [rbp-108h] BYREF
  unsigned __int64 v108[8]; // [rsp+1E0h] [rbp-C8h] BYREF
  unsigned __int64 v109[17]; // [rsp+220h] [rbp-88h] BYREF

  v109[9] = __readfsqword(0x28u);
  v95 = (unsigned int *)(a6 + 16);
  bpp = lodepng_get_bpp((unsigned int *)(a6 + 16));
  v12 = bpp;
  v78 = bpp;
  if ( *(_DWORD *)(a6 + 8) )
  {
    Adam7_getpassvalues(v99, v100, v103, v105, v106, a4, a5, bpp);
    v19 = size;
    *a2 = size;
    v20 = malloc(v19);
    v21 = v106[7];
    *a1 = v20;
    if ( !v20 )
    {
      v54 = 83;
      v22 = (unsigned __int8 *)malloc(v21);
      goto LABEL_35;
    }
    v22 = (unsigned __int8 *)malloc(v21);
    if ( v22 || !v21 )
    {
      Adam7_getpassvalues(v101, v102, v107, v108, v109, a4, a5, v12);
      if ( v12 > 7 )
      {
        v58 = v12;
        v59 = v22;
        v60 = 0LL;
        v61 = a3;
        v62 = v58 >> 3;
        do
        {
          v63 = *(unsigned int *)((char *)v102 + v60);
          if ( v63 )
          {
            v64 = *(unsigned int *)((char *)v101 + v60);
            if ( v64 )
            {
              v77 = v59;
              v65 = *(unsigned int *)((char *)v101 + v60);
              v94 = *(unsigned int *)((char *)v102 + v60);
              v80 = *(_DWORD *)((char *)&ADAM7_DX + v60);
              v90 = *(_DWORD *)((char *)&ADAM7_IY + v60);
              v92 = *(_DWORD *)((char *)&ADAM7_IX + v60);
              v66 = 0;
              do
              {
                v88 = v64;
                v84 = v60;
                v82 = v66;
                v67 = v90 + v66 * *(_DWORD *)((char *)&ADAM7_DY + v60);
                v68 = v62;
                v69 = *(unsigned __int64 *)((char *)v109 + 2 * v60);
                v70 = a4 * v67 + v92;
                v71 = v65 - v64;
                v72 = v68;
                do
                {
                  v73 = v71++;
                  memcpy(&v77[v69 + v72 * v73], &v61[v72 * v70], v72);
                  v70 += v80;
                }
                while ( v65 != v71 );
                v64 = v88;
                v62 = v72;
                v60 = v84;
                v66 = v82 + 1;
                v65 += v88;
              }
              while ( v82 + 1 != v94 );
              v59 = v77;
            }
            else
            {
              do
              {
                if ( v64 + 1 == v63 )
                  break;
                v64 += 2;
              }
              while ( v63 != v64 );
            }
          }
          v60 += 4LL;
        }
        while ( v60 != 28 );
        v22 = v59;
      }
      else
      {
        v23 = v12;
        v24 = 0LL;
        v25 = v102;
        v26 = v101;
        v27 = v12 * a4;
        v28 = v22;
        v93 = v27;
        do
        {
          v29 = *v25;
          if ( *v25 )
          {
            v30 = *v26;
            if ( *v26 )
            {
              v81 = *v26;
              v31 = 0;
              v32 = v23;
              v91 = *v25;
              v97 = v26;
              v98 = v25;
              v89 = v30 * v23;
              v33 = 0;
              do
              {
                if ( v32 )
                {
                  v79 = v32;
                  v34 = v33;
                  v35 = 0;
                  v87 = v33;
                  v83 = v31;
                  v86 = v24;
                  v36 = v32 * *(_DWORD *)((char *)&ADAM7_DX + v24);
                  v37 = 8 * *(unsigned __int64 *)((char *)v109 + 2 * v24);
                  v38 = v32 * *(_DWORD *)((char *)&ADAM7_IX + v24)
                      + v93 * (*(_DWORD *)((char *)&ADAM7_IY + v24) + v31 * *(_DWORD *)((char *)&ADAM7_DY + v24));
                  do
                  {
                    v76 = v34;
                    v39 = v38;
                    v40 = v37 + v34;
                    v41 = v38 - v40;
                    v42 = v40 - v38;
                    do
                    {
                      v43 = v42 + v39;
                      v44 = a3[v39 >> 3];
                      LOBYTE(v44) = _bittest(&v44, ~(_BYTE)v39++ & 7);
                      v45 = &v28[v43 >> 3];
                      v46 = 1 << ((v41 - v39) & 7);
                      v47 = ~(_BYTE)v46;
                      v48 = *v45 | v46;
                      v49 = *v45 & v47;
                      if ( !(_BYTE)v44 )
                        v48 = v49;
                      *v45 = v48;
                    }
                    while ( v39 != v38 + v78 );
                    ++v35;
                    v38 += v36;
                    v34 = v79 + v76;
                  }
                  while ( v81 != v35 );
                  v32 = v79;
                  v31 = v83;
                  v33 = v87;
                  v24 = v86;
                }
                else
                {
                  v74 = 0;
                  do
                  {
                    if ( v74 + 1 == v81 )
                      break;
                    v74 += 2;
                  }
                  while ( v81 != v74 );
                }
                ++v31;
                v33 += v89;
              }
              while ( v31 != v91 );
              v26 = v97;
              v25 = v98;
              v23 = v32;
            }
            else
            {
              do
              {
                if ( v29 == v30 + 1 )
                  break;
                v30 += 2;
              }
              while ( v30 != v29 );
            }
          }
          v24 += 4LL;
          ++v25;
          ++v26;
        }
        while ( v24 != 28 );
        v22 = v28;
      }
      v50 = v105[0];
      if ( v78 > 7 )
      {
        for ( i = 0LL; ; v50 = v105[i] )
        {
          v54 = filter(*a1 + v103[i], &v22[v50], v99[i], v100[i], v95, a7);
          if ( v54 )
            break;
          if ( ++i == 7 )
            break;
        }
        goto LABEL_35;
      }
      for ( j = 0LL; ; v50 = v105[j] )
      {
        v55 = (unsigned __int8 *)malloc(v105[j + 1] - v50);
        v56 = v55;
        if ( !v55 )
          break;
        v52 = v100[j];
        v53 = v99[j];
        addPaddingBits(v55, &v22[v106[j]], (v78 * v53 + 7) & 0xFFFFFFFFFFFFFFF8LL, v78 * v53, v52);
        v54 = filter(*a1 + v103[j], v56, v53, v52, v95, a7);
        free(v56);
        if ( v54 )
          goto LABEL_35;
        if ( ++j == 7 )
          goto LABEL_35;
      }
    }
  }
  else
  {
    v13 = bpp * (unsigned __int64)a4;
    *a2 = a5 * (((unsigned __int64)(v13 + 7) >> 3) + 1);
    v14 = malloc(a5 * (((unsigned __int64)(v13 + 7) >> 3) + 1));
    v15 = a5 * (((unsigned __int64)(v13 + 7) >> 3) + 1);
    v16 = (__int64)v14;
    *a1 = v14;
    if ( v15 && !v14 )
      return 83;
    if ( v78 > 7 )
      return filter((__int64)v14, a3, a4, a5, v95, a7);
    v17 = (v13 + 7) & 0xFFFFFFFFFFFFFFF8LL;
    if ( v13 == v17 )
      return filter((__int64)v14, a3, a4, a5, v95, a7);
    v57 = (unsigned __int8 *)malloc(v15 - a5);
    v22 = v57;
    if ( v57 )
    {
      addPaddingBits(v57, a3, v17, v13, a5);
      v54 = filter(v16, v22, a4, a5, v95, a7);
      goto LABEL_35;
    }
  }
  v54 = 83;
LABEL_35:
  free(v22);
  return v54;
}


// --- Function: _Z20lodepng_get_channelsPK16LodePNGColorMode ---
__int64 __fastcall lodepng_get_channels(unsigned int *a1)
{
  __int64 v1; // rax
  unsigned int v2; // edx

  v1 = *a1;
  v2 = 0;
  if ( (unsigned int)v1 <= 6 )
    return (unsigned int)CSWTCH_573[v1];
  return v2;
}


// --- Function: _Z25lodepng_is_greyscale_typePK16LodePNGColorMode ---
_BOOL8 __fastcall lodepng_is_greyscale_type(_DWORD *a1)
{
  return (*a1 & 0xFFFFFFFB) == 0;
}


// --- Function: _Z21lodepng_is_alpha_typePK16LodePNGColorMode ---
_BOOL8 __fastcall lodepng_is_alpha_type(_BYTE *a1)
{
  return (*a1 & 4) != 0;
}


// --- Function: _Z23lodepng_is_palette_typePK16LodePNGColorMode ---
_BOOL8 __fastcall lodepng_is_palette_type(_DWORD *a1)
{
  return *a1 == 3;
}


// --- Function: _Z25lodepng_has_palette_alphaPK16LodePNGColorMode ---
__int64 __fastcall lodepng_has_palette_alpha(__int64 a1)
{
  __int64 v1; // rdx
  __int64 v2; // rax

  v1 = *(_QWORD *)(a1 + 16);
  if ( !v1 )
    return 0LL;
  v2 = 0LL;
  while ( *(_BYTE *)(*(_QWORD *)(a1 + 8) + 4 * v2 + 3) == 0xFF )
  {
    if ( ++v2 == v1 )
      return 0LL;
  }
  return 1LL;
}


// --- Function: _Z22lodepng_can_have_alphaPK16LodePNGColorMode ---
_BOOL8 __fastcall lodepng_can_have_alpha(__int64 a1)
{
  if ( *(_DWORD *)(a1 + 24) )
    return 1LL;
  if ( lodepng_is_alpha_type((_BYTE *)a1) )
    return 1LL;
  return (unsigned int)lodepng_has_palette_alpha(a1) != 0;
}


// --- Function: _Z20lodepng_get_raw_sizejjPK16LodePNGColorMode ---
unsigned __int64 __fastcall lodepng_get_raw_size(unsigned int a1, unsigned int a2, unsigned int *a3)
{
  __int64 v4; // rdx
  unsigned __int64 result; // rax
  unsigned __int64 v6; // rdi
  __int64 v7; // rsi

  v4 = *a3;
  result = 0LL;
  if ( (unsigned int)v4 <= 6 )
  {
    v6 = a2 * (unsigned __int64)a1;
    v7 = CSWTCH_573[v4] * a3[1];
    return v7 * (v6 >> 3) + ((v7 * (v6 & 7) + 7) >> 3);
  }
  return result;
}


// --- Function: _Z16lodepng_add_textP11LodePNGInfoPKcS2_ ---
__int64 __fastcall lodepng_add_text(__int64 a1, const char *a2, _BYTE *a3)
{
  _BYTE *v3; // rcx

  if ( !*a3 )
    return lodepng_add_text_sized(a1, a2, a3, 0LL);
  v3 = a3;
  do
    ++v3;
  while ( *v3 );
  return lodepng_add_text_sized(a1, a2, a3, v3 - a3);
}


// --- Function: _ZL14readChunk_tEXtP11LodePNGInfoPKhm ---
__int64 __fastcall readChunk_tEXt(__int64 a1, _BYTE *a2, size_t a3)
{
  __int64 i; // rbx
  unsigned int v5; // eax
  unsigned int v6; // edx
  _BYTE *v7; // rbx
  char *v8; // r12
  unsigned int v9; // ebp
  size_t v11; // r13
  char *v12; // rax
  _BYTE *v13; // rbp
  unsigned int v14; // ebp
  _BYTE *v15; // rax
  size_t v16; // rdx
  unsigned int v17; // [rsp+Ch] [rbp-3Ch]

  if ( a3 )
  {
    for ( i = 0LL; i != a3; ++i )
    {
      v5 = i;
      if ( !a2[i] )
      {
        v6 = i - 1;
        goto LABEL_6;
      }
    }
    v6 = v5++;
LABEL_6:
    if ( v6 <= 0x4E )
    {
      v11 = v5 + 1;
      v17 = v5 + 1;
      v12 = (char *)malloc(v11);
      v8 = v12;
      if ( !v12 )
      {
        v7 = 0LL;
        v9 = 83;
        goto LABEL_8;
      }
      memcpy(v12, a2, (i == 0) + i);
      v8[i] = 0;
      if ( a3 >= v11 )
      {
        v14 = a3 - v17;
        v15 = malloc(v14 + 1);
        v7 = v15;
        if ( v15 )
        {
          if ( v14 )
          {
            v16 = v14;
            v13 = &v15[v14];
            memcpy(v15, &a2[v11], v16);
            goto LABEL_13;
          }
LABEL_12:
          v13 = v7;
LABEL_13:
          *v13 = 0;
          v9 = lodepng_add_text(a1, v8, v7);
          goto LABEL_8;
        }
      }
      else
      {
        v7 = malloc(1uLL);
        if ( v7 )
          goto LABEL_12;
      }
      v9 = 83;
      goto LABEL_8;
    }
  }
  v7 = 0LL;
  v8 = 0LL;
  v9 = 89;
LABEL_8:
  free(v8);
  free(v7);
  return v9;
}


// --- Function: _Z18lodepng_clear_textP11LodePNGInfo ---
// attributes: thunk
void __fastcall lodepng_clear_text(__int64 a1)
{
  LodePNGText_cleanup(a1);
}


// --- Function: _Z19lodepng_clear_itextP11LodePNGInfo ---
// attributes: thunk
void __fastcall lodepng_clear_itext(__int64 a1)
{
  LodePNGIText_cleanup(a1);
}


// --- Function: _Z17lodepng_add_itextP11LodePNGInfoPKcS2_S2_S2_ ---
__int64 __fastcall lodepng_add_itext(__int64 a1, const char *a2, const char *a3, const char *a4, _BYTE *a5)
{
  _BYTE *v5; // r9

  if ( !*a5 )
    return lodepng_add_itext_sized(a1, a2, a3, a4, a5, 0LL);
  v5 = a5;
  do
    ++v5;
  while ( *v5 );
  return lodepng_add_itext_sized(a1, a2, a3, a4, a5, v5 - a5);
}


// --- Function: _Z17lodepng_clear_iccP11LodePNGInfo ---
void __fastcall lodepng_clear_icc(__int64 a1)
{
  void *v2; // rdi

  free(*(void **)(a1 + 256));
  v2 = *(void **)(a1 + 264);
  *(_QWORD *)(a1 + 256) = 0LL;
  free(v2);
  *(_QWORD *)(a1 + 264) = 0LL;
  *(_DWORD *)(a1 + 272) = 0;
  *(_DWORD *)(a1 + 252) = 0;
}


// --- Function: _Z15lodepng_set_iccP11LodePNGInfoPKcPKhj ---
__int64 __fastcall lodepng_set_icc(__int64 a1, const char *a2, const void *a3, unsigned int a4)
{
  __int64 result; // rax
  void *v7; // rax
  void *v8; // rax
  void *ptr; // [rsp+8h] [rbp-20h]

  if ( *(_DWORD *)(a1 + 252) )
    lodepng_clear_icc(a1);
  result = 100LL;
  if ( a4 )
  {
    v7 = alloc_string(a2);
    *(_QWORD *)(a1 + 256) = v7;
    if ( v7 )
    {
      ptr = v7;
      v8 = malloc(a4);
      *(_QWORD *)(a1 + 264) = v8;
      if ( v8 )
      {
        memcpy(v8, a3, a4);
        *(_DWORD *)(a1 + 272) = a4;
        result = 0LL;
        *(_DWORD *)(a1 + 252) = 1;
        return result;
      }
      free(ptr);
    }
    return 83LL;
  }
  return result;
}


// --- Function: _ZL14readChunk_iCCPP11LodePNGInfoPK22LodePNGDecoderSettingsPKhm ---
__int64 __fastcall readChunk_iCCP(__int64 a1, const __m128i *a2, _BYTE *a3, unsigned __int64 a4)
{
  __int64 v5; // rax
  __int64 v7; // rdx
  int v8; // esi
  unsigned __int64 v9; // r9
  __int64 result; // rax
  _BYTE *v11; // rax
  __int64 i; // rax
  bool v13; // cf
  bool v14; // zf
  unsigned __int64 v15; // [rsp+8h] [rbp-80h]
  int v16; // [rsp+14h] [rbp-74h]
  unsigned __int64 v17; // [rsp+18h] [rbp-70h]
  __int64 v18; // [rsp+20h] [rbp-68h]
  int v19; // [rsp+28h] [rbp-60h]
  unsigned __int64 v20; // [rsp+38h] [rbp-50h] BYREF
  __int128 v21[2]; // [rsp+40h] [rbp-48h] BYREF
  __int64 v22; // [rsp+60h] [rbp-28h]
  unsigned __int64 v23; // [rsp+68h] [rbp-20h]

  v5 = a2[2].m128i_i64[0];
  v23 = __readfsqword(0x28u);
  v20 = 0LL;
  v22 = v5;
  LODWORD(v5) = *(_DWORD *)(a1 + 252);
  v21[0] = (__int128)_mm_loadu_si128(a2);
  v21[1] = (__int128)_mm_loadu_si128(a2 + 1);
  if ( (_DWORD)v5 )
  {
    v15 = a4;
    lodepng_clear_icc(a1);
    a4 = v15;
  }
  *(_DWORD *)(a1 + 252) = 1;
  v7 = 0LL;
  if ( !a4 )
    return 75LL;
  do
  {
    v8 = v7;
    if ( !a3[v7] )
    {
      v9 = (unsigned int)(v7 + 2);
      if ( v9 >= a4 )
        return 75LL;
      goto LABEL_8;
    }
    ++v7;
  }
  while ( a4 != v7 );
  v9 = (unsigned int)(++v8 + 2);
  if ( v9 >= a4 )
    return 75LL;
LABEL_8:
  result = 89LL;
  if ( (unsigned int)(v8 - 1) <= 0x4E )
  {
    v16 = v9;
    v17 = v9;
    v18 = v7;
    v19 = a4;
    v11 = malloc((unsigned int)(v8 + 1));
    *(_QWORD *)(a1 + 256) = v11;
    if ( v11 )
    {
      v11[v18] = 0;
      *v11 = *a3;
      if ( v8 != 1 )
      {
        for ( i = 1LL; i != v8; ++i )
          *(_BYTE *)(*(_QWORD *)(a1 + 256) + i) = a3[i];
      }
      result = 72LL;
      if ( !a3[v8 + 1] )
      {
        *((_QWORD *)&v21[0] + 1) = a2[4].m128i_i64[1];
        result = zlib_decompress(
                   (unsigned __int8 **)(a1 + 264),
                   &v20,
                   0LL,
                   &a3[v17],
                   (unsigned int)(v19 - v16),
                   (__int64)v21);
        if ( (_DWORD)result )
        {
          v13 = *((_QWORD *)&v21[0] + 1) < v20;
          *(_DWORD *)(a1 + 272) = v20;
          if ( v13 )
            return 113LL;
        }
        else
        {
          v14 = (_DWORD)v20 == 0;
          *(_DWORD *)(a1 + 272) = v20;
          if ( v14 )
            return 100LL;
        }
      }
    }
    else
    {
      return 83LL;
    }
  }
  return result;
}


// --- Function: _Z18lodepng_clear_exifP11LodePNGInfo ---
void __fastcall lodepng_clear_exif(__int64 a1)
{
  free(*(void **)(a1 + 144));
  *(_QWORD *)(a1 + 144) = 0LL;
  *(_DWORD *)(a1 + 152) = 0;
  *(_DWORD *)(a1 + 136) = 0;
}


// --- Function: _Z16lodepng_set_exifP11LodePNGInfoPKhj ---
__int64 __fastcall lodepng_set_exif(__int64 a1, const void *a2, unsigned int a3)
{
  void *v4; // rax
  __int64 result; // rax

  if ( *(_DWORD *)(a1 + 136) )
    lodepng_clear_exif(a1);
  v4 = malloc(a3);
  *(_QWORD *)(a1 + 144) = v4;
  if ( !v4 )
    return 83LL;
  if ( a3 )
    memcpy(v4, a2, a3);
  *(_DWORD *)(a1 + 152) = a3;
  result = 0LL;
  *(_DWORD *)(a1 + 136) = 1;
  return result;
}


// --- Function: _Z17lodepng_info_initP11LodePNGInfo ---
__int64 __fastcall lodepng_info_init(__int64 a1)
{
  __int64 result; // rax

  result = lodepng_color_mode_init(a1 + 16);
  *(_DWORD *)(a1 + 8) = 0;
  *(_QWORD *)a1 = 0LL;
  *(_QWORD *)(a1 + 72) = 0LL;
  *(_QWORD *)(a1 + 96) = 0LL;
  *(_DWORD *)(a1 + 184) = 0;
  *(_DWORD *)(a1 + 200) = 0;
  *(_DWORD *)(a1 + 208) = 0;
  *(_DWORD *)(a1 + 244) = 0;
  *(_DWORD *)(a1 + 252) = 0;
  *(_DWORD *)(a1 + 136) = 0;
  *(_QWORD *)(a1 + 144) = 0LL;
  *(_QWORD *)(a1 + 152) = 0LL;
  *(_QWORD *)(a1 + 392) = 0LL;
  *(_QWORD *)(a1 + 416) = 0LL;
  *(_OWORD *)(a1 + 56) = 0LL;
  *(_OWORD *)(a1 + 80) = 0LL;
  *(_OWORD *)(a1 + 104) = 0LL;
  *(_OWORD *)(a1 + 120) = 0LL;
  *(_OWORD *)(a1 + 256) = 0LL;
  *(_OWORD *)(a1 + 276) = 0LL;
  *(_OWORD *)(a1 + 292) = 0LL;
  *(_OWORD *)(a1 + 308) = 0LL;
  *(_OWORD *)(a1 + 324) = 0LL;
  *(_OWORD *)(a1 + 340) = 0LL;
  *(_OWORD *)(a1 + 356) = 0LL;
  *(_OWORD *)(a1 + 376) = 0LL;
  *(_OWORD *)(a1 + 400) = 0LL;
  return result;
}


// --- Function: _Z20lodepng_info_cleanupP11LodePNGInfo ---
void __fastcall lodepng_info_cleanup(__int64 a1)
{
  void **v1; // rbx
  void **v2; // rbp
  void *v3; // rdi

  v1 = (void **)(a1 + 376);
  lodepng_color_mode_cleanup(a1 + 16);
  LodePNGText_cleanup(a1);
  LodePNGIText_cleanup(a1);
  lodepng_clear_icc(a1);
  v2 = (void **)(a1 + 400);
  lodepng_clear_exif(a1);
  do
  {
    v3 = *v1++;
    free(v3);
  }
  while ( v1 != v2 );
}


// --- Function: _Z17lodepng_info_copyP11LodePNGInfoPKS_ ---
__int64 __fastcall lodepng_info_copy(void *dest, void *src)
{
  unsigned int v3; // er13
  __int64 v5; // rbp
  unsigned int v6; // eax
  __int64 v7; // rbp
  unsigned int v8; // edx
  const void *v9; // rsi
  _QWORD *v10; // r14
  void **v11; // r12
  void **v12; // rbp
  void *v13; // rdi
  size_t *v14; // rbp
  size_t *v15; // rbx
  size_t v16; // r12
  _BYTE *v17; // rax
  _BYTE *v18; // rdx
  __int64 v19; // rax
  unsigned int v20; // ecx
  const void *v21; // rdx

  lodepng_info_cleanup((__int64)dest);
  memcpy(dest, src, 0x1A8uLL);
  lodepng_color_mode_init((__int64)dest + 16);
  v3 = lodepng_color_mode_copy((__m128i *)dest + 1, (__int64)src + 16);
  if ( !v3 )
  {
    *((_QWORD *)dest + 9) = 0LL;
    *((_OWORD *)dest + 5) = 0LL;
    if ( *((_QWORD *)src + 9) )
    {
      v5 = 0LL;
      while ( 1 )
      {
        v6 = lodepng_add_text(
               (__int64)dest,
               *(const char **)(*((_QWORD *)src + 10) + 8 * v5),
               *(_BYTE **)(*((_QWORD *)src + 11) + 8 * v5));
        if ( v6 )
          break;
        if ( ++v5 == *((_QWORD *)src + 9) )
          goto LABEL_8;
      }
    }
    else
    {
LABEL_8:
      *((_QWORD *)dest + 12) = 0LL;
      *(_OWORD *)((char *)dest + 104) = 0LL;
      *(_OWORD *)((char *)dest + 120) = 0LL;
      if ( *((_QWORD *)src + 12) )
      {
        v7 = 0LL;
        while ( 1 )
        {
          v6 = lodepng_add_itext(
                 (__int64)dest,
                 *(const char **)(*((_QWORD *)src + 13) + 8 * v7),
                 *(const char **)(*((_QWORD *)src + 14) + 8 * v7),
                 *(const char **)(*((_QWORD *)src + 15) + 8 * v7),
                 *(_BYTE **)(*((_QWORD *)src + 16) + 8 * v7));
          if ( v6 )
            break;
          if ( ++v7 == *((_QWORD *)src + 12) )
            goto LABEL_13;
        }
      }
      else
      {
LABEL_13:
        if ( !*((_DWORD *)src + 63)
          || (v20 = *((_DWORD *)src + 68),
              v21 = (const void *)*((_QWORD *)src + 33),
              *((_DWORD *)dest + 63) = 0,
              (v6 = lodepng_set_icc((__int64)dest, *((const char **)src + 32), v21, v20)) == 0) )
        {
          if ( !*((_DWORD *)src + 34)
            || (v8 = *((_DWORD *)src + 38),
                v9 = (const void *)*((_QWORD *)src + 18),
                *((_DWORD *)dest + 34) = 0,
                (v6 = lodepng_set_exif((__int64)dest, v9, v8)) == 0) )
          {
            v10 = (char *)dest + 376;
            v11 = (void **)((char *)dest + 400);
            *((_QWORD *)dest + 49) = 0LL;
            v12 = (void **)((char *)dest + 376);
            *((_QWORD *)dest + 52) = 0LL;
            *(_OWORD *)((char *)dest + 376) = 0LL;
            *((_OWORD *)dest + 25) = 0LL;
            do
            {
              v13 = *v12++;
              free(v13);
            }
            while ( v11 != v12 );
            v14 = (size_t *)((char *)src + 400);
            v15 = (size_t *)((char *)src + 424);
            while ( 1 )
            {
              v16 = *v14;
              v10[3] = *v14;
              v17 = malloc(v16);
              *v10 = v17;
              if ( v17 )
              {
                if ( v16 )
                {
                  v18 = (_BYTE *)*(v14 - 3);
                  *v17 = *v18;
                  if ( v16 != 1 )
                  {
                    v19 = 1LL;
                    while ( 1 )
                    {
                      *(_BYTE *)(*v10 + v19) = v18[v19];
                      if ( ++v19 >= *v14 )
                        break;
                      v18 = (_BYTE *)*(v14 - 3);
                    }
                  }
                }
              }
              else if ( v16 )
              {
                return 83;
              }
              ++v14;
              ++v10;
              if ( v15 == v14 )
                return v3;
            }
          }
        }
      }
    }
    return v6;
  }
  return v3;
}


// --- Function: _Z15lodepng_convertPhPKhPK16LodePNGColorModeS4_jj ---
__int64 __fastcall lodepng_convert(unsigned __int8 *a1, __m128i *a2, __int64 a3, __int64 a4)
{
  __int64 v4; // rbp
  __int64 v5; // r12
  __int64 v6; // r14
  unsigned int v7; // ebx
  unsigned __int8 *v8; // r13
  unsigned int v10; // er8
  unsigned int v11; // er9
  __int64 v12; // r10
  int v13; // er11
  int v14; // edx
  unsigned int v15; // ecx
  unsigned __int8 *v16; // rbp
  __int64 v17; // rbx
  int *v18; // r14
  unsigned __int8 v19; // r8
  unsigned __int8 v20; // si
  unsigned __int8 v21; // dl
  unsigned __int8 v22; // cl
  int v24; // eax
  __int64 v25; // rax
  int v26; // eax
  unsigned int v27; // edx
  unsigned int v28; // edx
  __int64 v29; // rsi
  unsigned __int64 v30; // rax
  __int64 v31; // rbp
  __int64 v32; // r14
  __int64 v33; // rbx
  __int64 v34; // rbp
  __int64 v35; // rsi
  __int64 v36; // rbp
  __int16 *v37; // rcx
  unsigned int *v39; // rbx
  int v40; // edx
  unsigned __int8 v41; // si
  __int16 v42; // di
  __int16 v43; // r8
  __int16 v44; // r10
  unsigned __int64 v45; // rax
  unsigned __int64 raw_size; // rax
  __m128i *v47; // rax
  unsigned __int8 v48; // dl
  __m128i *v49; // rdx
  unsigned __int8 v50; // al
  __m128i *v51; // rax
  unsigned __int8 v52; // dl
  unsigned __int64 v53; // rax
  __int64 v54; // rsi
  __int64 v55; // rsi
  int v56; // edx
  int v57; // er9
  unsigned __int8 v58; // cf
  __int64 v59; // rsi
  unsigned __int8 *v60; // r9
  unsigned __int64 v61; // rsi
  unsigned __int64 v62; // rax
  int v63; // edx
  int v64; // er11
  unsigned int v65; // eax
  unsigned __int64 v66; // rax
  __m128i *v67; // rax
  unsigned __int8 v68; // dl
  __int64 v69; // rdx
  int v70; // edi
  unsigned __int8 *v71; // rax
  unsigned __int8 *v72; // r9
  int v73; // edx
  int v74; // edx
  unsigned __int8 v75; // si
  unsigned __int8 v76; // cl
  int v77; // edx
  unsigned __int64 v78; // rax
  __int64 v79; // r9
  __int64 v80; // rdi
  __int64 v81; // rdi
  int v82; // edx
  int v83; // esi
  int v84; // ebp
  __int64 v85; // rdi
  unsigned __int64 v86; // r8
  __int64 v87; // r9
  unsigned int v88; // er11
  __int64 v89; // rax
  int v90; // ecx
  int v91; // er14
  unsigned int v92; // eax
  int v93; // eax
  const __m128i *v94; // rdi
  unsigned __int8 *v95; // rdx
  unsigned __int64 v96; // r9
  const __m128i *v97; // rcx
  __m128i v98; // xmm0
  __m128i v99; // xmm4
  __m128i v100; // xmm5
  __m128i v101; // xmm3
  __m128i v102; // xmm2
  unsigned __int8 *v103; // rax
  const __m128i *v104; // rdx
  unsigned __int8 *v105; // rdi
  unsigned __int8 v106; // cl
  int v107; // ecx
  __int64 v108; // rdx
  __int64 i; // rax
  __int64 k; // rax
  unsigned __int8 *v111; // rax
  unsigned __int64 v112; // rcx
  __m128i v113; // xmm2
  const __m128i *v114; // rdx
  const __m128i *v115; // rsi
  __m128i v116; // xmm1
  __m128i v117; // xmm5
  __m128i v118; // xmm0
  __m128i v119; // xmm1
  __m128i v120; // xmm4
  __m128i v121; // xmm3
  __m128i v122; // xmm5
  __m128i v123; // xmm0
  __int64 v124; // rdx
  unsigned __int8 *v125; // rsi
  __m128i *v126; // rax
  unsigned __int8 *v127; // rdx
  __m128i *v128; // rcx
  __int16 v129; // si
  int v130; // edx
  __int64 j; // rax
  size_t v132; // rdx
  unsigned __int8 *v133; // rax
  __m128i *v134; // rdx
  int v135; // eax
  __int64 v136; // rax
  __m128i *v137; // rdx
  unsigned __int8 v138; // al
  __m128i *v139; // rdx
  unsigned __int8 v140; // al
  __m128i *v141; // rax
  __int16 v142; // cx
  __m128i *v143; // rdx
  int v144; // er8
  int v145; // eax
  int v146; // ecx
  __m128i *v147; // rdx
  unsigned __int8 v148; // al
  unsigned __int64 v150; // [rsp+8h] [rbp-100h]
  int v151; // [rsp+18h] [rbp-F0h]
  __int64 v152; // [rsp+20h] [rbp-E8h]
  __int16 v153; // [rsp+38h] [rbp-D0h] BYREF
  __int16 v154; // [rsp+3Ah] [rbp-CEh] BYREF
  __int16 v155; // [rsp+3Ch] [rbp-CCh] BYREF
  __int16 v156; // [rsp+3Eh] [rbp-CAh] BYREF
  __int128 v157; // [rsp+40h] [rbp-C8h] BYREF
  __int128 v158; // [rsp+50h] [rbp-B8h]
  __int128 v159; // [rsp+60h] [rbp-A8h]
  __int128 v160; // [rsp+70h] [rbp-98h]
  __int128 v161; // [rsp+80h] [rbp-88h]
  __int128 v162; // [rsp+90h] [rbp-78h]
  __int128 v163; // [rsp+A0h] [rbp-68h]
  __int128 v164; // [rsp+B0h] [rbp-58h]
  int v165; // [rsp+C0h] [rbp-48h]
  unsigned __int64 v166; // [rsp+C8h] [rbp-40h]
  __int64 v167; // [rsp+E0h] [rbp-28h]
  __int64 v168; // [rsp+E8h] [rbp-20h]
  __int64 v169; // [rsp+F8h] [rbp-10h]

  v7 = *(_DWORD *)a4;
  v8 = a1;
  v166 = __readfsqword(0x28u);
  if ( v7 == 3 && !*(_QWORD *)(a4 + 8) )
  {
    v7 = 107;
    goto LABEL_16;
  }
  if ( (unsigned int)lodepng_color_mode_equal(a3, a4) )
  {
    raw_size = lodepng_get_raw_size(v10, v11, (unsigned int *)v12);
    if ( raw_size )
      memcpy(a1, a2, raw_size);
    v7 = 0;
  }
  else
  {
    v13 = *(_DWORD *)a3;
    v167 = v4;
    v168 = v5;
    v14 = *(_DWORD *)(a3 + 4);
    v169 = v6;
    v150 = v11 * (unsigned __int64)v10;
    if ( v13 != 3 )
    {
      v15 = *(_DWORD *)(v12 + 4);
      if ( v15 == 16 && v14 == 16 )
      {
        if ( v150 )
          goto LABEL_59;
        goto LABEL_86;
      }
      if ( v14 != 8 )
        goto LABEL_6;
      if ( v13 != 6 )
      {
        if ( v13 == 2 )
        {
          switch ( v7 )
          {
            case 0u:
              if ( v15 == 8 )
              {
                if ( !v150 )
                  goto LABEL_15;
                v137 = a2;
                do
                {
                  v138 = v137->m128i_i8[0];
                  v8 += 3;
                  v137 = (__m128i *)((char *)v137 + 1);
                  *(v8 - 1) = v138;
                  *(v8 - 2) = v138;
                  *(v8 - 3) = v138;
                }
                while ( v8 != &a1[3 * v150] );
              }
              else if ( v15 == 16 )
              {
                if ( !v150 )
                  goto LABEL_15;
                v147 = a2;
                do
                {
                  v148 = v147->m128i_i8[0];
                  v8 += 3;
                  v147 = (__m128i *)((char *)v147 + 2);
                  *(v8 - 1) = v148;
                  *(v8 - 2) = v148;
                  *(v8 - 3) = v148;
                }
                while ( v8 != &a1[3 * v150] );
              }
              else
              {
                if ( !v150 )
                  goto LABEL_15;
                v60 = &a1[3 * v150];
                if ( v15 )
                {
                  v61 = 0LL;
                  do
                  {
                    v62 = v61;
                    v63 = v7;
                    v61 += v15;
                    do
                    {
                      v64 = a2->m128i_u8[v62 >> 3];
                      v58 = _bittest(&v64, ~(_BYTE)v62++ & 7);
                      v63 = v58 | (2 * v63);
                    }
                    while ( v61 != v62 );
                    v8 += 3;
                    v65 = 255 * v63 / (unsigned int)((1 << v15) - 1);
                    *(v8 - 1) = v65;
                    *(v8 - 2) = v65;
                    *(v8 - 3) = v65;
                  }
                  while ( v60 != v8 );
                }
                else
                {
                  do
                  {
                    v133 = v8 + 3;
                    v8[2] = 0;
                    v8[1] = 0;
                    *v8 = 0;
                    if ( v8 + 3 == v60 )
                      break;
                    v8[5] = 0;
                    v8 += 6;
                    v133[1] = 0;
                    *(v8 - 3) = 0;
                  }
                  while ( v60 != v8 );
                }
              }
              goto LABEL_119;
            case 2u:
              if ( v15 != 8 )
              {
                if ( !v150 )
                  goto LABEL_86;
                v51 = a2;
                do
                {
                  v52 = v51->m128i_i8[0];
                  v8 += 3;
                  v51 = (__m128i *)((char *)v51 + 6);
                  *(v8 - 3) = v52;
                  *(v8 - 2) = v51[-1].m128i_u8[12];
                  *(v8 - 1) = v51[-1].m128i_u8[14];
                }
                while ( v8 != &a1[3 * v150] );
                goto LABEL_12;
              }
              if ( !v150 )
                goto LABEL_86;
              v132 = 3 * v150;
              goto LABEL_200;
            case 3u:
              if ( v15 == 8 )
              {
                if ( !v150 )
                  goto LABEL_86;
                v134 = a2;
                do
                {
                  v135 = v134->m128i_u8[0];
                  v8 += 3;
                  v134 = (__m128i *)((char *)v134 + 1);
                  v136 = *(_QWORD *)(v12 + 8) + (unsigned int)(4 * v135);
                  *(_WORD *)(v8 - 3) = *(_WORD *)v136;
                  *(v8 - 1) = *(_BYTE *)(v136 + 2);
                }
                while ( &a1[3 * v150] != v8 );
              }
              else
              {
                if ( !v150 )
                  goto LABEL_86;
                v53 = 0LL;
                do
                {
                  v54 = *(unsigned int *)(v12 + 4);
                  if ( *(_DWORD *)(v12 + 4) )
                  {
                    v55 = v53 + v54;
                    v56 = 0;
                    do
                    {
                      v57 = a2->m128i_u8[v53 >> 3];
                      v58 = _bittest(&v57, ~(_BYTE)v53++ & 7);
                      v56 = v58 | (2 * v56);
                    }
                    while ( v55 != v53 );
                    v54 = (unsigned int)(4 * v56);
                  }
                  v59 = *(_QWORD *)(v12 + 8) + v54;
                  v8 += 3;
                  *(_WORD *)(v8 - 3) = *(_WORD *)v59;
                  *(v8 - 1) = *(_BYTE *)(v59 + 2);
                }
                while ( &a1[3 * v150] != v8 );
              }
              goto LABEL_12;
            case 4u:
              if ( v15 == 8 )
              {
                if ( !v150 )
                  goto LABEL_86;
                v139 = a2;
                do
                {
                  v140 = v139->m128i_i8[0];
                  v8 += 3;
                  v139 = (__m128i *)((char *)v139 + 2);
                  *(v8 - 1) = v140;
                  *(v8 - 2) = v140;
                  *(v8 - 3) = v140;
                }
                while ( &a1[3 * v150] != v8 );
              }
              else
              {
                if ( !v150 )
                  goto LABEL_86;
                v49 = a2;
                do
                {
                  v50 = v49->m128i_i8[0];
                  v8 += 3;
                  v49 = (__m128i *)((char *)v49 + 4);
                  *(v8 - 1) = v50;
                  *(v8 - 2) = v50;
                  *(v8 - 3) = v50;
                }
                while ( &a1[3 * v150] != v8 );
              }
              goto LABEL_12;
            case 6u:
              if ( v15 == 8 )
              {
                if ( !v150 )
                  goto LABEL_86;
                v141 = a2;
                do
                {
                  v142 = v141->m128i_i16[0];
                  v8 += 3;
                  v141 = (__m128i *)((char *)v141 + 4);
                  *(_WORD *)(v8 - 3) = v142;
                  *(v8 - 1) = v141[-1].m128i_u8[14];
                }
                while ( &a1[3 * v150] != v8 );
              }
              else
              {
                if ( !v150 )
                  goto LABEL_86;
                v47 = a2;
                do
                {
                  v48 = v47->m128i_i8[0];
                  v8 += 3;
                  v47 = (__m128i *)((char *)v47 + 8);
                  *(v8 - 3) = v48;
                  *(v8 - 2) = v47[-1].m128i_u8[10];
                  *(v8 - 1) = v47[-1].m128i_u8[12];
                }
                while ( &a1[3 * v150] != v8 );
              }
              break;
            default:
              goto LABEL_86;
          }
          goto LABEL_12;
        }
        goto LABEL_6;
      }
      switch ( v7 )
      {
        case 0u:
          if ( v15 != 8 )
          {
            if ( v15 == 16 )
            {
              if ( !v150 )
                goto LABEL_15;
              v143 = a2;
              v144 = *(_DWORD *)(v12 + 24);
              do
              {
                v145 = v143->m128i_u8[0];
                LOBYTE(v146) = -1;
                v8[2] = v145;
                v8[1] = v145;
                *v8 = v145;
                if ( v144 )
                  v146 = -(v143->m128i_u8[1] + (v145 << 8) != *(_DWORD *)(v12 + 28));
                v143 = (__m128i *)((char *)v143 + 2);
                v8[3] = v146;
                v8 += 4;
              }
              while ( (__m128i *)((char *)a2 + 2 * v150) != v143 );
            }
            else
            {
              if ( !v150 )
                goto LABEL_15;
              v84 = *(_DWORD *)(v12 + 24);
              v85 = v15;
              v86 = 0LL;
              v87 = 0LL;
              v88 = (1 << v15) - 1;
              do
              {
                if ( v85 )
                {
                  v89 = v85 + v86;
                  v90 = v7;
                  do
                  {
                    v91 = a2->m128i_u8[v86 >> 3];
                    v58 = _bittest(&v91, ~(_BYTE)v86++ & 7);
                    v90 = (2 * v90) | v58;
                  }
                  while ( v86 != v89 );
                  v92 = 255 * v90 / v88;
                }
                else
                {
                  v90 = v7;
                  LOBYTE(v92) = 0;
                }
                v8[4 * v87 + 2] = v92;
                v8[4 * v87 + 1] = v92;
                v8[4 * v87] = v92;
                v93 = -1;
                if ( v84 )
                {
                  LOBYTE(v93) = *(_DWORD *)(v12 + 28) != v90;
                  v93 = -v93;
                }
                v8[4 * v87++ + 3] = v93;
              }
              while ( v150 != v87 );
            }
LABEL_119:
            v13 = *(_DWORD *)a3;
LABEL_14:
            if ( v13 != 3 )
            {
LABEL_15:
              v4 = v167;
              v5 = v168;
              v6 = v169;
              goto LABEL_16;
            }
            goto LABEL_45;
          }
          if ( !v150 )
            goto LABEL_15;
          if ( v150 - 1 <= 0xE )
          {
            v97 = a2;
            v103 = a1;
            v96 = 0LL;
          }
          else
          {
            v94 = a2;
            v95 = v8;
            v96 = v150 & 0xFFFFFFFFFFFFFFF0LL;
            v97 = (__m128i *)((char *)a2 + (v150 & 0xFFFFFFFFFFFFFFF0LL));
            do
            {
              v98 = _mm_loadu_si128(v94++);
              v95 += 64;
              v99 = _mm_unpacklo_epi8(v98, (__m128i)-1LL);
              v100 = _mm_unpacklo_epi8(v98, v98);
              v101 = _mm_unpackhi_epi8(v98, (__m128i)-1LL);
              *((__m128i *)v95 - 3) = _mm_unpackhi_epi16(v100, v99);
              v102 = _mm_unpackhi_epi8(v98, v98);
              *((__m128i *)v95 - 4) = _mm_unpacklo_epi16(v100, v99);
              *((__m128i *)v95 - 2) = _mm_unpacklo_epi16(v102, v101);
              *((__m128i *)v95 - 1) = _mm_unpackhi_epi16(v102, v101);
            }
            while ( v97 != v94 );
            if ( v150 == (v150 & 0xFFFFFFFFFFFFFFF0LL) )
              goto LABEL_170;
            v103 = &v8[64 * (v150 >> 4)];
          }
          v104 = v97;
          v105 = &v103[4 * (v150 - v96)];
          do
          {
            v106 = v104->m128i_i8[0];
            v103[3] = -1;
            v103 += 4;
            v104 = (const __m128i *)((char *)v104 + 1);
            *(v103 - 2) = v106;
            *(v103 - 3) = v106;
            *(v103 - 4) = v106;
          }
          while ( v103 != v105 );
LABEL_170:
          if ( !*(_DWORD *)(v12 + 24) )
            goto LABEL_12;
          v107 = *(_DWORD *)(v12 + 28);
          v108 = (__int64)&v8[4 * v150 + -4 * v150];
          for ( i = 0LL; i != v150; ++i )
          {
            if ( *(unsigned __int8 *)(v108 + 4 * i) == v107 )
              *(_BYTE *)(v108 + 4 * i + 3) = 0;
          }
          goto LABEL_119;
        case 2u:
          if ( v15 != 8 )
          {
            if ( !v150 )
              goto LABEL_86;
            v70 = *(_DWORD *)(v12 + 24);
            v71 = (unsigned __int8 *)a2;
            v72 = &v8[4 * v150];
            do
            {
              v74 = *v71;
              v75 = v71[2];
              v76 = v71[4];
              *v8 = v74;
              v8[1] = v75;
              v8[2] = v76;
              if ( v70 && v71[1] + (v74 << 8) == *(_DWORD *)(v12 + 28) && v71[3] + (v75 << 8) == *(_DWORD *)(v12 + 32) )
              {
                v77 = v71[5] + (v76 << 8);
                LOBYTE(v77) = v77 != *(_DWORD *)(v12 + 36);
                v73 = -v77;
              }
              else
              {
                LOBYTE(v73) = -1;
              }
              v8[3] = v73;
              v8 += 4;
              v71 += 6;
            }
            while ( v8 != v72 );
            goto LABEL_12;
          }
          if ( !v150 )
            goto LABEL_86;
          v126 = a2;
          v127 = a1;
          v128 = (__m128i *)((char *)a2 + 3 * v150);
          do
          {
            v129 = v126->m128i_i16[0];
            v126 = (__m128i *)((char *)v126 + 3);
            v127 += 4;
            *((_WORD *)v127 - 2) = v129;
            LOBYTE(v129) = v126[-1].m128i_i8[15];
            *(v127 - 1) = -1;
            *(v127 - 2) = v129;
          }
          while ( v128 != v126 );
          v7 = *(_DWORD *)(v12 + 24);
          if ( v7 )
          {
            v130 = *(_DWORD *)(v12 + 28);
            for ( j = 0LL; j != v150; ++j )
            {
              if ( a1[4 * j] == v130 && a1[4 * j + 1] == *(_DWORD *)(v12 + 32) && a1[4 * j + 2] == *(_DWORD *)(v12 + 36) )
                a1[4 * j + 3] = 0;
            }
            goto LABEL_12;
          }
          goto LABEL_119;
        case 3u:
          if ( v15 == 8 )
          {
            if ( !v150 )
              goto LABEL_86;
            for ( k = 0LL; k != v150; ++k )
              *(_DWORD *)&a1[4 * k] = *(_DWORD *)(*(_QWORD *)(v12 + 8) + 4 * (unsigned int)a2->m128i_u8[k]);
          }
          else
          {
            v78 = 0LL;
            v79 = 0LL;
            if ( !v150 )
              goto LABEL_86;
            do
            {
              v80 = *(unsigned int *)(v12 + 4);
              if ( *(_DWORD *)(v12 + 4) )
              {
                v81 = v78 + v80;
                v82 = 0;
                do
                {
                  v83 = a2->m128i_u8[v78 >> 3];
                  v58 = _bittest(&v83, ~(_BYTE)v78++ & 7);
                  v82 = v58 | (2 * v82);
                }
                while ( v81 != v78 );
                v80 = (unsigned int)(4 * v82);
              }
              *(_DWORD *)&v8[4 * v79++] = *(_DWORD *)(*(_QWORD *)(v12 + 8) + v80);
            }
            while ( v150 != v79 );
          }
          goto LABEL_12;
        case 4u:
          if ( v15 != 8 )
          {
            v69 = 0LL;
            if ( !v150 )
              goto LABEL_86;
            do
            {
              *(_DWORD *)&a1[4 * v69] = a2->m128i_u8[4 * v69] | ((a2->m128i_u8[4 * v69] | ((a2->m128i_u8[4 * v69] | (a2->m128i_u8[4 * v69 + 2] << 8)) << 8)) << 8);
              ++v69;
            }
            while ( v150 != v69 );
            goto LABEL_12;
          }
          if ( !v150 )
            goto LABEL_86;
          if ( v150 - 1 <= 0xE )
          {
            v124 = 0LL;
          }
          else
          {
            v111 = a1;
            v112 = v150 >> 4;
            v113 = _mm_srli_epi16((__m128i)-1LL, 8u);
            v114 = a2;
            v115 = &a2[2 * (v150 >> 4)];
            do
            {
              v116 = _mm_loadu_si128(v114);
              v114 += 2;
              v117 = _mm_loadu_si128(v114 - 1);
              v111 += 64;
              v118 = _mm_packus_epi16(_mm_and_si128(v113, v116), _mm_and_si128(v113, v117));
              v119 = _mm_packus_epi16(_mm_srli_epi16(v116, 8u), _mm_srli_epi16(v117, 8u));
              v120 = _mm_unpacklo_epi8(v118, v118);
              v121 = _mm_unpackhi_epi8(v118, v118);
              v122 = _mm_unpacklo_epi8(v118, v119);
              v123 = _mm_unpackhi_epi8(v118, v119);
              *((__m128i *)v111 - 3) = _mm_unpackhi_epi16(v120, v122);
              *((__m128i *)v111 - 4) = _mm_unpacklo_epi16(v120, v122);
              *((__m128i *)v111 - 1) = _mm_unpackhi_epi16(v121, v123);
              *((__m128i *)v111 - 2) = _mm_unpacklo_epi16(v121, v123);
            }
            while ( v114 != v115 );
            v124 = 16 * v112;
            if ( v150 == 16 * v112 )
            {
LABEL_12:
              v13 = *(_DWORD *)a3;
              goto LABEL_13;
            }
            v8 = &a1[64 * v112];
          }
          v125 = &v8[-4 * v124];
          do
          {
            *(_DWORD *)&v125[4 * v124] = a2->m128i_u8[2 * v124] | ((a2->m128i_u8[2 * v124] | (a2->m128i_u16[v124] << 8)) << 8);
            ++v124;
          }
          while ( v150 != v124 );
          goto LABEL_12;
        case 6u:
          if ( v15 == 8 )
          {
            v132 = 4 * v150;
            if ( !(4 * v150) )
              goto LABEL_86;
LABEL_200:
            memcpy(a1, a2, v132);
          }
          else
          {
            v67 = a2;
            if ( !v150 )
              goto LABEL_86;
            do
            {
              v68 = v67->m128i_i8[0];
              v8 += 4;
              v67 = (__m128i *)((char *)v67 + 8);
              *(v8 - 4) = v68;
              *(v8 - 3) = v67[-1].m128i_u8[10];
              *(v8 - 2) = v67[-1].m128i_u8[12];
              *(v8 - 1) = v67[-1].m128i_u8[14];
            }
            while ( v8 != &a1[4 * v150] );
          }
          goto LABEL_12;
        default:
          goto LABEL_86;
      }
    }
    v30 = *(_QWORD *)(a3 + 16);
    if ( v30 )
    {
      v31 = *(_QWORD *)(a3 + 8);
      v157 = 0LL;
      v32 = 1LL << v14;
      v158 = 0LL;
      v159 = 0LL;
      v165 = -1;
      if ( 1LL << v14 > v30 )
        v32 = v30;
      v160 = 0LL;
      v161 = 0LL;
      v162 = 0LL;
      v163 = 0LL;
      v164 = 0LL;
LABEL_41:
      v33 = v31;
      v151 = v14;
      v34 = 0LL;
      v152 = v12;
      do
      {
        if ( (unsigned int)color_tree_add(
                             (__int64)&v157,
                             *(_BYTE *)(v33 + 4 * v34),
                             *(_BYTE *)(v33 + 4 * v34 + 1),
                             *(_BYTE *)(v33 + 4 * v34 + 2),
                             *(unsigned __int8 *)(v33 + 4 * v34 + 3),
                             v34) )
        {
          v7 = 83;
          goto LABEL_45;
        }
        ++v34;
      }
      while ( v34 != v32 );
      v12 = v152;
      v13 = 3;
      v14 = v151;
      if ( *(_DWORD *)(v152 + 4) != 16 )
        goto LABEL_6;
LABEL_72:
      if ( v14 != 16 )
      {
LABEL_6:
        LOBYTE(v153) = 0;
        LOBYTE(v154) = 0;
        LOBYTE(v155) = 0;
        LOBYTE(v156) = 0;
        if ( v150 )
        {
          v16 = a1;
          v17 = 0LL;
          v18 = (int *)v12;
          while ( 1 )
          {
            getPixelColorRGBA8(&v153, &v154, &v155, &v156, (__int64)a2, v17, v18);
            v19 = v156;
            v20 = v155;
            v21 = v154;
            v22 = v153;
            switch ( *(_DWORD *)a3 )
            {
              case 0:
                v28 = *(_DWORD *)(a3 + 4);
                if ( v28 == 8 )
                {
                  a1[v17] = v153;
                  v16 += 3;
                  if ( v150 != ++v17 )
                    continue;
                }
                else if ( v28 == 16 )
                {
                  a1[2 * v17 + 1] = v153;
                  v16 += 3;
                  a1[2 * v17++] = v22;
                  if ( v150 != v17 )
                    continue;
                }
                else
                {
                  v16 += 3;
                  v35 = v17++;
                  addColorBits(
                    a1,
                    v35,
                    v28,
                    ((unsigned __int8)v153 >> (8 - v28)) & (unsigned __int8)~(unsigned __int8)(-1 << v28));
                  if ( v150 != v17 )
                    continue;
                }
                goto LABEL_12;
              case 2:
                if ( *(_DWORD *)(a3 + 4) == 8 )
                {
                  *v16 = v153;
                  ++v17;
                  v16 += 3;
                  *(v16 - 2) = v21;
                  *(v16 - 1) = v20;
                  if ( v150 == v17 )
                    goto LABEL_12;
                }
                else
                {
                  ++v17;
                  v25 = -(__int64)a1;
                  *(_BYTE *)(v25 + 2LL * (_QWORD)v16 + 5) = v155;
                  *(_BYTE *)(v25 + 2LL * (_QWORD)v16 + 4) = v20;
                  *(_DWORD *)(v25 + 2LL * (_QWORD)v16) = v22 | ((v22 | ((v21 | (v21 << 8)) << 8)) << 8);
                  v16 += 3;
                  if ( v150 == v17 )
                    goto LABEL_12;
                }
                continue;
              case 3:
                v26 = color_tree_get((__int64)&v157, v153, v154, v155, v156);
                if ( v26 < 0 )
                {
                  v7 = 82;
                  goto LABEL_14;
                }
                v27 = *(_DWORD *)(a3 + 4);
                if ( v27 == 8 )
                {
                  a1[v17] = v26;
                  v16 += 3;
                  if ( v150 == ++v17 )
                    goto LABEL_12;
                }
                else
                {
                  v29 = v17++;
                  addColorBits(a1, v29, v27, v26);
                  v16 += 3;
                  if ( v150 == v17 )
                    goto LABEL_12;
                }
                break;
              case 4:
                v24 = *(_DWORD *)(a3 + 4);
                if ( v24 == 8 )
                {
                  a1[2 * v17] = v153;
                  v16 += 3;
                  a1[2 * v17++ + 1] = v19;
                  if ( v150 == v17 )
                    goto LABEL_12;
                }
                else
                {
                  if ( v24 != 16 )
                    goto LABEL_11;
                  v16 += 3;
                  *(_DWORD *)&a1[4 * v17++] = (unsigned __int8)v153 | (((unsigned __int8)v153 | (((unsigned __int8)v156 | ((unsigned __int8)v156 << 8)) << 8)) << 8);
                  if ( v150 == v17 )
                    goto LABEL_12;
                }
                continue;
              case 6:
                if ( *(_DWORD *)(a3 + 4) == 8 )
                {
                  a1[4 * v17] = v153;
                  v16 += 3;
                  a1[4 * v17 + 1] = v21;
                  a1[4 * v17 + 2] = v20;
                  a1[4 * v17++ + 3] = v19;
                  if ( v150 == v17 )
                    goto LABEL_12;
                }
                else
                {
                  *(_QWORD *)&a1[8 * v17] = (unsigned __int8)v153 | (((unsigned __int8)v153 | (((unsigned __int8)v154 | (((unsigned __int8)v154 | (((unsigned __int8)v155 | (((unsigned __int8)v155 | (((unsigned __int8)v156 | ((unsigned __int64)(unsigned __int8)v156 << 8)) << 8)) << 8)) << 8)) << 8)) << 8)) << 8);
LABEL_11:
                  ++v17;
                  v16 += 3;
                  if ( v150 == v17 )
                    goto LABEL_12;
                }
                continue;
              default:
                goto LABEL_11;
            }
          }
        }
LABEL_13:
        v7 = 0;
        goto LABEL_14;
      }
      if ( v150 )
      {
LABEL_59:
        v36 = 0LL;
        v37 = &v156;
        v39 = (unsigned int *)v12;
        do
        {
          v155 = 0;
          v153 = 0;
          v154 = 0;
          v156 = 0;
          getPixelColorRGBA16(&v153, &v154, &v155, v37, (__int64)a2, v36, v39);
          v40 = *(_DWORD *)a3;
          v41 = v153;
          if ( *(_DWORD *)a3 )
          {
            v42 = v155;
            v43 = v154;
            if ( v40 == 2 )
            {
              *v8 = HIBYTE(v153);
              v8[1] = v41;
              v8[2] = HIBYTE(v43);
              v8[3] = v43;
              v8[4] = HIBYTE(v42);
              v8[5] = v42;
            }
            else
            {
              v44 = v156;
              if ( v40 == 4 )
              {
                a1[4 * v36] = HIBYTE(v153);
                a1[4 * v36 + 1] = v41;
                a1[4 * v36 + 2] = HIBYTE(v44);
                a1[4 * v36 + 3] = v44;
              }
              else if ( v40 == 6 )
              {
                a1[8 * v36] = HIBYTE(v153);
                a1[8 * v36 + 1] = v41;
                a1[8 * v36 + 2] = HIBYTE(v43);
                a1[8 * v36 + 3] = v43;
                a1[8 * v36 + 4] = HIBYTE(v42);
                a1[8 * v36 + 5] = v42;
                a1[8 * v36 + 6] = HIBYTE(v44);
                a1[8 * v36 + 7] = v44;
              }
            }
          }
          else
          {
            a1[2 * v36] = HIBYTE(v153);
            a1[2 * v36 + 1] = v41;
          }
          ++v36;
          v8 += 6;
        }
        while ( v150 != v36 );
        goto LABEL_12;
      }
      v7 = 0;
LABEL_45:
      color_tree_cleanup((void **)&v157);
      v4 = v167;
      v5 = v168;
      v6 = v169;
      goto LABEL_16;
    }
    if ( v7 != 3 || *(_DWORD *)(v12 + 4) != v14 )
    {
      v45 = *(_QWORD *)(v12 + 16);
      v31 = *(_QWORD *)(v12 + 8);
      v32 = 1LL << v14;
      v157 = 0LL;
      v158 = 0LL;
      if ( 1LL << v14 > v45 )
        v32 = v45;
      v159 = 0LL;
      v165 = -1;
      v160 = 0LL;
      v161 = 0LL;
      v162 = 0LL;
      v163 = 0LL;
      v164 = 0LL;
      if ( !v32 )
      {
        if ( *(_DWORD *)(v12 + 4) == 16 )
          goto LABEL_72;
        goto LABEL_6;
      }
      goto LABEL_41;
    }
    v66 = lodepng_get_raw_size(v10, v11, (unsigned int *)v12);
    if ( !v66 )
    {
LABEL_86:
      v4 = v167;
      v5 = v168;
      v7 = 0;
      v6 = v169;
      goto LABEL_16;
    }
    v7 = 0;
    memcpy(a1, a2, v66);
    v4 = v167;
    v5 = v168;
    v6 = v169;
  }
LABEL_16:
  if ( v166 != __readfsqword(0x28u) )
  {
    v167 = v4;
    v168 = v5;
    v169 = v6;
  }
  return v7;
}


// --- Function: _Z19lodepng_convert_rgbPjS_S_jjjPK16LodePNGColorModeS2_ ---
__int64 __fastcall lodepng_convert_rgb(
        unsigned int *a1,
        unsigned int *a2,
        unsigned int *a3,
        unsigned int a4,
        int a5,
        int a6,
        __int64 a7,
        __int64 a8)
{
  unsigned int v10; // eax
  int v11; // edi
  unsigned int v12; // er8
  unsigned int v13; // eax
  unsigned int v14; // edx
  int v15; // ecx
  __int64 result; // rax
  __int64 v17; // rax
  __int64 v18; // rdi
  unsigned int v19; // edi
  unsigned int v20; // er11
  unsigned int v21; // ebx
  unsigned __int64 v22; // r8
  __int64 v23; // rsi
  unsigned __int64 v24; // rdx
  unsigned int v25; // eax

  v10 = 0xFFFFu / ((1 << *(_DWORD *)(a8 + 4)) - 1);
  switch ( *(_DWORD *)a8 )
  {
    case 0:
    case 4:
      v13 = a4 * v10;
      v14 = v13;
      v12 = v13;
      goto LABEL_3;
    case 2:
    case 6:
      v11 = v10 * a4;
      v12 = v10 * a5;
      v13 = a6 * v10;
      v14 = v11;
      goto LABEL_3;
    case 3:
      if ( (unsigned __int64)a4 >= *(_QWORD *)(a8 + 16) )
        return 82LL;
      v17 = *(_QWORD *)(a8 + 8);
      v18 = 4 * a4;
      v14 = 257 * *(unsigned __int8 *)(v17 + v18);
      v12 = 257 * *(unsigned __int8 *)(v17 + (unsigned int)(v18 + 1));
      v13 = 257 * *(unsigned __int8 *)(v17 + (unsigned int)(v18 + 2));
LABEL_3:
      v15 = 16 - *(_DWORD *)(a7 + 4);
      switch ( *(_DWORD *)a7 )
      {
        case 0:
        case 4:
          result = 0LL;
          *a1 = v14 >> v15;
          return result;
        case 2:
        case 6:
          *a1 = v14 >> v15;
          *a2 = v12 >> v15;
          *a3 = v13 >> v15;
          return 0LL;
        case 3:
          v19 = v14 >> 8;
          if ( v14 >> 8 != (unsigned __int8)v14 )
            return 82LL;
          v20 = v12 >> 8;
          if ( v12 >> 8 != (unsigned __int8)v12 )
            return 82LL;
          v21 = v13 >> 8;
          if ( v13 >> 8 != (unsigned __int8)v13 )
            return 82LL;
          v22 = *(_QWORD *)(a7 + 16);
          if ( !v22 )
            return 82LL;
          v23 = *(_QWORD *)(a7 + 8);
          LODWORD(v24) = 0;
          v25 = 0;
          break;
        default:
          return 31LL;
      }
      break;
    default:
      return 31LL;
  }
  while ( v19 != *(unsigned __int8 *)(v23 + v25)
       || v20 != *(unsigned __int8 *)(v23 + v25 + 1)
       || v21 != *(unsigned __int8 *)(v23 + v25 + 2) )
  {
    v25 += 4;
    v24 = (unsigned int)(v24 + 1);
    if ( v24 >= v22 )
      return 82LL;
  }
  *a1 = v24;
  return 0LL;
}


// --- Function: _Z24lodepng_color_stats_initP17LodePNGColorStats ---
__int64 __fastcall lodepng_color_stats_init(__int64 a1)
{
  __int64 result; // rax

  *(_QWORD *)a1 = 0LL;
  *(_WORD *)(a1 + 12) = 0;
  result = 0x100000001LL;
  *(_DWORD *)(a1 + 8) = 0;
  *(_QWORD *)(a1 + 16) = 0LL;
  *(_DWORD *)(a1 + 1048) = 1;
  *(_QWORD *)(a1 + 1056) = 0LL;
  *(_QWORD *)(a1 + 1064) = 0x100000001LL;
  return result;
}


// --- Function: _Z27lodepng_compute_color_statsP17LodePNGColorStatsPKhjjPK16LodePNGColorMode ---
__int64 __fastcall lodepng_compute_color_stats(int *a1, __int64 a2, unsigned int a3, unsigned int a4, unsigned int *a5)
{
  int *v6; // rbx
  _BOOL4 is_greyscale_type; // ebp
  _BOOL4 have_alpha; // er12
  unsigned int bpp; // eax
  unsigned int v10; // edx
  unsigned int v11; // esi
  int v12; // er8
  unsigned int v13; // edi
  int v14; // ecx
  int v15; // er15
  int v16; // eax
  unsigned int v17; // er13
  int v18; // er13
  int *v19; // r12
  unsigned __int64 v20; // rbx
  unsigned int v21; // er13
  unsigned __int8 v22; // r15
  unsigned __int8 v23; // r12
  __int64 v24; // rbp
  _BOOL4 v25; // eax
  unsigned __int8 v26; // r14
  unsigned __int8 v27; // dl
  unsigned __int8 v28; // cl
  unsigned __int8 v29; // si
  unsigned __int8 v30; // r13
  unsigned int v31; // edx
  char v32; // r10
  unsigned __int8 v33; // r11
  bool v34; // cl
  int v35; // edx
  unsigned __int8 v36; // dl
  bool v37; // sf
  unsigned __int8 v38; // r11
  __m128i v39; // xmm1
  void ***v40; // rbx
  void **v41; // rbp
  int v43; // ecx
  unsigned int v44; // eax
  __int64 v45; // rdx
  int v46; // eax
  unsigned int v47; // eax
  unsigned int v48; // ecx
  __int64 v49; // rbx
  _WORD *v50; // rcx
  _BOOL4 v51; // er13
  int v52; // er12
  unsigned __int16 *v53; // rcx
  __int64 v54; // rbp
  unsigned __int16 v55; // dx
  __int64 v56; // rbx
  unsigned __int16 *v57; // rcx
  bool v58; // di
  int v59; // er12
  unsigned __int16 v60; // dx
  __int64 i; // rbp
  int v62; // [rsp+4h] [rbp-144h]
  _BOOL4 v63; // [rsp+8h] [rbp-140h]
  _BOOL4 v64; // [rsp+8h] [rbp-140h]
  int v65; // [rsp+Ch] [rbp-13Ch]
  _BOOL4 v66; // [rsp+10h] [rbp-138h]
  unsigned __int8 v67; // [rsp+10h] [rbp-138h]
  int *v68; // [rsp+10h] [rbp-138h]
  unsigned __int64 v70; // [rsp+38h] [rbp-110h]
  char v72; // [rsp+50h] [rbp-F8h]
  unsigned int v73; // [rsp+54h] [rbp-F4h]
  unsigned __int8 v74; // [rsp+58h] [rbp-F0h]
  char v75; // [rsp+6Bh] [rbp-DDh]
  unsigned __int16 v76; // [rsp+78h] [rbp-D0h] BYREF
  unsigned __int16 v77; // [rsp+7Ah] [rbp-CEh] BYREF
  unsigned __int16 v78; // [rsp+7Ch] [rbp-CCh] BYREF
  unsigned __int16 v79; // [rsp+7Eh] [rbp-CAh] BYREF
  __int128 v80[8]; // [rsp+80h] [rbp-C8h] BYREF
  int v81; // [rsp+100h] [rbp-48h] BYREF
  unsigned __int64 v82; // [rsp+108h] [rbp-40h]

  v6 = a1;
  v82 = __readfsqword(0x28u);
  v70 = a4 * (unsigned __int64)a3;
  is_greyscale_type = lodepng_is_greyscale_type(a5);
  have_alpha = lodepng_can_have_alpha((__int64)a5);
  bpp = lodepng_get_bpp(a5);
  v10 = a1[262];
  v11 = bpp;
  if ( v10 == 1 && bpp == 1 )
  {
    v12 = 1;
  }
  else
  {
    v12 = 0;
    v13 = 257;
    if ( bpp > 8 )
      goto LABEL_4;
  }
  v13 = v6[5] + (1 << bpp);
  if ( v13 > 0x101 )
    v13 = 257;
LABEL_4:
  v14 = v6[266];
  v81 = -1;
  *((_QWORD *)v6 + 132) += v70;
  v15 = *v6;
  v16 = v6[4];
  memset(v80, 0, sizeof(v80));
  if ( v10 == 16 )
  {
    v17 = 1;
    v65 = v12 | (v11 <= 0x10);
  }
  else
  {
    v17 = v6[5];
    v65 = v12 | (v10 >= v11);
    if ( v17 < v13 && v14 )
    {
      if ( v17 )
      {
        v18 = v16;
        v63 = have_alpha;
        v19 = v6;
        v20 = 0LL;
        do
        {
          if ( (unsigned int)color_tree_add(
                               (__int64)v80,
                               v19[v20 + 6],
                               BYTE1(v19[v20 + 6]),
                               BYTE2(v19[v20 + 6]),
                               HIBYTE(v19[v20 + 6]),
                               v20) )
          {
LABEL_11:
            v21 = 83;
            goto LABEL_42;
          }
          ++v20;
        }
        while ( v20 < (unsigned int)v19[5] );
        v6 = v19;
        v16 = v18;
        have_alpha = v63;
        v17 = 0;
      }
    }
    else
    {
      v17 = 1;
    }
  }
  v62 = !have_alpha || v16 != 0;
  v64 = (is_greyscale_type | v15) != 0;
  if ( a5[1] == 16 )
  {
    v76 = 0;
    v77 = 0;
    v78 = 0;
    v79 = 0;
    if ( !v70 )
      goto LABEL_40;
    v68 = v6;
    v49 = 0LL;
    getPixelColorRGBA16(&v76, &v77, &v78, &v79, a2, 0LL, a5);
    while ( HIBYTE(v76) == (unsigned __int8)v76
         && HIBYTE(v77) == (unsigned __int8)v77
         && HIBYTE(v78) == (unsigned __int8)v78
         && HIBYTE(v79) == (unsigned __int8)v79 )
    {
      if ( v70 == ++v49 )
      {
        LOBYTE(v76) = 0;
        v6 = v68;
        LOBYTE(v77) = 0;
        LOBYTE(v78) = 0;
        LOBYTE(v79) = 0;
        goto LABEL_19;
      }
      getPixelColorRGBA16(&v76, &v77, &v78, v50, a2, v49, a5);
    }
    v76 = 0;
    v51 = (is_greyscale_type | v15) != 0;
    v77 = 0;
    v52 = v62;
    v53 = &v79;
    v78 = 0;
    v68[262] = 16;
    v79 = 0;
    v54 = 0LL;
    while ( 1 )
    {
      getPixelColorRGBA16(&v76, &v77, &v78, v53, a2, v54, a5);
      if ( v51 )
      {
        if ( v52 )
          goto LABEL_111;
        v55 = v76;
        goto LABEL_122;
      }
      v55 = v76;
      if ( v76 != v77 || v76 != v78 )
        break;
      if ( v52 )
      {
        if ( v70 == ++v54 )
          goto LABEL_111;
      }
      else
      {
LABEL_122:
        if ( *((_WORD *)v68 + 4) == v55 && *((_WORD *)v68 + 5) == v77 )
        {
          v58 = *((_WORD *)v68 + 6) == v78;
          if ( v79 != 0xFFFF )
            goto LABEL_124;
          if ( v68[1] && *((_WORD *)v68 + 6) == v78 )
            goto LABEL_134;
LABEL_142:
          ++v54;
          v52 = 0;
          if ( v70 == v54 )
            goto LABEL_111;
        }
        else
        {
          v58 = 0;
          if ( v79 == 0xFFFF )
            goto LABEL_142;
LABEL_124:
          if ( v79 || (v59 = v68[1]) != 0 && !v58 )
          {
LABEL_134:
            v68[4] = 1;
            v68[1] = 0;
            if ( v51 )
              goto LABEL_41;
            ++v54;
            v52 = 1;
            if ( v70 == v54 )
            {
LABEL_111:
              if ( v68[1] && !v68[4] )
              {
                v56 = 0LL;
                v57 = &v79;
                do
                {
                  getPixelColorRGBA16(&v76, &v77, &v78, v57, a2, v56, a5);
                  if ( v79 && *((_WORD *)v68 + 4) == v76 && *((_WORD *)v68 + 5) == v77 && *((_WORD *)v68 + 6) == v78 )
                  {
                    v68[4] = 1;
                    v68[1] = 0;
                  }
                  ++v56;
                }
                while ( v70 != v56 );
              }
              goto LABEL_41;
            }
          }
          else
          {
            v52 = v68[4] | v59;
            if ( v52 )
              goto LABEL_142;
            *((_WORD *)v68 + 4) = v55;
            v60 = v77;
            ++v54;
            v68[1] = 1;
            *((_WORD *)v68 + 5) = v60;
            *((_WORD *)v68 + 6) = v78;
            if ( v70 == v54 )
              goto LABEL_111;
          }
        }
      }
    }
    *v68 = 1;
    if ( v52 )
      goto LABEL_111;
    v51 = 1;
    goto LABEL_122;
  }
  LOBYTE(v76) = 0;
  LOBYTE(v77) = 0;
  LOBYTE(v78) = 0;
  LOBYTE(v79) = 0;
  if ( !v70 )
    goto LABEL_40;
LABEL_19:
  v72 = 0;
  v22 = 0;
  v23 = 0;
  v24 = 0LL;
  v25 = v17;
  v26 = 0;
  v73 = v11;
  while ( 1 )
  {
    v66 = v25;
    getPixelColorRGBA8(&v76, &v77, &v78, &v79, a2, v24, (int *)a5);
    v27 = v23;
    v28 = v26;
    v23 = v76;
    v29 = v22;
    v26 = v77;
    v22 = v78;
    v30 = v79;
    v25 = v66;
    if ( v24 && v27 == (_BYTE)v76 && v28 == (_BYTE)v77 && v29 == (_BYTE)v78 && v72 == (_BYTE)v79 )
      goto LABEL_37;
    v31 = v6[262];
    if ( v65 )
    {
      v32 = v31 >= v73;
      v65 = v31 >= v73;
      if ( v64 )
        goto LABEL_27;
      if ( (_BYTE)v76 == (_BYTE)v77 )
        goto LABEL_82;
      goto LABEL_49;
    }
    if ( v31 > 7 )
    {
      v32 = v31 >= v73;
      v65 = v31 >= v73;
      if ( v64 )
        goto LABEL_27;
      if ( (_BYTE)v76 != (_BYTE)v77 )
        goto LABEL_26;
LABEL_59:
      if ( v23 == v22 )
      {
        if ( !v62 )
          goto LABEL_61;
        goto LABEL_84;
      }
LABEL_26:
      *v6 = 1;
      goto LABEL_27;
    }
    if ( (unsigned __int8)(v76 - 1) > 0xFDu )
    {
      v48 = 1;
      if ( v31 )
        goto LABEL_87;
      goto LABEL_91;
    }
    if ( (unsigned __int8)(-15 * v76) <= 0xFu )
    {
      v48 = (unsigned __int8)(-3 * v76) < 4u ? 2 : 4;
      if ( v31 < v48 )
      {
LABEL_91:
        v6[262] = v48;
        v32 = v48 >= v73;
        v65 = v48 >= v73;
        if ( !v64 )
        {
          if ( v23 != v26 || v23 != v22 )
          {
LABEL_89:
            *v6 = 1;
LABEL_50:
            v6[262] = 8;
            if ( !v62 )
            {
LABEL_28:
              v33 = v23;
              v64 = 1;
              if ( v23 == *((unsigned __int16 *)v6 + 4) )
                goto LABEL_62;
              goto LABEL_29;
            }
            goto LABEL_51;
          }
LABEL_83:
          if ( !v62 )
          {
LABEL_61:
            v33 = v23;
            v64 = 0;
            if ( v23 == *((unsigned __int16 *)v6 + 4) )
            {
LABEL_62:
              v36 = v26;
              if ( v26 == *((unsigned __int16 *)v6 + 5) )
              {
                v43 = *((unsigned __int16 *)v6 + 6);
                v67 = v22;
                if ( v30 == 0xFF )
                {
                  if ( !v6[1] )
                    goto LABEL_96;
                  if ( v22 != v43 )
                    goto LABEL_80;
                  v6[4] = 1;
                  v6[1] = 0;
                  if ( (unsigned int)v6[262] <= 7 )
                  {
                    v6[262] = 8;
                    if ( v25 )
                      goto LABEL_79;
                  }
                  else if ( v25 )
                  {
                    goto LABEL_79;
                  }
                }
                else
                {
                  v34 = v22 == v43;
                  if ( v30 )
                    goto LABEL_65;
LABEL_31:
                  v35 = v6[1];
                  if ( !v35 || v34 )
                  {
                    v62 = v6[4] | v35;
                    if ( !v62 )
                    {
                      v6[1] = 1;
                      *((_WORD *)v6 + 4) = v23;
                      *((_WORD *)v6 + 5) = v26;
                      *((_WORD *)v6 + 6) = v22;
                      if ( v25 )
                      {
                        v72 = 0;
                        goto LABEL_37;
                      }
LABEL_35:
                      v62 = 0;
                      v36 = v26;
                      v67 = v22;
                      goto LABEL_36;
                    }
                    goto LABEL_80;
                  }
LABEL_65:
                  v6[4] = 1;
                  v6[1] = 0;
                  if ( (unsigned int)v6[262] <= 7 )
                    v6[262] = 8;
                  if ( v25 )
                    goto LABEL_79;
                  v36 = v26;
                  v67 = v22;
                }
                v62 = 1;
                goto LABEL_36;
              }
            }
LABEL_29:
            v34 = 0;
            if ( v30 == 0xFF )
            {
              if ( !v6[1] )
              {
LABEL_96:
                if ( v25 )
                {
                  v72 = -1;
                  v62 = 0;
                  goto LABEL_37;
                }
                goto LABEL_35;
              }
LABEL_80:
              if ( v25 )
              {
                v72 = v30;
                v62 = 0;
                goto LABEL_37;
              }
              goto LABEL_35;
            }
            if ( !v30 )
              goto LABEL_31;
            goto LABEL_65;
          }
LABEL_84:
          if ( v66 )
          {
            v72 = v30;
            v62 = v66;
            v64 = 0;
            goto LABEL_37;
          }
          v64 = 0;
          v33 = v23;
          v36 = v26;
          v67 = v22;
          goto LABEL_36;
        }
        goto LABEL_27;
      }
LABEL_87:
      v32 = v31 >= v73;
      v65 = v31 >= v73;
      if ( v64 )
        goto LABEL_27;
      if ( (_BYTE)v76 != (_BYTE)v77 )
        goto LABEL_89;
LABEL_82:
      if ( (_BYTE)v76 == (_BYTE)v78 )
        goto LABEL_83;
LABEL_49:
      *v6 = 1;
      if ( v31 <= 7 )
        goto LABEL_50;
      goto LABEL_27;
    }
    v6[262] = 8;
    v32 = v73 <= 8;
    v65 = v73 <= 8;
    if ( !v64 )
    {
      if ( v23 != v26 )
        goto LABEL_26;
      goto LABEL_59;
    }
LABEL_27:
    if ( !v62 )
      goto LABEL_28;
LABEL_51:
    if ( v66 )
    {
      v64 = v66;
      goto LABEL_53;
    }
    v33 = v23;
    v36 = v26;
    v64 = v62;
    v67 = v22;
LABEL_36:
    v75 = v32;
    v74 = v36;
    v72 = v30;
    v37 = (int)color_tree_get((__int64)v80, v33, v36, v67, v30) < 0;
    v25 = 0;
    if ( v37 )
      break;
LABEL_37:
    if ( v70 == ++v24 )
      goto LABEL_38;
  }
  if ( (unsigned int)color_tree_add((__int64)v80, v38, v74, v67, v30, v6[5]) )
    goto LABEL_11;
  v44 = v6[5];
  v32 = v75;
  if ( v44 <= 0xFF )
  {
    v45 = v44;
    LOBYTE(v6[v45 + 6]) = v23;
    v46 = 4 * v44;
    *((_BYTE *)v6 + (unsigned int)(v45 * 4 + 1) + 24) = v26;
    *((_BYTE *)v6 + (unsigned int)(v46 + 2) + 24) = v22;
    *((_BYTE *)v6 + (unsigned int)(v46 + 3) + 24) = v30;
    v44 = v6[5];
  }
  v47 = v44 + 1;
  v6[5] = v47;
  v25 = v47 >= v13;
  if ( (v25 & v62) == 0 )
  {
    v72 = v30;
    goto LABEL_37;
  }
LABEL_79:
  v32 &= v64;
LABEL_53:
  if ( !v32 )
  {
    v72 = v30;
    v25 = 1;
    v62 = 1;
    goto LABEL_37;
  }
LABEL_38:
  if ( v6[1] && !v6[4] )
  {
    for ( i = 0LL; i != v70; ++i )
    {
      getPixelColorRGBA8(&v76, &v77, &v78, &v79, a2, i, (int *)a5);
      if ( (_BYTE)v79 )
      {
        if ( (unsigned __int8)v76 == *((unsigned __int16 *)v6 + 4)
          && (unsigned __int8)v77 == *((unsigned __int16 *)v6 + 5)
          && (unsigned __int8)v78 == *((unsigned __int16 *)v6 + 6) )
        {
          v6[4] = 1;
          v6[1] = 0;
          if ( (unsigned int)v6[262] <= 7 )
            v6[262] = 8;
        }
      }
    }
  }
LABEL_40:
  v39 = _mm_cvtsi32_si128(v6[2]);
  *((_WORD *)v6 + 6) *= 257;
  v6[2] = _mm_cvtsi128_si32(_mm_add_epi16(_mm_slli_epi16(v39, 8u), v39));
LABEL_41:
  v21 = 0;
LABEL_42:
  v40 = (void ***)v80;
  do
  {
    v41 = *v40;
    if ( *v40 )
    {
      color_tree_cleanup(*v40);
      free(v41);
    }
    ++v40;
  }
  while ( v40 != (void ***)&v81 );
  return v21;
}


// --- Function: _Z15lodepng_inspectPjS_P12LodePNGStatePKhm ---
__int64 __fastcall lodepng_inspect(_DWORD *a1, _DWORD *a2, __int64 a3, _BYTE *a4, unsigned __int64 a5)
{
  _BYTE *v6; // rcx
  const unsigned __int8 *v7; // rdi
  __int64 result; // rax
  unsigned int v9; // eax
  unsigned int v10; // er9
  unsigned __int64 v11; // rsi
  unsigned int v12; // edi
  __int64 v13; // rcx
  int v14; // er8
  unsigned int v15; // er10
  int v16; // er11
  _DWORD *v17; // rdx
  int v18; // eax
  unsigned __int8 *v19; // [rsp+0h] [rbp-30h]
  unsigned __int8 *v20; // [rsp+0h] [rbp-30h]
  unsigned __int32 v21; // [rsp+0h] [rbp-30h]
  _BYTE *v23; // [rsp+8h] [rbp-28h]
  _DWORD *v25; // [rsp+10h] [rbp-20h]

  if ( a5 && a4 )
  {
    if ( a5 <= 0x20 )
    {
      *(_DWORD *)(a3 + 632) = 27;
      return 27LL;
    }
    else
    {
      v19 = (unsigned __int8 *)(a3 + 208);
      lodepng_info_cleanup(a3 + 208);
      lodepng_info_init((__int64)v19);
      v6 = a4;
      if ( *a4 == 0x89
        && a4[1] == 80
        && a4[2] == 78
        && a4[3] == 71
        && a4[4] == 13
        && a4[5] == 10
        && a4[6] == 26
        && a4[7] == 10 )
      {
        v7 = a4 + 8;
        v25 = (_DWORD *)a3;
        v20 = v6 + 8;
        v23 = v6;
        if ( (unsigned int)lodepng_chunk_length(v7) == 13 )
        {
          if ( lodepng_chunk_type_equals(v20, "IHDR") )
          {
            v9 = *((_DWORD *)v23 + 4);
            v10 = *((_DWORD *)v23 + 5);
            if ( a1 )
              *a1 = _byteswap_ulong(v9);
            if ( a2 )
              *a2 = _byteswap_ulong(v10);
            v11 = (unsigned __int8)v23[24];
            v25[57] = v11;
            v12 = (unsigned __int8)v23[25];
            v25[56] = v12;
            v25[52] = (unsigned __int8)v23[26];
            v25[53] = (unsigned __int8)v23[27];
            v25[54] = (unsigned __int8)v23[28];
            if ( v9 && v10 )
            {
              result = checkColorValidity(v12, v11);
              v17 = v25;
              v25[158] = result;
              if ( !(_DWORD)result )
              {
                if ( v14 )
                {
                  v25[158] = 32;
                  return 32LL;
                }
                else if ( v16 )
                {
                  v25[158] = 33;
                  return 33LL;
                }
                else if ( v15 > 1 )
                {
                  v25[158] = 34;
                  return 34LL;
                }
                else
                {
                  if ( v25[10] )
                    return (unsigned int)v17[158];
                  v21 = _byteswap_ulong(*(_DWORD *)(v13 + 29));
                  v18 = lodepng_crc32((const unsigned __int8 *)(v13 + 12), 0x11uLL);
                  v17 = v25;
                  if ( v18 == v21 )
                  {
                    return (unsigned int)v17[158];
                  }
                  else
                  {
                    v25[158] = 57;
                    return 57LL;
                  }
                }
              }
            }
            else
            {
              v25[158] = 93;
              return 93LL;
            }
          }
          else
          {
            v25[158] = 29;
            return 29LL;
          }
        }
        else
        {
          v25[158] = 94;
          return 94LL;
        }
      }
      else
      {
        *(_DWORD *)(a3 + 632) = 28;
        return 28LL;
      }
    }
  }
  else
  {
    *(_DWORD *)(a3 + 632) = 48;
    return 48LL;
  }
  return result;
}


// --- Function: _Z21lodepng_inspect_chunkP12LodePNGStatemPKhm ---
__int64 __fastcall lodepng_inspect_chunk(const __m128i *a1, __int64 a2, __int64 a3, unsigned __int64 a4)
{
  const unsigned __int8 *v4; // rbx
  unsigned int v6; // er12
  __int64 result; // rax
  unsigned __int8 *v8; // r13

  if ( a4 < a2 + 4 )
    return 30LL;
  v4 = (const unsigned __int8 *)(a3 + a2);
  v6 = lodepng_chunk_length((const unsigned __int8 *)(a3 + a2));
  result = 63LL;
  if ( (v6 & 0x80000000) != 0 )
    return result;
  v8 = (unsigned __int8 *)lodepng_chunk_data_const(v4);
  if ( a4 - a2 < v6 + 12 )
    return 30LL;
  if ( lodepng_chunk_type_equals(v4, "PLTE") )
  {
    result = readChunk_PLTE((__int64)a1[14].m128i_i64, v8, v6);
    if ( (_DWORD)result )
      return result;
    goto LABEL_8;
  }
  if ( lodepng_chunk_type_equals(v4, "tRNS") )
  {
    result = readChunk_tRNS((unsigned int *)&a1[14], v8, v6);
    goto LABEL_7;
  }
  if ( lodepng_chunk_type_equals(v4, "bKGD") )
  {
    result = readChunk_bKGD((__int64)a1[13].m128i_i64, v8, v6);
    goto LABEL_7;
  }
  if ( lodepng_chunk_type_equals(v4, "tEXt") )
  {
    result = readChunk_tEXt((__int64)a1[13].m128i_i64, v8, v6);
    goto LABEL_7;
  }
  if ( lodepng_chunk_type_equals(v4, "zTXt") )
  {
    result = readChunk_zTXt((__int64)a1[13].m128i_i64, a1, v8, v6);
    goto LABEL_7;
  }
  if ( lodepng_chunk_type_equals(v4, "iTXt") )
  {
    result = readChunk_iTXt((__int64)a1[13].m128i_i64, a1, v8, v6);
    goto LABEL_7;
  }
  if ( lodepng_chunk_type_equals(v4, "tIME") )
  {
    result = 73LL;
    if ( v6 != 7 )
      return result;
    a1[22].m128i_i32[3] = 1;
    a1[23].m128i_i32[0] = v8[1] + (*v8 << 8);
    a1[23].m128i_i32[1] = v8[2];
    a1[23].m128i_i32[2] = v8[3];
    a1[23].m128i_i32[3] = v8[4];
    a1[24].m128i_i32[0] = v8[5];
    a1[24].m128i_i32[1] = v8[6];
    goto LABEL_8;
  }
  if ( lodepng_chunk_type_equals(v4, "pHYs") )
  {
    result = 74LL;
    if ( v6 != 9 )
      return result;
    readChunk_pHYs((const __m128i *)a1[13].m128i_i32, v8);
LABEL_8:
    if ( !a1[2].m128i_i32[2] )
      return lodepng_chunk_check_crc(v4) ? 0x39 : 0;
    return 0LL;
  }
  if ( lodepng_chunk_type_equals(v4, "gAMA") )
  {
    if ( v6 != 4 )
      return 96LL;
    a1[25].m128i_i32[2] = 1;
    a1[25].m128i_i32[3] = v8[3] + ((v8[2] + ((v8[1] + (*v8 << 8)) << 8)) << 8);
    goto LABEL_8;
  }
  if ( lodepng_chunk_type_equals(v4, "cHRM") )
  {
    if ( v6 != 32 )
      return 97LL;
    readChunk_cHRM((const __m128i *)a1[13].m128i_i32, v8);
    goto LABEL_8;
  }
  if ( lodepng_chunk_type_equals(v4, "sRGB") )
  {
    if ( v6 != 1 )
      return 98LL;
    a1[28].m128i_i32[1] = 1;
    a1[28].m128i_i32[2] = *v8;
    goto LABEL_8;
  }
  if ( lodepng_chunk_type_equals(v4, "iCCP") )
  {
    result = readChunk_iCCP((__int64)a1[13].m128i_i64, a1, v8, v6);
  }
  else
  {
    if ( lodepng_chunk_type_equals(v4, "cICP") )
    {
      if ( v6 != 4 )
        return 117LL;
      a1[30].m128i_i32[1] = 1;
      a1[30].m128i_i32[2] = *v8;
      a1[30].m128i_i32[3] = v8[1];
      a1[31].m128i_i32[0] = v8[2];
      a1[31].m128i_i32[1] = v8[3];
      goto LABEL_8;
    }
    if ( lodepng_chunk_type_equals(v4, "mDCV") )
    {
      if ( v6 != 24 )
        return 119LL;
      readChunk_mDCV((const __m128i *)a1[13].m128i_i32, v8);
      goto LABEL_8;
    }
    if ( lodepng_chunk_type_equals(v4, "cLLI") )
    {
      if ( v6 != 8 )
        return 120LL;
      readChunk_cLLI((const __m128i *)a1[13].m128i_i32, v8);
      goto LABEL_8;
    }
    if ( lodepng_chunk_type_equals(v4, "eXIf") )
    {
      result = lodepng_set_exif((__int64)a1[13].m128i_i64, v8, v6);
    }
    else
    {
      if ( !lodepng_chunk_type_equals(v4, "sBIT") )
        return 0LL;
      result = readChunk_sBIT((unsigned int *)&a1[13], v8, v6);
    }
  }
LABEL_7:
  if ( !(_DWORD)result )
    goto LABEL_8;
  return result;
}


// --- Function: _Z14lodepng_decodePPhPjS1_P12LodePNGStatePKhm ---
__int64 __fastcall lodepng_decode(
        unsigned __int8 **a1,
        unsigned int *a2,
        unsigned int *a3,
        const __m128i *a4,
        _BYTE *a5,
        unsigned __int64 a6,
        __m128i a7,
        double a8,
        __m128i a9,
        __m128i a10)
{
  __int64 v10; // r13
  __int64 v11; // r14
  unsigned int *v15; // r15
  unsigned int v16; // eax
  unsigned int v17; // er8
  unsigned __int64 v19; // rbx
  unsigned int v20; // er13
  unsigned int bpp; // er14
  __int64 v22; // rsi
  unsigned __int64 v23; // r14
  const unsigned __int8 *v24; // rbx
  __int32 Chunk_PLTE; // eax
  unsigned __int64 v26; // rax
  int v27; // eax
  unsigned int v28; // er15
  size_t v29; // r13
  __int32 Chunk_bKGD; // eax
  unsigned int v31; // eax
  __int64 v32; // rbx
  __int32 v33; // eax
  unsigned int v34; // eax
  __m128i *v35; // rbx
  unsigned __int64 v36; // rax
  unsigned __int8 *v37; // rax
  int v38; // eax
  __int32 Chunk_tRNS; // eax
  unsigned __int64 raw_size; // rbx
  unsigned __int8 *v41; // rdi
  __int32 Chunk_tEXt; // eax
  __int64 v43; // rsi
  unsigned int v44; // ecx
  unsigned int v45; // eax
  __int64 v46; // r9
  unsigned int v47; // er8
  __int64 v48; // r11
  __int64 v49; // r10
  unsigned int v50; // er8
  __int64 v51; // r10
  __int64 v52; // rdx
  __int32 Chunk_zTXt; // eax
  __int32 Chunk_iTXt; // eax
  __int32 v55; // eax
  __int32 Chunk_iCCP; // eax
  __int32 v57; // eax
  __int32 v58; // er11
  __int32 v59; // eax
  bool v60; // al
  __int64 v61; // rdx
  __int32 v62; // eax
  __int32 Chunk_sBIT; // eax
  unsigned __int8 *sizea; // [rsp+8h] [rbp-A0h]
  unsigned int *v66; // [rsp+10h] [rbp-98h]
  unsigned __int64 v67; // [rsp+18h] [rbp-90h]
  __m128i *v68; // [rsp+20h] [rbp-88h]
  unsigned __int8 *ptr; // [rsp+30h] [rbp-78h]
  int v72; // [rsp+44h] [rbp-64h]
  unsigned int *v73; // [rsp+48h] [rbp-60h]
  unsigned __int8 *v74; // [rsp+58h] [rbp-50h] BYREF
  unsigned __int64 v75; // [rsp+60h] [rbp-48h] BYREF
  unsigned __int64 v76; // [rsp+68h] [rbp-40h]
  __int64 v77; // [rsp+90h] [rbp-18h]
  __int64 v78; // [rsp+98h] [rbp-10h]

  v15 = a2;
  v76 = __readfsqword(0x28u);
  *a1 = 0LL;
  *a3 = 0;
  *a2 = 0;
  v74 = 0LL;
  v75 = 0LL;
  v16 = lodepng_inspect(a2, a3, (__int64)a4, a5, a6);
  a4[39].m128i_i32[2] = v16;
  v17 = v16;
  if ( v16 )
    goto LABEL_2;
  v77 = v10;
  v19 = *a3;
  v68 = (__m128i *)&a4[10].m128i_i8[8];
  v20 = *a2;
  v78 = v11;
  v66 = (unsigned int *)&a4[14];
  bpp = lodepng_get_bpp((unsigned int *)&a4[14]);
  if ( (unsigned int)lodepng_get_bpp(&a4[10].m128i_u32[2]) >= bpp )
    v22 = (unsigned int)lodepng_get_bpp((unsigned int *)v68);
  else
    v22 = (unsigned int)lodepng_get_bpp(v66);
  if ( (v19 * v20) >> 61 || !is_mul_ok(((v22 * (unsigned __int64)(v20 & 7) + 7) >> 3) + v22 * (v20 >> 3) + 5, v19) )
  {
    a4[39].m128i_i32[2] = 92;
    v10 = v77;
    v17 = 92;
    v11 = v78;
    goto LABEL_2;
  }
  ptr = (unsigned __int8 *)malloc(a6);
  if ( !ptr )
  {
    a4[39].m128i_i32[2] = 83;
    v10 = v77;
    v17 = 83;
    v11 = v78;
    goto LABEL_2;
  }
  if ( a4[39].m128i_i32[2] )
    goto LABEL_40;
  v73 = v15;
  v23 = a6;
  v24 = a5 + 33;
  v67 = 0LL;
  v72 = 1;
  while ( 1 )
  {
    if ( v23 < v24 - a5 + 12 )
    {
LABEL_78:
      v15 = v73;
      if ( !a4[3].m128i_i32[0] )
      {
        a4[39].m128i_i32[2] = 30;
        goto LABEL_40;
      }
      goto LABEL_33;
    }
    v27 = lodepng_chunk_length(v24);
    v28 = v27;
    if ( v27 < 0 )
    {
      v15 = v73;
      if ( !a4[3].m128i_i32[0] )
      {
        a4[39].m128i_i32[2] = 63;
        goto LABEL_40;
      }
      goto LABEL_33;
    }
    v29 = (unsigned int)v27;
    if ( v23 < (unsigned __int64)(unsigned int)v27 + v24 - a5 + 12 )
    {
      a4[39].m128i_i32[2] = 64;
      v15 = v73;
      goto LABEL_40;
    }
    sizea = (unsigned __int8 *)lodepng_chunk_data_const(v24);
    if ( lodepng_chunk_type_equals(v24, "IDAT") )
    {
      if ( __CFADD__(v29, v67) || v23 < v29 + v67 )
      {
        a4[39].m128i_i32[2] = 95;
        v15 = v73;
        goto LABEL_40;
      }
      if ( v29 )
        memcpy(&ptr[v67], sizea, v29);
      if ( !a4[2].m128i_i32[2] && lodepng_chunk_check_crc(v24) )
      {
LABEL_56:
        v15 = v73;
LABEL_57:
        a4[39].m128i_i32[2] = 57;
        goto LABEL_40;
      }
      v67 += v29;
      v72 = 3;
      goto LABEL_16;
    }
    if ( lodepng_chunk_type_equals(v24, "IEND") )
      break;
    if ( lodepng_chunk_type_equals(v24, "PLTE") )
    {
      Chunk_PLTE = readChunk_PLTE((__int64)v66, sizea, v29);
      a4[39].m128i_i32[2] = Chunk_PLTE;
      if ( Chunk_PLTE )
        goto LABEL_70;
      v72 = 2;
      goto LABEL_15;
    }
    if ( lodepng_chunk_type_equals(v24, "tRNS") )
    {
      Chunk_tRNS = readChunk_tRNS(v66, sizea, v29);
      a4[39].m128i_i32[2] = Chunk_tRNS;
      if ( Chunk_tRNS )
        goto LABEL_70;
      if ( !a4[2].m128i_i32[2] )
        goto LABEL_55;
    }
    else
    {
      if ( lodepng_chunk_type_equals(v24, "bKGD") )
      {
        Chunk_bKGD = readChunk_bKGD((__int64)a4[13].m128i_i64, sizea, v29);
        a4[39].m128i_i32[2] = Chunk_bKGD;
        if ( Chunk_bKGD )
          goto LABEL_70;
        goto LABEL_15;
      }
      if ( lodepng_chunk_type_equals(v24, "tEXt") )
      {
        if ( a4[3].m128i_i32[2] )
        {
          Chunk_tEXt = readChunk_tEXt((__int64)a4[13].m128i_i64, sizea, v29);
          a4[39].m128i_i32[2] = Chunk_tEXt;
          if ( Chunk_tEXt )
            goto LABEL_70;
        }
        goto LABEL_15;
      }
      if ( lodepng_chunk_type_equals(v24, "zTXt") )
      {
        if ( a4[3].m128i_i32[2] )
        {
          Chunk_zTXt = readChunk_zTXt((__int64)a4[13].m128i_i64, a4, sizea, v29);
          a4[39].m128i_i32[2] = Chunk_zTXt;
          if ( Chunk_zTXt )
            goto LABEL_70;
        }
        goto LABEL_15;
      }
      if ( lodepng_chunk_type_equals(v24, "iTXt") )
      {
        if ( a4[3].m128i_i32[2] )
        {
          Chunk_iTXt = readChunk_iTXt((__int64)a4[13].m128i_i64, a4, sizea, v29);
          a4[39].m128i_i32[2] = Chunk_iTXt;
          if ( Chunk_iTXt )
            goto LABEL_70;
        }
LABEL_15:
        if ( !a4[2].m128i_i32[2] )
          goto LABEL_55;
        goto LABEL_16;
      }
      if ( lodepng_chunk_type_equals(v24, "tIME") )
      {
        if ( v28 != 7 )
        {
          a4[39].m128i_i32[2] = 73;
          v15 = v73;
          goto LABEL_40;
        }
        a4[22].m128i_i32[3] = 1;
        a4[23].m128i_i32[0] = sizea[1] + (*sizea << 8);
        a4[23].m128i_i32[1] = sizea[2];
        a4[23].m128i_i32[2] = sizea[3];
        a4[23].m128i_i32[3] = sizea[4];
        a4[24].m128i_i32[0] = sizea[5];
        v55 = sizea[6];
        a4[39].m128i_i32[2] = 0;
        a4[24].m128i_i32[1] = v55;
        if ( !a4[2].m128i_i32[2] )
          goto LABEL_55;
      }
      else if ( lodepng_chunk_type_equals(v24, "pHYs") )
      {
        if ( v28 != 9 )
        {
          a4[39].m128i_i32[2] = 74;
          v15 = v73;
          goto LABEL_40;
        }
        readChunk_pHYs((const __m128i *)a4[13].m128i_i32, sizea);
        a4[39].m128i_i32[2] = 0;
        if ( !a4[2].m128i_i32[2] )
          goto LABEL_55;
      }
      else if ( lodepng_chunk_type_equals(v24, "gAMA") )
      {
        if ( v28 != 4 )
        {
          a4[39].m128i_i32[2] = 96;
          v15 = v73;
          goto LABEL_40;
        }
        a4[25].m128i_i32[2] = 1;
        a4[25].m128i_i32[3] = sizea[3] + ((sizea[2] + ((sizea[1] + (*sizea << 8)) << 8)) << 8);
        a4[39].m128i_i32[2] = 0;
        if ( !a4[2].m128i_i32[2] )
          goto LABEL_55;
      }
      else if ( lodepng_chunk_type_equals(v24, "cHRM") )
      {
        if ( v28 != 32 )
        {
          a4[39].m128i_i32[2] = 97;
          v15 = v73;
          goto LABEL_40;
        }
        readChunk_cHRM((const __m128i *)a4[13].m128i_i32, sizea);
        a4[39].m128i_i32[2] = 0;
        if ( !a4[2].m128i_i32[2] )
          goto LABEL_55;
      }
      else if ( lodepng_chunk_type_equals(v24, "sRGB") )
      {
        if ( v28 != 1 )
        {
          a4[39].m128i_i32[2] = 98;
          v15 = v73;
          goto LABEL_40;
        }
        a4[28].m128i_i32[1] = 1;
        a4[28].m128i_i32[2] = *sizea;
        a4[39].m128i_i32[2] = 0;
        if ( !a4[2].m128i_i32[2] )
          goto LABEL_55;
      }
      else
      {
        if ( lodepng_chunk_type_equals(v24, "iCCP") )
        {
          Chunk_iCCP = readChunk_iCCP((__int64)a4[13].m128i_i64, a4, sizea, v29);
          a4[39].m128i_i32[2] = Chunk_iCCP;
          if ( Chunk_iCCP )
            goto LABEL_70;
          goto LABEL_15;
        }
        if ( lodepng_chunk_type_equals(v24, "cICP") )
        {
          if ( v28 != 4 )
          {
            a4[39].m128i_i32[2] = 117;
            v15 = v73;
            goto LABEL_40;
          }
          a4[30].m128i_i32[1] = 1;
          a4[30].m128i_i32[2] = *sizea;
          a4[30].m128i_i32[3] = sizea[1];
          a4[31].m128i_i32[0] = sizea[2];
          v57 = sizea[3];
          a4[39].m128i_i32[2] = 0;
          a4[31].m128i_i32[1] = v57;
          if ( !a4[2].m128i_i32[2] )
            goto LABEL_55;
        }
        else if ( lodepng_chunk_type_equals(v24, "mDCV") )
        {
          if ( v28 != 24 )
          {
            a4[39].m128i_i32[2] = 119;
            v15 = v73;
            goto LABEL_40;
          }
          readChunk_mDCV((const __m128i *)a4[13].m128i_i32, sizea);
          a4[39].m128i_i32[2] = 0;
          if ( !a4[2].m128i_i32[2] )
            goto LABEL_55;
        }
        else
        {
          if ( !lodepng_chunk_type_equals(v24, "cLLI") )
          {
            if ( lodepng_chunk_type_equals(v24, "eXIf") )
            {
              v59 = lodepng_set_exif((__int64)a4[13].m128i_i64, sizea, v28);
              a4[39].m128i_i32[2] = v59;
              if ( v59 )
                goto LABEL_70;
            }
            else
            {
              v60 = lodepng_chunk_type_equals(v24, "sBIT");
              v61 = 0LL;
              if ( !v60 )
              {
                do
                {
                  if ( (unsigned __int8)((v24[v61 + 4] & 0xDF) - 65) > 0x19u )
                  {
                    a4[39].m128i_i32[2] = 121;
                    v15 = v73;
                    goto LABEL_40;
                  }
                  ++v61;
                }
                while ( v61 != 4 );
                if ( (v24[6] & 0x20) != 0 )
                {
                  a4[39].m128i_i32[2] = 122;
                  v15 = v73;
                  goto LABEL_40;
                }
                if ( !a4[2].m128i_i32[3] && !lodepng_chunk_ancillary(v24) )
                {
                  a4[39].m128i_i32[2] = 69;
                  v15 = v73;
                  goto LABEL_40;
                }
                if ( a4[3].m128i_i32[3] )
                {
                  v62 = lodepng_chunk_append(
                          (unsigned __int8 **)&a4[-1] + (unsigned int)(v72 + 75) - 1,
                          (unsigned __int64 *)a4 + (unsigned int)(v72 + 75),
                          v24);
                  a4[39].m128i_i32[2] = v62;
                  if ( v62 )
                  {
LABEL_70:
                    v15 = v73;
                    goto LABEL_40;
                  }
                }
                goto LABEL_16;
              }
              Chunk_sBIT = readChunk_sBIT((unsigned int *)&a4[13], sizea, v29);
              a4[39].m128i_i32[2] = Chunk_sBIT;
              if ( Chunk_sBIT )
                goto LABEL_70;
            }
            goto LABEL_15;
          }
          if ( v28 != 8 )
          {
            a4[39].m128i_i32[2] = 120;
            v15 = v73;
            goto LABEL_40;
          }
          readChunk_cLLI((const __m128i *)a4[13].m128i_i32, sizea);
          a4[39].m128i_i32[2] = v58;
          if ( !a4[2].m128i_i32[2] )
          {
LABEL_55:
            if ( lodepng_chunk_check_crc(v24) )
              goto LABEL_56;
          }
        }
      }
    }
LABEL_16:
    v26 = lodepng_chunk_next_const(v24, &a5[v23]);
    v24 = (const unsigned __int8 *)v26;
    if ( a4[39].m128i_i32[2] )
      goto LABEL_70;
    if ( v26 < (unsigned __int64)a5 )
      goto LABEL_78;
  }
  v15 = v73;
  if ( !a4[2].m128i_i32[2] && lodepng_chunk_check_crc(v24) )
    goto LABEL_57;
LABEL_33:
  if ( !a4[39].m128i_i32[2] )
  {
    if ( a4[14].m128i_i32[0] != 3 || a4[14].m128i_i64[1] )
    {
      if ( a4[13].m128i_i32[2] )
      {
        v43 = (unsigned int)lodepng_get_bpp(v66);
        v44 = *a3;
        v45 = *v15;
        v46 = (*a3 + 7) >> 3;
        v47 = *v15 + 3;
        v48 = v46 * ((((unsigned int)v43 * (((v45 + 7) >> 3) & 7) + 7) >> 3) + v43 * ((v45 + 7) >> 6) + 1);
        if ( *v15 > 4 )
          v48 += v46 * ((((unsigned int)v43 * ((v47 >> 3) & 7) + 7) >> 3) + v43 * (v47 >> 6) + 1);
        v49 = (((unsigned int)v43 * ((v47 >> 2) & 7) + 7) >> 3) + v43 * (v47 >> 5) + 1;
        v50 = v45 + 1;
        v51 = v48 + ((v44 + 3) >> 3) * v49;
        if ( v45 > 2 )
          v51 += ((v44 + 3) >> 2) * ((((unsigned int)v43 * ((v50 >> 2) & 7) + 7) >> 3) + v43 * (v50 >> 5) + 1);
        v52 = v51 + ((v44 + 1) >> 2) * ((((unsigned int)v43 * ((v50 >> 1) & 7) + 7) >> 3) + v43 * (v50 >> 4) + 1);
        if ( v45 > 1 )
          v52 += ((v44 + 1) >> 1) * ((((unsigned int)v43 * ((v45 >> 1) & 7) + 7) >> 3) + v43 * (v45 >> 4) + 1);
        v32 = v52 + (v44 >> 1) * ((((unsigned int)v43 * (*v15 & 7) + 7) >> 3) + v43 * (*v15 >> 3) + 1);
      }
      else
      {
        v31 = lodepng_get_bpp(v66);
        v32 = *a3 * (((v31 * (*v15 & 7) + 7) >> 3) + v31 * (unsigned __int64)(*v15 >> 3) + 1);
      }
      v33 = zlib_decompress(&v74, &v75, v32, ptr, v67, (__int64)a4);
      a4[39].m128i_i32[2] = v33;
      if ( !v33 && v32 != v75 )
        a4[39].m128i_i32[2] = 91;
    }
    else
    {
      a4[39].m128i_i32[2] = 106;
    }
  }
LABEL_40:
  free(ptr);
  if ( !a4[39].m128i_i32[2] )
  {
    raw_size = lodepng_get_raw_size(*v15, *a3, v66);
    v41 = (unsigned __int8 *)malloc(raw_size);
    *a1 = v41;
    if ( v41 )
    {
      if ( !a4[39].m128i_i32[2] )
      {
        if ( raw_size )
          v41 = (unsigned __int8 *)memset(v41, 0, raw_size);
        a4[39].m128i_i32[2] = postProcessScanlines(v41, v74, *v15, *a3, (__int64)a4[13].m128i_i64, a7, a8, a9, a10);
      }
    }
    else
    {
      a4[39].m128i_i32[2] = 83;
    }
  }
  free(v74);
  v17 = a4[39].m128i_u32[2];
  if ( !v17 )
  {
    if ( !a4[3].m128i_i32[1] )
    {
      v34 = lodepng_color_mode_copy(v68, (__int64)v66);
      v10 = v77;
      v11 = v78;
      a4[39].m128i_i32[2] = v34;
      v17 = v34;
      goto LABEL_2;
    }
    if ( !(unsigned int)lodepng_color_mode_equal((__int64)v68, (__int64)v66) )
    {
      if ( (a4[10].m128i_i32[2] & 0xFFFFFFFB) == 2 || (v17 = 56, a4[10].m128i_i32[3] == 8) )
      {
        v35 = (__m128i *)*a1;
        v36 = lodepng_get_raw_size(*v15, *a3, (unsigned int *)v68);
        v37 = (unsigned __int8 *)malloc(v36);
        *a1 = v37;
        if ( v37 )
          v38 = lodepng_convert(v37, v35, (__int64)v68, (__int64)v66);
        else
          v38 = 83;
        a4[39].m128i_i32[2] = v38;
        free(v35);
        v17 = a4[39].m128i_u32[2];
        v10 = v77;
        v11 = v78;
        goto LABEL_2;
      }
    }
  }
  v10 = v77;
  v11 = v78;
LABEL_2:
  if ( v76 != __readfsqword(0x28u) )
  {
    v77 = v10;
    v78 = v11;
  }
  return v17;
}


// --- Function: _Z29lodepng_decoder_settings_initP22LodePNGDecoderSettings ---
void __fastcall lodepng_decoder_settings_init(__int64 a1)
{
  *(_QWORD *)(a1 + 56) = 1LL;
  *(__m128i *)(a1 + 64) = _mm_unpacklo_epi64((__m128i)0x1000000uLL, (__m128i)0x1000000uLL);
  *(__m128i *)(a1 + 40) = _mm_load_si128((const __m128i *)&xmmword_7DA30);
  lodepng_decompress_settings_init(a1);
}


// --- Function: _Z21lodepng_state_cleanupP12LodePNGState ---
void __fastcall lodepng_state_cleanup(__int64 a1)
{
  lodepng_color_mode_cleanup(a1 + 168);
  lodepng_info_cleanup(a1 + 208);
}


// --- Function: _Z18lodepng_state_copyP12LodePNGStatePKS_ ---
__int64 __fastcall lodepng_state_copy(void *dest, void *src)
{
  __int64 result; // rax

  lodepng_state_cleanup((__int64)dest);
  memcpy(dest, src, 0x280uLL);
  lodepng_color_mode_init((__int64)dest + 168);
  lodepng_info_init((__int64)dest + 208);
  result = lodepng_color_mode_copy((__m128i *)((char *)dest + 168), (__int64)src + 168);
  *((_DWORD *)dest + 158) = result;
  if ( !(_DWORD)result )
  {
    result = lodepng_info_copy((char *)dest + 208, (char *)src + 208);
    *((_DWORD *)dest + 158) = result;
  }
  return result;
}


// --- Function: _Z14lodepng_encodePPhPmPKhjjP12LodePNGState ---
__int64 __fastcall lodepng_encode(
        _QWORD *a1,
        _QWORD *a2,
        __m128i *a3,
        unsigned int a4,
        unsigned int a5,
        const __m128i *a6)
{
  __int64 v6; // r14
  __int64 v7; // r15
  _QWORD *v8; // rbx
  _QWORD *v9; // rbp
  unsigned int v12; // edi
  int v13; // eax
  __int32 v14; // eax
  int v15; // er10
  unsigned __int8 *v16; // rax
  void *v17; // r10
  unsigned __int8 *v18; // r12
  unsigned __int64 v19; // rcx
  unsigned __int8 *v20; // rdi
  unsigned __int64 v21; // rax
  __int8 v22; // al
  char v23; // r14
  __int8 v24; // r15
  __int32 v25; // eax
  size_t v26; // rdi
  unsigned __int8 *v27; // rcx
  unsigned __int8 *v28; // r15
  unsigned __int64 v29; // r14
  unsigned __int8 *v30; // rbx
  unsigned __int64 v31; // rbp
  const unsigned __int8 *v32; // r13
  __int32 v33; // eax
  __int64 result; // rax
  int v35; // edx
  _BYTE *v36; // rax
  char v37; // dl
  _BYTE *v38; // rax
  char v39; // dl
  __int32 v40; // eax
  __int64 v41; // r14
  int v42; // esi
  bool v43; // r11
  char v44; // di
  char v45; // r15
  unsigned __int32 v46; // ecx
  int v47; // er8
  unsigned int v48; // edx
  __int32 v49; // edx
  _QWORD *v50; // r12
  __int64 v51; // rbx
  _QWORD *v52; // r13
  char *v53; // rbp
  __int32 v54; // eax
  __int32 v55; // ecx
  __int32 v56; // eax
  __int64 v57; // r9
  __int64 k; // rdx
  _BYTE *v59; // rax
  unsigned __int8 *v60; // r14
  const __m128i *v61; // r15
  _BYTE *v62; // r10
  _BYTE *v63; // rax
  _BYTE *v64; // rax
  const unsigned __int8 *v65; // r12
  _BYTE *v66; // rax
  const unsigned __int8 *ii; // rax
  _BYTE *jj; // r9
  _BYTE *v69; // rbp
  __int64 v70; // r9
  __int64 v71; // r13
  _BYTE *v72; // rbx
  size_t v73; // rbp
  size_t v74; // rdx
  size_t v75; // rax
  int v76; // eax
  unsigned __int8 *v77; // rbx
  __int64 v78; // rbp
  __int64 v79; // rax
  _QWORD *v80; // r14
  _QWORD *v81; // r13
  const unsigned __int8 *v82; // rbx
  unsigned __int64 v83; // r15
  unsigned __int8 *m; // rbp
  unsigned __int8 *v85; // rax
  int v86; // er9
  unsigned __int8 *v87; // r14
  const unsigned __int8 *v88; // r12
  unsigned __int8 *v89; // rbx
  unsigned __int64 v90; // rbp
  int v91; // eax
  int v92; // eax
  __int32 v93; // eax
  __int32 v94; // eax
  unsigned int v95; // edx
  unsigned __int32 v96; // esi
  unsigned int v97; // er8
  unsigned int v98; // edi
  unsigned int v99; // eax
  bool v100; // cl
  _BOOL4 v101; // edi
  int v102; // eax
  unsigned __int8 *v103; // rdi
  size_t v104; // rdi
  size_t v105; // rdi
  _BYTE *v106; // rax
  __int64 v107; // r15
  unsigned int (__fastcall *v108)(void **, size_t *, const unsigned __int8 *, _QWORD, __int64); // rax
  __int64 m128i_i64; // r8
  int v110; // eax
  unsigned __int8 *v111; // r8
  __int64 v112; // r14
  unsigned __int8 *v113; // r15
  int v114; // eax
  size_t v115; // rdx
  unsigned __int8 *v116; // rcx
  _QWORD *v117; // r14
  unsigned __int8 *v118; // r15
  __int64 j; // rbx
  _BYTE *v120; // r13
  _BYTE *v121; // rax
  _BYTE *v122; // rax
  unsigned __int8 *v123; // rdx
  unsigned __int8 *v124; // rcx
  _BYTE *v125; // rax
  __int64 v126; // r12
  unsigned int (__fastcall *v127)(void **, size_t *, unsigned __int8 *, size_t, __int64); // rax
  size_t v128; // rcx
  unsigned __int8 *v129; // rdi
  unsigned __int8 *v130; // rdi
  unsigned __int8 *v131; // rdi
  size_t v132; // rdi
  unsigned int v133; // eax
  void *v134; // r15
  size_t v135; // rdx
  unsigned __int8 *v136; // rcx
  unsigned int (__fastcall *v137)(unsigned __int8 **, void **, unsigned __int8 *, size_t); // rax
  __int32 v138; // eax
  _QWORD *v139; // r13
  __int64 i; // rbx
  unsigned __int8 *v141; // rbp
  char *v142; // rdx
  unsigned __int8 *v143; // r12
  unsigned __int8 *v144; // rsi
  unsigned __int8 *v145; // rdi
  __int64 v146; // rdx
  __int64 v147; // rcx
  size_t v148; // rax
  size_t v149; // rdx
  char v150; // si
  __int32 v151; // eax
  unsigned __int8 *v152; // rdi
  int v153; // eax
  __int64 v154; // rax
  int v155; // eax
  unsigned __int8 *v156; // r8
  size_t v157; // rdi
  unsigned __int8 *v158; // rdi
  unsigned __int8 *v159; // rdi
  unsigned int (__fastcall *v160)(void **, size_t *, const unsigned __int8 *, size_t, __int64); // rax
  __int32 v161; // eax
  size_t v163; // [rsp+0h] [rbp-758h]
  size_t v164; // [rsp+0h] [rbp-758h]
  size_t v165; // [rsp+0h] [rbp-758h]
  size_t v166; // [rsp+0h] [rbp-758h]
  size_t v167; // [rsp+0h] [rbp-758h]
  size_t v168; // [rsp+0h] [rbp-758h]
  size_t v169; // [rsp+0h] [rbp-758h]
  int v170; // [rsp+0h] [rbp-758h]
  char v171; // [rsp+0h] [rbp-758h]
  size_t v172; // [rsp+0h] [rbp-758h]
  size_t v173; // [rsp+0h] [rbp-758h]
  size_t v174; // [rsp+0h] [rbp-758h]
  size_t v175; // [rsp+0h] [rbp-758h]
  _QWORD *v177; // [rsp+8h] [rbp-750h]
  _QWORD *v178; // [rsp+8h] [rbp-750h]
  _QWORD *v179; // [rsp+8h] [rbp-750h]
  unsigned __int8 *v180; // [rsp+8h] [rbp-750h]
  unsigned __int64 v181; // [rsp+10h] [rbp-748h]
  __int8 v182; // [rsp+10h] [rbp-748h]
  const __m128i *v183; // [rsp+10h] [rbp-748h]
  __int16 v184; // [rsp+10h] [rbp-748h]
  __int32 v185; // [rsp+10h] [rbp-748h]
  int v186; // [rsp+10h] [rbp-748h]
  __int32 v187; // [rsp+10h] [rbp-748h]
  size_t v188; // [rsp+10h] [rbp-748h]
  const unsigned __int8 *v189; // [rsp+10h] [rbp-748h]
  __int64 v190; // [rsp+10h] [rbp-748h]
  __int16 v191; // [rsp+18h] [rbp-740h]
  __int32 v192; // [rsp+18h] [rbp-740h]
  size_t v193; // [rsp+18h] [rbp-740h]
  size_t v194; // [rsp+18h] [rbp-740h]
  size_t v195; // [rsp+18h] [rbp-740h]
  __int32 v196; // [rsp+18h] [rbp-740h]
  size_t v197; // [rsp+18h] [rbp-740h]
  __int16 v198; // [rsp+20h] [rbp-738h]
  const __m128i *v199; // [rsp+20h] [rbp-738h]
  _BYTE *v200; // [rsp+28h] [rbp-730h]
  _BYTE *src; // [rsp+30h] [rbp-728h]
  __int64 v202; // [rsp+38h] [rbp-720h]
  size_t n; // [rsp+40h] [rbp-718h]
  int v204; // [rsp+4Ch] [rbp-70Ch]
  const void *v205; // [rsp+58h] [rbp-700h]
  _BYTE *v206; // [rsp+58h] [rbp-700h]
  unsigned int v207; // [rsp+60h] [rbp-6F8h] BYREF
  unsigned int v208; // [rsp+64h] [rbp-6F4h] BYREF
  unsigned __int8 *v209; // [rsp+68h] [rbp-6F0h] BYREF
  size_t v210; // [rsp+70h] [rbp-6E8h] BYREF
  unsigned __int8 *v211; // [rsp+78h] [rbp-6E0h] BYREF
  unsigned __int8 *v212; // [rsp+80h] [rbp-6D8h] BYREF
  unsigned __int64 v213[2]; // [rsp+88h] [rbp-6D0h] BYREF
  __m128i v214; // [rsp+A0h] [rbp-6B8h] BYREF
  unsigned __int64 v215; // [rsp+B0h] [rbp-6A8h]
  int v216; // [rsp+B8h] [rbp-6A0h]
  int v217; // [rsp+BCh] [rbp-69Ch]
  int v218; // [rsp+C0h] [rbp-698h]
  int v219; // [rsp+C4h] [rbp-694h]
  void *ptr[6]; // [rsp+D0h] [rbp-688h] BYREF
  size_t v221[6]; // [rsp+100h] [rbp-658h] BYREF
  char dest[16]; // [rsp+130h] [rbp-628h] BYREF
  __m128i v223; // [rsp+140h] [rbp-618h] BYREF
  __int64 v224; // [rsp+150h] [rbp-608h]
  int v225; // [rsp+158h] [rbp-600h]
  unsigned __int8 v226; // [rsp+15Ch] [rbp-5FCh]
  char v227; // [rsp+15Dh] [rbp-5FBh]
  unsigned __int8 v228; // [rsp+160h] [rbp-5F8h]
  unsigned __int8 v229; // [rsp+161h] [rbp-5F7h]
  unsigned __int8 v230; // [rsp+164h] [rbp-5F4h]
  unsigned __int8 v231; // [rsp+165h] [rbp-5F3h]
  int v232; // [rsp+168h] [rbp-5F0h]
  unsigned int v233; // [rsp+16Ch] [rbp-5ECh] BYREF
  unsigned int v234; // [rsp+170h] [rbp-5E8h] BYREF
  unsigned int v235; // [rsp+174h] [rbp-5E4h] BYREF
  __int64 v236; // [rsp+178h] [rbp-5E0h]
  __int64 v237; // [rsp+180h] [rbp-5D8h]
  __int64 v238; // [rsp+188h] [rbp-5D0h]
  __int64 v239; // [rsp+190h] [rbp-5C8h]
  __int64 v240; // [rsp+198h] [rbp-5C0h]
  __int64 v241; // [rsp+1A0h] [rbp-5B8h]
  __int64 v242; // [rsp+1A8h] [rbp-5B0h]
  __int64 v243; // [rsp+1B0h] [rbp-5A8h]
  int v244; // [rsp+1B8h] [rbp-5A0h]
  void *v245; // [rsp+1C0h] [rbp-598h]
  unsigned int v246; // [rsp+1C8h] [rbp-590h]
  int v247; // [rsp+1CCh] [rbp-58Ch]
  unsigned __int8 v248; // [rsp+1D0h] [rbp-588h]
  char v249; // [rsp+1D1h] [rbp-587h]
  int v250; // [rsp+1D4h] [rbp-584h]
  int v251; // [rsp+1D8h] [rbp-580h]
  int v252; // [rsp+1DCh] [rbp-57Ch]
  int v253; // [rsp+1E0h] [rbp-578h]
  int v254; // [rsp+1E4h] [rbp-574h]
  int v255; // [rsp+1E8h] [rbp-570h]
  unsigned int v256; // [rsp+1ECh] [rbp-56Ch]
  unsigned int v257; // [rsp+1F0h] [rbp-568h]
  int v258; // [rsp+1F4h] [rbp-564h]
  int v259; // [rsp+1F8h] [rbp-560h]
  unsigned int v260; // [rsp+1FCh] [rbp-55Ch]
  int v261; // [rsp+200h] [rbp-558h]
  unsigned int v262; // [rsp+204h] [rbp-554h]
  unsigned int v263; // [rsp+208h] [rbp-550h]
  unsigned int v264; // [rsp+20Ch] [rbp-54Ch]
  unsigned int v265; // [rsp+210h] [rbp-548h]
  unsigned int v266; // [rsp+214h] [rbp-544h]
  unsigned int v267; // [rsp+218h] [rbp-540h]
  unsigned int v268; // [rsp+21Ch] [rbp-53Ch]
  unsigned int v269; // [rsp+220h] [rbp-538h]
  int v270; // [rsp+224h] [rbp-534h]
  int v271; // [rsp+228h] [rbp-530h]
  int v272; // [rsp+22Ch] [rbp-52Ch]
  _BYTE *v273; // [rsp+230h] [rbp-528h]
  const unsigned __int8 *v274; // [rsp+238h] [rbp-520h]
  unsigned int v275; // [rsp+240h] [rbp-518h]
  int v276; // [rsp+244h] [rbp-514h]
  unsigned int v277; // [rsp+248h] [rbp-510h]
  unsigned int v278; // [rsp+24Ch] [rbp-50Ch]
  unsigned int v279; // [rsp+250h] [rbp-508h]
  unsigned int v280; // [rsp+254h] [rbp-504h]
  int v281; // [rsp+258h] [rbp-500h]
  unsigned int v282; // [rsp+25Ch] [rbp-4FCh]
  unsigned int v283; // [rsp+260h] [rbp-4F8h]
  unsigned int v284; // [rsp+264h] [rbp-4F4h]
  unsigned int v285; // [rsp+268h] [rbp-4F0h]
  unsigned int v286; // [rsp+26Ch] [rbp-4ECh]
  unsigned int v287; // [rsp+270h] [rbp-4E8h]
  unsigned int v288; // [rsp+274h] [rbp-4E4h]
  unsigned int v289; // [rsp+278h] [rbp-4E0h]
  unsigned int v290; // [rsp+27Ch] [rbp-4DCh]
  unsigned int v291; // [rsp+280h] [rbp-4D8h]
  int v292; // [rsp+284h] [rbp-4D4h]
  unsigned int v293; // [rsp+288h] [rbp-4D0h]
  unsigned int v294; // [rsp+28Ch] [rbp-4CCh]
  unsigned int v295; // [rsp+294h] [rbp-4C4h]
  unsigned int v296; // [rsp+298h] [rbp-4C0h]
  unsigned int v297; // [rsp+29Ch] [rbp-4BCh]
  unsigned int v298; // [rsp+2A0h] [rbp-4B8h]
  unsigned __int8 *v299; // [rsp+2A8h] [rbp-4B0h]
  unsigned __int8 *v300; // [rsp+2B0h] [rbp-4A8h]
  unsigned __int8 *v301; // [rsp+2B8h] [rbp-4A0h]
  unsigned __int64 v302; // [rsp+2C0h] [rbp-498h]
  unsigned __int64 v303; // [rsp+2C8h] [rbp-490h]
  unsigned __int64 v304; // [rsp+2D0h] [rbp-488h]
  int v305; // [rsp+2E0h] [rbp-478h] BYREF
  int v306; // [rsp+2E4h] [rbp-474h]
  __int16 v307; // [rsp+2E8h] [rbp-470h]
  __int16 v308; // [rsp+2EAh] [rbp-46Eh]
  __int16 v309; // [rsp+2ECh] [rbp-46Ch]
  int v310; // [rsp+2F0h] [rbp-468h]
  unsigned int v311; // [rsp+2F4h] [rbp-464h]
  unsigned int v312; // [rsp+6F8h] [rbp-60h]
  unsigned __int64 v313; // [rsp+700h] [rbp-58h]
  int v314; // [rsp+708h] [rbp-50h]
  int v315; // [rsp+70Ch] [rbp-4Ch]
  __int16 v316[4]; // [rsp+710h] [rbp-48h] BYREF
  unsigned __int64 v317; // [rsp+718h] [rbp-40h]
  __int64 v318; // [rsp+748h] [rbp-10h]
  __int64 v319; // [rsp+750h] [rbp-8h]

  v8 = a1;
  v9 = a2;
  v317 = __readfsqword(0x28u);
  *(_OWORD *)v213 = 0LL;
  v209 = 0LL;
  v210 = 0LL;
  v212 = 0LL;
  lodepng_info_init((__int64)dest);
  lodepng_color_mode_init((__int64)&v214);
  *a1 = 0LL;
  v12 = a6[14].m128i_u32[0];
  *a2 = 0LL;
  if ( (v12 == 3 || a6[9].m128i_i32[2]) && (unsigned __int64)(a6[15].m128i_i64[0] - 1) > 0xFF )
  {
    a6[39].m128i_i32[2] = 68;
    goto LABEL_26;
  }
  if ( a6[5].m128i_i32[0] > 2u )
  {
    a6[39].m128i_i32[2] = 61;
    goto LABEL_26;
  }
  if ( a6[13].m128i_i32[2] > 1u )
  {
    a6[39].m128i_i32[2] = 71;
    goto LABEL_26;
  }
  v13 = checkColorValidity(v12, a6[14].m128i_u32[1]);
  if ( v13 )
  {
LABEL_37:
    a6[39].m128i_i32[2] = v13;
    goto LABEL_26;
  }
  v14 = checkColorValidity(a6[10].m128i_u32[2], a6[10].m128i_u32[3]);
  a6[39].m128i_i32[2] = v14;
  if ( v14 )
  {
LABEL_26:
    v18 = 0LL;
    goto LABEL_27;
  }
  lodepng_info_copy(dest, (void *)&a6[13]);
  v15 = 0;
  if ( a6[8].m128i_i32[0] )
  {
    v318 = v6;
    lodepng_color_stats_init((__int64)&v305);
    if ( a6[28].m128i_i32[3] && a6[30].m128i_i32[0] > 0x13u )
    {
      v38 = (_BYTE *)a6[29].m128i_i64[1];
      v39 = v38[16];
      if ( v39 == 71 )
      {
        if ( v38[17] != 82 || v38[18] != 65 || v38[19] != 89 )
          goto LABEL_47;
        v314 = 0;
        v39 = v38[16];
      }
      if ( v39 == 82 && v38[17] == 71 && v38[18] == 66 && v38[19] == 32 )
        v315 = 0;
    }
LABEL_47:
    v40 = lodepng_compute_color_stats(&v305, (__int64)a3, a4, a5, &a6[10].m128i_u32[2]);
    v41 = (__int64)&a6[10].m128i_i64[1];
    a6[39].m128i_i32[2] = v40;
    if ( v40 )
      goto LABEL_67;
    v15 = 0;
    if ( a6[16].m128i_i32[2] )
    {
      v207 = 0;
      v208 = 0;
      LODWORD(v211) = 0;
      lodepng_color_mode_make(ptr, 2, 16);
      lodepng_convert_rgb(
        &v207,
        &v208,
        (unsigned int *)&v211,
        a6[16].m128i_u32[3],
        a6[17].m128i_i32[0],
        a6[17].m128i_i32[1],
        (__int64)ptr,
        (__int64)a6[14].m128i_i64);
      v184 = __ROL2__(v207, 8);
      v198 = __ROL2__((_WORD)v211, 8);
      v191 = __ROL2__(v208, 8);
      lodepng_color_mode_init((__int64)v221);
      v316[0] = v184;
      v316[1] = v191;
      v316[2] = v198;
      v316[3] = -1;
      v221[0] = 0x1000000006LL;
      v185 = lodepng_compute_color_stats(&v305, (__int64)v316, 1u, 1u, (unsigned int *)v221);
      lodepng_color_mode_cleanup((__int64)v221);
      v15 = 0;
      a6[39].m128i_i32[2] = v185;
      if ( v185 )
      {
LABEL_67:
        v6 = v318;
        goto LABEL_26;
      }
    }
    v42 = v306;
    v319 = v7;
    v216 = 0;
    v186 = v310;
    v43 = v315 != 0 && v305 == 0;
    v44 = v313 <= 0x10 && v306 != 0;
    v45 = v44;
    if ( v44 )
    {
      v46 = 8;
      if ( v312 >= 8 )
        v46 = v312;
      if ( v311 > 2uLL )
      {
        v44 = v312 <= 8;
        if ( v311 <= 4uLL )
        {
          if ( v313 < 2 * (unsigned __int64)(v311 != 3LL) + 6 )
          {
            v186 = 1;
            v42 = 0;
            goto LABEL_301;
          }
          v186 = 1;
          v47 = v314;
          v42 = 0;
          v48 = 2;
          goto LABEL_57;
        }
        v186 = 1;
        v42 = 0;
        v45 = 0;
        goto LABEL_222;
      }
      if ( v312 > 8 )
      {
        v214.m128i_i32[1] = v46;
        v214.m128i_i32[0] = !v43 ? 6 : 4;
        goto LABEL_158;
      }
      if ( !v311 )
      {
        v214.m128i_i32[1] = 8;
        v42 = 0;
        LOBYTE(v46) = 8;
        goto LABEL_302;
      }
      if ( v313 >= 2 * (unsigned __int64)(v311 != 1LL) + 2 )
      {
        v186 = 1;
        v47 = v314;
        v42 = 0;
        v48 = 1;
        v46 = 8;
        goto LABEL_57;
      }
      v186 = 1;
      v42 = 0;
LABEL_300:
      v46 = 8;
      goto LABEL_301;
    }
    v44 = (v315 == 0 || v305 != 0) && v312 <= 7;
    if ( !v44 )
    {
      v45 = v43 && v310 == 0;
      if ( v311 <= 2uLL )
      {
        if ( v312 > 8 )
        {
          if ( v313 < 2 * (unsigned __int64)v311 )
          {
            v46 = v312;
            if ( v45 )
              goto LABEL_227;
          }
          else if ( v43 && v310 == 0 )
          {
            v46 = v312;
            goto LABEL_227;
          }
          v46 = v312;
          goto LABEL_301;
        }
        v44 = 1;
        v45 = v43 && v310 == 0;
        v46 = v312;
        v48 = 1;
        if ( !v311 )
          goto LABEL_225;
LABEL_224:
        if ( v313 < 2 * (unsigned __int64)v311 )
        {
LABEL_225:
          if ( !v45 )
            goto LABEL_301;
          v91 = v314;
          if ( v48 < v46 )
          {
LABEL_227:
            if ( !v314 )
            {
LABEL_228:
              v214.m128i_i32[1] = v46;
              v91 = 0;
              goto LABEL_156;
            }
LABEL_279:
            v214.m128i_i32[1] = v46;
            goto LABEL_155;
          }
LABEL_154:
          v214.m128i_i32[1] = v46;
          if ( !v91 )
            goto LABEL_156;
          goto LABEL_155;
        }
        goto LABEL_152;
      }
      v46 = v312;
      v48 = 2;
      v44 = v312 <= 8;
      if ( v311 <= 4uLL )
        goto LABEL_224;
LABEL_222:
      v48 = 4;
      if ( v311 > 0x10uLL )
      {
        v44 &= v311 <= 0x100uLL;
        v48 = 8;
      }
      goto LABEL_224;
    }
    if ( v311 <= 2 )
    {
      if ( v311 && v313 >= 2 * (unsigned __int64)(v311 != 1LL) + 2 )
      {
        v47 = v314;
        v48 = 1;
        v46 = 8;
        goto LABEL_57;
      }
    }
    else
    {
      if ( v311 > 4uLL )
      {
        if ( v311 <= 0x10uLL )
        {
          if ( v313 >= 2 * (unsigned __int64)v311 )
          {
            v47 = v314;
            v48 = 4;
            v46 = 8;
            goto LABEL_57;
          }
        }
        else if ( v313 >= 2 * (unsigned __int64)v311 )
        {
          v48 = 8;
          v46 = 8;
          v44 = v311 <= 0x100uLL;
LABEL_152:
          v91 = v314;
          v47 = v314;
          if ( v45 )
          {
            if ( v48 < v46 )
            {
              if ( !v314 )
                goto LABEL_228;
              if ( v44 )
                goto LABEL_59;
              goto LABEL_279;
            }
            goto LABEL_154;
          }
LABEL_57:
          if ( v47 && v44 )
            goto LABEL_59;
LABEL_301:
          v214.m128i_i32[1] = v46;
          if ( v186 )
          {
LABEL_302:
            v91 = !v43 ? 6 : 4;
LABEL_156:
            v214.m128i_i32[0] = v91;
            if ( v42 )
            {
              v216 = 1;
              v92 = (1 << v46) - 1;
              v217 = (unsigned __int16)(v92 & v307);
              v218 = (unsigned __int16)(v92 & v308);
              v219 = (unsigned __int16)(v309 & v92);
            }
            goto LABEL_158;
          }
LABEL_155:
          v91 = (2 * v43) ^ 2;
          goto LABEL_156;
        }
        goto LABEL_300;
      }
      if ( v313 >= 2 * (unsigned __int64)(v311 != 3LL) + 6 )
      {
        v48 = 2;
        if ( v314 )
        {
LABEL_59:
          v192 = v48;
          lodepng_palette_clear((__int64)&v214);
          v15 = 0;
          v49 = v192;
          if ( v311 )
          {
            v193 = (size_t)a3;
            v50 = v8;
            v51 = 0LL;
            v199 = a6;
            v52 = v9;
            v53 = (char *)&v305;
            v187 = v49;
            do
            {
              v54 = lodepng_palette_add((__int64)&v214, v53[24], v53[25], v53[26], v53[27]);
              if ( v54 )
              {
                v9 = v52;
                a6 = v199;
                v8 = v50;
                v214.m128i_i32[0] = 3;
                a3 = (__m128i *)v193;
                v55 = v54;
                v214.m128i_i32[1] = v187;
                if ( v199[10].m128i_i32[2] != 3 || v199[11].m128i_i64[1] < v215 || v187 != v199[10].m128i_i32[3] )
                {
                  v199[39].m128i_i32[2] = v54;
                  v6 = v318;
                  v7 = v319;
                  goto LABEL_26;
                }
                goto LABEL_283;
              }
              ++v51;
              v53 += 4;
            }
            while ( v51 != v311 );
            v9 = v52;
            a6 = v199;
            v8 = v50;
            v214.m128i_i32[0] = 3;
            a3 = (__m128i *)v193;
            v15 = 0;
            v55 = 0;
            v214.m128i_i32[1] = v187;
            if ( v199[10].m128i_i32[2] != 3 || v199[11].m128i_i64[1] < v215 || v187 != v199[10].m128i_i32[3] )
              goto LABEL_158;
LABEL_283:
            v196 = v55;
            lodepng_color_mode_cleanup((__int64)&v214);
            lodepng_color_mode_copy(&v214, v41);
            v15 = 0;
            a6[39].m128i_i32[2] = v196;
            if ( !v196 )
              goto LABEL_159;
            v6 = v318;
            v7 = v319;
            goto LABEL_26;
          }
          v214.m128i_i32[0] = 3;
          v214.m128i_i32[1] = v192;
          if ( a6[10].m128i_i32[2] == 3 && a6[11].m128i_i64[1] >= v215 && a6[10].m128i_i32[3] == v192 )
          {
            lodepng_color_mode_cleanup((__int64)&v214);
            lodepng_color_mode_copy(&v214, (__int64)&a6[10].m128i_i64[1]);
            v15 = 0;
            a6[39].m128i_i32[2] = 0;
LABEL_159:
            if ( !a6[35].m128i_i32[0] )
              goto LABEL_160;
            v95 = a6[35].m128i_u32[2];
            v96 = a6[35].m128i_u32[1];
            v97 = a6[35].m128i_u32[3];
            v98 = a6[36].m128i_u32[0];
            v99 = v95;
            if ( v96 >= v95 )
              v99 = a6[35].m128i_u32[1];
            if ( v99 < v97 )
              v99 = a6[35].m128i_u32[3];
            if ( v99 < v98 )
              v99 = a6[36].m128i_u32[0];
            v100 = v95 == 0 || v96 == v95;
            if ( v100 )
            {
              v100 = v96 == v97 || v97 == 0;
              if ( v100 )
                v100 = v98 == 0 || v96 == v98;
            }
            switch ( v223.m128i_i32[0] )
            {
              case 3:
                v101 = v214.m128i_i32[0] == 3;
                if ( a6[9].m128i_i32[2] )
                  goto LABEL_269;
LABEL_189:
                if ( v101 )
                  goto LABEL_190;
LABEL_163:
                v6 = v318;
                v7 = v319;
                goto LABEL_8;
              case 2:
                v101 = v214.m128i_i32[0] == 3 && v99 <= 8;
                break;
              case 6:
                v101 = v98 == 8 && v214.m128i_i32[0] == 3 && v99 <= 8;
                break;
              default:
                if ( v214.m128i_i32[0] == 3 || !v100 )
                  goto LABEL_163;
                if ( v96 != v214.m128i_i32[1] )
                {
                  if ( !a6[9].m128i_i32[2] || (v223.m128i_i32[0] & 0xFFFFFFFB) == 0 )
                    goto LABEL_163;
                  v101 = 0;
                  goto LABEL_269;
                }
                goto LABEL_160;
            }
            if ( v223.m128i_i64[0] == (v214.m128i_u32[0] | 0x1000000000LL) && v214.m128i_i32[1] == 8 && v99 <= 8 )
            {
              if ( !v100 )
                goto LABEL_190;
              if ( v96 == v214.m128i_i32[1] )
                goto LABEL_160;
              v101 = 1;
              if ( !a6[9].m128i_i32[2] )
                goto LABEL_190;
LABEL_269:
              if ( (v214.m128i_i32[0] & 0xFFFFFFFB) == 0 )
                goto LABEL_163;
              goto LABEL_189;
            }
            if ( v214.m128i_i32[0] == 3 || !v100 || v96 != v214.m128i_i32[1] )
            {
              if ( a6[9].m128i_i32[2] )
                goto LABEL_269;
              goto LABEL_189;
            }
LABEL_160:
            if ( a6[9].m128i_i32[2] && (v223.m128i_i32[0] & 0xFFFFFFFB) != 0 && (v214.m128i_i32[0] & 0xFFFFFFFB) == 0 )
              goto LABEL_163;
LABEL_190:
            lodepng_color_mode_copy(&v223, (__int64)&v214);
            v15 = 0;
            if ( a6[16].m128i_i32[2] )
            {
              v102 = lodepng_convert_rgb(
                       &v233,
                       &v234,
                       &v235,
                       a6[16].m128i_u32[3],
                       a6[17].m128i_i32[0],
                       a6[17].m128i_i32[1],
                       (__int64)&v223,
                       (__int64)a6[14].m128i_i64);
              v15 = 0;
              if ( v102 )
              {
                v6 = v318;
                v7 = v319;
                a6[39].m128i_i32[2] = 104;
                goto LABEL_26;
              }
            }
            goto LABEL_163;
          }
LABEL_158:
          a6[39].m128i_i32[2] = 0;
          goto LABEL_159;
        }
      }
    }
    LOBYTE(v46) = 8;
    v214.m128i_i32[1] = 8;
    if ( v310 )
    {
      v91 = 6;
      goto LABEL_156;
    }
    goto LABEL_155;
  }
LABEL_8:
  if ( !a6[28].m128i_i32[3] )
    goto LABEL_9;
  if ( a6[30].m128i_i32[0] <= 0x13u )
    goto LABEL_41;
  v36 = (_BYTE *)a6[29].m128i_i64[1];
  v37 = v36[16];
  if ( v37 != 71 )
  {
    if ( v37 == 82 && v36[17] == 71 && v36[18] == 66 && v36[19] == 32 )
    {
      v35 = (v223.m128i_i32[0] & 0xFFFFFFFB) == 0;
      goto LABEL_35;
    }
LABEL_41:
    a6[39].m128i_i32[2] = 100;
    goto LABEL_26;
  }
  if ( v36[17] != 82 )
    goto LABEL_41;
  if ( v36[18] != 65 )
    goto LABEL_41;
  v35 = (v223.m128i_i32[0] & 0xFFFFFFFB) == 0;
  if ( v36[19] != 89 )
    goto LABEL_41;
  v15 = 1;
LABEL_35:
  if ( v15 != v35 )
  {
    v13 = 101 - ((a6[8].m128i_i32[0] == 0) - 1);
    goto LABEL_37;
  }
LABEL_9:
  v319 = v7;
  if ( !(unsigned int)lodepng_color_mode_equal((__int64)&a6[10].m128i_i64[1], (__int64)&v223) )
  {
    v181 = (a5 * (unsigned __int64)a4 * (unsigned int)lodepng_get_bpp((unsigned int *)&v223) + 7) >> 3;
    v16 = (unsigned __int8 *)malloc(v181);
    v17 = v16;
    if ( !v16 && v181 )
    {
      a6[39].m128i_i32[2] = 83;
    }
    else if ( !a6[39].m128i_i32[2] )
    {
      v189 = v16;
      v93 = lodepng_convert(v16, a3, (__int64)&v223, (__int64)&a6[10].m128i_i64[1]);
      v17 = (void *)v189;
      a6[39].m128i_i32[2] = v93;
      if ( !v93 )
      {
        v94 = preProcessScanlines(&v209, &v210, v189, a4, a5, (__int64)dest, a6 + 5);
        v18 = v209;
        a6[39].m128i_i32[2] = v94;
        v17 = (void *)v189;
LABEL_14:
        free(v17);
        if ( !a6[39].m128i_i32[2] )
          goto LABEL_15;
LABEL_66:
        v7 = v319;
        goto LABEL_27;
      }
    }
    v18 = 0LL;
    goto LABEL_14;
  }
  v56 = preProcessScanlines(&v209, &v210, (const unsigned __int8 *)a3, a4, a5, (__int64)dest, a6 + 5);
  v18 = v209;
  a6[39].m128i_i32[2] = v56;
  if ( v56 )
    goto LABEL_66;
LABEL_15:
  v19 = v213[0];
  v20 = v212;
  v21 = v213[0] + 8;
  v213[0] = v21;
  if ( v213[1] < v21 )
  {
    v195 = v19;
    v188 = v21 + (v213[1] >> 1);
    v85 = (unsigned __int8 *)realloc(v212, v188);
    v20 = v85;
    if ( !v85 )
    {
      a6[39].m128i_i32[2] = 83;
      v7 = v319;
      goto LABEL_27;
    }
    v318 = v6;
    v212 = v85;
    v19 = v195;
    v213[1] = v188;
  }
  else
  {
    v318 = v6;
  }
  *(_QWORD *)&v20[v19] = 0xA1A0A0D474E5089LL;
  v22 = v223.m128i_i8[0];
  v23 = dest[8];
  v24 = v223.m128i_i8[4];
  a6[39].m128i_i32[2] = 0;
  v182 = v22;
  v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 13LL, "IHDR");
  if ( v25 )
    goto LABEL_119;
  v26 = v221[0];
  *(_DWORD *)(v221[0] + 8) = _byteswap_ulong(a4);
  *(_BYTE *)(v26 + 16) = v24;
  *(_BYTE *)(v26 + 17) = v182;
  *(_DWORD *)(v26 + 12) = _byteswap_ulong(a5);
  *(_WORD *)(v26 + 18) = 0;
  *(_BYTE *)(v26 + 20) = v23;
  lodepng_chunk_generate_crc((unsigned __int8 *)v26);
  v27 = v299;
  a6[39].m128i_i32[2] = 0;
  if ( v27 && v302 )
  {
    v163 = (size_t)v8;
    v28 = v18;
    v29 = (unsigned __int64)&v27[v302];
    v30 = v27;
    v177 = v9;
    v31 = v302;
    v183 = a6;
    v32 = v27;
    while ( 1 )
    {
      v33 = lodepng_chunk_append(&v212, v213, v32);
      if ( v33 )
        goto LABEL_23;
      v213[1] = v213[0];
      v32 = (const unsigned __int8 *)lodepng_chunk_next((unsigned __int64)v32, v29);
      if ( v32 - v30 >= v31 )
      {
        a6 = v183;
        v8 = (_QWORD *)v163;
        v9 = v177;
        v183[39].m128i_i32[2] = 0;
        break;
      }
    }
  }
  if ( v276 )
  {
    if ( v277 > 0xFF || v278 > 0xFF || v279 > 0xFF || v280 > 0xFF )
    {
      v6 = v318;
      v7 = v319;
      a6[39].m128i_i32[2] = 116;
      goto LABEL_27;
    }
    v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 4LL, "cICP");
    if ( v25 )
      goto LABEL_119;
    v103 = (unsigned __int8 *)v221[0];
    *(_BYTE *)(v221[0] + 8) = v277;
    v103[9] = v278;
    v103[10] = v279;
    v103[11] = v280;
    lodepng_chunk_generate_crc(v103);
    a6[39].m128i_i32[2] = 0;
  }
  if ( v281 )
  {
    if ( v282 > 0xFFFF
      || v283 > 0xFFFF
      || v284 > 0xFFFF
      || v285 > 0xFFFF
      || v286 > 0xFFFF
      || v287 > 0xFFFF
      || v288 > 0xFFFF
      || v289 > 0xFFFF )
    {
      v6 = v318;
      v7 = v319;
      a6[39].m128i_i32[2] = 118;
      goto LABEL_27;
    }
    v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 24LL, "mDCV");
    if ( v25 )
      goto LABEL_119;
    v104 = v221[0];
    *(_BYTE *)(v221[0] + 8) = BYTE1(v282);
    *(_BYTE *)(v104 + 9) = v282;
    *(_BYTE *)(v104 + 10) = BYTE1(v283);
    *(_BYTE *)(v104 + 11) = v283;
    *(_BYTE *)(v104 + 12) = BYTE1(v284);
    *(_BYTE *)(v104 + 13) = v284;
    *(_BYTE *)(v104 + 14) = BYTE1(v285);
    *(_BYTE *)(v104 + 15) = v285;
    *(_BYTE *)(v104 + 16) = BYTE1(v286);
    *(_BYTE *)(v104 + 17) = v286;
    *(_BYTE *)(v104 + 18) = BYTE1(v287);
    *(_BYTE *)(v104 + 19) = v287;
    *(_BYTE *)(v104 + 20) = BYTE1(v288);
    *(_BYTE *)(v104 + 21) = v288;
    *(_BYTE *)(v104 + 22) = BYTE1(v289);
    *(_BYTE *)(v104 + 23) = v289;
    *(_DWORD *)(v104 + 24) = _byteswap_ulong(v290);
    *(_DWORD *)(v104 + 28) = _byteswap_ulong(v291);
    lodepng_chunk_generate_crc((unsigned __int8 *)v104);
    a6[39].m128i_i32[2] = 0;
  }
  if ( v292 )
  {
    v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 8LL, "cLLI");
    if ( v25 )
      goto LABEL_119;
    v105 = v221[0];
    *(_DWORD *)(v221[0] + 8) = _byteswap_ulong(v293);
    *(_DWORD *)(v105 + 12) = _byteswap_ulong(v294);
    lodepng_chunk_generate_crc((unsigned __int8 *)v105);
    a6[39].m128i_i32[2] = 0;
  }
  if ( v272 )
  {
    v211 = 0LL;
    ptr[0] = 0LL;
    v221[0] = 0LL;
    if ( !*v273 )
      goto LABEL_319;
    v106 = v273;
    do
      ++v106;
    while ( *v106 );
    v107 = v106 - v273;
    if ( (unsigned __int64)(v106 - v273 - 1) > 0x4E )
    {
LABEL_319:
      v6 = v318;
      v7 = v319;
      a6[39].m128i_i32[2] = 89;
      goto LABEL_27;
    }
    v108 = (unsigned int (__fastcall *)(void **, size_t *, const unsigned __int8 *, _QWORD, __int64))a6[6].m128i_i64[1];
    m128i_i64 = (__int64)a6[5].m128i_i64;
    if ( v108 )
    {
      if ( v108(ptr, v221, v274, v275, m128i_i64) )
      {
LABEL_349:
        v110 = 111;
        goto LABEL_265;
      }
    }
    else
    {
      v110 = lodepng_zlib_compress(ptr, (__int64 *)v221, v274, v275, m128i_i64);
      if ( v110 )
        goto LABEL_265;
    }
    v110 = lodepng_chunk_init((__int64)&v211, (char **)&v212, v221[0] + v107 + 2, "iCCP");
    if ( !v110 )
    {
      v111 = v211;
      qmemcpy(v211 + 8, v273, (unsigned int)v107);
      *(_WORD *)&v111[v107 + 8] = 0;
      if ( v221[0] )
      {
        v166 = (size_t)v111;
        memcpy(&v111[v107 + 10], ptr[0], v221[0]);
        v111 = (unsigned __int8 *)v166;
      }
      lodepng_chunk_generate_crc(v111);
      free(ptr[0]);
      a6[39].m128i_i32[2] = 0;
      goto LABEL_127;
    }
LABEL_265:
    v170 = v110;
    v129 = (unsigned __int8 *)ptr[0];
LABEL_266:
    free(v129);
    v6 = v318;
    v7 = v319;
    a6[39].m128i_i32[2] = v170;
    goto LABEL_27;
  }
LABEL_127:
  if ( v270 )
  {
    v171 = v271;
    v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 1LL, "sRGB");
    if ( v25 )
      goto LABEL_119;
    v130 = (unsigned __int8 *)v221[0];
    *(_BYTE *)(v221[0] + 8) = v171;
    lodepng_chunk_generate_crc(v130);
    a6[39].m128i_i32[2] = 0;
  }
  if ( v259 )
  {
    v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 4LL, "gAMA");
    if ( v25 )
      goto LABEL_119;
    v131 = (unsigned __int8 *)v221[0];
    *(_DWORD *)(v221[0] + 8) = _byteswap_ulong(v260);
    lodepng_chunk_generate_crc(v131);
    a6[39].m128i_i32[2] = 0;
  }
  if ( v261 )
  {
    v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 32LL, "cHRM");
    if ( v25 )
      goto LABEL_119;
    v132 = v221[0];
    *(_DWORD *)(v221[0] + 8) = _byteswap_ulong(v262);
    *(_DWORD *)(v132 + 12) = _byteswap_ulong(v263);
    *(_DWORD *)(v132 + 16) = _byteswap_ulong(v264);
    *(_DWORD *)(v132 + 20) = _byteswap_ulong(v265);
    *(_DWORD *)(v132 + 24) = _byteswap_ulong(v266);
    *(_DWORD *)(v132 + 28) = _byteswap_ulong(v267);
    *(_DWORD *)(v132 + 32) = _byteswap_ulong(v268);
    *(_DWORD *)(v132 + 36) = _byteswap_ulong(v269);
    lodepng_chunk_generate_crc((unsigned __int8 *)v132);
    a6[39].m128i_i32[2] = 0;
  }
  if ( a6[35].m128i_i32[0] )
  {
    if ( v223.m128i_i32[0] == 3 )
    {
      v221[0] = 0LL;
      v133 = 8;
    }
    else
    {
      v133 = v223.m128i_u32[1];
      v221[0] = 0LL;
      if ( !v223.m128i_i32[0] )
      {
        if ( v295 && v223.m128i_i32[1] >= v295 )
        {
          v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 1LL, "sBIT");
          if ( v25 )
            goto LABEL_119;
          v152 = (unsigned __int8 *)v221[0];
          *(_BYTE *)(v221[0] + 8) = v295;
          goto LABEL_356;
        }
        goto LABEL_357;
      }
      if ( (unsigned int)(v223.m128i_i32[0] - 2) > 1 )
      {
        if ( v223.m128i_i32[0] == 4 )
        {
          if ( v295 && v298 && v223.m128i_i32[1] >= v295 && v223.m128i_i32[1] >= v298 )
          {
            v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 2LL, "sBIT");
            if ( v25 )
              goto LABEL_119;
            v152 = (unsigned __int8 *)v221[0];
            *(_BYTE *)(v221[0] + 8) = v295;
            v152[9] = v298;
LABEL_356:
            lodepng_chunk_generate_crc(v152);
            a6[39].m128i_i32[2] = 0;
            goto LABEL_131;
          }
        }
        else
        {
          if ( v223.m128i_i32[0] != 6 )
          {
            a6[39].m128i_i32[2] = 0;
            if ( !v244 )
              goto LABEL_133;
            goto LABEL_292;
          }
          if ( v295
            && v296
            && v297
            && v298
            && v223.m128i_i32[1] >= v295
            && v223.m128i_i32[1] >= v296
            && v223.m128i_i32[1] >= v297
            && v223.m128i_i32[1] >= v298 )
          {
            v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 4LL, "sBIT");
            if ( v25 )
              goto LABEL_119;
            v152 = (unsigned __int8 *)v221[0];
            *(_BYTE *)(v221[0] + 8) = v295;
            v152[9] = v296;
            v152[10] = v297;
            v152[11] = v298;
            goto LABEL_356;
          }
        }
LABEL_357:
        v6 = v318;
        v7 = v319;
        a6[39].m128i_i32[2] = 115;
        goto LABEL_27;
      }
    }
    if ( v295 && v296 && v297 && v133 >= v295 && v133 >= v296 && v133 >= v297 )
    {
      v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 3LL, "sBIT");
      if ( v25 )
        goto LABEL_119;
      v152 = (unsigned __int8 *)v221[0];
      *(_BYTE *)(v221[0] + 8) = v295;
      v152[9] = v296;
      v152[10] = v297;
      goto LABEL_356;
    }
    goto LABEL_357;
  }
LABEL_131:
  if ( v244 )
  {
LABEL_292:
    v134 = v245;
    v172 = v246;
    v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, v246, "eXIf");
    if ( v25 )
      goto LABEL_119;
    v135 = v172;
    v136 = (unsigned __int8 *)v221[0];
    if ( v172 )
    {
      v173 = v221[0];
      memcpy((void *)(v221[0] + 8), v134, v135);
      v136 = (unsigned __int8 *)v173;
    }
    lodepng_chunk_generate_crc(v136);
    a6[39].m128i_i32[2] = 0;
  }
  if ( v223.m128i_i32[0] == 3 )
  {
    v151 = addChunk_PLTE((char **)&v212, (__int64)&v223);
    a6[39].m128i_i32[2] = v151;
    if ( v151 )
      goto LABEL_321;
  }
LABEL_133:
  if ( a6[9].m128i_i32[2] )
  {
    if ( (v223.m128i_i32[0] & 0xFFFFFFFB) == 2 )
    {
      v138 = addChunk_PLTE((char **)&v212, (__int64)&v223);
      a6[39].m128i_i32[2] = v138;
      if ( v138 )
        goto LABEL_321;
    }
  }
  v221[0] = 0LL;
  if ( v223.m128i_i32[0] == 3 )
  {
    v146 = v224;
    if ( v224 )
    {
      while ( *(_BYTE *)(v223.m128i_i64[1] + 4 * v146 - 1) == 0xFF )
      {
        if ( !--v146 )
          goto LABEL_138;
      }
      v175 = v146;
      v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, v146, "tRNS");
      if ( v25 )
        goto LABEL_119;
      v145 = (unsigned __int8 *)v221[0];
      v147 = 3LL;
      v148 = v221[0] + 8;
      v149 = v221[0] + 8 + v175;
      do
      {
        ++v148;
        v150 = *(_BYTE *)(v223.m128i_i64[1] + v147);
        v147 += 4LL;
        *(_BYTE *)(v148 - 1) = v150;
      }
      while ( v148 != v149 );
      if ( v145 )
LABEL_338:
        lodepng_chunk_generate_crc(v145);
    }
  }
  else
  {
    if ( !v223.m128i_i32[0] )
    {
      if ( !v225 )
        goto LABEL_138;
      v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 2LL, "tRNS");
      if ( v25 )
        goto LABEL_119;
      v145 = (unsigned __int8 *)v221[0];
      *(_BYTE *)(v221[0] + 8) = v227;
      v145[9] = v226;
      goto LABEL_338;
    }
    if ( v223.m128i_i32[0] == 2 && v225 )
    {
      v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 6LL, "tRNS");
      if ( v25 )
        goto LABEL_119;
      v145 = (unsigned __int8 *)v221[0];
      *(_BYTE *)(v221[0] + 8) = v227;
      v145[9] = v226;
      v145[10] = v229;
      v145[11] = v228;
      v145[12] = v231;
      v145[13] = v230;
      goto LABEL_338;
    }
  }
LABEL_138:
  v86 = v232;
  a6[39].m128i_i32[2] = 0;
  if ( v86 )
  {
    v221[0] = 0LL;
    switch ( v223.m128i_i32[0] )
    {
      case 0:
      case 4:
        v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 2LL, "bKGD");
        if ( v25 )
          goto LABEL_119;
        v158 = (unsigned __int8 *)v221[0];
        *(_BYTE *)(v221[0] + 8) = BYTE1(v233);
        v158[9] = v233;
        break;
      case 2:
      case 6:
        v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 6LL, "bKGD");
        if ( v25 )
          goto LABEL_119;
        v158 = (unsigned __int8 *)v221[0];
        *(_BYTE *)(v221[0] + 8) = BYTE1(v233);
        v158[9] = v233;
        v158[10] = BYTE1(v234);
        v158[11] = v234;
        v158[12] = BYTE1(v235);
        v158[13] = v235;
        break;
      case 3:
        v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 1LL, "bKGD");
        if ( v25 )
          goto LABEL_119;
        v158 = (unsigned __int8 *)v221[0];
        *(_BYTE *)(v221[0] + 8) = v233;
        break;
      default:
        goto LABEL_139;
    }
    lodepng_chunk_generate_crc(v158);
    a6[39].m128i_i32[2] = 0;
  }
LABEL_139:
  if ( v255 )
  {
    v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 9LL, "pHYs");
    if ( v25 )
      goto LABEL_119;
    v157 = v221[0];
    *(_DWORD *)(v221[0] + 8) = _byteswap_ulong(v256);
    *(_DWORD *)(v157 + 12) = _byteswap_ulong(v257);
    *(_BYTE *)(v157 + 16) = v258;
    lodepng_chunk_generate_crc((unsigned __int8 *)v157);
    a6[39].m128i_i32[2] = 0;
  }
  if ( v300 )
  {
    if ( v303 )
    {
      v163 = (size_t)v8;
      v28 = v18;
      v87 = &v300[v303];
      v88 = v300;
      v177 = v9;
      v89 = v300;
      v90 = v303;
      v183 = a6;
      while ( 1 )
      {
        v33 = lodepng_chunk_append(&v212, v213, v88);
        if ( v33 )
          break;
        v213[1] = v213[0];
        v88 = (const unsigned __int8 *)lodepng_chunk_next((unsigned __int64)v88, (unsigned __int64)v87);
        if ( v88 - v89 >= v90 )
        {
          v8 = (_QWORD *)v163;
          v9 = v177;
          v18 = v28;
          goto LABEL_313;
        }
      }
LABEL_23:
      a6 = v183;
      v18 = v28;
      v8 = (_QWORD *)v163;
      v9 = v177;
      v6 = v318;
      v183[39].m128i_i32[2] = v33;
      v7 = v319;
      goto LABEL_27;
    }
LABEL_313:
    a6[39].m128i_i32[2] = 0;
  }
  v211 = 0LL;
  ptr[0] = 0LL;
  v137 = (unsigned int (__fastcall *)(unsigned __int8 **, void **, unsigned __int8 *, size_t))a6[6].m128i_i64[1];
  v190 = (__int64)a6[5].m128i_i64;
  if ( v137 )
  {
    if ( v137(&v211, ptr, v18, v210) )
    {
      v114 = 111;
LABEL_317:
      v170 = v114;
      v129 = v211;
      goto LABEL_266;
    }
  }
  else
  {
    v114 = lodepng_zlib_compress(&v211, (__int64 *)ptr, v18, v210, v190);
    if ( v114 )
      goto LABEL_317;
  }
  v174 = (size_t)v18;
  v179 = v9;
  v197 = (size_t)a6;
  v139 = v8;
  for ( i = 0LL; ; i += 0x7FFFFFFFLL )
  {
    v141 = v211;
    v142 = (char *)ptr[0] - i;
    if ( (unsigned __int64)ptr[0] - i <= 0x7FFFFFFF )
      break;
    v114 = lodepng_chunk_init((__int64)v221, (char **)&v212, 0x7FFFFFFFLL, "IDAT");
    if ( v114 )
    {
      v8 = v139;
      v18 = (unsigned __int8 *)v174;
      v9 = v179;
      a6 = (const __m128i *)v197;
      goto LABEL_317;
    }
    v143 = (unsigned __int8 *)v221[0];
    v144 = &v141[i];
    memcpy((void *)(v221[0] + 8), v144, 0x7FFFFFFFuLL);
    lodepng_chunk_generate_crc(v143);
  }
  v18 = (unsigned __int8 *)v174;
  v112 = i;
  v113 = v211;
  v8 = v139;
  v167 = (size_t)v142;
  v9 = v179;
  a6 = (const __m128i *)v197;
  v114 = lodepng_chunk_init((__int64)v221, (char **)&v212, (__int64)v142, "IDAT");
  if ( v114 )
    goto LABEL_317;
  v115 = v167;
  v116 = (unsigned __int8 *)v221[0];
  if ( v167 )
  {
    v168 = v221[0];
    memcpy((void *)(v221[0] + 8), &v113[v112], v115);
    v116 = (unsigned __int8 *)v168;
  }
  lodepng_chunk_generate_crc(v116);
  free(v211);
  *(_DWORD *)(v197 + 632) = 0;
  if ( v247 )
  {
    v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 7LL, "tIME");
    if ( !v25 )
    {
      v159 = (unsigned __int8 *)v221[0];
      *(_BYTE *)(v221[0] + 8) = v249;
      v159[9] = v248;
      v159[10] = v250;
      v159[11] = v251;
      v159[12] = v252;
      v159[13] = v253;
      v159[14] = v254;
      lodepng_chunk_generate_crc(v159);
      *(_DWORD *)(v197 + 632) = 0;
      goto LABEL_246;
    }
LABEL_119:
    a6[39].m128i_i32[2] = v25;
    v6 = v318;
    v7 = v319;
    goto LABEL_27;
  }
LABEL_246:
  if ( v236 )
  {
    v169 = (size_t)v179;
    v117 = v8;
    v118 = v18;
    for ( j = 0LL; ; ++j )
    {
      v120 = *(_BYTE **)(v237 + 8 * j);
      if ( !*v120 )
        goto LABEL_430;
      v121 = *(_BYTE **)(v237 + 8 * j);
      do
        ++v121;
      while ( *v121 );
      if ( (unsigned __int64)(v121 - v120) > 0x4F )
      {
        a6 = (const __m128i *)v197;
        v18 = v118;
        v8 = v117;
        v9 = (_QWORD *)v169;
        v6 = v318;
        v7 = v319;
        *(_DWORD *)(v197 + 632) = 66;
        goto LABEL_27;
      }
      v122 = *(_BYTE **)(v237 + 8 * j);
      do
        ++v122;
      while ( *v122 );
      if ( v120 == v122 )
      {
LABEL_430:
        a6 = (const __m128i *)v197;
        v18 = v118;
        v8 = v117;
        v9 = (_QWORD *)v169;
        v6 = v318;
        v7 = v319;
        *(_DWORD *)(v197 + 632) = 67;
        goto LABEL_27;
      }
      v123 = *(unsigned __int8 **)(v238 + 8 * j);
      if ( *(_DWORD *)(v197 + 160) )
      {
        v211 = 0LL;
        v124 = v123;
        ptr[0] = 0LL;
        for ( v221[0] = 0LL; *v124; ++v124 )
          ;
        if ( !*v120 )
          goto LABEL_361;
        v125 = v120;
        do
          ++v125;
        while ( *v125 );
        v126 = v125 - v120;
        if ( (unsigned __int64)(v125 - v120 - 1) > 0x4E )
        {
LABEL_361:
          a6 = (const __m128i *)v197;
          v18 = v118;
          v8 = v117;
          v9 = (_QWORD *)v169;
          v6 = v318;
          v7 = v319;
          *(_DWORD *)(v197 + 632) = 89;
          goto LABEL_27;
        }
        v127 = *(unsigned int (__fastcall **)(void **, size_t *, unsigned __int8 *, size_t, __int64))(v197 + 104);
        v128 = v124 - v123;
        if ( v127 )
        {
          if ( v127(ptr, v221, v123, v128, v190) )
          {
            a6 = (const __m128i *)v197;
            v9 = (_QWORD *)v169;
            v18 = v118;
            v8 = v117;
            v110 = 111;
            goto LABEL_265;
          }
        }
        else
        {
          v110 = lodepng_zlib_compress(ptr, (__int64 *)v221, v123, v128, v190);
          if ( v110 )
          {
            a6 = (const __m128i *)v197;
            v18 = v118;
            v9 = (_QWORD *)v169;
            v8 = v117;
            goto LABEL_265;
          }
        }
        v155 = lodepng_chunk_init((__int64)&v211, (char **)&v212, v126 + v221[0] + 2, "zTXt");
        if ( v155 )
        {
          a6 = (const __m128i *)v197;
          v18 = v118;
          v9 = (_QWORD *)v169;
          v8 = v117;
          v170 = v155;
          v129 = (unsigned __int8 *)ptr[0];
          goto LABEL_266;
        }
        v156 = v211;
        qmemcpy(v211 + 8, v120, (unsigned int)v126);
        *(_WORD *)&v156[v126 + 8] = 0;
        if ( v221[0] )
        {
          v180 = v156;
          memcpy(&v156[v126 + 10], ptr[0], v221[0]);
          v156 = v180;
        }
        lodepng_chunk_generate_crc(v156);
        free(ptr[0]);
        *(_DWORD *)(v197 + 632) = 0;
      }
      else
      {
        v153 = addChunk_tEXt((char **)&v212, *(_BYTE **)(v237 + 8 * j), v123);
        *(_DWORD *)(v197 + 632) = v153;
        if ( v153 )
        {
          v18 = v118;
          v8 = v117;
          a6 = (const __m128i *)v197;
          v6 = v318;
          v9 = (_QWORD *)v169;
          v7 = v319;
          goto LABEL_27;
        }
      }
      v154 = j + 1;
      if ( v236 == j + 1 )
        break;
    }
    a6 = (const __m128i *)v197;
    v57 = j;
    v9 = (_QWORD *)v169;
    v18 = v118;
    v8 = v117;
    if ( !*(_DWORD *)(v197 + 156) )
      goto LABEL_81;
    if ( v154 )
    {
      for ( k = 0LL; ; ++k )
      {
        v59 = *(_BYTE **)(v237 + 8 * k);
        if ( *v59 == 76
          && v59[1] == 111
          && v59[2] == 100
          && v59[3] == 101
          && v59[4] == 80
          && v59[5] == 78
          && v59[6] == 71
          && !v59[7] )
        {
          break;
        }
        if ( k == v57 )
          goto LABEL_436;
      }
      goto LABEL_81;
    }
  }
  else if ( !*(_DWORD *)(v197 + 156) )
  {
    goto LABEL_81;
  }
LABEL_436:
  v161 = addChunk_tEXt((char **)&v212, "LodePNG", LODEPNG_VERSION_STRING);
  a6[39].m128i_i32[2] = v161;
  if ( v161 )
  {
LABEL_321:
    v6 = v318;
    goto LABEL_66;
  }
LABEL_81:
  v202 = 0LL;
  if ( !v239 )
  {
LABEL_111:
    if ( v301 )
    {
      v165 = (size_t)a6;
      v80 = v8;
      v81 = v9;
      v82 = v301;
      v83 = v304;
      for ( m = v301; ; v82 = (const unsigned __int8 *)lodepng_chunk_next(
                                                         (unsigned __int64)v82,
                                                         (unsigned __int64)&m[v83]) )
      {
        if ( v82 - m >= v83 )
        {
          v9 = v81;
          a6 = (const __m128i *)v165;
          v8 = v80;
          *(_DWORD *)(v165 + 632) = 0;
          goto LABEL_117;
        }
        v25 = lodepng_chunk_append(&v212, v213, v82);
        if ( v25 )
          break;
        v213[1] = v213[0];
      }
      v9 = v81;
      v8 = v80;
      a6 = (const __m128i *)v165;
    }
    else
    {
LABEL_117:
      v25 = lodepng_chunk_init((__int64)v221, (char **)&v212, 0LL, "IEND");
      if ( !v25 )
      {
        lodepng_chunk_generate_crc((unsigned __int8 *)v221[0]);
        v25 = 0;
      }
    }
    goto LABEL_119;
  }
  v164 = (size_t)v8;
  v60 = v18;
  v61 = a6;
  v178 = v9;
  while ( 1 )
  {
    v62 = *(_BYTE **)(v240 + 8 * v202);
    if ( !*v62 )
    {
LABEL_454:
      v18 = v60;
      a6 = v61;
      v8 = (_QWORD *)v164;
      v9 = v178;
      v61[39].m128i_i32[2] = 67;
      v6 = v318;
      v7 = v319;
      goto LABEL_27;
    }
    v63 = *(_BYTE **)(v240 + 8 * v202);
    do
      ++v63;
    while ( *v63 );
    if ( (unsigned __int64)(v63 - v62) > 0x4F )
      break;
    v64 = *(_BYTE **)(v240 + 8 * v202);
    do
      ++v64;
    while ( *v64 );
    if ( v62 == v64 )
      goto LABEL_454;
    v65 = *(const unsigned __int8 **)(v243 + 8 * v202);
    v200 = *(_BYTE **)(v242 + 8 * v202);
    v66 = *(_BYTE **)(v241 + 8 * v202);
    v211 = 0LL;
    ptr[0] = 0LL;
    src = v66;
    LODWORD(v66) = v61[10].m128i_i32[0];
    v221[0] = 0LL;
    v204 = (int)v66;
    for ( ii = v65; *ii; ++ii )
      ;
    for ( jj = v62; *jj; ++jj )
      ;
    v69 = src;
    v70 = jj - v62;
    v71 = v70;
    if ( *src )
    {
      do
        ++v69;
      while ( *v69 );
    }
    else
    {
      v69 = src;
    }
    v72 = v200;
    if ( *v200 )
    {
      do
        ++v72;
      while ( *v72 );
    }
    else
    {
      v72 = v200;
    }
    if ( (unsigned __int64)(v70 - 1) > 0x4E )
    {
      v8 = (_QWORD *)v164;
      v9 = v178;
      v18 = v60;
      a6 = v61;
      goto LABEL_319;
    }
    v73 = v69 - src;
    v194 = ii - v65;
    n = v72 - v200;
    if ( v204 )
    {
      v160 = (unsigned int (__fastcall *)(void **, size_t *, const unsigned __int8 *, size_t, __int64))v61[6].m128i_i64[1];
      v206 = v62;
      if ( v160 )
      {
        if ( v160(ptr, v221, v65, v194, v190) )
        {
          v8 = (_QWORD *)v164;
          v9 = v178;
          v18 = v60;
          a6 = v61;
          goto LABEL_349;
        }
        v62 = v206;
      }
      else
      {
        v110 = lodepng_zlib_compress(ptr, (__int64 *)v221, v65, v194, v190);
        v62 = v206;
        if ( v110 )
        {
          v8 = (_QWORD *)v164;
          v9 = v178;
          v18 = v60;
          a6 = v61;
          goto LABEL_265;
        }
      }
      v74 = v221[0];
      v75 = n + v71 + v73;
    }
    else
    {
      v74 = ii - v65;
      v75 = n + v70 + v73;
    }
    v205 = v62;
    v76 = lodepng_chunk_init((__int64)&v211, (char **)&v212, v74 + v75 + 5, "iTXt");
    if ( v76 )
    {
      v8 = (_QWORD *)v164;
      v9 = v178;
      v170 = v76;
      v18 = v60;
      v129 = (unsigned __int8 *)ptr[0];
      a6 = v61;
      goto LABEL_266;
    }
    v77 = v211;
    qmemcpy(v211 + 8, v205, (unsigned int)v71);
    v77[v71 + 8] = 0;
    v77[v71 + 10] = 0;
    v77[v71 + 9] = v204 != 0;
    if ( v73 )
      memcpy(&v77[v71 + 11], src, v73);
    v78 = v71 + v73 + 11;
    v77[v78] = 0;
    if ( n )
      memcpy(&v77[v78 + 1], v200, n);
    v79 = n + v78 + 1;
    v77[v79] = 0;
    if ( v204 )
    {
      if ( v221[0] )
        memcpy(&v77[v79 + 1], ptr[0], v221[0]);
    }
    else if ( v194 )
    {
      memcpy(&v77[v79 + 1], v65, v194);
    }
    lodepng_chunk_generate_crc(v77);
    free(ptr[0]);
    ++v202;
    v61[39].m128i_i32[2] = 0;
    if ( v239 == v202 )
    {
      v8 = (_QWORD *)v164;
      v9 = v178;
      v18 = v60;
      a6 = v61;
      goto LABEL_111;
    }
  }
  v18 = v60;
  a6 = v61;
  v8 = (_QWORD *)v164;
  v9 = v178;
  v61[39].m128i_i32[2] = 66;
  v6 = v318;
  v7 = v319;
LABEL_27:
  lodepng_info_cleanup((__int64)dest);
  free(v18);
  lodepng_color_mode_cleanup((__int64)&v214);
  *v8 = v212;
  *v9 = v213[0];
  result = a6[39].m128i_u32[2];
  if ( v317 != __readfsqword(0x28u) )
  {
    v318 = v6;
    v319 = v7;
  }
  return result;
}


// --- Function: _Z29lodepng_encoder_settings_initP22LodePNGEncoderSettings ---
__int64 __fastcall lodepng_encoder_settings_init(__int64 a1)
{
  __int64 result; // rax

  lodepng_compress_settings_init(a1);
  *(_DWORD *)(a1 + 56) = 5;
  result = 0x100000001LL;
  *(_QWORD *)(a1 + 48) = 0x100000001LL;
  *(_QWORD *)(a1 + 64) = 0LL;
  *(_QWORD *)(a1 + 72) = 0LL;
  *(_DWORD *)(a1 + 80) = 1;
  return result;
}


// --- Function: _Z18lodepng_state_initP12LodePNGState ---
__int64 __fastcall lodepng_state_init(__int64 a1)
{
  __int64 result; // rax

  lodepng_decoder_settings_init(a1);
  lodepng_encoder_settings_init(a1 + 80);
  lodepng_color_mode_init(a1 + 168);
  result = lodepng_info_init(a1 + 208);
  *(_DWORD *)(a1 + 632) = 1;
  return result;
}


// --- Function: _Z21lodepng_decode_memoryPPhPjS1_PKhm16LodePNGColorTypej ---
__int64 __fastcall lodepng_decode_memory(
        unsigned __int8 **a1,
        unsigned int *a2,
        unsigned int *a3,
        _BYTE *a4,
        unsigned __int64 a5,
        int a6,
        __m128i a7,
        double a8,
        __m128i a9,
        __m128i a10,
        int a11)
{
  unsigned int v14; // ebx
  __m128i v17[3]; // [rsp+10h] [rbp-2B8h] BYREF
  __int64 v18; // [rsp+48h] [rbp-280h]
  int v19; // [rsp+B8h] [rbp-210h]
  int v20; // [rsp+BCh] [rbp-20Ch]
  unsigned __int64 v21; // [rsp+298h] [rbp-30h]

  v21 = __readfsqword(0x28u);
  lodepng_state_init((__int64)v17);
  v18 = 0LL;
  v20 = a11;
  v19 = a6;
  v14 = lodepng_decode(a1, a2, a3, v17, a4, a5, a7, a8, a9, a10);
  lodepng_state_cleanup((__int64)v17);
  return v14;
}


// --- Function: _Z16lodepng_decode32PPhPjS1_PKhm ---
__int64 __fastcall lodepng_decode32(
        unsigned __int8 **a1,
        unsigned int *a2,
        unsigned int *a3,
        const unsigned __int8 *a4,
        unsigned __int64 a5,
        __m128i a6,
        double a7,
        __m128i a8,
        __m128i a9)
{
  return lodepng_decode_memory(a1, a2, a3, a4, a5, 6, a6, a7, a8, a9, 8);
}


// --- Function: _Z16lodepng_decode24PPhPjS1_PKhm ---
__int64 __fastcall lodepng_decode24(
        unsigned __int8 **a1,
        unsigned int *a2,
        unsigned int *a3,
        const unsigned __int8 *a4,
        unsigned __int64 a5,
        __m128i a6,
        double a7,
        __m128i a8,
        __m128i a9)
{
  return lodepng_decode_memory(a1, a2, a3, a4, a5, 2, a6, a7, a8, a9, 8);
}


// --- Function: _Z19lodepng_decode_filePPhPjS1_PKc16LodePNGColorTypej ---
__int64 __fastcall lodepng_decode_file(
        unsigned __int8 **a1,
        unsigned int *a2,
        unsigned int *a3,
        const char *a4,
        int a5,
        int a6,
        __m128i a7,
        double a8,
        __m128i a9,
        __m128i a10)
{
  unsigned int file; // ebx
  void *ptr; // [rsp+8h] [rbp-50h] BYREF
  unsigned __int64 v16[9]; // [rsp+10h] [rbp-48h] BYREF

  v16[1] = __readfsqword(0x28u);
  *a1 = 0LL;
  *a3 = 0;
  *a2 = 0;
  ptr = 0LL;
  file = lodepng_load_file((unsigned __int8 **)&ptr, v16, a4);
  if ( !file )
    file = lodepng_decode_memory(a1, a2, a3, ptr, v16[0], a5, a7, a8, a9, a10, a6);
  free(ptr);
  return file;
}


// --- Function: _Z21lodepng_decode32_filePPhPjS1_PKc ---
__int64 __fastcall lodepng_decode32_file(
        unsigned __int8 **a1,
        unsigned int *a2,
        unsigned int *a3,
        const char *a4,
        __m128i a5,
        double a6,
        __m128i a7,
        __m128i a8)
{
  return lodepng_decode_file(a1, a2, a3, a4, 6, 8, a5, a6, a7, a8);
}


// --- Function: _Z21lodepng_decode24_filePPhPjS1_PKc ---
__int64 __fastcall lodepng_decode24_file(
        unsigned __int8 **a1,
        unsigned int *a2,
        unsigned int *a3,
        const char *a4,
        __m128i a5,
        double a6,
        __m128i a7,
        __m128i a8)
{
  return lodepng_decode_file(a1, a2, a3, a4, 2, 8, a5, a6, a7, a8);
}


// --- Function: _Z21lodepng_encode_memoryPPhPmPKhjj16LodePNGColorTypej ---
__int64 __fastcall lodepng_encode_memory(
        _QWORD *a1,
        _QWORD *a2,
        __m128i *a3,
        unsigned int a4,
        unsigned int a5,
        int a6,
        int a7)
{
  unsigned int v8; // ebx
  __m128i v13[10]; // [rsp+20h] [rbp-2A8h] BYREF
  int v14; // [rsp+C8h] [rbp-200h]
  int v15; // [rsp+CCh] [rbp-1FCh]
  int v16; // [rsp+100h] [rbp-1C8h]
  int v17; // [rsp+104h] [rbp-1C4h]
  unsigned int v18; // [rsp+298h] [rbp-30h]
  unsigned __int64 v19; // [rsp+2A8h] [rbp-20h]

  v19 = __readfsqword(0x28u);
  lodepng_state_init((__int64)v13);
  v15 = a7;
  v17 = a7;
  v14 = a6;
  v16 = a6;
  lodepng_encode(a1, a2, a3, a4, a5, v13);
  v8 = v18;
  lodepng_state_cleanup((__int64)v13);
  return v8;
}


// --- Function: _Z16lodepng_encode32PPhPmPKhjj ---
__int64 __fastcall lodepng_encode32(
        unsigned __int8 **a1,
        unsigned __int64 *a2,
        const unsigned __int8 *a3,
        unsigned int a4,
        unsigned int a5)
{
  return lodepng_encode_memory(a1, a2, (__m128i *)a3, a4, a5, 6, 8);
}


// --- Function: _Z16lodepng_encode24PPhPmPKhjj ---
__int64 __fastcall lodepng_encode24(
        unsigned __int8 **a1,
        unsigned __int64 *a2,
        const unsigned __int8 *a3,
        unsigned int a4,
        unsigned int a5)
{
  return lodepng_encode_memory(a1, a2, (__m128i *)a3, a4, a5, 2, 8);
}


// --- Function: _Z19lodepng_encode_filePKcPKhjj16LodePNGColorTypej ---
__int64 __fastcall lodepng_encode_file(char *filename, __m128i *a2, unsigned int a3, unsigned int a4, int a5, int a6)
{
  unsigned int v6; // ebx
  void *ptr; // [rsp+8h] [rbp-30h] BYREF
  size_t n[5]; // [rsp+10h] [rbp-28h] BYREF

  n[1] = __readfsqword(0x28u);
  v6 = lodepng_encode_memory(&ptr, n, a2, a3, a4, a5, a6);
  if ( !v6 )
    v6 = lodepng_save_file((const unsigned __int8 *)ptr, n[0], filename);
  free(ptr);
  return v6;
}


// --- Function: _Z21lodepng_encode32_filePKcPKhjj ---
__int64 __fastcall lodepng_encode32_file(const char *a1, const unsigned __int8 *a2, unsigned int a3, unsigned int a4)
{
  return lodepng_encode_file((char *)a1, (__m128i *)a2, a3, a4, 6, 8);
}


// --- Function: _Z21lodepng_encode24_filePKcPKhjj ---
__int64 __fastcall lodepng_encode24_file(const char *a1, const unsigned __int8 *a2, unsigned int a3, unsigned int a4)
{
  return lodepng_encode_file((char *)a1, (__m128i *)a2, a3, a4, 2, 8);
}


// --- Function: _Z18lodepng_error_textj ---
const char *__fastcall lodepng_error_text(int a1)
{
  const char *result; // rax

  switch ( a1 )
  {
    case 0:
      result = "no error, everything went ok";
      break;
    case 1:
      result = "nothing done yet";
      break;
    case 10:
      result = "end of input memory reached without huffman end code";
      break;
    case 11:
      result = "error in code tree made it jump outside of huffman tree";
      break;
    case 13:
    case 14:
    case 15:
      result = "problem while processing dynamic deflate block";
      break;
    case 16:
      result = "invalid code while processing dynamic deflate block";
      break;
    case 17:
    case 19:
    case 22:
      result = "end of out buffer memory reached while inflating";
      break;
    case 18:
      result = "invalid distance code while inflating";
      break;
    case 20:
      result = "invalid deflate block BTYPE encountered while decoding";
      break;
    case 21:
      result = "NLEN is not ones complement of LEN in a deflate block";
      break;
    case 23:
      result = "end of in buffer memory reached while inflating";
      break;
    case 24:
      result = "invalid FCHECK in zlib header";
      break;
    case 25:
      result = "invalid compression method in zlib header";
      break;
    case 26:
      result = "FDICT encountered in zlib header while it's not used for PNG";
      break;
    case 27:
      result = "PNG file is smaller than a PNG header";
      break;
    case 28:
      result = "incorrect PNG signature, it's no PNG or corrupted";
      break;
    case 29:
      result = "first chunk is not the header chunk";
      break;
    case 30:
      result = "chunk length too large, chunk broken off at end of file";
      break;
    case 31:
      result = "illegal PNG color type or bpp";
      break;
    case 32:
      result = "illegal PNG compression method";
      break;
    case 33:
      result = "illegal PNG filter method";
      break;
    case 34:
      result = "illegal PNG interlace method";
      break;
    case 35:
      result = "chunk length of a chunk is too large or the chunk too small";
      break;
    case 36:
      result = "illegal PNG filter type encountered";
      break;
    case 37:
      result = "illegal bit depth for this color type given";
      break;
    case 38:
      result = "the palette is too small or too big";
      break;
    case 39:
      result = "tRNS chunk before PLTE or has more entries than palette size";
      break;
    case 40:
      result = "tRNS chunk has wrong size for grayscale image";
      break;
    case 41:
      result = "tRNS chunk has wrong size for RGB image";
      break;
    case 42:
      result = "tRNS chunk appeared while it was not allowed for this color type";
      break;
    case 43:
      result = "bKGD chunk has wrong size for palette image";
      break;
    case 44:
      result = "bKGD chunk has wrong size for grayscale image";
      break;
    case 45:
      result = "bKGD chunk has wrong size for RGB image";
      break;
    case 48:
      result = "empty input buffer given to decoder. Maybe caused by non-existing file?";
      break;
    case 49:
    case 50:
      result = "jumped past memory while generating dynamic huffman tree";
      break;
    case 51:
      result = "jumped past memory while inflating huffman block";
      break;
    case 52:
      result = "jumped past memory while inflating";
      break;
    case 53:
      result = "size of zlib data too small";
      break;
    case 54:
      result = "repeat symbol in tree while there was no value symbol yet";
      break;
    case 55:
      result = "jumped past tree while generating huffman tree";
      break;
    case 56:
      result = "given output image colortype or bitdepth not supported for color conversion";
      break;
    case 57:
      result = "invalid CRC encountered (checking CRC can be disabled)";
      break;
    case 58:
      result = "invalid ADLER32 encountered (checking ADLER32 can be disabled)";
      break;
    case 59:
      result = "requested color conversion not supported";
      break;
    case 60:
      result = "invalid window size given in the settings of the encoder (must be 0-32768)";
      break;
    case 61:
      result = "invalid BTYPE given in the settings of the encoder (only 0, 1 and 2 are allowed)";
      break;
    case 62:
      result = "conversion from color to grayscale not supported";
      break;
    case 63:
      result = "length of a chunk too long, max allowed for PNG is 2147483647 bytes per chunk";
      break;
    case 64:
      result = "the length of the END symbol 256 in the Huffman tree is 0";
      break;
    case 66:
      result = "the length of a text chunk keyword given to the encoder is longer than the maximum of 79 bytes";
      break;
    case 67:
      result = "the length of a text chunk keyword given to the encoder is smaller than the minimum of 1 byte";
      break;
    case 68:
      result = "tried to encode a PLTE chunk with a palette that has less than 1 or more than 256 colors";
      break;
    case 69:
      result = "unknown chunk type with 'critical' flag encountered by the decoder";
      break;
    case 71:
      result = "invalid interlace mode given to encoder (must be 0 or 1)";
      break;
    case 72:
      result = "while decoding, invalid compression method encountering in zTXt or iTXt chunk (it must be 0)";
      break;
    case 73:
      result = "invalid tIME chunk size";
      break;
    case 74:
      result = "invalid pHYs chunk size";
      break;
    case 75:
      result = "no null termination char found while decoding text chunk";
      break;
    case 76:
      result = "iTXt chunk too short to contain required bytes";
      break;
    case 77:
      result = "integer overflow in buffer size";
      break;
    case 78:
      result = "failed to open file for reading";
      break;
    case 79:
      result = "failed to open file for writing";
      break;
    case 80:
      result = "tried creating a tree of 0 symbols";
      break;
    case 81:
      result = "lazy matching at pos 0 is impossible";
      break;
    case 82:
      result = "color conversion to palette requested while a color isn't in palette, or index out of bounds";
      break;
    case 83:
      result = "memory allocation failed";
      break;
    case 84:
      result = "given image too small to contain all pixels to be encoded";
      break;
    case 86:
      result = "impossible offset in lz77 encoding (internal bug)";
      break;
    case 87:
      result = "must provide custom zlib function pointer if LODEPNG_COMPILE_ZLIB is not defined";
      break;
    case 88:
      result = "invalid filter strategy given for LodePNGEncoderSettings.filter_strategy";
      break;
    case 89:
      result = "text chunk keyword too short or long: must have size 1-79";
      break;
    case 90:
      result = "windowsize must be a power of two";
      break;
    case 91:
      result = "invalid decompressed idat size";
      break;
    case 92:
      result = "integer overflow due to too many pixels";
      break;
    case 93:
      result = "zero width or height is invalid";
      break;
    case 94:
      result = "header chunk must have a size of 13 bytes";
      break;
    case 95:
      result = "integer overflow with combined idat chunk size";
      break;
    case 96:
      result = "invalid gAMA chunk size";
      break;
    case 97:
      result = "invalid cHRM chunk size";
      break;
    case 98:
      result = "invalid sRGB chunk size";
      break;
    case 99:
      result = "invalid sRGB rendering intent";
      break;
    case 100:
      result = "invalid ICC profile color type, the PNG specification only allows RGB or GRAY";
      break;
    case 101:
      result = "PNG specification does not allow RGB ICC profile on gray color types and vice versa";
      break;
    case 102:
      result = "not allowed to set grayscale ICC profile with colored pixels by PNG specification";
      break;
    case 103:
      result = "invalid palette index in bKGD chunk. Maybe it came before PLTE chunk?";
      break;
    case 104:
      result = "invalid bKGD color while encoding (e.g. palette index out of range)";
      break;
    case 105:
      result = "integer overflow of bitsize";
      break;
    case 106:
      result = "PNG file must have PLTE chunk if color type is palette";
      break;
    case 107:
      result = "color convert from palette mode requested without setting the palette data in it";
      break;
    case 108:
      result = "tried to add more than 256 values to a palette";
      break;
    case 109:
      result = "tried to decompress zlib or deflate data larger than desired max_output_size";
      break;
    case 110:
      result = "custom zlib or inflate decompression failed";
      break;
    case 111:
      result = "custom zlib or deflate compression failed";
      break;
    case 112:
      result = "compressed text unreasonably large";
      break;
    case 113:
      result = "ICC profile unreasonably large";
      break;
    case 114:
      result = "sBIT chunk has wrong size for the color type of the image";
      break;
    case 115:
      result = "sBIT value out of range";
      break;
    case 116:
      result = "cICP value out of range";
      break;
    case 117:
      result = "invalid cICP chunk size";
      break;
    case 118:
      result = "mDCV value out of range";
      break;
    case 119:
      result = "invalid mDCV chunk size";
      break;
    case 120:
      result = "invalid cLLI chunk size";
      break;
    case 121:
      result = "invalid chunk type name: may only contain [a-zA-Z]";
      break;
    case 122:
      result = "invalid chunk type name: third character must be uppercase";
      break;
    default:
      result = "unknown error code";
      break;
  }
  return result;
}


// --- Function: _ZN7lodepng9load_fileERSt6vectorIhSaIhEERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE ---
__int64 __fastcall lodepng::load_file(__int64 a1, const char **a2)
{
  FILE *v3; // rax
  FILE *v4; // rbx
  __int64 v5; // rcx
  _BYTE *v6; // rax
  _BYTE *v7; // r9
  _BYTE *v8; // r8
  size_t v9; // rdx
  size_t v10; // rdx
  __int64 v11; // rax
  unsigned int v12; // ebp
  unsigned __int64 v13; // rdx
  void *v14; // rdi
  _BYTE *v15; // r14
  __int64 v17; // rax
  unsigned __int64 v18; // rcx
  unsigned __int64 v19; // rax
  unsigned __int64 v20; // r14
  __int64 v21; // rax
  unsigned __int64 v22; // rdx
  size_t v23; // r8
  void *v24; // r9
  void *v25; // r10
  __int64 v26; // r11
  char *v27; // rcx
  char *v28; // rax
  size_t n; // [rsp+8h] [rbp-40h]
  size_t nc; // [rsp+8h] [rbp-40h]
  size_t na; // [rsp+8h] [rbp-40h]
  size_t nb; // [rsp+8h] [rbp-40h]
  unsigned __int64 v33; // [rsp+10h] [rbp-38h]
  char *v34; // [rsp+10h] [rbp-38h]
  size_t v35; // [rsp+10h] [rbp-38h]
  void *v36; // [rsp+10h] [rbp-38h]
  _BYTE *src; // [rsp+18h] [rbp-30h]
  void *srca; // [rsp+18h] [rbp-30h]
  char *srcb; // [rsp+18h] [rbp-30h]
  void *v40; // [rsp+20h] [rbp-28h]
  char *v41; // [rsp+20h] [rbp-28h]
  __int64 v42; // [rsp+28h] [rbp-20h]
  char *v43; // [rsp+28h] [rbp-20h]

  v3 = fopen(*a2, "rb");
  if ( !v3 )
    return 78;
  v4 = v3;
  v5 = lodepng_filesize(v3);
  if ( v5 < 0 )
  {
    v12 = 78;
  }
  else
  {
    v6 = *(_BYTE **)(a1 + 8);
    v7 = *(_BYTE **)a1;
    v8 = &v6[-*(_QWORD *)a1];
    v9 = (size_t)v8;
    if ( (unsigned __int64)v8 < v5 )
    {
      v13 = v5 - (_QWORD)v8;
      if ( *(_QWORD *)(a1 + 16) - (_QWORD)v6 < (unsigned __int64)(v5 - (_QWORD)v8) )
      {
        if ( 0x7FFFFFFFFFFFFFFFLL - (__int64)v8 < v13 )
          lodepng::load_file();
        v17 = v5 - (_QWORD)v8;
        v42 = v5;
        if ( (unsigned __int64)v8 >= v13 )
          v17 = *(_QWORD *)(a1 + 8) - *(_QWORD *)a1;
        v40 = *(void **)(a1 + 16);
        src = *(_BYTE **)a1;
        v18 = (unsigned __int64)&v8[v17];
        v33 = v13;
        v19 = 0x7FFFFFFFFFFFFFFFLL;
        n = *(_QWORD *)(a1 + 8) - *(_QWORD *)a1;
        if ( v18 <= 0x7FFFFFFFFFFFFFFFLL )
          v19 = v18;
        v20 = v19;
        v21 = operator new(v19);
        v22 = v33;
        v23 = n;
        v24 = src;
        v25 = v40;
        v26 = v21;
        *(_BYTE *)(v21 + n) = 0;
        v27 = (char *)v42;
        if ( v33 != 1 )
        {
          v41 = (char *)v42;
          srca = v25;
          v35 = n;
          na = (size_t)v24;
          v43 = (char *)v21;
          memset((void *)(v21 + v23 + 1), 0, v22 - 1);
          v26 = (__int64)v43;
          v27 = v41;
          v25 = srca;
          v23 = v35;
          v24 = (void *)na;
        }
        if ( v23 )
        {
          srcb = v27;
          v36 = v25;
          nb = (size_t)v24;
          v28 = (char *)memcpy((void *)v26, v24, v23);
          v27 = srcb;
          v25 = v36;
          v24 = (void *)nb;
          v26 = (__int64)v28;
        }
        if ( v24 )
        {
          v34 = (char *)v26;
          nc = (size_t)v27;
          operator delete(v24, (_BYTE *)v25 - (_BYTE *)v24);
          v26 = (__int64)v34;
          v27 = (char *)nc;
        }
        *(_QWORD *)a1 = v26;
        v9 = (size_t)v27;
        *(_QWORD *)(a1 + 8) = &v27[v26];
        v7 = (_BYTE *)v26;
        *(_QWORD *)(a1 + 16) = v26 + v20;
      }
      else
      {
        *v6 = 0;
        v14 = v6 + 1;
        if ( v13 != 1 )
        {
          v15 = &v6[v13];
          memset(v14, 0, v13 - 1);
          v14 = v15;
        }
        v7 = *(_BYTE **)a1;
        *(_QWORD *)(a1 + 8) = v14;
        v9 = (_BYTE *)v14 - v7;
      }
      goto LABEL_8;
    }
    if ( v5 >= (unsigned __int64)v8 || v6 == &v7[v5] )
    {
      if ( v5 )
      {
LABEL_8:
        v10 = fread(v7, 1uLL, v9, v4);
        v11 = *(_QWORD *)(a1 + 8) - *(_QWORD *)a1;
        v12 = 78;
        if ( v10 == v11 )
          v12 = 0;
        goto LABEL_17;
      }
    }
    else
    {
      *(_QWORD *)(a1 + 8) = &v7[v5];
      if ( v5 )
      {
        v9 = v5;
        goto LABEL_8;
      }
    }
    v12 = 0;
  }
LABEL_17:
  fclose(v4);
  return v12;
}


// --- Function: _ZN7lodepng9save_fileERKSt6vectorIhSaIhEERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE ---
__int64 __fastcall lodepng::save_file(const unsigned __int8 **a1, const char **a2)
{
  const unsigned __int8 *v2; // rax
  const unsigned __int8 *v3; // rdi
  const char *v4; // rdx
  size_t v5; // rsi

  v2 = a1[1];
  v3 = *a1;
  v4 = *a2;
  v5 = v2 - v3;
  if ( v2 == v3 )
    v3 = 0LL;
  return lodepng_save_file(v3, v5, v4);
}


// --- Function: _ZN7lodepng10decompressERSt6vectorIhSaIhEEPKhmRK25LodePNGDecompressSettings ---
__int64 __fastcall lodepng::decompress(__int64 a1, unsigned __int8 *a2, unsigned __int64 a3, __int64 a4)
{
  __int64 result; // rax
  unsigned int v5; // [rsp+Ch] [rbp-2Ch]
  void *ptr; // [rsp+18h] [rbp-20h] BYREF
  unsigned __int64 v7[3]; // [rsp+20h] [rbp-18h] BYREF

  v7[1] = __readfsqword(0x28u);
  ptr = 0LL;
  v7[0] = 0LL;
  result = zlib_decompress((unsigned __int8 **)&ptr, v7, 0LL, a2, a3, a4);
  if ( ptr )
  {
    v5 = result;
    std::vector<unsigned char>::_M_range_insert<unsigned char *>(a1, *(_BYTE **)(a1 + 8), ptr, (_BYTE *)ptr + v7[0]);
    free(ptr);
    return v5;
  }
  return result;
}


// --- Function: _ZN7lodepng10decompressERSt6vectorIhSaIhEERKS2_RK25LodePNGDecompressSettings ---
__int64 __fastcall lodepng::decompress(__int64 a1, unsigned __int8 **a2, __int64 a3)
{
  unsigned __int8 *v3; // rax
  unsigned __int8 *v4; // rsi
  unsigned __int64 v6; // rdx

  v3 = a2[1];
  v4 = *a2;
  v6 = v3 - v4;
  if ( v3 == v4 )
    v4 = 0LL;
  return lodepng::decompress(a1, v4, v6, a3);
}


// --- Function: _ZN7lodepng8compressERSt6vectorIhSaIhEEPKhmRK23LodePNGCompressSettings ---
__int64 __fastcall lodepng::compress(__int64 a1, const unsigned __int8 *a2, size_t a3, __int64 a4)
{
  unsigned int (__fastcall *v4)(void **, __int64 *, const unsigned __int8 *, size_t, __int64); // rax
  __int64 result; // rax
  unsigned int v6; // [rsp+Ch] [rbp-2Ch]
  void *ptr; // [rsp+18h] [rbp-20h] BYREF
  __int64 v8[3]; // [rsp+20h] [rbp-18h] BYREF

  v4 = *(unsigned int (__fastcall **)(void **, __int64 *, const unsigned __int8 *, size_t, __int64))(a4 + 24);
  v8[1] = __readfsqword(0x28u);
  ptr = 0LL;
  v8[0] = 0LL;
  if ( v4 )
    result = v4(&ptr, v8, a2, a3, a4) != 0 ? 0x6F : 0;
  else
    result = lodepng_zlib_compress(&ptr, v8, a2, a3, a4);
  if ( ptr )
  {
    v6 = result;
    std::vector<unsigned char>::_M_range_insert<unsigned char *>(a1, *(_BYTE **)(a1 + 8), ptr, (_BYTE *)ptr + v8[0]);
    free(ptr);
    return v6;
  }
  return result;
}


// --- Function: _ZN7lodepng8compressERSt6vectorIhSaIhEERKS2_RK23LodePNGCompressSettings ---
__int64 __fastcall lodepng::compress(__int64 a1, const unsigned __int8 **a2, __int64 a3)
{
  const unsigned __int8 *v3; // rax
  const unsigned __int8 *v4; // rsi
  size_t v6; // rdx

  v3 = a2[1];
  v4 = *a2;
  v6 = v3 - v4;
  if ( v3 == v4 )
    v4 = 0LL;
  return lodepng::compress(a1, v4, v6, a3);
}


// --- Function: _ZN7lodepng5StateC2Ev ---
// attributes: thunk
__int64 __fastcall lodepng::State::State(lodepng::State *this)
{
  return lodepng_state_init((__int64)this);
}


// --- Function: _ZN7lodepng5StateC2ERKS0_ ---
__int64 __fastcall lodepng::State::State(lodepng::State *this, const lodepng::State *a2)
{
  lodepng_state_init((__int64)this);
  return lodepng_state_copy(this, a2);
}


// --- Function: _ZN7lodepng5StateD2Ev ---
void __fastcall lodepng::State::~State(lodepng::State *this)
{
  lodepng_state_cleanup((__int64)this);
}


// --- Function: _ZN7lodepng5StateaSERKS0_ ---
void *__fastcall lodepng::State::operator=(void *a1, void *a2)
{
  lodepng_state_copy(a1, a2);
  return a1;
}


// --- Function: _ZN7lodepng6decodeERSt6vectorIhSaIhEERjS4_PKhm16LodePNGColorTypej ---
__int64 __fastcall lodepng::decode(
        __int64 a1,
        unsigned int *a2,
        unsigned int *a3,
        _BYTE *a4,
        unsigned __int64 a5,
        int a6,
        __m128i a7,
        double a8,
        __m128i a9,
        __m128i a10,
        int a11)
{
  unsigned int v14; // eax
  void *v15; // rdi
  unsigned int v16; // ebx
  unsigned int v18; // edi
  unsigned int v19; // esi
  unsigned __int64 raw_size; // rax
  void *ptr; // [rsp+8h] [rbp-2C0h] BYREF
  char v22[168]; // [rsp+10h] [rbp-2B8h] BYREF
  unsigned int v23[120]; // [rsp+B8h] [rbp-210h] BYREF
  unsigned __int64 v24; // [rsp+298h] [rbp-30h]

  v24 = __readfsqword(0x28u);
  ptr = 0LL;
  v14 = lodepng_decode_memory((unsigned __int8 **)&ptr, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11);
  v15 = ptr;
  v16 = v14;
  if ( !v14 && ptr )
  {
    lodepng::State::State((lodepng::State *)v22);
    v18 = *a2;
    v19 = *a3;
    v23[0] = a6;
    v23[1] = a11;
    raw_size = lodepng_get_raw_size(v18, v19, v23);
    std::vector<unsigned char>::_M_range_insert<unsigned char *>(a1, *(_BYTE **)(a1 + 8), ptr, (_BYTE *)ptr + raw_size);
    lodepng::State::~State((lodepng::State *)v22);
    v15 = ptr;
  }
  free(v15);
  return v16;
}


// --- Function: _ZN7lodepng6decodeERSt6vectorIhSaIhEERjS4_RKS2_16LodePNGColorTypej ---
__int64 __fastcall lodepng::decode(
        __int64 a1,
        unsigned int *a2,
        unsigned int *a3,
        __int64 a4,
        int a5,
        int a6,
        __m128i a7,
        double a8,
        __m128i a9,
        __m128i a10)
{
  _BYTE *v10; // rax
  _BYTE *v11; // rcx
  unsigned __int64 v13; // r8

  v10 = *(_BYTE **)(a4 + 8);
  v11 = *(_BYTE **)a4;
  v13 = (unsigned int)((_DWORD)v10 - (_DWORD)v11);
  if ( v10 == v11 )
    v11 = 0LL;
  return lodepng::decode(a1, a2, a3, v11, v13, a5, a7, a8, a9, a10, a6);
}


// --- Function: _ZN7lodepng6decodeERSt6vectorIhSaIhEERjS4_RNS_5StateEPKhm ---
__int64 __fastcall lodepng::decode(
        __int64 a1,
        unsigned int *a2,
        unsigned int *a3,
        const __m128i *a4,
        _BYTE *a5,
        unsigned __int64 a6,
        __m128i a7,
        double a8,
        __m128i a9,
        __m128i a10)
{
  unsigned int v13; // eax
  void *v14; // rdi
  unsigned int v15; // ebx
  unsigned __int64 raw_size; // rax
  void *ptr[7]; // [rsp+0h] [rbp-38h] BYREF

  ptr[1] = (void *)__readfsqword(0x28u);
  ptr[0] = 0LL;
  v13 = lodepng_decode((unsigned __int8 **)ptr, a2, a3, a4, a5, a6, a7, a8, a9, a10);
  v14 = ptr[0];
  v15 = v13;
  if ( !v13 && ptr[0] )
  {
    raw_size = lodepng_get_raw_size(*a2, *a3, &a4[10].m128i_u32[2]);
    std::vector<unsigned char>::_M_range_insert<unsigned char *>(
      a1,
      *(_BYTE **)(a1 + 8),
      (_BYTE *)ptr[0],
      (_BYTE *)ptr[0] + raw_size);
    v14 = ptr[0];
  }
  free(v14);
  return v15;
}


// --- Function: _ZN7lodepng6decodeERSt6vectorIhSaIhEERjS4_RNS_5StateERKS2_ ---
__int64 __fastcall lodepng::decode(
        __int64 a1,
        unsigned int *a2,
        unsigned int *a3,
        const __m128i *a4,
        __int64 a5,
        __m128i a6,
        double a7,
        __m128i a8,
        __m128i a9)
{
  _BYTE *v9; // rax
  _BYTE *v10; // r8
  unsigned __int64 v11; // r9

  v9 = *(_BYTE **)(a5 + 8);
  v10 = *(_BYTE **)a5;
  v11 = v9 - v10;
  if ( v9 == v10 )
    v10 = 0LL;
  return lodepng::decode(a1, a2, a3, a4, v10, v11, a6, a7, a8, a9);
}


// --- Function: _ZN7lodepng6decodeERSt6vectorIhSaIhEERjS4_RKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE16LodePNGColorTypej ---
__int64 __fastcall lodepng::decode(
        __int64 a1,
        unsigned int *a2,
        unsigned int *a3,
        const char **a4,
        int a5,
        int a6,
        double a7,
        double a8,
        __m128i a9,
        __m128i a10)
{
  __int64 result; // rax
  unsigned int v14; // [rsp+4h] [rbp-4Ch]
  void *v15[2]; // [rsp+8h] [rbp-48h] BYREF
  __int64 v16; // [rsp+18h] [rbp-38h]
  unsigned __int64 v17; // [rsp+20h] [rbp-30h]

  v17 = __readfsqword(0x28u);
  *a3 = 0;
  *a2 = 0;
  v16 = 0LL;
  *(_OWORD *)v15 = 0LL;
  result = lodepng::load_file((__int64)v15, a4);
  if ( !(_DWORD)result )
    result = lodepng::decode(a1, a2, a3, (__int64)v15, a5, a6, (__m128i)0LL, a8, a9, a10);
  if ( v15[0] )
  {
    v14 = result;
    operator delete(v15[0], v16 - (unsigned __int64)v15[0]);
    return v14;
  }
  return result;
}


// --- Function: _ZN7lodepng6encodeERSt6vectorIhSaIhEEPKhjj16LodePNGColorTypej ---
__int64 __fastcall lodepng::encode(__int64 a1, __m128i *a2, unsigned int a3, unsigned int a4, int a5, int a6)
{
  __int64 result; // rax
  unsigned int v7; // [rsp+14h] [rbp-2Ch]
  void *ptr; // [rsp+20h] [rbp-20h] BYREF
  __int64 v9[3]; // [rsp+28h] [rbp-18h] BYREF

  v9[1] = __readfsqword(0x28u);
  result = lodepng_encode_memory(&ptr, v9, a2, a3, a4, a5, a6);
  if ( ptr )
  {
    v7 = result;
    std::vector<unsigned char>::_M_range_insert<unsigned char *>(a1, *(_BYTE **)(a1 + 8), ptr, (_BYTE *)ptr + v9[0]);
    free(ptr);
    return v7;
  }
  return result;
}


// --- Function: _ZN7lodepng6encodeERSt6vectorIhSaIhEERKS2_jj16LodePNGColorTypej ---
__int64 __fastcall lodepng::encode(__int64 a1, __m128i **a2, unsigned int a3, unsigned int a4, unsigned int a5, int a6)
{
  __m128i *v6; // r11
  __m128i *v7; // rsi
  __int64 v9; // rbx

  if ( a5 <= 6 )
  {
    v9 = (unsigned int)(CSWTCH_573[a5] * a6);
    v6 = a2[1];
    v7 = *a2;
    if ( (char *)v6 - (char *)v7 < ((v9 * (unsigned __int64)(((_BYTE)a4 * (_BYTE)a3) & 7) + 7) >> 3)
                                 + v9 * ((a4 * (unsigned __int64)a3) >> 3) )
      return 84LL;
  }
  else
  {
    v6 = a2[1];
    v7 = *a2;
  }
  if ( v6 == v7 )
    v7 = 0LL;
  return lodepng::encode(a1, v7, a3, a4, a5, a6);
}


// --- Function: _ZN7lodepng6encodeERSt6vectorIhSaIhEEPKhjjRNS_5StateE ---
__int64 __fastcall lodepng::encode(__int64 a1, __m128i *a2, unsigned int a3, unsigned int a4, const __m128i *a5)
{
  __int64 result; // rax
  unsigned int v6; // [rsp+Ch] [rbp-2Ch]
  void *ptr; // [rsp+18h] [rbp-20h] BYREF
  __int64 v8[3]; // [rsp+20h] [rbp-18h] BYREF

  v8[1] = __readfsqword(0x28u);
  result = lodepng_encode(&ptr, v8, a2, a3, a4, a5);
  if ( ptr )
  {
    v6 = result;
    std::vector<unsigned char>::_M_range_insert<unsigned char *>(a1, *(_BYTE **)(a1 + 8), ptr, (_BYTE *)ptr + v8[0]);
    free(ptr);
    return v6;
  }
  return result;
}


// --- Function: _ZN7lodepng6encodeERSt6vectorIhSaIhEERKS2_jjRNS_5StateE ---
__int64 __fastcall lodepng::encode(__int64 a1, __int64 a2, unsigned int a3, unsigned int a4, const __m128i *a5)
{
  unsigned __int64 raw_size; // rax
  __m128i *v8; // rsi

  raw_size = lodepng_get_raw_size(a3, a4, &a5[10].m128i_u32[2]);
  v8 = *(__m128i **)a2;
  if ( *(_QWORD *)(a2 + 8) - *(_QWORD *)a2 < raw_size )
    return 84LL;
  if ( v8 == *(__m128i **)(a2 + 8) )
    v8 = 0LL;
  return lodepng::encode(a1, v8, a3, a4, a5);
}


// --- Function: _ZN7lodepng6encodeERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPKhjj16LodePNGColorTypej ---
__int64 __fastcall lodepng::encode(const char **a1, __m128i *a2, unsigned int a3, unsigned int a4, int a5, int a6)
{
  __int64 result; // rax
  unsigned int v7; // [rsp+Ch] [rbp-2Ch]
  void *v8[2]; // [rsp+10h] [rbp-28h] BYREF
  __int64 v9; // [rsp+20h] [rbp-18h]
  unsigned __int64 v10; // [rsp+28h] [rbp-10h]

  v10 = __readfsqword(0x28u);
  *(_OWORD *)v8 = 0LL;
  v9 = 0LL;
  result = lodepng::encode((__int64)v8, a2, a3, a4, a5, a6);
  if ( !(_DWORD)result )
    result = lodepng::save_file((const unsigned __int8 **)v8, a1);
  if ( v8[0] )
  {
    v7 = result;
    operator delete(v8[0], v9 - (unsigned __int64)v8[0]);
    return v7;
  }
  return result;
}


// --- Function: _ZN7lodepng6encodeERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEERKSt6vectorIhSaIhEEjj16LodePNGColorTypej ---
__int64 __fastcall lodepng::encode(
        const char **a1,
        __m128i **a2,
        unsigned int a3,
        unsigned int a4,
        unsigned int a5,
        int a6)
{
  __m128i *v6; // r11
  __m128i *v7; // rsi
  __int64 v9; // rbx

  if ( a5 <= 6 )
  {
    v9 = (unsigned int)(CSWTCH_573[a5] * a6);
    v6 = a2[1];
    v7 = *a2;
    if ( (char *)v6 - (char *)v7 < ((v9 * (unsigned __int64)(((_BYTE)a4 * (_BYTE)a3) & 7) + 7) >> 3)
                                 + v9 * ((a4 * (unsigned __int64)a3) >> 3) )
      return 84LL;
  }
  else
  {
    v6 = a2[1];
    v7 = *a2;
  }
  if ( v6 == v7 )
    v7 = 0LL;
  return lodepng::encode(a1, v7, a3, a4, a5, a6);
}


// --- Function: _ZN12_GLOBAL__N_1L11sdf_capsuleEfffffff.constprop.0 ---
float __fastcall `anonymous namespace'::sdf_capsule(__m128i a1, float a2, float a3, float a4, float a5, float a6)
{
  float v6; // xmm5_4
  float v7; // xmm1_4
  float v8; // xmm0_4
  float v9; // xmm2_4
  float v10; // xmm2_4
  float v11; // xmm0_4
  float cosx; // [rsp+10h] [rbp-10h] BYREF
  float sinx[3]; // [rsp+14h] [rbp-Ch] BYREF

  sincosf(a6, sinx, &cosx);
  v6 = COERCE_FLOAT(_mm_cvtsi128_si32(a1)) - a3;
  v7 = (float)((float)(a2 - a4) * cosx) - (float)(v6 * sinx[0]);
  v8 = (float)((float)(v6 * cosx) + (float)((float)(a2 - a4) * sinx[0]))
     * (float)((float)(v6 * cosx) + (float)((float)(a2 - a4) * sinx[0]));
  if ( a5 <= 0.0 )
  {
    v11 = v8 + (float)((float)(v7 - (float)(a5 * -0.0)) * (float)(v7 - (float)(a5 * -0.0)));
    return fsqrt(v11) - 0.0275;
  }
  v9 = (float)-v7 / a5;
  if ( v9 < 1.0 )
  {
    if ( v9 <= 0.0 )
    {
      v10 = -0.0;
      goto LABEL_5;
    }
  }
  else
  {
    v9 = 1.0;
  }
  v10 = -v9;
LABEL_5:
  v11 = v8 + (float)((float)(v7 - (float)(a5 * v10)) * (float)(v7 - (float)(a5 * v10)));
  return fsqrt(v11) - 0.0275;
}


// --- Function: compare_hand_png_i32 ---
_BOOL8 __fastcall compare_hand_png_i32(unsigned int a1, _BYTE *a2, unsigned int a3)
{
  int v3; // er13
  float v5; // xmm0_4
  unsigned __int64 v6; // rax
  unsigned __int64 v7; // rax
  unsigned __int64 v8; // rax
  float v9; // xmm0_4
  unsigned __int64 v10; // rax
  void *v11; // rax
  char *v12; // rbx
  unsigned int v13; // er14
  long double v14; // fst6
  char v16; // c2
  long double v17; // fst6
  char v19; // c2
  int v20; // er12
  unsigned __int64 v21; // rax
  unsigned __int64 v22; // rax
  unsigned __int64 v23; // rax
  float *v24; // r15
  __m128 v25; // xmm3
  __m128 v26; // xmm1
  __m128 v27; // xmm1
  float v28; // xmm0_4
  __int128 *v29; // r8
  int v30; // eax
  __m128 v31; // xmm1
  __m128 v32; // xmm2
  __m128 v33; // xmm0
  unsigned int v34; // ecx
  __int64 v35; // rsi
  __m128 *v36; // rdi
  char v37; // r9
  int v38; // edx
  int v39; // er10
  int v40; // er12
  char v41; // r11
  __int64 v42; // rsi
  __m128 v43; // xmm4
  __m128 v44; // xmm5
  __m128 v45; // xmm0
  __m128 v46; // xmm1
  __int64 v47; // r12
  long double v48; // fst6
  char v50; // c2
  float v51; // xmm2_4
  float v52; // xmm1_4
  float v53; // xmm2_4
  __int32 v54; // xmm3_4
  _BYTE *v55; // rax
  __int64 v56; // rsi
  __m128 *v57; // r15
  __int32 v58; // xmm2_4
  __int32 v59; // xmm3_4
  __int64 v60; // rcx
  __m128 *v61; // r14
  int v62; // edx
  float v63; // xmm0_4
  __int64 v64; // r12
  float v65; // xmm0_4
  __int32 v66; // xmm1_4
  __int64 v67; // xmm6_8
  __m128 *v68; // r13
  float v69; // xmm8_4
  float v70; // xmm3_4
  float v71; // xmm0_4
  float v72; // xmm0_4
  float v73; // xmm4_4
  __int64 v74; // rax
  float v75; // xmm0_4
  float v76; // xmm3_4
  float v77; // xmm2_4
  __m128 v78; // xmm2
  __m128 v79; // xmm1
  __m128 v80; // xmm1
  float v81; // xmm0_4
  float v82; // xmm1_4
  float v83; // xmm0_4
  float v84; // xmm2_4
  float v85; // xmm1_4
  float v86; // xmm0_4
  float v87; // xmm3_4
  float v88; // xmm8_4
  __int32 v89; // xmm1_4
  __m128 *v90; // r13
  float v91; // xmm3_4
  float v92; // xmm0_4
  float v93; // xmm0_4
  float v94; // xmm4_4
  __int64 v95; // rax
  float v96; // xmm0_4
  float v97; // xmm3_4
  float v98; // xmm2_4
  float v99; // xmm0_4
  double v100; // xmm1_8
  int v101; // ecx
  int v102; // esi
  int v103; // eax
  __int64 v104; // rdx
  int v105; // edi
  __int64 v106; // r8
  char *v107; // rdx
  __int64 v108; // rax
  void *v109; // rbx
  unsigned int v110; // eax
  void *v111; // rdi
  _BOOL4 v112; // er15
  float v114; // xmm0_4
  unsigned __int64 v115; // rsi
  unsigned int v116; // er9
  unsigned int v117; // edx
  unsigned int v118; // edx
  const __m128i *v119; // rsi
  const __m128i *v120; // rax
  unsigned int v121; // er10
  __m128i v122; // xmm12
  __m128i v123; // xmm1
  __m128i v124; // xmm9
  __m128i v125; // xmm7
  __m128i v126; // xmm15
  __m128i v127; // xmm6
  __m128i v128; // xmm0
  __m128i v129; // xmm5
  __m128i v130; // xmm3
  __m128i v131; // xmm4
  __m128i v132; // xmm7
  __m128i v133; // xmm8
  __m128i v134; // xmm1
  __m128i v135; // xmm4
  __m128i v136; // xmm11
  __m128i v137; // xmm4
  __m128i v138; // xmm0
  __m128i v139; // xmm7
  __m128i v140; // xmm6
  __m128i v141; // xmm13
  __m128i v142; // xmm9
  __m128i v143; // xmm15
  __m128i v144; // xmm9
  __m128i v145; // xmm6
  __m128i v146; // xmm14
  __m128i v147; // xmm7
  __m128i v148; // xmm8
  __m128i v149; // xmm15
  __m128i v150; // xmm13
  __m128i v151; // xmm9
  __m128i v152; // xmm7
  __m128i v153; // xmm14
  __m128i v154; // xmm8
  __m128i v155; // xmm9
  __m128i v156; // xmm3
  __m128i v157; // xmm9
  __m128i v158; // xmm15
  __m128i v159; // xmm6
  __m128i v160; // xmm14
  __m128i v161; // xmm3
  __m128i v162; // xmm6
  __m128i v163; // xmm3
  __m128i v164; // xmm8
  __m128i v165; // xmm6
  __m128i v166; // xmm14
  __m128i v167; // xmm9
  __m128i v168; // xmm15
  __m128i v169; // xmm11
  __m128i v170; // xmm6
  __m128i v171; // xmm14
  __m128i v172; // xmm15
  __m128i v173; // xmm6
  __m128i v174; // xmm15
  __m128i v175; // xmm11
  __m128i v176; // xmm4
  __m128i v177; // xmm14
  __m128i v178; // xmm11
  __m128i v179; // xmm9
  __m128i v180; // xmm14
  __m128i v181; // xmm4
  __m128i v182; // xmm14
  __m128i v183; // xmm4
  __m128i v184; // xmm8
  __m128i v185; // xmm1
  __m128i v186; // xmm8
  __m128i v187; // xmm1
  __m128i v188; // xmm3
  __m128i v189; // xmm8
  __m128i v190; // xmm4
  __m128i v191; // xmm3
  __m128i v192; // xmm8
  __m128i v193; // xmm9
  __m128i v194; // xmm1
  __m128i v195; // xmm8
  __m128i v196; // xmm1
  __m128i v197; // xmm5
  __m128i v198; // xmm1
  __m128i v199; // xmm8
  __m128i v200; // xmm1
  __m128i v201; // xmm8
  __m128i v202; // xmm6
  __m128i v203; // xmm1
  __m128i v204; // xmm4
  __m128i v205; // xmm6
  __m128i v206; // xmm4
  __m128i v207; // xmm1
  __m128i v208; // xmm15
  __m128i v209; // xmm13
  __m128i v210; // xmm5
  __m128i v211; // xmm4
  __m128i v212; // xmm1
  __m128i si128; // xmm13
  __m128i v214; // xmm1
  __m128i v215; // xmm3
  __m128i v216; // xmm6
  __m128i v217; // xmm4
  __m128i v218; // xmm1
  __m128i v219; // xmm0
  __m128i v220; // xmm3
  __m128i v221; // xmm1
  __m128i v222; // xmm0
  __m128i v223; // xmm4
  __m128i v224; // xmm1
  __m128i v225; // xmm4
  __m128i v226; // xmm0
  __m128i v227; // xmm4
  __m128i v228; // xmm8
  __m128i v229; // xmm3
  __m128i v230; // xmm0
  unsigned int v231; // edx
  __int64 v232; // r10
  unsigned int v233; // er11
  __int64 v234; // r12
  unsigned __int8 *v235; // rcx
  unsigned __int8 *v236; // r8
  unsigned __int8 *v237; // rbx
  unsigned __int8 *v238; // r15
  int v239; // esi
  int v240; // esi
  int v241; // esi
  __int64 v242; // r14
  int v243; // esi
  int v244; // ebx
  char *v245; // [rsp+8h] [rbp-2F8h]
  __int64 v246; // [rsp+10h] [rbp-2F0h]
  int v247; // [rsp+18h] [rbp-2E8h]
  float n_4; // [rsp+20h] [rbp-2E0h]
  float v250; // [rsp+24h] [rbp-2DCh]
  float v252; // [rsp+30h] [rbp-2D0h]
  float v254; // [rsp+38h] [rbp-2C8h]
  float v255; // [rsp+3Ch] [rbp-2C4h]
  float v256; // [rsp+40h] [rbp-2C0h]
  float v257; // [rsp+44h] [rbp-2BCh]
  float v258; // [rsp+48h] [rbp-2B8h]
  float v259; // [rsp+4Ch] [rbp-2B4h]
  __m128i v260; // [rsp+50h] [rbp-2B0h] BYREF
  __m128i v261; // [rsp+60h] [rbp-2A0h] BYREF
  __m128i v262; // [rsp+70h] [rbp-290h] BYREF
  __m128i v263; // [rsp+80h] [rbp-280h] BYREF
  __m128 v264; // [rsp+90h] [rbp-270h] BYREF
  __m128i v265; // [rsp+A0h] [rbp-260h] BYREF
  __m128i v266; // [rsp+B0h] [rbp-250h]
  __m128i v267; // [rsp+C0h] [rbp-240h] BYREF
  __m128i v268; // [rsp+D0h] [rbp-230h] BYREF
  __m128i v269; // [rsp+E0h] [rbp-220h]
  __m128i v270; // [rsp+F0h] [rbp-210h] BYREF
  __m128i v271; // [rsp+100h] [rbp-200h] BYREF
  unsigned int v272; // [rsp+110h] [rbp-1F0h] BYREF
  unsigned int v273; // [rsp+114h] [rbp-1ECh] BYREF
  unsigned int v274; // [rsp+118h] [rbp-1E8h] BYREF
  unsigned int v275; // [rsp+11Ch] [rbp-1E4h] BYREF
  void *s1[2]; // [rsp+120h] [rbp-1E0h] BYREF
  __int64 v277; // [rsp+130h] [rbp-1D0h]
  void *v278[2]; // [rsp+140h] [rbp-1C0h] BYREF
  __int64 v279; // [rsp+150h] [rbp-1B0h]
  void *v280[2]; // [rsp+160h] [rbp-1A0h] BYREF
  __int64 v281; // [rsp+170h] [rbp-190h]
  __int128 v282[2]; // [rsp+180h] [rbp-180h] BYREF
  float v283; // [rsp+1A0h] [rbp-160h] BYREF
  float v284; // [rsp+1A4h] [rbp-15Ch]
  float v285; // [rsp+1A8h] [rbp-158h]
  char v286; // [rsp+1ACh] [rbp-154h] BYREF
  __m128 v287[1]; // [rsp+200h] [rbp-100h] BYREF
  char v288; // [rsp+210h] [rbp-F0h] BYREF
  unsigned int v289; // [rsp+280h] [rbp-80h]
  int v290[8]; // [rsp+284h] [rbp-7Ch]
  int v291; // [rsp+2A4h] [rbp-5Ch]
  int v292[8]; // [rsp+2A8h] [rbp-58h]
  unsigned __int64 v293; // [rsp+2C8h] [rbp-38h]

  v3 = 0;
  v293 = __readfsqword(0x28u);
  v5 = (float)(int)(((unsigned int)((0xC4CEB9FE1A85EC53LL
                                   * ((0xFF51AFD7ED558CCDLL * (a1 ^ 0xDEADBEEF)) ^ ((0xFF51AFD7ED558CCDLL
                                                                                   * (a1 ^ 0xDEADBEEF)) >> 33))) >> 32) >> 1) ^ (444984403 * ((-313160499 * (a1 ^ 0xDEADBEEF)) ^ ((unsigned int)((0xFF51AFD7ED558CCDLL * (a1 ^ 0xDEADBEEF)) >> 32) >> 1))))
     * 2.3283064e-10;
  v6 = ((0xC4CEB9FE1A85EC53LL
       * ((0xFF51AFD7ED558CCDLL * (a1 ^ 0xDEADBEEF)) ^ ((0xFF51AFD7ED558CCDLL * (a1 ^ 0xDEADBEEF)) >> 33))) >> 33) ^ (0xC4CEB9FE1A85EC53LL * ((0xFF51AFD7ED558CCDLL * (a1 ^ 0xDEADBEEF)) ^ ((0xFF51AFD7ED558CCDLL * (a1 ^ 0xDEADBEEF)) >> 33)));
  v7 = 0xC4CEB9FE1A85EC53LL
     * (((0xFF51AFD7ED558CCDLL * ((v6 >> 33) ^ v6 ^ 0x12345678)) >> 33) ^ (0xFF51AFD7ED558CCDLL
                                                                         * ((v6 >> 33) ^ v6 ^ 0x12345678)));
  v252 = (float)(v5 * 6.2831855) + 0.0;
  v8 = (v7 >> 33) ^ v7;
  v9 = (float)(int)v8 * 2.3283064e-10;
  v10 = 0xFF51AFD7ED558CCDLL * (((v8 ^ 0x87654321) >> 33) ^ v8 ^ 0x87654321);
  v250 = (float)(v9 * 360.0) + 0.0;
  n_4 = (float)((float)((float)(int)(((unsigned int)((0xC4CEB9FE1A85EC53LL * ((v10 >> 33) ^ v10)) >> 32) >> 1) ^ (444984403 * ((v10 >> 33) ^ v10)))
                      * 2.3283064e-10)
              * 0.5)
      + 0.0;
  v11 = (void *)operator new((unsigned __int64)&unk_40000);
  v12 = (char *)&unk_40000 + (_QWORD)v11;
  v278[0] = v11;
  v279 = (__int64)&unk_40000 + (_QWORD)v11;
  memset(v11, 0, (size_t)&unk_40000);
  v278[1] = v12;
  do
  {
    v13 = a1 >> (8 * v3);
    *(float *)v271.m128i_i32 = (float)(1.618034 * (float)v3) + v252;
    *(float *)v270.m128i_i32 = (float)((float)(90 * v3) * 1.618034) + v250;
    v14 = *(float *)v270.m128i_i32;
    do
      v14 = __FPREM__(v14, 360.0);
    while ( v16 );
    *(float *)v270.m128i_i32 = v14;
    *(float *)v269.m128i_i32 = (float)(0.25 * (float)v3) + n_4;
    v17 = *(float *)v269.m128i_i32;
    do
      v17 = __FPREM__(v17, 1.0);
    while ( v19 );
    *(float *)v269.m128i_i32 = v17;
    v20 = 0;
    v281 = 0LL;
    v257 = (float)((float)(int)(((unsigned int)((0xC4CEB9FE1A85EC53LL
                                               * (((0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)) >> 33) ^ (0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)))) >> 32) >> 1) ^ (444984403 * (((unsigned int)((0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)) >> 32) >> 1) ^ (-313160499 * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)))))
                 * 2.3283064e-10)
         + 0.0;
    v21 = 0xC4CEB9FE1A85EC53LL
        * (((0xFF51AFD7ED558CCDLL
           * (((((0xC4CEB9FE1A85EC53LL
                * (((0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)) >> 33) ^ (0xFF51AFD7ED558CCDLL
                                                                                            * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)))) >> 33) ^ (0xC4CEB9FE1A85EC53LL * (((0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)) >> 33) ^ (0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)))) ^ 0xC010E123) >> 33) ^ ((0xC4CEB9FE1A85EC53LL * (((0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)) >> 33) ^ (0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)))) >> 33) ^ (0xC4CEB9FE1A85EC53LL * (((0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)) >> 33) ^ (0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)))) ^ 0xC010E123)) >> 33) ^ (0xFF51AFD7ED558CCDLL * (((((0xC4CEB9FE1A85EC53LL * (((0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)) >> 33) ^ (0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)))) >> 33) ^ (0xC4CEB9FE1A85EC53LL * (((0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)) >> 33) ^ (0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)))) ^ 0xC010E123) >> 33) ^ ((0xC4CEB9FE1A85EC53LL * (((0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)) >> 33) ^ (0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)))) >> 33) ^ (0xC4CEB9FE1A85EC53LL * (((0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)) >> 33) ^ (0xFF51AFD7ED558CCDLL * (a1 ^ (-1640531527 * v3) ^ 0x5720CE01)))) ^ 0xC010E123)));
    v22 = (v21 >> 33) ^ v21;
    v256 = (float)((float)(int)v22 * 2.3283064e-10) + 0.0;
    v23 = 0xC4CEB9FE1A85EC53LL
        * (((0xFF51AFD7ED558CCDLL * (v22 ^ 0x456C010E ^ (v22 >> 33))) >> 33) ^ (0xFF51AFD7ED558CCDLL
                                                                              * (v22 ^ 0x456C010E ^ (v22 >> 33))));
    v266.m128i_i64[0] = (__int64)&v283;
    v24 = &v283;
    *(_OWORD *)v280 = 0LL;
    v255 = (float)((float)(int)((v23 >> 33) ^ v23) * 2.3283064e-10) + 0.0;
    do
    {
      v25 = 0LL;
      v24 += 3;
      v25.m128_f32[0] = (float)v20++;
      v26 = v25;
      v26.m128_f32[0] = v25.m128_f32[0] - 3.5;
      v267.m128i_i32[0] = v25.m128_i32[0];
      v27 = _mm_and_ps(v26, (__m128)xmmword_7DA50);
      v27.m128_f32[0] = (float)((float)(v27.m128_f32[0] / 3.5) * 0.5) + 0.5;
      *(float *)v265.m128i_i32 = 1.618034 * v25.m128_f32[0];
      v264 = _mm_mul_ps((__m128)_mm_move_epi64((__m128i)_mm_shuffle_ps(v27, v27, 224)), (__m128)xmmword_7DA80);
      v268.m128i_i32[0] = sinf(
                            (float)((float)((float)(1.618034 * v25.m128_f32[0]) + 1.0) * *(float *)v271.m128i_i32)
                          + (float)((float)(1.618034 * v25.m128_f32[0]) + (float)(1.618034 * v25.m128_f32[0])));
      v267.m128i_i32[0] = sinf(
                            (float)((float)((float)(0.69999999 * *(float *)v267.m128i_i32) + 2.0)
                                  * *(float *)v271.m128i_i32)
                          + (float)(*(float *)v267.m128i_i32 * 1.3));
      v28 = cosf(
              (float)((float)((float)(0.5 * *(float *)v265.m128i_i32) + 1.5) * *(float *)v271.m128i_i32)
            + *(float *)v265.m128i_i32);
      v27.m128_f32[0] = v264.m128_f32[1] * v28;
      _mm_storel_ps(
        (double *)(v24 - 3),
        _mm_mul_ps(
          (__m128)_mm_move_epi64((__m128i)_mm_unpacklo_ps((__m128)v268.m128i_u32[0], (__m128)v267.m128i_u32[0])),
          (__m128)_mm_loadl_epi64((const __m128i *)&v264)));
      *(v24 - 1) = v27.m128_f32[0];
    }
    while ( v20 != 8 );
    v289 = 0;
    v33 = (__m128)0xBF3BA866;
    v31 = (__m128)LODWORD(v284);
    v291 = 0;
    v29 = v282;
    v271.m128i_i64[0] = v266.m128i_i64[0];
    v32 = (__m128)0x3E6147AEu;
    v282[0] = xmmword_7DA60;
    v30 = (int)(unsigned __int8)v13 >> 7;
    v31.m128_f32[0] = v284 - 0.22;
    v32.m128_f32[0] = v285 + 0.22;
    v33.m128_f32[0] = v283 + -0.73303831;
    v282[1] = xmmword_7DA70;
    if ( v30 )
    {
      v40 = (int)(unsigned __int8)v13 >> 7;
      v39 = 0;
      v290[0] = 0;
      v37 = 1;
      v41 = 0;
      v271.m128i_i64[0] = (__int64)&v286;
      v29 = (__int128 *)((char *)v282 + 4);
      v38 = -2;
      v36 = (__m128 *)&v288;
      v287[0] = _mm_movelh_ps(_mm_unpacklo_ps(v31, v32), _mm_unpacklo_ps(v33, (__m128)0x3E266666u));
    }
    else
    {
      v34 = 0;
      v35 = 0LL;
      v36 = v287;
      v37 = 0;
      v38 = -3;
      v287[0] = _mm_movelh_ps(_mm_unpacklo_ps(v31, v32), _mm_unpacklo_ps(v33, (__m128)0x3D83126Fu));
LABEL_10:
      v292[v35] = v30;
      v39 = v35 + 1;
      v40 = v30 + 1;
      if ( v30 == 7 )
        goto LABEL_23;
      v29 = (__int128 *)((char *)v29 + 4);
      ++v36;
      ++v38;
      v30 = v34;
      v271.m128i_i64[0] += 12LL;
      v41 = 1;
    }
    v42 = (unsigned int)v30;
    v30 = v40;
    while ( 1 )
    {
      v43 = (__m128)*(unsigned int *)v29;
      v44 = (__m128)0x3E800000u;
      if ( (((int)(unsigned __int8)v13 >> (7 - v30)) & 1) == 0 )
        v44 = (__m128)0x3DA3D70Au;
      v44.m128_f32[0] = v44.m128_f32[0]
                      * (float)((float)(0.12 * (float)(1.0 - (float)(fabs((float)v30 - 3.0) / 3.0))) + 1.0);
      v45 = 0LL;
      v45.m128_f32[0] = (float)((float)((float)((float)((float)(v30 - 1) / 6.0) - 0.5) * 0.22) * 1.8) + 0.0;
      if ( v38 < 0 )
      {
        v46 = 0LL;
        v46.m128_f32[0] = (float)((float)(3 - v30) * 0.025) + 0.040000007;
      }
      else if ( v30 == 7 )
      {
        v46 = (__m128)0x3DCCCCCEu;
      }
      else
      {
        v46 = 0LL;
        v46.m128_f32[0] = (float)((float)v38 * 0.0049999999) + 0.040000007;
      }
      v47 = v271.m128i_i64[0];
      v45.m128_f32[0] = v45.m128_f32[0] + *(float *)(v271.m128i_i64[0] + 4);
      v46.m128_f32[0] = v46.m128_f32[0] + *(float *)(v271.m128i_i64[0] + 8);
      v43.m128_f32[0] = v43.m128_f32[0] + *(float *)v271.m128i_i64[0];
      *v36 = _mm_movelh_ps(_mm_unpacklo_ps(v45, v46), _mm_unpacklo_ps(v43, v44));
      if ( (((int)(unsigned __int8)v13 >> (7 - v30)) & 1) == 0 )
      {
        v34 = v42;
        v35 = v39;
        goto LABEL_10;
      }
      v290[v42] = v30++;
      v34 = v42 + 1;
      v271.m128i_i64[0] = v47 + 12;
      v29 = (__int128 *)((char *)v29 + 4);
      ++v36;
      ++v38;
      v37 = 1;
      if ( v30 == 8 )
        break;
      v42 = v34;
    }
    if ( !v41 )
      goto LABEL_24;
    v37 = v41;
LABEL_23:
    v291 = v39;
    if ( v37 )
LABEL_24:
      v289 = v34;
    *(float *)v271.m128i_i32 = *(float *)v269.m128i_i32 + 0.91670001;
    v48 = (float)(*(float *)v269.m128i_i32 + 0.91670001);
    do
      v48 = __FPREM__(v48, 1.0);
    while ( v50 );
    *(float *)v271.m128i_i32 = v48;
    v51 = (float)(*(float *)v271.m128i_i32 * 6.0) - (float)(int)(float)(*(float *)v271.m128i_i32 * 6.0);
    v52 = 1.0 - (float)(0.60000002 * v51);
    v53 = 1.0 - (float)((float)(1.0 - v51) * 0.60000002);
    switch ( (int)(float)(*(float *)v271.m128i_i32 * 6.0) % 6 )
    {
      case 0:
        v54 = 1053609164;
        v52 = 1.0;
        break;
      case 1:
        v54 = 1053609164;
        v53 = 1.0;
        break;
      case 2:
        v54 = LODWORD(v53);
        v52 = 0.39999998;
        v53 = 1.0;
        break;
      case 3:
        v53 = v52;
        v52 = 0.39999998;
        v54 = 1065353216;
        break;
      case 4:
        v52 = v53;
        v54 = 1065353216;
        v53 = 0.39999998;
        break;
      default:
        v54 = LODWORD(v52);
        v53 = 0.39999998;
        v52 = 1.0;
        break;
    }
    v267.m128i_i32[0] = v54;
    *(float *)v268.m128i_i32 = v53;
    *(float *)v269.m128i_i32 = v52;
    *(float *)v271.m128i_i32 = (float)(3.1415927 * *(float *)v270.m128i_i32) / 180.0;
    v265.m128i_i32[0] = cosf(*(float *)v271.m128i_i32);
    v264.m128_i32[0] = sinf(-*(float *)v271.m128i_i32);
    v55 = (_BYTE *)operator new(0x10000uLL);
    *v55 = 0;
    v271.m128i_i64[0] = (__int64)v55;
    memset(v55 + 1, 0, 0xFFFFuLL);
    v56 = 0LL;
    v247 = v3;
    v263.m128i_i32[0] = v291;
    v57 = (__m128 *)((char *)v287 + 4 * (int)v289);
    v58 = v268.m128i_i32[0];
    v262.m128i_i32[0] = v289;
    v59 = v267.m128i_i32[0];
    v60 = v271.m128i_i64[0];
    v61 = (__m128 *)((char *)v287 + 4 * v291);
    v254 = *(float *)v269.m128i_i32;
    do
    {
      v246 = v56;
      v62 = 0;
      v63 = (float)((float)((float)(int)v56 + 0.5) * 0.0078125) - 0.5;
      v64 = v60 + (v56 << 9);
      v245 = (char *)v60;
      v259 = *(float *)&v58;
      v258 = *(float *)&v59;
      *(float *)v261.m128i_i32 = v264.m128_f32[0] * v63;
      *(float *)v260.m128i_i32 = v63 * *(float *)v265.m128i_i32;
      do
      {
        v65 = (float)((float)((float)v62 + 0.5) * 0.0078125) - 0.5;
        *(float *)v271.m128i_i32 = (float)(*(float *)v265.m128i_i32 * v65) - *(float *)v261.m128i_i32;
        *(float *)&v66 = *(float *)v260.m128i_i32 + (float)(v65 * v264.m128_f32[0]);
        v267.m128i_i32[0] = v66;
        if ( v262.m128i_i32[0] <= 0 )
        {
          v67 = 0LL;
          v69 = 0.0;
        }
        else
        {
          LODWORD(v67) = 0;
          v266.m128i_i32[0] = v62;
          v68 = v287;
          v69 = 0.0;
          do
          {
            v74 = v68[8].m128_i32[1];
            *(float *)v268.m128i_i32 = v69;
            v269.m128i_i32[0] = v67;
            v270.m128i_i32[0] = v66;
            v75 = `anonymous namespace'::sdf_capsule(
                    (__m128i)v271.m128i_u32[0],
                    *(float *)&v66,
                    v287[v74].m128_f32[0],
                    v287[v74].m128_f32[1],
                    v287[v74].m128_f32[3],
                    v287[v74].m128_f32[2]);
            v66 = v270.m128i_i32[0];
            v76 = 0.5 - (float)(v75 / 0.01171875);
            if ( v76 >= 1.0 )
            {
              v70 = 1.0;
              v71 = 1.0;
            }
            else
            {
              v70 = fmaxf(v76, 0.0);
              v77 = 0.5 - (float)((float)(v75 - 0.025) / 0.01171875);
              v71 = 1.0;
              if ( v77 < 1.0 )
                v71 = fmaxf(v77, 0.0);
            }
            v68 = (__m128 *)((char *)v68 + 4);
            v72 = fmaxf(v71 - v70, 0.0);
            v73 = fminf(v70 + v72, 1.0);
            v69 = (float)(*(float *)v268.m128i_i32 * (float)(1.0 - v73)) + v70;
            HIDWORD(v67) = 0;
            *(float *)&v67 = (float)((float)(1.0 - v73) * *(float *)v269.m128i_i32) + v72;
          }
          while ( v68 != v57 );
          v62 = v266.m128i_i32[0];
        }
        v78 = _mm_and_ps((__m128)v271.m128i_u32[0], (__m128)xmmword_7DA50);
        v78.m128_f32[0] = (float)(v78.m128_f32[0] - 0.22) + 0.079999998;
        v79 = (__m128)v267.m128i_u32[0];
        v79.m128_f32[0] = *(float *)v267.m128i_i32 - 0.2;
        v80 = _mm_and_ps(v79, (__m128)xmmword_7DA50);
        v80.m128_f32[0] = (float)(v80.m128_f32[0] - 0.16) + 0.079999998;
        if ( (v78.m128_f32[0] > 0.0 || v80.m128_f32[0] > 0.0)
          && (LODWORD(v81) = _mm_cmpge_ss(v78, (__m128)0LL).m128_u32[0] & v78.m128_i32[0],
              LODWORD(v82) = v80.m128_i32[0] & _mm_cmpge_ss(v80, (__m128)0LL).m128_u32[0],
              v83 = fsqrt((float)(v81 * v81) + (float)(v82 * v82)) - 0.079999998,
              v84 = 0.5 - (float)(v83 / 0.01171875),
              v84 < 1.0) )
        {
          v85 = 1.0;
          if ( v84 <= 0.0 )
          {
            v114 = (float)(v83 - 0.025) / 0.01171875;
            v84 = 0.0;
            if ( (float)(0.5 - v114) < 1.0 )
              v85 = fmaxf(0.5 - v114, 0.0);
          }
        }
        else
        {
          v84 = 1.0;
          v85 = 1.0;
        }
        v86 = fmaxf(v85 - v84, 0.0);
        v87 = 1.0 - fminf(v86 + v84, 1.0);
        v88 = (float)(v69 * v87) + v84;
        *(float *)&v67 = (float)(*(float *)&v67 * v87) + v86;
        if ( v263.m128i_i32[0] > 0 )
        {
          v266.m128i_i32[0] = v62;
          v89 = v267.m128i_i32[0];
          v90 = v287;
          do
          {
            v95 = v90[10].m128_i32[2];
            *(float *)v268.m128i_i32 = v88;
            v269.m128i_i32[0] = v67;
            v270.m128i_i32[0] = v89;
            v96 = `anonymous namespace'::sdf_capsule(
                    (__m128i)v271.m128i_u32[0],
                    *(float *)&v89,
                    v287[v95].m128_f32[0],
                    v287[v95].m128_f32[1],
                    v287[v95].m128_f32[3],
                    v287[v95].m128_f32[2]);
            v89 = v270.m128i_i32[0];
            v97 = 0.5 - (float)(v96 / 0.01171875);
            if ( v97 >= 1.0 )
            {
              v91 = 1.0;
              v92 = 1.0;
            }
            else
            {
              v91 = fmaxf(v97, 0.0);
              v98 = 0.5 - (float)((float)(v96 - 0.025) / 0.01171875);
              v92 = 1.0;
              if ( v98 < 1.0 )
                v92 = fmaxf(v98, 0.0);
            }
            v90 = (__m128 *)((char *)v90 + 4);
            v93 = fmaxf(v92 - v91, 0.0);
            v94 = fminf(v91 + v93, 1.0);
            v88 = (float)(*(float *)v268.m128i_i32 * (float)(1.0 - v94)) + v91;
            HIDWORD(v67) = 0;
            *(float *)&v67 = (float)((float)(1.0 - v94) * *(float *)v269.m128i_i32) + v93;
          }
          while ( v90 != v61 );
          v62 = v266.m128i_i32[0];
        }
        HIDWORD(v100) = HIDWORD(v67);
        v99 = (float)(1.0 - *(float *)&v67) * v88;
        *(float *)&v100 = *(float *)&v67 + v99;
        if ( (float)(*(float *)&v67 + v99) <= 0.0 )
        {
          LOBYTE(v103) = 0;
          LOBYTE(v102) = 0;
          LOBYTE(v101) = 0;
        }
        else
        {
          v101 = (int)(float)((float)((float)((float)(v254 * v99) + (float)(v257 * *(float *)&v67)) / *(float *)&v100)
                            * 255.0);
          v102 = (int)(float)((float)((float)((float)(v259 * v99) + (float)(v256 * *(float *)&v67)) / *(float *)&v100)
                            * 255.0);
          v103 = (int)(float)((float)((float)((float)(v99 * v258) + (float)(*(float *)&v67 * v255)) / *(float *)&v100)
                            * 255.0);
        }
        *(float *)&v100 = *(float *)&v100 * 255.0;
        *(_BYTE *)(v64 + 2) = v103;
        v64 += 4LL;
        *(_BYTE *)(v64 - 4) = v101;
        *(_BYTE *)(v64 - 3) = v102;
        *(_BYTE *)(v64 - 1) = (int)*(float *)&v100;
        ++v62;
      }
      while ( v62 != 128 );
      *(float *)&v58 = v259;
      *(float *)&v59 = v258;
      v60 = (__int64)v245;
      v56 = v246 + 1;
    }
    while ( v246 != 127 );
    v104 = (unsigned int)(v247 >> 1);
    v105 = 0;
    v106 = ((v247 & 1) + (v104 << 8) + 1) << 9;
    v107 = &v245[-512 * (unsigned __int64)(v247 & 1) + -131072 * v104];
    do
    {
      v108 = v106 - 512;
      do
      {
        *((_BYTE *)v278[0] + v108) = v107[v108];
        *((_BYTE *)v278[0] + v108 + 1) = v107[v108 + 1];
        *((_BYTE *)v278[0] + v108 + 2) = v107[v108 + 2];
        *((_BYTE *)v278[0] + v108 + 3) = v107[v108 + 3];
        v108 += 4LL;
      }
      while ( v106 != v108 );
      v105 += 128;
      v107 -= 512;
      v106 += 1024LL;
    }
    while ( v105 != 0x4000 );
    v3 = v247 + 1;
    operator delete(v245, 0x10000uLL);
  }
  while ( v247 != 3 );
  v277 = 0LL;
  *(_OWORD *)s1 = 0LL;
  lodepng::encode((__int64)s1, (__m128i **)v278, 0x100u, 0x100u, 6u, 8);
  if ( v278[0] )
    operator delete(v278[0], v279 - (unsigned __int64)v278[0]);
  v109 = s1[0];
  if ( (void *)a3 == (void *)(s1[1] - s1[0]) && !memcmp(s1[0], a2, a3) )
  {
    v112 = 1;
    v115 = v277 - (_QWORD)v109;
    goto LABEL_92;
  }
  v279 = 0LL;
  *(_OWORD *)v278 = 0LL;
  *(_OWORD *)v280 = 0LL;
  v281 = 0LL;
  if ( (unsigned int)lodepng::decode(
                       (__int64)v278,
                       &v272,
                       &v273,
                       a2,
                       a3,
                       6,
                       (__m128i)0LL,
                       v100,
                       (__m128i)LODWORD(v259),
                       (__m128i)LODWORD(v258),
                       8) )
  {
    v111 = v280[0];
    v112 = 0;
  }
  else
  {
    v110 = lodepng::decode(
             (__int64)v280,
             &v274,
             &v275,
             (_BYTE *)s1[0],
             s1[1] - s1[0],
             6,
             (__m128i)0LL,
             v100,
             (__m128i)LODWORD(v259),
             (__m128i)LODWORD(v258),
             8);
    v111 = v280[0];
    if ( !v110 && v272 == v274 && v273 == v275 )
    {
      v116 = 4 * v273 * v272;
      if ( v116 )
      {
        v117 = (v273 * v272 - 1) & 0x3FFFFFFF;
        if ( v117 <= 0xE || v116 == 4 )
        {
          v231 = 0;
          goto LABEL_102;
        }
        v118 = v117 + 1;
        v119 = (const __m128i *)v278[0];
        v120 = (const __m128i *)v280[0];
        v269 = 0LL;
        v121 = v118 >> 4;
        v271 = _mm_srli_epi16((__m128i)-1LL, 8u);
        v122 = _mm_srli_epi32((__m128i)-1LL, 0x1Fu);
        v270 = _mm_shuffle_epi32(_mm_cvtsi32_si128(2u), 0);
        do
        {
          v123 = _mm_loadu_si128(v119);
          v124 = _mm_loadu_si128(v119 + 1);
          v120 += 4;
          v119 += 4;
          v125 = _mm_loadu_si128(v119 - 1);
          v126 = _mm_load_si128(&v271);
          v127 = _mm_loadu_si128(v119 - 2);
          v128 = _mm_packus_epi16(_mm_srli_epi16(v123, 8u), _mm_srli_epi16(v124, 8u));
          v129 = _mm_packus_epi16(_mm_srli_epi16(v127, 8u), _mm_srli_epi16(v125, 8u));
          v130 = _mm_packus_epi16(_mm_and_si128(v128, v126), _mm_and_si128(v129, v126));
          v131 = _mm_packus_epi16(_mm_and_si128(v123, v126), _mm_and_si128(v124, v126));
          v132 = _mm_packus_epi16(_mm_and_si128(v127, v126), _mm_and_si128(v125, v126));
          v133 = _mm_unpacklo_epi8(v130, (__m128i)0LL);
          v134 = _mm_packus_epi16(_mm_and_si128(v131, v126), _mm_and_si128(v132, v126));
          v135 = _mm_packus_epi16(_mm_srli_epi16(v131, 8u), _mm_srli_epi16(v132, 8u));
          v136 = _mm_unpacklo_epi8(v135, (__m128i)0LL);
          v137 = _mm_unpackhi_epi8(v135, (__m128i)0LL);
          v138 = _mm_packus_epi16(_mm_srli_epi16(v128, 8u), _mm_srli_epi16(v129, 8u));
          v139 = _mm_packus_epi16(
                   _mm_srli_epi16(_mm_loadu_si128(v120 - 4), 8u),
                   _mm_srli_epi16(_mm_loadu_si128(v120 - 3), 8u));
          v140 = _mm_and_si128(v139, v126);
          v141 = _mm_packus_epi16(
                   _mm_srli_epi16(_mm_loadu_si128(v120 - 2), 8u),
                   _mm_srli_epi16(_mm_loadu_si128(v120 - 1), 8u));
          v142 = _mm_and_si128(v141, v126);
          v143 = _mm_unpacklo_epi16(v133, (__m128i)0LL);
          v144 = _mm_packus_epi16(v140, v142);
          v145 = _mm_unpackhi_epi8(v144, (__m128i)0LL);
          v146 = _mm_unpacklo_epi8(v144, (__m128i)0LL);
          v147 = _mm_packus_epi16(_mm_srli_epi16(v139, 8u), _mm_srli_epi16(v141, 8u));
          v148 = _mm_sub_epi32(_mm_unpackhi_epi16(v133, (__m128i)0LL), _mm_unpackhi_epi16(v146, (__m128i)0LL));
          v149 = _mm_sub_epi32(v143, _mm_unpacklo_epi16(v146, (__m128i)0LL));
          v150 = _mm_unpacklo_epi8(v147, (__m128i)0LL);
          v151 = _mm_srai_epi32(v148, 0x1Fu);
          v152 = _mm_unpackhi_epi8(v147, (__m128i)0LL);
          v153 = _mm_srai_epi32(v149, 0x1Fu);
          v154 = _mm_sub_epi32(_mm_xor_si128(v148, v151), v151);
          v155 = _mm_unpackhi_epi8(v130, (__m128i)0LL);
          v265 = v154;
          v268 = _mm_sub_epi32(_mm_xor_si128(v149, v153), v153);
          v156 = _mm_sub_epi32(_mm_unpackhi_epi16(v155, (__m128i)0LL), _mm_unpackhi_epi16(v145, (__m128i)0LL));
          v157 = _mm_sub_epi32(_mm_unpacklo_epi16(v155, (__m128i)0LL), _mm_unpacklo_epi16(v145, (__m128i)0LL));
          v158 = _mm_load_si128(&v271);
          v159 = _mm_srai_epi32(v156, 0x1Fu);
          v160 = _mm_srai_epi32(v157, 0x1Fu);
          v161 = _mm_sub_epi32(_mm_xor_si128(v156, v159), v159);
          v162 = _mm_loadu_si128(v120 - 4);
          v263 = v161;
          v264 = (__m128)_mm_sub_epi32(_mm_xor_si128(v157, v160), v160);
          v163 = _mm_packus_epi16(_mm_and_si128(v162, v158), _mm_and_si128(_mm_loadu_si128(v120 - 3), v158));
          v164 = _mm_packus_epi16(
                   _mm_and_si128(_mm_loadu_si128(v120 - 2), v158),
                   _mm_and_si128(_mm_loadu_si128(v120 - 1), v158));
          v165 = v136;
          v166 = _mm_packus_epi16(_mm_srli_epi16(v163, 8u), _mm_srli_epi16(v164, 8u));
          v167 = _mm_unpackhi_epi8(v166, (__m128i)0LL);
          v168 = _mm_unpacklo_epi8(v166, (__m128i)0LL);
          v169 = _mm_sub_epi32(_mm_unpackhi_epi16(v136, (__m128i)0LL), _mm_unpackhi_epi16(v168, (__m128i)0LL));
          v170 = _mm_sub_epi32(_mm_unpacklo_epi16(v165, (__m128i)0LL), _mm_unpacklo_epi16(v168, (__m128i)0LL));
          v171 = _mm_srai_epi32(v169, 0x1Fu);
          v172 = _mm_srai_epi32(v170, 0x1Fu);
          v173 = _mm_sub_epi32(_mm_xor_si128(v170, v172), v172);
          v174 = _mm_sub_epi32(_mm_xor_si128(v169, v171), v171);
          v175 = _mm_sub_epi32(_mm_unpacklo_epi16(v137, (__m128i)0LL), _mm_unpacklo_epi16(v167, (__m128i)0LL));
          v176 = _mm_sub_epi32(_mm_unpackhi_epi16(v137, (__m128i)0LL), _mm_unpackhi_epi16(v167, (__m128i)0LL));
          v177 = _mm_srai_epi32(v175, 0x1Fu);
          v178 = _mm_sub_epi32(_mm_xor_si128(v175, v177), v177);
          v179 = _mm_srai_epi32(v176, 0x1Fu);
          v180 = _mm_xor_si128(v176, v179);
          v181 = _mm_load_si128(&v271);
          v182 = _mm_sub_epi32(v180, v179);
          v183 = _mm_packus_epi16(_mm_and_si128(v163, v181), _mm_and_si128(v164, v181));
          v184 = v134;
          v185 = _mm_sub_epi16(_mm_unpackhi_epi8(v134, (__m128i)0LL), _mm_unpackhi_epi8(v183, (__m128i)0LL));
          v186 = _mm_sub_epi16(_mm_unpacklo_epi8(v184, (__m128i)0LL), _mm_unpacklo_epi8(v183, (__m128i)0LL));
          v187 = _mm_max_epi16(v185, _mm_sub_epi16((__m128i)0LL, v185));
          v188 = _mm_max_epi16(_mm_sub_epi16((__m128i)0LL, v186), v186);
          v189 = _mm_srai_epi16(v188, 0xFu);
          v190 = _mm_unpacklo_epi16(v188, v189);
          v191 = _mm_unpackhi_epi16(v188, v189);
          v192 = _mm_srai_epi16(v187, 0xFu);
          v193 = _mm_unpacklo_epi16(v187, v192);
          v194 = _mm_unpackhi_epi16(v187, v192);
          v195 = _mm_load_si128(&v270);
          v267 = v194;
          v266 = _mm_cmpgt_epi32(v195, v190);
          v262 = _mm_cmpgt_epi32(v195, v191);
          v261 = _mm_cmpgt_epi32(v195, v193);
          v260 = _mm_cmpgt_epi32(v195, v194);
          v196 = _mm_unpacklo_epi8(v138, (__m128i)0LL);
          v197 = _mm_sub_epi32(_mm_unpackhi_epi16(v196, (__m128i)0LL), _mm_unpackhi_epi16(v150, (__m128i)0LL));
          v198 = _mm_sub_epi32(_mm_unpacklo_epi16(v196, (__m128i)0LL), _mm_unpacklo_epi16(v150, (__m128i)0LL));
          v199 = _mm_srai_epi32(v198, 0x1Fu);
          v200 = _mm_or_si128(
                   _mm_cmpgt_epi32(v173, v122),
                   _mm_and_si128(
                     _mm_cmpgt_epi32(_mm_load_si128(&v270), v173),
                     _mm_cmpgt_epi32(_mm_sub_epi32(_mm_xor_si128(v198, v199), v199), v122)));
          v201 = _mm_load_si128(&v270);
          v202 = _mm_and_si128(_mm_and_si128(_mm_cmpgt_epi32(v201, v268), v266), v200);
          v203 = _mm_or_si128(
                   _mm_and_si128(_mm_cmpgt_epi32(_mm_load_si128(&v268), v122), v266),
                   _mm_cmpgt_epi32(v190, v122));
          v204 = _mm_srai_epi32(v197, 0x1Fu);
          v205 = _mm_and_si128(_mm_or_si128(v203, v202), v122);
          v206 = _mm_and_si128(
                   _mm_cmpgt_epi32(v201, v174),
                   _mm_cmpgt_epi32(_mm_sub_epi32(_mm_xor_si128(v197, v204), v204), v122));
          v207 = v174;
          v208 = _mm_load_si128(&v265);
          v209 = _mm_load_si128(&v262);
          v210 = _mm_load_si128(&v263);
          v211 = _mm_and_si128(
                   _mm_and_si128(_mm_cmpgt_epi32(v201, v208), v209),
                   _mm_or_si128(_mm_cmpgt_epi32(v207, v122), v206));
          v212 = _mm_and_si128(_mm_cmpgt_epi32(v208, v122), v209);
          si128 = _mm_load_si128((const __m128i *)&v264);
          v214 = _mm_or_si128(v212, _mm_cmpgt_epi32(v191, v122));
          v215 = v205;
          v216 = _mm_load_si128(&v261);
          v217 = _mm_or_si128(v211, v214);
          v218 = _mm_unpackhi_epi8(v138, (__m128i)0LL);
          v219 = _mm_unpackhi_epi16(v218, (__m128i)0LL);
          v220 = _mm_sub_epi32(v215, v217);
          v221 = _mm_sub_epi32(_mm_unpacklo_epi16(v218, (__m128i)0LL), _mm_unpacklo_epi16(v152, (__m128i)0LL));
          v222 = _mm_sub_epi32(v219, _mm_unpackhi_epi16(v152, (__m128i)0LL));
          v223 = _mm_srai_epi32(v221, 0x1Fu);
          v224 = _mm_or_si128(
                   _mm_and_si128(
                     _mm_or_si128(
                       _mm_and_si128(
                         _mm_cmpgt_epi32(_mm_sub_epi32(_mm_xor_si128(v221, v223), v223), v122),
                         _mm_cmpgt_epi32(v201, v178)),
                       _mm_cmpgt_epi32(v178, v122)),
                     _mm_and_si128(_mm_cmpgt_epi32(v201, si128), v216)),
                   _mm_or_si128(_mm_and_si128(_mm_cmpgt_epi32(si128, v122), v216), _mm_cmpgt_epi32(v193, v122)));
          v225 = _mm_srai_epi32(v222, 0x1Fu);
          v226 = _mm_and_si128(
                   _mm_cmpgt_epi32(_mm_sub_epi32(_mm_xor_si128(v222, v225), v225), v122),
                   _mm_cmpgt_epi32(v201, v182));
          v227 = v201;
          v228 = _mm_load_si128(&v260);
          v229 = _mm_add_epi32(
                   _mm_add_epi32(
                     v220,
                     _mm_sub_epi32(
                       _mm_and_si128(v224, v122),
                       _mm_or_si128(
                         _mm_and_si128(
                           _mm_or_si128(v226, _mm_cmpgt_epi32(v182, v122)),
                           _mm_and_si128(_mm_cmpgt_epi32(v227, v210), v228)),
                         _mm_or_si128(
                           _mm_and_si128(_mm_cmpgt_epi32(v210, v122), v228),
                           _mm_cmpgt_epi32(_mm_load_si128(&v267), v122))))),
                   v269);
          v269 = v229;
        }
        while ( (char *)v280[0] + 64 * (unsigned __int64)(v118 >> 4) != (char *)v120 );
        v230 = _mm_add_epi32(_mm_srli_si128(v229, 8), v229);
        v110 = _mm_cvtsi128_si32(_mm_add_epi32(v230, _mm_srli_si128(v230, 4)));
        if ( v118 != 16 * v121 )
        {
          v231 = v121 << 6;
LABEL_102:
          v232 = v231 + 1;
          v233 = v231;
          v234 = v231 + 2;
          v235 = (unsigned __int8 *)v278[0] + v232;
          v236 = (unsigned __int8 *)v280[0] + v232;
          do
          {
            v237 = &v236[-v232];
            v238 = &v235[-v232];
            v239 = v235[v231 - v232] - v236[v231 - v232];
            if ( v236[v231 - v232] - v235[v231 - v232] >= 0 )
              v239 = v236[v231 - v232] - v235[v231 - v232];
            if ( v239 > 1 )
              goto LABEL_103;
            v240 = *v235 - *v236;
            if ( *v236 - *v235 >= 0 )
              v240 = *v236 - *v235;
            if ( v240 > 1 )
              goto LABEL_103;
            v241 = v238[v234] - v237[v234];
            if ( v237[v234] - v238[v234] >= 0 )
              v241 = v237[v234] - v238[v234];
            if ( v241 > 1 )
              goto LABEL_103;
            v242 = v231 + 3;
            v243 = v238[v242] - v237[v242];
            v244 = v237[v242] - v238[v242];
            if ( v244 >= 0 )
              v243 = v244;
            if ( v243 > 1 )
LABEL_103:
              ++v110;
            v233 += 4;
            v235 += 4;
            v236 += 4;
          }
          while ( v233 < v116 );
        }
        v112 = v110 <= 0x64;
      }
      else
      {
        v112 = 1;
      }
    }
    else
    {
      v112 = 0;
    }
  }
  if ( v111 )
    operator delete(v111, v281 - (_QWORD)v111);
  if ( v278[0] )
    operator delete(v278[0], v279 - (unsigned __int64)v278[0]);
  v109 = s1[0];
  if ( s1[0] )
  {
    v115 = v277 - (unsigned __int64)s1[0];
LABEL_92:
    operator delete(v109, v115);
  }
  return v112;
}


// --- Function: _ZNSt12_Vector_baseIhSaIhEED2Ev ---
void __fastcall std::_Vector_base<unsigned char>::~_Vector_base(__int64 a1)
{
  void *v2; // rdi

  v2 = *(void **)a1;
  if ( v2 )
    operator delete(v2, *(_QWORD *)(a1 + 16) - (_QWORD)v2);
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


