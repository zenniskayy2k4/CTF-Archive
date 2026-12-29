// --- Function: .init_proc ---
__int64 (*init_proc())(void)
{
  __int64 (*result)(void); // rax

  result = off_409FC0;
  if ( off_409FC0 )
    return (__int64 (*)(void))off_409FC0();
  return result;
}


// --- Function: .__errno_location ---
// attributes: thunk
int *__errno_location(void)
{
  return off_40A000();
}


// --- Function: sub_402040 ---
// attributes: thunk
__int64 sub_402040()
{
  return off_40A008();
}


// --- Function: sub_402046 ---
__int64 sub_402046()
{
  return qword_409FF8();
}


// --- Function: ._ZNSolsEPSt15basic_streambufIcSt11char_traitsIcEE ---
// attributes: thunk
__int64 std::ostream::operator<<()
{
  return off_40A010();
}


// --- Function: ._ZNSt13basic_filebufIcSt11char_traitsIcEE5closeEv ---
// attributes: thunk
__int64 std::filebuf::close()
{
  return off_40A018();
}


// --- Function: ._ZNSt14basic_ifstreamIcSt11char_traitsIcEED1Ev ---
// attributes: thunk
__int64 std::ifstream::~ifstream()
{
  return off_40A020();
}


// --- Function: ._ZNSt8ios_baseC2Ev ---
// attributes: thunk
__int64 __fastcall std::ios_base::ios_base(std::ios_base *this)
{
  return off_40A028(this);
}


// --- Function: .nanosleep ---
// attributes: thunk
int nanosleep(const struct timespec *requested_time, struct timespec *remaining)
{
  return off_40A030(requested_time, remaining);
}


// --- Function: ._ZNSt8ios_baseD2Ev ---
// attributes: thunk
void __fastcall std::ios_base::~ios_base(std::ios_base *this)
{
  off_40A038(this);
}


// --- Function: .__cxa_begin_catch ---
// attributes: thunk
void *__fastcall __cxa_begin_catch(void *a1)
{
  return off_40A040(a1);
}


// --- Function: .strlen ---
// attributes: thunk
size_t strlen(const char *s)
{
  return off_40A048(s);
}


// --- Function: .__cxa_allocate_exception ---
// attributes: thunk
void *__fastcall __cxa_allocate_exception(size_t thrown_size)
{
  return off_40A050(thrown_size);
}


// --- Function: .__cxa_guard_abort ---
// attributes: thunk
void __fastcall __cxa_guard_abort(__guard *a1)
{
  off_40A058(a1);
}


// --- Function: .__cxa_guard_release ---
// attributes: thunk
void __fastcall __cxa_guard_release(__guard *a1)
{
  off_40A060(a1);
}


// --- Function: .ptrace ---
// attributes: thunk
__int64 ptrace(enum __ptrace_request request, ...)
{
  return off_40A068(request);
}


// --- Function: .__cxa_atexit ---
// attributes: thunk
int __fastcall __cxa_atexit(void (__fastcall *lpfunc)(void *), void *obj, void *lpdso_handle)
{
  return off_40A070(lpfunc, obj, lpdso_handle);
}


// --- Function: ._ZNSt13basic_filebufIcSt11char_traitsIcEE4openEPKcSt13_Ios_Openmode ---
// attributes: thunk
__int64 std::filebuf::open()
{
  return off_40A078();
}


// --- Function: ._ZNSt13random_device7_M_finiEv ---
// attributes: thunk
__int64 __fastcall std::random_device::_M_fini(std::random_device *this)
{
  return off_40A080(this);
}


// --- Function: ._ZStlsISt11char_traitsIcEERSt13basic_ostreamIcT_ES5_PKc ---
// attributes: thunk
__int64 std::operator<<<std::char_traits<char>>()
{
  return off_40A088();
}


// --- Function: ._ZdlPvm ---
// attributes: thunk
void __fastcall operator delete(void *a1, unsigned __int64 a2)
{
  off_40A090(a1, a2);
}


// --- Function: .isalnum ---
// attributes: thunk
int isalnum(int a1)
{
  return off_40A098(a1);
}


// --- Function: ._ZNSt13basic_filebufIcSt11char_traitsIcEEC1Ev ---
// attributes: thunk
__int64 std::filebuf::basic_filebuf()
{
  return off_40A0A0();
}


// --- Function: .__stack_chk_fail ---
// attributes: thunk
void __noreturn __stack_chk_fail()
{
  off_40A0A8();
}


// --- Function: ._ZSt16__ostream_insertIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_PKS3_l ---
// attributes: thunk
__int64 std::__ostream_insert<char,std::char_traits<char>>()
{
  return off_40A0B0();
}


// --- Function: ._ZNKSt5ctypeIcE13_M_widen_initEv ---
// attributes: thunk
__int64 std::ctype<char>::_M_widen_init()
{
  return off_40A0B8();
}


// --- Function: .exit ---
// attributes: thunk
void __noreturn exit(int status)
{
  off_40A0C0(status);
}


// --- Function: ._ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_disposeEv ---
// attributes: thunk
__int64 std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>::_M_dispose()
{
  return off_40A0C8();
}


// --- Function: ._ZSt16__throw_bad_castv ---
// attributes: thunk
void __noreturn std::__throw_bad_cast(void)
{
  off_40A0D0();
}


// --- Function: ._ZNSt9basic_iosIcSt11char_traitsIcEE4initEPSt15basic_streambufIcS1_E ---
// attributes: thunk
__int64 std::ios::init()
{
  return off_40A0D8();
}


// --- Function: ._ZNSt13random_device9_M_getvalEv ---
// attributes: thunk
__int64 __fastcall std::random_device::_M_getval(std::random_device *this)
{
  return off_40A0E0(this);
}


// --- Function: .strcmp ---
// attributes: thunk
int strcmp(const char *s1, const char *s2)
{
  return off_40A0E8(s1, s2);
}


// --- Function: ._ZNSt6localeD1Ev ---
// attributes: thunk
void __fastcall std::locale::~locale(std::locale *this)
{
  off_40A0F0(this);
}


// --- Function: .fprintf ---
// attributes: thunk
int fprintf(FILE *stream, const char *format, ...)
{
  return off_40A0F8(stream, format);
}


// --- Function: ._Unwind_GetLanguageSpecificData ---
// attributes: thunk
void *_Unwind_GetLanguageSpecificData(struct _Unwind_Context *a1)
{
  return off_40A100(a1);
}


// --- Function: ._ZNSt13basic_filebufIcSt11char_traitsIcEED1Ev ---
// attributes: thunk
__int64 std::filebuf::~filebuf()
{
  return off_40A108();
}


// --- Function: .__cxa_end_catch ---
// attributes: thunk
void __cxa_end_catch(void)
{
  off_40A110();
}


// --- Function: ._ZNSt13random_device7_M_initERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE ---
// attributes: thunk
__int64 std::random_device::_M_init()
{
  return off_40A118();
}


// --- Function: ._ZNSt9basic_iosIcSt11char_traitsIcEE5clearESt12_Ios_Iostate ---
// attributes: thunk
__int64 std::ios::clear()
{
  return off_40A120();
}


// --- Function: .__cxa_throw ---
// attributes: thunk
void __fastcall __noreturn __cxa_throw(void *a1, struct type_info *lptinfo, void (__fastcall *a3)(void *))
{
  off_40A128(a1, lptinfo, a3);
}


// --- Function: ._ZNSolsEi ---
// attributes: thunk
__int64 std::ostream::operator<<()
{
  return off_40A130();
}


// --- Function: ._Unwind_Resume ---
// attributes: thunk
void __noreturn _Unwind_Resume(struct _Unwind_Exception *a1)
{
  off_40A138(a1);
}


// --- Function: ._Unwind_SetIP ---
// attributes: thunk
void _Unwind_SetIP(struct _Unwind_Context *a1, _Unwind_Ptr a2)
{
  off_40A140(a1, a2);
}


// --- Function: .__cxa_guard_acquire ---
// attributes: thunk
int __fastcall __cxa_guard_acquire(__guard *a1)
{
  return off_40A148(a1);
}


// --- Function: ._ZSt7getlineIcSt11char_traitsIcESaIcEERSt13basic_istreamIT_T0_ES7_RNSt7__cxx1112basic_stringIS4_S5_T1_EES4_ ---
// attributes: thunk
__int64 std::getline<char,std::char_traits<char>,std::allocator<char>>()
{
  return off_40A150();
}


// --- Function: ._ZNSt12__basic_fileIcED1Ev ---
// attributes: thunk
__int64 std::__basic_file<char>::~__basic_file()
{
  return off_40A158();
}


// --- Function: sub_402318 ---
void __noreturn sub_402318()
{
  _DWORD *exception; // rax

  exception = __cxa_allocate_exception(4uLL);
  *exception = 4919;
  __cxa_throw(exception, (struct type_info *)&`typeinfo for'int, 0LL);
}


// --- Function: sub_4023ED ---
void __noreturn sub_4023ED()
{
  sub_402318();
}


// --- Function: sub_402EC0 ---
int sub_402EC0()
{
  return __cxa_atexit(lpfunc, &s, &unk_40A168);
}


// --- Function: start ---
// positive sp value has been detected, the output may be wrong!
void __fastcall __noreturn start(__int64 a1, __int64 a2, __int64 a3)
{
  __int64 v3; // rax
  __int64 v4; // rsi
  __int64 v5; // [rsp-8h] [rbp-8h] BYREF
  void *retaddr; // [rsp+0h] [rbp+0h] BYREF

  v4 = v5;
  v5 = v3;
  ((void (__fastcall *)(int (__fastcall *)(int, char **, char **), __int64, void **, _QWORD, _QWORD, __int64, __int64 *))off_409FB0)(
    main,
    v4,
    &retaddr,
    0LL,
    0LL,
    a3,
    &v5);
  __halt();
}


// --- Function: sub_402F20 ---
void *sub_402F20()
{
  return &unk_40A1B0;
}


// --- Function: nullsub_1 ---
void nullsub_1()
{
  ;
}


// --- Function: sub_402F90 ---
void *sub_402F90()
{
  void *result; // rax

  if ( !byte_40A418 )
  {
    result = sub_402F20();
    byte_40A418 = 1;
  }
  return result;
}


// --- Function: sub_402FC0 ---
void sub_402FC0()
{
  nullsub_1();
}


// --- Function: sub_402FD0 ---
unsigned __int64 sub_402FD0()
{
  __int64 *v0; // rax
  __int64 v1; // rcx
  unsigned __int64 v2; // rdx
  __m128i v4; // xmm3
  __m128i v5; // xmm5
  __m128i v6; // xmm4
  __m128i si128; // xmm1
  __m128i v8; // xmm0
  __m128i v9; // xmm0
  __m128i v10; // xmm1
  __m128i v11; // xmm2
  __m128i v12; // xmm0
  __int64 *v13; // rax
  __m128i v14; // xmm1
  __m128i v15; // xmm0
  __m128i v16; // xmm2
  __m128i v17; // xmm1
  __m128i v18; // xmm0

  v0 = qword_40A440;
  if ( (unsigned __int64)qword_40B7C0 > 0x26F )
  {
    v4 = _mm_unpacklo_epi64((__m128i)1uLL, (__m128i)1uLL);
    v5 = _mm_unpacklo_epi64((__m128i)0x7FFFFFFFuLL, (__m128i)0x7FFFFFFFuLL);
    v6 = _mm_unpacklo_epi64((__m128i)0xFFFFFFFF80000000LL, (__m128i)0xFFFFFFFF80000000LL);
    do
    {
      si128 = _mm_load_si128((const __m128i *)v0);
      v8 = _mm_loadu_si128((const __m128i *)(v0 + 1));
      v0 += 2;
      v9 = _mm_or_si128(_mm_and_si128(si128, v6), _mm_and_si128(v8, v5));
      v10 = _mm_and_si128(v9, v4);
      v11 = _mm_xor_si128(_mm_loadu_si128((const __m128i *)(v0 + 395)), _mm_srli_epi64(v9, 1u));
      v12 = _mm_sub_epi64(
              _mm_slli_epi64(
                _mm_sub_epi64(
                  _mm_slli_epi64(
                    _mm_add_epi64(
                      _mm_slli_epi64(
                        _mm_add_epi64(_mm_slli_epi64(_mm_add_epi64(_mm_slli_epi64(v10, 3u), v10), 9u), v10),
                        5u),
                      v10),
                    2u),
                  v10),
                3u),
              v10);
      *((__m128i *)v0 - 1) = _mm_xor_si128(
                               v11,
                               _mm_sub_epi64(_mm_slli_epi64(_mm_add_epi64(v12, _mm_slli_epi64(v12, 4u)), 5u), v10));
    }
    while ( v0 != &qword_40A440[226] );
    qword_40AB50 = qword_40B7B8 ^ ((qword_40AB50 & 0xFFFFFFFF80000000LL | qword_40AB58 & 0x7FFFFFFF) >> 1) ^ -(qword_40AB58 & 1) & 0x9908B0DF;
    v13 = &qword_40AB58;
    do
    {
      v14 = _mm_load_si128((const __m128i *)(v13 + 1));
      v15 = _mm_loadu_si128((const __m128i *)v13);
      v13 += 2;
      v16 = _mm_or_si128(_mm_and_si128(v14, v5), _mm_and_si128(v15, v6));
      v17 = _mm_and_si128(v16, v4);
      v18 = _mm_sub_epi64(
              _mm_slli_epi64(
                _mm_sub_epi64(
                  _mm_slli_epi64(
                    _mm_add_epi64(
                      _mm_slli_epi64(
                        _mm_add_epi64(_mm_slli_epi64(_mm_add_epi64(_mm_slli_epi64(v17, 3u), v17), 9u), v17),
                        5u),
                      v17),
                    2u),
                  v17),
                3u),
              v17);
      *((__m128i *)v13 - 1) = _mm_xor_si128(
                                _mm_xor_si128(_mm_srli_epi64(v16, 1u), *(__m128i *)(v13 - 229)),
                                _mm_sub_epi64(_mm_slli_epi64(_mm_add_epi64(v18, _mm_slli_epi64(v18, 4u)), 5u), v17));
    }
    while ( v13 != &qword_40AB58 + 396 );
    v2 = qword_40A440[0];
    v1 = 1LL;
    qword_40B7B8 = qword_40B0A0 ^ ((qword_40A440[0] & 0x7FFFFFFF | qword_40B7B8 & 0xFFFFFFFF80000000LL) >> 1) ^ -(qword_40A440[0] & 1) & 0x9908B0DF;
  }
  else
  {
    v1 = qword_40B7C0 + 1;
    v2 = qword_40A440[qword_40B7C0];
  }
  qword_40B7C0 = v1;
  return (((((((unsigned int)v2 ^ (unsigned int)(v2 >> 11)) << 7) & 0x9D2C5680 ^ (unsigned int)v2 ^ (unsigned int)(v2 >> 11)) << 15) & 0xEFC60000 ^ (((unsigned int)v2 ^ (unsigned int)(v2 >> 11)) << 7) & 0x9D2C5680 ^ v2 ^ (unsigned int)(v2 >> 11)) >> 18) ^ (((((unsigned int)v2 ^ (unsigned int)(v2 >> 11)) << 7) & 0x9D2C5680 ^ (unsigned int)v2 ^ (unsigned int)(v2 >> 11)) << 15) & 0xEFC60000 ^ (((unsigned int)v2 ^ (unsigned int)(v2 >> 11)) << 7) & 0x9D2C5680 ^ v2 ^ (unsigned int)(v2 >> 11);
}


// --- Function: sub_403230 ---
__int64 __fastcall sub_403230(int a1, int a2)
{
  unsigned __int64 v2; // rbx
  unsigned __int64 v3; // rdx
  __int64 v4; // r8
  unsigned __int64 v5; // rdx
  __int64 v6; // r8
  unsigned __int64 v7; // rdx
  __int64 v8; // r8
  unsigned __int64 v9; // rdx
  __int64 v10; // r8
  unsigned __int64 v11; // rdx
  __int64 v12; // r8
  unsigned __int64 v13; // rdx
  __int64 v14; // r8
  unsigned __int64 v15; // rdx
  __int64 v16; // r8
  unsigned __int64 v17; // rdx
  __int64 v18; // r8
  unsigned __int64 v19; // rdx
  __int64 v20; // r8
  unsigned __int64 v21; // rax
  _BOOL8 v22; // rdx
  unsigned __int64 v24; // rax
  unsigned __int64 v25; // rbx
  unsigned __int64 v26; // rcx
  unsigned __int64 v27; // rax
  unsigned int v28; // er8

  v2 = a2 - (__int64)a1;
  if ( v2 <= 0xFFFFFFFE )
  {
    v24 = sub_402FD0();
    v25 = v2 + 1;
    v26 = v25 * v24;
    if ( (int)v25 * (int)v24 < (unsigned int)v25 && (unsigned int)v26 < -(int)v25 % (unsigned int)v25 )
    {
      do
      {
        v27 = sub_402FD0();
        v26 = v25 * v27;
      }
      while ( (int)v25 * (int)v27 < v28 );
    }
    return (unsigned int)(a1 + HIDWORD(v26));
  }
  else if ( v2 == 0xFFFFFFFF )
  {
    return a1 + (unsigned int)sub_402FD0();
  }
  else
  {
    while ( 1 )
    {
      do
      {
        sub_403230(0LL, 0xFFFFFFFFLL);
        v3 = sub_402FD0();
      }
      while ( __CFADD__(v3, v4 << 32) );
      v5 = sub_402FD0();
      if ( !__CFADD__(v5, v6 << 32) )
      {
        v7 = sub_402FD0();
        if ( !__CFADD__(v7, v8 << 32) )
        {
          v9 = sub_402FD0();
          if ( !__CFADD__(v9, v10 << 32) )
          {
            v11 = sub_402FD0();
            if ( !__CFADD__(v11, v12 << 32) )
            {
              v13 = sub_402FD0();
              if ( !__CFADD__(v13, v14 << 32) )
              {
                v15 = sub_402FD0();
                if ( !__CFADD__(v15, v16 << 32) )
                {
                  v17 = sub_402FD0();
                  if ( !__CFADD__(v17, v18 << 32) )
                  {
                    v19 = sub_402FD0();
                    v21 = v19 + (v20 << 32);
                    v22 = __CFADD__(v19, v20 << 32);
                    if ( v2 >= v21 && !v22 )
                      break;
                  }
                }
              }
            }
          }
        }
      }
    }
    return (unsigned int)(a1 + v21);
  }
}


// --- Function: func ---
void __fastcall func(void *a1)
{
  std::random_device::_M_fini((std::random_device *)a1);
}


// --- Function: sub_4033D0 ---
__int64 sub_4033D0()
{
  const char **v0; // r12
  int v1; // ebx
  __int64 result; // rax

  v0 = (const char **)&off_409B00;
  v1 = 1;
  std::__ostream_insert<char,std::char_traits<char>>();
  while ( 1 )
  {
    std::__ostream_insert<char,std::char_traits<char>>();
    std::ostream::operator<<();
    std::__ostream_insert<char,std::char_traits<char>>();
    if ( *v0 )
    {
      strlen(*v0);
      std::__ostream_insert<char,std::char_traits<char>>();
    }
    else
    {
      std::ios::clear();
    }
    std::__ostream_insert<char,std::char_traits<char>>();
    if ( v0[1] )
    {
      strlen(v0[1]);
      std::__ostream_insert<char,std::char_traits<char>>();
    }
    else
    {
      std::ios::clear();
    }
    std::__ostream_insert<char,std::char_traits<char>>();
    std::ostream::operator<<();
    result = std::__ostream_insert<char,std::char_traits<char>>();
    if ( v1 == 8 )
      break;
    v0 += 3;
    ++v1;
  }
  return result;
}


// --- Function: sub_403540 ---
__int64 __fastcall sub_403540(__int64 a1, const char *a2)
{
  __int64 v3; // rax
  __int64 v4; // rax
  __int64 v5; // rdi
  _QWORD *v6; // rax
  __int64 v8; // [rsp+8h] [rbp-18h]

  strlen(a2);
  std::__ostream_insert<char,std::char_traits<char>>();
  *(_BYTE *)(a1 + 16) = 0;
  *(_QWORD *)a1 = a1 + 16;
  v3 = std::cin;
  *(_QWORD *)(a1 + 8) = 0LL;
  v4 = *(_QWORD *)(v3 - 24);
  v5 = *(__int64 *)((char *)&std::cin + v4 + 240);
  if ( !v5 )
    std::__throw_bad_cast();
  if ( !*(_BYTE *)(v5 + 56) )
  {
    v8 = *(__int64 *)((char *)&std::cin + v4 + 240);
    std::ctype<char>::_M_widen_init();
    (*(void (__fastcall **)(__int64, __int64))(*(_QWORD *)v8 + 48LL))(v8, 10LL);
  }
  v6 = (_QWORD *)std::getline<char,std::char_traits<char>,std::allocator<char>>();
  if ( (*((_BYTE *)v6 + *(_QWORD *)(*v6 - 24LL) + 32) & 5) != 0 )
  {
    std::__ostream_insert<char,std::char_traits<char>>();
    exit(0);
  }
  return a1;
}


// --- Function: sub_403620 ---
unsigned __int64 sub_403620()
{
  _QWORD *v0; // rbx
  __int64 v1; // rax
  __int64 v2; // rax
  void *v4; // [rsp+10h] [rbp-220h]
  __int64 v5; // [rsp+18h] [rbp-218h]
  void *v6; // [rsp+20h] [rbp-210h]
  char v7[48]; // [rsp+58h] [rbp-1D8h] BYREF
  __int64 v8[28]; // [rsp+110h] [rbp-120h] BYREF
  __int16 v9; // [rsp+1F0h] [rbp-40h]
  __int128 v10; // [rsp+1F8h] [rbp-38h]
  __int128 v11; // [rsp+208h] [rbp-28h]
  unsigned __int64 v12; // [rsp+218h] [rbp-18h]

  v12 = __readfsqword(0x28u);
  std::ios_base::ios_base((std::ios_base *)v8);
  v0 = (_QWORD *)qword_409D48;
  v9 = 0;
  v10 = 0LL;
  v11 = 0LL;
  v8[0] = (__int64)&unk_409BE0;
  v1 = *(_QWORD *)(qword_409D48 - 24);
  v8[27] = 0LL;
  v4 = (void *)qword_409D48;
  *(void **)((char *)&v4 + v1) = (void *)qword_409D50;
  v5 = 0LL;
  std::ios::init();
  v4 = &unk_409C88;
  v8[0] = (__int64)&unk_409C88 + 40;
  std::filebuf::basic_filebuf();
  std::ios::init();
  std::filebuf::open();
  std::ios::clear();
  std::ostream::operator<<();
  v4 = &unk_409C88;
  v8[0] = (__int64)&unk_409C88 + 40;
  v6 = &unk_409CD0;
  std::filebuf::close();
  std::__basic_file<char>::~__basic_file();
  v6 = &unk_409C00;
  std::locale::~locale((std::locale *)v7);
  v2 = *(v0 - 3);
  v4 = v0;
  *(void **)((char *)&v4 + v2) = (void *)qword_409D50;
  v8[0] = (__int64)&unk_409BE0;
  v5 = 0LL;
  std::ios_base::~ios_base((std::ios_base *)v8);
  return v12 - __readfsqword(0x28u);
}


// --- Function: sub_403830 ---
__int64 __fastcall sub_403830(int a1, char a2, __int64 a3, __int64 a4, struct _Unwind_Context *a5)
{
  unsigned __int8 *LanguageSpecificData; // rax
  unsigned __int8 *v8; // rsi
  int v9; // er8
  unsigned __int8 v10; // dl
  __int64 result; // rax
  char v12; // al
  __int64 v13; // rdi
  __int64 v14; // rax

  LanguageSpecificData = (unsigned __int8 *)_Unwind_GetLanguageSpecificData(a5);
  v8 = LanguageSpecificData;
  if ( !LanguageSpecificData )
    return 8LL;
  v9 = *LanguageSpecificData;
  v10 = *LanguageSpecificData;
  if ( ((a1 << *LanguageSpecificData) & dword_40CBB8) != 0 )
    return 8LL;
  result = 6LL;
  if ( (a2 & 1) != 0 )
    return result;
  if ( (a2 & 2) == 0 )
    return 8LL;
  v12 = v8[1];
  v13 = *((_QWORD *)v8 + 1);
  byte_40CB81 = v9;
  byte_40CB80 = v12;
  if ( (unsigned __int8)(v9 - 1) > 7u )
    v14 = v13 ^ 0x350204E9B5974F40LL;
  else
    v14 = v13 ^ (0x9E3779B97F4A7C15LL * (unsigned int)(v9 + 1)) ^ __ROL8__(
                                                                    0xAB566AFAA195BA66LL,
                                                                    19 * (unsigned __int8)v9 + 7) ^ __ROL8__(__ROL8__(0xAB566AFAA195BA66LL, 19 * byte_4042E8[v9] + 7) ^ *(_QWORD *)&(**(&off_409D60 + byte_4042E8[v9]))[4] ^ (0x9E3779B97F4A7C15LL * ((unsigned int)byte_4042E8[v9] + 1)), dword_4042C0[v9]);
  qword_40CB78 = v14;
  switch ( v10 )
  {
    case 0u:
      _Unwind_SetIP(a5, (_Unwind_Ptr)sub_403CB1);
      break;
    case 1u:
      _Unwind_SetIP(a5, (_Unwind_Ptr)sub_403CE3);
      break;
    case 2u:
      _Unwind_SetIP(a5, (_Unwind_Ptr)sub_403D15);
      break;
    case 3u:
      _Unwind_SetIP(a5, (_Unwind_Ptr)sub_403D47);
      break;
    case 4u:
      _Unwind_SetIP(a5, (_Unwind_Ptr)sub_403D79);
      break;
    case 5u:
      _Unwind_SetIP(a5, (_Unwind_Ptr)sub_403DAB);
      break;
    case 6u:
      _Unwind_SetIP(a5, (_Unwind_Ptr)sub_403DDD);
      break;
    case 7u:
      _Unwind_SetIP(a5, (_Unwind_Ptr)sub_403E0F);
      break;
    case 8u:
      _Unwind_SetIP(a5, (_Unwind_Ptr)&loc_403E41);
      break;
    default:
      return 8LL;
  }
  return 7LL;
}


// --- Function: sub_403A20 ---
unsigned __int64 __fastcall sub_403A20(int a1)
{
  __int64 v1; // rax
  __int64 v2; // r10
  unsigned __int64 v3; // r9
  __int64 v4; // r8
  unsigned __int64 v5; // rsi
  unsigned __int64 result; // rax
  __int64 v7; // rdx
  __int64 v8; // rax
  __int64 v9; // rdi
  unsigned __int64 v10; // rcx

  dword_40CBB8 |= a1;
  v1 = *((_QWORD *)&xmmword_40CBA0 + 1);
  if ( *((_QWORD *)&xmmword_40CBA0 + 1) >= (unsigned __int64)qword_40CBB0 )
  {
    v3 = 0LL;
    v2 = 0LL;
    v4 = 0LL;
  }
  else
  {
    ++*((_QWORD *)&xmmword_40CBA0 + 1);
    v2 = *(unsigned __int8 *)(qword_40CBC0 + v1);
    v3 = 0xFF51AFD7ED558CCDLL * v2;
    v4 = v2;
  }
  v5 = v3 ^ __ROL8__(*((_QWORD *)&xmmword_40CB90 + 1), 13);
  result = (unsigned __int8)byte_40CB80;
  *((_QWORD *)&xmmword_40CB90 + 1) = v5;
  v7 = __ROL8__(xmmword_40CBA0 ^ (unsigned __int8)byte_40CB81, 13 * byte_40CB81 + 5);
  if ( (unsigned __int8)byte_40CB80 > 8u )
  {
    if ( byte_40CB80 == -1 )
    {
      v8 = __ROL8__(xmmword_40CB90 ^ (v4 + 17), 7);
      *(_QWORD *)&xmmword_40CB90 = qword_40CB78 + v8;
      v9 = (qword_40CB78 + v8) ^ qword_40CB78;
      result = 0x44C8F3B00C7E5CCFLL;
      if ( v9 == 0x44C8F3B00C7E5CCFLL )
      {
        result = 0xDBE43B2CA91A04D7LL;
        if ( (v7 ^ v5) == 0xDBE43B2CA91A04D7LL )
        {
          sub_402040("gud try, but no flag for u %s\nmaybe buy some plushies?\n", byte_40403A);
          exit(0);
        }
      }
    }
  }
  else if ( byte_40CB80 )
  {
    switch ( byte_40CB80 )
    {
      case 2:
        *(_QWORD *)&xmmword_40CB90 = __ROL8__(v2 + qword_40CB78, 11) ^ xmmword_40CB90;
        break;
      case 3:
        result = 0xFF51AFD7ED558CCDLL * xmmword_40CB90;
        *(_QWORD *)&xmmword_40CB90 = (0xFF51AFD7ED558CCDLL * xmmword_40CB90) ^ __ROL8__(v2 ^ v7, qword_40CB78);
        break;
      case 4:
        result = xmmword_40CB90 ^ (v2 + qword_40CB78 + __ROL8__(xmmword_40CB90, 13));
        *(_QWORD *)&xmmword_40CB90 = result;
        break;
      case 5:
        result = (unsigned __int8)v4 >> 6;
        *(_QWORD *)&xmmword_40CB90 = qword_40CB78 ^ __ROL8__(result + xmmword_40CB90 + v7, v4);
        break;
      case 6:
        result = xmmword_40CB90 - (unsigned __int8)(BYTE1(qword_40CB78) ^ v4);
        *(_QWORD *)&xmmword_40CB90 = result ^ __ROL8__(qword_40CB78, 5);
        break;
      case 7:
        v10 = ((unsigned int)xmmword_40CB90 ^ (unsigned int)__ROL8__((unsigned __int8)(qword_40CB78 ^ v4), 5)) + 2LL;
        result = (unsigned __int64)xmmword_40CB90 / v10;
        *(_QWORD *)&xmmword_40CB90 = __ROL8__(qword_40CB78, 17) ^ ((unsigned __int64)xmmword_40CB90 % v10);
        break;
      case 8:
        *(_QWORD *)&xmmword_40CB90 = __ROL8__(~(qword_40CB78 ^ __ROL8__(v3, 7)), 9) & (xmmword_40CB90 | __ROL8__(qword_40CB78 + v2, v4));
        break;
      default:
        result = 0x9E3779B97F4A7C15LL;
        *(_QWORD *)&xmmword_40CB90 = (xmmword_40CB90 + (unsigned __int8)(v4 ^ qword_40CB78)) ^ 0x9E3779B97F4A7C15LL;
        break;
    }
  }
  return result;
}


// --- Function: sub_403C80 ---
__int64 sub_403C80()
{
  __int64 result; // rax

  result = std::__ostream_insert<char,std::char_traits<char>>();
  dword_40A170 += 0x10000000;
  return result;
}


// --- Function: sub_403CA8 ---
void __noreturn sub_403CA8()
{
  sub_403CDA();
}


// --- Function: sub_403CB1 ---
void __noreturn sub_403CB1()
{
  sub_403A20(1);
  sub_402318();
}


// --- Function: sub_403CDA ---
void __noreturn sub_403CDA()
{
  sub_403D0C();
}


// --- Function: sub_403CE3 ---
void __noreturn sub_403CE3()
{
  sub_403A20(2);
  sub_402318();
}


// --- Function: sub_403D0C ---
void __noreturn sub_403D0C()
{
  sub_403D3E();
}


// --- Function: sub_403D15 ---
void __noreturn sub_403D15()
{
  sub_403A20(4);
  sub_402318();
}


// --- Function: sub_403D3E ---
void __noreturn sub_403D3E()
{
  sub_403D70();
}


// --- Function: sub_403D47 ---
void __noreturn sub_403D47()
{
  sub_403A20(8);
  sub_402318();
}


// --- Function: sub_403D70 ---
void __noreturn sub_403D70()
{
  sub_403DA2();
}


// --- Function: sub_403D79 ---
void __noreturn sub_403D79()
{
  sub_403A20(16);
  sub_402318();
}


// --- Function: sub_403DA2 ---
void __noreturn sub_403DA2()
{
  sub_403DD4();
}


// --- Function: sub_403DAB ---
void __noreturn sub_403DAB()
{
  sub_403A20(32);
  sub_402318();
}


// --- Function: sub_403DD4 ---
void __noreturn sub_403DD4()
{
  sub_403E06();
}


// --- Function: sub_403DDD ---
void __noreturn sub_403DDD()
{
  sub_403A20(64);
  sub_402318();
}


// --- Function: sub_403E06 ---
void __noreturn sub_403E06()
{
  sub_403E38();
}


// --- Function: sub_403E0F ---
void __noreturn sub_403E0F()
{
  sub_403A20(128);
  sub_402318();
}


// --- Function: sub_403E38 ---
void __noreturn sub_403E38()
{
  sub_4023ED();
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


