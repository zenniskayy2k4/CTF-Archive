// --- Function: sub_140001000 ---
int sub_140001000()
{
  sub_140003E20(&qword_140016470);
  dword_140016488 = 0;
  *(_OWORD *)&Src = 0i64;
  *(_OWORD *)&Size = 0i64;
  Src = (void *)sub_1400013D0(48i64);
  *(__m128i *)&Size = _mm_load_si128((const __m128i *)&xmmword_14000F730);
  strcpy((char *)Src, "Edit the chart, then press Enter.");
  return atexit(sub_14000D290);
}


// --- Function: sub_140001084 ---
int sub_140001084()
{
  return atexit(sub_14000D2B0);
}


// --- Function: sub_140001090 ---
void *__fastcall sub_140001090(void *a1, void *Src, _BYTE *a3)
{
  unsigned __int64 v3; // rdi
  size_t v6; // rbp
  void *v7; // r14

  v3 = 15i64;
  *(_OWORD *)a1 = 0i64;
  *((_QWORD *)a1 + 2) = 0i64;
  *((_QWORD *)a1 + 3) = 15i64;
  if ( Src == a3 )
  {
    *(_BYTE *)a1 = 0;
  }
  else
  {
    v6 = a3 - (_BYTE *)Src;
    if ( (unsigned __int64)(a3 - (_BYTE *)Src) > 0x7FFFFFFFFFFFFFFFi64 )
      unknown_libname_3();
    if ( v6 > 0xF )
    {
      v3 = v6 | 0xF;
      if ( (v6 | 0xF) <= 0x7FFFFFFFFFFFFFFFi64 )
      {
        if ( v3 < 0x16 )
          v3 = 22i64;
      }
      else
      {
        v3 = 0x7FFFFFFFFFFFFFFFi64;
      }
      *(_QWORD *)a1 = sub_1400013D0(v3 + 1);
      *((_QWORD *)a1 + 3) = v3;
    }
    v7 = a1;
    if ( v3 > 0xF )
      v7 = *(void **)a1;
    memmove(v7, Src, v6);
    *((_QWORD *)a1 + 2) = v6;
    *((_BYTE *)v7 + v6) = 0;
  }
  return a1;
}


// --- Function: sub_140001160 ---
__int64 __fastcall sub_140001160(__int64 a1, const char *a2)
{
  unsigned int v4; // er14
  signed __int64 v5; // r12
  __int64 v6; // rsi
  __int64 v7; // rax
  bool v8; // al
  __int64 v9; // rax
  __int64 v10; // rbx
  unsigned __int8 v11; // al
  __int64 v12; // rax
  __int64 v13; // rbx
  unsigned __int8 v14; // al
  __int64 v15; // rax

  v4 = 0;
  v5 = strlen(a2);
  if ( std::ios_base::width((std::ios_base *)(a1 + *(int *)(*(_QWORD *)a1 + 4i64))) <= 0
    || std::ios_base::width((std::ios_base *)(a1 + *(int *)(*(_QWORD *)a1 + 4i64))) <= v5 )
  {
    v6 = 0i64;
  }
  else
  {
    v6 = std::ios_base::width((std::ios_base *)(a1 + *(int *)(*(_QWORD *)a1 + 4i64))) - v5;
  }
  v7 = std::ios::rdbuf(a1 + *(int *)(*(_QWORD *)a1 + 4i64));
  if ( v7 )
    (*(void (__fastcall **)(__int64))(*(_QWORD *)v7 + 8i64))(v7);
  v8 = std::ios_base::good((std::ios_base *)(a1 + *(int *)(*(_QWORD *)a1 + 4i64)));
  if ( v8 )
  {
    v9 = std::ios::tie(a1 + *(int *)(*(_QWORD *)a1 + 4i64));
    if ( !v9 || v9 == a1 )
    {
      v8 = 1;
    }
    else
    {
      std::ostream::flush(v9);
      v8 = std::ios_base::good((std::ios_base *)(a1 + *(int *)(*(_QWORD *)a1 + 4i64)));
    }
  }
  if ( v8 )
  {
    if ( (std::ios_base::flags((std::ios_base *)(a1 + *(int *)(*(_QWORD *)a1 + 4i64))) & 0x1C0) != 64 )
    {
      while ( v6 > 0 )
      {
        v10 = std::ios::rdbuf(a1 + *(int *)(*(_QWORD *)a1 + 4i64));
        v11 = std::ios::fill(a1 + *(int *)(*(_QWORD *)a1 + 4i64));
        if ( (unsigned int)std::streambuf::sputc(v10, v11) == -1 )
          goto LABEL_22;
        --v6;
      }
    }
    v12 = std::ios::rdbuf(a1 + *(int *)(*(_QWORD *)a1 + 4i64));
    if ( std::streambuf::sputn(v12, a2, v5) == v5 )
    {
      while ( v6 > 0 )
      {
        v13 = std::ios::rdbuf(a1 + *(int *)(*(_QWORD *)a1 + 4i64));
        v14 = std::ios::fill(a1 + *(int *)(*(_QWORD *)a1 + 4i64));
        if ( (unsigned int)std::streambuf::sputc(v13, v14) == -1 )
          goto LABEL_22;
        --v6;
      }
    }
    else
    {
LABEL_22:
      v4 = 4;
    }
    std::ios_base::width((std::ios_base *)(a1 + *(int *)(*(_QWORD *)a1 + 4i64)), 0i64);
  }
  else
  {
    v4 = 4;
  }
  std::ios::setstate(a1 + *(int *)(*(_QWORD *)a1 + 4i64), v4, 0i64);
  if ( !std::uncaught_exception() )
    std::ostream::_Osfx(a1);
  v15 = std::ios::rdbuf(a1 + *(int *)(*(_QWORD *)a1 + 4i64));
  if ( v15 )
    (*(void (__fastcall **)(__int64))(*(_QWORD *)v15 + 16i64))(v15);
  return a1;
}


// --- Function: sub_1400013D0 ---
_QWORD *__fastcall sub_1400013D0(size_t a1)
{
  _QWORD *result; // rax
  void *v2; // rax
  void *v3; // rcx

  if ( !a1 )
    return 0i64;
  if ( a1 < 0x1000 )
    return operator new(a1);
  if ( a1 + 39 <= a1 )
    sub_140002DE0();
  v2 = operator new(a1 + 39);
  v3 = v2;
  if ( !v2 )
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  result = (_QWORD *)(((unsigned __int64)v2 + 39) & 0xFFFFFFFFFFFFFFE0ui64);
  *(result - 1) = v3;
  return result;
}


// --- Function: sub_140001440 ---
char *__fastcall sub_140001440(char **a1, char *a2, size_t a3)
{
  char *v3; // rbx
  size_t v5; // rdi
  unsigned __int64 v6; // rdx
  size_t v8; // rbp
  unsigned __int64 v9; // rcx
  char *v10; // rax
  _QWORD *v11; // rbx
  char *result; // rax
  size_t v13; // r14

  v3 = *a1;
  v5 = a3;
  v6 = a1[2] - *a1;
  if ( a3 <= v6 )
  {
    v13 = a1[1] - v3;
    if ( a3 <= v13 )
    {
      memmove(v3, a2, a3);
    }
    else
    {
      memmove(v3, a2, v13);
      v3 = a1[1];
      v5 -= v13;
      memmove(v3, &a2[v13], v5);
    }
    result = &v3[v5];
    a1[1] = &v3[v5];
  }
  else
  {
    v8 = 0x7FFFFFFFFFFFFFFFi64;
    if ( a3 > 0x7FFFFFFFFFFFFFFFi64 )
      unknown_libname_4();
    v9 = v6 >> 1;
    if ( v6 <= 0x7FFFFFFFFFFFFFFFi64 - (v6 >> 1) )
    {
      v8 = v6 + v9;
      if ( v6 + v9 < a3 )
        v8 = a3;
    }
    if ( v3 )
    {
      if ( v6 >= 0x1000 )
      {
        if ( (unsigned __int64)&v3[-*((_QWORD *)v3 - 1) - 8] > 0x1F )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        v3 = (char *)*((_QWORD *)v3 - 1);
      }
      j_j_free(v3);
      *a1 = 0i64;
      a1[1] = 0i64;
      a1[2] = 0i64;
    }
    v10 = (char *)sub_1400013D0(v8);
    *a1 = v10;
    a1[1] = v10;
    v11 = v10;
    a1[2] = &v10[v8];
    memmove(v10, a2, v5);
    result = (char *)v11 + v5;
    a1[1] = (char *)v11 + v5;
  }
  return result;
}


// --- Function: sub_1400015A0 ---
void *__fastcall sub_1400015A0(_QWORD *a1, const void *a2, size_t a3)
{
  __int64 v3; // rbp
  void *result; // rax
  _QWORD *v8; // rax
  _QWORD *v9; // rbx

  v3 = 0x7FFFFFFFFFFFFFFFi64;
  if ( a3 > 0x7FFFFFFFFFFFFFFFi64 )
    unknown_libname_3();
  if ( a3 > 0xF )
  {
    if ( (a3 | 0xF) <= 0x7FFFFFFFFFFFFFFFi64 )
    {
      v3 = a3 | 0xF;
      if ( (a3 | 0xF) < 0x16 )
        v3 = 22i64;
    }
    v8 = sub_1400013D0(v3 + 1);
    *a1 = v8;
    a1[2] = a3;
    a1[3] = v3;
    v9 = v8;
    result = memcpy(v8, a2, a3);
    *((_BYTE *)v9 + a3) = 0;
  }
  else
  {
    a1[2] = a3;
    a1[3] = 15i64;
    result = memcpy(a1, a2, a3);
    *((_BYTE *)a1 + a3) = 0;
  }
  return result;
}


// --- Function: sub_140001660 ---
_BYTE *__fastcall sub_140001660(_QWORD *a1, _BYTE *a2, const void *a3, size_t a4)
{
  _QWORD *v7; // r13
  _BYTE *result; // rax
  _BYTE *v9; // r14
  __int64 v10; // rdx
  _BYTE *v11; // r13
  size_t v12; // r15
  size_t v13; // rdi
  unsigned __int64 v14; // rdx
  unsigned __int64 v15; // rcx
  size_t v16; // r8
  const void *v17; // rdx
  _QWORD *v18; // r15
  char *v19; // rcx
  size_t v20; // r15
  char *v21; // rdi
  char *v22; // rdi
  _QWORD *v23; // [rsp+28h] [rbp-70h]
  _BYTE *v24; // [rsp+30h] [rbp-68h]
  void *v25; // [rsp+30h] [rbp-68h]
  _QWORD *v26; // [rsp+A8h] [rbp+10h]

  v7 = a1 + 1;
  v23 = a1 + 1;
  result = (_BYTE *)*a1;
  v24 = (_BYTE *)*a1;
  v9 = (_BYTE *)a1[1];
  v10 = a1[2];
  if ( a4 )
  {
    if ( a4 <= v10 - (__int64)v9 )
    {
      v20 = v9 - a2;
      if ( a4 >= v9 - a2 )
      {
        v22 = &a2[a4];
        memmove(&a2[a4], a2, v20);
        *v7 = &v22[v20];
      }
      else
      {
        v21 = &v9[-a4];
        memmove(v9, &v9[-a4], a4);
        *v7 = &v9[a4];
        memmove(&v9[-(v21 - a2)], a2, v21 - a2);
      }
      return memmove(a2, a3, a4);
    }
    else
    {
      v11 = (_BYTE *)*a1;
      v12 = v9 - v24;
      v13 = 0x7FFFFFFFFFFFFFFFi64;
      if ( a4 > 0x7FFFFFFFFFFFFFFFi64 - (v9 - v24) )
        unknown_libname_4(a1, v10);
      v25 = (void *)(v12 + a4);
      v14 = v10 - (_QWORD)v11;
      v15 = v14 >> 1;
      if ( v14 <= 0x7FFFFFFFFFFFFFFFi64 - (v14 >> 1) )
      {
        v13 = v15 + v14;
        if ( v15 + v14 < v12 + a4 )
          v13 = v12 + a4;
      }
      v26 = sub_1400013D0(v13);
      memmove((char *)v26 + a2 - v11, a3, a4);
      if ( a4 == 1 && a2 == v9 )
      {
        v16 = v12;
        v17 = v11;
        v18 = v26;
        v19 = (char *)v26;
      }
      else
      {
        v18 = v26;
        memmove(v26, v11, a2 - v11);
        v19 = (char *)v26 + a2 - v11 + a4;
        v16 = v9 - a2;
        v17 = a2;
      }
      memmove(v19, v17, v16);
      return (_BYTE *)sub_140002BF0(a1, v18, v25, v13, v9, v23);
    }
  }
  return result;
}


// --- Function: sub_140001860 ---
__int64 __fastcall sub_140001860(__int64 a1, __int64 a2, unsigned __int64 a3)
{
  unsigned int v6; // esi
  unsigned __int64 v7; // r14
  __int64 v8; // rax
  bool v9; // al
  __int64 v10; // rax
  __int64 v11; // rbx
  unsigned __int8 v12; // al
  __int64 v13; // rbx
  unsigned __int8 v14; // al
  __int64 v15; // rax
  __int64 v16; // rax

  v6 = 0;
  if ( std::ios_base::width((std::ios_base *)(a1 + *(int *)(*(_QWORD *)a1 + 4i64))) <= 0
    || std::ios_base::width((std::ios_base *)(a1 + *(int *)(*(_QWORD *)a1 + 4i64))) <= a3 )
  {
    v7 = 0i64;
  }
  else
  {
    v7 = std::ios_base::width((std::ios_base *)(a1 + *(int *)(*(_QWORD *)a1 + 4i64))) - a3;
  }
  v8 = std::ios::rdbuf(a1 + *(int *)(*(_QWORD *)a1 + 4i64));
  if ( v8 )
    (*(void (__fastcall **)(__int64))(*(_QWORD *)v8 + 8i64))(v8);
  v9 = std::ios_base::good((std::ios_base *)(a1 + *(int *)(*(_QWORD *)a1 + 4i64)));
  if ( v9 )
  {
    v10 = std::ios::tie(a1 + *(int *)(*(_QWORD *)a1 + 4i64));
    if ( !v10 || v10 == a1 )
    {
      v9 = 1;
    }
    else
    {
      std::ostream::flush(v10);
      v9 = std::ios_base::good((std::ios_base *)(a1 + *(int *)(*(_QWORD *)a1 + 4i64)));
    }
  }
  if ( v9 )
  {
    if ( (std::ios_base::flags((std::ios_base *)(a1 + *(int *)(*(_QWORD *)a1 + 4i64))) & 0x1C0) != 64 )
    {
      while ( v7 )
      {
        v11 = std::ios::rdbuf(a1 + *(int *)(*(_QWORD *)a1 + 4i64));
        v12 = std::ios::fill(a1 + *(int *)(*(_QWORD *)a1 + 4i64));
        if ( (unsigned int)std::streambuf::sputc(v11, v12) == -1 )
        {
          v6 = 4;
          goto LABEL_18;
        }
        --v7;
      }
    }
    v15 = std::ios::rdbuf(a1 + *(int *)(*(_QWORD *)a1 + 4i64));
    if ( std::streambuf::sputn(v15, a2, a3) == a3 )
    {
LABEL_18:
      while ( v7 )
      {
        v13 = std::ios::rdbuf(a1 + *(int *)(*(_QWORD *)a1 + 4i64));
        v14 = std::ios::fill(a1 + *(int *)(*(_QWORD *)a1 + 4i64));
        if ( (unsigned int)std::streambuf::sputc(v13, v14) == -1 )
        {
          v6 |= 4u;
          break;
        }
        --v7;
      }
    }
    else
    {
      v6 = 4;
    }
    std::ios_base::width((std::ios_base *)(a1 + *(int *)(*(_QWORD *)a1 + 4i64)), 0i64);
  }
  else
  {
    v6 = 4;
  }
  std::ios::setstate(a1 + *(int *)(*(_QWORD *)a1 + 4i64), v6, 0i64);
  if ( !std::uncaught_exception() )
    std::ostream::_Osfx(a1);
  v16 = std::ios::rdbuf(a1 + *(int *)(*(_QWORD *)a1 + 4i64));
  if ( v16 )
    (*(void (__fastcall **)(__int64))(*(_QWORD *)v16 + 16i64))(v16);
  return a1;
}


// --- Function: sub_140001AD0 ---
__int64 __fastcall sub_140001AD0(void *Src, __int64 a2, void *a3)
{
  __int64 v4; // rbx

  v4 = a2 - (_QWORD)Src;
  memmove(a3, Src, a2 - (_QWORD)Src);
  return (__int64)a3 + v4;
}


// --- Function: sub_140001B00 ---
// write access to const memory has been detected, the output may be wrong!
__int64 __fastcall sub_140001B00(__int64 a1)
{
  __int64 v2; // rcx
  __int64 v3; // rdi
  __int64 v4; // rbx
  struct std::locale::_Locimp *v5; // rax
  __int64 v6; // rbx
  __int64 v8; // [rsp+40h] [rbp+8h] BYREF
  char v9; // [rsp+48h] [rbp+10h] BYREF
  __int64 v10; // [rsp+50h] [rbp+18h] BYREF

  std::_Lockit::_Lockit((std::_Lockit *)&v9, 0);
  v10 = qword_1400164B0;
  if ( !std::codecvt<char,char,_Mbstatet>::id )
  {
    std::_Lockit::_Lockit((std::_Lockit *)&v8, 0);
    if ( !std::codecvt<char,char,_Mbstatet>::id )
      std::codecvt<char,char,_Mbstatet>::id = ++std::locale::id::_Id_cnt;
    std::_Lockit::~_Lockit((std::_Lockit *)&v8);
  }
  v2 = *(_QWORD *)(a1 + 8);
  v3 = 8i64 * std::codecvt<char,char,_Mbstatet>::id;
  if ( std::codecvt<char,char,_Mbstatet>::id >= *(_QWORD *)(v2 + 24) )
  {
    v4 = 0i64;
  }
  else
  {
    v4 = *(_QWORD *)(v3 + *(_QWORD *)(v2 + 16));
    if ( v4 )
      goto LABEL_16;
  }
  if ( !*(_BYTE *)(v2 + 36) )
    goto LABEL_12;
  v5 = std::locale::_Getgloballocale();
  if ( std::codecvt<char,char,_Mbstatet>::id < *((_QWORD *)v5 + 3) )
  {
    v4 = *(_QWORD *)(v3 + *((_QWORD *)v5 + 2));
LABEL_12:
    if ( v4 )
      goto LABEL_16;
  }
  v4 = v10;
  if ( !v10 )
  {
    if ( std::codecvt<char,char,_Mbstatet>::_Getcat(&v10, a1) == -1 )
      sub_140002E00();
    v6 = v10;
    v8 = v10;
    sub_14000B7F4(v10);
    (*(void (__fastcall **)(__int64))(*(_QWORD *)v6 + 8i64))(v6);
    v4 = v10;
    qword_1400164B0 = v10;
  }
LABEL_16:
  std::_Lockit::~_Lockit((std::_Lockit *)&v9);
  return v4;
}


// --- Function: sub_140001C20 ---
__int64 __fastcall sub_140001C20(__int64 a1, const char *a2, int a3, int a4, int a5)
{
  FILE *v9; // rsi
  __int64 v10; // rax
  std::codecvt_base *v11; // rsi
  void (__fastcall ***v12)(_QWORD, __int64); // rax
  int *Count; // [rsp+48h] [rbp-40h] BYREF
  char **Pointer; // [rsp+50h] [rbp-38h] BYREF
  char **Base; // [rsp+58h] [rbp-30h] BYREF
  __int64 v17; // [rsp+60h] [rbp-28h]

  if ( a5 )
  {
    *(_QWORD *)a1 = &unk_14000F4E0;
    std::ios::ios(a1 + 176);
  }
  std::istream::istream(a1, a1 + 16, 0i64, 0i64);
  *(_QWORD *)(*(int *)(*(_QWORD *)a1 + 4i64) + a1) = &std::ifstream::`vftable';
  *(_DWORD *)(*(int *)(*(_QWORD *)a1 + 4i64) + a1 - 4) = *(_DWORD *)(*(_QWORD *)a1 + 4i64) - 176;
  std::streambuf::streambuf(a1 + 16);
  *(_QWORD *)(a1 + 16) = &std::filebuf::`vftable';
  *(_BYTE *)(a1 + 140) = 0;
  *(_BYTE *)(a1 + 129) = 0;
  std::streambuf::_Init(a1 + 16);
  *(_QWORD *)(a1 + 144) = 0i64;
  *(_QWORD *)(a1 + 132) = qword_1400164B8;
  *(_QWORD *)(a1 + 120) = 0i64;
  v9 = std::_Fiopen(a2, a3 | 1u, a4);
  if ( v9 )
  {
    *(_BYTE *)(a1 + 140) = 1;
    *(_BYTE *)(a1 + 129) = 0;
    std::streambuf::_Init(a1 + 16);
    Base = 0i64;
    Pointer = 0i64;
    Count = 0i64;
    get_stream_buffer_pointers(v9, &Base, &Pointer, &Count);
    std::streambuf::_Init(a1 + 16);
    *(_QWORD *)(a1 + 144) = v9;
    *(_QWORD *)(a1 + 132) = qword_1400164B8;
    *(_QWORD *)(a1 + 120) = 0i64;
    v10 = std::streambuf::getloc(a1 + 16, &Base);
    v11 = (std::codecvt_base *)sub_140001B00(v10);
    if ( std::codecvt_base::always_noconv(v11) )
    {
      *(_QWORD *)(a1 + 120) = 0i64;
    }
    else
    {
      *(_QWORD *)(a1 + 120) = v11;
      std::streambuf::_Init(a1 + 16);
    }
    if ( v17 )
    {
      v12 = (void (__fastcall ***)(_QWORD, __int64))(*(__int64 (__fastcall **)(__int64))(*(_QWORD *)v17 + 16i64))(v17);
      if ( v12 )
        (**v12)(v12, 1i64);
    }
  }
  else
  {
    std::ios::setstate(a1 + *(int *)(*(_QWORD *)a1 + 4i64), 2i64, 0i64);
  }
  return a1;
}


// --- Function: sub_140001E30 ---
__int64 __fastcall sub_140001E30(__int64 a1)
{
  __int64 result; // rax

  result = a1;
  *(_OWORD *)a1 = 0i64;
  *(_QWORD *)(a1 + 16) = 0i64;
  *(_QWORD *)(a1 + 24) = 15i64;
  *(_BYTE *)a1 = 0;
  return result;
}


// --- Function: sub_140001E50 ---
_QWORD *__fastcall sub_140001E50(_QWORD *a1, __int64 a2)
{
  size_t v4; // rbx
  _QWORD *v5; // rax
  _QWORD *v6; // rdi
  size_t v7; // rbx

  *a1 = 0i64;
  a1[1] = 0i64;
  a1[2] = 0i64;
  v4 = *(_QWORD *)(a2 + 8) - *(_QWORD *)a2;
  if ( v4 )
  {
    if ( v4 > 0x7FFFFFFFFFFFFFFFi64 )
      unknown_libname_4(a1, a2);
    v5 = sub_1400013D0(v4);
    *a1 = v5;
    v6 = v5;
    a1[1] = v5;
    a1[2] = (char *)v5 + v4;
    v7 = *(_QWORD *)(a2 + 8) - *(_QWORD *)a2;
    memmove(v5, *(const void **)a2, v7);
    a1[1] = (char *)v6 + v7;
  }
  return a1;
}


// --- Function: sub_140001EF0 ---
_QWORD *__fastcall sub_140001EF0(_QWORD *a1, __int64 *a2)
{
  __int64 v3; // rbp
  __int64 v4; // rbx
  unsigned __int64 v5; // rdx
  unsigned __int64 v6; // rdx
  __int64 v7; // rdi
  _QWORD *v8; // rsi

  *a1 = 0i64;
  a1[1] = 0i64;
  a1[2] = 0i64;
  v3 = a2[1];
  v4 = *a2;
  v5 = (__int64)((unsigned __int128)((v3 - *a2) * (__int128)0x2AAAAAAAAAAAAAABi64) >> 64) >> 2;
  v6 = (v5 >> 63) + v5;
  if ( v6 )
  {
    if ( v6 > 0xAAAAAAAAAAAAAAAi64 )
      unknown_libname_4(a1, v6);
    v7 = 3 * v6;
    v8 = sub_1400013D0(24 * v6);
    *a1 = v8;
    a1[1] = v8;
    for ( a1[2] = &v8[v7]; v4 != v3; v4 += 24i64 )
    {
      sub_140001E50(v8, v4);
      v8 += 3;
    }
    a1[1] = v8;
  }
  return a1;
}


// --- Function: sub_140001FD0 ---
__int64 __fastcall sub_140001FD0(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  _std_exception_copy(a2 + 8);
  *(_QWORD *)a1 = &std::bad_alloc::`vftable';
  return a1;
}


// --- Function: sub_140002010 ---
__int64 __fastcall sub_140002010(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  _std_exception_copy(a2 + 8);
  *(_QWORD *)a1 = &std::bad_array_new_length::`vftable';
  return a1;
}


// --- Function: sub_140002050 ---
_QWORD *__fastcall sub_140002050(_QWORD *a1)
{
  a1[2] = 0i64;
  a1[1] = "bad array new length";
  *a1 = &std::bad_array_new_length::`vftable';
  return a1;
}


// --- Function: sub_140002080 ---
__int64 __fastcall sub_140002080(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  _std_exception_copy(a2 + 8);
  *(_QWORD *)a1 = &std::bad_cast::`vftable';
  return a1;
}


// --- Function: sub_1400020C0 ---
_QWORD *__fastcall sub_1400020C0(_QWORD *a1)
{
  a1[2] = 0i64;
  a1[1] = "bad cast";
  *a1 = &std::bad_cast::`vftable';
  return a1;
}


// --- Function: sub_1400020F0 ---
__int64 __fastcall sub_1400020F0(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  _std_exception_copy(a2 + 8);
  return a1;
}


// --- Function: sub_140002130 ---
__int64 __fastcall sub_140002130(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  _std_exception_copy(a2 + 8);
  *(_QWORD *)a1 = &std::runtime_error::`vftable';
  return a1;
}


// --- Function: sub_140002170 ---
__int64 __fastcall sub_140002170(__int64 a1, __int64 *a2)
{
  __int64 v2; // rax
  __int64 v5; // [rsp+20h] [rbp-18h] BYREF
  char v6; // [rsp+28h] [rbp-10h]

  v2 = (__int64)a2;
  if ( (unsigned __int64)a2[3] > 0xF )
    v2 = *a2;
  v5 = v2;
  *(_QWORD *)a1 = &std::exception::`vftable';
  v6 = 1;
  *(_OWORD *)(a1 + 8) = 0i64;
  _std_exception_copy(&v5);
  *(_QWORD *)a1 = &std::runtime_error::`vftable';
  return a1;
}


// --- Function: sub_1400021E0 ---
__int64 __fastcall sub_1400021E0(__int64 *a1)
{
  __int64 v1; // rdi
  __int64 i; // rbx
  __int64 result; // rax

  v1 = a1[1];
  for ( i = *a1; i != v1; i += 24i64 )
    result = sub_140002E20(i);
  return result;
}


// --- Function: sub_140002220 ---
__int64 __fastcall sub_140002220(__int64 a1)
{
  *(_QWORD *)a1 = &std::filebuf::`vftable';
  if ( *(_QWORD *)(a1 + 128) && ((__int64 (*)(void))std::streambuf::eback)() == a1 + 112 )
    std::streambuf::setg(a1, *(_QWORD *)(a1 + 136), *(_QWORD *)(a1 + 136), *(_QWORD *)(a1 + 144));
  if ( *(_BYTE *)(a1 + 124) )
  {
    if ( *(_QWORD *)(a1 + 128) )
    {
      if ( std::streambuf::eback(a1) == a1 + 112 )
        std::streambuf::setg(a1, *(_QWORD *)(a1 + 136), *(_QWORD *)(a1 + 136), *(_QWORD *)(a1 + 144));
      sub_140002C90(a1);
      fclose(*(FILE **)(a1 + 128));
    }
    *(_BYTE *)(a1 + 124) = 0;
    *(_BYTE *)(a1 + 113) = 0;
    std::streambuf::_Init(a1);
    *(_QWORD *)(a1 + 128) = 0i64;
    *(_QWORD *)(a1 + 116) = qword_1400164B8;
    *(_QWORD *)(a1 + 104) = 0i64;
  }
  return std::streambuf::~streambuf<char,std::char_traits<char>>(a1);
}


// --- Function: sub_1400022F0 ---
// attributes: thunk
__int64 __fastcall sub_1400022F0(__int64 a1)
{
  return sub_140002FD0(a1);
}


// --- Function: sub_140002300 ---
__int64 __fastcall sub_140002300(__int64 a1)
{
  bool v1; // zf
  __int64 v3; // rax
  unsigned __int64 v4; // rdi
  _QWORD *v5; // rax

  v1 = (*(_BYTE *)(a1 + 112) & 1) == 0;
  *(_QWORD *)a1 = &std::stringbuf::`vftable';
  if ( !v1 )
  {
    if ( std::streambuf::pptr() )
      v3 = std::streambuf::epptr(a1);
    else
      v3 = std::streambuf::egptr(a1);
    v4 = v3 - std::streambuf::eback(a1);
    v5 = (_QWORD *)std::streambuf::eback(a1);
    if ( v4 >= 0x1000 )
    {
      if ( (unsigned __int64)v5 - *(v5 - 1) - 8 > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v5 = (_QWORD *)*(v5 - 1);
    }
    j_j_free(v5);
  }
  std::streambuf::setg(a1, 0i64, 0i64, 0i64);
  std::streambuf::setp(a1, 0i64, 0i64);
  *(_DWORD *)(a1 + 112) &= ~1u;
  *(_QWORD *)(a1 + 104) = 0i64;
  return std::streambuf::~streambuf<char,std::char_traits<char>>(a1);
}


// --- Function: sub_140002420 ---
// attributes: thunk
void __fastcall sub_140002420(void *a1)
{
  sub_140002E20(a1);
}


// --- Function: sub_140002430 ---
void __fastcall sub_140002430(__int64 a1)
{
  _QWORD *v2; // rcx

  v2 = *(_QWORD **)a1;
  if ( v2 )
  {
    if ( ((*(_QWORD *)(a1 + 16) - (_QWORD)v2) & 0xFFFFFFFFFFFFFFFCui64) >= 0x1000 )
    {
      if ( (unsigned __int64)v2 - *(v2 - 1) - 8 > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v2 = (_QWORD *)*(v2 - 1);
    }
    j_j_free(v2);
    *(_QWORD *)a1 = 0i64;
    *(_QWORD *)(a1 + 8) = 0i64;
    *(_QWORD *)(a1 + 16) = 0i64;
  }
}


// --- Function: sub_1400024A0 ---
// attributes: thunk
__int64 sub_1400024A0()
{
  return sub_140002E90();
}


// --- Function: sub_1400024B0 ---
__int64 __fastcall sub_1400024B0(__int64 a1)
{
  sub_140002E20(a1 + 24);
  return sub_140002E90(a1);
}


// --- Function: sub_1400024D0 ---
__int64 __fastcall sub_1400024D0(__int64 a1)
{
  return sub_140002E20(a1 + 32);
}


// --- Function: sub_1400024E0 ---
void __fastcall sub_1400024E0(__int64 a1)
{
  _QWORD *v2; // rcx

  v2 = *(_QWORD **)(a1 + 8);
  if ( v2 )
  {
    if ( *(_QWORD *)(a1 + 16) >= 0x1000ui64 )
    {
      if ( (unsigned __int64)v2 - *(v2 - 1) - 8 > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v2 = (_QWORD *)*(v2 - 1);
    }
    j_j_free(v2);
  }
}


// --- Function: sub_140002540 ---
__int64 __fastcall sub_140002540(__int64 a1)
{
  __int64 result; // rax

  result = std::ios::rdbuf(*(_QWORD *)a1 + *(int *)(**(_QWORD **)a1 + 4i64));
  if ( result )
    return (*(__int64 (__fastcall **)(__int64))(*(_QWORD *)result + 16i64))(result);
  return result;
}


// --- Function: sub_1400025B0 ---
void __fastcall sub_1400025B0(__int64 a1)
{
  __int64 v1; // rcx
  void (__fastcall ***v2)(_QWORD, __int64); // rax

  v1 = *(_QWORD *)(a1 + 8);
  if ( v1 )
  {
    v2 = (void (__fastcall ***)(_QWORD, __int64))(*(__int64 (__fastcall **)(__int64))(*(_QWORD *)v1 + 16i64))(v1);
    if ( v2 )
      (**v2)(v2, 1i64);
  }
}


// --- Function: sub_1400025F0 ---
__int64 __fastcall sub_1400025F0(_QWORD *a1)
{
  __int64 result; // rax

  if ( !std::uncaught_exception() )
    std::ostream::_Osfx(*a1);
  result = std::ios::rdbuf(*a1 + *(int *)(*(_QWORD *)*a1 + 4i64));
  if ( result )
    return (*(__int64 (__fastcall **)(__int64))(*(_QWORD *)result + 16i64))(result);
  return result;
}


// --- Function: sub_140002640 ---
_QWORD *__fastcall sub_140002640(_QWORD *a1, _QWORD *a2)
{
  _QWORD *v4; // rcx

  if ( a1 != a2 )
  {
    v4 = (_QWORD *)*a1;
    if ( v4 )
    {
      if ( a1[2] - (_QWORD)v4 >= 0x1000ui64 )
      {
        if ( (unsigned __int64)v4 - *(v4 - 1) - 8 > 0x1F )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        v4 = (_QWORD *)*(v4 - 1);
      }
      j_j_free(v4);
      *a1 = 0i64;
      a1[1] = 0i64;
      a1[2] = 0i64;
    }
    *a1 = *a2;
    a1[1] = a2[1];
    a1[2] = a2[2];
    *a2 = 0i64;
    a2[1] = 0i64;
    a2[2] = 0i64;
  }
  return a1;
}


// --- Function: sub_1400026F0 ---
__int64 __fastcall sub_1400026F0(
        unsigned __int64 **a1,
        __int64 a2,
        unsigned __int64 a3,
        __int64 a4,
        unsigned __int64 a5)
{
  unsigned __int64 v7; // r10
  unsigned __int64 v8; // r10
  unsigned __int64 v9; // r8
  unsigned __int64 v10; // r9
  unsigned __int64 v11; // rdx
  unsigned __int16 *v12; // r9
  __m128 v13; // xmm4
  __m128 v14; // xmm3
  __m128i v15; // xmm0
  __m128i v20; // xmm3
  unsigned __int8 *v21; // rax
  __int64 v22; // rcx
  unsigned __int64 v23; // r8
  __int64 v24; // rdx
  __int64 v25; // rdx
  __int64 result; // rax

  v7 = **a1;
  if ( v7 < a3 || (v8 = v7 - a3, v8 > a5) || (v9 = *a1[1], v9 + v8 > a5) )
  {
    *(_BYTE *)(a2 + 8) = 0;
    return a2;
  }
  else
  {
    v10 = 0i64;
    v11 = 0i64;
    if ( v9 )
    {
      if ( v9 < 4 )
        goto LABEL_10;
      if ( dword_140016018 < 5 )
        goto LABEL_10;
      v12 = (unsigned __int16 *)(v8 + a4);
      v13 = 0i64;
      v14 = 0i64;
      do
      {
        v11 += 4i64;
        v15 = _mm_cvtsi32_si128(*v12);
        v12 += 2;
        _XMM1 = _mm_cvtepu8_epi64(v15);
        __asm { vpsllvq xmm2, xmm1, xmm2 }
        v13 = _mm_or_ps(v13, _XMM2);
        _XMM1 = _mm_cvtepu8_epi64(_mm_cvtsi32_si128(*(v12 - 1)));
        __asm { vpsllvq xmm2, xmm1, xmm2 }
        v14 = _mm_or_ps(v14, _XMM2);
      }
      while ( v11 < (v9 & 0xFFFFFFFFFFFFFFFCui64) );
      v20 = (__m128i)_mm_or_ps(v14, v13);
      v10 = v20.m128i_i64[0] | _mm_srli_si128(v20, 8).m128i_u64[0];
      if ( v11 < v9 )
      {
LABEL_10:
        v21 = (unsigned __int8 *)(a4 + v11 + v8);
        v22 = 8 * v11;
        v23 = v9 - v11;
        do
        {
          v24 = *v21++;
          v25 = v24 << v22;
          v22 += 8i64;
          v10 |= v25;
          --v23;
        }
        while ( v23 );
      }
    }
    *(_QWORD *)a2 = v10;
    result = a2;
    *(_BYTE *)(a2 + 8) = 1;
  }
  return result;
}


// --- Function: sub_140002840 ---
__int64 __fastcall sub_140002840(__int64 **a1, __int64 a2)
{
  __int64 *v3; // rax
  __int64 v4; // rcx
  void *v5; // rcx
  __int64 v6; // rdx
  __int64 v8[2]; // [rsp+40h] [rbp-38h] BYREF
  void *v9; // [rsp+50h] [rbp-28h] BYREF
  __int64 v10; // [rsp+58h] [rbp-20h]
  __int64 v11; // [rsp+60h] [rbp-18h]

  v3 = *a1;
  v4 = (__int64)v3;
  if ( (unsigned __int64)v3[3] > 0xF )
    v4 = *v3;
  v8[0] = v4;
  v8[1] = v3[2];
  sub_140006300(&v9, v8);
  v5 = v9;
  v6 = v10;
  if ( v10 - (_QWORD)v9 == 40 )
  {
    *(_QWORD *)a2 = v9;
    *(_QWORD *)(a2 + 8) = v6;
    *(_QWORD *)(a2 + 16) = v11;
    *(_BYTE *)(a2 + 24) = 1;
    return a2;
  }
  else
  {
    if ( v9 )
    {
      if ( (unsigned __int64)(v11 - (_QWORD)v9) >= 0x1000 )
      {
        if ( (unsigned __int64)v9 - *((_QWORD *)v9 - 1) - 8 > 0x1F )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        v5 = (void *)*((_QWORD *)v9 - 1);
      }
      j_j_free(v5);
    }
    *(_BYTE *)(a2 + 24) = 0;
    return a2;
  }
}


// --- Function: sub_140002920 ---
__int64 __fastcall sub_140002920(__int64 a1)
{
  __int64 v1; // rbx

  v1 = a1 + 176;
  *(_QWORD *)(*(int *)(*(_QWORD *)a1 + 4i64) + v1 - 176) = &std::ifstream::`vftable';
  *(_DWORD *)(*(int *)(*(_QWORD *)a1 + 4i64) + v1 - 180) = *(_DWORD *)(*(_QWORD *)a1 + 4i64) - 176;
  sub_140002220(a1 + 16);
  std::istream::~istream<char,std::char_traits<char>>(v1 - 152);
  return std::ios::~ios<char,std::char_traits<char>>(v1);
}


// --- Function: sub_140002980 ---
__int64 __fastcall sub_140002980(__int64 a1)
{
  __int64 v1; // rbx

  v1 = a1 + 136;
  *(_QWORD *)(*(int *)(*(_QWORD *)a1 + 4i64) + v1 - 136) = &std::ostringstream::`vftable';
  *(_DWORD *)(*(int *)(*(_QWORD *)a1 + 4i64) + v1 - 140) = *(_DWORD *)(*(_QWORD *)a1 + 4i64) - 136;
  sub_140002300(a1 + 8);
  std::ostream::~ostream<char,std::char_traits<char>>(v1 - 120);
  return std::ios::~ios<char,std::char_traits<char>>(v1);
}


// --- Function: sub_1400029DC ---
__int64 __fastcall sub_1400029DC(__int64 a1)
{
  return sub_140002A40(a1 - *(int *)(a1 - 4));
}


// --- Function: sub_1400029E8 ---
__int64 __fastcall sub_1400029E8(__int64 a1)
{
  return sub_140002AD0(a1 - *(int *)(a1 - 4));
}


// --- Function: sub_140002A00 ---
void *__fastcall sub_140002A00(void *Block, char a2)
{
  sub_140002220((__int64)Block);
  if ( (a2 & 1) != 0 )
    j_j_free(Block);
  return Block;
}


// --- Function: sub_140002A40 ---
void *__fastcall sub_140002A40(__int64 a1, char a2)
{
  void *v2; // rsi
  __int64 v5; // r8

  v2 = (void *)(a1 - 176);
  *(_QWORD *)(*(int *)(*(_QWORD *)(a1 - 176) + 4i64) + a1 - 176) = &std::ifstream::`vftable';
  v5 = *(int *)(*(_QWORD *)(a1 - 176) + 4i64);
  *(_DWORD *)(v5 + a1 - 180) = v5 - 176;
  sub_140002220(a1 - 176 + 16);
  std::istream::~istream<char,std::char_traits<char>>(a1 - 152);
  std::ios::~ios<char,std::char_traits<char>>(a1);
  if ( (a2 & 1) != 0 )
    j_j_free(v2);
  return v2;
}


// --- Function: sub_140002AD0 ---
void *__fastcall sub_140002AD0(__int64 a1, char a2)
{
  void *v2; // rsi
  __int64 v5; // r8

  v2 = (void *)(a1 - 136);
  *(_QWORD *)(*(int *)(*(_QWORD *)(a1 - 136) + 4i64) + a1 - 136) = &std::ostringstream::`vftable';
  v5 = *(int *)(*(_QWORD *)(a1 - 136) + 4i64);
  *(_DWORD *)(v5 + a1 - 140) = v5 - 136;
  sub_140002300(a1 - 136 + 8);
  std::ostream::~ostream<char,std::char_traits<char>>(a1 - 120);
  std::ios::~ios<char,std::char_traits<char>>(a1);
  if ( (a2 & 1) != 0 )
    j_j_free(v2);
  return v2;
}


// --- Function: sub_140002BF0 ---
__int64 __fastcall sub_140002BF0(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  _QWORD *v6; // rcx
  __int64 result; // rax

  v6 = *(_QWORD **)a1;
  if ( v6 )
  {
    if ( *(_QWORD *)(a1 + 16) - (_QWORD)v6 >= 0x1000ui64 )
    {
      if ( (unsigned __int64)v6 - *(v6 - 1) - 8 > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v6 = (_QWORD *)*(v6 - 1);
    }
    j_j_free(v6);
  }
  *(_QWORD *)a1 = a2;
  *(_QWORD *)(a1 + 8) = a2 + a3;
  result = a2 + a4;
  *(_QWORD *)(a1 + 16) = a2 + a4;
  return result;
}


// --- Function: sub_140002C90 ---
bool __fastcall sub_140002C90(__int64 a1)
{
  int v2; // eax
  int v3; // eax
  signed __int64 v5; // rdi
  char *v6; // [rsp+30h] [rbp-38h] BYREF
  char Buffer[32]; // [rsp+38h] [rbp-30h] BYREF
  __int64 v8; // [rsp+58h] [rbp-10h] BYREF

  if ( !*(_QWORD *)(a1 + 104) || !*(_BYTE *)(a1 + 113) )
    return 1;
  if ( (*(unsigned int (__fastcall **)(__int64, __int64))(*(_QWORD *)a1 + 24i64))(a1, 0xFFFFFFFFi64) == -1 )
    return 0;
  v2 = std::codecvt<char,char,_Mbstatet>::unshift(*(_QWORD *)(a1 + 104), a1 + 116, Buffer, &v8, &v6);
  if ( !v2 )
  {
    *(_BYTE *)(a1 + 113) = 0;
    goto LABEL_10;
  }
  v3 = v2 - 1;
  if ( !v3 )
  {
LABEL_10:
    if ( v6 == Buffer )
      return *(_BYTE *)(a1 + 113) == 0;
    v5 = v6 - Buffer;
    if ( v5 == fwrite(Buffer, 1ui64, v6 - Buffer, *(FILE **)(a1 + 128)) )
      return *(_BYTE *)(a1 + 113) == 0;
    return 0;
  }
  if ( v3 != 2 )
    return 0;
  *(_BYTE *)(a1 + 113) = 0;
  return 1;
}


// --- Function: sub_140002D80 ---
void __fastcall sub_140002D80(__int64 a1)
{
  FILE *v1; // rcx

  v1 = *(FILE **)(a1 + 128);
  if ( v1 )
    lock_file(v1);
}


// --- Function: sub_140002DA0 ---
__int64 __fastcall sub_140002DA0(__int64 a1)
{
  __int64 result; // rax

  result = std::streambuf::eback(a1);
  if ( result == a1 + 112 )
    return std::streambuf::setg(a1, *(_QWORD *)(a1 + 136), *(_QWORD *)(a1 + 136), *(_QWORD *)(a1 + 144));
  return result;
}


// --- Function: sub_140002DE0 ---
void __noreturn sub_140002DE0()
{
  _QWORD pExceptionObject[5]; // [rsp+20h] [rbp-28h] BYREF

  sub_140002050(pExceptionObject);
  CxxThrowException(pExceptionObject, (_ThrowInfo *)&_TI3_AVbad_array_new_length_std__);
}


// --- Function: sub_140002E00 ---
void __noreturn sub_140002E00()
{
  _QWORD pExceptionObject[5]; // [rsp+20h] [rbp-28h] BYREF

  sub_1400020C0(pExceptionObject);
  CxxThrowException(pExceptionObject, (_ThrowInfo *)&_TI2_AVbad_cast_std__);
}


// --- Function: sub_140002E20 ---
void __fastcall sub_140002E20(__int64 a1)
{
  _QWORD *v2; // rcx

  v2 = *(_QWORD **)a1;
  if ( v2 )
  {
    if ( *(_QWORD *)(a1 + 16) - (_QWORD)v2 >= 0x1000ui64 )
    {
      if ( (unsigned __int64)v2 - *(v2 - 1) - 8 > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v2 = (_QWORD *)*(v2 - 1);
    }
    j_j_free(v2);
    *(_QWORD *)a1 = 0i64;
    *(_QWORD *)(a1 + 8) = 0i64;
    *(_QWORD *)(a1 + 16) = 0i64;
  }
}


// --- Function: sub_140002E90 ---
void __fastcall sub_140002E90(__int64 a1)
{
  _QWORD *v2; // rcx

  v2 = *(_QWORD **)a1;
  if ( v2 )
  {
    if ( ((*(_QWORD *)(a1 + 16) - (_QWORD)v2) & 0xFFFFFFFFFFFFFFE0ui64) >= 0x1000 )
    {
      if ( (unsigned __int64)v2 - *(v2 - 1) - 8 > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v2 = (_QWORD *)*(v2 - 1);
    }
    j_j_free(v2);
    *(_QWORD *)a1 = 0i64;
    *(_QWORD *)(a1 + 8) = 0i64;
    *(_QWORD *)(a1 + 16) = 0i64;
  }
}


// --- Function: sub_140002F00 ---
void __fastcall sub_140002F00(__int64 *a1)
{
  __int64 v1; // rbx
  __int64 i; // rdi
  _QWORD *v4; // r8

  v1 = *a1;
  if ( *a1 )
  {
    for ( i = a1[1]; v1 != i; v1 += 24i64 )
      sub_140002E20(v1);
    v4 = (_QWORD *)*a1;
    if ( (unsigned __int64)(24 * ((a1[2] - *a1) / 24)) >= 0x1000 )
    {
      if ( (unsigned __int64)v4 - *(v4 - 1) - 8 > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v4 = (_QWORD *)*(v4 - 1);
    }
    j_j_free(v4);
    *a1 = 0i64;
    a1[1] = 0i64;
    a1[2] = 0i64;
  }
}


// --- Function: sub_140002FD0 ---
void __fastcall sub_140002FD0(__int64 a1)
{
  unsigned __int64 v1; // rdx
  _QWORD *v3; // rcx

  v1 = *(_QWORD *)(a1 + 24);
  if ( v1 > 0xF )
  {
    v3 = *(_QWORD **)a1;
    if ( v1 + 1 >= 0x1000 )
    {
      if ( (unsigned __int64)v3 - *(v3 - 1) - 8 > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      v3 = (_QWORD *)*(v3 - 1);
    }
    j_j_free(v3);
  }
  *(_QWORD *)(a1 + 16) = 0i64;
  *(_QWORD *)(a1 + 24) = 15i64;
  *(_BYTE *)a1 = 0;
}


// --- Function: sub_140003050 ---
void __fastcall sub_140003050(__int64 a1)
{
  FILE *v1; // rcx

  v1 = *(FILE **)(a1 + 128);
  if ( v1 )
    unlock_file(v1);
}


// --- Function: sub_1400030D0 ---
void *__fastcall sub_1400030D0(void *a1, void *Src, size_t Size)
{
  size_t v3; // r14
  _QWORD *v7; // rdi
  size_t v8; // rdi
  size_t v9; // rdx
  _QWORD *v10; // rax
  _QWORD *v11; // r15
  _QWORD *v12; // rcx

  v3 = *((_QWORD *)a1 + 3);
  if ( Size > v3 )
  {
    v8 = 0x7FFFFFFFFFFFFFFFi64;
    if ( Size > 0x7FFFFFFFFFFFFFFFi64 )
      unknown_libname_3();
    if ( (Size | 0xF) <= 0x7FFFFFFFFFFFFFFFi64 )
    {
      v9 = v3 >> 1;
      if ( v3 <= 0x7FFFFFFFFFFFFFFFi64 - (v3 >> 1) )
      {
        v8 = Size | 0xF;
        if ( (Size | 0xF) < v3 + v9 )
          v8 = v3 + v9;
      }
    }
    v10 = sub_1400013D0(v8 + 1);
    *((_QWORD *)a1 + 2) = Size;
    *((_QWORD *)a1 + 3) = v8;
    v11 = v10;
    memcpy(v10, Src, Size);
    *((_BYTE *)v11 + Size) = 0;
    if ( v3 > 0xF )
    {
      v12 = *(_QWORD **)a1;
      if ( v3 + 1 >= 0x1000 )
      {
        if ( (unsigned __int64)v12 - *(v12 - 1) - 8 > 0x1F )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        v12 = (_QWORD *)*(v12 - 1);
      }
      j_j_free(v12);
    }
    *(_QWORD *)a1 = v11;
  }
  else
  {
    v7 = a1;
    if ( v3 > 0xF )
      v7 = *(_QWORD **)a1;
    *((_QWORD *)a1 + 2) = Size;
    memmove(v7, Src, Size);
    *((_BYTE *)v7 + Size) = 0;
  }
  return a1;
}


// --- Function: sub_1400031F0 ---
_DWORD *__fastcall sub_1400031F0(_DWORD *a1, _QWORD *a2, __int64 a3, __int64 a4)
{
  _QWORD *v4; // rsi
  int v6; // edi
  void **v7; // rbx
  _QWORD *v8; // rcx
  __int64 v9; // rdx
  void *v10; // rcx
  unsigned __int64 v11; // rdx
  int v12; // er12
  int v13; // er8
  unsigned __int8 v14; // r11
  unsigned __int8 v15; // r10
  bool v16; // r15
  bool v17; // r14
  int v18; // er9
  int v19; // esi
  BOOL v20; // edi
  int v21; // ebx
  int v22; // er8
  __int16 v23; // r12
  int v24; // er15
  char v26; // [rsp+30h] [rbp-39h] BYREF
  unsigned __int8 v27; // [rsp+31h] [rbp-38h] BYREF
  char v28[2]; // [rsp+32h] [rbp-37h] BYREF
  int v29; // [rsp+34h] [rbp-35h]
  unsigned __int64 v30; // [rsp+38h] [rbp-31h]
  __int64 v31; // [rsp+40h] [rbp-29h]
  void *Block[2]; // [rsp+48h] [rbp-21h] BYREF
  void *v33; // [rsp+58h] [rbp-11h]
  float v35; // [rsp+E0h] [rbp+77h] BYREF
  char v36; // [rsp+E8h] [rbp+7Fh] BYREF

  v4 = a2;
  v6 = 0;
  v29 = 0;
  if ( a2[1] - *a2 != 40i64 )
    sub_1400062A0();
  a1[3] = 0;
  *((_QWORD *)a1 + 2) = 0i64;
  *((_WORD *)a1 + 12) = 0;
  *(_DWORD *)((char *)a1 + 26) = 0;
  *((_WORD *)a1 + 15) = 0;
  v7 = (void **)(a1 + 8);
  *((_QWORD *)a1 + 4) = 0i64;
  *((_QWORD *)a1 + 5) = 0i64;
  *((_QWORD *)a1 + 6) = 0i64;
  qmemcpy(a1, "urimenenanak", 12);
  LOBYTE(a4) = 65;
  sub_140003830(Block, &unk_14000F408, 19i64, a4);
  v29 = 3;
  if ( v7 == Block )
  {
    v9 = (__int64)v33;
  }
  else
  {
    v8 = *v7;
    if ( *v7 )
    {
      if ( (unsigned __int64)((_BYTE *)v7[2] - (_BYTE *)v8) >= 0x1000 )
      {
        if ( (unsigned __int64)v8 - *(v8 - 1) - 8 > 0x1F )
          goto LABEL_13;
        v8 = (_QWORD *)*(v8 - 1);
      }
      j_j_free(v8);
    }
    *v7 = Block[0];
    v7[1] = Block[1];
    v7[2] = v33;
    *(_OWORD *)Block = 0i64;
    v9 = 0i64;
    v33 = 0i64;
  }
  v10 = Block[0];
  if ( Block[0] )
  {
    if ( v9 - (unsigned __int64)Block[0] >= 0x1000 )
    {
      v10 = (void *)*((_QWORD *)Block[0] - 1);
      if ( (unsigned __int64)(Block[0] - v10 - 8) > 0x1F )
LABEL_13:
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v10);
  }
  v11 = 0i64;
  v30 = 0i64;
  do
  {
    v12 = *(unsigned __int8 *)(*v4 + 2 * v11);
    v13 = *(unsigned __int8 *)(*v4 + 2 * v11 + 1);
    LOBYTE(v35) = v13;
    v26 = v13;
    v14 = v12 & 7;
    v36 = v12 & 7;
    v15 = ((unsigned __int8)v12 >> 3) & 3;
    v27 = v15;
    v16 = (v12 & 0x20) != 0;
    v28[0] = v16;
    v17 = (v12 & 0x40) != 0;
    if ( (v12 & 7u) > 4
      || (((unsigned __int8)v12 >> 3) & 3) == 3
      || (unsigned __int8)(v13 - 3) > 0xDu
      || ((v14 - (_BYTE)v11) & 1) != v17 )
    {
      sub_1400062A0();
    }
    v18 = v13;
    v19 = v14;
    v31 = ((v14 ^ (unsigned __int8)v11) & 3u) + v6 + 120 * v13;
    v20 = v16;
    v21 = v15;
    v22 = __ROL4__(*a1 + 73244475 * (v14 + 1) + v30 + 295559667 * v13, (v16 + 3 * (v15 + 1)) & 0x1F);
    *a1 = v22;
    a1[1] ^= __ROL4__((unsigned __int16)v31 | ((v12 | (v18 << 8)) << 16), (v30 + v14) & 0x1F);
    a1[2] += (v22 ^ a1[1]) + (v16 + 3) * (v15 + 17);
    v23 = LOBYTE(v35);
    *((_WORD *)a1 + v14 + 8) += LOBYTE(v35) + v17 + 3 * v15 + 5 * v16;
    *((_WORD *)a1 + v15 + 13) += v23 + v14 + (v30 & 3);
    v24 = v31;
    a1[3] |= 1 << ((v14 + v15 + 4 * v14 + (unsigned int)v31 / 0x78) % 0x19);
    LOBYTE(v35) = v24;
    sub_140008080(a1 + 8, &v35);
    LOBYTE(v35) = BYTE1(v24);
    sub_140008080(a1 + 8, &v35);
    sub_140008080(a1 + 8, &v36);
    sub_140008080(a1 + 8, &v26);
    sub_140008080(a1 + 8, &v27);
    sub_140008080(a1 + 8, v28);
    v35 = (float)((float)(v23 & 3) * 0.125) + (float)v19;
    sub_140008180(a1 + 8, LODWORD(v35));
    v35 = (float)((v21 + v20) % 3u) + 1.0;
    sub_140008180(a1 + 8, LODWORD(v35));
    v11 = v30 + 1;
    v30 = v11;
    v6 = v24;
    v4 = a2;
  }
  while ( v11 < 0x14 );
  return a1;
}


// --- Function: sub_140003610 ---
void __fastcall sub_140003610(HWND hWnd)
{
  LPCSTR *v2; // rdx
  const CHAR *v3; // rdx
  CHAR *v4; // rcx
  void *v5; // rcx
  void *Block[3]; // [rsp+40h] [rbp-48h] BYREF
  LPCSTR lpText[2]; // [rsp+58h] [rbp-30h] BYREF
  size_t Size; // [rsp+68h] [rbp-20h]
  unsigned __int64 v9; // [rsp+70h] [rbp-18h]

  sub_140009D30(Block, &qword_140016470);
  sub_140001090(lpText, Block[0], (_BYTE *)Block[1]);
  v2 = lpText;
  if ( v9 > 0xF )
    v2 = (LPCSTR *)lpText[0];
  sub_1400030D0(&Src, v2, Size);
  v3 = (const CHAR *)lpText;
  if ( v9 > 0xF )
    v3 = lpText[0];
  MessageBoxA(hWnd, v3, "Untitled Encore", 0x40u);
  if ( v9 > 0xF )
  {
    v4 = (CHAR *)lpText[0];
    if ( v9 + 1 >= 0x1000 )
    {
      v4 = (CHAR *)*((_QWORD *)lpText[0] - 1);
      if ( (unsigned __int64)(lpText[0] - (LPCSTR)v4 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v4);
  }
  Size = 0i64;
  v9 = 15i64;
  LOBYTE(lpText[0]) = 0;
  v5 = Block[0];
  if ( Block[0] )
  {
    if ( (void *)(Block[2] - Block[0]) >= (void *)0x1000 )
    {
      v5 = (void *)*((_QWORD *)Block[0] - 1);
      if ( (unsigned __int64)(Block[0] - v5 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v5);
  }
}


// --- Function: sub_140003770 ---
void __fastcall sub_140003770(__int64 a1, void *a2, unsigned __int64 a3)
{
  void *v3; // rax

  v3 = a2;
  if ( a3 >= 0x1000 )
  {
    if ( (unsigned __int64)a2 - *((_QWORD *)a2 - 1) - 8 > 0x1F )
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    v3 = (void *)*((_QWORD *)a2 - 1);
  }
  j_j_free(v3);
}


// --- Function: sub_1400037D0 ---
void __fastcall sub_1400037D0(__int64 a1, void *a2, __int64 a3)
{
  void *v3; // rax

  v3 = a2;
  if ( (unsigned __int64)(4 * a3) >= 0x1000 )
  {
    if ( (unsigned __int64)a2 - *((_QWORD *)a2 - 1) - 8 > 0x1F )
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    v3 = (void *)*((_QWORD *)a2 - 1);
  }
  j_j_free(v3);
}


// --- Function: sub_140003830 ---
_QWORD *__fastcall sub_140003830(_QWORD *a1, __int64 a2, unsigned __int64 a3, char a4)
{
  char v4; // si
  unsigned __int64 v5; // rdi
  __int64 v6; // r14
  __int64 v8; // r12
  char v9; // bp
  __int64 v10; // rdx
  char v11; // bp
  _BYTE *v12; // rcx
  _BYTE *v13; // r14
  _BYTE *v14; // r15
  _BYTE *v15; // r13
  unsigned __int64 v16; // rcx
  unsigned __int64 v17; // rdx
  size_t v18; // rsi
  _QWORD *v19; // rdi
  _BYTE *v20; // r8
  _QWORD *v21; // rdx
  char *v22; // rcx
  size_t v23; // r8
  _QWORD *v24; // rcx

  v4 = a4;
  v5 = a3;
  v6 = a2;
  *a1 = 0i64;
  a1[1] = 0i64;
  a1[2] = 0i64;
  sub_140008530(a1, a3);
  v8 = 0i64;
  if ( v5 )
  {
    while ( 1 )
    {
      v10 = 29 * (unsigned int)(unsigned __int8)v8;
      LOBYTE(v10) = v4 + 29 * v8;
      v9 = (unsigned __int8)v10 >> (-(v8 & 7) & 7);
      LOBYTE(v10) = (_BYTE)v10 << (v8 & 7);
      v11 = *(_BYTE *)(v6 + v8) ^ (v10 | v9);
      v12 = (_BYTE *)a1[2];
      v13 = (_BYTE *)a1[1];
      if ( v13 == v12 )
      {
        v14 = &v13[-*a1];
        if ( v14 == (_BYTE *)0x7FFFFFFFFFFFFFFFi64 )
          unknown_libname_4(v12, v10);
        v15 = v14 + 1;
        v16 = (unsigned __int64)&v12[-*a1];
        v17 = v16 >> 1;
        if ( v16 <= 0x7FFFFFFFFFFFFFFFi64 - (v16 >> 1) )
        {
          v18 = v17 + v16;
          if ( v17 + v16 < (unsigned __int64)v15 )
            v18 = (size_t)(v14 + 1);
        }
        else
        {
          v18 = 0x7FFFFFFFFFFFFFFFi64;
        }
        v19 = sub_1400013D0(v18);
        *((_BYTE *)v19 + (_QWORD)v14) = v11;
        v20 = (_BYTE *)a1[1];
        v21 = (_QWORD *)*a1;
        v22 = (char *)v19;
        if ( v13 == v20 )
        {
          v23 = v20 - (_BYTE *)v21;
        }
        else
        {
          memmove(v19, v21, v13 - (_BYTE *)v21);
          v23 = a1[1] - (_QWORD)v13;
          v22 = &v14[(_QWORD)v19 + 1];
          v21 = v13;
        }
        memmove(v22, v21, v23);
        v24 = (_QWORD *)*a1;
        if ( *a1 )
        {
          if ( a1[2] - (_QWORD)v24 >= 0x1000ui64 )
          {
            if ( (unsigned __int64)v24 - *(v24 - 1) - 8 > 0x1F )
              invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
            v24 = (_QWORD *)*(v24 - 1);
          }
          j_j_free(v24);
        }
        *a1 = v19;
        a1[1] = &v15[(_QWORD)v19];
        a1[2] = (char *)v19 + v18;
        v5 = a3;
        v4 = a4;
      }
      else
      {
        *v13 = v11;
        ++a1[1];
      }
      if ( ++v8 >= v5 )
        break;
      v6 = a2;
    }
  }
  return a1;
}


// --- Function: sub_140003A10 ---
_QWORD *__fastcall sub_140003A10(_QWORD *a1, void *a2, void *a3, __int64 a4)
{
  _QWORD *v5; // rsi
  _QWORD *v6; // r14
  __int64 v7; // rdx
  unsigned __int64 v8; // rdi
  char *v9; // rbx
  __int64 v10; // rbx
  __int128 *v11; // rax
  _QWORD *v12; // rbx
  unsigned __int64 i; // rax
  _BYTE *v14; // rcx
  void *v15; // rcx
  __int64 v17[2]; // [rsp+40h] [rbp-C0h] BYREF
  void *Src; // [rsp+50h] [rbp-B0h]
  void *v19; // [rsp+58h] [rbp-A8h]
  void *Block[2]; // [rsp+60h] [rbp-A0h] BYREF
  __int64 v21; // [rsp+70h] [rbp-90h]
  _QWORD *v22; // [rsp+78h] [rbp-88h]
  _QWORD *v23; // [rsp+80h] [rbp-80h]
  __int64 v24; // [rsp+88h] [rbp-78h]
  __int64 v25; // [rsp+90h] [rbp-70h]
  _QWORD *v26; // [rsp+98h] [rbp-68h]
  _QWORD *v27; // [rsp+A0h] [rbp-60h]
  _QWORD *v28; // [rsp+A8h] [rbp-58h]
  __int64 v29[3]; // [rsp+B0h] [rbp-50h] BYREF
  char v30[40]; // [rsp+C8h] [rbp-38h] BYREF
  char v31[24]; // [rsp+F0h] [rbp-10h] BYREF
  char *v32; // [rsp+108h] [rbp+8h]
  __int128 v33; // [rsp+110h] [rbp+10h]
  __int128 v34; // [rsp+120h] [rbp+20h]
  __int64 v35; // [rsp+130h] [rbp+30h]
  __int64 v36[3]; // [rsp+138h] [rbp+38h] BYREF
  __int128 v37[2]; // [rsp+150h] [rbp+50h] BYREF

  v17[0] = a4;
  Src = a3;
  v19 = a2;
  v22 = a1;
  v5 = sub_1400013D0(0x2Aui64);
  v23 = v5;
  v25 = (__int64)v5 + 42;
  memmove(v5, &unk_14000F2B8, 0x2Aui64);
  v24 = (__int64)v5 + 42;
  v6 = sub_1400013D0(0x10ui64);
  v26 = v6;
  v28 = v6 + 2;
  memmove(v6, &unk_14000E6E8, 0x10ui64);
  v27 = v6 + 2;
  if ( *v6 != *v5
    || v6[1] != v5[1]
    || (v8 = *((unsigned __int8 *)v5 + 16) | ((*((unsigned __int8 *)v5 + 17) | ((unsigned __int64)*((unsigned __int16 *)v5
                                                                                                  + 9) << 8)) << 8),
        v8 + 20 > 0x2A) )
  {
    sub_1400062A0();
  }
  LOBYTE(v7) = 3;
  sub_140006760(v31, v7);
  v32 = 0i64;
  v33 = 0i64;
  v32 = (char *)sub_1400013D0(0x20ui64);
  *(_QWORD *)&v33 = v32;
  v9 = v32 + 32;
  *((_QWORD *)&v33 + 1) = v32 + 32;
  memmove(v32, Src, 0x20ui64);
  *(_QWORD *)&v33 = v9;
  v34 = 0i64;
  v35 = 0i64;
  *(_QWORD *)&v34 = sub_1400013D0(0x20ui64);
  *((_QWORD *)&v34 + 1) = v34;
  v10 = v34 + 32;
  v35 = v34 + 32;
  memmove((void *)v34, v19, 0x20ui64);
  *((_QWORD *)&v34 + 1) = v10;
  sub_140001E50(v36, v17[0]);
  v17[0] = (__int64)v31;
  v17[1] = (__int64)v37;
  sub_140001EF0(v29, v17);
  v11 = (__int128 *)sub_140009070(v30, v29);
  v37[0] = *v11;
  v37[1] = v11[1];
  sub_140002F00(v29);
  `eh vector destructor iterator'(v31, 0x18ui64, 4ui64, sub_140002420);
  sub_14000A470(Block, v37, v8);
  *a1 = 0i64;
  a1[1] = 0i64;
  a1[2] = 0i64;
  if ( v8 )
  {
    v12 = sub_1400013D0(v8);
    *a1 = v12;
    a1[2] = (char *)v12 + v8;
    memset(v12, 0, v8);
    a1[1] = (char *)v12 + v8;
  }
  for ( i = 0i64; i < v8; ++i )
    *(_BYTE *)(i + *a1) = *((_BYTE *)Block[0] + i) ^ *((_BYTE *)v5 + i + 20);
  v14 = (_BYTE *)*a1;
  if ( a1[1] - *a1 < 7ui64
    || *v14 != 83
    || v14[1] != 69
    || v14[2] != 75
    || v14[3] != 65
    || v14[4] != 73
    || v14[5] != 123
    || *(_BYTE *)(a1[1] - 1i64) != 125 )
  {
    sub_1400062A0();
  }
  v15 = Block[0];
  if ( Block[0] )
  {
    if ( v21 - (unsigned __int64)Block[0] >= 0x1000 )
    {
      v15 = (void *)*((_QWORD *)Block[0] - 1);
      if ( (unsigned __int64)(Block[0] - v15 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v15);
    *(_OWORD *)Block = 0i64;
    v21 = 0i64;
  }
  if ( v6 )
    j_j_free(v6);
  if ( v5 )
    j_j_free(v5);
  return a1;
}


// --- Function: sub_140003E20 ---
_QWORD *__fastcall sub_140003E20(_QWORD *a1)
{
  _OWORD *v2; // rax
  unsigned __int64 v3; // rsi
  unsigned __int64 v4; // rdi
  char v5; // r11
  unsigned __int64 v6; // kr00_8

  *a1 = 0i64;
  a1[1] = 0i64;
  a1[2] = 0i64;
  v2 = operator new(0x28ui64);
  *a1 = v2;
  v3 = 2i64;
  v4 = 3i64;
  a1[2] = (char *)v2 + 40;
  *v2 = 0i64;
  v2[1] = 0i64;
  *((_QWORD *)v2 + 4) = 0i64;
  a1[1] = (char *)v2 + 40;
  do
  {
    v5 = v3 - 2;
    *(_BYTE *)(v4 + *a1 - 3) = ((v4 - 2) % 5) | (32
                                               * (((((v3 - 2) * (unsigned __int128)0xAAAAAAAAAAAAAAABui64) >> 64) & 2) != 0)) | (-64 * (v3 - 2 + (v4 - 2) % 5)) & 0x40 | (8 * ((v3 - 2) % 3));
    *(_BYTE *)(v4 + *a1 - 2) = (v3 - 2) % 5 + 6;
    *(_BYTE *)(v4 + *a1 - 1) = (v4 % 5) | (32
                                         * (((((v3 - 1) * (unsigned __int128)0xAAAAAAAAAAAAAAABui64) >> 64) & 2) != 0)) | (-64 * (1 - (v3 - 2) - v4 % 5)) & 0x40 | (8 * (v3 - 2 - 3 * ((v3 - 1) / 3) + 1));
    *(_BYTE *)(v4 + *a1) = v3 - 2 - 5 * ((v3 - 1) / 5) + 7;
    *(_BYTE *)(v4 + *a1 + 1) = ((v4 + 2) % 5) | (32
                                               * ((((v3 * (unsigned __int128)0xAAAAAAAAAAAAAAABui64) >> 64) & 2) != 0)) | (-64 * (v3 + v4 - 5 * ((v4 + 2) / 5))) & 0x40 | (8 * (v3 % 3));
    *(_BYTE *)(v4 + *a1 + 2) = v3 - 2 - 5 * (v3 / 5) + 8;
    *(_BYTE *)(v4 + *a1 + 3) = ((v4 + 4) % 5) | (32
                                               * (((((v3 + 1) * (unsigned __int128)0xAAAAAAAAAAAAAAABui64) >> 64) & 2) != 0)) | (8 * (v3 - 2 + 3 * (1 - (v3 + 1) / 3))) | (-64 * (1 - (v3 - 2) - (v4 + 4) % 5)) & 0x40;
    *(_BYTE *)(v4 + *a1 + 4) = v3 - 2 - 5 * ((v3 + 1) / 5) + 9;
    *(_BYTE *)(v4 + *a1 + 5) = ((v4 + 6) % 5) | (32
                                               * (((((v3 + 2) * (unsigned __int128)0xAAAAAAAAAAAAAAABui64) >> 64) & 2) != 0)) | (-64 * ((v4 + 6) % 5 + v3 - 2)) & 0x40 | (8 * (v3 - 2 - 3 * ((v3 + 2) / 3) + 4));
    *(_BYTE *)(v4 + *a1 + 6) = v3 - 2 - 5 * ((v3 + 2) / 5) + 10;
    *(_BYTE *)(v4 + *a1 + 7) = ((v4 + 8) % 5) | (32
                                               * (((((v3 + 3) * (unsigned __int128)0xAAAAAAAAAAAAAAABui64) >> 64) & 2) != 0)) | (-64 * ((v4 + 8) % 5 + v3 - 2 + 1)) & 0x40 | (8 * (v3 - 2 - 3 * ((v3 + 3) / 3) + 5));
    *(_BYTE *)(v4 + *a1 + 8) = v3 - 2 - 5 * ((v3 + 3) / 5) + 11;
    *(_BYTE *)(v4 + *a1 + 9) = ((v4 + 10) % 5) | (32
                                                * (((((v3 + 4) * (unsigned __int128)0xAAAAAAAAAAAAAAABui64) >> 64) & 2) != 0)) | (-64 * ((v4 + 10) % 5 + v3 - 2)) & 0x40 | (8 * (v3 - 2 + 6) - 24 * ((v3 + 4) / 3));
    *(_BYTE *)(v4 + *a1 + 10) = v3 - 2 - 5 * ((v3 + 4) / 5) + 12;
    *(_BYTE *)(v4 + *a1 + 11) = ((v4 + 12) % 5) | (32
                                                 * (((((v3 + 5) * (unsigned __int128)0xAAAAAAAAAAAAAAABui64) >> 64) & 2) != 0)) | (-64 * ((v4 + 12) % 5 + v3 - 2 + 1)) & 0x40 | (8 * (v3 - 2 - 3 * ((v3 + 5) / 3) + 7));
    *(_BYTE *)(v4 + *a1 + 12) = v3 - 2 - 5 * ((v3 + 5) / 5) + 13;
    *(_BYTE *)(v4 + *a1 + 13) = ((v4 + 14) % 5) | (32
                                                 * (((((v3 + 6) * (unsigned __int128)0xAAAAAAAAAAAAAAABui64) >> 64) & 2) != 0)) | (-64 * ((v4 + 14) % 5 + v3 - 2)) & 0x40 | (8 * (v3 - 2 - 3 * ((v3 + 6) / 3) + 8));
    *(_BYTE *)(v4 + *a1 + 14) = v3 - 2 - 5 * ((v3 + 6) / 5) + 14;
    *(_BYTE *)(v4 + *a1 + 15) = ((v4 + 16) % 5) | (32
                                                 * (((((v3 + 7) * (unsigned __int128)0xAAAAAAAAAAAAAAABui64) >> 64) & 2) != 0)) | (-64 * ((v4 + 16) % 5 + v3 - 2 + 1)) & 0x40 | (8 * (v3 - 2 + 9) - 24 * ((v3 + 7) / 3));
    v6 = v3 + 7;
    v3 += 10i64;
    *(_BYTE *)(v4 + *a1 + 16) = v5 - 5 * (v6 / 5) + 15;
    v4 += 20i64;
  }
  while ( v3 - 2 < 0x14 );
  return a1;
}


// --- Function: sub_140004400 ---
_OWORD *__fastcall sub_140004400(_OWORD *a1, _QWORD *a2, __int64 a3, __int64 a4)
{
  int v4; // er12
  _QWORD *v5; // rsi
  void *v6; // rbx
  const void *v7; // rdx
  void *v8; // rcx
  size_t v9; // r8
  void *v10; // rcx
  _BYTE *v11; // rsi
  const void *v12; // rdx
  void *v13; // rcx
  char *v14; // r8
  void *v15; // rcx
  _BYTE *v16; // rbx
  _BYTE *v17; // rdi
  const void *v18; // rdx
  void *v19; // rcx
  char *v20; // r8
  void *v21; // rcx
  void *v22; // rbx
  _BYTE *v23; // rdi
  const void *v24; // rdx
  void *v25; // rcx
  char *v26; // r8
  void *v27; // rcx
  __int64 v28; // rdx
  char *v29; // r14
  __int64 v30; // rcx
  _BYTE *v31; // rbx
  __int16 v32; // r15
  _BYTE *v33; // r12
  unsigned __int64 v34; // r13
  unsigned __int64 v35; // rcx
  unsigned __int64 v36; // rdx
  size_t v37; // rsi
  _QWORD *v38; // rdi
  _BYTE *v39; // r12
  const void *v40; // rdx
  void *v41; // rcx
  char *v42; // r8
  void *v43; // rcx
  _BYTE *v44; // rdi
  void **v45; // r15
  __int16 v46; // r12
  _BYTE *v47; // rbx
  unsigned __int64 v48; // r13
  unsigned __int64 v49; // rcx
  unsigned __int64 v50; // rdx
  size_t v51; // r14
  _QWORD *v52; // rsi
  _BYTE *v53; // rbx
  const void *v54; // rdx
  void *v55; // rcx
  char *v56; // r8
  void *v57; // rcx
  __int64 v58; // rdx
  __int64 v59; // rcx
  unsigned __int64 v60; // rbx
  _QWORD *v61; // rdi
  signed __int64 v62; // rbx
  unsigned __int64 v63; // rbx
  _QWORD *v64; // rdi
  signed __int64 v65; // rbx
  char *v66; // rbx
  char *v67; // rdi
  _OWORD *v68; // rax
  _OWORD *v69; // rdi
  char *v70; // rbx
  char *v71; // rdi
  char *v72; // rax
  void *v73; // rcx
  void *Src[2]; // [rsp+30h] [rbp-D0h] BYREF
  _BYTE *v76; // [rsp+40h] [rbp-C0h]
  void *Block[2]; // [rsp+48h] [rbp-B8h] BYREF
  char *v78; // [rsp+58h] [rbp-A8h]
  _OWORD *v79; // [rsp+60h] [rbp-A0h]
  void **v80; // [rsp+68h] [rbp-98h]
  __int64 v81[3]; // [rsp+70h] [rbp-90h] BYREF
  _BYTE *v82; // [rsp+88h] [rbp-78h]
  _BYTE *v83; // [rsp+90h] [rbp-70h]
  char *v84; // [rsp+98h] [rbp-68h]
  char *v85; // [rsp+A0h] [rbp-60h]
  void **v86; // [rsp+A8h] [rbp-58h]
  int v87[4]; // [rsp+B0h] [rbp-50h] BYREF
  char v88; // [rsp+C0h] [rbp-40h] BYREF
  char v89[6]; // [rsp+CAh] [rbp-36h] BYREF
  void *v90; // [rsp+D0h] [rbp-30h] BYREF
  _BYTE *v91; // [rsp+D8h] [rbp-28h]
  _QWORD v92[3]; // [rsp+F0h] [rbp-10h] BYREF
  _QWORD *v93; // [rsp+108h] [rbp+8h]
  __int128 v94; // [rsp+110h] [rbp+10h]
  __int128 v95; // [rsp+120h] [rbp+20h]
  __int64 v96; // [rsp+130h] [rbp+30h]
  char v97; // [rsp+138h] [rbp+38h] BYREF

  v79 = a1;
  sub_1400031F0(v87, a2, a3, a4);
  *(_OWORD *)Src = 0i64;
  v76 = 0i64;
  v4 = v87[0];
  v5 = sub_1400013D0(1ui64);
  *(_BYTE *)v5 = v4;
  v6 = (char *)v5 + 1;
  v7 = Src[0];
  v8 = v5;
  v9 = -(__int64)Src[0];
  if ( Src[1] )
  {
    memmove(v5, Src[0], v9);
    v9 = (size_t)Src[1];
    v7 = 0i64;
    v8 = (char *)v5 + 1;
  }
  memmove(v8, v7, v9);
  v10 = Src[0];
  if ( Src[0] )
  {
    if ( (unsigned __int64)(v76 - (_BYTE *)Src[0]) >= 0x1000 )
    {
      v10 = (void *)*((_QWORD *)Src[0] - 1);
      if ( (unsigned __int64)(Src[0] - v10 - 8) > 0x1F )
        goto LABEL_76;
    }
    j_j_free(v10);
  }
  v76 = (char *)v5 + 1;
  Src[1] = (char *)v5 + 1;
  Src[0] = v5;
  v11 = sub_1400013D0(2ui64);
  v11[1] = BYTE1(v4);
  v12 = Src[0];
  v13 = v11;
  if ( v6 == Src[1] )
  {
    v14 = (char *)(Src[1] - Src[0]);
  }
  else
  {
    memmove(v11, Src[0], (size_t)v6 - (unsigned __int64)Src[0]);
    v14 = (char *)(Src[1] - v6);
    v13 = v11 + 2;
    v12 = v6;
  }
  memmove(v13, v12, (size_t)v14);
  v15 = Src[0];
  if ( Src[0] )
  {
    if ( (unsigned __int64)(v76 - (_BYTE *)Src[0]) >= 0x1000 )
    {
      v15 = (void *)*((_QWORD *)Src[0] - 1);
      if ( (unsigned __int64)(Src[0] - v15 - 8) > 0x1F )
        goto LABEL_76;
    }
    j_j_free(v15);
  }
  Src[0] = v11;
  v16 = v11 + 2;
  Src[1] = v11 + 2;
  v76 = v11 + 2;
  v17 = sub_1400013D0(3ui64);
  v17[2] = BYTE2(v4);
  v18 = Src[0];
  v19 = v17;
  if ( v11 + 2 == Src[1] )
  {
    v20 = (char *)(Src[1] - Src[0]);
  }
  else
  {
    memmove(v17, Src[0], v16 - (_BYTE *)Src[0]);
    v20 = (char *)(Src[1] - (void *)v16);
    v19 = v17 + 3;
    v18 = v11 + 2;
  }
  memmove(v19, v18, (size_t)v20);
  v21 = Src[0];
  if ( Src[0] )
  {
    if ( (unsigned __int64)(v76 - (_BYTE *)Src[0]) >= 0x1000 )
    {
      v21 = (void *)*((_QWORD *)Src[0] - 1);
      if ( (unsigned __int64)(Src[0] - v21 - 8) > 0x1F )
        goto LABEL_76;
    }
    j_j_free(v21);
  }
  Src[0] = v17;
  v22 = v17 + 3;
  v76 = v17 + 3;
  Src[1] = v17 + 3;
  v23 = sub_1400013D0(4ui64);
  v81[0] = (__int64)Src;
  v81[2] = 4i64;
  v83 = v23 + 4;
  v23[3] = HIBYTE(v4);
  v82 = v23 + 3;
  v24 = Src[0];
  v25 = v23;
  if ( v22 == Src[1] )
  {
    v26 = (char *)(Src[1] - Src[0]);
  }
  else
  {
    memmove(v23, Src[0], (size_t)v22 - (unsigned __int64)Src[0]);
    v82 = v23;
    v26 = (char *)(Src[1] - v22);
    v24 = v22;
    v25 = v23 + 4;
  }
  memmove(v25, v24, (size_t)v26);
  v81[1] = 0i64;
  v27 = Src[0];
  if ( !Src[0] )
    goto LABEL_28;
  if ( (unsigned __int64)(v76 - (_BYTE *)Src[0]) >= 0x1000 )
  {
    v27 = (void *)*((_QWORD *)Src[0] - 1);
    if ( (unsigned __int64)(Src[0] - v27 - 8) > 0x1F )
LABEL_76:
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
  j_j_free(v27);
LABEL_28:
  Src[0] = v23;
  Src[1] = v23 + 4;
  v76 = v23 + 4;
  sub_1400024E0((__int64)v81);
  sub_140008180(Src, (unsigned int)v87[1]);
  sub_140008180(Src, (unsigned int)v87[2]);
  sub_140008180(Src, (unsigned int)v87[3]);
  v29 = &v88;
  v30 = (__int64)v76;
  v31 = Src[1];
  do
  {
    v32 = *(_WORD *)v29;
    if ( v31 == (_BYTE *)v30 )
    {
      v33 = Src[0];
      if ( v31 - (_BYTE *)Src[0] == 0x7FFFFFFFFFFFFFFFi64 )
LABEL_85:
        unknown_libname_4(v30, v28);
      v34 = v31 - (_BYTE *)Src[0] + 1;
      v35 = v30 - (unsigned __int64)Src[0];
      v36 = v35 >> 1;
      v37 = 0x7FFFFFFFFFFFFFFFi64;
      if ( v35 <= 0x7FFFFFFFFFFFFFFFi64 - (v35 >> 1) )
      {
        v37 = v35 + v36;
        if ( v35 + v36 < v34 )
          v37 = v31 - (_BYTE *)Src[0] + 1;
      }
      v38 = sub_1400013D0(v37);
      v39 = (char *)v38 + v31 - v33;
      *v39 = v32;
      v40 = Src[0];
      v41 = v38;
      if ( v31 == Src[1] )
      {
        v42 = (char *)(Src[1] - Src[0]);
      }
      else
      {
        memmove(v38, Src[0], v31 - (_BYTE *)Src[0]);
        v42 = (char *)(Src[1] - (void *)v31);
        v41 = v39 + 1;
        v40 = v31;
      }
      memmove(v41, v40, (size_t)v42);
      v43 = Src[0];
      if ( Src[0] )
      {
        if ( (unsigned __int64)(v76 - (_BYTE *)Src[0]) >= 0x1000 )
        {
          v43 = (void *)*((_QWORD *)Src[0] - 1);
          if ( (unsigned __int64)(Src[0] - v43 - 8) > 0x1F )
            goto LABEL_76;
        }
        j_j_free(v43);
      }
      Src[0] = v38;
      v31 = (char *)v38 + v34;
      v30 = (__int64)v38 + v37;
      v76 = (char *)v38 + v37;
    }
    else
    {
      *v31 = v32;
      v31 = (char *)Src[1] + 1;
      v30 = (__int64)v76;
    }
    v44 = v31;
    Src[1] = v31;
    v29 += 2;
  }
  while ( v29 != v89 );
  v45 = (void **)v89;
  do
  {
    v46 = *(_WORD *)v45;
    if ( v44 == (_BYTE *)v30 )
    {
      v47 = Src[0];
      if ( v44 - (_BYTE *)Src[0] == 0x7FFFFFFFFFFFFFFFi64 )
        goto LABEL_85;
      v48 = v44 - (_BYTE *)Src[0] + 1;
      v49 = v30 - (unsigned __int64)Src[0];
      v50 = v49 >> 1;
      if ( v49 <= 0x7FFFFFFFFFFFFFFFi64 - (v49 >> 1) )
      {
        v51 = v50 + v49;
        if ( v50 + v49 < v48 )
          v51 = v44 - (_BYTE *)Src[0] + 1;
      }
      else
      {
        v51 = 0x7FFFFFFFFFFFFFFFi64;
      }
      v52 = sub_1400013D0(v51);
      v53 = (char *)v52 + v44 - v47;
      *v53 = v46;
      v54 = Src[0];
      v55 = v52;
      if ( v44 == Src[1] )
      {
        v56 = (char *)(Src[1] - Src[0]);
      }
      else
      {
        memmove(v52, Src[0], v44 - (_BYTE *)Src[0]);
        v56 = (char *)(Src[1] - (void *)v44);
        v55 = v53 + 1;
        v54 = v44;
      }
      memmove(v55, v54, (size_t)v56);
      v57 = Src[0];
      if ( Src[0] )
      {
        if ( (unsigned __int64)(v76 - (_BYTE *)Src[0]) >= 0x1000 )
        {
          v57 = (void *)*((_QWORD *)Src[0] - 1);
          if ( (unsigned __int64)(Src[0] - v57 - 8) > 0x1F )
            goto LABEL_76;
        }
        j_j_free(v57);
      }
      Src[0] = v52;
      v31 = (char *)v52 + v48;
      v30 = (__int64)v52 + v51;
      v76 = (char *)v52 + v51;
    }
    else
    {
      *v31 = v46;
      v31 = (char *)Src[1] + 1;
      v30 = (__int64)v76;
    }
    v44 = v31;
    Src[1] = v31;
    v45 = (void **)((char *)v45 + 2);
  }
  while ( v45 != &v90 );
  sub_140003830(v92, (__int64)&unk_14000F420, 0xEui64, 199);
  v93 = 0i64;
  v94 = 0i64;
  v60 = v91 - (_BYTE *)v90;
  if ( v91 != v90 )
  {
    if ( v60 > 0x7FFFFFFFFFFFFFFFi64 )
      unknown_libname_4(v59, v58);
    v61 = sub_1400013D0(v91 - (_BYTE *)v90);
    v93 = v61;
    *(_QWORD *)&v94 = v61;
    *((_QWORD *)&v94 + 1) = (char *)v61 + v60;
    v62 = v91 - (_BYTE *)v90;
    memmove(v61, v90, v91 - (_BYTE *)v90);
    *(_QWORD *)&v94 = (char *)v61 + v62;
  }
  v95 = 0i64;
  v96 = 0i64;
  v63 = Src[1] - Src[0];
  if ( Src[1] != Src[0] )
  {
    if ( v63 > 0x7FFFFFFFFFFFFFFFi64 )
      unknown_libname_4(v59, v58);
    v64 = sub_1400013D0(Src[1] - Src[0]);
    *(_QWORD *)&v95 = v64;
    *((_QWORD *)&v95 + 1) = v64;
    v96 = (__int64)v64 + v63;
    v65 = Src[1] - Src[0];
    memmove(v64, Src[0], Src[1] - Src[0]);
    *((_QWORD *)&v95 + 1) = (char *)v64 + v65;
  }
  *(_OWORD *)Block = 0i64;
  v78 = 0i64;
  v66 = (char *)sub_1400013D0(0x48ui64);
  Block[0] = v66;
  Block[1] = v66;
  v78 = v66 + 72;
  v80 = Block;
  v67 = (char *)v92;
  v84 = v66;
  v85 = v66;
  v86 = Block;
  do
  {
    sub_140001E50(v66, (__int64)v67);
    v66 += 24;
    v85 = v66;
    v67 += 24;
  }
  while ( v67 != &v97 );
  Block[1] = v66;
  v68 = (_OWORD *)sub_140009070(v81, Block);
  v69 = v79;
  *v79 = *v68;
  v69[1] = v68[1];
  v70 = (char *)Block[0];
  if ( Block[0] )
  {
    v71 = (char *)Block[1];
    if ( Block[0] != Block[1] )
    {
      do
      {
        sub_140002E20((__int64)v70);
        v70 += 24;
      }
      while ( v70 != v71 );
      v70 = (char *)Block[0];
    }
    v72 = v70;
    if ( (unsigned __int64)(24 * ((v78 - v70) / 24)) >= 0x1000 )
    {
      v70 = (char *)*((_QWORD *)v70 - 1);
      if ( (unsigned __int64)(v72 - v70 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v70);
    *(_OWORD *)Block = 0i64;
    v78 = 0i64;
    v69 = v79;
  }
  `eh vector destructor iterator'(v92, 0x18ui64, 3ui64, sub_140002420);
  v73 = Src[0];
  if ( Src[0] )
  {
    if ( (unsigned __int64)(v76 - (_BYTE *)Src[0]) >= 0x1000 )
    {
      v73 = (void *)*((_QWORD *)Src[0] - 1);
      if ( (unsigned __int64)(Src[0] - v73 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v73);
    *(_OWORD *)Src = 0i64;
    v76 = 0i64;
  }
  sub_140002E20((__int64)&v90);
  return v69;
}


// --- Function: sub_140004D50 ---
BOOL __fastcall sub_140004D50(HWND a1, HDC a2)
{
  HBRUSH SolidBrush; // rbx
  int v4; // er12
  void *v5; // rcx
  const CHAR *v6; // r9
  CHAR *v7; // rcx
  size_t v8; // r14
  void **v9; // r13
  size_t v10; // rsi
  unsigned __int64 v11; // rbx
  CHAR *v12; // rdi
  unsigned int v13; // er14
  const CHAR *v14; // r9
  CHAR *v15; // rcx
  int v16; // er13
  __m128i si128; // xmm6
  COLORREF v18; // ecx
  HBRUSH v19; // rbx
  char *v20; // rdi
  __int64 v21; // rcx
  unsigned int v22; // edx
  unsigned int v23; // er8
  unsigned int v24; // edx
  unsigned __int64 v25; // rsi
  unsigned __int64 v26; // r14
  CHAR *v27; // rbx
  int v28; // er14
  const CHAR *v29; // r9
  CHAR *v30; // rcx
  int i; // ebx
  int v32; // edi
  int v33; // ecx
  COLORREF v34; // eax
  HBRUSH v35; // rbx
  __int64 v36; // rax
  __int64 v37; // rax
  __int64 v38; // rax
  __int64 v39; // rax
  __int64 v40; // rax
  int v41; // er14
  char v42; // cl
  CHAR *v43; // rdi
  unsigned __int64 v44; // rbx
  LPCSTR v45; // rbx
  CHAR *v46; // r9
  void *v47; // rcx
  int v49; // [rsp+30h] [rbp-D0h]
  int v50; // [rsp+34h] [rbp-CCh]
  __int64 v51; // [rsp+38h] [rbp-C8h]
  HGDIOBJ h; // [rsp+40h] [rbp-C0h]
  HGDIOBJ ho; // [rsp+48h] [rbp-B8h]
  int *v54; // [rsp+50h] [rbp-B0h] BYREF
  void **v55; // [rsp+58h] [rbp-A8h] BYREF
  char v56[96]; // [rsp+60h] [rbp-A0h] BYREF
  unsigned __int64 v57; // [rsp+C0h] [rbp-40h]
  int v58; // [rsp+C8h] [rbp-38h]
  char v59[104]; // [rsp+D8h] [rbp-28h] BYREF
  LPCSTR lpString[2]; // [rsp+140h] [rbp+40h] BYREF
  int c[4]; // [rsp+150h] [rbp+50h]
  CHAR String[16]; // [rsp+160h] [rbp+60h] BYREF
  int v63[4]; // [rsp+170h] [rbp+70h]
  RECT rc; // [rsp+180h] [rbp+80h] BYREF
  struct tagRECT Rect; // [rsp+190h] [rbp+90h] BYREF
  char v66[3]; // [rsp+1B5h] [rbp+B5h] BYREF

  Rect = 0i64;
  GetClientRect(a1, &Rect);
  SolidBrush = CreateSolidBrush(0x211C1Au);
  FillRect(a2, &Rect, SolidBrush);
  DeleteObject(SolidBrush);
  v4 = 1;
  SetBkMode(a2, 1);
  SetTextColor(a2, 0xF2EEEBu);
  *(__m128i *)v63 = _mm_load_si128((const __m128i *)&xmmword_14000F720);
  strcpy(String, "Untitled Encore");
  TextOutA(a2, 24, 18, String, 15);
  if ( *(_QWORD *)&v63[2] > 0xFui64 )
  {
    v5 = *(void **)String;
    if ( (unsigned __int64)(*(_QWORD *)&v63[2] + 1i64) >= 0x1000 )
    {
      v5 = *(void **)(*(_QWORD *)String - 8i64);
      if ( (unsigned __int64)(*(_QWORD *)String - (_QWORD)v5 - 8i64) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v5);
  }
  *(_OWORD *)lpString = 0i64;
  *(_OWORD *)c = 0i64;
  lpString[0] = (LPCSTR)sub_1400013D0(0x60ui64);
  *(__m128i *)c = _mm_load_si128(xmmword_14000F740);
  strcpy((char *)lpString[0], "Arrows: row/lane  Q/A: delta  W/S: kind  F: flick  Ctrl+V: paste chart  Enter: playtest");
  v6 = (const CHAR *)lpString;
  if ( *(_QWORD *)&c[2] > 0xFui64 )
    v6 = lpString[0];
  TextOutA(a2, 24, 42, v6, c[0]);
  if ( *(_QWORD *)&c[2] > 0xFui64 )
  {
    v7 = (CHAR *)lpString[0];
    if ( (unsigned __int64)(*(_QWORD *)&c[2] + 1i64) >= 0x1000 )
    {
      v7 = (CHAR *)*((_QWORD *)lpString[0] - 1);
      if ( (unsigned __int64)(lpString[0] - (LPCSTR)v7 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v7);
  }
  v8 = Size;
  if ( 0x7FFFFFFFFFFFFFFFi64 - Size < 8 )
    ((void (__noreturn *)(void))unknown_libname_3)();
  v9 = &Src;
  if ( *(&Size + 1) > 0xF )
    v9 = (void **)Src;
  *(_OWORD *)lpString = 0i64;
  *(_OWORD *)c = 0i64;
  v10 = Size + 8;
  v11 = 15i64;
  v12 = (CHAR *)lpString;
  if ( Size + 8 > 0xF )
  {
    v11 = v10 | 0xF;
    if ( (v10 | 0xF) <= 0x7FFFFFFFFFFFFFFFi64 )
    {
      if ( v11 < 0x16 )
        v11 = 22i64;
    }
    else
    {
      v11 = 0x7FFFFFFFFFFFFFFFi64;
    }
    v12 = (CHAR *)sub_1400013D0(v11 + 1);
    lpString[0] = v12;
  }
  *(_QWORD *)c = v8 + 8;
  *(_QWORD *)&c[2] = v11;
  *(_QWORD *)v12 = 0x203A737574617453i64;
  memcpy(v12 + 8, v9, v8);
  v12[v10] = 0;
  v13 = 32;
  v49 = 32;
  v14 = (const CHAR *)lpString;
  if ( *(_QWORD *)&c[2] > 0xFui64 )
    v14 = lpString[0];
  TextOutA(a2, 24, 66, v14, c[0]);
  if ( *(_QWORD *)&c[2] > 0xFui64 )
  {
    v15 = (CHAR *)lpString[0];
    if ( (unsigned __int64)(*(_QWORD *)&c[2] + 1i64) >= 0x1000 )
    {
      v15 = (CHAR *)*((_QWORD *)lpString[0] - 1);
      if ( (unsigned __int64)(lpString[0] - (LPCSTR)v15 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v15);
  }
  ho = CreatePen(0, 1, 0x564C46u);
  h = SelectObject(a2, ho);
  v51 = 0i64;
  v16 = 110;
  si128 = _mm_load_si128((const __m128i *)&xmmword_14000F710);
  do
  {
    v50 = v4;
    rc.left = 6;
    rc.top = v16 - 4;
    rc.right = 530;
    rc.bottom = v16 + 18;
    v18 = 2958882;
    if ( v4 - 1 == dword_140016488 )
      v18 = 5784629;
    v19 = CreateSolidBrush(v18);
    FillRect(a2, &rc, v19);
    DeleteObject(v19);
    v20 = v66;
    if ( v4 >= 0 )
    {
      v23 = v4;
      do
      {
        --v20;
        v24 = v23 / 0xA;
        v21 = (unsigned __int8)(4 * v24) + v24;
        LOBYTE(v21) = 10 * (v23 / 0xA);
        *v20 = v23 % 0xA + 48;
        v23 /= 0xAu;
      }
      while ( v24 );
    }
    else
    {
      LODWORD(v21) = -v4;
      do
      {
        --v20;
        v22 = (unsigned int)v21 / 0xA;
        *v20 = (unsigned int)v21 % 0xA + 48;
        v21 = (unsigned int)v21 / 0xA;
      }
      while ( v22 );
      *--v20 = 45;
    }
    *(_OWORD *)lpString = 0i64;
    *(_OWORD *)c = 0i64;
    if ( v20 == v66 )
    {
      *(_QWORD *)&c[2] = 15i64;
      LOBYTE(lpString[0]) = 0;
    }
    else
    {
      v25 = v66 - v20;
      if ( (unsigned __int64)(v66 - v20) > 0x7FFFFFFFFFFFFFFFi64 )
        unknown_libname_3(v21);
      if ( v25 > 0xF )
      {
        v26 = v25 | 0xF;
        if ( (v25 | 0xF) <= 0x7FFFFFFFFFFFFFFFi64 )
        {
          if ( v26 < 0x16 )
            v26 = 22i64;
        }
        else
        {
          v26 = 0x7FFFFFFFFFFFFFFFi64;
        }
        v27 = (CHAR *)sub_1400013D0(v26 + 1);
        lpString[0] = v27;
        *(_QWORD *)c = v66 - v20;
        *(_QWORD *)&c[2] = v26;
        memcpy(v27, v20, v66 - v20);
        v27[v25] = 0;
        v13 = v49;
      }
      else
      {
        *(_QWORD *)c = v66 - v20;
        *(_QWORD *)&c[2] = 15i64;
        memcpy(lpString, v20, v66 - v20);
        *((_BYTE *)lpString + v25) = 0;
      }
    }
    v28 = v13 | 0x18;
    v29 = (const CHAR *)lpString;
    if ( *(_QWORD *)&c[2] > 0xFui64 )
      v29 = lpString[0];
    TextOutA(a2, 12, v16, v29, c[0]);
    if ( *(_QWORD *)&c[2] > 0xFui64 )
    {
      v30 = (CHAR *)lpString[0];
      if ( (unsigned __int64)(*(_QWORD *)&c[2] + 1i64) >= 0x1000 )
      {
        v30 = (CHAR *)*((_QWORD *)lpString[0] - 1);
        if ( (unsigned __int64)(lpString[0] - (LPCSTR)v30 - 8) > 0x1F )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      }
      j_j_free(v30);
    }
    for ( i = 40; i < 310; i += 54 )
      Rectangle(a2, i, v16 - 1, i + 50, v16 + 15);
    v32 = *(_BYTE *)(v51 + qword_140016470) & 7;
    v33 = *(_BYTE *)(v51 + qword_140016470) & 0x18;
    if ( v33 == 16 )
    {
      v34 = 6321396;
    }
    else
    {
      v34 = 10148969;
      if ( v33 == 8 )
        v34 = 15779676;
    }
    v35 = CreateSolidBrush(v34);
    SelectObject(a2, v35);
    Ellipse(a2, 54 * v32 + 56, v16 + 1, 54 * v32 + 74, v16 + 17);
    DeleteObject(v35);
    v54 = (int *)&unk_14000F578;
    std::ios::ios(v59);
    std::ostream::ostream(&v54, &v55, 0i64, 0i64);
    *(int **)((char *)&v54 + v54[1]) = (int *)&std::ostringstream::`vftable';
    *(_DWORD *)((char *)&ho + v54[1] + 4) = v54[1] - 136;
    std::streambuf::streambuf(&v55);
    v55 = &std::stringbuf::`vftable';
    v57 = 0i64;
    v58 = 4;
    v36 = sub_140001160((__int64)&v54, "d=");
    v37 = std::ostream::operator<<(v36, *(unsigned __int8 *)(v51 + qword_140016470 + 1));
    v38 = sub_140001160(v37, " k=");
    v39 = std::ostream::operator<<(v38, (*(unsigned __int8 *)(v51 + qword_140016470) >> 3) & 3);
    v40 = sub_140001160(v39, " f=");
    std::ostream::operator<<(v40, (*(unsigned __int8 *)(v51 + qword_140016470) >> 5) & 1);
    *(_OWORD *)String = 0i64;
    *(__m128i *)v63 = si128;
    String[0] = 0;
    v41 = v28 | 6;
    *(_OWORD *)lpString = 0i64;
    *(_QWORD *)c = 0i64;
    v42 = v58;
    if ( (v58 & 0x22) == 2 )
      goto LABEL_66;
    if ( !std::streambuf::pptr(&v55) )
    {
      v42 = v58;
LABEL_66:
      if ( (v42 & 4) != 0 || !std::streambuf::gptr(&v55) )
      {
        v45 = lpString[1];
        v43 = (CHAR *)lpString[0];
      }
      else
      {
        v43 = (CHAR *)std::streambuf::eback(&v55);
        v45 = (LPCSTR)(std::streambuf::egptr(&v55) - (_QWORD)v43);
      }
      goto LABEL_70;
    }
    v43 = (CHAR *)std::streambuf::pbase(&v55);
    v44 = std::streambuf::pptr(&v55);
    if ( v44 < v57 )
      v44 = v57;
    v45 = (LPCSTR)(v44 - (_QWORD)v43);
    std::streambuf::epptr(&v55);
LABEL_70:
    if ( v43 )
      sub_1400030D0(String, v43, (size_t)v45);
    v13 = v41 & 0xFFFFFFFC | 1;
    v49 = v13;
    v46 = String;
    if ( *(_QWORD *)&v63[2] > 0xFui64 )
      v46 = *(CHAR **)String;
    TextOutA(a2, 330, v16, v46, v63[0]);
    if ( *(_QWORD *)&v63[2] > 0xFui64 )
    {
      v47 = *(void **)String;
      if ( (unsigned __int64)(*(_QWORD *)&v63[2] + 1i64) >= 0x1000 )
      {
        v47 = *(void **)(*(_QWORD *)String - 8i64);
        if ( (unsigned __int64)(*(_QWORD *)String - (_QWORD)v47 - 8i64) > 0x1F )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      }
      j_j_free(v47);
    }
    *(int **)((char *)&v54 + v54[1]) = (int *)&std::ostringstream::`vftable';
    *(_DWORD *)((char *)&ho + v54[1] + 4) = v54[1] - 136;
    sub_140002300((__int64)&v55);
    std::ostream::~ostream<char,std::char_traits<char>>(v56);
    std::ios::~ios<char,std::char_traits<char>>(v59);
    v16 += 24;
    ++v4;
    v51 += 2i64;
  }
  while ( v50 < 20 );
  SelectObject(a2, h);
  return DeleteObject(ho);
}


// --- Function: sub_1400056F0 ---
_QWORD *__fastcall sub_1400056F0(_QWORD *a1, unsigned __int64 a2, size_t a3)
{
  unsigned __int64 v3; // r14
  void **v4; // rcx
  __int64 v5; // rbp
  unsigned __int64 v6; // r12
  unsigned __int64 v7; // r13
  unsigned __int64 v8; // rbx
  __int64 v9; // rsi
  unsigned __int64 v10; // rdi
  unsigned __int64 v11; // r15
  void **v12; // rdx
  unsigned __int64 v13; // rcx
  unsigned __int64 v14; // rcx
  unsigned __int64 v15; // rax
  unsigned __int64 v16; // r8
  char *v17; // rbx
  unsigned __int64 v18; // rsi
  char *v19; // rax
  __int64 v20; // rbx
  size_t v21; // r8
  void **v22; // rdx
  size_t v23; // rcx
  char *v24; // rsi
  size_t v25; // rdi
  _QWORD *v26; // rbx
  void *v27; // rcx
  __int64 v29; // [rsp+30h] [rbp-88h]
  size_t v30; // [rsp+40h] [rbp-78h]
  void *Buf1[2]; // [rsp+50h] [rbp-68h] BYREF
  size_t Size; // [rsp+60h] [rbp-58h]
  unsigned __int64 v34; // [rsp+68h] [rbp-50h]

  v30 = a3;
  v3 = a2;
  v4 = *(void ***)a2;
  if ( *(_QWORD *)(a2 + 8) - *(_QWORD *)a2 < 0x40ui64 )
    goto LABEL_44;
  if ( *(_BYTE *)v4 != 127 )
    goto LABEL_44;
  if ( *((_BYTE *)v4 + 1) != 69 )
    goto LABEL_44;
  if ( *((_BYTE *)v4 + 2) != 76 )
    goto LABEL_44;
  if ( *((_BYTE *)v4 + 3) != 70 )
    goto LABEL_44;
  if ( *((_BYTE *)v4 + 4) != 2 )
    goto LABEL_44;
  if ( *((_BYTE *)v4 + 5) != 1 )
    goto LABEL_44;
  v5 = sub_1400084A0(a2, 40i64);
  v4 = *(void ***)v3;
  a3 = *(_QWORD *)(v3 + 8) - *(_QWORD *)v3;
  if ( a3 < 0x3C )
    goto LABEL_44;
  v6 = *((unsigned __int16 *)v4 + 29);
  if ( a3 < 0x3E
    || (v7 = *((unsigned __int16 *)v4 + 30), a3 < 0x40)
    || (a2 = *((unsigned __int16 *)v4 + 31), v6 < 0x40)
    || a2 >= v7
    || (v8 = v5 + a2 * v6, v6 + v8 > a3)
    || (v9 = sub_1400084A0(v3, v8 + 24),
        v29 = v9,
        v10 = sub_1400084A0(v3, v8 + 32) + v9,
        v10 > *(_QWORD *)(v3 + 8) - *(_QWORD *)v3)
    || (v11 = 0i64, !v7) )
  {
LABEL_44:
    sub_1400062A0(v4, a2, a3);
  }
  while ( 1 )
  {
    v12 = *(void ***)v3;
    v13 = *(_QWORD *)(v3 + 8) - *(_QWORD *)v3;
    if ( v5 + v6 > v13
      || v5 + 4 > v13
      || (v14 = (*((unsigned __int8 *)v12 + v5 + 1) | ((unsigned __int64)*(unsigned __int16 *)((char *)v12 + v5 + 2) << 8)) << 8,
          v15 = v9 + (v14 | *((unsigned __int8 *)v12 + v5)),
          v15 >= v10) )
    {
      ((void (__noreturn *)(void))sub_1400062A0)();
    }
    v16 = v9 + (v14 | *((unsigned __int8 *)v12 + v5));
    do
    {
      if ( !*((_BYTE *)v12 + v16) )
        break;
      ++v16;
    }
    while ( v16 < v10 );
    *(_OWORD *)Buf1 = 0i64;
    Size = 0i64;
    v34 = 0i64;
    sub_1400015A0(Buf1, (char *)v12 + v15, v16 - v15);
    v4 = Buf1;
    v17 = (char *)Buf1[0];
    v18 = v34;
    if ( v34 > 0xF )
      v4 = (void **)Buf1[0];
    a3 = Size;
    if ( Size == *(_QWORD *)(v30 + 8) && (!Size || !memcmp(v4, *(const void **)v30, Size)) )
      break;
    if ( v18 > 0xF )
    {
      v19 = v17;
      if ( v18 + 1 >= 0x1000 )
      {
        v17 = (char *)*((_QWORD *)v17 - 1);
        if ( (unsigned __int64)(v19 - v17 - 8) > 0x1F )
          goto LABEL_42;
      }
      j_j_free(v17);
    }
    ++v11;
    v5 += v6;
    if ( v11 >= v7 )
      goto LABEL_44;
    v9 = v29;
  }
  v20 = sub_1400084A0(v3, v5 + 24);
  v21 = sub_1400084A0(v3, v5 + 32);
  v22 = *(void ***)v3;
  v23 = *(_QWORD *)(v3 + 8) - *(_QWORD *)v3;
  if ( v20 + v21 > v23 )
    sub_1400062A0(v23, v22, v21);
  v24 = (char *)v22 + v20;
  *a1 = 0i64;
  a1[1] = 0i64;
  a1[2] = 0i64;
  v25 = v21;
  if ( v21 )
  {
    if ( v21 > 0x7FFFFFFFFFFFFFFFi64 )
      unknown_libname_4(v23, -v20);
    v26 = sub_1400013D0(v21);
    *a1 = v26;
    a1[1] = v26;
    a1[2] = (char *)v26 + v25;
    memmove(v26, v24, v25);
    a1[1] = (char *)v26 + v25;
  }
  if ( v34 > 0xF )
  {
    v27 = Buf1[0];
    if ( v34 + 1 >= 0x1000 )
    {
      v27 = (void *)*((_QWORD *)Buf1[0] - 1);
      if ( (unsigned __int64)(Buf1[0] - v27 - 8) > 0x1F )
LABEL_42:
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v27);
  }
  return a1;
}


// --- Function: sub_140005AB0 ---
_OWORD *__fastcall sub_140005AB0(_OWORD *a1, __int64 *a2, __int64 *a3)
{
  size_t v4; // rbx
  _BYTE *v5; // rsi
  unsigned __int64 v6; // rdx
  __int64 v7; // r8
  _BYTE *v8; // rdi
  _BYTE *v9; // rdi
  unsigned __int64 v10; // rcx
  const void *v11; // rdx
  void *v12; // rcx
  size_t v13; // r8
  _BYTE *v14; // rcx
  _BYTE *v15; // rdi
  _QWORD *v16; // rsi
  __int64 v17; // r15
  unsigned __int64 v18; // r12
  unsigned __int64 v19; // rcx
  unsigned __int64 v20; // rdx
  size_t v21; // r14
  void *v22; // rcx
  _BYTE *v23; // r10
  __int64 v24; // rax
  _QWORD *v25; // r14
  __int64 v26; // r15
  unsigned __int64 v27; // r12
  unsigned __int64 v28; // rcx
  unsigned __int64 v29; // rdx
  unsigned int v30; // esi
  unsigned __int64 v31; // r9
  __int64 v32; // r15
  unsigned __int64 v33; // r13
  unsigned __int64 v34; // r12
  unsigned __int64 i; // rax
  unsigned int v36; // eax
  unsigned __int8 v37; // r9
  int v38; // er11
  int v39; // er9
  int v40; // er10
  _OWORD *v41; // rbx
  char *v42; // rax
  _QWORD *Src; // [rsp+30h] [rbp-59h]
  void *Srca; // [rsp+30h] [rbp-59h]
  _BYTE *Src_8; // [rsp+38h] [rbp-51h]
  _BYTE *Src_8a; // [rsp+38h] [rbp-51h]
  _BYTE *v48; // [rsp+40h] [rbp-49h]
  int v49[2]; // [rsp+48h] [rbp-41h]
  __int64 *v50; // [rsp+50h] [rbp-39h]
  __int64 v51; // [rsp+58h] [rbp-31h]
  _OWORD *v52; // [rsp+60h] [rbp-29h]
  __int128 v53; // [rsp+70h] [rbp-19h]
  __int128 v54; // [rsp+80h] [rbp-9h]
  __int128 v55; // [rsp+90h] [rbp+7h]
  __int128 v56; // [rsp+A0h] [rbp+17h]

  v50 = a3;
  v52 = a1;
  if ( a3[1] - *a3 != 40 )
    sub_1400062A0(a1, a2, a3);
  Src = sub_1400013D0(8ui64);
  *Src = 0x7FE56A1D04390025i64;
  v4 = 0x7FFFFFFFFFFFFFFFi64;
  v5 = sub_1400013D0(0xCui64);
  v5[8] = 40;
  memmove(v5, Src, 8ui64);
  if ( Src )
    j_j_free(Src);
  Srca = v5;
  v8 = v5 + 9;
  v48 = v5 + 12;
  Src_8 = v5 + 9;
  if ( v5 + 9 == v5 + 12 )
  {
    v5 = sub_1400013D0(0x12ui64);
    v5[9] = 0;
    v11 = Srca;
    v12 = v5;
    if ( v8 == Src_8 )
    {
      v13 = Src_8 - (_BYTE *)Srca;
    }
    else
    {
      memmove(v5, Srca, v8 - (_BYTE *)Srca);
      v13 = Src_8 - v8;
      v12 = v5 + 10;
      v11 = v8;
    }
    memmove(v12, v11, v13);
    v14 = Srca;
    if ( Srca )
    {
      if ( (unsigned __int64)(v48 - (_BYTE *)Srca) >= 0x1000 )
      {
        v14 = (_BYTE *)*((_QWORD *)Srca - 1);
        if ( (unsigned __int64)((_BYTE *)Srca - v14 - 8) > 0x1F )
          goto LABEL_35;
      }
      j_j_free(v14);
    }
    Srca = v5;
    v9 = v5 + 10;
    v10 = (unsigned __int64)(v5 + 18);
    v48 = v5 + 18;
  }
  else
  {
    *v8 = 0;
    v9 = v5 + 10;
    v10 = (unsigned __int64)(v5 + 12);
  }
  if ( v9 != (_BYTE *)v10 )
  {
    *v9 = 0;
    v15 = v9 + 1;
    v10 = (unsigned __int64)v48;
    v16 = Srca;
    goto LABEL_26;
  }
  v17 = v9 - v5;
  if ( v9 - v5 == 0x7FFFFFFFFFFFFFFFi64 )
    goto LABEL_72;
  v18 = v17 + 1;
  v19 = v10 - (_QWORD)v5;
  v20 = v19 >> 1;
  if ( v19 <= 0x7FFFFFFFFFFFFFFFi64 - (v19 >> 1) )
  {
    v21 = v19 + v20;
    if ( v19 + v20 < v18 )
      v21 = v17 + 1;
  }
  else
  {
    v21 = 0x7FFFFFFFFFFFFFFFi64;
  }
  v16 = sub_1400013D0(v21);
  *((_BYTE *)v16 + v17) = 0;
  memmove(v16, Srca, v9 - (_BYTE *)Srca);
  v22 = Srca;
  if ( Srca )
  {
    if ( (unsigned __int64)(v48 - (_BYTE *)Srca) < 0x1000
      || (v22 = (void *)*((_QWORD *)Srca - 1), (unsigned __int64)((_BYTE *)Srca - (_BYTE *)v22 - 8) <= 0x1F) )
    {
      j_j_free(v22);
      goto LABEL_25;
    }
LABEL_35:
    invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
  }
LABEL_25:
  Srca = v16;
  v15 = (char *)v16 + v18;
  v10 = (unsigned __int64)v16 + v21;
  v48 = (char *)v16 + v21;
LABEL_26:
  if ( v15 != (_BYTE *)v10 )
  {
    *v15 = 0;
    v23 = v15 + 1;
    v24 = (__int64)v48;
    v25 = Srca;
    goto LABEL_38;
  }
  v26 = v15 - (_BYTE *)v16;
  if ( v15 - (_BYTE *)v16 == 0x7FFFFFFFFFFFFFFFi64 )
LABEL_72:
    unknown_libname_4(v10, v6);
  v27 = v26 + 1;
  v28 = v10 - (_QWORD)v16;
  v29 = v28 >> 1;
  if ( v28 <= 0x7FFFFFFFFFFFFFFFi64 - (v28 >> 1) )
  {
    v4 = v28 + v29;
    if ( v28 + v29 < v27 )
      v4 = v26 + 1;
  }
  v25 = sub_1400013D0(v4);
  *((_BYTE *)v25 + v26) = 0;
  memmove(v25, Srca, v15 - (_BYTE *)Srca);
  v10 = (unsigned __int64)Srca;
  if ( Srca )
  {
    if ( (unsigned __int64)(v48 - (_BYTE *)Srca) >= 0x1000 )
    {
      v10 = *((_QWORD *)Srca - 1);
      if ( (unsigned __int64)Srca - v10 - 8 > 0x1F )
        goto LABEL_35;
    }
    j_j_free((void *)v10);
  }
  v23 = (char *)v25 + v27;
  v24 = (__int64)v25 + v4;
LABEL_38:
  v51 = v24;
  Src_8a = v23;
  v53 = 0i64;
  v54 = 0i64;
  v55 = 0i64;
  v56 = 0i64;
  v30 = 834924557;
  v31 = 0i64;
  v32 = *a2;
  v33 = a2[1] - *a2;
  if ( !v33 )
    goto LABEL_71;
  while ( 1 )
  {
    v34 = v31 + 4;
    if ( v31 + 4 > v33 )
      goto LABEL_71;
    v49[0] = 0;
    for ( i = 0i64; i < 4; ++i )
    {
      while ( 1 )
      {
        while ( 1 )
        {
          while ( 1 )
          {
            v7 = *(unsigned __int8 *)(v32 + i + v31);
            if ( i )
              break;
            LOBYTE(v49[0]) = v7 ^ (17 * v31 - 93);
            i = 1i64;
          }
          if ( i != 1 )
            break;
          BYTE1(v49[0]) = v7 ^ (29 * v31 + 17);
          i = 2i64;
        }
        v10 = (unsigned __int8)v31;
        if ( i != 2 )
          break;
        BYTE2(v49[0]) = v7 ^ (31 * v31 + 123);
        i = 3i64;
      }
      LOBYTE(v7) = (37 * v31 - 59) ^ v7;
      *((_BYTE *)v49 + i) = v7;
    }
    v36 = v49[0];
    if ( LOBYTE(v49[0]) != 33 )
      break;
    v6 = BYTE1(v49[0]);
    v10 = v23 - (_BYTE *)v25;
    if ( BYTE1(v49[0]) >= (unsigned __int64)(v23 - (_BYTE *)v25) )
      goto LABEL_71;
    v10 = HIWORD(v49[0]);
    if ( *((_BYTE *)v25 + BYTE1(v49[0])) != BYTE2(v49[0]) )
      goto LABEL_71;
    v10 = HIBYTE(v49[0]) ^ (v30 + BYTE2(v49[0]));
    v30 = BYTE1(v49[0]) + 33 * v10;
LABEL_61:
    v31 = v34;
    if ( v34 >= v33 )
      goto LABEL_71;
  }
  if ( LOBYTE(v49[0]) == 68 )
  {
    v7 = *v50;
    v6 = v50[1] - *v50;
    v10 = 2i64 * BYTE1(v49[0]) + 1;
    if ( v10 >= v6 )
      goto LABEL_71;
    v39 = *(unsigned __int8 *)(v7 + 2i64 * BYTE1(v49[0]) + 1);
    v40 = *(unsigned __int8 *)(v7 + 2i64 * BYTE1(v49[0]));
    v6 = (unsigned __int16)(73 * BYTE1(v49[0]) + v30 + 17 * v40 + 31 * v39);
    v7 = (unsigned __int8)((73 * BYTE1(v49[0]) + v30 + 17 * v40 + 31 * v39) ^ ((unsigned __int16)(73 * BYTE1(v49[0])
                                                                                                + v30
                                                                                                + 17 * v40
                                                                                                + 31 * v39) >> 8));
    v30 = __ROL4__(v7 + (v39 | (v40 << 8)) + (v6 ^ v30), (BYTE1(v49[0]) & 7) + 1);
    v10 = HIWORD(v49[0]);
    if ( (_BYTE)v7 != BYTE2(v49[0]) || (_BYTE)v30 != HIBYTE(v49[0]) )
      goto LABEL_71;
    v23 = Src_8a;
    goto LABEL_61;
  }
  if ( LOBYTE(v49[0]) == 98 )
  {
    v7 = v30 >> (8 * (BYTE1(v49[0]) & 3));
    v6 = HIBYTE(v49[0]) * *(unsigned __int8 *)(((7 * BYTE1(v49[0]) + 3) & 0x1F) + *v50);
    LOBYTE(v7) = BYTE2(v49[0])
               + BYTE1(v49[0])
               + HIBYTE(v49[0]) * *(_BYTE *)(((7 * BYTE1(v49[0]) + 3) & 0x1F) + *v50)
               + v7;
    *((_BYTE *)&v53 + BYTE1(v49[0])) = v7;
    v38 = BYTE1(v36) & 7;
    v10 = (unsigned int)(v38 + 1);
    v30 = __ROL4__(BYTE2(v36) + (unsigned __int8)v7 * (HIBYTE(v36) | 1) + v30, v38 + 1);
    v23 = Src_8a;
    goto LABEL_61;
  }
  v6 = (unsigned int)LOBYTE(v49[0]) - 139;
  if ( LOBYTE(v49[0]) == 139 )
  {
    v7 = (11 * BYTE1(v49[0]) + 7) & 0x1F;
    v37 = HIBYTE(v49[0])
        + BYTE1(v49[0])
        + *((_BYTE *)&v53 + ((5 * BYTE1(v49[0]) + 1) & 0x1F))
        + (v30 >> (8 * (BYTE1(v49[0]) & 3)))
        + (BYTE2(v49[0]) | 1) * *(_BYTE *)(v7 + *v50);
    v6 = v37;
    *((_BYTE *)&v55 + BYTE1(v49[0])) = v37;
    v10 = HIBYTE(v36);
    LOBYTE(v10) = (HIBYTE(v36) & 7) + 1;
    v30 = __ROL4__(HIBYTE(v36) + BYTE2(v36) + (v37 ^ v30), v10);
    v23 = Src_8a;
    goto LABEL_61;
  }
  if ( LOBYTE(v49[0]) != 240 )
LABEL_71:
    sub_1400062A0(v10, v6, v7);
  v41 = v52;
  *v52 = v53;
  v41[1] = v54;
  v41[2] = v55;
  v41[3] = v56;
  if ( v25 )
  {
    v42 = (char *)v25;
    if ( (unsigned __int64)(v51 - (_QWORD)v25) >= 0x1000 )
    {
      v25 = (_QWORD *)*(v25 - 1);
      if ( (unsigned __int64)(v42 - (char *)v25 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v25);
  }
  return v41;
}


// --- Function: sub_1400062A0 ---
void __noreturn sub_1400062A0()
{
  __int64 *v0; // rax
  char pExceptionObject[24]; // [rsp+20h] [rbp-48h] BYREF
  char v2[48]; // [rsp+38h] [rbp-30h] BYREF

  v0 = (__int64 *)sub_140001E30((__int64)v2);
  sub_140002170((__int64)pExceptionObject, v0);
  CxxThrowException(pExceptionObject, (_ThrowInfo *)&_TI2_AVruntime_error_std__);
}


// --- Function: sub_1400062D0 ---
std::ios_base *__fastcall sub_1400062D0(std::ios_base *a1)
{
  std::ios_base::setf(a1, 2048, 3584);
  return a1;
}


// --- Function: sub_140006300 ---
_QWORD *__fastcall sub_140006300(_QWORD *a1, unsigned __int8 **a2)
{
  size_t v3; // rbx
  unsigned __int64 v4; // rdi
  unsigned __int8 *v5; // r15
  size_t v6; // rbp
  void *v7; // rsi
  unsigned __int8 v8; // r13
  __int64 v9; // rcx
  void **v10; // rax
  unsigned __int64 v11; // r14
  unsigned __int64 v12; // rcx
  _QWORD *v13; // rbp
  _BYTE *v14; // rax
  unsigned __int64 v15; // rdx
  void **v16; // rax
  int v17; // ecx
  int v18; // ebx
  void **v19; // rax
  int v20; // ecx
  int v21; // eax
  char v22; // bl
  _BYTE *v23; // rcx
  _BYTE *v24; // r14
  _BYTE *v25; // r15
  unsigned __int64 v26; // rcx
  unsigned __int64 v27; // rdx
  __int64 v28; // r13
  _BYTE *v29; // r8
  _BYTE *v30; // rdx
  char *v31; // rcx
  size_t v32; // r8
  _BYTE *v33; // rax
  unsigned __int64 v35; // [rsp+30h] [rbp-88h]
  unsigned __int8 *v36; // [rsp+38h] [rbp-80h]
  unsigned __int64 v37; // [rsp+38h] [rbp-80h]
  void *Src[2]; // [rsp+50h] [rbp-68h] BYREF
  size_t v39; // [rsp+60h] [rbp-58h]
  unsigned __int64 v40; // [rsp+68h] [rbp-50h]

  *(_OWORD *)Src = 0i64;
  v3 = 0i64;
  v35 = 0i64;
  v39 = 0i64;
  v4 = 15i64;
  v40 = 15i64;
  LOBYTE(Src[0]) = 0;
  v5 = *a2;
  v36 = &a2[1][(_QWORD)*a2];
  v6 = 0x7FFFFFFFFFFFFFFFi64;
  v7 = Src[0];
  if ( *a2 != v36 )
  {
    do
    {
      v8 = *v5;
      if ( !isspace(*v5) )
      {
        if ( v3 >= v4 )
        {
          if ( v3 == 0x7FFFFFFFFFFFFFFFi64 )
            unknown_libname_3(v9);
          v35 = v3 + 1;
          v11 = v4;
          v4 = (v3 + 1) | 0xF;
          if ( v4 <= 0x7FFFFFFFFFFFFFFFi64 )
          {
            v12 = v11 >> 1;
            if ( v11 <= 0x7FFFFFFFFFFFFFFFi64 - (v11 >> 1) )
            {
              if ( v4 < v12 + v11 )
                v4 = v12 + v11;
            }
            else
            {
              v4 = 0x7FFFFFFFFFFFFFFFi64;
            }
          }
          else
          {
            v4 = 0x7FFFFFFFFFFFFFFFi64;
          }
          v13 = sub_1400013D0(v4 + 1);
          v39 = v3 + 1;
          v40 = v4;
          if ( v11 <= 0xF )
          {
            memcpy(v13, Src, v3);
            *((_BYTE *)v13 + v3) = v8;
            *((_BYTE *)v13 + v3 + 1) = 0;
          }
          else
          {
            memcpy(v13, v7, v3);
            *((_BYTE *)v13 + v3) = v8;
            *((_BYTE *)v13 + v3 + 1) = 0;
            v14 = v7;
            if ( v11 + 1 >= 0x1000 )
            {
              v7 = (void *)*((_QWORD *)v7 - 1);
              if ( (unsigned __int64)(v14 - (_BYTE *)v7 - 8) > 0x1F )
                invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
            }
            j_j_free(v7);
          }
          v7 = v13;
          Src[0] = v13;
          v6 = 0x7FFFFFFFFFFFFFFFi64;
          ++v3;
        }
        else
        {
          v39 = v3 + 1;
          v10 = Src;
          if ( v4 > 0xF )
            v10 = (void **)v7;
          *((_BYTE *)v10 + v3) = v8;
          *((_BYTE *)v10 + v3 + 1) = 0;
          v4 = v40;
          v3 = v39;
          v35 = v39;
          v7 = Src[0];
        }
      }
      ++v5;
    }
    while ( v5 != v36 );
  }
  if ( (v3 & 1) != 0 )
    goto LABEL_60;
  *a1 = 0i64;
  a1[1] = 0i64;
  a1[2] = 0i64;
  sub_140008530(a1, v3 >> 1);
  v15 = 0i64;
  v37 = 0i64;
  if ( v3 )
  {
    while ( 1 )
    {
      v16 = Src;
      if ( v4 > 0xF )
        v16 = (void **)v7;
      v17 = *((char *)v16 + v15);
      if ( (unsigned __int8)(v17 - 48) > 9u )
      {
        if ( (unsigned __int8)(v17 - 97) > 5u )
        {
          v18 = v17 - 55;
          if ( (unsigned __int8)(v17 - 65) > 5u )
            v18 = -1;
        }
        else
        {
          v18 = v17 - 87;
        }
      }
      else
      {
        v18 = v17 - 48;
      }
      v19 = Src;
      if ( v4 > 0xF )
        v19 = (void **)v7;
      v20 = *((char *)v19 + v15 + 1);
      if ( (unsigned __int8)(v20 - 48) > 9u )
      {
        if ( (unsigned __int8)(v20 - 97) > 5u )
        {
          v21 = v20 - 55;
          if ( (unsigned __int8)(v20 - 65) > 5u )
            v21 = -1;
        }
        else
        {
          v21 = v20 - 87;
        }
      }
      else
      {
        v21 = v20 - 48;
      }
      if ( v18 < 0 || v21 < 0 )
        break;
      v22 = v21 | (16 * v18);
      v23 = (_BYTE *)a1[2];
      v24 = (_BYTE *)a1[1];
      if ( v24 == v23 )
      {
        v25 = &v24[-*a1];
        if ( v25 == (_BYTE *)0x7FFFFFFFFFFFFFFFi64 )
          unknown_libname_4(v23, v15);
        v26 = (unsigned __int64)&v23[-*a1];
        v27 = v26 >> 1;
        if ( v26 <= 0x7FFFFFFFFFFFFFFFi64 - (v26 >> 1) )
        {
          v6 = v27 + v26;
          if ( v27 + v26 < (unsigned __int64)(v25 + 1) )
            v6 = (size_t)(v25 + 1);
        }
        v28 = (__int64)sub_1400013D0(v6);
        v25[v28] = v22;
        v29 = (_BYTE *)a1[1];
        v30 = (_BYTE *)*a1;
        v31 = (char *)v28;
        if ( v24 == v29 )
        {
          v32 = v29 - v30;
        }
        else
        {
          memmove((void *)v28, v30, v24 - v30);
          v32 = a1[1] - (_QWORD)v24;
          v31 = &v25[v28 + 1];
          v30 = v24;
        }
        memmove(v31, v30, v32);
        sub_140002BF0((__int64)a1, v28, (__int64)(v25 + 1), v6);
        v15 = v37;
      }
      else
      {
        *v24 = v22;
        ++a1[1];
      }
      v15 += 2i64;
      v37 = v15;
      v6 = 0x7FFFFFFFFFFFFFFFi64;
      if ( v15 >= v35 )
        goto LABEL_53;
    }
LABEL_60:
    sub_1400062A0();
  }
LABEL_53:
  if ( v4 > 0xF )
  {
    v33 = v7;
    if ( v4 + 1 >= 0x1000 )
    {
      v7 = (void *)*((_QWORD *)v7 - 1);
      if ( (unsigned __int64)(v33 - (_BYTE *)v7 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v7);
  }
  return a1;
}


// --- Function: sub_140006710 ---
char __fastcall sub_140006710(__int64 a1, __int64 a2)
{
  std::codecvt_base *v3; // rdi
  char result; // al

  v3 = (std::codecvt_base *)sub_140001B00(a2);
  result = std::codecvt_base::always_noconv(v3);
  if ( result )
  {
    *(_QWORD *)(a1 + 104) = 0i64;
  }
  else
  {
    *(_QWORD *)(a1 + 104) = v3;
    return std::streambuf::_Init(a1);
  }
  return result;
}


// --- Function: sub_140006760 ---
_QWORD *__fastcall sub_140006760(_QWORD *a1, char a2)
{
  if ( a2 )
  {
    switch ( a2 )
    {
      case 1:
        sub_140003830(a1, (__int64)&unk_14000F408, 0x13ui64, 65);
        return a1;
      case 2:
        sub_140003830(a1, (__int64)&unk_14000F420, 0xEui64, 199);
        return a1;
      case 3:
        sub_140003830(a1, (__int64)&unk_14000F430, 0xAui64, 109);
        return a1;
      default:
        sub_1400062A0();
    }
  }
  else
  {
    sub_140003830(a1, (__int64)&unk_14000F3FC, 7ui64, 155);
    return a1;
  }
}


// --- Function: sub_140006810 ---
_QWORD *__fastcall sub_140006810(_QWORD *a1, __int64 a2, const void *a3)
{
  _QWORD *v6; // rax

  *a1 = 0i64;
  a1[1] = 0i64;
  a1[2] = 0i64;
  v6 = sub_1400013D0(8ui64);
  *a1 = v6;
  a1[1] = v6;
  a1[2] = v6 + 1;
  *v6 = 0x7FE56A1D04390025i64;
  a1[1] = v6 + 1;
  sub_140008180(a1, (unsigned int)(*(_DWORD *)(a2 + 8) - *(_DWORD *)a2));
  sub_140001660(a1, (_BYTE *)a1[1], *(const void **)a2, *(_QWORD *)(a2 + 8) - *(_QWORD *)a2);
  sub_140001660(a1, (_BYTE *)a1[1], a3, 0x20ui64);
  if ( a1[1] - *a1 != 84i64 )
    sub_1400062A0();
  return a1;
}


// --- Function: sub_1400068D0 ---
__int64 __fastcall sub_1400068D0(__int64 a1, unsigned int a2)
{
  unsigned __int64 v5; // rbx
  __int64 v6; // rcx
  int v7; // eax
  unsigned int v8; // ecx
  int v9; // eax
  int v10; // eax
  int v11; // eax
  unsigned int v12; // ecx
  signed __int64 v13; // rbx
  unsigned int v14; // ecx
  char v15; // [rsp+40h] [rbp-48h] BYREF
  char v16[7]; // [rsp+41h] [rbp-47h] BYREF
  char *v17; // [rsp+48h] [rbp-40h] BYREF
  char *v18; // [rsp+50h] [rbp-38h] BYREF
  char Buffer[32]; // [rsp+58h] [rbp-30h] BYREF
  __int64 v20; // [rsp+78h] [rbp-10h] BYREF

  if ( a2 == -1 )
    return 0i64;
  if ( std::streambuf::pptr(a1) )
  {
    v5 = std::streambuf::epptr(a1);
    if ( std::streambuf::pptr(a1) < v5 )
    {
      *(_BYTE *)std::streambuf::_Pninc(a1) = a2;
      return a2;
    }
  }
  if ( !*(_QWORD *)(a1 + 128) )
    return 0xFFFFFFFFi64;
  if ( std::streambuf::eback(a1) == a1 + 112 )
    std::streambuf::setg(a1, *(_QWORD *)(a1 + 136), *(_QWORD *)(a1 + 136), *(_QWORD *)(a1 + 144));
  v6 = *(_QWORD *)(a1 + 104);
  if ( !v6 )
  {
    v7 = fputc((char)a2, *(FILE **)(a1 + 128));
    v8 = -1;
    if ( v7 != -1 )
      return a2;
    return v8;
  }
  v15 = a2;
  v9 = std::codecvt<char,char,_Mbstatet>::out(v6, a1 + 116, &v15, v16, &v18, Buffer, &v20, &v17);
  if ( v9 )
  {
    v10 = v9 - 1;
    if ( v10 )
    {
      if ( v10 == 2 )
      {
        v11 = fputc(v15, *(FILE **)(a1 + 128));
        v12 = -1;
        if ( v11 != -1 )
          return a2;
        return v12;
      }
      return 0xFFFFFFFFi64;
    }
  }
  if ( v17 != Buffer )
  {
    v13 = v17 - Buffer;
    if ( v13 != fwrite(Buffer, 1ui64, v17 - Buffer, *(FILE **)(a1 + 128)) )
      return 0xFFFFFFFFi64;
  }
  *(_BYTE *)(a1 + 113) = 1;
  v14 = -1;
  if ( v18 != &v15 )
    return a2;
  return v14;
}


// --- Function: sub_140006A90 ---
__int64 __fastcall sub_140006A90(__int64 a1, unsigned int a2)
{
  unsigned __int64 v5; // rbx
  unsigned __int64 v6; // rax
  unsigned __int64 v7; // rsi
  __int64 v8; // rax
  size_t v9; // rsi
  void *v10; // r15
  size_t v11; // rbx
  _QWORD *v12; // r14
  __int64 v13; // rcx
  _QWORD *v14; // r9
  _QWORD *v15; // r8
  _QWORD *v16; // rbx
  __int64 v17; // rax

  if ( (*(_BYTE *)(a1 + 112) & 2) != 0 )
    return 0xFFFFFFFFi64;
  if ( a2 == -1 )
    return 0i64;
  v5 = std::streambuf::pptr(a1);
  v6 = std::streambuf::epptr(a1);
  v7 = v6;
  if ( v5 && v5 < v6 )
  {
    *(_BYTE *)std::streambuf::_Pninc(a1) = a2;
    *(_QWORD *)(a1 + 104) = v5 + 1;
    return a2;
  }
  v8 = std::streambuf::eback(a1);
  v9 = v7 - v8;
  v10 = (void *)v8;
  if ( !v5 )
    v9 = 0i64;
  if ( v9 >= 0x20 )
  {
    if ( v9 < 0x3FFFFFFF )
    {
      v11 = 2 * v9;
      goto LABEL_14;
    }
    v11 = 0x7FFFFFFFi64;
    if ( v9 < 0x7FFFFFFF )
      goto LABEL_14;
    return 0xFFFFFFFFi64;
  }
  v11 = 32i64;
LABEL_14:
  v12 = sub_1400013D0(v11);
  memcpy(v12, v10, v9);
  *(_QWORD *)(a1 + 104) = (char *)v12 + v9 + 1;
  std::streambuf::setp(a1, v12, (char *)v12 + v9, (char *)v12 + v11);
  v13 = a1;
  if ( (*(_BYTE *)(a1 + 112) & 4) != 0 )
  {
    v14 = v12;
    v15 = v12;
  }
  else
  {
    v16 = *(_QWORD **)(a1 + 104);
    v17 = std::streambuf::gptr(a1);
    v14 = v16;
    v13 = a1;
    v15 = (_QWORD *)(v17 + (char *)v12 - (_BYTE *)v10);
  }
  std::streambuf::setg(v13, v12, v15, v14);
  if ( (*(_BYTE *)(a1 + 112) & 1) != 0 )
    sub_140003770(a1 + 116, v10, v9);
  *(_DWORD *)(a1 + 112) |= 1u;
  *(_BYTE *)std::streambuf::_Pninc(a1) = a2;
  return a2;
}


// --- Function: sub_140006BF0 ---
__int64 __fastcall sub_140006BF0(__int64 a1, unsigned __int64 a2)
{
  _QWORD *v4; // rax
  _QWORD *v5; // rbx
  _QWORD *v6; // rcx
  _BYTE *v7; // rcx
  void *v8; // rcx
  _QWORD *v9; // rdi
  char *v10; // rbx
  unsigned __int64 v11; // r15
  __int64 v12; // rax
  __int64 v13; // rdx
  __int64 v14; // rdx
  size_t v15; // r9
  __int64 v16; // r10
  char *v17; // rax
  const char *v19; // [rsp+40h] [rbp-40h] BYREF
  __int64 v20; // [rsp+48h] [rbp-38h]
  void *Block; // [rsp+50h] [rbp-30h] BYREF
  __int128 v22; // [rsp+58h] [rbp-28h]
  void *v23[2]; // [rsp+68h] [rbp-18h] BYREF
  __int64 v24; // [rsp+78h] [rbp-8h]

  *(_QWORD *)a1 = 0i64;
  *(_QWORD *)(a1 + 8) = 0i64;
  *(_QWORD *)(a1 + 16) = 0i64;
  *(_QWORD *)(a1 + 24) = 0i64;
  *(_QWORD *)(a1 + 32) = 0i64;
  *(_QWORD *)(a1 + 40) = 0i64;
  v19 = ".text";
  v20 = 5i64;
  v4 = sub_1400056F0(v23, a2, (size_t)&v19);
  v5 = (_QWORD *)sub_140007880(&Block, v4);
  if ( (_QWORD *)a1 != v5 )
  {
    v6 = *(_QWORD **)a1;
    if ( *(_QWORD *)a1 )
    {
      if ( ((*(_QWORD *)(a1 + 16) - (_QWORD)v6) & 0xFFFFFFFFFFFFFFE0ui64) >= 0x1000 )
      {
        if ( (unsigned __int64)v6 - *(v6 - 1) - 8 > 0x1F )
          goto LABEL_11;
        v6 = (_QWORD *)*(v6 - 1);
      }
      j_j_free(v6);
      *(_QWORD *)a1 = 0i64;
      *(_QWORD *)(a1 + 8) = 0i64;
      *(_QWORD *)(a1 + 16) = 0i64;
    }
    *(_QWORD *)a1 = *v5;
    *(_QWORD *)(a1 + 8) = v5[1];
    *(_QWORD *)(a1 + 16) = v5[2];
    *v5 = 0i64;
    v5[1] = 0i64;
    v5[2] = 0i64;
  }
  v7 = Block;
  if ( Block )
  {
    if ( ((*((_QWORD *)&v22 + 1) - (_QWORD)Block) & 0xFFFFFFFFFFFFFFE0ui64) >= 0x1000 )
    {
      v7 = (_BYTE *)*((_QWORD *)Block - 1);
      if ( (unsigned __int64)((_BYTE *)Block - v7 - 8) > 0x1F )
LABEL_11:
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v7);
    Block = 0i64;
    v22 = 0i64;
  }
  v8 = v23[0];
  if ( v23[0] )
  {
    if ( v24 - (unsigned __int64)v23[0] >= 0x1000 )
    {
      v8 = (void *)*((_QWORD *)v23[0] - 1);
      if ( (unsigned __int64)(v23[0] - v8 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v8);
  }
  v19 = ".rodata";
  v20 = 7i64;
  sub_1400056F0(&Block, a2, (size_t)&v19);
  v9 = sub_1400013D0(0xEui64);
  v23[0] = v9;
  v24 = (__int64)v9 + 14;
  memmove(v9, &unk_14000E6D8, 0xEui64);
  v23[1] = (char *)v9 + 14;
  v10 = (char *)Block;
  v11 = v22 - (_QWORD)Block;
  if ( (__int64)(v22 - (_QWORD)Block) < 14
    || (v12 = sub_14000B7D0(Block, v22, v9, 14i64), v12 == (_QWORD)v22)
    || (v13 = v12 + 14i64 - (_QWORD)v10, v13 + 4 > v11)
    || (v14 = v13 + 1, *(_BYTE *)(v12 + 14) != 2)
    || (v15 = *(unsigned __int16 *)&v10[v14 + 1], v16 = v14 + (unsigned __int8)v10[v14] + 3i64, v16 + v15 > v11) )
  {
    sub_1400062A0();
  }
  sub_140001440((char **)(a1 + 24), &v10[v16], v15);
  if ( v9 )
    j_j_free(v9);
  if ( v10 )
  {
    v17 = v10;
    if ( *((_QWORD *)&v22 + 1) - (_QWORD)v10 >= 0x1000ui64 )
    {
      v10 = (char *)*((_QWORD *)v10 - 1);
      if ( (unsigned __int64)(v17 - v10 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v10);
  }
  return a1;
}


// --- Function: sub_140006F40 ---
char **__fastcall sub_140006F40(char **a1, char *a2)
{
  char **v3; // rsi
  unsigned __int8 *v4; // rcx
  char *v5; // rdx
  unsigned __int8 *v6; // r12
  unsigned __int8 v7; // r15
  __int64 v8; // rcx
  size_t v9; // rdi
  size_t v10; // rsi
  void **v11; // rax
  size_t v12; // rbx
  unsigned __int64 v13; // rcx
  _QWORD *v14; // r14
  _QWORD *v15; // rbx
  int *v16; // rax
  int *v17; // rdi
  void **v18; // rbx
  int v19; // eax
  __int64 v20; // rdx
  int v21; // er15
  void *v22; // rbx
  void *v23; // rcx
  signed __int64 v24; // rsi
  unsigned __int64 v25; // r13
  unsigned __int64 v26; // rcx
  unsigned __int64 v27; // rcx
  unsigned __int64 v28; // rax
  __int64 v29; // r14
  _QWORD *v30; // rdi
  const void *v31; // rdx
  char *v32; // rcx
  char *v33; // r8
  void **v34; // rax
  int *v35; // rax
  int *v36; // rdi
  void **v37; // rbx
  int v38; // eax
  int v39; // er14
  void *v40; // rbx
  char *v41; // rcx
  signed __int64 v42; // rsi
  unsigned __int64 v43; // r15
  unsigned __int64 v44; // rcx
  unsigned __int64 v45; // rcx
  __int64 v46; // r12
  _QWORD *v47; // rdi
  const void *v48; // rdx
  char *v49; // rcx
  char *v50; // r8
  unsigned __int64 v51; // rax
  void *v52; // rcx
  char *v53; // rdi
  char *v54; // rbx
  char *v55; // r8
  char *v56; // r9
  unsigned __int64 i; // r13
  __int64 v58; // rdx
  unsigned __int64 v59; // r12
  unsigned __int64 v60; // rcx
  char v61; // r15
  _BYTE *v62; // rbx
  _QWORD *v63; // rsi
  unsigned __int64 v64; // r8
  unsigned __int64 v65; // rcx
  size_t v66; // r14
  _BYTE *v67; // rdi
  char *v68; // rdx
  void *v69; // rcx
  size_t v70; // r8
  char *v71; // rcx
  unsigned __int64 v72; // r15
  unsigned __int64 v73; // rcx
  unsigned __int64 v74; // rdx
  size_t v75; // r14
  char *v76; // rcx
  void *v77; // rcx
  void *v78; // rcx
  char *v80; // [rsp+30h] [rbp-79h]
  char *v81; // [rsp+38h] [rbp-71h]
  char *v82; // [rsp+40h] [rbp-69h]
  void *Block[2]; // [rsp+48h] [rbp-61h] BYREF
  char *v84; // [rsp+58h] [rbp-51h]
  char *EndPtr; // [rsp+60h] [rbp-49h] BYREF
  unsigned __int8 *v86; // [rsp+68h] [rbp-41h]
  char **v87; // [rsp+78h] [rbp-31h]
  char v88[24]; // [rsp+80h] [rbp-29h] BYREF
  char v89; // [rsp+98h] [rbp-11h]
  void *Src[2]; // [rsp+A0h] [rbp-9h] BYREF
  size_t Size; // [rsp+B0h] [rbp+7h]
  size_t v92; // [rsp+B8h] [rbp+Fh]

  v3 = a1;
  v87 = a1;
  EndPtr = a2;
  sub_140002840((__int64 **)&EndPtr, (__int64)v88);
  if ( v89 )
  {
    sub_140001E50(v3, (__int64)v88);
    if ( v89 )
      sub_140002E20((__int64)v88);
  }
  else
  {
    *(_OWORD *)Block = 0i64;
    v84 = 0i64;
    *(_OWORD *)Src = 0i64;
    Size = 0i64;
    v92 = 15i64;
    LOBYTE(Src[0]) = 0;
    v4 = (unsigned __int8 *)a2;
    if ( *((_QWORD *)a2 + 3) <= 0xFui64 )
    {
      v6 = (unsigned __int8 *)a2;
      v5 = a2;
    }
    else
    {
      v4 = *(unsigned __int8 **)a2;
      v5 = *(char **)a2;
      v6 = *(unsigned __int8 **)a2;
    }
    v86 = (unsigned __int8 *)&v5[*((_QWORD *)a2 + 2)];
    if ( v4 == v86 )
      goto LABEL_72;
    do
    {
      v7 = *v6;
      if ( isdigit(*v6) )
      {
        v9 = Size;
        v10 = v92;
        if ( Size >= v92 )
        {
          if ( Size == 0x7FFFFFFFFFFFFFFFi64 )
            unknown_libname_3(v8);
          v12 = (Size + 1) | 0xF;
          if ( v12 <= 0x7FFFFFFFFFFFFFFFi64 )
          {
            v13 = v92 >> 1;
            if ( v92 <= 0x7FFFFFFFFFFFFFFFi64 - (v92 >> 1) )
            {
              if ( v12 < v92 + v13 )
                v12 = v92 + v13;
            }
            else
            {
              v12 = 0x7FFFFFFFFFFFFFFFi64;
            }
          }
          else
          {
            v12 = 0x7FFFFFFFFFFFFFFFi64;
          }
          v14 = sub_1400013D0(v12 + 1);
          Size = v9 + 1;
          v92 = v12;
          if ( v10 <= 0xF )
          {
            memcpy(v14, Src, v9);
            *((_BYTE *)v14 + v9) = v7;
            *((_BYTE *)v14 + v9 + 1) = 0;
            Src[0] = v14;
          }
          else
          {
            v15 = Src[0];
            memcpy(v14, Src[0], v9);
            *((_BYTE *)v14 + v9) = v7;
            *((_BYTE *)v14 + v9 + 1) = 0;
            if ( v10 + 1 >= 0x1000 )
            {
              if ( (unsigned __int64)v15 - *(v15 - 1) - 8 > 0x1F )
                goto LABEL_69;
              v15 = (_QWORD *)*(v15 - 1);
            }
            j_j_free(v15);
            Src[0] = v14;
          }
        }
        else
        {
          ++Size;
          v11 = Src;
          if ( v92 > 0xF )
            v11 = (void **)Src[0];
          *((_BYTE *)v11 + v9) = v7;
          *((_BYTE *)v11 + v9 + 1) = 0;
        }
      }
      else if ( Size )
      {
        v16 = errno();
        v17 = v16;
        v18 = Src;
        if ( v92 > 0xF )
          v18 = (void **)Src[0];
        *v16 = 0;
        v19 = strtol((const char *)v18, &EndPtr, 10);
        v21 = v19;
        if ( v18 == (void **)EndPtr )
        {
          std::_Xinvalid_argument("invalid stoi argument");
          __debugbreak();
        }
        if ( *v17 == 34 )
        {
          std::_Xout_of_range("stoi argument out of range");
          __debugbreak();
        }
        v22 = Block[1];
        v23 = v84;
        if ( Block[1] == v84 )
        {
          v24 = (Block[1] - Block[0]) >> 2;
          if ( v24 == 0x3FFFFFFFFFFFFFFFi64 )
            goto LABEL_123;
          v25 = v24 + 1;
          v26 = (v84 - (char *)Block[0]) >> 2;
          if ( v26 <= 0x3FFFFFFFFFFFFFFFi64 - (v26 >> 1) )
          {
            v28 = (v26 >> 1) + v26;
            v27 = v24 + 1;
            if ( v28 >= v25 )
              v27 = v28;
            if ( v27 > 0x3FFFFFFFFFFFFFFFi64 )
              goto LABEL_116;
          }
          else
          {
            v27 = 0x3FFFFFFFFFFFFFFFi64;
          }
          v29 = 4 * v27;
          v30 = sub_1400013D0(4 * v27);
          *((_DWORD *)v30 + v24) = v21;
          v31 = Block[0];
          v32 = (char *)v30;
          if ( v22 == Block[1] )
          {
            v33 = (char *)(Block[1] - Block[0]);
          }
          else
          {
            memmove(v30, Block[0], (size_t)v22 - (unsigned __int64)Block[0]);
            v33 = (char *)(Block[1] - v22);
            v32 = (char *)v30 + 4 * v24 + 4;
            v31 = v22;
          }
          memmove(v32, v31, (size_t)v33);
          if ( Block[0] )
            sub_1400037D0((__int64)Block, Block[0], (v84 - (char *)Block[0]) >> 2);
          Block[0] = v30;
          Block[1] = (char *)v30 + 4 * v25;
          v84 = (char *)v30 + v29;
        }
        else
        {
          *(_DWORD *)Block[1] = v19;
          Block[1] = (char *)Block[1] + 4;
        }
        Size = 0i64;
        v34 = Src;
        if ( v92 > 0xF )
          v34 = (void **)Src[0];
        *(_BYTE *)v34 = 0;
      }
      ++v6;
    }
    while ( v6 != v86 );
    if ( !Size )
    {
LABEL_72:
      v41 = (char *)Block[1];
    }
    else
    {
      v35 = errno();
      v36 = v35;
      v37 = Src;
      if ( v92 > 0xF )
        v37 = (void **)Src[0];
      *v35 = 0;
      v38 = strtol((const char *)v37, &EndPtr, 10);
      v39 = v38;
      if ( v37 == (void **)EndPtr )
      {
        std::_Xinvalid_argument("invalid stoi argument");
        __debugbreak();
      }
      if ( *v36 == 34 )
      {
        std::_Xout_of_range("stoi argument out of range");
        __debugbreak();
      }
      v40 = Block[1];
      v23 = v84;
      if ( Block[1] == v84 )
      {
        v42 = (Block[1] - Block[0]) >> 2;
        if ( v42 == 0x3FFFFFFFFFFFFFFFi64 )
LABEL_123:
          unknown_libname_4(v23, v20);
        v43 = v42 + 1;
        v44 = (v84 - (char *)Block[0]) >> 2;
        if ( v44 <= 0x3FFFFFFFFFFFFFFFi64 - (v44 >> 1) )
        {
          v51 = v44 + (v44 >> 1);
          v45 = v42 + 1;
          if ( v51 >= v43 )
            v45 = v51;
          if ( v45 > 0x3FFFFFFFFFFFFFFFi64 )
LABEL_116:
            sub_140002DE0();
        }
        else
        {
          v45 = 0x3FFFFFFFFFFFFFFFi64;
        }
        v46 = 4 * v45;
        v47 = sub_1400013D0(4 * v45);
        *((_DWORD *)v47 + v42) = v39;
        v48 = Block[0];
        v49 = (char *)v47;
        if ( v40 == Block[1] )
        {
          v50 = (char *)(Block[1] - Block[0]);
        }
        else
        {
          memmove(v47, Block[0], (size_t)v40 - (unsigned __int64)Block[0]);
          v50 = (char *)(Block[1] - v40);
          v49 = (char *)v47 + 4 * v42 + 4;
          v48 = v40;
        }
        memmove(v49, v48, (size_t)v50);
        v52 = Block[0];
        if ( Block[0] )
        {
          if ( ((v84 - (char *)Block[0]) & 0xFFFFFFFFFFFFFFFCui64) >= 0x1000 )
          {
            v52 = (void *)*((_QWORD *)Block[0] - 1);
            if ( (unsigned __int64)(Block[0] - v52 - 8) > 0x1F )
LABEL_69:
              invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
          }
          j_j_free(v52);
        }
        Block[0] = v47;
        v41 = (char *)v47 + 4 * v43;
        Block[1] = v41;
        v84 = (char *)v47 + v46;
      }
      else
      {
        *(_DWORD *)Block[1] = v38;
        v41 = (char *)Block[1] + 4;
        Block[1] = (char *)Block[1] + 4;
      }
    }
    if ( ((v41 - (char *)Block[0]) & 0xFFFFFFFFFFFFFFFCui64) != 320 )
      sub_1400062A0();
    v53 = (char *)operator new(0x28ui64);
    memmove(v53, 0i64, 0i64);
    v80 = v53;
    v54 = v53;
    v81 = v53;
    v55 = v53 + 40;
    v82 = v53 + 40;
    v56 = 0i64;
    EndPtr = 0i64;
    for ( i = 0i64; i < 0x140; i += 16i64 )
    {
      v58 = *(unsigned int *)((char *)Block[0] + i);
      LODWORD(v59) = *(_DWORD *)((char *)Block[0] + i + 4);
      LODWORD(v86) = v59;
      v60 = (unsigned __int8)v58;
      LOBYTE(v60) = (-64 * (v58 - (_BYTE)v56)) & 0x40;
      v61 = v58 | v60 | (8 * (*((_BYTE *)Block[0] + i + 8) | (4 * *((_BYTE *)Block[0] + i + 12))));
      if ( v54 == v55 )
      {
        v58 = 0x7FFFFFFFFFFFFFFFi64;
        if ( v54 - v53 == 0x7FFFFFFFFFFFFFFFi64 )
          goto LABEL_117;
        v59 = v54 - v53 + 1;
        v64 = v55 - v53;
        v65 = v64 >> 1;
        if ( v64 <= 0x7FFFFFFFFFFFFFFFi64 - (v64 >> 1) )
        {
          v66 = v65 + v64;
          if ( v65 + v64 < v59 )
            v66 = v54 - v53 + 1;
        }
        else
        {
          v66 = 0x7FFFFFFFFFFFFFFFi64;
        }
        v63 = sub_1400013D0(v66);
        v67 = (char *)v63 + v54 - v53;
        *v67 = v61;
        v68 = v80;
        v69 = v63;
        if ( v54 == v81 )
        {
          v70 = v81 - v80;
        }
        else
        {
          memmove(v63, v80, v54 - v80);
          v70 = v81 - v54;
          v69 = v67 + 1;
          v68 = v54;
        }
        memmove(v69, v68, v70);
        v71 = v80;
        if ( v80 )
        {
          if ( (unsigned __int64)(v82 - v80) >= 0x1000 )
          {
            v71 = (char *)*((_QWORD *)v80 - 1);
            if ( (unsigned __int64)(v80 - v71 - 8) > 0x1F )
LABEL_107:
              invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
          }
          j_j_free(v71);
        }
        v80 = (char *)v63;
        v62 = (char *)v63 + v59;
        v60 = (unsigned __int64)v63 + v66;
        v82 = (char *)v63 + v66;
        LOBYTE(v59) = (_BYTE)v86;
        v56 = EndPtr;
      }
      else
      {
        *v54 = v61;
        v62 = v81 + 1;
        v60 = (unsigned __int64)v82;
        v63 = v80;
      }
      if ( v62 == (_BYTE *)v60 )
      {
        if ( v62 - (_BYTE *)v63 == 0x7FFFFFFFFFFFFFFFi64 )
LABEL_117:
          unknown_libname_4(v60, v58);
        v72 = v62 - (_BYTE *)v63 + 1;
        v73 = v60 - (_QWORD)v63;
        v74 = v73 >> 1;
        if ( v73 <= 0x7FFFFFFFFFFFFFFFi64 - (v73 >> 1) )
        {
          v75 = v74 + v73;
          if ( v74 + v73 < v72 )
            v75 = v62 - (_BYTE *)v63 + 1;
        }
        else
        {
          v75 = 0x7FFFFFFFFFFFFFFFi64;
        }
        v53 = (char *)sub_1400013D0(v75);
        v53[v62 - (_BYTE *)v63] = v59;
        memmove(v53, v80, v62 - v80);
        v76 = v80;
        if ( v80 )
        {
          if ( (unsigned __int64)(v82 - v80) >= 0x1000 )
          {
            v76 = (char *)*((_QWORD *)v80 - 1);
            if ( (unsigned __int64)(v80 - v76 - 8) > 0x1F )
              goto LABEL_107;
          }
          j_j_free(v76);
        }
        v80 = v53;
        v54 = &v53[v72];
        v55 = &v53[v75];
        v82 = &v53[v75];
        v56 = EndPtr;
      }
      else
      {
        *v62 = v59;
        v54 = v62 + 1;
        v55 = v82;
        v53 = v80;
      }
      v81 = v54;
      EndPtr = ++v56;
    }
    v3 = v87;
    *v87 = v53;
    v3[1] = v54;
    v3[2] = v55;
    if ( v92 > 0xF )
    {
      v77 = Src[0];
      if ( v92 + 1 >= 0x1000 )
      {
        v77 = (void *)*((_QWORD *)Src[0] - 1);
        if ( (unsigned __int64)(Src[0] - v77 - 8) > 0x1F )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      }
      j_j_free(v77);
    }
    Size = 0i64;
    v92 = 15i64;
    LOBYTE(Src[0]) = 0;
    v78 = Block[0];
    if ( Block[0] )
    {
      if ( ((v84 - (char *)Block[0]) & 0xFFFFFFFFFFFFFFFCui64) >= 0x1000 )
      {
        v78 = (void *)*((_QWORD *)Block[0] - 1);
        if ( (unsigned __int64)(Block[0] - v78 - 8) > 0x1F )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      }
      j_j_free(v78);
    }
  }
  return v3;
}


// --- Function: sub_140007880 ---
__int64 __fastcall sub_140007880(__int64 a1, _BYTE *a2)
{
  unsigned __int64 v4; // rsi
  char *v5; // rdi
  size_t v6; // rsi
  _QWORD *v7; // rcx
  unsigned __int64 v8; // r13
  __int64 v9; // r8
  unsigned __int64 v10; // rdx
  __int64 v11; // r9
  char *v12; // rcx
  __int64 v13; // rsi
  unsigned __int64 v14; // r15
  unsigned __int64 v15; // rcx
  unsigned __int64 v16; // rdx
  unsigned __int64 v17; // r14
  size_t v18; // r14
  _QWORD *v19; // rbp
  __int64 v20; // rsi
  char *v21; // r8
  _BYTE *v22; // rdx
  _QWORD *v23; // rcx
  size_t v24; // r8
  _QWORD *v25; // rcx
  unsigned __int64 v26; // rdx
  __int128 v28; // [rsp+38h] [rbp-50h]
  __int128 v29; // [rsp+48h] [rbp-40h]

  if ( ((a2[8] - *a2) & 7) != 0 )
    sub_1400062A0();
  *(_QWORD *)a1 = 0i64;
  *(_QWORD *)(a1 + 8) = 0i64;
  *(_QWORD *)(a1 + 16) = 0i64;
  v4 = (*((_QWORD *)a2 + 1) - *(_QWORD *)a2) >> 3;
  v5 = 0i64;
  if ( v4 )
  {
    if ( v4 > 0x7FFFFFFFFFFFFFFi64 )
LABEL_37:
      unknown_libname_5();
    v6 = 32 * v4;
    v5 = (char *)sub_1400013D0(v6);
    memmove(v5, *(const void **)a1, *(_QWORD *)(a1 + 8) - *(_QWORD *)a1);
    v7 = *(_QWORD **)a1;
    if ( *(_QWORD *)a1 )
    {
      if ( ((*(_QWORD *)(a1 + 16) - (_QWORD)v7) & 0xFFFFFFFFFFFFFFE0ui64) >= 0x1000 )
      {
        if ( (unsigned __int64)v7 - *(v7 - 1) - 8 > 0x1F )
LABEL_32:
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        v7 = (_QWORD *)*(v7 - 1);
      }
      j_j_free(v7);
    }
    *(_QWORD *)a1 = v5;
    *(_QWORD *)(a1 + 8) = v5;
    *(_QWORD *)(a1 + 16) = &v5[v6];
  }
  v8 = 0i64;
  v9 = *(_QWORD *)a2;
  v10 = *((_QWORD *)a2 + 1) - *(_QWORD *)a2;
  if ( v10 )
  {
    LOBYTE(v28) = *(_BYTE *)v9;
    *((_QWORD *)&v28 + 1) = *(_BYTE *)(v9 + 1) & 0xF;
    *(_QWORD *)&v29 = (unsigned __int64)*(unsigned __int8 *)(v9 + 1) >> 4;
    WORD4(v29) = *(_WORD *)(v9 + 2);
    v11 = 4i64;
    if ( v10 < 8 )
LABEL_34:
      sub_1400062A0();
    while ( 1 )
    {
      HIDWORD(v29) = *(unsigned __int8 *)(v9 + v11) | ((*(unsigned __int8 *)(v9 + v11 + 1) | (*(unsigned __int16 *)(v9 + v11 + 2) << 8)) << 8);
      v12 = *(char **)(a1 + 16);
      if ( v5 == v12 )
      {
        v13 = (__int64)&v5[-*(_QWORD *)a1] >> 5;
        if ( v13 == 0x7FFFFFFFFFFFFFFi64 )
          goto LABEL_37;
        v14 = v13 + 1;
        v15 = (__int64)&v12[-*(_QWORD *)a1] >> 5;
        v16 = v15 >> 1;
        if ( v15 <= 0x7FFFFFFFFFFFFFFi64 - (v15 >> 1) )
        {
          v17 = v13 + 1;
          if ( v16 + v15 >= v14 )
            v17 = v16 + v15;
          if ( v17 > 0x7FFFFFFFFFFFFFFi64 )
            sub_140002DE0();
        }
        else
        {
          v17 = 0x7FFFFFFFFFFFFFFi64;
        }
        v18 = 4 * v17;
        v19 = sub_1400013D0(v18 * 8);
        v20 = 4 * v13;
        *(_OWORD *)&v19[v20] = v28;
        *(_OWORD *)&v19[v20 + 2] = v29;
        v21 = *(char **)(a1 + 8);
        v22 = *(_BYTE **)a1;
        v23 = v19;
        if ( v5 == v21 )
        {
          v24 = v21 - v22;
        }
        else
        {
          memmove(v19, v22, v5 - v22);
          v24 = *(_QWORD *)(a1 + 8) - (_QWORD)v5;
          v23 = &v19[v20 + 4];
          v22 = v5;
        }
        memmove(v23, v22, v24);
        v25 = *(_QWORD **)a1;
        if ( *(_QWORD *)a1 )
        {
          if ( ((*(_QWORD *)(a1 + 16) - (_QWORD)v25) & 0xFFFFFFFFFFFFFFE0ui64) >= 0x1000 )
          {
            if ( (unsigned __int64)v25 - *(v25 - 1) - 8 > 0x1F )
              goto LABEL_32;
            v25 = (_QWORD *)*(v25 - 1);
          }
          j_j_free(v25);
        }
        *(_QWORD *)a1 = v19;
        v5 = (char *)&v19[4 * v14];
        *(_QWORD *)(a1 + 8) = v5;
        *(_QWORD *)(a1 + 16) = &v19[v18];
      }
      else
      {
        *(_OWORD *)v5 = v28;
        *((_OWORD *)v5 + 1) = v29;
        *(_QWORD *)(a1 + 8) += 32i64;
        v5 = *(char **)(a1 + 8);
      }
      v8 += 8i64;
      v9 = *(_QWORD *)a2;
      v26 = *((_QWORD *)a2 + 1) - *(_QWORD *)a2;
      if ( v8 >= v26 )
        break;
      LOBYTE(v28) = *(_BYTE *)(v9 + v8);
      *((_QWORD *)&v28 + 1) = *(_BYTE *)(v9 + v8 + 1) & 0xF;
      *(_QWORD *)&v29 = (unsigned __int64)*(unsigned __int8 *)(v9 + v8 + 1) >> 4;
      WORD4(v29) = *(_WORD *)(v9 + v8 + 2);
      v11 = v8 + 4;
      if ( v8 + 8 > v26 )
        goto LABEL_34;
    }
  }
  return a1;
}


// --- Function: sub_140007C00 ---
BOOL __fastcall sub_140007C00(HWND hWnd)
{
  BOOL result; // eax
  HANDLE ClipboardData; // rax
  void *v4; // rsi
  const char *v5; // rax
  const char *v6; // rbx
  size_t v7; // rax
  char **v8; // rax
  _BYTE *v9; // rcx
  void *v10; // rcx
  unsigned __int64 v11; // rdi
  void **v12; // rbx
  size_t v13; // rcx
  size_t v14; // r14
  _WORD *v15; // r15
  _BYTE *v16; // rcx
  void *Block; // [rsp+40h] [rbp-58h] BYREF
  __int128 v18; // [rsp+48h] [rbp-50h]
  void *v19[2]; // [rsp+58h] [rbp-40h] BYREF
  __int128 v20; // [rsp+68h] [rbp-30h]

  result = OpenClipboard(hWnd);
  if ( result )
  {
    ClipboardData = GetClipboardData(1u);
    v4 = ClipboardData;
    if ( ClipboardData )
    {
      v5 = (const char *)GlobalLock(ClipboardData);
      v6 = v5;
      if ( v5 )
      {
        *(_OWORD *)v19 = 0i64;
        v20 = 0i64;
        v7 = strlen(v5);
        sub_1400015A0(v19, v6, v7);
        v8 = sub_140006F40((char **)&Block, (char *)v19);
        sub_140002640(qword_140016470, v8);
        v9 = Block;
        if ( Block )
        {
          if ( *((_QWORD *)&v18 + 1) - (_QWORD)Block >= 0x1000ui64 )
          {
            v9 = (_BYTE *)*((_QWORD *)Block - 1);
            if ( (unsigned __int64)((_BYTE *)Block - v9 - 8) > 0x1F )
              invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
          }
          j_j_free(v9);
          Block = 0i64;
          v18 = 0i64;
        }
        if ( *((_QWORD *)&v20 + 1) > 0xFui64 )
        {
          v10 = v19[0];
          if ( (unsigned __int64)(*((_QWORD *)&v20 + 1) + 1i64) >= 0x1000 )
          {
            v10 = (void *)*((_QWORD *)v19[0] - 1);
            if ( (unsigned __int64)(v19[0] - v10 - 8) > 0x1F )
              invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
          }
          j_j_free(v10);
        }
        v11 = *(&Size + 1);
        if ( *(&Size + 1) < 0xD )
        {
          v13 = *(&Size + 1) >> 1;
          v14 = 0x7FFFFFFFFFFFFFFFi64;
          if ( *(&Size + 1) <= 0x7FFFFFFFFFFFFFFFi64 - (*(&Size + 1) >> 1) )
          {
            v14 = 15i64;
            if ( v13 + *(&Size + 1) > 0xF )
              v14 = v13 + *(&Size + 1);
          }
          v15 = sub_1400013D0(v14 + 1);
          Size = 13i64;
          *(&Size + 1) = v14;
          qmemcpy(v15, "Pasted chart", 12);
          v15[6] = (unsigned __int8)aPastedChart[12];
          if ( v11 > 0xF )
          {
            v16 = Src;
            if ( v11 + 1 >= 0x1000 )
            {
              v16 = (_BYTE *)*((_QWORD *)Src - 1);
              if ( (unsigned __int64)((_BYTE *)Src - v16 - 8) > 0x1F )
                invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
            }
            j_j_free(v16);
          }
          Src = v15;
        }
        else
        {
          v12 = &Src;
          if ( *(&Size + 1) > 0xF )
            v12 = (void **)Src;
          Size = 13i64;
          memmove(v12, "Pasted chart.", 0xDui64);
          *((_BYTE *)v12 + 13) = 0;
        }
        GlobalUnlock(v4);
      }
    }
    CloseClipboard();
    return InvalidateRect(hWnd, 0i64, 1);
  }
  return result;
}


// --- Function: sub_140007ED0 ---
__int64 __fastcall sub_140007ED0(_QWORD *a1, unsigned int a2)
{
  unsigned __int64 v4; // rbx
  FILE *v6; // rdx
  _BYTE *v7; // rbx

  if ( std::streambuf::gptr(a1) )
  {
    v4 = std::streambuf::eback(a1);
    if ( v4 < std::streambuf::gptr(a1) && (a2 == -1 || *(unsigned __int8 *)(std::streambuf::gptr(a1) - 1) == a2) )
    {
      std::streambuf::_Gndec(a1);
      if ( a2 == -1 )
        return 0;
      return a2;
    }
  }
  v6 = (FILE *)a1[16];
  if ( !v6 || a2 == -1 )
    return 0xFFFFFFFFi64;
  if ( !a1[13] && ungetc((unsigned __int8)a2, v6) != -1 )
    return a2;
  v7 = a1 + 14;
  if ( (_QWORD *)std::streambuf::gptr(a1) == a1 + 14 )
    return 0xFFFFFFFFi64;
  *v7 = a2;
  if ( (_BYTE *)std::streambuf::eback(a1) != v7 )
  {
    a1[17] = std::streambuf::eback(a1);
    a1[18] = std::streambuf::egptr(a1);
  }
  std::streambuf::setg(a1, a1 + 14, a1 + 14, (char *)a1 + 113);
  return a2;
}


// --- Function: sub_140007FF0 ---
__int64 __fastcall sub_140007FF0(__int64 a1, unsigned int a2)
{
  unsigned __int64 v4; // rsi

  v4 = std::streambuf::gptr(a1);
  if ( !v4
    || v4 <= std::streambuf::eback(a1)
    || a2 != -1 && (_BYTE)a2 != *(_BYTE *)(v4 - 1) && (*(_BYTE *)(a1 + 112) & 2) != 0 )
  {
    return 0xFFFFFFFFi64;
  }
  std::streambuf::gbump(a1, 0xFFFFFFFFi64);
  if ( a2 != -1 )
    *(_BYTE *)std::streambuf::gptr(a1) = a2;
  if ( a2 == -1 )
    return 0;
  return a2;
}


// --- Function: sub_140008080 ---
__int64 __fastcall sub_140008080(_QWORD *a1, _BYTE *a2)
{
  _BYTE *v4; // rcx
  _BYTE *v5; // rsi
  __int64 result; // rax
  size_t v7; // rdi
  _BYTE *v8; // r14
  unsigned __int64 v9; // rcx
  unsigned __int64 v10; // rdx
  __int64 v11; // rbp
  char *v12; // rcx
  _BYTE *v13; // r8
  _BYTE *v14; // rdx
  size_t v15; // r8

  v4 = (_BYTE *)a1[2];
  v5 = (_BYTE *)a1[1];
  if ( v5 == v4 )
  {
    v7 = 0x7FFFFFFFFFFFFFFFi64;
    v8 = &v5[-*a1];
    if ( v8 == (_BYTE *)0x7FFFFFFFFFFFFFFFi64 )
      unknown_libname_4(v4, a2);
    v9 = (unsigned __int64)&v4[-*a1];
    v10 = v9 >> 1;
    if ( v9 <= 0x7FFFFFFFFFFFFFFFi64 - (v9 >> 1) )
    {
      v7 = v10 + v9;
      if ( v10 + v9 < (unsigned __int64)(v8 + 1) )
        v7 = (size_t)(v8 + 1);
    }
    v11 = (__int64)sub_1400013D0(v7);
    v8[v11] = *a2;
    v12 = (char *)v11;
    v13 = (_BYTE *)a1[1];
    v14 = (_BYTE *)*a1;
    if ( v5 == v13 )
    {
      v15 = v13 - v14;
    }
    else
    {
      memmove((void *)v11, v14, v5 - v14);
      v15 = a1[1] - (_QWORD)v5;
      v14 = v5;
      v12 = &v8[v11 + 1];
    }
    memmove(v12, v14, v15);
    return sub_140002BF0((__int64)a1, v11, (__int64)(v8 + 1), v7);
  }
  else
  {
    result = (unsigned __int8)*a2;
    *v5 = result;
    ++a1[1];
  }
  return result;
}


// --- Function: sub_140008180 ---
__int64 __fastcall sub_140008180(_QWORD *a1, int a2)
{
  char v5; // [rsp+38h] [rbp+10h] BYREF

  v5 = a2;
  sub_140008080(a1, &v5);
  v5 = BYTE1(a2);
  sub_140008080(a1, &v5);
  v5 = BYTE2(a2);
  sub_140008080(a1, &v5);
  v5 = HIBYTE(a2);
  return sub_140008080(a1, &v5);
}


// --- Function: sub_1400081F0 ---
__int64 __fastcall sub_1400081F0(__int64 a1, const char *a2)
{
  __int64 v3; // rax
  _BYTE *v4; // rcx
  __int64 v6; // [rsp+38h] [rbp-C8h]
  int *v7; // [rsp+40h] [rbp-C0h] BYREF
  void **v8; // [rsp+48h] [rbp-B8h] BYREF
  char v9[96]; // [rsp+50h] [rbp-B0h] BYREF
  __int64 v10; // [rsp+B0h] [rbp-50h]
  int v11; // [rsp+B8h] [rbp-48h]
  char v12[104]; // [rsp+C8h] [rbp-38h] BYREF
  __int64 v13[2]; // [rsp+130h] [rbp+30h] BYREF
  char v14[8]; // [rsp+140h] [rbp+40h] BYREF
  char v15[152]; // [rsp+148h] [rbp+48h] BYREF
  char v16[96]; // [rsp+1E0h] [rbp+E0h] BYREF
  void *Block; // [rsp+240h] [rbp+140h] BYREF
  __m128i si128; // [rsp+250h] [rbp+150h]

  HIDWORD(v6) = HIDWORD(a1);
  if ( *((_QWORD *)a2 + 3) > 0xFui64 )
    a2 = *(const char **)a2;
  sub_140001C20((__int64)v13, a2, 32, 64, 1);
  *(__int64 *)((char *)v13 + *(int *)(v13[0] + 4)) = (__int64)&std::ifstream::`vftable';
  *(_DWORD *)&v12[*(int *)(v13[0] + 4) + 100] = *(_DWORD *)(v13[0] + 4) - 176;
  if ( (unsigned __int8)std::ios_base::operator!((char *)v13 + *(int *)(v13[0] + 4)) )
  {
    *(_BYTE *)(a1 + 32) = 0;
    *(__int64 *)((char *)v13 + *(int *)(v13[0] + 4)) = (__int64)&std::ifstream::`vftable';
    *(_DWORD *)&v12[*(int *)(v13[0] + 4) + 100] = *(_DWORD *)(v13[0] + 4) - 176;
  }
  else
  {
    v7 = (int *)&unk_14000F578;
    std::ios::ios(v12);
    std::ostream::ostream(&v7, &v8, 0i64, 0i64);
    *(int **)((char *)&v7 + v7[1]) = (int *)&std::ostringstream::`vftable';
    *(_DWORD *)((char *)&v6 + v7[1] + 4) = v7[1] - 136;
    std::streambuf::streambuf(&v8);
    v8 = &std::stringbuf::`vftable';
    v10 = 0i64;
    v11 = 4;
    std::ostream::operator<<(&v7, v14);
    v3 = sub_140009670(&v7, &Block);
    *(_OWORD *)a1 = 0i64;
    *(_QWORD *)(a1 + 16) = 0i64;
    *(_QWORD *)(a1 + 24) = 0i64;
    *(_OWORD *)a1 = *(_OWORD *)v3;
    *(_OWORD *)(a1 + 16) = *(_OWORD *)(v3 + 16);
    *(_QWORD *)(v3 + 16) = 0i64;
    *(_QWORD *)(v3 + 24) = 15i64;
    *(_BYTE *)v3 = 0;
    *(_BYTE *)(a1 + 32) = 1;
    if ( si128.m128i_i64[1] > 0xFui64 )
    {
      v4 = Block;
      if ( (unsigned __int64)(si128.m128i_i64[1] + 1) >= 0x1000 )
      {
        v4 = (_BYTE *)*((_QWORD *)Block - 1);
        if ( (unsigned __int64)((_BYTE *)Block - v4 - 8) > 0x1F )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      }
      j_j_free(v4);
    }
    si128 = _mm_load_si128((const __m128i *)&xmmword_14000F710);
    LOBYTE(Block) = 0;
    *(int **)((char *)&v7 + v7[1]) = (int *)&std::ostringstream::`vftable';
    *(_DWORD *)((char *)&v6 + v7[1] + 4) = v7[1] - 136;
    sub_140002300((__int64)&v8);
    std::ostream::~ostream<char,std::char_traits<char>>(v9);
    std::ios::~ios<char,std::char_traits<char>>(v12);
    *(__int64 *)((char *)v13 + *(int *)(v13[0] + 4)) = (__int64)&std::ifstream::`vftable';
    *(_DWORD *)&v12[*(int *)(v13[0] + 4) + 100] = *(_DWORD *)(v13[0] + 4) - 176;
  }
  sub_140002220((__int64)v14);
  std::istream::~istream<char,std::char_traits<char>>(v15);
  std::ios::~ios<char,std::char_traits<char>>(v16);
  return a1;
}


// --- Function: sub_1400084A0 ---
unsigned __int64 __fastcall sub_1400084A0(__int64 *a1, __int64 a2)
{
  __int64 v2; // r10

  if ( a2 + 8 > (unsigned __int64)(a1[1] - *a1) )
    sub_1400062A0();
  v2 = *a1;
  return *(unsigned __int8 *)(v2 + a2) | ((*(unsigned __int8 *)(v2 + a2 + 1) | ((*(unsigned __int8 *)(v2 + a2 + 2) | ((((*(unsigned __int8 *)(v2 + a2 + 4) | ((*(unsigned __int8 *)(v2 + a2 + 5) | ((*(unsigned __int8 *)(v2 + a2 + 6) | ((unsigned __int64)*(unsigned __int8 *)(v2 + a2 + 7) << 8)) << 8)) << 8)) << 8) | *(unsigned __int8 *)(v2 + a2 + 3)) << 8)) << 8)) << 8);
}


// --- Function: sub_140008530 ---
unsigned __int64 __fastcall sub_140008530(__int64 a1, size_t a2)
{
  const void *v4; // rcx
  unsigned __int64 result; // rax
  __int64 v6; // rdi
  _QWORD *v7; // rbx

  v4 = *(const void **)a1;
  result = *(_QWORD *)(a1 + 16) - (_QWORD)v4;
  if ( a2 > result )
  {
    if ( a2 > 0x7FFFFFFFFFFFFFFFi64 )
      unknown_libname_4(v4, a2);
    v6 = *(_QWORD *)(a1 + 8) - (_QWORD)v4;
    v7 = sub_1400013D0(a2);
    memmove(v7, *(const void **)a1, *(_QWORD *)(a1 + 8) - *(_QWORD *)a1);
    return sub_140002BF0(a1, (__int64)v7, v6, a2);
  }
  return result;
}


// --- Function: sub_1400085C0 ---
void *__fastcall sub_1400085C0(void *a1, __int64 *a2, __int64 *a3)
{
  __int64 v3; // r9
  unsigned __int64 v4; // r15
  unsigned __int64 v6; // r12
  __int64 v7; // rbx
  __int64 v9; // rdi
  __int64 v10; // rcx
  __int64 v11; // rax
  __m128i v12; // xmm6
  __m128i v13; // xmm1
  char v14; // r8
  __int64 v15; // rax
  __int64 v16; // rcx
  __int64 v17; // rcx
  unsigned __int64 v18; // rcx
  unsigned __int64 v19; // rcx
  unsigned __int64 v20; // r9
  unsigned __int64 v21; // rcx
  bool v22; // al
  char v23; // cl
  char v24; // r11
  __int64 v25; // r8
  unsigned __int64 v26; // r9
  unsigned __int64 v27; // rdx
  __m128i v28; // xmm1
  __int64 v29; // rdx
  unsigned __int64 v31; // [rsp+20h] [rbp-E0h]
  __int64 v32; // [rsp+30h] [rbp-D0h]
  unsigned __int64 *v33[2]; // [rsp+38h] [rbp-C8h] BYREF
  __int64 v34; // [rsp+48h] [rbp-B8h] BYREF
  __int64 v35; // [rsp+50h] [rbp-B0h] BYREF
  __int64 v36; // [rsp+58h] [rbp-A8h] BYREF
  char v37; // [rsp+60h] [rbp-A0h]
  __int64 v38; // [rsp+68h] [rbp-98h] BYREF
  char v39; // [rsp+70h] [rbp-90h]
  __int64 v40; // [rsp+78h] [rbp-88h] BYREF
  char v41; // [rsp+80h] [rbp-80h]
  _QWORD v42[6]; // [rsp+90h] [rbp-70h]
  __int128 v43; // [rsp+C0h] [rbp-40h]
  __int128 v44; // [rsp+D0h] [rbp-30h]
  __int64 v45; // [rsp+E0h] [rbp-20h]
  __int128 Src[4]; // [rsp+F0h] [rbp-10h] BYREF

  v3 = *a3;
  v4 = a2[4] - a2[3];
  v6 = a3[1] - *a3;
  v45 = 0i64;
  v7 = 0i64;
  v9 = 0i64;
  v42[2] = 0x20000000i64;
  v42[0] = 0i64;
  v42[1] = 0x10000000i64;
  v43 = 0i64;
  v42[3] = 805306368i64;
  v44 = 0i64;
  v42[4] = v4;
  memset(Src, 0, sizeof(Src));
  v32 = v3;
  v42[5] = v6;
  while ( 2 )
  {
    if ( v7 < 0 || (v10 = *a2, v7 >= (unsigned __int64)((a2[1] - *a2) >> 5)) )
LABEL_66:
      sub_1400062A0();
    v11 = v7++;
    v11 *= 32i64;
    v12 = *(__m128i *)(v11 + v10);
    v13 = *(__m128i *)(v11 + v10 + 16);
    v14 = _mm_cvtsi128_si32(v12);
    switch ( v14 )
    {
      case 5:
        v7 += (__int16)_mm_extract_epi16(v13, 4);
        goto LABEL_61;
      case 21:
      case 29:
      case 37:
      case 53:
      case 61:
      case 85:
      case 93:
      case -75:
        v20 = v42[_mm_srli_si128(v12, 8).m128i_u64[0]];
        if ( (v14 & 8) != 0 )
          v21 = v42[v13.m128i_i64[0]];
        else
          v21 = _mm_cvtsi128_si32(_mm_srli_si128(v13, 12));
        switch ( v14 & 0xF0 )
        {
          case 16:
            v22 = v20 == v21;
            break;
          case 32:
            v22 = v20 > v21;
            break;
          case 48:
            v22 = v20 >= v21;
            break;
          case 80:
            v22 = v20 != v21;
            break;
          case 176:
            v22 = v20 <= v21;
            break;
          default:
            goto LABEL_66;
        }
        if ( v22 )
          v7 += (__int16)_mm_extract_epi16(v13, 4);
LABEL_60:
        v3 = v32;
LABEL_61:
        if ( (unsigned __int64)++v9 < 0x30D40 )
          continue;
        goto LABEL_66;
      case 97:
      case 105:
      case 113:
      case 121:
        if ( v14 == 97 )
        {
          v15 = 4i64;
        }
        else if ( v14 == 105 )
        {
          v15 = 2i64;
        }
        else
        {
          v15 = 8i64;
          if ( v14 == 113 )
            v15 = 1i64;
        }
        v35 = v15;
        v31 = v6;
        v16 = v42[v13.m128i_i64[0]] + (__int16)_mm_extract_epi16(v13, 4);
        v33[0] = (unsigned __int64 *)&v34;
        v34 = v16;
        v33[1] = (unsigned __int64 *)&v35;
        sub_1400026F0(v33, (__int64)&v36, 0x10000000ui64, v3, v6);
        if ( v37 )
        {
          v17 = v36;
        }
        else
        {
          sub_1400026F0(v33, (__int64)&v38, 0x20000000ui64, (__int64)Src, 0x40ui64);
          if ( v39 )
          {
            v17 = v38;
          }
          else
          {
            sub_1400026F0(v33, (__int64)&v40, 0x30000000ui64, a2[3], v4);
            if ( !v41 )
              sub_1400062A0();
            v17 = v40;
          }
        }
        v42[_mm_srli_si128(v12, 8).m128i_u64[0]] = v17;
        goto LABEL_60;
      case 115:
        v18 = (__int16)_mm_extract_epi16(v13, 4) + v42[_mm_srli_si128(v12, 8).m128i_u64[0]];
        if ( v18 < 0x20000000 )
          goto LABEL_66;
        v19 = v18 - 0x20000000;
        if ( v19 > 0x40 || v19 + 1 > 0x40 )
          goto LABEL_66;
        *((_BYTE *)Src + v19) = v42[v13.m128i_i64[0]];
        goto LABEL_61;
      case -107:
        if ( v42[0] )
          goto LABEL_66;
        *(_OWORD *)a1 = 0i64;
        *((_OWORD *)a1 + 1) = 0i64;
        memmove(a1, Src, 0x20ui64);
        return a1;
      default:
        v23 = v14 & 7;
        v24 = v14 & 7;
        if ( (v14 & 7) != 7 && v23 != 4 )
          goto LABEL_66;
        if ( (v14 & 8) != 0 )
        {
          v25 = v42[v13.m128i_i64[0]];
          if ( v23 == 4 )
          {
            v26 = _mm_srli_si128(v12, 8).m128i_u64[0];
            v27 = LODWORD(v42[v26]);
LABEL_47:
            switch ( (unsigned __int8)0x40000000u )
            {
              case 0u:
                v29 = v25 + v27;
                goto LABEL_57;
              case 0x10u:
                v29 = v27 - v25;
                goto LABEL_57;
              case 0x20u:
                v29 = v25 * v27;
                goto LABEL_57;
              case 0x40u:
                v29 = v25 | v27;
                goto LABEL_57;
              case 0x50u:
                v29 = v25 & v27;
                goto LABEL_57;
              case 0x60u:
                v29 = v27 << v25;
                goto LABEL_57;
              case 0x70u:
                v29 = v27 >> v25;
                goto LABEL_57;
              case 0xA0u:
                v29 = v25 ^ v27;
                goto LABEL_57;
              case 0xB0u:
                v29 = v25;
LABEL_57:
                if ( v24 == 4 )
                  v29 = (unsigned int)v29;
                v42[v26] = v29;
                goto LABEL_60;
              default:
                goto LABEL_66;
            }
          }
        }
        else
        {
          v28 = _mm_srli_si128(v13, 12);
          if ( v23 == 4 )
          {
            v26 = _mm_srli_si128(v12, 8).m128i_u64[0];
            v25 = (unsigned int)_mm_cvtsi128_si32(v28);
            v27 = LODWORD(v42[v26]);
            goto LABEL_47;
          }
          v25 = _mm_cvtsi128_si32(v28);
        }
        v26 = _mm_srli_si128(v12, 8).m128i_u64[0];
        v27 = v42[v26];
        goto LABEL_47;
    }
  }
}


// --- Function: sub_140008BE0 ---
fpos_t *__fastcall sub_140008BE0(__int64 a1, fpos_t *a2, __int64 a3, int a4)
{
  fpos_t v8; // rcx
  fpos_t Position; // [rsp+30h] [rbp+8h] BYREF

  if ( std::streambuf::gptr(a1) == a1 + 112 && a4 == 1 && !*(_QWORD *)(a1 + 104) )
    --a3;
  if ( !*(_QWORD *)(a1 + 128)
    || !sub_140002C90(a1)
    || (a3 || a4 != 1) && fseeki64(*(FILE **)(a1 + 128), a3, a4)
    || fgetpos(*(FILE **)(a1 + 128), &Position) )
  {
    *a2 = -1i64;
    a2[1] = 0i64;
    a2[2] = 0i64;
  }
  else
  {
    sub_140002DA0(a1);
    v8 = *(_QWORD *)(a1 + 116);
    *a2 = Position;
    a2[2] = v8;
    a2[1] = 0i64;
  }
  return a2;
}


// --- Function: sub_140008CC0 ---
_QWORD *__fastcall sub_140008CC0(__int64 a1, _QWORD *a2, __int64 a3, int a4, char a5)
{
  bool v9; // cl
  bool v10; // al
  __int64 v11; // r13
  unsigned __int64 v12; // rbx
  unsigned __int64 v13; // rax
  __int64 v14; // rax
  __int64 v15; // r14
  unsigned __int64 v16; // rdx
  int v17; // er15
  __int64 v18; // rax
  __int64 v19; // r15
  __int64 v20; // rax

  v9 = (a5 & 1) != 0 && (*(_BYTE *)(a1 + 112) & 4) != 0;
  v10 = (a5 & 2) != 0 && (*(_BYTE *)(a1 + 112) & 2) != 0;
  if ( v9 || v10 )
    goto LABEL_43;
  v11 = std::streambuf::gptr(a1);
  if ( (*(_BYTE *)(a1 + 112) & 2) != 0 )
  {
    v12 = 0i64;
  }
  else
  {
    v13 = std::streambuf::pptr(a1);
    v12 = v13;
    if ( v13 && *(_QWORD *)(a1 + 104) < v13 )
      *(_QWORD *)(a1 + 104) = v13;
  }
  v14 = std::streambuf::eback(a1);
  v15 = v14;
  v16 = *(_QWORD *)(a1 + 104) - v14;
  if ( !a4 )
  {
    v18 = 0i64;
    goto LABEL_30;
  }
  v17 = a4 - 1;
  if ( !v17 )
  {
    if ( (a5 & 3) != 3 )
    {
      if ( (a5 & 1) != 0 )
      {
        if ( v11 || !v14 )
        {
          v18 = v11 - v14;
          goto LABEL_30;
        }
      }
      else if ( (a5 & 2) != 0 && (v12 || !v14) )
      {
        v18 = v12 - v14;
        goto LABEL_30;
      }
    }
LABEL_43:
    *a2 = -1i64;
    goto LABEL_44;
  }
  if ( v17 != 1 )
    goto LABEL_43;
  v18 = *(_QWORD *)(a1 + 104) - v14;
LABEL_30:
  v19 = v18 + a3;
  if ( v18 + a3 > v16 || v19 && ((a5 & 1) != 0 && !v11 || (a5 & 2) != 0 && !v12) )
    goto LABEL_43;
  if ( (a5 & 1) != 0 && v11 )
    std::streambuf::setg(a1, v15, v19 + v15, *(_QWORD *)(a1 + 104));
  if ( (a5 & 2) != 0 && v12 )
  {
    v20 = std::streambuf::epptr(a1);
    std::streambuf::setp(a1, v15, v19 + v15, v20);
  }
  *a2 = v19;
LABEL_44:
  a2[1] = 0i64;
  a2[2] = 0i64;
  return a2;
}


// --- Function: sub_140008E70 ---
fpos_t *__fastcall sub_140008E70(__int64 a1, fpos_t *a2, _QWORD *a3)
{
  bool v5; // zf
  fpos_t v7; // rcx
  fpos_t *result; // rax
  fpos_t Position; // [rsp+30h] [rbp+8h] BYREF

  v5 = *(_QWORD *)(a1 + 128) == 0i64;
  Position = *a3 + a3[1];
  if ( v5 || !sub_140002C90(a1) || fsetpos(*(FILE **)(a1 + 128), &Position) )
  {
    *a2 = -1i64;
    a2[1] = 0i64;
    a2[2] = 0i64;
    return a2;
  }
  else
  {
    *(_QWORD *)(a1 + 116) = a3[2];
    sub_140002DA0(a1);
    v7 = *(_QWORD *)(a1 + 116);
    *a2 = Position;
    result = a2;
    a2[1] = 0i64;
    a2[2] = v7;
  }
  return result;
}


// --- Function: sub_140008F20 ---
unsigned __int64 *__fastcall sub_140008F20(__int64 a1, unsigned __int64 *a2, _QWORD *a3, char a4)
{
  bool v7; // cl
  bool v8; // al
  unsigned __int64 v9; // rbp
  __int64 v10; // r13
  unsigned __int64 v11; // rdi
  unsigned __int64 v12; // rax
  __int64 v13; // rax
  __int64 v14; // r15
  unsigned __int64 v15; // r12
  __int64 v16; // rax

  v7 = (a4 & 1) != 0 && (*(_BYTE *)(a1 + 112) & 4) != 0;
  v8 = (a4 & 2) != 0 && (*(_BYTE *)(a1 + 112) & 2) != 0;
  if ( v7 || v8 )
    goto LABEL_29;
  v9 = *a3 + a3[1];
  v10 = std::streambuf::gptr(a1);
  if ( (*(_BYTE *)(a1 + 112) & 2) != 0 )
  {
    v11 = 0i64;
  }
  else
  {
    v12 = std::streambuf::pptr(a1);
    v11 = v12;
    if ( v12 && *(_QWORD *)(a1 + 104) < v12 )
      *(_QWORD *)(a1 + 104) = v12;
  }
  v13 = std::streambuf::eback(a1);
  v14 = v13;
  if ( v9 > *(_QWORD *)(a1 + 104) - v13 || v9 && ((a4 & 1) != 0 && !v10 || (a4 & 2) != 0 && !v11) )
  {
LABEL_29:
    *a2 = -1i64;
  }
  else
  {
    v15 = v13 + v9;
    if ( (a4 & 1) != 0 && v10 )
      std::streambuf::setg(a1, v13, v13 + v9, *(_QWORD *)(a1 + 104));
    if ( (a4 & 2) != 0 && v11 )
    {
      v16 = std::streambuf::epptr(a1);
      std::streambuf::setp(a1, v14, v15, v16);
    }
    *a2 = v9;
  }
  a2[1] = 0i64;
  a2[2] = 0i64;
  return a2;
}


// --- Function: sub_140009070 ---
_DWORD *__fastcall sub_140009070(_DWORD *a1, __int64 *a2)
{
  __int64 v2; // rax
  unsigned __int8 **v4; // r12
  unsigned __int8 **i; // r15
  unsigned __int8 *v6; // rbp
  unsigned __int8 *j; // r14
  unsigned __int8 v8; // r11
  __int64 v9; // rbx
  unsigned __int8 v10; // cl
  __int64 v11; // rdi
  unsigned __int8 v12; // r8
  char v13; // r9
  char v14; // r8
  __int64 v15; // rbp
  __int64 v16; // r14
  __int64 v17; // r15
  __int64 v18; // r8
  __int64 v19; // r9
  __int64 v20; // r11
  __int64 v21; // rbx
  char v22; // r10
  __int64 v23; // rdx
  __int64 v24; // r9
  char v25; // r10
  __int64 v26; // r9
  __int64 v27; // r8
  __int64 v28; // r11
  __int64 v29; // rbx
  char v30; // r10
  __int64 v31; // rdx
  __int64 v32; // r9
  char v33; // r10
  __int64 v34; // r9
  __int64 v35; // r8
  __int64 v36; // r11
  char v37; // r10
  unsigned __int8 v38; // r10
  __int64 v39; // r9
  __int64 v40; // r8
  __int64 v41; // r11
  char v42; // r10
  unsigned __int8 v43; // r10
  __int64 v44; // r9
  __int64 v45; // r8
  __int64 v46; // r11
  char v47; // r10
  __int64 v48; // r11
  __int64 v49; // r9
  __int64 v50; // r8
  char v51; // r10

  *a1 = 1095451987;
  v2 = 0i64;
  a1[1] = 1651728201;
  a1[2] = 1769365350;
  a1[3] = 1635087474;
  a1[4] = 1768709996;
  a1[5] = 845112694;
  a1[6] = 557199920;
  a1[7] = 1780286521;
  v4 = (unsigned __int8 **)a2[1];
  for ( i = (unsigned __int8 **)*a2; i != v4; i += 3 )
  {
    v6 = i[1];
    for ( j = *i;
          j != v6;
          *((_BYTE *)a1 + v11) ^= ((unsigned __int8)(v9 + v8 + v13) >> v14) | (unsigned __int8)(((_BYTE)v9 + v8 + v13) << (-v14 & 7)) )
    {
      v8 = *j;
      v9 = v2 & 0x1F;
      v10 = *j++;
      v11 = (7 * (_BYTE)v9 + 13) & 0x1F;
      v12 = *((_BYTE *)a1 + v9)
          + 61 * v2
          + (((*((_BYTE *)a1 + v11) ^ v10) << (v2 & 7)) | ((unsigned __int8)(*((_BYTE *)a1 + v11) ^ v10) >> (-(v2 & 7) & 7)));
      v13 = (v12 << ((*((_BYTE *)a1 + v11) ^ v10) & 7)) | (v12 >> (-((*((_BYTE *)a1 + v11) ^ v10) & 7) & 7));
      *((_BYTE *)a1 + v9) = v13;
      v14 = (v9 + v2++) & 7;
    }
  }
  v15 = 2i64;
  v16 = -16i64;
  v17 = -36i64;
  do
  {
    v18 = ((_BYTE)v17 + 13) & 0x1F;
    v19 = ((_BYTE)v15 - 2) & 0x1F;
    v20 = ((_BYTE)v16 - 11) & 0x1F;
    v21 = v16 & 0x1F;
    v22 = (((_BYTE)v15 - 2 + *((_BYTE *)a1 + v20) + *((_BYTE *)a1 + v19)) << (*((_BYTE *)a1 + v18) & 7)) | ((unsigned __int8)(v15 - 2 + *((_BYTE *)a1 + v20) + *((_BYTE *)a1 + v19)) >> (-(*((_BYTE *)a1 + v18) & 7) & 7));
    *((_BYTE *)a1 + v19) = v22;
    v23 = ((_BYTE)v17 - 2) & 0x1F;
    *((_BYTE *)a1 + v20) ^= ((unsigned __int8)(*((_BYTE *)a1 + v18) + v22 - 91) >> ((v15 - 2) & 7)) | (unsigned __int8)((*((_BYTE *)a1 + v18) + v22 - 91) << (-((v15 - 2) & 7) & 7));
    v24 = ((_BYTE)v15 - 1) & 0x1F;
    v25 = (((_BYTE)v15 - 2 + *((_BYTE *)a1 + v21) + *((_BYTE *)a1 + v24) + 1) << (*((_BYTE *)a1 + v23) & 7)) | ((unsigned __int8)(v15 - 2 + *((_BYTE *)a1 + v21) + *((_BYTE *)a1 + v24) + 1) >> (-(*((_BYTE *)a1 + v23) & 7) & 7));
    *((_BYTE *)a1 + v24) = v25;
    v26 = v15 & 0x1F;
    v27 = ((_BYTE)v17 + 15) & 0x1F;
    v28 = ((_BYTE)v16 + 11) & 0x1F;
    *((_BYTE *)a1 + v21) ^= ((unsigned __int8)(*((_BYTE *)a1 + v23) + v25 - 91) >> ((v15 - 1) & 7)) | (unsigned __int8)((*((_BYTE *)a1 + v23) + v25 - 91) << (-((v15 - 1) & 7) & 7));
    v29 = ((_BYTE)v16 - 10) & 0x1F;
    v30 = (((_BYTE)v15 + *((_BYTE *)a1 + v28) + *((_BYTE *)a1 + v26)) << (*((_BYTE *)a1 + v27) & 7)) | ((unsigned __int8)(v15 + *((_BYTE *)a1 + v28) + *((_BYTE *)a1 + v26)) >> (-(*((_BYTE *)a1 + v27) & 7) & 7));
    *((_BYTE *)a1 + v26) = v30;
    v31 = v17 & 0x1F;
    *((_BYTE *)a1 + v28) ^= ((unsigned __int8)(*((_BYTE *)a1 + v27) + v30 - 91) >> (v15 & 7)) | (unsigned __int8)((*((_BYTE *)a1 + v27) + v30 - 91) << (-(v15 & 7) & 7));
    v32 = ((_BYTE)v15 + 1) & 0x1F;
    v33 = (((_BYTE)v15 - 2 + *((_BYTE *)a1 + v29) + *((_BYTE *)a1 + v32) + 3) << (*((_BYTE *)a1 + v31) & 7)) | ((unsigned __int8)(v15 - 2 + *((_BYTE *)a1 + v29) + *((_BYTE *)a1 + v32) + 3) >> (-(*((_BYTE *)a1 + v31) & 7) & 7));
    *((_BYTE *)a1 + v32) = v33;
    v34 = ((_BYTE)v15 + 2) & 0x1F;
    v35 = ((_BYTE)v17 - 15) & 0x1F;
    v36 = ((_BYTE)v16 + 1) & 0x1F;
    *((_BYTE *)a1 + v29) ^= ((unsigned __int8)(*((_BYTE *)a1 + v31) + v33 - 91) >> ((v15 + 1) & 7)) | (unsigned __int8)((*((_BYTE *)a1 + v31) + v33 - 91) << (-((v15 + 1) & 7) & 7));
    v37 = (((_BYTE)v15 - 2 + *((_BYTE *)a1 + v36) + *((_BYTE *)a1 + v34) + 4) << (*((_BYTE *)a1 + v35) & 7)) | ((unsigned __int8)(v15 - 2 + *((_BYTE *)a1 + v36) + *((_BYTE *)a1 + v34) + 4) >> (-(*((_BYTE *)a1 + v35) & 7) & 7));
    *((_BYTE *)a1 + v34) = v37;
    v38 = *((_BYTE *)a1 + v35) + v37 - 91;
    v39 = ((_BYTE)v15 + 3) & 0x1F;
    v40 = ((_BYTE)v17 + 2) & 0x1F;
    *((_BYTE *)a1 + v36) ^= (v38 >> ((v15 + 2) & 7)) | (unsigned __int8)(v38 << (-((v15 + 2) & 7) & 7));
    v41 = ((_BYTE)v16 + 12) & 0x1F;
    v42 = (((_BYTE)v15 - 2 + *((_BYTE *)a1 + v41) + *((_BYTE *)a1 + v39) + 5) << (*((_BYTE *)a1 + v40) & 7)) | ((unsigned __int8)(v15 - 2 + *((_BYTE *)a1 + v41) + *((_BYTE *)a1 + v39) + 5) >> (-(*((_BYTE *)a1 + v40) & 7) & 7));
    *((_BYTE *)a1 + v39) = v42;
    v43 = *((_BYTE *)a1 + v40) + v42 - 91;
    v44 = ((_BYTE)v15 + 4) & 0x1F;
    v45 = ((_BYTE)v17 - 13) & 0x1F;
    *((_BYTE *)a1 + v41) ^= (v43 >> ((v15 + 3) & 7)) | (unsigned __int8)(v43 << (-((v15 + 3) & 7) & 7));
    v46 = ((_BYTE)v16 - 9) & 0x1F;
    v47 = (((_BYTE)v15 - 2 + *((_BYTE *)a1 + v46) + *((_BYTE *)a1 + v44) + 6) << (*((_BYTE *)a1 + v45) & 7)) | ((unsigned __int8)(v15 - 2 + *((_BYTE *)a1 + v46) + *((_BYTE *)a1 + v44) + 6) >> (-(*((_BYTE *)a1 + v45) & 7) & 7));
    *((_BYTE *)a1 + v44) = v47;
    *((_BYTE *)a1 + v46) ^= ((unsigned __int8)(*((_BYTE *)a1 + v45) + v47 - 91) >> ((v15 - 4) & 7)) | (unsigned __int8)((*((_BYTE *)a1 + v45) + v47 - 91) << (-((v15 - 4) & 7) & 7));
    v48 = ((_BYTE)v16 + 2) & 0x1F;
    v49 = ((_BYTE)v15 + 5) & 0x1F;
    v50 = ((_BYTE)v17 + 4) & 0x1F;
    LOBYTE(v31) = v15 - 2 + *((_BYTE *)a1 + v48) + *((_BYTE *)a1 + v49) + 7;
    v17 -= 120i64;
    v16 += 88i64;
    v51 = ((_BYTE)v31 << (*((_BYTE *)a1 + v50) & 7)) | ((unsigned __int8)v31 >> (-(*((_BYTE *)a1 + v50) & 7) & 7));
    *((_BYTE *)a1 + v49) = v51;
    LOBYTE(v31) = (v15 - 3) & 7;
    v15 += 8i64;
    *((_BYTE *)a1 + v48) ^= ((unsigned __int8)(*((_BYTE *)a1 + v50) + v51 - 91) >> v31) | (unsigned __int8)((*((_BYTE *)a1 + v50) + v51 - 91) << (-(char)v31 & 7));
  }
  while ( (unsigned __int64)(v15 - 2) < 0x60 );
  return a1;
}


// --- Function: sub_140009590 ---
__int64 __fastcall sub_140009590(__int64 a1, char *a2, size_t a3)
{
  bool v5; // zf
  int v6; // er8
  FILE *v7; // rcx
  FILE *v8; // rdi
  __int64 result; // rax
  int *Count; // [rsp+60h] [rbp+8h] BYREF
  char **Pointer; // [rsp+68h] [rbp+10h] BYREF
  char **Base; // [rsp+70h] [rbp+18h] BYREF

  if ( a2 || (v5 = a3 == 0, v6 = 4, !v5) )
    v6 = 0;
  v7 = *(FILE **)(a1 + 128);
  if ( !v7 || setvbuf(v7, a2, v6, a3) )
    return 0i64;
  v8 = *(FILE **)(a1 + 128);
  *(_BYTE *)(a1 + 124) = 1;
  *(_BYTE *)(a1 + 113) = 0;
  std::streambuf::_Init(a1);
  if ( v8 )
  {
    Base = 0i64;
    Pointer = 0i64;
    Count = 0i64;
    get_stream_buffer_pointers(v8, &Base, &Pointer, &Count);
    std::streambuf::_Init(a1);
  }
  *(_QWORD *)(a1 + 128) = v8;
  *(_QWORD *)(a1 + 116) = qword_1400164B8;
  result = a1;
  *(_QWORD *)(a1 + 104) = 0i64;
  return result;
}


// --- Function: sub_140009670 ---
_QWORD *__fastcall sub_140009670(__int64 a1, _QWORD *a2)
{
  __int64 v3; // rbx
  void *v4; // rsi
  unsigned __int64 v5; // rdi
  size_t v6; // rdi

  v3 = a1 + 8;
  *(_OWORD *)a2 = 0i64;
  a2[2] = 0i64;
  a2[3] = 15i64;
  *(_BYTE *)a2 = 0;
  if ( (*(_DWORD *)(a1 + 120) & 0x22) == 2 || !std::streambuf::pptr(a1 + 8) )
  {
    if ( (*(_BYTE *)(v3 + 112) & 4) != 0 || !std::streambuf::gptr(v3) )
    {
      v6 = 0i64;
      v4 = 0i64;
    }
    else
    {
      v4 = (void *)std::streambuf::eback(v3);
      v6 = std::streambuf::egptr(v3) - (_QWORD)v4;
    }
  }
  else
  {
    v4 = (void *)std::streambuf::pbase(v3);
    v5 = std::streambuf::pptr(v3);
    if ( v5 < *(_QWORD *)(v3 + 104) )
      v5 = *(_QWORD *)(v3 + 104);
    v6 = v5 - (_QWORD)v4;
    std::streambuf::epptr(v3);
  }
  if ( v4 )
    sub_1400030D0(a2, v4, v6);
  return a2;
}


// --- Function: sub_140009760 ---
__int64 __fastcall sub_140009760(FILE **a1)
{
  if ( !a1[16] || (*(unsigned int (__fastcall **)(FILE **, __int64))&(*a1)->_flag)(a1, 0xFFFFFFFFi64) == -1 )
    return 0i64;
  else
    return (unsigned int)(fflush(a1[16]) >= 0) - 1;
}


// --- Function: sub_1400097B0 ---
__int64 __fastcall sub_1400097B0(__int64 a1)
{
  unsigned __int64 v2; // rbx
  FILE *v4; // rcx
  int v5; // eax
  unsigned int v6; // ebx
  int v7; // eax
  __int64 v8; // rcx
  char v9; // r12
  size_t v10; // rsi
  size_t v11; // r14
  void **v12; // rax
  _QWORD *v13; // rdi
  size_t v14; // rbx
  unsigned __int64 v15; // rcx
  _QWORD *v16; // rbx
  void **v17; // rdx
  void **v18; // r8
  int v19; // eax
  int v20; // eax
  void **v21; // rax
  size_t v22; // r9
  void **v23; // rcx
  size_t v24; // rbx
  void **v25; // rax
  __int64 v26; // rcx
  __int64 v27; // rbx
  void *v28; // rcx
  unsigned __int8 v29; // [rsp+40h] [rbp-40h] BYREF
  char v30[7]; // [rsp+41h] [rbp-3Fh] BYREF
  __int64 v31; // [rsp+48h] [rbp-38h] BYREF
  char *v32; // [rsp+50h] [rbp-30h] BYREF
  void *Src[2]; // [rsp+58h] [rbp-28h] BYREF
  size_t Size; // [rsp+68h] [rbp-18h]
  size_t v35; // [rsp+70h] [rbp-10h]

  if ( std::streambuf::gptr(a1) )
  {
    v2 = std::streambuf::egptr(a1);
    if ( std::streambuf::gptr(a1) < v2 )
      return *(unsigned __int8 *)std::streambuf::_Gninc(a1);
  }
  if ( !*(_QWORD *)(a1 + 128) )
    return 0xFFFFFFFFi64;
  if ( std::streambuf::eback(a1) == a1 + 112 )
    std::streambuf::setg(a1, *(_QWORD *)(a1 + 136), *(_QWORD *)(a1 + 136), *(_QWORD *)(a1 + 144));
  v4 = *(FILE **)(a1 + 128);
  if ( *(_QWORD *)(a1 + 104) )
  {
    *(_OWORD *)Src = 0i64;
    Size = 0i64;
    v35 = 15i64;
    LOBYTE(Src[0]) = 0;
    while ( 1 )
    {
      v7 = fgetc(v4);
      v9 = v7;
      if ( v7 == -1 )
        goto LABEL_56;
      v10 = Size;
      v11 = v35;
      if ( Size >= v35 )
      {
        if ( Size == 0x7FFFFFFFFFFFFFFFi64 )
          unknown_libname_3(v8);
        v14 = (Size + 1) | 0xF;
        if ( v14 <= 0x7FFFFFFFFFFFFFFFi64 )
        {
          v15 = v35 >> 1;
          if ( v35 <= 0x7FFFFFFFFFFFFFFFi64 - (v35 >> 1) )
          {
            if ( v14 < v35 + v15 )
              v14 = v35 + v15;
          }
          else
          {
            v14 = 0x7FFFFFFFFFFFFFFFi64;
          }
        }
        else
        {
          v14 = 0x7FFFFFFFFFFFFFFFi64;
        }
        v13 = sub_1400013D0(v14 + 1);
        Size = v10 + 1;
        v35 = v14;
        if ( v11 <= 0xF )
        {
          memcpy(v13, Src, v10);
          *((_BYTE *)v13 + v10) = v9;
          *((_BYTE *)v13 + v10 + 1) = 0;
        }
        else
        {
          v16 = Src[0];
          memcpy(v13, Src[0], v10);
          *((_BYTE *)v13 + v10) = v9;
          *((_BYTE *)v13 + v10 + 1) = 0;
          if ( v11 + 1 >= 0x1000 )
          {
            if ( (unsigned __int64)v16 - *(v16 - 1) - 8 > 0x1F )
              invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
            v16 = (_QWORD *)*(v16 - 1);
          }
          j_j_free(v16);
        }
        Src[0] = v13;
      }
      else
      {
        ++Size;
        v12 = Src;
        if ( v35 > 0xF )
          v12 = (void **)Src[0];
        *((_BYTE *)v12 + v10) = v9;
        *((_BYTE *)v12 + v10 + 1) = 0;
        v13 = Src[0];
      }
      v17 = Src;
      if ( v35 > 0xF )
        v17 = (void **)v13;
      v18 = Src;
      if ( v35 > 0xF )
        v18 = (void **)v13;
      v19 = std::codecvt<char,char,_Mbstatet>::in(
              *(_QWORD *)(a1 + 104),
              a1 + 116,
              v18,
              (char *)v17 + Size,
              &v31,
              &v29,
              v30,
              &v32);
      if ( v19 )
      {
        v20 = v19 - 1;
        if ( v20 )
          break;
      }
      v21 = Src;
      if ( v32 != (char *)&v29 )
      {
        if ( v35 > 0xF )
          v21 = (void **)Src[0];
        v26 = v31;
        v27 = (__int64)v21 + Size - v31;
        if ( v27 > 0 )
        {
          while ( 1 )
          {
            ungetc(*(char *)(--v27 + v26), *(FILE **)(a1 + 128));
            if ( v27 <= 0 )
              break;
            v26 = v31;
          }
        }
        v6 = v29;
        goto LABEL_57;
      }
      if ( v35 > 0xF )
        v21 = (void **)Src[0];
      v22 = v31 - (_QWORD)v21;
      if ( Size < v31 - (__int64)v21 )
        v22 = Size;
      v23 = Src;
      if ( v35 > 0xF )
        v23 = (void **)Src[0];
      v24 = Size - v22;
      memmove(v23, (char *)v23 + v22, Size - v22 + 1);
      Size = v24;
      v4 = *(FILE **)(a1 + 128);
    }
    if ( v20 != 2 )
    {
LABEL_56:
      v6 = -1;
      goto LABEL_57;
    }
    v25 = Src;
    if ( v35 > 0xF )
      v25 = (void **)Src[0];
    v6 = *(char *)v25;
LABEL_57:
    if ( v35 > 0xF )
    {
      v28 = Src[0];
      if ( v35 + 1 >= 0x1000 )
      {
        v28 = (void *)*((_QWORD *)Src[0] - 1);
        if ( (unsigned __int64)(Src[0] - v28 - 8) > 0x1F )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      }
      j_j_free(v28);
    }
  }
  else
  {
    v5 = fgetc(v4);
    v6 = -1;
    if ( v5 != -1 )
      return (unsigned __int8)v5;
  }
  return v6;
}


// --- Function: sub_140009B60 ---
__int64 __fastcall sub_140009B60(__int64 a1)
{
  unsigned __int64 v2; // rbx
  __int64 result; // rax
  unsigned int v4; // ebx

  if ( std::streambuf::gptr(a1) )
  {
    v2 = std::streambuf::egptr(a1);
    if ( std::streambuf::gptr(a1) < v2 )
      return *(unsigned __int8 *)std::streambuf::gptr(a1);
  }
  result = (*(__int64 (__fastcall **)(__int64))(*(_QWORD *)a1 + 56i64))(a1);
  v4 = result;
  if ( (_DWORD)result != -1 )
  {
    (*(void (__fastcall **)(__int64, _QWORD))(*(_QWORD *)a1 + 32i64))(a1, (unsigned int)result);
    return v4;
  }
  return result;
}


// --- Function: sub_140009BE0 ---
__int64 __fastcall sub_140009BE0(__int64 a1)
{
  unsigned __int8 *v2; // rbx
  unsigned __int64 v4; // rax
  unsigned __int64 v5; // rsi
  __int64 v6; // rbx
  __int64 v7; // rax

  v2 = (unsigned __int8 *)std::streambuf::gptr(a1);
  if ( !v2 )
    return 0xFFFFFFFFi64;
  if ( (unsigned __int64)v2 < std::streambuf::egptr(a1) )
    return *v2;
  v4 = std::streambuf::pptr(a1);
  if ( !v4 || (*(_BYTE *)(a1 + 112) & 4) != 0 )
    return 0xFFFFFFFFi64;
  v5 = *(_QWORD *)(a1 + 104);
  if ( v5 < v4 )
    v5 = v4;
  if ( v5 <= (unsigned __int64)v2 )
    return 0xFFFFFFFFi64;
  *(_QWORD *)(a1 + 104) = v5;
  v6 = std::streambuf::gptr(a1);
  v7 = std::streambuf::eback(a1);
  std::streambuf::setg(a1, v7, v6, v5);
  return *(unsigned __int8 *)std::streambuf::gptr(a1);
}


// --- Function: sub_140009CB0 ---
__int64 __fastcall sub_140009CB0(const char *a1)
{
  __int64 v2; // rax
  __int64 v3; // rax
  __int64 v4; // rax
  __int64 v5; // rax

  sub_140001160(std::cerr, "usage:\n");
  v2 = sub_140001160(std::cerr, "  ");
  v3 = sub_140001160(v2, a1);
  sub_140001160(v3, " --check-chart <40-byte-chart-hex-or-file>\n");
  v4 = sub_140001160(std::cerr, "  ");
  v5 = sub_140001160(v4, a1);
  return sub_140001160(v5, " --print-template\n");
}


// --- Function: sub_140009D30 ---
_QWORD *__fastcall sub_140009D30(_QWORD *a1, __int64 *a2, __int64 a3, __int64 a4)
{
  unsigned __int64 i; // rcx
  unsigned __int64 j; // rax
  __int128 *v8; // rax
  __int128 *v9; // rax
  __int64 v10; // r8
  __int64 v11; // r9
  __int128 *v12; // rax
  _BYTE *v13; // rcx
  void *v14; // rcx
  void *Block; // [rsp+38h] [rbp-C8h] BYREF
  __int128 v17; // [rsp+40h] [rbp-C0h]
  void *v18[2]; // [rsp+50h] [rbp-B0h] BYREF
  __int64 v19; // [rsp+60h] [rbp-A0h]
  _QWORD *v20; // [rsp+68h] [rbp-98h]
  __int64 v21[3]; // [rsp+70h] [rbp-90h] BYREF
  __int64 v22[3]; // [rsp+88h] [rbp-78h] BYREF
  _OWORD v23[2]; // [rsp+A0h] [rbp-60h] BYREF
  char v24[32]; // [rsp+C0h] [rbp-40h] BYREF
  __int128 Buf1[2]; // [rsp+E0h] [rbp-20h] BYREF
  __int128 v26[2]; // [rsp+100h] [rbp+0h] BYREF
  __int128 v27[2]; // [rsp+120h] [rbp+20h] BYREF
  __int128 Buf2[2]; // [rsp+140h] [rbp+40h] BYREF

  v20 = a1;
  sub_1400031F0(v23, a2, a3, a4);
  if ( LODWORD(v23[0]) != -682474014
    || *(_QWORD *)((char *)v23 + 4) != 0x3C500F483BBE10E9i64
    || HIDWORD(v23[0]) != 32233605 )
  {
LABEL_23:
    sub_1400062A0();
  }
  for ( i = 0i64; i < 0xA; i += 2i64 )
  {
    if ( *(_WORD *)((char *)&v23[1] + i) != *(_WORD *)((char *)&unk_14000F2E8 + i) )
      goto LABEL_23;
  }
  for ( j = 0i64; j < 6; j += 2i64 )
  {
    if ( *(_WORD *)((char *)&v23[1] + j + 10) != *(_WORD *)((char *)&unk_14000F2F4 + j) )
      goto LABEL_23;
  }
  sub_140002E20((__int64)v24);
  v18[0] = sub_1400013D0(0xBB8ui64);
  v19 = (__int64)v18[0] + 3000;
  memmove(v18[0], &unk_14000E700, 0xBB8ui64);
  v18[1] = (char *)v18[0] + 3000;
  sub_140006BF0((__int64)v21, (unsigned __int64)v18);
  v8 = sub_140005AB0(v23, v22, a2);
  v27[0] = *v8;
  v27[1] = v8[1];
  Buf2[0] = v8[2];
  Buf2[1] = v8[3];
  sub_140006810(&Block, (__int64)a2, v27);
  v9 = (__int128 *)sub_1400085C0(v26, v21, (__int64 *)&Block);
  Buf1[0] = *v9;
  Buf1[1] = v9[1];
  if ( memcmp(Buf1, Buf2, 0x20ui64) )
    sub_1400062A0();
  v12 = sub_140004400(v23, a2, v10, v11);
  v26[0] = *v12;
  v26[1] = v12[1];
  sub_140003A10(a1, Buf1, v26, (__int64)a2);
  v13 = Block;
  if ( Block )
  {
    if ( *((_QWORD *)&v17 + 1) - (_QWORD)Block >= 0x1000ui64 )
    {
      v13 = (_BYTE *)*((_QWORD *)Block - 1);
      if ( (unsigned __int64)((_BYTE *)Block - v13 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v13);
    Block = 0i64;
    v17 = 0i64;
  }
  sub_140002E20((__int64)v22);
  sub_140002E90((__int64)v21);
  v14 = v18[0];
  if ( v18[0] )
  {
    if ( v19 - (unsigned __int64)v18[0] >= 0x1000 )
    {
      v14 = (void *)*((_QWORD *)v18[0] - 1);
      if ( (unsigned __int64)(v18[0] - v14 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v14);
  }
  return a1;
}


// --- Function: sub_140009FE0 ---
const char *__fastcall sub_140009FE0(__int64 a1)
{
  const char *result; // rax

  result = "Unknown exception";
  if ( *(_QWORD *)(a1 + 8) )
    return *(const char **)(a1 + 8);
  return result;
}


// --- Function: sub_14000A000 ---
LRESULT __fastcall sub_14000A000(HWND hWnd, UINT a2, WPARAM a3, LPARAM a4)
{
  __int64 v7; // r10
  unsigned int v8; // edx
  unsigned int v9; // esi
  unsigned int v10; // er8
  unsigned int v11; // er11
  int v12; // edx
  _BYTE *v13; // r14
  int v14; // er9
  int v15; // eax
  int v16; // edi
  char v17; // r9
  char v18; // r8
  unsigned int v19; // edi
  int v20; // esi
  BOOL v21; // ecx
  bool v22; // zf
  bool v23; // al
  bool v24; // dl
  char v25; // cl
  char v26; // dl
  char v27; // dl
  int v28; // edi
  int v29; // edi
  char v30; // al
  int v31; // ecx
  int v32; // edi
  int v33; // esi
  char v34; // r9
  char v35; // al
  char v36; // r8
  int v37; // edi
  int v38; // ecx
  char v39; // dl
  char v40; // dl
  char v41; // dl
  int v42; // edi
  char v43; // al
  int v44; // edi
  char v45; // al
  int v46; // esi
  BOOL v47; // ecx
  bool v48; // dl
  bool v49; // al
  int v50; // edx
  int v51; // edi
  char v52; // al
  HDC v53; // rax
  struct tagPAINTSTRUCT Paint; // [rsp+20h] [rbp-88h] BYREF

  switch ( a2 )
  {
    case 2u:
      PostQuitMessage(0);
      break;
    case 0xFu:
      memset(&Paint, 0, sizeof(Paint));
      v53 = BeginPaint(hWnd, &Paint);
      sub_140004D50(hWnd, v53);
      EndPaint(hWnd, &Paint);
      break;
    case 0x100u:
      if ( GetKeyState(17) < 0 && a3 == 86 )
      {
        sub_140007C00(hWnd);
      }
      else
      {
        v7 = dword_140016488;
        v8 = *(unsigned __int8 *)(qword_140016470[0] + 2i64 * dword_140016488);
        v9 = *(unsigned __int8 *)(qword_140016470[0] + 2i64 * dword_140016488 + 1);
        v10 = v8 & 7;
        v11 = (v8 >> 3) & 3;
        v12 = (v8 >> 5) & 1;
        v13 = (_BYTE *)(qword_140016470[0] + 2i64 * dword_140016488);
        switch ( a3 )
        {
          case 0xDui64:
            sub_140003610(hWnd);
            break;
          case 0x25ui64:
            v16 = 4;
            if ( (int)(v10 - 1) < 4 )
              v16 = v10 - 1;
            v17 = 0;
            v18 = 0;
            if ( v16 > 0 )
              v18 = v16;
            goto LABEL_19;
          case 0x26ui64:
            v14 = 0;
            if ( dword_140016488 - 1 > 0 )
              v14 = dword_140016488 - 1;
            dword_140016488 = v14;
            break;
          case 0x27ui64:
            v28 = 4;
            if ( v10 + 1 < 4 )
              v28 = v10 + 1;
            v17 = 0;
            v18 = 0;
            if ( v28 )
              v18 = v28;
LABEL_19:
            v19 = 16;
            if ( v9 < 0x10 )
              v19 = *(unsigned __int8 *)(qword_140016470[0] + 2i64 * dword_140016488 + 1);
            goto LABEL_21;
          case 0x28ui64:
            v15 = 19;
            if ( dword_140016488 + 1 < 19 )
              v15 = dword_140016488 + 1;
            dword_140016488 = v15;
            break;
          case 0x41ui64:
            v31 = v9 - 1;
            v32 = 4;
            v33 = 2;
            if ( v10 < 4 )
              v32 = v10;
            v34 = 0;
            v22 = v32 == 0;
            v35 = v32;
            v36 = 0;
            v37 = 16;
            if ( !v22 )
              v36 = v35;
            if ( v31 < 16 )
              v37 = v31;
            v38 = 1;
            if ( v11 < 2 )
              v33 = (*(unsigned __int8 *)(qword_140016470[0] + 2i64 * dword_140016488) >> 3) & 3;
            if ( !v12 )
              v38 = 0;
            v39 = 0;
            if ( v38 )
              v39 = v38;
            v40 = 4 * v39;
            if ( v33 )
              v34 = v33;
            *v13 = v36 | (-64 * (dword_140016488 + v36)) & 0x40 | (8 * (v34 | v40));
            v41 = 3;
            if ( v37 > 3 )
              v41 = v37;
            *(_BYTE *)(qword_140016470[0] + 2 * v7 + 1) = v41;
            break;
          case 0x46ui64:
            v50 = v12 ^ 1;
            v51 = 4;
            v21 = 1;
            if ( v10 < 4 )
              v51 = v10;
            v17 = 0;
            v22 = v51 == 0;
            v52 = v51;
            v19 = 16;
            v18 = 0;
            if ( !v22 )
              v18 = v52;
            if ( v9 < 0x10 )
              v19 = *(unsigned __int8 *)(qword_140016470[0] + 2i64 * dword_140016488 + 1);
            v20 = 2;
            if ( v11 < 2 )
              v20 = (*(unsigned __int8 *)(qword_140016470[0] + 2i64 * dword_140016488) >> 3) & 3;
            if ( !v50 )
              v21 = 0;
            goto LABEL_24;
          case 0x51ui64:
            v29 = 4;
            if ( v10 < 4 )
              v29 = v10;
            v17 = 0;
            v22 = v29 == 0;
            v30 = v29;
            v19 = 16;
            v18 = 0;
            if ( !v22 )
              v18 = v30;
            if ( v9 + 1 < 0x10 )
              v19 = v9 + 1;
LABEL_21:
            v20 = 2;
            if ( v11 < 2 )
              v20 = (*(unsigned __int8 *)(qword_140016470[0] + 2i64 * dword_140016488) >> 3) & 3;
            goto LABEL_23;
          case 0x53ui64:
            v44 = 4;
            if ( v10 < 4 )
              v44 = v10;
            v17 = 0;
            v22 = v44 == 0;
            v45 = v44;
            v18 = 0;
            v19 = 16;
            if ( !v22 )
              v18 = v45;
            if ( v9 < 0x10 )
              v19 = *(unsigned __int8 *)(qword_140016470[0] + 2i64 * dword_140016488 + 1);
            v46 = 2;
            if ( (int)(v11 - 1) < 2 )
              v46 = v11 - 1;
            v47 = v12 != 0;
            v48 = 0;
            v22 = !v47;
            v49 = v47;
            v25 = dword_140016488 + v18;
            if ( !v22 )
              v48 = v49;
            v26 = 4 * v48;
            if ( v46 > 0 )
              v17 = v46;
            goto LABEL_28;
          case 0x57ui64:
            v42 = 4;
            if ( v10 < 4 )
              v42 = v10;
            v17 = 0;
            v22 = v42 == 0;
            v43 = v42;
            v19 = 16;
            v18 = 0;
            if ( !v22 )
              v18 = v43;
            if ( v9 < 0x10 )
              v19 = *(unsigned __int8 *)(qword_140016470[0] + 2i64 * dword_140016488 + 1);
            v20 = 2;
            if ( v11 + 1 < 2 )
              v20 = v11 + 1;
LABEL_23:
            v21 = v12 != 0;
LABEL_24:
            v22 = !v21;
            v23 = v21;
            v24 = 0;
            v25 = v18 + dword_140016488;
            if ( !v22 )
              v24 = v23;
            v26 = 4 * v24;
            if ( v20 )
              v17 = v20;
LABEL_28:
            *v13 = v18 | (-64 * v25) & 0x40 | (8 * (v17 | v26));
            v27 = 3;
            if ( v19 > 3 )
              v27 = v19;
            *(_BYTE *)(qword_140016470[0] + 2 * v7 + 1) = v27;
            break;
          default:
            break;
        }
        InvalidateRect(hWnd, 0i64, 1);
      }
      break;
    default:
      return DefWindowProcA(hWnd, a2, a3, a4);
  }
  return 0i64;
}


// --- Function: sub_14000A470 ---
_QWORD *__fastcall sub_14000A470(_QWORD *a1, void *a2, unsigned __int64 a3)
{
  char *v5; // rbx
  int v6; // edi
  int v7; // edx
  size_t v8; // r13
  _QWORD *v9; // r14
  char *v10; // rbx
  __int64 v11; // rbx
  char *v12; // rbx
  char *v13; // rdi
  __int128 *v14; // rax
  char *v15; // rbx
  char *v16; // rdi
  char *v17; // rax
  char *v18; // rcx
  char *v19; // rdi
  unsigned __int64 v20; // rdx
  unsigned __int64 v21; // rcx
  _QWORD *v22; // rbx
  _QWORD *v23; // rcx
  size_t v24; // r12
  int v26; // [rsp+30h] [rbp-D0h]
  int v27; // [rsp+38h] [rbp-C8h]
  void *Block[2]; // [rsp+40h] [rbp-C0h] BYREF
  char *v29; // [rsp+50h] [rbp-B0h]
  int v30; // [rsp+58h] [rbp-A8h]
  void *Src; // [rsp+60h] [rbp-A0h]
  char *v32; // [rsp+68h] [rbp-98h]
  char *v33; // [rsp+70h] [rbp-90h]
  void **v34; // [rsp+78h] [rbp-88h]
  _QWORD *v35; // [rsp+80h] [rbp-80h]
  void **v36; // [rsp+88h] [rbp-78h]
  _QWORD *v37; // [rsp+90h] [rbp-70h]
  __int64 v38; // [rsp+98h] [rbp-68h]
  __int64 v39; // [rsp+A0h] [rbp-60h]
  int v40[10]; // [rsp+A8h] [rbp-58h] BYREF
  _QWORD v41[3]; // [rsp+D0h] [rbp-30h] BYREF
  char *v42; // [rsp+E8h] [rbp-18h]
  __int128 v43; // [rsp+F0h] [rbp-10h]
  __int128 v44; // [rsp+100h] [rbp+0h]
  __int64 v45; // [rsp+110h] [rbp+10h]
  char v46; // [rsp+118h] [rbp+18h] BYREF
  __int128 v47[2]; // [rsp+120h] [rbp+20h] BYREF

  Src = a2;
  v35 = a1;
  v5 = 0i64;
  *a1 = 0i64;
  a1[1] = 0i64;
  a1[2] = 0i64;
  v6 = 1;
  v7 = 0;
  v27 = 0;
  v8 = 0x7FFFFFFFFFFFFFFFi64;
  if ( a3 )
  {
    while ( 1 )
    {
      v26 = v7;
      v9 = sub_1400013D0(4ui64);
      v37 = v9;
      v39 = (__int64)v9 + 4;
      *(_DWORD *)v9 = v26;
      v38 = (__int64)v9 + 4;
      sub_140003830(v41, (__int64)&unk_14000F3FC, 7ui64, 155);
      v42 = 0i64;
      v43 = 0i64;
      v42 = (char *)sub_1400013D0(0x20ui64);
      *(_QWORD *)&v43 = v42;
      v10 = v42 + 32;
      *((_QWORD *)&v43 + 1) = v42 + 32;
      memmove(v42, Src, 0x20ui64);
      *(_QWORD *)&v43 = v10;
      v30 = v6 | 6;
      v44 = 0i64;
      v45 = 0i64;
      if ( (_QWORD *)((char *)v9 + 4) != v9 )
      {
        *(_QWORD *)&v44 = operator new(4ui64);
        *((_QWORD *)&v44 + 1) = v44;
        v11 = v44 + 4;
        v45 = v44 + 4;
        memmove((void *)v44, v9, 4ui64);
        *((_QWORD *)&v44 + 1) = v11;
      }
      *(_OWORD *)Block = 0i64;
      v29 = 0i64;
      v12 = (char *)sub_1400013D0(0x48ui64);
      Block[0] = v12;
      Block[1] = v12;
      v29 = v12 + 72;
      v36 = Block;
      v13 = (char *)v41;
      v32 = v12;
      v33 = v12;
      v34 = Block;
      do
      {
        sub_140001E50(v12, (__int64)v13);
        v12 += 24;
        v33 = v12;
        v13 += 24;
      }
      while ( v13 != &v46 );
      Block[1] = v12;
      v14 = (__int128 *)sub_140009070(v40, (__int64 *)Block);
      v47[0] = *v14;
      v47[1] = v14[1];
      v15 = (char *)Block[0];
      if ( Block[0] )
      {
        v16 = (char *)Block[1];
        if ( Block[0] != Block[1] )
        {
          do
          {
            sub_140002E20((__int64)v15);
            v15 += 24;
          }
          while ( v15 != v16 );
          v15 = (char *)Block[0];
        }
        v17 = v15;
        if ( (unsigned __int64)(24 * ((v29 - v15) / 24)) >= 0x1000 )
        {
          v15 = (char *)*((_QWORD *)v15 - 1);
          if ( (unsigned __int64)(v17 - v15 - 8) > 0x1F )
            invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
        }
        j_j_free(v15);
        *(_OWORD *)Block = 0i64;
        v29 = 0i64;
      }
      `eh vector destructor iterator'(v41, 0x18ui64, 3ui64, sub_140002420);
      sub_140001660(a1, (_BYTE *)a1[1], v47, 0x20ui64);
      v7 = ++v27;
      if ( v9 )
      {
        j_j_free(v9);
        v7 = v27;
      }
      v5 = (char *)a1[1];
      v18 = (char *)*a1;
      if ( (unsigned __int64)&v5[-*a1] >= a3 )
        break;
      v6 = v30;
    }
  }
  else
  {
    v18 = 0i64;
  }
  v19 = (char *)(v5 - v18);
  if ( a3 >= v5 - v18 )
  {
    if ( a3 > v5 - v18 )
    {
      v20 = a1[2] - (_QWORD)v18;
      if ( a3 <= v20 )
      {
        v24 = a3 - (_QWORD)v19;
        memset(v5, 0, v24);
        a1[1] = &v5[v24];
      }
      else
      {
        if ( a3 > 0x7FFFFFFFFFFFFFFFi64 )
          unknown_libname_4(v18, v20);
        v21 = v20 >> 1;
        if ( v20 <= 0x7FFFFFFFFFFFFFFFi64 - (v20 >> 1) )
        {
          v8 = v20 + v21;
          if ( v20 + v21 < a3 )
            v8 = a3;
        }
        v22 = sub_1400013D0(v8);
        memset(&v19[(_QWORD)v22], 0, a3 - (_QWORD)v19);
        memmove(v22, (const void *)*a1, a1[1] - *a1);
        v23 = (_QWORD *)*a1;
        if ( *a1 )
        {
          if ( a1[2] - (_QWORD)v23 >= 0x1000ui64 )
          {
            if ( (unsigned __int64)v23 - *(v23 - 1) - 8 > 0x1F )
              invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
            v23 = (_QWORD *)*(v23 - 1);
          }
          j_j_free(v23);
        }
        *a1 = v22;
        a1[1] = (char *)v22 + a3;
        a1[2] = (char *)v22 + v8;
      }
    }
  }
  else
  {
    a1[1] = &v18[a3];
  }
  return a1;
}


// --- Function: sub_14000A960 ---
__int64 __fastcall sub_14000A960(__int64 a1, char *a2, __int64 a3)
{
  size_t v7; // rbx
  unsigned __int64 v8; // rax
  size_t v9; // rdi
  const void *v10; // rax
  size_t v11; // rax

  if ( a3 <= 0 )
    return 0i64;
  if ( *(_QWORD *)(a1 + 104) )
    return std::streambuf::xsgetn();
  v7 = a3;
  v8 = std::streambuf::_Gnavail();
  if ( v8 )
  {
    v9 = a3;
    if ( v8 < a3 )
      v9 = v8;
    v10 = (const void *)std::streambuf::gptr(a1);
    memcpy(a2, v10, v9);
    a2 += v9;
    v7 = a3 - v9;
    std::streambuf::gbump(a1, (unsigned int)v9);
  }
  if ( *(_QWORD *)(a1 + 128) )
  {
    sub_140002DA0(a1);
    if ( v7 <= 0xFFF )
    {
LABEL_13:
      if ( v7 )
        v7 -= fread(a2, 1ui64, v7, *(FILE **)(a1 + 128));
    }
    else
    {
      while ( 1 )
      {
        v11 = fread(a2, 1ui64, 0xFFFui64, *(FILE **)(a1 + 128));
        a2 += v11;
        v7 -= v11;
        if ( v11 != 4095 )
          break;
        if ( v7 <= 0xFFF )
          goto LABEL_13;
      }
    }
  }
  return a3 - v7;
}


// --- Function: sub_14000AA90 ---
__int64 __fastcall sub_14000AA90(__int64 a1, char *a2, signed __int64 a3)
{
  signed __int64 v3; // rbx
  __int64 v8; // rax
  size_t v9; // rbp
  void *v10; // rax
  FILE *v11; // r9

  v3 = a3;
  if ( *(_QWORD *)(a1 + 104) )
    return std::streambuf::xsputn();
  v8 = std::streambuf::_Pnavail();
  v9 = v8;
  if ( v3 > 0 )
  {
    if ( v8 <= 0 )
      goto LABEL_8;
    if ( v3 < v8 )
      v9 = v3;
    v10 = (void *)std::streambuf::pptr(a1);
    memcpy(v10, a2, v9);
    v3 -= v9;
    std::streambuf::pbump(a1, (unsigned int)v9);
    a2 += v9;
    if ( v3 > 0 )
    {
LABEL_8:
      v11 = *(FILE **)(a1 + 128);
      if ( v11 )
        v3 -= fwrite(a2, 1ui64, v3, v11);
    }
  }
  return a3 - v3;
}


// --- Function: main ---
int __cdecl main(int argc, const char **argv, const char **envp)
{
  HINSTANCE hInstance; // rbx
  size_t v7; // rax
  void **v8; // rcx
  _BYTE *v9; // rdi
  unsigned __int64 v10; // rsi
  size_t v11; // rbx
  _BYTE *v12; // rax
  size_t v13; // rax
  __int64 v14; // r8
  __int64 v15; // r9
  void *v16; // rcx
  _QWORD *v17; // rax
  unsigned __int64 v18; // r8
  __int64 v19; // rax
  void *v20; // rcx
  void *v21; // rcx
  void *v22; // rcx
  _BYTE *v23; // rax
  void **v24; // rcx
  __int64 v25; // rax
  __int64 v26; // rdx
  unsigned __int8 *v27; // rbx
  unsigned __int8 *v28; // r15
  unsigned int v29; // er14
  __int64 v30; // rax
  void **v31; // rdx
  __int64 v32; // rax
  void *v33; // rcx
  void *v34; // rcx
  _BYTE *v35; // rax
  void **v36; // rcx
  void **v37; // rcx
  _BYTE *v38; // rax
  _BYTE *v39; // rax
  void *v40[2]; // [rsp+68h] [rbp-230h] BYREF
  __int64 v41; // [rsp+78h] [rbp-220h]
  void *Src[2]; // [rsp+80h] [rbp-218h] BYREF
  __int64 v43; // [rsp+90h] [rbp-208h]
  struct tagMSG Msg; // [rsp+98h] [rbp-200h] BYREF
  WNDCLASSA WndClass; // [rsp+D0h] [rbp-1C8h] BYREF
  int v46; // [rsp+12Ch] [rbp-16Ch]
  int *v47; // [rsp+130h] [rbp-168h] BYREF
  void **v48; // [rsp+138h] [rbp-160h] BYREF
  char v49[96]; // [rsp+140h] [rbp-158h] BYREF
  __int64 v50; // [rsp+1A0h] [rbp-F8h]
  int v51; // [rsp+1A8h] [rbp-F0h]
  char v52[104]; // [rsp+1B8h] [rbp-E0h] BYREF
  void *Block[2]; // [rsp+220h] [rbp-78h] BYREF
  __m128i si128; // [rsp+230h] [rbp-68h]
  void *Buf1[2]; // [rsp+240h] [rbp-58h] BYREF
  size_t Size; // [rsp+250h] [rbp-48h]
  unsigned __int64 v57; // [rsp+258h] [rbp-40h]

  if ( argc == 1 )
  {
    hInstance = GetModuleHandleA(0i64);
    *(_QWORD *)&WndClass.style = 0i64;
    *(_QWORD *)&WndClass.cbClsExtra = 0i64;
    WndClass.hIcon = 0i64;
    *(_OWORD *)&WndClass.hbrBackground = 0i64;
    WndClass.lpfnWndProc = (WNDPROC)sub_14000A000;
    WndClass.hInstance = hInstance;
    WndClass.lpszClassName = "UntitledEncoreWindow";
    WndClass.hCursor = LoadCursorA(0i64, (LPCSTR)0x7F00);
    WndClass.hbrBackground = (HBRUSH)6;
    if ( !RegisterClassA(&WndClass) )
      return 1;
    if ( !CreateWindowExA(
            0,
            WndClass.lpszClassName,
            "Untitled Encore",
            0x10CF0000u,
            0x80000000,
            0x80000000,
            720,
            690,
            0i64,
            0i64,
            hInstance,
            0i64) )
      return 1;
    memset(&Msg, 0, sizeof(Msg));
    while ( GetMessageA(&Msg, 0i64, 0, 0) > 0 )
    {
      TranslateMessage(&Msg);
      DispatchMessageA(&Msg);
    }
    return Msg.wParam;
  }
  *(_OWORD *)Buf1 = 0i64;
  Size = 0i64;
  v57 = 0i64;
  v7 = strlen(argv[1]);
  sub_1400015A0(Buf1, argv[1], v7);
  v8 = Buf1;
  v9 = Buf1[0];
  v10 = v57;
  if ( v57 > 0xF )
    v8 = (void **)Buf1[0];
  v11 = Size;
  if ( Size == 13 && !memcmp(v8, "--check-chart", 0xDui64) )
  {
    if ( argc < 3 )
    {
      sub_140009CB0(*argv);
      if ( v10 <= 0xF )
        return 2;
      v12 = v9;
      if ( v10 + 1 < 0x1000 || (v9 = (_BYTE *)*((_QWORD *)v9 - 1), (unsigned __int64)(v12 - v9 - 8) <= 0x1F) )
      {
        j_j_free(v9);
        return 2;
      }
LABEL_48:
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    *(_OWORD *)Block = 0i64;
    si128 = 0i64;
    v13 = strlen(argv[2]);
    sub_1400015A0(Block, argv[2], v13);
    sub_1400081F0((__int64)&Msg, (const char *)Block);
    if ( LOBYTE(Msg.time) )
    {
      sub_140006F40((char **)v40, (char *)&Msg);
      if ( LOBYTE(Msg.time) )
        sub_140002FD0((__int64)&Msg);
    }
    else
    {
      sub_140006F40((char **)v40, (char *)Block);
    }
    if ( si128.m128i_i64[1] > 0xFui64 )
    {
      v16 = Block[0];
      if ( (unsigned __int64)(si128.m128i_i64[1] + 1) >= 0x1000 )
      {
        v16 = (void *)*((_QWORD *)Block[0] - 1);
        if ( (unsigned __int64)(Block[0] - v16 - 8) > 0x1F )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      }
      j_j_free(v16);
    }
    si128 = _mm_load_si128((const __m128i *)&xmmword_14000F710);
    LOBYTE(Block[0]) = 0;
    sub_140009D30(Src, (__int64 *)v40, v14, v15);
    v17 = sub_140001090(Block, Src[0], (_BYTE *)Src[1]);
    v18 = v17[2];
    if ( v17[3] > 0xFui64 )
      v17 = (_QWORD *)*v17;
    v19 = sub_140001860(std::cout, (__int64)v17, v18);
    sub_140001160(v19, "\n");
    if ( si128.m128i_i64[1] > 0xFui64 )
    {
      v20 = Block[0];
      if ( (unsigned __int64)(si128.m128i_i64[1] + 1) >= 0x1000 )
      {
        v20 = (void *)*((_QWORD *)Block[0] - 1);
        if ( (unsigned __int64)(Block[0] - v20 - 8) > 0x1F )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      }
      j_j_free(v20);
    }
    v21 = Src[0];
    if ( Src[0] )
    {
      if ( v43 - (unsigned __int64)Src[0] >= 0x1000 )
      {
        v21 = (void *)*((_QWORD *)Src[0] - 1);
        if ( (unsigned __int64)(Src[0] - v21 - 8) > 0x1F )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      }
      j_j_free(v21);
      *(_OWORD *)Src = 0i64;
      v43 = 0i64;
    }
    v22 = v40[0];
    if ( v40[0] )
    {
      if ( v41 - (unsigned __int64)v40[0] >= 0x1000 )
      {
        v22 = (void *)*((_QWORD *)v40[0] - 1);
        if ( (unsigned __int64)(v40[0] - v22 - 8) > 0x1F )
          invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
      }
      j_j_free(v22);
    }
    if ( v10 > 0xF )
    {
      v23 = v9;
      if ( v10 + 1 >= 0x1000 )
      {
        v9 = (_BYTE *)*((_QWORD *)v9 - 1);
        if ( (unsigned __int64)(v23 - v9 - 8) > 0x1F )
          goto LABEL_48;
      }
      j_j_free(v9);
    }
    return 0;
  }
  v24 = Buf1;
  if ( v10 > 0xF )
    v24 = (void **)v9;
  if ( v11 != 16 || memcmp(v24, "--print-template", 0x10ui64) )
  {
    v36 = Buf1;
    if ( v10 > 0xF )
      v36 = (void **)v9;
    if ( v11 == 2 && !memcmp(v36, "-h", 2ui64) )
      goto LABEL_84;
    v37 = Buf1;
    if ( v10 > 0xF )
      v37 = (void **)v9;
    if ( v11 == 6 && !memcmp(v37, "--help", 6ui64) )
    {
LABEL_84:
      sub_140009CB0(*argv);
      if ( v10 <= 0xF )
        return 0;
      v38 = v9;
      if ( v10 + 1 < 0x1000 || (v9 = (_BYTE *)*((_QWORD *)v9 - 1), (unsigned __int64)(v38 - v9 - 8) <= 0x1F) )
      {
        j_j_free(v9);
        return 0;
      }
LABEL_92:
      invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    sub_140009CB0(*argv);
    if ( v10 > 0xF )
    {
      v39 = v9;
      if ( v10 + 1 >= 0x1000 )
      {
        v9 = (_BYTE *)*((_QWORD *)v9 - 1);
        if ( (unsigned __int64)(v39 - v9 - 8) > 0x1F )
          goto LABEL_92;
      }
      j_j_free(v9);
    }
    return 2;
  }
  sub_140003E20(v40);
  v47 = (int *)&unk_14000F578;
  std::ios::ios(v52);
  std::ostream::ostream(&v47, &v48, 0i64, 0i64);
  *(int **)((char *)&v47 + v47[1]) = (int *)&std::ostringstream::`vftable';
  *(int *)((char *)&v46 + v47[1]) = v47[1] - 136;
  std::streambuf::streambuf(&v48);
  v48 = &std::stringbuf::`vftable';
  v50 = 0i64;
  v51 = 4;
  v25 = std::ostream::operator<<(&v47, sub_1400062D0);
  LOBYTE(v26) = 48;
  std::ios::fill(v25 + *(int *)(*(_QWORD *)v25 + 4i64), v26);
  v27 = (unsigned __int8 *)v40[0];
  v28 = (unsigned __int8 *)v40[1];
  while ( v27 != v28 )
  {
    v29 = *v27;
    v30 = std::setw(Src, 2i64);
    (*(void (__fastcall **)(char *, _QWORD))v30)((char *)&v47 + v47[1], *(_QWORD *)(v30 + 8));
    std::ostream::operator<<(&v47, v29);
    ++v27;
  }
  sub_140009670((__int64)&v47, Block);
  *(int **)((char *)&v47 + v47[1]) = (int *)&std::ostringstream::`vftable';
  *(int *)((char *)&v46 + v47[1]) = v47[1] - 136;
  sub_140002300((__int64)&v48);
  std::ostream::~ostream<char,std::char_traits<char>>(v49);
  std::ios::~ios<char,std::char_traits<char>>(v52);
  v31 = Block;
  if ( si128.m128i_i64[1] > 0xFui64 )
    v31 = (void **)Block[0];
  v32 = sub_140001860(std::cout, (__int64)v31, si128.m128i_u64[0]);
  sub_140001160(v32, "\n");
  if ( si128.m128i_i64[1] > 0xFui64 )
  {
    v33 = Block[0];
    if ( (unsigned __int64)(si128.m128i_i64[1] + 1) >= 0x1000 )
    {
      v33 = (void *)*((_QWORD *)Block[0] - 1);
      if ( (unsigned __int64)(Block[0] - v33 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v33);
  }
  v34 = v40[0];
  if ( v40[0] )
  {
    if ( v41 - (unsigned __int64)v40[0] >= 0x1000 )
    {
      v34 = (void *)*((_QWORD *)v40[0] - 1);
      if ( (unsigned __int64)(v40[0] - v34 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v34);
    *(_OWORD *)v40 = 0i64;
    v41 = 0i64;
  }
  if ( v10 > 0xF )
  {
    v35 = v9;
    if ( v10 + 1 >= 0x1000 )
    {
      v9 = (_BYTE *)*((_QWORD *)v9 - 1);
      if ( (unsigned __int64)(v35 - v9 - 8) > 0x1F )
        invoke_watson(0i64, 0i64, 0i64, 0, 0i64);
    }
    j_j_free(v9);
  }
  return 0;
}


// --- Function: ??1_Lockit@std@@QEAA@XZ ---
// attributes: thunk
void __fastcall std::_Lockit::~_Lockit(std::_Lockit *this)
{
  __imp_??1_Lockit@std@@QEAA@XZ(this);
}


// --- Function: sub_14000B4E0 ---
const __m128i *__fastcall sub_14000B4E0(const __m128i *a1, const __m128i *a2, unsigned __int8 a3)
{
  signed __int64 v5; // r9
  unsigned __int64 v7; // rdx
  const __m128i *v9; // rdx
  unsigned int v16; // er9
  unsigned __int64 v24; // r9
  const __m128i *v25; // rdx
  __m128i v26; // xmm1
  __int64 v27; // rax

  v5 = (char *)a2 - (char *)a1;
  v7 = ((char *)a2 - (char *)a1) & 0xFFFFFFFFFFFFFFE0ui64;
  if ( v7 && (dword_14001601C & 0x20) != 0 )
  {
    _EAX = (char)a3;
    v9 = (const __m128i *)((char *)a1 + v7);
    __asm
    {
      vmovd   xmm3, eax
      vpxor   xmm0, xmm0, xmm0
      vpshufb xmm3, xmm3, xmm0
      vinsertf128 ymm3, ymm3, xmm3, 1
    }
    do
    {
      __asm
      {
        vpcmpeqb ymm1, ymm3, ymmword ptr [rcx]
        vpmovmskb eax, ymm1
      }
      if ( _EAX )
        goto LABEL_14;
      a1 += 2;
    }
    while ( a1 != v9 );
    v16 = v5 & 0x1C;
    if ( !v16 )
    {
LABEL_9:
      __asm { vzeroupper }
      goto LABEL_10;
    }
    _RAX = (char *)&unk_140011C60 - (v16 & 0xFFFFFFFC);
    __asm
    {
      vmovdqu ymm2, ymmword ptr [rax]
      vpmaskmovd ymm0, ymm2, ymmword ptr [rcx]
      vpcmpeqb ymm1, ymm0, ymm3
      vpand   ymm2, ymm1, ymm2
      vpmovmskb eax, ymm2
    }
    if ( !_EAX )
    {
      a1 = (const __m128i *)((char *)a1 + v16);
      goto LABEL_9;
    }
LABEL_14:
    __asm
    {
      vzeroupper
      tzcnt   eax, eax
    }
    return (const __m128i *)((char *)a1 + _EAX);
  }
  else
  {
    v24 = v5 & 0xFFFFFFFFFFFFFFF0ui64;
    if ( v24 && (dword_14001601C & 4) != 0 )
    {
      v25 = (const __m128i *)((char *)a1 + v24);
      v26 = _mm_shuffle_epi8(_mm_cvtsi32_si128(a3), (__m128i)0i64);
      while ( 1 )
      {
        LODWORD(v27) = _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_loadu_si128(a1), v26));
        if ( (_DWORD)v27 )
          break;
        if ( ++a1 == v25 )
          goto LABEL_10;
      }
      _BitScanForward((unsigned int *)&v27, v27);
      return (const __m128i *)((char *)a1 + v27);
    }
    else
    {
LABEL_10:
      while ( a1 != a2 )
      {
        if ( a1->m128i_i8[0] == a3 )
          break;
        a1 = (const __m128i *)((char *)a1 + 1);
      }
      return a1;
    }
  }
}


// --- Function: sub_14000B5E0 ---
const __m128i *__fastcall sub_14000B5E0(const __m128i *a1, const __m128i *a2, const __m128i *a3, size_t a4)
{
  const __m128i *v7; // rbx
  unsigned __int64 v9; // rcx
  __m128i v10; // xmm6
  __m128i v11; // xmm0
  int v12; // ecx
  unsigned int v13; // esi
  __m128i v14; // xmm0
  int v15; // ecx
  __m128 v16; // xmm6
  const __m128i *v17; // rbp
  const __m128i *v18; // rsi
  __m128i v19; // xmm0
  int v20; // ecx
  __m128i v21; // xmm0
  const __m128i *v22; // rdx
  __int8 v23; // r8
  signed __int64 v24; // r9
  __int8 *v25; // rcx
  __m128i v26; // [rsp+20h] [rbp-58h] BYREF

  v7 = a1;
  if ( !a4 )
    return a1;
  if ( a4 == 1 )
    return sub_14000B4E0(a1, a2, a3->m128i_i8[0]);
  v9 = (char *)a2 - (char *)a1;
  if ( (char *)a2 - (char *)v7 >= a4 )
  {
    if ( (dword_14001601C & 4) != 0 && v9 >= 0x10 )
    {
      if ( a4 > 0x10 )
      {
        v16 = (__m128)_mm_loadu_si128(a3);
        v17 = a3 + 1;
        v18 = (const __m128i *)((char *)a2 - a4);
        while ( 1 )
        {
          v19 = _mm_loadu_si128(v7);
          v20 = _mm_cmpestri((__m128i)v16, v19, 0x10u, 0x10u);
          if ( _mm_cmpestrc((__m128i)v16, v19, 0x10u, 0x10u) )
          {
            if ( !v20 )
              goto LABEL_23;
            v7 = (const __m128i *)((char *)v7 + v20);
            if ( v7 > v18 )
              return a2;
            v21 = (__m128i)_mm_xor_ps((__m128)_mm_loadu_si128(v7), v16);
            if ( _mm_testz_si128(v21, v21) )
            {
LABEL_23:
              if ( !memcmp(&v7[1], v17, a4 - 16) )
                return v7;
            }
            v7 = (const __m128i *)((char *)v7 + 1);
          }
          else
          {
            ++v7;
          }
          if ( v7 > v18 )
            return a2;
        }
      }
      memcpy(&v26, a3, a4);
      v10 = _mm_load_si128(&v26);
      do
      {
        v11 = _mm_loadu_si128(v7);
        v12 = _mm_cmpestri(v10, v11, a4, 0x10u);
        if ( _mm_cmpestrc(v10, v11, a4, 0x10u) )
        {
          v7 = (const __m128i *)((char *)v7 + v12);
          if ( v12 <= 16 - (int)a4 )
            return v7;
        }
        else
        {
          ++v7;
        }
      }
      while ( v7 <= &a2[-1] );
      v13 = (_DWORD)a2 - (_DWORD)v7;
      if ( a2 != v7 )
      {
        memcpy(&v26, v7, (char *)a2 - (char *)v7);
        v14 = _mm_load_si128(&v26);
        v15 = _mm_cmpestri(v10, v14, a4, v13);
        if ( _mm_cmpestrc(v10, v14, a4, v13) )
          return (const __m128i *)((char *)v7 + v15);
      }
    }
    else
    {
      v22 = (const __m128i *)((char *)a2 + 1 - a4);
      if ( v7 != v22 )
      {
        v23 = a3->m128i_i8[0];
        v24 = (char *)a3 - (char *)v7;
        do
        {
          if ( v7->m128i_i8[0] == v23 )
          {
            v25 = &v7->m128i_i8[1];
            while ( *v25 == v25[v24] )
            {
              if ( ++v25 - (__int8 *)v7 == a4 )
                return v7;
            }
          }
          v7 = (const __m128i *)((char *)v7 + 1);
          --v24;
        }
        while ( v7 != v22 );
      }
    }
  }
  return a2;
}


// --- Function: sub_14000B7D0 ---
// attributes: thunk
const __m128i *__fastcall sub_14000B7D0(const __m128i *a1, const __m128i *a2, const __m128i *a3, size_t a4)
{
  return sub_14000B5E0(a1, a2, a3, a4);
}


// --- Function: ?_Xbad_alloc@std@@YAXXZ ---
// attributes: thunk
void std::_Xbad_alloc(void)
{
  __imp_?_Xbad_alloc@std@@YAXXZ();
}


// --- Function: ?_Xinvalid_argument@std@@YAXPEBD@Z ---
// attributes: thunk
void __fastcall std::_Xinvalid_argument(const char *a1)
{
  __imp_?_Xinvalid_argument@std@@YAXPEBD@Z(a1);
}


// --- Function: ?_Xlength_error@std@@YAXPEBD@Z ---
// attributes: thunk
void __fastcall __noreturn std::_Xlength_error(const char *a1)
{
  __imp_?_Xlength_error@std@@YAXPEBD@Z(a1);
}


// --- Function: ?_Xout_of_range@std@@YAXPEBD@Z ---
// attributes: thunk
void __fastcall std::_Xout_of_range(const char *a1)
{
  __imp_?_Xout_of_range@std@@YAXPEBD@Z(a1);
}


// --- Function: ?uncaught_exception@std@@YA_NXZ ---
// attributes: thunk
bool std::uncaught_exception(void)
{
  return __imp_?uncaught_exception@std@@YA_NXZ();
}


// --- Function: sub_14000B7F4 ---
void *__fastcall sub_14000B7F4(__int64 a1)
{
  _QWORD *v2; // rdx
  void *result; // rax

  v2 = malloc(0x10ui64);
  if ( !v2 )
  {
    std::_Xbad_alloc();
    __debugbreak();
  }
  result = Block;
  *v2 = Block;
  v2[1] = a1;
  Block = v2;
  return result;
}


// --- Function: ?_Getgloballocale@locale@std@@CAPEAV_Locimp@12@XZ ---
// attributes: thunk
struct std::locale::_Locimp *std::locale::_Getgloballocale(void)
{
  return __imp_?_Getgloballocale@locale@std@@CAPEAV_Locimp@12@XZ();
}


// --- Function: ?xsgetn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEAD_J@Z ---
// attributes: thunk
__int64 std::streambuf::xsgetn()
{
  return __imp_?xsgetn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEAD_J@Z();
}


// --- Function: ?xsputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEBD_J@Z ---
// attributes: thunk
__int64 std::streambuf::xsputn()
{
  return __imp_?xsputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JPEBD_J@Z();
}


// --- Function: ?_Fiopen@std@@YAPEAU_iobuf@@PEBDHH@Z ---
// attributes: thunk
struct _iobuf *__fastcall std::_Fiopen(const char *a1, int a2, int a3)
{
  return __imp_?_Fiopen@std@@YAPEAU_iobuf@@PEBDHH@Z(a1, a2, a3);
}


// --- Function: ?setw@std@@YA?AU?$_Smanip@_J@1@_J@Z ---
// attributes: thunk
__int64 __fastcall std::setw(__int64 a1, __int64 a2)
{
  return __imp_?setw@std@@YA?AU?$_Smanip@_J@1@_J@Z(a1, a2);
}


// --- Function: ?imbue@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAXAEBVlocale@2@@Z ---
// attributes: thunk
__int64 std::streambuf::imbue()
{
  return __imp_?imbue@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAXAEBVlocale@2@@Z();
}


// --- Function: ?sync@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ ---
// attributes: thunk
__int64 std::streambuf::sync()
{
  return __imp_?sync@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ();
}


// --- Function: ?setbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAPEAV12@PEAD_J@Z ---
// attributes: thunk
__int64 std::streambuf::setbuf()
{
  return __imp_?setbuf@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAPEAV12@PEAD_J@Z();
}


// --- Function: ?uflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ ---
// attributes: thunk
__int64 std::streambuf::uflow()
{
  return __imp_?uflow@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAAHXZ();
}


// --- Function: ?showmanyc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JXZ ---
// attributes: thunk
__int64 std::streambuf::showmanyc()
{
  return __imp_?showmanyc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@MEAA_JXZ();
}


// --- Function: ?_Unlock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ ---
// attributes: thunk
__int64 std::streambuf::_Unlock()
{
  return __imp_?_Unlock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ();
}


// --- Function: ?_Lock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ ---
// attributes: thunk
__int64 std::streambuf::_Lock()
{
  return __imp_?_Lock@?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAAXXZ();
}


// --- Function: sub_14000B8E8 ---
__int64 __fastcall sub_14000B8E8(__int64 a1, __int64 a2, __int64 a3, __int64 (__fastcall *a4)(__int64))
{
  __int64 i; // rbx
  __int64 result; // rax

  for ( i = 0i64; i != a3; ++i )
  {
    a1 -= a2;
    result = a4(a1);
  }
  return result;
}


// --- Function: j_j_free ---
// attributes: thunk
void __cdecl j_j_free(void *Block)
{
  j_free(Block);
}


// --- Function: sub_14000B9C4 ---
char __fastcall sub_14000B9C4(int a1)
{
  if ( !a1 )
    byte_1400164E0 = 1;
  sub_14000BD2C();
  if ( !(unsigned __int8)((__int64 (*)(void))sub_14000C70C)() )
    return 0;
  if ( !(unsigned __int8)((__int64 (*)(void))sub_14000C70C)() )
  {
    sub_14000C70C(0i64);
    return 0;
  }
  return 1;
}


// --- Function: sub_14000BBE8 ---
__int64 __fastcall sub_14000BBE8(unsigned __int64 a1, __int64 a2, __int64 a3)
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
  return sub_14000BCE0(*(_QWORD *)((int)(*(_DWORD *)a3 & 0xFFFFFFF8) + v4) ^ v3);
}


// --- Function: sub_14000BCE0 ---
__int64 __fastcall sub_14000BCE0(__int64 a1)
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
  return sub_14000C4FC(a1);
}


// --- Function: sub_14000BD00 ---
_QWORD *__fastcall sub_14000BD00(_QWORD *a1, char a2)
{
  *a1 = &type_info::`vftable';
  if ( (a2 & 1) != 0 )
    j_j_free(a1);
  return a1;
}


// --- Function: sub_14000BD2C ---
__int64 sub_14000BD2C()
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
    && ((v13 = _RAX & 0xFFF3FF0, qword_140016020 = 0x8000i64, qword_140016028 = -1i64, v13 == 67264)
     || v13 == 132704
     || v13 == 132720
     || (v14 = (unsigned int)(v13 - 198224), (unsigned int)v14 <= 0x20) && (v15 = 0x100010001i64, _bittest64(&v15, v14))) )
  {
    v16 = dword_14001651C | 1;
    dword_14001651C |= 1u;
  }
  else
  {
    v16 = dword_14001651C;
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
      dword_14001651C = v16 | 2;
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
  v36 = qword_140016010 & 0xFFFFFFFFFFFFFFFEui64;
  dword_140016018 = 1;
  dword_14001601C = 2;
  qword_140016010 &= ~1ui64;
  if ( (v12 & 0x100000) != 0 )
  {
    v36 &= ~0x10ui64;
    dword_140016018 = 2;
    qword_140016010 = v36;
    dword_14001601C = 6;
  }
  if ( (v12 & 0x8000000) != 0 )
  {
    __asm { xgetbv }
    v41 = v36;
    if ( (v12 & 0x10000000) == 0 || (v36 & 6) != 6 )
    {
LABEL_32:
      if ( (v19 & 0x200000) != 0 && (*(_QWORD *)&v41 & 0x80000i64) != 0 )
        qword_140016010 &= ~0x80ui64;
      return 0i64;
    }
    v37 = dword_14001601C | 8;
    dword_140016018 = 3;
    dword_14001601C |= 8u;
    if ( (v17 & 0x20) != 0 )
    {
      dword_140016018 = 5;
      dword_14001601C = v37 | 0x20;
      v38 = qword_140016010 & 0xFFFFFFFFFFFFFFFDui64;
      qword_140016010 &= ~2ui64;
      if ( (v17 & 0xD0030000) != -805109760 )
      {
LABEL_26:
        if ( (v18 & 0x800000) != 0 )
          qword_140016010 = v38 & 0xFFFFFFFFFEFFFFFFui64;
        if ( (v19 & 0x80000) != 0 && (v41 & 0xE0) == 0xE0 )
        {
          dword_140016518 = v20 & 0x400FF;
          v39 = qword_140016010 & ~(HIWORD(v20) & 6 | 0x1000029i64);
          qword_140016010 = v39;
          if ( (unsigned __int8)v20 > 1u )
            qword_140016010 = v39 & 0xFFFFFFFFFFFFFFBFui64;
        }
        goto LABEL_32;
      }
      if ( (v41 & 0xE0) == 0xE0 )
      {
        dword_14001601C |= 0x40u;
        v38 = qword_140016010 & 0xFFFFFFFFFFFFFFDBui64;
        dword_140016018 = 6;
        qword_140016010 &= 0xFFFFFFFFFFFFFFDBui64;
        goto LABEL_26;
      }
    }
    v38 = qword_140016010;
    goto LABEL_26;
  }
  return 0i64;
}


// --- Function: _guard_check_icall_nop ---
void guard_check_icall_nop()
{
  ;
}


// --- Function: sub_14000C23C ---
_QWORD *__fastcall sub_14000C23C(_QWORD *a1)
{
  a1[2] = 0i64;
  a1[1] = "bad allocation";
  *a1 = &std::bad_alloc::`vftable';
  return a1;
}


// --- Function: sub_14000C260 ---
void __noreturn sub_14000C260()
{
  _QWORD pExceptionObject[5]; // [rsp+20h] [rbp-28h] BYREF

  sub_14000C23C(pExceptionObject);
  CxxThrowException(pExceptionObject, (_ThrowInfo *)&_TI2_AVbad_alloc_std__);
}


// --- Function: j_free ---
// attributes: thunk
void __cdecl j_free(void *Block)
{
  free(Block);
}


// --- Function: sub_14000C29C ---
void sub_14000C29C()
{
  dword_140016520 = 0;
}


// --- Function: sub_14000C2A8 ---
void __fastcall sub_14000C2A8(unsigned int a1)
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
  sub_14000C29C();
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
    sub_14000C29C();
}


// --- Function: j_UserMathErrorFunction ---
// attributes: thunk
int __fastcall j_UserMathErrorFunction(struct _exception *a1)
{
  return UserMathErrorFunction(a1);
}


// --- Function: UserMathErrorFunction ---
__int64 __fastcall UserMathErrorFunction(struct _exception *a1)
{
  return 0i64;
}


// --- Function: sub_14000C400 ---
bool sub_14000C400()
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


// --- Function: sub_14000C454 ---
LPTOP_LEVEL_EXCEPTION_FILTER sub_14000C454()
{
  return SetUnhandledExceptionFilter((LPTOP_LEVEL_EXCEPTION_FILTER)sub_14000C464);
}


// --- Function: sub_14000C464 ---
__int64 __fastcall sub_14000C464(_QWORD *a1)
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
      JUMPOUT(0x14000C4C6i64);
    }
  }
  return 0i64;
}


// --- Function: sub_14000C4FC ---
__int64 __fastcall sub_14000C4FC(DWORD64 a1)
{
  DWORD64 retaddr; // [rsp+38h] [rbp+0h]
  DWORD64 v3; // [rsp+40h] [rbp+8h] BYREF

  v3 = a1;
  if ( IsProcessorFeaturePresent(0x17u) )
    __fastfail(2u);
  capture_previous_context(&ContextRecord);
  ContextRecord.Rip = retaddr;
  ContextRecord.Rsp = (DWORD64)&v3;
  qword_140016540 = retaddr;
  ContextRecord.Rcx = v3;
  dword_140016530 = -1073740791;
  dword_140016534 = 1;
  dword_140016548 = 1;
  unk_140016550 = 2i64;
  return _raise_securityfailure((struct _EXCEPTION_POINTERS *)&ExceptionInfo);
}


// --- Function: sub_14000C644 ---
__int64 sub_14000C644()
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
  qword_140016080 = result;
  return result;
}


// --- Function: sub_14000C6FC ---
void sub_14000C6FC()
{
  InitializeSListHead(&stru_140016AA0);
}


// --- Function: sub_14000C70C ---
char sub_14000C70C()
{
  return 1;
}


// --- Function: sub_14000C710 ---
void *sub_14000C710()
{
  return &unk_140016AB0;
}


// --- Function: sub_14000C718 ---
void *sub_14000C718()
{
  return &unk_140016AB8;
}


// --- Function: sub_14000C748 ---
void *sub_14000C748()
{
  return &unk_140016AC8;
}


// --- Function: sub_14000C750 ---
void *sub_14000C750()
{
  return &unk_140016AC0;
}


// --- Function: sub_14000C758 ---
void sub_14000C758()
{
  void (**i)(void); // rbx

  for ( i = qword_140012A50; i < qword_140012A50; ++i )
  {
    if ( *i )
      (*i)();
  }
}


// --- Function: sub_14000C794 ---
void __fastcall sub_14000C794()
{
  void (**i)(void); // rbx

  for ( i = &qword_140012A60; i < &qword_140012A60; ++i )
  {
    if ( *i )
      (*i)();
  }
}


// --- Function: __std_terminate ---
// attributes: thunk
__int64 _std_terminate()
{
  return __std_terminate();
}


// --- Function: __std_exception_copy ---
// attributes: thunk
__int64 __fastcall _std_exception_copy(__int64 a1)
{
  return __std_exception_copy(a1);
}


// --- Function: __std_exception_destroy ---
// attributes: thunk
__int64 _std_exception_destroy()
{
  return __std_exception_destroy();
}


// --- Function: _CxxThrowException ---
// attributes: thunk
void __stdcall __noreturn CxxThrowException(void *pExceptionObject, _ThrowInfo *pThrowInfo)
{
  _CxxThrowException(pExceptionObject, pThrowInfo);
}


// --- Function: __CxxFrameHandler4 ---
// attributes: thunk
__int64 _CxxFrameHandler4()
{
  return __CxxFrameHandler4();
}


// --- Function: memcmp ---
// attributes: thunk
int __cdecl memcmp(const void *Buf1, const void *Buf2, size_t Size)
{
  return __imp_memcmp(Buf1, Buf2, Size);
}


// --- Function: memcpy ---
// attributes: thunk
void *__cdecl memcpy(void *a1, const void *Src, size_t Size)
{
  return __imp_memcpy(a1, Src, Size);
}


// --- Function: memmove ---
// attributes: thunk
void *__cdecl memmove(void *a1, const void *Src, size_t Size)
{
  return __imp_memmove(a1, Src, Size);
}


// --- Function: memset ---
// attributes: thunk
void *__cdecl memset(void *a1, int Val, size_t Size)
{
  return __imp_memset(a1, Val, Size);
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


// --- Function: strlen ---
// attributes: thunk
size_t __cdecl strlen(const char *Str)
{
  return __imp_strlen(Str);
}


// --- Function: free ---
// attributes: thunk
void __cdecl free(void *Block)
{
  __imp_free(Block);
}


// --- Function: malloc ---
// attributes: thunk
void *__cdecl malloc(size_t Size)
{
  return __imp_malloc(Size);
}


// --- Function: terminate ---
// attributes: thunk
__int64 terminate(void)
{
  return __imp_terminate();
}


// --- Function: _callnewh ---
// attributes: thunk
int __cdecl callnewh(size_t Size)
{
  return _callnewh(Size);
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


// --- Function: _cexit ---
// attributes: thunk
void __cdecl cexit()
{
  _cexit();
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


// --- Function: sub_14000C920 ---
__int64 __fastcall sub_14000C920(__int64 a1, __int64 a2, __int64 a3)
{
  LOBYTE(a3) = 1;
  std::ios::setstate(*(_QWORD *)(a2 + 96) + *(int *)(**(_QWORD **)(a2 + 96) + 4i64), 4i64, a3);
  return 0i64;
}


// --- Function: sub_14000C970 ---
void __fastcall __noreturn sub_14000C970(__int64 a1, _QWORD *a2)
{
  char *v3; // rbx
  __int64 v4; // rsi
  __int64 v5; // rdi
  char *v6; // r8
  char *v7; // rcx
  __int64 *v8; // rbx

  v3 = (char *)a2[21];
  a2[8] = v3;
  v4 = a2[4];
  a2[9] = v4;
  v5 = a2[23];
  a2[10] = &v3[v5];
  sub_140001AD0(&v3[v5], (__int64)&v3[2 * v5], v3);
  a2[7] = 0i64;
  v6 = &v3[v5];
  v7 = &v3[2 * v5];
  v8 = (__int64 *)a2[5];
  sub_140001AD0(v7, *v8, v6);
  *v8 = v4;
  CxxThrowException(0i64, 0i64);
}


// --- Function: sub_14000C9F0 ---
void __fastcall __noreturn sub_14000C9F0(__int64 a1, _QWORD *a2)
{
  void *v3; // r8
  __int64 v4; // rdi
  void *v5; // rcx
  __int64 *v6; // rbx

  v3 = (void *)a2[21];
  a2[8] = v3;
  v4 = a2[4];
  a2[9] = v4;
  v5 = (void *)a2[23];
  a2[10] = v5;
  v6 = (__int64 *)a2[5];
  sub_140001AD0(v5, *v6, v3);
  a2[7] = 0i64;
  *v6 = v4;
  CxxThrowException(0i64, 0i64);
}


// --- Function: sub_14000CA70 ---
__int64 __fastcall sub_14000CA70(__int64 a1, __int64 a2)
{
  __int64 result; // rax

  result = *(_DWORD *)(a2 + 64) & 1;
  if ( (_DWORD)result )
  {
    *(_DWORD *)(a2 + 64) &= ~1u;
    return std::ios::~ios<char,std::char_traits<char>>(*(_QWORD *)(a2 + 144) + 176i64);
  }
  return result;
}


// --- Function: sub_14000CB40 ---
__int64 __fastcall sub_14000CB40(__int64 a1, __int64 a2)
{
  __int64 result; // rax

  result = *(_DWORD *)(a2 + 52) & 1;
  if ( (_DWORD)result )
  {
    *(_DWORD *)(a2 + 52) &= ~1u;
    return sub_1400024D0(*(_QWORD *)(a2 + 208));
  }
  return result;
}


// --- Function: sub_14000CB90 ---
__int64 __fastcall sub_14000CB90(__int64 a1, __int64 a2)
{
  sub_1400030D0(&Src, (void *)"MISS", 4ui64);
  MessageBoxA(*(HWND *)(a2 + 56), "MISS", "Untitled Encore", 0x30u);
  return 0i64;
}


// --- Function: sub_14000CBF0 ---
void __fastcall sub_14000CBF0(__int64 a1, __int64 a2)
{
  if ( (*(_DWORD *)(a2 + 48) & 1) != 0 )
  {
    *(_DWORD *)(a2 + 48) &= ~1u;
    sub_140002420(*(void **)(a2 + 144));
  }
}


// --- Function: sub_14000CC70 ---
void __fastcall sub_14000CC70(__int64 a1, __int64 a2)
{
  `eh vector destructor iterator'((void *)(a2 + 240), 0x18ui64, 4ui64, sub_140002420);
}


// --- Function: sub_14000CCB0 ---
void __fastcall sub_14000CCB0(__int64 a1, __int64 a2)
{
  if ( (*(_DWORD *)(a2 + 52) & 1) != 0 )
  {
    *(_DWORD *)(a2 + 52) &= ~1u;
    sub_140002420(*(void **)(a2 + 120));
  }
}


// --- Function: sub_14000CD00 ---
void __fastcall sub_14000CD00(__int64 a1, __int64 a2)
{
  `eh vector destructor iterator'((void *)(a2 + 240), 0x18ui64, 3ui64, sub_140002420);
}


// --- Function: sub_14000CD60 ---
__int64 __fastcall sub_14000CD60(__int64 a1, __int64 a2)
{
  __int64 result; // rax

  result = *(_DWORD *)(a2 + 48) & 2;
  if ( (_DWORD)result )
  {
    *(_DWORD *)(a2 + 48) &= ~2u;
    return sub_1400022F0(a2 + 352);
  }
  return result;
}


// --- Function: sub_14000CD90 ---
__int64 __fastcall sub_14000CD90(__int64 a1, __int64 a2)
{
  __int64 result; // rax

  result = *(_DWORD *)(a2 + 48) & 4;
  if ( (_DWORD)result )
  {
    *(_DWORD *)(a2 + 48) &= ~4u;
    return std::ios::~ios<char,std::char_traits<char>>(a2 + 216);
  }
  return result;
}


// --- Function: sub_14000CE00 ---
void __fastcall sub_14000CE00(__int64 a1, __int64 a2)
{
  if ( (*(_DWORD *)(a2 + 64) & 1) != 0 )
  {
    *(_DWORD *)(a2 + 64) &= ~1u;
    sub_140002420(*(void **)(a2 + 72));
  }
}


// --- Function: sub_14000CE60 ---
__int64 __fastcall sub_14000CE60(__int64 a1, __int64 a2)
{
  __int64 result; // rax

  result = *(_DWORD *)(a2 + 48) & 1;
  if ( (_DWORD)result )
  {
    *(_DWORD *)(a2 + 48) &= ~1u;
    return sub_1400024B0(*(_QWORD *)(a2 + 176));
  }
  return result;
}


// --- Function: sub_14000CEE0 ---
__int64 __fastcall sub_14000CEE0(__int64 a1, __int64 a2)
{
  __int64 result; // rax

  result = *(_DWORD *)(a2 + 48) & 1;
  if ( (_DWORD)result )
  {
    *(_DWORD *)(a2 + 48) &= ~1u;
    return sub_1400024A0(*(_QWORD *)(a2 + 144));
  }
  return result;
}


// --- Function: sub_14000CF10 ---
__int64 sub_14000CF10()
{
  sub_1400030D0(&Src, "Clipboard is not a chart.", 0x19ui64);
  return 0i64;
}


// --- Function: sub_14000CF70 ---
__int64 __fastcall sub_14000CF70(__int64 a1, __int64 a2)
{
  __int64 result; // rax

  result = *(_DWORD *)(a2 + 48) & 2;
  if ( (_DWORD)result )
  {
    *(_DWORD *)(a2 + 48) &= ~2u;
    return std::ios::~ios<char,std::char_traits<char>>(a2 + 200);
  }
  return result;
}


// --- Function: sub_14000CFC0 ---
__int64 __fastcall sub_14000CFC0(__int64 a1, __int64 a2)
{
  __int64 result; // rax

  result = *(_DWORD *)(a2 + 32) & 2;
  if ( (_DWORD)result )
  {
    *(_DWORD *)(a2 + 32) &= ~2u;
    return sub_1400022F0(*(_QWORD *)(a2 + 64));
  }
  return result;
}


// --- Function: sub_14000D020 ---
void __fastcall sub_14000D020(__int64 a1, __int64 a2)
{
  if ( (*(_DWORD *)(a2 + 52) & 1) != 0 )
  {
    *(_DWORD *)(a2 + 52) &= ~1u;
    sub_140002420(*(void **)(a2 + 128));
  }
}


// --- Function: sub_14000D080 ---
void __fastcall sub_14000D080(__int64 a1, __int64 a2)
{
  `eh vector destructor iterator'((void *)(a2 + 208), 0x18ui64, 3ui64, sub_140002420);
}


// --- Function: sub_14000D110 ---
__int64 __fastcall sub_14000D110(__int64 a1, __int64 a2)
{
  __int64 result; // rax

  result = *(_DWORD *)(a2 + 100) & 4;
  if ( (_DWORD)result )
  {
    *(_DWORD *)(a2 + 100) &= ~4u;
    return std::ios::~ios<char,std::char_traits<char>>(a2 + 440);
  }
  return result;
}


// --- Function: sub_14000D170 ---
__int64 __fastcall sub_14000D170(__int64 a1, __int64 a2)
{
  const char *v3; // rax
  __int64 v4; // rax

  sub_140001160(std::cerr, "MISS\n");
  v3 = (const char *)(*(__int64 (__fastcall **)(_QWORD))(**(_QWORD **)(a2 + 288) + 8i64))(*(_QWORD *)(a2 + 288));
  v4 = sub_140001160(std::cerr, v3);
  sub_140001160(v4, "\n");
  return 0i64;
}


// --- Function: sub_14000D290 ---
void __fastcall sub_14000D290()
{
  sub_140002FD0((__int64)&Src);
  sub_140002E20((__int64)qword_140016470);
}


// --- Function: sub_14000D2B0 ---
void __fastcall sub_14000D2B0()
{
  __int64 v0; // rcx
  void (__fastcall ***v1)(_QWORD, __int64); // rax
  void *v2; // rbx

  while ( 1 )
  {
    v2 = Block;
    if ( !Block )
      break;
    v0 = *((_QWORD *)Block + 1);
    Block = *(void **)Block;
    v1 = (void (__fastcall ***)(_QWORD, __int64))(*(__int64 (__fastcall **)(__int64))(*(_QWORD *)v0 + 16i64))(v0);
    if ( v1 )
      (**v1)(v1, 1i64);
    free(v2);
  }
}


