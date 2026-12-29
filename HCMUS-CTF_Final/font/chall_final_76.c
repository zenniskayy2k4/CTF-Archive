// --- Function: .init_proc ---
__int64 (**init_proc())(void)
{
  __int64 (**result)(void); // rax

  result = &_gmon_start__;
  if ( &_gmon_start__ )
    return (__int64 (**)(void))_gmon_start__();
  return result;
}


// --- Function: sub_401020 ---
__int64 sub_401020()
{
  return qword_405FF8();
}


// --- Function: sub_401030 ---
__int64 sub_401030()
{
  return sub_401020();
}


// --- Function: sub_401040 ---
__int64 sub_401040()
{
  return sub_401020();
}


// --- Function: sub_401050 ---
__int64 sub_401050()
{
  return sub_401020();
}


// --- Function: sub_401060 ---
__int64 sub_401060()
{
  return sub_401020();
}


// --- Function: sub_401070 ---
__int64 sub_401070()
{
  return sub_401020();
}


// --- Function: sub_401080 ---
__int64 sub_401080()
{
  return sub_401020();
}


// --- Function: sub_401090 ---
__int64 sub_401090()
{
  return sub_401020();
}


// --- Function: sub_4010A0 ---
__int64 sub_4010A0()
{
  return sub_401020();
}


// --- Function: sub_4010B0 ---
__int64 sub_4010B0()
{
  return sub_401020();
}


// --- Function: sub_4010C0 ---
__int64 sub_4010C0()
{
  return sub_401020();
}


// --- Function: sub_4010D0 ---
__int64 sub_4010D0()
{
  return sub_401020();
}


// --- Function: sub_4010E0 ---
__int64 sub_4010E0()
{
  return sub_401020();
}


// --- Function: sub_4010F0 ---
__int64 sub_4010F0()
{
  return sub_401020();
}


// --- Function: sub_401100 ---
__int64 sub_401100()
{
  return sub_401020();
}


// --- Function: sub_401110 ---
__int64 sub_401110()
{
  return sub_401020();
}


// --- Function: sub_401120 ---
__int64 sub_401120()
{
  return sub_401020();
}


// --- Function: sub_401130 ---
__int64 sub_401130()
{
  return sub_401020();
}


// --- Function: sub_401140 ---
__int64 sub_401140()
{
  return sub_401020();
}


// --- Function: .free ---
// attributes: thunk
void free(void *ptr)
{
  free(ptr);
}


// --- Function: .putchar ---
// attributes: thunk
int putchar(int c)
{
  return putchar(c);
}


// --- Function: .puts ---
// attributes: thunk
int puts(const char *s)
{
  return puts(s);
}


// --- Function: .ferror ---
// attributes: thunk
int ferror(FILE *stream)
{
  return ferror(stream);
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


// --- Function: .__stack_chk_fail ---
// attributes: thunk
void __noreturn __stack_chk_fail()
{
  _stack_chk_fail();
}


// --- Function: .setbuf ---
// attributes: thunk
void setbuf(FILE *stream, char *buf)
{
  setbuf(stream, buf);
}


// --- Function: .fputs ---
// attributes: thunk
int fputs(const char *s, FILE *stream)
{
  return fputs(s, stream);
}


// --- Function: .memset ---
// attributes: thunk
void *memset(void *s, int c, size_t n)
{
  return memset(s, c, n);
}


// --- Function: .fputc ---
// attributes: thunk
int fputc(int c, FILE *stream)
{
  return fputc(c, stream);
}


// --- Function: .calloc ---
// attributes: thunk
void *calloc(size_t nmemb, size_t size)
{
  return calloc(nmemb, size);
}


// --- Function: .malloc ---
// attributes: thunk
void *malloc(size_t size)
{
  return malloc(size);
}


// --- Function: .realloc ---
// attributes: thunk
void *realloc(void *ptr, size_t size)
{
  return realloc(ptr, size);
}


// --- Function: .fopen ---
// attributes: thunk
FILE *fopen(const char *filename, const char *modes)
{
  return fopen(filename, modes);
}


// --- Function: .perror ---
// attributes: thunk
void perror(const char *s)
{
  perror(s);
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


// --- Function: _dl_relocate_static_pie ---
void dl_relocate_static_pie()
{
  ;
}


// --- Function: deregister_tm_clones ---
FILE **deregister_tm_clones()
{
  return &_bss_start;
}


// --- Function: register_tm_clones ---
__int64 register_tm_clones()
{
  return 0LL;
}


// --- Function: __do_global_dtors_aux ---
FILE **_do_global_dtors_aux()
{
  FILE **result; // rax

  if ( !completed_0 )
  {
    result = deregister_tm_clones();
    completed_0 = 1;
  }
  return result;
}


// --- Function: frame_dummy ---
__int64 frame_dummy()
{
  return register_tm_clones();
}


// --- Function: machine_noop ---
void machine_noop()
{
  ;
}


// --- Function: machine_commit_blend ---
__int64 __fastcall machine_commit_blend(unsigned int a1)
{
  __int64 result; // rax
  unsigned int v2; // [rsp+Ch] [rbp-Ch]
  unsigned int v3; // [rsp+10h] [rbp-8h]
  unsigned int i; // [rsp+14h] [rbp-4h]

  v2 = a1;
  v3 = (unsigned __int16)a1 | 0xB10D0000;
  if ( a1 > 0x10 )
    v2 = 16;
  for ( i = 0; i < v2; ++i )
    v3 = (33 * v3) ^ *((_DWORD *)&unk_4060E8 + i + 48);
  result = v3;
  dword_406200 = v3;
  return result;
}


// --- Function: machine_init ---
void (*machine_init())()
{
  void (*result)(); // rax

  qword_4061A0 = (__int64)&dword_4061E8;
  dword_4061E8 = 0;
  dword_4061EC = 0;
  result = machine_noop;
  qword_4061F0 = (__int64)machine_noop;
  qword_4061F8 = 0LL;
  return result;
}


// --- Function: machine_schedule ---
__int64 __fastcall machine_schedule(__int64 a1, __int64 a2)
{
  __int64 result; // rax

  dword_4061E8 = 1128352844;
  dword_4061EC = 0;
  qword_4061F0 = a1;
  result = a2;
  qword_4061F8 = a2;
  return result;
}


// --- Function: machine_step ---
__int64 machine_step()
{
  __int64 result; // rax
  __int64 v1; // [rsp+8h] [rbp-8h]

  result = qword_4061A0;
  v1 = qword_4061A0;
  if ( qword_4061A0 )
  {
    result = *(unsigned int *)qword_4061A0;
    if ( (_DWORD)result == 1128352844 )
    {
      *(_DWORD *)qword_4061A0 = 0;
      return (*(__int64 (__fastcall **)(_QWORD))(v1 + 8))(*(_QWORD *)(v1 + 16));
    }
  }
  return result;
}


// --- Function: be16 ---
__int64 __fastcall be16(unsigned __int8 *a1)
{
  return (*a1 << 8) | (unsigned int)a1[1];
}


// --- Function: be32 ---
__int64 __fastcall be32(unsigned int *a1)
{
  return _byteswap_ulong(*a1);
}


// --- Function: write_u32 ---
unsigned __int64 __fastcall write_u32(unsigned int a1)
{
  int v1; // eax
  int v4; // [rsp+18h] [rbp-18h]
  char v5[10]; // [rsp+1Eh] [rbp-12h]
  unsigned __int64 v6; // [rsp+28h] [rbp-8h]

  v6 = __readfsqword(0x28u);
  v4 = 0;
  do
  {
    v1 = v4++;
    v5[v1] = a1 % 0xA + 48;
    a1 /= 0xAu;
  }
  while ( a1 );
  while ( v4 > 0 )
    putchar(v5[--v4]);
  return v6 - __readfsqword(0x28u);
}


// --- Function: die ---
void __fastcall __noreturn die(const char *a1)
{
  fwrite("error: ", 1uLL, 7uLL, stderr);
  fputs(a1, stderr);
  fputc(10, stderr);
  exit(1);
}


// --- Function: set_binary_stream ---
void set_binary_stream()
{
  ;
}


// --- Function: read_stream ---
char *__fastcall read_stream(FILE *a1, const char *a2, _QWORD *a3)
{
  __int64 size; // [rsp+28h] [rbp-28h]
  __int64 v6; // [rsp+30h] [rbp-20h]
  char *ptr; // [rsp+38h] [rbp-18h]
  char *v8; // [rsp+40h] [rbp-10h]
  size_t v9; // [rsp+48h] [rbp-8h]

  size = 4096LL;
  v6 = 0LL;
  ptr = (char *)malloc(0x1000uLL);
  if ( !ptr )
    die("out of memory");
  do
  {
    if ( v6 == size )
    {
      if ( size < 0 )
        die("document too large");
      size *= 2LL;
      v8 = (char *)realloc(ptr, size);
      if ( !v8 )
      {
        free(ptr);
        die("out of memory");
      }
      ptr = v8;
    }
    v9 = fread(&ptr[v6], 1uLL, size - v6, a1);
    v6 += v9;
  }
  while ( v9 );
  if ( ferror(a1) )
  {
    perror(a2);
    free(ptr);
    exit(1);
  }
  *a3 = v6;
  return ptr;
}


// --- Function: read_file ---
char *__fastcall read_file(const char *a1, _QWORD *a2)
{
  FILE *stream; // [rsp+10h] [rbp-10h]
  char *v4; // [rsp+18h] [rbp-8h]

  stream = fopen(a1, "rb");
  if ( !stream )
  {
    perror(a1);
    exit(1);
  }
  v4 = read_stream(stream, a1, a2);
  fclose(stream);
  return v4;
}


// --- Function: decode_number ---
__int64 __fastcall decode_number(__int64 a1, unsigned __int64 a2, unsigned __int64 *a3, _DWORD *a4)
{
  unsigned __int64 v5; // rax
  unsigned __int64 v6; // rax
  unsigned __int64 v7; // rax
  unsigned __int8 v9; // [rsp+2Dh] [rbp-3h]

  if ( *a3 >= a2 )
    return 0LL;
  v5 = (*a3)++;
  v9 = *(_BYTE *)(a1 + v5);
  if ( v9 <= 0x1Fu || v9 > 0xF6u )
  {
    if ( v9 <= 0xF6u || v9 > 0xFAu )
    {
      if ( v9 <= 0xFAu || v9 == 0xFF )
      {
        if ( v9 == 28 )
        {
          if ( a2 < *a3 + 2 )
            die("truncated int16");
          *a4 = (__int16)be16((unsigned __int8 *)(*a3 + a1));
          *a3 += 2LL;
          return 1LL;
        }
        else if ( v9 == 29 )
        {
          if ( a2 < *a3 + 4 )
            die("truncated int32");
          *a4 = be32((unsigned int *)(*a3 + a1));
          *a3 += 4LL;
          return 1LL;
        }
        else
        {
          --*a3;
          return 0LL;
        }
      }
      else
      {
        if ( *a3 >= a2 )
          die("truncated negative integer");
        v7 = (*a3)++;
        *a4 = ((251 - v9) << 8) - *(unsigned __int8 *)(a1 + v7) - 108;
        return 1LL;
      }
    }
    else
    {
      if ( *a3 >= a2 )
        die("truncated positive integer");
      v6 = (*a3)++;
      *a4 = ((v9 - 247) << 8) + *(unsigned __int8 *)(a1 + v6) + 108;
      return 1LL;
    }
  }
  else
  {
    *a4 = v9 - 139;
    return 1LL;
  }
}


// --- Function: parse_index ---
_QWORD *__fastcall parse_index(_QWORD *a1, __int64 a2, unsigned __int64 a3, unsigned __int64 *a4)
{
  _DWORD *v4; // rbx
  __int64 v5; // rbx
  unsigned __int64 v6; // rax
  int v7; // esi
  unsigned __int64 v8; // rax
  _DWORD *v9; // rbx
  __int64 v10; // rbx
  unsigned __int8 j; // [rsp+2Fh] [rbp-61h]
  unsigned __int64 i; // [rsp+30h] [rbp-60h]
  unsigned __int64 k; // [rsp+38h] [rbp-58h]
  unsigned __int64 nmemb; // [rsp+40h] [rbp-50h]
  __int64 v19; // [rsp+48h] [rbp-48h]
  __int64 s; // [rsp+50h] [rbp-40h] BYREF
  _DWORD *v21; // [rsp+58h] [rbp-38h]
  unsigned __int64 v22; // [rsp+60h] [rbp-30h]
  __int64 v23; // [rsp+68h] [rbp-28h]
  unsigned __int64 v24; // [rsp+70h] [rbp-20h]
  unsigned __int64 v25; // [rsp+78h] [rbp-18h]

  v25 = __readfsqword(0x28u);
  if ( a3 < *a4 + 2 )
    die("truncated INDEX count");
  memset(&s, 0, 0x28uLL);
  v23 = a2;
  v24 = a3;
  LOWORD(s) = be16((unsigned __int8 *)(*a4 + a2));
  *a4 += 2LL;
  if ( (_WORD)s )
  {
    if ( *a4 >= a3 )
      die("truncated INDEX offSize");
    v6 = (*a4)++;
    BYTE2(s) = *(_BYTE *)(a2 + v6);
    if ( !BYTE2(s) || BYTE2(s) > 4u )
      die("invalid INDEX offSize");
    nmemb = (unsigned __int16)s + 1LL;
    if ( a3 < *a4 + nmemb * BYTE2(s) )
      die("truncated INDEX offsets");
    v21 = calloc(nmemb, 4uLL);
    if ( !v21 )
      die("out of memory");
    for ( i = 0LL; i < nmemb; ++i )
    {
      for ( j = 0; j < BYTE2(s); ++j )
      {
        v7 = v21[i] << 8;
        v8 = (*a4)++;
        v21[i] = v7 | *(unsigned __int8 *)(a2 + v8);
      }
    }
    if ( *v21 != 1 )
      die("INDEX first offset must be 1");
    for ( k = 0LL; k < (unsigned __int16)s; ++k )
    {
      if ( v21[k] >= v21[k + 1] )
        die("INDEX offsets must increase");
    }
    v22 = *a4;
    v19 = (unsigned int)(v21[(unsigned __int16)s] - 1);
    if ( a3 < v22 + v19 )
      die("truncated INDEX object data");
    *a4 += v19;
    v9 = v21;
    *a1 = s;
    a1[1] = v9;
    v10 = v23;
    a1[2] = v22;
    a1[3] = v10;
    a1[4] = v24;
  }
  else
  {
    v22 = *a4;
    v4 = v21;
    *a1 = s;
    a1[1] = v4;
    v5 = v23;
    a1[2] = v22;
    a1[3] = v5;
    a1[4] = v24;
  }
  return a1;
}


// --- Function: free_index ---
void *__fastcall free_index(void **a1)
{
  free(a1[1]);
  return memset(a1, 0, 0x28uLL);
}


// --- Function: index_object ---
_QWORD *__fastcall index_object(__int64 a1, unsigned __int16 a2, _QWORD *a3, _QWORD *a4)
{
  _QWORD *result; // rax
  unsigned __int64 v5; // [rsp+20h] [rbp-10h]
  unsigned __int64 v6; // [rsp+28h] [rbp-8h]

  if ( a2 >= *(_WORD *)a1 )
    die("INDEX object out of range");
  v5 = *(_QWORD *)(a1 + 16) + *(unsigned int *)(4LL * a2 + *(_QWORD *)(a1 + 8)) - 1LL;
  v6 = *(_QWORD *)(a1 + 16) + *(unsigned int *)(4 * (a2 + 1LL) + *(_QWORD *)(a1 + 8)) - 1LL;
  if ( v6 < v5 || *(_QWORD *)(a1 + 32) < v6 )
    die("invalid INDEX object range");
  *a3 = v5 + *(_QWORD *)(a1 + 24);
  result = a4;
  *a4 = v6 - v5;
  return result;
}


// --- Function: cs_push ---
__int64 __fastcall cs_push(__int64 a1, int a2)
{
  __int64 result; // rax

  if ( *(int *)(a1 + 192) > 47 )
    die("charstring stack overflow");
  LODWORD(result) = *(_DWORD *)(a1 + 192);
  *(_DWORD *)(a1 + 192) = result + 1;
  result = (int)result;
  *(_DWORD *)(a1 + 4LL * (int)result) = a2;
  return result;
}


// --- Function: registry_item_size ---
__int64 __fastcall registry_item_size(int a1)
{
  if ( a1 >= 0 && a1 <= 2 )
    return sizes_0[a1];
  else
    return 0xFFFFFFFFLL;
}


// --- Function: registry_init ---
_DWORD *__fastcall registry_init(_DWORD *a1)
{
  _DWORD *result; // rax

  memset(a1, 0, 0xC0uLL);
  result = a1;
  *a1 = 1000;
  return result;
}


// --- Function: check_transient_range ---
__int64 __fastcall check_transient_range(int a1, int a2)
{
  __int64 result; // rax

  if ( a1 < 0 || a2 < 0 || a1 > 32 || (result = (unsigned int)(32 - a1), a2 > (int)result) )
    die("transient array range out of bounds");
  return result;
}


// --- Function: check_registry_range ---
__int64 __fastcall check_registry_range(int a1, int a2, int a3)
{
  __int64 result; // rax
  int v5; // [rsp+1Ch] [rbp-4h]

  v5 = registry_item_size(a1);
  if ( v5 < 0 )
    die("registry item out of bounds");
  if ( a2 < 0 || a3 < 0 || a2 > v5 || (result = (unsigned int)(v5 - a2), a3 > (int)result) )
    die("registry array range out of bounds");
  return result;
}


// --- Function: apply_escaped_char_operator ---
// positive sp value has been detected, the output may be wrong!
void __fastcall apply_escaped_char_operator(__int64 a1, __int64 a2, int a3)
{
  if ( (unsigned int)(a3 - 8) <= 0xD )
    __asm { jmp     rax }
  die("unsupported escaped charstring operator");
}


// --- Function: set_pixel ---
__int64 __fastcall set_pixel(__int64 a1, int a2, int a3, int a4, int a5)
{
  __int64 result; // rax

  if ( a4 >= 0 && a5 >= 0 )
  {
    result = (unsigned int)a4;
    if ( a4 < a2 )
    {
      result = (unsigned int)a5;
      if ( a5 < a3 )
      {
        result = 16LL * (a3 - 1 - a5) + a1 + a4 + 332;
        *(_BYTE *)result = 1;
      }
    }
  }
  return result;
}


// --- Function: iabs_int ---
__int64 __fastcall iabs_int(int a1)
{
  __int64 result; // rax

  result = (unsigned int)a1;
  if ( a1 <= 0 )
    return (unsigned int)-a1;
  return result;
}


// --- Function: draw_line ---
__int64 __fastcall draw_line(__int64 a1, int a2, int a3, int a4, int a5, int a6, int a7)
{
  int v7; // eax
  int v8; // eax
  __int64 result; // rax
  int v12; // [rsp+Ch] [rbp-34h]
  int v14; // [rsp+28h] [rbp-18h]
  int v15; // [rsp+2Ch] [rbp-14h]
  int v16; // [rsp+30h] [rbp-10h]
  int v17; // [rsp+34h] [rbp-Ch]
  int v18; // [rsp+38h] [rbp-8h]
  int v19; // [rsp+3Ch] [rbp-4h]

  v12 = a4;
  v15 = iabs_int(a6 - a4);
  if ( v12 >= a6 )
    v7 = -1;
  else
    v7 = 1;
  v16 = v7;
  v17 = -(int)iabs_int(a7 - a5);
  if ( a5 >= a7 )
    v8 = -1;
  else
    v8 = 1;
  v18 = v8;
  v14 = v15 + v17;
  while ( 1 )
  {
    set_pixel(a1, a2, a3, v12, a5);
    if ( v12 == a6 )
    {
      result = (unsigned int)a5;
      if ( a5 == a7 )
        break;
    }
    v19 = 2 * v14;
    if ( 2 * v14 >= v17 )
    {
      v14 += v17;
      v12 += v16;
    }
    if ( v19 <= v15 )
    {
      v14 += v15;
      a5 += v18;
    }
  }
  return result;
}


// --- Function: rmove ---
__int64 __fastcall rmove(__int64 a1, int a2, int a3)
{
  __int64 result; // rax

  *(_DWORD *)(a1 + 196) += a2;
  result = a1;
  *(_DWORD *)(a1 + 200) += a3;
  return result;
}


// --- Function: rline ---
__int64 __fastcall rline(__int64 a1, int a2, int a3, int a4, int a5)
{
  __int64 result; // rax
  int v6; // [rsp+20h] [rbp-8h]
  int v7; // [rsp+24h] [rbp-4h]

  v6 = *(_DWORD *)(a1 + 196) + a4;
  v7 = *(_DWORD *)(a1 + 200) + a5;
  draw_line(a1, a2, a3, *(_DWORD *)(a1 + 196), *(_DWORD *)(a1 + 200), v6, v7);
  *(_DWORD *)(a1 + 196) = v6;
  result = a1;
  *(_DWORD *)(a1 + 200) = v7;
  return result;
}


// --- Function: interpret_charstring ---
unsigned __int64 __fastcall interpret_charstring(
        __int64 a1,
        __int64 a2,
        unsigned __int64 a3,
        __int64 a4,
        __int64 a5,
        _QWORD *a6)
{
  unsigned __int64 v6; // rax
  unsigned __int64 v7; // rax
  unsigned int v8; // eax
  __int64 v9; // rbx
  __int64 v10; // rbx
  __int64 v11; // rbx
  __int64 v12; // rbx
  __int64 v13; // rbx
  __int64 v14; // rbx
  __int64 v15; // rbx
  __int64 v16; // rbx
  __int64 v17; // rbx
  __int64 v18; // rbx
  __int64 v19; // rbx
  __int64 v20; // rbx
  __int64 v21; // rbx
  __int64 v22; // rbx
  __int64 v23; // rbx
  __int64 v24; // rbx
  unsigned __int8 v28; // [rsp+33h] [rbp-28Dh]
  int v29; // [rsp+34h] [rbp-28Ch] BYREF
  int v30; // [rsp+38h] [rbp-288h]
  unsigned __int64 v31; // [rsp+48h] [rbp-278h] BYREF
  int s; // [rsp+50h] [rbp-270h] BYREF
  __int64 v33; // [rsp+19Ch] [rbp-124h]
  __int64 v34; // [rsp+1A4h] [rbp-11Ch]
  __int64 v35; // [rsp+1ACh] [rbp-114h]
  __int64 v36; // [rsp+1B4h] [rbp-10Ch]
  __int64 v37; // [rsp+1BCh] [rbp-104h]
  __int64 v38; // [rsp+1C4h] [rbp-FCh]
  __int64 v39; // [rsp+1CCh] [rbp-F4h]
  __int64 v40; // [rsp+1D4h] [rbp-ECh]
  __int64 v41; // [rsp+1DCh] [rbp-E4h]
  __int64 v42; // [rsp+1E4h] [rbp-DCh]
  __int64 v43; // [rsp+1ECh] [rbp-D4h]
  __int64 v44; // [rsp+1F4h] [rbp-CCh]
  __int64 v45; // [rsp+1FCh] [rbp-C4h]
  __int64 v46; // [rsp+204h] [rbp-BCh]
  __int64 v47; // [rsp+20Ch] [rbp-B4h]
  __int64 v48; // [rsp+214h] [rbp-ACh]
  __int64 v49; // [rsp+21Ch] [rbp-A4h]
  __int64 v50; // [rsp+224h] [rbp-9Ch]
  __int64 v51; // [rsp+22Ch] [rbp-94h]
  __int64 v52; // [rsp+234h] [rbp-8Ch]
  __int64 v53; // [rsp+23Ch] [rbp-84h]
  __int64 v54; // [rsp+244h] [rbp-7Ch]
  __int64 v55; // [rsp+24Ch] [rbp-74h]
  __int64 v56; // [rsp+254h] [rbp-6Ch]
  __int64 v57; // [rsp+25Ch] [rbp-64h]
  __int64 v58; // [rsp+264h] [rbp-5Ch]
  __int64 v59; // [rsp+26Ch] [rbp-54h]
  __int64 v60; // [rsp+274h] [rbp-4Ch]
  __int64 v61; // [rsp+27Ch] [rbp-44h]
  __int64 v62; // [rsp+284h] [rbp-3Ch]
  __int64 v63; // [rsp+28Ch] [rbp-34h]
  __int64 v64; // [rsp+294h] [rbp-2Ch]
  unsigned __int64 v65; // [rsp+2A8h] [rbp-18h]

  v65 = __readfsqword(0x28u);
  memset(&s, 0, 0x24CuLL);
  v31 = 0LL;
  v30 = 0;
  while ( v31 < a3 )
  {
    v29 = 0;
    if ( (unsigned int)decode_number(a2, a3, &v31, &v29) )
    {
      cs_push((__int64)&s, v29);
    }
    else
    {
      v6 = v31++;
      v28 = *(_BYTE *)(a2 + v6);
      if ( v28 != 12 )
      {
        v8 = v28 - 4;
        if ( v8 <= 0x12 )
          __asm { jmp     rax }
        die("unsupported charstring operator");
      }
      if ( v31 >= a3 )
        die("truncated escaped charstring operator");
      v7 = v31++;
      apply_escaped_char_operator((__int64)&s, a1, *(unsigned __int8 *)(a2 + v7));
    }
  }
  if ( !v30 )
    die("charstring missing endchar");
  v9 = v34;
  *a6 = v33;
  a6[1] = v9;
  v10 = v36;
  a6[2] = v35;
  a6[3] = v10;
  v11 = v38;
  a6[4] = v37;
  a6[5] = v11;
  v12 = v40;
  a6[6] = v39;
  a6[7] = v12;
  v13 = v42;
  a6[8] = v41;
  a6[9] = v13;
  v14 = v44;
  a6[10] = v43;
  a6[11] = v14;
  v15 = v46;
  a6[12] = v45;
  a6[13] = v15;
  v16 = v48;
  a6[14] = v47;
  a6[15] = v16;
  v17 = v50;
  a6[16] = v49;
  a6[17] = v17;
  v18 = v52;
  a6[18] = v51;
  a6[19] = v18;
  v19 = v54;
  a6[20] = v53;
  a6[21] = v19;
  v20 = v56;
  a6[22] = v55;
  a6[23] = v20;
  v21 = v58;
  a6[24] = v57;
  a6[25] = v21;
  v22 = v60;
  a6[26] = v59;
  a6[27] = v22;
  v23 = v62;
  a6[28] = v61;
  a6[29] = v23;
  v24 = v64;
  a6[30] = v63;
  a6[31] = v24;
  return v65 - __readfsqword(0x28u);
}


// --- Function: glyph_index_for_char ---
__int64 __fastcall glyph_index_for_char(__int64 a1, char a2)
{
  unsigned __int16 i; // [rsp+1Ah] [rbp-2h]

  for ( i = 0; i < *(_WORD *)(a1 + 10); ++i )
  {
    if ( a2 == *(_BYTE *)(4LL * i + *(_QWORD *)(a1 + 16)) )
      return *(unsigned __int16 *)(4LL * i + *(_QWORD *)(a1 + 16) + 2);
  }
  return *(unsigned __int16 *)(a1 + 8);
}


// --- Function: render_text ---
unsigned __int64 __fastcall render_text(__int64 a1, unsigned int *a2)
{
  char v2; // al
  signed int k; // [rsp+18h] [rbp-148h]
  signed int n; // [rsp+1Ch] [rbp-144h]
  int ii; // [rsp+20h] [rbp-140h]
  unsigned __int16 v7; // [rsp+24h] [rbp-13Ch]
  __int64 v8; // [rsp+28h] [rbp-138h] BYREF
  unsigned __int64 v9; // [rsp+30h] [rbp-130h] BYREF
  unsigned __int64 i; // [rsp+38h] [rbp-128h]
  unsigned __int64 j; // [rsp+40h] [rbp-120h]
  unsigned __int64 m; // [rsp+48h] [rbp-118h]
  _QWORD s[33]; // [rsp+50h] [rbp-110h] BYREF
  unsigned __int64 v14; // [rsp+158h] [rbp-8h]
  __int64 savedregs; // [rsp+160h] [rbp+0h] BYREF

  v14 = __readfsqword(0x28u);
  for ( i = 0LL; i < *((_QWORD *)a2 + 9); i = j + 1 )
  {
    for ( j = i; j < *((_QWORD *)a2 + 9) && *(_BYTE *)(*((_QWORD *)a2 + 8) + j) != 10; ++j )
      ;
    for ( k = 0; k < (int)a2[1]; ++k )
    {
      for ( m = i; m < j; ++m )
      {
        v7 = glyph_index_for_char((__int64)a2, *(_BYTE *)(*((_QWORD *)a2 + 8) + m));
        v8 = 0LL;
        v9 = 0LL;
        memset(s, 0, 0x100uLL);
        index_object((__int64)(a2 + 6), v7, &v8, &v9);
        interpret_charstring(a1, v8, v9, *a2, a2[1], s);
        machine_step();
        for ( n = 0; n < (int)*a2; ++n )
        {
          if ( *((_BYTE *)&savedregs + 16 * k + n - 272) )
            v2 = 35;
          else
            v2 = 32;
          putchar(v2);
        }
        for ( ii = 0; ii <= 0; ++ii )
          putchar(32);
      }
      putchar(10);
    }
  }
  return v14 - __readfsqword(0x28u);
}


// --- Function: parse_document ---
_QWORD *__fastcall parse_document(_QWORD *a1, unsigned __int8 *a2, unsigned __int64 a3)
{
  unsigned __int64 v3; // rax
  char *v4; // rbx
  _QWORD *v5; // rax
  __int64 v6; // rbx
  __int64 v7; // rbx
  __int64 v8; // rbx
  __int64 v9; // rbx
  __int64 v10; // rbx
  __int64 v12[7]; // [rsp+0h] [rbp-D0h] BYREF
  unsigned __int64 v13; // [rsp+38h] [rbp-98h]
  unsigned __int8 *v14; // [rsp+40h] [rbp-90h]
  _QWORD *v15; // [rsp+48h] [rbp-88h]
  unsigned __int16 i; // [rsp+54h] [rbp-7Ch]
  unsigned __int16 j; // [rsp+56h] [rbp-7Ah]
  unsigned __int64 v18; // [rsp+58h] [rbp-78h] BYREF
  __int64 s; // [rsp+60h] [rbp-70h] BYREF
  __int64 v20; // [rsp+68h] [rbp-68h]
  _BYTE *v21; // [rsp+70h] [rbp-60h]
  __int64 v22; // [rsp+78h] [rbp-58h]
  __int64 v23; // [rsp+80h] [rbp-50h]
  __int64 v24; // [rsp+88h] [rbp-48h]
  __int64 v25; // [rsp+90h] [rbp-40h]
  __int64 v26; // [rsp+98h] [rbp-38h]
  unsigned __int8 *v27; // [rsp+A0h] [rbp-30h]
  __int64 v28; // [rsp+A8h] [rbp-28h]
  unsigned __int64 v29; // [rsp+B8h] [rbp-18h]

  v15 = a1;
  v14 = a2;
  v13 = a3;
  v29 = __readfsqword(0x28u);
  if ( a3 <= 0xB )
    die("document too small");
  memset(&s, 0, 0x50uLL);
  LODWORD(s) = (unsigned __int16)be16(v14);
  HIDWORD(s) = (unsigned __int16)be16(v14 + 2);
  LOWORD(v20) = be16(v14 + 4);
  WORD1(v20) = be16(v14 + 6);
  v28 = (unsigned int)be32((unsigned int *)v14 + 2);
  v18 = 12LL;
  if ( (int)s <= 0 || (int)s > 16 || SHIDWORD(s) <= 0 || SHIDWORD(s) > 16 )
    die("invalid glyph cell size");
  if ( WORD1(v20) > 0x100u )
    die("too many encoding entries");
  if ( v13 < 3LL * WORD1(v20) + v18 )
    die("truncated encoding table");
  v21 = calloc(WORD1(v20), 4uLL);
  if ( WORD1(v20) && !v21 )
    die("out of memory");
  for ( i = 0; i < WORD1(v20); ++i )
  {
    v3 = v18++;
    v21[4 * i] = v14[v3];
    v4 = &v21[4 * i];
    *((_WORD *)v4 + 1) = be16(&v14[v18]);
    v18 += 2LL;
  }
  parse_index(v12, (__int64)v14, v13, &v18);
  v22 = v12[0];
  v23 = v12[1];
  v24 = v12[2];
  v25 = v12[3];
  v26 = v12[4];
  if ( !LOWORD(v12[0]) )
    die("empty CharStrings INDEX");
  if ( (unsigned __int16)v20 >= (unsigned __int16)v22 )
    die("fallback glyph out of range");
  for ( j = 0; j < WORD1(v20); ++j )
  {
    if ( *(_WORD *)&v21[4 * j + 2] >= (unsigned __int16)v22 )
      die("encoding glyph index out of range");
  }
  if ( v13 != v28 + v18 )
    die("invalid text length");
  v27 = &v14[v18];
  v5 = v15;
  v6 = v20;
  *v15 = s;
  v5[1] = v6;
  v7 = v22;
  v5[2] = v21;
  v5[3] = v7;
  v8 = v24;
  v5[4] = v23;
  v5[5] = v8;
  v9 = v26;
  v5[6] = v25;
  v5[7] = v9;
  v10 = v28;
  v5[8] = v27;
  v5[9] = v10;
  return v15;
}


// --- Function: free_document ---
void *__fastcall free_document(void **a1)
{
  free(a1[2]);
  free_index(a1 + 3);
  return memset(a1, 0, 0x50uLL);
}


// --- Function: main ---
int __cdecl main(int argc, const char **argv, const char **envp)
{
  unsigned __int64 v4; // [rsp+10h] [rbp-70h] BYREF
  void *ptr; // [rsp+18h] [rbp-68h]
  void *v6; // [rsp+20h] [rbp-60h] BYREF
  unsigned __int16 v7; // [rsp+2Ah] [rbp-56h]
  unsigned __int16 v8; // [rsp+38h] [rbp-48h]
  unsigned __int64 v9; // [rsp+78h] [rbp-8h]

  v9 = __readfsqword(0x28u);
  setbuf(_bss_start, 0LL);
  setbuf(stderr, 0LL);
  if ( argc <= 2 )
  {
    v4 = 0LL;
    ptr = 0LL;
    if ( argc == 2 )
    {
      ptr = read_file(argv[1], &v4);
    }
    else
    {
      set_binary_stream();
      ptr = read_stream((FILE *)stdin, "stdin", &v4);
    }
    puts("[+] loading document");
    parse_document(&v6, (unsigned __int8 *)ptr, v4);
    fwrite("[+] glyph cell: ", 1uLL, 0x10uLL, _bss_start);
    write_u32((unsigned int)v6);
    putchar(120);
    write_u32(HIDWORD(v6));
    putchar(10);
    fwrite("[+] encoding entries: ", 1uLL, 0x16uLL, _bss_start);
    write_u32(v7);
    putchar(10);
    fwrite("[+] charstrings: ", 1uLL, 0x11uLL, _bss_start);
    write_u32(v8);
    putchar(10);
    putchar(10);
    memset(g_runtime, 0, 0x128uLL);
    machine_init();
    registry_init(g_runtime);
    render_text((__int64)g_runtime, (unsigned int *)&v6);
    free_document(&v6);
    free(ptr);
    return 0;
  }
  else
  {
    fwrite("usage: preview [document.mdoc]\n", 1uLL, 0x1FuLL, stderr);
    return 1;
  }
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


