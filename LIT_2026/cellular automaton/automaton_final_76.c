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
  return qword_403FF8();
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


// --- Function: .fread ---
// attributes: thunk
size_t fread(void *ptr, size_t size, size_t n, FILE *stream)
{
  return fread(ptr, size, n, stream);
}


// --- Function: .printf ---
// attributes: thunk
int printf(const char *format, ...)
{
  return printf(format);
}


// --- Function: .memset ---
// attributes: thunk
void *memset(void *s, int c, size_t n)
{
  return memset(s, c, n);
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
void *deregister_tm_clones()
{
  return &edata;
}


// --- Function: register_tm_clones ---
__int64 register_tm_clones()
{
  return 0LL;
}


// --- Function: __do_global_dtors_aux ---
void *_do_global_dtors_aux()
{
  void *result; // rax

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


// --- Function: main ---
int __cdecl main(int argc, const char **argv, const char **envp)
{
  int v4[208]; // [rsp+0h] [rbp-6B0h] BYREF
  int v5[208]; // [rsp+340h] [rbp-370h] BYREF
  char ptr[28]; // [rsp+680h] [rbp-30h] BYREF
  int n; // [rsp+69Ch] [rbp-14h]
  int m; // [rsp+6A0h] [rbp-10h]
  int k; // [rsp+6A4h] [rbp-Ch]
  int j; // [rsp+6A8h] [rbp-8h]
  int i; // [rsp+6ACh] [rbp-4h]

  if ( fread(ptr, 1uLL, 0x1AuLL, _bss_start) != 26 )
    return 1;
  for ( i = 0; i <= 207; ++i )
    v5[i] = ((int)(unsigned __int8)ptr[i / 8] >> (7 - i % 8)) & 1;
  for ( j = 0; j <= 31; ++j )
  {
    for ( k = 0; k <= 207; ++k )
      v4[k] = v5[(k + 1) % 208] ^ v5[(k + 207) % 208];
    qmemcpy(v5, v4, sizeof(v5));
  }
  memset(ptr, 0, 0x1AuLL);
  for ( m = 0; m <= 207; ++m )
    ptr[m / 8] |= LOBYTE(v5[m]) << (7 - m % 8);
  for ( n = 0; n <= 25; ++n )
    printf("%02x", (unsigned __int8)ptr[n]);
  return 0;
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


