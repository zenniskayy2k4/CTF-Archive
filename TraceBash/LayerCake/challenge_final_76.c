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


// --- Function: .puts ---
// attributes: thunk
int puts(const char *s)
{
  return puts(s);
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


// --- Function: .srand ---
// attributes: thunk
void srand(unsigned int seed)
{
  srand(seed);
}


// --- Function: .memcpy ---
// attributes: thunk
void *memcpy(void *dest, const void *src, size_t n)
{
  return memcpy(dest, src, n);
}


// --- Function: .time ---
// attributes: thunk
time_t time(time_t *timer)
{
  return time(timer);
}


// --- Function: .atoi ---
// attributes: thunk
int atoi(const char *nptr)
{
  return atoi(nptr);
}


// --- Function: .rand ---
// attributes: thunk
int rand(void)
{
  return rand();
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
  _libc_start_main(main, v4, &retaddr, 0LL, 0LL, a3, &v5);
  __halt();
}


// --- Function: sub_10E0 ---
int (__fastcall **sub_10E0())(int (__fastcall *main)(int, char **, char **), int argc, char **ubp_av, void (*init)(void), void (*fini)(void), void (*rtld_fini)(void), void *stack_end)
{
  return &_libc_start_main;
}


// --- Function: sub_1110 ---
__int64 sub_1110()
{
  return 0LL;
}


// --- Function: sub_1150 ---
int (__fastcall **sub_1150())(int (__fastcall *main)(int, char **, char **), int argc, char **ubp_av, void (*init)(void), void (*fini)(void), void (*rtld_fini)(void), void *stack_end)
{
  int (__fastcall **result)(int (__fastcall *)(int, char **, char **), int, char **, void (*)(void), void (*)(void), void (*)(void), void *); // rax

  if ( !byte_406A )
  {
    if ( &_cxa_finalize )
      _cxa_finalize(off_4048);
    result = sub_10E0();
    byte_406A = 1;
  }
  return result;
}


// --- Function: sub_11A0 ---
// attributes: thunk
__int64 sub_11A0()
{
  return sub_1110();
}


// --- Function: sub_11A9 ---
__int64 __fastcall sub_11A9(__int64 a1, int a2, char a3)
{
  __int64 result; // rax
  unsigned int i; // [rsp+1Ah] [rbp-4h]

  for ( i = 0; ; ++i )
  {
    result = i;
    if ( (int)i >= a2 )
      break;
    *(_BYTE *)((int)i + a1) ^= a3;
  }
  return result;
}


// --- Function: sub_11F2 ---
__int64 __fastcall sub_11F2(__int64 a1, int a2, int a3)
{
  __int64 result; // rax
  unsigned int i; // [rsp+18h] [rbp-8h]
  unsigned int j; // [rsp+1Ch] [rbp-4h]

  if ( a3 )
  {
    for ( i = 0; ; ++i )
    {
      result = i;
      if ( (int)i >= a2 )
        break;
      *(_BYTE *)((int)i + a1) = (*(_BYTE *)((int)i + a1) >> 5) | (8 * *(_BYTE *)((int)i + a1));
    }
  }
  else
  {
    for ( j = 0; ; ++j )
    {
      result = j;
      if ( (int)j >= a2 )
        break;
      *(_BYTE *)((int)j + a1) = (32 * *(_BYTE *)((int)j + a1)) | (*(_BYTE *)((int)j + a1) >> 3);
    }
  }
  return result;
}


// --- Function: sub_12AD ---
__int64 __fastcall sub_12AD(__int64 a1, int a2)
{
  __int64 result; // rax
  unsigned int i; // [rsp+18h] [rbp-4h]

  for ( i = 0; ; ++i )
  {
    result = i;
    if ( (int)i >= a2 )
      break;
    *(_BYTE *)((int)i + a1) ^= 7 * i + 11;
  }
  return result;
}


// --- Function: sub_1303 ---
__int64 __fastcall sub_1303(__int64 a1, int a2, char a3)
{
  __int64 result; // rax
  unsigned int i; // [rsp+1Ah] [rbp-4h]

  for ( i = 0; ; ++i )
  {
    result = i;
    if ( (int)i >= a2 )
      break;
    *(_BYTE *)((int)i + a1) ^= a3;
  }
  return result;
}


// --- Function: main ---
__int64 __fastcall main(int a1, char **a2, char **a3)
{
  unsigned int v4; // eax
  char v5; // [rsp+17h] [rbp-59h]
  int v6; // [rsp+18h] [rbp-58h]
  char dest[72]; // [rsp+20h] [rbp-50h] BYREF
  unsigned __int64 v8; // [rsp+68h] [rbp-8h]

  v8 = __readfsqword(0x28u);
  if ( a1 == 2 )
  {
    v6 = atoi(a2[1]);
    if ( v6 >= 0 && v6 <= 255 )
    {
      memcpy(dest, &unk_4050, 0x1AuLL);
      v4 = time(0LL);
      srand(v4);
      v5 = rand() % 100;
      sub_1303((__int64)dest, 26, v5);
      sub_12AD((__int64)dest, 26);
      sub_11F2((__int64)dest, 26, 1);
      sub_11A9((__int64)dest, 26, v6);
      dest[26] = 0;
      puts(dest);
      return 0LL;
    }
    else
    {
      puts("Key must be 0-255");
      return 1LL;
    }
  }
  else
  {
    printf("Usage: %s <key 0-255>\n", *a2);
    return 1LL;
  }
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


