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


// --- Function: sub_1030 ---
void sub_1030()
{
  sub_1020();
}


// --- Function: sub_1040 ---
void sub_1040()
{
  sub_1020();
}


// --- Function: sub_1050 ---
void sub_1050()
{
  sub_1020();
}


// --- Function: sub_1060 ---
void sub_1060()
{
  sub_1020();
}


// --- Function: sub_1070 ---
void sub_1070()
{
  sub_1020();
}


// --- Function: sub_1080 ---
void sub_1080()
{
  sub_1020();
}


// --- Function: sub_1090 ---
void sub_1090()
{
  sub_1020();
}


// --- Function: sub_10A0 ---
void sub_10A0()
{
  sub_1020();
}


// --- Function: sub_10B0 ---
void sub_10B0()
{
  sub_1020();
}


// --- Function: __cxa_finalize ---
// attributes: thunk
int __fastcall _cxa_finalize(void *a1)
{
  return __cxa_finalize(a1);
}


// --- Function: .strncpy ---
// attributes: thunk
char *strncpy(char *dest, const char *src, size_t n)
{
  return strncpy(dest, src, n);
}


// --- Function: .strncmp ---
// attributes: thunk
int strncmp(const char *s1, const char *s2, size_t n)
{
  return strncmp(s1, s2, n);
}


// --- Function: .puts ---
// attributes: thunk
int puts(const char *s)
{
  return puts(s);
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


// --- Function: .strcspn ---
// attributes: thunk
size_t strcspn(const char *s, const char *reject)
{
  return strcspn(s, reject);
}


// --- Function: .fgets ---
// attributes: thunk
char *fgets(char *s, int n, FILE *stream)
{
  return fgets(s, n, stream);
}


// --- Function: .fflush ---
// attributes: thunk
int fflush(FILE *stream)
{
  return fflush(stream);
}


// --- Function: .__printf_chk ---
// attributes: thunk
__int64 __printf_chk()
{
  return _printf_chk();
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


// --- Function: sub_1190 ---
FILE **sub_1190()
{
  return &_bss_start;
}


// --- Function: sub_11C0 ---
__int64 sub_11C0()
{
  return 0LL;
}


// --- Function: sub_1200 ---
FILE **sub_1200()
{
  FILE **result; // rax

  if ( !byte_4028 )
  {
    if ( &__cxa_finalize )
      _cxa_finalize(_dso_handle);
    result = sub_1190();
    byte_4028 = 1;
  }
  return result;
}


// --- Function: sub_1240 ---
// attributes: thunk
__int64 sub_1240()
{
  return sub_11C0();
}


// --- Function: main ---
int __cdecl main(int argc, const char **argv, const char **envp)
{
  size_t v3; // rbp
  int v4; // ebx
  unsigned int v6; // ebp
  __int64 v7; // r8
  int v8; // er9
  int v9; // ecx
  int v10; // eax
  int v11; // edx
  int v12; // esi
  char v14[7]; // [rsp+2h] [rbp-228h] BYREF
  char v15[249]; // [rsp+9h] [rbp-221h] BYREF
  char v16[264]; // [rsp+102h] [rbp-128h] BYREF
  unsigned __int64 v17; // [rsp+20Ah] [rbp-20h]

  v17 = __readfsqword(0x28u);
  puts("== The Sequence Lock ==");
  puts("An old vault hums with a rhythm only the Fibonacci sequence");
  puts("could love. Feed it the right words and it will click open.\n");
  if ( argc <= 1 )
  {
    __printf_chk();
    fflush(_bss_start);
    if ( !fgets(v14, 256, stdin) )
      return 1;
    v14[strcspn(v14, "\r\n")] = 0;
  }
  else
  {
    strncpy(v14, argv[1], 0xFFuLL);
    v15[248] = 0;
  }
  v3 = strlen(v14);
  if ( v3 > 7 && (v4 = strncmp(v14, "LITCTF{", 7uLL)) == 0 && v14[v3 - 1] == 125 )
  {
    v6 = v3 - 8;
    qmemcpy(v16, v15, v6);
    v16[v6] = 0;
    if ( v6 == 20 )
    {
      v7 = 0LL;
      v8 = -86;
      while ( 1 )
      {
        v11 = 0;
        v10 = 1;
        v12 = 1;
        v9 = 1;
        if ( (int)v7 > 0 )
        {
          do
          {
            v9 = v10;
            v10 += v12;
            ++v11;
            v12 = v9;
          }
          while ( v11 != (_DWORD)v7 );
        }
        LOBYTE(v9) = v16[v7] + v9;
        v8 ^= v9;
        if ( (_BYTE)v8 != byte_2140[v7] )
          break;
        if ( ++v7 == 20 )
        {
          puts("*click* The vault opens.");
          puts("Correct flag!");
          return v4;
        }
      }
    }
    puts("*whirr* Wrong rhythm. The vault stays shut.");
    return 1;
  }
  else
  {
    puts("The vault doesn't even recognize that shape of key.");
    return 1;
  }
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


