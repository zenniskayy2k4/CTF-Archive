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


// --- Function: sub_10C0 ---
void sub_10C0()
{
  sub_1020();
}


// --- Function: sub_10D0 ---
void sub_10D0()
{
  sub_1020();
}


// --- Function: sub_10E0 ---
void sub_10E0()
{
  sub_1020();
}


// --- Function: __cxa_finalize ---
// attributes: thunk
int __fastcall _cxa_finalize(void *a1)
{
  return __cxa_finalize(a1);
}


// --- Function: .free ---
// attributes: thunk
void free(void *ptr)
{
  free(ptr);
}


// --- Function: .puts ---
// attributes: thunk
int puts(const char *s)
{
  return puts(s);
}


// --- Function: .write ---
// attributes: thunk
ssize_t write(int fd, const void *buf, size_t n)
{
  return write(fd, buf, n);
}


// --- Function: .setbuf ---
// attributes: thunk
void setbuf(FILE *stream, char *buf)
{
  setbuf(stream, buf);
}


// --- Function: .system ---
// attributes: thunk
int system(const char *command)
{
  return system(command);
}


// --- Function: .read ---
// attributes: thunk
ssize_t read(int fd, void *buf, size_t nbytes)
{
  return read(fd, buf, nbytes);
}


// --- Function: .fgets ---
// attributes: thunk
char *fgets(char *s, int n, FILE *stream)
{
  return fgets(s, n, stream);
}


// --- Function: .strtol ---
// attributes: thunk
__int64 strtol(const char *nptr, char **endptr, int base)
{
  return strtol(nptr, endptr, base);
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


// --- Function: .__printf_chk ---
// attributes: thunk
__int64 __printf_chk()
{
  return _printf_chk();
}


// --- Function: .exit ---
// attributes: thunk
void __noreturn exit(int status)
{
  exit(status);
}


// --- Function: main ---
void __fastcall main(int a1, char **a2, char **a3)
{
  int v3; // er13
  unsigned __int64 v4; // rax
  unsigned __int64 v5; // rax
  int v6; // ebx
  int v7; // ebx
  size_t v8; // rsi
  void *v9; // rax
  int v10; // eax
  int *v11; // rcx
  char *v12; // rax
  int v13; // [rsp+24h] [rbp-5F4h]
  char s[64]; // [rsp+50h] [rbp-5C8h] BYREF
  __int64 v15[6]; // [rsp+90h] [rbp-588h] BYREF
  __int128 v16; // [rsp+C0h] [rbp-558h]
  __int64 v17; // [rsp+D0h] [rbp-548h]
  char v18[1280]; // [rsp+E0h] [rbp-538h] BYREF

  v3 = 0;
  v16 = 0LL;
  v15[0] = 0LL;
  v15[1] = 273LL;
  v15[4] = (__int64)sub_1B50;
  v15[2] = 0LL;
  v15[5] = ((unsigned __int64)((unsigned int)((unsigned __int64)v15 >> 4) ^ 0x5A17C3D9) << 32) ^ (unsigned __int64)sub_1B50 ^ 0x686F7573655F6564LL;
  memset(v18, 0, sizeof(v18));
  v15[3] = 0LL;
  v17 = 0LL;
  setbuf(stdin, 0LL);
  setbuf(stdout, 0LL);
  setbuf(stderr, 0LL);
  puts("welcome to the velvet table.");
  puts("house policy: all sales final.");
  __printf_chk();
  v13 = 0;
  while ( 1 )
  {
    while ( 1 )
    {
      while ( 1 )
      {
        while ( 1 )
        {
          while ( 1 )
          {
            ++v3;
            puts("");
            puts("1) reserve");
            puts("2) cashout");
            puts("3) update");
            puts("4) inspect");
            puts("5) dealer-note");
            puts("6) payout");
            puts("7) settle-ledger");
            puts("8) leave");
            __printf_chk();
            if ( !fgets(s, 64, stdin) )
              goto LABEL_15;
            v4 = strtol(s, 0LL, 10);
            if ( v4 == 1 )
              break;
            if ( v4 <= 8 )
              __asm { jmp     rax }
LABEL_15:
            puts("unknown choice.");
          }
          __printf_chk();
          if ( fgets(s, 64, stdin) )
          {
            v5 = strtol(s, 0LL, 10);
            if ( v5 <= 0xF )
              break;
          }
          puts("invalid seat.");
        }
        v6 = v5 ^ ((unsigned __int8)((unsigned __int64)v15 >> 4) ^ 0x7E) & 0xF;
        __printf_chk();
        v7 = (v6 + 3) & 0xF;
        v8 = sub_1BA0(1LL, "size: ");
        if ( v8 - 128 <= 0x100 )
          break;
        puts("size rejected.");
      }
      if ( !*((_DWORD *)&unk_50A0 + 6 * v7 + 4) )
        break;
      puts("seat occupied.");
    }
    v9 = malloc(v8);
    *((_QWORD *)&unk_50A0 + 3 * v7) = v9;
    if ( !v9 )
    {
      puts("reservation failed.");
      exit(1);
    }
    v10 = dword_5084;
    v11 = &dword_5084;
    if ( v8 != 256 )
    {
      if ( v8 != 384 )
        goto LABEL_13;
      v10 = dword_5080;
      v11 = &dword_5080;
    }
    if ( v10 )
      *v11 = v10 - 1;
LABEL_13:
    v13 += 2;
    v12 = (char *)&unk_50A0 + 24 * v7;
    *((_QWORD *)v12 + 1) = v8;
    *((_DWORD *)v12 + 4) = 1;
    __printf_chk();
  }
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


// --- Function: sub_1A90 ---
void *sub_1A90()
{
  return &unk_5028;
}


// --- Function: sub_1AC0 ---
__int64 sub_1AC0()
{
  return 0LL;
}


// --- Function: sub_1B00 ---
void *sub_1B00()
{
  void *result; // rax

  if ( !byte_5068 )
  {
    if ( &__cxa_finalize )
      _cxa_finalize(off_5008);
    result = sub_1A90();
    byte_5068 = 1;
  }
  return result;
}


// --- Function: sub_1B40 ---
// attributes: thunk
__int64 sub_1B40()
{
  return sub_1AC0();
}


// --- Function: sub_1B50 ---
int sub_1B50()
{
  return puts("ticket rejected.");
}


// --- Function: sub_1B60 ---
int sub_1B60()
{
  int result; // eax

  puts("yay.");
  result = system("/bin/sh");
  if ( result == -1 )
    return puts("something has gone terribly wrong");
  return result;
}


// --- Function: sub_1BA0 ---
__int64 sub_1BA0()
{
  _BYTE savedregs[72]; // [rsp+0h] [rbp+0h] BYREF

  if ( fgets(savedregs, 64, stdin) )
    return strtol(savedregs, 0LL, 10);
  else
    return -1LL;
}


// --- Function: sub_1BE0 ---
unsigned __int64 __fastcall sub_1BE0(__int64 a1, unsigned __int64 a2)
{
  unsigned __int64 i; // r12
  ssize_t v3; // rax

  if ( !a2 )
    return 0LL;
  for ( i = 0LL; i < a2; i += v3 )
  {
    v3 = read(0, (void *)(a1 + i), a2 - i);
    if ( v3 <= 0 )
      break;
  }
  return i;
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


