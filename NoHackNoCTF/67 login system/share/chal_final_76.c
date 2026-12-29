// --- Function: .init_proc ---
__int64 (*init_proc())(void)
{
  __int64 (*result)(void); // rax

  result = off_3FE8;
  if ( off_3FE8 )
    return (__int64 (*)(void))off_3FE8();
  return result;
}


// --- Function: .free ---
// attributes: thunk
void free(void *ptr)
{
  off_3F58(ptr);
}


// --- Function: .puts ---
// attributes: thunk
int puts(const char *s)
{
  return off_3F60(s);
}


// --- Function: .write ---
// attributes: thunk
ssize_t write(int fd, const void *buf, size_t n)
{
  return off_3F68(fd, buf, n);
}


// --- Function: .fclose ---
// attributes: thunk
int fclose(FILE *stream)
{
  return off_3F70(stream);
}


// --- Function: .__stack_chk_fail ---
// attributes: thunk
void __noreturn __stack_chk_fail()
{
  off_3F78();
}


// --- Function: .printf ---
// attributes: thunk
int printf(const char *format, ...)
{
  return off_3F80(format);
}


// --- Function: .read ---
// attributes: thunk
ssize_t read(int fd, void *buf, size_t nbytes)
{
  return off_3F88(fd, buf, nbytes);
}


// --- Function: .__isoc23_scanf ---
// attributes: thunk
__int64 __isoc23_scanf()
{
  return off_3F90();
}


// --- Function: .putc ---
// attributes: thunk
int putc(int c, FILE *stream)
{
  return off_3F98(c, stream);
}


// --- Function: .malloc ---
// attributes: thunk
void *malloc(size_t size)
{
  return off_3FA0(size);
}


// --- Function: .fflush ---
// attributes: thunk
int fflush(FILE *stream)
{
  return off_3FA8(stream);
}


// --- Function: .setvbuf ---
// attributes: thunk
int setvbuf(FILE *stream, char *buf, int modes, size_t n)
{
  return off_3FB0(stream, buf, modes, n);
}


// --- Function: .fopen ---
// attributes: thunk
FILE *fopen(const char *filename, const char *modes)
{
  return off_3FB8(filename, modes);
}


// --- Function: .exit ---
// attributes: thunk
void __noreturn exit(int status)
{
  off_3FC0(status);
}


// --- Function: .fwrite ---
// attributes: thunk
size_t fwrite(const void *ptr, size_t size, size_t n, FILE *s)
{
  return off_3FC8(ptr, size, n, s);
}


// --- Function: .getc ---
// attributes: thunk
int getc(FILE *stream)
{
  return off_3FD0(stream);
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
  ((void (__fastcall *)(void (__fastcall __noreturn *)(__int64, char **, char **), __int64, void **, _QWORD, _QWORD, __int64, __int64 *))off_3FD8)(
    main,
    v4,
    &retaddr,
    0LL,
    0LL,
    a3,
    &v5);
  __halt();
}


// --- Function: sub_1160 ---
void *sub_1160()
{
  return &unk_4010;
}


// --- Function: sub_1190 ---
__int64 sub_1190()
{
  return 0LL;
}


// --- Function: sub_11D0 ---
void *sub_11D0()
{
  void *result; // rax

  if ( !byte_4048 )
  {
    if ( off_3FF8 )
      off_3FF8(off_4008);
    result = sub_1160();
    byte_4048 = 1;
  }
  return result;
}


// --- Function: sub_1220 ---
// attributes: thunk
__int64 sub_1220()
{
  return sub_1190();
}


// --- Function: sub_1229 ---
int sub_1229()
{
  setvbuf(stdin, 0LL, 2, 0LL);
  setvbuf(stdout, 0LL, 2, 0LL);
  return setvbuf(stderr, 0LL, 2, 0LL);
}


// --- Function: sub_1283 ---
int sub_1283()
{
  puts("1. register");
  puts("2. show");
  puts("3. login");
  puts("4. update");
  puts("5. delete");
  puts("6. exit");
  return printf("> ");
}


// --- Function: sub_12E5 ---
__int64 sub_12E5()
{
  unsigned int v1; // [rsp+4h] [rbp-14h]

  if ( (unsigned int)__isoc23_scanf() != 1 )
    exit(1);
  getc(stdin);
  return v1;
}


// --- Function: sub_1343 ---
int sub_1343()
{
  __int64 v0; // rbx
  _OWORD *v2; // rbp

  v0 = 0LL;
  while ( qword_4060[v0] )
  {
    if ( ++v0 == 4 )
      return puts("full");
  }
  v2 = malloc(0x48uLL);
  *v2 = 0LL;
  v2[1] = 0LL;
  v2[2] = 0LL;
  v2[3] = 0LL;
  *((_QWORD *)v2 + 8) = 0LL;
  *((_QWORD *)v2 + 8) = fopen("/dev/null", "a");
  printf("username: ");
  read(0, v2, 0x40uLL);
  qword_4060[(int)v0] = v2;
  return printf("registered at slot %d\n", (unsigned int)v0);
}


// --- Function: sub_141F ---
int sub_141F()
{
  unsigned int v0; // eax
  unsigned int v1; // ebx

  printf("slot: ");
  v0 = sub_12E5();
  if ( v0 > 3 )
    return puts("invalid");
  v1 = v0;
  if ( !qword_4060[v0] )
    return puts("invalid");
  printf("username: ");
  printf((const char *)qword_4060[v1]);
  putc(10, stdout);
  return write(1, (const void *)qword_4060[v1], 0x48uLL);
}


// --- Function: sub_14D1 ---
int sub_14D1()
{
  unsigned int v0; // eax
  unsigned int v1; // ebx
  __int64 v2; // rax

  printf("slot: ");
  v0 = sub_12E5();
  if ( v0 > 3 )
    return puts("invalid");
  v1 = v0;
  v2 = qword_4060[v0];
  if ( !v2 )
    return puts("invalid");
  fwrite("login\n", 1uLL, 6uLL, *(FILE **)(v2 + 64));
  fflush(*(FILE **)(qword_4060[v1] + 64LL));
  return puts("welcome!");
}


// --- Function: sub_154E ---
int sub_154E()
{
  unsigned int v0; // eax
  unsigned int v1; // ebx

  printf("slot: ");
  v0 = sub_12E5();
  if ( v0 > 3 )
    return puts("invalid");
  v1 = v0;
  if ( !qword_4060[v0] )
    return puts("invalid");
  printf("new username: ");
  return read(0, (void *)qword_4060[v1], 0x200uLL);
}


// --- Function: sub_15BA ---
void sub_15BA()
{
  unsigned int v0; // eax
  unsigned int v1; // ebx
  __int64 v2; // rax

  printf("slot: ");
  v0 = sub_12E5();
  if ( v0 <= 3 && (v1 = v0, (v2 = qword_4060[v0]) != 0) )
  {
    fclose(*(FILE **)(v2 + 64));
    free((void *)qword_4060[v1]);
    qword_4060[v1] = 0LL;
  }
  else
  {
    puts("invalid");
  }
}


// --- Function: main ---
void __fastcall __noreturn main(__int64 a1, char **a2, char **a3)
{
  sub_1229();
  while ( 1 )
  {
    sub_1283();
    switch ( (unsigned int)sub_12E5() )
    {
      case 1u:
        sub_1343();
        break;
      case 2u:
        sub_141F();
        break;
      case 3u:
        sub_14D1();
        break;
      case 4u:
        sub_154E();
        break;
      case 5u:
        sub_15BA();
        break;
      case 6u:
        exit(0);
      default:
        continue;
    }
  }
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


