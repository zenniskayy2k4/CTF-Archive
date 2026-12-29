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


// --- Function: .write ---
// attributes: thunk
ssize_t write(int fd, const void *buf, size_t n)
{
  return write(fd, buf, n);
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


// --- Function: .read ---
// attributes: thunk
ssize_t read(int fd, void *buf, size_t nbytes)
{
  return read(fd, buf, nbytes);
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


// --- Function: .setvbuf ---
// attributes: thunk
int setvbuf(FILE *stream, char *buf, int modes, size_t n)
{
  return setvbuf(stream, buf, modes, n);
}


// --- Function: .__isoc99_scanf ---
// attributes: thunk
__int64 __isoc99_scanf()
{
  return _isoc99_scanf();
}


// --- Function: .exit ---
// attributes: thunk
void __noreturn exit(int status)
{
  exit(status);
}


// --- Function: __cxa_finalize ---
// attributes: thunk
int __fastcall _cxa_finalize(void *a1)
{
  return __cxa_finalize(a1);
}


// --- Function: main ---
int __cdecl main(int argc, const char **argv, const char **envp)
{
  setvbuf(stdin, 0LL, 2, 0LL);
  setvbuf(stdout, 0LL, 2, 0LL);
  setvbuf(stderr, 0LL, 2, 0LL);
  while ( 1 )
  {
    menu();
    switch ( get_long() )
    {
      case 1LL:
        write_file();
        break;
      case 2LL:
        read_file();
        break;
      case 3LL:
        mkdir_op();
        break;
      case 4LL:
        cd_op();
        break;
      case 5LL:
        ls_dirs();
        break;
      case 6LL:
        puts("bye");
        return 0;
      default:
        puts("?");
        break;
    }
  }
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
void *deregister_tm_clones()
{
  return &_TMC_END__;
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
    if ( &__cxa_finalize )
      _cxa_finalize(_dso_handle);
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


// --- Function: xor_chksum ---
__int64 __fastcall xor_chksum(__int64 a1, __int64 a2)
{
  unsigned int v2; // er8
  __int64 v3; // rax
  char v4; // cl
  int v5; // edx

  v2 = 0;
  v3 = 0LL;
  if ( a2 )
  {
    do
    {
      v4 = v3;
      v5 = *(unsigned __int8 *)(a1 + v3++);
      v2 ^= v5 << (8 * (v4 & 3));
    }
    while ( a2 != v3 );
  }
  return v2;
}


// --- Function: here ---
__int64 here()
{
  __int64 result; // rax

  if ( cwd < 0 || (result = qword_4060[cwd]) == 0 )
  {
    puts("no dir (use cd)");
    return 0LL;
  }
  return result;
}


// --- Function: menu ---
int menu()
{
  puts("");
  puts("1. write   (write file)");
  puts("2. read    (read file, removes)");
  puts("3. mkdir   (create dir)");
  puts("4. cd      (switch dir)");
  puts("5. ls      (list dirs)");
  puts("6. exit");
  return printf("$ ");
}


// --- Function: ls_dirs ---
unsigned __int64 ls_dirs()
{
  __int64 v0; // rbx
  __int64 v1; // rdx
  const char *v2; // rcx
  unsigned __int64 v4; // [rsp+8h] [rbp-30h]

  v0 = 0LL;
  v4 = __readfsqword(0x28u);
  do
  {
    v1 = qword_4060[v0];
    if ( v1 )
    {
      v2 = "  *";
      if ( cwd != (_DWORD)v0 )
        v2 = "";
      printf("d  [%d] %s%s\n", (unsigned int)v0, v1, v2);
    }
    ++v0;
  }
  while ( v0 != 8 );
  return v4 - __readfsqword(0x28u);
}


// --- Function: die ---
void __fastcall __noreturn die(const char *a1)
{
  puts(a1);
  exit(0);
}


// --- Function: get_long ---
__int64 get_long()
{
  __int64 v1; // [rsp+0h] [rbp-18h]

  if ( (unsigned int)__isoc99_scanf() != 1 )
    die("bye");
  return v1;
}


// --- Function: cd_op ---
int cd_op()
{
  unsigned int v0; // eax
  __int64 v1; // rax
  unsigned __int64 v3; // [rsp+8h] [rbp-10h]

  v3 = __readfsqword(0x28u);
  printf("dir slot: ");
  v0 = get_long();
  if ( v0 <= 7 && qword_4060[v0] )
  {
    cwd = v0;
    return v3 - __readfsqword(0x28u);
  }
  else
  {
    LODWORD(v1) = puts("nope");
  }
  return v1;
}


// --- Function: readn ---
unsigned __int64 __fastcall readn(__int64 a1, unsigned __int64 a2)
{
  unsigned __int64 i; // rbx
  ssize_t v3; // rax
  unsigned __int64 v5; // [rsp+8h] [rbp-20h]

  v5 = __readfsqword(0x28u);
  if ( a2 )
  {
    for ( i = 0LL; i < a2; i += v3 )
    {
      v3 = read(0, (void *)(a1 + i), a2 - i);
      if ( v3 <= 0 )
        die("read");
    }
  }
  return v5 - __readfsqword(0x28u);
}


// --- Function: write_file ---
int write_file()
{
  __int64 v0; // rax
  __int64 v1; // rbx
  unsigned int v2; // ebp
  __int64 v3; // r14
  unsigned __int64 v4; // rax
  unsigned __int64 v5; // r15
  unsigned __int64 v6; // r12
  _QWORD *v7; // rax
  _QWORD *v8; // r13
  __int64 v9; // rbp
  _QWORD *v10; // rbx
  unsigned __int64 v11; // rbp
  _QWORD *v12; // r14
  _QWORD *v13; // rax
  __int64 v14; // rax
  unsigned __int64 v16; // [rsp+8h] [rbp-40h]

  v16 = __readfsqword(0x28u);
  v0 = here();
  if ( v0 )
  {
    v1 = v0;
    printf("file idx: ");
    v2 = get_long();
    if ( v2 > 0xF )
    {
      LODWORD(v14) = puts("bad idx");
      return v14;
    }
    v3 = 4096LL;
    printf("size: ");
    v4 = get_long();
    v5 = v4;
    if ( v4 <= 0x1000 )
      v3 = v4;
    v6 = v4 - v3;
    v7 = malloc(v3 + 24);
    v8 = v7;
    if ( !v7 )
      goto LABEL_18;
    *(_QWORD *)(v1 + 8LL * (int)v2 + 16) = v7;
    v9 = (__int64)(v7 + 3);
    *(_DWORD *)v7 = 420;
    v7[1] = v5;
    v7[2] = 0LL;
    readn((__int64)(v7 + 3), v3);
    *((_DWORD *)v8 + 1) = xor_chksum(v9, v3);
    if ( v6 )
    {
      v10 = 0LL;
      while ( 1 )
      {
        v11 = 4096LL;
        v12 = v10;
        if ( v6 <= 0x1000 )
          v11 = v6;
        v6 -= v11;
        v13 = malloc(v11 + 8);
        v10 = v13;
        if ( !v13 )
          break;
        if ( v12 )
          *v12 = v13;
        else
          v8[2] = v13;
        readn((__int64)(v13 + 1), v11);
        if ( !v6 )
          return v16 - __readfsqword(0x28u);
      }
LABEL_18:
      LODWORD(v14) = puts("enomem");
      return v14;
    }
  }
  return v16 - __readfsqword(0x28u);
}


// --- Function: writen ---
unsigned __int64 __fastcall writen(__int64 a1, unsigned __int64 a2)
{
  unsigned __int64 i; // rbx
  ssize_t v3; // rax
  unsigned __int64 v5; // [rsp+8h] [rbp-20h]

  v5 = __readfsqword(0x28u);
  if ( a2 )
  {
    for ( i = 0LL; i < a2; i += v3 )
    {
      v3 = write(1, (const void *)(a1 + i), a2 - i);
      if ( v3 <= 0 )
        die("write");
    }
  }
  return v5 - __readfsqword(0x28u);
}


// --- Function: read_file ---
int read_file()
{
  __int64 v0; // rax
  __int64 v1; // rbx
  unsigned int v2; // eax
  unsigned int *v3; // r12
  unsigned __int64 v4; // rbx
  unsigned __int64 v5; // rsi
  unsigned __int64 v6; // rbx
  _QWORD *v7; // rbp
  unsigned __int64 v8; // rsi
  void *v9; // rdi
  __int64 v10; // rax
  unsigned __int64 v12; // [rsp+8h] [rbp-20h]

  v12 = __readfsqword(0x28u);
  v0 = here();
  if ( v0 )
  {
    v1 = v0;
    printf("file idx: ");
    v2 = get_long();
    if ( v2 > 0xF )
    {
      LODWORD(v10) = puts("bad idx");
    }
    else
    {
      v3 = *(unsigned int **)(v1 + 8LL * (int)v2 + 16);
      if ( v3 )
      {
        printf("mode    : %o\n", *v3);
        printf("chksum  : %08x\n", v3[1]);
        printf("size    : %zu\n", *((_QWORD *)v3 + 1));
        printf("data    : ");
        v4 = *((_QWORD *)v3 + 1);
        v5 = 4096LL;
        if ( v4 <= 0x1000 )
          v5 = *((_QWORD *)v3 + 1);
        v6 = v4 - v5;
        writen((__int64)(v3 + 6), v5);
        v7 = (_QWORD *)*((_QWORD *)v3 + 2);
        free(v3);
        while ( v6 )
        {
          if ( !v7 )
            break;
          v8 = 4096LL;
          if ( v6 <= 0x1000 )
            v8 = v6;
          v6 -= v8;
          writen((__int64)(v7 + 1), v8);
          v9 = v7;
          v7 = (_QWORD *)*v7;
          free(v9);
        }
        LODWORD(v10) = putchar(10);
      }
      else
      {
        LODWORD(v10) = puts("enoent");
      }
    }
  }
  else
  {
    return v12 - __readfsqword(0x28u);
  }
  return v10;
}


// --- Function: mkdir_op ---
int mkdir_op()
{
  unsigned int v0; // eax
  __int64 v1; // rbx
  __int64 v2; // rax
  _BYTE *v3; // rbp
  unsigned __int64 v5; // [rsp+8h] [rbp-20h]

  v5 = __readfsqword(0x28u);
  printf("dir slot: ");
  v0 = get_long();
  if ( v0 > 7 )
  {
    LODWORD(v2) = puts("bad slot");
  }
  else
  {
    v1 = (int)v0;
    if ( qword_4060[v0] )
    {
      LODWORD(v2) = puts("taken");
    }
    else
    {
      v3 = calloc(1uLL, 0x90uLL);
      if ( v3 )
      {
        printf("name: ");
        if ( (unsigned int)__isoc99_scanf() != 1 )
        {
          free(v3);
          die("bye");
        }
        v3[15] = 0;
        qword_4060[v1] = v3;
        return v5 - __readfsqword(0x28u);
      }
      else
      {
        LODWORD(v2) = puts("enomem");
      }
    }
  }
  return v2;
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


