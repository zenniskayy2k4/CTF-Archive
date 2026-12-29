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


// --- Function: .seccomp_init ---
// attributes: thunk
__int64 seccomp_init()
{
  return seccomp_init();
}


// --- Function: .__isoc99_fscanf ---
// attributes: thunk
__int64 __isoc99_fscanf()
{
  return _isoc99_fscanf();
}


// --- Function: .seccomp_rule_add ---
// attributes: thunk
__int64 seccomp_rule_add()
{
  return seccomp_rule_add();
}


// --- Function: .puts ---
// attributes: thunk
int puts(const char *s)
{
  return puts(s);
}


// --- Function: .seccomp_load ---
// attributes: thunk
__int64 seccomp_load()
{
  return seccomp_load();
}


// --- Function: .fclose ---
// attributes: thunk
int fclose(FILE *stream)
{
  return fclose(stream);
}


// --- Function: .setbuf ---
// attributes: thunk
void setbuf(FILE *stream, char *buf)
{
  setbuf(stream, buf);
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


// --- Function: .fopen ---
// attributes: thunk
FILE *fopen(const char *filename, const char *modes)
{
  return fopen(filename, modes);
}


// --- Function: __cxa_finalize ---
// attributes: thunk
int __fastcall _cxa_finalize(void *a1)
{
  return __cxa_finalize(a1);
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


// --- Function: vuln ---
__int64 vuln()
{
  __int64 buf[8]; // [rsp+0h] [rbp-40h] BYREF

  memset(buf, 0, sizeof(buf));
  puts(
    "Welcome to the Breaking arena! Gonna start you off with a simple competition. You make a move, and I'll do it right back!");
  printf("Give us your move: ");
  read(0, buf, 0x60uLL);
  printf((const char *)buf);
  puts(&byte_2096);
  return 0LL;
}


// --- Function: main ---
int __cdecl main(int argc, const char **argv, const char **envp)
{
  __int64 v3; // rdx
  FILE *stream; // [rsp+30h] [rbp-10h]
  __int64 v6; // [rsp+38h] [rbp-8h]

  setbuf(_bss_start, 0LL);
  setbuf(stdin, 0LL);
  setbuf(stderr, 0LL);
  v6 = seccomp_init();
  seccomp_rule_add();
  stream = fopen("./filter.txt", "r");
  while ( (unsigned int)__isoc99_fscanf() != -1 )
    seccomp_rule_add();
  fclose(stream);
  seccomp_load();
  vuln(v6, "%i", v3);
  return 0;
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


