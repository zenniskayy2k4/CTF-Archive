// --- Function: sub_1D80 ---
// positive sp value has been detected, the output may be wrong!
__int64 __fastcall sub_1D80()
{
  __int64 v0; // rbp

  perror("malloc");
  *(_DWORD *)(v0 - 4) = 1;
  return *(unsigned int *)(v0 - 4);
}


// --- Function: sub_2010 ---
void **sub_2010()
{
  return &off_4638;
}


// --- Function: sub_2040 ---
__int64 sub_2040()
{
  return 0LL;
}


// --- Function: sub_2080 ---
void **sub_2080()
{
  void **result; // rax

  if ( !byte_4640 )
  {
    if ( &_cxa_finalize )
      __cxa_finalize(off_4638);
    result = sub_2010();
    byte_4640 = 1;
  }
  return result;
}


// --- Function: sub_20C0 ---
// attributes: thunk
__int64 sub_20C0()
{
  return sub_2040();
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


// --- Function: .init_proc ---
__int64 (**init_proc())(void)
{
  __int64 (**result)(void); // rax

  result = &_gmon_start__;
  if ( &_gmon_start__ )
    return (__int64 (**)(void))_gmon_start__();
  return result;
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


// --- Function: sub_22D0 ---
void sub_22D0()
{
  JUMPOUT(0LL);
}


// --- Function: .__cxa_finalize ---
// attributes: thunk
int __fastcall __cxa_finalize(void *a1)
{
  return _cxa_finalize(a1);
}


// --- Function: .setvbuf ---
// attributes: thunk
int setvbuf(FILE *stream, char *buf, int modes, size_t n)
{
  return setvbuf(stream, buf, modes, n);
}


// --- Function: .alarm ---
// attributes: thunk
unsigned int alarm(unsigned int seconds)
{
  return alarm(seconds);
}


// --- Function: .malloc ---
// attributes: thunk
void *malloc(size_t size)
{
  return malloc(size);
}


// --- Function: .perror ---
// attributes: thunk
void perror(const char *s)
{
  perror(s);
}


// --- Function: .memset ---
// attributes: thunk
void *memset(void *s, int c, size_t n)
{
  return memset(s, c, n);
}


// --- Function: .printf ---
// attributes: thunk
int printf(const char *format, ...)
{
  return printf(format);
}


// --- Function: .strcpy ---
// attributes: thunk
char *strcpy(char *dest, const char *src)
{
  return strcpy(dest, src);
}


// --- Function: .puts ---
// attributes: thunk
int puts(const char *s)
{
  return puts(s);
}


// --- Function: .fgets ---
// attributes: thunk
char *fgets(char *s, int n, FILE *stream)
{
  return fgets(s, n, stream);
}


// --- Function: .atoi ---
// attributes: thunk
int atoi(const char *nptr)
{
  return atoi(nptr);
}


// --- Function: .read ---
// attributes: thunk
ssize_t read(int fd, void *buf, size_t nbytes)
{
  return read(fd, buf, nbytes);
}


// --- Function: .write ---
// attributes: thunk
ssize_t write(int fd, const void *buf, size_t n)
{
  return write(fd, buf, n);
}


