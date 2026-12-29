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


// --- Function: .puts ---
// attributes: thunk
int puts(const char *s)
{
  return puts(s);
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


// --- Function: .open ---
// attributes: thunk
int open(const char *file, int oflag, ...)
{
  return open(file, oflag);
}


// --- Function: .exit ---
// attributes: thunk
void __noreturn exit(int status)
{
  exit(status);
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


// --- Function: main ---
int __cdecl main(int argc, const char **argv, const char **envp)
{
  char format[64]; // [rsp+0h] [rbp-90h] BYREF
  char buf[76]; // [rsp+40h] [rbp-50h] BYREF
  int fd; // [rsp+8Ch] [rbp-4h]

  setbuf(stdin, 0LL);
  setbuf(_bss_start, 0LL);
  fd = open("flag.txt", 0);
  if ( fd == -1 )
  {
    puts("Error opening file");
    exit(1);
  }
  buf[read(fd, buf, 0x40uLL) - 1] = 0;
  format[read(0, format, 0x40uLL) - 1] = 0;
  printf(format);
  puts("\nNothing happened");
  return 0;
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


