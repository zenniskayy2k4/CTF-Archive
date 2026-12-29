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


// --- Function: .fflush ---
// attributes: thunk
int fflush(FILE *stream)
{
  return fflush(stream);
}


// --- Function: .print_file ---
// attributes: thunk
__int64 print_file()
{
  return print_file();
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


// --- Function: force_print_file_plt ---
__int64 force_print_file_plt()
{
  return print_file();
}


// --- Function: vuln ---
int vuln()
{
  int result; // eax
  __int64 buf[8]; // [rsp+0h] [rbp-50h] BYREF
  char v2; // [rsp+47h] [rbp-9h]
  int v3; // [rsp+48h] [rbp-8h]
  int i; // [rsp+4Ch] [rbp-4h]

  memset(buf, 0, sizeof(buf));
  printf("Input: ");
  fflush(_bss_start);
  result = read(0, buf, 0x200uLL);
  v3 = result;
  if ( result > 0 )
  {
    for ( i = 0; i < v3; ++i )
    {
      v2 = *((_BYTE *)buf + i);
      if ( v2 == 120 || v2 == 103 || v2 == 97 || v2 == 46 )
        *((_BYTE *)buf + i) = 0;
    }
    return printf("You entered: %s\n", (const char *)buf);
  }
  return result;
}


// --- Function: main ---
int __cdecl main(int argc, const char **argv, const char **envp)
{
  vuln();
  return 0;
}


// --- Function: gadget_pop_r12_r13_r14_r15_ret ---
// positive sp value has been detected, the output may be wrong!
void gadget_pop_r12_r13_r14_r15_ret()
{
  ;
}


// --- Function: gadget_pop_r14_r15_ret ---
// positive sp value has been detected, the output may be wrong!
void gadget_pop_r14_r15_ret()
{
  ;
}


// --- Function: gadget_mov_r13_r12_ret ---
void __fastcall gadget_mov_r13_r12_ret()
{
  __int64 v0; // r12
  _QWORD *v1; // r13

  *v1 = v0;
}


// --- Function: gadget_xor_r15_r14b_ret ---
void __fastcall gadget_xor_r15_r14b_ret()
{
  char v0; // r14
  _BYTE *v1; // r15

  *v1 ^= v0;
}


// --- Function: gadget_pop_rdi_ret ---
// positive sp value has been detected, the output may be wrong!
void gadget_pop_rdi_ret()
{
  ;
}


// --- Function: gadget_ret ---
void gadget_ret()
{
  ;
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


