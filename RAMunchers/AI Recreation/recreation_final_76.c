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


// --- Function: sub_10F0 ---
void sub_10F0()
{
  sub_1020();
}


// --- Function: sub_1100 ---
void sub_1100()
{
  sub_1020();
}


// --- Function: __cxa_finalize ---
// attributes: thunk
int __fastcall _cxa_finalize(void *a1)
{
  return __cxa_finalize(a1);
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


// --- Function: ._Znwm ---
// attributes: thunk
__int64 __fastcall operator new(unsigned __int64 a1)
{
  return _Znwm(a1);
}


// --- Function: ._ZdlPvm ---
// attributes: thunk
void __fastcall operator delete(void *a1, unsigned __int64 a2)
{
  _ZdlPvm(a1, a2);
}


// --- Function: .__isoc99_scanf ---
// attributes: thunk
__int64 __fastcall __isoc99_scanf(const char *a1)
{
  return _isoc99_scanf(a1);
}


// --- Function: .free ---
// attributes: thunk
void free(void *ptr)
{
  free(ptr);
}


// --- Function: .getchar ---
// attributes: thunk
int getchar(void)
{
  return getchar();
}


// --- Function: .setbuf ---
// attributes: thunk
void setbuf(FILE *stream, char *buf)
{
  setbuf(stream, buf);
}


// --- Function: .read ---
// attributes: thunk
ssize_t read(int fd, void *buf, size_t nbytes)
{
  return read(fd, buf, nbytes);
}


// --- Function: .seccomp_rule_add ---
// attributes: thunk
__int64 __fastcall seccomp_rule_add()
{
  return seccomp_rule_add();
}


// --- Function: .puts ---
// attributes: thunk
int puts(const char *s)
{
  return puts(s);
}


// --- Function: ._Unwind_Resume ---
// attributes: thunk
void __noreturn _Unwind_Resume(struct _Unwind_Exception *a1)
{
  Unwind_Resume(a1);
}


// --- Function: .seccomp_init ---
// attributes: thunk
__int64 __fastcall seccomp_init()
{
  return seccomp_init();
}


// --- Function: .seccomp_load ---
// attributes: thunk
__int64 __fastcall seccomp_load()
{
  return seccomp_load();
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
  return &_bss_start;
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


// --- Function: _Z11WIPFeedbackv ---
ssize_t WIPFeedback(void)
{
  char buf[64]; // [rsp+0h] [rbp-40h] BYREF

  printf("Feedback: ");
  return read(0, buf, 0x48uLL);
}


// --- Function: _Z15printUserNameFnP4user ---
int __fastcall printUserNameFn(user *a1)
{
  return printf("Username: %s\n", (const char *)&a1->regs.rsp);
}


// --- Function: main ---
int __cdecl main(int argc, const char **argv, const char **envp)
{
  int (__fastcall *v3)(user *); // rsi
  user *v4; // rbx
  unsigned int v6; // [rsp+Ch] [rbp-44h] BYREF
  __int64 v7; // [rsp+10h] [rbp-40h]
  __int64 v8; // [rsp+18h] [rbp-38h]
  __int64 v9; // [rsp+20h] [rbp-30h]
  __int64 v10; // [rsp+30h] [rbp-20h]
  user *v11; // [rsp+38h] [rbp-18h]

  setbuf(stdout, 0LL);
  setbuf(stdin, 0LL);
  setbuf(stderr, 0LL);
  v10 = seccomp_init();
  seccomp_rule_add();
  seccomp_rule_add();
  seccomp_rule_add();
  seccomp_rule_add();
  seccomp_rule_add();
  seccomp_rule_add();
  seccomp_rule_add();
  seccomp_rule_add();
  seccomp_rule_add();
  seccomp_rule_add();
  v7 = 0x100000000LL;
  v8 = 0LL;
  v9 = 0LL;
  v3 = 0LL;
  seccomp_rule_add();
  seccomp_load();
  v6 = 0;
  v11 = 0LL;
  while ( 1 )
  {
    while ( 1 )
    {
      while ( 1 )
      {
        puts("\n\n");
        if ( v11 && v11->regs.rip )
          ((void (__fastcall *)(user *, int (__fastcall *)(user *)))v11->regs.rip)(v11, v3);
        puts("1) New user");
        puts("2) New bet");
        puts("3) Access bet");
        puts("4) Exit");
        printf("Option> ");
        v3 = (int (__fastcall *)(user *))&v6;
        __isoc99_scanf("%u");
        if ( v6 )
        {
          if ( v6 <= 5 )
            break;
        }
        puts("Invalid option");
      }
      if ( v6 != 1 )
        break;
      v4 = (user *)operator new(0xB8uLL);
      v3 = printUserNameFn;
      user::user(v4, (void (__fastcall *)(user *))printUserNameFn);
      v11 = v4;
    }
    if ( v6 == 4 )
      break;
    if ( v11 )
    {
      if ( v6 == 2 )
      {
        user::createNote(v11);
      }
      else if ( v6 == 3 )
      {
        user::promptAccessNote(v11);
      }
    }
    else
    {
      puts("User needed for this options");
    }
  }
  return 0;
}


// --- Function: _ZN4note8noteMenuEv ---
void __fastcall note::noteMenu(note *this)
{
  while ( 1 )
  {
    puts("\n\n");
    puts("1) Show bet");
    puts("2) Edit bet");
    puts("3) Delete bet");
    puts("4) Back to main menu");
    printf("Option> ");
    __isoc99_scanf("%u");
    puts("Invalid option");
  }
}


// --- Function: _ZN4note11writeToNoteEv ---
__int64 __fastcall note::writeToNote(note *this)
{
  getchar();
  printf("New bet prediction: ");
  return __isoc99_scanf("%256[^\n]");
}


// --- Function: _ZN4note9printNoteEv ---
int __fastcall note::printNote(note *this)
{
  return puts((const char *)this);
}


// --- Function: _ZN4userC2EPFvPS_E ---
void __fastcall user::user(user *this, void (__fastcall *a2)(user *))
{
  this->regs.eflags = 15LL;
  this->regs.cs = 0LL;
  this->regs.rip = (unsigned __int64)a2;
  memset(this, 0, 0x80uLL);
  memset(&this->regs.rsp, 0, 0x20uLL);
  user::getUserName(this);
}


// --- Function: _ZN4user11getUserNameEv ---
__int64 __fastcall user::getUserName(user *this)
{
  getchar();
  printf("Your username: ");
  return __isoc99_scanf("%31[^\n]");
}


// --- Function: _ZN4noteC2Ev ---
void __fastcall note::note(note *this)
{
  *(_QWORD *)this = 0LL;
  *(_QWORD *)((char *)this + 172) = 0LL;
  memset(
    (void *)(((unsigned __int64)this + 8) & 0xFFFFFFFFFFFFFFF8LL),
    0,
    8LL * ((((_DWORD)this - (((_DWORD)this + 8) & 0xFFFFFFF8) + 180) & 0xFFFFFFF8) >> 3));
}


// --- Function: _ZN4user10createNoteEv ---
int __fastcall user::createNote(user *this)
{
  __int64 v2; // rbx

  if ( this->regs.cs >= this->regs.eflags )
    return puts("Max bets reached");
  v2 = operator new(0xB4uLL);
  *(_QWORD *)v2 = 0LL;
  *(_QWORD *)(v2 + 172) = 0LL;
  memset(
    (void *)((v2 + 8) & 0xFFFFFFFFFFFFFFF8LL),
    0,
    8LL * ((((_DWORD)v2 - (((_DWORD)v2 + 8) & 0xFFFFFFF8) + 180) & 0xFFFFFFF8) >> 3));
  note::note((note *)v2);
  *(&this->regs.r15 + this->regs.cs++) = v2;
  printf("Created bet with ID: %lu", this->regs.cs);
  return user::accessNote(this, this->regs.cs);
}


// --- Function: _ZN4user16promptAccessNoteEv ---
__int64 __fastcall user::promptAccessNote(user *this)
{
  printf("Bet ID: ");
  __isoc99_scanf("%u");
  return user::accessNote(this, 0);
}


// --- Function: _ZN4user10accessNoteEj ---
char __fastcall user::accessNote(user *this, int a2)
{
  char result; // al
  int v3; // eax
  unsigned int v4; // [rsp+4h] [rbp-Ch]

  v4 = a2 - 1;
  if ( (unsigned int)(a2 - 1) >= this->regs.cs )
    return puts("Invalid bet ID");
  note::noteMenu(*((note **)&this->regs.r15 + v4));
  result = v3 == 1;
  if ( result )
  {
    free(*((void **)&this->regs.r15 + v4));
    result = (char)this;
    --this->regs.cs;
  }
  return result;
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


