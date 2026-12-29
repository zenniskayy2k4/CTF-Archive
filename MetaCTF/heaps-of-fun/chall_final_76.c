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
  return qword_4035E8();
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


// --- Function: sub_401090 ---
__int64 sub_401090()
{
  return sub_401020();
}


// --- Function: sub_4010A0 ---
__int64 sub_4010A0()
{
  return sub_401020();
}


// --- Function: sub_4010B0 ---
__int64 sub_4010B0()
{
  return sub_401020();
}


// --- Function: sub_4010C0 ---
__int64 sub_4010C0()
{
  return sub_401020();
}


// --- Function: sub_4010D0 ---
__int64 sub_4010D0()
{
  return sub_401020();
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


// --- Function: .fclose ---
// attributes: thunk
int fclose(FILE *stream)
{
  return fclose(stream);
}


// --- Function: .printf ---
// attributes: thunk
int printf(const char *format, ...)
{
  return printf(format);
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


// --- Function: .calloc ---
// attributes: thunk
void *calloc(size_t nmemb, size_t size)
{
  return calloc(nmemb, size);
}


// --- Function: .setvbuf ---
// attributes: thunk
int setvbuf(FILE *stream, char *buf, int modes, size_t n)
{
  return setvbuf(stream, buf, modes, n);
}


// --- Function: .fopen ---
// attributes: thunk
FILE *fopen(const char *filename, const char *modes)
{
  return fopen(filename, modes);
}


// --- Function: .atoi ---
// attributes: thunk
int atoi(const char *nptr)
{
  return atoi(nptr);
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


// --- Function: _Z3winv ---
void __noreturn win(void)
{
  char s[8]; // [rsp+0h] [rbp-90h] BYREF
  __int64 v1; // [rsp+8h] [rbp-88h]
  __int64 v2; // [rsp+10h] [rbp-80h]
  __int64 v3; // [rsp+18h] [rbp-78h]
  __int64 v4; // [rsp+20h] [rbp-70h]
  __int64 v5; // [rsp+28h] [rbp-68h]
  __int64 v6; // [rsp+30h] [rbp-60h]
  __int64 v7; // [rsp+38h] [rbp-58h]
  __int64 v8; // [rsp+40h] [rbp-50h]
  __int64 v9; // [rsp+48h] [rbp-48h]
  __int64 v10; // [rsp+50h] [rbp-40h]
  __int64 v11; // [rsp+58h] [rbp-38h]
  __int64 v12; // [rsp+60h] [rbp-30h]
  __int64 v13; // [rsp+68h] [rbp-28h]
  __int64 v14; // [rsp+70h] [rbp-20h]
  __int64 v15; // [rsp+78h] [rbp-18h]
  FILE *stream; // [rsp+88h] [rbp-8h]

  stream = fopen("/flag", "r");
  if ( !stream )
  {
    puts("Flag file missing.");
    exit(1);
  }
  *(_QWORD *)s = 0LL;
  v1 = 0LL;
  v2 = 0LL;
  v3 = 0LL;
  v4 = 0LL;
  v5 = 0LL;
  v6 = 0LL;
  v7 = 0LL;
  v8 = 0LL;
  v9 = 0LL;
  v10 = 0LL;
  v11 = 0LL;
  v12 = 0LL;
  v13 = 0LL;
  v14 = 0LL;
  v15 = 0LL;
  if ( fgets(s, 128, stream) )
    printf("%s", s);
  fclose(stream);
  exit(0);
}


// --- Function: _Z9read_linePKcPcm ---
char *__fastcall read_line(const char *a1, char *a2, int a3)
{
  char *result; // rax

  printf("%s", a1);
  if ( !fgets(a2, a3, stdin) )
  {
    puts("Input error.");
    exit(1);
  }
  result = &a2[strcspn(a2, "\n")];
  *result = 0;
  return result;
}


// --- Function: _Z8read_intPKc ---
int __fastcall read_int(const char *a1)
{
  char nptr[32]; // [rsp+10h] [rbp-20h] BYREF

  read_line(a1, nptr, 32);
  return atoi(nptr);
}


// --- Function: _Z11create_userv ---
int create_user(void)
{
  int v1; // [rsp+Ch] [rbp-4h]

  v1 = read_int("Slot: ");
  if ( v1 < 0 || v1 > 7 )
    return puts("Invalid slot.");
  if ( *((_QWORD *)&users + v1) )
    return puts("Slot already occupied.");
  *((_QWORD *)&users + v1) = calloc(1uLL, 0x64uLL);
  if ( !*((_QWORD *)&users + v1) )
  {
    puts("Allocation failed.");
    exit(1);
  }
  *(_DWORD *)(*((_QWORD *)&users + v1) + 96LL) = 1;
  read_line("Username: ", *((char **)&users + v1), 32);
  read_line("Bio: ", (char *)(*((_QWORD *)&users + v1) + 32LL), 64);
  return puts("User created.");
}


// --- Function: _Z11delete_userv ---
int delete_user(void)
{
  int v1; // [rsp+Ch] [rbp-4h]

  v1 = read_int("Slot: ");
  if ( v1 < 0 || v1 > 7 || !*((_QWORD *)&users + v1) )
    return puts("Invalid slot.");
  free(*((void **)&users + v1));
  return puts("User deleted.");
}


// --- Function: _Z9edit_userv ---
int edit_user(void)
{
  __int64 v1; // rbx
  int v2; // [rsp+Ch] [rbp-14h]

  v2 = read_int("Slot: ");
  if ( v2 < 0 || v2 > 7 || !*((_QWORD *)&users + v2) )
    return puts("Invalid slot.");
  v1 = *((_QWORD *)&users + v2);
  *(_DWORD *)(v1 + 96) = read_int("New role: ");
  read_line("Username: ", *((char **)&users + v2), 32);
  read_line("Bio: ", (char *)(*((_QWORD *)&users + v2) + 32LL), 64);
  return puts("User updated.");
}


// --- Function: _Z10admin_menuP4User ---
int __fastcall admin_menu(const char *a1)
{
  char s[64]; // [rsp+10h] [rbp-40h] BYREF

  puts("\n== Admin Console ==");
  printf("Welcome, %s. Leave an audit note: ", a1);
  if ( !fgets(s, 256, stdin) )
  {
    puts("Input error.");
    exit(1);
  }
  return printf("Logged: %s", s);
}


// --- Function: _Z10login_userv ---
int login_user(void)
{
  int v1; // [rsp+Ch] [rbp-4h]

  v1 = read_int("Slot: ");
  if ( v1 < 0 || v1 > 7 || !*((_QWORD *)&users + v1) )
    return puts("Invalid slot.");
  if ( *(_DWORD *)(*((_QWORD *)&users + v1) + 96LL) == 2 )
    return admin_menu(*((const char **)&users + v1));
  return puts("Access denied.");
}


// --- Function: _Z4menuv ---
int menu(void)
{
  puts("\n1. Create user");
  puts("2. Delete user");
  puts("3. Edit user");
  puts("4. Login as user");
  return puts("5. Exit");
}


// --- Function: main ---
// positive sp value has been detected, the output may be wrong!
int __cdecl main(int argc, const char **argv, const char **envp)
{
  int result; // eax
  unsigned int v4; // [rsp+Ch] [rbp-4h]

  setvbuf(_bss_start, 0LL, 2, 0LL);
  setvbuf(stdin, 0LL, 2, 0LL);
  puts("Heaps of Fun User Manager");
  while ( 1 )
  {
    menu();
    v4 = read_int("> ");
    if ( v4 <= 5 )
      break;
    puts("Invalid choice.");
  }
  __asm { jmp     rax }
  return result;
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


