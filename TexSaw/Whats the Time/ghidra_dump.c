
// Function: _init

/* WARNING: Function: __x86.get_pc_thunk.bx replaced with injection: get_pc_thunk_bx */

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___0804bfe4 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___0804bfe4)();
  }
  return iVar1;
}


// Function: FUN_08049020

void FUN_08049020(void)

{
  (*(code *)PTR_0804bffc)();
  return;
}


// Function: _start

/* WARNING: Function: __i686.get_pc_thunk.bx replaced with injection: get_pc_thunk_bx */

void processEntry _start(undefined4 param_1,undefined4 param_2)

{
  undefined1 auStack_4 [4];
  
  __libc_start_main(&__wrap_main,param_2,&stack0x00000004,0,0,param_1,auStack_4);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: __i686.get_pc_thunk.bx

/* WARNING: This is an inlined function */

void __i686_get_pc_thunk_bx(void)

{
  return;
}


// Function: _dl_relocate_static_pie

void _dl_relocate_static_pie(void)

{
  return;
}


// Function: __x86.get_pc_thunk.bx

/* WARNING: This is an inlined function */

void __x86_get_pc_thunk_bx(void)

{
  return;
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x0804914c) */
/* WARNING: Removing unreachable block (ram,0x08049156) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x08049198) */
/* WARNING: Removing unreachable block (ram,0x080491a2) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    deregister_tm_clones();
    completed_0 = 1;
    return;
  }
  return;
}


// Function: win

/* WARNING: Function: __x86.get_pc_thunk.bx replaced with injection: get_pc_thunk_bx */

void win(void)

{
  printf("%s %s...","Executing shell","/bin/sh");
  system("ls");
  printf("oops wrong command");
  return;
}


// Function: read_user_input

/* WARNING: Function: __x86.get_pc_thunk.bx replaced with injection: get_pc_thunk_bx */

void read_user_input(int param_1)

{
  undefined1 local_44 [40];
  size_t local_1c;
  void *local_18;
  int local_14;
  int local_10;
  
  setvbuf(*(FILE **)PTR_stdout_0804bfec,(char *)0x0,2,0);
  setvbuf(*(FILE **)PTR_stdin_0804bfe8,(char *)0x0,2,0);
  local_18 = malloc(0xa0);
  local_1c = read(0,local_18,0xa0);
  for (local_10 = 0; local_10 < (int)local_1c; local_10 = local_10 + 4) {
    for (local_14 = 0; local_14 < 4; local_14 = local_14 + 1) {
      *(byte *)((int)local_18 + local_14 + local_10) =
           *(byte *)((int)local_18 + local_14 + local_10) ^
           (byte)(param_1 >> ((byte)(local_14 << 3) & 0x1f));
    }
    param_1 = param_1 + 1;
  }
  memcpy(local_44,local_18,local_1c);
  write(1,local_44,0x28);
  return;
}


// Function: main

/* WARNING: Function: __x86.get_pc_thunk.bx replaced with injection: get_pc_thunk_bx */

undefined4 main(void)

{
  time_t tVar1;
  char *pcVar2;
  int local_18;
  int local_14;
  undefined1 *local_10;
  
  local_10 = &stack0x00000004;
  tVar1 = time((time_t *)0x0);
  local_18 = (tVar1 / 0x3c) * 0x3c;
  local_14 = local_18;
  puts("I think one of my watch hands fell off!");
  pcVar2 = ctime(&local_18);
  printf("Currently the time is: %s",pcVar2);
  read_user_input(local_14);
  return 0;
}


// Function: _fini

/* WARNING: Function: __x86.get_pc_thunk.bx replaced with injection: get_pc_thunk_bx */

void _fini(void)

{
  return;
}

