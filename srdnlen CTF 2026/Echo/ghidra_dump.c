
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___00103fe8 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___00103fe8)();
  }
  return iVar1;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00103fa0)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fd8)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x00101143) */
/* WARNING: Removing unreachable block (ram,0x0010114f) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x00101184) */
/* WARNING: Removing unreachable block (ram,0x00101190) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    if (PTR___cxa_finalize_00103ff8 != (undefined *)0x0) {
      __cxa_finalize(__dso_handle);
    }
    deregister_tm_clones();
    completed_0 = 1;
    return;
  }
  return;
}


// Function: read_stdin

void read_stdin(long param_1,byte param_2)

{
  ssize_t sVar1;
  byte local_9;
  
  local_9 = 0;
  while( true ) {
    if (param_2 < local_9) {
      return;
    }
    sVar1 = read(0,(void *)(param_1 + (ulong)local_9),1);
    if ((sVar1 != 1) || (*(char *)(param_1 + (ulong)local_9) == '\n')) break;
    local_9 = local_9 + 1;
  }
  *(undefined1 *)(param_1 + (ulong)local_9) = 0;
  return;
}


// Function: echo

void echo(void)

{
  long in_FS_OFFSET;
  char local_58 [64];
  undefined1 local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  memset(local_58,0,0x40);
  local_18 = 0x40;
  while( true ) {
    printf("echo ");
    read_stdin(local_58,local_18);
    if (local_58[0] == '\0') break;
    puts(local_58);
  }
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}


// Function: main

undefined8 main(void)

{
  setbuf(stdin,(char *)0x0);
  setbuf(stdout,(char *)0x0);
  setbuf(stderr,(char *)0x0);
  echo();
  return 0;
}


// Function: _fini

void _fini(void)

{
  return;
}

