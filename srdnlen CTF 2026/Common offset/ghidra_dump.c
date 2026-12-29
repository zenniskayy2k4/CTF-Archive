
// Function: _init

void _init(void)

{
  if (PTR___gmon_start___00403fe0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00403fe0)();
  }
  return;
}


// Function: FUN_00401020

void FUN_00401020(void)

{
  (*(code *)PTR_00403ff8)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00403fd8)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: _dl_relocate_static_pie

void _dl_relocate_static_pie(void)

{
  return;
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x0040115d) */
/* WARNING: Removing unreachable block (ram,0x00401167) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x0040119f) */
/* WARNING: Removing unreachable block (ram,0x004011a9) */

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


// Function: panic

void panic(char *param_1)

{
  puts(param_1);
                    /* WARNING: Subroutine does not return */
  exit(1);
}


// Function: read_stdin

void read_stdin(char *param_1,int param_2)

{
  char *pcVar1;
  
  pcVar1 = fgets(param_1,param_2,stdin);
  if (param_1 != pcVar1) {
                    /* WARNING: Subroutine does not return */
    panic("Error reading stdin");
  }
  return;
}


// Function: get_number

undefined8 get_number(void)

{
  char *local_30;
  char local_28 [24];
  undefined8 local_10;
  
  read_stdin(local_28,0x10);
  local_10 = __isoc23_strtoul(local_28,&local_30,10);
  if ((local_30 != local_28) && ((*local_30 == '\n' || (*local_30 == '\0')))) {
    return local_10;
  }
                    /* WARNING: Subroutine does not return */
  panic("Invalid number");
}


// Function: write_chars

void write_chars(long param_1)

{
  printf("Write on the file:\n> ");
  read_stdin((ulong)**(byte **)(param_1 + 0x28) +
             *(long *)(param_1 + (long)(int)(uint)**(byte **)(param_1 + 0x20) * 8),
             (long)(int)(0x20 - (uint)**(byte **)(param_1 + 0x28)));
  return;
}


// Function: change_files

undefined8 change_files(undefined8 param_1)

{
  byte bVar1;
  byte local_48;
  long alStack_40 [4];
  long local_20;
  undefined2 *local_18;
  undefined2 local_10;
  
  for (local_48 = 0; local_48 < 4; local_48 = local_48 + 1) {
    alStack_40[(int)(uint)local_48] = (long)(buffers + (long)(int)(uint)local_48 * 0x20);
  }
  local_20 = (long)&local_10 + 1;
  local_18 = &local_10;
  local_10 = 0;
  local_48 = 2;
  while( true ) {
    if (local_48 == 0) {
      if (exit_flag != '\0') {
                    /* WARNING: Subroutine does not return */
        panic("This is a one-time function");
      }
      exit_flag = 1;
      printf("Goodbye, %s!\n",param_1);
      return param_1;
    }
    printf("You can still write on %hhu files!\n",(ulong)local_48);
    printf("Choose the index:\n> ");
    bVar1 = get_number();
    local_10 = CONCAT11(bVar1,(byte)local_10);
    if (3 < bVar1) {
                    /* WARNING: Subroutine does not return */
      panic("Invalid index");
    }
    printf("Increase the offset:\n> ");
    bVar1 = get_number();
    local_10 = (ushort)bVar1 + local_10;
    if (0x1f < (byte)local_10) break;
    write_chars(alStack_40);
    local_48 = local_48 - 1;
  }
                    /* WARNING: Subroutine does not return */
  panic("Invalid offset");
}


// Function: main

undefined8 main(void)

{
  char local_18 [8];
  ulong local_10;
  
  local_18[0] = '\0';
  local_18[1] = '\0';
  local_18[2] = '\0';
  local_18[3] = '\0';
  local_18[4] = '\0';
  local_18[5] = '\0';
  local_18[6] = '\0';
  local_18[7] = '\0';
  printf("Put your name:\n> ");
  read_stdin(local_18,8);
  for (local_10 = strspn(local_18,"0123456789abcdefghijklmnopqrstuvwxyz"); local_10 < 8;
      local_10 = local_10 + 1) {
    local_18[local_10] = '\0';
  }
  change_files(local_18);
  return 0;
}


// Function: init

int init(EVP_PKEY_CTX *ctx)

{
  int extraout_EAX;
  
  setbuf(stdin,(char *)0x0);
  setbuf(stdout,(char *)0x0);
  setbuf(stderr,(char *)0x0);
  return extraout_EAX;
}


// Function: _fini

void _fini(void)

{
  return;
}

