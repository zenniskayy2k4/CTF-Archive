
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00103fe8 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00103fe8)();
  }
  return;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00103f98)();
  return;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fd8)
            (FUN_00101209,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00101150

/* WARNING: Removing unreachable block (ram,0x00101163) */
/* WARNING: Removing unreachable block (ram,0x0010116f) */

void FUN_00101150(void)

{
  return;
}


// Function: FUN_00101180

/* WARNING: Removing unreachable block (ram,0x001011a4) */
/* WARNING: Removing unreachable block (ram,0x001011b0) */

void FUN_00101180(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00104048 == '\0') {
    if (PTR___cxa_finalize_00103ff8 != (undefined *)0x0) {
      __cxa_finalize(PTR_LOOP_00104008);
    }
    FUN_00101150();
    DAT_00104048 = 1;
    return;
  }
  return;
}


// Function: FUN_00101209

undefined8 FUN_00101209(void)

{
  char *pcVar1;
  long in_FS_OFFSET;
  undefined1 auStack_318 [512];
  char local_118 [264];
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  setvbuf(stdin,(char *)0x0,2,0);
  setvbuf(stdout,(char *)0x0,2,0);
  setvbuf(stderr,(char *)0x0,2,0);
  fwrite("status> ",1,8,stdout);
  pcVar1 = fgets(local_118,0x100,stdin);
  if (pcVar1 != (char *)0x0) {
    fwrite("logged: ",1,8,stdout);
    printf(local_118);
    puts("Send the raw 512-byte telemetry frame:");
    read(0,auStack_318,0x400);
    puts("Frame logged. Closing link.");
  }
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return 0;
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

