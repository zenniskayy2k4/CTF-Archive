
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___00403ff8 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___00403ff8)();
  }
  return iVar1;
}


// Function: FUN_00401020

void FUN_00401020(void)

{
  (*(code *)PTR_00404010)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00403ff0)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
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

/* WARNING: Removing unreachable block (ram,0x0040117d) */
/* WARNING: Removing unreachable block (ram,0x00401187) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x004011bf) */
/* WARNING: Removing unreachable block (ram,0x004011c9) */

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


// Function: mission_clear

void mission_clear(void)

{
  char *pcVar1;
  char local_98 [136];
  FILE *local_10;
  
  local_10 = fopen("/flag.txt","r");
  if (local_10 == (FILE *)0x0) {
    puts("flag file missing. Contact an admin.");
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  pcVar1 = fgets(local_98,0x80,local_10);
  if (pcVar1 == (char *)0x0) {
    puts("Could not read the flag.");
    fclose(local_10);
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  fclose(local_10);
  printf("Mission complete! %s",local_98);
                    /* WARNING: Subroutine does not return */
  exit(0);
}


// Function: vuln

void vuln(void)

{
  char local_28 [32];
  
  puts("== Galactic Federation Checkpoint ==");
  puts("Samus, state your authorization glyphs:");
  printf("> ");
  gets(local_28);
  printf("Telemetry echo: %s\n",local_28);
  return;
}


// Function: main

undefined8 main(void)

{
  setvbuf(stdout,(char *)0x0,2,0);
  vuln();
  puts("Signal lost.");
  return 0;
}


// Function: _fini

void _fini(void)

{
  return;
}

