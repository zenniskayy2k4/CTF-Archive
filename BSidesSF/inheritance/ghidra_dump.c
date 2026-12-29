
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
  (*(code *)PTR_00103f50)();
  return;
}


// Function: main

undefined8 main(void)

{
  uint __fd;
  FILE *__stream;
  size_t sVar1;
  char *pcVar2;
  char *pcVar3;
  undefined **ppuVar4;
  char acStack_f8 [32];
  undefined *local_d8 [3];
  undefined *apuStack_c0 [3];
  undefined1 local_a8 [16];
  undefined1 local_98 [16];
  undefined1 local_88 [16];
  undefined1 local_78 [16];
  undefined1 local_68 [16];
  undefined1 local_58 [16];
  undefined1 local_48 [16];
  undefined1 local_38 [16];
  
  setup();
  puts("--- Secure Command Execution Service ---\r");
  __stream = fopen("flag.txt","r");
  if (__stream == (FILE *)0x0) {
    perror("Error: flag.txt is missing");
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  local_a8 = (undefined1  [16])0x0;
  local_98 = (undefined1  [16])0x0;
  local_88 = (undefined1  [16])0x0;
  local_78 = (undefined1  [16])0x0;
  local_68 = (undefined1  [16])0x0;
  local_58 = (undefined1  [16])0x0;
  local_48 = (undefined1  [16])0x0;
  local_38 = (undefined1  [16])0x0;
  fgets(local_a8,0x80,__stream);
  fclose(__stream);
  __fd = memfd_create("secret_config",0);
  if (-1 < (int)__fd) {
    sVar1 = strlen(local_a8);
    write(__fd,local_a8,sVar1);
    lseek(__fd,0,0);
    printf("[*] Secret configuration securely loaded into memory (FD %d).\r\n",(ulong)__fd);
    printf("[*] Enter a command to run (max 32 chars): ");
    pcVar2 = fgets(acStack_f8,0x20,stdin);
    if (pcVar2 != (char *)0x0) {
      sVar1 = strcspn(acStack_f8,"\n");
      acStack_f8[sVar1] = '\0';
      pcVar2 = strchr(acStack_f8,0x3c);
      if (pcVar2 == (char *)0x0) {
        pcVar2 = strchr(acStack_f8,0x3e);
        if (pcVar2 == (char *)0x0) {
          ppuVar4 = local_d8;
          local_d8[0] = &DAT_00102004;
          local_d8[1] = &DAT_00102009;
          local_d8[2] = &DAT_0010200e;
          apuStack_c0[0] = &DAT_00102011;
          do {
            pcVar2 = *ppuVar4;
            pcVar3 = strstr(acStack_f8,pcVar2);
            if (pcVar3 != (char *)0x0) {
              printf("[!] Security Violation: Denylisted keyword \'%s\' detected.\r\n",pcVar2);
                    /* WARNING: Subroutine does not return */
              exit(1);
            }
            ppuVar4 = ppuVar4 + 1;
          } while (ppuVar4 != apuStack_c0);
          printf("\n[*] Executing: %s\r\n",acStack_f8);
          system(acStack_f8);
          return 0;
        }
      }
      puts("[!] Security Violation: Shell redirection is strictly prohibited.\r");
    }
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  perror("memfd_create failed");
                    /* WARNING: Subroutine does not return */
  exit(1);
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

/* WARNING: Removing unreachable block (ram,0x001013c3) */
/* WARNING: Removing unreachable block (ram,0x001013cf) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x00101404) */
/* WARNING: Removing unreachable block (ram,0x00101410) */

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


// Function: setup

void setup(void)

{
  setvbuf(stdin,(char *)0x0,2,0);
  setvbuf(stdout,(char *)0x0,2,0);
  setvbuf(stderr,(char *)0x0,2,0);
  return;
}


// Function: _fini

void _fini(void)

{
  return;
}

