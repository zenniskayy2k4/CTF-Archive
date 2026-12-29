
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
  (*(code *)PTR_00103f48)();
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

/* WARNING: Removing unreachable block (ram,0x00101193) */
/* WARNING: Removing unreachable block (ram,0x0010119f) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x001011d4) */
/* WARNING: Removing unreachable block (ram,0x001011e0) */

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


// Function: decode

void * decode(long param_1,ulong param_2,long *param_3)

{
  long lVar1;
  int iVar2;
  void *pvVar3;
  int *piVar4;
  char *pcVar5;
  long local_18;
  ulong local_10;
  
  pvVar3 = malloc((param_2 >> 2) * 3);
  if (pvVar3 == (void *)0x0) {
    piVar4 = __errno_location();
    pcVar5 = strerror(*piVar4);
    fprintf(stderr,"malloc: %s\n",pcVar5);
                    /* WARNING: Subroutine does not return */
    exit(1);
  }
  local_18 = 0;
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + 4) {
    if ((((*(int *)(decoding_table + (long)(int)(uint)*(byte *)(local_10 + param_1) * 4) == -1) ||
         (*(int *)(decoding_table + (long)(int)(uint)*(byte *)(param_1 + local_10 + 1) * 4) == -1))
        || (*(int *)(decoding_table + (long)(int)(uint)*(byte *)(param_1 + local_10 + 2) * 4) == -1)
        ) || (*(int *)(decoding_table + (long)(int)(uint)*(byte *)(param_1 + local_10 + 3) * 4) ==
              -1)) break;
    iVar2 = *(int *)(decoding_table + (long)(int)(uint)*(byte *)(param_1 + local_10 + 3) * 4) +
            *(int *)(decoding_table + (long)(int)(uint)*(byte *)(local_10 + param_1) * 4) * 0x40000
            + *(int *)(decoding_table + (long)(int)(uint)*(byte *)(param_1 + local_10 + 1) * 4) *
              0x1000 +
            *(int *)(decoding_table + (long)(int)(uint)*(byte *)(param_1 + local_10 + 2) * 4) * 0x40
    ;
    *(char *)(local_18 + (long)pvVar3) = (char)((uint)iVar2 >> 0x10);
    lVar1 = local_18 + 1;
    if (*(char *)(param_1 + local_10 + 2) != '=') {
      *(char *)(local_18 + 1 + (long)pvVar3) = (char)((uint)iVar2 >> 8);
      lVar1 = local_18 + 2;
    }
    local_18 = lVar1;
    if (*(char *)(param_1 + local_10 + 3) != '=') {
      *(char *)(local_18 + (long)pvVar3) = (char)iVar2;
      local_18 = local_18 + 1;
    }
  }
  *param_3 = local_18;
  return pvVar3;
}


// Function: analyze

undefined8 analyze(void)

{
  int iVar1;
  int *piVar2;
  char *pcVar3;
  undefined8 uVar4;
  size_t sVar5;
  ulong local_28;
  FILE *local_20;
  char *local_18;
  void *local_10;
  
  puts("Please provide base64-encoded ZIP:");
  local_10 = (void *)0x0;
  local_18 = malloc(0x1000000);
  if (local_18 == (char *)0x0) {
    piVar2 = __errno_location();
    pcVar3 = strerror(*piVar2);
    fprintf(stderr,"malloc: %s\n",pcVar3);
    uVar4 = 1;
  }
  else {
    pcVar3 = fgets(local_18,0x1000000,stdin);
    if (pcVar3 == (char *)0x0) {
      fwrite("No input\n",1,9,stderr);
      uVar4 = 1;
    }
    else {
      if ((*local_18 != '\0') && (sVar5 = strlen(local_18), local_18[sVar5 - 1] == '\n')) {
        sVar5 = strlen(local_18);
        local_18[sVar5 - 1] = '\0';
      }
      sVar5 = strlen(local_18);
      if ((sVar5 & 3) == 0) {
        sVar5 = strlen(local_18);
        if (sVar5 < 4) {
          fwrite("Input too small\n",1,0x10,stderr);
        }
        else {
          sVar5 = strlen(local_18);
          local_10 = (void *)decode(local_18,sVar5,&local_28);
          if (local_28 < 3) {
            fwrite("Input too small\n",1,0x10,stderr);
          }
          else {
            iVar1 = memcmp(local_10,&DAT_00102281,3);
            if (iVar1 == 0) {
              local_20 = fopen("tmp/tmp.zip","w");
              if (local_20 == (FILE *)0x0) {
                fwrite("Failed to create ZIP\n",1,0x15,stderr);
                return 1;
              }
              sVar5 = fwrite(local_10,local_28,1,local_20);
              if (sVar5 != 1) {
                fwrite("Failed to write ZIP\n",1,0x14,stderr);
                return 1;
              }
              fclose(local_20);
              system("./run.sh tmp/tmp.zip");
            }
            else {
              fprintf(stderr,"Not a ZIP: %s\n",local_10);
            }
          }
        }
      }
      else {
        fwrite("Base64 not padded\n",1,0x12,stderr);
      }
      free(local_18);
      free(local_10);
      uVar4 = 0;
    }
  }
  return uVar4;
}


// Function: main

undefined8 main(void)

{
  int iVar1;
  char *pcVar2;
  size_t sVar3;
  undefined8 uStack_30;
  char local_28 [32];
  
  uStack_30 = 0x101765;
  setbuf(stdin,(char *)0x0);
  uStack_30 = 0x101779;
  setbuf(stderr,(char *)0x0);
  uStack_30 = 0x10178d;
  setbuf(stdout,(char *)0x0);
  uStack_30 = 0x10179c;
  puts("Welcome to string-SaaS!");
  uStack_30 = 0x1017ab;
  puts("");
  uStack_30 = 0x1017ba;
  puts("Have your binaries analyzed *in the cloud*!");
  uStack_30 = 0x1017c9;
  puts("");
  uStack_30 = 0x1017d8;
  puts("  analyze: Analyze binaries");
  uStack_30 = 0x1017e7;
  puts("  system: Get system info");
  uStack_30 = 0x1017f6;
  puts("  flag: Get flag");
  uStack_30 = 0x101805;
  puts("  exit: Leave");
  uStack_30 = 0x101814;
  puts("");
  while( true ) {
    while( true ) {
      while( true ) {
        while( true ) {
          uStack_30 = 0x101828;
          printf("> ");
          uStack_30 = 0x101840;
          pcVar2 = fgets(local_28,0x40,stdin);
          if (pcVar2 == (char *)0x0) {
            uStack_30 = 0x101868;
            fwrite("No input\n",1,9,stderr);
            return 1;
          }
          if (local_28[0] != '\0') {
            uStack_30 = 0x101889;
            sVar3 = strlen(local_28);
            if (local_28[sVar3 - 1] == '\n') {
              uStack_30 = 0x1018a2;
              sVar3 = strlen(local_28);
              local_28[sVar3 - 1] = '\0';
            }
          }
          uStack_30 = 0x1018c1;
          iVar1 = strcmp(local_28,"analyze");
          if (iVar1 != 0) break;
          uStack_30 = 0x1018ca;
          iVar1 = analyze();
          if (iVar1 != 0) {
            return 1;
          }
        }
        uStack_30 = 0x1018f2;
        iVar1 = strcmp(local_28,"system");
        if (iVar1 != 0) break;
        uStack_30 = 0x101905;
        system("uname -a");
      }
      uStack_30 = 0x101920;
      iVar1 = strcmp(local_28,"flag");
      if (iVar1 != 0) break;
      uStack_30 = 0x101933;
      puts(
          " _____________\n< Coming soon >\n -------------\n        \\   ^__^\n         \\  (oo)\\_______\n            (__)\\       )\\/\\\n                ||----w |\n                ||     ||\n"
          );
    }
    uStack_30 = 0x10194e;
    iVar1 = strcmp(local_28,"exit");
    if (iVar1 == 0) break;
    uStack_30 = 0x101977;
    puts("what??");
  }
  uStack_30 = 0x101961;
  puts("ok, bye!");
  return 0;
}


// Function: _fini

void _fini(void)

{
  return;
}

