
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___00403fe0 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___00403fe0)();
  }
  return iVar1;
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


// Function: main

undefined8 main(void)

{
  int __fd;
  char *pcVar1;
  ulong uVar2;
  size_t sVar3;
  uint uVar4;
  char local_198 [32];
  char local_178 [32];
  char local_158 [32];
  byte local_138 [268];
  int local_2c;
  void *local_28;
  uint local_20;
  uint local_1c;
  
  setvbuf(stdout,(char *)0x0,2,0);
  setvbuf(stderr,(char *)0x0,2,0);
  puts("Instructions:");
  puts("* Send \'r\' (read), \'h\' (read in hex), or \'w\' (write), followed by a newline");
  puts("* Send a 64-bit offset (in hex), followed by a newline");
  puts("* Send a 32-bit length value (in hex), followed by a newline");
  putchar(10);
  puts("If reading, exactly (length) bytes will be printed (no newline or anything)");
  puts("If reading hex, exactly (length) bytes will be printed as hex (ending up at length*2 size)")
  ;
  puts("If writing, send exactly (length) binary bytes and they will be written to the offset");
  putchar(10);
  puts("Note: this does respect memory protections (ie, you can\'t write to code sections)");
  putchar(10);
  puts("GO");
  fflush(stdout);
  while (((pcVar1 = fgets(local_158,0x20,stdin), pcVar1 != (char *)0x0 &&
          (((local_158[0] == 'r' || (local_158[0] == 'w')) || (local_158[0] == 'h')))) &&
         ((pcVar1 = fgets(local_178,0x20,stdin), pcVar1 != (char *)0x0 &&
          (pcVar1 = fgets(local_198,0x20,stdin), pcVar1 != (char *)0x0))))) {
    local_28 = (void *)strtoll(local_178,(char **)0x0,0x10);
    uVar2 = strtol(local_198,(char **)0x0,0x10);
    if (local_158[0] == 'r') {
      __fd = fileno(stdout);
      write(__fd,local_28,uVar2 & 0xffffffff);
    }
    else {
      uVar4 = (uint)uVar2;
      if (local_158[0] == 'h') {
        memcpy(local_138,local_28,uVar2 & 0xffffffff);
        for (local_1c = 0; local_1c < uVar4; local_1c = local_1c + 1) {
          fprintf(stdout,"%02x",(ulong)local_138[(int)local_1c]);
        }
        fflush(stdout);
      }
      else {
        if (local_158[0] != 'w') break;
        local_20 = 0;
        while (local_20 < uVar4) {
          sVar3 = fread((void *)((long)(int)local_20 + (long)local_28),1,(ulong)(uVar4 - local_20),
                        stdin);
          local_2c = (int)sVar3;
          if (local_2c == 0) {
                    /* WARNING: Subroutine does not return */
            exit(0);
          }
          local_20 = local_20 + local_2c;
          fprintf(stderr,"%d\n",(ulong)local_20);
        }
      }
    }
  }
  puts("Good bye!");
  return 0;
}


// Function: secret_function

void secret_function(void)

{
  char local_98 [136];
  FILE *local_10;
  
  putchar(10);
  puts("I\'m not called from anywhere but I\'m still very important!");
  local_10 = fopen("flag.txt","r");
  if (local_10 == (FILE *)0x0) {
    puts("Couldn\'t find flag file! Please report: flag.txt");
  }
  else {
    fgets(local_98,0x80,local_10);
    puts(local_98);
  }
                    /* WARNING: Subroutine does not return */
  exit(0);
}


// Function: _fini

void _fini(void)

{
  return;
}

