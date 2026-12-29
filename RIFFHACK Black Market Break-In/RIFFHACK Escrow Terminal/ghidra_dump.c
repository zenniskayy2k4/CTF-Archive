
// Function: entry

undefined8 entry(void)

{
  ushort uVar1;
  undefined2 uVar2;
  uint uVar3;
  int iVar4;
  ulong uVar5;
  char acStack_e8 [32];
  char local_c8 [16];
  undefined1 auStack_b8 [144];
  undefined4 local_28;
  undefined4 local_24;
  
  local_24 = 0;
  _setvbuf(*(FILE **)PTR____stdoutp_100004000,(char *)0x0,2,0);
  _setvbuf(*(FILE **)PTR____stderrp_100004010,(char *)0x0,2,0);
  _memset(auStack_b8,0,0x94);
  ___strcpy_chk(auStack_b8,"buyer asks for manual release after delivery confirmation",0x90);
  local_28 = 0;
  FUN_100000840();
  _puts("riffhack escrow terminal // vendor build 4.2");
  uVar3 = _puts("deal: RH-7791 / ShadowLoader reseller payout");
  uVar5 = (ulong)uVar3;
  while( true ) {
    while( true ) {
      while( true ) {
        while( true ) {
          while( true ) {
            while( true ) {
              FUN_1000009a0(uVar5);
              FUN_100000a10(local_c8,0x10);
              if (local_c8[0] != '1') break;
              _puts("pending deal RH-7791");
              _puts("buyer: night-operator");
              _puts("status: waiting for trusted release");
              _printf("active vault label: %s\n");
              _printf("approval latch: 0x%04x\n");
              uVar3 = _printf("mirror latch: 0x%04x\n");
              uVar5 = (ulong)uVar3;
            }
            if (local_c8[0] != '2') break;
            _puts("enter display width for note renderer:");
            _printf("width> ");
            FUN_100000a10(acStack_e8,0x20);
            uVar5 = _strtoul(acStack_e8,(char **)0x0,10);
            local_28 = (undefined4)uVar5;
            _puts("enter buyer note:");
            _printf("note> ");
            FUN_100000a10(auStack_b8,0x90);
            iVar4 = FUN_100000a70(auStack_b8);
            if (iVar4 == 0) {
              ___strcpy_chk(auStack_b8,"note rejected by escrow renderer",0x90);
              uVar3 = _puts("note rejected");
              uVar5 = (ulong)uVar3;
            }
            else {
              uVar3 = _puts("note saved");
              uVar5 = (ulong)uVar3;
            }
          }
          if (local_c8[0] != '3') break;
          uVar5 = FUN_100000c0c(0,auStack_b8);
        }
        if (local_c8[0] != '4') break;
        FUN_100000ffc(0,auStack_b8);
        *(undefined2 *)(DAT_100008008 + 0x28) = 0x51ff;
        uVar2 = FUN_10000106c(DAT_100008008 + 0x28);
        *(undefined2 *)(DAT_100008008 + 0x2a) = uVar2;
        uVar3 = _puts("dispute cache synchronized");
        uVar5 = (ulong)uVar3;
      }
      if (local_c8[0] != '5') break;
      if ((*DAT_100008000 == 0x51ff) &&
         (uVar1 = DAT_100008000[1], uVar3 = FUN_10000106c(DAT_100008000), uVar1 == uVar3)) {
        uVar5 = FUN_10000109c(0);
      }
      else {
        uVar3 = _puts("escrow held. active vault is not trusted.");
        uVar5 = (ulong)uVar3;
      }
    }
    if (local_c8[0] == '6') break;
    uVar3 = _puts("unknown action");
    uVar5 = (ulong)uVar3;
  }
  _puts("session closed");
  return 0;
}


// Function: FUN_100000840

/* WARNING: Restarted to delay deadcode elimination for space: ram */

void FUN_100000840(void)

{
  FILE *pFVar1;
  void *pvVar2;
  ulong uVar3;
  uint local_14;
  
  local_14 = 0;
  pFVar1 = _fopen("/dev/urandom","rb");
  if (pFVar1 != (FILE *)0x0) {
    _fread(&local_14,4,1,pFVar1);
    _fclose(pFVar1);
  }
  uVar3 = (ulong)((local_14 & 0x7ff) + 0x100);
  DAT_100008010 = (local_14 >> 0xb) % 5;
  pvVar2 = _malloc(uVar3);
  if (pvVar2 != (void *)0x0) {
    ___memset_chk(pvVar2,(undefined1)local_14,uVar3,0xffffffffffffffff);
  }
  pvVar2 = _calloc(2,0x28);
  if (pvVar2 != (void *)0x0) {
    DAT_100008008 = pvVar2;
    *(undefined4 *)((long)pvVar2 + 4) = 0x7791;
    *(undefined4 *)((long)DAT_100008008 + 0x2c) = 0x7791;
    ___strcpy_chk((long)DAT_100008008 + 8,"primary escrow vault");
    ___strcpy_chk((long)DAT_100008008 + 0x30,"dispute escrow snapshot",0xffffffffffffffff);
    DAT_100008000 = DAT_100008008;
    return;
  }
  _puts("vault allocator failed");
                    /* WARNING: Subroutine does not return */
  _exit(1);
}


// Function: FUN_1000009a0

int FUN_1000009a0(void)

{
  int iVar1;
  
  _puts("");
  _puts("1) view pending deal");
  _puts("2) update buyer note");
  _puts("3) review buyer note");
  _puts("4) sync dispute cache");
  _puts("5) finalize escrow");
  _puts("6) exit");
  iVar1 = _printf("> ");
  return iVar1;
}


// Function: FUN_100000a10

void FUN_100000a10(char *param_1,int param_2)

{
  char *pcVar1;
  
  pcVar1 = _fgets(param_1,param_2,*(FILE **)PTR____stdinp_100004078);
  if (pcVar1 == (char *)0x0) {
    _puts("input stream closed");
                    /* WARNING: Subroutine does not return */
    _exit(0);
  }
  FUN_100001154(param_1);
  return;
}


// Function: FUN_100000a70

bool FUN_100000a70(char *param_1)

{
  size_t sVar1;
  ulong local_30;
  ulong local_28;
  
  local_28 = 0;
  do {
    if (param_1[local_28] == '\0') {
      sVar1 = _strlen(param_1);
      return sVar1 < 0x60;
    }
    if (param_1[local_28] == '%') {
      local_30 = local_28;
      if (param_1[local_28 + 1] == '%') {
        local_28 = local_28 + 1;
      }
      else {
        do {
          local_30 = local_30 + 1;
          if (param_1[local_30] == '\0' || local_28 + 0x12 <= local_30) goto LAB_100000bd4;
        } while (((param_1[local_30] < 'a') || ('z' < param_1[local_30])) &&
                ((param_1[local_30] < 'A' || ('Z' < param_1[local_30]))));
        if (param_1[local_30] == 'n') {
          return false;
        }
      }
    }
LAB_100000bd4:
    local_28 = local_28 + 1;
  } while( true );
}


// Function: FUN_100000c0c

int FUN_100000c0c(char ****param_1)

{
  int iVar1;
  ulong local_120;
  ulong local_118;
  undefined8 *local_110;
  undefined8 local_108;
  undefined8 local_100;
  char ***local_f8;
  char ***local_f0;
  char ***local_e8;
  char ***local_e0;
  char ***local_d8;
  char ***local_d0;
  char ***local_c8;
  char ***local_c0;
  char ***local_b8;
  undefined1 *local_a8;
  undefined1 *local_a0;
  undefined1 *local_98;
  undefined1 *local_90;
  undefined1 *local_88;
  int local_7c;
  char ***local_78;
  char ***local_70;
  char ***local_68;
  char ***local_60;
  char ***local_58;
  char ***local_50;
  char ***local_48;
  char ***local_40;
  char ***local_38;
  uint local_2c;
  char ***local_28;
  
  local_50 = (char ***)&local_2c;
  local_2c = 0x52;
  local_60 = (char ***)&local_78;
  local_70 = (char ***)(param_1 + 0x12);
  local_68 = (char ***)(DAT_100008008 + 0x13);
  local_58 = (char ***)(DAT_100008000 + 0x21);
  local_48 = (char ***)(DAT_100008008 + 0x2d);
  local_38 = (char ***)(DAT_100008000 + 7);
  local_78 = (char ***)param_1;
  local_40 = (char ***)param_1;
  local_28 = (char ***)param_1;
  _puts("[buyer note review]");
  local_7c = DAT_100008010;
  if (DAT_100008010 == 0) {
    local_120 = (ulong)*(uint *)(local_28 + 0x12);
    local_118 = (ulong)local_2c;
    local_110 = &DAT_100008000;
    local_108 = 0x100008002;
    local_100 = 0x100008004;
    local_f8 = local_78;
    local_f0 = local_70;
    local_e8 = local_68;
    local_e0 = local_60;
    local_d8 = local_58;
    local_d0 = local_50;
    local_c8 = local_48;
    local_c0 = local_40;
    local_b8 = local_38;
    local_88 = (undefined1 *)&local_120;
    _printf((char *)local_28);
  }
  else if (DAT_100008010 == 1) {
    local_120 = (ulong)*(uint *)(local_28 + 0x12);
    local_118 = (ulong)local_2c;
    local_110 = &DAT_100008000;
    local_108 = 0x100008002;
    local_100 = 0x100008004;
    local_f8 = local_40;
    local_f0 = local_58;
    local_e8 = local_78;
    local_e0 = local_48;
    local_d8 = local_70;
    local_d0 = local_38;
    local_c8 = local_60;
    local_c0 = local_68;
    local_b8 = local_50;
    local_90 = (undefined1 *)&local_120;
    _printf((char *)local_28);
  }
  else if (DAT_100008010 == 2) {
    local_120 = (ulong)*(uint *)(local_28 + 0x12);
    local_118 = (ulong)local_2c;
    local_110 = &DAT_100008000;
    local_108 = 0x100008002;
    local_100 = 0x100008004;
    local_f8 = local_50;
    local_f0 = local_78;
    local_e8 = local_38;
    local_e0 = local_68;
    local_d8 = local_40;
    local_d0 = local_60;
    local_c8 = local_58;
    local_c0 = local_70;
    local_b8 = local_48;
    local_98 = (undefined1 *)&local_120;
    _printf((char *)local_28);
  }
  else if (DAT_100008010 == 3) {
    local_120 = (ulong)*(uint *)(local_28 + 0x12);
    local_118 = (ulong)local_2c;
    local_110 = &DAT_100008000;
    local_108 = 0x100008002;
    local_100 = 0x100008004;
    local_f8 = local_40;
    local_f0 = local_48;
    local_e8 = local_60;
    local_e0 = local_70;
    local_d8 = local_38;
    local_d0 = local_78;
    local_c8 = local_50;
    local_c0 = local_58;
    local_b8 = local_68;
    local_a0 = (undefined1 *)&local_120;
    _printf((char *)local_28);
  }
  else {
    local_120 = (ulong)*(uint *)(local_28 + 0x12);
    local_118 = (ulong)local_2c;
    local_110 = &DAT_100008000;
    local_108 = 0x100008002;
    local_100 = 0x100008004;
    local_f8 = local_70;
    local_f0 = local_38;
    local_e8 = local_50;
    local_e0 = local_58;
    local_d8 = local_60;
    local_d0 = local_48;
    local_c8 = local_78;
    local_c0 = local_68;
    local_b8 = local_40;
    local_a8 = (undefined1 *)&local_120;
    _printf((char *)local_28);
  }
  _puts("");
  iVar1 = _puts("[end review]");
  return iVar1;
}


// Function: FUN_100000ffc

void FUN_100000ffc(long param_1)

{
  undefined8 local_10;
  
  for (local_10 = 0; *(char *)(param_1 + local_10) != '\0'; local_10 = local_10 + 1) {
    if (*(char *)(param_1 + local_10) == '~') {
      *(undefined1 *)(param_1 + local_10) = 0x6e;
    }
  }
  return;
}


// Function: FUN_10000106c

ushort FUN_10000106c(ushort *param_1)

{
  return *param_1 ^ param_1[2] ^ 0x2a5a;
}


// Function: FUN_10000109c

int FUN_10000109c(void)

{
  int iVar1;
  FILE *pFVar2;
  char *pcVar3;
  char acStack_90 [128];
  
  _memset(acStack_90,0,0x80);
  pFVar2 = _fopen("/flag.txt","r");
  if (pFVar2 == (FILE *)0x0) {
    iVar1 = _puts("flag vault unavailable");
  }
  else {
    pcVar3 = _fgets(acStack_90,0x80,pFVar2);
    if (pcVar3 == (char *)0x0) {
      _puts("flag vault empty");
      iVar1 = _fclose(pFVar2);
    }
    else {
      _fclose(pFVar2);
      FUN_100001154();
      _puts("escrow released:");
      iVar1 = _puts(acStack_90);
    }
  }
  return iVar1;
}


// Function: FUN_100001154

void FUN_100001154(char *param_1)

{
  size_t sVar1;
  
  sVar1 = _strlen(param_1);
  if ((sVar1 != 0) && (param_1[sVar1 - 1] == '\n')) {
    param_1[sVar1 - 1] = '\0';
  }
  return;
}

