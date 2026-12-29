
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00103ff0 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00103ff0)();
  }
  return;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00103f68)();
  return;
}


// Function: main

undefined8 main(void)

{
  undefined4 *puVar1;
  undefined4 uVar2;
  bool bVar3;
  int iVar4;
  undefined8 uVar5;
  ulong uVar6;
  undefined4 *puVar7;
  ulong uVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  int iVar12;
  undefined1 local_88 [16];
  int local_78 [5];
  int local_64;
  
  iVar10 = 1;
  iVar9 = 1;
  SDL_Init(0x20);
  uVar5 = SDL_CreateWindow("Locked Temple",0x2fff0000,0x2fff0000,0x1e0,0x180,0);
  uVar5 = SDL_CreateRenderer(uVar5,0xffffffff,0);
  FUN_00101bc0();
  do {
    bVar3 = true;
LAB_00101260:
    iVar4 = SDL_PollEvent(local_78);
    while (iVar4 != 0) {
      if (local_78[0] != 0x100) goto code_r0x0010127f;
      bVar3 = false;
      iVar4 = SDL_PollEvent(local_78);
    }
    iVar4 = 0;
    SDL_SetRenderDrawColor(uVar5,0x14,0x14,0x19,0xff);
    SDL_RenderClear(uVar5);
    do {
      iVar11 = 0;
      do {
        iVar12 = iVar11 + 1;
        FUN_00101690(uVar5,iVar11,iVar4);
        iVar11 = iVar12;
      } while (iVar12 != 10);
      iVar4 = iVar4 + 1;
    } while (iVar4 != 8);
    puVar7 = &DAT_00104060;
    do {
      puVar1 = puVar7 + 1;
      uVar2 = *puVar7;
      puVar7 = puVar7 + 2;
      FUN_00101720(uVar5,uVar2,*puVar1);
    } while (puVar7 != (undefined4 *)&DAT_00104080);
    iVar4 = FUN_00101ce0(local_88);
    if (iVar4 != 0) {
      FUN_00101b40(uVar5);
    }
    FUN_001017f0(uVar5,DAT_00104044,DAT_00104040,iVar4);
    FUN_00101990(uVar5,iVar9,iVar10);
    SDL_RenderPresent(uVar5);
    SDL_Delay(0x10);
    if (!bVar3) {
      SDL_Quit();
      return 0;
    }
  } while( true );
code_r0x0010127f:
  if (local_78[0] == 0x300) {
    if (local_64 == 0x77) {
      iVar10 = iVar10 + -1;
    }
    else if (local_64 == 0x73) {
      iVar10 = iVar10 + 1;
    }
    else if (local_64 == 0x61) {
      iVar9 = iVar9 + -1;
    }
    else if (local_64 == 100) {
      iVar9 = iVar9 + 1;
    }
    if (iVar9 < 0) {
      iVar9 = 0;
    }
    if (9 < iVar9) {
      iVar9 = 9;
    }
    if (iVar10 < 0) {
      iVar10 = 0;
    }
    if (7 < iVar10) {
      iVar10 = 7;
    }
    uVar6 = 0;
    uVar8 = uVar6;
    iVar4 = DAT_00104060;
    while( true ) {
      if ((iVar4 == iVar9) && ((&DAT_00104064)[uVar6 * 2] == iVar10)) {
        FUN_00101c40(local_88,uVar8);
      }
      uVar6 = uVar6 + 1;
      if (uVar6 == 4) break;
      uVar8 = uVar6 & 0xffffffff;
      iVar4 = (&DAT_00104060)[uVar6 * 2];
    }
  }
  goto LAB_00101260;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fe0)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00101480

/* WARNING: Removing unreachable block (ram,0x00101493) */
/* WARNING: Removing unreachable block (ram,0x0010149f) */

void FUN_00101480(void)

{
  return;
}


// Function: FUN_001014b0

/* WARNING: Removing unreachable block (ram,0x001014d4) */
/* WARNING: Removing unreachable block (ram,0x001014e0) */

void FUN_001014b0(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00104080 == '\0') {
    if (PTR___cxa_finalize_00103fd8 != (undefined *)0x0) {
      __cxa_finalize(PTR_LOOP_00104008);
    }
    FUN_00101480();
    DAT_00104080 = 1;
    return;
  }
  return;
}


// Function: FUN_00101540

void FUN_00101540(undefined8 param_1,ulong param_2,undefined8 param_3,int param_4)

{
  undefined8 uVar1;
  undefined8 uVar2;
  int iVar3;
  undefined8 uVar4;
  int iVar5;
  ulong uVar6;
  ulong uVar7;
  
  uVar7 = (long)param_2 >> 0x20;
  uVar6 = param_2 & 0xffffffff;
  iVar5 = (int)param_2 + (int)param_3;
  iVar3 = (int)((ulong)param_3 >> 0x20) + (int)(param_2 >> 0x20);
  if (param_4 == 0) {
    SDL_SetRenderDrawColor(param_1,0x32,0x32,0x32,0xff);
    SDL_RenderDrawLine(param_1,uVar6,uVar7 & 0xffffffff,iVar5,uVar7 & 0xffffffff);
    SDL_RenderDrawLine(param_1,uVar6,uVar7 & 0xffffffff,uVar6,iVar3);
    uVar1 = 200;
    uVar2 = 200;
    uVar4 = 200;
  }
  else {
    SDL_SetRenderDrawColor(param_1,200,200,200,0xff);
    SDL_RenderDrawLine(param_1,uVar6,uVar7 & 0xffffffff,iVar5,uVar7 & 0xffffffff);
    SDL_RenderDrawLine(param_1,uVar6,uVar7 & 0xffffffff,uVar6,iVar3);
    uVar1 = 0x32;
    uVar2 = 0x32;
    uVar4 = 0x32;
  }
  SDL_SetRenderDrawColor(param_1,uVar4,uVar2,uVar1,0xff);
  SDL_RenderDrawLine(param_1,iVar5 + -1,uVar7 & 0xffffffff,iVar5 + -1,iVar3);
  SDL_RenderDrawLine(param_1,uVar6,iVar3 + -1,iVar5,iVar3 + -1);
  return;
}


// Function: FUN_00101690

void FUN_00101690(undefined8 param_1,int param_2,int param_3)

{
  int local_28;
  int local_24;
  undefined8 local_20;
  
  local_28 = param_2 * 0x30;
  local_24 = param_3 * 0x30;
  local_20 = 0x3000000030;
  SDL_SetRenderDrawColor(param_1,0x28,0x28,0x2d,0xff);
  SDL_RenderFillRect(param_1,&local_28);
  SDL_SetRenderDrawColor(param_1,0x1e,0x1e,0x23,0xff);
  SDL_RenderDrawRect(param_1,&local_28);
  return;
}


// Function: FUN_00101720

void FUN_00101720(undefined8 param_1,int param_2,int param_3)

{
  int local_38;
  int iStack_34;
  undefined8 local_30;
  int local_28;
  int local_24;
  undefined8 local_20;
  
  local_38 = param_2 * 0x30 + 4;
  iStack_34 = param_3 * 0x30 + 4;
  local_30 = 0x2800000028;
  SDL_SetRenderDrawColor(param_1,100,100,100,0xff);
  SDL_RenderFillRect(param_1,&local_38);
  FUN_00101540(param_1,CONCAT44(iStack_34,local_38),local_30,1);
  local_20 = 0x1000000010;
  local_28 = param_2 * 0x30 + 0x10;
  local_24 = param_3 * 0x30 + 0x10;
  SDL_SetRenderDrawColor(param_1,0,0xff,0xff,0xff);
  SDL_RenderFillRect(param_1,&local_28);
  return;
}


// Function: FUN_001017f0

void FUN_001017f0(undefined8 param_1,int param_2,int param_3,int param_4)

{
  int iVar1;
  int iVar2;
  int local_48;
  int local_44;
  undefined8 local_40;
  int local_38;
  int local_34;
  undefined4 local_30;
  undefined4 local_2c;
  
  local_48 = param_2 * 0x30;
  local_44 = param_3 * 0x30;
  local_40 = 0x6000000030;
  if (param_4 != 0) {
    iVar2 = 0;
    SDL_SetRenderDrawColor(param_1,10,10,10,0xff);
    SDL_RenderFillRect(param_1,&local_48);
    SDL_SetRenderDrawColor(param_1,0x3c,0x3c,0x3c,0xff);
    do {
      iVar1 = iVar2 + 10 + local_44;
      iVar2 = iVar2 + 0xf;
      SDL_RenderDrawLine(param_1,local_48 + 5,iVar1,(int)local_40 + local_48 + -5,iVar1);
    } while (iVar2 != 0x4b);
    return;
  }
  iVar2 = 0;
  SDL_SetRenderDrawColor(param_1,0x50,0x28,10,0xff);
  SDL_RenderFillRect(param_1,&local_48);
  SDL_SetRenderDrawColor(param_1,0x32,0x32,0x37,0xff);
  do {
    local_30 = 4;
    local_38 = iVar2 + 10 + local_48;
    iVar2 = iVar2 + 0xc;
    local_34 = local_44;
    local_2c = local_40._4_4_;
    SDL_RenderFillRect(param_1,&local_38);
  } while (iVar2 != 0x24);
  iVar2 = 0x14;
  do {
    local_2c = 4;
    local_38 = local_48;
    local_34 = local_44 + iVar2;
    iVar2 = iVar2 + 0x14;
    local_30 = (int)local_40;
    SDL_RenderFillRect(param_1,&local_38);
  } while (iVar2 != 0x50);
  SDL_SetRenderDrawColor(param_1,0x96,0x96,0x96,0xff);
  SDL_RenderDrawRect(param_1,&local_48);
  return;
}


// Function: FUN_00101990

void FUN_00101990(undefined8 param_1,int param_2,int param_3)

{
  int local_68;
  int local_64;
  undefined8 local_60;
  int local_58;
  int local_54;
  undefined8 local_50;
  int local_48;
  int local_44;
  undefined8 local_40;
  int local_38;
  int local_34;
  undefined8 local_30;
  int local_28;
  int local_24;
  undefined8 local_20;
  
  param_3 = param_3 * 0x30;
  param_2 = param_2 * 0x30;
  SDL_SetRenderDrawColor(param_1,0x14,0x14,0x14,0x96);
  local_68 = param_2 + 10;
  local_64 = param_3 + 0x23;
  local_60 = 0xa0000001c;
  SDL_RenderFillRect(param_1,&local_68);
  SDL_SetRenderDrawColor(param_1,0x32,0x32,200,0xff);
  local_58 = param_2 + 0xc;
  local_54 = param_3 + 0x12;
  local_50 = 0x1a00000018;
  SDL_RenderFillRect(param_1,&local_58);
  SDL_SetRenderDrawColor(param_1,0x1e,0x1e,0x96,0xff);
  local_48 = param_2 + 8;
  local_44 = param_3 + 0xe;
  local_40 = 0x400000020;
  SDL_RenderFillRect(param_1,&local_48);
  local_38 = param_2 + 0x10;
  local_34 = param_3 + 2;
  local_30 = 0xc00000010;
  SDL_RenderFillRect(param_1,&local_38);
  SDL_SetRenderDrawColor(param_1,0xff,200,0xb4,0xff);
  local_28 = param_2 + 0x12;
  local_24 = param_3 + 0x14;
  local_20 = 0xa0000000c;
  SDL_RenderFillRect(param_1,&local_28);
  SDL_SetRenderDrawColor(param_1,0,0,0,0xff);
  SDL_RenderDrawPoint(param_1,param_2 + 0x14,param_3 + 0x18);
  SDL_RenderDrawPoint(param_1,param_2 + 0x1a,param_3 + 0x18);
  return;
}


// Function: FUN_00101b40

void FUN_00101b40(undefined8 param_1)

{
  SDL_SetRenderDrawColor(param_1,0xff,0xd7,0,0xff);
  SDL_RenderDrawLine(param_1,0xd2,0x8e,0x10e,0x8e);
  SDL_RenderDrawLine(param_1,0x10e,0x8e,0x10e,0xac);
  SDL_RenderDrawLine(param_1,0x10e,0xac,0x10e,0xca);
  return;
}


// Function: FUN_00101bc0

void FUN_00101bc0(undefined4 *param_1)

{
  byte *pbVar1;
  byte bVar2;
  
  pbVar1 = &DAT_00104020;
  bVar2 = 0;
  do {
    *pbVar1 = *pbVar1 ^ bVar2;
    pbVar1 = pbVar1 + 1;
    bVar2 = bVar2 + 5;
  } while (pbVar1 != &DAT_00104028);
  pbVar1 = &DAT_00104018;
  bVar2 = 0;
  do {
    *pbVar1 = *pbVar1 ^ bVar2;
    pbVar1 = pbVar1 + 1;
    bVar2 = bVar2 + 8;
  } while (pbVar1 != &DAT_00104020);
  pbVar1 = &DAT_00104010;
  bVar2 = 0;
  do {
    *pbVar1 = *pbVar1 ^ bVar2;
    bVar2 = bVar2 + 10;
    pbVar1 = pbVar1 + 1;
  } while (bVar2 != 0x50);
  *param_1 = 0;
  param_1[3] = 0;
  *(undefined8 *)(param_1 + 1) = 0;
  return;
}


// Function: FUN_00101c40

void FUN_00101c40(int *param_1,undefined1 param_2)

{
  byte bVar1;
  bool bVar2;
  byte bVar3;
  int iVar4;
  long lVar5;
  byte bVar6;
  
  if (param_1[3] == 0) {
    iVar4 = *param_1;
    if (iVar4 < 8) {
      lVar5 = (long)iVar4;
      iVar4 = iVar4 + 1;
      *(undefined1 *)((long)param_1 + lVar5 + 4) = param_2;
      *param_1 = iVar4;
    }
    if (iVar4 == 8) {
      bVar6 = 0xb;
      lVar5 = 1;
      bVar2 = true;
      bVar3 = DAT_00104020 ^ 0x55;
      while( true ) {
        bVar1 = *(byte *)((long)param_1 + lVar5 + 3);
        if (bVar1 != (bVar3 & 3)) {
          bVar2 = false;
        }
        if (lVar5 == 8) break;
        bVar3 = bVar6 ^ 0x55 ^ (&DAT_00104020)[lVar5];
        if ((bVar1 & 1) != 0) {
          bVar3 = bVar3 >> 4;
        }
        lVar5 = lVar5 + 1;
        bVar6 = bVar6 + 0xb;
      }
      if (bVar2) {
        param_1[3] = 1;
        return;
      }
      *param_1 = 0;
      param_1[1] = 0;
      param_1[2] = 0;
      return;
    }
  }
  return;
}


// Function: FUN_00101ce0

undefined4 FUN_00101ce0(long param_1)

{
  return *(undefined4 *)(param_1 + 0xc);
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

